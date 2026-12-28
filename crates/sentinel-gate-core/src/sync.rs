//! Generic SQLite-backed multi-device state sync protocol (`openabdev/openab-sentinel#422`).
//!
//! This module is intentionally decoupled from Gate card semantics: it operates over
//! opaque, `seq`-bearing JSON payloads with a monotonic global `seq` and persistent
//! `stream_epoch`.
//!
//! Key invariants:
//! - **Allocate-on-commit**: `seq` is allocated inside the SQLite `BEGIN IMMEDIATE`
//!   write transaction alongside the event row insert. Rolled-back writes never consume
//!   a `seq`, so committed sequence numbers are strictly monotonic with no gaps.
//! - **Retention**: events currently in a non-terminal (`pending`) state are **never**
//!   evicted. Terminal events are retained for `max(retention_age_secs, retention_min_events)`
//!   and are additionally protected from eviction above the minimum `last_acked_seq` of
//!   active (non-stale) devices. Stale devices expire after `device_stale_ttl_secs` so a
//!   dead device cannot pin history indefinitely.
//! - **Atomic handshake**: `handshake(epoch, last_seen_seq)` acquires the same lock as
//!   writers, subscribes to the broadcast channel *before* reading SQLite, and returns
//!   either a full `Snapshot` at `seq = N` or a contiguous `Replay` through `N`, paired
//!   with a receiver guaranteed to observe every commit with `seq >= N + 1`.
//! - **Device `last_acked_seq`**: recorded strictly for retention floor and observability;
//!   never gates delivery semantics. The client's `Hello { epoch, last_seen_seq }` is the
//!   authoritative starting point for replay/snapshot decisions.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::broadcast;

/// Default gap threshold above which the server sends a full snapshot instead of replaying.
pub const DEFAULT_SNAPSHOT_GAP_THRESHOLD: u64 = 500;

/// Default minimum retention age for terminal events (7 days, in seconds).
pub const DEFAULT_RETENTION_AGE_SECS: i64 = 7 * 24 * 60 * 60;

/// Default minimum number of terminal events retained before eviction.
pub const DEFAULT_RETENTION_MIN_EVENTS: usize = 10_000;

/// Default TTL after which an unseen device no longer pins retention (14 days, in seconds).
pub const DEFAULT_DEVICE_STALE_TTL_SECS: i64 = 14 * 24 * 60 * 60;

/// Default broadcast channel capacity for live sync envelopes.
pub const DEFAULT_SYNC_BROADCAST_CAPACITY: usize = 256;

/// Configuration controlling snapshot thresholds and SQLite log retention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncConfig {
    /// If `latest_seq - last_seen_seq > snapshot_gap_threshold`, force a full snapshot.
    pub snapshot_gap_threshold: u64,
    /// Minimum age (seconds) before a terminal event row is eligible for eviction.
    pub retention_age_secs: i64,
    /// Minimum count of newest terminal event rows retained before eviction.
    pub retention_min_events: usize,
    /// Devices unseen for longer than this TTL (seconds) are pruned from the retention floor.
    pub device_stale_ttl_secs: i64,
    /// Capacity of the `tokio::sync::broadcast` channel for committed envelopes.
    pub broadcast_capacity: usize,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            snapshot_gap_threshold: DEFAULT_SNAPSHOT_GAP_THRESHOLD,
            retention_age_secs: DEFAULT_RETENTION_AGE_SECS,
            retention_min_events: DEFAULT_RETENTION_MIN_EVENTS,
            device_stale_ttl_secs: DEFAULT_DEVICE_STALE_TTL_SECS,
            broadcast_capacity: DEFAULT_SYNC_BROADCAST_CAPACITY,
        }
    }
}

/// Kind of committed log entry in the monotonic `seq` stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncEventKind {
    Created,
    Updated,
    Transition,
}

impl SyncEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Transition => "transition",
        }
    }

    pub fn from_str_strict(s: &str) -> Result<Self, SyncError> {
        match s {
            "created" => Ok(Self::Created),
            "updated" => Ok(Self::Updated),
            "transition" => Ok(Self::Transition),
            other => Err(SyncError::CorruptData(format!(
                "unknown sync event kind '{other}'"
            ))),
        }
    }
}

/// Reason a server issued a full `Snapshot` instead of a delta `Replay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotReason {
    Initial,
    EpochMismatch,
    GapTooLarge,
    BeforeRetentionFloor,
    Lagged,
    Requested,
}

/// Envelope pushed for every committed event/update/transition on the sync stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEventEnvelope<T> {
    pub epoch: String,
    pub seq: u64,
    pub event_id: String,
    pub kind: SyncEventKind,
    pub payload: T,
}

/// Full atomic state snapshot containing all currently pending items at `snapshot_seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshot<T> {
    pub epoch: String,
    pub snapshot_seq: u64,
    /// Minimum `seq` still guaranteed present for delta replay (starts at `1`).
    /// A client whose `last_seen_seq + 1 < oldest_retained_seq` must replace state from snapshot.
    pub oldest_retained_seq: u64,
    pub reason: SnapshotReason,
    pub pending: Vec<T>,
}

/// Client-to-server sync protocol frame (WebSocket JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientSyncMessage {
    /// Authoritative replay/snapshot request sent by the client upon connection.
    Hello {
        #[serde(default)]
        epoch: Option<String>,
        #[serde(default)]
        last_seen_seq: u64,
    },
    /// Observability & retention-floor acknowledgment (never gates delivery).
    Ack { seq: u64 },
}

/// Server-to-client sync protocol frame (WebSocket JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerSyncMessage<T> {
    Snapshot(SyncSnapshot<T>),
    Event(SyncEventEnvelope<T>),
    ReplayComplete {
        epoch: String,
        latest_seq: u64,
    },
    Gap {
        epoch: String,
        expected_seq: u64,
        received_seq: u64,
    },
}

/// Result of an atomic [`SyncLog::handshake`] call.
pub enum SyncHandshake<T> {
    Snapshot {
        snapshot: SyncSnapshot<T>,
        rx: broadcast::Receiver<SyncEventEnvelope<T>>,
    },
    Replay {
        epoch: String,
        events: Vec<SyncEventEnvelope<T>>,
        latest_seq: u64,
        rx: broadcast::Receiver<SyncEventEnvelope<T>>,
    },
}

/// Observability snapshot of a device's last acknowledged position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSyncCursor {
    pub device_id: String,
    pub last_acked_seq: u64,
    pub last_seen_at: i64,
}

/// Summary returned by [`SyncLog::prune_retention`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPruneReport {
    pub stale_devices_removed: usize,
    pub events_evicted: usize,
    pub oldest_retained_seq: u64,
    pub active_device_floor: Option<u64>,
}

/// Metadata snapshot of the sync stream read atomically under the log lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncStreamMeta {
    pub epoch: String,
    pub latest_seq: u64,
    pub oldest_retained_seq: u64,
}

/// Error returned by SQLite sync log operations.
#[derive(Debug)]
pub enum SyncError {
    Sqlite(rusqlite::Error),
    Io(io::Error),
    Serialization(serde_json::Error),
    CorruptData(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(e) => write!(f, "sqlite error: {e}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Serialization(e) => write!(f, "serialization error: {e}"),
            Self::CorruptData(msg) => write!(f, "corrupt sync log data: {msg}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<rusqlite::Error> for SyncError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(value)
    }
}

impl From<io::Error> for SyncError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for SyncError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}

struct SyncLogInner<T> {
    conn: Mutex<Connection>,
    tx: broadcast::Sender<SyncEventEnvelope<T>>,
    config: SyncConfig,
}

/// Thread-safe SQLite-backed monotonic event log with atomic snapshot+subscribe handshakes.
pub struct SyncLog<T> {
    inner: Arc<SyncLogInner<T>>,
}

impl<T> Clone for SyncLog<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sync_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    stream_epoch TEXT NOT NULL,
    next_seq INTEGER NOT NULL,
    evicted_through_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sync_events (
    seq INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    is_terminal INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_events_event_id
    ON sync_events(event_id, seq);

CREATE INDEX IF NOT EXISTS idx_sync_events_terminal_created
    ON sync_events(is_terminal, created_at, seq);

CREATE TABLE IF NOT EXISTS sync_current (
    event_id TEXT PRIMARY KEY,
    latest_seq INTEGER NOT NULL,
    status TEXT NOT NULL,
    is_terminal INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_current_pending
    ON sync_current(is_terminal, latest_seq);

CREATE TABLE IF NOT EXISTS sync_devices (
    device_id TEXT PRIMARY KEY,
    last_acked_seq INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL
);
"#;

fn generate_epoch() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .expect("CSPRNG failure generating sync stream_epoch");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn init_connection(conn: &mut Connection) -> Result<(), SyncError> {
    conn.execute_batch(SCHEMA_SQL)?;
    let existing: Option<String> = conn
        .query_row("SELECT stream_epoch FROM sync_meta WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    if existing.is_none() {
        let epoch = generate_epoch();
        conn.execute(
            "INSERT INTO sync_meta (id, stream_epoch, next_seq, evicted_through_seq) VALUES (1, ?1, 1, 0)",
            params![epoch],
        )?;
    }
    Ok(())
}

fn read_meta_locked(conn: &Connection) -> Result<(String, u64, u64), SyncError> {
    let (epoch, next_seq, evicted_through): (String, i64, i64) = conn.query_row(
        "SELECT stream_epoch, next_seq, evicted_through_seq FROM sync_meta WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let next_seq_u64 = u64::try_from(next_seq)
        .map_err(|_| SyncError::CorruptData(format!("negative next_seq: {next_seq}")))?;
    let evicted_u64 = u64::try_from(evicted_through).map_err(|_| {
        SyncError::CorruptData(format!("negative evicted_through_seq: {evicted_through}"))
    })?;
    Ok((epoch, next_seq_u64, evicted_u64))
}

fn read_pending_locked<T: DeserializeOwned>(conn: &Connection) -> Result<Vec<T>, SyncError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json FROM sync_current WHERE is_terminal = 0 ORDER BY latest_seq ASC",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut pending = Vec::new();
    for row in rows {
        let raw = row?;
        let payload: T = serde_json::from_str(&raw)?;
        pending.push(payload);
    }
    Ok(pending)
}

impl<T> SyncLog<T>
where
    T: Clone + Send + Sync + Serialize + DeserializeOwned + 'static,
{
    /// Opens an in-memory SQLite sync log using the exact same transactional schema and
    /// `allocate-on-commit` logic as file-backed deployments.
    pub fn in_memory(config: SyncConfig) -> Result<Self, SyncError> {
        let mut conn = Connection::open_in_memory()?;
        init_connection(&mut conn)?;
        let (tx, _rx) = broadcast::channel(config.broadcast_capacity.max(16));
        Ok(Self {
            inner: Arc::new(SyncLogInner {
                conn: Mutex::new(conn),
                tx,
                config,
            }),
        })
    }

    /// Opens (or creates) a durable WAL-mode SQLite sync log at `path`.
    pub fn open(path: impl AsRef<Path>, config: SyncConfig) -> Result<Self, SyncError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(path) {
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o177) != 0 {
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                }
            }
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;
        init_connection(&mut conn)?;
        let (tx, _rx) = broadcast::channel(config.broadcast_capacity.max(16));
        Ok(Self {
            inner: Arc::new(SyncLogInner {
                conn: Mutex::new(conn),
                tx,
                config,
            }),
        })
    }

    /// Returns the configured [`SyncConfig`].
    pub fn config(&self) -> &SyncConfig {
        &self.inner.config
    }

    /// Reads the current `stream_epoch`, `latest_seq`, and `oldest_retained_seq` atomically.
    pub fn meta(&self) -> Result<SyncStreamMeta, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let (epoch, next_seq, evicted_through) = read_meta_locked(&conn)?;
        Ok(SyncStreamMeta {
            epoch,
            latest_seq: next_seq.saturating_sub(1),
            oldest_retained_seq: evicted_through.saturating_add(1),
        })
    }

    /// Rotates `stream_epoch` to a fresh random ID, forcing all connected clients to resync
    /// via a full snapshot on their next handshake.
    pub fn rotate_epoch(&self) -> Result<String, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let new_epoch = generate_epoch();
        conn.execute(
            "UPDATE sync_meta SET stream_epoch = ?1 WHERE id = 1",
            params![new_epoch],
        )?;
        Ok(new_epoch)
    }

    /// Atomically allocates the next global `seq` inside a SQLite `BEGIN IMMEDIATE` transaction,
    /// persists the event log row + current-state projection, commits, and broadcasts the
    /// resulting [`SyncEventEnvelope`] while holding the log lock.
    ///
    /// If `payload_json` serialization fails or SQLite rolls back, `next_seq` is untouched.
    pub fn append(
        &self,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        payload: &T,
        now: OffsetDateTime,
    ) -> Result<SyncEventEnvelope<T>, SyncError> {
        self.append_with_check(event_id, kind, status, is_terminal, payload, now, || {
            Ok::<(), SyncError>(())
        })
    }

    /// Same as [`Self::append`], but lets the caller stamp the newly allocated `seq` into `payload`
    /// before serialization, commit, and broadcast (e.g. `event.cursor = seq`).
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_seq<M>(
        &self,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        mut payload: T,
        now: OffsetDateTime,
        stamp_seq: M,
    ) -> Result<SyncEventEnvelope<T>, SyncError>
    where
        M: FnOnce(&mut T, u64),
    {
        let created_at = now.unix_timestamp();
        let is_term_int: i64 = if is_terminal { 1 } else { 0 };

        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, next_seq, _evicted) = read_meta_locked(&tx)?;
        let seq = next_seq;
        let seq_i64 = i64::try_from(seq)
            .map_err(|_| SyncError::CorruptData("seq overflowed i64".to_string()))?;

        stamp_seq(&mut payload, seq);
        let payload_json = serde_json::to_string(&payload)?;

        tx.execute(
            "INSERT INTO sync_events (seq, event_id, event_kind, status, is_terminal, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![seq_i64, event_id, kind.as_str(), status, is_term_int, created_at, payload_json],
        )?;
        tx.execute(
            "INSERT INTO sync_current (event_id, latest_seq, status, is_terminal, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(event_id) DO UPDATE SET
                latest_seq = excluded.latest_seq,
                status = excluded.status,
                is_terminal = excluded.is_terminal,
                payload_json = excluded.payload_json",
            params![event_id, seq_i64, status, is_term_int, payload_json],
        )?;
        tx.execute(
            "UPDATE sync_meta SET next_seq = ?1 WHERE id = 1",
            params![seq_i64 + 1],
        )?;
        tx.commit()?;

        let envelope = SyncEventEnvelope {
            epoch,
            seq,
            event_id: event_id.to_string(),
            kind,
            payload,
        };
        let _ = self.inner.tx.send(envelope.clone());
        Ok(envelope)
    }

    /// Same as [`Self::append`], but runs a fallible `validate_before_commit` hook inside the
    /// SQLite write transaction *after* allocating `seq`. If the hook returns `Err`, the
    /// transaction is rolled back and `next_seq` is **not** incremented (no gaps).
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_check<F, E>(
        &self,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        payload: &T,
        now: OffsetDateTime,
        validate_before_commit: F,
    ) -> Result<SyncEventEnvelope<T>, SyncError>
    where
        F: FnOnce() -> Result<(), E>,
        SyncError: From<E>,
    {
        let payload_json = serde_json::to_string(payload)?;
        let created_at = now.unix_timestamp();
        let is_term_int: i64 = if is_terminal { 1 } else { 0 };

        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, next_seq, _evicted) = read_meta_locked(&tx)?;
        let seq = next_seq;
        let seq_i64 = i64::try_from(seq)
            .map_err(|_| SyncError::CorruptData("seq overflowed i64".to_string()))?;

        tx.execute(
            "INSERT INTO sync_events (seq, event_id, event_kind, status, is_terminal, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![seq_i64, event_id, kind.as_str(), status, is_term_int, created_at, payload_json],
        )?;
        tx.execute(
            "INSERT INTO sync_current (event_id, latest_seq, status, is_terminal, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(event_id) DO UPDATE SET
                latest_seq = excluded.latest_seq,
                status = excluded.status,
                is_terminal = excluded.is_terminal,
                payload_json = excluded.payload_json",
            params![event_id, seq_i64, status, is_term_int, payload_json],
        )?;
        tx.execute(
            "UPDATE sync_meta SET next_seq = ?1 WHERE id = 1",
            params![seq_i64 + 1],
        )?;

        validate_before_commit()?;
        tx.commit()?;

        let envelope = SyncEventEnvelope {
            epoch,
            seq,
            event_id: event_id.to_string(),
            kind,
            payload: payload.clone(),
        };
        // Broadcast while still holding `self.inner.conn` so any concurrent `handshake()`
        // either observes this committed row in its replay/snapshot OR receives this envelope
        // on its broadcast receiver — never neither and never a gap.
        let _ = self.inner.tx.send(envelope.clone());
        Ok(envelope)
    }

    /// Subscribes to live broadcasts without reading a snapshot (low-level helper).
    pub fn subscribe(&self) -> broadcast::Receiver<SyncEventEnvelope<T>> {
        self.inner.tx.subscribe()
    }

    /// Atomically subscribes to the broadcast channel AND computes either a `Snapshot` or a
    /// contiguous `Replay` up to `latest_seq = N`. The returned receiver is guaranteed to
    /// deliver every subsequent commit with `seq >= N + 1`.
    pub fn handshake(
        &self,
        client_epoch: Option<&str>,
        last_seen_seq: u64,
    ) -> Result<SyncHandshake<T>, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let rx = self.inner.tx.subscribe();
        let (epoch, next_seq, evicted_through) = read_meta_locked(&conn)?;
        let latest_seq = next_seq.saturating_sub(1);
        let oldest_retained_seq = evicted_through.saturating_add(1);

        let snapshot_reason = match client_epoch {
            None => Some(if last_seen_seq == 0 {
                SnapshotReason::Initial
            } else {
                SnapshotReason::EpochMismatch
            }),
            Some(ce) if ce != epoch => Some(SnapshotReason::EpochMismatch),
            Some(_) if last_seen_seq.saturating_add(1) < oldest_retained_seq => {
                Some(SnapshotReason::BeforeRetentionFloor)
            }
            Some(_)
                if latest_seq.saturating_sub(last_seen_seq)
                    > self.inner.config.snapshot_gap_threshold =>
            {
                Some(SnapshotReason::GapTooLarge)
            }
            Some(_) if last_seen_seq > latest_seq => Some(SnapshotReason::EpochMismatch),
            Some(_) => None,
        };

        if let Some(reason) = snapshot_reason {
            let pending = read_pending_locked(&conn)?;
            return Ok(SyncHandshake::Snapshot {
                snapshot: SyncSnapshot {
                    epoch,
                    snapshot_seq: latest_seq,
                    oldest_retained_seq,
                    reason,
                    pending,
                },
                rx,
            });
        }

        let after_i64 = i64::try_from(last_seen_seq).unwrap_or(i64::MAX);
        let latest_i64 = i64::try_from(latest_seq).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT seq, event_id, event_kind, payload_json
             FROM sync_events
             WHERE seq > ?1 AND seq <= ?2
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![after_i64, latest_i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (seq_i64, event_id, kind_str, payload_json) = row?;
            let seq = u64::try_from(seq_i64)
                .map_err(|_| SyncError::CorruptData(format!("negative seq: {seq_i64}")))?;
            let kind = SyncEventKind::from_str_strict(&kind_str)?;
            let payload: T = serde_json::from_str(&payload_json)?;
            events.push(SyncEventEnvelope {
                epoch: epoch.clone(),
                seq,
                event_id,
                kind,
                payload,
            });
        }
        Ok(SyncHandshake::Replay {
            epoch,
            events,
            latest_seq,
            rx,
        })
    }

    /// Generates a fresh atomic snapshot + live broadcast subscription (used on `Lagged` or
    /// explicit resync).
    pub fn snapshot_and_subscribe(
        &self,
        reason: SnapshotReason,
    ) -> Result<(SyncSnapshot<T>, broadcast::Receiver<SyncEventEnvelope<T>>), SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let rx = self.inner.tx.subscribe();
        let (epoch, next_seq, evicted_through) = read_meta_locked(&conn)?;
        let latest_seq = next_seq.saturating_sub(1);
        let oldest_retained_seq = evicted_through.saturating_add(1);
        let pending = read_pending_locked(&conn)?;
        Ok((
            SyncSnapshot {
                epoch,
                snapshot_seq: latest_seq,
                oldest_retained_seq,
                reason,
                pending,
            },
            rx,
        ))
    }

    /// Replays all retained events strictly after `since_seq` (without triggering snapshot).
    pub fn replay_since(&self, since_seq: u64) -> Result<Vec<SyncEventEnvelope<T>>, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let (epoch, next_seq, _evicted) = read_meta_locked(&conn)?;
        let latest_seq = next_seq.saturating_sub(1);
        let after_i64 = i64::try_from(since_seq).unwrap_or(i64::MAX);
        let latest_i64 = i64::try_from(latest_seq).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT seq, event_id, event_kind, payload_json
             FROM sync_events
             WHERE seq > ?1 AND seq <= ?2
             ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![after_i64, latest_i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (seq_i64, event_id, kind_str, payload_json) = row?;
            let seq = u64::try_from(seq_i64)
                .map_err(|_| SyncError::CorruptData(format!("negative seq: {seq_i64}")))?;
            let kind = SyncEventKind::from_str_strict(&kind_str)?;
            let payload: T = serde_json::from_str(&payload_json)?;
            events.push(SyncEventEnvelope {
                epoch: epoch.clone(),
                seq,
                event_id,
                kind,
                payload,
            });
        }
        Ok(events)
    }

    /// Returns all currently pending items from the SQLite `sync_current` projection.
    pub fn pending_snapshot(&self) -> Result<Vec<T>, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        read_pending_locked(&conn)
    }

    /// Records a device's `last_acked_seq` and `last_seen_at` **solely** for retention floor
    /// protection and observability. Never gates delivery semantics.
    pub fn record_device_ack(
        &self,
        device_id: &str,
        last_acked_seq: u64,
        now: OffsetDateTime,
    ) -> Result<(), SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let seq_i64 = i64::try_from(last_acked_seq).unwrap_or(i64::MAX);
        let now_ts = now.unix_timestamp();
        conn.execute(
            "INSERT INTO sync_devices (device_id, last_acked_seq, last_seen_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(device_id) DO UPDATE SET
                last_acked_seq = MAX(sync_devices.last_acked_seq, excluded.last_acked_seq),
                last_seen_at = MAX(sync_devices.last_seen_at, excluded.last_seen_at)",
            params![device_id, seq_i64, now_ts],
        )?;
        Ok(())
    }

    /// Returns tracked device cursors ordered by `device_id` (observability).
    pub fn device_cursors(&self) -> Result<Vec<DeviceSyncCursor>, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT device_id, last_acked_seq, last_seen_at FROM sync_devices ORDER BY device_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (device_id, seq_i64, last_seen_at) = row?;
            out.push(DeviceSyncCursor {
                device_id,
                last_acked_seq: u64::try_from(seq_i64).unwrap_or(0),
                last_seen_at,
            });
        }
        Ok(out)
    }

    /// Applies the retention policy inside a single SQLite write transaction:
    /// 1. Removes stale devices unseen for longer than `device_stale_ttl_secs`.
    /// 2. Computes `active_device_floor = MIN(last_acked_seq)` across remaining active devices.
    /// 3. Evicts **only** rows belonging to terminal events (`sync_current.is_terminal = 1`)
    ///    that satisfy ALL of:
    ///    - `created_at < now - retention_age_secs`
    ///    - older than the newest `retention_min_events` terminal rows
    ///    - `seq <= active_device_floor` (if any active device is tracked)
    /// 4. Advances `sync_meta.evicted_through_seq` to the highest evicted `seq` (contiguous prefix).
    ///
    /// Pending events (`sync_current.is_terminal = 0`) are **never** evicted.
    pub fn prune_retention(&self, now: OffsetDateTime) -> Result<RetentionPruneReport, SyncError> {
        let now_ts = now.unix_timestamp();
        let stale_cutoff = now_ts.saturating_sub(self.inner.config.device_stale_ttl_secs);
        let age_cutoff = now_ts.saturating_sub(self.inner.config.retention_age_secs);
        let min_events = i64::try_from(self.inner.config.retention_min_events).unwrap_or(i64::MAX);

        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let stale_devices_removed = tx.execute(
            "DELETE FROM sync_devices WHERE last_seen_at < ?1",
            params![stale_cutoff],
        )?;

        let active_floor_opt: Option<i64> =
            tx.query_row("SELECT MIN(last_acked_seq) FROM sync_devices", [], |r| {
                r.get::<_, Option<i64>>(0)
            })?;

        // Find the cutoff seq protecting the newest `retention_min_events` terminal log rows.
        let total_terminal_rows: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sync_events e
             JOIN sync_current c ON c.event_id = e.event_id
             WHERE c.is_terminal = 1",
            [],
            |r| r.get(0),
        )?;

        let mut events_evicted = 0usize;
        if total_terminal_rows > min_events {
            let excess = total_terminal_rows - min_events;
            let count_cutoff_seq: Option<i64> = tx
                .query_row(
                    "SELECT e.seq FROM sync_events e
                     JOIN sync_current c ON c.event_id = e.event_id
                     WHERE c.is_terminal = 1
                     ORDER BY e.seq ASC
                     LIMIT 1 OFFSET ?1",
                    params![excess - 1],
                    |r| r.get(0),
                )
                .optional()?;

            if let Some(count_max_seq) = count_cutoff_seq {
                // Only evict a contiguous prefix so `evicted_through_seq` never skips over
                // a still-retained `pending` event or an active device's unacked seq.
                let first_pending_seq: Option<i64> = tx.query_row(
                    "SELECT MIN(e.seq) FROM sync_events e
                         JOIN sync_current c ON c.event_id = e.event_id
                         WHERE c.is_terminal = 0",
                    [],
                    |r| r.get::<_, Option<i64>>(0),
                )?;

                let mut max_evict_seq = count_max_seq;
                if let Some(pending_min) = first_pending_seq {
                    max_evict_seq = max_evict_seq.min(pending_min.saturating_sub(1));
                }
                if let Some(floor) = active_floor_opt {
                    max_evict_seq = max_evict_seq.min(floor);
                }

                // Also stop before the first terminal row that is still within `retention_age_secs`.
                let first_young_seq: Option<i64> = tx.query_row(
                    "SELECT MIN(seq) FROM sync_events WHERE created_at >= ?1",
                    params![age_cutoff],
                    |r| r.get::<_, Option<i64>>(0),
                )?;
                if let Some(young_min) = first_young_seq {
                    max_evict_seq = max_evict_seq.min(young_min.saturating_sub(1));
                }

                if max_evict_seq > 0 {
                    let deleted_max: Option<i64> = tx.query_row(
                        "SELECT MAX(seq) FROM sync_events WHERE seq <= ?1",
                        params![max_evict_seq],
                        |r| r.get::<_, Option<i64>>(0),
                    )?;
                    events_evicted = tx.execute(
                        "DELETE FROM sync_events WHERE seq <= ?1",
                        params![max_evict_seq],
                    )?;
                    if let Some(dm) = deleted_max {
                        tx.execute(
                            "UPDATE sync_meta
                             SET evicted_through_seq = MAX(evicted_through_seq, ?1)
                             WHERE id = 1",
                            params![dm],
                        )?;
                    }
                }
            }
        }

        let (_epoch, _next_seq, evicted_through) = read_meta_locked(&tx)?;
        tx.commit()?;

        Ok(RetentionPruneReport {
            stale_devices_removed,
            events_evicted,
            oldest_retained_seq: evicted_through.saturating_add(1),
            active_device_floor: active_floor_opt.and_then(|v| u64::try_from(v).ok()),
        })
    }
}
