//! Generic SQLite-backed multi-device state sync protocol (`openabdev/openab-sentinel#422`).
//!
//! This module is intentionally decoupled from Gate card semantics: it operates over
//! opaque, `seq`-bearing JSON payloads with:
//! - an internal **global monotonic `tx_seq`** serialized by a single SQLite writer mutex
//!   (commit order === broadcast order), and
//! - an external **per-identity strictly contiguous `seq`** projection (`1, 2, 3, ...`)
//!   allocated atomically inside the same `BEGIN IMMEDIATE` write transaction.
//!
//! Key invariants:
//! - **Zero cross-tenant leakage**: every wire `seq`, `snapshot_seq`, `oldest_retained_seq`,
//!   `ReplayComplete.latest_seq`, `Gap.expected_seq/received_seq`, `Hello.last_seen_seq`,
//!   `Ack.seq`, replay window, snapshot pending list, and live broadcast filter is strictly
//!   scoped to the authenticated identity. Another identity's writes never advance an
//!   identity's `seq` and never cause false gap detections.
//! - **Allocate-on-commit**: both `tx_seq` and `identity_seq` are allocated inside the
//!   SQLite `BEGIN IMMEDIATE` transaction alongside the event row insert. Rolled-back
//!   writes never consume a `seq`, so committed sequence numbers are strictly monotonic
//!   with no gaps.
//! - **Retention**: events currently in a non-terminal (`pending`) state are **never**
//!   evicted. Terminal events are retained per identity for
//!   `max(retention_age_secs, retention_min_events)` and are additionally protected from
//!   eviction above the minimum `last_acked_seq` of that identity's active (non-stale)
//!   devices. Stale devices expire after `device_stale_ttl_secs` so a dead device cannot
//!   pin history indefinitely.
//! - **Atomic handshake**: `handshake_for_identity(identity, epoch, last_seen_seq)`
//!   acquires the same lock as writers, subscribes to the broadcast channel *before*
//!   reading SQLite, and returns either a full `Snapshot` at `identity_seq = N` or a
//!   contiguous `Replay` through `N`, paired with a receiver guaranteed to observe every
//!   subsequent commit for that identity with `identity_seq >= N + 1`.
//! - **Device `last_acked_seq`**: recorded strictly for retention floor and observability;
//!   never gates delivery semantics. The client's `Hello { epoch, last_seen_seq }` is the
//!   authoritative starting point for replay/snapshot decisions.

use std::collections::BTreeMap;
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

/// Internal fallback identity bucket used only by legacy single-tenant convenience helpers
/// when no explicit identity is supplied. Prefixed with a NUL byte (`\0`) so it can never
/// collide with any valid tailnet user login or node name (control characters are rejected
/// by peer auth, enrollment, and publish identity validation).
pub const DEFAULT_SYNC_IDENTITY: &str = "\0default";

/// Default gap threshold above which the server sends a full snapshot instead of replaying.
pub const DEFAULT_SNAPSHOT_GAP_THRESHOLD: u64 = 500;

/// Default minimum retention age for terminal events (7 days, in seconds).
pub const DEFAULT_RETENTION_AGE_SECS: i64 = 7 * 24 * 60 * 60;

/// Default minimum number of terminal events retained before eviction (per identity).
pub const DEFAULT_RETENTION_MIN_EVENTS: usize = 10_000;

/// Default TTL after which an unseen device no longer pins retention (14 days, in seconds).
pub const DEFAULT_DEVICE_STALE_TTL_SECS: i64 = 14 * 24 * 60 * 60;

/// Default broadcast channel capacity for live sync envelopes.
pub const DEFAULT_SYNC_BROADCAST_CAPACITY: usize = 256;

/// Maximum serialized UTF-8 JSON byte length of a single server-to-client
/// [`ServerSyncMessage::Snapshot`] WebSocket text frame (`4 MiB` = `4_194_304` bytes).
///
/// Paired contract with mobile sync clients (`8 MiB` = `8_388_608` bytes = `2x` this cap):
/// - Worst-case legal pending count is `max_held_total = 1_024` (`ap-core/src/config.rs`).
/// - Each [`crate::types::GateEvent`] decision-critical envelope (`id`, `cursor`, `caller`,
///   `target`, `action`, `title`, `payload_ref`, `reason`, `risk`, `scan`, `expiry`, `status`,
///   resolution fields, `visibility`, `raw_action`, `github_login`, `autopilot_deadline_at`,
///   `tier_source`)
///   is ~1-2 KiB, so `1_024 x ~2 KiB ~= 2 MiB`.
/// - That leaves `~2 MiB` inside this `4 MiB` server wire cap for non-critical display-only
///   `payload` details before server-side compaction kicks in, guaranteeing every legal
///   `ServerSyncMessage::Snapshot` frame serializes strictly `<= 4 MiB` — safely under the
///   `8 MiB` (`2x`) client cap so deterministic oversized-snapshot livelock is impossible.
pub const MAX_SYNC_SNAPSHOT_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Suffix appended to compacted display-only `DecodedPayload` detail fields when server-side
/// snapshot wire-cap compaction trims non-critical payload text.
pub const SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX: &str = "... [truncated]";

/// Normalizes an identity key consistently across policy matching, enrollment, SQLite tables,
/// broadcast filtering, and publish scoping using Unicode lowercase (`trim().to_lowercase()`),
/// matching `oab_tailnet_identity::normalize_user`.
pub fn normalize_sync_identity(identity: &str) -> String {
    identity.trim().to_lowercase()
}

/// Configuration controlling snapshot thresholds and SQLite log retention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncConfig {
    /// If `latest_seq - last_seen_seq > snapshot_gap_threshold`, force a full snapshot.
    pub snapshot_gap_threshold: u64,
    /// Minimum age (seconds) before a terminal event row is eligible for eviction.
    pub retention_age_secs: i64,
    /// Minimum count of newest terminal event rows retained per identity before eviction.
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

/// Wire envelope pushed for every committed event/update/transition on an identity's sync stream.
///
/// `seq` is strictly contiguous per identity (`1, 2, 3, ...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEventEnvelope<T> {
    pub epoch: String,
    pub seq: u64,
    pub event_id: String,
    pub kind: SyncEventKind,
    pub payload: T,
}

/// Internal broadcast wrapper pairing an identity + global `tx_seq` with the external
/// identity-scoped [`SyncEventEnvelope`]. Subscribers MUST filter on `identity` before
/// advancing watermarks or emitting frames to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncBroadcastItem<T> {
    pub identity: String,
    pub tx_seq: u64,
    pub envelope: SyncEventEnvelope<T>,
}

/// Full atomic state snapshot containing all currently pending items for one identity
/// at `snapshot_seq` (per-identity `identity_seq`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSnapshot<T> {
    pub epoch: String,
    pub snapshot_seq: u64,
    /// Minimum per-identity `seq` still guaranteed present for delta replay (starts at `1`).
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

/// Result of an atomic [`SyncLog::handshake_for_identity`] call.
pub enum SyncHandshake<T> {
    Snapshot {
        snapshot: SyncSnapshot<T>,
        rx: broadcast::Receiver<SyncBroadcastItem<T>>,
    },
    Replay {
        epoch: String,
        events: Vec<SyncEventEnvelope<T>>,
        latest_seq: u64,
        rx: broadcast::Receiver<SyncBroadcastItem<T>>,
    },
}

/// Observability snapshot of a device's last acknowledged position (scoped to `identity`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSyncCursor {
    pub identity: String,
    pub device_id: String,
    pub last_acked_seq: u64,
    pub last_seen_at: i64,
}

/// Per-identity retention pruning metrics returned inside [`RetentionPruneReport::per_identity`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityRetentionReport {
    pub stale_devices_removed: usize,
    pub events_evicted: usize,
    pub oldest_retained_seq: u64,
    pub active_device_floor: Option<u64>,
}

/// Summary returned by [`SyncLog::prune_retention_for_identity`] / [`SyncLog::prune_retention`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionPruneReport {
    pub stale_devices_removed: usize,
    pub events_evicted: usize,
    /// Per-identity `oldest_retained_seq` when pruning a single identity (or when only one
    /// identity exists in the log). For multi-identity [`SyncLog::prune_retention`] runs,
    /// per-identity sequence spaces are independent so this is `0`; inspect
    /// [`Self::per_identity`] or [`SyncLog::meta_for_identity`] instead.
    pub oldest_retained_seq: u64,
    /// Per-identity `active_device_floor` when pruning a single identity (or when only one
    /// identity exists in the log). For multi-identity [`SyncLog::prune_retention`] runs,
    /// this is `None`; inspect [`Self::per_identity`] instead.
    pub active_device_floor: Option<u64>,
    /// Per-identity retention metrics keyed by normalized `identity`.
    pub per_identity: BTreeMap<String, IdentityRetentionReport>,
}

/// Metadata snapshot of an identity's sync stream read atomically under the log lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncStreamMeta {
    pub epoch: String,
    /// Per-identity high-water sequence number (`0` before that identity's first commit).
    pub latest_seq: u64,
    /// Minimum per-identity `seq` guaranteed still retained for delta replay (starts at `1`).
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
    tx: broadcast::Sender<SyncBroadcastItem<T>>,
    config: SyncConfig,
}

/// Thread-safe SQLite-backed monotonic event log with global `tx_seq` and strictly
/// contiguous per-identity `seq` projections.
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
    next_tx_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_identities (
    identity TEXT PRIMARY KEY,
    next_seq INTEGER NOT NULL,
    evicted_through_seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sync_events (
    tx_seq INTEGER PRIMARY KEY,
    identity TEXT NOT NULL,
    identity_seq INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    is_terminal INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE(identity, identity_seq)
);

CREATE INDEX IF NOT EXISTS idx_sync_events_identity_seq
    ON sync_events(identity, identity_seq);

CREATE INDEX IF NOT EXISTS idx_sync_events_event_id
    ON sync_events(event_id, tx_seq);

CREATE INDEX IF NOT EXISTS idx_sync_events_terminal_created
    ON sync_events(identity, is_terminal, created_at, identity_seq);

CREATE TABLE IF NOT EXISTS sync_current (
    identity TEXT NOT NULL,
    event_id TEXT NOT NULL,
    latest_seq INTEGER NOT NULL,
    status TEXT NOT NULL,
    is_terminal INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (identity, event_id)
);

CREATE INDEX IF NOT EXISTS idx_sync_current_identity_pending
    ON sync_current(identity, is_terminal, latest_seq);

CREATE TABLE IF NOT EXISTS sync_devices (
    identity TEXT NOT NULL,
    device_id TEXT NOT NULL,
    last_acked_seq INTEGER NOT NULL DEFAULT 0,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (identity, device_id)
);
"#;

fn generate_epoch() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .expect("CSPRNG failure generating sync stream_epoch");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn migrate_sync_current_composite_pk(conn: &mut Connection) -> Result<(), SyncError> {
    let pk_cols: Vec<(i64, String)> = {
        let mut stmt = conn.prepare("PRAGMA table_info(sync_current)")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(5)?, r.get::<_, String>(1)?)))?;
        rows.filter_map(|r| match r {
            Ok((pk, name)) if pk > 0 => Some(Ok((pk, name))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<Vec<_>, _>>()?
    };
    let mut sorted_pk = pk_cols;
    sorted_pk.sort_by_key(|(pk, _)| *pk);
    let pk_names: Vec<&str> = sorted_pk.iter().map(|(_, n)| n.as_str()).collect();
    if pk_names == ["identity", "event_id"] {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE sync_current_v2 (
            identity TEXT NOT NULL,
            event_id TEXT NOT NULL,
            latest_seq INTEGER NOT NULL,
            status TEXT NOT NULL,
            is_terminal INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (identity, event_id)
        );
        INSERT INTO sync_current_v2 (identity, event_id, latest_seq, status, is_terminal, payload_json)
            SELECT identity, event_id, latest_seq, status, is_terminal, payload_json FROM sync_current;
        DROP TABLE sync_current;
        ALTER TABLE sync_current_v2 RENAME TO sync_current;
        CREATE INDEX IF NOT EXISTS idx_sync_current_identity_pending
            ON sync_current(identity, is_terminal, latest_seq);",
    )?;
    tx.commit()?;
    Ok(())
}

fn init_connection(conn: &mut Connection) -> Result<(), SyncError> {
    conn.execute_batch(SCHEMA_SQL)?;
    migrate_sync_current_composite_pk(conn)?;
    let existing: Option<String> = conn
        .query_row("SELECT stream_epoch FROM sync_meta WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    if existing.is_none() {
        let epoch = generate_epoch();
        conn.execute(
            "INSERT INTO sync_meta (id, stream_epoch, next_tx_seq) VALUES (1, ?1, 1)",
            params![epoch],
        )?;
    }
    Ok(())
}

fn read_global_meta_locked(conn: &Connection) -> Result<(String, u64), SyncError> {
    let (epoch, next_tx_seq): (String, i64) = conn.query_row(
        "SELECT stream_epoch, next_tx_seq FROM sync_meta WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let next_tx_u64 = u64::try_from(next_tx_seq)
        .map_err(|_| SyncError::CorruptData(format!("negative next_tx_seq: {next_tx_seq}")))?;
    Ok((epoch, next_tx_u64))
}

fn read_identity_meta_locked(conn: &Connection, norm_id: &str) -> Result<(u64, u64), SyncError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT next_seq, evicted_through_seq FROM sync_identities WHERE identity = ?1",
            params![norm_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        Some((next_seq, evicted)) => {
            let next_u64 = u64::try_from(next_seq)
                .map_err(|_| SyncError::CorruptData(format!("negative next_seq: {next_seq}")))?;
            let evicted_u64 = u64::try_from(evicted).map_err(|_| {
                SyncError::CorruptData(format!("negative evicted_through_seq: {evicted}"))
            })?;
            Ok((next_u64, evicted_u64))
        }
        None => Ok((1, 0)),
    }
}

fn ensure_identity_row_locked(conn: &Connection, norm_id: &str) -> Result<(u64, u64), SyncError> {
    conn.execute(
        "INSERT OR IGNORE INTO sync_identities (identity, next_seq, evicted_through_seq)
         VALUES (?1, 1, 0)",
        params![norm_id],
    )?;
    read_identity_meta_locked(conn, norm_id)
}

fn read_pending_for_identity_locked<T: DeserializeOwned>(
    conn: &Connection,
    norm_id: &str,
) -> Result<Vec<T>, SyncError> {
    let mut stmt = conn.prepare(
        "SELECT payload_json
         FROM sync_current
         WHERE identity = ?1 AND is_terminal = 0
         ORDER BY latest_seq ASC",
    )?;
    let rows = stmt.query_map(params![norm_id], |r| r.get::<_, String>(0))?;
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

    /// Reads the `stream_epoch`, per-identity `latest_seq`, and per-identity
    /// `oldest_retained_seq` atomically.
    pub fn meta_for_identity(&self, identity: &str) -> Result<SyncStreamMeta, SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let (epoch, _next_tx) = read_global_meta_locked(&conn)?;
        let (next_seq, evicted_through) = read_identity_meta_locked(&conn, &norm_id)?;
        Ok(SyncStreamMeta {
            epoch,
            latest_seq: next_seq.saturating_sub(1),
            oldest_retained_seq: evicted_through.saturating_add(1),
        })
    }

    /// Reads stream metadata for [`DEFAULT_SYNC_IDENTITY`].
    pub fn meta(&self) -> Result<SyncStreamMeta, SyncError> {
        self.meta_for_identity(DEFAULT_SYNC_IDENTITY)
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

    /// Appends a committed event scoped to `identity`, allocating both global `tx_seq` and
    /// strictly contiguous per-identity `identity_seq` inside a single `BEGIN IMMEDIATE`
    /// SQLite transaction. Broadcasts while holding the writer mutex so commit order ===
    /// broadcast order.
    #[allow(clippy::too_many_arguments)]
    pub fn append_for_identity(
        &self,
        identity: &str,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        payload: &T,
        now: OffsetDateTime,
    ) -> Result<SyncEventEnvelope<T>, SyncError> {
        self.append_with_check_for_identity(
            identity,
            event_id,
            kind,
            status,
            is_terminal,
            payload,
            now,
            || Ok::<(), SyncError>(()),
        )
    }

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn append(
        &self,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        payload: &T,
        now: OffsetDateTime,
    ) -> Result<SyncEventEnvelope<T>, SyncError> {
        self.append_for_identity(
            DEFAULT_SYNC_IDENTITY,
            event_id,
            kind,
            status,
            is_terminal,
            payload,
            now,
        )
    }

    /// Same as [`Self::append_for_identity`], letting the caller stamp the allocated
    /// per-identity `seq` into `payload` before serialization, commit, and broadcast.
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_seq_for_identity<M>(
        &self,
        identity: &str,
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
        let norm_id = normalize_sync_identity(identity);
        let created_at = now.unix_timestamp();
        let is_term_int: i64 = if is_terminal { 1 } else { 0 };

        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, next_tx_seq) = read_global_meta_locked(&tx)?;
        let (next_id_seq, _evicted) = ensure_identity_row_locked(&tx, &norm_id)?;

        let tx_seq_i64 = i64::try_from(next_tx_seq)
            .map_err(|_| SyncError::CorruptData("tx_seq overflowed i64".to_string()))?;
        let id_seq_i64 = i64::try_from(next_id_seq)
            .map_err(|_| SyncError::CorruptData("identity_seq overflowed i64".to_string()))?;

        stamp_seq(&mut payload, next_id_seq);
        let payload_json = serde_json::to_string(&payload)?;

        tx.execute(
            "INSERT INTO sync_events (tx_seq, identity, identity_seq, event_id, event_kind, status, is_terminal, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![tx_seq_i64, norm_id, id_seq_i64, event_id, kind.as_str(), status, is_term_int, created_at, payload_json],
        )?;
        tx.execute(
            "INSERT INTO sync_current (identity, event_id, latest_seq, status, is_terminal, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(identity, event_id) DO UPDATE SET
                latest_seq = excluded.latest_seq,
                status = excluded.status,
                is_terminal = excluded.is_terminal,
                payload_json = excluded.payload_json",
            params![norm_id, event_id, id_seq_i64, status, is_term_int, payload_json],
        )?;
        tx.execute(
            "UPDATE sync_meta SET next_tx_seq = ?1 WHERE id = 1",
            params![tx_seq_i64 + 1],
        )?;
        tx.execute(
            "UPDATE sync_identities SET next_seq = ?1 WHERE identity = ?2",
            params![id_seq_i64 + 1, norm_id],
        )?;
        tx.commit()?;

        let envelope = SyncEventEnvelope {
            epoch,
            seq: next_id_seq,
            event_id: event_id.to_string(),
            kind,
            payload,
        };
        let _ = self.inner.tx.send(SyncBroadcastItem {
            identity: norm_id,
            tx_seq: next_tx_seq,
            envelope: envelope.clone(),
        });
        Ok(envelope)
    }

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_seq<M>(
        &self,
        event_id: &str,
        kind: SyncEventKind,
        status: &str,
        is_terminal: bool,
        payload: T,
        now: OffsetDateTime,
        stamp_seq: M,
    ) -> Result<SyncEventEnvelope<T>, SyncError>
    where
        M: FnOnce(&mut T, u64),
    {
        self.append_with_seq_for_identity(
            DEFAULT_SYNC_IDENTITY,
            event_id,
            kind,
            status,
            is_terminal,
            payload,
            now,
            stamp_seq,
        )
    }

    /// Same as [`Self::append_for_identity`], running a fallible `validate_before_commit`
    /// hook inside the SQLite write transaction *after* allocating `tx_seq` and `identity_seq`.
    /// If the hook returns `Err`, the transaction rolls back and neither sequence increments.
    #[allow(clippy::too_many_arguments)]
    pub fn append_with_check_for_identity<F, E>(
        &self,
        identity: &str,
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
        let norm_id = normalize_sync_identity(identity);
        let payload_json = serde_json::to_string(payload)?;
        let created_at = now.unix_timestamp();
        let is_term_int: i64 = if is_terminal { 1 } else { 0 };

        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (epoch, next_tx_seq) = read_global_meta_locked(&tx)?;
        let (next_id_seq, _evicted) = ensure_identity_row_locked(&tx, &norm_id)?;

        let tx_seq_i64 = i64::try_from(next_tx_seq)
            .map_err(|_| SyncError::CorruptData("tx_seq overflowed i64".to_string()))?;
        let id_seq_i64 = i64::try_from(next_id_seq)
            .map_err(|_| SyncError::CorruptData("identity_seq overflowed i64".to_string()))?;

        tx.execute(
            "INSERT INTO sync_events (tx_seq, identity, identity_seq, event_id, event_kind, status, is_terminal, created_at, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![tx_seq_i64, norm_id, id_seq_i64, event_id, kind.as_str(), status, is_term_int, created_at, payload_json],
        )?;
        tx.execute(
            "INSERT INTO sync_current (identity, event_id, latest_seq, status, is_terminal, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(identity, event_id) DO UPDATE SET
                latest_seq = excluded.latest_seq,
                status = excluded.status,
                is_terminal = excluded.is_terminal,
                payload_json = excluded.payload_json",
            params![norm_id, event_id, id_seq_i64, status, is_term_int, payload_json],
        )?;
        tx.execute(
            "UPDATE sync_meta SET next_tx_seq = ?1 WHERE id = 1",
            params![tx_seq_i64 + 1],
        )?;
        tx.execute(
            "UPDATE sync_identities SET next_seq = ?1 WHERE identity = ?2",
            params![id_seq_i64 + 1, norm_id],
        )?;

        validate_before_commit()?;
        tx.commit()?;

        let envelope = SyncEventEnvelope {
            epoch,
            seq: next_id_seq,
            event_id: event_id.to_string(),
            kind,
            payload: payload.clone(),
        };
        let _ = self.inner.tx.send(SyncBroadcastItem {
            identity: norm_id,
            tx_seq: next_tx_seq,
            envelope: envelope.clone(),
        });
        Ok(envelope)
    }

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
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
        self.append_with_check_for_identity(
            DEFAULT_SYNC_IDENTITY,
            event_id,
            kind,
            status,
            is_terminal,
            payload,
            now,
            validate_before_commit,
        )
    }

    /// Subscribes to live broadcasts (callers MUST filter by `item.identity`).
    pub fn subscribe(&self) -> broadcast::Receiver<SyncBroadcastItem<T>> {
        self.inner.tx.subscribe()
    }

    /// Atomically subscribes to live broadcasts AND computes either a per-identity `Snapshot`
    /// or a contiguous per-identity `Replay` up to `latest_seq = N`.
    pub fn handshake_for_identity(
        &self,
        identity: &str,
        client_epoch: Option<&str>,
        last_seen_seq: u64,
    ) -> Result<SyncHandshake<T>, SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let rx = self.inner.tx.subscribe();
        let (epoch, _next_tx) = read_global_meta_locked(&conn)?;
        let (next_seq, evicted_through) = read_identity_meta_locked(&conn, &norm_id)?;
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
            let pending = read_pending_for_identity_locked(&conn, &norm_id)?;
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
            "SELECT identity_seq, event_id, event_kind, payload_json
             FROM sync_events
             WHERE identity = ?1 AND identity_seq > ?2 AND identity_seq <= ?3
             ORDER BY identity_seq ASC",
        )?;
        let rows = stmt.query_map(params![norm_id, after_i64, latest_i64], |r| {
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
                .map_err(|_| SyncError::CorruptData(format!("negative identity_seq: {seq_i64}")))?;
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

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn handshake(
        &self,
        client_epoch: Option<&str>,
        last_seen_seq: u64,
    ) -> Result<SyncHandshake<T>, SyncError> {
        self.handshake_for_identity(DEFAULT_SYNC_IDENTITY, client_epoch, last_seen_seq)
    }

    /// Generates a fresh atomic per-identity snapshot + live broadcast subscription.
    pub fn snapshot_and_subscribe_for_identity(
        &self,
        identity: &str,
        reason: SnapshotReason,
    ) -> Result<(SyncSnapshot<T>, broadcast::Receiver<SyncBroadcastItem<T>>), SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let rx = self.inner.tx.subscribe();
        let (epoch, _next_tx) = read_global_meta_locked(&conn)?;
        let (next_seq, evicted_through) = read_identity_meta_locked(&conn, &norm_id)?;
        let latest_seq = next_seq.saturating_sub(1);
        let oldest_retained_seq = evicted_through.saturating_add(1);
        let pending = read_pending_for_identity_locked(&conn, &norm_id)?;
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

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn snapshot_and_subscribe(
        &self,
        reason: SnapshotReason,
    ) -> Result<(SyncSnapshot<T>, broadcast::Receiver<SyncBroadcastItem<T>>), SyncError> {
        self.snapshot_and_subscribe_for_identity(DEFAULT_SYNC_IDENTITY, reason)
    }

    /// Replays all retained events for `identity` strictly after `since_seq`.
    pub fn replay_since_for_identity(
        &self,
        identity: &str,
        since_seq: u64,
    ) -> Result<Vec<SyncEventEnvelope<T>>, SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let (epoch, _next_tx) = read_global_meta_locked(&conn)?;
        let (next_seq, _evicted) = read_identity_meta_locked(&conn, &norm_id)?;
        let latest_seq = next_seq.saturating_sub(1);
        let after_i64 = i64::try_from(since_seq).unwrap_or(i64::MAX);
        let latest_i64 = i64::try_from(latest_seq).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT identity_seq, event_id, event_kind, payload_json
             FROM sync_events
             WHERE identity = ?1 AND identity_seq > ?2 AND identity_seq <= ?3
             ORDER BY identity_seq ASC",
        )?;
        let rows = stmt.query_map(params![norm_id, after_i64, latest_i64], |r| {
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
                .map_err(|_| SyncError::CorruptData(format!("negative identity_seq: {seq_i64}")))?;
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

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn replay_since(&self, since_seq: u64) -> Result<Vec<SyncEventEnvelope<T>>, SyncError> {
        self.replay_since_for_identity(DEFAULT_SYNC_IDENTITY, since_seq)
    }

    /// Returns all currently pending items for `identity` from `sync_current`.
    pub fn pending_snapshot_for_identity(&self, identity: &str) -> Result<Vec<T>, SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        read_pending_for_identity_locked(&conn, &norm_id)
    }

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn pending_snapshot(&self) -> Result<Vec<T>, SyncError> {
        self.pending_snapshot_for_identity(DEFAULT_SYNC_IDENTITY)
    }

    /// Records a device's `last_acked_seq` (per-identity `identity_seq`) and `last_seen_at`
    /// **solely** for retention floor protection and observability. Never gates delivery.
    pub fn record_device_ack_for_identity(
        &self,
        identity: &str,
        device_id: &str,
        last_acked_seq: u64,
        now: OffsetDateTime,
    ) -> Result<(), SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let seq_i64 = i64::try_from(last_acked_seq).unwrap_or(i64::MAX);
        let now_ts = now.unix_timestamp();
        conn.execute(
            "INSERT INTO sync_devices (identity, device_id, last_acked_seq, last_seen_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(identity, device_id) DO UPDATE SET
                last_acked_seq = MAX(sync_devices.last_acked_seq, excluded.last_acked_seq),
                last_seen_at = MAX(sync_devices.last_seen_at, excluded.last_seen_at)",
            params![norm_id, device_id, seq_i64, now_ts],
        )?;
        Ok(())
    }

    /// Convenience wrapper targeting [`DEFAULT_SYNC_IDENTITY`].
    pub fn record_device_ack(
        &self,
        device_id: &str,
        last_acked_seq: u64,
        now: OffsetDateTime,
    ) -> Result<(), SyncError> {
        self.record_device_ack_for_identity(DEFAULT_SYNC_IDENTITY, device_id, last_acked_seq, now)
    }

    /// Returns tracked device cursors ordered by `(identity, device_id)` (observability).
    pub fn device_cursors(&self) -> Result<Vec<DeviceSyncCursor>, SyncError> {
        let conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT identity, device_id, last_acked_seq, last_seen_at
             FROM sync_devices
             ORDER BY identity ASC, device_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (identity, device_id, seq_i64, last_seen_at) = row?;
            out.push(DeviceSyncCursor {
                identity,
                device_id,
                last_acked_seq: u64::try_from(seq_i64).unwrap_or(0),
                last_seen_at,
            });
        }
        Ok(out)
    }

    /// Applies retention pruning strictly scoped to `identity`.
    /// Pending events are **never** evicted.
    pub fn prune_retention_for_identity(
        &self,
        identity: &str,
        now: OffsetDateTime,
    ) -> Result<RetentionPruneReport, SyncError> {
        let norm_id = normalize_sync_identity(identity);
        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let r = prune_identity_locked(&tx, &norm_id, &self.inner.config, now)?;
        tx.commit()?;
        let mut per_identity = BTreeMap::new();
        per_identity.insert(norm_id, r.clone());
        Ok(RetentionPruneReport {
            stale_devices_removed: r.stale_devices_removed,
            events_evicted: r.events_evicted,
            oldest_retained_seq: r.oldest_retained_seq,
            active_device_floor: r.active_device_floor,
            per_identity,
        })
    }

    /// Applies retention pruning independently across every identity in `sync_identities`.
    /// Pending events are **never** evicted.
    ///
    /// When multiple identities exist, their per-identity sequence spaces are independent;
    /// `oldest_retained_seq` is set to `0` and `active_device_floor` to `None` on the top-level
    /// summary, while exact per-identity metrics are populated in [`RetentionPruneReport::per_identity`].
    pub fn prune_retention(&self, now: OffsetDateTime) -> Result<RetentionPruneReport, SyncError> {
        let mut conn = self.inner.conn.lock().expect("sync log lock poisoned");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let identities: Vec<String> = {
            let mut stmt =
                tx.prepare("SELECT identity FROM sync_identities ORDER BY identity ASC")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let single_identity = identities.len() == 1;
        let mut total = RetentionPruneReport::default();
        for id in identities {
            let r = prune_identity_locked(&tx, &id, &self.inner.config, now)?;
            total.stale_devices_removed += r.stale_devices_removed;
            total.events_evicted += r.events_evicted;
            if single_identity {
                total.oldest_retained_seq = r.oldest_retained_seq;
                total.active_device_floor = r.active_device_floor;
            }
            total.per_identity.insert(id, r);
        }
        tx.commit()?;
        Ok(total)
    }
}

fn prune_identity_locked(
    tx: &rusqlite::Transaction<'_>,
    norm_id: &str,
    config: &SyncConfig,
    now: OffsetDateTime,
) -> Result<IdentityRetentionReport, SyncError> {
    let now_ts = now.unix_timestamp();
    let stale_cutoff = now_ts.saturating_sub(config.device_stale_ttl_secs);
    let age_cutoff = now_ts.saturating_sub(config.retention_age_secs);
    let min_events = i64::try_from(config.retention_min_events).unwrap_or(i64::MAX);

    let stale_devices_removed = tx.execute(
        "DELETE FROM sync_devices WHERE identity = ?1 AND last_seen_at < ?2",
        params![norm_id, stale_cutoff],
    )?;

    let active_floor_opt: Option<i64> = tx.query_row(
        "SELECT MIN(last_acked_seq) FROM sync_devices WHERE identity = ?1",
        params![norm_id],
        |r| r.get::<_, Option<i64>>(0),
    )?;

    let total_terminal_rows: i64 = tx.query_row(
        "SELECT COUNT(*) FROM sync_events e
         JOIN sync_current c ON c.identity = e.identity AND c.event_id = e.event_id
         WHERE e.identity = ?1 AND c.is_terminal = 1",
        params![norm_id],
        |r| r.get(0),
    )?;

    let mut events_evicted = 0usize;
    if total_terminal_rows > min_events {
        let excess = total_terminal_rows - min_events;
        let count_cutoff_seq: Option<i64> = tx
            .query_row(
                "SELECT e.identity_seq FROM sync_events e
                 JOIN sync_current c ON c.identity = e.identity AND c.event_id = e.event_id
                 WHERE e.identity = ?1 AND c.is_terminal = 1
                 ORDER BY e.identity_seq ASC
                 LIMIT 1 OFFSET ?2",
                params![norm_id, excess - 1],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(count_max_seq) = count_cutoff_seq {
            let first_pending_seq: Option<i64> = tx.query_row(
                "SELECT MIN(e.identity_seq) FROM sync_events e
                 JOIN sync_current c ON c.identity = e.identity AND c.event_id = e.event_id
                 WHERE e.identity = ?1 AND c.is_terminal = 0",
                params![norm_id],
                |r| r.get::<_, Option<i64>>(0),
            )?;

            let mut max_evict_seq = count_max_seq;
            if let Some(pending_min) = first_pending_seq {
                max_evict_seq = max_evict_seq.min(pending_min.saturating_sub(1));
            }
            if let Some(floor) = active_floor_opt {
                max_evict_seq = max_evict_seq.min(floor);
            }

            let first_young_seq: Option<i64> = tx.query_row(
                "SELECT MIN(identity_seq) FROM sync_events
                 WHERE identity = ?1 AND created_at >= ?2",
                params![norm_id, age_cutoff],
                |r| r.get::<_, Option<i64>>(0),
            )?;
            if let Some(young_min) = first_young_seq {
                max_evict_seq = max_evict_seq.min(young_min.saturating_sub(1));
            }

            if max_evict_seq > 0 {
                let deleted_max: Option<i64> = tx.query_row(
                    "SELECT MAX(identity_seq) FROM sync_events
                     WHERE identity = ?1 AND identity_seq <= ?2",
                    params![norm_id, max_evict_seq],
                    |r| r.get::<_, Option<i64>>(0),
                )?;
                events_evicted = tx.execute(
                    "DELETE FROM sync_events
                     WHERE identity = ?1 AND identity_seq <= ?2",
                    params![norm_id, max_evict_seq],
                )?;
                if let Some(dm) = deleted_max {
                    tx.execute(
                        "UPDATE sync_identities
                         SET evicted_through_seq = MAX(evicted_through_seq, ?1)
                         WHERE identity = ?2",
                        params![dm, norm_id],
                    )?;
                }
            }
        }
    }

    let (_next_seq, evicted_through) = read_identity_meta_locked(tx, norm_id)?;
    Ok(IdentityRetentionReport {
        stale_devices_removed,
        events_evicted,
        oldest_retained_seq: evicted_through.saturating_add(1),
        active_device_floor: active_floor_opt.and_then(|v| u64::try_from(v).ok()),
    })
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum BorrowedSnapshotMessage<'a, T> {
    Snapshot(&'a SyncSnapshot<T>),
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn truncate_utf8_with_suffix(s: &str, max_bytes: usize, suffix: &str) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= suffix.len() {
        return suffix[..floor_char_boundary(suffix, max_bytes)].to_string();
    }
    let prefix_limit = max_bytes - suffix.len();
    let cut = floor_char_boundary(s, prefix_limit);
    let mut out = String::with_capacity(cut + suffix.len());
    out.push_str(&s[..cut]);
    out.push_str(suffix);
    out
}

fn raw_payload_detail_bytes(events: &[crate::types::GateEvent]) -> usize {
    events
        .iter()
        .filter_map(|e| e.payload.as_ref())
        .map(|p| {
            let preview_bytes = p.preview.as_ref().map_or(0, String::len);
            let fields_bytes: usize = p.fields.iter().map(|f| f.label.len() + f.value.len()).sum();
            preview_bytes + fields_bytes
        })
        .sum()
}

/// Error returned by [`serialize_bounded_sync_message`] /
/// [`serialize_bounded_sync_message_with_limit`].
#[derive(Debug)]
pub enum SyncSerializeError {
    /// Underlying JSON serialization failure.
    Serialization(serde_json::Error),
    /// Serialized frame still exceeded the configured byte cap even after all
    /// display-payload compaction stages (fail-closed; never transmit oversized frames).
    FrameTooLarge { actual: usize, limit: usize },
}

impl std::fmt::Display for SyncSerializeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialization(e) => write!(f, "sync message serialization error: {e}"),
            Self::FrameTooLarge { actual, limit } => write!(
                f,
                "sync message frame too large after compaction: {actual} bytes > {limit} byte limit"
            ),
        }
    }
}

impl std::error::Error for SyncSerializeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialization(e) => Some(e),
            Self::FrameTooLarge { .. } => None,
        }
    }
}

impl From<serde_json::Error> for SyncSerializeError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}

/// Serializes a [`ServerSyncMessage<GateEvent>`] to JSON, enforcing
/// [`MAX_SYNC_SNAPSHOT_FRAME_BYTES`] (`4 MiB`) fail-closed on outbound frames.
///
/// Normal-sized snapshots (`<= 4 MiB`) are serialized untouched. When a snapshot would exceed
/// the wire cap, only non-critical display-only [`crate::types::DecodedPayload`] detail fields
/// (`fields` and `preview`) are compacted with [`SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX`], and
/// `payload.truncated = true` is set **only** on cards whose payload was actually compacted.
/// Decision-critical [`crate::types::GateEvent`] fields (`id`, `cursor`, `caller`, `target`,
/// `action`, `title`, `payload_ref`, `reason`, `risk`, `scan`, `expiry`, `status`, resolution
/// fields, `visibility`, `raw_action`, `github_login`, `autopilot_deadline_at`, `tier_source`) are NEVER
/// modified or truncated. If the serialized frame still exceeds the cap after Stage 3
/// compaction, returns [`SyncSerializeError::FrameTooLarge`] fail-closed.
pub fn serialize_bounded_sync_message(
    msg: ServerSyncMessage<crate::types::GateEvent>,
) -> Result<String, SyncSerializeError> {
    serialize_bounded_sync_message_with_limit(msg, MAX_SYNC_SNAPSHOT_FRAME_BYTES)
}

/// Like [`serialize_bounded_sync_message`], with an explicit byte limit for contract testing.
pub fn serialize_bounded_sync_message_with_limit(
    msg: ServerSyncMessage<crate::types::GateEvent>,
    max_bytes: usize,
) -> Result<String, SyncSerializeError> {
    let mut snapshot = match msg {
        ServerSyncMessage::Snapshot(snapshot) => snapshot,
        other => {
            let json = serde_json::to_string(&other)?;
            if json.len() <= max_bytes {
                return Ok(json);
            }
            return Err(SyncSerializeError::FrameTooLarge {
                actual: json.len(),
                limit: max_bytes,
            });
        }
    };

    // Fast path: skip allocating a multi-hundred-MiB uncompacted JSON string when raw display
    // payload bytes alone already exceed `max_bytes`.
    if raw_payload_detail_bytes(&snapshot.pending) <= max_bytes {
        let json = serde_json::to_string(&BorrowedSnapshotMessage::Snapshot(&snapshot))?;
        if json.len() <= max_bytes {
            return Ok(json);
        }
    }

    // Stage 1: Move `payload.fields` out in O(N) pointer moves, measure exact stripped overhead,
    // and distribute the remaining byte budget proportionally across cards with fields.
    // Note: keep each card's original `payload.truncated` flag intact during measurement
    // (`"truncated":false` is 1 byte longer than `"truncated":true`, so leaving `false` intact
    // is conservative and guarantees untouched cards never get mislabeled `truncated: true`).
    let mut saved_fields: Vec<Option<Vec<crate::types::PayloadField>>> =
        Vec::with_capacity(snapshot.pending.len());
    let mut had_original_fields: Vec<bool> = Vec::with_capacity(snapshot.pending.len());
    let mut cards_with_fields = 0usize;
    for event in &mut snapshot.pending {
        if let Some(payload) = event.payload.as_mut() {
            if !payload.fields.is_empty() {
                cards_with_fields += 1;
                had_original_fields.push(true);
                saved_fields.push(Some(std::mem::take(&mut payload.fields)));
            } else {
                had_original_fields.push(false);
                saved_fields.push(None);
            }
        } else {
            had_original_fields.push(false);
            saved_fields.push(None);
        }
    }

    let stripped_json = serde_json::to_string(&BorrowedSnapshotMessage::Snapshot(&snapshot))?;
    if stripped_json.len() < max_bytes && cards_with_fields > 0 {
        let available = max_bytes - stripped_json.len();
        // Reserve ~50% margin for JSON key/escaping overhead so Stage 1 succeeds in a single pass.
        let per_card_budget = (available / cards_with_fields) / 2;
        if per_card_budget >= SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX.len() + 32 {
            for (event, saved) in snapshot.pending.iter_mut().zip(saved_fields) {
                let (Some(payload), Some(fields)) = (event.payload.as_mut(), saved) else {
                    continue;
                };
                let mut remaining = per_card_budget;
                let mut compacted_any = false;
                let mut kept = Vec::new();
                for field in fields {
                    let overhead = field.label.len() + 24;
                    if remaining <= overhead + SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX.len() {
                        compacted_any = true;
                        break;
                    }
                    let value_budget = remaining - overhead;
                    if field.value.len() <= value_budget {
                        remaining -= overhead + field.value.len();
                        kept.push(field);
                    } else {
                        let truncated_val = truncate_utf8_with_suffix(
                            &field.value,
                            value_budget,
                            SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX,
                        );
                        compacted_any = true;
                        kept.push(crate::types::PayloadField {
                            label: field.label,
                            value: truncated_val,
                        });
                        break;
                    }
                }
                payload.fields = kept;
                if compacted_any {
                    payload.truncated = true;
                }
            }
            let stage1_json = serde_json::to_string(&BorrowedSnapshotMessage::Snapshot(&snapshot))?;
            if stage1_json.len() <= max_bytes {
                return Ok(stage1_json);
            }
        }
    }

    // Stage 2: Clear `payload.fields` and cap long `payload.preview` values while preserving
    // `payload.kind`. Mark `payload.truncated = true` only on cards actually modified.
    const MAX_COMPACTED_PREVIEW_BYTES: usize = 120;
    for (event, had_fields) in snapshot.pending.iter_mut().zip(&had_original_fields) {
        if let Some(payload) = event.payload.as_mut() {
            let mut compacted = *had_fields;
            payload.fields.clear();
            if let Some(preview) = payload.preview.as_mut() {
                if preview.len() > MAX_COMPACTED_PREVIEW_BYTES {
                    *preview = truncate_utf8_with_suffix(
                        preview,
                        MAX_COMPACTED_PREVIEW_BYTES,
                        SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX,
                    );
                    compacted = true;
                }
            }
            if compacted {
                payload.truncated = true;
            }
        }
    }
    let stage2_json = serde_json::to_string(&BorrowedSnapshotMessage::Snapshot(&snapshot))?;
    if stage2_json.len() <= max_bytes {
        return Ok(stage2_json);
    }

    // Stage 3: Minimal payload stub (`kind` + `truncated`, no `preview` or `fields`).
    for (event, had_fields) in snapshot.pending.iter_mut().zip(&had_original_fields) {
        if let Some(payload) = event.payload.as_mut() {
            let compacted = *had_fields || payload.preview.is_some();
            payload.preview = None;
            payload.fields.clear();
            if compacted {
                payload.truncated = true;
            }
        }
    }
    let stage3_json = serde_json::to_string(&BorrowedSnapshotMessage::Snapshot(&snapshot))?;
    if stage3_json.len() <= max_bytes {
        Ok(stage3_json)
    } else {
        Err(SyncSerializeError::FrameTooLarge {
            actual: stage3_json.len(),
            limit: max_bytes,
        })
    }
}
