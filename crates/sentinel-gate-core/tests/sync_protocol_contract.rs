//! Contract and concurrency tests for the `#422` Multi-Device State Sync Protocol (PR-A Server Core).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    ClientSyncMessage, DecisionKind, EventStatus, GateConfig, GateEvent, GateStore,
    PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel, ScanSummary,
    ServerSyncMessage, SignedDecisionRequest, SnapshotReason, SyncConfig, SyncError, SyncEventKind,
    SyncHandshake, SyncLog, HEADER_OLDEST_RETAINED_SEQ, HEADER_SYNC_EPOCH, HEADER_SYNC_SEQ,
};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

const RP_ID: &str = "sentinel.example.ts.net";
const ALICE: &str = "alice@example.ts.net";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sentinel-sync-422-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct TestKey {
    pair: EcdsaKeyPair,
    pub_x963_b64: String,
    rng: SystemRandom,
}

impl TestKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = B64.encode(pair.public_key().as_ref());
        Self {
            pair,
            pub_x963_b64,
            rng,
        }
    }

    fn sign_b64(&self, preimage: &[u8]) -> String {
        B64.encode(self.pair.sign(&self.rng, preimage).unwrap().as_ref())
    }
}

fn make_store() -> GateStore {
    GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate")
            .with_owner_identities([ALICE, "bob@example.ts.net"]),
    )
}

fn enroll_device(store: &GateStore, device_id: &str, key: &TestKey) {
    let now = OffsetDateTime::now_utc();
    let opts = store.issue_pairing_challenge(ALICE, now).unwrap();
    let preimage =
        canonical_pairing_preimage(RP_ID, ALICE, device_id, "key-1", &opts.challenge).unwrap();
    store
        .enroll_device(
            &PairingCompleteRequest {
                device_id: device_id.to_string(),
                key_id: "key-1".to_string(),
                public_key_x963_b64: key.pub_x963_b64.clone(),
                challenge: opts.challenge,
                challenge_signature_der_b64: key.sign_b64(preimage.as_bytes()),
                passkey_credential_id: None,
                apns_token: None,
                apns_environment: None,
                fcm_token: None,
                locale: None,
                simulated: false,
            },
            ALICE,
            now,
        )
        .unwrap();
}

fn sample_event(id: &str, expiry: OffsetDateTime) -> PublishEventInput {
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-a".to_string(),
        target: "github.com".to_string(),
        action: "create_issue".to_string(),
        title: format!("Issue {id}"),
        payload_ref: format!("ref:{id}"),
        reason: "testing sync protocol".to_string(),
        risk: RiskLevel::Orange,
        scan: ScanSummary::default(),
        expiry: format_rfc3339(expiry),
        visibility: None,
        raw_action: None,
        github_login: None,
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

fn make_decision(
    device_id: &str,
    key: &TestKey,
    event_id: &str,
    decision_id: &str,
    decision: DecisionKind,
    now: OffsetDateTime,
) -> SignedDecisionRequest {
    let signed_at = format_rfc3339(now);
    let preimage = canonical_decision_preimage(
        RP_ID,
        device_id,
        "key-1",
        decision_id,
        event_id,
        decision,
        &signed_at,
    )
    .unwrap();
    SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: device_id.to_string(),
        key_id: "key-1".to_string(),
        decision_id: decision_id.to_string(),
        event_id: event_id.to_string(),
        decision,
        signed_at,
        signature_der_b64: key.sign_b64(preimage.as_bytes()),
        owner_presence_verified: true,
        simulated: false,
    }
}

/// Helper: apply a `SyncEventEnvelope` or `SyncSnapshot` idempotently into a client-side projection.
fn apply_envelope(state: &mut BTreeMap<String, GateEvent>, ev: &GateEvent) {
    if ev.status == EventStatus::Pending {
        state.insert(ev.id.clone(), ev.clone());
    } else {
        state.remove(&ev.id);
    }
}

#[test]
fn sqlite_allocate_on_commit_is_strictly_monotonic_with_no_gaps_on_rollback() {
    let log: SyncLog<serde_json::Value> = SyncLog::in_memory(SyncConfig::default()).unwrap();
    let now = OffsetDateTime::now_utc();

    let e1 = log
        .append(
            "ev-1",
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": "ev-1"}),
            now,
        )
        .unwrap();
    assert_eq!(e1.seq, 1);

    // Rolled-back write must NOT consume seq 2.
    let err = log.append_with_check(
        "ev-rolled-back",
        SyncEventKind::Created,
        "pending",
        false,
        &serde_json::json!({"id": "ev-rolled-back"}),
        now,
        || Err(SyncError::CorruptData("simulated rollback".into())),
    );
    assert!(err.is_err());

    let e2 = log
        .append(
            "ev-2",
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": "ev-2"}),
            now,
        )
        .unwrap();
    assert_eq!(e2.seq, 2, "rolled-back write must not leave a seq gap");

    let replayed = log.replay_since(0).unwrap();
    let seqs: Vec<u64> = replayed.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![1, 2]);
    assert_eq!(replayed[0].event_id, "ev-1");
    assert_eq!(replayed[1].event_id, "ev-2");
}

#[test]
fn sqlite_stream_epoch_and_seq_persist_across_reopen() {
    let dir = TempDir::new("reopen");
    let db_path = dir.path.join("sync.sqlite");
    let now = OffsetDateTime::now_utc();

    let epoch_before;
    {
        let log: SyncLog<serde_json::Value> =
            SyncLog::open(&db_path, SyncConfig::default()).unwrap();
        let e1 = log
            .append(
                "ev-1",
                SyncEventKind::Created,
                "pending",
                false,
                &serde_json::json!({"id": "ev-1"}),
                now,
            )
            .unwrap();
        let e2 = log
            .append(
                "ev-2",
                SyncEventKind::Transition,
                "approved",
                true,
                &serde_json::json!({"id": "ev-2"}),
                now,
            )
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        epoch_before = log.meta().unwrap().epoch;
    }

    // Reopen the exact same SQLite file: epoch MUST match and seq MUST continue at 3.
    let reopened: SyncLog<serde_json::Value> =
        SyncLog::open(&db_path, SyncConfig::default()).unwrap();
    let meta = reopened.meta().unwrap();
    assert_eq!(
        meta.epoch, epoch_before,
        "stream_epoch must survive restart"
    );
    assert_eq!(meta.latest_seq, 2);

    let e3 = reopened
        .append(
            "ev-3",
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": "ev-3"}),
            now,
        )
        .unwrap();
    assert_eq!(e3.seq, 3);
    assert_eq!(e3.epoch, epoch_before);
}

#[test]
fn epoch_change_and_future_last_seen_seq_force_snapshot() {
    let log: SyncLog<serde_json::Value> = SyncLog::in_memory(SyncConfig::default()).unwrap();
    let now = OffsetDateTime::now_utc();
    let _ = log
        .append(
            "ev-1",
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": "ev-1", "status": "pending"}),
            now,
        )
        .unwrap();

    // Missing epoch with non-zero seq -> Snapshot (EpochMismatch).
    match log.handshake(None, 1).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.reason, SnapshotReason::EpochMismatch);
            assert_eq!(snapshot.snapshot_seq, 1);
            assert_eq!(snapshot.pending.len(), 1);
        }
        SyncHandshake::Replay { .. } => panic!("expected snapshot when epoch is missing"),
    }

    // Wrong epoch -> Snapshot (EpochMismatch).
    match log.handshake(Some("stale-epoch-id"), 1).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.reason, SnapshotReason::EpochMismatch);
            assert_eq!(snapshot.pending.len(), 1);
        }
        SyncHandshake::Replay { .. } => panic!("expected snapshot on epoch mismatch"),
    }

    // Rotating epoch forces snapshot even with previously valid epoch.
    let old_epoch = log.meta().unwrap().epoch;
    let new_epoch = log.rotate_epoch().unwrap();
    assert_ne!(old_epoch, new_epoch);
    match log.handshake(Some(&old_epoch), 1).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.epoch, new_epoch);
            assert_eq!(snapshot.reason, SnapshotReason::EpochMismatch);
        }
        SyncHandshake::Replay { .. } => panic!("expected snapshot after epoch rotation"),
    }

    // Client claiming last_seen_seq > committed seq -> Snapshot.
    match log.handshake(Some(&new_epoch), 999).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.reason, SnapshotReason::EpochMismatch);
            assert_eq!(snapshot.snapshot_seq, 1);
        }
        SyncHandshake::Replay { .. } => panic!("expected snapshot when last_seen_seq > latest_seq"),
    }
}

#[test]
fn gap_over_500_triggers_snapshot() {
    let log: SyncLog<serde_json::Value> = SyncLog::in_memory(SyncConfig::default()).unwrap();
    let now = OffsetDateTime::now_utc();
    let epoch = log.meta().unwrap().epoch;

    for i in 1..=502 {
        let id = format!("ev-{i}");
        log.append(
            &id,
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": id}),
            now,
        )
        .unwrap();
    }

    // Gap == 500 (latest=502, last_seen=2) -> Replay allowed.
    match log.handshake(Some(&epoch), 2).unwrap() {
        SyncHandshake::Replay {
            events, latest_seq, ..
        } => {
            assert_eq!(latest_seq, 502);
            assert_eq!(events.len(), 500);
        }
        SyncHandshake::Snapshot { .. } => panic!("gap == 500 should replay"),
    }

    // Gap == 501 (latest=502, last_seen=1) -> Snapshot (GapTooLarge).
    match log.handshake(Some(&epoch), 1).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.reason, SnapshotReason::GapTooLarge);
            assert_eq!(snapshot.snapshot_seq, 502);
            assert_eq!(snapshot.pending.len(), 502);
        }
        SyncHandshake::Replay { .. } => panic!("gap > 500 must trigger snapshot"),
    }
}

#[test]
fn retention_never_evicts_pending_and_respects_active_device_floor_with_stale_ttl() {
    let config = SyncConfig {
        snapshot_gap_threshold: 10_000,
        retention_age_secs: 7 * 24 * 60 * 60,
        retention_min_events: 2,
        device_stale_ttl_secs: 14 * 24 * 60 * 60,
        broadcast_capacity: 64,
    };
    let log: SyncLog<serde_json::Value> = SyncLog::in_memory(config).unwrap();
    let old = OffsetDateTime::now_utc() - Duration::days(30);
    let now = OffsetDateTime::now_utc();

    // Terminal events 1, 2, 3, 4 (all old).
    for i in 1..=4 {
        let id = format!("term-{i}");
        log.append(
            &id,
            SyncEventKind::Transition,
            "approved",
            true,
            &serde_json::json!({"id": id}),
            old,
        )
        .unwrap();
    }

    // Active device pinned at seq 1 blocks eviction of seq 2..4.
    log.record_device_ack("dev-active", 1, now).unwrap();
    let r1 = log.prune_retention(now).unwrap();
    assert_eq!(
        r1.events_evicted, 1,
        "only seq <= active floor (1) may be evicted"
    );
    assert_eq!(r1.oldest_retained_seq, 2);

    // Client with last_seen_seq=0 missed seq 1 -> Snapshot (BeforeRetentionFloor).
    let epoch = log.meta().unwrap().epoch;
    match log.handshake(Some(&epoch), 0).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            assert_eq!(snapshot.reason, SnapshotReason::BeforeRetentionFloor);
            assert_eq!(snapshot.oldest_retained_seq, 2);
        }
        SyncHandshake::Replay { .. } => panic!("expected snapshot before retention floor"),
    }

    // Dead device unseen for 30 days is pruned after 14d TTL so it cannot pin history forever.
    log.record_device_ack("dev-stale", 2, old).unwrap();
    let r2 = log.prune_retention(now + Duration::days(15)).unwrap();
    assert_eq!(r2.stale_devices_removed, 2, "both stale devices cleaned up");
    assert_eq!(
        r2.events_evicted, 1,
        "seq 2 now evictable while keeping min_events=2 (3,4)"
    );
    assert_eq!(r2.oldest_retained_seq, 3);

    // Pending event inserted before more terminal events must NEVER be evicted.
    let pending_env = log
        .append(
            "pending-forever",
            SyncEventKind::Created,
            "pending",
            false,
            &serde_json::json!({"id": "pending-forever"}),
            old,
        )
        .unwrap();
    for i in 5..=10 {
        let id = format!("term-{i}");
        log.append(
            &id,
            SyncEventKind::Transition,
            "denied",
            true,
            &serde_json::json!({"id": id}),
            old,
        )
        .unwrap();
    }
    let _ = log.prune_retention(now + Duration::days(16)).unwrap();
    let pending = log.pending_snapshot().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["id"], "pending-forever");
    let replayed = log.replay_since(pending_env.seq - 1).unwrap();
    assert!(replayed.iter().any(|e| e.event_id == "pending-forever"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_commits_broadcast_in_strict_ascending_seq_order() {
    let log: SyncLog<serde_json::Value> = SyncLog::in_memory(SyncConfig {
        broadcast_capacity: 1024,
        ..SyncConfig::default()
    })
    .unwrap();
    let rx1 = log.subscribe();
    let rx2 = log.subscribe();

    let tasks = 16usize;
    let per_task = 25usize;
    let total = tasks * per_task;

    let mut handles = Vec::new();
    for t in 0..tasks {
        let log_clone = log.clone();
        handles.push(tokio::spawn(async move {
            let now = OffsetDateTime::now_utc();
            for i in 0..per_task {
                let id = format!("t{t}-e{i}");
                log_clone
                    .append(
                        &id,
                        SyncEventKind::Created,
                        "pending",
                        false,
                        &serde_json::json!({"id": id}),
                        now,
                    )
                    .unwrap();
            }
        }));
    }

    let collect = |mut rx: tokio::sync::broadcast::Receiver<
        sentinel_gate_core::SyncBroadcastItem<serde_json::Value>,
    >| {
        tokio::spawn(async move {
            let mut seqs = Vec::with_capacity(total);
            for _ in 0..total {
                let item = rx.recv().await.expect("must not lag or close");
                seqs.push(item.envelope.seq);
            }
            seqs
        })
    };

    let c1 = collect(rx1);
    let c2 = collect(rx2);
    for h in handles {
        h.await.unwrap();
    }
    let expected: Vec<u64> = (1..=(total as u64)).collect();
    assert_eq!(
        c1.await.unwrap(),
        expected,
        "subscriber 1 must see strictly ascending seq"
    );
    assert_eq!(
        c2.await.unwrap(),
        expected,
        "subscriber 2 must see strictly ascending seq"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn atomic_handshake_snapshot_plus_live_subscribe_has_no_gaps_or_missed_events() {
    let log: Arc<SyncLog<serde_json::Value>> = Arc::new(
        SyncLog::in_memory(SyncConfig {
            broadcast_capacity: 2048,
            ..SyncConfig::default()
        })
        .unwrap(),
    );
    let total_writes = 400usize;
    let writer_log = Arc::clone(&log);
    let writer = tokio::spawn(async move {
        let now = OffsetDateTime::now_utc();
        for i in 1..=total_writes {
            let id = format!("ev-{i}");
            writer_log
                .append(
                    &id,
                    SyncEventKind::Created,
                    "pending",
                    false,
                    &serde_json::json!({"id": id, "n": i}),
                    now,
                )
                .unwrap();
            if i % 5 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });

    // Repeatedly handshake while the writer is actively committing.
    for _ in 0..25 {
        let hs = log.handshake(None, 0).unwrap();
        let (mut rx, snapshot_seq, mut seen_ids) = match hs {
            SyncHandshake::Snapshot { snapshot, rx } => {
                let ids: std::collections::BTreeSet<String> = snapshot
                    .pending
                    .iter()
                    .map(|v| v["id"].as_str().unwrap().to_string())
                    .collect();
                (rx, snapshot.snapshot_seq, ids)
            }
            SyncHandshake::Replay { .. } => panic!("None epoch at 0 must snapshot"),
        };

        let mut expected_next = snapshot_seq + 1;
        while expected_next <= total_writes as u64 {
            let item = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("timed out waiting for live envelope")
                .expect("broadcast must not lag");
            let env = item.envelope;
            if env.seq <= snapshot_seq {
                continue;
            }
            assert_eq!(
                env.seq, expected_next,
                "atomic snapshot({snapshot_seq})+subscribe must have zero gaps"
            );
            seen_ids.insert(env.event_id);
            expected_next += 1;
        }
        assert_eq!(seen_ids.len(), total_writes);
    }

    writer.await.unwrap();
}

#[test]
fn replay_and_snapshot_produce_identical_pending_state() {
    let store = make_store();
    let key = TestKey::generate();
    enroll_device(&store, "dev-1", &key);
    let now = OffsetDateTime::now_utc();
    let epoch = store.sync_epoch();

    // Mix of creates, metadata updates, approvals, denials, and expiries.
    store
        .publish_event_atomic(sample_event("e1", now + Duration::minutes(10)), now)
        .unwrap();
    store
        .publish_event_atomic(sample_event("e2", now + Duration::minutes(10)), now)
        .unwrap();
    store
        .publish_event_atomic(sample_event("e3", now + Duration::minutes(10)), now)
        .unwrap();
    store.update_event_display_metadata(
        "e2",
        Some("Updated title e2".to_string()),
        Some("private".to_string()),
        None,
    );
    store
        .submit_decision(
            &make_decision("dev-1", &key, "e1", "dec-1", DecisionKind::Approve, now),
            ALICE,
            now,
        )
        .unwrap();
    store
        .submit_decision(
            &make_decision("dev-1", &key, "e3", "dec-2", DecisionKind::Deny, now),
            ALICE,
            now,
        )
        .unwrap();
    store
        .publish_event_atomic(sample_event("e4", now + Duration::seconds(5)), now)
        .unwrap();
    let _ = store.sweep_expired_payloads_at(now + Duration::seconds(30));

    // Reconstruct via full replay from seq 0.
    let mut replay_state = BTreeMap::new();
    match store.sync_handshake(Some(&epoch), 0).unwrap() {
        SyncHandshake::Replay { events, .. } => {
            for env in events {
                apply_envelope(&mut replay_state, &env.payload);
            }
        }
        SyncHandshake::Snapshot { .. } => panic!("small log should replay"),
    }

    // Reconstruct via snapshot.
    let mut snapshot_state = BTreeMap::new();
    match store.sync_handshake(None, 0).unwrap() {
        SyncHandshake::Snapshot { snapshot, .. } => {
            for ev in snapshot.pending {
                snapshot_state.insert(ev.id.clone(), ev);
            }
        }
        SyncHandshake::Replay { .. } => panic!("None epoch should snapshot"),
    }

    assert_eq!(replay_state, snapshot_state);
    assert_eq!(snapshot_state.len(), 1);
    assert!(snapshot_state.contains_key("e2"));
    assert_eq!(snapshot_state["e2"].title, "Updated title e2");
}

#[tokio::test]
async fn cold_start_issue_420_boundary_sequence_delivers_transition_n_plus_1() {
    let store = make_store();
    let key_a = TestKey::generate();
    let key_b = TestKey::generate();
    enroll_device(&store, "pixel-4a", &key_a);
    enroll_device(&store, "pixel-10a", &key_b);
    let now = OffsetDateTime::now_utc();

    let app =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Publish pending event at seq N.
    let pub_ev = store
        .publish_event_atomic(sample_event("evt-420", now + Duration::minutes(10)), now)
        .unwrap();
    let seq_n = pub_ev.event.cursor;

    // 2. Device A (cold start) fetches pending via REST and observes epoch + seq N.
    let app_rest =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));
    let resp = app_rest
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/events?status=pending")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let epoch = resp
        .headers()
        .get(HEADER_SYNC_EPOCH)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let rest_seq: u64 = resp
        .headers()
        .get(HEADER_SYNC_SEQ)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(rest_seq, seq_n);
    assert!(resp.headers().contains_key(HEADER_OLDEST_RETAINED_SEQ));

    // 3. Device B approves evt-420 -> commits transition at seq N + 1.
    store
        .submit_decision(
            &make_decision(
                "pixel-10a",
                &key_b,
                "evt-420",
                "dec-420",
                DecisionKind::Approve,
                now,
            ),
            ALICE,
            now,
        )
        .unwrap();
    assert_eq!(store.latest_seq(), seq_n + 1);

    // 4. Device A connects WS with ?protocol=sync and sends Hello { epoch, last_seen_seq: N }.
    let url = format!("ws://{addr}/api/v1/events/stream?protocol=sync");
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");
    let hello = serde_json::to_string(&ClientSyncMessage::Hello {
        epoch: Some(epoch.clone()),
        last_seen_seq: seq_n,
    })
    .unwrap();
    ws.send(WsMessage::Text(hello.into())).await.unwrap();

    // 5. Device A MUST receive the Approved transition at seq N + 1 followed by ReplayComplete.
    let frame1 = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("timed out waiting for transition N+1")
        .unwrap()
        .unwrap();
    let msg1: ServerSyncMessage<GateEvent> =
        serde_json::from_str(&frame1.into_text().unwrap()).unwrap();
    match msg1 {
        ServerSyncMessage::Event(env) => {
            assert_eq!(env.epoch, epoch);
            assert_eq!(env.seq, seq_n + 1);
            assert_eq!(env.event_id, "evt-420");
            assert_eq!(env.kind, SyncEventKind::Transition);
            assert_eq!(env.payload.status, EventStatus::Approved);
        }
        other => panic!("expected Event transition N+1, got {other:?}"),
    }

    let frame2 = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("timed out waiting for ReplayComplete")
        .unwrap()
        .unwrap();
    let msg2: ServerSyncMessage<GateEvent> =
        serde_json::from_str(&frame2.into_text().unwrap()).unwrap();
    match msg2 {
        ServerSyncMessage::ReplayComplete {
            epoch: ep,
            latest_seq,
        } => {
            assert_eq!(ep, epoch);
            assert_eq!(latest_seq, seq_n + 1);
        }
        other => panic!("expected ReplayComplete, got {other:?}"),
    }

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_events_body_and_sync_headers_are_atomic_under_concurrent_writes() {
    let store = make_store();
    let key = Arc::new(TestKey::generate());
    enroll_device(&store, "dev-b4", &key);
    let expected_epoch = store.sync_epoch();

    let writer_store = store.clone();
    let writer_key = Arc::clone(&key);
    let writer = tokio::spawn(async move {
        let now = OffsetDateTime::now_utc();
        for i in 1..=80u64 {
            let id = format!("b4-ev-{i}");
            writer_store
                .publish_event_atomic(sample_event(&id, now + Duration::minutes(10)), now)
                .unwrap();
            if i % 2 == 0 {
                let dec_id = format!("b4-dec-{i}");
                writer_store
                    .submit_decision(
                        &make_decision(
                            "dev-b4",
                            &writer_key,
                            &id,
                            &dec_id,
                            DecisionKind::Approve,
                            now,
                        ),
                        ALICE,
                        now,
                    )
                    .unwrap();
            }
            tokio::task::yield_now().await;
        }
    });

    let mut last_seen_sync_seq = 0u64;
    for _ in 0..80 {
        let app = build_router(store.clone())
            .layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/events?status=pending")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let latest_cursor: u64 = resp
            .headers()
            .get(sentinel_gate_core::HEADER_LATEST_CURSOR)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let sync_seq: u64 = resp
            .headers()
            .get(HEADER_SYNC_SEQ)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let sync_epoch = resp
            .headers()
            .get(HEADER_SYNC_EPOCH)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let oldest_retained: u64 = resp
            .headers()
            .get(HEADER_OLDEST_RETAINED_SEQ)
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();

        assert_eq!(sync_epoch, expected_epoch);
        assert_eq!(
            latest_cursor, sync_seq,
            "HEADER_LATEST_CURSOR and HEADER_SYNC_SEQ must match atomically"
        );
        assert!(
            sync_seq >= last_seen_sync_seq,
            "sync_seq must be monotonically non-decreasing"
        );
        last_seen_sync_seq = sync_seq;
        assert_eq!(oldest_retained, 1);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let events: Vec<GateEvent> = serde_json::from_slice(&body).unwrap();
        for ev in &events {
            assert_eq!(ev.status, EventStatus::Pending);
            assert!(
                ev.cursor <= sync_seq,
                "returned event cursor {} exceeded atomic sync_seq {sync_seq}",
                ev.cursor
            );
        }
    }

    writer.await.unwrap();
}

fn enroll_device_for(store: &GateStore, identity: &str, device_id: &str, key: &TestKey) {
    let now = OffsetDateTime::now_utc();
    let opts = store.issue_pairing_challenge(identity, now).unwrap();
    let preimage =
        canonical_pairing_preimage(RP_ID, identity, device_id, "key-1", &opts.challenge).unwrap();
    store
        .enroll_device(
            &PairingCompleteRequest {
                device_id: device_id.to_string(),
                key_id: "key-1".to_string(),
                public_key_x963_b64: key.pub_x963_b64.clone(),
                challenge: opts.challenge,
                challenge_signature_der_b64: key.sign_b64(preimage.as_bytes()),
                passkey_credential_id: None,
                apns_token: None,
                apns_environment: None,
                fcm_token: None,
                locale: None,
                simulated: false,
            },
            identity,
            now,
        )
        .unwrap();
}

#[tokio::test]
async fn multi_identity_streams_are_strictly_contiguous_and_isolated() {
    const BOB: &str = "bob@example.ts.net";
    let store = make_store();
    let alice_key = TestKey::generate();
    let bob_key = TestKey::generate();
    enroll_device_for(&store, ALICE, "alice-dev", &alice_key);
    enroll_device_for(&store, BOB, "bob-dev", &bob_key);

    let now = OffsetDateTime::now_utc();
    let epoch = store.sync_epoch();

    // Start two live ?protocol=sync WS connections concurrently (one for Alice, one for Bob).
    let app_ws = build_router(store.clone()).layer(axum::middleware::from_fn(
        |mut req: axum::http::Request<Body>, next: axum::middleware::Next| async move {
            let who = req
                .headers()
                .get("x-test-peer")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(ALICE)
                .to_string();
            req.extensions_mut()
                .insert(PeerIdentity::new_verified_user(who, None));
            next.run(req).await
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app_ws).await.unwrap();
    });

    let connect_peer = |peer: &str| {
        let url = format!("ws://{addr}/api/v1/events/stream?protocol=sync");
        let peer = peer.to_string();
        async move {
            let req = http::Request::builder()
                .uri(url)
                .header("Host", addr.to_string())
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("x-test-peer", peer)
                .body(())
                .unwrap();
            let (mut ws, _) = connect_async(req).await.expect("ws connect");
            let hello = serde_json::to_string(&ClientSyncMessage::Hello {
                epoch: None,
                last_seen_seq: 0,
            })
            .unwrap();
            ws.send(WsMessage::Text(hello.into())).await.unwrap();
            // Consume initial Snapshot at seq 0.
            let frame = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let snap: ServerSyncMessage<GateEvent> =
                serde_json::from_str(&frame.into_text().unwrap()).unwrap();
            match snap {
                ServerSyncMessage::Snapshot(s) => {
                    assert_eq!(s.snapshot_seq, 0);
                    assert!(s.pending.is_empty());
                }
                other => panic!("expected initial Snapshot, got {other:?}"),
            }
            ws
        }
    };

    let mut ws_alice = connect_peer(ALICE).await;
    let mut ws_bob = connect_peer(BOB).await;

    // Interleave publishes and decisions across Alice and Bob.
    // Alice: a1 (seq 1), a2 (seq 2), approve a1 (seq 3).
    // Bob:   b1 (seq 1), b2 (seq 2), deny b1 (seq 3).
    store
        .publish_event_atomic_for_identity(
            ALICE,
            sample_event("a1", now + Duration::minutes(5)),
            now,
        )
        .unwrap();
    store
        .publish_event_atomic_for_identity(BOB, sample_event("b1", now + Duration::minutes(5)), now)
        .unwrap();
    store
        .publish_event_atomic_for_identity(
            ALICE,
            sample_event("a2", now + Duration::minutes(5)),
            now,
        )
        .unwrap();
    store
        .publish_event_atomic_for_identity(BOB, sample_event("b2", now + Duration::minutes(5)), now)
        .unwrap();
    store
        .submit_decision(
            &make_decision(
                "alice-dev",
                &alice_key,
                "a1",
                "dec-a1",
                DecisionKind::Approve,
                now,
            ),
            ALICE,
            now,
        )
        .unwrap();
    store
        .submit_decision(
            &make_decision("bob-dev", &bob_key, "b1", "dec-b1", DecisionKind::Deny, now),
            BOB,
            now,
        )
        .unwrap();

    // Cross-tenant decision attempt MUST fail with event_not_found.
    let cross_err = store
        .submit_decision(
            &make_decision(
                "bob-dev",
                &bob_key,
                "a2",
                "dec-cross",
                DecisionKind::Approve,
                now,
            ),
            BOB,
            now,
        )
        .unwrap_err();
    assert_eq!(cross_err.code, "event_not_found");

    // Verify Alice WS sees strictly contiguous seq 1, 2, 3 and ONLY Alice events (no Gap frames!).
    let mut alice_seen = Vec::new();
    for expected_seq in 1..=3u64 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), ws_alice.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let msg: ServerSyncMessage<GateEvent> =
            serde_json::from_str(&frame.into_text().unwrap()).unwrap();
        match msg {
            ServerSyncMessage::Event(env) => {
                assert_eq!(env.epoch, epoch);
                assert_eq!(env.seq, expected_seq);
                assert!(
                    env.event_id.starts_with('a'),
                    "leaked non-Alice event: {}",
                    env.event_id
                );
                alice_seen.push((env.seq, env.event_id, env.payload.status));
            }
            other => panic!("Alice expected Event seq {expected_seq}, got {other:?}"),
        }
    }
    assert_eq!(
        alice_seen,
        vec![
            (1, "a1".to_string(), EventStatus::Pending),
            (2, "a2".to_string(), EventStatus::Pending),
            (3, "a1".to_string(), EventStatus::Approved),
        ]
    );

    // Verify Bob WS sees strictly contiguous seq 1, 2, 3 and ONLY Bob events (no Gap frames!).
    let mut bob_seen = Vec::new();
    for expected_seq in 1..=3u64 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(2), ws_bob.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let msg: ServerSyncMessage<GateEvent> =
            serde_json::from_str(&frame.into_text().unwrap()).unwrap();
        match msg {
            ServerSyncMessage::Event(env) => {
                assert_eq!(env.epoch, epoch);
                assert_eq!(env.seq, expected_seq);
                assert!(
                    env.event_id.starts_with('b'),
                    "leaked non-Bob event: {}",
                    env.event_id
                );
                bob_seen.push((env.seq, env.event_id, env.payload.status));
            }
            other => panic!("Bob expected Event seq {expected_seq}, got {other:?}"),
        }
    }
    assert_eq!(
        bob_seen,
        vec![
            (1, "b1".to_string(), EventStatus::Pending),
            (2, "b2".to_string(), EventStatus::Pending),
            (3, "b1".to_string(), EventStatus::Denied),
        ]
    );

    // Verify REST GET /api/v1/events and /api/v1/events/{id} isolation + headers.
    let app_alice =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));
    let resp_a = app_alice
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/events?status=pending")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(
        resp_a
            .headers()
            .get(HEADER_SYNC_SEQ)
            .unwrap()
            .to_str()
            .unwrap(),
        "3"
    );
    assert_eq!(
        resp_a
            .headers()
            .get(sentinel_gate_core::HEADER_LATEST_CURSOR)
            .unwrap()
            .to_str()
            .unwrap(),
        "3"
    );
    let body_a: Vec<GateEvent> =
        serde_json::from_slice(&resp_a.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body_a.len(), 1);
    assert_eq!(body_a[0].id, "a2");
    assert_eq!(body_a[0].cursor, 2);

    // Bob cannot GET Alice's event a2 -> 404 event_not_found.
    let app_bob =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(BOB, None)));
    let resp_cross = app_bob
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/events/a2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross.status(), StatusCode::NOT_FOUND);

    // Verify per-identity retention isolation.
    let r_log: SyncLog<serde_json::Value> = SyncLog::in_memory(SyncConfig {
        snapshot_gap_threshold: 100,
        retention_age_secs: 7 * 24 * 60 * 60,
        retention_min_events: 1,
        device_stale_ttl_secs: 14 * 24 * 60 * 60,
        broadcast_capacity: 64,
    })
    .unwrap();
    let old = now - Duration::days(30);
    for i in 1..=3 {
        r_log
            .append_for_identity(
                BOB,
                &format!("b-term-{i}"),
                SyncEventKind::Transition,
                "approved",
                true,
                &serde_json::json!({"id": i}),
                old,
            )
            .unwrap();
    }
    r_log
        .append_for_identity(
            ALICE,
            "a-term-1",
            SyncEventKind::Transition,
            "approved",
            true,
            &serde_json::json!({"id": 1}),
            old,
        )
        .unwrap();
    let report = r_log.prune_retention(now).unwrap();
    assert_eq!(report.events_evicted, 2, "only Bob's excess rows evicted");
    assert_eq!(
        report.oldest_retained_seq, 0,
        "multi-identity aggregate report must not conflate independent per-identity seq floors"
    );
    assert_eq!(
        report.active_device_floor, None,
        "multi-identity aggregate report must not conflate independent per-identity device floors"
    );
    assert_eq!(report.per_identity[BOB].oldest_retained_seq, 3);
    assert_eq!(report.per_identity[BOB].events_evicted, 2);
    assert_eq!(report.per_identity[ALICE].oldest_retained_seq, 1);
    assert_eq!(report.per_identity[ALICE].events_evicted, 0);
    assert_eq!(r_log.meta_for_identity(BOB).unwrap().oldest_retained_seq, 3);
    assert_eq!(
        r_log.meta_for_identity(ALICE).unwrap().oldest_retained_seq,
        1
    );

    server.abort();
}

#[test]
fn sync_current_composite_primary_key_isolates_same_event_id_across_identities() {
    let cfg = SyncConfig {
        retention_min_events: 1,
        retention_age_secs: 60,
        ..SyncConfig::default()
    };
    let log = SyncLog::<serde_json::Value>::in_memory(cfg).unwrap();
    let now = OffsetDateTime::now_utc();
    let old = now - Duration::days(30);
    const ALICE: &str = "alice@example.ts.net";
    const BOB: &str = "bob@example.ts.net";

    // Both Alice and Bob have an event with the exact same `event_id`.
    log.append_for_identity(
        ALICE,
        "shared-evt-1",
        SyncEventKind::Created,
        "pending",
        false,
        &serde_json::json!({"owner": "alice", "id": "shared-evt-1"}),
        old,
    )
    .unwrap();
    log.append_for_identity(
        BOB,
        "shared-evt-1",
        SyncEventKind::Created,
        "pending",
        false,
        &serde_json::json!({"owner": "bob", "id": "shared-evt-1"}),
        old,
    )
    .unwrap();

    // Bob resolves his "shared-evt-1" to terminal approved and adds another terminal event.
    log.append_for_identity(
        BOB,
        "shared-evt-1",
        SyncEventKind::Transition,
        "approved",
        true,
        &serde_json::json!({"owner": "bob", "id": "shared-evt-1", "status": "approved"}),
        old,
    )
    .unwrap();
    log.append_for_identity(
        BOB,
        "bob-term-2",
        SyncEventKind::Transition,
        "approved",
        true,
        &serde_json::json!({"owner": "bob", "id": "bob-term-2", "status": "approved"}),
        old,
    )
    .unwrap();

    // Alice's pending snapshot MUST still contain her pending "shared-evt-1" (never overwritten).
    let alice_pending = log.pending_snapshot_for_identity(ALICE).unwrap();
    assert_eq!(alice_pending.len(), 1);
    assert_eq!(alice_pending[0]["owner"], "alice");

    // Bob has no pending events.
    let bob_pending = log.pending_snapshot_for_identity(BOB).unwrap();
    assert!(bob_pending.is_empty());

    // Retention pruning must join sync_current on (identity, event_id), so Bob's excess terminal
    // rows evict cleanly without touching or mis-joining Alice's pending row.
    let report = log.prune_retention(now).unwrap();
    assert_eq!(report.per_identity[BOB].events_evicted, 2);
    assert_eq!(report.per_identity[ALICE].events_evicted, 0);
    assert_eq!(log.pending_snapshot_for_identity(ALICE).unwrap().len(), 1);
}

#[test]
fn sync_current_migrates_legacy_single_column_pk_on_open() {
    let dir = TempDir::new("legacy_pk_migration");
    let db_path = dir.path.join("legacy_sync.sqlite");

    // Create a legacy DB using the old single-column `event_id TEXT PRIMARY KEY` schema.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE sync_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                stream_epoch TEXT NOT NULL,
                next_tx_seq INTEGER NOT NULL
            );
            INSERT INTO sync_meta (id, stream_epoch, next_tx_seq) VALUES (1, 'legacyepoch', 2);
            CREATE TABLE sync_identities (
                identity TEXT PRIMARY KEY,
                next_seq INTEGER NOT NULL,
                evicted_through_seq INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO sync_identities (identity, next_seq, evicted_through_seq)
                VALUES ('alice@example.ts.net', 2, 0);
            CREATE TABLE sync_events (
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
            CREATE TABLE sync_current (
                event_id TEXT PRIMARY KEY,
                identity TEXT NOT NULL,
                latest_seq INTEGER NOT NULL,
                status TEXT NOT NULL,
                is_terminal INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            INSERT INTO sync_current (event_id, identity, latest_seq, status, is_terminal, payload_json)
                VALUES ('evt-legacy-1', 'alice@example.ts.net', 1, 'pending', 0, '{\"owner\":\"alice\"}');
            CREATE TABLE sync_devices (
                identity TEXT NOT NULL,
                device_id TEXT NOT NULL,
                last_acked_seq INTEGER NOT NULL DEFAULT 0,
                last_seen_at INTEGER NOT NULL,
                PRIMARY KEY (identity, device_id)
            );",
        )
        .unwrap();
    }

    // Reopening via SyncLog::open must migrate sync_current to PRIMARY KEY (identity, event_id)
    // while preserving existing rows.
    let log = SyncLog::<serde_json::Value>::open(&db_path, SyncConfig::default()).unwrap();
    let now = OffsetDateTime::now_utc();
    log.append_for_identity(
        "bob@example.ts.net",
        "evt-legacy-1",
        SyncEventKind::Created,
        "pending",
        false,
        &serde_json::json!({"owner": "bob"}),
        now,
    )
    .unwrap();

    let alice_pending = log
        .pending_snapshot_for_identity("alice@example.ts.net")
        .unwrap();
    assert_eq!(alice_pending.len(), 1);
    assert_eq!(alice_pending[0]["owner"], "alice");

    let bob_pending = log
        .pending_snapshot_for_identity("bob@example.ts.net")
        .unwrap();
    assert_eq!(bob_pending.len(), 1);
    assert_eq!(bob_pending[0]["owner"], "bob");
}

#[test]
fn unscoped_publish_with_multiple_identities_does_not_leak_push_wakeups() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel")
            .with_owner_identities(["alice@example.ts.net", "bob@example.ts.net"]),
    );
    let now = OffsetDateTime::now_utc();
    let key_a = TestKey::generate();
    let key_b = TestKey::generate();
    const ALICE: &str = "alice@example.ts.net";
    const BOB: &str = "bob@example.ts.net";

    let enroll_peer = |identity: &str, device_id: &str, key_id: &str, key: &TestKey| {
        let opts = store.issue_pairing_challenge(identity, now).unwrap();
        let preimage =
            canonical_pairing_preimage(RP_ID, identity, device_id, key_id, &opts.challenge)
                .unwrap();
        store
            .enroll_device(
                &PairingCompleteRequest {
                    device_id: device_id.to_string(),
                    key_id: key_id.to_string(),
                    public_key_x963_b64: key.pub_x963_b64.clone(),
                    challenge: opts.challenge,
                    challenge_signature_der_b64: key.sign_b64(preimage.as_bytes()),
                    passkey_credential_id: None,
                    apns_token: None,
                    apns_environment: None,
                    fcm_token: None,
                    locale: None,
                    simulated: false,
                },
                identity,
                now,
            )
            .unwrap();
    };
    enroll_peer(ALICE, "dev-alice", "key-alice", &key_a);
    enroll_peer(BOB, "dev-bob", "key-bob", &key_b);

    // Unscoped publish with multiple identities falls back to DEFAULT_SYNC_IDENTITY and must
    // NOT send APNs/FCM wakeups to either tenant (fail-closed, zero cross-tenant push leak).
    let unscoped = store
        .publish_event_atomic(
            sample_event("evt-unscoped", now + Duration::minutes(5)),
            now,
        )
        .unwrap();
    assert!(unscoped.should_send_apns.is_empty());
    assert!(unscoped.should_send_fcm.is_empty());

    // Scoped publish targets ONLY Alice's device and never Bob's.
    let scoped = store
        .publish_event_atomic_for_identity(
            ALICE,
            sample_event("evt-alice-only", now + Duration::minutes(5)),
            now,
        )
        .unwrap();
    assert_eq!(scoped.should_send_apns.get("dev-alice"), Some(&true));
    assert!(!scoped.should_send_apns.contains_key("dev-bob"));
    assert_eq!(scoped.should_send_fcm.get("dev-alice"), Some(&true));
    assert!(!scoped.should_send_fcm.contains_key("dev-bob"));
}

#[test]
fn max_legal_snapshot_compacts_under_server_wire_cap_preserving_decision_critical_fields() {
    use sentinel_gate_core::{
        serialize_bounded_sync_message, DecodedPayload, PayloadField, SyncSnapshot,
        MAX_SYNC_SNAPSHOT_FRAME_BYTES, SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX,
    };

    const MAX_LEGAL_PENDING_CARDS: usize = 1_024;
    // Near-512 KiB detail payload per card (~256 KiB body -> ~262 MiB uncompacted snapshot across 1,024 cards).
    let huge_body = "A".repeat(256 * 1024);
    let now = OffsetDateTime::now_utc();
    let expiry = sentinel_gate_core::format_rfc3339(now + Duration::minutes(5));

    let pending: Vec<GateEvent> = (0..MAX_LEGAL_PENDING_CARDS)
        .map(|i| GateEvent {
            id: format!("evt-max-{i:04}"),
            cursor: (i as u64) + 1,
            caller: format!("agent-{i}@example.ts.net"),
            target: format!("openabdev/openab-sentinel#{}", 1000 + i),
            action: "POST /repos/openabdev/openab-sentinel/issues".to_string(),
            title: format!("Open issue #{i} on openab-sentinel"),
            payload_ref: format!("sha256:ref-{i:04}"),
            reason: format!("Automated security remediation #{i}"),
            risk: if i % 3 == 0 {
                RiskLevel::Red
            } else if i % 2 == 0 {
                RiskLevel::Orange
            } else {
                RiskLevel::None
            },
            scan: ScanSummary::default(),
            expiry: expiry.clone(),
            status: EventStatus::Pending,
            resolved_decision: None,
            resolved_decision_id: None,
            resolved_at: None,
            visibility: Some("private".to_string()),
            raw_action: Some("POST /repos/openabdev/openab-sentinel/issues".to_string()),
            github_login: Some("chaodu-agent".to_string()),
            payload: Some(DecodedPayload {
                kind: "issue_create".to_string(),
                preview: Some(format!("Issue preview #{i}")),
                fields: vec![PayloadField {
                    label: "Body".to_string(),
                    value: huge_body.clone(),
                }],
                truncated: false,
            }),
            autopilot_deadline_at: None,
            tier_source: Some("pattern: infra_tailnet_ip".to_string()),
        })
        .collect();

    let snapshot = SyncSnapshot {
        epoch: "ep-max-legal".to_string(),
        snapshot_seq: MAX_LEGAL_PENDING_CARDS as u64,
        oldest_retained_seq: 1,
        reason: SnapshotReason::Initial,
        pending: pending.clone(),
    };

    let json = serialize_bounded_sync_message(ServerSyncMessage::Snapshot(snapshot))
        .expect("bounded snapshot serialization must succeed");

    // 1. Wire size MUST stay strictly <= MAX_SYNC_SNAPSHOT_FRAME_BYTES (4 MiB), well under 8 MiB client cap.
    assert!(
        json.len() <= MAX_SYNC_SNAPSHOT_FRAME_BYTES,
        "serialized snapshot {} bytes exceeded MAX_SYNC_SNAPSHOT_FRAME_BYTES ({})",
        json.len(),
        MAX_SYNC_SNAPSHOT_FRAME_BYTES
    );

    // Deserialize back and verify all 1,024 cards and every decision-critical field are intact.
    let decoded: ServerSyncMessage<GateEvent> = serde_json::from_str(&json)
        .expect("compacted snapshot must be valid ServerSyncMessage JSON");
    let decoded_snapshot = match decoded {
        ServerSyncMessage::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(decoded_snapshot.epoch, "ep-max-legal");
    assert_eq!(
        decoded_snapshot.snapshot_seq,
        MAX_LEGAL_PENDING_CARDS as u64
    );
    assert_eq!(decoded_snapshot.pending.len(), MAX_LEGAL_PENDING_CARDS);

    for (orig, got) in pending.iter().zip(decoded_snapshot.pending.iter()) {
        // 2. Every decision-critical field must be 100% intact and untruncated.
        assert_eq!(got.id, orig.id);
        assert_eq!(got.cursor, orig.cursor);
        assert_eq!(got.caller, orig.caller);
        assert_eq!(got.target, orig.target);
        assert_eq!(got.action, orig.action);
        assert_eq!(got.title, orig.title);
        assert_eq!(got.payload_ref, orig.payload_ref);
        assert_eq!(got.reason, orig.reason);
        assert_eq!(got.risk, orig.risk);
        assert_eq!(got.scan, orig.scan);
        assert_eq!(got.expiry, orig.expiry);
        assert_eq!(got.status, orig.status);
        assert_eq!(got.visibility, orig.visibility);
        assert_eq!(got.raw_action, orig.raw_action);
        assert_eq!(got.github_login, orig.github_login);
        assert_eq!(got.autopilot_deadline_at, orig.autopilot_deadline_at);
        assert_eq!(got.tier_source, orig.tier_source);
        assert_eq!(
            got.tier_source.as_deref(),
            Some("pattern: infra_tailnet_ip")
        );

        // 3. Compacted cards MUST carry explicit truncation indicator.
        let payload = got
            .payload
            .as_ref()
            .expect("payload stub must remain present");
        assert!(
            payload.truncated,
            "compacted card {} must have payload.truncated == true",
            got.id
        );
        if let Some(first_field) = payload.fields.first() {
            assert!(
                first_field
                    .value
                    .ends_with(SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX),
                "truncated field value should end with compaction suffix"
            );
        }
    }
}

#[test]
fn normal_sized_snapshot_is_not_truncated_by_wire_cap() {
    use sentinel_gate_core::{
        serialize_bounded_sync_message, DecodedPayload, PayloadField, SyncSnapshot,
        MAX_SYNC_SNAPSHOT_FRAME_BYTES,
    };

    let now = OffsetDateTime::now_utc();
    let expiry = sentinel_gate_core::format_rfc3339(now + Duration::minutes(5));
    let evt = GateEvent {
        id: "evt-normal-1".to_string(),
        cursor: 1,
        caller: "agent@example.ts.net".to_string(),
        target: "openabdev/openab-sentinel#457".to_string(),
        action: "POST /repos/openabdev/openab-sentinel/issues/457/comments".to_string(),
        title: "Comment on PR #457".to_string(),
        payload_ref: "sha256:normal-1".to_string(),
        reason: "Routine status update".to_string(),
        risk: RiskLevel::None,
        scan: ScanSummary::default(),
        expiry,
        status: EventStatus::Pending,
        resolved_decision: None,
        resolved_decision_id: None,
        resolved_at: None,
        visibility: Some("private".to_string()),
        raw_action: Some("POST /repos/openabdev/openab-sentinel/issues/457/comments".to_string()),
        github_login: Some("chaodu-agent".to_string()),
        payload: Some(DecodedPayload {
            kind: "comment".to_string(),
            preview: Some("LGTM".to_string()),
            fields: vec![PayloadField {
                label: "Comment".to_string(),
                value: "Looks good to merge once CI is green.".to_string(),
            }],
            truncated: false,
        }),
        autopilot_deadline_at: None,
        tier_source: None,
    };

    let snapshot = SyncSnapshot {
        epoch: "ep-normal".to_string(),
        snapshot_seq: 1,
        oldest_retained_seq: 1,
        reason: SnapshotReason::Initial,
        pending: vec![evt.clone()],
    };

    let json = serialize_bounded_sync_message(ServerSyncMessage::Snapshot(snapshot))
        .expect("normal snapshot serialization must succeed");
    assert!(json.len() <= MAX_SYNC_SNAPSHOT_FRAME_BYTES);

    let decoded: ServerSyncMessage<GateEvent> = serde_json::from_str(&json).unwrap();
    let decoded_snapshot = match decoded {
        ServerSyncMessage::Snapshot(s) => s,
        other => panic!("expected Snapshot, got {other:?}"),
    };
    assert_eq!(decoded_snapshot.pending.len(), 1);
    let payload = decoded_snapshot.pending[0].payload.as_ref().unwrap();
    assert!(!payload.truncated, "normal snapshot must not set truncated");
    assert_eq!(payload.fields.len(), 1);
    assert_eq!(
        payload.fields[0].value,
        "Looks good to merge once CI is green."
    );
}

#[test]
fn post_stage3_oversized_critical_fields_snapshot_fails_closed() {
    use sentinel_gate_core::{
        serialize_bounded_sync_message_with_limit, DecodedPayload, PayloadField,
        SyncSerializeError, SyncSnapshot,
    };

    let now = OffsetDateTime::now_utc();
    let expiry = sentinel_gate_core::format_rfc3339(now + Duration::minutes(5));
    // Decision-critical `raw_action` is ~64 KiB per card and is NEVER truncated.
    // 10 cards => >640 KiB even after Stage 3 strips all display payloads.
    let huge_raw_action = "X".repeat(64 * 1024);
    let pending: Vec<GateEvent> = (0..10)
        .map(|i| GateEvent {
            id: format!("evt-crit-{i}"),
            cursor: (i as u64) + 1,
            caller: "agent@example.ts.net".to_string(),
            target: "openabdev/openab-sentinel#457".to_string(),
            action: "POST /repos/openabdev/openab-sentinel/issues".to_string(),
            title: format!("Critical card #{i}"),
            payload_ref: format!("sha256:crit-{i}"),
            reason: "Adversarial huge raw_action".to_string(),
            risk: RiskLevel::Red,
            scan: ScanSummary::default(),
            expiry: expiry.clone(),
            status: EventStatus::Pending,
            resolved_decision: None,
            resolved_decision_id: None,
            resolved_at: None,
            visibility: Some("private".to_string()),
            raw_action: Some(huge_raw_action.clone()),
            github_login: Some("chaodu-agent".to_string()),
            payload: Some(DecodedPayload {
                kind: "issue_create".to_string(),
                preview: Some("Preview".to_string()),
                fields: vec![PayloadField {
                    label: "Body".to_string(),
                    value: "detail".to_string(),
                }],
                truncated: false,
            }),
            autopilot_deadline_at: None,
            tier_source: Some("pattern: infra_tailnet_ip".to_string()),
        })
        .collect();

    let snapshot = SyncSnapshot {
        epoch: "ep-crit-fail-closed".to_string(),
        snapshot_seq: 10,
        oldest_retained_seq: 1,
        reason: SnapshotReason::Initial,
        pending,
    };

    // Limit 256 KiB < ~640 KiB of decision-critical fields: MUST return Err(FrameTooLarge)
    // fail-closed rather than emitting an oversized frame.
    let limit = 256 * 1024;
    let err =
        serialize_bounded_sync_message_with_limit(ServerSyncMessage::Snapshot(snapshot), limit)
            .expect_err("snapshot exceeding limit after Stage 3 must fail closed");

    match err {
        SyncSerializeError::FrameTooLarge {
            actual,
            limit: got_limit,
        } => {
            assert_eq!(got_limit, limit);
            assert!(
                actual > limit,
                "actual ({actual}) must be > limit ({limit})"
            );
        }
        other => panic!("expected SyncSerializeError::FrameTooLarge, got {other:?}"),
    }
}

#[test]
fn stage1_compaction_only_marks_actually_compacted_cards_as_truncated() {
    use sentinel_gate_core::{
        serialize_bounded_sync_message_with_limit, DecodedPayload, PayloadField, SyncSnapshot,
        SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX,
    };

    let now = OffsetDateTime::now_utc();
    let expiry = sentinel_gate_core::format_rfc3339(now + Duration::minutes(5));
    let make_card = |id: &str, cursor: u64, fields: Vec<PayloadField>| GateEvent {
        id: id.to_string(),
        cursor,
        caller: "agent@example.ts.net".to_string(),
        target: "openabdev/openab-sentinel#457".to_string(),
        action: "POST /repos/openabdev/openab-sentinel/issues".to_string(),
        title: format!("Card {id}"),
        payload_ref: format!("sha256:{id}"),
        reason: "Stage 1 selective truncation test".to_string(),
        risk: RiskLevel::None,
        scan: ScanSummary::default(),
        expiry: expiry.clone(),
        status: EventStatus::Pending,
        resolved_decision: None,
        resolved_decision_id: None,
        resolved_at: None,
        visibility: Some("private".to_string()),
        raw_action: None,
        github_login: None,
        payload: Some(DecodedPayload {
            kind: "comment".to_string(),
            preview: Some("Short preview".to_string()),
            fields,
            truncated: false,
        }),
        autopilot_deadline_at: None,
        tier_source: None,
    };

    // Card 0: no fields at all (must NOT be marked truncated).
    let card_no_fields = make_card("evt-empty", 1, vec![]);
    // Card 1: tiny field well within Stage 1 per-card budget (must NOT be marked truncated).
    let card_small_field = make_card(
        "evt-small",
        2,
        vec![PayloadField {
            label: "Note".to_string(),
            value: "tiny".to_string(),
        }],
    );
    // Card 2: huge field that forces Stage 1 compaction (MUST be marked truncated).
    let card_huge_field = make_card(
        "evt-huge",
        3,
        vec![PayloadField {
            label: "Body".to_string(),
            value: "Z".repeat(20_000),
        }],
    );

    let snapshot = SyncSnapshot {
        epoch: "ep-stage1-flag".to_string(),
        snapshot_seq: 3,
        oldest_retained_seq: 1,
        reason: SnapshotReason::Initial,
        pending: vec![card_no_fields, card_small_field, card_huge_field],
    };

    // 8 KiB cap: base overhead is ~2 KiB, leaving ~6 KiB -> ~1.5 KiB per card with fields in Stage 1.
    // Card 0 (no fields) and Card 1 ("tiny") are untouched; Card 2 (20 KiB) is truncated in Stage 1.
    let limit = 8 * 1024;
    let json =
        serialize_bounded_sync_message_with_limit(ServerSyncMessage::Snapshot(snapshot), limit)
            .expect("Stage 1 compaction should succeed");
    assert!(json.len() <= limit);

    let decoded: ServerSyncMessage<GateEvent> = serde_json::from_str(&json).unwrap();
    let ServerSyncMessage::Snapshot(got) = decoded else {
        panic!("expected Snapshot");
    };
    assert_eq!(got.pending.len(), 3);

    let p0 = got.pending[0].payload.as_ref().unwrap();
    assert!(
        !p0.truncated,
        "card with no fields must NOT be mislabeled truncated=true"
    );

    let p1 = got.pending[1].payload.as_ref().unwrap();
    assert!(
        !p1.truncated,
        "card whose fields fit untouched in Stage 1 budget must NOT be mislabeled truncated=true"
    );
    assert_eq!(p1.fields.len(), 1);
    assert_eq!(p1.fields[0].value, "tiny");

    let p2 = got.pending[2].payload.as_ref().unwrap();
    assert!(
        p2.truncated,
        "card whose field was compacted in Stage 1 MUST have truncated=true"
    );
    assert_eq!(p2.fields.len(), 1);
    assert!(p2.fields[0]
        .value
        .ends_with(SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX));
}

#[test]
fn bounded_snapshot_exact_limit_boundary_and_oversized_event_fail_closed() {
    use sentinel_gate_core::{
        serialize_bounded_sync_message_with_limit, DecodedPayload, PayloadField, SyncEventEnvelope,
        SyncSerializeError, SyncSnapshot,
    };

    let now = OffsetDateTime::now_utc();
    let expiry = sentinel_gate_core::format_rfc3339(now + Duration::minutes(5));
    let evt = GateEvent {
        id: "evt-boundary".to_string(),
        cursor: 1,
        caller: "agent@example.ts.net".to_string(),
        target: "openabdev/openab-sentinel#457".to_string(),
        action: "POST /repos/openabdev/openab-sentinel/issues".to_string(),
        title: "Boundary test".to_string(),
        payload_ref: "sha256:boundary".to_string(),
        reason: "Exact wire cap boundary".to_string(),
        risk: RiskLevel::None,
        scan: ScanSummary::default(),
        expiry,
        status: EventStatus::Pending,
        resolved_decision: None,
        resolved_decision_id: None,
        resolved_at: None,
        visibility: Some("private".to_string()),
        raw_action: None,
        github_login: None,
        payload: Some(DecodedPayload {
            kind: "comment".to_string(),
            preview: Some("Preview".to_string()),
            fields: vec![PayloadField {
                label: "Body".to_string(),
                value: "B".repeat(512),
            }],
            truncated: false,
        }),
        autopilot_deadline_at: None,
        tier_source: None,
    };

    let snapshot = SyncSnapshot {
        epoch: "ep-boundary".to_string(),
        snapshot_seq: 1,
        oldest_retained_seq: 1,
        reason: SnapshotReason::Initial,
        pending: vec![evt.clone()],
    };
    let uncompacted =
        serde_json::to_string(&ServerSyncMessage::Snapshot(snapshot.clone())).unwrap();
    let exact_len = uncompacted.len();

    // 1. Exact limit (== exact_len): accepted untouched, truncated == false.
    let at_limit = serialize_bounded_sync_message_with_limit(
        ServerSyncMessage::Snapshot(snapshot.clone()),
        exact_len,
    )
    .expect("exact limit snapshot must succeed");
    assert_eq!(at_limit.len(), exact_len);
    let ServerSyncMessage::Snapshot(decoded_at) =
        serde_json::from_str::<ServerSyncMessage<GateEvent>>(&at_limit).unwrap()
    else {
        panic!("expected Snapshot");
    };
    assert!(!decoded_at.pending[0].payload.as_ref().unwrap().truncated);

    // 2. Limit - 1 (exact_len - 1): triggers compaction and returns <= limit with truncated == true.
    let under_limit = serialize_bounded_sync_message_with_limit(
        ServerSyncMessage::Snapshot(snapshot),
        exact_len - 1,
    )
    .expect("limit - 1 snapshot must compact cleanly");
    assert!(under_limit.len() < exact_len);
    let ServerSyncMessage::Snapshot(decoded_under) =
        serde_json::from_str::<ServerSyncMessage<GateEvent>>(&under_limit).unwrap()
    else {
        panic!("expected Snapshot");
    };
    assert!(decoded_under.pending[0].payload.as_ref().unwrap().truncated);

    // 3. Non-snapshot Event exceeding limit fails closed with FrameTooLarge.
    let event_msg = ServerSyncMessage::Event(SyncEventEnvelope {
        epoch: "ep-boundary".to_string(),
        seq: 2,
        event_id: evt.id.clone(),
        kind: SyncEventKind::Created,
        payload: evt,
    });
    let event_len = serde_json::to_string(&event_msg).unwrap().len();
    let ok_evt = serialize_bounded_sync_message_with_limit(event_msg.clone(), event_len)
        .expect("exact limit Event must succeed");
    assert_eq!(ok_evt.len(), event_len);
    let err_evt = serialize_bounded_sync_message_with_limit(event_msg, event_len - 1)
        .expect_err("oversized Event must fail closed");
    assert!(matches!(
        err_evt,
        SyncSerializeError::FrameTooLarge { actual, limit }
            if actual == event_len && limit == event_len - 1
    ));
}
