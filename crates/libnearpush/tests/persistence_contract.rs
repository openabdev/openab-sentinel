use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http_body_util::BodyExt;
use libnearpush::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    DecisionKind, GateConfig, GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput,
    RiskLevel, ScanSummary, SignedDecisionRequest, DEVICE_STORE_SCHEMA_VERSION,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const RP_ID: &str = "sentinel.example.local";
const ALICE: &str = "alice@example.com";
const DEVICE_ID: &str = "dev_test_persist_1";
const KEY_ID: &str = "key_test_persist_1";
const APNS_TOKEN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const APNS_TOKEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FCM_TOKEN_A: &str = "fcm_tok_example_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FCM_TOKEN_B: &str = "fcm_tok_example_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "libnearpush-persist-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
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
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("generate pkcs8");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .expect("load keypair");
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
        Self {
            pair,
            pub_x963_b64,
            rng,
        }
    }

    fn sign_der_b64(&self, msg: &[u8]) -> String {
        let sig = self.pair.sign(&self.rng, msg).expect("sign");
        STANDARD.encode(sig.as_ref())
    }
}

struct EnrollParams<'a> {
    tailnet_id: &'a str,
    device_id: &'a str,
    key_id: &'a str,
    apns_token: Option<&'a str>,
    apns_env: Option<&'a str>,
    fcm_token: Option<&'a str>,
}

fn gate_config() -> GateConfig {
    GateConfig::new(RP_ID, "Sentinel Gate")
}

fn enroll(store: &GateStore, key: &TestKey, params: EnrollParams<'_>, now: OffsetDateTime) {
    let opts = store
        .issue_pairing_challenge(params.tailnet_id, now)
        .expect("issue pairing challenge");
    let preimage = canonical_pairing_preimage(
        RP_ID,
        params.tailnet_id,
        params.device_id,
        params.key_id,
        &opts.challenge,
    )
    .expect("pairing preimage");
    let req = PairingCompleteRequest {
        device_id: params.device_id.to_string(),
        key_id: params.key_id.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        apns_token: params.apns_token.map(str::to_string),
        apns_environment: params.apns_env.map(str::to_string),
        fcm_token: params.fcm_token.map(str::to_string),
        passkey_credential_id: None,
        simulated: false,
    };
    store
        .enroll_device(&req, params.tailnet_id, now)
        .expect("enroll device");
}

fn sample_event(id: &str, now: OffsetDateTime) -> PublishEventInput {
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-test".to_string(),
        target: "openabdev/example-repo".to_string(),
        action: "open_pr".to_string(),
        title: "Test event".to_string(),
        payload_ref: "sha256:0000".to_string(),
        reason: "needs review".to_string(),
        risk: RiskLevel::Orange,
        scan: ScanSummary {
            hits: BTreeMap::new(),
            escalated: false,
        },
        expiry: format_rfc3339(now + Duration::minutes(5)),
        visibility: None,
        raw_action: None,
        github_login: None,
    }
}

#[test]
fn paired_device_survives_restart_with_both_push_tokens_and_authenticates_decision() {
    let tmp = TempDir::new("pair-restart");
    let store_path = tmp.path.join("nested").join("state").join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    // First daemon instance: enroll device with BOTH APNs and FCM tokens and drop store.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("open new store");
        assert_eq!(store.persistence_path(), Some(store_path.as_path()));
        enroll(
            &store,
            &key,
            EnrollParams {
                tailnet_id: ALICE,
                device_id: DEVICE_ID,
                key_id: KEY_ID,
                apns_token: Some(APNS_TOKEN_A),
                apns_env: Some("production"),
                fcm_token: Some(FCM_TOKEN_A),
            },
            now,
        );
    }

    // Second daemon instance: reopen from disk.
    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");
    assert!(reopened.is_device_active(DEVICE_ID));
    assert_eq!(reopened.check_peer_feed_access(ALICE).unwrap(), DEVICE_ID);
    let profile = reopened.get_device(DEVICE_ID).expect("device loaded");
    assert_eq!(profile.tailnet_identity, ALICE);
    assert_eq!(profile.key_id, KEY_ID);
    assert_eq!(profile.public_key_x963_b64, key.pub_x963_b64);
    assert_eq!(profile.apns_token.as_deref(), Some(APNS_TOKEN_A));
    assert_eq!(profile.apns_environment.as_deref(), Some("production"));
    assert_eq!(profile.fcm_token.as_deref(), Some(FCM_TOKEN_A));
    assert!(!profile.revoked);

    // WebSocket presence guard succeeds after restart.
    let _ws = reopened
        .ws_connected_device(DEVICE_ID)
        .expect("ws guard after restart");
    assert!(reopened.is_device_online(DEVICE_ID));

    // Signed decision verified against reloaded public key succeeds.
    reopened
        .publish_event(sample_event("evt_after_restart", now), now)
        .expect("publish event");
    let signed_at = format_rfc3339(now);
    let preimage = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        "dec_after_restart",
        "evt_after_restart",
        DecisionKind::Approve,
        &signed_at,
    )
    .expect("decision preimage");
    let decision = SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        event_id: "evt_after_restart".to_string(),
        decision: DecisionKind::Approve,
        decision_id: "dec_after_restart".to_string(),
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        signed_at,
        signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        owner_presence_verified: false,
        simulated: false,
    };
    let outcome = reopened
        .submit_decision(&decision, ALICE, now)
        .expect("submit decision after restart");
    assert_eq!(outcome.decision, DecisionKind::Approve);

    // Verify versioned schema envelope explicitly persists both tokens and passkey_credentials.
    let raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&store_path).expect("read persisted file"))
            .expect("parse persisted json");
    assert_eq!(
        raw.get("schema_version").and_then(|v| v.as_u64()),
        Some(u64::from(DEVICE_STORE_SCHEMA_VERSION))
    );
    assert!(raw
        .get("passkey_credentials")
        .and_then(|v| v.as_object())
        .is_some());
    assert_eq!(
        raw["devices"][DEVICE_ID]["apns_token"].as_str(),
        Some(APNS_TOKEN_A)
    );
    assert_eq!(
        raw["devices"][DEVICE_ID]["fcm_token"].as_str(),
        Some(FCM_TOKEN_A)
    );
}

#[test]
fn apns_and_fcm_update_clear_and_invalidation_persist_across_restarts() {
    let tmp = TempDir::new("push-persist");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    // Enroll and update both APNs and FCM tokens.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("open store");
        enroll(
            &store,
            &key,
            EnrollParams {
                tailnet_id: ALICE,
                device_id: DEVICE_ID,
                key_id: KEY_ID,
                apns_token: None,
                apns_env: None,
                fcm_token: None,
            },
            now,
        );
        store
            .update_apns(
                DEVICE_ID,
                ALICE,
                APNS_TOKEN_A.to_string(),
                Some("sandbox".to_string()),
                now,
            )
            .expect("update apns");
        store
            .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_A.to_string(), now)
            .expect("update fcm");
    }

    // Verify updates persisted, then rotate and invalidate both.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("reopen after update");
        let profile = store.get_device(DEVICE_ID).expect("device present");
        assert_eq!(profile.apns_token.as_deref(), Some(APNS_TOKEN_A));
        assert_eq!(profile.apns_environment.as_deref(), Some("sandbox"));
        assert_eq!(profile.fcm_token.as_deref(), Some(FCM_TOKEN_A));

        store
            .update_apns(
                DEVICE_ID,
                ALICE,
                APNS_TOKEN_B.to_string(),
                Some("production".to_string()),
                now,
            )
            .expect("rotate apns");
        store
            .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_B.to_string(), now)
            .expect("rotate fcm");

        assert!(!store.invalidate_apns_token(DEVICE_ID, APNS_TOKEN_A, now));
        assert!(store.invalidate_apns_token(DEVICE_ID, APNS_TOKEN_B, now));
        assert!(!store.invalidate_fcm_token(DEVICE_ID, FCM_TOKEN_A, now));
        assert!(store.invalidate_fcm_token(DEVICE_ID, FCM_TOKEN_B, now));
    }

    // Verify invalidations persisted, then re-register and clear both.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("reopen after invalidate");
        let profile = store.get_device(DEVICE_ID).expect("device present");
        assert_eq!(profile.apns_token, None);
        assert_eq!(profile.fcm_token, None);

        store
            .update_apns(
                DEVICE_ID,
                ALICE,
                APNS_TOKEN_A.to_string(),
                Some("production".to_string()),
                now,
            )
            .expect("re-register apns");
        store
            .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_A.to_string(), now)
            .expect("re-register fcm");
        store.clear_apns(DEVICE_ID, ALICE, now).expect("clear apns");
        store.clear_fcm(DEVICE_ID, ALICE, now).expect("clear fcm");
    }

    // Verify clears persisted.
    let final_store = GateStore::open(gate_config(), &store_path).expect("reopen after clear");
    let profile = final_store.get_device(DEVICE_ID).expect("device present");
    assert_eq!(profile.apns_token, None);
    assert_eq!(profile.apns_environment, None);
    assert_eq!(profile.fcm_token, None);
}

#[test]
fn revoked_device_clears_tokens_and_stays_revoked_across_restart() {
    let tmp = TempDir::new("revoke-persist");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    {
        let store = GateStore::open(gate_config(), &store_path).expect("open store");
        enroll(
            &store,
            &key,
            EnrollParams {
                tailnet_id: ALICE,
                device_id: DEVICE_ID,
                key_id: KEY_ID,
                apns_token: Some(APNS_TOKEN_A),
                apns_env: Some("production"),
                fcm_token: Some(FCM_TOKEN_A),
            },
            now,
        );
        let revoked = store
            .revoke_device(DEVICE_ID, ALICE, now)
            .expect("revoke device");
        assert!(revoked.revoked);
        assert_eq!(revoked.apns_token, None);
        assert_eq!(revoked.apns_environment, None);
        assert_eq!(revoked.fcm_token, None);
        assert_eq!(revoked.passkey_credential_id, None);
    }

    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");
    assert!(!reopened.is_device_active(DEVICE_ID));
    let profile = reopened
        .get_device(DEVICE_ID)
        .expect("revoked record retained");
    assert!(profile.revoked);
    assert_eq!(profile.apns_token, None);
    assert_eq!(profile.apns_environment, None);
    assert_eq!(profile.fcm_token, None);
    assert_eq!(profile.passkey_credential_id, None);

    let feed_err = reopened
        .check_peer_feed_access(ALICE)
        .expect_err("revoked peer must be rejected");
    assert_eq!(feed_err.code, "device_revoked");

    let ws_err = reopened
        .ws_connected_device(DEVICE_ID)
        .err()
        .expect("revoked ws must be rejected");
    assert_eq!(ws_err.code, "device_revoked");

    // Re-enrolling same device_id must still fail with device_already_enrolled (never resurrected).
    let opts = reopened
        .issue_pairing_challenge(ALICE, now)
        .expect("challenge");
    let preimage =
        canonical_pairing_preimage(RP_ID, ALICE, DEVICE_ID, KEY_ID, &opts.challenge).unwrap();
    let req = PairingCompleteRequest {
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        apns_token: None,
        apns_environment: None,
        fcm_token: None,
        passkey_credential_id: None,
        simulated: false,
    };
    let enroll_err = reopened
        .enroll_device(&req, ALICE, now)
        .expect_err("revoked device_id cannot be silently overwritten");
    assert_eq!(enroll_err.code, "device_already_enrolled");
}

#[cfg(unix)]
#[test]
fn persisted_file_and_created_ancestor_dirs_are_restrictive_with_no_tmp_files() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("perms");
    let outer_dir = tmp.path.join("outer-state");
    let inner_dir = outer_dir.join("inner-state");
    let store_path = inner_dir.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    let store = GateStore::open(gate_config(), &store_path).expect("open store");
    enroll(
        &store,
        &key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: DEVICE_ID,
            key_id: KEY_ID,
            apns_token: None,
            apns_env: None,
            fcm_token: None,
        },
        now,
    );

    for (label, dir) in [("outer", &outer_dir), ("inner", &inner_dir)] {
        let dir_mode = fs::metadata(dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "{label} created parent dir must be 0700");
    }

    let file_mode = fs::metadata(&store_path)
        .expect("file metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600, "persisted device store file must be 0600");

    let entries: Vec<_> = fs::read_dir(&inner_dir)
        .expect("read dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries, vec!["devices.json".to_string()]);
}

#[test]
fn corrupt_missing_passkey_field_unknown_schema_and_invariant_violations_fail_safe() {
    let tmp = TempDir::new("corrupt");

    let cases: &[(&str, &[u8])] = &[
        ("corrupt.json", b"{ not valid json at all"),
        (
            "bad-schema.json",
            br#"{"schema_version":999,"devices":{},"passkey_credentials":{}}"#,
        ),
        (
            "missing-passkey-table.json",
            br#"{"schema_version":1,"devices":{}}"#,
        ),
        (
            "revoked-with-cred.json",
            br#"{
                "schema_version": 1,
                "devices": {
                    "dev_r": {
                        "device_id": "dev_r",
                        "tailnet_identity": "alice@example.com",
                        "key_id": "k1",
                        "public_key_x963_b64": "AAAA",
                        "passkey_credential_id": null,
                        "apns_token": null,
                        "apns_environment": null,
                        "fcm_token": null,
                        "enrolled_at": "2026-01-01T00:00:00Z",
                        "revoked": true
                    }
                },
                "passkey_credentials": {
                    "cred_1": {
                        "credential_id": "cred_1",
                        "device_id": "dev_r",
                        "tailnet_identity": "alice@example.com",
                        "public_key_x963_b64": "BBBB",
                        "sign_count": 1,
                        "registered_at": "2026-01-01T00:00:00Z"
                    }
                }
            }"#,
        ),
        (
            "revoked-with-token.json",
            br#"{
                "schema_version": 1,
                "devices": {
                    "dev_t": {
                        "device_id": "dev_t",
                        "tailnet_identity": "alice@example.com",
                        "key_id": "k1",
                        "public_key_x963_b64": "AAAA",
                        "passkey_credential_id": null,
                        "apns_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "apns_environment": null,
                        "fcm_token": null,
                        "enrolled_at": "2026-01-01T00:00:00Z",
                        "revoked": true
                    }
                },
                "passkey_credentials": {}
            }"#,
        ),
    ];

    for (name, contents) in cases {
        let path = tmp.path.join(name);
        fs::write(&path, contents).expect("write case file");
        let err = GateStore::open(gate_config(), &path)
            .err()
            .unwrap_or_else(|| panic!("{name} must return Err"));
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "{name} expected InvalidData"
        );
        assert_eq!(
            fs::read(&path).expect("read back case file"),
            *contents,
            "{name} must not be overwritten or wiped"
        );
    }
}

#[test]
fn open_fails_closed_when_store_path_is_a_directory() {
    let tmp = TempDir::new("dir-as-path");
    let err = GateStore::open(gate_config(), &tmp.path)
        .err()
        .expect("directory path must fail closed");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[tokio::test]
async fn write_failure_rolls_back_state_and_http_500_does_not_leak_io_error() {
    let tmp = TempDir::new("write-fail");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    let store = GateStore::open(gate_config(), &store_path).expect("open store");
    enroll(
        &store,
        &key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: DEVICE_ID,
            key_id: KEY_ID,
            apns_token: Some(APNS_TOKEN_A),
            apns_env: Some("production"),
            fcm_token: Some(FCM_TOKEN_A),
        },
        now,
    );

    // Replace the store file with a directory so subsequent atomic rename fails deterministically
    // even if tests run as root.
    fs::remove_file(&store_path).expect("remove store file");
    fs::create_dir(&store_path).expect("replace store file with directory");

    // In-memory state must remain unmutated on failed APNs/FCM invalidation and update.
    assert!(!store.invalidate_apns_token(DEVICE_ID, APNS_TOKEN_A, now));
    assert!(!store.invalidate_fcm_token(DEVICE_ID, FCM_TOKEN_A, now));
    let err = store
        .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_B.to_string(), now)
        .expect_err("update_fcm must fail when rename fails");
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err.message, "failed to persist device store");

    let profile = store.get_device(DEVICE_ID).expect("device still present");
    assert_eq!(profile.apns_token.as_deref(), Some(APNS_TOKEN_A));
    assert_eq!(profile.fcm_token.as_deref(), Some(FCM_TOKEN_A));
    assert!(!profile.revoked);

    // HTTP PATCH /api/v1/devices/{id}/apns must return 500 without leaking raw io::Error or path.
    let app = build_router(store.clone()).layer(Extension(PeerIdentity::new(ALICE, None)));
    let body = serde_json::to_vec(&json!({
        "apns_token": APNS_TOKEN_B,
        "apns_environment": "sandbox"
    }))
    .unwrap();
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let resp_text = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_text.contains("failed to persist device store"),
        "expected generic error message, got: {resp_text}"
    );
    assert!(
        !resp_text.contains("devices.json") && !resp_text.contains("directory"),
        "HTTP 500 must not leak filesystem path or raw io::Error: {resp_text}"
    );
}
