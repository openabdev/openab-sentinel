use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::webauthn::{rp_id_sha256, sha256_hex};
use sentinel_gate_core::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage,
    canonical_passkey_register_preimage, format_rfc3339, DecisionKind, GateConfig, GateStore,
    PairingCompleteRequest, PasskeyAuthCompleteRequest, PasskeyRegisterCompleteRequest,
    PeerIdentity, PublishEventInput, RiskLevel, ScanSummary, SignedDecisionRequest,
    DEVICE_STORE_SCHEMA_VERSION, MAX_DEVICES_PER_IDENTITY,
};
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
            "sentinel-gate-core-persist-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("set temp test dir mode 0700");
        }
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
    GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, "bob@example.com"])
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
        locale: None,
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
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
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
        locale: None,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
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
    let app =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));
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

#[test]
fn pairing_with_dangling_passkey_credential_id_reopens_and_scrubs_with_audit() {
    let tmp = TempDir::new("dangling-passkey");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    {
        let store = GateStore::open(gate_config(), &store_path).expect("open store");
        let opts = store
            .issue_pairing_challenge(ALICE, now)
            .expect("issue challenge");
        let preimage = canonical_pairing_preimage(RP_ID, ALICE, DEVICE_ID, KEY_ID, &opts.challenge)
            .expect("pairing preimage");
        let req = PairingCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            public_key_x963_b64: key.pub_x963_b64.clone(),
            challenge: opts.challenge,
            challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
            apns_token: Some(APNS_TOKEN_A.to_string()),
            apns_environment: Some("production".to_string()),
            fcm_token: Some(FCM_TOKEN_A.to_string()),
            passkey_credential_id: Some("cred_not_registered_yet".to_string()),
            locale: None,
            simulated: false,
        };
        store
            .enroll_device(&req, ALICE, now)
            .expect("enroll with dangling passkey_credential_id");
    }

    // Reopen must NOT brick the store; dangling reference is scrubbed and audited.
    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");
    assert!(reopened.is_device_active(DEVICE_ID));
    assert_eq!(reopened.check_peer_feed_access(ALICE).unwrap(), DEVICE_ID);
    let profile = reopened.get_device(DEVICE_ID).expect("device loaded");
    assert_eq!(profile.passkey_credential_id, None);
    assert_eq!(profile.apns_token.as_deref(), Some(APNS_TOKEN_A));
    assert_eq!(profile.fcm_token.as_deref(), Some(FCM_TOKEN_A));
    assert!(
        reopened.audit_log().iter().any(|entry| {
            entry.kind == "store_load_scrub"
                && entry.device_id.as_deref() == Some(DEVICE_ID)
                && entry.reason.as_deref() == Some("dangling_passkey_credential_id")
        }),
        "expected store_load_scrub audit record"
    );
}

#[test]
fn missing_option_key_in_v1_device_record_fails_closed() {
    let tmp = TempDir::new("missing-opt-key");
    let cases: &[(&str, &[u8])] = &[
        (
            "missing-apns-token.json",
            br#"{
                "schema_version": 1,
                "devices": {
                    "dev_m": {
                        "device_id": "dev_m",
                        "tailnet_identity": "alice@example.com",
                        "key_id": "k1",
                        "public_key_x963_b64": "AAAA",
                        "passkey_credential_id": null,
                        "apns_environment": null,
                        "fcm_token": null,
                        "enrolled_at": "2026-01-01T00:00:00Z",
                        "revoked": false
                    }
                },
                "passkey_credentials": {}
            }"#,
        ),
        (
            "missing-fcm-token.json",
            br#"{
                "schema_version": 1,
                "devices": {
                    "dev_m": {
                        "device_id": "dev_m",
                        "tailnet_identity": "alice@example.com",
                        "key_id": "k1",
                        "public_key_x963_b64": "AAAA",
                        "passkey_credential_id": null,
                        "apns_token": null,
                        "apns_environment": null,
                        "enrolled_at": "2026-01-01T00:00:00Z",
                        "revoked": false
                    }
                },
                "passkey_credentials": {}
            }"#,
        ),
        (
            "missing-passkey-id.json",
            br#"{
                "schema_version": 1,
                "devices": {
                    "dev_m": {
                        "device_id": "dev_m",
                        "tailnet_identity": "alice@example.com",
                        "key_id": "k1",
                        "public_key_x963_b64": "AAAA",
                        "apns_token": null,
                        "apns_environment": null,
                        "fcm_token": null,
                        "enrolled_at": "2026-01-01T00:00:00Z",
                        "revoked": false
                    }
                },
                "passkey_credentials": {}
            }"#,
        ),
    ];

    for (name, contents) in cases {
        let path = tmp.path.join(name);
        fs::write(&path, contents).expect("write case file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        }
        let err = GateStore::open(gate_config(), &path)
            .err()
            .unwrap_or_else(|| panic!("{name} must fail closed"));
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{name}");
    }
}

#[test]
fn open_rejects_empty_and_trailing_slash_paths() {
    for bad in ["", "   ", "/tmp/some-dir/", "/"] {
        let err = GateStore::open(gate_config(), bad)
            .err()
            .unwrap_or_else(|| panic!("path '{bad}' must fail closed"));
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "path={bad:?}");
    }
}

#[cfg(unix)]
#[test]
fn open_rejects_permissive_existing_file_and_parent_permissions() {
    use std::os::unix::fs::PermissionsExt;

    // Permissive file mode (0644) must be rejected when not running with bypassed checks.
    let tmp = TempDir::new("permissive-file");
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
                apns_token: None,
                apns_env: None,
                fcm_token: None,
            },
            now,
        );
    }
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let err = GateStore::open(gate_config(), &store_path)
        .err()
        .expect("0644 store file must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // Group/world-writable parent directory must be rejected.
    let bad_dir_tmp = TempDir::new("permissive-dir");
    let bad_store_path = bad_dir_tmp.path.join("devices.json");
    fs::set_permissions(&bad_dir_tmp.path, fs::Permissions::from_mode(0o775)).expect("chmod 0775");
    let err = GateStore::open(gate_config(), &bad_store_path)
        .err()
        .expect("0775 parent dir must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

fn cbor_uint(out: &mut Vec<u8>, major: u8, n: u64) {
    let prefix = major << 5;
    if n < 24 {
        out.push(prefix | (n as u8));
    } else if n <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(n as u8);
    } else if n <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn cbor_neg(out: &mut Vec<u8>, val: i64) {
    cbor_uint(out, 1, (-1 - val) as u64);
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_uint(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_uint(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn build_cose_es256_key(x963: &[u8; 65]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_uint(&mut out, 5, 5);
    cbor_uint(&mut out, 0, 1);
    cbor_uint(&mut out, 0, 2);
    cbor_uint(&mut out, 0, 3);
    cbor_neg(&mut out, -7);
    cbor_neg(&mut out, -1);
    cbor_uint(&mut out, 0, 1);
    cbor_neg(&mut out, -2);
    cbor_bytes(&mut out, &x963[1..33]);
    cbor_neg(&mut out, -3);
    cbor_bytes(&mut out, &x963[33..65]);
    out
}

fn build_attestation_object_b64(
    rp_id: &str,
    sign_count: u32,
    cred_id: &[u8],
    x963: &[u8; 65],
) -> String {
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_sha256(rp_id));
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&build_cose_es256_key(x963));

    let mut att = Vec::new();
    cbor_uint(&mut att, 5, 3);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
    cbor_text(&mut att, "attStmt");
    cbor_uint(&mut att, 5, 0);
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &auth_data);
    URL_SAFE_NO_PAD.encode(att)
}

fn build_client_data_b64(kind: &str, challenge: &str, origin: &str) -> (String, Vec<u8>) {
    let raw = serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
    }))
    .unwrap();
    (URL_SAFE_NO_PAD.encode(&raw), raw)
}

#[test]
fn passkey_registration_persists_and_revocation_clears_across_restart() {
    let tmp = TempDir::new("passkey-persist");
    let store_path = tmp.path.join("devices.json");
    let dev_key = TestKey::generate();
    let passkey = TestKey::generate();
    let passkey_x963: [u8; 65] = passkey.pair.public_key().as_ref().try_into().unwrap();
    let cred_id_raw = b"test-passkey-cred-1";
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id_raw);
    let origin = format!("https://{RP_ID}");
    let now = OffsetDateTime::now_utc();

    // Enroll device and register Passkey credential.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("open store");
        enroll(
            &store,
            &dev_key,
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
        let reg_opts = store
            .issue_passkey_register_options(DEVICE_ID, ALICE, now)
            .expect("reg options");
        let (client_data_b64, _) =
            build_client_data_b64("webauthn.create", &reg_opts.challenge, &origin);
        let att_b64 = build_attestation_object_b64(RP_ID, 1, cred_id_raw, &passkey_x963);
        let att_bytes = URL_SAFE_NO_PAD.decode(&att_b64).unwrap();
        let att_sha = sha256_hex(&att_bytes);
        let pop_preimage = canonical_passkey_register_preimage(
            RP_ID,
            ALICE,
            DEVICE_ID,
            KEY_ID,
            &reg_opts.challenge,
            &att_sha,
        )
        .unwrap();
        let reg_req = PasskeyRegisterCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            challenge: reg_opts.challenge,
            client_data_json_b64: client_data_b64,
            attestation_object_b64: att_b64,
            device_signature_der_b64: dev_key.sign_der_b64(pop_preimage.as_bytes()),
        };
        store
            .complete_passkey_registration(&reg_req, ALICE, now)
            .expect("complete passkey registration");
    }

    // Reopen: credential is present and usable for assertion, advancing sign_count.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("reopen with passkey");
        let cred = store
            .get_passkey_credential(&cred_id_b64)
            .expect("credential loaded after restart");
        assert_eq!(cred.device_id, DEVICE_ID);
        assert_eq!(cred.sign_count, 1);

        let auth_opts = store
            .issue_passkey_auth_options(DEVICE_ID, ALICE, now)
            .expect("auth options");
        let (client_data_b64, client_data_raw) =
            build_client_data_b64("webauthn.get", &auth_opts.challenge, &origin);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_sha256(RP_ID));
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let cd_hash = digest(&SHA256, &client_data_raw);
        let mut sig_msg = Vec::with_capacity(auth_data.len() + 32);
        sig_msg.extend_from_slice(&auth_data);
        sig_msg.extend_from_slice(cd_hash.as_ref());
        let sig_b64 = URL_SAFE_NO_PAD.encode(passkey.pair.sign(&passkey.rng, &sig_msg).unwrap());

        let auth_req = PasskeyAuthCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            challenge: auth_opts.challenge,
            credential_id: cred_id_b64.clone(),
            client_data_json_b64: client_data_b64,
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
            signature_b64: sig_b64,
        };
        let session = store
            .complete_passkey_auth(&auth_req, ALICE, now)
            .expect("passkey auth succeeds after restart");
        assert_eq!(session.device_id, DEVICE_ID);
    }

    // Reopen again: updated sign_count persisted; now revoke device.
    {
        let store = GateStore::open(gate_config(), &store_path).expect("reopen after auth");
        let cred = store
            .get_passkey_credential(&cred_id_b64)
            .expect("credential still present");
        assert_eq!(cred.sign_count, 2);
        store
            .revoke_device(DEVICE_ID, ALICE, now)
            .expect("revoke device");
    }

    // Reopen after revoke: credential must be gone and device revoked.
    let final_store = GateStore::open(gate_config(), &store_path).expect("reopen after revoke");
    assert!(final_store.get_passkey_credential(&cred_id_b64).is_none());
    let profile = final_store.get_device(DEVICE_ID).expect("revoked device");
    assert!(profile.revoked);
    assert_eq!(profile.passkey_credential_id, None);
}

#[test]
fn open_cleans_only_matching_stale_tmp_files() {
    let tmp = TempDir::new("stale-tmp");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    // Seed a valid persisted store so reopen exercises the existing-store load + permission path.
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
    }

    // (a) Stale temp file matching this store's exact `.{file_name}.{pid}.{seq}.tmp` pattern.
    let matching_stale = tmp.path.join(".devices.json.4242.7.tmp");
    // (b) Unrelated `.tmp` file (different store name / non-matching pattern).
    let unrelated_tmp = tmp.path.join(".other.json.4242.7.tmp");
    let non_numeric_tmp = tmp.path.join(".devices.json.notapid.7.tmp");
    // (c) Unrelated regular file in the same directory.
    let unrelated_file = tmp.path.join("keep-me.txt");

    for f in [
        &matching_stale,
        &unrelated_tmp,
        &non_numeric_tmp,
        &unrelated_file,
    ] {
        fs::write(f, b"data").expect("write fixture file");
    }

    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");
    assert!(reopened.is_device_active(DEVICE_ID));

    assert!(
        !matching_stale.exists(),
        "matching stale tmp file must be removed on open()"
    );
    assert!(
        unrelated_tmp.exists(),
        "unrelated .tmp file must remain intact"
    );
    assert!(
        non_numeric_tmp.exists(),
        "non-matching .tmp file must remain intact"
    );
    assert!(
        unrelated_file.exists(),
        "unrelated regular file must remain intact"
    );
}

#[test]
fn multiple_devices_per_identity_enroll_push_fanout_and_persist_across_restart() {
    let tmp = TempDir::new("multidev");
    let store_path = tmp.path.join("devices.json");
    let now = OffsetDateTime::now_utc();
    let android_id = "dev_android_1";
    let ios_id = "dev_ios_1";
    let android_key = TestKey::generate();
    let ios_key = TestKey::generate();

    let store = GateStore::open(gate_config(), &store_path).expect("open store");
    // Enroll Android device (FCM) for ALICE.
    enroll(
        &store,
        &android_key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: android_id,
            key_id: "key_android_1",
            apns_token: None,
            apns_env: None,
            fcm_token: Some(FCM_TOKEN_A),
        },
        now,
    );
    // Enroll iOS device (APNs) for the SAME tailnet identity without 409 conflict.
    enroll(
        &store,
        &ios_key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: ios_id,
            key_id: "key_ios_1",
            apns_token: Some(APNS_TOKEN_A),
            apns_env: Some("production"),
            fcm_token: None,
        },
        now,
    );

    // Duplicate device_id must still be rejected with 409 device_already_enrolled.
    let dup_opts = store
        .issue_pairing_challenge(ALICE, now)
        .expect("issue dup challenge");
    let dup_key = TestKey::generate();
    let dup_preimage =
        canonical_pairing_preimage(RP_ID, ALICE, android_id, "key_dup_1", &dup_opts.challenge)
            .expect("dup preimage");
    let dup_req = PairingCompleteRequest {
        device_id: android_id.to_string(),
        key_id: "key_dup_1".to_string(),
        public_key_x963_b64: dup_key.pub_x963_b64.clone(),
        challenge: dup_opts.challenge,
        challenge_signature_der_b64: dup_key.sign_der_b64(dup_preimage.as_bytes()),
        apns_token: None,
        apns_environment: None,
        fcm_token: None,
        passkey_credential_id: None,
        locale: None,
        simulated: false,
    };
    let dup_err = store
        .enroll_device(&dup_req, ALICE, now)
        .expect_err("duplicate device_id must be rejected");
    assert_eq!(dup_err.code, "device_already_enrolled");

    // Reopen persisted store and confirm both devices stay active with their respective push tokens.
    drop(store);
    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");
    assert!(reopened.is_device_active(android_id));
    assert!(reopened.is_device_active(ios_id));
    let android = reopened.get_device(android_id).expect("android device");
    let ios = reopened.get_device(ios_id).expect("ios device");
    assert_eq!(android.tailnet_identity, ALICE);
    assert_eq!(ios.tailnet_identity, ALICE);
    assert_eq!(android.fcm_token.as_deref(), Some(FCM_TOKEN_A));
    assert_eq!(ios.apns_token.as_deref(), Some(APNS_TOKEN_A));

    // Publishing an event must mark both offline devices eligible for push fanout.
    let published = reopened
        .publish_event_atomic(sample_event("evt_multidev_1", now), now)
        .expect("publish event");
    assert_eq!(published.should_send_fcm.get(android_id), Some(&true));
    assert_eq!(published.should_send_apns.get(ios_id), Some(&true));
    assert_eq!(published.should_send_fcm.get(ios_id), Some(&true));
    assert_eq!(published.should_send_apns.get(android_id), Some(&true));

    // Cross-device revocation of one device leaves the sibling device active.
    reopened
        .revoke_device(ios_id, ALICE, now)
        .expect("revoke ios device");
    assert!(!reopened.is_device_active(ios_id));
    assert!(reopened.is_device_active(android_id));
    assert!(reopened.check_peer_feed_access(ALICE).is_ok());
}

#[test]
fn dual_device_first_response_wins_audit_and_online_offline_fanout() {
    let tmp = TempDir::new("multidev_decisions");
    let store_path = tmp.path.join("devices.json");
    let now = OffsetDateTime::now_utc();
    let android_id = "dev_android_dec";
    let ios_id = "dev_ios_dec";
    let android_key = TestKey::generate();
    let ios_key = TestKey::generate();

    let store = GateStore::open(gate_config(), &store_path).expect("open store");
    enroll(
        &store,
        &android_key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: android_id,
            key_id: "key_android_dec",
            apns_token: None,
            apns_env: None,
            fcm_token: Some(FCM_TOKEN_A),
        },
        now,
    );
    enroll(
        &store,
        &ios_key,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: ios_id,
            key_id: "key_ios_dec",
            apns_token: Some(APNS_TOKEN_A),
            apns_env: Some("production"),
            fcm_token: None,
        },
        now,
    );

    // With require_passkey_session == false, no-session fallback deterministically picks the
    // first sorted active device id.
    let (fallback_dev, fallback_sess) = store
        .check_peer_feed_access_with_session(ALICE, None, now)
        .expect("relaxed multi-device fallback should succeed when require_passkey_session=false");
    assert_eq!(fallback_dev, ios_id.min(android_id));
    assert!(fallback_sess.is_none());

    // 1-online (Android WS connected) / 1-offline (iOS disconnected) fan-out.
    let mut ws_rx = store.subscribe();
    let _android_ws = store
        .ws_connected_device(android_id)
        .expect("connect android ws");
    let published = store
        .publish_event_atomic(sample_event("evt_fanout_1", now), now)
        .expect("publish event");
    assert_eq!(
        published.should_send_fcm.get(android_id),
        Some(&true),
        "online android must still receive FCM wakeup (client deduplicates)"
    );
    assert_eq!(
        published.should_send_apns.get(ios_id),
        Some(&true),
        "offline ios must receive APNs wakeup"
    );
    assert_eq!(
        published.should_send_fcm.get(ios_id),
        Some(&true),
        "offline ios marked eligible for push map"
    );
    assert_eq!(
        published.should_send_apns.get(android_id),
        Some(&true),
        "online android marked eligible for push map"
    );
    let ws_ev = ws_rx.try_recv().expect("online ws receives pending event");
    assert_eq!(ws_ev.id, "evt_fanout_1");
    assert_eq!(ws_ev.status, sentinel_gate_core::EventStatus::Pending);

    // Device A (Android) approves first -> succeeds, clears payload, broadcasts Approved.
    let signed_at = format_rfc3339(now);
    let preimage_a = canonical_decision_preimage(
        RP_ID,
        android_id,
        "key_android_dec",
        "dec_android_1",
        "evt_fanout_1",
        DecisionKind::Approve,
        &signed_at,
    )
    .expect("android decision preimage");
    let req_a = SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: android_id.to_string(),
        key_id: "key_android_dec".to_string(),
        decision_id: "dec_android_1".to_string(),
        event_id: "evt_fanout_1".to_string(),
        decision: DecisionKind::Approve,
        signed_at: signed_at.clone(),
        signature_der_b64: android_key.sign_der_b64(preimage_a.as_bytes()),
        owner_presence_verified: true,
        simulated: false,
    };
    let outcome_a = store
        .submit_decision(&req_a, ALICE, now)
        .expect("android approve succeeds");
    assert_eq!(outcome_a.status, sentinel_gate_core::EventStatus::Approved);

    let ws_resolved = ws_rx
        .try_recv()
        .expect("ws receives resolved event broadcast");
    assert_eq!(ws_resolved.id, "evt_fanout_1");
    assert_eq!(
        ws_resolved.status,
        sentinel_gate_core::EventStatus::Approved
    );
    assert!(ws_resolved.payload.is_none());

    // Persisted/stored event payload is cleared immediately after finalization.
    let stored = store.get_event("evt_fanout_1", now).expect("get event");
    assert_eq!(stored.status, sentinel_gate_core::EventStatus::Approved);
    assert!(stored.payload.is_none());

    // Device B (iOS) tries to deny -> 409 already_resolved, state unchanged.
    let preimage_b = canonical_decision_preimage(
        RP_ID,
        ios_id,
        "key_ios_dec",
        "dec_ios_1",
        "evt_fanout_1",
        DecisionKind::Deny,
        &signed_at,
    )
    .expect("ios decision preimage");
    let req_b = SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: ios_id.to_string(),
        key_id: "key_ios_dec".to_string(),
        decision_id: "dec_ios_1".to_string(),
        event_id: "evt_fanout_1".to_string(),
        decision: DecisionKind::Deny,
        signed_at,
        signature_der_b64: ios_key.sign_der_b64(preimage_b.as_bytes()),
        owner_presence_verified: true,
        simulated: false,
    };
    let err_b = store
        .submit_decision(&req_b, ALICE, now)
        .expect_err("second device decision must fail with already_resolved");
    assert_eq!(err_b.code, "already_resolved");
    assert_eq!(err_b.status, axum::http::StatusCode::CONFLICT);
    assert_eq!(
        store.get_event("evt_fanout_1", now).unwrap().status,
        sentinel_gate_core::EventStatus::Approved
    );

    // Audit records actual deciding device_id (Android approved, iOS rejected already_resolved).
    let audit = store.audit_log();
    assert!(
        audit.iter().any(|e| {
            e.kind == "decision"
                && e.event_id.as_deref() == Some("evt_fanout_1")
                && e.device_id.as_deref() == Some(android_id)
                && e.outcome == "approve"
        }),
        "audit must record deciding device_id for approved decision"
    );
    assert!(
        audit.iter().any(|e| {
            e.kind == "decision"
                && e.event_id.as_deref() == Some("evt_fanout_1")
                && e.device_id.as_deref() == Some(ios_id)
                && e.outcome == "rejected"
                && e.reason.as_deref() == Some("already_resolved")
        }),
        "audit must record second device_id for rejected already_resolved decision"
    );
}

#[test]
fn sessionless_fallback_allows_single_active_after_sibling_revocation_when_unrequired() {
    let tmp = TempDir::new("multidev_history");
    let store_path = tmp.path.join("devices.json");
    let now = OffsetDateTime::now_utc();
    let bob = "bob@example.com";
    let store = GateStore::open(gate_config(), &store_path).expect("open store");

    let key_a = TestKey::generate();
    let key_b = TestKey::generate();
    let key_bob = TestKey::generate();

    // Enroll A on ALICE -> single clean record, legacy session-less access allowed.
    enroll(
        &store,
        &key_a,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: "dev_hist_a",
            key_id: "key_hist_a",
            apns_token: None,
            apns_env: None,
            fcm_token: None,
        },
        now,
    );
    let (resolved, sess) = store
        .check_peer_feed_access_with_session(ALICE, None, now)
        .expect("single-device identity allows legacy session-less access");
    assert_eq!(resolved, "dev_hist_a");
    assert!(sess.is_none());

    // Enroll B on ALICE, then revoke B so active count returns to 1 (A active, B revoked).
    enroll(
        &store,
        &key_b,
        EnrollParams {
            tailnet_id: ALICE,
            device_id: "dev_hist_b",
            key_id: "key_hist_b",
            apns_token: None,
            apns_env: None,
            fcm_token: None,
        },
        now,
    );
    store
        .revoke_device("dev_hist_b", ALICE, now)
        .expect("revoke sibling B");
    assert!(store.is_device_active("dev_hist_a"));
    assert!(!store.is_device_active("dev_hist_b"));

    // With require_passkey_session == false, a single remaining active device is still allowed
    // even if a sibling device record was previously revoked.
    let (dev_after_revoke, sess_after_revoke) = store
        .check_peer_feed_access_with_session(ALICE, None, now)
        .expect("single active device should be allowed when require_passkey_session=false");
    assert_eq!(dev_after_revoke, "dev_hist_a");
    assert!(sess_after_revoke.is_none());

    // Mirror assertion: a separate single-device identity with no second/revoked record
    // still permits legacy session-less access.
    enroll(
        &store,
        &key_bob,
        EnrollParams {
            tailnet_id: bob,
            device_id: "dev_bob_only",
            key_id: "key_bob_only",
            apns_token: None,
            apns_env: None,
            fcm_token: None,
        },
        now,
    );
    let (bob_dev, bob_sess) = store
        .check_peer_feed_access_with_session(bob, None, now)
        .expect("clean single-device identity allows legacy session-less access");
    assert_eq!(bob_dev, "dev_bob_only");
    assert!(bob_sess.is_none());
}

fn build_pairing_req(
    store: &GateStore,
    key: &TestKey,
    tailnet_id: &str,
    device_id: &str,
    key_id: &str,
    now: OffsetDateTime,
) -> PairingCompleteRequest {
    let opts = store.issue_pairing_challenge(tailnet_id, now).unwrap();
    let preimage = canonical_pairing_preimage(
        RP_ID,
        &tailnet_id.trim().to_ascii_lowercase(),
        device_id,
        key_id,
        &opts.challenge,
    )
    .unwrap();
    PairingCompleteRequest {
        device_id: device_id.to_string(),
        key_id: key_id.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        passkey_credential_id: None,
        apns_token: None,
        apns_environment: None,
        fcm_token: None,
        locale: None,
        simulated: false,
    }
}

#[test]
fn per_identity_device_cap_enforced_fail_closed() {
    assert_eq!(MAX_DEVICES_PER_IDENTITY, 8);
    let tmp = TempDir::new("device_cap");
    let store_path = tmp.path.join("devices.json");
    let now = OffsetDateTime::now_utc();
    let bob = "bob@example.com";
    let store = GateStore::open(gate_config(), &store_path).expect("open store");

    // 1. Enrolling up to MAX_DEVICES_PER_IDENTITY (8) active devices for ALICE succeeds.
    for i in 0..MAX_DEVICES_PER_IDENTITY {
        let key = TestKey::generate();
        let req = build_pairing_req(
            &store,
            &key,
            ALICE,
            &format!("dev_cap_{i}"),
            &format!("key_cap_{i}"),
            now,
        );
        store
            .enroll_device(&req, ALICE, now)
            .unwrap_or_else(|e| panic!("enroll device {i} failed: {e:?}"));
    }
    for i in 0..MAX_DEVICES_PER_IDENTITY {
        assert!(store.is_device_active(&format!("dev_cap_{i}")));
    }

    // 2. Duplicate device_id at the cap still returns 409 device_already_enrolled.
    let dup_key = TestKey::generate();
    let dup_req = build_pairing_req(&store, &dup_key, ALICE, "dev_cap_0", "key_cap_dup", now);
    let dup_err = store.enroll_device(&dup_req, ALICE, now).unwrap_err();
    assert_eq!(dup_err.status, StatusCode::CONFLICT);
    assert_eq!(dup_err.code, "device_already_enrolled");

    // 3. 9th active device returns 409 device_limit_reached + audit and keeps all 8 intact.
    let ninth_key = TestKey::generate();
    let ninth_req = build_pairing_req(&store, &ninth_key, ALICE, "dev_cap_8", "key_cap_8", now);
    let cap_err = store.enroll_device(&ninth_req, ALICE, now).unwrap_err();
    assert_eq!(cap_err.status, StatusCode::CONFLICT);
    assert_eq!(cap_err.code, "device_limit_reached");
    assert!(!store.is_device_active("dev_cap_8"));
    for i in 0..MAX_DEVICES_PER_IDENTITY {
        assert!(
            store.is_device_active(&format!("dev_cap_{i}")),
            "existing active device dev_cap_{i} must remain intact"
        );
    }
    assert!(
        store.audit_log().iter().any(|e| {
            e.kind == "pairing_complete"
                && e.tailnet_identity.as_deref() == Some(ALICE)
                && e.device_id.as_deref() == Some("dev_cap_8")
                && e.outcome == "rejected"
                && e.reason.as_deref() == Some("device_limit_reached")
        }),
        "audit log must record rejected device_limit_reached"
    );

    // 4. Different identity has an independent cap.
    let bob_key = TestKey::generate();
    let bob_req = build_pairing_req(&store, &bob_key, bob, "dev_bob_cap_0", "key_bob_cap_0", now);
    store
        .enroll_device(&bob_req, bob, now)
        .expect("bob should enroll independently of alice's cap");
    assert!(store.is_device_active("dev_bob_cap_0"));

    // 5. Revoking 1 device frees a slot (only active devices are counted).
    store
        .revoke_device("dev_cap_0", ALICE, now)
        .expect("revoke dev_cap_0");
    assert!(!store.is_device_active("dev_cap_0"));
    let replacement_key = TestKey::generate();
    let replacement_req = build_pairing_req(
        &store,
        &replacement_key,
        ALICE,
        "dev_cap_8",
        "key_cap_8",
        now,
    );
    store
        .enroll_device(&replacement_req, ALICE, now)
        .expect("new device should enroll after revoking one active device");
    assert!(store.is_device_active("dev_cap_8"));

    // 6. With require_passkey_session == false, session-less fallback selects a deterministic active device.
    let (fallback_dev, fallback_sess) = store
        .check_peer_feed_access_with_session(ALICE, None, now)
        .expect("relaxed fallback should succeed when require_passkey_session=false");
    assert!(store.is_device_active(&fallback_dev));
    assert!(fallback_sess.is_none());
}

#[tokio::test]
async fn ws_handshake_recognizes_persisted_device_after_restart_and_rejects_unknown_or_revoked_with_403(
) {
    use tokio::net::TcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Error as WsError;

    let tmp = TempDir::new("ws-restart-403");
    let store_path = tmp.path.join("devices.json");
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();

    // Process 1: enroll Alice and drop the store.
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
    }

    // Process 2: reopen from the same persistent store path (simulated restart).
    let reopened = GateStore::open(gate_config(), &store_path).expect("reopen store");

    // Helper to mount a router with a fixed PeerIdentity on an ephemeral loopback port.
    async fn spawn_with_peer(
        store: GateStore,
        peer_id: &str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let peer = PeerIdentity::new_verified_user(peer_id.to_string(), None);
        let app = build_router(store).layer(Extension(peer));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, task)
    }

    // 1. Previously paired Alice connects over WebSocket after restart without re-pairing.
    let (alice_addr, alice_task) = spawn_with_peer(reopened.clone(), ALICE).await;
    let alice_url = format!("ws://{alice_addr}/api/v1/events/stream?since=0");
    let (mut ws, resp) = connect_async(&alice_url)
        .await
        .expect("paired device must reconnect after restart");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let _ = ws.close(None).await;
    alice_task.abort();

    // 2. Unknown peer gets HTTP 403 on WebSocket handshake.
    let (unknown_addr, unknown_task) =
        spawn_with_peer(reopened.clone(), "stranger@example.com").await;
    let unknown_url = format!("ws://{unknown_addr}/api/v1/events/stream?since=0");
    let err = connect_async(&unknown_url)
        .await
        .expect_err("unknown peer must be rejected");
    match err {
        WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        other => panic!("expected HTTP 403 handshake rejection, got: {other:?}"),
    }
    unknown_task.abort();

    // 3. Revoked device also gets HTTP 403 after restart.
    reopened
        .revoke_device(DEVICE_ID, ALICE, now)
        .expect("revoke device");
    let reopened_after_revoke =
        GateStore::open(gate_config(), &store_path).expect("reopen after revoke");
    let (revoked_addr, revoked_task) = spawn_with_peer(reopened_after_revoke, ALICE).await;
    let revoked_url = format!("ws://{revoked_addr}/api/v1/events/stream?since=0");
    let err = connect_async(&revoked_url)
        .await
        .expect_err("revoked peer must be rejected");
    match err {
        WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
        other => panic!("expected HTTP 403 handshake rejection, got: {other:?}"),
    }
    revoked_task.abort();
}

async fn assert_passkey_ws_requires_fresh_session_after_restart(
    label: &str,
    require_passkey_session: bool,
) {
    use tokio::net::TcpListener;
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::Error as WsError;

    let tmp = TempDir::new(label);
    let store_path = tmp.path.join("devices.json");
    let dev_key = TestKey::generate();
    let passkey = TestKey::generate();
    let passkey_x963: [u8; 65] = passkey.pair.public_key().as_ref().try_into().unwrap();
    let cred_id_raw = b"test-ws-passkey-cred-1";
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id_raw);
    let origin = format!("https://{RP_ID}");
    let now = OffsetDateTime::now_utc();

    let passkey_config = || {
        let mut cfg = gate_config();
        cfg.require_passkey_session = require_passkey_session;
        cfg
    };

    let make_assertion = |store: &GateStore, sign_count: u32| {
        let auth_opts = store
            .issue_passkey_auth_options(DEVICE_ID, ALICE, now)
            .expect("auth options");
        let (client_data_b64, client_data_raw) =
            build_client_data_b64("webauthn.get", &auth_opts.challenge, &origin);
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_id_sha256(RP_ID));
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let cd_hash = digest(&SHA256, &client_data_raw);
        let mut sig_msg = Vec::with_capacity(auth_data.len() + 32);
        sig_msg.extend_from_slice(&auth_data);
        sig_msg.extend_from_slice(cd_hash.as_ref());
        let sig_b64 = URL_SAFE_NO_PAD.encode(passkey.pair.sign(&passkey.rng, &sig_msg).unwrap());
        PasskeyAuthCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            challenge: auth_opts.challenge,
            credential_id: cred_id_b64.clone(),
            client_data_json_b64: client_data_b64,
            authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
            signature_b64: sig_b64,
        }
    };

    async fn spawn_with_peer(
        store: GateStore,
        peer_id: &str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let peer = PeerIdentity::new_verified_user(peer_id.to_string(), None);
        let app = build_router(store).layer(Extension(peer));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, task)
    }

    let ws_request = |url: &str, bearer: Option<&str>| {
        let mut req = url.into_client_request().expect("ws request");
        if let Some(tok) = bearer {
            req.headers_mut().insert(
                "Authorization",
                format!("Bearer {tok}").parse().expect("auth header"),
            );
        }
        req
    };

    // Process 1: enroll, register passkey, authenticate to get pre-restart bearer session.
    let pre_restart_token = {
        let store = GateStore::open(passkey_config(), &store_path).expect("open store");
        enroll(
            &store,
            &dev_key,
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
        let reg_opts = store
            .issue_passkey_register_options(DEVICE_ID, ALICE, now)
            .expect("reg options");
        let (client_data_b64, _) =
            build_client_data_b64("webauthn.create", &reg_opts.challenge, &origin);
        let att_b64 = build_attestation_object_b64(RP_ID, 1, cred_id_raw, &passkey_x963);
        let att_bytes = URL_SAFE_NO_PAD.decode(&att_b64).unwrap();
        let att_sha = sha256_hex(&att_bytes);
        let pop_preimage = canonical_passkey_register_preimage(
            RP_ID,
            ALICE,
            DEVICE_ID,
            KEY_ID,
            &reg_opts.challenge,
            &att_sha,
        )
        .unwrap();
        let reg_req = PasskeyRegisterCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            challenge: reg_opts.challenge,
            client_data_json_b64: client_data_b64,
            attestation_object_b64: att_b64,
            device_signature_der_b64: dev_key.sign_der_b64(pop_preimage.as_bytes()),
        };
        store
            .complete_passkey_registration(&reg_req, ALICE, now)
            .expect("complete passkey registration");

        let auth_req = make_assertion(&store, 2);
        let session = store
            .complete_passkey_auth(&auth_req, ALICE, now)
            .expect("pre-restart passkey auth");

        // Confirm pre-restart WS connects with session bearer.
        let (addr, task) = spawn_with_peer(store, ALICE).await;
        let url = format!("ws://{addr}/api/v1/events/stream?since=0");
        let (mut ws, resp) = connect_async(ws_request(&url, Some(&session.session_token)))
            .await
            .expect("pre-restart ws must succeed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let _ = ws.close(None).await;
        task.abort();

        session.session_token
    };

    // Process 2: reopen from disk (simulated restart).
    let reopened = GateStore::open(passkey_config(), &store_path).expect("reopen store");
    let (addr, task) = spawn_with_peer(reopened.clone(), ALICE).await;
    let url = format!("ws://{addr}/api/v1/events/stream?since=0");

    // 1. Pre-restart bearer token must be rejected with HTTP 401 (invalid_session).
    let err = connect_async(ws_request(&url, Some(&pre_restart_token)))
        .await
        .expect_err("pre-restart bearer token must be rejected after restart");
    match err {
        WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::UNAUTHORIZED),
        other => panic!("expected HTTP 401 for stale session bearer, got: {other:?}"),
    }

    // 2. Omitting bearer token must also be rejected with HTTP 401 (no downgrade).
    let err = connect_async(ws_request(&url, None))
        .await
        .expect_err("missing bearer must be rejected (no downgrade)");
    match err {
        WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::UNAUTHORIZED),
        other => panic!("expected HTTP 401 for missing session bearer, got: {other:?}"),
    }

    // 3. Fresh Passkey assertion after restart succeeds and yields WS 101.
    let fresh_auth_req = make_assertion(&reopened, 3);
    let fresh_session = reopened
        .complete_passkey_auth(&fresh_auth_req, ALICE, now)
        .expect("fresh passkey auth after restart");
    assert_ne!(fresh_session.session_token, pre_restart_token);

    let (mut ws, resp) = connect_async(ws_request(&url, Some(&fresh_session.session_token)))
        .await
        .expect("fresh passkey session must upgrade WS after restart");
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    let _ = ws.close(None).await;
    task.abort();
}

#[tokio::test]
async fn passkey_ws_requires_fresh_session_after_restart_no_downgrade() {
    assert_passkey_ws_requires_fresh_session_after_restart("passkey-ws-restart-req-true", true)
        .await;
}

#[tokio::test]
async fn passkey_ws_requires_fresh_session_after_restart_when_global_flag_false() {
    assert_passkey_ws_requires_fresh_session_after_restart("passkey-ws-restart-req-false", false)
        .await;
}

#[test]
fn ignore_green_notifications_persists_across_restart_and_loads_legacy_store() {
    const BOB: &str = "bob@example.com";
    let dir = TempDir::new("ignore-green-persist");
    let path = dir.path.join("devices.json");
    let now = OffsetDateTime::now_utc();

    // 1. Legacy v1 persisted file without `identity_preferences` loads cleanly (default false).
    let legacy = serde_json::json!({
        "schema_version": 1,
        "devices": {},
        "passkey_credentials": {}
    });
    fs::write(&path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let store = GateStore::open(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]),
        &path,
    )
    .expect("legacy v1 store without identity_preferences loads");
    assert!(!store.ignore_green_notifications(ALICE));
    assert!(!store.ignore_green_notifications(BOB));

    // 2. Enable for ALICE, persist, and reload in a fresh GateStore instance.
    assert!(store
        .set_ignore_green_notifications(ALICE, true, now)
        .expect("set ignore_green true"));
    drop(store);

    let reopened = GateStore::open(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]),
        &path,
    )
    .expect("reopen store after enabling ignore_green");
    assert!(reopened.ignore_green_notifications(ALICE));
    assert!(!reopened.ignore_green_notifications(BOB));

    // 3. Disable for ALICE, persist, and reload -> returns to false.
    assert!(!reopened
        .set_ignore_green_notifications(ALICE, false, now)
        .expect("set ignore_green false"));
    drop(reopened);

    let reopened2 = GateStore::open(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]),
        &path,
    )
    .expect("reopen store after disabling ignore_green");
    assert!(!reopened2.ignore_green_notifications(ALICE));
    assert!(!reopened2.ignore_green_notifications(BOB));
}
