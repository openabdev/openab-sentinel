//! Comprehensive integration & regression tests for `#460` PR 2 (Round 2):
//! - AC1: single-use action-bound WebAuthn step-up, atomic direction check under write lock (reload race)
//! - AC2: broadcast push (APNs + FCM) on EVERY override change (upgrades AND downgrades), deduplicated BroadcastResult
//! - AC3: durable-before-effect audit (fault-injection rollback/abort), replay audit, non-swallowed rejection audit
//! - AC4: owner-plane vs caller-plane separation (tagged/non-owner self-pair & mutation -> 403)
//! - Policy integrity: corrupt sidecar fails closed (503)

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    canonical_pairing_preimage, canonical_tier_override_preimage, format_rfc3339, ApnsConfig,
    ApnsDispatcher, ApnsEnvironment, BroadcastResult, FcmConfig, FcmDispatcher, GateConfig,
    GateStore, PairingCompleteRequest, PasskeyCredentialRecord, PeerIdentity,
    TierOverrideActionBinding, TierOverrideBroadcaster, TierOverrideLevel,
    TierOverridePasskeyAssertion, TierOverridePushNotification, TierOverridesResponse,
    UpdateTierOverrideRequest,
};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::apns_wiring::ApnsDaemonState;
use crate::autopilot::classify_tier_decision;
use crate::passthrough::PtApp;
use crate::policy_store::PolicyStore;

#[derive(Clone, Default)]
struct FaultyAuditBuf {
    buf: Arc<Mutex<Vec<u8>>>,
    fail: Arc<AtomicBool>,
}

impl Write for FaultyAuditBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("injected audit sink failure"));
        }
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("injected audit flush failure"));
        }
        Ok(())
    }
}

impl FaultyAuditBuf {
    fn lines(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.buf.lock().unwrap().clone()).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid audit json line"))
            .collect()
    }
}

fn minimal_policy_toml(extra: &str) -> String {
    let key = "1111111111111111111111111111111111111111111111111111111111111111";
    format!(
        "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{key}\"\n[[route]]\nname = \"github\"\nhost = \"api.github.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"github\"\nmethods = [\"POST\", \"PUT\", \"DELETE\"]\npaths = [\"/repos/o/r/**\"]\n{extra}"
    )
}

fn gen_p256_key() -> (EcdsaKeyPair, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_b64 = STANDARD.encode(kp.public_key().as_ref());
    (kp, pub_b64)
}

fn enroll_device(
    store: &GateStore,
    identity: &str,
    device_id: &str,
    key_id: &str,
    kp: &EcdsaKeyPair,
    pub_b64: &str,
    now: OffsetDateTime,
) {
    let rng = SystemRandom::new();
    let opts = store.issue_pairing_challenge(identity, now).unwrap();
    let preimage =
        canonical_pairing_preimage(&opts.rp_id, identity, device_id, key_id, &opts.challenge)
            .unwrap();
    let sig = kp.sign(&rng, preimage.as_bytes()).unwrap();
    store
        .enroll_device(
            &PairingCompleteRequest {
                device_id: device_id.to_string(),
                key_id: key_id.to_string(),
                public_key_x963_b64: pub_b64.to_string(),
                challenge: opts.challenge,
                challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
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

#[allow(clippy::too_many_arguments)]
fn build_signed_override_req(
    rp_id: &str,
    device_id: &str,
    key_id: &str,
    kp: &EcdsaKeyPair,
    change_id: &str,
    category: &str,
    tier: Option<TierOverrideLevel>,
    reset_to_default: bool,
    now: OffsetDateTime,
    passkey_assertion: Option<TierOverridePasskeyAssertion>,
) -> UpdateTierOverrideRequest {
    let rng = SystemRandom::new();
    let signed_at = format_rfc3339(now);
    let target_str = if reset_to_default {
        "default"
    } else {
        tier.unwrap().as_str()
    };
    let preimage = canonical_tier_override_preimage(
        rp_id, device_id, key_id, change_id, category, target_str, &signed_at,
    )
    .unwrap();
    let sig = kp.sign(&rng, preimage.as_bytes()).unwrap();
    UpdateTierOverrideRequest {
        rp_id: rp_id.to_string(),
        device_id: device_id.to_string(),
        key_id: key_id.to_string(),
        change_id: change_id.to_string(),
        category: category.to_string(),
        tier,
        reset_to_default,
        signed_at,
        signature_der_b64: STANDARD.encode(sig.as_ref()),
        passkey_assertion,
    }
}

fn build_valid_webauthn_assertion(
    rp_id: &str,
    origin: &str,
    challenge: &str,
    credential_id: &str,
    passkey_kp: &EcdsaKeyPair,
    flags: u8,
    sign_count: u32,
) -> TierOverridePasskeyAssertion {
    let rng = SystemRandom::new();
    let client_data_json =
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#);
    let client_data_b64 = URL_SAFE_NO_PAD.encode(client_data_json.as_bytes());
    let rp_hash = digest(&SHA256, rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(rp_hash.as_ref());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let cd_hash = digest(&SHA256, client_data_json.as_bytes());
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(cd_hash.as_ref());
    let sig = passkey_kp.sign(&rng, &signed_msg).unwrap();
    TierOverridePasskeyAssertion {
        challenge: challenge.to_string(),
        credential_id: credential_id.to_string(),
        client_data_json_b64: client_data_b64,
        authenticator_data_b64: URL_SAFE_NO_PAD.encode(&auth_data),
        signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
    }
}

fn make_test_p8_pem() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    key.serialize_pem()
}

fn make_test_rsa_pem() -> String {
    let out = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl genpkey must succeed in test environment");
    assert!(out.status.success(), "openssl genpkey failed");
    String::from_utf8(out.stdout).unwrap()
}

struct MockBroadcaster {
    apns: Arc<ApnsDispatcher>,
    fcm: Arc<FcmDispatcher>,
}

impl TierOverrideBroadcaster for MockBroadcaster {
    fn broadcast_tier_override(
        &self,
        notification: TierOverridePushNotification,
        now: OffsetDateTime,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BroadcastResult> + Send + '_>> {
        let apns = Arc::clone(&self.apns);
        let fcm = Arc::clone(&self.fcm);
        Box::pin(async move {
            let a = apns.broadcast_tier_override(&notification, now).await;
            let f = fcm.broadcast_tier_override(&notification, now).await;
            let mut attempted = std::collections::HashSet::new();
            let mut sent = std::collections::HashSet::new();
            let mut skipped = 0usize;
            let mut failed = 0usize;
            for (d, o) in &a {
                attempted.insert(d.clone());
                match o {
                    sentinel_gate_core::ApnsSendOutcome::Sent { .. } => {
                        sent.insert(d.clone());
                    }
                    sentinel_gate_core::ApnsSendOutcome::SkippedEnvMismatch { .. } => skipped += 1,
                    _ => failed += 1,
                }
            }
            for (d, o) in &f {
                attempted.insert(d.clone());
                match o {
                    sentinel_gate_core::FcmSendOutcome::Sent { .. } => {
                        sent.insert(d.clone());
                    }
                    _ => failed += 1,
                }
            }
            BroadcastResult {
                attempted_devices: attempted.len(),
                sent_devices: sent.len(),
                skipped,
                failed,
                unconfigured: false,
            }
        })
    }
}

#[tokio::test]
async fn tier_override_r2_end_to_end_ac1_ac2_ac3_ac4_and_integrity() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-477-r2-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.toml");
    let text = minimal_policy_toml("");
    std::fs::write(&policy_path, &text).unwrap();
    let cfg = ap_core::config::load(&text).unwrap();

    let audit_buf = FaultyAuditBuf::default();
    let mut app = PtApp::new(
        policy_path.clone(),
        cfg,
        &text,
        crate::audit_sink::AuditSink::new(Box::new(audit_buf.clone())),
        reqwest::Client::new(),
    );

    // Mock APNs & FCM servers
    let apns_received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let apns_state = Arc::clone(&apns_received);
    let apns_router = Router::new()
        .route(
            "/3/device/{token}",
            post(
                |AxumState(log): AxumState<Arc<Mutex<Vec<serde_json::Value>>>>,
                 body: axum::body::Bytes| async move {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    log.lock().unwrap().push(v);
                    (StatusCode::OK, [("apns-id", "mock-apns-477")], "")
                },
            ),
        )
        .with_state(apns_state);
    let apns_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let apns_addr = apns_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(apns_listener, apns_router).await;
    });

    let fcm_received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let fcm_state = Arc::clone(&fcm_received);
    let fcm_router = Router::new()
        .route(
            "/token",
            post(|| async {
                Json(serde_json::json!({
                    "access_token": "mock-fcm-access-token",
                    "expires_in": 3600,
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/v1/projects/test-proj/messages:send",
            post(
                |AxumState(log): AxumState<Arc<Mutex<Vec<serde_json::Value>>>>,
                 body: axum::body::Bytes| async move {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    log.lock().unwrap().push(v);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({"name": "projects/test-proj/messages/477"})),
                    )
                },
            ),
        )
        .with_state(fcm_state);
    let fcm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fcm_addr = fcm_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(fcm_listener, fcm_router).await;
    });

    let gate_cfg = GateConfig::new("gate.example.test", "Sentinel Test")
        .with_expected_origin("https://gate.example.test")
        .with_owner_identities(["owner@example.com"]);
    let store = GateStore::new(gate_cfg);

    let apns_cfg = ApnsConfig::new(
        "KEY1234567",
        "TEAM123456",
        "com.example.sentinel",
        make_test_p8_pem(),
        ApnsEnvironment::Sandbox,
    )
    .with_endpoint_override(format!("http://{apns_addr}"))
    .with_retry_policy(0, Duration::from_millis(1));
    let apns_dispatcher = Arc::new(ApnsDispatcher::new(store.clone(), Some(apns_cfg)).unwrap());

    let fcm_cfg = FcmConfig::new(
        "test-proj",
        "sa@test-proj.iam.gserviceaccount.com",
        make_test_rsa_pem(),
    )
    .with_token_uri(format!("http://{fcm_addr}/token"))
    .with_endpoint_override(format!("http://{fcm_addr}"))
    .with_retry_policy(0, Duration::from_millis(1));
    let fcm_dispatcher = Arc::new(FcmDispatcher::new(store.clone(), Some(fcm_cfg)).unwrap());

    let state = ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
    store.set_owner_identities(vec!["owner@example.com".to_string()]);
    store.set_tier_override_broadcaster(Arc::new(MockBroadcaster {
        apns: apns_dispatcher,
        fcm: fcm_dispatcher,
    }));

    let now = OffsetDateTime::now_utc();
    let (kp_ios, pub_ios) = gen_p256_key();
    let (kp_android, pub_android) = gen_p256_key();
    enroll_device(
        &store,
        "owner@example.com",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        &pub_ios,
        now,
    );
    enroll_device(
        &store,
        "owner@example.com",
        "dev-android-1",
        "pk_and1",
        &kp_android,
        &pub_android,
        now,
    );

    // Attach APNs to dev-ios-1, AND BOTH APNs+FCM to dev-android-1 to test deduplication!
    store
        .update_apns(
            "dev-ios-1",
            "owner@example.com",
            "a".repeat(64),
            Some("sandbox".to_string()),
            now,
        )
        .unwrap();
    store
        .update_apns(
            "dev-android-1",
            "owner@example.com",
            "b".repeat(64),
            Some("sandbox".to_string()),
            now,
        )
        .unwrap();
    store
        .update_fcm(
            "dev-android-1",
            "owner@example.com",
            "fcm_token_valid_example_1234567890".to_string(),
            now,
        )
        .unwrap();

    let (passkey_kp, passkey_pub_b64) = gen_p256_key();
    store.insert_passkey_credential_for_test(PasskeyCredentialRecord {
        credential_id: "cred-ios-1".to_string(),
        device_id: "dev-ios-1".to_string(),
        tailnet_identity: "owner@example.com".to_string(),
        public_key_x963_b64: passkey_pub_b64,
        sign_count: 0,
        registered_at: format_rfc3339(now),
    });

    let router = state.router();
    let owner_peer = PeerIdentity {
        tailnet_identity: "owner@example.com".to_string(),
        node_id: Some("node-owner-1".to_string()),
    };

    // === AC4 / B11-F1: Non-owner tagged direct-bind caller CANNOT self-pair or mutate overrides ===
    let tag_peer = PeerIdentity {
        tailnet_identity: "tag:agent-caller".to_string(),
        node_id: Some("node-agent-1".to_string()),
    };
    let pair_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/pairing/options")
                .extension(tag_peer.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pair_resp.status(), StatusCode::FORBIDDEN);

    let non_owner_peer = PeerIdentity {
        tailnet_identity: "attacker@example.com".to_string(),
        node_id: Some("node-attacker-1".to_string()),
    };
    let non_owner_pair = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/pairing/options")
                .extension(non_owner_peer.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_owner_pair.status(), StatusCode::FORBIDDEN);

    // Non-owner attempting PUT /api/v1/tier-overrides -> 403 owner_authorization_required
    let non_owner_put_body = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-non-owner",
        "comment",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let non_owner_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(non_owner_peer)
                .body(Body::from(serde_json::to_vec(&non_owner_put_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(non_owner_put.status(), StatusCode::FORBIDDEN);

    // Missing PeerIdentity -> 403 untrusted_peer
    let no_peer_put = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&non_owner_put_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_peer_put.status(), StatusCode::FORBIDDEN);

    // Unknown JSON field (deny_unknown_fields) -> 400
    let unknown_field = r#"{"rp_id":"gate.example.test","device_id":"dev-ios-1","key_id":"pk_ios1","change_id":"chg-unk","category":"comment","tier":"orange","signed_at":"2026-12-28T00:00:00Z","signature_der_b64":"AAAA","biometric_ok":true}"#;
    let unk_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(unknown_field))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unk_resp.status(), StatusCode::BAD_REQUEST);

    // === AC2: UPGRADE (comment: green -> orange) broadcasts to ALL registered devices (deduplicated) ===
    let up_payload = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-up-1",
        "comment",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let up_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&up_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_body: TierOverridesResponse =
        serde_json::from_slice(&up_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        up_body.effective.get("comment"),
        Some(&TierOverrideLevel::Orange)
    );
    // 2 unique devices (dev-ios-1 + dev-android-1 even though dev-android-1 has BOTH APNs & FCM!)
    assert_eq!(up_body.broadcast.attempted_devices, 2);
    assert_eq!(up_body.broadcast.sent_devices, 2);
    assert!(!up_body.broadcast.unconfigured);
    assert_eq!(apns_received.lock().unwrap().len(), 2);
    assert_eq!(fcm_received.lock().unwrap().len(), 1);
    assert_eq!(
        apns_received.lock().unwrap()[0]["kind"],
        "tier_override_changed"
    );

    // Live tier evaluation updated immediately
    let live_overrides = app.policy.current().unwrap().snap.tier_overrides().clone();
    let decision = classify_tier_decision(
        &live_overrides,
        "POST",
        "/repos/o/r/issues/1/comments",
        Some(br#"{"body":"hello"}"#),
    );
    assert_eq!(decision.final_tier, sentinel_gate_core::RiskLevel::Orange);

    // === AC3: Replay of chg-up-1 returns 200 AND emits tier_override_replayed audit ===
    let replay_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&up_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    assert!(
        audit_buf
            .lines()
            .iter()
            .any(|v| v["event"] == "tier_override_replayed" && v["change_id"] == "chg-up-1"),
        "replay must emit tier_override_replayed audit"
    );

    // === AC1: Generic (unbound) passkey challenge MUST be rejected for downgrade ===
    let unbound_opts = store
        .issue_passkey_auth_options("dev-ios-1", "owner@example.com", now)
        .unwrap();
    let unbound_assertion = build_valid_webauthn_assertion(
        "gate.example.test",
        "https://gate.example.test",
        &unbound_opts.challenge,
        "cred-ios-1",
        &passkey_kp,
        0x05,
        1,
    );
    let unbound_down = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-down-unbound",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        Some(unbound_assertion),
    );
    let unbound_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&unbound_down).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unbound_resp.status(), StatusCode::FORBIDDEN);

    // === AC1: Action-bound challenge for wrong category/change_id MUST be rejected ===
    let wrong_binding = TierOverrideActionBinding {
        change_id: "chg-other".to_string(),
        category: "delete".to_string(),
        target: "orange".to_string(),
    };
    let wrong_opts = store
        .issue_passkey_auth_options_with_binding(
            "dev-ios-1",
            "owner@example.com",
            Some(wrong_binding),
            now,
        )
        .unwrap();
    let wrong_assertion = build_valid_webauthn_assertion(
        "gate.example.test",
        "https://gate.example.test",
        &wrong_opts.challenge,
        "cred-ios-1",
        &passkey_kp,
        0x05,
        2,
    );
    let wrong_down = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-down-wrong-action",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        Some(wrong_assertion),
    );
    let wrong_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&wrong_down).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::FORBIDDEN);

    // === AC1 + AC2: Action-bound single-use WebAuthn assertion succeeds AND broadcasts ===
    let bound_opts = store
        .issue_passkey_auth_options_with_binding(
            "dev-ios-1",
            "owner@example.com",
            Some(TierOverrideActionBinding {
                change_id: "chg-down-ok".to_string(),
                category: "merge".to_string(),
                target: "green".to_string(),
            }),
            now,
        )
        .unwrap();
    let valid_assertion = build_valid_webauthn_assertion(
        "gate.example.test",
        "https://gate.example.test",
        &bound_opts.challenge,
        "cred-ios-1",
        &passkey_kp,
        0x05,
        3,
    );
    let down_ok = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-down-ok",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        Some(valid_assertion.clone()),
    );
    let down_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&down_ok).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(down_resp.status(), StatusCode::OK);
    let down_body: TierOverridesResponse =
        serde_json::from_slice(&down_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        down_body.effective.get("merge"),
        Some(&TierOverrideLevel::Green)
    );
    assert_eq!(down_body.broadcast.sent_devices, 2);
    assert_eq!(
        apns_received.lock().unwrap().last().unwrap()["kind"],
        "tier_downgrade"
    );

    // Replaying the consumed single-use assertion for a NEW change_id MUST fail closed (403)
    let reuse_down = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-down-reuse",
        "delete",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        Some(valid_assertion),
    );
    let reuse_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&reuse_down).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reuse_resp.status(), StatusCode::FORBIDDEN);

    // === AC1 (B5-F3 / B11-F4): Reload-race regression ===
    // Rewrite policy.toml on disk to set `label = "red"` (previously green); request targeting
    // `label = "orange"` WITHOUT passkey assertion MUST classify as Downgrade under write lock -> 403!
    let reloaded_toml = minimal_policy_toml("[tier_overrides]\nlabel = \"red\"\n");
    std::fs::write(&policy_path, &reloaded_toml).unwrap();
    let race_req = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-reload-race",
        "label",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let race_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&race_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(race_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        app.policy
            .current()
            .unwrap()
            .snap
            .tier_overrides()
            .effective_tier("label"),
        ap_core::config::TierLevel::Red,
        "reload-race downgrade without step-up must be rejected"
    );

    // === AC3: Durable-before-effect audit fault-injection ===
    // Inject audit sink failure -> PUT returns 503 AND neither live policy nor sidecar changes!
    let sidecar_path = dir.join("policy.toml.tier_overrides.json");
    let sidecar_before = std::fs::read_to_string(&sidecar_path).unwrap();
    audit_buf.fail.store(true, Ordering::SeqCst);
    let fail_audit_req = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-audit-fail",
        "pr_create",
        Some(TierOverrideLevel::Red),
        false,
        now,
        None,
    );
    let fail_audit_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&fail_audit_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_audit_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        app.policy
            .current()
            .unwrap()
            .snap
            .tier_overrides()
            .effective_tier("pr_create"),
        ap_core::config::TierLevel::Green,
        "failed audit write must not mutate live policy"
    );
    assert_eq!(
        std::fs::read_to_string(&sidecar_path).unwrap(),
        sidecar_before,
        "failed audit write must not mutate sidecar file"
    );
    audit_buf.fail.store(false, Ordering::SeqCst);

    // === Policy integrity (B5-F7 / B10-T2): Corrupt sidecar fails closed (503) ===
    std::fs::write(&sidecar_path, b"{not valid json!!!").unwrap();
    assert!(
        app.policy.current().is_none(),
        "corrupt sidecar must fail closed (PolicyStore::current() == None)"
    );
    let corrupt_get = router
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/tier-overrides")
                .extension(owner_peer.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(corrupt_get.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Also verify fresh PolicyStore::new() fails closed on corrupt sidecar
    let cfg_reloaded = ap_core::config::load(&reloaded_toml).unwrap();
    let restarted = PolicyStore::new(policy_path.clone(), cfg_reloaded, &reloaded_toml);
    assert!(restarted.current().is_none());

    let _ = std::fs::remove_dir_all(&dir);
}
