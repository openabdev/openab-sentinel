//! Integration tests for `#460` PR 2: Override API + cryptographic passkey step-up +
//! atomic persistence + live PolicyStore hot-apply + APNs & FCM broadcast push + audit.jsonl.

use std::io::Write;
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
    ApnsDispatcher, ApnsEnvironment, FcmConfig, FcmDispatcher, GateConfig, GateStore,
    PairingCompleteRequest, PasskeyCredentialRecord, PeerIdentity, TierOverrideLevel,
    TierOverridePasskeyAssertion, TierOverridesResponse, UpdateTierOverrideRequest,
};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::apns_wiring::ApnsDaemonState;
use crate::autopilot::classify_tier_decision;
use crate::passthrough::PtApp;
use crate::policy_store::PolicyStore;

#[derive(Clone, Default)]
struct SharedAuditBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedAuditBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedAuditBuf {
    fn lines(&self) -> Vec<serde_json::Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid audit json line"))
            .collect()
    }
}

fn minimal_policy_toml() -> String {
    let key = "1111111111111111111111111111111111111111111111111111111111111111";
    format!(
        "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{key}\"\n[[route]]\nname = \"github\"\nhost = \"api.github.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"github\"\nmethods = [\"POST\", \"PUT\", \"DELETE\"]\npaths = [\"/repos/o/r/**\"]\n"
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
    auth_data.push(flags); // 0x05 = UP | UV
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

#[tokio::test]
async fn tier_override_api_end_to_end_upgrade_downgrade_persistence_push_and_audit() {
    let dir = std::env::temp_dir().join(format!(
        "sentinel-460-e2e-{}-{}",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.toml");
    let text = minimal_policy_toml();
    std::fs::write(&policy_path, &text).unwrap();
    let cfg = ap_core::config::load(&text).unwrap();
    let audit_buf = SharedAuditBuf::default();
    let mut app = PtApp::new(
        policy_path.clone(),
        cfg,
        &text,
        crate::audit_sink::AuditSink::new(Box::new(audit_buf.clone())),
        reqwest::Client::new(),
    );

    // Start mock APNs & mock FCM servers to verify broadcast push to ALL registered devices!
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
                    (StatusCode::OK, [("apns-id", "mock-apns-460")], "")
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
                        Json(serde_json::json!({"name": "projects/test-proj/messages/460"})),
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
        .with_expected_origin("https://gate.example.test");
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
    // Override broadcaster with mock APNs + FCM dispatchers for this test
    struct MockBroadcaster {
        apns: Arc<ApnsDispatcher>,
        fcm: Arc<FcmDispatcher>,
    }
    impl sentinel_gate_core::TierDowngradeBroadcaster for MockBroadcaster {
        fn broadcast_tier_downgrade(
            &self,
            alert: sentinel_gate_core::TierDowngradePushAlert,
            now: OffsetDateTime,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = usize> + Send + '_>> {
            let apns = Arc::clone(&self.apns);
            let fcm = Arc::clone(&self.fcm);
            Box::pin(async move {
                let a = apns.broadcast_tier_downgrade(&alert, now).await;
                let f = fcm.broadcast_tier_downgrade(&alert, now).await;
                a.iter()
                    .filter(|(_, o)| matches!(o, sentinel_gate_core::ApnsSendOutcome::Sent { .. }))
                    .count()
                    + f.iter()
                        .filter(|(_, o)| {
                            matches!(o, sentinel_gate_core::FcmSendOutcome::Sent { .. })
                        })
                        .count()
            })
        }
    }
    store.set_tier_downgrade_broadcaster(Arc::new(MockBroadcaster {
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

    // Attach APNs token to iOS device & FCM token to Android device
    let apns_tok = "a".repeat(64);
    store
        .update_apns(
            "dev-ios-1",
            "owner@example.com",
            apns_tok,
            Some("sandbox".to_string()),
            now,
        )
        .unwrap();
    let fcm_tok = "fcm_token_valid_example_1234567890".to_string();
    store
        .update_fcm("dev-android-1", "owner@example.com", fcm_tok, now)
        .unwrap();

    // Register a WebAuthn passkey credential for dev-ios-1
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
    let peer = PeerIdentity {
        tailnet_identity: "owner@example.com".to_string(),
        node_id: Some("node-test-1".to_string()),
    };

    // 1. GET /api/v1/tier-overrides returns seeded defaults
    // First obtain a passkey session bearer since dev-ios-1 has a passkey registered
    let auth_opts = store
        .issue_passkey_auth_options("dev-ios-1", "owner@example.com", now)
        .unwrap();
    let get_req = Request::builder()
        .method("GET")
        .uri("/api/v1/tier-overrides")
        .extension(peer.clone())
        .body(Body::empty())
        .unwrap();
    // dev-android-1 has no passkey so feed access works; let us also test with passkey session
    let resp = router.clone().oneshot(get_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let initial: TierOverridesResponse = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(initial.schema_version, "tier_overrides_v1");
    assert_eq!(
        initial.effective.get("merge"),
        Some(&TierOverrideLevel::Orange)
    );
    assert_eq!(
        initial.effective.get("comment"),
        Some(&TierOverrideLevel::Green)
    );
    assert_eq!(
        initial.effective.get("delete"),
        Some(&TierOverrideLevel::Red)
    );
    assert_eq!(initial.categories.len(), 11);

    // 2. Duplicate JSON keys fail closed with 400
    let dup_body = r#"{"rp_id":"gate.example.test","rp_id":"gate.example.test","device_id":"dev-ios-1","key_id":"pk_ios1","change_id":"chg-dup","category":"comment","tier":"orange","signed_at":"2026-12-28T00:00:00Z","signature_der_b64":"AAAA"}"#;
    let dup_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/tier-overrides")
        .header("content-type", "application/json")
        .extension(peer.clone())
        .body(Body::from(dup_body))
        .unwrap();
    let dup_resp = router.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Invalid category fails closed with 400
    let bad_cat = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-bad-cat",
        "not_a_real_category",
        Some(TierOverrideLevel::Red),
        false,
        now,
        None,
    );
    let bad_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/tier-overrides")
        .header("content-type", "application/json")
        .extension(peer.clone())
        .body(Body::from(serde_json::to_vec(&bad_cat).unwrap()))
        .unwrap();
    let bad_resp = router.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // 4. UPGRADE (comment: green -> orange) succeeds WITHOUT passkey step-up, persists across restart, updates live evaluation, and audits!
    let up_req_payload = build_signed_override_req(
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
    let up_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/tier-overrides")
        .header("content-type", "application/json")
        .extension(peer.clone())
        .body(Body::from(serde_json::to_vec(&up_req_payload).unwrap()))
        .unwrap();
    let up_resp = router.clone().oneshot(up_req).await.unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_body: TierOverridesResponse =
        serde_json::from_slice(&up_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        up_body.effective.get("comment"),
        Some(&TierOverrideLevel::Orange)
    );
    assert!(
        apns_received.lock().unwrap().is_empty(),
        "upgrade must not send downgrade push"
    );
    assert!(
        fcm_received.lock().unwrap().is_empty(),
        "upgrade must not send downgrade push"
    );

    // Verify live tier evaluation reflects upgraded comment -> Orange immediately
    let live_overrides = app.policy.current().unwrap().snap.tier_overrides().clone();
    let decision = classify_tier_decision(
        &live_overrides,
        "POST",
        "/repos/o/r/issues/1/comments",
        Some(br#"{"body":"hello"}"#),
    );
    assert_eq!(decision.category, "comment");
    assert_eq!(decision.final_tier, sentinel_gate_core::RiskLevel::Orange);

    // Verify persistence across simulated server restart (brand new PolicyStore reading same path)
    let cfg_reloaded = ap_core::config::load(&text).unwrap();
    let restarted_store = PolicyStore::new(policy_path.clone(), cfg_reloaded, &text);
    assert_eq!(
        restarted_store
            .current()
            .unwrap()
            .snap
            .tier_overrides()
            .effective_tier("comment"),
        ap_core::config::TierLevel::Orange
    );

    // 5. DOWNGRADE WITHOUT biometric/passkey verification (merge: orange -> green) is REJECTED (403), state unchanged, rejection audited!
    let unauth_down = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-down-no-bio",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    let unauth_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/tier-overrides")
        .header("content-type", "application/json")
        .extension(peer.clone())
        .body(Body::from(serde_json::to_vec(&unauth_down).unwrap()))
        .unwrap();
    let unauth_resp = router.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        app.policy
            .current()
            .unwrap()
            .snap
            .tier_overrides()
            .effective_tier("merge"),
        ap_core::config::TierLevel::Orange,
        "rejected downgrade must leave state unchanged"
    );
    assert!(
        audit_buf
            .lines()
            .iter()
            .any(|v| v["event"] == "tier_override_rejected"
                && v["category"] == "merge"
                && v["direction"] == "downgrade"
                && v["biometric_verified"] == false),
        "rejected unauthorized downgrade must be audited"
    );

    // 6. DOWNGRADE WITH valid cryptographic WebAuthn passkey assertion (merge: orange -> green)
    // succeeds, persists, emits audit record, AND broadcasts push to BOTH APNs and FCM devices!
    let assertion = build_valid_webauthn_assertion(
        "gate.example.test",
        "https://gate.example.test",
        &auth_opts.challenge,
        "cred-ios-1",
        &passkey_kp,
        0x05, // UP | UV
        1,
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
        Some(assertion),
    );
    let down_req = Request::builder()
        .method("PUT")
        .uri("/api/v1/tier-overrides")
        .header("content-type", "application/json")
        .extension(peer.clone())
        .body(Body::from(serde_json::to_vec(&down_ok).unwrap()))
        .unwrap();
    let down_resp = router.clone().oneshot(down_req).await.unwrap();
    assert_eq!(down_resp.status(), StatusCode::OK);
    let down_body: TierOverridesResponse =
        serde_json::from_slice(&down_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        down_body.effective.get("merge"),
        Some(&TierOverrideLevel::Green)
    );
    assert_eq!(down_body.broadcast_push_count, Some(2));

    // Verify BOTH mock APNs and mock FCM received the downgrade security alert
    let apns_msgs = apns_received.lock().unwrap().clone();
    let fcm_msgs = fcm_received.lock().unwrap().clone();
    assert_eq!(
        apns_msgs.len(),
        1,
        "iOS device must receive APNs tier downgrade alert"
    );
    assert_eq!(apns_msgs[0]["kind"], "tier_downgrade");
    assert_eq!(apns_msgs[0]["category"], "merge");
    assert_eq!(apns_msgs[0]["old_tier"], "orange");
    assert_eq!(apns_msgs[0]["new_tier"], "green");

    assert_eq!(
        fcm_msgs.len(),
        1,
        "Android device must receive FCM tier downgrade alert"
    );
    assert_eq!(fcm_msgs[0]["message"]["data"]["kind"], "tier_downgrade");
    assert_eq!(fcm_msgs[0]["message"]["data"]["category"], "merge");
    assert_eq!(fcm_msgs[0]["message"]["data"]["old_tier"], "orange");
    assert_eq!(fcm_msgs[0]["message"]["data"]["new_tier"], "green");

    // Verify audit.jsonl contains applied downgrade with biometric_verified=true and broadcast_push_count=2
    assert!(
        audit_buf
            .lines()
            .iter()
            .any(|v| v["event"] == "tier_override_changed"
                && v["category"] == "merge"
                && v["old_tier"] == "orange"
                && v["new_tier"] == "green"
                && v["direction"] == "downgrade"
                && v["biometric_verified"] == true
                && v["broadcast_push_count"] == 2),
        "applied downgrade must be audited with biometric_verified=true and broadcast_push_count=2"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
