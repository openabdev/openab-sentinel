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
        device_key_step_up: None,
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
            crate::apns_wiring::aggregate_broadcast_result(&a, &f)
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
    store.set_owner_identities(vec![
        "owner@example.com".to_string(),
        "owner@example".to_string(),
    ]);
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
    // Construct owner_peer via real tailscaled WhoIs JSON -> verify_whois_enforce (PeerPrincipalKind::User).
    let owner_whois = oab_tailnet_identity::parse_whois(
        r#"{"Node":{"StableID":"node-owner-1","Name":"macbook.tailnet.ts.net.","Tags":[]},"UserProfile":{"LoginName":"owner@example.com"}}"#,
    )
    .expect("valid owner WhoIs");
    let owner_policy = oab_tailnet_identity::BindingPolicy::new(
        oab_tailnet_identity::WhoIsMode::Enforce,
        false,
        vec!["owner@example.com".to_string()],
        Vec::<String>::new(),
    );
    let owner_peer = sentinel_gate_core::verify_whois_enforce(
        "100.64.0.10".parse().unwrap(),
        Some(&owner_whois),
        &owner_policy,
        None,
    )
    .expect("owner WhoIs verifies");
    assert!(owner_peer.is_verified_user());

    // === AC4 / B11-F1 & Finding 2: Real WhoIs tagged caller (even with node_name colliding with owner)
    // produces PeerPrincipalKind::Machine and CANNOT self-pair or mutate overrides ===
    let tagged_whois = oab_tailnet_identity::parse_whois(
        r#"{"Node":{"StableID":"node-agent-1","Name":"owner@example.com.tailnet.ts.net.","Tags":["tag:agent-caller"]},"UserProfile":{"LoginName":"owner@example.com"}}"#,
    )
    .expect("valid tagged WhoIs");
    assert_eq!(tagged_whois.user, None, "tagged WhoIs must have user=None");
    let tag_policy = oab_tailnet_identity::BindingPolicy::new(
        oab_tailnet_identity::WhoIsMode::Enforce,
        false,
        Vec::<String>::new(),
        vec!["tag:agent-caller".to_string()],
    );
    let tag_peer = sentinel_gate_core::verify_whois_enforce(
        "100.64.0.20".parse().unwrap(),
        Some(&tagged_whois),
        &tag_policy,
        None,
    )
    .expect("tagged caller passes tag WhoIs policy");
    assert!(!tag_peer.is_verified_user());
    assert_eq!(tag_peer.tailnet_identity, "owner@example");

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

    let tag_put_body = build_signed_override_req(
        "gate.example.test",
        "dev-ios-1",
        "pk_ios1",
        &kp_ios,
        "chg-tagged-machine-collision",
        "comment",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let tag_put_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(tag_peer.clone())
                .body(Body::from(serde_json::to_vec(&tag_put_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        tag_put_resp.status(),
        StatusCode::FORBIDDEN,
        "tagged machine principal colliding with owner string must be rejected on PUT"
    );

    let non_owner_peer = PeerIdentity::new_verified_user(
        "attacker@example.com",
        Some("node-attacker-1".to_string()),
    );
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
    let passkey_audit = audit_buf
        .lines()
        .into_iter()
        .find(|v| v["event"] == "tier_override_changed" && v["change_id"] == "chg-down-ok")
        .expect("tier_override_changed audit for chg-down-ok");
    assert_eq!(passkey_audit["biometric_verified"], true);
    assert_eq!(passkey_audit["step_up_method"], "passkey");
    assert!(passkey_audit.get("step_up_key_id").is_none());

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

#[test]
fn aggregate_broadcast_result_enforces_per_device_accounting_invariant() {
    use sentinel_gate_core::{ApnsSendOutcome, FcmSendOutcome};

    // Dual-registered device: APNs Sent + FCM FailedTransient -> counted once as sent (not failed!)
    let res = crate::apns_wiring::aggregate_broadcast_result(
        &[
            (
                "dev-dual".into(),
                ApnsSendOutcome::Sent {
                    status: 200,
                    apns_id: None,
                    attempts: 1,
                },
            ),
            (
                "dev-both-fail".into(),
                ApnsSendOutcome::FailedTransient {
                    last_status: Some(503),
                    last_error: "unavailable".into(),
                    attempts: 1,
                },
            ),
            (
                "dev-skip".into(),
                ApnsSendOutcome::SkippedEnvMismatch {
                    configured: "production",
                    device_env: Some("sandbox".into()),
                },
            ),
        ],
        &[
            (
                "dev-dual".into(),
                FcmSendOutcome::FailedTransient {
                    last_status: Some(503),
                    last_error: "unavailable".into(),
                    attempts: 1,
                },
            ),
            (
                "dev-both-fail".into(),
                FcmSendOutcome::FailedPermanent {
                    status: 400,
                    reason: Some("invalid".into()),
                    attempts: 1,
                },
            ),
        ],
    );
    assert_eq!(res.attempted_devices, 3);
    assert_eq!(res.sent_devices, 1);
    assert_eq!(res.failed, 1);
    assert_eq!(res.skipped, 1);
    assert_eq!(
        res.attempted_devices,
        res.sent_devices + res.skipped + res.failed
    );
    assert!(!res.unconfigured);
    assert!(!res.audit_failed);
}

#[test]
fn parse_owner_identities_strips_tags_and_normalizes() {
    let parsed = crate::apns_wiring::parse_owner_identities(Some(
        " Alice@Example.COM , tag:agent-caller , , bob@example.com ",
    ));
    assert_eq!(parsed, vec!["alice@example.com", "bob@example.com"]);
    assert!(crate::apns_wiring::parse_owner_identities(None).is_empty());
}

#[tokio::test]
async fn durable_sink_fsync_fault_injection_and_broadcast_audit_recovery_on_replay() {
    use crate::durable::fault::{MemFs, SyncAct};
    use crate::durable::DurableSink;

    let dir = std::env::temp_dir().join(format!(
        "sentinel-tier-override-durable-r3-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.toml");
    let toml_text = minimal_policy_toml("");
    std::fs::write(&policy_path, &toml_text).unwrap();
    let cfg = ap_core::config::load(&toml_text).unwrap();

    // Part A: Real DurableSink fault injection (SyncAct::Err(EIO)) -> 503 and zero state change!
    let mem_fs = MemFs::new();
    let mut params = crate::durable::writer_tests::params();
    params.write_timeout = Duration::from_secs(2);
    let sink = DurableSink::start(Box::new(mem_fs.clone()), params.clone(), Arc::new(|_| {}))
        .expect("durable sink starts");

    let mut app = PtApp::new(
        policy_path.clone(),
        cfg,
        &toml_text,
        crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
        reqwest::Client::new(),
    );
    crate::passthrough::PtApp::set_durable(&mut app, Arc::clone(&sink));

    let gate_cfg = GateConfig::new("gate.example.test", "Sentinel Test")
        .with_expected_origin("https://gate.example.test")
        .with_owner_identities(["owner@example.com"]);
    let store = GateStore::new(gate_cfg);
    let state = ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
    store.set_owner_identities(vec!["owner@example.com".to_string()]);

    let now = OffsetDateTime::now_utc();
    let (kp, pub_b64) = gen_p256_key();
    enroll_device(
        &store,
        "owner@example.com",
        "dev-1",
        "pk_1",
        &kp,
        &pub_b64,
        now,
    );
    let owner_peer =
        PeerIdentity::new_verified_user("owner@example.com", Some("node-1".to_string()));
    let router = state.router();

    // Script EIO on sync_data in the real DurableSink backend!
    mem_fs.script_sync([SyncAct::Err(libc::EIO)]);
    let req_fail = build_signed_override_req(
        "gate.example.test",
        "dev-1",
        "pk_1",
        &kp,
        "chg-durable-eio",
        "comment",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let resp_fail = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&req_fail).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_fail.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "real DurableSink sync_data EIO must fail closed with 503"
    );
    assert_eq!(
        app.policy
            .current()
            .unwrap()
            .snap
            .tier_overrides()
            .effective_tier("comment"),
        ap_core::config::TierLevel::Green,
        "failed DurableSink commit must leave live policy unchanged"
    );
    assert!(
        !dir.join("policy.toml.tier_overrides.json").exists(),
        "failed DurableSink commit must not create sidecar file"
    );

    // Part B: Real FsBackend DurableSink on disk + broadcast-audit failure recovery on replay!
    let audit_dir = dir.join("durable-audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    let fs_backend =
        crate::durable::fs::FsBackend::open(audit_dir.to_str().unwrap()).expect("FsBackend opens");
    let real_fs_sink = DurableSink::start(Box::new(fs_backend), params.clone(), Arc::new(|_| {}))
        .expect("real FsBackend DurableSink starts");

    let cfg_fs = ap_core::config::load(&toml_text).unwrap();
    let mut app_fs = PtApp::new(
        policy_path.clone(),
        cfg_fs,
        &toml_text,
        crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
        reqwest::Client::new(),
    );
    crate::passthrough::PtApp::set_durable(&mut app_fs, Arc::clone(&real_fs_sink));
    let store_fs = GateStore::new(
        GateConfig::new("gate.example.test", "Sentinel Test")
            .with_expected_origin("https://gate.example.test")
            .with_owner_identities(["owner@example.com"]),
    );
    let state_fs = ApnsDaemonState::wire_from_env(&mut app_fs, store_fs.clone()).unwrap();
    store_fs.set_owner_identities(vec!["owner@example.com".to_string()]);
    enroll_device(
        &store_fs,
        "owner@example.com",
        "dev-1",
        "pk_1",
        &kp,
        &pub_b64,
        now,
    );

    // Succeed gating write, verify fsynced segment file on disk contains tier_override_changed!
    let req_ok = build_signed_override_req(
        "gate.example.test",
        "dev-1",
        "pk_1",
        &kp,
        "chg-fs-durable-1",
        "comment",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let resp_ok = state_fs
        .router()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&req_ok).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let seg_contents: String = std::fs::read_dir(&audit_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    assert!(
        seg_contents.contains(r#""kind":"tier_override_change""#),
        "FsBackend durable segment must contain tier_override_change record"
    );
    assert!(
        seg_contents.contains(r#""event":"tier_override_changed""#),
        "FsBackend durable segment must contain tier_override_changed event"
    );
    assert!(
        seg_contents.contains(r#""event":"tier_override_broadcast""#),
        "FsBackend durable segment must contain tier_override_broadcast receipt"
    );

    // Part C: Broadcast-audit failure AFTER gating commit + push succeeded -> 200 OK with
    // broadcast.audit_failed == true, and idempotent replay recovers the receipt!
    struct ToggleAuditControl {
        inner: Arc<dyn sentinel_gate_core::TierOverrideControl>,
        fail_broadcast_audit: Arc<std::sync::atomic::AtomicBool>,
    }
    impl sentinel_gate_core::TierOverrideControl for ToggleAuditControl {
        fn status(
            &self,
        ) -> Result<sentinel_gate_core::TierOverridesResponse, sentinel_gate_core::GateError>
        {
            self.inner.status()
        }
        fn apply_override_atomic(
            &self,
            category: &str,
            target_tier: TierOverrideLevel,
            reset_to_default: bool,
            authorize_downgrade: sentinel_gate_core::DowngradeAuthorizer<'_>,
            build_audit: sentinel_gate_core::TierOverrideAuditBuilder<'_>,
        ) -> Result<sentinel_gate_core::AppliedTierOverride, sentinel_gate_core::GateError>
        {
            self.inner.apply_override_atomic(
                category,
                target_tier,
                reset_to_default,
                authorize_downgrade,
                build_audit,
            )
        }
        fn record_override_audit(
            &self,
            rec: &sentinel_gate_core::TierOverrideAuditInput,
        ) -> Result<(), sentinel_gate_core::GateError> {
            if rec.event == "tier_override_broadcast"
                && self.fail_broadcast_audit.load(Ordering::SeqCst)
            {
                return Err(sentinel_gate_core::GateError::service_unavailable(
                    "injected broadcast audit failure",
                ));
            }
            self.inner.record_override_audit(rec)
        }
    }

    let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let orig_ctrl = store_fs.tier_override_control().unwrap();
    store_fs.set_tier_override_control(Arc::new(ToggleAuditControl {
        inner: orig_ctrl,
        fail_broadcast_audit: Arc::clone(&fail_flag),
    }));

    let req_bcast_fail = build_signed_override_req(
        "gate.example.test",
        "dev-1",
        "pk_1",
        &kp,
        "chg-bcast-audit-recover",
        "label",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let r1 = state_fs
        .router()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&req_bcast_fail).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r1.status(),
        StatusCode::OK,
        "post-push broadcast-audit failure must not return 500/503 after mutation+push succeeded"
    );
    let b1: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r1.into_body(), 65536).await.unwrap())
            .unwrap();
    assert_eq!(
        b1["broadcast"]["audit_failed"], true,
        "broadcast.audit_failed must explicitly surface the receipt persistence failure"
    );

    // Recover audit sink and send idempotent replay -> pending receipt is retried and persisted!
    fail_flag.store(false, Ordering::SeqCst);
    let r2 = state_fs
        .router()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/tier-overrides")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&req_bcast_fail).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r2.into_body(), 65536).await.unwrap())
            .unwrap();
    assert_eq!(
        b2["broadcast"]["audit_failed"], false,
        "replay must recover the pending broadcast receipt and clear audit_failed"
    );

    let seg_after: String = std::fs::read_dir(&audit_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    assert!(
        seg_after.contains("chg-bcast-audit-recover")
            && seg_after.contains(r#""event":"tier_override_broadcast""#),
        "recovered broadcast receipt must be persisted durably on disk"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tier_override_device_key_step_up_downgrade_and_rejections() {
    use sentinel_gate_core::{
        canonical_step_up_key_pop_preimage, canonical_step_up_key_register_device_preimage,
        canonical_step_up_key_rotate_prev_preimage, canonical_tier_override_step_up_preimage,
        DeviceProfile, RegisterStepUpKeyRequest, RegisterStepUpKeyResponse,
        StepUpKeyChallengeRequest, StepUpKeyChallengeResponse, StepUpKeyRotationReason,
        TierOverrideDeviceKeyStepUp, TierOverrideStepUpChallengeRequest,
        TierOverrideStepUpChallengeResponse, TIER_OVERRIDE_STEP_UP_TTL_SECS,
    };

    // 0. Existing DeviceProfile JSON without `step_up_key` deserializes seamlessly.
    let legacy_json = serde_json::json!({
        "device_id": "dev-legacy",
        "tailnet_identity": "owner@example.com",
        "key_id": "key-legacy",
        "public_key_x963_b64": "AAAA",
        "passkey_credential_id": null,
        "apns_environment": null,
        "enrolled_at": "2026-12-01T00:00:00Z",
        "revoked": false
    });
    let legacy_profile: DeviceProfile = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy_profile.step_up_key.is_none());

    let dir = std::env::temp_dir().join(format!(
        "sentinel-tier-override-step-up-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.toml");
    let toml_text = minimal_policy_toml("");
    std::fs::write(&policy_path, &toml_text).unwrap();
    let cfg = ap_core::config::load(&toml_text).unwrap();
    let mut app = PtApp::new(
        policy_path.clone(),
        cfg,
        &toml_text,
        crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
        reqwest::Client::new(),
    );
    let store = GateStore::new(
        GateConfig::new("gate.example.test", "Sentinel Test")
            .with_expected_origin("https://gate.example.test")
            .with_owner_identities(["owner@example.com"]),
    );
    let state = ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
    store.set_owner_identities(vec!["owner@example.com".to_string()]);
    let owner_peer =
        PeerIdentity::new_verified_user("owner@example.com", Some("node-1".to_string()));
    let now = OffsetDateTime::now_utc();
    let (device_kp, device_pub_b64) = gen_p256_key();
    let (step_up_kp, step_up_pub_b64) = gen_p256_key();
    let (step_up_kp_2, step_up_pub_b64_2) = gen_p256_key();
    let (step_up_kp_3, step_up_pub_b64_3) = gen_p256_key();
    let (other_kp, _) = gen_p256_key();
    enroll_device(
        &store,
        "owner@example.com",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        &device_pub_b64,
        now,
    );
    let rng = SystemRandom::new();

    // Track active security push notifications dispatched on registration/rotation.
    #[derive(Clone, Default)]
    struct CountingBroadcaster(Arc<Mutex<Vec<String>>>);
    impl TierOverrideBroadcaster for CountingBroadcaster {
        fn broadcast_tier_override(
            &self,
            notification: sentinel_gate_core::TierOverridePushNotification,
            _now: OffsetDateTime,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = sentinel_gate_core::BroadcastResult> + Send + '_>,
        > {
            let log = Arc::clone(&self.0);
            Box::pin(async move {
                log.lock().unwrap().push(notification.category);
                sentinel_gate_core::BroadcastResult {
                    attempted_devices: 1,
                    sent_devices: 1,
                    ..Default::default()
                }
            })
        }
    }
    let security_pushes = Arc::new(Mutex::new(Vec::new()));
    store
        .set_tier_override_broadcaster(Arc::new(CountingBroadcaster(Arc::clone(&security_pushes))));

    let issue_reg_challenge = {
        let ctr = std::cell::Cell::new(0i64);
        let store_ref = &store;
        let peer_ref = &owner_peer;
        move |at: OffsetDateTime| {
            let n = ctr.get();
            ctr.set(n + 1);
            // Advance per-call timestamp past the 60s rate-limit window while staying unexpired.
            let t = at + time::Duration::seconds(n * 65);
            store_ref
                .issue_step_up_key_challenge(
                    &StepUpKeyChallengeRequest {
                        device_id: "dev-step-up".to_string(),
                    },
                    peer_ref,
                    t,
                )
                .unwrap()
        }
    };

    let build_register_req =
        |su_key_id: &str,
         su_pub_b64: &str,
         challenge: &str,
         rotation_reason: Option<StepUpKeyRotationReason>,
         dev_signer: &EcdsaKeyPair,
         pop_signer: &EcdsaKeyPair,
         prev_signer: Option<(&str, &EcdsaKeyPair)>| {
            let signed_at = format_rfc3339(now);
            let reason_str = rotation_reason
                .unwrap_or(StepUpKeyRotationReason::Initial)
                .as_str();
            let dev_preimage = canonical_step_up_key_register_device_preimage(
                "gate.example.test",
                "dev-step-up",
                "key-step-up",
                su_key_id,
                su_pub_b64,
                challenge,
                reason_str,
                &signed_at,
            )
            .unwrap();
            let pop_preimage = canonical_step_up_key_pop_preimage(
                "gate.example.test",
                "dev-step-up",
                su_key_id,
                su_pub_b64,
                challenge,
                &signed_at,
            )
            .unwrap();
            let dev_sig = dev_signer.sign(&rng, dev_preimage.as_bytes()).unwrap();
            let pop_sig = pop_signer.sign(&rng, pop_preimage.as_bytes()).unwrap();
            let previous_step_up_signature_der_b64 = prev_signer.map(|(prev_kid, prev_kp)| {
                let prev_preimage = canonical_step_up_key_rotate_prev_preimage(
                    "gate.example.test",
                    "dev-step-up",
                    prev_kid,
                    su_key_id,
                    su_pub_b64,
                    challenge,
                    &signed_at,
                )
                .unwrap();
                let s = prev_kp.sign(&rng, prev_preimage.as_bytes()).unwrap();
                STANDARD.encode(s.as_ref())
            });
            RegisterStepUpKeyRequest {
                rp_id: "gate.example.test".to_string(),
                device_id: "dev-step-up".to_string(),
                key_id: "key-step-up".to_string(),
                step_up_key_id: su_key_id.to_string(),
                step_up_public_key_x963_b64: su_pub_b64.to_string(),
                challenge: challenge.to_string(),
                rotation_reason,
                signed_at,
                device_signature_der_b64: STANDARD.encode(dev_sig.as_ref()),
                step_up_pop_signature_der_b64: STANDARD.encode(pop_sig.as_ref()),
                previous_step_up_signature_der_b64,
            }
        };

    let sign_step_up = |signing_kp: &EcdsaKeyPair,
                        su_key_id: &str,
                        change_id: &str,
                        category: &str,
                        target: &str,
                        challenge: &str| {
        let preimage = canonical_tier_override_step_up_preimage(
            "gate.example.test",
            "dev-step-up",
            su_key_id,
            change_id,
            category,
            target,
            challenge,
        )
        .unwrap();
        let sig = signing_kp.sign(&rng, preimage.as_bytes()).unwrap();
        TierOverrideDeviceKeyStepUp {
            challenge: challenge.to_string(),
            signature_der_b64: STANDARD.encode(sig.as_ref()),
        }
    };

    // 1. Unregistered step-up key fails closed + rejected audit records written.
    let err = store
        .issue_step_up_key_challenge(
            &StepUpKeyChallengeRequest {
                device_id: "dev-unknown".to_string(),
            },
            &owner_peer,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "unenrolled_device");

    let err = store
        .issue_tier_override_step_up_challenge(
            &TierOverrideStepUpChallengeRequest {
                device_id: "dev-step-up".to_string(),
                action_binding: TierOverrideActionBinding {
                    change_id: "chg-su-unreg".to_string(),
                    category: "merge".to_string(),
                    target: "green".to_string(),
                },
            },
            &owner_peer,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "step_up_key_not_registered");

    let mut req_unreg = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-unreg",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_unreg.device_key_step_up = Some(TierOverrideDeviceKeyStepUp {
        challenge: "dummy".to_string(),
        signature_der_b64: "AAAA".to_string(),
    });
    let err = store
        .update_tier_override(&req_unreg, &owner_peer, now)
        .unwrap_err();
    // Unissued ("dummy") challenge fails closed with biometric_step_up_required before
    // checking device step_up_key state (does not leak registration status).
    assert_eq!(err.code, "biometric_step_up_required");

    // 2. Wrong rp_id and wrong device rejected on registration.
    let bad_rp_ch = issue_reg_challenge(now);
    let mut req_bad_rp = build_register_req(
        "su-key-bad-rp",
        &step_up_pub_b64,
        &bad_rp_ch.challenge,
        None,
        &device_kp,
        &step_up_kp,
        None,
    );
    req_bad_rp.rp_id = "evil.example.test".to_string();
    let err = store
        .register_step_up_key(&req_bad_rp, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "rp_id_mismatch");

    let mut req_bad_dev = build_register_req(
        "su-key-bad-dev",
        &step_up_pub_b64,
        &bad_rp_ch.challenge,
        None,
        &device_kp,
        &step_up_kp,
        None,
    );
    req_bad_dev.device_id = "dev-missing".to_string();
    let err = store
        .register_step_up_key(&req_bad_dev, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "unenrolled_device");

    // 3. Registering the exact same public key as the legacy device key is rejected.
    let same_ch = issue_reg_challenge(now);
    let req_reuse_legacy = build_register_req(
        "su-key-same",
        &device_pub_b64,
        &same_ch.challenge,
        None,
        &device_kp,
        &device_kp,
        None,
    );
    let err = store
        .register_step_up_key(&req_reuse_legacy, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // 4. Invalid proof-of-possession signature is rejected.
    let pop_ch = issue_reg_challenge(now);
    let req_bad_pop = build_register_req(
        "su-key-bad-pop",
        &step_up_pub_b64,
        &pop_ch.challenge,
        None,
        &device_kp,
        &other_kp,
        None,
    );
    let err = store
        .register_step_up_key(&req_bad_pop, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_signature");

    // 5. Valid HTTP registration challenge + registration succeeds & broadcasts security push.
    let reg_ch_resp = state
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tier-overrides/step-up/key/challenge")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(
                    serde_json::to_vec(&StepUpKeyChallengeRequest {
                        device_id: "dev-step-up".to_string(),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_ch_resp.status(), StatusCode::OK);
    let reg_ch: StepUpKeyChallengeResponse = serde_json::from_slice(
        &axum::body::to_bytes(reg_ch_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();

    let reg_req = build_register_req(
        "su-key-1",
        &step_up_pub_b64,
        &reg_ch.challenge,
        Some(StepUpKeyRotationReason::Initial),
        &device_kp,
        &step_up_kp,
        None,
    );
    let reg_resp = state
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tier-overrides/step-up/key")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&reg_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);
    let reg_json: RegisterStepUpKeyResponse = serde_json::from_slice(
        &axum::body::to_bytes(reg_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reg_json.step_up_key_id, "su-key-1");
    assert!(!reg_json.rotated);
    assert_eq!(reg_json.rotation_reason, StepUpKeyRotationReason::Initial);
    assert_eq!(reg_json.broadcast.sent_devices, 1);
    assert_eq!(
        security_pushes.lock().unwrap().as_slice(),
        &["step_up_key_registered"]
    );

    // Replaying the consumed registration request MUST fail and NOT modify the key.
    let err = store
        .register_step_up_key(&reg_req, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    let issue_challenge = {
        let ctr = std::cell::Cell::new(0i64);
        let store_ref = &store;
        let peer_ref = &owner_peer;
        move |change_id: &str, category: &str, target: &str, at: OffsetDateTime| {
            // Leave already-expired timestamps untouched; otherwise step past the 60s rate window.
            let t = if at < now {
                at
            } else {
                let n = ctr.get();
                ctr.set(n + 1);
                at + time::Duration::seconds(n * 65 + 65)
            };
            store_ref
                .issue_tier_override_step_up_challenge(
                    &TierOverrideStepUpChallengeRequest {
                        device_id: "dev-step-up".to_string(),
                        action_binding: TierOverrideActionBinding {
                            change_id: change_id.to_string(),
                            category: category.to_string(),
                            target: target.to_string(),
                        },
                    },
                    peer_ref,
                    t,
                )
                .unwrap()
        }
    };

    // 6. Cross-purpose challenge matrix: StepUpKeyRegister challenge cannot authorize downgrade;
    // TierOverrideStepUp challenge cannot authorize step-up key registration.
    let cross_reg_ch = issue_reg_challenge(now);
    let mut req_cross_down = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-cross",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_cross_down.device_key_step_up = Some(sign_step_up(
        &step_up_kp,
        "su-key-1",
        "chg-su-cross",
        "merge",
        "green",
        &cross_reg_ch.challenge,
    ));
    let err = store
        .update_tier_override(&req_cross_down, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    let cross_down_ch = issue_challenge("chg-su-cross-2", "merge", "green", now);
    let req_cross_reg = build_register_req(
        "su-key-cross",
        &step_up_pub_b64_2,
        &cross_down_ch.challenge,
        Some(StepUpKeyRotationReason::Voluntary),
        &device_kp,
        &step_up_kp_2,
        Some(("su-key-1", &step_up_kp)),
    );
    let err = store
        .register_step_up_key(&req_cross_reg, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // 7. Missing both proofs -> fails closed.
    let req_missing = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-missing",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    let err = store
        .update_tier_override(&req_missing, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 8. Expired challenge -> rejected.
    let expired_ch = issue_challenge(
        "chg-su-expired",
        "merge",
        "green",
        now - time::Duration::seconds(TIER_OVERRIDE_STEP_UP_TTL_SECS + 5),
    );
    let mut req_expired = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-expired",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_expired.device_key_step_up = Some(sign_step_up(
        &step_up_kp,
        "su-key-1",
        "chg-su-expired",
        "merge",
        "green",
        &expired_ch.challenge,
    ));
    let err = store
        .update_tier_override(&req_expired, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 9. Independent binding failures: change_id, category, and target.
    for (label, ch_cat, ch_tgt, req_cid, req_cat, req_tgt) in [
        (
            "chg-bind-id",
            "merge",
            "green",
            "chg-bind-id-mismatch",
            "merge",
            TierOverrideLevel::Green,
        ),
        (
            "chg-bind-cat",
            "merge",
            "green",
            "chg-bind-cat",
            "delete",
            TierOverrideLevel::Green,
        ),
        (
            "chg-bind-tgt",
            "delete",
            "orange",
            "chg-bind-tgt",
            "delete",
            TierOverrideLevel::Green,
        ),
    ] {
        let bch = issue_challenge(label, ch_cat, ch_tgt, now);
        let mut r = build_signed_override_req(
            "gate.example.test",
            "dev-step-up",
            "key-step-up",
            &device_kp,
            req_cid,
            req_cat,
            Some(req_tgt),
            false,
            now,
            None,
        );
        r.device_key_step_up = Some(sign_step_up(
            &step_up_kp,
            "su-key-1",
            req_cid,
            req_cat,
            req_tgt.as_str(),
            &bch.challenge,
        ));
        let err = store
            .update_tier_override(&r, &owner_peer, now)
            .unwrap_err();
        assert_eq!(
            err.code, "biometric_step_up_required",
            "binding check failed for {label}"
        );
    }

    // 10. Downgrade signed by the LEGACY device key (instead of dedicated step-up key) -> rejected!
    let legacy_sig_ch = issue_challenge("chg-su-legacy-sig", "merge", "green", now);
    let mut req_legacy_sig = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-legacy-sig",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_legacy_sig.device_key_step_up = Some(sign_step_up(
        &device_kp,
        "su-key-1",
        "chg-su-legacy-sig",
        "merge",
        "green",
        &legacy_sig_ch.challenge,
    ));
    let err = store
        .update_tier_override(&req_legacy_sig, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 11. Both passkey_assertion and device_key_step_up provided -> rejected.
    let mut req_both = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-both",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        Some(TierOverridePasskeyAssertion {
            challenge: "c".to_string(),
            credential_id: "cred".to_string(),
            client_data_json_b64: "cd".to_string(),
            authenticator_data_b64: "ad".to_string(),
            signature_b64: "sig".to_string(),
        }),
    );
    req_both.device_key_step_up = Some(TierOverrideDeviceKeyStepUp {
        challenge: "c2".to_string(),
        signature_der_b64: "sig2".to_string(),
    });
    let err = store
        .update_tier_override(&req_both, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // 12. Valid HTTP challenge issuance (returns step_up_key_id) + valid downgrade (Orange -> Green).
    // Verify biometric_verified is FALSE (server does not verify hardware biometric attestation).
    let ch_resp = state
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tier-overrides/step-up/challenge")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(
                    serde_json::to_vec(&TierOverrideStepUpChallengeRequest {
                        device_id: "dev-step-up".to_string(),
                        action_binding: TierOverrideActionBinding {
                            change_id: "chg-su-ok".to_string(),
                            category: "merge".to_string(),
                            target: "green".to_string(),
                        },
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch_json: TierOverrideStepUpChallengeResponse = serde_json::from_slice(
        &axum::body::to_bytes(ch_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ch_json.step_up_key_id, "su-key-1");

    let mut req_ok = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-ok",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_ok.device_key_step_up = Some(sign_step_up(
        &step_up_kp,
        "su-key-1",
        "chg-su-ok",
        "merge",
        "green",
        &ch_json.challenge,
    ));
    let applied = store
        .update_tier_override(&req_ok, &owner_peer, now)
        .unwrap();
    assert_eq!(
        applied.response.effective["merge"],
        TierOverrideLevel::Green
    );
    assert!(
        !applied.audit.biometric_verified,
        "device_key_step_up must NOT set biometric_verified=true without hardware attestation"
    );
    assert_eq!(
        applied.audit.step_up_method.as_deref(),
        Some("device_key_step_up")
    );
    assert_eq!(applied.audit.step_up_key_id.as_deref(), Some("su-key-1"));

    // 13. Upgrade back to Orange -> None-skip serialization check on optional audit fields.
    let req_upgrade = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-upgrade-back",
        "merge",
        Some(TierOverrideLevel::Orange),
        false,
        now,
        None,
    );
    let up = store
        .update_tier_override(&req_upgrade, &owner_peer, now)
        .unwrap();
    let up_json = serde_json::to_value(&up.audit).unwrap();
    assert!(up_json.get("step_up_method").is_none());
    assert!(up_json.get("step_up_key_id").is_none());

    // 14. Issue challenge bound to su-key-1, then test voluntary rotation rules:
    // (a) missing previous_step_up_signature_der_b64 rejected
    // (b) valid voluntary rotation with su-key-1 co-signature succeeds (rotated=true)
    // (c) challenge issued BEFORE rotation fails closed even if signed by new su-key-2!
    let pre_rot_ch = issue_challenge("chg-su-pre-rot", "merge", "green", now);
    assert_eq!(pre_rot_ch.step_up_key_id, "su-key-1");

    let rot_no_cosign_ch = issue_reg_challenge(now);
    let rot_no_cosign = build_register_req(
        "su-key-2",
        &step_up_pub_b64_2,
        &rot_no_cosign_ch.challenge,
        Some(StepUpKeyRotationReason::Voluntary),
        &device_kp,
        &step_up_kp_2,
        None,
    );
    let err = store
        .register_step_up_key(&rot_no_cosign, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_signature");

    let rot_ch_reg = issue_reg_challenge(now);
    let rot_req = build_register_req(
        "su-key-2",
        &step_up_pub_b64_2,
        &rot_ch_reg.challenge,
        Some(StepUpKeyRotationReason::Voluntary),
        &device_kp,
        &step_up_kp_2,
        Some(("su-key-1", &step_up_kp)),
    );
    let rot_resp = store
        .register_step_up_key(&rot_req, &owner_peer, now)
        .unwrap();
    assert!(rot_resp.rotated);
    assert_eq!(rot_resp.step_up_key_id, "su-key-2");
    assert_eq!(rot_resp.rotation_reason, StepUpKeyRotationReason::Voluntary);

    // Challenge issued for su-key-1 MUST fail closed after rotation to su-key-2!
    let mut req_stale_key_ch = build_signed_override_req(
        "gate.example.test",
        "dev-step-up",
        "key-step-up",
        &device_kp,
        "chg-su-pre-rot",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    req_stale_key_ch.device_key_step_up = Some(sign_step_up(
        &step_up_kp_2,
        "su-key-2",
        "chg-su-pre-rot",
        "merge",
        "green",
        &pre_rot_ch.challenge,
    ));
    let err = store
        .update_tier_override(&req_stale_key_ch, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 15. Replaying old voluntary rotation request MUST fail and NOT roll back su-key-2.
    let err = store
        .register_step_up_key(&rot_req, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // 16. Invalidation recovery rotation succeeds with legacy device key only and broadcasts alert.
    let rec_ch = issue_reg_challenge(now);
    let rec_req = build_register_req(
        "su-key-3",
        &step_up_pub_b64_3,
        &rec_ch.challenge,
        Some(StepUpKeyRotationReason::InvalidationRecovery),
        &device_kp,
        &step_up_kp_3,
        None,
    );
    let rec_resp = state
        .router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/tier-overrides/step-up/key")
                .header("content-type", "application/json")
                .extension(owner_peer.clone())
                .body(Body::from(serde_json::to_vec(&rec_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_resp.status(), StatusCode::OK);
    let rec_json: RegisterStepUpKeyResponse = serde_json::from_slice(
        &axum::body::to_bytes(rec_resp.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(rec_json.rotated);
    assert_eq!(
        rec_json.rotation_reason,
        StepUpKeyRotationReason::InvalidationRecovery
    );
    assert_eq!(rec_json.broadcast.sent_devices, 1);
    assert_eq!(
        security_pushes.lock().unwrap().last().map(String::as_str),
        Some("step_up_key_rotated_recovery")
    );

    // 17. B4(a): Wrong-device downgrade (challenge issued for dev-step-up, used by dev-b) -> rejected.
    let (dev_b_kp, dev_b_pub_b64) = gen_p256_key();
    let (dev_b_su_kp, dev_b_su_pub_b64) = gen_p256_key();
    enroll_device(
        &store,
        "owner@example.com",
        "dev-b",
        "key-b",
        &dev_b_kp,
        &dev_b_pub_b64,
        now,
    );
    let dev_b_reg_ch = store
        .issue_step_up_key_challenge(
            &StepUpKeyChallengeRequest {
                device_id: "dev-b".to_string(),
            },
            &owner_peer,
            now,
        )
        .unwrap();
    let dev_b_signed_at = format_rfc3339(now);
    let dev_b_pre = canonical_step_up_key_register_device_preimage(
        "gate.example.test",
        "dev-b",
        "key-b",
        "su-key-b",
        &dev_b_su_pub_b64,
        &dev_b_reg_ch.challenge,
        "initial",
        &dev_b_signed_at,
    )
    .unwrap();
    let dev_b_pop = canonical_step_up_key_pop_preimage(
        "gate.example.test",
        "dev-b",
        "su-key-b",
        &dev_b_su_pub_b64,
        &dev_b_reg_ch.challenge,
        &dev_b_signed_at,
    )
    .unwrap();
    store
        .register_step_up_key(
            &RegisterStepUpKeyRequest {
                rp_id: "gate.example.test".to_string(),
                device_id: "dev-b".to_string(),
                key_id: "key-b".to_string(),
                step_up_key_id: "su-key-b".to_string(),
                step_up_public_key_x963_b64: dev_b_su_pub_b64.clone(),
                challenge: dev_b_reg_ch.challenge,
                rotation_reason: Some(StepUpKeyRotationReason::Initial),
                signed_at: dev_b_signed_at,
                device_signature_der_b64: STANDARD
                    .encode(dev_b_kp.sign(&rng, dev_b_pre.as_bytes()).unwrap().as_ref()),
                step_up_pop_signature_der_b64: STANDARD.encode(
                    dev_b_su_kp
                        .sign(&rng, dev_b_pop.as_bytes())
                        .unwrap()
                        .as_ref(),
                ),
                previous_step_up_signature_der_b64: None,
            },
            &owner_peer,
            now,
        )
        .unwrap();

    let ch_for_a = issue_challenge("chg-wrong-dev", "merge", "green", now);
    let mut req_as_b = build_signed_override_req(
        "gate.example.test",
        "dev-b",
        "key-b",
        &dev_b_kp,
        "chg-wrong-dev",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    let bad_dev_pre = canonical_tier_override_step_up_preimage(
        "gate.example.test",
        "dev-b",
        "su-key-b",
        "chg-wrong-dev",
        "merge",
        "green",
        &ch_for_a.challenge,
    )
    .unwrap();
    req_as_b.device_key_step_up = Some(TierOverrideDeviceKeyStepUp {
        challenge: ch_for_a.challenge,
        signature_der_b64: STANDARD.encode(
            dev_b_su_kp
                .sign(&rng, bad_dev_pre.as_bytes())
                .unwrap()
                .as_ref(),
        ),
    });
    let err = store
        .update_tier_override(&req_as_b, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 18. B4(b): Cross-purpose matrix with Passkey Auth challenge.
    let (pk_kp, pk_pub_b64) = gen_p256_key();
    let pk_cred_id = "cred-b4-cross".to_string();
    store.insert_passkey_credential_for_test(PasskeyCredentialRecord {
        credential_id: pk_cred_id.clone(),
        device_id: "dev-b".to_string(),
        tailnet_identity: "owner@example.com".to_string(),
        public_key_x963_b64: pk_pub_b64,
        sign_count: 0,
        registered_at: format_rfc3339(now),
    });

    // (i) Passkey Auth challenge used as device_key_step_up -> rejected!
    let auth_opts = store
        .issue_passkey_auth_options_with_binding(
            "dev-b",
            "owner@example.com",
            Some(TierOverrideActionBinding {
                change_id: "chg-auth-as-su".to_string(),
                category: "merge".to_string(),
                target: "green".to_string(),
            }),
            now,
        )
        .unwrap();
    let mut req_auth_as_su = build_signed_override_req(
        "gate.example.test",
        "dev-b",
        "key-b",
        &dev_b_kp,
        "chg-auth-as-su",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        None,
    );
    let auth_as_su_pre = canonical_tier_override_step_up_preimage(
        "gate.example.test",
        "dev-b",
        "su-key-b",
        "chg-auth-as-su",
        "merge",
        "green",
        &auth_opts.challenge,
    )
    .unwrap();
    req_auth_as_su.device_key_step_up = Some(TierOverrideDeviceKeyStepUp {
        challenge: auth_opts.challenge,
        signature_der_b64: STANDARD.encode(
            dev_b_su_kp
                .sign(&rng, auth_as_su_pre.as_bytes())
                .unwrap()
                .as_ref(),
        ),
    });
    let err = store
        .update_tier_override(&req_auth_as_su, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // (ii) TierOverrideStepUp challenge used as passkey_assertion -> rejected!
    let su_ch_for_pk = store
        .issue_tier_override_step_up_challenge(
            &TierOverrideStepUpChallengeRequest {
                device_id: "dev-b".to_string(),
                action_binding: TierOverrideActionBinding {
                    change_id: "chg-su-as-pk".to_string(),
                    category: "merge".to_string(),
                    target: "green".to_string(),
                },
            },
            &owner_peer,
            now + time::Duration::seconds(65),
        )
        .unwrap();
    let pk_assertion = build_valid_webauthn_assertion(
        "gate.example.test",
        "https://gate.example.test",
        &su_ch_for_pk.challenge,
        &pk_cred_id,
        &pk_kp,
        0x05,
        1,
    );
    let req_su_as_pk = build_signed_override_req(
        "gate.example.test",
        "dev-b",
        "key-b",
        &dev_b_kp,
        "chg-su-as-pk",
        "merge",
        Some(TierOverrideLevel::Green),
        false,
        now,
        Some(pk_assertion),
    );
    let err = store
        .update_tier_override(&req_su_as_pk, &owner_peer, now)
        .unwrap_err();
    assert_eq!(err.code, "biometric_step_up_required");

    // 19. Verify APNs/FCM payloads render step_up_key_* accurately (not "downgraded orange -> orange").
    let key_notif = sentinel_gate_core::TierOverridePushNotification {
        change_id: "step-up-key:su-key-3".to_string(),
        category: "step_up_key_rotated_recovery".to_string(),
        old_tier: TierOverrideLevel::Orange,
        new_tier: TierOverrideLevel::Orange,
        direction: sentinel_gate_core::TierOverrideDirection::Noop,
        acting_device_id: "dev-step-up".to_string(),
        acting_device_label: "dev-step-up".to_string(),
    };
    let apns_payload = sentinel_gate_core::ApnsTierDowngradePayload::from_notification(&key_notif);
    assert_eq!(apns_payload.kind, "step_up_key_rotated_recovery");
    assert_eq!(apns_payload.aps.alert.title, "Sentinel Security Alert");
    assert!(apns_payload.aps.alert.body.contains("Step-up key event"));
    assert!(!apns_payload.aps.alert.body.contains("downgraded"));

    let fcm_payload =
        sentinel_gate_core::FcmTierDowngradePayload::from_notification("tok", &key_notif);
    assert_eq!(
        fcm_payload.message.data.kind,
        "step_up_key_rotated_recovery"
    );
    assert_eq!(
        fcm_payload.message.notification.title,
        "Sentinel Security Alert"
    );
    assert!(fcm_payload
        .message
        .notification
        .body
        .contains("Step-up key event"));
    assert!(!fcm_payload.message.notification.body.contains("downgraded"));

    let _ = std::fs::remove_dir_all(&dir);
}
