use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use libnearpush::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    truncate_collapse_id, validate_apns_token, ApnsConfig, ApnsDispatcher, ApnsEnvironment,
    ApnsJwtSigner, ApnsSendOutcome, DecisionKind, DeviceProfile, EventStatus, GateConfig,
    GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel, ScanSummary,
    SignedDecisionRequest, APNS_COLLAPSE_ID_MAX_BYTES, APNS_JWT_REFRESH_SECS,
};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_FIXED,
};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower::ServiceExt;

const RP_ID: &str = "sentinel.tailnet.ts.net";
const ALICE: &str = "alice@example.ts.net";
const BOB: &str = "bob@example.ts.net";
const DEVICE_ID: &str = "dev_alice_apns";
const KEY_ID: &str = "key_alice_apns";
const TOKEN_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TOKEN_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

struct TestDeviceKey {
    pair: EcdsaKeyPair,
    pub_x963_b64: String,
    rng: SystemRandom,
}

impl TestDeviceKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
        Self {
            pair,
            pub_x963_b64,
            rng,
        }
    }

    fn sign_der_b64(&self, msg: &[u8]) -> String {
        let sig = self.pair.sign(&self.rng, msg).unwrap();
        STANDARD.encode(sig.as_ref())
    }
}

fn generate_test_apns_p8() -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = pair.public_key().as_ref().to_vec();
    let b64 = STANDARD.encode(pkcs8.as_ref());
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n");
    (pem, pub_bytes)
}

fn make_store() -> GateStore {
    GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"))
}

fn make_app(store: GateStore, peer: Option<PeerIdentity>) -> Router {
    let router = build_router(store);
    if let Some(identity) = peer {
        router.layer(Extension(identity))
    } else {
        router
    }
}

fn enroll_alice(store: &GateStore, key: &TestDeviceKey, initial_token: Option<&str>) {
    let now = OffsetDateTime::now_utc();
    let opts = store.issue_pairing_challenge(ALICE, now).unwrap();
    let preimage = canonical_pairing_preimage(
        RP_ID,
        &ALICE.to_ascii_lowercase(),
        DEVICE_ID,
        KEY_ID,
        &opts.challenge,
    )
    .unwrap();
    let req = PairingCompleteRequest {
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        passkey_credential_id: None,
        apns_token: initial_token.map(str::to_string),
        apns_environment: initial_token.map(|_| "production".to_string()),
        simulated: false,
    };
    store.enroll_device(&req, ALICE, now).unwrap();
}

fn sample_event(id: &str, now: OffsetDateTime) -> PublishEventInput {
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-secret-caller".to_string(),
        target: "github.com/openabdev/secret-repo".to_string(),
        action: "POST /repos/pulls/merge".to_string(),
        title: "Merge secret production release".to_string(),
        payload_ref: "sha256:deadbeefsecret".to_string(),
        reason: "Requires owner approval".to_string(),
        risk: RiskLevel::Red,
        scan: ScanSummary {
            hits: std::collections::BTreeMap::from([("secret-rule".to_string(), 1)]),
            escalated: true,
        },
        expiry: format_rfc3339(now + time::Duration::minutes(10)),
    }
}

#[derive(Clone, Debug)]
struct CapturedApnsRequest {
    token: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockApnsState {
    requests: Arc<Mutex<Vec<CapturedApnsRequest>>>,
    responses: Arc<Mutex<Vec<(u16, Option<Value>, Option<&'static str>)>>>,
}

impl MockApnsState {
    fn new(responses: Vec<(u16, Option<Value>, Option<&'static str>)>) -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(responses)),
        }
    }

    fn captured(&self) -> Vec<CapturedApnsRequest> {
        self.requests.lock().unwrap().clone()
    }
}

async fn mock_apns_handler(
    State(state): State<MockApnsState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let bytes = to_bytes(body, 64 * 1024).await.unwrap().to_vec();
    state.requests.lock().unwrap().push(CapturedApnsRequest {
        token,
        headers,
        body: bytes,
    });
    let (status, json_body, apns_id) = {
        let mut queue = state.responses.lock().unwrap();
        if queue.is_empty() {
            (200, None, Some("mock-apns-id-default"))
        } else {
            queue.remove(0)
        }
    };
    let status = StatusCode::from_u16(status).unwrap();
    let mut resp = if let Some(b) = json_body {
        (status, Json(b)).into_response()
    } else {
        status.into_response()
    };
    if let Some(id) = apns_id {
        resp.headers_mut().insert("apns-id", id.parse().unwrap());
    }
    resp
}

async fn spawn_mock_apns(state: MockApnsState) -> String {
    let app = Router::new()
        .route("/3/device/{token}", post(mock_apns_handler))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn device_token_register_overwrite_unregister_and_validation() {
    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, None);

    let alice_app = make_app(store.clone(), Some(PeerIdentity::new(ALICE, None)));
    let bob_app = make_app(store.clone(), Some(PeerIdentity::new(BOB, None)));
    let unauth_app = make_app(store.clone(), None);

    // Unauthenticated rejected 403
    let resp = unauth_app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"apns_token": TOKEN_A, "apns_environment": "sandbox"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Wrong owner rejected 403 on PATCH and DELETE
    let resp = bob_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"apns_token": TOKEN_A}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = bob_app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Invalid token formats rejected 400
    for bad in [
        "",
        "not-hex-token",
        "abcd1234",
        &"a".repeat(33),
        &"a".repeat(258),
        " 0123456789abcdef0123456789abcdef",
    ] {
        assert!(
            validate_apns_token(bad).is_err(),
            "expected error for {bad:?}"
        );
        let resp = alice_app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"apns_token": bad}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // Invalid environment rejected 400
    let resp = alice_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"apns_token": TOKEN_A, "apns_environment": "staging"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Register (uppercase normalized to lowercase)
    let resp = alice_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "apns_token": TOKEN_A.to_ascii_uppercase(),
                        "apns_environment": "Sandbox"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    let profile: DeviceProfile = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(profile.apns_token.as_deref(), Some(TOKEN_A));
    assert_eq!(profile.apns_environment.as_deref(), Some("sandbox"));

    // Overwrite token
    let resp = alice_app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "apns_token": TOKEN_B,
                        "apns_environment": "production"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        store.get_device(DEVICE_ID).unwrap().apns_token.as_deref(),
        Some(TOKEN_B)
    );

    // Unregister token
    let resp = alice_app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(store.get_device(DEVICE_ID).unwrap().apns_token, None);

    // Revoked device rejects both PATCH and DELETE
    store
        .revoke_device(DEVICE_ID, ALICE, OffsetDateTime::now_utc())
        .unwrap();
    let resp = alice_app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[test]
fn apns_config_debug_redacts_key_and_jwt_caches() {
    let (pem, pub_bytes) = generate_test_apns_p8();
    let cfg = ApnsConfig::new(
        "KEY1234567",
        "TEAM123456",
        "com.ttmuse.sentinel",
        pem.clone(),
        ApnsEnvironment::Production,
    );
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    assert!(dbg.contains("<redacted>"));

    let signer = ApnsJwtSigner::from_pem("KEY1234567".into(), "TEAM123456".into(), &pem).unwrap();
    let t1 = signer.token_at(1_700_000_000).unwrap();
    let t2 = signer
        .token_at(1_700_000_000 + APNS_JWT_REFRESH_SECS - 1)
        .unwrap();
    let t3 = signer
        .token_at(1_700_000_000 + APNS_JWT_REFRESH_SECS)
        .unwrap();
    assert_eq!(t1, t2);
    assert_ne!(t1, t3);

    // Verify ES256 signature against public key
    let parts: Vec<&str> = t1.split('.').collect();
    assert_eq!(parts.len(), 3);
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_bytes)
        .verify(signing_input.as_bytes(), &sig)
        .expect("JWT ES256 signature must verify");
}

#[test]
fn collapse_id_truncates_on_utf8_boundary() {
    let long = "a".repeat(100);
    assert_eq!(
        truncate_collapse_id(&long).len(),
        APNS_COLLAPSE_ID_MAX_BYTES
    );
    let emoji = "é".repeat(50); // 2 bytes each
    let truncated = truncate_collapse_id(&emoji);
    assert!(truncated.len() <= APNS_COLLAPSE_ID_MAX_BYTES);
    assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());
}

#[tokio::test]
async fn mock_apns_200_jwt_headers_and_wakeup_only_payload() {
    let (pem, pub_bytes) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![(200, None, Some("apns-uuid-1"))]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    let cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(2, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();
    let (_pub, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_secret_123", now), now)
        .await
        .unwrap();

    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0],
        (
            DEVICE_ID.to_string(),
            ApnsSendOutcome::Sent {
                status: 200,
                apns_id: Some("apns-uuid-1".to_string()),
                attempts: 1,
            }
        )
    );

    let captured = mock.captured();
    assert_eq!(captured.len(), 1);
    let req = &captured[0];
    assert_eq!(req.token, TOKEN_A);
    assert_eq!(
        req.headers.get("apns-topic").unwrap().to_str().unwrap(),
        "com.ttmuse.sentinel"
    );
    assert_eq!(
        req.headers.get("apns-push-type").unwrap().to_str().unwrap(),
        "background"
    );
    assert_eq!(
        req.headers.get("apns-priority").unwrap().to_str().unwrap(),
        "5"
    );
    assert_eq!(
        req.headers
            .get("apns-collapse-id")
            .unwrap()
            .to_str()
            .unwrap(),
        "evt_secret_123"
    );

    // Verify ES256 JWT header, claims, and signature
    let auth = req.headers.get("authorization").unwrap().to_str().unwrap();
    let jwt = auth.strip_prefix("bearer ").expect("bearer prefix");
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "TESTKEYID1");
    assert_eq!(claims["iss"], "TESTTEAM01");
    assert!(claims["iat"].is_i64());
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pub_bytes)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
        .expect("JWT signature valid");

    // Verify strictly wakeup-only payload with zero sensitive fields
    let payload: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(payload, json!({ "aps": { "content-available": 1 } }));
    let raw_body = String::from_utf8(req.body.clone()).unwrap();
    assert!(!raw_body.contains("secret"));
    assert!(!raw_body.contains("Merge"));
    assert!(!raw_body.contains("github"));
    assert!(!raw_body.contains("deadbeef"));

    // Verify audit log never leaks raw device token
    for entry in store.audit_log() {
        let serialized = serde_json::to_string(&entry).unwrap();
        assert!(!serialized.contains(TOKEN_A));
    }
}

#[tokio::test]
async fn mock_apns_410_and_400_bad_token_invalidate_token_safely() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![
        (410, Some(json!({"reason": "Unregistered"})), None),
        (400, Some(json!({"reason": "BadDeviceToken"})), None),
    ]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    let cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(2, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();
    // 410 removes TOKEN_A (no retries)
    let (_pub, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_410", now), now)
        .await
        .unwrap();
    assert!(matches!(
        outcomes[0].1,
        ApnsSendOutcome::Unregistered {
            status: 410,
            attempts: 1,
            ..
        }
    ));
    assert_eq!(store.get_device(DEVICE_ID).unwrap().apns_token, None);

    // Re-register TOKEN_B and verify 400 BadDeviceToken also removes it
    store
        .update_apns(DEVICE_ID, ALICE, TOKEN_B.to_string(), None, now)
        .unwrap();
    let (_pub, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_bad_tok", now), now)
        .await
        .unwrap();
    assert!(matches!(
        outcomes[0].1,
        ApnsSendOutcome::Unregistered {
            status: 400,
            attempts: 1,
            ..
        }
    ));
    assert_eq!(store.get_device(DEVICE_ID).unwrap().apns_token, None);

    // Verify invalidate_apns_token does NOT clobber a concurrently rotated token
    store
        .update_apns(DEVICE_ID, ALICE, TOKEN_B.to_string(), None, now)
        .unwrap();
    assert!(!store.invalidate_apns_token(DEVICE_ID, TOKEN_A, now));
    assert_eq!(
        store.get_device(DEVICE_ID).unwrap().apns_token.as_deref(),
        Some(TOKEN_B)
    );
}

#[tokio::test]
async fn mock_apns_retries_bounded_on_429_and_5xx_and_not_on_403() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![
        // Test 1: 429 -> 503 -> 200 succeeds on attempt 3
        (429, Some(json!({"reason": "TooManyRequests"})), None),
        (503, Some(json!({"reason": "ServiceUnavailable"})), None),
        (200, None, Some("recovered")),
        // Test 2: persistent 500 stops at max_retries + 1 (3 attempts)
        (500, Some(json!({"reason": "InternalServerError"})), None),
        (500, Some(json!({"reason": "InternalServerError"})), None),
        (500, Some(json!({"reason": "InternalServerError"})), None),
        // Test 3: 403 permanent error does NOT retry (1 attempt)
        (403, Some(json!({"reason": "InvalidProviderToken"})), None),
    ]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    let cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(2, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store, Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();

    let (_, o1) = dispatcher
        .publish_and_notify(sample_event("evt_retry_ok", now), now)
        .await
        .unwrap();
    assert_eq!(
        o1[0].1,
        ApnsSendOutcome::Sent {
            status: 200,
            apns_id: Some("recovered".to_string()),
            attempts: 3,
        }
    );

    let (_, o2) = dispatcher
        .publish_and_notify(sample_event("evt_retry_fail", now), now)
        .await
        .unwrap();
    assert!(matches!(
        o2[0].1,
        ApnsSendOutcome::FailedTransient {
            last_status: Some(500),
            attempts: 3,
            ..
        }
    ));

    let (_, o3) = dispatcher
        .publish_and_notify(sample_event("evt_perm_403", now), now)
        .await
        .unwrap();
    assert!(matches!(
        o3[0].1,
        ApnsSendOutcome::FailedPermanent {
            status: 403,
            attempts: 1,
            ..
        }
    ));

    assert_eq!(mock.captured().len(), 7);
}

#[tokio::test]
async fn trigger_suppresses_push_when_live_session_exists() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![(200, None, Some("offline-push"))]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    let cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();

    // Live WS session => NO push
    let guard = store.ws_connected_device(DEVICE_ID).unwrap();
    let (pub_online, outcomes_online) = dispatcher
        .publish_and_notify(sample_event("evt_online", now), now)
        .await
        .unwrap();
    assert_eq!(pub_online.should_send_apns.get(DEVICE_ID), Some(&false));
    assert!(outcomes_online.is_empty());
    assert_eq!(mock.captured().len(), 0);

    // WS disconnects => push IS sent
    drop(guard);
    let (pub_offline, outcomes_offline) = dispatcher
        .publish_and_notify(sample_event("evt_offline", now), now)
        .await
        .unwrap();
    assert_eq!(pub_offline.should_send_apns.get(DEVICE_ID), Some(&true));
    assert_eq!(outcomes_offline.len(), 1);
    assert_eq!(mock.captured().len(), 1);
}

#[tokio::test]
async fn missing_apns_config_degrades_gracefully_and_approval_flow_succeeds() {
    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    // Missing config => disabled, no error
    let dispatcher = ApnsDispatcher::new(store.clone(), None).unwrap();
    assert!(!dispatcher.is_enabled());

    let now = OffsetDateTime::now_utc();
    let (published, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_degraded", now), now)
        .await
        .unwrap();
    assert_eq!(published.event.status, EventStatus::Pending);
    assert!(outcomes.is_empty());

    // Gate approval decision flow is 100% unaffected
    let signed_at = format_rfc3339(now);
    let preimage = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        "dec_degraded_1",
        "evt_degraded",
        DecisionKind::Approve,
        &signed_at,
    )
    .unwrap();
    let req = SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        decision_id: "dec_degraded_1".to_string(),
        event_id: "evt_degraded".to_string(),
        decision: DecisionKind::Approve,
        signed_at,
        signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        owner_presence_verified: true,
        simulated: false,
    };
    let outcome = store.submit_decision(&req, ALICE, now).unwrap();
    assert_eq!(outcome.status, EventStatus::Approved);
}
