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
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1_SIGNING,
    ECDSA_P256_SHA256_FIXED,
};
use sentinel_gate_core::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    truncate_collapse_id, validate_apns_token, ApnsConfig, ApnsDispatcher, ApnsEnvironment,
    ApnsJwtSigner, ApnsSendOutcome, DecisionKind, DeviceProfile, EventStatus, GateConfig,
    GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel, ScanSummary,
    SignedDecisionRequest, APNS_COLLAPSE_ID_MAX_BYTES, APNS_JWT_REFRESH_SECS, MAX_APNS_RETRIES,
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
    GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]))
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
        fcm_token: None,
        locale: None,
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
        visibility: None,
        raw_action: None,
        github_login: None,
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

#[derive(Clone, Debug)]
struct CapturedApnsRequest {
    token: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

type MockResponse = (u16, Option<Value>, Option<&'static str>);

#[derive(Clone)]
struct MockApnsState {
    requests: Arc<Mutex<Vec<CapturedApnsRequest>>>,
    responses: Arc<Mutex<Vec<MockResponse>>>,
}

impl MockApnsState {
    fn new(responses: Vec<MockResponse>) -> Self {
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

    let alice_app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let bob_app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(BOB, None)),
    );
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
    let profile_json: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(profile_json.get("apns_token").is_none());
    let profile: DeviceProfile = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        store.get_device(DEVICE_ID).unwrap().apns_token.as_deref(),
        Some(TOKEN_A)
    );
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
    let cleared = store.get_device(DEVICE_ID).unwrap();
    assert_eq!(cleared.apns_token, None);
    assert_eq!(cleared.apns_environment, None);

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
        .publish_and_notify(sample_event("evt_123", now), now)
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
        "alert"
    );
    assert_eq!(
        req.headers.get("apns-priority").unwrap().to_str().unwrap(),
        "10"
    );
    assert_eq!(
        req.headers
            .get("apns-collapse-id")
            .unwrap()
            .to_str()
            .unwrap(),
        "evt_123"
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

    // Verify alert payload with static generic tier-labeled copy, event_id, final_tier, and zero sensitive fields
    let payload: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(
        payload,
        json!({
            "aps": {
                "alert": {
                    "title": "🔴 Sentinel · Red",
                    "body": "New approval request",
                    "title-loc-key": "notif_wakeup_title_red",
                    "loc-key": "notif_wakeup_body"
                },
                "sound": "default",
                "category": "sentinel_approval_wakeup_red"
            },
            "event_id": "evt_123",
            "final_tier": "red"
        })
    );
    let raw_body = String::from_utf8(req.body.clone()).unwrap();
    assert!(!raw_body.contains("content-available"));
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
async fn tokenless_device_emits_skipped_no_token_apns_audit_record() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    // Enrolled without an APNs token
    enroll_alice(&store, &key, None);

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
    let (_pub, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_no_tok", now), now)
        .await
        .unwrap();

    assert!(outcomes.is_empty());
    assert!(mock.captured().is_empty());
    assert!(store.audit_log().iter().any(|r| {
        r.kind == "apns_push"
            && r.device_id.as_deref() == Some(DEVICE_ID)
            && r.event_id.as_deref() == Some("evt_no_tok")
            && r.outcome == "skipped_no_token"
            && r.reason.as_deref() == Some("missing_apns_token")
    }));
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
async fn trigger_always_sends_push_even_when_live_session_exists() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![
        (200, None, Some("online-push")),
        (200, None, Some("offline-push")),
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
    .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();

    // Live WS session => push is STILL sent (client deduplicates in foreground)
    let guard = store.ws_connected_device(DEVICE_ID).unwrap();
    let (pub_online, outcomes_online) = dispatcher
        .publish_and_notify(sample_event("evt_online", now), now)
        .await
        .unwrap();
    assert_eq!(pub_online.should_send_apns.get(DEVICE_ID), Some(&true));
    assert_eq!(outcomes_online.len(), 1);
    assert_eq!(mock.captured().len(), 1);

    // WS disconnects => push is ALSO sent
    drop(guard);
    let (pub_offline, outcomes_offline) = dispatcher
        .publish_and_notify(sample_event("evt_offline", now), now)
        .await
        .unwrap();
    assert_eq!(pub_offline.should_send_apns.get(DEVICE_ID), Some(&true));
    assert_eq!(outcomes_offline.len(), 1);
    assert_eq!(mock.captured().len(), 2);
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

#[test]
fn enroll_device_validates_and_normalizes_apns_fields() {
    let store = make_store();
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();

    let make_req = |apns_token: Option<&str>, apns_environment: Option<&str>| {
        let opts = store.issue_pairing_challenge(ALICE, now).unwrap();
        let preimage = canonical_pairing_preimage(
            RP_ID,
            &ALICE.to_ascii_lowercase(),
            DEVICE_ID,
            KEY_ID,
            &opts.challenge,
        )
        .unwrap();
        PairingCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            public_key_x963_b64: key.pub_x963_b64.clone(),
            challenge: opts.challenge,
            challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
            passkey_credential_id: None,
            apns_token: apns_token.map(str::to_string),
            apns_environment: apns_environment.map(str::to_string),
            fcm_token: None,
            locale: None,
            simulated: false,
        }
    };

    // Malformed token is rejected at enrollment
    let bad_tok_req = make_req(Some("not-a-hex-token"), Some("production"));
    assert!(store.enroll_device(&bad_tok_req, ALICE, now).is_err());
    assert!(store.get_device(DEVICE_ID).is_none());

    // Invalid environment is rejected at enrollment
    let bad_env_req = make_req(Some(TOKEN_A), Some("staging"));
    assert!(store.enroll_device(&bad_env_req, ALICE, now).is_err());
    assert!(store.get_device(DEVICE_ID).is_none());

    // Valid uppercase token and mixed-case environment are accepted and normalized
    let ok_req = make_req(Some(&TOKEN_A.to_ascii_uppercase()), Some("Sandbox"));
    let enrolled = store.enroll_device(&ok_req, ALICE, now).unwrap();
    assert_eq!(enrolled.apns_token.as_deref(), Some(TOKEN_A));
    assert_eq!(enrolled.apns_environment.as_deref(), Some("sandbox"));
}

#[tokio::test]
async fn env_mismatch_and_unset_env_skip_without_invalidating_token() {
    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![(400, Some(json!({"reason": "BadDeviceToken"})), None)]);
    let endpoint = spawn_mock_apns(mock.clone()).await;
    let now = OffsetDateTime::now_utc();

    // Case 1: device registered as sandbox, sender configured for production
    let store_mismatch = make_store();
    let key1 = TestDeviceKey::generate();
    let opts1 = store_mismatch.issue_pairing_challenge(ALICE, now).unwrap();
    let pre1 = canonical_pairing_preimage(
        RP_ID,
        &ALICE.to_ascii_lowercase(),
        DEVICE_ID,
        KEY_ID,
        &opts1.challenge,
    )
    .unwrap();
    store_mismatch
        .enroll_device(
            &PairingCompleteRequest {
                device_id: DEVICE_ID.to_string(),
                key_id: KEY_ID.to_string(),
                public_key_x963_b64: key1.pub_x963_b64.clone(),
                challenge: opts1.challenge,
                challenge_signature_der_b64: key1.sign_der_b64(pre1.as_bytes()),
                passkey_credential_id: None,
                apns_token: Some(TOKEN_A.to_string()),
                apns_environment: Some("sandbox".to_string()),
                fcm_token: None,
                locale: None,
                simulated: false,
            },
            ALICE,
            now,
        )
        .unwrap();

    let cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem.clone(),
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint.clone())
    .with_retry_policy(0, Duration::from_millis(0));
    let dispatcher = ApnsDispatcher::new(store_mismatch.clone(), Some(cfg)).unwrap();

    let (_, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_env_mismatch", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0].1,
        ApnsSendOutcome::SkippedEnvMismatch {
            configured: "production",
            device_env: Some("sandbox".to_string()),
        }
    );
    assert_eq!(mock.captured().len(), 0);
    assert_eq!(
        store_mismatch
            .get_device(DEVICE_ID)
            .unwrap()
            .apns_token
            .as_deref(),
        Some(TOKEN_A)
    );
    assert!(store_mismatch.audit_log().iter().any(|r| {
        r.kind == "apns_push"
            && r.event_id.as_deref() == Some("evt_env_mismatch")
            && r.outcome == "skipped_env_mismatch"
    }));

    // Case 2: device apns_environment is unset (None), sender configured for production
    let store_unset = make_store();
    let key2 = TestDeviceKey::generate();
    let opts2 = store_unset.issue_pairing_challenge(ALICE, now).unwrap();
    let pre2 = canonical_pairing_preimage(
        RP_ID,
        &ALICE.to_ascii_lowercase(),
        DEVICE_ID,
        KEY_ID,
        &opts2.challenge,
    )
    .unwrap();
    store_unset
        .enroll_device(
            &PairingCompleteRequest {
                device_id: DEVICE_ID.to_string(),
                key_id: KEY_ID.to_string(),
                public_key_x963_b64: key2.pub_x963_b64.clone(),
                challenge: opts2.challenge,
                challenge_signature_der_b64: key2.sign_der_b64(pre2.as_bytes()),
                passkey_credential_id: None,
                apns_token: Some(TOKEN_B.to_string()),
                apns_environment: None,
                fcm_token: None,
                locale: None,
                simulated: false,
            },
            ALICE,
            now,
        )
        .unwrap();

    let cfg2 = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(0, Duration::from_millis(0));
    let dispatcher2 = ApnsDispatcher::new(store_unset.clone(), Some(cfg2)).unwrap();

    let (_, outcomes2) = dispatcher2
        .publish_and_notify(sample_event("evt_env_unset", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes2.len(), 1);
    assert_eq!(
        outcomes2[0].1,
        ApnsSendOutcome::SkippedEnvMismatch {
            configured: "production",
            device_env: None,
        }
    );
    assert_eq!(mock.captured().len(), 0);
    assert_eq!(
        store_unset
            .get_device(DEVICE_ID)
            .unwrap()
            .apns_token
            .as_deref(),
        Some(TOKEN_B)
    );
    assert!(store_unset.audit_log().iter().any(|r| {
        r.kind == "apns_push"
            && r.event_id.as_deref() == Some("evt_env_unset")
            && r.outcome == "skipped_env_mismatch"
    }));
}

#[tokio::test]
async fn retry_policy_is_capped_at_max_apns_retries() {
    let (pem, _) = generate_test_apns_p8();
    let cfg_clamped = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem.clone(),
        ApnsEnvironment::Production,
    )
    .with_retry_policy(100, Duration::from_millis(0));
    assert_eq!(cfg_clamped.max_retries, MAX_APNS_RETRIES);

    // Even direct struct field mutation is capped inside ApnsClient::new
    let responses: Vec<(u16, Option<Value>, Option<&'static str>)> = (0..10)
        .map(|_| (500, Some(json!({"reason": "InternalServerError"})), None))
        .collect();
    let mock = MockApnsState::new(responses);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let key = TestDeviceKey::generate();
    enroll_alice(&store, &key, Some(TOKEN_A));

    let mut cfg = ApnsConfig::new(
        "TESTKEYID1",
        "TESTTEAM01",
        "com.ttmuse.sentinel",
        pem,
        ApnsEnvironment::Production,
    )
    .with_endpoint_override(endpoint)
    .with_retry_policy(0, Duration::from_millis(0));
    cfg.max_retries = 100;

    let dispatcher = ApnsDispatcher::new(store, Some(cfg)).unwrap();
    let now = OffsetDateTime::now_utc();
    let (_, outcomes) = dispatcher
        .publish_and_notify(sample_event("evt_retry_cap", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(
        outcomes[0].1,
        ApnsSendOutcome::FailedTransient {
            last_status: Some(500),
            attempts,
            ..
        } if attempts == MAX_APNS_RETRIES + 1
    ));
    assert_eq!(mock.captured().len(), MAX_APNS_RETRIES + 1);
}

#[tokio::test]
async fn apns_wakeup_carries_final_tier_and_generic_title_for_all_three_tiers_and_zero_secrets() {
    let (pem, _pub_bytes) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![
        (200, None, Some("apns-green")),
        (200, None, Some("apns-orange")),
        (200, None, Some("apns-red")),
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
    .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = ApnsDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let now = OffsetDateTime::now_utc();
    let cases = [
        (
            "evt_tier_green",
            RiskLevel::None,
            Some("2099-01-01T00:01:00Z".to_string()),
            "green",
            "🟢 Sentinel · Green",
            "notif_wakeup_title_green",
            "sentinel_approval_wakeup_green",
        ),
        (
            "evt_tier_orange",
            RiskLevel::Orange,
            None,
            "orange",
            "🟠 Sentinel · Orange",
            "notif_wakeup_title_orange",
            "sentinel_approval_wakeup_orange",
        ),
        (
            "evt_tier_red",
            RiskLevel::Red,
            None,
            "red",
            "🔴 Sentinel · Red",
            "notif_wakeup_title_red",
            "sentinel_approval_wakeup_red",
        ),
    ];

    for (
        evt_id,
        risk,
        autopilot_deadline,
        expected_tier,
        expected_title,
        expected_loc_key,
        expected_category,
    ) in cases
    {
        let mut ev = sample_event(evt_id, now);
        ev.risk = risk;
        ev.autopilot_deadline_at = autopilot_deadline;
        ev.title = "SECRET_REPO_TITLE_PR_999".to_string();
        ev.target = "secret-org/secret-repo".to_string();
        ev.action = "github.pull_request.merge".to_string();
        ev.reason = "SECRET_REASON_TOKEN_XYZ".to_string();

        let (_published, outcomes) = dispatcher.publish_and_notify(ev, now).await.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0].1,
            ApnsSendOutcome::Sent { status: 200, .. }
        ));

        let captured = mock.captured();
        let req = captured.last().unwrap();
        assert_eq!(
            req.headers.get("apns-push-type").unwrap().to_str().unwrap(),
            "alert"
        );
        assert_eq!(
            req.headers.get("apns-priority").unwrap().to_str().unwrap(),
            "10"
        );
        assert_eq!(
            req.headers
                .get("apns-collapse-id")
                .unwrap()
                .to_str()
                .unwrap(),
            evt_id
        );

        let raw_body = std::str::from_utf8(&req.body).unwrap();
        for secret in [
            "SECRET_REPO_TITLE_PR_999",
            "secret-org/secret-repo",
            "github.pull_request.merge",
            "SECRET_REASON_TOKEN_XYZ",
            "sha256:deadbeef",
        ] {
            assert!(
                !raw_body.contains(secret),
                "sensitive field {secret} leaked into APNs payload"
            );
        }

        let payload: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            payload,
            json!({
                "aps": {
                    "alert": {
                        "title": expected_title,
                        "body": "New approval request",
                        "title-loc-key": expected_loc_key,
                        "loc-key": "notif_wakeup_body"
                    },
                    "sound": "default",
                    "category": expected_category
                },
                "event_id": evt_id,
                "final_tier": expected_tier
            })
        );
    }

    // Absent tier (`None`) falls back safely to neutral title/loc-key and omits `final_tier`
    let neutral = sentinel_gate_core::ApnsWakeupPayload::wakeup_with_tier("evt_neutral_tier", None);
    let neutral_val = serde_json::to_value(&neutral).unwrap();
    assert_eq!(
        neutral_val,
        json!({
            "aps": {
                "alert": {
                    "title": "Sentinel",
                    "body": "New approval request",
                    "title-loc-key": "notif_wakeup_title",
                    "loc-key": "notif_wakeup_body"
                },
                "sound": "default",
                "category": "sentinel_approval_wakeup"
            },
            "event_id": "evt_neutral_tier"
        })
    );
}

#[tokio::test]
async fn apns_ignore_green_notifications_full_matrix_silences_only_on_on_green() {
    use sentinel_gate_core::{AutopilotControl, AutopilotMode, AutopilotStatusResponse, GateError};

    struct MatrixAutopilot {
        mode: Mutex<AutopilotMode>,
    }

    impl AutopilotControl for MatrixAutopilot {
        fn status(&self) -> Result<AutopilotStatusResponse, GateError> {
            let mode = *self.mode.lock().unwrap();
            Ok(AutopilotStatusResponse {
                mode,
                disk_mode: AutopilotMode::Off,
                overridden: mode != AutopilotMode::Off,
                pending_window_secs: 15,
                policy_generation: 1,
                orange_locked: true,
                active_scope: vec![],
                ignore_green_notifications: false,
            })
        }

        fn set_mode(
            &self,
            mode: AutopilotMode,
            _actor: &str,
            _device_id: &str,
            _change_id: &str,
            _signed_at: &str,
            _owner_presence_verified: bool,
        ) -> Result<AutopilotStatusResponse, GateError> {
            *self.mode.lock().unwrap() = mode;
            self.status()
        }
    }

    let (pem, _) = generate_test_apns_p8();
    let mock = MockApnsState::new(vec![(200, None, Some("apns-matrix")); 11]);
    let endpoint = spawn_mock_apns(mock.clone()).await;

    let store = make_store();
    let ap_ctrl = Arc::new(MatrixAutopilot {
        mode: Mutex::new(AutopilotMode::Off),
    });
    store.set_autopilot_control(ap_ctrl.clone());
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
    let mut expected_total_sent = 0usize;

    for autopilot_mode in [AutopilotMode::Off, AutopilotMode::Green] {
        *ap_ctrl.mode.lock().unwrap() = autopilot_mode;
        for ignore_green in [false, true] {
            store
                .set_ignore_green_notifications(ALICE, ignore_green, now)
                .unwrap();
            for (tier_name, risk) in [
                ("green", RiskLevel::None),
                ("orange", RiskLevel::Orange),
                ("red", RiskLevel::Red),
            ] {
                let evt_id = format!(
                    "evt_apns_mat_{}_{}_{}",
                    autopilot_mode.as_str(),
                    ignore_green,
                    tier_name
                );
                let mut input = sample_event(&evt_id, now);
                input.risk = risk;

                let should_silence = autopilot_mode == AutopilotMode::Green
                    && ignore_green
                    && risk == RiskLevel::None;

                let (published, outcomes) = dispatcher
                    .publish_and_notify(input, now)
                    .await
                    .expect("publish_and_notify");

                assert_eq!(
                    published.should_send_apns.get(DEVICE_ID),
                    Some(&!should_silence),
                    "apns eligibility mismatch for mode={autopilot_mode:?} ignore_green={ignore_green} tier={tier_name}"
                );
                if should_silence {
                    assert!(
                        outcomes.is_empty(),
                        "silenced Green event must send zero APNs notifications"
                    );
                } else {
                    expected_total_sent += 1;
                    assert_eq!(outcomes.len(), 1);
                }
                assert_eq!(mock.captured().len(), expected_total_sent);

                // Even when silenced, the event is created, visible in history, and auto-approvable.
                let listed = store.list_events(None, None, now);
                assert!(
                    listed.iter().any(|e| e.id == evt_id),
                    "event {evt_id} must remain in store even when push is silenced"
                );
                if should_silence {
                    assert!(
                        store.resolve_autopilot_event(&evt_id, "已由 autopilot 放行"),
                        "silenced Green event must still auto-approve normally"
                    );
                }
            }
        }
    }
    assert_eq!(
        expected_total_sent, 11,
        "11 of 12 matrix cells must push; only (Green, true, Green) is silenced"
    );
}
