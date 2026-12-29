use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    build_router, canonical_pairing_preimage, format_rfc3339, validate_fcm_token, FcmClient,
    FcmConfig, FcmDispatcher, FcmJwtSigner, FcmSendOutcome, FcmWakeupPayload, GateConfig,
    GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel, ScanSummary,
    WellKnownConfig, FCM_JWT_LIFETIME_SECS, FCM_OAUTH_SCOPE, FCM_TOKEN_MAX_LEN, FCM_TOKEN_MIN_LEN,
    FCM_TOKEN_REFRESH_MARGIN_SECS,
};
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower::ServiceExt;

const RP_ID: &str = "sentinel.example.invalid";
const ALICE: &str = "alice@example.invalid";
const BOB: &str = "bob@example.invalid";
const DEVICE_ID: &str = "dev_alice_fcm";
const KEY_ID: &str = "key_alice_fcm";
const TEST_SA_EMAIL: &str = "fcm-test@example.invalid";
const TEST_PROJECT_ID: &str = "example-project-id";
const FCM_TOKEN_A: &str = "fcm_token_placeholder_alpha_0123456789abcdefghijklmnopqrstuvwxyz";
const FCM_TOKEN_B: &str = "fcm_token_placeholder_beta_9876543210zyxwvutsrqponmlkjihgfedcba";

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

/// Generates a fresh synthetic RSA-2048 PKCS#8 private key PEM and matching public key PEM
/// at test runtime via `openssl`. No static private key material is ever committed.
fn generate_test_rsa_keypair() -> (String, String) {
    let priv_out = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .expect("openssl genpkey must succeed");
    assert!(
        priv_out.status.success(),
        "openssl genpkey failed: {}",
        String::from_utf8_lossy(&priv_out.stderr)
    );
    let priv_pem = String::from_utf8(priv_out.stdout).unwrap();

    let mut pub_child = Command::new("openssl")
        .args(["pkey", "-pubout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("openssl pkey -pubout must spawn");
    pub_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(priv_pem.as_bytes())
        .unwrap();
    let pub_out = pub_child.wait_with_output().unwrap();
    assert!(
        pub_out.status.success(),
        "openssl pkey -pubout failed: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let pub_pem = String::from_utf8(pub_out.stdout).unwrap();
    (priv_pem, pub_pem)
}

fn enroll_device(
    store: &GateStore,
    identity: &str,
    device_id: &str,
    key: &TestDeviceKey,
    initial_fcm_token: Option<&str>,
    now: OffsetDateTime,
) {
    let opts = store.issue_pairing_challenge(identity, now).unwrap();
    let preimage = canonical_pairing_preimage(
        RP_ID,
        &identity.to_ascii_lowercase(),
        device_id,
        KEY_ID,
        &opts.challenge,
    )
    .unwrap();
    let sig = key.sign_der_b64(preimage.as_bytes());
    let req = PairingCompleteRequest {
        device_id: device_id.to_string(),
        key_id: KEY_ID.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: sig,
        passkey_credential_id: None,
        apns_token: None,
        apns_environment: None,
        fcm_token: initial_fcm_token.map(str::to_string),
        locale: None,
        simulated: false,
    };
    store.enroll_device(&req, identity, now).unwrap();
}

fn make_event(id: &str, now: OffsetDateTime) -> PublishEventInput {
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-alpha".to_string(),
        target: "github-api".to_string(),
        action: "github.pull_request.merge".to_string(),
        title: "Merge sensitive PR #42".to_string(),
        payload_ref: "sha256:deadbeef".to_string(),
        reason: "requires owner approval".to_string(),
        risk: RiskLevel::Red,
        scan: ScanSummary::default(),
        expiry: format_rfc3339(now + time::Duration::minutes(10)),
        visibility: Some("private".to_string()),
        raw_action: Some("PUT /repos/org/repo/pulls/42/merge".to_string()),
        github_login: Some("octocat".to_string()),
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

type RecordedFcmRequest = (String, Value, Option<String>);

#[derive(Clone)]
struct MockFcmState {
    token_hits: Arc<Mutex<usize>>,
    token_seq: Arc<Mutex<usize>>,
    fcm_requests: Arc<Mutex<Vec<RecordedFcmRequest>>>,
    responses: Arc<Mutex<Vec<(StatusCode, Value)>>>,
}

async fn mock_oauth_token(State(state): State<MockFcmState>) -> impl IntoResponse {
    *state.token_hits.lock().unwrap() += 1;
    let mut seq = state.token_seq.lock().unwrap();
    *seq += 1;
    let token = format!("synthetic-oauth-access-token-{seq}");
    (
        StatusCode::OK,
        Json(json!({
            "access_token": token,
            "expires_in": 3600,
            "token_type": "Bearer"
        })),
    )
}

async fn mock_fcm_send(
    State(state): State<MockFcmState>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    state
        .fcm_requests
        .lock()
        .unwrap()
        .push((project_id, body, auth));

    let (status, payload) = {
        let mut queue = state.responses.lock().unwrap();
        if queue.is_empty() {
            (
                StatusCode::OK,
                json!({ "name": "projects/example/messages/mock-1" }),
            )
        } else {
            queue.remove(0)
        }
    };
    (status, Json(payload)).into_response()
}

async fn start_mock_fcm(responses: Vec<(StatusCode, Value)>) -> (String, MockFcmState) {
    let state = MockFcmState {
        token_hits: Arc::new(Mutex::new(0)),
        token_seq: Arc::new(Mutex::new(0)),
        fcm_requests: Arc::new(Mutex::new(Vec::new())),
        responses: Arc::new(Mutex::new(responses)),
    };
    let app = Router::new()
        .route("/token", post(mock_oauth_token))
        .route(
            "/v1/projects/{project_id}/messages:send",
            post(mock_fcm_send),
        )
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

#[test]
fn validate_fcm_token_bounds_and_redaction() {
    assert_eq!(validate_fcm_token(FCM_TOKEN_A).unwrap(), FCM_TOKEN_A);
    assert_eq!(
        validate_fcm_token(&format!("  {FCM_TOKEN_A}  ")).unwrap(),
        FCM_TOKEN_A
    );

    let err_empty = validate_fcm_token("   ").unwrap_err();
    assert_eq!(err_empty.status, 400);

    let short = "a".repeat(FCM_TOKEN_MIN_LEN - 1);
    assert!(validate_fcm_token(&short).is_err());

    let too_long = "a".repeat(FCM_TOKEN_MAX_LEN + 1);
    assert!(validate_fcm_token(&too_long).is_err());

    let with_space = "valid_prefix_1234567890 invalid_suffix";
    let err = validate_fcm_token(with_space).unwrap_err();
    assert!(!err.message.contains(with_space));

    let with_ctrl = "valid_prefix_1234567890\nnewline";
    assert!(validate_fcm_token(with_ctrl).is_err());
}

#[test]
fn fcm_config_parsing_and_debug_redaction() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let sa_json = json!({
        "type": "service_account",
        "project_id": TEST_PROJECT_ID,
        "client_email": TEST_SA_EMAIL,
        "private_key": priv_pem,
    })
    .to_string();

    let cfg = FcmConfig::from_service_account_json(&sa_json, None).unwrap();
    assert_eq!(cfg.project_id, TEST_PROJECT_ID);
    assert_eq!(cfg.client_email, TEST_SA_EMAIL);
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("<redacted>"));
    assert!(!dbg.contains("BEGIN PRIVATE KEY"));

    let overridden =
        FcmConfig::from_service_account_json(&sa_json, Some("override-project")).unwrap();
    assert_eq!(overridden.project_id, "override-project");
}

#[test]
fn rs256_jwt_assertion_has_valid_claims_and_signature() {
    let (priv_pem, pub_pem) = generate_test_rsa_keypair();
    let token_uri = "https://oauth2.googleapis.com/token";
    let signer = FcmJwtSigner::from_pem(TEST_SA_EMAIL, token_uri, &priv_pem).unwrap();
    let now_unix = 1_750_000_000;
    let jwt = signer.assertion_at(now_unix).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);

    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "JWT");

    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], TEST_SA_EMAIL);
    assert_eq!(claims["scope"], FCM_OAUTH_SCOPE);
    assert_eq!(claims["aud"], token_uri);
    assert_eq!(claims["iat"], now_unix);
    assert_eq!(claims["exp"], now_unix + FCM_JWT_LIFETIME_SECS);

    // Verify RS256 signature with openssl using the generated public key.
    let tmp = std::env::temp_dir().join(format!("sentinel_fcm_verify_{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let pub_path = tmp.join("pub.pem");
    let sig_path = tmp.join("sig.bin");
    let msg_path = tmp.join("msg.txt");
    std::fs::write(&pub_path, &pub_pem).unwrap();
    std::fs::write(&sig_path, URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
    std::fs::write(&msg_path, format!("{}.{}", parts[0], parts[1])).unwrap();
    let verify = Command::new("openssl")
        .args([
            "dgst",
            "-sha256",
            "-verify",
            pub_path.to_str().unwrap(),
            "-signature",
            sig_path.to_str().unwrap(),
            msg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        verify.status.success(),
        "RS256 signature failed verification: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn wakeup_payload_is_data_only_with_zero_sensitive_fields() {
    let payload = FcmWakeupPayload::wakeup(FCM_TOKEN_A, "evt_12345");
    let payload_dbg = format!("{payload:?}");
    assert!(payload_dbg.contains("<redacted>"));
    assert!(!payload_dbg.contains(FCM_TOKEN_A));

    let value = serde_json::to_value(&payload).unwrap();

    assert_eq!(value["message"]["token"], FCM_TOKEN_A);
    assert_eq!(value["message"]["data"]["type"], "approval_wakeup");
    assert_eq!(value["message"]["data"]["event_id"], "evt_12345");
    assert_eq!(value["message"]["android"]["priority"], "HIGH");
    assert_eq!(value["message"]["android"]["ttl"], "600s");

    let msg_obj = value["message"].as_object().unwrap();
    assert!(msg_obj.get("notification").is_none());
    let data_obj = value["message"]["data"].as_object().unwrap();
    assert_eq!(data_obj.len(), 2);
    for forbidden in [
        "action",
        "target",
        "repo",
        "reason",
        "payload",
        "payload_ref",
        "title",
        "caller",
        "raw_action",
        "github_login",
    ] {
        assert!(
            !data_obj.contains_key(forbidden),
            "forbidden field {forbidden} leaked into FCM payload"
        );
    }
}

#[tokio::test]
async fn oauth_token_is_cached_and_refreshed_within_margin() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url);
    let client = FcmClient::new(cfg).unwrap();

    let t0 = 1_750_000_000;
    let tok1 = client.get_access_token_at(t0).await.unwrap();
    let tok2 = client
        .get_access_token_at(t0 + FCM_JWT_LIFETIME_SECS - FCM_TOKEN_REFRESH_MARGIN_SECS - 1)
        .await
        .unwrap();
    assert_eq!(tok1, tok2);
    assert_eq!(*state.token_hits.lock().unwrap(), 1);

    let tok3 = client
        .get_access_token_at(t0 + FCM_JWT_LIFETIME_SECS - FCM_TOKEN_REFRESH_MARGIN_SECS)
        .await
        .unwrap();
    assert_ne!(tok1, tok3);
    assert_eq!(*state.token_hits.lock().unwrap(), 2);
}

#[tokio::test]
async fn mock_fcm_send_success_caches_token_and_sends_wakeup_payload() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(2, Duration::from_millis(1));
    let client = FcmClient::new(cfg).unwrap();

    let o1 = client.send_wakeup(FCM_TOKEN_A, "evt_001").await;
    let o2 = client.send_wakeup(FCM_TOKEN_A, "evt_002").await;
    assert!(matches!(
        o1,
        FcmSendOutcome::Sent {
            status: 200,
            attempts: 1,
            ..
        }
    ));
    assert!(matches!(
        o2,
        FcmSendOutcome::Sent {
            status: 200,
            attempts: 1,
            ..
        }
    ));
    assert_eq!(*state.token_hits.lock().unwrap(), 1);

    let reqs = state.fcm_requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].0, TEST_PROJECT_ID);
    assert_eq!(reqs[0].1["message"]["data"]["type"], "approval_wakeup");
    assert_eq!(reqs[0].1["message"]["data"]["event_id"], "evt_001");
    assert_eq!(reqs[0].1["message"]["android"]["priority"], "HIGH");
    assert_eq!(reqs[0].1["message"]["android"]["ttl"], "600s");
    assert_eq!(
        reqs[0].2.as_deref(),
        Some("Bearer synthetic-oauth-access-token-1")
    );
}

#[tokio::test]
async fn mock_fcm_404_unregistered_and_invalid_argument_invalidate_token_in_store() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, _state) = start_mock_fcm(vec![
        (
            StatusCode::NOT_FOUND,
            json!({
                "error": {
                    "code": 404,
                    "message": "Requested entity was not found.",
                    "status": "NOT_FOUND",
                    "details": [{ "errorCode": "UNREGISTERED" }]
                }
            }),
        ),
        (
            StatusCode::BAD_REQUEST,
            json!({
                "error": {
                    "code": 400,
                    "message": "The registration token is not a valid FCM registration token",
                    "status": "INVALID_ARGUMENT"
                }
            }),
        ),
    ])
    .await;

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, Some(FCM_TOKEN_A), now);

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(2, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

    // First send hits 404/UNREGISTERED -> clears FCM_TOKEN_A from store.
    let (_pub1, outcomes1) = dispatcher
        .publish_and_notify(make_event("evt_unreg_1", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes1.len(), 1);
    assert_eq!(
        outcomes1[0].1,
        FcmSendOutcome::InvalidToken {
            status: 404,
            reason: Some("unregistered".to_string()),
            attempts: 1,
        }
    );
    assert_eq!(store.get_device(DEVICE_ID).unwrap().fcm_token, None);

    // Re-register token B, then hit 400 INVALID_ARGUMENT mentioning registration token.
    store
        .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_B.to_string(), now)
        .unwrap();
    let (_pub2, outcomes2) = dispatcher
        .publish_and_notify(make_event("evt_invalid_2", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes2.len(), 1);
    assert_eq!(
        outcomes2[0].1,
        FcmSendOutcome::InvalidToken {
            status: 400,
            reason: Some("invalid_argument".to_string()),
            attempts: 1,
        }
    );
    assert_eq!(store.get_device(DEVICE_ID).unwrap().fcm_token, None);

    let audit = store.audit_log();
    assert!(audit
        .iter()
        .any(|r| r.kind == "fcm_invalidated" && r.outcome == "removed"));
    assert!(audit
        .iter()
        .any(|r| r.kind == "fcm_push" && r.outcome == "invalid_token"));
}

#[tokio::test]
async fn mock_fcm_500_retries_and_succeeds() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "code": 500, "status": "INTERNAL" } }),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": { "code": 503, "status": "UNAVAILABLE" } }),
        ),
        (
            StatusCode::OK,
            json!({ "name": "projects/example/messages/retried-ok" }),
        ),
    ])
    .await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(3, Duration::from_millis(1));
    let client = FcmClient::new(cfg).unwrap();

    let outcome = client.send_wakeup(FCM_TOKEN_A, "evt_retry").await;
    assert!(matches!(
        outcome,
        FcmSendOutcome::Sent {
            status: 200,
            attempts: 3,
            ..
        }
    ));
    assert_eq!(state.fcm_requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn http_patch_and_delete_fcm_routes_and_presence_suppression() {
    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, None, now);

    let app = build_router(store.clone());

    // Well-known advertises "fcm" in supported_modes.
    let wk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/sentinel-gate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wk_resp.status(), StatusCode::OK);
    let wk_bytes = to_bytes(wk_resp.into_body(), usize::MAX).await.unwrap();
    let wk: WellKnownConfig = serde_json::from_slice(&wk_bytes).unwrap();
    assert!(wk.supported_modes.iter().any(|m| m == "fcm"));

    // Unauthenticated PATCH fails closed.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/fcm"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "fcm_token": FCM_TOKEN_A }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::FORBIDDEN);

    // Wrong tailnet identity rejected.
    let wrong_peer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/fcm"))
                .header("content-type", "application/json")
                .extension(PeerIdentity::new_verified_user(BOB, None))
                .body(Body::from(json!({ "fcm_token": FCM_TOKEN_A }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_peer.status(), StatusCode::FORBIDDEN);

    // Invalid token rejected.
    let bad_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/fcm"))
                .header("content-type", "application/json")
                .extension(PeerIdentity::new_verified_user(ALICE, None))
                .body(Body::from(json!({ "fcm_token": "too-short" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), StatusCode::BAD_REQUEST);

    // Valid PATCH updates device profile.
    let ok_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/fcm"))
                .header("content-type", "application/json")
                .extension(PeerIdentity::new_verified_user(ALICE, None))
                .body(Body::from(json!({ "fcm_token": FCM_TOKEN_A }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_patch.status(), StatusCode::OK);
    let patched_bytes = to_bytes(ok_patch.into_body(), usize::MAX).await.unwrap();
    let patched_json: Value = serde_json::from_slice(&patched_bytes).unwrap();
    assert!(
        patched_json.get("fcm_token").is_none(),
        "HTTP response must never echo fcm_token"
    );
    let patched_raw = String::from_utf8_lossy(&patched_bytes);
    assert!(!patched_raw.contains(FCM_TOKEN_A));
    let stored_profile = store.get_device(DEVICE_ID).unwrap();
    assert_eq!(stored_profile.fcm_token.as_deref(), Some(FCM_TOKEN_A));
    let profile_dbg = format!("{stored_profile:?}");
    assert!(profile_dbg.contains("<redacted>"));
    assert!(!profile_dbg.contains(FCM_TOKEN_A));

    // Always-push policy: active devices remain eligible for FCM even when a WS session is active.
    assert!(!store.is_peer_online(ALICE));
    {
        let _guard = store.ws_connected_device(DEVICE_ID).unwrap();
        assert!(store.is_peer_online(ALICE));
        let published = store
            .publish_event_atomic(
                make_event("evt-fcm-always-push-check", OffsetDateTime::now_utc()),
                OffsetDateTime::now_utc(),
            )
            .unwrap();
        assert_eq!(published.should_send_fcm.get(DEVICE_ID), Some(&true));
    }
    assert!(!store.is_peer_online(ALICE));

    // DELETE clears token.
    let ok_del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/v1/devices/{DEVICE_ID}/fcm"))
                .extension(PeerIdentity::new_verified_user(ALICE, None))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_del.status(), StatusCode::OK);
    let del_bytes = to_bytes(ok_del.into_body(), usize::MAX).await.unwrap();
    let del_json: Value = serde_json::from_slice(&del_bytes).unwrap();
    assert!(
        del_json.get("fcm_token").is_none(),
        "HTTP DELETE response must never include fcm_token"
    );
    assert_eq!(store.get_device(DEVICE_ID).unwrap().fcm_token, None);

    // Re-set then revoke device -> clears fcm_token.
    store
        .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_B.to_string(), now)
        .unwrap();
    let revoked = store.revoke_device(DEVICE_ID, ALICE, now).unwrap();
    assert!(revoked.revoked);
    assert_eq!(revoked.fcm_token, None);
}

#[tokio::test]
async fn upstream_error_messages_and_unknown_codes_never_leak() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let sentinel_secret = "SYNTHETIC_UPSTREAM_LEAK_MARKER_987654";
    let (base_url, _state) = start_mock_fcm(vec![(
        StatusCode::FORBIDDEN,
        json!({
            "error": {
                "code": 403,
                "message": format!("upstream detail {sentinel_secret}"),
                "status": format!("CUSTOM_STATUS_{sentinel_secret}"),
                "details": [{ "errorCode": format!("CUSTOM_CODE_{sentinel_secret}") }]
            }
        }),
    )])
    .await;

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, Some(FCM_TOKEN_A), now);

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(0, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let (_pub1, outcomes) = dispatcher
        .publish_and_notify(make_event("evt_closed_err", now), now)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0].1,
        FcmSendOutcome::FailedPermanent {
            status: 403,
            reason: Some("http_403".to_string()),
            attempts: 1,
        }
    );
    let outcome_dbg = format!("{:?}", outcomes[0].1);
    assert!(!outcome_dbg.contains(sentinel_secret));

    for rec in store.audit_log() {
        let rec_dbg = format!("{rec:?}");
        assert!(
            !rec_dbg.contains(sentinel_secret),
            "upstream error string leaked into audit log"
        );
    }
}

#[test]
fn invalidate_fcm_token_does_not_clobber_rotated_token() {
    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, Some(FCM_TOKEN_A), now);

    // Simulate concurrent token rotation before stale failure invalidation arrives.
    store
        .update_fcm(DEVICE_ID, ALICE, FCM_TOKEN_B.to_string(), now)
        .unwrap();

    assert!(!store.invalidate_fcm_token(DEVICE_ID, FCM_TOKEN_A, now));
    assert_eq!(
        store.get_device(DEVICE_ID).unwrap().fcm_token.as_deref(),
        Some(FCM_TOKEN_B)
    );

    assert!(store.invalidate_fcm_token(DEVICE_ID, FCM_TOKEN_B, now));
    assert_eq!(store.get_device(DEVICE_ID).unwrap().fcm_token, None);
}

#[test]
fn wakeup_payload_with_expiry_includes_rfc3339_expires_at_and_bounds_ttl() {
    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();

    // Live expiry within cap: exact remaining TTL and normalized RFC 3339 UTC string.
    let exp_120 = sentinel_gate_core::format_rfc3339(now + time::Duration::seconds(120));
    let payload =
        FcmWakeupPayload::wakeup_with_expiry(FCM_TOKEN_A, "evt_exp_1", Some(&exp_120), now)
            .expect("valid expires_at should produce payload");
    let value = serde_json::to_value(&payload).unwrap();
    assert_eq!(value["message"]["data"]["type"], "approval_wakeup");
    assert_eq!(value["message"]["data"]["event_id"], "evt_exp_1");
    assert_eq!(value["message"]["data"]["expires_at"], exp_120);
    assert_eq!(value["message"]["android"]["priority"], "HIGH");
    assert_eq!(value["message"]["android"]["ttl"], "120s");
    assert!(value["message"].get("notification").is_none());

    let parsed =
        sentinel_gate_core::parse_rfc3339(value["message"]["data"]["expires_at"].as_str().unwrap());
    assert!(parsed.is_ok());

    let data_obj = value["message"]["data"].as_object().unwrap();
    assert_eq!(data_obj.len(), 3);
    for forbidden in [
        "action",
        "target",
        "repo",
        "reason",
        "payload",
        "payload_ref",
        "title",
        "caller",
        "raw_action",
        "github_login",
    ] {
        assert!(!data_obj.contains_key(forbidden));
    }

    // Legacy absent expiry (`None`) keeps default 600s TTL and omits expires_at.
    let legacy_payload = FcmWakeupPayload::wakeup_with_expiry(FCM_TOKEN_A, "evt_legacy", None, now)
        .expect("absent expires_at should preserve legacy 600s payload");
    assert_eq!(legacy_payload.message.android.ttl, "600s");
    assert!(legacy_payload.message.data.expires_at.is_none());

    // Far-future expiry is capped at 600s.
    let exp_far = sentinel_gate_core::format_rfc3339(now + time::Duration::seconds(3600));
    let far_payload =
        FcmWakeupPayload::wakeup_with_expiry(FCM_TOKEN_A, "evt_far", Some(&exp_far), now)
            .expect("valid far-future expires_at should produce payload");
    assert_eq!(far_payload.message.android.ttl, "600s");

    // Past expiry clamps TTL to 1s floor while keeping valid expires_at metadata.
    let exp_past = sentinel_gate_core::format_rfc3339(now - time::Duration::seconds(30));
    let past_payload =
        FcmWakeupPayload::wakeup_with_expiry(FCM_TOKEN_A, "evt_past", Some(&exp_past), now)
            .expect("valid past expires_at should produce payload");
    assert_eq!(past_payload.message.android.ttl, "1s");
    assert_eq!(
        past_payload.message.data.expires_at.as_deref(),
        Some(exp_past.as_str())
    );

    // Malformed/blank expiry fails closed (`None`), matching Android Drop behavior (#253).
    for bad in ["not-a-timestamp", "", "   ", "2026-13-45T99:00:00Z"] {
        assert!(
            FcmWakeupPayload::wakeup_with_expiry(FCM_TOKEN_A, "evt_bad", Some(bad), now).is_none(),
            "expected fail-closed None for malformed expires_at"
        );
    }
}

#[tokio::test]
async fn mock_fcm_send_with_malformed_expiry_fails_closed_without_sending() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let client = FcmClient::new(cfg).unwrap();

    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let bad_raw = "not-a-timestamp-secret-marker";
    let outcome = client
        .send_wakeup_with_expiry(FCM_TOKEN_A, "evt_bad_http", Some(bad_raw), now)
        .await;
    assert_eq!(
        outcome,
        FcmSendOutcome::FailedPermanent {
            status: 400,
            reason: Some("invalid_expires_at".to_string()),
            attempts: 0,
        }
    );
    assert!(!format!("{outcome:?}").contains(bad_raw));
    assert_eq!(*state.token_hits.lock().unwrap(), 0);
    assert!(state.fcm_requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mock_fcm_send_with_expiry_sends_expires_at_and_bounded_ttl() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let client = FcmClient::new(cfg).unwrap();

    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let exp = sentinel_gate_core::format_rfc3339(now + time::Duration::seconds(90));
    let outcome = client
        .send_wakeup_with_expiry(FCM_TOKEN_A, "evt_exp_http", Some(&exp), now)
        .await;
    assert!(matches!(outcome, FcmSendOutcome::Sent { status: 200, .. }));

    let reqs = state.fcm_requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let body = &reqs[0].1;
    assert!(body["message"].get("notification").is_none());
    assert_eq!(body["message"]["data"]["type"], "approval_wakeup");
    assert_eq!(body["message"]["data"]["event_id"], "evt_exp_http");
    assert_eq!(body["message"]["data"]["expires_at"], exp);
    assert_eq!(body["message"]["android"]["ttl"], "90s");
}

#[tokio::test]
async fn fcm_dispatcher_always_sends_push_even_when_live_ws_session_exists() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, Some(FCM_TOKEN_A), now);

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

    // Live WS session => FCM push is STILL sent (client deduplicates in foreground).
    let _ws_guard = store.ws_connected_device(DEVICE_ID).unwrap();
    let (published, outcomes) = dispatcher
        .publish_and_notify(make_event("evt_fcm_online", now), now)
        .await
        .unwrap();
    assert_eq!(published.should_send_fcm.get(DEVICE_ID), Some(&true));
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(
        outcomes[0].1,
        FcmSendOutcome::Sent { status: 200, .. }
    ));
    assert_eq!(state.fcm_requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn tokenless_device_emits_skipped_no_token_fcm_audit_record() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    // Enrolled without an FCM token
    enroll_device(&store, ALICE, DEVICE_ID, &key, None, now);

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let (_published, outcomes) = dispatcher
        .publish_and_notify(make_event("evt_fcm_no_tok", now), now)
        .await
        .unwrap();

    assert!(outcomes.is_empty());
    assert!(state.fcm_requests.lock().unwrap().is_empty());
    assert!(store.audit_log().iter().any(|r| {
        r.kind == "fcm_push"
            && r.device_id.as_deref() == Some(DEVICE_ID)
            && r.event_id.as_deref() == Some("evt_fcm_no_tok")
            && r.outcome == "skipped_no_token"
            && r.reason.as_deref() == Some("missing_fcm_token")
    }));
}

#[tokio::test]
async fn fcm_dispatcher_sends_final_tier_for_all_three_tiers_with_zero_secrets() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
            ALICE,
            BOB,
            "alice@example.com",
        ]),
    );
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    enroll_device(
        &store,
        "alice@example.com",
        "dev-fcm-tier",
        &key,
        Some(FCM_TOKEN_A),
        now,
    );

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

    let cases = [
        (
            "evt_fcm_green",
            RiskLevel::None,
            Some("2099-01-01T00:01:00Z".to_string()),
            "green",
        ),
        ("evt_fcm_orange", RiskLevel::Orange, None, "orange"),
        ("evt_fcm_red", RiskLevel::Red, None, "red"),
    ];

    for (evt_id, risk, autopilot_deadline, _expected_tier) in &cases {
        let mut ev = make_event(evt_id, now);
        ev.risk = *risk;
        ev.autopilot_deadline_at = autopilot_deadline.clone();
        ev.title = "SECRET_PR_TITLE_482".to_string();
        ev.target = "secret-org/private-repo".to_string();
        ev.reason = "SECRET_REASON_482".to_string();

        let (_published, outcomes) = dispatcher.publish_and_notify(ev, now).await.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0].1,
            FcmSendOutcome::Sent { status: 200, .. }
        ));
    }

    let reqs = state.fcm_requests.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    for ((_, body, _), (evt_id, _, _, expected_tier)) in reqs.iter().zip(cases.iter()) {
        assert!(body["message"].get("notification").is_none());
        let data = body["message"]["data"].as_object().unwrap();
        assert_eq!(
            data.get("type").and_then(Value::as_str),
            Some("approval_wakeup")
        );
        assert_eq!(data.get("event_id").and_then(Value::as_str), Some(*evt_id));
        assert_eq!(
            data.get("final_tier").and_then(Value::as_str),
            Some(*expected_tier)
        );
        assert!(data.contains_key("expires_at"));
        assert_eq!(data.len(), 4);

        let serialized = serde_json::to_string(body).unwrap();
        for secret in [
            "SECRET_PR_TITLE_482",
            "secret-org/private-repo",
            "SECRET_REASON_482",
            "github.pull_request.merge",
        ] {
            assert!(
                !serialized.contains(secret),
                "sensitive field {secret} leaked into FCM payload"
            );
        }
    }
}

#[tokio::test]
async fn fcm_wakeup_with_none_tier_omits_final_tier_on_wire() {
    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let client = FcmClient::new(cfg).unwrap();

    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    let exp = sentinel_gate_core::format_rfc3339(now + time::Duration::seconds(120));

    let payload = FcmWakeupPayload::wakeup_with_expiry_and_tier(
        FCM_TOKEN_A,
        "evt_none_tier",
        Some(&exp),
        None,
        now,
    )
    .expect("payload with None tier");
    let val = serde_json::to_value(&payload).unwrap();
    let data = val["message"]["data"].as_object().unwrap();
    assert!(!data.contains_key("final_tier"));
    assert_eq!(
        data.get("event_id").and_then(Value::as_str),
        Some("evt_none_tier")
    );

    let outcome = client
        .send_wakeup_with_expiry_and_tier(FCM_TOKEN_A, "evt_none_tier_http", Some(&exp), None, now)
        .await;
    assert!(matches!(outcome, FcmSendOutcome::Sent { status: 200, .. }));

    let reqs = state.fcm_requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let wire_data = reqs[0].1["message"]["data"].as_object().unwrap();
    assert!(!wire_data.contains_key("final_tier"));
    assert_eq!(
        wire_data.get("type").and_then(Value::as_str),
        Some("approval_wakeup")
    );
    assert_eq!(
        wire_data.get("event_id").and_then(Value::as_str),
        Some("evt_none_tier_http")
    );
    assert_eq!(
        wire_data.get("expires_at").and_then(Value::as_str),
        Some(exp.as_str())
    );
}

#[tokio::test]
async fn fcm_ignore_green_notifications_full_matrix_silences_only_on_on_green() {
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

    let (priv_pem, _) = generate_test_rsa_keypair();
    let (base_url, state) = start_mock_fcm(vec![]).await;

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let ap_ctrl = Arc::new(MatrixAutopilot {
        mode: Mutex::new(AutopilotMode::Off),
    });
    store.set_autopilot_control(ap_ctrl.clone());
    let key = TestDeviceKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_device(&store, ALICE, DEVICE_ID, &key, Some(FCM_TOKEN_A), now);

    let cfg = FcmConfig::new(TEST_PROJECT_ID, TEST_SA_EMAIL, priv_pem)
        .with_token_uri(format!("{base_url}/token"))
        .with_endpoint_override(&base_url)
        .with_retry_policy(1, Duration::from_millis(1));
    let dispatcher = FcmDispatcher::new(store.clone(), Some(cfg)).unwrap();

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
                    "evt_fcm_mat_{}_{}_{}",
                    autopilot_mode.as_str(),
                    ignore_green,
                    tier_name
                );
                let mut input = make_event(&evt_id, now);
                input.risk = risk;

                let should_silence = autopilot_mode == AutopilotMode::Green
                    && ignore_green
                    && risk == RiskLevel::None;

                let (published, outcomes) = dispatcher
                    .publish_and_notify(input, now)
                    .await
                    .expect("publish_and_notify");

                assert_eq!(
                    published.should_send_fcm.get(DEVICE_ID),
                    Some(&!should_silence),
                    "fcm eligibility mismatch for mode={autopilot_mode:?} ignore_green={ignore_green} tier={tier_name}"
                );
                if should_silence {
                    assert!(
                        outcomes.is_empty(),
                        "silenced Green event must send zero FCM notifications"
                    );
                } else {
                    expected_total_sent += 1;
                    assert_eq!(outcomes.len(), 1);
                }
                assert_eq!(
                    state.fcm_requests.lock().unwrap().len(),
                    expected_total_sent
                );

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
