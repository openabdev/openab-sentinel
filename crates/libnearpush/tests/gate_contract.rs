use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use libnearpush::{
    build_router, canonical_decision_preimage, format_rfc3339, validate_signed_at,
    verify_decision_signature, verify_whois_enforce, DecisionKind, EventStatus, GateConfig,
    GateEvent, GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel,
    ScanSummary, SignedDecisionRequest, PAIRING_COMPLETE_MAX_BYTES,
};
use oab_tailnet_identity::{BindingPolicy, PeerIdentity as TailnetPeer, SelfIdentity, WhoIsMode};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tower::ServiceExt;

const RP_ID: &str = "sentinel.tailnet.ts.net";
const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";
const DEVICE_ID: &str = "dev_iphone_1";
const KEY_ID: &str = "key_se_1";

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
        let pub_bytes = pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let pub_x963_b64 = STANDARD.encode(pub_bytes);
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

fn make_store() -> GateStore {
    GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"))
}

fn make_app(store: GateStore, peer: Option<PeerIdentity>) -> Router {
    let router = build_router(store);
    if let Some(p) = peer {
        router.layer(Extension(p))
    } else {
        router
    }
}

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req_builder = Request::builder().method(method).uri(uri);
    let req = if let Some(val) = body {
        req_builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&val).unwrap()))
            .unwrap()
    } else {
        req_builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn sample_event_input(id: &str, expiry: OffsetDateTime, risk: RiskLevel) -> PublishEventInput {
    let mut hits = BTreeMap::new();
    hits.insert("infra_ip".to_string(), 2);
    hits.insert("infra_node_name".to_string(), 1);
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-muse".to_string(),
        target: "openabdev/example-public-repo".to_string(),
        action: "open_issue".to_string(),
        title: "Investigate P1 timeout".to_string(),
        payload_ref: "sha256:deadbeef".to_string(),
        reason: "Track intermittent health-check latency.".to_string(),
        risk,
        scan: ScanSummary {
            hits,
            escalated: matches!(risk, RiskLevel::Red),
        },
        expiry: format_rfc3339(expiry),
    }
}

fn sign_decision(
    key: &TestKey,
    decision_id: &str,
    event_id: &str,
    decision: DecisionKind,
    signed_at: &str,
    owner_presence_verified: bool,
) -> SignedDecisionRequest {
    let preimage = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        decision_id,
        event_id,
        decision,
        signed_at,
    )
    .unwrap();
    SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        decision_id: decision_id.to_string(),
        event_id: event_id.to_string(),
        decision,
        signed_at: signed_at.to_string(),
        signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        owner_presence_verified,
        simulated: false,
    }
}

async fn enroll_alice(store: &GateStore, key: &TestKey) {
    let req = PairingCompleteRequest {
        device_id: DEVICE_ID.to_string(),
        key_id: KEY_ID.to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        passkey_credential_id: Some("cred_123".to_string()),
        apns_token: Some("apns_tok_1".to_string()),
        apns_environment: Some("production".to_string()),
        simulated: false,
    };
    store
        .enroll_device(&req, ALICE, OffsetDateTime::now_utc())
        .expect("enroll alice");
}

#[test]
fn canonical_preimage_and_crypto_roundtrip() {
    let key = TestKey::generate();
    let other_key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    let ts = format_rfc3339(now);

    let preimage = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        "dec_1",
        "evt_1",
        DecisionKind::Approve,
        &ts,
    )
    .unwrap();

    let expected = format!(
        "sentinel-gate-decision-v1\n{RP_ID}\n{DEVICE_ID}\n{KEY_ID}\ndec_1\nevt_1\napprove\n{ts}\n"
    );
    assert_eq!(preimage, expected);

    let sig = key.sign_der_b64(preimage.as_bytes());
    verify_decision_signature(&key.pub_x963_b64, preimage.as_bytes(), &sig).unwrap();

    // Tampered field fails verification
    let tampered = preimage.replace("approve", "deny");
    let err = verify_decision_signature(&key.pub_x963_b64, tampered.as_bytes(), &sig).unwrap_err();
    assert_eq!(err.code, "invalid_signature");

    // Wrong key fails verification
    let err =
        verify_decision_signature(&other_key.pub_x963_b64, preimage.as_bytes(), &sig).unwrap_err();
    assert_eq!(err.code, "invalid_signature");

    // Bad DER fails verification
    let bad_der = STANDARD.encode(b"not-a-der-signature");
    let err =
        verify_decision_signature(&key.pub_x963_b64, preimage.as_bytes(), &bad_der).unwrap_err();
    assert_eq!(err.code, "invalid_signature");

    // Invalid X9.63 length fails
    let short_key = STANDARD.encode([0x04u8; 33]);
    let err = verify_decision_signature(&short_key, preimage.as_bytes(), &sig).unwrap_err();
    assert_eq!(err.code, "invalid_public_key");

    // Invalid X9.63 prefix fails
    let mut bad_prefix = [0x02u8; 65];
    bad_prefix[0] = 0x02;
    let err = verify_decision_signature(&STANDARD.encode(bad_prefix), preimage.as_bytes(), &sig)
        .unwrap_err();
    assert_eq!(err.code, "invalid_public_key");

    // Newline injection rejected in preimage fields
    let err = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        "dec\n1",
        "evt_1",
        DecisionKind::Approve,
        &ts,
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid_preimage_field");

    let err = canonical_decision_preimage(
        RP_ID,
        DEVICE_ID,
        KEY_ID,
        "dec_1",
        "evt\r1",
        DecisionKind::Deny,
        &ts,
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid_preimage_field");

    // Clock skew checks (+60s / -300s)
    assert!(validate_signed_at(&format_rfc3339(now + Duration::seconds(59)), now).is_ok());
    assert!(validate_signed_at(&format_rfc3339(now - Duration::seconds(299)), now).is_ok());
    assert_eq!(
        validate_signed_at(&format_rfc3339(now + Duration::seconds(65)), now)
            .unwrap_err()
            .code,
        "clock_skew"
    );
    assert_eq!(
        validate_signed_at(&format_rfc3339(now - Duration::seconds(305)), now)
            .unwrap_err()
            .code,
        "clock_skew"
    );
}

#[test]
fn gate_event_json_schema_and_decision_enum_contract() {
    let expiry = OffsetDateTime::now_utc() + Duration::minutes(10);
    let store = make_store();
    let event = store
        .publish_event(
            sample_event_input("evt_schema", expiry, RiskLevel::Red),
            OffsetDateTime::now_utc(),
        )
        .unwrap();

    let v = serde_json::to_value(&event).unwrap();
    // risk must be at the TOP level of GateEvent
    assert_eq!(v["risk"], json!("red"));
    assert!(v["scan"].get("risk").is_none());
    assert_eq!(v["scan"]["hits"]["infra_ip"], json!(2));
    assert_eq!(v["scan"]["escalated"], json!(true));
    assert_eq!(v["status"], json!("pending"));

    // decision wire enum strictly "approve" | "deny" (never "reject")
    assert_eq!(
        serde_json::to_value(DecisionKind::Approve).unwrap(),
        json!("approve")
    );
    assert_eq!(serde_json::to_value(DecisionKind::Deny).unwrap(), json!("deny"));
    assert!(serde_json::from_value::<DecisionKind>(json!("reject")).is_err());

    // Roundtrip check
    let _parsed: GateEvent = serde_json::from_value(v).unwrap();
}

#[test]
fn whois_enforce_helper_fails_closed() {
    let ip = "100.64.0.10".parse().unwrap();
    let self_id = SelfIdentity {
        ips: vec!["100.64.0.1".parse().unwrap()],
        node_id: Some("nSelf".to_string()),
    };
    let policy = BindingPolicy::new(
        WhoIsMode::Enforce,
        true,
        vec![ALICE.to_string()],
        Vec::<String>::new(),
    );

    // Missing WhoIs fails closed
    let err = verify_whois_enforce(ip, None, &policy, Some(&self_id)).unwrap_err();
    assert_eq!(err.code, "untrusted_peer");

    // Matching user passes
    let peer = TailnetPeer {
        ip: Some(ip),
        user: Some(ALICE.to_string()),
        node_name: "alice-iphone".to_string(),
        node_id: Some("nAlice".to_string()),
        tags: Vec::new(),
    };
    let verified = verify_whois_enforce(ip, Some(&peer), &policy, Some(&self_id)).unwrap();
    assert_eq!(verified.tailnet_identity, ALICE);
    assert_eq!(verified.node_id.as_deref(), Some("nAlice"));

    // Wrong user fails closed
    let bob = TailnetPeer {
        ip: Some(ip),
        user: Some(BOB.to_string()),
        node_name: "bob-iphone".to_string(),
        node_id: Some("nBob".to_string()),
        tags: Vec::new(),
    };
    let err = verify_whois_enforce(ip, Some(&bob), &policy, Some(&self_id)).unwrap_err();
    assert_eq!(err.code, "untrusted_peer");
}

#[tokio::test]
async fn http_well_known_and_spa() {
    let store = make_store();
    let app = make_app(store, None);

    let (status, val) = send_json(&app, "GET", "/.well-known/sentinel-gate", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["rp_id"], json!(RP_ID));
    assert_eq!(val["default_theme"], json!("style-b"));
    assert_eq!(val["protocol_version"], json!("1"));

    let resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("data-theme=\"style-b\""));
}

#[tokio::test]
async fn pairing_body_limit_simulated_and_no_overwrite() {
    let store = make_store();
    let app = make_app(store.clone(), Some(PeerIdentity::new(ALICE, None)));
    let key1 = TestKey::generate();
    let key2 = TestKey::generate();

    // 16 KiB limit enforced (413)
    let oversized = vec![b'x'; PAIRING_COMPLETE_MAX_BYTES + 128];
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/pairing/complete")
        .header("content-type", "application/json")
        .body(Body::from(oversized))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // simulated: true rejected (403)
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(json!({
            "device_id": DEVICE_ID,
            "key_id": KEY_ID,
            "public_key_x963_b64": key1.pub_x963_b64,
            "simulated": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("simulated_rejected"));

    // First enrollment succeeds (201)
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(json!({
            "device_id": DEVICE_ID,
            "key_id": KEY_ID,
            "public_key_x963_b64": key1.pub_x963_b64
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(val["tailnet_identity"], json!(ALICE));

    // Silent overwrite with different key is rejected (409)
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(json!({
            "device_id": DEVICE_ID,
            "key_id": "key_se_2",
            "public_key_x963_b64": key2.pub_x963_b64
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("device_already_enrolled"));

    // APNs update works
    let (status, val) = send_json(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{DEVICE_ID}/apns"),
        Some(json!({ "apns_token": "tok_new", "apns_environment": "sandbox" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["apns_token"], json!("tok_new"));
}

#[tokio::test]
async fn fail_closed_decision_http_matrix() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    let ts = format_rfc3339(now);

    // 1. Untrusted peer -> 403
    let untrusted_app = make_app(store.clone(), None);
    let (status, val) = send_json(&untrusted_app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("untrusted_peer"));

    // 2. Trusted but unenrolled peer -> 403
    let unenrolled_app = make_app(store.clone(), Some(PeerIdentity::new(BOB, None)));
    let (status, val) = send_json(&unenrolled_app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("unenrolled_device"));

    // Enroll Alice and publish events
    enroll_alice(&store, &key).await;
    store
        .publish_event(
            sample_event_input("evt_approve", now + Duration::minutes(10), RiskLevel::Orange),
            now,
        )
        .unwrap();
    store
        .publish_event(
            sample_event_input("evt_deny", now + Duration::minutes(10), RiskLevel::None),
            now,
        )
        .unwrap();
    store
        .publish_event(
            sample_event_input("evt_expired", now - Duration::seconds(10), RiskLevel::Red),
            now,
        )
        .unwrap();

    let app = make_app(store.clone(), Some(PeerIdentity::new(ALICE, None)));

    // 3. simulated: true -> 403
    let mut sim_req = sign_decision(&key, "dec_sim", "evt_approve", DecisionKind::Approve, &ts, true);
    sim_req.simulated = true;
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&sim_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("simulated_rejected"));

    // 4. Invalid signature -> 401
    let mut bad_sig = sign_decision(&key, "dec_bad", "evt_approve", DecisionKind::Approve, &ts, true);
    bad_sig.signature_der_b64 = STANDARD.encode(b"bad-sig");
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&bad_sig).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("invalid_signature"));

    // 5. Clock skew -> 400
    let skew_ts = format_rfc3339(now - Duration::seconds(600));
    let skew_req = sign_decision(&key, "dec_skew", "evt_approve", DecisionKind::Approve, &skew_ts, true);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&skew_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], json!("clock_skew"));

    // 6. Unknown event -> 404
    let unknown_req = sign_decision(&key, "dec_unk", "evt_missing", DecisionKind::Approve, &ts, true);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&unknown_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(val["error"]["code"], json!("event_not_found"));

    // 7. Expired event -> 410
    let exp_req = sign_decision(&key, "dec_exp", "evt_expired", DecisionKind::Approve, &ts, true);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&exp_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(val["error"]["code"], json!("event_expired"));

    // 8. Valid approve -> 200
    let approve_req = sign_decision(&key, "dec_ok_1", "evt_approve", DecisionKind::Approve, &ts, true);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&approve_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["status"], json!("approved"));
    assert_eq!(val["idempotent_replay"], json!(false));

    // 9. Exact replay -> 200 idempotent_replay: true
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&approve_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["idempotent_replay"], json!(true));

    // 10. Replay conflict (same decision_id, different decision) -> 409 replay_conflict
    let conflict_req = sign_decision(&key, "dec_ok_1", "evt_approve", DecisionKind::Deny, &ts, false);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&conflict_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("replay_conflict"));

    // 11. Already resolved (new decision_id on resolved event) -> 409 already_resolved
    let second_req = sign_decision(&key, "dec_ok_2", "evt_approve", DecisionKind::Deny, &ts, false);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&second_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("already_resolved"));

    // 12. Deny accepted with owner_presence_verified: false -> 200
    let deny_req = sign_decision(&key, "dec_deny_1", "evt_deny", DecisionKind::Deny, &ts, false);
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&deny_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["status"], json!("denied"));
    assert_eq!(val["owner_presence_verified"], json!(false));

    // 13. Revoke device -> feed & decision return 403
    let (status, val) = send_json(&app, "DELETE", &format!("/api/v1/devices/{DEVICE_ID}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["revoked"], json!(true));

    let (status, val) = send_json(&app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("unenrolled_device"));

    // Audit log recorded pairing + decisions + rejections
    assert!(!store.audit_log().is_empty());
}

#[tokio::test]
async fn websocket_presence_apns_suppression_and_catchup_cursor() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key).await;

    let e1 = store
        .publish_event(
            sample_event_input("evt_1", now + Duration::minutes(10), RiskLevel::None),
            now,
        )
        .unwrap();
    let e2 = store
        .publish_event(
            sample_event_input("evt_2", now + Duration::minutes(10), RiskLevel::Orange),
            now,
        )
        .unwrap();
    assert!(e2.cursor > e1.cursor);

    // Offline => APNs should be sent
    assert!(store.should_send_apns(ALICE));

    let app = make_app(store.clone(), Some(PeerIdentity::new(ALICE, None)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Connect with ?since=1 to catch up only evt_2
    let url = format!("ws://{addr}/api/v1/events/stream?since={}", e1.cursor);
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    // First frame should be catch-up evt_2
    let msg = ws.next().await.unwrap().unwrap();
    let text = msg.into_text().unwrap();
    let evt: GateEvent = serde_json::from_str(&text).unwrap();
    assert_eq!(evt.id, "evt_2");
    assert_eq!(evt.status, EventStatus::Pending);

    // Online => APNs suppressed!
    assert!(!store.should_send_apns(ALICE));

    // Publish evt_3 live and verify delivery
    store
        .publish_event(
            sample_event_input("evt_3", now + Duration::minutes(10), RiskLevel::Red),
            now,
        )
        .unwrap();
    let msg3 = ws.next().await.unwrap().unwrap();
    let evt3: GateEvent = serde_json::from_str(&msg3.into_text().unwrap()).unwrap();
    assert_eq!(evt3.id, "evt_3");

    // Close socket and wait briefly for presence drop
    drop(ws);
    for _ in 0..50 {
        if store.should_send_apns(ALICE) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(store.should_send_apns(ALICE));

    server.abort();
}
