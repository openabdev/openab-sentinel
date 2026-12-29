use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use oab_tailnet_identity::{BindingPolicy, PeerIdentity as TailnetPeer, SelfIdentity, WhoIsMode};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    validate_signed_at, verify_decision_signature, verify_whois_enforce, DecisionKind, EventStatus,
    GateConfig, GateEvent, GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput,
    RiskLevel, ScanSummary, SignedDecisionRequest, DEFAULT_SYNC_BROADCAST_CAPACITY,
    PAIRING_CHALLENGE_TTL_SECS, PAIRING_COMPLETE_MAX_BYTES,
};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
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
    GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]))
}

fn make_app(store: GateStore, peer: Option<PeerIdentity>) -> Router {
    let router = build_router(store);
    if let Some(p) = peer {
        router.layer(Extension(p))
    } else {
        router
    }
}

async fn send_raw(
    app: &Router,
    method: &str,
    uri: &str,
    raw_body: Option<Vec<u8>>,
) -> (StatusCode, Value) {
    let req_builder = Request::builder().method(method).uri(uri);
    let req = if let Some(bytes) = raw_body {
        req_builder
            .header("content-type", "application/json")
            .body(Body::from(bytes))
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

async fn send_json(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_raw(
        app,
        method,
        uri,
        body.map(|v| serde_json::to_vec(&v).unwrap()),
    )
    .await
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
        visibility: None,
        raw_action: None,
        github_login: None,
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

fn build_pairing_req(
    store: &GateStore,
    key: &TestKey,
    tailnet_identity: &str,
    device_id: &str,
    key_id: &str,
) -> PairingCompleteRequest {
    let opts = store
        .issue_pairing_challenge(tailnet_identity, OffsetDateTime::now_utc())
        .expect("issue challenge");
    let preimage = canonical_pairing_preimage(
        RP_ID,
        &tailnet_identity.to_ascii_lowercase(),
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
        passkey_credential_id: Some("cred_123".to_string()),
        apns_token: Some(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        apns_environment: Some("production".to_string()),
        fcm_token: None,
        locale: None,
        simulated: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_decision(
    key: &TestKey,
    device_id: &str,
    key_id: &str,
    decision_id: &str,
    event_id: &str,
    decision: DecisionKind,
    signed_at: &str,
    owner_presence_verified: bool,
) -> SignedDecisionRequest {
    let preimage = canonical_decision_preimage(
        RP_ID,
        device_id,
        key_id,
        decision_id,
        event_id,
        decision,
        signed_at,
    )
    .unwrap();
    SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: device_id.to_string(),
        key_id: key_id.to_string(),
        decision_id: decision_id.to_string(),
        event_id: event_id.to_string(),
        decision,
        signed_at: signed_at.to_string(),
        signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        owner_presence_verified,
        simulated: false,
    }
}

fn enroll_alice(store: &GateStore, key: &TestKey) {
    let req = build_pairing_req(store, key, ALICE, DEVICE_ID, KEY_ID);
    store
        .enroll_device(&req, ALICE, OffsetDateTime::now_utc())
        .expect("enroll alice");
}

#[test]
fn canonical_preimage_crypto_and_exact_clock_boundaries() {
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
    assert_eq!(
        verify_decision_signature(&key.pub_x963_b64, tampered.as_bytes(), &sig)
            .unwrap_err()
            .code,
        "invalid_signature"
    );

    // Wrong key fails verification
    assert_eq!(
        verify_decision_signature(&other_key.pub_x963_b64, preimage.as_bytes(), &sig)
            .unwrap_err()
            .code,
        "invalid_signature"
    );

    // Bad DER fails verification
    assert_eq!(
        verify_decision_signature(
            &key.pub_x963_b64,
            preimage.as_bytes(),
            &STANDARD.encode(b"not-a-der-signature")
        )
        .unwrap_err()
        .code,
        "invalid_signature"
    );

    // Invalid X9.63 length & prefix fail
    assert_eq!(
        verify_decision_signature(&STANDARD.encode([0x04u8; 33]), preimage.as_bytes(), &sig)
            .unwrap_err()
            .code,
        "invalid_public_key"
    );
    let mut bad_prefix = [0x02u8; 65];
    bad_prefix[0] = 0x02;
    assert_eq!(
        verify_decision_signature(&STANDARD.encode(bad_prefix), preimage.as_bytes(), &sig)
            .unwrap_err()
            .code,
        "invalid_public_key"
    );

    // Off-curve P-256 point rejected (65 bytes, 0x04 prefix, NOT on secp256r1)
    let mut off_curve = [0u8; 65];
    off_curve[0] = 0x04;
    off_curve[32] = 1; // x = 1
    off_curve[64] = 2; // y = 2 (not a valid curve point)
    assert_eq!(
        verify_decision_signature(&STANDARD.encode(off_curve), preimage.as_bytes(), &sig)
            .unwrap_err()
            .code,
        "invalid_public_key"
    );

    // Empty preimage fields rejected
    for field_idx in 0..6 {
        let mut fields = [RP_ID, DEVICE_ID, KEY_ID, "dec_1", "evt_1", ts.as_str()];
        fields[field_idx] = "";
        let err = canonical_decision_preimage(
            fields[0],
            fields[1],
            fields[2],
            fields[3],
            fields[4],
            DecisionKind::Approve,
            fields[5],
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_preimage_field");
    }

    // Newline injection rejected
    assert_eq!(
        canonical_decision_preimage(
            RP_ID,
            DEVICE_ID,
            KEY_ID,
            "dec\n1",
            "evt_1",
            DecisionKind::Approve,
            &ts
        )
        .unwrap_err()
        .code,
        "invalid_preimage_field"
    );
    assert_eq!(
        canonical_decision_preimage(
            RP_ID,
            DEVICE_ID,
            KEY_ID,
            "dec_1",
            "evt\r1",
            DecisionKind::Deny,
            &ts
        )
        .unwrap_err()
        .code,
        "invalid_preimage_field"
    );

    // Exact clock-window boundaries (+60s / -300s inclusive)
    assert!(validate_signed_at(&format_rfc3339(now + Duration::seconds(60)), now).is_ok());
    assert!(validate_signed_at(&format_rfc3339(now - Duration::seconds(300)), now).is_ok());
    assert_eq!(
        validate_signed_at(&format_rfc3339(now + Duration::seconds(61)), now)
            .unwrap_err()
            .code,
        "clock_skew"
    );
    assert_eq!(
        validate_signed_at(&format_rfc3339(now - Duration::seconds(301)), now)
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
    assert_eq!(v["risk"], json!("red"));
    assert!(v["scan"].get("risk").is_none());
    assert_eq!(v["scan"]["hits"]["infra_ip"], json!(2));
    assert_eq!(v["scan"]["escalated"], json!(true));
    assert_eq!(v["status"], json!("pending"));

    assert_eq!(
        serde_json::to_value(DecisionKind::Approve).unwrap(),
        json!("approve")
    );
    assert_eq!(
        serde_json::to_value(DecisionKind::Deny).unwrap(),
        json!("deny")
    );
    assert!(serde_json::from_value::<DecisionKind>(json!("reject")).is_err());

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

    assert_eq!(
        verify_whois_enforce(ip, None, &policy, Some(&self_id))
            .unwrap_err()
            .code,
        "untrusted_peer"
    );

    let peer = TailnetPeer {
        ip: Some(ip),
        user: Some(ALICE.to_string()),
        node_name: "alice-iphone".to_string(),
        node_id: Some("nAlice".to_string()),
        tags: Vec::new(),
    };
    let verified = verify_whois_enforce(ip, Some(&peer), &policy, Some(&self_id)).unwrap();
    assert_eq!(verified.tailnet_identity, ALICE);

    let bob = TailnetPeer {
        ip: Some(ip),
        user: Some(BOB.to_string()),
        node_name: "bob-iphone".to_string(),
        node_id: Some("nBob".to_string()),
        tags: Vec::new(),
    };
    assert_eq!(
        verify_whois_enforce(ip, Some(&bob), &policy, Some(&self_id))
            .unwrap_err()
            .code,
        "untrusted_peer"
    );
}

#[tokio::test]
async fn pairing_validation_error_envelope_and_challenge_binding() {
    let store = make_store();
    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let key1 = TestKey::generate();
    let key2 = TestKey::generate();

    // 1. Oversized body -> 413 payload_too_large JSON envelope
    let oversized = vec![b'x'; PAIRING_COMPLETE_MAX_BYTES + 128];
    let (status, val) = send_raw(&app, "POST", "/api/v1/pairing/complete", Some(oversized)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(val["error"]["code"], json!("payload_too_large"));

    // 2. Malformed JSON (small body) -> 400 invalid_request (NOT 413!)
    let (status, val) = send_raw(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(b"{not valid json".to_vec()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], json!("invalid_request"));

    // 3. Invalid query params -> 400 invalid_request JSON envelope
    let opts = store
        .issue_pairing_challenge(ALICE, OffsetDateTime::now_utc())
        .unwrap();
    let bob_opts = store
        .issue_pairing_challenge(BOB, OffsetDateTime::now_utc())
        .unwrap();

    // 4. Off-curve P-256 point rejected at enrollment -> 400 invalid_public_key
    let mut off_curve = [0u8; 65];
    off_curve[0] = 0x04;
    off_curve[32] = 1;
    off_curve[64] = 2;
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(json!({
            "device_id": DEVICE_ID,
            "key_id": KEY_ID,
            "public_key_x963_b64": STANDARD.encode(off_curve),
            "challenge": opts.challenge,
            "challenge_signature_der_b64": STANDARD.encode(b"sig")
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], json!("invalid_public_key"));

    // 5. Challenge bound to another peer (Bob) rejected -> 401 invalid_challenge
    let bob_preimage =
        canonical_pairing_preimage(RP_ID, ALICE, DEVICE_ID, KEY_ID, &bob_opts.challenge).unwrap();
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(json!({
            "device_id": DEVICE_ID,
            "key_id": KEY_ID,
            "public_key_x963_b64": key1.pub_x963_b64,
            "challenge": bob_opts.challenge,
            "challenge_signature_der_b64": key1.sign_der_b64(bob_preimage.as_bytes())
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("invalid_challenge"));

    // 6. Wrong proof-of-possession signature rejected -> 401 invalid_signature
    let bad_pop = build_pairing_req(&store, &key1, ALICE, DEVICE_ID, KEY_ID);
    let mut bad_pop_val = serde_json::to_value(&bad_pop).unwrap();
    bad_pop_val["challenge_signature_der_b64"] = json!(key2.sign_der_b64(b"wrong"));
    let (status, val) =
        send_json(&app, "POST", "/api/v1/pairing/complete", Some(bad_pop_val)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("invalid_signature"));

    // 7. simulated: true rejected -> 403
    let mut sim_req = build_pairing_req(&store, &key1, ALICE, DEVICE_ID, KEY_ID);
    sim_req.simulated = true;
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(serde_json::to_value(&sim_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("simulated_rejected"));

    // 8. Valid pairing succeeds (201)
    let ok_req = build_pairing_req(&store, &key1, ALICE, DEVICE_ID, KEY_ID);
    let ok_challenge = ok_req.challenge.clone();
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(serde_json::to_value(&ok_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(val["tailnet_identity"], json!(ALICE));

    // 9. Replaying the consumed challenge fails closed -> 401 invalid_challenge
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(serde_json::to_value(&ok_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("invalid_challenge"));
    assert_eq!(ok_challenge, ok_req.challenge);

    // 10. Silent overwrite with new challenge & different key rejected -> 409 device_already_enrolled
    let overwrite_req = build_pairing_req(&store, &key2, ALICE, DEVICE_ID, "key_se_2");
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(serde_json::to_value(&overwrite_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("device_already_enrolled"));

    // 11. Invalid query params on enrolled peer return 400 invalid_request JSON envelope
    let (status, val) = send_json(&app, "GET", "/api/v1/events?since=notanumber", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], json!("invalid_request"));
}

#[tokio::test]
async fn fail_closed_decision_matrix_and_concurrent_replay() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    let ts = format_rfc3339(now);

    // Untrusted peer -> 403
    let untrusted_app = make_app(store.clone(), None);
    let (status, val) = send_json(&untrusted_app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("untrusted_peer"));

    // Unenrolled peer -> 403 unenrolled_device
    let unenrolled_app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(BOB, None)),
    );
    let (status, val) = send_json(&unenrolled_app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("unenrolled_device"));

    enroll_alice(&store, &key);
    store
        .publish_event(
            sample_event_input(
                "evt_approve",
                now + Duration::minutes(10),
                RiskLevel::Orange,
            ),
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

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );

    // Unknown device_id -> 403 unenrolled_device
    let unk_dev = sign_decision(
        &key,
        "dev_unknown",
        KEY_ID,
        "dec_unk_dev",
        "evt_approve",
        DecisionKind::Approve,
        &ts,
        true,
    );
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&unk_dev).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("unenrolled_device"));

    // key_id_mismatch -> 401
    let bad_key_id = sign_decision(
        &key,
        DEVICE_ID,
        "key_wrong",
        "dec_bad_kid",
        "evt_approve",
        DecisionKind::Approve,
        &ts,
        true,
    );
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&bad_key_id).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(val["error"]["code"], json!("key_id_mismatch"));

    // Expired event -> 410
    let exp_req = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_exp",
        "evt_expired",
        DecisionKind::Approve,
        &ts,
        true,
    );
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&exp_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(val["error"]["code"], json!("event_expired"));

    // Concurrent duplicate decision_id: 1 fresh + 7 idempotent replays, zero errors!
    let approve_req = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_concurrent",
        "evt_approve",
        DecisionKind::Approve,
        &ts,
        true,
    );
    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = store.clone();
        let r = approve_req.clone();
        handles.push(tokio::spawn(async move {
            s.submit_decision(&r, ALICE, OffsetDateTime::now_utc())
        }));
    }
    let mut fresh = 0usize;
    let mut replays = 0usize;
    for h in handles {
        let out = h.await.unwrap().expect("concurrent decision succeeds");
        assert_eq!(out.status, EventStatus::Approved);
        if out.idempotent_replay {
            replays += 1;
        } else {
            fresh += 1;
        }
    }
    assert_eq!(fresh, 1);
    assert_eq!(replays, 7);

    // Changing owner_presence_verified on same decision_id -> 409 replay_conflict!
    let mut altered_claim = approve_req.clone();
    altered_claim.owner_presence_verified = false;
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&altered_claim).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("replay_conflict"));

    // Already resolved (new decision_id) -> 409 already_resolved
    let second_req = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_second",
        "evt_approve",
        DecisionKind::Deny,
        &ts,
        false,
    );
    let (status, val) = send_json(
        &app,
        "POST",
        "/api/v1/decisions",
        Some(serde_json::to_value(&second_req).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(val["error"]["code"], json!("already_resolved"));

    // Deny accepted with owner_presence_verified: false -> 200
    let deny_req = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_deny",
        "evt_deny",
        DecisionKind::Deny,
        &ts,
        false,
    );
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

    // Revoke device -> feed returns 403 device_revoked (DISTINCT from unenrolled_device!)
    let (status, _) = send_json(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{DEVICE_ID}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, val) = send_json(&app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], json!("device_revoked"));
}

#[tokio::test]
async fn ws_atomic_catchup_no_duplicates_and_revoke_terminates_stream() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    // Offline => atomic publish sets should_send_apns[DEVICE_ID] = true
    let p1 = store
        .publish_event_atomic(
            sample_event_input("evt_1", now + Duration::minutes(10), RiskLevel::None),
            now,
        )
        .unwrap();
    assert_eq!(p1.should_send_apns.get(DEVICE_ID), Some(&true));

    let p2 = store
        .publish_event_atomic(
            sample_event_input("evt_2", now + Duration::minutes(10), RiskLevel::Orange),
            now,
        )
        .unwrap();
    assert!(p2.event.cursor > p1.event.cursor);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Connect with ?since=1 to catch up only evt_2
    let url = format!("ws://{addr}/api/v1/events/stream?since={}", p1.event.cursor);
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    let msg = ws.next().await.unwrap().unwrap();
    let evt: GateEvent = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
    assert_eq!(evt.id, "evt_2");

    // Online => atomic publish STILL sets should_send_apns[DEVICE_ID] = true (always push)
    let mut seen = HashSet::new();
    seen.insert(evt.id);
    let p3 = store
        .publish_event_atomic(
            sample_event_input("evt_3", now + Duration::minutes(10), RiskLevel::Red),
            now,
        )
        .unwrap();
    assert_eq!(p3.should_send_apns.get(DEVICE_ID), Some(&true));

    let msg3 = ws.next().await.unwrap().unwrap();
    let evt3: GateEvent = serde_json::from_str(&msg3.into_text().unwrap()).unwrap();
    assert_eq!(evt3.id, "evt_3");
    assert!(seen.insert(evt3.id)); // strictly no duplicates

    // Display-metadata enrichment on a pending event (e.g. async github_login resolution for PATCH)
    // must be delivered over WebSocket even though its cursor was already sent.
    assert!(store.update_event_display_metadata(
        "evt_3",
        Some("Updated PR title".to_string()),
        Some("private".to_string()),
        Some("demo-actor-login".to_string()),
    ));
    let msg3_updated = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver display metadata update")
        .unwrap()
        .unwrap();
    let evt3_updated: GateEvent = serde_json::from_str(&msg3_updated.into_text().unwrap()).unwrap();
    assert_eq!(evt3_updated.id, "evt_3");
    assert_eq!(evt3_updated.cursor, evt3.cursor);
    assert_eq!(evt3_updated.title, "Updated PR title");
    assert_eq!(evt3_updated.visibility.as_deref(), Some("private"));
    assert_eq!(
        evt3_updated.github_login.as_deref(),
        Some("demo-actor-login")
    );

    // Negative 1: identical display metadata must NOT be re-forwarded over WS.
    assert!(!store.update_event_display_metadata(
        "evt_3",
        Some("Updated PR title".to_string()),
        Some("private".to_string()),
        Some("demo-actor-login".to_string()),
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "identical display metadata must not be re-sent over WS"
    );

    // Negative 2: an already-expired event must NOT emit a display-metadata update over WS.
    let exp_now = OffsetDateTime::now_utc();
    let p_exp = store
        .publish_event_atomic(
            sample_event_input(
                "evt_expired_meta",
                exp_now - Duration::seconds(5),
                RiskLevel::Orange,
            ),
            exp_now,
        )
        .unwrap();
    let msg_exp = ws.next().await.unwrap().unwrap();
    let evt_exp: GateEvent = serde_json::from_str(&msg_exp.into_text().unwrap()).unwrap();
    assert_eq!(evt_exp.id, "evt_expired_meta");
    assert_eq!(evt_exp.cursor, p_exp.event.cursor);
    assert!(!store.update_event_display_metadata(
        "evt_expired_meta",
        Some("Should not broadcast".to_string()),
        Some("private".to_string()),
        Some("late-actor-login".to_string()),
    ));
    // update_event_display_metadata triggered the first Pending -> Expired transition,
    // so WS receives that single Expired status frame (without the rejected metadata update).
    let msg_exp_done = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver expired transition triggered by display-metadata check")
        .unwrap()
        .unwrap();
    let evt_exp_done: GateEvent = serde_json::from_str(&msg_exp_done.into_text().unwrap()).unwrap();
    assert_eq!(evt_exp_done.id, "evt_expired_meta");
    assert_eq!(evt_exp_done.cursor, p_exp.event.cursor);
    assert_eq!(evt_exp_done.status, EventStatus::Expired);
    assert_ne!(evt_exp_done.title, "Should not broadcast");
    assert!(evt_exp_done.github_login.is_none());
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "expired event must not re-send display metadata over WS"
    );

    // Negative 3: an already-decided event must NOT emit a display-metadata update over WS.
    let decide_now = OffsetDateTime::now_utc();
    let signed_at = format_rfc3339(decide_now);
    let decision = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_ws_neg",
        "evt_3",
        DecisionKind::Approve,
        &signed_at,
        true,
    );
    store.submit_decision(&decision, ALICE, decide_now).unwrap();
    assert_eq!(
        store.get_event("evt_3", decide_now).unwrap().status,
        EventStatus::Approved
    );
    // Status transition from Pending -> Approved must be forwarded over WS even though
    // evt_3.cursor <= last_sent_cursor (so clients clear the pending card).
    let msg3_decided = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver status transition after decision")
        .unwrap()
        .unwrap();
    let evt3_decided: GateEvent = serde_json::from_str(&msg3_decided.into_text().unwrap()).unwrap();
    assert_eq!(evt3_decided.id, "evt_3");
    assert_eq!(evt3_decided.cursor, evt3.cursor);
    assert_eq!(evt3_decided.status, EventStatus::Approved);

    assert!(!store.update_event_display_metadata(
        "evt_3",
        Some("After decision".to_string()),
        Some("public".to_string()),
        Some("after-decision-login".to_string()),
    ));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "decided event must not re-send display metadata over WS"
    );

    // Revoke device while WS is open -> server immediately sends Close frame and closes socket!
    store
        .revoke_device(DEVICE_ID, ALICE, OffsetDateTime::now_utc())
        .unwrap();

    let closed_frame = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should close promptly on revoke");
    match closed_frame {
        Some(Ok(WsMessage::Close(Some(frame)))) => {
            assert_eq!(frame.reason.as_str(), "device_revoked");
        }
        Some(Ok(WsMessage::Close(None))) | None => {}
        other => panic!("expected close frame on revoke, got {other:?}"),
    }

    // Presence guard must be dropped so device no longer shows online
    for _ in 0..50 {
        if !store.is_device_online(DEVICE_ID) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!store.is_device_online(DEVICE_ID));

    server.abort();
}

#[tokio::test]
async fn ws_forwards_all_non_pending_status_transitions_without_cursor_regression() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("ws://{addr}/api/v1/events/stream");
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    // Publish 3 pending events: evt_ap (C1), evt_deny (C2), evt_exp (C3).
    let p_ap = store
        .publish_event_atomic(
            sample_event_input("evt_ap", now + Duration::minutes(10), RiskLevel::Orange),
            now,
        )
        .unwrap();
    let p_deny = store
        .publish_event_atomic(
            sample_event_input("evt_deny", now + Duration::minutes(10), RiskLevel::Orange),
            now,
        )
        .unwrap();
    let p_exp = store
        .publish_event_atomic(
            sample_event_input("evt_exp", now + Duration::seconds(30), RiskLevel::Orange),
            now,
        )
        .unwrap();
    assert!(p_ap.event.cursor < p_deny.event.cursor);
    assert!(p_deny.event.cursor < p_exp.event.cursor);

    for (expected_id, expected_cursor) in [
        ("evt_ap", p_ap.event.cursor),
        ("evt_deny", p_deny.event.cursor),
        ("evt_exp", p_exp.event.cursor),
    ] {
        let msg = ws.next().await.unwrap().unwrap();
        let evt: GateEvent = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
        assert_eq!(evt.id, expected_id);
        assert_eq!(evt.cursor, expected_cursor);
        assert_eq!(evt.status, EventStatus::Pending);
    }

    // 1. Approved (autopilot resolution) at cursor C1 < last_sent_cursor (C3).
    assert!(store.resolve_autopilot_event("evt_ap", "已由 autopilot 放行"));
    let msg_ap_done = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver autopilot approved transition")
        .unwrap()
        .unwrap();
    let val_ap: serde_json::Value =
        serde_json::from_str(&msg_ap_done.into_text().unwrap()).unwrap();
    assert_eq!(val_ap["id"], json!("evt_ap"));
    assert_eq!(val_ap["cursor"], json!(p_ap.event.cursor));
    assert_eq!(val_ap["status"], json!("approved"));

    // Repeating resolve_autopilot_event is a no-op and must not spam WS.
    assert!(!store.resolve_autopilot_event("evt_ap", "已由 autopilot 放行"));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "already-approved event must not re-send over WS"
    );

    // 2. Denied (owner decision deny) at cursor C2 < last_sent_cursor (C3).
    let deny_signed_at = format_rfc3339(now);
    let deny_dec = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_ws_deny",
        "evt_deny",
        DecisionKind::Deny,
        &deny_signed_at,
        true,
    );
    store.submit_decision(&deny_dec, ALICE, now).unwrap();
    let msg_deny_done = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver denied transition")
        .unwrap()
        .unwrap();
    let val_deny: serde_json::Value =
        serde_json::from_str(&msg_deny_done.into_text().unwrap()).unwrap();
    assert_eq!(val_deny["id"], json!("evt_deny"));
    assert_eq!(val_deny["cursor"], json!(p_deny.event.cursor));
    assert_eq!(val_deny["status"], json!("denied"));

    // Idempotent replay of decision must not re-send over WS.
    store.submit_decision(&deny_dec, ALICE, now).unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "replayed deny decision must not re-send over WS"
    );

    // 3. Expired (expiry sweep) at cursor C3 == last_sent_cursor (C3).
    // sample_event_input has payload: None, so purged count is 0, yet the Pending -> Expired
    // transition must still be broadcast and forwarded over WS.
    assert_eq!(
        store.sweep_expired_payloads_at(now + Duration::seconds(60)),
        0
    );
    let msg_exp_done = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver expired transition")
        .unwrap()
        .unwrap();
    let val_exp: serde_json::Value =
        serde_json::from_str(&msg_exp_done.into_text().unwrap()).unwrap();
    assert_eq!(val_exp["id"], json!("evt_exp"));
    assert_eq!(val_exp["cursor"], json!(p_exp.event.cursor));
    assert_eq!(val_exp["status"], json!("expired"));

    // Subsequent sweep is a no-op and must not re-send over WS.
    assert_eq!(
        store.sweep_expired_payloads_at(now + Duration::seconds(90)),
        0
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "already-expired event must not re-send over WS"
    );

    // 4. Cursor monotonicity: new event at C4 > C3 arrives normally after transitions.
    let p_next = store
        .publish_event_atomic(
            sample_event_input("evt_next", now + Duration::minutes(10), RiskLevel::Red),
            now,
        )
        .unwrap();
    assert!(p_next.event.cursor > p_exp.event.cursor);
    let msg_next = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver subsequent event")
        .unwrap()
        .unwrap();
    let evt_next: GateEvent = serde_json::from_str(&msg_next.into_text().unwrap()).unwrap();
    assert_eq!(evt_next.id, "evt_next");
    assert_eq!(evt_next.cursor, p_next.event.cursor);
    assert_eq!(evt_next.status, EventStatus::Pending);

    // 5. Reconnect with ?since=C3 replays the expiry transition for p_exp AND evt_next (no silent drop).
    let replay_url = format!(
        "ws://{addr}/api/v1/events/stream?since={}",
        p_exp.event.cursor
    );
    let (mut ws_replay, _) = connect_async(&replay_url).await.expect("ws replay connect");
    let mut replayed = Vec::new();
    while let Ok(Some(Ok(msg))) =
        tokio::time::timeout(std::time::Duration::from_millis(200), ws_replay.next()).await
    {
        let evt: GateEvent = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
        replayed.push((evt.id, evt.status));
    }
    assert!(
        replayed.contains(&("evt_exp".to_string(), EventStatus::Expired)),
        "replay must include terminal expiry transition after since: {replayed:?}"
    );
    assert!(
        replayed.contains(&("evt_next".to_string(), EventStatus::Pending)),
        "replay must include evt_next: {replayed:?}"
    );

    server.abort();
}

#[tokio::test]
async fn ws_forwards_non_sweep_expiry_transition_exactly_once() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("ws://{addr}/api/v1/events/stream");
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    let p = store
        .publish_event_atomic(
            sample_event_input(
                "evt_non_sweep_exp",
                now + Duration::seconds(30),
                RiskLevel::Orange,
            ),
            now,
        )
        .unwrap();
    let pending_msg = ws.next().await.unwrap().unwrap();
    let pending_evt: GateEvent = serde_json::from_str(&pending_msg.into_text().unwrap()).unwrap();
    assert_eq!(pending_evt.id, "evt_non_sweep_exp");
    assert_eq!(pending_evt.cursor, p.event.cursor);
    assert_eq!(pending_evt.status, EventStatus::Pending);

    // Trigger Pending -> Expired on a NON-sweep path (get_event) first.
    let expired_at = now + Duration::seconds(60);
    let fetched = store.get_event("evt_non_sweep_exp", expired_at).unwrap();
    assert_eq!(fetched.status, EventStatus::Expired);

    // Connected subscriber must still receive exactly one `expired` frame.
    let msg_exp = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver non-sweep expired transition")
        .unwrap()
        .unwrap();
    let val_exp: serde_json::Value = serde_json::from_str(&msg_exp.into_text().unwrap()).unwrap();
    assert_eq!(val_exp["id"], json!("evt_non_sweep_exp"));
    assert_eq!(val_exp["cursor"], json!(p.event.cursor));
    assert_eq!(val_exp["status"], json!("expired"));

    // Subsequent REST touches, second subscribe, and sweep must not re-broadcast.
    let _ = store.get_event("evt_non_sweep_exp", expired_at).unwrap();
    let _ = store.list_events(None, None, expired_at);
    let _ = store.subscribe_and_snapshot(None, None, expired_at);
    assert_eq!(store.sweep_expired_payloads_at(expired_at), 0);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(120), ws.next())
            .await
            .is_err(),
        "already-expired event must not emit duplicate frames on WS"
    );

    server.abort();
}

#[tokio::test]
async fn ws_since_cursor_skips_terminal_transition_for_unseen_pending() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Publish event at cursor C1; connect with ?since=C1 so Pending frame for C1 is never sent.
    let p_ap = store
        .publish_event_atomic(
            sample_event_input(
                "evt_unseen_ap",
                now + Duration::minutes(10),
                RiskLevel::Orange,
            ),
            now,
        )
        .unwrap();
    let url_ap = format!(
        "ws://{addr}/api/v1/events/stream?since={}",
        p_ap.event.cursor
    );
    let (mut ws_ap, _) = connect_async(&url_ap).await.expect("ws connect");

    assert!(store.resolve_autopilot_event("evt_unseen_ap", "已由 autopilot 放行"));
    let msg_ap = tokio::time::timeout(std::time::Duration::from_secs(2), ws_ap.next())
        .await
        .expect("subscriber with ?since=C1 must receive Approved transition (#422)")
        .unwrap()
        .unwrap();
    let evt_ap: GateEvent = serde_json::from_str(&msg_ap.into_text().unwrap()).unwrap();
    assert_eq!(evt_ap.id, "evt_unseen_ap");
    assert_eq!(evt_ap.status, EventStatus::Approved);

    // Same positive delivery check for expiry transition on an event created before connect.
    let p_exp = store
        .publish_event_atomic(
            sample_event_input(
                "evt_unseen_exp",
                now + Duration::seconds(30),
                RiskLevel::Orange,
            ),
            now,
        )
        .unwrap();
    let url_exp = format!(
        "ws://{addr}/api/v1/events/stream?since={}",
        p_exp.event.cursor
    );
    let (mut ws_exp, _) = connect_async(&url_exp).await.expect("ws connect");

    let expired = store
        .get_event("evt_unseen_exp", now + Duration::seconds(60))
        .unwrap();
    assert_eq!(expired.status, EventStatus::Expired);
    let msg_exp = tokio::time::timeout(std::time::Duration::from_secs(2), ws_exp.next())
        .await
        .expect("subscriber with ?since=C2 must receive Expired transition (#422)")
        .unwrap()
        .unwrap();
    let evt_exp: GateEvent = serde_json::from_str(&msg_exp.into_text().unwrap()).unwrap();
    assert_eq!(evt_exp.id, "evt_unseen_exp");
    assert_eq!(evt_exp.status, EventStatus::Expired);

    server.abort();
}

#[tokio::test]
async fn http_well_known_and_spa() {
    let store = make_store();
    let app = make_app(store, None);

    let (status, val) = send_json(&app, "GET", "/.well-known/sentinel-gate", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["rp_id"], json!(RP_ID));
    assert_eq!(val["default_theme"], json!("style-b"));
    assert_eq!(val["protocol_version"], json!("2"));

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
async fn snapshot_headers_report_latest_cursor_and_stable_instance_id_when_pending_empty() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);
    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );

    // Initially empty store: latest_cursor is 0.
    let resp0 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/events?status=pending")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp0.status(), StatusCode::OK);
    let cursor0 = resp0
        .headers()
        .get(sentinel_gate_core::HEADER_LATEST_CURSOR)
        .expect("latest_cursor header missing")
        .to_str()
        .unwrap()
        .to_string();
    let inst0 = resp0
        .headers()
        .get(sentinel_gate_core::HEADER_INSTANCE_ID)
        .expect("instance_id header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cursor0, "0");
    assert_eq!(inst0, store.instance_id());
    let body0 = resp0.into_body().collect().await.unwrap().to_bytes();
    let arr0: Value = serde_json::from_slice(&body0).unwrap();
    assert_eq!(arr0, json!([]));

    // Publish an event and resolve it so status=pending is empty again.
    let e1 = store
        .publish_event(
            sample_event_input(
                "evt_resolved_1",
                now + Duration::minutes(10),
                RiskLevel::None,
            ),
            now,
        )
        .unwrap();
    let dec = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_resolved_1",
        &e1.id,
        DecisionKind::Approve,
        &format_rfc3339(now),
        false,
    );
    store.submit_decision(&dec, ALICE, now).unwrap();

    let resp1 = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/events?status=pending")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let cursor1 = resp1
        .headers()
        .get(sentinel_gate_core::HEADER_LATEST_CURSOR)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let inst1 = resp1
        .headers()
        .get(sentinel_gate_core::HEADER_INSTANCE_ID)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    // Decision transition allocates seq = e1.cursor + 1 in the shared monotonic sync space (#422).
    assert_eq!(cursor1, (e1.cursor + 1).to_string());
    assert_eq!(inst1, inst0);
    let body1 = resp1.into_body().collect().await.unwrap().to_bytes();
    let arr1: Value = serde_json::from_slice(&body1).unwrap();
    assert_eq!(arr1, json!([]));
}

#[tokio::test]
async fn snapshot_headers_report_higher_latest_cursor_when_only_older_events_pending() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);
    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );

    // Older pending event (cursor 1).
    let older = store
        .publish_event(
            sample_event_input(
                "evt_older_pending",
                now + Duration::minutes(10),
                RiskLevel::None,
            ),
            now,
        )
        .unwrap();
    // Newer event (cursor 2) resolved so it drops out of status=pending.
    let newer = store
        .publish_event(
            sample_event_input(
                "evt_newer_resolved",
                now + Duration::minutes(10),
                RiskLevel::Orange,
            ),
            now,
        )
        .unwrap();
    assert!(newer.cursor > older.cursor);

    let dec = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "dec_newer_2",
        &newer.id,
        DecisionKind::Deny,
        &format_rfc3339(now),
        false,
    );
    store.submit_decision(&dec, ALICE, now).unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/events?status=pending")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let latest = resp
        .headers()
        .get(sentinel_gate_core::HEADER_LATEST_CURSOR)
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    // Decision transition on `newer` allocates seq = newer.cursor + 1 in the shared sync space (#422).
    assert_eq!(latest, newer.cursor + 1);

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let arr: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(arr.as_array().unwrap().len(), 1);
    assert_eq!(arr[0]["id"], json!("evt_older_pending"));
    assert_eq!(arr[0]["cursor"], json!(older.cursor));
}

#[tokio::test]
async fn new_gate_store_instance_rotates_instance_id_and_resets_latest_cursor() {
    let store1 = make_store();
    let now = OffsetDateTime::now_utc();
    let e1 = store1
        .publish_event(
            sample_event_input("evt_boot1", now + Duration::minutes(10), RiskLevel::None),
            now,
        )
        .unwrap();
    assert_eq!(store1.latest_cursor(), e1.cursor);

    let store2 = make_store();
    assert_ne!(store1.instance_id(), store2.instance_id());
    assert_eq!(store2.latest_cursor(), 0);
}

#[test]
fn payload_is_cleared_after_approve_or_deny_decision() {
    let store = make_store();
    let now = OffsetDateTime::now_utc();
    let key = TestKey::generate();
    enroll_alice(&store, &key);

    for (evt_id, dec_id, decision) in [
        ("evt_ret_approve", "dec_ret_approve", DecisionKind::Approve),
        ("evt_ret_deny", "dec_ret_deny", DecisionKind::Deny),
    ] {
        let mut input = sample_event_input(evt_id, now + Duration::minutes(5), RiskLevel::None);
        input.payload = Some(sentinel_gate_core::DecodedPayload {
            kind: "comment".to_string(),
            preview: Some("Synthetic preview".to_string()),
            fields: vec![sentinel_gate_core::PayloadField {
                label: "Comment".to_string(),
                value: "Synthetic secret comment body".to_string(),
            }],
            truncated: false,
        });
        let published = store.publish_event(input, now).unwrap();
        assert!(published.payload.is_some());

        let req = sign_decision(
            &key,
            DEVICE_ID,
            KEY_ID,
            dec_id,
            evt_id,
            decision,
            &format_rfc3339(now),
            false,
        );
        store.submit_decision(&req, ALICE, now).unwrap();

        let after = store.get_event(evt_id, now).unwrap();
        assert_eq!(after.payload, None);
        assert!(serde_json::to_value(&after)
            .unwrap()
            .get("payload")
            .is_none());
    }
}

#[test]
fn payload_is_cleared_after_expiry_and_omitted_from_get_and_list() {
    let store = make_store();
    let now = OffsetDateTime::now_utc();
    let mut input = sample_event_input(
        "evt_ret_expire",
        now + Duration::seconds(30),
        RiskLevel::None,
    );
    input.payload = Some(sentinel_gate_core::DecodedPayload {
        kind: "issue_create".to_string(),
        preview: Some("Expiring issue".to_string()),
        fields: vec![sentinel_gate_core::PayloadField {
            label: "Body".to_string(),
            value: "Expiring synthetic body".to_string(),
        }],
        truncated: false,
    });
    let published = store.publish_event(input, now).unwrap();
    assert!(published.payload.is_some());

    // Advance past expiry so refresh_expiry transitions Pending -> Expired.
    let later = now + Duration::seconds(60);
    let after_get = store.get_event("evt_ret_expire", later).unwrap();
    assert_eq!(after_get.status, EventStatus::Expired);
    assert_eq!(after_get.payload, None);
    assert!(serde_json::to_value(&after_get)
        .unwrap()
        .get("payload")
        .is_none());

    let listed = store.list_events(None, Some(EventStatus::Expired), later);
    let item = listed.iter().find(|e| e.id == "evt_ret_expire").unwrap();
    assert_eq!(item.payload, None);
    assert!(serde_json::to_value(item).unwrap().get("payload").is_none());
}

#[tokio::test]
async fn autopilot_status_and_signed_toggle_contract() {
    use sentinel_gate_core::{
        canonical_autopilot_preimage, AutopilotControl, AutopilotGrantScope, AutopilotMode,
        AutopilotStatusResponse, GateError, SignedAutopilotToggleRequest,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    #[allow(dead_code)]
    struct RecordedChange {
        actor: String,
        device_id: String,
        change_id: String,
        transition: String,
        generation: u64,
    }

    struct FakeAutopilot {
        mode: Mutex<AutopilotMode>,
        generation: Mutex<u64>,
        changes: Mutex<Vec<RecordedChange>>,
    }

    impl AutopilotControl for FakeAutopilot {
        fn status(&self) -> Result<AutopilotStatusResponse, GateError> {
            let mode = *self.mode.lock().unwrap();
            Ok(AutopilotStatusResponse {
                mode,
                disk_mode: AutopilotMode::Off,
                overridden: mode != AutopilotMode::Off,
                pending_window_secs: 15,
                policy_generation: *self.generation.lock().unwrap(),
                orange_locked: true,
                active_scope: vec![AutopilotGrantScope {
                    grant_id: "grant:0123456789abcdef".into(),
                    identity: "muse".into(),
                    route: "discord".into(),
                    methods: vec!["POST".into()],
                    paths: vec!["/api/v10/channels/*/messages".into()],
                    tiers: vec!["green".into()],
                }],
                ignore_green_notifications: false,
            })
        }

        fn set_mode(
            &self,
            mode: AutopilotMode,
            actor_tailnet_identity: &str,
            device_id: &str,
            change_id: &str,
            _signed_at: &str,
            _owner_presence_verified: bool,
        ) -> Result<AutopilotStatusResponse, GateError> {
            if mode == AutopilotMode::Orange {
                return Err(GateError::autopilot_tier_locked("orange locked"));
            }
            let mut m = self.mode.lock().unwrap();
            let from = m.as_str().to_string();
            *m = mode;
            let mut g = self.generation.lock().unwrap();
            *g += 1;
            self.changes.lock().unwrap().push(RecordedChange {
                actor: actor_tailnet_identity.into(),
                device_id: device_id.into(),
                change_id: change_id.into(),
                transition: format!("{from}->{}", mode.as_str()),
                generation: *g,
            });
            drop(m);
            drop(g);
            self.status()
        }
    }

    let store = make_store();
    let ctrl = Arc::new(FakeAutopilot {
        mode: Mutex::new(AutopilotMode::Off),
        generation: Mutex::new(1),
        changes: Mutex::new(Vec::new()),
    });
    store.set_autopilot_control(ctrl.clone());
    let key = TestKey::generate();
    let peer = PeerIdentity::new_verified_user(ALICE, None);
    let app = make_app(store.clone(), Some(peer.clone()));
    let unauth_app = make_app(store.clone(), None);

    // Enroll Alice's device.
    let (st, opts) = send_json(&app, "POST", "/api/v1/pairing/options", Some(json!({}))).await;
    assert_eq!(st, StatusCode::OK);
    let challenge = opts["challenge"].as_str().unwrap().to_string();
    let pre = canonical_pairing_preimage(RP_ID, ALICE, DEVICE_ID, KEY_ID, &challenge).unwrap();
    let sig = key.sign_der_b64(pre.as_bytes());
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/pairing/complete",
        Some(
            serde_json::to_value(PairingCompleteRequest {
                challenge,
                device_id: DEVICE_ID.into(),
                key_id: KEY_ID.into(),
                public_key_x963_b64: key.pub_x963_b64.clone(),
                challenge_signature_der_b64: sig,
                passkey_credential_id: None,
                apns_token: None,
                apns_environment: None,
                fcm_token: None,
                locale: None,
                simulated: false,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Unauthenticated GET and POST fail closed with 403.
    let (st, _) = send_raw(&unauth_app, "GET", "/api/v1/autopilot", None).await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
    let (st, _) = send_raw(&unauth_app, "POST", "/api/v1/autopilot", None).await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);

    // GET returns live status and scope.
    let (st, body) = send_raw(&app, "GET", "/api/v1/autopilot", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["mode"], "off");
    assert_eq!(body["disk_mode"], "off");
    assert_eq!(body["overridden"], false);
    assert_eq!(body["orange_locked"], true);
    assert_eq!(body["policy_generation"], 1);
    assert_eq!(body["active_scope"][0]["route"], "discord");

    let sign_toggle = |change_id: &str, mode: AutopilotMode, op_verified: bool| {
        let signed_at = format_rfc3339(OffsetDateTime::now_utc());
        let pre =
            canonical_autopilot_preimage(RP_ID, DEVICE_ID, KEY_ID, change_id, mode, &signed_at)
                .unwrap();
        SignedAutopilotToggleRequest {
            rp_id: RP_ID.into(),
            device_id: DEVICE_ID.into(),
            key_id: KEY_ID.into(),
            change_id: change_id.into(),
            mode,
            signed_at,
            signature_der_b64: key.sign_der_b64(pre.as_bytes()),
            owner_presence_verified: op_verified,
        }
    };

    // Reject orange (MVP lock).
    let req_orange = sign_toggle("chg-orange", AutopilotMode::Orange, true);
    let (st, err) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_orange).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"]["code"], "autopilot_tier_locked");

    // Reject non-biometric (owner_presence_verified = false).
    let req_no_bio = sign_toggle("chg-nobio", AutopilotMode::Green, false);
    let (st, err) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_no_bio).unwrap()),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(err["error"]["code"], "owner_presence_required");

    // Toggle off -> green succeeds immediately and audits transition.
    let req_green = sign_toggle("chg-1", AutopilotMode::Green, true);
    let (st, res) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_green).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["mode"], "green");
    assert_eq!(res["policy_generation"], 2);

    // Idempotent replay returns same status without double-applying.
    let (st, replay) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_green).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(replay["policy_generation"], 2);

    // Toggle green -> off succeeds and bumps generation again.
    let req_off = sign_toggle("chg-2", AutopilotMode::Off, true);
    let (st, res) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_off).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["mode"], "off");
    assert_eq!(res["policy_generation"], 3);

    let recorded = ctrl.changes.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].transition, "off->green");
    assert_eq!(recorded[1].transition, "green->off");

    // Concurrent identical change_id requests apply exactly once (atomic replay guard).
    let req_concurrent = sign_toggle("chg-concurrent", AutopilotMode::Green, true);
    let r1 = tokio::spawn({
        let app = app.clone();
        let body = serde_json::to_value(&req_concurrent).unwrap();
        async move { send_json(&app, "POST", "/api/v1/autopilot", Some(body)).await }
    });
    let r2 = tokio::spawn({
        let app = app.clone();
        let body = serde_json::to_value(&req_concurrent).unwrap();
        async move { send_json(&app, "POST", "/api/v1/autopilot", Some(body)).await }
    });
    let ((s1, b1), (s2, b2)) = (r1.await.unwrap(), r2.await.unwrap());
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b1["policy_generation"], 4);
    assert_eq!(b2["policy_generation"], 4);
    assert_eq!(b1["overridden"], true);
    assert_eq!(ctrl.changes.lock().unwrap().len(), 3);

    // Reusing the same change_id with a different mode fails closed with 409 replay_conflict.
    let req_conflict = sign_toggle("chg-concurrent", AutopilotMode::Off, true);
    let (sc, errc) = send_json(
        &app,
        "POST",
        "/api/v1/autopilot",
        Some(serde_json::to_value(&req_conflict).unwrap()),
    )
    .await;
    assert_eq!(sc, StatusCode::CONFLICT);
    assert_eq!(errc["error"]["code"], "replay_conflict");
    assert_eq!(ctrl.changes.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn websocket_same_cursor_autopilot_deadline_clear_is_forwarded() {
    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("ws://{addr}/api/v1/events/stream");
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    let deadline = format_rfc3339(now + Duration::seconds(15));
    let mut input = sample_event_input(
        "evt_ws_ap_clear",
        now + Duration::minutes(10),
        RiskLevel::None,
    );
    input.title = String::new();
    input.autopilot_deadline_at = Some(deadline.clone());
    let published = store.publish_event_atomic(input, now).unwrap();

    // First WS frame carries autopilot_deadline_at.
    let first_msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should deliver initial pending event")
        .unwrap()
        .unwrap();
    let first_json: serde_json::Value =
        serde_json::from_str(&first_msg.into_text().unwrap()).unwrap();
    assert_eq!(first_json["id"], "evt_ws_ap_clear");
    assert_eq!(first_json["cursor"], published.event.cursor);
    assert_eq!(first_json["status"], "pending");
    assert_eq!(first_json["autopilot_deadline_at"], deadline);

    // Clearing the deadline on the same cursor must forward a second WS frame even when
    // title/visibility/github_login are all empty/None.
    assert!(store.clear_autopilot_deadline("evt_ws_ap_clear"));
    let second_msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("ws should forward same-cursor autopilot_deadline_at clear frame")
        .unwrap()
        .unwrap();
    let second_json: serde_json::Value =
        serde_json::from_str(&second_msg.into_text().unwrap()).unwrap();
    assert_eq!(second_json["id"], "evt_ws_ap_clear");
    assert_eq!(second_json["cursor"], published.event.cursor);
    assert_eq!(second_json["status"], "pending");
    assert!(
        second_json.get("autopilot_deadline_at").is_none()
            || second_json["autopilot_deadline_at"].is_null(),
        "expected cleared autopilot_deadline_at in WS frame, got: {second_json}"
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_concurrent_connect_publish_loop_delivers_all_events_without_gaps_or_duplicates() {
    const ROUNDS: usize = 12;
    const EVENTS_PER_ROUND: usize = 32;

    let store = make_store();
    let key = TestKey::generate();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    for round in 0..ROUNDS {
        let since = (round * EVENTS_PER_ROUND) as u64;
        let barrier = Arc::new(Barrier::new(2));
        let pub_barrier = Arc::clone(&barrier);
        let pub_store = store.clone();

        let pub_handle = tokio::spawn(async move {
            let now = OffsetDateTime::now_utc();
            pub_barrier.wait().await;
            let mut published_cursors = Vec::with_capacity(EVENTS_PER_ROUND);
            for i in 0..EVENTS_PER_ROUND {
                let id = format!("evt_conc_r{round}_{i}");
                let published = pub_store
                    .publish_event_atomic(
                        sample_event_input(&id, now + Duration::minutes(10), RiskLevel::Orange),
                        now,
                    )
                    .expect("concurrent publish must succeed");
                published_cursors.push(published.event.cursor);
                if i % 2 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            published_cursors
        });

        barrier.wait().await;
        for _ in 0..(round % 4) {
            tokio::task::yield_now().await;
        }

        let url = format!("ws://{addr}/api/v1/events/stream?since={since}");
        let (mut ws, _) = connect_async(&url).await.expect("ws connect");

        let mut seen = HashSet::with_capacity(EVENTS_PER_ROUND);
        for i in 0..EVENTS_PER_ROUND {
            let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
                .await
                .unwrap_or_else(|_| panic!("round {round} event {i} timed out"))
                .expect("ws stream ended prematurely")
                .expect("ws frame error");
            let text = msg
                .into_text()
                .unwrap_or_else(|e| panic!("round {round} event {i} non-text frame: {e}"));
            let evt: GateEvent = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("round {round} event {i} invalid GateEvent JSON: {e}"));
            let expected_cursor = since + (i as u64) + 1;
            let expected_id = format!("evt_conc_r{round}_{i}");
            assert_eq!(
                evt.cursor, expected_cursor,
                "round {round} cursor mismatch (gap or reorder)"
            );
            assert_eq!(evt.id, expected_id, "round {round} event id mismatch");
            assert!(
                seen.insert(evt.id),
                "round {round} duplicate event delivered"
            );
        }

        let published_cursors = pub_handle.await.expect("publisher task panicked");
        let expected_cursors: Vec<u64> =
            ((since + 1)..=(since + EVENTS_PER_ROUND as u64)).collect();
        assert_eq!(published_cursors, expected_cursors);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), ws.next())
                .await
                .is_err(),
            "round {round} must not emit duplicate trailing frames"
        );
        drop(ws);
    }

    server.abort();
}

#[tokio::test]
async fn ws_lagged_broadcast_buffer_emits_resync_and_closes_1013() {
    assert_eq!(DEFAULT_SYNC_BROADCAST_CAPACITY, 256);

    let store = make_store();
    let key = TestKey::generate();
    let now = OffsetDateTime::now_utc();
    enroll_alice(&store, &key);

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let url = format!("ws://{addr}/api/v1/events/stream");
    let (mut ws, _) = connect_async(&url).await.expect("ws connect");

    // Publish and read one seed event so the server handler is definitely parked in the live
    // broadcast select! loop with `last_sent_seq == seed.event.cursor`.
    let seed = store
        .publish_event_atomic(
            sample_event_input("evt_lag_seed", now + Duration::minutes(10), RiskLevel::None),
            now,
        )
        .unwrap();
    let seed_msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("seed event should arrive")
        .unwrap()
        .unwrap();
    let seed_evt: GateEvent = serde_json::from_str(&seed_msg.into_text().unwrap()).unwrap();
    assert_eq!(seed_evt.id, "evt_lag_seed");
    assert_eq!(seed_evt.cursor, seed.event.cursor);

    // Overflow the 256-slot broadcast buffer synchronously without yielding to the current-thread
    // runtime so `rx.recv()` deterministically hits `RecvError::Lagged`.
    const OVERFLOW: usize = 64;
    let total_burst = DEFAULT_SYNC_BROADCAST_CAPACITY + OVERFLOW;
    for i in 0..total_burst {
        store
            .publish_event_atomic(
                sample_event_input(
                    &format!("evt_lag_burst_{i}"),
                    now + Duration::minutes(10),
                    RiskLevel::Orange,
                ),
                now,
            )
            .unwrap();
    }

    // Server must emit a `type: "resync"` frame followed by Close(1013, "lagged_resync").
    let resync_msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("expected resync text frame on broadcast lag")
        .expect("stream closed before resync frame")
        .expect("ws error reading resync frame");
    let resync_val: Value = serde_json::from_str(&resync_msg.into_text().unwrap()).unwrap();
    assert_eq!(resync_val["type"], json!("resync"));
    assert_eq!(resync_val["last_cursor"], json!(seed.event.cursor));
    assert_eq!(resync_val["skipped"], json!(OVERFLOW));

    let close_msg = tokio::time::timeout(std::time::Duration::from_secs(2), ws.next())
        .await
        .expect("expected 1013 close frame after resync")
        .expect("stream ended without close frame")
        .expect("ws error reading close frame");
    match close_msg {
        WsMessage::Close(Some(frame)) => {
            assert_eq!(
                u16::from(frame.code),
                1013,
                "expected WebSocket 1013 Try Again Later close code"
            );
            assert_eq!(frame.reason.as_str(), "lagged_resync");
        }
        other => panic!("expected Close(1013, lagged_resync), got {other:?}"),
    }

    server.abort();
}

#[test]
fn pairing_challenge_ttl_expiry_boundary() {
    assert_eq!(PAIRING_CHALLENGE_TTL_SECS, 300);

    let store = make_store();
    let t0 = OffsetDateTime::now_utc();

    let build_signed_req = |key: &TestKey, device_id: &str, key_id: &str, challenge: String| {
        let preimage = canonical_pairing_preimage(
            RP_ID,
            &ALICE.to_ascii_lowercase(),
            device_id,
            key_id,
            &challenge,
        )
        .unwrap();
        PairingCompleteRequest {
            device_id: device_id.to_string(),
            key_id: key_id.to_string(),
            public_key_x963_b64: key.pub_x963_b64.clone(),
            challenge,
            challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
            passkey_credential_id: None,
            apns_token: None,
            apns_environment: None,
            fcm_token: None,
            locale: None,
            simulated: false,
        }
    };

    // Boundary 1: completing at exactly t0 + 300s succeeds.
    let key_ok = TestKey::generate();
    let opts_ok = store.issue_pairing_challenge(ALICE, t0).unwrap();
    let req_ok = build_signed_req(
        &key_ok,
        "dev_ttl_exact_300",
        "key_ttl_ok",
        opts_ok.challenge,
    );
    let enrolled = store
        .enroll_device(
            &req_ok,
            ALICE,
            t0 + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS),
        )
        .expect("pairing completion at exactly t0+300s must succeed");
    assert_eq!(enrolled.device_id, "dev_ttl_exact_300");
    assert!(store.is_device_active("dev_ttl_exact_300"));

    // Boundary 2: completing at t0 + 301s fails closed with 401 invalid_challenge.
    let key_exp = TestKey::generate();
    let opts_exp = store.issue_pairing_challenge(ALICE, t0).unwrap();
    let req_exp = build_signed_req(
        &key_exp,
        "dev_ttl_expired_301",
        "key_ttl_exp",
        opts_exp.challenge,
    );
    let err = store
        .enroll_device(
            &req_exp,
            ALICE,
            t0 + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS + 1),
        )
        .expect_err("pairing completion at t0+301s must fail");
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(err.code, "invalid_challenge");
    assert!(!store.is_device_active("dev_ttl_expired_301"));

    // Expired challenge must also be single-use consumed (cannot be replayed even at t0+300s).
    let replay_err = store
        .enroll_device(
            &req_exp,
            ALICE,
            t0 + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS),
        )
        .expect_err("consumed expired challenge must not be replayable");
    assert_eq!(replay_err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(replay_err.code, "invalid_challenge");
}

#[tokio::test]
async fn empty_owner_identities_fails_closed_on_enrollment_and_passkey_registration() {
    // AC4 Finding 1: unconfigured (empty) owner_identities MUST fail closed on pairing and
    // passkey registration, never open enrollment.
    let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
    let now = OffsetDateTime::now_utc();

    let err = store
        .issue_pairing_challenge(ALICE, now)
        .expect_err("empty owner_identities must reject pairing options");
    assert_eq!(err.status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(err.code, "owner_authorization_required");

    let app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let (st, body) = send_json(&app, "POST", "/api/v1/pairing/options", Some(json!({}))).await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "owner_authorization_required");

    let (st, body) = send_json(
        &app,
        "POST",
        "/api/v1/passkey/register/options",
        Some(json!({"device_id": "dev-1"})),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "owner_authorization_required");
}

#[tokio::test]
async fn whois_tagged_machine_principal_rejected_even_when_node_name_collides_with_owner() {
    // AC4 Finding 2: Real Tailscale WhoIs for a tagged machine produces `user: None`,
    // `tags: ["tag:agent-caller"]`, and `node_name` which could collide with an owner string.
    // `verify_whois_enforce` MUST tag it as `PeerPrincipalKind::Machine`, and owner-plane
    // endpoints MUST reject it with `403 owner_authorization_required`.
    let raw_whois_json = r#"{
        "Node": {
            "StableID": "node-agent-collision",
            "Name": "alice@example.com.tailnet.ts.net.",
            "Tags": ["tag:agent-caller"]
        },
        "UserProfile": {
            "LoginName": "alice@example.com"
        }
    }"#;
    let parsed = oab_tailnet_identity::parse_whois(raw_whois_json).expect("valid WhoIs JSON");
    assert_eq!(parsed.user, None, "tagged machine must have no user login");
    assert_eq!(parsed.tags, vec!["tag:agent-caller".to_string()]);

    let policy = BindingPolicy::new(
        WhoIsMode::Enforce,
        false,
        Vec::<String>::new(),
        vec!["tag:agent-caller".to_string()],
    );
    let ip: std::net::IpAddr = "100.64.0.99".parse().unwrap();
    let verified = verify_whois_enforce(ip, Some(&parsed), &policy, None)
        .expect("tagged caller allowed by tag policy");
    assert!(!verified.is_verified_user());
    assert_eq!(
        verified.principal_kind,
        sentinel_gate_core::PeerPrincipalKind::Machine
    );

    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate")
            .with_owner_identities([verified.tailnet_identity.clone()]),
    );
    let app = make_app(store, Some(verified));
    let (st, body) = send_json(&app, "POST", "/api/v1/pairing/options", Some(json!({}))).await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "owner_authorization_required");

    let (st_get, body_get) = send_json(&app, "GET", "/api/v1/tier-overrides", None).await;
    assert_eq!(st_get, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(body_get["error"]["code"], "owner_authorization_required");
}

#[tokio::test]
async fn autopilot_ignore_green_preferences_put_get_and_per_identity_isolation() {
    use sentinel_gate_core::{AutopilotControl, AutopilotMode, AutopilotStatusResponse, GateError};
    use std::sync::{Arc, Mutex};

    struct ToggleAutopilot {
        mode: Mutex<AutopilotMode>,
    }

    impl AutopilotControl for ToggleAutopilot {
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
            _actor_tailnet_identity: &str,
            _device_id: &str,
            _change_id: &str,
            _signed_at: &str,
            _owner_presence_verified: bool,
        ) -> Result<AutopilotStatusResponse, GateError> {
            *self.mode.lock().unwrap() = mode;
            self.status()
        }
    }

    // Serde backward compatibility: legacy JSON omitting `ignore_green_notifications` defaults to false.
    let legacy_json = json!({
        "mode": "green",
        "disk_mode": "off",
        "overridden": true,
        "pending_window_secs": 15,
        "policy_generation": 1,
        "orange_locked": true,
        "active_scope": []
    });
    let decoded: AutopilotStatusResponse =
        serde_json::from_value(legacy_json).expect("legacy autopilot status decodes");
    assert!(!decoded.ignore_green_notifications);

    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    store.set_autopilot_control(Arc::new(ToggleAutopilot {
        mode: Mutex::new(AutopilotMode::Green),
    }));

    let key_alice = TestKey::generate();
    let key_bob = TestKey::generate();
    let alice_app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(ALICE, None)),
    );
    let bob_app = make_app(
        store.clone(),
        Some(PeerIdentity::new_verified_user(BOB, None)),
    );
    let untrusted_app = make_app(store.clone(), None);

    // Unenrolled / untrusted peers are rejected on PUT /api/v1/autopilot.
    let (st, _) = send_json(
        &untrusted_app,
        "PUT",
        "/api/v1/autopilot",
        Some(json!({ "ignore_green_notifications": true })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &alice_app,
        "PUT",
        "/api/v1/autopilot",
        Some(json!({ "ignore_green_notifications": true })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::FORBIDDEN);

    // Enroll Alice and Bob.
    let now = OffsetDateTime::now_utc();
    let req_alice = build_pairing_req(&store, &key_alice, ALICE, "dev_alice_513", "key_alice_513");
    store
        .enroll_device(&req_alice, ALICE, now)
        .expect("enroll alice");
    let req_bob = build_pairing_req(&store, &key_bob, BOB, "dev_bob_513", "key_bob_513");
    store.enroll_device(&req_bob, BOB, now).expect("enroll bob");

    // Default is false for both identities.
    let (st, body) = send_json(&alice_app, "GET", "/api/v1/autopilot", None).await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["ignore_green_notifications"], false);

    // Alice enables ignore_green_notifications via PUT /api/v1/autopilot.
    let (st, body) = send_json(
        &alice_app,
        "PUT",
        "/api/v1/autopilot",
        Some(json!({ "ignore_green_notifications": true })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["ignore_green_notifications"], true);
    assert_eq!(body["mode"], "green");

    // Audit record for enabling ignore_green_notifications includes actor, device_id, and outcome.
    assert!(
        store.audit_log().iter().any(|r| {
            r.kind == "autopilot_preferences_update"
                && r.tailnet_identity.as_deref() == Some(ALICE)
                && r.device_id.as_deref() == Some("dev_alice_513")
                && r.outcome == "ignore_green_on"
        }),
        "expected autopilot_preferences_update audit record for ignore_green_on"
    );

    // GET reflects true for Alice, still false for Bob (strict per-identity isolation).
    let (st, body) = send_json(&alice_app, "GET", "/api/v1/autopilot", None).await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["ignore_green_notifications"], true);

    let (st, body) = send_json(&bob_app, "GET", "/api/v1/autopilot", None).await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["ignore_green_notifications"], false);

    // Signed POST /api/v1/autopilot mode switch preserves Alice's `ignore_green_notifications: true`.
    let signed_at = format_rfc3339(OffsetDateTime::now_utc());
    let preimage = sentinel_gate_core::canonical_autopilot_preimage(
        RP_ID,
        "dev_alice_513",
        "key_alice_513",
        "chg_513_preserve_pref",
        AutopilotMode::Off,
        &signed_at,
    )
    .expect("canonical autopilot preimage");
    let sig_b64 = key_alice.sign_der_b64(preimage.as_bytes());
    let (st, body) = send_json(
        &alice_app,
        "POST",
        "/api/v1/autopilot",
        Some(json!({
            "rp_id": RP_ID,
            "device_id": "dev_alice_513",
            "key_id": "key_alice_513",
            "change_id": "chg_513_preserve_pref",
            "mode": "off",
            "signed_at": signed_at,
            "signature_der_b64": sig_b64,
            "owner_presence_verified": true
        })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["mode"], "off");
    assert_eq!(
        body["ignore_green_notifications"], true,
        "POST /api/v1/autopilot mode switch must preserve ignore_green_notifications: true"
    );

    // Alice disables ignore_green_notifications back to false.
    let (st, body) = send_json(
        &alice_app,
        "PUT",
        "/api/v1/autopilot",
        Some(json!({ "ignore_green_notifications": false })),
    )
    .await;
    assert_eq!(st, axum::http::StatusCode::OK);
    assert_eq!(body["ignore_green_notifications"], false);

    // Audit record for disabling ignore_green_notifications includes actor, device_id, and outcome.
    assert!(
        store.audit_log().iter().any(|r| {
            r.kind == "autopilot_preferences_update"
                && r.tailnet_identity.as_deref() == Some(ALICE)
                && r.device_id.as_deref() == Some("dev_alice_513")
                && r.outcome == "ignore_green_off"
        }),
        "expected autopilot_preferences_update audit record for ignore_green_off"
    );
}
