use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::{Extension, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::webauthn::{
    rp_id_sha256, sha256_hex, AUTH_FLAG_AT, AUTH_FLAG_ED, AUTH_FLAG_UP, AUTH_FLAG_UV,
};
use sentinel_gate_core::{
    build_router, canonical_pairing_preimage, canonical_passkey_register_preimage, format_rfc3339,
    DecisionKind, GateConfig, GateStore, PairingCompleteRequest, PasskeyAuthCompleteRequest,
    PasskeyRegisterCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel, ScanSummary,
    SignedDecisionRequest, MAX_PASSKEY_CHALLENGES_PER_DEVICE, PASSKEY_SESSION_TTL_SECS,
};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const RP_ID: &str = "sentinel.tailnet.ts.net";
const RP_NAME: &str = "Sentinel Gate";
const PEER_A: &str = "alice@example.com";
const PEER_B: &str = "bob@example.com";

fn make_keypair() -> (EcdsaKeyPair, String, [u8; 65]) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    let mut x963 = [0u8; 65];
    x963.copy_from_slice(pub_bytes);
    (kp, STANDARD.encode(x963), x963)
}

fn sign_der_b64(kp: &EcdsaKeyPair, msg: &[u8]) -> String {
    let rng = SystemRandom::new();
    let sig = kp.sign(&rng, msg).unwrap();
    STANDARD.encode(sig.as_ref())
}

fn make_store() -> GateStore {
    GateStore::new(GateConfig::new(RP_ID, RP_NAME).with_owner_identities([PEER_A, PEER_B]))
}

fn make_app(store: GateStore, peer: Option<&str>) -> Router {
    let mut router = build_router(store);
    if let Some(p) = peer {
        router = router.layer(Extension(PeerIdentity::new_verified_user(
            p,
            Some("node-1".to_string()),
        )));
    }
    router
}

fn enroll_device(store: &GateStore, peer: &str, device_id: &str, key_id: &str) -> EcdsaKeyPair {
    let now = OffsetDateTime::now_utc();
    let (kp, pub_b64, _) = make_keypair();
    let opts = store.issue_pairing_challenge(peer, now).unwrap();
    let preimage =
        canonical_pairing_preimage(RP_ID, peer, device_id, key_id, &opts.challenge).unwrap();
    let sig = sign_der_b64(&kp, preimage.as_bytes());
    let req = PairingCompleteRequest {
        device_id: device_id.to_string(),
        key_id: key_id.to_string(),
        public_key_x963_b64: pub_b64,
        challenge: opts.challenge,
        challenge_signature_der_b64: sig,
        passkey_credential_id: None,
        apns_token: None,
        apns_environment: None,
        fcm_token: None,
        locale: None,
        simulated: false,
    };
    store.enroll_device(&req, peer, now).unwrap();
    kp
}

fn sign_register_pop(
    dev_kp: &EcdsaKeyPair,
    peer: &str,
    device_id: &str,
    key_id: &str,
    challenge: &str,
    att_b64: &str,
) -> String {
    let att_bytes = URL_SAFE_NO_PAD.decode(att_b64).unwrap();
    let att_sha = sha256_hex(&att_bytes);
    let preimage =
        canonical_passkey_register_preimage(RP_ID, peer, device_id, key_id, challenge, &att_sha)
            .unwrap();
    sign_der_b64(dev_kp, preimage.as_bytes())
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
    assert!(val < 0);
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
    assert_eq!(x963[0], 0x04);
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

fn build_attestation_object_b64_custom(
    rp_id: &str,
    fmt: &str,
    att_stmt_non_empty: bool,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    x963: &[u8; 65],
) -> String {
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_sha256(rp_id));
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&build_cose_es256_key(x963));

    let mut att = Vec::new();
    cbor_uint(&mut att, 5, 3);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, fmt);
    cbor_text(&mut att, "attStmt");
    if att_stmt_non_empty {
        cbor_uint(&mut att, 5, 1);
        cbor_text(&mut att, "alg");
        cbor_neg(&mut att, -7);
    } else {
        cbor_uint(&mut att, 5, 0);
    }
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &auth_data);
    URL_SAFE_NO_PAD.encode(att)
}

fn build_attestation_object_b64(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    x963: &[u8; 65],
) -> String {
    build_attestation_object_b64_custom(rp_id, "none", false, flags, sign_count, cred_id, x963)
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

fn build_auth_data_raw(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&rp_id_sha256(rp_id));
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn sign_assertion(kp: &EcdsaKeyPair, auth_data: &[u8], client_data_raw: &[u8]) -> String {
    let hash = digest(&SHA256, client_data_raw);
    let mut msg = Vec::with_capacity(auth_data.len() + 32);
    msg.extend_from_slice(auth_data);
    msg.extend_from_slice(hash.as_ref());
    let rng = SystemRandom::new();
    let sig = kp.sign(&rng, &msg).unwrap();
    URL_SAFE_NO_PAD.encode(sig.as_ref())
}

async fn send_req(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = if let Some(b) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn well_known_and_aasa_endpoints() {
    let store = make_store();
    let app = make_app(store, None);
    let (status, val) = send_req(&app, "GET", "/.well-known/sentinel-gate", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["protocol_version"], json!("2"));
    let exts = val["auth_extensions"].as_array().unwrap();
    assert!(exts.iter().any(|v| v == "session-bearer-v2"));

    let (status, aasa) = send_req(
        &app,
        "GET",
        "/.well-known/apple-app-site-association",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        aasa["webcredentials"]["apps"],
        json!(["6LPQNY95AQ.com.ttmuse.sentinel"])
    );
}

#[tokio::test]
async fn crafted_registration_without_device_key_pop_fails_closed() {
    let store = make_store();
    let _dev_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let now = OffsetDateTime::now_utc();

    let (attacker_kp, _, _) = make_keypair();
    let (_pk_kp, _, pk_x963) = make_keypair();
    let cred_bytes = b"cred-forged-01";
    let cred_id = URL_SAFE_NO_PAD.encode(cred_bytes);

    let reg_opts = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let att_b64 = build_attestation_object_b64(
        RP_ID,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
        0,
        cred_bytes,
        &pk_x963,
    );
    let forged_sig = sign_register_pop(
        &attacker_kp,
        PEER_A,
        "dev_a",
        "key_a",
        &reg_opts.challenge,
        &att_b64,
    );

    let err = store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                key_id: "key_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_b64,
                device_signature_der_b64: forged_sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_signature");
    assert!(
        store.get_passkey_credential(&cred_id).is_none(),
        "forged registration must leave credential store empty"
    );
    assert!(store
        .get_device("dev_a")
        .unwrap()
        .passkey_credential_id
        .is_none());
}

#[tokio::test]
async fn passkey_register_auth_and_feed_session_lifecycle() {
    let store = make_store();
    let dev_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    store
        .publish_event(
            PublishEventInput {
                id: "evt_1".into(),
                caller: "agent".into(),
                target: "repo".into(),
                action: "open_issue".into(),
                title: "Test event".into(),
                payload_ref: "sha256:abc".into(),
                reason: "verify feed auth".into(),
                risk: RiskLevel::None,
                scan: ScanSummary::default(),
                expiry: format_rfc3339(OffsetDateTime::now_utc() + Duration::seconds(600)),
                visibility: None,
                raw_action: None,
                github_login: None,
                payload: None,
                action_en: None,
                autopilot_deadline_at: None,
                tier_source: None,
            },
            OffsetDateTime::now_utc(),
        )
        .unwrap();

    let app = make_app(store.clone(), Some(PEER_A));

    // 1. Before Passkey registration: temporary v1 migration fallback works when require_passkey_session=false.
    let (status, events) = send_req(&app, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events.as_array().unwrap().len(), 1);

    // 2. Register Passkey with valid device-key PoP (sign_count = 0 for Apple synced passkey).
    let (status, reg_opts) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/register/options",
        None,
        Some(json!({ "device_id": "dev_a" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reg_challenge = reg_opts["challenge"].as_str().unwrap().to_string();

    let (pk_kp, _, pk_x963) = make_keypair();
    let cred_id_bytes = b"cred-iphone-owner-01";
    let cred_id = URL_SAFE_NO_PAD.encode(cred_id_bytes);
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_challenge,
        &format!("https://{RP_ID}"),
    );
    let att_b64 = build_attestation_object_b64(
        RP_ID,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
        0,
        cred_id_bytes,
        &pk_x963,
    );
    let pop_sig = sign_register_pop(&dev_kp, PEER_A, "dev_a", "key_a", &reg_challenge, &att_b64);

    let (status, cred_resp) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/register/complete",
        None,
        Some(json!({
            "device_id": "dev_a",
            "key_id": "key_a",
            "challenge": reg_challenge,
            "client_data_json_b64": cd_b64,
            "attestation_object_b64": att_b64,
            "device_signature_der_b64": pop_sig,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cred_resp["credential_id"], json!(cred_id));
    assert_eq!(cred_resp["sign_count"], json!(0));

    // 3. Once Passkey is registered, feed WITHOUT session fails closed.
    let (status, err) = send_req(&app, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], json!("session_required"));

    // 4. Authenticate with Passkey (0 -> 0 accepted for Apple synced passkeys).
    let (status, auth_opts) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/auth/options",
        None,
        Some(json!({ "device_id": "dev_a" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_challenge = auth_opts["challenge"].as_str().unwrap().to_string();
    let (auth_cd_b64, auth_cd_raw) =
        build_client_data_b64("webauthn.get", &auth_challenge, &format!("https://{RP_ID}"));
    let auth_data_raw = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 0);
    let sig_b64 = sign_assertion(&pk_kp, &auth_data_raw, &auth_cd_raw);

    let (status, sess) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/auth/complete",
        None,
        Some(json!({
            "device_id": "dev_a",
            "challenge": auth_challenge,
            "credential_id": cred_id,
            "client_data_json_b64": auth_cd_b64,
            "authenticator_data_b64": URL_SAFE_NO_PAD.encode(&auth_data_raw),
            "signature_b64": sig_b64,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sess["ttl_secs"], json!(PASSKEY_SESSION_TTL_SECS));
    let session_token = sess["session_token"].as_str().unwrap().to_string();

    // 5. Feed succeeds with Authorization: Bearer header.
    let (status, events) =
        send_req(&app, "GET", "/api/v1/events", Some(&session_token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events.as_array().unwrap().len(), 1);

    // 6. Query string ?session_token= MUST NOT be accepted (B4 fix).
    let (status, err) = send_req(
        &app,
        "GET",
        &format!("/api/v1/events?session_token={session_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], json!("session_required"));

    // 7. Expired session fails closed.
    let future = OffsetDateTime::now_utc() + Duration::seconds(PASSKEY_SESSION_TTL_SECS + 5);
    let err = store
        .check_peer_feed_access_with_session(PEER_A, Some(&session_token), future)
        .unwrap_err();
    assert_eq!(err.code, "session_expired");

    // 8. Audit log never leaks secrets.
    let audit_json = serde_json::to_string(&store.audit_log()).unwrap();
    assert!(!audit_json.contains(&session_token));
    assert!(!audit_json.contains(&reg_challenge));
    assert!(!audit_json.contains(&auth_challenge));
    assert!(!audit_json.contains(&sha256_hex(session_token.as_bytes())));
}

#[tokio::test]
async fn strict_attestation_and_rate_limit_and_negative_cases() {
    let store = make_store();
    let dev_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let _dev_kp_b = enroll_device(&store, PEER_B, "dev_b", "key_b");
    let now = OffsetDateTime::now_utc();
    let (_pk_kp, _, pk_x963) = make_keypair();
    let cred_bytes = b"cred-strict-neg";

    // A. fmt != "none" rejected.
    let reg_opts = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let att_bad_fmt = build_attestation_object_b64_custom(
        RP_ID,
        "packed",
        false,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
        1,
        cred_bytes,
        &pk_x963,
    );
    let pop = sign_register_pop(
        &dev_kp,
        PEER_A,
        "dev_a",
        "key_a",
        &reg_opts.challenge,
        &att_bad_fmt,
    );
    let err = store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                key_id: "key_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_bad_fmt,
                device_signature_der_b64: pop,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // B. Non-empty attStmt rejected.
    let reg_opts = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let att_non_empty = build_attestation_object_b64_custom(
        RP_ID,
        "none",
        true,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
        1,
        cred_bytes,
        &pk_x963,
    );
    let pop = sign_register_pop(
        &dev_kp,
        PEER_A,
        "dev_a",
        "key_a",
        &reg_opts.challenge,
        &att_non_empty,
    );
    let err = store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                key_id: "key_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_non_empty,
                device_signature_der_b64: pop,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // C. ED (extension data) flag rejected.
    let reg_opts = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let att_ed = build_attestation_object_b64(
        RP_ID,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT | AUTH_FLAG_ED,
        1,
        cred_bytes,
        &pk_x963,
    );
    let pop = sign_register_pop(
        &dev_kp,
        PEER_A,
        "dev_a",
        "key_a",
        &reg_opts.challenge,
        &att_ed,
    );
    let err = store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                key_id: "key_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_ed,
                device_signature_der_b64: pop,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // D. Per-device rate limit: dev_a already issued 3 challenges; remaining allowed then 429.
    for _ in 3..MAX_PASSKEY_CHALLENGES_PER_DEVICE {
        store
            .issue_passkey_register_options("dev_a", PEER_A, now)
            .unwrap();
    }
    let err = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap_err();
    assert_eq!(err.code, "rate_limited");

    // dev_b is unaffected by dev_a hitting rate limit.
    store
        .issue_passkey_register_options("dev_b", PEER_B, now)
        .unwrap();
}

#[tokio::test]
async fn passkey_session_cannot_cross_device_or_sign_decision() {
    let store = make_store();
    let dev_kp_a = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let _dev_kp_b = enroll_device(&store, PEER_B, "dev_b", "key_b");
    let now = OffsetDateTime::now_utc();

    store
        .publish_event(
            PublishEventInput {
                id: "evt_dec_1".into(),
                caller: "agent".into(),
                target: "repo".into(),
                action: "open_pr".into(),
                title: "Decision test".into(),
                payload_ref: "sha256:def".into(),
                reason: "verify decision requires device key".into(),
                risk: RiskLevel::None,
                scan: ScanSummary::default(),
                expiry: format_rfc3339(now + Duration::seconds(600)),
                visibility: None,
                raw_action: None,
                github_login: None,
                payload: None,
                action_en: None,
                autopilot_deadline_at: None,
                tier_source: None,
            },
            now,
        )
        .unwrap();

    let (pk_kp, _, pk_x963) = make_keypair();
    let cred_bytes = b"cred-peer-a";
    let cred_id = URL_SAFE_NO_PAD.encode(cred_bytes);
    let reg_opts = store
        .issue_passkey_register_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.create",
        &reg_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let att_b64 = build_attestation_object_b64(
        RP_ID,
        AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
        1,
        cred_bytes,
        &pk_x963,
    );
    let pop = sign_register_pop(
        &dev_kp_a,
        PEER_A,
        "dev_a",
        "key_a",
        &reg_opts.challenge,
        &att_b64,
    );
    store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                key_id: "key_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_b64,
                device_signature_der_b64: pop,
            },
            PEER_A,
            now,
        )
        .unwrap();

    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 2);
    let sig = sign_assertion(&pk_kp, &ad, &cd_raw);
    let sess_a = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap();

    let err = store
        .check_peer_feed_access_with_session(PEER_B, Some(&sess_a.session_token), now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_session");

    let app_a = make_app(store.clone(), Some(PEER_A));
    let dec_req = json!(SignedDecisionRequest {
        rp_id: RP_ID.into(),
        device_id: "dev_a".into(),
        key_id: "key_a".into(),
        decision_id: "dec_1".into(),
        event_id: "evt_dec_1".into(),
        decision: DecisionKind::Approve,
        signed_at: format_rfc3339(now),
        signature_der_b64: STANDARD.encode(b"not-a-valid-device-key-sig"),
        owner_presence_verified: true,
        simulated: false,
    });
    let (status, err) = send_req(
        &app_a,
        "POST",
        "/api/v1/decisions",
        Some(&sess_a.session_token),
        Some(dec_req),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], json!("invalid_signature"));

    store.revoke_device("dev_a", PEER_A, now).unwrap();
    assert!(store.get_passkey_credential(&cred_id).is_none());
    let err = store
        .check_peer_feed_access_with_session(PEER_A, Some(&sess_a.session_token), now)
        .unwrap_err();
    assert_eq!(err.code, "device_revoked");
}

#[tokio::test]
async fn require_passkey_session_disables_legacy_fallback() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, RP_NAME)
            .with_owner_identities([PEER_A, PEER_B])
            .with_require_passkey_session(true),
    );
    let _kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let now = OffsetDateTime::now_utc();

    let err = store
        .check_peer_feed_access_with_session(PEER_A, None, now)
        .unwrap_err();
    assert_eq!(err.code, "session_required");
}

#[tokio::test]
async fn require_passkey_session_rejects_multidevice_without_session() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, RP_NAME)
            .with_owner_identities([PEER_A, PEER_B])
            .with_require_passkey_session(true),
    );
    let _kp_a = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let _kp_b = enroll_device(&store, PEER_A, "dev_b", "key_b");
    let now = OffsetDateTime::now_utc();

    let err = store
        .check_peer_feed_access_with_session(PEER_A, None, now)
        .unwrap_err();
    assert_eq!(err.code, "session_required");
}

#[tokio::test]
async fn require_passkey_session_preserves_revoked_sibling_audit_and_error() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, RP_NAME)
            .with_owner_identities([PEER_A, PEER_B])
            .with_require_passkey_session(true),
    );
    let _kp_a = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let _kp_b = enroll_device(&store, PEER_A, "dev_b", "key_b");
    let now = OffsetDateTime::now_utc();
    store.revoke_device("dev_b", PEER_A, now).unwrap();

    let err = store
        .check_peer_feed_access_with_session(PEER_A, None, now)
        .unwrap_err();
    assert_eq!(err.code, "session_required");
    assert_eq!(
        err.message,
        "multiple or revoked device records exist for this peer; passkey session bearer is required to disambiguate device"
    );

    let audit = store
        .audit_log()
        .into_iter()
        .rev()
        .find(|r| r.kind == "session_rejected")
        .expect("expected session_rejected audit record");
    assert_eq!(audit.device_id, None);
    assert_eq!(audit.reason.as_deref(), Some("session_required"));
}

#[tokio::test]
async fn dual_device_sessions_revocation_and_ws_isolation() {
    let store = make_store();
    let app = make_app(store.clone(), Some(PEER_A));
    let now = OffsetDateTime::now_utc();
    let origin = format!("https://{RP_ID}");

    let dev_a_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let dev_b_kp = enroll_device(&store, PEER_A, "dev_b", "key_b");

    // Register a separate passkey and obtain a separate session for each device.
    let mut sessions = Vec::new();
    for (device_id, key_id, dev_kp, cred_bytes) in [
        (
            "dev_a",
            "key_a",
            &dev_a_kp,
            b"cred-dual-device-a".as_slice(),
        ),
        (
            "dev_b",
            "key_b",
            &dev_b_kp,
            b"cred-dual-device-b".as_slice(),
        ),
    ] {
        let (status, reg_opts) = send_req(
            &app,
            "POST",
            "/api/v1/passkey/register/options",
            None,
            Some(json!({ "device_id": device_id })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let reg_challenge = reg_opts["challenge"].as_str().unwrap().to_string();

        let (pk_kp, _pk_b64, pk_x963) = make_keypair();
        let cred_id = URL_SAFE_NO_PAD.encode(cred_bytes);
        let (cd_b64, _) = build_client_data_b64("webauthn.create", &reg_challenge, &origin);
        let att_b64 = build_attestation_object_b64(
            RP_ID,
            AUTH_FLAG_UP | AUTH_FLAG_UV | AUTH_FLAG_AT,
            0,
            cred_bytes,
            &pk_x963,
        );
        let pop_sig =
            sign_register_pop(dev_kp, PEER_A, device_id, key_id, &reg_challenge, &att_b64);

        let (status, cred_resp) = send_req(
            &app,
            "POST",
            "/api/v1/passkey/register/complete",
            None,
            Some(json!({
                "device_id": device_id,
                "key_id": key_id,
                "challenge": reg_challenge,
                "client_data_json_b64": cd_b64,
                "attestation_object_b64": att_b64,
                "device_signature_der_b64": pop_sig,
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "reg failed for {device_id}: {cred_resp}"
        );
        assert_eq!(cred_resp["credential_id"], json!(cred_id));

        let (status, auth_opts) = send_req(
            &app,
            "POST",
            "/api/v1/passkey/auth/options",
            None,
            Some(json!({ "device_id": device_id })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let auth_challenge = auth_opts["challenge"].as_str().unwrap().to_string();

        let (auth_cd_b64, auth_cd_raw) =
            build_client_data_b64("webauthn.get", &auth_challenge, &origin);
        let auth_data_raw = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 0);
        let sig_b64 = sign_assertion(&pk_kp, &auth_data_raw, &auth_cd_raw);

        let (status, auth_res) = send_req(
            &app,
            "POST",
            "/api/v1/passkey/auth/complete",
            None,
            Some(json!({
                "device_id": device_id,
                "challenge": auth_challenge,
                "credential_id": cred_id,
                "client_data_json_b64": auth_cd_b64,
                "authenticator_data_b64": URL_SAFE_NO_PAD.encode(&auth_data_raw),
                "signature_b64": sig_b64,
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "auth failed for {device_id}: {auth_res}"
        );
        sessions.push(auth_res["session_token"].as_str().unwrap().to_string());
    }
    let (sess_a, sess_b) = (&sessions[0], &sessions[1]);

    // (a) Each device session resolves independently to its own device_id.
    let (dev_from_a, _) = store
        .check_peer_feed_access_with_session(PEER_A, Some(sess_a), now)
        .expect("dev_a session must resolve");
    let (dev_from_b, _) = store
        .check_peer_feed_access_with_session(PEER_A, Some(sess_b), now)
        .expect("dev_b session must resolve");
    assert_eq!(dev_from_a, "dev_a");
    assert_eq!(dev_from_b, "dev_b");

    // With require_passkey_session == false, no-session fallback deterministically selects the
    // first sorted active device id even when multiple active devices exist.
    let (fallback_dev, fallback_sess) = store
        .check_peer_feed_access_with_session(PEER_A, None, now)
        .expect("relaxed multi-device fallback should succeed when require_passkey_session=false");
    assert_eq!(fallback_dev, "dev_a");
    assert!(fallback_sess.is_none());

    // (c) WS presence is tracked per actual connected device.
    let guard_a = store.ws_connected_device("dev_a").expect("ws dev_a");
    let revoke_rx_a = guard_a.revoke_receiver();
    assert!(store.is_device_online("dev_a"));
    assert!(!store.is_device_online("dev_b"));

    let guard_b = store.ws_connected_device("dev_b").expect("ws dev_b");
    let revoke_rx_b = guard_b.revoke_receiver();
    assert!(store.is_device_online("dev_a"));
    assert!(store.is_device_online("dev_b"));

    // (d) Revoking dev_a fires only dev_a socket revoke signal; dev_b stays connected.
    store
        .revoke_device("dev_a", PEER_A, now)
        .expect("revoke dev_a");
    assert!(*revoke_rx_a.borrow(), "revoked dev_a socket must be kicked");
    assert!(
        !*revoke_rx_b.borrow(),
        "sibling dev_b socket must remain connected"
    );

    // (b) Revoked dev_a is excluded from feed/WS even while sibling dev_b is active and online.
    let ws_err = store
        .ws_connected_device("dev_a")
        .err()
        .expect("revoked dev_a ws must be rejected");
    assert_eq!(ws_err.code, "device_revoked");
    let sess_a_err = store
        .check_peer_feed_access_with_session(PEER_A, Some(sess_a), now)
        .unwrap_err();
    assert_eq!(sess_a_err.code, "invalid_session");

    // Sibling dev_b session still resolves to dev_b cleanly.
    let (dev_from_b_after, _) = store
        .check_peer_feed_access_with_session(PEER_A, Some(sess_b), now)
        .expect("sibling dev_b session must remain valid");
    assert_eq!(dev_from_b_after, "dev_b");
}
