use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::{Extension, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use libnearpush::webauthn::{rp_id_sha256, sha256_hex, AUTH_FLAG_AT, AUTH_FLAG_UP, AUTH_FLAG_UV};
use libnearpush::{
    build_router, canonical_pairing_preimage, format_rfc3339, GateConfig, GateStore,
    PairingCompleteRequest, PasskeyAuthCompleteRequest, PasskeyRegisterCompleteRequest,
    PeerIdentity, PublishEventInput, RiskLevel, ScanSummary, SignedDecisionRequest, DecisionKind,
    PASSKEY_SESSION_TTL_SECS,
};
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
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
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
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
    GateStore::new(GateConfig::new(RP_ID, RP_NAME))
}

fn make_app(store: GateStore, peer: Option<&str>) -> Router {
    let mut router = build_router(store);
    if let Some(p) = peer {
        router = router.layer(Extension(PeerIdentity::new(p, Some("node-1".to_string()))));
    }
    router
}

fn enroll_device(store: &GateStore, peer: &str, device_id: &str, key_id: &str) -> EcdsaKeyPair {
    let now = OffsetDateTime::now_utc();
    let (kp, pub_b64, _) = make_keypair();
    let opts = store.issue_pairing_challenge(peer, now).unwrap();
    let preimage = canonical_pairing_preimage(RP_ID, peer, device_id, key_id, &opts.challenge).unwrap();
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
        simulated: false,
    };
    store.enroll_device(&req, peer, now).unwrap();
    kp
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
    // Map of 5 entries: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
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
    cbor_uint(&mut att, 5, 2);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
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
async fn well_known_advertises_session_bearer_v2() {
    let store = make_store();
    let app = make_app(store, None);
    let (status, val) = send_req(&app, "GET", "/.well-known/sentinel-gate", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let exts = val["auth_extensions"].as_array().unwrap();
    assert!(exts.iter().any(|v| v == "session-bearer-v2"));
}

#[tokio::test]
async fn passkey_register_auth_and_feed_session_lifecycle() {
    let store = make_store();
    let _dev_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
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
            },
            OffsetDateTime::now_utc(),
        )
        .unwrap();

    let app = make_app(store.clone(), Some(PEER_A));

    // 1. Before Passkey registration: v1 tailnet + enrolled-device binding still works.
    let (status, events) = send_req(&app, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events.as_array().unwrap().len(), 1);

    // 2. Register Passkey.
    let (status, reg_opts) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/register/options",
        None,
        Some(json!({ "device_id": "dev_a" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reg_opts["rp_id"], json!(RP_ID));
    let reg_challenge = reg_opts["challenge"].as_str().unwrap().to_string();

    let (pk_kp, _pk_pub_b64, pk_x963) = make_keypair();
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
        1,
        cred_id_bytes,
        &pk_x963,
    );
    let (status, cred_resp) = send_req(
        &app,
        "POST",
        "/api/v1/passkey/register/complete",
        None,
        Some(json!({
            "device_id": "dev_a",
            "challenge": reg_challenge,
            "client_data_json_b64": cd_b64,
            "attestation_object_b64": att_b64,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cred_resp["credential_id"], json!(cred_id));
    assert_eq!(cred_resp["sign_count"], json!(1));

    // 3. Once Passkey is registered, feed WITHOUT session fails closed.
    let (status, err) = send_req(&app, "GET", "/api/v1/events", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], json!("session_required"));

    // Invalid bearer token fails closed.
    let (status, err) = send_req(&app, "GET", "/api/v1/events", Some("bogus-token"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"]["code"], json!("invalid_session"));

    // 4. Authenticate with Passkey to receive short-lived session bearer.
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

    let (auth_cd_b64, auth_cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_challenge,
        &format!("https://{RP_ID}"),
    );
    let auth_data_raw = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 2);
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
    assert!(!session_token.is_empty());

    // 5. Feed access succeeds with Bearer header AND query param.
    let (status, events) =
        send_req(&app, "GET", "/api/v1/events", Some(&session_token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events.as_array().unwrap().len(), 1);

    let (status, events) = send_req(
        &app,
        "GET",
        &format!("/api/v1/events?session_token={session_token}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(events.as_array().unwrap().len(), 1);

    // 6. Expired session fails closed with 401 session_expired.
    let future = OffsetDateTime::now_utc() + Duration::seconds(PASSKEY_SESSION_TTL_SECS + 5);
    let err = store
        .check_peer_feed_access_with_session(PEER_A, Some(&session_token), future)
        .unwrap_err();
    assert_eq!(err.code, "session_expired");

    // 7. Audit log NEVER leaks raw session token or challenge.
    let audit_json = serde_json::to_string(&store.audit_log()).unwrap();
    assert!(!audit_json.contains(&session_token));
    assert!(!audit_json.contains(&reg_challenge));
    assert!(!audit_json.contains(&auth_challenge));
    assert!(!audit_json.contains(&sha256_hex(session_token.as_bytes())));
    assert!(audit_json.contains("session_issued"));
    assert!(audit_json.contains("session_expired"));
}

#[tokio::test]
async fn passkey_negative_cases_fail_closed_with_audit() {
    let store = make_store();
    let _dev_kp = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let now = OffsetDateTime::now_utc();

    // Register valid credential with sign_count = 5.
    let (pk_kp, _, pk_x963) = make_keypair();
    let cred_bytes = b"cred-neg-test";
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
        5,
        cred_bytes,
        &pk_x963,
    );
    store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                challenge: reg_opts.challenge.clone(),
                client_data_json_b64: cd_b64.clone(),
                attestation_object_b64: att_b64.clone(),
            },
            PEER_A,
            now,
        )
        .unwrap();

    // A. Challenge replay rejected.
    let err = store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_b64,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_challenge");

    // B. Unknown credential rejected.
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 6);
    let sig = sign_assertion(&pk_kp, &ad, &cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: "unknown-cred-id".into(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "unknown_credential");

    // C. Wrong RP ID in rpIdHash rejected.
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let bad_ad = build_auth_data_raw("evil.example.com", AUTH_FLAG_UP | AUTH_FLAG_UV, 6);
    let sig = sign_assertion(&pk_kp, &bad_ad, &cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&bad_ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "rp_id_mismatch");

    // D. Wrong origin in clientDataJSON rejected.
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (bad_cd_b64, bad_cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        "https://evil.example.com",
    );
    let ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 6);
    let sig = sign_assertion(&pk_kp, &ad, &bad_cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: bad_cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "rp_id_mismatch");

    // E. Missing UV flag rejected (UP only, no biometric verification).
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let no_uv_ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP, 6);
    let sig = sign_assertion(&pk_kp, &no_uv_ad, &cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&no_uv_ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "user_verification_required");

    // F. Sign counter regression (sign_count = 4 < stored 5) rejected.
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let regressed_ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 4);
    let sig = sign_assertion(&pk_kp, &regressed_ad, &cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&regressed_ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "counter_regression");

    // G. Equal non-zero counter (sign_count == 5 == stored 5) also rejected (clone detection).
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, cd_raw) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let same_ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 5);
    let sig = sign_assertion(&pk_kp, &same_ad, &cd_raw);
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id.clone(),
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&same_ad),
                signature_b64: sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "counter_regression");

    // H. Tampered signature rejected.
    let auth_opts = store
        .issue_passkey_auth_options("dev_a", PEER_A, now)
        .unwrap();
    let (cd_b64, _) = build_client_data_b64(
        "webauthn.get",
        &auth_opts.challenge,
        &format!("https://{RP_ID}"),
    );
    let ad = build_auth_data_raw(RP_ID, AUTH_FLAG_UP | AUTH_FLAG_UV, 6);
    let (wrong_kp, _, _) = make_keypair();
    let wrong_sig = sign_assertion(&wrong_kp, &ad, b"wrong");
    let err = store
        .complete_passkey_auth(
            &PasskeyAuthCompleteRequest {
                device_id: "dev_a".into(),
                challenge: auth_opts.challenge,
                credential_id: cred_id,
                client_data_json_b64: cd_b64,
                authenticator_data_b64: URL_SAFE_NO_PAD.encode(&ad),
                signature_b64: wrong_sig,
            },
            PEER_A,
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, "invalid_signature");
}

#[tokio::test]
async fn passkey_session_cannot_cross_device_or_sign_decision() {
    let store = make_store();
    let _kp_a = enroll_device(&store, PEER_A, "dev_a", "key_a");
    let _kp_b = enroll_device(&store, PEER_B, "dev_b", "key_b");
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
            },
            now,
        )
        .unwrap();

    // Register & auth Passkey for Peer A.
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
    store
        .complete_passkey_registration(
            &PasskeyRegisterCompleteRequest {
                device_id: "dev_a".into(),
                challenge: reg_opts.challenge,
                client_data_json_b64: cd_b64,
                attestation_object_b64: att_b64,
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

    // Cross-device isolation: Peer B cannot use Peer A session token.
    let err = store
        .check_peer_feed_access_with_session(PEER_B, Some(&sess_a.session_token), now)
        .unwrap_err();
    assert_eq!(err.code, "invalid_session");

    // Valid Passkey session alone CANNOT sign a decision (invalid device-key sig fails closed).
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

    // Revoking device clears Passkey credential and invalidates session immediately.
    store.revoke_device("dev_a", PEER_A, now).unwrap();
    assert!(store.get_passkey_credential(&cred_id).is_none());
    let err = store
        .check_peer_feed_access_with_session(PEER_A, Some(&sess_a.session_token), now)
        .unwrap_err();
    assert_eq!(err.code, "device_revoked");
}
