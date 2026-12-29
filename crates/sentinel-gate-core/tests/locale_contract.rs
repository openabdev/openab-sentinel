use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::StreamExt;
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    build_router, canonical_decision_preimage, canonical_pairing_preimage, format_rfc3339,
    DecisionKind, DisplayLocale, GateConfig, GateEvent, GateStore, PairingCompleteRequest,
    PeerIdentity, PublishEventInput, RiskLevel, ScanSummary, SignedDecisionRequest,
    MISSING_REASON_EN, MISSING_REASON_ZH_HANT,
};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tower::ServiceExt;

const RP_ID: &str = "sentinel.example.test";
const PEER_A: &str = "owner-a@example.test";
const PEER_B: &str = "owner-b@example.test";
const DEV_A: &str = "device-a";
const DEV_B: &str = "device-b";

struct TestKey {
    kp: EcdsaKeyPair,
    pub_x963_b64: String,
    rng: SystemRandom,
}

impl TestKey {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = STANDARD.encode(kp.public_key().as_ref());
        Self {
            kp,
            pub_x963_b64,
            rng,
        }
    }

    fn sign_der_b64(&self, msg: &[u8]) -> String {
        let sig = self.kp.sign(&self.rng, msg).unwrap();
        STANDARD.encode(sig.as_ref())
    }
}

fn enroll(
    store: &GateStore,
    key: &TestKey,
    peer: &str,
    device_id: &str,
    locale: Option<&str>,
    now: OffsetDateTime,
) {
    let opts = store.issue_pairing_challenge(peer, now).unwrap();
    let preimage =
        canonical_pairing_preimage(RP_ID, peer, device_id, "key-1", &opts.challenge).unwrap();
    let req = PairingCompleteRequest {
        device_id: device_id.to_string(),
        key_id: "key-1".to_string(),
        public_key_x963_b64: key.pub_x963_b64.clone(),
        challenge: opts.challenge,
        challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
        passkey_credential_id: None,
        apns_token: None,
        apns_environment: None,
        fcm_token: None,
        locale: locale.map(str::to_string),
        simulated: false,
    };
    store.enroll_device(&req, peer, now).unwrap();
}

fn sample_localized_event(id: &str, now: OffsetDateTime) -> PublishEventInput {
    PublishEventInput {
        id: id.to_string(),
        caller: "agent-alpha".to_string(),
        target: "org/repo".to_string(),
        action: "合併 PR #42".to_string(),
        action_en: Some("Merge PR #42".to_string()),
        title: "Ship localization".to_string(),
        payload_ref: "sha256:deadbeef".to_string(),
        reason: MISSING_REASON_ZH_HANT.to_string(),
        risk: RiskLevel::Orange,
        scan: ScanSummary::default(),
        expiry: format_rfc3339(now + Duration::minutes(10)),
        visibility: Some("private".to_string()),
        raw_action: Some("PUT /repos/org/repo/pulls/42/merge".to_string()),
        github_login: Some("octocat".to_string()),
        payload: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[test]
fn display_locale_allowlist_and_fallback() {
    assert_eq!(
        DisplayLocale::parse_allowlisted(Some("en")),
        DisplayLocale::En
    );
    assert_eq!(
        DisplayLocale::parse_allowlisted(Some("  en  ")),
        DisplayLocale::En
    );
    assert_eq!(
        DisplayLocale::parse_allowlisted(Some("zh-Hant")),
        DisplayLocale::ZhHant
    );
    assert_eq!(
        DisplayLocale::parse_allowlisted(Some(" zh-Hant ")),
        DisplayLocale::ZhHant
    );
    for invalid in [
        None,
        Some(""),
        Some("   "),
        Some("EN"),
        Some("en-US"),
        Some("english"),
        Some("en-invalid"),
        Some("zh"),
        Some("zh-CN"),
        Some("zh-hant"),
        Some("fr"),
        Some("../en"),
        Some("en\n"),
    ] {
        assert_eq!(
            DisplayLocale::parse_allowlisted(invalid),
            DisplayLocale::ZhHant,
            "expected invalid locale {invalid:?} to default to zh-Hant"
        );
    }
}

#[tokio::test]
async fn events_and_get_event_respect_locale_and_fallback_to_zh_hant() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([PEER_A, PEER_B]),
    );
    let now = OffsetDateTime::now_utc();
    let key = TestKey::generate();
    enroll(&store, &key, PEER_A, DEV_A, None, now);
    store
        .publish_event(sample_localized_event("evt-loc-1", now), now)
        .unwrap();

    let app =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(PEER_A, None)));

    // Omitted locale -> zh-Hant default
    let (status, val) = send_json(&app, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val[0]["action"], "合併 PR #42");
    assert_eq!(val[0]["reason"], MISSING_REASON_ZH_HANT);

    // Explicit en -> English headline + translated missing-reason sentinel
    let (status, val) = send_json(&app, "GET", "/api/v1/events?locale=en", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val[0]["action"], "Merge PR #42");
    assert_eq!(val[0]["reason"], MISSING_REASON_EN);
    // Non-display fields stay byte-identical
    assert_eq!(val[0]["risk"], "orange");
    assert_eq!(val[0]["raw_action"], "PUT /repos/org/repo/pulls/42/merge");
    assert_eq!(val[0]["payload_ref"], "sha256:deadbeef");

    // Single event endpoint honors ?locale=en
    let (status, ev) = send_json(&app, "GET", "/api/v1/events/evt-loc-1?locale=en", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ev["action"], "Merge PR #42");
    assert_eq!(ev["reason"], MISSING_REASON_EN);

    // Out-of-allowlist / malformed locale -> zh-Hant fallback
    for bad in ["fr", "EN", "en-invalid", "english", "zh-CN"] {
        let uri = format!("/api/v1/events?locale={bad}");
        let (status, val) = send_json(&app, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val[0]["action"], "合併 PR #42", "bad locale={bad}");
        assert_eq!(val[0]["reason"], MISSING_REASON_ZH_HANT, "bad locale={bad}");
    }
}

#[tokio::test]
async fn device_locale_update_requires_owner_auth_and_defaults_feed_when_query_omitted() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([PEER_A, PEER_B]),
    );
    let now = OffsetDateTime::now_utc();
    let key_a = TestKey::generate();
    let key_b = TestKey::generate();
    enroll(&store, &key_a, PEER_A, DEV_A, None, now);
    enroll(&store, &key_b, PEER_B, DEV_B, None, now);
    store
        .publish_event_atomic_for_identity(PEER_A, sample_localized_event("evt-owner-1", now), now)
        .unwrap();

    // Cross-peer overwrite attempt must be rejected with 403 device_identity_mismatch
    let app_b =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(PEER_B, None)));
    let (status, err) = send_json(
        &app_b,
        "PATCH",
        &format!("/api/v1/devices/{DEV_A}/locale"),
        Some(json!({ "locale": "en" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"]["code"], "device_identity_mismatch");
    assert_eq!(store.device_locale(DEV_A), DisplayLocale::ZhHant);

    // Owner update succeeds
    let app_a =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(PEER_A, None)));
    let (status, profile) = send_json(
        &app_a,
        "PATCH",
        &format!("/api/v1/devices/{DEV_A}/locale"),
        Some(json!({ "locale": "en" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["locale"], "en");

    // Omitted ?locale query param now defaults to the device's persisted locale (en)
    let (status, val) = send_json(&app_a, "GET", "/api/v1/events", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val[0]["action"], "Merge PR #42");

    // Unknown value via PATCH normalizes to zh-Hant
    let (status, profile) = send_json(
        &app_a,
        "PATCH",
        &format!("/api/v1/devices/{DEV_A}/locale"),
        Some(json!({ "locale": "en-invalid" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(profile["locale"], "zh-Hant");
}

#[tokio::test]
async fn ws_broadcast_localizes_per_connection_simultaneously() {
    let store = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([PEER_A, PEER_B]),
    );
    let now = OffsetDateTime::now_utc();
    let key_a = TestKey::generate();
    let key_b = TestKey::generate();
    // Enroll two devices for the same owner identity with different display locales (#422).
    enroll(&store, &key_a, PEER_A, DEV_A, Some("zh-Hant"), now);
    enroll(&store, &key_b, PEER_A, DEV_B, Some("en"), now);

    // Route both connections as PEER_A (per-connection ?locale overrides display rendering).
    let router = build_router(store.clone()).layer(axum::middleware::from_fn(
        |mut req: Request<Body>, next: axum::middleware::Next| async move {
            req.extensions_mut()
                .insert(PeerIdentity::new_verified_user(PEER_A, None));
            next.run(req).await
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (mut ws_zh, _) = connect_async(format!("ws://{addr}/api/v1/events/stream?locale=zh-Hant"))
        .await
        .unwrap();
    let (mut ws_en, _) = connect_async(format!("ws://{addr}/api/v1/events/stream?locale=en"))
        .await
        .unwrap();

    // Publish a single event for PEER_A while both clients are connected.
    store
        .publish_event_atomic_for_identity(PEER_A, sample_localized_event("evt-ws-both", now), now)
        .unwrap();

    let zh_msg = match ws_zh.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str::<GateEvent>(&t).unwrap(),
        other => panic!("unexpected ws_zh msg: {other:?}"),
    };
    let en_msg = match ws_en.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str::<GateEvent>(&t).unwrap(),
        other => panic!("unexpected ws_en msg: {other:?}"),
    };

    assert_eq!(zh_msg.action, "合併 PR #42");
    assert_eq!(zh_msg.reason, MISSING_REASON_ZH_HANT);
    assert_eq!(en_msg.action, "Merge PR #42");
    assert_eq!(en_msg.reason, MISSING_REASON_EN);

    // Every non-display field is byte-identical across locales
    assert_eq!(zh_msg.id, en_msg.id);
    assert_eq!(zh_msg.cursor, en_msg.cursor);
    assert_eq!(zh_msg.risk, en_msg.risk);
    assert_eq!(zh_msg.scan, en_msg.scan);
    assert_eq!(zh_msg.payload_ref, en_msg.payload_ref);
    assert_eq!(zh_msg.raw_action, en_msg.raw_action);
    assert_eq!(zh_msg.expiry, en_msg.expiry);

    server.abort();
}

#[test]
fn locale_never_alters_decision_signing_risk_or_pairing_preimage() {
    let now = OffsetDateTime::now_utc();
    let signed_at = format_rfc3339(now);

    // Pairing preimage is completely independent of locale
    let p_zh = canonical_pairing_preimage(RP_ID, PEER_A, DEV_A, "key-1", "ch-1").unwrap();
    let p_en = canonical_pairing_preimage(RP_ID, PEER_A, DEV_A, "key-1", "ch-1").unwrap();
    assert_eq!(p_zh, p_en);
    assert!(!p_zh.contains("locale"));
    assert!(!p_zh.contains("zh-Hant"));

    // Decision preimage is completely independent of locale
    let d_pre = canonical_decision_preimage(
        RP_ID,
        DEV_A,
        "key-1",
        "dec-1",
        "evt-1",
        DecisionKind::Approve,
        &signed_at,
    )
    .unwrap();
    assert!(!d_pre.contains("locale"));

    // Enrolling with en vs zh-Hant vs invalid locale yields identical risk/decision acceptance
    let store_zh = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([PEER_A, PEER_B]),
    );
    let store_en = GateStore::new(
        GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([PEER_A, PEER_B]),
    );
    let key = TestKey::generate();
    enroll(&store_zh, &key, PEER_A, DEV_A, Some("zh-Hant"), now);
    enroll(&store_en, &key, PEER_A, DEV_A, Some("en"), now);

    let ev_zh = store_zh
        .publish_event(sample_localized_event("evt-dec-1", now), now)
        .unwrap();
    let ev_en = store_en
        .publish_event(sample_localized_event("evt-dec-1", now), now)
        .unwrap();
    assert_eq!(ev_zh, ev_en);

    let sig = key.sign_der_b64(
        canonical_decision_preimage(
            RP_ID,
            DEV_A,
            "key-1",
            "dec-1",
            "evt-dec-1",
            DecisionKind::Approve,
            &signed_at,
        )
        .unwrap()
        .as_bytes(),
    );
    let req = SignedDecisionRequest {
        rp_id: RP_ID.to_string(),
        device_id: DEV_A.to_string(),
        key_id: "key-1".to_string(),
        decision_id: "dec-1".to_string(),
        event_id: "evt-dec-1".to_string(),
        decision: DecisionKind::Approve,
        signed_at,
        signature_der_b64: sig,
        owner_presence_verified: false,
        simulated: false,
    };
    let out_zh = store_zh.submit_decision(&req, PEER_A, now).unwrap();
    let out_en = store_en.submit_decision(&req, PEER_A, now).unwrap();
    assert_eq!(out_zh, out_en);
}
