use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sentinel_gate_core::{
    aggregate_stats_from_events, build_router, canonical_decision_preimage,
    canonical_pairing_preimage, format_rfc3339, DecisionKind, EventStatus, GateConfig, GateEvent,
    GateStore, OutcomeCounts, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel,
    ScanSummary, SignedDecisionRequest, StatsRange, StatsResponse,
};
use serde_json::Value;
use time::{Date, Duration, Month, OffsetDateTime, Time};
use tower::ServiceExt;

const RP_ID: &str = "sentinel.example.ts.net";
const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";
const DEVICE_ID: &str = "dev_stats_1";
const KEY_ID: &str = "key_stats_1";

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
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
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

fn utc_dt(year: i32, month: Month, day: u8, hour: u8, min: u8, sec: u8) -> OffsetDateTime {
    OffsetDateTime::new_utc(
        Date::from_calendar_date(year, month, day).expect("valid date"),
        Time::from_hms(hour, min, sec).expect("valid time"),
    )
}

fn seeded_event(
    id: &str,
    cursor: u64,
    risk: RiskLevel,
    status: EventStatus,
    resolved_decision: Option<DecisionKind>,
    resolved_at: Option<OffsetDateTime>,
    expiry: OffsetDateTime,
) -> GateEvent {
    GateEvent {
        id: id.to_string(),
        cursor,
        caller: "secret-caller-name".to_string(),
        target: "owner/private-repo".to_string(),
        action: "POST /repos/owner/private-repo/issues".to_string(),
        title: "Secret title".to_string(),
        payload_ref: "ref_secret".to_string(),
        reason: "secret reason".to_string(),
        risk,
        scan: ScanSummary::default(),
        expiry: format_rfc3339(expiry),
        status,
        resolved_decision,
        resolved_decision_id: resolved_decision.map(|_| format!("dec_{id}")),
        resolved_at: resolved_at.map(format_rfc3339),
        visibility: Some("private".to_string()),
        raw_action: None,
        github_login: None,
        payload: None,
        autopilot_deadline_at: None,
        tier_source: None,
    }
}

fn assert_counts_invariants(resp: &StatsResponse) {
    assert_eq!(
        resp.totals.processed,
        resp.totals.approved + resp.totals.denied + resp.totals.expired + resp.totals.auto
    );

    let sum_tiers = OutcomeCounts {
        processed: resp.by_tier.green.processed
            + resp.by_tier.orange.processed
            + resp.by_tier.red.processed,
        approved: resp.by_tier.green.approved
            + resp.by_tier.orange.approved
            + resp.by_tier.red.approved,
        denied: resp.by_tier.green.denied + resp.by_tier.orange.denied + resp.by_tier.red.denied,
        expired: resp.by_tier.green.expired
            + resp.by_tier.orange.expired
            + resp.by_tier.red.expired,
        auto: resp.by_tier.green.auto + resp.by_tier.orange.auto + resp.by_tier.red.auto,
    };
    assert_eq!(sum_tiers, resp.totals, "by_tier must sum to totals");

    let mut sum_daily = OutcomeCounts::default();
    for pair in resp.daily.windows(2) {
        assert!(
            pair[0].date < pair[1].date,
            "daily series must be strictly ascending: {} >= {}",
            pair[0].date,
            pair[1].date
        );
    }
    for point in &resp.daily {
        assert_eq!(
            point.processed,
            point.approved + point.denied + point.expired + point.auto
        );
        sum_daily.processed += point.processed;
        sum_daily.approved += point.approved;
        sum_daily.denied += point.denied;
        sum_daily.expired += point.expired;
        sum_daily.auto += point.auto;
    }
    assert_eq!(sum_daily, resp.totals, "daily sum must equal totals");
}

#[test]
fn empty_dataset_all_windows() {
    let now = utc_dt(2026, Month::December, 31, 4, 15, 0);

    let today = aggregate_stats_from_events(&[], StatsRange::Today, 0, now).unwrap();
    assert_eq!(today.totals, OutcomeCounts::default());
    assert_eq!(today.window_start.as_deref(), Some("2026-12-31"));
    assert_eq!(today.window_end.as_deref(), Some("2026-12-31"));
    assert_eq!(today.daily.len(), 1);
    assert_eq!(today.daily[0].date, "2026-12-31");
    assert_counts_invariants(&today);

    let d7 = aggregate_stats_from_events(&[], StatsRange::Days7, 0, now).unwrap();
    assert_eq!(d7.totals, OutcomeCounts::default());
    assert_eq!(d7.window_start.as_deref(), Some("2026-12-25"));
    assert_eq!(d7.window_end.as_deref(), Some("2026-12-31"));
    assert_eq!(d7.daily.len(), 7);
    assert_counts_invariants(&d7);

    let d30 = aggregate_stats_from_events(&[], StatsRange::Days30, 0, now).unwrap();
    assert_eq!(d30.totals, OutcomeCounts::default());
    assert_eq!(d30.window_start.as_deref(), Some("2026-12-02"));
    assert_eq!(d30.window_end.as_deref(), Some("2026-12-31"));
    assert_eq!(d30.daily.len(), 30);
    assert_counts_invariants(&d30);

    let all = aggregate_stats_from_events(&[], StatsRange::All, 0, now).unwrap();
    assert_eq!(all.totals, OutcomeCounts::default());
    assert_eq!(all.window_start, None);
    assert_eq!(all.window_end, None);
    assert!(all.daily.is_empty());
    assert_counts_invariants(&all);
}

#[test]
fn tier_outcome_matrix_windows_and_distinct_expired_auto() {
    let now = utc_dt(2026, Month::December, 31, 12, 0, 0);
    let mut events = Vec::new();
    let mut c = 1u64;

    // Populate every tier x outcome cell within "today" (2026-12-31)
    for tier in [RiskLevel::None, RiskLevel::Orange, RiskLevel::Red] {
        // approved (human)
        events.push(seeded_event(
            &format!("app_{c}"),
            c,
            tier,
            EventStatus::Approved,
            Some(DecisionKind::Approve),
            Some(now - Duration::hours(1)),
            now + Duration::hours(1),
        ));
        c += 1;

        // denied (human)
        events.push(seeded_event(
            &format!("den_{c}"),
            c,
            tier,
            EventStatus::Denied,
            Some(DecisionKind::Deny),
            Some(now - Duration::hours(2)),
            now + Duration::hours(1),
        ));
        c += 1;

        // expired (no decision, fell past expiry today)
        events.push(seeded_event(
            &format!("exp_{c}"),
            c,
            tier,
            EventStatus::Expired,
            None,
            None,
            now - Duration::hours(3),
        ));
        c += 1;

        // auto (autopilot release: Approved with resolved_decision == None)
        events.push(seeded_event(
            &format!("auto_{c}"),
            c,
            tier,
            EventStatus::Approved,
            None,
            Some(now - Duration::minutes(30)),
            now + Duration::hours(1),
        ));
        c += 1;
    }

    // Pending event must NOT be counted anywhere.
    events.push(seeded_event(
        "pending_1",
        c,
        RiskLevel::Orange,
        EventStatus::Pending,
        None,
        None,
        now + Duration::hours(2),
    ));
    c += 1;

    // Event 3 days ago (in 7d, 30d, all; NOT today): orange expired
    let d3_ago = now - Duration::days(3);
    events.push(seeded_event(
        "exp_3d",
        c,
        RiskLevel::Orange,
        EventStatus::Expired,
        None,
        None,
        d3_ago,
    ));
    c += 1;

    // Event 15 days ago (in 30d, all; NOT today, NOT 7d): green auto
    let d15_ago = now - Duration::days(15);
    events.push(seeded_event(
        "auto_15d",
        c,
        RiskLevel::None,
        EventStatus::Approved,
        None,
        Some(d15_ago),
        d15_ago + Duration::hours(1),
    ));
    c += 1;

    // Event 45 days ago (ONLY in all): red denied
    let d45_ago = now - Duration::days(45);
    events.push(seeded_event(
        "den_45d",
        c,
        RiskLevel::Red,
        EventStatus::Denied,
        Some(DecisionKind::Deny),
        Some(d45_ago),
        d45_ago + Duration::hours(1),
    ));

    // Today: 12 processed (3 approved, 3 denied, 3 expired, 3 auto)
    let today = aggregate_stats_from_events(&events, StatsRange::Today, 0, now).unwrap();
    assert_eq!(today.totals.processed, 12);
    assert_eq!(today.totals.approved, 3);
    assert_eq!(today.totals.denied, 3);
    assert_eq!(today.totals.expired, 3);
    assert_eq!(today.totals.auto, 3);
    for t in [today.by_tier.green, today.by_tier.orange, today.by_tier.red] {
        assert_eq!(t.processed, 4);
        assert_eq!(t.approved, 1);
        assert_eq!(t.denied, 1);
        assert_eq!(t.expired, 1);
        assert_eq!(t.auto, 1);
    }
    assert_counts_invariants(&today);

    // 7d: +1 orange expired (NOT merged into denied!)
    let d7 = aggregate_stats_from_events(&events, StatsRange::Days7, 0, now).unwrap();
    assert_eq!(d7.totals.processed, 13);
    assert_eq!(d7.totals.approved, 3);
    assert_eq!(d7.totals.denied, 3);
    assert_eq!(d7.totals.expired, 4);
    assert_eq!(d7.totals.auto, 3);
    assert_eq!(d7.by_tier.orange.expired, 2);
    assert_eq!(d7.by_tier.orange.denied, 1);
    assert_counts_invariants(&d7);

    // 30d: +1 green auto (NOT merged into approved!)
    let d30 = aggregate_stats_from_events(&events, StatsRange::Days30, 0, now).unwrap();
    assert_eq!(d30.totals.processed, 14);
    assert_eq!(d30.totals.approved, 3);
    assert_eq!(d30.totals.denied, 3);
    assert_eq!(d30.totals.expired, 4);
    assert_eq!(d30.totals.auto, 4);
    assert_eq!(d30.by_tier.green.auto, 2);
    assert_eq!(d30.by_tier.green.approved, 1);
    assert_counts_invariants(&d30);

    // all: +1 red denied (45 days ago)
    let all = aggregate_stats_from_events(&events, StatsRange::All, 0, now).unwrap();
    assert_eq!(all.totals.processed, 15);
    assert_eq!(all.totals.approved, 3);
    assert_eq!(all.totals.denied, 4);
    assert_eq!(all.totals.expired, 4);
    assert_eq!(all.totals.auto, 4);
    assert_eq!(all.by_tier.red.denied, 2);
    assert_eq!(all.window_start.as_deref(), Some("2026-11-16"));
    assert_eq!(all.window_end.as_deref(), Some("2026-12-31"));
    assert_eq!(all.daily.len(), 46);
    assert_counts_invariants(&all);
}

#[test]
fn timezone_offset_buckets_days_correctly() {
    // Event happened at 2026-12-30T20:00:00Z
    // - In UTC (0): 2026-12-30
    // - In UTC+8 (+480): 2026-12-31 04:00:00 -> falls in "today" when now is 2026-12-31T01:00:00Z (09:00+08)
    let event_ts = utc_dt(2026, Month::December, 30, 20, 0, 0);
    let now = utc_dt(2026, Month::December, 31, 1, 0, 0);
    let events = vec![seeded_event(
        "tz_1",
        1,
        RiskLevel::Orange,
        EventStatus::Approved,
        Some(DecisionKind::Approve),
        Some(event_ts),
        event_ts + Duration::hours(1),
    )];

    let utc_today = aggregate_stats_from_events(&events, StatsRange::Today, 0, now).unwrap();
    assert_eq!(utc_today.totals.processed, 0);
    assert_eq!(utc_today.window_start.as_deref(), Some("2026-12-31"));

    let tpe_today = aggregate_stats_from_events(&events, StatsRange::Today, 480, now).unwrap();
    assert_eq!(tpe_today.totals.processed, 1);
    assert_eq!(tpe_today.totals.approved, 1);
    assert_eq!(tpe_today.window_start.as_deref(), Some("2026-12-31"));
    assert_eq!(tpe_today.daily[0].date, "2026-12-31");
    assert_eq!(tpe_today.daily[0].approved, 1);
}

async fn send_req(app: &Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn enroll_device(
    store: &GateStore,
    identity: &str,
    device_id: &str,
    key_id: &str,
    key: &TestKey,
) {
    let now = OffsetDateTime::now_utc();
    let opts = store
        .issue_pairing_challenge(identity, now)
        .expect("issue challenge");
    let preimage = canonical_pairing_preimage(
        RP_ID,
        &identity.to_ascii_lowercase(),
        device_id,
        key_id,
        &opts.challenge,
    )
    .unwrap();
    store
        .enroll_device(
            &PairingCompleteRequest {
                device_id: device_id.to_string(),
                key_id: key_id.to_string(),
                public_key_x963_b64: key.pub_x963_b64.clone(),
                challenge: opts.challenge,
                challenge_signature_der_b64: key.sign_der_b64(preimage.as_bytes()),
                passkey_credential_id: Some("cred_stats_1".to_string()),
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

fn sign_decision(
    key: &TestKey,
    device_id: &str,
    key_id: &str,
    event_id: &str,
    decision: DecisionKind,
    decision_id: &str,
    signed_at: &str,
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
        owner_presence_verified: true,
        simulated: false,
    }
}

#[tokio::test]
async fn http_stats_endpoint_auth_validation_and_aggregation() {
    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]));
    let key = TestKey::generate();
    enroll_device(&store, ALICE, DEVICE_ID, KEY_ID, &key).await;

    let now = OffsetDateTime::now_utc();
    let future = format_rfc3339(now + Duration::hours(1));
    let past = format_rfc3339(now - Duration::hours(1));

    let mk_input = |id: &str, risk: RiskLevel, expiry: String| PublishEventInput {
        id: id.into(),
        caller: "private-caller-must-not-leak".into(),
        target: "owner/secret-repo-must-not-leak".into(),
        action: "POST /secret".into(),
        title: "Secret Card Title".into(),
        payload_ref: "ref_secret".into(),
        reason: "secret reason".into(),
        risk,
        scan: ScanSummary::default(),
        expiry,
        visibility: Some("private".into()),
        raw_action: None,
        github_login: None,
        payload: None,
        action_en: None,
        autopilot_deadline_at: None,
        tier_source: None,
    };

    // 1. Human approved (orange)
    store
        .publish_event_atomic_for_identity(
            ALICE,
            mk_input("e_app", RiskLevel::Orange, future.clone()),
            now,
        )
        .unwrap();
    let dec_app = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "e_app",
        DecisionKind::Approve,
        "d_app",
        &format_rfc3339(now),
    );
    store.submit_decision(&dec_app, ALICE, now).unwrap();

    // 2. Human denied (red)
    store
        .publish_event_atomic_for_identity(
            ALICE,
            mk_input("e_den", RiskLevel::Red, future.clone()),
            now,
        )
        .unwrap();
    let dec_den = sign_decision(
        &key,
        DEVICE_ID,
        KEY_ID,
        "e_den",
        DecisionKind::Deny,
        "d_den",
        &format_rfc3339(now),
    );
    store.submit_decision(&dec_den, ALICE, now).unwrap();

    // 3. Autopilot release (green)
    store
        .publish_event_atomic_for_identity(
            ALICE,
            mk_input("e_auto", RiskLevel::None, future.clone()),
            now,
        )
        .unwrap();
    assert!(store.resolve_autopilot_event("e_auto", "已由 autopilot 放行"));

    // 4. Expired (orange) — past expiry gets transitioned on stats read
    store
        .publish_event_atomic_for_identity(ALICE, mk_input("e_exp", RiskLevel::Orange, past), now)
        .unwrap();

    // 5. Bob's TERMINAL event must NOT leak into Alice's stats (B5 S1)
    let bob_key = TestKey::generate();
    enroll_device(&store, BOB, "dev_bob_1", "key_bob_1", &bob_key).await;
    store
        .publish_event_atomic_for_identity(BOB, mk_input("e_bob", RiskLevel::Red, future), now)
        .unwrap();
    let bob_dec = sign_decision(
        &bob_key,
        "dev_bob_1",
        "key_bob_1",
        "e_bob",
        DecisionKind::Approve,
        "d_bob",
        &format_rfc3339(now),
    );
    store.submit_decision(&bob_dec, BOB, now).unwrap();

    // Unauthenticated request fails closed (403)
    let unauth_app = build_router(store.clone());
    let (code, _) = send_req(&unauth_app, "/api/v1/stats?range=7d").await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    let alice_app =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));

    // Invalid range -> 400
    let (code, _) = send_req(&alice_app, "/api/v1/stats?range=90d").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // Invalid tz_offset_minutes -> 400
    let (code, _) = send_req(&alice_app, "/api/v1/stats?range=7d&tz_offset_minutes=999").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // Valid request
    let (code, body) = send_req(&alice_app, "/api/v1/stats?range=7d").await;
    assert_eq!(code, StatusCode::OK, "unexpected body: {body}");

    // Privacy check: zero caller/repo/payload strings in JSON response
    let raw = body.to_string();
    assert!(!raw.contains("private-caller-must-not-leak"));
    assert!(!raw.contains("secret-repo-must-not-leak"));
    assert!(!raw.contains("Secret Card Title"));

    let parsed: StatsResponse = serde_json::from_value(body).expect("valid StatsResponse JSON");
    assert_eq!(parsed.range, StatsRange::Days7);
    assert_eq!(parsed.tz_offset_minutes, 0);
    assert_eq!(parsed.totals.processed, 4);
    assert_eq!(parsed.totals.approved, 1);
    assert_eq!(parsed.totals.denied, 1);
    assert_eq!(parsed.totals.expired, 1);
    assert_eq!(parsed.totals.auto, 1);
    assert_eq!(parsed.by_tier.green.auto, 1);
    assert_eq!(parsed.by_tier.orange.approved, 1);
    assert_eq!(parsed.by_tier.orange.expired, 1);
    assert_eq!(parsed.by_tier.red.denied, 1);
    assert_eq!(parsed.daily.len(), 7);
    assert_counts_invariants(&parsed);
}

#[test]
fn legacy_auto_without_resolved_at_does_not_bucket_on_expiry_day() {
    // Now is 2026-12-31T01:00:00Z. A legacy Autopilot event has resolved_at = None
    // and expiry = 2027-01-01T00:30:00Z (crossing midnight into the next day).
    // It must NOT fall back to expiry and must NOT be mis-attributed to 2027-01-01 or 2026-12-31.
    let now = utc_dt(2026, Month::December, 31, 1, 0, 0);
    let expiry_next_day = utc_dt(2027, Month::January, 1, 0, 30, 0);
    let events = vec![
        seeded_event(
            "legacy_auto_no_ts",
            1,
            RiskLevel::None,
            EventStatus::Approved,
            None,
            None,
            expiry_next_day,
        ),
        // Control: a new auto event with resolved_at set IS counted on today.
        seeded_event(
            "auto_with_ts",
            2,
            RiskLevel::None,
            EventStatus::Approved,
            None,
            Some(now - Duration::minutes(10)),
            expiry_next_day,
        ),
    ];

    for range in [
        StatsRange::Today,
        StatsRange::Days7,
        StatsRange::Days30,
        StatsRange::All,
    ] {
        let resp = aggregate_stats_from_events(&events, range, 0, now).unwrap();
        assert_eq!(resp.totals.processed, 1, "range={range:?}");
        assert_eq!(resp.totals.auto, 1, "range={range:?}");
        assert_eq!(resp.by_tier.green.auto, 1, "range={range:?}");
        assert_eq!(resp.window_end.as_deref(), Some("2026-12-31"));
        assert_counts_invariants(&resp);
    }
}

#[test]
fn range_all_excludes_future_events_and_caps_daily_series() {
    use sentinel_gate_core::MAX_STATS_ALL_DAILY_DAYS;

    let now = utc_dt(2026, Month::December, 31, 12, 0, 0);
    let future_date = now + Duration::days(3);
    let ancient_date = now - Duration::days(500);
    let boundary_in = now - Duration::days(MAX_STATS_ALL_DAILY_DAYS - 1); // exactly day #366 back (inclusive)
    let boundary_out = now - Duration::days(MAX_STATS_ALL_DAILY_DAYS); // 1 day older than cap

    let events = vec![
        // Future event (must be excluded even in range=all)
        seeded_event(
            "future_ev",
            1,
            RiskLevel::Red,
            EventStatus::Denied,
            Some(DecisionKind::Deny),
            Some(future_date),
            future_date + Duration::hours(1),
        ),
        // Ancient event (500d ago, outside 366d cap)
        seeded_event(
            "ancient_ev",
            2,
            RiskLevel::Orange,
            EventStatus::Approved,
            Some(DecisionKind::Approve),
            Some(ancient_date),
            ancient_date + Duration::hours(1),
        ),
        // Just outside cap (must be excluded)
        seeded_event(
            "boundary_out",
            3,
            RiskLevel::None,
            EventStatus::Approved,
            None,
            Some(boundary_out),
            boundary_out + Duration::hours(1),
        ),
        // Exactly at cap start (must be included)
        seeded_event(
            "boundary_in",
            4,
            RiskLevel::None,
            EventStatus::Approved,
            None,
            Some(boundary_in),
            boundary_in + Duration::hours(1),
        ),
        // Today (must be included)
        seeded_event(
            "today_ev",
            5,
            RiskLevel::Orange,
            EventStatus::Expired,
            None,
            None,
            now - Duration::hours(1),
        ),
    ];

    let all = aggregate_stats_from_events(&events, StatsRange::All, 0, now).unwrap();
    assert_eq!(all.daily.len() as i64, MAX_STATS_ALL_DAILY_DAYS);
    assert_eq!(all.window_start.as_deref(), Some("2025-12-31"));
    assert_eq!(all.window_end.as_deref(), Some("2026-12-31"));
    assert_eq!(all.totals.processed, 2);
    assert_eq!(all.totals.auto, 1);
    assert_eq!(all.totals.expired, 1);
    assert_eq!(all.totals.denied, 0);
    assert_eq!(all.totals.approved, 0);
    assert_counts_invariants(&all);

    // Only a future event in range=all should yield an empty response (not a future window).
    let future_only = vec![seeded_event(
        "only_future",
        1,
        RiskLevel::Red,
        EventStatus::Approved,
        Some(DecisionKind::Approve),
        Some(future_date),
        future_date + Duration::hours(1),
    )];
    let empty_all = aggregate_stats_from_events(&future_only, StatsRange::All, 0, now).unwrap();
    assert_eq!(empty_all.totals, OutcomeCounts::default());
    assert_eq!(empty_all.window_start, None);
    assert_eq!(empty_all.window_end, None);
    assert!(empty_all.daily.is_empty());
    assert_counts_invariants(&empty_all);
}

#[test]
fn fail_closed_expired_with_unparseable_expiry_uses_resolved_at() {
    let now = utc_dt(2026, Month::December, 31, 6, 0, 0);

    // Fail-closed `Expired` event transitioned by `refresh_expiry` carries `resolved_at = now`
    // and is deterministically counted on `today` even when `expiry` is unparseable.
    let mut with_resolved = seeded_event(
        "e_bad_exp_with_resolved",
        1,
        RiskLevel::Orange,
        EventStatus::Expired,
        None,
        Some(now),
        now,
    );
    with_resolved.expiry = "not-a-valid-rfc3339".into();

    let resp = aggregate_stats_from_events(&[with_resolved], StatsRange::Today, 0, now).unwrap();
    assert_eq!(resp.totals.processed, 1);
    assert_eq!(resp.totals.expired, 1);
    assert_eq!(resp.totals.denied, 0);
    assert_eq!(resp.by_tier.orange.expired, 1);
    assert_counts_invariants(&resp);

    // Pure fallback: an Expired event with BOTH unparseable expiry and resolved_at == None
    // is deterministically excluded (never panics or fabricates a date).
    let mut bad = seeded_event(
        "e_unparseable_no_resolved",
        99,
        RiskLevel::Red,
        EventStatus::Expired,
        None,
        None,
        now,
    );
    bad.expiry = "garbage".into();
    let pure = aggregate_stats_from_events(&[bad], StatsRange::All, 0, now).unwrap();
    assert_eq!(pure.totals, OutcomeCounts::default());
    assert!(pure.daily.is_empty());
    assert_counts_invariants(&pure);
}

#[tokio::test]
async fn http_stats_rejects_invalid_bearer_and_revoked_device() {
    let store =
        GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE]));
    let key = TestKey::generate();
    enroll_device(&store, ALICE, DEVICE_ID, KEY_ID, &key).await;

    let alice_app =
        build_router(store.clone()).layer(Extension(PeerIdentity::new_verified_user(ALICE, None)));

    // 1. Invalid bearer token while device is active -> 401
    let req_bad_bearer = Request::builder()
        .method("GET")
        .uri("/api/v1/stats?range=7d")
        .header("authorization", "Bearer definitely-invalid-session-token")
        .body(Body::empty())
        .unwrap();
    let resp = alice_app.clone().oneshot(req_bad_bearer).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Leading/trailing whitespace in range is rejected strictly -> 400
    let (code, _) = send_req(&alice_app, "/api/v1/stats?range=%207d%20").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // 3. Revoked device (no active devices left for ALICE) -> 403
    store
        .revoke_device(DEVICE_ID, ALICE, OffsetDateTime::now_utc())
        .unwrap();
    let (code, _) = send_req(&alice_app, "/api/v1/stats?range=7d").await;
    assert_eq!(code, StatusCode::FORBIDDEN);
}
