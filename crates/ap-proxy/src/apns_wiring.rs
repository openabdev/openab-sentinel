//! Optional APNs daemon wiring for `ap-proxy` (`openabdev/openab-sentinel#159`, `#163`).
//!
//! Responsibilities:
//! - Load optional APNs configuration from environment (`SENTINEL_APNS_*`) via
//!   `libnearpush::ApnsConfig::from_env`. Missing configuration degrades cleanly to disabled mode.
//! - Mount the `libnearpush` Axum router exposing:
//!   - `PATCH /api/v1/devices/{device_id}/apns`
//!   - `DELETE /api/v1/devices/{device_id}/apns`
//!     (reusing `GateStore::update_apns` / `clear_apns` and `require_trusted_peer` auth checks).
//! - Satisfy `#163` gating condition on `publish`:
//!   - Persist/commit the pending event to `GateStore` synchronously and return immediately.
//!   - Run APNs wake-up dispatch asynchronously (`tokio::spawn`) wrapped in an overall timeout.
//!   - Never log raw device tokens, `.p8` keys, JWTs, or sensitive approval details.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use libnearpush::{
    build_router, format_rfc3339, ApnsConfig, ApnsDispatcher, ApnsSendOutcome, EventStatus,
    GateError, GateStore, PublishEventInput, PublishedEvent, RiskLevel, ScanSummary,
};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio::time::error::Elapsed;

/// Overall timeout wrapping a single background APNs dispatch batch across all devices/retries.
///
/// Mirrors `hold_path::NOTIFY_CAP` so a slow or unreachable APNs endpoint never blocks publish
/// or leaves background tasks hanging indefinitely (`#163`).
pub const DEFAULT_APNS_DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Background APNs wakeup dispatch task handle returned by [`ApnsDaemonState::publish`].
pub type ApnsDispatchHandle = JoinHandle<Result<Vec<(String, ApnsSendOutcome)>, Elapsed>>;

/// Handle for the optional APNs daemon integration mounted by `ap-proxy`.
#[derive(Clone)]
pub struct ApnsDaemonState {
    store: GateStore,
    dispatcher: Arc<ApnsDispatcher>,
    dispatch_timeout: Duration,
}

impl ApnsDaemonState {
    /// Loads optional APNs config from environment variables (`SENTINEL_APNS_*`).
    ///
    /// When APNs env vars are absent, returns a disabled state so existing deployments
    /// continue working unaffected.
    pub fn from_env(store: GateStore) -> Result<Self, GateError> {
        let cfg = ApnsConfig::from_env()?;
        Self::with_config(store, cfg, DEFAULT_APNS_DISPATCH_TIMEOUT)
    }

    /// Constructs state from an explicit optional `ApnsConfig` and overall dispatch timeout.
    pub fn with_config(
        store: GateStore,
        config: Option<ApnsConfig>,
        dispatch_timeout: Duration,
    ) -> Result<Self, GateError> {
        let dispatcher = Arc::new(ApnsDispatcher::new(store.clone(), config)?);
        Ok(Self {
            store,
            dispatcher,
            dispatch_timeout,
        })
    }

    /// Constructs a disabled state that never sends APNs pushes.
    pub fn disabled(store: GateStore) -> Self {
        Self {
            dispatcher: Arc::new(ApnsDispatcher::disabled(store.clone())),
            store,
            dispatch_timeout: DEFAULT_APNS_DISPATCH_TIMEOUT,
        }
    }

    /// Whether an APNs HTTP/2 sender is configured and enabled.
    pub fn is_enabled(&self) -> bool {
        self.dispatcher.is_enabled()
    }

    /// Shared `GateStore` backing the APNs token routes and event feed.
    pub fn store(&self) -> &GateStore {
        &self.store
    }

    /// Configured overall timeout applied to each async APNs dispatch batch.
    pub fn dispatch_timeout(&self) -> Duration {
        self.dispatch_timeout
    }

    /// Returns the Axum router mounting `libnearpush` v1 routes, including:
    /// - `PATCH /api/v1/devices/{device_id}/apns`
    /// - `DELETE /api/v1/devices/{device_id}/apns`
    ///
    /// Callers must attach a verified `libnearpush::PeerIdentity` request extension via
    /// their tailnet WhoIs Enforce middleware; requests without it fail closed with `403`.
    pub fn router(&self) -> Router {
        build_router(self.store.clone())
    }

    /// Production wiring helper: loads optional APNs config from `SENTINEL_APNS_*` env vars
    /// and ALWAYS attaches the resulting `ApnsDaemonState` to `app` (enabled or disabled) so
    /// events are still persisted to `GateStore` with no APNs task spawned when unconfigured.
    pub(crate) fn wire_from_env(
        app: &mut Arc<crate::passthrough::PtApp>,
        store: GateStore,
    ) -> Result<(), GateError> {
        let state = Self::from_env(store)?;
        crate::passthrough::PtApp::set_apns(app, Arc::new(state));
        Ok(())
    }

    /// Publishes a hold event into `GateStore` whose expiry matches the authoritative `hold_ttl`
    /// (`hold_secs` in blocking mode, `async_hold_secs` in async mode).
    pub fn publish_hold_event(
        &self,
        id: String,
        target: String,
        action: String,
        payload_ref: String,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        let ttl = time::Duration::try_from(hold_ttl).unwrap_or(time::Duration::MAX);
        let input = PublishEventInput {
            id,
            caller: "ap-proxy".to_string(),
            target,
            action,
            title: "Approval requested".to_string(),
            payload_ref,
            reason: "policy_hold".to_string(),
            risk: RiskLevel::Orange,
            scan: ScanSummary {
                hits: Default::default(),
                escalated: false,
            },
            expiry: format_rfc3339(now + ttl),
        };
        self.publish(input, now)
    }

    /// Persists `input` to `GateStore` synchronously and returns immediately (`#163`).
    ///
    /// If APNs is enabled, the event is `Pending`, and at least one device requires a wakeup
    /// push (no live WebSocket session), spawns an asynchronous background dispatch wrapped in
    /// `self.dispatch_timeout`. Raw device tokens and keys are never logged.
    pub fn publish(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        let published = self.store.publish_event_atomic(input, now)?;

        if !self.dispatcher.is_enabled()
            || published.event.status != EventStatus::Pending
            || !published.should_send_apns.iter().any(|(_, send)| *send)
        {
            return Ok((published, None));
        }

        let dispatcher = Arc::clone(&self.dispatcher);
        let published_for_task = published.clone();
        let timeout = self.dispatch_timeout;

        let handle = tokio::spawn(async move {
            let res = tokio::time::timeout(
                timeout,
                dispatcher.notify_published(&published_for_task, now),
            )
            .await;

            match &res {
                Ok(outcomes) => {
                    for (_device_id, outcome) in outcomes {
                        match outcome {
                            ApnsSendOutcome::Sent { .. }
                            | ApnsSendOutcome::SkippedEnvMismatch { .. } => {}
                            ApnsSendOutcome::Unregistered { status, .. } => {
                                eprintln!(
                                    "auth-proxy: apns wakeup unregistered event_id={} status={status}",
                                    published_for_task.event.id
                                );
                            }
                            ApnsSendOutcome::FailedPermanent { status, .. } => {
                                eprintln!(
                                    "auth-proxy: apns wakeup failed_permanent event_id={} status={status}",
                                    published_for_task.event.id
                                );
                            }
                            ApnsSendOutcome::FailedTransient { last_status, .. } => {
                                eprintln!(
                                    "auth-proxy: apns wakeup failed_transient event_id={} status={last_status:?}",
                                    published_for_task.event.id
                                );
                            }
                        }
                    }
                }
                Err(_) => {
                    eprintln!(
                        "auth-proxy: apns wakeup dispatch timed out event_id={} timeout_ms={}",
                        published_for_task.event.id,
                        timeout.as_millis()
                    );
                }
            }

            res
        });

        Ok((published, Some(handle)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use axum::body::{to_bytes, Body};
    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, Request, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::post;
    use axum::{Extension, Router};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use libnearpush::{
        canonical_pairing_preimage, format_rfc3339, ApnsConfig, ApnsEnvironment, ApnsSendOutcome,
        GateConfig, GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel,
        ScanSummary,
    };
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use serde_json::{json, Value};
    use time::OffsetDateTime;
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    use super::ApnsDaemonState;

    const RP_ID: &str = "sentinel.tailnet.ts.net";
    const ALICE: &str = "alice@example.ts.net";
    const BOB: &str = "bob@example.ts.net";
    const DEVICE_ID: &str = "dev_alice_apns_wiring";
    const KEY_ID: &str = "key_alice_apns_wiring";
    const TOKEN_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn generate_test_p8() -> String {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let b64 = STANDARD.encode(pkcs8.as_ref());
        format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
    }

    fn enroll_alice_with_apns(store: &GateStore, env: &str, now: OffsetDateTime) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
        let challenge = store.issue_pairing_challenge(ALICE, now).unwrap();
        let preimage =
            canonical_pairing_preimage(RP_ID, ALICE, DEVICE_ID, KEY_ID, &challenge.challenge)
                .unwrap();
        let sig = pair.sign(&rng, preimage.as_bytes()).unwrap();
        let req = PairingCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            public_key_x963_b64: pub_x963_b64,
            challenge: challenge.challenge,
            challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
            passkey_credential_id: None,
            apns_token: Some(TOKEN_A.to_string()),
            apns_environment: Some(env.to_string()),
            simulated: false,
        };
        store.enroll_device(&req, ALICE, now).unwrap();
    }

    fn make_event(event_id: &str, now: OffsetDateTime) -> PublishEventInput {
        PublishEventInput {
            id: event_id.to_string(),
            caller: "agent-secret-caller".to_string(),
            target: "api.github.com".to_string(),
            action: "POST /repos/org/repo/issues/1/comments".to_string(),
            title: "SENSITIVE_APPROVAL_TITLE_DO_NOT_PUSH".to_string(),
            payload_ref: "sha256:secret_payload_ref".to_string(),
            reason: "secret approval reason".to_string(),
            risk: RiskLevel::Orange,
            scan: ScanSummary {
                hits: Default::default(),
                escalated: false,
            },
            expiry: format_rfc3339(now + time::Duration::minutes(5)),
        }
    }

    struct CapturedRequest {
        token: String,
        body: String,
        push_type: Option<String>,
        priority: Option<String>,
        topic: Option<String>,
    }

    #[derive(Clone, Default)]
    struct MockApns {
        delay: Duration,
        captured: Arc<Mutex<Vec<CapturedRequest>>>,
    }

    async fn mock_apns_handler(
        State(mock): State<MockApns>,
        Path(token): Path<String>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> Response {
        if !mock.delay.is_zero() {
            tokio::time::sleep(mock.delay).await;
        }
        let body_str = String::from_utf8_lossy(&body).to_string();
        let push_type = headers
            .get("apns-push-type")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let priority = headers
            .get("apns-priority")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let topic = headers
            .get("apns-topic")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        mock.captured.lock().unwrap().push(CapturedRequest {
            token,
            body: body_str,
            push_type,
            priority,
            topic,
        });
        (
            StatusCode::OK,
            [("apns-id", "mock-apns-id-1")],
            Body::empty(),
        )
            .into_response()
    }

    async fn spawn_mock_apns(delay: Duration) -> (String, MockApns) {
        let mock = MockApns {
            delay,
            captured: Arc::new(Mutex::new(Vec::new())),
        };
        let app = Router::new()
            .route("/3/device/{token}", post(mock_apns_handler))
            .with_state(mock.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), mock)
    }

    fn with_peer(router: Router, peer: &str) -> Router {
        let identity = PeerIdentity::new(peer.to_string(), None);
        router.layer(Extension(identity))
    }

    #[tokio::test]
    async fn apns_routes_require_auth_and_support_patch_and_delete() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        enroll_alice_with_apns(&store, "sandbox", now);
        let state = ApnsDaemonState::disabled(store.clone());

        // 1. Unauthenticated PATCH fails closed with 403.
        let unauth_resp = state
            .router()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "apns_token": TOKEN_A,
                            "apns_environment": "production"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::FORBIDDEN);

        // 2. Invalid token fails validation with 400.
        let invalid_resp = with_peer(state.router(), ALICE)
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "apns_token": "not-hex",
                            "apns_environment": "production"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_resp.status(), StatusCode::BAD_REQUEST);

        // 2b. Wrong-owner PATCH fails closed with 403.
        let wrong_owner_patch = with_peer(state.router(), BOB)
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "apns_token": TOKEN_A,
                            "apns_environment": "production"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_owner_patch.status(), StatusCode::FORBIDDEN);

        // 2c. Unauthenticated DELETE fails closed with 403.
        let unauth_delete = state
            .router()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_delete.status(), StatusCode::FORBIDDEN);

        // 3. Valid PATCH by owner updates token and environment.
        let new_token = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let patch_resp = with_peer(state.router(), ALICE)
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "apns_token": new_token,
                            "apns_environment": "production"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_resp.status(), StatusCode::OK);
        let body = to_bytes(patch_resp.into_body(), 4096).await.unwrap();
        let profile: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(profile["apns_token"], new_token);
        assert_eq!(profile["apns_environment"], "production");

        // 4. DELETE by different peer fails with 403.
        let wrong_owner_resp = with_peer(state.router(), BOB)
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_owner_resp.status(), StatusCode::FORBIDDEN);

        // 5. Valid DELETE by owner clears APNs token & environment.
        let delete_resp = with_peer(state.router(), ALICE)
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/devices/{DEVICE_ID}/apns"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_resp.status(), StatusCode::OK);
        let body = to_bytes(delete_resp.into_body(), 4096).await.unwrap();
        let cleared: Value = serde_json::from_slice(&body).unwrap();
        assert!(cleared["apns_token"].is_null());
        assert!(cleared["apns_environment"].is_null());
        assert!(store.get_device(DEVICE_ID).unwrap().apns_token.is_none());
    }

    #[tokio::test]
    async fn publish_returns_immediately_and_times_out_slow_apns() {
        let now = OffsetDateTime::now_utc();
        let (endpoint, _mock) = spawn_mock_apns(Duration::from_secs(2)).await;
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        enroll_alice_with_apns(&store, "sandbox", now);

        let cfg = ApnsConfig::new(
            "HSL56UCU43",
            "6LPQNY95AQ",
            "dev.openab.sentinel",
            generate_test_p8(),
            ApnsEnvironment::Sandbox,
        )
        .with_endpoint_override(endpoint)
        .with_retry_policy(0, Duration::ZERO)
        .with_request_timeout(Duration::from_secs(5));

        let overall_timeout = Duration::from_millis(120);
        let state =
            ApnsDaemonState::with_config(store.clone(), Some(cfg), overall_timeout).unwrap();

        let started = Instant::now();
        let (published, handle) = state.publish(make_event("evt_slow_163", now), now).unwrap();
        let publish_elapsed = started.elapsed();

        // (a) publish persisted immediately and returned without waiting for APNs.
        assert_eq!(published.event.id, "evt_slow_163");
        assert!(
            store.get_event("evt_slow_163", now).is_ok(),
            "event must be persisted before publish returns"
        );
        assert!(
            publish_elapsed < Duration::from_millis(80),
            "publish blocked for {publish_elapsed:?}"
        );

        // (b) async dispatch terminates cleanly at the overall timeout.
        let handle = handle.expect("expected async APNs dispatch task");
        let dispatch_res = handle.await.expect("dispatch task panicked");
        let total_elapsed = started.elapsed();
        assert!(dispatch_res.is_err(), "expected Elapsed overall timeout");
        assert!(
            total_elapsed < Duration::from_secs(1),
            "dispatch did not stop at overall timeout: {total_elapsed:?}"
        );
    }

    #[tokio::test]
    async fn publish_dispatches_minimal_wakeup_only_payload() {
        let now = OffsetDateTime::now_utc();
        let (endpoint, mock) = spawn_mock_apns(Duration::ZERO).await;
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        enroll_alice_with_apns(&store, "sandbox", now);

        let cfg = ApnsConfig::new(
            "HSL56UCU43",
            "6LPQNY95AQ",
            "dev.openab.sentinel",
            generate_test_p8(),
            ApnsEnvironment::Sandbox,
        )
        .with_endpoint_override(endpoint)
        .with_retry_policy(0, Duration::ZERO);

        let state =
            ApnsDaemonState::with_config(store.clone(), Some(cfg), Duration::from_secs(5)).unwrap();

        let (published, handle) = state
            .publish(make_event("evt_happy_159", now), now)
            .unwrap();
        assert_eq!(published.event.id, "evt_happy_159");
        assert!(store.get_event("evt_happy_159", now).is_ok());

        let outcomes = handle
            .expect("expected async APNs dispatch task")
            .await
            .unwrap()
            .expect("dispatch should succeed within overall timeout");
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0].1,
            ApnsSendOutcome::Sent { status: 200, .. }
        ));

        let captured = mock.captured.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let req = &captured[0];
        assert_eq!(req.token, TOKEN_A);
        assert_eq!(req.push_type.as_deref(), Some("background"));
        assert_eq!(req.priority.as_deref(), Some("5"));
        assert_eq!(req.topic.as_deref(), Some("dev.openab.sentinel"));

        let payload: Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(payload, json!({"aps": {"content-available": 1}}));
        assert!(!req.body.contains("SENSITIVE_APPROVAL_TITLE_DO_NOT_PUSH"));
        assert!(!req.body.contains("secret"));
        assert!(!req.body.contains("api.github.com"));
    }

    #[tokio::test]
    async fn disabled_when_unconfigured_degrades_gracefully() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        enroll_alice_with_apns(&store, "production", now);

        let state =
            ApnsDaemonState::with_config(store.clone(), None, Duration::from_secs(5)).unwrap();
        assert!(!state.is_enabled());

        let (published, handle) = state.publish(make_event("evt_disabled", now), now).unwrap();
        assert_eq!(published.event.id, "evt_disabled");
        assert!(handle.is_none());
        assert!(store.get_event("evt_disabled", now).is_ok());
    }

    #[tokio::test]
    async fn production_wiring_attaches_disabled_state_and_persists_events() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        enroll_alice_with_apns(&store, "production", now);

        // Build a minimal PtApp matching production run_passthrough() setup.
        let policy_text = r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "127.0.0.1:8443"
body_read_secs = 5
hold_secs = 600

[[identity]]
name = "agent"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

[[route]]
name = "api"
host = "example.com"
port = 443
mode = "passthrough"

[[grant]]
identity = "agent"
route = "api"
methods = ["POST"]
paths = ["/"]
"#;
        let cfg = ap_core::config::load(policy_text).unwrap();
        let mut app = crate::passthrough::PtApp::new(
            std::path::PathBuf::from("policy.toml"),
            cfg,
            policy_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );

        // Production wiring helper must attach the state even when SENTINEL_APNS_* is unset.
        ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
        let apns = app
            .apns
            .as_ref()
            .expect("production wiring must attach disabled ApnsDaemonState");
        assert!(
            !apns.is_enabled(),
            "expected disabled mode when SENTINEL_APNS_* is unset"
        );

        // Hold event must still persist into GateStore with no APNs task spawned.
        let (published, handle) = apns
            .publish_hold_event(
                "evt_prod_disabled".to_string(),
                "example.com".to_string(),
                "POST /items".to_string(),
                "sha256:digest".to_string(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        assert_eq!(published.event.id, "evt_prod_disabled");
        assert!(handle.is_none(), "disabled mode must spawn no APNs task");
        assert!(store.get_event("evt_prod_disabled", now).is_ok());
    }

    #[tokio::test]
    async fn hold_event_expiry_matches_600s_hold_ttl_at_t301() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel Gate"));
        let state = ApnsDaemonState::disabled(store.clone());

        let (published, handle) = state
            .publish_hold_event(
                "evt_async_600".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/pulls/1/merge".to_string(),
                "sha256:hold600".to_string(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        assert_eq!(published.event.id, "evt_async_600");
        assert!(handle.is_none());

        // Still actionable (Pending) at t = 301s (past the old hardcoded 300s expiry).
        let at_301 = store
            .get_event("evt_async_600", now + time::Duration::seconds(301))
            .expect("event must remain readable at t=301s");
        assert_eq!(at_301.status, libnearpush::EventStatus::Pending);

        // Expired once past t = 600s.
        let at_601 = store
            .get_event("evt_async_600", now + time::Duration::seconds(601))
            .expect("event must remain readable at t=601s");
        assert_eq!(at_601.status, libnearpush::EventStatus::Expired);
    }
}
