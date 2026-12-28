//! Audited git credential token vending endpoint (`POST /api/v1/vend/git`, `#476`).
//!
//! Exchanges an authenticated caller key (`X-Ap-Caller-Key`) for a short-lived (<=1h),
//! single-repo, `contents`-only GitHub App installation token after:
//! 1. Strict `<org>/<repo>` grammar validation (no path traversal, percent-encoding, or multi-repo).
//! 2. Policy evaluation through the shared `Snapshot::evaluate_verdict_with_hold_grant` + 3-layer
//!    tier pipeline (`git_vend` category) + Autopilot evaluator.
//! 3. Fail-closed pre-flight audit (`VendGitRec`) written and fsynced BEFORE calling GitHub.
//!    Token values are NEVER written to audit logs.

use std::sync::Arc;
use std::time::Duration;

use ap_core::audit::{AutopilotDecisionRec, TierDecisionRec, VendGitRec};
use ap_core::config::Passthrough;
use ap_core::error::Code;
use ap_core::outcome::DECISION_HEADER;
use ap_core::policy::Verdict;
use axum::body::Body;
use http::request::Parts;
use http::{header, HeaderValue, Method, Response, StatusCode};
use serde::Deserialize;

use crate::autopilot::{
    classify_tier_decision, evaluate_autopilot, tier_display_str, AutopilotOutcome,
    APPROVER_AUTOPILOT, CLASSIFIER_VERSION, DECISION_SOURCE_AUTOPILOT, TIER_PIPELINE_VERSION,
};
use crate::durable::record::Record;
use crate::forward::{self, BufferError};
use crate::github_app::{parse_and_validate_repo, GitPermission};
use crate::passthrough::{refuse, refuse_unread, Drain, PtApp, Trail};
use crate::policy_store::Loaded;

/// Endpoint path handled by this module.
pub const VEND_GIT_PATH: &str = "/api/v1/vend/git";

/// Maximum request body size for `/api/v1/vend/git` (4 KiB).
const MAX_VEND_BODY_BYTES: u64 = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VendGitRequest {
    repo: String,
    #[serde(default = "default_permission")]
    permission: String,
}

fn default_permission() -> String {
    "read".to_string()
}

fn random_vend_id() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    let mut s = String::with_capacity(5 + 16);
    s.push_str("vend-");
    for x in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn json_error(
    status: StatusCode,
    decision: &'static str,
    code: &'static str,
    msg: &str,
) -> Response<Body> {
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": msg,
        }
    })
    .to_string();
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(DECISION_HEADER, HeaderValue::from_static(decision));
    resp
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_vend_git(
    app: &Arc<PtApp>,
    policy: &Loaded,
    pt: &Passthrough,
    mut trail: Trail,
    parts: Parts,
    body: Body,
    identity: &str,
    keyless: bool,
    drain: &Drain,
) -> Response<Body> {
    trail.path = VEND_GIT_PATH.to_string();

    // 1. Only POST is accepted.
    if parts.method != Method::POST {
        trail.route = Some("vend-git".to_string());
        app.audit
            .write_rec(&trail.rec("deny", Some("method_not_allowed"), 405));
        return json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "deny",
            "method_not_allowed",
            "only POST is allowed on /api/v1/vend/git",
        );
    }

    // 2. Vend strictly requires a caller key (X-Ap-Caller-Key or /ap/<key>/); reject any
    //    keyless authentication (including `authorization_sha256` and `token_identity`).
    if keyless {
        return refuse_unread(app, &trail, Code::CallerRejected, body, drain).await;
    }

    // 3. GitHub App backend must be configured and ready.
    let Some(gh_cfg) = policy.cfg.github_app.as_ref() else {
        return refuse_unread(app, &trail, Code::BrokerUnavailable, body, drain).await;
    };
    let Some(provider) = app.github_app_provider(policy) else {
        return refuse_unread(app, &trail, Code::BrokerUnavailable, body, drain).await;
    };
    trail.route = Some(gh_cfg.vend_route.clone());

    // 4. Buffer and parse strict JSON request body.
    if forward::declared_length(&parts.headers).is_some_and(|n| n > MAX_VEND_BODY_BYTES) {
        return refuse_unread(app, &trail, Code::BodyTooLarge, body, drain).await;
    }
    let bytes = match forward::buffer_body(
        body,
        MAX_VEND_BODY_BYTES,
        Duration::from_secs(pt.body_read_secs),
    )
    .await
    {
        Ok(b) => b,
        Err(BufferError::Overflow) => return refuse(app, &trail, Code::BodyTooLarge),
        Err(BufferError::Stalled | BufferError::Read) => {
            return refuse(app, &trail, Code::BodyReadTimeout)
        }
    };

    let req: VendGitRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            app.audit
                .write_rec(&trail.rec("deny", Some("invalid_vend_request"), 400));
            return json_error(
                StatusCode::BAD_REQUEST,
                "deny",
                "invalid_vend_request",
                "request body must be JSON with {\"repo\": \"<org>/<repo>\", \"permission\": \"read\"|\"write\"}",
            );
        }
    };

    let perm = match req.permission.as_str() {
        "read" => GitPermission::Read,
        "write" => GitPermission::Write,
        _ => {
            app.audit
                .write_rec(&trail.rec("deny", Some("invalid_permission"), 400));
            return json_error(
                StatusCode::BAD_REQUEST,
                "deny",
                "invalid_permission",
                "permission must be \"read\" or \"write\" (ceiling is contents:write)",
            );
        }
    };

    let (org, repo_name) = match parse_and_validate_repo(&req.repo) {
        Ok(pair) => pair,
        Err(reason) => {
            app.audit
                .write_rec(&trail.rec("deny", Some("invalid_repo"), 400));
            return json_error(StatusCode::BAD_REQUEST, "deny", "invalid_repo", reason);
        }
    };
    let canonical_repo = format!("{org}/{repo_name}");
    let virtual_path = format!("/vend/git/repos/{canonical_repo}");
    trail.path = virtual_path.clone();

    // 5. Evaluate shared policy.toml grants and 3-layer tier pipeline.
    let (verdict, matched_hold_grant) = match policy.snap.evaluate_verdict_with_hold_grant(
        identity,
        &gh_cfg.vend_route,
        perm.policy_method(),
        &virtual_path,
        None,
    ) {
        Ok(res) => res,
        Err(_) => return refuse(app, &trail, Code::NoGrant),
    };

    let tier_decision = classify_tier_decision(
        policy.snap.tier_overrides(),
        perm.policy_method(),
        &virtual_path,
        None,
    );
    let tier_str = tier_display_str(tier_decision.final_tier);
    let request_id = random_vend_id();

    let decision_label = match verdict {
        Verdict::Allow => "allow",
        Verdict::Hold => {
            let tier_rec = TierDecisionRec {
                event: "tier_decision",
                request_id: request_id.clone(),
                identity: identity.to_string(),
                route: gh_cfg.vend_route.clone(),
                method: perm.policy_method().to_string(),
                path: virtual_path.clone(),
                base_tier: tier_display_str(tier_decision.base_tier),
                category: tier_decision.category,
                override_tier: tier_decision.override_tier.map(tier_display_str),
                pattern_tier: tier_display_str(tier_decision.pattern_tier),
                final_tier: tier_str,
                scan_categories: tier_decision.scan_categories.clone(),
                classifier_version: TIER_PIPELINE_VERSION,
                policy_generation: policy.generation,
            };
            app.audit.write_tier_decision(&tier_rec);

            let (allows_green, allows_orange) = matched_hold_grant
                .as_ref()
                .map(|g| (g.allows_green, g.allows_orange))
                .unwrap_or((false, false));
            let outcome = evaluate_autopilot(
                tier_decision.final_tier,
                policy.snap.autopilot().max_tier,
                allows_green,
                allows_orange,
            );
            match outcome {
                AutopilotOutcome::AutoApprove => {
                    let grant_id = matched_hold_grant
                        .as_ref()
                        .map(|g| g.grant_id.clone())
                        .unwrap_or_default();
                    let ap_rec = AutopilotDecisionRec {
                        request_id: request_id.clone(),
                        approver: APPROVER_AUTOPILOT,
                        owner_presence_verified: false,
                        decision_source: DECISION_SOURCE_AUTOPILOT,
                        final_tier: tier_str,
                        scan_categories: tier_decision.scan_categories.clone(),
                        classifier_version: CLASSIFIER_VERSION,
                        policy_generation: policy.generation,
                        grant_id,
                        cancel_reason: None,
                    };
                    if let Some(durable) = &app.durable {
                        let rec = match Record::from_autopilot(&request_id, &ap_rec) {
                            Ok(r) => r,
                            Err(_) => return refuse(app, &trail, Code::AuditUnavailable),
                        };
                        if durable.append_gating(rec).await.is_err() {
                            return refuse(app, &trail, Code::AuditUnavailable);
                        }
                    } else if app.audit.try_write_autopilot_decision(&ap_rec).is_err() {
                        return refuse(app, &trail, Code::AuditUnavailable);
                    }
                    "autopilot"
                }
                AutopilotOutcome::ManualHold => {
                    let deny_rec = VendGitRec {
                        event: "vend_git",
                        request_id,
                        identity: identity.to_string(),
                        repo: canonical_repo,
                        permissions: perm.audit_str(),
                        expires_at: None,
                        tier: tier_str,
                        decision: "deny",
                        code: Some("vend_hold_required"),
                        policy_generation: policy.generation,
                        peer: trail.peer.clone(),
                    };
                    let _ = app.audit.try_write_vend_git(&deny_rec);
                    return json_error(
                        StatusCode::LOCKED,
                        "hold_required",
                        "vend_hold_required",
                        "git credential vend requires manual approval under current tier policy",
                    );
                }
            }
        }
    };

    // 6. Fail-closed pre-flight audit BEFORE calling GitHub to mint any token.
    let preflight = VendGitRec {
        event: "vend_git",
        request_id,
        identity: identity.to_string(),
        repo: canonical_repo.clone(),
        permissions: perm.audit_str(),
        expires_at: None,
        tier: tier_str,
        decision: decision_label,
        code: None,
        policy_generation: policy.generation,
        peer: trail.peer.clone(),
    };
    if let Some(durable) = &app.durable {
        let rec = match Record::from_vend_git(&preflight) {
            Ok(r) => r,
            Err(_) => return refuse(app, &trail, Code::AuditUnavailable),
        };
        if durable.append_gating(rec).await.is_err() {
            return refuse(app, &trail, Code::AuditUnavailable);
        }
    } else if app.audit.try_write_vend_git(&preflight).is_err() {
        return refuse(app, &trail, Code::AuditUnavailable);
    }

    // 7. Mint single-repo, contents-only installation token from GitHub.
    let minted = match provider.mint_for_vend(&org, &repo_name, perm).await {
        Ok(m) => m,
        Err(e) => {
            eprintln!("auth-proxy: vend_git mint failed for {canonical_repo}: {e}");
            return refuse(app, &trail, Code::BrokerUnavailable);
        }
    };

    let resp_json = serde_json::json!({
        "username": "x-access-token",
        "password": minted.token.as_str(),
        "expires_at": minted.expires_at,
        "repo": canonical_repo,
        "permissions": {
            "contents": perm.level(),
        }
    })
    .to_string();

    let mut resp = Response::new(Body::from(resp_json));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp.headers_mut()
        .insert(DECISION_HEADER, HeaderValue::from_static(decision_label));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_sink::AuditSink;
    use crate::github_app::{test_helpers::generate_test_rsa_pem, AppTokenProvider};
    use crate::passthrough;
    use crate::test_support;
    use ap_broker::registry::sha256_hex;
    use ap_core::config::load;
    use axum::routing::post;
    use axum::{Json, Router};
    use http::{HeaderMap, Request};
    use http_body_util::BodyExt as _;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    #[derive(Clone, Default)]
    struct MemSink(Arc<Mutex<Vec<u8>>>);

    impl Write for MemSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MemSink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    struct FailingSink;
    impl Write for FailingSink {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("disk full"))
        }
    }

    struct MockMintServer {
        base_url: String,
        mint_calls: Arc<AtomicUsize>,
        last_mint_body: Arc<Mutex<Option<serde_json::Value>>>,
    }

    async fn start_mock_mint() -> MockMintServer {
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let last_mint_body: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let mc = Arc::clone(&mint_calls);
        let lmb = Arc::clone(&last_mint_body);

        let router = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |Json(body): Json<serde_json::Value>| {
                let mc = Arc::clone(&mc);
                let lmb = Arc::clone(&lmb);
                async move {
                    let n = mc.fetch_add(1, Ordering::SeqCst) + 1;
                    *lmb.lock().unwrap() = Some(body.clone());
                    let prefix = if body.get("permissions").is_some() {
                        "ghs_vended_secret"
                    } else {
                        "ghs_proxied_secret"
                    };
                    Json(serde_json::json!({
                        "token": format!("{prefix}_{n}"),
                        "expires_at": "2099-01-01T00:00:00Z"
                    }))
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        MockMintServer {
            base_url: format!("http://{addr}"),
            mint_calls,
            last_mint_body,
        }
    }

    fn build_test_app(
        mock: &MockMintServer,
        upstream_host: &str,
        upstream_port: u16,
        client: reqwest::Client,
        extra_toml: &str,
        audit: AuditSink,
    ) -> (Arc<PtApp>, String, String, test_support::Scratch) {
        let write_key = test_support::caller_key();
        let read_key = test_support::caller_key();
        let write_hash = sha256_hex(&write_key);
        let read_hash = sha256_hex(&read_key);
        let toml = format!(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.test"
[github_app]
app_id = 6439765
installation_id = 198724496
private_key_file = "/etc/oab-sentinel/github-app-key.pem"
api_base_url = "{base_url}"
[[identity]]
name = "agy"
caller_key_sha256 = "{write_hash}"
[[identity]]
name = "reader"
caller_key_sha256 = "{read_hash}"
[[route]]
name = "github"
host = "{upstream_host}"
port = {upstream_port}
mode = "passthrough"
upstream_auth = "github_app"
{extra_toml}
"#,
            base_url = mock.base_url,
        );
        let cfg = load(&toml).expect("test policy should load");
        let gh_cfg = cfg.github_app.clone().unwrap();
        let scratch = test_support::Scratch::new("vend-test");
        let policy_path = scratch.path().join("policy.toml");
        std::fs::write(&policy_path, &toml).unwrap();
        let app = PtApp::new(policy_path, cfg, &toml, audit, client);
        let pem = generate_test_rsa_pem();
        let provider = Arc::new(
            AppTokenProvider::from_pem_bytes(gh_cfg, &pem, reqwest::Client::new()).unwrap(),
        );
        app.set_github_app_provider(provider, 1);
        (app, write_key, read_key, scratch)
    }

    async fn send_vend(
        app: &Arc<PtApp>,
        caller_key: Option<&str>,
        body: &str,
    ) -> (StatusCode, HeaderMap, String) {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(VEND_GIT_PATH)
            .header(header::HOST, "gate.test")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(k) = caller_key {
            builder = builder.header("x-ap-caller-key", k);
        }
        let req = builder.body(Body::from(body.to_string())).unwrap();
        let resp = passthrough::handle(Arc::clone(app), req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn vend_allow_writes_preflight_audit_without_token_and_mints_scoped_token() {
        let mock = start_mock_mint().await;
        let sink = MemSink::default();
        let (app, write_key, read_key, _s) = build_test_app(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST", "GET"]
path_patterns = ["/vend/git/repos/openabdev/openab-sentinel"]
[[grant]]
identity = "reader"
route = "github"
methods = ["GET"]
path_patterns = ["/vend/git/repos/openabdev/openab-sentinel"]
"#,
            AuditSink::new(Box::new(sink.clone())),
        );

        // 1. Missing caller key is rejected.
        let (st, _, _) = send_vend(&app, None, r#"{"repo":"openabdev/openab-sentinel"}"#).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);

        // 2. Write caller succeeds with contents:write single-repo token.
        let (st, hdrs, body) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        assert_eq!(hdrs.get(header::CACHE_CONTROL).unwrap(), "no-store");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["username"], "x-access-token");
        let tok = parsed["password"].as_str().unwrap();
        assert!(tok.starts_with("ghs_vended_secret_"));
        assert_eq!(parsed["permissions"]["contents"], "write");
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);

        // Upstream mint request strictly requested single repo + contents:write only.
        let mint_body = mock.last_mint_body.lock().unwrap().clone().unwrap();
        assert_eq!(
            mint_body["repositories"],
            serde_json::json!(["openab-sentinel"])
        );
        assert_eq!(
            mint_body["permissions"],
            serde_json::json!({"contents": "write"})
        );

        // Audit log recorded vend_git event and NEVER leaked the token value.
        let audit_text = sink.text();
        assert!(audit_text.contains(r#""event":"vend_git""#));
        assert!(audit_text.contains(r#""identity":"agy""#));
        assert!(audit_text.contains(r#""repo":"openabdev/openab-sentinel""#));
        assert!(audit_text.contains(r#""permissions":"contents:write""#));
        assert!(!audit_text.contains(tok), "token leaked into audit log!");

        // 3. Read-only caller can vend read, NOT write.
        let (st, _, _) = send_vend(
            &app,
            Some(&read_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::LOCKED);
        // Omitting `permission` defaults to `read` (least privilege; `write` must be explicit).
        let (st, _, body) = send_vend(
            &app,
            Some(&read_key),
            r#"{"repo":"openabdev/openab-sentinel"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["permissions"]["contents"], "read");

        // 4. Disallowed repo and path-traversal inputs are rejected without hitting GitHub.
        let calls_before = mock.mint_calls.load(Ordering::SeqCst);
        let (st, _, _) =
            send_vend(&app, Some(&write_key), r#"{"repo":"openabdev/other-repo"}"#).await;
        assert_eq!(st, StatusCode::LOCKED);
        let (st, _, _) =
            send_vend(&app, Some(&write_key), r#"{"repo":"openabdev/../secret"}"#).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        let (st, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel.git"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), calls_before);
    }

    #[tokio::test]
    async fn vend_hold_honors_autopilot_and_red_tier_override() {
        let mock = start_mock_mint().await;
        let sink = MemSink::default();
        let (app, write_key, _, _s) = build_test_app(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            r#"
[autopilot]
max_tier = "green"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/vend/git/repos/openabdev/*"]
decision = "hold"
autopilot_tiers = ["green"]
"#,
            AuditSink::new(Box::new(sink.clone())),
        );

        // Under default green tier + autopilot green, vend succeeds with decision=autopilot.
        let (st, hdrs, body) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        assert_eq!(hdrs.get(DECISION_HEADER).unwrap(), "autopilot");
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);

        // With [tier_overrides] git_vend = "red", autopilot MUST NOT approve (fail-closed).
        let mock2 = start_mock_mint().await;
        let sink2 = MemSink::default();
        let (app_red, write_key2, _, _s2) = build_test_app(
            &mock2,
            "api.github.com",
            443,
            reqwest::Client::new(),
            r#"
[autopilot]
max_tier = "green"
[tier_overrides]
git_vend = "red"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/vend/git/repos/openabdev/*"]
decision = "hold"
autopilot_tiers = ["green"]
"#,
            AuditSink::new(Box::new(sink2.clone())),
        );
        let (st, _, _) = send_vend(
            &app_red,
            Some(&write_key2),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::LOCKED);
        assert_eq!(mock2.mint_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn vend_fails_closed_when_preflight_audit_fails() {
        let mock = start_mock_mint().await;
        let (app, write_key, _, _s) = build_test_app(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/vend/git/repos/openabdev/*"]
"#,
            AuditSink::new(Box::new(FailingSink)),
        );

        let (st, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            mock.mint_calls.load(Ordering::SeqCst),
            0,
            "must NEVER mint a token when pre-flight audit fails"
        );
    }

    #[tokio::test]
    async fn proxied_github_app_route_strips_surrogate_and_injects_scoped_token() {
        let mock = start_mock_mint().await;
        let up = test_support::start_upstream().await;
        let client = test_support::client_for(&up);
        let sink = MemSink::default();
        let (app, write_key, _, _s) = build_test_app(
            &mock,
            test_support::HOST,
            up.addr.port(),
            client,
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["GET"]
paths = ["/"]
"#,
            AuditSink::new(Box::new(sink)),
        );

        // 1. Request to /github/repos/openabdev/openab-sentinel/issues with surrogate Authorization
        //    strips surrogate and injects minted installation token.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/github/repos/openabdev/openab-sentinel/issues")
            .header(header::HOST, "gate.test")
            .header("x-ap-caller-key", &write_key)
            .header(
                header::AUTHORIZATION,
                "Bearer oab_surrogate_never_send_upstream",
            )
            .body(Body::empty())
            .unwrap();
        let resp = passthrough::handle(Arc::clone(&app), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let echoed: Vec<(String, String)> = serde_json::from_slice(&body).unwrap();
        let auth_vals: Vec<&str> = echoed
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            auth_vals.len(),
            1,
            "expected exactly one Authorization header"
        );
        assert!(
            auth_vals[0].starts_with("Bearer ghs_proxied_secret_"),
            "unexpected upstream auth: {}",
            auth_vals[0]
        );
        assert!(!auth_vals[0].contains("oab_surrogate"));

        // 2. Non-repo-scoped path (/github/user) fails closed with 403 and does not mint.
        let calls_before = mock.mint_calls.load(Ordering::SeqCst);
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/github/user")
            .header(header::HOST, "gate.test")
            .header("x-ap-caller-key", &write_key)
            .body(Body::empty())
            .unwrap();
        let resp2 = passthrough::handle(Arc::clone(&app), req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::LOCKED);
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), calls_before);
    }
    #[tokio::test]
    async fn vend_rejects_authorization_sha256_keyless_caller() {
        let mock = start_mock_mint().await;
        let sink = MemSink::default();
        let auth_header_val = "Bearer ghp_keyless_auth_sha256_test_token";
        let auth_sha = sha256_hex(auth_header_val);
        let (app, _, _, _s) = build_test_app(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            &format!(
                r#"
[[identity]]
name = "keyless-auth"
authorization_sha256 = "{auth_sha}"
[[grant]]
identity = "keyless-auth"
route = "github"
methods = ["GET", "POST"]
path_patterns = ["/vend/git/repos/openabdev/*"]
"#
            ),
            AuditSink::new(Box::new(sink)),
        );

        let req = Request::builder()
            .method(Method::POST)
            .uri(VEND_GIT_PATH)
            .header(header::HOST, "gate.test")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, auth_header_val)
            .body(Body::from(
                r#"{"repo":"openabdev/openab-sentinel","permission":"read"}"#,
            ))
            .unwrap();
        let resp = passthrough::handle(Arc::clone(&app), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            mock.mint_calls.load(Ordering::SeqCst),
            0,
            "keyless authorization_sha256 caller must never mint a vend token"
        );
    }

    #[tokio::test]
    async fn vend_fails_closed_when_durable_sink_append_fails() {
        use crate::durable::fault::MemFs;
        use crate::durable::{DurableSink, Params};

        let mock = start_mock_mint().await;
        let fs = MemFs::new();
        let params = Params::from_config(&ap_core::config::Audit {
            mode: ap_core::config::AuditMode::FailClosed,
            sink: ap_core::config::AuditSinkKind::File,
            dir: Some("/tmp".into()),
            fsync: Some(ap_core::config::AuditFsync::PerRecord),
            write_timeout_ms: 200,
            retry_ms: 20,
            channel_capacity: 16,
            max_record_bytes: 4096,
            max_total_bytes: 1_048_576,
            shutdown_grace_ms: 200,
        });
        let durable = DurableSink::start(Box::new(fs.clone()), params, Arc::new(|_| {})).unwrap();
        // Inject persistent write failure on the durable audit backend.
        fs.fail_writes_forever(libc::ENOSPC);

        let (mut app, write_key, _, _s) = build_test_app(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/vend/git/repos/openabdev/*"]
"#,
            AuditSink::new(Box::new(MemSink::default())),
        );
        PtApp::set_durable(&mut app, Arc::clone(&durable));

        let (st, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            mock.mint_calls.load(Ordering::SeqCst),
            0,
            "must NEVER mint a token when durable audit append fails"
        );
        let _ = durable.shutdown().await;
    }
}
