//! Audited git credential token vending endpoint (`POST /api/v1/vend/git`, `#476`).
//!
//! Exchanges an authenticated caller key (`X-Ap-Caller-Key` or `/ap/<key>/`) for a short-lived
//! (<=1h), single-repo, `contents`-only GitHub App installation token after:
//! 1. Strict `<org>/<repo>` grammar validation (no path traversal, percent-encoding, or multi-repo).
//! 2. Policy evaluation through the shared `Snapshot::evaluate_verdict_with_hold_grant` + 3-layer
//!    tier pipeline (`git_vend` category) + Autopilot evaluator.
//! 3. Fail-closed pre-flight audit (`VendGitRec`) written and fsynced BEFORE calling GitHub.
//! 4. Post-mint outcome audit (`VendGitOutcomeRec`) correlated by `request_id` recording actual
//!    `expires_at`, `outcome` (`"minted"` | `"cache_hit"` | `"failed"`), and `source`
//!    (`"mint"` | `"cache"`). Token values are NEVER written to audit logs.

use std::sync::Arc;
use std::time::Duration;

use ap_core::audit::{AutopilotDecisionRec, TierDecisionRec, VendGitOutcomeRec, VendGitRec};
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

fn random_vend_id() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b)?;
    let mut s = String::with_capacity(5 + 16);
    s.push_str("vend-");
    for x in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
    }
    Ok(s)
}

fn emit_vend_outcome(app: &Arc<PtApp>, rec: &VendGitOutcomeRec) {
    if let Some(durable) = &app.durable {
        if let Ok(drec) = Record::from_vend_git_outcome(rec) {
            durable.append_non_waiting(drec);
        }
    }
    app.audit.write_vend_git_outcome(rec);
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
    let Ok(request_id) = random_vend_id() else {
        return refuse(app, &trail, Code::BrokerUnavailable);
    };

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
        request_id: request_id.clone(),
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

    // 7. Mint single-repo, contents-only installation token from GitHub and emit post-mint
    //    outcome audit correlated by `request_id` (NEVER logging any token value).
    let outcome = match provider.mint_for_vend(&org, &repo_name, perm).await {
        Ok(m) => m,
        Err(e) => {
            emit_vend_outcome(
                app,
                &VendGitOutcomeRec {
                    event: "vend_git_outcome",
                    request_id,
                    identity: identity.to_string(),
                    repo: canonical_repo.clone(),
                    permissions: perm.audit_str(),
                    outcome: "failed",
                    source: "mint",
                    expires_at: None,
                    error_code: Some(e.code_str()),
                    policy_generation: policy.generation,
                    peer: trail.peer.clone(),
                },
            );
            eprintln!("auth-proxy: vend_git mint failed for {canonical_repo}: {e}");
            return refuse(app, &trail, Code::BrokerUnavailable);
        }
    };

    emit_vend_outcome(
        app,
        &VendGitOutcomeRec {
            event: "vend_git_outcome",
            request_id,
            identity: identity.to_string(),
            repo: canonical_repo.clone(),
            permissions: perm.audit_str(),
            outcome: if outcome.from_cache {
                "cache_hit"
            } else {
                "minted"
            },
            source: if outcome.from_cache { "cache" } else { "mint" },
            expires_at: Some(outcome.minted.expires_at.clone()),
            error_code: None,
            policy_generation: policy.generation,
            peer: trail.peer.clone(),
        },
    );

    let resp_json = serde_json::json!({
        "username": "x-access-token",
        "password": outcome.minted.token.as_str(),
        "expires_at": outcome.minted.expires_at,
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
    use crate::github_app::{
        format_rfc3339_utc, test_helpers::generate_test_rsa_pem, unix_now_secs, AppTokenProvider,
    };
    use crate::passthrough;
    use crate::test_support;
    use ap_broker::registry::sha256_hex;
    use ap_core::config::load;
    use axum::routing::post;
    use axum::{Json, Router};
    use http::{HeaderMap, Request};
    use http_body_util::BodyExt as _;
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

        fn json_lines(&self) -> Vec<serde_json::Value> {
            self.text()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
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
        fail_500: Arc<AtomicBool>,
    }

    async fn start_mock_mint() -> MockMintServer {
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let last_mint_body: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let fail_500 = Arc::new(AtomicBool::new(false));
        let mc = Arc::clone(&mint_calls);
        let lmb = Arc::clone(&last_mint_body);
        let f500 = Arc::clone(&fail_500);

        let router = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |Json(body): Json<serde_json::Value>| {
                let mc = Arc::clone(&mc);
                let lmb = Arc::clone(&lmb);
                let f500 = Arc::clone(&f500);
                async move {
                    let n = mc.fetch_add(1, Ordering::SeqCst) + 1;
                    *lmb.lock().unwrap() = Some(body.clone());
                    if f500.load(Ordering::SeqCst) {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({"message": "boom"})),
                        );
                    }
                    let perms = body
                        .get("permissions")
                        .cloned()
                        .expect("permissions MUST always be sent");
                    let repo = body["repositories"][0].as_str().unwrap().to_string();
                    let is_vend = perms
                        .as_object()
                        .is_some_and(|m| m.len() == 1 && m.contains_key("contents"));
                    let prefix = if is_vend {
                        "ghs_vended_secret"
                    } else {
                        "ghs_proxied_secret"
                    };
                    let exp = format_rfc3339_utc(unix_now_secs() + 3600);
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "token": format!("{prefix}_{n}"),
                            "expires_at": exp,
                            "repository_selection": "selected",
                            "repositories": [{"name": repo}],
                            "permissions": perms
                        })),
                    )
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
            fail_500,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_test_app_with_key_path(
        mock: &MockMintServer,
        upstream_host: &str,
        upstream_port: u16,
        client: reqwest::Client,
        key_file_path: &str,
        inject_provider: bool,
        extra_route_toml: &str,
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
private_key_file = "{key_file_path}"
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
{extra_route_toml}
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
        if inject_provider {
            let pem = generate_test_rsa_pem();
            let provider = Arc::new(
                AppTokenProvider::from_pem_bytes(gh_cfg, &pem, reqwest::Client::new()).unwrap(),
            );
            app.set_github_app_provider(provider, 1);
        }
        (app, write_key, read_key, scratch)
    }

    fn build_test_app(
        mock: &MockMintServer,
        upstream_host: &str,
        upstream_port: u16,
        client: reqwest::Client,
        extra_toml: &str,
        audit: AuditSink,
    ) -> (Arc<PtApp>, String, String, test_support::Scratch) {
        build_test_app_with_key_path(
            mock,
            upstream_host,
            upstream_port,
            client,
            "/etc/oab-sentinel/github-app-key.pem",
            true,
            "",
            extra_toml,
            audit,
        )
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
    async fn vend_allow_writes_preflight_and_outcome_audit_without_token_and_mints_scoped_token() {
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

        // 2. Write caller succeeds with contents:write single-repo token (fresh mint).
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
        let exp = parsed["expires_at"].as_str().unwrap();
        assert!(tok.starts_with("ghs_vended_secret_"));
        assert_eq!(parsed["permissions"]["contents"], "write");
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);

        // Second identical write vend hits cache and records `outcome=cache_hit`, `source=cache`.
        let (st2, _, body2) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st2, StatusCode::OK, "body2={body2}");
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);

        // Verify correlated preflight + outcome audit records and zero token leakage.
        let lines = sink.json_lines();
        let outcomes: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|v| v["event"] == "vend_git_outcome")
            .collect();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0]["outcome"], "minted");
        assert_eq!(outcomes[0]["source"], "mint");
        assert_eq!(outcomes[0]["expires_at"], exp);
        assert_eq!(outcomes[1]["outcome"], "cache_hit");
        assert_eq!(outcomes[1]["source"], "cache");
        assert_eq!(outcomes[1]["expires_at"], exp);

        let preflights: Vec<&serde_json::Value> =
            lines.iter().filter(|v| v["event"] == "vend_git").collect();
        assert_eq!(preflights.len(), 2);
        assert_eq!(preflights[0]["request_id"], outcomes[0]["request_id"]);
        assert_eq!(preflights[1]["request_id"], outcomes[1]["request_id"]);
        assert!(!sink.text().contains(tok), "token leaked into audit log!");

        // 3. Read-only caller can vend read (default when omitted), NOT write.
        let (st, _, _) = send_vend(
            &app,
            Some(&read_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::LOCKED);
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
    async fn vend_mint_failure_emits_correlated_failed_outcome_audit() {
        let mock = start_mock_mint().await;
        mock.fail_500.store(true, Ordering::SeqCst);
        let sink = MemSink::default();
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
            AuditSink::new(Box::new(sink.clone())),
        );

        let (st, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);

        let lines = sink.json_lines();
        let pre = lines.iter().find(|v| v["event"] == "vend_git").unwrap();
        let out = lines
            .iter()
            .find(|v| v["event"] == "vend_git_outcome")
            .unwrap();
        assert_eq!(pre["request_id"], out["request_id"]);
        assert_eq!(out["outcome"], "failed");
        assert_eq!(out["source"], "mint");
        assert_eq!(out["error_code"], "mint_http_status");
        assert!(out.get("expires_at").is_none());
    }

    #[tokio::test]
    async fn vend_hold_honors_default_orange_and_tier_overrides() {
        // 1. Default (NO [tier_overrides]): git_vend evaluates to Orange (owner decision 2026-12-28)
        //    and enters manual hold (NOT Green auto-allow, NOT Red).
        let mock_default = start_mock_mint().await;
        let sink_default = MemSink::default();
        let (app_default, write_key_default, _, _s_default) = build_test_app(
            &mock_default,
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
            AuditSink::new(Box::new(sink_default.clone())),
        );
        let (st_def, hdrs_def, _) = send_vend(
            &app_default,
            Some(&write_key_default),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st_def, StatusCode::LOCKED);
        assert_eq!(hdrs_def.get(DECISION_HEADER).unwrap(), "hold_required");
        assert_eq!(mock_default.mint_calls.load(Ordering::SeqCst), 0);
        let default_lines = sink_default.json_lines();
        let tier_rec = default_lines
            .iter()
            .find(|v| v["event"] == "tier_decision")
            .expect("tier_decision audit line expected");
        assert_eq!(tier_rec["category"], "git_vend");
        assert_eq!(tier_rec["override_tier"], "orange");
        assert_eq!(tier_rec["final_tier"], "orange");

        // 2. Explicit [tier_overrides] git_vend = "green" + autopilot max_tier = "green":
        //    auto-approves and mints.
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
[tier_overrides]
git_vend = "green"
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

        let (st, hdrs, body) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"write"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "body={body}");
        assert_eq!(hdrs.get(DECISION_HEADER).unwrap(), "autopilot");
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);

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
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);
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
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);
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
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);
        let _ = durable.shutdown().await;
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
        assert_eq!(auth_vals.len(), 1);
        assert!(auth_vals[0].starts_with("Bearer ghs_proxied_secret_"));
        assert!(!auth_vals[0].contains("oab_surrogate"));

        // Verify explicit minimal permissions were sent (`issues: read` + `pull_requests: read`
        // for shared REST `/issues` endpoints that also serve Pull Requests).
        let mint_body = mock.last_mint_body.lock().unwrap().clone().unwrap();
        assert_eq!(
            mint_body["permissions"],
            serde_json::json!({"issues": "read", "pull_requests": "read"})
        );

        // Non-repo-scoped path fails closed with 423 and does not mint.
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

    #[cfg(unix)]
    #[tokio::test]
    async fn provider_init_failure_does_not_pin_generation_and_recovers_after_key_fix() {
        use std::os::unix::fs::PermissionsExt as _;

        let mock = start_mock_mint().await;
        let sink = MemSink::default();
        let key_scratch = test_support::Scratch::new("gh-app-recover");
        let key_path = key_scratch.path().join("app.pem");
        std::fs::write(&key_path, generate_test_rsa_pem()).unwrap();
        // Start with disallowed 0644 permissions -> provider init fails.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let (app, write_key, _, _s) = build_test_app_with_key_path(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            &key_path.to_string_lossy(),
            false,
            "",
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["GET"]
path_patterns = ["/vend/git/repos/openabdev/*"]
"#,
            AuditSink::new(Box::new(sink.clone())),
        );

        // First request fails closed with 503 and logs `github_app_init_failed`.
        let (st1, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"read"}"#,
        )
        .await;
        assert_eq!(st1, StatusCode::SERVICE_UNAVAILABLE);
        assert!(sink.text().contains("github_app_init_failed"));
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);

        // Fix permissions to 0600 WITHOUT reloading policy.toml -> next request recovers!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (st2, _, body2) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"read"}"#,
        )
        .await;
        assert_eq!(
            st2,
            StatusCode::OK,
            "expected recovery after key fix, got {body2}"
        );
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn negative_proxied_mint_5xx_never_forwards_or_leaks_surrogate() {
        let mock = start_mock_mint().await;
        mock.fail_500.store(true, Ordering::SeqCst);
        let up = test_support::start_upstream().await;
        let client = test_support::client_for(&up);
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
            AuditSink::new(Box::new(MemSink::default())),
        );

        let req = Request::builder()
            .method(Method::GET)
            .uri("/github/repos/openabdev/openab-sentinel/issues")
            .header(header::HOST, "gate.test")
            .header("x-ap-caller-key", &write_key)
            .header(header::AUTHORIZATION, "Bearer oab_surrogate_must_not_leak")
            .body(Body::empty())
            .unwrap();
        let resp = passthrough::handle(Arc::clone(&app), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            up.hits.load(Ordering::SeqCst),
            0,
            "upstream must NEVER be called when mint fails with 5xx"
        );
    }

    #[tokio::test]
    async fn negative_missing_provider_returns_503_with_zero_upstream_calls_for_vend_and_proxy() {
        let mock = start_mock_mint().await;
        let up = test_support::start_upstream().await;
        let client = test_support::client_for(&up);
        let (app, write_key, _, _s) = build_test_app_with_key_path(
            &mock,
            test_support::HOST,
            up.addr.port(),
            client,
            "/nonexistent/path/to/github-app-key.pem",
            false,
            "",
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["GET", "POST"]
paths = ["/"]
"#,
            AuditSink::new(Box::new(MemSink::default())),
        );

        // 1. Vend returns 503 with zero mint/upstream calls.
        let (st_vend, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"read"}"#,
        )
        .await;
        assert_eq!(st_vend, StatusCode::SERVICE_UNAVAILABLE);

        // 2. Proxied route returns 503 with zero upstream calls.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/github/repos/openabdev/openab-sentinel/issues")
            .header(header::HOST, "gate.test")
            .header("x-ap-caller-key", &write_key)
            .body(Body::empty())
            .unwrap();
        let resp = passthrough::handle(Arc::clone(&app), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(up.hits.load(Ordering::SeqCst), 0);
        assert_eq!(mock.mint_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn negative_blocking_and_async_hold_paths_never_forward_on_mint_failure() {
        // (1) Blocking hold path on mint failure -> 503 and up.hits == 0.
        let mock1 = start_mock_mint().await;
        mock1.fail_500.store(true, Ordering::SeqCst);
        let up1 = test_support::start_upstream().await;
        let (app1, write_key1, _, _s1) = build_test_app_with_key_path(
            &mock1,
            test_support::HOST,
            up1.addr.port(),
            test_support::client_for(&up1),
            "/etc/oab-sentinel/github-app-key.pem",
            true,
            "",
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/openabdev/*/issues"]
decision = "hold"
"#,
            AuditSink::new(Box::new(MemSink::default())),
        );

        let app1_req = Arc::clone(&app1);
        let key1 = write_key1.clone();
        let blocking_task = tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/github/repos/openabdev/openab-sentinel/issues")
                .header(header::HOST, "gate.test")
                .header("x-ap-caller-key", &key1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"title":"hi"}"#))
                .unwrap();
            passthrough::handle(app1_req, req).await.unwrap()
        });

        // Wait for hold entry to appear, then approve it.
        let held_id = loop {
            let list = app1.hold.list();
            if let Some(item) = list.first() {
                break item.id.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let _ = app1.hold.approve(&held_id, "owner").await;
        let resp = blocking_task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            up1.hits.load(Ordering::SeqCst),
            0,
            "blocking hold must NEVER forward to upstream when mint fails"
        );

        // (2) Async hold path on mint failure -> poll transitions to send_failed and up.hits == 0.
        let mock2 = start_mock_mint().await;
        mock2.fail_500.store(true, Ordering::SeqCst);
        let up2 = test_support::start_upstream().await;
        let (app2, write_key2, _, _s2) = build_test_app_with_key_path(
            &mock2,
            test_support::HOST,
            up2.addr.port(),
            test_support::client_for(&up2),
            "/etc/oab-sentinel/github-app-key.pem",
            true,
            "hold_mode = \"async\"\nasync_hold_secs = 30",
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/openabdev/*/issues"]
decision = "hold"
"#,
            AuditSink::new(Box::new(MemSink::default())),
        );

        let req = Request::builder()
            .method(Method::POST)
            .uri("/github/repos/openabdev/openab-sentinel/issues")
            .header(header::HOST, "gate.test")
            .header("x-ap-caller-key", &write_key2)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"title":"hi async"}"#))
            .unwrap();
        let resp = passthrough::handle(Arc::clone(&app2), req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let accepted: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let req_id = accepted["request_id"].as_str().unwrap().to_string();
        let poll_path = format!("/poll/{}", accepted["poll_token"].as_str().unwrap());

        let _ = app2.hold.approve(&req_id, "owner").await;

        // Poll until final status arrives.
        let mut final_status = String::new();
        for _ in 0..50 {
            let preq = Request::builder()
                .method(Method::GET)
                .uri(&poll_path)
                .header(header::HOST, "gate.test")
                .body(Body::empty())
                .unwrap();
            let presp = passthrough::handle(Arc::clone(&app2), preq).await.unwrap();
            let pbody = presp.into_body().collect().await.unwrap().to_bytes();
            let pv: serde_json::Value = serde_json::from_slice(&pbody).unwrap();
            let st = pv["status"].as_str().unwrap_or("").to_string();
            if st != "pending" {
                final_status = st;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(final_status, "send_failed");
        assert_eq!(
            up2.hits.load(Ordering::SeqCst),
            0,
            "async hold must NEVER forward to upstream when mint fails"
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn sync_github_app_concurrent_interleaved_init_never_clobbers_pinned_provider() {
        use std::os::unix::fs::PermissionsExt as _;

        let mock = start_mock_mint().await;
        let key_scratch = test_support::Scratch::new("gh-app-race");
        let key_path = key_scratch.path().join("app.pem");
        std::fs::write(&key_path, generate_test_rsa_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (app, write_key, _, _s) = build_test_app_with_key_path(
            &mock,
            "api.github.com",
            443,
            reqwest::Client::new(),
            &key_path.to_string_lossy(),
            false,
            "",
            r#"
[[grant]]
identity = "agy"
route = "github"
methods = ["GET"]
path_patterns = ["/vend/git/repos/openabdev/*"]
"#,
            AuditSink::new(Box::new(MemSink::default())),
        );

        let loaded = app.policy.current().expect("policy loaded");

        // Deterministic interleaving via two barriers:
        // 1. Thread A passes the fast-path generation check (0 != 1) and pauses INSIDE the loader.
        // 2. Thread B runs a succeeding init, acquires the write lock, and pins gen 1.
        // 3. Thread A resumes, returns Err, acquires the write lock, and MUST hit the write-lock
        //    `generation >= loaded.generation` re-check without clobbering Thread B's provider.
        //    (Removing the write-lock re-check would cause Thread A to set `*guard = None` here.)
        let entered_loader = Arc::new(std::sync::Barrier::new(2));
        let release_stale = Arc::new(std::sync::Barrier::new(2));

        let app_a = Arc::clone(&app);
        let loaded_a = loaded.clone();
        let entered_a = Arc::clone(&entered_loader);
        let release_a = Arc::clone(&release_stale);
        let thread_a = std::thread::spawn(move || {
            app_a.sync_github_app_with_loader(&loaded_a, |_cfg| {
                entered_a.wait();
                release_a.wait();
                Err(crate::github_app::AppTokenError::KeyFileRead(
                    "simulated slow failing init".into(),
                ))
            });
        });

        // Wait until Thread A has passed the fast-path check and is paused inside the loader.
        entered_loader.wait();

        // Thread B succeeds and pins the provider for `loaded.generation`.
        assert!(
            app.github_app_provider(&loaded).is_some(),
            "Thread B should initialize and pin provider"
        );

        // Release Thread A to return Err and attempt to acquire the write lock.
        release_stale.wait();
        thread_a.join().expect("thread A panicked");

        // The pinned provider MUST still be present (not clobbered to None by Thread A).
        assert!(
            app.github_app_provider(&loaded).is_some(),
            "slow failing Thread A must never clobber Thread B's pinned provider"
        );

        // Verify a real vend request still succeeds using the pinned provider.
        let (st, _, _) = send_vend(
            &app,
            Some(&write_key),
            r#"{"repo":"openabdev/openab-sentinel","permission":"read"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
}
