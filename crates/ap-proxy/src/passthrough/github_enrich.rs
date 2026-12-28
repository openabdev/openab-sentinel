//! Shared GitHub REST/GraphQL enrichment for dry-run `would_hold` audit records and Phase 3
//! informed approval cards.
//!
//! Security invariant (F4 Option A): enrichment requests use ONLY the proxy-owned read-only
//! credential configured on the route (`enrichment_token_file`). Caller `Authorization` headers
//! are NEVER used or forwarded for enrichment.
//!
//! Narrow exception (acting identity lookup, `#204`): `resolve_github_login` performs ONLY a
//! read-only `GET /user` using the actual outbound `Authorization` credential so the gate card
//! accurately identifies who will execute the held write. It is NEVER used for other enrichment
//! endpoints (PR/issue/repo lookups), is bounded by `ENRICH_TIMEOUT` and `MAX_ENRICHMENT_BODY_BYTES`,
//! caches results strictly by `sha256(token)`, and fails closed to unknown (`None`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use ap_core::config::Route;
use ap_core::github::{
    classify_card_base, format_body_excerpt, format_diff_stat, CiState, GitHubCard,
};
use http::header;

use super::PtApp;
use crate::forward;

const ENRICH_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_CHECK_RUN_PAGES: usize = 10;

/// Maximum number of concurrent background dry-run enrichment lookups.
pub(crate) const MAX_CONCURRENT_ENRICHMENTS: usize = 4;

/// Maximum upstream response body size read for any single enrichment call (1 MiB).
pub(crate) const MAX_ENRICHMENT_BODY_BYTES: usize = 1024 * 1024;

/// Removes an in-flight enrichment key on drop (normal completion, timeout, cancellation, or panic).
pub(super) struct InflightGuard {
    inflight: Arc<Mutex<HashSet<(String, String)>>>,
    key: (String, String),
}

impl InflightGuard {
    pub(super) fn new(
        inflight: Arc<Mutex<HashSet<(String, String)>>>,
        key: (String, String),
    ) -> Self {
        Self { inflight, key }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inflight.lock() {
            set.remove(&self.key);
        }
    }
}

/// Read an upstream enrichment response body up to `max_bytes`. Returns `None` if reading
/// fails or the body exceeds `max_bytes`.
async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return None;
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Build a GitHub enrichment request with standard headers and the proxy-owned credential.
fn enrichment_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    enrichment_auth: &http::HeaderValue,
) -> reqwest::RequestBuilder {
    client
        .request(method, url)
        .header(header::AUTHORIZATION, enrichment_auth.clone())
        .header(header::USER_AGENT, "oab-sentinel-enrichment")
        .header(header::ACCEPT, "application/vnd.github+json")
}

/// Validate a single GitHub path segment (`owner` or `repo`) strictly to prevent path traversal
/// or SSRF when constructing upstream enrichment URLs.
fn is_valid_github_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 100
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strictly validate an `owner/repo` pair before interpolating into a GitHub API path.
fn validate_org_repo(org_repo: &str) -> Option<(&str, &str)> {
    let (owner, repo) = org_repo.split_once('/')?;
    if repo.contains('/') {
        return None;
    }
    if is_valid_github_segment(owner) && is_valid_github_segment(repo) {
        Some((owner, repo))
    } else {
        None
    }
}

/// Strictly validate a Git commit SHA / ref token (single ASCII alphanumeric/`-`/`_` segment,
/// bounded length, no path/query/fragment delimiters) before interpolating into commit status /
/// check-runs enrichment URLs.
fn is_valid_git_sha(sha: &str) -> bool {
    !sha.is_empty()
        && sha.len() <= 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Resolve a pagination `Link: rel="next"` URL only if it is relative or matches the configured
/// route upstream's exact origin (scheme, case-insensitive host, and effective port via
/// `port_or_known_default`), preventing `Authorization` leakage to foreign hosts or ports.
fn resolve_next_check_runs_url(route: &Route, raw_next: &str) -> Option<String> {
    if raw_next.starts_with('/') {
        return Some(forward::upstream_url(route, raw_next));
    }
    let base_url = reqwest::Url::parse(&forward::upstream_url(route, "")).ok()?;
    let next_url = reqwest::Url::parse(raw_next).ok()?;
    if next_url.scheme().eq_ignore_ascii_case(base_url.scheme())
        && next_url
            .host_str()
            .zip(base_url.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && next_url.port_or_known_default() == base_url.port_or_known_default()
    {
        Some(next_url.to_string())
    } else {
        None
    }
}

/// Enrich a [`GitHubCard`] using only the route's proxy-owned `enrichment_token_file`.
pub(super) async fn enrich_card(
    app: &PtApp,
    route: &Route,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> GitHubCard {
    let mut card = classify_card_base(method, path, body);
    let wants_enrich = matches!(
        card.action_class.as_str(),
        "github.pull_request.merge"
            | "github.pull_request.update"
            | "github.issue.update"
            | "github.graphql.mutation"
            | "github.hold"
    ) && (card.pull_request_id.is_some()
        || (card.org_repo.is_some() && (card.pr_number.is_some() || card.issue_number.is_some())));

    if !wants_enrich {
        return card;
    }

    let Some(enrichment_auth) = app.enrichment_token_for_route(route) else {
        return card;
    };

    card.enrichment_status = "lookup_failed".to_string();

    if let Some(pr_id) = card.pull_request_id.clone() {
        enrich_graphql_node(&app.client, route, &enrichment_auth, &pr_id, &mut card).await;
        return card;
    }

    let Some(org_repo) = card.org_repo.clone() else {
        return card;
    };
    if validate_org_repo(&org_repo).is_none() {
        return card;
    }

    if let Some(issue_num) = card.issue_number {
        enrich_rest_issue(
            &app.client,
            route,
            &enrichment_auth,
            &org_repo,
            issue_num,
            &mut card,
        )
        .await;
        return card;
    }

    if let Some(pr_number) = card.pr_number {
        let include_ci = card.action_class == "github.pull_request.merge";
        enrich_rest_pr(
            &app.client,
            route,
            &enrichment_auth,
            &org_repo,
            pr_number,
            include_ci,
            &mut card,
        )
        .await;
    }

    card
}

/// Fetch repository visibility (`private` boolean) via `GET /repos/{org_repo}` using only
/// the route's proxy-owned `enrichment_token_file`. Returns `None` on missing credential or error.
pub(super) async fn fetch_repo_private(app: &PtApp, route: &Route, org_repo: &str) -> Option<bool> {
    let (owner, repo) = validate_org_repo(org_repo)?;
    let enrichment_auth = app.enrichment_token_for_route(route)?;
    let url = forward::upstream_url(route, &format!("/repos/{owner}/{repo}"));
    let req = enrichment_request(&app.client, reqwest::Method::GET, &url, &enrichment_auth);
    let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = tokio::time::timeout(
        ENRICH_TIMEOUT,
        read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
    )
    .await
    .ok()??;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    json.get("private").and_then(|v| v.as_bool())
}

const GITHUB_LOGIN_CACHE_TTL: Duration = Duration::from_secs(300);

struct CachedGithubLogin {
    login: String,
    cached_at: std::time::Instant,
}

fn github_login_cache() -> &'static Mutex<HashMap<String, CachedGithubLogin>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedGithubLogin>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_cached_login(
    cache: &mut HashMap<String, CachedGithubLogin>,
    key: &str,
    now: std::time::Instant,
    ttl: Duration,
) -> Option<String> {
    if let Some(entry) = cache.get(key) {
        if now.saturating_duration_since(entry.cached_at) < ttl {
            return Some(entry.login.clone());
        }
        cache.remove(key);
    }
    None
}

fn insert_cached_login(
    cache: &mut HashMap<String, CachedGithubLogin>,
    key: String,
    login: String,
    now: std::time::Instant,
) {
    // Bound cache growth defensively.
    if cache.len() >= 256 {
        cache.clear();
    }
    cache.insert(
        key,
        CachedGithubLogin {
            login,
            cached_at: now,
        },
    );
}

fn hash_token_hex(token: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Scope login cache entries by upstream origin (`scheme://host:effective_port`) and
/// `sha256(token)` so presenting the same credential to two GitHub-compatible upstreams can
/// never serve one upstream's login on the other.
fn login_cache_key(url: &str, outbound_auth: &[u8]) -> String {
    let origin = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?.to_ascii_lowercase();
            let port = u.port_or_known_default()?;
            Some(format!(
                "{}://{host}:{port}",
                u.scheme().to_ascii_lowercase()
            ))
        })
        .unwrap_or_else(|| url.to_string());
    format!("{origin}|{}", hash_token_hex(outbound_auth))
}

fn cached_github_login_for_url(url: &str, outbound_auth: &[u8]) -> Option<String> {
    if outbound_auth.is_empty() {
        return None;
    }
    let cache_key = login_cache_key(url, outbound_auth);
    let now = std::time::Instant::now();
    let mut guard = github_login_cache().lock().ok()?;
    get_cached_login(&mut guard, &cache_key, now, GITHUB_LOGIN_CACHE_TTL)
}

/// Look up a previously resolved GitHub login in the in-memory `(origin, sha256(token))` cache
/// without performing any network I/O. Returns `None` on empty token, miss, or expired entry.
pub(super) fn cached_github_login(route: &Route, outbound_auth: &[u8]) -> Option<String> {
    let url = forward::upstream_url(route, "/user");
    cached_github_login_for_url(&url, outbound_auth)
}

/// Resolve the acting GitHub login for the actual outbound `Authorization` credential via
/// `GET /user`. Cached in-memory strictly by `(origin, sha256(token))` with a short TTL (never
/// stores or logs raw tokens). Sanitizes strictly via [`crate::card_display::sanitize_github_login`].
pub(super) async fn resolve_github_login(
    client: &reqwest::Client,
    route: &Route,
    outbound_auth: &[u8],
) -> Option<String> {
    let url = forward::upstream_url(route, "/user");
    resolve_github_login_url(client, &url, outbound_auth).await
}

async fn resolve_github_login_url(
    client: &reqwest::Client,
    url: &str,
    outbound_auth: &[u8],
) -> Option<String> {
    if outbound_auth.is_empty() {
        return None;
    }
    if let Some(cached) = cached_github_login_for_url(url, outbound_auth) {
        return Some(cached);
    }
    let cache_key = login_cache_key(url, outbound_auth);
    let auth_value = http::HeaderValue::from_bytes(outbound_auth).ok()?;
    let req = enrichment_request(client, reqwest::Method::GET, url, &auth_value);
    let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = tokio::time::timeout(
        ENRICH_TIMEOUT,
        read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
    )
    .await
    .ok()??;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let raw_login = json.get("login").and_then(|v| v.as_str())?;
    let sanitized = crate::card_display::sanitize_github_login(raw_login)?;
    if let Ok(mut guard) = github_login_cache().lock() {
        insert_cached_login(
            &mut guard,
            cache_key,
            sanitized.clone(),
            std::time::Instant::now(),
        );
    }
    Some(sanitized)
}

/// Revalidate the live PR head SHA for a held merge card using only the route's proxy-owned
/// read-only credential. Returns `None` if the credential is absent, the request fails, or the
/// response does not contain a head SHA (pinned cards must fail closed; unpinned cards bypass
/// revalidation and pass through cleanly).
pub(super) async fn fetch_current_head_sha(
    app: &PtApp,
    route: &Route,
    card: &GitHubCard,
) -> Option<String> {
    let enrichment_auth = app.enrichment_token_for_route(route)?;
    if let Some(pr_id) = card.pull_request_id.as_deref() {
        let gql_url = forward::upstream_url(route, "/graphql");
        let query = serde_json::json!({
            "query": "query($id: ID!) { node(id: $id) { ... on PullRequest { headRefOid commits(last: 1) { nodes { commit { oid } } } } } }",
            "variables": { "id": pr_id }
        });
        let req = enrichment_request(
            &app.client,
            reqwest::Method::POST,
            &gql_url,
            &enrichment_auth,
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(query.to_string());
        let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
            .await
            .ok()?
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = tokio::time::timeout(
            ENRICH_TIMEOUT,
            read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
        )
        .await
        .ok()??;
        let val = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
        let node = val.get("data")?.get("node")?;
        return node
            .get("headRefOid")
            .and_then(|v| v.as_str())
            .or_else(|| {
                node.get("commits")
                    .and_then(|c| c.get("nodes"))
                    .and_then(|n| n.get(0))
                    .and_then(|n| n.get("commit"))
                    .and_then(|c| c.get("oid"))
                    .and_then(|v| v.as_str())
            })
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }

    let (org_repo, pr_number) = (card.org_repo.as_deref()?, card.pr_number?);
    let (owner, repo) = validate_org_repo(org_repo)?;
    let pr_url = forward::upstream_url(route, &format!("/repos/{owner}/{repo}/pulls/{pr_number}"));
    let req = enrichment_request(&app.client, reqwest::Method::GET, &pr_url, &enrichment_auth);
    let resp = tokio::time::timeout(ENRICH_TIMEOUT, req.send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = tokio::time::timeout(
        ENRICH_TIMEOUT,
        read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES),
    )
    .await
    .ok()??;
    let pr_json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    pr_json
        .get("head")
        .and_then(|h| h.get("sha"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn enrich_graphql_node(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    pr_id: &str,
    card: &mut GitHubCard,
) {
    let gql_url = forward::upstream_url(route, "/graphql");
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let query = serde_json::json!({
            "query": "query($id: ID!) { node(id: $id) { ... on PullRequest { number title body headRefOid additions deletions changedFiles author { login } repository { nameWithOwner isPrivate } commits(last: 1) { nodes { commit { oid statusCheckRollup { state } } } } } } }",
            "variables": { "id": pr_id }
        });
        let req = enrichment_request(client, reqwest::Method::POST, &gql_url, enrichment_auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(query.to_string());
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        let Some(node) = val.get("data").and_then(|d| d.get("node")) else {
            return;
        };
        if node.is_null() {
            return;
        }
        card.org_repo = node
            .get("repository")
            .and_then(|r| r.get("nameWithOwner"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.repo_private = node
            .get("repository")
            .and_then(|r| r.get("isPrivate"))
            .and_then(|v| v.as_bool());
        card.pr_number = node.get("number").and_then(|v| v.as_u64());
        card.pr_title = node.get("title").and_then(|v| v.as_str()).map(str::to_string);
        card.pr_author = node
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.head_sha = node
            .get("headRefOid")
            .and_then(|v| v.as_str())
            .or_else(|| {
                node.get("commits")
                    .and_then(|c| c.get("nodes"))
                    .and_then(|n| n.get(0))
                    .and_then(|n| n.get("commit"))
                    .and_then(|c| c.get("oid"))
                    .and_then(|v| v.as_str())
            })
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        card.diff_stat = format_diff_stat(
            node.get("changedFiles").and_then(|v| v.as_u64()),
            node.get("additions").and_then(|v| v.as_u64()),
            node.get("deletions").and_then(|v| v.as_u64()),
        );
        card.body_excerpt = format_body_excerpt(node.get("body").and_then(|v| v.as_str()));
        let rollup_state = node
            .get("commits")
            .and_then(|c| c.get("nodes"))
            .and_then(|n| n.get(0))
            .and_then(|n| n.get("commit"))
            .and_then(|c| c.get("statusCheckRollup"))
            .and_then(|s| s.get("state"))
            .and_then(|v| v.as_str());
        card.ci_state = Some(CiState::from_graphql_rollup(rollup_state));
        if card.org_repo.is_some() || card.pr_title.is_some() {
            card.enrichment_status = if matches!(card.ci_state, Some(CiState::None) | None) {
                "partial".to_string()
            } else {
                "resolved".to_string()
            };
        }
    })
    .await;
}

async fn enrich_rest_issue(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    org_repo: &str,
    issue_number: u64,
    card: &mut GitHubCard,
) {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return;
    };
    let issue_url = forward::upstream_url(
        route,
        &format!("/repos/{owner}/{repo}/issues/{issue_number}"),
    );
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &issue_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return;
        };
        card.pr_title = json
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);
        card.pr_author = json
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.body_excerpt = format_body_excerpt(json.get("body").and_then(|v| v.as_str()));
        card.repo_private = json
            .get("repository")
            .and_then(|r| r.get("private"))
            .and_then(|v| v.as_bool());
        if card.pr_title.is_some() || card.pr_author.is_some() {
            card.enrichment_status = "resolved".to_string();
        }
    })
    .await;
}

async fn enrich_rest_pr(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    org_repo: &str,
    pr_number: u64,
    include_ci: bool,
    card: &mut GitHubCard,
) {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return;
    };
    let pr_url = forward::upstream_url(route, &format!("/repos/{owner}/{repo}/pulls/{pr_number}"));
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &pr_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Some(pr_bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return;
        };
        let Ok(pr_json) = serde_json::from_slice::<serde_json::Value>(&pr_bytes) else {
            return;
        };
        card.pr_title = pr_json
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);
        card.pr_author = pr_json
            .get("user")
            .and_then(|u| u.get("login"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        card.head_sha = pr_json
            .get("head")
            .and_then(|h| h.get("sha"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        card.diff_stat = format_diff_stat(
            pr_json.get("changed_files").and_then(|v| v.as_u64()),
            pr_json.get("additions").and_then(|v| v.as_u64()),
            pr_json.get("deletions").and_then(|v| v.as_u64()),
        );
        card.body_excerpt = format_body_excerpt(pr_json.get("body").and_then(|v| v.as_str()));
        card.repo_private = extract_pr_repo_private(&pr_json);
        if card.pr_title.is_some() || card.pr_author.is_some() {
            card.enrichment_status = if include_ci {
                "partial".to_string()
            } else {
                "resolved".to_string()
            };
        }

        if include_ci {
            if let Some(sha) = card.head_sha.as_deref().filter(|s| is_valid_git_sha(s)) {
                let status_url = forward::upstream_url(
                    route,
                    &format!("/repos/{owner}/{repo}/commits/{sha}/status"),
                );
                let sreq =
                    enrichment_request(client, reqwest::Method::GET, &status_url, enrichment_auth);
                let status_json = match sreq.send().await {
                    Ok(sresp) if sresp.status().is_success() => {
                        read_bounded_body(sresp, MAX_ENRICHMENT_BODY_BYTES)
                            .await
                            .and_then(|b| serde_json::from_slice(&b).ok())
                    }
                    _ => None,
                };

                let mut next_url = Some(forward::upstream_url(
                    route,
                    &format!("/repos/{owner}/{repo}/commits/{sha}/check-runs?per_page=100"),
                ));
                let mut all_runs: Vec<serde_json::Value> = Vec::new();
                let mut cr_ok = true;
                let mut truncated = false;
                let mut expected_total: Option<usize> = None;

                for page_idx in 0..MAX_CHECK_RUN_PAGES {
                    let Some(url) = next_url.take() else {
                        break;
                    };
                    let creq =
                        enrichment_request(client, reqwest::Method::GET, &url, enrichment_auth);
                    let Ok(cresp) = creq.send().await else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    if !cresp.status().is_success() {
                        cr_ok = false;
                        truncated = true;
                        break;
                    }
                    let link_next = cresp
                        .headers()
                        .get(header::LINK)
                        .and_then(|v| v.to_str().ok())
                        .and_then(CiState::parse_next_link);
                    let Some(cbytes) = read_bounded_body(cresp, MAX_ENRICHMENT_BODY_BYTES).await
                    else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    let Ok(cjson) = serde_json::from_slice::<serde_json::Value>(&cbytes) else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    };
                    if let Some(tc) = cjson.get("total_count").and_then(|v| v.as_u64()) {
                        expected_total = Some(tc as usize);
                    }
                    if let Some(runs) = cjson.get("check_runs").and_then(|r| r.as_array()) {
                        all_runs.extend(runs.iter().cloned());
                    } else {
                        cr_ok = false;
                        truncated = true;
                        break;
                    }
                    if let Some(raw_next) = link_next {
                        if page_idx + 1 >= MAX_CHECK_RUN_PAGES {
                            truncated = true;
                            break;
                        }
                        if let Some(resolved) = resolve_next_check_runs_url(route, &raw_next) {
                            next_url = Some(resolved);
                        } else {
                            truncated = true;
                            break;
                        }
                    }
                }
                if expected_total.is_some_and(|tc| tc > all_runs.len()) {
                    truncated = true;
                }

                card.ci_state = Some(CiState::from_rest_checks_paginated(
                    status_json.as_ref(),
                    if cr_ok { Some(&all_runs) } else { None },
                    truncated,
                ));
            }
        }

        if card.pr_title.is_some() || card.pr_author.is_some() {
            card.enrichment_status =
                if include_ci && matches!(card.ci_state, Some(CiState::None) | None) {
                    "partial".to_string()
                } else {
                    "resolved".to_string()
                };
        }
    })
    .await;
}

fn extract_pr_repo_private(pr_json: &serde_json::Value) -> Option<bool> {
    pr_json
        .get("base")
        .and_then(|b| b.get("repo"))
        .and_then(|r| r.get("private"))
        .and_then(|v| v.as_bool())
        .or_else(|| {
            pr_json
                .get("head")
                .and_then(|h| h.get("repo"))
                .and_then(|r| r.get("private"))
                .and_then(|v| v.as_bool())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn resolve_github_login_populates_valid_and_rejects_invalid() {
        let app = Router::new().route(
            "/user",
            get(|headers: http::HeaderMap| async move {
                match headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                {
                    Some("Bearer tok-valid-r2") => {
                        Json(serde_json::json!({ "login": "demo-bot-login" }))
                    }
                    Some("Bearer tok-invalid-r2") => {
                        Json(serde_json::json!({ "login": "bad@example.test" }))
                    }
                    Some("Bearer tok-overlong-r2") => {
                        Json(serde_json::json!({ "login": "a".repeat(45) }))
                    }
                    _ => Json(serde_json::json!({})),
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://127.0.0.1:{port}/user");

        let valid = resolve_github_login_url(&client, &url, b"Bearer tok-valid-r2").await;
        assert_eq!(valid.as_deref(), Some("demo-bot-login"));

        let cached = resolve_github_login_url(&client, &url, b"Bearer tok-valid-r2").await;
        assert_eq!(cached.as_deref(), Some("demo-bot-login"));

        assert_eq!(
            resolve_github_login_url(&client, &url, b"Bearer tok-invalid-r2").await,
            None
        );
        assert_eq!(
            resolve_github_login_url(&client, &url, b"Bearer tok-overlong-r2").await,
            None
        );
        assert_eq!(
            resolve_github_login_url(&client, &url, b"Bearer tok-missing-r2").await,
            None
        );
    }

    #[tokio::test]
    async fn github_login_cache_is_scoped_by_upstream_origin() {
        let app_a = Router::new().route(
            "/user",
            get(|| async move { Json(serde_json::json!({ "login": "login-from-a" })) }),
        );
        let app_b = Router::new().route(
            "/user",
            get(|| async move { Json(serde_json::json!({ "login": "login-from-b" })) }),
        );
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_a = listener_a.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_a).await;
        });
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = listener_b.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener_b, app_b).await;
        });

        let client = reqwest::Client::new();
        let url_a = format!("http://127.0.0.1:{port_a}/user");
        let url_b = format!("http://127.0.0.1:{port_b}/user");
        let shared_token = b"Bearer tok-shared-two-origins-244";

        assert_eq!(
            resolve_github_login_url(&client, &url_a, shared_token)
                .await
                .as_deref(),
            Some("login-from-a")
        );
        assert_eq!(
            resolve_github_login_url(&client, &url_b, shared_token)
                .await
                .as_deref(),
            Some("login-from-b")
        );
        assert_eq!(
            cached_github_login_for_url(&url_a, shared_token).as_deref(),
            Some("login-from-a")
        );
        assert_eq!(
            cached_github_login_for_url(&url_b, shared_token).as_deref(),
            Some("login-from-b")
        );
    }

    #[test]
    fn github_login_cache_expires_after_ttl() {
        let mut cache = HashMap::new();
        let t0 = std::time::Instant::now();
        let ttl = Duration::from_secs(300);
        insert_cached_login(&mut cache, "k1".to_string(), "old-login".to_string(), t0);
        assert_eq!(
            get_cached_login(&mut cache, "k1", t0 + Duration::from_secs(299), ttl).as_deref(),
            Some("old-login")
        );
        // At or past TTL the entry expires and is evicted.
        assert_eq!(
            get_cached_login(&mut cache, "k1", t0 + Duration::from_secs(300), ttl),
            None
        );
        assert!(!cache.contains_key("k1"));
    }

    #[test]
    fn extract_pr_repo_private_maps_true_false_and_missing() {
        let priv_json = serde_json::json!({
            "title": "Private PR",
            "base": { "repo": { "private": true } }
        });
        assert_eq!(extract_pr_repo_private(&priv_json), Some(true));
        assert_eq!(
            crate::card_display::visibility_from_bool(extract_pr_repo_private(&priv_json))
                .as_deref(),
            Some("private")
        );

        let pub_json = serde_json::json!({
            "title": "Public PR",
            "base": { "repo": { "private": false } }
        });
        assert_eq!(extract_pr_repo_private(&pub_json), Some(false));
        assert_eq!(
            crate::card_display::visibility_from_bool(extract_pr_repo_private(&pub_json))
                .as_deref(),
            Some("public")
        );

        let missing_json = serde_json::json!({ "title": "Unknown visibility PR" });
        assert_eq!(extract_pr_repo_private(&missing_json), None);
        assert_eq!(
            crate::card_display::visibility_from_bool(extract_pr_repo_private(&missing_json)),
            None
        );
    }

    #[test]
    fn update_event_display_metadata_updates_pending_event_only() {
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
        });
        let now = time::OffsetDateTime::now_utc();
        let published = store
            .publish_event(
                sentinel_gate_core::PublishEventInput {
                    id: "evt_enrich_meta".to_string(),
                    caller: "demo-agent".to_string(),
                    target: "org/demo-private".to_string(),
                    action: "合併 PR #42".to_string(),
                    title: String::new(),
                    payload_ref: "sha256:abc".to_string(),
                    reason: "未提供理由".to_string(),
                    risk: sentinel_gate_core::RiskLevel::Orange,
                    scan: sentinel_gate_core::ScanSummary::default(),
                    expiry: sentinel_gate_core::format_rfc3339(now + time::Duration::minutes(5)),
                    visibility: None,
                    raw_action: Some("PUT /repos/org/demo-private/pulls/42/merge".to_string()),
                    github_login: None,
                    payload: None,
                    action_en: None,
                    autopilot_deadline_at: None,
                },
                now,
            )
            .unwrap();
        assert_eq!(published.visibility, None);
        assert_eq!(published.github_login, None);

        assert!(store.update_event_display_metadata(
            "evt_enrich_meta",
            Some("Tighten retry backoff".to_string()),
            Some("private".to_string()),
            Some("demo-bot-login".to_string()),
        ));

        let updated = store.get_event("evt_enrich_meta", now).unwrap();
        assert_eq!(updated.title, "Tighten retry backoff");
        assert_eq!(updated.visibility.as_deref(), Some("private"));
        assert_eq!(updated.github_login.as_deref(), Some("demo-bot-login"));
        assert_eq!(updated.risk, sentinel_gate_core::RiskLevel::Orange);
        assert_eq!(
            updated.raw_action.as_deref(),
            Some("PUT /repos/org/demo-private/pulls/42/merge")
        );
    }

    #[tokio::test]
    async fn credential_separation_bidirectional_user_vs_enrichment_endpoints() {
        // S3 bidirectional regression test:
        // - `enrichment_token_file` credential is NEVER sent to `GET /user`
        // - caller outbound credential is NEVER sent to PR/repo enrichment endpoints
        let seen_user_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_enrich_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let user_log = Arc::clone(&seen_user_auth);
        let enrich_log = Arc::clone(&seen_enrich_auth);

        let app = Router::new()
            .route(
                "/user",
                get(move |headers: http::HeaderMap| {
                    let user_log = Arc::clone(&user_log);
                    async move {
                        if let Some(v) = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                        {
                            user_log.lock().unwrap().push(v.to_string());
                        }
                        Json(serde_json::json!({ "login": "caller-actor" }))
                    }
                }),
            )
            .route(
                "/repos/org/priv/pulls/42",
                get(move |headers: http::HeaderMap| {
                    let enrich_log = Arc::clone(&enrich_log);
                    async move {
                        if let Some(v) = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                        {
                            enrich_log.lock().unwrap().push(v.to_string());
                        }
                        Json(serde_json::json!({
                            "title": "PR title",
                            "base": { "repo": { "private": true } }
                        }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        let caller_auth = b"Bearer caller-outbound-tok-s3";
        let proxy_enrich_auth = http::HeaderValue::from_static("Bearer proxy-enrichment-tok-s3");

        let login = resolve_github_login_url(
            &client,
            &format!("http://127.0.0.1:{port}/user"),
            caller_auth,
        )
        .await;
        assert_eq!(login.as_deref(), Some("caller-actor"));

        let pr_resp = enrichment_request(
            &client,
            reqwest::Method::GET,
            &format!("http://127.0.0.1:{port}/repos/org/priv/pulls/42"),
            &proxy_enrich_auth,
        )
        .send()
        .await
        .unwrap();
        assert!(pr_resp.status().is_success());

        let user_auths = seen_user_auth.lock().unwrap().clone();
        let enrich_auths = seen_enrich_auth.lock().unwrap().clone();
        assert_eq!(user_auths, vec!["Bearer caller-outbound-tok-s3"]);
        assert!(user_auths
            .iter()
            .all(|a| !a.contains("proxy-enrichment-tok")));
        assert_eq!(enrich_auths, vec!["Bearer proxy-enrichment-tok-s3"]);
        assert!(enrich_auths
            .iter()
            .all(|a| !a.contains("caller-outbound-tok")));
    }

    #[test]
    fn validate_org_repo_and_sha_reject_path_traversal_and_ssrf() {
        assert_eq!(
            validate_org_repo("openabdev/openab-sentinel"),
            Some(("openabdev", "openab-sentinel"))
        );
        assert_eq!(
            validate_org_repo("org.1/repo_2.rs"),
            Some(("org.1", "repo_2.rs"))
        );

        for bad in [
            "",
            "onlyowner",
            "owner/",
            "/repo",
            "../admin",
            "owner/..",
            "./repo",
            "owner/.",
            "owner/repo/extra",
            "owner/repo?foo=bar",
            "owner/repo#frag",
            "owner/repo@evil.test",
            "owner%2f2/repo",
            "owner/repo with space",
        ] {
            assert_eq!(validate_org_repo(bad), None, "must reject {bad:?}");
        }

        assert!(is_valid_git_sha("deadbeef0123456789"));
        assert!(is_valid_git_sha("sha1"));
        for bad_sha in [
            "",
            "../other",
            "abc/def",
            "abc?x=1",
            "abc#frag",
            "abc@evil",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_git_sha(bad_sha), "must reject sha {bad_sha:?}");
        }
    }
}
