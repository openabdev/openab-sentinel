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

/// Maximum number of concurrent background enrichment lookups (shared across dry-run and hold).
pub(crate) const MAX_CONCURRENT_ENRICHMENTS: usize = 4;

/// Short-TTL cache window for successful/partial hold-path enrichment lookups (`#481`).
const HOLD_ENRICH_CACHE_TTL: Duration = Duration::from_secs(15);

/// Shorter TTL for failed hold-path enrichment lookups so spam on a broken target stays bounded
/// while transient upstream errors recover quickly (`#481`).
const HOLD_ENRICH_FAILURE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Maximum number of cached hold-path enrichment entries per proxy instance.
const MAX_ENRICH_CACHE_ENTRIES: usize = 512;

/// Maximum upstream response body size read for any single enrichment call (1 MiB).
pub(crate) const MAX_ENRICHMENT_BODY_BYTES: usize = 1024 * 1024;

/// Cacheable subset of [`GitHubCard`] fields populated by upstream enrichment (`#481`).
#[derive(Clone, Debug)]
pub(crate) struct CachedEnrichment {
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
    pub pr_title: Option<String>,
    pub pr_author: Option<String>,
    pub head_sha: Option<String>,
    pub ci_state: Option<CiState>,
    pub diff_stat: Option<String>,
    pub body_excerpt: Option<String>,
    pub repo_private: Option<bool>,
    pub enrichment_status: String,
}

impl CachedEnrichment {
    fn from_card(card: &GitHubCard) -> Self {
        Self {
            org_repo: card.org_repo.clone(),
            pr_number: card.pr_number,
            pr_title: card.pr_title.clone(),
            pr_author: card.pr_author.clone(),
            head_sha: card.head_sha.clone(),
            ci_state: card.ci_state,
            diff_stat: card.diff_stat.clone(),
            body_excerpt: card.body_excerpt.clone(),
            repo_private: card.repo_private,
            enrichment_status: card.enrichment_status.clone(),
        }
    }

    fn apply_to_card(&self, card: &mut GitHubCard) {
        if self.org_repo.is_some() {
            card.org_repo = self.org_repo.clone();
        }
        if self.pr_number.is_some() {
            card.pr_number = self.pr_number;
        }
        card.pr_title = self.pr_title.clone();
        card.pr_author = self.pr_author.clone();
        card.head_sha = self.head_sha.clone();
        card.ci_state = self.ci_state;
        card.diff_stat = self.diff_stat.clone();
        card.body_excerpt = self.body_excerpt.clone();
        card.repo_private = self.repo_private;
        card.enrichment_status = self.enrichment_status.clone();
    }

    fn ttl(&self) -> Duration {
        if self.enrichment_status == "lookup_failed" {
            HOLD_ENRICH_FAILURE_CACHE_TTL
        } else {
            HOLD_ENRICH_CACHE_TTL
        }
    }
}

pub(crate) type HoldInflightMap =
    HashMap<(String, String), tokio::sync::broadcast::Sender<CachedEnrichment>>;
pub(crate) type EnrichmentCacheMap =
    HashMap<(String, String), (std::time::Instant, CachedEnrichment)>;

struct HoldInflightGuard {
    inflight: Arc<Mutex<HoldInflightMap>>,
    key: (String, String),
}

impl Drop for HoldInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.inflight.lock() {
            map.remove(&self.key);
        }
    }
}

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

fn card_wants_enrich(card: &GitHubCard) -> bool {
    matches!(
        card.action_class.as_str(),
        "github.pull_request.merge"
            | "github.pull_request.update"
            | "github.issue.update"
            | "github.graphql.mutation"
            | "github.hold"
    ) && (card.pull_request_id.is_some()
        || (card.org_repo.is_some()
            && (card.pr_number.is_some()
                || card.issue_number.is_some()
                || card.actions_run_id.is_some())))
}

fn enrichment_target_key(route: &Route, card: &GitHubCard) -> Option<(String, String)> {
    let upstream = forward::upstream_url(route, "");
    if let Some(pr_id) = card.pull_request_id.as_deref() {
        return Some((route.name.clone(), format!("{upstream}|gql:{pr_id}")));
    }
    let org_repo = card.org_repo.as_deref()?;
    validate_org_repo(org_repo)?;
    if let Some(issue_num) = card.issue_number {
        return Some((
            route.name.clone(),
            format!("{upstream}|issue:{org_repo}#{issue_num}"),
        ));
    }
    if let Some(run_id) = card.actions_run_id {
        return Some((
            route.name.clone(),
            format!("{upstream}|actions_run:{org_repo}#{run_id}"),
        ));
    }
    if let Some(pr_num) = card.pr_number {
        let kind = if card.action_class == "github.pull_request.merge" {
            "pr_ci"
        } else {
            "pr"
        };
        return Some((
            route.name.clone(),
            format!("{upstream}|{kind}:{org_repo}#{pr_num}"),
        ));
    }
    None
}

fn get_cached_enrichment(
    cache: &mut EnrichmentCacheMap,
    key: &(String, String),
    now: std::time::Instant,
) -> Option<CachedEnrichment> {
    if let Some((inserted_at, entry)) = cache.get(key) {
        if now.saturating_duration_since(*inserted_at) < entry.ttl() {
            return Some(entry.clone());
        }
        cache.remove(key);
    }
    None
}

fn insert_cached_enrichment(
    cache: &mut EnrichmentCacheMap,
    key: (String, String),
    entry: CachedEnrichment,
    now: std::time::Instant,
) {
    if cache.len() >= MAX_ENRICH_CACHE_ENTRIES && !cache.contains_key(&key) {
        cache.retain(|_, (ts, e)| now.saturating_duration_since(*ts) < e.ttl());
        if cache.len() >= MAX_ENRICH_CACHE_ENTRIES {
            if let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest_key);
            }
        }
    }
    cache.insert(key, (now, entry));
}

async fn enrich_card_inner(
    app: &PtApp,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    card: &mut GitHubCard,
) {
    card.enrichment_status = "lookup_failed".to_string();

    if let Some(pr_id) = card.pull_request_id.clone() {
        enrich_graphql_node(&app.client, route, enrichment_auth, &pr_id, card).await;
        return;
    }

    let Some(org_repo) = card.org_repo.clone() else {
        return;
    };
    if validate_org_repo(&org_repo).is_none() {
        return;
    }

    if let Some(issue_num) = card.issue_number {
        enrich_rest_issue(
            &app.client,
            route,
            enrichment_auth,
            &org_repo,
            issue_num,
            card,
        )
        .await;
        return;
    }

    if let Some(run_id) = card.actions_run_id {
        enrich_rest_actions_run(&app.client, route, enrichment_auth, &org_repo, run_id, card).await;
        return;
    }

    if let Some(pr_number) = card.pr_number {
        let include_ci = card.action_class == "github.pull_request.merge";
        enrich_rest_pr(
            &app.client,
            route,
            enrichment_auth,
            &org_repo,
            pr_number,
            include_ci,
            card,
        )
        .await;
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
    if !card_wants_enrich(&card) {
        return card;
    }
    let Some(enrichment_auth) = app.enrichment_token_for_route(route) else {
        return card;
    };
    enrich_card_inner(app, route, &enrichment_auth, &mut card).await;
    card
}

/// Hold-path enrichment bounded by `app.enrichment_slots`, in-flight per-target coalescing,
/// and a short-TTL per-target cache (`#481`).
pub(super) async fn enrich_card_budgeted(
    app: &PtApp,
    route: &Route,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> GitHubCard {
    let mut card = classify_card_base(method, path, body);
    if !card_wants_enrich(&card) {
        return card;
    }
    let Some(enrichment_auth) = app.enrichment_token_for_route(route) else {
        return card;
    };
    let Some(cache_key) = enrichment_target_key(route, &card) else {
        card.enrichment_status = "lookup_failed".to_string();
        return card;
    };

    // 1. Short-TTL per-target cache hit -> zero semaphore permits, zero upstream requests.
    if let Ok(mut cache) = app.enrichment_cache.lock() {
        if let Some(cached) =
            get_cached_enrichment(&mut cache, &cache_key, std::time::Instant::now())
        {
            cached.apply_to_card(&mut card);
            return card;
        }
    }

    // 2. Coalesce with an in-flight lookup for the same target, or become the single leader
    //    holding one permit from the shared `enrichment_slots` semaphore.
    enum Role {
        Wait(tokio::sync::broadcast::Receiver<CachedEnrichment>),
        Lead {
            permit: tokio::sync::OwnedSemaphorePermit,
            tx: tokio::sync::broadcast::Sender<CachedEnrichment>,
            guard: HoldInflightGuard,
        },
        BudgetExhausted,
    }

    let role = {
        let Ok(mut inflight) = app.enrichment_hold_inflight.lock() else {
            card.enrichment_status = "lookup_failed".to_string();
            return card;
        };
        if let Some(existing_tx) = inflight.get(&cache_key) {
            Role::Wait(existing_tx.subscribe())
        } else if let Ok(permit) = app.enrichment_slots.clone().try_acquire_owned() {
            let (tx, _rx) = tokio::sync::broadcast::channel(1);
            inflight.insert(cache_key.clone(), tx.clone());
            let guard = HoldInflightGuard {
                inflight: Arc::clone(&app.enrichment_hold_inflight),
                key: cache_key.clone(),
            };
            Role::Lead { permit, tx, guard }
        } else {
            Role::BudgetExhausted
        }
    };

    match role {
        Role::Wait(mut rx) => {
            if let Ok(Ok(cached)) = tokio::time::timeout(ENRICH_TIMEOUT, rx.recv()).await {
                cached.apply_to_card(&mut card);
            } else {
                card.enrichment_status = "lookup_failed".to_string();
            }
            card
        }
        Role::BudgetExhausted => {
            card.enrichment_status = "lookup_failed".to_string();
            card
        }
        Role::Lead {
            permit: _permit,
            tx,
            guard,
        } => {
            enrich_card_inner(app, route, &enrichment_auth, &mut card).await;
            let cached = CachedEnrichment::from_card(&card);
            if let Ok(mut cache) = app.enrichment_cache.lock() {
                insert_cached_enrichment(
                    &mut cache,
                    cache_key,
                    cached.clone(),
                    std::time::Instant::now(),
                );
            }
            drop(guard);
            let _ = tx.send(cached);
            card
        }
    }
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
        let has_usable_title = card
            .pr_title
            .as_deref()
            .map(crate::card_display::sanitize_card_title)
            .is_some_and(|s| !s.is_empty());
        if has_usable_title {
            card.enrichment_status = "resolved".to_string();
        }
    })
    .await;
}

async fn enrich_rest_actions_run(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: &http::HeaderValue,
    org_repo: &str,
    run_id: u64,
    card: &mut GitHubCard,
) {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return;
    };
    let run_url = forward::upstream_url(
        route,
        &format!("/repos/{owner}/{repo}/actions/runs/{run_id}"),
    );
    enrich_rest_actions_run_url(client, &run_url, enrichment_auth, card).await;
}

async fn enrich_rest_actions_run_url(
    client: &reqwest::Client,
    run_url: &str,
    enrichment_auth: &http::HeaderValue,
    card: &mut GitHubCard,
) {
    let _ = tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, run_url, enrichment_auth);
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
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                json.get("display_title")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .map(str::to_string);
        card.repo_private = json
            .get("repository")
            .and_then(|r| r.get("private"))
            .and_then(|v| v.as_bool());
        let has_usable_title = card
            .pr_title
            .as_deref()
            .map(crate::card_display::sanitize_card_title)
            .is_some_and(|s| !s.is_empty());
        if has_usable_title {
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
        let has_usable_title = card
            .pr_title
            .as_deref()
            .map(crate::card_display::sanitize_card_title)
            .is_some_and(|s| !s.is_empty());
        if include_ci {
            if has_usable_title || card.pr_author.is_some() {
                card.enrichment_status = "partial".to_string();
            }
        } else if has_usable_title {
            card.enrichment_status = "resolved".to_string();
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

        if include_ci {
            if has_usable_title || card.pr_author.is_some() {
                card.enrichment_status = if matches!(card.ci_state, Some(CiState::None) | None) {
                    "partial".to_string()
                } else {
                    "resolved".to_string()
                };
            }
        } else if has_usable_title {
            card.enrichment_status = "resolved".to_string();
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
    fn hold_enrichment_cache_expires_after_ttl() {
        let mut cache = HashMap::new();
        let t0 = std::time::Instant::now();
        let key_ok = ("github".to_string(), "http://u|issue:o/r#1".to_string());
        let key_fail = ("github".to_string(), "http://u|issue:o/r#2".to_string());
        let entry_ok = CachedEnrichment {
            org_repo: Some("o/r".to_string()),
            pr_number: None,
            pr_title: Some("Cached title".to_string()),
            pr_author: Some("alice".to_string()),
            head_sha: None,
            ci_state: None,
            diff_stat: None,
            body_excerpt: None,
            repo_private: Some(false),
            enrichment_status: "resolved".to_string(),
        };
        let entry_fail = CachedEnrichment {
            enrichment_status: "lookup_failed".to_string(),
            pr_title: None,
            ..entry_ok.clone()
        };
        insert_cached_enrichment(&mut cache, key_ok.clone(), entry_ok, t0);
        insert_cached_enrichment(&mut cache, key_fail.clone(), entry_fail, t0);

        // Resolved entry lives for HOLD_ENRICH_CACHE_TTL (15s)
        assert!(get_cached_enrichment(&mut cache, &key_ok, t0 + Duration::from_secs(14)).is_some());
        assert!(get_cached_enrichment(&mut cache, &key_ok, t0 + Duration::from_secs(15)).is_none());

        // Failed entry lives for HOLD_ENRICH_FAILURE_CACHE_TTL (5s)
        assert!(
            get_cached_enrichment(&mut cache, &key_fail, t0 + Duration::from_secs(4)).is_some()
        );
        assert!(
            get_cached_enrichment(&mut cache, &key_fail, t0 + Duration::from_secs(5)).is_none()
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

    #[tokio::test]
    async fn enrich_rest_actions_run_resolves_workflow_name_499() {
        use axum::{routing::get, Json, Router};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route(
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545",
            get(|| async {
                Json(serde_json::json!({
                    "id": 52410794545u64,
                    "name": "ios-ci",
                    "display_title": "feat: card titles",
                    "repository": { "private": true }
                }))
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let route = Route {
            name: "github".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            error_shape: ap_core::config::ErrorShape::default(),
            surrogate_header: "authorization".to_string(),
            credential_header: "authorization".to_string(),
            credential_scheme: "Bearer".to_string(),
            pass_headers: vec![],
            mode: ap_core::config::RouteMode::Passthrough,
            keep_auth_headers: vec![],
            hold_mode: ap_core::config::HoldMode::Async,
            async_hold_secs: 30,
            dry_run: false,
            enrichment_token_file: None,
        };
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs";
        let mut card = classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, Some(52410794545));
        assert!(card_wants_enrich(&card));
        assert!(enrichment_target_key(&route, &card)
            .expect("target key")
            .1
            .contains("actions_run:openabdev/openab-sentinel#52410794545"));

        let client = reqwest::Client::new();
        let auth = http::HeaderValue::from_static("Bearer test-enrich-tok");
        enrich_rest_actions_run_url(
            &client,
            &format!(
                "http://127.0.0.1:{port}/repos/openabdev/openab-sentinel/actions/runs/52410794545"
            ),
            &auth,
            &mut card,
        )
        .await;

        assert_eq!(card.pr_title.as_deref(), Some("ios-ci"));
        assert_eq!(card.repo_private, Some(true));
        assert_eq!(card.enrichment_status, "resolved");

        let updated =
            crate::card_display::enriched_card_title_for_request(&route, &card, "POST", path, None);
        assert_eq!(updated.as_deref(), Some("ios-ci · run #52410794545"));

        server.abort();
    }

    #[test]
    fn unmapped_actions_run_future_op_skips_enrichment_r2() {
        let route = Route {
            name: "github".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1,
            error_shape: ap_core::config::ErrorShape::default(),
            surrogate_header: "authorization".to_string(),
            credential_header: "authorization".to_string(),
            credential_scheme: "Bearer".to_string(),
            pass_headers: vec![],
            mode: ap_core::config::RouteMode::Passthrough,
            keep_auth_headers: vec![],
            hold_mode: ap_core::config::HoldMode::Async,
            async_hold_secs: 30,
            dry_run: false,
            enrichment_token_file: None,
        };
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/future-op";
        let card = classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, None);
        assert_eq!(card.enrichment_status, "not_applicable");
        assert!(!card_wants_enrich(&card));
        assert_eq!(enrichment_target_key(&route, &card), None);
    }
}
