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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use ap_core::audit::EnrichmentAuditRec;
use ap_core::config::Route;
use ap_core::github::{
    classify_card_base, format_body_excerpt, format_diff_stat, CiState, GitHubCard,
};
use http::header;

use super::PtApp;
use crate::forward;

const ENRICH_TIMEOUT: Duration = Duration::from_millis(1500);
/// Extra grace buffer for singleflight waiters beyond the leader's `ENRICH_TIMEOUT` so slow-but-
/// successful upstream lookups are not falsely timed out before the leader broadcasts (`#496`).
const WAITER_TIMEOUT_BUFFER: Duration = Duration::from_millis(500);
/// Bounded waiter coalesce timeout when multi-tier enrichment (App -> PAT -> Keyless) is active
/// so cold discovery + mint + REST lookups do not starve concurrent waiters (`#498` R2).
const MULTI_TIER_WAITER_TIMEOUT: Duration = Duration::from_millis(4500);
const MAX_CHECK_RUN_PAGES: usize = 10;

/// Maximum number of concurrent hold-path enrichment lookups (dry-run uses a dedicated
/// `dry_run_enrichment_slots` semaphore so dry-run bursts cannot starve real holds).
pub(crate) const MAX_CONCURRENT_ENRICHMENTS: usize = 4;

/// Short-TTL cache window for successful/partial authenticated hold-path enrichment lookups (`#481`).
const HOLD_ENRICH_CACHE_TTL: Duration = Duration::from_secs(15);

/// Shorter TTL for failed authenticated hold-path enrichment lookups (`#481`).
const HOLD_ENRICH_FAILURE_CACHE_TTL: Duration = Duration::from_secs(5);

/// Multi-minute cache window for successful unauthenticated public-API title lookups (`#496`)
/// so repeated cards for the same PR/issue conserve the 60 req/hr/IP unauthenticated quota.
const UNAUTH_ENRICH_CACHE_TTL: Duration = Duration::from_secs(300);

/// Negative cache window for failed unauthenticated lookups (e.g. 404 private repo, 5xx) (`#496`).
const UNAUTH_ENRICH_FAILURE_CACHE_TTL: Duration = Duration::from_secs(30);

/// Negative cache and cooldown window after an unauthenticated rate-limit (403/429) hit (`#496`).
const UNAUTH_ENRICH_RATE_LIMIT_TTL: Duration = Duration::from_secs(60);

/// Maximum number of cached hold-path enrichment entries per proxy instance.
const MAX_ENRICH_CACHE_ENTRIES: usize = 512;

/// Maximum upstream response body size read for any single enrichment call (1 MiB).
pub(crate) const MAX_ENRICHMENT_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrichSource {
    App,
    Pat,
    Keyless,
}

impl EnrichSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Pat => "pat",
            Self::Keyless => "keyless",
        }
    }
}

/// Correlation metadata for structured enrichment audit records and diagnostic logs (`#498` R2).
#[derive(Debug, Clone)]
struct EnrichCorrelation {
    request_id: Option<String>,
    route: String,
    org_repo: Option<String>,
    target: String,
}

impl EnrichCorrelation {
    fn from_card(route: &Route, card: &GitHubCard, request_id: Option<&str>) -> Self {
        let target = if let Some(pr_id) = card.pull_request_id.as_deref() {
            format!("gql:{pr_id}")
        } else if let Some(pr_num) = card.pr_number {
            format!("pr#{pr_num}")
        } else if let Some(issue_num) = card.issue_number {
            format!("issue#{issue_num}")
        } else if let Some(run_id) = card.actions_run_id {
            format!("run#{run_id}")
        } else {
            card.action_class.clone()
        };
        Self {
            request_id: request_id.map(str::to_string),
            route: route.name.clone(),
            org_repo: card.org_repo.clone(),
            target,
        }
    }
}

/// Observable counters for GitHub card title enrichment outcomes across the 4-step fallback
/// chain (`app` -> `pat` -> `keyless` -> `none`, `#496`, `#498`).
///
/// Every counter is actively read via [`Self::snapshot`] and emitted to the structured
/// [`crate::audit_sink::AuditSink`] (`github_enrichment` audit records) and diagnostic stderr
/// logs in production.
///
/// Semantics:
/// - `app_*` / `pat_*` / `unauth_*`: per-tier upstream attempt outcomes.
/// - `failures_total`: incremented at most once per enrichment request when the overall request
///   ends unresolved (all attempted tiers failed, or `budget_exhausted`). Local waiter timeouts
///   (`coalesce_timeout`) and cooldown skips (`cooldown_skipped`) are NOT counted here.
/// - `rate_limited_total`: upstream HTTP 429 or GitHub rate-limit 403 responses.
/// - `cooldown_skipped_total`: local short-circuits during an active unauthenticated rate-limit
///   cooldown (`status=0`, no upstream HTTP request sent).
#[derive(Debug, Default)]
pub(crate) struct EnrichmentMetrics {
    pub app_success_total: AtomicU64,
    pub app_failures_total: AtomicU64,
    pub pat_success_total: AtomicU64,
    pub pat_failures_total: AtomicU64,
    pub unauth_success_total: AtomicU64,
    pub unauth_failures_total: AtomicU64,
    pub failures_total: AtomicU64,
    pub rate_limited_total: AtomicU64,
    pub cooldown_skipped_total: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EnrichmentMetricsSnapshot {
    pub app_success_total: u64,
    pub app_failures_total: u64,
    pub pat_success_total: u64,
    pub pat_failures_total: u64,
    pub unauth_success_total: u64,
    pub unauth_failures_total: u64,
    pub failures_total: u64,
    pub rate_limited_total: u64,
    pub cooldown_skipped_total: u64,
}

impl EnrichmentMetrics {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn snapshot(&self) -> EnrichmentMetricsSnapshot {
        EnrichmentMetricsSnapshot {
            app_success_total: self.app_success_total.load(Ordering::Relaxed),
            app_failures_total: self.app_failures_total.load(Ordering::Relaxed),
            pat_success_total: self.pat_success_total.load(Ordering::Relaxed),
            pat_failures_total: self.pat_failures_total.load(Ordering::Relaxed),
            unauth_success_total: self.unauth_success_total.load(Ordering::Relaxed),
            unauth_failures_total: self.unauth_failures_total.load(Ordering::Relaxed),
            failures_total: self.failures_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            cooldown_skipped_total: self.cooldown_skipped_total.load(Ordering::Relaxed),
        }
    }

    fn emit_audit(
        &self,
        audit: &crate::audit_sink::AuditSink,
        corr: &EnrichCorrelation,
        source: &'static str,
        outcome: &'static str,
        reason: Option<&str>,
        status: u16,
    ) {
        let snap = self.snapshot();
        let rec = EnrichmentAuditRec {
            event: "github_enrichment",
            request_id: corr.request_id.clone(),
            route: corr.route.clone(),
            org_repo: corr.org_repo.clone(),
            target: corr.target.clone(),
            source,
            outcome,
            reason: reason.map(str::to_string),
            status,
            app_success_total: snap.app_success_total,
            app_failures_total: snap.app_failures_total,
            pat_success_total: snap.pat_success_total,
            pat_failures_total: snap.pat_failures_total,
            unauth_success_total: snap.unauth_success_total,
            unauth_failures_total: snap.unauth_failures_total,
            failures_total: snap.failures_total,
            rate_limited_total: snap.rate_limited_total,
            cooldown_skipped_total: snap.cooldown_skipped_total,
        };
        audit.write_enrichment(&rec);
        let req_id = corr.request_id.as_deref().unwrap_or("-");
        let repo = corr.org_repo.as_deref().unwrap_or("-");
        let reason_str = reason.unwrap_or("-");
        eprintln!(
            "auth-proxy: github_enrichment request_id={req_id} route={} org_repo={repo} target={} source={source} outcome={outcome} reason={reason_str} status={status} app_ok={} app_fail={} pat_ok={} pat_fail={} unauth_ok={} unauth_fail={} failures_total={} rate_limited_total={} cooldown_skipped_total={}",
            corr.route,
            corr.target,
            snap.app_success_total,
            snap.app_failures_total,
            snap.pat_success_total,
            snap.pat_failures_total,
            snap.unauth_success_total,
            snap.unauth_failures_total,
            snap.failures_total,
            snap.rate_limited_total,
            snap.cooldown_skipped_total,
        );
    }

    fn record_source_success(
        &self,
        audit: &crate::audit_sink::AuditSink,
        corr: &EnrichCorrelation,
        source: EnrichSource,
    ) {
        match source {
            EnrichSource::App => {
                self.app_success_total.fetch_add(1, Ordering::Relaxed);
            }
            EnrichSource::Pat => {
                self.pat_success_total.fetch_add(1, Ordering::Relaxed);
            }
            EnrichSource::Keyless => {
                self.unauth_success_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.emit_audit(audit, corr, source.as_str(), "resolved", None, 200);
    }

    /// Record a per-tier failure without incrementing request-level `failures_total`
    /// (preventing double-counting across tiers in the 4-step fallback chain, `#498` R2).
    fn record_tier_failure(
        &self,
        audit: &crate::audit_sink::AuditSink,
        corr: &EnrichCorrelation,
        source: EnrichSource,
        rate_limited: bool,
        reason: &str,
        status: u16,
    ) {
        match source {
            EnrichSource::App => {
                self.app_failures_total.fetch_add(1, Ordering::Relaxed);
            }
            EnrichSource::Pat => {
                self.pat_failures_total.fetch_add(1, Ordering::Relaxed);
            }
            EnrichSource::Keyless => {
                self.unauth_failures_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        if rate_limited {
            self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
        }
        self.emit_audit(audit, corr, source.as_str(), "failed", Some(reason), status);
    }

    /// Record the final unresolved outcome of an enrichment request (increments `failures_total`
    /// exactly once per failed request).
    fn record_final_failure(
        &self,
        audit: &crate::audit_sink::AuditSink,
        corr: &EnrichCorrelation,
        source: &'static str,
        outcome: &'static str,
        reason: &str,
        status: u16,
    ) {
        self.failures_total.fetch_add(1, Ordering::Relaxed);
        self.emit_audit(audit, corr, source, outcome, Some(reason), status);
    }

    /// Record a local singleflight waiter timeout after cache re-check miss.
    /// Does NOT increment `failures_total` or any tier counter (`#498` R2).
    fn record_coalesce_timeout(
        &self,
        audit: &crate::audit_sink::AuditSink,
        corr: &EnrichCorrelation,
    ) {
        self.emit_audit(
            audit,
            corr,
            "local",
            "coalesce_timeout",
            Some("coalesce_timeout"),
            0,
        );
    }

    /// Record a local short-circuit during an active unauthenticated rate-limit cooldown.
    /// Logs `status=0` (no upstream request sent) and increments `cooldown_skipped_total`
    /// without inflating upstream `rate_limited_total` or `failures_total`.
    fn record_cooldown_skip(&self, audit: &crate::audit_sink::AuditSink, corr: &EnrichCorrelation) {
        self.cooldown_skipped_total.fetch_add(1, Ordering::Relaxed);
        self.emit_audit(
            audit,
            corr,
            "keyless",
            "cooldown_skipped",
            Some("rate_limit_cooldown"),
            0,
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnrichFetchOutcome {
    Resolved,
    RateLimited(u16),
    HttpError(u16),
    UnusableTitle,
    MalformedBody,
    NetworkOrTimeout,
}

#[cfg(test)]
pub(super) fn is_github_rate_limit_response_for_test(
    status: reqwest::StatusCode,
    headers: &http::HeaderMap,
    authenticated: bool,
) -> bool {
    is_github_rate_limit_response(status, headers, authenticated)
}

fn is_github_rate_limit_response(
    status: reqwest::StatusCode,
    headers: &http::HeaderMap,
    authenticated: bool,
) -> bool {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return true;
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        let remaining_zero = headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "0");
        let has_retry_after = headers.contains_key(header::RETRY_AFTER);
        if remaining_zero || has_retry_after {
            return true;
        }
        // Only apply the conservative "no positive x-ratelimit-remaining => rate limit" heuristic
        // on the unauthenticated path; authenticated 403s without rate-limit headers are ordinary
        // permission/SSO errors and must not inflate `rate_limited_total` (B5 F2).
        if !authenticated {
            let has_positive_remaining = headers
                .get("x-ratelimit-remaining")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .is_some_and(|n| n > 0);
            return !has_positive_remaining;
        }
    }
    false
}

/// Cacheable subset of [`GitHubCard`] fields populated by upstream enrichment (`#481`, `#496`).
#[derive(Clone, Debug)]
pub(crate) struct CachedEnrichment {
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
    pub pr_title: Option<String>,
    pub pr_author: Option<String>,
    pub head_sha: Option<String>,
    pub head_sha_authenticated: Option<bool>,
    pub ci_state: Option<CiState>,
    pub diff_stat: Option<String>,
    pub body_excerpt: Option<String>,
    pub repo_private: Option<bool>,
    pub enrichment_status: String,
    pub ttl: Duration,
}

impl CachedEnrichment {
    fn from_card(card: &GitHubCard, authenticated: bool, rate_limited: bool) -> Self {
        let ttl = if authenticated {
            if card.enrichment_status == "lookup_failed" {
                HOLD_ENRICH_FAILURE_CACHE_TTL
            } else {
                HOLD_ENRICH_CACHE_TTL
            }
        } else if rate_limited {
            UNAUTH_ENRICH_RATE_LIMIT_TTL
        } else if card.enrichment_status == "lookup_failed" {
            UNAUTH_ENRICH_FAILURE_CACHE_TTL
        } else {
            UNAUTH_ENRICH_CACHE_TTL
        };
        Self {
            org_repo: card.org_repo.clone(),
            pr_number: card.pr_number,
            pr_title: card.pr_title.clone(),
            pr_author: card.pr_author.clone(),
            head_sha: card.head_sha.clone(),
            head_sha_authenticated: card.head_sha_authenticated,
            ci_state: card.ci_state,
            diff_stat: card.diff_stat.clone(),
            body_excerpt: card.body_excerpt.clone(),
            repo_private: card.repo_private,
            enrichment_status: card.enrichment_status.clone(),
            ttl,
        }
    }

    fn apply_to_card(&self, card: &mut GitHubCard) {
        if self.org_repo.is_some() {
            card.org_repo = self.org_repo.clone();
        }
        if self.pr_number.is_some() {
            card.pr_number = self.pr_number;
        }
        if self.pr_title.is_some() {
            card.pr_title = self.pr_title.clone();
        }
        if self.pr_author.is_some() {
            card.pr_author = self.pr_author.clone();
        }
        if self.head_sha.is_some() {
            card.head_sha = self.head_sha.clone();
        }
        if self.head_sha_authenticated.is_some() {
            card.head_sha_authenticated = self.head_sha_authenticated;
        }
        if self.ci_state.is_some() {
            card.ci_state = self.ci_state;
        }
        if self.diff_stat.is_some() {
            card.diff_stat = self.diff_stat.clone();
        }
        if self.body_excerpt.is_some() {
            card.body_excerpt = self.body_excerpt.clone();
        }
        if self.repo_private.is_some() {
            card.repo_private = self.repo_private;
        }
        card.enrichment_status = self.enrichment_status.clone();
    }

    fn ttl(&self) -> Duration {
        self.ttl
    }
}

pub(crate) type HoldInflightMap =
    HashMap<(String, String), tokio::sync::broadcast::Sender<CachedEnrichment>>;
pub(crate) type EnrichmentCacheMap =
    HashMap<(String, String), (std::time::Instant, CachedEnrichment)>;

struct HoldInflightGuard {
    inflight: Arc<Mutex<HoldInflightMap>>,
    key: (String, String),
    disarmed: bool,
}

impl HoldInflightGuard {
    fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for HoldInflightGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            if let Ok(mut map) = self.inflight.lock() {
                map.remove(&self.key);
            }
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

/// Build a GitHub enrichment request with standard headers and an optional proxy-owned credential.
/// When `enrichment_auth` is `None` (`#496` public API fallback), NO `Authorization` header is sent.
fn enrichment_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    enrichment_auth: Option<&http::HeaderValue>,
) -> reqwest::RequestBuilder {
    let req = client
        .request(method, url)
        .header(header::USER_AGENT, "oab-sentinel-enrichment")
        .header(header::ACCEPT, "application/vnd.github+json");
    if let Some(auth) = enrichment_auth {
        req.header(header::AUTHORIZATION, auth.clone())
    } else {
        req
    }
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

/// Derive a non-secret authorization perspective tag for enrichment cache/singleflight keys (`#510`).
///
/// Uses `"unauth"` when no enrichment token is present, and `"auth:<sha256_prefix>"` (first 16 hex
/// chars of SHA-256 of the header value — never raw token bytes) when authenticated, so hot-reloading
/// between unauthenticated, Token A, and Token B never shares cached enrichment across perspectives.
fn enrichment_auth_tag(enrichment_auth: Option<&http::HeaderValue>) -> String {
    let Some(hv) = enrichment_auth else {
        return "unauth".to_string();
    };
    let digest = Sha256::digest(hv.as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("auth:{hex}")
}

fn enrichment_target_key(
    route: &Route,
    card: &GitHubCard,
    has_app: bool,
    pat_auth: Option<&http::HeaderValue>,
) -> Option<(String, String)> {
    let upstream = forward::upstream_url(route, "");
    let pat_tag = enrichment_auth_tag(pat_auth);
    let auth_tag = if has_app {
        format!("app|{pat_tag}")
    } else {
        pat_tag
    };
    if let Some(pr_id) = card.pull_request_id.as_deref() {
        return Some((
            route.name.clone(),
            format!("{upstream}|{auth_tag}|gql:{pr_id}"),
        ));
    }
    let org_repo = card.org_repo.as_deref()?;
    validate_org_repo(org_repo)?;
    if let Some(issue_num) = card.issue_number {
        return Some((
            route.name.clone(),
            format!("{upstream}|{auth_tag}|issue:{org_repo}#{issue_num}"),
        ));
    }
    if let Some(run_id) = card.actions_run_id {
        return Some((
            route.name.clone(),
            format!("{upstream}|{auth_tag}|actions_run:{org_repo}#{run_id}"),
        ));
    }
    if let Some(pr_num) = card.pr_number {
        let kind = if (has_app || pat_auth.is_some())
            && card.action_class == "github.pull_request.merge"
        {
            "pr_ci"
        } else {
            "pr"
        };
        return Some((
            route.name.clone(),
            format!("{upstream}|{auth_tag}|{kind}:{org_repo}#{pr_num}"),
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
    enrichment_auth: Option<&http::HeaderValue>,
    allow_ci: bool,
    card: &mut GitHubCard,
) -> EnrichFetchOutcome {
    card.enrichment_status = "lookup_failed".to_string();

    if let Some(pr_id) = card.pull_request_id.clone() {
        let Some(auth) = enrichment_auth else {
            card.enrichment_status = "no_credential".to_string();
            return EnrichFetchOutcome::HttpError(401);
        };
        enrich_graphql_node(&app.client, route, auth, &pr_id, card).await;
        return if card.enrichment_status == "lookup_failed" {
            EnrichFetchOutcome::NetworkOrTimeout
        } else {
            EnrichFetchOutcome::Resolved
        };
    }

    let Some(org_repo) = card.org_repo.clone() else {
        return EnrichFetchOutcome::MalformedBody;
    };
    if validate_org_repo(&org_repo).is_none() {
        return EnrichFetchOutcome::MalformedBody;
    }

    if let Some(issue_num) = card.issue_number {
        return enrich_rest_issue(
            &app.client,
            route,
            enrichment_auth,
            &org_repo,
            issue_num,
            card,
        )
        .await;
    }

    if let Some(run_id) = card.actions_run_id {
        return enrich_rest_actions_run(
            &app.client,
            route,
            enrichment_auth,
            &org_repo,
            run_id,
            card,
        )
        .await;
    }

    if let Some(pr_number) = card.pr_number {
        // Skip extra CI status/check-runs calls when unauthenticated to conserve the
        // 60 req/hr/IP GitHub public API quota (#496), or when the minted App token
        // degraded to PR-only after HTTP 422 (#534).
        let include_ci = allow_ci
            && enrichment_auth.is_some()
            && card.action_class == "github.pull_request.merge";
        return enrich_rest_pr(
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

    EnrichFetchOutcome::MalformedBody
}

/// Enrich a [`GitHubCard`] using only the route's proxy-owned `enrichment_token_file` (dry-run).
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
    let _ = enrich_card_inner(app, route, Some(&enrichment_auth), true, &mut card).await;
    card
}

fn record_tier_fetch_outcome(
    app: &PtApp,
    corr: &EnrichCorrelation,
    source: EnrichSource,
    outcome: EnrichFetchOutcome,
) -> (bool, u16) {
    match outcome {
        EnrichFetchOutcome::Resolved => {
            app.enrichment_metrics
                .record_source_success(&app.audit, corr, source);
            (false, 200)
        }
        EnrichFetchOutcome::RateLimited(status) => {
            if source == EnrichSource::Keyless {
                if let Ok(mut until) = app.enrichment_unauth_rate_limited_until.lock() {
                    *until = Some(std::time::Instant::now() + UNAUTH_ENRICH_RATE_LIMIT_TTL);
                }
            }
            app.enrichment_metrics.record_tier_failure(
                &app.audit,
                corr,
                source,
                true,
                "rate_limited",
                status,
            );
            (true, status)
        }
        EnrichFetchOutcome::HttpError(status) => {
            app.enrichment_metrics.record_tier_failure(
                &app.audit,
                corr,
                source,
                false,
                "http_error",
                status,
            );
            (false, status)
        }
        EnrichFetchOutcome::UnusableTitle => {
            app.enrichment_metrics.record_tier_failure(
                &app.audit,
                corr,
                source,
                false,
                "unusable_title",
                200,
            );
            (false, 200)
        }
        EnrichFetchOutcome::MalformedBody => {
            app.enrichment_metrics.record_tier_failure(
                &app.audit,
                corr,
                source,
                false,
                "malformed_body",
                0,
            );
            (false, 0)
        }
        EnrichFetchOutcome::NetworkOrTimeout => {
            app.enrichment_metrics.record_tier_failure(
                &app.audit,
                corr,
                source,
                false,
                "network_or_timeout",
                0,
            );
            (false, 0)
        }
    }
}

/// Map an [`crate::github_app::AppTokenError`] to `(rate_limited, status_code)` while preserving
/// real upstream HTTP status codes (`MintStatus(code)` -> `code`, `InstallationNotFound` -> `404`).
fn app_token_error_status(err: &crate::github_app::AppTokenError) -> (bool, u16) {
    match err {
        crate::github_app::AppTokenError::MintStatus(code) => (*code == 429, *code),
        crate::github_app::AppTokenError::InstallationNotFound(_) => (false, 404),
        _ => (false, 0),
    }
}

/// Hold-path enrichment bounded by `app.enrichment_slots`, in-flight per-target coalescing,
/// and a per-target cache (`#481`, `#496`, `#498`).
///
/// 4-step fallback chain (caller `Authorization` credentials are NEVER used):
/// 1. **GitHub App installation token** (`[github_app]`, strictly read-only `TokenPurpose::Enrich`),
///    strictly bound to routes whose upstream origin matches `github_app.api_base_url`.
/// 2. **`enrichment_token_file` PAT fallback** (kept during transition on `passthrough` routes).
/// 3. **Keyless GitHub public REST API fallback** (`#496`, 5-minute cache + 60s rate-limit cooldown).
/// 4. **Honest fallback** (`lookup_failed` -> `"未取得標題"`, never blocks card delivery).
///
/// **Explicit GraphQL scope-out (`#498` R2 item #12):** GraphQL mutation cards
/// (`card.pull_request_id.is_some()`) carry only an opaque node ID (`PR_kwDO...`) without
/// `owner/repo` prior to lookup, so they cannot perform per-repo App installation discovery.
/// They continue to use `enrichment_token_file` (PAT) when configured and return `no_credential`
/// when no PAT is configured.
pub(super) async fn enrich_card_budgeted(
    app: &PtApp,
    route: &Route,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    request_id: Option<&str>,
) -> GitHubCard {
    let mut card = classify_card_base(method, path, body);
    if !card_wants_enrich(&card) {
        return card;
    }

    let upstream_base = forward::upstream_url(route, "");
    let raw_provider = app.current_github_app_provider();
    let app_provider = raw_provider
        .as_ref()
        .filter(|p| p.matches_upstream_origin(&upstream_base))
        .cloned();
    let pat_auth = app.enrichment_token_for_route(route);
    let has_app = app_provider.is_some();
    let has_pat = pat_auth.is_some();

    // Preserve pre-#496 B11 F1 rule: if route.enrichment_token_file is configured but currently
    // unloadable AND no origin-matched GitHub App provider is available, return early with
    // `no_credential` rather than silently degrading to unauthenticated public API.
    if route.enrichment_token_file.is_some() && !has_pat && !has_app {
        return card;
    }

    // GraphQL mutation cards are explicitly scoped out of the App tier (node IDs lack owner/repo
    // before lookup) and require authentication; return `no_credential` when no PAT is available.
    if !has_pat && card.pull_request_id.is_some() {
        return card;
    }

    let corr = EnrichCorrelation::from_card(route, &card, request_id);

    let Some(cache_key) = enrichment_target_key(route, &card, has_app, pat_auth.as_ref()) else {
        card.enrichment_status = "lookup_failed".to_string();
        return card;
    };

    let now = std::time::Instant::now();

    // 1. Fast-path per-target cache hit -> zero semaphore permits, zero upstream requests.
    if let Ok(mut cache) = app.enrichment_cache.lock() {
        if let Some(cached) = get_cached_enrichment(&mut cache, &cache_key, now) {
            cached.apply_to_card(&mut card);
            return card;
        }
    }

    // 2. If only keyless public API is available and it recently hit a rate limit, fail open
    //    immediately in 0ms without blocking cards or burning additional requests.
    if !has_app && !has_pat {
        let in_cooldown = app
            .enrichment_unauth_rate_limited_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| now < until);
        if in_cooldown {
            card.enrichment_status = "lookup_failed".to_string();
            app.enrichment_metrics
                .record_cooldown_skip(&app.audit, &corr);
            return card;
        }
    }

    // 3. Atomic singleflight check + cache re-check under `enrichment_hold_inflight` lock
    //    (lock order is always `inflight` -> `cache`, eliminating the cache/inflight race, B4 F1).
    enum Role {
        Cached(CachedEnrichment),
        Wait(tokio::sync::broadcast::Receiver<CachedEnrichment>),
        Lead {
            permit: tokio::sync::OwnedSemaphorePermit,
            tx: tokio::sync::broadcast::Sender<CachedEnrichment>,
            guard: HoldInflightGuard,
        },
        BudgetExhausted,
    }

    let role =
        {
            let Ok(mut inflight) = app.enrichment_hold_inflight.lock() else {
                card.enrichment_status = "lookup_failed".to_string();
                return card;
            };
            if let Some(existing_tx) = inflight.get(&cache_key) {
                Role::Wait(existing_tx.subscribe())
            } else if let Some(cached) = app.enrichment_cache.lock().ok().and_then(|mut c| {
                get_cached_enrichment(&mut c, &cache_key, std::time::Instant::now())
            }) {
                Role::Cached(cached)
            } else if let Ok(permit) = app.enrichment_slots.clone().try_acquire_owned() {
                let (tx, _rx) = tokio::sync::broadcast::channel(1);
                inflight.insert(cache_key.clone(), tx.clone());
                let guard = HoldInflightGuard {
                    inflight: Arc::clone(&app.enrichment_hold_inflight),
                    key: cache_key.clone(),
                    disarmed: false,
                };
                Role::Lead { permit, tx, guard }
            } else {
                Role::BudgetExhausted
            }
        };

    match role {
        Role::Cached(cached) => {
            cached.apply_to_card(&mut card);
            card
        }
        Role::Wait(mut rx) => {
            let waiter_timeout = if has_app || has_pat {
                MULTI_TIER_WAITER_TIMEOUT
            } else {
                ENRICH_TIMEOUT + WAITER_TIMEOUT_BUFFER
            };
            if let Ok(Ok(cached)) = tokio::time::timeout(waiter_timeout, rx.recv()).await {
                cached.apply_to_card(&mut card);
            } else if let Some(cached) = app.enrichment_cache.lock().ok().and_then(|mut c| {
                get_cached_enrichment(&mut c, &cache_key, std::time::Instant::now())
            }) {
                // Leader populated cache right as waiter timed out -> use cached result (`#498` R2).
                cached.apply_to_card(&mut card);
            } else {
                // Do not attribute local waiter timeout to any upstream tier or `failures_total`.
                card.enrichment_status = "lookup_failed".to_string();
                app.enrichment_metrics
                    .record_coalesce_timeout(&app.audit, &corr);
            }
            card
        }
        Role::BudgetExhausted => {
            // Do not attribute local semaphore saturation to any upstream tier (`#498` R2).
            card.enrichment_status = "lookup_failed".to_string();
            app.enrichment_metrics.record_final_failure(
                &app.audit,
                &corr,
                "local",
                "budget_exhausted",
                "budget_exhausted",
                0,
            );
            card
        }
        Role::Lead { permit, tx, guard } => {
            let base_card = card.clone();
            let mut resolved_source: Option<EnrichSource> = None;
            let mut terminal_body_or_timeout = false;
            let mut keyless_rate_limited = false;
            let mut last_status: u16 = 0;

            // Step 1: GitHub App installation token (`TokenPurpose::Enrich`, origin-bound).
            if let (Some(ref provider), Some(org_repo)) =
                (&app_provider, base_card.org_repo.as_deref())
            {
                if base_card.pull_request_id.is_none() && base_card.actions_run_id.is_none() {
                    if let Some((owner, repo)) = validate_org_repo(org_repo) {
                        let is_issue =
                            base_card.issue_number.is_some() && base_card.pr_number.is_none();
                        let include_ci =
                            !is_issue && base_card.action_class == "github.pull_request.merge";
                        match provider
                            .mint_for_enrich_with_meta(owner, repo, is_issue, include_ci)
                            .await
                        {
                            Ok(outcome) => match outcome.minted.token.to_bearer_header() {
                                Ok(app_auth) => {
                                    card = base_card.clone();
                                    let fetch_outcome = enrich_card_inner(
                                        app,
                                        route,
                                        Some(&app_auth),
                                        outcome.ci_granted,
                                        &mut card,
                                    )
                                    .await;
                                    let (_rl, status) = record_tier_fetch_outcome(
                                        app,
                                        &corr,
                                        EnrichSource::App,
                                        fetch_outcome,
                                    );
                                    last_status = status;
                                    if fetch_outcome == EnrichFetchOutcome::Resolved {
                                        if card.head_sha.is_some() {
                                            card.head_sha_authenticated = Some(true);
                                        }
                                        resolved_source = Some(EnrichSource::App);
                                    } else if matches!(
                                        fetch_outcome,
                                        EnrichFetchOutcome::UnusableTitle
                                            | EnrichFetchOutcome::MalformedBody
                                            | EnrichFetchOutcome::NetworkOrTimeout
                                    ) {
                                        terminal_body_or_timeout = true;
                                    }
                                }
                                Err(err) => {
                                    let (rl, status) = app_token_error_status(&err);
                                    last_status = status;
                                    app.enrichment_metrics.record_tier_failure(
                                        &app.audit,
                                        &corr,
                                        EnrichSource::App,
                                        rl,
                                        err.code_str(),
                                        status,
                                    );
                                }
                            },
                            Err(err) => {
                                let (rl, status) = app_token_error_status(&err);
                                last_status = status;
                                app.enrichment_metrics.record_tier_failure(
                                    &app.audit,
                                    &corr,
                                    EnrichSource::App,
                                    rl,
                                    err.code_str(),
                                    status,
                                );
                            }
                        }
                    }
                }
            }

            // Step 2: `enrichment_token_file` PAT fallback (transition / when App fails or N/A).
            if resolved_source.is_none() && !terminal_body_or_timeout {
                if let Some(ref pat) = pat_auth {
                    card = base_card.clone();
                    let fetch_outcome =
                        enrich_card_inner(app, route, Some(pat), true, &mut card).await;
                    let (_rl, status) =
                        record_tier_fetch_outcome(app, &corr, EnrichSource::Pat, fetch_outcome);
                    last_status = status;
                    if fetch_outcome == EnrichFetchOutcome::Resolved {
                        if card.head_sha.is_some() {
                            card.head_sha_authenticated = Some(true);
                        }
                        resolved_source = Some(EnrichSource::Pat);
                    } else if matches!(
                        fetch_outcome,
                        EnrichFetchOutcome::UnusableTitle
                            | EnrichFetchOutcome::MalformedBody
                            | EnrichFetchOutcome::NetworkOrTimeout
                    ) {
                        terminal_body_or_timeout = true;
                    }
                }
            }

            // Step 3: Unauthenticated GitHub public REST API fallback (#496).
            // Only attempted when no route-level PAT was exclusively required (i.e. App is active
            // or no PAT is configured; preserves #497 B11 F1 when only PAT is configured on a route
            // and PAT fails? Wait: if PAT is configured and returns 404 on another owner's public
            // repo during transition, keyless fallback resolves public repo titles without pinning).
            if resolved_source.is_none()
                && !terminal_body_or_timeout
                && base_card.pull_request_id.is_none()
            {
                let in_cooldown = app
                    .enrichment_unauth_rate_limited_until
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .is_some_and(|until| std::time::Instant::now() < until);
                if in_cooldown {
                    app.enrichment_metrics
                        .record_cooldown_skip(&app.audit, &corr);
                    keyless_rate_limited = true;
                } else {
                    card = base_card.clone();
                    let fetch_outcome = enrich_card_inner(app, route, None, false, &mut card).await;
                    let (rl, status) =
                        record_tier_fetch_outcome(app, &corr, EnrichSource::Keyless, fetch_outcome);
                    last_status = status;
                    keyless_rate_limited = rl;
                    if fetch_outcome == EnrichFetchOutcome::Resolved {
                        // Keyless enrichment NEVER pins merge head_sha (B11 F1 / #498 R2).
                        card.head_sha_authenticated = Some(false);
                        resolved_source = Some(EnrichSource::Keyless);
                    }
                }
            }

            // Step 4: Honest fallback (`lookup_failed` -> 未取得標題) with zero partial-failure residue.
            if resolved_source.is_none() {
                card = base_card;
                card.enrichment_status = "lookup_failed".to_string();
                app.enrichment_metrics.record_final_failure(
                    &app.audit,
                    &corr,
                    "none",
                    "failed",
                    "all_tiers_failed",
                    last_status,
                );
            }

            // Cache TTL policy (`#498` R2 item #8):
            // - Resolved via App or PAT -> authenticated cache TTL (15s).
            // - Resolved via Keyless -> unauthenticated public cache TTL (300s).
            // - Failed when App or PAT was configured -> short authenticated failure TTL (5s),
            //   so a Keyless rate-limit in step 3 never poisons a transient App/PAT failure for 60s.
            // - Failed when Keyless-only -> unauthenticated failure/rate-limit TTL (30s / 60s).
            let cache_as_authenticated = match resolved_source {
                Some(EnrichSource::App | EnrichSource::Pat) => true,
                Some(EnrichSource::Keyless) => false,
                None => has_app || has_pat,
            };
            let rate_limited_for_cache = !cache_as_authenticated && keyless_rate_limited;
            let cached =
                CachedEnrichment::from_card(&card, cache_as_authenticated, rate_limited_for_cache);

            // Publish to cache and remove inflight entry atomically (lock order: inflight -> cache),
            // then broadcast to all subscribed waiters BEFORE disarming/dropping guard & permit (B4 F4).
            {
                let mut inflight = app.enrichment_hold_inflight.lock().ok();
                if let Ok(mut cache) = app.enrichment_cache.lock() {
                    insert_cached_enrichment(
                        &mut cache,
                        cache_key.clone(),
                        cached.clone(),
                        std::time::Instant::now(),
                    );
                }
                if let Some(ref mut map) = inflight {
                    map.remove(&cache_key);
                }
            }
            let _ = tx.send(cached);
            guard.disarm();
            drop(permit);
            card
        }
    }
}

pub(super) async fn fetch_repo_private(app: &PtApp, route: &Route, org_repo: &str) -> Option<bool> {
    let (owner, repo) = validate_org_repo(org_repo)?;
    let enrichment_auth = app.enrichment_token_for_route(route)?;
    let url = forward::upstream_url(route, &format!("/repos/{owner}/{repo}"));
    let req = enrichment_request(
        &app.client,
        reqwest::Method::GET,
        &url,
        Some(&enrichment_auth),
    );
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
    let req = enrichment_request(client, reqwest::Method::GET, url, Some(&auth_value));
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

/// Revalidate the live PR head SHA for a held merge card using the unified proxy-owned
/// authenticated credential path (origin-bound GitHub App `TokenPurpose::Enrich` -> route
/// `enrichment_token_file` PAT fallback; NEVER keyless or caller credentials).
///
/// Returns `None` if no authenticated credential succeeds or the response lacks a valid head SHA
/// (pinned cards fail closed with `head_sha_unverified`; unpinned cards bypass revalidation).
///
/// GraphQL merge cards (`card.pull_request_id.is_some()`) are scoped out of the App tier and use
/// `enrichment_token_file` (PAT) only.
pub(super) async fn fetch_current_head_sha(
    app: &PtApp,
    route: &Route,
    card: &GitHubCard,
) -> Option<String> {
    if let Some(pr_id) = card.pull_request_id.as_deref() {
        let enrichment_auth = app.enrichment_token_for_route(route)?;
        let gql_url = forward::upstream_url(route, "/graphql");
        let query = serde_json::json!({
            "query": "query($id: ID!) { node(id: $id) { ... on PullRequest { headRefOid commits(last: 1) { nodes { commit { oid } } } } } }",
            "variables": { "id": pr_id }
        });
        let req = enrichment_request(
            &app.client,
            reqwest::Method::POST,
            &gql_url,
            Some(&enrichment_auth),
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

    // 1. Try origin-bound GitHub App installation token (`pull_requests: read` only).
    if let Some(provider) = app
        .current_github_app_provider()
        .filter(|p| p.matches_upstream_origin(&pr_url))
    {
        if let Ok(outcome) = provider.mint_for_enrich(owner, repo, false, false).await {
            if let Ok(app_auth) = outcome.minted.token.to_bearer_header() {
                if let Some(sha) = fetch_rest_pr_head_sha(&app.client, &pr_url, &app_auth).await {
                    return Some(sha);
                }
            }
        }
    }

    // 2. Fallback to route's `enrichment_token_file` PAT (transition configs).
    let pat_auth = app.enrichment_token_for_route(route)?;
    fetch_rest_pr_head_sha(&app.client, &pr_url, &pat_auth).await
}

async fn fetch_rest_pr_head_sha(
    client: &reqwest::Client,
    pr_url: &str,
    auth: &http::HeaderValue,
) -> Option<String> {
    let req = enrichment_request(client, reqwest::Method::GET, pr_url, Some(auth));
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
        let req = enrichment_request(client, reqwest::Method::POST, &gql_url, Some(enrichment_auth))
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
    enrichment_auth: Option<&http::HeaderValue>,
    org_repo: &str,
    issue_number: u64,
    card: &mut GitHubCard,
) -> EnrichFetchOutcome {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return EnrichFetchOutcome::MalformedBody;
    };
    let issue_url = forward::upstream_url(
        route,
        &format!("/repos/{owner}/{repo}/issues/{issue_number}"),
    );
    tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &issue_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return EnrichFetchOutcome::NetworkOrTimeout;
        };
        if !resp.status().is_success() {
            let status = resp.status();
            if is_github_rate_limit_response(status, resp.headers(), enrichment_auth.is_some()) {
                return EnrichFetchOutcome::RateLimited(status.as_u16());
            }
            return EnrichFetchOutcome::HttpError(status.as_u16());
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return EnrichFetchOutcome::MalformedBody;
        };
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return EnrichFetchOutcome::MalformedBody;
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
            EnrichFetchOutcome::Resolved
        } else {
            EnrichFetchOutcome::UnusableTitle
        }
    })
    .await
    .unwrap_or(EnrichFetchOutcome::NetworkOrTimeout)
}

async fn enrich_rest_actions_run(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: Option<&http::HeaderValue>,
    org_repo: &str,
    run_id: u64,
    card: &mut GitHubCard,
) -> EnrichFetchOutcome {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return EnrichFetchOutcome::MalformedBody;
    };
    let run_url = forward::upstream_url(
        route,
        &format!("/repos/{owner}/{repo}/actions/runs/{run_id}"),
    );
    enrich_rest_actions_run_url(client, &run_url, enrichment_auth, card).await
}

async fn enrich_rest_actions_run_url(
    client: &reqwest::Client,
    run_url: &str,
    enrichment_auth: Option<&http::HeaderValue>,
    card: &mut GitHubCard,
) -> EnrichFetchOutcome {
    tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, run_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return EnrichFetchOutcome::NetworkOrTimeout;
        };
        if !resp.status().is_success() {
            let status = resp.status();
            if is_github_rate_limit_response(status, resp.headers(), enrichment_auth.is_some()) {
                return EnrichFetchOutcome::RateLimited(status.as_u16());
            }
            return EnrichFetchOutcome::HttpError(status.as_u16());
        }
        let Some(bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return EnrichFetchOutcome::MalformedBody;
        };
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            return EnrichFetchOutcome::MalformedBody;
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
            EnrichFetchOutcome::Resolved
        } else {
            EnrichFetchOutcome::UnusableTitle
        }
    })
    .await
    .unwrap_or(EnrichFetchOutcome::NetworkOrTimeout)
}

async fn enrich_rest_pr(
    client: &reqwest::Client,
    route: &Route,
    enrichment_auth: Option<&http::HeaderValue>,
    org_repo: &str,
    pr_number: u64,
    include_ci: bool,
    card: &mut GitHubCard,
) -> EnrichFetchOutcome {
    let Some((owner, repo)) = validate_org_repo(org_repo) else {
        return EnrichFetchOutcome::MalformedBody;
    };
    let pr_url = forward::upstream_url(route, &format!("/repos/{owner}/{repo}/pulls/{pr_number}"));
    tokio::time::timeout(ENRICH_TIMEOUT, async {
        let req = enrichment_request(client, reqwest::Method::GET, &pr_url, enrichment_auth);
        let Ok(resp) = req.send().await else {
            return EnrichFetchOutcome::NetworkOrTimeout;
        };
        if !resp.status().is_success() {
            let status = resp.status();
            if is_github_rate_limit_response(status, resp.headers(), enrichment_auth.is_some()) {
                return EnrichFetchOutcome::RateLimited(status.as_u16());
            }
            return EnrichFetchOutcome::HttpError(status.as_u16());
        }
        let Some(pr_bytes) = read_bounded_body(resp, MAX_ENRICHMENT_BODY_BYTES).await else {
            return EnrichFetchOutcome::MalformedBody;
        };
        let Ok(pr_json) = serde_json::from_slice::<serde_json::Value>(&pr_bytes) else {
            return EnrichFetchOutcome::MalformedBody;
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
        // Never populate `head_sha` from an unauthenticated lookup so unauthenticated responses
        // can never acquire SHA-pinning provenance (B11 F1).
        if enrichment_auth.is_some() {
            card.head_sha = pr_json
                .get("head")
                .and_then(|h| h.get("sha"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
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
        let is_merge = card.action_class == "github.pull_request.merge";
        if include_ci {
            if has_usable_title || card.pr_author.is_some() {
                card.enrichment_status = "partial".to_string();
            }
        } else if has_usable_title {
            card.enrichment_status = if is_merge { "partial" } else { "resolved" }.to_string();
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
                return if has_usable_title {
                    EnrichFetchOutcome::Resolved
                } else {
                    EnrichFetchOutcome::UnusableTitle
                };
            }
            EnrichFetchOutcome::UnusableTitle
        } else if has_usable_title {
            card.enrichment_status = if is_merge { "partial" } else { "resolved" }.to_string();
            EnrichFetchOutcome::Resolved
        } else {
            EnrichFetchOutcome::UnusableTitle
        }
    })
    .await
    .unwrap_or_else(|_| {
        if card.enrichment_status == "lookup_failed" {
            EnrichFetchOutcome::NetworkOrTimeout
        } else {
            EnrichFetchOutcome::Resolved
        }
    })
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
            head_sha_authenticated: None,
            ci_state: None,
            diff_stat: None,
            body_excerpt: None,
            repo_private: Some(false),
            enrichment_status: "resolved".to_string(),
            ttl: HOLD_ENRICH_CACHE_TTL,
        };
        let entry_fail = CachedEnrichment {
            enrichment_status: "lookup_failed".to_string(),
            pr_title: None,
            ttl: HOLD_ENRICH_FAILURE_CACHE_TTL,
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
    fn unauth_enrichment_cache_uses_multiminute_and_rate_limit_ttls_496() {
        let mut unauth_card = classify_card_base("GET", "/repos/o/r/pulls/9", None);
        unauth_card.enrichment_status = "resolved".to_string();
        unauth_card.pr_title = Some("Public PR".to_string());
        let unauth_ok = CachedEnrichment::from_card(&unauth_card, false, false);
        assert_eq!(unauth_ok.ttl(), UNAUTH_ENRICH_CACHE_TTL);
        assert_eq!(unauth_ok.ttl(), Duration::from_secs(300));

        let mut fail_card = unauth_card.clone();
        fail_card.enrichment_status = "lookup_failed".to_string();
        let unauth_fail = CachedEnrichment::from_card(&fail_card, false, false);
        assert_eq!(unauth_fail.ttl(), UNAUTH_ENRICH_FAILURE_CACHE_TTL);

        let unauth_rl = CachedEnrichment::from_card(&fail_card, false, true);
        assert_eq!(unauth_rl.ttl(), UNAUTH_ENRICH_RATE_LIMIT_TTL);
    }

    #[test]
    fn is_github_rate_limit_response_detects_429_and_403_remaining_zero_496() {
        let empty = http::HeaderMap::new();
        // 429 is always rate-limited (both unauth and auth).
        assert!(is_github_rate_limit_response(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &empty,
            false
        ));
        assert!(is_github_rate_limit_response(
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            &empty,
            true
        ));
        // 403 without rate-limit headers: conservative rate-limit ONLY on unauth path (B5 F2).
        assert!(is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &empty,
            false
        ));
        assert!(!is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &empty,
            true
        ));

        let mut zero_rem = http::HeaderMap::new();
        zero_rem.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert!(is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &zero_rem,
            false
        ));
        assert!(is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &zero_rem,
            true
        ));

        let mut pos_rem = http::HeaderMap::new();
        pos_rem.insert("x-ratelimit-remaining", "55".parse().unwrap());
        assert!(!is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &pos_rem,
            false
        ));
        assert!(!is_github_rate_limit_response(
            reqwest::StatusCode::FORBIDDEN,
            &pos_rem,
            true
        ));
        assert!(!is_github_rate_limit_response(
            reqwest::StatusCode::NOT_FOUND,
            &empty,
            false
        ));
    }

    #[test]
    fn cached_enrichment_apply_to_card_preserves_local_fields_when_cached_is_none_496_r2() {
        let mut card = classify_card_base("PUT", "/repos/o/r/pulls/7/merge", None);
        card.pr_title = Some("Local title".to_string());
        card.pr_author = Some("local-author".to_string());
        card.head_sha = Some("deadbeef01234567".to_string());

        let failed_cached = CachedEnrichment {
            org_repo: None,
            pr_number: None,
            pr_title: None,
            pr_author: None,
            head_sha: None,
            head_sha_authenticated: None,
            ci_state: None,
            diff_stat: None,
            body_excerpt: None,
            repo_private: None,
            enrichment_status: "lookup_failed".to_string(),
            ttl: UNAUTH_ENRICH_FAILURE_CACHE_TTL,
        };
        failed_cached.apply_to_card(&mut card);
        assert_eq!(card.pr_title.as_deref(), Some("Local title"));
        assert_eq!(card.pr_author.as_deref(), Some("local-author"));
        assert_eq!(card.head_sha.as_deref(), Some("deadbeef01234567"));
        assert_eq!(card.enrichment_status, "lookup_failed");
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
            owner_identities: Vec::new(),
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
                    tier_source: None,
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
            Some(&proxy_enrich_auth),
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
            upstream_auth: ap_core::config::UpstreamAuth::Passthrough,
        };
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs";
        let mut card = classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, Some(52410794545));
        assert!(card_wants_enrich(&card));
        let client = reqwest::Client::new();
        let auth = http::HeaderValue::from_static("Bearer test-enrich-tok");
        assert!(enrichment_target_key(&route, &card, false, Some(&auth))
            .expect("target key")
            .1
            .contains("actions_run:openabdev/openab-sentinel#52410794545"));
        enrich_rest_actions_run_url(
            &client,
            &format!(
                "http://127.0.0.1:{port}/repos/openabdev/openab-sentinel/actions/runs/52410794545"
            ),
            Some(&auth),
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
            upstream_auth: ap_core::config::UpstreamAuth::Passthrough,
        };
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/future-op";
        let card = classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, None);
        assert_eq!(card.enrichment_status, "not_applicable");
        assert!(!card_wants_enrich(&card));
        let auth = http::HeaderValue::from_static("Bearer test-enrich-tok");
        assert_eq!(
            enrichment_target_key(&route, &card, false, Some(&auth)),
            None
        );
    }

    #[test]
    fn actions_run_cache_key_isolates_auth_unauth_and_token_fingerprint_510() {
        let route = Route {
            name: "github".to_string(),
            host: "127.0.0.1".to_string(),
            port: 443,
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
            upstream_auth: ap_core::config::UpstreamAuth::Passthrough,
        };
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs";
        let card = classify_card_base("POST", path, None);

        let tok_a = http::HeaderValue::from_static("Bearer ghp_secret_token_alpha_510");
        let tok_b = http::HeaderValue::from_static("Bearer ghp_secret_token_beta_510");

        let key_unauth = enrichment_target_key(&route, &card, false, None).expect("unauth key");
        let key_a = enrichment_target_key(&route, &card, false, Some(&tok_a)).expect("auth_a key");
        let key_b = enrichment_target_key(&route, &card, false, Some(&tok_b)).expect("auth_b key");

        assert!(
            key_unauth
                .1
                .contains("|unauth|actions_run:openabdev/openab-sentinel#52410794545"),
            "unexpected unauth key: {}",
            key_unauth.1
        );
        assert!(
            key_a.1.contains("|auth:")
                && key_a
                    .1
                    .contains("|actions_run:openabdev/openab-sentinel#52410794545"),
            "unexpected auth_a key: {}",
            key_a.1
        );
        // Raw tokens must never appear in cache keys.
        assert!(!key_a.1.contains("ghp_secret_token_alpha_510"));
        assert!(!key_b.1.contains("ghp_secret_token_beta_510"));
        // All three authorization perspectives must be strictly isolated.
        assert_ne!(key_unauth, key_a);
        assert_ne!(key_unauth, key_b);
        assert_ne!(key_a, key_b);
    }
}
