//! GitHub App installation token minter (`openabdev/openab-sentinel#476`).
//!
//! Mints short-lived (<=1h), repo-scoped GitHub App installation tokens via RS256 JWTs signed
//! with the proxy-held RSA private key. Supports:
//! - Strict explicit permission allowlist mapping for every proxied REST/GraphQL operation
//!   (unknown REST writes, unknown GraphQL mutations, and unknown GraphQL queries fail closed).
//! - Strict response verification: `repository_selection == "selected"`, required single
//!   matching repository object, exact requested permissions present with no privilege escalation
//!   (allowing only GitHub's implicit `metadata: read` baseline), and `expires_at` within
//!   `(now, now + 90m]`.
//! - Strict cache isolation keyed by `(purpose, org/repo, canonical_permissions_scope)`.
//! - True per-key singleflight coalescing with atomic publish-before-remove under the flights
//!   lock so concurrent callers share BOTH success and error outcomes with zero race window.
//! - Per-frame `Response::chunk()` consumption into an RAII `ZeroizeBytes` accumulator with
//!   best-effort in-place `Bytes::try_into_mut()` frame zeroization and a dedicated, isolated
//!   mint `reqwest::Client` (`pool_max_idle_per_host(0)`), per Owner Route B ruling
//!   (`openabdev/openab-sentinel#476#issuecomment-8169951515`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap_core::config::GitHubApp;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::BytesMut;
use http::HeaderValue;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde::Deserialize;
use tokio::sync::Notify;

/// Maximum cached installation tokens across all `(purpose, repo, scope)` keys.
const MAX_CACHE_ENTRIES: usize = 512;
/// JWT lifetime in seconds (GitHub maximum is 600s = 10 minutes).
const JWT_LIFETIME_SECS: u64 = 600;
/// Clock-skew backdate for JWT `iat` in seconds.
const JWT_BACKDATE_SECS: u64 = 60;
/// Maximum allowed length for a GitHub owner or repository name segment.
const MAX_SEGMENT_LEN: usize = 100;
/// Maximum accepted installation token TTL from GitHub (90 minutes; GitHub mints 60m tokens).
const MAX_TOKEN_TTL_SECS: u64 = 90 * 60;
/// Maximum accepted byte length of a GitHub `access_tokens` JSON response (64 KiB).
const MAX_MINT_RESPONSE_BYTES: usize = 64 * 1024;
/// In-memory TTL for resolved per-repo GitHub App installation IDs (`#498`).
const INSTALLATION_CACHE_HIT_TTL: Duration = Duration::from_secs(300);
/// Negative-cache TTL when a repo has no GitHub App installation (`404`, `#498`).
const INSTALLATION_CACHE_MISS_TTL: Duration = Duration::from_secs(60);
/// Total end-to-end deadline for the enrichment mint path (installation discovery and token mint)
/// so a slow discovery/mint can never hold an enrichment semaphore permit for tens of seconds
/// (`#498` R3). Vend and proxy paths keep full `mint_timeout_secs`.
const ENRICH_MINT_DEADLINE: Duration = Duration::from_secs(2);
/// In-memory TTL for remembering that a repo's GitHub App installation rejected CI enrichment
/// scopes (`checks`/`statuses`) with HTTP 422 (`#534`), avoiding repeated 422 round-trips while
/// still automatically upgrading if permissions are later granted.
const ENRICH_CI_UNSUPPORTED_TTL: Duration = Duration::from_secs(300);
/// In-memory TTL for the resolved GitHub App bot login (`<slug>[bot]`) via `GET /app` (`#534`).
const APP_BOT_LOGIN_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Purpose of a minted installation token.
///
/// `Proxy` and `Vend` MUST remain strictly isolated in the cache so proxied API tokens
/// and vended git-push tokens never share cache entries or permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenPurpose {
    Proxy,
    Vend,
    Enrich,
}

/// Ceiling-enforced git credential permission level for `/api/v1/vend/git`.
///
/// Only `contents: read` and `contents: write` are representable; no higher or broader
/// GitHub App permission can ever be requested by the vend endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitPermission {
    Read,
    Write,
}

impl GitPermission {
    /// GitHub App `permissions.contents` value (`"read"` or `"write"`).
    pub fn level(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    /// Audit label (`"contents:read"` or `"contents:write"`).
    pub fn audit_str(self) -> &'static str {
        match self {
            Self::Read => "contents:read",
            Self::Write => "contents:write",
        }
    }

    /// Virtual HTTP method used to evaluate `policy.toml` grants for `/vend/git/repos/<org>/<repo>`.
    pub fn policy_method(self) -> &'static str {
        match self {
            Self::Read => "GET",
            Self::Write => "POST",
        }
    }
}

/// Sensitive byte buffer zeroized on `Drop`.
struct ZeroizeBytes(Vec<u8>);

impl ZeroizeBytes {
    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }

    #[cfg(test)]
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }
}

impl Drop for ZeroizeBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Uniquely-owned `BytesMut` allocation zeroized in place on `Drop` (no extra copy).
struct ZeroizeBytesMut(BytesMut);

impl Drop for ZeroizeBytesMut {
    fn drop(&mut self) {
        zeroize_bytes(self.0.as_mut());
    }
}

/// Build a dedicated `reqwest::Client` exclusively for GitHub App token minting.
///
/// Uses `pool_max_idle_per_host(0)` and `redirect::Policy::none()` so mint traffic never shares
/// a connection pool or idle buffers with passthrough or any other proxy traffic.
pub fn build_mint_client() -> Result<reqwest::Client, AppTokenError> {
    reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AppTokenError::MintHttp(format!("failed to build dedicated mint client: {e}")))
}

/// Consume one HTTP response frame into the uniquely-owned RAII `ZeroizeBytes` accumulator and
/// perform best-effort in-place zeroization on the original `Bytes` frame (`#476` Route B,
/// `openabdev/openab-sentinel#476#issuecomment-8169951515`).
///
/// Returns `Ok(true)` if the frame was uniquely owned and zeroized in place via `try_into_mut()`,
/// or `Ok(false)` if `hyper`/`h2` sliced the frame from a shared receive slab (`refcount > 1`).
///
/// Residual risk (owner-approved in `#476#issuecomment-8169951515`):
/// When `hyper`/`h2` slices a response frame from a shared receive slab (as occurs on real
/// `https://api.github.com`), the shared slab may retain response bytes until reused or freed.
/// This residual risk is accepted because:
/// 1. The gate process memory already holds the GitHub App RSA private key;
/// 2. Minted installation tokens are short-lived (`<= 1h`) and strictly repo + permission scoped;
/// 3. Token minting uses a dedicated `reqwest::Client` (`pool_max_idle_per_host(0)`) isolated from
///    all passthrough traffic, and the final parsed response buffer is always RAII-zeroized.
fn consume_frame_zeroizing(
    chunk: bytes::Bytes,
    out: &mut ZeroizeBytes,
    max_bytes: usize,
) -> Result<bool, AppTokenError> {
    if out.0.len().saturating_add(chunk.len()) > max_bytes {
        // Still attempt best-effort zeroization of the rejected frame before returning.
        if let Ok(mut_buf) = chunk.try_into_mut() {
            drop(ZeroizeBytesMut(mut_buf));
        }
        return Err(AppTokenError::MintResponse(
            "mint response exceeds maximum allowed size".into(),
        ));
    }
    out.0.extend_from_slice(chunk.as_ref());
    match chunk.try_into_mut() {
        Ok(mut_buf) => {
            drop(ZeroizeBytesMut(mut_buf));
            Ok(true)
        }
        Err(shared) => {
            drop(shared);
            Ok(false)
        }
    }
}

/// Read an HTTP response frame by frame via `Response::chunk()`, zeroizing every original
/// frame buffer in place and accumulating into a `ZeroizeBytes` buffer (never calls
/// `Response::bytes()`, which would drop intermediate multi-frame buffers unzeroized).
async fn read_mint_response_frames(
    mut resp: reqwest::Response,
    timeout: Duration,
) -> Result<(ZeroizeBytes, usize), AppTokenError> {
    let deadline = tokio::time::Instant::now() + timeout;
    // Pre-allocate to the full response cap so `extend_from_slice` across multi-frame responses
    // NEVER reallocates and frees an unzeroized earlier heap buffer.
    let mut out = ZeroizeBytes::with_capacity(MAX_MINT_RESPONSE_BYTES);
    let mut frames = 0usize;
    loop {
        let next = tokio::time::timeout_at(deadline, resp.chunk())
            .await
            .map_err(|_| AppTokenError::MintTimeout)?
            .map_err(|e| AppTokenError::MintHttp(e.to_string()))?;
        let Some(chunk) = next else {
            break;
        };
        frames += 1;
        consume_frame_zeroizing(chunk, &mut out, MAX_MINT_RESPONSE_BYTES)?;
    }
    Ok((out, frames))
}

/// Sensitive UTF-8 string zeroized on `Drop`.
struct ZeroizeString(String);

impl ZeroizeString {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizeString {
    fn drop(&mut self) {
        // SAFETY: zeroing all bytes of a String with 0x00 leaves valid UTF-8 (all NULs).
        unsafe {
            zeroize_bytes(self.0.as_bytes_mut());
        }
    }
}

/// Sensitive token string that redacts `Debug` and zeroes its backing buffer on `Drop`.
#[derive(Clone)]
pub struct SecretToken {
    bytes: Vec<u8>,
}

impl SecretToken {
    pub fn new(s: String) -> Self {
        Self {
            bytes: s.into_bytes(),
        }
    }

    pub fn as_str(&self) -> &str {
        // SAFETY: always constructed from a valid UTF-8 `String`.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Build a sensitive `Authorization: Bearer <token>` header value.
    pub fn to_bearer_header(&self) -> Result<HeaderValue, AppTokenError> {
        let mut raw = ZeroizeBytes(Vec::with_capacity("Bearer ".len() + self.bytes.len()));
        raw.0.extend_from_slice(b"Bearer ");
        raw.0.extend_from_slice(&self.bytes);
        let mut hv = HeaderValue::from_bytes(raw.as_slice())
            .map_err(|_| AppTokenError::InvalidTokenHeader)?;
        hv.set_sensitive(true);
        Ok(hv)
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: valid mutable reference to an initialized u8.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// A minted installation token and its UTC expiry.
#[derive(Clone, Debug)]
pub struct MintedToken {
    pub token: SecretToken,
    pub expires_at: String,
    pub expires_epoch: u64,
}

/// Result of a token lookup/mint, distinguishing fresh upstream mints from cache hits.
#[derive(Clone, Debug)]
pub struct MintOutcome {
    pub minted: MintedToken,
    pub from_cache: bool,
}

/// Result of an enrichment token lookup/mint (`TokenPurpose::Enrich`), including whether
/// CI permissions (`statuses:read`, `checks:read`) were granted or degraded to PR-only (`#534`).
#[derive(Clone, Debug)]
pub struct EnrichMintOutcome {
    pub minted: MintedToken,
    pub from_cache: bool,
    pub ci_granted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppTokenError {
    KeyFileRead(String),
    KeyFilePermissions(String),
    KeyParse(String),
    JwtSign(String),
    MintTimeout,
    MintHttp(String),
    MintStatus(u16),
    MintResponse(String),
    MintScopeMismatch(String),
    InstallationNotFound(String),
    InvalidTokenHeader,
}

impl AppTokenError {
    /// Stable non-secret error code string for audit records.
    pub fn code_str(&self) -> &'static str {
        match self {
            Self::KeyFileRead(_) => "key_file_read",
            Self::KeyFilePermissions(_) => "key_file_permissions",
            Self::KeyParse(_) => "key_parse",
            Self::JwtSign(_) => "jwt_sign",
            Self::MintTimeout => "mint_timeout",
            Self::MintHttp(_) => "mint_http",
            Self::MintStatus(_) => "mint_http_status",
            Self::MintResponse(_) => "mint_response_invalid",
            Self::MintScopeMismatch(_) => "mint_scope_mismatch",
            Self::InstallationNotFound(_) => "installation_not_found",
            Self::InvalidTokenHeader => "invalid_token_header",
        }
    }
}

impl fmt::Display for AppTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyFileRead(m) => write!(f, "github_app key read error: {m}"),
            Self::KeyFilePermissions(m) => write!(f, "github_app key permissions error: {m}"),
            Self::KeyParse(m) => write!(f, "github_app key parse error: {m}"),
            Self::JwtSign(m) => write!(f, "github_app jwt sign error: {m}"),
            Self::MintTimeout => f.write_str("github_app installation token mint timed out"),
            Self::MintHttp(m) => write!(f, "github_app mint request failed: {m}"),
            Self::MintStatus(code) => write!(f, "github_app mint returned HTTP {code}"),
            Self::MintResponse(m) => write!(f, "github_app mint response invalid: {m}"),
            Self::MintScopeMismatch(m) => write!(f, "github_app mint scope mismatch: {m}"),
            Self::InstallationNotFound(target) => {
                write!(f, "github_app installation not found for {target:?}")
            }
            Self::InvalidTokenHeader => {
                f.write_str("github_app token contains invalid header bytes")
            }
        }
    }
}

impl std::error::Error for AppTokenError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    purpose: TokenPurpose,
    org_repo: String,
    scope: String,
}

struct CachedEntry {
    minted: MintedToken,
}

/// Canonical deterministic scope key for a sorted permissions map (e.g. `"contents=write,pull_requests=write"`).
fn canonical_scope_key(perms: &BTreeMap<&'static str, &'static str>) -> String {
    let mut out = String::new();
    for (i, (k, v)) in perms.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

/// Derive the minimal explicit GitHub App `permissions` map for a proxied REST or GraphQL
/// request using an explicit allowlist table.
///
/// Exact-path segment matching (`#531`): REST paths are split on `'/'` without stripping
/// trailing slashes. A trailing slash produces an extra empty segment (`segs.get(4) == Some(&"")`),
/// so non-canonical trailing-slash paths such as `POST /repos/{o}/{r}/pulls/` intentionally do
/// **not** match the exact `POST /repos/{o}/{r}/pulls` collection rule (`segs.get(4).is_none()`)
/// and do **not** receive `contents: read`. This exclusion is deliberate scope narrowing, not an
/// oversight.
///
/// Fails closed (`Err(AppTokenError::MintScopeMismatch)`) on any unknown REST endpoint/write,
/// unknown GraphQL mutation, unknown GraphQL query field, or unparseable GraphQL body.
pub fn derive_proxy_permissions(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<BTreeMap<&'static str, &'static str>, AppTokenError> {
    let mut perms = BTreeMap::new();
    let method_upper = method.trim().to_ascii_uppercase();
    let is_read = matches!(method_upper.as_str(), "GET" | "HEAD");
    let level = if is_read { "read" } else { "write" };

    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = raw_path.split('/').skip(1).collect();

    // 1. Explicit REST allowlist: /repos/<org>/<repo>[/<resource>...]
    if segs.len() >= 3 && segs[0] == "repos" {
        match segs.get(3).copied() {
            None if is_read => {
                perms.insert("metadata", "read");
            }
            None => {
                return Err(AppTokenError::MintScopeMismatch(format!(
                    "unsupported REST write on repository root: {method_upper} {raw_path}"
                )));
            }
            Some("issues") => {
                perms.insert("issues", level);
                // GitHub REST API shares object-scoped `/repos/{o}/{r}/issues/{n}` and
                // `/repos/{o}/{r}/issues/{n}/*` (comments, labels, reactions, events, assignees)
                // for both Issues and Pull Requests; when `{n}` is a PR, GitHub requires
                // `pull_requests` permission or returns 403. Keep collection `/repos/{o}/{r}/issues`
                // strictly `issues`-only for least privilege.
                let has_numeric_object_id = segs
                    .get(4)
                    .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
                if has_numeric_object_id {
                    perms.insert("pull_requests", level);
                }
            }
            Some("labels" | "milestones") => {
                // Repo-level `/repos/{o}/{r}/labels` and `/milestones` only require `issues`.
                perms.insert("issues", level);
            }
            Some("pulls") => {
                if !is_read && segs.get(5).copied() == Some("merge") {
                    perms.insert("pull_requests", "write");
                    perms.insert("contents", "write");
                } else if method_upper == "POST" && segs.get(4).is_none() {
                    // Creating a PR on a private repo (`POST /repos/{o}/{r}/pulls`) requires
                    // `contents: read` alongside `pull_requests: write` so GitHub can read
                    // head/base refs; otherwise GitHub returns `422 not all refs are readable` (#528).
                    // Exact-path match only: trailing-slash `POST /repos/{o}/{r}/pulls/` has
                    // `segs.get(4) == Some(&"")` and intentionally does NOT receive `contents: read` (#531).
                    perms.insert("pull_requests", "write");
                    perms.insert("contents", "read");
                } else {
                    perms.insert("pull_requests", level);
                }
            }
            Some("statuses") => {
                perms.insert("statuses", level);
            }
            Some("check-runs" | "check-suites") => {
                perms.insert("checks", level);
            }
            Some("actions") => {
                perms.insert("actions", level);
            }
            Some(
                "contents" | "git" | "commits" | "branches" | "releases" | "compare" | "tarball"
                | "zipball",
            ) => {
                perms.insert("contents", level);
            }
            Some(other) => {
                return Err(AppTokenError::MintScopeMismatch(format!(
                    "unmapped REST resource {other:?} for {method_upper} {raw_path}"
                )));
            }
        }
        return Ok(perms);
    }

    // 2. Explicit GraphQL allowlist: POST /graphql
    if method_upper == "POST" && raw_path.eq_ignore_ascii_case("/graphql") {
        let Some(bytes) = body else {
            return Err(AppTokenError::MintScopeMismatch(
                "GraphQL request missing body for permission derivation".into(),
            ));
        };

        // (a) GraphQL mutations: every mutation field MUST be in the explicit allowlist.
        if let Some(fields) = ap_core::github::extract_graphql_mutation_fields(bytes) {
            if fields.is_empty() {
                return Err(AppTokenError::MintScopeMismatch(
                    "empty GraphQL mutation selection".into(),
                ));
            }
            for f in &fields {
                match f.as_str() {
                    "mergePullRequest" => {
                        perms.insert("pull_requests", "write");
                        perms.insert("contents", "write");
                    }
                    "updateIssue" | "createIssue" | "closeIssue" | "reopenIssue" => {
                        perms.insert("issues", "write");
                    }
                    "addComment" | "addLabelsToLabelable" | "removeLabelsFromLabelable" => {
                        perms.insert("issues", "write");
                        perms.insert("pull_requests", "write");
                    }
                    "createPullRequest"
                    | "updatePullRequest"
                    | "closePullRequest"
                    | "reopenPullRequest"
                    | "addPullRequestReview"
                    | "submitPullRequestReview" => {
                        perms.insert("pull_requests", "write");
                    }
                    unknown => {
                        return Err(AppTokenError::MintScopeMismatch(format!(
                            "unmapped GraphQL mutation {unknown:?}"
                        )));
                    }
                }
            }
            return Ok(perms);
        }

        // (b) GraphQL queries: every expanded query field MUST be in the explicit read allowlist.
        if let Some(fields) = ap_core::github::extract_graphql_query_fields(bytes) {
            for f in &fields {
                match f.as_str() {
                    "repository.id"
                    | "repository.name"
                    | "repository.nameWithOwner"
                    | "repository.url"
                    | "repository.isPrivate"
                    | "repository.owner" => {
                        perms.insert("metadata", "read");
                    }
                    "repository.issue" | "repository.issues" | "repository.label"
                    | "repository.labels" => {
                        perms.insert("issues", "read");
                    }
                    "repository.pullRequest" | "repository.pullRequests" => {
                        perms.insert("pull_requests", "read");
                    }
                    "repository.object"
                    | "repository.defaultBranchRef"
                    | "repository.ref"
                    | "repository.refs"
                    | "repository.releases" => {
                        perms.insert("contents", "read");
                    }
                    unknown => {
                        return Err(AppTokenError::MintScopeMismatch(format!(
                            "unmapped GraphQL query field {unknown:?}"
                        )));
                    }
                }
            }
            if perms.is_empty() {
                return Err(AppTokenError::MintScopeMismatch(
                    "GraphQL query derived no permissions".into(),
                ));
            }
            return Ok(perms);
        }

        return Err(AppTokenError::MintScopeMismatch(
            "unparseable or unsupported GraphQL operation".into(),
        ));
    }

    Err(AppTokenError::MintScopeMismatch(format!(
        "unmapped proxy path for permission derivation: {method_upper} {raw_path}"
    )))
}

/// Shared singleflight state for one in-flight upstream mint.
///
/// Both `Ok(MintedToken)` and `Err(AppTokenError)` are broadcast to all waiters that joined
/// this flight, preventing upstream retry storms on 5xx errors.
struct InFlight {
    done: Notify,
    result: Mutex<Option<Result<MintedToken, AppTokenError>>>,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

impl InFlight {
    fn new() -> Self {
        Self {
            done: Notify::new(),
            result: Mutex::new(None),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn complete(&self, res: Result<MintedToken, AppTokenError>) {
        let mut guard = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            *guard = Some(res);
        }
        drop(guard);
        self.done.notify_waiters();
    }

    async fn wait(&self) -> Result<MintedToken, AppTokenError> {
        #[cfg(test)]
        let mut counted = false;
        loop {
            let notified = self.done.notified();
            {
                let guard = self.result.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(res) = guard.as_ref() {
                    return res.clone();
                }
            }
            #[cfg(test)]
            if !counted {
                counted = true;
                self.waiters
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            notified.await;
        }
    }
}

/// Ensures an in-flight entry is always published BEFORE removal under the `flights` lock,
/// even if the leader future is dropped/cancelled before completion (B11 F1).
struct FlightLeaderGuard<'a> {
    flights: &'a Mutex<HashMap<CacheKey, Arc<InFlight>>>,
    key: CacheKey,
    flight: Arc<InFlight>,
    finished: bool,
}

impl<'a> FlightLeaderGuard<'a> {
    fn finish(
        mut self,
        res: Result<MintedToken, AppTokenError>,
    ) -> Result<MintedToken, AppTokenError> {
        self.finished = true;
        // Hold `flights` mutex across BOTH `complete` and `remove` so no caller can enter
        // between removal and publication to spawn a second leader or observe an incomplete flight.
        let mut map = self.flights.lock().unwrap_or_else(|p| p.into_inner());
        self.flight.complete(res.clone());
        if map
            .get(&self.key)
            .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
        {
            map.remove(&self.key);
        }
        drop(map);
        res
    }
}

impl Drop for FlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut map = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            self.flight
                .complete(Err(AppTokenError::MintHttp("mint leader cancelled".into())));
            if map
                .get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                map.remove(&self.key);
            }
        }
    }
}

/// Normalized `scheme://host:effective_port` origin string for strict token-to-origin binding (`#498`).
pub fn normalized_origin(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some(format!(
        "{}://{host}:{port}",
        parsed.scheme().to_ascii_lowercase()
    ))
}

struct InstallationInFlight {
    notify: Notify,
    result: Mutex<Option<Result<u64, AppTokenError>>>,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

impl InstallationInFlight {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            result: Mutex::new(None),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn complete(&self, res: Result<u64, AppTokenError>) {
        let mut slot = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_none() {
            *slot = Some(res);
            drop(slot);
            self.notify.notify_waiters();
        }
    }

    async fn wait(&self) -> Result<u64, AppTokenError> {
        #[cfg(test)]
        let mut counted = false;
        loop {
            let notified = self.notify.notified();
            if let Some(res) = self
                .result
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                return res;
            }
            #[cfg(test)]
            if !counted {
                counted = true;
                self.waiters
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            notified.await;
        }
    }
}

struct InstallationFlightLeaderGuard<'a> {
    flights: &'a Mutex<HashMap<String, Arc<InstallationInFlight>>>,
    key: String,
    flight: Arc<InstallationInFlight>,
    finished: bool,
}

impl InstallationFlightLeaderGuard<'_> {
    fn finish(mut self, res: Result<u64, AppTokenError>) -> Result<u64, AppTokenError> {
        self.finished = true;
        {
            let mut map = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            self.flight.complete(res.clone());
            if map
                .get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                map.remove(&self.key);
            }
        }
        res
    }
}

impl Drop for InstallationFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut map = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            self.flight.complete(Err(AppTokenError::MintHttp(
                "installation discovery leader cancelled".into(),
            )));
            if map
                .get(&self.key)
                .is_some_and(|f| Arc::ptr_eq(f, &self.flight))
            {
                map.remove(&self.key);
            }
        }
    }
}

type InstallationCacheMap = HashMap<String, (std::time::Instant, Option<u64>)>;

struct AppBotLoginInFlight {
    notify: Notify,
    result: Mutex<Option<Option<String>>>,
}

impl AppBotLoginInFlight {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            result: Mutex::new(None),
        }
    }

    fn complete(&self, res: Option<String>) {
        let mut slot = self.result.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_none() {
            *slot = Some(res);
            drop(slot);
            self.notify.notify_waiters();
        }
    }

    async fn wait(&self) -> Option<String> {
        loop {
            let notified = self.notify.notified();
            if let Some(res) = self
                .result
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                return res;
            }
            notified.await;
        }
    }
}

struct AppBotLoginFlightGuard<'a> {
    slot: &'a Mutex<Option<Arc<AppBotLoginInFlight>>>,
    flight: Arc<AppBotLoginInFlight>,
    finished: bool,
}

impl AppBotLoginFlightGuard<'_> {
    fn finish(mut self, res: Option<String>) -> Option<String> {
        self.finished = true;
        let mut guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        self.flight.complete(res.clone());
        if guard.as_ref().is_some_and(|f| Arc::ptr_eq(f, &self.flight)) {
            *guard = None;
        }
        res
    }
}

impl Drop for AppBotLoginFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
            self.flight.complete(None);
            if guard.as_ref().is_some_and(|f| Arc::ptr_eq(f, &self.flight)) {
                *guard = None;
            }
        }
    }
}

/// GitHub App token minter with scope-isolated caching and true singleflight coalescing.
pub struct AppTokenProvider {
    cfg: GitHubApp,
    key_pair: Arc<RsaKeyPair>,
    rng: SystemRandom,
    client: reqwest::Client,
    cache: Mutex<HashMap<CacheKey, CachedEntry>>,
    flights: Mutex<HashMap<CacheKey, Arc<InFlight>>>,
    installation_cache: Mutex<InstallationCacheMap>,
    installation_flights: Mutex<HashMap<String, Arc<InstallationInFlight>>>,
    enrich_ci_unsupported: Mutex<HashMap<String, std::time::Instant>>,
    app_bot_login_cache: Mutex<Option<(std::time::Instant, String)>>,
    app_bot_login_flight: Mutex<Option<Arc<AppBotLoginInFlight>>>,
}

impl fmt::Debug for AppTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppTokenProvider")
            .field("app_id", &self.cfg.app_id)
            .field("installation_id", &self.cfg.installation_id)
            .field("api_base_url", &self.cfg.api_base_url)
            .finish()
    }
}

impl AppTokenProvider {
    /// Load the RSA private key from `cfg.private_key_file` (strictly requiring `0600` or `0400`
    /// on Unix) and construct a provider with its own dedicated mint `reqwest::Client`
    /// (`pool_max_idle_per_host(0)`, never shared with passthrough traffic).
    pub fn from_config(cfg: &GitHubApp) -> Result<Self, AppTokenError> {
        let client = build_mint_client()?;
        let path = Path::new(&cfg.private_key_file);
        let meta = std::fs::metadata(path)
            .map_err(|e| AppTokenError::KeyFileRead(format!("{}: {e}", path.display())))?;
        if !meta.is_file() {
            return Err(AppTokenError::KeyFileRead(format!(
                "{}: not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if !matches!(mode, 0o600 | 0o400) {
                return Err(AppTokenError::KeyFilePermissions(format!(
                    "{}: mode {mode:04o} is not allowed; require strictly 0600 or 0400",
                    path.display()
                )));
            }
        }
        let pem = ZeroizeBytes(
            std::fs::read(path)
                .map_err(|e| AppTokenError::KeyFileRead(format!("{}: {e}", path.display())))?,
        );
        Self::from_pem_bytes(cfg.clone(), pem.as_slice(), client)
    }

    /// Construct a provider directly from PEM bytes (PKCS#1 or PKCS#8).
    pub fn from_pem_bytes(
        cfg: GitHubApp,
        pem: &[u8],
        client: reqwest::Client,
    ) -> Result<Self, AppTokenError> {
        let key_pair = parse_rsa_pem(pem)?;
        Ok(Self {
            cfg,
            key_pair: Arc::new(key_pair),
            rng: SystemRandom::new(),
            client,
            cache: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            installation_cache: Mutex::new(HashMap::new()),
            installation_flights: Mutex::new(HashMap::new()),
            enrich_ci_unsupported: Mutex::new(HashMap::new()),
            app_bot_login_cache: Mutex::new(None),
            app_bot_login_flight: Mutex::new(None),
        })
    }

    /// Resolve the installation ID for `org` (case-insensitive per-org override, falling back
    /// to the default `installation_id`).
    pub fn installation_id_for_org(&self, org: &str) -> u64 {
        for (k, &v) in &self.cfg.installations {
            if k.eq_ignore_ascii_case(org) {
                return v;
            }
        }
        self.cfg.installation_id
    }

    /// Normalized origin (`scheme://host:effective_port`) of this provider's `api_base_url`.
    pub fn api_origin(&self) -> Option<String> {
        normalized_origin(&self.cfg.api_base_url)
    }

    /// Returns `true` iff `upstream_url` has the exact same normalized origin as this provider's
    /// `api_base_url`. Tokens minted by this provider MUST NOT be sent to any other origin (`#498`).
    pub fn matches_upstream_origin(&self, upstream_url: &str) -> bool {
        match (self.api_origin(), normalized_origin(upstream_url)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Sign a short-lived RS256 GitHub App JWT (`iat = now - 60`, `exp = now + 600`).
    pub fn sign_jwt(&self, now_secs: u64) -> Result<SecretToken, AppTokenError> {
        let iat = now_secs.saturating_sub(JWT_BACKDATE_SECS);
        let exp = now_secs.saturating_add(JWT_LIFETIME_SECS);
        let header = ZeroizeString(URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#));
        let payload_json = ZeroizeString(format!(
            r#"{{"iat":{iat},"exp":{exp},"iss":"{}"}}"#,
            self.cfg.app_id
        ));
        let payload = ZeroizeString(URL_SAFE_NO_PAD.encode(payload_json.as_str().as_bytes()));
        let signing_input = ZeroizeString(format!("{}.{}", header.as_str(), payload.as_str()));
        let mut sig = ZeroizeBytes(vec![0u8; self.key_pair.public().modulus_len()]);
        self.key_pair
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_input.as_str().as_bytes(),
                sig.as_mut_slice(),
            )
            .map_err(|_| AppTokenError::JwtSign("RSA_PKCS1_SHA256 sign failed".into()))?;
        let sig_b64 = ZeroizeString(URL_SAFE_NO_PAD.encode(sig.as_slice()));
        Ok(SecretToken::new(format!(
            "{}.{}",
            signing_input.as_str(),
            sig_b64.as_str()
        )))
    }

    /// Mint (or return cached) repo-scoped, explicitly permission-scoped installation token for
    /// proxied REST/GraphQL requests.
    pub async fn mint_for_proxy(
        &self,
        org: &str,
        repo: &str,
        perms: &BTreeMap<&'static str, &'static str>,
    ) -> Result<MintOutcome, AppTokenError> {
        if perms.is_empty() {
            return Err(AppTokenError::MintScopeMismatch(
                "proxy mint requires explicit non-empty permissions".into(),
            ));
        }
        let key = CacheKey {
            purpose: TokenPurpose::Proxy,
            org_repo: format!("{org}/{repo}").to_ascii_lowercase(),
            scope: canonical_scope_key(perms),
        };
        let installation_id = self.installation_id_for_org(org);
        self.get_or_mint_with_installation(key, installation_id, repo, perms, None)
            .await
    }

    /// Mint (or return cached) single-repo, `contents`-only installation token for `/api/v1/vend/git`.
    pub async fn mint_for_vend(
        &self,
        org: &str,
        repo: &str,
        perm: GitPermission,
    ) -> Result<MintOutcome, AppTokenError> {
        let mut perms = BTreeMap::new();
        perms.insert("contents", perm.level());
        let key = CacheKey {
            purpose: TokenPurpose::Vend,
            org_repo: format!("{org}/{repo}").to_ascii_lowercase(),
            scope: canonical_scope_key(&perms),
        };
        let installation_id = self.installation_id_for_org(org);
        self.get_or_mint_with_installation(key, installation_id, repo, &perms, None)
            .await
    }

    /// Lookup a fresh entry in `installation_cache` keyed by normalized `owner/repo` (`#498`).
    fn lookup_installation_cache(
        &self,
        repo_key: &str,
        now: std::time::Instant,
    ) -> Option<Result<u64, AppTokenError>> {
        let mut cache = self
            .installation_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (ts, val) = *cache.get(repo_key)?;
        let ttl = if val.is_some() {
            INSTALLATION_CACHE_HIT_TTL
        } else {
            INSTALLATION_CACHE_MISS_TTL
        };
        if now.saturating_duration_since(ts) < ttl {
            return Some(match val {
                Some(id) => Ok(id),
                None => Err(AppTokenError::InstallationNotFound(repo_key.to_string())),
            });
        }
        cache.remove(repo_key);
        None
    }

    fn store_installation_cache(
        &self,
        repo_key: String,
        val: Option<u64>,
        now: std::time::Instant,
    ) {
        let mut cache = self
            .installation_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES && !cache.contains_key(&repo_key) {
            cache.retain(|_, (ts, v)| {
                let ttl = if v.is_some() {
                    INSTALLATION_CACHE_HIT_TTL
                } else {
                    INSTALLATION_CACHE_MISS_TTL
                };
                now.saturating_duration_since(*ts) < ttl
            });
            if cache.len() >= MAX_CACHE_ENTRIES {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(repo_key, (now, val));
    }

    /// Resolve the GitHub App installation ID for `org/repo` for card title enrichment (`#498`):
    /// 1. Explicit `[github_app.installations]` entry for `org` (zero extra HTTP calls).
    /// 2. In-memory `installation_cache` keyed strictly by `owner/repo` (5-min hit TTL, 60s
    ///    negative TTL on 404 so a 404 on one repo never poisons other repos under the same owner).
    /// 3. Singleflight-coalesced `GET /repos/{org}/{repo}/installation` authenticated with App JWT.
    ///    Transient errors (500/403/429/timeout/malformed/`id == 0`) are NOT negatively cached.
    pub async fn resolve_installation_for_enrich(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<u64, AppTokenError> {
        let budget = Duration::from_secs(self.cfg.mint_timeout_secs).min(ENRICH_MINT_DEADLINE);
        let deadline = tokio::time::Instant::now() + budget;
        match tokio::time::timeout_at(
            deadline,
            self.resolve_installation_for_enrich_inner(org, repo, Some(deadline)),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(AppTokenError::MintTimeout),
        }
    }

    async fn resolve_installation_for_enrich_inner(
        &self,
        org: &str,
        repo: &str,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<u64, AppTokenError> {
        validate_repo_segment(org).map_err(|e| AppTokenError::MintResponse(e.to_string()))?;
        validate_repo_segment(repo).map_err(|e| AppTokenError::MintResponse(e.to_string()))?;
        for (k, &v) in &self.cfg.installations {
            if k.eq_ignore_ascii_case(org) && v > 0 {
                return Ok(v);
            }
        }
        let repo_key = format!("{org}/{repo}").to_ascii_lowercase();
        let now_inst = std::time::Instant::now();
        if let Some(cached) = self.lookup_installation_cache(&repo_key, now_inst) {
            return cached;
        }

        enum DiscoveryRole {
            Cached(Result<u64, AppTokenError>),
            Waiter(Arc<InstallationInFlight>),
            Leader(Arc<InstallationInFlight>),
        }
        let role = {
            let mut flights = self
                .installation_flights
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = flights.get(&repo_key) {
                DiscoveryRole::Waiter(Arc::clone(existing))
            } else if let Some(cached) =
                self.lookup_installation_cache(&repo_key, std::time::Instant::now())
            {
                DiscoveryRole::Cached(cached)
            } else {
                let flight = Arc::new(InstallationInFlight::new());
                flights.insert(repo_key.clone(), Arc::clone(&flight));
                DiscoveryRole::Leader(flight)
            }
        };

        match role {
            DiscoveryRole::Cached(res) => res,
            DiscoveryRole::Waiter(flight) => flight.wait().await,
            DiscoveryRole::Leader(flight) => {
                let leader = InstallationFlightLeaderGuard {
                    flights: &self.installation_flights,
                    key: repo_key.clone(),
                    flight,
                    finished: false,
                };
                let res = self
                    .discover_installation_upstream(org, repo, &repo_key, deadline)
                    .await;
                let now_done = std::time::Instant::now();
                match &res {
                    Ok(id) => self.store_installation_cache(repo_key.clone(), Some(*id), now_done),
                    Err(AppTokenError::InstallationNotFound(_)) => {
                        self.store_installation_cache(repo_key.clone(), None, now_done);
                    }
                    Err(_) => {}
                }
                leader.finish(res)
            }
        }
    }

    fn effective_timeout(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Duration, AppTokenError> {
        let configured = Duration::from_secs(self.cfg.mint_timeout_secs);
        match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(AppTokenError::MintTimeout);
                }
                Ok(rem.min(configured))
            }
            None => Ok(configured),
        }
    }

    async fn discover_installation_upstream(
        &self,
        org: &str,
        repo: &str,
        repo_key: &str,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<u64, AppTokenError> {
        let now_secs = unix_now_secs();
        let jwt = self.sign_jwt(now_secs)?;
        let auth_header = jwt.to_bearer_header()?;
        let base = self.cfg.api_base_url.trim_end_matches('/');
        let url = format!("{base}/repos/{org}/{repo}/installation");
        let timeout = self.effective_timeout(deadline)?;
        let req = self
            .client
            .get(url)
            .header(http::header::AUTHORIZATION, auth_header)
            .header(http::header::ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header(http::header::USER_AGENT, "oab-sentinel");
        let resp = tokio::time::timeout(timeout, req.send())
            .await
            .map_err(|_| AppTokenError::MintTimeout)?
            .map_err(|e| AppTokenError::MintHttp(e.to_string()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(AppTokenError::InstallationNotFound(repo_key.to_string()));
        }
        if !status.is_success() {
            return Err(AppTokenError::MintStatus(status.as_u16()));
        }
        let body_timeout = self.effective_timeout(deadline)?;
        let (owned_resp, _) = read_mint_response_frames(resp, body_timeout).await?;
        #[derive(Deserialize)]
        struct InstallResp {
            id: u64,
        }
        let parsed: InstallResp = serde_json::from_slice(owned_resp.as_slice())
            .map_err(|e| AppTokenError::MintResponse(format!("invalid installation JSON: {e}")))?;
        if parsed.id == 0 {
            return Err(AppTokenError::MintResponse(
                "installation id must be non-zero".into(),
            ));
        }
        Ok(parsed.id)
    }

    fn is_enrich_ci_unsupported(&self, repo_key: &str, now: std::time::Instant) -> bool {
        let mut map = self
            .enrich_ci_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(&ts) = map.get(repo_key) else {
            return false;
        };
        if now.saturating_duration_since(ts) < ENRICH_CI_UNSUPPORTED_TTL {
            true
        } else {
            map.remove(repo_key);
            false
        }
    }

    fn mark_enrich_ci_unsupported(&self, repo_key: String, now: std::time::Instant) {
        let mut map = self
            .enrich_ci_unsupported
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&repo_key) {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < ENRICH_CI_UNSUPPORTED_TTL);
            if map.len() >= MAX_CACHE_ENTRIES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(repo_key, now);
    }

    /// Return the cached GitHub App bot login (`<slug>[bot]`) without network I/O (`#534`).
    pub fn cached_bot_login(&self) -> Option<String> {
        let now = std::time::Instant::now();
        let mut guard = self
            .app_bot_login_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some((ts, ref login)) = *guard {
            if now.saturating_duration_since(ts) < APP_BOT_LOGIN_CACHE_TTL {
                return Some(login.clone());
            }
            *guard = None;
        }
        None
    }

    /// Resolve and cache the GitHub App's bot login (`<slug>[bot]`) via `GET /app` authenticated
    /// with an RS256 App JWT (`#534`). Singleflight-coalesced; transient errors are never
    /// negatively cached.
    pub async fn resolve_bot_login(&self) -> Option<String> {
        if let Some(cached) = self.cached_bot_login() {
            return Some(cached);
        }

        enum Role {
            Cached(String),
            Waiter(Arc<AppBotLoginInFlight>),
            Leader(Arc<AppBotLoginInFlight>),
        }
        let role = {
            let mut slot = self
                .app_bot_login_flight
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = slot.as_ref() {
                Role::Waiter(Arc::clone(existing))
            } else if let Some(cached) = self.cached_bot_login() {
                Role::Cached(cached)
            } else {
                let flight = Arc::new(AppBotLoginInFlight::new());
                *slot = Some(Arc::clone(&flight));
                Role::Leader(flight)
            }
        };

        match role {
            Role::Cached(login) => Some(login),
            Role::Waiter(flight) => flight.wait().await,
            Role::Leader(flight) => {
                let leader = AppBotLoginFlightGuard {
                    slot: &self.app_bot_login_flight,
                    flight,
                    finished: false,
                };
                let res = self.fetch_app_bot_login_upstream().await;
                if let Some(ref login) = res {
                    let mut cache = self
                        .app_bot_login_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    *cache = Some((std::time::Instant::now(), login.clone()));
                }
                leader.finish(res)
            }
        }
    }

    async fn fetch_app_bot_login_upstream(&self) -> Option<String> {
        let budget = Duration::from_secs(self.cfg.mint_timeout_secs).min(ENRICH_MINT_DEADLINE);
        let deadline = tokio::time::Instant::now() + budget;
        let now_secs = unix_now_secs();
        let jwt = self.sign_jwt(now_secs).ok()?;
        let auth_header = jwt.to_bearer_header().ok()?;
        let base = self.cfg.api_base_url.trim_end_matches('/');
        let url = format!("{base}/app");
        let timeout = self.effective_timeout(Some(deadline)).ok()?;
        let req = self
            .client
            .get(url)
            .header(http::header::AUTHORIZATION, auth_header)
            .header(http::header::ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header(http::header::USER_AGENT, "oab-sentinel");
        let resp = tokio::time::timeout(timeout, req.send()).await.ok()?.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body_timeout = self.effective_timeout(Some(deadline)).ok()?;
        let (owned_resp, _) = read_mint_response_frames(resp, body_timeout).await.ok()?;
        #[derive(Deserialize)]
        struct AppResp {
            slug: Option<String>,
        }
        let parsed: AppResp = serde_json::from_slice(owned_resp.as_slice()).ok()?;
        let slug = parsed.slug?;
        let raw_login = format!("{slug}[bot]");
        crate::card_display::sanitize_github_login(&raw_login)
    }

    /// Mint (or return cached) single-repo, strictly read-only installation token for card title
    /// enrichment (`TokenPurpose::Enrich`, `#498`).
    ///
    /// Exact minimal permission sets:
    /// - Issue routes (`is_issue = true`): `{"issues": "read"}`
    /// - Merge PR routes (`is_issue = false, include_ci = true`):
    ///   `{"pull_requests": "read", "statuses": "read", "checks": "read"}`
    ///   (automatically degrades to `{"pull_requests": "read"}` if GitHub returns HTTP 422 because
    ///   the installation lacks `checks`/`statuses` read permissions, `#534`)
    /// - Non-merge PR routes (`is_issue = false, include_ci = false`):
    ///   `{"pull_requests": "read"}`
    pub async fn mint_for_enrich(
        &self,
        org: &str,
        repo: &str,
        is_issue: bool,
        include_ci: bool,
    ) -> Result<MintOutcome, AppTokenError> {
        let outcome = self
            .mint_for_enrich_with_meta(org, repo, is_issue, include_ci)
            .await?;
        Ok(MintOutcome {
            minted: outcome.minted,
            from_cache: outcome.from_cache,
        })
    }

    /// Same as [`Self::mint_for_enrich`], returning [`EnrichMintOutcome`] with `ci_granted` so the
    /// enrichment caller can skip CI sub-calls when `include_ci` was downgraded on HTTP 422 (`#534`).
    pub async fn mint_for_enrich_with_meta(
        &self,
        org: &str,
        repo: &str,
        is_issue: bool,
        include_ci: bool,
    ) -> Result<EnrichMintOutcome, AppTokenError> {
        validate_repo_segment(org).map_err(|e| AppTokenError::MintResponse(e.to_string()))?;
        validate_repo_segment(repo).map_err(|e| AppTokenError::MintResponse(e.to_string()))?;
        let repo_key = format!("{org}/{repo}").to_ascii_lowercase();
        let effective_include_ci = !is_issue
            && include_ci
            && !self.is_enrich_ci_unsupported(&repo_key, std::time::Instant::now());
        let mut perms = BTreeMap::new();
        if is_issue {
            perms.insert("issues", "read");
        } else {
            perms.insert("pull_requests", "read");
            if effective_include_ci {
                perms.insert("statuses", "read");
                perms.insert("checks", "read");
            }
        }
        let key = CacheKey {
            purpose: TokenPurpose::Enrich,
            org_repo: repo_key.clone(),
            scope: canonical_scope_key(&perms),
        };
        // Check token cache BEFORE calling installation discovery (`#498` R3 Blocker 2):
        // a valid cached token (55m lifetime) must never pay an extra discovery round-trip
        // or fail when the 5m installation cache expires and discovery is transiently down.
        if let Some(hit) = self.lookup_fresh(&key, unix_now_secs()) {
            return Ok(EnrichMintOutcome {
                minted: hit,
                from_cache: true,
                ci_granted: effective_include_ci,
            });
        }
        // Enforce a short overall deadline (<= 2s) across discovery + mint so a slow upstream
        // cannot hold one of the 4 enrichment permits for tens of seconds (`#498` R3 Blocker 1).
        let budget = Duration::from_secs(self.cfg.mint_timeout_secs).min(ENRICH_MINT_DEADLINE);
        let deadline = tokio::time::Instant::now() + budget;
        match tokio::time::timeout_at(deadline, async {
            let installation_id = self
                .resolve_installation_for_enrich_inner(org, repo, Some(deadline))
                .await?;
            match self
                .get_or_mint_with_installation(key, installation_id, repo, &perms, Some(deadline))
                .await
            {
                Ok(outcome) => Ok(EnrichMintOutcome {
                    minted: outcome.minted,
                    from_cache: outcome.from_cache,
                    ci_granted: effective_include_ci,
                }),
                Err(AppTokenError::MintStatus(422)) if !is_issue && effective_include_ci => {
                    // Installation lacks `checks`/`statuses` read permissions; degrade cleanly
                    // to `pull_requests: read` only so private-repo merge cards still resolve
                    // PR title, author, head_sha, diff_stat, and visibility (#534).
                    self.mark_enrich_ci_unsupported(repo_key.clone(), std::time::Instant::now());
                    let mut fallback_perms = BTreeMap::new();
                    fallback_perms.insert("pull_requests", "read");
                    let fallback_key = CacheKey {
                        purpose: TokenPurpose::Enrich,
                        org_repo: repo_key,
                        scope: canonical_scope_key(&fallback_perms),
                    };
                    let outcome = self
                        .get_or_mint_with_installation(
                            fallback_key,
                            installation_id,
                            repo,
                            &fallback_perms,
                            Some(deadline),
                        )
                        .await?;
                    Ok(EnrichMintOutcome {
                        minted: outcome.minted,
                        from_cache: outcome.from_cache,
                        ci_granted: false,
                    })
                }
                Err(err) => Err(err),
            }
        })
        .await
        {
            Ok(res) => res,
            Err(_) => Err(AppTokenError::MintTimeout),
        }
    }

    async fn get_or_mint_with_installation(
        &self,
        key: CacheKey,
        installation_id: u64,
        repo: &str,
        perms: &BTreeMap<&'static str, &'static str>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<MintOutcome, AppTokenError> {
        let now = unix_now_secs();
        if let Some(hit) = self.lookup_fresh(&key, now) {
            return Ok(MintOutcome {
                minted: hit,
                from_cache: true,
            });
        }

        enum FlightRole {
            Cached(MintedToken),
            Waiter(Arc<InFlight>),
            Leader(Arc<InFlight>),
        }
        let role = {
            let mut flights = self.flights.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = flights.get(&key) {
                FlightRole::Waiter(Arc::clone(existing))
            } else if let Some(hit) = self.lookup_fresh(&key, unix_now_secs()) {
                FlightRole::Cached(hit)
            } else {
                let flight = Arc::new(InFlight::new());
                flights.insert(key.clone(), Arc::clone(&flight));
                FlightRole::Leader(flight)
            }
        };

        match role {
            FlightRole::Cached(hit) => Ok(MintOutcome {
                minted: hit,
                from_cache: true,
            }),
            FlightRole::Waiter(flight) => flight.wait().await.map(|minted| MintOutcome {
                minted,
                from_cache: true,
            }),
            FlightRole::Leader(flight) => {
                let leader = FlightLeaderGuard {
                    flights: &self.flights,
                    key: key.clone(),
                    flight,
                    finished: false,
                };
                let now = unix_now_secs();
                let res = self
                    .mint_upstream_with_installation(installation_id, repo, perms, now, deadline)
                    .await;
                if let Ok(ref minted) = res {
                    self.store_cache(key, minted.clone(), now);
                }
                leader.finish(res).map(|minted| MintOutcome {
                    minted,
                    from_cache: false,
                })
            }
        }
    }

    fn lookup_fresh(&self, key: &CacheKey, now: u64) -> Option<MintedToken> {
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let entry = cache.get(key)?;
        if now.saturating_add(self.cfg.token_refresh_margin_secs) < entry.minted.expires_epoch {
            Some(entry.minted.clone())
        } else {
            None
        }
    }

    fn store_cache(&self, key: CacheKey, minted: MintedToken, now: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES && !cache.contains_key(&key) {
            let margin = self.cfg.token_refresh_margin_secs;
            cache.retain(|_, e| now.saturating_add(margin) < e.minted.expires_epoch);
            if cache.len() >= MAX_CACHE_ENTRIES {
                if let Some(oldest_key) = cache
                    .iter()
                    .min_by_key(|(_, e)| e.minted.expires_epoch)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest_key);
                }
            }
        }
        cache.insert(key, CachedEntry { minted });
    }

    async fn mint_upstream_with_installation(
        &self,
        installation_id: u64,
        expected_repo: &str,
        requested_perms: &BTreeMap<&'static str, &'static str>,
        now: u64,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<MintedToken, AppTokenError> {
        let jwt = self.sign_jwt(now)?;
        let auth_header = jwt.to_bearer_header()?;
        let base = self.cfg.api_base_url.trim_end_matches('/');
        let url = format!("{base}/app/installations/{installation_id}/access_tokens");
        let body = serde_json::json!({
            "repositories": [expected_repo],
            "permissions": requested_perms,
        });
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| AppTokenError::MintResponse(format!("serialize request: {e}")))?;

        let timeout = self.effective_timeout(deadline)?;
        let req = self
            .client
            .post(url)
            .header(http::header::AUTHORIZATION, auth_header)
            .header(http::header::ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header(http::header::USER_AGENT, "oab-sentinel")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONNECTION, "close")
            .body(body_bytes);

        let resp = tokio::time::timeout(timeout, req.send())
            .await
            .map_err(|_| AppTokenError::MintTimeout)?
            .map_err(|e| AppTokenError::MintHttp(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(AppTokenError::MintStatus(status.as_u16()));
        }

        // Consume the HTTP response frame by frame via `resp.chunk()` into an RAII `ZeroizeBytes`
        // accumulator with best-effort in-place `try_into_mut()` frame zeroization, using the
        // dedicated mint client (Route B, `#476#issuecomment-8169951515`).
        let body_timeout = self.effective_timeout(deadline)?;
        let (owned_resp, _frame_count) = read_mint_response_frames(resp, body_timeout).await?;

        #[derive(Deserialize)]
        struct MintRepo {
            name: String,
        }
        #[derive(Deserialize)]
        struct MintResp {
            token: String,
            expires_at: String,
            #[serde(default)]
            repository_selection: Option<String>,
            #[serde(default)]
            repositories: Option<Vec<MintRepo>>,
            #[serde(default)]
            permissions: Option<BTreeMap<String, String>>,
        }
        let parsed: MintResp = serde_json::from_slice(owned_resp.as_slice())
            .map_err(|e| AppTokenError::MintResponse(format!("invalid JSON: {e}")))?;
        let token = SecretToken::new(parsed.token);
        if token.as_str().is_empty() {
            return Err(AppTokenError::MintResponse("empty token".into()));
        }

        // 1. Verify repository_selection == "selected" (reject wildcard / "all" / missing).
        if parsed.repository_selection.as_deref() != Some("selected") {
            return Err(AppTokenError::MintScopeMismatch(format!(
                "expected repository_selection=selected, got {:?}",
                parsed.repository_selection
            )));
        }

        // 2. Require `repositories` to be present and contain ONLY the exact requested repo (B11 F3).
        let Some(ref repos) = parsed.repositories else {
            return Err(AppTokenError::MintScopeMismatch(
                "missing repositories list in repo-scoped access_tokens response".into(),
            ));
        };
        if repos.len() != 1 || !repos[0].name.eq_ignore_ascii_case(expected_repo) {
            return Err(AppTokenError::MintScopeMismatch(format!(
                "expected single repository {expected_repo:?}, got {} entries",
                repos.len()
            )));
        }

        // 3. Verify granted permissions strictly match requested permissions in BOTH directions:
        //    - Every requested permission MUST be present with the exact requested level.
        //    - No extra permissions are allowed except GitHub's implicit `metadata: read` baseline.
        let Some(ref granted_perms) = parsed.permissions else {
            return Err(AppTokenError::MintScopeMismatch(
                "missing permissions in GitHub access_tokens response".into(),
            ));
        };
        for (&req_name, &req_level) in requested_perms {
            match granted_perms.get(req_name) {
                Some(granted_level) if granted_level == req_level => {}
                Some(granted_level) => {
                    return Err(AppTokenError::MintScopeMismatch(format!(
                        "permission mismatch for {req_name}: requested {req_level}, got {granted_level}"
                    )));
                }
                None => {
                    return Err(AppTokenError::MintScopeMismatch(format!(
                        "missing requested permission {req_name}:{req_level} in response"
                    )));
                }
            }
        }
        for (perm_name, granted_level) in granted_perms {
            if perm_name == "metadata" && granted_level == "read" {
                continue;
            }
            let Some(&req_level) = requested_perms.get(perm_name.as_str()) else {
                return Err(AppTokenError::MintScopeMismatch(format!(
                    "unexpected granted permission {perm_name}:{granted_level}"
                )));
            };
            if granted_level != req_level {
                return Err(AppTokenError::MintScopeMismatch(format!(
                    "permission mismatch for {perm_name}: requested {req_level}, got {granted_level}"
                )));
            }
        }

        // 4. Verify expires_at is valid RFC 3339 UTC and strictly within (now, now + 90 minutes].
        let expires_epoch = parse_rfc3339_utc_secs(&parsed.expires_at)
            .ok_or_else(|| AppTokenError::MintResponse("invalid expires_at timestamp".into()))?;
        if expires_epoch <= now || expires_epoch > now.saturating_add(MAX_TOKEN_TTL_SECS) {
            return Err(AppTokenError::MintScopeMismatch(format!(
                "expires_at {} outside allowed (now, now+90m] window",
                parsed.expires_at
            )));
        }

        Ok(MintedToken {
            token,
            expires_at: parsed.expires_at,
            expires_epoch,
        })
    }
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Format a Unix epoch second as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
#[cfg(test)]
pub(crate) fn format_rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Parse an RSA private key from PEM bytes (supports both PKCS#1 `RSA PRIVATE KEY` and
/// PKCS#8 `PRIVATE KEY`). All intermediate base64 and DER buffers are zeroized on drop.
fn parse_rsa_pem(pem: &[u8]) -> Result<RsaKeyPair, AppTokenError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| AppTokenError::KeyParse("PEM is not valid UTF-8".into()))?;

    let (is_pkcs1, b64) = if let Some(inner) = extract_pem_block(
        text,
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----END RSA PRIVATE KEY-----",
    ) {
        (true, ZeroizeString(inner))
    } else if let Some(inner) = extract_pem_block(
        text,
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
    ) {
        (false, ZeroizeString(inner))
    } else {
        return Err(AppTokenError::KeyParse(
            "expected BEGIN RSA PRIVATE KEY or BEGIN PRIVATE KEY block".into(),
        ));
    };

    let der = ZeroizeBytes(
        STANDARD
            .decode(b64.as_str().as_bytes())
            .map_err(|e| AppTokenError::KeyParse(format!("base64 decode failed: {e}")))?,
    );

    if is_pkcs1 {
        RsaKeyPair::from_der(der.as_slice())
    } else {
        RsaKeyPair::from_pkcs8(der.as_slice())
    }
    .map_err(|e| AppTokenError::KeyParse(format!("RSA key rejected: {e:?}")))
}

fn extract_pem_block(text: &str, begin: &str, end: &str) -> Option<String> {
    let start = text.find(begin)? + begin.len();
    let rest = &text[start..];
    let stop = rest.find(end)?;
    let body: String = rest[..stop]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if body.is_empty() {
        None
    } else {
        Some(body)
    }
}

/// Strictly validate a single GitHub `<org>` or `<repo>` segment.
pub fn validate_repo_segment(seg: &str) -> Result<(), &'static str> {
    if seg.is_empty() || seg.len() > MAX_SEGMENT_LEN {
        return Err("segment length must be 1..=100");
    }
    if seg == "." || seg == ".." || seg.contains("..") {
        return Err("path traversal segment is forbidden");
    }
    if seg.starts_with('.') || seg.ends_with('.') {
        return Err("segment must not start or end with '.'");
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("segment contains forbidden characters");
    }
    Ok(())
}

/// Strictly validate a canonical `<org>/<repo>` identifier for `/api/v1/vend/git`.
pub fn parse_and_validate_repo(input: &str) -> Result<(String, String), &'static str> {
    if input.contains('%') || input.contains('?') || input.contains('#') || input.contains('\\') {
        return Err("repo contains forbidden delimiters or percent-encoding");
    }
    let mut parts = input.split('/');
    let Some(org) = parts.next() else {
        return Err("missing org");
    };
    let Some(repo) = parts.next() else {
        return Err("expected <org>/<repo>");
    };
    if parts.next().is_some() {
        return Err("repo must contain exactly one '/'");
    }
    if repo.ends_with(".git") {
        return Err("repo must not include .git suffix");
    }
    validate_repo_segment(org)?;
    validate_repo_segment(repo)?;
    Ok((org.to_string(), repo.to_string()))
}

/// Extract `(org, repo)` from a proxied GitHub REST path (`/repos/<org>/<repo>...`) or
/// GraphQL JSON body (`variables.owner`/`repositoryOwner` + `variables.name`/`repo`/`repositoryName`).
pub fn extract_github_repo(path: &str, body: Option<&[u8]>) -> Option<(String, String)> {
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = raw_path.split('/').skip(1).collect();
    if segs.len() >= 3 && segs[0] == "repos" {
        let org = segs[1];
        let repo = segs[2];
        if validate_repo_segment(org).is_ok() && validate_repo_segment(repo).is_ok() {
            return Some((org.to_string(), repo.to_string()));
        }
        return None;
    }

    if raw_path.eq_ignore_ascii_case("/graphql") {
        let bytes = body?;
        let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let vars = val.get("variables")?.as_object()?;
        let owner = vars
            .get("owner")
            .or_else(|| vars.get("repositoryOwner"))
            .or_else(|| vars.get("repoOwner"))
            .and_then(|v| v.as_str())?;
        let repo = vars
            .get("repo")
            .or_else(|| vars.get("name"))
            .or_else(|| vars.get("repositoryName"))
            .and_then(|v| v.as_str())?;
        if validate_repo_segment(owner).is_ok() && validate_repo_segment(repo).is_ok() {
            return Some((owner.to_string(), repo.to_string()));
        }
    }
    None
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional seconds)
/// into Unix epoch seconds.
pub fn parse_rfc3339_utc_secs(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    let (date, time_part) = s.split_once('T')?;
    let time_hms = time_part.split('.').next()?;
    if date.len() != 10 || time_hms.len() != 8 {
        return None;
    }
    if date.as_bytes()[4] != b'-'
        || date.as_bytes()[7] != b'-'
        || time_hms.as_bytes()[2] != b':'
        || time_hms.as_bytes()[5] != b':'
    {
        return None;
    }
    let parse_u = |slice: &str| -> Option<i64> {
        if slice.bytes().all(|b| b.is_ascii_digit()) {
            slice.parse().ok()
        } else {
            None
        }
    };
    let y = parse_u(&date[0..4])?;
    let m = u32::try_from(parse_u(&date[5..7])?).ok()?;
    let d = u32::try_from(parse_u(&date[8..10])?).ok()?;
    let hh = parse_u(&time_hms[0..2])?;
    let mm = parse_u(&time_hms[3..5])?;
    let ss = parse_u(&time_hms[6..8])?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=59).contains(&ss) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let secs = days.checked_mul(86_400)? + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).ok()
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use std::process::Command;

    /// Generate a fresh throwaway 2048-bit RSA private key in PEM format using `openssl`
    /// (for unit/integration tests only; never persisted).
    pub(crate) fn generate_test_rsa_pem() -> Vec<u8> {
        let out = Command::new("openssl")
            .args(["genrsa", "2048"])
            .output()
            .expect("openssl genrsa failed");
        assert!(out.status.success(), "openssl genrsa returned non-zero");
        out.stdout
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;
    use axum::routing::post;
    use axum::{Json, Router};
    use http::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn test_cfg(base_url: String) -> GitHubApp {
        GitHubApp {
            app_id: 6439765,
            installation_id: 198724496,
            private_key_file: "/etc/oab-sentinel/github-app-key.pem".into(),
            api_base_url: base_url,
            vend_route: "github".into(),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 10,
            installations: BTreeMap::new(),
        }
    }

    fn valid_expires_at() -> String {
        format_rfc3339_utc(unix_now_secs() + 3600)
    }

    #[test]
    fn secret_token_debug_is_redacted() {
        let tok = SecretToken::new("ghs_super_secret_token_value".into());
        let dbg = format!("{tok:?}");
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("ghs_"));
        let hv = tok.to_bearer_header().unwrap();
        assert!(hv.is_sensitive());
    }

    #[test]
    fn sign_jwt_produces_valid_three_part_rs256_token() {
        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg("https://api.github.com".into()),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();
        let jwt = provider.sign_jwt(1_800_000_000).unwrap();
        let parts: Vec<&str> = jwt.as_str().split('.').collect();
        assert_eq!(parts.len(), 3);
        let hdr: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let pay: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(hdr["alg"], "RS256");
        assert_eq!(pay["iss"], "6439765");
        assert_eq!(pay["iat"], 1_800_000_000 - 60);
        assert_eq!(pay["exp"], 1_800_000_000 + 600);
        assert!(!parts[2].is_empty());
    }

    #[test]
    fn derive_proxy_permissions_enforces_explicit_allowlist_and_fails_closed_on_unknowns() {
        // Collection `/repos/{o}/{r}/issues` (GET & POST) stays strictly `issues`-only.
        let p_issues_read = derive_proxy_permissions("GET", "/repos/o/r/issues", None).unwrap();
        assert_eq!(p_issues_read.get("issues"), Some(&"read"));
        assert_eq!(p_issues_read.len(), 1);

        let p_issues_write = derive_proxy_permissions("POST", "/repos/o/r/issues", None).unwrap();
        assert_eq!(p_issues_write.get("issues"), Some(&"write"));
        assert_eq!(p_issues_write.len(), 1);

        // Object-scoped `/repos/{o}/{r}/issues/{n}` and `/issues/{n}/*` dual-mint `issues` + `pull_requests`.
        for (method, path, expected) in [
            ("GET", "/repos/openabdev/openab-sentinel/issues/521", "read"),
            (
                "PATCH",
                "/repos/openabdev/openab-sentinel/issues/521",
                "write",
            ),
            (
                "GET",
                "/repos/openabdev/openab-sentinel/issues/521/comments",
                "read",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/issues/521/comments",
                "write",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/issues/521/labels",
                "write",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/issues/521/reactions",
                "write",
            ),
            (
                "GET",
                "/repos/openabdev/openab-sentinel/issues/521/events",
                "read",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/issues/521/assignees",
                "write",
            ),
        ] {
            let p = derive_proxy_permissions(method, path, None).unwrap();
            assert_eq!(p.get("issues"), Some(&expected), "{method} {path}");
            assert_eq!(p.get("pull_requests"), Some(&expected), "{method} {path}");
            assert_eq!(p.len(), 2, "{method} {path}");
        }

        // Repo-level `/labels` and `/milestones` remain least-privilege (`issues` only).
        let p_repo_labels =
            derive_proxy_permissions("POST", "/repos/openabdev/openab-sentinel/labels", None)
                .unwrap();
        assert_eq!(p_repo_labels.get("issues"), Some(&"write"));
        assert_eq!(p_repo_labels.len(), 1);

        let p_repo_milestones =
            derive_proxy_permissions("POST", "/repos/openabdev/openab-sentinel/milestones", None)
                .unwrap();
        assert_eq!(p_repo_milestones.get("issues"), Some(&"write"));
        assert_eq!(p_repo_milestones.len(), 1);

        let p_merge = derive_proxy_permissions("PUT", "/repos/o/r/pulls/42/merge", None).unwrap();
        assert_eq!(p_merge.get("pull_requests"), Some(&"write"));
        assert_eq!(p_merge.get("contents"), Some(&"write"));
        assert_eq!(p_merge.len(), 2);

        // Exact `POST /repos/{o}/{r}/pulls` requires `pull_requests: write` + `contents: read` (#528).
        let p_pr_create = derive_proxy_permissions("POST", "/repos/o/r/pulls", None).unwrap();
        assert_eq!(p_pr_create.get("pull_requests"), Some(&"write"));
        assert_eq!(p_pr_create.get("contents"), Some(&"read"));
        assert_eq!(p_pr_create.len(), 2);

        // Other `/pulls` endpoints remain strictly `pull_requests`-only (no `contents`).
        for (method, path, expected) in [
            ("GET", "/repos/o/r/pulls", "read"),
            ("GET", "/repos/o/r/pulls/123", "read"),
            ("PATCH", "/repos/o/r/pulls/123", "write"),
            ("POST", "/repos/o/r/pulls/123/reviews", "write"),
        ] {
            let p = derive_proxy_permissions(method, path, None).unwrap();
            assert_eq!(p.get("pull_requests"), Some(&expected), "{method} {path}");
            assert_eq!(
                p.len(),
                1,
                "{method} {path} must not receive extra permissions"
            );
        }

        let p_status = derive_proxy_permissions("POST", "/repos/o/r/statuses/abc", None).unwrap();
        assert_eq!(p_status.get("statuses"), Some(&"write"));
        assert_eq!(p_status.len(), 1);

        // Allowed GraphQL query and mutation derive minimal scopes.
        let gql_q = br#"{"query":"query { repository(owner:\"o\", name:\"r\") { pullRequest(number: 1) { title } } }"}"#;
        let p_gql_q = derive_proxy_permissions("POST", "/graphql", Some(gql_q)).unwrap();
        assert_eq!(p_gql_q.get("pull_requests"), Some(&"read"));
        assert_eq!(p_gql_q.len(), 1);

        let gql_m = br#"{"query":"mutation { mergePullRequest(input:{pullRequestId:\"1\"}) { clientMutationId } }"}"#;
        let p_gql_m = derive_proxy_permissions("POST", "/graphql", Some(gql_m)).unwrap();
        assert_eq!(p_gql_m.get("pull_requests"), Some(&"write"));
        assert_eq!(p_gql_m.get("contents"), Some(&"write"));

        let gql_issue = br#"{"query":"mutation { createIssue(input:{repositoryId:\"1\", title:\"hi\"}) { clientMutationId } }"}"#;
        let p_gql_issue = derive_proxy_permissions("POST", "/graphql", Some(gql_issue)).unwrap();
        assert_eq!(p_gql_issue.get("issues"), Some(&"write"));
        assert_eq!(
            p_gql_issue.len(),
            1,
            "issue-only GraphQL mutation must not receive pull_requests:write"
        );

        // Unknown REST writes and unknown REST resources MUST fail closed.
        for (m, p) in [
            ("PATCH", "/repos/o/r"),
            ("DELETE", "/repos/o/r"),
            ("POST", "/repos/o/r/hooks"),
            ("DELETE", "/repos/o/r/keys/1"),
            ("GET", "/repos/o/r/unknown_resource"),
            ("GET", "/orgs/o/repos"),
        ] {
            assert!(
                matches!(
                    derive_proxy_permissions(m, p, None),
                    Err(AppTokenError::MintScopeMismatch(_))
                ),
                "expected {m} {p} to fail closed"
            );
        }

        // Unknown GraphQL mutations and unknown GraphQL queries MUST fail closed.
        for bad_gql in [
            br#"{"query":"mutation { deleteRepository(input:{repositoryId:\"1\"}) { clientMutationId } }"}"#.as_slice(),
            br#"{"query":"mutation { createDeployment(input:{}) { clientMutationId } }"}"#.as_slice(),
            br#"{"query":"query { viewer { login } }"}"#.as_slice(),
            br#"{"query":"query { repository(owner:\"o\", name:\"r\") { deployKeys { totalCount } } }"}"#.as_slice(),
            br#"not json"#.as_slice(),
        ] {
            assert!(
                matches!(
                    derive_proxy_permissions("POST", "/graphql", Some(bad_gql)),
                    Err(AppTokenError::MintScopeMismatch(_))
                ),
                "expected GraphQL {:?} to fail closed",
                std::str::from_utf8(bad_gql)
            );
        }
    }

    #[test]
    fn parse_and_validate_repo_enforces_strict_grammar() {
        assert_eq!(
            parse_and_validate_repo("openabdev/openab-sentinel").unwrap(),
            ("openabdev".into(), "openab-sentinel".into())
        );
        for bad in [
            "",
            "openabdev",
            "openabdev/",
            "/repo",
            "a/b/c",
            "openabdev/..",
            "../openab-sentinel",
            "openabdev/foo..bar",
            "openabdev/%2e%2e",
            "openabdev/repo.git",
            "openabdev/repo?x=1",
            "openabdev/repo#frag",
            "openabdev/repo name",
            "openabdev/.hidden",
        ] {
            assert!(
                parse_and_validate_repo(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn extract_github_repo_handles_rest_and_graphql() {
        assert_eq!(
            extract_github_repo("/repos/openabdev/openab-sentinel/issues?state=open", None),
            Some(("openabdev".into(), "openab-sentinel".into()))
        );
        assert_eq!(extract_github_repo("/user", None), None);
        assert_eq!(extract_github_repo("/repos/openabdev", None), None);
        let gql = br#"{"query":"query($owner:String!,$name:String!){...}","variables":{"owner":"openabdev","name":"openab-sentinel"}}"#;
        assert_eq!(
            extract_github_repo("/graphql", Some(gql)),
            Some(("openabdev".into(), "openab-sentinel".into()))
        );
        let gql_missing = br#"{"query":"query{viewer{login}}"}"#;
        assert_eq!(extract_github_repo("/graphql", Some(gql_missing)), None);
    }

    #[test]
    fn parse_rfc3339_utc_secs_parses_github_timestamps() {
        assert_eq!(parse_rfc3339_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-28T23:15:00Z"),
            Some(1_798_499_700)
        );
        assert_eq!(
            parse_rfc3339_utc_secs("2026-12-28T23:15:00.123Z"),
            Some(1_798_499_700)
        );
        assert_eq!(parse_rfc3339_utc_secs("not-a-timestamp"), None);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_strictly_require_0600_or_0400() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = test_support::Scratch::new("gh-app-key-perms");
        let pem = test_helpers::generate_test_rsa_pem();
        let key_path = scratch.path().join("app.pem");
        std::fs::write(&key_path, &pem).unwrap();

        let mut cfg = test_cfg("https://api.github.com".into());
        cfg.private_key_file = key_path.to_string_lossy().into_owned();

        for allowed in [0o600, 0o400] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(allowed)).unwrap();
            assert!(
                AppTokenProvider::from_config(&cfg).is_ok(),
                "expected mode {allowed:04o} to be accepted"
            );
        }

        for rejected in [0o700, 0o200, 0o640, 0o644, 0o660] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(rejected)).unwrap();
            let err = AppTokenProvider::from_config(&cfg).unwrap_err();
            assert!(
                matches!(err, AppTokenError::KeyFilePermissions(_)),
                "expected KeyFilePermissions for mode {rejected:04o}, got {err:?}"
            );
        }
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }

    #[tokio::test]
    async fn cache_isolates_proxy_scopes_and_vend_and_singleflights_concurrent_misses() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let first_entered = Arc::new(tokio::sync::Notify::new());
        let first_release = Arc::new(tokio::sync::Notify::new());
        let fe = Arc::clone(&first_entered);
        let fr = Arc::clone(&first_release);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |Json(body): Json<serde_json::Value>| {
                let hits = Arc::clone(&hits_clone);
                let fe = Arc::clone(&fe);
                let fr = Arc::clone(&fr);
                async move {
                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        fe.notify_one();
                        fr.notified().await;
                    }
                    let mut perms = body
                        .get("permissions")
                        .cloned()
                        .expect("permissions MUST always be sent");
                    // Also include GitHub's implicit metadata:read baseline to verify it is allowed.
                    perms
                        .as_object_mut()
                        .unwrap()
                        .entry("metadata".to_string())
                        .or_insert_with(|| serde_json::json!("read"));
                    let repo = body["repositories"][0].as_str().unwrap().to_string();
                    Json(serde_json::json!({
                        "token": format!("ghs_scoped_{n}"),
                        "expires_at": valid_expires_at(),
                        "repository_selection": "selected",
                        "repositories": [{"name": repo}],
                        "permissions": perms
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = Arc::new(
            AppTokenProvider::from_pem_bytes(
                test_cfg(format!("http://{addr}")),
                &pem,
                reqwest::Client::new(),
            )
            .unwrap(),
        );

        let issues_read =
            derive_proxy_permissions("GET", "/repos/openabdev/openab-sentinel/issues", None)
                .unwrap();
        let issues_write =
            derive_proxy_permissions("POST", "/repos/openabdev/openab-sentinel/issues", None)
                .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&provider);
            let perms = issues_read.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                p.mint_for_proxy("openabdev", "openab-sentinel", &perms)
                    .await
            }));
        }
        first_entered.notified().await;
        loop {
            let w = provider
                .flights
                .lock()
                .unwrap()
                .values()
                .map(|f| f.waiters.load(Ordering::SeqCst))
                .sum::<usize>();
            if w >= 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
        first_release.notify_one();
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.unwrap().unwrap().minted.token.as_str().to_string());
        }
        let t1 = results[0].clone();
        for t in &results[1..] {
            assert_eq!(t, &t1);
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let w1 = provider
            .mint_for_proxy("openabdev", "openab-sentinel", &issues_write)
            .await
            .unwrap();
        assert!(!w1.from_cache);
        assert_ne!(w1.minted.token.as_str(), t1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let v1 = provider
            .mint_for_vend("openabdev", "openab-sentinel", GitPermission::Write)
            .await
            .unwrap();
        assert!(!v1.from_cache);
        assert_ne!(v1.minted.token.as_str(), t1);
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let v2 = provider
            .mint_for_vend("openabdev", "openab-sentinel", GitPermission::Write)
            .await
            .unwrap();
        assert!(v2.from_cache);
        assert_eq!(v2.minted.token.as_str(), v1.minted.token.as_str());
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn mint_upstream_rejects_scope_permission_and_expiry_violations() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            (
                "wildcard repository_selection=all",
                serde_json::json!({
                    "token": "ghs_bad_1",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "all",
                    "repositories": [{"name": "openab-sentinel"}],
                    "permissions": {"contents": "read"}
                }),
            ),
            (
                "missing repositories field",
                serde_json::json!({
                    "token": "ghs_bad_missing_repos",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "permissions": {"contents": "read"}
                }),
            ),
            (
                "empty repositories array",
                serde_json::json!({
                    "token": "ghs_bad_empty_repos",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "repositories": [],
                    "permissions": {"contents": "read"}
                }),
            ),
            (
                "wrong repository returned",
                serde_json::json!({
                    "token": "ghs_bad_2",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "repositories": [{"name": "other-repo"}],
                    "permissions": {"contents": "read"}
                }),
            ),
            (
                "missing requested permission contents:read",
                serde_json::json!({
                    "token": "ghs_bad_missing_perm",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "repositories": [{"name": "openab-sentinel"}],
                    "permissions": {"metadata": "read"}
                }),
            ),
            (
                "privilege escalation contents:write when read requested",
                serde_json::json!({
                    "token": "ghs_bad_3",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "repositories": [{"name": "openab-sentinel"}],
                    "permissions": {"contents": "write"}
                }),
            ),
            (
                "unexpected extra permission administration:write",
                serde_json::json!({
                    "token": "ghs_bad_4",
                    "expires_at": valid_expires_at(),
                    "repository_selection": "selected",
                    "repositories": [{"name": "openab-sentinel"}],
                    "permissions": {"contents": "read", "administration": "write"}
                }),
            ),
            (
                "far-future expires_at beyond 90m upper bound",
                serde_json::json!({
                    "token": "ghs_bad_5",
                    "expires_at": "2099-01-01T00:00:00Z",
                    "repository_selection": "selected",
                    "repositories": [{"name": "openab-sentinel"}],
                    "permissions": {"contents": "read"}
                }),
            ),
        ];

        let pem = test_helpers::generate_test_rsa_pem();
        for (label, payload) in cases {
            let app = Router::new().route(
                "/app/installations/198724496/access_tokens",
                post(move || {
                    let payload = payload.clone();
                    async move { Json(payload) }
                }),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let provider = AppTokenProvider::from_pem_bytes(
                test_cfg(format!("http://{addr}")),
                &pem,
                reqwest::Client::new(),
            )
            .unwrap();
            let err = provider
                .mint_for_vend("openabdev", "openab-sentinel", GitPermission::Read)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AppTokenError::MintScopeMismatch(_)),
                "case {label}: expected MintScopeMismatch, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn singleflight_coalesces_upstream_500_errors() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let en = Arc::clone(&entered);
        let rel = Arc::clone(&release);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move || {
                let hits = Arc::clone(&hits_clone);
                let en = Arc::clone(&en);
                let rel = Arc::clone(&rel);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    en.notify_one();
                    rel.notified().await;
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = Arc::new(
            AppTokenProvider::from_pem_bytes(
                test_cfg(format!("http://{addr}")),
                &pem,
                reqwest::Client::new(),
            )
            .unwrap(),
        );
        let perms =
            derive_proxy_permissions("GET", "/repos/openabdev/openab-sentinel/issues", None)
                .unwrap();

        let barrier = Arc::new(tokio::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&provider);
            let perms = perms.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                p.mint_for_proxy("openabdev", "openab-sentinel", &perms)
                    .await
            }));
        }
        entered.notified().await;
        loop {
            let w = provider
                .flights
                .lock()
                .unwrap()
                .values()
                .map(|f| f.waiters.load(Ordering::SeqCst))
                .sum::<usize>();
            if w >= 3 {
                break;
            }
            tokio::task::yield_now().await;
        }
        release.notify_one();
        for h in handles {
            assert_eq!(
                h.await.unwrap().unwrap_err(),
                AppTokenError::MintStatus(500)
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "concurrent callers hitting upstream 500 must coalesce into 1 upstream call"
        );
    }
    #[test]
    fn consume_frame_zeroizing_handles_unique_and_shared_frames_and_enforces_cap() {
        // 1. Uniquely-owned `Bytes` frame is zeroized in place (`Ok(true)`) and copied into
        //    the RAII `ZeroizeBytes` accumulator.
        let mut out = ZeroizeBytes::with_capacity(MAX_MINT_RESPONSE_BYTES);
        let initial_ptr = out.as_ptr();
        let initial_cap = out.capacity();
        assert!(initial_cap >= MAX_MINT_RESPONSE_BYTES);

        let unique = bytes::Bytes::from(b"{\"token\":".to_vec());
        let zeroized_in_place =
            consume_frame_zeroizing(unique, &mut out, MAX_MINT_RESPONSE_BYTES).unwrap();
        assert!(
            zeroized_in_place,
            "unique Bytes frame must be zeroized in place"
        );
        assert_eq!(
            out.as_ptr(),
            initial_ptr,
            "ZeroizeBytes must never reallocate"
        );
        assert_eq!(out.capacity(), initial_cap);

        // 2. Shared-slab (`refcount > 1`, cloned `Bytes`, as occurs on real api.github.com via
        //    hyper/h2) succeeds (`Ok(false)`), appends to `ZeroizeBytes`, and drops the shared
        //    handle cleanly (Owner Route B ruling `#476#issuecomment-8169951515`).
        let shared = bytes::Bytes::from(b"\"ghs_shared_slab\"}".to_vec());
        let _keep_shared = shared.clone();
        let shared_in_place =
            consume_frame_zeroizing(shared, &mut out, MAX_MINT_RESPONSE_BYTES).unwrap();
        assert!(
            !shared_in_place,
            "shared Bytes frame cannot be uniquely owned in place"
        );
        assert_eq!(
            out.as_ptr(),
            initial_ptr,
            "ZeroizeBytes must never reallocate"
        );
        assert_eq!(out.capacity(), initial_cap);
        assert_eq!(out.as_slice(), b"{\"token\":\"ghs_shared_slab\"}");

        // 3. Exceeding `max_bytes` fails closed.
        let extra = bytes::Bytes::from(b"12345".to_vec());
        let cap = out.as_slice().len() + 2;
        let cap_err = consume_frame_zeroizing(extra, &mut out, cap).unwrap_err();
        assert!(matches!(cap_err, AppTokenError::MintResponse(_)));
    }

    #[tokio::test]
    async fn multi_frame_chunked_mint_response_zeroizes_every_frame_and_succeeds() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let body = serde_json::json!({
            "token": "ghs_multiframe_secret_1",
            "expires_at": valid_expires_at(),
            "repository_selection": "selected",
            "repositories": [{"name": "openab-sentinel"}],
            "permissions": {"contents": "read", "metadata": "read"}
        })
        .to_string();
        let split = body.len() / 2;
        let part1 = body.as_bytes()[..split].to_vec();
        let part2 = body.as_bytes()[split..].to_vec();

        // Spawn a raw HTTP/1.1 server that writes the JSON body across 2 separate delayed
        // chunked frames so `reqwest::Response::chunk()` genuinely yields >= 2 frames.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let p1 = part1.clone();
                let p2 = part2.clone();
                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 4096];
                    let _ = sock.read(&mut req_buf).await;
                    let head = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    sock.write_all(head.as_bytes()).await.unwrap();
                    let chunk1 = format!("{:x}\r\n", p1.len());
                    sock.write_all(chunk1.as_bytes()).await.unwrap();
                    sock.write_all(&p1).await.unwrap();
                    sock.write_all(b"\r\n").await.unwrap();
                    sock.flush().await.unwrap();

                    // Delay between frames so hyper delivers frame 1 before frame 2 arrives.
                    tokio::time::sleep(Duration::from_millis(40)).await;

                    let chunk2 = format!("{:x}\r\n", p2.len());
                    sock.write_all(chunk2.as_bytes()).await.unwrap();
                    sock.write_all(&p2).await.unwrap();
                    sock.write_all(b"\r\n0\r\n\r\n").await.unwrap();
                    sock.flush().await.unwrap();
                });
            }
        });

        // 1. Directly verify `read_mint_response_frames` genuinely received >= 2 frames.
        let client = reqwest::Client::new();
        let resp = client
            .post(format!(
                "http://{addr}/app/installations/198724496/access_tokens"
            ))
            .header(http::header::CONNECTION, "close")
            .send()
            .await
            .unwrap();
        let (buf, frames) = read_mint_response_frames(resp, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            frames >= 2,
            "expected multi-frame response (>= 2 frames), got {frames}"
        );
        assert_eq!(buf.as_slice(), body.as_bytes());

        // 2. End-to-end mint through `AppTokenProvider::mint_for_vend` on the same multi-frame server.
        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg(format!("http://{addr}")),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();
        let outcome = provider
            .mint_for_vend("openabdev", "openab-sentinel", GitPermission::Read)
            .await
            .unwrap();
        assert!(!outcome.from_cache);
        assert_eq!(outcome.minted.token.as_str(), "ghs_multiframe_secret_1");
    }

    #[test]
    fn origin_binding_matches_exact_scheme_host_port_only_498() {
        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg("https://api.github.com".into()),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();
        assert!(provider.matches_upstream_origin("https://api.github.com"));
        assert!(provider.matches_upstream_origin("https://API.GITHUB.COM:443/repos/a/b"));
        assert!(!provider.matches_upstream_origin("http://api.github.com"));
        assert!(!provider.matches_upstream_origin("https://api.github.com:8443"));
        assert!(!provider.matches_upstream_origin("https://evil.example.test:443"));
        assert!(!provider.matches_upstream_origin("not-a-url"));
    }

    #[tokio::test]
    async fn mint_for_enrich_exact_permission_sets_and_readonly_498() {
        let captured = Arc::new(Mutex::new(Vec::<BTreeMap<String, String>>::new()));
        let cap = Arc::clone(&captured);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let cap = Arc::clone(&cap);
                async move {
                    let perms: BTreeMap<String, String> =
                        serde_json::from_value(body["permissions"].clone()).unwrap();
                    cap.lock().unwrap().push(perms.clone());
                    let exp = format_rfc3339_utc(unix_now_secs() + 3600);
                    axum::Json(serde_json::json!({
                        "token": "ghs_enrich_perm_check",
                        "expires_at": exp,
                        "repository_selection": "selected",
                        "repositories": [{ "name": "yilai" }],
                        "permissions": body["permissions"]
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let mut cfg = test_cfg(format!("http://{addr}"));
        cfg.installations.insert("ttmuse".into(), 198724496);
        let provider = AppTokenProvider::from_pem_bytes(cfg, &pem, reqwest::Client::new()).unwrap();

        // 1. Merge PR (is_issue=false, include_ci=true): pull_requests + statuses + checks ONLY (no issues)
        provider
            .mint_for_enrich("ttmuse", "yilai", false, true)
            .await
            .unwrap();
        // 2. Non-merge PR (is_issue=false, include_ci=false): pull_requests ONLY
        provider
            .mint_for_enrich("ttmuse", "yilai", false, false)
            .await
            .unwrap();
        // 3. Issue route (is_issue=true, include_ci=false): issues ONLY
        provider
            .mint_for_enrich("ttmuse", "yilai", true, false)
            .await
            .unwrap();

        let recorded = captured.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[0],
            BTreeMap::from([
                ("checks".into(), "read".into()),
                ("pull_requests".into(), "read".into()),
                ("statuses".into(), "read".into()),
            ])
        );
        assert!(!recorded[0].contains_key("issues"));
        assert_eq!(
            recorded[1],
            BTreeMap::from([("pull_requests".into(), "read".into())])
        );
        assert_eq!(
            recorded[2],
            BTreeMap::from([("issues".into(), "read".into())])
        );
    }

    #[tokio::test]
    async fn mint_for_enrich_discovery_cross_repo_404_no_poisoning_and_singleflight_498() {
        let missing_hits = Arc::new(AtomicUsize::new(0));
        let installed_hits = Arc::new(AtomicUsize::new(0));
        let sf_hits = Arc::new(AtomicUsize::new(0));
        let sf_entered = Arc::new(tokio::sync::Notify::new());
        let sf_release = Arc::new(tokio::sync::Notify::new());

        let mh = Arc::clone(&missing_hits);
        let ih = Arc::clone(&installed_hits);
        let sh = Arc::clone(&sf_hits);
        let sfe = Arc::clone(&sf_entered);
        let sfr = Arc::clone(&sf_release);

        let app = Router::new()
            .route(
                "/repos/sel-org/missing-repo/installation",
                axum::routing::get(move || {
                    let mh = Arc::clone(&mh);
                    async move {
                        mh.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::NOT_FOUND
                    }
                }),
            )
            .route(
                "/repos/sel-org/installed-repo/installation",
                axum::routing::get(move || {
                    let ih = Arc::clone(&ih);
                    async move {
                        ih.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({ "id": 777001 }))
                    }
                }),
            )
            .route(
                "/repos/sf-org/sf-repo/installation",
                axum::routing::get(move || {
                    let sh = Arc::clone(&sh);
                    let sfe = Arc::clone(&sfe);
                    let sfr = Arc::clone(&sfr);
                    async move {
                        sh.fetch_add(1, Ordering::SeqCst);
                        sfe.notify_one();
                        sfr.notified().await;
                        axum::Json(serde_json::json!({ "id": 777002 }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = Arc::new(
            AppTokenProvider::from_pem_bytes(
                test_cfg(format!("http://{addr}")),
                &pem,
                reqwest::Client::new(),
            )
            .unwrap(),
        );

        // 1. 404 on sel-org/missing-repo is negatively cached for that repo...
        let e1 = provider
            .resolve_installation_for_enrich("sel-org", "missing-repo")
            .await
            .unwrap_err();
        assert!(matches!(e1, AppTokenError::InstallationNotFound(_)));
        let e2 = provider
            .resolve_installation_for_enrich("sel-org", "missing-repo")
            .await
            .unwrap_err();
        assert!(matches!(e2, AppTokenError::InstallationNotFound(_)));
        assert_eq!(missing_hits.load(Ordering::SeqCst), 1);

        // ...but NEVER poisons sel-org/installed-repo under the same owner!
        let id = provider
            .resolve_installation_for_enrich("sel-org", "installed-repo")
            .await
            .expect("selected-repo sibling must not be poisoned by 404 on another repo");
        assert_eq!(id, 777001);
        assert_eq!(installed_hits.load(Ordering::SeqCst), 1);

        // 2. Deterministic singleflight discovery concurrency test (8 callers -> 1 upstream GET)
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&provider);
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                p.resolve_installation_for_enrich("sf-org", "sf-repo").await
            }));
        }
        sf_entered.notified().await;
        // Deterministically wait until all 7 sibling tasks have subscribed as waiters.
        loop {
            let w = provider
                .installation_flights
                .lock()
                .unwrap()
                .values()
                .map(|f| f.waiters.load(Ordering::SeqCst))
                .sum::<usize>();
            if w >= 7 {
                break;
            }
            tokio::task::yield_now().await;
        }
        sf_release.notify_one();
        for h in handles {
            assert_eq!(h.await.unwrap().unwrap(), 777002);
        }
        assert_eq!(
            sf_hits.load(Ordering::SeqCst),
            1,
            "8 concurrent resolve_installation_for_enrich calls must coalesce into 1 upstream GET"
        );
    }

    #[tokio::test]
    async fn mint_for_enrich_discovery_negative_cases_not_negatively_cached_498() {
        let hits_500 = Arc::new(AtomicUsize::new(0));
        let hits_403 = Arc::new(AtomicUsize::new(0));
        let hits_429 = Arc::new(AtomicUsize::new(0));
        let hits_bad_json = Arc::new(AtomicUsize::new(0));
        let hits_zero_id = Arc::new(AtomicUsize::new(0));

        let h500 = Arc::clone(&hits_500);
        let h403 = Arc::clone(&hits_403);
        let h429 = Arc::clone(&hits_429);
        let hbj = Arc::clone(&hits_bad_json);
        let hzi = Arc::clone(&hits_zero_id);

        let app = Router::new()
            .route(
                "/repos/neg/e500/installation",
                axum::routing::get(move || {
                    let h = Arc::clone(&h500);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR
                    }
                }),
            )
            .route(
                "/repos/neg/e403/installation",
                axum::routing::get(move || {
                    let h = Arc::clone(&h403);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::FORBIDDEN
                    }
                }),
            )
            .route(
                "/repos/neg/e429/installation",
                axum::routing::get(move || {
                    let h = Arc::clone(&h429);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        axum::http::StatusCode::TOO_MANY_REQUESTS
                    }
                }),
            )
            .route(
                "/repos/neg/badjson/installation",
                axum::routing::get(move || {
                    let h = Arc::clone(&hbj);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        "not-json"
                    }
                }),
            )
            .route(
                "/repos/neg/zeroid/installation",
                axum::routing::get(move || {
                    let h = Arc::clone(&hzi);
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        axum::Json(serde_json::json!({ "id": 0 }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg(format!("http://{addr}")),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();

        for _ in 0..2 {
            assert_eq!(
                provider
                    .resolve_installation_for_enrich("neg", "e500")
                    .await
                    .unwrap_err(),
                AppTokenError::MintStatus(500)
            );
            assert_eq!(
                provider
                    .resolve_installation_for_enrich("neg", "e403")
                    .await
                    .unwrap_err(),
                AppTokenError::MintStatus(403)
            );
            assert_eq!(
                provider
                    .resolve_installation_for_enrich("neg", "e429")
                    .await
                    .unwrap_err(),
                AppTokenError::MintStatus(429)
            );
            assert!(matches!(
                provider
                    .resolve_installation_for_enrich("neg", "badjson")
                    .await
                    .unwrap_err(),
                AppTokenError::MintResponse(_)
            ));
            assert!(matches!(
                provider
                    .resolve_installation_for_enrich("neg", "zeroid")
                    .await
                    .unwrap_err(),
                AppTokenError::MintResponse(_)
            ));
        }
        assert_eq!(hits_500.load(Ordering::SeqCst), 2);
        assert_eq!(hits_403.load(Ordering::SeqCst), 2);
        assert_eq!(hits_429.load(Ordering::SeqCst), 2);
        assert_eq!(hits_bad_json.load(Ordering::SeqCst), 2);
        assert_eq!(hits_zero_id.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn mint_for_enrich_negative_scope_omitted_repositories_and_expiry_498() {
        let mode = Arc::new(AtomicUsize::new(0));
        let m = Arc::clone(&mode);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let m = Arc::clone(&m);
                async move {
                    let cur = m.load(Ordering::SeqCst);
                    let valid_exp = format_rfc3339_utc(unix_now_secs() + 3600);
                    let payload = match cur {
                        // 0: omitted `repositories` field -> must fail closed with MintScopeMismatch
                        0 => serde_json::json!({
                            "token": "ghs_omit_repos",
                            "expires_at": valid_exp,
                            "repository_selection": "selected",
                            "permissions": body["permissions"]
                        }),
                        // 1: repository_selection == "all"
                        1 => serde_json::json!({
                            "token": "ghs_sel_all",
                            "expires_at": valid_exp,
                            "repository_selection": "all",
                            "repositories": [{ "name": "yilai" }],
                            "permissions": body["permissions"]
                        }),
                        // 2: extra write permission granted
                        2 => serde_json::json!({
                            "token": "ghs_extra_perm",
                            "expires_at": valid_exp,
                            "repository_selection": "selected",
                            "repositories": [{ "name": "yilai" }],
                            "permissions": { "issues": "write" }
                        }),
                        // 3: expires_at in the past
                        3 => serde_json::json!({
                            "token": "ghs_past_exp",
                            "expires_at": format_rfc3339_utc(unix_now_secs().saturating_sub(60)),
                            "repository_selection": "selected",
                            "repositories": [{ "name": "yilai" }],
                            "permissions": body["permissions"]
                        }),
                        // 4: expires_at beyond 90m ceiling
                        _ => serde_json::json!({
                            "token": "ghs_far_exp",
                            "expires_at": format_rfc3339_utc(unix_now_secs() + 7200),
                            "repository_selection": "selected",
                            "repositories": [{ "name": "yilai" }],
                            "permissions": body["permissions"]
                        }),
                    };
                    axum::Json(payload)
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let mut cfg = test_cfg(format!("http://{addr}"));
        cfg.installations.insert("ttmuse".into(), 198724496);
        let provider = AppTokenProvider::from_pem_bytes(cfg, &pem, reqwest::Client::new()).unwrap();

        for case in 0..5 {
            mode.store(case, Ordering::SeqCst);
            let err = provider
                .mint_for_enrich("ttmuse", "yilai", true, false)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AppTokenError::MintScopeMismatch(_)),
                "case {case} expected MintScopeMismatch, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn token_purpose_enrich_cache_isolation_498() {
        let mint_hits = Arc::new(AtomicUsize::new(0));
        let mh = Arc::clone(&mint_hits);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let mh = Arc::clone(&mh);
                async move {
                    let n = mh.fetch_add(1, Ordering::SeqCst) + 1;
                    let exp = format_rfc3339_utc(unix_now_secs() + 3600);
                    axum::Json(serde_json::json!({
                        "token": format!("ghs_isolated_{n}"),
                        "expires_at": exp,
                        "repository_selection": "selected",
                        "repositories": [{ "name": "openab-sentinel" }],
                        "permissions": body["permissions"]
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let mut cfg = test_cfg(format!("http://{addr}"));
        cfg.installations.insert("openabdev".into(), 198724496);
        let provider = AppTokenProvider::from_pem_bytes(cfg, &pem, reqwest::Client::new()).unwrap();

        let proxy_perms = BTreeMap::from([("issues", "read")]);
        let proxy_tok = provider
            .mint_for_proxy("openabdev", "openab-sentinel", &proxy_perms)
            .await
            .unwrap();
        assert!(!proxy_tok.from_cache);

        let vend_tok = provider
            .mint_for_vend("openabdev", "openab-sentinel", GitPermission::Read)
            .await
            .unwrap();
        assert!(!vend_tok.from_cache);

        // Enrich with identical (org, repo, issues:read) MUST NOT hit Proxy or Vend cache!
        let enrich_tok = provider
            .mint_for_enrich("openabdev", "openab-sentinel", true, false)
            .await
            .unwrap();
        assert!(!enrich_tok.from_cache);
        assert_ne!(
            enrich_tok.minted.token.as_str(),
            proxy_tok.minted.token.as_str()
        );
        assert_ne!(
            enrich_tok.minted.token.as_str(),
            vend_tok.minted.token.as_str()
        );
        assert_eq!(mint_hits.load(Ordering::SeqCst), 3);

        // Second Enrich call hits Enrich cache.
        let enrich_tok2 = provider
            .mint_for_enrich("openabdev", "openab-sentinel", true, false)
            .await
            .unwrap();
        assert!(enrich_tok2.from_cache);
        assert_eq!(
            enrich_tok2.minted.token.as_str(),
            enrich_tok.minted.token.as_str()
        );
        assert_eq!(mint_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn enrich_token_cache_refreshes_when_within_margin_498() {
        let mint_hits = Arc::new(AtomicUsize::new(0));
        let mth = Arc::clone(&mint_hits);
        let app = Router::new().route(
            "/app/installations/198724496/access_tokens",
            post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let mth = Arc::clone(&mth);
                async move {
                    let n = mth.fetch_add(1, Ordering::SeqCst) + 1;
                    let ttl = if n == 1 { 60 } else { 3600 };
                    let exp = format_rfc3339_utc(unix_now_secs() + ttl);
                    axum::Json(serde_json::json!({
                        "token": format!("ghs_enrich_v{n}"),
                        "expires_at": exp,
                        "repository_selection": "selected",
                        "repositories": [{ "name": "openab-sentinel" }],
                        "permissions": body["permissions"]
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let mut cfg = test_cfg(format!("http://{addr}"));
        cfg.installations.insert("openabdev".to_string(), 198724496);
        let provider = AppTokenProvider::from_pem_bytes(cfg, &pem, reqwest::Client::new()).unwrap();

        let first = provider
            .mint_for_enrich("openabdev", "openab-sentinel", true, false)
            .await
            .unwrap();
        assert_eq!(first.minted.token.as_str(), "ghs_enrich_v1");
        assert!(!first.from_cache);

        let second = provider
            .mint_for_enrich("openabdev", "openab-sentinel", true, false)
            .await
            .unwrap();
        assert_eq!(second.minted.token.as_str(), "ghs_enrich_v2");
        assert!(!second.from_cache);
        assert_eq!(mint_hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn mint_for_enrich_enforces_short_total_deadline_even_with_long_mint_timeout_498() {
        let app = Router::new()
            .route(
                "/repos/slow-disc/repo/installation",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    axum::Json(serde_json::json!({ "id": 12345 }))
                }),
            )
            .route(
                "/repos/slow-mint/repo/installation",
                axum::routing::get(|| async { axum::Json(serde_json::json!({ "id": 54321 })) }),
            )
            .route(
                "/app/installations/54321/access_tokens",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    StatusCode::OK
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let mut cfg = test_cfg(format!("http://{addr}"));
        // Simulate a long configured mint_timeout_secs (30s) used for vend/proxy.
        cfg.mint_timeout_secs = 30;
        let provider = AppTokenProvider::from_pem_bytes(cfg, &pem, reqwest::Client::new()).unwrap();

        // 1. Slow discovery must time out within ENRICH_MINT_DEADLINE (~2s), NOT 30s.
        let t0 = std::time::Instant::now();
        let err1 = provider
            .mint_for_enrich("slow-disc", "repo", true, false)
            .await
            .unwrap_err();
        let d1 = t0.elapsed();
        assert_eq!(err1, AppTokenError::MintTimeout);
        assert!(
            d1 < Duration::from_secs(4),
            "slow discovery on enrich path must time out near 2s, took {d1:?}"
        );

        // 2. Fast discovery + slow mint must also time out within ENRICH_MINT_DEADLINE (~2s).
        let t1 = std::time::Instant::now();
        let err2 = provider
            .mint_for_enrich("slow-mint", "repo", true, false)
            .await
            .unwrap_err();
        let d2 = t1.elapsed();
        assert_eq!(err2, AppTokenError::MintTimeout);
        assert!(
            d2 < Duration::from_secs(4),
            "slow mint on enrich path must time out near 2s, took {d2:?}"
        );
    }

    #[tokio::test]
    async fn mint_for_enrich_hits_token_cache_before_installation_discovery_498() {
        let install_hits = Arc::new(AtomicUsize::new(0));
        let mint_hits = Arc::new(AtomicUsize::new(0));
        let fail_discovery = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ih = Arc::clone(&install_hits);
        let mh = Arc::clone(&mint_hits);
        let fd = Arc::clone(&fail_discovery);

        let app = Router::new()
            .route(
                "/repos/cache-first/repo/installation",
                axum::routing::get(move || {
                    let ih = Arc::clone(&ih);
                    let fd = Arc::clone(&fd);
                    async move {
                        ih.fetch_add(1, Ordering::SeqCst);
                        if fd.load(Ordering::SeqCst) {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({ "message": "boom" })),
                            );
                        }
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({ "id": 654321 })),
                        )
                    }
                }),
            )
            .route(
                "/app/installations/654321/access_tokens",
                post(move |Json(body): Json<serde_json::Value>| {
                    let mh = Arc::clone(&mh);
                    async move {
                        mh.fetch_add(1, Ordering::SeqCst);
                        let exp = format_rfc3339_utc(unix_now_secs() + 3600);
                        Json(serde_json::json!({
                            "token": "ghs_cached_token_first_498",
                            "expires_at": exp,
                            "repository_selection": "selected",
                            "repositories": [{ "name": "repo" }],
                            "permissions": body["permissions"]
                        }))
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg(format!("http://{addr}")),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();

        // 1. Cold call discovers installation + mints token.
        let out1 = provider
            .mint_for_enrich("cache-first", "repo", true, false)
            .await
            .unwrap();
        assert!(!out1.from_cache);
        assert_eq!(out1.minted.token.as_str(), "ghs_cached_token_first_498");
        assert_eq!(install_hits.load(Ordering::SeqCst), 1);
        assert_eq!(mint_hits.load(Ordering::SeqCst), 1);

        // 2. Simulate 5-min installation cache expiry AND discovery returning 500 while the
        //    55-min minted token is still fresh -> must hit token cache with ZERO discovery calls!
        provider.installation_cache.lock().unwrap().clear();
        fail_discovery.store(true, Ordering::SeqCst);

        let out2 = provider
            .mint_for_enrich("cache-first", "repo", true, false)
            .await
            .unwrap();
        assert!(out2.from_cache);
        assert_eq!(out2.minted.token.as_str(), "ghs_cached_token_first_498");
        assert_eq!(
            install_hits.load(Ordering::SeqCst),
            1,
            "fresh cached enrich token must NEVER trigger installation discovery"
        );
        assert_eq!(mint_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn mint_for_enrich_422_fallback_to_pr_only_and_caches_degraded_scope_534() {
        let mint_ci_hits = Arc::new(AtomicUsize::new(0));
        let mint_pr_hits = Arc::new(AtomicUsize::new(0));
        let mci = Arc::clone(&mint_ci_hits);
        let mpr = Arc::clone(&mint_pr_hits);

        let app = Router::new()
            .route(
                "/repos/priv-org/priv-repo/installation",
                axum::routing::get(|| async {
                    (StatusCode::OK, axum::Json(serde_json::json!({ "id": 53411 })))
                }),
            )
            .route(
                "/app/installations/53411/access_tokens",
                post(move |Json(body): Json<serde_json::Value>| {
                    let mci = Arc::clone(&mci);
                    let mpr = Arc::clone(&mpr);
                    async move {
                        let perms = body["permissions"].as_object().unwrap();
                        if perms.contains_key("checks") || perms.contains_key("statuses") {
                            mci.fetch_add(1, Ordering::SeqCst);
                            return (
                                StatusCode::UNPROCESSABLE_ENTITY,
                                axum::Json(serde_json::json!({
                                    "message": "The permissions requested are not granted to this installation."
                                })),
                            );
                        }
                        mpr.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(perms.len(), 1);
                        assert_eq!(perms.get("pull_requests").and_then(|v| v.as_str()), Some("read"));
                        let exp = format_rfc3339_utc(unix_now_secs() + 3600);
                        (
                            StatusCode::CREATED,
                            axum::Json(serde_json::json!({
                                "token": "ghs_pr_only_fallback_534",
                                "expires_at": exp,
                                "repository_selection": "selected",
                                "repositories": [{ "name": "priv-repo" }],
                                "permissions": { "pull_requests": "read", "metadata": "read" }
                            })),
                        )
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg(format!("http://{addr}")),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();

        // 1. Cold call with include_ci=true hits 422 once, then retries with pull_requests:read only.
        let out1 = provider
            .mint_for_enrich_with_meta("priv-org", "priv-repo", false, true)
            .await
            .unwrap();
        assert!(!out1.from_cache);
        assert!(!out1.ci_granted);
        assert_eq!(out1.minted.token.as_str(), "ghs_pr_only_fallback_534");
        assert_eq!(mint_ci_hits.load(Ordering::SeqCst), 1);
        assert_eq!(mint_pr_hits.load(Ordering::SeqCst), 1);

        // 2. Subsequent call with include_ci=true sees cached degraded scope and hits token cache
        //    directly with ZERO additional 422 or mint round-trips.
        let out2 = provider
            .mint_for_enrich_with_meta("priv-org", "priv-repo", false, true)
            .await
            .unwrap();
        assert!(out2.from_cache);
        assert!(!out2.ci_granted);
        assert_eq!(out2.minted.token.as_str(), "ghs_pr_only_fallback_534");
        assert_eq!(mint_ci_hits.load(Ordering::SeqCst), 1);
        assert_eq!(mint_pr_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_bot_login_fetches_app_slug_caches_and_sanitizes_534() {
        let app_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&app_hits);

        let app = Router::new().route(
            "/app",
            axum::routing::get(move |headers: http::HeaderMap| {
                let ah = Arc::clone(&ah);
                async move {
                    ah.fetch_add(1, Ordering::SeqCst);
                    let auth = headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(
                        auth.starts_with("Bearer "),
                        "GET /app must authenticate with App JWT"
                    );
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "id": 999476,
                            "slug": "oab-sentinel-gate",
                            "name": "OAB Sentinel Gate"
                        })),
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let pem = test_helpers::generate_test_rsa_pem();
        let provider = AppTokenProvider::from_pem_bytes(
            test_cfg(format!("http://{addr}")),
            &pem,
            reqwest::Client::new(),
        )
        .unwrap();

        assert_eq!(provider.cached_bot_login(), None);
        let login1 = provider.resolve_bot_login().await;
        assert_eq!(login1.as_deref(), Some("oab-sentinel-gate[bot]"));
        assert_eq!(app_hits.load(Ordering::SeqCst), 1);

        // Warm cache lookup requires zero network I/O.
        assert_eq!(
            provider.cached_bot_login().as_deref(),
            Some("oab-sentinel-gate[bot]")
        );
        let login2 = provider.resolve_bot_login().await;
        assert_eq!(login2.as_deref(), Some("oab-sentinel-gate[bot]"));
        assert_eq!(app_hits.load(Ordering::SeqCst), 1);
    }
}
