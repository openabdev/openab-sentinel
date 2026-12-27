//! First-hand Tailscale peer identity resolution, bounded coalesced WhoIs cache,
//! self-peer denial, binding decision, and identity-header stripping.
//!
//! Ported from `openabdev/openab-computer/poc/reverse-attach-linux/src/direct_bind.rs`
//! (PR 1 of `openab-sentinel#107`). Default features have zero TLS/rustls dependencies.
//!
//! # Policy Semantics
//!
//! - [`WhoIsMode::Enforce`] returns `false` on any denied condition (self-peer, missing
//!   self identity when `deny_self` is set, missing WhoIs, unmatched user/tag, or invalid
//!   all-blank binding rules).
//! - [`WhoIsMode::Audit`] never rejects: it always returns `true` paired with the exact
//!   reason string that `Enforce` would have produced, so callers can log/audit decisions
//!   without blocking traffic.
//! - `require_users` and `require_tags` are trimmed, lowercased, and stripped of blank
//!   entries inside [`BindingPolicy::new`] and again inside [`binding_decision`], so callers
//!   cannot accidentally pass mixed-case or blank rules.
//! - When `deny_self` is `true` and `self_id` is `None` or has neither any IP in `ips` nor a non-empty
//!   `node_id`, [`binding_decision`] fails closed with reason `"self-identity-unavailable"`.
//!
//! The Tailscale CLI is behind [`CliFn`] so tests never touch the host's Tailscale state.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

#[cfg(feature = "tls-cert")]
pub mod tls_cert;

pub const CLI_TIMEOUT: Duration = Duration::from_secs(60);
pub const WHOIS_TIMEOUT: Duration = Duration::from_secs(2);
pub const WHOIS_TTL: Duration = Duration::from_secs(5);
pub const WHOIS_NEGATIVE_TTL: Duration = Duration::from_secs(2);
pub const WHOIS_CACHE_CAP: usize = 1024;
pub const WHOIS_MAX_INFLIGHT: usize = 4;
pub const PREAUTH_AUDIT_WINDOW: Duration = Duration::from_secs(60);
pub const PREAUTH_AUDIT_BURST: u32 = 10;
pub const PREAUTH_AUDIT_PEERS_CAP: usize = 1024;

/// Untrusted proxy/identity header rules (exact names and trailing-`*` prefixes) aligned with
/// `ap-core`'s `default_front_strip_headers()` that must be stripped before applying first-hand
/// identity.
pub const IDENTITY_HEADERS_TO_STRIP: &[&str] = &[
    "forwarded",
    "x-forwarded-*",
    "x-real-ip",
    "via",
    "cf-*",
    "tailscale-*",
];

/// Returns `true` if `name` matches any rule in [`IDENTITY_HEADERS_TO_STRIP`] (case-insensitive,
/// trimmed). Rules ending in `*` match by prefix.
pub fn is_identity_header_to_strip(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    IDENTITY_HEADERS_TO_STRIP.iter().any(|rule| {
        if let Some(prefix) = rule.strip_suffix('*') {
            lower.starts_with(prefix)
        } else {
            lower == *rule
        }
    })
}

pub type CliFn = dyn Fn(&[&str], Duration) -> Result<String, String> + Send + Sync;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhoIsMode {
    /// Log/audit the first-hand identity decision without blocking: [`binding_decision`]
    /// always returns `(true, reason)` where `reason` is what `Enforce` would have produced.
    Audit,
    /// Enforce the policy: [`binding_decision`] returns `(false, reason)` on any missing,
    /// mismatched, invalid, or self-denied identity.
    Enforce,
}

/// The local node's own identity, used by [`is_self_peer`] to reject self-originated requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfIdentity {
    /// Local node IP addresses (IPv4 and/or IPv6, e.g. from `tailscale ip`).
    pub ips: Vec<IpAddr>,
    /// Local node StableID, used as fallback/authoritative match when IPs differ.
    pub node_id: Option<String>,
}

fn trimmed_non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

impl SelfIdentity {
    /// Returns `true` when at least one IP or a non-empty `node_id` is populated.
    pub fn is_known(&self) -> bool {
        !self.ips.is_empty() || trimmed_non_empty(self.node_id.as_deref()).is_some()
    }
}

/// First-hand binding policy evaluated by [`binding_decision`].
///
/// Construct via [`BindingPolicy::new`] so `require_users` and `require_tags` are trimmed,
/// lowercased, and filtered of blank entries on construction. `has_invalid_binding` is private
/// so external callers cannot construct an inconsistent flag/vector combination; use
/// [`BindingPolicy::has_invalid_binding`] to inspect it. [`binding_decision`] also normalizes
/// both lists on every call, so post-construction mutation to all-blank entries still fails
/// closed with `"invalid-binding"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingPolicy {
    pub mode: WhoIsMode,
    /// When `true`, reject peers matching [`is_self_peer`], and fail closed with
    /// `"self-identity-unavailable"` when `self_id` is `None` or has no known IP/node ID.
    pub deny_self: bool,
    /// Logins allowed by first-hand WhoIs (trimmed and lowercased before matching).
    pub require_users: Vec<String>,
    /// Tags allowed by first-hand WhoIs (trimmed and lowercased before matching).
    pub require_tags: Vec<String>,
    /// Set by [`BindingPolicy::new`] when a non-empty `require_users` or `require_tags`
    /// input normalized to empty (e.g. all blank entries), so [`binding_decision`] still
    /// fails closed with `"invalid-binding"` after normalization drops those entries.
    has_invalid_binding: bool,
}

/// Normalize a Tailscale user identity for case-insensitive comparison.
///
/// Matches peer-side user matching (`trim().to_lowercase()`), folding in the full Unicode
/// alphabet rather than restricting users to the ASCII-only tag alphabet.
pub fn normalize_user(user: &str) -> String {
    user.trim().to_lowercase()
}

/// Normalize a Tailscale ACL tag for case-insensitive comparison across config validation,
/// identity policy evaluation, and runtime matching.
///
/// Tailscale tags are strictly ASCII (`tag:[A-Za-z][A-Za-z0-9-]*`); ASCII-only lowercasing
/// prevents Unicode case-folding confusables such as Kelvin sign `K` (U+212A) folding to `k`.
pub fn normalize_tag(tag: &str) -> String {
    tag.trim().to_ascii_lowercase()
}

fn normalize_user_entries<I, S>(entries: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    entries
        .into_iter()
        .map(|s| normalize_user(s.as_ref()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_tag_entries<I, S>(entries: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    entries
        .into_iter()
        .map(|s| normalize_tag(s.as_ref()))
        .filter(|s| !s.is_empty())
        .collect()
}

impl BindingPolicy {
    /// Construct a [`BindingPolicy`] with normalized (trimmed, lowercased, non-blank)
    /// `require_users` and `require_tags`.
    pub fn new<U, T, SU, ST>(
        mode: WhoIsMode,
        deny_self: bool,
        require_users: U,
        require_tags: T,
    ) -> Self
    where
        U: IntoIterator<Item = SU>,
        T: IntoIterator<Item = ST>,
        SU: AsRef<str>,
        ST: AsRef<str>,
    {
        let raw_users: Vec<String> = require_users
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .collect();
        let raw_tags: Vec<String> = require_tags
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .collect();
        let normalized_users = normalize_user_entries(&raw_users);
        let normalized_tags = normalize_tag_entries(&raw_tags);
        let has_invalid_binding = (!raw_users.is_empty() && normalized_users.is_empty())
            || (!raw_tags.is_empty() && normalized_tags.is_empty());
        Self {
            mode,
            deny_self,
            require_users: normalized_users,
            require_tags: normalized_tags,
            has_invalid_binding,
        }
    }

    /// Returns `true` if [`BindingPolicy::new`] received a non-empty `require_users` or
    /// `require_tags` input that normalized to empty (e.g. all blank entries).
    ///
    /// This flag is construction-only and cannot be set directly by external callers:
    ///
    /// ```compile_fail
    /// use oab_tailnet_identity::{BindingPolicy, WhoIsMode};
    /// let _ = BindingPolicy {
    ///     mode: WhoIsMode::Enforce,
    ///     deny_self: false,
    ///     require_users: vec!["user@example.com".to_string()],
    ///     require_tags: vec![],
    ///     has_invalid_binding: true,
    /// };
    /// ```
    pub fn has_invalid_binding(&self) -> bool {
        self.has_invalid_binding
    }
}

/// Configuration for [`WhoIs`] lookup caching, timeout, and concurrency limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhoIsConfig {
    pub positive_ttl: Duration,
    pub negative_ttl: Duration,
    pub timeout: Duration,
    pub cache_cap: usize,
    pub max_inflight: usize,
}

impl Default for WhoIsConfig {
    fn default() -> Self {
        Self {
            positive_ttl: WHOIS_TTL,
            negative_ttl: WHOIS_NEGATIVE_TTL,
            timeout: WHOIS_TIMEOUT,
            cache_cap: WHOIS_CACHE_CAP,
            max_inflight: WHOIS_MAX_INFLIGHT,
        }
    }
}

/// The production Tailscale CLI runner. Stderr is dropped; stdout is returned to the caller. A
/// runaway command is killed at `timeout`.
pub fn tailscale_cli(args: &[&str], timeout: Duration) -> Result<String, String> {
    let name = args.first().copied().unwrap_or("");
    let mut child = Command::new("tailscale")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("tailscale {name}: cannot run: {e}"))?;
    let Some(mut out) = child.stdout.take() else {
        return Err(format!("tailscale {name}: no stdout pipe"));
    };
    let reader = thread::spawn(move || {
        let mut text = String::new();
        let _ = out.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let text = reader.join().unwrap_or_default();
                return if status.success() {
                    Ok(text)
                } else {
                    Err(format!("tailscale {name} exited with {status}"))
                };
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("tailscale {name} timed out"));
            }
            Err(e) => return Err(format!("tailscale {name}: wait: {e}")),
        }
    }
}

/// `100.64.0.0/10`, the address range Tailscale assigns to nodes.
pub fn is_tailnet_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Parse the node's tailnet IPv4 address from `tailscale ip -4` output, refusing LAN, loopback,
/// and wildcard answers.
pub fn tailnet_ipv4_from_cli(output: &str) -> Result<Ipv4Addr, String> {
    let ip: Ipv4Addr = output
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .parse()
        .map_err(|_| "tailscale ip -4 printed no IPv4 address".to_string())?;
    if is_tailnet_ipv4(ip) {
        Ok(ip)
    } else {
        Err("tailscale ip -4 is outside the tailnet range 100.64.0.0/10".to_string())
    }
}

/// The node's tailnet IPv4 address, refusing LAN, loopback and wildcard answers.
pub fn tailnet_ipv4(cli: &CliFn) -> Result<Ipv4Addr, String> {
    let out = cli(&["ip", "-4"], CLI_TIMEOUT)?;
    tailnet_ipv4_from_cli(&out)
}

/// First-hand caller identity returned by local tailscaled WhoIs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Peer IP address when resolved via [`WhoIs::lookup`].
    pub ip: Option<IpAddr>,
    /// Stable node id, when Tailscale reports one.
    pub node_id: Option<String>,
    /// First DNS label of the machine name.
    pub node_name: String,
    /// Lowercased user login. Tagged machines have no user login for authorization purposes.
    pub user: Option<String>,
    pub tags: Vec<String>,
}

/// Parse `tailscale whois --json <ip>` output into a [`PeerIdentity`].
///
/// Tagged nodes are machine principals: `user` is always `None` when `tags` is non-empty.
pub fn parse_whois(text: &str) -> Option<PeerIdentity> {
    let v: Value = serde_json::from_str(text).ok()?;
    let full = v.pointer("/Node/Name")?.as_str()?.trim_end_matches('.');
    let node_name = full.split('.').next().filter(|s| !s.is_empty())?;
    let node_id = v
        .pointer("/Node/StableID")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tags: Vec<String> = v
        .pointer("/Node/Tags")
        .and_then(Value::as_array)
        .map(|tags| {
            tags.iter()
                .filter_map(|t| t.as_str().map(normalize_tag))
                .collect()
        })
        .unwrap_or_default();
    // A tagged machine is a machine principal, not the user profile Tailscale may still expose.
    let user = if tags.is_empty() {
        v.pointer("/UserProfile/LoginName")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    Some(PeerIdentity {
        ip: None,
        node_id,
        node_name: node_name.to_string(),
        user,
        tags,
    })
}

/// Returns `true` when the peer matches `self_id` by IP (fast path) or StableID (`node_id`).
pub fn is_self_peer(peer_ip: IpAddr, peer: Option<&PeerIdentity>, self_id: &SelfIdentity) -> bool {
    if self_id.ips.contains(&peer_ip) {
        return true;
    }
    if let (Some(self_node_id), Some(peer_node_id)) = (
        trimmed_non_empty(self_id.node_id.as_deref()),
        trimmed_non_empty(peer.and_then(|p| p.node_id.as_deref())),
    ) {
        if self_node_id == peer_node_id {
            return true;
        }
    }
    false
}

fn apply_mode(mode: WhoIsMode, would_allow: bool, reason: &'static str) -> (bool, &'static str) {
    match mode {
        WhoIsMode::Enforce => (would_allow, reason),
        WhoIsMode::Audit => (true, reason),
    }
}

/// The first-hand binding decision.
///
/// Mode semantics:
/// - In [`WhoIsMode::Enforce`], returns `(false, reason)` on any denial condition.
/// - In [`WhoIsMode::Audit`], always returns `(true, reason)` (never rejects) with the exact
///   `reason` that `Enforce` would have produced, so callers can log/audit without blocking.
///
/// Evaluation order:
/// 1. If `policy.deny_self` is `true`:
///    - If `self_id` is `None` or has neither any IP in `ips` nor a non-empty `node_id` (`!is_known()`),
///      fails closed with `"self-identity-unavailable"`.
///    - If `self_id` matches the caller via [`is_self_peer`], denies with `"self-peer"`.
/// 2. `policy.require_users` and `policy.require_tags` are trimmed, lowercased, and filtered
///    of blank entries before evaluation. If raw entries were supplied but all normalized to
///    empty, fails closed with `"invalid-binding"` instead of treating the rule as open.
/// 3. With no user/tag binding configured, allows with `"no-binding"`; the bearer token
///    remains the door.
/// 4. Missing WhoIs denies with `"no-whois"`. Otherwise any one configured user or tag match
///    is enough (a tagged machine has no user, so requiring both kinds at once would be
///    impossible).
pub fn binding_decision(
    peer_ip: IpAddr,
    id: Option<&PeerIdentity>,
    policy: &BindingPolicy,
    self_id: Option<&SelfIdentity>,
) -> (bool, &'static str) {
    if policy.deny_self {
        match self_id {
            Some(self_id) if self_id.is_known() => {
                if is_self_peer(peer_ip, id, self_id) {
                    return apply_mode(policy.mode, false, "self-peer");
                }
            }
            _ => {
                return apply_mode(policy.mode, false, "self-identity-unavailable");
            }
        }
    }
    let raw_users_nonempty = !policy.require_users.is_empty();
    let raw_tags_nonempty = !policy.require_tags.is_empty();
    let users = normalize_user_entries(&policy.require_users);
    let tags = normalize_tag_entries(&policy.require_tags);
    if policy.has_invalid_binding
        || (raw_users_nonempty && users.is_empty())
        || (raw_tags_nonempty && tags.is_empty())
    {
        return apply_mode(policy.mode, false, "invalid-binding");
    }
    if users.is_empty() && tags.is_empty() {
        return (true, "no-binding");
    }
    let Some(id) = id else {
        return apply_mode(policy.mode, false, "no-whois");
    };
    if let Some(user) = &id.user {
        let user_lower = normalize_user(user);
        if users.iter().any(|u| u == &user_lower) {
            return (true, "user-matched");
        }
    }
    if id.tags.iter().any(|t| tags.contains(&normalize_tag(t))) {
        return (true, "tag-matched");
    }
    if !users.is_empty() && id.user.is_none() && tags.is_empty() {
        return apply_mode(policy.mode, false, "tagged-node-no-user");
    }
    apply_mode(policy.mode, false, "binding-not-matched")
}

struct InflightGuard<'a>(&'a AtomicUsize);

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct InflightEntry {
    state: Mutex<Option<Option<PeerIdentity>>>,
    cv: Condvar,
}

impl InflightEntry {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn wait(&self) -> Option<PeerIdentity> {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while g.is_none() {
            g = self.cv.wait(g).unwrap_or_else(|p| p.into_inner());
        }
        g.as_ref().and_then(|res| res.clone())
    }

    fn finish(&self, result: Option<PeerIdentity>) {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(result);
        self.cv.notify_all();
    }
}

/// Ensures an in-flight leader entry is always removed and waiters notified even on early return or panic.
struct LeaderGuard<'a> {
    inflight_ips: &'a Mutex<HashMap<IpAddr, Arc<InflightEntry>>>,
    ip: IpAddr,
    entry: Arc<InflightEntry>,
    completed: bool,
}

impl LeaderGuard<'_> {
    fn complete(mut self, result: Option<PeerIdentity>) {
        self.completed = true;
        {
            let mut map = self.inflight_ips.lock().unwrap_or_else(|p| p.into_inner());
            map.remove(&self.ip);
        }
        self.entry.finish(result);
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut map = self.inflight_ips.lock().unwrap_or_else(|p| p.into_inner());
                map.remove(&self.ip);
            }
            self.entry.finish(None);
        }
    }
}

/// Bounded lookup cache for positive and failed WhoIs lookups, with per-IP in-flight coalescing
/// and an overall in-flight concurrency cap. Fail-closed: errors and saturation return `None`.
pub struct WhoIs {
    cli: Arc<CliFn>,
    cache: Mutex<HashMap<IpAddr, (Instant, Option<PeerIdentity>)>>,
    inflight_ips: Mutex<HashMap<IpAddr, Arc<InflightEntry>>>,
    config: WhoIsConfig,
    inflight: AtomicUsize,
}

impl WhoIs {
    pub fn new(cli: Arc<CliFn>) -> WhoIs {
        Self::with_config(cli, WhoIsConfig::default())
    }

    pub fn with_config(cli: Arc<CliFn>, config: WhoIsConfig) -> WhoIs {
        WhoIs {
            cli,
            cache: Mutex::new(HashMap::new()),
            inflight_ips: Mutex::new(HashMap::new()),
            config,
            inflight: AtomicUsize::new(0),
        }
    }

    /// Return a valid positive cache entry without spawning `tailscale whois`.
    pub fn lookup_cached(&self, ip: IpAddr) -> Option<PeerIdentity> {
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let (at, entry) = cache.get(&ip)?;
        let id = entry.as_ref()?;
        (at.elapsed() < self.config.positive_ttl).then(|| id.clone())
    }

    fn cached_entry(&self, ip: IpAddr) -> Option<Option<PeerIdentity>> {
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        let (at, entry) = cache.get(&ip)?;
        match entry {
            Some(id) if at.elapsed() < self.config.positive_ttl => Some(Some(id.clone())),
            None if at.elapsed() < self.config.negative_ttl => Some(None),
            _ => None,
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<PeerIdentity> {
        if let Some(hit) = self.cached_entry(ip) {
            return hit;
        }
        let entry = {
            let mut inflight_ips = self.inflight_ips.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = inflight_ips.get(&ip).cloned() {
                drop(inflight_ips);
                return existing.wait();
            }
            // Re-check the cache under `inflight_ips` so a miss just populated by a finishing
            // leader is served from cache instead of starting a redundant lookup.
            if let Some(hit) = self.cached_entry(ip) {
                return hit;
            }
            let entry = Arc::new(InflightEntry::new());
            inflight_ips.insert(ip, Arc::clone(&entry));
            entry
        };
        let leader = LeaderGuard {
            inflight_ips: &self.inflight_ips,
            ip,
            entry,
            completed: false,
        };
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.config.max_inflight {
                leader.complete(None);
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        let _guard = InflightGuard(&self.inflight);
        let ip_text = ip.to_string();
        let id = (*self.cli)(&["whois", "--json", ip_text.as_str()], self.config.timeout)
            .ok()
            .and_then(|out| parse_whois(&out))
            .map(|mut p| {
                p.ip = Some(ip);
                p
            });
        {
            let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if cache.len() >= self.config.cache_cap {
                cache.clear();
            }
            cache.insert(ip, (Instant::now(), id.clone()));
        }
        leader.complete(id.clone());
        id
    }
}

/// Per-peer fixed-window budget for pre-auth and unknown-path audit entries.
pub struct PreAuthAuditLimiter {
    peers: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    burst: u32,
    window: Duration,
    peers_cap: usize,
}

impl Default for PreAuthAuditLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl PreAuthAuditLimiter {
    pub fn new() -> Self {
        Self::with_limits(PREAUTH_AUDIT_BURST, PREAUTH_AUDIT_WINDOW)
    }

    pub fn with_limits(burst: u32, window: Duration) -> Self {
        Self::with_cap(burst, window, PREAUTH_AUDIT_PEERS_CAP)
    }

    pub fn with_cap(burst: u32, window: Duration, peers_cap: usize) -> Self {
        Self {
            peers: Mutex::new(HashMap::new()),
            burst,
            window,
            peers_cap,
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        if self.burst == 0 || self.peers_cap == 0 {
            return false;
        }
        let now = Instant::now();
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if !peers.contains_key(&ip) && peers.len() >= self.peers_cap {
            peers.retain(|_, (started, _)| now.duration_since(*started) < self.window);
            if peers.len() >= self.peers_cap {
                if let Some((&oldest_ip, _)) = peers.iter().min_by_key(|(_, (started, _))| *started)
                {
                    peers.remove(&oldest_ip);
                }
            }
        }
        let entry = peers.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 1);
            true
        } else if entry.1 < self.burst {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOIS_USER: &str = r#"{"Node":{"Name":"node.example.ts.net.","StableID":"n1","Tags":[]},"UserProfile":{"LoginName":"User@Example.com"}}"#;
    const WHOIS_TAGGED: &str = r#"{"Node":{"Name":"box.example.ts.net.","StableID":"n2","Tags":["tag:example"]},"UserProfile":{"LoginName":"tagged-devices"}}"#;
    const PEER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7));
    const SELF_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));

    fn policy(users: &[&str], tags: &[&str], mode: WhoIsMode, deny_self: bool) -> BindingPolicy {
        BindingPolicy {
            mode,
            deny_self,
            require_users: users.iter().map(|s| s.to_string()).collect(),
            require_tags: tags.iter().map(|s| s.to_string()).collect(),
            has_invalid_binding: false,
        }
    }

    #[test]
    fn tailnet_address_is_restricted_to_cgnat() {
        assert!(is_tailnet_ipv4(Ipv4Addr::new(100, 64, 0, 7)));
        let upper: Ipv4Addr = format!("100.{}.255.1", 127).parse().unwrap();
        assert!(is_tailnet_ipv4(upper));
        for ip in ["100.128.0.1", "192.0.2.5", "0.0.0.0", "127.0.0.1"] {
            assert!(!is_tailnet_ipv4(ip.parse().unwrap()));
        }
    }

    #[test]
    fn tailnet_ipv4_from_cli_accepts_cgnat_and_rejects_others() {
        assert_eq!(
            tailnet_ipv4_from_cli("100.64.0.7\n100.64.0.8\n"),
            Ok(Ipv4Addr::new(100, 64, 0, 7))
        );
        assert!(tailnet_ipv4_from_cli("127.0.0.1\n").is_err());
        assert!(tailnet_ipv4_from_cli("192.168.1.10\n").is_err());
        assert!(tailnet_ipv4_from_cli("0.0.0.0\n").is_err());
        assert!(tailnet_ipv4_from_cli("").is_err());
        assert!(tailnet_ipv4_from_cli("not-an-ip\n").is_err());
    }

    #[test]
    fn whois_identity_treats_tagged_nodes_as_machine_principals() {
        let user = parse_whois(WHOIS_USER).unwrap();
        assert_eq!(user.ip, None);
        assert_eq!(user.node_name, "node");
        assert_eq!(user.node_id.as_deref(), Some("n1"));
        assert_eq!(user.user.as_deref(), Some("user@example.com"));
        let tagged = parse_whois(WHOIS_TAGGED).unwrap();
        assert_eq!(tagged.ip, None);
        assert_eq!(tagged.node_name, "box");
        assert_eq!(tagged.node_id.as_deref(), Some("n2"));
        assert_eq!(tagged.user, None);
        assert_eq!(tagged.tags, ["tag:example"]);
    }

    #[test]
    fn binding_is_user_or_tag_and_open_when_unconfigured() {
        let user = parse_whois(WHOIS_USER).unwrap();
        let tagged = parse_whois(WHOIS_TAGGED).unwrap();
        assert_eq!(
            binding_decision(
                PEER_IP,
                Some(&user),
                &policy(&[], &[], WhoIsMode::Enforce, false),
                None,
            ),
            (true, "no-binding")
        );
        assert_eq!(
            binding_decision(
                PEER_IP,
                Some(&user),
                &policy(&["user@example.com"], &[], WhoIsMode::Enforce, false),
                None,
            ),
            (true, "user-matched")
        );
        assert_eq!(
            binding_decision(
                PEER_IP,
                Some(&tagged),
                &policy(&["user@example.com"], &[], WhoIsMode::Enforce, false),
                None,
            ),
            (false, "tagged-node-no-user")
        );
        assert_eq!(
            binding_decision(
                PEER_IP,
                Some(&tagged),
                &policy(&[], &["tag:example"], WhoIsMode::Enforce, false),
                None,
            ),
            (true, "tag-matched")
        );
        assert_eq!(
            binding_decision(
                PEER_IP,
                None,
                &policy(&["user@example.com"], &[], WhoIsMode::Enforce, false),
                None,
            ),
            (false, "no-whois")
        );
    }

    #[test]
    fn self_peer_check_matches_ip_or_stable_node_id() {
        let peer_n1 = parse_whois(WHOIS_USER).unwrap();
        let peer_n2 = parse_whois(WHOIS_TAGGED).unwrap();

        let self_by_ip = SelfIdentity {
            ips: vec![SELF_IP],
            node_id: Some("n-self".to_string()),
        };
        // Fast-path IP match works even without a WhoIs result.
        assert!(is_self_peer(SELF_IP, None, &self_by_ip));
        assert!(is_self_peer(SELF_IP, Some(&peer_n2), &self_by_ip));
        assert!(!is_self_peer(PEER_IP, Some(&peer_n2), &self_by_ip));

        // StableID match catches self even if peer IP differs.
        let self_by_id = SelfIdentity {
            ips: vec![SELF_IP],
            node_id: Some("n1".to_string()),
        };
        assert!(is_self_peer(PEER_IP, Some(&peer_n1), &self_by_id));
        assert!(!is_self_peer(PEER_IP, Some(&peer_n2), &self_by_id));
        assert!(!is_self_peer(PEER_IP, None, &self_by_id));

        // Dual-stack IPv4 + IPv6 self identity matches either address without WhoIs.
        let self_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let dual_stack = SelfIdentity {
            ips: vec![SELF_IP, self_v6],
            node_id: Some("n-self".to_string()),
        };
        assert!(is_self_peer(SELF_IP, None, &dual_stack));
        assert!(is_self_peer(self_v6, None, &dual_stack));
        assert!(!is_self_peer(PEER_IP, None, &dual_stack));

        // Empty self identity never matches.
        let empty = SelfIdentity::default();
        assert!(!empty.is_known());
        assert!(!is_self_peer(SELF_IP, Some(&peer_n1), &empty));
        assert!(!is_self_peer(PEER_IP, None, &empty));
    }

    #[test]
    fn is_self_peer_trims_node_id_consistently_with_is_known() {
        let peer_clean = PeerIdentity {
            ip: Some(PEER_IP),
            node_id: Some("n12345".to_string()),
            node_name: "peer.example.ts.net".to_string(),
            user: Some("user@example.com".to_string()),
            tags: vec![],
        };
        let peer_padded = PeerIdentity {
            node_id: Some("  n12345  ".to_string()),
            ..peer_clean.clone()
        };
        let peer_blank = PeerIdentity {
            node_id: Some("   ".to_string()),
            ..peer_clean.clone()
        };

        let self_padded = SelfIdentity {
            ips: vec![],
            node_id: Some("  n12345  ".to_string()),
        };
        assert!(self_padded.is_known());
        assert!(is_self_peer(PEER_IP, Some(&peer_clean), &self_padded));

        let self_clean = SelfIdentity {
            ips: vec![],
            node_id: Some("n12345".to_string()),
        };
        assert!(self_clean.is_known());
        assert!(is_self_peer(PEER_IP, Some(&peer_padded), &self_clean));

        let self_blank = SelfIdentity {
            ips: vec![],
            node_id: Some("   ".to_string()),
        };
        assert!(!self_blank.is_known());
        assert!(!is_self_peer(PEER_IP, Some(&peer_blank), &self_blank));
    }

    #[test]
    fn binding_decision_enforces_deny_self_and_handles_missing_self_id() {
        let user = parse_whois(WHOIS_USER).unwrap();
        let tagged = parse_whois(WHOIS_TAGGED).unwrap();
        let self_id = SelfIdentity {
            ips: vec![SELF_IP],
            node_id: Some("n1".to_string()),
        };
        let deny_policy = policy(&["user@example.com"], &[], WhoIsMode::Enforce, true);

        // Self IP match is denied immediately even without WhoIs.
        assert_eq!(
            binding_decision(SELF_IP, None, &deny_policy, Some(&self_id)),
            (false, "self-peer")
        );
        // Self StableID match is denied even when user matches.
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &deny_policy, Some(&self_id)),
            (false, "self-peer")
        );
        // Self-deny takes precedence even when no user/tag binding is configured.
        let open_deny_self = policy(&[], &[], WhoIsMode::Enforce, true);
        assert_eq!(
            binding_decision(SELF_IP, Some(&tagged), &open_deny_self, Some(&self_id)),
            (false, "self-peer")
        );
        // Missing or empty self_id fails closed when deny_self is enabled.
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &deny_policy, None),
            (false, "self-identity-unavailable")
        );
        let empty_self = SelfIdentity::default();
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &deny_policy, Some(&empty_self)),
            (false, "self-identity-unavailable")
        );
        let blank_node_self = SelfIdentity {
            ips: vec![],
            node_id: Some("   ".to_string()),
        };
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &deny_policy, Some(&blank_node_self)),
            (false, "self-identity-unavailable")
        );
        // deny_self = false allows self when user matches.
        let allow_self = policy(&["user@example.com"], &[], WhoIsMode::Enforce, false);
        assert_eq!(
            binding_decision(SELF_IP, Some(&user), &allow_self, Some(&self_id)),
            (true, "user-matched")
        );
    }

    #[test]
    fn identity_headers_to_strip_matches_ap_core_front_strip_families() {
        for h in [
            "Forwarded",
            "forwarded",
            "X-Forwarded-For",
            "x-forwarded-proto",
            "X-Forwarded-Host",
            "x-real-ip",
            "X-Real-IP",
            "Via",
            "via",
            "CF-Connecting-IP",
            "cf-ray",
            "tailscale-user-login",
            "Tailscale-User-Login",
            "tailscale-user-name",
            "tailscale-user-profile-pic",
            "tailscale-user-custom",
            "Tailscale-Headers-Info",
            "  x-forwarded-port  ",
        ] {
            assert!(
                is_identity_header_to_strip(h),
                "expected {h} to be stripped"
            );
        }
        for h in [
            "authorization",
            "content-type",
            "host",
            "x-request-id",
            "x-custom",
        ] {
            assert!(
                !is_identity_header_to_strip(h),
                "expected {h} not to be stripped"
            );
        }
    }

    #[test]
    fn whois_caches_failed_lookups_for_negative_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let cli: Arc<CliFn> = {
            let calls = Arc::clone(&calls);
            Arc::new(move |_: &[&str], _: Duration| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("tailscaled unavailable".into())
            })
        };
        let whois = WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::from_secs(5),
                negative_ttl: Duration::from_millis(60),
                max_inflight: 4,
                ..WhoIsConfig::default()
            },
        );
        let ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9));
        assert!(whois.lookup_cached(ip).is_none());
        assert!(whois.lookup(ip).is_none());
        assert!(whois.lookup(ip).is_none());
        assert!(whois.lookup(ip).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        thread::sleep(Duration::from_millis(80));
        assert!(whois.lookup(ip).is_none());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn whois_caps_concurrent_inflight_lookups() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Arc::new(Mutex::new(rx));
        let entered = Arc::new(std::sync::Barrier::new(3));
        let cli: Arc<CliFn> = {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let calls = Arc::clone(&calls);
            let rx = Arc::clone(&rx);
            let entered = Arc::clone(&entered);
            Arc::new(move |_: &[&str], _: Duration| {
                calls.fetch_add(1, Ordering::SeqCst);
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                entered.wait();
                let _ = rx.lock().unwrap().recv();
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(WHOIS_USER.to_string())
            })
        };
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::from_secs(5),
                negative_ttl: Duration::from_secs(2),
                max_inflight: 2,
                ..WhoIsConfig::default()
            },
        ));
        let mut blocked = Vec::new();
        for i in 1..=2u8 {
            let w = Arc::clone(&whois);
            blocked.push(thread::spawn(move || {
                w.lookup(IpAddr::V4(Ipv4Addr::new(100, 64, 0, i)))
            }));
        }
        entered.wait();
        assert!(whois
            .lookup(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 99)))
            .is_none());
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tx.send(()).unwrap();
        tx.send(()).unwrap();
        for h in blocked {
            assert!(h.join().unwrap().is_some());
        }
    }

    #[test]
    fn whois_coalesces_concurrent_misses_for_same_ip() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (unblock_tx, unblock_rx) = std::sync::mpsc::channel::<()>();
        let unblock_rx = Arc::new(Mutex::new(unblock_rx));
        let cli: Arc<CliFn> = {
            let calls = Arc::clone(&calls);
            let unblock_rx = Arc::clone(&unblock_rx);
            Arc::new(move |_: &[&str], _: Duration| {
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = unblock_rx.lock().unwrap().recv();
                Ok(WHOIS_USER.to_string())
            })
        };
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::from_secs(5),
                negative_ttl: Duration::from_secs(5),
                max_inflight: 4,
                ..WhoIsConfig::default()
            },
        ));
        let ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let w = Arc::clone(&whois);
            handles.push(thread::spawn(move || w.lookup(ip)));
        }
        started_rx.recv().unwrap();
        // Give the remaining threads a moment to enter lookup and wait on the leader.
        thread::sleep(Duration::from_millis(50));
        unblock_tx.send(()).unwrap();
        for h in handles {
            let id = h.join().unwrap().expect("expected coalesced identity");
            assert_eq!(id.ip, Some(ip));
            assert_eq!(id.user.as_deref(), Some("user@example.com"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn preauth_audit_limiter_bounds_burst_per_window() {
        let limiter = PreAuthAuditLimiter::with_limits(3, Duration::from_secs(60));
        let ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
        let other = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 11));
        assert!(limiter.allow(ip));
        assert!(limiter.allow(ip));
        assert!(limiter.allow(ip));
        assert!(!limiter.allow(ip));
        assert!(limiter.allow(other));
    }

    #[test]
    fn preauth_audit_limiter_evicts_expired_then_oldest_without_clearing_table() {
        // 1. Active peer windows: hitting cap evicts only the oldest entry, keeping newer peer blocked.
        let active_cap = PreAuthAuditLimiter::with_cap(1, Duration::from_secs(60), 2);
        let peer_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let peer_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let peer_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));
        assert!(active_cap.allow(peer_a));
        assert!(!active_cap.allow(peer_a));
        thread::sleep(Duration::from_millis(2));
        assert!(active_cap.allow(peer_b));
        assert!(!active_cap.allow(peer_b));

        assert!(active_cap.allow(peer_c));
        assert_eq!(active_cap.peers.lock().unwrap().len(), 2);
        assert!(
            !active_cap.allow(peer_b),
            "peer_b budget must remain exhausted when peer_c arrives"
        );

        // 2. Expired window gets reclaimed before active peers.
        let expiring = PreAuthAuditLimiter::with_cap(1, Duration::from_millis(20), 2);
        assert!(expiring.allow(peer_a));
        thread::sleep(Duration::from_millis(30));
        assert!(expiring.allow(peer_b));
        assert!(!expiring.allow(peer_b));
        assert!(expiring.allow(peer_c));
        let guard = expiring.peers.lock().unwrap();
        assert_eq!(guard.len(), 2);
        assert!(!guard.contains_key(&peer_a));
        assert!(guard.contains_key(&peer_b));
        assert!(guard.contains_key(&peer_c));
        drop(guard);
        assert!(!expiring.allow(peer_b));
    }

    #[test]
    fn binding_decision_audit_mode_allows_with_reason_and_enforce_denies() {
        let user = parse_whois(WHOIS_USER).unwrap();
        let tagged = parse_whois(WHOIS_TAGGED).unwrap();
        let self_id = SelfIdentity {
            ips: vec![SELF_IP],
            node_id: Some("n1".to_string()),
        };

        // Self-peer: Audit allows with reason, Enforce denies.
        let audit_self = BindingPolicy::new(WhoIsMode::Audit, true, ["user@example.com"], [""; 0]);
        assert_eq!(
            binding_decision(SELF_IP, Some(&user), &audit_self, Some(&self_id)),
            (true, "self-peer")
        );
        // Unavailable self identity: Audit allows with reason, Enforce denies.
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &audit_self, None),
            (true, "self-identity-unavailable")
        );
        // Missing WhoIs: Audit allows with reason.
        assert_eq!(
            binding_decision(PEER_IP, None, &audit_self, Some(&self_id)),
            (true, "no-whois")
        );
        // Tagged node when only user is required: Audit allows with reason.
        assert_eq!(
            binding_decision(PEER_IP, Some(&tagged), &audit_self, Some(&self_id)),
            (true, "tagged-node-no-user")
        );
        // Mismatched user/tag: Audit allows with reason, Enforce denies.
        let audit_mismatch = BindingPolicy::new(
            WhoIsMode::Audit,
            false,
            ["other@example.com"],
            ["tag:other"],
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &audit_mismatch, None),
            (true, "binding-not-matched")
        );
        let enforce_mismatch = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            ["other@example.com"],
            ["tag:other"],
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &enforce_mismatch, None),
            (false, "binding-not-matched")
        );
    }

    #[test]
    fn binding_policy_normalizes_rules_and_rejects_all_blank_rules() {
        let user = parse_whois(WHOIS_USER).unwrap();
        let tagged = parse_whois(WHOIS_TAGGED).unwrap();

        // Constructor trims, lowercases, and drops blank entries.
        let constructed = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            ["  User@Example.COM ", "   ", ""],
            ["  TAG:Example  ", "	"],
        );
        assert_eq!(constructed.require_users, ["user@example.com"]);
        assert_eq!(constructed.require_tags, ["tag:example"]);
        assert!(!constructed.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &constructed, None),
            (true, "user-matched")
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&tagged), &constructed, None),
            (true, "tag-matched")
        );

        // Direct struct literal with mixed-case / whitespace is still normalized in binding_decision.
        let raw_mixed = policy(
            &["  USER@EXAMPLE.COM  "],
            &["  TAG:EXAMPLE "],
            WhoIsMode::Enforce,
            false,
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &raw_mixed, None),
            (true, "user-matched")
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&tagged), &raw_mixed, None),
            (true, "tag-matched")
        );

        // Raw struct literal with only blank rules fails closed in Enforce (never open "no-binding").
        let raw_blank = policy(&["   "], &["	"], WhoIsMode::Enforce, false);
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &raw_blank, None),
            (false, "invalid-binding")
        );
        let raw_blank_audit = policy(&["   "], &[], WhoIsMode::Audit, false);
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &raw_blank_audit, None),
            (true, "invalid-binding")
        );
    }

    #[test]
    fn binding_policy_new_all_blank_rules_fail_closed_with_invalid_binding() {
        let user = parse_whois(WHOIS_USER).unwrap();

        let empty_rules = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            Vec::<String>::new(),
            Vec::<String>::new(),
        );
        assert!(!empty_rules.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &empty_rules, None),
            (true, "no-binding")
        );

        let enforce_blank_users = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            vec!["  ".to_string()],
            Vec::<String>::new(),
        );
        assert!(enforce_blank_users.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &enforce_blank_users, None),
            (false, "invalid-binding")
        );
        let audit_blank_users = BindingPolicy::new(
            WhoIsMode::Audit,
            false,
            vec!["  ".to_string()],
            Vec::<String>::new(),
        );
        assert!(audit_blank_users.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &audit_blank_users, None),
            (true, "invalid-binding")
        );

        let enforce_blank_tags = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            Vec::<String>::new(),
            vec!["\t".to_string()],
        );
        assert!(enforce_blank_tags.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &enforce_blank_tags, None),
            (false, "invalid-binding")
        );
        let audit_blank_tags = BindingPolicy::new(
            WhoIsMode::Audit,
            false,
            Vec::<String>::new(),
            vec!["\t".to_string()],
        );
        assert!(audit_blank_tags.has_invalid_binding());
        assert_eq!(
            binding_decision(PEER_IP, Some(&user), &audit_blank_tags, None),
            (true, "invalid-binding")
        );
    }

    #[test]
    fn normalize_tag_folds_ascii_only_and_rejects_unicode_confusables() {
        assert_eq!(normalize_tag("  TAG:Example-Bot  "), "tag:example-bot");
        assert_eq!(normalize_tag("  TAG:CAFÉ  "), "tag:cafÉ");
        assert_ne!(normalize_tag("  TAG:CAFÉ  "), "tag:café");
        assert_eq!(normalize_tag("tag:\u{212a}"), "tag:\u{212a}");
        assert_ne!(normalize_tag("tag:\u{212a}"), "tag:k");

        let parsed = parse_whois(
            r#"{"Node":{"Name":"node-a.tail.ts.net.","StableID":"n1","Tags":["  TAG:CAFÉ  "]}}"#,
        )
        .expect("whois with unicode tag should parse");
        assert_eq!(parsed.tags, vec!["tag:cafÉ"]);

        let policy_cafe = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            Vec::<String>::new(),
            vec!["  TAG:CAFÉ  "],
        );
        let peer = PeerIdentity {
            ip: Some(PEER_IP),
            node_id: Some("n1".to_string()),
            node_name: "node-a".to_string(),
            user: None,
            tags: vec!["tag:café".to_string()],
        };
        assert_eq!(
            binding_decision(PEER_IP, Some(&peer), &policy_cafe, None),
            (false, "binding-not-matched")
        );

        let policy_kelvin = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            Vec::<String>::new(),
            vec!["tag:\u{212a}"],
        );
        let peer_k = PeerIdentity {
            tags: vec!["tag:k".to_string()],
            ..peer.clone()
        };
        assert_eq!(
            binding_decision(PEER_IP, Some(&peer_k), &policy_kelvin, None),
            (false, "binding-not-matched")
        );

        let peer_mixed = PeerIdentity {
            tags: vec!["  TAG:Example-Bot  ".to_string()],
            ..peer
        };
        let policy_ascii = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            Vec::<String>::new(),
            vec!["tag:example-bot"],
        );
        assert_eq!(
            binding_decision(PEER_IP, Some(&peer_mixed), &policy_ascii, None),
            (true, "tag-matched")
        );
    }

    #[test]
    fn normalize_user_folds_unicode_separately_from_ascii_tags() {
        assert_eq!(
            normalize_user("  ALICE@CAFÉ.EXAMPLE  "),
            "alice@café.example"
        );
        // Tag normalizer must stay ASCII-only.
        assert_eq!(normalize_tag("  TAG:CAFÉ  "), "tag:cafÉ");

        let policy = BindingPolicy::new(
            WhoIsMode::Enforce,
            false,
            vec!["  ALICE@CAFÉ.EXAMPLE  "],
            vec!["  TAG:CAFÉ  "],
        );
        assert_eq!(policy.require_users, vec!["alice@café.example"]);
        assert_eq!(policy.require_tags, vec!["tag:cafÉ"]);

        let user_peer = PeerIdentity {
            ip: None,
            node_id: Some("n1".to_string()),
            node_name: "laptop".to_string(),
            user: Some("alice@café.example".to_string()),
            tags: Vec::new(),
        };
        assert_eq!(
            binding_decision(PEER_IP, Some(&user_peer), &policy, None),
            (true, "user-matched")
        );

        let tag_peer = PeerIdentity {
            ip: None,
            node_id: Some("n2".to_string()),
            node_name: "bot".to_string(),
            user: None,
            tags: vec!["tag:café".to_string()],
        };
        assert_eq!(
            binding_decision(PEER_IP, Some(&tag_peer), &policy, None),
            (false, "binding-not-matched")
        );
    }
}
