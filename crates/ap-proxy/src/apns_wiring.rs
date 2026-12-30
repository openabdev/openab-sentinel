//! Optional APNs daemon wiring for `ap-proxy` (`openabdev/openab-sentinel#159`, `#163`).
//!
//! Responsibilities:
//! - Load optional APNs configuration from environment (`SENTINEL_APNS_*`) via
//!   `sentinel_gate_core::ApnsConfig::from_env`. Missing configuration degrades cleanly to disabled mode.
//! - Mount the `sentinel-gate-core` Axum router exposing:
//!   - `PATCH /api/v1/devices/{device_id}/apns`
//!   - `DELETE /api/v1/devices/{device_id}/apns`
//!     (reusing `GateStore::update_apns` / `clear_apns` and `require_trusted_peer` auth checks).
//! - Satisfy `#163` gating condition on `publish`:
//!   - Persist/commit the pending event to `GateStore` synchronously and return immediately.
//!   - Run APNs wake-up dispatch asynchronously (`tokio::spawn`) wrapped in an overall timeout.
//!   - Never log raw device tokens, `.p8` keys, JWTs, or sensitive approval details.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use oab_tailnet_identity::{
    is_identity_header_to_strip, BindingPolicy, PreAuthAuditLimiter, SelfIdentity, WhoIs,
    WHOIS_TIMEOUT,
};
use sentinel_gate_core::{
    build_router, format_rfc3339, parse_rfc3339, verify_whois_enforce, ApnsConfig, ApnsDispatcher,
    ApnsSendOutcome, DecisionKind, EventStatus, GateError, GateEvent, GateStore, PeerIdentity,
    PublishEventInput, PublishedEvent, RiskLevel, ScanSummary,
};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::error::Elapsed;

use crate::approval::PolicySource;
use crate::hold::{ApproveResult, DenyResult, Table};

/// Approver label written to `ap-proxy` audit records for decisions bridged from `GateStore`.
pub const GATE_APPROVER: &str = "apns-gate";

/// Returns `true` when the HTTP request represents a GitHub merge action (or an ambiguous
/// canonicalization / duplicate-key GraphQL payload on a held route) that requires high-risk
/// (`RiskLevel::Red`) owner-presence verification on approve:
/// - REST `PUT /repos/{owner}/{repo}/pulls/{number}/merge` (canonicalized, case-insensitive)
/// - REST `POST /repos/{owner}/{repo}/merges` (canonicalized, case-insensitive)
/// - GraphQL `mergePullRequest` mutation (canonicalized `/graphql`, strict no-dup-key JSON,
///   delegated to `ap_core::github::classify_request`)
pub fn is_merge_action(method: &str, path: &str, body: Option<&[u8]>) -> bool {
    let method_upper = method.trim().to_ascii_uppercase();
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let Some(canon) = ap_core::canon::canonicalize_for_classified_match(raw_path) else {
        // Ambiguous percent-encoding / invalid UTF-8 / over-layered encoding -> fail closed.
        return true;
    };
    let clean_path = canon.canonical.as_str();
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    if method_upper == "PUT"
        && segs.len() == 6
        && segs[0].eq_ignore_ascii_case("repos")
        && !segs[1].is_empty()
        && !segs[2].is_empty()
        && segs[3].eq_ignore_ascii_case("pulls")
        && !segs[4].is_empty()
        && segs[4].bytes().all(|b| b.is_ascii_digit())
        && segs[5].eq_ignore_ascii_case("merge")
    {
        return true;
    }

    if method_upper == "POST"
        && segs.len() == 4
        && segs[0].eq_ignore_ascii_case("repos")
        && !segs[1].is_empty()
        && !segs[2].is_empty()
        && segs[3].eq_ignore_ascii_case("merges")
    {
        return true;
    }

    if method_upper == "POST" && clean_path.eq_ignore_ascii_case("/graphql") {
        let Some(bytes) = body else {
            return false;
        };
        if ap_core::policy::parse_json_no_dup_keys(bytes).is_err() {
            // Duplicate JSON keys (e.g. duplicate `"query"`), malformed JSON, non-finite numbers,
            // or trailing bytes on a held GraphQL request -> fail closed.
            return true;
        }
        return ap_core::github::classify_request("POST", "/graphql", Some(bytes)).action_class
            == "github.pull_request.merge";
    }

    false
}

/// Computes the daemon-side risk level for a held request, elevating merge actions to
/// [`RiskLevel::Red`] without ever lowering an already-`Red` risk level.
pub fn hold_risk_level(
    base: RiskLevel,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> RiskLevel {
    if is_merge_action(method, path, body) {
        RiskLevel::Red
    } else {
        base
    }
}

/// Maximum concurrent `event_id -> hold_id` mappings kept in memory (matches `hold::DONE_MAX`).
const MAX_HOLD_MAPPINGS: usize = 1024;

/// Overall timeout wrapping a single background APNs dispatch batch across all devices/retries.
///
/// Mirrors `hold_path::NOTIFY_CAP` so a slow or unreachable APNs endpoint never blocks publish
/// or leaves background tasks hanging indefinitely (`#163`).
pub const DEFAULT_APNS_DISPATCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Environment variable configuring the durable JSON file path for enrolled devices/pairings.
pub const DEVICE_STORE_PATH_ENV: &str = "SENTINEL_DEVICE_STORE_PATH";

/// Optional environment variable explicitly scoping production hold-event publishing to a single
/// normalized `tailnet_identity` (highest precedence over single-user `require_users` inference).
pub const PUBLISH_IDENTITY_ENV: &str = "SENTINEL_APNS_PUBLISH_IDENTITY";

/// Explicit comma-separated allowlist of verified tailnet user logins authorized on the owner
/// plane (device pairing, passkey registration, and `PUT /api/v1/tier-overrides`, `#460` AC4).
/// Never sourced from routing settings such as [`PUBLISH_IDENTITY_ENV`].
pub const OWNER_IDENTITIES_ENV: &str = "SENTINEL_OWNER_IDENTITIES";

/// Parses a comma-separated list of owner user identities, trimming whitespace, rejecting empty
/// entries, control characters, and `tag:*` entries, and normalizing via Unicode lowercase.
pub fn parse_owner_identities(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw else {
        return Vec::new();
    };
    s.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && !entry.chars().any(char::is_control))
        .map(sentinel_gate_core::normalize_sync_identity)
        .filter(|norm| !norm.is_empty() && !norm.starts_with("tag:"))
        .collect()
}

/// Reads [`OWNER_IDENTITIES_ENV`] from the process environment.
pub fn owner_identities_from_env() -> Vec<String> {
    let raw = std::env::var(OWNER_IDENTITIES_ENV).ok();
    parse_owner_identities(raw.as_deref())
}

/// Parses an optional publish identity value, trimming whitespace, rejecting control characters,
/// and normalizing with Unicode lowercase (`sentinel_gate_core::normalize_sync_identity`).
/// Returns `None` when unset, whitespace-only, or containing control characters.
pub fn parse_publish_identity(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(sentinel_gate_core::normalize_sync_identity)
}

/// Reads [`PUBLISH_IDENTITY_ENV`] from the process environment.
pub fn publish_identity_from_env() -> Option<String> {
    let raw = std::env::var(PUBLISH_IDENTITY_ENV).ok();
    parse_publish_identity(raw.as_deref())
}

/// Dynamic resolver returning the scoped `tailnet_identity` for production hold-event publishing.
pub type PublishIdentitySource = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Extracts a unique normalized `tailnet_identity` when `users` contains exactly one distinct
/// non-empty user identity; returns `None` when empty or ambiguous (multiple distinct users).
pub fn single_user_publish_identity<S: AsRef<str>>(users: &[S]) -> Option<String> {
    let mut unique: Option<String> = None;
    for raw in users {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = sentinel_gate_core::normalize_sync_identity(trimmed);
        match unique.as_deref() {
            None => unique = Some(norm),
            Some(prev) if prev == norm => {}
            Some(_) => return None,
        }
    }
    unique
}

/// Extracts a unique normalized `tailnet_identity` from a [`BindingPolicy`] when it allows
/// exactly one user identity and no tag-based peers.
pub fn single_user_publish_identity_from_policy(policy: &BindingPolicy) -> Option<String> {
    if !policy.require_tags.is_empty() {
        return None;
    }
    single_user_publish_identity(&policy.require_users)
}

/// Builds the single authoritative [`PublishIdentitySource`] for an [`ApnsDaemonState`]
/// (deduplicating wiring between [`ApnsDaemonState::wire_from_env`] and `ap-proxy` startup):
///
/// 1. Explicit `explicit_publish_identity` (`SENTINEL_APNS_PUBLISH_IDENTITY`) — highest precedence.
/// 2. Explicit `apns_listen` env override (`SENTINEL_APNS_REQUIRE_USERS` when
///    `SENTINEL_APNS_REQUIRE_TAGS` is empty):
///    - single distinct user -> static `Some(user)`
///    - multiple distinct users -> ambiguous (`None`, does not fall through to `[direct_bind]`)
/// 3. Live `[direct_bind]` policy source (via `direct_bind_policy`):
///    - single distinct user with empty `require_tags` -> `Some(user)`
///    - otherwise -> `None` (production `publish` fails closed)
pub fn build_publish_identity_source(
    explicit_publish_identity: Option<&str>,
    apns_listen: Option<&ApnsListenEnv>,
    direct_bind_policy: Option<Arc<dyn Fn() -> Option<BindingPolicy> + Send + Sync>>,
) -> Option<PublishIdentitySource> {
    if let Some(id) = parse_publish_identity(explicit_publish_identity) {
        return Some(Arc::new(move || Some(id.clone())));
    }
    if let Some(listen) = apns_listen {
        if listen.require_tags.is_empty() && !listen.require_users.is_empty() {
            return single_user_publish_identity(&listen.require_users).map(|id| {
                let src: PublishIdentitySource = Arc::new(move || Some(id.clone()));
                src
            });
        }
    }
    direct_bind_policy.map(|policy_fn| {
        let src: PublishIdentitySource = Arc::new(move || {
            (policy_fn)().and_then(|p| single_user_publish_identity_from_policy(&p))
        });
        src
    })
}

/// Reads [`DEVICE_STORE_PATH_ENV`] from the process environment.
///
/// Returns `None` when unset or whitespace-only (in-memory fallback).
pub fn device_store_path_from_env() -> Option<std::path::PathBuf> {
    let raw = std::env::var(DEVICE_STORE_PATH_ENV).ok();
    parse_device_store_path(raw.as_deref())
}

/// Parses an optional device store path value, trimming whitespace.
pub fn parse_device_store_path(raw: Option<&str>) -> Option<std::path::PathBuf> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
}

/// Safety margin added on top of `WHOIS_TIMEOUT` for async wrappers around blocking WhoIs.
pub const WHOIS_ASYNC_MARGIN: Duration = Duration::from_millis(500);

/// Optional environment configuration for mounting the APNs `sentinel-gate-core` router on a dedicated
/// tailnet-authenticated `WhoIs` `Enforce` listener.
///
/// Leaving `SENTINEL_APNS_LISTEN` unset disables the listener cleanly so existing deployments
/// are unaffected.
///
/// **Allowlist precedence and bound-tag override contract (`#175`, `#290`):**
///
/// *Contract: bound is the default; explicit env override always leaves a loud audit trail.*
///
/// - Entries in `SENTINEL_APNS_REQUIRE_USERS` and `SENTINEL_APNS_REQUIRE_TAGS` are comma-split,
///   trimmed, and empty items are dropped; whitespace-only env vars are therefore treated as unset.
/// - **Explicit env override (highest precedence, operator escape hatch):** If either
///   `SENTINEL_APNS_REQUIRE_USERS` or `SENTINEL_APNS_REQUIRE_TAGS` yields at least one non-empty
///   entry, those env values override `[direct_bind]` (including bound-tag filtering from
///   `[direct_bind].require_tag_nodes`) and are captured as a **static startup snapshot** (changes
///   require restarting `auth-proxy`). Startup is never blocked or delayed, and no warning is
///   emitted merely because the env var is non-empty; however, whenever `SENTINEL_APNS_REQUIRE_TAGS`
///   overlaps active `[direct_bind].require_tag_nodes` (compared via the shared
///   `oab_tailnet_identity::normalize_tag` helper):
///   1. Startup emits a loud WARN banner listing each overridden tag and its bound node(s).
///   2. `policy.toml` reloads that introduce new overlaps emit a loud WARN banner and a structured
///      `apns_bound_tag_override_reload` audit record.
///   3. Every APNs request admitted tag-only via the env override that bypasses a node binding
///      emits a per-admission `apns_bound_tag_override_admit` audit record (`source="env"`,
///      `tag`, `bypassed_bindings`).
/// - **Inherited `[direct_bind]` (default fallback):** Only when both env vars are unset or empty/
///   whitespace-only does the listener inherit `[direct_bind]` from `policy.toml` via
///   [`crate::passthrough::PtApp::direct_bind_policy_source`]. Tags bound in `require_tag_nodes`
///   are filtered out of inherited `require_tags`, and live policy reloads take effect without
///   restarting `auth-proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsListenEnv {
    pub listen: SocketAddr,
    pub require_users: Vec<String>,
    pub require_tags: Vec<String>,
}

impl ApnsListenEnv {
    /// Parses `SENTINEL_APNS_LISTEN`, `SENTINEL_APNS_REQUIRE_USERS`, and
    /// `SENTINEL_APNS_REQUIRE_TAGS` from the process environment.
    pub fn from_env() -> Result<Option<Self>, String> {
        let listen_raw = std::env::var("SENTINEL_APNS_LISTEN").ok();
        let users_raw = std::env::var("SENTINEL_APNS_REQUIRE_USERS").ok();
        let tags_raw = std::env::var("SENTINEL_APNS_REQUIRE_TAGS").ok();
        Self::parse(
            listen_raw.as_deref(),
            users_raw.as_deref(),
            tags_raw.as_deref(),
        )
    }

    /// Parses optional APNs listener settings from raw string values.
    pub fn parse(
        listen_raw: Option<&str>,
        users_raw: Option<&str>,
        tags_raw: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let Some(addr_str) = listen_raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let listen: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid SENTINEL_APNS_LISTEN address '{addr_str}': {e}"))?;
        let parse_csv = |raw: Option<&str>| -> Vec<String> {
            raw.unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        Ok(Some(Self {
            listen,
            require_users: parse_csv(users_raw),
            require_tags: parse_csv(tags_raw),
        }))
    }
}

/// Dynamic resolver returning the current [`BindingPolicy`] for an incoming APNs request.
///
/// Returning `None` fails closed with `403 untrusted_peer` (for example, when `[direct_bind]` is
/// disabled or the policy file cannot be read or validated on reload).
pub type BindingPolicySource = Arc<dyn Fn() -> Option<BindingPolicy> + Send + Sync>;

/// Bridge implementing `sentinel_gate_core::AutopilotControl` against `PtApp`'s live `PolicyStore`
/// and `AuditSink` (`#296`). Holds a `Weak<PtApp>` to avoid a reference cycle.
struct PtAppAutopilotControl {
    app: std::sync::Weak<crate::passthrough::PtApp>,
}

fn autopilot_tier_to_mode(
    tier: ap_core::config::AutopilotMaxTier,
) -> sentinel_gate_core::AutopilotMode {
    match tier {
        ap_core::config::AutopilotMaxTier::Off => sentinel_gate_core::AutopilotMode::Off,
        ap_core::config::AutopilotMaxTier::Green => sentinel_gate_core::AutopilotMode::Green,
        ap_core::config::AutopilotMaxTier::Orange => sentinel_gate_core::AutopilotMode::Orange,
    }
}

fn autopilot_tier_str(tier: ap_core::config::AutopilotMaxTier) -> &'static str {
    match tier {
        ap_core::config::AutopilotMaxTier::Off => "off",
        ap_core::config::AutopilotMaxTier::Green => "green",
        ap_core::config::AutopilotMaxTier::Orange => "orange",
    }
}

fn build_autopilot_status(
    loaded: &crate::policy_store::Loaded,
) -> sentinel_gate_core::AutopilotStatusResponse {
    let ap = loaded.snap.autopilot();
    let disk_tier = loaded.cfg.autopilot.max_tier;
    let active_scope = loaded
        .snap
        .autopilot_scope()
        .into_iter()
        .map(|s| sentinel_gate_core::AutopilotGrantScope {
            grant_id: s.grant_id,
            identity: s.identity,
            route: s.route,
            methods: s.methods,
            paths: s.paths,
            tiers: s.tiers,
        })
        .collect();
    sentinel_gate_core::AutopilotStatusResponse {
        mode: autopilot_tier_to_mode(ap.max_tier),
        disk_mode: autopilot_tier_to_mode(disk_tier),
        overridden: ap.max_tier != disk_tier,
        pending_window_secs: ap.pending_window_secs,
        policy_generation: loaded.generation,
        orange_locked: true,
        active_scope,
        ignore_green_notifications: false,
    }
}

fn write_autopilot_revert_failed(
    audit: &crate::audit_sink::AuditSink,
    rec: &ap_core::audit::AutopilotModeChangeRec,
    fallback: &mut dyn std::io::Write,
) {
    let line = rec.to_json_line();
    if let Err(revert_err) = audit.try_write_line(&line) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let _ = writeln!(
            fallback,
            "autopilot: revert_failed audit sink write failed ({revert_err}); fallback record: {trimmed}"
        );
        let _ = fallback.flush();
    }
}

impl sentinel_gate_core::AutopilotControl for PtAppAutopilotControl {
    fn status(&self) -> Result<sentinel_gate_core::AutopilotStatusResponse, GateError> {
        let Some(app) = self.app.upgrade() else {
            return Err(GateError::service_unavailable("proxy app unavailable"));
        };
        let Some(loaded) = app.policy.current() else {
            return Err(GateError::service_unavailable("policy unavailable"));
        };
        Ok(build_autopilot_status(&loaded))
    }

    fn set_mode(
        &self,
        mode: sentinel_gate_core::AutopilotMode,
        actor_tailnet_identity: &str,
        device_id: &str,
        change_id: &str,
        signed_at: &str,
        owner_presence_verified: bool,
    ) -> Result<sentinel_gate_core::AutopilotStatusResponse, GateError> {
        let target_tier = match mode {
            sentinel_gate_core::AutopilotMode::Off => ap_core::config::AutopilotMaxTier::Off,
            sentinel_gate_core::AutopilotMode::Green => ap_core::config::AutopilotMaxTier::Green,
            sentinel_gate_core::AutopilotMode::Orange => {
                return Err(GateError::autopilot_tier_locked(
                    "orange autopilot mode is locked off (MVP lock)",
                ));
            }
        };
        let Some(app) = self.app.upgrade() else {
            return Err(GateError::service_unavailable("proxy app unavailable"));
        };
        let Some((from_tier, to_tier, new_gen)) = app.policy.set_autopilot_max_tier(target_tier)
        else {
            return Err(GateError::service_unavailable("policy unavailable"));
        };
        let rec = ap_core::audit::AutopilotModeChangeRec {
            event: "autopilot_mode_changed",
            tailnet_identity: actor_tailnet_identity.to_string(),
            device_id: device_id.to_string(),
            change_id: change_id.to_string(),
            signed_at: signed_at.to_string(),
            from_mode: autopilot_tier_str(from_tier),
            to_mode: autopilot_tier_str(to_tier),
            policy_generation: new_gen,
            owner_presence_verified,
        };
        if let Err(err) = app.audit.try_write_autopilot_mode_change(&rec) {
            // Fail closed: revert in-memory change if audit record did not reach the sink.
            if app.policy.set_autopilot_max_tier(from_tier).is_none() {
                let revert_failed = ap_core::audit::AutopilotModeChangeRec {
                    event: "autopilot_revert_failed",
                    tailnet_identity: actor_tailnet_identity.to_string(),
                    device_id: device_id.to_string(),
                    change_id: change_id.to_string(),
                    signed_at: signed_at.to_string(),
                    from_mode: autopilot_tier_str(to_tier),
                    to_mode: autopilot_tier_str(from_tier),
                    policy_generation: new_gen,
                    owner_presence_verified,
                };
                let mut stderr = std::io::stderr();
                write_autopilot_revert_failed(&app.audit, &revert_failed, &mut stderr);
                eprintln!(
                    "autopilot: revert failed after audit write error (change_id={change_id}, gen={new_gen})"
                );
            }
            return Err(GateError::service_unavailable(format!(
                "audit sink write failed: {err}"
            )));
        }
        let Some(loaded) = app.policy.current() else {
            return Err(GateError::service_unavailable("policy unavailable"));
        };
        Ok(build_autopilot_status(&loaded))
    }
}

fn core_tier_to_gate(t: ap_core::config::TierLevel) -> sentinel_gate_core::TierOverrideLevel {
    match t {
        ap_core::config::TierLevel::Green => sentinel_gate_core::TierOverrideLevel::Green,
        ap_core::config::TierLevel::Orange => sentinel_gate_core::TierOverrideLevel::Orange,
        ap_core::config::TierLevel::Red => sentinel_gate_core::TierOverrideLevel::Red,
    }
}

fn gate_tier_to_core(t: sentinel_gate_core::TierOverrideLevel) -> ap_core::config::TierLevel {
    match t {
        sentinel_gate_core::TierOverrideLevel::Green => ap_core::config::TierLevel::Green,
        sentinel_gate_core::TierOverrideLevel::Orange => ap_core::config::TierLevel::Orange,
        sentinel_gate_core::TierOverrideLevel::Red => ap_core::config::TierLevel::Red,
    }
}

fn build_tier_overrides_response(
    loaded: &crate::policy_store::Loaded,
    broadcast: sentinel_gate_core::BroadcastResult,
) -> sentinel_gate_core::TierOverridesResponse {
    let overrides = loaded.snap.tier_overrides();
    let mut categories = Vec::with_capacity(ap_core::config::CANONICAL_TIER_CATEGORIES.len());
    let mut effective = std::collections::BTreeMap::new();
    let mut seeded_defaults = std::collections::BTreeMap::new();
    for &cat in ap_core::config::CANONICAL_TIER_CATEGORIES {
        let eff = core_tier_to_gate(overrides.effective_tier(cat));
        let seeded = core_tier_to_gate(
            ap_core::config::TierOverrides::seeded_default_for(cat)
                .unwrap_or(ap_core::config::TierLevel::Green),
        );
        effective.insert(cat.to_string(), eff);
        seeded_defaults.insert(cat.to_string(), seeded);
        categories.push(sentinel_gate_core::TierOverrideEntry {
            category: cat.to_string(),
            effective_tier: eff,
            seeded_default: seeded,
            overridden: eff != seeded,
        });
    }
    sentinel_gate_core::TierOverridesResponse {
        schema_version: sentinel_gate_core::TIER_OVERRIDES_SCHEMA_VERSION.to_string(),
        policy_generation: loaded.generation,
        categories,
        effective,
        seeded_defaults,
        broadcast,
    }
}

fn to_core_audit_rec(
    rec: &sentinel_gate_core::TierOverrideAuditInput,
) -> ap_core::audit::TierOverrideChangeRec {
    let event = match rec.event.as_str() {
        "tier_override_rejected" => "tier_override_rejected",
        "tier_override_replayed" => "tier_override_replayed",
        "tier_override_broadcast" => "tier_override_broadcast",
        _ => "tier_override_changed",
    };
    let outcome = match rec.outcome.as_str() {
        "rejected" => "rejected",
        "replayed" => "replayed",
        "broadcast" => "broadcast",
        _ => "applied",
    };
    ap_core::audit::TierOverrideChangeRec {
        event,
        tailnet_identity: rec.tailnet_identity.clone(),
        device_id: rec.device_id.clone(),
        change_id: rec.change_id.clone(),
        category: rec.category.clone(),
        old_tier: rec.old_tier.as_str(),
        new_tier: rec.new_tier.as_str(),
        direction: rec.direction.as_str(),
        biometric_verified: rec.biometric_verified,
        step_up_method: rec.step_up_method.clone(),
        step_up_key_id: rec.step_up_key_id.clone(),
        broadcast_attempted_devices: rec.broadcast.attempted_devices,
        broadcast_sent_devices: rec.broadcast.sent_devices,
        broadcast_skipped: rec.broadcast.skipped,
        broadcast_failed: rec.broadcast.failed,
        broadcast_unconfigured: rec.broadcast.unconfigured,
        policy_generation: rec.policy_generation,
        outcome,
        reason: rec.reason.clone(),
        timestamp: rec.timestamp.clone(),
    }
}

/// Bridge implementing `sentinel_gate_core::TierOverrideControl` against `PtApp`'s live
/// `PolicyStore` and `AuditSink` (`#460`).
struct PtAppTierOverrideControl {
    app: std::sync::Weak<crate::passthrough::PtApp>,
    broadcast_unconfigured: bool,
}

impl sentinel_gate_core::TierOverrideControl for PtAppTierOverrideControl {
    fn status(&self) -> Result<sentinel_gate_core::TierOverridesResponse, GateError> {
        let Some(app) = self.app.upgrade() else {
            return Err(GateError::service_unavailable("proxy app unavailable"));
        };
        let Some(loaded) = app.policy.current() else {
            return Err(GateError::service_unavailable("policy unavailable"));
        };
        Ok(build_tier_overrides_response(
            &loaded,
            sentinel_gate_core::BroadcastResult {
                unconfigured: self.broadcast_unconfigured,
                ..Default::default()
            },
        ))
    }

    fn apply_override_atomic(
        &self,
        category: &str,
        target_tier: sentinel_gate_core::TierOverrideLevel,
        reset_to_default: bool,
        authorize_downgrade: sentinel_gate_core::DowngradeAuthorizer<'_>,
        build_audit: sentinel_gate_core::TierOverrideAuditBuilder<'_>,
    ) -> Result<sentinel_gate_core::AppliedTierOverride, GateError> {
        let Some(app) = self.app.upgrade() else {
            return Err(GateError::service_unavailable("proxy app unavailable"));
        };
        let mut built_audit: Option<sentinel_gate_core::TierOverrideAuditInput> = None;
        let res: Result<_, GateError> = app.policy.apply_tier_override_atomic(
            category,
            gate_tier_to_core(target_tier),
            reset_to_default,
            |old_core, new_core| {
                authorize_downgrade(core_tier_to_gate(old_core), core_tier_to_gate(new_core))
            },
            |old_core, new_core, bio_ok, next_gen| {
                let old_g = core_tier_to_gate(old_core);
                let new_g = core_tier_to_gate(new_core);
                let dir = sentinel_gate_core::TierOverrideDirection::classify(old_g, new_g);
                let audit_in = build_audit(old_g, new_g, dir, bio_ok, next_gen);
                let core_rec = to_core_audit_rec(&audit_in);
                emit_tier_override_audit(&app, &core_rec)?;
                built_audit = Some(audit_in);
                Ok(())
            },
            GateError::service_unavailable,
        );
        let (old_core, bio_ok, loaded) = res?;
        let old_gate = core_tier_to_gate(old_core);
        let eff_target = if reset_to_default {
            sentinel_gate_core::TierOverrideLevel::seeded_default_for(category)
                .unwrap_or(target_tier)
        } else {
            target_tier
        };
        let dir = sentinel_gate_core::TierOverrideDirection::classify(old_gate, eff_target);
        let audit = built_audit
            .unwrap_or_else(|| build_audit(old_gate, eff_target, dir, bio_ok, loaded.generation));
        Ok(sentinel_gate_core::AppliedTierOverride {
            old_tier: old_gate,
            direction: dir,
            biometric_verified: bio_ok,
            response: build_tier_overrides_response(
                &loaded,
                sentinel_gate_core::BroadcastResult {
                    unconfigured: self.broadcast_unconfigured,
                    ..Default::default()
                },
            ),
            audit,
        })
    }

    fn record_override_audit(
        &self,
        rec: &sentinel_gate_core::TierOverrideAuditInput,
    ) -> Result<(), GateError> {
        let Some(app) = self.app.upgrade() else {
            return Err(GateError::service_unavailable("proxy app unavailable"));
        };
        let audit_rec = to_core_audit_rec(rec);
        emit_tier_override_audit(&app, &audit_rec)
    }
}

/// Emits a tier-override audit record through `app.durable` (`DurableSink`, with `sync_data`
/// fsync) when configured (`audit.mode = "fail_closed"`), falling back to `app.audit` only in
/// `best_effort` mode (`app.durable.is_none()`). Always fails closed on write/sync failure (`#460` AC3).
fn emit_tier_override_audit(
    app: &crate::passthrough::PtApp,
    rec: &ap_core::audit::TierOverrideChangeRec,
) -> Result<(), GateError> {
    if let Some(ref sink) = app.durable {
        let record = crate::durable::record::Record::from_tier_override(rec).map_err(|err| {
            GateError::service_unavailable(format!("durable audit record encode failed: {err:?}"))
        })?;
        sink.append_gating_blocking(record).map_err(|err| {
            GateError::service_unavailable(format!(
                "durable audit write failed before tier override persist: {err:?}"
            ))
        })?;
        // Best-effort mirror to stdout audit stream after durable commit succeeded.
        let _ = app.audit.try_write_tier_override_change(rec);
        Ok(())
    } else {
        app.audit
            .try_write_tier_override_change(rec)
            .map_err(|err| {
                GateError::service_unavailable(format!(
                    "durable audit write failed before tier override persist: {err}"
                ))
            })
    }
}

/// Aggregates APNs + FCM broadcast outcomes per `device_id` so every attempted device lands in
/// exactly one bucket (`sent_devices`, `failed`, or `skipped`, with precedence
/// `Sent > Failed > Skipped`), guaranteeing `attempted_devices == sent_devices + skipped + failed`.
pub fn aggregate_broadcast_result(
    apns_results: &[(String, ApnsSendOutcome)],
    fcm_results: &[(String, sentinel_gate_core::FcmSendOutcome)],
) -> sentinel_gate_core::BroadcastResult {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum DevStatus {
        Skipped = 0,
        Failed = 1,
        Sent = 2,
    }

    let mut per_device: std::collections::HashMap<String, DevStatus> =
        std::collections::HashMap::new();
    let mut record = |dev_id: &str, status: DevStatus| {
        per_device
            .entry(dev_id.to_string())
            .and_modify(|cur| {
                if status > *cur {
                    *cur = status;
                }
            })
            .or_insert(status);
    };

    for (dev_id, outcome) in apns_results {
        let status = match outcome {
            ApnsSendOutcome::Sent { .. } => DevStatus::Sent,
            ApnsSendOutcome::SkippedEnvMismatch { .. } => DevStatus::Skipped,
            ApnsSendOutcome::Unregistered { .. }
            | ApnsSendOutcome::FailedPermanent { .. }
            | ApnsSendOutcome::FailedTransient { .. } => DevStatus::Failed,
        };
        record(dev_id, status);
    }
    for (dev_id, outcome) in fcm_results {
        let status = match outcome {
            sentinel_gate_core::FcmSendOutcome::Sent { .. } => DevStatus::Sent,
            sentinel_gate_core::FcmSendOutcome::InvalidToken { .. }
            | sentinel_gate_core::FcmSendOutcome::FailedPermanent { .. }
            | sentinel_gate_core::FcmSendOutcome::FailedTransient { .. } => DevStatus::Failed,
        };
        record(dev_id, status);
    }

    let mut sent_devices = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    for status in per_device.values() {
        match status {
            DevStatus::Sent => sent_devices += 1,
            DevStatus::Skipped => skipped += 1,
            DevStatus::Failed => failed += 1,
        }
    }

    sentinel_gate_core::BroadcastResult {
        attempted_devices: per_device.len(),
        sent_devices,
        skipped,
        failed,
        unconfigured: false,
        audit_failed: false,
    }
}

/// Async broadcaster dispatching APNs + FCM tier-override notifications to ALL active registered
/// owner devices on EVERY override change (`#460` AC2). Deduplicates device counts by `device_id`.
struct ApnsFcmTierOverrideBroadcaster {
    apns: Arc<ApnsDispatcher>,
    fcm: Arc<sentinel_gate_core::FcmDispatcher>,
}

impl sentinel_gate_core::TierOverrideBroadcaster for ApnsFcmTierOverrideBroadcaster {
    fn broadcast_tier_override(
        &self,
        notification: sentinel_gate_core::TierOverridePushNotification,
        now: OffsetDateTime,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = sentinel_gate_core::BroadcastResult> + Send + '_>,
    > {
        let apns = Arc::clone(&self.apns);
        let fcm = Arc::clone(&self.fcm);
        Box::pin(async move {
            let unconfigured = !apns.is_enabled() && !fcm.is_enabled();
            if unconfigured {
                return sentinel_gate_core::BroadcastResult {
                    unconfigured: true,
                    ..Default::default()
                };
            }
            let apns_results = apns.broadcast_tier_override(&notification, now).await;
            let fcm_results = fcm.broadcast_tier_override(&notification, now).await;
            aggregate_broadcast_result(&apns_results, &fcm_results)
        })
    }
}

/// Maximum byte length of `path` emitted in an `apns_enforce_reject` audit record before
/// truncation (UTF-8 char-boundary safe, matching durable audit size bounds).
const APNS_AUDIT_PATH_MAX_BYTES: usize = 256;
/// Explicit marker appended when an `apns_enforce_reject` audit `path` exceeds
/// [`APNS_AUDIT_PATH_MAX_BYTES`].
const APNS_AUDIT_PATH_TRUNCATED_SUFFIX: &str = "...(truncated)";

/// Secret-free reason category describing why a dynamic [`BindingPolicy`] source failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyUnavailableReason {
    /// `policy.toml` could not be read or validated on reload.
    PolicyLoadFailed,
    /// `[direct_bind]` section is absent from the loaded policy.
    DirectBindMissing,
    /// `[direct_bind]` is present with `enabled = false`.
    DirectBindDisabled,
    /// Both `require_users` and `require_tags` are empty (before bound-tag filtering), or a
    /// non-empty allowlist field normalized to empty (`BindingPolicy::has_invalid_binding()`).
    AllowlistEmpty,
    /// `require_users` is empty and all configured `require_tags` were stripped by
    /// `require_tag_nodes` bindings.
    ///
    /// Precedence: when `raw_policy.has_invalid_binding()` is `true`, the resolver classifies the
    /// policy as [`Self::AllowlistEmpty`] instead of this variant (frozen 6-variant taxonomy).
    AllTagsFilteredByBindings,
    /// A legacy [`BindingPolicySource`] returned `None` without a sub-reason.
    Unavailable,
}

impl PolicyUnavailableReason {
    /// Stable, secret-free string emitted in audit records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyLoadFailed => "policy_load_failed",
            Self::DirectBindMissing => "direct_bind_missing",
            Self::DirectBindDisabled => "direct_bind_disabled",
            Self::AllowlistEmpty => "allowlist_empty",
            Self::AllTagsFilteredByBindings => "all_tags_filtered_by_bindings",
            Self::Unavailable => "policy_unavailable",
        }
    }
}

/// Dynamic resolver returning either the active [`BindingPolicy`] or a secret-free
/// [`PolicyUnavailableReason`] explaining why it failed closed.
pub type BindingPolicyResultSource =
    Arc<dyn Fn() -> Result<BindingPolicy, PolicyUnavailableReason> + Send + Sync>;

/// Sink callback receiving one JSONL audit line per APNs enforce rejection.
pub type ApnsEnforceAuditSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Sink callback receiving a loud warning banner emitted on bound-tag override reload (`#290`).
pub type BoundTagWarningSink = Arc<dyn Fn(&str) + Send + Sync>;

/// One bound node target from `[direct_bind].require_tag_nodes` (`#290`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct BoundNodeTarget {
    pub node_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<std::net::Ipv4Addr>,
}

/// An overlap between `SENTINEL_APNS_REQUIRE_TAGS` and active `[direct_bind].require_tag_nodes`
/// (`#290`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BoundTagOverride {
    /// Tag normalized with `oab_tailnet_identity::normalize_tag`.
    pub tag: String,
    /// Deterministic sorted and deduplicated list of bound node targets for `tag`.
    pub bound_nodes: Vec<BoundNodeTarget>,
}

/// Live (or static) resolver returning active `[direct_bind].require_tag_nodes` grouped by
/// normalized tag (`oab_tailnet_identity::normalize_tag`) for per-admission env-override
/// bypass auditing (`#290`).
pub type BoundTagBindingsSource =
    Arc<dyn Fn() -> std::collections::BTreeMap<String, Vec<BoundNodeTarget>> + Send + Sync>;

/// Groups active `[direct_bind].require_tag_nodes` by normalized tag using the shared
/// `oab_tailnet_identity::normalize_tag` helper (`#290`).
///
/// Returns an empty map when `[direct_bind]` is absent or disabled (`enabled = false`).
pub fn active_bound_tags(
    direct_bind: Option<&ap_core::config::DirectBind>,
) -> std::collections::BTreeMap<String, Vec<BoundNodeTarget>> {
    let mut map: std::collections::BTreeMap<String, Vec<BoundNodeTarget>> =
        std::collections::BTreeMap::new();
    let Some(d) = direct_bind.filter(|d| d.enabled) else {
        return map;
    };
    for b in &d.require_tag_nodes {
        let tag = oab_tailnet_identity::normalize_tag(&b.tag);
        let node_id = b.node_id.trim();
        if tag.is_empty() || node_id.is_empty() {
            continue;
        }
        map.entry(tag).or_default().push(BoundNodeTarget {
            node_id: node_id.to_string(),
            ip: b.ip,
        });
    }
    for nodes in map.values_mut() {
        nodes.sort();
        nodes.dedup();
    }
    map
}

/// Computes deterministic overlaps between `env_tags` (from `SENTINEL_APNS_REQUIRE_TAGS`) and
/// active `[direct_bind].require_tag_nodes` using `oab_tailnet_identity::normalize_tag` on both
/// sides (`#290`).
pub fn find_bound_tag_overrides<S: AsRef<str>>(
    env_tags: &[S],
    direct_bind: Option<&ap_core::config::DirectBind>,
) -> Vec<BoundTagOverride> {
    let normalized_env: std::collections::BTreeSet<String> = env_tags
        .iter()
        .map(|t| oab_tailnet_identity::normalize_tag(t.as_ref()))
        .filter(|t| !t.is_empty())
        .collect();
    if normalized_env.is_empty() {
        return Vec::new();
    }
    let mut bound = active_bound_tags(direct_bind);
    let mut overrides = Vec::new();
    for tag in normalized_env {
        if let Some(bound_nodes) = bound.remove(&tag) {
            overrides.push(BoundTagOverride { tag, bound_nodes });
        }
    }
    overrides
}

fn format_bound_nodes(nodes: &[BoundNodeTarget]) -> String {
    nodes
        .iter()
        .map(|n| match n.ip {
            Some(ip) => format!("{} ({ip})", n.node_id),
            None => n.node_id.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Formats the loud startup WARN banner emitted ONLY when `SENTINEL_APNS_REQUIRE_TAGS` overlaps
/// active `[direct_bind].require_tag_nodes` (`#290`).
pub fn format_bound_tag_override_startup_banner(overrides: &[BoundTagOverride]) -> String {
    let mut out = String::from(
        "auth-proxy: WARNING [SENTINEL_APNS_REQUIRE_TAGS BOUND-TAG OVERRIDE]:
  SENTINEL_APNS_REQUIRE_TAGS overlaps [direct_bind].require_tag_nodes and allows tag-only APNs admission (source=env):
",
    );
    for ov in overrides {
        out.push_str(&format!(
            "    - {} -> bound node(s): {}
",
            ov.tag,
            format_bound_nodes(&ov.bound_nodes)
        ));
    }
    out.push_str(
        "  Every tag-only bypass admission will emit a per-admission audit record (event=apns_bound_tag_override_admit, source=env).",
    );
    out
}

/// Formats the loud policy-reload WARN banner emitted when a `policy.toml` reload introduces
/// new overlaps between `SENTINEL_APNS_REQUIRE_TAGS` and `[direct_bind].require_tag_nodes`
/// (`#290`).
pub fn format_bound_tag_override_reload_banner(
    overrides: &[BoundTagOverride],
    policy_generation: u64,
) -> String {
    let mut out = format!(
        "auth-proxy: WARNING [SENTINEL_APNS_REQUIRE_TAGS BOUND-TAG OVERRIDE ON POLICY RELOAD] (policy_generation={policy_generation}):
  Newly overlapping [direct_bind].require_tag_nodes binding(s) detected for SENTINEL_APNS_REQUIRE_TAGS (source=env):
"
    );
    for ov in overrides {
        out.push_str(&format!(
            "    - {} -> bound node(s): {}
",
            ov.tag,
            format_bound_nodes(&ov.bound_nodes)
        ));
    }
    out.push_str(
        "  Subsequent tag-only bypass admissions will emit per-admission audit records (event=apns_bound_tag_override_admit, source=env).",
    );
    out
}

/// Emits one structured JSONL audit record when a `policy.toml` reload introduces new overlaps
/// between `SENTINEL_APNS_REQUIRE_TAGS` and `[direct_bind].require_tag_nodes` (`#290`).
pub fn emit_bound_tag_override_reload_audit(
    audit: Option<&ApnsEnforceAuditSink>,
    policy_generation: u64,
    overrides: &[BoundTagOverride],
) {
    if overrides.is_empty() {
        return;
    }
    let line = serde_json::json!({
        "timestamp": format_rfc3339(OffsetDateTime::now_utc()),
        "event": "apns_bound_tag_override_reload",
        "source": "env",
        "policy_generation": policy_generation,
        "overrides": overrides,
    })
    .to_string();
    match audit {
        Some(sink) => sink(&line),
        None => eprintln!("{line}"),
    }
}

/// Tracks known overlaps between static `SENTINEL_APNS_REQUIRE_TAGS` and live
/// `[direct_bind].require_tag_nodes` across `policy.toml` reloads (`#290`).
pub struct BoundTagOverrideTracker {
    env_tags: Vec<String>,
    known: std::sync::Mutex<std::collections::BTreeMap<String, Vec<BoundNodeTarget>>>,
}

impl BoundTagOverrideTracker {
    /// Initializes the tracker with the startup overlap snapshot so unchanged reloads do not
    /// re-emit warnings for overlaps already reported at startup.
    pub fn new<S: AsRef<str>>(
        env_tags: &[S],
        initial_direct_bind: Option<&ap_core::config::DirectBind>,
    ) -> Self {
        let normalized_env: Vec<String> = env_tags
            .iter()
            .map(|t| oab_tailnet_identity::normalize_tag(t.as_ref()))
            .filter(|t| !t.is_empty())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let initial: std::collections::BTreeMap<String, Vec<BoundNodeTarget>> =
            find_bound_tag_overrides(&normalized_env, initial_direct_bind)
                .into_iter()
                .map(|ov| (ov.tag, ov.bound_nodes))
                .collect();
        Self {
            env_tags: normalized_env,
            known: std::sync::Mutex::new(initial),
        }
    }

    /// Computes newly introduced overlaps (new overlapping tags or newly added bound node targets
    /// for an already-overlapping tag) and updates the tracked snapshot.
    pub fn diff_reload(
        &self,
        direct_bind: Option<&ap_core::config::DirectBind>,
    ) -> Vec<BoundTagOverride> {
        let current: std::collections::BTreeMap<String, Vec<BoundNodeTarget>> =
            find_bound_tag_overrides(&self.env_tags, direct_bind)
                .into_iter()
                .map(|ov| (ov.tag, ov.bound_nodes))
                .collect();
        let mut guard = self
            .known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut newly_overlapping = Vec::new();
        for (tag, current_nodes) in &current {
            match guard.get(tag) {
                None => {
                    newly_overlapping.push(BoundTagOverride {
                        tag: tag.clone(),
                        bound_nodes: current_nodes.clone(),
                    });
                }
                Some(prev_nodes) => {
                    let added: Vec<BoundNodeTarget> = current_nodes
                        .iter()
                        .filter(|n| !prev_nodes.contains(n))
                        .cloned()
                        .collect();
                    if !added.is_empty() {
                        newly_overlapping.push(BoundTagOverride {
                            tag: tag.clone(),
                            bound_nodes: added,
                        });
                    }
                }
            }
        }
        *guard = current;
        newly_overlapping
    }
}

/// Dependencies for the `oab-tailnet-identity` `WhoIs` `Enforce` middleware wrapping the mounted
/// `ApnsDaemonState::router()`.
#[derive(Clone)]
pub struct ApnsWhoIsEnforce {
    pub whois: Arc<WhoIs>,
    pub policy: BindingPolicySource,
    /// Optional structured policy resolver carrying [`PolicyUnavailableReason`] on failure.
    pub policy_result: Option<BindingPolicyResultSource>,
    pub self_id: Option<SelfIdentity>,
    /// Upper bound on each blocking WhoIs lookup; defaults to
    /// `WHOIS_TIMEOUT + WHOIS_ASYNC_MARGIN` via [`ApnsWhoIsEnforce::new`].
    pub whois_timeout: Duration,
    /// Optional audit sink for APNs enforce rejections. When `None`, rejections are logged to
    /// stderr as a single JSON line.
    pub audit: Option<ApnsEnforceAuditSink>,
    /// Per-peer rate limiter shared across requests (`burst = 10`, `window = 60s`,
    /// `peers_cap = 1024`) to prevent rejection-audit flooding.
    pub audit_limiter: Arc<PreAuthAuditLimiter>,
    /// When set, marks this enforcer as using an explicit `SENTINEL_APNS_REQUIRE_TAGS` env
    /// override and supplies the current active `[direct_bind].require_tag_nodes` bindings so
    /// every tag-only bypass admission emits a structured audit record (`#290`).
    pub env_override_bound_tags: Option<BoundTagBindingsSource>,
}

impl ApnsWhoIsEnforce {
    /// Creates an enforcer with a static [`BindingPolicy`] snapshot (used for explicit
    /// `SENTINEL_APNS_REQUIRE_USERS` / `SENTINEL_APNS_REQUIRE_TAGS` env overrides).
    pub fn new(whois: Arc<WhoIs>, policy: BindingPolicy, self_id: Option<SelfIdentity>) -> Self {
        Self::with_policy_source(whois, Arc::new(move || Some(policy.clone())), self_id)
    }

    /// Creates an enforcer backed by a live [`BindingPolicySource`] evaluated on every request
    /// (used when inheriting `[direct_bind]` from `policy.toml`).
    pub fn with_policy_source(
        whois: Arc<WhoIs>,
        policy: BindingPolicySource,
        self_id: Option<SelfIdentity>,
    ) -> Self {
        Self {
            whois,
            policy,
            policy_result: None,
            self_id,
            whois_timeout: WHOIS_TIMEOUT.saturating_add(WHOIS_ASYNC_MARGIN),
            audit: None,
            audit_limiter: Arc::new(PreAuthAuditLimiter::new()),
            env_override_bound_tags: None,
        }
    }

    /// Creates an enforcer backed by a [`BindingPolicyResultSource`] so policy-unavailable
    /// rejections record the specific [`PolicyUnavailableReason`] without exposing config contents.
    pub fn with_policy_result_source(
        whois: Arc<WhoIs>,
        policy_result: BindingPolicyResultSource,
        self_id: Option<SelfIdentity>,
    ) -> Self {
        let fallback_src = Arc::clone(&policy_result);
        Self {
            whois,
            policy: Arc::new(move || (fallback_src)().ok()),
            policy_result: Some(policy_result),
            self_id,
            whois_timeout: WHOIS_TIMEOUT.saturating_add(WHOIS_ASYNC_MARGIN),
            audit: None,
            audit_limiter: Arc::new(PreAuthAuditLimiter::new()),
            env_override_bound_tags: None,
        }
    }

    /// Attaches a sink receiving one secret-free JSON line for every APNs enforce rejection.
    pub fn with_audit_sink(mut self, audit: ApnsEnforceAuditSink) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Attaches a live/static `[direct_bind].require_tag_nodes` source for per-admission
    /// `SENTINEL_APNS_REQUIRE_TAGS` bound-tag override auditing (`#290`).
    pub fn with_env_override_bound_tags(mut self, source: BoundTagBindingsSource) -> Self {
        self.env_override_bound_tags = Some(source);
        self
    }

    fn current_policy(&self) -> Result<BindingPolicy, PolicyUnavailableReason> {
        if let Some(ref src) = self.policy_result {
            (src)()
        } else {
            (self.policy)().ok_or(PolicyUnavailableReason::Unavailable)
        }
    }
}

/// Strip query/fragment and cap `path` to [`APNS_AUDIT_PATH_MAX_BYTES`] bytes (on a UTF-8 char
/// boundary) with an explicit truncation marker.
fn bounded_audit_path(raw_path: &str) -> String {
    let clean = ap_core::audit::path_only(raw_path);
    if clean.len() <= APNS_AUDIT_PATH_MAX_BYTES {
        return clean;
    }
    let mut end = APNS_AUDIT_PATH_MAX_BYTES;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + APNS_AUDIT_PATH_TRUNCATED_SUFFIX.len());
    out.push_str(&clean[..end]);
    out.push_str(APNS_AUDIT_PATH_TRUNCATED_SUFFIX);
    out
}

/// Emit one secret-free JSONL audit record for an APNs enforce rejection, rate-limited per peer IP.
fn emit_enforce_reject(
    audit: Option<&ApnsEnforceAuditSink>,
    limiter: &PreAuthAuditLimiter,
    method: &http::Method,
    raw_path: &str,
    peer_ip: Option<std::net::IpAddr>,
    reason: &str,
) {
    let key_ip = peer_ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    if !limiter.allow(key_ip) {
        return;
    }
    let line = serde_json::json!({
        "timestamp": format_rfc3339(OffsetDateTime::now_utc()),
        "event": "apns_enforce_reject",
        "decision": "deny",
        "code": "untrusted_peer",
        "status": 403,
        "method": method.as_str(),
        "path": bounded_audit_path(raw_path),
        "peer_ip": peer_ip.map(|ip| ip.to_string()),
        "reason": reason,
    })
    .to_string();
    match audit {
        Some(sink) => sink(&line),
        None => eprintln!("{line}"),
    }
}

/// Write an APNs enforce audit record to `sink`, returning the cumulative `AuditSink::failures()`
/// count when the write fails so callers can surface failures instead of dropping them silently.
pub(crate) fn write_apns_audit_line(
    sink: &crate::audit_sink::AuditSink,
    line: &str,
) -> Option<u64> {
    sink.try_write_line(line).err().map(|_| sink.failures())
}

/// Rate-limit stderr warnings for repeated audit write failures: report immediately on the first
/// failure and then every 100 failures so operators see persistent breakage without flooding.
pub(crate) fn should_warn_audit_failure(total_failures: u64) -> bool {
    total_failures == 1 || (total_failures > 0 && total_failures % 100 == 0)
}

/// Map a `verify_whois_enforce` error message to a bounded, secret-free `snake_case` reason
/// category (normalizing the kebab-case strings from `oab_tailnet_identity::binding_decision`).
///
/// `whois_override_reason` (`"whois_timeout"` or `"whois_task_error"`) is only applied when the
/// verify reason is `"no_whois"`, so higher-precedence rejections like
/// `"self_identity_unavailable"` or `"self_peer"` are never masked.
fn classify_verify_rejection(
    message: &str,
    whois_override_reason: Option<&'static str>,
) -> &'static str {
    let base = if let Some(raw) = message.strip_prefix("tailnet WhoIs Enforce rejected peer: ") {
        match raw.trim() {
            "self-peer" => "self_peer",
            "self-identity-unavailable" => "self_identity_unavailable",
            "invalid-binding" => "invalid_binding",
            "no-whois" => "no_whois",
            "tagged-node-no-user" => "tagged_node_no_user",
            "binding-not-matched" => "binding_not_matched",
            _ => "policy_rejected",
        }
    } else if message.contains("missing tailnet WhoIs identity") {
        "no_whois"
    } else if message.contains("no login or node name") {
        "missing_peer_identity"
    } else {
        "policy_rejected"
    };
    if base == "no_whois" {
        whois_override_reason.unwrap_or(base)
    } else {
        base
    }
}

/// Pre-middleware connection and slowloris bounds for the APNs tailnet listener (`#169` F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApnsListenerLimits {
    /// Maximum concurrent open TCP connections. Connections beyond this cap are closed
    /// immediately on accept before spawning a task or running WhoIs/HTTP parsing.
    pub max_connections: usize,
    /// Maximum time allowed to receive the complete HTTP/1 request header block.
    pub header_read: Duration,
}

/// Remove untrusted forwarded/identity headers before entering `sentinel-gate-core` handlers.
fn strip_identity_headers(headers: &mut http::HeaderMap) {
    let to_remove: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| is_identity_header_to_strip(name.as_str()))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(&name);
    }
}

fn peer_matches_bound_node(
    peer_ip: std::net::IpAddr,
    peer: &oab_tailnet_identity::PeerIdentity,
    target: &BoundNodeTarget,
) -> bool {
    let Some(peer_node_id) = peer
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    if peer_node_id != target.node_id {
        return false;
    }
    if let Some(expected_ip) = target.ip {
        if peer_ip != std::net::IpAddr::V4(expected_ip) {
            return false;
        }
    }
    true
}

/// Emits a per-admission structured JSONL audit record (NOT rate-limited) whenever an APNs request
/// is admitted tag-only via `SENTINEL_APNS_REQUIRE_TAGS` and bypasses a `[direct_bind]`
/// `require_tag_nodes` binding (`#290`).
///
/// Evaluates every matched env tag on the peer and emits one audit record per bound tag whose node
/// binding was bypassed. Does not emit when the peer matched via `require_users`; unrelated unbound
/// tags or independently satisfied bound tags on the same peer do **not** suppress bypass audit
/// records for other unsatisfied bound tags.
fn audit_env_override_bound_tag_bypass(
    audit: Option<&ApnsEnforceAuditSink>,
    method: &http::Method,
    raw_path: &str,
    peer_ip: std::net::IpAddr,
    peer: &oab_tailnet_identity::PeerIdentity,
    policy: &BindingPolicy,
    bound_tags: &std::collections::BTreeMap<String, Vec<BoundNodeTarget>>,
) {
    if bound_tags.is_empty() {
        return;
    }
    if let Some(user) = peer.user.as_deref() {
        let user_norm = oab_tailnet_identity::normalize_user(user);
        if policy
            .require_users
            .iter()
            .any(|u| oab_tailnet_identity::normalize_user(u) == user_norm)
        {
            return;
        }
    }
    let env_tags: std::collections::BTreeSet<String> = policy
        .require_tags
        .iter()
        .map(|t| oab_tailnet_identity::normalize_tag(t))
        .filter(|t| !t.is_empty())
        .collect();
    let matched_tags: std::collections::BTreeSet<String> = peer
        .tags
        .iter()
        .map(|t| oab_tailnet_identity::normalize_tag(t))
        .filter(|t| !t.is_empty() && env_tags.contains(t))
        .collect();
    if matched_tags.is_empty() {
        return;
    }

    let mut bypassed: Vec<(&str, &Vec<BoundNodeTarget>)> = Vec::new();
    for tag in &matched_tags {
        let Some(targets) = bound_tags.get(tag) else {
            // Unbound tag — does not suppress bypass auditing for other bound tags on the peer.
            continue;
        };
        if targets
            .iter()
            .any(|target| peer_matches_bound_node(peer_ip, peer, target))
        {
            // Peer satisfied this tag's bound node target — still evaluate other matched tags.
            continue;
        }
        bypassed.push((tag.as_str(), targets));
    }

    for (tag, targets) in bypassed {
        let line = serde_json::json!({
            "timestamp": format_rfc3339(OffsetDateTime::now_utc()),
            "event": "apns_bound_tag_override_admit",
            "decision": "allow",
            "source": "env",
            "tag": tag,
            "bypassed_bindings": targets,
            "peer_ip": peer_ip.to_string(),
            "peer_node_id": peer.node_id,
            "method": method.as_str(),
            "path": bounded_audit_path(raw_path),
        })
        .to_string();
        match audit {
            Some(sink) => sink(&line),
            None => eprintln!("{line}"),
        }
    }
}

/// Axum middleware that verifies every incoming request via first-hand `oab-tailnet-identity`
/// `WhoIs` lookup in strict `WhoIsMode::Enforce` before injecting `sentinel_gate_core::PeerIdentity`.
///
/// Requests missing `ConnectInfo<SocketAddr>`, failing WhoIs lookup, timing out, or rejected by
/// `verify_whois_enforce` fail closed with `403 untrusted_peer`.
async fn whois_enforce_middleware(
    State(enforce): State<ApnsWhoIsEnforce>,
    mut req: Request,
    next: Next,
) -> Response {
    strip_identity_headers(req.headers_mut());
    // Never trust a pre-existing PeerIdentity extension from any outer layer.
    req.extensions_mut().remove::<PeerIdentity>();

    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();

    let Some(ConnectInfo(peer_addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied()
    else {
        emit_enforce_reject(
            enforce.audit.as_ref(),
            &enforce.audit_limiter,
            &method,
            &raw_path,
            None,
            "missing_peer_addr",
        );
        return GateError::untrusted_peer("missing peer socket address").into_response();
    };
    let peer_ip = peer_addr.ip();

    let whois = Arc::clone(&enforce.whois);
    let lookup_res = tokio::time::timeout(
        enforce.whois_timeout,
        tokio::task::spawn_blocking(move || whois.lookup(peer_ip)),
    )
    .await;
    // Note: `whois_task_error` only catches `tokio::task::JoinError` (blocking task panic/cancel).
    // CLI lookup failures return `Ok(Ok(None))` and fall into `"no_whois"`.
    let (whois_peer, whois_override_reason) = match lookup_res {
        Ok(Ok(p)) => (p, None),
        Ok(Err(_)) => (None, Some("whois_task_error")),
        Err(_) => (None, Some("whois_timeout")),
    };

    let policy = match enforce.current_policy() {
        Ok(p) => p,
        Err(reason) => {
            emit_enforce_reject(
                enforce.audit.as_ref(),
                &enforce.audit_limiter,
                &method,
                &raw_path,
                Some(peer_ip),
                reason.as_str(),
            );
            return GateError::untrusted_peer("binding policy unavailable or disabled")
                .into_response();
        }
    };
    match verify_whois_enforce(
        peer_ip,
        whois_peer.as_ref(),
        &policy,
        enforce.self_id.as_ref(),
    ) {
        Ok(identity) => {
            if let (Some(bound_src), Some(peer)) = (
                enforce.env_override_bound_tags.as_ref(),
                whois_peer.as_ref(),
            ) {
                audit_env_override_bound_tag_bypass(
                    enforce.audit.as_ref(),
                    &method,
                    &raw_path,
                    peer_ip,
                    peer,
                    &policy,
                    &bound_src(),
                );
            }
            req.extensions_mut().insert(identity);
            next.run(req).await
        }
        Err(err) => {
            let reason = classify_verify_rejection(&err.message, whois_override_reason);
            emit_enforce_reject(
                enforce.audit.as_ref(),
                &enforce.audit_limiter,
                &method,
                &raw_path,
                Some(peer_ip),
                reason,
            );
            err.into_response()
        }
    }
}

/// Serves the WhoIs-Enforce-wrapped APNs router on `listener` until `shutdown` becomes `true`.
///
/// Enforces [`ApnsListenerLimits`] before entering the WhoIs middleware:
/// - Rejects (immediately closes) accepted sockets once `max_connections` permits are held.
/// - Enforces `header_read` timeout on each HTTP/1 request via hyper so partial-header /
///   slowloris peers cannot hold slots indefinitely.
/// - Injects `ConnectInfo<SocketAddr>` from the real accepted TCP socket so
///   `whois_enforce_middleware` verifies the peer address on every request.
pub async fn serve_until(
    listener: TcpListener,
    router: Router,
    limits: ApnsListenerLimits,
    mut shutdown: watch::Receiver<bool>,
) {
    let max_conns = limits.max_connections.max(1);
    let permits = Arc::new(Semaphore::new(max_conns));
    loop {
        let accepted = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.wait_for(|down| *down) => break,
        };
        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            // Cap reached: drop immediately before spawning a task or running WhoIs/hyper.
            drop(stream);
            continue;
        };
        let conn_router = router.clone().layer(middleware::from_fn(
            move |mut req: Request, next: Next| async move {
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                next.run(req).await
            },
        ));
        let header_read = limits.header_read;
        tokio::spawn(async move {
            let _permit = permit;
            let svc = TowerToHyperService::new(conn_router);
            let _ = http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(header_read)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

/// Background APNs wakeup dispatch task handle returned by [`ApnsDaemonState::publish`].
pub type ApnsDispatchHandle = JoinHandle<Result<Vec<(String, ApnsSendOutcome)>, Elapsed>>;

#[derive(Default)]
struct HoldMap {
    by_event: HashMap<String, String>,
    order: VecDeque<String>,
}

impl HoldMap {
    fn insert(&mut self, event_id: &str, hold_id: &str) {
        if self.by_event.contains_key(event_id) {
            self.by_event
                .insert(event_id.to_string(), hold_id.to_string());
            return;
        }
        while self.by_event.len() >= MAX_HOLD_MAPPINGS {
            if let Some(oldest) = self.order.pop_front() {
                self.by_event.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(event_id.to_string());
        self.by_event
            .insert(event_id.to_string(), hold_id.to_string());
    }

    fn take(&mut self, event_id: &str) -> Option<String> {
        let hold_id = self.by_event.remove(event_id)?;
        if let Some(pos) = self.order.iter().position(|id| id == event_id) {
            self.order.remove(pos);
        }
        Some(hold_id)
    }

    fn insert_if_absent(&mut self, event_id: &str, hold_id: &str) -> bool {
        if self.by_event.contains_key(event_id) {
            return false;
        }
        self.insert(event_id, hold_id);
        true
    }

    fn get(&self, event_id: &str) -> Option<String> {
        self.by_event.get(event_id).cloned()
    }

    fn keys(&self) -> Vec<String> {
        self.by_event.keys().cloned().collect()
    }
}

/// Outcome of applying a single `GateStore` event transition to `hold::Table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecisionOutcome {
    /// Initial `Pending` publish event; no decision to apply.
    IgnoredPending,
    /// `event_id` has no live hold mapping (unknown or already consumed).
    UnknownEvent,
    /// Event expired before/at bridge time; hold is NOT released.
    ExpiredEvent { hold_id: String },
    /// Event status contradicted its resolved decision fields; failed closed.
    MalformedEvent { hold_id: String },
    /// Bridged an `Approved` event through `approval::approve_checked`.
    Approved {
        hold_id: String,
        result: ApproveResult,
    },
    /// Bridged a `Denied` event through `hold::Table::deny`.
    Denied { hold_id: String, result: DenyResult },
}

/// Handle for the optional APNs daemon integration mounted by `ap-proxy`.
#[derive(Clone)]
pub struct ApnsDaemonState {
    store: GateStore,
    dispatcher: Arc<ApnsDispatcher>,
    fcm_dispatcher: Arc<sentinel_gate_core::FcmDispatcher>,
    dispatch_timeout: Duration,
    hold_map: Arc<Mutex<HoldMap>>,
    lagged_skipped_total: Arc<AtomicU64>,
    publish_identity: Arc<Mutex<Option<PublishIdentitySource>>>,
}

/// Formats the redacted gate decision log line.
///
/// In v1, `owner_presence_verified` is an **unauthenticated client-reported flag** (not part of
/// the canonical signed preimage and not cryptographic proof of owner presence). Operators must not
/// interpret it as server-attested hardware proof.
fn format_gate_decision_log(
    event_id: &str,
    hold_id: &str,
    decision_id: &str,
    outcome: &str,
    owner_presence_verified: Option<bool>,
) -> String {
    let presence = match owner_presence_verified {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    format!(
        "auth-proxy: gate decision event_id={event_id} hold_id={hold_id} decision_id={decision_id} outcome={outcome} owner_presence_verified={presence}"
    )
}

impl ApnsDaemonState {
    /// Loads optional APNs config from environment variables (`SENTINEL_APNS_*`).
    ///
    /// When APNs env vars are absent, returns a disabled state so existing deployments
    /// continue working unaffected.
    pub fn from_env(store: GateStore) -> Result<Self, GateError> {
        let cfg = ApnsConfig::from_env()?;
        let fcm_dispatcher = Arc::new(crate::fcm_wiring::dispatcher_from_env(store.clone())?);
        if fcm_dispatcher.is_enabled() {
            eprintln!("sentinel-gate-core: FCM push enabled");
        }
        let dispatcher = Arc::new(ApnsDispatcher::new(store.clone(), cfg)?);
        let publish_identity_source = publish_identity_from_env().map(|id| {
            let src: PublishIdentitySource = Arc::new(move || Some(id.clone()));
            src
        });
        Ok(Self {
            store,
            dispatcher,
            fcm_dispatcher,
            dispatch_timeout: DEFAULT_APNS_DISPATCH_TIMEOUT,
            hold_map: Arc::new(Mutex::new(HoldMap::default())),
            lagged_skipped_total: Arc::new(AtomicU64::new(0)),
            publish_identity: Arc::new(Mutex::new(publish_identity_source)),
        })
    }

    /// Constructs state from an explicit optional `ApnsConfig` and overall dispatch timeout.
    pub fn with_config(
        store: GateStore,
        config: Option<ApnsConfig>,
        dispatch_timeout: Duration,
    ) -> Result<Self, GateError> {
        let dispatcher = Arc::new(ApnsDispatcher::new(store.clone(), config)?);
        let fcm_dispatcher = Arc::new(sentinel_gate_core::FcmDispatcher::disabled(store.clone()));
        Ok(Self {
            store,
            dispatcher,
            fcm_dispatcher,
            dispatch_timeout,
            hold_map: Arc::new(Mutex::new(HoldMap::default())),
            lagged_skipped_total: Arc::new(AtomicU64::new(0)),
            publish_identity: Arc::new(Mutex::new(None)),
        })
    }

    /// Constructs a disabled state that never sends APNs pushes.
    pub fn disabled(store: GateStore) -> Self {
        Self {
            dispatcher: Arc::new(ApnsDispatcher::disabled(store.clone())),
            fcm_dispatcher: Arc::new(sentinel_gate_core::FcmDispatcher::disabled(store.clone())),
            store,
            dispatch_timeout: DEFAULT_APNS_DISPATCH_TIMEOUT,
            hold_map: Arc::new(Mutex::new(HoldMap::default())),
            lagged_skipped_total: Arc::new(AtomicU64::new(0)),
            publish_identity: Arc::new(Mutex::new(None)),
        }
    }

    /// Configures a static scoped `tailnet_identity` for events published via [`Self::publish`].
    pub fn with_publish_identity(self, identity: impl Into<String>) -> Self {
        self.set_publish_identity(Some(identity.into()));
        self
    }

    /// Updates (or clears) the static scoped `tailnet_identity` used by [`Self::publish`].
    pub fn set_publish_identity(&self, identity: Option<String>) {
        let source = parse_publish_identity(identity.as_deref()).map(|id| {
            let src: PublishIdentitySource = Arc::new(move || Some(id.clone()));
            src
        });
        self.set_publish_identity_source(source);
    }

    /// Updates (or clears) the dynamic scoped `tailnet_identity` resolver used by [`Self::publish`].
    pub fn set_publish_identity_source(&self, source: Option<PublishIdentitySource>) {
        let mut guard = match self.publish_identity.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = source;
    }

    /// Returns the currently resolved scoped `tailnet_identity` for publishing, if configured.
    pub fn resolved_publish_identity(&self) -> Option<String> {
        let source = {
            let guard = match self.publish_identity.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.clone()
        };
        source
            .and_then(|src| (src)())
            .and_then(|raw| parse_publish_identity(Some(&raw)))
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

    /// Total number of broadcast events skipped via `RecvError::Lagged` observed by bridges
    /// spawned from this state (B4-F1).
    pub fn lagged_skipped_total(&self) -> u64 {
        self.lagged_skipped_total.load(Ordering::Acquire)
    }

    /// Returns the Axum router mounting `sentinel-gate-core` v1 routes, including:
    /// - `PATCH /api/v1/devices/{device_id}/apns`
    /// - `DELETE /api/v1/devices/{device_id}/apns`
    ///
    /// Callers must attach a verified `sentinel_gate_core::PeerIdentity` request extension via
    /// their tailnet WhoIs Enforce middleware; requests without it fail closed with `403`.
    pub fn router(&self) -> Router {
        build_router(self.store.clone())
    }

    /// Returns the Axum router sharing this state's exact `GateStore`, wrapped in real
    /// `oab-tailnet-identity` `WhoIs` `Enforce` middleware (`#166`).
    pub fn router_with_whois_enforce(&self, enforce: ApnsWhoIsEnforce) -> Router {
        self.router().layer(middleware::from_fn_with_state(
            enforce,
            whois_enforce_middleware,
        ))
    }

    /// Production wiring helper: loads optional APNs config from `SENTINEL_APNS_*` env vars
    /// and ALWAYS attaches the resulting `ApnsDaemonState` to `app` (enabled or disabled) so
    /// events are still persisted to `GateStore` with no APNs task spawned when unconfigured.
    ///
    /// Also attaches [`PtAppAutopilotControl`] to `store` so `GET /api/v1/autopilot` and
    /// `POST /api/v1/autopilot` inspect and update the live in-memory policy (`#296`).
    ///
    /// Returns the attached `Arc<ApnsDaemonState>` so the optional tailnet `WhoIs` `Enforce`
    /// listener mounts the router backed by the exact same `GateStore` instance.
    #[cfg(test)]
    pub(crate) fn wire_from_env(
        app: &mut Arc<crate::passthrough::PtApp>,
        store: GateStore,
    ) -> Result<Arc<Self>, GateError> {
        Self::wire_from_env_with_listen(app, store, None)
    }

    /// Same as [`Self::wire_from_env`], additionally incorporating `apns_listen` env overrides
    /// into the single authoritative publish-identity resolver (preventing post-wire overwrites).
    pub(crate) fn wire_from_env_with_listen(
        app: &mut Arc<crate::passthrough::PtApp>,
        store: GateStore,
        apns_listen: Option<&ApnsListenEnv>,
    ) -> Result<Arc<Self>, GateError> {
        let state = Arc::new(Self::from_env(store.clone())?);
        crate::passthrough::PtApp::set_apns(app, Arc::clone(&state));
        let weak_app = Arc::downgrade(app);
        let explicit = publish_identity_from_env();
        let weak_for_publish = weak_app.clone();
        let direct_bind_policy: Arc<dyn Fn() -> Option<BindingPolicy> + Send + Sync> =
            Arc::new(move || {
                weak_for_publish
                    .upgrade()
                    .and_then(|a| (a.direct_bind_policy_source())())
            });
        state.set_publish_identity_source(build_publish_identity_source(
            explicit.as_deref(),
            apns_listen,
            Some(direct_bind_policy),
        ));
        app.policy.set_override_replaced_hook(Arc::new(move |rec| {
            if let Some(a) = weak_app.upgrade() {
                let _ = a.audit.try_write_autopilot_mode_change(&rec);
            }
        }));
        store.set_autopilot_control(Arc::new(PtAppAutopilotControl {
            app: Arc::downgrade(app),
        }));
        let broadcast_unconfigured =
            !state.dispatcher.is_enabled() && !state.fcm_dispatcher.is_enabled();
        store.set_tier_override_control(Arc::new(PtAppTierOverrideControl {
            app: Arc::downgrade(app),
            broadcast_unconfigured,
        }));
        store.set_tier_override_broadcaster(Arc::new(ApnsFcmTierOverrideBroadcaster {
            apns: Arc::clone(&state.dispatcher),
            fcm: Arc::clone(&state.fcm_dispatcher),
        }));
        // AC4: Owner allowlist is populated ONLY from explicit owner config
        // (`SENTINEL_OWNER_IDENTITIES`) or explicit `apns_listen.require_users` — NEVER from
        // routing settings (`SENTINEL_APNS_PUBLISH_IDENTITY`). When unconfigured, stays empty
        // and fails closed on enrollment and tier-override mutation.
        let explicit_owners = owner_identities_from_env();
        if !explicit_owners.is_empty() {
            store.set_owner_identities(explicit_owners);
        } else if let Some(listen) = apns_listen {
            if !listen.require_users.is_empty() {
                store.set_owner_identities(listen.require_users.clone());
            }
        }
        Ok(state)
    }

    /// Publishes a hold event into `GateStore` whose expiry matches the authoritative `hold_ttl`
    /// (`hold_secs` in blocking mode, `async_hold_secs` in async mode), mapping `event_id -> hold_id`
    /// (with `hold_id == id`).
    pub fn publish_hold_event(
        &self,
        id: String,
        target: String,
        action: String,
        payload_ref: String,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        let hold_id = id.clone();
        self.publish_hold_event_mapped(id, hold_id, target, action, payload_ref, hold_ttl, now)
    }

    /// Publishes a hold event into `GateStore` with an explicit `event_id -> hold_id` mapping.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_mapped(
        &self,
        event_id: String,
        hold_id: String,
        target: String,
        action: String,
        payload_ref: String,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_display(
            event_id,
            hold_id,
            "ap-proxy".to_string(),
            target,
            action,
            "Approval requested".to_string(),
            payload_ref,
            "policy_hold".to_string(),
            None,
            None,
            None,
            hold_ttl,
            now,
        )
    }

    /// Publishes a hold event with deterministic card display metadata and optional
    /// caller-self-reported reason (`X-Sentinel-Reason`). Risk tier defaults to
    /// `RiskLevel::Orange` and is NEVER influenced by display metadata or caller reason.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_display(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        title: String,
        payload_ref: String,
        reason: String,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_risk(
            event_id,
            hold_id,
            caller,
            target,
            action,
            title,
            payload_ref,
            reason,
            RiskLevel::Orange,
            visibility,
            raw_action,
            github_login,
            hold_ttl,
            now,
        )
    }

    /// Publishes a hold event with deterministic card display metadata, optional
    /// caller-self-reported reason (`X-Sentinel-Reason`), and an explicit daemon-computed
    /// `risk` level (never influenced by display metadata or caller reason).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_risk(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        title: String,
        payload_ref: String,
        reason: String,
        risk: RiskLevel,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_risk_and_payload(
            event_id,
            hold_id,
            caller,
            target,
            action,
            title,
            payload_ref,
            reason,
            risk,
            visibility,
            raw_action,
            github_login,
            None,
            hold_ttl,
            now,
        )
    }

    /// Publishes a hold event with deterministic card display metadata, optional
    /// caller-self-reported reason (`X-Sentinel-Reason`), an explicit daemon-computed
    /// `risk` level, and optional server-decoded plain-text payload (`#272`).
    /// Risk tier and scan output are NEVER influenced by display metadata, reason, or payload.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_risk_and_payload(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        title: String,
        payload_ref: String,
        reason: String,
        risk: RiskLevel,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        payload: Option<sentinel_gate_core::DecodedPayload>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_risk_payload_and_action_en(
            event_id,
            hold_id,
            caller,
            target,
            action,
            None,
            title,
            payload_ref,
            reason,
            risk,
            visibility,
            raw_action,
            github_login,
            payload,
            hold_ttl,
            now,
        )
    }

    /// Publishes a hold event with an optional server-rendered English action headline (`#311`).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_risk_payload_and_action_en(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        action_en: Option<String>,
        title: String,
        payload_ref: String,
        reason: String,
        risk: RiskLevel,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        payload: Option<sentinel_gate_core::DecodedPayload>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_risk_payload_and_deadline(
            event_id,
            hold_id,
            caller,
            target,
            action,
            action_en,
            title,
            payload_ref,
            reason,
            risk,
            visibility,
            raw_action,
            github_login,
            payload,
            None,
            hold_ttl,
            now,
        )
    }

    /// Same as [`Self::publish_hold_event_with_risk_and_payload`], additionally attaching an
    /// optional server-provided RFC 3339 `autopilot_deadline_at` (`#308`) for Green holds
    /// entering an Autopilot pending window.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_risk_payload_and_deadline(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        action_en: Option<String>,
        title: String,
        payload_ref: String,
        reason: String,
        risk: RiskLevel,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        payload: Option<sentinel_gate_core::DecodedPayload>,
        autopilot_deadline_at: Option<String>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        self.publish_hold_event_with_tier_details(
            event_id,
            hold_id,
            caller,
            target,
            action,
            action_en,
            title,
            payload_ref,
            reason,
            risk,
            ScanSummary::default(),
            None,
            visibility,
            raw_action,
            github_login,
            payload,
            autopilot_deadline_at,
            hold_ttl,
            now,
        )
    }

    /// Same as [`Self::publish_hold_event_with_risk_payload_and_deadline`], additionally attaching
    /// the deterministic [`ScanSummary`] and canonical `tier_source` label from [`crate::autopilot::TierDecision`] (`#516`).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_hold_event_with_tier_details(
        &self,
        event_id: String,
        hold_id: String,
        caller: String,
        target: String,
        action: String,
        action_en: Option<String>,
        title: String,
        payload_ref: String,
        reason: String,
        risk: RiskLevel,
        scan: ScanSummary,
        tier_source: Option<String>,
        visibility: Option<String>,
        raw_action: Option<String>,
        github_login: Option<String>,
        payload: Option<sentinel_gate_core::DecodedPayload>,
        autopilot_deadline_at: Option<String>,
        hold_ttl: Duration,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        let ttl = time::Duration::try_from(hold_ttl).unwrap_or(time::Duration::MAX);
        let input = PublishEventInput {
            id: event_id.clone(),
            caller,
            target,
            action,
            title,
            payload_ref,
            reason,
            risk,
            scan,
            expiry: format_rfc3339(now + ttl),
            visibility,
            raw_action,
            github_login,
            payload,
            action_en,
            autopilot_deadline_at,
            tier_source,
        };
        // Register before publishing so a decision arriving immediately after
        // `publish_event_atomic` commits cannot hit `UnknownEvent` (issue #171).
        let inserted = self.register_hold_mapping_if_absent(&event_id, &hold_id);
        match self.publish(input, now) {
            Ok(res) => {
                if !inserted {
                    self.register_hold_mapping(&event_id, &hold_id);
                }
                Ok(res)
            }
            Err(err) => {
                if inserted {
                    let _ = self.take_hold_id(&event_id);
                }
                Err(err)
            }
        }
    }

    /// Marks a still-pending hold event as approved by autopilot and broadcasts the
    /// status update (`"已由 autopilot 放行"`) while preserving the original title.
    ///
    /// Releases the `hold_map` entry before broadcasting so the gate decision bridge
    /// ignores autopilot's own `EventStatus::Approved` (`resolved_decision_id: None`)
    /// instead of emitting a false `malformed_missing_decision_id` rejection (#392).
    /// Restores the mapping only if the store transition did not apply.
    pub fn mark_autopilot_approved(&self, event_id: &str) -> bool {
        let taken = self.take_hold_id(event_id);
        let resolved = self
            .store
            .resolve_autopilot_event(event_id, "已由 autopilot 放行");
        if !resolved {
            if let Some(hold_id) = taken {
                self.register_hold_mapping_if_absent(event_id, &hold_id);
            }
        }
        resolved
    }

    /// Clears `autopilot_deadline_at` on a still-pending hold event when its Autopilot
    /// pending window is cancelled, broadcasting the updated event to subscribers.
    pub fn clear_autopilot_deadline(&self, event_id: &str) -> bool {
        self.store.clear_autopilot_deadline(event_id)
    }

    /// Updates display-only metadata on a still-pending hold event after async enrichment.
    /// Never alters risk, scan, decision, policy, or expiry.
    pub fn update_hold_display_metadata(
        &self,
        event_id: &str,
        title: Option<String>,
        visibility: Option<String>,
        github_login: Option<String>,
    ) -> bool {
        let sanitized_title = title
            .as_deref()
            .map(crate::card_display::sanitize_card_title)
            .filter(|s| !s.is_empty());
        self.store.update_event_display_metadata(
            event_id,
            sanitized_title,
            visibility,
            github_login,
        )
    }

    /// Records an `event_id -> hold_id` correlation entry for the decision bridge.
    pub fn register_hold_mapping(&self, event_id: &str, hold_id: &str) {
        let mut guard = match self.hold_map.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(event_id, hold_id);
    }

    fn register_hold_mapping_if_absent(&self, event_id: &str, hold_id: &str) -> bool {
        let mut guard = match self.hold_map.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert_if_absent(event_id, hold_id)
    }

    fn mapped_event_ids(&self) -> Vec<String> {
        let guard = match self.hold_map.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.keys()
    }

    /// Returns the currently mapped `hold_id` for `event_id`, if any.
    pub fn mapped_hold_id(&self, event_id: &str) -> Option<String> {
        let guard = match self.hold_map.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(event_id)
    }

    /// Atomically removes and returns the mapped `hold_id` for `event_id` (one-shot claim).
    fn take_hold_id(&self, event_id: &str) -> Option<String> {
        let mut guard = match self.hold_map.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.take(event_id)
    }

    /// Applies a single `GateStore` event transition to the authoritative `hold::Table`.
    ///
    /// - `Pending`: ignored (initial publish broadcast).
    /// - Unknown / already-consumed `event_id`: ignored (`UnknownEvent`), never releases any hold.
    /// - `Expired` (or `Approved` whose RFC3339 expiry has passed / cannot be parsed): fails closed
    ///   without releasing any hold.
    /// - `Approved`: delegates to [`crate::approval::approve_checked`] so fail-closed policy
    ///   revalidation, one-shot claiming, and audit trail parity match the web approval path.
    /// - `Denied`: delegates to [`Table::deny`] with [`GATE_APPROVER`].
    ///
    /// # Why `Approved` checks `expiry` while `Denied` intentionally does not
    ///
    /// The asymmetry between `Approved` and `Denied` is deliberate and fail-closed:
    /// - `Approved` **must** parse `event.expiry` as RFC3339 and verify `now <= expiry` before
    ///   calling `approve_checked`; a stale or unparseable expiry can never authorize releasing
    ///   a held request upstream.
    /// - `Denied` can never mis-release a request. If the `hold::Table` entry is still `Pending`,
    ///   applying the deny cleanly resolves/closes the held request as a fail-closed deny and frees
    ///   its slot immediately. If the hold has already expired, been abandoned, or been decided,
    ///   `Table::deny` returns `DenyResult::Expired`, `DenyResult::Gone`, or
    ///   `DenyResult::AlreadyDecided` without releasing anything.
    pub async fn apply_gate_event(
        &self,
        event: &GateEvent,
        table: &Table,
        policy: &PolicySource,
        now: OffsetDateTime,
    ) -> GateDecisionOutcome {
        self.apply_gate_event_with_sink(event, table, policy, now, |line| eprintln!("{line}"))
            .await
    }

    async fn apply_gate_event_with_sink(
        &self,
        event: &GateEvent,
        table: &Table,
        policy: &PolicySource,
        now: OffsetDateTime,
        mut log: impl FnMut(&str),
    ) -> GateDecisionOutcome {
        if event.status == EventStatus::Pending {
            return GateDecisionOutcome::IgnoredPending;
        }
        let Some(hold_id) = self.take_hold_id(&event.id) else {
            return GateDecisionOutcome::UnknownEvent;
        };

        match event.status {
            EventStatus::Pending => GateDecisionOutcome::IgnoredPending,
            EventStatus::Expired => {
                eprintln!(
                    "auth-proxy: gate decision ignored event_id={} hold_id={} outcome=expired",
                    event.id, hold_id
                );
                GateDecisionOutcome::ExpiredEvent { hold_id }
            }
            EventStatus::Approved => {
                let Some(decision_id) = event.resolved_decision_id.as_deref() else {
                    eprintln!(
                        "auth-proxy: gate decision rejected event_id={} hold_id={} outcome=malformed_missing_decision_id",
                        event.id, hold_id
                    );
                    return GateDecisionOutcome::MalformedEvent { hold_id };
                };
                if event.resolved_decision != Some(DecisionKind::Approve) {
                    eprintln!(
                        "auth-proxy: gate decision rejected event_id={} hold_id={} decision_id={} outcome=malformed_decision_mismatch",
                        event.id, hold_id, decision_id
                    );
                    return GateDecisionOutcome::MalformedEvent { hold_id };
                }
                let Ok(expiry) = parse_rfc3339(&event.expiry) else {
                    eprintln!(
                        "auth-proxy: gate decision rejected event_id={} hold_id={} decision_id={} outcome=malformed_expiry",
                        event.id, hold_id, decision_id
                    );
                    return GateDecisionOutcome::ExpiredEvent { hold_id };
                };
                if now > expiry {
                    eprintln!(
                        "auth-proxy: gate decision ignored event_id={} hold_id={} decision_id={} outcome=expired",
                        event.id, hold_id, decision_id
                    );
                    return GateDecisionOutcome::ExpiredEvent { hold_id };
                }
                let result =
                    crate::approval::approve_checked(table, policy, &hold_id, GATE_APPROVER).await;
                let owner_presence_verified = self
                    .store
                    .get_decision(decision_id)
                    .map(|decision| decision.owner_presence_verified);
                log(&format_gate_decision_log(
                    &event.id,
                    &hold_id,
                    decision_id,
                    result.as_str(),
                    owner_presence_verified,
                ));
                GateDecisionOutcome::Approved { hold_id, result }
            }
            EventStatus::Denied => {
                // Intentionally omits the RFC3339 expiry check performed in `Approved`: a deny
                // cannot release a request upstream. On a still-pending hold it closes the hold
                // cleanly as fail-closed deny; on an already-expired, abandoned, or decided hold
                // `Table::deny` returns `DenyResult::Expired`, `DenyResult::Gone`, or
                // `DenyResult::AlreadyDecided`. See method doc comment.
                let Some(decision_id) = event.resolved_decision_id.as_deref() else {
                    eprintln!(
                        "auth-proxy: gate decision rejected event_id={} hold_id={} outcome=malformed_missing_decision_id",
                        event.id, hold_id
                    );
                    return GateDecisionOutcome::MalformedEvent { hold_id };
                };
                if event.resolved_decision != Some(DecisionKind::Deny) {
                    eprintln!(
                        "auth-proxy: gate decision rejected event_id={} hold_id={} decision_id={} outcome=malformed_decision_mismatch",
                        event.id, hold_id, decision_id
                    );
                    return GateDecisionOutcome::MalformedEvent { hold_id };
                }
                let result = table.deny(&hold_id, GATE_APPROVER);
                let owner_presence_verified = self
                    .store
                    .get_decision(decision_id)
                    .map(|decision| decision.owner_presence_verified);
                log(&format_gate_decision_log(
                    &event.id,
                    &hold_id,
                    decision_id,
                    result.as_str(),
                    owner_presence_verified,
                ));
                GateDecisionOutcome::Denied { hold_id, result }
            }
        }
    }

    /// Spawns a background task subscribing to `GateStore` decision broadcasts and bridging
    /// resolved events to `table` via [`Self::apply_gate_event`].
    pub fn spawn_decision_bridge(&self, table: Arc<Table>, policy: PolicySource) -> JoinHandle<()> {
        let state = self.clone();
        let mut rx = self.store.subscribe();
        tokio::spawn(async move {
            let mut last_cursor: u64 = 0;
            loop {
                match rx.recv().await {
                    Ok(event) => {
                        let _ = state
                            .apply_gate_event(&event, &table, &policy, OffsetDateTime::now_utc())
                            .await;
                        last_cursor = last_cursor.max(event.cursor);
                    }
                    Err(RecvError::Lagged(skipped)) => {
                        // Record lag before replaying so callers observing the replayed decision
                        // can rely on this counter already being updated (B4-F1).
                        state
                            .lagged_skipped_total
                            .fetch_add(skipped, Ordering::Release);
                        // `submit_decision` updates events in place at their original publish
                        // cursor, so filtering strictly by `cursor > last_cursor` would miss
                        // decisions for holds whose Pending broadcast was already seen. Check
                        // every live hold mapping instead and replay resolved events in cursor
                        // order (issue #171).
                        let scan_now = OffsetDateTime::now_utc();
                        let mut replayed = state
                            .mapped_event_ids()
                            .into_iter()
                            .filter_map(|event_id| state.store.get_event(&event_id, scan_now).ok())
                            .filter(|event| event.status != EventStatus::Pending)
                            .collect::<Vec<_>>();
                        replayed.sort_by_key(|event| event.cursor);
                        let replayed_count = replayed.len();
                        for event in replayed {
                            // Sample a fresh timestamp per apply (matching the live path) so a
                            // later event crossing its expiry while an earlier apply blocks
                            // strictly fails closed (B11-F1).
                            let _ = state
                                .apply_gate_event(
                                    &event,
                                    &table,
                                    &policy,
                                    OffsetDateTime::now_utc(),
                                )
                                .await;
                            last_cursor = last_cursor.max(event.cursor);
                        }
                        eprintln!(
                            "auth-proxy: gate decision bridge lagged skipped={skipped} replayed={replayed_count} last_cursor={last_cursor}"
                        );
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        })
    }

    /// Persists `input` to `GateStore` synchronously and returns immediately (`#163`).
    ///
    /// Production publishing strictly requires a resolved scoped `tailnet_identity` (configured
    /// via `SENTINEL_APNS_PUBLISH_IDENTITY`, single-user `SENTINEL_APNS_REQUIRE_USERS`, or
    /// single-user live `[direct_bind]`). If no unambiguous identity resolves, publishing fails
    /// closed with an explicit configuration error and never falls back to the unscoped
    /// `DEFAULT_SYNC_IDENTITY` bucket (`#438`).
    ///
    /// Formats a secret-free log line for an APNs wake-up send outcome (never includes raw tokens).
    pub(crate) fn format_apns_outcome_log(
        event_id: &str,
        device_id: &str,
        outcome: &ApnsSendOutcome,
    ) -> String {
        match outcome {
            ApnsSendOutcome::Sent { status, .. } => {
                format!(
                    "auth-proxy: apns wakeup sent event_id={event_id} device_id={device_id} status={status}"
                )
            }
            ApnsSendOutcome::SkippedEnvMismatch {
                configured,
                device_env,
            } => {
                format!(
                    "auth-proxy: apns wakeup skipped_env_mismatch event_id={event_id} device_id={device_id} configured={configured} device_env={device_env:?}"
                )
            }
            ApnsSendOutcome::Unregistered { status, .. } => {
                format!(
                    "auth-proxy: apns wakeup unregistered event_id={event_id} device_id={device_id} status={status}"
                )
            }
            ApnsSendOutcome::FailedPermanent { status, .. } => {
                format!(
                    "auth-proxy: apns wakeup failed_permanent event_id={event_id} device_id={device_id} status={status}"
                )
            }
            ApnsSendOutcome::FailedTransient { last_status, .. } => {
                format!(
                    "auth-proxy: apns wakeup failed_transient event_id={event_id} device_id={device_id} status={last_status:?}"
                )
            }
        }
    }

    /// Atomically persists a pending event and returns immediately.
    ///
    /// If APNs is enabled, the event is `Pending`, and at least one active device is eligible,
    /// spawns an asynchronous background dispatch wrapped in `self.dispatch_timeout`. Raw device
    /// tokens and keys are never logged.
    pub fn publish(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Option<ApnsDispatchHandle>), GateError> {
        let identity = self.resolved_publish_identity().ok_or_else(|| {
            GateError::internal_error(
                "production publish requires a scoped tailnet_identity (set SENTINEL_APNS_PUBLISH_IDENTITY or a single-user require_users policy without require_tags)",
            )
        })?;
        let published = self
            .store
            .publish_event_atomic_for_identity(&identity, input, now)?;

        let _ = crate::fcm_wiring::spawn_fcm_dispatch(
            &self.fcm_dispatcher,
            &published,
            now,
            self.dispatch_timeout,
        );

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
                    for (device_id, outcome) in outcomes {
                        eprintln!(
                            "{}",
                            Self::format_apns_outcome_log(
                                &published_for_task.event.id,
                                device_id,
                                outcome
                            )
                        );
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
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use sentinel_gate_core::{
        canonical_pairing_preimage, format_rfc3339, ApnsConfig, ApnsEnvironment, ApnsSendOutcome,
        GateConfig, GateStore, PairingCompleteRequest, PeerIdentity, PublishEventInput, RiskLevel,
        ScanSummary,
    };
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
            fcm_token: None,
            locale: None,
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
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            action_en: None,
            autopilot_deadline_at: None,
            tier_source: None,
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
        let identity = PeerIdentity::new_verified_user(peer.to_string(), None);
        router.layer(Extension(identity))
    }

    #[tokio::test]
    async fn apns_routes_require_auth_and_support_patch_and_delete() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        enroll_alice_with_apns(&store, "sandbox", now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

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
        assert!(profile.get("apns_token").is_none());
        assert_eq!(
            store.get_device(DEVICE_ID).unwrap().apns_token.as_deref(),
            Some(new_token)
        );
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
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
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
        let state = ApnsDaemonState::with_config(store.clone(), Some(cfg), overall_timeout)
            .unwrap()
            .with_publish_identity(ALICE);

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
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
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

        let state = ApnsDaemonState::with_config(store.clone(), Some(cfg), Duration::from_secs(5))
            .unwrap()
            .with_publish_identity(ALICE);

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
        assert_eq!(req.push_type.as_deref(), Some("alert"));
        assert_eq!(req.priority.as_deref(), Some("10"));
        assert_eq!(req.topic.as_deref(), Some("dev.openab.sentinel"));

        let payload: Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(
            payload,
            json!({
                "aps": {
                    "alert": {
                        "title": "🟠 Sentinel · Orange",
                        "body": "New approval request",
                        "title-loc-key": "notif_wakeup_title_orange",
                        "loc-key": "notif_wakeup_body"
                    },
                    "sound": "default"
                },
                "event_id": "evt_happy_159",
                "final_tier": "orange"
            })
        );
        assert!(!req.body.contains("content-available"));
        assert!(!req.body.contains("SENSITIVE_APPROVAL_TITLE_DO_NOT_PUSH"));
        assert!(!req.body.contains("secret"));
        assert!(!req.body.contains("api.github.com"));
    }

    #[tokio::test]
    async fn apns_wiring_publish_propagates_final_tier_for_green_orange_red() {
        let now = OffsetDateTime::now_utc();
        let (endpoint, mock) = spawn_mock_apns(Duration::ZERO).await;
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]),
        );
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

        let state = ApnsDaemonState::with_config(store.clone(), Some(cfg), Duration::from_secs(5))
            .unwrap()
            .with_publish_identity(ALICE);

        let cases = [
            (
                "evt_482_green",
                RiskLevel::None,
                "green",
                "🟢 Sentinel · Green",
                "notif_wakeup_title_green",
            ),
            (
                "evt_482_orange",
                RiskLevel::Orange,
                "orange",
                "🟠 Sentinel · Orange",
                "notif_wakeup_title_orange",
            ),
            (
                "evt_482_red",
                RiskLevel::Red,
                "red",
                "🔴 Sentinel · Red",
                "notif_wakeup_title_red",
            ),
        ];

        for (evt_id, risk, expected_tier, expected_title, expected_loc_key) in cases {
            let mut ev = make_event(evt_id, now);
            ev.risk = risk;
            let (_published, handle) = state.publish(ev, now).unwrap();
            let outcomes = handle
                .expect("expected async APNs dispatch task")
                .await
                .unwrap()
                .expect("dispatch should succeed");
            assert!(matches!(
                outcomes[0].1,
                ApnsSendOutcome::Sent { status: 200, .. }
            ));

            let captured = mock.captured.lock().unwrap();
            let req = captured.last().unwrap();
            let payload: Value = serde_json::from_str(&req.body).unwrap();
            assert_eq!(
                payload,
                json!({
                    "aps": {
                        "alert": {
                            "title": expected_title,
                            "body": "New approval request",
                            "title-loc-key": expected_loc_key,
                            "loc-key": "notif_wakeup_body"
                        },
                        "sound": "default"
                    },
                    "event_id": evt_id,
                    "final_tier": expected_tier
                })
            );
            assert!(!req.body.contains("SENSITIVE_APPROVAL_TITLE_DO_NOT_PUSH"));
            assert!(!req.body.contains("api.github.com"));
        }
    }

    #[tokio::test]
    async fn apns_wiring_publish_silences_green_only_when_autopilot_and_ignore_green_enabled() {
        use sentinel_gate_core::{
            AutopilotControl, AutopilotMode, AutopilotStatusResponse, GateError,
        };

        struct StubAutopilot {
            mode: Mutex<AutopilotMode>,
        }

        impl AutopilotControl for StubAutopilot {
            fn status(&self) -> Result<AutopilotStatusResponse, GateError> {
                let mode = *self.mode.lock().unwrap();
                Ok(AutopilotStatusResponse {
                    mode,
                    disk_mode: AutopilotMode::Off,
                    overridden: mode != AutopilotMode::Off,
                    pending_window_secs: 15,
                    policy_generation: 1,
                    orange_locked: true,
                    active_scope: vec![],
                    ignore_green_notifications: false,
                })
            }

            fn set_mode(
                &self,
                mode: AutopilotMode,
                _actor: &str,
                _device_id: &str,
                _change_id: &str,
                _signed_at: &str,
                _owner_presence_verified: bool,
            ) -> Result<AutopilotStatusResponse, GateError> {
                *self.mode.lock().unwrap() = mode;
                self.status()
            }
        }

        let now = OffsetDateTime::now_utc();
        let (endpoint, mock) = spawn_mock_apns(Duration::ZERO).await;
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([ALICE, BOB]),
        );
        let ap_ctrl = Arc::new(StubAutopilot {
            mode: Mutex::new(AutopilotMode::Green),
        });
        store.set_autopilot_control(ap_ctrl.clone());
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

        let state = ApnsDaemonState::with_config(store.clone(), Some(cfg), Duration::from_secs(5))
            .unwrap()
            .with_publish_identity(ALICE);

        // Enable ignore_green_notifications for ALICE while Autopilot is Green.
        store
            .set_ignore_green_notifications(ALICE, true, now)
            .unwrap();

        // 1. Green + Autopilot Green + ignore_green=true => silenced (no APNs task spawned).
        let mut ev_green = make_event("evt_513_green_silent", now);
        ev_green.risk = RiskLevel::None;
        let (pub_green, handle_green) = state.publish(ev_green, now).unwrap();
        assert!(
            handle_green.is_none(),
            "Green event must not spawn APNs dispatch when autopilot=Green and ignore_green=true"
        );
        assert_eq!(pub_green.should_send_apns.get(DEVICE_ID), Some(&false));
        assert_eq!(pub_green.should_send_fcm.get(DEVICE_ID), Some(&false));
        assert_eq!(mock.captured.lock().unwrap().len(), 0);

        // 2. Orange + Red MUST still push normally.
        for (evt_id, risk) in [
            ("evt_513_orange_push", RiskLevel::Orange),
            ("evt_513_red_push", RiskLevel::Red),
        ] {
            let mut ev = make_event(evt_id, now);
            ev.risk = risk;
            let (_pub, handle) = state.publish(ev, now).unwrap();
            let outcomes = handle
                .expect("Orange/Red must still spawn APNs dispatch")
                .await
                .unwrap()
                .expect("dispatch succeeds");
            assert!(matches!(
                outcomes[0].1,
                ApnsSendOutcome::Sent { status: 200, .. }
            ));
        }
        assert_eq!(mock.captured.lock().unwrap().len(), 2);

        // 3. When Autopilot is Off, Green MUST push even with ignore_green=true.
        *ap_ctrl.mode.lock().unwrap() = AutopilotMode::Off;
        let mut ev_green_off = make_event("evt_513_green_ap_off", now);
        ev_green_off.risk = RiskLevel::None;
        let (_pub, handle_off) = state.publish(ev_green_off, now).unwrap();
        let outcomes = handle_off
            .expect("Green must push when Autopilot is Off")
            .await
            .unwrap()
            .expect("dispatch succeeds");
        assert!(matches!(
            outcomes[0].1,
            ApnsSendOutcome::Sent { status: 200, .. }
        ));
        assert_eq!(mock.captured.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn disabled_when_unconfigured_degrades_gracefully() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        enroll_alice_with_apns(&store, "production", now);

        let state = ApnsDaemonState::with_config(store.clone(), None, Duration::from_secs(5))
            .unwrap()
            .with_publish_identity(ALICE);
        assert!(!state.is_enabled());

        let (published, handle) = state.publish(make_event("evt_disabled", now), now).unwrap();
        assert_eq!(published.event.id, "evt_disabled");
        assert!(handle.is_none());
        assert!(store.get_event("evt_disabled", now).is_ok());
    }

    #[tokio::test]
    async fn production_wiring_attaches_disabled_state_and_persists_events() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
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
        apns.set_publish_identity(Some(ALICE.to_string()));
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
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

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
        assert_eq!(at_301.status, sentinel_gate_core::EventStatus::Pending);

        // Expired once past t = 600s.
        let at_601 = store
            .get_event("evt_async_600", now + time::Duration::seconds(601))
            .expect("event must remain readable at t=601s");
        assert_eq!(at_601.status, sentinel_gate_core::EventStatus::Expired);
    }

    fn enroll_alice_returning_key(
        store: &GateStore,
        now: OffsetDateTime,
    ) -> (EcdsaKeyPair, SystemRandom) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
        let challenge = store.issue_pairing_challenge(ALICE, now).unwrap();
        let preimage = sentinel_gate_core::canonical_pairing_preimage(
            RP_ID,
            ALICE,
            DEVICE_ID,
            KEY_ID,
            &challenge.challenge,
        )
        .unwrap();
        let sig = pair.sign(&rng, preimage.as_bytes()).unwrap();
        let req = PairingCompleteRequest {
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            public_key_x963_b64: pub_x963_b64,
            challenge: challenge.challenge,
            challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
            passkey_credential_id: None,
            apns_token: None,
            apns_environment: None,
            fcm_token: None,
            locale: None,
            simulated: false,
        };
        store.enroll_device(&req, ALICE, now).unwrap();
        (pair, rng)
    }

    fn sign_decision(
        pair: &EcdsaKeyPair,
        rng: &SystemRandom,
        decision_id: &str,
        event_id: &str,
        decision: sentinel_gate_core::DecisionKind,
        signed_at: OffsetDateTime,
    ) -> sentinel_gate_core::SignedDecisionRequest {
        let signed_at_str = format_rfc3339(signed_at);
        let preimage = sentinel_gate_core::canonical_decision_preimage(
            RP_ID,
            DEVICE_ID,
            KEY_ID,
            decision_id,
            event_id,
            decision,
            &signed_at_str,
        )
        .unwrap();
        let sig = pair.sign(rng, preimage.as_bytes()).unwrap();
        sentinel_gate_core::SignedDecisionRequest {
            rp_id: RP_ID.to_string(),
            device_id: DEVICE_ID.to_string(),
            key_id: KEY_ID.to_string(),
            decision_id: decision_id.to_string(),
            event_id: event_id.to_string(),
            decision,
            signed_at: signed_at_str,
            signature_der_b64: STANDARD.encode(sig.as_ref()),
            owner_presence_verified: false,
            simulated: false,
        }
    }

    fn test_hold_policy_text() -> &'static str {
        r#"version = 1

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
path_patterns = ["/items"]
decision = "hold"
"#
    }

    fn test_hold_table() -> Arc<crate::hold::Table> {
        Arc::new(crate::hold::Table::new(crate::hold::Limits {
            hold: Duration::from_secs(600),
            max_total: 8,
            max_per_identity: 8,
            cooldown: Duration::ZERO,
        }))
    }

    fn test_held_request(body: &'static [u8]) -> Arc<crate::hold::HeldRequest> {
        Arc::new(crate::hold::HeldRequest {
            method: "POST".into(),
            route: "api".into(),
            upstream: crate::hold::Upstream {
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                keep_auth: Vec::new(),
            },
            generation: 1,
            path: "/items".into(),
            query: None,
            headers: Vec::new(),
            body: bytes::Bytes::from_static(body),
            token_admitted: false,
            risk: RiskLevel::Orange,
        })
    }

    fn allow_policy_source() -> crate::approval::PolicySource {
        let cfg = ap_core::config::load(test_hold_policy_text()).unwrap();
        let snap = Arc::new(ap_core::policy::Snapshot::from_config(&cfg));
        Arc::new(move || Some(Arc::clone(&snap)))
    }

    fn deny_policy_source() -> crate::approval::PolicySource {
        Arc::new(|| None)
    }

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn signed_gate_approve_releases_hold_with_policy_check_and_audit() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();
        let held = match table.admit("agent", test_held_request(b"{\"ok\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };

        // Map a distinct event_id -> hold_id to verify explicit correlation.
        let event_id = "evt_gate_approve_1";
        let (published, handle) = state
            .publish_hold_event_mapped(
                event_id.to_string(),
                held.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        assert_eq!(published.event.id, event_id);
        assert!(handle.is_none());
        assert_eq!(
            state.mapped_hold_id(event_id).as_deref(),
            Some(held.id.as_str())
        );

        let bridge = state.spawn_decision_bridge(Arc::clone(&table), policy);

        let audit_buf = SharedBuf::default();
        let audit = crate::audit_sink::AuditSink::new(Box::new(audit_buf.clone()));
        let hold_id = held.id.clone();
        let hold_digest = held.digest.clone();
        let handler = tokio::spawn(async move {
            match held.decision.await.expect("decision channel closed") {
                crate::hold::Decision::Approved {
                    approver, confirm, ..
                } => {
                    confirm.send(crate::hold::Confirm::Started);
                    audit.write_hold(&ap_core::audit::HoldRec {
                        request_id: hold_id,
                        identity: "agent".into(),
                        route: Some("api".into()),
                        method: "POST".into(),
                        path: "/items".into(),
                        digest: Some(hold_digest),
                        transition: "approved",
                        approver: Some(approver.clone()),
                        code: None,
                        status: None,
                        duration_ms: 0,
                        auth_present: false,
                        upstream: None,
                        policy_generation: Some(1),
                        peer: None,
                    });
                    approver
                }
                other => panic!("expected Approved, got {other:?}"),
            }
        });

        let req = sign_decision(
            &pair,
            &rng,
            "dec_approve_1",
            event_id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        let outcome = store.submit_decision(&req, ALICE, now).unwrap();
        assert_eq!(outcome.status, sentinel_gate_core::EventStatus::Approved);

        let approver = tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("handler timed out")
            .unwrap();
        assert_eq!(approver, super::GATE_APPROVER);
        assert_eq!(table.state(&held.id), Some(crate::hold::State::Approved));
        assert!(state.mapped_hold_id(event_id).is_none());

        let audit_text = String::from_utf8(audit_buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            audit_text.contains(r#""transition":"approved""#),
            "{audit_text}"
        );
        assert!(
            audit_text.contains(r#""approver":"apns-gate""#),
            "{audit_text}"
        );
        assert!(store.audit_log().iter().any(|r| r.kind == "decision"
            && r.event_id.as_deref() == Some(event_id)
            && r.decision_id.as_deref() == Some("dec_approve_1")
            && r.outcome == "approve"));

        bridge.abort();
    }

    #[tokio::test]
    async fn signed_gate_deny_rejects_hold_with_audit() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();
        let held = match table.admit("agent", test_held_request(b"{\"deny\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };

        state
            .publish_hold_event(
                held.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();

        let bridge = state.spawn_decision_bridge(Arc::clone(&table), policy);

        let audit_buf = SharedBuf::default();
        let audit = crate::audit_sink::AuditSink::new(Box::new(audit_buf.clone()));
        let hold_id = held.id.clone();
        let hold_digest = held.digest.clone();
        let handler = tokio::spawn(async move {
            match held.decision.await.expect("decision channel closed") {
                crate::hold::Decision::Denied { approver } => {
                    audit.write_hold(&ap_core::audit::HoldRec {
                        request_id: hold_id,
                        identity: "agent".into(),
                        route: Some("api".into()),
                        method: "POST".into(),
                        path: "/items".into(),
                        digest: Some(hold_digest),
                        transition: "denied",
                        approver: Some(approver.clone()),
                        code: Some("human_denied".into()),
                        status: Some(423),
                        duration_ms: 0,
                        auth_present: false,
                        upstream: None,
                        policy_generation: Some(1),
                        peer: None,
                    });
                    approver
                }
                other => panic!("expected Denied, got {other:?}"),
            }
        });

        let req = sign_decision(
            &pair,
            &rng,
            "dec_deny_1",
            &held.id,
            sentinel_gate_core::DecisionKind::Deny,
            now,
        );
        let outcome = store.submit_decision(&req, ALICE, now).unwrap();
        assert_eq!(outcome.status, sentinel_gate_core::EventStatus::Denied);

        let approver = tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("handler timed out")
            .unwrap();
        assert_eq!(approver, super::GATE_APPROVER);
        assert_eq!(table.state(&held.id), Some(crate::hold::State::Denied));

        let audit_text = String::from_utf8(audit_buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            audit_text.contains(r#""transition":"denied""#),
            "{audit_text}"
        );
        assert!(
            audit_text.contains(r#""approver":"apns-gate""#),
            "{audit_text}"
        );

        bridge.abort();
    }

    #[tokio::test]
    async fn policy_revalidation_failure_on_gate_approve_fails_closed() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = deny_policy_source();
        let held = match table.admit("agent", test_held_request(b"{\"p\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };

        state
            .publish_hold_event(
                held.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();

        let req = sign_decision(
            &pair,
            &rng,
            "dec_policy_fail_1",
            &held.id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        store.submit_decision(&req, ALICE, now).unwrap();
        let resolved_event = store.get_event(&held.id, now).unwrap();

        let outcome = state
            .apply_gate_event(&resolved_event, &table, &policy, now)
            .await;
        assert_eq!(
            outcome,
            super::GateDecisionOutcome::Approved {
                hold_id: held.id.clone(),
                result: crate::hold::ApproveResult::PolicyChanged,
            }
        );

        // Hold must be Dropped (never Approved/released).
        let decision = held.decision.await.unwrap();
        assert!(matches!(decision, crate::hold::Decision::Dropped));
        assert_eq!(table.state(&held.id), Some(crate::hold::State::Dropped));
    }

    #[tokio::test]
    async fn one_shot_claiming_prevents_double_release_and_web_race() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();

        // Sub-case A: duplicate GateStore approve delivery releases only once.
        let held_a = match table.admit("agent", test_held_request(b"{\"a\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let hold_a_id = held_a.id.clone();
        state
            .publish_hold_event(
                hold_a_id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_a.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        let handler_a = tokio::spawn(async move {
            if let Ok(crate::hold::Decision::Approved { confirm, .. }) = held_a.decision.await {
                confirm.send(crate::hold::Confirm::Started);
            }
        });
        let req_a = sign_decision(
            &pair,
            &rng,
            "dec_once_a",
            &hold_a_id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        store.submit_decision(&req_a, ALICE, now).unwrap();
        let event_a = store.get_event(&hold_a_id, now).unwrap();

        let first = state.apply_gate_event(&event_a, &table, &policy, now).await;
        assert_eq!(
            first,
            super::GateDecisionOutcome::Approved {
                hold_id: hold_a_id.clone(),
                result: crate::hold::ApproveResult::Success,
            }
        );
        let second = state.apply_gate_event(&event_a, &table, &policy, now).await;
        assert_eq!(second, super::GateDecisionOutcome::UnknownEvent);
        handler_a.await.unwrap();

        // Sub-case B: web approval wins first; subsequent GateStore deny must NOT override it.
        let held_b = match table.admit("agent", test_held_request(b"{\"b\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let hold_b_id = held_b.id.clone();
        state
            .publish_hold_event(
                hold_b_id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_b.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        let handler_b = tokio::spawn(async move {
            match held_b.decision.await.unwrap() {
                crate::hold::Decision::Approved {
                    approver, confirm, ..
                } => {
                    confirm.send(crate::hold::Confirm::Started);
                    approver
                }
                other => panic!("expected web Approved, got {other:?}"),
            }
        });
        let web_res = crate::approval::approve_checked(&table, &policy, &hold_b_id, "owner").await;
        assert_eq!(web_res, crate::hold::ApproveResult::Success);

        let req_b = sign_decision(
            &pair,
            &rng,
            "dec_race_b",
            &hold_b_id,
            sentinel_gate_core::DecisionKind::Deny,
            now,
        );
        store.submit_decision(&req_b, ALICE, now).unwrap();
        let event_b = store.get_event(&hold_b_id, now).unwrap();
        let gate_res = state.apply_gate_event(&event_b, &table, &policy, now).await;
        assert_eq!(
            gate_res,
            super::GateDecisionOutcome::Denied {
                hold_id: hold_b_id.clone(),
                result: crate::hold::DenyResult::AlreadyDecided,
            }
        );
        assert_eq!(handler_b.await.unwrap(), "owner");
        assert_eq!(table.state(&hold_b_id), Some(crate::hold::State::Approved));
    }

    #[tokio::test]
    async fn unknown_and_expired_event_do_not_release_hold() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();

        // Unknown event must not touch any pending hold.
        let held_1 = match table.admit("agent", test_held_request(b"{\"u\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let unknown_event = sentinel_gate_core::GateEvent {
            id: "evt_unknown_999".to_string(),
            cursor: 1,
            caller: "ap-proxy".to_string(),
            target: "example.com".to_string(),
            action: "POST /items".to_string(),
            title: "Approval requested".to_string(),
            payload_ref: "sha256:x".to_string(),
            reason: "policy_hold".to_string(),
            risk: RiskLevel::Orange,
            scan: ScanSummary::default(),
            expiry: format_rfc3339(now + time::Duration::minutes(5)),
            status: sentinel_gate_core::EventStatus::Approved,
            resolved_decision: Some(sentinel_gate_core::DecisionKind::Approve),
            resolved_decision_id: Some("dec_unknown".to_string()),
            resolved_at: Some(format_rfc3339(now)),
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            autopilot_deadline_at: None,
            tier_source: None,
        };
        let res = state
            .apply_gate_event(&unknown_event, &table, &policy, now)
            .await;
        assert_eq!(res, super::GateDecisionOutcome::UnknownEvent);
        assert_eq!(table.state(&held_1.id), Some(crate::hold::State::Pending));

        // Approved event arriving after its expiry must fail closed and leave the hold Pending.
        let held_2 = match table.admit("agent", test_held_request(b"{\"e\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        state
            .publish_hold_event(
                held_2.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_2.digest.clone(),
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        let req = sign_decision(
            &pair,
            &rng,
            "dec_expired_2",
            &held_2.id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        store.submit_decision(&req, ALICE, now).unwrap();
        let resolved_event = store.get_event(&held_2.id, now).unwrap();
        let late_res = state
            .apply_gate_event(
                &resolved_event,
                &table,
                &policy,
                now + time::Duration::seconds(61),
            )
            .await;
        assert_eq!(
            late_res,
            super::GateDecisionOutcome::ExpiredEvent {
                hold_id: held_2.id.clone()
            }
        );
        assert_eq!(table.state(&held_2.id), Some(crate::hold::State::Pending));
        assert!(state.mapped_hold_id(&held_2.id).is_none());

        // Malformed Approved event missing resolved_decision_id must fail closed.
        let held_3 = match table.admit("agent", test_held_request(b"{\"m\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        state.register_hold_mapping("evt_malformed", &held_3.id);
        let malformed_event = sentinel_gate_core::GateEvent {
            id: "evt_malformed".to_string(),
            cursor: 2,
            caller: "ap-proxy".to_string(),
            target: "example.com".to_string(),
            action: "POST /items".to_string(),
            title: "Approval requested".to_string(),
            payload_ref: "sha256:m".to_string(),
            reason: "policy_hold".to_string(),
            risk: RiskLevel::Orange,
            scan: ScanSummary::default(),
            expiry: format_rfc3339(now + time::Duration::minutes(5)),
            status: sentinel_gate_core::EventStatus::Approved,
            resolved_decision: Some(sentinel_gate_core::DecisionKind::Approve),
            resolved_decision_id: None,
            resolved_at: Some(format_rfc3339(now)),
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            autopilot_deadline_at: None,
            tier_source: None,
        };
        let mal_res = state
            .apply_gate_event(&malformed_event, &table, &policy, now)
            .await;
        assert_eq!(
            mal_res,
            super::GateDecisionOutcome::MalformedEvent {
                hold_id: held_3.id.clone()
            }
        );
        assert_eq!(table.state(&held_3.id), Some(crate::hold::State::Pending));
    }

    #[tokio::test]
    async fn b4_apns_routes_via_real_whois_enforce_listener_sharing_gatestore() {
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode,
        };

        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        enroll_alice_with_apns(&store, "sandbox", now);

        // Attach via the exact production helper (wire_from_env) using this single GateStore.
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
        let apns_state = ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
        apns_state.set_publish_identity(Some(ALICE.to_string()));

        // Publish a hold event through PtApp's attached ApnsDaemonState to prove the mounted
        // WhoIs Enforce listener reads and writes the exact same GateStore instance.
        apns_state
            .publish_hold_event(
                "evt_shared_166".to_string(),
                "example.com".to_string(),
                "POST /items".to_string(),
                "sha256:shared".to_string(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();

        // Controllable mock CLI backing a real oab_tailnet_identity::WhoIs instance with zero TTL
        // so each HTTP request executes a real WhoIs lookup + verify_whois_enforce decision.
        let next_whois: Arc<Mutex<Result<String, String>>> =
            Arc::new(Mutex::new(Err("whois unavailable".to_string())));
        let cli_state = Arc::clone(&next_whois);
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| cli_state.lock().unwrap().clone());
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));
        let enforce = super::ApnsWhoIsEnforce::new(
            whois,
            BindingPolicy::new(WhoIsMode::Enforce, true, [ALICE, BOB], [""; 0]),
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        );

        let alice_whois = json!({
            "Node": { "Name": "alice-iphone.tailnet.ts.net.", "StableID": "node-alice" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string();
        let bob_whois = json!({
            "Node": { "Name": "bob-iphone.tailnet.ts.net.", "StableID": "node-bob" },
            "UserProfile": { "LoginName": BOB }
        })
        .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let router = apns_state.router_with_whois_enforce(enforce);
        let limits = super::ApnsListenerLimits {
            max_connections: 16,
            header_read: Duration::from_secs(5),
        };
        let server = tokio::spawn(super::serve_until(listener, router, limits, rx));

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/api/v1/devices/{DEVICE_ID}/apns");
        let new_token = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // 1. Unauthenticated PATCH -> 403 (even with spoofed identity headers).
        *next_whois.lock().unwrap() = Err("whois unavailable".to_string());
        let r = client
            .patch(&url)
            .header("x-forwarded-user", ALICE)
            .header("tailscale-user-login", ALICE)
            .body(json!({"apns_token": TOKEN_A, "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Invalid token PATCH (authenticated as owner Alice) -> 400.
        *next_whois.lock().unwrap() = Ok(alice_whois.clone());
        let r = client
            .patch(&url)
            .body(json!({"apns_token": "not-hex", "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::BAD_REQUEST);

        // 3. Wrong-owner PATCH (authenticated as Bob) -> 403.
        *next_whois.lock().unwrap() = Ok(bob_whois.clone());
        let r = client
            .patch(&url)
            .body(json!({"apns_token": TOKEN_A, "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);

        // 4. Unauthenticated DELETE -> 403.
        *next_whois.lock().unwrap() = Err("whois unavailable".to_string());
        let r = client
            .delete(&url)
            .header("tailscale-user-login", ALICE)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);

        // 5. Wrong-owner DELETE (authenticated as Bob) -> 403.
        *next_whois.lock().unwrap() = Ok(bob_whois);
        let r = client.delete(&url).send().await.unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);

        // Happy-path: verify shared GateStore event visibility + owner PATCH 200 + owner DELETE 200.
        *next_whois.lock().unwrap() = Ok(alice_whois);
        let evt_resp = client
            .get(format!("http://{addr}/api/v1/events/evt_shared_166"))
            .send()
            .await
            .unwrap();
        assert_eq!(evt_resp.status(), reqwest::StatusCode::OK);

        let patch_ok = client
            .patch(&url)
            .body(json!({"apns_token": new_token, "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(patch_ok.status(), reqwest::StatusCode::OK);
        let patch_body = patch_ok.bytes().await.unwrap();
        let updated: Value = serde_json::from_slice(&patch_body).unwrap();
        assert!(updated.get("apns_token").is_none());
        assert_eq!(updated["apns_environment"], "production");
        assert_eq!(
            store.get_device(DEVICE_ID).unwrap().apns_token.as_deref(),
            Some(new_token),
            "PATCH must mutate the shared GateStore instance"
        );

        let delete_ok = client.delete(&url).send().await.unwrap();
        assert_eq!(delete_ok.status(), reqwest::StatusCode::OK);
        let delete_body = delete_ok.bytes().await.unwrap();
        let cleared: Value = serde_json::from_slice(&delete_body).unwrap();
        assert!(cleared["apns_token"].is_null());
        assert!(cleared["apns_environment"].is_null());
        assert!(
            store.get_device(DEVICE_ID).unwrap().apns_token.is_none(),
            "DELETE must clear the token in the shared GateStore instance"
        );

        let _ = tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn b4_whois_enforce_denies_self_identity_and_times_out() {
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode,
        };

        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        enroll_alice_with_apns(&store, "sandbox", now);
        let state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let delay: Arc<Mutex<Duration>> = Arc::new(Mutex::new(Duration::ZERO));
        let next_whois: Arc<Mutex<Result<String, String>>> = Arc::new(Mutex::new(Ok(json!({
            "Node": { "Name": "proxy-self.tailnet.ts.net.", "StableID": "node-self-proxy" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string())));

        let cli_delay = Arc::clone(&delay);
        let cli_state = Arc::clone(&next_whois);
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| {
            let d = *cli_delay.lock().unwrap();
            if !d.is_zero() {
                std::thread::sleep(d);
            }
            cli_state.lock().unwrap().clone()
        });
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));
        let mut enforce = super::ApnsWhoIsEnforce::new(
            whois,
            BindingPolicy::new(WhoIsMode::Enforce, true, [ALICE], [""; 0]),
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        );
        enforce.whois_timeout = Duration::from_millis(80);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let limits = super::ApnsListenerLimits {
            max_connections: 16,
            header_read: Duration::from_secs(5),
        };
        let server = tokio::spawn(super::serve_until(
            listener,
            state.router_with_whois_enforce(enforce),
            limits,
            rx,
        ));

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/api/v1/devices/{DEVICE_ID}/apns");

        // 1. Self-identity lookup -> 403 untrusted_peer (deny_self).
        let r_self_patch = client
            .patch(&url)
            .body(json!({"apns_token": TOKEN_A, "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(r_self_patch.status(), reqwest::StatusCode::FORBIDDEN);
        let self_body: Value =
            serde_json::from_slice(&r_self_patch.bytes().await.unwrap()).unwrap();
        assert_eq!(self_body["error"]["code"], "untrusted_peer");

        let r_self_del = client.delete(&url).send().await.unwrap();
        assert_eq!(r_self_del.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. WhoIs CLI hanging past whois_timeout -> fails closed with 403 untrusted_peer.
        *next_whois.lock().unwrap() = Ok(json!({
            "Node": { "Name": "alice-iphone.tailnet.ts.net.", "StableID": "node-alice" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string());
        *delay.lock().unwrap() = Duration::from_millis(400);
        let started = Instant::now();
        let r_timeout = client
            .patch(&url)
            .body(json!({"apns_token": TOKEN_A, "apns_environment": "production"}).to_string())
            .header("content-type", "application/json")
            .send()
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(r_timeout.status(), reqwest::StatusCode::FORBIDDEN);
        let timeout_body: Value =
            serde_json::from_slice(&r_timeout.bytes().await.unwrap()).unwrap();
        assert_eq!(timeout_body["error"]["code"], "untrusted_peer");
        assert!(
            elapsed < Duration::from_millis(350),
            "WhoIs timeout did not cut off hanging lookup promptly: {elapsed:?}"
        );

        let _ = tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn apns_listener_enforces_connection_cap_and_header_read_timeout() {
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        enroll_alice_with_apns(&store, "sandbox", now);
        let state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let alice_whois = json!({
            "Node": { "Name": "alice-iphone.tailnet.ts.net.", "StableID": "node-alice" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string();
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| Ok(alice_whois.clone()));
        let whois = Arc::new(WhoIs::with_config(cli, WhoIsConfig::default()));
        let enforce = super::ApnsWhoIsEnforce::new(
            whois,
            BindingPolicy::new(WhoIsMode::Enforce, true, [ALICE], [""; 0]),
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let limits = super::ApnsListenerLimits {
            max_connections: 1,
            header_read: Duration::from_millis(200),
        };
        let server = tokio::spawn(super::serve_until(
            listener,
            state.router_with_whois_enforce(enforce),
            limits,
            rx,
        ));

        // 1. Open connection #1 holding partial HTTP headers (consumes the sole permit).
        let mut slow_conn = TcpStream::connect(addr).await.unwrap();
        slow_conn
            .write_all(
                b"GET /api/v1/events HTTP/1.1
Host: x
",
            )
            .await
            .unwrap();
        // Give the accept loop a moment to register slow_conn's permit.
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 2. Connection #2 arrives while cap is reached -> closed immediately.
        let mut excess_conn = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let excess_read =
            tokio::time::timeout(Duration::from_millis(200), excess_conn.read(&mut buf))
                .await
                .expect("excess connection must be closed immediately");
        assert!(
            matches!(excess_read, Ok(0) | Err(_)),
            "expected immediate EOF/reset on capped connection, got {excess_read:?}"
        );

        // 3. Partial-header connection #1 is closed by header_read timeout.
        let slow_read = tokio::time::timeout(Duration::from_secs(1), slow_conn.read(&mut buf))
            .await
            .expect("partial-header connection must close within header_read timeout");
        assert!(
            matches!(slow_read, Ok(0) | Err(_)),
            "expected EOF/reset on timed-out partial-header connection, got {slow_read:?}"
        );

        // 4. After slot release, a normal authenticated request succeeds with 200.
        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/api/v1/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let _ = tx.send(true);
        server.await.unwrap();
    }

    #[test]
    fn apns_listen_env_disabled_when_unset_and_parses_when_set() {
        assert_eq!(super::ApnsListenEnv::parse(None, None, None).unwrap(), None);
        assert_eq!(
            super::ApnsListenEnv::parse(Some("   "), Some("alice@example.ts.net"), None).unwrap(),
            None
        );

        let parsed = super::ApnsListenEnv::parse(
            Some("100.64.0.10:8444"),
            Some("alice@example.ts.net, bob@example.ts.net"),
            Some("tag:ios"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed.listen, "100.64.0.10:8444".parse().unwrap());
        assert_eq!(
            parsed.require_users,
            vec!["alice@example.ts.net", "bob@example.ts.net"]
        );
        assert_eq!(parsed.require_tags, vec!["tag:ios"]);

        assert!(super::ApnsListenEnv::parse(Some("not-a-sockaddr"), None, None).is_err());
    }

    #[tokio::test]
    async fn decision_bridge_catches_up_after_lagged_burst() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();
        let held = match table.admit("agent", test_held_request(b"{\"lag\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };

        let event_id = "evt_lagged_target";
        state
            .publish_hold_event_mapped(
                event_id.to_string(),
                held.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();

        let bridge = state.spawn_decision_bridge(Arc::clone(&table), policy);
        // The bridge subscribes after publish so it never receives that Pending
        // broadcast; `last_cursor = 1` is written during lag replay. Yield once
        // so the bridge polls and suspends on `rx.recv().await` before the burst.
        tokio::task::yield_now().await;

        let audit_buf = SharedBuf::default();
        let audit = crate::audit_sink::AuditSink::new(Box::new(audit_buf.clone()));
        let hold_id = held.id.clone();
        let hold_digest = held.digest.clone();
        let handler = tokio::spawn(async move {
            match held.decision.await.expect("decision channel closed") {
                crate::hold::Decision::Approved {
                    approver, confirm, ..
                } => {
                    confirm.send(crate::hold::Confirm::Started);
                    audit.write_hold(&ap_core::audit::HoldRec {
                        request_id: hold_id,
                        identity: "agent".into(),
                        route: Some("api".into()),
                        method: "POST".into(),
                        path: "/items".into(),
                        digest: Some(hold_digest),
                        transition: "approved",
                        approver: Some(approver.clone()),
                        code: None,
                        status: None,
                        duration_ms: 0,
                        auth_present: false,
                        upstream: None,
                        policy_generation: Some(1),
                        peer: None,
                    });
                    approver
                }
                other => panic!("expected Approved, got {other:?}"),
            }
        });

        // Submit the decision AND overflow the broadcast buffer without yielding so the
        // bridge deterministically hits `RecvError::Lagged` and must catch up from
        // `GateStore` on cursor 1 (mutated in place by `submit_decision`).
        let req = sign_decision(
            &pair,
            &rng,
            "dec_lagged_1",
            event_id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        let outcome = store.submit_decision(&req, ALICE, now).unwrap();
        assert_eq!(outcome.status, sentinel_gate_core::EventStatus::Approved);

        for i in 0..(sentinel_gate_core::BROADCAST_CAPACITY + 32) {
            store
                .publish_event(make_event(&format!("evt_lag_burst_{i}"), now), now)
                .unwrap();
        }

        let approver = tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("lagged decision should be caught up and release hold")
            .unwrap();
        assert_eq!(approver, super::GATE_APPROVER);
        assert!(
            state.lagged_skipped_total() > 0,
            "expected RecvError::Lagged to fire during burst"
        );
        assert_eq!(table.state(&held.id), Some(crate::hold::State::Approved));
        assert!(state.mapped_hold_id(event_id).is_none());

        let audit_text = String::from_utf8(audit_buf.0.lock().unwrap().clone()).unwrap();
        let matching_record = audit_text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("audit line must be valid JSON"))
            .any(|rec| {
                rec.get("transition").and_then(Value::as_str) == Some("approved")
                    && rec.get("approver").and_then(Value::as_str) == Some(super::GATE_APPROVER)
                    && rec.get("request_id").and_then(Value::as_str) == Some(held.id.as_str())
            });
        assert!(
            matching_record,
            "expected a single audit JSONL record with transition=approved, approver={}, request_id={}; got:\n{audit_text}",
            super::GATE_APPROVER,
            held.id
        );
        assert!(store.audit_log().iter().any(|r| r.kind == "decision"
            && r.event_id.as_deref() == Some(event_id)
            && r.decision_id.as_deref() == Some("dec_lagged_1")
            && r.outcome == "approve"));

        bridge.abort();
    }

    #[tokio::test]
    async fn publish_hold_event_rolls_back_mapping_on_error() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        // Existing valid publish registers its mapping.
        state
            .publish_hold_event_mapped(
                "evt_dup_keep".to_string(),
                "hold_orig".to_string(),
                "example.com".to_string(),
                "POST /items".to_string(),
                "sha256:orig".to_string(),
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        assert_eq!(
            state.mapped_hold_id("evt_dup_keep").as_deref(),
            Some("hold_orig")
        );

        // Duplicate publish fails; existing mapping must remain intact.
        let dup_err = state.publish_hold_event_mapped(
            "evt_dup_keep".to_string(),
            "hold_new".to_string(),
            "example.com".to_string(),
            "POST /items".to_string(),
            "sha256:new".to_string(),
            Duration::from_secs(60),
            now,
        );
        assert!(dup_err.is_err());
        assert_eq!(
            state.mapped_hold_id("evt_dup_keep").as_deref(),
            Some("hold_orig")
        );

        // Publish failing validation (empty event_id) leaves no dangling mapping.
        let bad_err = state.publish_hold_event_mapped(
            String::new(),
            "hold_bad".to_string(),
            "example.com".to_string(),
            "POST /items".to_string(),
            "sha256:bad".to_string(),
            Duration::from_secs(60),
            now,
        );
        assert!(bad_err.is_err());
        assert!(state.mapped_hold_id("").is_none());
    }

    #[tokio::test]
    async fn decision_bridge_lagged_replay_uses_apply_time_expiry() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let held_1 = match table.admit("agent", test_held_request(b"{\"r\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let held_2 = match table.admit("agent", test_held_request(b"{\"r\":2}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };

        let event_1 = "evt_replay_1";
        let event_2 = "evt_replay_2";
        let evt_2_ttl = Duration::from_millis(400);
        let evt_2_expiry = now + time::Duration::try_from(evt_2_ttl).unwrap();

        state
            .publish_hold_event_mapped(
                event_1.to_string(),
                held_1.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_1.digest.clone(),
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        state
            .publish_hold_event_mapped(
                event_2.to_string(),
                held_2.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_2.digest.clone(),
                evt_2_ttl,
                now,
            )
            .unwrap();

        // Delay the first policy check until after `event_2`'s expiry has passed so
        // `event_2` is unexpired at lag-scan time but expired at its own apply time.
        let base_cfg = ap_core::config::load(test_hold_policy_text()).unwrap();
        let base_snap = Arc::new(ap_core::policy::Snapshot::from_config(&base_cfg));
        let delayed_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let policy: crate::approval::PolicySource = {
            let snap = Arc::clone(&base_snap);
            let delayed_once = Arc::clone(&delayed_once);
            Arc::new(move || {
                if !delayed_once.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    while OffsetDateTime::now_utc() <= evt_2_expiry {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Some(Arc::clone(&snap))
            })
        };

        let bridge = state.spawn_decision_bridge(Arc::clone(&table), policy);
        tokio::task::yield_now().await;

        let req_1 = sign_decision(
            &pair,
            &rng,
            "dec_replay_1",
            event_1,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        let req_2 = sign_decision(
            &pair,
            &rng,
            "dec_replay_2",
            event_2,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        assert_eq!(
            store.submit_decision(&req_1, ALICE, now).unwrap().status,
            sentinel_gate_core::EventStatus::Approved
        );
        assert_eq!(
            store.submit_decision(&req_2, ALICE, now).unwrap().status,
            sentinel_gate_core::EventStatus::Approved
        );

        for i in 0..(sentinel_gate_core::BROADCAST_CAPACITY + 32) {
            store
                .publish_event(make_event(&format!("evt_replay_burst_{i}"), now), now)
                .unwrap();
        }

        let decision_1 = tokio::time::timeout(Duration::from_secs(3), held_1.decision)
            .await
            .expect("first replayed event should release hold_1")
            .expect("decision channel closed");
        match decision_1 {
            crate::hold::Decision::Approved {
                approver, confirm, ..
            } => {
                assert_eq!(approver, super::GATE_APPROVER);
                // Acknowledge so `approve_if` does not block for the 2s confirm timeout
                // before the bridge moves on to replay `event_2`.
                confirm.send(crate::hold::Confirm::Started);
            }
            other => panic!(
                "expected Approved by {}, got {other:?}",
                super::GATE_APPROVER
            ),
        }
        assert!(
            state.lagged_skipped_total() > 0,
            "expected RecvError::Lagged to fire during replay test"
        );

        // Wait until the bridge finishes applying `event_2` (consuming its hold_map entry).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while state.mapped_hold_id(event_2).is_some() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(state.mapped_hold_id(event_1).is_none());
        assert!(state.mapped_hold_id(event_2).is_none());
        assert_eq!(table.state(&held_1.id), Some(crate::hold::State::Approved));
        assert_eq!(
            table.state(&held_2.id),
            Some(crate::hold::State::Pending),
            "event_2 crossed expiry while event_1 was applying and must fail closed"
        );

        bridge.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_oneshot_claim_web_vs_gate_stress() {
        const ROUNDS: usize = 50;

        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);

        let table = test_hold_table();
        let policy = allow_policy_source();
        let audit_buf = SharedBuf::default();
        let audit = Arc::new(crate::audit_sink::AuditSink::new(Box::new(
            audit_buf.clone(),
        )));

        let mut web_wins = 0usize;
        let mut gate_approve_wins = 0usize;
        let mut gate_deny_wins = 0usize;

        for round in 0..ROUNDS {
            let decision_kind = if round % 2 == 0 {
                sentinel_gate_core::DecisionKind::Approve
            } else {
                sentinel_gate_core::DecisionKind::Deny
            };
            let identity = "agent".to_string();
            let held =
                match table.admit(&identity, test_held_request(b"{\"race\":1}"), |_, _| Ok(())) {
                    crate::hold::Admission::Held(h) => h,
                    crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
                };
            let hold_id = held.id.clone();
            let hold_digest = held.digest.clone();
            let audit_for_handler = Arc::clone(&audit);
            let id_for_handler = identity.clone();
            let hold_id_for_handler = hold_id.clone();

            state
                .publish_hold_event(
                    hold_id.clone(),
                    "example.com".to_string(),
                    "POST /items".to_string(),
                    hold_digest.clone(),
                    Duration::from_secs(600),
                    now,
                )
                .unwrap();

            let req = sign_decision(
                &pair,
                &rng,
                &format!("dec_stress_{round}"),
                &hold_id,
                decision_kind,
                now,
            );
            store.submit_decision(&req, ALICE, now).unwrap();
            let event = store.get_event(&hold_id, now).unwrap();

            let handler = tokio::spawn(async move {
                match held.decision.await.expect("decision channel closed") {
                    crate::hold::Decision::Approved {
                        approver, confirm, ..
                    } => {
                        confirm.send(crate::hold::Confirm::Started);
                        audit_for_handler.write_hold(&ap_core::audit::HoldRec {
                            request_id: hold_id_for_handler,
                            identity: id_for_handler,
                            route: Some("api".into()),
                            method: "POST".into(),
                            path: "/items".into(),
                            digest: Some(hold_digest),
                            transition: "approved",
                            approver: Some(approver.clone()),
                            code: None,
                            status: Some(200),
                            duration_ms: 0,
                            auth_present: false,
                            upstream: None,
                            policy_generation: Some(1),
                            peer: None,
                        });
                        ("approved", approver)
                    }
                    crate::hold::Decision::Denied { approver } => {
                        audit_for_handler.write_hold(&ap_core::audit::HoldRec {
                            request_id: hold_id_for_handler,
                            identity: id_for_handler,
                            route: Some("api".into()),
                            method: "POST".into(),
                            path: "/items".into(),
                            digest: Some(hold_digest),
                            transition: "denied",
                            approver: Some(approver.clone()),
                            code: Some("human_denied".into()),
                            status: Some(423),
                            duration_ms: 0,
                            auth_present: false,
                            upstream: None,
                            policy_generation: Some(1),
                            peer: None,
                        });
                        ("denied", approver)
                    }
                    other => panic!("unexpected decision: {other:?}"),
                }
            });

            let barrier = Arc::new(tokio::sync::Barrier::new(3));

            let b1 = Arc::clone(&barrier);
            let t1 = Arc::clone(&table);
            let p1 = policy.clone();
            let h1 = hold_id.clone();
            let web_task = tokio::spawn(async move {
                b1.wait().await;
                crate::approval::approve_checked(&t1, &p1, &h1, "owner").await
            });

            let b2 = Arc::clone(&barrier);
            let s2 = state.clone();
            let e2 = event.clone();
            let t2 = Arc::clone(&table);
            let p2 = policy.clone();
            let gate_task_1 = tokio::spawn(async move {
                b2.wait().await;
                s2.apply_gate_event(&e2, &t2, &p2, now).await
            });

            let b3 = Arc::clone(&barrier);
            let s3 = state.clone();
            let e3 = event.clone();
            let t3 = Arc::clone(&table);
            let p3 = policy.clone();
            let gate_task_2 = tokio::spawn(async move {
                b3.wait().await;
                s3.apply_gate_event(&e3, &t3, &p3, now).await
            });

            let (web_res, gate_res_1, gate_res_2) =
                tokio::join!(web_task, gate_task_1, gate_task_2);
            let web_res = web_res.expect("web task panicked");
            let gate_res_1 = gate_res_1.expect("gate task 1 panicked");
            let gate_res_2 = gate_res_2.expect("gate task 2 panicked");

            let web_won = web_res == crate::hold::ApproveResult::Success;
            let gate_outcomes = [gate_res_1, gate_res_2];

            // Atomic HoldMap::take guarantees exactly one gate task claims the mapping and the
            // duplicate task observes UnknownEvent.
            let unknown_count = gate_outcomes
                .iter()
                .filter(|o| **o == super::GateDecisionOutcome::UnknownEvent)
                .count();
            assert_eq!(
                unknown_count, 1,
                "round {round}: expected exactly 1 UnknownEvent from duplicate gate tasks, got {gate_outcomes:?}"
            );

            let gate_approve_win_count = gate_outcomes
                .iter()
                .filter(|o| {
                    matches!(
                        o,
                        super::GateDecisionOutcome::Approved {
                            result: crate::hold::ApproveResult::Success,
                            ..
                        }
                    )
                })
                .count();
            let gate_deny_win_count = gate_outcomes
                .iter()
                .filter(|o| {
                    matches!(
                        o,
                        super::GateDecisionOutcome::Denied {
                            result: crate::hold::DenyResult::Denied,
                            ..
                        }
                    )
                })
                .count();

            let winners = usize::from(web_won) + gate_approve_win_count + gate_deny_win_count;
            assert_eq!(
                winners, 1,
                "round {round}: expected exactly 1 winner, got web={web_res:?} gate={gate_outcomes:?}"
            );

            let claimed_gate_outcome = gate_outcomes
                .iter()
                .find(|o| **o != super::GateDecisionOutcome::UnknownEvent)
                .expect("expected 1 claimed gate outcome");

            let (transition, approver) = tokio::time::timeout(Duration::from_secs(2), handler)
                .await
                .expect("handler timed out")
                .expect("handler panicked");

            if web_won {
                web_wins += 1;
                let expected_loser = match decision_kind {
                    sentinel_gate_core::DecisionKind::Approve => {
                        super::GateDecisionOutcome::Approved {
                            hold_id: hold_id.clone(),
                            result: crate::hold::ApproveResult::AlreadyDecided,
                        }
                    }
                    sentinel_gate_core::DecisionKind::Deny => super::GateDecisionOutcome::Denied {
                        hold_id: hold_id.clone(),
                        result: crate::hold::DenyResult::AlreadyDecided,
                    },
                };
                assert_eq!(
                    claimed_gate_outcome, &expected_loser,
                    "round {round}: expected losing gate task to observe AlreadyDecided"
                );
                assert_eq!((transition, approver.as_str()), ("approved", "owner"));
                assert_eq!(table.state(&hold_id), Some(crate::hold::State::Approved));
            } else if gate_approve_win_count == 1 {
                gate_approve_wins += 1;
                assert_eq!(
                    web_res,
                    crate::hold::ApproveResult::AlreadyDecided,
                    "round {round}: expected losing web approval to observe AlreadyDecided"
                );
                assert_eq!(
                    (transition, approver.as_str()),
                    ("approved", super::GATE_APPROVER)
                );
                assert_eq!(table.state(&hold_id), Some(crate::hold::State::Approved));
            } else if gate_deny_win_count == 1 {
                gate_deny_wins += 1;
                assert_eq!(
                    web_res,
                    crate::hold::ApproveResult::AlreadyDecided,
                    "round {round}: expected losing web approval to observe AlreadyDecided"
                );
                assert_eq!(
                    (transition, approver.as_str()),
                    ("denied", super::GATE_APPROVER)
                );
                assert_eq!(table.state(&hold_id), Some(crate::hold::State::Denied));
            }

            assert!(state.mapped_hold_id(&hold_id).is_none());
        }

        assert_eq!(web_wins + gate_approve_wins + gate_deny_wins, ROUNDS);

        let audit_text = String::from_utf8(audit_buf.0.lock().unwrap().clone()).unwrap();
        let audit_lines: Vec<&str> = audit_text.lines().collect();
        assert_eq!(audit_lines.len(), ROUNDS);

        let approved_audit = audit_lines
            .iter()
            .filter(|line| line.contains(r#""transition":"approved""#))
            .count();
        let denied_audit = audit_lines
            .iter()
            .filter(|line| line.contains(r#""transition":"denied""#))
            .count();
        assert_eq!(approved_audit, web_wins + gate_approve_wins);
        assert_eq!(denied_audit, gate_deny_wins);

        let store_decision_audit = store
            .audit_log()
            .into_iter()
            .filter(|r| r.kind == "decision")
            .count();
        assert_eq!(store_decision_audit, ROUNDS);
    }

    #[tokio::test]
    async fn apns_listener_tracks_live_policy_reload_revocation() {
        use oab_tailnet_identity::{CliFn, SelfIdentity, WhoIs, WhoIsConfig};
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sentinel-apns-reload-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.toml");

        let make_policy = |enabled: bool, users_toml: &str| {
            format!(
                r#"version = 1
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = {enabled}
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = {users_toml}
require_tags = []
[[identity]]
name = "muse-pilot"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#
            )
        };

        let initial_text = make_policy(true, r#"["alice@example.ts.net", "bob@example.ts.net"]"#);
        std::fs::write(&policy_path, &initial_text).unwrap();
        let cfg = ap_core::config::load(&initial_text).unwrap();
        let app = crate::passthrough::PtApp::new(
            policy_path.clone(),
            cfg,
            &initial_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );
        let policy_source = app.direct_bind_policy_source();

        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let apns_state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let alice_whois = json!({
            "Node": { "Name": "alice-iphone.tailnet.ts.net.", "StableID": "node-alice" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string();
        let bob_whois = json!({
            "Node": { "Name": "bob-iphone.tailnet.ts.net.", "StableID": "node-bob" },
            "UserProfile": { "LoginName": BOB }
        })
        .to_string();

        let next_whois: Arc<Mutex<Result<String, String>>> =
            Arc::new(Mutex::new(Ok(bob_whois.clone())));
        let cli_state = Arc::clone(&next_whois);
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| cli_state.lock().unwrap().clone());
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));
        let enforce = super::ApnsWhoIsEnforce::with_policy_source(
            whois,
            policy_source,
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let limits = super::ApnsListenerLimits {
            max_connections: 16,
            header_read: Duration::from_secs(5),
        };
        let server = tokio::spawn(super::serve_until(
            listener,
            apns_state.router_with_whois_enforce(enforce),
            limits,
            rx,
        ));
        let client = reqwest::Client::new();
        let url = format!("http://{addr}/api/v1/pairing/options");

        // 1. Bob is in initial [direct_bind] allowlist -> 200 OK.
        let resp = client.post(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // 2. Reload policy removing Bob WITHOUT restarting the listener.
        let revoked_text = make_policy(true, r#"["alice@example.ts.net"]"#);
        std::fs::write(&policy_path, &revoked_text).unwrap();

        // 3. Very next request from Bob -> 403 untrusted_peer.
        let resp = client.post(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "untrusted_peer");

        // 4. Alice is still allowed -> 200 OK.
        *next_whois.lock().unwrap() = Ok(alice_whois);
        let resp = client.post(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        // 5. Clear allowlist (enabled = true, empty users & tags) -> Carol (never allowed) gets
        // 403 untrusted_peer immediately (fails closed instead of no-binding).
        let empty_text = make_policy(true, "[]");
        std::fs::write(&policy_path, &empty_text).unwrap();
        let carol_whois = json!({
            "Node": { "Name": "carol-iphone.tailnet.ts.net.", "StableID": "node-carol" },
            "UserProfile": { "LoginName": "carol@example.ts.net" }
        })
        .to_string();
        *next_whois.lock().unwrap() = Ok(carol_whois);
        let resp = client.post(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "untrusted_peer");

        // 6. Disable [direct_bind] -> Alice gets 403 untrusted_peer immediately.
        *next_whois.lock().unwrap() = Ok(json!({
            "Node": { "Name": "alice-iphone.tailnet.ts.net.", "StableID": "node-alice" },
            "UserProfile": { "LoginName": ALICE }
        })
        .to_string());
        let disabled_text = make_policy(false, r#"["alice@example.ts.net"]"#);
        std::fs::write(&policy_path, &disabled_text).unwrap();
        let resp = client.post(&url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(body["error"]["code"], "untrusted_peer");

        let _ = tx.send(true);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gate_decision_log_includes_owner_presence_verified() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);
        let table = test_hold_table();
        let policy = allow_policy_source();

        // 1. Approved branch with owner_presence_verified = true
        let held_true = match table.admit("agent", test_held_request(b"{\"ok\":1}"), |_, _| Ok(()))
        {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let event_true_id = "evt_presence_true";
        state
            .publish_hold_event_mapped(
                event_true_id.to_string(),
                held_true.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_true.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        let mut req_true = sign_decision(
            &pair,
            &rng,
            "dec_presence_true",
            event_true_id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        req_true.owner_presence_verified = true;
        store.submit_decision(&req_true, ALICE, now).unwrap();
        let responder = tokio::spawn(async move {
            if let Ok(crate::hold::Decision::Approved { confirm, .. }) = held_true.decision.await {
                confirm.send(crate::hold::Confirm::Started);
            }
        });
        let resolved_true = store.get_event(event_true_id, now).unwrap();
        let mut logs_true = Vec::new();
        let outcome_true = state
            .apply_gate_event_with_sink(&resolved_true, &table, &policy, now, |line| {
                logs_true.push(line.to_string());
            })
            .await;
        responder.await.unwrap();
        assert!(matches!(
            outcome_true,
            super::GateDecisionOutcome::Approved {
                result: crate::hold::ApproveResult::Success,
                ..
            }
        ));
        assert_eq!(
            logs_true,
            vec![format!(
                "auth-proxy: gate decision event_id={event_true_id} hold_id={} decision_id=dec_presence_true outcome=success owner_presence_verified=true",
                held_true.id
            )]
        );

        // 2. Denied branch with owner_presence_verified = false
        let held_false = match table.admit("agent", test_held_request(b"{\"ok\":2}"), |_, _| Ok(()))
        {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let event_false_id = "evt_presence_false";
        state
            .publish_hold_event_mapped(
                event_false_id.to_string(),
                held_false.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_false.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        let mut req_false = sign_decision(
            &pair,
            &rng,
            "dec_presence_false",
            event_false_id,
            sentinel_gate_core::DecisionKind::Deny,
            now,
        );
        req_false.owner_presence_verified = false;
        store.submit_decision(&req_false, ALICE, now).unwrap();
        let resolved_false = store.get_event(event_false_id, now).unwrap();
        let mut logs_false = Vec::new();
        let outcome_false = state
            .apply_gate_event_with_sink(&resolved_false, &table, &policy, now, |line| {
                logs_false.push(line.to_string());
            })
            .await;
        assert!(matches!(
            outcome_false,
            super::GateDecisionOutcome::Denied {
                result: crate::hold::DenyResult::Denied,
                ..
            }
        ));
        assert_eq!(
            logs_false,
            vec![format!(
                "auth-proxy: gate decision event_id={event_false_id} hold_id={} decision_id=dec_presence_false outcome=denied owner_presence_verified=false",
                held_false.id
            )]
        );

        // 3. Missing/evicted decision record through apply_gate_event_with_sink -> unknown
        let held_missing =
            match table.admit("agent", test_held_request(b"{\"ok\":3}"), |_, _| Ok(())) {
                crate::hold::Admission::Held(h) => h,
                crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
            };
        let event_missing_id = "evt_presence_missing";
        let (published_missing, _) = state
            .publish_hold_event_mapped(
                event_missing_id.to_string(),
                held_missing.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_missing.digest.clone(),
                Duration::from_secs(600),
                now,
            )
            .unwrap();
        let mut missing_event = published_missing.event;
        missing_event.status = sentinel_gate_core::EventStatus::Denied;
        missing_event.resolved_decision = Some(sentinel_gate_core::DecisionKind::Deny);
        missing_event.resolved_decision_id = Some("dec_missing".to_string());
        missing_event.resolved_at = Some(format_rfc3339(now));
        let mut logs_missing = Vec::new();
        let outcome_missing = state
            .apply_gate_event_with_sink(&missing_event, &table, &policy, now, |line| {
                logs_missing.push(line.to_string());
            })
            .await;
        assert!(matches!(
            outcome_missing,
            super::GateDecisionOutcome::Denied {
                result: crate::hold::DenyResult::Denied,
                ..
            }
        ));
        assert_eq!(
            logs_missing,
            vec![format!(
                "auth-proxy: gate decision event_id={event_missing_id} hold_id={} decision_id=dec_missing outcome=denied owner_presence_verified=unknown",
                held_missing.id
            )]
        );
    }

    #[test]
    fn merge_actions_elevate_risk_to_red_and_preserve_non_merges() {
        // REST PR merge (exact, case-insensitive, query string ignored)
        assert!(super::is_merge_action(
            "PUT",
            "/repos/org/repo/pulls/42/merge",
            None
        ));
        assert!(super::is_merge_action(
            "put",
            "/Repos/Org/Repo/Pulls/42/Merge?method=squash#frag",
            None
        ));
        assert_eq!(
            super::hold_risk_level(
                RiskLevel::Orange,
                "PUT",
                "/repos/org/repo/pulls/42/merge",
                None
            ),
            RiskLevel::Red
        );
        // Never lowers an already-red base risk
        assert_eq!(
            super::hold_risk_level(RiskLevel::Red, "DELETE", "/repos/org/repo/issues/7", None),
            RiskLevel::Red
        );

        // REST branch merge
        assert!(super::is_merge_action(
            "POST",
            "/repos/org/repo/merges",
            Some(br#"{"base":"main","head":"feat"}"#)
        ));
        assert!(super::is_merge_action(
            "POST",
            "/REPOS/org/repo/MERGES?dry=1",
            None
        ));
        assert_eq!(
            super::hold_risk_level(RiskLevel::Orange, "POST", "/repos/org/repo/merges", None),
            RiskLevel::Red
        );

        // GraphQL mergePullRequest mutation (direct & aliased, case-insensitive /graphql)
        let gql_merge = br#"{"query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#;
        let gql_aliased = br#"{"operationName":"GetViewer","query":"mutation GetViewer { harmless: mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#;
        assert!(super::is_merge_action("POST", "/graphql", Some(gql_merge)));
        assert!(super::is_merge_action(
            "POST",
            "/GraphQL?x=1",
            Some(gql_aliased)
        ));
        assert_eq!(
            super::hold_risk_level(RiskLevel::Orange, "POST", "/graphql", Some(gql_merge)),
            RiskLevel::Red
        );

        // Non-merge actions stay unchanged (Orange)
        let gql_query = br#"{"query":"query { search(query: \"mergePullRequest\", type: ISSUE, first: 1) { issueCount } }"}"#;
        let gql_other_mut = br#"{"query":"mutation { addComment(input: {subjectId: \"I_1\", body: \"hi\"}) { clientMutationId } }"}"#;
        for (method, path, body) in [
            ("DELETE", "/repos/org/repo/issues/7", None),
            (
                "POST",
                "/repos/org/repo/issues",
                Some(br#"{"title":"hi"}"#.as_slice()),
            ),
            (
                "PATCH",
                "/repos/org/repo/pulls/1",
                Some(br#"{"title":"t"}"#.as_slice()),
            ),
            ("POST", "/repos/org/repo/pulls/42/merge", None),
            ("PUT", "/repos/org/repo/pulls/abc/merge", None),
            ("POST", "/graphql", Some(gql_query.as_slice())),
            ("POST", "/graphql", Some(gql_other_mut.as_slice())),
        ] {
            assert!(
                !super::is_merge_action(method, path, body),
                "{method} {path} must not be merge"
            );
            assert_eq!(
                super::hold_risk_level(RiskLevel::Orange, method, path, body),
                RiskLevel::Orange,
                "{method} {path} must stay Orange"
            );
        }

        // F1: canonicalized matrix params, percent-encoded `;`, trailing slashes, ambiguous encoding
        for (method, path, body) in [
            ("PUT", "/repos/org/repo/pulls/1/merge;x=1", None),
            ("PUT", "/repos/org/repo/pulls/1/merge;x=1/", None),
            ("PUT", "/repos/org/repo/pulls/1/merge%3Bx=1", None),
            ("PUT", "/repos/org/repo/pulls/1/merge%3bx=1/", None),
            ("POST", "/repos/org/repo/merges;x=1/", None),
            ("POST", "/repos/org/repo/merges%3Bx=1", None),
            ("POST", "/repos/org/repo/merges%3bx=1/", None),
            ("POST", "/graphql;v=1", Some(gql_merge.as_slice())),
            ("POST", "/graphql%3Bv=1", Some(gql_merge.as_slice())),
            ("POST", "/graphql%3bv=1/", Some(gql_merge.as_slice())),
            // Ambiguous %u encoding -> fail closed
            ("PUT", "/repos/org/repo/pulls/1/merge%u003bfoo", None),
        ] {
            assert!(
                super::is_merge_action(method, path, body),
                "{method} {path} must elevate to Red"
            );
            assert_eq!(
                super::hold_risk_level(RiskLevel::Orange, method, path, body),
                RiskLevel::Red,
                "{method} {path} must be Red"
            );
        }

        // F2: duplicate "query" keys in GraphQL body -> fail closed (both orders)
        let dup_non_merge_then_merge = br#"{"query":"query { viewer { login } }","query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#;
        let dup_merge_then_non_merge = br#"{"query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }","query":"query { viewer { login } }"}"#;
        for (label, body) in [
            ("non_merge_then_merge", dup_non_merge_then_merge.as_slice()),
            ("merge_then_non_merge", dup_merge_then_non_merge.as_slice()),
        ] {
            assert!(
                super::is_merge_action("POST", "/graphql", Some(body)),
                "duplicate query ({label}) must elevate to Red"
            );
            assert_eq!(
                super::hold_risk_level(RiskLevel::Orange, "POST", "/graphql", Some(body)),
                RiskLevel::Red,
                "duplicate query ({label}) must be Red"
            );
        }
    }

    #[test]
    fn parse_device_store_path_trims_and_ignores_empty() {
        assert_eq!(super::parse_device_store_path(None), None);
        assert_eq!(super::parse_device_store_path(Some("")), None);
        assert_eq!(super::parse_device_store_path(Some("   \t  ")), None);
        assert_eq!(
            super::parse_device_store_path(Some("  /var/lib/sentinel/devices.json  ")),
            Some(std::path::PathBuf::from("/var/lib/sentinel/devices.json"))
        );
    }

    #[test]
    fn autopilot_set_mode_reverts_fail_closed_when_audit_write_fails() {
        use sentinel_gate_core::AutopilotControl;
        use std::io;

        struct FailingWriter;
        impl io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("injected audit write failure"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("injected audit flush failure"))
            }
        }

        let text = "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[autopilot]\nmax_tier = \"off\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\ndecision = \"hold\"\nmethods = [\"POST\"]\npath_patterns = [\"/api/v10/channels/*/messages\"]\nautopilot_tiers = [\"green\"]\n";
        let cfg = ap_core::config::load(text).expect("valid policy");
        let path = std::env::temp_dir().join(format!(
            "ap-autopilot-audit-fail-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, text).expect("write policy");

        let app = crate::passthrough::PtApp::build(
            path.clone(),
            cfg,
            text,
            crate::audit_sink::AuditSink::new(Box::new(FailingWriter)),
            reqwest::Client::new(),
            reqwest::Client::new(),
            crate::hold::Limits {
                max_total: 16,
                max_per_identity: 8,
                hold: Duration::from_secs(60),
                cooldown: Duration::from_secs(60),
            },
        );

        let ctrl = super::PtAppAutopilotControl {
            app: Arc::downgrade(&app),
        };
        let err = ctrl
            .set_mode(
                sentinel_gate_core::AutopilotMode::Green,
                "owner@example.com",
                "dev-1",
                "chg-fault-1",
                "2026-12-27T00:00:00Z",
                true,
            )
            .expect_err("audit failure must reject mode switch");
        assert_eq!(err.code, "service_unavailable");

        // Fail-closed: live policy MUST have reverted to Off.
        let status = ctrl.status().expect("status");
        assert_eq!(status.mode, sentinel_gate_core::AutopilotMode::Off);
        assert_eq!(status.disk_mode, sentinel_gate_core::AutopilotMode::Off);
        assert!(!status.overridden);
        assert!(app.audit.failures() >= 1);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn whois_enforce_middleware_emits_secret_free_audit_records_on_rejections() {
        use axum::body::Body;
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode,
        };
        use tower::ServiceExt;

        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let apns_state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let lines_sink = Arc::clone(&lines);
        let audit_sink: super::ApnsEnforceAuditSink =
            Arc::new(move |line: &str| lines_sink.lock().unwrap().push(line.to_string()));

        let bob_whois = json!({
            "Node": { "Name": "bob-iphone.tailnet.ts.net.", "StableID": "node-bob" },
            "UserProfile": { "LoginName": BOB }
        })
        .to_string();
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| Ok(bob_whois.clone()));
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));
        let self_id = Some(SelfIdentity {
            ips: vec!["100.64.0.99".parse().unwrap()],
            node_id: Some("node-self-proxy".to_string()),
        });

        // 1. Missing ConnectInfo -> missing_peer_addr, query string secret never logged.
        let enforce = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            self_id.clone(),
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/pairing/options?token=SECRET_TOKEN_123")
            .header("x-apns-token", "SECRET_HEADER_456")
            .body(Body::empty())
            .unwrap();
        let resp = apns_state
            .router_with_whois_enforce(enforce)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        // 2. Distinguishable PolicyUnavailableReason values emit distinct reason strings
        //    and keep client response generic.
        for reason in [
            super::PolicyUnavailableReason::PolicyLoadFailed,
            super::PolicyUnavailableReason::DirectBindMissing,
            super::PolicyUnavailableReason::DirectBindDisabled,
            super::PolicyUnavailableReason::AllowlistEmpty,
            super::PolicyUnavailableReason::AllTagsFilteredByBindings,
        ] {
            let enforce = super::ApnsWhoIsEnforce::with_policy_result_source(
                Arc::clone(&whois),
                Arc::new(move || Err(reason)),
                self_id.clone(),
            )
            .with_audit_sink(Arc::clone(&audit_sink));
            let mut req = axum::http::Request::builder()
                .method("POST")
                .uri("/api/v1/pairing/options?apns=SECRET_TOKEN_789")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                    "100.64.0.2:41234".parse().unwrap(),
                ));
            let resp = apns_state
                .router_with_whois_enforce(enforce)
                .oneshot(req)
                .await
                .unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        }

        // 3. Policy check fails with binding-not-matched without leaking allowlist user.
        let enforce = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            self_id,
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/pairing/options")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "100.64.0.3:41235".parse().unwrap(),
            ));
        let resp = apns_state
            .router_with_whois_enforce(enforce)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let captured = lines.lock().unwrap().clone();
        assert_eq!(captured.len(), 7);
        let reasons: Vec<String> = captured
            .iter()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                let ts = v["timestamp"]
                    .as_str()
                    .expect("apns_enforce_reject must include RFC3339 timestamp string");
                super::parse_rfc3339(ts).expect("timestamp must be valid RFC3339");
                assert_eq!(v["event"], "apns_enforce_reject");
                assert_eq!(v["decision"], "deny");
                assert_eq!(v["code"], "untrusted_peer");
                assert_eq!(v["status"], 403);
                assert_eq!(v["path"], "/api/v1/pairing/options");
                assert!(!line.contains("SECRET_TOKEN_123"));
                assert!(!line.contains("SECRET_HEADER_456"));
                assert!(!line.contains("SECRET_TOKEN_789"));
                assert!(!line.contains(ALICE));
                v["reason"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(
            reasons,
            vec![
                "missing_peer_addr",
                "policy_load_failed",
                "direct_bind_missing",
                "direct_bind_disabled",
                "allowlist_empty",
                "all_tags_filtered_by_bindings",
                "binding_not_matched",
            ]
        );
    }

    #[tokio::test]
    async fn whois_enforce_middleware_truncates_path_and_rate_limits_audit() {
        use axum::body::Body;
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode, PREAUTH_AUDIT_BURST,
        };
        use tower::ServiceExt;

        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let apns_state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let lines_sink = Arc::clone(&lines);
        let audit_sink: super::ApnsEnforceAuditSink =
            Arc::new(move |line: &str| lines_sink.lock().unwrap().push(line.to_string()));

        let bob_whois = json!({
            "Node": { "Name": "bob-iphone.tailnet.ts.net.", "StableID": "node-bob" },
            "UserProfile": { "LoginName": BOB }
        })
        .to_string();
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| Ok(bob_whois.clone()));
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));
        let self_id = Some(SelfIdentity {
            ips: vec!["100.64.0.99".parse().unwrap()],
            node_id: Some("node-self-proxy".to_string()),
        });

        // 1a. Direct emit_enforce_reject with ~300 KiB path + secret query -> single valid JSONL
        //     line, truncated to <= 256B + marker (http::Uri rejects >~64 KiB before middleware).
        let big_path = format!("/api/v1/{}?token=SECRET_BIG_QUERY", "a".repeat(300 * 1024));
        let test_limiter = oab_tailnet_identity::PreAuthAuditLimiter::new();
        super::emit_enforce_reject(
            Some(&audit_sink),
            &test_limiter,
            &axum::http::Method::POST,
            &big_path,
            Some("100.64.0.39".parse().unwrap()),
            "binding_not_matched",
        );
        {
            let captured = lines.lock().unwrap().clone();
            assert_eq!(captured.len(), 1);
            assert!(!captured[0].contains('\n'));
            assert!(!captured[0].contains("SECRET_BIG_QUERY"));
            let v: serde_json::Value = serde_json::from_str(&captured[0]).unwrap();
            let logged_path = v["path"].as_str().unwrap();
            assert!(
                logged_path.ends_with(super::APNS_AUDIT_PATH_TRUNCATED_SUFFIX),
                "expected truncation suffix, got {logged_path}"
            );
            assert!(
                logged_path.len()
                    <= super::APNS_AUDIT_PATH_MAX_BYTES
                        + super::APNS_AUDIT_PATH_TRUNCATED_SUFFIX.len(),
                "logged path exceeded cap: {}",
                logged_path.len()
            );
        }
        lines.lock().unwrap().clear();

        // 1b. End-to-end middleware with oversized valid URI (4 KiB) + secret query -> truncated.
        let enforce = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            self_id.clone(),
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        let over_cap_path = format!("/api/v1/{}", "b".repeat(4096));
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri(format!("{over_cap_path}?token=SECRET_BIG_QUERY"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "100.64.0.40:50000".parse().unwrap(),
            ));
        let resp = apns_state
            .router_with_whois_enforce(enforce)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        let captured = lines.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert!(!captured[0].contains('\n'));
        assert!(!captured[0].contains("SECRET_BIG_QUERY"));
        let v: serde_json::Value = serde_json::from_str(&captured[0]).unwrap();
        let logged_path = v["path"].as_str().unwrap();
        assert!(
            logged_path.ends_with(super::APNS_AUDIT_PATH_TRUNCATED_SUFFIX),
            "expected truncation suffix, got {logged_path}"
        );
        assert!(
            logged_path.len()
                <= super::APNS_AUDIT_PATH_MAX_BYTES + super::APNS_AUDIT_PATH_TRUNCATED_SUFFIX.len(),
            "logged path exceeded cap: {}",
            logged_path.len()
        );

        // 2. PREAUTH_AUDIT_BURST + 5 rejections from one peer_ip -> emitted count == BURST (10).
        lines.lock().unwrap().clear();
        let enforce = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            self_id,
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        let router = apns_state.router_with_whois_enforce(enforce);
        for _ in 0..(PREAUTH_AUDIT_BURST + 5) {
            let mut req = axum::http::Request::builder()
                .method("POST")
                .uri("/api/v1/pairing/options")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                    "100.64.0.50:50001".parse().unwrap(),
                ));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
        }
        assert_eq!(lines.lock().unwrap().len(), PREAUTH_AUDIT_BURST as usize);
    }

    #[tokio::test]
    async fn whois_enforce_middleware_timeout_does_not_mask_self_identity_unavailable() {
        use axum::body::Body;
        use oab_tailnet_identity::{BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsMode};
        use tower::ServiceExt;

        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let apns_state = ApnsDaemonState::disabled(store).with_publish_identity(ALICE);

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let lines_sink = Arc::clone(&lines);
        let audit_sink: super::ApnsEnforceAuditSink =
            Arc::new(move |line: &str| lines_sink.lock().unwrap().push(line.to_string()));

        // Hanging WhoIs CLI triggers whois_timeout.
        let slow_cli: Arc<CliFn> = Arc::new(|_args, _timeout| {
            std::thread::sleep(Duration::from_millis(200));
            Err("timed out".to_string())
        });
        let whois = Arc::new(WhoIs::new(slow_cli));

        // 1. Timeout + self_id: None -> self-identity-unavailable (NOT whois_timeout).
        let mut enforce_no_self = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            None,
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        enforce_no_self.whois_timeout = Duration::from_millis(20);
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/pairing/options")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "100.64.0.60:50002".parse().unwrap(),
            ));
        let resp = apns_state
            .router_with_whois_enforce(enforce_no_self)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        // 2. Timeout + self_id: Some(...) -> whois_timeout.
        let mut enforce_with_self = super::ApnsWhoIsEnforce::new(
            Arc::clone(&whois),
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                [ALICE],
                std::iter::empty::<&str>(),
            ),
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        )
        .with_audit_sink(Arc::clone(&audit_sink));
        enforce_with_self.whois_timeout = Duration::from_millis(20);
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/pairing/options")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "100.64.0.61:50003".parse().unwrap(),
            ));
        let resp = apns_state
            .router_with_whois_enforce(enforce_with_self)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        // 3. Legacy BindingPolicySource returning None -> policy_unavailable.
        let enforce_legacy =
            super::ApnsWhoIsEnforce::with_policy_source(whois, Arc::new(|| None), None)
                .with_audit_sink(Arc::clone(&audit_sink));
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v1/pairing/options")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo::<std::net::SocketAddr>(
                "100.64.0.62:50004".parse().unwrap(),
            ));
        let resp = apns_state
            .router_with_whois_enforce(enforce_legacy)
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);

        let reasons: Vec<String> = lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| {
                serde_json::from_str::<serde_json::Value>(l).unwrap()["reason"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            reasons,
            vec![
                "self_identity_unavailable",
                "whois_timeout",
                "policy_unavailable",
            ]
        );

        // 4. Direct unit check for invalid-binding and whois_task_error classification.
        assert_eq!(
            super::classify_verify_rejection(
                "tailnet WhoIs Enforce rejected peer: invalid-binding",
                Some("whois_timeout"),
            ),
            "invalid_binding"
        );
        assert_eq!(
            super::classify_verify_rejection(
                "tailnet WhoIs Enforce rejected peer: no-whois",
                Some("whois_task_error"),
            ),
            "whois_task_error"
        );
        assert_eq!(
            super::classify_verify_rejection(
                "tailnet WhoIs Enforce rejected peer: self-identity-unavailable",
                Some("whois_task_error"),
            ),
            "self_identity_unavailable"
        );
    }

    #[derive(Default)]
    struct CountingWriter {
        buf: Vec<u8>,
        flushes: usize,
    }

    impl std::io::Write for CountingWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn autopilot_revert_failed_writes_fallback_record_when_sink_fails() {
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sink down"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("sink down"))
            }
        }

        let sink = crate::audit_sink::AuditSink::new(Box::new(FailingWriter));
        let rec = ap_core::audit::AutopilotModeChangeRec {
            event: "autopilot_revert_failed",
            tailnet_identity: "alice@example.ts.net".into(),
            device_id: "dev-1".into(),
            change_id: "chg-1".into(),
            signed_at: "2026-12-27T00:00:00Z".into(),
            from_mode: "green",
            to_mode: "off",
            policy_generation: 2,
            owner_presence_verified: true,
        };
        let mut fallback = CountingWriter::default();
        super::write_autopilot_revert_failed(&sink, &rec, &mut fallback);
        let out = String::from_utf8(fallback.buf).expect("utf8 fallback");
        assert!(out.contains("autopilot_revert_failed"));
        assert!(out.contains("sink down"));
        assert!(out.contains(rec.to_json_line().trim_end_matches(['\r', '\n'])));
        assert_eq!(out.lines().count(), 1, "fallback must emit a single line");
        assert!(out.ends_with('\n') && !out.ends_with("\n\n"));
        assert_eq!(fallback.flushes, 1);
        assert_eq!(sink.failures(), 1);
    }

    #[test]
    fn autopilot_revert_failed_writes_once_to_primary_sink_on_success() {
        use std::sync::{Arc, Mutex};

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let primary_buf = Arc::new(Mutex::new(Vec::new()));
        let sink =
            crate::audit_sink::AuditSink::new(Box::new(SharedWriter(Arc::clone(&primary_buf))));
        let rec = ap_core::audit::AutopilotModeChangeRec {
            event: "autopilot_revert_failed",
            tailnet_identity: "alice@example.ts.net".into(),
            device_id: "dev-1".into(),
            change_id: "chg-ok".into(),
            signed_at: "2026-12-27T00:00:00Z".into(),
            from_mode: "green",
            to_mode: "off",
            policy_generation: 3,
            owner_presence_verified: true,
        };
        let mut fallback = CountingWriter::default();
        super::write_autopilot_revert_failed(&sink, &rec, &mut fallback);

        let primary_out = String::from_utf8(primary_buf.lock().unwrap().clone()).expect("utf8");
        assert_eq!(primary_out.lines().count(), 1);
        assert_eq!(primary_out, rec.to_json_line());
        assert!(fallback.buf.is_empty());
        assert_eq!(fallback.flushes, 0);
        assert_eq!(sink.failures(), 0);
    }

    #[test]
    fn classify_verify_rejection_normalizes_all_reasons_to_snake_case() {
        let cases = [
            (
                "tailnet WhoIs Enforce rejected peer: self-peer",
                "self_peer",
            ),
            (
                "tailnet WhoIs Enforce rejected peer: self-identity-unavailable",
                "self_identity_unavailable",
            ),
            (
                "tailnet WhoIs Enforce rejected peer: invalid-binding",
                "invalid_binding",
            ),
            ("tailnet WhoIs Enforce rejected peer: no-whois", "no_whois"),
            (
                "tailnet WhoIs Enforce rejected peer: tagged-node-no-user",
                "tagged_node_no_user",
            ),
            (
                "tailnet WhoIs Enforce rejected peer: binding-not-matched",
                "binding_not_matched",
            ),
            (
                "tailnet WhoIs Enforce rejected peer: something-new",
                "policy_rejected",
            ),
            ("missing tailnet WhoIs identity for peer", "no_whois"),
            ("peer has no login or node name", "missing_peer_identity"),
            ("unexpected verification failure", "policy_rejected"),
        ];
        for (msg, expected) in cases {
            let actual = super::classify_verify_rejection(msg, None);
            assert_eq!(actual, expected, "msg={msg}");
            assert!(
                !actual.contains('-')
                    && actual.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "reason must be snake_case: {actual}"
            );
        }
    }

    #[test]
    fn apns_audit_write_failure_surfaces_cumulative_counter() {
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "audit pipe closed",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let ok_sink = crate::audit_sink::AuditSink::new(Box::new(std::io::sink()));
        assert_eq!(super::write_apns_audit_line(&ok_sink, "{}"), None);
        assert_eq!(ok_sink.failures(), 0);

        let fail_sink = crate::audit_sink::AuditSink::new(Box::new(FailingWriter));
        assert_eq!(super::write_apns_audit_line(&fail_sink, "{}"), Some(1));
        assert_eq!(super::write_apns_audit_line(&fail_sink, "{}"), Some(2));
        assert_eq!(fail_sink.failures(), 2);

        assert!(super::should_warn_audit_failure(1));
        assert!(!super::should_warn_audit_failure(2));
        assert!(!super::should_warn_audit_failure(99));
        assert!(super::should_warn_audit_failure(100));
        assert!(!super::should_warn_audit_failure(101));
        assert!(super::should_warn_audit_failure(200));
    }

    #[test]
    fn apns_audit_warning_shares_sink_failure_counter() {
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "audit pipe closed",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = crate::audit_sink::AuditSink::new(Box::new(FailingWriter));

        // A non-APNs audit write failure consumes the `total_failures == 1` first-warning slot.
        sink.write_line("{}");
        assert_eq!(sink.failures(), 1);
        let first_apns = super::write_apns_audit_line(&sink, "{}").unwrap();
        assert_eq!(first_apns, 2);
        assert!(!super::should_warn_audit_failure(first_apns));

        // With 1 prior non-APNs failure, the % 100 == 0 warning fires on the 99th APNs failure
        // (total_failures == 100), not the 100th (total_failures == 101).
        for _ in 0..97 {
            let _ = super::write_apns_audit_line(&sink, "{}");
        }
        let apns_99 = super::write_apns_audit_line(&sink, "{}").unwrap();
        assert_eq!(apns_99, 100);
        assert!(super::should_warn_audit_failure(apns_99));

        let apns_100 = super::write_apns_audit_line(&sink, "{}").unwrap();
        assert_eq!(apns_100, 101);
        assert!(!super::should_warn_audit_failure(apns_100));
    }

    #[tokio::test]
    async fn autopilot_approved_event_is_ignored_without_malformed_rejection_392() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);
        let table = test_hold_table();
        let policy = allow_policy_source();

        let held = match table.admit("agent", test_held_request(b"{\"auto\":1}"), |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        let mut rx = store.subscribe();
        let (published, _) = state
            .publish_hold_event_with_risk_and_payload(
                held.id.clone(),
                held.id.clone(),
                "ap-proxy".to_string(),
                "example.com".to_string(),
                "POST /items".to_string(),
                "Approval requested".to_string(),
                "sha256:auto".to_string(),
                "policy_hold".to_string(),
                RiskLevel::None,
                None,
                None,
                None,
                None,
                Duration::from_secs(300),
                now,
            )
            .expect("publish hold");
        assert_eq!(published.event.id, held.id);
        assert_eq!(
            state.mapped_hold_id(&held.id).as_deref(),
            Some(held.id.as_str())
        );

        // Drain the initial Pending broadcast.
        let pending_evt = rx.recv().await.expect("pending broadcast");
        assert_eq!(pending_evt.status, sentinel_gate_core::EventStatus::Pending);

        // Autopilot resolves the event (leaves resolved_decision_id = None).
        assert!(state.mark_autopilot_approved(&held.id));
        assert!(state.mapped_hold_id(&held.id).is_none());

        let autopilot_evt = rx.recv().await.expect("autopilot approved broadcast");
        assert_eq!(
            autopilot_evt.status,
            sentinel_gate_core::EventStatus::Approved
        );
        assert!(autopilot_evt.resolved_decision_id.is_none());

        // The bridge must cleanly ignore autopilot's own Approved broadcast.
        let mut logs = Vec::new();
        let outcome = state
            .apply_gate_event_with_sink(&autopilot_evt, &table, &policy, now, |line| {
                logs.push(line.to_string())
            })
            .await;
        assert_eq!(outcome, super::GateDecisionOutcome::UnknownEvent);
        assert!(logs.is_empty(), "unexpected bridge logs: {logs:?}");
        // Hold table entry was not mutated by the ignored broadcast.
        assert_eq!(table.state(&held.id), Some(crate::hold::State::Pending));

        // Regression check: if mark_autopilot_approved fails (event not in store / non-pending),
        // it must not drop an active hold_map entry.
        let held_keep =
            match table.admit("agent", test_held_request(b"{\"keep\":1}"), |_, _| Ok(())) {
                crate::hold::Admission::Held(h) => h,
                crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
            };
        state.register_hold_mapping("evt_unmapped_store", &held_keep.id);
        assert!(!state.mark_autopilot_approved("evt_unmapped_store"));
        assert_eq!(
            state.mapped_hold_id("evt_unmapped_store").as_deref(),
            Some(held_keep.id.as_str())
        );

        // Critical fail-closed check: a genuine malformed Approved event (NOT autopilot-resolved,
        // resolved_decision_id == None) MUST still be rejected as MalformedEvent.
        let held_mal = match table.admit("agent", test_held_request(b"{\"mal\":1}"), |_, _| Ok(()))
        {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        };
        state.register_hold_mapping("evt_malformed_392", &held_mal.id);
        let malformed_evt = sentinel_gate_core::GateEvent {
            id: "evt_malformed_392".to_string(),
            cursor: 99,
            caller: "ap-proxy".to_string(),
            target: "example.com".to_string(),
            action: "POST /items".to_string(),
            title: "Approval requested".to_string(),
            payload_ref: "sha256:mal".to_string(),
            reason: "policy_hold".to_string(),
            risk: RiskLevel::Orange,
            scan: ScanSummary::default(),
            expiry: format_rfc3339(now + time::Duration::minutes(5)),
            status: sentinel_gate_core::EventStatus::Approved,
            resolved_decision: Some(sentinel_gate_core::DecisionKind::Approve),
            resolved_decision_id: None,
            resolved_at: Some(format_rfc3339(now)),
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            autopilot_deadline_at: None,
            tier_source: None,
        };
        let mal_outcome = state
            .apply_gate_event_with_sink(&malformed_evt, &table, &policy, now, |_| {})
            .await;
        assert_eq!(
            mal_outcome,
            super::GateDecisionOutcome::MalformedEvent {
                hold_id: held_mal.id.clone()
            }
        );
        assert_eq!(table.state(&held_mal.id), Some(crate::hold::State::Pending));
    }

    #[tokio::test]
    async fn normal_owner_decision_flows_through_bridge_392() {
        let now = OffsetDateTime::now_utc();
        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let (pair, rng) = enroll_alice_returning_key(&store, now);
        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(ALICE);
        let table = test_hold_table();
        let policy = allow_policy_source();

        // Normal owner Approve decision flows through the bridge and releases the hold.
        let held_approve =
            match table.admit("agent", test_held_request(b"{\"owner_ok\":1}"), |_, _| {
                Ok(())
            }) {
                crate::hold::Admission::Held(h) => h,
                crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
            };
        state
            .publish_hold_event(
                held_approve.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_approve.digest.clone(),
                Duration::from_secs(300),
                now,
            )
            .expect("publish approve hold");
        let approve_req = sign_decision(
            &pair,
            &rng,
            "dec_owner_approve_392",
            &held_approve.id,
            sentinel_gate_core::DecisionKind::Approve,
            now,
        );
        store
            .submit_decision(&approve_req, ALICE, now)
            .expect("submit approve decision");
        let approve_evt = store.get_event(&held_approve.id, now).expect("get event");
        assert_eq!(
            approve_evt.resolved_decision_id.as_deref(),
            Some("dec_owner_approve_392")
        );
        let mut approve_logs = Vec::new();
        let approve_outcome = state
            .apply_gate_event_with_sink(&approve_evt, &table, &policy, now, |line| {
                approve_logs.push(line.to_string())
            })
            .await;
        assert_eq!(
            approve_outcome,
            super::GateDecisionOutcome::Approved {
                hold_id: held_approve.id.clone(),
                result: crate::hold::ApproveResult::ApprovedUnconfirmed,
            }
        );
        assert_eq!(
            table.state(&held_approve.id),
            Some(crate::hold::State::Approved)
        );
        assert!(state.mapped_hold_id(&held_approve.id).is_none());
        assert_eq!(approve_logs.len(), 1);
        assert!(approve_logs[0].contains("decision_id=dec_owner_approve_392"));

        // Normal owner Deny decision flows through the bridge and denies the hold.
        let held_deny =
            match table.admit("agent", test_held_request(b"{\"owner_no\":1}"), |_, _| {
                Ok(())
            }) {
                crate::hold::Admission::Held(h) => h,
                crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
            };
        state
            .publish_hold_event(
                held_deny.id.clone(),
                "example.com".to_string(),
                "POST /items".to_string(),
                held_deny.digest.clone(),
                Duration::from_secs(300),
                now,
            )
            .expect("publish deny hold");
        let deny_req = sign_decision(
            &pair,
            &rng,
            "dec_owner_deny_392",
            &held_deny.id,
            sentinel_gate_core::DecisionKind::Deny,
            now,
        );
        store
            .submit_decision(&deny_req, ALICE, now)
            .expect("submit deny decision");
        let deny_evt = store.get_event(&held_deny.id, now).expect("get event");
        assert_eq!(
            deny_evt.resolved_decision_id.as_deref(),
            Some("dec_owner_deny_392")
        );
        let mut deny_logs = Vec::new();
        let deny_outcome = state
            .apply_gate_event_with_sink(&deny_evt, &table, &policy, now, |line| {
                deny_logs.push(line.to_string())
            })
            .await;
        assert_eq!(
            deny_outcome,
            super::GateDecisionOutcome::Denied {
                hold_id: held_deny.id.clone(),
                result: crate::hold::DenyResult::Denied,
            }
        );
        assert_eq!(table.state(&held_deny.id), Some(crate::hold::State::Denied));
        assert!(state.mapped_hold_id(&held_deny.id).is_none());
        assert_eq!(deny_logs.len(), 1);
        assert!(deny_logs[0].contains("decision_id=dec_owner_deny_392"));
    }

    fn enroll_identity_device(
        store: &GateStore,
        identity: &str,
        device_id: &str,
        key_id: &str,
        apns_token: &str,
        now: OffsetDateTime,
    ) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_x963_b64 = STANDARD.encode(pair.public_key().as_ref());
        let challenge = store.issue_pairing_challenge(identity, now).unwrap();
        let preimage =
            canonical_pairing_preimage(RP_ID, identity, device_id, key_id, &challenge.challenge)
                .unwrap();
        let sig = pair.sign(&rng, preimage.as_bytes()).unwrap();
        let req = PairingCompleteRequest {
            device_id: device_id.to_string(),
            key_id: key_id.to_string(),
            public_key_x963_b64: pub_x963_b64,
            challenge: challenge.challenge,
            challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
            passkey_credential_id: None,
            apns_token: Some(apns_token.to_string()),
            apns_environment: Some("sandbox".to_string()),
            fcm_token: None,
            locale: None,
            simulated: false,
        };
        store.enroll_device(&req, identity, now).unwrap();
    }

    #[test]
    fn single_user_publish_identity_inference_handles_single_dup_multi_and_tags() {
        assert_eq!(
            super::single_user_publish_identity(&["  Alice@Example.TS.Net  "]),
            Some("alice@example.ts.net".to_string())
        );
        assert_eq!(
            super::single_user_publish_identity(&[
                "alice@example.ts.net",
                "ALICE@EXAMPLE.TS.NET",
                ""
            ]),
            Some("alice@example.ts.net".to_string())
        );
        assert_eq!(
            super::single_user_publish_identity(&["alice@example.ts.net", "bob@example.ts.net"]),
            None
        );
        assert_eq!(super::single_user_publish_identity::<&str>(&[]), None);

        let single_user_policy = oab_tailnet_identity::BindingPolicy::new(
            oab_tailnet_identity::WhoIsMode::Enforce,
            true,
            vec!["Alice@Example.TS.Net".to_string()],
            Vec::<String>::new(),
        );
        assert_eq!(
            super::single_user_publish_identity_from_policy(&single_user_policy),
            Some("alice@example.ts.net".to_string())
        );

        let mixed_tag_policy = oab_tailnet_identity::BindingPolicy::new(
            oab_tailnet_identity::WhoIsMode::Enforce,
            true,
            vec!["alice@example.ts.net".to_string()],
            vec!["tag:phone".to_string()],
        );
        assert_eq!(
            super::single_user_publish_identity_from_policy(&mixed_tag_policy),
            None
        );
    }

    #[test]
    fn production_publish_path_scopes_to_configured_identity_with_zero_cross_tenant_leakage() {
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel").with_owner_identities([
            ALICE,
            BOB,
            "owner@example.com",
            "alice@example.com",
            "bob@example.com",
            "ALICE@EXAMPLE.TS.NET",
        ]));
        let now = OffsetDateTime::now_utc();
        const BOB: &str = "bob@example.ts.net";
        const TOKEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        enroll_identity_device(&store, ALICE, "dev-alice-438", "key-a-438", TOKEN_A, now);
        enroll_identity_device(&store, BOB, "dev-bob-438", "key-b-438", TOKEN_B, now);

        // Production state configured with Alice's scoped tailnet_identity.
        let state = ApnsDaemonState::disabled(store.clone())
            .with_publish_identity("  Alice@Example.TS.Net  ");
        assert_eq!(
            state.resolved_publish_identity().as_deref(),
            Some(ALICE),
            "configured publish identity must normalize to lowercase"
        );

        let (published, handle) = state
            .publish_hold_event(
                "evt-prod-438-1".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/issues/1/comments".to_string(),
                "sha256:438".to_string(),
                Duration::from_secs(300),
                now,
            )
            .expect("scoped production publish must succeed");
        assert!(handle.is_none());
        assert_eq!(published.event.cursor, 1);

        // Push wakeups MUST be scoped strictly to Alice's device (zero leakage to Bob).
        assert_eq!(published.should_send_apns.get("dev-alice-438"), Some(&true));
        assert!(!published.should_send_apns.contains_key("dev-bob-438"));
        assert_eq!(published.should_send_fcm.get("dev-alice-438"), Some(&true));
        assert!(!published.should_send_fcm.contains_key("dev-bob-438"));

        // Alice sees the event on her scoped sync stream (not lost in the "default" bucket).
        let (alice_events, alice_meta) =
            store.list_events_with_sync_meta_for_identity(ALICE, None, None, now);
        assert_eq!(alice_events.len(), 1);
        assert_eq!(alice_events[0].id, "evt-prod-438-1");
        assert_eq!(alice_meta.latest_seq, 1);

        // Bob sees ZERO events and cross-tenant lookup fails closed.
        let (bob_events, bob_meta) =
            store.list_events_with_sync_meta_for_identity(BOB, None, None, now);
        assert!(bob_events.is_empty());
        assert_eq!(bob_meta.latest_seq, 0);
        assert!(store
            .get_event_for_identity(BOB, "evt-prod-438-1", now)
            .is_err());

        // Nothing landed in the unscoped "default" bucket.
        assert_eq!(
            store
                .sync_meta_for_identity(sentinel_gate_core::DEFAULT_SYNC_IDENTITY)
                .latest_seq,
            0
        );
    }

    #[test]
    fn wire_from_env_derives_publish_identity_from_single_user_direct_bind() {
        let policy_path =
            std::env::temp_dir().join(format!("ap-wire-438-policy-{}.toml", std::process::id()));
        let policy_text = format!(
            r#"
version = 1

[listen]
proxy = "127.0.0.1:8443"

[passthrough]
public_authority = "127.0.0.1:8443"
body_read_secs = 5
hold_secs = 600

[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = ["{ALICE}"]
require_tags = []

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
"#
        );
        std::fs::write(&policy_path, &policy_text).unwrap();
        let cfg = ap_core::config::load(&policy_text).unwrap();
        let mut app = crate::passthrough::PtApp::new(
            policy_path.clone(),
            cfg,
            &policy_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );

        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel").with_owner_identities([
            ALICE,
            BOB,
            "owner@example.com",
            "alice@example.com",
            "bob@example.com",
            "ALICE@EXAMPLE.TS.NET",
        ]));
        let now = OffsetDateTime::now_utc();
        const BOB: &str = "bob@example.ts.net";
        const TOKEN_B: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        enroll_identity_device(&store, ALICE, "dev-alice-db", "key-a-db", TOKEN_A, now);
        enroll_identity_device(&store, BOB, "dev-bob-db", "key-b-db", TOKEN_B, now);

        let apns = ApnsDaemonState::wire_from_env(&mut app, store.clone()).unwrap();
        assert_eq!(apns.resolved_publish_identity().as_deref(), Some(ALICE));

        let (published, _) = apns
            .publish_hold_event(
                "evt-wire-438-1".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/issues/2/comments".to_string(),
                "sha256:wire438".to_string(),
                Duration::from_secs(300),
                now,
            )
            .unwrap();
        assert_eq!(published.event.cursor, 1);
        assert_eq!(
            store.latest_seq_for_identity(ALICE),
            1,
            "event must land in Alice's stream even with Bob enrolled"
        );
        assert_eq!(store.latest_seq_for_identity(BOB), 0);
        assert_eq!(
            store.latest_seq_for_identity(sentinel_gate_core::DEFAULT_SYNC_IDENTITY),
            0
        );
        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn production_publish_fails_closed_when_identity_unresolved_and_isolates_default_tenant() {
        // B11-F1 regression: enroll Alice + a tailnet node named "default", use a tag-based or
        // ambiguous policy so no scoped publish identity resolves, publish through the production
        // `ApnsDaemonState::publish` path, and assert:
        // 1. Production publish fails closed with an explicit error.
        // 2. Nothing lands in, is readable by, or wakes up `"default"` or Alice.
        // 3. Even a direct legacy unscoped `store.publish_event_atomic(...)` lands in the
        //    uncollidable internal `DEFAULT_SYNC_IDENTITY` ("\0default"), never tenant `"default"`.
        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel").with_owner_identities([
            ALICE,
            BOB,
            "owner@example.com",
            "alice@example.com",
            "bob@example.com",
            "ALICE@EXAMPLE.TS.NET",
            "default",
        ]));
        let now = OffsetDateTime::now_utc();
        const DEFAULT_TENANT: &str = "default";
        const TOKEN_DEF: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        enroll_identity_device(&store, ALICE, "dev-alice-b11", "key-a-b11", TOKEN_A, now);
        enroll_identity_device(
            &store,
            DEFAULT_TENANT,
            "dev-default-b11",
            "key-d-b11",
            TOKEN_DEF,
            now,
        );

        // Control characters (including internal DEFAULT_SYNC_IDENTITY) must be rejected.
        assert!(
            super::parse_publish_identity(Some(sentinel_gate_core::DEFAULT_SYNC_IDENTITY))
                .is_none()
        );
        assert!(store
            .issue_pairing_challenge(sentinel_gate_core::DEFAULT_SYNC_IDENTITY, now)
            .is_err());

        // Tag-based policy: resolver returns None -> production publish MUST fail closed.
        let tag_policy = oab_tailnet_identity::BindingPolicy::new(
            oab_tailnet_identity::WhoIsMode::Enforce,
            true,
            Vec::<String>::new(),
            vec!["tag:phone".to_string()],
        );
        let state = ApnsDaemonState::disabled(store.clone());
        state.set_publish_identity_source(super::build_publish_identity_source(
            None,
            None,
            Some(Arc::new(move || Some(tag_policy.clone()))),
        ));
        assert_eq!(state.resolved_publish_identity(), None);

        let err = state
            .publish_hold_event(
                "evt-b11-tag-1".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/issues/1/comments".to_string(),
                "sha256:b11tag".to_string(),
                Duration::from_secs(300),
                now,
            )
            .expect_err("unresolved tag-based policy must fail closed on production publish");
        assert!(
            err.message.contains("scoped tailnet_identity"),
            "unexpected error: {err:?}"
        );

        // Ambiguous multi-user policy: resolver returns None -> MUST also fail closed.
        let multi_policy = oab_tailnet_identity::BindingPolicy::new(
            oab_tailnet_identity::WhoIsMode::Enforce,
            true,
            vec![ALICE.to_string(), DEFAULT_TENANT.to_string()],
            Vec::<String>::new(),
        );
        state.set_publish_identity_source(super::build_publish_identity_source(
            None,
            None,
            Some(Arc::new(move || Some(multi_policy.clone()))),
        ));
        assert!(state
            .publish_hold_event(
                "evt-b11-multi-1".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/issues/2/comments".to_string(),
                "sha256:b11multi".to_string(),
                Duration::from_secs(300),
                now,
            )
            .is_err());

        // Zero events landed in "default", Alice, or internal DEFAULT_SYNC_IDENTITY.
        let (def_events, def_meta) =
            store.list_events_with_sync_meta_for_identity(DEFAULT_TENANT, None, None, now);
        assert!(def_events.is_empty());
        assert_eq!(def_meta.latest_seq, 0);
        assert!(store
            .get_event_for_identity(DEFAULT_TENANT, "evt-b11-tag-1", now)
            .is_err());
        assert_eq!(store.latest_seq_for_identity(ALICE), 0);
        assert_eq!(
            store.latest_seq_for_identity(sentinel_gate_core::DEFAULT_SYNC_IDENTITY),
            0
        );

        // Defense-in-depth: even if the legacy unscoped `GateStore::publish_event_atomic` is
        // called directly with Alice + "default" enrolled, it routes to the uncollidable internal
        // `DEFAULT_SYNC_IDENTITY` ("\0default") — never tenant `"default"` — with zero wakeups.
        let legacy = store
            .publish_event_atomic(make_event("evt-b11-legacy", now), now)
            .expect("legacy unscoped store publish succeeds into internal bucket");
        assert!(
            !legacy.should_send_apns.contains_key("dev-default-b11"),
            "tenant 'default' must never receive wakeups from internal fallback bucket"
        );
        assert!(
            !legacy.should_send_fcm.contains_key("dev-default-b11"),
            "tenant 'default' must never receive FCM wakeups from internal fallback bucket"
        );
        assert_eq!(store.latest_seq_for_identity(DEFAULT_TENANT), 0);
        assert!(store
            .get_event_for_identity(DEFAULT_TENANT, "evt-b11-legacy", now)
            .is_err());
        assert_eq!(
            store.latest_seq_for_identity(sentinel_gate_core::DEFAULT_SYNC_IDENTITY),
            1
        );
    }

    #[test]
    fn unicode_identity_normalization_matches_across_policy_enrollment_and_publish() {
        // B11-F2 regression: mixed-case Unicode identity (`ALICE@CAFÉ.EXAMPLE`) must normalize
        // identically across `oab_tailnet_identity::normalize_user`, `verify_whois_enforce`,
        // `GateStore` enrollment, and `ApnsDaemonState` publish scoping.
        const UNICODE_RAW: &str = "  ALICE@CAFÉ.EXAMPLE  ";
        const UNICODE_NORM: &str = "alice@café.example";
        assert_eq!(
            oab_tailnet_identity::normalize_user(UNICODE_RAW),
            UNICODE_NORM
        );
        assert_eq!(
            sentinel_gate_core::normalize_sync_identity(UNICODE_RAW),
            UNICODE_NORM
        );

        let policy = oab_tailnet_identity::BindingPolicy::new(
            oab_tailnet_identity::WhoIsMode::Enforce,
            false,
            vec![UNICODE_RAW.to_string()],
            Vec::<String>::new(),
        );
        let peer_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 9));
        let peer = oab_tailnet_identity::PeerIdentity {
            ip: Some(peer_ip),
            user: Some(UNICODE_RAW.trim().to_string()),
            tags: Vec::new(),
            node_id: Some("node-cafe".to_string()),
            node_name: "cafe-laptop".to_string(),
        };
        let verified =
            sentinel_gate_core::auth::verify_whois_enforce(peer_ip, Some(&peer), &policy, None)
                .expect("WhoIs Enforce must accept Unicode login");
        assert_eq!(verified.tailnet_identity, UNICODE_NORM);

        let resolved = super::single_user_publish_identity_from_policy(&policy);
        assert_eq!(resolved.as_deref(), Some(UNICODE_NORM));

        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel").with_owner_identities([
            ALICE,
            BOB,
            "owner@example.com",
            "alice@example.com",
            "bob@example.com",
            "ALICE@EXAMPLE.TS.NET",
            UNICODE_NORM,
        ]));
        let now = OffsetDateTime::now_utc();
        enroll_identity_device(
            &store,
            &verified.tailnet_identity,
            "dev-alice-cafe",
            "key-cafe",
            TOKEN_A,
            now,
        );

        let state = ApnsDaemonState::disabled(store.clone()).with_publish_identity(UNICODE_RAW);
        assert_eq!(
            state.resolved_publish_identity().as_deref(),
            Some(UNICODE_NORM)
        );

        let (published, _) = state
            .publish_hold_event(
                "evt-unicode-1".to_string(),
                "api.github.com".to_string(),
                "POST /repos/org/repo/issues/3/comments".to_string(),
                "sha256:unicode".to_string(),
                Duration::from_secs(300),
                now,
            )
            .expect("Unicode-scoped publish must succeed");
        assert_eq!(
            published.should_send_apns.get("dev-alice-cafe"),
            Some(&true)
        );

        let (events, meta) =
            store.list_events_with_sync_meta_for_identity(UNICODE_NORM, None, None, now);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, "evt-unicode-1");
        assert_eq!(meta.latest_seq, 1);
    }

    #[test]
    fn wire_from_env_with_listen_preserves_direct_bind_when_require_tags_non_empty() {
        // B2-F1 regression: non-empty `SENTINEL_APNS_REQUIRE_TAGS` must not wipe the live
        // single-user `[direct_bind]` publish identity source; explicit multi-user
        // `SENTINEL_APNS_REQUIRE_USERS` must remain ambiguous (fail closed); explicit
        // `SENTINEL_APNS_PUBLISH_IDENTITY` must take highest precedence.
        let policy_path =
            std::env::temp_dir().join(format!("ap-wire-b2f1-policy-{}.toml", std::process::id()));
        let policy_text = format!(
            r#"
version = 1

[listen]
proxy = "127.0.0.1:8443"

[passthrough]
public_authority = "127.0.0.1:8443"
body_read_secs = 5
hold_secs = 600

[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = ["{ALICE}"]
require_tags = []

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
"#
        );
        std::fs::write(&policy_path, &policy_text).unwrap();
        let cfg = ap_core::config::load(&policy_text).unwrap();
        let mut app = crate::passthrough::PtApp::new(
            policy_path.clone(),
            cfg,
            &policy_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );

        let store = GateStore::new(GateConfig::new(RP_ID, "Sentinel").with_owner_identities([
            ALICE,
            BOB,
            "owner@example.com",
            "alice@example.com",
            "bob@example.com",
            "ALICE@EXAMPLE.TS.NET",
        ]));
        let tag_listen = super::ApnsListenEnv {
            listen: "100.64.0.1:8445".parse().unwrap(),
            require_users: Vec::new(),
            require_tags: vec!["tag:phone".to_string()],
        };
        let apns =
            ApnsDaemonState::wire_from_env_with_listen(&mut app, store.clone(), Some(&tag_listen))
                .unwrap();
        assert_eq!(
            apns.resolved_publish_identity().as_deref(),
            Some(ALICE),
            "non-empty REQUIRE_TAGS must preserve live single-user [direct_bind] source"
        );

        // Explicit multi-user REQUIRE_USERS with empty REQUIRE_TAGS is ambiguous -> None (no fallthrough).
        let multi_user_listen = super::ApnsListenEnv {
            listen: "100.64.0.1:8445".parse().unwrap(),
            require_users: vec![ALICE.to_string(), "bob@example.ts.net".to_string()],
            require_tags: Vec::new(),
        };
        let src_multi = super::build_publish_identity_source(
            None,
            Some(&multi_user_listen),
            Some(app.direct_bind_policy_source()),
        );
        assert!(src_multi.is_none());

        // Explicit publish identity overrides everything.
        let src_explicit = super::build_publish_identity_source(
            Some("Bob@Example.TS.Net"),
            Some(&multi_user_listen),
            Some(app.direct_bind_policy_source()),
        )
        .expect("explicit identity must take highest precedence");
        assert_eq!((src_explicit)().as_deref(), Some("bob@example.ts.net"));

        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn bound_tag_override_helpers_share_normalize_tag_semantics() {
        let direct = ap_core::config::DirectBind {
            enabled: true,
            mode: Some(ap_core::config::DirectBindMode::Dual),
            listen: Some("100.64.0.1:8444".parse().unwrap()),
            cert_dir: Some("/nonexistent/certs".to_string()),
            whois_mode: Some(ap_core::config::DirectWhoIsMode::Enforce),
            require_users: vec![],
            require_tags: vec![],
            require_tag_nodes: vec![
                ap_core::config::TagNodeBinding {
                    tag: "  TAG:Alpha-Bot  ".to_string(),
                    node_id: "node-b".to_string(),
                    ip: None,
                },
                ap_core::config::TagNodeBinding {
                    tag: "tag:alpha-bot".to_string(),
                    node_id: "node-a".to_string(),
                    ip: Some("100.64.0.10".parse().unwrap()),
                },
                ap_core::config::TagNodeBinding {
                    tag: "tag:k-bot".to_string(),
                    node_id: "node-k".to_string(),
                    ip: None,
                },
            ],
            public_authority: None,
            tls_handshake_secs: 5,
        };

        // Case/whitespace normalization matches, duplicates deduplicate, Kelvin sign U+212A
        // does NOT fold to ASCII `k` (matching `oab_tailnet_identity::normalize_tag`), and
        // missing `tag:` prefix does NOT falsely match.
        let overrides = super::find_bound_tag_overrides(
            &[
                "  tag:ALPHA-BOT ",
                "TAG:alpha-bot",
                "alpha-bot",
                "tag:\u{212a}-bot",
                "tag:unrelated",
            ],
            Some(&direct),
        );
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].tag, "tag:alpha-bot");
        assert_eq!(
            overrides[0].bound_nodes,
            vec![
                super::BoundNodeTarget {
                    node_id: "node-a".to_string(),
                    ip: Some("100.64.0.10".parse().unwrap()),
                },
                super::BoundNodeTarget {
                    node_id: "node-b".to_string(),
                    ip: None,
                },
            ]
        );
    }

    #[test]
    fn bound_tag_override_tracker_diffs_reloads_without_spam() {
        let make_direct = |bindings: Vec<(&str, &str)>| ap_core::config::DirectBind {
            enabled: true,
            mode: Some(ap_core::config::DirectBindMode::Dual),
            listen: Some("100.64.0.1:8444".parse().unwrap()),
            cert_dir: Some("/nonexistent/certs".to_string()),
            whois_mode: Some(ap_core::config::DirectWhoIsMode::Enforce),
            require_users: vec![],
            require_tags: vec![],
            require_tag_nodes: bindings
                .into_iter()
                .map(|(tag, node_id)| ap_core::config::TagNodeBinding {
                    tag: tag.to_string(),
                    node_id: node_id.to_string(),
                    ip: None,
                })
                .collect(),
            public_authority: None,
            tls_handshake_secs: 5,
        };

        let initial = make_direct(vec![("tag:bound-a", "node-1")]);
        let tracker = super::BoundTagOverrideTracker::new(
            &["  TAG:Bound-A  ".to_string(), "tag:bound-b".to_string()],
            Some(&initial),
        );

        // Unchanged reload -> no new overlaps.
        assert!(tracker.diff_reload(Some(&initial)).is_empty());

        // Adding a new overlapping bound tag -> reported once.
        let added_tag = make_direct(vec![("tag:bound-a", "node-1"), ("TAG:BOUND-B", "node-2")]);
        let diff1 = tracker.diff_reload(Some(&added_tag));
        assert_eq!(diff1.len(), 1);
        assert_eq!(diff1[0].tag, "tag:bound-b");
        assert_eq!(
            diff1[0].bound_nodes,
            vec![super::BoundNodeTarget {
                node_id: "node-2".to_string(),
                ip: None,
            }]
        );

        // Same config reloaded again -> no spam.
        assert!(tracker.diff_reload(Some(&added_tag)).is_empty());

        // Adding a second bound node to an already-overlapping tag -> reports the newly added node.
        let added_node = make_direct(vec![
            ("tag:bound-a", "node-1"),
            ("tag:bound-b", "node-2"),
            ("tag:bound-b", "node-3"),
        ]);
        let diff2 = tracker.diff_reload(Some(&added_node));
        assert_eq!(diff2.len(), 1);
        assert_eq!(diff2[0].tag, "tag:bound-b");
        assert_eq!(
            diff2[0].bound_nodes,
            vec![super::BoundNodeTarget {
                node_id: "node-3".to_string(),
                ip: None,
            }]
        );

        // Removing overlap then re-adding it later -> re-adding is reported.
        let cleared = make_direct(vec![]);
        assert!(tracker.diff_reload(Some(&cleared)).is_empty());
        let readded = make_direct(vec![("tag:bound-a", "node-1")]);
        let diff3 = tracker.diff_reload(Some(&readded));
        assert_eq!(diff3.len(), 1);
        assert_eq!(diff3[0].tag, "tag:bound-a");
    }

    #[test]
    fn bound_tag_override_admission_audit_checks_ip_pin_and_user_match() {
        use oab_tailnet_identity::{BindingPolicy, WhoIsMode};
        let mut bound = std::collections::BTreeMap::new();
        bound.insert(
            "tag:pinned".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-pinned".to_string(),
                ip: Some("100.64.0.10".parse().unwrap()),
            }],
        );
        let policy = BindingPolicy::new(
            WhoIsMode::Enforce,
            true,
            vec!["alice@example.test"],
            vec!["  TAG:Pinned  "],
        );
        let peer_pinned = oab_tailnet_identity::PeerIdentity {
            ip: None,
            node_id: Some("node-pinned".to_string()),
            node_name: "pinned.tailnet.ts.net".to_string(),
            user: None,
            tags: vec!["tag:pinned".to_string()],
        };

        let records: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_cb = Arc::clone(&records);
        let sink: super::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            rec_cb.lock().unwrap().push(line.to_string());
        });

        // Matching node_id AND matching IP -> no bypass audit.
        super::audit_env_override_bound_tag_bypass(
            Some(&sink),
            &http::Method::GET,
            "/api/v1/events/feed",
            "100.64.0.10".parse().unwrap(),
            &peer_pinned,
            &policy,
            &bound,
        );
        assert!(records.lock().unwrap().is_empty());

        // Matching node_id but WRONG IP -> bypasses the IP pin -> emits audit with node_id + ip.
        super::audit_env_override_bound_tag_bypass(
            Some(&sink),
            &http::Method::GET,
            "/api/v1/events/feed",
            "100.64.0.77".parse().unwrap(),
            &peer_pinned,
            &policy,
            &bound,
        );
        let lines = records.lock().unwrap();
        assert_eq!(lines.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(v["event"], "apns_bound_tag_override_admit");
        assert_eq!(v["source"], "env");
        assert_eq!(v["tag"], "tag:pinned");
        assert_eq!(v["bypassed_bindings"][0]["node_id"], "node-pinned");
        assert_eq!(v["bypassed_bindings"][0]["ip"], "100.64.0.10");
    }

    #[tokio::test]
    async fn apns_env_override_bound_tag_per_admission_and_reload_audit() {
        use oab_tailnet_identity::{
            BindingPolicy, CliFn, SelfIdentity, WhoIs, WhoIsConfig, WhoIsMode,
        };
        let policy_path = std::env::temp_dir().join(format!(
            "sentinel-apns-bound-override-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let make_policy = |tag_nodes_toml: &str, extra_comment: &str| {
            format!(
                r#"version = 1
{extra_comment}
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = []
require_tags = []
{tag_nodes_toml}
[[identity]]
name = "muse-pilot"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#
            )
        };

        let initial_bindings = r#"
[[direct_bind.require_tag_nodes]]
tag = "tag:bound-a"
node_id = "node-bound-1"
"#;
        let initial_text = make_policy(initial_bindings, "# gen 1");
        std::fs::write(&policy_path, &initial_text).unwrap();
        let cfg = ap_core::config::load(&initial_text).unwrap();
        let app = crate::passthrough::PtApp::new(
            policy_path.clone(),
            cfg,
            &initial_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );

        let audit_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let audit_lines_cb = Arc::clone(&audit_lines);
        let audit_sink: super::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            audit_lines_cb.lock().unwrap().push(line.to_string());
        });

        let reload_warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let reload_warnings_cb = Arc::clone(&reload_warnings);

        let env_tags = vec!["  TAG:Bound-A  ".to_string(), "tag:unbound-b".to_string()];
        app.watch_apns_bound_tag_overrides(
            &env_tags,
            Some(Arc::clone(&audit_sink)),
            Some(Arc::new(move |banner: &str| {
                reload_warnings_cb.lock().unwrap().push(banner.to_string());
            })),
        );

        let store = GateStore::new(
            GateConfig::new(RP_ID, "Sentinel Gate").with_owner_identities([
                ALICE,
                BOB,
                "owner@example.com",
                "alice@example.com",
                "bob@example.com",
                "ALICE@EXAMPLE.TS.NET",
            ]),
        );
        let apns_state = ApnsDaemonState::disabled(store);

        let wrong_node_bound_a = json!({
            "Node": {
                "Name": "rogue-bot.tailnet.ts.net.",
                "StableID": "node-other-99",
                "Tags": ["TAG:bound-a"]
            }
        })
        .to_string();
        let right_node_bound_a = json!({
            "Node": {
                "Name": "legit-bot.tailnet.ts.net.",
                "StableID": "node-bound-1",
                "Tags": ["tag:bound-a"]
            }
        })
        .to_string();
        let unbound_b_peer = json!({
            "Node": {
                "Name": "helper-bot.tailnet.ts.net.",
                "StableID": "node-helper-2",
                "Tags": ["tag:unbound-b"]
            }
        })
        .to_string();

        let next_whois: Arc<Mutex<Result<String, String>>> =
            Arc::new(Mutex::new(Ok(wrong_node_bound_a.clone())));
        let cli_state = Arc::clone(&next_whois);
        let cli: Arc<CliFn> = Arc::new(move |_args, _timeout| cli_state.lock().unwrap().clone());
        let whois = Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                positive_ttl: Duration::ZERO,
                negative_ttl: Duration::ZERO,
                ..WhoIsConfig::default()
            },
        ));

        let enforce = super::ApnsWhoIsEnforce::new(
            whois,
            BindingPolicy::new(
                WhoIsMode::Enforce,
                true,
                Vec::<String>::new(),
                env_tags.clone(),
            ),
            Some(SelfIdentity {
                ips: vec!["100.64.0.99".parse().unwrap()],
                node_id: Some("node-self-proxy".to_string()),
            }),
        )
        .with_env_override_bound_tags(app.bound_tag_bindings_source())
        .with_audit_sink(Arc::clone(&audit_sink));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let limits = super::ApnsListenerLimits {
            max_connections: 8,
            header_read: Duration::from_secs(5),
        };
        let router = apns_state.router_with_whois_enforce(enforce);
        let server = tokio::spawn(super::serve_until(listener, router, limits, rx));

        let send_get = || async {
            let client = reqwest::Client::new();
            client
                .get(format!("http://{addr}/api/v1/events/feed"))
                .send()
                .await
                .unwrap()
                .status()
        };

        // 1. Wrong node with bound tag: admitted past WhoIs middleware TWICE (gets 403
        //    unenrolled_device from gate handler, NOT untrusted_peer) and emits TWO separate
        //    per-admission `apns_bound_tag_override_admit` audit records.
        let s1 = send_get().await;
        let s2 = send_get().await;
        assert_eq!(s1, reqwest::StatusCode::FORBIDDEN);
        assert_eq!(s2, reqwest::StatusCode::FORBIDDEN);
        {
            let lines = audit_lines.lock().unwrap();
            let admits: Vec<serde_json::Value> = lines
                .iter()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .filter(|v| v["event"] == "apns_bound_tag_override_admit")
                .collect();
            assert_eq!(
                admits.len(),
                2,
                "every bypassed admission must be audited: {lines:?}"
            );
            for rec in &admits {
                assert_eq!(rec["decision"], "allow");
                assert_eq!(rec["source"], "env");
                assert_eq!(rec["tag"], "tag:bound-a");
                assert_eq!(rec["peer_node_id"], "node-other-99");
                assert_eq!(rec["bypassed_bindings"][0]["node_id"], "node-bound-1");
            }
        }

        // 2. Right node matching the bound node -> NO bypass audit emitted.
        *next_whois.lock().unwrap() = Ok(right_node_bound_a);
        audit_lines.lock().unwrap().clear();
        let _ = send_get().await;
        assert!(
            audit_lines.lock().unwrap().is_empty(),
            "matching bound node must not emit bypass audit"
        );

        // 3. Unbound tag (`tag:unbound-b`) -> NO bypass audit emitted.
        *next_whois.lock().unwrap() = Ok(unbound_b_peer.clone());
        let _ = send_get().await;
        assert!(
            audit_lines.lock().unwrap().is_empty(),
            "non-bound tag must not emit bypass audit"
        );

        // 4. Unchanged policy reload (comment only) -> NO reload warning or audit spam.
        std::fs::write(
            &policy_path,
            make_policy(initial_bindings, "# gen 2 unchanged"),
        )
        .unwrap();
        app.reload_tick();
        assert!(
            reload_warnings.lock().unwrap().is_empty(),
            "unchanged reload must not spam warnings"
        );
        assert!(
            audit_lines.lock().unwrap().is_empty(),
            "unchanged reload must not emit reload audit"
        );

        // 5. Policy reload adds a new binding for `tag:unbound-b` -> reload emits loud banner +
        //    `apns_bound_tag_override_reload` audit, and subsequent admission emits per-admission
        //    `apns_bound_tag_override_admit` audit!
        let expanded_bindings = r#"
[[direct_bind.require_tag_nodes]]
tag = "tag:bound-a"
node_id = "node-bound-1"

[[direct_bind.require_tag_nodes]]
tag = "tag:unbound-b"
node_id = "node-bound-2"
"#;
        std::fs::write(
            &policy_path,
            make_policy(expanded_bindings, "# gen 3 new overlap"),
        )
        .unwrap();
        app.reload_tick();
        {
            let warns = reload_warnings.lock().unwrap();
            assert_eq!(
                warns.len(),
                1,
                "expected 1 reload warning banner: {warns:?}"
            );
            assert!(warns[0].contains("tag:unbound-b"));
            assert!(warns[0].contains("node-bound-2"));
            assert!(!warns[0].contains("tag:bound-a"));

            let lines = audit_lines.lock().unwrap();
            let reloads: Vec<serde_json::Value> = lines
                .iter()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .filter(|v| v["event"] == "apns_bound_tag_override_reload")
                .collect();
            assert_eq!(
                reloads.len(),
                1,
                "expected 1 reload audit record: {lines:?}"
            );
            assert_eq!(reloads[0]["source"], "env");
            assert_eq!(reloads[0]["overrides"][0]["tag"], "tag:unbound-b");
            assert_eq!(
                reloads[0]["overrides"][0]["bound_nodes"][0]["node_id"],
                "node-bound-2"
            );
        }

        // Now `node-helper-2` (with `tag:unbound-b`, wrong node_id) triggers per-admission audit!
        audit_lines.lock().unwrap().clear();
        let _ = send_get().await;
        {
            let lines = audit_lines.lock().unwrap();
            let admits: Vec<serde_json::Value> = lines
                .iter()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .filter(|v| v["event"] == "apns_bound_tag_override_admit")
                .collect();
            assert_eq!(
                admits.len(),
                1,
                "expected per-admission audit after reload: {lines:?}"
            );
            assert_eq!(admits[0]["source"], "env");
            assert_eq!(admits[0]["tag"], "tag:unbound-b");
            assert_eq!(admits[0]["bypassed_bindings"][0]["node_id"], "node-bound-2");
        }

        let _ = tx.send(true);
        let _ = server.await;
        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn bound_tag_override_mixed_peer_bound_bypassed_plus_unbound_emits_audit() {
        use oab_tailnet_identity::{BindingPolicy, WhoIsMode};

        let mut bound = std::collections::BTreeMap::new();
        bound.insert(
            "tag:m-bound".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-bound-1".to_string(),
                ip: None,
            }],
        );
        // Include unbound tags sorting both BEFORE (`tag:a-unbound`) and AFTER (`tag:z-unbound`)
        // the bound tag so any early-return bug in either direction is caught.
        let policy = BindingPolicy::new(
            WhoIsMode::Enforce,
            true,
            Vec::<String>::new(),
            vec!["tag:a-unbound", "tag:m-bound", "tag:z-unbound"],
        );
        let peer = oab_tailnet_identity::PeerIdentity {
            ip: None,
            node_id: Some("node-rogue-99".to_string()),
            node_name: "mixed.tailnet.ts.net".to_string(),
            user: None,
            tags: vec![
                "tag:a-unbound".to_string(),
                "tag:m-bound".to_string(),
                "tag:z-unbound".to_string(),
            ],
        };

        let records: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_cb = Arc::clone(&records);
        let sink: super::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            rec_cb.lock().unwrap().push(line.to_string());
        });

        super::audit_env_override_bound_tag_bypass(
            Some(&sink),
            &http::Method::GET,
            "/api/v1/events/feed",
            "100.64.0.77".parse().unwrap(),
            &peer,
            &policy,
            &bound,
        );

        let lines = records.lock().unwrap();
        assert_eq!(
            lines.len(),
            1,
            "unbound peer tags must not suppress bypass audit for bound tag: {lines:?}"
        );
        let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(v["event"], "apns_bound_tag_override_admit");
        assert_eq!(v["decision"], "allow");
        assert_eq!(v["source"], "env");
        assert_eq!(v["tag"], "tag:m-bound");
        assert_eq!(v["peer_node_id"], "node-rogue-99");
        assert_eq!(v["bypassed_bindings"][0]["node_id"], "node-bound-1");
    }

    #[test]
    fn bound_tag_override_mixed_peer_bound_bypassed_plus_bound_satisfied_emits_audit() {
        use oab_tailnet_identity::{BindingPolicy, WhoIsMode};

        let mut bound = std::collections::BTreeMap::new();
        bound.insert(
            "tag:a-satisfied".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-ok".to_string(),
                ip: None,
            }],
        );
        bound.insert(
            "tag:m-bypassed-1".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-other-1".to_string(),
                ip: None,
            }],
        );
        bound.insert(
            "tag:n-bypassed-2".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-other-2".to_string(),
                ip: Some("100.64.0.50".parse().unwrap()),
            }],
        );
        bound.insert(
            "tag:z-satisfied".to_string(),
            vec![super::BoundNodeTarget {
                node_id: "node-ok".to_string(),
                ip: Some("100.64.0.10".parse().unwrap()),
            }],
        );

        let policy = BindingPolicy::new(
            WhoIsMode::Enforce,
            true,
            Vec::<String>::new(),
            vec![
                "tag:a-satisfied",
                "tag:m-bypassed-1",
                "tag:n-bypassed-2",
                "tag:z-satisfied",
            ],
        );
        let peer = oab_tailnet_identity::PeerIdentity {
            ip: None,
            node_id: Some("node-ok".to_string()),
            node_name: "mixed-bound.tailnet.ts.net".to_string(),
            user: None,
            tags: vec![
                "tag:a-satisfied".to_string(),
                "tag:m-bypassed-1".to_string(),
                "tag:n-bypassed-2".to_string(),
                "tag:z-satisfied".to_string(),
            ],
        };

        let records: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_cb = Arc::clone(&records);
        let sink: super::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            rec_cb.lock().unwrap().push(line.to_string());
        });

        super::audit_env_override_bound_tag_bypass(
            Some(&sink),
            &http::Method::POST,
            "/api/v1/devices/register",
            "100.64.0.10".parse().unwrap(),
            &peer,
            &policy,
            &bound,
        );

        let lines = records.lock().unwrap();
        assert_eq!(
            lines.len(),
            2,
            "satisfied bound tags must not suppress bypass audits for unsatisfied bound tags: {lines:?}"
        );
        let parsed: Vec<serde_json::Value> = lines
            .iter()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .collect();
        let tags: Vec<&str> = parsed.iter().map(|v| v["tag"].as_str().unwrap()).collect();
        assert_eq!(tags, vec!["tag:m-bypassed-1", "tag:n-bypassed-2"]);
        for v in &parsed {
            assert_eq!(v["event"], "apns_bound_tag_override_admit");
            assert_eq!(v["decision"], "allow");
            assert_eq!(v["source"], "env");
            assert_eq!(v["peer_node_id"], "node-ok");
        }
        assert_eq!(parsed[0]["bypassed_bindings"][0]["node_id"], "node-other-1");
        assert_eq!(parsed[1]["bypassed_bindings"][0]["node_id"], "node-other-2");
        assert_eq!(parsed[1]["bypassed_bindings"][0]["ip"], "100.64.0.50");
    }

    #[test]
    fn bound_tag_override_startup_reload_race_does_not_drop_new_overlap() {
        let make_policy = |tag_nodes_toml: &str, extra_comment: &str| {
            format!(
                r#"version = 1
{extra_comment}
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = []
require_tags = []
{tag_nodes_toml}
[[identity]]
name = "muse-pilot"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#
            )
        };

        let make_path = |label: &str| {
            std::env::temp_dir().join(format!(
                "sentinel-apns-race-{label}-{}-{}.toml",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
        };

        // Case A: policy.toml changes on disk right after startup, BEFORE watcher registration,
        // and no reload_tick() has run yet. Tracker must seed from startup snapshot (not disk),
        // so the subsequent reload_tick() reports the newly introduced overlap.
        let path_a = make_path("before-tick");
        let initial_text = make_policy("", "# gen 1 startup");
        std::fs::write(&path_a, &initial_text).unwrap();
        let initial_cfg = ap_core::config::load(&initial_text).unwrap();
        let app_a = crate::passthrough::PtApp::new(
            path_a.clone(),
            initial_cfg,
            &initial_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );

        let raced_bindings = r#"
[[direct_bind.require_tag_nodes]]
tag = "tag:race-a"
node_id = "node-race-1"
"#;
        std::fs::write(&path_a, make_policy(raced_bindings, "# gen 2 raced")).unwrap();

        let warnings_a: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let warnings_a_cb = Arc::clone(&warnings_a);
        let audits_a: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let audits_a_cb = Arc::clone(&audits_a);
        app_a.watch_apns_bound_tag_overrides(
            &["tag:race-a".to_string()],
            Some(Arc::new(move |line: &str| {
                audits_a_cb.lock().unwrap().push(line.to_string());
            })),
            Some(Arc::new(move |banner: &str| {
                warnings_a_cb.lock().unwrap().push(banner.to_string());
            })),
        );
        app_a.reload_tick();
        assert_eq!(
            warnings_a.lock().unwrap().len(),
            1,
            "Case A: reload after startup race must emit warning banner"
        );
        assert_eq!(
            audits_a.lock().unwrap().len(),
            1,
            "Case A: reload after startup race must emit reload audit"
        );
        let _ = std::fs::remove_file(&path_a);

        // Case B: policy.toml changes on disk AND reload_tick() runs BEFORE watcher registration.
        // Watcher must reconcile cached gen > 1 against the startup snapshot immediately.
        let path_b = make_path("after-tick");
        std::fs::write(&path_b, &initial_text).unwrap();
        let initial_cfg_b = ap_core::config::load(&initial_text).unwrap();
        let app_b = crate::passthrough::PtApp::new(
            path_b.clone(),
            initial_cfg_b,
            &initial_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );
        std::fs::write(&path_b, make_policy(raced_bindings, "# gen 2 raced")).unwrap();
        app_b.reload_tick();

        let warnings_b: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let warnings_b_cb = Arc::clone(&warnings_b);
        let audits_b: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let audits_b_cb = Arc::clone(&audits_b);
        app_b.watch_apns_bound_tag_overrides(
            &["tag:race-a".to_string()],
            Some(Arc::new(move |line: &str| {
                audits_b_cb.lock().unwrap().push(line.to_string());
            })),
            Some(Arc::new(move |banner: &str| {
                warnings_b_cb.lock().unwrap().push(banner.to_string());
            })),
        );
        assert_eq!(
            warnings_b.lock().unwrap().len(),
            1,
            "Case B: reconciliation on registration must emit warning banner"
        );
        assert_eq!(
            audits_b.lock().unwrap().len(),
            1,
            "Case B: reconciliation on registration must emit reload audit"
        );
        let _ = std::fs::remove_file(&path_b);
    }

    #[test]
    fn bound_tag_override_corrupt_policy_retains_last_known_good_bindings() {
        use oab_tailnet_identity::{BindingPolicy, WhoIsMode};

        let policy_path = std::env::temp_dir().join(format!(
            "sentinel-apns-corrupt-lkg-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let make_policy = |tag_nodes_toml: &str, extra_comment: &str| {
            format!(
                r#"version = 1
{extra_comment}
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = []
require_tags = []
{tag_nodes_toml}
[[identity]]
name = "muse-pilot"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#
            )
        };

        let initial_bindings = r#"
[[direct_bind.require_tag_nodes]]
tag = "tag:bound-lkg"
node_id = "node-lkg-1"
"#;
        let initial_text = make_policy(initial_bindings, "# gen 1");
        std::fs::write(&policy_path, &initial_text).unwrap();
        let initial_cfg = ap_core::config::load(&initial_text).unwrap();
        let app = crate::passthrough::PtApp::new(
            policy_path.clone(),
            initial_cfg,
            &initial_text,
            crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
        );
        let source = app.bound_tag_bindings_source();

        // Corrupt policy.toml on disk and trigger reload.
        std::fs::write(&policy_path, "this is not valid toml [[[").unwrap();
        app.reload_tick();
        let after_corrupt = (source)();
        assert_eq!(
            after_corrupt.get("tag:bound-lkg").map(|v| v.len()),
            Some(1),
            "corrupt policy.toml must retain last-known-good bindings"
        );
        assert_eq!(after_corrupt["tag:bound-lkg"][0].node_id, "node-lkg-1");

        // Delete policy.toml completely and trigger reload — still retains last-known-good.
        std::fs::remove_file(&policy_path).unwrap();
        app.reload_tick();
        let after_delete = (source)();
        assert_eq!(after_delete["tag:bound-lkg"][0].node_id, "node-lkg-1");

        // Per-admission bypass audit still fires using retained last-known-good bindings!
        let records: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_cb = Arc::clone(&records);
        let sink: super::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            rec_cb.lock().unwrap().push(line.to_string());
        });
        let policy = BindingPolicy::new(
            WhoIsMode::Enforce,
            true,
            Vec::<String>::new(),
            vec!["tag:bound-lkg"],
        );
        let peer = oab_tailnet_identity::PeerIdentity {
            ip: None,
            node_id: Some("node-rogue".to_string()),
            node_name: "rogue.tailnet.ts.net".to_string(),
            user: None,
            tags: vec!["tag:bound-lkg".to_string()],
        };
        super::audit_env_override_bound_tag_bypass(
            Some(&sink),
            &http::Method::GET,
            "/api/v1/events/feed",
            "100.64.0.88".parse().unwrap(),
            &peer,
            &policy,
            &after_delete,
        );
        assert_eq!(
            records.lock().unwrap().len(),
            1,
            "bypass audit must still emit while disk policy is unreadable/corrupt"
        );

        // Writing a new valid policy updates the in-memory snapshot.
        let updated_bindings = r#"
[[direct_bind.require_tag_nodes]]
tag = "tag:bound-lkg"
node_id = "node-lkg-2"
"#;
        std::fs::write(&policy_path, make_policy(updated_bindings, "# gen 2 valid")).unwrap();
        app.reload_tick();
        let after_valid = (source)();
        assert_eq!(after_valid["tag:bound-lkg"][0].node_id, "node-lkg-2");

        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn apns_outcome_log_formats_sent_and_env_mismatch_without_tokens() {
        let sent_line = ApnsDaemonState::format_apns_outcome_log(
            "evt-apns-log-1",
            "ios-device-1",
            &ApnsSendOutcome::Sent {
                status: 200,
                apns_id: Some("apns-uuid-1".to_string()),
                attempts: 1,
            },
        );
        assert_eq!(
            sent_line,
            "auth-proxy: apns wakeup sent event_id=evt-apns-log-1 device_id=ios-device-1 status=200"
        );

        let mismatch_line = ApnsDaemonState::format_apns_outcome_log(
            "evt-apns-log-2",
            "ios-device-2",
            &ApnsSendOutcome::SkippedEnvMismatch {
                configured: "production",
                device_env: Some("sandbox".to_string()),
            },
        );
        assert!(mismatch_line.contains("auth-proxy: apns wakeup skipped_env_mismatch"));
        assert!(mismatch_line.contains("event_id=evt-apns-log-2"));
        assert!(mismatch_line.contains("device_id=ios-device-2"));
        assert!(mismatch_line.contains("configured=production"));
        assert!(mismatch_line.contains("sandbox"));

        let unreg_line = ApnsDaemonState::format_apns_outcome_log(
            "evt-apns-log-3",
            "ios-device-3",
            &ApnsSendOutcome::Unregistered {
                status: 410,
                reason: Some("Unregistered".to_string()),
                attempts: 1,
            },
        );
        assert_eq!(
            unreg_line,
            "auth-proxy: apns wakeup unregistered event_id=evt-apns-log-3 device_id=ios-device-3 status=410"
        );

        let perm_line = ApnsDaemonState::format_apns_outcome_log(
            "evt-apns-log-4",
            "ios-device-4",
            &ApnsSendOutcome::FailedPermanent {
                status: 400,
                reason: Some("BadDeviceToken".to_string()),
                attempts: 1,
            },
        );
        assert_eq!(
            perm_line,
            "auth-proxy: apns wakeup failed_permanent event_id=evt-apns-log-4 device_id=ios-device-4 status=400"
        );

        let transient_line = ApnsDaemonState::format_apns_outcome_log(
            "evt-apns-log-5",
            "ios-device-5",
            &ApnsSendOutcome::FailedTransient {
                last_status: Some(503),
                attempts: 3,
                last_error: "ServiceUnavailable".to_string(),
            },
        );
        assert_eq!(
            transient_line,
            "auth-proxy: apns wakeup failed_transient event_id=evt-apns-log-5 device_id=ios-device-5 status=Some(503)"
        );
    }
}
