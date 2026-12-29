//! The passthrough pipeline (design 3.1) for the Muse gate, stage 1.
//!
//! In order: refuse CONNECT and Upgrade, canonicalize (origin form, public `Host`, ambiguous
//! path), refuse ambiguous framing, read the caller key from its header or the `/ap/<caller-key>/` path prefix (exactly one), resolve the route name
//! in the path to a fixed host, refuse a duplicate `Authorization`, evaluate the grant (anything
//! not granted, writes included, is 423 `no_grant`), forward with the caller's own
//! `Authorization` unchanged, and stream the response back. Every gate refusal carries
//! `X-AP-Decision` and writes one audit line. Nothing request-supplied selects the upstream host.
//!
//! Stage 2: a grant with `decision = "hold"` sends the request to [`hold_path`], which buffers it,
//! parks it in the hold table and forwards it only after a human approves it.

use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ap_broker::clock::{Clock, SystemClock};
use ap_broker::registry::sha256_hex;
use ap_core::audit::{path_only, AuditRec, HoldRec, PeerAudit};
use ap_core::canon;
use ap_core::config::{Config, HoldMode, Identity};
use ap_core::error::Code;
use ap_core::outcome::{render_passthrough, DECISION_HEADER};
use ap_core::policy::{Snapshot, Verdict};
use axum::body::Body;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use subtle::ConstantTimeEq;

use crate::audit_sink::AuditSink;
use crate::evidence::Evidence;
use crate::forward::{self, BodyFlags};
use crate::hold;
use crate::notify::Notifier;
use crate::policy_store::PolicyStore;

mod github_enrich;
mod hold_path;
#[cfg(test)]
mod hold_tests;
#[cfg(any(test, feature = "matrix-upstream"))]
pub(crate) mod pause;
#[cfg(test)]
mod tests;

/// Returned instead of a response: the connection is closed with no synthetic decision.
#[derive(Debug)]
pub struct ConnAbort;

impl std::fmt::Display for ConnAbort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection aborted after the first upstream byte")
    }
}

impl std::error::Error for ConnAbort {}

/// Shared state of the passthrough listener.
pub struct PtApp {
    pub(crate) policy: PolicyStore,
    pub(crate) audit: AuditSink,
    client: reqwest::Client,
    /// Sends approved requests: HTTP/1.1, one connection per request.
    held_client: reqwest::Client,
    /// Held requests waiting for a decision.
    pub hold: Arc<hold::Table>,
    /// Poll tokens and final statuses of the async hold mode. Empty in blocking mode.
    pub(crate) polls: Arc<crate::async_poll::PollStore>,
    /// The detached async forwards, which shutdown waits for.
    pub(crate) async_tasks: Arc<crate::async_poll::AsyncTasks>,
    /// Told about each new distinct hold entry. `None` until a notifier is configured.
    pub notifier: Option<Arc<dyn Notifier>>,
    /// Optional APNs wakeup daemon state (`#159`, `#163`). `None` when APNs is not configured.
    pub(crate) apns: Option<Arc<crate::apns_wiring::ApnsDaemonState>>,
    /// `[approval].public_base_url` without a trailing slash: the notification link is
    /// `{approval_base}/pending/{id}`.
    pub(crate) approval_base: Option<String>,
    /// Telegram buttons mode: `Some(base)` makes the notification link `{base}/view/<token>` (the
    /// no-login one-time view) and sends the approve and deny buttons. `None` is option C.
    pub(crate) view_base: Option<String>,
    /// The durable file sink of `audit.mode = "fail_closed"`. `None` is `best_effort`.
    pub(crate) durable: Option<Arc<crate::durable::DurableSink>>,
    /// Source of "now" for the option B pilot expiry (design 4.5). Tests replace it.
    pub(crate) clock: Arc<dyn Clock + Send + Sync>,
    /// Optional proxy-owned read-only credentials keyed by route name for dry-run PR enrichment.
    /// Never populated from caller `Authorization` headers.
    pub(crate) enrichment_tokens:
        std::sync::RwLock<std::collections::HashMap<String, http::HeaderValue>>,
    enrichment_tokens_generation: std::sync::atomic::AtomicU64,
    /// Optional GitHub App installation token minter (`#476`), synced with policy generation.
    pub(crate) github_app: std::sync::RwLock<Option<Arc<crate::github_app::AppTokenProvider>>>,
    github_app_generation: std::sync::atomic::AtomicU64,
    /// Bounds concurrent hold-path enrichment lookups so callers cannot exhaust
    /// the proxy's upstream budget.
    pub(crate) enrichment_slots: Arc<tokio::sync::Semaphore>,
    /// Dedicated semaphore for background dry-run enrichment lookups so dry-run bursts
    /// cannot starve real held approval cards (`#498` R2).
    pub(crate) dry_run_enrichment_slots: Arc<tokio::sync::Semaphore>,
    /// Tracks `(route_name, pr_key)` pairs with an in-flight dry-run enrichment lookup to coalesce
    /// duplicate requests for the same PR.
    pub(crate) enrichment_inflight:
        Arc<std::sync::Mutex<std::collections::HashSet<(String, String)>>>,
    /// Tracks `(route_name, target_key)` pairs with an in-flight hold-path enrichment lookup so
    /// concurrent holds on the same target share a single upstream request (`#481`).
    pub(crate) enrichment_hold_inflight: Arc<std::sync::Mutex<github_enrich::HoldInflightMap>>,
    /// Short-TTL per-target enrichment cache for hold-path lookups (`#481`, `#496`).
    pub(crate) enrichment_cache: Arc<std::sync::Mutex<github_enrich::EnrichmentCacheMap>>,
    /// Cooldown deadline after an unauthenticated GitHub API rate-limit hit (`#496`).
    pub(crate) enrichment_unauth_rate_limited_until:
        Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Observable enrichment success/failure/rate-limit counters (`#496`).
    pub(crate) enrichment_metrics: Arc<github_enrich::EnrichmentMetrics>,
    /// Bounded per-identity coalescer for `identity_cap` owner notifications. Audit records
    /// remain per-event; only owner notifications are throttled.
    pub(crate) cap_notify_limiter: Arc<std::sync::Mutex<CapNotifyLimiter>>,
    /// Startup `[direct_bind]` snapshot captured from the initial config so startup overlap
    /// banners and [`BoundTagOverrideTracker`] seeding use the exact same snapshot (`#290`).
    startup_direct_bind: Option<ap_core::config::DirectBind>,
    /// Last-known-good active `[direct_bind].require_tag_nodes` bindings maintained in memory
    /// and updated only on valid policy reloads so per-admission bypass auditing never performs
    /// synchronous disk I/O or silently drops audits on a corrupt/unreadable policy file (`#290`).
    bound_tag_bindings: Arc<
        std::sync::RwLock<
            std::collections::BTreeMap<String, Vec<crate::apns_wiring::BoundNodeTarget>>,
        >,
    >,
    #[cfg(any(test, feature = "matrix-upstream"))]
    pub(crate) pause: pause::Pause,
}

const CAP_NOTIFY_COOLDOWN: Duration = Duration::from_secs(60);
/// Short backoff applied after a failed or timed-out `identity_cap` owner notification so a
/// transient error does not silence alerts for the full 60s window while still preventing
/// unbounded immediate retry amplification.
const CAP_NOTIFY_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
const CAP_NOTIFY_MAX_IDENTITIES: usize = 256;

#[derive(Clone, Copy)]
struct LimitEntry {
    attempt: Instant,
    next_allowed: Instant,
}

/// Bounded per-identity coalescing window for `identity_cap` owner notifications.
/// Successful deliveries coalesce for `window` (60s). Failed/timed-out deliveries shorten
/// the remaining hold-off to `failure_backoff` (5s) so retries are bounded without silencing
/// an identity for the full coalescing window.
pub(crate) struct CapNotifyLimiter {
    entries: std::collections::HashMap<String, LimitEntry>,
    window: Duration,
    failure_backoff: Duration,
    max_identities: usize,
}

impl CapNotifyLimiter {
    pub(crate) fn new(window: Duration, max_identities: usize) -> Self {
        Self::with_backoff(window, CAP_NOTIFY_FAILURE_BACKOFF, max_identities)
    }

    pub(crate) fn with_backoff(
        window: Duration,
        failure_backoff: Duration,
        max_identities: usize,
    ) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            window,
            failure_backoff,
            max_identities,
        }
    }

    /// Returns `true` if a notification should be sent for `identity` at `now`, reserving the
    /// full `window` while delivery is in flight so concurrent bursts coalesce.
    pub(crate) fn should_notify(&mut self, identity: &str, now: Instant) -> bool {
        if let Some(entry) = self.entries.get(identity) {
            if now < entry.next_allowed {
                return false;
            }
        }
        if self.entries.len() >= self.max_identities && !self.entries.contains_key(identity) {
            self.entries.retain(|_, entry| now < entry.next_allowed);
            if self.entries.len() >= self.max_identities {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.next_allowed)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(
            identity.to_string(),
            LimitEntry {
                attempt: now,
                next_allowed: now + self.window,
            },
        );
        true
    }

    /// Apply `failure_backoff` after a failed or timed-out delivery, **only** if the stored
    /// attempt timestamp still matches `attempt` (so a newer attempt or success is never clobbered).
    pub(crate) fn record_failure(&mut self, identity: &str, attempt: Instant, failed_at: Instant) {
        if let Some(entry) = self.entries.get_mut(identity) {
            if entry.attempt == attempt {
                entry.next_allowed = failed_at + self.failure_backoff;
            }
        }
    }
}

impl PtApp {
    /// An app that sends approved requests through `client` too. The hold table takes its limits
    /// from the policy read at startup.
    #[cfg(test)]
    pub(crate) fn new(
        policy_path: std::path::PathBuf,
        cfg: Config,
        policy_text: &str,
        audit: AuditSink,
        client: reqwest::Client,
    ) -> Arc<PtApp> {
        let held_client = client.clone();
        Self::with_held_client(policy_path, cfg, policy_text, audit, client, held_client)
    }

    /// An app with a separate client for approved requests (see `forward::held_client`).
    pub(crate) fn with_held_client(
        policy_path: std::path::PathBuf,
        cfg: Config,
        policy_text: &str,
        audit: AuditSink,
        client: reqwest::Client,
        held_client: reqwest::Client,
    ) -> Arc<PtApp> {
        let limits = cfg
            .passthrough
            .as_ref()
            .map_or_else(default_limits, hold::Limits::from_config);
        Self::build(
            policy_path,
            cfg,
            policy_text,
            audit,
            client,
            held_client,
            limits,
        )
    }

    /// Announce new hold entries through `notifier`. Without `view_base` the link is
    /// `{base}/pending/{id}` (option C). With `view_base` the message carries the approve and
    /// deny buttons and the link is `{view_base}/view/{token}`. Called right after construction,
    /// while this is the only handle.
    pub(crate) fn set_notifier(
        app: &mut Arc<PtApp>,
        notifier: Arc<dyn Notifier>,
        base: &str,
        view_base: Option<&str>,
    ) {
        let inner = Arc::get_mut(app).expect("notifier is set before the app is shared");
        inner.notifier = Some(notifier);
        inner.approval_base = Some(base.trim_end_matches('/').to_string());
        inner.view_base = view_base.map(|v| v.trim_end_matches('/').to_string());
    }

    /// Attach optional APNs daemon state (`#159`, `#163`). Called right after construction,
    /// while this is the only handle.
    pub(crate) fn set_apns(app: &mut Arc<PtApp>, apns: Arc<crate::apns_wiring::ApnsDaemonState>) {
        Arc::get_mut(app)
            .expect("APNs state is set before the app is shared")
            .apns = Some(apns);
    }

    /// Hand the app the durable sink of `fail_closed`. Called right after construction, while this
    /// is the only handle.
    pub(crate) fn set_durable(app: &mut Arc<PtApp>, sink: Arc<crate::durable::DurableSink>) {
        Arc::get_mut(app)
            .expect("the durable sink is set before the app is shared")
            .durable = Some(sink);
    }

    /// Install proxy-owned read-only credentials for dry-run PR enrichment, keyed by route name.
    /// Called right after construction, while this is the only handle.
    pub(crate) fn set_enrichment_tokens(
        app: &mut Arc<PtApp>,
        tokens: std::collections::HashMap<String, http::HeaderValue>,
    ) {
        let gen = app.policy.current().map(|l| l.generation).unwrap_or(0);
        let inner = Arc::get_mut(app).expect("enrichment tokens are set before the app is shared");
        inner.enrichment_tokens = std::sync::RwLock::new(tokens);
        inner
            .enrichment_tokens_generation
            .store(gen, std::sync::atomic::Ordering::SeqCst);
    }

    /// Rebuild `enrichment_tokens` from `loaded.cfg.routes` when policy generation changes so
    /// removing or changing `enrichment_token_file` on reload never leaves a stale token behind
    /// (B11-F1).
    pub(crate) fn sync_enrichment_tokens(&self, loaded: &crate::policy_store::Loaded) {
        let prev = self
            .enrichment_tokens_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        if prev == loaded.generation {
            return;
        }
        let mut refreshed = std::collections::HashMap::new();
        for route in &loaded.cfg.routes {
            match load_enrichment_token_for_route(route) {
                Ok(Some(val)) => {
                    refreshed.insert(route.name.clone(), val);
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!("auth-proxy: reload enrichment_token_file skipped: {err}");
                }
            }
        }
        if let Ok(mut guard) = self.enrichment_tokens.write() {
            *guard = refreshed;
            self.enrichment_tokens_generation
                .store(loaded.generation, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Install a pre-built GitHub App token provider (used by unit/integration tests).
    #[cfg(test)]
    pub(crate) fn set_github_app_provider(
        &self,
        provider: Arc<crate::github_app::AppTokenProvider>,
        generation: u64,
    ) {
        let mut guard = self
            .github_app
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(provider);
        self.github_app_generation
            .store(generation, Ordering::Release);
    }

    pub(crate) fn sync_github_app(&self, loaded: &crate::policy_store::Loaded) {
        self.sync_github_app_with_loader(loaded, crate::github_app::AppTokenProvider::from_config);
    }

    pub(crate) fn sync_github_app_with_loader<F>(
        &self,
        loaded: &crate::policy_store::Loaded,
        loader: F,
    ) where
        F: FnOnce(
            &ap_core::config::GitHubApp,
        )
            -> Result<crate::github_app::AppTokenProvider, crate::github_app::AppTokenError>,
    {
        if self.github_app_generation.load(Ordering::Acquire) == loaded.generation {
            return;
        }
        let (next, pin_generation) = match loaded.cfg.github_app.as_ref() {
            Some(cfg) => {
                match loader(cfg) {
                    Ok(p) => (Some(Arc::new(p)), true),
                    Err(e) => {
                        // Do NOT pin `github_app_generation` on init failure so the next request
                        // retries initialization cleanly once the key file is fixed.
                        let line = serde_json::json!({
                            "event": "github_app_init_failed",
                            "code": e.code_str(),
                            "policy_generation": loaded.generation,
                        })
                        .to_string();
                        self.audit.write_line(&format!("{line}\n"));
                        eprintln!("auth-proxy: failed to initialize [github_app] provider: {e}");
                        (None, false)
                    }
                }
            }
            None => (None, true),
        };
        let mut guard = self
            .github_app
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Re-check generation AFTER acquiring the write lock so a slower failing init can NEVER
        // clobber a provider that was already pinned by a concurrent successful init (B4 F1).
        if self.github_app_generation.load(Ordering::Acquire) >= loaded.generation {
            return;
        }
        *guard = next;
        if pin_generation {
            self.github_app_generation
                .store(loaded.generation, Ordering::Release);
        }
    }

    pub(crate) fn github_app_provider(
        &self,
        loaded: &crate::policy_store::Loaded,
    ) -> Option<Arc<crate::github_app::AppTokenProvider>> {
        self.sync_github_app(loaded);
        self.github_app
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn current_github_app_provider(
        &self,
    ) -> Option<Arc<crate::github_app::AppTokenProvider>> {
        if let Some(loaded) = self.policy.current() {
            self.sync_github_app(&loaded);
        }
        self.github_app
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn clear_github_app(&self) {
        let mut guard = self
            .github_app
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
        self.github_app_generation.store(0, Ordering::Release);
    }

    fn clear_enrichment_tokens(&self) {
        if let Ok(mut guard) = self.enrichment_tokens.write() {
            guard.clear();
            self.enrichment_tokens_generation
                .store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Return the proxy-owned read-only enrichment credential for `route` iff `route` currently
    /// configures `enrichment_token_file` AND a matching token is loaded for the live policy
    /// generation. Always returns `None` when `route.enrichment_token_file` is `None`.
    pub(crate) fn enrichment_token_for_route(
        &self,
        route: &ap_core::config::Route,
    ) -> Option<http::HeaderValue> {
        route.enrichment_token_file.as_ref()?;
        if let Some(loaded) = self.policy.current() {
            self.sync_enrichment_tokens(&loaded);
        }
        self.enrichment_tokens
            .read()
            .ok()?
            .get(&route.name)
            .cloned()
    }

    /// One non-gating record of a held request. In `fail_closed` it goes to the durable file on
    /// the non-waiting path (4.7); otherwise to the sink, exactly as before.
    pub(crate) fn hold_record(&self, rec: &HoldRec) {
        match &self.durable {
            Some(d) => match crate::durable::record::Record::from_hold(rec) {
                Ok(r) => d.append_non_waiting(r),
                Err(_) => d.count_dropped(),
            },
            None => self.audit.write_hold(rec),
        }
    }

    /// A `deny` line written from inside the hold path. In `fail_closed` it goes to the durable
    /// file through the deny bucket (4A item 2); otherwise to the sink, exactly as before.
    pub(crate) fn hold_deny(&self, rec: &AuditRec) {
        match &self.durable {
            Some(d) => match crate::durable::record::Record::from_deny(
                rec,
                crate::durable::record::Pipeline::Passthrough,
            ) {
                Ok(r) => d.append_deny(r),
                Err(_) => d.count_dropped(),
            },
            None => self.audit.write_rec(rec),
        }
    }

    /// Replace the clock that the option B pilot expiry reads. Called right after construction,
    /// while this is the only handle.
    #[cfg(test)]
    pub(crate) fn set_clock(app: &mut Arc<PtApp>, clock: Arc<dyn Clock + Send + Sync>) {
        Arc::get_mut(app)
            .expect("clock is set before the app is shared")
            .clock = clock;
    }

    /// One step of the policy-reload watch (design 3.9), run about once a second. The policy is
    /// re-read if its file changed. A file that is gone or no longer valid drops every pending
    /// hold; a valid file drops every hold the new policy no longer yields `hold` for (identity,
    /// route, method or path). Returns the number dropped. Entries already approved are past the table and are not touched.
    pub fn reload_tick(&self) -> usize {
        match self.policy.current() {
            None => {
                self.clear_enrichment_tokens();
                self.clear_github_app();
                self.hold.drop_all()
            }
            Some(l) => {
                self.sync_enrichment_tokens(&l);
                self.sync_github_app(&l);
                self.hold
                    .drop_unless(|identity, req| still_held(&l.snap, identity, req))
            }
        }
    }

    /// Whether the policy in force now still holds `req` for `identity`, for the same upstream,
    /// and a token identity is still inside its pilot window. Reads the policy at the call. No
    /// valid policy answers `false`.
    pub(crate) fn still_holds(&self, identity: &str, req: &hold::HeldRequest) -> bool {
        self.policy.current().is_some_and(|l| {
            still_held(&l.snap, identity, req)
                && !token_expired(&l.cfg, identity, self.clock.now())
                && token_bound(&l.cfg, identity, req)
        })
    }

    /// The snapshot of the policy in force now, for the approval plane's re-check.
    pub fn policy_source(self: &Arc<Self>) -> crate::approval::PolicySource {
        let app = Arc::clone(self);
        Arc::new(move || app.policy.current().map(|l| l.snap))
    }

    /// Current `[direct_bind]` allowlist as a live [`BindingPolicy`], re-read from `policy.toml`
    /// on every call so revocations, clearing the allowlist, and disabling `[direct_bind]` take
    /// effect without restart (`#175`).
    ///
    /// Returns `None` (fail closed) when the policy cannot be read or validated, `[direct_bind]`
    /// is missing or disabled, or the normalized allowlist (`require_users` and `require_tags`)
    /// is empty (preventing `binding_decision` from treating an empty policy as `no-binding`).
    ///
    /// Note: `direct_bind.require_tag_nodes` is enforced on the `[direct_bind]` listener only;
    /// bound tags are stripped from inherited APNs `require_tags` by default (`#290`). Deployments
    /// using `require_tag_nodes` without other `require_users`/`require_tags` entries must set
    /// `SENTINEL_APNS_REQUIRE_USERS` or `SENTINEL_APNS_REQUIRE_TAGS` explicitly (overlapping
    /// `SENTINEL_APNS_REQUIRE_TAGS` overrides leave a loud startup, reload, and per-admission audit
    /// trail).
    pub fn direct_bind_policy_source(self: &Arc<Self>) -> crate::apns_wiring::BindingPolicySource {
        let result_src = self.direct_bind_policy_result_source();
        Arc::new(move || (result_src)().ok())
    }

    /// Same as [`PtApp::direct_bind_policy_source`], but returns a secret-free
    /// [`crate::apns_wiring::PolicyUnavailableReason`] describing why the policy failed closed so
    /// APNs enforce audit records can distinguish disabled/load-failure from bound-tag filtering.
    pub fn direct_bind_policy_result_source(
        self: &Arc<Self>,
    ) -> crate::apns_wiring::BindingPolicyResultSource {
        use crate::apns_wiring::PolicyUnavailableReason;
        let app = Arc::clone(self);
        Arc::new(move || {
            let snap = app
                .policy
                .current()
                .ok_or(PolicyUnavailableReason::PolicyLoadFailed)?;
            let d = snap
                .cfg
                .direct_bind
                .as_ref()
                .ok_or(PolicyUnavailableReason::DirectBindMissing)?;
            if !d.enabled {
                return Err(PolicyUnavailableReason::DirectBindDisabled);
            }
            // Check whether any non-blank allowlist entries exist before bound-tag filtering so
            // audit records can distinguish an empty allowlist from all tags being filtered out.
            let raw_policy = oab_tailnet_identity::BindingPolicy::new(
                oab_tailnet_identity::WhoIsMode::Enforce,
                true,
                d.require_users.iter(),
                d.require_tags.iter(),
            );
            if raw_policy.require_users.is_empty() && raw_policy.require_tags.is_empty() {
                return Err(PolicyUnavailableReason::AllowlistEmpty);
            }
            // Defense in depth: even if a config bypassed validation, never let a tag bound
            // by `require_tag_nodes` be admitted via legacy tag-only `require_tags`.
            // Uses the shared `oab_tailnet_identity::normalize_tag` helper (#290).
            let bound_tags: std::collections::HashSet<String> = d
                .require_tag_nodes
                .iter()
                .map(|b| oab_tailnet_identity::normalize_tag(&b.tag))
                .filter(|t| !t.is_empty())
                .collect();
            let effective_tags = d
                .require_tags
                .iter()
                .filter(|t| !bound_tags.contains(&oab_tailnet_identity::normalize_tag(t)));
            let policy = oab_tailnet_identity::BindingPolicy::new(
                oab_tailnet_identity::WhoIsMode::Enforce,
                true,
                d.require_users.iter(),
                effective_tags,
            );
            if policy.require_users.is_empty() && policy.require_tags.is_empty() {
                // Precedence: if a non-empty allowlist field normalized to empty (invalid binding),
                // report `AllowlistEmpty` rather than `AllTagsFilteredByBindings`.
                if raw_policy.has_invalid_binding() {
                    return Err(PolicyUnavailableReason::AllowlistEmpty);
                }
                return Err(PolicyUnavailableReason::AllTagsFilteredByBindings);
            }
            Ok(policy)
        })
    }

    /// In-memory resolver returning the last-known-good active `[direct_bind].require_tag_nodes`
    /// bindings grouped by normalized tag (`oab_tailnet_identity::normalize_tag`), used for
    /// per-admission APNs bound-tag override auditing (`#290`).
    ///
    /// Reads only from the in-memory snapshot seeded at startup and refreshed by the policy reload
    /// hook on valid reloads — never performs synchronous disk I/O per admission and retains the
    /// last-known-good bindings if a subsequent disk reload fails.
    pub fn bound_tag_bindings_source(
        self: &Arc<Self>,
    ) -> crate::apns_wiring::BoundTagBindingsSource {
        let bindings = Arc::clone(&self.bound_tag_bindings);
        Arc::new(move || {
            bindings
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        })
    }

    /// Installs a policy-reload watcher that detects newly introduced overlaps between static
    /// `SENTINEL_APNS_REQUIRE_TAGS` and `[direct_bind].require_tag_nodes` on `policy.toml`
    /// reloads, emitting a loud WARN banner and a structured audit record (`#290`).
    ///
    /// Seeds [`crate::apns_wiring::BoundTagOverrideTracker`] from the exact startup policy snapshot
    /// used for the startup banner and reconciles any reload that already landed before hook
    /// registration.
    pub fn watch_apns_bound_tag_overrides(
        &self,
        env_tags: &[String],
        audit: Option<crate::apns_wiring::ApnsEnforceAuditSink>,
        on_warning: Option<crate::apns_wiring::BoundTagWarningSink>,
    ) {
        let tracker = Arc::new(crate::apns_wiring::BoundTagOverrideTracker::new(
            env_tags,
            self.startup_direct_bind.as_ref(),
        ));
        let handle_loaded: Arc<dyn Fn(&crate::policy_store::Loaded) + Send + Sync> =
            Arc::new(move |loaded: &crate::policy_store::Loaded| {
                let new_overlaps = tracker.diff_reload(loaded.cfg.direct_bind.as_ref());
                if new_overlaps.is_empty() {
                    return;
                }
                let banner = crate::apns_wiring::format_bound_tag_override_reload_banner(
                    &new_overlaps,
                    loaded.generation,
                );
                match on_warning.as_ref() {
                    Some(cb) => cb(&banner),
                    None => eprintln!("{banner}"),
                }
                crate::apns_wiring::emit_bound_tag_override_reload_audit(
                    audit.as_ref(),
                    loaded.generation,
                    &new_overlaps,
                );
            });
        self.policy
            .add_policy_reloaded_hook(Arc::clone(&handle_loaded));
        if let Some(cached) = self.policy.cached_loaded() {
            if cached.generation > 1 {
                handle_loaded(&cached);
            }
        }
    }

    pub(crate) fn build(
        policy_path: std::path::PathBuf,
        cfg: Config,
        policy_text: &str,
        audit: AuditSink,
        client: reqwest::Client,
        held_client: reqwest::Client,
        limits: hold::Limits,
    ) -> Arc<PtApp> {
        let startup_direct_bind = cfg.direct_bind.clone();
        let bound_tag_bindings = Arc::new(std::sync::RwLock::new(
            crate::apns_wiring::active_bound_tags(startup_direct_bind.as_ref()),
        ));
        let policy = PolicyStore::new(policy_path, cfg, policy_text);
        let bindings_slot = Arc::clone(&bound_tag_bindings);
        policy.add_policy_reloaded_hook(Arc::new(move |loaded| {
            let next = crate::apns_wiring::active_bound_tags(loaded.cfg.direct_bind.as_ref());
            let mut guard = bindings_slot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = next;
        }));
        Arc::new(PtApp {
            policy,
            audit,
            client,
            held_client,
            hold: Arc::new(hold::Table::new(limits)),
            polls: Arc::default(),
            async_tasks: Arc::default(),
            notifier: None,
            apns: None,
            approval_base: None,
            view_base: None,
            durable: None,
            clock: Arc::new(SystemClock),
            enrichment_tokens: std::sync::RwLock::new(std::collections::HashMap::new()),
            enrichment_tokens_generation: std::sync::atomic::AtomicU64::new(0),
            github_app: std::sync::RwLock::new(None),
            github_app_generation: std::sync::atomic::AtomicU64::new(0),
            enrichment_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ENRICHMENTS)),
            dry_run_enrichment_slots: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_ENRICHMENTS,
            )),
            enrichment_inflight: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            enrichment_hold_inflight: Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            enrichment_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            enrichment_unauth_rate_limited_until: Arc::new(std::sync::Mutex::new(None)),
            enrichment_metrics: Arc::new(github_enrich::EnrichmentMetrics::new()),
            cap_notify_limiter: Arc::new(std::sync::Mutex::new(CapNotifyLimiter::new(
                CAP_NOTIFY_COOLDOWN,
                CAP_NOTIFY_MAX_IDENTITIES,
            ))),
            startup_direct_bind,
            bound_tag_bindings,
            #[cfg(any(test, feature = "matrix-upstream"))]
            pause: pause::Pause::new(),
        })
    }
}

fn load_enrichment_token_for_route(
    r: &ap_core::config::Route,
) -> Result<Option<http::HeaderValue>, String> {
    let Some(ref path) = r.enrichment_token_file else {
        return Ok(None);
    };
    let secret = crate::notify::read_secret_file(std::path::Path::new(path))
        .map_err(|e| format!("route {:?} enrichment_token_file: {e}", r.name))?;
    let mut val = http::HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|_| {
        format!(
            "route {:?} enrichment_token_file: invalid header value",
            r.name
        )
    })?;
    val.set_sensitive(true);
    Ok(Some(val))
}

/// Read configured per-route `enrichment_token_file` secrets at startup.
pub(crate) fn load_enrichment_tokens(
    routes: &[ap_core::config::Route],
) -> Result<std::collections::HashMap<String, http::HeaderValue>, String> {
    let mut tokens = std::collections::HashMap::new();
    for r in routes {
        if let Some(val) = load_enrichment_token_for_route(r)? {
            tokens.insert(r.name.clone(), val);
        }
    }
    Ok(tokens)
}

/// Whether `snap` still holds this request: the route exists, still names the upstream (scheme,
/// host, port) and the forwarding settings the request was built with, and the identity's grants
/// give `hold` for its method and route-relative path. Anything else (no grant, an allow, a
/// deny, another destination) means the permission the owner reviewed is gone.
pub(crate) fn still_held(snap: &Snapshot, identity: &str, req: &hold::HeldRequest) -> bool {
    snap.route(&req.route)
        .is_some_and(|r| hold::Upstream::from_route(r) == req.upstream)
        && matches!(
            snap.evaluate_verdict_with_body(
                identity,
                &req.route,
                &req.method,
                &req.path,
                Some(&req.body),
            ),
            Ok(Verdict::Hold)
        )
}

fn default_limits() -> hold::Limits {
    hold::Limits {
        hold: Duration::from_secs(120),
        max_total: 32,
        max_per_identity: 4,
        cooldown: Duration::from_secs(60),
    }
}

/// What the audit line knows so far. The caller key and `Authorization` never enter it.
pub(crate) struct Trail {
    started: Instant,
    method: String,
    identity: String,
    pub(crate) route: Option<String>,
    pub(crate) path: String,
    evidence: Option<Evidence>,
    pub(crate) peer: Option<PeerAudit>,
}

impl Trail {
    fn new(method: &str) -> Trail {
        Trail {
            started: Instant::now(),
            method: method.to_string(),
            identity: String::new(),
            route: None,
            path: String::new(),
            evidence: None,
            peer: None,
        }
    }

    pub(crate) fn rec(&self, decision: &'static str, code: Option<&str>, status: u16) -> AuditRec {
        AuditRec {
            identity: self.identity.clone(),
            session: None,
            generation: None,
            route: self.route.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            aws_target: None,
            decision,
            code: code.map(str::to_string),
            status,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            bytes_sent: None,
            peer: self.peer.clone(),
        }
    }

    fn write_evidence(&self, audit: &AuditSink, status: u16) {
        if let Some(e) = &self.evidence {
            let mut e = e.clone();
            e.status = status;
            e.route.clone_from(&self.route);
            e.path.clone_from(&self.path);
            audit.write_line(&e.to_json_line());
        }
    }
}

impl std::fmt::Debug for Trail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trail")
            .field("method", &self.method)
            .field("identity", &self.identity)
            .field("route", &self.route)
            .field("path", &self.path)
            .finish()
    }
}

/// A gate refusal: audit line, evidence line, status, `X-AP-Decision` and JSON body.
pub(crate) fn format_identity_cap_log(
    identity: &str,
    route: &str,
    method: &str,
    path: &str,
) -> String {
    format!(
        "auth-proxy: identity_cap_denied identity={identity} route={route} method={method} path={path}"
    )
}

fn notify_identity_cap(app: &PtApp, trail: &Trail) {
    let route = trail.route.as_deref().unwrap_or("-");
    // Always emit a concise, non-sensitive stderr log line (no request body/headers/secrets).
    // Audit records are emitted per-event by the caller before invoking this helper.
    eprintln!(
        "{}",
        format_identity_cap_log(&trail.identity, route, &trail.method, &trail.path)
    );
    let Some(notifier) = app.notifier.clone() else {
        return;
    };
    let attempt = Instant::now();
    let allowed = app
        .cap_notify_limiter
        .lock()
        .map(|mut l| l.should_notify(&trail.identity, attempt))
        .unwrap_or(false);
    if !allowed {
        return;
    }
    let limiter = Arc::clone(&app.cap_notify_limiter);
    let identity = trail.identity.clone();
    let approval_url = app.approval_base.clone().unwrap_or_default();
    let method = trail.method.clone();
    let host = route.to_string();
    let path = trail.path.clone();
    let request_id = format!("cap-{}", crate::hold::digest::random_hex(6));
    let text = "Request rejected: identity_cap reached for this caller.";
    let _ = tokio::spawn(async move {
        let summary = crate::notify::RequestSummary {
            method: &method,
            host: &host,
            path: &path,
        };
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            notifier.notify(&request_id, text, summary, &approval_url, None),
        )
        .await;
        if !matches!(res, Ok(Ok(()))) {
            if let Ok(mut l) = limiter.lock() {
                l.record_failure(&identity, attempt, Instant::now());
            }
            eprintln!("auth-proxy: identity_cap_notify_failed request_id={request_id}");
        }
    });
}

pub(crate) fn refuse(app: &PtApp, trail: &Trail, code: Code) -> Response<Body> {
    let (status, _, _) = render_passthrough(code);
    app.audit
        .write_rec(&trail.rec("deny", Some(code.code_str()), status));
    trail.write_evidence(&app.audit, status);
    if code == Code::IdentityCap {
        notify_identity_cap(app, trail);
    }
    refusal_response(code)
}

/// A refusal from inside the hold path: like [`refuse`], but the `deny` line goes to the durable
/// file in `fail_closed` (3.3 stage 1 placement). The evidence line stays on stdout.
pub(crate) fn refuse_held(app: &PtApp, trail: &Trail, code: Code) -> Response<Body> {
    let (status, _, _) = render_passthrough(code);
    app.hold_deny(&trail.rec("deny", Some(code.code_str()), status));
    trail.write_evidence(&app.audit, status);
    if code == Code::IdentityCap {
        notify_identity_cap(app, trail);
    }
    refusal_response(code)
}

/// The answer for a refusal, without any audit line.
pub(crate) fn refusal_response(code: Code) -> Response<Body> {
    let (status, decision, body) = render_passthrough(code);
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r.headers_mut()
        .insert(DECISION_HEADER, HeaderValue::from_static(decision.as_str()));
    r
}

/// How to drain an unread request body before a refusal (design 3.4 step 1).
pub(crate) struct Drain {
    max: u64,
    total: Duration,
    skip: bool,
}

impl Drain {
    /// `skip` when no body will arrive: none declared, or `Expect: 100-continue` (hyper has not
    /// sent `100 Continue`, so the client is waiting and the drain would only run out its timer).
    pub(crate) fn new(
        headers: &http::HeaderMap,
        declared: Option<u64>,
        pt: &ap_core::config::Passthrough,
    ) -> Drain {
        let has_body =
            headers.contains_key(header::TRANSFER_ENCODING) || declared.is_some_and(|n| n > 0);
        let expect = headers
            .get_all(header::EXPECT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.trim().eq_ignore_ascii_case("100-continue"));
        Drain {
            max: pt.held_body_max_bytes,
            total: Duration::from_secs(pt.body_read_secs),
            skip: !has_body || expect,
        }
    }

    async fn run(&self, body: Body) {
        if !self.skip {
            forward::drain_body(body, self.max, self.total).await;
        }
    }
}

/// A refusal for a request whose body has not been read: drain it first, so a client still
/// writing can read the answer instead of seeing a reset.
pub(crate) async fn refuse_unread(
    app: &PtApp,
    trail: &Trail,
    code: Code,
    body: Body,
    drain: &Drain,
) -> Response<Body> {
    drain.run(body).await;
    refuse(app, trail, code)
}

/// [`refuse_unread`] for a refusal from inside the hold path (see [`refuse_held`]).
pub(crate) async fn refuse_unread_held(
    app: &PtApp,
    trail: &Trail,
    code: Code,
    body: Body,
    drain: &Drain,
) -> Response<Body> {
    drain.run(body).await;
    refuse_held(app, trail, code)
}

/// A failure after the first upstream request byte: one audit line, then the caller's
/// connection is closed with no synthetic answer.
fn abort(app: &PtApp, trail: &Trail, code: &str) -> ConnAbort {
    app.audit.write_rec(&trail.rec("allow", Some(code), 0));
    trail.write_evidence(&app.audit, 0);
    ConnAbort
}

/// The caller whose key hashes to the presented key. Every identity is compared, so the time
/// taken does not show which identity matched.
fn caller_identity<'a>(cfg: &'a Config, caller_key: &str) -> Option<&'a Identity> {
    let presented = sha256_hex(caller_key);
    let mut found = None;
    for id in &cfg.identities {
        let Some(expected) = &id.caller_key_sha256 else {
            continue;
        };
        let same: bool = presented.as_bytes().ct_eq(expected.as_bytes()).into();
        if same && found.is_none() {
            found = Some(id);
        }
    }
    found
}

/// The caller whose `authorization_sha256` matches the presented `Authorization` header value.
///
/// Exact hash contract: SHA-256 of the exact UTF-8 bytes of the full `Authorization` header value
/// (case-sensitive, including the scheme prefix such as `"Bearer "`, no trailing newline).
/// Uses `std::str::from_utf8(v.as_bytes())` instead of `HeaderValue::to_str()`, so valid
/// non-ASCII UTF-8 bytes are accepted strictly per contract while invalid UTF-8 is rejected with
/// `401 caller_rejected`. Requires the header to appear exactly once. Every identity with
/// `authorization_sha256` is compared in constant time so timing does not reveal which matched.
/// The header value is never logged or exposed in error bodies.
fn authorization_identity<'a>(cfg: &'a Config, headers: &http::HeaderMap) -> Option<&'a Identity> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = match (values.next(), values.next()) {
        (Some(v), None) => std::str::from_utf8(v.as_bytes()).ok()?,
        _ => return None,
    };
    let presented = sha256_hex(value);
    let mut found = None;
    for id in &cfg.identities {
        let Some(expected) = &id.authorization_sha256 else {
            continue;
        };
        let same: bool = presented.as_bytes().ct_eq(expected.as_bytes()).into();
        if same && found.is_none() {
            found = Some(id);
        }
    }
    found
}

/// Whether the presented `Authorization` header value (or its credential portion after the
/// scheme prefix, e.g. `Bearer <token>`) is repeated in the route-relative path or query in any
/// percent-encoded spelling.
fn authorization_echoed(headers: &http::HeaderMap, path: &str, query: Option<&str>) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
    else {
        return false;
    };
    let echoes = |needle: &str| {
        !needle.is_empty()
            && (canon::echoes_caller_key(path, needle)
                || query.is_some_and(|q| canon::echoes_caller_key(q, needle)))
    };
    if echoes(value) {
        return true;
    }
    if let Some((_, credential)) = value.split_once(' ') {
        let credential = credential.trim_start();
        if echoes(credential) {
            return true;
        }
    }
    false
}

/// Whether `identity` is an option B token identity whose last accepted second has passed at `now`.
fn token_expired(cfg: &Config, identity: &str, now: u64) -> bool {
    cfg.token_identities
        .iter()
        .any(|t| t.name == identity && t.expired_at(now))
}

/// Whether a token identity's held request still carries the token the policy binds to it. The
/// held `Authorization` value must be the only one and hash, as admission hashed it, to the
/// identity's current `token_sha256`. A keyed hold has no token identity and passes, unless it was
/// admitted with a token: then the token identity must still exist under the same name, or the
/// hold is refused.
fn token_bound(cfg: &Config, identity: &str, req: &hold::HeldRequest) -> bool {
    let Some(token) = cfg.token_identities.iter().find(|t| t.name == identity) else {
        return !req.token_admitted;
    };
    let mut values = req
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(header::AUTHORIZATION.as_str()))
        .map(|(_, v)| v);
    let value = match (values.next(), values.next()) {
        (Some(v), None) => v,
        _ => return false,
    };
    let Ok(value) = http::HeaderValue::from_bytes(value) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let presented = sha256_hex(value);
    presented
        .as_bytes()
        .ct_eq(token.token_sha256.as_bytes())
        .into()
}

/// Whether the pilot token is repeated in the route-relative path or the query, in any percent-encoded
/// spelling. The token is the `Authorization` value without its `Bot ` scheme, and the same
/// detection that checks the caller key applies to it.
fn token_echoed(headers: &http::HeaderMap, path: &str, query: Option<&str>) -> bool {
    let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let token = value.strip_prefix("Bot ").unwrap_or(value);
    canon::echoes_caller_key(path, token)
        || query.is_some_and(|q| canon::echoes_caller_key(q, token))
}

/// Rewrite GHES paths (`/api/v3/...`, `POST /api/graphql`) to `/github/...` only when the
/// policy defines a `github` route and does not explicitly define an `api` route.
fn maybe_rewrite_ghes_path(snap: &Snapshot, method: &Method, path: &str) -> Option<String> {
    if snap.route("github").is_some() && snap.route("api").is_none() {
        canon::rewrite_ghes_alias(method.as_str(), path)
    } else {
        None
    }
}

/// Option B (design 4.5): the token identity that a request with no caller key presents. The
/// `Authorization` value must be the single one and hash to the token bound to this route, the
/// day must be inside the pilot window, and the policy must give `hold` for that identity on this
/// request. Anything else is `caller_rejected`, the answer a missing caller key gets.
fn pilot_identity(
    cfg: &Config,
    snap: &Snapshot,
    path: &str,
    method: &Method,
    headers: &http::HeaderMap,
    now: u64,
) -> Result<String, Code> {
    let (route, rel) = canon::parse_route_path(path).map_err(|_| Code::CallerRejected)?;
    let token = cfg
        .token_identities
        .iter()
        .find(|t| t.route == route)
        .ok_or(Code::CallerRejected)?;
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = match (values.next(), values.next()) {
        (Some(v), None) => v.to_str().map_err(|_| Code::CallerRejected)?,
        _ => return Err(Code::CallerRejected),
    };
    let presented = sha256_hex(value);
    let same: bool = presented
        .as_bytes()
        .ct_eq(token.token_sha256.as_bytes())
        .into();
    if !same || token.expired_at(now) {
        return Err(Code::CallerRejected);
    }
    match snap.evaluate_verdict(&token.name, route, method.as_str(), &rel) {
        Ok(Verdict::Hold) => Ok(token.name.clone()),
        _ => Err(Code::CallerRejected),
    }
}

/// What the stream audit writes when the response ends.
enum End {
    /// An allowed request: the single `allow` line.
    Allow,
    /// An approved request: a `completed` transition, unless the upstream reset.
    Held(Box<hold_path::HeldEnd>),
}

/// Writes the final line when the response body ends, or when the client drops it.
struct StreamAudit {
    app: Arc<PtApp>,
    trail: Trail,
    status: u16,
    reset: bool,
    end: End,
}

impl Drop for StreamAudit {
    fn drop(&mut self) {
        match &self.end {
            End::Allow => {
                let code = self.reset.then_some("upstream_reset");
                self.app
                    .audit
                    .write_rec(&self.trail.rec("allow", code, self.status));
            }
            End::Held(h) => {
                if !self.reset {
                    self.app.hold_record(&h.completed(self.status));
                }
            }
        }
        self.trail.write_evidence(&self.app.audit, self.status);
    }
}

fn audited<S>(
    stream: S,
    audit: StreamAudit,
    deadline: Instant,
    idle: Duration,
) -> impl Stream<Item = Result<Bytes, io::Error>>
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + Unpin + 'static,
{
    futures_util::stream::unfold(
        (Box::pin(stream), audit, false),
        move |(mut s, mut a, done)| async move {
            if done {
                return None;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = left.min(idle);
            match tokio::time::timeout(wait, s.next()).await {
                Ok(Some(Ok(bytes))) => Some((Ok(bytes), (s, a, false))),
                Ok(Some(Err(e))) => {
                    a.reset = true;
                    Some((Err(io::Error::other(e)), (s, a, true)))
                }
                Ok(None) => None,
                Err(_) => {
                    a.reset = true;
                    Some((
                        Err(io::Error::new(io::ErrorKind::TimedOut, "upstream stalled")),
                        (s, a, true),
                    ))
                }
            }
        },
    )
}

/// Handle one request on the public listener.
pub async fn handle(app: Arc<PtApp>, req: Request<Body>) -> Result<Response<Body>, ConnAbort> {
    handle_inner(app, req, None).await
}

/// Handle one request on the direct-bind listener with transport-verified tailnet peer identity.
pub async fn handle_with_peer(
    app: Arc<PtApp>,
    req: Request<Body>,
    peer: PeerAudit,
) -> Result<Response<Body>, ConnAbort> {
    handle_inner(app, req, Some(peer)).await
}

pub(crate) async fn handle_inner(
    app: Arc<PtApp>,
    req: Request<Body>,
    peer: Option<PeerAudit>,
) -> Result<Response<Body>, ConnAbort> {
    let (mut parts, body) = req.into_parts();
    let mut trail = Trail::new(parts.method.as_str());
    trail.peer = peer;

    // 1. CONNECT and Upgrade.
    if parts.method == Method::CONNECT {
        return Ok(refuse(&app, &trail, Code::ConnectRefused));
    }
    if parts.headers.contains_key(header::UPGRADE) {
        return Ok(refuse(&app, &trail, Code::WebsocketUnsupported));
    }

    // 2. Policy snapshot, which also holds the public authority.
    let Some(policy) = app.policy.current() else {
        return Ok(refuse(&app, &trail, Code::PolicyUnavailable));
    };
    let Some(pt) = policy.cfg.passthrough.as_ref() else {
        return Ok(refuse(&app, &trail, Code::PolicyUnavailable));
    };

    // Async hold mode (any route with `hold_mode = "async"`): `GET /poll/<token>` is answered before any authentication, because the
    // token is its only credential and the answer must not depend on the headers sent.
    if policy
        .cfg
        .routes
        .iter()
        .any(|r| r.hold_mode == HoldMode::Async)
    {
        if let Some(token) = parts.uri.path().strip_prefix("/poll/") {
            if parts.method != Method::GET || token.is_empty() || token.contains('/') {
                return Ok(crate::async_poll::not_found());
            }
            return Ok(crate::async_poll::poll(
                &app.polls,
                app.clock.as_ref(),
                token,
                parts.uri.query(),
            )
            .await);
        }
    }

    // 3. Canonical request target, host and path.
    // On the direct-bind listener, pin to `direct_bind.public_authority` when configured (e.g.
    // `gate.example.test:8444`), falling back to `passthrough.public_authority`. Legacy loopback
    // always pins to `passthrough.public_authority`. Both checks remain byte-exact.
    let expected_authority = if trail.peer.is_some() {
        policy
            .cfg
            .direct_bind
            .as_ref()
            .and_then(|d| d.public_authority.as_deref())
            .unwrap_or(&pt.public_authority)
    } else {
        &pt.public_authority
    };
    if let Err(code) = canon::check_origin_form(
        &parts.uri,
        &parts.headers,
        parts.version,
        expected_authority,
    ) {
        return Ok(refuse(&app, &trail, code));
    }
    if canon::path_ambiguous_passthrough(parts.uri.path()) {
        return Ok(refuse(&app, &trail, Code::PathAmbiguous));
    }
    // 4. Framing.
    if canon::framing_refused(&parts.headers, &pt.caller_key_header) {
        return Ok(refuse(&app, &trail, Code::FramingRefused));
    }

    // 5. Caller key: from its header OR from a `/ap/<caller-key>/` path prefix, exactly one.
    // Mark every header value sensitive first so no Debug print of the request or its headers
    // can show it. The prefix is stripped here: everything after this point sees `eff_path`.
    let mut header_present = false;
    if let Ok(name) = http::HeaderName::from_bytes(pt.caller_key_header.as_bytes()) {
        if let http::header::Entry::Occupied(mut e) = parts.headers.entry(name) {
            header_present = true;
            for v in e.iter_mut() {
                v.set_sensitive(true);
            }
        }
    }
    let path_form = parts.uri.path().starts_with("/ap/");
    if header_present && path_form {
        return Ok(refuse(&app, &trail, Code::CallerKeyAmbiguous));
    }
    if let http::header::Entry::Occupied(mut e) = parts.headers.entry(header::AUTHORIZATION) {
        for v in e.iter_mut() {
            v.set_sensitive(true);
        }
    }
    // When no caller key is presented (neither header nor `/ap/<key>/` path form), first check
    // `[[identity]].authorization_sha256`, then Option B pilot `[[token_identity]]` (design 4.5).
    // When a caller key IS explicitly presented, never fall back to `authorization_sha256`.
    let keyless = !path_form && !header_present;
    let (identity_name, eff_path, key_echoed, token_admitted) = if keyless {
        // Refuse duplicate Authorization headers explicitly before admission (matching step 7 for
        // keyed requests) so operators get `400 authorization_duplicate` instead of falling
        // through to `401 caller_rejected`.
        if parts.headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
            return Ok(refuse(&app, &trail, Code::AuthorizationDuplicate));
        }
        if let Some(identity) = authorization_identity(&policy.cfg, &parts.headers) {
            let echoed = authorization_echoed(&parts.headers, parts.uri.path(), parts.uri.query());
            (
                identity.name.clone(),
                parts.uri.path().to_string(),
                echoed,
                false,
            )
        } else {
            let pilot_path = maybe_rewrite_ghes_path(&policy.snap, &parts.method, parts.uri.path());
            let pilot_path_ref = pilot_path.as_deref().unwrap_or(parts.uri.path());
            match pilot_identity(
                &policy.cfg,
                &policy.snap,
                pilot_path_ref,
                &parts.method,
                &parts.headers,
                app.clock.now(),
            ) {
                Ok(name) => {
                    let echoed = token_echoed(&parts.headers, parts.uri.path(), parts.uri.query());
                    (
                        name,
                        pilot_path.unwrap_or_else(|| parts.uri.path().to_string()),
                        echoed,
                        true,
                    )
                }
                Err(code) => return Ok(refuse(&app, &trail, code)),
            }
        }
    } else {
        let (key, eff_path) = if path_form {
            // `parse_ap_path` validates the prefix. Whatever follows the key, byte for byte, is the
            // path the rest of the pipeline sees.
            let path = parts.uri.path();
            let key = match canon::parse_ap_path(path) {
                Ok(ap) => ap.caller_key,
                // The key is well formed but the route segment is empty: authenticate the key
                // first, so an unknown key is still 401; `/` then names no route.
                Err(Code::RouteUnknown) => path
                    .strip_prefix("/ap/")
                    .and_then(|r| r.split('/').next())
                    .unwrap_or_default(),
                Err(code) => return Ok(refuse(&app, &trail, code)),
            };
            (
                key.to_string(),
                path["/ap/".len() + key.len()..].to_string(),
            )
        } else {
            match canon::caller_key_from_header(&parts.headers, &pt.caller_key_header) {
                Ok(k) => (k, parts.uri.path().to_string()),
                Err(code) => return Ok(refuse(&app, &trail, code)),
            }
        };
        let Some(identity) = caller_identity(&policy.cfg, &key) else {
            return Ok(refuse(&app, &trail, Code::CallerRejected));
        };
        // The key authenticates the request and goes no further. A route-relative path or query
        // that carries it again, in any percent-encoded spelling, would be matched, held, shown to
        // the approver, audited and sent upstream: refused here, before the Trail has a path.
        let key_echoed = canon::echoes_caller_key(&eff_path, &key)
            || parts
                .uri
                .query()
                .is_some_and(|q| canon::echoes_caller_key(q, &key));
        (identity.name.clone(), eff_path, key_echoed, false)
    };
    trail.identity.clone_from(&identity_name);
    trail.evidence = Some(Evidence::collect(
        &identity_name,
        parts.method.as_str(),
        parts.version,
        &parts.headers,
    ));

    // Every refusal from here on has an authenticated caller, so a body still in flight is
    // drained (bounded) before the answer.
    let max_body = policy.cfg.limits.max_body_bytes;
    let declared = forward::declared_length(&parts.headers);
    let drain = Drain::new(&parts.headers, declared, pt);

    if key_echoed {
        return Ok(refuse_unread(&app, &trail, Code::CallerKeyAmbiguous, body, &drain).await);
    }

    #[cfg(feature = "matrix-upstream")]
    if eff_path == crate::matrix_hooks::PANIC_PATH {
        let auth = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        panic!("test panic injection {auth}");
    }

    #[cfg(feature = "stage1-probe")]
    if policy.cfg.probe.enabled && eff_path.starts_with(crate::probe::PREFIX) {
        return Ok(crate::probe::handle(&app, &trail, &parts.method, &eff_path, body, pt).await);
    }

    if eff_path == crate::vend::VEND_GIT_PATH {
        return Ok(crate::vend::handle_vend_git(
            &app,
            &policy,
            pt,
            trail,
            parts,
            body,
            &identity_name,
            keyless,
            &drain,
        )
        .await);
    }

    // 6. Route name in the path, mapped by policy to a fixed host.
    // Normalize GHES API aliases (`/api/v3/...`, `POST /api/graphql`) before route parsing,
    // grant evaluation, classification, and audit logging.
    let eff_path = if !token_admitted {
        maybe_rewrite_ghes_path(&policy.snap, &parts.method, &eff_path).unwrap_or(eff_path)
    } else {
        eff_path
    };
    let (route_name, rel) = match canon::parse_route_path(&eff_path) {
        Ok(r) => r,
        Err(code) => return Ok(refuse_unread(&app, &trail, code, body, &drain).await),
    };
    let Some(route) = policy.snap.route(route_name) else {
        return Ok(refuse_unread(&app, &trail, Code::RouteUnknown, body, &drain).await);
    };
    trail.route = Some(route.name.clone());
    trail.path = canon::redact_path(&path_only(&rel));

    // 7. More than one Authorization header is refused: the gate cannot say which one is read.
    if parts.headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Ok(refuse_unread(&app, &trail, Code::AuthorizationDuplicate, body, &drain).await);
    }

    // 8. Grant. Everything not granted is 423 no_grant. A hold grant sends the request down the
    // hold path. Body buffering is triggered ONLY when a matching grant declares body
    // predicates or GraphQL mutation rules; all other requests preserve zero-copy streaming.
    let mut prebuffered_body: Option<bytes::Bytes> = None;
    let mut body = body;
    let (verdict, matched_hold_grant) =
        if policy.snap.needs_body_inspection(
            &identity_name,
            &route.name,
            parts.method.as_str(),
            &rel,
        ) {
            if declared.is_some_and(|n| n > max_body) {
                return Ok(refuse_unread(&app, &trail, Code::BodyTooLarge, body, &drain).await);
            }
            let bytes =
                match forward::buffer_body(body, max_body, Duration::from_secs(pt.body_read_secs))
                    .await
                {
                    Ok(b) => b,
                    Err(forward::BufferError::Overflow) => {
                        return Ok(refuse(&app, &trail, Code::BodyTooLarge));
                    }
                    Err(forward::BufferError::Stalled | forward::BufferError::Read) => {
                        return Ok(refuse(&app, &trail, Code::BodyReadTimeout));
                    }
                };
            body = Body::empty();
            let res = match policy.snap.evaluate_verdict_with_hold_grant(
                &identity_name,
                &route.name,
                parts.method.as_str(),
                &rel,
                Some(&bytes),
            ) {
                Ok(res) => res,
                Err(_) => return Ok(refuse(&app, &trail, Code::NoGrant)),
            };
            prebuffered_body = Some(bytes);
            res
        } else {
            match policy.snap.evaluate_verdict_with_hold_grant(
                &identity_name,
                &route.name,
                parts.method.as_str(),
                &rel,
                None,
            ) {
                Ok(res) => res,
                Err(_) => return Ok(refuse_unread(&app, &trail, Code::NoGrant, body, &drain).await),
            }
        };
    if verdict == Verdict::Hold {
        if route.dry_run {
            emit_dry_run_would_hold(
                &app,
                route,
                &identity_name,
                parts.method.as_str(),
                &rel,
                prebuffered_body.as_deref(),
            );
        } else {
            return hold_path::run(hold_path::Request {
                app,
                trail,
                parts,
                body,
                prebuffered_body,
                pt,
                route,
                generation: policy.generation,
                rel: &rel,
                identity: &identity_name,
                drain,
                token_admitted,
                autopilot: policy.snap.autopilot().clone(),
                tier_overrides: policy.snap.tier_overrides().clone(),
                matched_hold_grant,
            })
            .await;
        }
    }

    // 9. Declared length over the cap.
    if declared.is_some_and(|n| n > max_body) {
        return Ok(refuse_unread(&app, &trail, Code::BodyTooLarge, body, &drain).await);
    }

    // 10. Forward. The path goes upstream raw, with the query raw.
    let mut headers = forward::passthrough_headers(&parts.headers, route, pt);
    if route.upstream_auth == ap_core::config::UpstreamAuth::GithubApp {
        // For GraphQL requests that were not already buffered for body-predicate inspection,
        // buffer now so we can extract the target `<org>/<repo>` for repo-scoped minting.
        if prebuffered_body.is_none()
            && rel
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .eq_ignore_ascii_case("/graphql")
        {
            match forward::buffer_body(body, max_body, Duration::from_secs(pt.body_read_secs)).await
            {
                Ok(b) => {
                    body = Body::empty();
                    prebuffered_body = Some(b);
                }
                Err(forward::BufferError::Overflow) => {
                    return Ok(refuse(&app, &trail, Code::BodyTooLarge));
                }
                Err(forward::BufferError::Stalled | forward::BufferError::Read) => {
                    return Ok(refuse(&app, &trail, Code::BodyReadTimeout));
                }
            }
        }
        let Some((org, repo_name)) =
            crate::github_app::extract_github_repo(&rel, prebuffered_body.as_deref())
        else {
            return Ok(refuse_unread(&app, &trail, Code::NoGrant, body, &drain).await);
        };
        let Some(provider) = app.github_app_provider(&policy) else {
            return Ok(refuse_unread(&app, &trail, Code::BrokerUnavailable, body, &drain).await);
        };
        let Ok(perms) = crate::github_app::derive_proxy_permissions(
            parts.method.as_str(),
            &rel,
            prebuffered_body.as_deref(),
        ) else {
            return Ok(refuse_unread(&app, &trail, Code::NoGrant, body, &drain).await);
        };
        let outcome = match provider.mint_for_proxy(&org, &repo_name, &perms).await {
            Ok(m) => m,
            Err(e) => {
                eprintln!("auth-proxy: github_app proxy mint failed for {org}/{repo_name}: {e}");
                return Ok(
                    refuse_unread(&app, &trail, Code::BrokerUnavailable, body, &drain).await,
                );
            }
        };
        let Ok(auth_hv) = outcome.minted.token.to_bearer_header() else {
            return Ok(refuse_unread(&app, &trail, Code::BrokerUnavailable, body, &drain).await);
        };
        headers.insert(header::AUTHORIZATION, auth_hv);
    }
    let rest = match parts.uri.query() {
        Some(q) => format!("{rel}?{q}"),
        None => rel.clone(),
    };
    let url = forward::upstream_url(route, &rest);
    let has_body =
        parts.headers.contains_key(header::TRANSFER_ENCODING) || declared.is_some_and(|n| n > 0);
    let flags = BodyFlags::default();
    let mut builder = app
        .client
        .request(parts.method.clone(), url)
        .headers(headers);
    if let Some(bytes) = prebuffered_body {
        if has_body || !bytes.is_empty() {
            builder = builder.body(bytes);
        }
    } else if has_body {
        builder = builder.body(forward::guarded_body(
            body,
            max_body,
            Duration::from_secs(pt.body_read_secs),
            flags.clone(),
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(pt.request_deadline_secs);
    let sent = tokio::time::timeout_at(deadline.into(), builder.send()).await;
    let upstream = match sent {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            let sent_any = flags.sent_any.load(Ordering::SeqCst);
            if flags.overflow.load(Ordering::SeqCst) {
                return if sent_any {
                    Err(abort(&app, &trail, "body_failed_after_send"))
                } else {
                    Ok(refuse(&app, &trail, Code::BodyTooLarge))
                };
            }
            if flags.stalled.load(Ordering::SeqCst) {
                return if sent_any {
                    Err(abort(&app, &trail, "body_failed_after_send"))
                } else {
                    Ok(refuse(&app, &trail, Code::BodyReadTimeout))
                };
            }
            if e.is_connect() {
                return Ok(refuse(&app, &trail, Code::ConnectFailed));
            }
            return Err(abort(&app, &trail, "upstream_reset"));
        }
        Err(_) => return Err(abort(&app, &trail, "upstream_reset")),
    };

    // 11. The response streams back. The allow line is written when the body ends.
    let status = upstream.status();
    let out_headers = forward::response_headers(upstream.headers());
    let audit = StreamAudit {
        app: Arc::clone(&app),
        trail,
        status: status.as_u16(),
        reset: false,
        end: End::Allow,
    };
    let idle = Duration::from_secs(pt.upstream_idle_secs);
    let stream = audited(upstream.bytes_stream(), audit, deadline, idle);
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    Ok(response)
}

pub(crate) use github_enrich::MAX_CONCURRENT_ENRICHMENTS;
#[cfg(test)]
pub(crate) use github_enrich::MAX_ENRICHMENT_BODY_BYTES;

/// Emit a `would_hold` audit record for a dry-run route without blocking the request.
///
/// Uses the shared `github_enrich` path (which NEVER reads or forwards caller `Authorization`
/// headers, only the route's proxy-owned `enrichment_token_file`).
fn emit_dry_run_would_hold(
    app: &Arc<PtApp>,
    route: &ap_core::config::Route,
    identity: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) {
    let base = ap_core::github::classify_card_base(method, path, body);
    let is_merge = base.action_class == "github.pull_request.merge";
    let has_pr_id =
        base.pull_request_id.is_some() || (base.org_repo.is_some() && base.pr_number.is_some());

    let mut rec = ap_core::audit::WouldHoldRec {
        event: "would_hold",
        dry_run: true,
        would_be_decision: "hold",
        identity: identity.to_string(),
        route: Some(route.name.clone()),
        method: method.to_string(),
        path: path.to_string(),
        action_class: base.action_class,
        org_repo: base.org_repo,
        pr_number: base.pr_number,
        pr_title: None,
        pr_author: None,
        ci_state: None,
        enrichment_status: Some(if !is_merge {
            "not_applicable".to_string()
        } else if !has_pr_id {
            "no_id".to_string()
        } else {
            "no_credential".to_string()
        }),
    };

    if !is_merge || !has_pr_id || app.enrichment_token_for_route(route).is_none() {
        app.audit.write_would_hold(&rec);
        return;
    }

    rec.enrichment_status = Some("lookup_failed".to_string());
    let dedup_key = if let Some(pr_id) = base.pull_request_id.as_deref() {
        (route.name.clone(), format!("gql:{pr_id}"))
    } else if let (Some(org_repo), Some(pr_num)) = (rec.org_repo.as_deref(), rec.pr_number) {
        (route.name.clone(), format!("rest:{org_repo}#{pr_num}"))
    } else {
        app.audit.write_would_hold(&rec);
        return;
    };
    // Deduplicate in-flight dry-run targets BEFORE acquiring the dedicated dry-run semaphore
    // so duplicate dry-run traffic neither contends on nor starves real hold enrichment (`#498` R2).
    let inserted = app
        .enrichment_inflight
        .lock()
        .map(|mut set| set.insert(dedup_key.clone()))
        .unwrap_or(false);
    if !inserted {
        app.audit.write_would_hold(&rec);
        return;
    }
    let guard = github_enrich::InflightGuard::new(Arc::clone(&app.enrichment_inflight), dedup_key);
    let Ok(permit) = app.dry_run_enrichment_slots.clone().try_acquire_owned() else {
        drop(guard);
        app.audit.write_would_hold(&rec);
        return;
    };
    let app_bg = Arc::clone(app);
    let route_clone = route.clone();
    let method_owned = method.to_string();
    let path_owned = path.to_string();
    let body_owned = body.map(|b| b.to_vec());
    tokio::spawn(async move {
        let _permit = permit;
        let _guard = guard;
        let card = github_enrich::enrich_card(
            &app_bg,
            &route_clone,
            &method_owned,
            &path_owned,
            body_owned.as_deref(),
        )
        .await;
        rec.org_repo = card.org_repo;
        rec.pr_number = card.pr_number;
        rec.pr_title = card.pr_title;
        rec.pr_author = card.pr_author;
        rec.ci_state = card.ci_state;
        rec.enrichment_status = Some(card.enrichment_status);
        app_bg.audit.write_would_hold(&rec);
    });
}
