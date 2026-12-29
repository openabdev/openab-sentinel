//! Full Autopilot mode (`openabdev/openab-sentinel#273`).
//!
//! Server-side opt-in auto-approval routed strictly through the existing hold
//! approval state machine ([`crate::hold::Table::approve_if`]). No parallel allow
//! bypass and no device-side auto-signing exist.
//!
//! The existing [`sentinel_gate_core::RiskLevel`] enum is reused directly
//! (`RiskLevel::None` = Green, `RiskLevel::Orange` = Orange, `RiskLevel::Red` = Red).
//!
//! ## Red hard invariant
//! [`evaluate_autopilot`] uses an exhaustive `match` with **no wildcard arm**.
//! [`RiskLevel::Red`] ALWAYS returns [`AutopilotOutcome::ManualHold`] under every
//! configuration combination.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use ap_core::audit::{AutopilotDecisionRec, TierDecisionRec};
use ap_core::config::{
    AutopilotMaxTier, TierLevel, TierOverrides, DEFAULT_AUTOPILOT_PENDING_WINDOW_SECS,
};
use ap_core::policy::{MatchedHoldGrant, Verdict};
use sentinel_gate_core::RiskLevel;

use crate::apns_wiring::is_merge_action;
use crate::audit_sink::AuditSink;
use crate::hold::ApproveResult;
use crate::passthrough::{still_held, PtApp};

/// Version recorded on every 3-layer Override Preference tier-decision audit line (`#460`).
pub const TIER_PIPELINE_VERSION: &str = "override_pref_v1";

/// Classifier version recorded on every Autopilot decision audit line (aligned with
/// [`TIER_PIPELINE_VERSION`] so `TierDecisionRec` and `AutopilotDecisionRec` agree).
pub const CLASSIFIER_VERSION: &str = TIER_PIPELINE_VERSION;

/// Authenticated caller identity eligible for the Phase 1 daily-workflow Green allowlist
/// (`openabdev/openab-sentinel#377`).
pub const AGY_CALLER_IDENTITY: &str = "agy";

/// Approver identifier recorded on Autopilot decisions.
pub const APPROVER_AUTOPILOT: &str = "autopilot";

/// Decision source marker recorded on won Autopilot approvals.
pub const DECISION_SOURCE_AUTOPILOT: &str = "autopilot";

/// Decision source marker recorded on cancelled Autopilot outcomes.
pub const DECISION_SOURCE_CANCELLED: &str = "autopilot_cancelled";

#[cfg(test)]
thread_local! {
    static CLASSIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
static TEST_PENDING_WINDOW_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Outcome of the pure Autopilot decision evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AutopilotOutcome {
    ManualHold,
    AutoApprove,
}

/// Stable lowercase string representation of a [`RiskLevel`].
pub fn risk_level_str(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::None => "none",
        RiskLevel::Orange => "orange",
        RiskLevel::Red => "red",
    }
}

/// Effective duration for the cancellable `auto_approved_pending` window.
///
/// `0` maps to [`DEFAULT_AUTOPILOT_PENDING_WINDOW_SECS`].
#[cfg(test)]
pub(crate) fn set_test_pending_window(d: Option<Duration>) {
    let ms = d
        .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX).max(1))
        .unwrap_or(0);
    TEST_PENDING_WINDOW_MS.store(ms, std::sync::atomic::Ordering::SeqCst);
}

pub fn effective_pending_window(configured_secs: u64) -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_PENDING_WINDOW_MS.load(std::sync::atomic::Ordering::SeqCst);
        if ms > 0 {
            return Duration::from_millis(ms);
        }
    }
    if configured_secs == 0 {
        Duration::from_secs(DEFAULT_AUTOPILOT_PENDING_WINDOW_SECS)
    } else {
        Duration::from_secs(configured_secs)
    }
}

/// Escalate-only risk combiner: raises `a` to `b` when `b` is strictly more severe
/// (`None` < `Orange` < `Red`), and NEVER downgrades.
pub fn escalate_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel {
    match (a, b) {
        (RiskLevel::Red, _) | (_, RiskLevel::Red) => RiskLevel::Red,
        (RiskLevel::Orange, _) | (_, RiskLevel::Orange) => RiskLevel::Orange,
        (RiskLevel::None, RiskLevel::None) => RiskLevel::None,
    }
}

/// Convert a policy [`TierLevel`] (`green` / `orange` / `red`) to [`RiskLevel`].
pub fn tier_level_to_risk_level(tier: TierLevel) -> RiskLevel {
    match tier {
        TierLevel::Green => RiskLevel::None,
        TierLevel::Orange => RiskLevel::Orange,
        TierLevel::Red => RiskLevel::Red,
    }
}

/// Human-readable 3-layer tier string (`"green"`, `"orange"`, `"red"`).
pub fn tier_display_str(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::None => "green",
        RiskLevel::Orange => "orange",
        RiskLevel::Red => "red",
    }
}

/// Structured output of the 3-layer Override Preference policy pipeline (`#460`).
///
/// - Layer 1 (`base_tier`): always `RiskLevel::None` (`green`).
/// - Layer 2 (`override_tier`): owner override preference from `[tier_overrides]` for `category`.
/// - Layer 3 (`pattern_tier`): deterministic escalate-only payload/structural pattern scan.
/// - `final_tier = max(base_tier, override_tier.unwrap_or(Green), pattern_tier)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierDecision {
    pub base_tier: RiskLevel,
    pub category: &'static str,
    pub override_tier: Option<RiskLevel>,
    pub pattern_tier: RiskLevel,
    pub final_tier: RiskLevel,
    pub scan_categories: Vec<String>,
    /// Per-category distinct match counts across raw and decoded scan passes (`#516`).
    /// Strictly category -> count; raw matched values are never retained.
    pub scan_hit_counts: std::collections::BTreeMap<String, u64>,
}

impl TierDecision {
    /// Returns `true` when Layer 3 (`pattern_tier`) strictly raised `final_tier` above
    /// `max(base_tier, override_tier)`.
    ///
    /// Tie rule (`#516` F3): when `override_tier == pattern_tier`, Layer 2 (`override`)
    /// already required that tier so Layer 3 did NOT strictly escalate it (`false`).
    /// Both [`Self::to_scan_summary`] (`escalated`) and [`Self::tier_source`] share this
    /// exact incremental-driver predicate so they never contradict each other.
    fn pattern_strictly_escalated(&self) -> bool {
        let pre_pattern = escalate_risk(
            self.base_tier,
            self.override_tier.unwrap_or(RiskLevel::None),
        );
        !self.scan_hit_counts.is_empty()
            && escalate_risk(pre_pattern, self.pattern_tier) != pre_pattern
    }

    /// Convert this tier decision into a secret-free [`sentinel_gate_core::ScanSummary`]
    /// for wire/detail-view display (`#516`). Only canonical category names and distinct
    /// occurrence counts are included — never raw matched values.
    pub fn to_scan_summary(&self) -> sentinel_gate_core::ScanSummary {
        sentinel_gate_core::ScanSummary {
            hits: self.scan_hit_counts.clone(),
            escalated: self.pattern_strictly_escalated(),
        }
    }

    /// Return the canonical policy-layer label that determined `final_tier` (`#516`):
    /// - `"pattern: <cat1>, <cat2>"` iff Layer 3 strictly escalated `final_tier` above
    ///   `max(base_tier, override_tier)` (matching `to_scan_summary().escalated == true`)
    /// - `"override: <category>"` when Layer 2 `[tier_overrides]` determined `final_tier`
    ///   (including ties where `override_tier == pattern_tier`; `scan.hits` still lists
    ///   all matched pattern categories and counts)
    /// - `"base: <category>"` when Layer 1 base tier applied
    pub fn tier_source(&self) -> String {
        if self.pattern_strictly_escalated() {
            format!("pattern: {}", self.scan_categories.join(", "))
        } else if self.override_tier == Some(self.final_tier) {
            format!("override: {}", self.category)
        } else {
            format!("base: {}", self.category)
        }
    }

    /// Convert this tier decision into a secret-free [`TierDecisionRec`] for structured auditing.
    pub fn to_audit_rec(
        &self,
        request_id: &str,
        identity: &str,
        route: &str,
        method: &str,
        path: &str,
        policy_generation: u64,
    ) -> TierDecisionRec {
        TierDecisionRec {
            event: "tier_decision",
            request_id: request_id.to_string(),
            identity: identity.to_string(),
            route: route.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            base_tier: tier_display_str(self.base_tier),
            category: self.category,
            override_tier: self.override_tier.map(tier_display_str),
            pattern_tier: tier_display_str(self.pattern_tier),
            final_tier: tier_display_str(self.final_tier),
            scan_categories: self.scan_categories.clone(),
            classifier_version: TIER_PIPELINE_VERSION,
            policy_generation,
        }
    }
}

/// Evaluate the 3-layer Override Preference policy pipeline (`openabdev/openab-sentinel#460`):
///
/// 1. **Layer 1 (Base Tier)**: every request defaults to `GREEN` (`RiskLevel::None`).
/// 2. **Layer 2 (Owner Override Preference)**: apply `overrides.get(category)`.
/// 3. **Layer 3 (Escalate-Only Pattern Scan)**: deterministic structural & payload pattern scan.
///    `final_tier = max(GREEN, override_tier, pattern_tier)` — pattern scan ALWAYS has final say
///    and can NEVER lower a tier.
pub fn classify_tier_decision(
    overrides: &TierOverrides,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> TierDecision {
    #[cfg(test)]
    CLASSIFY_CALLS.with(|c| c.set(c.get() + 1));

    // Layer 1: Default base tier is always GREEN.
    let base_tier = RiskLevel::None;

    // Layer 2: Evaluate ALL matching canonical operation categories and take the maximum
    // configured override tier across them so batched/multi-category operations (e.g.
    // `mergePullRequest` + `deleteRepository` or `DELETE .../protection`) can never mask
    // a higher-tier category behind a lower-tier one (`#460` B2).
    let categories = classify_operation_categories(method, path, body);
    let mut category = categories[0];
    let mut override_level: Option<TierLevel> = None;
    for &cat in &categories {
        if let Some(level) = overrides.get(cat) {
            if override_level.is_none_or(|cur| level > cur) {
                override_level = Some(level);
                category = cat;
            }
        }
    }
    let override_tier = override_level.map(tier_level_to_risk_level);

    // Layer 3: Deterministic payload & structural pattern scan (hard escalate-only invariant).
    let (pattern_tier, scan_categories, scan_hit_counts) =
        scan_payload_patterns_with_counts(method, path, body);

    let after_override = escalate_risk(base_tier, override_tier.unwrap_or(RiskLevel::None));
    let final_tier = escalate_risk(after_override, pattern_tier);

    TierDecision {
        base_tier,
        category,
        override_tier,
        pattern_tier,
        final_tier,
        scan_categories,
        scan_hit_counts,
    }
}

/// Classify the final post-escalation [`RiskLevel`] using the seeded default `[tier_overrides]`.
///
/// Never call this when `max_tier == AutopilotMaxTier::Off`.
pub fn classify_autopilot_risk(method: &str, path: &str, body: Option<&[u8]>) -> RiskLevel {
    classify_tier_decision(&TierOverrides::seeded_defaults(), method, path, body).final_tier
}

/// Classify the final post-escalation [`RiskLevel`] for a caller using seeded default overrides.
pub fn classify_autopilot_risk_for_caller(
    _caller: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> RiskLevel {
    classify_tier_decision(&TierOverrides::seeded_defaults(), method, path, body).final_tier
}

/// Classify an HTTP request into ALL matching canonical Layer 2 operation categories (`#460`).
///
/// Always returns a non-empty, deduplicated list. For batched GraphQL mutations or REST
/// endpoints matching multiple categories (e.g. `DELETE /repos/{o}/{r}/branches/{b}/protection`
/// matching both `delete` and `repo_settings`), every matching category is returned so
/// [`classify_tier_decision`] takes `max(override_tier)` across all of them.
pub fn classify_operation_categories(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Vec<&'static str> {
    let method_upper = method.trim().to_ascii_uppercase();
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let Some(canon) = ap_core::canon::canonicalize_for_classified_match(raw_path) else {
        return vec!["other"];
    };
    if canon.had_param_or_encoding {
        return vec!["other"];
    }
    let clean_path = canon.canonical.as_str();
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    let mut cats: Vec<&'static str> = Vec::new();
    let mut push_unique = |cat: &'static str| {
        if !cats.contains(&cat) {
            cats.push(cat);
        }
    };

    // 0. Virtual git credential vend route (`/vend/git/repos/<org>/<repo>`, `#476`).
    if matches!(method_upper.as_str(), "POST" | "GET")
        && segs.len() == 5
        && segs[0] == "vend"
        && segs[1] == "git"
        && segs[2] == "repos"
        && !segs[3].is_empty()
        && !segs[4].is_empty()
    {
        return vec!["git_vend"];
    }

    // 1. GraphQL mutations: inspect EVERY mutation field in the selected operation so
    // batched mutations (e.g. `mergePullRequest` + `deleteRepository` or `addComment` +
    // unknown mutation) contribute all of their categories.
    if method_upper == "POST" && clean_path.eq_ignore_ascii_case("/graphql") {
        if let Some(bytes) = body {
            if ap_core::policy::parse_json_no_dup_keys(bytes).is_ok() {
                if let Some(fields) = ap_core::github::extract_graphql_mutation_fields(bytes) {
                    if !fields.is_empty() {
                        for f in &fields {
                            let mut matched = false;
                            if f == "mergePullRequest" {
                                push_unique("merge");
                                matched = true;
                            }
                            if is_repo_admin_graphql_mutation(f) {
                                push_unique("repo_settings");
                                matched = true;
                            }
                            if f.starts_with("delete") {
                                push_unique("delete");
                                matched = true;
                            }
                            if matches!(
                                f.as_str(),
                                "addComment"
                                    | "updateIssueComment"
                                    | "addReaction"
                                    | "addPullRequestReviewComment"
                                    | "updatePullRequestReviewComment"
                            ) {
                                push_unique("comment");
                                matched = true;
                            }
                            // Owner-approved GraphQL <-> REST Green alignment (#413, #533):
                            // `createIssue` / `updateIssue` -> `issue_create` (Layer 1 Green),
                            // `createPullRequest` / `updatePullRequest` -> `pr_create` (Layer 1 Green).
                            // Explicit high-impact mutations (`mergePullRequest` -> `merge` Orange,
                            // `delete*` -> `delete` Red) and unmapped mutations (`closeIssue`,
                            // `closePullRequest`, etc. -> fail-closed `"other"` Red) keep their
                            // higher tiers and win via max-reduction in batched queries.
                            if matches!(f.as_str(), "createIssue" | "updateIssue") {
                                push_unique("issue_create");
                                matched = true;
                            }
                            if matches!(f.as_str(), "createPullRequest" | "updatePullRequest") {
                                push_unique("pr_create");
                                matched = true;
                            }
                            if f == "addPullRequestReview" {
                                push_unique("verdict_markers");
                                matched = true;
                            }
                            if !matched {
                                push_unique("other");
                            }
                        }
                        return cats;
                    }
                }
            }
        }
        return vec!["other"];
    }

    // 2. REST merge actions.
    if is_merge_action(method, path, body) {
        push_unique("merge");
    }

    // 3. HTTP DELETE (repo/ref/comment/branch-protection/etc.), excluding issue-level label
    // removal (`DELETE /repos/{o}/{r}/issues/{n}/labels[/{name}]`) which belongs to `"label"`
    // (`#460`). Repo-level label deletion (`DELETE /repos/{o}/{r}/labels/{name}`) still
    // classifies as `"delete"` (`Red`).
    if method_upper == "DELETE" && !is_issue_label_rest_action(&method_upper, &segs) {
        push_unique("delete");
    }

    // 4. Repository settings / admin REST actions (evaluated alongside DELETE so e.g.
    // `DELETE /repos/{o}/{r}/branches/{b}/protection` matches both `delete` and `repo_settings`).
    if is_repo_admin_rest_action(&method_upper, &segs) {
        push_unique("repo_settings");
    }

    // 5. Git ref mutations / force-push.
    if is_git_ref_mutation(&method_upper, &segs) {
        if method_upper == "PATCH" && body_has_force_true(body) {
            push_unique("force_push");
        } else {
            push_unique("ref_mutation");
        }
    }

    if !cats.is_empty() {
        return cats;
    }

    // 6. Commit status, verdict markers & daily workflow REST endpoints.
    if is_commit_status_rest_action(&method_upper, &segs) {
        return vec!["commit_status"];
    }

    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let non_empty = |s: &str| !s.is_empty();

    let single = match (method_upper.as_str(), segs.as_slice()) {
        // GitHub: PR review.
        ("POST", [r, o, repo, pulls, num, reviews])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num)
                && reviews.eq_ignore_ascii_case("reviews") =>
        {
            "verdict_markers"
        }
        // GitHub: issue create / update.
        ("POST", [r, o, repo, issues])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues") =>
        {
            "issue_create"
        }
        ("PATCH", [r, o, repo, issues, num])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num) =>
        {
            "issue_create"
        }
        // GitHub: PR create / update.
        ("POST", [r, o, repo, pulls])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls") =>
        {
            "pr_create"
        }
        ("PATCH", [r, o, repo, pulls, num])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num) =>
        {
            "pr_create"
        }
        // GitHub: comments & reactions.
        ("POST", [r, o, repo, issues, num, comments])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && comments.eq_ignore_ascii_case("comments") =>
        {
            "comment"
        }
        ("POST", [r, o, repo, pulls, num, comments])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num)
                && comments.eq_ignore_ascii_case("comments") =>
        {
            "comment"
        }
        ("PATCH", [r, o, repo, issues, comments, id])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id) =>
        {
            "comment"
        }
        ("PATCH", [r, o, repo, pulls, comments, id])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id) =>
        {
            "comment"
        }
        ("POST", [r, o, repo, issues, num, reactions])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && reactions.eq_ignore_ascii_case("reactions") =>
        {
            "comment"
        }
        ("POST", [r, o, repo, issues, comments, id, reactions])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id)
                && reactions.eq_ignore_ascii_case("reactions") =>
        {
            "comment"
        }
        // Discord: post a message to a channel.
        ("POST", [api, v, channels, chan_id, messages])
            if api.eq_ignore_ascii_case("api")
                && v.eq_ignore_ascii_case("v10")
                && channels.eq_ignore_ascii_case("channels")
                && digits(chan_id)
                && messages.eq_ignore_ascii_case("messages") =>
        {
            "comment"
        }
        ("POST", [api, channels, chan_id, messages])
            if api.eq_ignore_ascii_case("api")
                && channels.eq_ignore_ascii_case("channels")
                && digits(chan_id)
                && messages.eq_ignore_ascii_case("messages") =>
        {
            "comment"
        }
        // GitHub: issue-level label assignment / sync (POST, PUT, DELETE).
        _ if is_issue_label_rest_action(&method_upper, &segs) => "label",
        _ => "other",
    };
    vec![single]
}

/// Returns `true` for GitHub issue-level label assignment/sync REST operations (`#460`):
/// - `POST /repos/{owner}/{repo}/issues/{n}/labels`
/// - `PUT /repos/{owner}/{repo}/issues/{n}/labels`
/// - `DELETE /repos/{owner}/{repo}/issues/{n}/labels`
/// - `DELETE /repos/{owner}/{repo}/issues/{n}/labels/{name}`
///
/// Repo-level label definitions (`/repos/{owner}/{repo}/labels[/{name}]`) are explicitly
/// excluded and return `false`.
fn is_issue_label_rest_action(method_upper: &str, segs: &[&str]) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let non_empty = |s: &str| !s.is_empty();
    match (method_upper, segs) {
        ("POST" | "PUT" | "DELETE", [r, o, repo, issues, num, labels])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && labels.eq_ignore_ascii_case("labels") =>
        {
            true
        }
        ("DELETE", [r, o, repo, issues, num, labels, name])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && labels.eq_ignore_ascii_case("labels")
                && non_empty(name) =>
        {
            true
        }
        _ => false,
    }
}

/// Extract the primary canonical operation category for Layer 2 `[tier_overrides]` lookup (`#460`).
pub fn classify_operation_category(method: &str, path: &str, body: Option<&[u8]>) -> &'static str {
    classify_operation_categories(method, path, body)[0]
}

/// Match GitHub commit status creation strictly: `POST /repos/{owner}/{repo}/statuses/{sha}`
/// where `{owner}` and `{repo}` are non-empty and `{sha}` is a 7..=64-character hex git SHA
/// with no extra trailing path segments (`#460`).
fn is_commit_status_rest_action(method_upper: &str, segs: &[&str]) -> bool {
    if method_upper != "POST" {
        return false;
    }
    matches!(
        segs,
        [r, o, repo, statuses, sha]
            if r.eq_ignore_ascii_case("repos")
                && !o.is_empty()
                && !repo.is_empty()
                && statuses.eq_ignore_ascii_case("statuses")
                && (7..=64).contains(&sha.len())
                && sha.bytes().all(|b| b.is_ascii_hexdigit())
    )
}

fn is_git_ref_mutation(method_upper: &str, segs: &[&str]) -> bool {
    matches!(method_upper, "POST" | "PATCH")
        && segs.len() >= 5
        && segs[0].eq_ignore_ascii_case("repos")
        && !segs[1].is_empty()
        && !segs[2].is_empty()
        && segs[3].eq_ignore_ascii_case("git")
        && segs[4].eq_ignore_ascii_case("refs")
}

fn body_has_force_true(body: Option<&[u8]>) -> bool {
    let Some(bytes) = body else {
        return false;
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Ok(val) = ap_core::policy::parse_json_no_dup_keys(bytes) else {
        // Fail closed: duplicate-key or malformed JSON on a git-ref PATCH is treated as force_push.
        return true;
    };
    val.get("force").and_then(|v| v.as_bool()) == Some(true)
}

/// Layer 3 deterministic payload & structural pattern scanner (`#460`).
///
/// Escalate-only: returns `(pattern_tier, scan_categories)` where `scan_categories` contains
/// **only** deterministic category names (NEVER raw matched secrets or payload bytes).
pub fn scan_payload_patterns(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (RiskLevel, Vec<String>) {
    let (tier, categories, _) = scan_payload_patterns_with_counts(method, path, body);
    (tier, categories)
}

/// Count-aware Layer 3 deterministic payload & structural pattern scanner (`#516`).
///
/// Escalate-only: returns `(pattern_tier, scan_categories, scan_hit_counts)` where:
/// - `scan_categories` is the deduplicated list of matched canonical category names.
/// - `scan_hit_counts` maps each matched category to the number of **distinct** normalized
///   matches observed across all passes (URL path/query raw + percent-decoded, raw UTF-8 body,
///   and recursively decoded JSON strings).
///
/// **Raw/decoded double-pass dedup semantics:** Matches are deduplicated in an ephemeral local
/// set keyed by `(category, normalized_match_value)` that is discarded before return. Therefore:
/// - A single value seen in both the raw JSON body and a decoded JSON string counts as `1`.
/// - Two distinct values of the same category (e.g. two different private IPs or two different
///   `*.ts.net` hostnames) count as `2`.
/// - Raw matched values are NEVER stored in `TierDecision`, `ScanSummary`, or audit records.
pub fn scan_payload_patterns_with_counts(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (
    RiskLevel,
    Vec<String>,
    std::collections::BTreeMap<String, u64>,
) {
    let mut tier = RiskLevel::None;
    let mut categories = Vec::new();
    let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut seen_matches: std::collections::BTreeSet<(&'static str, String)> =
        std::collections::BTreeSet::new();
    let mut record_hit = |cat: &'static str, level: RiskLevel, match_key: String| {
        tier = escalate_risk(tier, level);
        if !categories.iter().any(|c| c == cat) {
            categories.push(cat.to_string());
        }
        if seen_matches.insert((cat, match_key)) {
            *counts.entry(cat.to_string()).or_insert(0) += 1;
        }
    };

    // Structural / encoding checks (always Red).
    let method_upper = method.trim().to_ascii_uppercase();
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    match ap_core::canon::canonicalize_for_classified_match(raw_path) {
        None => record_hit("ambiguous_encoding", RiskLevel::Red, "structural".into()),
        Some(canon) if canon.had_param_or_encoding => {
            record_hit("ambiguous_encoding", RiskLevel::Red, "structural".into());
        }
        Some(canon) => {
            if method_upper == "POST" && canon.canonical.eq_ignore_ascii_case("/graphql") {
                match body {
                    None => record_hit("malformed_graphql", RiskLevel::Red, "structural".into()),
                    Some(bytes)
                        if ap_core::policy::parse_json_no_dup_keys(bytes).is_err()
                            || !ap_core::github::is_valid_inspectable_graphql(bytes) =>
                    {
                        record_hit("malformed_graphql", RiskLevel::Red, "structural".into());
                    }
                    Some(_) => {}
                }
            }
        }
    }

    // URL path-segment and query-parameter pattern scan (deterministic, linear-time).
    // Scans BOTH raw and percent-decoded path segments and query keys/values so secrets in
    // path inputs (e.g. `DELETE .../issues/{n}/labels/{name}`) or query strings cannot bypass
    // Layer 3 escalation. Never logs raw path or query values — only deterministic category names.
    for seg in raw_path.split('/') {
        scan_url_component(seg, false, &mut record_hit);
    }
    if let Some((_, query)) = path.split('#').next().unwrap_or("").split_once('?') {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, val) = match pair.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (pair, None),
            };
            scan_url_component(key, true, &mut record_hit);
            if let Some(v) = val {
                scan_url_component(v, true, &mut record_hit);
            }
        }
    }

    // Payload content pattern scan (deterministic, linear-time, placeholder-allowlisted).
    // Scans BOTH the raw UTF-8 body AND recursively decoded JSON string values/keys so
    // JSON `\uXXXX` escapes (e.g. `\u0067hp_...`) cannot bypass Layer 3 scanning (`#460` B3).
    if let Some(bytes) = body {
        if !bytes.is_empty() {
            let raw_text = String::from_utf8_lossy(bytes);
            scan_url_component(&raw_text, false, &mut record_hit);
            if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(bytes) {
                let mut decoded = Vec::new();
                collect_json_strings(&json_val, &mut decoded);
                for s in &decoded {
                    scan_url_component(s, false, &mut record_hit);
                }
            } else if raw_text.contains(r#"\u"#) {
                let unescaped = crate::secret_patterns::decode_ascii_unicode_escapes(&raw_text);
                if unescaped != raw_text {
                    scan_url_component(&unescaped, false, &mut record_hit);
                }
            }
        }
    }

    (tier, categories, counts)
}

fn scan_url_component(
    raw: &str,
    plus_as_space: bool,
    record_hit: &mut impl FnMut(&'static str, RiskLevel, String),
) {
    if raw.is_empty() {
        return;
    }
    scan_text_patterns(raw, record_hit);
    if raw.contains('%') || (plus_as_space && raw.contains('+')) {
        let decoded = percent_decode_lossy(raw, plus_as_space);
        if decoded != raw {
            scan_text_patterns(&decoded, record_hit);
            if decoded.contains('%') {
                let decoded2 = percent_decode_lossy(&decoded, false);
                if decoded2 != decoded {
                    scan_text_patterns(&decoded2, record_hit);
                }
            }
        }
    }
}

fn percent_decode_lossy(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_json_strings(v, out);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

fn canonical_sha256_hex(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            hasher.update([0u8]);
        }
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn unescape_json_escapes_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                b'/' => {
                    out.push('/');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                    continue;
                }
                b'u' if i + 5 < bytes.len() => {
                    if let (Some(h0), Some(h1), Some(h2), Some(h3)) = (
                        hex_nibble(bytes[i + 2]),
                        hex_nibble(bytes[i + 3]),
                        hex_nibble(bytes[i + 4]),
                        hex_nibble(bytes[i + 5]),
                    ) {
                        let code = ((h0 as u32) << 12)
                            | ((h1 as u32) << 8)
                            | ((h2 as u32) << 4)
                            | (h3 as u32);
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                }
                _ => {}
            }
        }
        // Preserve full UTF-8 scalar from `input[i..]`.
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn decode_escape_byte_at(bytes: &[u8], i: usize) -> Option<(u8, usize)> {
    if i + 2 < bytes.len() && bytes[i] == b'%' {
        if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
            return Some(((hi << 4) | lo, 3));
        }
    }
    if i + 5 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'u' {
        if let (Some(h0), Some(h1), Some(h2), Some(h3)) = (
            hex_nibble(bytes[i + 2]),
            hex_nibble(bytes[i + 3]),
            hex_nibble(bytes[i + 4]),
            hex_nibble(bytes[i + 5]),
        ) {
            let code = ((h0 as u32) << 12) | ((h1 as u32) << 8) | ((h2 as u32) << 4) | (h3 as u32);
            if code <= 0x7f {
                return Some((code as u8, 6));
            }
        }
    }
    None
}

fn scan_text_patterns(text: &str, record_hit: &mut impl FnMut(&'static str, RiskLevel, String)) {
    for key in collect_private_key_blocks(text) {
        record_hit("credential_private_key", RiskLevel::Red, key);
    }
    for tok in collect_github_tokens(text) {
        record_hit(
            "credential_github_token",
            RiskLevel::Red,
            canonical_sha256_hex(&[&tok]),
        );
    }
    for key in collect_aws_access_keys(text) {
        record_hit(
            "credential_aws_key",
            RiskLevel::Red,
            canonical_sha256_hex(&[&key]),
        );
    }
    for key in collect_sentinel_caller_keys(text) {
        let lower = key.to_ascii_lowercase();
        record_hit(
            "credential_sentinel_key",
            RiskLevel::Red,
            canonical_sha256_hex(&[&lower]),
        );
    }
    for tok in collect_api_secret_tokens(text) {
        record_hit(
            "credential_api_token",
            RiskLevel::Red,
            canonical_sha256_hex(&[&tok]),
        );
    }
    for ip in iter_ipv4_quads(text) {
        if ip[0] == 100 && (64..=127).contains(&ip[1]) {
            record_hit(
                "infra_tailnet_ip",
                RiskLevel::Orange,
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            );
        } else if !is_rfc5737_or_loopback(ip)
            && (ip[0] == 10
                || (ip[0] == 192 && ip[1] == 168)
                || (ip[0] == 172 && (16..=31).contains(&ip[1])))
        {
            record_hit(
                "infra_private_ip",
                RiskLevel::Orange,
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            );
        }
    }
    crate::secret_patterns::scan_secret_patterns(text, &mut |cat, level| {
        record_hit(cat, level, "secret_pattern".into());
    });
    for host in collect_tailnet_hostnames(text) {
        record_hit("infra_tailnet_host", RiskLevel::Orange, host);
    }
    if contains_host_port(text) {
        record_hit("infra_host_port", RiskLevel::Orange, "detected".into());
    }
    if contains_apple_udid(text) {
        record_hit("infra_device_udid", RiskLevel::Orange, "detected".into());
    }
    if contains_hex_device_key(text) {
        record_hit("infra_device_key", RiskLevel::Orange, "detected".into());
    }
    if contains_local_fs_path(text) {
        record_hit("infra_local_path", RiskLevel::Orange, "detected".into());
    }
}

fn collect_private_key_blocks(text: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "PRIVATE KEY-----";
    const END_MARKER: &str = "-----END ";
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(rel_start) = text[offset..].find(BEGIN) {
        let block_start = offset + rel_start;
        let label_start = block_start + BEGIN.len();
        let rest = &text[label_start..];
        if let Some(end) = rest.find(END) {
            let label = &rest[..end];
            if label.len() <= 32
                && label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                let after_header = &rest[end + END.len()..];
                // Bound the PEM body at `-----END ... PRIVATE KEY-----`, the next `-----BEGIN `,
                // or an unescaped JSON string quote `"` so raw JSON and decoded JSON extract the
                // exact same full body slice.
                let mut body_end = after_header.len();
                if let Some(next_begin) = after_header.find(BEGIN) {
                    body_end = body_end.min(next_begin);
                }
                if let Some(end_pos) = after_header[..body_end].find(END_MARKER) {
                    body_end = body_end.min(end_pos);
                }
                // Stop at the first unescaped `"` inside `after_header[..body_end]`.
                let ab = &after_header.as_bytes()[..body_end];
                let mut q = 0;
                while q < ab.len() {
                    if ab[q] == b'\\' {
                        q = (q + 2).min(ab.len());
                        continue;
                    }
                    if ab[q] == b'"' {
                        body_end = q;
                        break;
                    }
                    q += 1;
                }
                let raw_body = &after_header[..body_end];
                let unescaped = unescape_json_escapes_lossy(raw_body);
                let canonical_body: String =
                    unescaped.chars().filter(|c| !c.is_whitespace()).collect();
                out.push(canonical_sha256_hex(&[label, &canonical_body]));
            }
        }
        offset = label_start;
    }
    out
}

fn collect_prefixed_tokens(
    text: &str,
    prefix: &str,
    min_tail_len: usize,
    is_tail: impl Fn(u8) -> bool,
) -> Vec<String> {
    let bytes = text.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + pbytes.len() <= bytes.len() {
        if &bytes[i..i + pbytes.len()] == pbytes {
            // Ensure token boundary before prefix.
            let boundary_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if boundary_ok {
                let mut j = i + pbytes.len();
                let mut canonical = String::from(prefix);
                let mut tail_len = 0usize;
                while j < bytes.len() {
                    if is_tail(bytes[j]) {
                        canonical.push(bytes[j] as char);
                        tail_len += 1;
                        j += 1;
                    } else if let Some((decoded_b, step)) = decode_escape_byte_at(bytes, j) {
                        if is_tail(decoded_b) {
                            canonical.push(decoded_b as char);
                            tail_len += 1;
                            j += step;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if tail_len >= min_tail_len {
                    out.push(canonical);
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn collect_github_tokens(text: &str) -> Vec<String> {
    let is_gh_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = Vec::new();
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"] {
        out.extend(collect_prefixed_tokens(text, prefix, 20, is_gh_char));
    }
    out
}

fn collect_aws_access_keys(text: &str) -> Vec<String> {
    const AWS_DOC_PLACEHOLDER: &str = "AKIAIOSFODNN7EXAMPLE";
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA" {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let after_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            let tail_ok = bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            if before_ok && after_ok && tail_ok && &text[i..i + 20] != AWS_DOC_PLACEHOLDER {
                out.push(text[i..i + 20].to_string());
                i += 20;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn collect_sentinel_caller_keys(text: &str) -> Vec<String> {
    collect_prefixed_tokens(text, "apk_", 32, |b| b.is_ascii_hexdigit())
}

fn collect_api_secret_tokens(text: &str) -> Vec<String> {
    let is_tok = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut out = Vec::new();
    for prefix in ["sk-ant-", "sk-proj-", "xoxb-", "xoxp-"] {
        out.extend(collect_prefixed_tokens(text, prefix, 16, is_tok));
    }
    out
}

fn iter_ipv4_quads(text: &str) -> Vec<[u8; 4]> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.'))
        {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let after_ok = (i == bytes.len() || !bytes[i].is_ascii_alphanumeric())
                && decode_escape_byte_at(bytes, i).is_none_or(|(b, _)| !b.is_ascii_alphanumeric());
            if after_ok {
                let candidate = &text[start..i];
                let parts: Vec<&str> = candidate.split('.').collect();
                if parts.len() == 4 {
                    if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (
                        parts[0].parse::<u8>(),
                        parts[1].parse::<u8>(),
                        parts[2].parse::<u8>(),
                        parts[3].parse::<u8>(),
                    ) {
                        out.push([a, b, c, d]);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn is_rfc5737_or_loopback(ip: [u8; 4]) -> bool {
    ip[0] == 127
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 2)
        || (ip[0] == 198 && ip[1] == 51 && ip[2] == 100)
        || (ip[0] == 203 && ip[1] == 0 && ip[2] == 113)
}

fn collect_tailnet_hostnames(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let suffix = b".ts.net";
    let mut out = Vec::new();
    let mut i = 1;
    while i + suffix.len() <= bytes.len() {
        if &bytes[i..i + suffix.len()] == suffix {
            let after_ok = i + suffix.len() == bytes.len()
                || !(bytes[i + suffix.len()].is_ascii_alphanumeric()
                    || bytes[i + suffix.len()] == b'-'
                    || bytes[i + suffix.len()] == b'.');
            let before_ok = bytes[i - 1].is_ascii_alphanumeric();
            if before_ok && after_ok {
                // Walk backwards across hostname chars AND percent (`%XX`) / JSON unicode
                // (`\uXXXX`) escape sequences so raw-pass matches like `%61lpha.ts.net` or
                // `\u0061lpha.ts.net` canonicalize identically to the decoded-pass match.
                let mut start = i;
                while start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric()
                        || bytes[start - 1] == b'-'
                        || bytes[start - 1] == b'.'
                        || bytes[start - 1] == b'%'
                        || bytes[start - 1] == b'\\')
                {
                    start -= 1;
                }
                let raw_candidate = &text[start..i + suffix.len()];
                let unescaped = unescape_json_escapes_lossy(raw_candidate);
                let decoded1 = if unescaped.contains('%') {
                    percent_decode_lossy(&unescaped, false)
                } else {
                    unescaped
                };
                let decoded2 = if decoded1.contains('%') {
                    percent_decode_lossy(&decoded1, false)
                } else {
                    decoded1
                };
                let canon_lower = decoded2.to_ascii_lowercase();
                // Extract the trailing valid hostname `[a-z0-9.-]+.ts.net` (strips any
                // preceding decoded delimiter such as `/` or `"` from `%2f%61lpha.ts.net`).
                let cb = canon_lower.as_bytes();
                let mut hstart = cb.len();
                while hstart > 0
                    && (cb[hstart - 1].is_ascii_alphanumeric()
                        || cb[hstart - 1] == b'-'
                        || cb[hstart - 1] == b'.')
                {
                    hstart -= 1;
                }
                let host = canon_lower[hstart..].trim_start_matches('.');
                if !host.is_empty() && host.ends_with(".ts.net") && host.len() > suffix.len() {
                    out.push(host.to_string());
                }
                i += suffix.len();
                continue;
            }
        }
        i += 1;
    }
    out
}

fn parse_ipv4_quad(candidate: &str) -> Option<[u8; 4]> {
    let mut parts = candidate.split('.');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    let d = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_octet = |s: &str| -> Option<u8> {
        if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        s.parse::<u8>().ok()
    };
    Some([
        parse_octet(a)?,
        parse_octet(b)?,
        parse_octet(c)?,
        parse_octet(d)?,
    ])
}

/// Unambiguous 2-label bare `host:port` suffixes: classic non-word RFC/IANA gTLDs plus
/// internal infrastructure suffixes (none overlap with common code properties or file extensions).
fn is_unambiguous_two_label_suffix(tld_lower: &str) -> bool {
    matches!(
        tld_lower,
        "com"
            | "net"
            | "org"
            | "edu"
            | "gov"
            | "mil"
            | "arpa"
            | "local"
            | "internal"
            | "lan"
            | "corp"
            | "localdomain"
            | "private"
            | "tailnet"
            | "svc"
            | "intranet"
    )
}

/// Multi-dot source/build/artifact file extensions excluded from bare 3+ label `host:port`
/// shape matching (e.g. `build.gradle.kts:15`, `app.min.js:42`).
fn is_multidot_file_extension(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "kts"
            | "kt"
            | "gradle"
            | "js"
            | "ts"
            | "tsx"
            | "jsx"
            | "mjs"
            | "cjs"
            | "css"
            | "scss"
            | "map"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "xml"
            | "html"
            | "md"
            | "txt"
            | "rs"
            | "py"
            | "go"
            | "java"
            | "swift"
            | "rb"
            | "php"
            | "sh"
            | "sql"
            | "lock"
            | "log"
            | "csv"
            | "gz"
            | "tar"
            | "zip"
            | "wasm"
            | "plist"
            | "strings"
            | "pbxproj"
            | "xcconfig"
    )
}

fn is_rfc3986_userinfo_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
        )
}

/// Returns `true` if `text[..start]` ends with any RFC 3986-valid URI scheme (`scheme://`,
/// excluding `file://`), optionally followed by RFC 3986 `userinfo@`
/// (e.g. `https://user=svc@example.io:443`, `git://example.com:9418`, `xyz://203.0.114.9:8443`).
fn has_network_url_scheme_before(text: &str, start: usize) -> bool {
    let bytes = text.as_bytes();
    let mut scheme_after = start;
    if scheme_after > 0 && bytes[scheme_after - 1] == b'@' {
        let mut u = scheme_after - 1;
        while u > 0 && is_rfc3986_userinfo_byte(bytes[u - 1]) {
            u -= 1;
        }
        if u < scheme_after - 1 {
            scheme_after = u;
        }
    }
    if scheme_after < 4 || !bytes[..scheme_after].ends_with(b"://") {
        return false;
    }
    let scheme_end = scheme_after - 3;
    let mut s = scheme_end;
    while s > 0
        && (bytes[s - 1].is_ascii_alphanumeric() || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
    {
        s -= 1;
    }
    if s == scheme_end || !bytes[s].is_ascii_alphabetic() {
        return false;
    }
    let boundary_ok = s == 0
        || !(bytes[s - 1].is_ascii_alphanumeric()
            || matches!(bytes[s - 1], b'+' | b'-' | b'.' | b'_'));
    if !boundary_ok {
        return false;
    }
    !text[s..scheme_end].eq_ignore_ascii_case("file")
}

fn contains_host_port(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (colon, &b) in bytes.iter().enumerate() {
        if b != b':' || colon == 0 || colon + 1 >= bytes.len() {
            continue;
        }
        // Parse explicit port in 1..=65535 without leading zeros.
        let port_start = colon + 1;
        if !(b'1'..=b'9').contains(&bytes[port_start]) {
            continue;
        }
        let mut port_end = port_start;
        while port_end < bytes.len() && bytes[port_end].is_ascii_digit() {
            port_end += 1;
        }
        let port_len = port_end - port_start;
        if port_len == 0 || port_len > 5 {
            continue;
        }
        // Reject `:12:34` (timestamps/IPv6), `:1.2` (dotted versions), and trailing alphanumerics.
        if port_end < bytes.len() {
            let next = bytes[port_end];
            if next.is_ascii_alphanumeric() || next == b':' {
                continue;
            }
            if next == b'.'
                && port_end + 1 < bytes.len()
                && bytes[port_end + 1].is_ascii_alphanumeric()
            {
                continue;
            }
        }
        let Ok(port) = text[port_start..port_end].parse::<u32>() else {
            continue;
        };
        if !(1..=65535).contains(&port) {
            continue;
        }

        // Walk backwards to extract the candidate host (ASCII `[a-zA-Z0-9.-]`).
        let mut start = colon;
        while start > 0
            && (bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'.'
                || bytes[start - 1] == b'-')
        {
            start -= 1;
        }
        if start == colon {
            continue;
        }
        let has_url_scheme = has_network_url_scheme_before(text, start);
        if start > 0 {
            let prev = bytes[start - 1];
            if prev == b'_' || prev == b':' {
                continue;
            }
            // Reject relative file paths like `src/foo.rs:42` while allowing `scheme://[user@]host:port`.
            if prev == b'/' && !has_url_scheme {
                continue;
            }
        }

        let host = &text[start..colon];
        if !host.contains('.')
            || host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.ends_with('-')
        {
            continue;
        }

        // Branch 1: IPv4:port (excluding RFC 5737 doc IPs, loopback, and unspecified `0.x.x.x`).
        if let Some(ip) = parse_ipv4_quad(host) {
            if !is_rfc5737_or_loopback(ip) && ip[0] != 0 {
                return true;
            }
            continue;
        }

        // Validate DNS label syntax (and uniform case per label to reject MixedCase code chains).
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() < 2 {
            continue;
        }
        let labels_valid = labels.iter().all(|label| {
            let has_lower = label.bytes().any(|c| c.is_ascii_lowercase());
            let has_upper = label.bytes().any(|c| c.is_ascii_uppercase());
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !(has_lower && has_upper)
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
        if !labels_valid {
            continue;
        }
        let tld = labels[labels.len() - 1];
        if !(2..=24).contains(&tld.len()) || !tld.bytes().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let host_lower = host.to_ascii_lowercase();
        if host_lower == "localhost.localdomain" {
            continue;
        }
        // Port 80/443 exemption applies ONLY to GitHub itself.
        if (port == 80 || port == 443)
            && (host_lower == "github.com"
                || host_lower.ends_with(".github.com")
                || host_lower.ends_with(".githubusercontent.com"))
        {
            continue;
        }

        // Branch 2: Explicit URL-scheme-prefixed `scheme://[userinfo@]host:port`.
        if has_url_scheme {
            return true;
        }

        // Branch 3: Shape-based bare `host:port` (no public TLD allowlist):
        // - `>= 3` labels: any valid uniform-case DNS FQDN whose final label is not a multi-dot
        //   file extension (catches `api.example.io:8443`, `runner.example.dev:2222`,
        //   `vpn.acme.network:8443`, `host.example.net:8444`, `*.ts.net:8444`, etc.).
        // - `2` labels: unambiguous RFC/infra suffixes (`example.com:443`, `box.local:22`,
        //   `api.internal:8080`) while blocking `foo.bar:8080`, `std.io:80`, `main.rs:42`, etc.
        let tld_lower = tld.to_ascii_lowercase();
        if (labels.len() >= 3 && !is_multidot_file_extension(&tld_lower))
            || (labels.len() == 2 && is_unambiguous_two_label_suffix(&tld_lower))
        {
            return true;
        }
    }
    false
}

/// Detects Apple-style hardware UDIDs (`8hex-16hex`, e.g. `00001111-0011223344556677`).
///
/// Strict token boundaries ensure standard UUIDs (`8-4-4-4-12`) and 40-char Git commit SHAs
/// do not false-positive.
fn contains_apple_udid(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 25 {
        return false;
    }
    for i in 0..=bytes.len() - 25 {
        if bytes[i + 8] != b'-' {
            continue;
        }
        let before_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'-'
                || bytes[i - 1] == b'_');
        let after_ok = i + 25 == bytes.len()
            || !(bytes[i + 25].is_ascii_alphanumeric()
                || bytes[i + 25] == b'-'
                || bytes[i + 25] == b'_');
        if before_ok
            && after_ok
            && bytes[i..i + 8].iter().all(u8::is_ascii_hexdigit)
            && bytes[i + 9..i + 25].iter().all(u8::is_ascii_hexdigit)
        {
            return true;
        }
    }
    false
}

/// Detects hex device keys / internal device identifiers such as `ios_b32e3b0ff0b3`.
fn contains_hex_device_key(text: &str) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"ios_",
        b"android_",
        b"macos_",
        b"mac_",
        b"dev_",
        b"device_",
        b"node_",
        b"sim_",
        b"ipados_",
        b"watchos_",
        b"linux_",
    ];
    let bytes = text.as_bytes();
    for &prefix in PREFIXES {
        let plen = prefix.len();
        if bytes.len() < plen + 8 {
            continue;
        }
        let mut i = 0;
        while i + plen + 8 <= bytes.len() {
            if bytes[i..i + plen].eq_ignore_ascii_case(prefix) {
                let before_ok =
                    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                if before_ok {
                    let tail_start = i + plen;
                    let mut j = tail_start;
                    while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    let tail_len = j - tail_start;
                    let after_ok =
                        j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                    if after_ok && (8..=64).contains(&tail_len) {
                        let has_digit = bytes[tail_start..j].iter().any(u8::is_ascii_digit);
                        if has_digit || tail_len >= 12 {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    false
}

/// Detects local Unix/macOS filesystem paths (`/Users/...`, `/home/...`, `/etc/...`, etc.)
/// while ignoring GitHub URLs (`.../blob/main/etc/...`), lowercase `/users/` API paths,
/// and relative repo paths (`./etc/...`, `crates/foo/etc/...`).
fn has_file_uri_prefix_before(bytes: &[u8], i: usize) -> bool {
    let check_scheme = |prefix_len: usize, expected: &[u8]| -> bool {
        if i < prefix_len {
            return false;
        }
        let start = i - prefix_len;
        let boundary_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        boundary_ok && bytes[start..i].eq_ignore_ascii_case(expected)
    };
    check_scheme(7, b"file://") || check_scheme(16, b"file://localhost")
}

fn contains_local_fs_path(text: &str) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"/Users/",
        b"/home/",
        b"/etc/",
        b"/root/",
        b"/private/etc/",
        b"/private/var/",
    ];
    let bytes = text.as_bytes();
    for &prefix in PREFIXES {
        let plen = prefix.len();
        if bytes.len() <= plen {
            continue;
        }
        let mut i = 0;
        while i + plen < bytes.len() {
            if &bytes[i..i + plen] == prefix {
                let has_file_uri = has_file_uri_prefix_before(bytes, i);
                let before_ok = i == 0
                    || has_file_uri
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || matches!(bytes[i - 1], b'.' | b'-' | b'_' | b'/'));
                let next = bytes[i + plen];
                let next_ok = next.is_ascii_alphanumeric() || matches!(next, b'.' | b'_' | b'-');
                if before_ok && next_ok {
                    return true;
                }
            }
            i += 1;
        }
    }
    false
}

/// Returns `true` when the request targets GitHub repository settings or admin resources.
pub fn is_repo_admin_action(method: &str, path: &str, body: Option<&[u8]>) -> bool {
    let method_upper = method.trim().to_ascii_uppercase();
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let Some(canon) = ap_core::canon::canonicalize_for_classified_match(raw_path) else {
        return false;
    };
    if canon.had_param_or_encoding {
        return false;
    }
    let clean_path = canon.canonical.as_str();
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    if is_repo_admin_rest_action(&method_upper, &segs) {
        return true;
    }

    if method_upper == "POST" && clean_path.eq_ignore_ascii_case("/graphql") {
        if let Some(bytes) = body {
            if ap_core::policy::parse_json_no_dup_keys(bytes).is_ok() {
                if let Some(fields) = ap_core::github::extract_graphql_mutation_fields(bytes) {
                    return fields.iter().any(|f| is_repo_admin_graphql_mutation(f));
                }
            }
        }
    }

    false
}

fn is_repo_admin_rest_action(method_upper: &str, segs: &[&str]) -> bool {
    let non_empty = |s: &str| !s.is_empty();
    let is_write = matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE");
    if !is_write {
        return false;
    }
    let Some((r, rest)) = segs.split_first() else {
        return false;
    };
    if !r.eq_ignore_ascii_case("repos") || rest.len() < 2 {
        return false;
    }
    let (owner, repo) = (rest[0], rest[1]);
    if !non_empty(owner) || !non_empty(repo) {
        return false;
    }
    let sub = &rest[2..];
    match sub {
        // Repository settings update or root repository deletion: PATCH/DELETE /repos/{owner}/{repo}
        [] => matches!(method_upper, "PATCH" | "DELETE"),
        // Branch protection: /repos/{owner}/{repo}/branches/{branch}/protection[/**]
        [branches, branch, protection, ..]
            if branches.eq_ignore_ascii_case("branches")
                && non_empty(branch)
                && protection.eq_ignore_ascii_case("protection") =>
        {
            true
        }
        // Actions / Dependabot / Codespaces secrets, variables, permissions.
        [actions, kind, ..]
            if actions.eq_ignore_ascii_case("actions")
                && (kind.eq_ignore_ascii_case("secrets")
                    || kind.eq_ignore_ascii_case("variables")
                    || kind.eq_ignore_ascii_case("permissions")) =>
        {
            true
        }
        [dependabot, secrets, ..]
            if dependabot.eq_ignore_ascii_case("dependabot")
                && secrets.eq_ignore_ascii_case("secrets") =>
        {
            true
        }
        [codespaces, secrets, ..]
            if codespaces.eq_ignore_ascii_case("codespaces")
                && secrets.eq_ignore_ascii_case("secrets") =>
        {
            true
        }
        // Rulesets, environments, webhooks, collaborators, deploy keys, transfer, pages.
        [first, ..]
            if first.eq_ignore_ascii_case("rulesets")
                || first.eq_ignore_ascii_case("environments")
                || first.eq_ignore_ascii_case("hooks")
                || first.eq_ignore_ascii_case("collaborators")
                || first.eq_ignore_ascii_case("keys")
                || first.eq_ignore_ascii_case("transfer")
                || first.eq_ignore_ascii_case("pages") =>
        {
            true
        }
        _ => false,
    }
}

fn is_repo_admin_graphql_mutation(field_name: &str) -> bool {
    matches!(
        field_name,
        "updateRepository"
            | "deleteRepository"
            | "archiveRepository"
            | "unarchiveRepository"
            | "transferRepository"
            | "createBranchProtectionRule"
            | "updateBranchProtectionRule"
            | "deleteBranchProtectionRule"
            | "createRepositoryRuleset"
            | "updateRepositoryRuleset"
            | "deleteRepositoryRuleset"
    )
}

/// Pure, exhaustive Autopilot decision evaluator (NO wildcard arm!).
///
/// Always consume the **final** post-escalation `RiskLevel`, never a pre-escalation raw tier.
pub fn evaluate_autopilot(
    final_risk_level: RiskLevel,
    max_tier: AutopilotMaxTier,
    grant_allows_green: bool,
    grant_allows_orange: bool,
) -> AutopilotOutcome {
    match (
        final_risk_level,
        max_tier,
        grant_allows_green,
        grant_allows_orange,
    ) {
        // Hard invariant: Red is NEVER auto-approved under ANY configuration combination.
        (RiskLevel::Red, AutopilotMaxTier::Off, false, false)
        | (RiskLevel::Red, AutopilotMaxTier::Off, false, true)
        | (RiskLevel::Red, AutopilotMaxTier::Off, true, false)
        | (RiskLevel::Red, AutopilotMaxTier::Off, true, true)
        | (RiskLevel::Red, AutopilotMaxTier::Green, false, false)
        | (RiskLevel::Red, AutopilotMaxTier::Green, false, true)
        | (RiskLevel::Red, AutopilotMaxTier::Green, true, false)
        | (RiskLevel::Red, AutopilotMaxTier::Green, true, true)
        | (RiskLevel::Red, AutopilotMaxTier::Orange, false, false)
        | (RiskLevel::Red, AutopilotMaxTier::Orange, false, true)
        | (RiskLevel::Red, AutopilotMaxTier::Orange, true, false)
        | (RiskLevel::Red, AutopilotMaxTier::Orange, true, true) => AutopilotOutcome::ManualHold,

        // Green (RiskLevel::None): allowed when max_tier is Green or Orange AND grant declares green.
        (RiskLevel::None, AutopilotMaxTier::Green, true, false)
        | (RiskLevel::None, AutopilotMaxTier::Green, true, true)
        | (RiskLevel::None, AutopilotMaxTier::Orange, true, false)
        | (RiskLevel::None, AutopilotMaxTier::Orange, true, true) => AutopilotOutcome::AutoApprove,

        // Orange: opt-in only — requires max_tier == Orange, grant declares orange, AND grant
        // allows green (preserves escalation monotonicity: None -> Orange never widens access).
        (RiskLevel::Orange, AutopilotMaxTier::Orange, true, true) => AutopilotOutcome::AutoApprove,

        // Everything else holds manually.
        (RiskLevel::None, AutopilotMaxTier::Off, false, false)
        | (RiskLevel::None, AutopilotMaxTier::Off, false, true)
        | (RiskLevel::None, AutopilotMaxTier::Off, true, false)
        | (RiskLevel::None, AutopilotMaxTier::Off, true, true)
        | (RiskLevel::None, AutopilotMaxTier::Green, false, false)
        | (RiskLevel::None, AutopilotMaxTier::Green, false, true)
        | (RiskLevel::None, AutopilotMaxTier::Orange, false, false)
        | (RiskLevel::None, AutopilotMaxTier::Orange, false, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Off, false, false)
        | (RiskLevel::Orange, AutopilotMaxTier::Off, false, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Off, true, false)
        | (RiskLevel::Orange, AutopilotMaxTier::Off, true, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Green, false, false)
        | (RiskLevel::Orange, AutopilotMaxTier::Green, false, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Green, true, false)
        | (RiskLevel::Orange, AutopilotMaxTier::Green, true, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Orange, false, false)
        | (RiskLevel::Orange, AutopilotMaxTier::Orange, false, true)
        | (RiskLevel::Orange, AutopilotMaxTier::Orange, true, false) => {
            AutopilotOutcome::ManualHold
        }
    }
}

/// Extract deterministic Layer 3 pattern-scan category names only (NEVER matched values,
/// payload bytes, or Layer 2 operation categories), aligned with [`TierDecisionRec::scan_categories`].
pub fn extract_scan_categories(method: &str, path: &str, body: Option<&[u8]>) -> Vec<String> {
    scan_payload_patterns(method, path, body).1
}

/// Inputs describing one Autopilot auto-approval decision audit line.
pub struct DecisionRecordInput<'a> {
    pub request_id: &'a str,
    pub grant_id: &'a str,
    pub final_tier: RiskLevel,
    pub method: &'a str,
    pub path: &'a str,
    pub body: Option<&'a [u8]>,
    pub policy_generation: u64,
}

/// Write the fail-closed Autopilot decision audit record.
///
/// If this returns `Err`, callers MUST NOT approve or forward the request.
pub fn try_record_autopilot_decision(
    input: DecisionRecordInput<'_>,
    audit: &AuditSink,
) -> io::Result<AutopilotDecisionRec> {
    let rec = AutopilotDecisionRec {
        request_id: input.request_id.to_string(),
        approver: APPROVER_AUTOPILOT,
        owner_presence_verified: false,
        decision_source: DECISION_SOURCE_AUTOPILOT,
        final_tier: tier_display_str(input.final_tier),
        scan_categories: extract_scan_categories(input.method, input.path, input.body),
        classifier_version: CLASSIFIER_VERSION,
        policy_generation: input.policy_generation,
        grant_id: input.grant_id.to_string(),
        cancel_reason: None,
    };
    audit.try_write_autopilot_decision(&rec)?;
    Ok(rec)
}

/// Build an [`AutopilotDecisionRec`] for either a won approval or a cancelled outcome.
#[allow(clippy::too_many_arguments)]
fn build_autopilot_rec(
    request_id: &str,
    decision_source: &'static str,
    cancel_reason: Option<&'static str>,
    grant_id: &str,
    final_tier: RiskLevel,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    policy_generation: u64,
) -> AutopilotDecisionRec {
    AutopilotDecisionRec {
        request_id: request_id.to_string(),
        approver: APPROVER_AUTOPILOT,
        owner_presence_verified: false,
        decision_source,
        final_tier: tier_display_str(final_tier),
        scan_categories: extract_scan_categories(method, path, body),
        classifier_version: CLASSIFIER_VERSION,
        policy_generation,
        grant_id: grant_id.to_string(),
        cancel_reason,
    }
}

/// Emit an Autopilot audit record through the durable sink in `fail_closed` mode,
/// or through `app.audit` in `best_effort` mode.
async fn emit_autopilot_audit(
    app: &PtApp,
    request_id: &str,
    rec: &AutopilotDecisionRec,
    gating: bool,
) -> io::Result<()> {
    if let Some(ref sink) = app.durable {
        let record = crate::durable::record::Record::from_autopilot(request_id, rec)
            .map_err(|_| io::Error::other("autopilot durable record encode failed"))?;
        if gating {
            sink.append_gating(record)
                .await
                .map_err(|_| io::Error::other("autopilot durable audit write failed"))?;
        } else {
            sink.append_non_waiting(record);
        }
        Ok(())
    } else {
        app.audit.try_write_autopilot_decision(rec)
    }
}

/// Outcome of running the cancellable `auto_approved_pending` window for one held request.
#[derive(Debug, PartialEq, Eq)]
pub enum AutoApproveWindowOutcome {
    /// Request was not eligible for Autopilot (stayed in normal manual hold).
    NotEligible,
    /// Policy generation changed during the pending window; reverted to manual hold.
    CancelledPolicyChanged,
    /// Policy lowered/disabled Autopilot or escalated the request tier; reverted to manual hold.
    CancelledByPolicy,
    /// Gating audit write failed before `try_approve_keep_hold`; failed closed with zero
    /// forwarding and entry kept pending in manual hold.
    CancelledAuditUnavailable,
    /// Went through `app.hold.approve_if` with `approver = "autopilot"`.
    Approved(ApproveResult),
}

/// Parameters for one request's cancellable `auto_approved_pending` window.
pub struct AutoApproveWindowParams {
    pub held_id: String,
    pub identity: String,
    pub route: String,
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub initial_generation: u64,
    pub initial_max_tier: AutopilotMaxTier,
    pub initial_grant: Option<MatchedHoldGrant>,
    pub pending_window: Duration,
}

/// Run the cancellable `auto_approved_pending` window for one held request.
///
/// Returns immediately with [`AutoApproveWindowOutcome::NotEligible`] when
/// `initial_max_tier == AutopilotMaxTier::Off` — before running any risk classification,
/// canonicalization, or JSON parsing.
///
/// Re-checks the live policy snapshot (generation, `still_held`, `max_tier`, grant tiers,
/// and classified `RiskLevel`) after the pending window, performs the gating fail-closed
/// `AutopilotDecisionRec` audit write **before** calling [`crate::hold::Table::try_approve_keep_hold`],
/// and re-checks the live policy again inside the table lock.
///
/// If the gating audit write fails, `try_approve_keep_hold` is never called, zero bytes
/// are forwarded, and the entry remains pending in manual hold. Non-gating
/// `autopilot_cancelled` records are emitted best-effort on cancelled outcomes.
pub async fn run_auto_approve_window(
    app: &Arc<PtApp>,
    params: AutoApproveWindowParams,
) -> AutoApproveWindowOutcome {
    // Off must be completely inert: skip all classification/canonicalization/JSON parsing.
    if params.initial_max_tier == AutopilotMaxTier::Off {
        return AutoApproveWindowOutcome::NotEligible;
    }
    let Some(initial_grant) = params.initial_grant.as_ref() else {
        return AutoApproveWindowOutcome::NotEligible;
    };
    // Fail closed when the cached policy snapshot is unavailable (`#460` B5): never fall back
    // to `seeded_defaults()`, which could downgrade owner-raised overrides.
    let Some(initial_loaded) = app.policy.cached_loaded() else {
        return AutoApproveWindowOutcome::NotEligible;
    };
    let initial_final_risk = classify_tier_decision(
        initial_loaded.snap.tier_overrides(),
        &params.method,
        &params.path,
        Some(&params.body),
    )
    .final_tier;
    if evaluate_autopilot(
        initial_final_risk,
        params.initial_max_tier,
        initial_grant.allows_green,
        initial_grant.allows_orange,
    ) != AutopilotOutcome::AutoApprove
    {
        return AutoApproveWindowOutcome::NotEligible;
    }

    // Cancellable `auto_approved_pending` window.
    if !params.pending_window.is_zero() {
        tokio::time::sleep(params.pending_window).await;
    }

    // Helper to record a cancelled outcome (non-waiting in durable mode).
    let emit_cancelled = |grant_id: &str, final_tier: RiskLevel, gen: u64, reason: &'static str| {
        let app = Arc::clone(app);
        let held_id = params.held_id.clone();
        let method = params.method.clone();
        let path = params.path.clone();
        let body = params.body.clone();
        let grant_id = grant_id.to_string();
        async move {
            let rec = build_autopilot_rec(
                &held_id,
                DECISION_SOURCE_CANCELLED,
                Some(reason),
                &grant_id,
                final_tier,
                &method,
                &path,
                Some(&body),
                gen,
            );
            let _ = emit_autopilot_audit(&app, &held_id, &rec, false).await;
        }
    };

    // Helper to clear the server-issued `autopilot_deadline_at` on any cancellation/non-approval
    // outcome and broadcast the updated pending event to subscribers (`#308` B11 F1).
    let clear_deadline = || {
        if let Some(ref apns) = app.apns {
            let _ = apns.clear_autopilot_deadline(&params.held_id);
        }
    };

    // Pre-approve live policy re-check (no lock yet; avoids dropping on kill-switch).
    let Some(live) = app.policy.current() else {
        clear_deadline();
        emit_cancelled(
            &initial_grant.grant_id,
            initial_final_risk,
            params.initial_generation,
            "policy_unavailable",
        )
        .await;
        return AutoApproveWindowOutcome::CancelledPolicyChanged;
    };
    if live.generation != params.initial_generation {
        clear_deadline();
        emit_cancelled(
            &initial_grant.grant_id,
            initial_final_risk,
            live.generation,
            "policy_changed",
        )
        .await;
        return AutoApproveWindowOutcome::CancelledPolicyChanged;
    }
    let live_max_tier = live.snap.autopilot_max_tier();
    if live_max_tier == AutopilotMaxTier::Off {
        clear_deadline();
        emit_cancelled(
            &initial_grant.grant_id,
            initial_final_risk,
            live.generation,
            "kill_switch_off",
        )
        .await;
        return AutoApproveWindowOutcome::CancelledByPolicy;
    }
    let live_grant = match live.snap.evaluate_verdict_with_hold_grant(
        &params.identity,
        &params.route,
        &params.method,
        &params.path,
        Some(&params.body),
    ) {
        Ok((Verdict::Hold, Some(g))) => g,
        _ => {
            clear_deadline();
            emit_cancelled(
                &initial_grant.grant_id,
                initial_final_risk,
                live.generation,
                "grant_revoked",
            )
            .await;
            return AutoApproveWindowOutcome::CancelledByPolicy;
        }
    };
    let live_final_risk = classify_tier_decision(
        live.snap.tier_overrides(),
        &params.method,
        &params.path,
        Some(&params.body),
    )
    .final_tier;
    if evaluate_autopilot(
        live_final_risk,
        live_max_tier,
        live_grant.allows_green,
        live_grant.allows_orange,
    ) != AutopilotOutcome::AutoApprove
    {
        clear_deadline();
        emit_cancelled(
            &live_grant.grant_id,
            live_final_risk,
            live.generation,
            "policy_ineligible",
        )
        .await;
        return AutoApproveWindowOutcome::CancelledByPolicy;
    }

    // Gating fail-closed audit write MUST succeed BEFORE `try_approve_keep_hold`.
    // If it fails: never approve, zero bytes forwarded, entry stays in manual hold.
    let rec = build_autopilot_rec(
        &params.held_id,
        DECISION_SOURCE_AUTOPILOT,
        None,
        &live_grant.grant_id,
        live_final_risk,
        &params.method,
        &params.path,
        Some(&params.body),
        live.generation,
    );
    if emit_autopilot_audit(app, &params.held_id, &rec, true)
        .await
        .is_err()
    {
        clear_deadline();
        return AutoApproveWindowOutcome::CancelledAuditUnavailable;
    }

    // Route strictly through the existing hold-approval state machine.
    // `try_approve_keep_hold` keeps the entry in manual hold when the in-lock recheck fails
    // (never drops a request during a kill-switch race).
    let app_for_lock = Arc::clone(app);
    let initial_gen = params.initial_generation;
    let outcome_opt = app
        .hold
        .try_approve_keep_hold(&params.held_id, APPROVER_AUTOPILOT, |id, held_req| {
            let Some(current) = app_for_lock.policy.current() else {
                return false;
            };
            if current.generation != initial_gen {
                return false;
            }
            let max_tier = current.snap.autopilot_max_tier();
            if max_tier == AutopilotMaxTier::Off {
                return false;
            }
            if !still_held(&current.snap, id, held_req) {
                return false;
            }
            let Ok((Verdict::Hold, Some(g))) = current.snap.evaluate_verdict_with_hold_grant(
                id,
                &held_req.route,
                &held_req.method,
                &held_req.path,
                Some(&held_req.body),
            ) else {
                return false;
            };
            let risk = classify_tier_decision(
                current.snap.tier_overrides(),
                &held_req.method,
                &held_req.path,
                Some(&held_req.body),
            )
            .final_tier;
            evaluate_autopilot(risk, max_tier, g.allows_green, g.allows_orange)
                == AutopilotOutcome::AutoApprove
        })
        .await;

    let Some(result) = outcome_opt else {
        clear_deadline();
        emit_cancelled(
            &live_grant.grant_id,
            live_final_risk,
            live.generation,
            "in_lock_recheck_cancelled",
        )
        .await;
        return AutoApproveWindowOutcome::CancelledByPolicy;
    };

    if result == ApproveResult::Success {
        if let Some(ref apns) = app.apns {
            let _ = apns.mark_autopilot_approved(&params.held_id);
        }
    } else {
        clear_deadline();
        emit_cancelled(
            &live_grant.grant_id,
            live_final_risk,
            live.generation,
            "transition_not_applied",
        )
        .await;
    }

    AutoApproveWindowOutcome::Approved(result)
}

/// Spawn the cancellable `auto_approved_pending` task only if this newly held request
/// is currently eligible under the policy snapshot that held it.
///
/// Returns `None` immediately when `initial_max_tier == AutopilotMaxTier::Off` without
/// running any classification, canonicalization, or JSON parsing. Never retroactively
/// approves already-held cards.
pub fn spawn_auto_approve_if_eligible(
    app: &Arc<PtApp>,
    params: AutoApproveWindowParams,
) -> Option<tokio::task::JoinHandle<AutoApproveWindowOutcome>> {
    spawn_auto_approve_with_deadline(app, params).map(|(handle, _)| handle)
}

/// Same as [`spawn_auto_approve_if_eligible`], also returning the server-anchored
/// Autopilot pending-window deadline (`#308`) when a **Green** (`RiskLevel::None`) hold
/// enters a pending window. Always returns `None` for the deadline on Orange/Red holds.
pub fn spawn_auto_approve_with_deadline(
    app: &Arc<PtApp>,
    params: AutoApproveWindowParams,
) -> Option<(
    tokio::task::JoinHandle<AutoApproveWindowOutcome>,
    Option<time::OffsetDateTime>,
)> {
    if params.initial_max_tier == AutopilotMaxTier::Off {
        return None;
    }
    let grant = params.initial_grant.as_ref()?;
    // Fail closed when the cached policy snapshot is unavailable (`#460` B5).
    let loaded = app.policy.cached_loaded()?;
    let final_risk = classify_tier_decision(
        loaded.snap.tier_overrides(),
        &params.method,
        &params.path,
        Some(&params.body),
    )
    .final_tier;
    if evaluate_autopilot(
        final_risk,
        params.initial_max_tier,
        grant.allows_green,
        grant.allows_orange,
    ) != AutopilotOutcome::AutoApprove
    {
        return None;
    }
    let deadline_at = if final_risk == RiskLevel::None && !params.pending_window.is_zero() {
        let dur = time::Duration::try_from(params.pending_window).unwrap_or(time::Duration::MAX);
        Some(time::OffsetDateTime::now_utc() + dur)
    } else {
        None
    };
    let app_clone = Arc::clone(app);
    let log_request_id = params.held_id.clone();
    let log_grant_id = grant.grant_id.clone();
    let handle = tokio::spawn(async move {
        let outcome = run_auto_approve_window(&app_clone, params).await;
        match &outcome {
            AutoApproveWindowOutcome::Approved(ApproveResult::Success) => {}
            other => {
                eprintln!(
                    "auth-proxy: autopilot_outcome request_id={} grant_id={} outcome={:?}",
                    log_request_id, log_grant_id, other
                );
            }
        }
        outcome
    });
    Some((handle, deadline_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hold::{Confirm, Decision, HeldRequest, Limits, Table, Upstream};
    use ap_core::config;
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct SharedBuf {
        bytes: Arc<Mutex<Vec<u8>>>,
        fail: Arc<AtomicBool>,
    }

    impl SharedBuf {
        fn contents(&self) -> String {
            String::from_utf8(self.bytes.lock().unwrap().clone()).unwrap()
        }

        fn set_fail(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("simulated sink failure"));
            }
            self.bytes.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("simulated flush failure"));
            }
            Ok(())
        }
    }

    fn policy_toml(max_tier: &str, grant_tiers: &str) -> String {
        format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agent-a"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
[[grant]]
identity = "agent-a"
route = "github"
methods = ["POST", "PATCH", "DELETE"]
decision = "hold"
path_patterns = ["/repos/*/*/issues/*/comments", "/repos/*/*/pulls/*", "/repos/*/*/merges", "/repos/*/*/git/refs/**"]
autopilot_tiers = {grant_tiers}
[autopilot]
max_tier = "{max_tier}"
pending_window_secs = 10
"#
        )
    }

    fn make_test_app(
        policy_text: &str,
        buf: SharedBuf,
    ) -> (Arc<PtApp>, PathBuf, tempfile_guard::Guard) {
        let dir = tempfile_guard::create();
        let policy_path = dir.path.join("policy.toml");
        std::fs::write(&policy_path, policy_text).unwrap();
        let cfg = config::load(policy_text).unwrap();
        let limits = Limits {
            hold: Duration::from_secs(30),
            max_total: 16,
            max_per_identity: 8,
            cooldown: Duration::from_secs(0),
        };
        let app = PtApp::build(
            policy_path.clone(),
            cfg,
            policy_text,
            AuditSink::new(Box::new(buf)),
            reqwest::Client::new(),
            reqwest::Client::new(),
            limits,
        );
        (app, policy_path, dir)
    }

    mod tempfile_guard {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        pub struct Guard {
            pub path: PathBuf,
        }

        impl Drop for Guard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }

        pub fn create() -> Guard {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ap-autopilot-test-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Guard { path }
        }
    }

    fn hold_one(table: &Table, method: &str, path: &str, body: &[u8]) -> crate::hold::Held {
        hold_one_for(table, "agent-a", method, path, body)
    }

    fn hold_one_for(
        table: &Table,
        identity: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> crate::hold::Held {
        let req = Arc::new(HeldRequest {
            method: method.into(),
            route: "github".into(),
            upstream: Upstream {
                scheme: "https".into(),
                host: "api.github.com".into(),
                port: 443,
                keep_auth: vec![],
            },
            generation: 1,
            path: path.into(),
            query: None,
            headers: vec![],
            body: bytes::Bytes::copy_from_slice(body),
            token_admitted: false,
            risk: sentinel_gate_core::RiskLevel::None,
        });
        match table.admit(identity, req, |_, _| Ok(())) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        }
    }

    fn hold_one_async(table: &Table, method: &str, path: &str, body: &[u8]) -> crate::hold::Held {
        let req = Arc::new(HeldRequest {
            method: method.into(),
            route: "github".into(),
            upstream: Upstream {
                scheme: "https".into(),
                host: "api.github.com".into(),
                port: 443,
                keep_auth: vec![],
            },
            generation: 1,
            path: path.into(),
            query: None,
            headers: vec![],
            body: bytes::Bytes::copy_from_slice(body),
            token_admitted: false,
            risk: sentinel_gate_core::RiskLevel::None,
        });
        match table.admit_async("agent-a", req, |_, _| Ok(()), |_, _, _| {}) {
            crate::hold::Admission::Held(h) => h,
            crate::hold::Admission::Refused(c) => panic!("unexpected refusal: {c:?}"),
        }
    }

    #[test]
    fn classify_autopilot_risk_produces_green_orange_and_red() {
        // Green (RiskLevel::None): allowlisted routine actions.
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/issues/1/comments", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/pulls/2/comments", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("PATCH", "/repos/org/repo/issues/comments/9", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/issues/1/labels", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/issues/1/reactions", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/api/v10/channels/12345/messages", Some(br#"{}"#)),
            RiskLevel::None
        );

        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/issues", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("PATCH", "/repos/org/repo/issues/1", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/pulls", Some(br#"{}"#)),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("PATCH", "/repos/org/repo/pulls/1", Some(br#"{}"#)),
            RiskLevel::None
        );

        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/repos/org/repo/statuses/0123456789abcdef0123456789abcdef01234567",
                Some(br#"{}"#),
            ),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/pulls/42/reviews", Some(br#"{}"#)),
            RiskLevel::None
        );

        // Orange (RiskLevel::Orange): seeded override for merge (#460).
        assert_eq!(
            classify_autopilot_risk("PUT", "/repos/org/repo/pulls/1/merge", Some(br#"{}"#)),
            RiskLevel::Orange
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/merges", Some(br#"{}"#)),
            RiskLevel::Orange
        );

        // Red (RiskLevel::Red): repo settings, delete, ambiguous encoding, malformed GraphQL.
        assert_eq!(
            classify_autopilot_risk("PATCH", "/repos/org/repo", Some(br#"{}"#)),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("DELETE", "/repos/org/repo", None),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("DELETE", "/repos/org/repo/git/refs/heads/main", None),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/issues/1/%2e%2e/merges", None),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(br#"{"query":"a","query":"b"}"#)),
            RiskLevel::Red
        );
    }

    #[test]
    fn classify_autopilot_risk_three_layer_override_defaults() {
        // Layer 1 default GREEN: issue/PR create & edit, verdict markers, and comments.
        for (method, path) in [
            ("POST", "/repos/org/repo/issues"),
            ("PATCH", "/repos/org/repo/issues/12"),
            ("POST", "/repos/org/repo/pulls"),
            ("PATCH", "/repos/org/repo/pulls/42"),
            (
                "POST",
                "/repos/org/repo/statuses/0123456789abcdef0123456789abcdef01234567",
            ),
            ("POST", "/repos/org/repo/pulls/42/reviews"),
            ("PATCH", "/repos/org/repo/pulls/comments/99"),
        ] {
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::None,
                "expected Layer 1 Green for {method} {path}"
            );
        }

        // Layer 2 seeded ORANGE: merge actions.
        for (method, path) in [
            ("PUT", "/repos/org/repo/pulls/42/merge"),
            ("POST", "/repos/org/repo/merges"),
        ] {
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::Orange,
                "expected seeded Orange for {method} {path}"
            );
        }

        // Layer 2 seeded RED (repo_settings, delete) and Layer 3 RED (ambiguous encoding) MUST hold under ALL max_tiers.
        for (method, path) in [
            ("PUT", "/repos/org/repo/branches/main/protection"),
            ("POST", "/repos/org/repo/hooks"),
            ("PATCH", "/repos/org/repo"),
            ("DELETE", "/repos/org/repo/git/refs/heads/main"),
            ("POST", "/repos/org/repo/issues/1/%2e%2e/merges"),
        ] {
            let risk = classify_autopilot_risk(method, path, Some(br#"{}"#));
            assert_eq!(risk, RiskLevel::Red, "expected Red for {method} {path}");
            for max_tier in [
                AutopilotMaxTier::Off,
                AutopilotMaxTier::Green,
                AutopilotMaxTier::Orange,
            ] {
                for grant_green in [false, true] {
                    for grant_orange in [false, true] {
                        assert_eq!(
                            evaluate_autopilot(risk, max_tier, grant_green, grant_orange),
                            AutopilotOutcome::ManualHold,
                            "Red {method} {path} must hold under max_tier={max_tier:?} green={grant_green} orange={grant_orange}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn classify_autopilot_risk_graphql_mutation_aware() {
        // Layer 1 Green GraphQL mutations (no override), including the 4 REST-aligned
        // issue/PR create & update mutations (#413, #533).
        for query in [
            r#"mutation { addComment(input:{subjectId:"x",body:"hi"}) { clientMutationId } }"#,
            r#"mutation { updateIssueComment(input:{id:"x",body:"hi"}) { clientMutationId } }"#,
            r#"mutation { addReaction(input:{subjectId:"x",content:THUMBS_UP}) { clientMutationId } }"#,
            r#"mutation { createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
            r#"mutation { updateIssue(input:{id:"i",title:"t2"}) { clientMutationId } }"#,
            r#"mutation { createPullRequest(input:{repositoryId:"r",baseRefName:"main",headRefName:"feat",title:"t"}) { clientMutationId } }"#,
            r#"mutation { updatePullRequest(input:{pullRequestId:"p",title:"t2"}) { clientMutationId } }"#,
            r#"mutation { addPullRequestReview(input:{pullRequestId:"p"}) { clientMutationId } }"#,
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"query": query})).unwrap();
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::None,
                "expected Green for {query}"
            );
        }

        // Batched / aliased combinations of the 4 Green mutations remain Green.
        for query in [
            r#"mutation { a: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } b: updateIssue(input:{id:"i",title:"t2"}) { clientMutationId } }"#,
            r#"mutation { a: createPullRequest(input:{repositoryId:"r",baseRefName:"main",headRefName:"f",title:"t"}) { clientMutationId } b: updatePullRequest(input:{pullRequestId:"p",title:"t2"}) { clientMutationId } }"#,
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"query": query})).unwrap();
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::None,
                "expected Green for batched/aliased Green mutations: {query}"
            );
        }

        // Multi-mutation / aliased escalation: combining any of the 4 Green mutations with an
        // Orange (`mergePullRequest`) or Red (`closePullRequest`, `closeIssue`, `deleteIssue`,
        // `deleteRepository`) mutation must preserve highest-risk-tier precedence (#533).
        for (query, expected) in [
            (
                r#"mutation { a: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } b: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                RiskLevel::Orange,
            ),
            (
                r#"mutation { a: updatePullRequest(input:{pullRequestId:"p",title:"t"}) { clientMutationId } b: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                RiskLevel::Orange,
            ),
            (
                r#"mutation { a: createPullRequest(input:{repositoryId:"r",baseRefName:"main",headRefName:"f",title:"t"}) { clientMutationId } b: closePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: updateIssue(input:{id:"i",title:"t"}) { clientMutationId } b: closeIssue(input:{issueId:"i"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } b: deleteIssue(input:{issueId:"i"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { closePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { closeIssue(input:{issueId:"i"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { deleteIssue(input:{issueId:"i"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            // F3: standalone and batched `deleteRepository` -> Red.
            (
                r#"mutation { deleteRepository(input:{repositoryId:"r"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } b: deleteRepository(input:{repositoryId:"r"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            // F1: reversed ordering (high-risk mutation FIRST, Green mutation SECOND) guards
            // against regressions from max-reduction to first-match-wins.
            (
                r#"mutation { a: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } b: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
                RiskLevel::Orange,
            ),
            (
                r#"mutation { a: closePullRequest(input:{pullRequestId:"p"}) { clientMutationId } b: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: closeIssue(input:{issueId:"i"}) { clientMutationId } b: updatePullRequest(input:{pullRequestId:"p",title:"t"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: deleteIssue(input:{issueId:"i"}) { clientMutationId } b: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            (
                r#"mutation { a: deleteRepository(input:{repositoryId:"r"}) { clientMutationId } b: updatePullRequest(input:{pullRequestId:"p",title:"t"}) { clientMutationId } }"#,
                RiskLevel::Red,
            ),
            // F2: alias shadowing pair proves classification inspects the real GraphQL field
            // name, never the caller-chosen alias.
            (
                r#"mutation { createIssue: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                RiskLevel::Orange,
            ),
            (
                r#"mutation { mergePullRequest: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
                RiskLevel::None,
            ),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"query": query})).unwrap();
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                expected,
                "expected {expected:?} for {query}"
            );
        }

        // B5: directly pin exact canonical categories returned by `classify_operation_categories`
        // so deployment `[tier_overrides]` targeting `issue_create` / `pr_create` cannot silently drift.
        for (query, expected_cat) in [
            (
                r#"mutation { createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
                "issue_create",
            ),
            (
                r#"mutation { updateIssue(input:{id:"i",title:"t2"}) { clientMutationId } }"#,
                "issue_create",
            ),
            (
                r#"mutation { createPullRequest(input:{repositoryId:"r",baseRefName:"main",headRefName:"feat",title:"t"}) { clientMutationId } }"#,
                "pr_create",
            ),
            (
                r#"mutation { updatePullRequest(input:{pullRequestId:"p",title:"t2"}) { clientMutationId } }"#,
                "pr_create",
            ),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"query": query})).unwrap();
            assert_eq!(
                classify_operation_categories("POST", "/graphql", Some(&body)),
                vec![expected_cat],
                "expected canonical category {expected_cat:?} for {query}"
            );
        }

        // Layer 2 Orange: mergePullRequest via seeded override.
        let merge_body = serde_json::to_vec(&serde_json::json!({
            "query": r#"mutation { mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#
        }))
        .unwrap();
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(&merge_body)),
            RiskLevel::Orange
        );

        // Layer 2 Red: repo_settings & delete mutations.
        for query in [
            r#"mutation { deleteRepository(input:{repositoryId:"r"}) { clientMutationId } }"#,
            r#"mutation { updateRepository(input:{repositoryId:"r"}) { clientMutationId } }"#,
            r#"mutation { deleteRef(input:{refId:"r"}) { clientMutationId } }"#,
        ] {
            let body = serde_json::to_vec(&serde_json::json!({"query": query})).unwrap();
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::Red,
                "expected Red for {query}"
            );
        }

        // Layer 3 Red: missing body, malformed JSON, duplicate JSON keys.
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", None),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(br#"{"query":"a","query":"b"}"#)),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(b"not-json")),
            RiskLevel::Red
        );
    }

    #[tokio::test]
    async fn contract_red_category_and_pattern_never_auto_approved_under_any_max_tier() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                "PUT",
                "/repos/org/repo/branches/main/protection",
                br#"{}"#.to_vec(),
            ),
            ("DELETE", "/repos/org/repo/git/refs/heads/main", Vec::new()),
            (
                "POST",
                "/repos/org/repo/pulls/42/reviews",
                format!(r#"{{"body":"ghp_{}"}}"#, "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6").into_bytes(),
            ),
        ];

        for (method, path, body) in cases {
            for max_tier in [
                AutopilotMaxTier::Off,
                AutopilotMaxTier::Green,
                AutopilotMaxTier::Orange,
            ] {
                let mut held = hold_one(&app.hold, method, path, &body);
                let out = run_auto_approve_window(
                    &app,
                    AutoApproveWindowParams {
                        held_id: held.id.clone(),
                        identity: "agent-a".into(),
                        route: "github".into(),
                        method: method.into(),
                        path: path.into(),
                        body: body.clone(),
                        initial_generation: 1,
                        initial_max_tier: max_tier,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:666666666666".into(),
                            allows_green: true,
                            allows_orange: true,
                        }),
                        pending_window: Duration::from_millis(10),
                    },
                )
                .await;
                assert_eq!(
                    out,
                    AutoApproveWindowOutcome::NotEligible,
                    "{method} {path} must not auto-approve under {max_tier:?}"
                );
                assert!(held.decision.try_recv().is_err());
            }
        }
        assert!(buf.contents().is_empty());
    }

    #[test]
    fn exhaustive_decision_table_all_36_combinations() {
        for risk in [RiskLevel::None, RiskLevel::Orange, RiskLevel::Red] {
            for max_tier in [
                AutopilotMaxTier::Off,
                AutopilotMaxTier::Green,
                AutopilotMaxTier::Orange,
            ] {
                for grant_green in [false, true] {
                    for grant_orange in [false, true] {
                        let expected = match risk {
                            RiskLevel::Red => AutopilotOutcome::ManualHold,
                            RiskLevel::None => {
                                if matches!(
                                    max_tier,
                                    AutopilotMaxTier::Green | AutopilotMaxTier::Orange
                                ) && grant_green
                                {
                                    AutopilotOutcome::AutoApprove
                                } else {
                                    AutopilotOutcome::ManualHold
                                }
                            }
                            RiskLevel::Orange => {
                                if max_tier == AutopilotMaxTier::Orange
                                    && grant_green
                                    && grant_orange
                                {
                                    AutopilotOutcome::AutoApprove
                                } else {
                                    AutopilotOutcome::ManualHold
                                }
                            }
                        };
                        assert_eq!(
                            evaluate_autopilot(risk, max_tier, grant_green, grant_orange),
                            expected,
                            "risk={risk:?} max_tier={max_tier:?} green={grant_green} orange={grant_orange}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn property_red_always_holds_and_escalation_is_monotonic() {
        let permissiveness = |o: AutopilotOutcome| -> u8 {
            match o {
                AutopilotOutcome::ManualHold => 0,
                AutopilotOutcome::AutoApprove => 1,
            }
        };
        for max_tier in [
            AutopilotMaxTier::Off,
            AutopilotMaxTier::Green,
            AutopilotMaxTier::Orange,
        ] {
            for grant_green in [false, true] {
                for grant_orange in [false, true] {
                    let g =
                        evaluate_autopilot(RiskLevel::None, max_tier, grant_green, grant_orange);
                    let o =
                        evaluate_autopilot(RiskLevel::Orange, max_tier, grant_green, grant_orange);
                    let r = evaluate_autopilot(RiskLevel::Red, max_tier, grant_green, grant_orange);

                    // Hard invariant: Red is NEVER auto-approved under any config combination.
                    assert_eq!(r, AutopilotOutcome::ManualHold);

                    // Escalation monotonicity: None -> Orange -> Red never becomes more permissive.
                    assert!(permissiveness(o) <= permissiveness(g));
                    assert!(permissiveness(r) <= permissiveness(o));
                }
            }
        }
    }

    #[tokio::test]
    async fn regression_off_skips_classification_completely() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("off", r#"["green"]"#), buf.clone());
        let held = hold_one(
            &app.hold,
            "POST",
            "/graphql",
            br#"{"query":"a","query":"b"}"#,
        );

        CLASSIFY_CALLS.with(|c| c.set(0));
        let spawn = spawn_auto_approve_if_eligible(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/graphql".into(),
                body: br#"{"query":"a","query":"b"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Off,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:000000000000".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_millis(10),
            },
        );
        assert!(spawn.is_none());
        assert_eq!(CLASSIFY_CALLS.with(|c| c.get()), 0);

        let outcome = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/graphql".into(),
                body: br#"{"query":"a","query":"b"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Off,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:000000000000".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_millis(10),
            },
        )
        .await;
        assert_eq!(outcome, AutoApproveWindowOutcome::NotEligible);
        assert_eq!(CLASSIFY_CALLS.with(|c| c.get()), 0);
        assert!(buf.contents().is_empty());
    }

    #[tokio::test]
    async fn wiring_blocking_and_async_green_fixture_off_holds_and_green_auto_approves() {
        for is_async in [false, true] {
            // 1. max_tier = Off -> stays held.
            let buf_off = SharedBuf::default();
            let (app_off, _p, _d) =
                make_test_app(&policy_toml("off", r#"["green"]"#), buf_off.clone());
            let mut held_off = if is_async {
                hold_one_async(
                    &app_off.hold,
                    "POST",
                    "/repos/org/repo/issues/1/comments",
                    br#"{"body":"hi"}"#,
                )
            } else {
                hold_one(
                    &app_off.hold,
                    "POST",
                    "/repos/org/repo/issues/1/comments",
                    br#"{"body":"hi"}"#,
                )
            };
            let out_off = run_auto_approve_window(
                &app_off,
                AutoApproveWindowParams {
                    held_id: held_off.id.clone(),
                    identity: "agent-a".into(),
                    route: "github".into(),
                    method: "POST".into(),
                    path: "/repos/org/repo/issues/1/comments".into(),
                    body: br#"{"body":"hi"}"#.to_vec(),
                    initial_generation: 1,
                    initial_max_tier: AutopilotMaxTier::Off,
                    initial_grant: Some(MatchedHoldGrant {
                        grant_id: "grant:111111111111".into(),
                        allows_green: true,
                        allows_orange: false,
                    }),
                    pending_window: Duration::from_millis(15),
                },
            )
            .await;
            assert_eq!(out_off, AutoApproveWindowOutcome::NotEligible);
            assert!(held_off.decision.try_recv().is_err());
            assert!(buf_off.contents().is_empty());

            // 2. max_tier = Green + grant ["green"] -> auto-approves with approver = "autopilot".
            let buf_on = SharedBuf::default();
            let (app_on, _p2, _d2) =
                make_test_app(&policy_toml("green", r#"["green"]"#), buf_on.clone());
            let mut held_on = if is_async {
                hold_one_async(
                    &app_on.hold,
                    "POST",
                    "/repos/org/repo/issues/1/comments",
                    br#"{"body":"secret-val"}"#,
                )
            } else {
                hold_one(
                    &app_on.hold,
                    "POST",
                    "/repos/org/repo/issues/1/comments",
                    br#"{"body":"secret-val"}"#,
                )
            };
            let task = tokio::spawn({
                let app = Arc::clone(&app_on);
                let id = held_on.id.clone();
                async move {
                    run_auto_approve_window(
                        &app,
                        AutoApproveWindowParams {
                            held_id: id,
                            identity: "agent-a".into(),
                            route: "github".into(),
                            method: "POST".into(),
                            path: "/repos/org/repo/issues/1/comments".into(),
                            body: br#"{"body":"secret-val"}"#.to_vec(),
                            initial_generation: 1,
                            initial_max_tier: AutopilotMaxTier::Green,
                            initial_grant: Some(MatchedHoldGrant {
                                grant_id: "grant:111111111111".into(),
                                allows_green: true,
                                allows_orange: false,
                            }),
                            pending_window: Duration::from_millis(15),
                        },
                    )
                    .await
                }
            });
            let decision = tokio::time::timeout(Duration::from_secs(2), &mut held_on.decision)
                .await
                .expect("auto-approve should arrive")
                .unwrap();
            match decision {
                Decision::Approved {
                    approver, confirm, ..
                } => {
                    assert_eq!(approver, "autopilot");
                    confirm.send(Confirm::Started);
                }
                other => panic!("expected Approved, got {other:?}"),
            }
            assert_eq!(
                task.await.unwrap(),
                AutoApproveWindowOutcome::Approved(ApproveResult::Success)
            );
            let raw = buf_on.contents();
            assert!(!raw.contains("secret-val"));
            let rec: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
            assert_eq!(rec["approver"], "autopilot");
            assert_eq!(rec["owner_presence_verified"], false);
            assert_eq!(rec["decision_source"], "autopilot");
            assert_eq!(rec["final_tier"], "green");
            assert_eq!(rec["classifier_version"], TIER_PIPELINE_VERSION);
        }
    }

    #[tokio::test]
    async fn contract_orange_requires_both_max_tier_orange_and_grant_orange() {
        // Orange is locked off at the policy layer (config::load rejects orange);
        // verify evaluator-level Orange gating contract directly.
        assert_eq!(
            evaluate_autopilot(RiskLevel::Orange, AutopilotMaxTier::Green, true, true),
            AutopilotOutcome::ManualHold
        );
        assert_eq!(
            evaluate_autopilot(RiskLevel::Orange, AutopilotMaxTier::Orange, true, false),
            AutopilotOutcome::ManualHold
        );
        assert_eq!(
            evaluate_autopilot(RiskLevel::Orange, AutopilotMaxTier::Orange, false, true),
            AutopilotOutcome::ManualHold
        );
        assert_eq!(
            evaluate_autopilot(RiskLevel::Orange, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::AutoApprove
        );
    }

    #[tokio::test]
    async fn contract_kill_switch_during_pending_window_reverts_to_manual_hold() {
        let buf = SharedBuf::default();
        let (app, policy_path, _dir) =
            make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let mut held = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/issues/1/comments",
            br#"{}"#,
        );

        let task = tokio::spawn({
            let app = Arc::clone(&app);
            let id = held.id.clone();
            async move {
                run_auto_approve_window(
                    &app,
                    AutoApproveWindowParams {
                        held_id: id,
                        identity: "agent-a".into(),
                        route: "github".into(),
                        method: "POST".into(),
                        path: "/repos/org/repo/issues/1/comments".into(),
                        body: br#"{}"#.to_vec(),
                        initial_generation: 1,
                        initial_max_tier: AutopilotMaxTier::Green,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:333333333333".into(),
                            allows_green: true,
                            allows_orange: false,
                        }),
                        pending_window: Duration::from_millis(80),
                    },
                )
                .await
            }
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        std::fs::write(&policy_path, policy_toml("off", r#"["green"]"#)).unwrap();
        let _ = app.policy.current();

        let out = task.await.unwrap();
        assert_eq!(out, AutoApproveWindowOutcome::CancelledPolicyChanged);
        let rec: serde_json::Value = serde_json::from_str(buf.contents().trim()).unwrap();
        assert_eq!(rec["decision_source"], DECISION_SOURCE_CANCELLED);
        assert_eq!(rec["cancel_reason"], "policy_changed");
        assert!(held.decision.try_recv().is_err());
    }

    #[tokio::test]
    async fn contract_red_stays_manual_hold_even_under_max_tier_orange() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let mut held = hold_one(
            &app.hold,
            "DELETE",
            "/repos/org/repo/git/refs/heads/main",
            br#"{}"#,
        );
        let out = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "DELETE".into(),
                path: "/repos/org/repo/git/refs/heads/main".into(),
                body: br#"{}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Orange,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:444444444444".into(),
                    allows_green: true,
                    allows_orange: true,
                }),
                pending_window: Duration::from_millis(10),
            },
        )
        .await;
        assert_eq!(out, AutoApproveWindowOutcome::NotEligible);
        assert!(buf.contents().is_empty());
        assert!(held.decision.try_recv().is_err());
    }

    #[tokio::test]
    async fn contract_audit_write_failure_fails_closed_and_does_not_forward() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let mut held = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/issues/1/comments",
            br#"{}"#,
        );

        buf.set_fail(true);
        let out = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/issues/1/comments".into(),
                body: br#"{}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:5555555555555555".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_millis(10),
            },
        )
        .await;
        assert_eq!(out, AutoApproveWindowOutcome::CancelledAuditUnavailable);
        // Never approved, zero forwarded, entry remains pending in manual hold.
        assert!(held.decision.try_recv().is_err());
        assert!(app.hold.list().iter().any(|e| e.id == held.id));
        assert!(buf.contents().is_empty());
    }

    #[tokio::test]
    async fn try_approve_keep_hold_does_not_drop_entry_on_in_lock_cancel() {
        let buf = SharedBuf::default();
        let (app, _p, _d) = make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let mut held = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/issues/1/comments",
            br#"{}"#,
        );
        let res = app
            .hold
            .try_approve_keep_hold(&held.id, APPROVER_AUTOPILOT, |_, _| false)
            .await;
        assert_eq!(res, None);
        // Entry must NOT have been dropped!
        assert!(held.decision.try_recv().is_err());
        // Owner can still manually approve it afterwards.
        let manual = tokio::spawn({
            let app = Arc::clone(&app);
            let id = held.id.clone();
            async move { app.hold.approve(&id, "owner").await }
        });
        let dec = tokio::time::timeout(Duration::from_secs(2), &mut held.decision)
            .await
            .unwrap()
            .unwrap();
        match dec {
            Decision::Approved {
                approver, confirm, ..
            } => {
                assert_eq!(approver, "owner");
                confirm.send(Confirm::Started);
            }
            other => panic!("expected manual Approved, got {other:?}"),
        }
        assert_eq!(manual.await.unwrap(), ApproveResult::Success);
    }

    #[tokio::test]
    async fn durable_mode_emits_autopilot_decision_and_cancelled_records_to_durable_sink() {
        use crate::durable::fault::MemFs;
        use crate::durable::{DurableSink, Params};

        let buf = SharedBuf::default();
        let (mut app, policy_path, _dir) =
            make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let fs = MemFs::new();
        let sink = DurableSink::start(
            Box::new(fs.clone()),
            Params {
                channel_capacity: 64,
                write_timeout: Duration::from_millis(1500),
                retry: Duration::from_millis(50),
                max_record_bytes: 4096,
                max_total_bytes: 1 << 30,
                group_commit: false,
                group_commit_max_ms: 5,
                max_segment_bytes: 67_108_864,
                shutdown_grace: Duration::from_millis(500),
                ready_writes: 3,
                ready_after: Duration::from_millis(200),
            },
            Arc::new(|_| {}),
        )
        .unwrap();
        Arc::get_mut(&mut app).unwrap().durable = Some(Arc::clone(&sink));

        // 1. Won approval emits autopilot_decision to durable sink.
        let mut held1 = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/issues/1/comments",
            br#"{}"#,
        );
        let t1 = tokio::spawn({
            let app = Arc::clone(&app);
            let id = held1.id.clone();
            async move {
                run_auto_approve_window(
                    &app,
                    AutoApproveWindowParams {
                        held_id: id,
                        identity: "agent-a".into(),
                        route: "github".into(),
                        method: "POST".into(),
                        path: "/repos/org/repo/issues/1/comments".into(),
                        body: br#"{}"#.to_vec(),
                        initial_generation: 1,
                        initial_max_tier: AutopilotMaxTier::Green,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:0123456789abcdef".into(),
                            allows_green: true,
                            allows_orange: false,
                        }),
                        pending_window: Duration::from_millis(10),
                    },
                )
                .await
            }
        });
        let dec = tokio::time::timeout(Duration::from_secs(2), &mut held1.decision)
            .await
            .unwrap()
            .unwrap();
        match dec {
            Decision::Approved { confirm, .. } => confirm.send(Confirm::Started),
            other => panic!("expected Approved, got {other:?}"),
        }
        assert_eq!(
            t1.await.unwrap(),
            AutoApproveWindowOutcome::Approved(ApproveResult::Success)
        );

        // 2. Cancelled outcome emits autopilot_cancelled to durable sink.
        let held2 = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/issues/1/comments",
            br#"{}"#,
        );
        let t2 = tokio::spawn({
            let app = Arc::clone(&app);
            let id = held2.id.clone();
            async move {
                run_auto_approve_window(
                    &app,
                    AutoApproveWindowParams {
                        held_id: id,
                        identity: "agent-a".into(),
                        route: "github".into(),
                        method: "POST".into(),
                        path: "/repos/org/repo/issues/1/comments".into(),
                        body: br#"{}"#.to_vec(),
                        initial_generation: 1,
                        initial_max_tier: AutopilotMaxTier::Green,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:0123456789abcdef".into(),
                            allows_green: true,
                            allows_orange: false,
                        }),
                        pending_window: Duration::from_millis(60),
                    },
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        std::fs::write(&policy_path, policy_toml("off", r#"["green"]"#)).unwrap();
        assert_eq!(
            t2.await.unwrap(),
            AutoApproveWindowOutcome::CancelledPolicyChanged
        );
        let _ = sink.shutdown().await;

        let recs = fs.records();
        let ap_recs: Vec<_> = recs
            .iter()
            .filter(|r| r.get("kind").and_then(|v| v.as_str()) == Some("autopilot_decision"))
            .collect();
        assert_eq!(
            ap_recs.len(),
            2,
            "expected approved + cancelled durable records: {recs:?}"
        );
        assert!(ap_recs
            .iter()
            .any(|r| r["decision_source"] == DECISION_SOURCE_AUTOPILOT));
        assert!(ap_recs
            .iter()
            .any(|r| r["decision_source"] == DECISION_SOURCE_CANCELLED));
        // Best-effort stdout buffer stays untouched when durable sink is active.
        assert!(buf.contents().is_empty());
    }

    #[test]
    fn override_preference_repo_admin_and_delete_default_red_merge_default_orange() {
        let admin_rest_cases = [
            ("PATCH", "/repos/org/repo"),
            ("PUT", "/repos/org/repo/branches/main/protection"),
            (
                "PATCH",
                "/repos/org/repo/branches/main/protection/required_pull_request_reviews",
            ),
            ("DELETE", "/repos/org/repo/branches/main/protection"),
            ("POST", "/repos/org/repo/rulesets"),
            ("PUT", "/repos/org/repo/rulesets/123"),
            ("PUT", "/repos/org/repo/actions/secrets/MY_SECRET"),
            ("POST", "/repos/org/repo/actions/variables"),
            ("PUT", "/repos/org/repo/actions/permissions"),
            ("PUT", "/repos/org/repo/dependabot/secrets/DEP_SECRET"),
            ("PUT", "/repos/org/repo/codespaces/secrets/CS_SECRET"),
            ("PUT", "/repos/org/repo/environments/prod"),
            ("POST", "/repos/org/repo/hooks"),
            ("PATCH", "/repos/org/repo/hooks/1"),
            ("PUT", "/repos/org/repo/collaborators/alice"),
            ("POST", "/repos/org/repo/keys"),
            ("POST", "/repos/org/repo/transfer"),
            ("PUT", "/repos/org/repo/pages"),
        ];
        for (method, path) in admin_rest_cases {
            assert!(
                is_repo_admin_action(method, path, Some(br#"{}"#)),
                "expected repo admin detection: {method} {path}"
            );
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::Red,
                "repo admin must default to Red: {method} {path}"
            );
        }

        // Merge defaults to Orange via seeded [tier_overrides] (#460).
        for (method, path) in [
            ("PUT", "/repos/org/repo/pulls/7/merge"),
            ("POST", "/repos/org/repo/merges"),
        ] {
            let risk = classify_autopilot_risk(method, path, Some(br#"{}"#));
            assert_eq!(
                risk,
                RiskLevel::Orange,
                "merge defaults to Orange: {method} {path}"
            );
            // Under max_tier = Green, Orange still holds manually!
            assert_eq!(
                evaluate_autopilot(risk, AutopilotMaxTier::Green, true, false),
                AutopilotOutcome::ManualHold
            );
        }
    }

    #[tokio::test]
    async fn run_auto_approve_window_honors_policy_toml_tier_overrides() {
        let buf = SharedBuf::default();
        // Configure verdict_markers = "red" in policy.toml -> even POST /pulls/{num}/reviews MUST hold.
        let toml = format!(
            "{}\n[tier_overrides]\nverdict_markers = \"red\"\n",
            policy_toml("green", r#"["green"]"#)
        );
        let (app, _path, _dir) = make_test_app(&toml, buf.clone());
        let held = hold_one(
            &app.hold,
            "POST",
            "/repos/org/repo/pulls/42/reviews",
            br#"{"event":"APPROVE","body":"LGTM"}"#,
        );
        let out = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/pulls/42/reviews".into(),
                body: br#"{"event":"APPROVE","body":"LGTM"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:test".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        )
        .await;
        assert_eq!(
            out,
            AutoApproveWindowOutcome::NotEligible,
            "verdict_markers overridden to red in policy.toml must not auto-approve"
        );
    }

    #[tokio::test]
    async fn deadline_returned_only_for_eligible_green_holds() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("green", r#"["green"]"#), buf);

        // 1. Green + max_tier=Green + grant allows green -> returns Some(deadline).
        let (handle, deadline) = spawn_auto_approve_with_deadline(
            &app,
            AutoApproveWindowParams {
                held_id: "h-green".to_string(),
                identity: "alice".to_string(),
                route: "github".to_string(),
                method: "POST".to_string(),
                path: "/repos/o/r/issues/1/comments".to_string(),
                body: br#"{"body":"ok"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "g1".to_string(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_secs(15),
            },
        )
        .expect("green hold must spawn autopilot");
        assert!(deadline.is_some(), "eligible green hold must set deadline");
        handle.abort();

        // 2. Autopilot Off -> returns None.
        assert!(spawn_auto_approve_with_deadline(
            &app,
            AutoApproveWindowParams {
                held_id: "h-off".to_string(),
                identity: "alice".to_string(),
                route: "github".to_string(),
                method: "POST".to_string(),
                path: "/repos/o/r/issues/1/comments".to_string(),
                body: br#"{"body":"ok"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Off,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "g1".to_string(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_secs(15),
            },
        )
        .is_none());

        // 3. Orange hold even with max_tier=Orange + allows_orange -> deadline MUST be None (#308).
        let (orange_handle, orange_deadline) = spawn_auto_approve_with_deadline(
            &app,
            AutoApproveWindowParams {
                held_id: "h-orange".to_string(),
                identity: "alice".to_string(),
                route: "github".to_string(),
                method: "PUT".to_string(),
                path: "/repos/o/r/pulls/42/merge".to_string(),
                body: br#"{"merge_method":"squash"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Orange,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "g1".to_string(),
                    allows_green: true,
                    allows_orange: true,
                }),
                pending_window: Duration::from_secs(15),
            },
        )
        .expect("orange opt-in hold may spawn autopilot");
        assert!(
            orange_deadline.is_none(),
            "orange hold must NOT expose autopilot_deadline_at"
        );
        orange_handle.abort();

        // 4. Red hold (DELETE) -> returns None.
        assert!(spawn_auto_approve_with_deadline(
            &app,
            AutoApproveWindowParams {
                held_id: "h-red".to_string(),
                identity: "alice".to_string(),
                route: "github".to_string(),
                method: "DELETE".to_string(),
                path: "/repos/o/r/git/refs/heads/feat".to_string(),
                body: Vec::new(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Orange,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "g1".to_string(),
                    allows_green: true,
                    allows_orange: true,
                }),
                pending_window: Duration::from_secs(15),
            },
        )
        .is_none());
    }

    #[tokio::test]
    async fn autopilot_deadline_cleared_on_policy_cancellation() {
        let buf = SharedBuf::default();
        let initial_policy = policy_toml("green", r#"["green"]"#);
        let (mut app, policy_path, _dir) = make_test_app(&initial_policy, buf);

        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig::new(
            "gate.example.test",
            "Sentinel",
        ));
        let mut rx = store.subscribe();
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let held_id = "h-cancel-deadline".to_string();
        let initial_gen = app.policy.current().unwrap().generation;

        // Open an Autopilot window for a Green hold and capture its server-issued deadline.
        let (handle, deadline_opt) = spawn_auto_approve_with_deadline(
            &app,
            AutoApproveWindowParams {
                held_id: held_id.clone(),
                identity: "agent-a".to_string(),
                route: "github".to_string(),
                method: "POST".to_string(),
                path: "/repos/o/r/issues/1/comments".to_string(),
                body: br#"{"body":"hello"}"#.to_vec(),
                initial_generation: initial_gen,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "g1".to_string(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_millis(80),
            },
        )
        .expect("green hold must open autopilot window");
        let deadline = deadline_opt.expect("green hold must return a deadline");
        let deadline_rfc3339 = sentinel_gate_core::format_rfc3339(deadline);

        // Publish the pending GateEvent carrying that deadline.
        let now = time::OffsetDateTime::now_utc();
        apns.publish_hold_event_with_risk_payload_and_deadline(
            held_id.clone(),
            held_id.clone(),
            "agent-a".to_string(),
            "o/r".to_string(),
            "留下留言".to_string(),
            None,
            "Comment #1".to_string(),
            "ref-1".to_string(),
            "test".to_string(),
            RiskLevel::None,
            None,
            None,
            None,
            None,
            Some(deadline_rfc3339),
            Duration::from_secs(60),
            now,
        )
        .expect("publish hold event");

        // Drain the initial publish broadcast.
        let initial_bcast = rx.recv().await.expect("initial publish broadcast");
        assert_eq!(initial_bcast.id, held_id);
        assert!(initial_bcast.autopilot_deadline_at.is_some());

        // Flip policy mid-window: max_tier = "off" (PolicyStore::current() auto-reloads and bumps generation).
        let off_policy = policy_toml("off", r#"["green"]"#);
        std::fs::write(&policy_path, &off_policy).unwrap();

        // Window must finish with a cancelled outcome.
        let outcome = handle.await.unwrap();
        assert!(
            matches!(
                outcome,
                AutoApproveWindowOutcome::CancelledPolicyChanged
                    | AutoApproveWindowOutcome::CancelledByPolicy
            ),
            "expected cancellation outcome, got {outcome:?}"
        );

        // Stored event remains Pending with autopilot_deadline_at cleared.
        let after = store
            .get_event(&held_id, time::OffsetDateTime::now_utc())
            .expect("event must remain in store");
        assert_eq!(after.status, sentinel_gate_core::EventStatus::Pending);
        assert!(
            after.autopilot_deadline_at.is_none(),
            "autopilot_deadline_at must be cleared on cancellation"
        );

        // Subscribers must have received the cleared deadline update.
        let cleared_bcast = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("subscriber must receive cleared-deadline broadcast")
            .expect("broadcast channel must stay open");
        assert_eq!(cleared_bcast.id, held_id);
        assert_eq!(
            cleared_bcast.status,
            sentinel_gate_core::EventStatus::Pending
        );
        assert!(
            cleared_bcast.autopilot_deadline_at.is_none(),
            "broadcast event must carry autopilot_deadline_at = None"
        );
    }

    #[test]
    fn layer1_default_green_for_verdict_markers_and_unclassified_writes() {
        let overrides = TierOverrides::seeded_defaults();
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let cases = [
            (
                "POST",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha1}"),
                "commit_status",
            ),
            (
                "POST",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha256}"),
                "commit_status",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/statuses/deadbee".to_string(),
                "commit_status",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/pulls/42/reviews".to_string(),
                "verdict_markers",
            ),
        ];
        for (method, path, expected_cat) in &cases {
            let d = classify_tier_decision(
                &overrides,
                method,
                path,
                Some(br#"{"state":"success","context":"sentinel/verdict"}"#),
            );
            assert_eq!(d.base_tier, RiskLevel::None);
            assert_eq!(d.category, *expected_cat);
            assert_eq!(d.override_tier, None);
            assert_eq!(d.pattern_tier, RiskLevel::None);
            assert_eq!(d.final_tier, RiskLevel::None);
            assert!(d.scan_categories.is_empty());
        }

        // Unclassified writes fail closed to RED via seeded `other = "red"` (`#460` B1).
        for (method, path) in [
            ("POST", "/repos/openabdev/openab-sentinel/releases"),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/pulls/42/requested_reviewers",
            ),
            ("PATCH", "/unknown/future/endpoint"),
        ] {
            let d = classify_tier_decision(&overrides, method, path, Some(br#"{}"#));
            assert_eq!(d.base_tier, RiskLevel::None);
            assert_eq!(d.category, "other");
            assert_eq!(d.override_tier, Some(RiskLevel::Red));
            assert_eq!(d.pattern_tier, RiskLevel::None);
            assert_eq!(d.final_tier, RiskLevel::Red);
        }
    }

    #[test]
    fn layer2_seeded_overrides_merge_orange_delete_and_repo_settings_red() {
        let overrides = TierOverrides::seeded_defaults();

        // Merge REST + GraphQL -> ORANGE via seeded override table.
        let rest_merge = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/42/merge",
            Some(br#"{"merge_method":"squash"}"#),
        );
        assert_eq!(rest_merge.base_tier, RiskLevel::None);
        assert_eq!(rest_merge.category, "merge");
        assert_eq!(rest_merge.override_tier, Some(RiskLevel::Orange));
        assert_eq!(rest_merge.pattern_tier, RiskLevel::None);
        assert_eq!(rest_merge.final_tier, RiskLevel::Orange);

        let gql_merge = classify_tier_decision(
            &overrides,
            "POST",
            "/graphql",
            Some(br#"{"query":"mutation { mergePullRequest(input: {}) { clientMutationId } }"}"#),
        );
        assert_eq!(gql_merge.category, "merge");
        assert_eq!(gql_merge.override_tier, Some(RiskLevel::Orange));
        assert_eq!(gql_merge.final_tier, RiskLevel::Orange);

        // DELETE -> RED via seeded override table.
        for path in [
            "/repos/openabdev/openab-sentinel",
            "/repos/openabdev/openab-sentinel/git/refs/heads/main",
            "/repos/openabdev/openab-sentinel/pulls/42/reviews/1",
        ] {
            let d = classify_tier_decision(&overrides, "DELETE", path, None);
            assert_eq!(d.category, "delete");
            assert_eq!(d.override_tier, Some(RiskLevel::Red));
            assert_eq!(d.final_tier, RiskLevel::Red);
        }

        // repo_settings -> RED via seeded override table.
        for (method, path) in [
            ("PATCH", "/repos/openabdev/openab-sentinel"),
            (
                "PUT",
                "/repos/openabdev/openab-sentinel/branches/main/protection",
            ),
            ("POST", "/repos/openabdev/openab-sentinel/rulesets"),
            (
                "PUT",
                "/repos/openabdev/openab-sentinel/actions/secrets/TOKEN",
            ),
            ("POST", "/repos/openabdev/openab-sentinel/hooks"),
        ] {
            let d = classify_tier_decision(&overrides, method, path, Some(br#"{}"#));
            assert_eq!(d.category, "repo_settings", "method={method} path={path}");
            assert_eq!(d.override_tier, Some(RiskLevel::Red));
            assert_eq!(d.final_tier, RiskLevel::Red);
        }
    }

    #[test]
    fn layer2_changing_policy_toml_overrides_changes_effective_tier_without_code_changes() {
        let toml = format!(
            "{}\n[tier_overrides]\nmerge = \"red\"\ndelete = \"orange\"\nverdict_markers = \"orange\"\nforce_push = \"orange\"\n",
            policy_toml("green", r#"["green"]"#)
        );
        let cfg = ap_core::config::load(&toml).expect("valid policy with [tier_overrides]");
        let snap = ap_core::policy::Snapshot::from_config(&cfg);
        let overrides = snap.tier_overrides();

        let d_merge = classify_tier_decision(
            overrides,
            "PUT",
            "/repos/org/repo/pulls/42/merge",
            Some(br#"{}"#),
        );
        assert_eq!(d_merge.category, "merge");
        assert_eq!(d_merge.override_tier, Some(RiskLevel::Red));
        assert_eq!(d_merge.final_tier, RiskLevel::Red);

        let d_delete = classify_tier_decision(
            overrides,
            "DELETE",
            "/repos/org/repo/git/refs/heads/tmp",
            None,
        );
        assert_eq!(d_delete.category, "delete");
        assert_eq!(d_delete.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_delete.final_tier, RiskLevel::Orange);

        let d_review = classify_tier_decision(
            overrides,
            "POST",
            "/repos/org/repo/pulls/42/reviews",
            Some(br#"{"event":"APPROVE"}"#),
        );
        assert_eq!(d_review.category, "verdict_markers");
        assert_eq!(d_review.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_review.final_tier, RiskLevel::Orange);

        let d_force = classify_tier_decision(
            overrides,
            "PATCH",
            "/repos/org/repo/git/refs/heads/feat",
            Some(br#"{"sha":"deadbeef","force":true}"#),
        );
        assert_eq!(d_force.category, "force_push");
        assert_eq!(d_force.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_force.final_tier, RiskLevel::Orange);

        // Unspecified seeded default (repo_settings) remains Red.
        let d_settings = classify_tier_decision(
            overrides,
            "PATCH",
            "/repos/org/repo",
            Some(br#"{"private":true}"#),
        );
        assert_eq!(d_settings.category, "repo_settings");
        assert_eq!(d_settings.final_tier, RiskLevel::Red);
    }

    #[test]
    fn layer3_pattern_scan_escalates_only_and_overrides_any_lower_tier() {
        let overrides = TierOverrides::seeded_defaults()
            .with_override("verdict_markers", TierLevel::Green)
            .with_override("commit_status", TierLevel::Green)
            .with_override("merge", TierLevel::Green);

        // 1. GREEN route matching Orange infra pattern -> escalates to ORANGE.
        let infra_body = br#"{"body":"deployed on 100.64.10.20 (node-a.tailnet.ts.net)"}"#;
        let d_infra = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/pulls/42/reviews",
            Some(infra_body),
        );
        assert_eq!(d_infra.base_tier, RiskLevel::None);
        assert_eq!(d_infra.override_tier, Some(RiskLevel::None));
        assert_eq!(d_infra.pattern_tier, RiskLevel::Orange);
        assert_eq!(d_infra.final_tier, RiskLevel::Orange);
        assert!(d_infra
            .scan_categories
            .contains(&"infra_tailnet_ip".to_string()));
        assert!(d_infra
            .scan_categories
            .contains(&"infra_tailnet_host".to_string()));

        // 2. GREEN route (even with explicit GREEN override) matching Red credential -> escalates to RED.
        let fake_gh_token = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6");
        let cred_body = format!(r#"{{"description":"leaked {fake_gh_token}"}}"#);
        let d_cred = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/statuses/0123456789abcdef0123456789abcdef01234567",
            Some(cred_body.as_bytes()),
        );
        assert_eq!(d_cred.base_tier, RiskLevel::None);
        assert_eq!(d_cred.override_tier, Some(RiskLevel::None));
        assert_eq!(d_cred.pattern_tier, RiskLevel::Red);
        assert_eq!(d_cred.final_tier, RiskLevel::Red);
        assert!(d_cred
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        // Hard invariant: escalated RED is never auto-approved.
        assert_eq!(
            evaluate_autopilot(d_cred.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // 3. GREEN-overridden merge matching Red private key -> escalates to RED (GREEN override NEVER downgrades RED pattern).
        let key_body = br#"{"commit_message":"-----BEGIN RSA PRIVATE KEY-----\nMIIE..."}"#;
        let d_merge_key = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/42/merge",
            Some(key_body),
        );
        assert_eq!(d_merge_key.override_tier, Some(RiskLevel::None));
        assert_eq!(d_merge_key.pattern_tier, RiskLevel::Red);
        assert_eq!(d_merge_key.final_tier, RiskLevel::Red);

        // 4. Placeholder allowlist (AWS doc key, RFC 5737 doc IPs, loopback) does NOT false-positive.
        let safe_body = br#"{"body":"example AKIAIOSFODNN7EXAMPLE at 192.0.2.10 or 127.0.0.1"}"#;
        let d_safe = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/pulls/42/reviews",
            Some(safe_body),
        );
        assert_eq!(d_safe.pattern_tier, RiskLevel::None);
        assert_eq!(d_safe.final_tier, RiskLevel::None);
        assert!(d_safe.scan_categories.is_empty());

        // 5. Ambiguous encoding & malformed GraphQL ALWAYS escalate to RED in Layer 3.
        let d_enc = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/org/repo/statuses/0123456789abcdef0123456789abcdef01234567/%2e%2e/merges",
            Some(br#"{}"#),
        );
        assert_eq!(d_enc.pattern_tier, RiskLevel::Red);
        assert_eq!(d_enc.final_tier, RiskLevel::Red);
        assert!(d_enc
            .scan_categories
            .contains(&"ambiguous_encoding".to_string()));
    }

    #[test]
    fn tier_decision_audit_log_emits_all_five_fields_and_redacts_secrets() {
        let overrides = TierOverrides::seeded_defaults();
        let fake_gh_token = format!("ghp_{}", "z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4");
        let body = format!(r#"{{"body":"oops {fake_gh_token}"}}"#);
        let decision = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/pulls/42/reviews?secret=1",
            Some(body.as_bytes()),
        );
        let rec = decision.to_audit_rec(
            "hold-req-77",
            "agy",
            "github",
            "POST",
            "/repos/openabdev/openab-sentinel/pulls/42/reviews?secret=1",
            7,
        );
        let buf = SharedBuf::default();
        let sink = AuditSink::new(Box::new(buf.clone()));
        sink.write_tier_decision(&rec);

        let line = buf.contents();
        assert!(
            !line.contains(&fake_gh_token),
            "raw secret must NEVER appear in audit log"
        );
        assert!(
            !line.contains("secret=1"),
            "query string must NEVER appear in audit log"
        );
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["event"], "tier_decision");
        assert_eq!(v["request_id"], "hold-req-77");
        assert_eq!(v["base_tier"], "green");
        assert_eq!(v["category"], "verdict_markers");
        assert_eq!(v["override_tier"], serde_json::Value::Null);
        assert_eq!(v["pattern_tier"], "red");
        assert_eq!(v["final_tier"], "red");
        assert_eq!(v["classifier_version"], TIER_PIPELINE_VERSION);
        assert_eq!(v["policy_generation"], 7);
        assert_eq!(
            v["scan_categories"],
            serde_json::json!(["credential_github_token"])
        );
    }

    #[test]
    fn b1_unclassified_actions_fail_closed_to_red_under_any_grant() {
        let overrides = TierOverrides::seeded_defaults();
        let cases: Vec<(&str, &str, &str, Option<&[u8]>)> = vec![
            (
                "unknown REST write",
                "POST",
                "/repos/openabdev/openab-sentinel/releases",
                Some(br#"{"tag_name":"v1.0.0"}"#),
            ),
            (
                "unknown GraphQL mutation",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { createDeployment(input: {}) { clientMutationId } }"}"#),
            ),
            (
                "mixed comment + unknown GraphQL batch",
                "POST",
                "/graphql",
                Some(
                    br#"{"query":"mutation { a: addComment(input: {}) { clientMutationId } b: createDeployment(input: {}) { clientMutationId } }"}"#,
                ),
            ),
            ("no-body GraphQL", "POST", "/graphql", None),
            (
                "malformed GraphQL syntax",
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { broken("}"#),
            ),
            (
                "force_push seeded fail-closed",
                "PATCH",
                "/repos/openabdev/openab-sentinel/git/refs/heads/main",
                Some(br#"{"sha":"deadbeef","force":true}"#),
            ),
            (
                "ref_mutation seeded fail-closed",
                "POST",
                "/repos/openabdev/openab-sentinel/git/refs",
                Some(br#"{"ref":"refs/heads/feat","sha":"deadbeef"}"#),
            ),
            (
                "duplicate-key force_push fails closed",
                "PATCH",
                "/repos/openabdev/openab-sentinel/git/refs/heads/main",
                Some(br#"{"sha":"deadbeef","force":false,"force":true}"#),
            ),
        ];

        for (label, method, path, body) in cases {
            let d = classify_tier_decision(&overrides, method, path, body);
            assert_eq!(
                d.final_tier,
                RiskLevel::Red,
                "{label}: expected Red, got {d:?}"
            );
            for max_tier in [
                AutopilotMaxTier::Off,
                AutopilotMaxTier::Green,
                AutopilotMaxTier::Orange,
            ] {
                assert_eq!(
                    evaluate_autopilot(d.final_tier, max_tier, true, true),
                    AutopilotOutcome::ManualHold,
                    "{label}: Red must always hold under max_tier={max_tier:?}"
                );
            }
        }
    }

    #[test]
    fn b2_multi_category_batched_graphql_and_rest_take_max_override_tier() {
        let overrides = TierOverrides::seeded_defaults();

        // Batched GraphQL: mergePullRequest (Orange) + deleteRepository (Red) -> MUST be Red.
        let batch_merge_delete = br#"{"query":"mutation { m: mergePullRequest(input: {}) { clientMutationId } d: deleteRepository(input: {}) { clientMutationId } }"}"#;
        let d = classify_tier_decision(&overrides, "POST", "/graphql", Some(batch_merge_delete));
        assert_eq!(d.override_tier, Some(RiskLevel::Red));
        assert_eq!(d.final_tier, RiskLevel::Red);
        assert_eq!(
            evaluate_autopilot(d.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Transport consistency: DELETE branch protection (REST) vs deleteBranchProtectionRule (GraphQL)
        // both match `delete` AND `repo_settings`, so lowering one while keeping the other Red stays Red.
        let custom = TierOverrides::seeded_defaults().with_override("delete", TierLevel::Orange);
        let rest_del_bp = classify_tier_decision(
            &custom,
            "DELETE",
            "/repos/openabdev/openab-sentinel/branches/main/protection",
            None,
        );
        let gql_del_bp = classify_tier_decision(
            &custom,
            "POST",
            "/graphql",
            Some(br#"{"query":"mutation { deleteBranchProtectionRule(input: {}) { clientMutationId } }"}"#),
        );
        assert_eq!(rest_del_bp.final_tier, RiskLevel::Red);
        assert_eq!(gql_del_bp.final_tier, RiskLevel::Red);
        assert_eq!(rest_del_bp.category, "repo_settings");
        assert_eq!(gql_del_bp.category, "repo_settings");

        // Dual-transport parity for root repository deletion (B11 R2-F1):
        // Under `delete = "green"`, `repo_settings = "red"`, BOTH REST `DELETE /repos/{o}/{r}`
        // and GraphQL `deleteRepository` evaluate BOTH categories and produce equal `Red` decisions.
        let del_green_admin_red = TierOverrides::seeded_defaults()
            .with_override("delete", TierLevel::Green)
            .with_override("repo_settings", TierLevel::Red);
        let rest_del_repo = classify_tier_decision(
            &del_green_admin_red,
            "DELETE",
            "/repos/openabdev/openab-sentinel",
            None,
        );
        let gql_del_repo = classify_tier_decision(
            &del_green_admin_red,
            "POST",
            "/graphql",
            Some(br#"{"query":"mutation { deleteRepository(input: {}) { clientMutationId } }"}"#),
        );
        assert_eq!(rest_del_repo.final_tier, RiskLevel::Red);
        assert_eq!(gql_del_repo.final_tier, RiskLevel::Red);
        assert_eq!(rest_del_repo, gql_del_repo);
    }

    #[test]
    fn b3_layer3_catches_json_unicode_escapes_and_second_private_key_block_and_asia_keys() {
        let overrides = TierOverrides::seeded_defaults();

        // (a) Genuine JSON \uXXXX escape hiding a ghp_ token (`\u0067` == 'g').
        let escaped_ghp = format!(
            r#"{{"body":"\u0067hp_{}"}}"#,
            "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6"
        );
        assert!(
            !escaped_ghp.contains("ghp_"),
            "raw JSON test payload must not contain literal 'ghp_': {escaped_ghp}"
        );
        assert!(escaped_ghp.contains(r"\u0067hp_"));
        let d_ghp = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/1/comments",
            Some(escaped_ghp.as_bytes()),
        );
        assert_eq!(d_ghp.pattern_tier, RiskLevel::Red);
        assert_eq!(d_ghp.final_tier, RiskLevel::Red);
        assert!(
            d_ghp
                .scan_categories
                .contains(&"credential_github_token".to_string()),
            "expected credential_github_token, got {:?}",
            d_ghp.scan_categories
        );

        // (a2) Genuine JSON \uXXXX escape hiding an AWS ASIA temporary key (`\u0041` == 'A').
        let escaped_asia = br#"{"body":"\u0041SIA1234567890ABCDEF"}"#;
        let escaped_asia_str = std::str::from_utf8(escaped_asia).unwrap();
        assert!(
            !escaped_asia_str.contains("ASIA"),
            "raw JSON test payload must not contain literal 'ASIA': {escaped_asia_str}"
        );
        assert!(escaped_asia_str.contains(r"\u0041SIA"));
        let d_asia = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/1/comments",
            Some(escaped_asia),
        );
        assert_eq!(d_asia.pattern_tier, RiskLevel::Red);
        assert_eq!(d_asia.final_tier, RiskLevel::Red);
        assert!(d_asia
            .scan_categories
            .contains(&"credential_aws_key".to_string()));

        // (b) Benign `-----BEGIN CERTIFICATE-----` followed by a real private key block.
        let multi_pem = br#"{"body":"-----BEGIN CERTIFICATE-----
MIIBIjAN...
-----END CERTIFICATE-----
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----"}"#;
        let d_pem = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/1/comments",
            Some(multi_pem),
        );
        assert_eq!(d_pem.pattern_tier, RiskLevel::Red);
        assert_eq!(d_pem.final_tier, RiskLevel::Red);
        assert!(
            d_pem
                .scan_categories
                .contains(&"credential_private_key".to_string()),
            "expected credential_private_key, got {:?}",
            d_pem.scan_categories
        );
    }

    #[test]
    fn b4_tier_decision_and_autopilot_decision_audit_records_align_and_join() {
        let overrides = TierOverrides::seeded_defaults();
        let method = "PUT";
        let path = "/repos/openabdev/openab-sentinel/pulls/42/merge";
        let body = br#"{"merge_method":"squash","commit_message":"deploy to 100.64.1.2"}"#;
        let req_id = "hold-join-99";

        let td = classify_tier_decision(&overrides, method, path, Some(body));
        let tier_rec = td.to_audit_rec(req_id, "agy", "github", method, path, 5);

        let buf = SharedBuf::default();
        let sink = AuditSink::new(Box::new(buf.clone()));
        sink.write_tier_decision(&tier_rec);
        let ap_rec = try_record_autopilot_decision(
            DecisionRecordInput {
                request_id: req_id,
                grant_id: "g-orange",
                final_tier: td.final_tier,
                method,
                path,
                body: Some(body),
                policy_generation: 5,
            },
            &sink,
        )
        .expect("autopilot audit write must succeed");

        let lines: Vec<serde_json::Value> = buf
            .contents()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        let v_tier = &lines[0];
        let v_ap = &lines[1];

        // 1-to-1 correlation on request_id and aligned version/final_tier/scan_categories.
        assert_eq!(v_tier["request_id"], req_id);
        assert_eq!(v_ap["request_id"], req_id);
        assert_eq!(v_tier["classifier_version"], TIER_PIPELINE_VERSION);
        assert_eq!(v_ap["classifier_version"], TIER_PIPELINE_VERSION);
        assert_eq!(v_tier["final_tier"], "orange");
        assert_eq!(v_ap["final_tier"], "orange");
        assert_eq!(v_tier["scan_categories"], v_ap["scan_categories"]);
        assert_eq!(
            v_ap["scan_categories"],
            serde_json::json!(["infra_tailnet_ip"])
        );
        // Never mix Layer 2 operation categories (`merge_action`, etc.) into scan_categories.
        assert!(!ap_rec.scan_categories.iter().any(|c| c == "merge_action"));
    }

    #[tokio::test]
    async fn b5_cached_loaded_none_fails_closed_without_falling_back_to_seeds() {
        let buf = SharedBuf::default();
        let toml = policy_toml("green", r#"["green"]"#);
        let (app, policy_path, _guard) = make_test_app(&toml, buf);

        // Delete the policy file and trigger `current()` so `cached_loaded()` becomes `None`.
        std::fs::remove_file(&policy_path).unwrap();
        assert!(app.policy.current().is_none());
        assert!(app.policy.cached_loaded().is_none());

        let grant = MatchedHoldGrant {
            grant_id: "g1".to_string(),
            allows_green: true,
            allows_orange: false,
        };
        let make_params = || AutoApproveWindowParams {
            held_id: "h-none".to_string(),
            identity: "agent-a".to_string(),
            route: "github".to_string(),
            method: "POST".to_string(),
            path: "/repos/org/repo/issues/1/comments".to_string(),
            body: br#"{"body":"hello"}"#.to_vec(),
            initial_generation: 1,
            initial_max_tier: AutopilotMaxTier::Green,
            initial_grant: Some(grant.clone()),
            pending_window: Duration::ZERO,
        };

        assert!(
            spawn_auto_approve_with_deadline(&app, make_params()).is_none(),
            "spawn_auto_approve_with_deadline must fail closed when cached_loaded() is None"
        );
        assert_eq!(
            run_auto_approve_window(&app, make_params()).await,
            AutoApproveWindowOutcome::NotEligible,
            "run_auto_approve_window must fail closed when cached_loaded() is None"
        );
    }

    #[test]
    fn b6_malformed_graphql_validates_query_presence_and_graphql_syntax() {
        let overrides = TierOverrides::seeded_defaults();
        let bad_bodies: &[(&str, Option<&[u8]>)] = &[
            ("no body", None),
            ("invalid json", Some(br#"{not json"#)),
            ("missing query field", Some(br#"{"variables":{}}"#)),
            ("empty query string", Some(br#"{"query":"   "}"#)),
            ("non-string query", Some(br#"{"query":123}"#)),
            ("broken graphql syntax", Some(br#"{"query":"mutation { broken("}"#)),
            (
                "duplicate json keys",
                Some(br#"{"query":"mutation { addComment(input: {}) { clientMutationId } }","query":"mutation { deleteRepository(input: {}) { clientMutationId } }"}"#),
            ),
        ];

        for (label, body) in bad_bodies {
            let d = classify_tier_decision(&overrides, "POST", "/graphql", *body);
            assert_eq!(
                d.pattern_tier,
                RiskLevel::Red,
                "{label}: expected pattern_tier Red, got {d:?}"
            );
            assert_eq!(d.final_tier, RiskLevel::Red, "{label}");
            assert!(
                d.scan_categories.contains(&"malformed_graphql".to_string()),
                "{label}: expected malformed_graphql in {:?}",
                d.scan_categories
            );
        }

        // Valid GraphQL mutation does NOT trip malformed_graphql.
        let ok_gql = br#"{"query":"mutation { addComment(input: {}) { clientMutationId } }"}"#;
        let d_ok = classify_tier_decision(&overrides, "POST", "/graphql", Some(ok_gql));
        assert_eq!(d_ok.pattern_tier, RiskLevel::None);
        assert_eq!(d_ok.final_tier, RiskLevel::None);
        assert!(d_ok.scan_categories.is_empty());
    }

    #[test]
    fn merge_holds_under_green_only_grant_and_max_tier() {
        let overrides = TierOverrides::seeded_defaults();
        let rest_merge = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/42/merge",
            Some(br#"{"merge_method":"squash"}"#),
        );
        assert_eq!(rest_merge.final_tier, RiskLevel::Orange);

        // Under a green-only grant (allows_green = true, allows_orange = false), merge MUST hold
        // regardless of whether global max_tier is Green or Orange (Orange > Green).
        assert_eq!(
            evaluate_autopilot(rest_merge.final_tier, AutopilotMaxTier::Green, true, false),
            AutopilotOutcome::ManualHold
        );
        assert_eq!(
            evaluate_autopilot(rest_merge.final_tier, AutopilotMaxTier::Orange, true, false),
            AutopilotOutcome::ManualHold
        );
        assert_eq!(
            evaluate_autopilot(rest_merge.final_tier, AutopilotMaxTier::Green, true, true),
            AutopilotOutcome::ManualHold
        );
    }

    #[test]
    fn issue_level_label_operations_default_to_green_and_are_autopilot_eligible() {
        let overrides = TierOverrides::seeded_defaults();

        // REST issue-level label assignment / sync operations -> "label" -> Green.
        let rest_cases: &[(&str, &str, Option<&[u8]>)] = &[
            (
                "POST",
                "/repos/openabdev/openab-sentinel/issues/460/labels",
                Some(br#"{"labels":["triage","priority:p1"]}"#),
            ),
            (
                "PUT",
                "/repos/openabdev/openab-sentinel/issues/460/labels",
                Some(br#"{"labels":["in-progress"]}"#),
            ),
            (
                "DELETE",
                "/repos/openabdev/openab-sentinel/issues/460/labels",
                None,
            ),
            (
                "DELETE",
                "/repos/openabdev/openab-sentinel/issues/460/labels/bug",
                None,
            ),
            (
                "DELETE",
                "/repos/openabdev/openab-sentinel/issues/460/labels/status:ready",
                None,
            ),
        ];

        for (method, path, body) in rest_cases {
            let d = classify_tier_decision(&overrides, method, path, *body);
            assert_eq!(
                d.category, "label",
                "expected label category for {method} {path}, got {d:?}"
            );
            assert_eq!(d.base_tier, RiskLevel::None);
            assert_eq!(d.override_tier, None);
            assert_eq!(d.pattern_tier, RiskLevel::None);
            assert_eq!(d.final_tier, RiskLevel::None, "{method} {path}");
            assert!(d.scan_categories.is_empty(), "{method} {path}");
            assert_eq!(
                evaluate_autopilot(d.final_tier, AutopilotMaxTier::Green, true, false),
                AutopilotOutcome::AutoApprove,
                "{method} {path} must be autopilot-eligible under Green grant"
            );
        }

        // Option (a): GraphQL label mutations (`Labelable` includes Discussions) stay Red (`other`).
        let gql_cases: &[(&str, &[u8])] = &[
            (
                "addLabelsToLabelable",
                br#"{"query":"mutation { addLabelsToLabelable(input:{labelableId:\"I_1\",labelIds:[\"L_1\"]}) { clientMutationId } }"}"#,
            ),
            (
                "removeLabelsFromLabelable",
                br#"{"query":"mutation { removeLabelsFromLabelable(input:{labelableId:\"I_1\",labelIds:[\"L_1\"]}) { clientMutationId } }"}"#,
            ),
        ];

        for (op, body) in gql_cases {
            let d = classify_tier_decision(&overrides, "POST", "/graphql", Some(body));
            assert_eq!(d.category, "other", "GraphQL {op} must remain other/Red");
            assert_eq!(d.override_tier, Some(RiskLevel::Red), "GraphQL {op}");
            assert_eq!(d.final_tier, RiskLevel::Red, "GraphQL {op}");
            assert_eq!(
                evaluate_autopilot(d.final_tier, AutopilotMaxTier::Orange, true, true),
                AutopilotOutcome::ManualHold,
                "GraphQL {op} must hold under ManualHold"
            );
        }

        // Policy override (`[tier_overrides] label = "orange"` / `"red"`) still takes effect.
        let raised = TierOverrides::seeded_defaults().with_override("label", TierLevel::Orange);
        let d_raised = classify_tier_decision(
            &raised,
            "DELETE",
            "/repos/openabdev/openab-sentinel/issues/460/labels/bug",
            None,
        );
        assert_eq!(d_raised.category, "label");
        assert_eq!(d_raised.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_raised.final_tier, RiskLevel::Orange);
    }

    #[test]
    fn issue_level_label_operations_respect_layer3_monotonic_escalation() {
        let overrides = TierOverrides::seeded_defaults().with_override("label", TierLevel::Green);

        // Secret GitHub token in label payload MUST escalate to Red.
        let ghp_body = br#"{"labels":["ghp_abcdefghijklmnopqrstuvwxyz0123456789"]}"#;
        let d_ghp = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/460/labels",
            Some(ghp_body),
        );
        assert_eq!(d_ghp.category, "label");
        assert_eq!(d_ghp.override_tier, Some(RiskLevel::None));
        assert_eq!(d_ghp.pattern_tier, RiskLevel::Red);
        assert_eq!(d_ghp.final_tier, RiskLevel::Red);
        assert!(d_ghp
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert_eq!(
            evaluate_autopilot(d_ghp.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Private key block in PUT label-sync payload MUST escalate to Red.
        let pem_body = br#"{"labels":["-----BEGIN RSA PRIVATE KEY-----"]}"#;
        let d_pem = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/issues/460/labels",
            Some(pem_body),
        );
        assert_eq!(d_pem.category, "label");
        assert_eq!(d_pem.pattern_tier, RiskLevel::Red);
        assert_eq!(d_pem.final_tier, RiskLevel::Red);
        assert!(d_pem
            .scan_categories
            .contains(&"credential_private_key".to_string()));

        // Secret token in URL path segment on DELETE .../labels/{name} (no body) MUST escalate to Red.
        let ghp_tok = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let path_ghp = format!("/repos/openabdev/openab-sentinel/issues/460/labels/{ghp_tok}");
        let d_path_ghp = classify_tier_decision(&overrides, "DELETE", &path_ghp, None);
        assert_eq!(d_path_ghp.category, "label");
        assert_eq!(d_path_ghp.pattern_tier, RiskLevel::Red);
        assert_eq!(d_path_ghp.final_tier, RiskLevel::Red);
        assert!(d_path_ghp
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert!(
            !d_path_ghp
                .scan_categories
                .iter()
                .any(|c| c.contains(ghp_tok)),
            "scan_categories must never contain raw secret values"
        );
        assert_eq!(
            evaluate_autopilot(d_path_ghp.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Sentinel caller key in URL path segment (within GitHub's 50-char label limit) MUST escalate to Red.
        let apk_tok = "apk_0123456789abcdef0123456789abcdef";
        let path_apk = format!("/repos/openabdev/openab-sentinel/issues/460/labels/{apk_tok}");
        let d_path_apk = classify_tier_decision(&overrides, "DELETE", &path_apk, None);
        assert_eq!(d_path_apk.category, "label");
        assert_eq!(d_path_apk.pattern_tier, RiskLevel::Red);
        assert_eq!(d_path_apk.final_tier, RiskLevel::Red);
        assert!(d_path_apk
            .scan_categories
            .contains(&"credential_sentinel_key".to_string()));
        assert_eq!(
            evaluate_autopilot(d_path_apk.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Percent-encoded secret in URL path segment MUST escalate to Red with credential category.
        let path_enc_ghp =
            "/repos/openabdev/openab-sentinel/issues/460/labels/ghp%5Fabcdefghijklmnopqrstuvwxyz0123456789";
        let d_path_enc = classify_tier_decision(&overrides, "DELETE", path_enc_ghp, None);
        assert_eq!(d_path_enc.pattern_tier, RiskLevel::Red);
        assert_eq!(d_path_enc.final_tier, RiskLevel::Red);
        assert!(d_path_enc
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert!(d_path_enc
            .scan_categories
            .contains(&"ambiguous_encoding".to_string()));
        assert_eq!(
            evaluate_autopilot(d_path_enc.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Secret token in query parameter value (raw and percent-encoded) MUST escalate to Red.
        let query_raw =
            format!("/repos/openabdev/openab-sentinel/issues/460/labels/bug?name={ghp_tok}");
        let d_q_raw = classify_tier_decision(&overrides, "DELETE", &query_raw, None);
        assert_eq!(d_q_raw.category, "label");
        assert_eq!(d_q_raw.pattern_tier, RiskLevel::Red);
        assert_eq!(d_q_raw.final_tier, RiskLevel::Red);
        assert!(d_q_raw
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert_eq!(
            evaluate_autopilot(d_q_raw.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        let query_enc = "/repos/openabdev/openab-sentinel/issues/460/labels?name=ghp%5Fabcdefghijklmnopqrstuvwxyz0123456789";
        let d_q_enc = classify_tier_decision(
            &overrides,
            "POST",
            query_enc,
            Some(br#"{"labels":["bug"]}"#),
        );
        assert_eq!(d_q_enc.category, "label");
        assert_eq!(d_q_enc.pattern_tier, RiskLevel::Red);
        assert_eq!(d_q_enc.final_tier, RiskLevel::Red);
        assert!(d_q_enc
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert_eq!(
            evaluate_autopilot(d_q_enc.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // Batched GraphQL mutation combining removeLabelsFromLabelable + deleteRepository -> Red.
        let batched = br#"{"query":"mutation { a: removeLabelsFromLabelable(input:{}) { clientMutationId } b: deleteRepository(input:{}) { clientMutationId } }"}"#;
        let d_batch = classify_tier_decision(&overrides, "POST", "/graphql", Some(batched));
        assert_eq!(d_batch.final_tier, RiskLevel::Red);
    }

    #[test]
    fn repo_level_label_definitions_remain_red_outside_issue_label_scope() {
        let overrides = TierOverrides::seeded_defaults();

        // Scope OUT: repo-level label definitions MUST remain Red.
        let post_repo_label = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/labels",
            Some(br#"{"name":"new-label","color":"ededed"}"#),
        );
        assert_eq!(post_repo_label.category, "other");
        assert_eq!(post_repo_label.final_tier, RiskLevel::Red);

        let patch_repo_label = classify_tier_decision(
            &overrides,
            "PATCH",
            "/repos/openabdev/openab-sentinel/labels/bug",
            Some(br#"{"color":"ff0000"}"#),
        );
        assert_eq!(patch_repo_label.category, "other");
        assert_eq!(patch_repo_label.final_tier, RiskLevel::Red);

        let delete_repo_label = classify_tier_decision(
            &overrides,
            "DELETE",
            "/repos/openabdev/openab-sentinel/labels/bug",
            None,
        );
        assert_eq!(delete_repo_label.category, "delete");
        assert_eq!(delete_repo_label.final_tier, RiskLevel::Red);

        // Non-numeric issue segment or extra trailing segment must NOT match issue-level labels.
        let bad_issue_num = classify_tier_decision(
            &overrides,
            "DELETE",
            "/repos/openabdev/openab-sentinel/issues/abc/labels/bug",
            None,
        );
        assert_eq!(bad_issue_num.category, "delete");
        assert_eq!(bad_issue_num.final_tier, RiskLevel::Red);

        let extra_seg = classify_tier_decision(
            &overrides,
            "DELETE",
            "/repos/openabdev/openab-sentinel/issues/460/labels/bug/extra",
            None,
        );
        assert_eq!(extra_seg.category, "delete");
        assert_eq!(extra_seg.final_tier, RiskLevel::Red);

        // GraphQL repo-level label mutations remain Red.
        for (op, expected_cat) in [
            ("createLabel", "other"),
            ("updateLabel", "other"),
            ("deleteLabel", "delete"),
        ] {
            let body =
                format!(r#"{{"query":"mutation {{ {op}(input:{{}}) {{ clientMutationId }} }}"}}"#);
            let d = classify_tier_decision(&overrides, "POST", "/graphql", Some(body.as_bytes()));
            assert_eq!(d.category, expected_cat, "GraphQL {op}");
            assert_eq!(d.final_tier, RiskLevel::Red, "GraphQL {op}");
        }
    }

    #[test]
    fn commit_status_defaults_to_green_and_auto_approves_under_green_grant() {
        let overrides = TierOverrides::seeded_defaults();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let path = format!("/repos/openabdev/openab-sentinel/statuses/{sha}");
        let body = br#"{"state":"success","context":"OpenAB PR Review","description":"LGTM"}"#;

        let d = classify_tier_decision(&overrides, "POST", &path, Some(body));
        assert_eq!(d.category, "commit_status");
        assert_eq!(d.base_tier, RiskLevel::None);
        assert_eq!(d.override_tier, None);
        assert_eq!(d.pattern_tier, RiskLevel::None);
        assert_eq!(d.final_tier, RiskLevel::None);
        assert!(d.scan_categories.is_empty());

        // Under a Green grant + Green max_tier, commit_status is eligible for autopilot auto-approve.
        assert_eq!(
            evaluate_autopilot(d.final_tier, AutopilotMaxTier::Green, true, false),
            AutopilotOutcome::AutoApprove
        );
    }

    #[test]
    fn commit_status_layer3_monotonic_escalation_on_secrets() {
        let overrides = TierOverrides::seeded_defaults();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let path = format!("/repos/openabdev/openab-sentinel/statuses/{sha}");

        // 1. GitHub token in description -> escalates to Red / ManualHold.
        let fake_gh_token = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6");
        let desc_body = format!(
            r#"{{"state":"success","context":"OpenAB PR Review","description":"token {fake_gh_token}"}}"#
        );
        let d_desc = classify_tier_decision(&overrides, "POST", &path, Some(desc_body.as_bytes()));
        assert_eq!(d_desc.category, "commit_status");
        assert_eq!(d_desc.pattern_tier, RiskLevel::Red);
        assert_eq!(d_desc.final_tier, RiskLevel::Red);
        assert!(d_desc
            .scan_categories
            .contains(&"credential_github_token".to_string()));
        assert_eq!(
            evaluate_autopilot(d_desc.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );

        // 2. PEM private key in target_url -> escalates to Red / ManualHold.
        let pem_body = br#"{"state":"success","context":"OpenAB PR Review","target_url":"https://example.com/?k=-----BEGIN RSA PRIVATE KEY-----
MIIE..."}"#;
        let d_pem = classify_tier_decision(&overrides, "POST", &path, Some(pem_body));
        assert_eq!(d_pem.category, "commit_status");
        assert_eq!(d_pem.pattern_tier, RiskLevel::Red);
        assert_eq!(d_pem.final_tier, RiskLevel::Red);
        assert_eq!(
            evaluate_autopilot(d_pem.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );
    }

    #[test]
    fn commit_status_tier_override_in_policy_toml_escalates_to_red() {
        let toml = format!(
            "{}\n[tier_overrides]\ncommit_status = \"red\"\n",
            policy_toml("green", r#"["green"]"#)
        );
        let cfg = ap_core::config::load(&toml).expect("commit_status override must be accepted");
        let snap = ap_core::policy::Snapshot::from_config(&cfg);
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let path = format!("/repos/openabdev/openab-sentinel/statuses/{sha}");
        let body = br#"{"state":"success","context":"OpenAB PR Review","description":"LGTM"}"#;

        let d = classify_tier_decision(snap.tier_overrides(), "POST", &path, Some(body));
        assert_eq!(d.category, "commit_status");
        assert_eq!(d.override_tier, Some(RiskLevel::Red));
        assert_eq!(d.final_tier, RiskLevel::Red);
        assert_eq!(
            evaluate_autopilot(d.final_tier, AutopilotMaxTier::Orange, true, true),
            AutopilotOutcome::ManualHold
        );
    }

    #[test]
    fn commit_status_negative_scope_cases_fail_closed_to_red() {
        let overrides = TierOverrides::seeded_defaults();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let sha65 = "a".repeat(65);

        let negative_cases = [
            (
                "DELETE",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha}"),
                "delete",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/statuses/not-a-sha".to_string(),
                "other",
            ),
            (
                "POST",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha}/extra"),
                "other",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/statuses/abc123".to_string(),
                "other",
            ),
            ("POST", format!("/repos/o/r/statuses/{sha65}"), "other"),
            (
                "PUT",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha}"),
                "other",
            ),
            (
                "PATCH",
                format!("/repos/openabdev/openab-sentinel/statuses/{sha}"),
                "other",
            ),
            // Sibling / similar non-status path families must NOT widen commit_status.
            ("POST", format!("/repos/o/r/status/{sha}"), "other"),
            ("POST", format!("/repos/o/r/commits/{sha}/status"), "other"),
            (
                "POST",
                format!("/repos/o/r/commits/{sha}/statuses"),
                "other",
            ),
            (
                "POST",
                "/repos/o/r/deployments/1/statuses".to_string(),
                "other",
            ),
            ("POST", "/repos/o/r/check-runs".to_string(), "other"),
            // Empty owner / repo segments must fail closed.
            ("POST", format!("/repos//r/statuses/{sha}"), "other"),
            ("POST", format!("/repos/o//statuses/{sha}"), "other"),
        ];

        for (method, path, expected_cat) in &negative_cases {
            let d =
                classify_tier_decision(&overrides, method, path, Some(br#"{"state":"success"}"#));
            assert_eq!(
                d.category, *expected_cat,
                "method={method} path={path} must classify as {expected_cat}"
            );
            assert_eq!(
                d.final_tier,
                RiskLevel::Red,
                "method={method} path={path} must fail closed to Red"
            );
            assert_eq!(
                evaluate_autopilot(d.final_tier, AutopilotMaxTier::Orange, true, true),
                AutopilotOutcome::ManualHold
            );
        }
    }

    #[test]
    fn pattern_scan_infra_identifiers_positive_corpus() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/99/comments";

        let positive_cases: &[(&str, &str, &[&str])] = &[
            (
                "bare_tailnet_ipv4",
                r#"{"body":"host 100.64.0.1 is up"}"#,
                &["infra_tailnet_ip"],
            ),
            (
                "bare_tailnet_ipv4_alt",
                r#"{"body":"ping 100.64.0.42"}"#,
                &["infra_tailnet_ip"],
            ),
            (
                "bare_rfc1918_ipv4",
                r#"{"body":"lan host 192.168.50.10"}"#,
                &["infra_private_ip"],
            ),
            (
                "ipv4_with_port_tailnet",
                r#"{"body":"connect to 100.64.0.1:5555"}"#,
                &["infra_tailnet_ip", "infra_host_port"],
            ),
            (
                "ipv4_with_port_private",
                r#"{"body":"proxy at 192.168.50.10:8080."}"#,
                &["infra_private_ip", "infra_host_port"],
            ),
            (
                "ipv4_with_port_public",
                r#"{"body":"upstream 203.0.114.9:8443"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port",
                r#"{"body":"endpoint host.example.net:8444"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_url",
                r#"{"body":"see https://host.example.net:8444/api/v1"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_local",
                r#"{"body":"ssh box.local:22"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_internal",
                r#"{"body":"proxy api.internal:8080 and svc.default.cluster.local:9000"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_scheme_ssh",
                r#"{"body":"connect ssh://runner.example.dev:2222"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_non_github_443_control",
                r#"{"body":"upstream example.com:443"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_scheme_userinfo_https",
                r#"{"body":"fetch https://user@example.com:443/path"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_scheme_userinfo_postgres",
                r#"{"body":"db postgres://user@example.com:5432/db"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_fqdn_io",
                r#"{"body":"gateway api.example.io:8443"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_fqdn_dev",
                r#"{"body":"agent runner.example.dev:2222"}"#,
                &["infra_host_port"],
            ),
            (
                "hostname_with_port_fqdn_network",
                r#"{"body":"peer vpn.acme.network:8443"}"#,
                &["infra_host_port"],
            ),
            (
                "r3_f1_unrecognized_scheme_ipv4_port",
                r#"{"body":"tunnel xyz://203.0.114.9:8443"}"#,
                &["infra_host_port"],
            ),
            (
                "r3_f1_git_scheme_host_port",
                r#"{"body":"clone git://example.com:9418/repo"}"#,
                &["infra_host_port"],
            ),
            (
                "r3_f1_ldap_scheme_host_port",
                r#"{"body":"dir ldap://example.com:389/path"}"#,
                &["infra_host_port"],
            ),
            (
                "r3_f1_rfc3986_userinfo_subdelim_eq",
                r#"{"body":"auth https://user=svc@example.io:443"}"#,
                &["infra_host_port"],
            ),
            (
                "tailnet_host_bare",
                r#"{"body":"node demo.tail00000.ts.net"}"#,
                &["infra_tailnet_host"],
            ),
            (
                "tailnet_host_with_port",
                r#"{"body":"gateway demo.tail00000.ts.net:8444"}"#,
                &["infra_tailnet_host", "infra_host_port"],
            ),
            (
                "apple_udid_synthetic_digits",
                r#"{"body":"device udid=00001111-0011223344556677"}"#,
                &["infra_device_udid"],
            ),
            (
                "apple_udid_synthetic_hex_upper",
                r#"{"body":"target 00008110-001238301486801E"}"#,
                &["infra_device_udid"],
            ),
            (
                "apple_udid_synthetic_hex_lower",
                r#"{"body":"target 0000aaaa-00112233445566ff"}"#,
                &["infra_device_udid"],
            ),
            (
                "hex_device_key_ios",
                r#"{"body":"device key ios_b32e3b0ff0b3"}"#,
                &["infra_device_key"],
            ),
            (
                "hex_device_key_android",
                r#"{"body":"runner android_1a2b3c4d5e6f"}"#,
                &["infra_device_key"],
            ),
            (
                "hex_device_key_macos",
                r#"{"body":"host macos_deadbeef01"}"#,
                &["infra_device_key"],
            ),
            (
                "hex_device_key_dev",
                r#"{"body":"id=dev_0123456789ab"}"#,
                &["infra_device_key"],
            ),
            (
                "local_path_macos_users",
                r#"{"body":"workspace at /Users/example/work/app"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_linux_home",
                r#"{"body":"repo in /home/example/project"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_etc",
                r#"{"body":"edited /etc/hosts on box"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_file_uri",
                r#"{"body":"link file:///Users/example/work/notes.md"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_file_uri_uppercase_scheme",
                r#"{"body":"link FILE:///Users/example/work/notes.md"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_file_uri_localhost_authority",
                r#"{"body":"link file://localhost/Users/example/work and FILE://LOCALHOST/home/example/app"}"#,
                &["infra_local_path"],
            ),
            (
                "local_path_json_escaped",
                r#"{"body":"dir \u002fUsers\u002fexample\u002fwork"}"#,
                &["infra_local_path"],
            ),
        ];

        for &(label, body, expected_cats) in positive_cases {
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(body.as_bytes()));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::Orange,
                "{label}: expected pattern_tier Orange, got {d:?}"
            );
            assert_eq!(
                d.final_tier,
                RiskLevel::Orange,
                "{label}: expected final_tier Orange, got {d:?}"
            );
            assert!(
                !d.scan_categories.is_empty(),
                "{label}: expected at least one scan category hit"
            );
            for &cat in expected_cats {
                assert!(
                    d.scan_categories.iter().any(|c| c == cat),
                    "{label}: expected category {cat:?} in {:?}",
                    d.scan_categories
                );
            }
        }
    }

    #[test]
    fn pattern_scan_infra_identifiers_negative_corpus() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/99/comments";

        let negative_cases: &[(&str, &str)] = &[
            (
                "ordinary_prose_en",
                r#"{"body":"Looks good to me! Please merge once CI is green."}"#,
            ),
            (
                "ordinary_prose_zh",
                r#"{"body":"這份修改很清楚，測試都通過後就可以合併。"}"#,
            ),
            (
                "github_pr_url",
                r#"{"body":"See https://github.com/openabdev/openab-sentinel/pull/515 for context."}"#,
            ),
            (
                "github_blob_etc_url",
                r#"{"body":"Config at https://github.com/openabdev/openab-sentinel/blob/main/etc/sentinel.toml"}"#,
            ),
            (
                "github_tree_home_url",
                r#"{"body":"Page at https://github.com/openabdev/openab-sentinel/tree/main/home/index.ts"}"#,
            ),
            (
                "github_api_users_path",
                r#"{"body":"Calls GET /users/octocat/repos on https://api.github.com/users/octocat"}"#,
            ),
            (
                "github_https_explicit_443",
                r#"{"body":"Upstream https://github.com:443/openabdev/openab-sentinel"}"#,
            ),
            (
                "commit_shas_and_ranges",
                r#"{"body":"Fixed in deadbeef and 0123456789abcdef0123456789abcdef01234567 (range deadbeef..cafebabe)."}"#,
            ),
            (
                "standard_uuid",
                r#"{"body":"Correlation id 550e8400-e29b-41d4-a716-446655440000 recorded."}"#,
            ),
            (
                "version_numbers",
                r#"{"body":"Bumped from 0.2.0 to v1.11.1 (also tested 10.0.1 and v1.2.3.4)."}"#,
            ),
            (
                "iso_timestamps_and_dates",
                r#"{"body":"Incident observed on 2026-12-29 at 2026-12-29T04:12:33Z (12:34:56 UTC)."}"#,
            ),
            (
                "source_file_line_refs",
                r#"{"body":"Check crates/ap-proxy/src/autopilot.rs:782, main.rs:42, README.md:10, readme.txt:10, main.py:42, build.gradle:50, build.gradle.kts:15, package.json:12, and com.example.App:123."}"#,
            ),
            (
                "b11_code_object_and_version_colon_expressions",
                r#"{"body":"Values foo.bar:8080, app.config:80, user.profile:123, obj.prop:3000, module.export:443, self.host:8080, my.server:3000, std.io:80, and v1.2:8080 are not infra endpoints."}"#,
            ),
            (
                "b4_udid_negative_commit_shas_and_urls",
                r#"{"body":"Commit 0123456789abcdef0123456789abcdef01234567 at https://github.com/openabdev/openab-sentinel/commit/8fc3d01c35fd61599820eb9950cc843ed0e2aa3e"}"#,
            ),
            (
                "b4_udid_negative_hex_digests_and_24_32_hex",
                r#"{"body":"Hashes 0123456789abcdef01234567, 0123456789abcdef0123456789abcdef, md5=d41d8cd98f00b204e9800998ecf8427e, sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
            ),
            (
                "b4_udid_negative_non_hex_and_wrong_length_hyphenated",
                r#"{"body":"Non-UDIDs 0000811g-001238301486801E, deadbeef-001238301486801Z, 0008110-001238301486801E, 000008110-001238301486801E, 00008110-001238301486801, 00008110-001238301486801EA, x00001111-0011223344556677, 00001111-0011223344556677-extra"}"#,
            ),
            (
                "code_identifiers",
                r#"{"body":"Updated ios_build_config, dev_server, node_modules, device_manager, android_sdk_version, and mac_address_len."}"#,
            ),
            (
                "loopback_and_rfc5737_allowlist",
                r#"{"body":"Docs use 127.0.0.1, 127.0.0.1:8080, localhost:8080, 192.0.2.10:8080, 198.51.100.5:443, 203.0.113.9:8443, and 0.0.0.0:8080."}"#,
            ),
            (
                "relative_repo_paths_and_bare_mentions",
                r#"{"body":"Moved ./etc/default.toml and crates/ap-proxy/etc/sample.toml out of the /etc/ directory."}"#,
            ),
        ];

        for &(label, body) in negative_cases {
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(body.as_bytes()));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::None,
                "{label}: false positive! categories={:?}",
                d.scan_categories
            );
            assert!(
                d.scan_categories.is_empty(),
                "{label}: expected empty scan_categories, got {:?}",
                d.scan_categories
            );
        }
    }

    #[test]
    fn pattern_scan_synthetic_incident_body_replay_escalates() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";
        let replay_body = br#"{"body":"Repro on 100.64.0.42:5555 via demo.tail00000.ts.net:8444 with device 00001111-0011223344556677 (ios_b32e3b0ff0b3) from /Users/example/work"}"#;

        let d = classify_tier_decision(&overrides, "POST", comment_path, Some(replay_body));
        assert_eq!(d.base_tier, RiskLevel::None);
        assert_eq!(d.pattern_tier, RiskLevel::Orange);
        assert_eq!(d.final_tier, RiskLevel::Orange);

        for expected in [
            "infra_tailnet_ip",
            "infra_tailnet_host",
            "infra_host_port",
            "infra_device_udid",
            "infra_device_key",
            "infra_local_path",
        ] {
            assert!(
                d.scan_categories.iter().any(|c| c == expected),
                "incident replay missing {expected:?} in {:?}",
                d.scan_categories
            );
        }
    }

    #[test]
    fn tier_decision_scan_summary_and_tier_source_wire_contract_516() {
        let overrides = TierOverrides::seeded_defaults();

        // 1. Pattern-escalated comment (incident seed fixture: infra_tailnet_ip + infra_tailnet_host).
        let incident_body = br#"{"body":"endpoint 100.64.0.42 at demo.tail00000.ts.net:8444"}"#;
        let d_pat = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/516/comments",
            Some(incident_body),
        );
        assert_eq!(d_pat.final_tier, RiskLevel::Orange);
        let summary = d_pat.to_scan_summary();
        assert_eq!(summary.hits.get("infra_tailnet_ip"), Some(&1));
        assert_eq!(summary.hits.get("infra_tailnet_host"), Some(&1));
        assert!(summary.escalated);
        assert_eq!(
            d_pat.tier_source(),
            "pattern: infra_tailnet_ip, infra_tailnet_host, infra_host_port"
        );

        // 2. Policy-override escalated merge (zero pattern hits -> override: merge).
        let d_merge = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/514/merge",
            Some(br#"{"merge_method":"squash"}"#),
        );
        assert_eq!(d_merge.final_tier, RiskLevel::Orange);
        let merge_summary = d_merge.to_scan_summary();
        assert!(merge_summary.hits.is_empty());
        assert!(!merge_summary.escalated);
        assert_eq!(d_merge.tier_source(), "override: merge");

        // 3. Plain green comment with no override and no pattern hits -> base: comment.
        let d_base = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/516/comments",
            Some(br#"{"body":"Looks good to me."}"#),
        );
        assert_eq!(d_base.final_tier, RiskLevel::None);
        let base_summary = d_base.to_scan_summary();
        assert!(base_summary.hits.is_empty());
        assert!(!base_summary.escalated);
        assert_eq!(d_base.tier_source(), "base: comment");

        // 4. F1: Count-aware distinct hits + raw/decoded double-pass dedup.
        // Two distinct private IPs and two distinct *.ts.net hostnames in JSON -> ×2 each
        // (NOT double-counted to ×4 by raw + JSON-decoded passes).
        let multi_body = br#"{"body":"nodes 192.168.50.10 and 192.168.50.20 via alpha.tail00000.ts.net and beta.tail00000.ts.net:8444"}"#;
        let d_multi = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/516/comments",
            Some(multi_body),
        );
        let multi_summary = d_multi.to_scan_summary();
        assert_eq!(multi_summary.hits.get("infra_private_ip"), Some(&2));
        assert_eq!(multi_summary.hits.get("infra_tailnet_host"), Some(&2));
        assert!(multi_summary.escalated);

        // 5. F3: Tie consistency between tier_source() and to_scan_summary().escalated.
        // When override_tier == pattern_tier (both Orange on merge + tailnet IP),
        // override already set Orange -> tier_source() is "override: merge" AND escalated is false,
        // while scan.hits still surfaces the real infra_tailnet_ip count.
        let tie_body = br#"{"commit_message":"merge tested on 100.64.0.42"}"#;
        let d_tie = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/514/merge",
            Some(tie_body),
        );
        assert_eq!(d_tie.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_tie.pattern_tier, RiskLevel::Orange);
        assert_eq!(d_tie.final_tier, RiskLevel::Orange);
        let tie_summary = d_tie.to_scan_summary();
        assert_eq!(tie_summary.hits.get("infra_tailnet_ip"), Some(&1));
        assert!(!tie_summary.escalated);
        assert_eq!(d_tie.tier_source(), "override: merge");

        // Strict escalation above override (merge=Orange -> credential=Red):
        // tier_source() is "pattern: credential_github_token" AND escalated is true.
        let fake_tok = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6");
        let esc_body = format!(r#"{{"commit_message":"token {fake_tok}"}}"#);
        let d_esc = classify_tier_decision(
            &overrides,
            "PUT",
            "/repos/openabdev/openab-sentinel/pulls/514/merge",
            Some(esc_body.as_bytes()),
        );
        assert_eq!(d_esc.override_tier, Some(RiskLevel::Orange));
        assert_eq!(d_esc.pattern_tier, RiskLevel::Red);
        assert_eq!(d_esc.final_tier, RiskLevel::Red);
        let esc_summary = d_esc.to_scan_summary();
        assert_eq!(esc_summary.hits.get("credential_github_token"), Some(&1));
        assert!(esc_summary.escalated);
        assert_eq!(d_esc.tier_source(), "pattern: credential_github_token");

        // 6. B4-F1: Exact PEM JSON `\n` and header-only inputs must each yield ×1 (no raw/decoded double-count).
        let pem_with_body =
            br#"{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890"}"#;
        let d_pem_body = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/516/comments",
            Some(pem_with_body),
        );
        assert_eq!(
            d_pem_body
                .to_scan_summary()
                .hits
                .get("credential_private_key"),
            Some(&1),
            "JSON \\n PEM with body must yield ×1"
        );

        let pem_header_only = br#"{"body":"-----BEGIN PRIVATE KEY-----"}"#;
        let d_pem_hdr = classify_tier_decision(
            &overrides,
            "POST",
            "/repos/openabdev/openab-sentinel/issues/516/comments",
            Some(pem_header_only),
        );
        assert_eq!(
            d_pem_hdr
                .to_scan_summary()
                .hits
                .get("credential_private_key"),
            Some(&1),
            "JSON header-only PEM must yield ×1"
        );
    }

    /// R3 F1 regression tests pinning canonical hit identity deduplication across raw/decoded
    /// passes, JSON escapes, percent-encoding, repeated hits, and full-body PEM hashing (`#516`).
    #[test]
    fn pattern_corpus_516_r3_canonical_dedup_escapes_repeats_and_pem_body() {
        let overrides = TierOverrides::seeded_defaults();
        let path = "/repos/openabdev/openab-sentinel/issues/516/comments";

        // 1a. JSON-escaped `\n` PEM private key: raw pass and JSON-decoded pass MUST collapse to ×1.
        let pem_json = br#"{"body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000111122223333\n444455556666777788889999AAAABBBB\n-----END RSA PRIVATE KEY-----"}"#;
        let d_pem = classify_tier_decision(&overrides, "POST", path, Some(pem_json));
        assert_eq!(d_pem.pattern_tier, RiskLevel::Red);
        assert_eq!(
            d_pem.to_scan_summary().hits.get("credential_private_key"),
            Some(&1),
            "JSON-escaped \\n PEM must collapse across raw and decoded passes to ×1, got {:?}",
            d_pem.to_scan_summary().hits
        );

        // 1b. JSON `\uXXXX`-escaped hostname and secret token MUST collapse to ×1.
        let unicode_host_json = br#"{"body":"host \u0061lpha.tail00000.ts.net"}"#;
        let d_uhost = classify_tier_decision(&overrides, "POST", path, Some(unicode_host_json));
        assert_eq!(d_uhost.pattern_tier, RiskLevel::Orange);
        assert_eq!(
            d_uhost.to_scan_summary().hits.get("infra_tailnet_host"),
            Some(&1),
            "JSON \\uXXXX-escaped hostname must collapse to ×1, got {:?}",
            d_uhost.to_scan_summary().hits
        );

        let unicode_tok_json = br#"{"body":"token ghp_aaaaaaaaaaaaaaaaaaaa\u0062ccc1111"}"#;
        let d_utok = classify_tier_decision(&overrides, "POST", path, Some(unicode_tok_json));
        assert_eq!(d_utok.pattern_tier, RiskLevel::Red);
        assert_eq!(
            d_utok.to_scan_summary().hits.get("credential_github_token"),
            Some(&1),
            "JSON \\uXXXX-escaped token must collapse to ×1, got {:?}",
            d_utok.to_scan_summary().hits
        );

        // 2. Percent-encoded hostname (`%61lpha.ts.net`) in query/body alongside `alpha.ts.net` -> ×1.
        let pct_path = "/repos/openabdev/openab-sentinel/issues/516/comments?host=%61lpha.ts.net";
        let pct_body = br#"{"body":"also alpha.ts.net:8444"}"#;
        let d_pct = classify_tier_decision(&overrides, "POST", pct_path, Some(pct_body));
        assert_eq!(d_pct.pattern_tier, RiskLevel::Orange);
        assert_eq!(
            d_pct.to_scan_summary().hits.get("infra_tailnet_host"),
            Some(&1),
            "percent-encoded %61lpha.ts.net and alpha.ts.net must collapse to ×1, got {:?}",
            d_pct.to_scan_summary().hits
        );

        // 3. Same logical hit repeated multiple times in payload -> ×1.
        let repeat_body = br#"{"body":"192.168.50.10 then 192.168.50.10:8444 and 192.168.50.10 again; DEMO.tail00000.ts.net and demo.tail00000.ts.net:8444"}"#;
        let d_rep = classify_tier_decision(&overrides, "POST", path, Some(repeat_body));
        assert_eq!(
            d_rep.to_scan_summary().hits.get("infra_private_ip"),
            Some(&1),
            "repeated identical IPv4 must deduplicate to ×1, got {:?}",
            d_rep.to_scan_summary().hits
        );
        assert_eq!(
            d_rep.to_scan_summary().hits.get("infra_tailnet_host"),
            Some(&1),
            "repeated identical hostname (case/port variants) must deduplicate to ×1, got {:?}",
            d_rep.to_scan_summary().hits
        );

        // 4. Two distinct private keys sharing the exact same header + first 32+ non-whitespace
        //    body characters (differing only later in the body) MUST count as ×2.
        let shared_prefix = "MIIEowIBAAKCAQEA000011112222333344445555";
        let two_pems = format!(
            r#"{{"body":"-----BEGIN RSA PRIVATE KEY-----\n{shared_prefix}\nKEY_ONE_SUFFIX_AAAA\n-----END RSA PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\n{shared_prefix}\nKEY_TWO_SUFFIX_BBBB\n-----END RSA PRIVATE KEY-----"}}"#
        );
        let d_two_pems =
            classify_tier_decision(&overrides, "POST", path, Some(two_pems.as_bytes()));
        assert_eq!(d_two_pems.pattern_tier, RiskLevel::Red);
        assert_eq!(
            d_two_pems
                .to_scan_summary()
                .hits
                .get("credential_private_key"),
            Some(&2),
            "two distinct PEM keys sharing header + 32+ prefix chars must count as ×2, got {:?}",
            d_two_pems.to_scan_summary().hits
        );
    }

    /// Table-driven positive regression corpus for the EXISTING Layer 3 pattern scanner (`#516`).
    /// Uses strictly synthetic fake values. Pins every currently-covered infra shape.
    #[test]
    fn pattern_corpus_516_positive_covered_shapes() {
        let overrides = TierOverrides::seeded_defaults();
        let path = "/repos/openabdev/openab-sentinel/issues/516/comments";

        let covered_cases: &[(&str, &str, RiskLevel, &[&str])] = &[
            (
                "bare_rfc1918_ipv4",
                r#"{"body":"host is 192.168.50.10"}"#,
                RiskLevel::Orange,
                &["infra_private_ip"],
            ),
            (
                "bare_tailnet_ipv4",
                r#"{"body":"host is 100.64.0.42"}"#,
                RiskLevel::Orange,
                &["infra_tailnet_ip"],
            ),
            (
                "rfc1918_ipv4_with_port",
                r#"{"body":"listen on 192.168.50.10:8444"}"#,
                RiskLevel::Orange,
                &["infra_private_ip"],
            ),
            (
                "tailnet_ipv4_with_port",
                r#"{"body":"listen on 100.64.0.42:5555"}"#,
                RiskLevel::Orange,
                &["infra_tailnet_ip"],
            ),
            (
                "ts_net_hostname_bare",
                r#"{"body":"target demo.tail00000.ts.net"}"#,
                RiskLevel::Orange,
                &["infra_tailnet_host"],
            ),
            (
                "ts_net_hostname_with_port",
                r#"{"body":"target demo.tail00000.ts.net:8444"}"#,
                RiskLevel::Orange,
                &["infra_tailnet_host"],
            ),
            (
                "incident_combined_tailnet_ip_and_host",
                r#"{"body":"reached 100.64.0.42 via demo.tail00000.ts.net:8444"}"#,
                RiskLevel::Orange,
                &["infra_tailnet_ip", "infra_tailnet_host", "infra_host_port"],
            ),
            (
                "hostname_with_port",
                r#"{"body":"connect to demo-host.internal:8444"}"#,
                RiskLevel::Orange,
                &["infra_host_port"],
            ),
            (
                "apple_udid_shape",
                r#"{"body":"device 00001111-0011223344556677"}"#,
                RiskLevel::Orange,
                &["infra_device_udid"],
            ),
            (
                "prefixed_hex_device_key",
                r#"{"body":"key ios_deadbeef0123"}"#,
                RiskLevel::Orange,
                &["infra_device_key"],
            ),
            (
                "macos_local_path",
                r#"{"body":"workspace /Users/example/project"}"#,
                RiskLevel::Orange,
                &["infra_local_path"],
            ),
            (
                "linux_local_path",
                r#"{"body":"workspace /home/example/project"}"#,
                RiskLevel::Orange,
                &["infra_local_path"],
            ),
        ];

        for &(label, payload, expected_tier, expected_cats) in covered_cases {
            let d = classify_tier_decision(&overrides, "POST", path, Some(payload.as_bytes()));
            assert_eq!(
                d.pattern_tier, expected_tier,
                "{label}: expected pattern_tier {expected_tier:?}, got {d:?}"
            );
            assert_eq!(
                d.final_tier, expected_tier,
                "{label}: expected final_tier {expected_tier:?}, got {d:?}"
            );
            for &cat in expected_cats {
                assert!(
                    d.scan_categories.iter().any(|c| c == cat),
                    "{label}: expected scan category '{cat}', got {:?}",
                    d.scan_categories
                );
            }
            let summary = d.to_scan_summary();
            for &cat in expected_cats {
                assert!(
                    summary.hits.get(cat).copied().unwrap_or(0) >= 1,
                    "{label}: expected ScanSummary hit for '{cat}', got {:?}",
                    summary.hits
                );
            }
            assert!(summary.escalated, "{label}: expected escalated=true");
        }
    }

    /// Honest baseline pinning of requested `#516` shapes that the current Layer 3 scanner does
    /// NOT yet match. Kept separate so future scanner-expansion PRs can deliberately flip each
    /// row to positive coverage without silent regex widening.
    #[test]
    fn pattern_corpus_516_currently_uncovered_shapes_baseline() {
        let overrides = TierOverrides::seeded_defaults();
        let path = "/repos/openabdev/openab-sentinel/issues/516/comments";

        let uncovered_cases: &[(&str, &str)] = &[
            (
                "bare_32_hex_device_key",
                r#"{"body":"key 0123456789abcdef0123456789abcdef"}"#,
            ),
            (
                "uuid_like_device_key",
                r#"{"body":"key 11111111-2222-3333-4444-555555555555"}"#,
            ),
        ];

        for &(label, payload) in uncovered_cases {
            let d = classify_tier_decision(&overrides, "POST", path, Some(payload.as_bytes()));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::None,
                "{label}: baseline expects current scanner NOT to match yet; update if scanner expanded"
            );
            assert!(
                d.scan_categories.is_empty(),
                "{label}: baseline expects empty scan_categories, got {:?}",
                d.scan_categories
            );
        }
    }

    /// Table-driven negative regression corpus (`#516`): benign payloads MUST NOT escalate.
    #[test]
    fn pattern_corpus_516_negative_must_not_escalate() {
        let overrides = TierOverrides::seeded_defaults();
        let path = "/repos/openabdev/openab-sentinel/issues/516/comments";

        let negative_cases: &[(&str, &str)] = &[
            (
                "normal_prose",
                r#"{"body":"Please review this pull request and merge when CI is green."}"#,
            ),
            (
                "github_url",
                r#"{"body":"See https://github.com/openabdev/openab-sentinel/pull/516 for details."}"#,
            ),
            (
                "commit_sha",
                r#"{"body":"Fixed in commit ccba0b052137496f47671cee11bec2d601b77f2a."}"#,
            ),
            (
                "version_strings",
                r#"{"body":"Upgraded from 0.2.0 to v1.11.1 without breaking changes."}"#,
            ),
            (
                "iso_datetime",
                r#"{"body":"Verified at 2026-12-29T04:00:00Z on clean build."}"#,
            ),
        ];

        for &(label, payload) in negative_cases {
            let d = classify_tier_decision(&overrides, "POST", path, Some(payload.as_bytes()));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::None,
                "{label}: benign payload must not escalate pattern_tier, got {d:?}"
            );
            assert_eq!(
                d.final_tier,
                RiskLevel::None,
                "{label}: benign payload must stay Green, got {d:?}"
            );
            assert!(
                d.scan_categories.is_empty(),
                "{label}: benign payload must have zero scan_categories, got {:?}",
                d.scan_categories
            );
        }
    }
}
