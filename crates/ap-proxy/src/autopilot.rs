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

use ap_core::audit::AutopilotDecisionRec;
use ap_core::config::{AutopilotMaxTier, DEFAULT_AUTOPILOT_PENDING_WINDOW_SECS};
use ap_core::policy::{MatchedHoldGrant, Verdict};
use sentinel_gate_core::RiskLevel;

use crate::apns_wiring::{hold_risk_level, is_merge_action};
use crate::audit_sink::AuditSink;
use crate::hold::ApproveResult;
use crate::passthrough::{still_held, PtApp};

/// Classifier version recorded on every Autopilot decision audit line.
pub const CLASSIFIER_VERSION: &str = "per_caller_v1";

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

/// Classify the final post-escalation [`RiskLevel`] for Autopilot decisions.
///
/// - **Red** (fail-closed manual hold, never auto-approved under any `max_tier`):
///   merge actions, ambiguous encodings, duplicate/malformed GraphQL JSON (via
///   [`hold_risk_level`]), any `DELETE /repos/...`, and **any unclassified action shape**
///   (both REST endpoints and GraphQL operations/mutations not on an explicit positive list).
/// - **Green (`RiskLevel::None`)**: explicitly allowlisted routine low-risk actions only
///   (GitHub issue/PR create & edit, comments, comment edits, labels, reactions; Discord
///   channel messages; and allowlisted Green GraphQL mutations — `createIssue`, `updateIssue`,
///   `createPullRequest`, and `updatePullRequest` remain Orange).
/// - **Orange (`RiskLevel::Orange`)**: explicitly allowlisted moderate-risk actions only
///   (REST and GraphQL positive lists).
///
/// Never call this when `max_tier == AutopilotMaxTier::Off`.
pub fn classify_autopilot_risk(method: &str, path: &str, body: Option<&[u8]>) -> RiskLevel {
    classify_autopilot_risk_inner(None, method, path, body)
}

/// Apply the per-caller `agy` Green downgrade strictly when ALL three hold:
/// 1. `base == RiskLevel::Orange` (never downgrades `Red`),
/// 2. `caller == Some(AGY_CALLER_IDENTITY)` (exact, case-sensitive), AND
/// 3. `in_agy_daily_predicate` is `true` (explicit closed list — future global
///    Orange additions do NOT silently become unattended `agy` Green).
fn apply_caller_policy_to_risk(
    caller: Option<&str>,
    base: RiskLevel,
    in_agy_daily_predicate: bool,
) -> RiskLevel {
    if base == RiskLevel::Orange && caller == Some(AGY_CALLER_IDENTITY) && in_agy_daily_predicate {
        RiskLevel::None
    } else {
        base
    }
}

fn classify_autopilot_risk_inner(
    caller: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> RiskLevel {
    #[cfg(test)]
    CLASSIFY_CALLS.with(|c| c.set(c.get() + 1));

    // Step 1: Escalate merge actions, ambiguous encodings, and malformed GraphQL to Red.
    if hold_risk_level(RiskLevel::None, method, path, body) == RiskLevel::Red {
        return RiskLevel::Red;
    }

    let method_upper = method.trim().to_ascii_uppercase();
    let raw_path = path.split(['?', '#']).next().unwrap_or("");
    let Some(canon) = ap_core::canon::canonicalize_for_classified_match(raw_path) else {
        return RiskLevel::Red;
    };
    if canon.had_param_or_encoding {
        return RiskLevel::Red;
    }
    let clean_path = canon.canonical.as_str();
    let segs: Vec<&str> = clean_path.split('/').skip(1).collect();

    // Step 2: Destructive DELETE operations on repositories always escalate to Red.
    if method_upper == "DELETE"
        && segs
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("repos"))
    {
        return RiskLevel::Red;
    }

    // Step 2b: Repository settings / admin actions always escalate to Red (single pass).
    if is_repo_admin_rest_action(&method_upper, &segs) {
        return RiskLevel::Red;
    }

    // Step 3: Mutation-aware GraphQL classification (positive list per real field name).
    if method_upper == "POST" && clean_path.eq_ignore_ascii_case("/graphql") {
        return classify_graphql_autopilot_risk_for_caller(caller, body);
    }

    // Step 4: Explicit positive lists for Green and Orange REST actions.
    // Anything unclassified falls back to Red (fail-closed manual hold).
    if is_allowlisted_green_action(&method_upper, &segs) {
        RiskLevel::None
    } else if is_allowlisted_orange_action(&method_upper, &segs) {
        apply_caller_policy_to_risk(
            caller,
            RiskLevel::Orange,
            is_agy_daily_rest_action(&method_upper, &segs),
        )
    } else {
        RiskLevel::Red
    }
}

/// Classify a `POST /graphql` request by the real schema field names of its selected mutation.
///
/// Queries, subscriptions, unparseable/missing bodies, duplicate JSON keys, empty mutations,
/// ambiguous `operationName`, fragment expansion failures, and any unclassified mutation field
/// all fail closed to [`RiskLevel::Red`] (manual hold).
///
/// For batched mutations containing multiple fields, the most restrictive **post-caller-policy**
/// tier wins: any `Red` -> `Red`, else any `Orange` -> `Orange`, else `None` (Green).
fn classify_graphql_autopilot_risk_for_caller(
    caller: Option<&str>,
    body: Option<&[u8]>,
) -> RiskLevel {
    let Some(bytes) = body else {
        return RiskLevel::Red;
    };
    if ap_core::policy::parse_json_no_dup_keys(bytes).is_err() {
        return RiskLevel::Red;
    }
    let Some(fields) = ap_core::github::extract_graphql_mutation_fields(bytes) else {
        return RiskLevel::Red;
    };
    if fields.is_empty() {
        return RiskLevel::Red;
    }

    let mut highest = RiskLevel::None;
    for field in &fields {
        let base = classify_graphql_mutation_field(field);
        let tier = apply_caller_policy_to_risk(caller, base, is_agy_daily_graphql_mutation(field));
        match tier {
            RiskLevel::Red => return RiskLevel::Red,
            RiskLevel::Orange => highest = RiskLevel::Orange,
            RiskLevel::None => {}
        }
    }
    highest
}

/// Classify the final post-escalation [`RiskLevel`] for a specific authenticated caller.
///
/// Hard invariants (`openabdev/openab-sentinel#377`):
/// - Global [`RiskLevel::Red`] actions (merge, `DELETE /repos/...`, repo settings/admin,
///   ambiguous encodings, malformed GraphQL, and unclassified actions) are **never**
///   downgraded for any caller.
/// - For `caller == "agy"`, routine daily collaboration actions on the **explicit** closed
///   predicate ([`is_agy_daily_rest_action`] / [`is_agy_daily_graphql_mutation`]) are eligible
///   for `Green` (`RiskLevel::None`) when permitted by the caller's grant (`autopilot_tiers`)
///   and global `[autopilot] max_tier`.
/// - Orange actions outside the explicit `agy` daily predicate remain `RiskLevel::Orange`
///   even for `agy`.
/// - All other callers keep the stricter global [`classify_autopilot_risk`] tiering
///   (those actions remain `RiskLevel::Orange` and are not auto-approved under `green`).
pub fn classify_autopilot_risk_for_caller(
    caller: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> RiskLevel {
    classify_autopilot_risk_inner(Some(caller), method, path, body)
}

/// Returns `true` when the request targets GitHub repository settings or admin resources
/// (explicitly escalated to [`RiskLevel::Red`] and never downgraded for any caller, per `#377`).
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
        // Repository settings update: PATCH /repos/{owner}/{repo}
        [] => method_upper == "PATCH",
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

/// Explicit closed list of GraphQL mutations eligible for `Green` for `caller == "agy"` (#377).
fn is_agy_daily_graphql_mutation(field_name: &str) -> bool {
    matches!(
        field_name,
        "createIssue"
            | "updateIssue"
            | "createPullRequest"
            | "updatePullRequest"
            | "addPullRequestReview"
            | "requestReviews"
            | "updatePullRequestReviewComment"
    )
}

/// Positive-list classification for an individual GraphQL mutation field name.
fn classify_graphql_mutation_field(field_name: &str) -> RiskLevel {
    match field_name {
        // Green: routine low-risk comment/label/reaction mutations.
        "addComment"
        | "updateIssueComment"
        | "addLabelsToLabelable"
        | "addReaction"
        | "addPullRequestReviewComment" => RiskLevel::None,
        // Orange: explicit positive list of non-destructive moderate-risk mutations.
        f if is_agy_daily_graphql_mutation(f) => RiskLevel::Orange,
        // Explicit Red escalation for repo settings / admin mutations (#377).
        f if is_repo_admin_graphql_mutation(f) => RiskLevel::Red,
        // Everything else (including mergePullRequest and any unknown mutation) -> manual hold.
        _ => RiskLevel::Red,
    }
}

/// Returns `true` only for explicitly allowlisted routine low-risk actions.
fn is_allowlisted_green_action(method_upper: &str, segs: &[&str]) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let non_empty = |s: &str| !s.is_empty();

    match (method_upper, segs) {
        // GitHub: create issue.
        ("POST", [r, o, repo, issues])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues") =>
        {
            true
        }
        // GitHub: update issue.
        ("PATCH", [r, o, repo, issues, num])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num) =>
        {
            true
        }
        // GitHub: create pull request.
        ("POST", [r, o, repo, pulls])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls") =>
        {
            true
        }
        // GitHub: update pull request.
        ("PATCH", [r, o, repo, pulls, num])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num) =>
        {
            true
        }
        // GitHub: create issue / PR comment.
        ("POST", [r, o, repo, issues, num, comments])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && comments.eq_ignore_ascii_case("comments") =>
        {
            true
        }
        // GitHub: create PR review comment.
        ("POST", [r, o, repo, pulls, num, comments])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num)
                && comments.eq_ignore_ascii_case("comments") =>
        {
            true
        }
        // GitHub: edit an existing issue/PR comment.
        ("PATCH", [r, o, repo, issues, comments, id])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id) =>
        {
            true
        }
        // GitHub: add labels to an issue/PR.
        ("POST", [r, o, repo, issues, num, labels])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && labels.eq_ignore_ascii_case("labels") =>
        {
            true
        }
        // GitHub: add reaction to an issue/PR.
        ("POST", [r, o, repo, issues, num, reactions])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && digits(num)
                && reactions.eq_ignore_ascii_case("reactions") =>
        {
            true
        }
        // GitHub: add reaction to a comment.
        ("POST", [r, o, repo, issues, comments, id, reactions])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && issues.eq_ignore_ascii_case("issues")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id)
                && reactions.eq_ignore_ascii_case("reactions") =>
        {
            true
        }
        // Discord: post a message to a channel.
        ("POST", [api, v, channels, chan_id, messages])
            if api.eq_ignore_ascii_case("api")
                && v.eq_ignore_ascii_case("v10")
                && channels.eq_ignore_ascii_case("channels")
                && digits(chan_id)
                && messages.eq_ignore_ascii_case("messages") =>
        {
            true
        }
        ("POST", [api, channels, chan_id, messages])
            if api.eq_ignore_ascii_case("api")
                && channels.eq_ignore_ascii_case("channels")
                && digits(chan_id)
                && messages.eq_ignore_ascii_case("messages") =>
        {
            true
        }
        _ => false,
    }
}

/// Explicit closed list of REST routes eligible for `Green` for `caller == "agy"` (#377).
///
/// Any future global Orange route added to [`is_allowlisted_orange_action`] outside this
/// predicate will remain `RiskLevel::Orange` even for `agy`.
fn is_agy_daily_rest_action(method_upper: &str, segs: &[&str]) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let non_empty = |s: &str| !s.is_empty();

    match (method_upper, segs) {
        // GitHub: submit pull request review.
        ("POST", [r, o, repo, pulls, num, reviews])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num)
                && reviews.eq_ignore_ascii_case("reviews") =>
        {
            true
        }
        // GitHub: request pull request reviewers.
        ("POST", [r, o, repo, pulls, num, reviewers])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && digits(num)
                && reviewers.eq_ignore_ascii_case("requested_reviewers") =>
        {
            true
        }
        // GitHub: edit pull request review comment.
        ("PATCH", [r, o, repo, pulls, comments, id])
            if r.eq_ignore_ascii_case("repos")
                && non_empty(o)
                && non_empty(repo)
                && pulls.eq_ignore_ascii_case("pulls")
                && comments.eq_ignore_ascii_case("comments")
                && digits(id) =>
        {
            true
        }
        _ => false,
    }
}

/// Returns `true` only for explicitly allowlisted moderate-risk (Orange) REST actions.
///
/// Anything outside this positive list and [`is_allowlisted_green_action`] falls back to
/// [`RiskLevel::Red`] (manual hold) and can never be auto-approved under any `max_tier`.
/// Reuses [`is_agy_daily_rest_action`] so any future global Orange addition does NOT
/// silently widen `agy`'s closed Green predicate.
fn is_allowlisted_orange_action(method_upper: &str, segs: &[&str]) -> bool {
    is_agy_daily_rest_action(method_upper, segs)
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

/// Extract deterministic scan category names only (NEVER matched values or payload bytes).
pub fn extract_scan_categories(method: &str, path: &str, body: Option<&[u8]>) -> Vec<String> {
    let mut categories = Vec::new();
    if is_merge_action(method, path, body) {
        categories.push("merge_action".to_string());
    }
    if is_repo_admin_action(method, path, body) {
        categories.push("repo_admin_action".to_string());
    }
    if method.trim().eq_ignore_ascii_case("DELETE") {
        categories.push("delete_action".to_string());
    }
    categories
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
        final_tier: risk_level_str(input.final_tier),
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
        final_tier: risk_level_str(final_tier),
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
    let initial_final_risk = classify_autopilot_risk_for_caller(
        &params.identity,
        &params.method,
        &params.path,
        Some(&params.body),
    );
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
    let live_final_risk = classify_autopilot_risk_for_caller(
        &params.identity,
        &params.method,
        &params.path,
        Some(&params.body),
    );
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
            let risk = classify_autopilot_risk_for_caller(
                id,
                &held_req.method,
                &held_req.path,
                Some(&held_req.body),
            );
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
    let final_risk = classify_autopilot_risk_for_caller(
        &params.identity,
        &params.method,
        &params.path,
        Some(&params.body),
    );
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

        // Orange (RiskLevel::Orange): explicit positive-list moderate-risk actions only.
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/pulls/42/reviews", Some(br#"{}"#)),
            RiskLevel::Orange
        );

        // Red (RiskLevel::Red): merge, repo settings, delete, ambiguous encoding, malformed GraphQL.
        assert_eq!(
            classify_autopilot_risk("PUT", "/repos/org/repo/pulls/1/merge", Some(br#"{}"#)),
            RiskLevel::Red
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/repos/org/repo/merges", Some(br#"{}"#)),
            RiskLevel::Red
        );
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
    fn classify_autopilot_risk_positive_list_orange_and_unclassified_holds() {
        // Issue and PR create/edit REST actions are Green.
        for (method, path) in [
            ("POST", "/repos/org/repo/issues"),
            ("PATCH", "/repos/org/repo/issues/12"),
            ("POST", "/repos/org/repo/pulls"),
            ("PATCH", "/repos/org/repo/pulls/42"),
        ] {
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::None,
                "expected Green for {method} {path}"
            );
        }

        // Explicit Orange positive list.
        for (method, path) in [
            ("POST", "/repos/org/repo/pulls/42/reviews"),
            ("POST", "/repos/org/repo/pulls/42/requested_reviewers"),
            ("PATCH", "/repos/org/repo/pulls/comments/99"),
        ] {
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::Orange,
                "expected Orange for {method} {path}"
            );
        }

        // Unclassified REST shapes MUST fail closed to Red and never auto-approve under ANY max_tier.
        for (method, path) in [
            (
                "POST",
                "/repos/org/repo/actions/workflows/deploy/dispatches",
            ),
            ("PUT", "/repos/org/repo/branches/main/protection"),
            ("POST", "/repos/org/repo/hooks"),
            ("POST", "/orgs/org/repos"),
            ("POST", "/repos/org/repo/releases"),
            ("PATCH", "/unknown/future/endpoint"),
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
                            "unclassified {method} {path} must hold under max_tier={max_tier:?} green={grant_green} orange={grant_orange}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn classify_autopilot_risk_graphql_mutation_aware() {
        let gql = |q: &str| serde_json::to_vec(&serde_json::json!({ "query": q })).unwrap();

        // Green-shaped mutations.
        for query in [
            r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
            r#"mutation { updateIssueComment(input:{id:"id",body:"edit"}) { clientMutationId } }"#,
            r#"mutation { addLabelsToLabelable(input:{labelableId:"id",labelIds:[]}) { clientMutationId } }"#,
            r#"mutation { addReaction(input:{subjectId:"id",content:THUMBS_UP}) { clientMutationId } }"#,
            r#"mutation { addPullRequestReviewComment(input:{body:"ok"}) { clientMutationId } }"#,
        ] {
            let body = gql(query);
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::None,
                "expected Green for {query}"
            );
        }

        // Orange-shaped mutations.
        for query in [
            r#"mutation { createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
            r#"mutation { updateIssue(input:{id:"i",title:"t"}) { clientMutationId } }"#,
            r#"mutation { createPullRequest(input:{repositoryId:"r",baseRefName:"main",headRefName:"f",title:"t"}) { clientMutationId } }"#,
            r#"mutation { updatePullRequest(input:{pullRequestId:"p",title:"t"}) { clientMutationId } }"#,
            r#"mutation { addPullRequestReview(input:{pullRequestId:"p"}) { clientMutationId } }"#,
            r#"mutation { requestReviews(input:{pullRequestId:"p"}) { clientMutationId } }"#,
            r#"mutation { updatePullRequestReviewComment(input:{pullRequestReviewCommentId:"c",body:"b"}) { clientMutationId } }"#,
        ] {
            let body = gql(query);
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::Orange,
                "expected Orange for {query}"
            );
        }

        // Hold/unclassified mutations, aliases, fragments, batched mutations, queries, and errors.
        for body in [
            gql(r#"mutation { deleteRepository(input:{id:"r"}) { clientMutationId } }"#),
            gql(r#"mutation { updateBranchProtectionRule(input:{branchProtectionRuleId:"b"}) { clientMutationId } }"#),
            gql(r#"mutation { unknownFutureMutation(input:{}) { clientMutationId } }"#),
            gql(r#"mutation { safeAlias: deleteRepository(input:{id:"r"}) { clientMutationId } }"#),
            gql(r#"mutation { safeAlias: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#),
            gql(r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } unknownFutureMutation(input:{}) { clientMutationId } }"#),
            gql(r#"mutation { ...Frag } fragment Frag on Mutation { unknownFutureMutation(input:{}) { clientMutationId } }"#),
            gql(r#"query { viewer { login } }"#),
            gql(r#"subscription { dummy }"#),
            br#"{"query":"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }","query":"mutation { deleteRepository(input:{id:"r"}) { clientMutationId } }"}"#.to_vec(),
        ] {
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::Red,
                "expected Red for {}",
                String::from_utf8_lossy(&body)
            );
        }

        // Batched Green + Orange escalates to Orange.
        let green_and_orange = gql(
            r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#,
        );
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(&green_and_orange)),
            RiskLevel::Orange
        );

        // Multi-operation document disambiguated by operationName.
        let multi_doc = serde_json::json!({
            "query": r#"
                mutation SafeComment { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }
                mutation RiskyDelete { deleteRepository(input:{id:"r"}) { clientMutationId } }
            "#,
            "operationName": "SafeComment"
        });
        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/graphql",
                Some(&serde_json::to_vec(&multi_doc).unwrap())
            ),
            RiskLevel::None
        );
        let multi_doc_risky = serde_json::json!({
            "query": multi_doc["query"],
            "operationName": "RiskyDelete"
        });
        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/graphql",
                Some(&serde_json::to_vec(&multi_doc_risky).unwrap())
            ),
            RiskLevel::Red
        );
        let multi_doc_missing_op = serde_json::json!({
            "query": multi_doc["query"],
        });
        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/graphql",
                Some(&serde_json::to_vec(&multi_doc_missing_op).unwrap())
            ),
            RiskLevel::Red
        );

        // Missing body fails closed to Red.
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", None),
            RiskLevel::Red
        );

        // Aliased mutations classify by real schema field name (alias ignored).
        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/graphql",
                Some(&gql(
                    r#"mutation { x: addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#
                )),
            ),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk(
                "POST",
                "/graphql",
                Some(&gql(
                    r#"mutation { x: createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } }"#
                )),
            ),
            RiskLevel::Orange
        );

        // Adversarial table: duplicate fragment names, non-string/non-null operationName,
        // batched Orange+unknown and any+mergePullRequest, and nested duplicate JSON keys.
        for (label, body) in [
            (
                "duplicate fragment names (both green)",
                gql(r#"mutation { ...F } fragment F on Mutation { addComment(input:{subjectId:"id",body:"a"}) { clientMutationId } } fragment F on Mutation { addComment(input:{subjectId:"id",body:"b"}) { clientMutationId } }"#),
            ),
            (
                "duplicate fragment names (green + red)",
                gql(r#"mutation { ...F } fragment F on Mutation { addComment(input:{subjectId:"id",body:"a"}) { clientMutationId } } fragment F on Mutation { mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#),
            ),
            (
                "operationName is number",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
                    "operationName": 123
                }))
                .unwrap(),
            ),
            (
                "operationName is boolean",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
                    "operationName": true
                }))
                .unwrap(),
            ),
            (
                "operationName is object",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
                    "operationName": { "name": "Op" }
                }))
                .unwrap(),
            ),
            (
                "operationName is array",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
                    "operationName": ["Op"]
                }))
                .unwrap(),
            ),
            (
                "batched Orange + unknown",
                gql(r#"mutation { createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } unknownFutureMutation(input:{}) { clientMutationId } }"#),
            ),
            (
                "batched Green + mergePullRequest",
                gql(r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#),
            ),
            (
                "batched Orange + mergePullRequest",
                gql(r#"mutation { createIssue(input:{repositoryId:"r",title:"t"}) { clientMutationId } mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#),
            ),
            (
                "batched Green + aliased mergePullRequest",
                gql(r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } safeAlias: mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#),
            ),
            (
                "nested duplicate JSON key in variables",
                br#"{"query":"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }","variables":{"a":1,"a":2}}"#.to_vec(),
            ),
            (
                "deeply nested duplicate JSON key",
                br#"{"query":"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }","variables":{"input":{"x":1,"x":2}}}"#.to_vec(),
            ),
            (
                "malformed JSON",
                b"{not json".to_vec(),
            ),
            (
                "empty body bytes",
                b"".to_vec(),
            ),
            (
                "non-object JSON root",
                b"[]".to_vec(),
            ),
            (
                "mismatched operationName (single op)",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation Actual { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
                    "operationName": "Other"
                }))
                .unwrap(),
            ),
            (
                "mismatched operationName (multi op)",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation A { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } } mutation B { addReaction(input:{subjectId:"id",content:THUMBS_UP}) { clientMutationId } }"#,
                    "operationName": "Missing"
                }))
                .unwrap(),
            ),
            (
                "duplicate operation names",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation Dup { addComment(input:{subjectId:"id",body:"a"}) { clientMutationId } } mutation Dup { addComment(input:{subjectId:"id",body:"b"}) { clientMutationId } }"#,
                    "operationName": "Dup"
                }))
                .unwrap(),
            ),
            (
                "duplicate operation names (Green first, mergePullRequest second)",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation Dup { addComment(input:{subjectId:"id",body:"a"}) { clientMutationId } } mutation Dup { mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } }"#,
                    "operationName": "Dup"
                }))
                .unwrap(),
            ),
            (
                "duplicate operation names (mergePullRequest first, Green second)",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation Dup { mergePullRequest(input:{pullRequestId:"p"}) { clientMutationId } } mutation Dup { addComment(input:{subjectId:"id",body:"a"}) { clientMutationId } }"#,
                    "operationName": "Dup"
                }))
                .unwrap(),
            ),
            (
                "missing fragment definition",
                gql(r#"mutation { ...MissingFrag }"#),
            ),
            (
                "cyclic fragment (self)",
                gql(r#"mutation { ...SelfFrag } fragment SelfFrag on Mutation { ...SelfFrag }"#),
            ),
            (
                "cyclic fragment (mutual)",
                gql(r#"mutation { ...A } fragment A on Mutation { ...B } fragment B on Mutation { ...A }"#),
            ),
            (
                "empty mutation selection set",
                gql(r#"mutation {}"#),
            ),
        ] {
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(&body)),
                RiskLevel::Red,
                "expected Red for adversarial case: {label}"
            );
        }

        // Null operationName on a single Green mutation remains valid (Green).
        let null_op = serde_json::to_vec(&serde_json::json!({
            "query": r#"mutation { addComment(input:{subjectId:"id",body:"hi"}) { clientMutationId } }"#,
            "operationName": null
        }))
        .unwrap();
        assert_eq!(
            classify_autopilot_risk("POST", "/graphql", Some(&null_op)),
            RiskLevel::None
        );
    }

    #[tokio::test]
    async fn contract_unclassified_shape_never_auto_approved_under_any_max_tier() {
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(&policy_toml("green", r#"["green"]"#), buf.clone());
        let cases: Vec<(&str, &str, Vec<u8>)> = vec![
            (
                "POST",
                "/repos/org/repo/actions/workflows/deploy/dispatches",
                br#"{}"#.to_vec(),
            ),
            (
                "POST",
                "/graphql",
                serde_json::to_vec(&serde_json::json!({
                    "query": r#"mutation { unknownFutureMutation(input:{}) { clientMutationId } }"#
                }))
                .unwrap(),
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
            assert_eq!(rec["final_tier"], "none");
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
        let mut held = hold_one(&app.hold, "POST", "/repos/org/repo/merges", br#"{}"#);
        let out = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: held.id.clone(),
                identity: "agent-a".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/merges".into(),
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
    fn per_caller_tier_policy_agy_daily_actions_green_others_orange() {
        let rest_daily_orange_globally = [
            ("POST", "/repos/org/repo/issues"),
            ("PATCH", "/repos/org/repo/issues/42"),
            ("POST", "/repos/org/repo/pulls"),
            ("PATCH", "/repos/org/repo/pulls/7"),
            ("POST", "/repos/org/repo/pulls/7/reviews"),
            ("POST", "/repos/org/repo/pulls/7/requested_reviewers"),
            ("PATCH", "/repos/org/repo/pulls/comments/99"),
        ];
        let rest_global_green = [
            ("POST", "/repos/org/repo/issues/42/comments"),
            ("POST", "/repos/org/repo/pulls/7/comments"),
            ("PATCH", "/repos/org/repo/issues/comments/123"),
            ("POST", "/repos/org/repo/issues/42/labels"),
            ("POST", "/repos/org/repo/issues/42/reactions"),
            ("POST", "/repos/org/repo/issues/comments/123/reactions"),
        ];
        let non_agy_callers = ["muse", "agent-a", "AGY", "agy-other", "agy2", ""];

        // Global Green actions remain Green for everyone.
        for (method, path) in rest_global_green {
            assert_eq!(
                classify_autopilot_risk_for_caller(
                    AGY_CALLER_IDENTITY,
                    method,
                    path,
                    Some(br#"{}"#)
                ),
                RiskLevel::None,
                "agy global green: {method} {path}"
            );
            for caller in non_agy_callers {
                assert_eq!(
                    classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#)),
                    RiskLevel::None,
                    "caller={caller:?} global green: {method} {path}"
                );
            }
        }

        // Daily issue/PR/review actions: Green ONLY for exact caller "agy", Orange for all others.
        for (method, path) in rest_daily_orange_globally {
            assert_eq!(
                classify_autopilot_risk(method, path, Some(br#"{}"#)),
                RiskLevel::Orange,
                "global classifier must stay Orange: {method} {path}"
            );
            let agy_risk = classify_autopilot_risk_for_caller(
                AGY_CALLER_IDENTITY,
                method,
                path,
                Some(br#"{}"#),
            );
            assert_eq!(
                agy_risk,
                RiskLevel::None,
                "agy must classify daily action as Green: {method} {path}"
            );
            assert_eq!(
                evaluate_autopilot(agy_risk, AutopilotMaxTier::Green, true, false),
                AutopilotOutcome::AutoApprove,
                "agy with green grant must auto-approve: {method} {path}"
            );
            // Fail-closed: without grant or with Off, even agy holds manually.
            assert_eq!(
                evaluate_autopilot(agy_risk, AutopilotMaxTier::Off, true, false),
                AutopilotOutcome::ManualHold
            );
            assert_eq!(
                evaluate_autopilot(agy_risk, AutopilotMaxTier::Green, false, false),
                AutopilotOutcome::ManualHold
            );

            for caller in non_agy_callers {
                let other_risk =
                    classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#));
                assert_eq!(
                    other_risk,
                    RiskLevel::Orange,
                    "caller={caller:?} must keep Orange: {method} {path}"
                );
                assert_eq!(
                    evaluate_autopilot(other_risk, AutopilotMaxTier::Green, true, false),
                    AutopilotOutcome::ManualHold,
                    "caller={caller:?} must NOT auto-approve under green: {method} {path}"
                );
            }
        }

        // GraphQL daily mutations: Green for agy, Orange for other callers.
        let gql_daily_orange = [
            "createIssue",
            "updateIssue",
            "createPullRequest",
            "updatePullRequest",
            "addPullRequestReview",
            "requestReviews",
            "updatePullRequestReviewComment",
        ];
        for field in gql_daily_orange {
            let body = format!(
                r#"{{"query":"mutation {{ {field}(input: {{}}) {{ clientMutationId }} }}"}}"#
            );
            assert_eq!(
                classify_autopilot_risk("POST", "/graphql", Some(body.as_bytes())),
                RiskLevel::Orange,
                "global GraphQL {field} must stay Orange"
            );
            assert_eq!(
                classify_autopilot_risk_for_caller(
                    AGY_CALLER_IDENTITY,
                    "POST",
                    "/graphql",
                    Some(body.as_bytes())
                ),
                RiskLevel::None,
                "agy GraphQL {field} must be Green"
            );
            for caller in non_agy_callers {
                assert_eq!(
                    classify_autopilot_risk_for_caller(
                        caller,
                        "POST",
                        "/graphql",
                        Some(body.as_bytes())
                    ),
                    RiskLevel::Orange,
                    "caller={caller:?} GraphQL {field} must stay Orange"
                );
            }
        }
    }

    #[test]
    fn per_caller_tier_policy_repo_admin_and_merge_always_red() {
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
        let merge_rest_cases = [
            ("PUT", "/repos/org/repo/pulls/7/merge"),
            ("POST", "/repos/org/repo/merges"),
        ];
        let other_red_cases = [
            ("DELETE", "/repos/org/repo"),
            ("DELETE", "/repos/org/repo/issues/1"),
            ("DELETE", "/repos/org/repo/git/refs/heads/main"),
            ("POST", "/repos/org/repo/unknown/endpoint"),
            ("POST", "/repos/org/repo/issues/1/%2e%2e/merges"),
        ];

        for (method, path) in admin_rest_cases {
            assert!(
                is_repo_admin_action(method, path, Some(br#"{}"#)),
                "expected repo admin detection: {method} {path}"
            );
            let cats = extract_scan_categories(method, path, Some(br#"{}"#));
            assert!(
                cats.contains(&"repo_admin_action".to_string()),
                "expected repo_admin_action scan category: {method} {path} -> {cats:?}"
            );
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                let risk = classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#));
                assert_eq!(
                    risk,
                    RiskLevel::Red,
                    "repo admin must be Red for caller={caller}: {method} {path}"
                );
                for max_tier in [
                    AutopilotMaxTier::Off,
                    AutopilotMaxTier::Green,
                    AutopilotMaxTier::Orange,
                ] {
                    for g in [false, true] {
                        for o in [false, true] {
                            assert_eq!(
                                evaluate_autopilot(risk, max_tier, g, o),
                                AutopilotOutcome::ManualHold,
                                "repo admin must NEVER auto-approve: {method} {path}"
                            );
                        }
                    }
                }
            }
        }

        for (method, path) in merge_rest_cases {
            let cats = extract_scan_categories(method, path, Some(br#"{}"#));
            assert!(
                cats.contains(&"merge_action".to_string()),
                "expected merge_action scan category: {method} {path} -> {cats:?}"
            );
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                let risk = classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#));
                assert_eq!(
                    risk,
                    RiskLevel::Red,
                    "merge must stay Red for caller={caller}: {method} {path}"
                );
                assert_eq!(
                    evaluate_autopilot(risk, AutopilotMaxTier::Orange, true, true),
                    AutopilotOutcome::ManualHold
                );
            }
        }

        for (method, path) in other_red_cases {
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#)),
                    RiskLevel::Red,
                    "must fail closed to Red for caller={caller}: {method} {path}"
                );
            }
        }

        // GraphQL admin mutations and mergePullRequest stay Red for every caller.
        let gql_admin = [
            "updateRepository",
            "deleteRepository",
            "archiveRepository",
            "unarchiveRepository",
            "transferRepository",
            "createBranchProtectionRule",
            "updateBranchProtectionRule",
            "deleteBranchProtectionRule",
            "createRepositoryRuleset",
            "updateRepositoryRuleset",
            "deleteRepositoryRuleset",
        ];
        for field in gql_admin {
            let body = format!(
                r#"{{"query":"mutation {{ {field}(input: {{}}) {{ clientMutationId }} }}"}}"#
            );
            assert!(
                is_repo_admin_action("POST", "/graphql", Some(body.as_bytes())),
                "expected GraphQL admin detection for {field}"
            );
            assert!(
                extract_scan_categories("POST", "/graphql", Some(body.as_bytes()))
                    .contains(&"repo_admin_action".to_string())
            );
            for caller in [AGY_CALLER_IDENTITY, "muse"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(
                        caller,
                        "POST",
                        "/graphql",
                        Some(body.as_bytes())
                    ),
                    RiskLevel::Red,
                    "GraphQL admin {field} must stay Red for {caller}"
                );
            }
        }

        // Batched GraphQL: daily (Green for agy) + admin or merge -> ALWAYS Red.
        let batched_merge = br#"{"query":"mutation { createIssue(input:{}) { id } mergePullRequest(input:{}) { id } }"}"#;
        let batched_admin = br#"{"query":"mutation { addComment(input:{}) { id } updateRepository(input:{}) { id } }"}"#;
        for body in [&batched_merge[..], &batched_admin[..]] {
            for caller in [AGY_CALLER_IDENTITY, "muse"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(caller, "POST", "/graphql", Some(body)),
                    RiskLevel::Red,
                    "batched mutation with Red field must fail closed for {caller}"
                );
            }
        }

        // Duplicate JSON keys / malformed GraphQL -> Red for agy too.
        let dup_keys = br#"{"query":"mutation { addComment(input:{}) { id } }","query":"mutation { mergePullRequest(input:{}) { id } }"}"#;
        assert_eq!(
            classify_autopilot_risk_for_caller(
                AGY_CALLER_IDENTITY,
                "POST",
                "/graphql",
                Some(dup_keys)
            ),
            RiskLevel::Red
        );
    }

    #[tokio::test]
    async fn run_auto_approve_window_enforces_caller_scoping() {
        let policy = r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agy"
caller_key_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
[[identity]]
name = "muse"
caller_key_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST", "PATCH", "PUT", "DELETE"]
decision = "hold"
path_patterns = ["/repos/*/*/issues", "/repos/*/*/pulls/*/merge", "/repos/*/*"]
autopilot_tiers = ["green"]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST", "PATCH", "PUT", "DELETE"]
decision = "hold"
path_patterns = ["/repos/*/*/issues", "/repos/*/*/pulls/*/merge", "/repos/*/*"]
autopilot_tiers = ["green"]
[autopilot]
max_tier = "green"
pending_window_secs = 10
"#;
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(policy, buf.clone());

        // 1. agy creating an issue: auto-approved under green.
        let mut agy_issue = hold_one_for(
            &app.hold,
            "agy",
            "POST",
            "/repos/org/repo/issues",
            br#"{"title":"hi"}"#,
        );
        let t_agy = tokio::spawn({
            let app = Arc::clone(&app);
            let id = agy_issue.id.clone();
            async move {
                run_auto_approve_window(
                    &app,
                    AutoApproveWindowParams {
                        held_id: id,
                        identity: "agy".into(),
                        route: "github".into(),
                        method: "POST".into(),
                        path: "/repos/org/repo/issues".into(),
                        body: br#"{"title":"hi"}"#.to_vec(),
                        initial_generation: 1,
                        initial_max_tier: AutopilotMaxTier::Green,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:agy".into(),
                            allows_green: true,
                            allows_orange: false,
                        }),
                        pending_window: Duration::ZERO,
                    },
                )
                .await
            }
        });
        let dec = tokio::time::timeout(Duration::from_secs(2), &mut agy_issue.decision)
            .await
            .unwrap()
            .unwrap();
        match dec {
            Decision::Approved { confirm, .. } => confirm.send(Confirm::Started),
            other => panic!("expected Approved for agy daily issue create, got {other:?}"),
        }
        assert_eq!(
            t_agy.await.unwrap(),
            AutoApproveWindowOutcome::Approved(ApproveResult::Success)
        );
        let audit_text = buf.contents();
        assert!(
            audit_text.contains(r#""classifier_version":"per_caller_v1""#),
            "expected bumped classifier_version in audit record, got: {audit_text}"
        );

        // 2. muse creating an issue: NOT auto-approved under green (stays Orange -> ManualHold).
        let muse_issue = hold_one_for(
            &app.hold,
            "muse",
            "POST",
            "/repos/org/repo/issues",
            br#"{"title":"hi"}"#,
        );
        let outcome = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: muse_issue.id.clone(),
                identity: "muse".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/issues".into(),
                body: br#"{"title":"hi"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:muse".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        )
        .await;
        assert_eq!(outcome, AutoApproveWindowOutcome::NotEligible);

        // 3. agy merging a PR: Red -> NotEligible (manual hold).
        let agy_merge = hold_one_for(
            &app.hold,
            "agy",
            "PUT",
            "/repos/org/repo/pulls/7/merge",
            br#"{}"#,
        );
        let outcome = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: agy_merge.id.clone(),
                identity: "agy".into(),
                route: "github".into(),
                method: "PUT".into(),
                path: "/repos/org/repo/pulls/7/merge".into(),
                body: br#"{}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:agy".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        )
        .await;
        assert_eq!(outcome, AutoApproveWindowOutcome::NotEligible);

        // 4. agy patching repo settings: Red -> NotEligible (manual hold).
        let agy_admin = hold_one_for(
            &app.hold,
            "agy",
            "PATCH",
            "/repos/org/repo",
            br#"{"private":false}"#,
        );
        let outcome = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: agy_admin.id.clone(),
                identity: "agy".into(),
                route: "github".into(),
                method: "PATCH".into(),
                path: "/repos/org/repo".into(),
                body: br#"{"private":false}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:agy".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        )
        .await;
        assert_eq!(outcome, AutoApproveWindowOutcome::NotEligible);
    }

    #[test]
    fn agy_green_explicit_predicate_does_not_downgrade_non_daily_orange() {
        // Explicit closed predicate: an Orange action OUTSIDE the daily predicate stays Orange for agy.
        assert_eq!(
            apply_caller_policy_to_risk(Some(AGY_CALLER_IDENTITY), RiskLevel::Orange, false),
            RiskLevel::Orange,
            "Orange action outside agy daily predicate must stay Orange"
        );
        assert_eq!(
            apply_caller_policy_to_risk(Some(AGY_CALLER_IDENTITY), RiskLevel::Orange, true),
            RiskLevel::None,
            "Orange action inside agy daily predicate downgrades to Green for agy"
        );
        assert_eq!(
            apply_caller_policy_to_risk(Some("muse"), RiskLevel::Orange, true),
            RiskLevel::Orange,
            "Non-agy caller must stay Orange even inside daily predicate"
        );
        assert_eq!(
            apply_caller_policy_to_risk(None, RiskLevel::Orange, true),
            RiskLevel::Orange,
            "Global classifier (no caller) must stay Orange"
        );
        assert_eq!(
            apply_caller_policy_to_risk(Some(AGY_CALLER_IDENTITY), RiskLevel::Red, true),
            RiskLevel::Red,
            "Red invariant must never downgrade even if predicate were true"
        );
    }

    #[test]
    fn per_caller_graphql_batch_semantics_pinned() {
        // Green + daily Orange: Green for agy, Orange for non-agy.
        let green_and_daily = br#"{"query":"mutation { a: addComment(input: {}) { clientMutationId } b: createIssue(input: {}) { clientMutationId } }"}"#;
        assert_eq!(
            classify_autopilot_risk_for_caller(
                AGY_CALLER_IDENTITY,
                "POST",
                "/graphql",
                Some(green_and_daily)
            ),
            RiskLevel::None
        );
        assert_eq!(
            classify_autopilot_risk_for_caller("muse", "POST", "/graphql", Some(green_and_daily)),
            RiskLevel::Orange
        );

        // Daily Orange + admin/merge/unknown: Red for every caller (batch-with-Red fails closed).
        let red_batches: &[&[u8]] = &[
            br#"{"query":"mutation { a: createIssue(input: {}) { clientMutationId } b: updateRepository(input: {}) { clientMutationId } }"}"#,
            br#"{"query":"mutation { a: createIssue(input: {}) { clientMutationId } b: mergePullRequest(input: {}) { clientMutationId } }"}"#,
            br#"{"query":"mutation { a: createIssue(input: {}) { clientMutationId } b: someUnknownMutation(input: {}) { clientMutationId } }"}"#,
        ];
        for body in red_batches {
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(caller, "POST", "/graphql", Some(body)),
                    RiskLevel::Red,
                    "batch containing Red must stay Red for caller={caller}"
                );
            }
        }
    }

    #[test]
    fn per_caller_repo_admin_unlisted_surfaces_fail_closed_red() {
        // Unlisted admin/settings REST surfaces are not enumerated in `is_repo_admin_action`
        // (which handles explicit escalation + tagging), but MUST fail closed to Red for all callers.
        let unlisted_rest = [
            ("PUT", "/repos/org/repo/automated-security-fixes"),
            ("PUT", "/repos/org/repo/vulnerability-alerts"),
            ("POST", "/repos/org/repo/topics"),
            ("PUT", "/repos/org/repo/interaction-limits"),
            ("PUT", "/repos/org/repo/private-vulnerability-reporting"),
            ("DELETE", "/repos/org/repo/branches/main/rename"),
        ];
        for (method, path) in unlisted_rest {
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(caller, method, path, Some(br#"{}"#)),
                    RiskLevel::Red,
                    "unlisted admin REST surface must fail closed to Red for {caller}: {method} {path}"
                );
            }
        }

        // Unlisted admin/settings GraphQL mutations MUST fail closed to Red for all callers.
        let unlisted_gql = [
            "enablePullRequestAutoMerge",
            "disablePullRequestAutoMerge",
            "updateRepositoryWebCommitSignoffSetting",
            "addDeployKey",
            "removeDeployKey",
        ];
        for field in unlisted_gql {
            let body = format!(
                r#"{{"query":"mutation {{ {field}(input: {{}}) {{ clientMutationId }} }}"}}"#
            );
            for caller in [AGY_CALLER_IDENTITY, "muse", "agent-a"] {
                assert_eq!(
                    classify_autopilot_risk_for_caller(
                        caller,
                        "POST",
                        "/graphql",
                        Some(body.as_bytes())
                    ),
                    RiskLevel::Red,
                    "unlisted admin GraphQL mutation must fail closed to Red for {caller}: {field}"
                );
            }
        }
    }

    #[tokio::test]
    async fn spawn_auto_approve_if_eligible_enforces_caller_scoping() {
        let policy = r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agy"
caller_key_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
[[identity]]
name = "muse"
caller_key_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST", "PATCH", "PUT"]
decision = "hold"
path_patterns = ["/repos/*/*/issues", "/repos/*/*/pulls/*/merge", "/repos/*/*"]
autopilot_tiers = ["green"]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST", "PATCH", "PUT"]
decision = "hold"
path_patterns = ["/repos/*/*/issues", "/repos/*/*/pulls/*/merge", "/repos/*/*"]
autopilot_tiers = ["green"]
[autopilot]
max_tier = "green"
pending_window_secs = 10
"#;
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(policy, buf);

        // Eligible: agy daily issue create spawns task.
        let mut agy_issue = hold_one_for(
            &app.hold,
            "agy",
            "POST",
            "/repos/org/repo/issues",
            br#"{"title":"hi"}"#,
        );
        let handle = spawn_auto_approve_if_eligible(
            &app,
            AutoApproveWindowParams {
                held_id: agy_issue.id.clone(),
                identity: "agy".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/issues".into(),
                body: br#"{"title":"hi"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:agy".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        );
        assert!(handle.is_some(), "agy daily action must spawn auto-approve");
        let dec = tokio::time::timeout(Duration::from_secs(2), &mut agy_issue.decision)
            .await
            .unwrap()
            .unwrap();
        match dec {
            Decision::Approved { confirm, .. } => confirm.send(Confirm::Started),
            other => panic!("expected Approved for agy daily issue create, got {other:?}"),
        }
        assert_eq!(
            handle.unwrap().await.unwrap(),
            AutoApproveWindowOutcome::Approved(ApproveResult::Success)
        );

        // Ineligible: muse daily issue create must NOT spawn.
        let muse_issue = hold_one_for(
            &app.hold,
            "muse",
            "POST",
            "/repos/org/repo/issues",
            br#"{"title":"hi"}"#,
        );
        assert!(spawn_auto_approve_if_eligible(
            &app,
            AutoApproveWindowParams {
                held_id: muse_issue.id.clone(),
                identity: "muse".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/issues".into(),
                body: br#"{"title":"hi"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:muse".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::ZERO,
            },
        )
        .is_none());

        // Ineligible: agy repo-admin and merge must NOT spawn.
        for (method, path) in [
            ("PATCH", "/repos/org/repo"),
            ("PUT", "/repos/org/repo/pulls/7/merge"),
        ] {
            let held = hold_one_for(&app.hold, "agy", method, path, br#"{}"#);
            assert!(
                spawn_auto_approve_if_eligible(
                    &app,
                    AutoApproveWindowParams {
                        held_id: held.id.clone(),
                        identity: "agy".into(),
                        route: "github".into(),
                        method: method.into(),
                        path: path.into(),
                        body: br#"{}"#.to_vec(),
                        initial_generation: 1,
                        initial_max_tier: AutopilotMaxTier::Green,
                        initial_grant: Some(MatchedHoldGrant {
                            grant_id: "grant:agy".into(),
                            allows_green: true,
                            allows_orange: false,
                        }),
                        pending_window: Duration::ZERO,
                    },
                )
                .is_none(),
                "{method} {path} must never spawn auto-approve even for agy"
            );
        }
    }

    #[tokio::test]
    async fn in_window_recheck_enforces_held_entry_caller_scoping() {
        let policy = r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agy"
caller_key_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
[[identity]]
name = "muse"
caller_key_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
autopilot_tiers = ["green"]
[[grant]]
identity = "muse"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
autopilot_tiers = ["green"]
[autopilot]
max_tier = "green"
pending_window_secs = 10
"#;
        let buf = SharedBuf::default();
        let (app, _path, _dir) = make_test_app(policy, buf.clone());

        // Hold the entry under authenticated identity "muse", but pass params.identity = "agy"
        // so the initial & pre-approve checks pass and ONLY the in-lock re-check (which reads
        // the held entry's authenticated identity `id`) catches the caller mismatch.
        let muse_issue = hold_one_for(
            &app.hold,
            "muse",
            "POST",
            "/repos/org/repo/issues",
            br#"{"title":"hi"}"#,
        );
        let outcome = run_auto_approve_window(
            &app,
            AutoApproveWindowParams {
                held_id: muse_issue.id.clone(),
                identity: "agy".into(),
                route: "github".into(),
                method: "POST".into(),
                path: "/repos/org/repo/issues".into(),
                body: br#"{"title":"hi"}"#.to_vec(),
                initial_generation: 1,
                initial_max_tier: AutopilotMaxTier::Green,
                initial_grant: Some(MatchedHoldGrant {
                    grant_id: "grant:agy".into(),
                    allows_green: true,
                    allows_orange: false,
                }),
                pending_window: Duration::from_millis(10),
            },
        )
        .await;
        assert_eq!(
            outcome,
            AutoApproveWindowOutcome::CancelledByPolicy,
            "in-lock re-check must classify using held entry identity (muse -> Orange) and refuse"
        );
        let audit = buf.contents();
        assert!(
            audit.contains(r#""cancel_reason":"in_lock_recheck_cancelled""#),
            "expected in_lock_recheck_cancelled audit line, got: {audit}"
        );
        assert!(
            audit.contains(r#""classifier_version":"per_caller_v1""#),
            "expected bumped classifier_version in cancelled audit line, got: {audit}"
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
                method: "POST".to_string(),
                path: "/repos/o/r/issues".to_string(),
                body: br#"{"title":"hi"}"#.to_vec(),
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
}
