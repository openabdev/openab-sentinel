//! Audit record. One JSON line per request, written to stdout by ap-proxy.
//!
//! The record has no field that can carry a caller key, a surrogate, a credential or a query
//! string. The path is route-relative, and any query or fragment is dropped before it is written.

use serde::Serialize;

/// Transport-layer tailnet peer identity recorded on direct-bind audit lines.
/// Never carries a caller key or credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerAudit {
    pub ip: String,
    pub port: u16,
    pub node_id: Option<String>,
    pub tags: Vec<String>,
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRec {
    /// Identity name from config.
    pub identity: String,
    /// Session id, when the surrogate resolved to a session.
    pub session: Option<String>,
    /// Session generation, when the surrogate resolved to a session.
    pub generation: Option<u64>,
    /// Route name, when the route was known.
    pub route: Option<String>,
    pub method: String,
    /// Route-relative path without query or fragment.
    pub path: String,
    /// The `X-Amz-Target` value, when the request had exactly one.
    pub aws_target: Option<String>,
    /// `allow` or `deny`.
    pub decision: &'static str,
    /// Refusal code string, when denied.
    pub code: Option<String>,
    pub status: u16,
    pub duration_ms: u64,
    /// Response body bytes already forwarded to the agent when the upstream reset mid-stream.
    /// Present only on the `upstream_reset` line, omitted everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    /// Tailnet peer identity, present only on direct-bind listener records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerAudit>,
}

/// Drop the query string and fragment from a route-relative path.
pub fn path_only(p: &str) -> String {
    p.split(['?', '#']).next().unwrap_or("").to_string()
}

impl AuditRec {
    /// Serialize as one JSON line, with a trailing newline. The path is cut to its path part
    /// again here, so no caller passes a query string through.
    pub fn to_json_line(&self) -> String {
        let mut rec = self.clone();
        rec.path = path_only(&rec.path);
        let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Transitions a held request can write (design 3.9). The record type has no free-text field.
pub const HOLD_TRANSITIONS: &[&str] = &[
    "held",
    "approved",
    "denied",
    "expired",
    "abandoned",
    "superseded",
    "dropped_on_reload",
    "forward_started",
    "completed",
    "abandoned_after_approve",
    "connect_failed",
    "audit_unavailable",
    "notify_failed",
];

/// One audit line for a transition of a held request. Every key is always present (null when it
/// has no value), so the key set is fixed. There is no field for a header value, a query, a body,
/// a key or a notification target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HoldRec {
    /// The hold entry id, which names the request across its transitions.
    pub request_id: String,
    pub identity: String,
    pub route: Option<String>,
    pub method: String,
    /// Route-relative path. Query and fragment are dropped and token segments redacted on write.
    pub path: String,
    /// Credential-blind digest of the outbound request (hex sha256).
    pub digest: Option<String>,
    /// One of [`HOLD_TRANSITIONS`].
    pub transition: &'static str,
    /// Approver identity, on decisions only.
    pub approver: Option<String>,
    pub code: Option<String>,
    pub status: Option<u16>,
    pub duration_ms: u64,
    /// Whether the request carried an `Authorization` header.
    pub auth_present: bool,
    /// `scheme://host:port` the request goes to, on the `held` record only.
    pub upstream: Option<String>,
    /// The policy generation the request was admitted under, on the `held` record only.
    pub policy_generation: Option<u64>,
    /// Tailnet peer identity, present only on direct-bind listener records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerAudit>,
}

impl HoldRec {
    /// Serialize as one JSON line with a trailing newline. The path is cut to its path part and
    /// its `webhooks`/`interactions` token segments are redacted here, so no caller has to.
    pub fn to_json_line(&self) -> String {
        let mut rec = self.clone();
        rec.path = crate::canon::redact_path(&path_only(&rec.path));
        let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Dry-run `would_hold` audit record emitted when a passthrough route with `dry_run = true`
/// evaluates a request to `Hold`. The request is forwarded without blocking, and this record
/// captures the would-be decision, classified action, and optional PR metadata.
///
/// Never carries credentials, auth headers, caller keys, or query strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WouldHoldRec {
    pub event: &'static str,
    pub dry_run: bool,
    pub would_be_decision: &'static str,
    pub identity: String,
    pub route: Option<String>,
    pub method: String,
    /// Route-relative path. Query and fragment are dropped and token segments redacted on write.
    pub path: String,
    pub action_class: String,
    pub org_repo: Option<String>,
    pub pr_number: Option<u64>,
    pub pr_title: Option<String>,
    pub pr_author: Option<String>,
    pub ci_state: Option<crate::github::CiState>,
    /// Explicit enrichment outcome: `"resolved"`, `"partial"`, `"no_credential"`, `"no_id"`,
    /// `"lookup_failed"`, `"unresolved"`, or `"not_applicable"`.
    pub enrichment_status: Option<String>,
}

impl WouldHoldRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut rec = self.clone();
        rec.path = crate::canon::redact_path(&path_only(&rec.path));
        let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Audit record emitted when Autopilot auto-approves a held request (`#273`).
///
/// Only scan category names are recorded; raw matched values, credentials, headers,
/// and query strings are never included. If writing this record fails, the request
/// MUST NOT be forwarded (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutopilotDecisionRec {
    /// Hold entry id (`held_id`) for 1-to-1 correlation with `HoldRec`.
    pub request_id: String,
    /// Always `"autopilot"`.
    pub approver: &'static str,
    /// Always `false` for Autopilot decisions (no owner-presence biometric verification).
    pub owner_presence_verified: bool,
    /// Always `"autopilot"`.
    pub decision_source: &'static str,
    /// Final post-escalation risk tier: `"green"`, `"orange"`, or `"red"`.
    pub final_tier: &'static str,
    /// Deterministic scan category names only (never matched values).
    pub scan_categories: Vec<String>,
    pub classifier_version: &'static str,
    pub policy_generation: u64,
    /// Stable policy grant identifier.
    pub grant_id: String,
    /// Present only on cancelled Autopilot outcomes (`decision_source = "autopilot_cancelled"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<&'static str>,
}

impl AutopilotDecisionRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Structured tier-decision audit record emitted by the 3-layer Override Preference
/// policy pipeline (`openabdev/openab-sentinel#460`).
///
/// Records `base_tier`, `category`, `override_tier`, `pattern_tier`, and `final_tier`
/// so operators can audit exactly why a request received its final tier. Never carries
/// raw secrets, tokens, query strings, or request bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TierDecisionRec {
    /// Always `"tier_decision"`.
    pub event: &'static str,
    /// Hold entry id (`held_id`) for 1-to-1 correlation with `HoldRec` and `AutopilotDecisionRec`.
    pub request_id: String,
    pub identity: String,
    pub route: String,
    pub method: String,
    /// Route-relative path without query or fragment, with webhook/interaction tokens redacted.
    pub path: String,
    /// Layer 1 base tier: always `"green"`.
    pub base_tier: &'static str,
    /// Canonical operation category (e.g. `"verdict_markers"`, `"merge"`, `"delete"`, `"repo_settings"`, `"other"`).
    pub category: &'static str,
    /// Layer 2 override tier (`"green"`, `"orange"`, `"red"`), or `None` when unoverridden.
    pub override_tier: Option<&'static str>,
    /// Layer 3 escalate-only pattern scan tier (`"green"`, `"orange"`, `"red"`).
    pub pattern_tier: &'static str,
    /// Final post-escalation tier: `max(base_tier, override_tier, pattern_tier)`.
    pub final_tier: &'static str,
    /// Deterministic scan category names only (never matched raw values).
    pub scan_categories: Vec<String>,
    pub classifier_version: &'static str,
    pub policy_generation: u64,
}

impl TierDecisionRec {
    /// Serialize as one JSON line with a trailing newline, stripping query/fragment and
    /// redacting webhook/interaction tokens from `path`.
    pub fn to_json_line(&self) -> String {
        let mut rec = self.clone();
        rec.path = crate::canon::redact_path(&path_only(&rec.path));
        let mut line = serde_json::to_string(&rec).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Audit record emitted when the owner switches the live Autopilot mode (`#296`).
///
/// Captures who (tailnet identity + paired device), when (`signed_at`), the transition
/// (`from_mode -> to_mode`), and the resulting `policy_generation`. Never carries secrets,
/// signatures, tokens, or request bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutopilotModeChangeRec {
    /// Always `"autopilot_mode_changed"`.
    pub event: &'static str,
    pub tailnet_identity: String,
    pub device_id: String,
    pub change_id: String,
    pub signed_at: String,
    pub from_mode: &'static str,
    pub to_mode: &'static str,
    pub policy_generation: u64,
    pub owner_presence_verified: bool,
}

impl AutopilotModeChangeRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Structured audit record emitted on every tier-override mutation or rejected downgrade attempt (`#460`).
///
/// Never carries raw secrets, tokens, signatures, or request bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TierOverrideChangeRec {
    /// `"tier_override_changed"`, `"tier_override_rejected"`, `"tier_override_replayed"`,
    /// or `"tier_override_broadcast"`.
    pub event: &'static str,
    pub tailnet_identity: String,
    pub device_id: String,
    pub change_id: String,
    pub category: String,
    pub old_tier: &'static str,
    pub new_tier: &'static str,
    /// `"upgrade"`, `"downgrade"`, or `"noop"`.
    pub direction: &'static str,
    pub biometric_verified: bool,
    /// Step-up verification method used for a downgrade (`"device_key_step_up"` or `"passkey"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_method: Option<String>,
    /// Registered dedicated step-up key ID used when `step_up_method == "device_key_step_up"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_key_id: Option<String>,
    pub broadcast_attempted_devices: usize,
    pub broadcast_sent_devices: usize,
    pub broadcast_skipped: usize,
    pub broadcast_failed: usize,
    pub broadcast_unconfigured: bool,
    pub policy_generation: u64,
    /// `"applied"`, `"rejected"`, `"replayed"`, or `"broadcast"`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub timestamp: String,
}

impl TierOverrideChangeRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Fail-closed pre-flight audit record for `POST /api/v1/vend/git` (`openabdev/openab-sentinel#476`).
///
/// Records caller, repo, permission ceiling, tier, and decision. NEVER contains any token value.
#[derive(Debug, Clone, Serialize)]
pub struct VendGitRec {
    pub event: &'static str,
    pub request_id: String,
    pub identity: String,
    pub repo: String,
    pub permissions: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub tier: &'static str,
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    pub policy_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerAudit>,
}

impl VendGitRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Post-mint outcome audit record for `POST /api/v1/vend/git` (`openabdev/openab-sentinel#476`).
///
/// Correlates with the pre-flight [`VendGitRec`] via `request_id` and records `outcome`
/// (`"minted"` | `"cache_hit"` | `"failed"`), `source` (`"mint"` | `"cache"`), actual
/// `expires_at` on success, and `error_code` on failure. NEVER contains any token value.
#[derive(Debug, Clone, Serialize)]
pub struct VendGitOutcomeRec {
    pub event: &'static str,
    pub request_id: String,
    pub identity: String,
    pub repo: String,
    pub permissions: &'static str,
    pub outcome: &'static str,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<&'static str>,
    pub policy_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerAudit>,
}

impl VendGitOutcomeRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

/// Structured audit record emitted for GitHub card title enrichment attempts and outcomes (`#498`).
///
/// Carries correlation fields (`request_id`, `route`, `org_repo`, `target`) plus live cumulative
/// enrichment counters so operators can reconstruct any single card's enrichment trajectory under
/// concurrency without raw secrets or tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnrichmentAuditRec {
    /// Always `"github_enrichment"`.
    pub event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_repo: Option<String>,
    pub target: String,
    /// `"app"`, `"pat"`, `"keyless"`, `"local"`, or `"none"`.
    pub source: &'static str,
    /// `"resolved"`, `"failed"`, `"cooldown_skipped"`, `"coalesce_timeout"`, or `"budget_exhausted"`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub status: u16,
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

impl EnrichmentAuditRec {
    /// Serialize as one JSON line with a trailing newline.
    pub fn to_json_line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AuditRec {
        AuditRec {
            identity: "pty-team-a".into(),
            session: Some("s1".into()),
            generation: Some(3),
            route: Some("kiro-krs".into()),
            method: "POST".into(),
            path: "/v1/messages?stream=1".into(),
            aws_target: Some("Svc.Op".into()),
            decision: "allow",
            code: None,
            status: 200,
            duration_ms: 12,
            bytes_sent: None,
            peer: None,
        }
    }

    #[test]
    fn json_keys_are_exactly_the_allowed_set() {
        let line = sample().to_json_line();
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "aws_target",
                "code",
                "decision",
                "duration_ms",
                "generation",
                "identity",
                "method",
                "path",
                "route",
                "session",
                "status",
            ]
        );
    }

    #[test]
    fn peer_is_omitted_unless_set_and_preserves_null_user() {
        let v: serde_json::Value =
            serde_json::from_str(sample().to_json_line().trim_end()).unwrap();
        assert!(v.get("peer").is_none());
        let mut r = sample();
        r.peer = Some(PeerAudit {
            ip: "100.64.0.42".into(),
            port: 54321,
            node_id: Some("n12345".into()),
            tags: vec!["tag:agent".into()],
            user: None,
        });
        let v: serde_json::Value = serde_json::from_str(r.to_json_line().trim_end()).unwrap();
        assert_eq!(v["peer"]["ip"], "100.64.0.42");
        assert_eq!(v["peer"]["port"], 54321);
        assert_eq!(v["peer"]["node_id"], "n12345");
        assert_eq!(v["peer"]["tags"], serde_json::json!(["tag:agent"]));
        assert!(v["peer"]["user"].is_null());
    }

    #[test]
    fn bytes_sent_is_omitted_unless_set() {
        let v: serde_json::Value =
            serde_json::from_str(sample().to_json_line().trim_end()).unwrap();
        assert!(v.get("bytes_sent").is_none());
        let mut r = sample();
        r.bytes_sent = Some(8);
        let v: serde_json::Value = serde_json::from_str(r.to_json_line().trim_end()).unwrap();
        assert_eq!(v["bytes_sent"], 8);
    }

    #[test]
    fn line_is_newline_terminated_single_line() {
        let line = sample().to_json_line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
    }

    #[test]
    fn query_string_never_reaches_the_line() {
        let line = sample().to_json_line();
        assert!(!line.contains("stream=1"));
        assert!(!line.contains('?'));
        assert!(line.contains("\"path\":\"/v1/messages\""));
    }

    #[test]
    fn fragment_is_dropped_too() {
        assert_eq!(path_only("/a/b#frag"), "/a/b");
        assert_eq!(path_only("/a?x=1#f"), "/a");
    }

    #[test]
    fn denied_record_has_code_and_null_target() {
        let mut r = sample();
        r.decision = "deny";
        r.code = Some("policy_denied".into());
        r.aws_target = None;
        let v: serde_json::Value = serde_json::from_str(r.to_json_line().trim_end()).unwrap();
        assert_eq!(v["decision"], "deny");
        assert_eq!(v["code"], "policy_denied");
        assert!(v["aws_target"].is_null());
    }

    fn hold_sample() -> HoldRec {
        HoldRec {
            request_id: "0123abcd".into(),
            identity: "muse".into(),
            route: Some("discord".into()),
            method: "POST".into(),
            path: "/channels/1/messages?x=1".into(),
            digest: Some("ab".repeat(32)),
            transition: "held",
            approver: None,
            code: None,
            status: None,
            duration_ms: 3,
            auth_present: true,
            upstream: Some("https://discord.example.test:443".into()),
            policy_generation: Some(1),
            peer: None,
        }
    }

    #[test]
    fn hold_json_keys_are_exactly_the_allowed_set() {
        let v: serde_json::Value =
            serde_json::from_str(hold_sample().to_json_line().trim_end()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "approver",
                "auth_present",
                "code",
                "digest",
                "duration_ms",
                "identity",
                "method",
                "path",
                "policy_generation",
                "request_id",
                "route",
                "status",
                "transition",
                "upstream",
            ]
        );
    }

    #[test]
    fn hold_line_drops_query_and_redacts_tokens() {
        let mut r = hold_sample();
        r.path = "/webhooks/123/SECRETTOKEN/messages?wait=true#f".into();
        let line = r.to_json_line();
        assert!(!line.contains("SECRETTOKEN"));
        assert!(!line.contains("wait=true"));
        assert!(line.contains("/webhooks/123/<redacted>/messages"));
        assert_eq!(line.matches('\n').count(), 1);
    }

    #[test]
    fn every_hold_transition_serializes() {
        for t in HOLD_TRANSITIONS {
            let mut r = hold_sample();
            r.transition = t;
            let v: serde_json::Value = serde_json::from_str(r.to_json_line().trim_end()).unwrap();
            assert_eq!(v["transition"], *t);
        }
    }

    #[test]
    fn autopilot_decision_rec_json_keys_are_exact() {
        let rec = AutopilotDecisionRec {
            request_id: "0123456789abcdef0123456789abcdef".into(),
            approver: "autopilot",
            owner_presence_verified: false,
            decision_source: "autopilot",
            final_tier: "green",
            scan_categories: vec![],
            classifier_version: "card_display_v1",
            policy_generation: 2,
            grant_id: "grant:0000000000000000".into(),
            cancel_reason: None,
        };
        let line = rec.to_json_line();
        assert!(line.ends_with('\n'));
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "approver",
                "classifier_version",
                "decision_source",
                "final_tier",
                "grant_id",
                "owner_presence_verified",
                "policy_generation",
                "request_id",
                "scan_categories",
            ]
        );
    }

    #[test]
    fn autopilot_mode_change_rec_json_keys_are_exact() {
        let rec = AutopilotModeChangeRec {
            event: "autopilot_mode_changed",
            tailnet_identity: "owner.example.ts.net".into(),
            device_id: "dev-1".into(),
            change_id: "chg-1".into(),
            signed_at: "2026-12-27T00:00:00Z".into(),
            from_mode: "off",
            to_mode: "green",
            policy_generation: 2,
            owner_presence_verified: true,
        };
        let line = rec.to_json_line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "change_id",
                "device_id",
                "event",
                "from_mode",
                "owner_presence_verified",
                "policy_generation",
                "signed_at",
                "tailnet_identity",
                "to_mode",
            ]
        );
    }

    #[test]
    fn tier_decision_rec_json_keys_and_redaction_are_exact() {
        let rec = TierDecisionRec {
            event: "tier_decision",
            request_id: "hold-42".into(),
            identity: "agy".into(),
            route: "github".into(),
            method: "POST".into(),
            path: "/repos/openabdev/openab-sentinel/statuses/deadbee?token=secret".into(),
            base_tier: "green",
            category: "commit_status",
            override_tier: None,
            pattern_tier: "green",
            final_tier: "green",
            scan_categories: vec![],
            classifier_version: "override_pref_v1",
            policy_generation: 1,
        };
        let line = rec.to_json_line();
        assert!(line.ends_with('\n'));
        assert!(!line.contains("token=secret"));
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "base_tier",
                "category",
                "classifier_version",
                "event",
                "final_tier",
                "identity",
                "method",
                "override_tier",
                "path",
                "pattern_tier",
                "policy_generation",
                "request_id",
                "route",
                "scan_categories",
            ]
        );
        assert_eq!(v["base_tier"], "green");
        assert_eq!(v["category"], "commit_status");
        assert_eq!(v["override_tier"], serde_json::Value::Null);
        assert_eq!(v["pattern_tier"], "green");
        assert_eq!(v["final_tier"], "green");
    }

    #[test]
    fn enrichment_audit_rec_json_keys_and_correlation_are_exact() {
        let rec = EnrichmentAuditRec {
            event: "github_enrichment",
            request_id: Some("hold-498".into()),
            route: "github".into(),
            org_repo: Some("ttmuse/yilai".into()),
            target: "pr#12".into(),
            source: "app",
            outcome: "resolved",
            reason: None,
            status: 200,
            app_success_total: 1,
            app_failures_total: 0,
            pat_success_total: 0,
            pat_failures_total: 0,
            unauth_success_total: 0,
            unauth_failures_total: 0,
            failures_total: 0,
            rate_limited_total: 0,
            cooldown_skipped_total: 0,
        };
        let line = rec.to_json_line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["event"], "github_enrichment");
        assert_eq!(v["request_id"], "hold-498");
        assert_eq!(v["route"], "github");
        assert_eq!(v["org_repo"], "ttmuse/yilai");
        assert_eq!(v["target"], "pr#12");
        assert_eq!(v["source"], "app");
        assert_eq!(v["outcome"], "resolved");
        assert_eq!(v["status"], 200);
        assert_eq!(v["app_success_total"], 1);
        assert!(v.get("reason").is_none());
    }
}
