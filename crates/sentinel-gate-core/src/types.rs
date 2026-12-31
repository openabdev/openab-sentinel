use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Top-level risk tier on `GateEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    None,
    Orange,
    Red,
}

impl RiskLevel {
    /// Canonical lowercase risk tier for push notification banners (`#482`).
    /// Maps `None -> "green"`, `Orange -> "orange"`, `Red -> "red"`.
    pub fn final_tier(self) -> &'static str {
        match self {
            Self::None => "green",
            Self::Orange => "orange",
            Self::Red => "red",
        }
    }
}

/// Deterministic scan summary attached to a `GateEvent`.
/// Raw matched values are never stored here—only category counts and escalation status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub hits: BTreeMap<String, u64>,
    pub escalated: bool,
}

/// Wire enum for a gate decision. Strictly `"approve"` | `"deny"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecisionKind {
    Approve,
    Deny,
}

impl DecisionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

/// Lifecycle status of a `GateEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// A single labeled plain-text field in a decoded request payload (`#272`).
/// Strictly display-only; never enters policy, risk, or pattern-scan decisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadField {
    pub label: String,
    pub value: String,
}

/// Server-decoded, plain-text request payload attached to a `GateEvent` (`#272`).
/// Shared source of truth so Android and iOS render the exact same content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedPayload {
    /// Operation shape: `"issue_create"`, `"comment"`, `"labels"`, `"pr_merge"`,
    /// `"patch_edit"`, or `"json_fallback"`.
    pub kind: String,
    /// Optional single-line content preview for the card face (issue title, first line of comment, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    /// Ordered labeled fields for the approval detail view (plain text only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<PayloadField>,
    /// `true` when the server truncated any field value at the server-side storage cap.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Structured gate event per the frozen v1 API contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateEvent {
    pub id: String,
    pub cursor: u64,
    pub caller: String,
    pub target: String,
    pub action: String,
    pub title: String,
    pub payload_ref: String,
    pub reason: String,
    pub risk: RiskLevel,
    pub scan: ScanSummary,
    pub expiry: String,
    pub status: EventStatus,
    pub resolved_decision: Option<DecisionKind>,
    pub resolved_decision_id: Option<String>,
    pub resolved_at: Option<String>,
    /// Optional repo visibility metadata (`"private"` or `"public"`). Omitted when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    /// Optional raw request line (`"METHOD /path"`) shown only in detail views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_action: Option<String>,
    /// Optional acting GitHub login when known (never fabricated; omits tokens/emails).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_login: Option<String>,
    /// Optional server-decoded plain-text request payload for card preview & detail view (`#272`).
    /// Display-only: never enters allow/hold/deny decisions or pattern-scan output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<DecodedPayload>,
    /// Optional server-provided RFC 3339 deadline for an active Autopilot pending window (`#308`).
    /// Set only on Green holds entering an Autopilot pending window; omitted when Off, on
    /// Orange/Red holds, or once the event leaves `Pending`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_deadline_at: Option<String>,
    /// Optional canonical label naming the policy layer that determined `risk` (`#516`).
    /// Examples: `"pattern: infra_tailnet_ip, infra_tailnet_host"`, `"override: merge"`,
    /// `"base: comment"`. Strictly canonical layer/category names — never raw payload bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_source: Option<String>,
}

/// Strictly display-only locale selector for server-rendered card headlines (`#311`).
///
/// Allowlisted to exactly `"zh-Hant"` (default) and `"en"`. Omitted, empty, or unknown values
/// normalize silently to [`DisplayLocale::ZhHant`].
///
/// **Security invariant:** `DisplayLocale` is strictly display-only and MUST NEVER participate
/// in authorization, signing preimages, risk classification, or decision canonicalization.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DisplayLocale {
    #[default]
    #[serde(rename = "zh-Hant")]
    ZhHant,
    #[serde(rename = "en")]
    En,
}

/// Default display locale when omitted or outside the allowlist (`#311`).
pub const DEFAULT_DISPLAY_LOCALE: DisplayLocale = DisplayLocale::ZhHant;

/// Exact allowlist of supported display locales (`#311`).
pub const ALLOWED_DISPLAY_LOCALES: &[&str] = &["zh-Hant", "en"];

/// Default `zh-Hant` placeholder when a caller omits `X-Sentinel-Reason`.
pub const MISSING_REASON_ZH_HANT: &str = "未提供理由";

/// English rendering of [`MISSING_REASON_ZH_HANT`] when serving `en`-locale clients.
pub const MISSING_REASON_EN: &str = "No reason provided";

impl DisplayLocale {
    /// Parses an untrusted locale input strictly against `{"zh-Hant", "en"}`.
    /// Trims surrounding whitespace; exact case-sensitive match required.
    /// Any omitted, empty, malformed, or out-of-allowlist input defaults to [`Self::ZhHant`].
    pub fn parse_allowlisted(raw: Option<&str>) -> Self {
        let Some(s) = raw else {
            return Self::ZhHant;
        };
        if s.chars().any(char::is_control) {
            return Self::ZhHant;
        }
        match s.trim() {
            "en" => Self::En,
            "zh-Hant" => Self::ZhHant,
            _ => Self::ZhHant,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZhHant => "zh-Hant",
            Self::En => "en",
        }
    }
}

/// Input used by Sentinel internals to publish a new gate event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishEventInput {
    pub id: String,
    pub caller: String,
    pub target: String,
    pub action: String,
    pub title: String,
    pub payload_ref: String,
    pub reason: String,
    pub risk: RiskLevel,
    pub scan: ScanSummary,
    pub expiry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<DecodedPayload>,
    /// Optional server-rendered English headline for display-only localization (`#311`).
    /// Never serialized onto the wire directly; swapped into `GateEvent::action` when serving
    /// an `en`-locale request or WebSocket connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_en: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_deadline_at: Option<String>,
    /// Optional canonical label naming the policy layer that determined `risk` (`#516`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_source: Option<String>,
}

/// Dedicated biometric-bound step-up P-256 key registered for tier-override downgrades (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStepUpKey {
    pub key_id: String,
    pub public_key_x963_b64: String,
    pub registered_at: String,
}

/// Enrolled device profile keyed by `device_id` and bound to a `tailnet_identity`.
///
/// `apns_token` and `fcm_token` are never serialized in HTTP responses and are redacted in
/// `Debug` output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub device_id: String,
    pub tailnet_identity: String,
    pub key_id: String,
    pub public_key_x963_b64: String,
    pub passkey_credential_id: Option<String>,
    #[serde(default, skip_serializing)]
    pub apns_token: Option<String>,
    pub apns_environment: Option<String>,
    #[serde(default, skip_serializing)]
    pub fcm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_key: Option<DeviceStepUpKey>,
    pub enrolled_at: String,
    pub revoked: bool,
}

impl std::fmt::Debug for DeviceProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceProfile")
            .field("device_id", &self.device_id)
            .field("tailnet_identity", &self.tailnet_identity)
            .field("key_id", &self.key_id)
            .field("public_key_x963_b64", &self.public_key_x963_b64)
            .field("passkey_credential_id", &self.passkey_credential_id)
            .field(
                "apns_token",
                &self.apns_token.as_ref().map(|_| "<redacted>"),
            )
            .field("apns_environment", &self.apns_environment)
            .field("fcm_token", &self.fcm_token.as_ref().map(|_| "<redacted>"))
            .field("locale", &self.locale)
            .field("step_up_key", &self.step_up_key)
            .field("enrolled_at", &self.enrolled_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Response for `GET /.well-known/sentinel-gate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownConfig {
    pub protocol_version: String,
    pub rp_id: String,
    pub rp_name: String,
    pub server_public_key_b64: Option<String>,
    pub supported_modes: Vec<String>,
    pub default_theme: String,
    /// Reserved for versioned auth extensions (e.g. future Passkey session bearer).
    pub auth_extensions: Vec<String>,
}

/// Request for `POST /api/v1/pairing/options`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOptionsRequest {
    #[serde(default)]
    pub device_name: Option<String>,
}

/// Response for `POST /api/v1/pairing/options`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOptionsResponse {
    pub rp_id: String,
    pub rp_name: String,
    pub challenge: String,
    pub tailnet_identity: String,
    pub expires_at: String,
}

/// Request for `POST /api/v1/pairing/complete`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCompleteRequest {
    pub device_id: String,
    pub key_id: String,
    pub public_key_x963_b64: String,
    /// Single-use challenge issued by `POST /api/v1/pairing/options`, bound to `tailnet_identity`.
    pub challenge: String,
    /// ECDSA-P256-SHA256 ASN.1 DER signature (Base64) over `canonical_pairing_preimage`.
    pub challenge_signature_der_b64: String,
    #[serde(default)]
    pub passkey_credential_id: Option<String>,
    #[serde(default)]
    pub apns_token: Option<String>,
    #[serde(default)]
    pub apns_environment: Option<String>,
    #[serde(default)]
    pub fcm_token: Option<String>,
    /// Optional display-only locale preference (`"zh-Hant"` / `"en"`).
    /// Never included in `canonical_pairing_preimage` or any authorization check.
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub simulated: bool,
}

impl std::fmt::Debug for PairingCompleteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingCompleteRequest")
            .field("device_id", &self.device_id)
            .field("key_id", &self.key_id)
            .field("public_key_x963_b64", &self.public_key_x963_b64)
            .field("challenge", &self.challenge)
            .field(
                "challenge_signature_der_b64",
                &self.challenge_signature_der_b64,
            )
            .field("passkey_credential_id", &self.passkey_credential_id)
            .field(
                "apns_token",
                &self.apns_token.as_ref().map(|_| "<redacted>"),
            )
            .field("apns_environment", &self.apns_environment)
            .field("fcm_token", &self.fcm_token.as_ref().map(|_| "<redacted>"))
            .field("simulated", &self.simulated)
            .finish()
    }
}

/// Request for `PATCH /api/v1/devices/{device_id}/apns`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApnsRequest {
    pub apns_token: String,
    #[serde(default)]
    pub apns_environment: Option<String>,
}

impl std::fmt::Debug for UpdateApnsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateApnsRequest")
            .field("apns_token", &"<redacted>")
            .field("apns_environment", &self.apns_environment)
            .finish()
    }
}

/// Request for `PATCH /api/v1/devices/{device_id}/fcm`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFcmRequest {
    pub fcm_token: String,
}

impl std::fmt::Debug for UpdateFcmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateFcmRequest")
            .field("fcm_token", &"<redacted>")
            .finish()
    }
}

/// Request for `PATCH /api/v1/devices/{device_id}/locale`.
/// Display-only preference normalized against `{"zh-Hant", "en"}` (default `"zh-Hant"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateLocaleRequest {
    pub locale: String,
}

/// Response for `DELETE /api/v1/devices/{device_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDeviceResponse {
    pub device_id: String,
    pub revoked: bool,
}

/// Request for `POST /api/v1/decisions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDecisionRequest {
    pub rp_id: String,
    pub device_id: String,
    pub key_id: String,
    pub decision_id: String,
    pub event_id: String,
    pub decision: DecisionKind,
    pub signed_at: String,
    pub signature_der_b64: String,
    /// **Unauthenticated client claim** in v1 (not covered by the canonical signed preimage).
    /// Sentinel never treats this boolean as cryptographic proof of owner presence.
    #[serde(default)]
    pub owner_presence_verified: bool,
    #[serde(default)]
    pub simulated: bool,
}

/// Response for `POST /api/v1/decisions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionOutcome {
    pub decision_id: String,
    pub event_id: String,
    pub decision: DecisionKind,
    pub status: EventStatus,
    pub idempotent_replay: bool,
    /// Echoed unauthenticated client claim (not cryptographically verified in v1).
    pub owner_presence_verified: bool,
    pub resolved_at: String,
}

/// Structured audit record for pairing, decision intake, and verification failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp: String,
    pub kind: String,
    pub tailnet_identity: Option<String>,
    pub device_id: Option<String>,
    pub event_id: Option<String>,
    pub decision_id: Option<String>,
    pub outcome: String,
    pub reason: Option<String>,
}

/// Request for `POST /api/v1/passkey/register/options`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegisterOptionsRequest {
    pub device_id: String,
}

/// Response for `POST /api/v1/passkey/register/options`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegisterOptionsResponse {
    pub rp_id: String,
    pub rp_name: String,
    pub device_id: String,
    pub user_id: String,
    pub user_name: String,
    pub challenge: String,
    pub expires_at: String,
}

/// Request for `POST /api/v1/passkey/register/complete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRegisterCompleteRequest {
    pub device_id: String,
    /// Enrolled device key ID used to sign the `sentinel-gate-passkey-register-v1` PoP.
    pub key_id: String,
    pub challenge: String,
    pub client_data_json_b64: String,
    pub attestation_object_b64: String,
    /// ECDSA-P256-SHA256 ASN.1 DER signature (Base64) from the enrolled device key over
    /// `canonical_passkey_register_preimage`.
    pub device_signature_der_b64: String,
}

/// Public Passkey credential record stored on the daemon (public key + sign counter only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredentialRecord {
    pub credential_id: String,
    pub device_id: String,
    pub tailnet_identity: String,
    pub public_key_x963_b64: String,
    pub sign_count: u32,
    pub registered_at: String,
}

/// Action binding attaching a single-use WebAuthn step-up challenge to a specific
/// tier-override operation (`#460` AC1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierOverrideActionBinding {
    pub change_id: String,
    pub category: String,
    /// `"green"`, `"orange"`, `"red"`, or `"default"`.
    pub target: String,
}

/// Request for `POST /api/v1/passkey/auth/options`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAuthOptionsRequest {
    pub device_id: String,
    /// Optional action binding for single-use tier-downgrade step-up (`#460`).
    #[serde(default)]
    pub action_binding: Option<TierOverrideActionBinding>,
}

/// Response for `POST /api/v1/passkey/auth/options`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAuthOptionsResponse {
    pub rp_id: String,
    pub device_id: String,
    pub challenge: String,
    pub allow_credentials: Vec<String>,
    pub expires_at: String,
}

/// Request for `POST /api/v1/passkey/auth/complete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAuthCompleteRequest {
    pub device_id: String,
    pub challenge: String,
    pub credential_id: String,
    pub client_data_json_b64: String,
    pub authenticator_data_b64: String,
    pub signature_b64: String,
}

/// Short-lived feed/WS session bearer returned after successful Passkey assertion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySessionResponse {
    pub session_token: String,
    pub expires_at: String,
    pub ttl_secs: i64,
    pub device_id: String,
    pub rp_id: String,
}

/// Global Autopilot mode exposed to paired Settings clients (`#296`).
///
/// `Red` is type-excluded and never representable here. `Orange` stays locked off per MVP lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotMode {
    Off,
    Green,
    Orange,
}

impl AutopilotMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Green => "green",
            Self::Orange => "orange",
        }
    }
}

/// Non-secret summary of a grant with `autopilot_tiers` enabled (`#296`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotGrantScope {
    pub grant_id: String,
    pub identity: String,
    pub route: String,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub tiers: Vec<String>,
}

/// Response for `GET /api/v1/autopilot`, `POST /api/v1/autopilot`, and `PUT /api/v1/autopilot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutopilotStatusResponse {
    pub mode: AutopilotMode,
    /// Value loaded from `policy.toml` on disk (in-memory overrides revert to this on restart).
    pub disk_mode: AutopilotMode,
    /// `true` when the live in-memory mode differs from `disk_mode`.
    pub overridden: bool,
    pub pending_window_secs: u64,
    pub policy_generation: u64,
    /// `true` while Orange remains locked off per MVP lock.
    pub orange_locked: bool,
    pub active_scope: Vec<AutopilotGrantScope>,
    /// Per-identity preference: when `true` and Autopilot is enabled (`mode != Off`),
    /// Green-tier requests skip banner push notifications (APNs + FCM) while still creating
    /// cards, counting down, auto-approving, and recording full audit trails (`#513`).
    #[serde(default)]
    pub ignore_green_notifications: bool,
}

/// Request body for `PUT /api/v1/autopilot` (per-identity Autopilot preferences, `#513`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAutopilotPreferencesRequest {
    pub ignore_green_notifications: bool,
}

/// Signed request body for `POST /api/v1/autopilot` (`#296`).
///
/// Signed with the enrolled device P-256 key over `canonical_autopilot_preimage`
/// (`sentinel-gate-autopilot-v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAutopilotToggleRequest {
    pub rp_id: String,
    pub device_id: String,
    pub key_id: String,
    pub change_id: String,
    pub mode: AutopilotMode,
    /// RFC 3339 UTC timestamp with seconds precision (no fractional seconds, trailing `Z`).
    pub signed_at: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature over `canonical_autopilot_preimage`.
    pub signature_der_b64: String,
    /// Must be `true` (client verified owner presence / biometric prompt before signing).
    #[serde(default)]
    pub owner_presence_verified: bool,
}

/// Canonical operation category names recognized by `[tier_overrides]` (`#460`).
pub const CANONICAL_TIER_CATEGORIES: &[&str] = &[
    "merge",
    "delete",
    "repo_settings",
    "force_push",
    "ref_mutation",
    "verdict_markers",
    "comment",
    "issue_create",
    "pr_create",
    "label",
    "other",
];

/// Schema version returned by `GET /api/v1/tier-overrides` and `PUT /api/v1/tier-overrides`.
pub const TIER_OVERRIDES_SCHEMA_VERSION: &str = "tier_overrides_v1";

/// Action tier level ordered strictly by severity: `Green < Orange < Red` (`#460`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierOverrideLevel {
    Green,
    Orange,
    Red,
}

impl TierOverrideLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Orange => "orange",
            Self::Red => "red",
        }
    }

    /// Seeded default tier for a canonical category, or `None` if unknown.
    pub fn seeded_default_for(category: &str) -> Option<Self> {
        match category {
            "merge" => Some(Self::Orange),
            "delete" | "repo_settings" | "force_push" | "ref_mutation" | "other" => Some(Self::Red),
            "verdict_markers" | "comment" | "issue_create" | "pr_create" | "label" => {
                Some(Self::Green)
            }
            _ => None,
        }
    }
}

/// Direction of a tier override change (`#460`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierOverrideDirection {
    Upgrade,
    Downgrade,
    Noop,
}

impl TierOverrideDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Downgrade => "downgrade",
            Self::Noop => "noop",
        }
    }

    /// Classifies `old_tier -> new_tier` (`Green < Orange < Red`).
    pub fn classify(old_tier: TierOverrideLevel, new_tier: TierOverrideLevel) -> Self {
        if new_tier > old_tier {
            Self::Upgrade
        } else if new_tier < old_tier {
            Self::Downgrade
        } else {
            Self::Noop
        }
    }
}

/// Single category entry in [`TierOverridesResponse`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverrideEntry {
    pub category: String,
    pub effective_tier: TierOverrideLevel,
    pub seeded_default: TierOverrideLevel,
    pub overridden: bool,
}

/// Structured push broadcast telemetry returned consistently across tier-override responses (`#460`).
///
/// All device counters (`attempted_devices`, `sent_devices`, `skipped`, `failed`) are
/// deduplicated per `device_id` so dual-registered (APNs + FCM) devices land in exactly one
/// bucket (`attempted_devices == sent_devices + skipped + failed`, precedence: sent > failed >
/// skipped). `unconfigured` distinguishes an unconfigured push dispatcher from delivery failures.
/// `audit_failed` is set `true` if the post-push `tier_override_broadcast` audit receipt could
/// not be persisted durably (the receipt is retained in the replay cache for retry on replay).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastResult {
    pub attempted_devices: usize,
    pub sent_devices: usize,
    pub skipped: usize,
    pub failed: usize,
    pub unconfigured: bool,
    #[serde(default)]
    pub audit_failed: bool,
}

/// Response for `GET /api/v1/tier-overrides` and `PUT /api/v1/tier-overrides` (`#460`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverridesResponse {
    pub schema_version: String,
    pub policy_generation: u64,
    pub categories: Vec<TierOverrideEntry>,
    pub effective: std::collections::BTreeMap<String, TierOverrideLevel>,
    pub seeded_defaults: std::collections::BTreeMap<String, TierOverrideLevel>,
    #[serde(default)]
    pub broadcast: BroadcastResult,
}

/// Inline single-use, action-bound WebAuthn passkey assertion for tier downgrades (`#460`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierOverridePasskeyAssertion {
    pub challenge: String,
    pub credential_id: String,
    pub client_data_json_b64: String,
    pub authenticator_data_b64: String,
    pub signature_b64: String,
}

/// Explicit reason for registering or rotating a dedicated biometric-bound step-up key (`#547`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpKeyRotationReason {
    Initial,
    Voluntary,
    InvalidationRecovery,
}

impl StepUpKeyRotationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Voluntary => "voluntary",
            Self::InvalidationRecovery => "invalidation_recovery",
        }
    }
}

/// Request for `POST /api/v1/tier-overrides/step-up/key/challenge` (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpKeyChallengeRequest {
    pub device_id: String,
}

/// Response for `POST /api/v1/tier-overrides/step-up/key/challenge` (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpKeyChallengeResponse {
    pub rp_id: String,
    pub device_id: String,
    pub challenge: String,
    pub expires_at: String,
}

/// Request for `POST /api/v1/tier-overrides/step-up/key` (`#547`).
///
/// Registers or rotates a dedicated biometric-bound step-up P-256 public key for an enrolled
/// device. Requires a single-use server-issued `challenge`, authorization signature from the
/// existing enrolled device key, and proof-of-possession signature from the new step-up key.
/// Voluntary rotation additionally requires `previous_step_up_signature_der_b64` from the
/// currently registered step-up key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStepUpKeyRequest {
    pub rp_id: String,
    pub device_id: String,
    pub key_id: String,
    pub step_up_key_id: String,
    pub step_up_public_key_x963_b64: String,
    /// Single-use challenge from `POST /api/v1/tier-overrides/step-up/key/challenge`.
    pub challenge: String,
    /// Explicit registration/rotation mode. Defaults to `initial` when no key is registered;
    /// MUST be `voluntary` or `invalidation_recovery` when rotating an existing key.
    #[serde(default)]
    pub rotation_reason: Option<StepUpKeyRotationReason>,
    /// RFC 3339 UTC timestamp with seconds precision (trailing `Z`).
    pub signed_at: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature from the enrolled device key over
    /// `canonical_step_up_key_register_device_preimage`.
    pub device_signature_der_b64: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER proof-of-possession signature from the NEW
    /// step-up key over `canonical_step_up_key_pop_preimage`.
    pub step_up_pop_signature_der_b64: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER co-signature from the PREVIOUS step-up key
    /// over `canonical_step_up_key_rotate_prev_preimage` (REQUIRED when `rotation_reason == "voluntary"`).
    #[serde(default)]
    pub previous_step_up_signature_der_b64: Option<String>,
}

/// Response for `POST /api/v1/tier-overrides/step-up/key` (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterStepUpKeyResponse {
    pub rp_id: String,
    pub device_id: String,
    pub step_up_key_id: String,
    pub registered_at: String,
    pub rotated: bool,
    pub rotation_reason: StepUpKeyRotationReason,
    #[serde(default)]
    pub broadcast: BroadcastResult,
}

/// Request for `POST /api/v1/tier-overrides/step-up/challenge` (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierOverrideStepUpChallengeRequest {
    pub device_id: String,
    pub action_binding: TierOverrideActionBinding,
}

/// Response for `POST /api/v1/tier-overrides/step-up/challenge` (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverrideStepUpChallengeResponse {
    pub rp_id: String,
    pub device_id: String,
    pub step_up_key_id: String,
    pub challenge: String,
    pub action_binding: TierOverrideActionBinding,
    pub expires_at: String,
}

/// Inline single-use, challenge-bound signature proof from the registered dedicated
/// biometric-bound step-up P-256 key (never the enrolled legacy device key) for tier
/// downgrades (`#547`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierOverrideDeviceKeyStepUp {
    pub challenge: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature over
    /// `canonical_tier_override_step_up_preimage`.
    pub signature_der_b64: String,
}

/// Signed request body for `PUT /api/v1/tier-overrides` (`#460`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTierOverrideRequest {
    pub rp_id: String,
    pub device_id: String,
    pub key_id: String,
    pub change_id: String,
    pub category: String,
    /// Target tier (`"green"`, `"orange"`, `"red"`). Must be `Some` when `reset_to_default` is `false`,
    /// and `None` when `reset_to_default` is `true`.
    #[serde(default)]
    pub tier: Option<TierOverrideLevel>,
    #[serde(default)]
    pub reset_to_default: bool,
    /// RFC 3339 UTC timestamp with seconds precision (no fractional seconds, trailing `Z`).
    pub signed_at: String,
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature over `canonical_tier_override_preimage`.
    pub signature_der_b64: String,
    /// Single-use, action-bound WebAuthn assertion (optional alternative to `device_key_step_up` on downgrades).
    #[serde(default)]
    pub passkey_assertion: Option<TierOverridePasskeyAssertion>,
    /// Single-use, challenge-bound enrolled device-key signature step-up proof (`#547`).
    #[serde(default)]
    pub device_key_step_up: Option<TierOverrideDeviceKeyStepUp>,
}

/// Zero-secret push notification broadcast to all active registered owner devices on EVERY
/// tier-override change (`#460` AC2). Downgrades carry stronger security alert copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverridePushNotification {
    pub change_id: String,
    pub category: String,
    pub old_tier: TierOverrideLevel,
    pub new_tier: TierOverrideLevel,
    pub direction: TierOverrideDirection,
    pub acting_device_id: String,
    pub acting_device_label: String,
}

/// Structured audit payload emitted to `ap-proxy` `audit.jsonl` on override mutations,
/// rejections, replays, and broadcasts (`#460` AC3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierOverrideAuditInput {
    pub event: String,
    pub tailnet_identity: String,
    pub device_id: String,
    pub change_id: String,
    pub category: String,
    pub old_tier: TierOverrideLevel,
    pub new_tier: TierOverrideLevel,
    pub direction: TierOverrideDirection,
    pub biometric_verified: bool,
    /// Step-up verification method used for a downgrade (e.g. `"device_key_step_up"` or `"passkey"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_method: Option<String>,
    /// Registered dedicated step-up key ID used when `step_up_method == "device_key_step_up"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_key_id: Option<String>,
    pub broadcast: BroadcastResult,
    pub policy_generation: u64,
    pub outcome: String,
    pub reason: Option<String>,
    pub timestamp: String,
}

/// Minimum allowed UTC offset in minutes for `GET /api/v1/stats` (`UTC-12:00`).
pub const MIN_STATS_TZ_OFFSET_MINUTES: i16 = -720;

/// Maximum allowed UTC offset in minutes for `GET /api/v1/stats` (`UTC+14:00`).
pub const MAX_STATS_TZ_OFFSET_MINUTES: i16 = 840;

/// Maximum number of calendar days returned in the `daily` series for `range=all` (`#557`).
/// Caps response size and memory even if ancient historical events exist.
pub const MAX_STATS_ALL_DAILY_DAYS: i64 = 366;

/// Time range window selector for `GET /api/v1/stats` (`#557`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StatsRange {
    Today,
    #[default]
    #[serde(rename = "7d")]
    Days7,
    #[serde(rename = "30d")]
    Days30,
    All,
}

impl StatsRange {
    /// Strict exact-match parser for the `range` query parameter (rejects whitespace and case variants).
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "today" => Some(Self::Today),
            "7d" => Some(Self::Days7),
            "30d" => Some(Self::Days30),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::Days7 => "7d",
            Self::Days30 => "30d",
            Self::All => "all",
        }
    }
}

/// Counts of processed gate cards broken down by outcome (`#557`).
///
/// Invariant: `processed == approved + denied + expired + auto`.
/// - `approved`: human approved on any device
/// - `denied`: human denied on any device
/// - `expired`: hold TTL elapsed without a decision (never merged into `denied`)
/// - `auto`: released by Autopilot without a human decision (never merged into `approved`)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeCounts {
    pub processed: u64,
    pub approved: u64,
    pub denied: u64,
    pub expired: u64,
    pub auto: u64,
}

impl OutcomeCounts {
    pub fn record_approved(&mut self) {
        self.processed += 1;
        self.approved += 1;
    }

    pub fn record_denied(&mut self) {
        self.processed += 1;
        self.denied += 1;
    }

    pub fn record_expired(&mut self) {
        self.processed += 1;
        self.expired += 1;
    }

    pub fn record_auto(&mut self) {
        self.processed += 1;
        self.auto += 1;
    }

    pub fn add_assign(&mut self, other: Self) {
        self.processed += other.processed;
        self.approved += other.approved;
        self.denied += other.denied;
        self.expired += other.expired;
        self.auto += other.auto;
    }
}

/// Per-tier outcome breakdown (`#557`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierBreakdown {
    pub green: OutcomeCounts,
    pub orange: OutcomeCounts,
    pub red: OutcomeCounts,
}

/// Single day entry in the `daily` trend series (`#557`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyStatsPoint {
    /// Local calendar date (`YYYY-MM-DD`) in the requested `tz_offset_minutes`.
    pub date: String,
    pub processed: u64,
    pub approved: u64,
    pub denied: u64,
    pub expired: u64,
    pub auto: u64,
}

/// Response payload for `GET /api/v1/stats` (`#557`).
///
/// Aggregates counts only — zero payload content, caller names, repo names, or secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsResponse {
    pub range: StatsRange,
    pub tz_offset_minutes: i16,
    /// Server generation timestamp (RFC 3339 UTC).
    pub generated_at: String,
    /// First calendar date (`YYYY-MM-DD`) included in the window, or `null` when `all` is empty.
    pub window_start: Option<String>,
    /// Last calendar date (`YYYY-MM-DD`) included in the window, or `null` when `all` is empty.
    pub window_end: Option<String>,
    pub totals: OutcomeCounts,
    pub by_tier: TierBreakdown,
    /// Contiguous ascending daily series for the trend chart.
    pub daily: Vec<DailyStatsPoint>,
}
