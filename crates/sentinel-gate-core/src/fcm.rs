//! FCM HTTP v1 wakeup-only push sender (OAuth2 RS256 service-account JWT + Android HIGH priority).
//!
//! Design (`openabdev/openab-sentinel#224`):
//! - FCM is strictly a data-only wake-up signal (`{"type":"approval_wakeup","event_id":"...","expires_at":"..."}`).
//!   No card content, action, target, repo, reason, request bodies, or secrets are ever placed
//!   in push payloads.
//! - Credentials are injected via `FcmConfig` (or loaded from `SENTINEL_FCM_SERVICE_ACCOUNT_PATH`
//!   via `FcmConfig::from_env`). Missing configuration degrades cleanly to disabled mode without
//!   affecting the gate/approval path.
//! - Raw FCM registration tokens, service-account private keys, and OAuth2 access tokens are
//!   never logged or included in `Debug` output.
//!
//! Canonical `expires_at` contract (`openabdev/openab-sentinel#253`, fail-closed symmetry with
//! Android `ApprovalNotifier.resolveWakeupExpiry` / `SentinelMessagingService`):
//! - Absent (`None`, legacy caller / legacy server): server sends with `FCM_DEFAULT_TTL_SECS`
//!   (`600s`) and omits `data.expires_at`; Android posts with `timeoutAfterMs = null`.
//! - Present and valid RFC 3339: server normalizes `data.expires_at` to RFC 3339 UTC and clamps
//!   `android.ttl` to `[FCM_MIN_TTL_SECS, FCM_DEFAULT_TTL_SECS]`; Android posts with
//!   `timeoutAfterMs = remainingMs` if live (`remainingMs > 0`) or drops if already expired.
//! - Present and malformed/blank/unparseable: both sides **fail closed** — server skips sending
//!   (`FcmWakeupPayload::wakeup_with_expiry` returns `None`; `FcmClient::send_wakeup_with_expiry`
//!   returns `FailedPermanent { status: 400, reason: Some("invalid_expires_at"), attempts: 0 }`
//!   without leaking the raw value or contacting OAuth2/FCM) and relies on `GateStore` normal
//!   expiry; Android returns `WakeupExpiryDecision.Drop` without posting a notification.

use std::fmt;
use std::sync::{Arc, Once};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::rsa::KeyPair as RsaKeyPair;
use ring::signature::RSA_PKCS1_SHA256;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex as AsyncMutex;

use crate::crypto::{format_rfc3339, parse_rfc3339};
use crate::error::GateError;
use crate::store::{GateStore, PublishedEvent};
use crate::types::{
    EventStatus, PublishEventInput, RiskLevel, TierOverrideDirection, TierOverridePushNotification,
};

/// Default Firebase Cloud Messaging HTTP v1 base endpoint.
pub const FCM_DEFAULT_ENDPOINT: &str = "https://fcm.googleapis.com";

/// Default Google OAuth2 token endpoint.
pub const FCM_DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Required OAuth2 scope for sending messages via FCM HTTP v1.
pub const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

/// Minimum accepted FCM registration token length.
pub const FCM_TOKEN_MIN_LEN: usize = 20;

/// Maximum accepted FCM registration token length.
pub const FCM_TOKEN_MAX_LEN: usize = 4096;

/// Lifetime requested for RS256 JWT assertions sent to Google OAuth2 (1 hour).
pub const FCM_JWT_LIFETIME_SECS: i64 = 3600;

/// Refresh cached OAuth2 access tokens this many seconds before expiry.
pub const FCM_TOKEN_REFRESH_MARGIN_SECS: i64 = 60;

/// Default maximum retry attempts for transient errors (`429`, `5xx`, network/timeout).
pub const FCM_DEFAULT_MAX_RETRIES: usize = 3;

/// Hard upper bound on retry attempts for transient errors.
pub const MAX_FCM_RETRIES: usize = 5;

/// Default initial exponential backoff delay between retries.
pub const FCM_DEFAULT_BASE_BACKOFF: Duration = Duration::from_millis(200);

/// Default per-request HTTP timeout.
pub const FCM_DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default Android FCM message TTL (seconds) when expiry is absent or exceeds the cap.
pub const FCM_DEFAULT_TTL_SECS: i64 = 600;

/// Minimum Android FCM message TTL (seconds) when hold expiry metadata is present.
pub const FCM_MIN_TTL_SECS: i64 = 1;

static DISABLED_LOG_ONCE: Once = Once::new();

/// Validates and trims an FCM registration token.
///
/// Rejects empty strings, tokens outside `[FCM_TOKEN_MIN_LEN, FCM_TOKEN_MAX_LEN]`, and any
/// embedded whitespace or control characters. Never echoes the raw token in error messages.
pub fn validate_fcm_token(token: &str) -> Result<String, GateError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(GateError::invalid_request("fcm_token must not be empty"));
    }
    let len = trimmed.len();
    if !(FCM_TOKEN_MIN_LEN..=FCM_TOKEN_MAX_LEN).contains(&len) {
        return Err(GateError::invalid_request(format!(
            "fcm_token length must be between {FCM_TOKEN_MIN_LEN} and {FCM_TOKEN_MAX_LEN} characters"
        )));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GateError::invalid_request(
            "fcm_token must not contain whitespace or control characters",
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Deserialize)]
struct ServiceAccountJson {
    #[serde(default)]
    project_id: Option<String>,
    client_email: String,
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

/// Configuration for the FCM HTTP v1 push sender.
///
/// `private_key_pkcs8_pem` is redacted in `Debug` output so keys never leak into logs.
#[derive(Clone)]
pub struct FcmConfig {
    pub project_id: String,
    pub client_email: String,
    pub private_key_pkcs8_pem: String,
    pub token_uri: String,
    /// Optional base URL override for the FCM API (used for mock servers in tests).
    pub endpoint_override: Option<String>,
    pub max_retries: usize,
    pub base_backoff: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for FcmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FcmConfig")
            .field("project_id", &self.project_id)
            .field("client_email", &self.client_email)
            .field("private_key_pkcs8_pem", &"<redacted>")
            .field("token_uri", &self.token_uri)
            .field("endpoint_override", &self.endpoint_override)
            .field("max_retries", &self.max_retries)
            .field("base_backoff", &self.base_backoff)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl FcmConfig {
    pub fn new(
        project_id: impl Into<String>,
        client_email: impl Into<String>,
        private_key_pkcs8_pem: impl Into<String>,
    ) -> Self {
        Self {
            project_id: project_id.into(),
            client_email: client_email.into(),
            private_key_pkcs8_pem: private_key_pkcs8_pem.into(),
            token_uri: FCM_DEFAULT_TOKEN_URI.to_string(),
            endpoint_override: None,
            max_retries: FCM_DEFAULT_MAX_RETRIES,
            base_backoff: FCM_DEFAULT_BASE_BACKOFF,
            request_timeout: FCM_DEFAULT_REQUEST_TIMEOUT,
        }
    }

    pub fn with_token_uri(mut self, token_uri: impl Into<String>) -> Self {
        self.token_uri = token_uri.into();
        self
    }

    pub fn with_endpoint_override(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_override = Some(endpoint.into());
        self
    }

    pub fn with_retry_policy(mut self, max_retries: usize, base_backoff: Duration) -> Self {
        self.max_retries = max_retries.min(MAX_FCM_RETRIES);
        self.base_backoff = base_backoff;
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn endpoint(&self) -> &str {
        self.endpoint_override
            .as_deref()
            .unwrap_or(FCM_DEFAULT_ENDPOINT)
            .trim_end_matches('/')
    }

    /// Parses an `FcmConfig` from a Google service-account JSON string.
    ///
    /// Uses `project_id_override` when provided and non-empty, otherwise falls back to
    /// `project_id` from the JSON.
    pub fn from_service_account_json(
        raw: &str,
        project_id_override: Option<&str>,
    ) -> Result<Self, GateError> {
        let parsed: ServiceAccountJson = serde_json::from_str(raw).map_err(|_| {
            GateError::invalid_request("invalid FCM service-account JSON structure")
        })?;
        let project_id = project_id_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                parsed
                    .project_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .ok_or_else(|| {
                GateError::invalid_request(
                    "FCM project_id is required (set SENTINEL_FCM_PROJECT_ID or include project_id in service account JSON)",
                )
            })?;
        let client_email = parsed.client_email.trim().to_string();
        if client_email.is_empty() {
            return Err(GateError::invalid_request(
                "FCM service account client_email must not be empty",
            ));
        }
        if parsed.private_key.trim().is_empty() {
            return Err(GateError::invalid_request(
                "FCM service account private_key must not be empty",
            ));
        }
        let token_uri = parsed
            .token_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(FCM_DEFAULT_TOKEN_URI)
            .to_string();

        Ok(Self::new(project_id, client_email, parsed.private_key).with_token_uri(token_uri))
    }

    /// Loads FCM configuration from environment variables.
    ///
    /// Required variable:
    /// - `SENTINEL_FCM_SERVICE_ACCOUNT_PATH`
    ///
    /// Optional:
    /// - `SENTINEL_FCM_PROJECT_ID` (falls back to `project_id` in the service-account JSON)
    ///
    /// Returns `Ok(None)` when `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` is unset or empty so the
    /// daemon degrades cleanly.
    pub fn from_env() -> Result<Option<Self>, GateError> {
        let path = match std::env::var("SENTINEL_FCM_SERVICE_ACCOUNT_PATH") {
            Ok(p) if !p.trim().is_empty() => p,
            _ => return Ok(None),
        };
        let project_override = std::env::var("SENTINEL_FCM_PROJECT_ID").ok();
        let raw = std::fs::read_to_string(path.trim()).map_err(|_| {
            GateError::internal_error(
                "failed to read FCM service-account JSON from configured path",
            )
        })?;
        let cfg = Self::from_service_account_json(&raw, project_override.as_deref())?;
        Ok(Some(cfg))
    }
}

/// Data-only wake-up push payload for FCM HTTP v1. Contains zero sensitive approval details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmWakeupPayload {
    pub message: FcmMessage,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmMessage {
    pub token: String,
    pub data: FcmWakeupData,
    pub android: FcmAndroidConfig,
}

impl fmt::Debug for FcmMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FcmMessage")
            .field("token", &"<redacted>")
            .field("data", &self.data)
            .field("android", &self.android)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmWakeupData {
    #[serde(rename = "type")]
    pub kind: String,
    pub event_id: String,
    /// Optional non-sensitive RFC 3339 UTC hold expiry timestamp (`#248`).
    /// Older clients ignore unknown data fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Canonical lowercase risk tier (`"green"` | `"orange"` | `"red"`) for banner display (`#482`).
    /// Older clients ignore unknown data fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_tier: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmAndroidConfig {
    pub priority: String,
    pub ttl: String,
}

impl FcmWakeupPayload {
    pub fn wakeup(token: impl Into<String>, event_id: impl Into<String>) -> Self {
        Self {
            message: FcmMessage {
                token: token.into(),
                data: FcmWakeupData {
                    kind: "approval_wakeup".to_string(),
                    event_id: event_id.into(),
                    expires_at: None,
                    final_tier: None,
                },
                android: FcmAndroidConfig {
                    priority: "HIGH".to_string(),
                    ttl: format!("{FCM_DEFAULT_TTL_SECS}s"),
                },
            },
        }
    }

    /// Builds a data-only wake-up payload carrying non-sensitive `expires_at` metadata (RFC 3339
    /// UTC) and bounding `android.ttl` to the remaining hold TTL in
    /// `[FCM_MIN_TTL_SECS, FCM_DEFAULT_TTL_SECS]`.
    ///
    /// Canonical contract (`#253`, fail-closed symmetry with Android
    /// `ApprovalNotifier.resolveWakeupExpiry`):
    /// - `None` (legacy caller): returns `Some(payload)` with `data.expires_at = None` and
    ///   `android.ttl = "600s"` (`FCM_DEFAULT_TTL_SECS`).
    /// - `Some(raw)` with valid RFC 3339: returns `Some(payload)` with normalized UTC
    ///   `data.expires_at` and clamped `android.ttl`.
    /// - `Some(raw)` that fails RFC 3339 parsing: returns `None` (fail closed; callers must
    ///   skip sending rather than falling back to a default `600s` wake-up).
    pub fn wakeup_with_expiry(
        token: impl Into<String>,
        event_id: impl Into<String>,
        expires_at: Option<&str>,
        now: OffsetDateTime,
    ) -> Option<Self> {
        Self::wakeup_with_expiry_and_tier(token, event_id, expires_at, None, now)
    }

    /// Builds a data-only wake-up payload carrying optional `expires_at` and canonical `final_tier`
    /// (`"green"` | `"orange"` | `"red"`) for banner styling (`#482`).
    pub fn wakeup_with_expiry_and_tier(
        token: impl Into<String>,
        event_id: impl Into<String>,
        expires_at: Option<&str>,
        tier: Option<RiskLevel>,
        now: OffsetDateTime,
    ) -> Option<Self> {
        let parsed_expiry = match expires_at {
            Some(raw) => Some(parse_rfc3339(raw).ok()?),
            None => None,
        };
        let ttl_secs = match parsed_expiry {
            Some(expiry_dt) => (expiry_dt - now)
                .whole_seconds()
                .clamp(FCM_MIN_TTL_SECS, FCM_DEFAULT_TTL_SECS),
            None => FCM_DEFAULT_TTL_SECS,
        };
        Some(Self {
            message: FcmMessage {
                token: token.into(),
                data: FcmWakeupData {
                    kind: "approval_wakeup".to_string(),
                    event_id: event_id.into(),
                    expires_at: parsed_expiry.map(format_rfc3339),
                    final_tier: tier.map(|t| t.final_tier().to_string()),
                },
                android: FcmAndroidConfig {
                    priority: "HIGH".to_string(),
                    ttl: format!("{ttl_secs}s"),
                },
            },
        })
    }
}

/// Zero-secret FCM HTTP v1 security alert payload broadcast to all registered Android devices (`#460`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmTierDowngradePayload {
    pub message: FcmTierDowngradeMessage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmTierDowngradeMessage {
    pub token: String,
    pub notification: FcmNotificationBody,
    pub data: FcmTierDowngradeData,
    pub android: FcmAndroidConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmNotificationBody {
    pub title: String,
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FcmTierDowngradeData {
    pub kind: String,
    pub change_id: String,
    pub category: String,
    pub old_tier: String,
    pub new_tier: String,
    pub acting_device: String,
}

impl FcmTierDowngradePayload {
    pub fn from_notification(
        token: impl Into<String>,
        alert: &TierOverridePushNotification,
    ) -> Self {
        let is_step_up_key = alert.category.starts_with("step_up_key_");
        let is_downgrade = alert.direction == TierOverrideDirection::Downgrade;
        let title = if is_step_up_key || is_downgrade {
            "Sentinel Security Alert"
        } else {
            "Sentinel Policy Update"
        };
        let (kind, body) = if is_step_up_key {
            (
                alert.category.as_str(),
                format!(
                    "Step-up key event ({}) on {}",
                    alert.category, alert.acting_device_label
                ),
            )
        } else {
            let verb = if is_downgrade {
                "downgraded"
            } else {
                "updated"
            };
            let kind = if is_downgrade {
                "tier_downgrade"
            } else {
                "tier_override_changed"
            };
            (
                kind,
                format!(
                    "Action tier {verb}: {} ({} -> {}) by {}",
                    alert.category,
                    alert.old_tier.as_str(),
                    alert.new_tier.as_str(),
                    alert.acting_device_label
                ),
            )
        };
        Self {
            message: FcmTierDowngradeMessage {
                token: token.into(),
                notification: FcmNotificationBody {
                    title: title.to_string(),
                    body,
                },
                data: FcmTierDowngradeData {
                    kind: kind.to_string(),
                    change_id: alert.change_id.clone(),
                    category: alert.category.clone(),
                    old_tier: alert.old_tier.as_str().to_string(),
                    new_tier: alert.new_tier.as_str().to_string(),
                    acting_device: alert.acting_device_label.clone(),
                },
                android: FcmAndroidConfig {
                    priority: "HIGH".to_string(),
                    ttl: format!("{FCM_DEFAULT_TTL_SECS}s"),
                },
            },
        }
    }
}

/// Outcome of a single FCM HTTP v1 wake-up push attempt (including bounded retries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FcmSendOutcome {
    Sent {
        status: u16,
        message_name: Option<String>,
        attempts: usize,
    },
    /// FCM reported the registration token is invalid or unregistered (`404`, `UNREGISTERED`,
    /// or `INVALID_ARGUMENT` referencing the registration token).
    InvalidToken {
        status: u16,
        reason: Option<String>,
        attempts: usize,
    },
    FailedPermanent {
        status: u16,
        reason: Option<String>,
        attempts: usize,
    },
    FailedTransient {
        last_status: Option<u16>,
        last_error: String,
        attempts: usize,
    },
}

impl FcmSendOutcome {
    pub fn audit_outcome(&self) -> &'static str {
        match self {
            Self::Sent { .. } => "sent",
            Self::InvalidToken { .. } => "invalid_token",
            Self::FailedPermanent { .. } => "failed_permanent",
            Self::FailedTransient { .. } => "failed_transient",
        }
    }
}

#[derive(Deserialize)]
struct FcmSuccessBody {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct FcmErrorEnvelope {
    error: Option<FcmErrorBody>,
}

#[derive(Deserialize)]
struct FcmErrorBody {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    details: Vec<FcmErrorDetail>,
}

#[derive(Deserialize)]
struct FcmErrorDetail {
    #[serde(default, rename = "errorCode")]
    error_code: Option<String>,
}

/// Classifies an FCM HTTP error response into a closed allowlist of reason tokens.
///
/// Only returns `"unregistered"`, `"invalid_argument"`, or `"http_<status>"`. Upstream
/// `error.message` and unknown `errorCode`/`status` strings are never returned or logged.
fn classify_fcm_error(status: u16, body: &[u8]) -> (bool, String) {
    let parsed = serde_json::from_slice::<FcmErrorEnvelope>(body)
        .ok()
        .and_then(|e| e.error);

    let mut is_unregistered = status == 404;
    let mut is_invalid_argument = status == 400;
    let mut is_invalid_token_msg = false;

    if let Some(err) = parsed {
        if err.details.iter().any(|d| {
            d.error_code
                .as_deref()
                .map(|c| c.eq_ignore_ascii_case("UNREGISTERED"))
                .unwrap_or(false)
        }) {
            is_unregistered = true;
        }

        if let Some(ref err_status) = err.status {
            if err_status.eq_ignore_ascii_case("UNREGISTERED") {
                is_unregistered = true;
            } else if err_status.eq_ignore_ascii_case("INVALID_ARGUMENT") {
                is_invalid_argument = true;
            }
        }

        if is_invalid_argument
            && err
                .message
                .as_deref()
                .map(|m| m.to_ascii_lowercase().contains("registration token"))
                .unwrap_or(false)
        {
            is_invalid_token_msg = true;
        }
    }

    if is_unregistered {
        (true, "unregistered".to_string())
    } else if is_invalid_token_msg {
        (true, "invalid_argument".to_string())
    } else if is_invalid_argument {
        (false, "invalid_argument".to_string())
    } else {
        (false, format!("http_{status}"))
    }
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
}

fn default_expires_in() -> i64 {
    FCM_JWT_LIFETIME_SECS
}

struct CachedAccessToken {
    access_token: String,
    expires_at_unix: i64,
}

impl fmt::Debug for CachedAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedAccessToken")
            .field("access_token", &"<redacted>")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// RS256 JWT assertion signer for Google OAuth2 service-account authentication.
pub struct FcmJwtSigner {
    client_email: String,
    token_uri: String,
    key_pair: RsaKeyPair,
    rng: SystemRandom,
}

impl FcmJwtSigner {
    pub fn from_pem(
        client_email: impl Into<String>,
        token_uri: impl Into<String>,
        pkcs8_pem: &str,
    ) -> Result<Self, GateError> {
        let client_email = client_email.into();
        let token_uri = token_uri.into();
        if client_email.trim().is_empty() || token_uri.trim().is_empty() {
            return Err(GateError::invalid_request(
                "FCM client_email and token_uri must not be empty",
            ));
        }
        let der = decode_pkcs8_pem(pkcs8_pem)?;
        let key_pair = RsaKeyPair::from_pkcs8(&der).map_err(|_| {
            GateError::invalid_request("FCM private_key must be a valid PKCS#8 RSA private key")
        })?;
        Ok(Self {
            client_email,
            token_uri,
            key_pair,
            rng: SystemRandom::new(),
        })
    }

    /// Builds a signed RS256 JWT assertion for Google OAuth2 token exchange at `now_unix`.
    pub fn assertion_at(&self, now_unix: i64) -> Result<String, GateError> {
        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": FCM_OAUTH_SCOPE,
            "aud": self.token_uri,
            "iat": now_unix,
            "exp": now_unix.saturating_add(FCM_JWT_LIFETIME_SECS),
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header)
                .map_err(|_| GateError::internal_error("failed to encode FCM JWT header"))?,
        );
        let claims_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&claims)
                .map_err(|_| GateError::internal_error("failed to encode FCM JWT claims"))?,
        );
        let signing_input = format!("{header_b64}.{claims_b64}");
        let mut sig = vec![0u8; self.key_pair.public().modulus_len()];
        self.key_pair
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_input.as_bytes(),
                &mut sig,
            )
            .map_err(|_| GateError::internal_error("failed to sign FCM RS256 JWT"))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

fn decode_pkcs8_pem(pem: &str) -> Result<Vec<u8>, GateError> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PRIVATE KEY-----" {
            in_block = true;
            continue;
        }
        if trimmed == "-----END PRIVATE KEY-----" {
            in_block = false;
            continue;
        }
        if in_block && !trimmed.is_empty() {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err(GateError::invalid_request(
            "FCM private_key must contain a PKCS#8 PEM PRIVATE KEY block",
        ));
    }
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| GateError::invalid_request("FCM private_key PEM base64 decoding failed"))
}

enum TokenFetchError {
    Transient {
        last_status: Option<u16>,
        last_error: String,
    },
    Permanent {
        status: u16,
        reason: String,
    },
}

/// FCM HTTP v1 wake-up push client with cached OAuth2 RS256 access tokens.
pub struct FcmClient {
    http: reqwest::Client,
    endpoint: String,
    project_id: String,
    token_uri: String,
    signer: FcmJwtSigner,
    token_cache: AsyncMutex<Option<CachedAccessToken>>,
    max_retries: usize,
    base_backoff: Duration,
}

impl FcmClient {
    pub fn new(config: FcmConfig) -> Result<Self, GateError> {
        if config.project_id.trim().is_empty() {
            return Err(GateError::invalid_request(
                "FCM project_id must not be empty",
            ));
        }
        let signer = FcmJwtSigner::from_pem(
            config.client_email.clone(),
            config.token_uri.clone(),
            &config.private_key_pkcs8_pem,
        )?;
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|_| GateError::internal_error("failed to initialize FCM HTTP client"))?;
        Ok(Self {
            http,
            endpoint: config.endpoint().to_string(),
            project_id: config.project_id,
            token_uri: config.token_uri,
            signer,
            token_cache: AsyncMutex::new(None),
            max_retries: config.max_retries.min(MAX_FCM_RETRIES),
            base_backoff: config.base_backoff,
        })
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Acquires a valid OAuth2 access token, returning the cached token if it has more than
    /// `FCM_TOKEN_REFRESH_MARGIN_SECS` remaining before expiry.
    pub async fn get_access_token_at(&self, now_unix: i64) -> Result<String, GateError> {
        self.acquire_access_token_at(now_unix)
            .await
            .map_err(|err| match err {
                TokenFetchError::Transient { last_error, .. } => GateError::internal_error(
                    format!("FCM oauth2 token fetch failed: {last_error}"),
                ),
                TokenFetchError::Permanent { reason, .. } => {
                    GateError::internal_error(format!("FCM oauth2 token rejected: {reason}"))
                }
            })
    }

    async fn acquire_access_token_at(&self, now_unix: i64) -> Result<String, TokenFetchError> {
        let mut cache = self.token_cache.lock().await;
        if let Some(ref entry) = *cache {
            if now_unix
                < entry
                    .expires_at_unix
                    .saturating_sub(FCM_TOKEN_REFRESH_MARGIN_SECS)
            {
                return Ok(entry.access_token.clone());
            }
        }

        let assertion =
            self.signer
                .assertion_at(now_unix)
                .map_err(|err| TokenFetchError::Permanent {
                    status: 500,
                    reason: err.code.to_string(),
                })?;
        let form_body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
        );

        let resp = self
            .http
            .post(&self.token_uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await
            .map_err(|err| TokenFetchError::Transient {
                last_status: None,
                last_error: if err.is_timeout() {
                    "timeout".to_string()
                } else {
                    "transport".to_string()
                },
            })?;

        let status = resp.status().as_u16();
        let body = resp.bytes().await.map_err(|_| TokenFetchError::Transient {
            last_status: Some(status),
            last_error: "transport".to_string(),
        })?;

        if !(200..300).contains(&status) {
            if status == 429 || (500..600).contains(&status) {
                return Err(TokenFetchError::Transient {
                    last_status: Some(status),
                    last_error: format!("http_{status}"),
                });
            }
            return Err(TokenFetchError::Permanent {
                status,
                reason: format!("http_{status}"),
            });
        }

        let parsed: OAuthTokenResponse =
            serde_json::from_slice(&body).map_err(|_| TokenFetchError::Permanent {
                status: 500,
                reason: "oauth2_invalid_json".to_string(),
            })?;
        if parsed.access_token.trim().is_empty() {
            return Err(TokenFetchError::Permanent {
                status: 500,
                reason: "oauth2_empty_token".to_string(),
            });
        }

        let expires_at_unix = now_unix.saturating_add(parsed.expires_in.max(0));
        let token = parsed.access_token.clone();
        *cache = Some(CachedAccessToken {
            access_token: parsed.access_token,
            expires_at_unix,
        });
        Ok(token)
    }

    /// Sends a data-only wake-up push for `event_id` to `fcm_token`.
    ///
    /// Never logs `fcm_token`, private keys, or OAuth2 access tokens.
    pub async fn send_wakeup(&self, fcm_token: &str, event_id: &str) -> FcmSendOutcome {
        self.send_wakeup_with_expiry(fcm_token, event_id, None, OffsetDateTime::now_utc())
            .await
    }

    /// Sends a data-only wake-up push for `event_id` with optional non-sensitive `expires_at`
    /// metadata (RFC 3339 UTC) and bounded `android.ttl`.
    ///
    /// Fails closed on malformed `Some(raw)` `expires_at` (`#253`): returns
    /// `FcmSendOutcome::FailedPermanent { status: 400, reason: Some("invalid_expires_at"), attempts: 0 }`
    /// without acquiring an OAuth2 token, sending an FCM request, or echoing `raw`.
    /// Legacy `None` keeps `FCM_DEFAULT_TTL_SECS` (`600s`).
    ///
    /// Never logs `fcm_token`, private keys, or OAuth2 access tokens.
    pub async fn send_wakeup_with_expiry(
        &self,
        fcm_token: &str,
        event_id: &str,
        expires_at: Option<&str>,
        now: OffsetDateTime,
    ) -> FcmSendOutcome {
        self.send_wakeup_with_expiry_and_tier(fcm_token, event_id, expires_at, None, now)
            .await
    }

    /// Sends a data-only wake-up push for `event_id` with optional `expires_at` and canonical
    /// `final_tier` (`"green"` | `"orange"` | `"red"`) metadata (`#482`).
    pub async fn send_wakeup_with_expiry_and_tier(
        &self,
        fcm_token: &str,
        event_id: &str,
        expires_at: Option<&str>,
        tier: Option<RiskLevel>,
        now: OffsetDateTime,
    ) -> FcmSendOutcome {
        let token = match validate_fcm_token(fcm_token) {
            Ok(t) => t,
            Err(_) => {
                return FcmSendOutcome::FailedPermanent {
                    status: 400,
                    reason: Some("invalid_local_token".to_string()),
                    attempts: 0,
                };
            }
        };

        let Some(payload) =
            FcmWakeupPayload::wakeup_with_expiry_and_tier(token, event_id, expires_at, tier, now)
        else {
            return FcmSendOutcome::FailedPermanent {
                status: 400,
                reason: Some("invalid_expires_at".to_string()),
                attempts: 0,
            };
        };

        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let access_token = match self.acquire_access_token_at(now_unix).await {
            Ok(t) => t,
            Err(TokenFetchError::Transient {
                last_status,
                last_error,
            }) => {
                return FcmSendOutcome::FailedTransient {
                    last_status,
                    last_error,
                    attempts: 0,
                };
            }
            Err(TokenFetchError::Permanent { status, reason }) => {
                return FcmSendOutcome::FailedPermanent {
                    status,
                    reason: Some(reason),
                    attempts: 0,
                };
            }
        };

        let url = format!(
            "{}/v1/projects/{}/messages:send",
            self.endpoint, self.project_id
        );
        let body = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(_) => {
                return FcmSendOutcome::FailedPermanent {
                    status: 500,
                    reason: Some("payload_encode_error".to_string()),
                    attempts: 0,
                };
            }
        };

        let total_attempts = self.max_retries.saturating_add(1);
        let mut last_status = None;
        let mut last_error = String::new();

        for attempt in 1..=total_attempts {
            let res = self
                .http
                .post(&url)
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;

            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let resp_bytes = resp.bytes().await.unwrap_or_default();

                    if (200..300).contains(&status) {
                        let message_name = serde_json::from_slice::<FcmSuccessBody>(&resp_bytes)
                            .ok()
                            .and_then(|b| b.name);
                        return FcmSendOutcome::Sent {
                            status,
                            message_name,
                            attempts: attempt,
                        };
                    }

                    let (is_invalid, reason) = classify_fcm_error(status, &resp_bytes);
                    if is_invalid {
                        return FcmSendOutcome::InvalidToken {
                            status,
                            reason: Some(reason),
                            attempts: attempt,
                        };
                    }

                    if status == 429 || (500..600).contains(&status) {
                        last_status = Some(status);
                        last_error = reason;
                    } else {
                        return FcmSendOutcome::FailedPermanent {
                            status,
                            reason: Some(reason),
                            attempts: attempt,
                        };
                    }
                }
                Err(err) => {
                    last_status = None;
                    last_error = if err.is_timeout() {
                        "timeout".to_string()
                    } else {
                        "transport".to_string()
                    };
                }
            }

            if attempt < total_attempts {
                let shift = (attempt - 1).min(6) as u32;
                let delay = self.base_backoff.saturating_mul(1u32 << shift);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }

        FcmSendOutcome::FailedTransient {
            last_status,
            last_error,
            attempts: total_attempts,
        }
    }

    /// Sends a zero-secret tier-downgrade security alert push to `fcm_token` (`#460`).
    pub async fn send_tier_override(
        &self,
        fcm_token: &str,
        alert: &TierOverridePushNotification,
    ) -> FcmSendOutcome {
        let token = match validate_fcm_token(fcm_token) {
            Ok(t) => t,
            Err(_) => {
                return FcmSendOutcome::FailedPermanent {
                    status: 400,
                    reason: Some("invalid_local_token".to_string()),
                    attempts: 0,
                };
            }
        };
        let payload = FcmTierDowngradePayload::from_notification(token, alert);
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let access_token = match self.acquire_access_token_at(now_unix).await {
            Ok(t) => t,
            Err(TokenFetchError::Transient {
                last_status,
                last_error,
            }) => {
                return FcmSendOutcome::FailedTransient {
                    last_status,
                    last_error,
                    attempts: 0,
                };
            }
            Err(TokenFetchError::Permanent { status, reason }) => {
                return FcmSendOutcome::FailedPermanent {
                    status,
                    reason: Some(reason),
                    attempts: 0,
                };
            }
        };
        let url = format!(
            "{}/v1/projects/{}/messages:send",
            self.endpoint, self.project_id
        );
        let body = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(_) => {
                return FcmSendOutcome::FailedPermanent {
                    status: 500,
                    reason: Some("payload_encode_error".to_string()),
                    attempts: 0,
                };
            }
        };
        let total_attempts = self.max_retries.saturating_add(1);
        let mut last_status = None;
        let mut last_error = String::new();
        for attempt in 1..=total_attempts {
            let res = self
                .http
                .post(&url)
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;
            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let resp_bytes = resp.bytes().await.unwrap_or_default();
                    if (200..300).contains(&status) {
                        let message_name = serde_json::from_slice::<FcmSuccessBody>(&resp_bytes)
                            .ok()
                            .and_then(|b| b.name);
                        return FcmSendOutcome::Sent {
                            status,
                            message_name,
                            attempts: attempt,
                        };
                    }
                    let (is_invalid, reason) = classify_fcm_error(status, &resp_bytes);
                    if is_invalid {
                        return FcmSendOutcome::InvalidToken {
                            status,
                            reason: Some(reason),
                            attempts: attempt,
                        };
                    }
                    if status == 429 || (500..600).contains(&status) {
                        last_status = Some(status);
                        last_error = reason;
                    } else {
                        return FcmSendOutcome::FailedPermanent {
                            status,
                            reason: Some(reason),
                            attempts: attempt,
                        };
                    }
                }
                Err(err) => {
                    last_status = None;
                    last_error = if err.is_timeout() {
                        "timeout".to_string()
                    } else {
                        "transport".to_string()
                    };
                }
            }
            if attempt < total_attempts {
                let shift = (attempt - 1).min(6) as u32;
                let delay = self.base_backoff.saturating_mul(1u32 << shift);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }
        FcmSendOutcome::FailedTransient {
            last_status,
            last_error,
            attempts: total_attempts,
        }
    }
}

/// Coordinates FCM wake-up pushes with `GateStore` presence suppression and token hygiene.
///
/// When constructed with `None` config, logs once and cleanly disables pushes while keeping
/// the entire gate/approval path unaffected.
#[derive(Clone)]
pub struct FcmDispatcher {
    store: GateStore,
    client: Option<Arc<FcmClient>>,
}

impl FcmDispatcher {
    pub fn new(store: GateStore, config: Option<FcmConfig>) -> Result<Self, GateError> {
        let client = match config {
            Some(cfg) => Some(Arc::new(FcmClient::new(cfg)?)),
            None => {
                DISABLED_LOG_ONCE.call_once(|| {
                    eprintln!(
                        "sentinel-gate-core: FCM push disabled (missing FCM configuration); gate/approval flow continues unaffected"
                    );
                });
                None
            }
        };
        Ok(Self { store, client })
    }

    pub fn disabled(store: GateStore) -> Self {
        DISABLED_LOG_ONCE.call_once(|| {
            eprintln!(
                "sentinel-gate-core: FCM push disabled (missing FCM configuration); gate/approval flow continues unaffected"
            );
        });
        Self {
            store,
            client: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.client.is_some()
    }

    /// Atomically publishes an event and dispatches data-only FCM wake-up pushes to all
    /// active devices of the owning identity with a registered `fcm_token` (regardless of WS state).
    pub async fn publish_and_notify(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Vec<(String, FcmSendOutcome)>), GateError> {
        let published = self.store.publish_event_atomic(input, now)?;
        let outcomes = self.notify_published(&published, now).await;
        Ok((published, outcomes))
    }

    /// Dispatches data-only FCM wake-up pushes for an already-published event according to
    /// the atomic `should_send_fcm` eligibility map.
    pub async fn notify_published(
        &self,
        published: &PublishedEvent,
        now: OffsetDateTime,
    ) -> Vec<(String, FcmSendOutcome)> {
        let Some(ref client) = self.client else {
            return Vec::new();
        };
        if published.event.status != EventStatus::Pending {
            return Vec::new();
        }

        let mut results = Vec::new();
        for (device_id, should_send) in &published.should_send_fcm {
            if !should_send {
                continue;
            }
            let Some(device) = self.store.get_device(device_id) else {
                continue;
            };
            if device.revoked {
                continue;
            }
            let Some(token) = device.fcm_token else {
                self.store.record_fcm_audit(
                    now,
                    &device.tailnet_identity,
                    device_id,
                    &published.event.id,
                    "skipped_no_token",
                    Some("missing_fcm_token"),
                );
                eprintln!(
                    "sentinel-gate-core: fcm wakeup skipped_no_token event_id={} device_id={device_id} reason=missing_fcm_token",
                    published.event.id
                );
                continue;
            };

            let outcome = client
                .send_wakeup_with_expiry_and_tier(
                    &token,
                    &published.event.id,
                    Some(&published.event.expiry),
                    Some(published.event.risk),
                    now,
                )
                .await;
            let reason = match &outcome {
                FcmSendOutcome::InvalidToken { reason, .. } => {
                    self.store.invalidate_fcm_token(device_id, &token, now);
                    reason.clone()
                }
                FcmSendOutcome::FailedPermanent { reason, .. } => reason.clone(),
                FcmSendOutcome::FailedTransient { last_error, .. } => Some(last_error.clone()),
                FcmSendOutcome::Sent { .. } => None,
            };

            self.store.record_fcm_audit(
                now,
                &device.tailnet_identity,
                device_id,
                &published.event.id,
                outcome.audit_outcome(),
                reason.as_deref(),
            );
            results.push((device_id.clone(), outcome));
        }

        results
    }

    /// Broadcasts a tier-downgrade security alert push to ALL active registered Android devices (`#460`).
    pub async fn broadcast_tier_override(
        &self,
        alert: &TierOverridePushNotification,
        now: OffsetDateTime,
    ) -> Vec<(String, FcmSendOutcome)> {
        let Some(ref client) = self.client else {
            return Vec::new();
        };
        let mut results = Vec::new();
        for device in self.store.active_devices_all() {
            let Some(token) = device.fcm_token else {
                continue;
            };
            let outcome = client.send_tier_override(&token, alert).await;
            let reason = match &outcome {
                FcmSendOutcome::InvalidToken { reason, .. } => {
                    self.store
                        .invalidate_fcm_token(&device.device_id, &token, now);
                    reason.clone()
                }
                FcmSendOutcome::FailedPermanent { reason, .. } => reason.clone(),
                FcmSendOutcome::FailedTransient { last_error, .. } => Some(last_error.clone()),
                FcmSendOutcome::Sent { .. } => None,
            };
            self.store.record_fcm_audit(
                now,
                &device.tailnet_identity,
                &device.device_id,
                &alert.change_id,
                outcome.audit_outcome(),
                reason.as_deref(),
            );
            results.push((device.device_id.clone(), outcome));
        }
        results
    }
}
