//! APNs wakeup-only push sender (HTTP/2 + ES256 JWT).
//!
//! Design (`openabdev/openab-sentinel#159`, `Refs #126`, `#281`, `#462`):
//! - APNs dispatches high-priority (`apns-push-type: alert`, `apns-priority: 10`)
//!   wake-up alerts carrying only static generic copy (`aps.alert`, `aps.sound`) and
//!   opaque routing metadata (`event_id`).
//!   No card content, repo names, PR titles, action verbs, reasons, request bodies,
//!   or secrets are ever placed in push payloads.
//! - Credentials are injected via `ApnsConfig` (or loaded from environment/secret store
//!   via `ApnsConfig::from_env`). Missing configuration degrades cleanly to disabled mode
//!   without affecting the gate/approval path.
//! - Raw device tokens and `.p8` private keys are never logged or included in `Debug` output.

use std::fmt;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::GateError;
use crate::store::{GateStore, PublishedEvent};
use crate::types::{
    EventStatus, PublishEventInput, RiskLevel, TierOverrideDirection, TierOverridePushNotification,
};

/// Apple APNs production endpoint.
pub const APNS_PRODUCTION_ENDPOINT: &str = "https://api.push.apple.com";

/// Apple APNs sandbox endpoint.
pub const APNS_SANDBOX_ENDPOINT: &str = "https://api.sandbox.push.apple.com";

/// Minimum accepted hex-encoded APNs device token length (16 bytes = 32 hex chars).
pub const APNS_TOKEN_MIN_LEN: usize = 32;

/// Maximum accepted hex-encoded APNs device token length (128 bytes = 256 hex chars).
pub const APNS_TOKEN_MAX_LEN: usize = 256;

/// Maximum UTF-8 byte length for the `apns-collapse-id` header per Apple specification.
pub const APNS_COLLAPSE_ID_MAX_BYTES: usize = 64;

/// Refresh cached APNs provider JWT after 50 minutes (Apple rejects tokens older than 60m).
pub const APNS_JWT_REFRESH_SECS: i64 = 50 * 60;

/// Default maximum retry attempts for transient errors (`429`, `5xx`, network/timeout).
pub const DEFAULT_MAX_RETRIES: usize = 3;

/// Hard upper bound on retry attempts for transient errors so APNs latency stays bounded.
pub const MAX_APNS_RETRIES: usize = 5;

/// Default initial exponential backoff delay between retries.
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_millis(200);

/// Default per-request HTTP timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

static DISABLED_LOG_ONCE: Once = Once::new();

/// Validates and normalizes a hex-encoded APNs device token.
///
/// Rejects empty strings, whitespace, non-hex characters, odd lengths, and tokens
/// outside `[APNS_TOKEN_MIN_LEN, APNS_TOKEN_MAX_LEN]`. Never echoes the raw token
/// in error messages.
pub fn validate_apns_token(token: &str) -> Result<String, GateError> {
    let len = token.len();
    if len == 0 {
        return Err(GateError::invalid_request("apns_token must not be empty"));
    }
    if !(APNS_TOKEN_MIN_LEN..=APNS_TOKEN_MAX_LEN).contains(&len) {
        return Err(GateError::invalid_request(format!(
            "apns_token length must be between {APNS_TOKEN_MIN_LEN} and {APNS_TOKEN_MAX_LEN} hex characters"
        )));
    }
    if !len.is_multiple_of(2) {
        return Err(GateError::invalid_request(
            "apns_token must have an even number of hex characters",
        ));
    }
    if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GateError::invalid_request(
            "apns_token must contain only ASCII hexadecimal characters",
        ));
    }
    Ok(token.to_ascii_lowercase())
}

/// Validates and normalizes the APNs environment (`"production"` or `"sandbox"`).
pub fn validate_apns_environment(env: &str) -> Result<String, GateError> {
    let norm = env.trim().to_ascii_lowercase();
    match norm.as_str() {
        "production" | "sandbox" => Ok(norm),
        _ => Err(GateError::invalid_request(
            "apns_environment must be \"production\" or \"sandbox\"",
        )),
    }
}

/// Target APNs environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApnsEnvironment {
    Production,
    Sandbox,
}

impl ApnsEnvironment {
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Production => APNS_PRODUCTION_ENDPOINT,
            Self::Sandbox => APNS_SANDBOX_ENDPOINT,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Sandbox => "sandbox",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, GateError> {
        match validate_apns_environment(raw)?.as_str() {
            "production" => Ok(Self::Production),
            "sandbox" => Ok(Self::Sandbox),
            _ => unreachable!(),
        }
    }
}

/// Configuration for the APNs HTTP/2 push sender.
///
/// `private_key_pkcs8_pem` is redacted in `Debug` output so keys never leak into logs.
#[derive(Clone)]
pub struct ApnsConfig {
    pub key_id: String,
    pub team_id: String,
    pub bundle_id: String,
    pub private_key_pkcs8_pem: String,
    pub environment: ApnsEnvironment,
    /// Optional base URL override (used for mock APNs servers in tests).
    pub endpoint_override: Option<String>,
    pub max_retries: usize,
    pub base_backoff: Duration,
    pub request_timeout: Duration,
}

impl fmt::Debug for ApnsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApnsConfig")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .field("bundle_id", &self.bundle_id)
            .field("private_key_pkcs8_pem", &"<redacted>")
            .field("environment", &self.environment)
            .field("endpoint_override", &self.endpoint_override)
            .field("max_retries", &self.max_retries)
            .field("base_backoff", &self.base_backoff)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl ApnsConfig {
    pub fn new(
        key_id: impl Into<String>,
        team_id: impl Into<String>,
        bundle_id: impl Into<String>,
        private_key_pkcs8_pem: impl Into<String>,
        environment: ApnsEnvironment,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            team_id: team_id.into(),
            bundle_id: bundle_id.into(),
            private_key_pkcs8_pem: private_key_pkcs8_pem.into(),
            environment,
            endpoint_override: None,
            max_retries: DEFAULT_MAX_RETRIES,
            base_backoff: DEFAULT_BASE_BACKOFF,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    pub fn with_endpoint_override(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint_override = Some(endpoint.into());
        self
    }

    pub fn with_retry_policy(mut self, max_retries: usize, base_backoff: Duration) -> Self {
        self.max_retries = max_retries.min(MAX_APNS_RETRIES);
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
            .unwrap_or_else(|| self.environment.endpoint())
            .trim_end_matches('/')
    }

    /// Loads APNs configuration from environment variables.
    ///
    /// Required variables:
    /// - `SENTINEL_APNS_KEY_ID`
    /// - `SENTINEL_APNS_TEAM_ID`
    /// - `SENTINEL_APNS_BUNDLE_ID`
    /// - `SENTINEL_APNS_KEY_PEM` or `SENTINEL_APNS_KEY_PATH`
    ///
    /// Optional:
    /// - `SENTINEL_APNS_ENV` (`production` default, or `sandbox`)
    ///
    /// Returns `Ok(None)` when APNs configuration is absent so the daemon degrades cleanly.
    pub fn from_env() -> Result<Option<Self>, GateError> {
        let key_id = std::env::var("SENTINEL_APNS_KEY_ID").ok();
        let team_id = std::env::var("SENTINEL_APNS_TEAM_ID").ok();
        let bundle_id = std::env::var("SENTINEL_APNS_BUNDLE_ID").ok();
        let key_pem = std::env::var("SENTINEL_APNS_KEY_PEM").ok();
        let key_path = std::env::var("SENTINEL_APNS_KEY_PATH").ok();

        let (Some(key_id), Some(team_id), Some(bundle_id)) = (key_id, team_id, bundle_id) else {
            return Ok(None);
        };
        if key_id.trim().is_empty() || team_id.trim().is_empty() || bundle_id.trim().is_empty() {
            return Ok(None);
        }

        let pem = match (key_pem, key_path) {
            (Some(p), _) if !p.trim().is_empty() => p,
            (_, Some(path)) if !path.trim().is_empty() => {
                std::fs::read_to_string(&path).map_err(|_| {
                    GateError::internal_error(
                        "failed to read APNs private key from configured path",
                    )
                })?
            }
            _ => return Ok(None),
        };

        let env = match std::env::var("SENTINEL_APNS_ENV") {
            Ok(raw) if !raw.trim().is_empty() => ApnsEnvironment::parse(&raw)?,
            _ => ApnsEnvironment::Production,
        };

        Ok(Some(Self::new(
            key_id.trim(),
            team_id.trim(),
            bundle_id.trim(),
            pem,
            env,
        )))
    }
}

/// Static generic APNs alert title (neutral fallback). Never contains card content or secrets.
pub const APNS_ALERT_TITLE: &str = "Sentinel";

/// Static generic APNs alert title for Green tier cards (`#482`). Never contains card content or secrets.
pub const APNS_ALERT_TITLE_GREEN: &str = "🟢 Sentinel · Green";

/// Static generic APNs alert title for Orange tier cards (`#482`). Never contains card content or secrets.
pub const APNS_ALERT_TITLE_ORANGE: &str = "🟠 Sentinel · Orange";

/// Static generic APNs alert title for Red tier cards (`#482`). Never contains card content or secrets.
pub const APNS_ALERT_TITLE_RED: &str = "🔴 Sentinel · Red";

/// Static generic APNs alert body. Never contains card content or secrets.
pub const APNS_ALERT_BODY: &str = "New approval request";

/// iOS `Localizable.strings` key for the neutral APNs alert title (`#482`).
pub const APNS_ALERT_TITLE_LOC_KEY: &str = "notif_wakeup_title";

/// iOS `Localizable.strings` key for the Green tier APNs alert title (`#482`).
pub const APNS_ALERT_TITLE_LOC_KEY_GREEN: &str = "notif_wakeup_title_green";

/// iOS `Localizable.strings` key for the Orange tier APNs alert title (`#482`).
pub const APNS_ALERT_TITLE_LOC_KEY_ORANGE: &str = "notif_wakeup_title_orange";

/// iOS `Localizable.strings` key for the Red tier APNs alert title (`#482`).
pub const APNS_ALERT_TITLE_LOC_KEY_RED: &str = "notif_wakeup_title_red";

/// iOS `Localizable.strings` key for the generic APNs alert body (`#482`).
pub const APNS_ALERT_BODY_LOC_KEY: &str = "notif_wakeup_body";

/// Default APNs alert sound.
pub const APNS_ALERT_SOUND: &str = "default";

/// iOS `UNNotificationCategory` identifier for neutral wake-up notifications (`#281`).
pub const APNS_CATEGORY: &str = "sentinel_approval_wakeup";

/// iOS `UNNotificationCategory` identifier for Green tier wake-up notifications (`#281`).
pub const APNS_CATEGORY_GREEN: &str = "sentinel_approval_wakeup_green";

/// iOS `UNNotificationCategory` identifier for Orange tier wake-up notifications (`#281`).
pub const APNS_CATEGORY_ORANGE: &str = "sentinel_approval_wakeup_orange";

/// iOS `UNNotificationCategory` identifier for Red tier wake-up notifications (`#281`).
pub const APNS_CATEGORY_RED: &str = "sentinel_approval_wakeup_red";

/// Returns the static generic APNs alert title fallback for an optional risk tier (`#482`).
/// Missing tier falls back cleanly to [`APNS_ALERT_TITLE`].
pub fn apns_alert_title_for_tier(tier: Option<RiskLevel>) -> &'static str {
    match tier {
        Some(RiskLevel::None) => APNS_ALERT_TITLE_GREEN,
        Some(RiskLevel::Orange) => APNS_ALERT_TITLE_ORANGE,
        Some(RiskLevel::Red) => APNS_ALERT_TITLE_RED,
        None => APNS_ALERT_TITLE,
    }
}

/// Returns the iOS `Localizable.strings` `title-loc-key` for an optional risk tier (`#482`).
/// Ensures remote APNs banners match iOS local notification copy across locales (`en`, `zh-Hant`).
pub fn apns_alert_title_loc_key_for_tier(tier: Option<RiskLevel>) -> &'static str {
    match tier {
        Some(RiskLevel::None) => APNS_ALERT_TITLE_LOC_KEY_GREEN,
        Some(RiskLevel::Orange) => APNS_ALERT_TITLE_LOC_KEY_ORANGE,
        Some(RiskLevel::Red) => APNS_ALERT_TITLE_LOC_KEY_RED,
        None => APNS_ALERT_TITLE_LOC_KEY,
    }
}

/// Returns the iOS `UNNotificationCategory` identifier for an optional risk tier (`#281`).
/// Matching this value in `aps.category` lets iOS apply `.hiddenPreviewsShowTitle` and the
/// tier-labeled `hiddenPreviewsBodyPlaceholder` on the lock screen when previews are hidden.
pub fn apns_category_for_tier(tier: Option<RiskLevel>) -> &'static str {
    match tier {
        Some(RiskLevel::None) => APNS_CATEGORY_GREEN,
        Some(RiskLevel::Orange) => APNS_CATEGORY_ORANGE,
        Some(RiskLevel::Red) => APNS_CATEGORY_RED,
        None => APNS_CATEGORY,
    }
}

/// Alert-type APNs wakeup payload (`apns-push-type: alert`, `apns-priority: 10`).
/// Contains only static generic copy (`aps.alert`, `aps.sound`) and non-sensitive
/// routing/display metadata (`event_id`, `final_tier`); zero sensitive approval details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApnsWakeupPayload {
    pub aps: ApsWakeupBody,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_tier: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApsAlertBody {
    pub title: String,
    pub body: String,
    #[serde(rename = "title-loc-key")]
    pub title_loc_key: String,
    #[serde(rename = "loc-key")]
    pub loc_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApsWakeupBody {
    pub alert: ApsAlertBody,
    pub sound: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
}

impl ApnsWakeupPayload {
    pub fn wakeup(event_id: impl Into<String>) -> Self {
        Self::wakeup_with_tier(event_id, None)
    }

    pub fn wakeup_with_tier(event_id: impl Into<String>, tier: Option<RiskLevel>) -> Self {
        Self {
            aps: ApsWakeupBody {
                alert: ApsAlertBody {
                    title: apns_alert_title_for_tier(tier).to_string(),
                    body: APNS_ALERT_BODY.to_string(),
                    title_loc_key: apns_alert_title_loc_key_for_tier(tier).to_string(),
                    loc_key: APNS_ALERT_BODY_LOC_KEY.to_string(),
                },
                sound: APNS_ALERT_SOUND.to_string(),
                category: apns_category_for_tier(tier).to_string(),
            },
            event_id: event_id.into(),
            final_tier: tier.map(|t| t.final_tier().to_string()),
        }
    }
}

impl Default for ApnsWakeupPayload {
    fn default() -> Self {
        Self::wakeup(String::new())
    }
}

/// Zero-secret alert push payload broadcast to all registered iOS devices on tier downgrade (`#460`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApnsTierDowngradePayload {
    pub aps: ApsTierAlertBody,
    pub kind: String,
    pub change_id: String,
    pub category: String,
    pub old_tier: String,
    pub new_tier: String,
    pub acting_device: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApsTierAlertBody {
    pub alert: ApsAlertContent,
    pub sound: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApsAlertContent {
    pub title: String,
    pub body: String,
}

impl ApnsTierDowngradePayload {
    pub fn from_notification(alert: &TierOverridePushNotification) -> Self {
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
            aps: ApsTierAlertBody {
                alert: ApsAlertContent {
                    title: title.to_string(),
                    body,
                },
                sound: "default".to_string(),
            },
            kind: kind.to_string(),
            change_id: alert.change_id.clone(),
            category: alert.category.clone(),
            old_tier: alert.old_tier.as_str().to_string(),
            new_tier: alert.new_tier.as_str().to_string(),
            acting_device: alert.acting_device_label.clone(),
        }
    }
}

/// Outcome of a single APNs wakeup push attempt (including bounded retries).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApnsSendOutcome {
    Sent {
        status: u16,
        apns_id: Option<String>,
        attempts: usize,
    },
    /// Apple reported the device token is no longer valid (`410` or `400 BadDeviceToken`).
    Unregistered {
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
    /// Dispatch skipped because the device's registered `apns_environment` is unset
    /// or does not match the sender's configured environment.
    SkippedEnvMismatch {
        configured: &'static str,
        device_env: Option<String>,
    },
}

impl ApnsSendOutcome {
    pub fn audit_outcome(&self) -> &'static str {
        match self {
            Self::Sent { .. } => "sent",
            Self::Unregistered { .. } => "unregistered",
            Self::FailedPermanent { .. } => "failed_permanent",
            Self::FailedTransient { .. } => "failed_transient",
            Self::SkippedEnvMismatch { .. } => "skipped_env_mismatch",
        }
    }
}

#[derive(Deserialize)]
struct ApnsErrorBody {
    reason: Option<String>,
}

struct CachedJwt {
    token: String,
    issued_at_unix: i64,
}

/// ES256 provider-token JWT signer with 50-minute in-memory caching.
pub struct ApnsJwtSigner {
    key_id: String,
    team_id: String,
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
    cache: Mutex<Option<CachedJwt>>,
}

impl ApnsJwtSigner {
    pub fn from_pem(key_id: String, team_id: String, pkcs8_pem: &str) -> Result<Self, GateError> {
        if key_id.trim().is_empty() || team_id.trim().is_empty() {
            return Err(GateError::invalid_request(
                "APNs key_id and team_id must not be empty",
            ));
        }
        let der = decode_pkcs8_pem(pkcs8_pem)?;
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
            .map_err(|_| {
                GateError::invalid_request(
                    "APNs private key must be a valid PKCS#8 EC P-256 (.p8) key",
                )
            })?;
        Ok(Self {
            key_id,
            team_id,
            key_pair,
            rng,
            cache: Mutex::new(None),
        })
    }

    /// Returns a valid ES256 JWT for `now_unix`, reusing the cached token until refresh window.
    pub fn token_at(&self, now_unix: i64) -> Result<String, GateError> {
        let mut cache = self.cache.lock().expect("APNs JWT cache lock poisoned");
        if let Some(ref entry) = *cache {
            if now_unix >= entry.issued_at_unix
                && (now_unix - entry.issued_at_unix) < APNS_JWT_REFRESH_SECS
            {
                return Ok(entry.token.clone());
            }
        }

        let header = serde_json::json!({
            "alg": "ES256",
            "kid": self.key_id,
        });
        let claims = serde_json::json!({
            "iss": self.team_id,
            "iat": now_unix,
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header)
                .map_err(|_| GateError::internal_error("failed to encode JWT header"))?,
        );
        let claims_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&claims)
                .map_err(|_| GateError::internal_error("failed to encode JWT claims"))?,
        );
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| GateError::internal_error("failed to sign APNs ES256 JWT"))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        let jwt = format!("{signing_input}.{sig_b64}");
        *cache = Some(CachedJwt {
            token: jwt.clone(),
            issued_at_unix: now_unix,
        });
        Ok(jwt)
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
            "APNs private key must contain a PKCS#8 PEM PRIVATE KEY block",
        ));
    }
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| GateError::invalid_request("APNs private key PEM base64 decoding failed"))
}

/// Truncates `collapse_id` to at most `APNS_COLLAPSE_ID_MAX_BYTES` on a valid UTF-8 boundary.
pub fn truncate_collapse_id(event_id: &str) -> &str {
    if event_id.len() <= APNS_COLLAPSE_ID_MAX_BYTES {
        return event_id;
    }
    let mut end = APNS_COLLAPSE_ID_MAX_BYTES;
    while !event_id.is_char_boundary(end) {
        end -= 1;
    }
    &event_id[..end]
}

/// HTTP/2 APNs wakeup push client.
pub struct ApnsClient {
    http: reqwest::Client,
    endpoint: String,
    bundle_id: String,
    environment: ApnsEnvironment,
    signer: ApnsJwtSigner,
    max_retries: usize,
    base_backoff: Duration,
}

impl ApnsClient {
    pub fn new(config: ApnsConfig) -> Result<Self, GateError> {
        if config.bundle_id.trim().is_empty() {
            return Err(GateError::invalid_request(
                "APNs bundle_id must not be empty",
            ));
        }
        let signer = ApnsJwtSigner::from_pem(
            config.key_id.clone(),
            config.team_id.clone(),
            &config.private_key_pkcs8_pem,
        )?;
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|_| GateError::internal_error("failed to initialize APNs HTTP client"))?;
        Ok(Self {
            http,
            endpoint: config.endpoint().to_string(),
            bundle_id: config.bundle_id,
            environment: config.environment,
            signer,
            max_retries: config.max_retries.min(MAX_APNS_RETRIES),
            base_backoff: config.base_backoff,
        })
    }

    /// Configured APNs target environment for this client.
    pub fn environment(&self) -> ApnsEnvironment {
        self.environment
    }

    /// Sends a high-priority static-copy alert push for `event_id` to `device_token`.
    ///
    /// Never logs `device_token` or provider private key material.
    pub async fn send_wakeup(&self, device_token: &str, event_id: &str) -> ApnsSendOutcome {
        self.send_wakeup_with_tier(device_token, event_id, None)
            .await
    }

    /// Sends a high-priority static-copy alert push for `event_id` with optional risk tier
    /// (`"green"` | `"orange"` | `"red"`) to `device_token` (`#482`).
    ///
    /// Never logs `device_token` or provider private key material.
    pub async fn send_wakeup_with_tier(
        &self,
        device_token: &str,
        event_id: &str,
        tier: Option<RiskLevel>,
    ) -> ApnsSendOutcome {
        let token = match validate_apns_token(device_token) {
            Ok(t) => t,
            Err(_) => {
                return ApnsSendOutcome::FailedPermanent {
                    status: 400,
                    reason: Some("invalid_local_token".to_string()),
                    attempts: 0,
                };
            }
        };
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let jwt = match self.signer.token_at(now_unix) {
            Ok(j) => j,
            Err(err) => {
                return ApnsSendOutcome::FailedPermanent {
                    status: 500,
                    reason: Some(err.code.to_string()),
                    attempts: 0,
                };
            }
        };

        let url = format!("{}/3/device/{token}", self.endpoint);
        let collapse_id = truncate_collapse_id(event_id);
        let body = match serde_json::to_vec(&ApnsWakeupPayload::wakeup_with_tier(event_id, tier)) {
            Ok(b) => b,
            Err(_) => {
                return ApnsSendOutcome::FailedPermanent {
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
                .header("authorization", format!("bearer {jwt}"))
                .header("apns-topic", &self.bundle_id)
                .header("apns-push-type", "alert")
                .header("apns-priority", "10")
                .header("apns-collapse-id", collapse_id)
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;

            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let apns_id = resp
                        .headers()
                        .get("apns-id")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());

                    if (200..300).contains(&status) {
                        return ApnsSendOutcome::Sent {
                            status,
                            apns_id,
                            attempts: attempt,
                        };
                    }

                    let reason = resp
                        .bytes()
                        .await
                        .ok()
                        .and_then(|b| serde_json::from_slice::<ApnsErrorBody>(&b).ok())
                        .and_then(|parsed| parsed.reason);

                    if status == 410
                        || (status == 400 && reason.as_deref() == Some("BadDeviceToken"))
                    {
                        return ApnsSendOutcome::Unregistered {
                            status,
                            reason,
                            attempts: attempt,
                        };
                    }

                    if status == 429 || (500..600).contains(&status) {
                        last_status = Some(status);
                        last_error = reason.unwrap_or_else(|| format!("http_{status}"));
                    } else {
                        return ApnsSendOutcome::FailedPermanent {
                            status,
                            reason,
                            attempts: attempt,
                        };
                    }
                }
                Err(err) => {
                    last_status = None;
                    last_error = if err.is_timeout() {
                        "timeout".to_string()
                    } else {
                        "transport_error".to_string()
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

        ApnsSendOutcome::FailedTransient {
            last_status,
            last_error,
            attempts: total_attempts,
        }
    }

    /// Sends a zero-secret tier-downgrade security alert push to `device_token` (`#460`).
    pub async fn send_tier_override(
        &self,
        device_token: &str,
        alert: &TierOverridePushNotification,
    ) -> ApnsSendOutcome {
        let token = match validate_apns_token(device_token) {
            Ok(t) => t,
            Err(_) => {
                return ApnsSendOutcome::FailedPermanent {
                    status: 400,
                    reason: Some("invalid_local_token".to_string()),
                    attempts: 0,
                };
            }
        };
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let jwt = match self.signer.token_at(now_unix) {
            Ok(j) => j,
            Err(err) => {
                return ApnsSendOutcome::FailedPermanent {
                    status: 500,
                    reason: Some(err.code.to_string()),
                    attempts: 0,
                };
            }
        };
        let url = format!("{}/3/device/{token}", self.endpoint);
        let collapse_id = truncate_collapse_id(&alert.change_id);
        let body = match serde_json::to_vec(&ApnsTierDowngradePayload::from_notification(alert)) {
            Ok(b) => b,
            Err(_) => {
                return ApnsSendOutcome::FailedPermanent {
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
                .header("authorization", format!("bearer {jwt}"))
                .header("apns-topic", &self.bundle_id)
                .header("apns-push-type", "alert")
                .header("apns-priority", "10")
                .header("apns-collapse-id", collapse_id)
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await;
            match res {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let apns_id = resp
                        .headers()
                        .get("apns-id")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    if (200..300).contains(&status) {
                        return ApnsSendOutcome::Sent {
                            status,
                            apns_id,
                            attempts: attempt,
                        };
                    }
                    let reason = resp
                        .bytes()
                        .await
                        .ok()
                        .and_then(|b| serde_json::from_slice::<ApnsErrorBody>(&b).ok())
                        .and_then(|parsed| parsed.reason);
                    if status == 410
                        || (status == 400 && reason.as_deref() == Some("BadDeviceToken"))
                    {
                        return ApnsSendOutcome::Unregistered {
                            status,
                            reason,
                            attempts: attempt,
                        };
                    }
                    if status == 429 || (500..600).contains(&status) {
                        last_status = Some(status);
                        last_error = reason.unwrap_or_else(|| format!("http_{status}"));
                    } else {
                        return ApnsSendOutcome::FailedPermanent {
                            status,
                            reason,
                            attempts: attempt,
                        };
                    }
                }
                Err(err) => {
                    last_status = None;
                    last_error = if err.is_timeout() {
                        "timeout".to_string()
                    } else {
                        "transport_error".to_string()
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
        ApnsSendOutcome::FailedTransient {
            last_status,
            last_error,
            attempts: total_attempts,
        }
    }
}

/// Coordinates APNs wakeup pushes with `GateStore` presence suppression and token hygiene.
///
/// When constructed with `None` config, logs once and cleanly disables pushes while keeping
/// the entire gate/approval path unaffected.
#[derive(Clone)]
pub struct ApnsDispatcher {
    store: GateStore,
    client: Option<Arc<ApnsClient>>,
}

impl ApnsDispatcher {
    pub fn new(store: GateStore, config: Option<ApnsConfig>) -> Result<Self, GateError> {
        let client = match config {
            Some(cfg) => Some(Arc::new(ApnsClient::new(cfg)?)),
            None => {
                DISABLED_LOG_ONCE.call_once(|| {
                    eprintln!(
                        "sentinel-gate-core: APNs push disabled (missing APNs configuration); gate/approval flow continues unaffected"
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
                "sentinel-gate-core: APNs push disabled (missing APNs configuration); gate/approval flow continues unaffected"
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

    /// Atomically publishes an event and dispatches wakeup-only APNs pushes to all
    /// active devices of the owning identity with a registered token (regardless of WS state).
    pub async fn publish_and_notify(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<(PublishedEvent, Vec<(String, ApnsSendOutcome)>), GateError> {
        let published = self.store.publish_event_atomic(input, now)?;
        let outcomes = self.notify_published(&published, now).await;
        Ok((published, outcomes))
    }

    /// Dispatches wakeup-only APNs pushes for an already-published event according to
    /// the atomic `should_send_apns` eligibility map.
    pub async fn notify_published(
        &self,
        published: &PublishedEvent,
        now: OffsetDateTime,
    ) -> Vec<(String, ApnsSendOutcome)> {
        let Some(ref client) = self.client else {
            return Vec::new();
        };
        if published.event.status != EventStatus::Pending {
            return Vec::new();
        }

        let mut results = Vec::new();
        for (device_id, should_send) in &published.should_send_apns {
            if !should_send {
                continue;
            }
            let Some(device) = self.store.get_device(device_id) else {
                continue;
            };
            if device.revoked {
                continue;
            }
            let Some(token) = device.apns_token else {
                self.store.record_apns_audit(
                    now,
                    &device.tailnet_identity,
                    device_id,
                    &published.event.id,
                    "skipped_no_token",
                    Some("missing_apns_token"),
                );
                eprintln!(
                    "sentinel-gate-core: apns wakeup skipped_no_token event_id={} device_id={device_id} reason=missing_apns_token",
                    published.event.id
                );
                continue;
            };

            let env_matches = device
                .apns_environment
                .as_deref()
                .and_then(|raw| ApnsEnvironment::parse(raw).ok())
                .map(|dev_env| dev_env == client.environment())
                .unwrap_or(false);
            if !env_matches {
                let outcome = ApnsSendOutcome::SkippedEnvMismatch {
                    configured: client.environment().as_str(),
                    device_env: device.apns_environment.clone(),
                };
                self.store.record_apns_audit(
                    now,
                    &device.tailnet_identity,
                    device_id,
                    &published.event.id,
                    outcome.audit_outcome(),
                    Some("env_mismatch"),
                );
                results.push((device_id.clone(), outcome));
                continue;
            }

            let outcome = client
                .send_wakeup_with_tier(&token, &published.event.id, Some(published.event.risk))
                .await;
            let reason = match &outcome {
                ApnsSendOutcome::Unregistered { reason, .. } => {
                    self.store.invalidate_apns_token(device_id, &token, now);
                    reason.clone()
                }
                ApnsSendOutcome::FailedPermanent { reason, .. } => reason.clone(),
                ApnsSendOutcome::FailedTransient { last_error, .. } => Some(last_error.clone()),
                ApnsSendOutcome::Sent { .. } => None,
                ApnsSendOutcome::SkippedEnvMismatch { .. } => Some("env_mismatch".to_string()),
            };

            self.store.record_apns_audit(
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

    /// Broadcasts a tier-downgrade security alert push to ALL active registered iOS devices (`#460`).
    pub async fn broadcast_tier_override(
        &self,
        alert: &TierOverridePushNotification,
        now: OffsetDateTime,
    ) -> Vec<(String, ApnsSendOutcome)> {
        let Some(ref client) = self.client else {
            return Vec::new();
        };
        let mut results = Vec::new();
        for device in self.store.active_devices_all() {
            let Some(token) = device.apns_token else {
                continue;
            };
            let env_matches = device
                .apns_environment
                .as_deref()
                .and_then(|raw| ApnsEnvironment::parse(raw).ok())
                .map(|dev_env| dev_env == client.environment())
                .unwrap_or(false);
            if !env_matches {
                let outcome = ApnsSendOutcome::SkippedEnvMismatch {
                    configured: client.environment().as_str(),
                    device_env: device.apns_environment.clone(),
                };
                self.store.record_apns_audit(
                    now,
                    &device.tailnet_identity,
                    &device.device_id,
                    &alert.change_id,
                    outcome.audit_outcome(),
                    Some("env_mismatch"),
                );
                results.push((device.device_id.clone(), outcome));
                continue;
            }
            let outcome = client.send_tier_override(&token, alert).await;
            let reason = match &outcome {
                ApnsSendOutcome::Unregistered { reason, .. } => {
                    self.store
                        .invalidate_apns_token(&device.device_id, &token, now);
                    reason.clone()
                }
                ApnsSendOutcome::FailedPermanent { reason, .. } => reason.clone(),
                ApnsSendOutcome::FailedTransient { last_error, .. } => Some(last_error.clone()),
                ApnsSendOutcome::Sent { .. } => None,
                ApnsSendOutcome::SkippedEnvMismatch { .. } => Some("env_mismatch".to_string()),
            };
            self.store.record_apns_audit(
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
