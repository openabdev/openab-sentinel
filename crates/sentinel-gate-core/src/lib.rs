//! `sentinel-gate-core`: Sentinel Gate pairing, event feed, and signed-decision intake service.
//!
//! Implements the frozen Phase 2-1 API contract (`docs/design/sentinel-gate-api-contract.md`,
//! `openabdev/openab-sentinel#135`, `Refs #126`) and the versioned Passkey owner-presence
//! + short-lived feed session extension (`openabdev/openab-sentinel#147`).

pub mod apns;
pub mod auth;
pub mod crypto;
pub mod error;
pub mod fcm;
pub mod http;
pub mod store;
pub mod sync;
pub mod types;
pub mod webauthn;

pub use apns::{
    apns_alert_title_for_tier, apns_alert_title_loc_key_for_tier, apns_category_for_tier,
    truncate_collapse_id, validate_apns_environment, validate_apns_token, ApnsClient, ApnsConfig,
    ApnsDispatcher, ApnsEnvironment, ApnsJwtSigner, ApnsSendOutcome, ApnsTierDowngradePayload,
    ApnsWakeupPayload, ApsAlertBody, ApsAlertContent, ApsTierAlertBody, ApsWakeupBody,
    APNS_ALERT_BODY, APNS_ALERT_BODY_LOC_KEY, APNS_ALERT_SOUND, APNS_ALERT_TITLE,
    APNS_ALERT_TITLE_GREEN, APNS_ALERT_TITLE_LOC_KEY, APNS_ALERT_TITLE_LOC_KEY_GREEN,
    APNS_ALERT_TITLE_LOC_KEY_ORANGE, APNS_ALERT_TITLE_LOC_KEY_RED, APNS_ALERT_TITLE_ORANGE,
    APNS_ALERT_TITLE_RED, APNS_CATEGORY, APNS_CATEGORY_GREEN, APNS_CATEGORY_ORANGE,
    APNS_CATEGORY_RED, APNS_COLLAPSE_ID_MAX_BYTES, APNS_JWT_REFRESH_SECS, APNS_PRODUCTION_ENDPOINT,
    APNS_SANDBOX_ENDPOINT, APNS_TOKEN_MAX_LEN, APNS_TOKEN_MIN_LEN, DEFAULT_BASE_BACKOFF,
    DEFAULT_MAX_RETRIES, DEFAULT_REQUEST_TIMEOUT, MAX_APNS_RETRIES,
};
pub use auth::{require_verified_user_peer, verify_whois_enforce, PeerIdentity, PeerPrincipalKind};
pub use crypto::{
    canonical_autopilot_preimage, canonical_decision_preimage, canonical_pairing_preimage,
    canonical_passkey_register_preimage, canonical_step_up_key_pop_preimage,
    canonical_step_up_key_register_device_preimage, canonical_step_up_key_rotate_prev_preimage,
    canonical_tier_override_preimage, canonical_tier_override_step_up_preimage,
    decode_x963_p256_public_key, format_rfc3339, parse_rfc3339, validate_signed_at,
    verify_decision_signature, CANONICAL_AUTOPILOT_DOMAIN, CANONICAL_PAIRING_DOMAIN,
    CANONICAL_PASSKEY_REGISTER_DOMAIN, CANONICAL_PREIMAGE_DOMAIN, CANONICAL_STEP_UP_KEY_POP_DOMAIN,
    CANONICAL_STEP_UP_KEY_REGISTER_DOMAIN, CANONICAL_STEP_UP_KEY_ROTATE_PREV_DOMAIN,
    CANONICAL_TIER_OVERRIDE_DOMAIN, CANONICAL_TIER_OVERRIDE_STEP_UP_DOMAIN,
    MAX_CLOCK_SKEW_FUTURE_SECS, MAX_CLOCK_SKEW_PAST_SECS,
};
pub use error::GateError;
pub use fcm::{
    validate_fcm_token, FcmAndroidConfig, FcmClient, FcmConfig, FcmDispatcher, FcmJwtSigner,
    FcmMessage, FcmNotificationBody, FcmSendOutcome, FcmTierDowngradeData, FcmTierDowngradeMessage,
    FcmTierDowngradePayload, FcmWakeupData, FcmWakeupPayload, FCM_DEFAULT_BASE_BACKOFF,
    FCM_DEFAULT_ENDPOINT, FCM_DEFAULT_MAX_RETRIES, FCM_DEFAULT_REQUEST_TIMEOUT,
    FCM_DEFAULT_TOKEN_URI, FCM_JWT_LIFETIME_SECS, FCM_OAUTH_SCOPE, FCM_TOKEN_MAX_LEN,
    FCM_TOKEN_MIN_LEN, FCM_TOKEN_REFRESH_MARGIN_SECS, MAX_FCM_RETRIES,
};
pub use http::{
    build_router, GateRoute, HEADER_INSTANCE_ID, HEADER_LATEST_CURSOR, HEADER_OLDEST_RETAINED_SEQ,
    HEADER_SYNC_EPOCH, HEADER_SYNC_SEQ, PAIRING_COMPLETE_MAX_BYTES, PASSKEY_COMPLETE_MAX_BYTES,
    WS_IDLE_TIMEOUT, WS_PING_INTERVAL,
};
pub use store::{
    aggregate_stats_from_events, AppliedTierOverride, AutopilotControl, DowngradeAuthorizer,
    GateConfig, GateStore, PublishedEvent, TierOverrideAuditBuilder, TierOverrideBroadcaster,
    TierOverrideControl, TierOverrideUpdateResult, WsPresenceGuard, BROADCAST_CAPACITY,
    DEFAULT_EXPIRY_SWEEP_INTERVAL, DEVICE_STORE_SCHEMA_VERSION, MAX_AUDIT_RECORDS,
    MAX_AUTOPILOT_CHANGES, MAX_DECISIONS, MAX_DEVICES_PER_IDENTITY, MAX_EVENTS,
    MAX_PASSKEY_CHALLENGES_PER_DEVICE, MAX_PASSKEY_CREDENTIALS, MAX_PASSKEY_SESSIONS,
    MAX_PENDING_CHALLENGES, MAX_TIER_OVERRIDE_CHANGES, PAIRING_CHALLENGE_TTL_SECS,
    PASSKEY_CHALLENGE_RATE_WINDOW_SECS, PASSKEY_SESSION_TTL_SECS, PASSKEY_STEP_UP_MAX_AGE_SECS,
    TIER_OVERRIDE_STEP_UP_TTL_SECS,
};
pub use sync::{
    normalize_sync_identity, serialize_bounded_sync_message,
    serialize_bounded_sync_message_with_limit, ClientSyncMessage, DeviceSyncCursor,
    IdentityRetentionReport, RetentionPruneReport, ServerSyncMessage, SnapshotReason,
    SyncBroadcastItem, SyncConfig, SyncError, SyncEventEnvelope, SyncEventKind, SyncHandshake,
    SyncLog, SyncSerializeError, SyncSnapshot, SyncStreamMeta, DEFAULT_DEVICE_STALE_TTL_SECS,
    DEFAULT_RETENTION_AGE_SECS, DEFAULT_RETENTION_MIN_EVENTS, DEFAULT_SNAPSHOT_GAP_THRESHOLD,
    DEFAULT_SYNC_BROADCAST_CAPACITY, DEFAULT_SYNC_IDENTITY, MAX_SYNC_SNAPSHOT_FRAME_BYTES,
    SNAPSHOT_COMPACTION_TRUNCATION_SUFFIX,
};
pub use types::{
    AuditRecord, AutopilotGrantScope, AutopilotMode, AutopilotStatusResponse, BroadcastResult,
    DailyStatsPoint, DecisionKind, DecisionOutcome, DecodedPayload, DeviceProfile, DeviceStepUpKey,
    DisplayLocale, EventStatus, GateEvent, OutcomeCounts, PairingCompleteRequest,
    PairingOptionsRequest, PairingOptionsResponse, PasskeyAuthCompleteRequest,
    PasskeyAuthOptionsRequest, PasskeyAuthOptionsResponse, PasskeyCredentialRecord,
    PasskeyRegisterCompleteRequest, PasskeyRegisterOptionsRequest, PasskeyRegisterOptionsResponse,
    PasskeySessionResponse, PayloadField, PublishEventInput, RegisterStepUpKeyRequest,
    RegisterStepUpKeyResponse, RevokeDeviceResponse, RiskLevel, ScanSummary,
    SignedAutopilotToggleRequest, SignedDecisionRequest, StatsRange, StatsResponse,
    StepUpKeyChallengeRequest, StepUpKeyChallengeResponse, StepUpKeyRotationReason, TierBreakdown,
    TierOverrideActionBinding, TierOverrideAuditInput, TierOverrideDeviceKeyStepUp,
    TierOverrideDirection, TierOverrideEntry, TierOverrideLevel, TierOverridePasskeyAssertion,
    TierOverridePushNotification, TierOverrideStepUpChallengeRequest,
    TierOverrideStepUpChallengeResponse, TierOverridesResponse, UpdateApnsRequest,
    UpdateAutopilotPreferencesRequest, UpdateFcmRequest, UpdateLocaleRequest,
    UpdateTierOverrideRequest, WellKnownConfig, ALLOWED_DISPLAY_LOCALES, CANONICAL_TIER_CATEGORIES,
    DEFAULT_DISPLAY_LOCALE, MAX_STATS_ALL_DAILY_DAYS, MAX_STATS_TZ_OFFSET_MINUTES,
    MIN_STATS_TZ_OFFSET_MINUTES, MISSING_REASON_EN, MISSING_REASON_ZH_HANT,
    TIER_OVERRIDES_SCHEMA_VERSION,
};
