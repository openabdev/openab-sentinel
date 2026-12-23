//! `libnearpush`: Sentinel Gate pairing, event feed, and signed-decision intake service.
//!
//! Implements the frozen Phase 2-1 API contract (`docs/design/sentinel-gate-api-contract.md`,
//! `openabdev/openab-sentinel#135`, `Refs #126`).

pub mod auth;
pub mod crypto;
pub mod error;
pub mod http;
pub mod store;
pub mod types;

pub use auth::{verify_whois_enforce, PeerIdentity};
pub use crypto::{
    canonical_decision_preimage, decode_x963_p256_public_key, format_rfc3339, parse_rfc3339,
    validate_signed_at, verify_decision_signature, CANONICAL_PREIMAGE_DOMAIN,
    MAX_CLOCK_SKEW_FUTURE_SECS, MAX_CLOCK_SKEW_PAST_SECS,
};
pub use error::GateError;
pub use http::{build_router, PAIRING_COMPLETE_MAX_BYTES};
pub use store::{GateConfig, GateStore, WsPresenceGuard};
pub use types::{
    AuditRecord, DecisionKind, DecisionOutcome, DeviceProfile, EventStatus, GateEvent,
    PairingCompleteRequest, PairingOptionsRequest, PairingOptionsResponse, PublishEventInput,
    RevokeDeviceResponse, RiskLevel, ScanSummary, SignedDecisionRequest, UpdateApnsRequest,
    WellKnownConfig,
};
