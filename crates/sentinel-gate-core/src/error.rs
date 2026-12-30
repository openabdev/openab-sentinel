use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// Structured fail-closed error returned by `sentinel-gate-core` APIs and handlers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl GateError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    pub fn invalid_public_key(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_public_key", message)
    }

    pub fn invalid_preimage_field(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_preimage_field", message)
    }

    pub fn clock_skew(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "clock_skew", message)
    }

    pub fn rp_id_mismatch(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "rp_id_mismatch", message)
    }

    pub fn invalid_challenge(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_challenge", message)
    }

    pub fn key_id_mismatch(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "key_id_mismatch", message)
    }

    pub fn invalid_signature(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_signature", message)
    }

    pub fn untrusted_peer(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "untrusted_peer", message)
    }

    pub fn unenrolled_device(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "unenrolled_device", message)
    }

    pub fn device_identity_mismatch(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "device_identity_mismatch", message)
    }

    pub fn device_revoked(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "device_revoked", message)
    }

    pub fn simulated_rejected(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "simulated_rejected", message)
    }

    pub fn event_not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "event_not_found", message)
    }

    pub fn device_not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "device_not_found", message)
    }

    pub fn device_already_enrolled(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "device_already_enrolled", message)
    }

    pub fn device_limit_reached(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "device_limit_reached", message)
    }

    pub fn already_resolved(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "already_resolved", message)
    }

    pub fn replay_conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "replay_conflict", message)
    }

    pub fn event_expired(message: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, "event_expired", message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    pub fn unknown_credential(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unknown_credential", message)
    }

    pub fn counter_regression(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "counter_regression", message)
    }

    pub fn owner_presence_required(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "owner_presence_required", message)
    }

    pub fn biometric_step_up_required(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "biometric_step_up_required", message)
    }

    pub fn owner_authorization_required(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "owner_authorization_required",
            message,
        )
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            message,
        )
    }

    pub fn autopilot_tier_locked(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "autopilot_tier_locked", message)
    }

    pub fn user_verification_required(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "user_verification_required",
            message,
        )
    }

    pub fn passkey_not_registered(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "passkey_not_registered", message)
    }

    pub fn step_up_key_not_registered(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "step_up_key_not_registered", message)
    }

    pub fn step_up_deprecated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::GONE, "step_up_deprecated", message)
    }

    pub fn credential_already_registered(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "credential_already_registered",
            message,
        )
    }

    pub fn session_required(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "session_required", message)
    }

    pub fn invalid_session(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_session", message)
    }

    pub fn session_expired(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "session_expired", message)
    }

    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }
}

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.status.as_u16(),
            self.code,
            self.message
        )
    }
}

impl std::error::Error for GateError {}

impl IntoResponse for GateError {
    fn into_response(self) -> Response {
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
            },
        };
        (self.status, Json(body)).into_response()
    }
}
