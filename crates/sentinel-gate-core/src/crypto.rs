use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::agreement::{
    agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey as AgreementPublicKey, ECDH_P256,
};
use ring::rand::SystemRandom;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::error::GateError;
use crate::types::DecisionKind;

/// Domain separation prefix for the frozen canonical decision preimage.
pub const CANONICAL_PREIMAGE_DOMAIN: &str = "sentinel-gate-decision-v1";

/// Domain separation prefix for the pairing proof-of-possession preimage.
pub const CANONICAL_PAIRING_DOMAIN: &str = "sentinel-gate-pairing-v1";

/// Domain separation prefix for Passkey registration device-key PoP preimage.
pub const CANONICAL_PASSKEY_REGISTER_DOMAIN: &str = "sentinel-gate-passkey-register-v1";

/// Domain separation prefix for signed Autopilot mode toggle requests (`#296`).
pub const CANONICAL_AUTOPILOT_DOMAIN: &str = "sentinel-gate-autopilot-v1";

/// Domain separation prefix for signed tier override mutations (`#460`).
pub const CANONICAL_TIER_OVERRIDE_DOMAIN: &str = "sentinel-gate-tier-override-v1";

/// Domain separation prefix for challenge-bound device-key step-up proofs on tier downgrades (`#547`).
pub const CANONICAL_TIER_OVERRIDE_STEP_UP_DOMAIN: &str = "sentinel-gate-tier-override-step-up-v1";

/// Domain separation prefix for authenticating dedicated step-up key registration with the enrolled device key (`#547`).
pub const CANONICAL_STEP_UP_KEY_REGISTER_DOMAIN: &str = "sentinel-gate-step-up-key-register-v1";

/// Domain separation prefix for dedicated step-up key proof-of-possession during registration (`#547`).
pub const CANONICAL_STEP_UP_KEY_POP_DOMAIN: &str = "sentinel-gate-step-up-key-pop-v1";

/// Domain separation prefix for previous step-up key co-signature during voluntary rotation (`#547`).
pub const CANONICAL_STEP_UP_KEY_ROTATE_PREV_DOMAIN: &str =
    "sentinel-gate-step-up-key-rotate-prev-v1";

/// Maximum allowed clock skew into the future for `signed_at` (seconds).
pub const MAX_CLOCK_SKEW_FUTURE_SECS: i64 = 60;

/// Maximum allowed clock skew into the past for `signed_at` (seconds).
pub const MAX_CLOCK_SKEW_PAST_SECS: i64 = 300;

/// Validates a single canonical preimage field: must be non-empty and contain no `\n` or `\r`.
pub fn validate_preimage_field(name: &str, value: &str) -> Result<(), GateError> {
    if value.is_empty() {
        return Err(GateError::invalid_preimage_field(format!(
            "preimage field '{name}' must not be empty"
        )));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err(GateError::invalid_preimage_field(format!(
            "preimage field '{name}' must not contain CR or LF"
        )));
    }
    Ok(())
}

/// Builds the frozen domain-separated UTF-8 canonical decision preimage with trailing `\n`.
///
/// ```text
/// sentinel-gate-decision-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {key_id}\n
/// {decision_id}\n
/// {event_id}\n
/// {decision}\n
/// {signed_at}\n
/// ```
pub fn canonical_decision_preimage(
    rp_id: &str,
    device_id: &str,
    key_id: &str,
    decision_id: &str,
    event_id: &str,
    decision: DecisionKind,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("decision_id", decision_id)?;
    validate_preimage_field("event_id", event_id)?;
    validate_preimage_field("signed_at", signed_at)?;

    let decision_str = decision.as_str();
    Ok(format!(
        "{CANONICAL_PREIMAGE_DOMAIN}\n{rp_id}\n{device_id}\n{key_id}\n{decision_id}\n{event_id}\n{decision_str}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical preimage for an Autopilot mode toggle (`#296`):
///
/// ```text
/// sentinel-gate-autopilot-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {key_id}\n
/// {change_id}\n
/// {mode}\n
/// {signed_at}\n
/// ```
pub fn canonical_autopilot_preimage(
    rp_id: &str,
    device_id: &str,
    key_id: &str,
    change_id: &str,
    mode: crate::types::AutopilotMode,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("change_id", change_id)?;
    validate_preimage_field("signed_at", signed_at)?;

    let mode_str = mode.as_str();
    Ok(format!(
        "{CANONICAL_AUTOPILOT_DOMAIN}\n{rp_id}\n{device_id}\n{key_id}\n{change_id}\n{mode_str}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical preimage for a tier override update (`#460`):
///
/// ```text
/// sentinel-gate-tier-override-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {key_id}\n
/// {change_id}\n
/// {category}\n
/// {target}\n
/// {signed_at}\n
/// ```
/// where `{target}` is `"green"`, `"orange"`, `"red"`, or `"default"` when resetting to default.
pub fn canonical_tier_override_preimage(
    rp_id: &str,
    device_id: &str,
    key_id: &str,
    change_id: &str,
    category: &str,
    target: &str,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("change_id", change_id)?;
    validate_preimage_field("category", category)?;
    validate_preimage_field("target", target)?;
    validate_preimage_field("signed_at", signed_at)?;

    Ok(format!(
        "{CANONICAL_TIER_OVERRIDE_DOMAIN}\n{rp_id}\n{device_id}\n{key_id}\n{change_id}\n{category}\n{target}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical preimage for a challenge-bound dedicated
/// step-up key signature authorizing a tier downgrade (`#547`):
///
/// ```text
/// sentinel-gate-tier-override-step-up-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {step_up_key_id}\n
/// {change_id}\n
/// {category}\n
/// {target}\n
/// {challenge}\n
/// ```
/// where `{target}` is `"green"`, `"orange"`, `"red"`, or `"default"` when resetting to default.
pub fn canonical_tier_override_step_up_preimage(
    rp_id: &str,
    device_id: &str,
    step_up_key_id: &str,
    change_id: &str,
    category: &str,
    target: &str,
    challenge: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("step_up_key_id", step_up_key_id)?;
    validate_preimage_field("change_id", change_id)?;
    validate_preimage_field("category", category)?;
    validate_preimage_field("target", target)?;
    validate_preimage_field("challenge", challenge)?;

    Ok(format!(
        "{CANONICAL_TIER_OVERRIDE_STEP_UP_DOMAIN}\n{rp_id}\n{device_id}\n{step_up_key_id}\n{change_id}\n{category}\n{target}\n{challenge}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical preimage signed by the existing enrolled device
/// key to authorize registration or rotation of a dedicated biometric-bound step-up key (`#547`):
///
/// ```text
/// sentinel-gate-step-up-key-register-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {key_id}\n
/// {step_up_key_id}\n
/// {step_up_public_key_x963_b64}\n
/// {challenge}\n
/// {rotation_reason}\n
/// {signed_at}\n
/// ```
/// where `{rotation_reason}` is `"initial"`, `"voluntary"`, or `"invalidation_recovery"`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_step_up_key_register_device_preimage(
    rp_id: &str,
    device_id: &str,
    key_id: &str,
    step_up_key_id: &str,
    step_up_public_key_x963_b64: &str,
    challenge: &str,
    rotation_reason: &str,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("step_up_key_id", step_up_key_id)?;
    validate_preimage_field("step_up_public_key_x963_b64", step_up_public_key_x963_b64)?;
    validate_preimage_field("challenge", challenge)?;
    validate_preimage_field("rotation_reason", rotation_reason)?;
    validate_preimage_field("signed_at", signed_at)?;

    Ok(format!(
        "{CANONICAL_STEP_UP_KEY_REGISTER_DOMAIN}\n{rp_id}\n{device_id}\n{key_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{rotation_reason}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical proof-of-possession preimage signed by the NEW
/// dedicated biometric-bound step-up key during registration or rotation (`#547`):
///
/// ```text
/// sentinel-gate-step-up-key-pop-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {step_up_key_id}\n
/// {step_up_public_key_x963_b64}\n
/// {challenge}\n
/// {signed_at}\n
/// ```
pub fn canonical_step_up_key_pop_preimage(
    rp_id: &str,
    device_id: &str,
    step_up_key_id: &str,
    step_up_public_key_x963_b64: &str,
    challenge: &str,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("step_up_key_id", step_up_key_id)?;
    validate_preimage_field("step_up_public_key_x963_b64", step_up_public_key_x963_b64)?;
    validate_preimage_field("challenge", challenge)?;
    validate_preimage_field("signed_at", signed_at)?;

    Ok(format!(
        "{CANONICAL_STEP_UP_KEY_POP_DOMAIN}\n{rp_id}\n{device_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 canonical preimage co-signed by the PREVIOUS dedicated
/// step-up key during a voluntary rotation (`#547`):
///
/// ```text
/// sentinel-gate-step-up-key-rotate-prev-v1\n
/// {rp_id}\n
/// {device_id}\n
/// {prev_step_up_key_id}\n
/// {step_up_key_id}\n
/// {step_up_public_key_x963_b64}\n
/// {challenge}\n
/// {signed_at}\n
/// ```
#[allow(clippy::too_many_arguments)]
pub fn canonical_step_up_key_rotate_prev_preimage(
    rp_id: &str,
    device_id: &str,
    prev_step_up_key_id: &str,
    step_up_key_id: &str,
    step_up_public_key_x963_b64: &str,
    challenge: &str,
    signed_at: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("prev_step_up_key_id", prev_step_up_key_id)?;
    validate_preimage_field("step_up_key_id", step_up_key_id)?;
    validate_preimage_field("step_up_public_key_x963_b64", step_up_public_key_x963_b64)?;
    validate_preimage_field("challenge", challenge)?;
    validate_preimage_field("signed_at", signed_at)?;

    Ok(format!(
        "{CANONICAL_STEP_UP_KEY_ROTATE_PREV_DOMAIN}\n{rp_id}\n{device_id}\n{prev_step_up_key_id}\n{step_up_key_id}\n{step_up_public_key_x963_b64}\n{challenge}\n{signed_at}\n"
    ))
}

/// Builds the domain-separated UTF-8 pairing proof-of-possession preimage with trailing `\n`.
///
/// ```text
/// sentinel-gate-pairing-v1\n
/// {rp_id}\n
/// {tailnet_identity}\n
/// {device_id}\n
/// {key_id}\n
/// {challenge}\n
/// ```
pub fn canonical_pairing_preimage(
    rp_id: &str,
    tailnet_identity: &str,
    device_id: &str,
    key_id: &str,
    challenge: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("tailnet_identity", tailnet_identity)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("challenge", challenge)?;

    Ok(format!(
        "{CANONICAL_PAIRING_DOMAIN}\n{rp_id}\n{tailnet_identity}\n{device_id}\n{key_id}\n{challenge}\n"
    ))
}

/// Builds the domain-separated UTF-8 preimage binding WebAuthn Passkey registration
/// to the enrolled Secure Enclave device key (`sentinel-gate-passkey-register-v1`):
///
/// ```text
/// sentinel-gate-passkey-register-v1\n
/// {rp_id}\n
/// {tailnet_identity}\n
/// {device_id}\n
/// {key_id}\n
/// {challenge}\n
/// {attestation_object_sha256_hex}\n
/// ```
pub fn canonical_passkey_register_preimage(
    rp_id: &str,
    tailnet_identity: &str,
    device_id: &str,
    key_id: &str,
    challenge: &str,
    attestation_object_sha256_hex: &str,
) -> Result<String, GateError> {
    validate_preimage_field("rp_id", rp_id)?;
    validate_preimage_field("tailnet_identity", tailnet_identity)?;
    validate_preimage_field("device_id", device_id)?;
    validate_preimage_field("key_id", key_id)?;
    validate_preimage_field("challenge", challenge)?;
    validate_preimage_field(
        "attestation_object_sha256_hex",
        attestation_object_sha256_hex,
    )?;

    Ok(format!(
        "{CANONICAL_PASSKEY_REGISTER_DOMAIN}\n{rp_id}\n{tailnet_identity}\n{device_id}\n{key_id}\n{challenge}\n{attestation_object_sha256_hex}\n"
    ))
}

/// Decodes and validates an uncompressed ANSI X9.63 P-256 public key (65 bytes, prefix `0x04`)
/// and verifies that the point actually lies on the NIST P-256 curve.
pub fn decode_x963_p256_public_key(public_key_x963_b64: &str) -> Result<[u8; 65], GateError> {
    let trimmed = public_key_x963_b64.trim();
    if trimmed.is_empty() {
        return Err(GateError::invalid_public_key(
            "public key must not be empty",
        ));
    }
    let bytes = STANDARD
        .decode(trimmed)
        .map_err(|_| GateError::invalid_public_key("public key is not valid base64"))?;
    if bytes.len() != 65 {
        return Err(GateError::invalid_public_key(format!(
            "uncompressed X9.63 P-256 public key must be 65 bytes, got {}",
            bytes.len()
        )));
    }
    if bytes[0] != 0x04 {
        return Err(GateError::invalid_public_key(
            "uncompressed X9.63 P-256 public key must start with 0x04",
        ));
    }

    // Validate NIST P-256 curve membership using ring's ECDH_P256 point decoder.
    let rng = SystemRandom::new();
    let eph = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| GateError::internal_error("CSPRNG failure validating P-256 public key"))?;
    let peer_pub = AgreementPublicKey::new(&ECDH_P256, &bytes);
    agree_ephemeral(eph, &peer_pub, |_secret| ()).map_err(|_| {
        GateError::invalid_public_key("public key is not a valid point on the NIST P-256 curve")
    })?;

    let mut out = [0u8; 65];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verifies an ECDSA-P256-SHA256 ASN.1 DER signature (Base64) against an uncompressed
/// X9.63 P-256 public key (65 bytes, Base64) over `preimage`.
pub fn verify_decision_signature(
    public_key_x963_b64: &str,
    preimage: &[u8],
    signature_der_b64: &str,
) -> Result<(), GateError> {
    let pubkey_bytes = decode_x963_p256_public_key(public_key_x963_b64)?;
    let sig_trimmed = signature_der_b64.trim();
    if sig_trimmed.is_empty() {
        return Err(GateError::invalid_signature("signature must not be empty"));
    }
    let sig_bytes = STANDARD
        .decode(sig_trimmed)
        .map_err(|_| GateError::invalid_signature("signature is not valid base64"))?;
    if sig_bytes.is_empty() {
        return Err(GateError::invalid_signature(
            "signature bytes must not be empty",
        ));
    }

    let public_key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey_bytes);
    public_key.verify(preimage, &sig_bytes).map_err(|_| {
        GateError::invalid_signature("ECDSA-P256-SHA256 ASN.1 DER signature verification failed")
    })
}

/// Parses an RFC 3339 timestamp string into UTC `OffsetDateTime`.
pub fn parse_rfc3339(ts: &str) -> Result<OffsetDateTime, GateError> {
    OffsetDateTime::parse(ts.trim(), &Rfc3339)
        .map_err(|_| GateError::invalid_request(format!("invalid RFC 3339 timestamp: '{ts}'")))
}

/// Formats a UTC `OffsetDateTime` as RFC 3339.
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

/// Validates `signed_at` against the allowed clock skew window (`+60s` future / `-300s` past, inclusive).
pub fn validate_signed_at(
    signed_at: &str,
    now: OffsetDateTime,
) -> Result<OffsetDateTime, GateError> {
    let dt = OffsetDateTime::parse(signed_at.trim(), &Rfc3339)
        .map_err(|_| GateError::clock_skew("signed_at is not a valid RFC 3339 timestamp"))?;
    let earliest = now - Duration::seconds(MAX_CLOCK_SKEW_PAST_SECS);
    let latest = now + Duration::seconds(MAX_CLOCK_SKEW_FUTURE_SECS);
    if dt < earliest || dt > latest {
        return Err(GateError::clock_skew(format!(
            "signed_at outside allowed window [-{MAX_CLOCK_SKEW_PAST_SECS}s, +{MAX_CLOCK_SKEW_FUTURE_SECS}s]"
        )));
    }
    Ok(dt)
}
