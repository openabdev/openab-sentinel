use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::digest::{digest, SHA256};
use serde::Deserialize;

use crate::crypto::{decode_x963_p256_public_key, verify_decision_signature};
use crate::error::GateError;

/// WebAuthn authenticator data flag: User Present (UP).
pub const AUTH_FLAG_UP: u8 = 0x01;
/// WebAuthn authenticator data flag: User Verified (UV — biometric / Face ID).
pub const AUTH_FLAG_UV: u8 = 0x04;
/// WebAuthn authenticator data flag: Attested Credential Data included (AT).
pub const AUTH_FLAG_AT: u8 = 0x40;
/// WebAuthn authenticator data flag: Extension Data included (ED — rejected under strict v2 policy).
pub const AUTH_FLAG_ED: u8 = 0x80;

/// Maximum credential ID length accepted per WebAuthn Level 2/3 specification.
pub const MAX_CREDENTIAL_ID_BYTES: usize = 1023;

const MAX_CBOR_DEPTH: usize = 8;

/// Parsed authenticatorData header (first 37 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
}

impl ParsedAuthData {
    pub fn user_present(&self) -> bool {
        (self.flags & AUTH_FLAG_UP) != 0
    }

    pub fn user_verified(&self) -> bool {
        (self.flags & AUTH_FLAG_UV) != 0
    }

    pub fn has_attested_credential_data(&self) -> bool {
        (self.flags & AUTH_FLAG_AT) != 0
    }

    pub fn has_extension_data(&self) -> bool {
        (self.flags & AUTH_FLAG_ED) != 0
    }
}

/// Parsed WebAuthn registration attestation object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAttestation {
    pub auth_data: ParsedAuthData,
    pub credential_id_b64url: String,
    pub public_key_x963_b64: String,
    pub raw_attestation_bytes: Vec<u8>,
}

#[derive(Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

/// Decodes Base64URL (no-pad or padded) or standard Base64 strictly.
pub fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, GateError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(GateError::invalid_request("base64 field must not be empty"));
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| GateError::invalid_request("invalid base64 encoding"))
}

/// Computes lowercase hex SHA-256 digest (used to store only hashed session tokens
/// and bind `attestationObject` bytes into the device-key PoP preimage).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes raw SHA-256 digest of `rp_id`.
pub fn rp_id_sha256(rp_id: &str) -> [u8; 32] {
    let d = digest(&SHA256, rp_id.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Verifies `auth_data.rp_id_hash == SHA256(expected_rp_id)`.
pub fn verify_rp_id_hash(rp_id_hash: &[u8; 32], expected_rp_id: &str) -> Result<(), GateError> {
    let expected = rp_id_sha256(expected_rp_id);
    if rp_id_hash != &expected {
        return Err(GateError::rp_id_mismatch(
            "WebAuthn rpIdHash does not match configured rp_id",
        ));
    }
    Ok(())
}

/// Validates WebAuthn `clientDataJSON` for ceremony type, exact challenge match,
/// and exact byte-for-byte configured origin match.
/// Returns the raw decoded UTF-8 JSON bytes for assertion signature verification.
pub fn verify_client_data(
    client_data_json_b64: &str,
    expected_type: &str,
    expected_challenge: &str,
    expected_origin: &str,
) -> Result<Vec<u8>, GateError> {
    let raw = decode_b64_flexible(client_data_json_b64)?;
    let parsed: ClientDataJson = serde_json::from_slice(&raw)
        .map_err(|err| GateError::invalid_request(format!("invalid clientDataJSON: {err}")))?;

    if parsed.kind != expected_type {
        return Err(GateError::invalid_request(format!(
            "unexpected clientDataJSON type: expected '{expected_type}', got '{}'",
            parsed.kind
        )));
    }

    if parsed.challenge != expected_challenge {
        return Err(GateError::invalid_challenge(
            "clientDataJSON challenge mismatch",
        ));
    }

    if !verify_exact_origin(&parsed.origin, expected_origin) {
        return Err(GateError::rp_id_mismatch(format!(
            "clientDataJSON origin '{}' does not match expected origin '{expected_origin}'",
            parsed.origin
        )));
    }

    Ok(raw)
}

/// Strict exact origin verification.
/// Requires `https://` scheme, rejects userinfo (`@`), path (`/`), query (`?`),
/// fragment (`#`), trailing slash, backslash, whitespace, and requires exact
/// byte-for-byte equality with the configured `expected_origin`.
pub fn verify_exact_origin(origin: &str, expected_origin: &str) -> bool {
    if origin.is_empty() || origin != expected_origin {
        return false;
    }
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty() {
        return false;
    }
    if authority
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@' | '\\' | ' ' | '\t' | '\r' | '\n'))
    {
        return false;
    }
    true
}

/// Parses the fixed 37-byte header of WebAuthn `authenticatorData`.
pub fn parse_authenticator_data(raw: &[u8]) -> Result<ParsedAuthData, GateError> {
    if raw.len() < 37 {
        return Err(GateError::invalid_request(format!(
            "authenticatorData too short: {} bytes (minimum 37)",
            raw.len()
        )));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&raw[0..32]);
    let flags = raw[32];
    let sign_count = u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]]);
    Ok(ParsedAuthData {
        rp_id_hash,
        flags,
        sign_count,
    })
}

/// Parses a WebAuthn CBOR `attestationObject` strictly:
/// - Rejects trailing CBOR bytes and duplicate map keys.
/// - Requires `fmt == "none"` and `attStmt` to be an empty map `{}`.
/// - Rejects `ED` (extension data) flag.
/// - Requires `AT` flag and `1 <= credential_id_len <= 1023`.
/// - Extracts COSE_Key ES256 (EC2 / P-256) with no trailing bytes and validates curve membership.
pub fn parse_attestation_object(
    attestation_object_b64: &str,
) -> Result<ParsedAttestation, GateError> {
    let raw = decode_b64_flexible(attestation_object_b64)?;
    let (value, rest) = decode_cbor(&raw, 0)?;
    if !rest.is_empty() {
        return Err(GateError::invalid_request(
            "attestationObject contains trailing CBOR bytes",
        ));
    }

    let CborValue::Map(entries) = value else {
        return Err(GateError::invalid_request(
            "attestationObject must be a CBOR map",
        ));
    };

    let fmt = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Text(f)) if s == "fmt" => Some(f.as_str()),
            _ => None,
        })
        .ok_or_else(|| GateError::invalid_request("attestationObject missing fmt text field"))?;
    if fmt != "none" {
        return Err(GateError::invalid_request(format!(
            "unsupported attestation format '{fmt}': only 'none' is accepted"
        )));
    }

    let att_stmt = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Map(m)) if s == "attStmt" => Some(m.as_slice()),
            _ => None,
        })
        .ok_or_else(|| GateError::invalid_request("attestationObject missing attStmt map"))?;
    if !att_stmt.is_empty() {
        return Err(GateError::invalid_request(
            "attestation format 'none' requires an empty attStmt map",
        ));
    }

    let auth_data_bytes = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Bytes(b)) if s == "authData" => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| GateError::invalid_request("attestationObject missing authData bytes"))?;

    let auth_data = parse_authenticator_data(auth_data_bytes)?;
    if auth_data.has_extension_data() {
        return Err(GateError::invalid_request(
            "attestationObject authData ED (extension data) flag is not allowed",
        ));
    }
    if !auth_data.has_attested_credential_data() {
        return Err(GateError::invalid_request(
            "attestationObject authData missing AT (attested credential data) flag",
        ));
    }

    // Offset 37: aaguid (16 bytes) + credentialIdLength (2 bytes BE)
    if auth_data_bytes.len() < 37 + 16 + 2 {
        return Err(GateError::invalid_request(
            "attested credential data truncated before credentialIdLength",
        ));
    }
    let cred_id_len = u16::from_be_bytes([auth_data_bytes[53], auth_data_bytes[54]]) as usize;
    if cred_id_len == 0 || cred_id_len > MAX_CREDENTIAL_ID_BYTES {
        return Err(GateError::invalid_request(format!(
            "attested credential_id length {cred_id_len} out of range (1..={MAX_CREDENTIAL_ID_BYTES})"
        )));
    }
    let cred_id_start: usize = 55;
    let cred_id_end = cred_id_start
        .checked_add(cred_id_len)
        .ok_or_else(|| GateError::invalid_request("credential_id length overflow"))?;
    if auth_data_bytes.len() < cred_id_end {
        return Err(GateError::invalid_request(
            "attested credential data truncated inside credentialId",
        ));
    }
    let credential_id_bytes = &auth_data_bytes[cred_id_start..cred_id_end];
    let cose_bytes = &auth_data_bytes[cred_id_end..];

    let public_key_x963_b64 = parse_cose_es256_public_key(cose_bytes)?;
    // Ensure point lies on NIST P-256 curve before storing.
    decode_x963_p256_public_key(&public_key_x963_b64)?;

    Ok(ParsedAttestation {
        auth_data,
        credential_id_b64url: URL_SAFE_NO_PAD.encode(credential_id_bytes),
        public_key_x963_b64,
        raw_attestation_bytes: raw,
    })
}

/// Verifies a WebAuthn assertion ECDSA-P256-SHA256 ASN.1 DER signature over
/// `auth_data || SHA256(client_data_json)`.
pub fn verify_assertion_signature(
    public_key_x963_b64: &str,
    auth_data_raw: &[u8],
    client_data_json_raw: &[u8],
    signature_b64: &str,
) -> Result<(), GateError> {
    let client_hash = digest(&SHA256, client_data_json_raw);
    let mut signed = Vec::with_capacity(auth_data_raw.len() + 32);
    signed.extend_from_slice(auth_data_raw);
    signed.extend_from_slice(client_hash.as_ref());

    let sig_bytes = decode_b64_flexible(signature_b64)?;
    let sig_std_b64 = STANDARD.encode(sig_bytes);
    verify_decision_signature(public_key_x963_b64, &signed, &sig_std_b64)
}

/// Decodes a COSE_Key map strictly requiring EC2 (`kty=2`), ES256 (`alg=-7`), P-256 (`crv=1`),
/// 32-byte `x` (`-2`) / `y` (`-3`) coordinates, and NO trailing bytes.
fn parse_cose_es256_public_key(bytes: &[u8]) -> Result<String, GateError> {
    let (val, rest) = decode_cbor(bytes, 0)?;
    if !rest.is_empty() {
        return Err(GateError::invalid_public_key(
            "COSE public key contains trailing bytes",
        ));
    }
    let CborValue::Map(entries) = val else {
        return Err(GateError::invalid_public_key(
            "COSE public key must be a CBOR map",
        ));
    };

    let get_int = |key: i128| -> Option<i128> {
        entries.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Int(ki), CborValue::Int(vi)) if *ki == key => Some(*vi),
            _ => None,
        })
    };
    let get_bytes = |key: i128| -> Option<&[u8]> {
        entries.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Int(ki), CborValue::Bytes(vb)) if *ki == key => Some(vb.as_slice()),
            _ => None,
        })
    };

    if get_int(1) != Some(2) {
        return Err(GateError::invalid_public_key(
            "COSE key kty must be 2 (EC2)",
        ));
    }
    if get_int(3) != Some(-7) {
        return Err(GateError::invalid_public_key(
            "COSE key alg must be -7 (ES256)",
        ));
    }
    if get_int(-1) != Some(1) {
        return Err(GateError::invalid_public_key(
            "COSE key crv must be 1 (P-256)",
        ));
    }

    let x = get_bytes(-2)
        .ok_or_else(|| GateError::invalid_public_key("COSE P-256 key missing x coordinate"))?;
    let y = get_bytes(-3)
        .ok_or_else(|| GateError::invalid_public_key("COSE P-256 key missing y coordinate"))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(GateError::invalid_public_key(
            "COSE P-256 coordinates x and y must each be 32 bytes",
        ));
    }

    let mut x963 = [0u8; 65];
    x963[0] = 0x04;
    x963[1..33].copy_from_slice(x);
    x963[33..65].copy_from_slice(y);
    Ok(STANDARD.encode(x963))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborValue {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Other,
}

fn decode_cbor(input: &[u8], depth: usize) -> Result<(CborValue, &[u8]), GateError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(GateError::invalid_request("CBOR nesting depth exceeded"));
    }
    let (&initial, rest) = input
        .split_first()
        .ok_or_else(|| GateError::invalid_request("unexpected EOF decoding CBOR"))?;
    let major = initial >> 5;
    let add = initial & 0x1f;
    let (arg, mut rest) = decode_cbor_arg(add, rest)?;

    match major {
        0 => Ok((CborValue::Int(arg as i128), rest)),
        1 => {
            let neg = -1i128 - (arg as i128);
            Ok((CborValue::Int(neg), rest))
        }
        2 => {
            let len = usize::try_from(arg)
                .map_err(|_| GateError::invalid_request("CBOR byte string length overflow"))?;
            if rest.len() < len {
                return Err(GateError::invalid_request(
                    "unexpected EOF in CBOR byte string",
                ));
            }
            let (slice, tail) = rest.split_at(len);
            Ok((CborValue::Bytes(slice.to_vec()), tail))
        }
        3 => {
            let len = usize::try_from(arg)
                .map_err(|_| GateError::invalid_request("CBOR text string length overflow"))?;
            if rest.len() < len {
                return Err(GateError::invalid_request(
                    "unexpected EOF in CBOR text string",
                ));
            }
            let (slice, tail) = rest.split_at(len);
            let text = String::from_utf8(slice.to_vec())
                .map_err(|_| GateError::invalid_request("invalid UTF-8 in CBOR text string"))?;
            Ok((CborValue::Text(text), tail))
        }
        4 => {
            let count = usize::try_from(arg)
                .map_err(|_| GateError::invalid_request("CBOR array length overflow"))?;
            if count > rest.len() {
                return Err(GateError::invalid_request(
                    "CBOR array length exceeds remaining bytes",
                ));
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                let (v, tail) = decode_cbor(rest, depth + 1)?;
                items.push(v);
                rest = tail;
            }
            Ok((CborValue::Array(items), rest))
        }
        5 => {
            let count = usize::try_from(arg)
                .map_err(|_| GateError::invalid_request("CBOR map length overflow"))?;
            if count.saturating_mul(2) > rest.len() {
                return Err(GateError::invalid_request(
                    "CBOR map length exceeds remaining bytes",
                ));
            }
            let mut pairs: Vec<(CborValue, CborValue)> = Vec::with_capacity(count);
            for _ in 0..count {
                let (k, tail1) = decode_cbor(rest, depth + 1)?;
                if pairs.iter().any(|(existing_k, _)| existing_k == &k) {
                    return Err(GateError::invalid_request("duplicate key in CBOR map"));
                }
                let (v, tail2) = decode_cbor(tail1, depth + 1)?;
                pairs.push((k, v));
                rest = tail2;
            }
            Ok((CborValue::Map(pairs), rest))
        }
        6 => decode_cbor(rest, depth + 1),
        7 => Ok((CborValue::Other, rest)),
        _ => Err(GateError::invalid_request("invalid CBOR major type")),
    }
}

fn decode_cbor_arg(add: u8, input: &[u8]) -> Result<(u64, &[u8]), GateError> {
    match add {
        0..=23 => Ok((add as u64, input)),
        24 => {
            if input.is_empty() {
                return Err(GateError::invalid_request("truncated CBOR uint8"));
            }
            Ok((input[0] as u64, &input[1..]))
        }
        25 => {
            if input.len() < 2 {
                return Err(GateError::invalid_request("truncated CBOR uint16"));
            }
            Ok((u16::from_be_bytes([input[0], input[1]]) as u64, &input[2..]))
        }
        26 => {
            if input.len() < 4 {
                return Err(GateError::invalid_request("truncated CBOR uint32"));
            }
            Ok((
                u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as u64,
                &input[4..],
            ))
        }
        27 => {
            if input.len() < 8 {
                return Err(GateError::invalid_request("truncated CBOR uint64"));
            }
            Ok((
                u64::from_be_bytes([
                    input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
                ]),
                &input[8..],
            ))
        }
        _ => Err(GateError::invalid_request(
            "unsupported CBOR additional info",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_origin_matrix() {
        let expected = "https://sentinel.tailnet.ts.net";
        assert!(verify_exact_origin(expected, expected));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net:8443",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net:443",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net/",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net/app",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net?foo=bar",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net#frag",
            expected
        ));
        assert!(!verify_exact_origin(
            "https://user@sentinel.tailnet.ts.net",
            expected
        ));
        assert!(!verify_exact_origin(
            "http://sentinel.tailnet.ts.net",
            expected
        ));
        assert!(!verify_exact_origin("https://evil.example.com", expected));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net.evil.com",
            expected
        ));

        let expected_port = "https://sentinel.tailnet.ts.net:8443";
        assert!(verify_exact_origin(expected_port, expected_port));
        assert!(!verify_exact_origin(
            "https://sentinel.tailnet.ts.net",
            expected_port
        ));
    }

    #[test]
    fn truncated_auth_data_rejected() {
        let err = parse_authenticator_data(&[0u8; 36]).unwrap_err();
        assert_eq!(err.code, "invalid_request");
    }

    #[test]
    fn cbor_rejects_trailing_bytes_and_duplicate_keys() {
        let trailing = URL_SAFE_NO_PAD.encode([0xA1, 0x01, 0x02, 0x00]);
        assert_eq!(
            parse_attestation_object(&trailing).unwrap_err().code,
            "invalid_request"
        );
        let dup = URL_SAFE_NO_PAD.encode([0xA2, 0x01, 0x02, 0x01, 0x03]);
        assert_eq!(
            parse_attestation_object(&dup).unwrap_err().code,
            "invalid_request"
        );
    }
}
