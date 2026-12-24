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
}

/// Parsed WebAuthn registration attestation object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAttestation {
    pub auth_data: ParsedAuthData,
    pub credential_id_b64url: String,
    pub public_key_x963_b64: String,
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

/// Computes lowercase hex SHA-256 digest (used to store only hashed session tokens).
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

/// Validates WebAuthn `clientDataJSON` for ceremony type, exact challenge match, and RP origin.
/// Returns the raw decoded UTF-8 JSON bytes for assertion signature verification.
pub fn verify_client_data(
    client_data_json_b64: &str,
    expected_type: &str,
    expected_challenge: &str,
    expected_rp_id: &str,
) -> Result<Vec<u8>, GateError> {
    let raw = decode_b64_flexible(client_data_json_b64)?;
    let parsed: ClientDataJson = serde_json::from_slice(&raw)
        .map_err(|err| GateError::invalid_request(format!("invalid clientDataJSON: {err}")))?;

    if parsed.kind != expected_type {
        return Err(GateError::invalid_request(format!(
            "unexpected clientDataJSON type: expected {expected_type}, got {}",
            parsed.kind
        )));
    }

    if parsed.challenge != expected_challenge {
        return Err(GateError::invalid_challenge(
            "clientDataJSON challenge mismatch",
        ));
    }

    if !origin_matches_rp_id(&parsed.origin, expected_rp_id) {
        return Err(GateError::rp_id_mismatch(format!(
            "clientDataJSON origin {} does not match configured rp_id {expected_rp_id}",
            parsed.origin
        )));
    }

    Ok(raw)
}

/// Strict check that `origin` is `https://<rp_id>` or `https://<rp_id>:<port>`.
fn origin_matches_rp_id(origin: &str, rp_id: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case(rp_id)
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

/// Parses a WebAuthn CBOR `attestationObject` and extracts `authData`, `credential_id`,
/// and an on-curve validated uncompressed X9.63 P-256 public key.
pub fn parse_attestation_object(
    attestation_object_b64: &str,
) -> Result<ParsedAttestation, GateError> {
    let raw = decode_b64_flexible(attestation_object_b64)?;
    let (value, _rest) = decode_cbor(&raw, 0)?;

    let CborValue::Map(entries) = value else {
        return Err(GateError::invalid_request(
            "attestationObject must be a CBOR map",
        ));
    };

    let auth_data_bytes = entries
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(s), CborValue::Bytes(b)) if s == "authData" => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| GateError::invalid_request("attestationObject missing authData bytes"))?;

    let auth_data = parse_authenticator_data(auth_data_bytes)?;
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
    if cred_id_len == 0 {
        return Err(GateError::invalid_request(
            "attested credential_id length must be > 0",
        ));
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
/// and 32-byte `x` (`-2`) / `y` (`-3`) coordinates. Returns uncompressed X9.63 Base64.
fn parse_cose_es256_public_key(bytes: &[u8]) -> Result<String, GateError> {
    let (val, _rest) = decode_cbor(bytes, 0)?;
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

    // kty (1) == EC2 (2)
    if get_int(1) != Some(2) {
        return Err(GateError::invalid_public_key(
            "COSE key kty must be 2 (EC2)",
        ));
    }
    // alg (3) == ES256 (-7)
    if get_int(3) != Some(-7) {
        return Err(GateError::invalid_public_key(
            "COSE key alg must be -7 (ES256)",
        ));
    }
    // crv (-1) == P-256 (1)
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
            let mut pairs = Vec::with_capacity(count);
            for _ in 0..count {
                let (k, tail1) = decode_cbor(rest, depth + 1)?;
                let (v, tail2) = decode_cbor(tail1, depth + 1)?;
                pairs.push((k, v));
                rest = tail2;
            }
            Ok((CborValue::Map(pairs), rest))
        }
        6 => {
            // Tagged item: ignore tag number and decode inner value.
            decode_cbor(rest, depth + 1)
        }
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
    fn origin_match_is_strict() {
        assert!(origin_matches_rp_id(
            "https://sentinel.tailnet.ts.net",
            "sentinel.tailnet.ts.net"
        ));
        assert!(origin_matches_rp_id(
            "https://sentinel.tailnet.ts.net:8443",
            "sentinel.tailnet.ts.net"
        ));
        assert!(!origin_matches_rp_id(
            "http://sentinel.tailnet.ts.net",
            "sentinel.tailnet.ts.net"
        ));
        assert!(!origin_matches_rp_id(
            "https://evil.example.com",
            "sentinel.tailnet.ts.net"
        ));
        assert!(!origin_matches_rp_id(
            "https://sentinel.tailnet.ts.net.evil.com",
            "sentinel.tailnet.ts.net"
        ));
    }

    #[test]
    fn truncated_auth_data_rejected() {
        let err = parse_authenticator_data(&[0u8; 36]).unwrap_err();
        assert_eq!(err.code, "invalid_request");
    }
}
