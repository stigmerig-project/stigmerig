//! Zero-I/O Ed25519 signed audit receipts and hand-rolled RFC 4648 base64 codec.

use crate::errors::StigmerigError;
use crate::sanitize::redact_sentinel_or_marker_path;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Canonical domain-separation prefix bound into every Ed25519 receipt signature.
pub const RECEIPT_PREIMAGE_PREFIX: &[u8] = b"STIGMERIG-RECEIPT-V1\x00";
/// Environment variable holding the 32-byte Ed25519 seed encoded as RFC 4648 base64.
pub const RECEIPT_KEY_ENV: &str = "STIGMERIG_RECEIPT_KEY_B64";
/// Current receipt envelope schema version.
pub const RECEIPT_SCHEMA_VERSION: u64 = 1;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode raw bytes as standard padded RFC 4648 base64.
#[must_use]
pub fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let push = |o: &mut String, idx: u32| {
            if let Some(&ch) = B64_ALPHABET.get((idx & 0x3F) as usize) {
                o.push(char::from(ch));
            }
        };
        push(&mut out, n >> 18);
        push(&mut out, n >> 12);
        if chunk.len() > 1 { push(&mut out, n >> 6); } else { out.push('='); }
        if chunk.len() > 2 { push(&mut out, n); } else { out.push('='); }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode strict padded RFC 4648 base64, rejecting invalid chars, bad padding, and non-zero trailing bits.
///
/// # Errors
/// Returns [`StigmerigError::InvalidInput`] on malformed base64.
pub fn b64_decode(input: &str) -> Result<Vec<u8>, StigmerigError> {
    let bytes = input.trim().as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(StigmerigError::InvalidInput("base64 length must be a multiple of 4".to_string()));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _rem) = bytes.as_chunks::<4>();
    for (qi, quad) in chunks.iter().enumerate() {
        let is_last = qi + 1 == chunks.len();
        let [q0, q1, q2, q3] = *quad;
        let (Some(v0), Some(v1)) = (b64_val(q0), b64_val(q1)) else {
            return Err(StigmerigError::InvalidInput("invalid base64 character".to_string()));
        };
        out.push((v0 << 2) | (v1 >> 4));
        if q2 == b'=' {
            if !is_last || q3 != b'=' || (v1 & 0x0F) != 0 {
                return Err(StigmerigError::InvalidInput("invalid base64 padding".to_string()));
            }
            break;
        }
        let Some(v2) = b64_val(q2) else { return Err(StigmerigError::InvalidInput("invalid base64 character".to_string())); };
        out.push((v1 << 4) | (v2 >> 2));
        if q3 == b'=' {
            if !is_last || (v2 & 0x03) != 0 {
                return Err(StigmerigError::InvalidInput("invalid base64 padding".to_string()));
            }
            break;
        }
        let Some(v3) = b64_val(q3) else { return Err(StigmerigError::InvalidInput("invalid base64 character".to_string())); };
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

/// Compute `key_id` as the first 16 lowercase hex chars of `SHA-256(public_key_32B)`.
#[must_use]
pub fn compute_key_id(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    let mut hex = String::with_capacity(16);
    for &b in digest.iter().take(8) {
        let hi = char::from_digit(u32::from(b >> 4), 16).unwrap_or('0');
        let lo = char::from_digit(u32::from(b & 0x0F), 16).unwrap_or('0');
        hex.push(hi);
        hex.push(lo);
    }
    hex
}

fn is_path_field(key: &str) -> bool {
    matches!(key, "rig_path" | "receipt_path" | "path" | "context_path")
}

/// Validate and canonicalize receipt payload fields (`BTreeMap`, UTF-8, strings and integers only, no floats).
///
/// # Errors
/// Returns [`StigmerigError::InvalidInput`] on non-object payloads or unsupported value types.
pub fn canonicalize_payload_map(raw: &Value) -> Result<(BTreeMap<String, Value>, String), StigmerigError> {
    let Some(obj) = raw.as_object() else {
        return Err(StigmerigError::InvalidInput("receipt payload must be a JSON object".to_string()));
    };
    let mut canonical: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in obj {
        match v {
            Value::String(s) => {
                let val = if is_path_field(k) { redact_sentinel_or_marker_path(s) } else { s.clone() };
                canonical.insert(k.clone(), Value::String(val));
            }
            Value::Number(num) => {
                if let Some(i) = num.as_i64() {
                    canonical.insert(k.clone(), Value::Number(i.into()));
                } else if let Some(u) = num.as_u64() {
                    canonical.insert(k.clone(), Value::Number(u.into()));
                } else {
                    return Err(StigmerigError::InvalidInput(format!("float forbidden in receipt field '{k}'")));
                }
            }
            _ => {
                return Err(StigmerigError::InvalidInput(format!(
                    "unsupported type in receipt field '{k}'; only strings and integers allowed"
                )));
            }
        }
    }
    let json = serde_json::to_string(&canonical).map_err(|e| StigmerigError::Serialization(e.to_string()))?;
    Ok((canonical, json))
}

fn build_preimage(canonical_json: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(RECEIPT_PREIMAGE_PREFIX.len() + canonical_json.len());
    buf.extend_from_slice(RECEIPT_PREIMAGE_PREFIX);
    buf.extend_from_slice(canonical_json.as_bytes());
    buf
}

fn load_seed_from_env() -> Result<Zeroizing<[u8; 32]>, StigmerigError> {
    let raw = Zeroizing::new(
        std::env::var(RECEIPT_KEY_ENV)
            .map_err(|_| StigmerigError::InvalidInput(format!("{RECEIPT_KEY_ENV} is not set")))?,
    );
    let decoded = Zeroizing::new(b64_decode(&raw)?);
    let seed_slice: &[u8] = decoded.as_slice();
    let seed_arr: [u8; 32] = seed_slice
        .try_into()
        .map_err(|_| StigmerigError::InvalidInput("Ed25519 seed must decode to exactly 32 bytes".to_string()))?;
    Ok(Zeroizing::new(seed_arr))
}

fn sign_with_seed(seed: &[u8; 32], fields_json: &str) -> Result<String, StigmerigError> {
    let raw: Value = serde_json::from_str(fields_json).map_err(|e| StigmerigError::Serialization(e.to_string()))?;
    let (canonical, canonical_json) = canonicalize_payload_map(&raw)?;
    let signing_key = SigningKey::from_bytes(seed);
    let verifying_key = signing_key.verifying_key();
    let pub_bytes: [u8; 32] = verifying_key.to_bytes();
    let key_id = compute_key_id(&pub_bytes);
    let preimage = build_preimage(&canonical_json);
    let sig: Signature = signing_key.sign(&preimage);
    let envelope = json!({
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "key_id": key_id,
        "public_key_b64": b64_encode(&pub_bytes),
        "signature": b64_encode(&sig.to_bytes()),
        "payload": canonical,
    });
    serde_json::to_string(&envelope).map_err(|e| StigmerigError::Serialization(e.to_string()))
}

/// Sign canonical receipt payload fields using the seed read directly from `STIGMERIG_RECEIPT_KEY_B64`.
///
/// # Errors
/// Returns [`StigmerigError`] if the env var is missing, malformed, or payload validation fails.
pub fn sign_receipt_json(fields_json: &str) -> Result<String, StigmerigError> {
    let seed = load_seed_from_env()?;
    sign_with_seed(&seed, fields_json)
}

fn verify_fail(code: &str, key_id: &str, message: &str) -> Result<String, StigmerigError> {
    serde_json::to_string(&json!({
        "ok": false,
        "code": code,
        "key_id": key_id,
        "message": message,
    }))
    .map_err(|e| StigmerigError::Serialization(e.to_string()))
}

fn parse_trusted_keys(trusted_keys_json: &str) -> Result<Map<String, Value>, StigmerigError> {
    let val: Value = serde_json::from_str(trusted_keys_json)
        .map_err(|e| StigmerigError::Serialization(format!("invalid trusted_keys_json: {e}")))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| StigmerigError::InvalidInput("trusted_keys_json must be an object".to_string()))
}

fn decode_fixed_b64<const N: usize>(input: &str, label: &str) -> Result<[u8; N], StigmerigError> {
    let bytes = b64_decode(input)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| StigmerigError::InvalidInput(format!("{label} must decode to exactly {N} bytes")))
}

/// Verify a signed detached receipt JSON envelope against a trusted public key map (`{key_id: pubkey_b64}`).
///
/// Enforces cofactorless strict RFC 8032 verification (rejects non-canonical `S >= L`).
///
/// # Errors
/// Returns [`StigmerigError`] only on JSON serialization failure; verification failures return `{ok: false, code}`.
pub fn verify_receipt_json(receipt_json: &str, trusted_keys_json: &str) -> Result<String, StigmerigError> {
    let Ok(envelope) = serde_json::from_str::<Value>(receipt_json) else {
        return verify_fail("RECEIPT_MALFORMED", "", "invalid receipt JSON");
    };
    let Some(obj) = envelope.as_object() else {
        return verify_fail("RECEIPT_MALFORMED", "", "receipt must be a JSON object");
    };
    if obj.get("schema_version").and_then(Value::as_u64) != Some(RECEIPT_SCHEMA_VERSION) {
        return verify_fail("RECEIPT_BAD_SCHEMA", "", "unsupported receipt schema_version");
    }
    let Some(key_id) = obj.get("key_id").and_then(Value::as_str) else {
        return verify_fail("RECEIPT_MALFORMED", "", "missing key_id");
    };
    let Some(pub_b64) = obj.get("public_key_b64").and_then(Value::as_str) else {
        return verify_fail("RECEIPT_MALFORMED", key_id, "missing public_key_b64");
    };
    let Some(sig_b64) = obj.get("signature").and_then(Value::as_str) else {
        return verify_fail("RECEIPT_MALFORMED", key_id, "missing signature");
    };
    let Some(raw_payload) = obj.get("payload") else {
        return verify_fail("RECEIPT_MALFORMED", key_id, "missing payload");
    };
    let Ok((canonical, canonical_json)) = canonicalize_payload_map(raw_payload) else {
        return verify_fail("RECEIPT_INVALID_PAYLOAD", key_id, "invalid payload fields or float present");
    };
    let Ok(trusted_map) = parse_trusted_keys(trusted_keys_json) else {
        return verify_fail("RECEIPT_UNTRUSTED_KEY", key_id, "invalid trusted key map");
    };
    let Ok(pub_bytes) = decode_fixed_b64::<32>(pub_b64, "public_key_b64") else {
        return verify_fail("RECEIPT_BAD_KEY", key_id, "invalid public_key_b64");
    };
    if !bool::from(compute_key_id(&pub_bytes).as_bytes().ct_eq(key_id.as_bytes())) {
        return verify_fail("RECEIPT_KEY_ID_MISMATCH", key_id, "key_id does not match public_key_b64");
    }
    let Some(trusted_b64) = trusted_map.get(key_id).and_then(Value::as_str) else {
        return verify_fail("RECEIPT_UNTRUSTED_KEY", key_id, "receipt key_id is not trusted");
    };
    let Ok(trusted_bytes) = decode_fixed_b64::<32>(trusted_b64, "trusted public key") else {
        return verify_fail("RECEIPT_UNTRUSTED_KEY", key_id, "malformed trusted public key");
    };
    if !bool::from(pub_bytes.ct_eq(&trusted_bytes)) {
        return verify_fail("RECEIPT_UNTRUSTED_KEY", key_id, "public_key_b64 does not match trusted key");
    }
    let Ok(sig_bytes) = decode_fixed_b64::<64>(sig_b64, "signature") else {
        return verify_fail("RECEIPT_BAD_SIGNATURE", key_id, "invalid signature encoding");
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pub_bytes) else {
        return verify_fail("RECEIPT_BAD_KEY", key_id, "invalid Ed25519 public key point");
    };
    let sig = Signature::from_bytes(&sig_bytes);
    if verifying_key.verify_strict(&build_preimage(&canonical_json), &sig).is_err() {
        return verify_fail("RECEIPT_BAD_SIGNATURE", key_id, "Ed25519 strict verification failed");
    }
    serde_json::to_string(&json!({
        "ok": true,
        "code": "OK",
        "key_id": key_id,
        "entry_id": canonical.get("entry_id").and_then(Value::as_i64),
        "entry_hash": canonical.get("entry_hash").and_then(Value::as_str),
        "merkle_root": canonical.get("merkle_root").and_then(Value::as_str),
        "message": "Receipt verified",
    }))
    .map_err(|e| StigmerigError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    ];

    #[test]
    fn base64_roundtrip_and_reject_invalid() -> Result<(), Box<dyn std::error::Error>> {
        for raw in [b"".as_slice(), b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &GOLDEN_SEED] {
            let enc = b64_encode(raw);
            let dec = b64_decode(&enc)?;
            assert_eq!(dec.as_slice(), raw);
        }
        assert!(b64_decode("abc").is_err());
        assert!(b64_decode("ab$=").is_err());
        assert!(b64_decode("AB==").is_err()); // non-zero trailing pad bits
        assert!(b64_decode("AA==AAAA").is_err());
        Ok(())
    }

    #[test]
    fn golden_vector_sign_verify_tamper_untrusted_and_redact() -> Result<(), Box<dyn std::error::Error>> {
        let fields = r#"{"action":"task_approved","entry_hash":"6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc","entry_id":1,"merkle_root":"0000000000000000000000000000000000000000000000000000000000000000","rig_path":"Restricted/private.md","task_id":"TSK-GOLD-001","timestamp":"2026-01-01T00:00:00Z"}"#;
        let receipt = sign_with_seed(&GOLDEN_SEED, fields)?;
        let env: Value = serde_json::from_str(&receipt)?;
        assert_eq!(
            env.get("payload").and_then(|p| p.get("rig_path")).and_then(Value::as_str),
            Some("[REDACTED_SENTINEL_PATH]")
        );
        let key_id = env.get("key_id").and_then(Value::as_str).ok_or("missing key_id")?;
        let pub_b64 = env.get("public_key_b64").and_then(Value::as_str).ok_or("missing pub")?;
        let trusted = serde_json::to_string(&json!({ key_id: pub_b64 }))?;
        let ok_res: Value = serde_json::from_str(&verify_receipt_json(&receipt, &trusted)?)?;
        assert_eq!(ok_res.get("ok").and_then(Value::as_bool), Some(true));
        assert_eq!(ok_res.get("code").and_then(Value::as_str), Some("OK"));

        let untrusted_res: Value = serde_json::from_str(&verify_receipt_json(&receipt, "{}")?)?;
        assert_eq!(untrusted_res.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(untrusted_res.get("code").and_then(Value::as_str), Some("RECEIPT_UNTRUSTED_KEY"));

        let tampered = receipt.replace("TSK-GOLD-001", "TSK-GOLD-002");
        let tamper_res: Value = serde_json::from_str(&verify_receipt_json(&tampered, &trusted)?)?;
        assert_eq!(tamper_res.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(tamper_res.get("code").and_then(Value::as_str), Some("RECEIPT_BAD_SIGNATURE"));

        assert!(sign_with_seed(&GOLDEN_SEED, r#"{"score":1.5}"#).is_err());

        let sig_b64 = env.get("signature").and_then(Value::as_str).ok_or("missing sig")?;
        let mut sig_bytes = decode_fixed_b64::<64>(sig_b64, "sig")?;
        if let Some(last) = sig_bytes.last_mut() { *last = 0xFF; }
        let mut bad_env = env.clone();
        if let Some(obj) = bad_env.as_object_mut() {
            obj.insert("signature".to_string(), Value::String(b64_encode(&sig_bytes)));
        }
        let nc_res: Value = serde_json::from_str(&verify_receipt_json(&serde_json::to_string(&bad_env)?, &trusted)?)?;
        assert_eq!(nc_res.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(nc_res.get("code").and_then(Value::as_str), Some("RECEIPT_BAD_SIGNATURE"));
        Ok(())
    }

    #[test]
    fn print_golden_vector_values_for_cross_check() -> Result<(), Box<dyn std::error::Error>> {
        let fields = r#"{"action":"task_approved","entry_hash":"6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc","entry_id":1,"merkle_root":"0000000000000000000000000000000000000000000000000000000000000000","rig_path":"src/stigmerig/safe.py","task_id":"TSK-GOLD-001","timestamp":"2026-01-01T00:00:00Z"}"#;
        let receipt = sign_with_seed(&GOLDEN_SEED, fields)?;
        let env: Value = serde_json::from_str(&receipt)?;
        assert_eq!(b64_encode(&GOLDEN_SEED), "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=");
        assert_eq!(
            env.get("public_key_b64").and_then(Value::as_str),
            Some("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
        );
        assert_eq!(env.get("key_id").and_then(Value::as_str), Some("21fe31dfa154a261"));
        assert_eq!(
            env.get("signature").and_then(Value::as_str),
            Some("/rZ5Rz1Akr06M+fdzPbHhhN1dWrGGdIY9KDWTwi/ps+oqkcZ3GNLhyDUi9ux52tkqwyZDmHRWpXWdV3RWuFLDA==")
        );
        Ok(())
    }
}
