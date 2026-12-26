//! Canonical SHA-256 WORM hash chaining and pairwise binary Merkle root helpers.

use crate::models::AuditEntryHeader;
use sha2::{Digest, Sha256};

/// Canonical 64-zero genesis hash matching `src/stigmerig/conformance.py`.
pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Compute lowercase hexadecimal SHA-256 digest of UTF-8 input.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&hc), Some(&lc)) = (HEX_DIGITS.get(hi), HEX_DIGITS.get(lo)) {
            out.push(char::from(hc));
            out.push(char::from(lc));
        }
    }
    out
}

/// Compute canonical 7-field colon-joined WORM entry hash.
#[must_use]
pub fn compute_entry_hash(header: &AuditEntryHeader) -> String {
    let preimage = format!(
        "{}:{}:{}:{}:{}:{}:{}",
        header.timestamp,
        header.task_id,
        header.action,
        header.agent,
        header.verification_status,
        header.payload_hash,
        header.previous_hash,
    );
    sha256_hex(&preimage)
}

/// Compute deterministic pairwise SHA-256 binary Merkle root matching `db_helpers.py`.
#[must_use]
pub fn compute_audit_merkle_root(entry_hashes: &[String]) -> String {
    if entry_hashes.is_empty() {
        return GENESIS_HASH.to_string();
    }
    let mut level: Vec<String> = entry_hashes.iter().map(|h| h.to_ascii_lowercase()).collect();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            if let Some(last) = level.last().cloned() {
                level.push(last);
            }
        }
        let mut next_level = Vec::with_capacity(level.len() / 2);
        let mut iter = level.into_iter();
        while let (Some(left), Some(right)) = (iter.next(), iter.next()) {
            let combined = format!("{left}:{right}");
            next_level.push(sha256_hex(&combined));
        }
        level = next_level;
    }
    level.into_iter().next().unwrap_or_else(|| GENESIS_HASH.to_string())
}

/// Check whether `value` is a 64-character ASCII hex SHA-256 digest.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
