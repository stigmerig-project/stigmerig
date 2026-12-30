//! Zeroization, constant-time comparison, anti-self-approval, and sentinel path redaction.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral secret buffer wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecret {
    bytes: Vec<u8>,
}

impl EphemeralSecret {
    /// Wrap sensitive bytes so memory is zeroed when dropped.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the underlying secret bytes for constant-time checks.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Compare two secrets in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.bytes.len() == other.bytes.len() && bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

/// Constant-time comparison of two ASCII hex digests or tokens.
#[must_use]
pub fn constant_time_eq_hex(lhs: &str, rhs: &str) -> bool {
    let a = lhs.to_ascii_lowercase();
    let b = rhs.to_ascii_lowercase();
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Split normalized actor identity into `(prefix, leaf)` matching `db_helpers.py:_split_actor_prefix_leaf`.
fn split_actor_prefix_leaf(ident: &str) -> (String, String) {
    let cleaned = ident.trim().trim_start_matches('@').to_ascii_lowercase();
    let before_host = cleaned.split('@').next().unwrap_or("");
    let parts: Vec<&str> = before_host
        .split(['/', ':'])
        .filter(|part| !part.is_empty())
        .collect();
    if let Some((leaf, prefix)) = parts.split_last() {
        (prefix.join("/"), (*leaf).to_string())
    } else {
        (String::new(), String::new())
    }
}

/// Extract normalized leaf principal matching `db_helpers.py:_extract_agent_principal`.
#[must_use]
pub fn extract_agent_principal(ident: &str) -> String {
    split_actor_prefix_leaf(ident).1
}

/// Check composite anti-self-approval (`seat/agent`, `agent@host`, `role:agent`).
#[must_use]
pub fn is_self_approval(actor: &str, verifier: &str) -> bool {
    let actor_s = actor.trim();
    let verifier_s = verifier.trim();
    if actor_s.is_empty() || verifier_s.is_empty() {
        return false;
    }
    if actor_s.eq_ignore_ascii_case(verifier_s) {
        return true;
    }
    let (pref_a, leaf_a) = split_actor_prefix_leaf(actor_s);
    let (pref_v, leaf_v) = split_actor_prefix_leaf(verifier_s);
    if leaf_a.is_empty() || leaf_a != leaf_v {
        return false;
    }
    if leaf_a.chars().all(|c| c.is_ascii_digit())
        && !pref_a.is_empty()
        && !pref_v.is_empty()
        && pref_a != pref_v
    {
        return false;
    }
    true
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%' {
            if let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2)) {
                if let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) {
                    out.push((h << 4) | l);
                    idx += 3;
                    continue;
                }
            }
        }
        out.push(b);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_sensitive_segment(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    for raw_seg in lower.replace(['\\', '\0'], "/").split('/') {
        let seg = raw_seg.trim().trim_end_matches('.');
        if matches!(seg, "restricted" | "personal" | "do_not_read_unless_requested.md") {
            return true;
        }
    }
    false
}

/// Redact sensitive path segments matching personal or restricted sentinels.
///
/// Applies bounded 2-pass percent-decoding to catch `%2f`, `%252f`, `%5c`, bare names, and `..` traversal.
#[must_use]
pub fn redact_sentinel_path(path: &str) -> String {
    if has_sensitive_segment(path) {
        return "[REDACTED_SENTINEL_PATH]".to_string();
    }
    let pass1 = percent_decode_once(path);
    if has_sensitive_segment(&pass1) {
        return "[REDACTED_SENTINEL_PATH]".to_string();
    }
    let pass2 = percent_decode_once(&pass1);
    if has_sensitive_segment(&pass2) {
        "[REDACTED_SENTINEL_PATH]".to_string()
    } else {
        path.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bare_percent_encoded_and_traversal_sentinels() {
        for case in [
            "Restricted",
            "personal",
            "./Restricted",
            "foo/../restricted",
            "restricted/../safe.py",
            "foo%2fRestricted%2fsecret.md",
            "foo%252fPersonal%252fnotes.txt",
            "a%255c..%255crestricted%255cx",
            "vault/DO_NOT_READ_UNLESS_REQUESTED.md",
            "vault%252fdo_not_read_unless_requested.md",
            "Restricted./secret.md",
        ] {
            assert_eq!(redact_sentinel_path(case), "[REDACTED_SENTINEL_PATH]", "case={case}");
        }
        assert_eq!(redact_sentinel_path("src/stigmerig/safe.py"), "src/stigmerig/safe.py");
        assert_eq!(redact_sentinel_path("docs/personalization.md"), "docs/personalization.md");
    }

    #[test]
    fn self_approval_allows_distinct_numeric_slot_prefixes() {
        assert!(!is_self_approval("b/1", "v/1"));
        assert!(!is_self_approval("builder/1", "verifier/1"));
        assert!(is_self_approval("builder/1", "1"));
        assert!(is_self_approval("builder/1", "builder/1@host"));
        assert!(is_self_approval("seat-1/coder-a", "coder-a@host"));
        assert!(is_self_approval("seat-1/coder-a", "role:coder-a"));
    }
}
