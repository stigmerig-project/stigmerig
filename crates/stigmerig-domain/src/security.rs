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

/// Extract normalized leaf principal matching `db_helpers.py:_extract_agent_principal`.
#[must_use]
pub fn extract_agent_principal(ident: &str) -> String {
    let cleaned = ident.trim().trim_start_matches('@').to_ascii_lowercase();
    let before_host = cleaned.split('@').next().unwrap_or("");
    before_host
        .split(['/', ':'])
        .rfind(|part| !part.is_empty())
        .unwrap_or("")
        .to_string()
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
    let pa = extract_agent_principal(actor_s);
    let pv = extract_agent_principal(verifier_s);
    !pa.is_empty() && pa == pv
}

/// Redact sensitive path segments matching personal or restricted sentinels.
#[must_use]
pub fn redact_sentinel_path(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let sensitive = lower.contains("/restricted/")
        || lower.starts_with("restricted/")
        || lower.contains("/personal/")
        || lower.starts_with("personal/");
    if sensitive {
        "[REDACTED_SENTINEL_PATH]".to_string()
    } else {
        path.to_string()
    }
}
