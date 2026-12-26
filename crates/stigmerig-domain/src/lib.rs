//! Pure zero-I/O domain layer for `StigmeRig`.

pub mod clock;
pub mod errors;
pub mod hash;
pub mod models;
pub mod receipts;
pub mod sanitize;
pub mod security;
pub mod state;

pub use clock::{format_unix_utc_iso, Clock};
pub use errors::StigmerigError;
pub use hash::{compute_audit_merkle_root, compute_entry_hash, is_sha256_hex, sha256_hex, GENESIS_HASH};
pub use models::{AuditEntryHeader, AuditVerifyResult, TaskRecord, TaskStatus, TaskSummary};
pub use receipts::{sign_receipt_json, verify_receipt_json};
pub use sanitize::{redact_sentinel_or_marker_path, sanitize_cowan_text};
pub use security::{
    constant_time_eq_hex, extract_agent_principal, is_self_approval, redact_sentinel_path,
    EphemeralSecret,
};
pub use state::{can_claim, can_submit_review, validate_agent, validate_task_id, validate_ttl};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;

    #[test]
    fn golden_vector_matches_python_and_wave0() {
        let payload_hash = sha256_hex("{}");
        let header = AuditEntryHeader {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            task_id: "TSK-GOLD-001".to_string(),
            action: "task_claimed".to_string(),
            agent: "builder/agent-a".to_string(),
            verification_status: "in_progress".to_string(),
            payload_hash,
            previous_hash: GENESIS_HASH.to_string(),
        };
        assert_eq!(
            compute_entry_hash(&header),
            "6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc"
        );
    }

    #[test]
    fn merkle_root_handles_empty_single_and_odd_leaves() {
        assert_eq!(compute_audit_merkle_root(&[]), GENESIS_HASH);
        let h1 = sha256_hex("a");
        let h2 = sha256_hex("b");
        let h3 = sha256_hex("c");
        assert_eq!(compute_audit_merkle_root(std::slice::from_ref(&h1)), h1);
        let left = sha256_hex(&format!("{h1}:{h2}"));
        let right = sha256_hex(&format!("{h3}:{h3}"));
        assert_eq!(
            compute_audit_merkle_root(&[h1, h2, h3]),
            sha256_hex(&format!("{left}:{right}"))
        );
    }

    #[test]
    fn anti_self_approval_matches_composite_identities() {
        assert!(is_self_approval("seat/agent-a", "role:agent-a"));
        assert!(is_self_approval("agent-a@host1", "builder/agent-a"));
        assert!(!is_self_approval("builder/agent-a", "verifier/agent-b"));
    }

    #[test]
    fn clock_and_validation_work_without_io() {
        let clk = FixedClock::new(1_767_225_600);
        assert_eq!(clk.now_utc_iso(), "2026-01-01T00:00:00Z");
        assert!(validate_task_id("TASK-001").is_ok());
        assert!(validate_task_id("../evil").is_err());
        assert_eq!(redact_sentinel_path("Restricted/secret.md"), "[REDACTED_SENTINEL_PATH]");
        let secret = EphemeralSecret::new(b"token-123".to_vec());
        assert!(secret.ct_eq(&EphemeralSecret::new(b"token-123".to_vec())));
    }
}
