//! Typed domain error enum for `StigmeRig`.

use thiserror::Error;

/// Domain, validation, security, and storage errors returned across crates.
#[derive(Debug, Error)]
pub enum StigmerigError {
    #[error("invalid task id: {0}")]
    InvalidTaskId(String),
    #[error("invalid agent identifier: {0}")]
    InvalidAgent(String),
    #[error("invalid task status: {0}")]
    InvalidStatus(String),
    #[error("invalid transition: {0}")]
    InvalidTransition(String),
    #[error("self-approval forbidden for actor '{actor}' and verifier '{verifier}'")]
    SelfApprovalForbidden { actor: String, verifier: String },
    #[error("lease conflict: {0}")]
    LeaseConflict(String),
    #[error("legacy audit schema detected: {0}")]
    LegacySchema(String),
    #[error("reparse point or symlink blocked: {0}")]
    ReparsePointBlocked(String),
    #[error("hash chain broken: {0}")]
    HashChainBroken(String),
    #[error("audit id break: {0}")]
    AuditIdBreak(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
