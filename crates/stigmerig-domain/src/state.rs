//! Pure validation and state-transition rules for `StigmeRig` tasks.

use crate::errors::StigmerigError;
use crate::models::{TaskRecord, TaskStatus};

const MAX_TASK_ID_LEN: usize = 64;

/// Validate task ID matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
///
/// # Errors
/// Returns `StigmerigError::InvalidTaskId` if empty, too long, or invalid characters appear.
pub fn validate_task_id(task_id: &str) -> Result<(), StigmerigError> {
    if task_id.is_empty() || task_id.len() > MAX_TASK_ID_LEN {
        return Err(StigmerigError::InvalidTaskId(task_id.to_string()));
    }
    let mut chars = task_id.chars();
    let Some(first) = chars.next() else {
        return Err(StigmerigError::InvalidTaskId(task_id.to_string()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(StigmerigError::InvalidTaskId(task_id.to_string()));
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        Ok(())
    } else {
        Err(StigmerigError::InvalidTaskId(task_id.to_string()))
    }
}

/// Validate that an agent identifier is non-empty and printable.
///
/// # Errors
/// Returns `StigmerigError::InvalidAgent` if empty, whitespace-only, or contains control chars.
pub fn validate_agent(agent: &str) -> Result<String, StigmerigError> {
    let trimmed = agent.trim();
    if trimmed.is_empty() {
        return Err(StigmerigError::InvalidAgent("agent must be non-empty".to_string()));
    }
    if agent.chars().any(|c| c.is_control() && !matches!(c, '\r' | '\n')) {
        return Err(StigmerigError::InvalidAgent("agent contains control characters".to_string()));
    }
    Ok(trimmed.to_string())
}

/// Validate that a lease TTL is positive and bounded.
///
/// # Errors
/// Returns `StigmerigError::InvalidInput` if zero or unreasonably large.
pub fn validate_ttl(ttl_secs: u64) -> Result<(), StigmerigError> {
    if ttl_secs == 0 || ttl_secs > 31_536_000 {
        return Err(StigmerigError::InvalidInput(format!(
            "ttl_seconds must be in 1..=31536000, got {ttl_secs}"
        )));
    }
    Ok(())
}

/// Check whether `agent` may claim `task` at `now_iso` under CAS lease rules.
#[must_use]
pub fn can_claim(task: &TaskRecord, agent: &str, now_iso: &str) -> bool {
    let Some(status) = TaskStatus::parse(&task.status) else {
        return false;
    };
    if !matches!(status, TaskStatus::Todo | TaskStatus::Working) {
        return false;
    }
    let claimant_matches = task.claimed_by.as_deref() == Some(agent);
    let lease_open = task.lease_until.as_deref().is_none_or(|l| l < now_iso);
    let unclaimed_todo = status == TaskStatus::Todo && task.claimed_by.is_none();
    claimant_matches || lease_open || unclaimed_todo
}

/// Check whether `agent` may submit `task` for review at `now_iso`.
#[must_use]
pub fn can_submit_review(task: &TaskRecord, agent: &str, now_iso: &str) -> bool {
    if task.status != "working" || task.claimed_by.as_deref() != Some(agent) {
        return false;
    }
    task.lease_until.as_deref().is_none_or(|l| l >= now_iso)
}
