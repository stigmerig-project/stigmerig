//! Pure data models shared across `StigmeRig` crates.

use serde::{Deserialize, Serialize};

/// Canonical task status values matching `src/stigmerig/cli.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Todo,
    Working,
    Review,
    Done,
    Blocked,
    Cancelled,
    Canceled,
    Archived,
}

impl TaskStatus {
    /// Parse a status string into a typed `TaskStatus`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "todo" => Some(Self::Todo),
            "working" => Some(Self::Working),
            "review" => Some(Self::Review),
            "done" => Some(Self::Done),
            "blocked" => Some(Self::Blocked),
            "cancelled" => Some(Self::Cancelled),
            "canceled" => Some(Self::Canceled),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }

    /// Return the canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Todo => "todo",
            Self::Working => "working",
            Self::Review => "review",
            Self::Done => "done",
            Self::Blocked => "blocked",
            Self::Cancelled => "cancelled",
            Self::Canceled => "canceled",
            Self::Archived => "archived",
        }
    }

    /// Return true for terminal closed statuses excluded by default listing.
    #[must_use]
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Done | Self::Cancelled | Self::Canceled | Self::Archived)
    }
}

/// Full 17-column task record matching `queue.db` `tasks` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub title: String,
    pub status: String,
    pub priority: i64,
    pub created_at: String,
    pub updated_at: String,
    pub claimed_by: Option<String>,
    pub lease_until: Option<String>,
    pub version: i64,
    pub context_path: Option<String>,
    pub parent_id: Option<String>,
    pub tags: Option<String>,
    pub author: Option<String>,
    pub archetype: Option<String>,
    pub team: String,
    pub rework_rounds: i64,
    pub claimed_paths_json: Option<String>,
}

/// Compact 6-field task summary matching plain `stigmerig task list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskSummary {
    pub id: String,
    pub status: String,
    pub priority: i64,
    pub title: String,
    pub parent_id: Option<String>,
    pub claimed_by: Option<String>,
}

impl From<&TaskRecord> for TaskSummary {
    fn from(task: &TaskRecord) -> Self {
        Self {
            id: task.id.clone(),
            status: task.status.clone(),
            priority: task.priority,
            title: task.title.clone(),
            parent_id: task.parent_id.clone(),
            claimed_by: task.claimed_by.clone(),
        }
    }
}

/// Header fields bound into a WORM `audit_log` SHA-256 entry hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryHeader {
    pub timestamp: String,
    pub task_id: String,
    pub action: String,
    pub agent: String,
    pub verification_status: String,
    pub payload_hash: String,
    pub previous_hash: String,
}

/// Result returned by hash-chain and Merkle verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub ok: bool,
    pub entries: usize,
    pub merkle_root: String,
    pub message: String,
}
