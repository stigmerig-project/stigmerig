//! Parameterized read and coupled CAS write queries for `queue.db`.

use crate::tx::{append_coupled_audit, open_readonly, run_coupled_tx, AuditAppendSpec};
use rusqlite::{params, types::Value, Connection, Row};
use serde_json::json;
use std::fmt::Write as _;
use std::path::Path;
use stigmerig_domain::{
    can_claim, can_submit_review, validate_agent, validate_task_id, validate_ttl, Clock,
    StigmerigError, TaskRecord,
};

const SELECT_TASK_COLS: &str = "\
SELECT id, title, status, COALESCE(priority, 100), created_at, updated_at, \
claimed_by, lease_until, COALESCE(version, 0), context_path, parent_id, tags, \
author, archetype, COALESCE(team, 'default'), COALESCE(rework_rounds, 0) FROM tasks";

/// Filter parameters for `list_tasks`.
#[derive(Default)]
pub struct ListTasksFilter<'a> {
    pub status: Option<&'a str>,
    pub parent_id: Option<&'a str>,
    pub team: Option<&'a str>,
    pub active_only: bool,
}

#[allow(clippy::elidable_lifetime_names)]
fn map_task_row<'r>(row: &Row<'r>) -> rusqlite::Result<TaskRecord> {
    Ok(TaskRecord {
        id: row.get(0)?,
        title: row.get(1)?,
        status: row.get(2)?,
        priority: row.get(3)?,
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
        claimed_by: row.get(6)?,
        lease_until: row.get(7)?,
        version: row.get(8)?,
        context_path: row.get(9)?,
        parent_id: row.get(10)?,
        tags: row.get(11)?,
        author: row.get(12)?,
        archetype: row.get(13)?,
        team: row.get(14)?,
        rework_rounds: row.get(15)?,
    })
}

fn read_task_conn(conn: &Connection, task_id: &str) -> Result<Option<TaskRecord>, StigmerigError> {
    let sql = format!("{SELECT_TASK_COLS} WHERE id = ?1");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| StigmerigError::Storage(format!("get_task prepare failed: {e}")))?;
    let mut rows = stmt
        .query_map(params![task_id], map_task_row)
        .map_err(|e| StigmerigError::Storage(format!("get_task query failed: {e}")))?;
    match rows.next() {
        Some(item) => item.map(Some).map_err(|e| StigmerigError::Storage(e.to_string())),
        None => Ok(None),
    }
}

/// Fetch a single task record by ID using a live `mode=ro` connection.
///
/// # Errors
/// Returns `StigmerigError` on validation, reparse, or SQLite failure.
pub fn get_task(rig_dir: &Path, task_id: &str) -> Result<Option<TaskRecord>, StigmerigError> {
    validate_task_id(task_id)?;
    let conn = open_readonly(rig_dir, &rig_dir.join("queue.db"))?;
    read_task_conn(&conn, task_id)
}

/// List tasks ordered by `priority ASC, created_at ASC, id ASC`.
///
/// # Errors
/// Returns `StigmerigError` on reparse or SQLite failure.
pub fn list_tasks(rig_dir: &Path, filter: &ListTasksFilter<'_>) -> Result<Vec<TaskRecord>, StigmerigError> {
    let conn = open_readonly(rig_dir, &rig_dir.join("queue.db"))?;
    let mut sql = format!("{SELECT_TASK_COLS} WHERE 1=1");
    let mut args: Vec<Value> = Vec::new();
    if let Some(status) = filter.status {
        args.push(Value::Text(status.to_string()));
        let _ = write!(sql, " AND status = ?{}", args.len());
    } else if filter.active_only {
        sql.push_str(" AND status NOT IN ('done', 'cancelled', 'canceled', 'archived')");
    }
    if let Some(parent) = filter.parent_id {
        args.push(Value::Text(parent.to_string()));
        let _ = write!(sql, " AND parent_id = ?{}", args.len());
    }
    if let Some(team) = filter.team {
        args.push(Value::Text(team.to_string()));
        let _ = write!(sql, " AND team = ?{}", args.len());
    }
    sql.push_str(" ORDER BY priority ASC, created_at ASC, id ASC");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| StigmerigError::Storage(format!("list_tasks prepare failed: {e}")))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args), map_task_row)
        .map_err(|e| StigmerigError::Storage(format!("list_tasks query failed: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| StigmerigError::Storage(e.to_string()))?);
    }
    Ok(out)
}

fn read_max_pending_review(rig_dir: &Path) -> Option<i64> {
    let rig_json = rig_dir.join("rig.json");
    crate::tx::guard_db_paths_and_ancestors(rig_dir, &rig_json, false).ok()?;
    let meta = std::fs::symlink_metadata(&rig_json).ok()?;
    if !meta.file_type().is_file() || meta.len() > 2 * 1024 * 1024 {
        return None;
    }
    let text = std::fs::read_to_string(&rig_json).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    val.get("max_pending_review").and_then(serde_json::Value::as_i64)
}

fn record_task_event(
    conn: &Connection,
    task_id: &str,
    event_type: &str,
    agent: &str,
    payload: &str,
    ts: &str,
) -> Result<(), StigmerigError> {
    conn.execute(
        "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![task_id, event_type, agent, payload, ts],
    )
    .map_err(|e| StigmerigError::Storage(format!("task_events insert failed: {e}")))?;
    Ok(())
}

fn check_review_backpressure(
    conn: &Connection,
    task_status: &str,
    max_pending: Option<i64>,
) -> Result<Option<(i64, i64)>, StigmerigError> {
    if task_status != "todo" {
        return Ok(None);
    }
    let Some(limit) = max_pending else {
        return Ok(None);
    };
    let pending: i64 = conn
        .query_row("SELECT COUNT(*) FROM tasks WHERE status = 'review'", [], |r| r.get(0))
        .map_err(|e| StigmerigError::Storage(e.to_string()))?;
    if pending >= limit {
        Ok(Some((pending, limit)))
    } else {
        Ok(None)
    }
}

fn claim_conflict_error(task: &TaskRecord, clean_agent: &str, now_str: &str) -> StigmerigError {
    if task.status != "todo" && task.status != "working" {
        return StigmerigError::LeaseConflict(format!("non-claimable status '{}'", task.status));
    }
    if let (Some(holder), Some(until)) = (&task.claimed_by, &task.lease_until) {
        if holder != clean_agent && until.as_str() >= now_str {
            return StigmerigError::LeaseConflict(format!(
                "active lease held by '{holder}' until {until}; Fix: run 'stigmerig task claim --next --agent {clean_agent}'"
            ));
        }
    }
    StigmerigError::LeaseConflict("concurrent modification or lease conflict".to_string())
}

/// Atomically claim a task lease in a coupled `queue.db` + `audit.db` transaction.
///
/// # Errors
/// Returns `StigmerigError` on validation, lease conflict, backpressure, or SQLite error.
pub fn claim_task(
    rig_dir: &Path,
    task_id: &str,
    agent: &str,
    ttl_secs: u64,
    force_backpressure: bool,
    clock: &dyn Clock,
) -> Result<(), StigmerigError> {
    validate_task_id(task_id)?;
    let clean_agent = validate_agent(agent)?;
    validate_ttl(ttl_secs)?;
    let now_str = clock.now_utc_iso();
    let lease_until = clock.add_seconds_utc_iso(ttl_secs)?;
    let max_pending = if force_backpressure { None } else { read_max_pending_review(rig_dir) };

    run_coupled_tx(rig_dir, |conn| {
        let Some(task) = read_task_conn(conn, task_id)? else {
            return Err(StigmerigError::InvalidTaskId(format!("task not found: {task_id}")));
        };
        if !can_claim(&task, &clean_agent, &now_str) {
            return Err(claim_conflict_error(&task, &clean_agent, &now_str));
        }
        if let Some((pending, limit)) = check_review_backpressure(conn, &task.status, max_pending)? {
            return Err(StigmerigError::LeaseConflict(format!(
                "Review backpressure active ({pending}/{limit} pending review); Fix: verify/approve a review task or pass --force-backpressure"
            )));
        }
        let updated = conn
            .execute(
                "UPDATE tasks SET claimed_by = ?1, lease_until = ?2, status = 'working', \
                 version = version + 1, updated_at = ?3 \
                 WHERE id = ?4 AND version = ?5 AND status IN ('todo', 'working') \
                 AND (claimed_by = ?1 OR lease_until IS NULL OR lease_until < ?3 \
                 OR (status = 'todo' AND claimed_by IS NULL))",
                params![clean_agent, lease_until, now_str, task_id, task.version],
            )
            .map_err(|e| StigmerigError::Storage(format!("claim update failed: {e}")))?;
        if updated != 1 {
            return Ok(None);
        }
        let payload = json!({ "lease_until": lease_until }).to_string();
        record_task_event(conn, task_id, "claimed", &clean_agent, &payload, &now_str)?;
        let safe_agent = clean_agent.replace(['\r', '\n'], " ");
        append_coupled_audit(
            conn,
            &AuditAppendSpec {
                timestamp: &now_str,
                task_id,
                action: "task_claimed",
                agent: &safe_agent,
                verification_status: "in_progress",
                payload_json: &payload,
            },
        )?;
        Ok(Some(()))
    })
}

/// Atomically transition a claimed `working` task to `review`.
///
/// # Errors
/// Returns `StigmerigError` on validation, lease conflict, or SQLite error.
pub fn submit_for_review(
    rig_dir: &Path,
    task_id: &str,
    agent: &str,
    summary: &str,
    clock: &dyn Clock,
) -> Result<(), StigmerigError> {
    validate_task_id(task_id)?;
    let clean_agent = validate_agent(agent)?;
    let clean_summary = summary.trim();
    if clean_summary.is_empty() {
        return Err(StigmerigError::InvalidInput("summary must be non-empty".to_string()));
    }
    let now_str = clock.now_utc_iso();
    run_coupled_tx(rig_dir, |conn| {
        let Some(task) = read_task_conn(conn, task_id)? else {
            return Err(StigmerigError::InvalidTaskId(format!("task not found: {task_id}")));
        };
        if !can_submit_review(&task, &clean_agent, &now_str) {
            return Ok(None);
        }
        let updated = conn
            .execute(
                "UPDATE tasks SET status = 'review', lease_until = NULL, version = version + 1, \
                 updated_at = ?1 WHERE id = ?2 AND status = 'working' AND claimed_by = ?3 \
                 AND version = ?4 AND (lease_until IS NULL OR lease_until >= ?1)",
                params![now_str, task_id, clean_agent, task.version],
            )
            .map_err(|e| StigmerigError::Storage(format!("review update failed: {e}")))?;
        if updated != 1 {
            return Ok(None);
        }
        let payload = json!({ "summary": clean_summary }).to_string();
        record_task_event(conn, task_id, "review_submitted", &clean_agent, &payload, &now_str)?;
        let safe_agent = clean_agent.replace(['\r', '\n'], " ");
        append_coupled_audit(
            conn,
            &AuditAppendSpec {
                timestamp: &now_str,
                task_id,
                action: "task_review_submitted",
                agent: &safe_agent,
                verification_status: "pending_review",
                payload_json: &payload,
            },
        )?;
        Ok(Some(()))
    })
}
