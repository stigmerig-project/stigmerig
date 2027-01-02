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
author, archetype, COALESCE(team, 'default'), COALESCE(rework_rounds, 0), \
claimed_paths_json FROM tasks";

const SELECT_TASK_COLS_LEGACY: &str = "\
SELECT id, title, status, COALESCE(priority, 100), created_at, updated_at, \
claimed_by, lease_until, COALESCE(version, 0), context_path, parent_id, tags, \
author, archetype, COALESCE(team, 'default'), COALESCE(rework_rounds, 0), \
NULL FROM tasks";

/// Return `true` if a task belongs to the private `personal` team or tag scope.
#[must_use]
pub fn is_personal_task(team: &str, tags: Option<&str>) -> bool {
    if team.trim().eq_ignore_ascii_case("personal") {
        return true;
    }
    let Some(raw) = tags else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(trimmed) {
            return parsed.iter().any(|t| t.trim().eq_ignore_ascii_case("personal"));
        }
    }
    trimmed.split(',').any(|t| t.trim().eq_ignore_ascii_case("personal"))
}

/// Filter parameters for `list_tasks`.
#[derive(Default)]
pub struct ListTasksFilter<'a> {
    pub status: Option<&'a str>,
    pub parent_id: Option<&'a str>,
    pub team: Option<&'a str>,
    pub active_only: bool,
    pub allow_personal: bool,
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
        claimed_paths_json: row.get(16)?,
    })
}

fn has_claimed_paths(conn: &Connection) -> bool {
    has_column(conn, "claimed_paths_json").unwrap_or(false)
}

fn read_task_conn(conn: &Connection, task_id: &str) -> Result<Option<TaskRecord>, StigmerigError> {
    let base = if has_claimed_paths(conn) { SELECT_TASK_COLS } else { SELECT_TASK_COLS_LEGACY };
    let sql = format!("{base} WHERE id = ?1");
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

/// Fetch a single task record by ID, hiding personal-queue tasks unless `allow_personal` is `true`.
///
/// # Errors
/// Returns `StigmerigError` on validation, reparse, or SQLite failure.
pub fn get_task_scoped(
    rig_dir: &Path,
    task_id: &str,
    allow_personal: bool,
) -> Result<Option<TaskRecord>, StigmerigError> {
    validate_task_id(task_id)?;
    let conn = open_readonly(rig_dir, &rig_dir.join("queue.db"))?;
    let task = read_task_conn(&conn, task_id)?;
    if let Some(ref rec) = task {
        if !allow_personal && is_personal_task(&rec.team, rec.tags.as_deref()) {
            return Ok(None);
        }
    }
    Ok(task)
}

/// Fetch a single task record by ID using a live `mode=ro` connection (excludes personal tasks).
///
/// # Errors
/// Returns `StigmerigError` on validation, reparse, or SQLite failure.
pub fn get_task(rig_dir: &Path, task_id: &str) -> Result<Option<TaskRecord>, StigmerigError> {
    get_task_scoped(rig_dir, task_id, false)
}

/// List tasks ordered by `priority ASC, created_at ASC, id ASC`.
///
/// # Errors
/// Returns `StigmerigError` on reparse or SQLite failure.
#[allow(clippy::elidable_lifetime_names)]
pub fn list_tasks<'a>(rig_dir: &Path, filter: &ListTasksFilter<'a>) -> Result<Vec<TaskRecord>, StigmerigError> {
    let conn = open_readonly(rig_dir, &rig_dir.join("queue.db"))?;
    let base = if has_claimed_paths(&conn) { SELECT_TASK_COLS } else { SELECT_TASK_COLS_LEGACY };
    let mut sql = format!("{base} WHERE 1=1");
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
        let rec = item.map_err(|e| StigmerigError::Storage(e.to_string()))?;
        if !filter.allow_personal && is_personal_task(&rec.team, rec.tags.as_deref()) {
            continue;
        }
        out.push(rec);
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

/// Request parameters for claiming a task with optional advisory path leases.
pub struct ClaimWithPathsRequest<'a> {
    pub task_id: &'a str,
    pub agent: &'a str,
    pub ttl_secs: u64,
    pub force_backpressure: bool,
    pub claimed_paths: &'a [String],
}

fn normalize_claimed_paths(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw {
        let replaced = item.trim().replace('\\', "/");
        let mut s = replaced.as_str();
        while let Some(rest) = s.strip_prefix("./") {
            s = rest;
        }
        if !s.is_empty() && !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    out
}

fn has_column(conn: &Connection, col_name: &str) -> Result<bool, StigmerigError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(tasks)")
        .map_err(|e| StigmerigError::Storage(format!("pragma table_info failed: {e}")))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| StigmerigError::Storage(format!("pragma table_info map failed: {e}")))?;
    for name in rows {
        if name.map_err(|e| StigmerigError::Storage(e.to_string()))? == col_name {
            return Ok(true);
        }
    }
    Ok(false)
}

fn glob_match(pattern: &str, candidate: &str) -> bool {
    let pat: Vec<char> = pattern.to_lowercase().chars().collect();
    let hay: Vec<char> = candidate.to_lowercase().chars().collect();
    let (mut pat_idx, mut hay_idx) = (0_usize, 0_usize);
    let (mut star_pos, mut match_pos) = (None::<usize>, 0_usize);
    while let Some(&hc) = hay.get(hay_idx) {
        if let Some(&pc) = pat.get(pat_idx) {
            if pc == '?' || pc == hc {
                pat_idx += 1;
                hay_idx += 1;
                continue;
            }
            if pc == '*' {
                star_pos = Some(pat_idx);
                match_pos = hay_idx;
                pat_idx += 1;
                continue;
            }
        }
        if let Some(sp) = star_pos {
            pat_idx = sp + 1;
            match_pos += 1;
            hay_idx = match_pos;
        } else {
            return false;
        }
    }
    while pat.get(pat_idx) == Some(&'*') {
        pat_idx += 1;
    }
    pat_idx == pat.len()
}

fn globs_overlap(a: &str, b: &str) -> bool {
    let la = a.to_lowercase();
    let lb = b.to_lowercase();
    if la == lb || glob_match(&la, &lb) || glob_match(&lb, &la) {
        return true;
    }
    let has_wild = |s: &str| s.contains('*') || s.contains('?') || s.contains('[');
    if has_wild(&la) && has_wild(&lb) {
        let pa: Vec<&str> = la.split('/').filter(|s| !s.is_empty()).collect();
        let pb: Vec<&str> = lb.split('/').filter(|s| !s.is_empty()).collect();
        for (sa, sb) in pa.iter().zip(pb.iter()) {
            if has_wild(sa) || has_wild(sb) {
                return true;
            }
            if sa != sb {
                return false;
            }
        }
        return true;
    }
    false
}

fn find_overlap_warnings(
    conn: &Connection,
    task_id: &str,
    norm_paths: &[String],
) -> Result<Vec<String>, StigmerigError> {
    if norm_paths.is_empty() || !has_column(conn, "claimed_paths_json")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT id, claimed_by, claimed_paths_json FROM tasks \
             WHERE status = 'working' AND id != ?1 AND claimed_paths_json IS NOT NULL",
        )
        .map_err(|e| StigmerigError::Storage(format!("overlap query prepare failed: {e}")))?;
    let rows = stmt
        .query_map(params![task_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| StigmerigError::Storage(format!("overlap query map failed: {e}")))?;
    let mut warnings = Vec::new();
    for item in rows {
        let (sib_id, sib_by, raw_json) =
            item.map_err(|e| StigmerigError::Storage(e.to_string()))?;
        let Ok(existing) = serde_json::from_str::<Vec<String>>(&raw_json) else {
            continue;
        };
        let existing_norm = normalize_claimed_paths(&existing);
        let overlaps = norm_paths
            .iter()
            .any(|np| existing_norm.iter().any(|ep| globs_overlap(np, ep)));
        if overlaps {
            let owner = sib_by.unwrap_or_else(|| "unknown".to_string());
            warnings.push(format!(
                "Overlap warning: active task {sib_id} (claimed_by={owner}) overlaps claimed paths"
            ));
        }
    }
    Ok(warnings)
}

fn execute_claim_update(
    conn: &Connection,
    task: &TaskRecord,
    clean_agent: &str,
    times: (&str, &str),
    norm_paths: &[String],
) -> Result<usize, StigmerigError> {
    let (now_str, lease_until) = times;
    let res = if norm_paths.is_empty() {
        conn.execute(
            "UPDATE tasks SET claimed_by = ?1, lease_until = ?2, status = 'working', \
             version = version + 1, updated_at = ?3 \
             WHERE id = ?4 AND version = ?5 AND status IN ('todo', 'working') \
             AND (claimed_by = ?1 OR lease_until IS NULL OR lease_until < ?3 \
             OR (status = 'todo' AND claimed_by IS NULL))",
            params![clean_agent, lease_until, now_str, task.id, task.version],
        )
    } else {
        if !has_column(conn, "claimed_paths_json")? {
            conn.execute("ALTER TABLE tasks ADD COLUMN claimed_paths_json TEXT", [])
                .map_err(|e| StigmerigError::Storage(format!("alter tasks failed: {e}")))?;
        }
        let paths_json = serde_json::to_string(norm_paths)
            .map_err(|e| StigmerigError::Storage(format!("paths json failed: {e}")))?;
        conn.execute(
            "UPDATE tasks SET claimed_by = ?1, lease_until = ?2, status = 'working', \
             version = version + 1, updated_at = ?3, claimed_paths_json = ?6 \
             WHERE id = ?4 AND version = ?5 AND status IN ('todo', 'working') \
             AND (claimed_by = ?1 OR lease_until IS NULL OR lease_until < ?3 \
             OR (status = 'todo' AND claimed_by IS NULL))",
            params![clean_agent, lease_until, now_str, task.id, task.version, paths_json],
        )
    };
    res.map_err(|e| StigmerigError::Storage(format!("claim update failed: {e}")))
}

fn record_claim_receipt(
    conn: &Connection,
    task_id: &str,
    clean_agent: &str,
    times: (&str, &str),
    norm_paths: &[String],
) -> Result<(), StigmerigError> {
    let (now_str, lease_until) = times;
    let payload = if norm_paths.is_empty() {
        json!({ "lease_until": lease_until }).to_string()
    } else {
        json!({ "lease_until": lease_until, "claimed_paths": norm_paths }).to_string()
    };
    record_task_event(conn, task_id, "claimed", clean_agent, &payload, now_str)?;
    let safe_agent = clean_agent.replace(['\r', '\n'], " ");
    append_coupled_audit(
        conn,
        &AuditAppendSpec {
            timestamp: now_str,
            task_id,
            action: "task_claimed",
            agent: &safe_agent,
            verification_status: "in_progress",
            payload_json: &payload,
        },
    )?;
    Ok(())
}

/// Atomically claim a task lease with optional advisory path leases and overlap warnings.
///
/// # Errors
/// Returns `StigmerigError` on validation, lease conflict, backpressure, or SQLite error.
#[allow(clippy::elidable_lifetime_names)]
pub fn claim_task_with_paths<'a>(
    rig_dir: &Path,
    req: &ClaimWithPathsRequest<'a>,
    clock: &dyn Clock,
) -> Result<Vec<String>, StigmerigError> {
    validate_task_id(req.task_id)?;
    let clean_agent = validate_agent(req.agent)?;
    validate_ttl(req.ttl_secs)?;
    let norm_paths = normalize_claimed_paths(req.claimed_paths);
    let now_str = clock.now_utc_iso();
    let lease_until = clock.add_seconds_utc_iso(req.ttl_secs)?;
    let max_pending = if req.force_backpressure { None } else { read_max_pending_review(rig_dir) };

    run_coupled_tx(rig_dir, |conn| {
        let Some(task) = read_task_conn(conn, req.task_id)? else {
            return Err(StigmerigError::InvalidTaskId(format!("task not found: {}", req.task_id)));
        };
        if !can_claim(&task, &clean_agent, &now_str) {
            return Err(claim_conflict_error(&task, &clean_agent, &now_str));
        }
        if let Some((pending, limit)) = check_review_backpressure(conn, &task.status, max_pending)? {
            return Err(StigmerigError::LeaseConflict(format!(
                "Review backpressure active ({pending}/{limit} pending review); Fix: verify/approve a review task or pass --force-backpressure"
            )));
        }
        let times = (now_str.as_str(), lease_until.as_str());
        if execute_claim_update(conn, &task, &clean_agent, times, &norm_paths)? != 1 {
            return Ok(None);
        }
        let warnings = find_overlap_warnings(conn, req.task_id, &norm_paths)?;
        record_claim_receipt(conn, req.task_id, &clean_agent, times, &norm_paths)?;
        Ok(Some(warnings))
    })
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
    let req = ClaimWithPathsRequest {
        task_id,
        agent,
        ttl_secs,
        force_backpressure,
        claimed_paths: &[],
    };
    claim_task_with_paths(rig_dir, &req, clock).map(|_| ())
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
