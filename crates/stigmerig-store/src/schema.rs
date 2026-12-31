//! SQLite WAL schema initialization, v2 checks, and WORM trigger DDL.

use rusqlite::Connection;
use stigmerig_domain::{StigmerigError, GENESIS_HASH};

/// Standard WAL durability pragmas matching `src/stigmerig/db_audit.py`.
pub const WAL_PRAGMAS_SQL: &str = "\
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -64000;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 268435456;";

/// Apply standard WAL durability pragmas to an open read-write connection.
///
/// # Errors
/// Returns `StigmerigError::Storage` if SQLite rejects the pragma batch.
pub fn apply_wal_pragmas(conn: &Connection) -> Result<(), StigmerigError> {
    conn.execute_batch(WAL_PRAGMAS_SQL)
        .map_err(|e| StigmerigError::Storage(format!("wal pragmas failed: {e}")))
}

/// Apply pragmas for an attached `audit_db` schema.
///
/// # Errors
/// Returns `StigmerigError::Storage` if SQLite rejects the pragma batch.
pub fn apply_attached_audit_pragmas(conn: &Connection) -> Result<(), StigmerigError> {
    conn.execute_batch("PRAGMA audit_db.synchronous = NORMAL; PRAGMA audit_db.mmap_size = 268435456;")
        .map_err(|e| StigmerigError::Storage(format!("audit_db pragmas failed: {e}")))
}

/// Verify that `audit_log` uses schema v2 (contains `entry_hash` column).
///
/// # Errors
/// Returns `StigmerigError::LegacySchema` if `entry_hash` is missing.
pub fn verify_audit_schema_v2(conn: &Connection, schema_prefix: &str) -> Result<(), StigmerigError> {
    let sql = if schema_prefix == "audit_db" {
        "PRAGMA audit_db.table_info(audit_log)"
    } else {
        "PRAGMA table_info(audit_log)"
    };
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| StigmerigError::Storage(format!("table_info prepare failed: {e}")))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| StigmerigError::Storage(format!("table_info query failed: {e}")))?;
    let mut has_entry_hash = false;
    for col in cols {
        let name = col.map_err(|e| StigmerigError::Storage(format!("table_info row failed: {e}")))?;
        if name == "entry_hash" {
            has_entry_hash = true;
            break;
        }
    }
    if !has_entry_hash {
        return Err(StigmerigError::LegacySchema(
            "audit_log missing required 'entry_hash' column (schema v2)".to_string(),
        ));
    }
    Ok(())
}

/// Queue schema DDL creating all 5 tables and 7 indexes matching `src/stigmerig/db_schema.py`.
pub const QUEUE_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'todo',
    priority INTEGER DEFAULT 100,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    claimed_by TEXT,
    lease_until TEXT,
    version INTEGER DEFAULT 0,
    context_path TEXT,
    parent_id TEXT,
    tags TEXT,
    author TEXT,
    archetype TEXT DEFAULT 'diff_synthesizer',
    team TEXT NOT NULL DEFAULT 'default',
    rework_rounds INTEGER NOT NULL DEFAULT 0,
    claimed_paths_json TEXT
);
CREATE TABLE IF NOT EXISTS task_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent TEXT NOT NULL,
    payload TEXT,
    timestamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_events (
    id TEXT PRIMARY KEY,
    author_id TEXT NOT NULL,
    recipient_id TEXT,
    task_id TEXT,
    kind INTEGER NOT NULL DEFAULT 1,
    topic TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'acked',
    claimed_by TEXT,
    lease_until TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    acked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    model TEXT,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL,
    duration_ms INTEGER,
    agent TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS escalation_precedents (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL DEFAULT 1,
    task_id TEXT NOT NULL,
    scope_glob TEXT NOT NULL,
    decision_class TEXT NOT NULL,
    proposed_action TEXT NOT NULL,
    disposition TEXT NOT NULL,
    rationale TEXT NOT NULL,
    principal TEXT NOT NULL,
    required_approver_group TEXT,
    policy_sha256 TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL,
    audit_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_status_priority_created_id
    ON tasks(status, priority, created_at, id);
CREATE INDEX IF NOT EXISTS idx_tasks_parent_status
    ON tasks(parent_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_team_status
    ON tasks(team, status);
CREATE INDEX IF NOT EXISTS idx_task_events_task_id
    ON task_events(task_id, id);
CREATE INDEX IF NOT EXISTS idx_task_events_type_task_id
    ON task_events(event_type, task_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_task_usage_task_id
    ON task_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_escalation_scope_created
    ON escalation_precedents(scope_glob, decision_class, created_at DESC);";

fn ensure_claimed_paths_column(conn: &Connection) -> Result<(), StigmerigError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(tasks)")
        .map_err(|e| StigmerigError::Storage(format!("tasks table_info failed: {e}")))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| StigmerigError::Storage(format!("tasks table_info query failed: {e}")))?;
    for col in cols {
        let name =
            col.map_err(|e| StigmerigError::Storage(format!("tasks table_info row failed: {e}")))?;
        if name == "claimed_paths_json" {
            return Ok(());
        }
    }
    conn.execute_batch("ALTER TABLE tasks ADD COLUMN claimed_paths_json TEXT;")
        .map_err(|e| StigmerigError::Storage(format!("add claimed_paths_json failed: {e}")))
}

/// Create all 5 queue tables and 7 queue indexes matching `src/stigmerig/db_schema.py`.
///
/// # Errors
/// Returns `StigmerigError::Storage` on SQLite failure.
pub fn init_queue_schema(conn: &Connection) -> Result<(), StigmerigError> {
    conn.execute_batch(QUEUE_SCHEMA_SQL)
        .map_err(|e| StigmerigError::Storage(format!("init queue schema failed: {e}")))?;
    ensure_claimed_paths_column(conn)
}

/// Create `audit_log` v2 table and install all 4 WORM triggers matching `db_schema.py:223-258`.
///
/// # Errors
/// Returns `StigmerigError::Storage` or `StigmerigError::LegacySchema`.
pub fn init_audit_schema_and_triggers(conn: &Connection) -> Result<(), StigmerigError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            task_id TEXT NOT NULL,
            action TEXT NOT NULL,
            agent TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            payload_hash TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );",
    )
    .map_err(|e| StigmerigError::Storage(format!("create audit_log failed: {e}")))?;
    verify_audit_schema_v2(conn, "main")?;
    let verify_trigger = format!(
        "CREATE TRIGGER IF NOT EXISTS verify_hash_chain
        BEFORE INSERT ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'Hash chain broken: previous_hash does not match the latest entry_hash')
            WHERE NEW.previous_hash IS NOT COALESCE(
                (SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1),
                '{GENESIS_HASH}'
            );
        END;"
    );
    conn.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
        BEFORE DELETE ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'audit_log entries are append-only and cannot be deleted');
        END;
        CREATE TRIGGER IF NOT EXISTS prevent_audit_update
        BEFORE UPDATE ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'audit_log entries are append-only and cannot be updated');
        END;
        CREATE TRIGGER IF NOT EXISTS enforce_contiguous_audit_id
        AFTER INSERT ON audit_log
        BEGIN
            SELECT RAISE(ABORT, 'Audit ID break: id must be contiguous 1..N')
            WHERE NEW.id < 1 OR NEW.id IS NOT (SELECT COUNT(*) FROM audit_log);
        END;",
    )
    .map_err(|e| StigmerigError::Storage(format!("create worm triggers failed: {e}")))?;
    conn.execute_batch(&verify_trigger)
        .map_err(|e| StigmerigError::Storage(format!("create hash trigger failed: {e}")))
}
