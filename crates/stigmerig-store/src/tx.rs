//! Reparse/symlink guards, safe read-only opens, and coupled `ATTACH DATABASE` transactions.

use crate::schema::{apply_attached_audit_pragmas, apply_wal_pragmas, verify_audit_schema_v2};
use rusqlite::{params, Connection, OpenFlags};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;
use stigmerig_domain::{compute_entry_hash, sha256_hex, AuditEntryHeader, StigmerigError, GENESIS_HASH};

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Reject symlinks and NTFS reparse points before opening any SQLite path.
///
/// # Errors
/// Returns `StigmerigError::ReparsePointBlocked` if the path is a symlink or junction.
pub fn guard_no_reparse_link(path: &Path) -> Result<(), StigmerigError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(StigmerigError::Storage(format!("metadata failed: {e}"))),
    };
    if meta.file_type().is_symlink() {
        return Err(StigmerigError::ReparsePointBlocked(path.display().to_string()));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(StigmerigError::ReparsePointBlocked(path.display().to_string()));
        }
    }
    Ok(())
}

/// Encode a filesystem path into a SQLite `file:` URI query string.
fn encode_sqlite_uri(path: &Path, query: &str) -> String {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut raw = abs.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = raw.strip_prefix("//?/") {
        raw = stripped.to_string();
    }
    let mut encoded = String::with_capacity(raw.len() + 24);
    encoded.push_str("file:");
    if !raw.starts_with('/') {
        encoded.push('/');
    }
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b':' => {
                encoded.push(char::from(byte));
            }
            other => {
                let _ = write!(encoded, "%{other:02X}");
            }
        }
    }
    encoded.push('?');
    encoded.push_str(query);
    encoded
}

fn readonly_flags() -> OpenFlags {
    let base = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    #[cfg(unix)]
    {
        base | OpenFlags::SQLITE_OPEN_NOFOLLOW
    }
    #[cfg(not(unix))]
    {
        base
    }
}

/// Open a live SQLite database strictly read-only with `?mode=ro` (never `immutable=1`).
///
/// # Errors
/// Returns `StigmerigError::ReparsePointBlocked` or `StigmerigError::Storage`.
pub fn open_readonly(rig_dir: &Path, db_path: &Path) -> Result<Connection, StigmerigError> {
    guard_no_reparse_link(rig_dir)?;
    guard_no_reparse_link(db_path)?;
    let uri = encode_sqlite_uri(db_path, "mode=ro");
    let conn = Connection::open_with_flags(&uri, readonly_flags())
        .map_err(|e| StigmerigError::Storage(format!("open_readonly failed ({}): {e}", db_path.display())))?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    Ok(conn)
}

/// Open a detached snapshot copy read-only (`immutable=1` allowed only on static copies).
///
/// # Errors
/// Returns `StigmerigError::ReparsePointBlocked` or `StigmerigError::Storage`.
pub fn open_snapshot_readonly(snapshot_db: &Path) -> Result<Connection, StigmerigError> {
    guard_no_reparse_link(snapshot_db)?;
    let uri = encode_sqlite_uri(snapshot_db, "mode=ro&immutable=1");
    Connection::open_with_flags(&uri, readonly_flags())
        .map_err(|e| StigmerigError::Storage(format!("open_snapshot_readonly failed: {e}")))
}

/// Audit entry specification appended inside a coupled write transaction.
pub struct AuditAppendSpec<'a> {
    pub timestamp: &'a str,
    pub task_id: &'a str,
    pub action: &'a str,
    pub agent: &'a str,
    pub verification_status: &'a str,
    pub payload_json: &'a str,
}

/// Append one hash-chained row into `audit_db.audit_log` inside an active transaction.
///
/// # Errors
/// Returns `StigmerigError::Storage` if SQLite or a WORM trigger aborts the insert.
pub fn append_coupled_audit(conn: &Connection, spec: &AuditAppendSpec<'_>) -> Result<String, StigmerigError> {
    let previous_hash: String = conn
        .query_row(
            "SELECT entry_hash FROM audit_db.audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or_else(|_| GENESIS_HASH.to_string());
    let payload_hash = sha256_hex(spec.payload_json);
    let header = AuditEntryHeader {
        timestamp: spec.timestamp.to_string(),
        task_id: spec.task_id.to_string(),
        action: spec.action.to_string(),
        agent: spec.agent.to_string(),
        verification_status: spec.verification_status.to_string(),
        payload_hash: payload_hash.clone(),
        previous_hash: previous_hash.clone(),
    };
    let entry_hash = compute_entry_hash(&header);
    conn.execute(
        "INSERT INTO audit_db.audit_log \
         (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            spec.timestamp,
            spec.task_id,
            spec.action,
            spec.agent,
            spec.verification_status,
            payload_hash,
            previous_hash,
            entry_hash
        ],
    )
    .map_err(|e| StigmerigError::Storage(format!("audit insert failed: {e}")))?;
    Ok(entry_hash)
}

/// Execute queue + audit mutations atomically via `ATTACH DATABASE` and `BEGIN IMMEDIATE`.
///
/// # Errors
/// Rolls back on any error and returns `StigmerigError`.
pub fn run_coupled_tx<T, F>(rig_dir: &Path, mut body: F) -> Result<T, StigmerigError>
where
    F: FnMut(&Connection) -> Result<Option<T>, StigmerigError>,
{
    let queue_path = rig_dir.join("queue.db");
    let audit_path = rig_dir.join("audit.db");
    guard_no_reparse_link(rig_dir)?;
    guard_no_reparse_link(&queue_path)?;
    guard_no_reparse_link(&audit_path)?;

    let conn = Connection::open(&queue_path)
        .map_err(|e| StigmerigError::Storage(format!("open queue.db failed: {e}")))?;
    let _ = conn.busy_timeout(Duration::from_secs(5));
    apply_wal_pragmas(&conn)?;
    conn.execute("ATTACH DATABASE ?1 AS audit_db", params![audit_path.to_string_lossy().to_string()])
        .map_err(|e| StigmerigError::Storage(format!("ATTACH audit.db failed: {e}")))?;
    let result = execute_attached_body(&conn, &mut body);
    let _ = conn.execute("DETACH DATABASE audit_db", []);
    result
}

fn execute_attached_body<T, F>(conn: &Connection, body: &mut F) -> Result<T, StigmerigError>
where
    F: FnMut(&Connection) -> Result<Option<T>, StigmerigError>,
{
    apply_attached_audit_pragmas(conn)?;
    verify_audit_schema_v2(conn, "audit_db")?;
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| StigmerigError::Storage(format!("BEGIN IMMEDIATE failed: {e}")))?;
    match body(conn) {
        Ok(Some(value)) => {
            conn.execute_batch("COMMIT;")
                .map_err(|e| StigmerigError::Storage(format!("COMMIT failed: {e}")))?;
            Ok(value)
        }
        Ok(None) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(StigmerigError::LeaseConflict("concurrent modification or lease conflict".to_string()))
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}
