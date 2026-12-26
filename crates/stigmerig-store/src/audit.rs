//! Read-only SHA-256 WORM hash-chain and pairwise Merkle root verification.

use crate::tx::open_readonly;
use rusqlite::Row;
use std::path::Path;
use stigmerig_domain::{
    compute_audit_merkle_root, compute_entry_hash, constant_time_eq_hex, is_sha256_hex,
    AuditEntryHeader, AuditVerifyResult, StigmerigError, GENESIS_HASH,
};

struct AuditRow {
    id: i64,
    header: AuditEntryHeader,
    entry_hash: String,
}

fn map_audit_row(row: &Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        id: row.get(0)?,
        header: AuditEntryHeader {
            timestamp: row.get(1)?,
            task_id: row.get(2)?,
            action: row.get(3)?,
            agent: row.get(4)?,
            verification_status: row.get(5)?,
            payload_hash: row.get(6)?,
            previous_hash: row.get(7)?,
        },
        entry_hash: row.get(8)?,
    })
}

fn invalid_result(entries: usize, message: String) -> AuditVerifyResult {
    AuditVerifyResult {
        ok: false,
        entries,
        merkle_root: String::new(),
        message,
    }
}

/// Verify the complete `audit.db` hash chain and compute its pairwise binary Merkle root.
///
/// # Errors
/// Returns `StigmerigError::ReparsePointBlocked` or `StigmerigError::Storage` on open errors.
pub fn verify_audit_chain(rig_dir: &Path) -> Result<AuditVerifyResult, StigmerigError> {
    let audit_path = rig_dir.join("audit.db");
    let conn = open_readonly(rig_dir, &audit_path)?;
    let table_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'",
            [],
            |r| r.get(0),
        )
        .ok();
    match table_sql {
        None => return Ok(invalid_result(0, "audit_log table missing".to_string())),
        Some(sql) if sql.to_ascii_uppercase().contains("VIRTUAL TABLE") => {
            return Ok(invalid_result(0, "audit_log must be a non-virtual base table".to_string()));
        }
        Some(_) => {}
    }
    verify_rows(&conn)
}

fn verify_rows(conn: &rusqlite::Connection) -> Result<AuditVerifyResult, StigmerigError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, timestamp, task_id, action, agent, verification_status, \
             payload_hash, previous_hash, entry_hash FROM audit_log ORDER BY id ASC",
        )
        .map_err(|e| StigmerigError::Storage(format!("audit query prepare failed: {e}")))?;
    let iter = stmt
        .query_map([], map_audit_row)
        .map_err(|e| StigmerigError::Storage(format!("audit query failed: {e}")))?;

    let mut prev_hash = GENESIS_HASH.to_string();
    let mut hashes = Vec::new();
    for (idx, item) in iter.enumerate() {
        let row = item.map_err(|e| StigmerigError::Storage(format!("audit row decode failed: {e}")))?;
        let expected_id = i64::try_from(idx + 1).unwrap_or(i64::MAX);
        if row.id != expected_id {
            return Ok(invalid_result(idx, format!("Non-contiguous audit id={} expected={expected_id}", row.id)));
        }
        if !constant_time_eq_hex(&row.header.previous_hash, &prev_hash) {
            return Ok(invalid_result(idx, format!("Broken previous_hash chain at audit id={}", row.id)));
        }
        if !is_sha256_hex(&row.entry_hash) {
            return Ok(invalid_result(idx, format!("Malformed entry_hash at audit id={}", row.id)));
        }
        let expected_hash = compute_entry_hash(&row.header);
        if !constant_time_eq_hex(&row.entry_hash, &expected_hash) {
            return Ok(invalid_result(idx, format!("Entry hash mismatch at audit id={}", row.id)));
        }
        prev_hash.clone_from(&row.entry_hash);
        hashes.push(row.entry_hash);
    }
    let count = hashes.len();
    let merkle_root = compute_audit_merkle_root(&hashes);
    Ok(AuditVerifyResult {
        ok: true,
        entries: count,
        merkle_root,
        message: format!("Verified {count} audit entries with intact hash chain"),
    })
}
