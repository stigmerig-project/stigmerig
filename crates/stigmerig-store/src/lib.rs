//! `SQLite` WAL store and WORM audit layer for `StigmeRig`.

pub mod audit;
pub mod queries;
pub mod schema;
pub mod tx;

use std::time::{SystemTime, UNIX_EPOCH};
use stigmerig_domain::{format_unix_utc_iso, Clock, StigmerigError};

pub use audit::verify_audit_chain;
pub use queries::{claim_task, get_task, list_tasks, submit_for_review, ListTasksFilter};
pub use schema::{
    apply_attached_audit_pragmas, apply_wal_pragmas, init_audit_schema_and_triggers,
    init_queue_schema, verify_audit_schema_v2, WAL_PRAGMAS_SQL,
};
pub use tx::{
    append_coupled_audit, guard_no_reparse_link, open_readonly, open_snapshot_readonly,
    run_coupled_tx, AuditAppendSpec,
};

/// System wall-clock adapter kept inside the imperative shell (`stigmerig-store`).
pub struct SystemClock;

impl SystemClock {
    fn now_epoch_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

impl Clock for SystemClock {
    fn now_utc_iso(&self) -> String {
        format_unix_utc_iso(Self::now_epoch_secs())
    }

    fn add_seconds_utc_iso(&self, ttl_secs: u64) -> Result<String, StigmerigError> {
        if ttl_secs == 0 {
            return Err(StigmerigError::InvalidInput("ttl_secs must be > 0".to_string()));
        }
        let target = Self::now_epoch_secs()
            .checked_add(ttl_secs)
            .ok_or_else(|| StigmerigError::InvalidInput("ttl_secs overflow".to_string()))?;
        Ok(format_unix_utc_iso(target))
    }
}

/// Return the bundled `SQLite` library version string.
#[must_use]
pub fn sqlite_version() -> String {
    rusqlite::version().to_string()
}

/// Return the crate layer identifier.
#[must_use]
pub fn store_layer() -> &'static str {
    let _ = stigmerig_domain::GENESIS_HASH;
    "stigmerig-store"
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{params, Connection};
    use std::path::PathBuf;
    use stigmerig_domain::{sha256_hex, GENESIS_HASH};

    fn make_temp_rig(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("stigmerig-store-{tag}-{nanos}"));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn seed_rig(dir: &std::path::Path) {
        let q = Connection::open(dir.join("queue.db"));
        assert!(q.is_ok());
        if let Ok(conn) = q {
            assert!(apply_wal_pragmas(&conn).is_ok());
            assert!(init_queue_schema(&conn).is_ok());
            let _ = conn.execute(
                "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, version, team, rework_rounds) \
                 VALUES ('TSK-1', 'Store test', 'todo', 100, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0, 'default', 0)",
                [],
            );
        }
        let a = Connection::open(dir.join("audit.db"));
        assert!(a.is_ok());
        if let Ok(conn) = a {
            assert!(apply_wal_pragmas(&conn).is_ok());
            assert!(init_audit_schema_and_triggers(&conn).is_ok());
        }
    }

    #[test]
    fn bundled_sqlite_is_at_least_3502() {
        let ver = sqlite_version();
        let parts: Vec<u32> = ver.split('.').filter_map(|p| p.parse().ok()).collect();
        assert!(parts.as_slice() >= [3, 50, 2].as_slice(), "got SQLite {ver}");
    }

    #[test]
    fn claim_review_and_audit_verify_roundtrip() {
        let rig = make_temp_rig("roundtrip");
        seed_rig(&rig);
        let clk = SystemClock;
        assert!(claim_task(&rig, "TSK-1", "builder/a", 1800, false, &clk).is_ok());
        assert!(submit_for_review(&rig, "TSK-1", "builder/a", "Ready", &clk).is_ok());
        let task = get_task(&rig, "TSK-1").ok().flatten();
        assert_eq!(task.map(|t| t.status), Some("review".to_string()));
        let verified = verify_audit_chain(&rig);
        assert!(verified.is_ok());
        if let Ok(res) = verified {
            assert!(res.ok, "{}", res.message);
            assert_eq!(res.entries, 2);
            assert_eq!(res.merkle_root.len(), 64);
        }
        let _ = std::fs::remove_dir_all(&rig);
    }

    #[test]
    fn all_four_worm_triggers_abort() {
        let rig = make_temp_rig("worm");
        seed_rig(&rig);
        let clk = SystemClock;
        assert!(claim_task(&rig, "TSK-1", "builder/a", 1800, false, &clk).is_ok());
        let conn = Connection::open(rig.join("audit.db"));
        assert!(conn.is_ok());
        if let Ok(c) = conn {
            let del = c.execute("DELETE FROM audit_log WHERE id = 1", []);
            assert!(del.is_err());
            let upd = c.execute("UPDATE audit_log SET action = 'x' WHERE id = 1", []);
            assert!(upd.is_err());
            let bad_prev = c.execute(
                "INSERT INTO audit_log (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
                 VALUES ('2026-01-01T00:00:00Z','TSK-1','bad','a','fail',?1,?2,?3)",
                params![sha256_hex("{}"), GENESIS_HASH, sha256_hex("bad")],
            );
            assert!(bad_prev.is_err());
            let latest: String = c
                .query_row("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
                .unwrap_or_default();
            let bad_id = c.execute(
                "INSERT INTO audit_log (id, timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
                 VALUES (99,'2026-01-01T00:00:00Z','TSK-1','bad','a','fail',?1,?2,?3)",
                params![sha256_hex("{}"), latest, sha256_hex("bad2")],
            );
            assert!(bad_id.is_err());
        }
        let _ = std::fs::remove_dir_all(&rig);
    }
}
