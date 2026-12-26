//! Integration tamper-injection and WORM parity tests for `stigmerig-store`.

use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use stigmerig_domain::{
    compute_audit_merkle_root, compute_entry_hash, sha256_hex, AuditEntryHeader, StigmerigError,
    GENESIS_HASH,
};
use stigmerig_store::{
    append_coupled_audit, apply_wal_pragmas, claim_task, get_task, guard_no_reparse_link,
    init_audit_schema_and_triggers, init_queue_schema, open_readonly, run_coupled_tx,
    verify_audit_chain, AuditAppendSpec, SystemClock,
};

struct TempRig(PathBuf);

impl TempRig {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("stigmerig-worm-{label}-{nanos}"));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn seed(&self) {
        let q = Connection::open(self.0.join("queue.db"));
        assert!(q.is_ok());
        if let Ok(conn) = q {
            assert!(apply_wal_pragmas(&conn).is_ok());
            assert!(init_queue_schema(&conn).is_ok());
            let _ = conn.execute(
                "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, version, team, rework_rounds) \
                 VALUES ('TSK-WORM-1', 'Parity task', 'todo', 100, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0, 'default', 0)",
                [],
            );
        }
        let a = Connection::open(self.0.join("audit.db"));
        assert!(a.is_ok());
        if let Ok(conn) = a {
            assert!(apply_wal_pragmas(&conn).is_ok());
            assert!(init_audit_schema_and_triggers(&conn).is_ok());
        }
    }
}

impl Drop for TempRig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn golden_vector_and_merkle_parity() {
    let header = AuditEntryHeader {
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        task_id: "TSK-GOLD-001".to_string(),
        action: "task_claimed".to_string(),
        agent: "builder/agent-a".to_string(),
        verification_status: "in_progress".to_string(),
        payload_hash: sha256_hex("{}"),
        previous_hash: GENESIS_HASH.to_string(),
    };
    let h = compute_entry_hash(&header);
    assert_eq!(h, "6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc");
    assert_eq!(compute_audit_merkle_root(std::slice::from_ref(&h)), h);
}

#[test]
fn legacy_audit_schema_missing_entry_hash_is_rejected() {
    let rig = TempRig::new("legacy");
    let q = Connection::open(rig.path().join("queue.db"));
    assert!(q.is_ok());
    if let Ok(conn) = q {
        assert!(init_queue_schema(&conn).is_ok());
    }
    let a = Connection::open(rig.path().join("audit.db"));
    assert!(a.is_ok());
    if let Ok(conn) = a {
        let _ = conn.execute_batch(
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL);",
        );
    }
    let res = run_coupled_tx(rig.path(), |_conn| Ok(Some(())));
    assert!(matches!(res, Err(StigmerigError::LegacySchema(_))));
}

#[test]
fn coupled_attach_commit_and_rollback_isolation() {
    let rig = TempRig::new("tx");
    rig.seed();
    let clk = SystemClock;
    assert!(claim_task(rig.path(), "TSK-WORM-1", "builder/a", 1800, false, &clk).is_ok());
    let committed_ver = get_task(rig.path(), "TSK-WORM-1")
        .ok()
        .flatten()
        .map(|t| t.version);
    assert_eq!(committed_ver, Some(1));

    let bad = run_coupled_tx(rig.path(), |conn| {
        let _ = conn.execute("UPDATE main.tasks SET version = version + 99 WHERE id = 'TSK-WORM-1'", []);
        let _ = conn.execute(
            "INSERT INTO audit_db.audit_log (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
             VALUES ('2026-01-01T00:00:00Z','TSK-WORM-1','bad','a','fail',?1,'bad_prev',?2)",
            params![sha256_hex("{}"), sha256_hex("bad")],
        ).map_err(|e| StigmerigError::HashChainBroken(e.to_string()))?;
        Ok(Some(()))
    });
    assert!(matches!(bad, Err(StigmerigError::HashChainBroken(_))));

    let after_ver = get_task(rig.path(), "TSK-WORM-1")
        .ok()
        .flatten()
        .map(|t| t.version);
    assert_eq!(after_ver, Some(1));
    let verified = verify_audit_chain(rig.path());
    assert!(verified.is_ok());
    if let Ok(v) = verified {
        assert!(v.ok);
        assert_eq!(v.entries, 1);
    }
}

#[test]
fn all_four_worm_triggers_abort_and_live_mode_ro_works() {
    let rig = TempRig::new("triggers");
    rig.seed();
    let append_res = run_coupled_tx(rig.path(), |conn| {
        append_coupled_audit(
            conn,
            &AuditAppendSpec {
                timestamp: "2026-01-01T00:00:00Z",
                task_id: "TSK-WORM-1",
                action: "seed_entry",
                agent: "builder/a",
                verification_status: "verified",
                payload_json: "{}",
            },
        )
        .map(Some)
    });
    assert!(append_res.is_ok());

    let conn = Connection::open(rig.path().join("audit.db"));
    assert!(conn.is_ok());
    if let Ok(c) = conn {
        let del = c.execute("DELETE FROM audit_log WHERE id = 1", []).err().map(|e| e.to_string());
        assert!(del.as_deref().is_some_and(|s| s.contains("append-only and cannot be deleted")));
        let upd = c.execute("UPDATE audit_log SET action = 'x' WHERE id = 1", []).err().map(|e| e.to_string());
        assert!(upd.as_deref().is_some_and(|s| s.contains("append-only and cannot be updated")));
        let bad_prev = c
            .execute(
                "INSERT INTO audit_log (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
                 VALUES ('2026-01-01T00:00:00Z','TSK-WORM-1','bad','a','fail',?1,?2,?3)",
                params![sha256_hex("{}"), GENESIS_HASH, sha256_hex("bp")],
            )
            .err()
            .map(|e| e.to_string());
        assert!(bad_prev.as_deref().is_some_and(|s| s.contains("Hash chain broken")));
        let latest: String = c
            .query_row("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
            .unwrap_or_default();
        let bad_id = c
            .execute(
                "INSERT INTO audit_log (id, timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) \
                 VALUES (999,'2026-01-01T00:00:00Z','TSK-WORM-1','bad','a','fail',?1,?2,?3)",
                params![sha256_hex("{}"), latest, sha256_hex("bi")],
            )
            .err()
            .map(|e| e.to_string());
        assert!(bad_id.as_deref().is_some_and(|s| s.contains("Audit ID break")));
    }

    let ro = open_readonly(rig.path(), &rig.path().join("audit.db"));
    assert!(ro.is_ok());
    if let Ok(rc) = ro {
        let write_attempt = rc.execute("DELETE FROM audit_log WHERE id = 1", []);
        assert!(write_attempt.is_err());
    }
}

#[test]
fn reparse_or_symlink_guard_rejects_links() {
    let rig = TempRig::new("link");
    rig.seed();
    let link_path = rig.path().join("queue_link.db");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &rig.path().join("rig_junction").to_string_lossy(),
                &rig.path().to_string_lossy(),
            ])
            .status();
        assert!(status.is_ok_and(|s| s.success()));
        let check = guard_no_reparse_link(&rig.path().join("rig_junction"));
        assert!(matches!(check, Err(StigmerigError::ReparsePointBlocked(_))));
        let _ = std::fs::remove_dir(rig.path().join("rig_junction"));
        let _ = link_path;
    }
    #[cfg(unix)]
    {
        assert!(std::os::unix::fs::symlink(rig.path().join("queue.db"), &link_path).is_ok());
        assert!(matches!(
            guard_no_reparse_link(&link_path),
            Err(StigmerigError::ReparsePointBlocked(_))
        ));
    }
}
