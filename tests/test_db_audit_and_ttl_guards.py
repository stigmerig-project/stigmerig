"""Hermetic tests for Tier B audit/queue readiness guards, TTL bounds, blank verifiers, and create_task field errors."""

import datetime
import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path
import pytest
from stigmerig import db as db_mod
from stigmerig import db_helpers
from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import (
    _extract_agent_principal,
    _is_self_approval,
    _validate_waiver_payback_title,
)
from stigmerig.telemetry import TelemetryExporter


def test_audit_tier_b_column_spoofing_corruption_and_header_guards(tmp_path: Path):
    db = StigmeRigDB(rig_dir=tmp_path / "spoof")
    db.init_rig(scaffold_icm=False)
    db.log_audit("TSK-1", "task_completed", "AgentA", "unverified", "p1")
    with db.get_audit_conn() as conn:
        conn.execute("DROP TRIGGER prevent_audit_update")
        conn.execute("ALTER TABLE audit_log ADD COLUMN hash TEXT")
        conn.execute("UPDATE audit_log SET hash = ?, verification_status = 'verified' WHERE id = 1", ("a" * 64,))
        conn.commit()
    ok, msg = db.verify_audit_chain()
    assert not ok and "Hash mismatch at ID 1" in msg
    with db.get_audit_conn() as conn:
        r = dict(conn.execute("SELECT * FROM audit_log WHERE id = 1").fetchone())
        hdr = f"{r['timestamp']}:{r['task_id']}:{r['action']}:{b'A'}:verified:{r['payload_hash']}:{r['previous_hash']}"
        conn.execute("UPDATE audit_log SET agent = ?, entry_hash = ? WHERE id = 1", (b"A", hashlib.sha256(hdr.encode()).hexdigest()))
        conn.commit()
    assert db.verify_audit_chain() == (False, "Invalid Tier B header column type at ID 1")
    db_bad = StigmeRigDB(rig_dir=tmp_path / "bad")
    db_bad.rig_dir.mkdir()
    db_bad.audit_db_path.write_bytes(b"corrupted non-sqlite header bytes" * 8)
    ok_corrupt, msg_corrupt = db_bad.verify_audit_chain()
    assert not ok_corrupt and "database error" in msg_corrupt.lower()
    db_bad.audit_db_path.unlink()
    with db_bad.get_audit_conn() as conn:
        conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, previous_hash TEXT, entry_hash TEXT)")
    assert db_bad.verify_audit_chain() == (False, "audit_log schema invalid")


def test_claim_task_ttl_bounds_and_blank_verifier_normalization(tmp_path: Path):
    db = StigmeRigDB(rig_dir=tmp_path / "rig")
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-TTL", "TTL bounds")
    for bad_ttl in (float("inf"), float("-inf"), float("nan"), 1e100, 10**18, 10**400, 300_000_000_000):
        with pytest.raises(ValueError):
            db.claim_task("TSK-TTL", agent="AgentA", ttl_seconds=bad_ttl)
    assert db.get_task("TSK-TTL")["claimed_by"] is None and db.claim_task("TSK-TTL", "AgentA", 120.5) is True
    for idx, raw in enumerate(("", "   \t\n", "  ReviewerB  "), start=1):
        db.create_task(f"TSK-V-{idx}", "Verifier check")
        assert db.claim_task(f"TSK-V-{idx}", "AgentSolo") and db.complete_task(f"TSK-V-{idx}", "AgentSolo", raw, True)[0]
    with db.get_queue_conn() as conn, db.get_audit_conn() as aconn:
        verifiers = {r["task_id"]: json.loads(r["payload"])["verifier"] for r in conn.execute("SELECT task_id, payload FROM task_events WHERE event_type = 'completed'")}
        statuses = {r["task_id"]: r["verification_status"] for r in aconn.execute("SELECT task_id, verification_status FROM audit_log WHERE action = 'task_completed'")}
    assert verifiers == {"TSK-V-1": None, "TSK-V-2": None, "TSK-V-3": "ReviewerB"}
    assert statuses == {"TSK-V-1": "unverified", "TSK-V-2": "unverified", "TSK-V-3": "verified"}
    assert db.verify_audit_chain()[0] is True


def test_ensure_queue_ready_prevents_phantom_db_and_rejects_partial_or_virtual_schemas(tmp_path: Path) -> None:
    uninit, partial = StigmeRigDB(rig_dir=tmp_path / "uninit" / ".stigmerig"), StigmeRigDB(rig_dir=tmp_path / "partial" / ".stigmerig")
    partial.init_rig(scaffold_icm=False)
    for p in partial.rig_dir.glob("queue.db*"):
        p.unlink()
    ops = lambda d: (
        lambda: d.get_task("TSK-1"), lambda: d.list_tasks(), lambda: d.create_task("TSK-1", "Title"),
        lambda: d.claim_task("TSK-1", "AgentA"), lambda: d.complete_task("TSK-1", "AgentA", verifier="RevB"),
        lambda: d.get_next_workflow_step("TSK-1"), lambda: d.fail_task("TSK-1", "AgentA", "reason"), d.sync_board,
    )
    for target in (uninit, partial):
        for fn in ops(target):
            with pytest.raises(FileNotFoundError) as exc_info:
                fn()
            assert "stigmerig init" in str(exc_info.value) and not target.queue_db_path.exists()
    assert not uninit.rig_dir.exists() and TelemetryExporter(uninit).export_metrics_json()["durations_summary"]["count"] == 0 and TelemetryExporter(uninit).export_metrics_json(include_durations=True)["durations"] == [] and not uninit.queue_db_path.exists()

    db = StigmeRigDB(rig_dir=tmp_path / "corrupt" / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    for sql in (
        "ALTER TABLE tasks RENAME TO _t; CREATE VIEW tasks AS SELECT * FROM _t;",
        "DROP VIEW tasks; CREATE VIRTUAL TABLE tasks USING fts5(id, title);",
        "DROP TABLE tasks; DROP TABLE _t;",
        "RESTORE",
        "ALTER TABLE task_events RENAME TO _e; CREATE VIEW task_events AS SELECT * FROM _e;",
        "DROP VIEW task_events; CREATE VIRTUAL TABLE task_events USING fts5(task_id, event_type);",
        "DROP TABLE task_events; DROP TABLE _e;",
    ):
        if sql == "RESTORE":
            db.init_rig(scaffold_icm=False)
            continue
        with db.get_queue_conn() as qc:
            qc.executescript(sql)
        for fn in (db._ensure_queue_ready, *ops(db)):
            with pytest.raises(sqlite3.OperationalError):
                fn()
        assert db.verify_audit_chain() == (True, "Audit log is empty")
    assert TelemetryExporter(db).export_metrics_json()["governance_and_topology"]["total_tasks"] == 0
    db.init_rig(scaffold_icm=False)
    assert db.create_task("TSK-REC", "Recovered")["id"] == "TSK-REC"


def test_create_task_field_specific_errors_and_tags_validation(tmp_path: Path) -> None:
    db = StigmeRigDB(rig_dir=tmp_path / "rig" / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    bad_by_field = {
        "title": ("", "   ", "\t\r\n", "a\x00b", "a\x1bb", None, 42),
        "archetype": ("", "   ", "a\nb", "a\tb", "a\x00b", None, 99),
        "priority": (True, False, 1.5, "10", None, 1 << 63, -(1 << 63) - 1),
        "parent_id": ("", "   ", "../bad", "EPC\n1", "TSK-1", 123, True),
        "author": ("", "   ", "ag\n1", "ag\r1", "ag\t1", "ag\x001", 123, False),
        "tags": (123, True, ["core"], b"core", "", "   ", ",", "core,", ",core", "a,,b", "a,  ,b", "a\nb", "a\rb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb"),
    }
    for expected_field, bad_vals in bad_by_field.items():
        for val in bad_vals:
            with pytest.raises(ValueError) as exc_info:
                db.create_task("TSK-1", **{"title": "Valid Title", expected_field: val})  # type: ignore[arg-type]
            msg = str(exc_info.value)
            assert expected_field in msg and all(other not in msg for other in bad_by_field if other != expected_field)
    assert db.list_tasks() == [] and not db.get_task_file("TSK-1").exists() and db.verify_audit_chain() == (True, "Audit log is empty")
    created = db.create_task("TSK-1", "Line 1\nLine 2", parent_id="EPIC-1", tags="core, test, v2", author="lead:arch", priority=0)
    assert created["tags"] == "core, test, v2" and created["parent_id"] == "EPIC-1" and db.verify_audit_chain()[0] is True


def test_v030_s3_04_touched_path_canonicalization_and_git_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V030-S3-04: canonicalize ./ and .. segments and fail closed when git ls-tree/rev-parse fails or times out."""
    assert StigmeRigDB._validate_touched_paths(["./tests/test_x.py", "src/../tests/test_x.py"]) == (
        "tests/test_x.py",
        "tests/test_x.py",
    )
    for bad in ("../tests/test_x.py", ".", "..", ""):
        with pytest.raises(ValueError):
            StigmeRigDB._validate_touched_paths([bad])

    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (repo / ".git").mkdir()
    (rig_dir / "rig.json").write_text(
        json.dumps({"version": "1.0.0", "test_lock_mode": "existing_only"}),
        encoding="utf-8",
    )
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    def _timeout_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 5)

    monkeypatch.setattr(db_mod.subprocess, "run", _timeout_run)
    monkeypatch.setattr(db_helpers.subprocess, "run", _timeout_run)
    assert db.resolve_locked_test_paths(["./tests/test_x.py", "src/../tests/test_x.py"]) == ["tests/test_x.py"]

    def _ls_fail_unborn(cmd, **kwargs):
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: Needed a single revision")
        return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: Not a valid object name HEAD")

    monkeypatch.setattr(db_mod.subprocess, "run", _ls_fail_unborn)
    monkeypatch.setattr(db_helpers.subprocess, "run", _ls_fail_unborn)
    assert db.resolve_locked_test_paths(["./tests/test_x.py"]) == []


def test_v030_s3_05_transition_status_blocks_terminal_and_foreign_active_lease(tmp_path: Path) -> None:
    """V030-S3-05: transition_status rejects transitions from terminal states and non-owner active leases."""
    db = StigmeRigDB(rig_dir=tmp_path / "rig" / ".stigmerig")
    db.init_rig(scaffold_icm=False)

    db.create_task("TSK-DONE", "Done task")
    db.claim_task("TSK-DONE", "alice")
    assert db.complete_task("TSK-DONE", "alice", verifier="bob")[0] is True
    with pytest.raises(PermissionError):
        db.transition_status("TSK-DONE", "todo", "alice", "reopen")

    db.create_task("TSK-CAN", "Cancelled task")
    assert db.transition_status("TSK-CAN", "cancelled", "alice", "no longer needed") == (True, "cancelled")
    with pytest.raises(PermissionError):
        db.transition_status("TSK-CAN", "todo", "alice", "reopen")

    db.create_task("TSK-ARC", "Archived task")
    assert db.transition_status("TSK-ARC", "archived", "alice", "archive old") == (True, "archived")
    with pytest.raises(PermissionError):
        db.transition_status("TSK-ARC", "blocked", "alice", "unarchive")

    db.create_task("TSK-LEASE", "Leased task")
    assert db.claim_task("TSK-LEASE", "alice", ttl_seconds=600) is True
    with pytest.raises(PermissionError):
        db.transition_status("TSK-LEASE", "blocked", "mallory", "hijack")
    assert db.transition_status("TSK-LEASE", "blocked", "alice", "owner pause") == (True, "blocked")


def test_v030_s3_06_extract_agent_principal_strips_at_handles(tmp_path: Path) -> None:
    """V030-S3-06: _extract_agent_principal strips leading '@' so '@alice' vs 'alice' fails self-approval."""
    assert _extract_agent_principal("@alice") == "alice"
    assert _extract_agent_principal("@Alice@corp") == "alice"
    assert _extract_agent_principal("team/alice") == "alice"
    assert _is_self_approval("@alice", "alice") is True
    assert _is_self_approval("alice", "@Alice") is True

    db = StigmeRigDB(rig_dir=tmp_path / "rig" / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-SELF", "Self approval test")
    db.claim_task("TSK-SELF", "@alice")
    with pytest.raises(PermissionError, match="Self-approval"):
        db.complete_task("TSK-SELF", "@alice", verifier="alice")


def test_v030_s3_09_10_waiver_payback_requires_remove_when_horizon() -> None:
    """V030-S3-09/10: _validate_waiver_payback_title requires '@remove-when' with <=90d day or date horizon."""
    due = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=15)).isoformat()
    assert _validate_waiver_payback_title("Refactor helper @remove-when: 30d") == "Refactor helper @remove-when: 30d"
    assert _validate_waiver_payback_title(f"Clean shim @remove-when {due}") == f"Clean shim @remove-when {due}"

    far_date = (datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=120)).isoformat()
    past_date = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=1)).isoformat()
    for bad_title in (
        "Refactor helper without tag",
        "Refactor helper @remove-when",
        "Refactor helper @remove-when: soon",
        "Refactor helper @remove-when: 0d",
        "Refactor helper @remove-when: 91d",
        f"Refactor helper @remove-when: {far_date}",
        f"Refactor helper @remove-when: {past_date}",
    ):
        with pytest.raises(ValueError):
            _validate_waiver_payback_title(bad_title)

