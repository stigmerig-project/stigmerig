"""Hermetic unit tests for gate receipts, DB closure receipts, pushback, telemetry, and skills."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import gate, pushback  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.rules import ClosureReceipt  # noqa: E402
from stigmerig.skills_installer import SKILL_PACKS, check_installed_skills, install_skills  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    """Write formatted JSON to path cleanly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _init_hermetic_db(tmp_path: Path, high_friction_tags: List[str] | None = None) -> tuple[Path, StigmeRigDB]:
    """Initialize a fresh hermetic StigmeRigDB inside tmp_path without ICM scaffolding."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    if high_friction_tags is not None:
        _write_json(rig_dir / "rig.json", {"high_friction_tags": high_friction_tags})
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    return rig_dir, db


def test_build_gate_receipt_fields_and_digest() -> None:
    """build_gate_receipt projects gate flags, scanned_files, and tree digest provenance."""
    report = {
        "ok": True,
        "scanned_files": 7,
        "gates": {
            "secrets": True,
            "traps": True,
            "health_diff": True,
            "test_lock": False,
            "high_friction": True,
        },
    }
    receipt = gate.build_gate_receipt(
        report,
        source="fresh",
        head_sha="deadbeef",
        working_tree_digest="tree-digest-1",
    )
    assert receipt["schema_version"] == 1
    assert receipt["source"] == "fresh"
    assert receipt["head_sha"] == "deadbeef"
    assert receipt["working_tree_digest"] == "tree-digest-1"
    assert receipt["secrets"] is True
    assert receipt["test_lock"] is False
    assert receipt["scanned_files"] == 7
    assert isinstance(receipt["checked_at"], str) and receipt["checked_at"].endswith("Z")


def test_run_gate_cached_hits_and_invalidates_on_digest_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run_gate_cached writes gate_cache.json, hits on same digest, and refreshes on change."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (tmp_path / ".git").mkdir()

    digest_state = {"head": "head-1", "tree": "tree-a"}
    calls: List[str] = []

    def fake_digest(repo_root: Path) -> tuple[str, str]:
        return digest_state["head"], digest_state["tree"]

    def fake_run_gate(rdir: Path, *, mode: str = "changed", task_id: str | None = None) -> Dict[str, Any]:
        calls.append(f"{mode}:{task_id}")
        return {
            "ok": True,
            "mode": mode,
            "scanned_files": 3,
            "gates": {"secrets": True, "traps": True, "health_diff": True, "test_lock": True, "high_friction": True},
        }

    monkeypatch.setattr("stigmerig.gitops.compute_working_tree_digest", fake_digest)
    monkeypatch.setattr(gate, "run_gate", fake_run_gate)

    r1 = gate.run_gate_cached(rig_dir, mode="changed", task_id="TSK-10")
    assert r1["source"] == "fresh"
    assert r1["working_tree_digest"] == "tree-a"
    assert len(calls) == 1
    assert (rig_dir / "gate_cache.json").is_file()

    r2 = gate.run_gate_cached(rig_dir, mode="changed", task_id="TSK-10")
    assert r2["source"] == "cache"
    assert r2["working_tree_digest"] == "tree-a"
    assert len(calls) == 1

    digest_state["tree"] = "tree-b"
    r3 = gate.run_gate_cached(rig_dir, mode="changed", task_id="TSK-10")
    assert r3["source"] == "fresh"
    assert r3["working_tree_digest"] == "tree-b"
    assert len(calls) == 2


def test_high_friction_task_rejects_cached_gate_receipt(tmp_path: Path) -> None:
    """High-friction tasks reject gate_receipt with source='cache' and require fresh scan."""
    _, db = _init_hermetic_db(tmp_path, high_friction_tags=["security"])
    ev_file = tmp_path / "proof.log"
    ev_file.write_text("ok\n", encoding="utf-8")

    db.create_task("TSK-HF1", "Auth hardening", tags="security")
    db.claim_task("TSK-HF1", "agent-a")

    cached_receipt = {"source": "cache", "secrets": True, "traps": True, "health_diff": True, "test_lock": True}
    with pytest.raises(ValueError, match="fresh gate scan"):
        db.complete_task(
            "TSK-HF1",
            agent="agent-a",
            verifier="verifier-b",
            evidence_paths=[ev_file],
            receipt=ClosureReceipt(summary="Done", tradeoffs=["none"], gate_receipt=cached_receipt),
        )

    fresh_receipt = {"source": "fresh", "secrets": True, "traps": True, "health_diff": True, "test_lock": True}
    ok, _ = db.complete_task(
        "TSK-HF1",
        agent="agent-a",
        verifier="verifier-b",
        evidence_paths=[ev_file],
        receipt=ClosureReceipt(summary="Done", tradeoffs=["none"], gate_receipt=fresh_receipt),
    )
    assert ok is True


def test_db_index_and_closure_receipts_across_lifecycle(tmp_path: Path) -> None:
    """task_events index exists; review, approve, complete, and fail persist ClosureReceipt + audit hash."""
    _, db = _init_hermetic_db(tmp_path)
    with db.get_queue_conn() as conn:
        idx_cols = [r["name"] for r in conn.execute("PRAGMA index_info('idx_task_events_type_task_id')").fetchall()]
    assert idx_cols == ["event_type", "task_id", "id"]

    gate_info = {"source": "fresh", "secrets": True, "traps": True, "health_diff": True, "test_lock": True}

    db.create_task("TSK-REV", "Reviewable task")
    db.claim_task("TSK-REV", "agent-a")
    ok_rev, _ = db.submit_for_review(
        "TSK-REV", "agent-a", summary="Ready for review",
        receipt=ClosureReceipt(summary="Ready", tradeoffs=["kept simple"], closure_reason="handed_off_to", gate_receipt=gate_info),
    )
    ok_app, _ = db.approve_review(
        "TSK-REV", verifier="verifier-b",
        receipt=ClosureReceipt(summary="Approved", tradeoffs=["none"], closure_reason="no-follow-on", gate_receipt=gate_info),
    )
    assert ok_rev and ok_app

    db.create_task("TSK-DONE", "Direct complete")
    db.claim_task("TSK-DONE", "agent-a")
    ok_done, _ = db.complete_task(
        "TSK-DONE", agent="agent-a", verifier="verifier-b",
        receipt=ClosureReceipt(summary="Completed", tradeoffs=["t1"], closure_reason="no-follow-on", gate_receipt=gate_info),
    )
    assert ok_done

    db.create_task("TSK-FAIL", "Blocked human hold", tags="human-hold")
    db.claim_task("TSK-FAIL", "agent-a")
    assert db.fail_task(
        "TSK-FAIL", "agent-a", reason="Need approval",
        receipt=ClosureReceipt(summary="Blocked", tradeoffs=["deferred"], closure_reason="escalation", gate_receipt=gate_info),
    )

    _assert_receipt_events_and_audit(db)


def _assert_receipt_events_and_audit(db: StigmeRigDB) -> None:
    """Assert ClosureReceipt payloads in task_events, matching audit_log hashes, and no waiting_human status."""
    expected = [
        ("TSK-REV", "review_submitted", "Ready", ["kept simple"], "handed_off_to"),
        ("TSK-REV", "completed", "Approved", ["none"], "no-follow-on"),
        ("TSK-DONE", "completed", "Completed", ["t1"], "no-follow-on"),
        ("TSK-FAIL", "blocked", "Blocked", ["deferred"], "escalation"),
    ]
    with db.get_queue_conn() as qconn, db.get_audit_conn() as aconn:
        for tid, ev_type, summary, tradeoffs, reason in expected:
            row = qconn.execute(
                "SELECT payload FROM task_events WHERE task_id = ? AND event_type = ? ORDER BY id DESC LIMIT 1",
                (tid, ev_type),
            ).fetchone()
            assert row is not None
            payload = json.loads(row["payload"])
            assert payload["summary"] == summary
            assert payload["tradeoffs"] == tradeoffs
            assert payload["closure_reason"] == reason
            assert payload["gate_receipt"]["source"] == "fresh"
            expected_hash = hashlib.sha256(row["payload"].encode("utf-8")).hexdigest()
            audit_hit = aconn.execute(
                "SELECT 1 FROM audit_log WHERE task_id = ? AND payload_hash = ?",
                (tid, expected_hash),
            ).fetchone()
            assert audit_hit is not None
        waiting_rows = qconn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'waiting_human'").fetchone()[0]
        assert waiting_rows == 0
        fail_status = qconn.execute("SELECT status FROM tasks WHERE id = 'TSK-FAIL'").fetchone()["status"]
        assert fail_status == "blocked"
    audit_ok, audit_msg = db.verify_audit_chain()
    assert audit_ok, audit_msg


def test_pushback_all_four_tripwires_cache_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run_pushback_check evaluates all 4 tripwires, caches pkg topology, and logs audit entry."""
    rig_dir, db = _init_hermetic_db(tmp_path)
    _write_json(rig_dir / "rig.json", {"high_friction_globs": ["pkg/auth/**"]})

    pkg = tmp_path / "pkg"
    (pkg / "auth").mkdir(parents=True)
    (pkg / "pyproject.toml").write_text("[project]\nname='pkg'\n", encoding="utf-8")
    (pkg / "auth" / "core.py").write_text("VALUE = 1\n", encoding="utf-8")
    for idx in range(5):
        (pkg / f"caller_{idx}.py").write_text("from pkg.auth import core\n", encoding="utf-8")

    db.create_task("TSK-ACTIVE", "Modify core.py carefully")
    db.claim_task("TSK-ACTIVE", "agent-a")

    monkeypatch.setattr(pushback, "_read_recent_churn_files", lambda r, p: ["pkg/auth/core.py"])
    monkeypatch.setattr(pushback, "_has_recent_checkpoint", lambda r: False)

    build_calls = 0
    orig_build = pushback.build_polyglot_topology

    def spy_build(root: Path) -> Any:
        nonlocal build_calls
        build_calls += 1
        return orig_build(root)

    monkeypatch.setattr(pushback, "build_polyglot_topology", spy_build)

    res1 = pushback.run_pushback_check(rig_dir, ["pkg/auth/core.py"], new_subsystem=True, task_id="TSK-NEW")
    assert res1["triggered"] is True
    assert set(res1["tripwires"]) == {
        "blast_radius_jump",
        "recent_churn_reversal",
        "uncheckpointed_high_friction",
        "new_subsystem_flag",
    }
    assert res1["blast_radius_count"] >= 5
    assert res1["topology_skipped"] is False
    assert build_calls == 1

    cache_file = rig_dir / "topology_cache.json"
    assert cache_file.is_file()
    assert json.loads(cache_file.read_text(encoding="utf-8"))["pkg_root"] == str(pkg.resolve())

    res2 = pushback.run_pushback_check(rig_dir, ["pkg/auth/core.py"], new_subsystem=True, task_id="TSK-NEW")
    assert build_calls == 1
    assert res2["blast_radius_count"] >= 5

    with db.get_audit_conn() as aconn:
        rows = aconn.execute(
            "SELECT action, agent, verification_status FROM audit_log WHERE task_id = 'TSK-NEW'"
        ).fetchall()
    assert len(rows) == 2
    assert all(r["action"] == "pushback_triggered" and r["agent"] == "pushback-engine" for r in rows)
    assert db.verify_audit_chain()[0] is True


def test_pushback_topology_skipped_when_over_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run_pushback_check sets topology_skipped=True when topology build exceeds budget_ms."""
    rig_dir, _ = _init_hermetic_db(tmp_path)
    (tmp_path / "mod.py").write_text("x = 1\n", encoding="utf-8")

    ticks = iter([10.0, 10.25])
    monkeypatch.setattr(pushback.time, "perf_counter", lambda: next(ticks))

    res = pushback.run_pushback_check(rig_dir, ["mod.py"], budget_ms=5.0)
    assert res["topology_skipped"] is True
    assert "topology_skipped" in res["tripwires"]
    assert res["blast_radius_count"] == 0
    assert res["triggered"] is False


def test_telemetry_excludes_bookkeeping_and_derives_wait_and_override_rate(tmp_path: Path) -> None:
    """Telemetry excludes system/wake-noop events, counts waiting_human, and clamps override rate."""
    _, db = _init_hermetic_db(tmp_path)
    db.create_task("TSK-1", "Clean task")
    db.create_task("TSK-2", "Reworked task")
    db.create_task("TSK-3", "Waiting on human", tags="human-hold")
    db.create_task("TSK-4", "Normal blocked", tags="backend")

    with db.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET status = 'blocked' WHERE id IN ('TSK-3', 'TSK-4')")
        events = [
            ("TSK-1", "claimed", "agent-a", "{}"),
            ("TSK-1", "claimed", "system", "{}"),
            ("TSK-1", "claimed", "daemon", "{}"),
            ("TSK-1", "claimed", "worker@system", "{}"),
            ("TSK-1", "claimed", "agent-b", json.dumps({"wake_noop": True})),
            ("TSK-1", "blocked", "daemon", json.dumps({"reason": "daemon heartbeat"})),
            ("TSK-1", "blocked", "agent-a", json.dumps({"wake_ack": True, "reason": "noop wake"})),
            ("TSK-2", "claimed", "agent-a", "{}"),
            ("TSK-2", "claimed", "agent-b", "{}"),
            ("TSK-2", "blocked", "agent-c", json.dumps({"reason": "real failure"})),
        ]
        for tid, ev_type, agent, payload in events:
            conn.execute(
                "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, '2026-01-01T00:00:00Z')",
                (tid, ev_type, agent, payload),
            )
        conn.commit()

    metrics_zero = TelemetryExporter(db).compute_topology_and_dmv_metrics()
    assert metrics_zero["rework_tasks"] == 1
    assert metrics_zero["rework_rate"] == 0.25
    assert metrics_zero["blocked_reasons"]["by_reason"] == {"real failure": 1}
    assert metrics_zero["waiting_human_tasks"] == 1
    assert metrics_zero["pushback_override_rate"] == 0.0

    for idx in range(4):
        db.log_audit(f"TSK-{idx + 1}", "pushback_triggered", "pushback-engine", "triggered", "{}")
    db.log_audit("TSK-1", "pushback_override", "agent-a", "override", "{}")
    assert TelemetryExporter(db).compute_topology_and_dmv_metrics()["pushback_override_rate"] == 0.25

    for idx in range(5):
        db.log_audit(f"TSK-{idx + 1}", "pushback_override", "agent-a", "override", "{}")
    assert TelemetryExporter(db).compute_topology_and_dmv_metrics()["pushback_override_rate"] == 1.0


def test_skills_installer_pushback_pack_and_guide_topics(tmp_path: Path) -> None:
    """stigmerig-pushback installs with valid SHA-256 stamp and GUIDE_TOPICS exposes new topics."""
    assert "stigmerig-pushback" not in SKILL_PACKS["core"]
    assert "stigmerig-pushback" in SKILL_PACKS["workflows"]
    assert "stigmerig-pushback" in SKILL_PACKS["all"]

    (tmp_path / ".agents").mkdir()
    applied = install_skills(tmp_path, pack="workflows", harness="antigravity", mode="apply")
    assert applied["ok"] is True

    pushback_md = tmp_path / ".agents" / "skills" / "stigmerig-pushback" / "SKILL.md"
    assert pushback_md.is_file()
    assert "<!-- stigmerig:skill sha256=" in pushback_md.read_text(encoding="utf-8")
    assert check_installed_skills(tmp_path, pack="workflows", harness="antigravity")["ok"] is True

    for topic in ("pushback", "press", "escalation"):
        assert topic in GUIDE_TOPICS
        rendered = render_guide(rig_dir=tmp_path / ".stigmerig", topic=topic)
        assert topic in rendered.lower()
