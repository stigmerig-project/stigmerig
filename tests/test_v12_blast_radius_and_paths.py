"""Red-First tests for v1.2 advisory --paths, scope_drift, collateral_edit_warn, Needs You risk ranking, and schema parity."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.ui_actions import build_needs_you_queue, build_review_card


def _run_cli(
    rig_dir: Path,
    args: list[str],
    *,
    engine: str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if engine is not None:
        env["STIGMERIG_ENGINE"] = engine
    else:
        env.pop("STIGMERIG_ENGINE", None)
    return subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=env,
        cwd=str(cwd) if cwd else None,
        check=False,
    )


def _parse_json(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    assert text, "Expected non-empty JSON stdout"
    return json.loads(text)


def _run_git(repo: Path, args: list[str]) -> None:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stdout}\n{proc.stderr}"


# ---------------------------------------------------------------------------
# 1. Schema parity tests
# ---------------------------------------------------------------------------


def test_schema_parity_python_creates_claimed_paths_json(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    with sqlite3.connect(str(rig_dir / "queue.db")) as qconn:
        cols = {row[1]: row for row in qconn.execute("PRAGMA table_info(tasks)").fetchall()}
        assert "claimed_paths_json" in cols, "Expected claimed_paths_json column on tasks"
        col_info = cols["claimed_paths_json"]
        assert str(col_info[2]).upper() == "TEXT"
        assert int(col_info[3]) == 0, "claimed_paths_json must be nullable"
        user_ver = qconn.execute("PRAGMA user_version").fetchone()[0]
        assert user_ver == 0

    with sqlite3.connect(str(rig_dir / "audit.db")) as aconn:
        triggers = sorted(
            row[0]
            for row in aconn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).fetchall()
        )
        assert triggers == [
            "enforce_contiguous_audit_id",
            "prevent_audit_delete",
            "prevent_audit_update",
            "verify_hash_chain",
        ]


def test_schema_parity_python_migrates_legacy_queue_db(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "tasks").mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(str(rig_dir / "queue.db")) as qconn:
        qconn.execute(
            """
            CREATE TABLE tasks (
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
                rework_rounds INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        qconn.execute(
            """
            INSERT INTO tasks (id, title, status, priority, created_at, updated_at, version, team, rework_rounds)
            VALUES ('TSK-LEGACY-1', 'Pre-v1.2 task', 'todo', 100, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 0, 'default', 0)
            """
        )
        qconn.commit()

    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    with sqlite3.connect(str(rig_dir / "queue.db")) as qconn:
        cols = [row[1] for row in qconn.execute("PRAGMA table_info(tasks)").fetchall()]
        assert "claimed_paths_json" in cols, "Expected additive ALTER TABLE for claimed_paths_json"
        row = qconn.execute("SELECT id, title, status FROM tasks WHERE id = 'TSK-LEGACY-1'").fetchone()
        assert row == ("TSK-LEGACY-1", "Pre-v1.2 task", "todo")
        user_ver = qconn.execute("PRAGMA user_version").fetchone()[0]
        assert user_ver == 0


# ---------------------------------------------------------------------------
# 2. Advisory --paths & scope_drift tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("engine", ["rust", "python"])
def test_advisory_paths_claim_persists_and_warns_on_overlap(tmp_path: Path, engine: str) -> None:
    rig_dir = tmp_path / f"rig_{engine}" / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-A", "Shared glob owner")
    db.create_task("TSK-B", "Overlapping path claimant")

    claim_a = _run_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-A", "--agent", "builder/a", "--paths", "src/shared/*.py", "--json"],
        engine=engine,
    )
    assert claim_a.returncode == 0, f"claim A failed: {claim_a.stdout}\n{claim_a.stderr}"
    payload_a = _parse_json(claim_a.stdout)
    assert payload_a.get("ok") is True

    claim_b = _run_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-B", "--agent", "builder/b", "--paths", "src/shared/core.py", "--json"],
        engine=engine,
    )
    assert claim_b.returncode == 0, f"claim B must remain non-blocking: {claim_b.stdout}\n{claim_b.stderr}"
    payload_b = _parse_json(claim_b.stdout)
    assert payload_b.get("ok") is True

    serialized_b = json.dumps(payload_b)
    assert "TSK-A" in serialized_b and "builder/a" in serialized_b, (
        f"Expected overlap warning referencing TSK-A and builder/a in claim B output: {serialized_b}"
    )

    with sqlite3.connect(str(rig_dir / "queue.db")) as qconn:
        cols = [row[1] for row in qconn.execute("PRAGMA table_info(tasks)").fetchall()]
        assert "claimed_paths_json" in cols
        row_a = qconn.execute("SELECT claimed_paths_json, claimed_by FROM tasks WHERE id = 'TSK-A'").fetchone()
        row_b = qconn.execute("SELECT claimed_paths_json, claimed_by FROM tasks WHERE id = 'TSK-B'").fetchone()
        assert row_a is not None and row_a[1] == "builder/a"
        assert json.loads(row_a[0]) == ["src/shared/*.py"]
        assert row_b is not None and row_b[1] == "builder/b"
        assert json.loads(row_b[0]) == ["src/shared/core.py"]


def _assert_scope_drift_recorded(rig_dir: Path, task_id: str, drifted_path: str) -> None:
    with sqlite3.connect(str(rig_dir / "queue.db")) as qconn:
        events = qconn.execute(
            "SELECT payload FROM task_events WHERE task_id = ? ORDER BY id DESC", (task_id,)
        ).fetchall()
        blob = "\n".join(str(r[0] or "") for r in events)
        assert "scope_drift" in blob and drifted_path in blob
    with sqlite3.connect(str(rig_dir / "audit.db")) as aconn:
        rows = aconn.execute("SELECT action FROM audit_log WHERE task_id = ?", (task_id,)).fetchall()
        assert any("scope_drift" in str(r[0]) for r in rows)


@pytest.mark.parametrize("engine", ["rust", "python"])
def test_advisory_paths_scope_drift_logged_on_review_and_done(tmp_path: Path, engine: str) -> None:
    rig_dir = tmp_path / f"rig_drift_{engine}" / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-DRIFT-REV", "Review scope drift task")
    db.create_task("TSK-DRIFT-DONE", "Done scope drift task")

    for tid in ("TSK-DRIFT-REV", "TSK-DRIFT-DONE"):
        res = _run_cli(rig_dir, ["task", "claim", "--id", tid, "--agent", "builder/a", "--paths", "src/only_here.py", "--json"], engine=engine)
        assert res.returncode == 0, f"claim {tid} failed: {res.stdout}\n{res.stderr}"

    rev_res = _run_cli(
        rig_dir,
        ["task", "review", "--id", "TSK-DRIFT-REV", "--agent", "builder/a", "--summary", "Submitted with out-of-scope edit", "--touched", "src/only_here.py", "--touched", "src/outside.py", "--json"],
        engine=engine,
    )
    assert rev_res.returncode == 0, f"review must be non-blocking: {rev_res.stdout}\n{rev_res.stderr}"

    done_res = _run_cli(
        rig_dir,
        ["task", "done", "--id", "TSK-DRIFT-DONE", "--agent", "builder/a", "--allow-self-approval", "--touched", "src/only_here.py", "--touched", "src/outside_done.py", "--json"],
        engine=engine,
    )
    assert done_res.returncode == 0, f"done must be non-blocking: {done_res.stdout}\n{done_res.stderr}"

    _assert_scope_drift_recorded(rig_dir, "TSK-DRIFT-REV", "src/outside.py")
    _assert_scope_drift_recorded(rig_dir, "TSK-DRIFT-DONE", "src/outside_done.py")


# ---------------------------------------------------------------------------
# 3. Collateral edit warning tests
# ---------------------------------------------------------------------------


def _seed_high_fan_in_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _run_git(repo, ["init"])
    _run_git(repo, ["config", "user.email", "test@example.com"])
    _run_git(repo, ["config", "user.name", "Test User"])
    (repo / "core_mod.py").write_text("def shared_api(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (repo / "feature.py").write_text("VALUE = 1\n", encoding="utf-8")
    for idx in range(1, 5):
        (repo / f"consumer_{idx}.py").write_text(f"from core_mod import shared_api\n\nRES_{idx} = shared_api({idx})\n", encoding="utf-8")
    _run_git(repo, ["add", "."])
    _run_git(repo, ["commit", "-m", "initial commit"])
    rig_dir = repo / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-COL-1", "Feature work without core_mod claim")
    return rig_dir


def test_collateral_edit_warn_flags_high_fan_in_exported_edit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    rig_dir = _seed_high_fan_in_repo(repo)
    claim_res = _run_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-COL-1", "--agent", "builder/a", "--paths", "feature.py", "--json"],
        cwd=repo,
    )
    assert claim_res.returncode == 0, f"claim failed: {claim_res.stdout}\n{claim_res.stderr}"

    # Modify exported symbol in high-fan-in module outside claimed paths.
    (repo / "core_mod.py").write_text("def shared_api(x: int, scale: int = 2) -> int:\n    return (x + 1) * scale\n", encoding="utf-8")

    gate_res = _run_cli(rig_dir, ["gate", "--changed", "--task", "TSK-COL-1", "--json"], cwd=repo)
    assert gate_res.returncode == 0, f"gate must not hard-block purely on collateral edit: {gate_res.stdout}\n{gate_res.stderr}"
    report = _parse_json(gate_res.stdout)
    assert report.get("ok") is True

    serialized = json.dumps(report)
    assert "collateral_edit_warn" in serialized
    assert "core_mod.py" in serialized
    assert "shared_api" in serialized

    with sqlite3.connect(str(rig_dir / "audit.db")) as aconn:
        actions = [row[0] for row in aconn.execute("SELECT action FROM audit_log WHERE task_id = 'TSK-COL-1'").fetchall()]
        assert any("collateral_edit_warn" in act for act in actions), f"Expected collateral_edit_warn in audit.db, got {actions}"


# ---------------------------------------------------------------------------
# 4. Needs You risk ranking & airgap filtering tests
# ---------------------------------------------------------------------------


def _seed_needs_you_rig(rig_dir: Path) -> StigmeRigDB:
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-WH-1", "Waiting on human decision", tags="human-hold")
    db.create_task("TSK-LOW-1", "Low risk review")
    db.create_task("TSK-HIGH-1", "High risk security review", tags="security")
    db.create_task("TSK-PRIV-1", "Personal hidden task", tags="personal")

    low_payload = json.dumps({
        "summary": "Small clean edit",
        "diff_metrics": {"net_loc_delta": 5, "lines_added": 6, "lines_deleted": 1, "files_deleted": 0},
        "touched_paths": ["src/small.py"],
        "gate_receipt": {"secrets": True, "traps": True, "health_diff": True, "test_lock": True},
    })
    high_payload = json.dumps({
        "summary": "Large security-sensitive edit with drift",
        "diff_metrics": {"net_loc_delta": 450, "lines_added": 460, "lines_deleted": 10, "files_deleted": 0},
        "touched_paths": ["src/auth/core.py", "src/outside.py"],
        "scope_drift": ["src/outside.py"],
        "collateral_edit_warn": [{"path": "src/auth/core.py", "symbol": "verify_token"}],
        "gate_receipt": {"secrets": True, "traps": True, "health_diff": True, "test_lock": True},
    })
    with db.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET status = 'blocked' WHERE id = 'TSK-WH-1'")
        conn.execute("UPDATE tasks SET status = 'review', claimed_by = 'builder/a' WHERE id = 'TSK-LOW-1'")
        conn.execute("UPDATE tasks SET status = 'review', claimed_by = 'builder/b' WHERE id = 'TSK-HIGH-1'")
        conn.execute("UPDATE tasks SET status = 'review', claimed_by = 'builder/p' WHERE id = 'TSK-PRIV-1'")
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            ("TSK-LOW-1", "review_submitted", "builder/a", low_payload, "2026-01-01T00:01:00Z"),
        )
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            ("TSK-HIGH-1", "review_submitted", "builder/b", high_payload, "2026-01-01T00:02:00Z"),
        )
        conn.commit()
    return db


def test_needs_you_risk_ranking_monotonicity_and_tier_pinning(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    db = _seed_needs_you_rig(rig_dir)

    def _public_only(row: dict[str, Any]) -> bool:
        tags = {t.strip().lower() for t in str(row.get("tags") or "").split(",") if t.strip()}
        return "personal" not in tags

    with db.get_queue_conn() as conn:
        priv_status, _ = build_review_card(conn, rig_dir, "TSK-PRIV-1", task_filter=_public_only)
        assert priv_status == 404, "task_filter must exclude hidden/personal tasks inside build_review_card"

        items = build_needs_you_queue(conn, rig_dir, task_filter=_public_only)["items"]
        ids = [c["task_id"] for c in items]
        assert "TSK-PRIV-1" not in ids
        assert ids[0] == "TSK-WH-1", f"waiting_human item must stay pinned at index 0, got {ids}"
        assert ids.index("TSK-HIGH-1") < ids.index("TSK-LOW-1"), f"High-risk review item must sort ahead of low-risk review item, got {ids}"

        for card in items:
            assert isinstance(card.get("risk_score"), (int, float)), f"Missing numeric risk_score on {card['task_id']}"
            reason = card.get("risk_reason")
            assert isinstance(reason, str) and reason.strip() and "\n" not in reason, f"Expected concise 1-line risk_reason on {card['task_id']}, got {reason!r}"

        by_id = {c["task_id"]: c for c in items}
        high_card, low_card = by_id["TSK-HIGH-1"], by_id["TSK-LOW-1"]
        assert high_card["risk_score"] > low_card["risk_score"]

        high_gates, low_gates = high_card.get("gates") or {}, low_card.get("gates") or {}
        assert high_gates.get("scope_drift") == "WARN" or high_card.get("scope_drift_badge") == "WARN"
        assert high_gates.get("collateral_edit") == "WARN" or high_card.get("collateral_edit_badge") == "WARN"
        assert low_gates.get("scope_drift") == "PASS" or low_card.get("scope_drift_badge") == "PASS"
        assert low_gates.get("collateral_edit") == "PASS" or low_card.get("collateral_edit_badge") == "PASS"
