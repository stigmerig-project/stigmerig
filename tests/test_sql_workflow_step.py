"""Unit tests for init_rig agent_events DDL, SQL workflow step sorting, bisect offsets, and nested git root health diff."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.health import audit_git_diff, measure_units  # noqa: E402


def test_emit_stage_event_lazy_ddl_cached_and_init_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """init_rig keeps agent_events opt-in; emit_stage_event creates and caches it once per instance."""
    rig = StigmeRigDB(tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)

    with rig.get_queue_conn() as conn:
        row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='agent_events'").fetchone()
        assert row is None

    rig.emit_stage_event("TSK-1", "review", "agent-a", "ok")
    assert rig._agent_events_ready is True

    def _fail_if_called(_conn: object) -> None:
        raise AssertionError("_ensure_agent_events_table should not run after caching")

    monkeypatch.setattr(rig, "_ensure_agent_events_table", _fail_if_called)
    rig.emit_stage_event("TSK-1", "done", "agent-a", "ok2")

    with rig.get_queue_conn() as conn:
        events = conn.execute("SELECT topic FROM agent_events WHERE task_id = 'TSK-1' ORDER BY rowid ASC").fetchall()
        assert [e[0] for e in events] == ["stage.review", "stage.done"]


def test_get_next_workflow_step_sql_priority_and_null_ordering(tmp_path: Path) -> None:
    """SQL sibling ordering preserves WORKFLOW_RAILS preference, priority, NULL->100, created_at, and id."""
    rig = StigmeRigDB(tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("EPIC-1", "Epic", archetype="diff_synthesizer")
    rig.create_task("TSK-1", "Done step", parent_id="EPIC-1", archetype="topology_reader")
    rig.create_task("TSK-2", "Lower prio diff", parent_id="EPIC-1", archetype="diff_synthesizer", priority=50)
    rig.create_task("TSK-3", "Higher prio diff", parent_id="EPIC-1", archetype="diff_synthesizer", priority=10)
    rig.create_task("TSK-4", "Null prio diff", parent_id="EPIC-1", archetype="diff_synthesizer", priority=100)
    rig.create_task("TSK-5", "Tester done", parent_id="EPIC-1", archetype="unit_tester", priority=1)
    with rig.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET priority = NULL WHERE id = 'TSK-4'")
        conn.execute("UPDATE tasks SET status = 'done' WHERE id = 'TSK-5'")
        conn.commit()

    nxt = rig.get_next_workflow_step("TSK-1")
    assert nxt["task_id"] == "TSK-3"

    # NULL priority behaves as 100 and precedes priority=200
    with rig.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET status = 'done' WHERE id IN ('TSK-2', 'TSK-3')")
        conn.execute("INSERT INTO tasks (id, title, status, priority, created_at, updated_at, parent_id, archetype) VALUES ('TSK-6', 'Prio 200', 'todo', 200, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'EPIC-1', 'diff_synthesizer')")
        conn.commit()
    nxt2 = rig.get_next_workflow_step("TSK-1")
    assert nxt2["task_id"] == "TSK-4"


def test_measure_brace_units_bisect_line_numbers(tmp_path: Path) -> None:
    """Bisect newline lookup computes exact line_number and loc on multi-function TypeScript source."""
    ts_src = (
        "// header comment\n"
        "function firstFn(a: number): number {\n"
        "  return a + 1;\n"
        "}\n"
        "\n"
        "export function secondFn(x: number, y: number): number {\n"
        "  if (x > y) {\n"
        "    return x;\n"
        "  }\n"
        "  return y;\n"
        "}\n"
    )
    units = measure_units(tmp_path / "sample.ts", ts_src)
    by_name = {u["name"]: u for u in units}
    assert by_name["firstFn"]["line_number"] == 2
    assert by_name["firstFn"]["loc"] == 3
    assert by_name["secondFn"]["line_number"] == 6
    assert by_name["secondFn"]["loc"] == 6


def test_audit_git_diff_resolves_parent_git_root_from_subdir(tmp_path: Path) -> None:
    """Passing a subdirectory inside a nested git repo resolves .git and audits only that subdir."""
    repo = tmp_path / "nested_repo"
    sub = repo / "pkg"
    other = repo / "other"
    sub.mkdir(parents=True)
    other.mkdir(parents=True)

    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo), check=True, capture_output=True)
    (sub / "mod.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (other / "ignored.py").write_text("def huge():\n" + "    x = 1\n" * 70, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    # Modify a file inside sub/ cleanly and make a Core-4 breach in other/
    (sub / "mod.py").write_text("def ok(a):\n    return a + 1\n", encoding="utf-8")
    (other / "ignored.py").write_text("def huge():\n" + "    x = 1\n" * 75, encoding="utf-8")

    res = audit_git_diff(sub)
    assert res["ok"] is True
    assert res["units_checked"] == 1
