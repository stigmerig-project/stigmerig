"""Tests for isolated shadow-rig snapshot cloning and normalized comparison."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import subprocess
import sys

from stigmerig.db import StigmeRigDB
from stigmerig.engine_shadow import (
    clone_rig_snapshot,
    compare_command_outputs,
    run_shadow_comparison,
)


def _seed_rig(root: Path) -> Path:
    rig_dir = root / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-SHD-001", "Shadow snapshot task")
    return rig_dir


def test_clone_rig_snapshot_is_isolated_wal_safe_copy(tmp_path: Path) -> None:
    src_rig = _seed_rig(tmp_path / "src")
    dst_rig = clone_rig_snapshot(src_rig, tmp_path / "clone" / ".stigmerig")

    assert (dst_rig / "queue.db").is_file()
    assert (dst_rig / "audit.db").is_file()
    assert dst_rig.resolve() != src_rig.resolve()

    conn = sqlite3.connect(str(dst_rig / "queue.db"))
    try:
        conn.execute("UPDATE tasks SET title = 'mutated-in-clone' WHERE id = 'TSK-SHD-001'")
        conn.commit()
    finally:
        conn.close()

    src_task = StigmeRigDB(rig_dir=src_rig).get_task("TSK-SHD-001")
    assert src_task is not None
    assert src_task["title"] == "Shadow snapshot task"


def test_compare_command_outputs_normalizes_ulids_and_timestamps() -> None:
    py_out = (
        '{"id": "01JABCDEFGHJKMNPQRSTVWXYZ0", '
        '"created_at": "2026-12-25T10:00:00Z", "updated_at": "2026-12-25T10:00:00Z", '
        '"lease_until": "2026-12-25T10:30:00Z", "elapsed_ms": 12.4, "status": "working"}'
    )
    rust_out = (
        '{"id": "01JABCDEFGHJKMNPQRSTVWXYZ9", '
        '"created_at": "2026-12-25T10:05:00Z", "updated_at": "2026-12-25T10:05:00Z", '
        '"lease_until": "2026-12-25T10:35:00Z", "elapsed_ms": 1.8, "status": "working"}'
    )
    py_res = subprocess.CompletedProcess(["py"], 0, stdout=py_out, stderr="")
    rust_res = subprocess.CompletedProcess(["rs"], 0, stdout=rust_out, stderr="")

    report = compare_command_outputs(py_res, rust_res)
    assert report["match"] is True
    assert report["diffs"] == []


def test_compare_command_outputs_reports_mismatch() -> None:
    py_res = subprocess.CompletedProcess(["py"], 0, stdout='{"status": "todo"}', stderr="")
    rust_res = subprocess.CompletedProcess(["rs"], 0, stdout='{"status": "done"}', stderr="")

    report = compare_command_outputs(py_res, rust_res)
    assert report["match"] is False
    assert len(report["diffs"]) >= 1


def test_run_shadow_comparison_uses_separate_temp_rigs(tmp_path: Path) -> None:
    src_rig = _seed_rig(tmp_path / "origin")
    py_cmd = [sys.executable, "-m", "stigmerig"]
    report = run_shadow_comparison(
        src_rig,
        ["task", "list", "--json"],
        py_cmd,
        py_cmd,
    )
    assert report["match"] is True
    assert report["exit_codes"] == {"python": 0, "rust": 0}
