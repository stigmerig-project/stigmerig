"""Regression tests for coupled UI task edits and PID-aware trap_file_lock stale recovery."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.traps_engine import trap_file_lock
from stigmerig.ui_actions import apply_ui_task_edit


def test_apply_ui_task_edit_rolls_back_atomically_when_coupled_audit_fails(tmp_path: Path) -> None:
    """If coupled queue+audit commit fails, neither queue.db nor context.md is mutated."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-UI-1", "Original Title", priority=50)
    ctx_file = rig.get_task_file("TSK-UI-1")
    ctx_file.write_text("original context", encoding="utf-8")

    with patch.object(StigmeRigDB, "_run_coupled_queue_audit_tx", side_effect=sqlite3.OperationalError("audit locked")):
        with pytest.raises(sqlite3.OperationalError):
            apply_ui_task_edit(
                rig_dir,
                {
                    "task_id": "TSK-UI-1",
                    "title": "Mutated Title",
                    "priority": 10,
                    "context_content": "mutated context",
                },
            )

    task_after = rig.get_task("TSK-UI-1")
    assert task_after is not None
    assert task_after["title"] == "Original Title"
    assert task_after["priority"] == 50
    assert ctx_file.read_text(encoding="utf-8") == "original context"


def test_apply_ui_task_edit_returns_422_on_cas_conflict(tmp_path: Path) -> None:
    """CAS mismatch inside coupled TX must return 422 without modifying context.md."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-UI-2", "Title A")
    ctx_file = rig.get_task_file("TSK-UI-2")
    ctx_file.write_text("keep me", encoding="utf-8")

    with patch.object(StigmeRigDB, "_run_coupled_queue_audit_tx", return_value=(False, [])):
        code, body = apply_ui_task_edit(
            rig_dir,
            {"task_id": "TSK-UI-2", "title": "Title B", "context_content": "overwrite"},
        )
    assert code == 422
    assert body["error"] == "CAS_CONFLICT"
    assert ctx_file.read_text(encoding="utf-8") == "keep me"


def test_trap_file_lock_refuses_to_steal_aged_lock_held_by_live_pid(tmp_path: Path) -> None:
    """Aged lock owned by an active PID must NOT be unlinked."""
    reg_path = tmp_path / "traps.json"
    lock_path = tmp_path / "traps.json.lock"
    lock_path.write_text(json.dumps({"pid": os.getpid(), "acquired_at": time.time() - 120.0}), encoding="utf-8")
    old_ts = time.time() - 120.0
    os.utime(lock_path, (old_ts, old_ts))

    with pytest.raises(TimeoutError):
        with trap_file_lock(reg_path, timeout=0.05, stale_after=1.0):
            pass

    assert lock_path.is_file()
    lock_path.unlink(missing_ok=True)


def test_trap_file_lock_steals_aged_dead_pid_and_malformed_locks(tmp_path: Path) -> None:
    """Aged locks with a dead PID or malformed JSON payload are recovered cleanly."""
    reg_path = tmp_path / "traps.json"
    lock_path = tmp_path / "traps.json.lock"

    lock_path.write_text(json.dumps({"pid": 99999999, "acquired_at": time.time() - 120.0}), encoding="utf-8")
    old_ts = time.time() - 120.0
    os.utime(lock_path, (old_ts, old_ts))
    with patch("stigmerig.traps_engine._is_lock_pid_alive", return_value=False):
        with trap_file_lock(reg_path, timeout=0.5, stale_after=1.0):
            assert lock_path.is_file()
    assert not lock_path.exists()

    lock_path.write_text("{corrupt", encoding="utf-8")
    os.utime(lock_path, (old_ts, old_ts))
    with trap_file_lock(reg_path, timeout=0.5, stale_after=1.0):
        assert lock_path.is_file()
    assert not lock_path.exists()
