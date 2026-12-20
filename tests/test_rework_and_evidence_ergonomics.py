"""Red-First tests for submit_for_review actionable error and rework_rounds telemetry."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.telemetry import TelemetryExporter


def _init_rig(tmp_path: Path) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig()
    return rig


def test_submit_for_review_rejects_bare_string_with_actionable_list_hint(tmp_path: Path) -> None:
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-1", "Example", author="agent-a", archetype="security")
    rig.claim_task("TSK-1", "agent-a")
    with pytest.raises(ValueError, match=r"evidence_paths=\["):
        rig.submit_for_review("TSK-1", "agent-a", summary="done", evidence_paths="foo.md")  # type: ignore[arg-type]


def test_complete_task_rejects_bool_and_negative_rework_rounds(tmp_path: Path) -> None:
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-2", "Example", author="agent-a")
    rig.claim_task("TSK-2", "agent-a")
    with pytest.raises(ValueError, match="rework_rounds"):
        rig.complete_task("TSK-2", "agent-a", verifier="agent-b", rework_rounds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="rework_rounds"):
        rig.complete_task("TSK-2", "agent-a", verifier="agent-b", rework_rounds=-1)


def test_legacy_tasks_schema_migrates_rework_rounds_and_updates_telemetry(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    db_path = rig_dir / "queue.db"
    # Create legacy table without rework_rounds column
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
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
                archetype TEXT DEFAULT 'diff_synthesizer'
            )
            """
        )
        conn.commit()

    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    rig.create_task("TSK-R1", "Reworked task", author="agent-a")
    rig.claim_task("TSK-R1", "agent-a")
    ok, msg = rig.complete_task("TSK-R1", "agent-a", verifier="agent-b", rework_rounds=2)
    assert ok is True, msg

    rig.create_task("TSK-R2", "Clean task", author="agent-a")
    rig.claim_task("TSK-R2", "agent-a")
    ok2, msg2 = rig.complete_task("TSK-R2", "agent-a", verifier="agent-b", rework_rounds=0)
    assert ok2 is True, msg2

    metrics = TelemetryExporter(rig).compute_topology_and_dmv_metrics()
    assert metrics["rework_tasks"] == 1
    assert metrics["rework_rate"] == 0.5
    assert metrics["rework_rounds_total"] == 2
