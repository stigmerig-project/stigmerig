"""Hermetic unit tests for TASK-1959 token, cost, and duration usage tracking."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import math
from pathlib import Path
import contextlib
import sqlite3
import sys
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli import main  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import validate_usage_metrics  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402
from stigmerig.ui_actions import build_telemetry_summary  # noqa: E402


def _run_cli(argv: List[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def test_validate_usage_metrics_valid_and_invalid_inputs() -> None:
    """validate_usage_metrics normalizes valid fields and rejects bools, negatives, NaN/Inf, and control chars."""
    assert validate_usage_metrics({}) == {
        "tokens_in": 0,
        "tokens_out": 0,
        "model": None,
        "cost_usd": None,
        "duration_ms": None,
        "agent": None,
    }
    valid = validate_usage_metrics(
        {
            "tokens_in": 0,
            "tokens_out": 250,
            "duration_ms": 1450,
            "cost_usd": 0.12345678,
            "model": "  gemini-2.5-pro  ",
            "agent": " builder-a ",
        }
    )
    assert valid == {
        "tokens_in": 0,
        "tokens_out": 250,
        "duration_ms": 1450,
        "cost_usd": 0.123457,
        "model": "gemini-2.5-pro",
        "agent": "builder-a",
    }
    assert validate_usage_metrics({"cost_usd": 0})["cost_usd"] == 0.0

    for int_field in ("tokens_in", "tokens_out", "duration_ms"):
        for bad in (True, False, -1, 1.5, "10"):
            with pytest.raises(ValueError, match=f"Invalid {int_field}"):
                validate_usage_metrics({int_field: bad})

    for bad_cost in (True, False, -0.0001, -1, math.nan, math.inf, -math.inf, "0.5"):
        with pytest.raises(ValueError, match="Invalid cost_usd"):
            validate_usage_metrics({"cost_usd": bad_cost})

    for str_field in ("model", "agent"):
        for bad_str in ("bad\nmodel", "bad\x00agent", "", "   ", 123):
            with pytest.raises(ValueError, match=f"Invalid {str_field}"):
                validate_usage_metrics({str_field: bad_str})


def test_get_task_usage_summary_strictly_read_only_without_table(tmp_path: Path) -> None:
    """get_task_usage_summary returns zero rollups without creating task_usage on legacy queue.db."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    db = StigmeRigDB(rig_dir=rig_dir)

    expected_empty: Dict[str, Any] = {
        "totals": {
            "records": 0,
            "tokens_in": 0,
            "tokens_out": 0,
            "total_tokens": 0,
            "cost_usd": 0.0,
            "duration_ms": 0,
        },
        "by_task": {},
        "by_epic": {},
    }
    assert db.get_task_usage_summary() == expected_empty
    assert not db.queue_db_path.exists()

    with contextlib.closing(sqlite3.connect(db.queue_db_path)) as conn:
        with conn:
            conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, parent_id TEXT)")
            conn.execute("INSERT INTO tasks (id, parent_id) VALUES ('TSK-1', NULL)")
            conn.commit()

    assert db.get_task_usage_summary() == expected_empty

    with contextlib.closing(sqlite3.connect(db.queue_db_path)) as conn:
        with conn:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'"
            ).fetchone()
    assert row is None


def test_record_task_usage_stage_validation_and_rollups(tmp_path: Path) -> None:
    """record_task_usage validates stages and rolls up totals, by_task, and by_epic via parent_id."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("EPIC-1", "Parent epic")
    rig.create_task("TSK-1", "Child one", parent_id="EPIC-1")
    rig.create_task("TSK-2", "Child two", parent_id="EPIC-1")
    rig.create_task("TSK-3", "Standalone task")

    for bad_stage in ("", "merge", "unknown"):
        with pytest.raises(ValueError, match="Invalid usage stage"):
            rig.record_task_usage("TSK-1", bad_stage, {"tokens_in": 10})

    r1 = rig.record_task_usage(
        "TSK-1",
        "review",
        {"tokens_in": 100, "tokens_out": 40, "cost_usd": 0.010001, "duration_ms": 300, "model": "m1", "agent": "a1"},
    )
    assert r1["stage"] == "review"
    assert r1["id"] > 0

    rig.record_task_usage(
        "TSK-1",
        "APPROVE",
        {"tokens_in": 50, "tokens_out": 10, "cost_usd": 0.005, "duration_ms": 150, "model": "m2", "agent": "v1"},
    )
    rig.record_task_usage(
        "TSK-2",
        "done",
        {"tokens_in": 200, "tokens_out": 100, "cost_usd": 0.02, "duration_ms": 500, "model": "m1", "agent": "a2"},
    )
    rig.record_task_usage(
        "TSK-3",
        "claim",
        {"tokens_in": 25, "tokens_out": 5, "cost_usd": None, "duration_ms": 50, "agent": "a3"},
    )

    summary = rig.get_task_usage_summary()
    assert summary["totals"] == {
        "records": 4,
        "tokens_in": 375,
        "tokens_out": 155,
        "total_tokens": 530,
        "cost_usd": 0.035001,
        "duration_ms": 1000,
    }
    assert summary["by_task"] == {
        "TSK-1": {
            "records": 2,
            "tokens_in": 150,
            "tokens_out": 50,
            "total_tokens": 200,
            "cost_usd": 0.015001,
            "duration_ms": 450,
        },
        "TSK-2": {
            "records": 1,
            "tokens_in": 200,
            "tokens_out": 100,
            "total_tokens": 300,
            "cost_usd": 0.02,
            "duration_ms": 500,
        },
        "TSK-3": {
            "records": 1,
            "tokens_in": 25,
            "tokens_out": 5,
            "total_tokens": 30,
            "cost_usd": 0.0,
            "duration_ms": 50,
        },
    }
    assert summary["by_epic"] == {
        "EPIC-1": {
            "records": 3,
            "tokens_in": 350,
            "tokens_out": 150,
            "total_tokens": 500,
            "cost_usd": 0.035001,
            "duration_ms": 950,
        },
        "TSK-3": {
            "records": 1,
            "tokens_in": 25,
            "tokens_out": 5,
            "total_tokens": 30,
            "cost_usd": 0.0,
            "duration_ms": 50,
        },
    }

    filtered = rig.get_task_usage_summary(task_id="TSK-1")
    assert filtered["totals"] == summary["by_task"]["TSK-1"]
    assert list(filtered["by_task"]) == ["TSK-1"]
    assert list(filtered["by_epic"]) == ["EPIC-1"]


def test_cli_review_approve_and_done_record_usage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """CLI task review, approve, and done persist usage rows and emit usage_recorded."""
    monkeypatch.setattr("stigmerig.cli._detect_git_touched_paths", lambda _rig, _tid: [])
    monkeypatch.setattr("stigmerig.cli._detect_git_diff_metrics", lambda _rig, _tid: None)
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-10", "Review and approve usage")
    rig.create_task("TSK-11", "Direct done usage")
    rig.create_task("TSK-12", "Done without usage")
    assert rig.claim_task("TSK-10", "builder-1")
    assert rig.claim_task("TSK-11", "builder-2")
    assert rig.claim_task("TSK-12", "builder-3")

    rc_rev, out_rev = _run_cli(
        [
            "--rig-dir", str(rig_dir),
            "task", "review",
            "--id", "TSK-10",
            "--agent", "builder-1",
            "--summary", "Implemented feature",
            "--tokens-in", "100",
            "--tokens-out", "50",
            "--cost-usd", "0.0125",
            "--duration-ms", "1200",
            "--model", "gemini-2.5-pro",
        ]
    )
    assert rc_rev == 0
    rev_json = json.loads(out_rev)
    assert rev_json["usage_recorded"]["stage"] == "review"
    assert rev_json["usage_recorded"]["tokens_in"] == 100
    assert rev_json["usage_recorded"]["tokens_out"] == 50
    assert rev_json["usage_recorded"]["cost_usd"] == 0.0125
    assert rev_json["usage_recorded"]["duration_ms"] == 1200
    assert rev_json["usage_recorded"]["model"] == "gemini-2.5-pro"
    assert rev_json["usage_recorded"]["agent"] == "builder-1"

    rc_app, out_app = _run_cli(
        [
            "--rig-dir", str(rig_dir),
            "task", "approve",
            "--id", "TSK-10",
            "--verifier", "verifier-1",
            "--tokens-in", "40",
            "--tokens-out", "20",
            "--cost-usd", "0.005",
            "--duration-ms", "400",
            "--model", "claude-sonnet-4.6",
        ]
    )
    assert rc_app == 0
    app_json = json.loads(out_app)
    assert app_json["usage_recorded"]["stage"] == "approve"
    assert app_json["usage_recorded"]["tokens_in"] == 40
    assert app_json["usage_recorded"]["tokens_out"] == 20
    assert app_json["usage_recorded"]["cost_usd"] == 0.005
    assert app_json["usage_recorded"]["duration_ms"] == 400
    assert app_json["usage_recorded"]["model"] == "claude-sonnet-4.6"
    assert app_json["usage_recorded"]["agent"] == "verifier-1"

    rc_done, out_done = _run_cli(
        [
            "--rig-dir", str(rig_dir),
            "task", "done",
            "--id", "TSK-11",
            "--agent", "builder-2",
            "--verifier", "verifier-2",
            "--tokens-in", "200",
            "--tokens-out", "80",
            "--cost-usd", "0.02",
            "--duration-ms", "900",
            "--model", "gpt-5",
        ]
    )
    assert rc_done == 0
    done_json = json.loads(out_done)
    assert done_json["usage_recorded"]["stage"] == "done"
    assert done_json["usage_recorded"]["tokens_in"] == 200
    assert done_json["usage_recorded"]["tokens_out"] == 80
    assert done_json["usage_recorded"]["cost_usd"] == 0.02
    assert done_json["usage_recorded"]["duration_ms"] == 900
    assert done_json["usage_recorded"]["model"] == "gpt-5"
    assert done_json["usage_recorded"]["agent"] == "builder-2"

    rc_no_usage, out_no_usage = _run_cli(
        [
            "--rig-dir", str(rig_dir),
            "task", "done",
            "--id", "TSK-12",
            "--agent", "builder-3",
            "--verifier", "verifier-3",
        ]
    )
    assert rc_no_usage == 0
    assert "usage_recorded" not in json.loads(out_no_usage)

    with rig.get_queue_conn() as conn:
        rows = conn.execute(
            "SELECT task_id, stage, model, tokens_in, tokens_out, cost_usd, duration_ms, agent FROM task_usage ORDER BY id"
        ).fetchall()
    assert [tuple(r) for r in rows] == [
        ("TSK-10", "review", "gemini-2.5-pro", 100, 50, 0.0125, 1200, "builder-1"),
        ("TSK-10", "approve", "claude-sonnet-4.6", 40, 20, 0.005, 400, "verifier-1"),
        ("TSK-11", "done", "gpt-5", 200, 80, 0.02, 900, "builder-2"),
    ]


def test_telemetry_exporter_json_and_compact_markdown(tmp_path: Path) -> None:
    """TelemetryExporter exposes token_usage in JSON and renders Recorded Usage only when total_tokens > 0."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    exporter = TelemetryExporter(rig)

    empty_json = exporter.export_metrics_json()
    assert empty_json["token_usage"]["totals"]["total_tokens"] == 0
    assert "Recorded Usage" not in exporter.generate_metrics_markdown(raw=False)

    rig.create_task("TSK-20", "Telemetry task")
    rig.record_task_usage("TSK-20", "claim", {"tokens_in": 0, "tokens_out": 0, "duration_ms": 100})
    assert "Recorded Usage" not in exporter.generate_metrics_markdown(raw=False)

    rig.record_task_usage(
        "TSK-20",
        "done",
        {"tokens_in": 150, "tokens_out": 50, "cost_usd": 0.0123, "duration_ms": 500, "model": "gemini-2.5-flash"},
    )
    populated_json = exporter.export_metrics_json()
    assert populated_json["token_usage"]["totals"] == {
        "records": 2,
        "tokens_in": 150,
        "tokens_out": 50,
        "total_tokens": 200,
        "cost_usd": 0.0123,
        "duration_ms": 600,
    }
    md = exporter.generate_metrics_markdown(raw=False)
    assert "- **Recorded Usage**: 200 tokens (in=150, out=50) | **Cost**: $0.0123 | **Records**: 2" in md


def test_build_telemetry_summary_includes_token_usage_totals(tmp_path: Path) -> None:
    """build_telemetry_summary exposes token_usage totals with and without audit.db."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-30", "UI summary task")
    rig.record_task_usage(
        "TSK-30",
        "done",
        {"tokens_in": 300, "tokens_out": 120, "cost_usd": 0.045, "duration_ms": 800, "agent": "builder-a"},
    )

    with_audit = build_telemetry_summary(rig.rig_dir)
    assert with_audit["audit_chain_ok"] is True
    assert with_audit["token_usage"] == {
        "records": 1,
        "tokens_in": 300,
        "tokens_out": 120,
        "total_tokens": 420,
        "cost_usd": 0.045,
        "duration_ms": 800,
    }

    rig.audit_db_path.unlink()
    without_audit = build_telemetry_summary(rig.rig_dir)
    assert without_audit["audit_chain_ok"] is None
    assert without_audit["token_usage"] == with_audit["token_usage"]
