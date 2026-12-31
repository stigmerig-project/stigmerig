"""Hermetic unit tests for TASK-7: OTel GenAI span export and refocus fast-path startup."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import contextlib
import sqlite3
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli import main  # noqa: E402
from stigmerig.cli_dispatch import _fast_parse_refocus, try_fast_stateless_argv  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402


def _run_cli(argv: List[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def _attrs_to_map(attrs: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {item["key"]: item["value"] for item in attrs}


def test_export_otel_genai_spans_read_only_when_table_absent(tmp_path: Path) -> None:
    """export_otel_genai_spans returns empty OTLP resourceSpans without creating task_usage."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig = StigmeRigDB(rig_dir=rig_dir)
    exporter = TelemetryExporter(rig)

    expected_empty = {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "stigmerig"}}]
                },
                "scopeSpans": [
                    {"scope": {"name": "stigmerig.telemetry.genai"}, "spans": []}
                ],
            }
        ]
    }

    assert exporter.export_otel_genai_spans() == expected_empty
    assert not rig.queue_db_path.exists()

    with contextlib.closing(sqlite3.connect(rig.queue_db_path)) as conn:
        with conn:
            conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, parent_id TEXT)")
            conn.execute("INSERT INTO tasks (id, parent_id) VALUES ('TSK-1', NULL)")
            conn.commit()

    assert exporter.export_otel_genai_spans() == expected_empty

    with contextlib.closing(sqlite3.connect(rig.queue_db_path)) as conn:
        with conn:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'"
            ).fetchone()
    assert row is None


def test_export_otel_genai_spans_emits_epic_and_genai_attributes(tmp_path: Path) -> None:
    """export_otel_genai_spans emits OTLP GenAI semantic attributes with epic parent resolution."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("EPIC-1", "Parent epic")
    rig.create_task("TSK-1", "Child task", parent_id="EPIC-1")

    recorded = rig.record_task_usage(
        "TSK-1",
        "review",
        {
            "tokens_in": 120,
            "tokens_out": 45,
            "model": "gemini-2.5-pro",
            "cost_usd": 0.012345,
            "duration_ms": 850,
            "agent": "builder-1",
        },
    )

    payload = TelemetryExporter(rig).export_otel_genai_spans()
    resource_spans = payload["resourceSpans"]
    assert len(resource_spans) == 1
    assert resource_spans[0]["resource"]["attributes"] == [
        {"key": "service.name", "value": {"stringValue": "stigmerig"}}
    ]
    scope_spans = resource_spans[0]["scopeSpans"]
    assert len(scope_spans) == 1
    assert scope_spans[0]["scope"] == {"name": "stigmerig.telemetry.genai"}

    spans = scope_spans[0]["spans"]
    assert len(spans) == 1
    span = spans[0]
    assert span["spanId"] == f"{int(recorded['id']):016x}"
    assert span["name"] == "stigmerig.review"
    assert span["startTime"] == recorded["created_at"]
    assert span["durationMs"] == 850

    attr_map = _attrs_to_map(span["attributes"])
    assert attr_map == {
        "stigmerig.task_id": {"stringValue": "TSK-1"},
        "stigmerig.epic_id": {"stringValue": "EPIC-1"},
        "stigmerig.stage": {"stringValue": "review"},
        "gen_ai.usage.input_tokens": {"intValue": 120},
        "gen_ai.usage.output_tokens": {"intValue": 45},
        "gen_ai.request.model": {"stringValue": "gemini-2.5-pro"},
        "gen_ai.usage.cost_usd": {"doubleValue": 0.012345},
        "stigmerig.agent": {"stringValue": "builder-1"},
    }


def test_cli_telemetry_otel_stdout_and_output_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI `telemetry otel` prints valid JSON and `--output otel.json` writes inside repo root."""
    monkeypatch.chdir(tmp_path)
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("EPIC-9", "OTel epic")
    rig.create_task("TSK-9", "OTel child", parent_id="EPIC-9")
    rig.record_task_usage(
        "TSK-9",
        "done",
        {
            "tokens_in": 300,
            "tokens_out": 80,
            "model": "claude-sonnet-4.6",
            "cost_usd": 0.025,
            "duration_ms": 1200,
            "agent": "verifier-1",
        },
    )

    rc_stdout, stdout_text = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "otel"])
    assert rc_stdout == 0
    parsed_stdout = json.loads(stdout_text)
    stdout_spans = parsed_stdout["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(stdout_spans) == 1
    assert _attrs_to_map(stdout_spans[0]["attributes"])["stigmerig.epic_id"] == {
        "stringValue": "EPIC-9"
    }

    rc_file, file_msg = _run_cli(
        ["--rig-dir", str(rig_dir), "telemetry", "otel", "--output", "otel.json"]
    )
    assert rc_file == 0
    assert "otel.json" in file_msg
    out_file = tmp_path / "otel.json"
    assert out_file.is_file()
    parsed_file = json.loads(out_file.read_text(encoding="utf-8"))
    assert parsed_file == parsed_stdout


def test_fast_parse_refocus_flags_and_invalid_inputs() -> None:
    """_fast_parse_refocus handles supported flags and returns None on unknown or invalid flags."""
    assert _fast_parse_refocus(".stigmerig", []) == SimpleNamespace(
        command="refocus",
        rig_dir=".stigmerig",
        limit=5,
        team=None,
        task=None,
        no_git=False,
        allow_personal=False,
        json=False,
    )
    assert _fast_parse_refocus(
        ".stigmerig", ["--no-git", "--json", "--limit", "3", "--team", "alpha"]
    ) == SimpleNamespace(
        command="refocus",
        rig_dir=".stigmerig",
        limit=3,
        team="alpha",
        task=None,
        no_git=True,
        allow_personal=False,
        json=True,
    )
    assert _fast_parse_refocus(
        None, ["--limit=4", "--team=beta", "--json"]
    ) == SimpleNamespace(
        command="refocus",
        rig_dir=None,
        limit=4,
        team="beta",
        task=None,
        no_git=False,
        allow_personal=False,
        json=True,
    )

    assert _fast_parse_refocus(".stigmerig", ["--unknown"]) is None
    assert _fast_parse_refocus(".stigmerig", ["positional"]) is None
    assert _fast_parse_refocus(".stigmerig", ["--limit", "abc"]) is None
    assert _fast_parse_refocus(".stigmerig", ["--limit=notanint"]) is None
    assert _fast_parse_refocus(".stigmerig", ["--limit"]) is None
    assert _fast_parse_refocus(".stigmerig", ["--team"]) is None


def test_try_fast_stateless_argv_refocus() -> None:
    """try_fast_stateless_argv fast-parses refocus invocations with --rig-dir."""
    ns = try_fast_stateless_argv(["--rig-dir", ".stigmerig", "refocus", "--no-git", "--json"])
    assert ns == SimpleNamespace(
        command="refocus",
        rig_dir=".stigmerig",
        limit=5,
        team=None,
        task=None,
        no_git=True,
        allow_personal=False,
        json=True,
    )
