"""Hermetic unit and differential conformance tests for stigmerig.conformance."""

from __future__ import annotations

import json
import sys
import time

import pytest

from stigmerig import conformance


def test_normalize_volatile_fields_replaces_volatile_keys_and_ulids_recursively() -> None:
    """Volatile keys and ULID tokens are normalized recursively while stable fields remain intact."""
    ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
    payload = {
        "id": "TASK-100",
        "status": "done",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-01T00:05:00Z",
        "lease_until": "2026-01-01T00:10:00Z",
        "elapsed_ms": 42,
        "token": ulid,
        "nested": {
            "title": f"Task {ulid} summary",
            "created_at": "2026-01-01T00:01:00Z",
            "count": 3,
        },
        "items": [
            {"updated_at": "2026-01-01T00:02:00Z", "label": "stable-item"},
            (f"ref:{ulid}", 7, True, None),
        ],
    }

    normalized = conformance.normalize_volatile_fields(payload)

    assert normalized == {
        "id": "TASK-100",
        "status": "done",
        "created_at": "<VOLATILE>",
        "updated_at": "<VOLATILE>",
        "lease_until": "<VOLATILE>",
        "elapsed_ms": "<VOLATILE>",
        "token": "<ULID>",
        "nested": {
            "title": "Task <ULID> summary",
            "created_at": "<VOLATILE>",
            "count": 3,
        },
        "items": [
            {"updated_at": "<VOLATILE>", "label": "stable-item"},
            ["ref:<ULID>", 7, True, None],
        ],
    }


def test_resolve_bin_cmd_respects_stigmerig_bin_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """STIGMERIG_BIN overrides the default Python module command when set."""
    monkeypatch.delenv("STIGMERIG_BIN", raising=False)
    assert conformance._resolve_bin_cmd() == [sys.executable, "-m", "stigmerig"]

    override = f"{sys.executable} -m stigmerig"
    monkeypatch.setenv("STIGMERIG_BIN", override)
    assert conformance._resolve_bin_cmd() == [sys.executable, "-m", "stigmerig"]


def test_run_conformance_passes_all_seven_cases_with_bin_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_conformance passes all 7 black-box and WORM audit cases in under 30 seconds."""
    monkeypatch.setenv("STIGMERIG_BIN", f"{sys.executable} -m stigmerig")
    start = time.monotonic()
    result = conformance.run_conformance()
    elapsed = time.monotonic() - start

    assert elapsed < 30.0
    assert result == {"ok": True, "cases_passed": 7, "failures": []}


def test_run_conformance_fails_closed_with_failing_stigmerig_bin_stub(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failing STIGMERIG_BIN stub causes run_conformance to fail closed with ok=False."""
    monkeypatch.setenv("STIGMERIG_BIN", f"{sys.executable} -c raise(SystemExit(2))")

    result = conformance.run_conformance()

    assert result["ok"] is False
    assert result["cases_passed"] == 0
    assert len(result["failures"]) == 1
    assert result["failures"][0]["case"] == "init"


def test_main_emits_valid_json_and_exits_zero(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """main([]) prints valid JSON matching run_conformance output and returns 0 when ok."""
    expected = {"ok": True, "cases_passed": 7, "failures": []}
    monkeypatch.setattr(conformance, "run_conformance", lambda bin_cmd=None: expected)

    rc = conformance.main([])
    captured = capsys.readouterr()

    assert rc == 0
    assert json.loads(captured.out) == expected


def test_main_exits_nonzero_when_conformance_fails(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """main([]) emits valid failure JSON and returns 1 when run_conformance returns ok=False."""
    expected = {"ok": False, "cases_passed": 0, "failures": [{"case": "init", "reason": "failed"}]}
    monkeypatch.setattr(conformance, "run_conformance", lambda bin_cmd=None: expected)

    rc = conformance.main([])
    captured = capsys.readouterr()

    assert rc == 1
    assert json.loads(captured.out) == expected
