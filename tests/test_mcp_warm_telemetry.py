"""Tests for opt-in warm_mcp invocation telemetry inside mcp_server._execute_tool_call."""

from __future__ import annotations

import json
from pathlib import Path
import time
import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.engine_telemetry import TELEMETRY_LOG_FILENAME
from stigmerig.mcp_guard import load_guard_config
from stigmerig.mcp_server import _CallContext, _execute_tool_call


def _init_temp_rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    monkeypatch.chdir(tmp_path)
    return rig_dir


def test_warm_telemetry_disabled_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STIGMERIG_ENGINE_TELEMETRY", raising=False)
    rig_dir = _init_temp_rig(tmp_path, monkeypatch)
    cfg = load_guard_config(tmp_path)
    ctx = _CallContext(surface="full", session_id="s1", default_timeout=10, runner=None, session_cache=None)
    resp = _execute_tool_call(1, {"name": "stigmerig_task_list", "arguments": {"rig_dir": ".stigmerig"}}, cfg, ctx)
    assert "result" in resp
    assert resp["result"]["isError"] is False
    assert not (rig_dir / TELEMETRY_LOG_FILENAME).exists()


def test_warm_telemetry_records_when_enabled_with_identical_response(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig_dir = _init_temp_rig(tmp_path, monkeypatch)
    cfg = load_guard_config(tmp_path)
    ctx = _CallContext(surface="full", session_id="s1", default_timeout=10, runner=None, session_cache=None)
    params = {"name": "stigmerig_task_list", "arguments": {"rig_dir": ".stigmerig"}}

    monkeypatch.delenv("STIGMERIG_ENGINE_TELEMETRY", raising=False)
    resp_off = _execute_tool_call(7, params, cfg, ctx)

    monkeypatch.setenv("STIGMERIG_ENGINE_TELEMETRY", "1")
    resp_on = _execute_tool_call(7, params, cfg, ctx)

    assert json.dumps(resp_off, sort_keys=True) == json.dumps(resp_on, sort_keys=True)
    log_path = rig_dir / TELEMETRY_LOG_FILENAME
    assert log_path.is_file()
    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(entries) == 1
    assert entries[0]["path"] == "warm_mcp"
    assert entries[0]["cmd"] == "stigmerig_task_list"
    assert entries[0]["elapsed_ms"] >= 0.0


def test_warm_telemetry_swallows_io_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig_dir = _init_temp_rig(tmp_path, monkeypatch)
    cfg = load_guard_config(tmp_path)
    ctx = _CallContext(surface="full", session_id="s1", default_timeout=10, runner=None, session_cache=None)
    monkeypatch.setenv("STIGMERIG_ENGINE_TELEMETRY", "1")

    def _boom(*_args: object, **_kwargs: object) -> dict:
        raise OSError("disk full")

    monkeypatch.setattr("stigmerig.engine_telemetry.record_invocation", _boom)
    resp = _execute_tool_call(3, {"name": "stigmerig_task_list", "arguments": {"rig_dir": ".stigmerig"}}, cfg, ctx)
    assert "result" in resp
    assert resp["result"]["isError"] is False


def test_warm_telemetry_overhead_measured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig_dir = _init_temp_rig(tmp_path, monkeypatch)
    cfg = load_guard_config(tmp_path)
    ctx = _CallContext(surface="full", session_id="s1", default_timeout=10, runner=None, session_cache=None)
    params = {"name": "stigmerig_task_list", "arguments": {"rig_dir": ".stigmerig"}}

    monkeypatch.delenv("STIGMERIG_ENGINE_TELEMETRY", raising=False)
    for _ in range(3):
        _execute_tool_call(1, params, cfg, ctx)
    off_samples = []
    for _ in range(15):
        t0 = time.perf_counter_ns()
        _execute_tool_call(1, params, cfg, ctx)
        off_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)

    monkeypatch.setenv("STIGMERIG_ENGINE_TELEMETRY", "1")
    on_samples = []
    for _ in range(15):
        t0 = time.perf_counter_ns()
        _execute_tool_call(1, params, cfg, ctx)
        on_samples.append((time.perf_counter_ns() - t0) / 1_000_000.0)

    off_med = sorted(off_samples)[len(off_samples) // 2]
    on_med = sorted(on_samples)[len(on_samples) // 2]
    assert (on_med - off_med) < 5.0
