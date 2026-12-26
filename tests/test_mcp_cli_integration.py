"""Phase 1 stdio JSON-RPC 2.0 integration contract test for `stigmerig mcp`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any

import pytest

RPC_TIMEOUT_SECONDS = 10.0
SHUTDOWN_TIMEOUT_SECONDS = 5.0
EXPECTED_TOOLS = {
    "stigmerig_guide",
    "stigmerig_task_create",
    "stigmerig_plan_phases",
    "stigmerig_board_sync",
    "stigmerig_health_diff",
}


class _LineReader:
    """Non-blocking line reader for a subprocess stdout pipe with timeout."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._queue: queue.Queue[str | BaseException | None] = queue.Queue()
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        try:
            for line in iter(self._stream.readline, ""):
                self._queue.put(line)
            self._queue.put(None)
        except BaseException as exc:  # pragma: no cover - defensive pipe guard
            self._queue.put(exc)

    def readline(self, timeout: float) -> str:
        try:
            item = self._queue.get(timeout=timeout)
        except queue.Empty as exc:
            raise TimeoutError(f"Timed out after {timeout:.2f}s waiting for MCP stdout line") from exc
        if isinstance(item, BaseException):
            raise item
        return "" if item is None else item


def _drain_stderr(proc: subprocess.Popen[str]) -> str:
    if proc.stderr is None or proc.stderr.closed:
        return ""
    if proc.poll() is None:
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            return ""
    return proc.stderr.read()


def _send_notification(proc: subprocess.Popen[str], payload: dict[str, Any]) -> None:
    assert proc.stdin is not None
    try:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
    except OSError as exc:
        stderr = _drain_stderr(proc)
        rc = proc.poll()
        pytest.fail(f"Failed writing notification {payload.get('method')!r} (rc={rc}): {exc}; stderr={stderr!r}")


def _rpc_call(
    proc: subprocess.Popen[str],
    reader: _LineReader,
    payload: dict[str, Any],
    timeout: float = RPC_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    assert proc.stdin is not None
    start = time.monotonic()
    try:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
    except OSError as exc:
        stderr = _drain_stderr(proc)
        rc = proc.poll()
        pytest.fail(f"Failed writing request {payload.get('method')!r} (rc={rc}): {exc}; stderr={stderr!r}")

    line = reader.readline(timeout=timeout)
    elapsed = time.monotonic() - start
    if not line:
        stderr = _drain_stderr(proc)
        rc = proc.poll()
        pytest.fail(
            f"MCP server closed stdout unexpectedly on {payload.get('method')!r} "
            f"(rc={rc}, elapsed={elapsed:.3f}s); stderr={stderr!r}"
        )

    assert elapsed < RPC_TIMEOUT_SECONDS, (
        f"JSON-RPC call {payload.get('method')!r} took {elapsed:.3f}s (>= {RPC_TIMEOUT_SECONDS:.1f}s)"
    )
    response = json.loads(line)
    assert response.get("jsonrpc") == "2.0"
    assert response.get("id") == payload["id"]
    return response


def _init_temp_rig(tmp_path: Path) -> None:
    from stigmerig import cli
    from stigmerig.capabilities import build_canonical_role_presets

    assert cli.main(["init", "--path", str(tmp_path / ".stigmerig")]) == 0
    presets = build_canonical_role_presets()
    cfg_path = tmp_path / ".stigmerig" / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mcp"] = {"roles": {k: sorted(v) for k, v in presets.items()}}
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    restricted_rig = tmp_path / "Restricted" / ".stigmerig"
    restricted_rig.mkdir(parents=True, exist_ok=True)
    (restricted_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Restricted Sentinel\n", encoding="utf-8")


def _spawn_mcp_process(root: Path) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-m", "stigmerig", "mcp", "--root", str(root)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONUTF8": "1", "STIGMERIG_MCP_ROLE": "admin"},
        cwd=str(root),
    )


def _verify_handshake_and_tools(proc: subprocess.Popen[str], reader: _LineReader) -> None:
    init_params = {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}}
    init_resp = _rpc_call(proc, reader, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": init_params})
    assert "error" not in init_resp
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"
    assert init_resp["result"]["serverInfo"]["name"] == "stigmerig"

    _send_notification(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

    ping_resp = _rpc_call(proc, reader, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert "error" not in ping_resp
    assert ping_resp["result"] == {}

    list_resp = _rpc_call(proc, reader, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert "error" not in list_resp
    tools = list_resp["result"]["tools"]
    assert len(tools) == 41
    assert EXPECTED_TOOLS.issubset({tool["name"] for tool in tools})


def _verify_task_calls_and_airgap(proc: subprocess.Popen[str], reader: _LineReader) -> None:
    create_req = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "stigmerig_task_create", "arguments": {"id": "TASK-001", "title": "Smoke test task"}},
    }
    create_resp = _rpc_call(proc, reader, create_req)
    assert "error" not in create_resp
    assert not create_resp["result"].get("isError", False)

    list_req = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "stigmerig_task_list", "arguments": {}}}
    task_list_resp = _rpc_call(proc, reader, list_req)
    assert "error" not in task_list_resp
    assert not task_list_resp["result"].get("isError", False)
    assert "TASK-001" in task_list_resp["result"]["content"][0]["text"]

    sync_req = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "stigmerig_board_sync", "arguments": {}}}
    sync_resp = _rpc_call(proc, reader, sync_req)
    assert "error" not in sync_resp
    assert not sync_resp["result"].get("isError", False)
    assert "Board synchronized" in sync_resp["result"]["content"][0]["text"]

    restricted_req = {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "stigmerig_task_list", "arguments": {"rig_dir": "Restricted/.stigmerig"}},
    }
    restricted_resp = _rpc_call(proc, reader, restricted_req)
    assert "error" in restricted_resp
    assert restricted_resp["error"]["code"] == -32001


def _shutdown_cleanly(proc: subprocess.Popen[str]) -> None:
    assert proc.stdin is not None
    if not proc.stdin.closed:
        proc.stdin.close()
    returncode = proc.wait(timeout=SHUTDOWN_TIMEOUT_SECONDS)
    assert returncode == 0, f"Expected exit code 0, got {returncode}; stderr={_drain_stderr(proc)!r}"


def _cleanup_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=SHUTDOWN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=SHUTDOWN_TIMEOUT_SECONDS)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            stream.close()


def test_mcp_cli_stdio_end_to_end(tmp_path: Path) -> None:
    """Exercise full JSON-RPC 2.0 MCP lifecycle over `stigmerig mcp` stdio pipes."""
    _init_temp_rig(tmp_path)
    proc = _spawn_mcp_process(tmp_path)
    try:
        assert proc.stdout is not None
        reader = _LineReader(proc.stdout)
        _verify_handshake_and_tools(proc, reader)
        _verify_task_calls_and_airgap(proc, reader)
        _shutdown_cleanly(proc)
    finally:
        _cleanup_process(proc)
