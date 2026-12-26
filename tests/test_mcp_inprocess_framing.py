"""Unit tests for StigmeRig in-process MCP framing, latency, stdout hygiene, and guards."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import mcp_server as mcp_server_mod  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import (  # noqa: E402
    _INPROCESS_TOOLS,
    MAX_INPUT_BYTES,
    MAX_OUTPUT_BYTES,
    _run_subprocess_tool,
    handle_jsonrpc_message,
    run_stdio_server,
)
from stigmerig.mcp_tools import FORBIDDEN_FLAGS, ToolSpec, _append_field_args  # noqa: E402


def _init_temp_rig(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=True, sync_icm=False)
    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "plan.md").write_text(
        "# Test Plan\n\n## Phase 1: Foundation\n- [ ] Setup base module\n",
        encoding="utf-8",
    )
    restricted_dir = root / "Restricted"
    restricted_rig = restricted_dir / ".stigmerig"
    restricted_rig.mkdir(parents=True, exist_ok=True)
    (restricted_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text(
        "# Restricted Sentinel\n",
        encoding="utf-8",
    )
    (restricted_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text(
        "# Restricted Rig Sentinel\n",
        encoding="utf-8",
    )
    return rig_dir


def _rpc(
    config: GuardConfig,
    req_id: Any,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    session_id: str = "mcp-test-sess",
    runner: Any = None,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments if arguments is not None else {}},
    }
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id=session_id,
        runner=runner,
    )
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def _warmup_inprocess_tools(config: GuardConfig) -> None:
    warm_buf = io.StringIO()
    with redirect_stdout(warm_buf):
        for w_idx, (w_tool, w_args) in enumerate(
            [
                ("stigmerig_guide", {"tier": "L1"}),
                ("stigmerig_plan_phases", {"plan": "docs/plan.md"}),
                ("stigmerig_task_create", {"id": "TSK-WARM", "title": "Warmup task"}),
                ("stigmerig_task_list", {}),
            ],
            start=-3,
        ):
            warm_resp = _rpc(config, w_idx, w_tool, w_args)
            assert "error" not in warm_resp
            assert not warm_resp["result"]["isError"]
    assert warm_buf.getvalue() == ""


@pytest.mark.serial
def test_inprocess_10_calls_latency_and_zero_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """10 sequential in-process MCP calls average < 20 ms and emit zero sys.stdout bytes."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    other_cwd = tmp_path / "other_cwd"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    # Warm up lazy module imports and SQLite connections once outside the timed 10-call loop
    _warmup_inprocess_tools(config)

    sequence: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_plan_phases", {"plan": "docs/plan.md"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-WARM"}),
        ("stigmerig_task_create", {"id": "TASK-001", "title": "First inproc task"}),
        ("stigmerig_task_get", {"id": "TASK-001"}),
        ("stigmerig_task_list", {"status": "todo"}),
        ("stigmerig_guide", {"tier": "L1", "topic": "task"}),
        ("stigmerig_plan_phases", {"plan": "docs/plan.md"}),
        ("stigmerig_task_list", {}),
    ]
    assert len(sequence) == 10
    assert all(name in _INPROCESS_TOOLS for name, _ in sequence)

    stdout_capture = io.StringIO()
    cwd_before = os.getcwd()
    responses: list[dict[str, Any]] = []
    with redirect_stdout(stdout_capture):
        t0 = time.perf_counter()
        for idx, (tool_name, args) in enumerate(sequence, start=1):
            responses.append(_rpc(config, idx, tool_name, args))
        elapsed = time.perf_counter() - t0

    assert os.getcwd() == cwd_before
    assert stdout_capture.getvalue() == ""
    for resp in responses:
        assert "error" not in resp
        assert resp["result"]["isError"] is False

    avg_ms = (elapsed / len(sequence)) * 1000.0
    assert avg_ms < 20.0, f"Expected avg in-process latency < 20 ms, got {avg_ms:.2f} ms"


def test_run_stdio_server_clean_jsonrpc_framing_and_cwd_unchanged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_stdio_server emits only valid JSON-RPC lines to out stream without mutating cwd or sys.stdout."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    outside = tmp_path / "outside_cwd"
    outside.mkdir()
    monkeypatch.chdir(outside)
    cwd_before = os.getcwd()

    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stigmerig_task_create", "arguments": {"id": "TSK-10", "title": "Framed"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stigmerig_task_list", "arguments": {}}},
    ]
    in_stream = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out_stream = io.StringIO()
    err_stream = io.StringIO()
    sys_stdout_buf = io.StringIO()

    with redirect_stdout(sys_stdout_buf):
        rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)

    assert rc == 0
    assert os.getcwd() == cwd_before
    assert sys_stdout_buf.getvalue() == ""
    assert err_stream.getvalue() == ""

    lines = [ln for ln in out_stream.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 3  # notification produces no line
    parsed = [json.loads(ln) for ln in lines]
    assert [msg["id"] for msg in parsed] == [1, 2, 3]
    assert "TSK-10" in parsed[2]["result"]["content"][0]["text"]


def test_restricted_airgap_rejection(tmp_path: Path) -> None:
    """Targeting Restricted/.stigmerig or Restricted/* path arguments returns JSON-RPC -32001."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    (repo / "Restricted" / "secret.md").write_text("# Secret\n", encoding="utf-8")
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    resp_rig = _rpc(
        config,
        101,
        "stigmerig_task_list",
        {"rig_dir": "Restricted/.stigmerig"},
    )
    assert "error" in resp_rig
    assert resp_rig["error"]["code"] == -32001
    assert "Airgap violation" in resp_rig["error"]["message"]

    resp_path = _rpc(
        config,
        102,
        "stigmerig_plan_phases",
        {"plan": "Restricted/secret.md"},
    )
    assert "error" in resp_path
    assert resp_path["error"]["code"] == -32001
    assert "Airgap violation" in resp_path["error"]["message"]


def test_forbidden_flags_and_bypass_arguments_blocked_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forbidden flags and privilege-bypass arguments are rejected before tool execution."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    runner_called = False

    def _never_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal runner_called
        runner_called = True
        return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

    bypass_attempts: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_task_list", {"allow_personal": True}),
        ("stigmerig_task_list", {"raw_flags": ["--allow-personal"]}),
        ("stigmerig_task_done", {"id": "TSK-1", "agent": "a", "allow_self_approval": True}),
        ("stigmerig_task_review", {"id": "TSK-1", "agent": "a", "summary": "s", "force_backpressure": True}),
        ("stigmerig_task_approve", {"id": "TSK-1", "verifier": "b", "approve_health_waiver": True}),
        ("stigmerig_traps_scan", {"write_baseline": "out.json"}),
    ]
    for idx, (tool_name, bad_args) in enumerate(bypass_attempts, start=1):
        resp = _rpc(config, idx, tool_name, bad_args, runner=_never_run)
        assert "error" in resp
        assert resp["error"]["code"] == -32602
        assert not runner_called

    # Also verify FORBIDDEN_FLAGS defense-in-depth inside build_argv when a ToolSpec maps a forbidden flag
    for idx, flag in enumerate(sorted(FORBIDDEN_FLAGS), start=100):
        tampered_spec = ToolSpec(
            name="stigmerig_tampered_test",
            description="Tampered test spec",
            subcommand=("task", "list"),
            input_schema={
                "type": "object",
                "properties": {"rig_dir": {"type": "string"}, "bypass": {"type": "boolean"}},
                "additionalProperties": False,
            },
            flag_map={"bypass": flag},
            bool_flags=frozenset({"bypass"}),
        )
        with pytest.raises(ValueError, match="Forbidden flag"):
            _append_field_args([], tampered_spec, "bypass", True)

        def _tampered_build_argv(*args: Any, **kwargs: Any) -> list[str]:
            _append_field_args([], tampered_spec, "bypass", True)
            return []

        monkeypatch.setattr(mcp_server_mod, "build_argv", _tampered_build_argv)
        resp = _rpc(config, idx, "stigmerig_task_list", {}, runner=_never_run)
        assert "error" in resp
        assert resp["error"]["code"] == -32602
        assert "Forbidden flag" in resp["error"]["message"]
        assert not runner_called


def test_uninitialized_rig_dir_returns_is_error_cleanly(tmp_path: Path) -> None:
    """In-process stateful tools return isError=True cleanly when queue.db/audit.db are absent."""
    repo = tmp_path / "uninit_repo"
    (repo / ".stigmerig").mkdir(parents=True)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    for idx, (tool_name, args) in enumerate(
        [
            ("stigmerig_task_list", {}),
            ("stigmerig_task_create", {"id": "TSK-1", "title": "Should fail cleanly"}),
            ("stigmerig_board_sync", {}),
        ],
        start=1,
    ):
        resp = _rpc(config, idx, tool_name, args)
        assert "error" not in resp
        result = resp["result"]
        assert result["isError"] is True
        text = result["content"][0]["text"]
        assert "Uninitialized StigmeRig directory" in text


def test_explicit_runner_callback_is_honored(tmp_path: Path) -> None:
    """Explicit runner= callback is invoked for both in-process and subprocess tools."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"ok": True, "mocked": True, "cmd": argv[4:6]}),
            stderr="",
        )

    # Tool in _INPROCESS_TOOLS still uses runner= when explicitly provided
    resp_inproc = _rpc(config, 1, "stigmerig_task_list", {}, runner=_mock_runner)
    assert "error" not in resp_inproc
    assert resp_inproc["result"]["isError"] is False
    payload_1 = json.loads(resp_inproc["result"]["content"][0]["text"])
    assert payload_1["mocked"] is True

    # Non-inprocess subprocess tool also uses runner=
    resp_sub = _rpc(config, 2, "stigmerig_traps_scan", {}, runner=_mock_runner)
    assert "error" not in resp_sub
    assert resp_sub["result"]["isError"] is False
    payload_2 = json.loads(resp_sub["result"]["content"][0]["text"])
    assert payload_2["mocked"] is True

    assert len(recorded) == 2
    assert recorded[0][0][5:7] == ["task", "list"]
    assert recorded[1][0][5:7] == ["traps", "scan"]
    assert all(kw["cwd"] == str(repo.resolve()) and kw["shell"] is False for _, kw in recorded)


def test_v030_s2_03_stdio_rejects_oversized_line_drains_and_continues(tmp_path: Path) -> None:
    """V030-S2-03: run_stdio_server rejects >MAX_INPUT_BYTES lines with -32600, drains remainder, and keeps serving."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    assert MAX_INPUT_BYTES == 1048576
    oversized_nl = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "x" * (MAX_INPUT_BYTES + 2048)})
    valid_ping = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    oversized_eof = "y" * (MAX_INPUT_BYTES + 512)

    in_stream = io.StringIO(f"{oversized_nl}\n{valid_ping}\n{oversized_eof}")
    out_stream = io.StringIO()
    err_stream = io.StringIO()

    rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)
    assert rc == 0
    assert err_stream.getvalue() == ""

    responses = [json.loads(line) for line in out_stream.getvalue().splitlines() if line.strip()]
    assert len(responses) == 3
    assert responses[0]["error"]["code"] == -32600
    assert responses[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
    assert responses[2]["error"]["code"] == -32600


def test_v030_s2_03_deeply_nested_json_returns_clean_invalid_request(tmp_path: Path) -> None:
    """V030-S2-03: deeply nested JSON triggering RecursionError returns JSON-RPC -32600 cleanly."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    deep_payload = ("[" * 50000) + ("]" * 50000)
    resp = handle_jsonrpc_message(deep_payload, config, session_id="mcp-deep-test")
    assert resp is not None
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] is None
    assert resp["error"]["code"] == -32600
    assert "nesting depth" in resp["error"]["message"].lower()


def test_v030_s2_04_subprocess_tool_caps_output_at_max_output_bytes(tmp_path: Path) -> None:
    """V030-S2-04: _run_subprocess_tool with runner=None caps large stdout/stderr cleanly at MAX_OUTPUT_BYTES."""
    script = (
        "import sys; "
        "sys.stdout.write('A' * 90000); sys.stdout.flush(); "
        "sys.stderr.write('B' * 90000); sys.stderr.flush()"
    )
    resp = _run_subprocess_tool(
        req_id=42,
        argv=[sys.executable, "-c", script],
        cwd=tmp_path,
        timeout=10,
        runner=None,
    )
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 42
    result = resp["result"]
    assert result["isError"] is False
    text = result["content"][0]["text"]
    marker = "\n... [OUTPUT TRUNCATED AT 64KB]"
    assert text.endswith(marker)
    clipped = text[: -len(marker)]
    assert len(clipped.encode("utf-8")) == MAX_OUTPUT_BYTES
