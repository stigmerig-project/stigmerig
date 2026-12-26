"""Hermetic unit tests for Cycle 32 Track A MCP hardening, parity, and dispatch."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import (  # noqa: E402
    _INPROCESS_TOOLS,
    _RIG_INPROC_HANDLERS,
    _STATELESS_INPROC_HANDLERS,
    MAX_INPUT_BYTES,
    _h_task_claim,
    _inproc_telemetry,
    handle_jsonrpc_message,
    run_stdio_server,
)
from stigmerig.mcp_tools import build_argv  # noqa: E402


def _init_temp_rig(root: Path) -> StigmeRigDB:
    rig_dir = root / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False, sync_icm=False)
    return rig


def _call_tool(
    config: GuardConfig,
    req_id: Any,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments if arguments is not None else {}},
    }
    resp = handle_jsonrpc_message(json.dumps(payload), config, session_id="cycle32-test")
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def test_dispatch_table_invariants(tmp_path: Path) -> None:
    """Declarative handler maps partition _INPROCESS_TOOLS (28) cleanly and fail closed."""
    assert len(CORE_CAPABILITIES) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert len(_STATELESS_INPROC_HANDLERS) == 8
    assert len(_RIG_INPROC_HANDLERS) == 20

    stateless_keys = frozenset(_STATELESS_INPROC_HANDLERS)
    rig_keys = frozenset(_RIG_INPROC_HANDLERS)
    assert stateless_keys.isdisjoint(rig_keys)
    assert (stateless_keys | rig_keys) == _INPROCESS_TOOLS
    assert _INPROCESS_TOOLS <= frozenset(c.name for c in CORE_CAPABILITIES)

    rig = _init_temp_rig(tmp_path / "repo")
    with pytest.raises(ValueError, match="Unknown telemetry in-process tool"):
        _inproc_telemetry("stigmerig_unknown", {}, rig)


def test_waiting_human_parity_with_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """MCP stigmerig_task_list(status='waiting_human') matches CLI task list --status waiting_human --json."""
    repo = tmp_path / "repo"
    rig = _init_temp_rig(repo)
    rig.create_task("TSK-HOLD", "Human hold task", tags="human-hold")
    assert rig.fail_task("TSK-HOLD", "worker-1", "Needs human sign-off")
    rig.create_task("TSK-BLOCKED", "Plain blocked task")
    assert rig.fail_task("TSK-BLOCKED", "worker-1", "Upstream failure")
    rig.create_task("TSK-TODO", "Active todo task")

    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))
    resp = _call_tool(config, 1, "stigmerig_task_list", {"status": "waiting_human"})
    assert "error" not in resp
    assert resp["result"]["isError"] is False
    mcp_tasks = json.loads(resp["result"]["content"][0]["text"])
    assert [t["id"] for t in mcp_tasks] == ["TSK-HOLD"]

    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig.rig_dir), "task", "list", "--status", "waiting_human", "--json"])
    io_cap = capsys.readouterr()
    assert rc == 0
    assert io_cap.err == ""
    assert mcp_tasks == json.loads(io_cap.out)


def test_task_claim_ttl_validation(tmp_path: Path) -> None:
    """stigmerig_task_claim rejects non-positive/non-int TTLs without coercing ttl=0 to 1800."""
    repo = tmp_path / "repo"
    rig = _init_temp_rig(repo)
    rig.create_task("TSK-TTL", "Claim TTL validation")
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    for bad_ttl in (0, -5, True, "abc"):
        with pytest.raises(ValueError, match="positive integer"):
            _h_task_claim({"id": "TSK-TTL", "agent": "agent-a", "ttl": bad_ttl}, rig, rig.rig_dir, "s")

    for idx, bad_ttl in enumerate((0, -5), start=1):
        resp = _call_tool(config, idx, "stigmerig_task_claim", {"id": "TSK-TTL", "agent": "agent-a", "ttl": bad_ttl})
        assert "error" not in resp
        assert resp["result"]["isError"] is True
        assert "positive integer" in resp["result"]["content"][0]["text"]
        assert (rig.get_task("TSK-TTL") or {})["status"] == "todo"

    for idx, bad_ttl in enumerate((True, "abc"), start=10):
        resp = _call_tool(config, idx, "stigmerig_task_claim", {"id": "TSK-TTL", "agent": "agent-a", "ttl": bad_ttl})
        assert resp["error"]["code"] == -32602
        assert (rig.get_task("TSK-TTL") or {})["status"] == "todo"

    ok_resp = _call_tool(config, 20, "stigmerig_task_claim", {"id": "TSK-TTL", "agent": "agent-a", "ttl": 60})
    assert "error" not in ok_resp
    assert ok_resp["result"]["isError"] is False
    assert json.loads(ok_resp["result"]["content"][0]["text"])["claimed_by"] == "mcp:readonly:cycle32-test"


def test_build_argv_schema_validation_and_negative_int_passthrough(tmp_path: Path) -> None:
    """build_argv rejects bad integer/enum props while preserving negative ints for tool-level contracts."""
    repo = tmp_path / "repo"
    rig = _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    invalid_calls: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_telemetry_friction", {"limit": "abc"}),
        ("stigmerig_telemetry_friction", {"limit": True}),
        ("stigmerig_task_claim", {"id": "TSK-1", "agent": "agent-a", "ttl": 1.5}),
        ("stigmerig_policy_diff", {"profile": "invalid"}),
    ]
    for tool_name, args in invalid_calls:
        with pytest.raises(ValueError):
            build_argv(tool_name, args, rig.rig_dir)

    argv = build_argv("stigmerig_audit_summary", {"min_entries": -1}, rig.rig_dir)
    assert argv[-3:] == ["--min-entries", "-1", "--json"]

    for idx, tool_name in enumerate(("stigmerig_audit_summary", "stigmerig_audit_verify"), start=1):
        resp = _call_tool(config, idx, tool_name, {"min_entries": -1})
        assert "error" not in resp
        assert resp["result"]["isError"] is True


def test_jsonrpc_rejects_nan_infinity_non_scalar_id_and_malformed_id_echo(tmp_path: Path) -> None:
    """handle_jsonrpc_message rejects NaN/Infinity (-32700), non-scalar ids (-32600), and never echoes untrusted ids."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    nan_payloads = (
        '{"jsonrpc":"2.0","id":1,"method":"ping","x":NaN}',
        '{"jsonrpc":"2.0","id":2,"method":"ping","x":Infinity}',
        '{"jsonrpc":"2.0","id":NaN,"method":"ping"}',
    )
    for raw in nan_payloads:
        resp = handle_jsonrpc_message(raw, config, session_id="nan-test")
        assert resp is not None
        assert resp["id"] is None
        assert resp["error"]["code"] == -32700

    for bad_id in (True, False, [], {}, 1.5, None):
        raw = json.dumps({"jsonrpc": "2.0", "id": bad_id, "method": "ping"})
        resp = handle_jsonrpc_message(raw, config, session_id="id-test")
        assert resp is not None
        assert resp["id"] is None
        assert resp["error"]["code"] == -32600

    malformed = (
        {"jsonrpc": "1.0", "id": "evil-id", "method": "ping"},
        {"jsonrpc": "2.0", "id": 99},
        {"jsonrpc": "2.0", "id": "bad-method", "method": 123},
        [{"id": "array-id"}],
    )
    for payload in malformed:
        resp = handle_jsonrpc_message(json.dumps(payload), config, session_id="malformed-test")
        assert resp is not None
        assert resp["id"] is None
        assert resp["error"]["code"] == -32600

    for valid_id in (0, 7, "ok-1"):
        resp = handle_jsonrpc_message(json.dumps({"jsonrpc": "2.0", "id": valid_id, "method": "ping"}), config, session_id="ok")
        assert resp == {"jsonrpc": "2.0", "id": valid_id, "result": {}}


def test_run_stdio_server_strict_utf8_and_multibyte_oversized_framing(tmp_path: Path) -> None:
    """run_stdio_server rejects invalid UTF-8 bytes (-32700) and oversized multibyte lines (-32600), then keeps serving."""
    repo = tmp_path / "repo"
    _init_temp_rig(repo)
    config = (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False))

    ping_1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
    in_utf8 = io.BytesIO(b"\xff\xfe\n" + ping_1 + b"\n")
    out_utf8, err_utf8 = io.StringIO(), io.StringIO()
    assert run_stdio_server(config, stdin=in_utf8, stdout=out_utf8, stderr=err_utf8) == 0
    assert err_utf8.getvalue() == ""
    res_utf8 = [json.loads(line) for line in out_utf8.getvalue().splitlines() if line.strip()]
    assert len(res_utf8) == 2
    assert res_utf8[0]["id"] is None
    assert res_utf8[0]["error"]["code"] == -32700
    assert "Invalid UTF-8 encoding" in res_utf8[0]["error"]["message"]
    assert res_utf8[1] == {"jsonrpc": "2.0", "id": 1, "result": {}}

    pad = "\u00e9" * (MAX_INPUT_BYTES // 2 + 1024)
    oversized_text = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping", "pad": pad}, ensure_ascii=False)
    oversized_bytes = oversized_text.encode("utf-8")
    assert len(oversized_text) < MAX_INPUT_BYTES
    assert len(oversized_bytes) > MAX_INPUT_BYTES

    ping_2 = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8")
    in_over = io.BytesIO(oversized_bytes + b"\n" + ping_2 + b"\n")
    out_over, err_over = io.StringIO(), io.StringIO()
    assert run_stdio_server(config, stdin=in_over, stdout=out_over, stderr=err_over) == 0
    assert err_over.getvalue() == ""
    res_over = [json.loads(line) for line in out_over.getvalue().splitlines() if line.strip()]
    assert len(res_over) == 2
    assert res_over[0]["id"] is None
    assert res_over[0]["error"]["code"] == -32600
    assert res_over[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}
