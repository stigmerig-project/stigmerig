"""Hermetic unit tests for TASK-4 zero-trust per-tool MCP RBAC policy guard."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.mcp_guard import (  # noqa: E402
    AirgapViolation,
    GuardConfig,
    _parse_role_allowlists,
    load_guard_config,
    validate_tool_access,
)
from stigmerig.mcp_server import handle_jsonrpc_message  # noqa: E402


def _write_rig_json(root: Path, payload: dict[str, Any]) -> None:
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _rpc_tool_call(
    config: GuardConfig,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    req_id: int = 1,
    runner: Any = None,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments if arguments is not None else {},
        },
    }
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-rbac-test",
        runner=runner,
    )
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def _fake_runner(calls: list[list[str]]) -> Any:
    def _run(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true}', stderr="")

    return _run


def test_backward_compatibility_omitted_rbac_allows_existing_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When allowed_tools, denied_tools, and roles are omitted, existing tool calls succeed."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    root = tmp_path / "repo"
    (root / ".stigmerig").mkdir(parents=True)

    cfg = load_guard_config(root)
    assert cfg.allowed_tools is None
    assert cfg.denied_tools == frozenset()
    assert cfg.role_tool_allowlists == {}

    validate_tool_access(cfg, "stigmerig_task_list")
    validate_tool_access(cfg, "stigmerig_task_create", role="reader")

    calls: list[list[str]] = []
    runner = _fake_runner(calls)
    resp_read = _rpc_tool_call(cfg, "stigmerig_task_list", runner=runner, req_id=10)
    resp_write = _rpc_tool_call(
        cfg,
        "stigmerig_task_create",
        {"id": "TSK-1", "title": "Backward compat"},
        runner=runner,
        req_id=11,
    )

    assert "error" not in resp_read
    assert resp_read["result"]["isError"] is False
    assert "error" not in resp_write
    assert resp_write["result"]["isError"] is False
    assert len(calls) == 2


def test_denied_tools_blocks_listed_tools_with_airgap_and_jsonrpc_32001(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """denied_tools blocks listed tools with AirgapViolation and JSON-RPC error -32001."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "allowed_tools": ["stigmerig_task_list", "stigmerig_task_done"],
                "denied_tools": ["stigmerig_task_done"],
            }
        },
    )

    cfg = load_guard_config(root)
    assert cfg.denied_tools == frozenset({"stigmerig_task_done"})

    validate_tool_access(cfg, "stigmerig_task_list")
    with pytest.raises(AirgapViolation, match="denied by policy"):
        validate_tool_access(cfg, "stigmerig_task_done")

    calls: list[list[str]] = []
    resp = _rpc_tool_call(
        cfg,
        "stigmerig_task_done",
        {"id": "TSK-1", "agent": "coder-a"},
        runner=_fake_runner(calls),
        req_id=20,
    )
    assert calls == []
    assert resp["error"]["code"] == -32001
    assert "stigmerig_task_done" in resp["error"]["message"]


def test_allowed_tools_permits_listed_and_fails_closed_when_empty(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """allowed_tools permits listed tools, rejects unlisted ones, and fails closed on []."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    root = tmp_path / "repo_allow"
    _write_rig_json(root, {"mcp": {"allowed_tools": ["stigmerig_guide", "stigmerig_task_get"]}})
    cfg = load_guard_config(root)

    validate_tool_access(cfg, "stigmerig_guide")
    validate_tool_access(cfg, "stigmerig_task_get")
    with pytest.raises(AirgapViolation, match="not in mcp.allowed_tools"):
        validate_tool_access(cfg, "stigmerig_task_create")

    calls: list[list[str]] = []
    runner = _fake_runner(calls)
    ok_resp = _rpc_tool_call(cfg, "stigmerig_guide", runner=runner, req_id=30)
    blocked_resp = _rpc_tool_call(
        cfg,
        "stigmerig_task_create",
        {"id": "TSK-2", "title": "Blocked"},
        runner=runner,
        req_id=31,
    )
    assert "error" not in ok_resp
    assert blocked_resp["error"]["code"] == -32001
    assert len(calls) == 1

    empty_root = tmp_path / "repo_empty_allow"
    _write_rig_json(empty_root, {"mcp": {"allowed_tools": []}})
    empty_cfg = load_guard_config(empty_root)
    assert empty_cfg.allowed_tools == frozenset()

    with pytest.raises(AirgapViolation, match="not in mcp.allowed_tools"):
        validate_tool_access(empty_cfg, "stigmerig_guide")

    empty_resp = _rpc_tool_call(empty_cfg, "stigmerig_guide", runner=_fake_runner(calls), req_id=32)
    assert empty_resp["error"]["code"] == -32001
    assert len(calls) == 1


def test_roles_reader_allows_readonly_blocks_writes_and_unknown_role_fails_closed(
    tmp_path: Path,
) -> None:
    """mcp.roles allows reader read-only tools, blocks writes, and rejects unknown roles."""
    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "roles": {
                    "reader": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get"],
                    "writer": ["stigmerig_task_list", "stigmerig_task_create"],
                }
            }
        },
    )

    cfg = load_guard_config(root)
    validate_tool_access(cfg, "stigmerig_guide", role="reader")
    validate_tool_access(cfg, "stigmerig_task_list", role=" reader ")

    with pytest.raises(AirgapViolation, match="not permitted for role 'reader'"):
        validate_tool_access(cfg, "stigmerig_task_create", role="reader")

    with pytest.raises(AirgapViolation, match="Unknown MCP role 'intruder'"):
        validate_tool_access(cfg, "stigmerig_guide", role="intruder")

    with pytest.raises(AirgapViolation, match="non-empty string"):
        validate_tool_access(cfg, "   ", role="reader")


@pytest.mark.parametrize(
    "bad_roles",
    [
        ["reader"],
        "reader",
        123,
        {"reader": "stigmerig_guide"},
        {"reader": {"tool": "stigmerig_guide"}},
        {"reader": [123]},
        {"": ["stigmerig_guide"]},
        {"   ": ["stigmerig_guide"]},
    ],
)
def test_malformed_mcp_roles_raises_airgap_violation(
    tmp_path: Path,
    bad_roles: Any,
) -> None:
    """Malformed rig.json mcp.roles (non-dict, non-list, or invalid entries) raises AirgapViolation."""
    with pytest.raises(AirgapViolation):
        _parse_role_allowlists(bad_roles)

    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"roles": bad_roles}})
    with pytest.raises(AirgapViolation):
        load_guard_config(root)


def test_handle_jsonrpc_message_integration_with_stigmerig_mcp_role_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """handle_jsonrpc_message enforces STIGMERIG_MCP_ROLE via validate_tool_access."""
    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "roles": {
                    "reader": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get"],
                    "operator": [
                        "stigmerig_guide",
                        "stigmerig_task_list",
                        "stigmerig_task_create",
                    ],
                }
            }
        },
    )
    cfg = load_guard_config(root)
    calls: list[list[str]] = []
    runner = _fake_runner(calls)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    read_resp = _rpc_tool_call(cfg, "stigmerig_task_list", runner=runner, req_id=40)
    write_resp = _rpc_tool_call(
        cfg,
        "stigmerig_task_create",
        {"id": "TSK-3", "title": "Denied for reader"},
        runner=runner,
        req_id=41,
    )
    assert "error" not in read_resp
    assert read_resp["result"]["isError"] is False
    assert write_resp["error"]["code"] == -32001
    assert "reader" in write_resp["error"]["message"]
    assert len(calls) == 1

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "unknown_role")
    unknown_resp = _rpc_tool_call(cfg, "stigmerig_guide", runner=runner, req_id=42)
    assert unknown_resp["error"]["code"] == -32001
    assert "Unknown MCP role" in unknown_resp["error"]["message"]
    assert len(calls) == 1

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "operator")
    op_resp = _rpc_tool_call(
        cfg,
        "stigmerig_task_create",
        {"id": "TSK-3", "title": "Allowed for operator"},
        runner=runner,
        req_id=43,
    )
    assert "error" not in op_resp
    assert op_resp["result"]["isError"] is False
    assert len(calls) == 2
