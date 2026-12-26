"""Unit tests for StigmeRig task cancel and defer CLI subcommands and MCP tools."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stigmerig.cli import main as cli_main
from stigmerig.db import StigmeRigDB
from stigmerig.mcp_guard import load_guard_config
from stigmerig.mcp_server import handle_jsonrpc_message
from stigmerig.mcp_tools import COMPACT_TOOL_MAP, build_argv


def _init_repo(tmp_path: Path) -> tuple[Path, StigmeRigDB]:
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    return repo, rig


def _call_mcp(repo: Path, tool_name: str, arguments: dict, *, surface: str = "full", req_id: int = 1) -> dict:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        (__import__('dataclasses').replace(load_guard_config(repo), allowed_tools=__import__('stigmerig.capabilities', fromlist=['build_canonical_role_presets']).build_canonical_role_presets()['admin'], audit_rbac=False)),
        session_id="test-cancel-defer",
        surface=surface,
    )
    assert resp is not None
    return resp


def test_cli_task_cancel_and_defer_json_and_text(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI task cancel/defer transition state, release leases, tag deferred, and audit."""
    _repo, rig = _init_repo(tmp_path)
    rig.create_task("TSK-C1", "Cancel me json")
    rig.create_task("TSK-C2", "Cancel me text")
    rig.create_task("TSK-D1", "Defer me json")
    rig.create_task("TSK-D2", "Defer me text")
    assert rig.claim_task("TSK-C1", "worker-a", ttl_seconds=600)
    assert rig.claim_task("TSK-D1", "worker-a", ttl_seconds=600)

    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "cancel",
        "--id", "TSK-C1", "--agent", "worker-a", "--reason", "Superseded", "--json",
    ])
    assert rc == 0
    out_c1 = json.loads(capsys.readouterr().out)
    assert out_c1 == {"ok": True, "task_id": "TSK-C1", "status": "cancelled", "action": "cancel", "reason": "Superseded"}
    t_c1 = rig.get_task("TSK-C1")
    assert t_c1 is not None and t_c1["status"] == "cancelled" and t_c1["claimed_by"] is None and t_c1["lease_until"] is None

    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "cancel",
        "--id", "TSK-C2", "--agent", "worker-a", "--reason", "Duplicate",
    ])
    assert rc == 0
    assert "Task TSK-C2 cancelled: Duplicate" in capsys.readouterr().out
    assert rig.get_task("TSK-C2")["status"] == "cancelled"

    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "defer",
        "--id", "TSK-D1", "--agent", "worker-a", "--reason", "Next sprint", "--json",
    ])
    assert rc == 0
    out_d1 = json.loads(capsys.readouterr().out)
    assert out_d1 == {"ok": True, "task_id": "TSK-D1", "status": "todo", "action": "defer", "reason": "Next sprint"}
    t_d1 = rig.get_task("TSK-D1")
    assert t_d1 is not None and t_d1["status"] == "todo" and t_d1["claimed_by"] is None
    assert "deferred" in (t_d1["tags"] or "").lower()

    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "defer",
        "--id", "TSK-D2", "--agent", "worker-a", "--reason", "Waiting",
    ])
    assert rc == 0
    assert "Task TSK-D2 deferred: Waiting" in capsys.readouterr().out
    t_d2 = rig.get_task("TSK-D2")
    assert t_d2 is not None and t_d2["status"] == "todo" and "deferred" in (t_d2["tags"] or "").lower()

    ok_chain, _msg = rig.verify_audit_chain()
    assert ok_chain is True


def test_cli_task_cancel_and_defer_reject_missing_and_terminal(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI cancel/defer fail cleanly on missing tasks and refuse terminal tasks."""
    _repo, rig = _init_repo(tmp_path)
    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "cancel",
        "--id", "TSK-MISSING", "--agent", "worker-a", "--reason", "Nope",
    ])
    assert rc == 1
    assert "[ERROR] Failed to cancel task TSK-MISSING" in capsys.readouterr().err

    rig.create_task("TSK-TERM", "Already cancelled")
    ok, _msg = rig.transition_status("TSK-TERM", "cancelled", "worker-a", "Done with it")
    assert ok is True

    rc = cli_main([
        "--rig-dir", str(rig.rig_dir), "task", "defer",
        "--id", "TSK-TERM", "--agent", "worker-a", "--reason", "Try reopen",
    ])
    assert rc == 1
    assert "Cannot transition task 'TSK-TERM'" in capsys.readouterr().err


def test_mcp_task_cancel_and_defer_full_compact_and_argv(tmp_path: Path) -> None:
    """MCP cancel/defer work on full and compact surfaces and build expected CLI argv."""
    repo, rig = _init_repo(tmp_path)
    rig.create_task("TSK-M1", "MCP cancel full")
    rig.create_task("TSK-M2", "MCP defer full")
    rig.create_task("TSK-M3", "MCP cancel compact")
    rig.create_task("TSK-M4", "MCP defer compact")

    assert "task_cancel" in COMPACT_TOOL_MAP["stigmerig_task"]
    assert "task_defer" in COMPACT_TOOL_MAP["stigmerig_task"]

    argv_c = build_argv(
        "stigmerig_task_cancel",
        {"id": "TSK-M1", "agent": "hermes", "reason": "No longer needed"},
        rig.rig_dir,
        python_executable="/py",
    )
    assert argv_c == [
        "/py", "-m", "stigmerig", "--rig-dir", str(rig.rig_dir),
        "task", "cancel", "--id", "TSK-M1", "--agent", "hermes", "--reason", "No longer needed", "--json",
    ]

    argv_d = build_argv(
        "stigmerig_task_defer",
        {"id": "TSK-M2", "agent": "hermes", "reason": "Revisit later"},
        rig.rig_dir,
        python_executable="/py",
    )
    assert argv_d == [
        "/py", "-m", "stigmerig", "--rig-dir", str(rig.rig_dir),
        "task", "defer", "--id", "TSK-M2", "--agent", "hermes", "--reason", "Revisit later", "--json",
    ]

    r1 = _call_mcp(repo, "stigmerig_task_cancel", {"id": "TSK-M1", "agent": "hermes", "reason": "Obsolete"})
    assert r1["result"]["isError"] is False
    p1 = json.loads(r1["result"]["content"][0]["text"])
    assert p1["ok"] is True and p1["status"] == "cancelled" and p1["action"] == "cancel"
    assert rig.get_task("TSK-M1")["status"] == "cancelled"

    r2 = _call_mcp(repo, "stigmerig_task_defer", {"id": "TSK-M2", "agent": "hermes", "reason": "Postponed"})
    assert r2["result"]["isError"] is False
    p2 = json.loads(r2["result"]["content"][0]["text"])
    assert p2["ok"] is True and p2["status"] == "todo" and p2["action"] == "defer"
    t_m2 = rig.get_task("TSK-M2")
    assert t_m2["status"] == "todo" and "deferred" in (t_m2["tags"] or "").lower()

    r3 = _call_mcp(
        repo,
        "stigmerig_task",
        {"action": "task_cancel", "args": {"id": "TSK-M3", "agent": "hermes", "reason": "Compact cancel"}},
        surface="compact",
    )
    assert r3["result"]["isError"] is False
    assert rig.get_task("TSK-M3")["status"] == "cancelled"

    r4 = _call_mcp(
        repo,
        "stigmerig_task",
        {"action": "task_defer", "args": {"id": "TSK-M4", "agent": "hermes", "reason": "Compact defer"}},
        surface="compact",
    )
    assert r4["result"]["isError"] is False
    t_m4 = rig.get_task("TSK-M4")
    assert t_m4["status"] == "todo" and "deferred" in (t_m4["tags"] or "").lower()

    r_err = _call_mcp(repo, "stigmerig_task_cancel", {"id": "TSK-M1", "agent": "hermes", "reason": "Again"})
    assert r_err["result"]["isError"] is True
    assert "Cannot transition task 'TSK-M1'" in r_err["result"]["content"][0]["text"]
