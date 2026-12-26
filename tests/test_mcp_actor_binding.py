"""Contract tests for fail-closed readonly defaults, McpPermissionError, actor binding, and resources RBAC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.doctor import run_rig_doctor
from stigmerig.mcp_guard import AirgapViolation, load_guard_config, validate_tool_access
from stigmerig.mcp_inproc import _RIG_INPROC_HANDLERS
from stigmerig.mcp_server import handle_jsonrpc_message


def _init_repo(tmp_path: Path, rig_cfg: dict[str, Any] | None = None) -> tuple[Path, Path, StigmeRigDB]:
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    (rig_dir / "rig.json").write_text(json.dumps(rig_cfg or {}), encoding="utf-8")
    return repo, rig_dir, rig


def test_readonly_default_when_mcp_roles_unset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    repo, _rig_dir, _rig = _init_repo(tmp_path, {})
    cfg = load_guard_config(repo)

    validate_tool_access(cfg, "stigmerig_guide")
    validate_tool_access(cfg, "stigmerig_task_list")
    with pytest.raises(AirgapViolation) as exc_info:
        validate_tool_access(cfg, "stigmerig_task_create")
    assert getattr(exc_info.value, "code", None) == "role_readonly_denied"


def test_permission_error_is_airgap_violation_subclass() -> None:
    from stigmerig.mcp_guard import McpPermissionError

    err = McpPermissionError("denied", code="role_readonly_denied")
    assert isinstance(err, AirgapViolation)
    assert err.code == "role_readonly_denied"


def test_doctor_warn_when_mcp_roles_unset(tmp_path: Path) -> None:
    _repo, rig_dir, _rig = _init_repo(tmp_path, {})
    report = run_rig_doctor(rig_dir)
    codes = {iss["code"] for iss in report["policy_and_hygiene"]["issues"]}
    assert "MCP_ROLES_UNSET_READONLY" in codes


def test_actor_binding_mismatch_raises_permission_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from stigmerig.mcp_guard import McpPermissionError

    repo, rig_dir, rig = _init_repo(tmp_path, {})
    cfg = load_guard_config(repo)
    monkeypatch.setenv("STIGMERIG_MCP_ACTOR", "builder/alice")

    with pytest.raises(McpPermissionError) as exc_info:
        _RIG_INPROC_HANDLERS["stigmerig_task_create"](
            {"id": "TSK-ACT-1", "title": "Spoof", "author": "builder/bob"},
            rig, rig_dir, "sess-1", config=cfg, role="admin",
        )
    assert exc_info.value.code == "actor_mismatch"

    # Matching actor succeeds.
    rc, _body = _RIG_INPROC_HANDLERS["stigmerig_task_create"](
        {"id": "TSK-ACT-1", "title": "Legit", "author": "builder/alice"},
        rig, rig_dir, "sess-1", config=cfg, role="admin",
    )
    assert rc == 0


def test_unset_actor_records_synthetic_actor_and_blocks_self_approval(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig.mcp_guard import McpPermissionError

    repo, rig_dir, rig = _init_repo(tmp_path, {})
    cfg = load_guard_config(repo)
    monkeypatch.delenv("STIGMERIG_MCP_ACTOR", raising=False)

    rc, _ = _RIG_INPROC_HANDLERS["stigmerig_task_create"](
        {"id": "TSK-SOD-1", "title": "SoD task"},
        rig, rig_dir, "sess-same", config=cfg, role="builder",
    )
    assert rc == 0
    task = rig.get_task("TSK-SOD-1")
    assert task is not None
    assert task["author"] == "mcp:builder:sess-same"

    _RIG_INPROC_HANDLERS["stigmerig_task_claim"](
        {"id": "TSK-SOD-1", "agent": "ignored"}, rig, rig_dir, "sess-same", config=cfg, role="builder"
    )
    rig.submit_for_review("TSK-SOD-1", "mcp:builder:sess-same", "ready")

    with pytest.raises(McpPermissionError) as exc_info:
        _RIG_INPROC_HANDLERS["stigmerig_task_approve"](
            {"id": "TSK-SOD-1", "verifier": "mcp:builder:sess-same"},
            rig, rig_dir, "sess-same", config=cfg, role="builder",
        )
    assert exc_info.value.code == "self_approval_denied"


def test_resources_rbac_returns_32001_when_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _rig_dir, _rig = _init_repo(tmp_path, {})
    cfg = load_guard_config(repo)
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)

    # readonly may list resources, but may not read resources.
    list_resp = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}),
        cfg, session_id="res-sess",
    )
    assert list_resp is not None and "result" in list_resp

    read_resp = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "ui://stigmerig/companion.html"}}),
        cfg, session_id="res-sess",
    )
    assert read_resp is not None
    assert read_resp["error"]["code"] == -32001
