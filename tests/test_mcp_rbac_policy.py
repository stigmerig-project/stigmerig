"""Expanded MCP RBAC, canonical 5-role, 36-tool coverage, actor binding, and SoD tests."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.capabilities import (  # noqa: E402
    CANONICAL_ROLE_NAMES,
    CORE_CAPABILITIES,
    build_canonical_role_presets,
)
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.doctor import run_rig_doctor  # noqa: E402
from stigmerig.mcp_guard import (  # noqa: E402
    AirgapViolation,
    GuardConfig,
    McpPermissionError,
    _parse_role_allowlists,
    evaluate_tool_access,
    load_guard_config,
    validate_tool_access,
)
from stigmerig.mcp_inproc import _NATIVE_INPROC_HANDLERS, _RIG_INPROC_HANDLERS, _STATELESS_INPROC_HANDLERS  # noqa: E402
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


def test_omitted_rbac_fails_closed_to_readonly_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Decision 2 Option 1: when mcp.roles is unset, access defaults to fail-closed readonly."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    root = tmp_path / "repo"
    (root / ".stigmerig").mkdir(parents=True)

    cfg = load_guard_config(root)
    assert cfg.allowed_tools is None
    assert cfg.denied_tools == frozenset()
    assert cfg.role_tool_allowlists == {}
    assert cfg.audit_rbac is True

    validate_tool_access(cfg, "stigmerig_guide")
    validate_tool_access(cfg, "stigmerig_task_list")
    with pytest.raises(McpPermissionError) as exc_info:
        validate_tool_access(cfg, "stigmerig_task_create")
    assert exc_info.value.code == "role_readonly_denied"

    with pytest.raises(McpPermissionError) as unk_exc:
        validate_tool_access(cfg, "stigmerig_guide", role="reader")
    assert unk_exc.value.code == "unknown_role"

    calls: list[list[str]] = []
    runner = _fake_runner(calls)
    resp_read = _rpc_tool_call(cfg, "stigmerig_task_list", runner=runner, req_id=10)
    resp_write = _rpc_tool_call(
        cfg,
        "stigmerig_task_create",
        {"id": "TSK-1", "title": "Blocked under default readonly"},
        runner=runner,
        req_id=11,
    )
    assert "error" not in resp_read
    assert resp_read["result"]["isError"] is False
    assert resp_write["error"]["code"] == -32001
    assert len(calls) == 1


def test_denied_tools_blocks_listed_tools_with_airgap_and_jsonrpc_32001(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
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
        cfg, "stigmerig_task_create", {"id": "TSK-2", "title": "Blocked"}, runner=runner, req_id=31,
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


def test_roles_reader_allows_readonly_blocks_writes_and_unknown_role_fails_closed(tmp_path: Path) -> None:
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
def test_malformed_mcp_roles_raises_airgap_violation(tmp_path: Path, bad_roles: Any) -> None:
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
    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "roles": {
                    "reader": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get"],
                    "operator": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_create"],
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
        cfg, "stigmerig_task_create", {"id": "TSK-3", "title": "Denied for reader"}, runner=runner, req_id=41,
    )
    assert "error" not in read_resp
    assert write_resp["error"]["code"] == -32001
    assert len(calls) == 1

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "unknown_role")
    assert _rpc_tool_call(cfg, "stigmerig_guide", runner=runner, req_id=42)["error"]["code"] == -32001
    assert len(calls) == 1

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "operator")
    assert "error" not in _rpc_tool_call(
        cfg, "stigmerig_task_create", {"id": "TSK-3", "title": "Allowed"}, runner=runner, req_id=43,
    )
    assert len(calls) == 2


def test_all_36_inproc_tools_have_explicit_rbac_roles() -> None:
    """Every in-process tool must map to at least one canonical role in capabilities.py."""
    all_inproc = set(_STATELESS_INPROC_HANDLERS) | set(_RIG_INPROC_HANDLERS) | set(_NATIVE_INPROC_HANDLERS)
    assert len(all_inproc) == 36
    presets = build_canonical_role_presets()
    assert set(presets) == set(CANONICAL_ROLE_NAMES)
    core_map = {cap.name: cap for cap in CORE_CAPABILITIES}
    for tool_name in sorted(all_inproc):
        assert tool_name in core_map, f"Missing capability spec for {tool_name}"
        assert len(core_map[tool_name].rbac_roles) >= 1, f"Empty rbac_roles for {tool_name}"
        assert any(tool_name in tools for tools in presets.values()), f"Unmapped tool {tool_name}"


@pytest.mark.parametrize(
    ("role", "allowed_tool", "denied_tool"),
    [
        ("readonly", "stigmerig_guide", "stigmerig_task_claim"),
        ("readonly", "stigmerig_task_list", "stigmerig_task_approve"),
        ("readonly", "stigmerig_doctor", "stigmerig_resources_read"),
        ("readonly", "stigmerig_policy_check", "stigmerig_task_create"),
        ("builder", "stigmerig_task_claim", "stigmerig_task_approve"),
        ("builder", "stigmerig_task_review", "stigmerig_task_done"),
        ("builder", "stigmerig_traps_scan", "stigmerig_resources_read"),
        ("builder", "stigmerig_secrets_scan", "stigmerig_audit_log"),
        ("builder", "stigmerig_health_diff", "stigmerig_task_cancel"),
        ("verifier", "stigmerig_task_approve", "stigmerig_task_claim"),
        ("verifier", "stigmerig_audit_verify", "stigmerig_task_create"),
        ("verifier", "stigmerig_policy_check", "stigmerig_resources_read"),
        ("auditor", "stigmerig_audit_summary", "stigmerig_task_claim"),
        ("auditor", "stigmerig_nist_report", "stigmerig_task_approve"),
        ("auditor", "stigmerig_telemetry_metrics", "stigmerig_task_create"),
        ("auditor", "stigmerig_telemetry_bundle", "stigmerig_resources_read"),
        ("admin", "stigmerig_task_create", None),
        ("admin", "stigmerig_resources_read", None),
        ("admin", "stigmerig_task_done", None),
        ("admin", "stigmerig_audit_log", None),
    ],
)
def test_canonical_five_role_presets_enforce_boundaries(
    tmp_path: Path,
    role: str,
    allowed_tool: str,
    denied_tool: str | None,
) -> None:
    presets = build_canonical_role_presets()
    root = tmp_path / f"repo_{role}"
    _write_rig_json(root, {"mcp": {"roles": {k: sorted(v) for k, v in presets.items()}}})
    cfg = load_guard_config(root)

    assert evaluate_tool_access(cfg, allowed_tool, role=role) == (True, "allowed")
    assert evaluate_tool_access(cfg, "stigmerig_resources_list", role=role) == (True, "allowed")
    if denied_tool is not None:
        ok, reason = evaluate_tool_access(cfg, denied_tool, role=role)
        assert ok is False
        assert reason == "role_not_permitted"


def test_live_repo_rig_json_roles_match_auditor_and_readonly() -> None:
    """Live .stigmerig/rig.json preserves auditor (10 tools) and readonly (5 tools)."""
    repo_root = Path(__file__).resolve().parents[1]
    if not (repo_root / ".stigmerig" / "rig.json").is_file():
        pytest.skip(".stigmerig/rig.json not present in clean-room checkout")
    cfg = load_guard_config(repo_root)
    assert len(cfg.role_tool_allowlists["readonly"]) == 5
    assert len(cfg.role_tool_allowlists["builder"]) == 8
    assert len(cfg.role_tool_allowlists["verifier"]) == 6
    assert len(cfg.role_tool_allowlists["auditor"]) == 10
    assert evaluate_tool_access(cfg, "stigmerig_resources_list", role="auditor") == (True, "allowed")
    assert evaluate_tool_access(cfg, "stigmerig_resources_read", role="auditor")[0] is False


def test_resources_list_and_read_rbac_with_roles_configured(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    presets = build_canonical_role_presets()
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"roles": {k: sorted(v) for k, v in presets.items()}}})
    cfg = load_guard_config(root)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "builder")
    r_list = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list"}), cfg, session_id="s1",
    )
    assert r_list is not None and "result" in r_list
    r_read_deny = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "ui://stigmerig/companion.html"}}),
        cfg, session_id="s1",
    )
    assert r_read_deny is not None and r_read_deny["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "admin")
    r_read_ok = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "ui://stigmerig/companion.html"}}),
        cfg, session_id="s1",
    )
    assert r_read_ok is not None and "result" in r_read_ok


def test_denied_resources_list_overrides_autogrant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    presets = build_canonical_role_presets()
    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "roles": {k: sorted(v) for k, v in presets.items()},
                "denied_tools": ["stigmerig_resources_list"],
            }
        },
    )
    cfg = load_guard_config(root)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "admin")
    resp = handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}), cfg, session_id="s9",
    )
    assert resp is not None and resp["error"]["code"] == -32001


def test_doctor_emits_warn_when_mcp_roles_unset_and_clears_when_set(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    (rig_dir / "rig.json").write_text("{}", encoding="utf-8")
    warn_rep = run_rig_doctor(rig_dir)
    assert "MCP_ROLES_UNSET_READONLY" in {i["code"] for i in warn_rep["policy_and_hygiene"]["issues"]}

    presets = build_canonical_role_presets()
    (rig_dir / "rig.json").write_text(
        json.dumps({"mcp": {"roles": {"readonly": sorted(presets["readonly"])}}}),
        encoding="utf-8",
    )
    ok_rep = run_rig_doctor(rig_dir)
    assert "MCP_ROLES_UNSET_READONLY" not in {i["code"] for i in ok_rep["policy_and_hygiene"]["issues"]}


def test_actor_spoofing_and_unset_actor_sod_via_jsonrpc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    presets = build_canonical_role_presets()
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    (rig_dir / "rig.json").write_text(
        json.dumps({"mcp": {"roles": {k: sorted(v) for k, v in presets.items()}}}),
        encoding="utf-8",
    )
    cfg = load_guard_config(repo)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "admin")
    monkeypatch.setenv("STIGMERIG_MCP_ACTOR", "builder/alice")
    spoof = _rpc_tool_call(
        cfg, "stigmerig_task_create", {"id": "TSK-SP-1", "title": "Spoof", "author": "builder/mallory"}, req_id=50,
    )
    assert spoof["error"]["code"] == -32001
    assert "actor_mismatch" in spoof["error"]["message"] or "STIGMERIG_MCP_ACTOR" in spoof["error"]["message"]

    legit = _rpc_tool_call(
        cfg, "stigmerig_task_create", {"id": "TSK-SP-1", "title": "Legit", "author": "builder/alice"}, req_id=51,
    )
    assert "error" not in legit and legit["result"]["isError"] is False

    monkeypatch.delenv("STIGMERIG_MCP_ACTOR", raising=False)
    create_syn = _rpc_tool_call(cfg, "stigmerig_task_create", {"id": "TSK-SP-2", "title": "Syn"}, req_id=52)
    assert "error" not in create_syn
    task2 = rig.get_task("TSK-SP-2")
    assert task2 is not None and task2["author"] == "mcp:admin:mcp-rbac-test"
    self_app = _rpc_tool_call(
        cfg, "stigmerig_task_approve", {"id": "TSK-SP-2", "verifier": "mcp:admin:mcp-rbac-test"}, req_id=53,
    )
    assert self_app["error"]["code"] == -32001


def test_audit_rbac_defaults_true_and_can_opt_out(tmp_path: Path) -> None:
    root_default = tmp_path / "r_default"
    _write_rig_json(root_default, {})
    assert load_guard_config(root_default).audit_rbac is True

    root_off = tmp_path / "r_off"
    _write_rig_json(root_off, {"mcp": {"audit_rbac": False}})
    assert load_guard_config(root_off).audit_rbac is False


def test_allow_rigs_rejects_symlinked_rig_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig import safe_io

    root = tmp_path / "repo"
    sub = root / "sub_rig"
    sub.mkdir(parents=True)
    (root / ".stigmerig").mkdir(parents=True)
    (sub / "rig.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(safe_io, "is_reparse_or_junction", lambda p: Path(p) == sub / "rig.json")
    with pytest.raises(AirgapViolation):
        load_guard_config(root, allow_rigs=("sub_rig",))
