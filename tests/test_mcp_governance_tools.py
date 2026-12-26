"""Hermetic unit tests for Cycle 21 Track B read-only MCP governance tools."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import _INPROCESS_TOOLS, handle_jsonrpc_message  # noqa: E402
from stigmerig.mcp_tools import _build_tool_spec, list_tool_definitions  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

GOV_TOOLS: tuple[str, ...] = (
    "stigmerig_doctor",
    "stigmerig_policy_check",
    "stigmerig_audit_summary",
)


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None, *, with_traps: bool = True) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    if with_traps:
        (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    return rig_dir


def _rpc(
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
        "params": {"name": tool_name, "arguments": arguments if arguments is not None else {}},
    }
    import dataclasses as _dc
    from stigmerig.capabilities import build_canonical_role_presets as _bcrp
    if not config.role_tool_allowlists and config.allowed_tools is None:
        config = _dc.replace(config, allowed_tools=_bcrp()['admin'], audit_rbac=False)
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-gov-test",
        runner=runner,
    )
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def _parse_inproc_json(resp: dict[str, Any], *, expect_error: bool) -> tuple[str, dict[str, Any]]:
    assert "error" not in resp
    result = resp["result"]
    assert result["isError"] is expect_error
    raw_text = result["content"][0]["text"]
    body = raw_text.split("\n", 1)[1] if expect_error and raw_text.startswith("Exit code ") else raw_text
    return raw_text, json.loads(body)


def test_catalog_and_inprocess_parity() -> None:
    """All 3 governance tools match CORE_CAPABILITIES (36), _INPROCESS_TOOLS (28), and schema invariants."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    assert len(list_tool_definitions()) == 36
    assert len(_INPROCESS_TOOLS) == 28

    for name in GOV_TOOLS:
        assert name in caps
        assert name in _INPROCESS_TOOLS
        spec = _build_tool_spec(caps[name])
        assert spec.json_flag is True
        assert spec.path_fields == frozenset()
        assert spec.list_path_fields == frozenset()
        assert spec.input_schema.get("additionalProperties") is False
        assert "rig_dir" in spec.input_schema["properties"]


def test_doctor_inprocess_healthy_and_warn_strict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """stigmerig_doctor returns healthy JSON on clean rig and toggles isError under strict mode."""
    healthy_root = tmp_path / "healthy"
    _init_rig(healthy_root, {"enforce_code_health": True, "mcp": {"roles": {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}}}, with_traps=True)
    healthy_cfg = load_guard_config(healthy_root)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")

    _, healthy_data = _parse_inproc_json(_rpc(healthy_cfg, "stigmerig_doctor", {}, req_id=1), expect_error=False)
    assert healthy_data["status"] == "healthy"
    assert healthy_data["verdict"]["issue_count"] == 0
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)

    warn_root = tmp_path / "warn"
    _init_rig(warn_root, {"budgets": {}}, with_traps=True)
    warn_cfg = load_guard_config(warn_root)

    _, warn_lax = _parse_inproc_json(_rpc(warn_cfg, "stigmerig_doctor", {"strict": False}, req_id=2), expect_error=False)
    assert warn_lax["status"] == "warn"

    raw_strict, warn_strict = _parse_inproc_json(
        _rpc(warn_cfg, "stigmerig_doctor", {"strict": True}, req_id=3),
        expect_error=True,
    )
    assert warn_strict["status"] == "warn"
    assert "warn" in raw_strict


def test_doctor_inprocess_uninitialized_and_check_skills(tmp_path: Path) -> None:
    """stigmerig_doctor handles missing DBs cleanly and omits raw results when check_skills=True."""
    uninit_root = tmp_path / "uninit"
    (uninit_root / ".stigmerig").mkdir(parents=True)
    uninit_cfg = load_guard_config(uninit_root)

    _, uninit_data = _parse_inproc_json(_rpc(uninit_cfg, "stigmerig_doctor", {}, req_id=4), expect_error=True)
    assert uninit_data["status"] == "critical"
    codes = {iss["code"] for iss in uninit_data["state_and_audit"]["issues"]}
    assert {"missing_queue_db", "missing_audit_db"} <= codes

    skills_root = tmp_path / "skills"
    _init_rig(skills_root, {"enforce_code_health": True}, with_traps=True)
    skills_cfg = load_guard_config(skills_root)

    _, skills_data = _parse_inproc_json(
        _rpc(skills_cfg, "stigmerig_doctor", {"check_skills": True}, req_id=5),
        expect_error=False,
    )
    skills_obj = skills_data["policy_and_hygiene"]["skills"]
    assert isinstance(skills_obj, dict)
    assert "results" not in skills_obj


def test_policy_check_inprocess_valid_warn_and_strict(tmp_path: Path) -> None:
    """stigmerig_policy_check validates rig.json and respects strict mode on warnings."""
    ok_root = tmp_path / "ok"
    _init_rig(ok_root, {"enforce_code_health": True})
    _, ok_data = _parse_inproc_json(
        _rpc(load_guard_config(ok_root), "stigmerig_policy_check", {}, req_id=10),
        expect_error=False,
    )
    assert ok_data["exit_code"] == 0
    assert ok_data["status"] == "PASS"

    warn_root = tmp_path / "warn"
    _init_rig(warn_root, {"budgets": {}})
    warn_cfg = load_guard_config(warn_root)

    _, lax_data = _parse_inproc_json(_rpc(warn_cfg, "stigmerig_policy_check", {"strict": False}, req_id=11), expect_error=False)
    assert lax_data["exit_code"] == 0
    assert lax_data["status"] == "WARN"

    _, strict_data = _parse_inproc_json(_rpc(warn_cfg, "stigmerig_policy_check", {"strict": True}, req_id=12), expect_error=True)
    assert strict_data["exit_code"] == 1
    assert strict_data["status"] == "WARN"


def test_policy_check_inprocess_missing_malformed_and_secret_redaction(tmp_path: Path) -> None:
    """stigmerig_policy_check returns exit_code=2 on missing/malformed files and redacts secret keys."""
    missing_root = tmp_path / "missing"
    (missing_root / ".stigmerig").mkdir(parents=True)
    _, miss_data = _parse_inproc_json(
        _rpc(load_guard_config(missing_root), "stigmerig_policy_check", {}, req_id=13),
        expect_error=True,
    )
    assert miss_data["exit_code"] == 2

    bad_root = tmp_path / "malformed"
    (bad_root / ".stigmerig").mkdir(parents=True)
    bad_cfg = load_guard_config(bad_root)
    (bad_root / ".stigmerig" / "rig.json").write_text("{not-valid-json", encoding="utf-8")
    _, bad_data = _parse_inproc_json(
        _rpc(bad_cfg, "stigmerig_policy_check", {}, req_id=14),
        expect_error=True,
    )
    assert bad_data["exit_code"] == 2

    secret_key = "ghp_" + "A1B2C3D4E5F6G7H8I9J0"
    secret_val = "sk-live-" + "998877665544332211"
    sec_root = tmp_path / "secret_key"
    _init_rig(sec_root, {secret_key: secret_val, "enforce_code_health": True})
    raw_sec, sec_data = _parse_inproc_json(
        _rpc(load_guard_config(sec_root), "stigmerig_policy_check", {}, req_id=15),
        expect_error=True,
    )
    assert sec_data["exit_code"] == 1
    assert "<redacted_key>" in raw_sec
    assert secret_key not in raw_sec
    assert secret_val not in raw_sec


def test_audit_summary_inprocess_redaction_and_min_entries(tmp_path: Path) -> None:
    """stigmerig_audit_summary omits raw payloads and enforces min_entries thresholds."""
    root = tmp_path / "audit_ok"
    rig_dir = _init_rig(root, {"enforce_code_health": True})
    rig = StigmeRigDB(rig_dir=rig_dir)
    secret = "sk-proj-" + "SyntheticSecretPayload12345"
    rig.log_audit(task_id="TSK-1", action="verify", agent="tester", verification_status="pass", payload=secret)
    rig.log_audit(task_id="TSK-2", action="verify", agent="tester", verification_status="pass", payload="clean")

    cfg = load_guard_config(root)
    raw_ok, ok_data = _parse_inproc_json(_rpc(cfg, "stigmerig_audit_summary", {}, req_id=20), expect_error=False)
    assert ok_data["ok"] is True
    assert ok_data["entries"] == 2
    assert secret not in raw_ok

    _, floor_ok = _parse_inproc_json(_rpc(cfg, "stigmerig_audit_summary", {"min_entries": 2}, req_id=21), expect_error=False)
    assert floor_ok["min_entries_ok"] is True

    _, floor_fail = _parse_inproc_json(_rpc(cfg, "stigmerig_audit_summary", {"min_entries": 5}, req_id=22), expect_error=True)
    assert floor_fail["min_entries_ok"] is False


def test_audit_summary_inprocess_invalid_min_entries_and_uninit(tmp_path: Path) -> None:
    """stigmerig_audit_summary rejects bool/negative min_entries and fails cleanly when uninitialized."""
    root = tmp_path / "audit_bad"
    _init_rig(root, {"enforce_code_health": True})
    cfg = load_guard_config(root)

    for idx, bad_val in enumerate((True, -1), start=30):
        resp = _rpc(cfg, "stigmerig_audit_summary", {"min_entries": bad_val}, req_id=idx)
        if "error" in resp:
            assert resp["error"]["code"] == -32602
        else:
            assert resp["result"]["isError"] is True

    uninit_root = tmp_path / "audit_uninit"
    (uninit_root / ".stigmerig").mkdir(parents=True)
    uninit_resp = _rpc(load_guard_config(uninit_root), "stigmerig_audit_summary", {}, req_id=32)
    assert "error" not in uninit_resp
    assert uninit_resp["result"]["isError"] is True
    assert "Uninitialized StigmeRig directory" in uninit_resp["result"]["content"][0]["text"]


def test_airgap_restricted_and_sentinel_subrig_rejected(tmp_path: Path) -> None:
    """Restricted/.stigmerig and sentinel-protected sub-rigs reject all 3 governance tools with -32001."""
    root = tmp_path / "airgap"
    _init_rig(root)
    restricted_rig = root / "Restricted" / ".stigmerig"
    restricted_rig.mkdir(parents=True)
    (root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")

    vault_rig = root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    cfg = load_guard_config(root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")

    req_id = 40
    for target_rig in ("Restricted/.stigmerig", "vault/.stigmerig"):
        for tool_name in GOV_TOOLS:
            req_id += 1
            resp = _rpc(cfg, tool_name, {"rig_dir": target_rig}, req_id=req_id)
            assert "error" in resp
            assert resp["error"]["code"] == -32001


def test_rbac_roles_denied_tools_and_audit_stats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """mcp.roles, denied_tools, and audit_rbac=True enforce policy and suppress stats under sentinel."""
    root = tmp_path / "rbac"
    rig_dir = _init_rig(
        root,
        {
            "mcp": {
                "audit_rbac": True,
                "denied_tools": ["stigmerig_audit_summary"],
                "roles": {"reader": list(GOV_TOOLS)},
            }
        },
    )
    cfg = load_guard_config(root)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")

    assert _rpc(cfg, "stigmerig_doctor", {}, req_id=50)["result"]["isError"] is False
    assert _rpc(cfg, "stigmerig_policy_check", {}, req_id=51)["result"]["isError"] is False
    assert _rpc(cfg, "stigmerig_audit_summary", {}, req_id=52)["error"]["code"] == -32001
    assert _rpc(cfg, "stigmerig_task_create", {"id": "TSK-1", "title": "No"}, req_id=53)["error"]["code"] == -32001

    stats = json.loads((rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8"))
    assert stats["allow"] == 2
    assert stats["deny"] == 2
    assert stats["by_role"]["reader"] == {"allow": 2, "deny": 2}
    assert stats["by_reason"] == {"allowed": 2, "denied_tool": 1, "role_not_permitted": 1}

    sent_root = tmp_path / "rbac_sentinel"
    sent_rig = _init_rig(sent_root, {"mcp": {"audit_rbac": True, "roles": {"reader": list(GOV_TOOLS)}}})
    sent_cfg = load_guard_config(sent_root)
    (sent_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    assert _rpc(sent_cfg, "stigmerig_doctor", {}, req_id=54)["error"]["code"] == -32001
    assert not (sent_rig / "mcp_rbac_stats.json").exists()


def test_policy_check_accepts_new_governance_tools_in_allowed_tools(tmp_path: Path) -> None:
    """policy check accepts all 3 governance tool names in mcp.allowed_tools without unknown_mcp_tool."""
    root = tmp_path / "allowlist"
    rig_dir = _init_rig(root, {"mcp": {"allowed_tools": list(GOV_TOOLS)}})

    direct = validate_rig_policy(rig_dir)
    assert direct["exit_code"] == 0
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])

    _, mcp_data = _parse_inproc_json(
        _rpc(load_guard_config(root), "stigmerig_policy_check", {}, req_id=60),
        expect_error=False,
    )
    assert mcp_data["exit_code"] == 0
    assert mcp_data["status"] == "PASS"
    assert mcp_data["issues"] == []


def test_zero_stdout_and_explicit_runner_honored(tmp_path: Path) -> None:
    """In-process governance calls emit zero sys.stdout bytes and honor explicit runner= callbacks."""
    root = tmp_path / "stdout_runner"
    _init_rig(root, {"enforce_code_health": True}, with_traps=True)
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        for idx, name in enumerate(GOV_TOOLS, start=70):
            resp = _rpc(cfg, name, {}, req_id=idx)
            assert resp["result"]["isError"] is False
    assert buf.getvalue() == ""

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    for idx, name in enumerate(GOV_TOOLS, start=80):
        resp = _rpc(cfg, name, {}, req_id=idx, runner=_mock_runner)
        _, parsed = _parse_inproc_json(resp, expect_error=False)
        assert parsed["mocked"] is True

    assert [argv[5 : argv.index("--json")] for argv, _ in recorded] == [
        ["doctor"],
        ["policy", "check"],
        ["audit", "summary"],
    ]
    assert all(kw["cwd"] == str(root.resolve()) and kw["shell"] is False for _, kw in recorded)
