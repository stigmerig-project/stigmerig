"""Hermetic unit tests for Cycle 22 Track B read-only MCP compliance tools."""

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

COMPLIANCE_TOOLS: tuple[str, ...] = (
    "stigmerig_nist_report",
    "stigmerig_telemetry_budget",
)
AU10_CONTROL = "CAISI Tenet 10 / SP 800-53 AU-10"
SIX_MET_CONTROLS: tuple[str, ...] = (
    "SP 800-218A PS.3.2 / AI 600-1 MAP-2.2",
    "SP 800-218A PW.4 / AI 600-1 MEASURE-2.7",
    "CAISI Tenets 1, 2, 7, 8",
    "CAISI Tenets 5, 6",
    "CAISI Tenet 9 / AI 600-1 MANAGE-2.4",
    "CAISI Tenet 10 / SP 800-53 AU-9",
)


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None, *, with_traps: bool = True) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    if with_traps:
        (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    return rig_dir


def _init_enterprise_rig(root: Path) -> Path:
    rig_cfg = {
        "enforce_code_health": True,
        "high_friction_tags": ["security", "auth"],
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "traps": {"registry_path": "traps.json"},
        "mcp": {"roles": {"reader": list(COMPLIANCE_TOOLS)}, "denied_tools": []},
    }
    rig_dir = _init_rig(root, rig_cfg, with_traps=True)
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.create_task("TSK-ENT-1", "Enterprise audited task")
    assert rig.claim_task("TSK-ENT-1", agent="worker-1") is True
    ok, msg = rig.complete_task("TSK-ENT-1", agent="worker-1", verifier="verifier-1")
    assert ok, msg
    rig.record_task_usage(
        "TSK-ENT-1",
        "approve",
        {"model": "stub-model", "tokens_in": 120, "tokens_out": 45, "cost_usd": 0.002, "duration_ms": 150, "agent": "verifier-1"},
    )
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
        session_id="mcp-compliance-test",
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
    """Catalog (36), tools/list (36), _INPROCESS_TOOLS (28), and compliance schemas match contract."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    assert len(list_tool_definitions()) == 36
    assert len(_INPROCESS_TOOLS) == 28

    expected_json_flag = {"stigmerig_nist_report": False, "stigmerig_telemetry_budget": True}
    for name, want_json in expected_json_flag.items():
        assert name in caps
        assert name in _INPROCESS_TOOLS
        spec = _build_tool_spec(caps[name])
        assert spec.json_flag is want_json
        assert spec.path_fields == frozenset()
        assert spec.list_path_fields == frozenset()
        assert spec.input_schema.get("additionalProperties") is False
        assert "rig_dir" in spec.input_schema["properties"]


def test_nist_report_uninitialized_rig_readonly(tmp_path: Path) -> None:
    """stigmerig_nist_report returns valid unconfigured JSON without creating files or DBs."""
    root = tmp_path / "uninit"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg = load_guard_config(root)

    _, data = _parse_inproc_json(_rpc(cfg, "stigmerig_nist_report", {}, req_id=1), expect_error=False)
    assert data["report_type"] == "stigmerig.nist.compliance.v1"
    assert "assertions" not in data
    assert data["summary"] == {"met": 0, "partial": 0, "unconfigured": 7, "total": 7}
    assert all(row["status"] == "unconfigured" for row in data["controls"])
    assert list(rig_dir.iterdir()) == []


def test_nist_report_enterprise_require_control_and_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Default call omits assertions; single str and duplicate list require_control pass."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    root = tmp_path / "ent_pass"
    _init_enterprise_rig(root)
    cfg = load_guard_config(root)

    _, default_data = _parse_inproc_json(_rpc(cfg, "stigmerig_nist_report", {}, req_id=2), expect_error=False)
    assert "assertions" not in default_data
    assert default_data["summary"] == {"met": 6, "partial": 1, "unconfigured": 0, "total": 7}

    _, single_data = _parse_inproc_json(
        _rpc(cfg, "stigmerig_nist_report", {"require_control": SIX_MET_CONTROLS[3]}, req_id=3),
        expect_error=False,
    )
    assert single_data["assertions"] == {
        "required": [SIX_MET_CONTROLS[3]],
        "missing": [],
        "unmet": [],
        "ok": True,
    }

    dup_list = [SIX_MET_CONTROLS[3], SIX_MET_CONTROLS[2], SIX_MET_CONTROLS[3]]
    _, dup_data = _parse_inproc_json(
        _rpc(cfg, "stigmerig_nist_report", {"require_control": dup_list}, req_id=4),
        expect_error=False,
    )
    assert dup_data["assertions"] == {
        "required": [SIX_MET_CONTROLS[3], SIX_MET_CONTROLS[2]],
        "missing": [],
        "unmet": [],
        "ok": True,
    }


def test_nist_report_unmet_unknown_strict_and_invalid_require_control(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unmet AU-10, unknown ID, strict on enterprise rig, and whitespace/empty require_control fail closed."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    root = tmp_path / "ent_fail"
    _init_enterprise_rig(root)
    cfg = load_guard_config(root)

    raw_au10, au10_data = _parse_inproc_json(
        _rpc(cfg, "stigmerig_nist_report", {"require_control": AU10_CONTROL}, req_id=10),
        expect_error=True,
    )
    assert raw_au10.startswith("Exit code 1\n")
    assert au10_data["assertions"] == {"required": [AU10_CONTROL], "missing": [], "unmet": [AU10_CONTROL], "ok": False}

    raw_unk, unk_data = _parse_inproc_json(
        _rpc(cfg, "stigmerig_nist_report", {"require_control": "UNKNOWN-CTRL-99"}, req_id=11),
        expect_error=True,
    )
    assert raw_unk.startswith("Exit code 1\n")
    assert unk_data["assertions"] == {"required": ["UNKNOWN-CTRL-99"], "missing": ["UNKNOWN-CTRL-99"], "unmet": [], "ok": False}

    raw_strict, strict_data = _parse_inproc_json(
        _rpc(cfg, "stigmerig_nist_report", {"strict": True}, req_id=12),
        expect_error=True,
    )
    assert raw_strict.startswith("Exit code 1\n")
    assert "assertions" not in strict_data
    assert strict_data["summary"]["partial"] == 1

    for idx, ws_val in enumerate(("   ", ["   "], ["CAISI Tenets 5, 6", "  "]), start=13):
        ws_resp = _rpc(cfg, "stigmerig_nist_report", {"require_control": ws_val}, req_id=idx)
        assert ws_resp["result"]["isError"] is True

    for idx, empty_val in enumerate(("", [""]), start=16):
        empty_resp = _rpc(cfg, "stigmerig_nist_report", {"require_control": empty_val}, req_id=idx)
        assert empty_resp["error"]["code"] == -32602 if "error" in empty_resp else empty_resp["result"]["isError"] is True


def test_nist_report_markdown_and_invalid_format(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """format='markdown' renders NIST report heading; invalid format='xml' returns isError=True."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    root = tmp_path / "md"
    _init_enterprise_rig(root)
    cfg = load_guard_config(root)

    md_resp = _rpc(cfg, "stigmerig_nist_report", {"format": "markdown"}, req_id=20)
    assert "error" not in md_resp
    assert md_resp["result"]["isError"] is False
    md_text = md_resp["result"]["content"][0]["text"]
    assert md_text.startswith("# NIST AI & CAISI Compliance Report")
    assert "| Control ID | Artifact | Status | Evidence | Remediation |" in md_text

    xml_resp = _rpc(cfg, "stigmerig_nist_report", {"format": "xml"}, req_id=21)
    assert "error" not in xml_resp
    assert xml_resp["result"]["isError"] is True
    assert "format must be 'json' or 'markdown'" in xml_resp["result"]["content"][0]["text"]


def test_telemetry_budget_uninitialized_and_invalid_budgets(tmp_path: Path) -> None:
    """stigmerig_telemetry_budget fails cleanly on uninitialized rig and invalid budgets config."""
    uninit_root = tmp_path / "tb_uninit"
    (uninit_root / ".stigmerig").mkdir(parents=True)
    uninit_resp = _rpc(load_guard_config(uninit_root), "stigmerig_telemetry_budget", {}, req_id=30)
    assert "error" not in uninit_resp
    assert uninit_resp["result"]["isError"] is True
    assert "Uninitialized StigmeRig directory" in uninit_resp["result"]["content"][0]["text"]

    bad_root = tmp_path / "tb_bad_budgets"
    _init_rig(bad_root, {"budgets": "not-an-object"})
    bad_resp = _rpc(load_guard_config(bad_root), "stigmerig_telemetry_budget", {}, req_id=31)
    assert "error" not in bad_resp
    assert bad_resp["result"]["isError"] is True


def test_telemetry_budget_unconfigured_and_ok(tmp_path: Path) -> None:
    """unconfigured and ok budgets return isError=False; lax calls omit strict key."""
    unconf_root = tmp_path / "tb_unconf"
    _init_rig(unconf_root, {"enforce_code_health": True})
    unconf_cfg = load_guard_config(unconf_root)

    _, unconf_lax = _parse_inproc_json(_rpc(unconf_cfg, "stigmerig_telemetry_budget", {}, req_id=32), expect_error=False)
    assert unconf_lax["status"] == "unconfigured"
    assert "strict" not in unconf_lax

    _, unconf_strict = _parse_inproc_json(
        _rpc(unconf_cfg, "stigmerig_telemetry_budget", {"strict": True}, req_id=33),
        expect_error=False,
    )
    assert unconf_strict["status"] == "unconfigured"
    assert unconf_strict["strict"] is True

    ok_root = tmp_path / "tb_ok"
    ok_rig = _init_rig(ok_root, {"budgets": {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80}})
    db = StigmeRigDB(rig_dir=ok_rig)
    db.create_task("TSK-OK-1", "Budget ok task")
    db.record_task_usage("TSK-OK-1", "claim", {"tokens_in": 150, "tokens_out": 50, "cost_usd": 1.0})
    ok_cfg = load_guard_config(ok_root)

    _, ok_lax = _parse_inproc_json(_rpc(ok_cfg, "stigmerig_telemetry_budget", {"strict": False}, req_id=34), expect_error=False)
    assert ok_lax["status"] == "ok"
    assert "strict" not in ok_lax


def test_telemetry_budget_downgrade_and_halt(tmp_path: Path) -> None:
    """downgrade toggles isError under strict=True (exit 1); halt returns Exit code 2 in both modes."""
    root = tmp_path / "tb_levels"
    rig_dir = _init_rig(root, {"budgets": {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80}})
    db = StigmeRigDB(rig_dir=rig_dir)
    db.create_task("TSK-BUD-1", "Budget warn task")
    db.record_task_usage("TSK-BUD-1", "claim", {"tokens_in": 850, "tokens_out": 0, "cost_usd": 1.0})
    cfg = load_guard_config(root)

    _, dg_lax = _parse_inproc_json(_rpc(cfg, "stigmerig_telemetry_budget", {"strict": False}, req_id=40), expect_error=False)
    assert dg_lax["status"] == "downgrade"
    assert "strict" not in dg_lax

    raw_dg_strict, dg_strict = _parse_inproc_json(
        _rpc(cfg, "stigmerig_telemetry_budget", {"strict": True}, req_id=41),
        expect_error=True,
    )
    assert raw_dg_strict.startswith("Exit code 1\n")
    assert dg_strict["status"] == "downgrade"
    assert dg_strict["strict"] is True

    db.create_task("TSK-BUD-2", "Budget halt task")
    db.record_task_usage("TSK-BUD-2", "claim", {"tokens_in": 200, "tokens_out": 0, "cost_usd": 1.0})

    for idx, strict_flag in enumerate((False, True), start=42):
        raw_halt, halt_data = _parse_inproc_json(
            _rpc(cfg, "stigmerig_telemetry_budget", {"strict": strict_flag}, req_id=idx),
            expect_error=True,
        )
        assert raw_halt.startswith("Exit code 2\n")
        assert halt_data["status"] == "halt"
        assert ("strict" in halt_data) is strict_flag


def test_airgap_restricted_and_sentinel_subrig_rejected(tmp_path: Path) -> None:
    """Restricted/.stigmerig and sentinel-protected sub-rigs reject both compliance tools with -32001."""
    root = tmp_path / "airgap"
    _init_rig(root)
    (root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")

    vault_rig = root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    cfg = load_guard_config(root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")

    req_id = 50
    for target_rig in ("Restricted/.stigmerig", "vault/.stigmerig"):
        for tool_name in COMPLIANCE_TOOLS:
            req_id += 1
            resp = _rpc(cfg, tool_name, {"rig_dir": target_rig}, req_id=req_id)
            assert resp["error"]["code"] == -32001


def test_rbac_roles_denied_tools_and_audit_stats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """mcp.roles, denied_tools, and audit_rbac=True enforce policy and suppress stats under sentinel."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")

    allow_root = tmp_path / "rbac_allow"
    allow_rig = _init_rig(
        allow_root,
        {"mcp": {"audit_rbac": True, "roles": {"reader": list(COMPLIANCE_TOOLS)}}},
    )
    allow_cfg = load_guard_config(allow_root)
    assert _rpc(allow_cfg, "stigmerig_nist_report", {}, req_id=60)["result"]["isError"] is False
    assert _rpc(allow_cfg, "stigmerig_telemetry_budget", {}, req_id=61)["result"]["isError"] is False
    assert _rpc(allow_cfg, "stigmerig_task_create", {"id": "TSK-1", "title": "Blocked"}, req_id=62)["error"]["code"] == -32001
    allow_stats = json.loads((allow_rig / "mcp_rbac_stats.json").read_text(encoding="utf-8"))
    assert allow_stats["allow"] == 2 and allow_stats["deny"] == 1
    assert allow_stats["by_role"]["reader"] == {"allow": 2, "deny": 1}
    assert allow_stats["by_reason"] == {"allowed": 2, "role_not_permitted": 1}

    deny_root = tmp_path / "rbac_deny"
    deny_rig = _init_rig(
        deny_root,
        {"mcp": {"audit_rbac": True, "denied_tools": ["stigmerig_telemetry_budget"], "roles": {"reader": list(COMPLIANCE_TOOLS)}}},
    )
    deny_cfg = load_guard_config(deny_root)
    assert _rpc(deny_cfg, "stigmerig_nist_report", {}, req_id=63)["result"]["isError"] is False
    assert _rpc(deny_cfg, "stigmerig_telemetry_budget", {}, req_id=64)["error"]["code"] == -32001
    deny_stats = json.loads((deny_rig / "mcp_rbac_stats.json").read_text(encoding="utf-8"))
    assert deny_stats["by_reason"] == {"allowed": 1, "denied_tool": 1}

    sent_root = tmp_path / "rbac_sentinel"
    sent_rig = _init_rig(sent_root, {"mcp": {"audit_rbac": True, "roles": {"reader": list(COMPLIANCE_TOOLS)}}})
    (sent_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    sent_cfg = load_guard_config(sent_root)
    for idx, tool_name in enumerate(COMPLIANCE_TOOLS, start=65):
        assert _rpc(sent_cfg, tool_name, {}, req_id=idx)["error"]["code"] == -32001
    assert not (sent_rig / "mcp_rbac_stats.json").exists()


def test_policy_check_accepts_compliance_tools_in_allowed_tools(tmp_path: Path) -> None:
    """policy check accepts both compliance tools in mcp.allowed_tools with zero unknown_mcp_tool warnings."""
    root = tmp_path / "allowlist"
    rig_dir = _init_rig(root, {"mcp": {"allowed_tools": [*COMPLIANCE_TOOLS, "stigmerig_policy_check"]}})

    direct = validate_rig_policy(rig_dir)
    assert direct["exit_code"] == 0
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])

    _, mcp_data = _parse_inproc_json(
        _rpc(load_guard_config(root), "stigmerig_policy_check", {}, req_id=70),
        expect_error=False,
    )
    assert mcp_data["exit_code"] == 0
    assert mcp_data["status"] == "PASS"
    assert mcp_data["issues"] == []


def test_zero_stdout_and_explicit_runner_honored(tmp_path: Path) -> None:
    """In-process compliance calls emit zero sys.stdout bytes and honor explicit runner= callbacks."""
    root = tmp_path / "stdout_runner"
    _init_rig(root, {"enforce_code_health": True}, with_traps=True)
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        for idx, name in enumerate(COMPLIANCE_TOOLS, start=80):
            resp = _rpc(cfg, name, {}, req_id=idx)
            assert resp["result"]["isError"] is False
    assert buf.getvalue() == ""

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    for idx, name in enumerate(COMPLIANCE_TOOLS, start=90):
        resp = _rpc(cfg, name, {}, req_id=idx, runner=_mock_runner)
        _, parsed = _parse_inproc_json(resp, expect_error=False)
        assert parsed["mocked"] is True

    assert [argv[5:] for argv, _ in recorded] == [
        ["audit", "report"],
        ["telemetry", "budget", "--json"],
    ]
    assert "--json" not in recorded[0][0]
    assert all(kw["cwd"] == str(root.resolve()) and kw["shell"] is False for _, kw in recorded)
