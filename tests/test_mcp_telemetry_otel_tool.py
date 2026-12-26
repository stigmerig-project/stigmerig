"""Hermetic unit tests for MCP tool `stigmerig_telemetry_otel`."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import contextlib
import sqlite3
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
from stigmerig.mcp_tools import FORBIDDEN_FLAGS, _build_tool_spec, build_argv, list_tool_definitions  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_telemetry_otel"


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    return rig_dir


def _write_rbac_stats(rig_dir: Path, allow: int, deny: int, extra: dict[str, Any] | None = None) -> None:
    stats: dict[str, Any] = {
        "schema_version": 1,
        "allow": allow,
        "deny": deny,
        "by_tool": {"stigmerig_guide": {"allow": allow, "deny": 0}},
        "by_role": {"reader": {"allow": allow, "deny": deny}},
        "by_reason": {"allowed": allow, "role_not_permitted": deny},
        "updated_at": "2026-12-19T01:00:00Z",
    }
    if extra:
        stats.update(extra)
    (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")


def _rpc(
    config: GuardConfig,
    arguments: dict[str, Any] | None = None,
    *,
    req_id: int = 1,
    runner: Any = None,
    tool_name: str = TOOL_NAME,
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
        config = _dc.replace(config, allowed_tools=_bcrp()['admin'])
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-telemetry-otel-test",
        runner=runner,
    )
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def _parse_inproc_json(resp: dict[str, Any], *, expect_error: bool = False) -> tuple[str, dict[str, Any]]:
    assert "error" not in resp
    result = resp["result"]
    assert result["isError"] is expect_error
    raw_text = result["content"][0]["text"]
    body = raw_text.split("\n", 1)[1] if expect_error and raw_text.startswith("Exit code ") else raw_text
    return raw_text, json.loads(body)


def _spans_from_payload(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return payload["resourceSpans"][0]["scopeSpans"][0]["spans"]


def _span_attrs(spans: list[dict[str, Any]], name: str) -> dict[str, dict[str, Any]]:
    matches = [s for s in spans if s["name"] == name]
    assert len(matches) == 1
    return {item["key"]: item["value"] for item in matches[0]["attributes"]}


def test_catalog_and_schema_contract() -> None:
    """Catalog (36/36/28), subcommand, schema props, bool flags, and forbidden flags match contract."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS
    assert any(entry["name"] == TOOL_NAME for entry in defs)

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("telemetry", "otel")
    assert spec.json_flag is False
    assert spec.bool_flags == frozenset({"include_governance"})
    assert spec.path_fields == frozenset()
    assert spec.list_path_fields == frozenset()
    assert spec.input_schema.get("additionalProperties") is False

    props = spec.input_schema["properties"]
    assert set(props.keys()) == {"rig_dir", "include_governance"}
    assert "output" not in props
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)


def test_build_argv_and_type_validation(tmp_path: Path) -> None:
    """build_argv maps include_governance accurately; bad types or unknown keys return -32602."""
    resolved_rig = tmp_path / ".stigmerig"
    resolved_rig.mkdir(parents=True)
    prefix = ["/custom/py", "-m", "stigmerig", "--rig-dir", str(resolved_rig), "telemetry", "otel"]

    argv_default = build_argv(TOOL_NAME, {}, resolved_rig, python_executable="/custom/py")
    assert argv_default == prefix
    assert "--include-governance" not in argv_default
    assert "--json" not in argv_default

    assert build_argv(TOOL_NAME, {"include_governance": False}, resolved_rig, python_executable="/custom/py") == prefix

    argv_gov = build_argv(TOOL_NAME, {"include_governance": True}, resolved_rig, python_executable="/custom/py")
    assert argv_gov == [*prefix, "--include-governance"]
    assert "--json" not in argv_gov

    cfg = load_guard_config(tmp_path)
    bad_cases = (
        {"include_governance": "yes"},
        {"include_governance": 1},
        {"output": "spans.json"},
        {"unknown_key": True},
    )
    for req_id, bad_args in enumerate(bad_cases, start=1):
        assert _rpc(cfg, bad_args, req_id=req_id)["error"]["code"] == -32602
        with pytest.raises(ValueError):
            build_argv(TOOL_NAME, bad_args, resolved_rig)


def test_uninitialized_rig_parity(tmp_path: Path) -> None:
    """Empty .stigmerig/ returns isError=True mentioning uninitialized rig and writes zero DB files."""
    import dataclasses

    root = tmp_path / "uninit"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    # Disable audit_rbac here so _rpc does not create mcp_rbac_stats.json in the empty rig dir.
    cfg = dataclasses.replace(load_guard_config(root), audit_rbac=False)

    for req_id, args in ((1, {}), (2, {"include_governance": True})):
        resp = _rpc(cfg, args, req_id=req_id)
        assert "error" not in resp
        assert resp["result"]["isError"] is True
        assert "Uninitialized StigmeRig directory" in resp["result"]["content"][0]["text"]

    assert list(rig_dir.iterdir()) == []
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


def test_initialized_readonly_spans_default_and_governance(tmp_path: Path) -> None:
    """Default omits governance spans; include_governance=True emits mcp_rbac and audit_chain status."""
    root = tmp_path / "otel_spans"
    rig_dir = _init_rig(root, {"mcp": {"audit_rbac": True}})
    _write_rbac_stats(rig_dir, allow=3, deny=1)
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.create_task("TSK-OTEL-1", "OTel export task")
    rig.record_task_usage("TSK-OTEL-1", "claim", {"tokens_in": 10, "tokens_out": 5})
    rig.log_audit("TSK-OTEL-1", "verify", "verifier-1", "ok", "clean")
    cfg = load_guard_config(root)

    _, default_data = _parse_inproc_json(_rpc(cfg, {}, req_id=10))
    default_names = [s["name"] for s in _spans_from_payload(default_data)]
    assert "stigmerig.claim" in default_names
    assert "stigmerig.mcp_rbac" not in default_names
    assert "stigmerig.audit_chain" not in default_names

    _, gov_valid = _parse_inproc_json(_rpc(cfg, {"include_governance": True}, req_id=11))
    valid_spans = _spans_from_payload(gov_valid)
    valid_rbac = _span_attrs(valid_spans, "stigmerig.mcp_rbac")
    assert valid_rbac["stigmerig.mcp_rbac.deny_count"] == {"intValue": 1}
    assert valid_rbac["stigmerig.mcp_rbac.total_count"] == {"intValue": 6}
    valid_chain = _span_attrs(valid_spans, "stigmerig.audit_chain")
    assert valid_chain["stigmerig.audit_chain.ok"] == {"boolValue": True}
    assert valid_chain["stigmerig.audit_chain.status"] == {"stringValue": "valid"}

    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = 1")
            conn.commit()

    _, gov_tampered = _parse_inproc_json(_rpc(cfg, {"include_governance": True}, req_id=12))
    tampered_spans = _spans_from_payload(gov_tampered)
    assert _span_attrs(tampered_spans, "stigmerig.mcp_rbac")["stigmerig.mcp_rbac.total_count"] == {"intValue": 7}
    tampered_chain = _span_attrs(tampered_spans, "stigmerig.audit_chain")
    assert tampered_chain["stigmerig.audit_chain.ok"] == {"boolValue": False}
    assert tampered_chain["stigmerig.audit_chain.status"] == {"stringValue": "broken"}


def test_zero_stdout_explicit_runner_and_no_secret_echo(tmp_path: Path) -> None:
    """In-process calls emit zero stdout, never echo audit canary secrets, and honor runner=."""
    canary = "sk-" + "otel-" + "canary-" + "9481"
    root = tmp_path / "stdout_runner"
    rig_dir = _init_rig(root, {"mcp": {"audit_rbac": True}})
    _write_rbac_stats(rig_dir, allow=2, deny=1, extra={"secret_hint": canary})
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.create_task("TSK-SEC-1", "Secret isolation check")
    rig.log_audit("TSK-SEC-1", "verify", "verifier-1", "ok", canary)
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        raw_def, _ = _parse_inproc_json(_rpc(cfg, {}, req_id=20))
        raw_gov, _ = _parse_inproc_json(_rpc(cfg, {"include_governance": True}, req_id=21))
    assert buf.getvalue() == ""
    assert canary not in raw_def
    assert canary not in raw_gov

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"resourceSpans": [], "mocked": true}', stderr="")

    _, mocked = _parse_inproc_json(_rpc(cfg, {"include_governance": True}, req_id=22, runner=_mock_runner))
    assert mocked["mocked"] is True
    assert len(recorded) == 1
    assert recorded[0][0][5:] == ["telemetry", "otel", "--include-governance"]
    assert recorded[0][1]["shell"] is False
    assert recorded[0][1]["cwd"] == str(root.resolve())


def test_airgap_sentinels_and_rbac_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Restricted/.stigmerig, sentinel sub-rig, denied_tools, and role mismatch return -32001."""
    air_root = tmp_path / "airgap"
    _init_rig(air_root)
    (air_root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (air_root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = air_root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    air_cfg = load_guard_config(air_root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")

    for req_id, target in enumerate(("Restricted/.stigmerig", "vault/.stigmerig"), start=30):
        assert _rpc(air_cfg, {"rig_dir": target}, req_id=req_id)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    denied_root = tmp_path / "rbac_denied"
    _init_rig(denied_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}, "denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(denied_root), {}, req_id=32)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "writer")
    role_root = tmp_path / "rbac_mismatch"
    _init_rig(role_root, {"mcp": {"roles": {"writer": ["stigmerig_task_list"]}, "denied_tools": []}})
    assert _rpc(load_guard_config(role_root), {}, req_id=33)["error"]["code"] == -32001


def test_policy_check_accepts_otel_tool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """validate_rig_policy(strict=True) accepts stigmerig_telemetry_otel in allowed_tools and roles."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    root = tmp_path / "policy_ok"
    rig_dir = _init_rig(
        root,
        {
            "mcp": {
                "allowed_tools": [TOOL_NAME, "stigmerig_policy_check"],
                "roles": {"reader": [TOOL_NAME, "stigmerig_policy_check"]},
            }
        },
    )

    direct = validate_rig_policy(rig_dir, strict=True)
    assert direct["exit_code"] == 0
    assert direct["status"] == "PASS"
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])

    _, mcp_data = _parse_inproc_json(
        _rpc(load_guard_config(root), {"strict": True}, req_id=40, tool_name="stigmerig_policy_check")
    )
    assert mcp_data["exit_code"] == 0
    assert mcp_data["status"] == "PASS"
