"""Hermetic unit tests for Cycle 23 Track B MCP tool `stigmerig_telemetry_rbac`."""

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
from stigmerig.mcp_tools import _build_tool_spec, build_argv, list_tool_definitions  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_telemetry_rbac"
EXPECTED_9_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "allow",
        "deny",
        "total",
        "deny_rate",
        "top_denied_tools",
        "top_denied_roles",
        "top_deny_reasons",
        "updated_at",
    }
)


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    return rig_dir


def _write_rbac_files(
    rig_dir: Path,
    *,
    cfg: dict[str, Any] | None = None,
    stats: Any = None,
    raw_stats: str | None = None,
) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    if cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    if raw_stats is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(raw_stats, encoding="utf-8")
    elif stats is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(stats), encoding="utf-8")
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
        session_id="mcp-telemetry-rbac-test",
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


def test_schema_and_catalog_invariants() -> None:
    """CORE_CAPABILITIES (36), list_tool_definitions (36), _INPROCESS_TOOLS (28), and schema match contract."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps
    assert TOOL_NAME in _INPROCESS_TOOLS

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("telemetry", "rbac")
    assert spec.json_flag is True
    assert spec.path_fields == frozenset()
    assert spec.list_path_fields == frozenset()
    assert spec.bool_flags == frozenset({"strict"})
    assert spec.input_schema.get("additionalProperties") is False
    assert "rig_dir" in spec.input_schema["properties"]
    assert "strict" in spec.input_schema["properties"]
    assert any(d["name"] == TOOL_NAME for d in defs)


def test_stateless_uninitialized_rig_zero_disk_writes(tmp_path: Path) -> None:
    """Uninitialized rig without DBs returns zeroed 9-key JSON even with strict=True and writes nothing."""
    root = tmp_path / "uninit"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg = load_guard_config(root)

    _, lax_data = _parse_inproc_json(_rpc(cfg, TOOL_NAME, {}, req_id=1), expect_error=False)
    assert set(lax_data.keys()) == EXPECTED_9_KEYS
    assert lax_data["enabled"] is False
    assert lax_data["allow"] == 0 and lax_data["deny"] == 0 and lax_data["total"] == 0
    assert lax_data["deny_rate"] == 0.0
    assert "strict" not in lax_data

    _, strict_data = _parse_inproc_json(_rpc(cfg, TOOL_NAME, {"strict": True}, req_id=2), expect_error=False)
    assert set(strict_data.keys()) == (EXPECTED_9_KEYS | {"strict"})
    assert strict_data["strict"] is True
    assert strict_data["deny"] == 0
    assert list(rig_dir.iterdir()) == []
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


def test_populated_stats_zero_vs_nonzero_deny(tmp_path: Path) -> None:
    """Populated mcp_rbac_stats.json toggles isError only when strict=True and deny > 0."""
    zero_root = tmp_path / "zero_deny"
    _write_rbac_files(
        zero_root / ".stigmerig",
        cfg={"mcp": {"audit_rbac": False}},
        stats={"schema_version": 1, "allow": 5, "deny": 0, "by_reason": {"allowed": 5}},
    )
    zero_cfg = load_guard_config(zero_root)
    for req_id, args in ((10, {}), (11, {"strict": False})):
        _, data = _parse_inproc_json(_rpc(zero_cfg, TOOL_NAME, args, req_id=req_id), expect_error=False)
        assert set(data.keys()) == EXPECTED_9_KEYS
        assert "strict" not in data
        assert data["allow"] == 5 and data["deny"] == 0
    _, zero_strict = _parse_inproc_json(_rpc(zero_cfg, TOOL_NAME, {"strict": True}, req_id=12), expect_error=False)
    assert zero_strict["strict"] is True and zero_strict["deny"] == 0

    deny_root = tmp_path / "nonzero_deny"
    deny_rig = _write_rbac_files(
        deny_root / ".stigmerig",
        cfg={"mcp": {"audit_rbac": False}},
        stats={
            "schema_version": 1,
            "allow": 4,
            "deny": 2,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 2}},
            "by_role": {"reader": {"allow": 4, "deny": 2}},
            "by_reason": {"allowed": 4, "role_not_permitted": 2},
        },
    )
    deny_cfg = load_guard_config(deny_root)
    for req_id, args in ((13, {}), (14, {"strict": False})):
        _, lax = _parse_inproc_json(_rpc(deny_cfg, TOOL_NAME, args, req_id=req_id), expect_error=False)
        assert set(lax.keys()) == EXPECTED_9_KEYS
        assert "strict" not in lax
        assert lax["deny"] == 2

    raw_err, strict_err = _parse_inproc_json(_rpc(deny_cfg, TOOL_NAME, {"strict": True}, req_id=15), expect_error=True)
    assert raw_err.startswith("Exit code 1\n")
    assert strict_err["strict"] is True
    assert strict_err["deny"] == 2
    assert strict_err["top_denied_tools"] == [{"name": "stigmerig_task_done", "deny": 2}]
    assert not (deny_rig / "queue.db").exists()
    assert not (deny_rig / "audit.db").exists()


@pytest.mark.parametrize("bad_strict", ["yes", 1])
def test_invalid_strict_type_returns_32602(tmp_path: Path, bad_strict: Any) -> None:
    """Non-boolean strict values fail schema/argv validation with JSON-RPC -32602."""
    root = tmp_path / "bad_strict"
    (root / ".stigmerig").mkdir(parents=True)
    resp = _rpc(load_guard_config(root), TOOL_NAME, {"strict": bad_strict}, req_id=20)
    assert resp["error"]["code"] == -32602


@pytest.mark.parametrize(
    "stats_kwargs",
    [
        {"raw_stats": "{corrupt-json"},
        {"stats": {"schema_version": 1, "allow": 3, "deny": True}},
        {"stats": {"schema_version": 1, "allow": 3, "deny": -4}},
    ],
)
def test_corrupt_bool_or_negative_deny_sanitized(tmp_path: Path, stats_kwargs: dict[str, Any]) -> None:
    """Corrupt JSON, bool deny, and negative deny sanitize to deny=0 and isError=False even under strict."""
    root = tmp_path / "sanitized"
    _write_rbac_files(root / ".stigmerig", cfg={"mcp": {"audit_rbac": True}}, **stats_kwargs)
    _, data = _parse_inproc_json(
        _rpc(load_guard_config(root), TOOL_NAME, {"strict": True}, req_id=25),
        expect_error=False,
    )
    assert data["deny"] == 0
    assert data["strict"] is True


def test_airgap_sentinel_and_rbac_enforcement_and_policy_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Airgap/sentinel rejects with -32001; roles/denied_tools enforce -32001; policy accepts tool."""
    air_root = tmp_path / "airgap"
    _init_rig(air_root)
    (air_root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (air_root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = air_root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    air_cfg = load_guard_config(air_root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")
    for req_id, target in enumerate(("Restricted/.stigmerig", "vault/.stigmerig"), start=30):
        assert _rpc(air_cfg, TOOL_NAME, {"rig_dir": target}, req_id=req_id)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "writer")
    role_root = tmp_path / "role_deny"
    _init_rig(role_root, {"mcp": {"roles": {"writer": ["stigmerig_task_list"]}, "denied_tools": []}})
    assert _rpc(load_guard_config(role_root), TOOL_NAME, {}, req_id=32)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    denied_root = tmp_path / "denied_tool"
    _init_rig(denied_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}, "denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(denied_root), TOOL_NAME, {}, req_id=33)["error"]["code"] == -32001

    policy_root = tmp_path / "policy_ok"
    policy_rig = _init_rig(policy_root, {"mcp": {"allowed_tools": [TOOL_NAME, "stigmerig_policy_check"]}})
    direct = validate_rig_policy(policy_rig)
    assert direct["exit_code"] == 0
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])


def test_zero_stdout_no_secret_echo_and_explicit_runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """In-process calls emit zero sys.stdout bytes, zero canary echo, and honor explicit runner=."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    canary = "sk-" + "test-" + "mcp-" + "rbac-9481"
    root = tmp_path / "stdout_runner"
    _write_rbac_files(
        root / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True, "secret_note": canary, "roles": {canary: ["stigmerig_guide"], "reader": [TOOL_NAME]}}},
        stats={
            "schema_version": 1,
            "allow": 2,
            "deny": 1,
            "secret_debug": canary,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 1, "secret_arg": canary}},
            "by_role": {"reader": {"allow": 2, "deny": 1}},
            "by_reason": {"allowed": 2, "role_not_permitted": 1},
        },
    )
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        raw_lax, _ = _parse_inproc_json(_rpc(cfg, TOOL_NAME, {}, req_id=40), expect_error=False)
        raw_strict, _ = _parse_inproc_json(_rpc(cfg, TOOL_NAME, {"strict": True}, req_id=41), expect_error=True)
    assert buf.getvalue() == ""
    assert canary not in raw_lax
    assert canary not in raw_strict

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    for req_id, args in ((42, {}), (43, {"strict": True})):
        _, parsed = _parse_inproc_json(_rpc(cfg, TOOL_NAME, args, req_id=req_id, runner=_mock_runner), expect_error=False)
        assert parsed["mocked"] is True

    assert [argv[5:] for argv, _ in recorded] == [
        ["telemetry", "rbac", "--json"],
        ["telemetry", "rbac", "--strict", "--json"],
    ]
    assert all(kw["cwd"] == str(root.resolve()) and kw["shell"] is False for _, kw in recorded)


def test_build_argv_mapping_and_validation(tmp_path: Path) -> None:
    """build_argv maps strict=False/True accurately and rejects non-bool strict with ValueError."""
    resolved_rig = tmp_path / ".stigmerig"

    argv_false = build_argv(TOOL_NAME, {"strict": False}, resolved_rig, python_executable="/custom/py")
    assert argv_false == ["/custom/py", "-m", "stigmerig", "--rig-dir", str(resolved_rig), "telemetry", "rbac", "--json"]

    argv_true = build_argv(TOOL_NAME, {"strict": True}, resolved_rig, python_executable="/custom/py")
    assert argv_true == [
        "/custom/py",
        "-m",
        "stigmerig",
        "--rig-dir",
        str(resolved_rig),
        "telemetry",
        "rbac",
        "--strict",
        "--json",
    ]

    for bad_val in ("yes", 1):
        with pytest.raises(ValueError):
            build_argv(TOOL_NAME, {"strict": bad_val}, resolved_rig)
