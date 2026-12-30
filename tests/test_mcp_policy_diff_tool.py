"""Hermetic unit tests for MCP tool `stigmerig_policy_diff`."""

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

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db_helpers import merge_rig_profile_dict  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import _INPROCESS_TOOLS, handle_jsonrpc_message  # noqa: E402
from stigmerig.mcp_tools import FORBIDDEN_FLAGS, _build_tool_spec, build_argv, list_tool_definitions  # noqa: E402
from stigmerig.policy import diff_rig_profile, validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_policy_diff"
PROFILES: tuple[str, ...] = ("solo", "team", "enterprise")


def _write_rig_raw(root: Path, raw_text: str) -> Path:
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    cfg_path.write_text(raw_text, encoding="utf-8")
    return cfg_path


def _write_rig(root: Path, rig_cfg: dict[str, Any]) -> Path:
    return _write_rig_raw(root, json.dumps(rig_cfg, indent=2) + "\n")


def _rpc(
    config: GuardConfig,
    arguments: dict[str, Any] | None = None,
    *,
    req_id: int = 1,
    runner: Any = None,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": TOOL_NAME, "arguments": {} if arguments is None else arguments},
    }
    import dataclasses as _dc
    from stigmerig.capabilities import build_canonical_role_presets as _bcrp
    if not config.role_tool_allowlists and config.allowed_tools is None:
        config = _dc.replace(config, allowed_tools=_bcrp()['admin'], audit_rbac=False)
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-policy-diff-test",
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


def _assert_diff_parity(root: Path, cfg_data: dict[str, Any], target: str, req_id: int) -> dict[str, Any]:
    cfg_path = _write_rig(root, cfg_data)
    before_bytes = cfg_path.read_bytes()
    rig_dir = root / ".stigmerig"
    cfg = load_guard_config(root)

    _, mcp_data = _parse_inproc_json(_rpc(cfg, {"profile": target}, req_id=req_id), expect_error=False)
    direct = diff_rig_profile(rig_dir, target)
    assert mcp_data == direct

    cli_buf = io.StringIO()
    with redirect_stdout(cli_buf):
        rc = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", target, "--json"])
    assert rc == 0
    assert json.loads(cli_buf.getvalue()) == direct
    assert cfg_path.read_bytes() == before_bytes
    return mcp_data


def test_catalog_schema_and_build_argv_contract(tmp_path: Path) -> None:
    """Catalog (36/36/28), schema enum/required, forbidden flags, and build_argv guards hold."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    assert len(list_tool_definitions()) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("policy", "diff")
    assert spec.json_flag is True
    assert spec.path_fields == frozenset()
    assert spec.input_schema.get("required") == ["profile"]
    assert spec.input_schema.get("additionalProperties") is False
    assert spec.input_schema["properties"]["profile"]["enum"] == list(PROFILES)
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)

    rig_dir = tmp_path / ".stigmerig"
    for prof in PROFILES:
        argv = build_argv(TOOL_NAME, {"profile": prof}, rig_dir, python_executable="/custom/py")
        assert argv == ["/custom/py", "-m", "stigmerig", "--rig-dir", str(rig_dir), "policy", "diff", "--profile", prof, "--json"]

    cfg = load_guard_config(tmp_path)
    bad_cases = ({}, {"profile": ""}, {"profile": "   "}, {"profile": True}, {"profile": "solo", "extra": 1})
    for idx, bad_args in enumerate(bad_cases, start=1):
        with pytest.raises(ValueError):
            build_argv(TOOL_NAME, bad_args, rig_dir)
        assert _rpc(cfg, bad_args, req_id=idx)["error"]["code"] == -32602


def test_invalid_profile_fails_closed(tmp_path: Path) -> None:
    """Invalid profile strings or non-string types fail closed without traceback or disk writes."""
    root = tmp_path / "invalid_prof"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg = load_guard_config(root)

    for idx, bad_profile in enumerate(("invalid", "ENTERPRISE", 123, ["solo"]), start=10):
        resp = _rpc(cfg, {"profile": bad_profile}, req_id=idx)
        if "error" in resp:
            assert resp["error"]["code"] == -32602
        else:
            assert resp["result"]["isError"] is True
            assert "Traceback" not in resp["result"]["content"][0]["text"]
        assert list(rig_dir.iterdir()) == []


def test_stateless_missing_and_uninitialized_rig_zero_writes(tmp_path: Path) -> None:
    """Missing or empty .stigmerig/ previews current_profile_guess='none' with zero writes."""
    missing_root = tmp_path / "missing_rig"
    missing_root.mkdir()
    _, miss_data = _parse_inproc_json(
        _rpc(load_guard_config(missing_root), {"profile": "solo"}, req_id=20),
        expect_error=False,
    )
    assert miss_data["ok"] is True
    assert miss_data["exit_code"] == 0
    assert miss_data["current_profile_guess"] == "none"
    assert not (missing_root / ".stigmerig").exists()

    empty_root = tmp_path / "empty_rig"
    empty_rig = empty_root / ".stigmerig"
    empty_rig.mkdir(parents=True)
    _, empty_data = _parse_inproc_json(
        _rpc(load_guard_config(empty_root), {"profile": "team"}, req_id=21),
        expect_error=False,
    )
    assert empty_data["ok"] is True
    assert empty_data["exit_code"] == 0
    assert empty_data["current_profile_guess"] == "none"
    assert empty_data["additions"] == {"enforce_code_health": True, "max_pending_review": 3, "allowed_teams": ["default"], "allow_self_approval": False}
    assert empty_data["changes"] == {}
    assert list(empty_rig.iterdir()) == []


def test_profile_progression_changes_and_cli_parity(tmp_path: Path) -> None:
    """Profile upgrades, partial nested dicts, and enforce_code_health changes match CLI & diff_rig_profile."""
    solo_cfg = merge_rig_profile_dict({}, "solo")
    s2t = _assert_diff_parity(tmp_path / "s2t", solo_cfg, "team", req_id=30)
    assert s2t["current_profile_guess"] == "solo"
    assert s2t["additions"] == {"max_pending_review": 3, "allowed_teams": ["default"], "allow_self_approval": False}

    team_cfg = merge_rig_profile_dict(solo_cfg, "team")
    t2e = _assert_diff_parity(tmp_path / "t2e", team_cfg, "enterprise", req_id=31)
    assert t2e["current_profile_guess"] == "team"
    assert set(t2e["additions"]) == {"budgets", "mcp", "plan_review"}

    ent_cfg = merge_rig_profile_dict(team_cfg, "enterprise")
    e2e = _assert_diff_parity(tmp_path / "e2e", ent_cfg, "enterprise", req_id=32)
    assert e2e["current_profile_guess"] == "enterprise"
    assert e2e["additions"] == {} and e2e["changes"] == {}

    partial_cfg = {
        **team_cfg,
        "budgets": {"max_tokens": 120000},
        "mcp": {"allowed_tools": ["stigmerig_policy_diff"]},
        "plan_review": {"independence_mode": "same_model"},
    }
    part = _assert_diff_parity(tmp_path / "partial", partial_cfg, "enterprise", req_id=33)
    assert part["additions"] == {"budgets.warn_ratio": 0.8, "mcp.denied_tools": []}

    c_false = _assert_diff_parity(tmp_path / "c_false", {"enforce_code_health": False}, "solo", req_id=34)
    assert c_false["changes"] == {"enforce_code_health": {"from": False, "to": True}}
    c_str = _assert_diff_parity(tmp_path / "c_str", {"enforce_code_health": "yes"}, "solo", req_id=35)
    assert c_str["changes"] == {"enforce_code_health": {"from": "<non_bool>", "to": True}}


def test_malformed_nondict_and_symlink_rig_json_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed JSON, non-dict roots, and symlinked rig.json or rig_dir fail closed with Exit code 2."""
    for idx, bad_raw in enumerate(("{malformed-json", "[]", '"s"', "123"), start=40):
        root = tmp_path / f"bad_{idx}"
        (root / ".stigmerig").mkdir(parents=True)
        cfg = load_guard_config(root)
        _write_rig_raw(root, bad_raw)
        raw_text, data = _parse_inproc_json(_rpc(cfg, {"profile": "solo"}, req_id=idx), expect_error=True)
        assert raw_text.startswith("Exit code 2\n")
        assert data["ok"] is False and data["exit_code"] == 2 and data["error"] == "invalid_rig_json"

    sym_root = tmp_path / "sym_root"
    cfg_path = _write_rig(sym_root, {"enforce_code_health": True})
    rig_dir = sym_root / ".stigmerig"
    sym_cfg = load_guard_config(sym_root)

    for idx, targets in enumerate(((cfg_path, cfg_path.resolve()), (rig_dir, rig_dir.resolve())), start=45):
        monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p, t=targets: p in t)
        raw_text, data = _parse_inproc_json(_rpc(sym_cfg, {"profile": "team"}, req_id=idx), expect_error=True)
        assert raw_text.startswith("Exit code 2\n")
        assert data["ok"] is False and data["exit_code"] == 2 and data["error"] == "policy_symlink_blocked"


def test_zero_secret_echo_and_redaction(tmp_path: Path) -> None:
    """High-entropy unknown keys, secret values, and secrets.extra_patterns redact and never echo."""
    root = tmp_path / "secrets"
    extra_pat = "CUSTOM_" + "ENTROPY_" + "SECRET_[A-Z0-9]{16}"
    extra_desc = "Proprietary " + "token descriptor " + "never echo"
    secret_key = "SK_" + "PROD_" + "HIGH_" + "88776655" + "44332211"
    nested_key = "GH_" + "PAT_" + "99887766" + "554433221100"
    secret_val = "ghp_" + "7" * 36

    _write_rig(
        root,
        {
            "secrets": {"extra_patterns": [{"pattern": extra_pat, "description": extra_desc}]},
            secret_key: secret_val,
            "mcp": {nested_key: True},
        },
    )
    raw_text, data = _parse_inproc_json(
        _rpc(load_guard_config(root), {"profile": "enterprise"}, req_id=50),
        expect_error=False,
    )
    fields = [w["field"] for w in data["policy_warnings_after"]]
    assert "<redacted_key>" in fields
    assert "mcp.<redacted_key>" in fields
    for canary in (extra_pat, extra_desc, secret_key, nested_key, secret_val):
        assert canary not in raw_text


def test_airgap_sentinels_rbac_and_policy_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Airgap, sentinels, denied/allowed tools, and STIGMERIG_MCP_ROLE return -32001; policy_check allows tool."""
    air_root = tmp_path / "airgap"
    _write_rig(air_root, {"enforce_code_health": True})
    (air_root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (air_root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = air_root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    air_cfg = load_guard_config(air_root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault\n", encoding="utf-8")
    for idx, target_rig in enumerate(("Restricted/.stigmerig", "vault/.stigmerig"), start=60):
        assert _rpc(air_cfg, {"profile": "solo", "rig_dir": target_rig}, req_id=idx)["error"]["code"] == -32001

    deny_root = tmp_path / "deny"
    _write_rig(deny_root, {"mcp": {"denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(deny_root), {"profile": "solo"}, req_id=62)["error"]["code"] == -32001

    allow_root = tmp_path / "allow_only"
    _write_rig(allow_root, {"mcp": {"allowed_tools": ["stigmerig_policy_check"]}})
    assert _rpc(load_guard_config(allow_root), {"profile": "solo"}, req_id=63)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    role_root = tmp_path / "role_deny"
    _write_rig(role_root, {"mcp": {"roles": {"reader": ["stigmerig_policy_check"]}}})
    assert _rpc(load_guard_config(role_root), {"profile": "solo"}, req_id=64)["error"]["code"] == -32001

    ok_root = tmp_path / "policy_ok"
    _write_rig(ok_root, {"mcp": {"allowed_tools": [TOOL_NAME, "stigmerig_policy_check"], "roles": {"reader": [TOOL_NAME]}}})
    direct = validate_rig_policy(ok_root / ".stigmerig")
    assert direct["exit_code"] == 0 and direct["issues"] == []
    assert _rpc(load_guard_config(ok_root), {"profile": "solo"}, req_id=65)["result"]["isError"] is False


def test_zero_stdout_and_explicit_runner_parity(tmp_path: Path) -> None:
    """In-process calls emit zero stdout bytes and explicit runner= receives expected argv and shell=False."""
    root = tmp_path / "runner"
    _write_rig(root, {"enforce_code_health": True})
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        for idx, prof in enumerate(PROFILES, start=70):
            assert _rpc(cfg, {"profile": prof}, req_id=idx)["result"]["isError"] is False
    assert buf.getvalue() == ""

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    _, parsed = _parse_inproc_json(_rpc(cfg, {"profile": "team"}, req_id=75, runner=_mock_runner), expect_error=False)
    assert parsed["mocked"] is True
    assert len(recorded) == 1
    argv, kwargs = recorded[0]
    assert argv[5:] == ["policy", "diff", "--profile", "team", "--json"]
    assert kwargs["cwd"] == str(root.resolve()) and kwargs["shell"] is False
