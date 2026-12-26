"""Hermetic unit tests for Cycle 31 Track A MCP tool `stigmerig_telemetry_friction`."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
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
from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import _INPROCESS_TOOLS, handle_jsonrpc_message  # noqa: E402
from stigmerig.mcp_tools import FORBIDDEN_FLAGS, _build_tool_spec, build_argv, list_tool_definitions  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_telemetry_friction"
EXPECTED_TOP_KEYS = {"total_entries", "by_task", "by_note", "entries"}


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    return rig_dir


def _seed_friction_notes(rig: StigmeRigDB) -> None:
    rig.record_friction("TSK-FRIC-1", "builder-1", "review", ["slow discovery", "missing flag docs"])
    rig.record_friction("TSK-FRIC-2", "builder-2", "done", ["slow discovery"])
    rig.record_friction("TSK-FRIC-3", "verifier-1", "fail", ["flaky fixture"])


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
        config = _dc.replace(config, allowed_tools=_bcrp()['admin'], audit_rbac=False)
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-telemetry-friction-test",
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


def _run_cli_json(rig_dir: Path, extra_args: tuple[str, ...] = ()) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "friction", *extra_args, "--json"])
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _snapshot_dir(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            snap[path.relative_to(root).as_posix()] = (path.stat().st_mtime_ns, digest)
    return snap


def test_catalog_and_schema_contract() -> None:
    """Catalog (36/36/28), subcommand, json_flag, flag_map, schema, and forbidden flags match."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS
    assert any(entry["name"] == TOOL_NAME for entry in defs)

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("telemetry", "friction")
    assert spec.json_flag is True
    assert spec.flag_map == {"limit": "--limit"}
    assert spec.bool_flags == frozenset()
    assert spec.path_fields == frozenset()
    assert spec.list_path_fields == frozenset()
    assert spec.input_schema.get("additionalProperties") is False
    assert set(spec.input_schema["properties"].keys()) == {"rig_dir", "limit"}
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)


def test_build_argv_and_unknown_arg_rejection(tmp_path: Path) -> None:
    """build_argv produces clean telemetry friction --json argv and rejects invalid/unknown arguments."""
    resolved_rig = tmp_path / ".stigmerig"
    resolved_rig.mkdir(parents=True)
    base = ["/custom/py", "-m", "stigmerig", "--rig-dir", str(resolved_rig), "telemetry", "friction"]
    assert build_argv(TOOL_NAME, {}, resolved_rig, python_executable="/custom/py") == [*base, "--json"]
    assert build_argv(TOOL_NAME, {"limit": 25}, resolved_rig, python_executable="/custom/py") == [
        *base,
        "--limit",
        "25",
        "--json",
    ]

    cfg = load_guard_config(tmp_path)
    bad_cases = ({"archive": True}, {"output": "friction.json"}, {"limit": True}, {"limit": False})
    for req_id, bad_args in enumerate(bad_cases, start=1):
        assert _rpc(cfg, bad_args, req_id=req_id)["error"]["code"] == -32602
        with pytest.raises(ValueError):
            build_argv(TOOL_NAME, bad_args, resolved_rig)


def test_cli_vs_inprocess_parity_empty_and_populated(tmp_path: Path) -> None:
    """In-process MCP JSON matches CLI JSON on empty, populated, capped, and limit=0 fail-closed rigs."""
    empty_root = tmp_path / "empty_parity"
    empty_rig = _init_rig(empty_root)
    rc_empty, empty_out, _ = _run_cli_json(empty_rig)
    assert rc_empty == 0
    cli_empty = json.loads(empty_out)
    _, mcp_empty = _parse_inproc_json(_rpc(load_guard_config(empty_root), {}, req_id=1))
    assert mcp_empty == cli_empty
    assert EXPECTED_TOP_KEYS == set(mcp_empty.keys())
    assert mcp_empty["total_entries"] == 0 and mcp_empty["entries"] == []

    pop_root = tmp_path / "pop_parity"
    pop_rig = _init_rig(pop_root)
    _seed_friction_notes(StigmeRigDB(rig_dir=pop_rig))
    rc_all, all_out, _ = _run_cli_json(pop_rig)
    assert rc_all == 0
    cli_all = json.loads(all_out)
    pop_cfg = load_guard_config(pop_root)
    _, mcp_all = _parse_inproc_json(_rpc(pop_cfg, {}, req_id=2))
    assert mcp_all == cli_all and mcp_all["total_entries"] == 4

    rc_cap, cap_out, _ = _run_cli_json(pop_rig, ("--limit", "2"))
    assert rc_cap == 0
    cli_cap = json.loads(cap_out)
    _, mcp_cap = _parse_inproc_json(_rpc(pop_cfg, {"limit": 2}, req_id=3))
    assert mcp_cap == cli_cap and mcp_cap["total_entries"] == 2 and len(mcp_cap["entries"]) == 2
    assert [entry["task_id"] for entry in mcp_cap["entries"]] == ["TSK-FRIC-2", "TSK-FRIC-3"]

    rc_zero, zero_out, zero_err = _run_cli_json(pop_rig, ("--limit", "0"))
    assert rc_zero == 1 and zero_out == "" and "positive integer" in zero_err
    zero_resp = _rpc(pop_cfg, {"limit": 0}, req_id=4)
    assert zero_resp["result"]["isError"] is True
    assert zero_resp["result"]["content"][0]["text"].startswith("Exit code 1\n")
    assert "positive integer" in zero_resp["result"]["content"][0]["text"]


def test_uninitialized_rig_fails_closed(tmp_path: Path) -> None:
    """Uninitialized .stigmerig/ returns isError=True, exit code 1, init hint, and zero DB files."""
    root = tmp_path / "uninit"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    resp = _rpc(load_guard_config(root), {}, req_id=10)
    assert "error" not in resp
    result = resp["result"]
    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert text.startswith("Exit code 1\n")
    assert "Uninitialized StigmeRig directory" in text
    assert "stigmerig init" in text
    assert list(rig_dir.iterdir()) == []
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


def test_rbac_allow_deny_and_policy_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """RBAC allows permitted role, rejects denied_tools/role mismatch with -32001, and passes policy."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    allow_root = tmp_path / "rbac_allow"
    _init_rig(allow_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}}})
    _, allowed = _parse_inproc_json(_rpc(load_guard_config(allow_root), {}, req_id=20))
    assert EXPECTED_TOP_KEYS.issubset(allowed.keys())

    denied_root = tmp_path / "rbac_denied"
    _init_rig(denied_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}, "denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(denied_root), {}, req_id=21)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "writer")
    mismatch_root = tmp_path / "rbac_mismatch"
    _init_rig(mismatch_root, {"mcp": {"roles": {"writer": ["stigmerig_task_list"]}, "denied_tools": []}})
    assert _rpc(load_guard_config(mismatch_root), {}, req_id=22)["error"]["code"] == -32001

    policy_root = tmp_path / "policy_ok"
    policy_rig = _init_rig(policy_root, {"mcp": {"allowed_tools": [TOOL_NAME], "roles": {"reader": [TOOL_NAME]}}})
    report = validate_rig_policy(policy_rig, strict=True)
    assert report["exit_code"] == 0 and report["status"] == "PASS"


def test_airgap_sentinel_and_traversal_rejection(tmp_path: Path) -> None:
    """Sentinel directories, Restricted/.stigmerig, and ../ path traversal return -32001."""
    air_root = tmp_path / "airgap"
    _init_rig(air_root)
    (air_root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (air_root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = air_root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    outside_rig = tmp_path / "outside" / ".stigmerig"
    outside_rig.mkdir(parents=True)

    air_cfg = load_guard_config(air_root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")
    for req_id, target in enumerate(("Restricted/.stigmerig", "vault/.stigmerig", "../outside/.stigmerig"), start=30):
        assert _rpc(air_cfg, {"rig_dir": target}, req_id=req_id)["error"]["code"] == -32001


def test_zero_disk_writes_zero_stdout_no_secret_echo_and_runner(tmp_path: Path) -> None:
    """In-process call writes zero files/archives, emits zero stdout, hides secrets, and honors runner=."""
    canary = "sk-" + "friction-" + "canary-" + "8412"
    root = tmp_path / "immutable_io"
    rig_dir = _init_rig(root, {"mcp": {"secret_note": canary}})
    rig = StigmeRigDB(rig_dir=rig_dir)
    _seed_friction_notes(rig)
    payload_hash = hashlib.sha256(canary.encode("utf-8")).hexdigest()
    entry_hash = rig.log_audit("TSK-FRIC-1", "verify", "verifier-1", "ok", canary)
    cfg = load_guard_config(root)

    before = _snapshot_dir(root)
    buf = io.StringIO()
    with redirect_stdout(buf):
        raw_text, parsed = _parse_inproc_json(_rpc(cfg, {}, req_id=40))
    after = _snapshot_dir(root)

    assert buf.getvalue() == ""
    assert not (rig_dir / "friction.archived.jsonl").exists()
    assert canary not in raw_text and payload_hash not in raw_text and entry_hash not in raw_text
    assert parsed["total_entries"] == 4
    assert after == before

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"total_entries": 0, "mocked": true}', stderr="")

    _, mocked = _parse_inproc_json(_rpc(cfg, {"limit": 5}, req_id=41, runner=_mock_runner))
    assert mocked["mocked"] is True
    assert recorded[0][0][5:] == ["telemetry", "friction", "--limit", "5", "--json"]
    assert recorded[0][1]["shell"] is False
    assert recorded[0][1]["cwd"] == str(root.resolve())
