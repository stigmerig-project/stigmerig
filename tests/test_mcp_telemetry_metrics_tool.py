"""Hermetic unit tests for Cycle 30 Track A MCP tool `stigmerig_telemetry_metrics`."""

from __future__ import annotations

from contextlib import redirect_stdout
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

TOOL_NAME = "stigmerig_telemetry_metrics"
EXPECTED_TOP_KEYS = {
    "durations_summary",
    "governance_and_topology",
    "control_bands",
    "token_usage",
    "budget_status",
    "mcp_rbac",
}


def _init_rig(root: Path, rig_cfg: dict[str, Any] | None = None) -> Path:
    rig_dir = root / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False, sync_icm=False)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")
    return rig_dir


def _seed_metrics_tasks(rig: StigmeRigDB) -> None:
    tasks_data: list[tuple[str, str, str, str, str, str]] = []
    events_data: list[tuple[str, str, str, str, str]] = []
    for idx in range(3):
        tid = f"TSK-METRIC-{idx + 1}"
        end_min = 12 + idx
        dm_json = json.dumps({
            "verifier": "verifier-1",
            "implementer": "builder-1",
            "diff_metrics": {
                "lines_added": 24 + idx * 4,
                "lines_deleted": 8,
                "net_loc_delta": 16 + idx * 4,
                "files_deleted": 0,
            },
        })
        tasks_data.append((tid, f"Metric task {idx + 1}", "done", "2026-03-01T10:00:00Z", f"2026-03-01T10:{end_min:02d}:00Z", "diff_synthesizer"))
        events_data.extend([
            (tid, "created", "System", "{}", "2026-03-01T10:00:00Z"),
            (tid, "claimed", "builder-1", "{}", "2026-03-01T10:01:00Z"),
            (tid, "review_submitted", "builder-1", "{}", "2026-03-01T10:05:00Z"),
            (tid, "completed", "builder-1", dm_json, f"2026-03-01T10:{end_min:02d}:00Z"),
        ])
    with rig.get_queue_conn() as conn:
        conn.executemany(
            "INSERT INTO tasks (id, title, status, created_at, updated_at, archetype, priority) VALUES (?, ?, ?, ?, ?, ?, 100)",
            tasks_data,
        )
        conn.executemany(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            events_data,
        )
        conn.commit()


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
        session_id="mcp-telemetry-metrics-test",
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


def _snapshot_dir(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            snap[path.relative_to(root).as_posix()] = (path.stat().st_mtime_ns, digest)
    return snap


def test_catalog_and_schema_contract() -> None:
    """Catalog (36/36/28), subcommand, json_flag, empty flag_map, schema, and forbidden flags match."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS
    assert any(entry["name"] == TOOL_NAME for entry in defs)

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("telemetry", "metrics")
    assert spec.json_flag is True
    assert spec.flag_map == {}
    assert spec.bool_flags == frozenset()
    assert spec.path_fields == frozenset()
    assert spec.list_path_fields == frozenset()
    assert spec.input_schema.get("additionalProperties") is False
    assert set(spec.input_schema["properties"].keys()) == {"rig_dir"}
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)


def test_build_argv_and_unknown_arg_rejection(tmp_path: Path) -> None:
    """build_argv produces clean telemetry metrics --json argv and rejects unknown arguments."""
    resolved_rig = tmp_path / ".stigmerig"
    resolved_rig.mkdir(parents=True)
    expected = ["/custom/py", "-m", "stigmerig", "--rig-dir", str(resolved_rig), "telemetry", "metrics", "--json"]
    assert build_argv(TOOL_NAME, {}, resolved_rig, python_executable="/custom/py") == expected

    cfg = load_guard_config(tmp_path)
    for req_id, bad_args in enumerate(({"output": "metrics.json"}, {"raw": True}, {"unknown_key": 1}), start=1):
        assert _rpc(cfg, bad_args, req_id=req_id)["error"]["code"] == -32602
        with pytest.raises(ValueError):
            build_argv(TOOL_NAME, bad_args, resolved_rig)


def test_cli_vs_inprocess_parity_empty_and_populated(tmp_path: Path) -> None:
    """In-process MCP JSON matches `stigmerig telemetry metrics --json` without audit.db leak."""
    empty_root = tmp_path / "empty_parity"
    empty_rig = _init_rig(empty_root)
    cli_empty_buf = io.StringIO()
    with redirect_stdout(cli_empty_buf):
        assert cli.main(["--rig-dir", str(empty_rig), "telemetry", "metrics", "--json"]) == 0
    cli_empty = json.loads(cli_empty_buf.getvalue())
    _, mcp_empty = _parse_inproc_json(_rpc(load_guard_config(empty_root), {}, req_id=1))
    assert mcp_empty == cli_empty
    assert EXPECTED_TOP_KEYS.issubset(mcp_empty.keys())
    assert mcp_empty["durations_summary"] == {"count": 0, "p50": None, "p90": None, "p99": None}

    pop_root = tmp_path / "pop_parity"
    pop_rig = _init_rig(pop_root)
    rig = StigmeRigDB(rig_dir=pop_rig)
    _seed_metrics_tasks(rig)
    canary = "sk-" + "metrics-" + "parity-" + "7194"
    payload_hash = hashlib.sha256(canary.encode("utf-8")).hexdigest()
    entry_hash = rig.log_audit("TSK-METRIC-1", "verify", "verifier-1", "ok", canary)

    cli_pop_buf = io.StringIO()
    with redirect_stdout(cli_pop_buf):
        assert cli.main(["--rig-dir", str(pop_rig), "telemetry", "metrics", "--json"]) == 0
    cli_pop = json.loads(cli_pop_buf.getvalue())
    raw_text, mcp_pop = _parse_inproc_json(_rpc(load_guard_config(pop_root), {}, req_id=2))
    assert mcp_pop == cli_pop
    assert EXPECTED_TOP_KEYS.issubset(mcp_pop.keys())
    assert mcp_pop["governance_and_topology"]["completed_tasks"] == 3
    assert canary not in raw_text
    assert payload_hash not in raw_text
    assert entry_hash not in raw_text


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
    """In-process call writes zero disk files/mtimes, emits zero stdout, hides secrets, and honors runner=."""
    canary = "sk-" + "metrics-" + "canary-" + "9031"
    root = tmp_path / "immutable_io"
    rig_dir = _init_rig(root, {"mcp": {"secret_note": canary}})
    rig = StigmeRigDB(rig_dir=rig_dir)
    _seed_metrics_tasks(rig)
    payload_hash = hashlib.sha256(canary.encode("utf-8")).hexdigest()
    entry_hash = rig.log_audit("TSK-METRIC-1", "verify", "verifier-1", "ok", canary)
    cfg = load_guard_config(root)

    before = _snapshot_dir(root)
    buf = io.StringIO()
    with redirect_stdout(buf):
        raw_text, parsed = _parse_inproc_json(_rpc(cfg, {}, req_id=40))
    after = _snapshot_dir(root)

    assert buf.getvalue() == ""
    assert canary not in raw_text
    assert payload_hash not in raw_text
    assert entry_hash not in raw_text
    assert parsed["governance_and_topology"]["completed_tasks"] == 3
    assert after == before

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"durations": [], "mocked": true}', stderr="")

    _, mocked = _parse_inproc_json(_rpc(cfg, {}, req_id=41, runner=_mock_runner))
    assert mocked["mocked"] is True
    assert recorded[0][0][5:] == ["telemetry", "metrics", "--json"]
    assert recorded[0][1]["shell"] is False
    assert recorded[0][1]["cwd"] == str(root.resolve())
