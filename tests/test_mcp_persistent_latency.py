"""Hermetic tests for persistent MCP session latency, zero child spawns, and _McpSessionCache."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import time
from typing import Any

import pytest

from stigmerig import mcp_server as mcp_server_mod
from stigmerig.capabilities import CORE_CAPABILITIES, build_canonical_role_presets
from stigmerig.db import StigmeRigDB
from stigmerig.mcp_guard import GuardConfig, load_guard_config
from stigmerig.mcp_server import _McpSessionCache, run_stdio_server


def _seed_rig(
    root: Path,
    *,
    audit_rbac: bool = True,
    admin_role: bool = False,
) -> tuple[Path, Path, GuardConfig]:
    """Create a temporary initialized rig in root with sample task TSK-LAT-1."""
    root.mkdir(parents=True, exist_ok=True)
    rig_dir = root / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig()
    db.create_task("TSK-LAT-1", "Persistent latency sample task")
    db.create_task("TSK-LAT-REVIEW", "Seeded review task", author="seed-builder")
    db.claim_task("TSK-LAT-REVIEW", "seed-builder")
    db.submit_for_review("TSK-LAT-REVIEW", "seed-builder", "Ready")

    if admin_role or not audit_rbac:
        rig_json = rig_dir / "rig.json"
        data = json.loads(rig_json.read_text(encoding="utf-8")) if rig_json.is_file() else {}
        mcp_cfg = dict(data.get("mcp") or {})
        mcp_cfg["audit_rbac"] = audit_rbac
        if admin_role:
            mcp_cfg["roles"] = {"admin": sorted(build_canonical_role_presets()["admin"])}
        data["mcp"] = mcp_cfg
        rig_json.write_text(json.dumps(data, indent=2), encoding="utf-8")

    docs_dir = root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "plan.md").write_text(
        "# Test Plan\n\n## Phase 1: Foundation\n- [ ] First item\n",
        encoding="utf-8",
    )
    (docs_dir / "receipt.json").write_text("{}", encoding="utf-8")

    config = load_guard_config(root)
    return root, rig_dir, config


def _is_stigmerig_cli_argv(argv: list[str]) -> bool:
    """Return True only when argv invokes `python -m stigmerig` or the `stigmerig` console script."""
    if not argv:
        return False
    exe_stem = Path(argv[0]).stem.lower()
    if exe_stem == "stigmerig":
        return True
    for idx in range(len(argv) - 1):
        if argv[idx] == "-m" and (argv[idx + 1] == "stigmerig" or argv[idx + 1].startswith("stigmerig.")):
            return True
    return any(part == "-mstigmerig" for part in argv)


class _TimedInputStream:
    """Line-buffered stdio input stream that timestamps each JSON-RPC line delivery."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = list(lines)
        self._idx = 0
        self.read_timestamps: list[float] = []

    def readline(self, _size: int = -1) -> str:
        if self._idx >= len(self._lines):
            return ""
        line = self._lines[self._idx]
        self._idx += 1
        self.read_timestamps.append(time.perf_counter())
        return line


class _TimedOutputStream:
    """Stdio output stream that timestamps each JSON-RPC response write."""

    def __init__(self) -> None:
        self.chunks: list[str] = []
        self.write_timestamps: list[float] = []

    def write(self, data: str) -> int:
        self.chunks.append(data)
        self.write_timestamps.append(time.perf_counter())
        return len(data)

    def flush(self) -> None:
        return None

    def getvalue(self) -> str:
        return "".join(self.chunks)


def _core_tool_minimal_args() -> dict[str, dict[str, Any]]:
    """Return minimal valid JSON-RPC arguments for every tool in CORE_CAPABILITIES."""
    return {
        "stigmerig_guide": {"tier": "L1"},
        "stigmerig_plan_phases": {"plan": "docs/plan.md"},
        "stigmerig_plan_advance": {"epic": "TSK-LAT-1", "plan": "docs/plan.md", "dry_run": True},
        "stigmerig_task_create": {"id": "TSK-LAT-2", "title": "Created in zero-spawn test"},
        "stigmerig_task_list": {},
        "stigmerig_task_get": {"id": "TSK-LAT-1"},
        "stigmerig_task_claim": {"id": "TSK-LAT-2", "agent": "tester"},
        "stigmerig_task_review": {"id": "TSK-LAT-2", "agent": "tester", "summary": "Ready"},
        "stigmerig_task_approve": {"id": "TSK-LAT-REVIEW", "verifier": "verifier-1"},
        "stigmerig_task_done": {"id": "TSK-LAT-REVIEW", "agent": "tester"},
        "stigmerig_task_fail": {"id": "TSK-LAT-1", "agent": "tester", "reason": "fail check"},
        "stigmerig_task_cancel": {"id": "TSK-LAT-1", "agent": "tester", "reason": "cancel check"},
        "stigmerig_task_defer": {"id": "TSK-LAT-1", "agent": "tester", "reason": "defer check"},
        "stigmerig_audit_log": {"task": "TSK-LAT-1", "action": "test_action", "agent": "tester", "status": "pass"},
        "stigmerig_board_sync": {},
        "stigmerig_secrets_scan": {"paths": ["docs/plan.md"]},
        "stigmerig_traps_scan": {},
        "stigmerig_traps_verify_receipt": {"file": "docs/receipt.json"},
        "stigmerig_health_diff": {},
        "stigmerig_needs_you": {},
        "stigmerig_press": {},
        "stigmerig_pushback_check": {"paths": ["docs/plan.md"]},
        "stigmerig_escalation_check": {"scope": "test"},
        "stigmerig_doctor": {},
        "stigmerig_policy_check": {},
        "stigmerig_policy_diff": {"profile": "solo"},
        "stigmerig_audit_summary": {},
        "stigmerig_audit_verify": {},
        "stigmerig_nist_report": {},
        "stigmerig_telemetry_budget": {},
        "stigmerig_telemetry_rbac": {},
        "stigmerig_telemetry_bundle": {"manifest": True},
        "stigmerig_telemetry_otel": {},
        "stigmerig_telemetry_bands": {},
        "stigmerig_telemetry_metrics": {},
        "stigmerig_telemetry_friction": {},
    }


def test_zero_child_stigmerig_spawns_across_all_36_core_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Calling all 36 CORE_CAPABILITIES tools via run_stdio_server spawns 0 child stigmerig processes."""
    repo, _rig_dir, config = _seed_rig(tmp_path / "repo_all_tools", admin_role=True, audit_rbac=False)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "admin")
    tool_args = _core_tool_minimal_args()
    core_names = [cap.name for cap in CORE_CAPABILITIES]
    assert len(core_names) == 36
    assert set(tool_args.keys()) == set(core_names)

    real_popen = subprocess.Popen
    stigmerig_spawns: list[list[str]] = []

    def _guarded_popen(args: Any, *popen_args: Any, **popen_kwargs: Any) -> Any:
        argv = [str(part) for part in args] if isinstance(args, (list, tuple)) else [str(args)]
        if _is_stigmerig_cli_argv(argv):
            stigmerig_spawns.append(argv)
            raise AssertionError(f"Unexpected child stigmerig spawn: {argv!r}")
        return real_popen(args, *popen_args, **popen_kwargs)

    monkeypatch.setattr(subprocess, "Popen", _guarded_popen)

    lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": name, "arguments": tool_args[name]},
            }
        )
        + "\n"
        for idx, name in enumerate(core_names, start=1)
    ]

    in_stream = _TimedInputStream(lines)
    out_stream = _TimedOutputStream()
    err_stream = _TimedOutputStream()

    rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)

    assert rc == 0
    assert stigmerig_spawns == []
    assert err_stream.getvalue() == ""

    responses = [json.loads(ln) for ln in out_stream.getvalue().splitlines() if ln.strip()]
    assert len(responses) == 36
    for idx, resp in enumerate(responses, start=1):
        assert resp["id"] == idx
        assert "error" not in resp, f"Tool {core_names[idx - 1]} returned JSON-RPC error: {resp}"
        assert "result" in resp
        assert isinstance(resp["result"]["isError"], bool)


@pytest.mark.serial
def test_persistent_warm_readonly_latency_p95(tmp_path: Path) -> None:
    """Measure persistent stdio session warm-up + 25 sequential read-only tools/call latencies."""
    # v0.22.0 defaults audit_rbac=True; buffered mcp_rbac_stats.json flushing is scoped to v0.23.0 Phase 3.
    _repo, _rig_dir, config = _seed_rig(tmp_path / "repo_latency", audit_rbac=False)

    warmup_calls: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-LAT-1"}),
    ]
    readonly_cycle: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-LAT-1"}),
    ]
    measured_calls = [readonly_cycle[i % len(readonly_cycle)] for i in range(25)]
    all_calls = warmup_calls + measured_calls

    lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            }
        )
        + "\n"
        for idx, (name, args) in enumerate(all_calls, start=1)
    ]

    in_stream = _TimedInputStream(lines)
    out_stream = _TimedOutputStream()
    err_stream = _TimedOutputStream()

    rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)

    assert rc == 0
    assert err_stream.getvalue() == ""
    assert len(in_stream.read_timestamps) == len(all_calls)
    assert len(out_stream.write_timestamps) == len(all_calls)

    responses = [json.loads(ln) for ln in out_stream.getvalue().splitlines() if ln.strip()]
    assert len(responses) == len(all_calls)
    for idx, resp in enumerate(responses, start=1):
        assert resp["id"] == idx
        assert "error" not in resp
        assert resp["result"]["isError"] is False

    latencies_ms = [
        (t_out - t_in) * 1000.0
        for t_in, t_out in zip(in_stream.read_timestamps[3:], out_stream.write_timestamps[3:])
    ]
    assert len(latencies_ms) == 25

    sorted_ms = sorted(latencies_ms)
    p50_ms = statistics.median(sorted_ms)
    p95_idx = min(len(sorted_ms) - 1, math.ceil(0.95 * len(sorted_ms)) - 1)
    p95_ms = sorted_ms[p95_idx]

    print(f"MCP persistent warm read-only latency (n={len(latencies_ms)}): p50={p50_ms:.3f}ms p95={p95_ms:.3f}ms")

    threshold_ms = float(os.environ.get("STIGMERIG_MCP_P95_MS", "5.0"))
    assert p95_ms <= threshold_ms, f"p95 latency {p95_ms:.3f}ms exceeded threshold {threshold_ms:.3f}ms"


def test_mcp_session_cache_reuse_invalidation_and_eof_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify _McpSessionCache reuse, rig.json mtime invalidation, and close() on stdio EOF."""
    _repo, rig_dir, config = _seed_rig(tmp_path / "repo_cache")
    rig_json = rig_dir / "rig.json"

    real_open_rig = mcp_server_mod._open_initialized_rig
    opened_handles: list[StigmeRigDB] = []
    closed_handles: list[StigmeRigDB] = []

    def _spy_open_rig(resolved_rig: Path) -> StigmeRigDB:
        rig = real_open_rig(resolved_rig)
        opened_handles.append(rig)
        real_close = rig.close

        def _spy_close() -> None:
            closed_handles.append(rig)
            real_close()

        monkeypatch.setattr(rig, "close", _spy_close)
        return rig

    monkeypatch.setattr(mcp_server_mod, "_open_initialized_rig", _spy_open_rig)

    # 1. Direct _McpSessionCache reuse and mtime invalidation
    cache = _McpSessionCache()
    handle_1 = cache.get_rig(rig_dir)
    handle_2 = cache.get_rig(rig_dir)
    assert handle_1 is handle_2
    assert len(opened_handles) == 1
    assert closed_handles == []

    stat_before = os.stat(rig_json)
    os.utime(rig_json, ns=(stat_before.st_atime_ns, stat_before.st_mtime_ns + 1_000_000_000))

    handle_3 = cache.get_rig(rig_dir)
    assert handle_3 is not handle_1
    assert len(opened_handles) == 2
    assert closed_handles == [handle_1]

    cache.close_all()
    assert closed_handles == [handle_1, handle_3]

    # 2. run_stdio_server reuses cached handle across calls and closes all handles on EOF
    opened_handles.clear()
    closed_handles.clear()

    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "stigmerig_task_list", "arguments": {}}}) + "\n",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stigmerig_task_get", "arguments": {"id": "TSK-LAT-1"}}}) + "\n",
    ]
    in_stream = _TimedInputStream(lines)
    out_stream = _TimedOutputStream()
    err_stream = _TimedOutputStream()

    rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)

    assert rc == 0
    assert err_stream.getvalue() == ""
    assert len(opened_handles) == 1
    assert closed_handles == [opened_handles[0]]
