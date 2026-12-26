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
    """Measure persistent stdio session 20 warm-up + 200 sequential read-only tools/call latencies."""
    # v0.22.0 defaults audit_rbac=True; buffered mcp_rbac_stats.json flushing is scoped to v0.23.0 Phase 3.
    _repo, _rig_dir, config = _seed_rig(tmp_path / "repo_latency", audit_rbac=False)

    readonly_cycle: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-LAT-1"}),
    ]
    warmup_calls = [readonly_cycle[i % len(readonly_cycle)] for i in range(20)]
    measured_calls = [readonly_cycle[i % len(readonly_cycle)] for i in range(200)]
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
        for t_in, t_out in zip(in_stream.read_timestamps[20:], out_stream.write_timestamps[20:])
    ]
    assert len(latencies_ms) == 200

    sorted_ms = sorted(latencies_ms)
    p50_ms = statistics.median(sorted_ms)
    p95_idx = min(len(sorted_ms) - 1, math.ceil(0.95 * len(sorted_ms)) - 1)
    p95_ms = sorted_ms[p95_idx]

    print(f"MCP persistent warm read-only latency (n={len(latencies_ms)}): p50={p50_ms:.3f}ms p95={p95_ms:.3f}ms")

    threshold_ms = float(os.environ.get("STIGMERIG_MCP_P95_MS", "5.0"))
    assert p95_ms <= threshold_ms, f"p95 latency {p95_ms:.3f}ms exceeded threshold {threshold_ms:.3f}ms"


def _summarize_ns(values_ns: list[int]) -> dict[str, float]:
    """Compute mean, p50, p95, and max in milliseconds from nanosecond samples."""
    if not values_ns:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    sorted_ms = sorted(v / 1_000_000.0 for v in values_ns)
    p95_idx = min(len(sorted_ms) - 1, math.ceil(0.95 * len(sorted_ms)) - 1)
    return {
        "mean_ms": round(statistics.mean(sorted_ms), 4),
        "p50_ms": round(statistics.median(sorted_ms), 4),
        "p95_ms": round(sorted_ms[p95_idx], 4),
        "max_ms": round(sorted_ms[-1], 4),
    }


def _summarize_ms(values_ms: list[float]) -> dict[str, float]:
    """Compute mean, p50, p95, and max in milliseconds from float ms samples."""
    if not values_ms:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0}
    sorted_ms = sorted(values_ms)
    p95_idx = min(len(sorted_ms) - 1, math.ceil(0.95 * len(sorted_ms)) - 1)
    return {
        "mean_ms": round(statistics.mean(sorted_ms), 4),
        "p50_ms": round(statistics.median(sorted_ms), 4),
        "p95_ms": round(sorted_ms[p95_idx], 4),
        "max_ms": round(sorted_ms[-1], 4),
    }


class _TimedJsonProxy:
    """Proxy for stdlib json module inside mcp_server to measure json.loads nanoseconds."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def loads(self, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        try:
            return json.loads(*args, **kwargs)
        finally:
            idx = self._state.get("rec_idx")
            if idx is not None:
                self._state["records"][idx]["json_parse_ns"] += time.perf_counter_ns() - t0

    def __getattr__(self, name: str) -> Any:
        return getattr(json, name)


_PROFILE_STAGE_KEYS = (
    "json_parse_ns",
    "rbac_authorize_ns",
    "resolve_rig_dir_ns",
    "build_argv_ns",
    "rbac_stats_io_ns",
    "cache_fingerprint_ns",
    "inproc_dispatch_ns",
    "json_serialize_ns",
)


class _IndexedInputStream(_TimedInputStream):
    """Input stream that maps lines after warmup_n to sample record indices."""

    def __init__(self, lines: list[str], state: dict[str, Any], warmup_n: int) -> None:
        super().__init__(lines)
        self._state = state
        self._warmup_n = warmup_n

    def readline(self, size: int = -1) -> str:
        line = super().readline(size)
        if not line:
            self._state["rec_idx"] = None
            return ""
        idx = self._state["seen"]
        self._state["seen"] = idx + 1
        self._state["rec_idx"] = (idx - self._warmup_n) if idx >= self._warmup_n else None
        return line


def _wrap_stage_timer(
    monkeypatch: pytest.MonkeyPatch,
    obj: Any,
    attr: str,
    bucket: str,
    state: dict[str, Any],
) -> None:
    """Wrap a function attribute to accumulate elapsed nanoseconds into state['records']."""
    orig = getattr(obj, attr)

    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        try:
            return orig(*args, **kwargs)
        finally:
            idx = state.get("rec_idx")
            if idx is not None:
                state["records"][idx][bucket] += time.perf_counter_ns() - t0

    monkeypatch.setattr(obj, attr, _wrapped)


def _wrap_list_timer(
    monkeypatch: pytest.MonkeyPatch,
    obj: Any,
    attr: str,
    bucket_list: list[int],
    state: dict[str, Any],
    predicate: Any = None,
) -> None:
    """Wrap a function attribute to append elapsed nanoseconds to bucket_list when active."""
    orig = getattr(obj, attr)

    def _timed(*args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        try:
            return orig(*args, **kwargs)
        finally:
            if state.get("rec_idx") is not None and (predicate is None or predicate(*args, **kwargs)):
                bucket_list.append(time.perf_counter_ns() - t0)

    monkeypatch.setattr(obj, attr, _timed)


def _install_stage_timers(monkeypatch: pytest.MonkeyPatch, state: dict[str, Any]) -> None:
    """Install monkeypatched stage, dispatch, and rig.json read timers for profiling."""
    from stigmerig import db as db_mod
    from stigmerig import guide as guide_mod
    from stigmerig import safe_io as safe_io_mod

    monkeypatch.setattr(mcp_server_mod, "json", _TimedJsonProxy(state))
    for attr, bucket in (
        ("evaluate_tool_access", "rbac_authorize_ns"),
        ("resolve_safe_rig_dir", "resolve_rig_dir_ns"),
        ("build_argv", "build_argv_ns"),
        ("_record_mcp_rbac_decision", "rbac_stats_io_ns"),
        ("_rig_fingerprint", "cache_fingerprint_ns"),
        ("_write_jsonrpc", "json_serialize_ns"),
    ):
        _wrap_stage_timer(monkeypatch, mcp_server_mod, attr, bucket, state)

    orig_dispatch = mcp_server_mod._dispatch_inprocess

    def _timed_dispatch(tool_name: str, *args: Any, **kwargs: Any) -> Any:
        t0 = time.perf_counter_ns()
        try:
            return orig_dispatch(tool_name, *args, **kwargs)
        finally:
            dt = time.perf_counter_ns() - t0
            idx = state.get("rec_idx")
            if idx is not None:
                state["records"][idx]["inproc_dispatch_ns"] += dt
                state["per_tool_ns"].setdefault(tool_name, []).append(dt)

    monkeypatch.setattr(mcp_server_mod, "_dispatch_inprocess", _timed_dispatch)
    rig_reads = state["rig_reads"]
    _wrap_list_timer(
        monkeypatch,
        safe_io_mod,
        "read_regular_nonlink_json",
        rig_reads["disk_ns"],
        state,
        predicate=lambda path, *_a, **_kw: Path(path).name == "rig.json",
    )
    _wrap_list_timer(monkeypatch, guide_mod, "_load_guide_policy", rig_reads["guide_ns"], state)
    _wrap_list_timer(monkeypatch, db_mod.StigmeRigDB, "_load_rig_config", rig_reads["db_cfg_ns"], state)


def _run_profile_calls(
    config: GuardConfig,
    lines: list[str],
    state: dict[str, Any],
    warmup_n: int,
) -> list[float]:
    """Execute the JSON-RPC call stream and return measured per-call latencies in ms."""
    in_stream = _IndexedInputStream(lines, state, warmup_n)
    out_stream = _TimedOutputStream()
    err_stream = _TimedOutputStream()
    rc = run_stdio_server(config, stdin=in_stream, stdout=out_stream, stderr=err_stream)
    assert rc == 0
    assert err_stream.getvalue() == ""
    return [
        (t_out - t_in) * 1000.0
        for t_in, t_out in zip(in_stream.read_timestamps[warmup_n:], out_stream.write_timestamps[warmup_n:])
    ]


def _summarize_samples(
    audit_rbac: bool,
    total_ms: list[float],
    state: dict[str, Any],
) -> dict[str, Any]:
    """Aggregate per-stage, per-tool, and removable latency statistics."""
    records = state["records"]
    per_tool_ns = state["per_tool_ns"]
    rig_reads = state["rig_reads"]
    stages_summary = {
        k[:-3] + "_ms": _summarize_ns([rec[k] for rec in records])
        for k in _PROFILE_STAGE_KEYS
    }
    removable_keys = ("resolve_rig_dir_ns", "build_argv_ns", "rbac_stats_io_ns", "cache_fingerprint_ns")
    removable_per_call = [sum(rec[k] for k in removable_keys) for rec in records]
    removable_per_call_summary = _summarize_ns(removable_per_call)
    return {
        "audit_rbac": audit_rbac,
        "total_ms": _summarize_ms(total_ms),
        "stages": stages_summary,
        "inproc_by_tool_ms": {name: _summarize_ns(vals) for name, vals in per_tool_ns.items()},
        "rig_json_reads": {
            "disk_read_count": len(rig_reads["disk_ns"]),
            "disk_read_ms": _summarize_ns(rig_reads["disk_ns"]),
            "guide_policy_load_count": len(rig_reads["guide_ns"]),
            "guide_policy_load_ms": _summarize_ns(rig_reads["guide_ns"]),
            "db_load_rig_config_count": len(rig_reads["db_cfg_ns"]),
            "db_load_rig_config_ms": _summarize_ns(rig_reads["db_cfg_ns"]),
        },
        "removable_per_call_ms": removable_per_call_summary,
        "removable_per_call_p95_ms": removable_per_call_summary["p95_ms"],
        "removable_sum_of_p95_ms": round(sum(stages_summary[k[:-3] + "_ms"]["p95_ms"] for k in removable_keys), 4),
        "removable_sum_of_p50_ms": round(sum(stages_summary[k[:-3] + "_ms"]["p50_ms"] for k in removable_keys), 4),
        "removable_sum_of_mean_ms": round(sum(stages_summary[k[:-3] + "_ms"]["mean_ms"] for k in removable_keys), 4),
    }


def _profile_mcp_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    audit_rbac: bool,
) -> dict[str, Any]:
    """Profile 20 warmup + 200 measured read-only MCP calls across internal stages."""
    _repo, _rig_dir, config = _seed_rig(tmp_path / f"repo_profile_{audit_rbac}", audit_rbac=audit_rbac)
    readonly_cycle: list[tuple[str, dict[str, Any]]] = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-LAT-1"}),
    ]
    warmup_n, sample_n = 20, 200
    all_calls = [readonly_cycle[i % len(readonly_cycle)] for i in range(warmup_n + sample_n)]
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": n, "arguments": a}}) + "\n"
        for idx, (n, a) in enumerate(all_calls, start=1)
    ]

    state: dict[str, Any] = {
        "seen": 0,
        "rec_idx": None,
        "records": [{k: 0 for k in _PROFILE_STAGE_KEYS} for _ in range(sample_n)],
        "per_tool_ns": {n: [] for n, _ in readonly_cycle},
        "rig_reads": {"disk_ns": [], "guide_ns": [], "db_cfg_ns": []},
    }
    _install_stage_timers(monkeypatch, state)
    total_ms = _run_profile_calls(config, lines, state, warmup_n)
    assert len(total_ms) == sample_n
    return _summarize_samples(audit_rbac, total_ms, state)


def _select_profile_output_path(repo_root: Path) -> Path:
    """Preserve p1-latency-profile.json once written; write subsequent runs to p3-latency-profile.json."""
    ev_dir = repo_root / "evidence" / "v023"
    ev_dir.mkdir(parents=True, exist_ok=True)
    p1_path = ev_dir / "p1-latency-profile.json"
    return (ev_dir / "p3-latency-profile.json") if p1_path.exists() else p1_path


@pytest.mark.serial
def test_mcp_stage_latency_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Profile per-stage latencies for audit_rbac=True and False and persist evidence JSON."""
    prof_true = _profile_mcp_session(tmp_path, monkeypatch, audit_rbac=True)
    prof_false = _profile_mcp_session(tmp_path, monkeypatch, audit_rbac=False)

    delta_p95 = round(prof_true["total_ms"]["p95_ms"] - prof_false["total_ms"]["p95_ms"], 4)
    delta_p50 = round(prof_true["total_ms"]["p50_ms"] - prof_false["total_ms"]["p50_ms"], 4)

    payload: dict[str, Any] = {
        "samples": 200,
        "warmup": 20,
        "audit_rbac_true": prof_true,
        "audit_rbac_false": prof_false,
        "audit_rbac_delta_p95_ms": delta_p95,
        "audit_rbac_delta_p50_ms": delta_p50,
        "removable_stages_p95_ms": prof_true["removable_per_call_p95_ms"],
        "removable_sum_of_p95_ms": prof_true["removable_sum_of_p95_ms"],
        "removable_per_call_p95_ms": prof_true["removable_per_call_p95_ms"],
    }

    repo_root = Path(__file__).resolve().parents[1]
    out_path = _select_profile_output_path(repo_root)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    assert out_path.is_file()
    assert payload["samples"] == 200
    assert payload["warmup"] == 20
    assert prof_true["total_ms"]["p95_ms"] > 0.0
    assert prof_false["total_ms"]["p95_ms"] > 0.0


def test_mcp_rbac_stats_eof_flush_and_sync_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify mcp_rbac_stats.json flushes on EOF and writes immediately before EOF under STIGMERIG_MCP_STATS_FLUSH=sync."""
    calls = [
        ("stigmerig_guide", {"tier": "L1"}),
        ("stigmerig_task_list", {}),
        ("stigmerig_task_get", {"id": "TSK-LAT-1"}),
    ]
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": n, "arguments": a}}) + "\n"
        for idx, (n, a) in enumerate(calls, start=1)
    ]

    # 1. Default audit_rbac=True flushes allow == 3 by EOF
    monkeypatch.delenv("STIGMERIG_MCP_STATS_FLUSH", raising=False)
    _repo_eof, rig_eof, cfg_eof = _seed_rig(tmp_path / "repo_eof_flush", audit_rbac=True)
    rc_eof = run_stdio_server(
        cfg_eof,
        stdin=_TimedInputStream(lines),
        stdout=_TimedOutputStream(),
        stderr=_TimedOutputStream(),
    )
    assert rc_eof == 0
    stats_eof = rig_eof / "mcp_rbac_stats.json"
    assert stats_eof.is_file()
    data_eof = json.loads(stats_eof.read_text(encoding="utf-8"))
    assert data_eof["allow"] == 3

    # 2. STIGMERIG_MCP_STATS_FLUSH=sync writes mcp_rbac_stats.json immediately after each call before EOF
    monkeypatch.setenv("STIGMERIG_MCP_STATS_FLUSH", "sync")
    _repo_sync, rig_sync, cfg_sync = _seed_rig(tmp_path / "repo_sync_flush", audit_rbac=True)
    stats_sync = rig_sync / "mcp_rbac_stats.json"
    pre_eof_allow_counts: list[int] = []

    class _SyncProbeInputStream(_TimedInputStream):
        def readline(self, size: int = -1) -> str:
            if self._idx > 0 and stats_sync.is_file():
                pre_eof_allow_counts.append(int(json.loads(stats_sync.read_text(encoding="utf-8"))["allow"]))
            return super().readline(size)

    rc_sync = run_stdio_server(
        cfg_sync,
        stdin=_SyncProbeInputStream(lines),
        stdout=_TimedOutputStream(),
        stderr=_TimedOutputStream(),
    )
    assert rc_sync == 0
    assert pre_eof_allow_counts == [1, 2, 3]
    assert json.loads(stats_sync.read_text(encoding="utf-8"))["allow"] == 3


def _install_rig_lifecycle_spy(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[StigmeRigDB], list[StigmeRigDB]]:
    """Spy on _open_initialized_rig and handle.close() calls."""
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
    return opened_handles, closed_handles


def test_mcp_session_cache_reuse_invalidation_and_eof_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify _McpSessionCache reuse, rig.json mtime invalidation, and close() on stdio EOF."""
    _repo, rig_dir, config = _seed_rig(tmp_path / "repo_cache")
    rig_json = rig_dir / "rig.json"
    opened_handles, closed_handles = _install_rig_lifecycle_spy(monkeypatch)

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
