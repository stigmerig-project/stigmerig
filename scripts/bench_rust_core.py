"""Three-OS cold-process latency benchmark harness for stigmerig-cli."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

TASK_LIST_P50_LIMIT_MS = 25.0
TASK_LIST_P95_LIMIT_MS = 60.0
HELP_P50_LIMIT_MS = 20.0
GUIDE_P50_LIMIT_MS = 20.0
REFOCUS_P50_LIMIT_MS = 25.0
GATE_P50_LIMIT_MS = 35.0
GATE_P95_LIMIT_MS = 60.0
REDOS_LIMIT_MS = 5.0
HOOK_PRETOOL_P50_LIMIT_MS = 35.0
REFOCUS_TASK_P50_LIMIT_MS = 400.0
_HOOK_SAFE_STDIN = '{"tool_name":"Write","tool_input":{"file_path":"src/app.py"}}\n'


def percentile_nearest(values: Sequence[float], pct: float) -> float:
    """Return nearest-rank percentile rounded to 3 decimal places."""
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def percentile_linear(values: Sequence[float], pct: float) -> float:
    """Return linearly interpolated percentile rounded to 3 decimal places."""
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(ordered[int(k)], 3)
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo), 3)


def summarize_samples(values: Sequence[float]) -> dict[str, float]:
    """Summarize latency samples with min, p50, mean, stdev, p95, and max."""
    return {
        "min_ms": round(min(values), 3),
        "p50_ms": round(statistics.median(values), 3),
        "mean_ms": round(statistics.mean(values), 3),
        "stdev_ms": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
        "p95_nearest_ms": percentile_nearest(values, 95.0),
        "p95_linear_ms": percentile_linear(values, 95.0),
        "max_ms": round(max(values), 3),
    }


def _p95_within(summary: dict[str, float], limit_ms: float) -> bool:
    return (
        summary["p95_nearest_ms"] <= limit_ms
        and summary["p95_linear_ms"] <= limit_ms
    )


def _apply_v12_gates(
    out: dict[str, bool],
    overall: bool,
    extra_gates: dict[str, dict[str, float] | None],
) -> bool:
    hook_pretool = extra_gates.get("hook_pretool_summary")
    if hook_pretool is not None:
        hook_ok = hook_pretool["p50_ms"] <= HOOK_PRETOOL_P50_LIMIT_MS
        out["hook_pretool_p50_le_35ms"] = hook_ok
        overall = overall and hook_ok
    refocus_task = extra_gates.get("refocus_task_summary")
    if refocus_task is not None:
        rt_ok = refocus_task["p50_ms"] <= REFOCUS_TASK_P50_LIMIT_MS
        out["refocus_task_p50_le_400ms"] = rt_ok
        overall = overall and rt_ok
    return overall


def evaluate_hard_gate(
    wall_summary: dict[str, float],
    help_summary: dict[str, float],
    gate_summary: dict[str, float] | None = None,
    redos_timings_ms: dict[str, float] | None = None,
    guide_summary: dict[str, float] | None = None,
    refocus_summary: dict[str, float] | None = None,
    **extra_gates: dict[str, float] | None,
) -> dict[str, bool]:
    """Evaluate v1.0.0 GA release latency thresholds and legacy keys."""
    p50_ok = wall_summary["p50_ms"] <= TASK_LIST_P50_LIMIT_MS
    p95_ok = _p95_within(wall_summary, TASK_LIST_P95_LIMIT_MS)
    help_ok = help_summary["p50_ms"] <= HELP_P50_LIMIT_MS
    out: dict[str, bool] = {
        "task_list_p50_le_25ms": p50_ok,
        "task_list_p50_le_45ms": wall_summary["p50_ms"] <= 45.0,
        "task_list_p95_le_60ms": p95_ok,
        "help_p50_le_20ms": help_ok,
    }
    overall = p50_ok and p95_ok and help_ok
    if guide_summary is not None:
        guide_ok = guide_summary["p50_ms"] <= GUIDE_P50_LIMIT_MS
        out["guide_p50_le_20ms"] = guide_ok
        overall = overall and guide_ok
    if refocus_summary is not None:
        refocus_ok = refocus_summary["p50_ms"] <= REFOCUS_P50_LIMIT_MS
        out["refocus_p50_le_25ms"] = refocus_ok
        overall = overall and refocus_ok
    if gate_summary is not None:
        g_p50 = gate_summary["p50_ms"] <= GATE_P50_LIMIT_MS
        g_p95 = _p95_within(gate_summary, GATE_P95_LIMIT_MS)
        out["gate_changed_p50_le_35ms"] = g_p50
        out["gate_changed_p50_le_45ms"] = gate_summary["p50_ms"] <= 45.0
        out["gate_changed_p95_le_60ms"] = g_p95
        overall = overall and g_p50 and g_p95
    if redos_timings_ms is not None:
        r_ok = all(ms < REDOS_LIMIT_MS for ms in redos_timings_ms.values())
        out["redos_under_5ms"] = r_ok
        overall = overall and r_ok
    overall = _apply_v12_gates(out, overall, extra_gates)
    out["overall_pass"] = overall
    return out


def _seed_gate_fixture_repo(repo_dir: Path) -> Path:
    """Seed a temp git repo with linear-only traps and a modified non-Python Go file."""
    rig_dir = repo_dir / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    go_file = repo_dir / "sample.go"
    go_file.write_text("package main\nfunc Ok() int { return 1 }\n", encoding="utf-8")
    traps = {
        "traps": [{
            "id": "TRAP-BENCH-1",
            "title": "Bench linear trap",
            "domain": "go",
            "forbidden": "BAD_BENCH",
            "remediation": "Use GOOD_BENCH instead",
            "trigger_pattern": r"\bBAD_BENCH\b",
            "target_globs": ["*.go"],
            "match_mode": "line",
            "status": "promoted",
        }]
    }
    (rig_dir / "traps.json").write_text(json.dumps(traps), encoding="utf-8")
    for args in (
        ["init", "-q"],
        ["config", "user.email", "bench@stigmerig.local"],
        ["config", "user.name", "Bench"],
        ["add", "sample.go"],
        ["commit", "-q", "-m", "seed"],
    ):
        proc = subprocess.run(["git", *args], cwd=str(repo_dir), capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"git {args[0]} failed: {proc.stderr[:160]}")
    go_file.write_text("package main\n// warm bench edit\nfunc Ok() int { return 1 }\n", encoding="utf-8")
    return rig_dir


def _measure_redos_fixtures(bin_cmd: Sequence[str], base_env: dict[str, str]) -> dict[str, float]:
    """Measure warmed linear-time DFA execution against 100 KB pathological fixtures."""
    patterns = ("(a+)+$", "([a-zA-Z]+)*$", "(a|aa)+$")
    timings: dict[str, float] = {}
    timing_env = dict(base_env, STIGMERIG_TIMING="1")
    with tempfile.TemporaryDirectory(prefix="stigmerig-redos-bench-") as tmp:
        root = Path(tmp)
        rig_dir = root / ".stigmerig"
        rig_dir.mkdir(parents=True, exist_ok=True)
        (root / "input.txt").write_text("a" * 100_000 + "!", encoding="utf-8")
        for idx, pat in enumerate(patterns):
            traps = {"traps": [{"id": f"TRAP-REDOS-{idx}", "trigger_pattern": pat, "status": "promoted"}]}
            (rig_dir / "traps.json").write_text(json.dumps(traps), encoding="utf-8")
            cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "traps", "scan", "--root", str(root), "--json"]
            subprocess.run(cmd, env=timing_env, capture_output=True, text=True, check=False)
            t0 = time.perf_counter_ns()
            proc = subprocess.run(cmd, env=timing_env, capture_output=True, text=True, check=False)
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            if proc.returncode not in (0, 1):
                raise RuntimeError(f"redos fixture failed rc={proc.returncode}")
            stderr_lines = [ln for ln in (proc.stderr or "").splitlines() if ln.strip().startswith("{")]
            if stderr_lines:
                parsed = json.loads(stderr_lines[-1])
                elapsed = float(parsed.get("traps_scan_internal_ms", elapsed))
            timings[pat] = round(elapsed, 3)
    return timings


def _resolve_default_bin() -> list[str]:
    """Auto-resolve stigmerig-cli from release, wheel, STIGMERIG_BIN, or PATH."""
    repo_root = Path(__file__).resolve().parents[1]
    exe_names = ("stigmerig-cli.exe", "stigmerig-cli") if os.name == "nt" else ("stigmerig-cli", "stigmerig-cli.exe")
    candidates: list[Path] = [
        *(repo_root / "target" / "release" / name for name in exe_names),
        *(repo_root / "src" / "stigmerig" / "_bin" / name for name in exe_names),
    ]
    env_bin = os.environ.get("STIGMERIG_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate)]
    found = shutil.which("stigmerig-cli")
    if found:
        return [found]
    raise FileNotFoundError("Could not locate stigmerig-cli; pass --bin or set STIGMERIG_BIN")


def _resolve_cmd(raw: str) -> list[str]:
    text = raw.strip()
    if Path(text).is_file():
        return [text]
    return shlex.split(text, posix=(os.name != "nt"))


def _seed_50_task_rig(rig_dir: Path) -> None:
    src_dir = Path(__file__).resolve().parents[1] / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    from stigmerig.db import StigmeRigDB

    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    for idx in range(50):
        rig.create_task(f"TSK-BENCH-{idx:03d}", f"Benchmark task {idx}")


def _seed_single_task_rig(rig_dir: Path, task_id: str = "TSK-BENCH-1") -> None:
    src_dir = Path(__file__).resolve().parents[1] / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))
    from stigmerig.db import StigmeRigDB

    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task(task_id, "Benchmark refocus task")


def _measure_cmd(
    cmd: Sequence[str],
    runs: int,
    warmup: int,
    env: dict[str, str],
    stdin_text: str | None = None,
) -> tuple[list[float], list[dict[str, float]]]:
    for _ in range(warmup):
        proc = subprocess.run(cmd, input=stdin_text, env=env, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"warmup failed rc={proc.returncode}: {proc.stderr[:240]}")
    wall_ms: list[float] = []
    timings: list[dict[str, float]] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        proc = subprocess.run(cmd, input=stdin_text, env=env, capture_output=True, text=True, check=False)
        elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
        if proc.returncode != 0:
            raise RuntimeError(f"run failed rc={proc.returncode}: {proc.stderr[:240]}")
        wall_ms.append(round(elapsed, 3))
        if env.get("STIGMERIG_TIMING") == "1" and proc.stderr.strip():
            last_line = proc.stderr.strip().splitlines()[-1]
            if last_line.startswith("{") and last_line.endswith("}"):
                timings.append(json.loads(last_line))
    return wall_ms, timings


def _summarize_phases(wall_ms: Sequence[float], timings: Sequence[dict[str, float]]) -> dict[str, Any]:
    if not timings:
        return {}
    keys = ("startup_parse_ms", "sqlite_open_query_ms", "json_serialize_ms", "internal_total_ms")
    out: dict[str, Any] = {}
    for key in keys:
        vals = [float(t[key]) for t in timings if key in t]
        if vals:
            out[key.removesuffix("_ms")] = summarize_samples(vals)
    spawn = [round(w - float(t["internal_total_ms"]), 3) for w, t in zip(wall_ms, timings) if "internal_total_ms" in t]
    if spawn:
        out["os_spawn_overhead"] = summarize_samples(spawn)
    return out


def _build_spawn_decomposition(phases: dict[str, Any]) -> dict[str, Any]:
    """Log OS spawn overhead and in-process startup parse separately."""
    out: dict[str, Any] = {}
    if "os_spawn_overhead" in phases:
        out["os_spawn_overhead"] = phases["os_spawn_overhead"]
    if "startup_parse" in phases:
        out["in_process_parse"] = phases["startup_parse"]
    return out


def _measure_v12_commands(
    bin_cmd: Sequence[str],
    rig_dir: Path,
    runs: int,
    warmup: int,
    base_env: dict[str, str],
) -> tuple[dict[str, float], dict[str, float]]:
    hook_cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "hook", "pre-tool", "--client", "claude", "--json"]
    hook_ms, _ = _measure_cmd(hook_cmd, runs, warmup, base_env, stdin_text=_HOOK_SAFE_STDIN)
    with tempfile.TemporaryDirectory(prefix="stigmerig-refocus-bench-") as rt_tmp:
        rt_rig = Path(rt_tmp) / ".stigmerig"
        _seed_single_task_rig(rt_rig, "TSK-BENCH-1")
        rt_cmd = [*bin_cmd, "--rig-dir", str(rt_rig), "refocus", "--task", "TSK-BENCH-1", "--json"]
        rt_ms, _ = _measure_cmd(rt_cmd, runs, warmup, base_env)
    return summarize_samples(hook_ms), summarize_samples(rt_ms)


def _run_benchmark(bin_cmd: Sequence[str], rig_dir: Path, runs: int, warmup: int) -> dict[str, Any]:
    base_env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "STIGMERIG_TIMING")}
    list_env = dict(base_env, STIGMERIG_TIMING="1")
    help_cmd = [*bin_cmd, "--help"]
    guide_cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "guide", "--tier", "L1"]
    refocus_cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "refocus", "--no-git"]
    list_cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "task", "list", "--json"]
    help_ms, _ = _measure_cmd(help_cmd, runs, warmup, base_env)
    guide_ms, _ = _measure_cmd(guide_cmd, runs, warmup, base_env)
    refocus_ms, _ = _measure_cmd(refocus_cmd, runs, warmup, base_env)
    wall_ms, timings = _measure_cmd(list_cmd, runs, warmup, list_env)
    hook_pretool_summary, refocus_task_summary = _measure_v12_commands(
        bin_cmd, rig_dir, runs, warmup, base_env
    )
    with tempfile.TemporaryDirectory(prefix="stigmerig-gate-bench-") as gate_tmp:
        gate_rig = _seed_gate_fixture_repo(Path(gate_tmp))
        gate_cmd = [*bin_cmd, "--rig-dir", str(gate_rig), "gate", "--changed", "--json"]
        gate_ms, _ = _measure_cmd(gate_cmd, runs, warmup, base_env)
    redos_ms = _measure_redos_fixtures(bin_cmd, base_env)
    wall_summary = summarize_samples(wall_ms)
    help_summary = summarize_samples(help_ms)
    guide_summary = summarize_samples(guide_ms)
    refocus_summary = summarize_samples(refocus_ms)
    gate_summary = summarize_samples(gate_ms)
    phases = _summarize_phases(wall_ms, timings)
    gate = evaluate_hard_gate(
        wall_summary,
        help_summary,
        gate_summary,
        redos_ms,
        guide_summary,
        refocus_summary,
        hook_pretool_summary=hook_pretool_summary,
        refocus_task_summary=refocus_task_summary,
    )
    return {
        "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runs": runs,
        "warmup": warmup,
        "hard_gate": gate,
        "task_list_wall": wall_summary,
        "help_wall": help_summary,
        "guide_wall": guide_summary,
        "refocus_wall": refocus_summary,
        "hook_pretool_wall": hook_pretool_summary,
        "refocus_task_wall": refocus_task_summary,
        "gate_changed_warm_wall": gate_summary,
        "redos_fixture_ms": redos_ms,
        "phases": phases,
        "spawn_decomposition": _build_spawn_decomposition(phases),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for cold-process Rust CLI latency benchmarks."""
    parser = argparse.ArgumentParser(description="StigmeRig Rust core latency benchmark harness")
    parser.add_argument("--bin", dest="bin_path", default=None, help="Optional path or command for stigmerig-cli")
    parser.add_argument("--rig-dir", dest="rig_dir", default=None, help="Optional existing WAL .stigmerig directory")
    parser.add_argument("--runs", type=int, default=30, help="Measured cold-process runs (default 30)")
    parser.add_argument("--warmup", type=int, default=3, help="Discarded warmup runs (default 3)")
    parser.add_argument("--out-json", dest="out_json", default=None, help="Optional output JSON report path")
    args = parser.parse_args(argv)
    bin_cmd = _resolve_cmd(args.bin_path) if args.bin_path else _resolve_default_bin()
    if args.rig_dir:
        report = _run_benchmark(bin_cmd, Path(args.rig_dir), args.runs, args.warmup)
    else:
        with tempfile.TemporaryDirectory(prefix="stigmerig-bench-") as tmp:
            rig_dir = Path(tmp) / ".stigmerig"
            _seed_50_task_rig(rig_dir)
            report = _run_benchmark(bin_cmd, rig_dir, args.runs, args.warmup)
    text = json.dumps(report, indent=2) + "\n"
    if args.out_json:
        out_path = Path(args.out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["hard_gate"]["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
