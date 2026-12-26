"""Three-OS cold-process latency benchmark harness for stigmerig-cli."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shlex
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence

TASK_LIST_P50_LIMIT_MS = 45.0
TASK_LIST_P95_LIMIT_MS = 60.0
HELP_P50_LIMIT_MS = 20.0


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


def evaluate_hard_gate(wall_summary: dict[str, float], help_summary: dict[str, float]) -> dict[str, bool]:
    """Evaluate v0.19.0 release latency thresholds."""
    p50_ok = wall_summary["p50_ms"] <= TASK_LIST_P50_LIMIT_MS
    p95_ok = (
        wall_summary["p95_nearest_ms"] <= TASK_LIST_P95_LIMIT_MS
        and wall_summary["p95_linear_ms"] <= TASK_LIST_P95_LIMIT_MS
    )
    help_ok = help_summary["p50_ms"] <= HELP_P50_LIMIT_MS
    return {
        "task_list_p50_le_45ms": p50_ok,
        "task_list_p95_le_60ms": p95_ok,
        "help_p50_le_20ms": help_ok,
        "overall_pass": p50_ok and p95_ok and help_ok,
    }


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


def _measure_cmd(cmd: Sequence[str], runs: int, warmup: int, env: dict[str, str]) -> tuple[list[float], list[dict[str, float]]]:
    for _ in range(warmup):
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"warmup failed rc={proc.returncode}: {proc.stderr[:240]}")
    wall_ms: list[float] = []
    timings: list[dict[str, float]] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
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


def _run_benchmark(bin_cmd: Sequence[str], rig_dir: Path, runs: int, warmup: int) -> dict[str, Any]:
    base_env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "STIGMERIG_TIMING")}
    list_env = dict(base_env, STIGMERIG_TIMING="1")
    list_cmd = [*bin_cmd, "--rig-dir", str(rig_dir), "task", "list", "--json"]
    help_cmd = [*bin_cmd, "--help"]
    wall_ms, timings = _measure_cmd(list_cmd, runs, warmup, list_env)
    help_ms, _ = _measure_cmd(help_cmd, runs, warmup, base_env)
    wall_summary = summarize_samples(wall_ms)
    help_summary = summarize_samples(help_ms)
    gate = evaluate_hard_gate(wall_summary, help_summary)
    return {
        "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runs": runs,
        "warmup": warmup,
        "hard_gate": gate,
        "task_list_wall": wall_summary,
        "help_wall": help_summary,
        "phases": _summarize_phases(wall_ms, timings),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for cold-process Rust CLI latency benchmarks."""
    parser = argparse.ArgumentParser(description="StigmeRig Rust core latency benchmark harness")
    parser.add_argument("--bin", dest="bin_path", required=True, help="Path or command for stigmerig-cli")
    parser.add_argument("--rig-dir", dest="rig_dir", default=None, help="Optional existing WAL .stigmerig directory")
    parser.add_argument("--runs", type=int, default=30, help="Measured cold-process runs (default 30)")
    parser.add_argument("--warmup", type=int, default=3, help="Discarded warmup runs (default 3)")
    parser.add_argument("--out-json", dest="out_json", default=None, help="Optional output JSON report path")
    args = parser.parse_args(argv)
    bin_cmd = _resolve_cmd(args.bin_path)
    if args.rig_dir:
        report = _run_benchmark(bin_cmd, Path(args.rig_dir), args.runs, args.warmup)
    else:
        with tempfile.TemporaryDirectory(prefix="stigmerig-bench-") as tmp:
            rig_dir = Path(tmp) / ".stigmerig"
            _seed_50_task_rig(rig_dir)
            report = _run_benchmark(bin_cmd, rig_dir, args.runs, args.warmup)
    text = json.dumps(report, indent=2) + "\n"
    if args.out_json:
        Path(args.out_json).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if report["hard_gate"]["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
