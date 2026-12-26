"""Tests for scripts/bench_rust_core.py percentile math and threshold gating."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import pytest

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "bench_rust_core.py"


def _load_module() -> object:
    spec = importlib.util.spec_from_file_location("bench_rust_core", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bench_rust_core"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_percentile_math_and_summary() -> None:
    mod = _load_module()
    vals = [float(i) for i in range(1, 21)]
    assert mod.percentile_nearest(vals, 95.0) == 19.0
    assert mod.percentile_linear(vals, 95.0) == 19.05
    summary = mod.summarize_samples(vals)
    assert summary["min_ms"] == 1.0
    assert summary["max_ms"] == 20.0
    assert summary["p50_ms"] == 10.5


def test_threshold_gate_fails_on_simulated_miss() -> None:
    mod = _load_module()
    good_wall = {"p50_ms": 18.0, "p95_nearest_ms": 27.0, "p95_linear_ms": 26.5}
    good_help = {"p50_ms": 14.5}
    assert mod.evaluate_hard_gate(good_wall, good_help)["overall_pass"] is True

    bad_wall = {"p50_ms": 46.0, "p95_nearest_ms": 27.0, "p95_linear_ms": 26.5}
    assert mod.evaluate_hard_gate(bad_wall, good_help)["overall_pass"] is False

    bad_help = {"p50_ms": 21.0}
    assert mod.evaluate_hard_gate(good_wall, bad_help)["overall_pass"] is False


def test_main_exits_nonzero_on_slow_binary(tmp_path: Path) -> None:
    mod = _load_module()
    slow = tmp_path / "slow_bin.py"
    slow.write_text(
        "import sys, time\n"
        "time.sleep(0.06)\n"
        "print('[]')\n",
        encoding="utf-8",
    )
    out_json = tmp_path / "bench.json"
    rc = mod.main([
        "--bin", f"{sys.executable} {slow}",
        "--runs", "2",
        "--warmup", "1",
        "--out-json", str(out_json),
    ])
    assert rc == 1
    assert out_json.is_file()
