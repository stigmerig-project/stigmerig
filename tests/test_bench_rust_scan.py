"""Tests for bench_rust_core.py gate latency and ReDoS threshold gates."""

from __future__ import annotations

import importlib.util
from pathlib import Path


def _load_bench():
    path = Path(__file__).resolve().parents[1] / "scripts" / "bench_rust_core.py"
    spec = importlib.util.spec_from_file_location("bench_rust_core", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_evaluate_hard_gate_passes_within_budgets() -> None:
    bench = _load_bench()
    ok_summary = {"p50_ms": 20.0, "p95_nearest_ms": 30.0, "p95_linear_ms": 29.0}
    help_ok = {"p50_ms": 14.0}
    gate_ok = {"p50_ms": 35.0, "p95_nearest_ms": 50.0, "p95_linear_ms": 48.0}
    redos_ok = {"(a+)+$": 1.2, "([a-zA-Z]+)*$": 1.5, "(a|aa)+$": 1.1}
    verdict = bench.evaluate_hard_gate(ok_summary, help_ok, gate_ok, redos_ok)
    assert verdict["overall_pass"] is True
    assert verdict["gate_changed_p50_le_45ms"] is True
    assert verdict["gate_changed_p95_le_60ms"] is True
    assert verdict["redos_under_5ms"] is True


def test_evaluate_hard_gate_fails_on_gate_latency_or_redos_miss() -> None:
    bench = _load_bench()
    ok_summary = {"p50_ms": 20.0, "p95_nearest_ms": 30.0, "p95_linear_ms": 29.0}
    help_ok = {"p50_ms": 14.0}
    slow_gate = {"p50_ms": 50.0, "p95_nearest_ms": 65.0, "p95_linear_ms": 62.0}
    slow_redos = {"(a+)+$": 7.5}
    v_gate = bench.evaluate_hard_gate(ok_summary, help_ok, slow_gate, {"(a+)+$": 1.0})
    assert v_gate["overall_pass"] is False
    assert v_gate["gate_changed_p50_le_45ms"] is False
    assert v_gate["gate_changed_p95_le_60ms"] is False

    v_redos = bench.evaluate_hard_gate(ok_summary, help_ok, {"p50_ms": 30.0, "p95_nearest_ms": 40.0, "p95_linear_ms": 40.0}, slow_redos)
    assert v_redos["overall_pass"] is False
    assert v_redos["redos_under_5ms"] is False
