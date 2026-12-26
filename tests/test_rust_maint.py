"""Tests for rust-maint weekly JSONL logger and 4-week rolling auto-DEFER evaluator."""

from __future__ import annotations

from pathlib import Path

from stigmerig.rust_maint import evaluate_rolling_window, log_maint_minutes


def test_empty_window_does_not_defer(tmp_path: Path) -> None:
    res = evaluate_rolling_window(tmp_path / ".stigmerig")
    assert res["auto_defer"] is False
    assert res["avg_4w"] == 0.0
    assert res["max_week"] == 0
    assert res["weekly_totals"] == {}


def test_rolling_average_boundary_60_vs_61(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    for w in ("2026-W49", "2026-W50", "2026-W51", "2026-W52"):
        log_maint_minutes(rig, 60, "build", note="routine", week=w)
    res_ok = evaluate_rolling_window(rig, weeks=4)
    assert res_ok["avg_4w"] == 60.0
    assert res_ok["auto_defer"] is False

    log_maint_minutes(rig, 4, "clippy", note="extra", week="2026-W52")
    res_defer = evaluate_rolling_window(rig, weeks=4)
    assert res_defer["avg_4w"] == 61.0
    assert res_defer["auto_defer"] is True


def test_single_week_spike_boundary_120_vs_121(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    log_maint_minutes(rig, 120, "sqlite", note="upgrade", week="2026-W52")
    res_ok = evaluate_rolling_window(rig, weeks=4)
    assert res_ok["max_week"] == 120
    assert res_ok["avg_4w"] == 30.0
    assert res_ok["auto_defer"] is False

    log_maint_minutes(rig, 1, "sqlite", note="tweak", week="2026-W52")
    res_defer = evaluate_rolling_window(rig, weeks=4)
    assert res_defer["max_week"] == 121
    assert res_defer["auto_defer"] is True


def test_log_entry_schema(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    entry = log_maint_minutes(rig, 15, "ci", note="wheel check", week="2026-W51")
    assert entry["week"] == "2026-W51"
    assert entry["minutes"] == 15
    assert entry["category"] == "ci"
    assert entry["note"] == "wheel check"
    assert entry["tag"] == "rust-maint"
    assert (rig / "rust_maint.jsonl").is_file()
