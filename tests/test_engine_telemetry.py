"""Tests for cold-CLI vs warm-MCP invocation share telemetry."""

from __future__ import annotations

from pathlib import Path
import pytest

from stigmerig.engine_telemetry import (
    WARM_MCP_BASELINE_P50_MS,
    record_invocation,
    summarize_telemetry,
)


def test_record_and_summarize_buckets_and_share(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    record_invocation(rig, "warm_mcp", "stigmerig_task_list", 2.2)
    record_invocation(rig, "warm_mcp", "stigmerig_task_get", 6.5)
    record_invocation(rig, "cold_cli", "task list", 25.0)
    record_invocation(rig, "cold_cli", "audit verify", 60.0)
    record_invocation(rig, "cold_cli", "guide", 150.0)

    summary = summarize_telemetry(rig)
    assert summary["total"] == 5
    assert summary["warm_mcp_count"] == 2
    assert summary["cold_cli_count"] == 3
    assert summary["warm_mcp_pct"] == 40.0
    assert summary["cold_cli_pct"] == 60.0
    assert summary["baseline_warm_mcp_p50_ms"] == WARM_MCP_BASELINE_P50_MS
    assert summary["buckets"] == {
        "0-5": 1,
        "5-20": 1,
        "20-45": 1,
        "45-100": 1,
        ">100": 1,
    }


def test_rejects_invalid_path_label(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        record_invocation(tmp_path / ".stigmerig", "invalid_path", "cmd", 1.0)


def test_empty_summary_is_clean(tmp_path: Path) -> None:
    summary = summarize_telemetry(tmp_path / ".stigmerig")
    assert summary["total"] == 0
    assert summary["warm_mcp_pct"] == 0.0
    assert summary["cold_cli_pct"] == 0.0


def test_blocks_sentinel_directory(tmp_path: Path) -> None:
    sentinel_root = tmp_path / "private"
    sentinel_root.mkdir()
    (sentinel_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")
    with pytest.raises(PermissionError):
        record_invocation(sentinel_root / ".stigmerig", "cold_cli", "task list", 10.0)
