"""Tests for Phase 1 output budgets across press, telemetry metrics, and guide L1."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB


def _run_cli_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[str, dict[str, Any]]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    assert rc == 0, f"Expected exit 0 for {argv}, got {rc}; stderr={captured.err}"
    return captured.out, json.loads(captured.out)


def _populate_press_rig(rig_dir: Path, num_epics: int = 12, tasks_per_epic: int = 4) -> None:
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    for e_idx in range(num_epics):
        eid = f"EPC-B{e_idx:02d}"
        db.create_task(eid, f"Epic {e_idx} " + ("summary " * 10), tags="epic")
        for t_idx in range(tasks_per_epic):
            tid = f"TSK-B{e_idx:02d}{t_idx:02d}"
            db.create_task(tid, f"Task {e_idx}-{t_idx} " + ("detail " * 8), parent_id=eid)
            db.claim_task(tid, "builder-1")
            db.submit_for_review(tid, "builder-1", "Summary " + ("words " * 25))
    # Add unassigned tasks so unassigned_posts would bloat output if included
    for u_idx in range(6):
        uid = f"TSK-U{u_idx:02d}"
        db.create_task(uid, f"Unassigned {u_idx} " + ("extra " * 10))


def _populate_telemetry_rig(rig_dir: Path, num_tasks: int = 105) -> None:
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    for idx in range(num_tasks):
        tid = f"TSK-M{idx:03d}"
        db.create_task(tid, f"Timed task {idx}")
        db.claim_task(tid, "builder-1")
        db.submit_for_review(tid, "builder-1", f"Completed step {idx}")


def test_press_front_page_default_json_budget_and_opt_ins(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rig_dir = tmp_path / "press_rig" / ".stigmerig"
    _populate_press_rig(rig_dir)

    raw_default, default_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--json"],
        capsys,
    )
    assert len(raw_default.encode("utf-8")) < 8192
    assert len(default_payload["journals"]) == 4
    assert default_payload.get("truncated_epics") == 8
    assert "markdown" not in default_payload
    assert "unassigned_posts" not in default_payload
    for journal in default_payload["journals"]:
        assert "markdown" not in journal
        assert "posts" not in journal

    _, md_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--json", "--include-markdown"],
        capsys,
    )
    assert "markdown" in md_payload
    assert all("markdown" in j for j in md_payload["journals"])
    assert "unassigned_posts" not in md_payload
    assert all("posts" not in j for j in md_payload["journals"])

    _, posts_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--json", "--include-posts"],
        capsys,
    )
    assert "markdown" not in posts_payload
    assert "unassigned_posts" in posts_payload
    assert len(posts_payload["unassigned_posts"]) == 6
    assert all("posts" in j for j in posts_payload["journals"])

    _, all_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--json", "--limit", "0"],
        capsys,
    )
    assert len(all_payload["journals"]) == 12
    assert all_payload.get("truncated_epics") == 0


def test_press_front_page_markdown_format_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rig_dir = tmp_path / "press_md_rig" / ".stigmerig"
    _populate_press_rig(rig_dir, num_epics=6, tasks_per_epic=1)

    rc = cli.main(["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--format", "markdown"])
    captured = capsys.readouterr()
    assert rc == 0
    assert "# Front Page" in captured.out


def test_telemetry_metrics_default_json_budget_and_opt_in_durations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rig_dir = tmp_path / "telem_rig" / ".stigmerig"
    _populate_telemetry_rig(rig_dir, num_tasks=105)

    raw_default, default_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "telemetry", "metrics", "--json"],
        capsys,
    )
    assert len(raw_default.encode("utf-8")) < 8192
    assert "durations" not in default_payload
    assert "durations_summary" in default_payload
    summary = default_payload["durations_summary"]
    assert set(summary.keys()) == {"count", "p50", "p90", "p99"}
    assert summary["count"] == 105

    _, full_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "telemetry", "metrics", "--json", "--include-durations"],
        capsys,
    )
    assert "durations" in full_payload
    assert len(full_payload["durations"]) == 105
    assert "durations_summary" in full_payload


def test_guide_l1_default_json_budget_and_l2_topic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rig_dir = tmp_path / "guide_rig" / ".stigmerig"
    rig_dir.mkdir(parents=True)

    raw_l1, l1_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "guide", "--tier", "L1", "--json"],
        capsys,
    )
    assert len(raw_l1.encode("utf-8")) < 8192
    assert set(l1_payload.keys()) == {"ok", "tier", "golden_path", "topics", "policy"}
    assert l1_payload["ok"] is True
    assert l1_payload["tier"] == "L1"
    assert isinstance(l1_payload["golden_path"], list)
    assert len(l1_payload["golden_path"]) == 4
    assert isinstance(l1_payload["topics"], list)
    assert len(l1_payload["topics"]) >= 13
    for entry in l1_payload["topics"]:
        assert set(entry.keys()) == {"name", "summary"}

    _, l2_payload = _run_cli_json(
        ["--rig-dir", str(rig_dir), "guide", "--topic", "press", "--json"],
        capsys,
    )
    assert l2_payload["tier"] == "L2"
    assert l2_payload["topic"] == "press"
    assert "spec" in l2_payload
    assert "--include-markdown" in l2_payload["spec"]["flags"]
    assert "--include-posts" in l2_payload["spec"]["flags"]
