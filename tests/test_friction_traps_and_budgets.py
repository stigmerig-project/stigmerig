"""Unit tests for post-ship friction logging, TRAP-VER-001 ratchets, and skill budgets."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB, measure_skills_budget  # noqa: E402
from stigmerig.telemetry import render_friction_report  # noqa: E402


def test_friction_db_record_read_archive_and_validation(tmp_path: Path) -> None:
    """Verify friction.jsonl append, malformed line skipping, archival, and input validation."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    assert rig.read_friction() == []
    empty_arch = rig.archive_friction()
    assert empty_arch["archived_count"] == 0

    count = rig.record_friction("TSK-10", "builder_1", "review", ["slow test discovery", "missing flag docs"])
    assert count == 2
    with rig.friction_path.open("a", encoding="utf-8") as fh:
        fh.write("{corrupt-json-line\n\n")
    rig.record_friction("TSK-11", "builder_2", "done", ["flaky fixture"])

    all_entries = rig.read_friction(limit=10)
    assert len(all_entries) == 3
    assert [e["note"] for e in rig.read_friction(limit=2)] == ["missing flag docs", "flaky fixture"]

    with pytest.raises(ValueError, match="limit"):
        rig.read_friction(limit=0)
    with pytest.raises(ValueError, match="single-line printable"):
        rig.record_friction("TSK-12", "a", "done", ["bad\nnote"])
    with pytest.raises(ValueError, match="single-line printable"):
        rig.record_friction("TSK-12", "a", "done", ["   "])
    with pytest.raises(ValueError, match="single-line printable"):
        rig.record_friction("TSK-12", "a", "done", ["x" * 501])

    md = render_friction_report(all_entries, as_json=False)
    assert "| `TSK-10` |" in md
    assert "slow test discovery" in md
    assert "No active friction entries recorded" in render_friction_report([], as_json=False)

    payload = json.loads(render_friction_report(all_entries, as_json=True))
    assert payload["total_entries"] == 3
    assert payload["by_task"] == {"TSK-10": 2, "TSK-11": 1}

    archived = rig.archive_friction()
    assert archived["archived_count"] == 3
    assert not rig.friction_path.exists()
    assert rig.read_friction() == []
    arch_lines = rig.friction_archive_path.read_text(encoding="utf-8").splitlines()
    assert len(arch_lines) == 3
    assert "archived_at" in json.loads(arch_lines[0])


def test_cli_friction_flags_upfront_validation_and_telemetry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify --friction on task done/review/fail, upfront validation, and telemetry friction CLI."""
    rig_dir = tmp_path / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_dir), "init", "--no-icm"]) == 0
    assert cli.main(["--rig-dir", str(rig_dir), "task", "create", "--id", "TSK-1", "--title", "First"]) == 0
    assert cli.main(["--rig-dir", str(rig_dir), "task", "claim", "--id", "TSK-1", "--agent", "dev"]) == 0
    capsys.readouterr()

    # Invalid --friction must fail before committing review/audit state
    assert cli.main([
        "--rig-dir", str(rig_dir), "task", "review",
        "--id", "TSK-1", "--agent", "dev", "--summary", "ok",
        "--friction", "line1\nline2",
    ]) == 1
    db = StigmeRigDB(rig_dir=rig_dir)
    assert db.get_task("TSK-1")["status"] == "working"
    assert not db.friction_path.exists()
    capsys.readouterr()

    assert cli.main([
        "--rig-dir", str(rig_dir), "task", "review",
        "--id", "TSK-1", "--agent", "dev", "--summary", "done",
        "--friction", "papercut one", "--friction", "papercut two",
    ]) == 0
    rev_out = json.loads(capsys.readouterr().out)
    assert rev_out["friction_recorded"] == 2

    assert cli.main(["--rig-dir", str(rig_dir), "task", "create", "--id", "TSK-2", "--title", "Second"]) == 0
    assert cli.main(["--rig-dir", str(rig_dir), "task", "claim", "--id", "TSK-2", "--agent", "dev"]) == 0
    assert cli.main([
        "--rig-dir", str(rig_dir), "task", "fail",
        "--id", "TSK-2", "--agent", "dev", "--reason", "blocked",
        "--friction", "blocker note",
    ]) == 0
    capsys.readouterr()

    out_file = tmp_path / "friction.json"
    assert cli.main([
        "--rig-dir", str(rig_dir), "telemetry", "friction",
        "--limit", "2", "--json", "--archive", "--output", str(out_file),
    ]) == 0
    capsys.readouterr()
    exported = json.loads(out_file.read_text(encoding="utf-8"))
    assert exported["total_entries"] == 2
    assert exported["archived_count"] == 3
    assert db.read_friction() == []


def test_measure_skills_budget_and_bundled_skills_ceiling(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify measure_skills_budget thresholds, CLI checks, and bundled skill byte limits."""
    rig_dir = tmp_path / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_dir), "init"]) == 0

    skills_dir = tmp_path / "skills"
    (skills_dir / "alpha").mkdir(parents=True)
    (skills_dir / "alpha" / "SKILL.md").write_text("# alpha\nshort skill\n", encoding="utf-8")

    # --skills-dir without --check must fail upfront
    assert cli.main(["--rig-dir", str(rig_dir), "init", "--skills-dir", str(skills_dir)]) == 1
    capsys.readouterr()

    assert cli.main([
        "--rig-dir", str(rig_dir), "init", "--check",
        "--skills-dir", str(skills_dir), "--max-skill-bytes", "500",
    ]) == 0
    assert "Skills budget OK" in capsys.readouterr().out

    (skills_dir / "beta").mkdir(parents=True)
    (skills_dir / "beta" / "SKILL.md").write_text("x" * 600, encoding="utf-8")
    assert cli.main([
        "--rig-dir", str(rig_dir), "init", "--check",
        "--skills-dir", str(skills_dir), "--max-skill-bytes", "500",
    ]) == 1
    assert "beta" in capsys.readouterr().err

    bundled_skills = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "skills"
    bundled_res = measure_skills_budget(bundled_skills, max_skill_bytes=12000, max_lines=250)
    assert bundled_res["ok"], f"Bundled skill budget exceeded: {bundled_res['violations']}"
    assert bundled_res["skills_checked"] >= 4


def test_symlink_guards_for_friction_and_skills_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject symlinks or junctions for friction.jsonl and skills_dir."""
    from stigmerig import db as db_mod

    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.rig_dir.mkdir(parents=True, exist_ok=True)
    skills_dir = tmp_path / "skills"
    skills_dir.mkdir()
    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p) in (rig.friction_path, skills_dir))

    with pytest.raises(ValueError, match="symlink"):
        rig.record_friction("TSK-9", "a", "done", ["note"])
    with pytest.raises(ValueError, match="symlink"):
        rig.read_friction()
    with pytest.raises(ValueError, match="symlink"):
        measure_skills_budget(skills_dir)


def test_trap_ver_001_baseline_ratchet_workflow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify seeded verification pack catches unreasoned skip cheats and honors --baseline."""
    rig_dir = tmp_path / ".stigmerig"
    proj = tmp_path / "repo"
    (proj / "tests").mkdir(parents=True)
    assert cli.main(["--rig-dir", str(rig_dir), "init", "--no-icm"]) == 0
    assert cli.main(["--rig-dir", str(rig_dir), "traps", "seed", "--pack", "verification"]) == 0
    capsys.readouterr()

    test_file = proj / "tests" / "test_cheat.py"
    test_file.write_text("\x40pytest.mark.skip\ndef test_one():\n    assert False\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"

    assert cli.main(["--rig-dir", str(rig_dir), "traps", "scan", str(proj), "--write-baseline", str(baseline)]) == 0
    assert cli.main(["--rig-dir", str(rig_dir), "traps", "scan", str(proj), "--baseline", str(baseline)]) == 0

    # Adding a second unreasoned skip breaches the baseline ratchet
    test_file.write_text(
        "\x40pytest.mark.skip\ndef test_one():\n    assert False\n\n"
        "\x40pytest.mark.skip\ndef test_two():\n    assert False\n",
        encoding="utf-8",
    )
    capsys.readouterr()
    assert cli.main(["--rig-dir", str(rig_dir), "traps", "scan", str(proj), "--baseline", str(baseline)]) == 1
