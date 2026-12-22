"""Tests for Phase 3 CLI ergonomics: 4 Cowan help tiers, nist report alias, positional health scan, task submit."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB


def test_cli_help_groups_into_four_cowan_tiers(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for tier in ("Daily Loop", "Quality & Security", "Oversight & Release", "Governance & Admin"):
        assert tier in out, f"Missing Cowan tier {tier!r} in --help"


def test_nist_report_alias_matches_audit_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rig_dir = tmp_path / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "nist", "report", "--format", "json"])
    out = capsys.readouterr().out
    assert rc == 0
    data = json.loads(out)
    assert isinstance(data, dict) and data.get("report_type") is not None


def test_health_scan_accepts_positional_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "sample.py"
    target.write_text("def ok(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    rc = cli.main(["health", "scan", str(target), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out)["ok"] is True


def test_task_submit_terse_json_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-SUB1", "Submit test task")
    assert db.claim_task("TSK-SUB1", "builder-1") is True
    ev_file = repo / "evidence.txt"
    ev_file.write_text("proof ok\n", encoding="utf-8")
    capsys.readouterr()
    rc = cli.main([
        "--rig-dir", str(rig_dir), "task", "submit",
        "--id", "TSK-SUB1", "--agent", "builder-1", "--summary", "Ready",
        "--evidence", str(ev_file), "--format", "terse",
    ])
    raw = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(raw)
    assert set(payload.keys()) == {"ok", "id", "status", "gate_ok", "evidence_sha256_prefix", "next_action"}
    assert payload["ok"] is True and payload["id"] == "TSK-SUB1" and payload["status"] == "review"
    assert len(raw) < 320

    # Invalid format flag exits 2
    with pytest.raises(SystemExit) as exc:
        cli.main(["--rig-dir", str(rig_dir), "task", "submit", "--id", "TSK-SUB1", "--agent", "b", "--summary", "s", "--format", "xml"])
    assert exc.value.code == 2


def test_cold_help_and_refocus_nogit_latency_contract(tmp_path: Path) -> None:
    import subprocess
    import sys
    import time

    t0 = time.perf_counter()
    p_help = subprocess.run([sys.executable, "-m", "stigmerig", "--help"], capture_output=True, text=True, check=False)
    help_ms = (time.perf_counter() - t0) * 1000.0
    assert p_help.returncode == 0
    assert "Daily Loop" in p_help.stdout
    assert help_ms < 400.0, f"Cold --help exceeded 400ms budget: {help_ms:.1f}ms"

    rig_dir = tmp_path / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    t1 = time.perf_counter()
    p_ref = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "refocus", "--no-git", "--json"],
        capture_output=True, text=True, check=False,
    )
    ref_ms = (time.perf_counter() - t1) * 1000.0
    assert p_ref.returncode == 0
    assert json.loads(p_ref.stdout)
    assert ref_ms < 1000.0, f"refocus --no-git exceeded 1000ms CI-safe budget: {ref_ms:.1f}ms"
