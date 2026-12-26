"""Tests for v0.19.0 slice shadow parity flag in stigmerig.conformance."""

from __future__ import annotations

from pathlib import Path
import sys

from stigmerig.conformance import main as conf_main, run_shadow_conformance


def test_shadow_conformance_passes_with_python_engine_fixture() -> None:
    res = run_shadow_conformance(bin_cmd=[sys.executable, "-m", "stigmerig"])
    assert res["ok"] is True, res
    assert res["cases_passed"] == 12
    assert res["failures"] == []


def test_shadow_conformance_fails_loudly_on_injected_mismatch(tmp_path: Path) -> None:
    bad_bin = tmp_path / "bad_engine.py"
    bad_bin.write_text(
        "import json, sys\n"
        "print(json.dumps({'corrupted': True}))\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    res = run_shadow_conformance(bin_cmd=[sys.executable, str(bad_bin)])
    assert res["ok"] is False
    assert len(res["failures"]) >= 1


def test_conformance_cli_shadow_flag() -> None:
    rc = conf_main(["--shadow", "--bin", f"{sys.executable} -m stigmerig"])
    assert rc == 0
