"""Tests for 12-case shadow conformance runner including scan subcommands."""

from __future__ import annotations

import json
import subprocess
import sys

from stigmerig import conformance


def test_shadow_conformance_passes_12_cases_with_python_as_target() -> None:
    report = conformance.run_shadow_conformance(bin_cmd=[sys.executable, "-m", "stigmerig"])
    assert report["ok"] is True, report["failures"]
    assert report["cases_passed"] == 12
    assert report["failures"] == []


def test_shadow_conformance_reports_loud_mismatch(monkeypatch) -> None:
    real_run = conformance._run_cli

    def fake_run(cmd, args, cwd, env):
        py_cmd = [sys.executable, "-m", "stigmerig"]
        if cmd == ["fake-engine"] and "health" in args:
            return subprocess.CompletedProcess(
                [*cmd, *args], 0, stdout=json.dumps({"ok": True, "units_checked": 999}), stderr=""
            )
        return real_run(py_cmd if cmd == ["fake-engine"] else cmd, args, cwd, env)

    monkeypatch.setattr(conformance, "_run_cli", fake_run)
    report = conformance.run_shadow_conformance(bin_cmd=["fake-engine"])
    assert report["ok"] is False
    failed_cases = {f["case"] for f in report["failures"]}
    assert "health_scan_json" in failed_cases
