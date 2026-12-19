"""Cycle 52 tests for Cowan-capped blocked-gate fix hints (CAND-04) and doctor --guided (CAND-03)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from stigmerig.cli import main as cli_main
from stigmerig.doctor import (
    build_doctor_guided_preview,
    format_doctor_guided_text,
    format_doctor_text,
)
from stigmerig.gate import _format_gate_text, format_gate_blocked_cowan
from stigmerig.guide import GUIDE_TOPICS
from stigmerig.policy import format_policy_blocked_cowan, format_policy_text


def _sample_doctor_report(issues: list[dict[str, str]], status: str = "degraded") -> dict:
    return {
        "status": status,
        "elapsed_ms": 12.3,
        "state_and_audit": {"status": "WARN" if issues else "PASS", "queue_db": "ok", "audit_ok": True, "audit_entries": 5, "wal_mode": "wal", "issues": issues[:1]},
        "policy_and_hygiene": {"status": "WARN" if len(issues) > 1 else "PASS", "rig_json": "ok", "teams_configured": False, "budget_status": "unconfigured", "mcp_rbac_configured": False, "traps_configured": True, "issues": issues[1:]},
        "queue_and_leases": {"status": "PASS", "active_wip": 0, "pending_review": 0, "expired_leases": 0, "friction_count": 0, "issues": []},
        "verdict": {"status": status.upper(), "issue_count": len(issues), "next_action": "Run doctor --fix --dry-run"},
    }


def test_gate_blocked_cowan_and_fix_hints() -> None:
    report = {
        "ok": False,
        "mode": "changed",
        "scanned_files": 2,
        "gates": {"secrets": True, "traps": False, "health_diff": True, "test_lock": True, "high_friction": True},
        "violations": [
            {"gate": "traps", "path": "src/a.py", "line": 10, "message": "trap hit 1"},
            {"gate": "traps", "path": "src/b.py", "line": 20, "message": "trap hit 2"},
        ],
        "next_action": "Fix violations before committing",
    }
    cowan = format_gate_blocked_cowan(report)
    lines = cowan.splitlines()
    assert len(lines) <= 4
    assert "(+1 more)" in cowan
    assert "Fix: stigmerig traps scan --changed" in cowan
    full = _format_gate_text(report)
    assert "Fix: stigmerig traps scan --changed" in full

    secret_rep = {**report, "gates": {**report["gates"], "secrets": False}}
    assert "Fix: stigmerig secrets scan --entropy" in format_gate_blocked_cowan(secret_rep)


def test_policy_blocked_cowan_and_fix_hint() -> None:
    res = {
        "ok": False,
        "status": "FAIL",
        "exit_code": 1,
        "summary": {"fail_count": 2, "warn_count": 0},
        "issues": [
            {"level": "FAIL", "code": "unknown_mcp_tool", "field": "mcp.denied_tools", "message": "Unknown tool"},
            {"level": "FAIL", "code": "invalid_budgets", "field": "budgets", "message": "Bad budget"},
        ],
    }
    cowan = format_policy_blocked_cowan(res)
    assert len(cowan.splitlines()) <= 4
    assert "(+1 more)" in cowan
    assert "Fix:" in cowan
    assert "Fix:" in format_policy_text(res)

    ok_res = {"ok": True, "status": "PASS", "exit_code": 0, "summary": {"fail_count": 0, "warn_count": 0}, "issues": []}
    assert "Fix:" not in format_policy_text(ok_res)


def test_doctor_guided_preview_cowan_and_cli_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    issues = [
        {"level": "FAIL", "code": f"policy_err_{i}", "msg": f"Issue {i}", "fix": f"stigmerig policy check"}
        for i in range(6)
    ]
    report = _sample_doctor_report(issues, status="critical")
    assert "Fix: stigmerig doctor --fix --dry-run" in format_doctor_text(report)

    guided = build_doctor_guided_preview(report)
    assert guided["mode"] == "guided"
    assert guided["read_only"] is True
    assert len(guided["cards"]) == 4
    assert guided["truncated_steps"] == 2
    assert len(guided["cowan_summary"]) <= 4
    assert len(format_doctor_guided_text(guided).splitlines()) <= 4

    healthy = build_doctor_guided_preview(_sample_doctor_report([], status="healthy"))
    assert healthy["cards"] == []
    assert healthy["next_command"] == "stigmerig doctor --compact"

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    rc_text = cli_main(["--rig-dir", str(rig_dir), "doctor", "--guided"])
    assert rc_text in (0, 1)
    out_text = capsys.readouterr().out
    assert len(out_text.strip().splitlines()) <= 4
    assert not (rig_dir / "queue.db").exists()

    rc_json = cli_main(["--rig-dir", str(rig_dir), "doctor", "--guided", "--json"])
    assert rc_json in (0, 1)
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "guided"
    assert payload["read_only"] is True

    # Flag conflicts fail closed (including --output so --guided stays zero-write).
    for bad_flag in ("--compact", "--markdown", "--fix-preview", "--fix"):
        assert cli_main(["--rig-dir", str(rig_dir), "doctor", "--guided", bad_flag]) == 1
    assert cli_main(["--rig-dir", str(rig_dir), "doctor", "--guided", "--output", str(tmp_path / "out.txt")]) == 1

    # ANSI/newline injection and shell metacharacters in rig_dir are sanitized/quoted.
    dirty_issues = [{"level": "FAIL", "code": "rig_missing", "msg": "bad\nline\x1b[31mred\x1b[0m", "fix": "stigmerig --rig-dir /tmp/a; id #/.stigmerig init"}]
    dirty_guided = build_doctor_guided_preview(_sample_doctor_report(dirty_issues, status="critical"))
    dirty_text = format_doctor_guided_text(dirty_guided)
    assert len(dirty_text.splitlines()) <= 4
    assert "\x1b" not in dirty_text
    assert "'/tmp/a; id #/.stigmerig'" in dirty_guided["cards"][0]["copy_command"]

    partial_gate = {"ok": False, "mode": "changed", "scanned_files": 1, "gates": {"secrets": False}, "violations": [{"gate": "secrets", "path": "a\nb.py", "line": 1, "message": "\x1b[31mleak\x1b[0m"}]}
    pg_text = format_gate_blocked_cowan(partial_gate)
    assert len(pg_text.splitlines()) <= 4
    assert "\x1b" not in pg_text
    assert "Fix: stigmerig secrets scan --entropy" in pg_text


def test_guide_doctor_includes_guided_flag() -> None:
    assert any("--guided" in c for c in GUIDE_TOPICS["doctor"]["commands"])
    assert "--guided" in GUIDE_TOPICS["doctor"]["flags"]
