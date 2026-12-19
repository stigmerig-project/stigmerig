"""Hermetic unit tests for Cycle 21 Track A (`audit report --require-control` and `--strict`)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, nist_report  # noqa: E402
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402

SIX_LOCAL_CONTROLS: Tuple[str, ...] = (
    "SP 800-218A PS.3.2 / AI 600-1 MAP-2.2",
    "SP 800-218A PW.4 / AI 600-1 MEASURE-2.7",
    "CAISI Tenets 1, 2, 7, 8",
    "CAISI Tenets 5, 6",
    "CAISI Tenet 9 / AI 600-1 MANAGE-2.4",
    "CAISI Tenet 10 / SP 800-53 AU-9",
)
AU10_CONTROL = "CAISI Tenet 10 / SP 800-53 AU-10"
AU9_CONTROL = "CAISI Tenet 10 / SP 800-53 AU-9"
DEFAULT_REPORT_KEYS = {
    "schema_version",
    "report_type",
    "generated_at",
    "rig_id",
    "summary",
    "scope_note",
    "audit_merkle_root",
    "controls",
}


def _init_solo_rig(tmp_path: Path, name: str = "solo") -> StigmeRigDB:
    """Create a minimal solo rig with zero audit entries."""
    rig_dir = tmp_path / name / ".stigmerig"
    assert cli.main(["init", "--profile", "solo", "--path", str(rig_dir)]) == 0
    return StigmeRigDB(rig_dir=rig_dir)


def _init_enterprise_six_met_rig(tmp_path: Path, name: str = "ent") -> StigmeRigDB:
    """Create an enterprise rig where 6 local controls are met and AU-10 stays partial."""
    rig_dir = tmp_path / name / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    rig = StigmeRigDB(rig_dir=rig_dir)
    cfg_path = rig.rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mcp"]["roles"] = {"worker": ["read_file"], "verifier": ["run_tests"]}
    cfg["traps"] = {"registry_path": "traps.json"}
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    rig.create_task("TSK-ENT-1", "Enterprise audited task")
    assert rig.claim_task("TSK-ENT-1", agent="worker-1") is True
    ok, msg = rig.complete_task("TSK-ENT-1", agent="worker-1", verifier="verifier-1")
    assert ok, msg
    rig.record_task_usage(
        "TSK-ENT-1",
        "approve",
        {"model": "stub-model", "tokens_in": 100, "tokens_out": 40, "cost_usd": 0.002, "duration_ms": 120, "agent": "verifier-1"},
    )
    return rig


def _snapshot_tree(root: Path) -> Dict[Path, Tuple[int, str]]:
    return {
        path.relative_to(root): (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _require_flags(controls: Tuple[str, ...] | list[str]) -> list[str]:
    flags: list[str] = []
    for cid in controls:
        flags.extend(["--require-control", cid])
    return flags


def test_default_parity_preserves_eight_key_json_and_markdown_exit_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Neither flag preserves exact 8-key JSON, unchanged markdown, and exit 0 on solo rig."""
    rig = _init_solo_rig(tmp_path, "default_solo")
    capsys.readouterr()

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "json"])
    assert rc_json == 0
    io_json = capsys.readouterr()
    assert io_json.err == ""
    payload = json.loads(io_json.out)
    assert set(payload.keys()) == DEFAULT_REPORT_KEYS
    assert "assertions" not in payload
    assert payload["summary"]["met"] == 0
    assert payload["summary"]["partial"] + payload["summary"]["unconfigured"] == 7

    rc_md = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "markdown"])
    assert rc_md == 0
    io_md = capsys.readouterr()
    assert io_md.err == ""
    assert "# NIST AI & CAISI Compliance Report (default_solo)" in io_md.out
    assert "**Assertions:**" not in io_md.out
    assert "| Control ID | Artifact | Status | Evidence | Remediation |" in io_md.out


def test_require_control_passing_six_local_controls_on_enterprise_rig(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Repeatable --require-control for all 6 met controls passes with exit 0 and assertions metadata."""
    rig = _init_enterprise_six_met_rig(tmp_path, "ent_pass")
    capsys.readouterr()

    args = ["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "json", *_require_flags(SIX_LOCAL_CONTROLS)]
    rc = cli.main(args)
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["summary"] == {"met": 6, "partial": 1, "unconfigured": 0, "total": 7}
    assert payload["assertions"] == {
        "required": list(SIX_LOCAL_CONTROLS),
        "missing": [],
        "unmet": [],
        "ok": True,
    }


def test_require_control_unmet_au10_and_empty_au9_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Requesting partial AU-10 on enterprise rig or partial AU-9 on empty audit DB exits 1."""
    ent_rig = _init_enterprise_six_met_rig(tmp_path, "ent_au10")
    solo_rig = _init_solo_rig(tmp_path, "solo_au9")
    capsys.readouterr()

    rc_ent = cli.main(["--rig-dir", str(ent_rig.rig_dir), "audit", "report", "--require-control", AU10_CONTROL])
    assert rc_ent == 1
    ent_payload = json.loads(capsys.readouterr().out)
    assert ent_payload["assertions"] == {"required": [AU10_CONTROL], "missing": [], "unmet": [AU10_CONTROL], "ok": False}

    rc_solo = cli.main(["--rig-dir", str(solo_rig.rig_dir), "audit", "report", "--require-control", AU9_CONTROL])
    assert rc_solo == 1
    solo_payload = json.loads(capsys.readouterr().out)
    assert solo_payload["assertions"] == {"required": [AU9_CONTROL], "missing": [], "unmet": [AU9_CONTROL], "ok": False}


def test_require_control_unknown_id_and_deduplication_preserves_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unknown ID populates missing with ok=False exit 1, and duplicates deduplicate in first-seen order."""
    rig = _init_enterprise_six_met_rig(tmp_path, "dedup")
    capsys.readouterr()

    dup_args = [
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--require-control", "CAISI Tenets 5, 6",
        "--require-control", "UNKNOWN-CTRL-X",
        "--require-control", "CAISI Tenets 5, 6",
        "--require-control", "CAISI Tenets 1, 2, 7, 8",
        "--require-control", "UNKNOWN-CTRL-X",
    ]
    rc = cli.main(dup_args)
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["assertions"] == {
        "required": ["CAISI Tenets 5, 6", "UNKNOWN-CTRL-X", "CAISI Tenets 1, 2, 7, 8"],
        "missing": ["UNKNOWN-CTRL-X"],
        "unmet": [],
        "ok": False,
    }


def test_require_control_combined_missing_unmet_and_met(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Combined met, unmet, and missing required controls populate both missing and unmet with ok=False."""
    rig = _init_enterprise_six_met_rig(tmp_path, "combined")
    capsys.readouterr()

    rc = cli.main([
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--require-control", "CAISI Tenets 5, 6",
        "--require-control", AU10_CONTROL,
        "--require-control", "NONEXISTENT-99",
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["assertions"] == {
        "required": ["CAISI Tenets 5, 6", AU10_CONTROL, "NONEXISTENT-99"],
        "missing": ["NONEXISTENT-99"],
        "unmet": [AU10_CONTROL],
        "ok": False,
    }


def test_strict_mode_enterprise_fails_without_assertions_and_passes_when_all_met(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """--strict exits 1 on enterprise rig with no assertions key, and exits 0 when all controls are met."""
    rig = _init_enterprise_six_met_rig(tmp_path, "strict_ent")
    capsys.readouterr()

    rc_fail = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--strict"])
    assert rc_fail == 1
    fail_io = capsys.readouterr()
    assert fail_io.err == ""
    fail_payload = json.loads(fail_io.out)
    assert "assertions" not in fail_payload
    assert fail_payload["summary"]["partial"] == 1

    base_report = nist_report.build_nist_compliance_report(rig.rig_dir)
    all_met_report: Dict[str, Any] = {
        **base_report,
        "summary": {"met": 7, "partial": 0, "unconfigured": 0, "total": 7},
        "controls": [{**row, "status": "met"} for row in base_report["controls"]],
    }
    monkeypatch.setattr(nist_report, "build_nist_compliance_report", lambda _rig_dir: all_met_report)

    rc_pass = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--strict"])
    assert rc_pass == 0
    pass_payload = json.loads(capsys.readouterr().out)
    assert "assertions" not in pass_payload
    assert pass_payload["summary"] == {"met": 7, "partial": 0, "unconfigured": 0, "total": 7}


def test_require_control_plus_strict_precedence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With --require-control + --strict, assertions.ok can be True while exit code is 1 due to unrequested partial."""
    rig = _init_enterprise_six_met_rig(tmp_path, "precedence")
    capsys.readouterr()

    rc = cli.main([
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--require-control", "CAISI Tenets 5, 6",
        "--strict",
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["assertions"] == {
        "required": ["CAISI Tenets 5, 6"],
        "missing": [],
        "unmet": [],
        "ok": True,
    }


def test_markdown_and_output_paths_and_rig_dir_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Markdown includes Assertions line, --output writes valid files preserving exit 0/1, and .stigmerig output is rejected."""
    rig = _init_enterprise_six_met_rig(tmp_path, "md_out")
    capsys.readouterr()

    md_pass = tmp_path / "out" / "pass.md"
    rc_md_pass = cli.main([
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--format", "markdown", "--require-control", "CAISI Tenets 5, 6", "--output", str(md_pass),
    ])
    assert rc_md_pass == 0
    assert "NIST compliance report" in capsys.readouterr().out
    md_pass_text = md_pass.read_text(encoding="utf-8")
    assert "- **Assertions:** ok=True | required=1 | missing=0 | unmet=0" in md_pass_text

    json_fail = tmp_path / "out" / "fail.json"
    rc_json_fail = cli.main([
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--format", "json", "--require-control", AU10_CONTROL, "--require-control", "MISSING-1", "--output", str(json_fail),
    ])
    assert rc_json_fail == 1
    capsys.readouterr()
    fail_data = json.loads(json_fail.read_text(encoding="utf-8"))
    assert fail_data["assertions"]["ok"] is False
    assert fail_data["assertions"]["missing"] == ["MISSING-1"]
    assert fail_data["assertions"]["unmet"] == [AU10_CONTROL]

    md_fail = tmp_path / "out" / "fail.md"
    rc_md_fail = cli.main([
        "--rig-dir", str(rig.rig_dir), "audit", "report",
        "--format", "markdown", "--require-control", AU10_CONTROL, "--output", str(md_fail),
    ])
    assert rc_md_fail == 1
    capsys.readouterr()
    assert "- **Assertions:** ok=False | required=1 | missing=0 | unmet=1" in md_fail.read_text(encoding="utf-8")

    inside_rig = rig.rig_dir / "bad_report.json"
    rc_bad_out = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--output", str(inside_rig)])
    assert rc_bad_out == 1
    err_io = capsys.readouterr()
    assert err_io.out == ""
    assert "must not reside inside active rig" in err_io.err
    assert not inside_rig.exists()


def test_input_validation_readonly_tree_and_no_secret_leaks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Blank/whitespace and control chars fail cleanly without tracebacks, tree stays unmodified, and secrets never leak."""
    rig = _init_enterprise_six_met_rig(tmp_path, "readonly")
    synthetic_secret = "sk-" + "live-" + "SYNTHETIC_REPORT_SECRET_8642"
    rig.log_audit("TSK-SEC-1", "verify", "verifier-1", "verified", payload=synthetic_secret)
    capsys.readouterr()

    for bad_id in ("", "   ", "bad\nid"):
        rc_bad = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--require-control", bad_id])
        assert rc_bad == 1
        io_bad = capsys.readouterr()
        assert io_bad.out == ""
        assert "[ERROR]" in io_bad.err
        assert "Traceback" not in io_bad.err

    before = _snapshot_tree(rig.rig_dir)
    rc_req = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", *_require_flags(SIX_LOCAL_CONTROLS)])
    assert rc_req == 0
    out_req = capsys.readouterr()
    rc_strict = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--strict"])
    assert rc_strict == 1
    out_strict = capsys.readouterr()

    assert _snapshot_tree(rig.rig_dir) == before
    assert synthetic_secret not in (out_req.out + out_req.err + out_strict.out + out_strict.err)


def test_guide_sync_audit_report_assertions_and_l1_token_budget(tmp_path: Path) -> None:
    """GUIDE_TOPICS['audit'] reflects new flags/commands/assertions, retains min-entries exit doc, and L1 <= 250 tokens."""
    audit_topic = GUIDE_TOPICS["audit"]
    assert "stigmerig audit report --require-control <id> --format json" in audit_topic["commands"]
    assert "stigmerig audit report --strict --format json" in audit_topic["commands"]
    assert "--require-control" in audit_topic["flags"]
    assert "--strict" in audit_topic["flags"]
    assert "assertions" in audit_topic["json_keys"]
    assert "min-entries" in audit_topic["exit_codes"]["1"]

    rig_dir = tmp_path / "guide_rig" / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
