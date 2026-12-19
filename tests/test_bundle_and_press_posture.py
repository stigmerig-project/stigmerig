"""Hermetic unit tests for Cycle 29 Track B posture across telemetry, bundle, press, and UI."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.press import build_front_page_digest  # noqa: E402
from stigmerig.ui_actions import (  # noqa: E402
    _degraded_governance_bundle,
    build_governance_bundle,
    build_telemetry_summary,
    validate_governance_bundle_schema,
    verify_governance_bundle,
)

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _synthetic_markers() -> dict[str, str]:
    return {
        "tag": "tag_" + "marker_" + "x9",
        "imm_glob": "imm_" + "glob_" + "vault/**",
        "ask_glob": "ask_" + "glob_" + "review/**",
        "team": "team:grp_" + "marker_" + "y8",
        "member": "human:bob_" + "marker_" + "z7",
    }


def _init_locked_rig(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    rig_dir = tmp_path / "repo" / ".stigmerig"
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    markers = _synthetic_markers()
    cfg_path = rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg.update(
        {
            "require_verified_principal": True,
            "immutable_tags": [markers["tag"]],
            "immutable_globs": [markers["imm_glob"]],
            "always_ask_globs": [markers["ask_glob"]],
            "team_members": {markers["team"]: [markers["member"]]},
        }
    )
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    (rig_dir / "policy.lock.json").write_text(
        json.dumps({"require_verified_principal": True}, indent=2) + "\n",
        encoding="utf-8",
    )
    db = StigmeRigDB(rig_dir=rig_dir)
    db.create_task("TSK-1", "Posture check task")
    db.log_audit("TSK-1", "check", "agent-1", "ok", payload="verified")
    return rig_dir, markers


def _assert_no_markers(payload: Any, markers: dict[str, str]) -> None:
    serialized = json.dumps(payload)
    for raw_val in markers.values():
        assert raw_val not in serialized


def test_telemetry_summary_and_governance_bundle_posture_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Telemetry summary and governance bundle include redacted posture, verify cleanly, and omit raw markers."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rig_dir, markers = _init_locked_rig(tmp_path)
    capsys.readouterr()

    telem = build_telemetry_summary(rig_dir)
    assert isinstance(telem["budget_status"], dict)
    assert telem["budget_status"]["status"] in {"ok", "downgrade", "halt", "unconfigured"}
    t_esc = telem["escalation_posture"]
    assert t_esc["status"] == "locked"
    assert t_esc["degraded"] is False
    assert t_esc["policy_lock_configured"] is True
    assert len(t_esc["policy_sha256_prefix"]) == 16
    _assert_no_markers(telem, markers)

    bundle = build_governance_bundle(rig_dir)
    assert bundle["doctor"]["budget_status"] == telem["budget_status"]["status"]
    assert bundle["policy"]["policy_lock_configured"] is True
    assert bundle["policy"]["escalation_configured"] is True
    b_esc = bundle["policy"]["escalation_posture"]
    assert b_esc["status"] == "locked"
    assert b_esc["degraded"] is False
    assert len(b_esc["policy_sha256_prefix"]) == 16
    assert validate_governance_bundle_schema(bundle) is None
    assert verify_governance_bundle(bundle)["verified"] is True
    _assert_no_markers(bundle, markers)


def test_degraded_governance_bundle_preserves_error_posture() -> None:
    """_degraded_governance_bundle sets doctor.budget_status='error' and invalid degraded posture."""
    bundle = _degraded_governance_bundle("RuntimeError")
    assert bundle["degraded"] is True
    assert bundle["doctor"]["budget_status"] == "error"
    esc = bundle["policy"]["escalation_posture"]
    assert esc["status"] == "invalid"
    assert esc["degraded"] is True
    assert esc["policy_sha256_prefix"] == ""
    assert validate_governance_bundle_schema(bundle) is None
    assert verify_governance_bundle(bundle)["verified"] is True


def test_front_page_digest_surfaces_posture_without_altering_headline_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """build_front_page_digest adds top-level posture and markdown lines without altering headline_counts keys."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rig_dir, markers = _init_locked_rig(tmp_path)
    capsys.readouterr()

    telem = build_telemetry_summary(rig_dir)
    tasks = [{"id": "TSK-1", "title": "Posture check", "status": "review", "epic_id": None}]
    digest = build_front_page_digest(tasks, {"TSK-1": []}, [], telem, repo_id="repo-x")

    assert set(digest["headline_counts"].keys()) == {
        "visible_tasks",
        "epics",
        "needs_you",
        "friction_count",
        "audit_chain_ok",
    }
    assert digest["budget_status"] == telem["budget_status"]["status"]
    assert digest["escalation_posture"]["status"] == "locked"
    assert digest["escalation_posture"]["degraded"] is False
    assert "Budget:" in digest["markdown"]
    assert "Escalation:" in digest["markdown"]
    _assert_no_markers(digest, markers)


def test_static_ui_contracts_for_posture_and_safe_dom() -> None:
    """ui/app.js and ui/compliance.js satisfy Cycle 29 Track B posture and zero-innerHTML contracts."""
    app_js = (UI_DIR / "app.js").read_text(encoding="utf-8")
    comp_raw = (UI_DIR / "compliance.js").read_text(encoding="utf-8")
    comp_code = re.sub(r"//[^\n]*", "", re.sub(r"/\*[\s\S]*?\*/", "", comp_raw))

    assert "digest.budget_status" in app_js
    assert "digest.escalation_posture" in app_js
    assert "head.className = 'press-headline';" in app_js
    assert "head.textContent =" in app_js

    assert "innerHTML" not in comp_code
    assert "outerHTML" not in comp_code
    assert "document.write" not in comp_code
    assert "cards.slice(0, 4)" in comp_code
    assert "buildDoctorCard(lastState.doctor, lastState.policy, lastState.bundle)" in comp_code
    assert "function appendBudgetRow(" in comp_code
    assert "function appendEscalationRow(" in comp_code
