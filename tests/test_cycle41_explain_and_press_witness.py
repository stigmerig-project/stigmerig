"""Hermetic unit tests for Cycle 41 explanations, press witness posture, freshness kwargs, and WaveRunner guards."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import nist_report, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.policy import explain_policy_code, list_policy_explanations  # noqa: E402
from stigmerig.press import build_front_page_digest  # noqa: E402
from stigmerig.traps_freshness import run_freshness_scan  # noqa: E402
from stigmerig.ui_actions import _safe_witness_posture, build_telemetry_summary  # noqa: E402
from stigmerig.wave import WaveRunner  # noqa: E402

NEW_DOCTOR_CODES: tuple[tuple[str, str], ...] = (
    ("queue_symlink_blocked", "FAIL"),
    ("missing_queue_db", "FAIL"),
    ("audit_symlink_blocked", "FAIL"),
    ("audit_chain_broken", "FAIL"),
    ("missing_audit_db", "FAIL"),
    ("budget_db_error", "FAIL"),
    ("budget_halt", "FAIL"),
    ("budget_downgrade", "WARN"),
    ("no_traps", "WARN"),
    ("queue_db_error", "FAIL"),
    ("expired_leases", "WARN"),
    ("skills_unsafe_path", "FAIL"),
    ("skills_drift", "WARN"),
    ("skills_missing", "WARN"),
    ("skills_version_drift", "WARN"),
)

EXPECTED_HEADLINE_KEYS = {
    "visible_tasks",
    "epics",
    "needs_you",
    "friction_count",
    "audit_chain_ok",
}


def test_doctor_issue_codes_resolve_via_explain_policy_code() -> None:
    """All 15 newly added doctor.py issue codes resolve cleanly and appear in list_policy_explanations."""
    catalog = list_policy_explanations()
    assert catalog["ok"] is True
    assert catalog["count"] == 39
    listed_codes = {item["code"] for item in catalog["codes"]}
    for code, expected_severity in NEW_DOCTOR_CODES:
        assert code in listed_codes
        res = explain_policy_code(code)
        assert res["ok"] is True
        assert res["exit_code"] == 0
        assert res["code"] == code
        assert res["severity"] == expected_severity
        assert isinstance(res["title"], str) and res["title"].strip()
        assert isinstance(res["explanation"], str) and res["explanation"].strip()
        assert isinstance(res["fix_command"], str) and res["fix_command"].strip()


def test_safe_witness_posture_absent_and_linked_short_circuit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_safe_witness_posture returns unanchored_local when absent and invalid when linked without calling get_local_witness_posture."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    rig_dir.mkdir(parents=True)

    def _forbid_call(_rig: Path) -> dict[str, Any]:
        raise AssertionError("get_local_witness_posture must not be called")

    monkeypatch.setattr(nist_report, "get_local_witness_posture", _forbid_call)
    absent = _safe_witness_posture(rig_dir)
    assert absent == {
        "status": "unanchored_local",
        "witness_verified": False,
        "anchor_signed": False,
        "prefix_only": False,
        "anchor": None,
    }

    wpath = rig_dir / "audit_witness.json"
    wpath.write_text('{"version": 1}\n', encoding="utf-8")
    monkeypatch.setattr(ui_actions, "_is_link_or_junction", lambda p: p == wpath)
    linked_file = _safe_witness_posture(rig_dir)
    assert linked_file["status"] == "invalid"
    assert linked_file["witness_verified"] is False

    monkeypatch.setattr(ui_actions, "_is_link_or_junction", lambda p: p == rig_dir)
    linked_dir = _safe_witness_posture(rig_dir)
    assert linked_dir["status"] == "invalid"


def test_safe_witness_posture_present_error_and_telemetry_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_safe_witness_posture handles lookup errors and valid witness data, and build_telemetry_summary surfaces it."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    monkeypatch.setattr(
        nist_report,
        "get_local_witness_posture",
        lambda _rig: (_ for _ in ()).throw(AssertionError("must short-circuit")),
    )
    telem = build_telemetry_summary(rig_dir)
    assert telem["witness_posture"]["status"] == "unanchored_local"

    (rig_dir / "audit_witness.json").write_text('{"version": 1}\n', encoding="utf-8")
    monkeypatch.setattr(
        nist_report,
        "get_local_witness_posture",
        lambda _rig: (_ for _ in ()).throw(OSError("unreadable")),
    )
    assert _safe_witness_posture(rig_dir)["status"] == "invalid"

    expected = {
        "status": "signed_git_tag",
        "witness_verified": True,
        "anchor_signed": True,
        "prefix_only": False,
        "anchor": "witness-v1",
    }
    monkeypatch.setattr(nist_report, "get_local_witness_posture", lambda _rig: dict(expected))
    assert _safe_witness_posture(rig_dir) == expected


def test_front_page_digest_includes_witness_posture_and_preserves_headline_counts() -> None:
    """build_front_page_digest surfaces top-level witness_posture and markdown segment without changing headline_counts."""
    tasks = [{"id": "TSK-1", "title": "Verify witness", "status": "review"}]
    telem = {
        "audit_chain_ok": True,
        "budget_status": {"status": "ok"},
        "escalation_posture": {"status": "locked", "degraded": False},
        "witness_posture": {
            "status": "signed_git_tag",
            "witness_verified": True,
            "anchor_signed": True,
            "prefix_only": False,
            "anchor": "witness-tag-1",
        },
    }
    digest = build_front_page_digest(tasks, {"TSK-1": []}, [], telem, repo_id="repo-a")
    assert set(digest["headline_counts"].keys()) == EXPECTED_HEADLINE_KEYS
    assert digest["witness_posture"] == telem["witness_posture"]
    assert "| Witness: signed_git_tag" in digest["markdown"]


@pytest.mark.parametrize(
    "raw_witness",
    [
        None,
        "bad-string",
        123,
        {"status": "", "witness_verified": "yes", "anchor_signed": 1, "prefix_only": "true", "anchor": 99},
    ],
)
def test_front_page_digest_handles_missing_and_malformed_witness_posture(
    raw_witness: Any,
) -> None:
    """build_front_page_digest safely normalizes missing or malformed witness_posture inputs."""
    telem: dict[str, Any] = {"audit_chain_ok": True, "budget_status": "ok"}
    if raw_witness is not None:
        telem["witness_posture"] = raw_witness

    digest = build_front_page_digest([], {}, [], telem, repo_id="repo-b")
    assert set(digest["headline_counts"].keys()) == EXPECTED_HEADLINE_KEYS
    assert digest["witness_posture"] == {
        "status": "unanchored_local",
        "witness_verified": False,
        "anchor_signed": False,
        "prefix_only": False,
        "anchor": None,
    }
    assert "| Witness: unanchored_local" in digest["markdown"]


def test_run_freshness_scan_rejects_unknown_kwargs(tmp_path: Path) -> None:
    """run_freshness_scan raises TypeError on unknown keyword arguments."""
    with pytest.raises(TypeError, match="unexpected keyword argument"):
        run_freshness_scan(paths=[tmp_path], unknown_flag=True)

    with pytest.raises(TypeError, match="alpha, beta"):
        run_freshness_scan(paths=[tmp_path], alpha=1, beta=2)


def test_wave_runner_rejects_invalid_task_id_unknown_kwargs_and_self_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WaveRunner.run_task_in_worktree rejects unknown kwargs, invalid task_id, and self-approval without claiming."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-1", "Guard test", author="Arch")

    claim_calls: list[tuple[str, str]] = []
    orig_claim = db.claim_task

    def _spy_claim(task_id: str, agent: str, **kw: Any) -> bool:
        claim_calls.append((task_id, agent))
        return orig_claim(task_id, agent, **kw)

    monkeypatch.setattr(db, "claim_task", _spy_claim)
    runner = WaveRunner(db=db, worktree_mgr=None)
    noop = lambda _p: True

    with pytest.raises(TypeError, match="Unexpected keyword argument"):
        runner.run_task_in_worktree("TSK-1", "agent-a", noop, verifier="agent-b", bogus=1)

    for bad_id in ("", "../escape", "bad id", 123):
        ok, msg = runner.run_task_in_worktree(bad_id, "agent-a", noop, verifier="agent-b")  # type: ignore[arg-type]
        assert ok is False and "Invalid task_id" in msg

    for bad_verifier in (None, "", "agent-a", "AGENT-A"):
        ok, msg = runner.run_task_in_worktree("TSK-1", "agent-a", noop, verifier=bad_verifier)
        assert ok is False and "Independent verifier required" in msg

    ok_w, msg_w = runner.run_task_in_worktree(
        "TSK-1", "agent-a", noop, allow_self_approval=True, health_waiver={"reason": "test"}
    )
    assert ok_w is False and "Health waivers are forbidden" in msg_w
    assert claim_calls == []
    assert db.get_task("TSK-1")["status"] == "todo"
