"""Hermetic unit tests for Cycle 30 Track B federated escalation posture rollup and --strict gate."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import apply_rig_profile
from stigmerig.press import (
    build_federated_press_digest,
    build_front_page_digest,
    evaluate_federated_press_strict,
)

_OMIT = object()


def _init_rig(base: Path, name: str, *, profile: str | None = "solo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    if profile is not None:
        apply_rig_profile(rig.rig_dir, profile)
    return rig


def _synthetic_markers() -> dict[str, str]:
    return {
        "imm_glob": "imm_" + "glob_" + "vault/**",
        "team": "team:grp_" + "marker_" + "y8",
        "member": "human:bob_" + "marker_" + "z7",
    }


def _make_repo_digest(
    repo_id: str,
    *,
    escalation_posture: Any = _OMIT,
    policy_status: str = "PASS",
) -> dict[str, Any]:
    telem: dict[str, Any] = {"audit_chain_ok": True}
    if escalation_posture is not _OMIT:
        telem["escalation_posture"] = escalation_posture
    digest = build_front_page_digest(
        tasks=[
            {"id": "EP-1", "title": f"{repo_id} Epic", "status": "working", "tags": "epic"},
            {"id": "T-1", "parent_id": "EP-1", "title": "Task", "status": "todo", "tags": ""},
        ],
        events_by_task={},
        friction_entries=[],
        telemetry_summary=telem,
        repo_id=repo_id,
    )
    if escalation_posture is _OMIT:
        digest.pop("escalation_posture", None)
    digest["policy_status"] = policy_status
    digest["mcp_rbac_deny"] = 0
    return digest


def _healthy_base() -> dict[str, Any]:
    return {
        "policy_status": "PASS",
        "budget_status": "ok",
        "headline_counts": {
            "total_repos": 1,
            "total_visible_tasks": 2,
            "total_needs_you": 0,
            "all_audit_chains_ok": True,
        },
        "repos": [
            {
                "repo_id": "org/a",
                "policy_status": "PASS",
                "audit_chain_ok": True,
                "budget_status": "ok",
            }
        ],
    }


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_federated_escalation_rollup_ranking_counts_and_empty() -> None:
    """Rollup follows invalid > default > locked, counts flags accurately, preserves 4 headline keys, and fails closed on []."""
    locked_vp = _make_repo_digest(
        "org/locked-vp",
        escalation_posture={"status": "locked", "degraded": False, "policy_lock_configured": True, "require_verified_principal": True},
    )
    locked_no_vp = _make_repo_digest(
        "org/locked-no-vp",
        escalation_posture={"status": "locked", "degraded": False, "policy_lock_configured": True, "require_verified_principal": False},
    )
    default_r = _make_repo_digest(
        "org/default",
        escalation_posture={"status": "default", "degraded": False, "policy_lock_configured": False, "require_verified_principal": False},
    )
    invalid_r = _make_repo_digest(
        "org/invalid",
        escalation_posture={"status": "invalid", "degraded": True, "policy_lock_configured": False, "require_verified_principal": False},
    )

    all_locked = build_federated_press_digest([locked_vp, locked_no_vp])
    assert all_locked["escalation_posture"] == {
        "status": "locked",
        "degraded": False,
        "policy_lock_configured_count": 2,
        "require_verified_principal_count": 1,
        "repo_count": 2,
    }
    assert set(all_locked["headline_counts"].keys()) == {"total_repos", "total_visible_tasks", "total_needs_you", "all_audit_chains_ok"}

    mixed_default = build_federated_press_digest([locked_vp, default_r])
    assert mixed_default["escalation_posture"]["status"] == "default"
    assert mixed_default["escalation_posture"]["degraded"] is False
    assert mixed_default["escalation_posture"]["policy_lock_configured_count"] == 1
    assert mixed_default["escalation_posture"]["require_verified_principal_count"] == 1
    assert [
        (r["repo_id"], r["escalation_status"], r["policy_lock_configured"], r["require_verified_principal"])
        for r in mixed_default["repos"]
    ] == [("org/locked-vp", "locked", True, True), ("org/default", "default", False, False)]

    assert build_federated_press_digest([locked_vp, default_r, invalid_r])["escalation_posture"]["status"] == "invalid"
    assert build_federated_press_digest([default_r, invalid_r])["escalation_posture"]["degraded"] is True

    empty = build_federated_press_digest([])
    assert empty["escalation_posture"] == {
        "status": "invalid",
        "degraded": True,
        "policy_lock_configured_count": 0,
        "require_verified_principal_count": 0,
        "repo_count": 0,
    }


def test_federated_escalation_legacy_compat_returns_zero() -> None:
    """Digests omitting escalation_posture or carrying 'unknown' normalize to 'default' and pass --strict."""
    omitted = _make_repo_digest("org/legacy-omit", escalation_posture=_OMIT)
    unknown = _make_repo_digest("org/legacy-unk", escalation_posture={"status": "unknown", "degraded": True})
    fed = build_federated_press_digest([omitted, unknown])
    assert fed["escalation_posture"]["status"] == "default"
    assert fed["escalation_posture"]["degraded"] is False
    assert [r["escalation_status"] for r in fed["repos"]] == ["default", "default"]
    assert evaluate_federated_press_strict(fed, strict=True) == 0
    assert evaluate_federated_press_strict(_healthy_base(), strict=True) == 0


def test_federated_escalation_strict_gate_rejects_invalid_malformed_and_degraded() -> None:
    """Strict gate returns 1 on invalid status, malformed types, or degraded=True with non-invalid status."""
    bad_digests: list[dict[str, Any]] = [
        {**_healthy_base(), "escalation_posture": {"status": "invalid"}},
        {**_healthy_base(), "escalation_posture": "locked"},
        {**_healthy_base(), "escalation_posture": 123},
        {**_healthy_base(), "escalation_posture": {}},
        {**_healthy_base(), "escalation_posture": {"status": 123}},
        {**_healthy_base(), "repos": [{**_healthy_base()["repos"][0], "escalation_status": "invalid"}]},
        {**_healthy_base(), "repos": [{**_healthy_base()["repos"][0], "escalation_status": 123}]},
        {**_healthy_base(), "repos": [{**_healthy_base()["repos"][0], "escalation_status": {"status": "locked"}}]},
    ]
    for bad in bad_digests:
        assert evaluate_federated_press_strict(bad, strict=True) == 1
        assert evaluate_federated_press_strict(bad, strict=False) == 0

    for status in ("locked", "default"):
        degraded_repo = _make_repo_digest(
            "org/degraded",
            escalation_posture={"status": status, "degraded": True, "policy_lock_configured": True},
        )
        fed = build_federated_press_digest([degraded_repo])
        assert fed["escalation_posture"]["status"] == "invalid"
        assert fed["escalation_posture"]["degraded"] is True
        assert evaluate_federated_press_strict(fed, strict=True) == 1
        assert evaluate_federated_press_strict(fed, strict=False) == 0


def test_federated_escalation_markdown_header() -> None:
    """Markdown header renders Escalation status with locks and verified_principal counts."""
    locked_vp = _make_repo_digest(
        "org/a",
        escalation_posture={"status": "locked", "policy_lock_configured": True, "require_verified_principal": True},
    )
    locked_no_vp = _make_repo_digest(
        "org/b",
        escalation_posture={"status": "locked", "policy_lock_configured": True, "require_verified_principal": False},
    )
    default_r = _make_repo_digest("org/c", escalation_posture={"status": "default"})
    invalid_r = _make_repo_digest("org/d", escalation_posture={"status": "invalid", "degraded": True})

    assert "Escalation: `locked` (locks=2/2, verified_principal=1/2)" in build_federated_press_digest([locked_vp, locked_no_vp])["markdown"]
    assert "Escalation: `default` (locks=1/2, verified_principal=1/2)" in build_federated_press_digest([locked_vp, default_r])["markdown"]
    assert "Escalation: `invalid` (locks=1/2, verified_principal=1/2)" in build_federated_press_digest([locked_vp, invalid_r])["markdown"]
    assert "Escalation: `invalid` (locks=0/0, verified_principal=0/0)" in build_federated_press_digest([])["markdown"]


def test_federated_press_cli_escalation_e2e_and_zero_secret_echo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI E2E verifies default+locked passes --strict, corrupt lock fails --strict, and markers never echo."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    markers = _synthetic_markers()
    rig_solo = _init_rig(tmp_path, "solo_rig", profile="solo")
    rig_locked = _init_rig(tmp_path, "locked_rig", profile="enterprise")
    cfg = json.loads((rig_locked.rig_dir / "rig.json").read_text(encoding="utf-8"))
    cfg.update({
        "require_verified_principal": True,
        "immutable_globs": [markers["imm_glob"]],
        "team_members": {markers["team"]: [markers["member"]]},
    })
    (rig_locked.rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    (rig_locked.rig_dir / "policy.lock.json").write_text(json.dumps({"require_verified_principal": True}), encoding="utf-8")
    rig_corrupt = _init_rig(tmp_path, "corrupt_rig", profile="solo")
    (rig_corrupt.rig_dir / "policy.lock.json").write_text("{corrupt-json", encoding="utf-8")

    ok_args = ["--rig-dir", str(rig_solo.rig_dir), "press", "--federate", str(rig_solo.rig_dir), "--federate", str(rig_locked.rig_dir)]
    rc_j, out_j, err_j = _run_cli(capsys, [*ok_args, "--strict", "--format", "json"])
    assert rc_j == 0, err_j
    payload = json.loads(out_j)
    assert payload["escalation_posture"] == {
        "status": "default", "degraded": False, "policy_lock_configured_count": 1, "require_verified_principal_count": 1, "repo_count": 2,
    }
    rc_m, out_m, err_m = _run_cli(capsys, [*ok_args, "--strict", "--format", "markdown"])
    assert rc_m == 0, err_m
    assert "Escalation: `default` (locks=1/2, verified_principal=1/2)" in out_m

    bad_args = [*ok_args, "--federate", str(rig_corrupt.rig_dir)]
    rc_strict_j, out_strict_j, _ = _run_cli(capsys, [*bad_args, "--strict", "--format", "json"])
    assert rc_strict_j == 1
    assert json.loads(out_strict_j)["escalation_posture"]["status"] == "invalid"
    rc_strict_m, out_strict_m, _ = _run_cli(capsys, [*bad_args, "--strict", "--format", "markdown"])
    assert rc_strict_m == 1
    assert "Escalation: `invalid` (locks=2/3, verified_principal=1/3)" in out_strict_m
    rc_relaxed, _, _ = _run_cli(capsys, [*bad_args, "--format", "json"])
    assert rc_relaxed == 0

    for blob in (out_j, out_m, out_strict_j, out_strict_m):
        for raw_marker in markers.values():
            assert raw_marker not in blob


def test_federated_press_per_repo_markdown_reflects_evaluated_posture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Per-repo front_page markdown rendered in _run_federated_press reflects evaluated budget_status and escalation_posture."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rig = _init_rig(tmp_path, "posture_rig", profile="solo")
    cfg = json.loads((rig.rig_dir / "rig.json").read_text(encoding="utf-8"))
    cfg["budgets"] = {"max_tokens": 10000, "max_usd": 10.0, "warn_ratio": 0.8}
    (rig.rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    (rig.rig_dir / "policy.lock.json").write_text(json.dumps({"require_verified_principal": True}), encoding="utf-8")

    captured_repo_digests: list[dict[str, Any]] = []
    real_builder = build_federated_press_digest

    def _spy_builder(repo_digests: Any, **kwargs: Any) -> dict[str, Any]:
        captured_repo_digests.extend(repo_digests)
        return real_builder(repo_digests, **kwargs)

    monkeypatch.setattr("stigmerig.press.build_federated_press_digest", _spy_builder)
    rc, _, err = _run_cli(capsys, ["--rig-dir", str(rig.rig_dir), "press", "--federate", str(rig.rig_dir), "--format", "json"])
    assert rc == 0, err
    assert len(captured_repo_digests) == 1
    repo_digest = captured_repo_digests[0]
    assert repo_digest["budget_status"] == "ok"
    assert repo_digest["escalation_posture"]["status"] == "locked"
    assert "- Budget: ok | Escalation: locked" in repo_digest["markdown"]
