"""Hermetic unit tests for federated Press budget_status rollup, --json alias, and --output containment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import apply_rig_profile, estimate_text_tokens
from stigmerig.guide import GUIDE_TOPICS, render_guide
from stigmerig.press import build_federated_press_digest, evaluate_federated_press_strict


def _init_rig(base: Path, name: str, *, profile: str | None = "solo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    if profile is not None:
        apply_rig_profile(rig.rig_dir, profile)
    return rig


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _write_rig_budgets(rig: StigmeRigDB, budgets: Any) -> None:
    cfg_path = rig.rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["budgets"] = budgets
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")


def _make_repo_digest(repo_id: str, budget_status: Any = "ok") -> dict[str, Any]:
    return {
        "repo_id": repo_id,
        "headline_counts": {"visible_tasks": 2, "epics": 1, "needs_you": 1, "audit_chain_ok": True},
        "policy_status": "PASS",
        "budget_status": budget_status,
        "mcp_rbac_deny": 0,
        "journals": [],
    }


def _make_strict_digest(
    budget_status: Any = "ok",
    *,
    repo_budget: Any = "ok",
    policy_status: str = "PASS",
) -> dict[str, Any]:
    return {
        "policy_status": policy_status,
        "budget_status": budget_status,
        "headline_counts": {
            "total_repos": 2,
            "total_visible_tasks": 4,
            "total_needs_you": 1,
            "all_audit_chains_ok": True,
        },
        "repos": [
            {"repo_id": "org/a", "policy_status": "PASS", "audit_chain_ok": True, "budget_status": "ok"},
            {"repo_id": "org/b", "policy_status": policy_status, "audit_chain_ok": True, "budget_status": repo_budget},
        ],
    }


def test_federated_press_budget_status_rollup_ranking() -> None:
    """build_federated_press_digest ranks budget_status worst-wins while keeping headline_counts at 4 keys."""
    cases = [
        (["unconfigured"], "unconfigured"),
        (["unconfigured", "ok"], "ok"),
        (["ok", "downgrade"], "downgrade"),
        (["unconfigured", "ok", "downgrade", "halt"], "halt"),
        (["ok", "halt", "error"], "error"),
    ]
    for statuses, expected in cases:
        repos = [_make_repo_digest(f"org/r{idx}", status) for idx, status in enumerate(statuses)]
        digest = build_federated_press_digest(repos)
        assert digest["budget_status"] == expected
        assert [r["budget_status"] for r in digest["repos"]] == statuses
        assert set(digest["headline_counts"].keys()) == {
            "total_repos",
            "total_visible_tasks",
            "total_needs_you",
            "all_audit_chains_ok",
        }
        assert f"Budget: `{expected}`" in digest["markdown"]


def test_evaluate_federated_press_strict_budget_halt_and_error() -> None:
    """evaluate_federated_press_strict allows unconfigured/ok/downgrade and fails closed on halt/error/malformed."""
    for ok_status in ("unconfigured", "ok", "downgrade"):
        for policy in ("PASS", "WARN"):
            healthy = _make_strict_digest(ok_status, repo_budget=ok_status, policy_status=policy)
            assert evaluate_federated_press_strict(healthy, strict=True) == 0

    for bad_status in ("halt", "error", "unknown", 123, True):
        top_bad = _make_strict_digest(bad_status)
        assert evaluate_federated_press_strict(top_bad, strict=True) == 1
        assert evaluate_federated_press_strict(top_bad, strict=False) == 0

        repo_bad = _make_strict_digest("ok", repo_budget=bad_status)
        assert evaluate_federated_press_strict(repo_bad, strict=True) == 1
        assert evaluate_federated_press_strict(repo_bad, strict=False) == 0


def test_cli_federated_press_budget_halt_strict_and_corrupt_usage(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI press --federate surfaces budget_status halt/error and fails closed under --strict without skipping."""
    rig_ok = _init_rig(tmp_path, "rig_ok")
    rig_halt = _init_rig(tmp_path, "rig_halt")
    _write_rig_budgets(rig_halt, {"max_tokens": 1000, "max_usd": 1.0, "warn_ratio": 0.8})
    rig_halt.create_task("TSK-H1", "Over Budget Task")
    rig_halt.record_task_usage("TSK-H1", "done", {"tokens_in": 800, "tokens_out": 300, "cost_usd": 0.25})

    halt_argv = ["--rig-dir", str(rig_ok.rig_dir), "press", "--federate", str(rig_ok.rig_dir), "--federate", str(rig_halt.rig_dir), "--json"]
    rc_halt_relaxed, out_halt_relaxed, err_halt_relaxed = _run_cli(capsys, halt_argv)
    assert rc_halt_relaxed == 0, err_halt_relaxed
    assert json.loads(out_halt_relaxed)["budget_status"] == "halt"

    rc_halt_strict, out_halt_strict, err_halt_strict = _run_cli(capsys, [*halt_argv, "--strict"])
    assert rc_halt_strict == 1
    assert err_halt_strict == ""
    halt_payload = json.loads(out_halt_strict)
    assert halt_payload["budget_status"] == "halt"
    assert [r["budget_status"] for r in halt_payload["repos"]] == ["unconfigured", "halt"]

    rig_bad_budget = _init_rig(tmp_path, "rig_bad_budget")
    _write_rig_budgets(rig_bad_budget, "malformed-budgets-string")
    bad_argv = ["--rig-dir", str(rig_ok.rig_dir), "press", "--federate", str(rig_ok.rig_dir), "--federate", str(rig_bad_budget.rig_dir), "--strict", "--json"]
    rc_bad, out_bad, err_bad = _run_cli(capsys, bad_argv)
    assert rc_bad == 1
    assert err_bad == ""
    bad_payload = json.loads(out_bad)
    assert bad_payload["budget_status"] == "error"
    assert bad_payload["skipped_repos"] == []
    assert [r["budget_status"] for r in bad_payload["repos"]] == ["unconfigured", "error"]


def test_cli_press_json_alias_and_conflict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """press --json emits valid JSON for single and federated scopes and rejects --format markdown."""
    rig = _init_rig(tmp_path, "json_alias_rig")
    rig.create_task("EP-J1", "JSON Epic", tags="epic")

    for base_args in (["press"], ["press", "--federate", str(rig.rig_dir)]):
        rc_ok, out_ok, err_ok = _run_cli(capsys, ["--rig-dir", str(rig.rig_dir), *base_args, "--json"])
        assert rc_ok == 0, err_ok
        assert err_ok == ""
        parsed = json.loads(out_ok)
        assert parsed["tier"] in ("front_page", "federated_front_page")

        rc_bad, out_bad, err_bad = _run_cli(
            capsys,
            ["--rig-dir", str(rig.rig_dir), *base_args, "--json", "--format", "markdown"],
        )
        assert rc_bad == 1
        assert out_bad == ""
        assert "--json cannot be combined with --format markdown" in err_bad


def test_cli_press_output_single_and_federated_and_containment(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--output writes atomic JSON/Markdown even on --strict exit 1 and blocks rig/.git/.env targets."""
    rig_a = _init_rig(tmp_path, "out_a", profile="solo")
    rig_b = _init_rig(tmp_path, "out_b", profile=None)

    single_out = tmp_path / "artifacts" / "single.json"
    rc_s, out_s, err_s = _run_cli(capsys, ["--rig-dir", str(rig_a.rig_dir), "press", "--json", "--output", str(single_out)])
    assert rc_s == 0, err_s
    assert "Wrote press digest to" in out_s
    assert json.loads(single_out.read_text(encoding="utf-8"))["tier"] == "front_page"

    fed_out = tmp_path / "artifacts" / "fed.md"
    rc_f, out_f, err_f = _run_cli(
        capsys,
        ["--rig-dir", str(rig_a.rig_dir), "press", "--federate", str(rig_a.rig_dir), "--federate", str(rig_b.rig_dir), "--strict", "--format", "markdown", "--output", str(fed_out)],
    )
    assert rc_f == 1
    assert err_f == ""
    assert "Wrote press digest to" in out_f
    assert fed_out.read_text(encoding="utf-8").startswith("# Federated Front Page")

    blocked_targets = [
        rig_a.rig_dir / "leak.json",
        rig_b.rig_dir / "leak.json",
        tmp_path / ".git" / "leak.json",
        tmp_path / ".env",
    ]
    for target in blocked_targets:
        rc_blk, out_blk, err_blk = _run_cli(
            capsys,
            ["--rig-dir", str(rig_a.rig_dir), "press", "--federate", str(rig_a.rig_dir), "--federate", str(rig_b.rig_dir), "--json", "--output", str(target)],
        )
        assert rc_blk == 1
        assert out_blk == ""
        assert err_blk != ""
        assert not target.exists()


def test_guide_press_sync(tmp_path: Path) -> None:
    """GUIDE_TOPICS['press'] lists --json, --output, budget_status while L1 guide stays <= 250 tokens."""
    press_topic = GUIDE_TOPICS["press"]
    assert "--json" in press_topic["flags"]
    assert "--output" in press_topic["flags"]
    assert "budget_status" in press_topic["json_keys"]

    rig_dir = tmp_path / "guide_rig" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_guide = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_guide)["estimated_tokens_composite"] <= 250
