"""Hermetic unit tests for Cycle 13 Track B federated Press governance rollup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import apply_rig_profile, estimate_text_tokens
from stigmerig.guide import GUIDE_TOPICS, render_guide
from stigmerig.press import (
    _normalize_repo_governance,
    _render_federated_markdown,
    build_federated_press_digest,
    build_front_page_digest,
)


def _init_rig(base: Path, name: str) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _make_repo_digest(
    repo_id: str,
    *,
    policy_status: Any = "PASS",
    mcp_rbac_deny: Any = 0,
    epic_ids: tuple[str, ...] = ("EP-1",),
) -> dict[str, Any]:
    tasks: list[dict[str, Any]] = []
    for idx, eid in enumerate(epic_ids, start=1):
        tasks.append({"id": eid, "title": f"{repo_id} {eid}", "status": "working", "tags": "epic"})
        tasks.append({"id": f"{eid}-T{idx}", "parent_id": eid, "title": f"Task {idx}", "status": "todo", "tags": ""})
    digest = build_front_page_digest(
        tasks=tasks,
        events_by_task={},
        friction_entries=[],
        telemetry_summary={"audit_chain_ok": True},
        repo_id=repo_id,
    )
    digest["policy_status"] = policy_status
    digest["mcp_rbac_deny"] = mcp_rbac_deny
    return digest


def test_federated_governance_rollup_policy_and_rbac_deny() -> None:
    """Multi-repo rollup computes worst policy_status, sums mcp_rbac_deny, and keeps headline_counts keys exact."""
    repo_pass_a = _make_repo_digest("org/pass-a", policy_status="PASS", mcp_rbac_deny=2)
    repo_pass_b = _make_repo_digest("org/pass-b", policy_status="PASS", mcp_rbac_deny=5)
    repo_warn = _make_repo_digest("org/warn", policy_status="WARN", mcp_rbac_deny=3)
    repo_fail = _make_repo_digest("org/fail", policy_status="FAIL", mcp_rbac_deny=4)

    all_pass = build_federated_press_digest([repo_pass_a, repo_pass_b])
    assert all_pass["policy_status"] == "PASS"
    assert all_pass["mcp_rbac_deny"] == 7
    assert set(all_pass["headline_counts"].keys()) == {
        "total_repos",
        "total_visible_tasks",
        "total_needs_you",
        "all_audit_chains_ok",
    }

    pass_warn = build_federated_press_digest([repo_pass_a, repo_warn])
    assert pass_warn["policy_status"] == "WARN"
    assert pass_warn["mcp_rbac_deny"] == 5
    assert [(r["repo_id"], r["policy_status"], r["mcp_rbac_deny"]) for r in pass_warn["repos"]] == [
        ("org/pass-a", "PASS", 2),
        ("org/warn", "WARN", 3),
    ]

    pass_fail = build_federated_press_digest([repo_pass_a, repo_fail])
    assert pass_fail["policy_status"] == "FAIL"
    assert pass_fail["mcp_rbac_deny"] == 6

    warn_fail = build_federated_press_digest([repo_warn, repo_fail, repo_pass_b])
    assert warn_fail["policy_status"] == "FAIL"
    assert warn_fail["mcp_rbac_deny"] == 12
    assert set(warn_fail["headline_counts"].keys()) == {
        "total_repos",
        "total_visible_tasks",
        "total_needs_you",
        "all_audit_chains_ok",
    }


def test_federated_governance_empty_repo_list() -> None:
    """Empty repo list fails closed on policy_status and reports zero mcp_rbac_deny."""
    digest = build_federated_press_digest([])
    assert digest["policy_status"] == "FAIL"
    assert digest["mcp_rbac_deny"] == 0
    assert digest["repos"] == []
    assert digest["headline_counts"] == {
        "total_repos": 0,
        "total_visible_tasks": 0,
        "total_needs_you": 0,
        "all_audit_chains_ok": False,
    }


def test_normalize_repo_governance_handles_invalid_status_and_bad_deny() -> None:
    """_normalize_repo_governance and rollup normalize unknown status to FAIL and negative/bool deny to 0."""
    assert _normalize_repo_governance({"policy_status": "pass", "mcp_rbac_deny": 4}) == ("PASS", 4)
    assert _normalize_repo_governance({"policy_status": "warn", "mcp_rbac_deny": 0}) == ("WARN", 0)

    for bad_status in ("BOGUS", "unknown", "", None, 123):
        status, _ = _normalize_repo_governance({"policy_status": bad_status, "mcp_rbac_deny": 1})
        assert status == "FAIL"

    for bad_deny in (-1, -42, True, False, "3", 2.5, None):
        _, deny = _normalize_repo_governance({"policy_status": "PASS", "mcp_rbac_deny": bad_deny})
        assert deny == 0

    weird_a = _make_repo_digest("org/weird-a", policy_status="INVALID", mcp_rbac_deny=-5)
    weird_b = _make_repo_digest("org/weird-b", policy_status="PASS", mcp_rbac_deny=True)
    good_c = _make_repo_digest("org/good-c", policy_status="PASS", mcp_rbac_deny=3)

    digest = build_federated_press_digest([weird_a, weird_b, good_c])
    assert digest["policy_status"] == "FAIL"
    assert digest["mcp_rbac_deny"] == 3
    assert [(r["repo_id"], r["policy_status"], r["mcp_rbac_deny"]) for r in digest["repos"]] == [
        ("org/weird-a", "FAIL", 0),
        ("org/weird-b", "PASS", 0),
        ("org/good-c", "PASS", 3),
    ]


def test_federated_markdown_header_and_cowan_bound() -> None:
    """Federated markdown header includes Policy and MCP RBAC Deny and stays Cowan-bounded (<= 4 epic + 1 header)."""
    repo_a = _make_repo_digest(
        "org/alpha",
        policy_status="PASS",
        mcp_rbac_deny=2,
        epic_ids=("EP-A1", "EP-A2", "EP-A3"),
    )
    repo_b = _make_repo_digest(
        "org/beta",
        policy_status="WARN",
        mcp_rbac_deny=5,
        epic_ids=("EP-B1", "EP-B2", "EP-B3"),
    )

    digest = build_federated_press_digest([repo_a, repo_b], limit=4)
    md = digest["markdown"]
    bullets = [line for line in md.splitlines() if line.startswith("- ")]

    assert len(bullets) == 5  # 1 header bullet + 4 epic bullets
    assert "Policy: `WARN`" in bullets[0]
    assert "MCP RBAC Deny: 7" in bullets[0]
    assert len(digest["top_epics"]) == 4
    assert digest["truncated_epics"] == 2
    assert "_(+2 more epics across federated repos)_" in md

    direct_md = _render_federated_markdown(
        headline={"total_repos": 1, "total_visible_tasks": 2, "total_needs_you": 0, "all_audit_chains_ok": True},
        kept=[],
        truncated=0,
        skipped_count=0,
        rollup={"policy_status": "PASS", "budget_status": "unconfigured", "mcp_rbac_deny": 0},
    )
    assert "Policy: `PASS` | Budget: `unconfigured` | Escalation: `default` (locks=0/1, verified_principal=0/1) | MCP RBAC Deny: 0" in direct_md


def test_cli_federated_press_governance_e2e_json_and_markdown(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI press --federate surfaces enterprise/solo PASS + deny=3, missing rig.json/corrupt stats FAIL/0, and skips sentinel."""
    rig_a = _init_rig(tmp_path, "repo_a")
    apply_rig_profile(rig_a.rig_dir, "enterprise")
    (rig_a.rig_dir / "mcp_rbac_stats.json").write_text(
        json.dumps({"schema_version": 1, "allow": 10, "deny": 3}),
        encoding="utf-8",
    )
    rig_a.create_task("EP-A1", "Alpha Epic", tags="epic")
    rig_a.create_task("TSK-A1", "Alpha Task", parent_id="EP-A1")

    rig_b = _init_rig(tmp_path, "repo_b")
    assert not (rig_b.rig_dir / "rig.json").exists()
    (rig_b.rig_dir / "mcp_rbac_stats.json").write_text("{corrupt-json", encoding="utf-8")
    rig_b.create_task("EP-B1", "Beta Epic", tags="epic")
    rig_b.create_task("TSK-B1", "Beta Task", parent_id="EP-B1")

    sentinel_root = tmp_path / "guarded_vault"
    rig_c = _init_rig(sentinel_root, "repo_c")
    apply_rig_profile(rig_c.rig_dir, "solo")
    (rig_c.rig_dir / "mcp_rbac_stats.json").write_text(
        json.dumps({"schema_version": 1, "allow": 1, "deny": 99}),
        encoding="utf-8",
    )
    rig_c.create_task("EP-SECRET", "Secret Sentinel Epic", tags="epic")
    (sentinel_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel", encoding="utf-8")

    base_argv = [
        "--rig-dir",
        str(rig_a.rig_dir),
        "press",
        "--scope",
        "front_page",
        "--federate",
        str(rig_a.rig_dir),
        "--federate",
        str(rig_b.rig_dir),
        "--federate",
        str(rig_c.rig_dir),
    ]

    rc_json, out_json, err_json = _run_cli(capsys, [*base_argv, "--format", "json"])
    assert rc_json == 0, err_json
    payload: dict[str, Any] = json.loads(out_json)
    assert payload["policy_status"] == "FAIL"
    assert payload["mcp_rbac_deny"] == 3
    assert [(r["repo_id"], r["policy_status"], r["mcp_rbac_deny"]) for r in payload["repos"]] == [
        ("repo_a", "PASS", 3),
        ("repo_b", "FAIL", 0),
    ]
    assert payload["skipped_repos"] == [{"rig_dir": str(rig_c.rig_dir), "reason": "sentinel_blocked"}]
    assert "EP-SECRET" not in out_json

    rc_md, out_md, err_md = _run_cli(capsys, [*base_argv, "--format", "markdown"])
    assert rc_md == 0, err_md
    assert out_md.startswith("# Federated Front Page")
    assert "Policy: `FAIL`" in out_md
    assert "MCP RBAC Deny: 3" in out_md
    assert "Skipped Repos: 1" in out_md
    assert "EP-SECRET" not in out_md


def test_guide_press_topics_and_l1_token_budget(tmp_path: Path) -> None:
    """GUIDE_TOPICS['press']['json_keys'] includes governance keys and L1 guide stays <= 250 composite tokens."""
    press_keys = GUIDE_TOPICS["press"]["json_keys"]
    assert "policy_status" in press_keys
    assert "mcp_rbac_deny" in press_keys

    rig_dir = tmp_path / "guide_repo" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_default = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_default)["estimated_tokens_composite"] <= 250

    apply_rig_profile(rig_dir, "enterprise")
    l1_enterprise = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_enterprise)["estimated_tokens_composite"] <= 250

    press_l2 = render_guide(rig_dir=rig_dir, topic="press")
    assert "policy_status" in press_l2
    assert "mcp_rbac_deny" in press_l2
