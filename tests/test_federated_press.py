"""Hermetic unit tests for TASK-15 federated Press digest and airgap-safe CLI dispatch."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.cli_dispatch import _validate_federated_rig_path
from stigmerig.db import StigmeRigDB
from stigmerig.press import _rank_epic_entry, build_federated_press_digest, build_front_page_digest


def _init_rig(base: Path, name: str) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_rank_epic_entry_and_build_federated_press_digest_rollup_ranking_limit_and_validation() -> None:
    """build_federated_press_digest rolls up counts, ranks urgent epics first, truncates, and rejects bad limits."""
    assert _rank_epic_entry({"counts": {"waiting_human": 1, "review": 1, "blocked": 1, "total": 5, "done": 2}}) == (-3, -3)
    assert _rank_epic_entry({}) == (0, 0)

    repo_a = build_front_page_digest(
        tasks=[
            {"id": "EP-A-CALM", "title": "Calm Epic A", "status": "working", "tags": "epic"},
            {"id": "A-1", "parent_id": "EP-A-CALM", "title": "Todo A1", "status": "todo", "tags": ""},
            {"id": "EP-A-REV", "title": "Review Epic A", "status": "working", "tags": "epic"},
            {"id": "A-2", "parent_id": "EP-A-REV", "title": "Needs Review", "status": "review", "tags": ""},
        ],
        events_by_task={},
        friction_entries=[],
        telemetry_summary={"audit_chain_ok": True},
        repo_id="org/repo-a",
    )
    repo_b = build_front_page_digest(
        tasks=[
            {"id": "EP-B-WAIT", "title": "Waiting Human Epic B", "status": "working", "tags": "epic"},
            {"id": "B-1", "parent_id": "EP-B-WAIT", "title": "Blocked on human", "status": "blocked", "tags": "human-hold"},
            {"id": "B-2", "parent_id": "EP-B-WAIT", "title": "Also blocked", "status": "blocked", "tags": ""},
            {"id": "EP-B-BLK", "title": "Blocked Epic B", "status": "working", "tags": "epic"},
            {"id": "B-3", "parent_id": "EP-B-BLK", "title": "Blocked item", "status": "blocked", "tags": ""},
            {"id": "B-4", "parent_id": "EP-B-BLK", "title": "Open item", "status": "todo", "tags": ""},
        ],
        events_by_task={},
        friction_entries=[],
        telemetry_summary={"audit_chain_ok": True},
        repo_id="org/repo-b",
    )

    # EP-B-WAIT has waiting_human=1 + blocked=2 -> urgent=3
    # EP-B-BLK has blocked=1, remaining=2 -> urgent=1, remaining=2
    # EP-A-REV has review=1, remaining=1 -> urgent=1, remaining=1
    # EP-A-CALM has urgent=0, remaining=1
    digest = build_federated_press_digest([repo_a, repo_b], limit=2)
    assert digest["schema_version"] == 1
    assert digest["tier"] == "federated_front_page"
    assert digest["headline_counts"] == {
        "total_repos": 2,
        "total_visible_tasks": 10,
        "total_needs_you": 4,
        "all_audit_chains_ok": True,
    }
    assert digest["truncated_epics"] == 2
    assert [(e["repo_id"], e["epic_id"]) for e in digest["top_epics"]] == [
        ("org/repo-b", "EP-B-WAIT"),
        ("org/repo-b", "EP-B-BLK"),
    ]
    assert "(+2 more epics across federated repos)" in digest["markdown"]

    # Unbounded when limit is None or 0.
    unbounded = build_federated_press_digest([repo_a, repo_b], limit=None)
    assert unbounded["truncated_epics"] == 0
    assert [(e["repo_id"], e["epic_id"]) for e in unbounded["top_epics"]] == [
        ("org/repo-b", "EP-B-WAIT"),
        ("org/repo-b", "EP-B-BLK"),
        ("org/repo-a", "EP-A-REV"),
        ("org/repo-a", "EP-A-CALM"),
    ]
    zero_limit = build_federated_press_digest([repo_a, repo_b], limit=0)
    assert zero_limit["truncated_epics"] == 0
    assert len(zero_limit["top_epics"]) == 4

    # Audit chain rollup flips to False if any repo chain is not True or if no repos are passed.
    repo_bad_chain = build_front_page_digest([], {}, [], {"audit_chain_ok": False}, repo_id="org/repo-bad")
    mixed = build_federated_press_digest([repo_a, repo_bad_chain], limit=4)
    assert mixed["headline_counts"]["all_audit_chains_ok"] is False
    empty = build_federated_press_digest([])
    assert empty["headline_counts"] == {
        "total_repos": 0,
        "total_visible_tasks": 0,
        "total_needs_you": 0,
        "all_audit_chains_ok": False,
    }

    for bad_limit in (-1, -10, True, False):
        with pytest.raises(ValueError, match="non-negative integer"):
            build_federated_press_digest([repo_a], limit=bad_limit)  # type: ignore[arg-type]


def test_validate_federated_rig_path_blocks_unsafe_missing_uninitialized_and_sentinel(tmp_path: Path) -> None:
    """_validate_federated_rig_path enforces airgap, traversal, sentinel, and non-creating DB checks."""
    # Empty / whitespace paths
    for empty_raw in ("", "   ", "\t"):
        assert _validate_federated_rig_path(empty_raw) == (None, "empty_path")

    # Path traversal segments
    for trav in ("../other/.stigmerig", "a/../b/.stigmerig", r"a\..\b\.stigmerig"):
        assert _validate_federated_rig_path(trav) == (None, "path_traversal_blocked")

    # Airgap-blocked segments (case-insensitive)
    for idx, seg in enumerate(("Restricted", "restricted", "Personal", "personal")):
        blocked_dir = tmp_path / f"airgap_{idx}" / seg / ".stigmerig"
        blocked_dir.mkdir(parents=True)
        assert _validate_federated_rig_path(str(blocked_dir)) == (None, "airgap_blocked_segment")

    # Missing directory (must not create dir or DBs)
    missing_dir = tmp_path / "missing_repo" / ".stigmerig"
    assert _validate_federated_rig_path(str(missing_dir)) == (None, "rig_dir_missing")
    assert not missing_dir.exists()
    assert not (missing_dir / "queue.db").exists()
    assert not (missing_dir / "audit.db").exists()

    # Uninitialized directory (empty or partial DBs; must not create queue.db / audit.db)
    uninit_dir = tmp_path / "uninit" / ".stigmerig"
    uninit_dir.mkdir(parents=True)
    assert _validate_federated_rig_path(str(uninit_dir)) == (None, "uninitialized_rig")
    assert not (uninit_dir / "queue.db").exists()
    assert not (uninit_dir / "audit.db").exists()

    partial_q_only = tmp_path / "partial_q" / ".stigmerig"
    partial_q_only.mkdir(parents=True)
    (partial_q_only / "queue.db").write_bytes(b"")
    assert _validate_federated_rig_path(str(partial_q_only)) == (None, "uninitialized_rig")
    assert not (partial_q_only / "audit.db").exists()

    # Ancestor DO_NOT_READ_UNLESS_REQUESTED.md sentinel blocks even an initialized child rig
    sentinel_root = tmp_path / "guarded_vault"
    sentinel_rig = _init_rig(sentinel_root, "nested_repo")
    (sentinel_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel", encoding="utf-8")
    assert _validate_federated_rig_path(str(sentinel_rig.rig_dir)) == (None, "sentinel_blocked")

    # Valid initialized rig resolves cleanly
    valid_rig = _init_rig(tmp_path, "valid_repo")
    resolved, err = _validate_federated_rig_path(str(valid_rig.rig_dir))
    assert err is None
    assert resolved == valid_rig.rig_dir.resolve()


def test_cli_federated_press_json_aggregates_skips_blocked_and_leaves_missing_untouched(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI press --federate aggregates valid rigs, records skipped_repos, exits 0, and creates zero DBs in missing dirs."""
    rig_a = _init_rig(tmp_path, "rigA")
    rig_a.create_task("EP-A1", "Alpha Epic 1", tags="epic")
    rig_a.create_task("TSK-A1", "Alpha Todo", parent_id="EP-A1")
    rig_a.create_task("EP-A2", "Alpha Epic 2", tags="epic")
    rig_a.create_task("TSK-A2", "Alpha Blocked", parent_id="EP-A2")
    rig_a.fail_task("TSK-A2", agent="worker-a", reason="Blocked on spec")

    rig_b = _init_rig(tmp_path, "rigB")
    rig_b.create_task("EP-B1", "Beta Epic 1", tags="epic")
    rig_b.create_task("TSK-B1", "Beta Urgent", parent_id="EP-B1", tags="human-hold")
    rig_b.fail_task("TSK-B1", agent="worker-b", reason="Needs human review")
    rig_b.create_task("EP-B2", "Beta Epic 2", tags="epic")
    rig_b.create_task("TSK-B2", "Beta Todo", parent_id="EP-B2")

    sentinel_parent = tmp_path / "vault_box"
    sentinel_rig = _init_rig(sentinel_parent, "secret_sub")
    (sentinel_parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("do not read", encoding="utf-8")

    restricted_rig = _init_rig(tmp_path, "Restricted")
    missing_rig = tmp_path / "never_created" / ".stigmerig"

    rc, out, err = _run_cli(
        capsys,
        [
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
            str(sentinel_rig.rig_dir),
            "--federate",
            str(restricted_rig.rig_dir),
            "--federate",
            str(missing_rig),
            "--limit",
            "2",
            "--format",
            "json",
        ],
    )
    assert rc == 0, err
    payload: dict[str, Any] = json.loads(out)
    assert payload["schema_version"] == 1
    assert payload["tier"] == "federated_front_page"
    assert payload["headline_counts"] == {
        "total_repos": 2,
        "total_visible_tasks": 8,
        "total_needs_you": 2,
        "all_audit_chains_ok": True,
    }
    assert [r["repo_id"] for r in payload["repos"]] == ["rigA", "rigB"]
    assert len(payload["top_epics"]) == 2
    assert payload["truncated_epics"] == 2
    assert payload["top_epics"][0]["epic_id"] == "EP-B1"
    assert payload["top_epics"][1]["epic_id"] == "EP-A2"

    skipped_by_dir = {entry["rig_dir"]: entry["reason"] for entry in payload["skipped_repos"]}
    assert skipped_by_dir == {
        str(sentinel_rig.rig_dir): "sentinel_blocked",
        str(restricted_rig.rig_dir): "airgap_blocked_segment",
        str(missing_rig): "rig_dir_missing",
    }
    assert not missing_rig.exists()
    assert not (missing_rig / "queue.db").exists()
    assert not (missing_rig / "audit.db").exists()


def test_cli_federated_press_markdown_header_and_skipped_repos(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Markdown output from federated press starts with '# Federated Front Page' and displays 'Skipped Repos:'."""
    rig_a = _init_rig(tmp_path, "rigA")
    rig_a.create_task("EP-A1", "Alpha Epic", tags="epic")
    rig_a.create_task("TSK-A1", "Alpha Task", parent_id="EP-A1")

    personal_rig = tmp_path / "Personal" / ".stigmerig"

    rc, out, err = _run_cli(
        capsys,
        [
            "--rig-dir",
            str(rig_a.rig_dir),
            "press",
            "--scope",
            "front_page",
            "--federate",
            str(rig_a.rig_dir),
            "--federate",
            str(personal_rig),
            "--format",
            "markdown",
        ],
    )
    assert rc == 0, err
    assert out.startswith("# Federated Front Page")
    assert "Skipped Repos: 1" in out

    # Also verify pure builder markdown omits Skipped Repos when none were skipped.
    pure_md = build_federated_press_digest([], skipped_repos=[])["markdown"]
    assert pure_md.startswith("# Federated Front Page")
    assert "Skipped Repos:" not in pure_md
