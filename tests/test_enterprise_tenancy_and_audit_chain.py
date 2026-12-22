"""Hermetic unit tests for TASK-2 enterprise tenancy, Merkle audit verification, press limit, and refocus."""

from __future__ import annotations

import hashlib
import json
import contextlib
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import (  # noqa: E402
    GENESIS_HASH,
    SHA256_HEX_PATTERN,
    compute_audit_merkle_root,
    load_allowed_teams,
    validate_team_slug,
)
from stigmerig.press import apply_front_page_limit, build_front_page_digest  # noqa: E402


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_validate_team_slug_accepts_valid_and_rejects_invalid() -> None:
    """validate_team_slug accepts lowercase slugs, defaults None to 'default', and rejects invalid inputs."""
    assert validate_team_slug(None) == "default"
    assert validate_team_slug("default") == "default"
    assert validate_team_slug("platform-1") == "platform-1"
    assert validate_team_slug("sec.ops_2") == "sec.ops_2"

    for bad in ("", "Alpha", "TEAM", "my team", " alpha", "a/b", "a\\b", "-leading", ".dot", 123):
        with pytest.raises(ValueError, match="Invalid team"):
            validate_team_slug(bad)


def test_compute_audit_merkle_root_empty_even_odd_and_mutation() -> None:
    """compute_audit_merkle_root handles empty, even, and odd lists deterministically and detects any mutation."""
    assert compute_audit_merkle_root([]) == GENESIS_HASH

    hashes_4 = [hashlib.sha256(f"e{i}".encode("utf-8")).hexdigest() for i in range(4)]
    hashes_3 = hashes_4[:3]

    root_even = compute_audit_merkle_root(hashes_4)
    root_odd = compute_audit_merkle_root(hashes_3)
    assert SHA256_HEX_PATTERN.fullmatch(root_even)
    assert SHA256_HEX_PATTERN.fullmatch(root_odd)
    assert root_even == compute_audit_merkle_root([h.upper() for h in hashes_4])
    assert root_odd == compute_audit_merkle_root(list(hashes_3))

    # Odd count duplicates the trailing leaf when pairing.
    pair_01 = hashlib.sha256(f"{hashes_3[0]}:{hashes_3[1]}".encode("utf-8")).hexdigest()
    pair_22 = hashlib.sha256(f"{hashes_3[2]}:{hashes_3[2]}".encode("utf-8")).hexdigest()
    expected_odd = hashlib.sha256(f"{pair_01}:{pair_22}".encode("utf-8")).hexdigest()
    assert root_odd == expected_odd

    # Single-entry mutation at any index changes the Merkle root.
    for idx in range(len(hashes_4)):
        mutated = list(hashes_4)
        mutated[idx] = hashlib.sha256(f"mut-{idx}".encode("utf-8")).hexdigest()
        assert compute_audit_merkle_root(mutated) != root_even

    for idx in range(len(hashes_3)):
        mutated = list(hashes_3)
        mutated[idx] = hashlib.sha256(f"mut-odd-{idx}".encode("utf-8")).hexdigest()
        assert compute_audit_merkle_root(mutated) != root_odd


def test_multi_team_tasks_and_legacy_db_compatibility(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Multi-team create/list isolate namespaces and legacy DBs without team column default cleanly."""
    rig = _init_rig(tmp_path, "multi")
    t_alpha = rig.create_task("TSK-A1", "Alpha work", team="alpha")
    t_beta = rig.create_task("TSK-B1", "Beta work", team="beta")
    t_def = rig.create_task("TSK-D1", "Default work")

    assert t_alpha["team"] == "alpha"
    assert t_beta["team"] == "beta"
    assert t_def["team"] == "default"

    assert [t["id"] for t in rig.list_tasks(team="alpha")] == ["TSK-A1"]
    assert [t["id"] for t in rig.list_tasks(team="beta")] == ["TSK-B1"]
    assert [t["id"] for t in rig.list_tasks(team="default")] == ["TSK-D1"]
    assert {t["id"] for t in rig.list_tasks()} == {"TSK-A1", "TSK-B1", "TSK-D1"}

    # Verify CLI --team on task create and task list.
    rc, out, _ = _run_cli(
        capsys,
        ["--rig-dir", str(rig.rig_dir), "task", "create", "--id", "TSK-A2", "--title", "CLI Alpha", "--team", "alpha"],
    )
    assert rc == 0
    assert json.loads(out)["team"] == "alpha"

    rc, out, _ = _run_cli(
        capsys,
        ["--rig-dir", str(rig.rig_dir), "task", "list", "--team", "alpha", "--json"],
    )
    assert rc == 0
    assert [row["id"] for row in json.loads(out)] == ["TSK-A1", "TSK-A2"]

    # Legacy queue.db without a `team` column returns [] for non-default team and rows for 'default'.
    legacy_dir = tmp_path / "legacy" / ".stigmerig"
    legacy_dir.mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(str(legacy_dir / "queue.db"))) as conn:
        conn.execute(
            """
            CREATE TABLE tasks (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 100,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                claimed_by TEXT,
                lease_until TEXT,
                version INTEGER NOT NULL DEFAULT 0,
                context_path TEXT,
                parent_id TEXT,
                tags TEXT,
                author TEXT,
                archetype TEXT DEFAULT 'diff_synthesizer'
            )
            """
        )
        conn.execute("CREATE TABLE task_events (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, event_type TEXT, agent TEXT, payload TEXT, timestamp TEXT)")
        conn.execute(
            """
            INSERT INTO tasks (id, title, status, priority, created_at, updated_at)
            VALUES ('TSK-LEG', 'Legacy Task', 'todo', 100, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
            """
        )
        conn.commit()

    legacy_rig = StigmeRigDB(rig_dir=legacy_dir)
    assert legacy_rig.list_tasks(team="alpha") == []
    assert [t["id"] for t in legacy_rig.list_tasks(team="default")] == ["TSK-LEG"]


def test_allowed_teams_fails_closed_on_create_and_claim(tmp_path: Path) -> None:
    """rig.json allowed_teams fails closed with PermissionError on create_task and pre-existing claim_task."""
    rig = _init_rig(tmp_path, "allowlist")
    rig.create_task("TSK-GAMMA-PRE", "Pre-existing gamma task", team="gamma")

    cfg_path = rig.rig_dir / "rig.json"
    cfg_path.write_text(json.dumps({"allowed_teams": ["alpha", "beta"]}), encoding="utf-8")

    assert load_allowed_teams(rig.rig_dir) == ("alpha", "beta")

    created = rig.create_task("TSK-ALPHA-OK", "Allowed alpha task", team="alpha")
    assert created["team"] == "alpha"

    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.create_task("TSK-GAMMA-DENY", "Denied gamma task", team="gamma")

    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.claim_task("TSK-GAMMA-PRE", agent="worker-1")


def test_verify_audit_chain_detailed_and_cli_tamper_detection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """verify_audit_chain_detailed and CLI audit verify --json return Merkle root and fail on tampering."""
    rig = _init_rig(tmp_path, "audit")

    empty_detail = rig.verify_audit_chain_detailed()
    assert empty_detail["ok"] is True
    assert empty_detail["entries"] == 0
    assert empty_detail["merkle_root"] == GENESIS_HASH

    rig.create_task("TSK-AUD-1", "First audited task")
    rig.log_audit("TSK-AUD-1", "manual_check", "verifier-1", "verified", "ok")

    detail = rig.verify_audit_chain_detailed()
    assert detail["ok"] is True
    assert detail["entries"] == 2
    assert SHA256_HEX_PATTERN.fullmatch(detail["merkle_root"])
    assert detail["merkle_root"] != GENESIS_HASH

    rc, out, _ = _run_cli(capsys, ["--rig-dir", str(rig.rig_dir), "audit", "verify", "--json"])
    assert rc == 0
    cli_payload = json.loads(out)
    assert cli_payload["ok"] is True
    assert cli_payload["entries"] == 2
    assert cli_payload["merkle_root"] == detail["merkle_root"]

    # Tamper directly with row 1 in audit.db and verify failure in both DB and CLI.
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
        conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = 1")
        conn.commit()

    bad_detail = rig.verify_audit_chain_detailed()
    assert bad_detail["ok"] is False

    rc_bad, out_bad, _ = _run_cli(capsys, ["--rig-dir", str(rig.rig_dir), "audit", "verify", "--json"])
    assert rc_bad == 1
    bad_payload = json.loads(out_bad)
    assert bad_payload["ok"] is False


def test_apply_front_page_limit_ranking_truncation_and_validation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """apply_front_page_limit prioritizes waiting_human/review/blocked epics, truncates, and validates limit."""
    tasks: list[dict[str, Any]] = [
        {"id": "EP-LOW", "title": "Low priority epic", "status": "working", "tags": "epic", "priority": 10},
        {"id": "TSK-L1", "title": "Todo leaf", "status": "todo", "parent_id": "EP-LOW", "tags": "", "priority": 10},
        {"id": "EP-REV", "title": "Review epic", "status": "working", "tags": "epic", "priority": 20},
        {"id": "TSK-R1", "title": "Needs review", "status": "review", "parent_id": "EP-REV", "tags": "", "priority": 20},
        {"id": "EP-TOP", "title": "High attention epic", "status": "working", "tags": "epic", "priority": 30},
        {"id": "TSK-T1", "title": "Waiting human", "status": "blocked", "parent_id": "EP-TOP", "tags": "waiting_human", "priority": 30},
        {"id": "TSK-T2", "title": "Blocked child", "status": "blocked", "parent_id": "EP-TOP", "tags": "", "priority": 31},
    ]
    digest = build_front_page_digest(tasks, {}, [], {"audit_chain_ok": True}, repo_id="test-repo")

    untouched = apply_front_page_limit(digest, None)
    assert untouched["truncated_epics"] == 0
    assert [j["epic_id"] for j in untouched["journals"]] == ["EP-LOW", "EP-REV", "EP-TOP"]
    assert untouched["markdown"] == digest["markdown"]

    limited = apply_front_page_limit(digest, 2)
    assert limited["truncated_epics"] == 1
    assert [j["epic_id"] for j in limited["journals"]] == ["EP-TOP", "EP-REV"]
    assert "(+1 more epics; omit --limit to view all)" in limited["markdown"]

    for bad_limit in (-1, -5, True, False):
        with pytest.raises(ValueError, match="non-negative integer"):
            apply_front_page_limit(digest, bad_limit)

    # Verify CLI `press --limit` integration.
    rig = _init_rig(tmp_path, "press")
    rig.create_task("EP-A", "Epic A", tags="epic")
    rig.create_task("TSK-A", "Leaf A", parent_id="EP-A")
    rig.create_task("EP-B", "Epic B", tags="epic")
    rig.create_task("TSK-B", "Leaf B", parent_id="EP-B")
    rig.fail_task("TSK-B", agent="worker-1", reason="Needs attention")

    rc, out, _ = _run_cli(
        capsys,
        ["--rig-dir", str(rig.rig_dir), "press", "--scope", "front_page", "--limit", "1", "--format", "json"],
    )
    assert rc == 0
    press_out = json.loads(out)
    assert press_out["truncated_epics"] == 1
    assert [j["epic_id"] for j in press_out["journals"]] == ["EP-B"]


def test_cli_refocus_team_and_no_git_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI refocus --team alpha --no-git --json returns only alpha tasks and skips git probing."""
    rig = _init_rig(tmp_path, "refocus")
    rig.create_task("TSK-ALPHA-1", "Alpha active", team="alpha", priority=10)
    rig.create_task("TSK-BETA-1", "Beta active", team="beta", priority=5)
    rig.create_task("TSK-DEF-1", "Default active", priority=1)

    def _fail_if_called(*_args: Any, **_kwargs: Any) -> list[str]:
        raise AssertionError("_collect_refocus_modified_files should not be called with --no-git")

    monkeypatch.setattr(cli, "_collect_refocus_modified_files", _fail_if_called)

    rc, out, _ = _run_cli(
        capsys,
        ["--rig-dir", str(rig.rig_dir), "refocus", "--team", "alpha", "--no-git", "--json"],
    )
    assert rc == 0
    payload = json.loads(out)
    assert [t["id"] for t in payload["active_tasks"]] == ["TSK-ALPHA-1"]
    assert payload["counts"]["total_active"] == 1
    assert payload["modified_files"] == []
