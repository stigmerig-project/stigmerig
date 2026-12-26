"""Red-first tests for doctor orphan worktrees, TORN_COUPLED_TX detection, and --fix reconciliation."""

from __future__ import annotations

from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import doctor, gitops  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.wave import WorktreeManager  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    """Run git command in cwd and return stripped stdout."""
    proc = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _init_git_and_rig(root: Path) -> tuple[Path, StigmeRigDB]:
    """Create a git repo with an initialized StigmeRig state directory."""
    root.mkdir(parents=True, exist_ok=True)
    for cmd in (
        ("init", "-b", "main"),
        ("config", "user.name", "Test User"),
        ("config", "user.email", "test@example.com"),
        ("config", "commit.gpgsign", "false"),
        ("config", "tag.gpgsign", "false"),
        ("config", "core.fsmonitor", "false"),
    ):
        _git(root, *cmd)
    (root / "base.txt").write_text("base\n", encoding="utf-8")
    _git(root, "add", "base.txt")
    _git(root, "commit", "-m", "init")

    rig = StigmeRigDB(rig_dir=root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return root, rig


def _snapshot_files(root: Path) -> dict[Path, tuple[int, str]]:
    """Capture mtime_ns and sha256 for all files under root."""
    return {
        p.relative_to(root): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_run_rig_doctor_reports_orphan_worktrees_and_torn_coupled_tx(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_rig_doctor reports orphan_worktrees and both TORN_COUPLED_TX mismatch directions."""
    repo, rig = _init_git_and_rig(tmp_path / "repo_doc")
    mgr = WorktreeManager(repo_root=repo)
    mgr.create_worktree("TSK-ORPHAN-1")

    # Direction 1: queue_without_audit (task marked done in queue.db without matching audit row)
    rig.create_task("TSK-TORN-Q", "Queue without audit")
    with closing(sqlite3.connect(str(rig.queue_db_path))) as qconn:
        qconn.execute("UPDATE tasks SET status = 'done' WHERE id = 'TSK-TORN-Q'")
        qconn.commit()

    # Direction 2: audit_without_queue (completed audit row for task missing from queue.db)
    rig.log_audit("TSK-TORN-A", "complete", "worker-1", "verified", payload="{}")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    report = doctor.run_rig_doctor(rig.rig_dir)

    orphans = report["queue_and_leases"].get("orphan_worktrees")
    assert isinstance(orphans, list) and len(orphans) >= 1
    assert any(item.get("task_id") == "TSK-ORPHAN-1" for item in orphans)

    all_issues = [
        *report["state_and_audit"]["issues"],
        *report["policy_and_hygiene"]["issues"],
        *report["queue_and_leases"]["issues"],
    ]
    torn_issues = [iss for iss in all_issues if iss.get("code") == "TORN_COUPLED_TX"]
    assert torn_issues, f"Expected TORN_COUPLED_TX issue in {all_issues!r}"

    torn_events = report.get("torn_coupled_tx") or report["state_and_audit"].get("torn_coupled_tx") or []
    assert any(ev.get("kind") == "queue_without_audit" and ev.get("authoritative") == "audit.db" for ev in torn_events)
    assert any(ev.get("kind") == "audit_without_queue" and ev.get("authoritative") == "audit.db" for ev in torn_events)


def test_build_doctor_autofix_preview_is_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_doctor_autofix_preview leaves queue.db, audit.db, locks, and worktrees untouched."""
    repo, rig = _init_git_and_rig(tmp_path / "repo_preview")
    rig.create_task("TSK-EXP-1", "Expired lease")
    rig.claim_task("TSK-EXP-1", "worker-1")
    with closing(sqlite3.connect(str(rig.queue_db_path))) as qconn:
        qconn.execute("UPDATE tasks SET lease_until = '2000-01-01T00:00:00Z' WHERE id = 'TSK-EXP-1'")
        qconn.commit()

    mgr = WorktreeManager(repo_root=repo)
    wt_dirty = mgr.create_worktree("TSK-DIRTY-PREV")
    (wt_dirty / "edit.txt").write_text("keep\n", encoding="utf-8")
    nested_lock = repo / ".git" / "refs" / "heads" / "main.lock"
    nested_lock.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    snap_rig = _snapshot_files(rig.rig_dir)
    snap_wt = _snapshot_files(wt_dirty)

    report = doctor.run_rig_doctor(rig.rig_dir)
    preview = doctor.build_doctor_autofix_preview(rig.rig_dir, report)
    assert preview["ok"] is True
    assert preview["dry_run"] is True
    assert nested_lock.exists()
    assert wt_dirty.exists()
    assert _snapshot_files(rig.rig_dir) == snap_rig
    assert _snapshot_files(wt_dirty) == snap_wt


def test_run_rig_doctor_fix_reclaims_leases_recovers_locks_and_quarantines_dirty_orphan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_rig_doctor_fix reclaims expired leases, clears nested locks, and quarantines dirty orphans with exit 0."""
    repo, rig = _init_git_and_rig(tmp_path / "repo_fix")
    rig.create_task("TSK-EXP-FIX", "Expired lease task")
    rig.claim_task("TSK-EXP-FIX", "worker-1")
    with closing(sqlite3.connect(str(rig.queue_db_path))) as qconn:
        qconn.execute("UPDATE tasks SET lease_until = '2000-01-01T00:00:00Z' WHERE id = 'TSK-EXP-FIX'")
        qconn.commit()

    mgr = WorktreeManager(repo_root=repo)
    wt_dirty = mgr.create_worktree("TSK-DIRTY-ORPHAN")
    (wt_dirty / "unsaved.txt").write_text("keep\n", encoding="utf-8")

    nested_lock = gitops.resolve_git_dir(wt_dirty) / "index.lock"
    nested_lock.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    res = doctor.run_rig_doctor_fix(rig.rig_dir)

    assert res["ok"] is True
    assert res["exit_code"] == 0
    assert res["skipped"] == []
    assert isinstance(res.get("quarantined"), list)
    assert any(
        item.get("task_id") == "TSK-DIRTY-ORPHAN" and item.get("reason") == "DIRTY_ORPHAN_HOLD"
        for item in res["quarantined"]
    )
    assert wt_dirty.exists()
    assert (wt_dirty / "unsaved.txt").read_text(encoding="utf-8") == "keep\n"
    assert not nested_lock.exists()

    reclaimed = rig.get_task("TSK-EXP-FIX")
    assert reclaimed is not None
    assert reclaimed["status"] == "todo"
    assert reclaimed["claimed_by"] is None
