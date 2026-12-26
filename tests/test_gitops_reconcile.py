"""Red-first tests for gitops lock recovery, GitProbeError, orphan classification, and wave clean guards."""

from __future__ import annotations

import inspect
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import gitops  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.wave import WaveRunner, WorktreeManager  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    """Run git command in cwd and return stripped stdout."""
    proc = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _init_repo(root: Path) -> Path:
    """Initialize a scratch git repo with an initial commit on main."""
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
    return root


def test_nested_lock_discovery_and_recovery_in_linked_worktree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Discover and remove nested lock files across linked worktree gitdir and common-dir."""
    repo = _init_repo(tmp_path / "repo")
    wt_path = repo / ".worktrees" / "TSK-LOCK-1"
    wt_path.parent.mkdir(parents=True, exist_ok=True)
    _git(repo, "worktree", "add", "-b", "task/TSK-LOCK-1", str(wt_path))

    wt_gitdir = gitops.resolve_git_dir(wt_path)
    common_dir = gitops.resolve_git_common_dir(wt_path)
    assert wt_gitdir != common_dir

    wt_index_lock = wt_gitdir / "index.lock"
    wt_head_lock = wt_gitdir / "HEAD.lock"
    common_ref_lock = common_dir / "refs" / "heads" / "nested" / "branch.lock"
    common_ref_lock.parent.mkdir(parents=True, exist_ok=True)
    for lock_file in (wt_index_lock, wt_head_lock, common_ref_lock):
        lock_file.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    res = gitops.recover_git_locks(wt_path)
    assert res["ok"] is True
    assert res["status"] == "RECOVERED"
    assert not wt_index_lock.exists()
    assert not wt_head_lock.exists()
    assert not common_ref_lock.exists()


@pytest.mark.parametrize(
    ("platform_name", "probe_outcome"),
    [
        ("win32", OSError("tasklist missing")),
        ("win32", subprocess.CompletedProcess(["tasklist"], 1, stdout="", stderr="ERROR: access denied")),
        ("linux", OSError("pgrep missing")),
        ("linux", subprocess.CompletedProcess(["pgrep"], 2, stdout="", stderr="pgrep: syntax error")),
    ],
)
def test_git_probe_error_fail_closed_windows_and_posix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    platform_name: str,
    probe_outcome: Any,
) -> None:
    """find_active_git_processes raises GitProbeError and recover_git_locks fails closed as BLOCKED."""
    assert issubclass(gitops.GitProbeError, Exception)
    repo = _init_repo(tmp_path / "repo_probe")
    lock_file = repo / ".git" / "index.lock"
    lock_file.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(gitops.sys, "platform", platform_name)

    real_run = subprocess.run

    def _fake_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if cmd and str(cmd[0]) in ("tasklist", "pgrep"):
            if isinstance(probe_outcome, BaseException):
                raise probe_outcome
            return probe_outcome
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(gitops.subprocess, "run", _fake_run)

    with pytest.raises(gitops.GitProbeError):
        gitops.find_active_git_processes()

    res = gitops.recover_git_locks(repo)
    assert res["ok"] is False
    assert res["status"] == "BLOCKED"
    assert lock_file.exists()


def test_find_active_git_processes_docstring_mentions_machine_wide() -> None:
    """find_active_git_processes docstring documents its machine-wide probe scope."""
    doc = (gitops.find_active_git_processes.__doc__ or "").lower()
    assert "machine-wide" in doc or "machine wide" in doc


def test_classify_orphan_worktrees_distinguishes_clean_dirty_and_live_pid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """classify_orphan_worktrees distinguishes clean_orphan, dirty_orphan, and live_pid."""
    repo = _init_repo(tmp_path / "repo_cls")
    mgr = WorktreeManager(repo_root=repo)
    wt_clean = mgr.create_worktree("TSK-CLEAN")
    wt_dirty = mgr.create_worktree("TSK-DIRTY")
    wt_live = mgr.create_worktree("TSK-LIVE")

    (wt_dirty / "untracked.txt").write_text("dirty\n", encoding="utf-8")
    live_gd = gitops.resolve_git_dir(wt_live)
    (live_gd / "locked").write_text("active worker\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    classified = gitops.classify_orphan_worktrees(repo)
    by_id = {entry["task_id"]: entry["classification"] for entry in classified}
    assert by_id["TSK-CLEAN"] == "clean_orphan"
    assert by_id["TSK-DIRTY"] == "dirty_orphan"
    assert by_id["TSK-LIVE"] == "live_pid"
    assert wt_clean.is_dir()

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: ["PID 9999"])
    classified_busy = gitops.classify_orphan_worktrees(repo)
    assert all(entry["classification"] == "live_pid" for entry in classified_busy)


def test_reconcile_worktrees_defaults_dry_run_and_quarantines_dirty_orphan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """reconcile_worktrees defaults to dry_run=True and never deletes dirty_orphan."""
    repo = _init_repo(tmp_path / "repo_rec")
    mgr = WorktreeManager(repo_root=repo)
    wt_clean = mgr.create_worktree("TSK-CLEAN")
    wt_dirty = mgr.create_worktree("TSK-DIRTY")
    (wt_dirty / "wip.txt").write_text("keep me\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])
    dry_res = gitops.reconcile_worktrees(repo)
    assert dry_res["dry_run"] is True
    assert dry_res["removed"] == []
    assert wt_clean.exists()
    assert wt_dirty.exists()
    assert any(
        item["task_id"] == "TSK-DIRTY" and item.get("reason") == "DIRTY_ORPHAN_HOLD"
        for item in dry_res["quarantined"]
    )

    apply_res = gitops.reconcile_worktrees(repo, dry_run=False)
    assert apply_res["dry_run"] is False
    assert not wt_clean.exists()
    assert wt_dirty.exists()
    assert (wt_dirty / "wip.txt").read_text(encoding="utf-8") == "keep me\n"
    assert any(
        item["task_id"] == "TSK-DIRTY" and item.get("reason") == "DIRTY_ORPHAN_HOLD"
        for item in apply_res["quarantined"]
    )


def test_wave_remove_worktree_require_clean_refuses_dirty(tmp_path: Path) -> None:
    """WorktreeManager.remove_worktree defaults require_clean=True and refuses dirty worktrees."""
    sig = inspect.signature(WorktreeManager.remove_worktree)
    assert "require_clean" in sig.parameters
    assert sig.parameters["require_clean"].default is True

    repo = _init_repo(tmp_path / "repo_wave_clean")
    mgr = WorktreeManager(repo_root=repo)
    wt = mgr.create_worktree("TSK-DIRTY-WT")
    dirty_file = wt / "local_edit.txt"
    dirty_file.write_text("uncommitted\n", encoding="utf-8")

    with pytest.raises((RuntimeError, ValueError)):
        mgr.remove_worktree("TSK-DIRTY-WT")
    assert wt.exists()
    assert dirty_file.read_text(encoding="utf-8") == "uncommitted\n"


def test_wave_exception_handler_quarantines_without_delete(tmp_path: Path) -> None:
    """WaveRunner exception handler marks task blocked and quarantines worktree without deleting."""
    repo = _init_repo(tmp_path / "repo_wave_exc")
    db = StigmeRigDB(rig_dir=repo / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-EXC-1", "Quarantine on exception", author="arch")

    mgr = WorktreeManager(repo_root=repo)
    runner = WaveRunner(db=db, worktree_mgr=mgr)

    def _boom(wt: Path) -> bool:
        (wt / "partial.txt").write_text("preserve\n", encoding="utf-8")
        raise RuntimeError("simulated worker crash")

    ok, _msg = runner.run_task_in_worktree("TSK-EXC-1", "worker-1", _boom, verifier="verifier-1")
    assert ok is False
    task = db.get_task("TSK-EXC-1")
    assert task is not None and task["status"] == "blocked"
    wt_path = mgr.worktrees_dir / "TSK-EXC-1"
    assert wt_path.exists()
    assert (wt_path / "partial.txt").read_text(encoding="utf-8") == "preserve\n"

    with db.get_audit_conn() as conn:
        events = [dict(r) for r in conn.execute("SELECT * FROM audit_log WHERE task_id = ?", ("TSK-EXC-1",)).fetchall()]
    assert any(ev.get("verification_status") == "warn" for ev in events)
