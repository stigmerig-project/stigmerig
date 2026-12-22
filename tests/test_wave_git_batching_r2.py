"""Red-first tests for Cycle 2 wave.py git subprocess reduction."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.wave import WorktreeManager, WaveRunner, _symbolic_head  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr or proc.stdout}"


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@e.st")
    _git(repo, "config", "user.name", "Test")
    (repo / "base.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "base.py")
    _git(repo, "commit", "-m", "init")


def test_symbolic_head_reads_git_head_file_without_spawning_git(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    _init_repo(repo)
    with patch("stigmerig.wave.subprocess.run", side_effect=AssertionError("should not spawn git")):
        assert _symbolic_head(repo) == "refs/heads/main"


def test_symbolic_head_returns_empty_when_detached_without_spawning_git(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    _init_repo(repo)
    _git(repo, "checkout", "--detach", "HEAD")
    with patch("stigmerig.wave.subprocess.run", side_effect=AssertionError("should not spawn git")):
        assert _symbolic_head(repo) == ""


def test_stage_and_collect_skips_redundant_numstat_spawn(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    wt_mgr = WorktreeManager(repo_root=repo)
    wt_path = wt_mgr.create_worktree("TASK-101")
    (wt_path / "hello world.py").write_text("a = 1\n", encoding="utf-8")
    (wt_path / "base.py").rename(wt_path / "renamed.py")

    runner = WaveRunner(db=object(), worktree_mgr=wt_mgr)  # type: ignore[arg-type]
    calls: list[list[str]] = []
    real_run = subprocess.run

    def _spy(cmd, *args, **kwargs):
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            calls.append(list(cmd))
        return real_run(cmd, *args, **kwargs)

    with patch.object(runner, "_pre_merge_error", return_value=None):
        with patch("stigmerig.wave.subprocess.run", side_effect=_spy):
            touched, err = runner._stage_and_collect_worktree_paths(wt_path, "TASK-101", "a", "main", "TASK-101")

    assert err is None
    assert touched is not None
    assert {"hello world.py", "base.py", "renamed.py"}.issubset(set(touched))
    assert not any("--numstat" in c for c in calls), f"Redundant numstat spawn found: {calls}"
