"""Tests for Phase 3 pytest helpers, batched wave git collection, WorktreeRunConfig, and canary.py."""

from __future__ import annotations

import dataclasses
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest


def test_run_cli_inproc_fixture(run_cli_inproc) -> None:
    rc, out, err = run_cli_inproc(["guide", "--tier", "L1", "--json"])
    assert rc == 0 and '"golden_path"' in out and err == ""


def test_worktree_run_config_is_frozen() -> None:
    from stigmerig.wave import WorktreeRunConfig

    assert dataclasses.is_dataclass(WorktreeRunConfig)
    cfg = WorktreeRunConfig(task_id="TSK-1", agent="a1", worktree_path=Path("."), command=("echo", "ok"))
    assert cfg.timeout_sec == 300 and cfg.lock_tests is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.task_id = "TSK-2"  # type: ignore[misc]


def test_canary_select_affected_tests_fallbacks(tmp_path: Path) -> None:
    from stigmerig import canary

    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_guide.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (repo / "tests" / "test_smoke.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    res_mod = canary.select_affected_tests(["src/stigmerig/guide.py"], repo)
    assert "tests/test_guide.py" in res_mod["tests"]
    assert res_mod["fallback_reason"] is not None

    res_full = canary.select_affected_tests(["src/stigmerig/completely_unknown_xyz.py"], repo)
    assert res_full["fallback_reason"] is not None
    assert len(res_full["tests"]) >= 1


def test_wave_batch_stage_handles_porcelain_and_fails_closed(tmp_path: Path) -> None:
    from stigmerig.wave import WaveRunner
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "t@e.st"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
    (repo / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "bin.dat").write_bytes(b"\x00\x01\x02\x03")
    subprocess.run(["git", "add", "mod.py", "bin.dat"], cwd=str(repo), check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)

    # Parse helper edge cases: untracked, modified, staged, renamed, deleted, binary
    porcelain = b"?? new.txt\x00 M mod.py\x00M  mod.py\x00R  new_name.py\x00old_name.py\x00 D gone.py\x00A  bin.dat\x00"
    numstat = "-\t-\tbin.dat\n1\t0\tmod.py\n"
    paths = WaveRunner._parse_batched_git_paths(porcelain, numstat)
    assert {"new.txt", "mod.py", "new_name.py", "old_name.py", "gone.py", "bin.dat"}.issubset(set(paths))

    with pytest.raises(RuntimeError):
        WaveRunner._parse_batched_git_paths(b"BADFORMAT", "")
