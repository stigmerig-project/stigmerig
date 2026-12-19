"""Hermetic unit tests for gate --progress ticker (TASK-19)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli_dispatch import _fast_parse_gate  # noqa: E402
from stigmerig.gate import _emit_gate_tick  # noqa: E402

_GIT_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
})


def _git_cmd(repo: Path, *args: str) -> str:
    """Execute git inside repo with stripped repo override env vars."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_STRIP}
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _make_dirty_git_rig(tmp_path: Path) -> Tuple[Path, Path]:
    """Create a temp git repo with .stigmerig config and one modified file."""
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}, indent=2), encoding="utf-8")
    (repo / "app.py").write_text("def add(x: int, y: int) -> int:\n    return x + y\n", encoding="utf-8")
    _git_cmd(repo, "init")
    _git_cmd(repo, "config", "user.name", "Tester")
    _git_cmd(repo, "config", "user.email", "tester@example.com")
    _git_cmd(repo, "add", "app.py")
    _git_cmd(repo, "commit", "-m", "init")
    (repo / "app.py").write_text("def add(x: int, y: int) -> int:\n    return x + y + 0\n", encoding="utf-8")
    return repo, rig_dir


def _run_gate_subprocess(repo: Path, rig_dir: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
    """Invoke `python -m stigmerig` gate command as a hermetic subprocess."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_STRIP}
    env["PYTHONPATH"] = str(SRC_DIR)
    cmd = [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "gate", *extra_args]
    return subprocess.run(cmd, cwd=str(repo), env=env, capture_output=True, text=True, check=False)


def test_fast_parse_gate_progress_flag() -> None:
    """_fast_parse_gate parses --progress (progress=True) and defaults to progress=False."""
    parsed_with = _fast_parse_gate(None, ["--changed", "--json", "--progress"])
    assert parsed_with is not None
    assert parsed_with.progress is True
    assert parsed_with.changed is True
    assert parsed_with.json is True

    parsed_without = _fast_parse_gate(None, ["--changed", "--json"])
    assert parsed_without is not None
    assert parsed_without.progress is False
    assert parsed_without.changed is True
    assert parsed_without.json is True


def test_emit_gate_tick_enabled_and_disabled(capsys: pytest.CaptureFixture[str]) -> None:
    """_emit_gate_tick writes nothing when disabled and writes formatted tick to stderr when enabled."""
    t0 = time.perf_counter()
    _emit_gate_tick(False, 1, "secrets", t0)
    captured_off = capsys.readouterr()
    assert captured_off.out == ""
    assert captured_off.err == ""

    _emit_gate_tick(True, 1, "secrets", t0)
    captured_on = capsys.readouterr()
    assert captured_on.out == ""
    match = re.fullmatch(r"\[gate 1/4\] secrets \((\d+\.\d+)ms\)", captured_on.err.strip())
    assert match is not None, f"Unexpected stderr tick: {captured_on.err!r}"
    assert float(match.group(1)) >= 0.0


def test_gate_subprocess_progress_emits_ticks_to_stderr_and_pure_json_stdout(tmp_path: Path) -> None:
    """`stigmerig gate --changed --progress --json` keeps stdout pure JSON and writes 4 ticks to stderr."""
    repo, rig_dir = _make_dirty_git_rig(tmp_path)
    proc = _run_gate_subprocess(repo, rig_dir, "--changed", "--progress", "--json")

    assert proc.returncode == 0, f"stderr={proc.stderr!r}, stdout={proc.stdout!r}"
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["mode"] == "changed"
    assert payload["scanned_files"] >= 1

    for idx in range(1, 5):
        assert f"[gate {idx}/4]" in proc.stderr


def test_gate_subprocess_without_progress_has_no_gate_ticks_on_stderr(tmp_path: Path) -> None:
    """`stigmerig gate --changed --json` leaves stderr free of `[gate ` ticks."""
    repo, rig_dir = _make_dirty_git_rig(tmp_path)
    proc = _run_gate_subprocess(repo, rig_dir, "--changed", "--json")

    assert proc.returncode == 0, f"stderr={proc.stderr!r}, stdout={proc.stdout!r}"
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert "[gate " not in proc.stderr
