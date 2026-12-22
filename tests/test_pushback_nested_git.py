"""Red-first tests for nested-git pushback resolution and default scan exclusions."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.pushback import run_pushback_check  # noqa: E402
from stigmerig.traps_config import load_rig_config  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr or proc.stdout}"


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test User")


def test_pushback_resolves_nested_git_repo_without_package_marker(tmp_path: Path) -> None:
    """Nested .git repo without pyproject.toml resolves git_root_rel and checks nested checkpoints."""
    ws_root = tmp_path / "workspace"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(
        json.dumps({"high_friction_globs": ["**/core.py"]}),
        encoding="utf-8",
    )

    nested = ws_root / "nested_repo"
    _init_repo(nested)
    core_file = nested / "core.py"
    core_file.write_text("VALUE = 1\n", encoding="utf-8")
    _git(nested, "add", "core.py")
    _git(nested, "commit", "-m", "init nested")

    # No checkpoint tag yet -> uncheckpointed_high_friction should fire.
    res_no_cp = run_pushback_check(rig_dir, ["nested_repo/core.py"])
    assert len(json.dumps(res_no_cp).encode("utf-8")) < 8192
    assert res_no_cp["git_root_rel"] == "nested_repo"
    assert res_no_cp["git_skipped"] is None
    assert "uncheckpointed_high_friction" in res_no_cp["tripwires"]

    # Create checkpoint tag INSIDE nested repo (NOT parent ws_root!) -> clears warning.
    _git(nested, "tag", "checkpoint/pre-test")
    res_with_cp = run_pushback_check(rig_dir, ["nested_repo/core.py"])
    assert res_with_cp["git_root_rel"] == "nested_repo"
    assert res_with_cp["git_skipped"] is None
    assert "uncheckpointed_high_friction" not in res_with_cp["tripwires"]


def test_pushback_reports_explicit_git_skipped_when_no_git_root(tmp_path: Path) -> None:
    """Non-git workspace reports git_root_rel=None and git_skipped='no_git_root' explicitly."""
    ws_root = tmp_path / "plain_ws"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (ws_root / "mod.py").write_text("X = 1\n", encoding="utf-8")

    res = run_pushback_check(rig_dir, ["mod.py"])
    assert res["git_root_rel"] is None
    assert res["git_skipped"] == "no_git_root"


def test_default_scan_exclude_dirs_and_explicit_empty_override(tmp_path: Path) -> None:
    """load_rig_config supplies safe default scan.exclude_dirs while honoring explicit [] override."""
    rig_default = tmp_path / "def_rig" / ".stigmerig"
    rig_default.mkdir(parents=True)
    cfg_default = load_rig_config(rig_default)
    for required in (".git", ".worktrees", ".stigmerig", "node_modules", ".venv", "__pycache__"):
        assert required in cfg_default["scan"]["exclude_dirs"]

    rig_override = tmp_path / "ovr_rig" / ".stigmerig"
    rig_override.mkdir(parents=True)
    (rig_override / "rig.json").write_text(
        json.dumps({"scan": {"exclude_dirs": []}}),
        encoding="utf-8",
    )
    cfg_override = load_rig_config(rig_override)
    assert cfg_override["scan"]["exclude_dirs"] == ()
