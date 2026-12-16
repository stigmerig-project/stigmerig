"""Regression tests for Phase 1 topology symlink, gitops lock/checkpoint, and installer containment guards."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from stigmerig import gitops
from stigmerig.skills_installer import _assert_safe_path
from stigmerig.topology import build_polyglot_topology


def test_topology_skips_symlink_and_junction_entries(tmp_path: Path) -> None:
    """_scan_dir_tree must ignore symlinked or junction-backed files and directories."""
    (tmp_path / "real_mod.py").write_text("X = 1\n", encoding="utf-8")
    linked_dir = tmp_path / "linked_dir"
    linked_dir.mkdir()
    (linked_dir / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    linked_file = tmp_path / "linked_file.py"
    linked_file.write_text("Y = 2\n", encoding="utf-8")

    with patch(
        "stigmerig.topology._is_link_or_junction",
        side_effect=lambda p: p.name in {"linked_dir", "linked_file.py"},
    ):
        graph, _ = build_polyglot_topology(tmp_path)

    nodes = set(graph.nodes())
    assert "real_mod.py" in nodes
    assert "linked_file.py" not in nodes
    assert "linked_dir/secret.py" not in nodes


def test_gitops_lock_skips_directories_and_symlinks_and_checkpoint_json_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """list_git_lock_files ignores non-files/symlinks and checkpoint --json emits error JSON with rc=1."""
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    dir_lock = git_dir / "refs" / "bad.lock"
    dir_lock.mkdir(parents=True)
    real_lock = git_dir / "index.lock"
    real_lock.write_text("", encoding="utf-8")

    outside = tmp_path / "outside.lock"
    outside.write_text("keep", encoding="utf-8")
    sym_lock = git_dir / "sym.lock"
    try:
        os.symlink(outside, sym_lock)
    except OSError:
        pass

    locks = gitops.list_git_lock_files(git_dir, include_all_locks=True)
    assert real_lock in locks
    assert dir_lock not in locks
    assert sym_lock not in locks

    monkeypatch.setattr(
        gitops,
        "create_checkpoint",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("dirty tree blocked")),
    )
    ns = type("Args", (), {"subcommand": "create", "root": str(tmp_path), "label": "X", "force": False, "json": True})()
    rc = gitops.run_checkpoint_command(ns)
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"ok": False, "error": "dirty tree blocked"}


def test_skills_installer_assert_safe_path_rejects_nonexistent_traversal(tmp_path: Path) -> None:
    """_assert_safe_path must reject '..' traversal even when target does not yet exist."""
    skill_root = tmp_path / "skills"
    skill_root.mkdir()
    escaping = skill_root / ".." / "outside_nonexistent" / "SKILL.md"
    with pytest.raises(ValueError, match="escapes target root"):
        _assert_safe_path(escaping, skill_root)
