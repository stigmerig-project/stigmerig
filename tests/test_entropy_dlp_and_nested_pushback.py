"""Hermetic unit tests for Shannon-entropy DLP scanning and nested git pushback context (TASK-6)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import leaks, pushback  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402


def _make_high_entropy_token(length: int = 32) -> str:
    """Build a synthetic high-entropy base64-like string (>=4.5 bits/char) without regex pattern hits."""
    alphabet = "X9kP2mQ7vL4nR8wZ1cJ5yH3bT6fG0dS9aE4uI8oK!@#%^*"
    return alphabet[:length]


def _init_git_repo(repo_dir: Path) -> None:
    """Initialize a scratch git repository with local author config."""
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True, capture_output=True)


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run stigmerig CLI in-process with cwd switched cleanly and stdout/stderr captured."""
    import contextlib
    import io
    from stigmerig.cli import main as cli_main

    out_buf, err_buf = io.StringIO(), io.StringIO()
    prev_cwd = os.getcwd()
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = int(cli_main(args))
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
    finally:
        os.chdir(prev_cwd)
    return subprocess.CompletedProcess(
        args=[sys.executable, "-m", "stigmerig", *args],
        returncode=rc,
        stdout=out_buf.getvalue(),
        stderr=err_buf.getvalue(),
    )


def test_shannon_entropy_empty_repeated_and_random_secret() -> None:
    """shannon_entropy returns 0.0 for empty, low value for repeated chars, and >4.5 for random secret."""
    assert leaks.shannon_entropy("") == 0.0
    assert leaks.shannon_entropy("a" * 32) == 0.0
    assert leaks.shannon_entropy("ab" * 16) < 1.5

    secret = _make_high_entropy_token(36)
    assert len(secret) == 36
    assert leaks.shannon_entropy(secret) > 4.5


def test_find_entropy_findings_detection_and_skips() -> None:
    """find_entropy_findings flags >=24 char high-entropy assignments and skips comments, SHA-256, placeholders, short values."""
    high_ent = _make_high_entropy_token(32)
    short_ent = _make_high_entropy_token(23)
    sha256_hex = "0123456789abcdef" * 4

    sample = "\n".join([
        f'# api_key = "{high_ent}"',
        f'// token: "{high_ent}"',
        f'/* secret = "{high_ent}" */',
        f' * password = "{high_ent}"',
        f'api_key = "{sha256_hex}"',
        f'api_key = "test_{high_ent}"',
        f'token: "example{high_ent}"',
        f'secret = "dummy{high_ent}"',
        f'password = "changeme{high_ent}"',
        f'auth_token = "xxxx{high_ent}"',
        f'api_key = "{short_ent}"',
        f'api_key = "{high_ent}"',
        f'token: "{high_ent}"',
    ])

    findings = leaks.find_entropy_findings("src/app.py", sample)
    assert len(findings) == 2
    assert [f["line"] for f in findings] == [12, 13]
    for item in findings:
        assert item["path"] == "src/app.py"
        assert item["source"] == "entropy"
        assert item["entropy"] >= 4.5

    # Verify 64-hex digest is explicitly skipped even below 4.5 threshold
    assert leaks.find_entropy_findings("src/app.py", f'api_key = "{sha256_hex}"', threshold=3.5) == []


def test_scan_secrets_entropy_opt_in_and_cli_exit_code(tmp_path: Path) -> None:
    """scan_secrets_in_paths and CLI ignore entropy-only secrets by default and flag them with entropy=True/--entropy."""
    high_ent = _make_high_entropy_token(32)
    target = tmp_path / "config.py"
    target.write_text(f'api_key = "{high_ent}"\n', encoding="utf-8")

    default_res = leaks.scan_secrets_in_paths(tmp_path, entropy=False)
    assert default_res["ok"] is True
    assert default_res["findings"] == []

    opt_in_res = leaks.scan_secrets_in_paths(tmp_path, entropy=True)
    assert opt_in_res["ok"] is False
    assert len(opt_in_res["findings"]) == 1
    assert opt_in_res["findings"][0]["source"] == "entropy"
    assert opt_in_res["findings"][0]["path"] == "config.py"

    run_res = leaks.run_secret_scan(tmp_path, entropy=True)
    assert run_res["ok"] is False
    assert len(run_res["findings"]) == 1

    cli_default = _run_cli(["secrets", "scan", "--root", str(tmp_path), "--json"], cwd=tmp_path)
    assert cli_default.returncode == 0
    assert json.loads(cli_default.stdout)["ok"] is True

    cli_entropy = _run_cli(["secrets", "scan", "--root", str(tmp_path), "--entropy", "--json"], cwd=tmp_path)
    assert cli_entropy.returncode == 1
    payload = json.loads(cli_entropy.stdout)
    assert payload["ok"] is False
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["source"] == "entropy"


def test_resolve_nested_git_context_root_and_nested_pkg(tmp_path: Path) -> None:
    """_resolve_nested_git_context keeps repo_root when not nested and switches to pkg_root with normalized paths when nested."""
    repo_root = tmp_path.resolve()
    non_nested_pkg = (tmp_path / "plain_pkg").resolve()
    non_nested_pkg.mkdir()

    # Same root -> keep repo_root
    git_root_same, paths_same = pushback._resolve_nested_git_context(
        repo_root, repo_root, ["mod.py", "sub/helper.py"]
    )
    assert git_root_same == repo_root
    assert paths_same == ["mod.py", "sub/helper.py"]

    # Subdir without .git -> keep repo_root
    git_root_no_git, paths_no_git = pushback._resolve_nested_git_context(
        repo_root, non_nested_pkg, ["plain_pkg/a.py"]
    )
    assert git_root_no_git == repo_root
    assert paths_no_git == ["plain_pkg/a.py"]

    # Subdir containing .git -> switch to pkg_root and normalize relative paths
    nested_pkg = (tmp_path / "subpkg").resolve()
    (nested_pkg / ".git").mkdir(parents=True)
    git_root_nested, paths_nested = pushback._resolve_nested_git_context(
        repo_root, nested_pkg, ["subpkg/a.py", "subpkg/inner/b.py", "other/x.py"]
    )
    assert git_root_nested == nested_pkg
    assert paths_nested == ["a.py", "inner/b.py", "other/x.py"]


def test_run_pushback_check_with_nested_git_repo(tmp_path: Path) -> None:
    """run_pushback_check computes non-zero blast_radius_count and nested churn_files from subpkg/.git."""
    # Parent workspace repo (has its own .git, does NOT touch subpkg/a.py in its log)
    _init_git_repo(tmp_path)
    (tmp_path / "README.md").write_text("workspace\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "parent init"], cwd=tmp_path, check=True, capture_output=True)

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    # Nested git repo inside subpkg/
    subpkg = tmp_path / "subpkg"
    subpkg.mkdir()
    _init_git_repo(subpkg)
    (subpkg / "pyproject.toml").write_text("[project]\nname = 'subpkg'\n", encoding="utf-8")
    (subpkg / "a.py").write_text("VALUE = 1\n", encoding="utf-8")
    (subpkg / "b.py").write_text("import a\n", encoding="utf-8")
    (subpkg / "c.py").write_text("from a import VALUE\n", encoding="utf-8")

    subprocess.run(
        ["git", "add", "pyproject.toml", "a.py", "b.py", "c.py"],
        cwd=subpkg,
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "commit", "-m", "nested init"], cwd=subpkg, check=True, capture_output=True)

    res = pushback.run_pushback_check(rig_dir, ["subpkg/a.py"])
    assert res["topology_skipped"] is False
    assert res["blast_radius_count"] == 2
    assert res["churn_files"] == ["a.py"]
    assert res["triggered"] is True
    assert "recent_churn_reversal" in res["tripwires"]
