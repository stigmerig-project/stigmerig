"""Worker-safe pytest fixtures and template caching for StigmeRig."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Iterator, Optional

import pytest

from stigmerig import db as db_mod


def _is_under_temp(path: Path) -> bool:
    try:
        temp_root = Path(tempfile.gettempdir()).resolve()
        return path.resolve().is_relative_to(temp_root)
    except OSError:
        return False


def _has_any_link(self_db: db_mod.StigmeRigDB) -> bool:
    is_link = db_mod._is_link_or_junction
    candidates = [self_db.rig_dir, self_db.rig_dir.parent]
    for attr in ("_raw_rig_dir", "_input_rig_dir"):
        raw = getattr(self_db, attr, None)
        if isinstance(raw, Path):
            candidates.extend((raw, raw.parent))
    return any(is_link(cand) for cand in candidates)


def _clone_rig_template(self_db: db_mod.StigmeRigDB, tmpl_root: Path, scaffold_icm: bool) -> None:
    shutil.copytree(tmpl_root / ".stigmerig", self_db.rig_dir, symlinks=False)
    if scaffold_icm:
        parent = self_db.rig_dir.parent
        for name in ("AGENTS.md", "CONTEXT.md"):
            shutil.copy2(tmpl_root / name, parent / name)


@pytest.fixture(scope="session", autouse=True)
def _default_python_engine_for_unit_tests() -> Iterator[None]:
    """Keep unit tests on pure Python unless a test clears or overrides STIGMERIG_ENGINE."""
    previous = os.environ.get("STIGMERIG_ENGINE")
    if previous is None:
        os.environ["STIGMERIG_ENGINE"] = "python"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("STIGMERIG_ENGINE", None)
        else:
            os.environ["STIGMERIG_ENGINE"] = previous


@pytest.fixture(scope="session", autouse=True)
def _fast_git_test_env() -> Iterator[None]:
    """Skip host/system git config scans and optional locks during tests."""
    updates = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    previous = {key: os.environ.get(key) for key in updates}
    for key, val in updates.items():
        if previous[key] is None:
            os.environ[key] = val
    try:
        yield
    finally:
        for key, old in previous.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old


@pytest.fixture(scope="session", autouse=True)
def _fast_init_rig_template(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Clone clean per-worker SQLite/ICM rig templates when all safety guards hold."""
    base_dir = tmp_path_factory.mktemp("stigmerig_rig_tmpl")
    tmpl_icm = base_dir / "icm"
    tmpl_bare = base_dir / "bare"
    tmpl_icm.mkdir()
    tmpl_bare.mkdir()
    orig_init_rig = db_mod.StigmeRigDB.init_rig
    orig_is_link = db_mod._is_link_or_junction
    orig_atomic_write = db_mod._atomic_write_text
    orig_init_rig(db_mod.StigmeRigDB(rig_dir=tmpl_icm / ".stigmerig"), scaffold_icm=True)
    orig_init_rig(db_mod.StigmeRigDB(rig_dir=tmpl_bare / ".stigmerig"), scaffold_icm=False)

    def _can_clone(self_db: db_mod.StigmeRigDB, scaffold_icm: bool, sync_icm: bool, profile: Optional[str]) -> bool:
        if sync_icm or profile is not None:
            return False
        if db_mod._is_link_or_junction is not orig_is_link or db_mod._atomic_write_text is not orig_atomic_write:
            return False
        if os.path.lexists(self_db.rig_dir) or not self_db.rig_dir.parent.is_dir():
            return False
        if not _is_under_temp(self_db.rig_dir) or _has_any_link(self_db):
            return False
        if scaffold_icm:
            parent = self_db.rig_dir.parent
            for name in ("AGENTS.md", "CONTEXT.md"):
                target = parent / name
                if os.path.lexists(target) or db_mod._is_link_or_junction(target):
                    return False
        return True

    def _fast_init(
        self_db: db_mod.StigmeRigDB,
        scaffold_icm: bool = True,
        sync_icm: bool = False,
        profile: Optional[str] = None,
    ) -> Optional[str]:
        if _can_clone(self_db, scaffold_icm, sync_icm, profile):
            _clone_rig_template(self_db, tmpl_icm if scaffold_icm else tmpl_bare, scaffold_icm)
            return None
        return orig_init_rig(self_db, scaffold_icm=scaffold_icm, sync_icm=sync_icm, profile=profile)

    db_mod.StigmeRigDB.init_rig = _fast_init  # type: ignore[method-assign]
    try:
        yield
    finally:
        db_mod.StigmeRigDB.init_rig = orig_init_rig  # type: ignore[method-assign]


@pytest.fixture(scope="session")
def rig_template_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Reusable clean initialized rig template directory for new tests."""
    root = tmp_path_factory.mktemp("stigmerig_shared_rig")
    db_mod.StigmeRigDB(rig_dir=root / ".stigmerig").init_rig(scaffold_icm=True)
    return root


@pytest.fixture(scope="session")
def git_repo_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Reusable clean initialized git repository template for new tests."""
    repo_dir = tmp_path_factory.mktemp("stigmerig_shared_git") / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "TestAgent"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "agent@test.local"], cwd=str(repo_dir), check=True, capture_output=True)
    (repo_dir / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "Initial commit"], cwd=str(repo_dir), check=True, capture_output=True)
    return repo_dir


@pytest.fixture
def run_cli_inproc(capsys: pytest.CaptureFixture[str]):
    """Invoke stigmerig.cli.main in-process and return (exit_code, stdout, stderr)."""
    from stigmerig import cli

    def _run(argv: list[str]) -> tuple[int, str, str]:
        capsys.readouterr()
        rc = cli.main(argv)
        captured = capsys.readouterr()
        return rc, captured.out, captured.err

    return _run
