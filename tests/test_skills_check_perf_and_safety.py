"""Hermetic unit tests for Cycle 38 Track A (`skills_installer` perf/safety & `is_target_applicable` parity)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import skills_installer  # noqa: E402
from stigmerig.skills_installer import (  # noqa: E402
    SKILL_PACKS,
    _guard_skill_path,
    _resolve_target_root,
    check_installed_skills,
    install_skills,
)
from stigmerig.traps_engine import is_target_applicable  # noqa: E402

_SENTINEL = "DO_NOT_READ_UNLESS_REQUESTED.md"


def test_check_installed_skills_preloads_bundles_once_across_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`check_installed_skills` and `install_skills` load each bundled skill once across multiple clients."""
    repo = tmp_path / "repo"
    (repo / ".agents").mkdir(parents=True)
    (repo / ".claude").mkdir(parents=True)
    install_skills(repo, pack="all", harness="all", scope="project", mode="apply")

    calls: Dict[str, int] = {}
    real_loader = skills_installer._load_bundled_skill_files

    def _counting_loader(skill_name: str) -> Dict[str, bytes]:
        calls[skill_name] = calls.get(skill_name, 0) + 1
        return real_loader(skill_name)

    monkeypatch.setattr(skills_installer, "_load_bundled_skill_files", _counting_loader)

    check_res = check_installed_skills(repo, pack="all", harness="all", scope="project")
    assert check_res["ok"] is True
    assert len(check_res["results"]) == len(SKILL_PACKS["all"]) * 2
    assert calls == {skill: 1 for skill in SKILL_PACKS["all"]}

    calls.clear()
    preview_res = install_skills(repo, pack="all", harness="all", scope="project", mode="preview")
    assert preview_res["ok"] is True
    assert calls == {skill: 1 for skill in SKILL_PACKS["all"]}


def test_guard_skill_path_root_verified_skips_assert_safe_path_but_rejects_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`root_verified=True` skips `_assert_safe_path` while still rejecting symlink/junction targets."""
    skill_root = tmp_path / ".agents" / "skills"
    target = skill_root / "stigmerig" / "SKILL.md"
    target.parent.mkdir(parents=True)
    target.write_text("# skill\n", encoding="utf-8")

    safe_calls = 0
    real_assert_safe = skills_installer._assert_safe_path

    def _counting_assert(path: Path, root: Path) -> None:
        nonlocal safe_calls
        safe_calls += 1
        real_assert_safe(path, root)

    monkeypatch.setattr(skills_installer, "_assert_safe_path", _counting_assert)
    monkeypatch.setattr(skills_installer, "_is_link", lambda p: False)

    _guard_skill_path(target, skill_root, root_verified=True)
    assert safe_calls == 0

    monkeypatch.setattr(skills_installer, "_is_link", lambda p: p == target)
    with pytest.raises(ValueError, match="Refusing symlink or junction path"):
        _guard_skill_path(target, skill_root, root_verified=True)
    assert safe_calls == 0

    refs_dir = skill_root / "stigmerig" / "references"
    nested = refs_dir / "guide.md"
    monkeypatch.setattr(skills_installer, "_is_link", lambda p: p == refs_dir)
    with pytest.raises(ValueError, match="Refusing symlink or junction path"):
        _guard_skill_path(nested, skill_root, root_verified=True)
    assert safe_calls == 0

    monkeypatch.setattr(skills_installer, "_is_link", lambda p: False)
    _guard_skill_path(target, skill_root, root_verified=False)
    assert safe_calls == 1


def test_resolve_target_root_rejects_link_before_resolve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`_resolve_target_root` rejects symlinked/junctioned skill root or parent before calling `.resolve()`."""
    repo = tmp_path / "repo"
    raw_skills = repo.resolve() / ".agents" / "skills"
    raw_skills.mkdir(parents=True)

    resolved_paths: List[Path] = []
    real_resolve = Path.resolve

    def _spy_resolve(self: Path, strict: bool = False) -> Path:
        resolved_paths.append(self)
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _spy_resolve)
    monkeypatch.setattr(skills_installer, "_is_link", lambda p: p == raw_skills)
    with pytest.raises(ValueError, match="Refusing symlink or junction skill root"):
        _resolve_target_root(repo, "antigravity", "project")
    assert raw_skills not in resolved_paths

    resolved_paths.clear()
    raw_agents = repo.resolve() / ".agents"
    monkeypatch.setattr(skills_installer, "_is_link", lambda p: p == raw_agents)
    with pytest.raises(ValueError, match="Refusing symlink or junction skill root"):
        _resolve_target_root(repo, "antigravity", "project")
    assert raw_skills not in resolved_paths

    monkeypatch.setattr(skills_installer, "_is_link", lambda p: False)
    assert _resolve_target_root(repo, "antigravity", "project") == raw_skills


def test_is_target_applicable_relative_paths_and_pruning(tmp_path: Path) -> None:
    """Relative paths handle `./` stripping, pruned dirs, rel prefixes, and excluded filenames."""
    assert is_target_applicable(Path("./src/mod.py"), ["src/**/*.py"]) is True
    assert is_target_applicable(Path("src/mod.py"), ()) is True
    assert is_target_applicable(Path("traps.json"), ["**"]) is False
    assert is_target_applicable(Path("Trap_Invariants.json"), ["**"]) is False
    assert is_target_applicable(Path("node_modules/pkg/index.js"), ["**/*.js"]) is False
    assert is_target_applicable(
        Path("custom_cache/item.py"), ["**/*.py"], extra_pruned_dirs=("Custom_Cache",)
    ) is False
    assert is_target_applicable(
        Path("vendor_packs/ext/helper.py"),
        ["**/*.py"],
        extra_pruned_rel_prefixes=("./vendor_packs/ext/",),
    ) is False
    assert is_target_applicable(
        Path("vendor_packs/internal/helper.py"),
        ["**/*.py"],
        extra_pruned_rel_prefixes=("vendor_packs/ext",),
    ) is True


def test_is_target_applicable_absolute_inside_and_outside_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Absolute paths anchor to `repo_root` or `cwd` when inside, and use unanchored mode when outside."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "node_modules").mkdir(parents=True)

    assert is_target_applicable(repo / "src" / "app.py", ["src/**/*.py"], repo_root=repo) is True
    assert is_target_applicable(repo / "CONTEXT.md", ["CONTEXT.md"], repo_root=repo) is True
    assert is_target_applicable(repo / "a" / "b" / "CONTEXT.md", ["*/CONTEXT.md"], repo_root=repo) is False

    monkeypatch.chdir(repo)
    assert is_target_applicable(repo / "src" / "app.py", ["src/**/*.py"], repo_root=None) is True

    assert is_target_applicable(outside / "AGENTS.md", ["AGENTS.md"], repo_root=repo) is True
    assert is_target_applicable(outside / "CONTEXT.md", ["CONTEXT.md"], repo_root=repo) is False
    assert is_target_applicable(outside / "sub" / "mod.py", ["sub/*.py"], repo_root=repo) is True
    assert is_target_applicable(outside / "node_modules" / "mod.py", ["**/*.py"], repo_root=repo) is False


def test_is_target_applicable_sentinel_directory_blocking(tmp_path: Path) -> None:
    """`DO_NOT_READ_UNLESS_REQUESTED.md` blocks relative, inside-repo abs, and outside-repo abs targets."""
    repo = tmp_path / "repo"
    restricted = repo / "Restricted" / "deep"
    restricted.mkdir(parents=True)
    (repo / "Restricted" / _SENTINEL).write_text("sentinel\n", encoding="utf-8")
    (repo / "Public").mkdir(parents=True)

    outside_guarded = tmp_path / "external" / "guarded"
    outside_guarded.mkdir(parents=True)
    (outside_guarded / _SENTINEL).write_text("sentinel\n", encoding="utf-8")
    outside_open = tmp_path / "external" / "open"
    outside_open.mkdir(parents=True)

    sentinels = (_SENTINEL,)
    assert is_target_applicable(restricted / "secret.py", ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is False
    assert is_target_applicable(Path("Restricted/deep/secret.py"), ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is False
    assert is_target_applicable(repo / "Public" / "ok.py", ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is True
    assert is_target_applicable(outside_guarded / "x.py", ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is False
    assert is_target_applicable(outside_open / "x.py", ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is True

    (repo / _SENTINEL).write_text("root sentinel\n", encoding="utf-8")
    assert is_target_applicable(Path("Public/ok.py"), ["**/*.py"], repo_root=repo, sentinel_files=sentinels) is False


def test_is_target_applicable_glob_matching_and_negations(tmp_path: Path) -> None:
    """Glob matching enforces positive, negative, `./` prefixed, and doc-depth patterns."""
    globs = ["./src/**/*.py", "!src/legacy/**", "!**/test_*.py"]
    assert is_target_applicable(Path("src/core/run.py"), globs) is True
    assert is_target_applicable(Path("src/legacy/old.py"), globs) is False
    assert is_target_applicable(Path("src/core/test_run.py"), globs) is False
    assert is_target_applicable(Path("docs/readme.md"), globs) is False

    neg_only = ["!**/secret.py"]
    assert is_target_applicable(Path("src/secret.py"), neg_only) is False
    assert is_target_applicable(Path("src/public.py"), neg_only) is True

    doc_globs = ["AGENTS.md", "CONTEXT.md", "*/CONTEXT.md"]
    assert is_target_applicable(Path("pkg/AGENTS.md"), doc_globs) is True
    assert is_target_applicable(Path("Sub/CONTEXT.md"), doc_globs) is True
    assert is_target_applicable(Path("a/b/CONTEXT.md"), doc_globs) is False


def test_is_target_applicable_missing_and_traversal_paths(tmp_path: Path) -> None:
    """Missing paths evaluate cleanly and traversal `..` segments respect pruned and sentinel directories."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "Restricted").mkdir(parents=True)
    (repo / "Restricted" / _SENTINEL).write_text("sentinel\n", encoding="utf-8")

    assert is_target_applicable(Path("src/nonexistent.py"), ["src/**/*.py"], repo_root=repo) is True
    assert is_target_applicable(repo / "src" / "nonexistent.py", ["src/**/*.py"], repo_root=repo) is True
    assert is_target_applicable(Path("src/../node_modules/leak.py"), ["**/*.py"], repo_root=repo) is False
    assert (
        is_target_applicable(
            repo / "src" / ".." / "Restricted" / "note.py",
            ["**/*.py"],
            repo_root=repo,
            sentinel_files=(_SENTINEL,),
        )
        is False
    )
    assert is_target_applicable(Path("../outside/file.py"), ["src/**/*.py"], repo_root=repo) is False
