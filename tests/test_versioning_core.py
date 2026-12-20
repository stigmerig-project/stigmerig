"""Red-First unit tests for stigmerig.versioning pure core (TSK-V08-11)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stigmerig import versioning as v


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "chore: initial")
    return repo


def test_versioning_module_never_imports_db() -> None:
    src = Path(v.__file__).read_text(encoding="utf-8")
    assert "stigmerig.db" not in src
    assert "from .db " not in src
    assert "import db" not in src


def test_load_versioning_config_absent_returns_none() -> None:
    assert v.load_versioning_config({}) is None
    assert v.load_versioning_config({"version": "0.7.0"}) is None
    assert v.load_versioning_config({"versioning": None}) is None


def test_load_versioning_config_defaults_and_validation() -> None:
    cfg = v.load_versioning_config({"versioning": {}})
    assert cfg is not None
    assert cfg.scheme == "semver"
    assert cfg.tag_prefix == "v"
    assert cfg.bump_source == "conventional_commits"
    assert cfg.pre_1_0_policy == "conservative"
    assert cfg.require_human_for == ("major", "1.0.0")
    assert cfg.require_changelog_entry is False
    assert cfg.changelog_path == "CHANGELOG.md"
    assert cfg.targets == ()

    with pytest.raises(ValueError, match="scheme"):
        v.load_versioning_config({"versioning": {"scheme": "roman"}})
    with pytest.raises(ValueError, match="tag_prefix"):
        v.load_versioning_config({"versioning": {"tag_prefix": "bad/prefix"}})
    with pytest.raises(ValueError, match="template"):
        v.load_versioning_config({
            "versioning": {
                "targets": [{"path": "README.md", "format": "template", "template": "no placeholder"}]
            }
        })
    with pytest.raises(ValueError, match="template"):
        v.load_versioning_config({
            "versioning": {
                "targets": [{"path": "README.md", "format": "template", "template": "{version}-{version}"}]
            }
        })
    with pytest.raises(ValueError, match="template"):
        v.load_versioning_config({
            "versioning": {
                "targets": [{"path": "README.md", "format": "template", "template": "x" * 195 + "{version}"}]
            }
        })


def test_parse_version_semver_and_calver() -> None:
    sv = v.parse_version("0.8.0-rc.1", "semver")
    assert (sv.major, sv.minor, sv.patch, sv.pre_label, sv.pre_num) == (0, 8, 0, "rc", 1)
    assert v.render_version(sv, "pep440") == "0.8.0rc1"
    assert v.render_version(sv, "semver") == "0.8.0-rc.1"

    cv = v.parse_version("2026.4.2", "calver")
    assert (cv.major, cv.minor, cv.patch) == (2026, 4, 2)

    for bad in ("0.8", "v0.8.0", "0.8.0-rc.0", "0.8.0-dev.1", "01.2.3"):
        with pytest.raises(ValueError):
            v.parse_version(bad, "semver")
    for bad_cv in ("2026.04.2", "2026.13.0", "2026.4.02", "2026.4"):
        with pytest.raises(ValueError):
            v.parse_version(bad_cv, "calver")


def test_classify_commits_breaking_subject_and_footer() -> None:
    summary = v.classify_commits([
        ("a1", "feat(cli)!: drop legacy flag", ""),
        ("a2", "fix: handle empty body", "BREAKING CHANGE: output schema changed"),
        ("a3", "perf: cache reads", "BREAKING-CHANGE: removed old arg"),
        ("a4", "refactor: extract helper", ""),
        ("a5", "chore: update notes", ""),
        ("a6", "docs: clarify readme", ""),
        ("a7", "feat: add option", ""),
        ("a8", "fix: edge case", ""),
        ("a9", "perf: tighten loop", ""),
    ])
    assert summary.breaking == 3
    assert summary.feat == 1
    assert summary.fix == 1
    assert summary.perf == 1
    assert summary.refactor == 1
    assert summary.other == 2
    assert summary.has_releasable is True

    empty = v.classify_commits([("b1", "chore: tidying", ""), ("b2", "docs: typo", "")])
    assert empty.has_releasable is False
    assert empty.suggested_level(v.parse_version("0.8.0", "semver"), "conservative") == "none"


def test_compute_next_version_policies_and_human_hold() -> None:
    cons = v.load_versioning_config({"versioning": {"pre_1_0_policy": "conservative"}})
    std = v.load_versioning_config({"versioning": {"pre_1_0_policy": "standard"}})
    exp = v.load_versioning_config({"versioning": {"pre_1_0_policy": "explicit"}})
    assert cons and std and exp

    cur = v.parse_version("0.8.0", "semver")
    brk = v.classify_commits([("1", "feat!: break", "")])
    feat = v.classify_commits([("2", "feat: add", "")])

    p1 = v.compute_next_version(cur, brk, cons)
    assert (p1.next_version, p1.level, p1.human_required) == ("0.9.0", "minor", False)

    p2 = v.compute_next_version(cur, feat, cons)
    assert (p2.next_version, p2.level, p2.human_required) == ("0.8.1", "patch", False)

    p3 = v.compute_next_version(cur, brk, std)
    assert (p3.next_version, p3.level, p3.human_required) == ("1.0.0", "major", True)

    post = v.parse_version("1.2.3", "semver")
    p4 = v.compute_next_version(post, brk, cons)
    assert (p4.next_version, p4.level, p4.human_required) == ("2.0.0", "major", True)

    p5 = v.compute_next_version(post, feat, cons)
    assert (p5.next_version, p5.level) == ("1.3.0", "minor")

    with pytest.raises(ValueError, match="level required"):
        v.compute_next_version(cur, brk, exp)

    pre_cfg = v.load_versioning_config({"versioning": {"require_human_for": ["prerelease_finalize"]}})
    assert pre_cfg is not None
    rc1 = v.compute_next_version(cur, "prerelease", pre_cfg, pre_label="rc")
    assert rc1.next_version == "0.8.1-rc.1"
    rc2 = v.compute_next_version(v.parse_version(rc1.next_version, "semver"), "prerelease", pre_cfg, pre_label="rc")
    assert rc2.next_version == "0.8.1-rc.2"
    beta1 = v.compute_next_version(v.parse_version("0.8.1-beta.3", "semver"), "prerelease", pre_cfg, pre_label="rc")
    assert beta1.next_version == "0.8.1-rc.1"
    rel = v.compute_next_version(v.parse_version(rc2.next_version, "semver"), "release", pre_cfg)
    assert (rel.next_version, rel.human_required) == ("0.8.1", True)


def test_compute_next_version_calver_utc() -> None:
    cfg = v.load_versioning_config({"versioning": {"scheme": "calver"}})
    assert cfg is not None
    cur = v.parse_version("2026.12.2", "calver")
    same_month = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    next_month = datetime(2027, 1, 2, 0, 1, tzinfo=timezone.utc)
    summary = v.classify_commits([("1", "fix: bug", "")])
    assert v.compute_next_version(cur, summary, cfg, now=same_month).next_version == "2026.12.3"
    assert v.compute_next_version(cur, summary, cfg, now=next_month).next_version == "2027.1.0"


def test_targets_toml_json_template_and_autodetect(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.8.0"\n\n[tool.demo]\nversion = "9.9.9"\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "version": "0.8.0"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion.workspace = true\n',
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "pip install git+https://example.com/demo.git@v0.8.0\n"
        "uv tool install git+https://example.com/demo.git@v0.8.0\n"
        "note @v9.9.9 stays untouched\n",
        encoding="utf-8",
    )
    (tmp_path / "CHANGELOG.md").write_text("## [0.8.1]\n- fix\n", encoding="utf-8")

    auto_cfg = v.load_versioning_config({"versioning": {}})
    assert auto_cfg is not None
    auto_rep = v.check_version_targets(tmp_path, auto_cfg)
    assert auto_rep.ok is True
    assert auto_rep.version == "0.8.0"
    assert any("workspace" in w.lower() for w in auto_rep.warnings)

    cfg = v.load_versioning_config({
        "versioning": {
            "require_changelog_entry": True,
            "targets": [
                {"path": "pyproject.toml", "format": "toml", "table": "project", "key": "version", "render": "pep440"},
                {"path": "package.json", "format": "json", "key": "version"},
                {"path": "README.md", "format": "template", "template": "demo.git@v{version}", "occurrences": "all"},
            ],
        }
    })
    assert cfg is not None
    staged = v.stage_version_bump(tmp_path, cfg, "0.8.1-rc.1")
    assert len(staged) == 3
    v.apply_staged_changes(staged)
    assert 'version = "0.8.1rc1"' in (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "9.9.9"' in (tmp_path / "pyproject.toml").read_text(encoding="utf-8")
    assert '"version": "0.8.1-rc.1"' in (tmp_path / "package.json").read_text(encoding="utf-8")
    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert readme.count("demo.git@v0.8.1-rc.1") == 2
    assert "@v9.9.9" in readme
    assert v.check_changelog_entry(tmp_path, cfg, "0.8.1") is True


def test_path_guards_sentinel_and_traversal(tmp_path: Path) -> None:
    sentinel_dir = tmp_path / "secret"
    sentinel_dir.mkdir()
    (sentinel_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop\n", encoding="utf-8")
    (sentinel_dir / "VERSION").write_text("0.8.0\n", encoding="utf-8")

    cfg_sent = v.load_versioning_config({
        "versioning": {"targets": [{"path": "secret/VERSION", "format": "template", "template": "{version}"}]}
    })
    assert cfg_sent is not None
    with pytest.raises(ValueError, match="sentinel|DO_NOT_READ"):
        v.check_version_targets(tmp_path, cfg_sent)

    with pytest.raises(ValueError):
        v.load_versioning_config({
            "versioning": {"targets": [{"path": "../outside/VERSION", "format": "template", "template": "{version}"}]}
        })
    with pytest.raises(ValueError):
        v.load_versioning_config({
            "versioning": {"targets": [{"path": str(tmp_path / "abs.txt"), "format": "template", "template": "{version}"}]}
        })


def test_apply_staged_changes_sha_check_and_rollback(tmp_path: Path) -> None:
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text('version = "0.8.0"\n', encoding="utf-8")
    b.write_text('version = "0.8.0"\n', encoding="utf-8")
    cfg = v.load_versioning_config({
        "versioning": {
            "targets": [
                {"path": "a.txt", "format": "template", "template": 'version = "{version}"'},
                {"path": "b.txt", "format": "template", "template": 'version = "{version}"'},
            ]
        }
    })
    assert cfg is not None
    staged = v.stage_version_bump(tmp_path, cfg, "0.8.1")

    def _fail_commit() -> None:
        raise RuntimeError("audit write failed")

    with pytest.raises(RuntimeError, match="audit write failed"):
        v.apply_staged_changes(staged, on_commit=_fail_commit)
    assert a.read_text(encoding="utf-8") == 'version = "0.8.0"\n'
    assert b.read_text(encoding="utf-8") == 'version = "0.8.0"\n'

    # External drift before apply must abort without writing any file.
    b.write_text('version = "0.9.9"\n', encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="drift|changed"):
        v.apply_staged_changes(staged)
    assert a.read_text(encoding="utf-8") == 'version = "0.8.0"\n'
    assert hashlib.sha256(b.read_bytes()).hexdigest() == hashlib.sha256(b'version = "0.9.9"\n').hexdigest()


def test_git_last_tag_and_commits_since(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    _git(repo, "tag", "v0.7.0")
    _git(repo, "tag", "v0.10.0")
    _git(repo, "tag", "v-not-semver")
    (repo / "f.txt").write_text("1\n", encoding="utf-8")
    _git(repo, "add", "f.txt")
    _git(repo, "commit", "-m", "feat: new thing")
    cfg = v.load_versioning_config({"versioning": {"scheme": "semver", "tag_prefix": "v"}})
    assert cfg is not None
    assert v.discover_last_tag(repo, cfg) == "v0.10.0"
    commits = v.read_commits_since(repo, "v0.10.0")
    assert len(commits) == 1
    assert commits[0][1] == "feat: new thing"


def test_security_path_and_toml_regressions(tmp_path: Path) -> None:
    # Denied segments and NTFS ADS.
    for bad in (".git/config", ".stigmerig/rig.json", ".env", ".env.local", "foo:stream", "dir./file.txt"):
        assert v.is_unsafe_rel_path(bad) is True, bad

    # CRLF TOML preservation, [[array]] reset, triple-quoted string ignored, duplicate key rejected.
    toml_p = tmp_path / "pyproject.toml"
    toml_p.write_text(
        '[project]\r\nname = "d"\r\ndesc = """\r\nversion = "9.9.9"\r\n"""\r\nversion = "0.8.0"\r\n[[tool.items]]\r\nversion = "1.1.1"\r\n',
        encoding="utf-8",
        newline="",
    )
    tcfg = v.load_versioning_config({"versioning": {"targets": [{"path": "pyproject.toml", "format": "toml", "table": "project", "key": "version"}]}})
    assert tcfg is not None
    v.apply_staged_changes(v.stage_version_bump(tmp_path, tcfg, "0.8.1"))
    out = toml_p.read_text(encoding="utf-8", newline="")
    assert "\r\r\n" not in out
    assert 'version = "0.8.1"\r\n' in out
    assert 'version = "9.9.9"\r\n' in out
    assert 'version = "1.1.1"\r\n' in out

    toml_dup = tmp_path / "dup.toml"
    toml_dup.write_text('[project]\nversion = "0.8.0"\nversion = "0.8.0"\n', encoding="utf-8")
    dcfg = v.load_versioning_config({"versioning": {"targets": [{"path": "dup.toml", "format": "toml", "table": "project", "key": "version"}]}})
    assert dcfg is not None
    assert v.check_version_targets(tmp_path, dcfg).ok is False


def test_security_json_template_and_sentinel_regressions(tmp_path: Path) -> None:
    # JSON duplicate keys rejected and unicode-escaped top-level key does not mutate nested key.
    j_dup = tmp_path / "dup.json"
    j_dup.write_text('{"version": "0.8.0", "version": "0.8.0"}\n', encoding="utf-8")
    jdcfg = v.load_versioning_config({"versioning": {"targets": [{"path": "dup.json", "format": "json", "key": "version"}]}})
    assert jdcfg is not None
    assert v.check_version_targets(tmp_path, jdcfg).ok is False

    j_uni = tmp_path / "uni.json"
    j_uni.write_text('{"\\u0076ersion": "0.8.0", "nested": {"version": "0.8.0"}}\n', encoding="utf-8")
    jucfg = v.load_versioning_config({"versioning": {"targets": [{"path": "uni.json", "format": "json", "key": "version"}]}})
    assert jucfg is not None
    v.apply_staged_changes(v.stage_version_bump(tmp_path, jucfg, "0.8.1"))
    jdoc = json.loads(j_uni.read_text(encoding="utf-8"))
    assert jdoc["version"] == "0.8.1"
    assert jdoc["nested"]["version"] == "0.8.0"

    # Duplicate/aliased targets rejected.
    aliased = v.load_versioning_config({
        "versioning": {
            "targets": [
                {"path": "uni.json", "format": "json", "key": "version"},
                {"path": "./uni.json", "format": "json", "key": "version"},
            ]
        }
    })
    assert aliased is not None
    with pytest.raises(ValueError, match="Duplicate target"):
        v.stage_version_bump(tmp_path, aliased, "0.8.2")

    # Suffixless template boundary check.
    sfx = tmp_path / "sfx.txt"
    sfx.write_text("v=1.2.3_dev\n", encoding="utf-8")
    scfg = v.load_versioning_config({"versioning": {"targets": [{"path": "sfx.txt", "format": "template", "template": "v={version}"}]}})
    assert scfg is not None
    assert v.check_version_targets(tmp_path, scfg).ok is False

    # Sentinel dropped after staging must block apply.
    live_dir = tmp_path / "live"
    live_dir.mkdir()
    (live_dir / "VERSION").write_text("0.8.0\n", encoding="utf-8")
    lcfg = v.load_versioning_config({"versioning": {"targets": [{"path": "live/VERSION", "format": "template", "template": "{version}"}]}})
    assert lcfg is not None
    staged = v.stage_version_bump(tmp_path, lcfg, "0.8.1")
    (live_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Sentinel"):
        v.apply_staged_changes(staged)
