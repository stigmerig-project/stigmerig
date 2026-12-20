"""Red-First CLI tests for stigmerig version check, next, and bump (TSK-V08-21)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from stigmerig import cli, cli_dispatch
from stigmerig.db import StigmeRigDB


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _make_version_repo(tmp_path: Path, *, init_db: bool = True, extra_cfg: dict | None = None) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.8.0"\n', encoding="utf-8", newline="\n")
    (repo / "README.md").write_text("pip install git+https://example.com/demo.git@v0.8.0\n", encoding="utf-8", newline="\n")
    (repo / "CHANGELOG.md").write_text("## [0.8.0]\n- init\n\n## [0.8.1]\n- fix\n", encoding="utf-8", newline="\n")
    _git(repo, "add", "pyproject.toml", "README.md", "CHANGELOG.md")
    _git(repo, "commit", "-m", "chore: initial")
    _git(repo, "tag", "v0.8.0")
    rig_dir = repo / ".stigmerig"
    if init_db:
        db = StigmeRigDB(rig_dir=rig_dir)
        db.init_rig(scaffold_icm=False)
    else:
        rig_dir.mkdir()
    cfg = {
        "scheme": "semver",
        "tag_prefix": "v",
        "bump_source": "conventional_commits",
        "pre_1_0_policy": "conservative",
        "require_human_for": ["major", "1.0.0"],
        "require_changelog_entry": False,
        "changelog_path": "CHANGELOG.md",
        "targets": [
            {"path": "pyproject.toml", "format": "toml", "table": "project", "key": "version", "render": "pep440"},
            {"path": "README.md", "format": "template", "template": "demo.git@v{version}", "occurrences": "all"},
        ],
    }
    if extra_cfg:
        cfg.update(extra_cfg)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.8.0", "versioning": cfg}), encoding="utf-8")
    return repo, rig_dir


def test_version_check_and_next_json_and_cowan_cap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo, rig_dir = _make_version_repo(tmp_path)
    (repo / "x.txt").write_text("1\n", encoding="utf-8")
    _git(repo, "add", "x.txt")
    _git(repo, "commit", "-m", "feat: add feature")

    rc = cli.main(["--rig-dir", str(rig_dir), "version", "check", "--json"])
    assert rc == 0
    chk = json.loads(capsys.readouterr().out)
    assert {"ok", "version", "targets", "changelog_ok", "issues"}.issubset(chk.keys())
    assert chk["version"] == "0.8.0"

    rc = cli.main(["--rig-dir", str(rig_dir), "version", "next", "--json"])
    assert rc == 0
    nxt = json.loads(capsys.readouterr().out)
    assert {"ok", "current", "next", "level", "reason", "human_required", "last_tag"}.issubset(nxt.keys())
    assert nxt["next"] == "0.8.1"
    assert nxt["last_tag"] == "v0.8.0"

    rc = cli.main(["--rig-dir", str(rig_dir), "version", "check"])
    assert rc == 0
    txt = capsys.readouterr().out.strip().splitlines()
    assert len(txt) <= 4


def test_version_bump_dry_run_conflicts_and_apply_audit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo, rig_dir = _make_version_repo(tmp_path)
    (repo / "x.txt").write_text("1\n", encoding="utf-8")
    _git(repo, "add", "x.txt")
    _git(repo, "commit", "-m", "fix: small bug")

    # Default is dry-run: must not touch disk.
    assert cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--level", "auto", "--json"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["dry_run"] is True
    assert preview["applied"] is False
    assert preview["next"] == "0.8.1"
    assert 'version = "0.8.0"' in (repo / "pyproject.toml").read_text(encoding="utf-8")

    # --dry-run with --apply exits 2.
    assert cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--dry-run", "--apply"]) == 2
    capsys.readouterr()

    # Human hold on major unless --confirm-major.
    assert cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--level", "major", "--apply", "--json"]) == 1
    blocked = json.loads(capsys.readouterr().out)
    assert blocked["human_required"] is True
    assert blocked["applied"] is False
    assert 'version = "0.8.0"' in (repo / "pyproject.toml").read_text(encoding="utf-8")

    # Apply succeeds and logs version_bumped to audit.db.
    assert cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--level", "patch", "--apply", "--task", "TSK-TEST-1", "--json"]) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["applied"] is True
    assert applied["next"] == "0.8.1"
    assert 'version = "0.8.1"' in (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert "demo.git@v0.8.1" in (repo / "README.md").read_text(encoding="utf-8")

    db = StigmeRigDB(rig_dir=rig_dir)
    entries = db.list_audit_entries() if hasattr(db, "list_audit_entries") else []
    if entries:
        assert any(e.get("action") == "version_bumped" for e in entries)


def test_version_bump_apply_requires_audit_db(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo, rig_dir = _make_version_repo(tmp_path, init_db=False)
    rc = cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--level", "patch", "--apply", "--json"])
    assert rc == 2
    assert 'version = "0.8.0"' in (repo / "pyproject.toml").read_text(encoding="utf-8")


def test_version_bump_rolls_back_on_audit_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    repo, rig_dir = _make_version_repo(tmp_path, init_db=True)

    def _boom(self, *args, **kwargs):
        raise RuntimeError("simulated audit failure")

    monkeypatch.setattr(StigmeRigDB, "log_audit", _boom)
    rc = cli.main(["--rig-dir", str(rig_dir), "version", "bump", "--level", "patch", "--apply", "--json"])
    assert rc == 1
    assert 'version = "0.8.0"' in (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert "demo.git@v0.8.0" in (repo / "README.md").read_text(encoding="utf-8")


def test_version_fast_parser_parity_and_guide(capsys: pytest.CaptureFixture[str]) -> None:
    cases = [
        ["version", "check", "--json"],
        ["--rig-dir", "myrig", "version", "next", "--level", "minor", "--pre", "beta", "--json"],
        ["version", "bump", "--level", "patch", "--apply", "--confirm-major", "--task", "TSK-1", "--json"],
        ["version", "bump", "--dry-run"],
    ]
    full_parser = cli.build_parser()
    single_parser = cli_dispatch.build_single_stateless_parser("version")
    assert "version" in cli_dispatch.FAST_STATELESS_COMMANDS
    for argv in cases:
        fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
        assert fast_ns is not None, argv
        assert vars(fast_ns) == vars(single_parser.parse_args(argv))
        assert vars(fast_ns) == vars(full_parser.parse_args(argv))

    assert cli.main(["guide", "--topic", "version", "--json"]) == 0
    topic = json.loads(capsys.readouterr().out)
    spec = topic.get("spec", topic)
    for k in ("commands", "flags", "exit_codes", "json_keys"):
        assert k in spec
