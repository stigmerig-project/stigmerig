"""Hermetic unit tests for Cycle 15 Track B (`skills_installer.py` version-stamp drift sync & check reporting)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import skills_installer  # noqa: E402
from stigmerig.skills_installer import (  # noqa: E402
    _inspect_one_skill,
    _print_install_text,
    check_installed_skills,
    install_skills,
)


def _install_with_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    version: str,
    pack: str = "core",
) -> Path:
    """Install bundled skills into `tmp_path/.agents/skills` stamped with `version`."""
    (tmp_path / ".agents").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(skills_installer, "_package_version", lambda: version)
    res = install_skills(tmp_path, pack=pack, harness="antigravity", scope="project", mode="apply")
    assert res["ok"] is True
    return tmp_path / ".agents" / "skills"


def test_older_stamp_version_inspect_check_and_print_text(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Older stamp with matching body hash reports `status == 'ok'`, drift count > 0, and `@v0.3.3!=v0.3.4` text."""
    skill_root = _install_with_version(tmp_path, monkeypatch, version="0.3.3", pack="core")
    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.4")

    state = _inspect_one_skill(skill_root, "stigmerig", "0.3.4")
    assert state["status"] == "ok"
    assert state["installed_version"] == "0.3.3"
    assert state["bundled_version"] == "0.3.4"

    check_res = check_installed_skills(tmp_path, pack="core", harness="antigravity", scope="project")
    assert check_res["ok"] is True
    assert check_res["version_drift_count"] > 0
    assert check_res["version_drift_count"] == 1

    _print_install_text(check_res)
    out = capsys.readouterr().out
    assert "@v0.3.3!=v0.3.4" in out
    assert "[PASS] stigmerig install (check)" in out


def test_preview_reports_would_install_version_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`install_skills(..., mode='preview')` reports `would_install(version_drift)` without writing."""
    skill_root = _install_with_version(tmp_path, monkeypatch, version="0.3.3", pack="core")
    skill_md = skill_root / "stigmerig" / "SKILL.md"
    before_text = skill_md.read_text(encoding="utf-8")

    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.4")
    preview = install_skills(tmp_path, pack="core", harness="antigravity", scope="project", mode="preview")
    assert preview["ok"] is True
    assert len(preview["results"]) == 1
    assert preview["results"][0]["action"] == "would_install(version_drift)"
    assert skill_md.read_text(encoding="utf-8") == before_text

    _print_install_text(preview)
    out = capsys.readouterr().out
    assert "[would_install(version_drift)] antigravity:stigmerig @v0.3.3!=v0.3.4" in out


def test_sync_restamps_unmodified_skills_and_is_idempotent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`mode='sync'` re-stamps unmodified skills, clears drift, and reports `unchanged` on repeat sync."""
    _install_with_version(tmp_path, monkeypatch, version="0.3.3", pack="core")
    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.4")

    first_sync = install_skills(tmp_path, pack="core", harness="antigravity", scope="project", mode="sync")
    assert first_sync["ok"] is True
    assert [r["action"] for r in first_sync["results"]] == ["installed"]

    check_after = check_installed_skills(tmp_path, pack="core", harness="antigravity", scope="project")
    assert check_after["ok"] is True
    assert check_after["version_drift_count"] == 0
    assert check_after["results"][0]["installed_version"] == "0.3.4"

    second_sync = install_skills(tmp_path, pack="core", harness="antigravity", scope="project", mode="sync")
    assert second_sync["ok"] is True
    assert [r["action"] for r in second_sync["results"]] == ["unchanged"]


def test_sync_blocks_locally_modified_skill_without_force(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Locally modified skill is blocked (`action == 'blocked_modified'`, `ok is False`) during `mode='sync'`."""
    skill_root = _install_with_version(tmp_path, monkeypatch, version="0.3.3", pack="all")
    modified_md = skill_root / "stigmerig" / "SKILL.md"
    customized_text = modified_md.read_text(encoding="utf-8") + "\n<!-- local user edit -->\n"
    modified_md.write_text(customized_text, encoding="utf-8", newline="\n")

    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.4")
    sync_res = install_skills(tmp_path, pack="all", harness="antigravity", scope="project", mode="sync")
    assert sync_res["ok"] is False

    by_skill = {row["skill"]: row for row in sync_res["results"]}
    assert by_skill["stigmerig"]["action"] == "blocked_modified"
    assert by_skill["stigmerig"]["status"] == "modified"
    assert modified_md.read_text(encoding="utf-8") == customized_text
    assert by_skill["stigmerig-retro"]["action"] == "installed"
