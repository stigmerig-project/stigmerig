"""Red-First tests for rig.json versioning policy schema validation (TSK-V08-12)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stigmerig.policy import explain_policy_code, validate_rig_policy as check_rig_policy


def _write_rig(tmp_path: Path, doc: dict) -> Path:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(doc), encoding="utf-8")
    return rig_dir


def test_absent_versioning_block_yields_zero_issues(tmp_path: Path) -> None:
    rig_dir = _write_rig(tmp_path, {"version": "0.7.0"})
    res = check_rig_policy(rig_dir)
    assert res["status"] == "PASS"
    assert res["issues"] == []


def test_valid_versioning_block_passes(tmp_path: Path) -> None:
    rig_dir = _write_rig(tmp_path, {
        "version": "0.7.0",
        "versioning": {
            "scheme": "semver",
            "tag_prefix": "v",
            "bump_source": "conventional_commits",
            "pre_1_0_policy": "conservative",
            "require_human_for": ["major", "1.0.0"],
            "require_changelog_entry": True,
            "changelog_path": "CHANGELOG.md",
            "targets": [
                {"path": "pyproject.toml", "format": "toml", "table": "project", "key": "version", "render": "pep440"},
                {"path": "README.md", "format": "template", "template": "repo.git@v{version}", "occurrences": "all"},
            ],
        },
    })
    res = check_rig_policy(rig_dir)
    assert res["status"] == "PASS"
    assert res["issues"] == []


def test_unknown_versioning_subkey_fails(tmp_path: Path) -> None:
    rig_dir = _write_rig(tmp_path, {"versioning": {"bogus_key": True}})
    res = check_rig_policy(rig_dir)
    assert res["status"] == "FAIL"
    assert any(i["code"] == "unknown_policy_key" for i in res["issues"])


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"scheme": "invalid"},
        {"tag_prefix": "v/bad"},
        {"bump_source": "ai"},
        {"pre_1_0_policy": "yolo"},
        {"require_human_for": ["patch"]},
        {"require_changelog_entry": "yes"},
        {"targets": [{"path": f"f{i}.txt", "format": "template", "template": "{version}"} for i in range(21)]},
        {"targets": [{"path": "README.md", "format": "regex", "template": "{version}"}]},
        {"targets": [{"path": "README.md", "format": "template", "template": "no token"}]},
        {"targets": [{"path": "README.md", "format": "template", "template": "{version}{version}"}]},
        {"targets": [{"path": "README.md", "format": "template", "template": "x" * 195 + "{version}"}]},
        {"targets": [{"path": "pyproject.toml", "format": "toml", "table": "project", "key": "version", "render": "rpm"}]},
        {"targets": [{"path": "README.md", "format": "template", "template": "{version}", "occurrences": "two"}]},
    ],
)
def test_invalid_versioning_fields_emit_code(tmp_path: Path, bad_cfg: dict) -> None:
    rig_dir = _write_rig(tmp_path, {"versioning": bad_cfg})
    res = check_rig_policy(rig_dir)
    assert res["status"] == "FAIL"
    assert any(i["code"] == "versioning_invalid_field" for i in res["issues"])


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"changelog_path": "../CHANGELOG.md"},
        {"changelog_path": "/etc/passwd"},
        {"targets": [{"path": "../escape.toml", "format": "toml", "table": "project", "key": "version"}]},
        {"targets": [{"path": "C:/Windows/win.ini", "format": "template", "template": "{version}"}]},
        {"targets": [{"path": "/abs/file.json", "format": "json", "key": "version"}]},
    ],
)
def test_unsafe_versioning_paths_emit_code(tmp_path: Path, bad_cfg: dict) -> None:
    rig_dir = _write_rig(tmp_path, {"versioning": bad_cfg})
    res = check_rig_policy(rig_dir)
    assert res["status"] == "FAIL"
    assert any(i["code"] == "versioning_unsafe_target" for i in res["issues"])


def test_explain_policy_codes_registered() -> None:
    for code in ("versioning_invalid_field", "versioning_unsafe_target"):
        res = explain_policy_code(code)
        assert res["ok"] is True
        assert res["code"] == code
        assert res["severity"] == "FAIL"
