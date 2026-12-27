"""Red-First tests for doctor --release-check polyglot versioning delegation (TSK-V08-31)."""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from stigmerig import doctor


def _mock_gh_ok(*_args, **_kwargs):
    return SimpleNamespace(returncode=0)


def test_doctor_absent_versioning_keeps_v07_behavior_and_single_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.7.0"}), encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "stigmerig"\nversion = "0.7.0"\n', encoding="utf-8")
    (tmp_path / "README.md").write_text("pip install git+https://example.com/r.git@v0.7.0\n", encoding="utf-8")
    (tmp_path / "src" / "stigmerig").mkdir(parents=True)
    (tmp_path / "src" / "stigmerig" / "__init__.py").write_text('__version__ = "0.7.0"\n', encoding="utf-8")

    reads = 0
    orig = doctor._read_release_text_safe

    def _count_read(path: Path):
        nonlocal reads
        if path.name == "pyproject.toml":
            reads += 1
        return orig(path)

    monkeypatch.setattr(doctor, "_read_release_text_safe", _count_read)
    monkeypatch.setattr(subprocess, "run", _mock_gh_ok)
    monkeypatch.setattr(importlib.metadata, "version", lambda _n: "0.7.0")
    monkeypatch.setattr("stigmerig.skills_installer.check_installed_skills", lambda _r: {"version_drift_count": 0})

    res = doctor.run_doctor_release_check(rig_dir)
    assert res["ok"] is True
    assert reads == 1
    assert [c["id"] for c in res["checks"]] == [
        "editable_version_parity",
        "readme_pin_parity",
        "expired_leases",
        "gh_auth",
        "skill_stamp_drift",
        "cargo_version_parity",
    ]


def test_doctor_polyglot_versioning_delegates_without_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (tmp_path / "package.json").write_text(json.dumps({"name": "demo", "version": "1.2.3"}), encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "1.2.3"\n', encoding="utf-8")
    (rig_dir / "rig.json").write_text(
        json.dumps({
            "versioning": {
                "scheme": "semver",
                "targets": [
                    {"path": "package.json", "format": "json", "key": "version"},
                    {"path": "Cargo.toml", "format": "toml", "table": "package", "key": "version"},
                ],
            }
        }),
        encoding="utf-8",
    )

    calls: list[list[str]] = []

    def _spy_run(cmd, **_kwargs):
        calls.append(list(cmd))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", _spy_run)
    monkeypatch.setattr(importlib.metadata, "version", lambda _n: (_ for _ in ()).throw(importlib.metadata.PackageNotFoundError()))
    monkeypatch.setattr("stigmerig.skills_installer.check_installed_skills", lambda _r: {"version_drift_count": 0})

    res = doctor.run_doctor_release_check(rig_dir)
    assert res["ok"] is True
    by_id = {c["id"]: c for c in res["checks"]}
    assert by_id["readme_pin_parity"]["status"] == "ok"
    assert by_id["editable_version_parity"]["status"] == "warn"
    assert not any(c and c[0] == "git" for c in calls)

    # Introduce drift in Cargo.toml -> readme_pin_parity must fail.
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "1.2.4"\n', encoding="utf-8")
    res2 = doctor.run_doctor_release_check(rig_dir)
    assert res2["ok"] is False
    by_id2 = {c["id"]: c for c in res2["checks"]}
    assert by_id2["readme_pin_parity"]["status"] == "fail"
    assert [c["id"] for c in res2["checks"]] == [
        "editable_version_parity",
        "readme_pin_parity",
        "expired_leases",
        "gh_auth",
        "skill_stamp_drift",
        "cargo_version_parity",
    ]
