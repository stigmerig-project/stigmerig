"""Tests for TSK-V07-32 doctor --release-check latency optimization."""

from __future__ import annotations

import importlib.metadata
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from stigmerig import doctor


def _seed_release_repo(tmp_path: Path) -> Path:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "stigmerig"\nversion = "0.6.1"\n', encoding="utf-8")
    (tmp_path / "README.md").write_text("pip install git+https://github.com/example/repo@v0.6.1\n", encoding="utf-8")
    (tmp_path / "src" / "stigmerig").mkdir(parents=True)
    (tmp_path / "src" / "stigmerig" / "__init__.py").write_text('__version__ = "0.6.1"\n', encoding="utf-8")
    return rig_dir


def test_release_check_reads_pyproject_once_and_overlaps_gh_devnull(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = _seed_release_repo(tmp_path)
    pyproject_reads = 0
    gh_started = threading.Event()
    local_saw_gh_started = False
    seen_calls: list[tuple[list[str], dict[str, Any]]] = []

    orig_read = doctor._read_release_text_safe

    def _counting_read(path: Path) -> str | None:
        nonlocal pyproject_reads, local_saw_gh_started
        if path.name == "pyproject.toml":
            pyproject_reads += 1
            local_saw_gh_started = gh_started.wait(timeout=1.0)
        return orig_read(path)

    def _fake_run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        seen_calls.append((list(cmd), dict(kwargs)))
        gh_started.set()
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(doctor, "_read_release_text_safe", _counting_read)
    monkeypatch.setattr(subprocess, "run", _fake_run)
    monkeypatch.setattr(importlib.metadata, "version", lambda _name: "0.6.1")
    monkeypatch.setattr(
        "stigmerig.skills_installer.check_installed_skills",
        lambda _root: {"version_drift_count": 0},
    )

    res = doctor.run_doctor_release_check(rig_dir)
    assert res["ok"] is True
    assert set(res.keys()) == {"schema_version", "ok", "mode", "checks", "elapsed_ms"}
    assert [c["id"] for c in res["checks"]] == [
        "editable_version_parity",
        "readme_pin_parity",
        "expired_leases",
        "gh_auth",
        "skill_stamp_drift",
        "cargo_version_parity",
    ]
    assert pyproject_reads == 1, f"Expected 1 pyproject.toml read, got {pyproject_reads}"
    assert local_saw_gh_started is True
    assert seen_calls, "Expected subprocess.run call for gh auth token"
    cmd, kwargs = seen_calls[0]
    assert cmd == ["gh", "auth", "token"]
    assert kwargs.get("stdout") is subprocess.DEVNULL
    assert kwargs.get("stderr") is subprocess.DEVNULL
    assert kwargs.get("timeout") == 2


def test_release_check_gh_missing_returns_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = _seed_release_repo(tmp_path)

    def _missing_run(*_args: Any, **_kwargs: Any) -> Any:
        raise FileNotFoundError("gh not found")

    monkeypatch.setattr(subprocess, "run", _missing_run)
    monkeypatch.setattr(
        "stigmerig.skills_installer.check_installed_skills",
        lambda _root: {"version_drift_count": 0},
    )
    res = doctor.run_doctor_release_check(rig_dir)
    gh_chk = next(c for c in res["checks"] if c["id"] == "gh_auth")
    assert gh_chk["status"] == "warn"
    assert "FileNotFoundError" in gh_chk["detail"]


def test_release_check_gh_timeout_returns_warn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = _seed_release_repo(tmp_path)

    def _timeout_run(cmd: list[str], **_kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, 2)

    monkeypatch.setattr(subprocess, "run", _timeout_run)
    monkeypatch.setattr(
        "stigmerig.skills_installer.check_installed_skills",
        lambda _root: {"version_drift_count": 0},
    )
    res = doctor.run_doctor_release_check(rig_dir)
    gh_chk = next(c for c in res["checks"] if c["id"] == "gh_auth")
    assert gh_chk["status"] == "warn"
    assert "TimeoutExpired" in gh_chk["detail"]
