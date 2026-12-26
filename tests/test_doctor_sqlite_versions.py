"""Tests for python_sqlite_version and rust_sqlite_version in doctor state_and_audit."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import sys
import types
import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.doctor import _check_state_and_audit, _probe_queue_db_readonly


def _init_rig(tmp_path: Path) -> Path:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    return rig_dir


def test_doctor_reports_rust_sqlite_version_when_extension_present(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig_dir = _init_rig(tmp_path)
    fake_mod = types.SimpleNamespace(sqlite_version=lambda: "3.50.2")
    monkeypatch.setitem(sys.modules, "stigmerig._stigmerig_rust", fake_mod)
    probe = _probe_queue_db_readonly(rig_dir, "2026-12-25T00:00:00Z")
    res = _check_state_and_audit(rig_dir, probe)
    assert res["python_sqlite_version"] == sqlite3.sqlite_version
    assert res["rust_sqlite_version"] == "3.50.2"


def test_doctor_reports_none_when_pure_python_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig_dir = _init_rig(tmp_path)
    monkeypatch.setitem(sys.modules, "stigmerig._stigmerig_rust", None)
    probe = _probe_queue_db_readonly(rig_dir, "2026-12-25T00:00:00Z")
    res = _check_state_and_audit(rig_dir, probe)
    assert res["python_sqlite_version"] == sqlite3.sqlite_version
    assert res["rust_sqlite_version"] is None
