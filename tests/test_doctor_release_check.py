"""Red-First tests for doctor --release-check, quoted doctor fix hints, and task done --rework-rounds."""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from stigmerig import cli
from stigmerig.cli_dispatch import _fast_parse_doctor, build_single_stateless_parser
from stigmerig.doctor import _check_queue_and_leases, _check_state_and_audit, run_doctor_release_check


def _make_release_rig(tmp_path: Path, name: str = "my repo", pkg_ver: str = "0.6.0", pin_ver: str = "0.6.0") -> tuple[Path, Path]:
    repo = tmp_path / name
    (repo / "src" / "stigmerig").mkdir(parents=True)
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": pkg_ver}), encoding="utf-8")
    (repo / "pyproject.toml").write_text(f'[project]\nname = "stigmerig"\nversion = "{pkg_ver}"\n', encoding="utf-8")
    (repo / "src" / "stigmerig" / "__init__.py").write_text(f'__version__ = "{pkg_ver}"\n', encoding="utf-8")
    (repo / "README.md").write_text(
        f"pip install git+https://github.com/stigmerig-project/stigmerig.git@v{pin_ver}\n",
        encoding="utf-8",
    )
    return repo, rig_dir


def test_doctor_fix_hints_quote_rig_dir_with_spaces(tmp_path: Path) -> None:
    rig_dir = tmp_path / "dir with spaces" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    q = shlex.quote(str(rig_dir))
    sa = _check_state_and_audit(rig_dir, {"exists": False, "symlink_blocked": False, "wal_mode": False})
    assert any(q in item.get("fix", "") for item in sa["issues"])
    ql = _check_queue_and_leases(rig_dir, {"active_wip": 1, "pending_review": 0, "expired_leases": 2, "db_error": None})
    assert any(q in item.get("fix", "") for item in ql["issues"])


def test_doctor_release_check_detects_version_and_pin_drift(tmp_path: Path) -> None:
    _, rig_dir = _make_release_rig(tmp_path, pkg_ver="0.6.0", pin_ver="0.5.0")
    with patch("importlib.metadata.version", return_value="0.3.4"):
        with patch("subprocess.run", side_effect=FileNotFoundError("no gh")):
            res = run_doctor_release_check(rig_dir)
    assert res["schema_version"] == "1.0"
    assert res["mode"] == "release_check"
    assert res["ok"] is False
    by_id = {c["id"]: c for c in res["checks"]}
    assert by_id["editable_version_parity"]["status"] == "fail"
    assert by_id["readme_pin_parity"]["status"] == "fail"
    assert by_id["gh_auth"]["status"] == "warn"


def test_doctor_release_check_gh_timeout_warns_not_fails(tmp_path: Path) -> None:
    _, rig_dir = _make_release_rig(tmp_path, pkg_ver="0.6.0", pin_ver="0.6.0")
    with patch("importlib.metadata.version", return_value="0.6.0"):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["gh"], 2)):
            res = run_doctor_release_check(rig_dir)
    assert res["ok"] is True
    by_id = {c["id"]: c for c in res["checks"]}
    assert by_id["gh_auth"]["status"] == "warn"


def test_doctor_release_check_fast_parser_and_conflicts(tmp_path: Path) -> None:
    ns = _fast_parse_doctor(str(tmp_path / ".stigmerig"), ["--release-check", "--json"])
    assert ns is not None
    assert ns.release_check is True
    assert ns.json is True

    sp = build_single_stateless_parser("doctor")
    parsed = sp.parse_args(["doctor", "--release-check", "--json"])
    assert parsed.release_check is True

    for bad_flag in (["--compact"], ["--markdown"], ["--guided"], ["--fix-preview"], ["--fix"], ["--dry-run"], ["--check-skills"], ["--output", "out.json"]):
        assert cli.main(["doctor", "--release-check", *bad_flag]) == 1


def test_task_done_forwards_rework_rounds(tmp_path: Path) -> None:
    from stigmerig.db import StigmeRigDB

    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    rig.create_task("TSK-RW1", "Task with rework", author="a")
    rig.claim_task("TSK-RW1", "a")
    rc = cli.main([
        "--rig-dir", str(rig_dir),
        "task", "done",
        "--id", "TSK-RW1",
        "--agent", "a",
        "--verifier", "b",
        "--rework-rounds", "3",
    ])
    assert rc == 0
    row = rig.get_task("TSK-RW1")
    assert row is not None and int(row["rework_rounds"]) == 3


def test_editable_version_parity_mismatch_emits_reinstall_hint(tmp_path: Path) -> None:
    _, rig_dir = _make_release_rig(tmp_path, pkg_ver="0.6.0", pin_ver="0.6.0")
    with patch("importlib.metadata.version", return_value="0.3.4"):
        with patch("subprocess.run", side_effect=FileNotFoundError("no gh")):
            res = run_doctor_release_check(rig_dir)
    by_id = {c["id"]: c for c in res["checks"]}
    parity = by_id["editable_version_parity"]
    assert parity["status"] == "fail"
    assert parity.get("hint") == "pip install --no-build-isolation --no-deps -e ."


def test_editable_version_parity_match_ok_without_hint(tmp_path: Path) -> None:
    _, rig_dir = _make_release_rig(tmp_path, pkg_ver="0.6.0", pin_ver="0.6.0")
    with patch("importlib.metadata.version", return_value="0.6.0"):
        with patch("subprocess.run", side_effect=FileNotFoundError("no gh")):
            res = run_doctor_release_check(rig_dir)
    by_id = {c["id"]: c for c in res["checks"]}
    parity = by_id["editable_version_parity"]
    assert parity["status"] == "ok"
    assert "hint" not in parity
