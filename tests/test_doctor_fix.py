"""Hermetic unit tests for Cycle 37 Track A1: `stigmerig doctor --fix`."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, db_helpers  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.doctor import format_doctor_fix_text, run_rig_doctor_fix  # noqa: E402


def _make_rig(
    tmp_path: Path,
    name: str,
    *,
    scaffold_icm: bool = True,
    non_wal: bool = False,
) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=scaffold_icm)
    if non_wal:
        for db_path in (rig.queue_db_path, rig.audit_db_path):
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("PRAGMA journal_mode = DELETE;")
                conn.commit()
    return rig


def _snapshot_tree(root: Path) -> dict[Path, tuple[int, str]]:
    return {
        path.relative_to(root): (
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _journal_mode(db_path: Path) -> str:
    with closing(sqlite3.connect(str(db_path))) as conn:
        row = conn.execute("PRAGMA journal_mode;").fetchone()
    return str(row[0]).lower() if row else ""


def test_doctor_fix_dry_run_plans_without_modifying_disk(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--dry-run` plans WAL, solo rig.json, and trap seeding with zero disk mutations."""
    rig_missing = _make_rig(tmp_path, "dry_missing_rig", scaffold_icm=False, non_wal=True)
    snap_missing = _snapshot_tree(rig_missing.rig_dir)
    rc = cli.main(["--rig-dir", str(rig_missing.rig_dir), "doctor", "--fix", "--dry-run", "--json"])
    assert rc == 0
    res_missing = json.loads(capsys.readouterr().out)
    assert res_missing["ok"] is True
    assert res_missing["dry_run"] is True
    assert res_missing["blocked_reason"] is None
    assert res_missing["skipped"] == []
    assert res_missing["applied"] == [
        {"action": "enable_wal", "status": "planned"},
        {"action": "init_solo_rig_json", "status": "planned"},
    ]
    assert res_missing["before_status"] == res_missing["after_status"]
    assert not (rig_missing.rig_dir / "rig.json").exists()
    assert _snapshot_tree(rig_missing.rig_dir) == snap_missing

    rig_no_traps = _make_rig(tmp_path, "dry_no_traps", scaffold_icm=True, non_wal=True)
    snap_traps = _snapshot_tree(rig_no_traps.rig_dir)
    res_traps = run_rig_doctor_fix(rig_no_traps.rig_dir, dry_run=True)
    assert res_traps["ok"] is True
    assert res_traps["applied"] == [
        {"action": "enable_wal", "status": "planned"},
        {"action": "seed_traps", "status": "planned"},
    ]
    assert not (rig_no_traps.rig_dir / "traps.json").exists()
    assert _snapshot_tree(rig_no_traps.rig_dir) == snap_traps


def test_doctor_fix_live_applies_and_is_idempotent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Live `--fix` enables WAL, creates solo rig.json, seeds traps, and becomes a no-op."""
    rig = _make_rig(tmp_path, "live_fix", scaffold_icm=False, non_wal=True)
    assert _journal_mode(rig.queue_db_path) == "delete"
    assert _journal_mode(rig.audit_db_path) == "delete"
    assert not (rig.rig_dir / "rig.json").exists()

    rc1 = cli.main(["--rig-dir", str(rig.rig_dir), "doctor", "--fix", "--json"])
    assert rc1 == 0
    res1 = json.loads(capsys.readouterr().out)
    assert res1["ok"] is True
    assert res1["applied"] == [
        {"action": "enable_wal", "status": "applied"},
        {"action": "init_solo_rig_json", "status": "applied"},
    ]
    assert _journal_mode(rig.queue_db_path) == "wal"
    assert _journal_mode(rig.audit_db_path) == "wal"
    rig_cfg = json.loads((rig.rig_dir / "rig.json").read_text(encoding="utf-8"))
    assert "version" in rig_cfg
    # v0.22 Decision 2 Option 1: solo rig without mcp.roles emits WARN MCP_ROLES_UNSET_READONLY.
    rig_cfg.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    (rig.rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")

    res2 = run_rig_doctor_fix(rig.rig_dir)
    assert res2["ok"] is True
    assert res2["applied"] == [{"action": "seed_traps", "status": "applied"}]
    assert res2["after_status"] == "healthy"
    traps_cfg = json.loads((rig.rig_dir / "traps.json").read_text(encoding="utf-8"))
    assert len(traps_cfg.get("traps", [])) > 0

    res3 = run_rig_doctor_fix(rig.rig_dir)
    assert res3["ok"] is True
    assert res3["exit_code"] == 0
    assert res3["applied"] == []
    assert res3["skipped"] == []
    assert res3["before_status"] == "healthy"
    assert res3["after_status"] == "healthy"


@pytest.mark.parametrize(
    "blocker",
    ["audit_chain_broken", "missing_queue_db", "missing_audit_db", "invalid_rig_json"],
)
def test_doctor_fix_preflight_blocks_unsafe_states(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], blocker: str
) -> None:
    """Fail-closed preflight blocks all writes on corrupt or missing core rig files."""
    rig = _make_rig(tmp_path, blocker, scaffold_icm=False, non_wal=True)
    if blocker == "audit_chain_broken":
        rig.log_audit("TSK-1", "create", "agent-1", "verified", payload="p-1")
        rig.log_audit("TSK-2", "create", "agent-1", "verified", payload="p-2")
        with closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET previous_hash = ? WHERE id = 2", ("0" * 64,))
            conn.commit()
    elif blocker == "missing_queue_db":
        rig.queue_db_path.unlink()
    elif blocker == "missing_audit_db":
        rig.audit_db_path.unlink()
    elif blocker == "invalid_rig_json":
        (rig.rig_dir / "rig.json").write_text("{not-valid-json", encoding="utf-8")

    snap_before = _snapshot_tree(rig.rig_dir)
    rc = cli.main(["--rig-dir", str(rig.rig_dir), "doctor", "--fix", "--json"])
    assert rc == 2
    res = json.loads(capsys.readouterr().out)
    assert res["ok"] is False
    assert res["exit_code"] == 2
    assert res["blocked_reason"] == blocker
    assert res["applied"] == []
    assert res["skipped"] == []
    assert _snapshot_tree(rig.rig_dir) == snap_before


@pytest.mark.parametrize("target_name", ["rig_dir", "rig.json", "traps.json"])
def test_doctor_fix_preflight_blocks_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target_name: str,
) -> None:
    """Fail-closed preflight blocks all writes when rig_dir, rig.json, or traps.json is linked."""
    rig = _make_rig(tmp_path, f"sym_{target_name}", scaffold_icm=True, non_wal=True)
    (rig.rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    blocked_path = rig.rig_dir if target_name == "rig_dir" else (rig.rig_dir / target_name)
    snap_before = _snapshot_tree(rig.rig_dir)

    orig_check = db_helpers._is_reparse_link
    monkeypatch.setattr(
        db_helpers,
        "_is_reparse_link",
        lambda path: True if Path(path) == blocked_path else orig_check(path),
    )

    res = run_rig_doctor_fix(rig.rig_dir)
    assert res["ok"] is False
    assert res["exit_code"] == 2
    assert res["blocked_reason"] == "symlink_blocked"
    assert res["applied"] == []
    assert res["skipped"] == []
    assert _snapshot_tree(rig.rig_dir) == snap_before


def test_doctor_fix_cli_flag_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI rejects `--dry-run` without `--fix` and incompatible flags with `--fix`."""
    rig = _make_rig(tmp_path, "cli_flags", scaffold_icm=True)
    base: dict[str, Any] = {
        "rig_dir": str(rig.rig_dir),
        "json": False,
        "compact": False,
        "fix_preview": False,
        "fix": False,
        "dry_run": False,
        "check_skills": False,
        "markdown": False,
        "strict": False,
        "output": None,
    }
    with pytest.raises(ValueError, match="--dry-run requires --fix"):
        cli._run_doctor_cli(SimpleNamespace(**{**base, "dry_run": True}))
    with pytest.raises(ValueError, match="--fix cannot be combined"):
        cli._run_doctor_cli(SimpleNamespace(**{**base, "fix": True, "compact": True}))
    with pytest.raises(ValueError, match="--fix cannot be combined"):
        cli._run_doctor_cli(SimpleNamespace(**{**base, "fix": True, "fix_preview": True}))

    for argv in (
        ["--rig-dir", str(rig.rig_dir), "doctor", "--dry-run"],
        ["--rig-dir", str(rig.rig_dir), "doctor", "--fix", "--compact"],
        ["--rig-dir", str(rig.rig_dir), "doctor", "--fix", "--fix-preview"],
    ):
        assert cli.main(argv) != 0
        assert capsys.readouterr().err != ""


def test_format_doctor_fix_text_bounded_to_four_lines() -> None:
    """`format_doctor_fix_text` always emits at most 4 lines across modes."""
    samples = [
        {
            "ok": True,
            "dry_run": True,
            "before_status": "warn",
            "after_status": "warn",
            "blocked_reason": None,
            "applied": [{"action": "enable_wal", "status": "planned"}],
            "skipped": [],
        },
        {
            "ok": True,
            "dry_run": False,
            "before_status": "warn",
            "after_status": "healthy",
            "blocked_reason": None,
            "applied": [{"action": "enable_wal"}, {"action": "seed_traps"}],
            "skipped": [{"action": "sync_skills", "reason": "blocked_modified"}],
        },
        {
            "ok": False,
            "dry_run": False,
            "before_status": "critical",
            "after_status": "critical",
            "blocked_reason": "audit_chain_broken",
            "applied": [],
            "skipped": [],
        },
        {
            "ok": True,
            "dry_run": False,
            "before_status": "healthy",
            "after_status": "healthy",
            "blocked_reason": None,
            "applied": [],
            "skipped": [],
        },
    ]
    for sample in samples:
        lines = format_doctor_fix_text(sample).splitlines()
        assert 1 <= len(lines) <= 4
