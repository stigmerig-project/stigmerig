"""Hermetic unit tests for Cycle 44 refocus statelessness, loader hardening, and freshness annotations."""

from __future__ import annotations

import json
import os
from pathlib import Path
import contextlib
import sqlite3
import subprocess
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, traps_engine  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.policy import _MAX_POLICY_FILE_BYTES, validate_rig_policy  # noqa: E402
from stigmerig.traps_engine import MAX_FILE_SIZE, _read_registry_unlocked  # noqa: E402
from stigmerig.traps_freshness import TRAP_EVG_001_REMEDIATION, scan_annotations_in_text  # noqa: E402


def _clear_chain_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)


def _run_refocus_subprocess(rig_dir: Path, extra_args: list[str]) -> tuple[int, str, str]:
    script = (
        "import sys; "
        "from stigmerig.cli import main; "
        "rc = main(sys.argv[1:]); "
        "print(f'__DB_IMPORTED__={\"stigmerig.db\" in sys.modules}', file=sys.stderr); "
        "raise SystemExit(rc)"
    )
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(SRC_DIR)
    proc = subprocess.run(
        [sys.executable, "-c", script, "--rig-dir", str(rig_dir), "refocus", "--no-git", *extra_args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def _create_legacy_rig_without_team(rig_dir: Path) -> None:
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "audit.db").write_bytes(b"")
    with contextlib.closing(sqlite3.connect(str(rig_dir / "queue.db"))) as conn:
        with conn:
            conn.execute(
                """
                CREATE TABLE tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 100,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    parent_id TEXT
                )
                """
            )
            conn.execute(
                """
                INSERT INTO tasks (id, title, status, priority, created_at, updated_at, parent_id)
                VALUES ('TSK-LEG-1', 'Legacy task', 'todo', 10, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', NULL)
                """
            )
            conn.commit()


def _run_cli_inproc(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_refocus_no_git_subprocess_skips_db_import_and_returns_json(tmp_path: Path) -> None:
    """refocus --no-git executes via clean subprocess without importing stigmerig.db and emits valid JSON."""
    rig = StigmeRigDB(rig_dir=tmp_path / "repo" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-ALPHA", "Alpha active task", team="alpha", priority=10)
    rig.create_task("TSK-DEF", "Default active task", team="default", priority=20)

    rc, out, err = _run_refocus_subprocess(rig.rig_dir, ["--json"])
    assert rc == 0, err
    assert "__DB_IMPORTED__=False" in err
    payload: dict[str, Any] = json.loads(out)
    assert payload["rig_dir"] == str(rig.rig_dir)
    assert payload["modified_files"] == []
    assert payload["counts"]["total_active"] == 2
    assert [t["id"] for t in payload["active_tasks"]] == ["TSK-ALPHA", "TSK-DEF"]

    rc_team, out_team, err_team = _run_refocus_subprocess(rig.rig_dir, ["--json", "--team", "alpha"])
    assert rc_team == 0, err_team
    assert "__DB_IMPORTED__=False" in err_team
    team_payload = json.loads(out_team)
    assert team_payload["counts"]["total_active"] == 1
    assert [t["id"] for t in team_payload["active_tasks"]] == ["TSK-ALPHA"]


def test_refocus_team_validation_and_missing_team_column_fallback(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """refocus validates --team slugs and falls back cleanly when tasks.team column is absent."""
    legacy_dir = tmp_path / "legacy" / ".stigmerig"
    _create_legacy_rig_without_team(legacy_dir)

    for bad_team in ("", "BadTeam", "team one", "a/b"):
        rc_bad, _out, err_bad = _run_cli_inproc(
            capsys, ["--rig-dir", str(legacy_dir), "refocus", "--no-git", "--team", bad_team]
        )
        assert rc_bad == 1
        assert "Invalid team" in err_bad

    rc_other, out_other, _ = _run_cli_inproc(
        capsys, ["--rig-dir", str(legacy_dir), "refocus", "--no-git", "--json", "--team", "alpha"]
    )
    assert rc_other == 0
    other_payload = json.loads(out_other)
    assert other_payload["active_tasks"] == []
    assert other_payload["counts"]["total_active"] == 0

    rc_def, out_def, _ = _run_cli_inproc(
        capsys, ["--rig-dir", str(legacy_dir), "refocus", "--no-git", "--json", "--team", "default"]
    )
    assert rc_def == 0
    def_payload = json.loads(out_def)
    assert [t["id"] for t in def_payload["active_tasks"]] == ["TSK-LEG-1"]


def test_refocus_fails_cleanly_on_missing_dbs_or_non_base_tasks_table(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """refocus returns exit code 1 with clear errors when DB files are missing or tasks is not a base table."""
    empty_rig = tmp_path / "empty" / ".stigmerig"
    empty_rig.mkdir(parents=True)
    rc_empty, _out, err_empty = _run_cli_inproc(
        capsys, ["--rig-dir", str(empty_rig), "refocus", "--no-git", "--json"]
    )
    assert rc_empty == 1
    assert "queue.db" in err_empty and "audit.db" in err_empty

    only_q = tmp_path / "only_q" / ".stigmerig"
    only_q.mkdir(parents=True)
    (only_q / "queue.db").write_bytes(b"")
    rc_no_audit, _out, err_no_audit = _run_cli_inproc(
        capsys, ["--rig-dir", str(only_q), "refocus", "--no-git", "--json"]
    )
    assert rc_no_audit == 1
    assert "audit.db" in err_no_audit

    view_rig = tmp_path / "view_rig" / ".stigmerig"
    view_rig.mkdir(parents=True)
    (view_rig / "audit.db").write_bytes(b"")
    with contextlib.closing(sqlite3.connect(str(view_rig / "queue.db"))) as conn:
        with conn:
            conn.execute("CREATE TABLE raw_t (id TEXT, status TEXT)")
            conn.execute("CREATE VIEW tasks AS SELECT id, status FROM raw_t")
            conn.commit()
    rc_view, _out, err_view = _run_cli_inproc(
        capsys, ["--rig-dir", str(view_rig), "refocus", "--no-git", "--json"]
    )
    assert rc_view == 1
    assert "non-virtual base table" in err_view


def test_read_registry_unlocked_rejects_link_oversized_utf8_and_nesting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_read_registry_unlocked rejects symlink/junction, oversized, invalid UTF-8, and deep nesting."""
    reg_path = tmp_path / "traps.json"
    reg_path.write_text('{"version": "1.0.0", "traps": []}', encoding="utf-8")

    monkeypatch.setattr(traps_engine, "_is_link_or_junction", lambda p: Path(p) == reg_path)
    with pytest.raises(ValueError, match="symlink or junction"):
        _read_registry_unlocked(reg_path)
    monkeypatch.undo()

    reg_path.write_bytes(b"{" + b" " * MAX_FILE_SIZE + b"}")
    with pytest.raises(ValueError, match="exceeds maximum size"):
        _read_registry_unlocked(reg_path)

    reg_path.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(ValueError, match="encoding or nesting"):
        _read_registry_unlocked(reg_path)

    reg_path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    with pytest.raises(ValueError, match="encoding or nesting"):
        _read_registry_unlocked(reg_path)


def test_validate_rig_policy_rejects_unknown_keys_in_policy_chain_layers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_rig_policy fails with unknown_policy_key on unknown top/nested keys in policy_chain layers."""
    _clear_chain_env(monkeypatch)
    ws = tmp_path / "ws"
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}), encoding="utf-8")
    (ws / "layer.json").write_text(
        json.dumps({"bogus_layer_key": True, "escalation_policy": {"bogus_subkey": 1}}),
        encoding="utf-8",
    )
    (rig_dir / "policy.lock.json").write_text(json.dumps({"policy_chain": ["layer.json"]}), encoding="utf-8")

    res = validate_rig_policy(rig_dir)
    assert res["ok"] is False
    assert res["exit_code"] == 1
    assert res["status"] == "FAIL"
    unknown_fields = {i["field"] for i in res["issues"] if i["code"] == "unknown_policy_key"}
    assert "policy_chain.bogus_layer_key" in unknown_fields
    assert "policy_chain.escalation_policy.bogus_subkey" in unknown_fields


def test_validate_rig_policy_rejects_oversized_and_deeply_nested_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_rig_policy rejects oversized and RecursionError-nested rig.json and policy.lock.json."""
    _clear_chain_env(monkeypatch)
    rig_dir = tmp_path / "limits" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig_json = rig_dir / "rig.json"
    lock_json = rig_dir / "policy.lock.json"

    rig_json.write_bytes(b"{" + b" " * _MAX_POLICY_FILE_BYTES + b"}")
    res_big_rig = validate_rig_policy(rig_dir)
    assert res_big_rig["ok"] is False and res_big_rig["exit_code"] == 2
    assert "invalid_rig_json" in [i["code"] for i in res_big_rig["issues"]]

    rig_json.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    res_nest_rig = validate_rig_policy(rig_dir)
    assert res_nest_rig["ok"] is False and res_nest_rig["exit_code"] == 2
    assert "invalid_rig_json" in [i["code"] for i in res_nest_rig["issues"]]

    rig_json.write_text(json.dumps({"version": "0.3.4"}), encoding="utf-8")
    lock_json.write_bytes(b"{" + b" " * _MAX_POLICY_FILE_BYTES + b"}")
    res_big_lock = validate_rig_policy(rig_dir)
    assert res_big_lock["ok"] is False and res_big_lock["exit_code"] == 1
    assert "invalid_policy_lock" in [i["code"] for i in res_big_lock["issues"]]

    lock_json.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    res_nest_lock = validate_rig_policy(rig_dir)
    assert res_nest_lock["ok"] is False and res_nest_lock["exit_code"] == 1
    assert "invalid_policy_lock" in [i["code"] for i in res_nest_lock["issues"]]


def test_scan_annotations_paired_deprecated_and_expired_remove_when() -> None:
    """Paired @stability: deprecated + @remove-when in one comment run is not unscheduled; expired ones flag."""
    text = "\n".join(
        [
            "# \x40stability: deprecated",
            "# \x40remove-when: 2099-01-01",
            "/* \x40stability: deprecated",
            "   \x40remove-when: python>=99.0 */",
            "# \x40stability: deprecated",
            "# \x40remove-when: 2026-01-01",
            "# \x40remove-when: python>=3.11",
            "x = 1",
            "# \x40stability: deprecated",
        ]
    )
    expired, deprecated_unscheduled = scan_annotations_in_text(
        text,
        "src/compat.py",
        {"python": "3.12"},
        "2026-12-19",
    )
    assert len(deprecated_unscheduled) == 1
    assert deprecated_unscheduled[0]["line"] == 9
    assert {item["forbidden"] for item in expired} == {"2026-01-01", "python>=3.11"}
    assert all(item["trap_id"] == "TRAP-EVG-001" for item in expired)
    assert all(item["remediation"] == TRAP_EVG_001_REMEDIATION for item in expired)
