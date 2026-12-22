"""Hermetic unit tests for Cycle 32 Track B single-pass audit, policy, and doctor."""

from __future__ import annotations

import json
import os
import contextlib
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import GENESIS_HASH, StigmeRigDB  # noqa: E402
from stigmerig.doctor import _count_friction_lines_safe, run_rig_doctor  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402


def _make_rig(tmp_path: Path, name: str, entries: int = 0) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig()
    for idx in range(1, entries + 1):
        rig.log_audit(f"TSK-{idx}", "create", "agent-1", "verified", payload=f"p-{idx}")
    return rig


def _build_audit_case(tmp_path: Path, kind: str) -> StigmeRigDB:
    if kind == "empty":
        return _make_rig(tmp_path, kind, entries=0)
    if kind in ("valid", "min_fail_valid"):
        return _make_rig(tmp_path, kind, entries=2 if kind == "valid" else 1)
    rig = _make_rig(tmp_path, kind, entries=2)
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            if kind in ("tampered", "min_fail_tampered"):
                conn.execute("UPDATE audit_log SET previous_hash = ? WHERE id = 2", ("0" * 64,))
            elif kind == "non_contiguous":
                conn.execute("UPDATE audit_log SET id = 3 WHERE id = 2")
                conn.execute("UPDATE sqlite_sequence SET seq = 2 WHERE name = 'audit_log'")
            conn.commit()
    return rig


def _spy_snapshot_calls(rig: StigmeRigDB, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    orig = rig._read_audit_snapshot
    calls = [0]

    def _wrapped() -> tuple[Any, Any]:
        calls[0] += 1
        return orig()

    monkeypatch.setattr(rig, "_read_audit_snapshot", _wrapped)
    return calls


@pytest.mark.parametrize("kind", ["empty", "valid", "tampered", "non_contiguous"])
def test_audit_single_pass_snapshot_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """verify_audit_chain_detailed and summarize_audit_log each read audit.db once."""
    rig = _build_audit_case(tmp_path, kind)
    calls = _spy_snapshot_calls(rig, monkeypatch)

    detail = rig.verify_audit_chain_detailed()
    assert calls[0] == 1
    calls[0] = 0
    summary = rig.summarize_audit_log()
    assert calls[0] == 1

    expect_ok = kind in ("empty", "valid")
    assert detail["ok"] is expect_ok
    assert summary["ok"] is expect_ok
    if not expect_ok:
        assert detail["entries"] == 0
        assert detail["merkle_root"] == GENESIS_HASH
        assert summary["entries"] == 0
        assert summary["merkle_root"] == GENESIS_HASH


def test_audit_single_pass_min_entries_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """min_entries failures still execute a single snapshot read and report correct fields."""
    rig_valid = _build_audit_case(tmp_path, "min_fail_valid")
    calls_v = _spy_snapshot_calls(rig_valid, monkeypatch)
    res_v = rig_valid.verify_audit_chain_detailed(min_entries=5)
    assert calls_v[0] == 1
    assert res_v["ok"] is False
    assert res_v["chain_ok"] is True
    assert res_v["min_entries_ok"] is False
    assert res_v["entries"] == 1
    assert res_v["merkle_root"] != GENESIS_HASH

    rig_bad = _build_audit_case(tmp_path, "min_fail_tampered")
    calls_b = _spy_snapshot_calls(rig_bad, monkeypatch)
    res_b = rig_bad.verify_audit_chain_detailed(min_entries=5)
    assert calls_b[0] == 1
    assert res_b["ok"] is False
    assert res_b["chain_ok"] is False
    assert res_b["entries"] == 0
    assert res_b["merkle_root"] == GENESIS_HASH


def test_verify_audit_chain_detailed_delegates_when_instance_patched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Instance-patched verify_audit_chain is still invoked by verify_audit_chain_detailed."""
    rig = _make_rig(tmp_path, "patched", entries=1)
    seen: list[str] = []

    def _fake_fail() -> tuple[bool, str]:
        seen.append("fail")
        return False, "patched-fail"

    monkeypatch.setattr(rig, "verify_audit_chain", _fake_fail)
    res_fail = rig.verify_audit_chain_detailed()
    assert seen == ["fail"]
    assert res_fail["ok"] is False
    assert res_fail["message"] == "patched-fail"
    assert res_fail["entries"] == 0
    assert res_fail["merkle_root"] == GENESIS_HASH

    def _fake_ok() -> tuple[bool, str]:
        seen.append("ok")
        return True, "patched-ok"

    monkeypatch.setattr(rig, "verify_audit_chain", _fake_ok)
    res_ok = rig.verify_audit_chain_detailed()
    assert seen == ["fail", "ok"]
    assert res_ok["ok"] is True
    assert res_ok["message"] == "patched-ok"
    assert res_ok["entries"] == 1
    assert res_ok["merkle_root"] != GENESIS_HASH


def test_validate_rig_policy_include_escalation_toggle(tmp_path: Path) -> None:
    """include_escalation=False keeps policy.lock checks while omitting escalation_posture."""
    rig_dir = tmp_path / "pol" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text('{"version": "0.3.4"}\n', encoding="utf-8")

    res_default = validate_rig_policy(rig_dir)
    res_true = validate_rig_policy(rig_dir, include_escalation=True)
    res_false = validate_rig_policy(rig_dir, include_escalation=False)

    assert "escalation_posture" in res_default
    assert json.dumps(res_default, sort_keys=True) == json.dumps(res_true, sort_keys=True)
    assert "escalation_posture" not in res_false
    trimmed = {k: v for k, v in res_default.items() if k != "escalation_posture"}
    assert json.dumps(res_false, sort_keys=True) == json.dumps(trimmed, sort_keys=True)

    (rig_dir / "policy.lock.json").write_text("{corrupt", encoding="utf-8")
    locked_false = validate_rig_policy(rig_dir, include_escalation=False)
    assert "escalation_posture" not in locked_false
    assert locked_false["ok"] is False
    assert any(i["code"] == "invalid_policy_lock" for i in locked_false["issues"])


def test_run_rig_doctor_single_ro_open_and_zero_telemetry_plan_imports(
    tmp_path: Path,
) -> None:
    """run_rig_doctor opens queue.db once read-only and never imports telemetry or plan."""
    rig = _make_rig(tmp_path, "doc_iso", entries=1)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "budgets": {"max_tokens": 50000, "warn_ratio": 0.8}}),
        encoding="utf-8",
    )
    (rig.rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")

    script = "\n".join(
        [
            "import json, sqlite3, sys",
            "from pathlib import Path",
            "calls = []",
            "orig = sqlite3.connect",
            "def spy(dsn, *a, **kw):",
            "    if 'queue.db' in str(dsn):",
            "        calls.append((str(dsn), bool(kw.get('uri'))))",
            "    return orig(dsn, *a, **kw)",
            "sqlite3.connect = spy",
            "from stigmerig.doctor import run_rig_doctor",
            "rep = run_rig_doctor(Path(sys.argv[1]))",
            "print(json.dumps({'status': rep['status'], 'calls': calls, "
            "'telemetry': 'stigmerig.telemetry' in sys.modules, "
            "'plan': 'stigmerig.plan' in sys.modules}))",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(rig.rig_dir)],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(SRC_DIR)},
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["telemetry"] is False
    assert out["plan"] is False
    assert len(out["calls"]) == 1
    assert out["calls"][0][1] is True
    assert "?mode=ro" in out["calls"][0][0]


def test_doctor_legacy_rig_without_task_usage_reports_budget_ok(tmp_path: Path) -> None:
    """Legacy queue.db lacking task_usage with configured budgets reports budget_status='ok'."""
    rig = _make_rig(tmp_path, "legacy_budget", entries=1)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "budgets": {"max_tokens": 500000, "warn_ratio": 0.8}}),
        encoding="utf-8",
    )
    (rig.rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    with contextlib.closing(sqlite3.connect(str(rig.queue_db_path))) as conn:
        with conn:
            conn.execute("DROP TABLE IF EXISTS task_usage")
            conn.commit()

    report = run_rig_doctor(rig.rig_dir)
    pol = report["policy_and_hygiene"]
    assert pol["budgets_configured"] is True
    assert pol["budget_status"] == "ok"


def test_doctor_corrupt_queue_db_surfaces_queue_db_error(tmp_path: Path) -> None:
    """Corrupt queue.db emits FAIL queue_db_error instead of silent PASS with zeros."""
    rig = _make_rig(tmp_path, "corrupt_q", entries=1)
    (rig.rig_dir / "rig.json").write_text('{"version": "0.3.4"}\n', encoding="utf-8")
    rig.queue_db_path.write_bytes(b"corrupt-non-sqlite-bytes")

    report = run_rig_doctor(rig.rig_dir)
    q_chunk = report["queue_and_leases"]
    assert report["status"] == "critical"
    assert q_chunk["status"] == "FAIL"
    assert any(
        i["code"] == "queue_db_error" and i["level"] == "FAIL" for i in q_chunk["issues"]
    )


def test_count_friction_lines_safe_counts_and_missing(tmp_path: Path) -> None:
    """_count_friction_lines_safe counts non-blank lines and handles missing files cleanly."""
    missing_dir = tmp_path / "missing_rig"
    assert _count_friction_lines_safe(missing_dir) == 0

    rig_dir = tmp_path / "friction_rig"
    rig_dir.mkdir(parents=True)
    assert _count_friction_lines_safe(rig_dir) == 0

    (rig_dir / "friction.jsonl").write_text(
        '{"id": 1}\n\n   \n{"id": 2}\n\t\n{"id": 3}\n',
        encoding="utf-8",
    )
    assert _count_friction_lines_safe(rig_dir) == 3
