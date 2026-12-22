"""Hermetic unit tests for Cycle 35 (TASK-133 + TASK-134): Cycle 34 review hardening."""

from __future__ import annotations

import os
import contextlib
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db as db_mod  # noqa: E402
from stigmerig import db_helpers, doctor, nist_report, ui_actions  # noqa: E402
from stigmerig.db import GENESIS_HASH, StigmeRigDB  # noqa: E402


def _make_rig(tmp_path: Path, name: str = "repo", *, entries: int = 2) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    for idx in range(1, entries + 1):
        rig.log_audit(f"TSK-{idx}", "create", "agent-1", "verified", payload=f"p-{idx}")
    return rig


# ---------------------------------------------------------------------------
# MED #1: Sidecar reparse links in open_sqlite_readonly and doctor probe
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sidecar_suffix", ["-wal", "-shm"])
def test_open_sqlite_readonly_rejects_reparse_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sidecar_suffix: str
) -> None:
    """open_sqlite_readonly raises PermissionError when -wal or -shm sidecar is flagged by _is_reparse_link."""
    rig = _make_rig(tmp_path, f"sidecar_{sidecar_suffix.strip('-')}", entries=1)
    flagged = rig.queue_db_path.with_name(rig.queue_db_path.name + sidecar_suffix)
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    with pytest.raises(PermissionError):
        db_helpers.open_sqlite_readonly(rig.queue_db_path, rig.rig_dir)


@pytest.mark.parametrize("sidecar_suffix", ["-wal", "-shm"])
def test_doctor_probe_queue_db_sets_symlink_blocked_on_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sidecar_suffix: str
) -> None:
    """doctor._probe_queue_db_readonly sets symlink_blocked=True and exists=False on PermissionError."""
    rig = _make_rig(tmp_path, f"probe_sidecar_{sidecar_suffix.strip('-')}", entries=1)
    flagged = rig.queue_db_path.with_name(rig.queue_db_path.name + sidecar_suffix)
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    probe = doctor._probe_queue_db_readonly(rig.rig_dir, "2026-01-01T00:00:00Z")
    assert probe["symlink_blocked"] is True
    assert probe["exists"] is False


# ---------------------------------------------------------------------------
# MED #2: verify_audit_snapshot_readonly exception handling and cache hygiene
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exc_factory", "expected_msg"),
    [
        (lambda rig: PermissionError(f"secret link at {rig.rig_dir}"), "audit.db or rig dir is a symlink/junction"),
        (lambda rig: FileNotFoundError(f"missing {rig.audit_db_path}"), "audit.db does not exist"),
    ],
    ids=["permission_error", "file_not_found"],
)
def test_verify_audit_snapshot_readonly_permission_and_missing_not_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc_factory: Any, expected_msg: str
) -> None:
    """PermissionError and FileNotFoundError return sanitized messages without leaking paths or caching."""
    rig = _make_rig(tmp_path, "ro_uncached", entries=1)
    calls = [0]

    def _raise_on_read(_rig_dir: Path) -> tuple[Any, Any]:
        calls[0] += 1
        raise exc_factory(rig)

    monkeypatch.setattr(db_helpers, "read_audit_snapshot_readonly", _raise_on_read)

    with db_helpers.audit_read_cache():
        res1 = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
        res2 = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
        cache = db_helpers._AUDIT_READ_CACHE.get()
        assert cache == {}

    assert res1 == (None, False, expected_msg)
    assert res2 == (None, False, expected_msg)
    assert str(rig.rig_dir) not in res1[2]
    assert calls[0] == 2


def test_verify_audit_snapshot_readonly_sanitizes_database_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Generic sqlite3.DatabaseError is sanitized to 'audit.db database error: DatabaseError'."""
    rig = _make_rig(tmp_path, "ro_dberr", entries=1)

    def _raise_db_err(_rig_dir: Path) -> tuple[Any, Any]:
        raise sqlite3.DatabaseError(f"corrupt details at {rig.audit_db_path}")

    monkeypatch.setattr(db_helpers, "read_audit_snapshot_readonly", _raise_db_err)

    res = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
    assert res == (None, False, "audit.db database error: DatabaseError")
    assert str(rig.audit_db_path) not in res[2]


# ---------------------------------------------------------------------------
# MED #3: nist_report._collect_audit_head honors monkeypatched verify_audit_chain
# ---------------------------------------------------------------------------


def test_nist_collect_audit_head_honors_monkeypatched_verify_in_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_collect_audit_head honors monkeypatched StigmeRigDB.verify_audit_chain inside build_governance_bundle."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rig = _make_rig(tmp_path, "bundle_mp", entries=2)
    verify_calls = [0]

    def _fake_verify(self: StigmeRigDB) -> tuple[bool, str]:
        verify_calls[0] += 1
        return False, "monkeypatched-chain-tamper"

    monkeypatch.setattr(StigmeRigDB, "verify_audit_chain", _fake_verify)
    bundle = ui_actions.build_governance_bundle(rig.rig_dir)

    assert verify_calls[0] >= 3
    assert bundle["doctor"]["audit_ok"] is False
    assert bundle["audit"]["ok"] is False
    assert bundle["nist"]["audit_merkle_root"] == GENESIS_HASH
    au9 = next(c for c in bundle["nist"]["controls"] if c["control_id"] == "CAISI Tenet 10 / SP 800-53 AU-9")
    assert au9["status"] == "unconfigured"


# ---------------------------------------------------------------------------
# MED #4: _collect_audit_head survives tampered non-int audit_log.id
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tampered_id", [None, "abc"])
def test_nist_collect_audit_head_survives_tampered_row_id(
    tmp_path: Path, tampered_id: Any
) -> None:
    """_collect_audit_head handles id=None or id='abc' without TypeError/ValueError."""
    rig_dir = tmp_path / f"tampered_{tampered_id}" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(str(rig_dir / "audit.db"))) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE audit_log (id, timestamp TEXT, actor TEXT, "
                "task_id TEXT, action TEXT, previous_hash TEXT, hash TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO audit_log (id, timestamp, actor, task_id, action, previous_hash, hash) "
                "VALUES (?, '2026-01-01T00:00:00Z', 'a', 'T-1', 'create', ?, ?)",
                (tampered_id, GENESIS_HASH, "a" * 64),
            )
            conn.commit()

    head = nist_report._collect_audit_head(rig_dir)
    assert head == {
        "exists": True,
        "ok": False,
        "entries": 0,
        "head_id": 0,
        "head_hash": GENESIS_HASH,
        "merkle_root": GENESIS_HASH,
    }


# ---------------------------------------------------------------------------
# MED #5: load_budget_envelope(fail_closed=...) & doctor._eval_doctor_budget_state
# ---------------------------------------------------------------------------


def test_load_budget_envelope_fail_closed_vs_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """load_budget_envelope fail_closed=True raises on link/oversized/bad UTF-8/bad JSON; default returns None."""
    rig = _make_rig(tmp_path, "budget_fc", entries=1)
    cfg = rig.rig_dir / "rig.json"

    with monkeypatch.context() as mp:
        mp.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == cfg)
        assert db_helpers.load_budget_envelope(rig.rig_dir) is None
        with pytest.raises(PermissionError):
            db_helpers.load_budget_envelope(rig.rig_dir, fail_closed=True)

    for raw in (b"{" + b" " * 1_048_577 + b"}", b"\xff\xfe\xfd", b"{not-json"):
        cfg.write_bytes(raw)
        assert db_helpers.load_budget_envelope(rig.rig_dir) is None
        with pytest.raises(ValueError):
            db_helpers.load_budget_envelope(rig.rig_dir, fail_closed=True)


@pytest.mark.parametrize(
    "case",
    ["oversized", "invalid_json"],
)
def test_doctor_eval_budget_state_reports_error_on_bad_rig_json(
    tmp_path: Path, case: str
) -> None:
    """doctor._eval_doctor_budget_state reports 'error' and records budget_db_error on oversized/invalid rig.json."""
    rig = _make_rig(tmp_path, f"doc_budget_err_{case}", entries=1)
    raw_cfg = (b"{" + b" " * 1_048_577 + b"}") if case == "oversized" else b"{bad-json"
    (rig.rig_dir / "rig.json").write_bytes(raw_cfg)
    issues: list[dict[str, str]] = []
    q_probe = {"total_tokens": 0, "cost_usd": 0.0, "db_error": None}

    state = doctor._eval_doctor_budget_state(rig.rig_dir, True, issues, q_probe)
    assert state == "error"
    assert any(i["code"] == "budget_db_error" and i["level"] == "FAIL" for i in issues)


# ---------------------------------------------------------------------------
# MED #6: StigmeRigDB._read_audit_snapshot / _read_and_verify_audit_once link checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("attr_name", ["_raw_rig_dir", "_input_rig_dir"])
def test_db_audit_reads_block_flagged_raw_or_input_rig_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attr_name: str
) -> None:
    """_read_audit_snapshot raises PermissionError and _read_and_verify_audit_once fails closed on link attr."""
    rig = _make_rig(tmp_path, f"db_link_{attr_name}", entries=1)
    alias_path = tmp_path / f"alias_{attr_name}"
    setattr(rig, attr_name, alias_path)
    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p) == alias_path)

    with pytest.raises(PermissionError):
        rig._read_audit_snapshot()

    assert rig._read_and_verify_audit_once() == (None, False, "audit.db or rig dir is a symlink/junction")
    with db_helpers.audit_read_cache():
        assert rig._read_and_verify_audit_once() == (None, False, "audit.db or rig dir is a symlink/junction")


# ---------------------------------------------------------------------------
# LOW #9: normcase cache keys & log_audit cache invalidation
# ---------------------------------------------------------------------------


def test_audit_read_cache_normcase_keys_and_log_audit_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """audit_read_cache normalizes keys with os.path.normcase and log_audit invalidates cached snapshot."""
    rig = _make_rig(tmp_path, "NormCase_Inv", entries=2)
    monkeypatch.setattr(db_helpers.os.path, "normcase", str.lower)
    read_calls = [0]
    orig_read = db_helpers.read_audit_snapshot_readonly

    def _spy_read(rig_dir: Path) -> tuple[Any, Any]:
        read_calls[0] += 1
        return orig_read(rig_dir)

    monkeypatch.setattr(db_helpers, "read_audit_snapshot_readonly", _spy_read)
    upper_rig = Path(str(rig.rig_dir).upper())
    alt_rig = upper_rig if (upper_rig / "audit.db").is_file() else (rig.rig_dir / ".")
    expected_key = os.path.normcase(str(rig.rig_dir.resolve()))
    assert expected_key == str(rig.rig_dir.resolve()).lower()

    with db_helpers.audit_read_cache():
        snap1, ok1, _ = db_helpers.verify_audit_snapshot_readonly(alt_rig)
        snap2, ok2, _ = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
        assert ok1 and ok2 and snap1 is snap2 and read_calls[0] == 1
        assert list((db_helpers._AUDIT_READ_CACHE.get() or {}).keys()) == [expected_key]

        rig.log_audit("TSK-NEW", "update", "agent-1", "verified", payload="post-cache")
        detail = rig.verify_audit_chain_detailed()
        assert detail["ok"] is True
        assert detail["entries"] == 3
        assert read_calls[0] == 2


# ---------------------------------------------------------------------------
# LOW #10: NIST short-circuit on reparse link & doctor audit_symlink_blocked mapping
# ---------------------------------------------------------------------------


def test_nist_report_short_circuits_queue_and_audit_on_reparse_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """build_nist_compliance_report never calls _read_rig_json_safe/_collect_queue_signals/_collect_audit_head on link."""
    rig = _make_rig(tmp_path, "nist_short", entries=2)
    monkeypatch.setattr(nist_report, "_is_reparse_link", lambda p: Path(p) == rig.rig_dir)
    calls = {"cfg": 0, "queue": 0, "audit": 0}
    monkeypatch.setattr(nist_report, "_read_rig_json_safe", lambda _p: calls.__setitem__("cfg", calls["cfg"] + 1))
    monkeypatch.setattr(nist_report, "_collect_queue_signals", lambda _p: calls.__setitem__("queue", calls["queue"] + 1))
    monkeypatch.setattr(nist_report, "_collect_audit_head", lambda _p: calls.__setitem__("audit", calls["audit"] + 1))

    report = nist_report.build_nist_compliance_report(rig.rig_dir)
    assert calls == {"cfg": 0, "queue": 0, "audit": 0}
    assert report["audit_merkle_root"] == GENESIS_HASH
    assert all(c["status"] == "unconfigured" for c in report["controls"])


def test_doctor_check_state_and_audit_maps_symlink_msg_to_audit_symlink_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """doctor._check_state_and_audit maps symlink/junction message from verify_audit_snapshot_readonly to audit_symlink_blocked."""
    rig = _make_rig(tmp_path, "doc_map_link", entries=1)
    wal_sidecar = rig.audit_db_path.with_name(rig.audit_db_path.name + "-wal")
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == wal_sidecar)
    q_probe = {"exists": True, "wal_mode": True, "symlink_blocked": False}

    res = doctor._check_state_and_audit(rig.rig_dir, q_probe)
    assert res["status"] == "FAIL"
    assert res["audit_ok"] is False
    assert any(i["code"] == "audit_symlink_blocked" and i["level"] == "FAIL" for i in res["issues"])
