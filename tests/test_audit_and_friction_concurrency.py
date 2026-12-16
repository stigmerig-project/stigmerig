"""Regression tests for audit snapshot consistency, friction archive lock, and transition_status validation."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.traps import trap_file_lock


def test_verify_audit_chain_uses_single_wal_snapshot_during_concurrent_writes(tmp_path: Path) -> None:
    """verify_audit_chain must read audit_log and sqlite_sequence from one WAL snapshot."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-SNAP-1", "Snapshot baseline")

    orig_get_audit_conn = rig.get_audit_conn
    entered = threading.Event()
    writer_done = threading.Event()

    def _racy_writer() -> None:
        entered.wait(timeout=3.0)
        rig.log_audit("TSK-SNAP-1", "concurrent_write", "writer-1", "verified", "payload")
        writer_done.set()

    class _ProxyCursor:
        def __init__(self, inner: sqlite3.Cursor) -> None:
            self._inner = inner

        def execute(self, sql: str, *args, **kwargs):
            res = self._inner.execute(sql, *args, **kwargs)
            if "FROM sqlite_sequence" in sql:
                entered.set()
                writer_done.wait(timeout=2.0)
            return res

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    class _ProxyConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def cursor(self) -> _ProxyCursor:
            return _ProxyCursor(self._inner.cursor())

        def __getattr__(self, name: str):
            return getattr(self._inner, name)

    @contextmanager
    def _proxied_conn():
        with orig_get_audit_conn() as conn:
            yield _ProxyConn(conn)

    t = threading.Thread(target=_racy_writer, daemon=True)
    t.start()
    with patch.object(rig, "get_audit_conn", side_effect=_proxied_conn):
        ok, msg = rig.verify_audit_chain()
    t.join(timeout=2.0)
    assert ok is True, msg

    ok_after, msg_after = rig.verify_audit_chain()
    assert ok_after is True, msg_after


def test_archive_friction_enforces_cross_process_lock_and_propagates_timeout(tmp_path: Path) -> None:
    """archive_friction must hold friction.archived.jsonl.lock and raise TimeoutError if locked."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-FRIC-1", "Friction lock test")
    rig.record_friction("TSK-FRIC-1", "agent-1", "done", ["slow check"])

    lock_file = rig.friction_archive_path.with_name(f"{rig.friction_archive_path.name}.lock")
    lock_file.write_text(json.dumps({"pid": 999999, "acquired_at": time.time()}), encoding="utf-8")

    with patch("stigmerig.db.trap_file_lock", lambda p: trap_file_lock(p, timeout=0.05, stale_after=60.0)):
        with pytest.raises(TimeoutError):
            rig.archive_friction()

    assert rig.friction_path.is_file()
    assert not rig.friction_archive_path.exists()
    lock_file.unlink(missing_ok=True)

    res = rig.archive_friction()
    assert res["archived_count"] == 1
    assert rig.friction_archive_path.is_file()


def test_transition_status_rejects_non_string_and_control_char_reason(tmp_path: Path) -> None:
    """transition_status must reject non-string, empty, and ANSI/control-character reasons."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-STAT-1", "Status validation")

    for bad_reason in (None, 123, "", "   ", "bad\x00reason", "ansi\x1b[31mred"):
        with pytest.raises(ValueError):
            rig.transition_status("TSK-STAT-1", "blocked", "agent-1", bad_reason)  # type: ignore[arg-type]

    ok, status = rig.transition_status("TSK-STAT-1", "blocked", "agent-1", "valid reason\nwith newline")
    assert ok is True
    assert status == "blocked"
