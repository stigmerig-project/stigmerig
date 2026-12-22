"""Hermetic unit tests for Cycle 34 Track B (TASK-131): read-only SQLite, audit_read_cache, bundle single-pass, nist_report, and doctor."""

from __future__ import annotations

import hashlib
import json
import os
import contextlib
import sqlite3
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, db_helpers, doctor, nist_report, ui_actions  # noqa: E402
from stigmerig.db import GENESIS_HASH, StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import compute_audit_merkle_root  # noqa: E402


def _make_rig(tmp_path: Path, name: str = "repo", *, entries: int = 2) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    for idx in range(1, entries + 1):
        rig.log_audit(f"TSK-{idx}", "create", "agent-1", "verified", payload=f"p-{idx}")
    return rig


def _make_enterprise_rig(tmp_path: Path, name: str = "ent_repo") -> StigmeRigDB:
    rig_dir = tmp_path / name / ".stigmerig"
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.create_task("TSK-1", "Enterprise audited task")
    assert rig.claim_task("TSK-1", agent="worker-1") is True
    ok, msg = rig.complete_task("TSK-1", agent="worker-1", verifier="verifier-1")
    assert ok, msg
    rig.record_task_usage(
        "TSK-1",
        "approve",
        {
            "model": "stub-model",
            "tokens_in": 100,
            "tokens_out": 50,
            "cost_usd": 0.002,
            "duration_ms": 120,
            "agent": "verifier-1",
        },
    )
    return rig


# ---------------------------------------------------------------------------
# 1. db_helpers.open_sqlite_readonly
# ---------------------------------------------------------------------------


def test_open_sqlite_readonly_rejects_writes_and_reads_queue_and_audit(tmp_path: Path) -> None:
    """open_sqlite_readonly opens queue.db and audit.db read-only and blocks writes with OperationalError."""
    rig = _make_rig(tmp_path, "ro_rw_check", entries=2)
    rig.create_task("TSK-RO-1", "Readonly check task")

    q_conn = db_helpers.open_sqlite_readonly(rig.queue_db_path, rig.rig_dir)
    try:
        assert q_conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            q_conn.execute("INSERT INTO tasks (id, title, status) VALUES ('X', 'X', 'todo')")
    finally:
        q_conn.close()

    a_conn = db_helpers.open_sqlite_readonly(rig.audit_db_path, rig.rig_dir)
    try:
        # 2 entries from _make_rig + 1 entry logged by create_task
        assert a_conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 3
        with pytest.raises(sqlite3.OperationalError):
            a_conn.execute("CREATE TABLE evil (x INT)")
    finally:
        a_conn.close()


def _create_sample_sqlite(db_path: Path, journal_mode: str, val: str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.execute(f"PRAGMA journal_mode={journal_mode};")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO items (val) VALUES (?)", (val,))
    conn.commit()
    return conn


def _spy_sqlite_uris(monkeypatch: pytest.MonkeyPatch) -> tuple[list[tuple[str, bool]], Any]:
    seen_uris: list[tuple[str, bool]] = []
    orig_connect = sqlite3.connect

    def _spy(dsn: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        seen_uris.append((str(dsn), bool(kwargs.get("uri"))))
        return orig_connect(dsn, *args, **kwargs)

    monkeypatch.setattr(db_helpers.sqlite3, "connect", _spy)
    return seen_uris, orig_connect


def test_open_sqlite_readonly_immutable_without_sidecars_and_ro_with_wal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Uses ?mode=ro&immutable=1 with zero sidecars when no -wal/-shm exists, and ?mode=ro when -wal exists."""
    rig_dir = tmp_path / "sidecar_repo" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    clean_db = rig_dir / "clean.db"
    _create_sample_sqlite(clean_db, "DELETE", "alpha").close()
    assert not clean_db.with_name(clean_db.name + "-wal").exists()
    assert not clean_db.with_name(clean_db.name + "-shm").exists()

    seen_uris, _orig = _spy_sqlite_uris(monkeypatch)
    conn_clean = db_helpers.open_sqlite_readonly(clean_db, rig_dir)
    try:
        assert conn_clean.execute("SELECT val FROM items").fetchone()[0] == "alpha"
    finally:
        conn_clean.close()
    assert seen_uris == [(seen_uris[0][0], True)] and seen_uris[0][0].endswith("?mode=ro&immutable=1")
    assert not clean_db.with_name(clean_db.name + "-wal").exists()
    assert not clean_db.with_name(clean_db.name + "-shm").exists()

    wal_db = rig_dir / "wal.db"
    wal_writer = _create_sample_sqlite(wal_db, "WAL", "beta")
    try:
        assert wal_db.with_name(wal_db.name + "-wal").exists()
        seen_uris.clear()
        conn_wal = db_helpers.open_sqlite_readonly(wal_db, rig_dir)
        try:
            assert conn_wal.execute("SELECT val FROM items").fetchone()[0] == "beta"
        finally:
            conn_wal.close()
        assert len(seen_uris) == 1 and seen_uris[0][1] is True
        assert seen_uris[0][0].endswith("?mode=ro") and "immutable=1" not in seen_uris[0][0]
    finally:
        wal_writer.close()


@pytest.mark.parametrize("target_kind", ["rig_dir", "db_path"])
def test_open_sqlite_readonly_raises_permission_error_on_reparse_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_kind: str
) -> None:
    """Raises PermissionError when _is_reparse_link flags rig_dir or db_path."""
    rig = _make_rig(tmp_path, f"link_{target_kind}", entries=1)
    flagged = rig.rig_dir if target_kind == "rig_dir" else rig.audit_db_path
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    with pytest.raises(PermissionError):
        db_helpers.open_sqlite_readonly(rig.audit_db_path, rig.rig_dir)


def test_open_sqlite_readonly_raises_file_not_found_when_missing(tmp_path: Path) -> None:
    """Raises FileNotFoundError when db_path does not exist."""
    rig_dir = tmp_path / "missing_repo" / ".stigmerig"
    rig_dir.mkdir(parents=True)

    with pytest.raises(FileNotFoundError):
        db_helpers.open_sqlite_readonly(rig_dir / "missing.db", rig_dir)


# ---------------------------------------------------------------------------
# 2. db_helpers.audit_read_cache & verify_audit_snapshot_readonly
# ---------------------------------------------------------------------------


def test_audit_read_cache_nested_contexts_share_cache_and_reset_on_outer_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nested audit_read_cache contexts share one cache dict and reset only when the outer context exits."""
    rig = _make_rig(tmp_path, "nested_cache", entries=2)
    read_calls = [0]
    orig_read = db_helpers.read_audit_snapshot_readonly

    def _spy_read(rig_dir: Path) -> tuple[Any, Any]:
        read_calls[0] += 1
        return orig_read(rig_dir)

    monkeypatch.setattr(db_helpers, "read_audit_snapshot_readonly", _spy_read)
    assert db_helpers._AUDIT_READ_CACHE.get() is None

    with db_helpers.audit_read_cache():
        outer_cache = db_helpers._AUDIT_READ_CACHE.get()
        assert isinstance(outer_cache, dict)
        snap1, ok1, _ = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
        assert ok1 is True and snap1 is not None

        with db_helpers.audit_read_cache():
            assert db_helpers._AUDIT_READ_CACHE.get() is outer_cache
            snap2, ok2, _ = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
            assert ok2 is True and snap2 is snap1

        assert db_helpers._AUDIT_READ_CACHE.get() is outer_cache
        snap3, ok3, _ = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
        assert ok3 is True and snap3 is snap1

    assert db_helpers._AUDIT_READ_CACHE.get() is None
    assert read_calls[0] == 1


@pytest.mark.parametrize("target_kind", ["rig_dir", "audit_db"])
def test_verify_audit_snapshot_readonly_symlink_blocked_tuple(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_kind: str
) -> None:
    """Returns exact symlink-blocked failure tuple when _is_reparse_link flags rig_dir or audit.db."""
    rig = _make_rig(tmp_path, f"snap_link_{target_kind}", entries=1)
    flagged = rig.rig_dir if target_kind == "rig_dir" else rig.audit_db_path
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    res = db_helpers.verify_audit_snapshot_readonly(rig.rig_dir)
    assert res == (None, False, "audit.db or rig dir is a symlink/junction")


def test_verify_audit_snapshot_readonly_missing_tuple(tmp_path: Path) -> None:
    """Returns exact missing tuple when audit.db does not exist."""
    rig_dir = tmp_path / "no_audit" / ".stigmerig"
    rig_dir.mkdir(parents=True)

    res = db_helpers.verify_audit_snapshot_readonly(rig_dir)
    assert res == (None, False, "audit.db does not exist")


def test_verify_audit_snapshot_readonly_calls_snapshot_once_per_cache_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multiple verify_audit_snapshot_readonly calls inside audit_read_cache invoke read_audit_snapshot_readonly once."""
    rig = _make_rig(tmp_path, "single_snap", entries=3)
    calls = [0]
    orig_read = db_helpers.read_audit_snapshot_readonly

    def _spy_read(rig_dir: Path) -> tuple[Any, Any]:
        calls[0] += 1
        return orig_read(rig_dir)

    monkeypatch.setattr(db_helpers, "read_audit_snapshot_readonly", _spy_read)

    with db_helpers.audit_read_cache():
        results = [db_helpers.verify_audit_snapshot_readonly(rig.rig_dir) for _ in range(4)]

    assert calls[0] == 1
    assert all(ok is True and snap is not None and len(snap["rows"]) == 3 for snap, ok, _ in results)


# ---------------------------------------------------------------------------
# 3. ui_actions.build_governance_bundle
# ---------------------------------------------------------------------------


def test_build_governance_bundle_single_ro_audit_open_and_merkle_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """build_governance_bundle opens audit.db exactly once strictly read-only and matches NIST merkle_root."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rig = _make_enterprise_rig(tmp_path, "bundle_ro")
    capsys.readouterr()

    audit_opens: list[tuple[str, bool]] = []
    orig_connect = sqlite3.connect

    def _spy_connect(dsn: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        dsn_str = str(dsn)
        if "audit.db" in dsn_str:
            audit_opens.append((dsn_str, bool(kwargs.get("uri"))))
        return orig_connect(dsn, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", _spy_connect)

    bundle = ui_actions.build_governance_bundle(rig.rig_dir)

    assert len(audit_opens) == 1
    assert audit_opens[0][1] is True
    assert "?mode=ro" in audit_opens[0][0]
    assert bundle["ok"] is True
    assert bundle["audit"]["ok"] is True
    assert bundle["audit"]["merkle_root"] == bundle["nist"]["audit_merkle_root"]
    assert bundle["audit"]["merkle_root"] != GENESIS_HASH


# ---------------------------------------------------------------------------
# 4. nist_report
# ---------------------------------------------------------------------------


def test_nist_report_does_not_import_stigmerig_db_in_fresh_subprocess(tmp_path: Path) -> None:
    """build_nist_compliance_report and build_audit_witness never import stigmerig.db."""
    rig = _make_enterprise_rig(tmp_path, "nist_iso")

    script = "\n".join(
        [
            "import json, sys",
            "from pathlib import Path",
            "from stigmerig.nist_report import build_audit_witness, build_nist_compliance_report",
            "rig_dir = Path(sys.argv[1])",
            "report = build_nist_compliance_report(rig_dir)",
            "witness = build_audit_witness(rig_dir)",
            "print(json.dumps({",
            "    'db_imported': 'stigmerig.db' in sys.modules,",
            "    'report_root': report['audit_merkle_root'],",
            "    'witness_ok': witness['audit_chain']['ok'],",
            "    'witness_entries': witness['audit_chain']['entries'],",
            "    'witness_root': witness['audit_chain']['merkle_root'],",
            "}))",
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
    assert out["db_imported"] is False
    assert out["witness_ok"] is True
    assert out["witness_entries"] >= 1
    assert out["report_root"] == out["witness_root"]


def _install_nist_link_spies(
    monkeypatch: pytest.MonkeyPatch,
    rig_dir: Path,
    flagged_target: str,
) -> tuple[list[Path], list[str]]:
    flagged_path = rig_dir if flagged_target == "rig_dir" else (rig_dir / flagged_target)
    monkeypatch.setattr(nist_report, "_is_reparse_link", lambda p: Path(p) == flagged_path)
    resolve_calls: list[Path] = []
    orig_resolve = Path.resolve

    def _spy_resolve(self: Path, *args: Any, **kwargs: Any) -> Path:
        if self == rig_dir:
            resolve_calls.append(self)
        return orig_resolve(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", _spy_resolve)
    db_opens: list[str] = []
    orig_connect = sqlite3.connect

    def _spy_connect(dsn: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        dsn_str = str(dsn)
        if flagged_target == "rig_dir" or f"/{flagged_target}?" in dsn_str or dsn_str.endswith(flagged_target):
            db_opens.append(dsn_str)
        return orig_connect(dsn, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", _spy_connect)
    return resolve_calls, db_opens


@pytest.mark.parametrize("flagged_target", ["rig_dir", "queue.db", "audit.db"])
def test_nist_report_fails_closed_on_reparse_links_without_following(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flagged_target: str
) -> None:
    """nist_report helpers, reports, and witness verification fail closed when _is_reparse_link flags rig/queue/audit."""
    rig = _make_enterprise_rig(tmp_path, f"nist_link_{flagged_target.replace('.', '_')}")
    valid_witness = nist_report.build_audit_witness(rig.rig_dir)
    assert valid_witness["audit_chain"]["ok"] is True
    resolve_calls, db_opens = _install_nist_link_spies(monkeypatch, rig.rig_dir, flagged_target)

    if flagged_target in ("rig_dir", "queue.db"):
        assert nist_report._collect_queue_signals(rig.rig_dir) == {"exists": False, "usage_records": 0, "done_tasks": 0}
    if flagged_target in ("rig_dir", "audit.db"):
        assert nist_report._collect_audit_head(rig.rig_dir) == {
            "exists": False, "ok": False, "entries": 0, "head_id": 0, "head_hash": GENESIS_HASH, "merkle_root": GENESIS_HASH,
        }
        witness = nist_report.build_audit_witness(rig.rig_dir)
        assert witness["audit_chain"]["ok"] is False and witness["audit_chain"]["entries"] == 0
        assert witness["audit_chain"]["merkle_root"] == GENESIS_HASH
        assert nist_report.verify_audit_witness(rig.rig_dir, valid_witness)["ok"] is False

    report = nist_report.build_nist_compliance_report(rig.rig_dir)
    by_id = {c["control_id"]: c["status"] for c in report["controls"]}
    if flagged_target == "rig_dir":
        assert resolve_calls == [] and all(status == "unconfigured" for status in by_id.values())
        assert report["audit_merkle_root"] == GENESIS_HASH
    elif flagged_target == "queue.db":
        assert by_id["SP 800-218A PS.3.2 / AI 600-1 MAP-2.2"] == "unconfigured"
        assert by_id["CAISI Tenets 5, 6"] == "unconfigured" and db_opens == []
    else:
        assert by_id["CAISI Tenet 10 / SP 800-53 AU-9"] == "unconfigured"
        assert by_id["CAISI Tenet 10 / SP 800-53 AU-10"] == "unconfigured"
        assert report["audit_merkle_root"] == GENESIS_HASH and db_opens == []


def _seed_tier_a_audit_db(rig_a_dir: Path) -> tuple[str, str]:
    rig_a_dir.mkdir(parents=True)
    h1 = hashlib.sha256(b"tier-a-entry-1").hexdigest()
    h2 = hashlib.sha256(b"tier-a-entry-2").hexdigest()
    with contextlib.closing(sqlite3.connect(str(rig_a_dir / "audit.db"))) as conn:
        with conn:
            conn.execute(
                "CREATE TABLE audit_log ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, actor TEXT, "
                "task_id TEXT, action TEXT, previous_hash TEXT, hash TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, task_id, action, previous_hash, hash) "
                "VALUES ('2026-01-01T00:00:00Z', 'agent-1', 'T-1', 'create', ?, ?)",
                (GENESIS_HASH, h1),
            )
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, task_id, action, previous_hash, hash) "
                "VALUES ('2026-01-01T00:01:00Z', 'agent-1', 'T-1', 'done', ?, ?)",
                (h1, h2),
            )
            conn.commit()
    return h1, h2


def test_nist_collect_audit_head_supports_tier_b_and_tier_a_in_single_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_collect_audit_head verifies both Tier B and Tier A audit schemas in one read-only pass."""
    rig_b = _make_rig(tmp_path, "tier_b_head", entries=2)
    with contextlib.closing(sqlite3.connect(str(rig_b.audit_db_path))) as conn:
        with conn:
            rows_b = conn.execute("SELECT id, entry_hash FROM audit_log ORDER BY id ASC").fetchall()
    hashes_b = [r[1] for r in rows_b]

    opens: list[str] = []
    orig_connect = sqlite3.connect
    monkeypatch.setattr(
        sqlite3, "connect",
        lambda dsn, *a, **kw: (opens.append(str(dsn)) if "audit.db" in str(dsn) else None, orig_connect(dsn, *a, **kw))[1],
    )

    head_b = nist_report._collect_audit_head(rig_b.rig_dir)
    assert len(opens) == 1
    assert head_b == {
        "exists": True, "ok": True, "entries": 2,
        "head_id": int(rows_b[-1][0]), "head_hash": str(rows_b[-1][1]),
        "merkle_root": compute_audit_merkle_root(hashes_b),
    }

    rig_a_dir = tmp_path / "tier_a_head" / ".stigmerig"
    h1, h2 = _seed_tier_a_audit_db(rig_a_dir)
    opens.clear()
    head_a = nist_report._collect_audit_head(rig_a_dir)
    assert len(opens) == 1
    assert head_a == {
        "exists": True, "ok": True, "entries": 2, "head_id": 2, "head_hash": h2,
        "merkle_root": compute_audit_merkle_root([h1, h2]),
    }


# ---------------------------------------------------------------------------
# 5. doctor._check_state_and_audit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("target_kind", ["audit_db", "rig_dir"])
def test_doctor_check_state_and_audit_emits_audit_symlink_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_kind: str
) -> None:
    """_check_state_and_audit emits audit_symlink_blocked FAIL with audit_db=False when flagged."""
    rig = _make_rig(tmp_path, f"doc_link_{target_kind}", entries=1)
    flagged = rig.audit_db_path if target_kind == "audit_db" else rig.rig_dir
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    q_probe = {
        "exists": True,
        "wal_mode": True,
        "symlink_blocked": target_kind == "rig_dir",
    }
    res = doctor._check_state_and_audit(rig.rig_dir, q_probe)

    assert res["status"] == "FAIL"
    assert res["audit_db"] is False
    assert any(i["code"] == "audit_symlink_blocked" and i["level"] == "FAIL" for i in res["issues"])


def test_doctor_check_state_and_audit_uses_ro_snapshot_and_preserves_monkeypatch_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unpatched doctor uses verify_audit_snapshot_readonly; monkeypatched verify_audit_chain uses fallback."""
    rig = _make_rig(tmp_path, "doc_fallback", entries=2)
    q_probe = {"exists": True, "wal_mode": True, "symlink_blocked": False}

    ro_calls = [0]
    orig_verify_ro = db_helpers.verify_audit_snapshot_readonly

    def _spy_verify_ro(rig_dir: Path, *, use_cache: bool = True) -> tuple[Any, bool, str]:
        ro_calls[0] += 1
        return orig_verify_ro(rig_dir, use_cache=use_cache)

    monkeypatch.setattr(db_helpers, "verify_audit_snapshot_readonly", _spy_verify_ro)

    res_unpatched = doctor._check_state_and_audit(rig.rig_dir, q_probe)
    assert ro_calls[0] == 1
    assert res_unpatched["status"] == "PASS"
    assert res_unpatched["audit_ok"] is True
    assert res_unpatched["audit_entries"] == 2

    # Monkeypatching StigmeRigDB.verify_audit_chain activates fallback instead of verify_audit_snapshot_readonly.
    ro_calls[0] = 0
    hook_calls = [0]

    def _fake_verify(self: StigmeRigDB) -> tuple[bool, str]:
        hook_calls[0] += 1
        return False, "monkeypatched-chain-fail"

    monkeypatch.setattr(StigmeRigDB, "verify_audit_chain", _fake_verify)
    res_patched = doctor._check_state_and_audit(rig.rig_dir, q_probe)
    assert ro_calls[0] == 0
    assert hook_calls[0] == 1
    assert res_patched["status"] == "FAIL"
    assert res_patched["audit_ok"] is False
    assert any(
        i["code"] == "audit_chain_broken" and i["msg"] == "monkeypatched-chain-fail"
        for i in res_patched["issues"]
    )


# ---------------------------------------------------------------------------
# 6. Monkeypatch preservation inside audit_read_cache
# ---------------------------------------------------------------------------


def test_monkeypatch_preservation_verify_audit_chain_and_get_audit_conn_inside_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patching verify_audit_chain or get_audit_conn triggers is_audit_chain_monkeypatched and bypasses cache."""
    rig = _make_rig(tmp_path, "mp_preserve", entries=2)
    assert db_helpers.is_audit_chain_monkeypatched() is False

    ro_calls = [0]
    orig_verify_ro = db_helpers.verify_audit_snapshot_readonly

    def _spy_verify_ro(rig_dir: Path, *, use_cache: bool = True) -> tuple[Any, bool, str]:
        ro_calls[0] += 1
        return orig_verify_ro(rig_dir, use_cache=use_cache)

    monkeypatch.setattr(db_helpers, "verify_audit_snapshot_readonly", _spy_verify_ro)

    # Case A: patch StigmeRigDB.verify_audit_chain
    verify_hits = [0]

    def _patched_verify(self: StigmeRigDB) -> tuple[bool, str]:
        verify_hits[0] += 1
        return True, "patched-verify-ok"

    with monkeypatch.context() as mp:
        mp.setattr(StigmeRigDB, "verify_audit_chain", _patched_verify)
        assert db_helpers.is_audit_chain_monkeypatched() is True
        with db_helpers.audit_read_cache():
            detail = rig.verify_audit_chain_detailed()
            summary = rig.summarize_audit_log()
        assert verify_hits[0] == 2
        assert ro_calls[0] == 0
        assert detail["ok"] is True and detail["message"] == "patched-verify-ok"
        assert summary["ok"] is True and summary["message"] == "patched-verify-ok"

    assert db_helpers.is_audit_chain_monkeypatched() is False

    # Case B: patch StigmeRigDB.get_audit_conn
    conn_hits = [0]
    orig_get_audit_conn = StigmeRigDB.get_audit_conn

    @contextmanager
    def _patched_get_audit_conn(self: StigmeRigDB) -> Iterator[sqlite3.Connection]:
        conn_hits[0] += 1
        with orig_get_audit_conn(self) as conn:
            yield conn

    with monkeypatch.context() as mp:
        mp.setattr(StigmeRigDB, "get_audit_conn", _patched_get_audit_conn)
        assert db_helpers.is_audit_chain_monkeypatched() is True
        with db_helpers.audit_read_cache():
            detail = rig.verify_audit_chain_detailed()
            summary = rig.summarize_audit_log()
        assert conn_hits[0] == 2
        assert ro_calls[0] == 0
        assert detail["ok"] is True and detail["entries"] == 2
        assert summary["ok"] is True and summary["entries"] == 2

    assert db_helpers.is_audit_chain_monkeypatched() is False
