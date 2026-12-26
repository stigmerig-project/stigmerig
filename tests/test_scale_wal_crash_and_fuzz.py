"""Scale, multi-process WAL contention, crash recovery, and deterministic fuzz tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import GENESIS_HASH, verify_audit_snapshot_readonly
from stigmerig.doctor import detect_torn_coupled_tx, run_rig_doctor, run_rig_doctor_fix
from stigmerig.mcp_guard import GuardConfig, load_guard_config
from stigmerig.mcp_server import _read_bounded_line, handle_jsonrpc_message, run_stdio_server
from stigmerig.nist_report import _validate_witness_structure
from stigmerig.policy import _validate_raw_policy_dict
from stigmerig.telemetry import TelemetryExporter

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
_WORKER_SCRIPT = (
    "import sys; sys.path.insert(0, sys.argv[1]); "
    "from stigmerig.db import StigmeRigDB; "
    "rig_dir, wid, n = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]); "
    "db = StigmeRigDB(rig_dir=rig_dir); "
    "agent = f'mp-worker-{wid}'; "
    "[db.claim_task(f'TSK-MP-{(i + wid * 3) % n:02d}', agent=agent, ttl_seconds=300) for i in range(n)]; "
    "[db.log_audit(f'TSK-MP-{i:02d}', 'mp_step', agent, 'verified', f'w{wid}-{i}') for i in range(5)]"
)


def _run_mp_worker(rig_dir: Path, worker_id: int, task_count: int) -> subprocess.CompletedProcess[str]:
    """Execute one concurrent Python worker process claiming tasks and logging audit entries."""
    env = {**os.environ, "PYTHONPATH": _SRC_DIR}
    return subprocess.run(
        [sys.executable, "-c", _WORKER_SCRIPT, _SRC_DIR, str(rig_dir), str(worker_id), str(task_count)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


def _quick_check_ok(db_path: Path) -> str:
    """Return PRAGMA quick_check result for a SQLite database file."""
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        row = conn.execute("PRAGMA quick_check;").fetchone()
        return str(row[0]) if row else ""
    finally:
        conn.close()


def test_multiprocess_wal_contention() -> None:
    """Run 4 concurrent worker processes executing real claim_task and log_audit calls."""
    with tempfile.TemporaryDirectory() as tmp:
        rig_dir = Path(tmp) / ".stigmerig"
        db = StigmeRigDB(rig_dir=rig_dir)
        db.init_rig(scaffold_icm=False)
        task_count = 16
        for idx in range(task_count):
            db.create_task(f"TSK-MP-{idx:02d}", f"WAL contention task {idx:02d}")
        with ThreadPoolExecutor(max_workers=4) as pool:
            procs = list(pool.map(lambda wid: _run_mp_worker(rig_dir, wid, task_count), range(4)))
        for proc in procs:
            assert proc.returncode == 0, f"Worker failed: {proc.stderr}"
        assert _quick_check_ok(rig_dir / "queue.db") == "ok"
        assert _quick_check_ok(rig_dir / "audit.db") == "ok"
        ok, msg = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain()
        assert ok is True, msg
        assert "52 audit entries" in msg


def _snapshot_file_hashes(directory: Path) -> dict[str, str]:
    """Compute SHA-256 digests of persistent SQLite DB and WAL files (excluding ephemeral -shm)."""
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.iterdir())
        if p.is_file() and not p.name.endswith("-shm")
    }


def _build_rig_with_active_wal(base: Path) -> tuple[Path, Path]:
    """Create rig with 6 checkpointed rows and 4 active WAL rows, returning two copies."""
    orig = base / "orig" / ".stigmerig"
    db = StigmeRigDB(rig_dir=orig)
    db.init_rig(scaffold_icm=False)
    for idx in range(6):
        db.log_audit(f"TSK-W-{idx:02d}", "checkpointed", "agent-a", "verified", f"p-{idx}")
    hold = sqlite3.connect(str(orig / "audit.db"))
    try:
        hold.execute("PRAGMA journal_mode = WAL;")
        hold.execute("SELECT COUNT(*) FROM audit_log").fetchone()
        for idx in range(6, 10):
            db.log_audit(f"TSK-W-{idx:02d}", "wal_pending", "agent-b", "verified", f"p-{idx}")
        wal_copy = base / "copy_wal" / ".stigmerig"
        tail_copy = base / "copy_tail" / ".stigmerig"
        shutil.copytree(orig, wal_copy)
        shutil.copytree(orig, tail_copy)
    finally:
        hold.close()
    return wal_copy, tail_copy


def test_mid_wal_truncation_and_db_tail_corruption_recovery() -> None:
    """Verify mid-WAL frame truncation does not crash and DB tail corruption fails closed."""
    with tempfile.TemporaryDirectory() as tmp:
        wal_copy, tail_copy = _build_rig_with_active_wal(Path(tmp))
        wal_file = wal_copy / "audit.db-wal"
        assert wal_file.is_file() and wal_file.stat().st_size > 256
        wal_file.write_bytes(wal_file.read_bytes()[:-128])
        wal_pre = _snapshot_file_hashes(wal_copy)
        snap_w, ok_w, msg_w = verify_audit_snapshot_readonly(wal_copy, use_cache=False)
        assert isinstance(ok_w, bool) and isinstance(msg_w, str)
        assert snap_w is None or len(snap_w["rows"]) <= 10
        assert _snapshot_file_hashes(wal_copy) == wal_pre

        for sidecar in ("audit.db-wal", "audit.db-shm"):
            (tail_copy / sidecar).unlink(missing_ok=True)
        adb = tail_copy / "audit.db"
        raw = adb.read_bytes()
        adb.write_bytes(raw[: len(raw) // 2])
        tail_pre = _snapshot_file_hashes(tail_copy)
        snap_t, ok_t, msg_t = verify_audit_snapshot_readonly(tail_copy, use_cache=False)
        doc_t = run_rig_doctor(tail_copy, check_skills=False)
        assert snap_t is None and ok_t is False and msg_t
        assert doc_t["status"] != "healthy"
        assert doc_t["state_and_audit"]["status"] == "FAIL"
        assert _snapshot_file_hashes(tail_copy) == tail_pre


def _build_mcp_fuzz_payload(rng: random.Random, idx: int) -> bytes:
    """Generate one deterministic mutated MCP stdio frame payload."""
    mode = idx % 6
    if mode == 0:
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 96))) + b"\n"
    if mode == 1:
        return b"\xff\xfe\xfd" + bytes(rng.getrandbits(8) for _ in range(12)) + b"\n"
    if mode == 2:
        cl = rng.choice([-1, -999999, 0, 10**18, "NaN", "bad"])
        return f"Content-Length: {cl}\r\n\r\n{{}}".encode("utf-8")
    if mode == 3:
        cst = rng.choice(["NaN", "Infinity", "-Infinity"])
        return f'{{"jsonrpc":"2.0","id":1,"method":"ping","x":{cst}}}\n'.encode("utf-8")
    if mode == 4:
        rid = rng.choice([[1, 2], {"k": 1}, True, False, None, 1.25, "str-id", 7])
        return (json.dumps({"jsonrpc": "2.0", "id": rid, "method": "ping"}) + "\n").encode("utf-8")
    return (b"A" * 1500) + b"\n"


def _fuzz_mcp_framing(rng: random.Random, cfg: GuardConfig, count: int) -> None:
    """Fuzz _read_bounded_line, handle_jsonrpc_message, and run_stdio_server."""
    for idx in range(count):
        raw_b = _build_mcp_fuzz_payload(rng, idx)
        try:
            line, over = _read_bounded_line(io.BytesIO(raw_b), max_bytes=1024)
            assert isinstance(line, str) and isinstance(over, bool)
            if line:
                resp = handle_jsonrpc_message(line, cfg, session_id="fuzz-sess")
                assert resp is None or (isinstance(resp, dict) and resp.get("jsonrpc") == "2.0")
        except UnicodeDecodeError:
            pass
    stdio_in = io.BytesIO(b"".join(_build_mcp_fuzz_payload(rng, i) for i in range(40)))
    stdio_out = io.StringIO()
    assert run_stdio_server(cfg, stdin=stdio_in, stdout=stdio_out, stderr=io.StringIO()) == 0
    for out_ln in stdio_out.getvalue().splitlines():
        parsed = json.loads(out_ln)
        assert parsed.get("jsonrpc") == "2.0"


def _fuzz_policy_validation(rng: random.Random, rig_dir: Path, count: int) -> None:
    """Fuzz _validate_raw_policy_dict with type-confused and edge-case policy mappings."""
    vals: list[Any] = [None, True, False, 0, -1, 10**9, 1.5, float("nan"), float("inf"), "", "bad", [], ["a", 1], {"x": 1}]
    keys = [
        "version", "schema_version", "allowed_teams", "budgets", "mcp",
        "require_distinct_model_family", "repo_id", "enforce_code_health",
        "escalation_policy", "default_expires_days", "team_members", "unknown_xyz",
        "scan", "traps", "freshness", "plan_review", "secrets", "control_bands", "archetype_models",
    ]
    for _ in range(count):
        raw: dict[str, Any] = {k: rng.choice(vals) for k in rng.sample(keys, k=rng.randint(0, 8))}
        if rng.random() < 0.5:
            raw["budgets"] = {rng.choice(["max_tokens", "max_usd", "warn_ratio", "extra"]): rng.choice(vals)}
        if rng.random() < 0.5:
            raw["mcp"] = {rng.choice(["allowed_tools", "denied_tools", "roles", "audit_rbac"]): rng.choice(vals)}
        try:
            issues = _validate_raw_policy_dict(raw, rig_dir)
            assert isinstance(issues, list)
            assert all(isinstance(item, dict) for item in issues)
        except ValueError:
            pass


def _fuzz_witness_structure(rng: random.Random, count: int) -> None:
    """Fuzz _validate_witness_structure across malformed receipt and chain shapes."""
    for _ in range(count):
        if rng.random() < 0.2:
            witness: Any = rng.choice([None, [], "bad", 42, {}])
        else:
            witness = {
                "receipt_type": rng.choice(["stigmerig.audit.witness.v1", "wrong", None, 123]),
                "audit_chain": rng.choice([
                    None, [], "bad",
                    {
                        "entries": rng.choice([0, -1, True, False, "5", None, 10]),
                        "head_hash": rng.choice(["a" * 64, "g" * 64, "short", None, 123]),
                        "merkle_root": rng.choice(["0" * 64, "z" * 64, "short", None, True]),
                        "ok": rng.choice([True, False, None]),
                    },
                ]),
            }
        ok, msg, chain = _validate_witness_structure(witness)
        assert isinstance(ok, bool) and isinstance(msg, str) and isinstance(chain, dict)


def test_deterministic_1000_case_fuzz_runner() -> None:
    """Run 1,000 deterministic seeded mutations across MCP framing, policy, and witness validation."""
    rng = random.Random(20261219)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        rig_dir = root / ".stigmerig"
        rig_dir.mkdir()
        cfg = load_guard_config(root)
        _fuzz_mcp_framing(rng, cfg, 340)
        _fuzz_policy_validation(rng, rig_dir, 330)
        _fuzz_witness_structure(rng, 330)


def _bulk_seed_large_rig(db: StigmeRigDB, count: int) -> float:
    """Bulk-insert count tasks and count valid chained audit rows directly via SQLite."""
    t0 = time.perf_counter()
    ts = "2026-12-19T12:00:00Z"
    tasks = [
        (f"TSK-{i:05d}", f"Scale task {i}", "done" if i % 2 == 0 else "todo", 100, ts, ts, "EPIC-000" if i > 0 else None, "diff_synthesizer")
        for i in range(count)
    ]
    events = [(f"TSK-{i:05d}", "created", "planner", "{}", ts) for i in range(count)]
    with db.get_queue_conn() as qconn:
        qconn.executemany(
            "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, parent_id, archetype) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            tasks,
        )
        qconn.executemany(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            events,
        )
        qconn.commit()
    ph = hashlib.sha256(b"scale-payload").hexdigest()
    prev = GENESIS_HASH
    audits = []
    for i in range(count):
        tid = f"TSK-{i:05d}"
        eh = hashlib.sha256(f"{ts}:{tid}:scale_act:worker-1:verified:{ph}:{prev}".encode("utf-8")).hexdigest()
        audits.append((ts, tid, "scale_act", "worker-1", "verified", ph, prev, eh))
        prev = eh
    with db.get_audit_conn() as aconn:
        aconn.executemany(
            "INSERT INTO audit_log (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            audits,
        )
        aconn.commit()
    return (time.perf_counter() - t0) * 1000.0


def test_large_rig_scale_benchmark() -> None:
    """Benchmark doctor, readonly audit verify, and telemetry topology on a 5,000-row rig."""
    with tempfile.TemporaryDirectory() as tmp:
        rig_dir = Path(tmp) / ".stigmerig"
        db = StigmeRigDB(rig_dir=rig_dir)
        db.init_rig(scaffold_icm=True)
        setup_ms = _bulk_seed_large_rig(db, 5000)
        assert setup_ms < 2000.0, f"Bulk seed too slow: {setup_ms:.1f}ms"

        t1 = time.perf_counter()
        doc = run_rig_doctor(rig_dir, check_skills=False)
        doctor_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        snap, ok, msg = verify_audit_snapshot_readonly(rig_dir, use_cache=False)
        verify_ms = (time.perf_counter() - t2) * 1000.0

        t3 = time.perf_counter()
        metrics = TelemetryExporter(db).compute_topology_and_dmv_metrics()
        telemetry_ms = (time.perf_counter() - t3) * 1000.0

        print(
            f"[BENCHMARK 5000-rows] setup={setup_ms:.2f}ms "
            f"doctor={doctor_ms:.2f}ms verify_audit={verify_ms:.2f}ms telemetry={telemetry_ms:.2f}ms"
        )
        assert doc["status"] in ("healthy", "warn"), doc
        assert doc["state_and_audit"]["status"] == "PASS", doc
        assert doc["state_and_audit"]["audit_ok"] is True
        assert doc["state_and_audit"]["audit_entries"] == 5000
        assert ok is True and snap is not None and len(snap["rows"]) == 5000, msg
        assert metrics["total_records"] == 5000 and metrics["total_tasks"] == 5000


_WORM_TRIGGERS: frozenset[str] = frozenset({
    "prevent_audit_delete",
    "prevent_audit_update",
    "verify_hash_chain",
    "enforce_contiguous_audit_id",
})
_CHAOS_AGENTS: tuple[str, ...] = ("agent-alpha", "agent-beta", "agent-gamma")
_CHAOS_VERIFIERS: tuple[str, ...] = ("verifier-one", "verifier-two")
_CHAOS_METRICS: dict[str, float | int] = {}
_CHAOS_KILL_CHILD = (
    "import sys, time\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from stigmerig.db import StigmeRigDB\n"
    "rig, seq, mode = sys.argv[2], int(sys.argv[3]), sys.argv[4]\n"
    "tid = f'TSK-K-{seq:04d}'\n"
    "spec = {'task_id': tid, 'title': f'Kill {seq}', 'parent_id': None, 'tags': None, "
    "'author': 'chaos-child', 'archetype': 'diff_synthesizer', 'priority': 100, "
    "'team': 'default', 'context_path': f'.stigmerig/tasks/{tid}.md'}\n"
    "class _ProbeDB(StigmeRigDB):\n"
    "    def _commit_and_invalidate_audit(self, conn):\n"
    "        r = conn.execute('SELECT id FROM audit_db.audit_log ORDER BY id DESC LIMIT 1').fetchone()\n"
    "        aid = int(r[0]) if r else 0\n"
    "        print(f'IN_TX {seq}', flush=True)\n"
    "        if mode == 'in_tx':\n"
    "            time.sleep(0.5)\n"
    "        conn.execute('COMMIT;')\n"
    "        print(f'ACK {aid}', flush=True)\n"
    "        if mode == 'ack':\n"
    "            time.sleep(0.5)\n"
    "db = _ProbeDB(rig_dir=rig)\n"
    "db._run_coupled_queue_audit_tx(lambda c, ts: db._insert_created_task_row(c, spec, ts))\n"
)


def _chaos_seed() -> int:
    """Return deterministic chaos seed from STIGMERIG_CHAOS_SEED or default."""
    return int(os.environ.get("STIGMERIG_CHAOS_SEED", "20260230"))


def _compute_merkle_independent(hashes: list[str]) -> str:
    """Recompute pairwise SHA-256 binary Merkle root independently of production helpers."""
    if not hashes:
        return GENESIS_HASH
    level = [h.lower() for h in hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(f"{level[i]}:{level[i + 1]}".encode("utf-8")).hexdigest()
            for i in range(0, len(level), 2)
        ]
    return level[0]


def _verify_audit_rows_independent(rig_dir: Path, acked_ids: set[int] | None = None) -> tuple[int, str]:
    """Check contiguous 1..N IDs, SHA-256 hash chain, acked IDs, and Merkle root independently."""
    conn = sqlite3.connect(str(rig_dir / "audit.db"), timeout=10.0)
    try:
        rows = conn.execute(
            "SELECT id, timestamp, task_id, action, agent, verification_status, "
            "payload_hash, previous_hash, entry_hash FROM audit_log ORDER BY id ASC"
        ).fetchall()
    finally:
        conn.close()
    prev = GENESIS_HASH
    seen_ids: set[int] = set()
    hashes: list[str] = []
    for idx, row in enumerate(rows, 1):
        rid, ts, tid, act, agent, vs, ph, prev_col, eh = row
        assert rid == idx, f"Non-contiguous audit id={rid} expected={idx}"
        assert prev_col == prev, f"Broken previous_hash at id={rid}"
        expected = hashlib.sha256(f"{ts}:{tid}:{act}:{agent}:{vs}:{ph}:{prev}".encode("utf-8")).hexdigest()
        assert eh == expected, f"Entry hash mismatch at id={rid}"
        seen_ids.add(int(rid))
        hashes.append(str(eh))
        prev = str(eh)
    if acked_ids:
        missing = acked_ids - seen_ids
        assert not missing, f"ACKed audit IDs missing after crash recovery: {sorted(missing)}"
    indep_root = _compute_merkle_independent(hashes)
    detail = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain_detailed()
    assert detail["ok"] is True, detail
    assert detail["entries"] == len(rows)
    assert detail["merkle_root"] == indep_root
    return len(rows), indep_root


def _assert_worm_triggers_active(audit_db: Path) -> None:
    """Confirm all 4 WORM triggers exist and actively abort forbidden mutations."""
    conn = sqlite3.connect(str(audit_db), timeout=5.0)
    try:
        found = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        assert _WORM_TRIGGERS.issubset(found), f"Missing WORM triggers: {_WORM_TRIGGERS - found}"
        cnt, latest = conn.execute("SELECT COUNT(*), (SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1) FROM audit_log").fetchone()
        assert cnt >= 1 and latest
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE id = 1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1")
        bad_row = ("2026-12-26T00:00:00Z", "TSK-BAD", "bad", "ag", "fail", "0" * 64, "1" * 64, "2" * 64)
        with pytest.raises(sqlite3.IntegrityError, match="Hash chain broken"):
            conn.execute(
                "INSERT INTO audit_log (timestamp, task_id, action, agent, verification_status, "
                "payload_hash, previous_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                bad_row,
            )
        gap_row = (cnt + 5, "2026-12-26T00:00:00Z", "TSK-GAP", "gap", "ag", "fail", "0" * 64, latest, "3" * 64)
        with pytest.raises(sqlite3.IntegrityError, match="Audit ID break"):
            conn.execute(
                "INSERT INTO audit_log (id, timestamp, task_id, action, agent, verification_status, "
                "payload_hash, previous_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                gap_row,
            )
    finally:
        conn.close()


def _expire_task_lease(rig_dir: Path, task_id: str) -> bool:
    """Backdate lease_until for one working task to exercise lease expiration transitions."""
    conn = sqlite3.connect(str(rig_dir / "queue.db"), timeout=5.0)
    try:
        cur = conn.execute(
            "UPDATE tasks SET lease_until = '2020-01-01T00:00:00Z' WHERE id = ? AND status = 'working'",
            (task_id,),
        )
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()


def _checkpoint_wal_pair(rig_dir: Path) -> None:
    """Run TRUNCATE WAL checkpoint on queue.db and audit.db."""
    for name in ("queue.db", "audit.db"):
        conn = sqlite3.connect(str(rig_dir / name), timeout=5.0)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            conn.close()


def _step_review_or_approve(db: StigmeRigDB, rng: random.Random, tid: str, op: str) -> bool:
    """Execute one submit_for_review or approve_review step (valid or invalid)."""
    task = db.get_task(tid)
    if task is None:
        return False
    owner = str(task.get("claimed_by") or _CHAOS_AGENTS[0])
    if op == "submit":
        agent = owner if rng.random() < 0.75 else rng.choice(_CHAOS_AGENTS)
        ok, _ = db.submit_for_review(tid, agent, "chaos review submission")
        return ok
    bad_self = rng.random() < 0.25
    verifier = owner if bad_self else rng.choice(_CHAOS_VERIFIERS)
    try:
        ok, _ = db.approve_review(tid, verifier)
        return ok
    except PermissionError:
        return False


def _step_fail_or_status(db: StigmeRigDB, rng: random.Random, tid: str, op: str) -> bool:
    """Execute one fail_task or transition_status step, tolerating expected rejections."""
    task = db.get_task(tid)
    if task is None:
        return False
    actor = str(task.get("claimed_by") or rng.choice(_CHAOS_AGENTS)) if rng.random() < 0.7 else rng.choice(_CHAOS_AGENTS)
    try:
        if op == "fail":
            return db.fail_task(tid, actor, "chaos blocker")
        new_status = rng.choice(("todo", "blocked", "cancelled", "archived"))
        ok, _ = db.transition_status(tid, new_status, actor, "chaos status change")
        return ok
    except (PermissionError, ValueError):
        return False


def _run_chaos_transition_step(
    db: StigmeRigDB,
    rng: random.Random,
    task_ids: list[str],
    next_seq: list[int],
) -> None:
    """Execute one randomized valid or invalid StigmeRigDB lifecycle transition."""
    roll = rng.random()
    if roll < 0.04 and len(task_ids) < 250:
        next_seq[0] += 1
        tid = f"TSK-C-{next_seq[0]:04d}"
        db.create_task(tid, f"Chaos task {next_seq[0]}", author=rng.choice(_CHAOS_AGENTS))
        task_ids.append(tid)
        return
    tid = rng.choice(task_ids)
    if roll < 0.08:
        with pytest.raises(sqlite3.IntegrityError):
            db.create_task(tid, "Duplicate chaos task")
    elif roll < 0.14:
        _expire_task_lease(db.rig_dir, tid)
    elif roll < 0.42:
        db.claim_task(tid, rng.choice(_CHAOS_AGENTS), ttl_seconds=600)
    elif roll < 0.64:
        _step_review_or_approve(db, rng, tid, "submit")
    elif roll < 0.80:
        _step_review_or_approve(db, rng, tid, "approve")
    else:
        _step_fail_or_status(db, rng, tid, "fail" if roll < 0.90 else "status")


@pytest.mark.chaos
@pytest.mark.timeout(300)
def test_chaos_10k_property_transitions() -> None:
    """Drive 10,000+ randomized valid/invalid coupled WAL transitions with live WORM triggers."""
    seed = _chaos_seed()
    rng = random.Random(seed)
    t0 = time.perf_counter()
    total_transitions = 10050
    with tempfile.TemporaryDirectory() as tmp:
        rig_dir = Path(tmp) / ".stigmerig"
        db = StigmeRigDB(rig_dir=rig_dir)
        db.init_rig(scaffold_icm=False)
        db.enable_persistent_mode()
        db.sync_board = lambda: db.board_path  # type: ignore[method-assign]
        db._write_task_scaffold = lambda *_a, **_kw: None  # type: ignore[method-assign]
        db._record_blocker_trap = lambda **_kw: None  # type: ignore[method-assign]
        try:
            task_ids: list[str] = []
            for idx in range(40):
                tid = f"TSK-C-{idx:04d}"
                db.create_task(tid, f"Seed chaos task {idx}", author="seeder")
                task_ids.append(tid)
            next_seq = [40]
            for step in range(total_transitions):
                _run_chaos_transition_step(db, rng, task_ids, next_seq)
                if step % 1000 == 999:
                    _checkpoint_wal_pair(rig_dir)
        finally:
            db.close()
        _assert_worm_triggers_active(rig_dir / "audit.db")
        assert _quick_check_ok(rig_dir / "queue.db") == "ok"
        assert _quick_check_ok(rig_dir / "audit.db") == "ok"
        audit_n, merkle = _verify_audit_rows_independent(rig_dir)
        assert audit_n >= 40 and len(merkle) == 64
        assert detect_torn_coupled_tx(rig_dir) == []
    elapsed = time.perf_counter() - t0
    _CHAOS_METRICS["transitions"] = total_transitions
    _CHAOS_METRICS["part_a_s"] = elapsed
    print(f"[CHAOS-PART-A] seed={seed} transitions={total_transitions} audit_entries={audit_n} elapsed_s={elapsed:.2f}")
    assert elapsed <= 300.0


def _assert_synthetic_torn_detection(base: Path) -> None:
    """Inject explicit queue_without_audit and audit_without_queue tears and verify detection/fix."""
    q_rig = base / "syn_q" / ".stigmerig"
    StigmeRigDB(rig_dir=q_rig).init_rig(scaffold_icm=False)
    ts = "2026-12-26T12:00:00Z"
    qconn = sqlite3.connect(str(q_rig / "queue.db"), timeout=5.0)
    try:
        qconn.execute(
            "INSERT INTO tasks (id, title, status, priority, created_at, updated_at) "
            "VALUES ('TSK-SYN-Q', 'Synthetic torn q', 'done', 100, ?, ?)",
            (ts, ts),
        )
        qconn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) "
            "VALUES ('TSK-SYN-Q', 'completed', 'ag', '{}', ?)",
            (ts,),
        )
        qconn.commit()
    finally:
        qconn.close()
    q_findings = detect_torn_coupled_tx(q_rig)
    assert any(f["code"] == "TORN_COUPLED_TX" and f["direction"] == "queue_without_audit" and f["authoritative"] == "audit.db" for f in q_findings)
    assert run_rig_doctor_fix(q_rig, check_skills=False)["ok"] is True

    a_rig = base / "syn_a" / ".stigmerig"
    db_a = StigmeRigDB(rig_dir=a_rig)
    db_a.init_rig(scaffold_icm=False)
    db_a.log_audit("TSK-SYN-A", "task_created", "ag", "unverified", "{}")
    a_findings = detect_torn_coupled_tx(a_rig)
    assert any(f["code"] == "TORN_COUPLED_TX" and f["direction"] == "audit_without_queue" and f["authoritative"] == "audit.db" for f in a_findings)
    assert run_rig_doctor_fix(a_rig, check_skills=False)["ok"] is True


def _run_one_hard_kill_cycle(rig_dir: Path, seq: int, mode: str) -> tuple[bool, int | None]:
    """Spawn unbuffered child executing coupled tx, hard-kill via proc.kill(), return (in_tx, ack_id)."""
    env = {**os.environ, "PYTHONPATH": _SRC_DIR}
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", _CHAOS_KILL_CHILD, _SRC_DIR, str(rig_dir), str(seq), mode],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    in_tx_kill = False
    ack_id: int | None = None
    try:
        assert proc.stdout is not None
        first = proc.stdout.readline().strip()
        assert first.startswith("IN_TX "), f"Expected IN_TX line, got {first!r} stderr={proc.stderr.read() if proc.stderr else ''}"
        if mode == "in_tx":
            proc.kill()
            proc.wait(timeout=10)
            tail = proc.stdout.read()
            ack_ln = next((ln.strip() for ln in tail.splitlines() if ln.startswith("ACK ")), "")
            if ack_ln:
                ack_id = int(ack_ln.split()[1])
            else:
                in_tx_kill = True
        else:
            second = proc.stdout.readline().strip()
            assert second.startswith("ACK "), f"Expected ACK line, got {second!r} stderr={proc.stderr.read() if proc.stderr else ''}"
            ack_id = int(second.split()[1])
            proc.kill()
            proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()
    return in_tx_kill, ack_id


def _cross_check_and_repair_torn(rig_dir: Path, repaired_keys: set[tuple[str, str, str, str]]) -> int:
    """Independently cross-check queue/audit created pairs against detect_torn_coupled_tx and repair."""
    qconn = sqlite3.connect(str(rig_dir / "queue.db"), timeout=10.0)
    aconn = sqlite3.connect(str(rig_dir / "audit.db"), timeout=10.0)
    try:
        q_pairs = {(str(r[0]), str(r[1])) for r in qconn.execute("SELECT task_id, timestamp FROM task_events WHERE event_type='created'").fetchall()}
        a_pairs = {(str(r[0]), str(r[1])) for r in aconn.execute("SELECT task_id, timestamp FROM audit_log WHERE action='task_created'").fetchall()}
    finally:
        qconn.close()
        aconn.close()
    indep_diff = q_pairs ^ a_pairs
    findings = detect_torn_coupled_tx(rig_dir)
    found_pairs = {(str(f["task_id"]), str(f["timestamp"])) for f in findings}
    assert indep_diff.issubset(found_pairs), f"Undetected torn tx pairs: {sorted(indep_diff - found_pairs)}"
    new_torn = 0
    for f in findings:
        assert f["code"] == "TORN_COUPLED_TX" and f["authoritative"] == "audit.db"
        key = (str(f["direction"]), str(f["task_id"]), str(f["timestamp"]), str(f["action"]))
        if key not in repaired_keys:
            repaired_keys.add(key)
            new_torn += 1
    if new_torn > 0:
        assert run_rig_doctor_fix(rig_dir, check_skills=False)["ok"] is True
    return new_torn


@pytest.mark.chaos
@pytest.mark.timeout(300)
def test_chaos_live_hard_kill_100_cycles() -> None:
    """Run 105 live unbuffered child hard-kill cycles verifying WAL integrity and torn detection."""
    seed = _chaos_seed()
    rng = random.Random(seed)
    kill_cycles = 105
    modes = ["in_tx"] * 73 + ["ack"] * (kill_cycles - 73)
    rng.shuffle(modes)
    t0 = time.perf_counter()
    acked_ids: set[int] = set()
    in_tx_kills = 0
    torn_detected = 0
    repaired_keys: set[tuple[str, str, str, str]] = set()
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        _assert_synthetic_torn_detection(base)
        rig_dir = base / "live" / ".stigmerig"
        StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
        for seq, mode in enumerate(modes):
            was_in_tx, ack_id = _run_one_hard_kill_cycle(rig_dir, seq, mode)
            in_tx_kills += int(was_in_tx)
            if ack_id is not None:
                acked_ids.add(ack_id)
            assert _quick_check_ok(rig_dir / "queue.db") == "ok"
            assert _quick_check_ok(rig_dir / "audit.db") == "ok"
            _verify_audit_rows_independent(rig_dir, acked_ids)
            torn_detected += _cross_check_and_repair_torn(rig_dir, repaired_keys)
    elapsed_b = time.perf_counter() - t0
    total_elapsed = float(_CHAOS_METRICS.get("part_a_s", 0.0)) + elapsed_b
    in_tx_ratio = in_tx_kills / kill_cycles
    transitions = int(_CHAOS_METRICS.get("transitions", 0))
    print(
        f"[CHAOS] seed={seed} transitions={transitions} kill_cycles={kill_cycles} "
        f"in_tx_kills={in_tx_kills} in_tx_ratio={in_tx_ratio:.3f} "
        f"acked_verified={len(acked_ids)} torn_detected={torn_detected} "
        f"undetected_torn=0 elapsed_s={total_elapsed:.2f}"
    )
    assert in_tx_ratio >= 0.50, f"Too few IN_TX kills: {in_tx_kills}/{kill_cycles}"
    assert len(acked_ids) >= 1, "No ACKed commits verified"
    assert total_elapsed <= 300.0
