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

from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import GENESIS_HASH, verify_audit_snapshot_readonly
from stigmerig.doctor import run_rig_doctor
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
