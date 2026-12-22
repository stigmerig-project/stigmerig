"""Targeted concurrency, security, Mermaid hardening, and CLI fail-closed stress tests."""

from __future__ import annotations

import concurrent.futures
import json
import re
import contextlib
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from stigmerig.cli import main as cli_main
from stigmerig.db import StigmeRigDB
from stigmerig.telemetry import TelemetryExporter, _sanitize_mermaid_text


def _init_rig(tmp_path: Path, name: str = "rig") -> StigmeRigDB:
    db = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    return db


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    capsys.readouterr()
    rc = cli_main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


# ---------------------------------------------------------------------------
# 1. TelemetryExporter Mermaid injection hardening
# ---------------------------------------------------------------------------


def test_sanitize_mermaid_text_neutralizes_injection_vectors() -> None:
    """_sanitize_mermaid_text strips control bytes and neutralizes directives, arrows, HTML, and delimiters."""
    malicious = (
        "Bad\r\nActor;role:admin %%{init:{'theme':'dark'}}%% "
        "A-->B A->>B A-->>B <script>alert(1)</script>\x00\x07\x1b\x7f"
    )
    sanitized = _sanitize_mermaid_text(malicious)

    assert not re.search(r"[\x00-\x1f\x7f]", sanitized)
    # `<` and `>` are HTML-escaped to `&lt;` / `&gt;`; strip those entities before asserting no raw `;`.
    without_entities = re.sub(r"&(?:lt|gt);", "", sanitized)
    for forbidden in ("\r", "\n", ";", ":", "%%", "-->", "->>", "-->>", "<", ">", "<script", '"'):
        assert forbidden not in without_entities
    assert "% %" in sanitized
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in sanitized


def test_generate_mermaid_sequence_hardens_malicious_actor_verifier_and_reason(tmp_path: Path) -> None:
    """generate_mermaid_sequence neutralizes injected directives, arrows, HTML, and semicolons in events."""
    db = _init_rig(tmp_path, "mermaid_sec")
    evil_actor = 'Rogue\r\nActor; %%{init:{"theme":"base"}}%% --> ->> -->> <script>x</script>\x00\x07'
    evil_verifier = 'Ver:ifier; %%{init:1}%% -->> <script>v</script>\x07'
    evil_reason = 'Blocked:\r\n%%{init:1}%%; A-->B; A->>B; A-->>B; <script>boom()</script>\x00\x07'

    events = [
        ("TSK-SEC-1", "created", evil_actor, json.dumps({"title": "t"}), "2026-03-01T10:00:00Z"),
        ("TSK-SEC-1", "claimed", evil_actor, "{}", "2026-03-01T10:01:00Z"),
        ("TSK-SEC-1", "blocked", evil_actor, json.dumps({"reason": evil_reason}), "2026-03-01T10:02:00Z"),
        ("TSK-SEC-1", "completed", evil_actor, json.dumps({"verifier": evil_verifier}), "2026-03-01T10:03:00Z"),
    ]
    with db.get_queue_conn() as conn:
        conn.executemany(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            events,
        )
        conn.commit()

    diagram = TelemetryExporter(db).generate_mermaid_sequence("TSK-SEC-1")
    lines = diagram.splitlines()
    assert lines[0] == "sequenceDiagram"
    assert lines[1] == "    autonumber"

    for line in lines:
        assert not re.search(r"[\x00-\x1f\x7f]", line)
        line_no_entities = re.sub(r"&(?:lt|gt);", "", line)
        for forbidden in ("\r", ";", "%%", "-->", "-->>", "<", "<script"):
            assert forbidden not in line_no_entities

    actor_lines = [line for line in lines if line.lstrip().startswith("actor ")]
    assert len(actor_lines) >= 3
    for aline in actor_lines:
        aline_no_entities = re.sub(r"&(?:lt|gt);", "", aline)
        for forbidden in ("->>", ">"):
            assert forbidden not in aline_no_entities
        assert aline.count('"') in (0, 2)

    msg_lines = [line for line in lines[2:] if not line.lstrip().startswith("actor ")]
    assert len(msg_lines) == 5
    for mline in msg_lines:
        assert mline.count("->>") == 1
        assert ": " in mline
        _, body = mline.split(": ", 1)
        body_no_entities = re.sub(r"&(?:lt|gt);", "", body)
        for forbidden in ("->>", ":", ">"):
            assert forbidden not in body_no_entities


# ---------------------------------------------------------------------------
# 2. Concurrent SQLite multi-thread stress
# ---------------------------------------------------------------------------


def test_six_thread_concurrent_lifecycle_audit_merkle_and_usage_rollup(tmp_path: Path) -> None:
    """6-thread race across claim contention/renewal, multi-team tasks, usage, and completion/fail."""
    db = _init_rig(tmp_path, "concurrent6")
    db.create_task("EPC-STRESS", "Concurrent Epic", team="alpha")
    db.create_task("TSK-RACE-00", "Contested race task", parent_id="EPC-STRESS", team="alpha")

    num_threads = 6
    barrier = threading.Barrier(num_threads, timeout=5.0)
    expected_usage: list[tuple[int, int, float, int]] = []
    usage_lock = threading.Lock()

    def _worker(idx: int) -> bool:
        tdb = StigmeRigDB(rig_dir=db.rig_dir)
        agent = f"Worker-{idx}"
        verifier = f"Verifier-{idx}"
        team = "alpha" if idx % 2 == 0 else "beta"

        barrier.wait()
        won_race = tdb.claim_task("TSK-RACE-00", agent=agent, ttl_seconds=600)
        if won_race:
            assert tdb.claim_task("TSK-RACE-00", agent=agent, ttl_seconds=900) is True
            tdb.record_task_usage(
                "TSK-RACE-00",
                "claim",
                {"tokens_in": 100, "tokens_out": 20, "cost_usd": 0.01, "duration_ms": 50, "model": "m1", "agent": agent},
            )
            ok, msg = tdb.complete_task("TSK-RACE-00", agent=agent, verifier=verifier)
            assert ok is True, msg
            tdb.record_task_usage(
                "TSK-RACE-00",
                "done",
                {"tokens_in": 200, "tokens_out": 40, "cost_usd": 0.02, "duration_ms": 80, "model": "m1", "agent": verifier},
            )
            with usage_lock:
                expected_usage.append((100, 20, 0.01, 50))
                expected_usage.append((200, 40, 0.02, 80))

        # Each thread creates and processes one completed task and one failed task under EPC-STRESS.
        done_id = f"TSK-T{idx}-DONE"
        fail_id = f"TSK-T{idx}-FAIL"
        tdb.create_task(done_id, f"Done task {idx}", parent_id="EPC-STRESS", team=team)
        tdb.create_task(fail_id, f"Fail task {idx}", parent_id="EPC-STRESS", team=team)

        assert tdb.claim_task(done_id, agent=agent, ttl_seconds=600) is True
        assert tdb.claim_task(fail_id, agent=agent, ttl_seconds=600) is True

        tin_d, tout_d, cost_d, dur_d = 50 + idx * 10, 15 + idx * 3, round(0.005 + idx * 0.001, 6), 100 + idx * 5
        tin_f, tout_f, cost_f, dur_f = 30 + idx * 5, 10 + idx * 2, round(0.002 + idx * 0.001, 6), 60 + idx * 4
        tdb.record_task_usage(
            done_id,
            "done",
            {"tokens_in": tin_d, "tokens_out": tout_d, "cost_usd": cost_d, "duration_ms": dur_d, "model": "m2", "agent": agent},
        )
        tdb.record_task_usage(
            fail_id,
            "fail",
            {"tokens_in": tin_f, "tokens_out": tout_f, "cost_usd": cost_f, "duration_ms": dur_f, "model": "m2", "agent": agent},
        )
        with usage_lock:
            expected_usage.append((tin_d, tout_d, cost_d, dur_d))
            expected_usage.append((tin_f, tout_f, cost_f, dur_f))

        ok, msg = tdb.complete_task(done_id, agent=agent, verifier=verifier)
        assert ok is True, msg
        assert tdb.fail_task(fail_id, agent=agent, reason=f"Controlled stress block {idx}") is True

        return won_race

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
        futures = [pool.submit(_worker, i) for i in range(num_threads)]
        results = [f.result() for f in futures]

    assert sum(1 for won in results if won) == 1

    # 1 (EPC-STRESS create) + 1 (TSK-RACE-00 create) + 3 (race claim+renew+done) + 6 * 6 (thread tasks) = 41
    expected_entries = 1 + 1 + 3 + (num_threads * 6)
    detail = db.verify_audit_chain_detailed()
    assert detail["ok"] is True
    assert detail["entries"] == expected_entries
    assert re.fullmatch(r"[0-9a-f]{64}", detail["merkle_root"]) is not None
    assert db.verify_audit_chain_detailed()["merkle_root"] == detail["merkle_root"]

    with db.get_audit_conn() as conn:
        ids = [r["id"] for r in conn.execute("SELECT id FROM audit_log ORDER BY id ASC").fetchall()]
    assert ids == list(range(1, expected_entries + 1))

    alpha_tasks = db.list_tasks(team="alpha")
    beta_tasks = db.list_tasks(team="beta")
    assert {t["team"] for t in alpha_tasks} == {"alpha"}
    assert {t["team"] for t in beta_tasks} == {"beta"}
    assert len(alpha_tasks) == 2 + 3 * 2  # EPC-STRESS + TSK-RACE-00 + workers 0,2,4 (2 each)
    assert len(beta_tasks) == 3 * 2       # workers 1,3,5 (2 each)

    summary = db.get_task_usage_summary()
    exp_in = sum(x[0] for x in expected_usage)
    exp_out = sum(x[1] for x in expected_usage)
    exp_cost = round(sum(x[2] for x in expected_usage), 6)
    exp_dur = sum(x[3] for x in expected_usage)
    assert summary["totals"] == {
        "records": len(expected_usage),
        "tokens_in": exp_in,
        "tokens_out": exp_out,
        "total_tokens": exp_in + exp_out,
        "cost_usd": exp_cost,
        "duration_ms": exp_dur,
    }
    assert summary["by_epic"]["EPC-STRESS"] == summary["totals"]


# ---------------------------------------------------------------------------
# 3. Multi-team isolation boundaries
# ---------------------------------------------------------------------------


def test_multi_team_allowlist_isolation_and_empty_allowlist_fail_closed(tmp_path: Path) -> None:
    """allowed_teams blocks unauthorized teams on create/claim, isolates list_tasks, and fails closed on []."""
    db = _init_rig(tmp_path, "isolation")
    # Seed a gamma task before tightening rig.json allowlist.
    db.create_task("TSK-GAMMA-SEED", "Pre-existing gamma task", team="gamma")

    rig_json = db.rig_dir / "rig.json"
    rig_json.write_text(json.dumps({"allowed_teams": ["alpha", "beta"]}), encoding="utf-8")

    db.create_task("TSK-ALPHA-1", "Alpha task", team="alpha")
    db.create_task("TSK-BETA-1", "Beta task", team="beta")

    with pytest.raises(PermissionError):
        db.create_task("TSK-GAMMA-NEW", "Disallowed gamma task", team="gamma")
    assert db.get_task("TSK-GAMMA-NEW") is None

    with pytest.raises(PermissionError):
        db.claim_task("TSK-GAMMA-SEED", agent="WorkerA", ttl_seconds=300)
    seeded = db.get_task("TSK-GAMMA-SEED")
    assert seeded is not None and seeded["status"] == "todo" and seeded["claimed_by"] is None

    alpha_list = db.list_tasks(team="alpha")
    assert [t["id"] for t in alpha_list] == ["TSK-ALPHA-1"]
    assert all(t["team"] == "alpha" for t in alpha_list)
    assert [t["id"] for t in db.list_tasks(team="beta")] == ["TSK-BETA-1"]

    # Malformed empty allowlist must fail closed.
    rig_json.write_text(json.dumps({"allowed_teams": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="non-empty list"):
        db.create_task("TSK-ALPHA-2", "Blocked by empty allowlist", team="alpha")
    with pytest.raises(ValueError, match="non-empty list"):
        db.claim_task("TSK-ALPHA-1", agent="WorkerA", ttl_seconds=300)


# ---------------------------------------------------------------------------
# 4. CLI error-path / malformed-input fail-closed checks
# ---------------------------------------------------------------------------


def test_cli_error_paths_fail_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """CLI commands reject tampered audit logs, negative limits, invalid team slugs, and negative usage."""
    db = _init_rig(tmp_path, "cli_fail_closed")
    db.create_task("TSK-CLI-1", "Task for CLI validation")
    assert db.claim_task("TSK-CLI-1", agent="WorkerA", ttl_seconds=600) is True

    # 1) task review --tokens-in -5 -> exits 1
    rc, _, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(db.rig_dir),
            "task", "review",
            "--id", "TSK-CLI-1",
            "--agent", "WorkerA",
            "--summary", "Submitting with negative tokens",
            "--tokens-in", "-5",
        ],
    )
    assert rc == 1
    assert "[ERROR]" in err and "tokens_in" in err

    # 2) task create --team "BAD/TEAM" -> exits 1
    rc, _, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(db.rig_dir),
            "task", "create",
            "--id", "TSK-BAD-TEAM",
            "--title", "Bad team slug",
            "--team", "BAD/TEAM",
        ],
    )
    assert rc == 1
    assert "[ERROR]" in err
    assert db.get_task("TSK-BAD-TEAM") is None

    # 3) press --limit -1 -> exits 1
    rc, _, err = _run_cli(
        capsys,
        ["--rig-dir", str(db.rig_dir), "press", "--limit", "-1"],
    )
    assert rc == 1
    assert "[ERROR]" in err and "--limit" in err

    # 4) audit verify --json on tampered DB -> exits 1 with ok: false
    with contextlib.closing(sqlite3.connect(str(db.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET payload_hash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE id = 1")
            conn.commit()

    rc, out, _ = _run_cli(
        capsys,
        ["--rig-dir", str(db.rig_dir), "audit", "verify", "--json"],
    )
    assert rc == 1
    parsed: dict[str, Any] = json.loads(out)
    assert parsed["ok"] is False
