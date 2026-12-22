"""Hermetic unit tests for Cycle 12 Track B: `audit summary`, guide sync, and doc sync."""

from __future__ import annotations

import hashlib
import json
import contextlib
import sqlite3
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import GENESIS_HASH, StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402


def _init_rig_db(tmp_path: Path, name: str = "rig") -> StigmeRigDB:
    """Create and initialize a hermetic StigmeRigDB inside tmp_path."""
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig()
    return rig


def test_audit_summary_empty_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Empty audit.db reports ok=True, GENESIS_HASH, zero entries, and exit 0."""
    rig = _init_rig_db(tmp_path, "empty")

    summary = rig.summarize_audit_log()
    assert summary["ok"] is True
    assert summary["entries"] == 0
    assert summary["merkle_root"] == GENESIS_HASH
    assert summary["merkle_root_prefix"] == GENESIS_HASH[:16]
    assert summary["top_actions"] == []
    assert summary["by_status"] == {}
    assert summary["first_ts"] is None
    assert summary["last_ts"] is None

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 0
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is True
    assert parsed["entries"] == 0
    assert parsed["merkle_root"] == GENESIS_HASH
    assert parsed["merkle_root_prefix"] == GENESIS_HASH[:16]
    assert parsed["top_actions"] == []
    assert parsed["by_status"] == {}
    assert parsed["first_ts"] is None
    assert parsed["last_ts"] is None

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary"])
    assert rc_text == 0
    io_text = capsys.readouterr()
    assert io_text.err == ""
    assert f"status=PASS entries=0 root={GENESIS_HASH[:16]} window=-..-" in io_text.out


def test_audit_summary_populated_chain_top_actions_and_tie_break(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Populated chain caps top_actions at 10 with (-count, action) order and exact stats."""
    rig = _init_rig_db(tmp_path, "populated")

    # 12 distinct actions -> 17 total rows; tests >10 cap and (-count, action) tie-breaks.
    records = [
        ("2026-12-18T10:00:00Z", "z_high", "verified"),
        ("2026-12-18T10:00:01Z", "z_high", "verified"),
        ("2026-12-18T10:00:02Z", "z_high", "failed"),
        ("2026-12-18T10:00:03Z", "b_mid", "verified"),
        ("2026-12-18T10:00:04Z", "b_mid", "pending"),
        ("2026-12-18T10:00:05Z", "a_mid", "verified"),
        ("2026-12-18T10:00:06Z", "a_mid", "failed"),
        ("2026-12-18T10:00:07Z", "c_mid", "verified"),
        ("2026-12-18T10:00:08Z", "c_mid", "pending"),
        ("2026-12-18T10:00:09Z", "k_one", "verified"),
        ("2026-12-18T10:00:10Z", "j_one", "verified"),
        ("2026-12-18T10:00:11Z", "i_one", "verified"),
        ("2026-12-18T10:00:12Z", "h_one", "failed"),
        ("2026-12-18T10:00:13Z", "g_one", "verified"),
        ("2026-12-18T10:00:14Z", "f_one", "pending"),
        ("2026-12-18T10:00:15Z", "e_one", "verified"),
        ("2026-12-18T10:00:16Z", "d_one", "verified"),
    ]
    ts_iter = iter(r[0] for r in records)
    monkeypatch.setattr("stigmerig.db.utc_now_iso", lambda: next(ts_iter))

    for idx, (_ts, action, status) in enumerate(records, start=1):
        rig.log_audit(f"TSK-{idx}", action, "agent-1", status, payload=f"entry-{idx}")

    summary = rig.summarize_audit_log()
    assert summary["ok"] is True
    assert summary["entries"] == 17
    assert len(summary["merkle_root"]) == 64
    assert summary["merkle_root"] != GENESIS_HASH
    assert summary["merkle_root_prefix"] == summary["merkle_root"][:16]
    assert summary["first_ts"] == "2026-12-18T10:00:00Z"
    assert summary["last_ts"] == "2026-12-18T10:00:16Z"
    assert summary["by_status"] == {"failed": 3, "pending": 3, "verified": 11}
    assert list(summary["by_status"].keys()) == ["failed", "pending", "verified"]

    expected_top = [
        {"action": "z_high", "count": 3},
        {"action": "a_mid", "count": 2},
        {"action": "b_mid", "count": 2},
        {"action": "c_mid", "count": 2},
        {"action": "d_one", "count": 1},
        {"action": "e_one", "count": 1},
        {"action": "f_one", "count": 1},
        {"action": "g_one", "count": 1},
        {"action": "h_one", "count": 1},
        {"action": "i_one", "count": 1},
    ]
    assert len(summary["top_actions"]) == 10
    assert summary["top_actions"] == expected_top

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 0
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed == summary

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary"])
    assert rc_text == 0
    io_text = capsys.readouterr()
    assert io_text.err == ""
    assert (
        f"AUDIT SUMMARY | status=PASS entries=17 root={summary['merkle_root_prefix']} "
        "window=2026-12-18T10:00:00Z..2026-12-18T10:00:16Z"
    ) in io_text.out
    assert "status: failed=3 pending=3 verified=11" in io_text.out
    assert "action z_high: 3" in io_text.out
    assert "j_one" not in io_text.out
    assert "k_one" not in io_text.out


def test_audit_summary_secret_redaction_and_long_action_truncation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Long >64 char actions are truncated and raw payload/payload_hash never leak."""
    rig = _init_rig_db(tmp_path, "secret_redaction")

    long_action = "deploy_release_" + ("x" * 80)
    secret_payload = '{"api_key":"sk-live-SUPERSECRET_9876543210","token":"ghp_SecretTokenValue"}'
    payload_hash = hashlib.sha256(secret_payload.encode("utf-8")).hexdigest()

    rig.log_audit("TSK-SEC-1", long_action, "agent-sec", "verified", payload=secret_payload)

    summary = rig.summarize_audit_log()
    assert summary["ok"] is True
    assert summary["entries"] == 1
    assert len(summary["top_actions"]) == 1
    assert summary["top_actions"][0]["action"] == long_action[:64]
    assert len(summary["top_actions"][0]["action"]) == 64

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 0
    raw_json = capsys.readouterr().out
    parsed = json.loads(raw_json)
    assert "payload" not in parsed
    assert "payload_hash" not in parsed

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary"])
    assert rc_text == 0
    raw_text = capsys.readouterr().out

    for output in (raw_json, raw_text):
        assert "sk-live-SUPERSECRET_9876543210" not in output
        assert "ghp_SecretTokenValue" not in output
        assert "api_key" not in output
        assert payload_hash not in output
        assert long_action not in output
        assert long_action[:64] in output


def test_audit_summary_control_char_and_timestamp_sanitization(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Control-char actions are sanitized/truncated <=64 and non-ISO timestamps excluded."""
    assert StigmeRigDB._sanitize_audit_label("act\x00\x1b[31m\n\r\t\x7f_" + "a" * 80) == (
        "act[31m_" + "a" * 56
    )
    assert len(StigmeRigDB._sanitize_audit_label("z" * 120)) == 64
    assert StigmeRigDB._sanitize_audit_label("\x00\x1b\n\r\t\x7f") == "<redacted>"

    assert StigmeRigDB._safe_iso_ts("not-a-timestamp") is None
    assert StigmeRigDB._safe_iso_ts("2026-12-18 10:00:00") is None
    assert StigmeRigDB._safe_iso_ts(None) is None
    assert StigmeRigDB._safe_iso_ts("2026-12-18T10:00:00Z") == "2026-12-18T10:00:00Z"

    rig = _init_rig_db(tmp_path, "ctrl_ts")

    # Direct aggregation check with malformed timestamps and control chars.
    first_only_bad, last_only_bad, statuses_bad, actions_bad = rig._aggregate_audit_rows(
        [
            {
                "timestamp": "bad-ts-value",
                "action": "evil\x1b[31m\n\x00_" + ("b" * 70),
                "verification_status": "ok\x07\n",
            }
        ],
        top_n=10,
    )
    assert first_only_bad is None
    assert last_only_bad is None
    assert list(statuses_bad.keys()) == ["ok"]
    assert len(actions_bad[0]["action"]) == 64
    assert all(
        ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127
        for ch in actions_bad[0]["action"]
    )

    first_mixed, last_mixed, _, _ = rig._aggregate_audit_rows(
        [
            {"timestamp": "not-iso-1", "action": "a", "verification_status": "ok"},
            {"timestamp": "2026-12-18T11:00:00Z", "action": "b", "verification_status": "ok"},
            {"timestamp": "not-iso-2", "action": "c", "verification_status": "ok"},
        ],
        top_n=10,
    )
    assert first_mixed == "2026-12-18T11:00:00Z"
    assert last_mixed == "2026-12-18T11:00:00Z"

    # Also verify DB-backed audit summary strips control chars and excludes malformed timestamps.
    secret_payload = "SECRET_PAYLOAD_SHOULD_NOT_APPEAR"
    payload_hash = hashlib.sha256(secret_payload.encode("utf-8")).hexdigest()
    ctrl_action = "ctrl\x1b[31m\n\t\x00_" + ("q" * 80)
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        conn.execute(
            """
            INSERT INTO audit_log (
                timestamp, task_id, action, agent,
                verification_status, payload_hash, previous_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "not-an-iso-timestamp",
                "TSK-BAD-1",
                ctrl_action,
                "agent-1",
                "ok\x00\n",
                payload_hash,
                GENESIS_HASH,
                "a" * 64,
            ),
        )
        conn.commit()

    summary = rig.summarize_audit_log()
    assert summary["ok"] is False
    assert summary["first_ts"] is None
    assert summary["last_ts"] is None
    assert len(summary["top_actions"]) == 1
    sanitized_act = summary["top_actions"][0]["action"]
    assert len(sanitized_act) == 64
    assert "\x1b" not in sanitized_act
    assert "\n" not in sanitized_act
    assert "\x00" not in sanitized_act
    assert list(summary["by_status"].keys()) == ["ok"]

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 1
    raw_json = capsys.readouterr().out
    assert payload_hash not in raw_json
    assert secret_payload not in raw_json
    assert "\\u001b" not in raw_json
    assert "\\u0000" not in raw_json


def test_audit_summary_tampered_chain_fails_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered audit_log or broken previous_hash link returns ok=False and exit 1."""
    rig = _init_rig_db(tmp_path, "tampered")
    rig.log_audit("TSK-1", "create", "agent-1", "verified", payload="first")
    rig.log_audit("TSK-2", "review", "agent-1", "verified", payload="second")

    # Tamper with row 2's previous_hash to break the chain link.
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
        conn.execute("UPDATE audit_log SET previous_hash = ? WHERE id = 2", ("0" * 64,))
        conn.commit()

    summary = rig.summarize_audit_log()
    assert summary["ok"] is False

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 1
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is False
    assert "Traceback" not in io_json.out

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary"])
    assert rc_text == 1
    io_text = capsys.readouterr()
    assert io_text.out == ""
    assert "AUDIT SUMMARY | status=FAIL" in io_text.err
    assert "Traceback" not in io_text.err


def test_audit_summary_corrupt_db_fails_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Corrupt audit.db and missing audit_log table return ok=False and exit 1 without tracebacks."""
    # 1. Corrupt non-SQLite bytes.
    rig_corrupt = _init_rig_db(tmp_path, "corrupt_bytes")
    rig_corrupt.audit_db_path.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER")

    summary = rig_corrupt.summarize_audit_log()
    assert summary["ok"] is False
    assert summary["entries"] == 0
    assert summary["merkle_root"] == GENESIS_HASH
    assert summary["merkle_root_prefix"] == GENESIS_HASH[:16]
    assert summary["first_ts"] is None
    assert summary["last_ts"] is None
    assert summary["by_status"] == {}
    assert summary["top_actions"] == []
    assert "Audit summary unavailable:" in summary["message"]

    rc_json = cli.main(["--rig-dir", str(rig_corrupt.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 1
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is False
    assert parsed["entries"] == 0
    assert "Traceback" not in io_json.out

    rc_text = cli.main(["--rig-dir", str(rig_corrupt.rig_dir), "audit", "summary"])
    assert rc_text == 1
    io_text = capsys.readouterr()
    assert io_text.out == ""
    assert "AUDIT SUMMARY | status=FAIL entries=0" in io_text.err
    assert "Traceback" not in io_text.err

    # 2. Valid SQLite DB missing audit_log table.
    rig_missing_tbl = _init_rig_db(tmp_path, "missing_table")
    with contextlib.closing(sqlite3.connect(str(rig_missing_tbl.audit_db_path))) as conn:
        conn.execute("DROP TABLE audit_log;")
        conn.commit()

    assert rig_missing_tbl.summarize_audit_log()["ok"] is False
    assert cli.main(["--rig-dir", str(rig_missing_tbl.rig_dir), "audit", "summary", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert cli.main(["--rig-dir", str(rig_missing_tbl.rig_dir), "audit", "summary"]) == 1
    assert "AUDIT SUMMARY | status=FAIL" in capsys.readouterr().err


def test_guide_and_solo_to_enterprise_sync(tmp_path: Path) -> None:
    """guide.py topics, <=250-token L1 guide, and SOLO_TO_ENTERPRISE.md stay in sync."""
    assert any("summary" in cmd for cmd in GUIDE_TOPICS["audit"]["commands"])
    assert "stigmerig audit summary --json" in GUIDE_TOPICS["audit"]["commands"]
    assert {"merkle_root_prefix", "top_actions", "by_status", "first_ts", "last_ts"}.issubset(
        set(GUIDE_TOPICS["audit"]["json_keys"])
    )

    assert "--fix-preview" in GUIDE_TOPICS["doctor"]["flags"]
    assert "stigmerig doctor --fix-preview" in GUIDE_TOPICS["doctor"]["commands"]

    assert "--list" in GUIDE_TOPICS["policy"]["flags"]
    assert "stigmerig policy explain --list --json" in GUIDE_TOPICS["policy"]["commands"]

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    l1_default = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_default)["estimated_tokens_composite"] <= 250

    (rig_dir / "rig.json").write_text(
        json.dumps(
            {
                "plans_dir": "docs/plans",
                "retros_dir": ".stigmerig/retros",
                "plan_review": {"independence_mode": "cross_model"},
                "high_friction_tags": ["security", "auth"],
            }
        ),
        encoding="utf-8",
    )
    l1_configured = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_configured)["estimated_tokens_composite"] <= 250

    assert "stigmerig audit summary --json" in render_guide(rig_dir=rig_dir, topic="audit")
    assert "stigmerig doctor --fix-preview" in render_guide(rig_dir=rig_dir, topic="doctor")
    assert "stigmerig policy explain --list" in render_guide(rig_dir=rig_dir, topic="policy")

    doc_path = Path(__file__).resolve().parents[1] / "docs" / "SOLO_TO_ENTERPRISE.md"
    doc_text = doc_path.read_text(encoding="utf-8")
    for expected_ref in (
        "stigmerig doctor --compact",
        "--fix-preview",
        "stigmerig telemetry otel --include-governance",
        "GET /api/policy",
        "stigmerig policy check --json",
        "stigmerig policy explain --list",
        "stigmerig audit summary --json",
        "stigmerig audit witness --output witness.json",
        "stigmerig audit verify --witness witness.json --json",
        "stigmerig audit report --format markdown",
    ):
        assert expected_ref in doc_text, f"Missing Cycles 10-12 reference in SOLO_TO_ENTERPRISE.md: {expected_ref}"
