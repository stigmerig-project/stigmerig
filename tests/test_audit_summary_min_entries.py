"""Hermetic unit tests for Cycle 20 Track B: `audit summary --min-entries`."""

from __future__ import annotations

import argparse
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

from stigmerig import cli, cli_dispatch  # noqa: E402
from stigmerig.db import GENESIS_HASH, StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402

EXPECTED_DEFAULT_KEYS = {
    "ok",
    "entries",
    "merkle_root",
    "merkle_root_prefix",
    "first_ts",
    "last_ts",
    "by_status",
    "top_actions",
    "message",
}


def _init_rig_db(tmp_path: Path, name: str = "rig") -> StigmeRigDB:
    """Create and initialize a hermetic StigmeRigDB inside tmp_path."""
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig()
    return rig


def _seed_entries(rig: StigmeRigDB, count: int, payload: str = "ok") -> None:
    """Append `count` valid audit rows into `rig`."""
    for idx in range(1, count + 1):
        rig.log_audit(f"TSK-{idx}", "verify", "agent-1", "verified", payload=f"{payload}-{idx}")


def test_audit_summary_omitted_min_entries_schema_and_text_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Omitting --min-entries preserves exact 9 JSON keys and unchanged text output."""
    rig = _init_rig_db(tmp_path, "omitted")
    _seed_entries(rig, 2)

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--json"])
    assert rc_json == 0
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert set(parsed.keys()) == EXPECTED_DEFAULT_KEYS
    assert "min_entries" not in parsed
    assert "min_entries_ok" not in parsed

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary"])
    assert rc_text == 0
    io_text = capsys.readouterr()
    assert io_text.err == ""
    assert f"AUDIT SUMMARY | status=PASS entries=2 root={parsed['merkle_root_prefix']}" in io_text.out
    assert "min-entries" not in io_text.out


@pytest.mark.parametrize(
    ("seeded", "floor"),
    [
        (0, 0),
        (3, 3),
        (4, 2),
    ],
)
def test_audit_summary_min_entries_boundary_pass(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    seeded: int,
    floor: int,
) -> None:
    """Pass when entries == min_entries (including 0 == 0) or entries > min_entries."""
    rig = _init_rig_db(tmp_path, f"pass_{seeded}_{floor}")
    _seed_entries(rig, seeded)

    rc_json = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor), "--json"]
    )
    assert rc_json == 0
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is True
    assert parsed["entries"] == seeded
    assert parsed["min_entries"] == floor
    assert parsed["min_entries_ok"] is True

    rc_text = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor)]
    )
    assert rc_text == 0
    io_text = capsys.readouterr()
    assert io_text.err == ""
    assert f"AUDIT SUMMARY | status=PASS entries={seeded}" in io_text.out


@pytest.mark.parametrize(
    ("seeded", "floor"),
    [
        (2, 3),
        (0, 1),
    ],
)
def test_audit_summary_min_entries_under_floor_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    seeded: int,
    floor: int,
) -> None:
    """Fail closed when entries < min_entries in both JSON and text modes."""
    rig = _init_rig_db(tmp_path, f"fail_{seeded}_{floor}")
    _seed_entries(rig, seeded)

    rc_json = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor), "--json"]
    )
    assert rc_json == 1
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is False
    assert parsed["min_entries_ok"] is False
    assert parsed["entries"] == seeded
    assert parsed["min_entries"] == floor
    assert "--min-entries" in parsed["message"]

    rc_text = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor)]
    )
    assert rc_text == 1
    io_text = capsys.readouterr()
    assert io_text.out == ""
    assert f"AUDIT SUMMARY | status=FAIL entries={seeded}" in io_text.err
    assert "--min-entries" in io_text.err


@pytest.mark.parametrize("floor", [0, 1])
def test_audit_summary_tampered_chain_with_min_entries_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    floor: int,
) -> None:
    """Tampered chain with --min-entries 0 or 1 yields ok=False, entries=0, min_entries_ok=False."""
    rig = _init_rig_db(tmp_path, f"tampered_{floor}")
    _seed_entries(rig, 2)
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET previous_hash = ? WHERE id = 2", ("0" * 64,))
            conn.commit()

    rc_json = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor), "--json"]
    )
    assert rc_json == 1
    io_json = capsys.readouterr()
    assert io_json.err == ""
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is False
    assert parsed["entries"] == 0
    assert parsed["min_entries"] == floor
    assert parsed["min_entries_ok"] is False

    rc_text = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor)]
    )
    assert rc_text == 1
    io_text = capsys.readouterr()
    assert io_text.out == ""
    assert "AUDIT SUMMARY | status=FAIL entries=0" in io_text.err


@pytest.mark.parametrize("mode", ["corrupt_bytes", "missing_table"])
@pytest.mark.parametrize("floor", [0, 1])
def test_audit_summary_corrupt_or_missing_table_with_min_entries_fails_cleanly(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    floor: int,
) -> None:
    """Corrupt DB or missing audit_log with --min-entries 0/1 fails closed without traceback."""
    rig = _init_rig_db(tmp_path, f"{mode}_{floor}")
    if mode == "corrupt_bytes":
        rig.audit_db_path.write_bytes(b"NOT_A_VALID_SQLITE_DB")
    else:
        with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
            with conn:
                conn.execute("DROP TABLE audit_log;")
                conn.commit()

    rc_json = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor), "--json"]
    )
    assert rc_json == 1
    io_json = capsys.readouterr()
    assert io_json.err == ""
    assert "Traceback" not in io_json.out
    parsed = json.loads(io_json.out)
    assert parsed["ok"] is False
    assert parsed["entries"] == 0
    assert parsed["min_entries"] == floor
    assert parsed["min_entries_ok"] is False
    assert parsed["merkle_root"] == GENESIS_HASH

    rc_text = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor)]
    )
    assert rc_text == 1
    io_text = capsys.readouterr()
    assert io_text.out == ""
    assert "AUDIT SUMMARY | status=FAIL entries=0" in io_text.err
    assert "Traceback" not in io_text.err


def test_audit_summary_invalid_min_entries_cli_and_direct(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative, non-integer, and bool --min-entries values are rejected strictly."""
    rig = _init_rig_db(tmp_path, "invalid_args")

    rc_neg = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", "-1"]
    )
    assert rc_neg == 1
    io_neg = capsys.readouterr()
    assert io_neg.out == ""
    assert "--min-entries" in io_neg.err

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", "abc"])
    assert exc_info.value.code == 2
    capsys.readouterr()

    for bad_val in (True, -1):
        with pytest.raises(ValueError, match="--min-entries"):
            cli_dispatch._run_audit_summary(
                argparse.Namespace(min_entries=bad_val, json=False),
                rig,
            )


@pytest.mark.parametrize(("floor", "expected_rc"), [(1, 0), (5, 1)])
def test_audit_summary_secret_redaction_under_min_entries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    floor: int,
    expected_rc: int,
) -> None:
    """Concatenated synthetic secrets and payload_hash never echo on pass or failure."""
    rig = _init_rig_db(tmp_path, f"secret_{floor}")
    api_secret = "sk-" + "live-" + "SYNTHETIC_KEY_123456"
    gh_secret = "ghp_" + "SyntheticToken987654"
    secret_payload = json.dumps({"api_key": api_secret, "token": gh_secret})
    payload_hash = hashlib.sha256(secret_payload.encode("utf-8")).hexdigest()
    rig.log_audit("TSK-SEC", "deploy", "agent-sec", "verified", payload=secret_payload)

    rc_json = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor), "--json"]
    )
    assert rc_json == expected_rc
    io_json = capsys.readouterr()

    rc_text = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "summary", "--min-entries", str(floor)]
    )
    assert rc_text == expected_rc
    io_text = capsys.readouterr()

    combined = io_json.out + io_json.err + io_text.out + io_text.err
    assert api_secret not in combined
    assert gh_secret not in combined
    assert payload_hash not in combined


def test_guide_sync_audit_summary_min_entries_and_l1_budget(tmp_path: Path) -> None:
    """GUIDE_TOPICS['audit'] lists --min-entries summary command and L1 stays <= 250 tokens."""
    audit_topic = GUIDE_TOPICS["audit"]
    assert "stigmerig audit summary --min-entries <n> --json" in audit_topic["commands"]
    assert "--min-entries" in audit_topic["flags"]
    assert {"min_entries", "min_entries_ok"}.issubset(set(audit_topic["json_keys"]))

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
    assert "stigmerig audit summary --min-entries <n> --json" in render_guide(
        rig_dir=rig_dir, topic="audit"
    )
