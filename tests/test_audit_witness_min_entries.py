"""Hermetic unit tests for Cycle 18 Track B (`audit witness --verify --min-entries` and guide updates)."""

from __future__ import annotations

import json
import contextlib
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.nist_report import build_audit_witness  # noqa: E402


def _init_rig_with_entries(
    tmp_path: Path, name: str = "repo", count: int = 2
) -> tuple[StigmeRigDB, Path, int]:
    """Initialize an isolated rig, log `count` audit entries, and write a witness receipt."""
    rig_dir = tmp_path / name / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    rig = StigmeRigDB(rig_dir=rig_dir)
    for idx in range(1, count + 1):
        rig.log_audit(f"TSK-{idx}", "verify", "agent-a", "verified", payload=f"entry-{idx}")
    witness = build_audit_witness(rig.rig_dir)
    wit_path = tmp_path / f"{name}_witness.json"
    wit_path.write_text(json.dumps(witness, indent=2), encoding="utf-8")
    exact_count = int(witness["audit_chain"]["entries"])
    return rig, wit_path, exact_count


def test_audit_witness_verify_default_omits_min_entries_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Default `audit witness --verify <path>` omits floor keys (`chain_ok`, `min_entries`, `min_entries_ok`) and exits 0."""
    rig, wit_path, _ = _init_rig_with_entries(tmp_path, "default_verify", count=2)
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(wit_path)])
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert "chain_ok" not in payload
    assert "min_entries" not in payload
    assert "min_entries_ok" not in payload


def test_audit_witness_verify_min_entries_exact_count_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --verify <path> --min-entries <exact_count>` passes with exit 0 and floor metadata."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "exact_floor", count=3)
    capsys.readouterr()

    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            str(exact_count),
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["chain_ok"] is True
    assert payload["live_entries"] == exact_count
    assert payload["min_entries"] == exact_count
    assert payload["min_entries_ok"] is True


def test_audit_witness_verify_min_entries_above_live_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --verify <path> --min-entries <exact_count + 1>` fails closed with exit 1."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "above_floor", count=2)
    capsys.readouterr()

    floor = exact_count + 1
    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            str(floor),
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["ok"] is False
    assert payload["chain_ok"] is True
    assert payload["min_entries_ok"] is False
    assert payload["live_entries"] == exact_count
    assert payload["min_entries"] == floor
    assert "min_entries" in payload["message"]


def test_audit_witness_verify_min_entries_zero_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --verify <path> --min-entries 0` passes with exit 0 on valid witness and chain."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "zero_floor", count=2)
    capsys.readouterr()

    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            "0",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["chain_ok"] is True
    assert payload["live_entries"] == exact_count
    assert payload["min_entries"] == 0
    assert payload["min_entries_ok"] is True


def test_audit_witness_min_entries_without_verify_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --min-entries 1` without `--verify` is rejected with non-zero exit mentioning `--verify`."""
    rig, _, _ = _init_rig_with_entries(tmp_path, "missing_verify", count=1)
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--min-entries", "1"])
    assert rc != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--verify" in captured.err


def test_audit_witness_negative_min_entries_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --verify <path> --min-entries -1` is rejected with non-zero exit."""
    rig, wit_path, _ = _init_rig_with_entries(tmp_path, "neg_floor", count=1)
    capsys.readouterr()

    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            "-1",
        ]
    )
    assert rc != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--min-entries" in captured.err


def test_audit_witness_verify_min_entries_tampered_witness_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid `min_entries` floor combined with tampered witness `merkle_root` fails closed."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "tampered_wit", count=2)
    tampered: dict[str, Any] = json.loads(wit_path.read_text(encoding="utf-8"))
    orig_root = tampered["audit_chain"]["merkle_root"]
    tampered["audit_chain"]["merkle_root"] = ("0" if orig_root[0] != "0" else "1") + orig_root[1:]
    tampered_path = tmp_path / "tampered_witness.json"
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    capsys.readouterr()

    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(tampered_path),
            "--min-entries",
            str(exact_count),
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["chain_ok"] is True
    assert payload["min_entries_ok"] is True
    assert payload["live_entries"] == exact_count


def test_audit_witness_verify_min_entries_tampered_audit_db_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid witness prefix combined with tampered live `audit.db` row fails closed (`chain_ok: false`)."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "tampered_db", count=2)
    rig.log_audit("TSK-3", "approve", "agent-b", "verified", payload="entry-3")
    capsys.readouterr()

    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1")
            conn.commit()

    rc = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            str(exact_count),
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["chain_ok"] is False
    assert payload["min_entries_ok"] is False


def test_audit_witness_verify_missing_or_invalid_path_with_min_entries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing or invalid witness paths with `--min-entries 1` fail closed and include floor keys."""
    rig, _, exact_count = _init_rig_with_entries(tmp_path, "bad_paths", count=2)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    missing_path = work / "does_not_exist.json"
    malformed_path = work / "malformed.json"
    malformed_marker = "sk_test_" + "MalformedWitnessSecret_778899"
    malformed_path.write_text(f'{{"broken": "{malformed_marker}"', encoding="utf-8")
    capsys.readouterr()

    for bad_arg, expected_err in (
        (str(missing_path), "witness_missing_or_unreadable"),
        ("../outside.json", "witness_path_blocked"),
        (str(malformed_path), "invalid_witness_json"),
    ):
        rc = cli.main(
            [
                "--rig-dir",
                str(rig.rig_dir),
                "audit",
                "witness",
                "--verify",
                bad_arg,
                "--min-entries",
                "1",
            ]
        )
        assert rc == 1
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert payload["ok"] is False
        assert payload["error"] == expected_err
        assert payload["live_entries"] == exact_count
        assert payload["min_entries"] == 1
        assert payload["min_entries_ok"] is True
        assert payload["chain_ok"] is True
        assert malformed_marker not in captured.out
        assert malformed_marker not in captured.err


def test_audit_witness_verify_output_file_preserves_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--output <file>` writes JSON verification payload cleanly and preserves exit 0 on pass and 1 on floor failure."""
    rig, wit_path, exact_count = _init_rig_with_entries(tmp_path, "output_flag", count=2)
    capsys.readouterr()

    pass_out = tmp_path / "out" / "pass_verify.json"
    rc_pass = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            str(exact_count),
            "--output",
            str(pass_out),
        ]
    )
    assert rc_pass == 0
    cap_pass = capsys.readouterr()
    assert "Wrote witness verification to" in cap_pass.out
    assert pass_out.is_file()
    pass_payload = json.loads(pass_out.read_text(encoding="utf-8"))
    assert pass_payload["ok"] is True
    assert pass_payload["min_entries_ok"] is True
    assert pass_payload["live_entries"] == exact_count

    fail_out = tmp_path / "out" / "fail_verify.json"
    rc_fail = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--verify",
            str(wit_path),
            "--min-entries",
            str(exact_count + 1),
            "--output",
            str(fail_out),
        ]
    )
    assert rc_fail == 1
    cap_fail = capsys.readouterr()
    assert "Wrote witness verification to" in cap_fail.out
    assert fail_out.is_file()
    fail_payload = json.loads(fail_out.read_text(encoding="utf-8"))
    assert fail_payload["ok"] is False
    assert fail_payload["min_entries_ok"] is False
    assert fail_payload["live_entries"] == exact_count
    assert fail_payload["min_entries"] == exact_count + 1


def test_guide_audit_and_telemetry_json_include_cycle18_commands(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`guide --topic audit --json` and `guide --topic telemetry --json` include Cycle 18 commands and keys."""
    rc_audit = cli.main(["guide", "--topic", "audit", "--json"])
    assert rc_audit == 0
    audit_payload = json.loads(capsys.readouterr().out)
    assert "stigmerig audit witness --verify <path> --min-entries <n>" in audit_payload["spec"]["commands"]
    assert "live_entries" in audit_payload["spec"]["json_keys"]

    rc_tel = cli.main(["guide", "--topic", "telemetry", "--json"])
    assert rc_tel == 0
    tel_payload = json.loads(capsys.readouterr().out)
    assert (
        "stigmerig telemetry bundle --verify-bundle <b> --verify-manifest <m> --json"
        in tel_payload["spec"]["commands"]
    )
