"""Hermetic unit tests for Cycle 17 Track B (`audit verify --min-entries` and `doctor --markdown`)."""

from __future__ import annotations

import hashlib
import json
import contextlib
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_doctor,
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.db_helpers import _escape_md_cell  # noqa: E402
from stigmerig.doctor import (  # noqa: E402
    _redact_md_paths,
    format_doctor_markdown,
    run_rig_doctor,
)
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.nist_report import build_audit_witness  # noqa: E402
from stigmerig.skills_installer import install_skills  # noqa: E402


def _init_rig(tmp_path: Path, name: str = "repo", *, with_traps: bool = True) -> StigmeRigDB:
    rig_dir = tmp_path / name / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    if with_traps:
        (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    return StigmeRigDB(rig_dir=rig_dir)


def _snapshot_tree(root: Path) -> Dict[Path, Tuple[int, str]]:
    return {
        path.relative_to(root): (
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_audit_verify_min_entries_detects_tail_truncation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Deleting tail row leaves 2-entry chain intact for bare verify, but `--min-entries 3` fails closed."""
    rig = _init_rig(tmp_path, "trunc")
    rig.log_audit("TSK-1", "claim", "agent-a", "ok", payload="one")
    rig.log_audit("TSK-2", "review", "agent-a", "ok", payload="two")
    rig.log_audit("TSK-3", "approve", "agent-b", "verified", payload="three")
    capsys.readouterr()

    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_delete")
            conn.execute("DELETE FROM audit_log WHERE id = 3")
            conn.execute("UPDATE sqlite_sequence SET seq = 2 WHERE name = 'audit_log'")
            conn.commit()

    rc_bare = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify"])
    assert rc_bare == 0
    bare_out = capsys.readouterr()
    assert "PASSED" in bare_out.out

    before = _snapshot_tree(rig.rig_dir)

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "3"])
    assert rc_text == 1
    text_out = capsys.readouterr()
    assert text_out.out == ""
    assert "FAILED" in text_out.err
    assert "--min-entries 3" in text_out.err

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "3", "--json"])
    assert rc_json == 1
    json_out = capsys.readouterr()
    assert json_out.err == ""
    payload = json.loads(json_out.out)
    assert payload["ok"] is False
    assert payload["chain_ok"] is True
    assert payload["entries"] == 2
    assert payload["min_entries"] == 3
    assert payload["min_entries_ok"] is False
    assert "tail-truncation" in payload["message"]

    assert _snapshot_tree(rig.rig_dir) == before


def test_audit_verify_min_entries_empty_db_boundaries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Empty DB (0 entries) passes bare verify and `--min-entries 0`, and fails `--min-entries 1`."""
    rig = _init_rig(tmp_path, "empty_audit")
    capsys.readouterr()

    assert cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify"]) == 0
    capsys.readouterr()

    rc_zero = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "0", "--json"])
    assert rc_zero == 0
    zero_payload = json.loads(capsys.readouterr().out)
    assert zero_payload["ok"] is True
    assert zero_payload["chain_ok"] is True
    assert zero_payload["entries"] == 0
    assert zero_payload["min_entries"] == 0
    assert zero_payload["min_entries_ok"] is True

    rc_one_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "1", "--json"])
    assert rc_one_json == 1
    one_payload = json.loads(capsys.readouterr().out)
    assert one_payload["ok"] is False
    assert one_payload["chain_ok"] is True
    assert one_payload["entries"] == 0
    assert one_payload["min_entries"] == 1
    assert one_payload["min_entries_ok"] is False

    rc_one_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "1"])
    assert rc_one_text == 1
    assert "FAILED" in capsys.readouterr().err


def test_audit_verify_min_entries_exact_and_above_pass_and_default_keys_preserved(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exact boundary and above pass with `min_entries_ok=True`; no-arg `verify_audit_chain_detailed` keeps 4 keys."""
    rig = _init_rig(tmp_path, "boundary")
    default_empty = rig.verify_audit_chain_detailed()
    assert set(default_empty.keys()) == {"ok", "entries", "merkle_root", "message"}
    assert default_empty["ok"] is True
    assert default_empty["entries"] == 0

    rig.log_audit("TSK-1", "claim", "agent-a", "ok", payload="a")
    rig.log_audit("TSK-2", "review", "agent-a", "ok", payload="b")
    rig.log_audit("TSK-3", "done", "agent-b", "verified", payload="c")
    capsys.readouterr()

    default_nonempty = rig.verify_audit_chain_detailed()
    assert set(default_nonempty.keys()) == {"ok", "entries", "merkle_root", "message"}
    assert default_nonempty["ok"] is True
    assert default_nonempty["entries"] == 3
    assert set(rig.verify_audit_chain_detailed(min_entries=None).keys()) == {
        "ok",
        "entries",
        "merkle_root",
        "message",
    }

    for floor in (3, 2):
        rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", str(floor), "--json"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True
        assert out["chain_ok"] is True
        assert out["entries"] == 3
        assert out["min_entries"] == floor
        assert out["min_entries_ok"] is True

        rc_txt = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", str(floor)])
        assert rc_txt == 0
        assert "PASSED" in capsys.readouterr().out


def test_audit_verify_min_entries_tampered_db_and_witness_combination(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered DB fails `min_entries_ok`; valid 2-entry witness + `--min-entries 3` fails closed."""
    rig_wit = _init_rig(tmp_path, "witness_combo")
    rig_wit.log_audit("TSK-1", "claim", "agent-a", "ok", payload="one")
    rig_wit.log_audit("TSK-2", "verify", "agent-a", "verified", payload="two")
    wit_path = tmp_path / "witness.json"
    wit_path.write_text(json.dumps(build_audit_witness(rig_wit.rig_dir)), encoding="utf-8")
    capsys.readouterr()

    rc_wit_ok = cli.main(
        ["--rig-dir", str(rig_wit.rig_dir), "audit", "verify", "--witness", str(wit_path), "--min-entries", "2", "--json"]
    )
    assert rc_wit_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["ok"] is True
    assert ok_payload["chain_ok"] is True
    assert ok_payload["min_entries_ok"] is True
    assert ok_payload["witness"]["ok"] is True

    rc_wit_floor = cli.main(
        ["--rig-dir", str(rig_wit.rig_dir), "audit", "verify", "--witness", str(wit_path), "--min-entries", "3", "--json"]
    )
    assert rc_wit_floor == 1
    floor_payload = json.loads(capsys.readouterr().out)
    assert floor_payload["ok"] is False
    assert floor_payload["chain_ok"] is True
    assert floor_payload["min_entries"] == 3
    assert floor_payload["min_entries_ok"] is False
    assert floor_payload["witness"]["ok"] is True

    rc_wit_txt = cli.main(
        ["--rig-dir", str(rig_wit.rig_dir), "audit", "verify", "--witness", str(wit_path), "--min-entries", "3"]
    )
    assert rc_wit_txt == 1
    err_txt = capsys.readouterr().err
    assert "Audit verification FAILED" in err_txt
    assert "Witness verification PASSED" in err_txt

    # Tampered DB + --min-entries 1 -> chain_ok=False, min_entries_ok=False
    with contextlib.closing(sqlite3.connect(str(rig_wit.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1")
            conn.commit()

    rc_tamper = cli.main(["--rig-dir", str(rig_wit.rig_dir), "audit", "verify", "--min-entries", "1", "--json"])
    assert rc_tamper == 1
    tamper_payload = json.loads(capsys.readouterr().out)
    assert tamper_payload["ok"] is False
    assert tamper_payload["chain_ok"] is False
    assert tamper_payload["min_entries"] == 1
    assert tamper_payload["min_entries_ok"] is False


def test_audit_verify_min_entries_invalid_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative, boolean, and non-integer `--min-entries` inputs fail cleanly."""
    rig = _init_rig(tmp_path, "invalid_inputs")
    capsys.readouterr()

    with pytest.raises(ValueError, match="non-negative integer"):
        rig.verify_audit_chain_detailed(min_entries=True)

    with pytest.raises(ValueError, match="non-negative integer"):
        rig.verify_audit_chain_detailed(min_entries=-1)

    rc_neg = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "-1"])
    assert rc_neg == 1
    neg_cap = capsys.readouterr()
    assert neg_cap.out == ""
    assert "--min-entries" in neg_cap.err

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--min-entries", "abc"])
    assert exc_info.value.code == 2
    capsys.readouterr()


def test_doctor_markdown_four_row_table_and_fail_before_warn_remediation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --markdown` renders 4-row Cowan table and orders `### Remediation` FAIL before WARN."""
    healthy_rig = _init_rig(tmp_path, "healthy_md")
    capsys.readouterr()

    rc_healthy = cli.main(["--rig-dir", str(healthy_rig.rig_dir), "doctor", "--markdown"])
    assert rc_healthy == 0
    healthy_out = capsys.readouterr().out
    assert "## StigmeRig Doctor (`HEALTHY`)" in healthy_out
    for label in ("1. State & Audit", "2. Policy & Hygiene", "3. Queue & Leases", "4. Verdict"):
        assert f"| {label} |" in healthy_out
    assert "### Remediation" not in healthy_out

    # Create mixed FAIL + WARN rig: WARN from missing traps.json, FAIL from invalid budgets
    mixed_rig = _init_rig(tmp_path, "mixed_md", with_traps=False)
    (mixed_rig.rig_dir / "rig.json").write_text(
        json.dumps({"budgets": {"max_tokens": -5}}),
        encoding="utf-8",
    )
    capsys.readouterr()

    rc_mixed = cli.main(["--rig-dir", str(mixed_rig.rig_dir), "doctor", "--markdown"])
    assert rc_mixed == 1
    mixed_out = capsys.readouterr().out
    assert "## StigmeRig Doctor (`CRITICAL`)" in mixed_out
    assert "### Remediation" in mixed_out
    remediation = mixed_out.split("### Remediation", 1)[1]
    bullets = [ln for ln in remediation.splitlines() if ln.startswith("- **[")]
    assert len(bullets) >= 2
    levels = ["FAIL" if ln.startswith("- **[FAIL]**") else "WARN" for ln in bullets]
    assert "FAIL" in levels and "WARN" in levels
    assert levels == sorted(levels, key=lambda lv: 0 if lv == "FAIL" else 1)


def test_doctor_markdown_zero_secret_and_zero_local_path_leakage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """High-entropy secrets, absolute `tmp_path` `--rig-dir`, `~/.config/tok`, and `secrets/key.pem` never leak raw."""
    rig = _init_rig(tmp_path, "secret_leak_check", with_traps=False)
    secret_key = "sk_live_" + "TopSecretEntropyKey_998877665544"
    secret_val = "ghp_" + "SuperSecretTokenValue_AABBCCDDEE112233"
    (rig.rig_dir / "rig.json").write_text(
        json.dumps(
            {
                secret_key: secret_val,
                "budgets": {"max_tokens": "bad_value"},
                "traps": {"registry_path": "~/.config/tok"},
            }
        ),
        encoding="utf-8",
    )
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "doctor", "--markdown"])
    assert rc == 1
    md_out = capsys.readouterr().out
    assert secret_key not in md_out
    assert secret_val not in md_out
    assert str(tmp_path) not in md_out
    assert str(rig.rig_dir) not in md_out
    assert "--rig-dir <rig_dir>" in md_out

    # Direct redaction coverage for ~/.config/tok, secrets/key.pem, and absolute paths in issues
    synthetic_report: Dict[str, Any] = {
        "status": "critical",
        "elapsed_ms": 1.5,
        "state_and_audit": {
            "status": "PASS",
            "queue_db": True,
            "audit_ok": True,
            "audit_entries": 1,
            "wal_mode": True,
            "issues": [],
        },
        "policy_and_hygiene": {
            "status": "FAIL",
            "rig_json": True,
            "teams_configured": True,
            "budget_status": "ok",
            "mcp_rbac_configured": True,
            "traps_configured": False,
            "issues": [
                {
                    "level": "FAIL",
                    "code": "bad_token_path",
                    "msg": f"Token path ~/.config/tok and {tmp_path / 'abs_secret.txt'} invalid",
                    "fix": f"stigmerig --rig-dir {rig.rig_dir} policy check --json",
                },
                {
                    "level": "WARN",
                    "code": "key_file_exposed",
                    "msg": "Found secrets/key.pem in config",
                    "fix": "Remove secrets/key.pem from rig",
                },
            ],
        },
        "queue_and_leases": {
            "status": "PASS",
            "active_wip": 0,
            "pending_review": 0,
            "expired_leases": 0,
            "friction_count": 0,
            "issues": [],
        },
        "verdict": {
            "status": "critical",
            "issue_count": 2,
            "next_action": f"stigmerig --rig-dir {rig.rig_dir} policy check --json",
        },
    }
    redacted_md = format_doctor_markdown(synthetic_report)
    for forbidden in (str(tmp_path), str(rig.rig_dir), "~/.config/tok", "secrets/key.pem"):
        assert forbidden not in redacted_md
    assert "--rig-dir <rig_dir>" in redacted_md
    assert "<redacted_path>" in redacted_md
    assert _redact_md_paths("~/.config/tok") != "~/.config/tok"
    assert "<redacted_path>" in _redact_md_paths("secrets/key.pem")


def test_doctor_markdown_escapes_pipes_and_newlines_via_escape_md_cell() -> None:
    """`_escape_md_cell` and `format_doctor_markdown` escape pipes, newlines, and backticks safely."""
    assert _escape_md_cell(None) == ""
    assert _escape_md_cell("col1|col2\nline2\r\nline3") == r"col1\|col2 line2 line3"

    report: Dict[str, Any] = {
        "status": "warn",
        "elapsed_ms": 2.0,
        "state_and_audit": {
            "status": "PASS",
            "queue_db": True,
            "audit_ok": True,
            "audit_entries": 0,
            "wal_mode": True,
            "issues": [],
        },
        "policy_and_hygiene": {
            "status": "WARN",
            "rig_json": True,
            "teams_configured": True,
            "budget_status": "ok",
            "mcp_rbac_configured": True,
            "traps_configured": False,
            "issues": [
                {
                    "level": "WARN",
                    "code": "pipe_test",
                    "msg": "bad | pipe\nnew `line`",
                    "fix": "run | fix\r\nnow",
                }
            ],
        },
        "queue_and_leases": {
            "status": "PASS",
            "active_wip": 0,
            "pending_review": 0,
            "expired_leases": 0,
            "friction_count": 0,
            "issues": [],
        },
        "verdict": {
            "status": "warn",
            "issue_count": 1,
            "next_action": "next | step\nwith `backtick`",
        },
    }
    md = format_doctor_markdown(report)
    verdict_row = next(ln for ln in md.splitlines() if "| 4. Verdict |" in ln)
    assert r"next \| step with 'backtick'" in verdict_row
    # 4 unescaped delimiters for 3 columns -> count("|") minus escaped "\|" equals 4
    unescaped_pipes = verdict_row.count("|") - verdict_row.count(r"\|")
    assert unescaped_pipes == 4

    remediation_line = next(ln for ln in md.splitlines() if ln.startswith("- **[WARN]**"))
    assert r"bad \| pipe new 'line'" in remediation_line
    assert r"run \| fix now" in remediation_line


def test_doctor_markdown_check_skills_strict_and_zero_disk_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--markdown --check-skills` includes skills summary, `--strict` exits 1 on warn/critical and 0 on healthy, with zero disk writes."""
    rig_healthy = _init_rig(tmp_path, "skills_healthy")
    ws_healthy = rig_healthy.rig_dir.parent
    assert install_skills(ws_healthy, pack="all", harness="antigravity", scope="project", mode="apply")["ok"] is True
    capsys.readouterr()

    before = _snapshot_tree(ws_healthy)
    rc_ok = cli.main(["--rig-dir", str(rig_healthy.rig_dir), "doctor", "--markdown", "--check-skills", "--strict"])
    assert rc_ok == 0
    ok_md = capsys.readouterr().out
    assert "## StigmeRig Doctor (`HEALTHY`)" in ok_md
    assert "skills=ok:" in ok_md
    assert "/drift:0@v" in ok_md
    assert _snapshot_tree(ws_healthy) == before

    # Introduce WARN via missing traps.json -> non-strict exits 0, --strict exits 1
    rig_warn = _init_rig(tmp_path, "warn_strict", with_traps=False)
    capsys.readouterr()
    assert cli.main(["--rig-dir", str(rig_warn.rig_dir), "doctor", "--markdown"]) == 0
    assert "WARN" in capsys.readouterr().out
    assert cli.main(["--rig-dir", str(rig_warn.rig_dir), "doctor", "--markdown", "--strict"]) == 1
    assert "## StigmeRig Doctor (`WARN`)" in capsys.readouterr().out

    # Critical rig -> --markdown --strict exits 1
    (rig_warn.rig_dir / "rig.json").write_text("{bad json", encoding="utf-8")
    assert cli.main(["--rig-dir", str(rig_warn.rig_dir), "doctor", "--markdown", "--strict"]) == 1
    assert "## StigmeRig Doctor (`CRITICAL`)" in capsys.readouterr().out


def test_doctor_markdown_mutual_exclusion_exits_nonzero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--markdown` combined with `--json`, `--compact`, or `--fix-preview` exits non-zero cleanly."""
    rig = _init_rig(tmp_path, "mutex")
    capsys.readouterr()

    for conflict in ("--json", "--compact", "--fix-preview"):
        rc = cli.main(["--rig-dir", str(rig.rig_dir), "doctor", "--markdown", conflict])
        assert rc != 0
        cap = capsys.readouterr()
        assert cap.out == ""
        assert "--markdown" in cap.err


@pytest.mark.parametrize(
    "argv",
    [
        ["doctor", "--markdown"],
        ["doctor", "--markdown", "--strict"],
        ["doctor", "--markdown", "--check-skills"],
        ["doctor", "--markdown", "--check-skills", "--strict"],
        ["--rig-dir", "/tmp/custom_rig", "doctor", "--markdown", "--check-skills", "--strict"],
    ],
)
def test_doctor_markdown_fast_path_parser_parity(argv: list[str]) -> None:
    """`try_fast_stateless_argv` matches `build_parser()` and `build_single_stateless_parser('doctor')`."""
    fast_ns = try_fast_stateless_argv(argv)
    assert fast_ns is not None

    full_ns = cli.build_parser().parse_args(argv)
    single_ns = build_single_stateless_parser("doctor").parse_args(argv)

    assert vars(fast_ns) == vars(full_ns)
    assert vars(fast_ns) == vars(single_ns)
    assert fast_ns.markdown is True
    assert _fast_parse_doctor(None, ["--unknown"]) is None


def test_guide_topics_audit_and_doctor_sync_and_l1_token_budget(tmp_path: Path) -> None:
    """`GUIDE_TOPICS['audit']` & `['doctor']` document new flags/keys and L1 stays <= 250 tokens."""
    audit_topic = GUIDE_TOPICS["audit"]
    assert "--min-entries" in audit_topic["flags"]
    assert any("--min-entries" in cmd for cmd in audit_topic["commands"])
    assert "min_entries" in audit_topic["json_keys"]
    assert "min_entries_ok" in audit_topic["json_keys"]
    assert "min-entries" in audit_topic["exit_codes"]["1"]

    doctor_topic = GUIDE_TOPICS["doctor"]
    assert "--markdown" in doctor_topic["flags"]
    assert "stigmerig doctor --markdown" in doctor_topic["commands"]

    l1 = render_guide(rig_dir=tmp_path / ".stigmerig", tier="L1")
    assert estimate_text_tokens(l1)["estimated_tokens_composite"] <= 250
