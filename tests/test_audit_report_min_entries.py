"""Hermetic unit tests for `audit report --min-entries <n>` and MCP `stigmerig_nist_report`."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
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

from stigmerig import cli, nist_report  # noqa: E402
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import handle_jsonrpc_message  # noqa: E402

AU9_CONTROL = "CAISI Tenet 10 / SP 800-53 AU-9"
DEFAULT_REPORT_KEYS = {
    "schema_version",
    "report_type",
    "generated_at",
    "rig_id",
    "summary",
    "scope_note",
    "audit_merkle_root",
    "controls",
}


def _init_solo_rig(tmp_path: Path, name: str = "solo") -> StigmeRigDB:
    """Create a minimal solo rig with zero audit entries."""
    rig_dir = tmp_path / name / ".stigmerig"
    assert cli.main(["init", "--profile", "solo", "--path", str(rig_dir)]) == 0
    return StigmeRigDB(rig_dir=rig_dir)


def _init_enterprise_rig(tmp_path: Path, name: str = "ent", target_entries: int = 3) -> StigmeRigDB:
    """Create an enterprise rig with at least `target_entries` verified audit entries."""
    rig_dir = tmp_path / name / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    rig = StigmeRigDB(rig_dir=rig_dir)
    cfg_path = rig.rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mcp"]["roles"] = {"reader": ["stigmerig_nist_report"], "verifier": ["run_tests"]}
    cfg["traps"] = {"registry_path": "traps.json"}
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    (rig.rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    rig.create_task("TSK-ENT-1", "Enterprise audited task")
    assert rig.claim_task("TSK-ENT-1", agent="worker-1") is True
    ok, msg = rig.complete_task("TSK-ENT-1", agent="worker-1", verifier="verifier-1")
    assert ok, msg
    rig.record_task_usage(
        "TSK-ENT-1",
        "approve",
        {"model": "stub-model", "tokens_in": 100, "tokens_out": 40, "cost_usd": 0.002, "duration_ms": 120, "agent": "verifier-1"},
    )
    idx = 0
    while rig.verify_audit_chain_detailed()["entries"] < target_entries:
        idx += 1
        rig.log_audit(f"TSK-PAD-{idx}", "verify", "verifier-1", "verified", payload=f"pad-{idx}")
    return rig


def _run_report_json(
    rig_dir: Path, capsys: pytest.CaptureFixture[str], *extra_args: str
) -> Tuple[int, Dict[str, Any]]:
    """Run `audit report --format json` with optional flags and return (rc, payload)."""
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "audit", "report", "--format", "json", *extra_args])
    io_cap = capsys.readouterr()
    assert io_cap.err == ""
    return rc, json.loads(io_cap.out)


def _snapshot_tree(root: Path) -> Dict[Path, Tuple[int, str]]:
    return {
        path.relative_to(root): (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _rpc_nist(cfg: GuardConfig, arguments: Dict[str, Any], req_id: int) -> Dict[str, Any]:
    """Invoke `stigmerig_nist_report` over JSON-RPC in-process."""
    req = {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": "stigmerig_nist_report", "arguments": arguments}}
    resp = handle_jsonrpc_message(json.dumps(req), cfg, session_id="min-entries-mcp-test")
    assert resp is not None
    return resp


def test_default_omission_parity_json_and_markdown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Omitting --min-entries, --require-control, and --strict preserves 8-key JSON and default markdown."""
    rig = _init_solo_rig(tmp_path, "default_parity")
    rc_json, payload = _run_report_json(rig.rig_dir, capsys)
    assert rc_json == 0
    assert set(payload.keys()) == DEFAULT_REPORT_KEYS
    for key in ("min_entries", "min_entries_ok", "audit_entries", "chain_ok", "assertions"):
        assert key not in payload

    rc_md = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "markdown"])
    assert rc_md == 0
    io_md = capsys.readouterr()
    assert io_md.err == ""
    assert "# NIST AI & CAISI Compliance Report (default_parity)" in io_md.out
    assert "**Audit Floor:**" not in io_md.out


def test_tail_truncation_detection_cli_floor(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Dropping delete trigger and removing tail row leaves 2-entry intact chain caught by --min-entries 3."""
    rig = _init_enterprise_rig(tmp_path, "tail_trunc", target_entries=3)
    assert rig.verify_audit_chain_detailed()["entries"] == 3

    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_delete")
            conn.execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
            conn.execute("UPDATE sqlite_sequence SET seq = (SELECT COUNT(*) FROM audit_log) WHERE name = 'audit_log'")
            conn.commit()

    rc_au9, au9_payload = _run_report_json(rig.rig_dir, capsys, "--require-control", AU9_CONTROL)
    assert rc_au9 == 0
    assert au9_payload["assertions"]["ok"] is True

    rc_fail, fail_payload = _run_report_json(rig.rig_dir, capsys, "--min-entries", "3")
    assert rc_fail == 1
    assert fail_payload["chain_ok"] is True
    assert fail_payload["audit_entries"] == 2
    assert fail_payload["min_entries"] == 3
    assert fail_payload["min_entries_ok"] is False

    rc_pass, pass_payload = _run_report_json(rig.rig_dir, capsys, "--min-entries", "2")
    assert rc_pass == 0
    assert pass_payload["chain_ok"] is True
    assert pass_payload["audit_entries"] == 2
    assert pass_payload["min_entries_ok"] is True


def test_tampered_chain_overrides_min_entries_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered audit_log payload row fails --min-entries 0 with chain_ok=False and min_entries_ok=False."""
    rig = _init_enterprise_rig(tmp_path, "tampered", target_entries=3)
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET payload_hash = ? WHERE id = 1", ("0" * 64,))
            conn.commit()

    rc, payload = _run_report_json(rig.rig_dir, capsys, "--min-entries", "0")
    assert rc == 1
    assert payload["chain_ok"] is False
    assert payload["min_entries"] == 0
    assert payload["min_entries_ok"] is False


def test_precedence_with_require_control_and_strict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify precedence across --require-control, --strict, and --min-entries."""
    rig = _init_enterprise_rig(tmp_path, "precedence", target_entries=3)

    rc_req, req_payload = _run_report_json(
        rig.rig_dir, capsys, "--require-control", "CAISI Tenets 5, 6", "--min-entries", "999"
    )
    assert rc_req == 1
    assert req_payload["assertions"]["ok"] is True
    assert req_payload["min_entries_ok"] is False

    rc_strict, strict_payload = _run_report_json(rig.rig_dir, capsys, "--strict", "--min-entries", "1")
    assert rc_strict == 1
    assert strict_payload["min_entries_ok"] is True
    assert "assertions" not in strict_payload

    base = nist_report.build_nist_compliance_report(rig.rig_dir)
    all_met: Dict[str, Any] = {
        **base,
        "summary": {"met": 7, "partial": 0, "unconfigured": 0, "total": 7},
        "controls": [{**row, "status": "met"} for row in base["controls"]],
    }
    monkeypatch.setattr(nist_report, "build_nist_compliance_report", lambda _rig_dir: all_met)

    rc_all, all_payload = _run_report_json(rig.rig_dir, capsys, "--strict", "--min-entries", "1")
    assert rc_all == 0
    assert "assertions" not in all_payload
    assert all_payload["min_entries"] == 1
    assert all_payload["min_entries_ok"] is True
    assert all_payload["audit_entries"] == 3
    assert all_payload["chain_ok"] is True


def test_markdown_output_readonly_and_zero_secret_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Markdown Audit Floor line, --output exit parity, rig-dir guard, read-only tree, and zero secret leak."""
    rig = _init_enterprise_rig(tmp_path, "md_sec", target_entries=2)
    synthetic_secret = "sk-" + "live-" + "SYNTHETIC_FLOOR_SECRET_9173"
    rig.log_audit("TSK-SEC-9", "verify", "verifier-1", "verified", payload=synthetic_secret)
    entries = rig.verify_audit_chain_detailed()["entries"]
    before = _snapshot_tree(rig.rig_dir)
    capsys.readouterr()

    rc_md = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "markdown", "--min-entries", "99"])
    assert rc_md == 1
    md_io = capsys.readouterr()
    assert f"- **Audit Floor:** ok=False | entries={entries} | min_entries=99 | chain_ok=True" in md_io.out

    out_md = tmp_path / "out" / "floor_pass.md"
    rc_out = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "markdown", "--min-entries", "1", "--output", str(out_md)])
    assert rc_out == 0
    capsys.readouterr()
    out_text = out_md.read_text(encoding="utf-8")
    assert f"- **Audit Floor:** ok=True | entries={entries} | min_entries=1 | chain_ok=True" in out_text

    out_fail = tmp_path / "out" / "floor_fail.json"
    rc_fail_out = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--min-entries", "99", "--output", str(out_fail)])
    assert rc_fail_out == 1
    capsys.readouterr()
    assert json.loads(out_fail.read_text(encoding="utf-8"))["min_entries_ok"] is False

    bad_out = rig.rig_dir / "inside_report.json"
    rc_bad = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--min-entries", "1", "--output", str(bad_out)])
    assert rc_bad == 1
    bad_io = capsys.readouterr()
    assert bad_io.out == ""
    assert "must not reside inside active rig" in bad_io.err
    assert not bad_out.exists()
    assert _snapshot_tree(rig.rig_dir) == before
    assert synthetic_secret not in (md_io.out + md_io.err + out_text + bad_io.err)


def test_validation_cli_api_and_missing_au9_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Validate CLI, Python API type/range errors, and fail-closed missing/unparseable AU-9 rows."""
    rig = _init_enterprise_rig(tmp_path, "val_rig", target_entries=2)
    capsys.readouterr()

    assert cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--min-entries", "-1"]) == 1
    neg_io = capsys.readouterr()
    assert neg_io.out == ""
    assert "[ERROR]" in neg_io.err
    assert "Traceback" not in neg_io.err

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--rig-dir", str(rig.rig_dir), "audit", "report", "--min-entries", "abc"])
    assert exc_info.value.code == 2

    base = nist_report.build_nist_compliance_report(rig.rig_dir)
    for bad_val in (True, -1):
        with pytest.raises(ValueError):
            nist_report.evaluate_nist_report_assertions(base, min_entries=bad_val)

    no_au9 = {**base, "controls": [c for c in base["controls"] if c["control_id"] != AU9_CONTROL]}
    bad_au9 = {
        **base,
        "controls": [({**c, "evidence": "unparseable"} if c["control_id"] == AU9_CONTROL else c) for c in base["controls"]],
    }
    for custom in (no_au9, bad_au9):
        res, rc = nist_report.evaluate_nist_report_assertions(custom, min_entries=0)
        assert rc == 1
        assert res["chain_ok"] is False
        assert res["audit_entries"] == 0
        assert res["min_entries_ok"] is False


def test_mcp_nist_report_min_entries_parity_and_guide(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify MCP `stigmerig_nist_report` min_entries parity, zero stdout, and GUIDE_TOPICS budget."""
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    rig = _init_enterprise_rig(tmp_path, "mcp_ent", target_entries=3)
    cfg = load_guard_config(rig.rig_dir.parent)

    buf = io.StringIO()
    with redirect_stdout(buf):
        pass_resp = _rpc_nist(cfg, {"min_entries": 2}, req_id=1)
        fail_resp = _rpc_nist(cfg, {"min_entries": 99}, req_id=2)
        neg_resp = _rpc_nist(cfg, {"min_entries": -1}, req_id=3)
        bool_resp = _rpc_nist(cfg, {"min_entries": True}, req_id=4)
    assert buf.getvalue() == ""

    assert pass_resp["result"]["isError"] is False
    pass_data = json.loads(pass_resp["result"]["content"][0]["text"])
    assert pass_data["min_entries"] == 2
    assert pass_data["min_entries_ok"] is True
    assert pass_data["audit_entries"] == 3
    assert pass_data["chain_ok"] is True

    assert fail_resp["result"]["isError"] is True
    fail_raw = fail_resp["result"]["content"][0]["text"]
    assert fail_raw.startswith("Exit code 1\n")
    fail_data = json.loads(fail_raw.split("\n", 1)[1])
    assert fail_data["min_entries"] == 99
    assert fail_data["min_entries_ok"] is False
    assert fail_data["chain_ok"] is True

    assert "error" not in neg_resp
    assert neg_resp["result"]["isError"] is True
    assert "--min-entries" in neg_resp["result"]["content"][0]["text"]
    assert bool_resp["error"]["code"] == -32602

    assert "stigmerig audit report --min-entries <n> --format json" in GUIDE_TOPICS["audit"]["commands"]
    l1_text = render_guide(rig_dir=rig.rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
