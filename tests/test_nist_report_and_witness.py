"""Hermetic unit tests for TASK-11 NIST compliance reporting and Merkle audit witness."""

from __future__ import annotations

import json
import contextlib
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import GENESIS_HASH, SHA256_HEX_PATTERN  # noqa: E402
from stigmerig.nist_report import (  # noqa: E402
    build_audit_witness,
    build_nist_compliance_report,
    render_nist_report_markdown,
)


def _control_map(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {row["control_id"]: row for row in report["controls"]}


def test_build_nist_report_uninitialized_dir_is_readonly_and_unconfigured(tmp_path: Path) -> None:
    """build_nist_compliance_report on an empty dir reports unconfigured statuses without creating DBs."""
    empty_dir = tmp_path / "uninitialized_proj" / ".stigmerig"
    empty_dir.mkdir(parents=True)

    report = build_nist_compliance_report(empty_dir)

    assert report["report_type"] == "stigmerig.nist.compliance.v1"
    assert report["rig_id"] == "uninitialized_proj"
    assert report["audit_merkle_root"] == GENESIS_HASH
    assert report["summary"] == {"met": 0, "partial": 0, "unconfigured": 7, "total": 7}
    assert all(row["status"] == "unconfigured" for row in report["controls"])
    assert not (empty_dir / "queue.db").exists()
    assert not (empty_dir / "audit.db").exists()
    assert not (empty_dir / "rig.json").exists()
    assert list(empty_dir.iterdir()) == []


def test_build_nist_report_solo_rig_statuses(tmp_path: Path) -> None:
    """On a solo rig without usage/RBAC/budgets, AU-9 is met (>0 entries), AU-10 is partial, Tenet 9 is unconfigured."""
    rig_dir = tmp_path / "solo_proj" / ".stigmerig"
    assert cli.main(["init", "--profile", "solo", "--path", str(rig_dir)]) == 0
    rig = StigmeRigDB(rig_dir=rig_dir)

    # Zero audit entries yet: AU-9 starts partial, AU-10 and Tenet 9 are unconfigured.
    pre_controls = _control_map(build_nist_compliance_report(rig.rig_dir))
    assert pre_controls["CAISI Tenet 10 / SP 800-53 AU-9"]["status"] == "partial"
    assert pre_controls["CAISI Tenet 10 / SP 800-53 AU-10"]["status"] == "unconfigured"
    assert pre_controls["CAISI Tenet 9 / AI 600-1 MANAGE-2.4"]["status"] == "unconfigured"

    # Log one audit entry while keeping zero usage, RBAC, and budgets.
    rig.log_audit("TSK-SOLO-1", "manual_check", "solo-agent", "verified", payload="solo-ok")

    report = build_nist_compliance_report(rig.rig_dir)
    controls = _control_map(report)

    assert controls["CAISI Tenet 10 / SP 800-53 AU-9"]["status"] == "met"
    assert controls["CAISI Tenet 10 / SP 800-53 AU-10"]["status"] == "partial"
    assert "unanchored_local" in controls["CAISI Tenet 10 / SP 800-53 AU-10"]["evidence"]
    assert controls["CAISI Tenet 9 / AI 600-1 MANAGE-2.4"]["status"] == "unconfigured"
    assert controls["SP 800-218A PS.3.2 / AI 600-1 MAP-2.2"]["status"] == "partial"
    assert controls["SP 800-218A PW.4 / AI 600-1 MEASURE-2.7"]["status"] == "partial"
    assert controls["CAISI Tenets 1, 2, 7, 8"]["status"] == "partial"
    assert controls["CAISI Tenets 5, 6"]["status"] == "partial"


def test_build_nist_report_enterprise_rig_full_controls_and_au10_partial(tmp_path: Path) -> None:
    """Enterprise rig with roles, budgets, traps, task_usage, and done tasks meets 6 controls and keeps AU-10 partial."""
    rig_dir = tmp_path / "ent_proj" / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    rig = StigmeRigDB(rig_dir=rig_dir)

    cfg_path = rig.rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mcp"]["roles"] = {"worker": ["read_file"], "verifier": ["run_tests"]}
    cfg["traps"] = {"registry_path": "traps.json"}
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    rig.create_task("TSK-ENT-1", "Enterprise audited task")
    claimed = rig.claim_task("TSK-ENT-1", agent="worker-1")
    assert claimed is True
    ok, msg = rig.complete_task("TSK-ENT-1", agent="worker-1", verifier="verifier-1")
    assert ok, msg
    rig.record_task_usage(
        "TSK-ENT-1",
        "approve",
        {"model": "stub-model", "tokens_in": 120, "tokens_out": 45, "cost_usd": 0.002, "duration_ms": 150, "agent": "verifier-1"},
    )

    report = build_nist_compliance_report(rig.rig_dir)
    controls = _control_map(report)

    assert controls["SP 800-218A PS.3.2 / AI 600-1 MAP-2.2"]["status"] == "met"
    assert controls["SP 800-218A PW.4 / AI 600-1 MEASURE-2.7"]["status"] == "met"
    assert controls["CAISI Tenets 1, 2, 7, 8"]["status"] == "met"
    assert controls["CAISI Tenets 5, 6"]["status"] == "met"
    assert controls["CAISI Tenet 9 / AI 600-1 MANAGE-2.4"]["status"] == "met"
    assert controls["CAISI Tenet 10 / SP 800-53 AU-9"]["status"] == "met"
    assert controls["CAISI Tenet 10 / SP 800-53 AU-10"]["status"] == "partial"
    assert "unanchored_local" in controls["CAISI Tenet 10 / SP 800-53 AU-10"]["evidence"]
    assert report["summary"] == {"met": 6, "partial": 1, "unconfigured": 0, "total": 7}


def test_render_nist_report_markdown_contains_summary_table_and_control_ids(tmp_path: Path) -> None:
    """render_nist_report_markdown renders header, summary counts, markdown table, and every control ID."""
    rig = StigmeRigDB(rig_dir=tmp_path / "md_proj" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.log_audit("TSK-MD-1", "check", "agent-1", "verified")

    report = build_nist_compliance_report(rig.rig_dir)
    md = render_nist_report_markdown(report)

    s = report["summary"]
    assert "# NIST AI & CAISI Compliance Report (md_proj)" in md
    assert f"{s['met']} met | {s['partial']} partial | {s['unconfigured']} unconfigured (total={s['total']})" in md
    assert "| Control ID | Artifact | Status | Evidence | Remediation |" in md
    assert "| :--- | :--- | :--- | :--- | :--- |" in md
    for row in report["controls"]:
        assert f"| `{row['control_id']}` |" in md
        assert f"| `{row['status']}` |" in md


def test_build_audit_witness_format_and_secret_payload_omission(tmp_path: Path) -> None:
    """build_audit_witness emits valid Merkle receipt and omits raw task payloads, secret keys, and HMAC fields."""
    rig = StigmeRigDB(rig_dir=tmp_path / "wit_proj" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    sensitive_payload = "RAW_TASK_PAYLOAD_SECRET_KEY_DO_NOT_EMIT_98765"
    rig.create_task("TSK-WIT-1", "Witness task title SECRET_TITLE_4321")
    rig.log_audit("TSK-WIT-1", "sensitive_op", "agent-1", "verified", payload=sensitive_payload)

    witness = build_audit_witness(rig.rig_dir)

    assert witness["receipt_type"] == "stigmerig.audit.witness.v1"
    assert witness["anchor_status"] == "unanchored_local"
    assert witness["anchor"] is None
    assert witness["rig_id"] == "wit_proj"

    chain = witness["audit_chain"]
    assert chain["ok"] is True
    assert chain["entries"] == 2
    assert chain["head_id"] == 2
    assert SHA256_HEX_PATTERN.fullmatch(chain["genesis_hash"])
    assert SHA256_HEX_PATTERN.fullmatch(chain["head_hash"])
    assert SHA256_HEX_PATTERN.fullmatch(chain["merkle_root"])
    assert chain["head_hash"] != GENESIS_HASH
    assert chain["merkle_root"] != GENESIS_HASH

    assert set(witness.keys()) == {
        "schema_version",
        "receipt_type",
        "generated_at",
        "rig_id",
        "anchor_status",
        "audit_chain",
        "anchor",
    }
    assert set(chain.keys()) == {"ok", "entries", "head_id", "genesis_hash", "head_hash", "merkle_root"}

    serialized = json.dumps(witness)
    assert sensitive_payload not in serialized
    assert "SECRET_TITLE_4321" not in serialized
    lowered_keys = {k.lower() for k in (*witness.keys(), *chain.keys())}
    assert not any(forbidden in key for key in lowered_keys for forbidden in ("payload", "secret", "hmac", "private_key"))


def test_cli_audit_report_witness_and_tamper_exit_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI audit report/witness write valid files and tampered audit_log causes audit witness to return exit code 1."""
    rig = StigmeRigDB(rig_dir=tmp_path / "cli_proj" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.log_audit("TSK-CLI-1", "verify_step", "agent-1", "verified", payload="ok")

    rep_path = tmp_path / "out" / "rep.md"
    wit_path = tmp_path / "out" / "wit.json"

    rc_rep = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "report", "--format", "markdown", "--output", str(rep_path)]
    )
    assert rc_rep == 0
    rep_out = capsys.readouterr().out
    assert "NIST compliance report" in rep_out
    rep_text = rep_path.read_text(encoding="utf-8")
    assert "# NIST AI & CAISI Compliance Report (cli_proj)" in rep_text
    assert "| `CAISI Tenet 10 / SP 800-53 AU-9` |" in rep_text

    rc_wit = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "witness", "--output", str(wit_path)]
    )
    assert rc_wit == 0
    wit_out = capsys.readouterr().out
    assert "audit witness" in wit_out
    wit_data = json.loads(wit_path.read_text(encoding="utf-8"))
    assert wit_data["receipt_type"] == "stigmerig.audit.witness.v1"
    assert wit_data["anchor_status"] == "unanchored_local"
    assert wit_data["audit_chain"]["ok"] is True

    # Tamper directly with audit_log and verify CLI `audit witness` returns exit code 1.
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = 1")
            conn.commit()

    rc_bad = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness"])
    assert rc_bad == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["receipt_type"] == "stigmerig.audit.witness.v1"
    assert bad_payload["audit_chain"]["ok"] is False
