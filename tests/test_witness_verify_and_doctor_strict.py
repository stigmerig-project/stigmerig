"""Hermetic unit tests for TASK-18 git-tag witness anchoring/verification and doctor --strict."""

from __future__ import annotations

import json
import shutil
import contextlib
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.nist_report import (  # noqa: E402
    anchor_witness_to_git_tag,
    build_audit_witness,
    validate_witness_tag_name,
    verify_audit_witness,
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.fixture(scope="module")
def _witness_rig_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("witness_rig_tpl") / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Witness")
    _git(repo, "config", "user.email", "witness@example.local")
    _git(repo, "config", "tag.gpgSign", "false")
    _git(repo, "config", "commit.gpgSign", "false")
    _git(repo, "commit", "--allow-empty", "--no-gpg-sign", "-m", "init")
    rig = StigmeRigDB(rig_dir=repo / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.log_audit("TSK-WIT-1", "verify", "agent-1", "verified", payload="ok")
    for db_path in (rig.queue_db_path, rig.audit_db_path):
        with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    return repo


def _init_git_repo_with_rig(repo: Path, template_repo: Path) -> StigmeRigDB:
    shutil.copytree(template_repo, repo)
    return StigmeRigDB(rig_dir=repo / ".stigmerig")


def test_validate_witness_tag_name_accepts_valid_and_rejects_unsafe() -> None:
    """validate_witness_tag_name allows clean refs and rejects traversal, .lock, spaces, and controls."""
    assert validate_witness_tag_name("witness/2026-12-18") == "witness/2026-12-18"
    assert validate_witness_tag_name("audit-v1.0") == "audit-v1.0"

    invalid_names = [
        "",
        "-leading-dash",
        "--upload-pack=evil",
        "witness/..bad",
        "a..b",
        "witness//v1",
        "witness/.hidden",
        "witness/",
        "witness.",
        "witness.lock",
        "witness/head.lock",
        "witness/audit.lock/v1",
        "witness space",
        "witness\x00null",
        "witness\nnewline",
        "witness\x1besc",
    ]
    for bad in invalid_names:
        with pytest.raises(ValueError):
            validate_witness_tag_name(bad)


def test_anchor_witness_to_git_tag_binds_digest_and_forbids_overwrite(
    tmp_path: Path, _witness_rig_template: Path
) -> None:
    """anchor_witness_to_git_tag creates an annotated tag binding digests and rejects duplicates."""
    repo = tmp_path / "repo_anchor"
    rig = _init_git_repo_with_rig(repo, _witness_rig_template)
    witness = build_audit_witness(rig.rig_dir)
    chain = witness["audit_chain"]

    anchored = anchor_witness_to_git_tag(rig.rig_dir, witness, "witness/2026-12-18")

    assert anchored["anchor_status"] == "anchored_git_tag"
    assert anchored["anchor"]["kind"] == "git_tag"
    assert anchored["anchor"]["ref"] == "witness/2026-12-18"
    assert anchored["anchor"]["signed"] is False
    assert anchored["anchor"]["tag_oid"]

    cat = _git(repo, "cat-file", "tag", "witness/2026-12-18").stdout
    annotation = json.loads(cat.split("\n\n", 1)[1].strip())
    assert annotation["receipt_type"] == "stigmerig.audit.witness.v1"
    assert annotation["merkle_root"] == chain["merkle_root"]
    assert annotation["head_hash"] == chain["head_hash"]
    assert annotation["entries"] == chain["entries"]

    with pytest.raises(RuntimeError, match="already exists"):
        anchor_witness_to_git_tag(rig.rig_dir, witness, "witness/2026-12-18")


def test_verify_audit_witness_live_prefix_and_fail_closed_cases(tmp_path: Path, _witness_rig_template: Path) -> None:
    """verify_audit_witness passes on matching/prefix-only DBs and fails closed on tampering or bad anchors."""
    repo = tmp_path / "repo_verify"
    rig = _init_git_repo_with_rig(repo, _witness_rig_template)
    rig.log_audit("TSK-WIT-1B", "verify_step", "agent-1", "verified", payload="ok-2")

    raw_witness = build_audit_witness(rig.rig_dir)
    assert raw_witness["audit_chain"]["entries"] == 2
    anchored = anchor_witness_to_git_tag(rig.rig_dir, raw_witness, "witness/v1")

    # 1. Exact live match with valid git-tag anchor.
    ok_exact = verify_audit_witness(rig.rig_dir, anchored)
    assert ok_exact["ok"] is True
    assert ok_exact["prefix_only"] is False
    assert ok_exact["anchor_verified"] is True
    assert ok_exact["anchor"] == "git_tag:witness/v1"

    # 2. Tampered merkle_root at matching entry count fails closed.
    tampered_merkle: Dict[str, Any] = json.loads(json.dumps(anchored))
    orig_root = tampered_merkle["audit_chain"]["merkle_root"]
    tampered_merkle["audit_chain"]["merkle_root"] = ("0" if orig_root[0] != "0" else "1") + orig_root[1:]
    bad_merkle = verify_audit_witness(rig.rig_dir, tampered_merkle)
    assert bad_merkle["ok"] is False

    # 3. Missing git tag fails closed.
    missing_tag: Dict[str, Any] = json.loads(json.dumps(anchored))
    missing_tag["anchor"]["ref"] = "witness/does-not-exist"
    bad_missing = verify_audit_witness(rig.rig_dir, missing_tag)
    assert bad_missing["ok"] is False
    assert bad_missing["anchor_verified"] is False

    # 4. Mismatched git tag annotation fails closed.
    mismatch_payload = json.dumps({"merkle_root": "f" * 64})
    _git(repo, "tag", "-a", "witness/mismatch", "-m", mismatch_payload)
    mismatched_tag: Dict[str, Any] = json.loads(json.dumps(anchored))
    mismatched_tag["anchor"]["ref"] = "witness/mismatch"
    bad_mismatch = verify_audit_witness(rig.rig_dir, mismatched_tag)
    assert bad_mismatch["ok"] is False
    assert bad_mismatch["anchor_verified"] is False

    # 5. Invalid receipt schema fails closed.
    bad_schema_1 = verify_audit_witness(rig.rig_dir, {"receipt_type": "wrong.type"})
    assert bad_schema_1["ok"] is False
    bad_schema_2: Dict[str, Any] = json.loads(json.dumps(anchored))
    bad_schema_2["audit_chain"]["entries"] = True
    assert verify_audit_witness(rig.rig_dir, bad_schema_2)["ok"] is False
    bad_schema_3: Dict[str, Any] = json.loads(json.dumps(anchored))
    bad_schema_3["audit_chain"]["merkle_root"] = "not-sha256"
    assert verify_audit_witness(rig.rig_dir, bad_schema_3)["ok"] is False

    # 6. Appending a new audit entry after witnessing returns prefix_only=True and ok=True.
    rig.log_audit("TSK-WIT-2", "follow_up", "agent-1", "verified", payload="step-2")
    ok_prefix = verify_audit_witness(rig.rig_dir, anchored)
    assert ok_prefix["ok"] is True
    assert ok_prefix["prefix_only"] is True
    assert ok_prefix["anchor_verified"] is True
    assert ok_prefix["live_entries"] == ok_prefix["entries"] + 1

    # 7. Shrunk audit.db (e.g. rollback to an earlier valid snapshot with fewer entries) fails closed.
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        conn.execute("DROP TRIGGER IF EXISTS prevent_audit_delete")
        conn.execute("DELETE FROM audit_log WHERE id > 1")
        conn.execute("UPDATE sqlite_sequence SET seq = 1 WHERE name = 'audit_log'")
        conn.commit()
    shrunk_res = verify_audit_witness(rig.rig_dir, anchored)
    assert shrunk_res["ok"] is False
    assert "shrank" in shrunk_res["message"]


def test_cli_audit_witness_anchor_verify_and_tamper(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], _witness_rig_template: Path
) -> None:
    """CLI audit witness --anchor-git-tag and --verify exit 0, and tampered wit.json exits 1."""
    repo = tmp_path / "repo_cli"
    rig = _init_git_repo_with_rig(repo, _witness_rig_template)
    wit_path = repo / "wit.json"

    rc_anchor = cli.main(
        [
            "--rig-dir",
            str(rig.rig_dir),
            "audit",
            "witness",
            "--anchor-git-tag",
            "w1",
            "--output",
            str(wit_path),
        ]
    )
    assert rc_anchor == 0
    capsys.readouterr()

    wit_data = json.loads(wit_path.read_text(encoding="utf-8"))
    assert wit_data["anchor_status"] == "anchored_git_tag"
    assert wit_data["anchor"]["ref"] == "w1"
    assert wit_data["anchor"]["signed"] is False

    rc_verify = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(wit_path)]
    )
    assert rc_verify == 0
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["ok"] is True
    assert verify_payload["anchor_verified"] is True

    # Tamper witness receipt JSON on disk and re-verify.
    orig_root = wit_data["audit_chain"]["merkle_root"]
    wit_data["audit_chain"]["merkle_root"] = ("a" if orig_root[0] != "a" else "b") + orig_root[1:]
    wit_path.write_text(json.dumps(wit_data, indent=2), encoding="utf-8")

    rc_tampered = cli.main(
        ["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(wit_path)]
    )
    assert rc_tampered == 1
    tampered_payload = json.loads(capsys.readouterr().out)
    assert tampered_payload["ok"] is False


def test_cli_doctor_strict_healthy_vs_warnings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI doctor --strict exits 0 on healthy rig and 1 on warnings, while plain doctor exits 0 on warnings."""
    rig_dir = tmp_path / "doc_proj" / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    capsys.readouterr()

    # Healthy rig passes under both plain and --strict.
    assert cli.main(["--rig-dir", str(rig_dir), "doctor", "--strict"]) == 0
    assert "[VERDICT] status=healthy" in capsys.readouterr().out

    # Warning 1: expired working lease -> plain doctor exits 0, doctor --strict exits 1.
    db = StigmeRigDB(rig_dir=rig_dir)
    db.create_task("TSK-DOC-1", "Lease check task")
    assert db.claim_task("TSK-DOC-1", agent="worker-1") is True
    with contextlib.closing(sqlite3.connect(str(db.queue_db_path))) as conn:
        conn.execute("UPDATE tasks SET lease_until = '2020-01-01T00:00:00Z' WHERE id = 'TSK-DOC-1'")
        conn.commit()

    assert cli.main(["--rig-dir", str(rig_dir), "doctor"]) == 0
    plain_lease_out = capsys.readouterr().out
    assert "[VERDICT] status=warn" in plain_lease_out

    assert cli.main(["--rig-dir", str(rig_dir), "doctor", "--strict"]) == 1
    strict_lease_out = capsys.readouterr().out
    assert "[VERDICT] status=warn" in strict_lease_out

    # Warning 2: missing rig.json -> plain doctor exits 0, doctor --strict exits 1.
    rig_dir_missing_cfg = tmp_path / "doc_missing_cfg" / ".stigmerig"
    assert cli.main(["init", "--profile", "solo", "--path", str(rig_dir_missing_cfg)]) == 0
    (rig_dir_missing_cfg / "rig.json").unlink()
    capsys.readouterr()

    assert cli.main(["--rig-dir", str(rig_dir_missing_cfg), "doctor"]) == 0
    assert "[VERDICT] status=warn" in capsys.readouterr().out

    assert cli.main(["--rig-dir", str(rig_dir_missing_cfg), "doctor", "--strict"]) == 1
    assert "[VERDICT] status=warn" in capsys.readouterr().out
