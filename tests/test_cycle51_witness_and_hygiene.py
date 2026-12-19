"""Cycle 51 tests for federated witness posture, --min-repos, .git link guard, hardened readers, and guide sync."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from stigmerig.cli import main as cli_main
from stigmerig.cli_dispatch import _read_press_repo_id
from stigmerig.db_helpers import GENESIS_HASH
from stigmerig.guide import GUIDE_TOPICS
from stigmerig.nist_report import verify_audit_witness
from stigmerig.press import (
    build_federated_press_digest,
    build_federated_snapshot_v1,
    evaluate_federated_snapshot_exit_code,
)
from stigmerig.traps_config import _MAX_RIG_JSON_BYTES, load_rig_config


def _repo(repo_id: str) -> dict:
    return {
        "repo_id": repo_id,
        "headline_counts": {"visible_tasks": 1, "epics": 0, "needs_you": 0, "audit_chain_ok": True},
        "policy_status": "PASS",
        "budget_status": "ok",
        "escalation_posture": {"status": "locked", "policy_lock_configured": True, "require_verified_principal": True},
        "mcp_rbac_deny": 0,
        "journals": [],
    }


def test_federated_snapshot_witness_posture_and_min_repos() -> None:
    fed = build_federated_press_digest([_repo("org/a"), _repo("org/b")])
    snap = build_federated_snapshot_v1(
        fed,
        witness_postures={
            "org/a": {"status": "signed_git_tag", "anchor_signed": True},
            "org/b": {"status": "unanchored_local", "anchor_signed": False},
        },
    )
    by_id = {r["repo_id"]: r for r in snap["repos"]}
    assert by_id["org/a"]["witness_status"] == "signed_git_tag"
    assert by_id["org/a"]["anchor_signed"] is True
    assert by_id["org/b"]["witness_status"] == "unanchored_local"
    assert by_id["org/b"]["anchor_signed"] is False

    assert evaluate_federated_snapshot_exit_code(snap, strict=True, min_repos=2) == 0
    assert evaluate_federated_snapshot_exit_code(snap, strict=True, min_repos=3) == 1
    assert evaluate_federated_snapshot_exit_code(snap, strict=False, min_repos=3) == 0
    snap_invalid_w = build_federated_snapshot_v1(fed, witness_postures={"org/a": {"status": "invalid"}})
    assert evaluate_federated_snapshot_exit_code(snap_invalid_w, strict=True) == 1
    with pytest.raises(ValueError, match="positive integer"):
        evaluate_federated_snapshot_exit_code(snap, strict=True, min_repos=0)
    with pytest.raises(ValueError, match="positive integer"):
        evaluate_federated_snapshot_exit_code(snap, strict=True, min_repos=True)  # type: ignore[arg-type]


def test_cli_press_min_repos_validation(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    rig.mkdir()
    assert cli_main(["--rig-dir", str(rig), "press", "--federate", str(rig), "--min-repos", "2"]) == 1
    assert cli_main(["--rig-dir", str(rig), "press", "--federate", str(rig), "--snapshot", "--min-repos", "0"]) == 1


def test_verify_audit_witness_blocks_symlinked_git_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    witness = {
        "schema_version": 1,
        "receipt_type": "stigmerig.audit.witness.v1",
        "audit_chain": {"ok": True, "entries": 1, "merkle_root": GENESIS_HASH, "head_hash": GENESIS_HASH},
    }
    monkeypatch.setattr(
        "stigmerig.nist_report._is_reparse_link",
        lambda p: Path(p) == git_dir.resolve(),
    )
    res = verify_audit_witness(rig_dir, witness)
    assert res["ok"] is False
    assert ".git" in res["message"]


def test_load_rig_config_and_press_repo_id_hardened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    cfg = rig_dir / "rig.json"
    cfg.write_bytes(b" " * (_MAX_RIG_JSON_BYTES + 1))
    with pytest.raises(ValueError, match="Oversized|oversized"):
        load_rig_config(rig_dir)
    with pytest.raises(ValueError):
        _read_press_repo_id(rig_dir)

    cfg.write_text(("[" * 1500) + "0" + ("]" * 1500), encoding="utf-8")
    with pytest.raises(ValueError):
        load_rig_config(rig_dir)
    with pytest.raises(ValueError):
        _read_press_repo_id(rig_dir)

    cfg.write_text(json.dumps({"repo_id": "acme/core"}), encoding="utf-8")
    assert _read_press_repo_id(rig_dir) == "acme/core"

    monkeypatch.setattr("stigmerig.db_helpers._is_reparse_link", lambda p: Path(p) == cfg)
    with pytest.raises(ValueError, match="symlink|junction"):
        _read_press_repo_id(rig_dir)


def test_guide_topics_sync_policy_migrate_and_press_snapshot() -> None:
    assert any("policy migrate" in c for c in GUIDE_TOPICS["policy"]["commands"])
    assert "--to" in GUIDE_TOPICS["policy"]["flags"]
    assert any("--snapshot" in c for c in GUIDE_TOPICS["press"]["commands"])
    assert "--min-repos" in GUIDE_TOPICS["press"]["flags"]
    assert "2" in GUIDE_TOPICS["press"]["exit_codes"]
