"""Cycle 49 tests for enterprise readiness (CAND-05, CAND-03, CAND-14)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from stigmerig.cli import main as cli_main
from stigmerig.policy import (
    build_rbac_migration_preview,
    format_policy_migrate_text,
    migrate_rig_rbac,
    validate_rig_policy,
)
from stigmerig.press import (
    FEDERATED_SNAPSHOT_SCHEMA,
    build_federated_press_digest,
    build_federated_snapshot_v1,
    evaluate_federated_press_strict,
    evaluate_federated_snapshot_exit_code,
)


def _repo_digest(repo_id: str, policy_status: str = "PASS", audit_ok: bool = True) -> dict:
    return {
        "repo_id": repo_id,
        "headline_counts": {"visible_tasks": 3, "epics": 1, "needs_you": 1, "audit_chain_ok": audit_ok},
        "policy_status": policy_status,
        "budget_status": "ok",
        "escalation_posture": {"status": "locked", "policy_lock_configured": True, "require_verified_principal": True},
        "mcp_rbac_deny": 0,
        "journals": [{"epic_id": "EPIC-1", "title": "Core", "counts": {"total": 3, "done": 1, "review": 1, "waiting_human": 0, "blocked": 0}}],
    }


def test_federated_snapshot_v1_canonical_digest_and_exit_codes() -> None:
    fed_ab = build_federated_press_digest([_repo_digest("org/a"), _repo_digest("org/b")])
    fed_ba = build_federated_press_digest([_repo_digest("org/b"), _repo_digest("org/a")])
    # Existing 12-key contract stays intact.
    assert set(fed_ab.keys()) == {
        "schema_version", "tier", "headline_counts", "policy_status",
        "budget_status", "escalation_posture", "mcp_rbac_deny", "repos",
        "top_epics", "truncated_epics", "skipped_repos", "markdown",
    }
    snap_ab = build_federated_snapshot_v1(fed_ab)
    snap_ba = build_federated_snapshot_v1(fed_ba)
    assert snap_ab["snapshot_schema"] == FEDERATED_SNAPSHOT_SCHEMA == "stigmerig.press.federated.v1"
    assert len(snap_ab["snapshot_digest"]) == 64
    assert snap_ab["snapshot_digest"] == snap_ba["snapshot_digest"]
    assert 1 <= len(snap_ab["cowan_chunks"]) <= 4
    assert evaluate_federated_snapshot_exit_code(snap_ab, strict=True) == 0
    assert evaluate_federated_snapshot_exit_code(snap_ab, strict=False) == 0

    # Mutating markdown must not alter snapshot_digest.
    fed_md = {**fed_ab, "markdown": "different markdown"}
    assert build_federated_snapshot_v1(fed_md)["snapshot_digest"] == snap_ab["snapshot_digest"]

    # NaN fails closed (allow_nan=False).
    bad_nan = {**fed_ab, "top_epics": [{"repo_id": "org/a", "epic_id": "E1", "score": float("nan")}]}
    with pytest.raises(ValueError):
        build_federated_snapshot_v1(bad_nan)

    fed_fail = build_federated_press_digest([_repo_digest("org/a"), _repo_digest("org/b", policy_status="FAIL")])
    snap_fail = build_federated_snapshot_v1(fed_fail)
    assert snap_fail["snapshot_digest"] != snap_ab["snapshot_digest"]
    assert evaluate_federated_snapshot_exit_code(snap_fail, strict=True) == 1
    assert evaluate_federated_press_strict(fed_fail, strict=True) == 1

    fed_empty = build_federated_press_digest([])
    snap_empty = build_federated_snapshot_v1(fed_empty)
    assert evaluate_federated_snapshot_exit_code(snap_empty, strict=True) == 2
    assert evaluate_federated_snapshot_exit_code("bad", strict=True) == 2
    assert evaluate_federated_press_strict(fed_empty, strict=True) == 1

    # Partial skipped_repos fails closed with exit 1 under --snapshot --strict.
    fed_partial = build_federated_press_digest(
        [_repo_digest("org/a")],
        skipped_repos=[{"rig_dir": "missing/.stigmerig", "reason": "rig_dir_missing"}],
    )
    assert evaluate_federated_snapshot_exit_code(build_federated_snapshot_v1(fed_partial), strict=True) == 1
    assert evaluate_federated_snapshot_exit_code(build_federated_snapshot_v1(fed_partial), strict=False) == 0


def test_policy_migrate_dry_run_apply_lock_and_symlink_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    cfg = rig_dir / "rig.json"
    original = json.dumps({"enforce_code_health": True}, indent=2) + "\n"
    cfg.write_text(original, encoding="utf-8")

    preview = build_rbac_migration_preview(rig_dir, target_profile="team", teams=("default", "platform"), include_witness_anchor=True)
    assert preview["ok"] is True
    assert preview["dry_run"] is True
    assert preview["applied"] is False
    assert "_internal" not in preview
    assert len(preview["cowan_summary"]) <= 4
    assert "dist/audit_witness.json" in preview["witness_anchor_steps"][0]
    assert cfg.read_text(encoding="utf-8") == original

    with pytest.raises(ValueError, match="bare string"):
        build_rbac_migration_preview(rig_dir, target_profile="team", teams="platform")  # type: ignore[arg-type]

    rc_dry = cli_main(["--rig-dir", str(rig_dir), "policy", "migrate", "--to", "team", "--teams", "default,platform", "--json"])
    assert rc_dry == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["dry_run"] is True
    assert cfg.read_text(encoding="utf-8") == original

    # Corrupt policy.lock.json must fail dry-run before touching rig.json.
    lock = rig_dir / "policy.lock.json"
    lock.write_text("{corrupt", encoding="utf-8")
    lock_fail = build_rbac_migration_preview(rig_dir, target_profile="team")
    assert lock_fail["ok"] is False
    assert "FAIL" in format_policy_migrate_text(lock_fail)
    lock.unlink()

    applied = migrate_rig_rbac(rig_dir, target_profile="team", teams=("default", "platform"), apply=True, backup=True)
    assert applied["ok"] is True
    assert applied["dry_run"] is False
    assert applied["applied"] is True
    assert (rig_dir / "rig.json.bak").is_file()
    assert validate_rig_policy(rig_dir, strict=True)["ok"] is True
    written = json.loads(cfg.read_text(encoding="utf-8"))
    assert set(written["mcp"]["roles"]) == {"observer", "builder", "verifier", "operator"}
    assert written["allowed_teams"] == ["default", "platform"]

    # Subsequent dry-run notes preserved teams and roles.
    rerun = build_rbac_migration_preview(rig_dir, target_profile="team", teams=("other",))
    assert "teams=preserved" in rerun["cowan_summary"][0]
    assert "roles=preserved" in rerun["cowan_summary"][1]

    # Symlink refusal.
    monkeypatch.setattr("stigmerig.policy._is_reparse_link", lambda p: Path(p) == cfg)
    blocked = build_rbac_migration_preview(rig_dir, target_profile="team")
    assert blocked["ok"] is False
    assert blocked["exit_code"] == 2
    assert "FAIL" in format_policy_migrate_text(blocked)


def test_ci_signed_witness_recipe_doc_hardened() -> None:
    doc = Path(__file__).resolve().parents[1] / "docs" / "CI_SIGNED_WITNESS_RECIPE.md"
    assert doc.is_file()
    text = doc.read_text(encoding="utf-8")
    assert "dist/audit_witness.json" in text
    assert ".stigmerig/audit_witness.json" not in text
    assert "GNUPGHOME" in text
    assert "GITHUB_RUN_ATTEMPT" in text
    assert "dist/governance_bundle.manifest.json" in text
    assert "--snapshot" in text
    assert "--rig-dir repos/api/.stigmerig" in text
