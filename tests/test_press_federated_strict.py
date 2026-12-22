"""Hermetic unit tests for Cycle 22 Track A: federated Press --strict mode and guide sync."""

from __future__ import annotations

import json
import contextlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import apply_rig_profile, estimate_text_tokens
from stigmerig.guide import GUIDE_TOPICS, render_guide
from stigmerig.press import evaluate_federated_press_strict


def _init_rig(base: Path, name: str, *, profile: str | None = "solo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    if profile is not None:
        apply_rig_profile(rig.rig_dir, profile)
    return rig


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _tamper_audit_chain(rig: StigmeRigDB) -> None:
    rig.log_audit("TSK-AUD-1", "create", "agent-a", "verified", payload="first")
    rig.log_audit("TSK-AUD-2", "review", "agent-a", "verified", payload="second")
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET previous_hash = ? WHERE id = 2", ("0" * 64,))
            conn.commit()


def _healthy_digest() -> dict[str, Any]:
    return {
        "policy_status": "PASS",
        "headline_counts": {
            "total_repos": 2,
            "total_visible_tasks": 4,
            "total_needs_you": 1,
            "all_audit_chains_ok": True,
        },
        "repos": [
            {"repo_id": "org/a", "policy_status": "PASS", "audit_chain_ok": True},
            {"repo_id": "org/b", "policy_status": "WARN", "audit_chain_ok": True},
        ],
    }


def test_federated_press_default_non_strict_exits_zero_with_exact_schema(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Default (strict=False) exits 0 on mixed PASS+FAIL and broken audit with exact JSON/markdown schema."""
    rig_ok = _init_rig(tmp_path, "rig_ok", profile="solo")
    rig_ok.create_task("EP-A1", "Alpha Epic", tags="epic")
    rig_ok.create_task("TSK-A1", "Alpha Task", parent_id="EP-A1")

    rig_bad = _init_rig(tmp_path, "rig_bad", profile=None)
    _tamper_audit_chain(rig_bad)
    rig_bad.create_task("EP-B1", "Beta Epic", tags="epic")

    base_argv = [
        "--rig-dir", str(rig_ok.rig_dir), "press", "--scope", "front_page",
        "--federate", str(rig_ok.rig_dir), "--federate", str(rig_bad.rig_dir),
    ]
    rc_json, out_json, err_json = _run_cli(capsys, [*base_argv, "--format", "json"])
    assert rc_json == 0, err_json
    assert err_json == ""
    payload = json.loads(out_json)
    assert set(payload.keys()) == {
        "schema_version", "tier", "headline_counts", "policy_status",
        "budget_status", "escalation_posture", "mcp_rbac_deny", "repos", "top_epics",
        "truncated_epics", "skipped_repos", "markdown",
    }
    assert set(payload["headline_counts"].keys()) == {
        "total_repos", "total_visible_tasks", "total_needs_you", "all_audit_chains_ok",
    }
    assert payload["policy_status"] == "FAIL"
    assert payload["headline_counts"]["all_audit_chains_ok"] is False

    rc_md, out_md, err_md = _run_cli(capsys, [*base_argv, "--format", "markdown"])
    assert rc_md == 0, err_md
    assert out_md.startswith("# Federated Front Page")
    assert "Policy: `FAIL`" in out_md
    assert "Audit Chains OK: `False`" in out_md


def test_federated_press_strict_healthy_rigs_exits_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All federated rigs healthy (PASS, audit_chain_ok=True) + --strict exits 0 and preserves headline_counts."""
    rig_a = _init_rig(tmp_path, "healthy_a", profile="solo")
    rig_a.create_task("EP-A1", "Alpha Epic", tags="epic")
    rig_a.create_task("TSK-A1", "Alpha Task", parent_id="EP-A1")

    rig_b = _init_rig(tmp_path, "healthy_b", profile="enterprise")
    rig_b.create_task("EP-B1", "Beta Epic", tags="epic")
    rig_b.create_task("TSK-B1", "Beta Task", parent_id="EP-B1")

    base_argv = [
        "--rig-dir", str(rig_a.rig_dir), "press", "--scope", "front_page",
        "--federate", str(rig_a.rig_dir), "--federate", str(rig_b.rig_dir),
    ]
    rc_relaxed, out_relaxed, err_relaxed = _run_cli(capsys, [*base_argv, "--format", "json"])
    assert rc_relaxed == 0, err_relaxed
    relaxed_payload = json.loads(out_relaxed)

    rc_strict, out_strict, err_strict = _run_cli(capsys, [*base_argv, "--strict", "--format", "json"])
    assert rc_strict == 0, err_strict
    assert err_strict == ""
    strict_payload = json.loads(out_strict)
    assert strict_payload["policy_status"] == "PASS"
    assert strict_payload["headline_counts"] == relaxed_payload["headline_counts"]
    assert strict_payload["headline_counts"]["all_audit_chains_ok"] is True


def test_federated_press_strict_warn_policy_healthy_audit_exits_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Policy WARN + audit_chain_ok=True + --strict exits 0."""
    rig_warn = _init_rig(tmp_path, "warn_rig", profile="solo")
    cfg = json.loads((rig_warn.rig_dir / "rig.json").read_text(encoding="utf-8"))
    cfg["enforce_code_health"] = False
    (rig_warn.rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    rig_warn.create_task("EP-W1", "Warn Epic", tags="epic")

    rc, out, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(rig_warn.rig_dir), "press",
            "--federate", str(rig_warn.rig_dir), "--strict", "--format", "json",
        ],
    )
    assert rc == 0, err
    assert err == ""
    payload = json.loads(out)
    assert payload["policy_status"] == "WARN"
    assert payload["headline_counts"]["all_audit_chains_ok"] is True


def test_federated_press_strict_policy_fail_exits_one(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Any federated rig with policy_status == FAIL (missing or invalid rig.json policy) + --strict exits 1 cleanly."""
    rig_pass = _init_rig(tmp_path, "pass_rig", profile="solo")
    rig_missing_cfg = _init_rig(tmp_path, "missing_cfg_rig", profile=None)
    rig_bad_cfg = _init_rig(tmp_path, "bad_cfg_rig", profile=None)
    (rig_bad_cfg.rig_dir / "rig.json").write_text(
        json.dumps({"plan_review": {"independence_mode": "invalid_mode"}}),
        encoding="utf-8",
    )

    for failing_rig in (rig_missing_cfg, rig_bad_cfg):
        rc, out, err = _run_cli(
            capsys,
            [
                "--rig-dir", str(rig_pass.rig_dir), "press",
                "--federate", str(rig_pass.rig_dir), "--federate", str(failing_rig.rig_dir),
                "--strict", "--format", "json",
            ],
        )
        assert rc == 1
        assert err == ""
        payload = json.loads(out)
        assert payload["policy_status"] == "FAIL"
        assert len(payload["repos"]) == 2


def test_federated_press_strict_tampered_audit_with_pass_policy_exits_one(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Tampered audit (audit_chain_ok is False) while policy_status == PASS + --strict exits 1."""
    rig_clean = _init_rig(tmp_path, "clean_rig", profile="solo")
    rig_tampered = _init_rig(tmp_path, "tampered_rig", profile="solo")
    _tamper_audit_chain(rig_tampered)

    rc, out, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(rig_clean.rig_dir), "press",
            "--federate", str(rig_clean.rig_dir), "--federate", str(rig_tampered.rig_dir),
            "--strict", "--format", "json",
        ],
    )
    assert rc == 1
    assert err == ""
    payload = json.loads(out)
    assert payload["policy_status"] == "PASS"
    assert payload["headline_counts"]["all_audit_chains_ok"] is False
    assert [(r["repo_id"], r["policy_status"], r["audit_chain_ok"]) for r in payload["repos"]] == [
        ("clean_rig", "PASS", True),
        ("tampered_rig", "PASS", False),
    ]


def test_federated_press_strict_all_skipped_rigs_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All --federate rigs skipped (missing, uninitialized, Restricted, sentinel) + --strict exits 1."""
    anchor_rig = _init_rig(tmp_path, "anchor_rig", profile="solo")
    missing_rig = tmp_path / "does_not_exist" / ".stigmerig"
    uninit_rig = tmp_path / "uninit_repo" / ".stigmerig"
    uninit_rig.mkdir(parents=True)
    restricted_rig = _init_rig(tmp_path, "Restricted", profile="solo")

    sentinel_root = tmp_path / "vault_root"
    sentinel_rig = _init_rig(sentinel_root, "guarded_sub", profile="solo")
    (sentinel_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel", encoding="utf-8")

    rc, out, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(anchor_rig.rig_dir), "press",
            "--federate", str(missing_rig),
            "--federate", str(uninit_rig),
            "--federate", str(restricted_rig.rig_dir),
            "--federate", str(sentinel_rig.rig_dir),
            "--strict", "--format", "json",
        ],
    )
    assert rc == 1
    assert err == ""
    payload = json.loads(out)
    assert payload["repos"] == []
    assert payload["policy_status"] == "FAIL"
    assert payload["headline_counts"]["all_audit_chains_ok"] is False
    assert len(payload["skipped_repos"]) == 4


def test_evaluate_federated_press_strict_defensive_cases() -> None:
    """evaluate_federated_press_strict fails closed on malformed/degraded digests when strict=True."""
    healthy = _healthy_digest()
    assert evaluate_federated_press_strict(healthy, strict=True) == 0
    assert evaluate_federated_press_strict(healthy, strict=False) == 0

    bad_cases: list[dict[str, Any]] = [
        {k: v for k, v in _healthy_digest().items() if k != "policy_status"},
        {**_healthy_digest(), "policy_status": "BOGUS"},
        {k: v for k, v in _healthy_digest().items() if k != "headline_counts"},
        {**_healthy_digest(), "headline_counts": {**_healthy_digest()["headline_counts"], "all_audit_chains_ok": None}},
        {**_healthy_digest(), "headline_counts": {**_healthy_digest()["headline_counts"], "all_audit_chains_ok": False}},
        {**_healthy_digest(), "repos": []},
        {**_healthy_digest(), "repos": [{"repo_id": "org/a", "policy_status": "FAIL", "audit_chain_ok": True}]},
        {**_healthy_digest(), "repos": [{"repo_id": "org/a", "policy_status": "PASS", "audit_chain_ok": False}]},
    ]
    for bad_digest in bad_cases:
        assert evaluate_federated_press_strict(bad_digest, strict=True) == 1
        assert evaluate_federated_press_strict(bad_digest, strict=False) == 0


def test_cli_press_strict_without_federate_rejected(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """press --strict and press --scope front_page --strict without --federate exit 1 with stderr error."""
    rig = _init_rig(tmp_path, "local_rig", profile="solo")

    for extra_args in (["--strict"], ["--scope", "front_page", "--strict"]):
        rc, out, err = _run_cli(capsys, ["--rig-dir", str(rig.rig_dir), "press", *extra_args])
        assert rc == 1
        assert out == ""
        assert "--strict requires --federate on press" in err


def test_federated_press_strict_markdown_failure_format(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Markdown format with --federate ... --strict on failure exits 1 and starts with '# Federated Front Page'."""
    rig_ok = _init_rig(tmp_path, "md_ok", profile="solo")
    rig_fail = _init_rig(tmp_path, "md_fail", profile=None)

    rc, out, err = _run_cli(
        capsys,
        [
            "--rig-dir", str(rig_ok.rig_dir), "press",
            "--federate", str(rig_ok.rig_dir), "--federate", str(rig_fail.rig_dir),
            "--strict", "--format", "markdown",
        ],
    )
    assert rc == 1
    assert err == ""
    assert out.startswith("# Federated Front Page")
    assert "Policy: `FAIL`" in out


def test_guide_press_strict_and_mcp_sync(tmp_path: Path) -> None:
    """GUIDE_TOPICS press/mcp reflect --strict and 34 tools while L1 guide stays <= 250 tokens."""
    assert "--strict" in GUIDE_TOPICS["press"]["flags"]
    assert "stigmerig press --federate <rig_dir> --strict" in GUIDE_TOPICS["press"]["commands"]
    assert "34" in GUIDE_TOPICS["mcp"]["summary"]

    rig_dir = tmp_path / "guide_rig" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_guide = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_guide)["estimated_tokens_composite"] <= 250
