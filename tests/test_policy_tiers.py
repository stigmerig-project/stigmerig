"""Hermetic unit tests for declarative solo-to-team policy tiers."""

from __future__ import annotations

import json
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
from stigmerig.mcp_guard import (  # noqa: E402
    AirgapViolation,
    load_guard_config,
    resolve_safe_repo_path,
)
from stigmerig.policy import validate_rig_policy  # noqa: E402
from stigmerig.policy_tiers import (  # noqa: E402
    REQUIRED_WORM_TRIGGERS,
    format_solo_init_chunks,
    resolve_policy_tier,
    verify_worm_triggers_intact,
)


def _run_cli_json(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> tuple[int, dict[str, Any]]:
    rc = cli.main(argv)
    return rc, json.loads(capsys.readouterr().out)


def _read_worm_triggers(audit_db: Path) -> set[str]:
    conn = sqlite3.connect(str(audit_db))
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()
    finally:
        conn.close()
    return {str(row[0]) for row in rows}


def _write_rig(rig_dir: Path, payload: dict[str, Any]) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg = rig_dir / "rig.json"
    cfg.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cfg


def test_zero_knob_init_solo_defaults_and_airgap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Zero-knob init preserves rig.json without policy_tier, WORM triggers, and airgap sentinel."""
    rig_dir = tmp_path / ".stigmerig"
    rc = cli.main(["--rig-dir", str(rig_dir), "init"])
    out_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert rc == 0
    assert 1 <= len(out_lines) <= 3

    raw = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    assert "policy_tier" not in raw
    assert resolve_policy_tier(raw) == "solo"

    rc_g, guide_data = _run_cli_json(capsys, ["--rig-dir", str(rig_dir), "guide", "--json"])
    assert rc_g == 0
    assert guide_data["policy"]["policy_tier"] == "solo"

    assert REQUIRED_WORM_TRIGGERS <= _read_worm_triggers(rig_dir / "audit.db")
    assert verify_worm_triggers_intact(rig_dir) == (True, [])

    secret_dir = tmp_path / "private_notes"
    secret_dir.mkdir()
    (secret_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("airgap\n", encoding="utf-8")
    (secret_dir / "secret.txt").write_text("hidden\n", encoding="utf-8")
    guard = load_guard_config(tmp_path)
    assert "DO_NOT_READ_UNLESS_REQUESTED.md" in guard.sentinel_files
    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(guard, "private_notes/secret.txt")


def test_format_solo_init_chunks_cowan_bounds(tmp_path: Path) -> None:
    """format_solo_init_chunks collapses whitespace, caps hint at 160 chars, and stays <= 3 lines."""
    rig_dir = tmp_path / ".stigmerig"
    no_hint = format_solo_init_chunks(rig_dir, None)
    assert len(no_hint) == 2
    assert all(line.strip() for line in no_hint)

    blank_hint = format_solo_init_chunks(rig_dir, "  \n\t  ")
    assert len(blank_hint) == 2

    long_hint = "Line one\n\tLine   two\r\n" + ("x" * 200)
    with_hint = format_solo_init_chunks(rig_dir, long_hint)
    assert len(with_hint) == 3
    hint_line = with_hint[1]
    assert len(hint_line) <= 160
    assert hint_line.endswith("...")
    assert hint_line.startswith("Line one Line two ")
    assert "\n" not in hint_line and "\t" not in hint_line and "  " not in hint_line


def test_init_no_icm_skips_rig_json_and_keeps_compact_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """stigmerig init --no-icm skips rig.json creation and emits <= 3 non-empty lines."""
    rig_dir = tmp_path / ".stigmerig"
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--no-icm"])
    out_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert rc == 0
    assert len(out_lines) <= 3
    assert not (rig_dir / "rig.json").exists()
    assert (rig_dir / "audit.db").is_file()


def test_legacy_v016_rig_json_compatibility(tmp_path: Path) -> None:
    """Legacy v0.16.0 rig.json without policy_tier resolves solo/team and passes validation."""
    cases = [
        ("solo_cfg", {"version": "0.16.0", "enforce_code_health": True, "max_pending_review": 3}, "solo"),
        ("team_cfg", {"version": "0.16.0", "enforce_code_health": True, "allowed_teams": ["default", "alpha"]}, "team"),
        ("rbac_cfg", {"version": "0.16.0", "enforce_code_health": True, "mcp": {"audit_rbac": True}}, "team"),
    ]
    for name, payload, expected_tier in cases:
        rig_dir = tmp_path / name / ".stigmerig"
        _write_rig(rig_dir, payload)
        assert resolve_policy_tier(payload) == expected_tier
        res = validate_rig_policy(rig_dir)
        assert res["ok"] is True
        assert res["exit_code"] == 0
        assert res["issues"] == []


def test_policy_tier_team_dry_run_and_live_backup_graduation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """policy tier team supports dry-run and live --backup graduation while keeping audit.db intact."""
    rig_dir = tmp_path / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_dir), "init"]) == 0
    capsys.readouterr()

    db = StigmeRigDB(rig_dir)
    db.log_audit(task_id="TSK-1", action="task_created", agent="tester", verification_status="pass")
    before_bytes = (rig_dir / "rig.json").read_bytes()
    before_chain = db.verify_audit_chain_detailed()
    before_triggers = _read_worm_triggers(rig_dir / "audit.db")

    rc_dry, dry_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_dir), "policy", "tier", "team", "--dry-run", "--json"]
    )
    assert rc_dry == 0
    assert dry_res["ok"] is True and dry_res["dry_run"] is True and dry_res["applied"] is False
    assert dry_res["target_tier"] == "team"
    assert dry_res["db_migration_required"] is False
    assert dry_res["worm_triggers_intact"] is True
    assert (rig_dir / "rig.json").read_bytes() == before_bytes

    rc_live, live_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_dir), "policy", "tier", "team", "--backup", "--json"]
    )
    assert rc_live == 0
    assert live_res["ok"] is True and live_res["dry_run"] is False and live_res["applied"] is True
    assert live_res["backup_written"] is True
    assert live_res["target_tier"] == "team"
    assert live_res["db_migration_required"] is False
    assert live_res["worm_triggers_intact"] is True
    assert json.loads((rig_dir / "rig.json.bak").read_text(encoding="utf-8")) == json.loads(
        before_bytes.decode("utf-8")
    )

    after_cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    assert after_cfg["policy_tier"] == "team"
    assert after_cfg["allowed_teams"] == ["default"]
    assert after_cfg["mcp"]["audit_rbac"] is True
    assert set(after_cfg["mcp"]["roles"].keys()) == {"observer", "builder", "verifier", "operator"}
    assert db.verify_audit_chain_detailed() == before_chain
    assert _read_worm_triggers(rig_dir / "audit.db") == before_triggers
    assert REQUIRED_WORM_TRIGGERS <= before_triggers


def test_policy_tier_solo_then_team_and_migrate_backcompat(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """policy tier team overwrites solo policy_tier; policy migrate --to team omits policy_tier."""
    rig_a = tmp_path / "a" / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_a), "init"]) == 0
    capsys.readouterr()

    rc_solo, solo_res = _run_cli_json(capsys, ["--rig-dir", str(rig_a), "policy", "tier", "solo", "--json"])
    assert rc_solo == 0 and solo_res["ok"] is True
    assert json.loads((rig_a / "rig.json").read_text(encoding="utf-8"))["policy_tier"] == "solo"

    rc_team, team_res = _run_cli_json(capsys, ["--rig-dir", str(rig_a), "policy", "tier", "team", "--json"])
    assert rc_team == 0 and team_res["ok"] is True
    assert json.loads((rig_a / "rig.json").read_text(encoding="utf-8"))["policy_tier"] == "team"

    rig_b = tmp_path / "b" / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_b), "init"]) == 0
    capsys.readouterr()
    rc_mig, mig_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_b), "policy", "migrate", "--to", "team", "--apply", "--json"]
    )
    assert rc_mig == 0 and mig_res["ok"] is True
    migrated_cfg = json.loads((rig_b / "rig.json").read_text(encoding="utf-8"))
    assert "policy_tier" not in migrated_cfg
    assert migrated_cfg["allowed_teams"] == ["default"]
    assert migrated_cfg["mcp"]["audit_rbac"] is True


def test_policy_tier_solo_non_destructive_and_missing_rig(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """policy tier solo preserves allowed_teams/mcp.roles; missing rig.json exits 2."""
    rig_a = tmp_path / "existing" / ".stigmerig"
    _write_rig(
        rig_a,
        {
            "enforce_code_health": True,
            "allowed_teams": ["alpha", "beta"],
            "mcp": {"audit_rbac": True, "roles": {"custom": ["stigmerig_guide"]}},
        },
    )
    rc, res = _run_cli_json(capsys, ["--rig-dir", str(rig_a), "policy", "tier", "solo", "--json"])
    assert rc == 0 and res["ok"] is True
    cfg = json.loads((rig_a / "rig.json").read_text(encoding="utf-8"))
    assert cfg["policy_tier"] == "solo"
    assert cfg["allowed_teams"] == ["alpha", "beta"]
    assert cfg["mcp"]["roles"] == {"custom": ["stigmerig_guide"]}

    missing_rig = tmp_path / "missing" / ".stigmerig"
    missing_rig.mkdir(parents=True)
    for tier in ("solo", "team"):
        rc_miss, miss_res = _run_cli_json(
            capsys, ["--rig-dir", str(missing_rig), "policy", "tier", tier, "--json"]
        )
        assert rc_miss == 2
        assert miss_res["ok"] is False
        assert miss_res["error"] == "missing_rig_json"


def test_policy_tier_fails_closed_on_missing_or_corrupt_worm_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Dropped WORM trigger or corrupt audit.db fails closed with worm_triggers_missing and exit 2."""
    rig_dropped = tmp_path / "dropped" / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_dropped), "init"]) == 0
    capsys.readouterr()
    conn = sqlite3.connect(str(rig_dropped / "audit.db"))
    try:
        conn.execute("DROP TRIGGER prevent_audit_delete")
        conn.commit()
    finally:
        conn.close()

    rc_drop, drop_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_dropped), "policy", "tier", "team", "--json"]
    )
    assert rc_drop == 2
    assert drop_res["ok"] is False
    assert drop_res["error"] == "worm_triggers_missing"
    assert drop_res["worm_triggers_intact"] is False

    rig_corrupt = tmp_path / "corrupt" / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_corrupt), "init"]) == 0
    capsys.readouterr()
    (rig_corrupt / "audit.db").write_bytes(b"corrupt-not-sqlite")

    rc_corrupt, corrupt_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_corrupt), "policy", "tier", "team", "--json"]
    )
    assert rc_corrupt == 2
    assert corrupt_res["ok"] is False
    assert corrupt_res["error"] == "worm_triggers_missing"
    assert corrupt_res["worm_triggers_intact"] is False


def test_deferred_enterprise_and_invalid_policy_tier_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Deferred enterprise and invalid policy_tier values fail closed in CLI and validate_rig_policy."""
    rig_cli = tmp_path / "cli" / ".stigmerig"
    assert cli.main(["--rig-dir", str(rig_cli), "init"]) == 0
    capsys.readouterr()

    rc_ent, ent_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_cli), "policy", "tier", "enterprise", "--json"]
    )
    assert rc_ent == 1
    assert ent_res["ok"] is False
    assert ent_res["error"] == "deferred_policy_tier"

    rc_gold, gold_res = _run_cli_json(
        capsys, ["--rig-dir", str(rig_cli), "policy", "tier", "gold", "--json"]
    )
    assert rc_gold == 1
    assert gold_res["ok"] is False
    assert gold_res["error"] == "invalid_policy_tier"

    rig_val = tmp_path / "val" / ".stigmerig"
    _write_rig(rig_val, {"enforce_code_health": True, "policy_tier": "enterprise"})
    val_ent = validate_rig_policy(rig_val)
    assert val_ent["ok"] is False and val_ent["exit_code"] == 1
    assert [i["code"] for i in val_ent["issues"]] == ["deferred_policy_tier"]

    for bad_val in (True, False, "gold"):
        _write_rig(rig_val, {"enforce_code_health": True, "policy_tier": bad_val})
        val_bad = validate_rig_policy(rig_val)
        assert val_bad["ok"] is False and val_bad["exit_code"] == 1
        assert [i["code"] for i in val_bad["issues"]] == ["invalid_policy_tier"]
