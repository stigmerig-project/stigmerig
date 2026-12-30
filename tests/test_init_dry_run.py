"""Hermetic unit tests for `stigmerig init --dry-run [--json]`."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.db import estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402


def _run_init_json(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> tuple[int, dict[str, Any]]:
    rc = cli.main(argv)
    captured = capsys.readouterr()
    return rc, json.loads(captured.out)


def _snapshot_stat(rig_dir: Path) -> tuple[bytes, int, int]:
    return (
        (rig_dir / "rig.json").read_bytes(),
        (rig_dir / "queue.db").stat().st_mtime_ns,
        (rig_dir / "audit.db").stat().st_mtime_ns,
    )


def _write_rig_json(rig_dir: Path, payload: Any) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg = rig_dir / "rig.json"
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2) + "\n"
    cfg.write_text(text, encoding="utf-8")
    return cfg


def test_init_dry_run_zero_write_on_empty_workspace(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 1: Empty tmp_path stays untouched on --dry-run --json and plain-text --dry-run."""
    rig_dir = tmp_path / ".stigmerig"
    rc_json, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc_json == 0
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["initialized"] is False
    assert payload["profile"] == "enterprise"
    assert payload["current_profile_guess"] == "none"
    assert payload["icm_action"] == "create_agents_md"
    assert payload["would_create"] == [
        ".stigmerig",
        ".stigmerig/tasks/",
        ".stigmerig/queue.db",
        ".stigmerig/audit.db",
        ".stigmerig/Task_Board.md",
        ".stigmerig/rig.json",
        "AGENTS.md",
        "CONTEXT.md",
    ]
    assert all("\\" not in item for item in payload["would_create"])

    rc_text = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run"])
    assert rc_text == 0
    out_text = capsys.readouterr().out
    assert "Init Dry Run: none -> enterprise" in out_text
    assert "icm=create_agents_md" in out_text

    assert not rig_dir.exists()
    for name in ("queue.db", "audit.db", "rig.json", "Task_Board.md"):
        assert not (rig_dir / name).exists()
    assert not (tmp_path / "AGENTS.md").exists()
    assert not (tmp_path / "CONTEXT.md").exists()
    assert list(tmp_path.rglob("*")) == []


def test_init_dry_run_profile_graduation_and_idempotency(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 2: solo -> team -> enterprise graduation previews only missing keys with zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    (tmp_path / "AGENTS.md").write_text("# Workspace Agents\n", encoding="utf-8")
    assert cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "solo"]) == 0
    capsys.readouterr()

    snap_solo = _snapshot_stat(rig_dir)
    rc_team, p_team = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "team", "--dry-run", "--json"]
    )
    assert rc_team == 0
    assert p_team["would_create"] == []
    assert p_team["current_profile_guess"] == "solo"
    assert p_team["rig_json_additions"] == {
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    }
    assert p_team["rig_json_changes"] == {}
    assert _snapshot_stat(rig_dir) == snap_solo

    assert cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "team"]) == 0
    capsys.readouterr()
    snap_team = _snapshot_stat(rig_dir)
    rc_ent, p_ent = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc_ent == 0
    assert p_ent["would_create"] == []
    assert p_ent["current_profile_guess"] == "team"
    assert p_ent["rig_json_additions"] == {
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    }
    assert p_ent["rig_json_changes"] == {}
    assert _snapshot_stat(rig_dir) == snap_team

    assert cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"]) == 0
    capsys.readouterr()
    snap_ent = _snapshot_stat(rig_dir)
    rc_idem, p_idem = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc_idem == 0
    assert p_idem["would_create"] == []
    assert p_idem["current_profile_guess"] == "enterprise"
    assert p_idem["rig_json_additions"] == {}
    assert p_idem["rig_json_changes"] == {}
    assert _snapshot_stat(rig_dir) == snap_ent


@pytest.mark.parametrize(
    ("raw_val", "expected_from"),
    [(False, False), ("yes", "<non_bool>")],
)
def test_init_dry_run_enforce_code_health_changes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    raw_val: Any,
    expected_from: Any,
) -> None:
    """Case 3: enforce_code_health False or non-bool reports expected changes without writing."""
    rig_dir = tmp_path / ".stigmerig"
    cfg = _write_rig_json(rig_dir, {"enforce_code_health": raw_val})
    before = cfg.read_bytes()

    rc, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "solo", "--dry-run", "--json"]
    )
    assert rc == 0
    assert payload["rig_json_changes"] == {
        "enforce_code_health": {"from": expected_from, "to": True}
    }
    assert cfg.read_bytes() == before


def test_init_dry_run_partial_nested_dicts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 4: Partial budgets, mcp, and plan_review preserve custom subkeys and add missing ones."""
    rig_dir = tmp_path / ".stigmerig"
    cfg = _write_rig_json(
        rig_dir,
        {
            "enforce_code_health": True,
            "max_pending_review": 3,
            "allowed_teams": ["platform"],
            "budgets": {"max_tokens": 120000},
            "mcp": {"allowed_tools": ["read_file"]},
            "plan_review": {"independence_mode": "same_model"},
        },
    )
    before = cfg.read_bytes()

    rc, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc == 0
    assert payload["rig_json_additions"] == {
        "allow_self_approval": False,
        "budgets.warn_ratio": 0.8,
        "mcp.denied_tools": [],
    }
    assert "plan_review.independence_mode" not in payload["rig_json_additions"]
    assert payload["rig_json_changes"] == {}
    assert cfg.read_bytes() == before


def test_init_dry_run_icm_sidecar_and_keep_existing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 5: Existing AGENTS.md triggers create_sidecar; with sidecar triggers keep_existing."""
    rig_dir = tmp_path / ".stigmerig"
    agents_md = tmp_path / "AGENTS.md"
    agents_md.write_text("# Custom Agents\n", encoding="utf-8")
    agents_before = agents_md.read_bytes()

    rc1, p1 = _run_init_json(capsys, ["--rig-dir", str(rig_dir), "init", "--dry-run", "--json"])
    assert rc1 == 0
    assert p1["icm_action"] == "create_sidecar"
    assert ".stigmerig/AGENTS.stigmerig.md" in p1["would_create"]
    assert "AGENTS.md" not in p1["would_create"]
    assert not (rig_dir / "AGENTS.stigmerig.md").exists()
    assert agents_md.read_bytes() == agents_before

    rig_dir.mkdir(parents=True, exist_ok=True)
    sidecar = rig_dir / "AGENTS.stigmerig.md"
    sidecar.write_text("# Sidecar\n", encoding="utf-8")
    sidecar_before = sidecar.read_bytes()

    rc2, p2 = _run_init_json(capsys, ["--rig-dir", str(rig_dir), "init", "--dry-run", "--json"])
    assert rc2 == 0
    assert p2["icm_action"] == "keep_existing"
    assert ".stigmerig/AGENTS.stigmerig.md" not in p2["would_create"]
    assert "AGENTS.md" not in p2["would_create"]
    assert agents_md.read_bytes() == agents_before
    assert sidecar.read_bytes() == sidecar_before


def test_init_dry_run_no_icm_interactions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 6: --no-icm skips ICM files; with --profile team previews rig.json creation/patch."""
    rig_dir = tmp_path / ".stigmerig"
    rc1, p1 = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--no-icm", "--dry-run", "--json"]
    )
    assert rc1 == 0
    assert p1["icm_action"] == "skipped"
    assert "AGENTS.md" not in p1["would_create"]
    assert "CONTEXT.md" not in p1["would_create"]
    assert ".stigmerig/rig.json" not in p1["would_create"]
    assert p1["rig_json_additions"] == {}
    assert not rig_dir.exists()

    rc2, p2 = _run_init_json(
        capsys,
        ["--rig-dir", str(rig_dir), "init", "--no-icm", "--profile", "team", "--dry-run", "--json"],
    )
    assert rc2 == 0
    assert p2["icm_action"] == "skipped"
    assert ".stigmerig/rig.json" in p2["would_create"]
    assert "AGENTS.md" not in p2["would_create"]
    assert "CONTEXT.md" not in p2["would_create"]
    assert p2["rig_json_additions"] == {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    }
    assert not rig_dir.exists()


def test_init_dry_run_zero_secret_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 7: High-entropy unknown key and secret value never echo in text or JSON output."""
    rig_dir = tmp_path / ".stigmerig"
    secret_key = "SK_PROD_" + "HIGH_ENTROPY_8877665544332211"
    secret_val = "ghp_" + "9" * 36
    _write_rig_json(rig_dir, {secret_key: secret_val})

    rc_json, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc_json == 0
    fields = [w["field"] for w in payload["policy_warnings_after"]]
    assert "<redacted_key>" in fields
    json_blob = json.dumps(payload)

    rc_text = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise", "--dry-run"])
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "<redacted_key>" in text_out

    for blob in (json_blob, text_out):
        assert secret_key not in blob
        assert secret_val not in blob


def test_init_dry_run_symlink_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 8a: Real OS symlinked rig.json fails closed with exit 2 and zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "outside.json"
    target.write_text('{"enforce_code_health": true}\n', encoding="utf-8")
    link_path = rig_dir / "rig.json"
    try:
        os.symlink(target, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation unavailable in this environment: {exc}")

    rc, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "solo", "--dry-run", "--json"]
    )
    assert rc == 2
    assert payload == {"ok": False, "dry_run": True, "error": "policy_symlink_blocked"}
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()
    assert not (tmp_path / "AGENTS.md").exists()


def test_init_dry_run_reparse_link_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 8b: Reparse/junction guard on rig.json fails closed with exit 2 and zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    link_path = _write_rig_json(rig_dir, {"enforce_code_health": True})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == link_path)

    rc, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "solo", "--dry-run", "--json"]
    )
    assert rc == 2
    assert payload == {"ok": False, "dry_run": True, "error": "policy_symlink_blocked"}
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


@pytest.mark.parametrize("raw_text", ["{malformed-json", "[]", '"scalar"', "123"])
def test_init_dry_run_malformed_rig_json_fail_closed(
    tmp_path: Path, raw_text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 8b: Malformed or non-dict rig.json fails closed with exit 2 and zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    cfg = _write_rig_json(rig_dir, raw_text)
    before = cfg.read_bytes()

    rc_json, payload = _run_init_json(
        capsys, ["--rig-dir", str(rig_dir), "init", "--profile", "solo", "--dry-run", "--json"]
    )
    assert rc_json == 2
    assert payload == {"ok": False, "dry_run": True, "error": "invalid_rig_json"}

    rc_text = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "solo", "--dry-run"])
    assert rc_text == 2
    assert "invalid_rig_json" in capsys.readouterr().err
    assert cfg.read_bytes() == before
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


@pytest.mark.parametrize(
    "flags",
    [
        ["--dry-run", "--sync-icm"],
        ["--dry-run", "--check"],
        ["--json"],
        ["--dry-run", "--max-lines", "80"],
    ],
)
def test_init_dry_run_incompatible_flags(
    tmp_path: Path, flags: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 9: Incompatible init flag combinations fail validation or exit 1 with zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    argv = ["--rig-dir", str(rig_dir), "init", *flags]
    if "--max-lines" not in flags:
        with pytest.raises(ValueError):
            cli._validate_cli_args(cli.build_parser().parse_args(argv))

    assert cli.main(argv) == 1
    capsys.readouterr()
    assert not rig_dir.exists()
    assert list(tmp_path.rglob("*")) == []


def test_init_dry_run_path_override_and_guide_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Case 10: --path overrides --rig-dir/STIGMERIG_ROOT with zero writes; GUIDE_TOPICS stays synced."""
    env_rig = tmp_path / "env_rig" / ".stigmerig"
    cli_rig = tmp_path / "cli_rig" / ".stigmerig"
    path_rig = tmp_path / "path_rig" / ".stigmerig"
    monkeypatch.setenv("STIGMERIG_ROOT", str(env_rig))

    rc, payload = _run_init_json(
        capsys,
        ["--rig-dir", str(cli_rig), "init", "--path", str(path_rig), "--dry-run", "--json"],
    )
    assert rc == 0
    assert Path(payload["rig_dir"]).resolve() == path_rig.resolve()
    assert not env_rig.exists()
    assert not cli_rig.exists()
    assert not path_rig.exists()

    init_topic = GUIDE_TOPICS["init"]
    assert "--dry-run" in init_topic["flags"]
    assert "--json" in init_topic["flags"]
    assert "stigmerig init --profile enterprise --dry-run --json" in init_topic["commands"]

    l1_text = render_guide(rig_dir=path_rig, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
