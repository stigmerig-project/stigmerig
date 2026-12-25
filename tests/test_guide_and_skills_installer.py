"""Unit tests for native guide, rig.json workflow/scan config, and skills_installer."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import estimate_text_tokens, load_rig_config  # noqa: E402
from stigmerig.guide import render_guide  # noqa: E402
from stigmerig.skills_installer import (  # noqa: E402
    check_installed_skills,
    install_skills,
    scan_harnesses,
    uninstall_skills,
)


def _write_json(path: Path, payload: dict) -> None:
    """Write formatted JSON to path cleanly."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_guide_l1_token_budget_topic_and_json(tmp_path: Path) -> None:
    """stigmerig guide renders <= 300-token L1 summary, topic details, and valid JSON."""
    rig_dir = tmp_path / ".stigmerig"
    _write_json(
        rig_dir / "rig.json",
        {
            "plans_dir": "custom/plans",
            "retros_dir": "custom/retros",
            "plan_review": {"independence_mode": "cross_model"},
            "traps": {"registry_path": "contracts/traps.json"},
        },
    )

    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 300
    assert "custom/plans" in l1_text
    assert "cross_model" in l1_text
    assert not (rig_dir / "queue.db").exists()

    topic_text = render_guide(rig_dir=rig_dir, topic="traps")
    assert "traps" in topic_text.lower()
    assert "--registry" in topic_text

    payload = json.loads(render_guide(rig_dir=rig_dir, as_json=True))
    assert payload["policy"]["plans_dir"] == "custom/plans"
    assert payload["policy"]["traps_registry"] == "contracts/traps.json"
    assert len(payload["topics"]) >= 13

    with pytest.raises(ValueError, match="Unknown guide topic"):
        render_guide(rig_dir=rig_dir, topic="nonexistent-topic")


def test_load_rig_config_defaults_and_validation(tmp_path: Path) -> None:
    """load_rig_config applies safe defaults and rejects invalid mode or regex."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)

    defaults = load_rig_config(rig_dir)
    assert defaults["plans_dir"] == "docs/plans"
    assert defaults["retros_dir"] == ".stigmerig/retros"
    assert defaults["plan_review"] == {"independence_mode": "zero_episode"}
    assert defaults["traps"] == {"registry_path": None}
    assert defaults["secrets"] == {"extra_patterns": ()}
    assert not (rig_dir / "queue.db").exists()

    _write_json(rig_dir / "rig.json", {"plan_review": {"independence_mode": "invalid"}})
    with pytest.raises(ValueError, match="plan_review.independence_mode"):
        load_rig_config(rig_dir)

    _write_json(
        rig_dir / "rig.json",
        {"secrets": {"extra_patterns": [{"pattern": "[unclosed", "description": "Bad"}]}},
    )
    with pytest.raises(ValueError, match="secrets.extra_patterns"):
        load_rig_config(rig_dir)


def _setup_traps_and_leaks_rig(tmp_path: Path) -> tuple[Path, Path]:
    """Create sample custom trap registry, sentinel directory, and rig.json config."""
    rig_dir = tmp_path / ".stigmerig"
    src_dir = tmp_path / "app"
    src_dir.mkdir(parents=True, exist_ok=True)
    sentinel_dir = tmp_path / "vault"
    sentinel_dir.mkdir(parents=True, exist_ok=True)
    (sentinel_dir / "SENTINEL.md").write_text("do not scan\n", encoding="utf-8")

    custom_reg = tmp_path / "contracts" / "traps.json"
    _write_json(
        custom_reg,
        {
            "version": 1,
            "traps": [
                {
                    "trap_id": "TRAP-901",
                    "title": "Sample Trap",
                    "domain": "general",
                    "trigger_pattern": r"FORBIDDEN_CALL\(\)",
                    "forbidden_claim_or_action": "Avoid FORBIDDEN_CALL()",
                    "status": "promoted",
                    "occurrences": 1,
                    "source_traces": ["test"],
                    "fixtures": {"positive": "FORBIDDEN_CALL()", "negative": "SAFE_CALL()"},
                    "remediation_atom": "Replace FORBIDDEN_CALL() with SAFE_CALL() in caller.",
                }
            ],
        },
    )
    _write_json(
        rig_dir / "rig.json",
        {
            "traps": {"registry_path": "contracts/traps.json"},
            "scan": {
                "sentinel_files": ["SENTINEL.md"],
                "ignore_files": ["ignored.py"],
                "default_targets": ["app"],
            },
            "secrets": {
                "extra_patterns": [
                    {
                        "pattern": r"CUSTOM_TOKEN\s*=\s*['\"][A-Za-z0-9]{12,}['\"]",
                        "description": "Custom Token",
                    }
                ]
            },
        },
    )
    (src_dir / "clean.py").write_text("SAFE_CALL()\n", encoding="utf-8")
    (src_dir / "ignored.py").write_text("CUSTOM_TOKEN = 'AbcDef123456'\n", encoding="utf-8")
    (sentinel_dir / "hidden.py").write_text("CUSTOM_TOKEN = 'AbcDef123456'\n", encoding="utf-8")
    return rig_dir, src_dir


def test_traps_and_leaks_honor_rig_json_defaults(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Stateless traps scan and secrets scan auto-load rig.json targets and patterns."""
    rig_dir, src_dir = _setup_traps_and_leaks_rig(tmp_path)

    rc_traps = cli.main(["--rig-dir", str(rig_dir), "traps", "scan", "--json"])
    assert rc_traps == 0
    traps_out = json.loads(capsys.readouterr().out)
    assert traps_out["ok"] is True
    assert traps_out["scanned_files"] == 2

    rc_clean_secrets = cli.main(
        ["--rig-dir", str(rig_dir), "secrets", "scan", "--root", str(tmp_path), "--json"]
    )
    assert rc_clean_secrets == 0
    capsys.readouterr()

    leaky = src_dir / "leaky.py"
    leaky.write_text("CUSTOM_TOKEN = 'AbcDef123456'\n", encoding="utf-8")
    rc_dirty = cli.main(
        ["--rig-dir", str(rig_dir), "secrets", "scan", "--root", str(tmp_path), "--json"]
    )
    assert rc_dirty == 1
    dirty_out = json.loads(capsys.readouterr().out)
    assert [f["description"] for f in dirty_out["findings"]] == ["Custom Token"]


def test_skills_installer_scan_apply_check_sync_and_uninstall(tmp_path: Path) -> None:
    """skills_installer detects harnesses, stamps skills, protects edits, and uninstalls."""
    (tmp_path / ".agents").mkdir()
    (tmp_path / "CLAUDE.md").write_text("# Claude\n", encoding="utf-8")
    (tmp_path / ".cursor").mkdir()
    (tmp_path / "copilot-instructions.md").write_text("# Copilot\n", encoding="utf-8")

    scan = scan_harnesses(tmp_path)
    assert set(scan["detected_installable"]) == {"antigravity", "claude"}
    assert "cursor" in scan["pointer_suggestions"]
    assert "copilot" in scan["pointer_suggestions"]

    preview = install_skills(tmp_path, pack="all", harness="antigravity", mode="preview")
    assert preview["ok"] is True
    assert not (tmp_path / ".agents" / "skills" / "stigmerig" / "SKILL.md").exists()

    applied = install_skills(tmp_path, pack="all", harness="antigravity", mode="apply")
    assert applied["ok"] is True
    installed_skill = tmp_path / ".agents" / "skills" / "stigmerig" / "SKILL.md"
    raw = installed_skill.read_text(encoding="utf-8")
    assert raw.startswith("---\n")
    assert "<!-- stigmerig:skill sha256=" in raw

    checked = check_installed_skills(tmp_path, pack="all", harness="antigravity")
    assert checked["ok"] is True

    installed_skill.write_text(raw + "\n# local edit\n", encoding="utf-8")
    tampered = check_installed_skills(tmp_path, pack="all", harness="antigravity")
    assert tampered["ok"] is False

    blocked_sync = install_skills(tmp_path, pack="all", harness="antigravity", mode="sync")
    assert blocked_sync["ok"] is False

    forced_sync = install_skills(
        tmp_path, pack="all", harness="antigravity", mode="sync", force=True
    )
    assert forced_sync["ok"] is True
    assert check_installed_skills(tmp_path, pack="all", harness="antigravity")["ok"] is True

    removed = uninstall_skills(tmp_path, pack="core", harness="antigravity", apply=True)
    assert removed["ok"] is True
    assert not installed_skill.exists()


def test_cli_guide_and_install_dry_run_without_queue_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI guide and install --dry-run exit 0 without creating .stigmerig/queue.db."""
    (tmp_path / ".agents").mkdir()
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()

    assert cli.main(["--rig-dir", str(rig_dir), "guide", "--tier", "L1"]) == 0
    assert "stigmerig" in capsys.readouterr().out.lower()

    assert (
        cli.main(
            [
                "install",
                "--root",
                str(tmp_path),
                "--pack",
                "core",
                "--harness",
                "antigravity",
                "--dry-run",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert not (rig_dir / "queue.db").exists()


def test_guide_ui_topic_and_l1_token_budget(tmp_path: Path) -> None:
    """render_guide(topic='ui') renders UI spec while L1 stays <= 300 tokens."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 300
    ui_text = render_guide(rig_dir=rig_dir, topic="ui")
    assert "stigmerig ui" in ui_text
    assert "--ensure" in ui_text
    assert "--allow-sentinel" in ui_text


def test_install_ui_autostart_hooks_opt_in_merge_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Plain install leaves hooks untouched; --with-ui-autostart merges/fails closed cleanly."""
    (tmp_path / ".agents").mkdir()
    (tmp_path / ".claude").mkdir()
    ag_hooks = tmp_path / ".agents" / "hooks.json"
    cl_hooks = tmp_path / ".claude" / "settings.local.json"
    existing_ag = {"context-compaction-sentinel": {"PreCompact": [{"type": "command", "command": "echo keep"}]}}
    existing_cl = {"hooks": {"SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "echo keep"}]}]}}
    _write_json(ag_hooks, existing_ag)
    _write_json(cl_hooks, existing_cl)

    assert cli.main(["install", "--root", str(tmp_path), "--harness", "all", "--apply", "--json"]) == 0
    capsys.readouterr()
    assert json.loads(ag_hooks.read_text(encoding="utf-8")) == existing_ag
    assert json.loads(cl_hooks.read_text(encoding="utf-8")) == existing_cl

    assert cli.main(["install", "--root", str(tmp_path), "--harness", "all", "--with-ui-autostart", "--apply", "--json"]) == 0
    capsys.readouterr()
    ag_merged = json.loads(ag_hooks.read_text(encoding="utf-8"))
    assert ag_merged["context-compaction-sentinel"] == existing_ag["context-compaction-sentinel"]
    assert "stigmerig-ui-ensure" in ag_merged
    cl_merged = json.loads(cl_hooks.read_text(encoding="utf-8"))
    assert len(cl_merged["hooks"]["SessionStart"]) == 2

    ag_hooks.write_text('["not", "an", "object"]', encoding="utf-8")
    assert cli.main(["install", "--root", str(tmp_path), "--harness", "antigravity", "--with-ui-autostart", "--apply", "--json"]) == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert ag_hooks.read_text(encoding="utf-8") == '["not", "an", "object"]'


def test_uninstall_ui_autostart_preserves_existing_hooks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Uninstall removes managed UI hooks only when --with-ui-autostart is passed."""
    (tmp_path / ".agents").mkdir()
    (tmp_path / ".claude").mkdir()
    ag_hooks = tmp_path / ".agents" / "hooks.json"
    cl_hooks = tmp_path / ".claude" / "settings.local.json"
    existing_ag = {"context-compaction-sentinel": {"PreCompact": [{"type": "command", "command": "echo keep"}]}}
    existing_cl = {"hooks": {"SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "echo keep"}]}]}}
    _write_json(ag_hooks, existing_ag)
    _write_json(cl_hooks, existing_cl)

    assert cli.main(["install", "--root", str(tmp_path), "--harness", "all", "--with-ui-autostart", "--apply", "--json"]) == 0
    capsys.readouterr()

    assert cli.main(["install", "--root", str(tmp_path), "--harness", "all", "--uninstall", "--apply", "--json"]) == 0
    capsys.readouterr()
    assert "stigmerig-ui-ensure" in json.loads(ag_hooks.read_text(encoding="utf-8"))
    assert len(json.loads(cl_hooks.read_text(encoding="utf-8"))["hooks"]["SessionStart"]) == 2

    assert cli.main(["install", "--root", str(tmp_path), "--harness", "all", "--uninstall", "--with-ui-autostart", "--apply", "--json"]) == 0
    capsys.readouterr()
    assert json.loads(ag_hooks.read_text(encoding="utf-8")) == existing_ag
    assert json.loads(cl_hooks.read_text(encoding="utf-8")) == existing_cl


def test_guide_high_friction_globs_defaults_normalization_and_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """guide --json defaults, normalizes, and validates high_friction_globs from rig.json."""
    rig_dir = tmp_path / ".stigmerig"
    _write_json(rig_dir / "rig.json", {})

    assert cli.main(["--rig-dir", str(rig_dir), "guide", "--json"]) == 0
    default_payload = json.loads(capsys.readouterr().out)
    assert default_payload["policy"]["high_friction_globs"] == []

    _write_json(
        rig_dir / "rig.json",
        {"high_friction_globs": [" src/auth/** ", "contracts/*.json  "]},
    )
    assert cli.main(["--rig-dir", str(rig_dir), "guide", "--json"]) == 0
    norm_payload = json.loads(capsys.readouterr().out)
    assert norm_payload["policy"]["high_friction_globs"] == ["src/auth/**", "contracts/*.json"]

    expected_msg = r"^Invalid high_friction_globs in rig\.json: must be a list of strings$"
    for bad_value in ("src/**", ["src/**", 123]):
        _write_json(rig_dir / "rig.json", {"high_friction_globs": bad_value})
        with pytest.raises(ValueError, match=expected_msg):
            render_guide(rig_dir=rig_dir, as_json=True)


def test_guide_json_capabilities_and_l1_strict_token_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """guide --json emits capability counts and L1 markdown stays <= 250 tokens."""
    rig_dir = tmp_path / ".stigmerig"
    _write_json(rig_dir / "rig.json", {})

    assert cli.main(["--rig-dir", str(rig_dir), "guide", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["policy"]["capabilities"] == {"core": 36, "compact": 4, "companion": 5}

    l1_text = render_guide(rig_dir=rig_dir, tier="L1", as_json=False)
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250

