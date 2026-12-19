"""Hermetic unit tests for Cycle 39 template immutability, single-write init, and precedent parity."""

from __future__ import annotations

import copy
import datetime
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db as db_mod  # noqa: E402
from stigmerig import db_helpers as db_helpers_mod  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import (  # noqa: E402
    DEFAULT_RIG_JSON_TEMPLATE,
    POLICY_TEMPLATES,
    apply_rig_profile,
    build_profile_rig_patch,
    load_allowed_teams,
)
from stigmerig.policy import _check_team_members_map, simulate_policy_decision  # noqa: E402


def _current_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _init_rig_with_ts(
    tmp_path: Path,
    name: str,
    monkeypatch: pytest.MonkeyPatch,
    ts: str,
) -> Tuple[Path, StigmeRigDB]:
    repo = tmp_path / name
    rig_dir = repo / ".stigmerig"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setattr("stigmerig.db.utc_now_iso", lambda: ts)
    rig = StigmeRigDB(rig_dir=rig_dir, workspace_root=repo)
    rig.init_rig(scaffold_icm=False, profile="solo")
    return rig_dir, rig


def test_policy_templates_deepcopy_immutability() -> None:
    """Mutating build_profile_rig_patch results never mutates POLICY_TEMPLATES."""
    snapshot = copy.deepcopy(POLICY_TEMPLATES)

    ent = build_profile_rig_patch("enterprise")
    ent["allowed_teams"].append("mutated-team")
    ent["budgets"]["max_tokens"] = 1
    ent["mcp"]["denied_tools"].append("bash")
    ent["plan_review"]["independence_mode"] = "single"
    ent["extra_key"] = True

    team = build_profile_rig_patch("team")
    team["allowed_teams"].append("another-team")

    assert POLICY_TEMPLATES == snapshot


@pytest.mark.parametrize("scaffold_icm", [True, False])
def test_init_rig_enterprise_single_write_preserves_defaults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scaffold_icm: bool,
) -> None:
    """init_rig(profile='enterprise') writes rig.json once and preserves base template keys."""
    repo = tmp_path / f"init_ent_{scaffold_icm}"
    rig_dir = repo / ".stigmerig"
    repo.mkdir(parents=True, exist_ok=True)

    rig_json_writes: List[Path] = []
    real_db_write = db_mod._atomic_write_text

    def _spy_db_write(path: Path, content: str) -> None:
        if Path(path).name == "rig.json":
            rig_json_writes.append(Path(path))
        real_db_write(path, content)

    monkeypatch.setattr(db_mod, "_atomic_write_text", _spy_db_write)

    rig = StigmeRigDB(rig_dir=rig_dir, workspace_root=repo)
    rig.init_rig(scaffold_icm=scaffold_icm, profile="enterprise")

    assert len(rig_json_writes) == 1
    cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    if scaffold_icm:
        base = json.loads(DEFAULT_RIG_JSON_TEMPLATE)
        assert cfg["version"] == base["version"]
        assert cfg["icm_enabled"] == base["icm_enabled"]
        assert cfg["high_friction_tags"] == base["high_friction_tags"]
        assert cfg["freshness"] == base["freshness"]
    else:
        assert "icm_enabled" not in cfg
    assert cfg["budgets"] == {"max_tokens": 500000, "warn_ratio": 0.8}
    assert cfg["allowed_teams"] == ["default"]
    assert cfg["mcp"] == {"denied_tools": []}
    assert cfg["plan_review"] == {"independence_mode": "cross_model"}


@pytest.mark.parametrize("target_kind", ["rig_json", "rig_dir"])
def test_apply_rig_profile_and_load_allowed_teams_reject_reparse_links(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target_kind: str,
) -> None:
    """apply_rig_profile and load_allowed_teams fail closed on symlink/junction rig paths."""
    rig_dir = tmp_path / "proj" / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    cfg_path.write_text(json.dumps({"allowed_teams": ["default"]}), encoding="utf-8")

    blocked = cfg_path if target_kind == "rig_json" else rig_dir
    monkeypatch.setattr(db_helpers_mod, "_is_reparse_link", lambda p: Path(p) == blocked)

    with pytest.raises(ValueError, match="Refusing symlink or junction"):
        apply_rig_profile(rig_dir, "solo")
    with pytest.raises(ValueError, match="Refusing symlink or junction"):
        load_allowed_teams(rig_dir)


@pytest.mark.parametrize(
    ("first_disp", "second_disp", "expected_band", "expected_allowed"),
    [
        ("reject_always_ask", "approve_and_delegate_scope", "delegated_auto", True),
        ("approve_and_delegate_scope", "reject_always_ask", "ask_human", False),
    ],
)
def test_same_second_tie_break_parity_latest_row_wins(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    first_disp: str,
    second_disp: str,
    expected_band: str,
    expected_allowed: bool,
) -> None:
    """Same-second precedents resolve identically in check_escalation_requirement and simulate_policy_decision."""
    fixed_ts = _current_utc_iso()
    rig_dir, rig = _init_rig_with_ts(tmp_path, f"tie_{first_disp}_{second_disp}", monkeypatch, fixed_ts)

    rig.record_escalation_resolution("PREFLIGHT", "src/*", first_disp, "human:lead")
    rig.record_escalation_resolution("PREFLIGHT", "src/*", second_disp, "human:lead")

    rows = rig.list_escalation_precedents()
    assert len(rows) == 2
    assert rows[0]["created_at"] == fixed_ts
    assert rows[1]["created_at"] == fixed_ts

    db_verdict = rig.check_escalation_requirement("src/app.py")
    sim_verdict = simulate_policy_decision(rig_dir, path="src/app.py")

    assert db_verdict["band"] == expected_band
    assert sim_verdict["layers"]["escalation"]["band"] == expected_band
    assert sim_verdict["allowed"] is expected_allowed


@pytest.mark.parametrize("wildcard_class", ["*", "general"])
def test_check_escalation_requirement_matches_wildcard_classes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    wildcard_class: str,
) -> None:
    """check_escalation_requirement matches '*' and 'general' precedents for custom decision_class."""
    fixed_ts = _current_utc_iso()
    label = "star" if wildcard_class == "*" else wildcard_class
    _, rig = _init_rig_with_ts(tmp_path, f"wc_{label}", monkeypatch, fixed_ts)

    rig.record_escalation_resolution(
        "PREFLIGHT",
        "src/*",
        "approve_and_delegate_scope",
        "human:lead",
        decision_class=wildcard_class,
    )

    matched = rig.check_escalation_requirement("src/app.py", decision_class="custom_deploy")
    missed = rig.check_escalation_requirement("docs/readme.md", decision_class="custom_deploy")

    assert matched["band"] == "delegated_auto"
    assert missed["band"] == "ask_human"


def test_simulate_escalation_policy_counts_glob_matching_precedents(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """simulate_escalation_policy counts all glob-matching precedents rather than exact scope equality."""
    fixed_ts = _current_utc_iso()
    _, rig = _init_rig_with_ts(tmp_path, "sim_glob_count", monkeypatch, fixed_ts)

    rig.record_escalation_resolution("PREFLIGHT", "src/**", "approve_once", "human:lead", decision_class="*")
    rig.record_escalation_resolution(
        "PREFLIGHT",
        "src/*.py",
        "approve_and_delegate_scope",
        "human:lead",
        decision_class="custom_deploy",
    )
    rig.record_escalation_resolution(
        "PREFLIGHT",
        "docs/*",
        "approve_and_delegate_scope",
        "human:lead",
        decision_class="custom_deploy",
    )

    sim = rig.simulate_escalation_policy("src/app.py", decision_class="custom_deploy")
    assert sim["dry_run"] is True
    assert sim["matching_precedents"] == 2
    assert sim["band"] == "delegated_auto"


def test_simulate_policy_decision_custom_decision_class_and_invalid_tags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """simulate_policy_decision routes custom decision_class and rejects bare str/bytes tags."""
    fixed_ts = _current_utc_iso()
    rig_dir, rig = _init_rig_with_ts(tmp_path, "sim_cls_tags", monkeypatch, fixed_ts)

    rig.record_escalation_resolution(
        "PREFLIGHT",
        "src/*",
        "approve_and_delegate_scope",
        "human:lead",
        decision_class="schema_migration",
    )

    allow_res = simulate_policy_decision(rig_dir, path="src/app.py", decision_class="schema_migration")
    deny_res = simulate_policy_decision(rig_dir, path="src/app.py", decision_class="other_class")

    assert allow_res["exit_code"] == 0
    assert allow_res["allowed"] is True
    assert allow_res["layers"]["escalation"]["band"] == "delegated_auto"
    assert deny_res["exit_code"] == 1
    assert deny_res["allowed"] is False
    assert deny_res["layers"]["escalation"]["band"] == "ask_human"

    for bad_tags in ("security", b"security"):
        err_res = simulate_policy_decision(rig_dir, path="src/app.py", tags=bad_tags)  # type: ignore[arg-type]
        assert err_res["exit_code"] == 2
        assert err_res["allowed"] is False
        assert err_res["deciding_layer"] == "escalation"
        assert err_res["reason_code"] == "invalid_tags"
        assert err_res["layers"] == {}


def test_check_team_members_map_requires_team_kind() -> None:
    """_check_team_members_map rejects human:/agent: keys and allows team:/bare team keys."""
    for bad_key in ("human:alice", "agent:bot"):
        issues: List[Dict[str, str]] = []
        _check_team_members_map({bad_key: ["human:bob"]}, "team_members", issues)
        assert len(issues) == 1
        assert issues[0]["level"] == "FAIL"
        assert issues[0]["code"] == "invalid_escalation_policy"
        assert "invalid team principal key" in issues[0]["message"]

    ok_issues: List[Dict[str, str]] = []
    _check_team_members_map(
        {"team:acme/payments": ["human:alice"], "sec-team": ["bob"]},
        "team_members",
        ok_issues,
    )
    assert ok_issues == []
