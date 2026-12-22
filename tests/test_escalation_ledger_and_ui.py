"""Hermetic unit tests for Phase 4 escalation ledger, fan-in drift, simulation, and UI assets."""

from __future__ import annotations

import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    ws = base / name
    rig = StigmeRigDB(rig_dir=ws / ".stigmerig", workspace_root=ws)
    rig.init_rig(scaffold_icm=True)
    return rig


def _install_ticking_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = {"sec": 0}
    origin = datetime.datetime(2026, 12, 18, 12, 0, 0, tzinfo=datetime.timezone.utc)

    def _next_iso() -> str:
        tick["sec"] += 1
        return (origin + datetime.timedelta(seconds=tick["sec"])).strftime("%Y-%m-%dT%H:%M:%SZ")

    monkeypatch.setattr("stigmerig.db.utc_now_iso", _next_iso)


def _write_rig_json(rig: StigmeRigDB, payload: dict[str, Any]) -> None:
    (rig.rig_dir / "rig.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_init_rig_creates_escalation_table_and_index(tmp_path: Path) -> None:
    """Verify init_rig() creates escalation_precedents table and lookup index."""
    rig = _init_rig(tmp_path)
    with rig.get_queue_conn() as conn:
        tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='escalation_precedents'"
        ).fetchone()
        idx = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_escalation_scope_created'"
        ).fetchone()
    assert tbl is not None
    assert idx is not None


def test_record_escalation_resolution_worm_and_principals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify WORM audit coupling, typed principal normalization, and input validation."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)

    r1 = rig.record_escalation_resolution("PREFLIGHT", "src/a/*", "approve_once", "human:alice")
    r2 = rig.record_escalation_resolution("PREFLIGHT", "src/b/*", "approve_once", "team:platform")
    r3 = rig.record_escalation_resolution("PREFLIGHT", "src/c/*", "approve_once", "agent:reviewer")
    r4 = rig.record_escalation_resolution("PREFLIGHT", "src/d/*", "approve_once", "bob")

    assert r1["ok"] is True
    assert len(r1["audit_hash"]) == 64
    assert r1["principal"] == "human:alice"
    assert r2["principal"] == "team:platform"
    assert r3["principal"] == "agent:reviewer"
    assert r4["principal"] == "human:bob"

    rows = rig.list_escalation_precedents()
    assert len(rows) == 4
    with rig.get_audit_conn() as aconn:
        aud = aconn.execute(
            "SELECT action, agent, entry_hash FROM audit_log WHERE entry_hash = ?",
            (r1["audit_hash"],),
        ).fetchone()
    assert aud is not None
    assert aud["action"] == "escalation_approve_once"
    assert aud["agent"] == "human:alice"
    assert rig.verify_audit_chain()[0] is True

    with pytest.raises(ValueError):
        rig.record_escalation_resolution("PREFLIGHT", "src/a/*", "approve_once", "bot:evil")
    with pytest.raises(ValueError):
        rig.record_escalation_resolution("PREFLIGHT", "src/a/*", "approve_once", "   ")
    with pytest.raises(ValueError):
        rig.record_escalation_resolution("PREFLIGHT", "src/a/*", "invalid_disp", "human:alice")


def test_escalation_separation_of_duties_and_verified_principal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify SoD blocks claimant self-approval on high_friction tasks and verified principal lock."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-HF-1", "Rotate prod keys", tags="security")
    assert rig.claim_task("TSK-HF-1", "human:alice") is True

    with pytest.raises(PermissionError, match="Separation of Duties"):
        rig.record_escalation_resolution(
            "TSK-HF-1",
            "src/auth/*",
            "approve_once",
            "human:alice",
            required_approver_group="team:secops",
        )

    ok_res = rig.record_escalation_resolution("TSK-HF-1", "src/auth/*", "approve_once", "human:bob")
    assert ok_res["ok"] is True

    _write_rig_json(rig, {"version": "0.1.0", "require_verified_principal": True})
    monkeypatch.delenv("STIGMERIG_VERIFIED_PRINCIPAL", raising=False)
    with pytest.raises(PermissionError, match="STIGMERIG_VERIFIED_PRINCIPAL"):
        rig.record_escalation_resolution("PREFLIGHT", "src/auth/*", "approve_once", "human:carol")

    monkeypatch.setenv("STIGMERIG_VERIFIED_PRINCIPAL", "human:carol")
    with pytest.raises(PermissionError, match="does not match verified principal"):
        rig.record_escalation_resolution("PREFLIGHT", "src/auth/*", "approve_once", "human:bob")

    verified_res = rig.record_escalation_resolution("PREFLIGHT", "src/auth/*", "approve_once", "human:carol")
    assert verified_res["principal"] == "human:carol"


def test_promote_escalation_scope_streak_and_demotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify 3 unbroken approvals gate 60-day promotion and reject/rollback demotes to ask_human."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)

    for _ in range(2):
        rig.record_escalation_resolution("PREFLIGHT", "src/core/*", "approve_once", "human:lead", decision_class="deploy")
    early = rig.promote_escalation_scope("src/core/*", "deploy", "human:lead")
    assert early["promoted"] is False
    assert early["approval_count"] == 2
    assert early["required_approvals"] == 3

    rig.record_escalation_resolution("PREFLIGHT", "src/core/*", "approve_once", "human:lead", decision_class="deploy")
    promoted = rig.promote_escalation_scope("src/core/*", "deploy", "human:lead")
    assert promoted["ok"] is True
    assert promoted["promoted"] is True
    assert promoted["approval_count"] == 3
    created_dt = datetime.datetime.strptime(promoted["created_at"], "%Y-%m-%dT%H:%M:%SZ")
    expires_dt = datetime.datetime.strptime(promoted["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    assert expires_dt - created_dt == datetime.timedelta(days=60)
    assert rig.check_escalation_requirement("src/core/app.py", decision_class="deploy", current_fan_in=1)["band"] == "delegated_auto"

    rig.record_escalation_resolution("PREFLIGHT", "src/core/*", "reject_always_ask", "human:lead", decision_class="deploy")
    assert rig.check_escalation_requirement("src/core/app.py", decision_class="deploy", current_fan_in=1)["band"] == "ask_human"
    assert rig.promote_escalation_scope("src/core/*", "deploy", "human:lead")["approval_count"] == 0

    for _ in range(3):
        rig.record_escalation_resolution("PREFLIGHT", "src/ui/*", "approve_once", "human:lead", decision_class="ui")
    assert rig.promote_escalation_scope("src/ui/*", "ui", "human:lead")["promoted"] is True
    rig.record_escalation_resolution("PREFLIGHT", "src/ui/*", "rollback", "human:lead", decision_class="ui")
    assert rig.check_escalation_requirement("src/ui/view.js", decision_class="ui", current_fan_in=1)["band"] == "ask_human"
    assert rig.promote_escalation_scope("src/ui/*", "ui", "human:lead")["promoted"] is False


def test_codeowners_owning_team_delegation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CODEOWNERS owning-team sign-off rejects non-members and accepts team_members or verified groups."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    (rig.rig_dir.parent / "CODEOWNERS").write_text("src/payments/* @acme/payments\n", encoding="utf-8")
    _write_rig_json(
        rig,
        {"version": "0.1.0", "team_members": {"team:acme/payments": ["human:alice"]}},
    )
    for _ in range(3):
        rig.record_escalation_resolution("PREFLIGHT", "src/payments/*", "approve_once", "human:alice")

    with pytest.raises(PermissionError, match="CODEOWNERS"):
        rig.record_escalation_resolution("PREFLIGHT", "src/payments/*", "approve_and_delegate_scope", "human:outsider")
    with pytest.raises(PermissionError, match="CODEOWNERS"):
        rig.promote_escalation_scope("src/payments/*", "general", "human:outsider")

    promo = rig.promote_escalation_scope("src/payments/*", "general", "human:alice")
    assert promo["promoted"] is True

    monkeypatch.setenv("STIGMERIG_VERIFIED_GROUPS", "team:acme/payments")
    grp_res = rig.record_escalation_resolution("PREFLIGHT", "src/payments/*", "approve_and_delegate_scope", "human:carol")
    assert grp_res["ok"] is True


def test_fan_in_drift_demotes_delegation_and_blocks_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify fan-in > 5 auto-demotes delegated_auto to ask_human and blocks promotion."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    for _ in range(3):
        rig.record_escalation_resolution(
            "PREFLIGHT", "src/shared/*", "approve_once", "human:lead", decision_class="refactor"
        )
    assert rig.promote_escalation_scope("src/shared/*", "refactor", "human:lead")["promoted"] is True

    at_cap = rig.check_escalation_requirement("src/shared/util.py", decision_class="refactor", current_fan_in=5)
    assert at_cap["band"] == "delegated_auto"
    assert at_cap["fan_in_demoted"] is False

    drifted = rig.check_escalation_requirement("src/shared/util.py", decision_class="refactor", current_fan_in=6)
    assert drifted["band"] == "ask_human"
    assert drifted["fan_in_demoted"] is True
    assert drifted["max_delegated_fan_in"] == 5

    blocked = rig.promote_escalation_scope("src/shared/*", "refactor", "human:lead", current_fan_in=6)
    assert blocked["ok"] is False
    assert blocked["promoted"] is False
    assert "Fan-in drift" in blocked["reason"]


def test_simulate_escalation_policy_is_dry_run_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify simulate_escalation_policy mutates neither escalation_precedents nor audit_log."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    rig.record_escalation_resolution("PREFLIGHT", "src/api/*", "approve_once", "human:lead")

    with rig.get_queue_conn() as qconn:
        pre_esc = qconn.execute("SELECT COUNT(*) FROM escalation_precedents").fetchone()[0]
    with rig.get_audit_conn() as aconn:
        pre_aud = aconn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

    sim = rig.simulate_escalation_policy("src/api/*", decision_class="general", current_fan_in=2)
    assert sim["dry_run"] is True
    assert sim["band"] == "ask_human"
    assert sim["matching_precedents"] == 1

    with rig.get_queue_conn() as qconn:
        post_esc = qconn.execute("SELECT COUNT(*) FROM escalation_precedents").fetchone()[0]
    with rig.get_audit_conn() as aconn:
        post_aud = aconn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    assert post_esc == pre_esc
    assert post_aud == pre_aud
    assert rig.verify_audit_chain()[0] is True


def test_export_escalation_precedents_list_and_jsonl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify export_escalation_precedents stamps schema_version=1 and repo_id for list and JSONL."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    _write_rig_json(rig, {"version": "0.1.0", "repo_id": "acme/stigmerig"})

    rig.record_escalation_resolution("PREFLIGHT", "src/a/*", "approve_once", "human:alice")
    rig.record_escalation_resolution("PREFLIGHT", "src/b/*", "approve_once", "human:bob")

    rows = rig.export_escalation_precedents()
    assert isinstance(rows, list)
    assert len(rows) == 2
    assert all(r["schema_version"] == 1 and r["repo_id"] == "acme/stigmerig" for r in rows)

    jsonl_text = rig.export_escalation_precedents(scope_glob="src/a/*", as_jsonl=True)
    lines = [ln for ln in jsonl_text.splitlines() if ln.strip()]
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["schema_version"] == 1
    assert parsed["repo_id"] == "acme/stigmerig"
    assert parsed["scope_glob"] == "src/a/*"


def test_ui_static_assets_hermetic_and_oversight_elements() -> None:
    """Verify modular UI assets have zero external CDNs, zero terminal widgets, and oversight hooks."""
    js_files = sorted(UI_DIR.rglob("*.js"))
    files = {str(p.relative_to(UI_DIR)): p.read_text(encoding="utf-8") for p in [UI_DIR / "index.html", UI_DIR / "style.css", *js_files]}
    for name, content in files.items():
        urls = [u for u in re.findall(r"https?://[^\s\"'<>]+", content) if not u.startswith("http://www.w3.org/2000/svg")]
        assert urls == [], f"Unexpected external URL in {name}: {urls}"
        lowered = content.lower()
        for banned in ("ttyd", "xterm", "<terminal"):
            assert banned not in lowered, f"Unexpected terminal widget token {banned!r} in {name}"

    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    exc_js = (UI_DIR / "views" / "exceptions_view.js").read_text(encoding="utf-8")
    press_js = (UI_DIR / "views" / "press_view.js").read_text(encoding="utf-8")
    tasks_js = (UI_DIR / "views" / "tasks_view.js").read_text(encoding="utf-8")
    assert "'exceptions'" in shell_js and "'press'" in shell_js and "'audit'" in shell_js
    assert "Needs You" in exc_js and "WAITING HUMAN" in exc_js
    assert "StigmeRig Press" in press_js and "tradeoffs" in press_js
    assert "Copy CLI" in tasks_js
