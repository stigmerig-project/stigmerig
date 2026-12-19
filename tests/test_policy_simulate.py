"""Hermetic unit tests for `stigmerig policy simulate` (TASK-138)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.policy import simulate_policy_decision  # noqa: E402


def _setup_repo(tmp_path: Path, name: str, rig_cfg: Dict[str, Any]) -> tuple[Path, Path]:
    repo = tmp_path / name
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2) + "\n", encoding="utf-8")
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    return repo, rig_dir


def _snapshot_tree(root: Path) -> dict[Path, tuple[int, str]]:
    return {
        p.relative_to(root): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _init_db(repo: Path, rig_dir: Path, monkeypatch: pytest.MonkeyPatch) -> StigmeRigDB:
    tick = {"sec": 0}
    monkeypatch.setattr(
        "stigmerig.db.utc_now_iso",
        lambda: f"2026-12-18T12:00:{(tick.__setitem__('sec', tick['sec'] + 1) or tick['sec']):02d}Z",
    )
    db = StigmeRigDB(rig_dir=rig_dir, workspace_root=repo)
    db.init_rig(scaffold_icm=False)
    return db


def test_policy_simulate_allowed_delegated_auto(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 0 (`allowed`) when RBAC permits tool, path is contained, and escalation is delegated_auto."""
    cfg = {
        "version": "0.3.4",
        "approval_threshold": 3,
        "mcp": {
            "allowed_tools": ["stigmerig_task_list", "stigmerig_task_get"],
            "roles": {"coder": ["stigmerig_task_list"]},
        },
    }
    repo, rig_dir = _setup_repo(tmp_path, "allow_repo", cfg)
    db = _init_db(repo, rig_dir, monkeypatch)
    (rig_dir / "rig.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    for _ in range(3):
        db.record_escalation_resolution("PREFLIGHT", "src/*", "approve_once", "human:lead")
    assert db.promote_escalation_scope("src/*", "general", "human:lead")["promoted"] is True

    res = simulate_policy_decision(rig_dir, role="coder", tool="stigmerig_task_list", path="src/app.py", fan_in=1)
    assert res["exit_code"] == 0
    assert res["allowed"] is True
    assert res["deciding_layer"] == "none"
    assert res["reason_code"] == "allowed"
    assert res["layers"]["rbac"]["reason_code"] == "allowed"
    assert res["layers"]["airgap"]["reason_code"] == "contained"
    assert res["layers"]["escalation"]["band"] == "delegated_auto"


@pytest.mark.parametrize(
    ("role", "tool", "expected_reason"),
    [
        ("coder", "stigmerig_task_done", "denied_tool"),
        ("coder", "stigmerig_task_create", "not_in_allowed_tools"),
        ("ghost", "stigmerig_task_list", "unknown_role"),
        ("reader", "stigmerig_task_get", "role_not_permitted"),
    ],
)
def test_policy_simulate_rbac_deny_reasons(
    tmp_path: Path, role: str, tool: str, expected_reason: str
) -> None:
    """RBAC violations fail closed at layer='rbac' with exit_code=1 and exact reason_code."""
    cfg = {
        "version": "0.3.4",
        "mcp": {
            "allowed_tools": ["stigmerig_task_list", "stigmerig_task_get", "stigmerig_task_done"],
            "denied_tools": ["stigmerig_task_done"],
            "roles": {"coder": ["stigmerig_task_list", "stigmerig_task_get"], "reader": ["stigmerig_task_list"]},
        },
    }
    _, rig_dir = _setup_repo(tmp_path, f"rbac_{expected_reason}", cfg)
    res = simulate_policy_decision(rig_dir, role=role, tool=tool, path="src/app.py")
    assert res["exit_code"] == 1
    assert res["allowed"] is False
    assert res["deciding_layer"] == "rbac"
    assert res["reason_code"] == expected_reason


@pytest.mark.parametrize(
    ("rel_path", "expected_reason"),
    [
        ("../secret.txt", "root_escape"),
        ("/etc/passwd", "absolute_path"),
        ("private_vault/notes.txt", "blocked_dir"),
        ("guarded/hidden.txt", "sentinel_blocked"),
    ],
)
def test_policy_simulate_airgap_deny_reasons(
    tmp_path: Path, rel_path: str, expected_reason: str
) -> None:
    """Airgap violations fail closed at layer='airgap' with exit_code=1 and exact reason_code."""
    cfg = {
        "version": "0.3.4",
        "mcp": {"allowed_tools": ["stigmerig_task_list"], "blocked_dirs": ["private_vault"]},
    }
    repo, rig_dir = _setup_repo(tmp_path, f"airgap_{expected_reason}", cfg)
    (repo / "guarded").mkdir(parents=True, exist_ok=True)
    (repo / "guarded" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("restricted\n", encoding="utf-8")

    res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path=rel_path)
    assert res["exit_code"] == 1
    assert res["allowed"] is False
    assert res["deciding_layer"] == "airgap"
    assert res["reason_code"] == expected_reason


@pytest.mark.parametrize(
    ("rel_path", "tags", "fan_in", "expected_reason"),
    [
        ("src/app.py", ("prod-critical",), 1, "immutable_floor"),
        ("infra/main.tf", (), 1, "immutable_floor"),
        ("src/app.py", (), 6, "ask_human"),
        ("db/migrations/001.sql", (), 1, "ask_human"),
    ],
)
def test_policy_simulate_escalation_deny_reasons(
    tmp_path: Path, rel_path: str, tags: tuple[str, ...], fan_in: int, expected_reason: str
) -> None:
    """Escalation immutable_floor and ask_human fail at layer='escalation' with exit_code=1."""
    cfg = {
        "version": "0.3.4",
        "max_delegated_fan_in": 3,
        "immutable_tags": ["prod-critical"],
        "immutable_globs": ["infra/**"],
        "always_ask_globs": ["db/migrations/**"],
        "mcp": {"allowed_tools": ["stigmerig_task_list"]},
    }
    _, rig_dir = _setup_repo(tmp_path, f"esc_{expected_reason}_{fan_in}", cfg)
    res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path=rel_path, tags=tags, fan_in=fan_in)
    assert res["exit_code"] == 1
    assert res["allowed"] is False
    assert res["deciding_layer"] == "escalation"
    assert res["reason_code"] == expected_reason
    assert res["layers"]["escalation"]["band"] == expected_reason


def test_policy_simulate_symlinked_rig_dir_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked or junctioned rig_dir fails closed with exit_code=2 and rig_symlink_blocked."""
    _, rig_dir = _setup_repo(tmp_path, "sym_repo", {"version": "0.3.4"})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: Path(p) == rig_dir)
    res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path="src/app.py")
    assert res["exit_code"] == 2
    assert res["allowed"] is False
    assert res["reason_code"] == "rig_symlink_blocked"

    link_rig = tmp_path / "linked_rig"
    try:
        link_rig.symlink_to(rig_dir, target_is_directory=True)
    except OSError:
        return
    monkeypatch.undo()
    real_res = simulate_policy_decision(link_rig, tool="stigmerig_task_list", path="src/app.py")
    assert real_res["exit_code"] == 2
    assert real_res["reason_code"] == "rig_symlink_blocked"


def test_policy_simulate_cli_smoke_json_text_and_zero_db_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI `policy simulate` supports --json and <=4-line text output with zero DB writes."""
    cfg = {
        "version": "0.3.4",
        "mcp": {"allowed_tools": ["stigmerig_task_list"], "roles": {"coder": ["stigmerig_task_list"]}},
    }
    repo, rig_dir = _setup_repo(tmp_path, "cli_smoke", cfg)
    StigmeRigDB(rig_dir=rig_dir, workspace_root=repo).init_rig(scaffold_icm=False)
    (rig_dir / "rig.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    before = _snapshot_tree(rig_dir)
    assert not (rig_dir / "audit.db-wal").exists() and not (rig_dir / "audit.db-shm").exists()

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "simulate", "--role", "coder", "--tool", "stigmerig_task_list", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0 and payload["exit_code"] == 0 and payload["allowed"] is True

    rc_txt = cli.main(["--rig-dir", str(rig_dir), "policy", "simulate", "--role", "coder", "--tool", "stigmerig_task_list", "--scope", "../secret.txt"])
    txt_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
    assert rc_txt == 1 and 1 <= len(txt_lines) <= 4
    assert "DENY" in txt_lines[0] and "root_escape" in txt_lines[0]
    assert not (rig_dir / "audit.db-wal").exists() and not (rig_dir / "audit.db-shm").exists()
    assert _snapshot_tree(rig_dir) == before


def test_policy_explain_list_backward_compatibility(capsys: pytest.CaptureFixture[str]) -> None:
    """Backward compatibility: `stigmerig policy explain --list` exits 0 cleanly."""
    rc_txt = cli.main(["policy", "explain", "--list"])
    out_txt = capsys.readouterr().out
    assert rc_txt == 0
    assert "Policy Codes (" in out_txt

    rc_json = cli.main(["policy", "explain", "--list", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert payload["ok"] is True
    assert payload["exit_code"] == 0
    assert payload["count"] == len(payload["codes"]) > 0
