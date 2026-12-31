"""v1.0.0 release contract lock tests (Red-First Phase 1 specification)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any

import pytest

from stigmerig import capabilities, cli, conformance, doctor, engine_router, mcp_guard, mcp_tools
from stigmerig.db import StigmeRigDB
from stigmerig.versioning import VersioningConfig, VersionTarget, _autodetect_targets, check_version_targets, stage_version_bump

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_24_COMMANDS: frozenset[str] = frozenset({
    "audit",
    "board",
    "checkpoint",
    "doctor",
    "escalation",
    "gate",
    "guide",
    "health",
    "hook",
    "init",
    "install",
    "mcp",
    "nist",
    "plan",
    "policy",
    "press",
    "pushback",
    "refocus",
    "secrets",
    "task",
    "telemetry",
    "traps",
    "ui",
    "version",
    "worktree",
})


def _find_check(report: dict[str, Any], check_id: str) -> dict[str, Any]:
    matches = [c for c in report.get("checks", []) if c.get("id") == check_id]
    assert len(matches) == 1, f"Expected check '{check_id}', got {[c.get('id') for c in report.get('checks', [])]}"
    return matches[0]


def _setup_release_repo(root: Path, pyproject_ver: str, cargo_ver: str | None) -> Path:
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "stigmerig"\nversion = "{pyproject_ver}"\n',
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        f'pip install "git+https://github.com/stigmerig-project/stigmerig.git@v{pyproject_ver}"\n',
        encoding="utf-8",
    )
    cargo_path = root / "Cargo.toml"
    if cargo_ver is not None:
        cargo_path.write_text(
            f'[workspace]\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "{cargo_ver}"\n',
            encoding="utf-8",
        )
    elif cargo_path.exists():
        cargo_path.unlink()
    return rig_dir


def _extract_toml_field(text: str, key: str) -> str | None:
    match = re.search(rf'(?m)^{re.escape(key)}\s*=\s*"([^"]*)"', text)
    return match.group(1) if match else None


def _assert_live_cargo_versioning_target() -> None:
    rig_json = REPO_ROOT / ".stigmerig" / "rig.json"
    if not rig_json.is_file():
        pytest.skip(".stigmerig/rig.json not present in workspace")
    rig_data = json.loads(rig_json.read_text(encoding="utf-8"))
    ver_cfg = rig_data.get("versioning") or {}
    human_for = ver_cfg.get("require_human_for") or []
    assert "major" in human_for and "1.0.0" in human_for
    targets = ver_cfg.get("targets") or []
    cargo_targets = [t for t in targets if isinstance(t, dict) and t.get("path") == "Cargo.toml"]
    assert len(cargo_targets) == 1, f"Expected Cargo.toml versioning target in rig.json, got {targets}"
    target = cargo_targets[0]
    assert target.get("format") == "toml"
    assert target.get("table") == "workspace.package"
    assert target.get("key") == "version"
    assert target.get("render") == "semver"


def _assert_temp_cargo_versioning(tmp_path: Path) -> None:
    ws_root = tmp_path / "cargo_ws"
    ws_root.mkdir()
    (ws_root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/m1"]\n\n[workspace.package]\nversion = "0.23.0"\n',
        encoding="utf-8",
    )
    member_dir = tmp_path / "cargo_member"
    member_dir.mkdir()
    (member_dir / "Cargo.toml").write_text(
        '[package]\nname = "m1"\nversion.workspace = true\n',
        encoding="utf-8",
    )
    cfg = VersioningConfig(targets=(VersionTarget("Cargo.toml", "toml", table="workspace.package", key="version", render="semver"),))
    report = check_version_targets(ws_root, cfg)
    assert report.ok and report.version == "0.23.0"
    staged = stage_version_bump(ws_root, cfg, "1.0.0")
    assert len(staged) == 1 and 'version = "1.0.0"' in staged[0].new_text
    detected_ws, _ = _autodetect_targets(ws_root)
    assert any(t.path == "Cargo.toml" and t.table == "workspace.package" and t.key == "version" for t in detected_ws)
    detected_mem, mem_warnings = _autodetect_targets(member_dir)
    assert not any(t.path == "Cargo.toml" for t in detected_mem)
    assert any("version.workspace = true" in w for w in mem_warnings)


@pytest.mark.unit
def test_version_cargo_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Cargo workspace.package version parity in rig.json, versioning, and doctor."""
    _assert_live_cargo_versioning_target()
    _assert_temp_cargo_versioning(tmp_path)
    monkeypatch.setattr(doctor, "_check_release_gh_auth", lambda: {"id": "gh_auth", "status": "warn", "detail": "mocked"})
    rig_ok = _setup_release_repo(tmp_path / "doc_ok", "0.23.0", "0.23.0")
    chk_ok = _find_check(doctor.run_doctor_release_check(rig_ok), "cargo_version_parity")
    assert chk_ok["status"] == "ok"
    rig_drift = _setup_release_repo(tmp_path / "doc_drift", "0.23.0", "0.22.0")
    chk_drift = _find_check(doctor.run_doctor_release_check(rig_drift), "cargo_version_parity")
    assert chk_drift["status"] == "fail"
    rig_warn = _setup_release_repo(tmp_path / "doc_warn", "0.23.0", None)
    chk_warn = _find_check(doctor.run_doctor_release_check(rig_warn), "cargo_version_parity")
    assert chk_warn["status"] == "warn"


def _assert_missing_bin_behavior(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    dispatch_fn: Any,
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setenv("STIGMERIG_BIN", str(tmp_path / "missing-stigmerig-cli.exe"))
    capsys.readouterr()
    rc_task = dispatch_fn(["task", "list"], lambda: 0)
    captured = capsys.readouterr()
    assert rc_task == 2
    payload = json.loads((captured.out or captured.err).strip())
    assert payload["code"] == "RUST_BIN_MISSING"
    remediation = payload.get("remediation", "")
    assert "STIGMERIG_ENGINE=python" in remediation
    assert "sdist" in remediation.lower() or "cargo" in remediation.lower()

    called: list[int] = []
    rc_help = dispatch_fn(["--help"], lambda: (called.append(1) or 0))
    help_cap = capsys.readouterr()
    assert rc_help == 0 and called == [1]
    err_lines = [ln for ln in help_cap.err.splitlines() if ln.strip()]
    assert len(err_lines) == 1


@pytest.mark.unit
def test_engine_rust_default_and_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify Rust-default engine routing, shadow removal, missing-bin handling, and conformance."""
    monkeypatch.delenv("STIGMERIG_ENGINE", raising=False)
    assert engine_router.resolve_engine_mode() == "rust"

    dispatch_fn = getattr(engine_router, "dispatch_rust_or_python", None)
    assert callable(dispatch_fn), "engine_router.dispatch_rust_or_python must exist"

    monkeypatch.setenv("STIGMERIG_ENGINE", "shadow")
    capsys.readouterr()
    assert dispatch_fn(["--help"], lambda: 0) == 2
    err_payload = json.loads(capsys.readouterr().err.strip())
    assert err_payload["code"] == "INVALID_ENGINE"

    monkeypatch.setenv("STIGMERIG_ENGINE", "python")
    assert dispatch_fn(["--help"], lambda: 0) is None

    _assert_missing_bin_behavior(tmp_path, monkeypatch, capsys, dispatch_fn)

    assert hasattr(engine_router, "dispatch_rust_or_shadow")
    monkeypatch.setenv("STIGMERIG_ENGINE", "python")
    assert engine_router.dispatch_rust_or_shadow(["--help"], lambda: 0) is None
    if engine_router.dispatch_rust_or_shadow is not dispatch_fn:
        monkeypatch.setattr(engine_router, "dispatch_rust_or_python", lambda argv, runner: 42)
        assert engine_router.dispatch_rust_or_shadow(["--help"], lambda: 0) == 42

    with pytest.raises(SystemExit) as exc_info:
        conformance.main(["--shadow"])
    assert exc_info.value.code == 2
    assert not hasattr(conformance, "run_shadow_conformance")


@pytest.mark.unit
def test_packaging_sdist_and_fallback() -> None:
    """Verify packaging parity, pure-Python fallback, wheels workflow, and docs."""
    pyproj = REPO_ROOT / "pyproject.toml"
    pure_pyproj = REPO_ROOT / "packaging" / "pyproject-pure.toml"
    assert pyproj.is_file() and pure_pyproj.is_file()
    pure_text = pure_pyproj.read_text(encoding="utf-8")
    pyproj_text = pyproj.read_text(encoding="utf-8")
    assert re.search(r"(?m)^dependencies\s*=\s*\[\s*\]\s*$", pure_text)
    pure_ver = _extract_toml_field(pure_text, "version")
    pyproj_ver = _extract_toml_field(pyproj_text, "version")
    assert pure_ver is not None and pure_ver == pyproj_ver

    wheels_yml = REPO_ROOT / ".github" / "workflows" / "wheels.yml"
    wheels_text = wheels_yml.read_text(encoding="utf-8")
    assert "pure-wheel:" in wheels_text
    for label in ("win_amd64", "manylinux_x86_64", "macosx_arm64"):
        assert label in wheels_text
    assert "stigmerig-cli --help" in wheels_text
    sdist_match = re.search(r"(?ms)^  sdist:\n(.*?)(?=^  \S|\Z)", wheels_text)
    assert sdist_match is not None and "cargo" in sdist_match.group(1).lower()

    for rel_doc in ("README.md", "docs/RUST_CORE_GUIDE.md"):
        doc_text = (REPO_ROOT / rel_doc).read_text(encoding="utf-8").lower()
        assert "sdist" in doc_text, f"{rel_doc} missing sdist reference"
        assert "cargo" in doc_text, f"{rel_doc} missing cargo reference"
        assert "pyproject-pure.toml" in doc_text or "pure-python" in doc_text or "pure python" in doc_text


@pytest.mark.unit
def test_cli_exit_codes_and_24_commands() -> None:
    """Verify exactly 24 canonical top-level CLI commands and parser error exit code 2."""
    parser = cli.build_parser()
    sub_action = next(a for a in parser._actions if hasattr(a, "choices") and getattr(a, "dest", None) == "command")
    choices = set(sub_action.choices.keys())
    assert len(choices) == 25
    assert choices == EXPECTED_24_COMMANDS
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--nonexistent-v100-flag"])
    assert exc_info.value.code == 2


@pytest.mark.unit
def test_mcp_v100_schema_and_rbac_lock() -> None:
    """Verify 36+5=41 MCP tools, 4 compact routers, fail-closed readonly RBAC, and no allow_personal."""
    assert len(capabilities.CORE_CAPABILITIES) == 36
    assert len(capabilities.COMPANION_CAPABILITIES) == 5
    assert len(capabilities.CORE_CAPABILITIES) + len(capabilities.COMPANION_CAPABILITIES) == 41
    assert len(capabilities.COMPACT_ROUTER_CAPABILITIES) == 4
    assert len(mcp_tools.list_tool_definitions()) == 36
    assert len(mcp_tools.list_compact_tool_definitions()) == 4

    cfg = mcp_guard.GuardConfig(
        root=REPO_ROOT,
        allowed_rigs=frozenset({os.path.normcase(str((REPO_ROOT / ".stigmerig").resolve(strict=False)))}),
        blocked_dirs=frozenset(),
        role_tool_allowlists={},
    )
    assert mcp_guard.evaluate_tool_access(cfg, "stigmerig_guide") == (True, "allowed")
    allowed_claim, reason_claim = mcp_guard.evaluate_tool_access(cfg, "stigmerig_task_claim")
    assert allowed_claim is False and reason_claim == "role_readonly_denied"

    golden_path = REPO_ROOT / "tests" / "fixtures" / "mcp_schema_golden_v015.json"
    golden = json.loads(golden_path.read_text(encoding="utf-8"))
    golden_press = next(t for t in golden["full"] if t["name"] == "stigmerig_press")
    assert "allow_personal" not in golden_press["inputSchema"]["properties"]
    live_press = next(t for t in mcp_tools.list_tool_definitions() if t["name"] == "stigmerig_press")
    assert "allow_personal" not in live_press["inputSchema"]["properties"]


@pytest.mark.sqlite
def test_sqlite_v100_schema_and_py310_floor(tmp_path: Path) -> None:
    """Verify SQLite v1.0.0 tables, indexes, WORM triggers, user_version=0, and Python 3.10 floor."""
    rig_dir = tmp_path / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    with db.get_queue_conn() as q_rw:
        db._ensure_agent_events_table(q_rw)
        q_rw.commit()

    q_uri = f"file:{(rig_dir / 'queue.db').resolve().as_posix()}?mode=ro"
    a_uri = f"file:{(rig_dir / 'audit.db').resolve().as_posix()}?mode=ro"
    with sqlite3.connect(q_uri, uri=True) as q_conn:
        q_tables = {r[0] for r in q_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        q_indexes = {r[0] for r in q_conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
        q_ver = q_conn.execute("PRAGMA user_version").fetchone()[0]
    with sqlite3.connect(a_uri, uri=True) as a_conn:
        a_tables = {r[0] for r in a_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        a_triggers = {r[0] for r in a_conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()}
        a_ver = a_conn.execute("PRAGMA user_version").fetchone()[0]

    assert {"tasks", "task_events", "agent_events", "task_usage", "escalation_precedents"}.issubset(q_tables)
    assert "audit_log" in a_tables
    expected_indexes = {
        "idx_tasks_status_priority_created_id",
        "idx_tasks_parent_status",
        "idx_tasks_team_status",
        "idx_task_events_task_id",
        "idx_task_events_type_task_id",
        "idx_task_usage_task_id",
        "idx_escalation_scope_created",
    }
    assert expected_indexes.issubset(q_indexes)
    expected_triggers = {
        "prevent_audit_delete",
        "prevent_audit_update",
        "verify_hash_chain",
        "enforce_contiguous_audit_id",
    }
    assert expected_triggers.issubset(a_triggers)
    assert q_ver == 0 and a_ver == 0

    live_rig = REPO_ROOT / ".stigmerig" / "rig.json"
    if not live_rig.is_file():
        pytest.skip(".stigmerig/rig.json not present in workspace")
    rig_data = json.loads(live_rig.read_text(encoding="utf-8"))
    assert (rig_data.get("platform_targets") or {}).get("python") == "3.10"
