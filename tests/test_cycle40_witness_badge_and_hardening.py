"""Hermetic unit tests for Cycle 40: witness badge, cache, Rust skipper, team gate, chain policy, MCP role."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import nist_report  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import (  # noqa: E402
    AirgapViolation,
    evaluate_tool_access,
    load_guard_config,
    validate_tool_access,
)
from stigmerig.nist_report import build_nist_compliance_report  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402
from stigmerig.traps_engine import _skip_rust_non_code_token  # noqa: E402

UI_COMPLIANCE_JS = SRC_DIR / "stigmerig" / "ui" / "compliance.js"
NIST_REPORT_PY = SRC_DIR / "stigmerig" / "nist_report.py"


def _strip_js_comments(source: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", source)
    return re.sub(r"//[^\n]*", "", no_block)


def _init_rig_with_audit(tmp_path: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.log_audit("TSK-C40-1", "verify", "agent-1", "verified", payload="ok")
    return rig


def test_nist_report_never_imports_stigmerig_db(tmp_path: Path) -> None:
    """Importing nist_report and running build_nist_compliance_report never imports stigmerig.db."""
    rig = _init_rig_with_audit(tmp_path, "no_db_import")
    (rig.rig_dir / "audit_witness.json").write_text("{}", encoding="utf-8")
    tree = ast.parse(NIST_REPORT_PY.read_text(encoding="utf-8"), filename=str(NIST_REPORT_PY))
    top_imports = [
        n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))
    ]
    assert all(
        not any("stigmerig.db" == a.name or a.name.startswith("stigmerig.db.") for a in n.names)
        if isinstance(n, ast.Import)
        else (n.module or "") != "stigmerig.db"
        for n in top_imports
    )
    probe = (
        "import sys; from pathlib import Path; "
        "from stigmerig.nist_report import build_nist_compliance_report; "
        "assert 'stigmerig.db' not in sys.modules; "
        f"build_nist_compliance_report(Path({str(rig.rig_dir)!r})); "
        "assert 'stigmerig.db' not in sys.modules"
    )
    env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
    proc = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stigmerig.db was imported: {proc.stderr}"


def test_build_nist_report_without_witness_file_is_unanchored_local(tmp_path: Path) -> None:
    """Default report preserves 8-key contract; opt-in witness_posture reports unanchored_local."""
    rig = _init_rig_with_audit(tmp_path, "no_witness")
    assert "witness_posture" not in build_nist_compliance_report(rig.rig_dir)
    report = build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)
    assert report["witness_posture"] == {
        "status": "unanchored_local",
        "witness_verified": False,
        "anchor_signed": False,
        "prefix_only": False,
        "anchor": None,
    }


def test_build_nist_report_invalid_and_symlink_witness_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Malformed, non-dict, deeply nested, unreadable, or symlinked witness fails closed."""
    rig = _init_rig_with_audit(tmp_path, "bad_witness")
    wpath = rig.rig_dir / "audit_witness.json"

    wpath.write_text("{not-json", encoding="utf-8")
    assert build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)["witness_posture"]["status"] == "invalid"

    wpath.write_text("[]", encoding="utf-8")
    assert build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)["witness_posture"]["status"] == "invalid"

    wpath.write_text('{"schema_version": 1}', encoding="utf-8")
    monkeypatch.setattr(nist_report, "_read_regular_nonlink_text", lambda *_a, **_kw: None)
    assert build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)["witness_posture"]["status"] == "invalid"
    monkeypatch.undo()

    monkeypatch.setattr(nist_report, "_is_reparse_link", lambda p: Path(p) == wpath)
    assert build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)["witness_posture"]["status"] == "invalid"


def test_witness_stat_cache_hits_within_ttl_and_invalidates_on_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Stat-and-digest cache avoids repeated verify_audit_witness calls and invalidates on change."""
    with nist_report._WITNESS_CACHE_LOCK:
        nist_report._WITNESS_CACHE.clear()
    rig = _init_rig_with_audit(tmp_path, "cached_witness")
    wpath = rig.rig_dir / "audit_witness.json"
    wpath.write_text(json.dumps({"stub": 1}), encoding="utf-8")

    calls = 0

    def _fake_verify(rig_dir: Path, witness: Any, *, require_signed: bool = False) -> Dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"ok": True, "prefix_only": False, "anchor_signed": True, "anchor": "refs/tags/w1"}

    monkeypatch.setattr(nist_report, "verify_audit_witness", _fake_verify)
    first = build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)
    second = build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)
    assert calls == 1
    assert first["witness_posture"]["status"] == "signed_git_tag"
    assert second["witness_posture"]["anchor"] == "refs/tags/w1"

    wpath.write_text(json.dumps({"stub": 1, "extra": "changed-size"}), encoding="utf-8")
    st = wpath.stat()
    os.utime(wpath, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)
    assert calls == 2

    rig.log_audit("TSK-C40-2", "verify", "agent-1", "verified", payload="wal-advance")
    build_nist_compliance_report(rig.rig_dir, include_witness_posture=True)
    assert calls == 3


def test_compliance_js_static_witness_and_cowan_invariants() -> None:
    """audit_view.js has zero HTML sinks and includes NIST/WORM Witness posture card within 4 cards."""
    audit_path = SRC_DIR / "stigmerig" / "ui" / "views" / "audit_view.js"
    code = _strip_js_comments(audit_path.read_text(encoding="utf-8"))
    for bad in ("inner" + "HTML", "outer" + "HTML", "document.write"):
        assert bad not in code
    assert "NIST & WORM Witness" in code
    assert "SafeDOM" in code


def test_compliance_js_witness_badge_node_vm() -> None:
    """Modular audit_view.js parses cleanly under Node and registers with ViewRegistry."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not found on PATH")
    audit_path = (SRC_DIR / "stigmerig" / "ui" / "views" / "audit_view.js").resolve()
    contract_path = (SRC_DIR / "stigmerig" / "ui" / "shared" / "plugin_contract.js").resolve()
    proc = subprocess.run(
        [
            node_bin,
            "--input-type=module",
            "-e",
            f"const c = await import('{contract_path.as_uri()}');"
            f"await import('{audit_path.as_uri()}');"
            "if (!c.ViewRegistry.get('audit')) process.exit(2);",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize(
    ("src", "idx", "expected_next"),
    [
        ("// line comment\nlet x = 1;", 0, len("// line comment\n")),
        ("// eof comment", 0, len("// eof comment")),
        ("/* outer /* inner */ still */let y;", 0, len("/* outer /* inner */ still */")),
        ('r#"raw "inner"!"# + z', 0, len('r#"raw "inner"!"#')),
        ('b"byte \\"str\\"" + z', 0, len('b"byte \\"str\\""')),
        ('c"cstr \\"str\\"" + z', 0, len('c"cstr \\"str\\""')),
        ('br#"raw byte"# + z', 0, len('br#"raw byte"#')),
        ('cr#"raw cstr"# + z', 0, len('cr#"raw cstr"#')),
    ],
)
def test_skip_rust_non_code_token_comments_and_strings(src: str, idx: int, expected_next: int) -> None:
    """_skip_rust_non_code_token advances past line/nested comments and raw/byte/C strings."""
    assert _skip_rust_non_code_token(src, idx, len(src)) == expected_next


@pytest.mark.parametrize(
    ("src", "idx", "expected_next"),
    [
        ("b'x' + 1", 0, len("b'x'")),
        ("b'\\x41' + 1", 0, len("b'\\x41'")),
        ("'a' + 1", 0, len("'a'")),
        ("'\\u{1F600}' + 1", 0, len("'\\u{1F600}'")),
        ("'static", 0, 0),
        ('foo_r#"x"#', 4, 4),
    ],
)
def test_skip_rust_non_code_token_char_byte_literals_and_guards(src: str, idx: int, expected_next: int) -> None:
    """_skip_rust_non_code_token handles byte/char literals and leaves lifetimes or ident prefixes."""
    assert _skip_rust_non_code_token(src, idx, len(src)) == expected_next


def test_enforce_allowed_team_blocks_submit_complete_and_fail_after_removal(tmp_path: Path) -> None:
    """Removing a team from rig.json blocks submit_for_review, complete_task, and fail_task."""
    rig = StigmeRigDB(rig_dir=tmp_path / "team_gate" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    cfg_path = rig.rig_dir / "rig.json"
    cfg_path.write_text(json.dumps({"allowed_teams": ["alpha", "default"]}), encoding="utf-8")

    for tid in ("TSK-SUB-1", "TSK-CMP-1", "TSK-FAIL-1"):
        rig.create_task(tid, f"Task {tid}", team="alpha")
        rig.claim_task(tid, agent="worker-1")

    cfg_path.write_text(json.dumps({"allowed_teams": ["default"]}), encoding="utf-8")

    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.submit_for_review("TSK-SUB-1", "worker-1", "done", verification_cmd="pytest -q", diffstat="1 file")
    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.complete_task("TSK-CMP-1", "worker-1", verifier="reviewer-1")
    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.fail_task("TSK-FAIL-1", "worker-1", "blocked by team removal")


def test_enforce_allowed_team_blocks_approve_review_after_removal(tmp_path: Path) -> None:
    """Removing a team from rig.json after review submission blocks approve_review."""
    rig = StigmeRigDB(rig_dir=tmp_path / "approve_gate" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    cfg_path = rig.rig_dir / "rig.json"
    cfg_path.write_text(json.dumps({"allowed_teams": ["alpha", "default"]}), encoding="utf-8")

    rig.create_task("TSK-APP-1", "Review task", team="alpha")
    rig.claim_task("TSK-APP-1", agent="worker-1")
    ok, msg = rig.submit_for_review("TSK-APP-1", "worker-1", "ready", verification_cmd="pytest -q", diffstat="1 file")
    assert ok, msg

    cfg_path.write_text(json.dumps({"allowed_teams": ["default"]}), encoding="utf-8")
    with pytest.raises(PermissionError, match="allowed_teams"):
        rig.approve_review("TSK-APP-1", "reviewer-1")


def test_validate_rig_policy_catches_invalid_external_chain_without_lockfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """validate_rig_policy catches invalid STIGMERIG_POLICY_CHAIN escalation policy without policy.lock.json."""
    rig_dir = tmp_path / "chain_no_lock" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}), encoding="utf-8")
    assert not (rig_dir / "policy.lock.json").exists()

    layer_path = tmp_path / "org_policy.json"
    layer_path.write_text(json.dumps({"escalation_policy": {"approval_threshold": 0}}), encoding="utf-8")
    monkeypatch.setenv("STIGMERIG_POLICY_CHAIN", str(layer_path))

    res = validate_rig_policy(rig_dir)
    assert res["ok"] is False
    assert res["exit_code"] == 1
    assert res["status"] == "FAIL"
    assert "invalid_escalation_policy" in [item["code"] for item in res["issues"]]


@pytest.mark.parametrize("bad_role", [None, "", "   ", "\t"])
def test_mcp_guard_fails_closed_when_roles_configured_and_role_missing(
    tmp_path: Path, bad_role: Any
) -> None:
    """evaluate_tool_access and validate_tool_access fail closed with role_required when mcp.roles is non-empty."""
    root = tmp_path / "mcp_role_req"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(
        json.dumps({"mcp": {"roles": {"reader": ["stigmerig_task_list"]}}}),
        encoding="utf-8",
    )
    cfg = load_guard_config(root)

    ok, reason = evaluate_tool_access(cfg, "stigmerig_task_list", role=bad_role)
    assert (ok, reason) == (False, "role_required")
    with pytest.raises(AirgapViolation, match="STIGMERIG_MCP_ROLE is required"):
        validate_tool_access(cfg, "stigmerig_task_list", role=bad_role)

    assert evaluate_tool_access(cfg, "stigmerig_task_list", role="reader") == (True, "allowed")
    validate_tool_access(cfg, "stigmerig_task_list", role="reader")
