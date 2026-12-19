"""Hermetic unit tests for CLI stage events, dirty-test preflight warnings, and review decision cards."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402

_GIT_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
})


def _git_cmd(repo: Path, *args: str) -> str:
    """Run git inside repo with stripped repo override environment variables."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_STRIP}
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _call_cli(argv: List[str], cwd: Path) -> Tuple[int, str, str]:
    """Invoke stigmerig CLI in-process inside cwd and return (rc, stdout, stderr)."""
    out_buf, err_buf = io.StringIO(), io.StringIO()
    prev_cwd = Path.cwd()
    os.chdir(cwd)
    try:
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = cli.main(argv)
    finally:
        os.chdir(prev_cwd)
    return rc, out_buf.getvalue(), err_buf.getvalue()


_GIT_RIG_TEMPLATE: Optional[Path] = None


@pytest.fixture(scope="module", autouse=True)
def _build_git_rig_template(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Build one clean git + StigmeRig template per module to avoid repeated git init calls."""
    global _GIT_RIG_TEMPLATE
    tmpl = tmp_path_factory.mktemp("git_rig_tmpl") / "repo"
    tmpl.mkdir(parents=True, exist_ok=True)
    _git_cmd(tmpl, "init")
    _git_cmd(tmpl, "config", "user.email", "tester@example.com")
    _git_cmd(tmpl, "config", "user.name", "Tester")
    (tmpl / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
    tests_dir = tmpl / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_sample.py").write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    _git_cmd(tmpl, "add", ".")
    _git_cmd(tmpl, "commit", "-m", "initial commit")
    StigmeRigDB(tmpl / ".stigmerig").init_rig(scaffold_icm=False)
    _GIT_RIG_TEMPLATE = tmpl


def _init_git_rig(tmp_path: Path, rig_overrides: Optional[Dict[str, Any]] = None) -> tuple[Path, StigmeRigDB]:
    """Clone the module git+rig template into tmp_path and apply optional rig overrides."""
    repo = tmp_path / "repo"
    if _GIT_RIG_TEMPLATE is not None:
        shutil.copytree(_GIT_RIG_TEMPLATE, repo, symlinks=True)
        rig = StigmeRigDB(repo / ".stigmerig")
    else:
        repo.mkdir(parents=True, exist_ok=True)
        _git_cmd(repo, "init")
        _git_cmd(repo, "config", "user.email", "tester@example.com")
        _git_cmd(repo, "config", "user.name", "Tester")
        (repo / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
        tests_dir = repo / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_sample.py").write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
        _git_cmd(repo, "add", ".")
        _git_cmd(repo, "commit", "-m", "initial commit")
        rig = StigmeRigDB(repo / ".stigmerig")
        rig.init_rig(scaffold_icm=False)
    if rig_overrides:
        cfg_path = repo / ".stigmerig" / "rig.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {"version": "0.2.3"}
        cfg.update(rig_overrides)
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return repo, rig


def test_cli_stage_events_emit_when_agent_events_exists_and_noop_when_absent(tmp_path: Path) -> None:
    """claim_task, submit_for_review, and approve_review emit stage rows only if agent_events exists."""
    repo_no_table = tmp_path / "no_events"
    repo_no_table.mkdir()
    rig_plain = StigmeRigDB(repo_no_table / ".stigmerig")
    rig_plain.init_rig(scaffold_icm=False)
    rig_plain.create_task("TSK-1", "Plain lifecycle", archetype="diff_synthesizer")
    assert rig_plain.claim_task("TSK-1", "builder/TSK-1") is True
    ok, _ = rig_plain.submit_for_review("TSK-1", "builder/TSK-1", "Implemented plain change", verification_cmd="pytest -q")
    assert ok is True
    ok, _ = rig_plain.approve_review("TSK-1", verifier="unit_tester-TSK-1")
    assert ok is True
    with rig_plain.get_queue_conn() as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='agent_events'").fetchone() is None

    repo_with_table, rig = _init_git_rig(tmp_path / "with_events", {"enforce_code_health": False})
    ev_file = repo_with_table / "proof.txt"
    ev_file.write_text("verified\n", encoding="utf-8")
    rig.create_task("TSK-2", "Stage events lifecycle", archetype="diff_synthesizer")
    rig.emit_stage_event("TSK-2", "Worktree", "orchestrator", "Worktree created")
    assert rig.claim_task("TSK-2", "builder/TSK-2") is True
    ok, _ = rig.submit_for_review(
        "TSK-2",
        "builder/TSK-2",
        "Added stage events support",
        verification_cmd="pytest -q",
        evidence_paths=[str(ev_file)],
    )
    assert ok is True
    ok, _ = rig.approve_review("TSK-2", verifier="unit_tester-TSK-2", evidence_paths=[str(ev_file)])
    assert ok is True

    with rig.get_queue_conn() as conn:
        rows = conn.execute(
            "SELECT topic, payload FROM agent_events WHERE task_id = 'TSK-2' ORDER BY rowid ASC"
        ).fetchall()
    topics = [r["topic"] for r in rows]
    assert topics == ["stage.worktree", "stage.claim", "stage.review", "stage.approved"]


def test_dirty_locked_test_preflight_warning_on_plan_advance_and_task_claim(tmp_path: Path) -> None:
    """plan advance --json and task claim --json warn when locked tests are already dirty."""
    repo, rig = _init_git_rig(tmp_path, {"enforce_test_lock": True, "test_lock_mode": "existing_only"})
    rig.create_task("EPIC-1", "Epic", tags="backend", archetype="stigmerig_coordinator")
    plan_file = repo / "PLAN-demo.md"
    plan_file.write_text(
        "# Demo Plan\n\n## Phase 1: Build\n\n- [ ] Ship clean feature [diff_synthesizer]\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_sample.py").write_text("def test_ok() -> None:\n    assert 1 == 1\n", encoding="utf-8")

    rc, out, err = _call_cli(
        ["--rig-dir", ".stigmerig", "plan", "advance", "--epic", "EPIC-1", "--plan", str(plan_file), "--phase", "1", "--json"],
        repo,
    )
    assert rc == 0, err
    adv = json.loads(out)
    assert any("tests/test_sample.py" in w for w in adv.get("warnings", []))

    rc, out, err = _call_cli(
        ["--rig-dir", ".stigmerig", "task", "claim", "--next", "--agent", "builder/next", "--json"],
        repo,
    )
    assert rc == 0, err
    claim_res = json.loads(out)
    assert claim_res["claimed"] is True
    assert any("tests/test_sample.py" in w for w in claim_res.get("warnings", []))


def test_cli_review_card_payload_and_task_list_card_formatting(tmp_path: Path) -> None:
    """task review includes 4-chunk review_card and task list --card prints 4 lines per task."""
    repo, rig = _init_git_rig(
        tmp_path,
        {
            "enforce_test_lock": False,
            "enforce_code_health": False,
            "max_pending_review": 3,
            "high_friction_tags": ["security"],
        },
    )
    ev_file = repo / "evidence.log"
    ev_file.write_text("1 passed\n", encoding="utf-8")
    (repo / "app.py").write_text("def greet() -> str:\n    return 'hello'\n", encoding="utf-8")

    rig.create_task("TSK-10", "Polish CLI review cards", tags="security", archetype="diff_synthesizer")
    assert rig.claim_task("TSK-10", "builder/TSK-10") is True

    rc, out, err = _call_cli(
        [
            "--rig-dir", ".stigmerig",
            "task", "review",
            "--id", "TSK-10",
            "--agent", "builder/TSK-10",
            "--summary", "Render compact review decision cards",
            "--verification-cmd", "pytest -q",
            "--evidence", str(ev_file),
            "--touched", "app.py",
        ],
        repo,
    )
    assert rc == 0, err
    rev = json.loads(out)
    card = rev["review_card"]
    assert card["task_id"] == "TSK-10"
    assert card["gates"] == {"verification": True, "evidence": True}
    assert card["risk_tags"] == ["security"]
    assert card["review_queue"] == "1/3"

    rc, list_out, err = _call_cli(
        ["--rig-dir", ".stigmerig", "task", "list", "--status", "review", "--card"],
        repo,
    )
    assert rc == 0, err
    lines = [ln for ln in list_out.strip().splitlines() if ln.strip()]
    assert len(lines) == 4
    assert lines[0] == "[TSK-10] Render compact review decision cards"
    assert "verify=PASS" in lines[1] and "evidence=PASS" in lines[1] and "queue=1/3" in lines[1]
    assert "net_loc=" in lines[2]
    assert lines[3].strip() == "risk: security"


def test_gate_full_respects_scan_exclude_dirs(tmp_path: Path) -> None:
    """HO-03: run_gate(..., mode='full') ignores files inside scan.exclude_dirs."""
    from stigmerig.gate import run_gate

    repo, _ = _init_git_rig(tmp_path, {"scan": {"exclude_dirs": ["vendored"], "default_targets": ["app.py"]}})
    (repo / "vendored").mkdir()
    body = "\n".join(f"    x += {i}" for i in range(65))
    (repo / "vendored" / "big.py").write_text(f"def too_long() -> int:\n    x = 0\n{body}\n    return x\n", encoding="utf-8")

    report = run_gate(repo / ".stigmerig", mode="full")
    assert report["gates"]["health_diff"] is True
    assert not any(v.get("path") == "vendored/big.py" for v in report["violations"])


def test_scan_locked_diff_uses_literal_pathspecs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """HQ2-01: _scan_locked_diff prepends --literal-pathspecs on git diff calls."""
    import stigmerig.gate as gate_mod

    seen: List[Tuple[str, ...]] = []

    def _fake_git(ws_root: Path, *git_args: str) -> str:
        seen.append(git_args)
        return ""

    monkeypatch.setattr(gate_mod, "_run_git_text", _fake_git)
    gate_mod._scan_locked_diff(tmp_path, "changed", ["tests/test_sample.py"])
    gate_mod._scan_locked_diff(tmp_path, "staged", ["tests/test_sample.py"])
    assert seen[0][:3] == ("--literal-pathspecs", "diff", "-U0")
    assert seen[1][:3] == ("--literal-pathspecs", "diff", "--cached")


def test_resolve_locked_paths_fails_closed_when_ls_tree_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """HQ2-03: _resolve_locked_paths returns cands when git ls-tree fails on a repo with HEAD."""
    import stigmerig.gate as gate_mod

    repo, _ = _init_git_rig(tmp_path, {"enforce_test_lock": True, "test_lock_mode": "existing_only"})

    def _fake_git_lines(ws_root: Path, *git_args: str) -> Optional[List[str]]:
        if git_args[:1] == ("ls-tree",):
            return None
        return ["deadbeef"]

    monkeypatch.setattr(gate_mod, "_run_git_lines", _fake_git_lines)
    locked = gate_mod._resolve_locked_paths(repo, ["tests/test_sample.py"], {"test_lock_mode": "existing_only"})
    assert locked == ["tests/test_sample.py"]


def test_detect_dirty_locked_tests_handles_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """HQ3-01: detect_dirty_locked_tests passes timeout=5 and returns [] on TimeoutExpired."""
    repo, rig = _init_git_rig(tmp_path, {"enforce_test_lock": True, "test_lock_mode": "existing_only"})
    timeouts: List[Any] = []

    def _timeout_run(*args: Any, **kwargs: Any) -> Any:
        timeouts.append(kwargs.get("timeout"))
        raise subprocess.TimeoutExpired(cmd="git", timeout=kwargs.get("timeout", 5))

    monkeypatch.setattr(subprocess, "run", _timeout_run)
    assert rig.detect_dirty_locked_tests(repo_root=repo) == []
    assert timeouts == [5]


def test_verify_appsec_receipt_supports_false_positive_and_blocks_needs_context(tmp_path: Path) -> None:
    """Receipt verifier passes FALSE_POSITIVE and blocks NEEDS_MORE_CONTEXT for human hold."""
    from stigmerig.traps_receipt import verify_appsec_receipt

    base_finding = {
        "id": "F-1",
        "path": "src/a.py",
        "line": 10,
        "check_class": "auth_boundary",
        "severity": "LOW",
        "verifier_model": "Google Gemini (Antigravity)",
        "verifier_conversation_id": "conv-1",
    }
    fp_path = tmp_path / "fp.json"
    fp_path.write_text(json.dumps({"schema_version": 1, "hunters": ["Claude Opus 5.5"], "findings": [{**base_finding, "verdict": "FALSE_POSITIVE"}]}), encoding="utf-8")
    res_fp = verify_appsec_receipt(fp_path)
    assert res_fp["ok"] is True and res_fp["errors"] == []

    nc_path = tmp_path / "nc.json"
    nc_path.write_text(json.dumps({"schema_version": 1, "hunters": ["Claude Opus 5.5"], "findings": [{**base_finding, "verdict": "NEEDS_MORE_CONTEXT"}]}), encoding="utf-8")
    res_nc = verify_appsec_receipt(nc_path)
    assert res_nc["ok"] is False and res_nc["errors"] == []
    assert res_nc["unresolved_findings"] == ["F-1"]


def test_gate_full_ignores_gitignored_env_but_flags_unignored_env(tmp_path: Path) -> None:
    """gate --full ignores gitignored local .env files but blocks untracked/unignored .env."""
    from stigmerig.gate import run_gate

    repo, _ = _init_git_rig(tmp_path, {"scan": {"default_targets": ["app.py"]}})
    (repo / ".gitignore").write_text("local/.env\n", encoding="utf-8")
    _git_cmd(repo, "add", ".gitignore")
    _git_cmd(repo, "commit", "-m", "add gitignore")
    (repo / "local").mkdir()
    (repo / "local" / ".env").write_text("LOCAL_DEV=1\n", encoding="utf-8")

    rep_ignored = run_gate(repo / ".stigmerig", mode="full")
    assert rep_ignored["gates"]["secrets"] is True
    assert rep_ignored["ok"] is True

    (repo / ".env").write_text("LEAK=1\n", encoding="utf-8")
    rep_unignored = run_gate(repo / ".stigmerig", mode="full")
    assert rep_unignored["gates"]["secrets"] is False
    assert any(v.get("path") == ".env" for v in rep_unignored["violations"])


def test_plan_advance_parses_inline_and_subbullet_tags_and_drops_epic_tag(tmp_path: Path) -> None:
    """plan advance parses inline/sub-bullet tags, strips [archetype], and drops 'epic' tag."""
    repo, rig = _init_git_rig(tmp_path, {"enforce_test_lock": False})
    rig.create_task("EPIC-1", "Epic", tags="epic,backend", archetype="stigmerig_coordinator")
    plan_file = repo / "PLAN-tags.md"
    plan_file.write_text(
        "# Plan\n\n## Phase 1: Work\n\n"
        "- [ ] Add multiply helper [diff_synthesizer] (tags: security)\n"
        "- [ ] Add unit tests [unit_tester]\n"
        "  - tags: infra, qa\n",
        encoding="utf-8",
    )
    rc, out, err = _call_cli(
        ["--rig-dir", ".stigmerig", "plan", "advance", "--epic", "EPIC-1", "--plan", str(plan_file), "--phase", "1", "--json"],
        repo,
    )
    assert rc == 0, err
    adv = json.loads(out)
    tasks = adv["tasks"]
    assert tasks[0]["title"] == "Add multiply helper"
    assert tasks[0]["archetype"] == "diff_synthesizer"
    assert set(tasks[0]["tags"].split(",")) == {"backend", "security"}
    assert "epic" not in tasks[0]["tags"].split(",")
    assert tasks[1]["archetype"] == "unit_tester"
    assert set(tasks[1]["tags"].split(",")) == {"backend", "infra", "qa"}

    rc_c, out_c, err_c = _call_cli(
        ["--rig-dir", ".stigmerig", "task", "claim", "--next", "--agent", "builder/t1", "--json"],
        repo,
    )
    assert rc_c == 0, err_c
    assert json.loads(out_c)["claimed"] is True
