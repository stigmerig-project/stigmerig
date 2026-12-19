"""Hermetic test suite for StigmeRig leaks, gitops, plan, and L0 budget checks."""

from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db as sr_db  # noqa: E402
from stigmerig import gitops, leaks, plan  # noqa: E402


def _dummy_api_key() -> str:
    """Build a synthetic token at runtime without literal secret strings."""
    return "sk-" + ("a1b2" * 6)


def _dummy_pem_header() -> str:
    """Build a synthetic PEM header at runtime without literal key strings."""
    return "-----" + "BEGIN RSA PRIVATE KEY" + "-----"


@pytest.fixture(scope="module")
def _git_repo_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    tpl = tmp_path_factory.mktemp("git_repo_tpl") / "repo"
    tpl.mkdir()
    for cmd in (
        ("init", "-b", "_tpl"),
        ("config", "user.name", "Test User"),
        ("config", "user.email", "test@example.com"),
        ("config", "commit.gpgSign", "false"),
        ("config", "tag.gpgSign", "false"),
        ("config", "core.fsmonitor", "false"),
    ):
        subprocess.run(["git", *cmd], cwd=tpl, check=True, capture_output=True)
    return tpl


@pytest.fixture(scope="module")
def _bare_origin_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    bare = tmp_path_factory.mktemp("bare_origin_tpl") / "origin.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    return bare


def _init_git_repo(repo_dir: Path, template_repo: Path) -> None:
    """Clone a scratch git repo from the module-scoped template directory."""
    shutil.copytree(template_repo, repo_dir, dirs_exist_ok=True)


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run stigmerig CLI in-process with cwd switched cleanly and stdout/stderr captured."""
    import contextlib
    import io
    from stigmerig.cli import main as cli_main

    out_buf, err_buf = io.StringIO(), io.StringIO()
    prev_cwd = os.getcwd()
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = int(cli_main(args))
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
    finally:
        os.chdir(prev_cwd)
    return subprocess.CompletedProcess(
        args=[sys.executable, "-m", "stigmerig", *args],
        returncode=rc,
        stdout=out_buf.getvalue(),
        stderr=err_buf.getvalue(),
    )


def test_leaks_module_has_zero_self_matches() -> None:
    leaks_src = SRC_DIR / "stigmerig" / "leaks.py"
    assert leaks.scan_file_for_secrets(leaks_src) == []


def test_leaks_staged_paths_env_sentinel_and_history(tmp_path: Path, _git_repo_template: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_git_repo(repo, _git_repo_template)

    clean_py = repo / "clean.py"
    clean_py.write_text("VALUE = 42\n", encoding="utf-8")
    subprocess.run(["git", "add", "clean.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    private_dir = repo / "private_dir"
    private_dir.mkdir()
    (private_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    (private_dir / "secret.py").write_text(f"TOKEN = '{_dummy_api_key()}'\n", encoding="utf-8")
    (repo / ".env").write_text("LOCAL_DEV=1\n", encoding="utf-8")

    res_walk = leaks.scan_secrets_in_paths(repo, sentinel_files=("DO_NOT_READ_UNLESS_REQUESTED.md",))
    assert res_walk["ok"] is True
    assert any(w["type"] == "env_file" for w in res_walk["warnings"])

    staged_bad = repo / "staged_bad.py"
    staged_bad.write_text(f"KEY_HDR = '{_dummy_pem_header()}'\n", encoding="utf-8")
    subprocess.run(["git", "add", "staged_bad.py"], cwd=repo, check=True, capture_output=True)

    res_staged = leaks.scan_secrets_in_paths(repo, staged_only=True)
    assert res_staged["ok"] is False
    assert any("PEM Private Key" in item["description"] for item in res_staged["findings"])

    proc = _run_cli(["secrets", "scan", "--root", str(repo), "--staged", "--json"], cwd=repo)
    assert proc.returncode == 1
    assert json.loads(proc.stdout)["ok"] is False

    subprocess.run(["git", "commit", "-m", "add secret"], cwd=repo, check=True, capture_output=True)
    staged_bad.unlink()
    subprocess.run(["git", "add", "staged_bad.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "remove secret"], cwd=repo, check=True, capture_output=True)

    res_clean_staged = leaks.scan_secrets_in_paths(repo, staged_only=True)
    assert res_clean_staged["ok"] is True
    res_hist = leaks.scan_secrets_in_paths(repo, paths=[str(clean_py)], git_history=2)
    assert res_hist["ok"] is False
    assert any(item.get("source") == "git_history" for item in res_hist["findings"])


def test_gitops_lock_recovery_and_checkpoint_pre_post_push(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    _git_repo_template: Path,
    _bare_origin_template: Path,
) -> None:
    bare_origin = tmp_path / "origin.git"
    shutil.copytree(_bare_origin_template, bare_origin)

    repo = tmp_path / "work"
    repo.mkdir()
    _init_git_repo(repo, _git_repo_template)
    subprocess.run(["git", "checkout", "-b", "main"], cwd=repo, check=True, capture_output=True)
    app_file = repo / "app.txt"
    app_file.write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.txt"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", str(bare_origin)], cwd=repo, check=True, capture_output=True)

    lock_file = repo / ".git" / "index.lock"
    lock_file.write_text("stale", encoding="utf-8")
    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: ["PID 9999"])
    blocked = gitops.recover_git_locks(repo)
    assert blocked["status"] == "BLOCKED" and lock_file.exists()

    proc_blocked = _run_cli(["worktree", "recover", "--root", str(repo), "--dry-run", "--json"], cwd=repo)
    assert proc_blocked.returncode == 0
    assert json.loads(proc_blocked.stdout)["status"] == "DRY_RUN"

    forced = gitops.recover_git_locks(repo, force=True)
    assert forced["ok"] is True and not lock_file.exists()

    cp = gitops.create_checkpoint(repo, "WAVE-1")
    assert cp["checkpoint"] == "checkpoint/pre-WAVE-1"
    app_file.write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.txt"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "v2"], cwd=repo, check=True, capture_output=True)
    untracked = repo / "notes.tmp"
    untracked.write_text("keep me", encoding="utf-8")

    with pytest.raises(PermissionError):
        gitops.restore_checkpoint(repo, epic_id="WAVE-1")

    proc_gate = _run_cli(["checkpoint", "restore", "--root", str(repo), "--epic-id", "WAVE-1"], cwd=repo)
    assert proc_gate.returncode == 2

    restored = gitops.restore_checkpoint(repo, epic_id="WAVE-1", confirm_destructive=True)
    assert restored["action"] == "reset" and app_file.read_text(encoding="utf-8") == "v1\n"
    assert untracked.read_text(encoding="utf-8") == "keep me"

    app_file.write_text("v3\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.txt"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "v3"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=repo, check=True, capture_output=True)

    reverted = gitops.restore_checkpoint(repo, epic_id="WAVE-1")
    assert reverted["mode"] == "POST_PUSH" and reverted["action"] == "revert"
    assert app_file.read_text(encoding="utf-8") == "v1\n"


def test_plan_advancement_doc_lock_and_init_l0_budget(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    rig = sr_db.StigmeRigDB(rig_dir=ws / ".stigmerig")
    rig.init_rig(scaffold_icm=True)
    rig.create_task("EP-001", "Root Epic", tags="consolidation")
    rig.create_task("TK-001", "Doc-Lock / State Sync", parent_id="EP-001", tags="consolidation,doc-lock", archetype="prose_auditor")

    plan_md = ws / "PLAN.md"
    plan_md.write_text(
        "# Plan\n\n## Specification\n1. `foo.py` [CREATE]:\n   - Build `foo.py` helper.\n\n"
        "### Phase 1: Checked\n- [x] Done step\n\n"
        "### Phase 2: Four Tasks\n"
        "- [ ] Task A\n  - files: foo.py\n"
        "- [ ] Task B\n- [ ] Task C\n- [ ] Task D\n\n"
        "### Phase 3: Five Tasks\n"
        "- [ ] T1\n- [ ] T2\n- [ ] T3\n- [ ] T4\n- [ ] T5\n",
        encoding="utf-8",
    )

    phases = plan.discover_plan_phases(plan_md)
    assert [(p["phase_id"], p["unchecked_count"]) for p in phases] == [("1", 0), ("2", 4), ("3", 5)]

    too_many = plan.advance_plan_phase(rig, "EP-001", plan_md, phase_override="3")
    assert too_many["ok"] is False and too_many["error"] == "ROLLING_WAVE_CAP_EXCEEDED"
    assert too_many["available_capacity"] == 4

    seeded = plan.advance_plan_phase(rig, "EP-001", plan_md)
    assert seeded["ok"] is True and seeded["phase"] == "2" and seeded["seeded_count"] == 4

    for t in seeded["tasks"]:
        assert rig.claim_task(t["id"], agent="builder") is True
        done_ok, done_msg = rig.complete_task(t["id"], agent="builder", verifier="reviewer")
        assert done_ok is True, done_msg

    plan_done = ws / "PLAN_DONE.md"
    plan_done.write_text("### Phase 1: Checked\n- [x] Done\n", encoding="utf-8")
    blocked_final = plan.advance_plan_phase(rig, "EP-001", plan_done)
    assert blocked_final["ok"] is False and blocked_final["error"] == "ACTIVE_TASKS_REMAIN"

    assert rig.claim_task("TK-001", agent="prose_auditor-1") is True
    dl_ok, dl_msg = rig.complete_task("TK-001", agent="prose_auditor-1", verifier="reviewer")
    assert dl_ok is True, dl_msg
    all_done = plan.advance_plan_phase(rig, "EP-001", plan_done)
    assert all_done["ok"] is True and all_done["all_phases_complete"] is True

    proc_ok = _run_cli(["--rig-dir", str(rig.rig_dir), "init", "--check", "--max-lines", "80", "--max-tokens", "1200"], cwd=ws)
    assert proc_ok.returncode == 0
    proc_fail = _run_cli(["--rig-dir", str(rig.rig_dir), "init", "--check", "--max-lines", "2"], cwd=ws)
    assert proc_fail.returncode == 1

    hydrated = plan._hydrate_spec_context(
        ["`first.py`\n" + ("alpha " * 30), "`second.py`\n### Omitted Section Header\n" + ("beta " * 30)],
        ["first.py", "second.py"],
        ["Explicit line"],
        max_chars=120,
    )
    assert hydrated is not None
    assert "SPEC TRUNCATED at 120 chars" in hydrated
    assert "omitted sections: ### Omitted Section Header" in hydrated


def test_plan_wip_cap_config_cli_and_refocus(tmp_path: Path) -> None:
    """Verify opt-in rig.json max_active_plans validation, `stigmerig plan wip`, and refocus surfacing."""
    ws = tmp_path / "wip_ws"
    rig_dir = ws / ".stigmerig"
    plans_dir = ws / "docs" / "plans"
    plans_dir.mkdir(parents=True)
    rig = sr_db.StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)

    # Default opt-in disabled (max_active_plans is None)
    default_res = plan.check_active_plans_wip(rig_dir)
    assert default_res["ok"] is True
    assert default_res["max_active_plans"] is None

    # Invalid config values rejected
    rig_json = rig_dir / "rig.json"
    rig_json.write_text(json.dumps({"max_active_plans": 0}), encoding="utf-8")
    with pytest.raises(ValueError, match="max_active_plans"):
        sr_db.load_rig_config(rig_dir)

    # Valid opt-in cap = 2
    rig_json.write_text(json.dumps({"plans_dir": "docs/plans", "max_active_plans": 2}), encoding="utf-8")
    for fname in ("PLAN-one.md", "PLAN-two.md", "SPK-spike.md", "LRN-notes.md", "README.md"):
        (plans_dir / fname).write_text("# Plan\n", encoding="utf-8")
    completed = plans_dir / "completed"
    completed.mkdir()
    (completed / "PLAN-archived.md").write_text("# Done\n", encoding="utf-8")

    proc_ok = _run_cli(["--rig-dir", str(rig_dir), "plan", "wip", "--json"], cwd=ws)
    assert proc_ok.returncode == 0
    ok_payload = json.loads(proc_ok.stdout)
    assert ok_payload["ok"] is True
    assert ok_payload["active_count"] == 2
    assert ok_payload["max_active_plans"] == 2
    assert ok_payload["active_plans"] == ["PLAN-one.md", "PLAN-two.md"]

    # Refocus surfaces plans=2/2 when configured
    proc_rf = _run_cli(["--rig-dir", str(rig_dir), "refocus"], cwd=ws)
    assert proc_rf.returncode == 0
    assert "plans=2/2" in proc_rf.stdout
    proc_rf_json = _run_cli(["--rig-dir", str(rig_dir), "refocus", "--json"], cwd=ws)
    assert proc_rf_json.returncode == 0
    rf_payload = json.loads(proc_rf_json.stdout)
    assert rf_payload["plan_wip"]["active_count"] == 2
    assert rf_payload["plan_wip"]["max_active_plans"] == 2

    # 3rd active plan exceeds cap -> exit 1
    (plans_dir / "PLAN-three.md").write_text("# Over cap\n", encoding="utf-8")
    proc_fail = _run_cli(["--rig-dir", str(rig_dir), "plan", "wip", "--json"], cwd=ws)
    assert proc_fail.returncode == 1
    fail_payload = json.loads(proc_fail.stdout)
    assert fail_payload["ok"] is False
    assert fail_payload["active_count"] == 3


def test_v030_s3_11_concurrent_advance_plan_phase_no_duplicate_wave(tmp_path: Path) -> None:
    """V030-S3-11: Concurrent advance_plan_phase on the same epic seeds once with zero ID collisions."""
    ws = tmp_path / "race_ws"
    ws.mkdir()
    rig = sr_db.StigmeRigDB(rig_dir=ws / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("EP-RACE", "Race Epic", archetype="stigmerig_coordinator", tags="epic")

    plan_md = ws / "PLAN.md"
    plan_md.write_text(
        "# Race Plan\n\n### Phase 1: Wave One\n"
        "- [ ] Step Alpha\n- [ ] Step Beta\n- [ ] Step Gamma\n",
        encoding="utf-8",
    )

    barrier = threading.Barrier(2, timeout=5.0)

    def _advance() -> dict[str, object]:
        w_rig = sr_db.StigmeRigDB(rig_dir=rig.rig_dir)
        barrier.wait()
        return plan.advance_plan_phase(w_rig, "EP-RACE", plan_md)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = [f.result() for f in (pool.submit(_advance), pool.submit(_advance))]

    winners = [r for r in results if r.get("ok") is True]
    losers = [r for r in results if r.get("ok") is False]
    assert len(winners) == 1 and len(losers) == 1
    assert winners[0]["seeded_count"] == 3
    assert losers[0]["error"] == "ACTIVE_TASKS_REMAIN"

    children = rig.list_tasks(parent_id="EP-RACE")
    assert len(children) == 3
    assert len({c["id"] for c in children}) == 3
    assert rig.verify_audit_chain()[0] is True
