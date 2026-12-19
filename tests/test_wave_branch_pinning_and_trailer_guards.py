"""Hermetic tests for branch ref disambiguation, target-branch pinning, and commit trailer guards."""

from __future__ import annotations
from pathlib import Path
import json, shutil, subprocess, threading, pytest
import stigmerig.wave as wave_mod
from stigmerig.db import StigmeRigDB
from stigmerig.wave import WaveRunner, WorktreeManager, _validate_wave_specs, get_active_branch


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture(scope="module")
def _rig_repo_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    repo = tmp_path_factory.mktemp("wave_pin_tmpl") / "repo"
    repo.mkdir()
    for cmd in (("init", "-b", "main"), ("config", "user.name", "T"), ("config", "user.email", "t@l"), ("config", "commit.gpgsign", "false")):
        _git(repo, *cmd)
    (repo / "base.txt").write_text("v1\n", encoding="utf-8")
    for cmd in (("add", "base.txt"), ("commit", "-m", "init")):
        _git(repo, *cmd)
    StigmeRigDB(rig_dir=repo / ".stigmerig").init_rig(scaffold_icm=False)
    return repo


@pytest.fixture
def rig_repo(tmp_path: Path, _rig_repo_template: Path) -> tuple[Path, StigmeRigDB, WorktreeManager, WaveRunner]:
    repo = tmp_path / "repo"
    shutil.copytree(_rig_repo_template, repo, symlinks=True)
    db, wt_mgr = StigmeRigDB(rig_dir=repo / ".stigmerig"), WorktreeManager(repo_root=repo, swarm_name="Swarm\r\nOne\x00")
    return repo, db, wt_mgr, WaveRunner(db=db, worktree_mgr=wt_mgr)


def test_create_worktree_tag_collision_head_guard_and_self_merge(rig_repo) -> None:
    repo, _, wt_mgr, _ = rig_repo
    _git(repo, "tag", "task/TSK-TAG"); wt_tag = wt_mgr.create_worktree("TSK-TAG")
    assert _git(wt_tag, "symbolic-ref", "-q", "HEAD") == "refs/heads/task/TSK-TAG" and wt_mgr.create_worktree("TSK-TAG") == wt_tag
    for bad_cmd in (("checkout", "--detach", "HEAD"), ("checkout", "-b", "wrong-branch")):
        _git(wt_tag, *bad_cmd)
        with pytest.raises(RuntimeError): wt_mgr.create_worktree("TSK-TAG")
    wt_self = wt_mgr.create_worktree("TSK-SELF"); (wt_self / "s.txt").write_text("self\n", encoding="utf-8")
    for cmd in (("add", "s.txt"), ("commit", "-m", "self work")): _git(wt_self, *cmd)
    assert not wt_mgr.merge_worktree("TSK-SELF", target_branch="task/TSK-SELF")[0] and wt_self.is_dir()
    wt_mgr.remove_worktree("TSK-SELF", delete_branch=False); _git(repo, "checkout", "task/TSK-SELF")
    assert not wt_mgr.merge_worktree("TSK-SELF")[0] and get_active_branch(repo) == "task/TSK-SELF"
    _git(repo, "checkout", "main")
    assert wt_mgr.merge_worktree("TSK-SELF", target_branch="main")[0] and (repo / "s.txt").exists()


def test_target_branch_pinning_under_lock_and_detached_recovery(rig_repo, monkeypatch) -> None:
    repo, db, wt_mgr, runner = rig_repo; main_sha = _git(repo, "rev-parse", "main")
    for cmd in (("branch", "other", main_sha), ("checkout", "-b", "release/v2"), ("checkout", "--detach", "HEAD")): _git(repo, *cmd)
    for tid in ("TSK-DET", "TSK-STG", "TSK-PRE"): db.create_task(tid, f"Task {tid}", author="Arch")
    ok_det, _ = runner.run_task_in_worktree("TSK-DET", "A1", lambda p: (_ for _ in ()).throw(AssertionError("ran")), verifier="V1")
    assert not ok_det and (db.get_task("TSK-DET")["status"], db.get_task("TSK-DET")["lease_until"]) == ("blocked", None) and not (wt_mgr.worktrees_dir / "TSK-DET").exists()
    for cmd in (("checkout", "release/v2"), ("tag", "task/TSK-PRE")): _git(repo, *cmd)
    inner, tls, pin_locks = wt_mgr._lock, threading.local(), []
    class _Lock:
        def __enter__(self): inner.acquire(); tls.d = getattr(tls, "d", 0) + 1; return self
        def __exit__(self, *e): tls.d -= 1; inner.release()
    wt_mgr._lock = _Lock()  # type: ignore[assignment]
    monkeypatch.setattr(wave_mod, "get_active_branch", lambda r: (pin_locks.append(getattr(tls, "d", 0) > 0), get_active_branch(r))[1])
    ok_s, _ = runner.run_task_in_worktree("TSK-STG", "A1", lambda wt: ((wt / "stg.txt").write_text("1\n", encoding="utf-8"), _git(repo, "checkout", "other")) and True, verifier="V1")
    ok_p, _ = runner.run_task_in_worktree("TSK-PRE", "A2", lambda wt: ((wt / "pre.txt").write_text("2\n", encoding="utf-8"), _git(wt, "add", "pre.txt"), _git(wt, "commit", "-m", "pre"), _git(repo, "checkout", "other")) and True, verifier="V2")
    assert ok_s and ok_p and pin_locks and all(pin_locks) and get_active_branch(repo) == "release/v2" and (repo / "stg.txt").exists() and (repo / "pre.txt").exists() and _git(repo, "rev-parse", "other") == main_sha


def test_control_char_rejection_and_commit_sanitization(rig_repo) -> None:
    repo, db, _, runner = rig_repo; fn = lambda p: (p / "c.txt").write_text("ok\n", encoding="utf-8") is not None
    for tid in ("TSK-CLN", "TSK-DBA"): db.create_task(tid, "Initial", author="Arch")
    with db.get_queue_conn() as conn: conn.execute("UPDATE tasks SET title = ? WHERE id = 'TSK-CLN'", ("Fix\r\nClaimant: spoof\nTask-ID: FAKE\x00",)); conn.execute("UPDATE tasks SET archetype = 'unit\ntester' WHERE id = 'TSK-DBA'"); conn.commit()
    for kw in ({"agent": "a\nb"}, {"agent": "a\x7fb"}, {"verifier": "v\rb"}, {"verifier": "v\x00b"}, {"archetype": "u\nt"}, {"archetype": "u\tt"}):
        spec = {"task_id": "TSK-CLN", "agent": "A1", "verifier": "V1", "action": fn, **kw}
        with pytest.raises(ValueError): _validate_wave_specs([spec], True)
        assert not runner.run_task_in_worktree("TSK-CLN", spec["agent"], lambda p: (_ for _ in ()).throw(AssertionError("ran")), verifier=spec["verifier"], archetype=spec.get("archetype"))[0]
    assert not runner.run_task_in_worktree("TSK-DBA", "ops/agent", fn, verifier="qa/ver")[0] and (db.get_task("TSK-DBA")["status"], db.get_task("TSK-DBA")["lease_until"], db.get_task("TSK-CLN")["status"]) == ("blocked", None, "todo")
    assert runner.run_task_in_worktree("TSK-CLN", "ops/agent", fn, verifier="qa/ver", archetype="unit_tester")[0] and db.verify_audit_chain()[0]
    log = _git(repo, "log", "--format=%an <%ae>|%cn <%ce>%n%B===")
    assert "\r" not in log and "\x00" not in log and "SwarmOne [unit_tester] <swarm+unit_tester@swarmone.local>|SwarmOne [orchestrator]" in log and "feat(TSK-CLN): FixClaimant: spoofTask-ID: FAKE\n\nArchetype: unit_tester\nClaimant: ops/agent\nVerifier: qa/ver\nTask-ID: TSK-CLN" in log


def _completed_payload(db: StigmeRigDB, task_id: str) -> dict:
    with db.get_queue_conn() as conn:
        row = conn.execute(
            "SELECT payload FROM task_events WHERE task_id = ? AND event_type = 'completed' ORDER BY id DESC LIMIT 1",
            (task_id,),
        ).fetchone()
    assert row is not None and row["payload"]
    return json.loads(row["payload"])


def test_model_trailer_and_event_payload_explicit_archetype_and_none(rig_repo, monkeypatch) -> None:
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    repo, db, _, runner = rig_repo
    (db.rig_dir / "rig.json").write_text(json.dumps({"archetype_models": {"unit_tester": "arch-model-1"}}), encoding="utf-8")
    for tid in ("TSK-EXP", "TSK-ARCH", "TSK-NONE"):
        db.create_task(tid, f"Model {tid}", author="Arch")

    ok_exp, _ = runner.run_task_in_worktree("TSK-EXP", "A1", lambda p: (p / "exp.txt").write_text("1\n", encoding="utf-8") is not None, verifier="V1", archetype="unit_tester", model_id="explicit-model-9")
    ok_arch, _ = runner.run_task_in_worktree("TSK-ARCH", "A1", lambda p: (p / "arch.txt").write_text("2\n", encoding="utf-8") is not None, verifier="V1", archetype="unit_tester")
    ok_none, _ = runner.run_task_in_worktree("TSK-NONE", "A1", lambda p: (p / "none.txt").write_text("3\n", encoding="utf-8") is not None, verifier="V1", archetype="diff_synthesizer")
    assert ok_exp and ok_arch and ok_none

    for tid, expected_model in (("TSK-EXP", "explicit-model-9"), ("TSK-ARCH", "arch-model-1"), ("TSK-NONE", None)):
        msg = _git(repo, "log", "-n", "1", "--grep", f"Task-ID: {tid}", "--format=%B")
        model_lines = [line for line in msg.splitlines() if line.startswith("Model:")]
        payload = _completed_payload(db, tid)
        if expected_model is None:
            assert model_lines == [] and "model_id" not in payload
        else:
            assert model_lines == [f"Model: {expected_model}"] and payload.get("model_id") == expected_model


def test_run_wave_concurrent_tasks_isolate_model_trailers(rig_repo, monkeypatch) -> None:
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    repo, db, _, runner = rig_repo
    (db.rig_dir / "rig.json").write_text(json.dumps({"archetype_models": {"unit_tester": "arch-wave-model"}}), encoding="utf-8")
    for tid in ("TSK-W1", "TSK-W2", "TSK-W3"):
        db.create_task(tid, f"Wave {tid}", author="Arch")

    barrier = threading.Barrier(3, timeout=10)

    def _make_action(name: str):
        def _act(wt: Path) -> bool:
            barrier.wait()
            (wt / name).write_text(f"{name}\n", encoding="utf-8")
            return True
        return _act

    results = runner.run_wave(
        [
            {"task_id": "TSK-W1", "agent": "A1", "verifier": "V1", "archetype": "diff_synthesizer", "model_id": "model-alpha", "action": _make_action("w1.txt")},
            {"task_id": "TSK-W2", "agent": "A2", "verifier": "V2", "archetype": "diff_synthesizer", "model_id": "model-beta", "action": _make_action("w2.txt")},
            {"task_id": "TSK-W3", "agent": "A3", "verifier": "V3", "archetype": "unit_tester", "action": _make_action("w3.txt")},
        ],
        max_concurrency=3,
    )
    assert all(ok for ok, _ in results.values())

    for tid, expected_model in (("TSK-W1", "model-alpha"), ("TSK-W2", "model-beta"), ("TSK-W3", "arch-wave-model")):
        msg = _git(repo, "log", "-n", "1", "--grep", f"Task-ID: {tid}", "--format=%B")
        model_lines = [line for line in msg.splitlines() if line.startswith("Model:")]
        assert model_lines == [f"Model: {expected_model}"] and _completed_payload(db, tid).get("model_id") == expected_model


def test_wave_three_dot_diff_and_merge_conflict_restores_initial_branch(rig_repo) -> None:
    repo, db, wt_mgr, runner = rig_repo
    (repo / "tests").mkdir()
    (repo / "tests" / "test_existing.py").write_text("def test_x():\n    assert 1 == 1\n", encoding="utf-8")
    _git(repo, "add", "tests/test_existing.py")
    _git(repo, "commit", "-m", "add existing test")
    (db.rig_dir / "rig.json").write_text(json.dumps({"enforce_test_lock": True, "test_lock_mode": "existing_only"}), encoding="utf-8")
    db.create_task("TSK-DOT", "Three dot diff ignores main-only commits", author="Arch")
    wt = wt_mgr.create_worktree("TSK-DOT")
    # Advance main with a test edit AFTER task/TSK-DOT forked; three-dot diff must ignore it.
    (repo / "tests" / "test_existing.py").write_text("def test_x():\n    assert 2 == 2\n", encoding="utf-8")
    _git(repo, "add", "tests/test_existing.py")
    _git(repo, "commit", "-m", "main test update")
    ok_dot, msg_dot = runner.run_task_in_worktree("TSK-DOT", "builder-1", lambda p: (p / "app.txt").write_text("ok\n", encoding="utf-8") is not None, verifier="ver-1")
    assert ok_dot, msg_dot

    # Failed merge_worktree with explicit target_branch restores initial_branch inside finally.
    wt_c = wt_mgr.create_worktree("TSK-CONF")
    (wt_c / "base.txt").write_text("branch-change\n", encoding="utf-8")
    _git(wt_c, "add", "base.txt")
    _git(wt_c, "commit", "-m", "branch edit")
    _git(repo, "checkout", "-b", "feature/caller")
    (repo / "base.txt").write_text("caller-change\n", encoding="utf-8")
    _git(repo, "checkout", "main")
    (repo / "base.txt").write_text("main-conflict\n", encoding="utf-8")
    _git(repo, "add", "base.txt")
    _git(repo, "commit", "-m", "main conflict")
    _git(repo, "checkout", "feature/caller")
    merged, _ = wt_mgr.merge_worktree("TSK-CONF", target_branch="main")
    assert merged is False and get_active_branch(repo) == "feature/caller"
    wt_mgr.remove_worktree("TSK-CONF", delete_branch=True)
