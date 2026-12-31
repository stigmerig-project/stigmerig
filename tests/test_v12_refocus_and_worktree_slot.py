"""Red-First tests for TASK-2143: policy script/env rejection, worktree slots, doctor stale disk MB, and refocus --task."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time
from typing import Any

import pytest

from stigmerig import cli
from stigmerig.policy import explain_policy_code, validate_rig_policy
from stigmerig.traps_config import load_rig_config
from stigmerig.wave import WorktreeManager


def _run_cli(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    """Invoke cli.main in-process, catching SystemExit from argparse."""
    capsys.readouterr()
    try:
        rc = cli.main(argv)
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _init_git_repo(repo: Path) -> str:
    """Create a minimal git repo with one commit and return HEAD sha."""
    repo.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True, text=True)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=str(repo), check=True, capture_output=True, text=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True, text=True, env=env)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, capture_output=True, text=True)
    return head.stdout.strip()


def _init_rig(repo: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    """Initialize a .stigmerig directory inside repo."""
    rig_dir = repo / ".stigmerig"
    rc, _out, err = _run_cli(["--rig-dir", str(rig_dir), "init", "--no-icm"], capsys)
    assert rc == 0, f"init failed: {err}"
    return rig_dir


def _write_rig_json(rig_dir: Path, payload: dict[str, Any]) -> None:
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _seed_task_refocus_state(
    rig_dir: Path,
    task_id: str,
    title: str,
    claimed_paths: list[str],
    capsys: pytest.CaptureFixture[str],
    *,
    personal: bool = False,
) -> None:
    """Seed a task, optional claimed_paths_json, trap, and audit entry."""
    rc, _out, err = _run_cli(["--rig-dir", str(rig_dir), "task", "create", "--id", task_id, "--title", title], capsys)
    assert rc == 0, f"task create failed: {err}"
    rc, _out, err = _run_cli(["--rig-dir", str(rig_dir), "task", "claim", "--id", task_id, "--agent", "DevA"], capsys)
    assert rc == 0, f"task claim failed: {err}"
    _run_cli(["--rig-dir", str(rig_dir), "traps", "seed", "--pack", "python"], capsys)
    _run_cli(["--rig-dir", str(rig_dir), "audit", "log", "--task", task_id, "--agent", "DevA", "--summary", "seed"], capsys)

    with sqlite3.connect(str(rig_dir / "queue.db")) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "claimed_paths_json" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN claimed_paths_json TEXT NOT NULL DEFAULT '[]'")
        conn.execute("UPDATE tasks SET claimed_paths_json = ? WHERE id = ?", (json.dumps(claimed_paths), task_id))
        if personal:
            conn.execute("UPDATE tasks SET team = 'personal', tags = '[\"personal\"]' WHERE id = ?", (task_id,))
        conn.commit()


# 1. policy_rejects_worktree_scripts tests


@pytest.mark.parametrize(
    "cfg",
    [
        {"worktree": {"setup_script": "scripts/setup.sh"}},
        {"worktree": {"setup_hooks": ["echo pwn"]}},
        {"worktree": {"setup_command": "make dev"}},
        {"worktree_setup_script": "setup.sh"},
    ],
)
def test_policy_rejects_worktree_scripts_and_hooks(tmp_path: Path, cfg: dict[str, Any]) -> None:
    rig_dir = tmp_path / "rig_scripts" / ".stigmerig"
    _write_rig_json(rig_dir, cfg)

    res = validate_rig_policy(rig_dir)
    codes = {issue["code"] for issue in res["issues"]}
    assert res["ok"] is False
    assert res["exit_code"] != 0
    assert "POLICY_WORKTREE_SCRIPT_BANNED" in codes

    exp = explain_policy_code("POLICY_WORKTREE_SCRIPT_BANNED")
    assert exp["ok"] is True
    assert "CVE-2026-41679" in exp["explanation"]


@pytest.mark.parametrize(
    "cfg",
    [
        {"worktree": {"copy_env": True}},
        {"worktree": {"env_files": [".env"]}},
        {"worktree_copy_env": True},
    ],
)
def test_policy_rejects_worktree_scripts_env_copy(tmp_path: Path, cfg: dict[str, Any]) -> None:
    rig_dir = tmp_path / "rig_env" / ".stigmerig"
    _write_rig_json(rig_dir, cfg)

    res = validate_rig_policy(rig_dir)
    codes = {issue["code"] for issue in res["issues"]}
    assert res["ok"] is False
    assert "POLICY_WORKTREE_ENV_COPY_BANNED" in codes

    exp = explain_policy_code("POLICY_WORKTREE_ENV_COPY_BANNED")
    assert exp["ok"] is True
    assert "secret sprawl" in exp["explanation"].lower()


def test_policy_rejects_worktree_scripts_hook_guard_defaults(tmp_path: Path) -> None:
    rig_omitted = tmp_path / "omitted" / ".stigmerig"
    _write_rig_json(rig_omitted, {"enforce_code_health": True})
    omitted_cfg = load_rig_config(rig_omitted)
    assert isinstance(omitted_cfg, dict)
    assert validate_rig_policy(rig_omitted)["ok"] is True

    rig_optin = tmp_path / "optin" / ".stigmerig"
    _write_rig_json(rig_optin, {"enforce_code_health": True, "hook_guard": {"enabled": True}})
    assert validate_rig_policy(rig_optin)["ok"] is True

    optin_cfg = load_rig_config(rig_optin)
    assert "hook_guard" in optin_cfg
    globs = set(optin_cfg["hook_guard"].get("protected_globs") or [])
    expected = {
        ".stigmerig/rig.json",
        ".stigmerig/policy.lock.json",
        ".stigmerig/traps.json",
        ".claude/settings*.json",
        ".cursor/hooks.json",
        ".agents/hooks*",
    }
    assert expected.issubset(globs)


# 2. worktree_slot_and_doctor tests


def test_worktree_slot_and_doctor_parallel_slot_uniqueness(tmp_path: Path) -> None:
    repo = tmp_path / "repo_slots"
    _init_git_repo(repo)
    mgr = WorktreeManager(repo_root=repo)
    had_slot_env = "STIGMERIG_WORKTREE_SLOT" in os.environ
    task_ids = ["TSK-SLOT-1", "TSK-SLOT-2", "TSK-SLOT-3", "TSK-SLOT-4"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        paths = list(pool.map(mgr.create_worktree, task_ids))
    assert all(p.is_dir() for p in paths)

    assert hasattr(mgr, "get_worktree_slot"), "WorktreeManager.get_worktree_slot not implemented"
    assert hasattr(mgr, "build_worktree_env"), "WorktreeManager.build_worktree_env not implemented"

    slots = {tid: mgr.get_worktree_slot(tid) for tid in task_ids}
    assert set(slots.values()) == {0, 1, 2, 3}
    for tid, slot in slots.items():
        env = mgr.build_worktree_env(tid)
        assert env["STIGMERIG_WORKTREE_SLOT"] == str(slot)

    if not had_slot_env:
        assert "STIGMERIG_WORKTREE_SLOT" not in os.environ

    freed_tid = min(task_ids, key=lambda t: slots[t])
    freed_slot = slots[freed_tid]
    mgr.remove_worktree(freed_tid, delete_branch=True)
    mgr.create_worktree("TSK-SLOT-5")
    assert mgr.get_worktree_slot("TSK-SLOT-5") == freed_slot


def test_worktree_slot_and_doctor_stale_disk_mb(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo_doctor"
    _init_git_repo(repo)
    rig_dir = _init_rig(repo, capsys)

    orphan = repo / ".worktrees" / "TSK-ORPHAN"
    orphan.mkdir(parents=True, exist_ok=True)
    (orphan / "blob.bin").write_bytes(b"x" * (1024 * 1024))

    rc_json, out_json, err_json = _run_cli(["--rig-dir", str(rig_dir), "doctor", "--json"], capsys)
    assert rc_json == 0, f"doctor --json failed: {err_json}"
    payload = json.loads(out_json)
    assert payload.get("stale_worktree_count", 0) >= 1
    assert payload.get("stale_worktree_disk_mb", 0) > 0
    serialized = json.dumps(payload)
    assert "worktree prune --dry-run" in serialized

    t0 = time.perf_counter()
    rc_cmp, out_cmp, err_cmp = _run_cli(["--rig-dir", str(rig_dir), "doctor", "--compact"], capsys)
    elapsed = time.perf_counter() - t0
    assert rc_cmp == 0, f"doctor --compact failed: {err_cmp}"
    assert len(out_cmp.strip().splitlines()) <= 4
    assert elapsed < 2.0


# 3. refocus_task tests


@pytest.mark.parametrize("engine", ["rust", "python"])
def test_refocus_task_packet_fields_and_token_ceiling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    engine: str,
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", engine)
    repo = tmp_path / f"repo_refocus_{engine}"
    head_sha = _init_git_repo(repo)
    rig_dir = _init_rig(repo, capsys)
    _seed_task_refocus_state(rig_dir, "TSK-REF-1", "Implement refocus packet", ["src/stigmerig/cli.py"], capsys)

    rc, out, err = _run_cli(["--rig-dir", str(rig_dir), "refocus", "--task", "TSK-REF-1", "--json"], capsys)
    assert "unrecognized arguments" not in err
    assert rc == 0, f"refocus --task --json failed: {err}"
    payload = json.loads(out)
    assert payload["task"]["id"] == "TSK-REF-1"
    assert "Implement refocus packet" in payload["task"]["title"]
    assert "src/stigmerig/cli.py" in payload["claimed_paths"]
    assert payload["active_traps"]
    assert payload["last_audit_hash"]
    assert payload["head_commit"] == head_sha

    rc_txt, out_txt, err_txt = _run_cli(["--rig-dir", str(rig_dir), "refocus", "--task", "TSK-REF-1"], capsys)
    assert rc_txt == 0, f"refocus --task text failed: {err_txt}"
    assert len(out_txt.split()) <= 400
    assert (len(out_txt) / 4.0) <= 400


@pytest.mark.parametrize("engine", ["rust", "python"])
def test_refocus_task_redacts_sentinel_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    engine: str,
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", engine)
    repo = tmp_path / f"repo_sentinel_{engine}"
    _init_git_repo(repo)
    rig_dir = _init_rig(repo, capsys)
    _seed_task_refocus_state(
        rig_dir,
        "TSK-REF-SEC",
        "Inspect Restricted/secret.md and personal/notes.txt",
        ["Restricted/secret.md", "personal/notes.txt"],
        capsys,
    )

    rc, out, err = _run_cli(["--rig-dir", str(rig_dir), "refocus", "--task", "TSK-REF-SEC", "--json"], capsys)
    assert "unrecognized arguments" not in err
    assert rc == 0, f"refocus --task --json failed: {err}"
    assert "Restricted/secret.md" not in out
    assert "personal/notes.txt" not in out
    assert "[REDACTED_SENTINEL_PATH]" in out


@pytest.mark.parametrize("engine", ["rust", "python"])
def test_refocus_task_refuses_personal_without_allow_personal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    engine: str,
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", engine)
    repo = tmp_path / f"repo_personal_{engine}"
    _init_git_repo(repo)
    rig_dir = _init_rig(repo, capsys)
    _seed_task_refocus_state(
        rig_dir,
        "TSK-REF-PRIV",
        "Private household item",
        ["notes.txt"],
        capsys,
        personal=True,
    )

    rc, out, err = _run_cli(["--rig-dir", str(rig_dir), "refocus", "--task", "TSK-REF-PRIV", "--json"], capsys)
    assert "unrecognized arguments" not in err
    assert rc != 0
    assert "Private household item" not in out + err
    assert any(tok in err.lower() for tok in ("personal", "allow-personal", "airgap", "refused"))
