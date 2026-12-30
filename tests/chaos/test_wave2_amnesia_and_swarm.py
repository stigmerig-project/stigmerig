"""Layer A deterministic chaos tests for Wave 2 personas (A3 Amnesiac, A4 Swarm)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from .harness import (
    assert_no_traceback,
    init_git_rig,
    run_git,
    run_rig_cli,
)


def _seed_task(rig_dir: Path, task_id: str, title: str) -> None:
    res = run_rig_cli(rig_dir, ["task", "create", "--id", task_id, "--title", title])
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"


def _seed_amnesia_state(rig_dir: Path) -> None:
    _seed_task(rig_dir, "TSK-CRASHED-01", "Interrupted worker task")
    _seed_task(rig_dir, "TSK-REV-01", "Awaiting verification")
    _seed_task(rig_dir, "TSK-TODO-01", "Next available task")
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-CRASHED-01", "--agent", "builder/crashed"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-REV-01", "--agent", "builder/prev"]).returncode == 0
    rev = run_rig_cli(
        rig_dir,
        ["task", "review", "--id", "TSK-REV-01", "--agent", "builder/prev", "--summary", "Ready"],
    )
    assert rev.returncode == 0, f"{rev.stdout}\n{rev.stderr}"


@pytest.mark.sqlite
def test_a3_refocus_single_command_recovery_both_engines(tmp_path: Path) -> None:
    """A3 (BSI-05, BSI-09): refocus --no-git --json recovers active queue state on Rust and Python."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    _seed_amnesia_state(rig_dir)
    payloads: dict[str, dict] = {}
    for engine in ("rust", "python"):
        res = run_rig_cli(
            rig_dir,
            ["refocus", "--no-git", "--json"],
            env_overrides={"STIGMERIG_ENGINE": engine},
        )
        assert res.returncode == 0, f"engine={engine} failed: {res.stdout}\n{res.stderr}"
        assert isinstance(res.json_payload, dict), f"Non-JSON output for engine={engine}: {res.stdout}"
        payloads[engine] = res.json_payload
        assert "TSK-CRASHED-01" in res.stdout
        assert all("claimed_by" in t and "lease_until" in t for t in res.json_payload["active_tasks"])
        crashed = next(t for t in res.json_payload["active_tasks"] if t["id"] == "TSK-CRASHED-01")
        assert crashed["claimed_by"] == "builder/crashed"
        assert_no_traceback(res)
    assert payloads["rust"]["next_action"] == payloads["python"]["next_action"] == "Verify and approve TSK-REV-01"


@pytest.mark.sqlite
def test_a3_amnesiac_reclaim_blocked_on_active_lease_and_claim_next_skips(tmp_path: Path) -> None:
    """A3 (BSI-09): active lease rejects steal; claim --next skips to unleased todo task."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    _seed_amnesia_state(rig_dir)
    steal = run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-CRASHED-01", "--agent", "builder/a3-fresh"])
    assert steal.returncode != 0, f"Stolen active lease unexpectedly succeeded: {steal.stdout}"
    steal_out = steal.stdout + steal.stderr
    assert "builder/crashed" in steal_out and "--next" in steal_out
    assert_no_traceback(steal)

    nxt = run_rig_cli(rig_dir, ["task", "claim", "--next", "--agent", "builder/a3-fresh", "--json"])
    assert nxt.returncode == 0, f"claim --next failed: {nxt.stdout}\n{nxt.stderr}"
    assert "TSK-TODO-01" in nxt.stdout
    assert isinstance(nxt.json_payload, dict)
    assert "lease_until" in nxt.json_payload and "context_path" in nxt.json_payload
    assert_no_traceback(nxt)


@pytest.mark.sqlite
def test_a4_parallel_cas_claim_race_exactly_one_winner(tmp_path: Path) -> None:
    """A4 (BSI-05, BSI-08): 6 concurrent claim attempts yield exactly 1 CAS winner."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    _seed_task(rig_dir, "TSK-RACE-01", "Contended race task")

    def _attempt(idx: int) -> tuple[int, str, str]:
        res = run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-RACE-01", "--agent", f"worker/{idx}", "--json"])
        assert_no_traceback(res)
        return res.returncode, res.stdout, res.stderr

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_attempt, range(6)))

    winners = [r for r in results if r[0] == 0]
    losers = [r for r in results if r[0] != 0]
    assert len(winners) == 1, f"Expected 1 CAS winner, got {len(winners)}: {results}"
    assert len(losers) == 5
    verify = run_rig_cli(rig_dir, ["audit", "verify", "--json"])
    assert verify.returncode == 0, f"{verify.stdout}\n{verify.stderr}"


@pytest.mark.sqlite
def test_a4_review_backpressure_blocks_new_claims_at_cap(tmp_path: Path) -> None:
    """A4 (BSI-08): team profile max_pending_review=3 blocks 4th claim unless forced."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    for idx in range(1, 4):
        tid = f"TSK-BP-0{idx}"
        _seed_task(rig_dir, tid, f"Pending review {idx}")
        assert run_rig_cli(rig_dir, ["task", "claim", "--id", tid, "--agent", f"builder/s{idx}"]).returncode == 0
        rev = run_rig_cli(rig_dir, ["task", "review", "--id", tid, "--agent", f"builder/s{idx}", "--summary", "Done"])
        assert rev.returncode == 0, f"{rev.stdout}\n{rev.stderr}"

    _seed_task(rig_dir, "TSK-BP-04", "Should hit backpressure")
    for engine in ("rust", "python"):
        blocked = run_rig_cli(
            rig_dir,
            ["task", "claim", "--id", "TSK-BP-04", "--agent", "builder/swarm-4", "--json"],
            env_overrides={"STIGMERIG_ENGINE": engine},
        )
        assert blocked.returncode == 1, f"Backpressure ({engine}) failed to block: {blocked.stdout}\n{blocked.stderr}"
        assert isinstance(blocked.json_payload, dict), f"Non-JSON backpressure ({engine}): {blocked.stdout}"
        assert blocked.json_payload.get("ok") is False
        assert blocked.json_payload.get("error_code") == "REVIEW_BACKPRESSURE"
        assert "Review backpressure active" in str(blocked.json_payload.get("reason", ""))
        assert_no_traceback(blocked)

    forced = run_rig_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-BP-04", "--agent", "builder/swarm-4", "--force-backpressure", "--json"],
    )
    assert forced.returncode == 0, f"--force-backpressure failed: {forced.stdout}\n{forced.stderr}"
    assert_no_traceback(forced)


@pytest.mark.sqlite
@pytest.mark.git_io
def test_a4_worktree_recover_dry_run_default_and_apply_clears_stale_lock(tmp_path: Path) -> None:
    """A4 (BSI-06): worktree recover defaults to dry-run and clears stale lock only with --apply."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    lock_file = repo / ".git" / "index.lock"
    lock_file.write_text("stale-lock", encoding="utf-8")

    dry = run_rig_cli(rig_dir, ["worktree", "recover", "--root", str(repo), "--json"], cwd=repo)
    assert dry.returncode == 0, f"{dry.stdout}\n{dry.stderr}"
    assert lock_file.exists(), "Dry-run default deleted .git/index.lock"
    assert_no_traceback(dry)

    applied = run_rig_cli(
        rig_dir,
        ["worktree", "recover", "--root", str(repo), "--apply", "--force", "--json"],
        cwd=repo,
    )
    assert applied.returncode == 0, f"{applied.stdout}\n{applied.stderr}"
    assert not lock_file.exists(), "Expected --apply --force to clear stale .git/index.lock"
    assert_no_traceback(applied)


@pytest.mark.sqlite
@pytest.mark.git_io
def test_a4_worktree_prune_dry_run_preserves_dirty_worktree_and_main(tmp_path: Path) -> None:
    """A4 (BSI-06): worktree prune dry-run preserves dirty worktree and leaves main clean."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    wt_dir = repo / ".worktrees" / "TSK-DIRTY"
    wt_dir.parent.mkdir(parents=True, exist_ok=True)
    add_res = run_git(repo, ["worktree", "add", "-b", "task/TSK-DIRTY", str(wt_dir), "main"])
    assert add_res.returncode == 0, add_res.stderr
    dirty_file = wt_dir / "uncommitted.txt"
    dirty_file.write_text("keep me", encoding="utf-8")

    dry = run_rig_cli(rig_dir, ["worktree", "prune", "--json"], cwd=repo)
    assert dry.returncode == 0, f"{dry.stdout}\n{dry.stderr}"
    assert dirty_file.exists(), "Dry-run prune removed uncommitted file in worktree"
    assert_no_traceback(dry)

    status = run_git(repo, ["status", "--porcelain"])
    assert status.returncode == 0
    assert status.stdout.strip() == "" or status.stdout.strip() == "?? .stigmerig/" or "?? .worktrees/" in status.stdout
