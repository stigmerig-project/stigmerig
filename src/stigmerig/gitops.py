"""Cross-platform git lock recovery and Rule 2 gated checkpoint helpers."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Optional, Tuple

from stigmerig.db_helpers import _GIT_ENV_STRIP
from stigmerig.safe_io import is_reparse_or_junction


KNOWN_GIT_LOCKS: tuple[str, ...] = ("index.lock", "HEAD.lock", "config.lock", "packed-refs.lock")
_WORKTREE_OP_MARKERS: tuple[str, ...] = (
    "MERGE_HEAD",
    "REBASE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "rebase-merge",
    "rebase-apply",
    "locked",
)


class GitProbeError(RuntimeError):
    """Raised when an OS process probe for active git processes fails."""


def _run_git(args: list[str], repo_root: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Execute a git command inside repo_root with UTF-8 output."""
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def resolve_git_dir(repo_root: str | Path) -> Path:
    """Resolve the active .git directory for a repository or worktree."""
    root = Path(repo_root).resolve()
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        res = _run_git(["rev-parse", "--git-dir"], root, check=False)
        if res.returncode == 0 and res.stdout.strip():
            gd = Path(res.stdout.strip())
            return gd if gd.is_absolute() else (root / gd).resolve()
    raise FileNotFoundError(f"Target directory is not a git repository: {root}")


def resolve_git_common_dir(repo_root: str | Path) -> Path:
    """Resolve the shared git common directory for a repository or linked worktree."""
    root = Path(repo_root).resolve()
    dot_git = root / ".git"
    if not dot_git.is_dir() and not dot_git.is_file():
        raise FileNotFoundError(f"Target directory is not a git repository: {root}")
    res = _run_git(["rev-parse", "--git-common-dir"], root, check=False)
    if res.returncode == 0 and res.stdout.strip():
        cd = Path(res.stdout.strip())
        return (cd if cd.is_absolute() else (root / cd)).resolve()
    raise FileNotFoundError(f"Target directory is not a git repository: {root}")


def find_active_git_processes(repo_root: Optional[str | Path] = None) -> list[str]:
    """Return machine-wide active OS git process descriptors (not repo-scoped)."""
    _ = repo_root
    if sys.platform == "win32":
        try:
            res = subprocess.run(
                ["tasklist", "/FI", "IMAGENAME eq git.exe", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise GitProbeError(f"Windows git process probe failed: {exc}") from exc
        if res.returncode != 0:
            detail = (res.stderr or res.stdout).strip()
            raise GitProbeError(f"Windows git process probe exited {res.returncode}: {detail}")
        return [
            clean
            for line in res.stdout.splitlines()
            if (clean := line.strip()).startswith('"git.exe"') or clean.startswith("git.exe")
        ]
    try:
        res = subprocess.run(["pgrep", "-x", "git"], capture_output=True, text=True, check=False)
    except OSError as exc:
        raise GitProbeError(f"POSIX git process probe failed: {exc}") from exc
    if res.returncode not in (0, 1):
        detail = (res.stderr or res.stdout).strip()
        raise GitProbeError(f"POSIX git process probe exited {res.returncode}: {detail}")
    return [f"PID {line.strip()}" for line in res.stdout.splitlines() if line.strip()]


def _norm_path_key(path: Path) -> str:
    """Return normalized case-folded absolute path key."""
    return os.path.normcase(os.path.abspath(str(path)))


def _is_safe_lock_file(candidate: Path, base_dir: Path, resolved_base: Path) -> bool:
    """Return True when candidate is a regular non-reparse lock file inside base_dir."""
    if is_reparse_or_junction(candidate) or not candidate.is_file():
        return False
    base_key = _norm_path_key(base_dir)
    for parent in candidate.parents:
        if _norm_path_key(parent) == base_key or parent == parent.parent:
            break
        if is_reparse_or_junction(parent):
            return False
    try:
        return candidate.resolve().is_relative_to(resolved_base)
    except OSError:
        return False


def _scan_worktree_admin_locks(base_dir: Path, add_fn: Any) -> None:
    """Scan nested worktrees/<name>/*.lock files inside a git common directory."""
    wt_admin = base_dir / "worktrees"
    if not wt_admin.is_dir() or is_reparse_or_junction(wt_admin):
        return
    for entry in sorted(wt_admin.iterdir()):
        if entry.is_dir() and not is_reparse_or_junction(entry):
            for wt_lock in sorted(entry.glob("*.lock")):
                add_fn(wt_lock)


def _collect_lock_files(
    base_dir: Path,
    include_all_locks: bool,
    seen: set[Path],
    scan_worktrees: bool = False,
) -> list[Path]:
    """Collect safe lock files from base_dir and optionally nested worktrees/*."""
    found: list[Path] = []
    if is_reparse_or_junction(base_dir):
        return found
    resolved_base = base_dir.resolve()

    def _add(p: Path) -> None:
        if not _is_safe_lock_file(p, base_dir, resolved_base):
            return
        resolved_p = p.resolve()
        if resolved_p not in seen:
            seen.add(resolved_p)
            found.append(p)

    if include_all_locks:
        _add(base_dir / "index.lock")
        for p in sorted(base_dir.glob("**/*.lock")):
            _add(p)
    else:
        for name in KNOWN_GIT_LOCKS:
            _add(base_dir / name)
        refs_dir = base_dir / "refs"
        if refs_dir.is_dir() and not is_reparse_or_junction(refs_dir):
            for ref_lock in sorted(refs_dir.glob("**/*.lock")):
                _add(ref_lock)
    if scan_worktrees:
        _scan_worktree_admin_locks(base_dir, _add)
    return found


def list_git_lock_files(git_dir: Path, include_all_locks: bool = False) -> list[Path]:
    """Discover stale git lock files inside git_dir."""
    return _collect_lock_files(git_dir, include_all_locks=include_all_locks, seen=set())


def _describe_lock(lock_path: Path, repo_root: Path, now_ts: float) -> dict[str, Any]:
    """Collect display metadata for one lock file."""
    st = lock_path.stat()
    try:
        rel = lock_path.relative_to(repo_root).as_posix()
    except ValueError:
        rel = lock_path.as_posix()
    return {
        "path": str(lock_path),
        "rel_path": rel,
        "size_bytes": st.st_size,
        "age_seconds": round(max(0.0, now_ts - st.st_mtime), 1),
    }


def _recheck_processes(force: bool) -> tuple[list[str], Optional[str]]:
    """Query active git processes, retrying once on hits and capturing probe errors."""
    try:
        procs = find_active_git_processes()
        if procs and not force:
            time.sleep(0.5)
            procs = find_active_git_processes()
        return procs, None
    except GitProbeError as exc:
        return [], str(exc)


def recover_git_locks(
    repo_root: str | Path,
    include_all_locks: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Detect and safely unlink orphaned git lock files."""
    root = Path(repo_root).resolve()
    git_dir = resolve_git_dir(root)
    common_dir = resolve_git_common_dir(root)
    seen: set[Path] = set()
    lock_paths = _collect_lock_files(git_dir, include_all_locks=include_all_locks, seen=seen)
    if common_dir != git_dir or include_all_locks:
        lock_paths.extend(
            _collect_lock_files(common_dir, include_all_locks=include_all_locks, seen=seen, scan_worktrees=True)
        )
    base: dict[str, Any] = {
        "ok": True,
        "status": "CLEAN",
        "repo_root": str(root),
        "git_dir": str(git_dir),
        "common_dir": str(common_dir),
        "lock_files": [],
        "active_processes": [],
        "removed": [],
        "errors": [],
    }
    if not lock_paths:
        return base

    now_ts = time.time()
    base["lock_files"] = [_describe_lock(lp, root, now_ts) for lp in lock_paths]
    procs, probe_error = _recheck_processes(force or dry_run)
    base["active_processes"] = procs
    if probe_error is not None:
        base["probe_error"] = probe_error
    if dry_run:
        base["status"] = "DRY_RUN"
        return base
    if (procs or probe_error is not None) and not force:
        base["ok"] = False
        base["status"] = "BLOCKED"
        if probe_error is not None:
            base["errors"].append(probe_error)
        return base

    for lp, meta in zip(lock_paths, base["lock_files"]):
        try:
            lp.unlink()
            base["removed"].append(meta["rel_path"])
        except OSError as exc:
            base["errors"].append(f"{meta['rel_path']}: {exc}")
    base["ok"] = len(base["errors"]) == 0
    base["status"] = "RECOVERED" if base["ok"] else "PARTIAL"
    return base


def _parse_worktree_porcelain(repo_root: Path) -> list[tuple[Path, bool, bool]]:
    """Parse `git worktree list --porcelain` into (path, is_locked, is_prunable) tuples."""
    res = _run_git(["worktree", "list", "--porcelain"], repo_root, check=False)
    if res.returncode != 0:
        return []
    entries: list[tuple[Path, bool, bool]] = []
    cur_path: Optional[Path] = None
    cur_locked = False
    cur_prunable = False
    for raw in res.stdout.splitlines():
        line = raw.strip()
        if not line:
            if cur_path is not None:
                entries.append((cur_path, cur_locked, cur_prunable))
                cur_path, cur_locked, cur_prunable = None, False, False
        elif line.startswith("worktree "):
            if cur_path is not None:
                entries.append((cur_path, cur_locked, cur_prunable))
            cur_path, cur_locked, cur_prunable = Path(line[9:].strip()), False, False
        elif line == "locked" or line.startswith("locked "):
            cur_locked = True
        elif line == "prunable" or line.startswith("prunable "):
            cur_prunable = True
    if cur_path is not None:
        entries.append((cur_path, cur_locked, cur_prunable))
    return entries


def _resolve_worktree_admin_dir(wt_path: Path) -> Optional[Path]:
    """Resolve a worktree's admin gitdir from its .git directory or gitfile."""
    dot_git = wt_path / ".git"
    if is_reparse_or_junction(dot_git):
        return None
    if dot_git.is_dir():
        return dot_git
    if not dot_git.is_file():
        return None
    try:
        first = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
    except (OSError, IndexError):
        return None
    if not first.lower().startswith("gitdir:"):
        return None
    raw_dir = Path(first.split(":", 1)[1].strip())
    admin_dir = raw_dir if raw_dir.is_absolute() else (wt_path / raw_dir).resolve()
    return None if is_reparse_or_junction(admin_dir) else admin_dir


def _detect_worktree_op_marker(wt_path: Path, is_locked: bool) -> Optional[str]:
    """Return active git operation marker name in a worktree, or None."""
    if is_locked:
        return "locked"
    admin_dir = _resolve_worktree_admin_dir(wt_path)
    if admin_dir is None:
        return None
    for marker in _WORKTREE_OP_MARKERS:
        if (admin_dir / marker).exists():
            return marker
    return None


def _is_entry_under_wt_root(entry: Path, wt_root_res: Path) -> bool:
    """Return True when entry lies within wt_root_res without following reparse links."""
    try:
        candidate = (
            Path(os.path.abspath(str(entry)))
            if is_reparse_or_junction(entry)
            else entry.resolve()
        )
        return candidate.is_relative_to(wt_root_res)
    except OSError:
        return False


def _should_keep_porcelain_entry(
    path: Path, prunable: bool, wt_root_res: Path, include_prunable: bool
) -> bool:
    if include_prunable:
        return prunable or not path.exists() or _is_entry_under_wt_root(path, wt_root_res)
    return path.exists() and not prunable and _is_entry_under_wt_root(path, wt_root_res)


def _gather_worktree_candidates(
    root: Path,
    wt_root: Path,
    active_upper: set[str],
    *,
    include_prunable: bool = False,
) -> list[tuple[Path, bool]]:
    """Collect candidate orphan worktrees from wt_root and git worktree porcelain."""
    porcelain = _parse_worktree_porcelain(root)
    locked_by_key = {_norm_path_key(p): locked for p, locked, _ in porcelain}
    wt_root_key = _norm_path_key(wt_root)
    wt_root_res = wt_root.resolve()
    candidates: list[tuple[Path, bool]] = []
    seen_keys: set[str] = set()

    if wt_root.is_dir():
        for entry in sorted(wt_root.iterdir()):
            if (is_reparse_or_junction(entry) or entry.is_dir()) and entry.name.upper() not in active_upper:
                key = _norm_path_key(entry)
                seen_keys.add(key)
                candidates.append((entry, locked_by_key.get(key, False)))

    for p, locked, prunable in porcelain:
        key = _norm_path_key(p)
        if key in seen_keys or key == wt_root_key or p.name.upper() in active_upper:
            continue
        if _should_keep_porcelain_entry(p, prunable, wt_root_res, include_prunable):
            seen_keys.add(key)
            candidates.append((p, locked))
    return candidates


def _classify_single_worktree(
    wt_path: Path,
    is_locked: bool,
    active_procs: list[str],
    probe_error: Optional[str],
) -> dict[str, Any]:
    """Classify one orphan worktree as live_pid, dirty_orphan, or clean_orphan."""
    if is_reparse_or_junction(wt_path):
        cls, reason = "live_pid", "symlink_or_reparse"
    elif probe_error is not None:
        cls, reason = "live_pid", f"probe_error: {probe_error}"
    elif active_procs:
        cls, reason = "live_pid", f"active_git_processes: {len(active_procs)} (pass --force if unrelated repo)"
    elif not wt_path.exists():
        cls, reason = "clean_orphan", "prunable_missing_worktree_dir"
    elif (marker := _detect_worktree_op_marker(wt_path, is_locked)) is not None:
        cls, reason = "live_pid", f"worktree_op_marker: {marker}"
    elif is_reparse_or_junction(wt_path / ".git"):
        cls, reason = "live_pid", "git_entry_symlink_or_reparse"
    elif not (wt_path / ".git").exists():
        cls, reason = "dirty_orphan", "missing_git_metadata"
    else:
        res = _run_git(["status", "--porcelain", "--untracked-files=all"], wt_path, check=False)
        if res.returncode != 0:
            cls, reason = "dirty_orphan", f"git_status_failed: {res.stderr.strip() or res.returncode}"
        elif res.stdout.strip():
            cls, reason = "dirty_orphan", "uncommitted_or_untracked_changes"
        else:
            cls, reason = "clean_orphan", "clean_inactive_worktree"
    return {"task_id": wt_path.name, "path": str(wt_path), "classification": cls, "reason": reason}


def classify_orphan_worktrees(
    repo_root: str | Path,
    active_task_ids: Optional[set[str] | frozenset[str]] = None,
    *,
    worktrees_dir: Optional[Path] = None,
    include_prunable: bool = False,
) -> list[dict[str, Any]]:
    """Classify inactive worktrees under .worktrees (or worktrees_dir)."""
    root = Path(repo_root).resolve()
    wt_root = Path(worktrees_dir) if worktrees_dir is not None else root / ".worktrees"
    if is_reparse_or_junction(wt_root):
        return [
            {
                "task_id": wt_root.name,
                "path": str(wt_root),
                "classification": "live_pid",
                "reason": "symlink_or_reparse",
            }
        ]
    active_upper = {t.upper() for t in (active_task_ids or ())}
    candidates = _gather_worktree_candidates(root, wt_root, active_upper, include_prunable=include_prunable)
    if not candidates:
        return []
    active_procs, probe_error = _recheck_processes(force=True)
    return [_classify_single_worktree(p, locked, active_procs, probe_error) for p, locked in candidates]


def _validate_prune_target(root: Path, wt: Path) -> Optional[str]:
    """Validate that wt is a contained, non-reparse directory inside root/.worktrees."""
    wt_root = root / ".worktrees"
    if is_reparse_or_junction(wt_root):
        return "worktrees_dir is symlink or reparse junction"
    if is_reparse_or_junction(wt):
        return "worktree path is symlink or reparse junction"
    try:
        wt_root_res = wt_root.resolve()
        wt_res = wt.resolve()
        if wt_res == wt_root_res or not wt_res.is_relative_to(wt_root_res):
            return "worktree path escapes repo .worktrees directory"
    except OSError as exc:
        return f"worktree path validation failed: {exc}"
    wt_root_key = _norm_path_key(wt_root)
    for parent in Path(os.path.abspath(str(wt))).parents:
        if _norm_path_key(parent) == wt_root_key or parent == parent.parent:
            break
        if is_reparse_or_junction(parent):
            return "worktree ancestor is symlink or reparse junction"
    if not wt.exists() or not wt.is_dir():
        return "worktree path does not exist or is not a directory"
    if is_reparse_or_junction(wt / ".git"):
        return "worktree .git entry is symlink or reparse junction"
    return None


def prune_clean_orphan_worktree(
    repo_root: str | Path,
    worktree_path: str | Path,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Safely remove one verified clean orphan worktree without --force or rmtree."""
    root = Path(repo_root).resolve()
    wt = Path(worktree_path)
    if (err := _validate_prune_target(root, wt)) is not None:
        return {"ok": False, "status": "BLOCKED", "path": str(wt), "removed": False, "error": err}
    if not (wt / ".git").exists():
        return {"ok": True, "status": "DIRTY_ORPHAN_HOLD", "path": str(wt), "quarantined": True, "removed": False}
    try:
        procs = find_active_git_processes()
    except GitProbeError as exc:
        return {"ok": False, "status": "BLOCKED", "path": str(wt), "removed": False, "error": str(exc)}
    if procs:
        return {"ok": False, "status": "BLOCKED", "path": str(wt), "removed": False, "error": f"active_git_processes: {len(procs)} (pass --force if unrelated repo)"}
    locked_map = {_norm_path_key(p): locked for p, locked, _prunable in _parse_worktree_porcelain(root)}
    if (marker := _detect_worktree_op_marker(wt, locked_map.get(_norm_path_key(wt), False))) is not None:
        return {"ok": False, "status": "BLOCKED", "path": str(wt), "removed": False, "error": f"worktree_op_marker: {marker}"}
    status_res = _run_git(["status", "--porcelain", "--untracked-files=all"], wt, check=False)
    if status_res.returncode != 0 or status_res.stdout.strip():
        return {"ok": True, "status": "DIRTY_ORPHAN_HOLD", "path": str(wt), "quarantined": True, "removed": False}
    if dry_run:
        return {"ok": True, "status": "DRY_RUN", "path": str(wt), "removed": False}
    res = _run_git(["worktree", "remove", str(wt)], root, check=False)
    if res.returncode == 0:
        _run_git(["worktree", "prune"], root, check=False)
    return {
        "ok": res.returncode == 0,
        "status": "REMOVED" if res.returncode == 0 else "ERROR",
        "path": str(wt),
        "removed": res.returncode == 0,
        "error": res.stderr.strip(),
    }


def reconcile_worktrees(
    repo_root: str | Path,
    active_task_ids: Optional[set[str] | frozenset[str]] = None,
    *,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Classify orphan worktrees and optionally prune only verified clean orphans."""
    orphans = classify_orphan_worktrees(repo_root, active_task_ids=active_task_ids)
    removed: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    for item in orphans:
        cls = item["classification"]
        if cls == "dirty_orphan":
            quarantined.append({**item, "reason": "DIRTY_ORPHAN_HOLD"})
        elif cls == "live_pid":
            blocked.append(item)
        elif not dry_run:
            res = prune_clean_orphan_worktree(repo_root, item["path"], dry_run=False)
            if res["status"] == "REMOVED":
                removed.append(res)
            elif res["status"] == "DIRTY_ORPHAN_HOLD":
                quarantined.append({**item, "reason": "DIRTY_ORPHAN_HOLD"})
            else:
                blocked.append({**item, "reason": res.get("error") or res["status"]})
    return {
        "ok": len(blocked) == 0,
        "dry_run": dry_run,
        "orphans": orphans,
        "removed": removed,
        "quarantined": quarantined,
        "blocked": blocked,
    }


def find_latest_checkpoint(repo_root: str | Path) -> Optional[str]:
    """Return the latest checkpoint/pre-* git tag sorted descending."""
    res = _run_git(["tag", "-l", "checkpoint/pre-*", "--sort=-version:refname"], Path(repo_root).resolve())
    tags = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    return tags[0] if tags else None


def is_post_push(repo_root: str | Path, checkpoint_tag: str, branch: str) -> bool:
    """Return True if origin/<branch> contains commits ahead of checkpoint_tag."""
    root = Path(repo_root).resolve()
    remotes = [r.strip() for r in _run_git(["remote"], root, check=False).stdout.splitlines()]
    if "origin" not in remotes:
        return False
    ref_check = _run_git(["rev-parse", "--verify", "--quiet", f"origin/{branch}"], root, check=False)
    if ref_check.returncode != 0:
        return False
    pushed = _run_git(["log", "--oneline", f"{checkpoint_tag}..origin/{branch}"], root, check=False)
    return any(line.strip() for line in pushed.stdout.splitlines())


def _resolve_checkpoint_tag(root: Path, epic_id: Optional[str], tag: Optional[str]) -> str:
    """Resolve and verify existence of target checkpoint tag."""
    if epic_id and epic_id.strip():
        target = f"checkpoint/pre-{epic_id.upper().strip()}"
    elif tag and tag.strip():
        target = tag.strip()
    else:
        latest = find_latest_checkpoint(root)
        if not latest:
            raise ValueError("No checkpoint tag found matching 'checkpoint/pre-*'.")
        target = latest
    check = _run_git(["tag", "-l", target], root, check=False)
    if target not in [line.strip() for line in check.stdout.splitlines()]:
        raise ValueError(f"Checkpoint tag '{target}' does not exist.")
    return target


def _git_status_summary(root: Path) -> tuple[list[str], bool]:
    """Return untracked paths and whether any tracked modifications exist."""
    res = _run_git(["status", "--porcelain"], root, check=False)
    untracked: list[str] = []
    dirty_tracked = False
    for line in res.stdout.splitlines():
        if line.startswith("?? "):
            untracked.append(line[3:].strip())
        elif line.strip():
            dirty_tracked = True
    return untracked, dirty_tracked


def create_checkpoint(repo_root: str | Path, label: str, force: bool = False) -> dict[str, Any]:
    """Create a checkpoint/pre-<label> lightweight git tag at HEAD."""
    root = Path(repo_root).resolve()
    clean_label = label.strip()
    if not clean_label:
        raise ValueError("Checkpoint label must not be empty")
    tag_name = clean_label if clean_label.startswith("checkpoint/") else f"checkpoint/pre-{clean_label}"
    cmd = ["tag", "-f", tag_name, "HEAD"] if force else ["tag", tag_name, "HEAD"]
    _run_git(cmd, root)
    sha = _run_git(["rev-parse", tag_name], root).stdout.strip()
    return {"ok": True, "status": "CREATED", "checkpoint": tag_name, "commit_sha": sha, "repo_root": str(root)}


def _execute_checkpoint_rollback(
    root: Path,
    target_tag: str,
    post_push: bool,
    confirm_destructive: bool,
    dirty_tracked: bool,
) -> tuple[str, str]:
    """Run revert (post-push) or gated hard reset (pre-push) against target_tag."""
    if post_push:
        if dirty_tracked:
            raise RuntimeError("Working tree has uncommitted modifications. Commit or stash changes before reverting.")
        res = _run_git(["revert", "--no-edit", f"{target_tag}..HEAD"], root, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"git revert failed: {res.stderr.strip()}")
        return "revert", _run_git(["rev-parse", "HEAD"], root).stdout.strip()
    if not confirm_destructive:
        raise PermissionError(
            f"Rule 2 gate: Resetting to '{target_tag}' is destructive. Pass --confirm-destructive to proceed."
        )
    res = _run_git(["reset", "--hard", target_tag], root, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git reset failed: {res.stderr.strip()}")
    return "reset", _run_git(["rev-parse", "HEAD"], root).stdout.strip()


def restore_checkpoint(
    repo_root: str | Path,
    epic_id: Optional[str] = None,
    tag: Optional[str] = None,
    dry_run: bool = False,
    confirm_destructive: bool = False,
) -> dict[str, Any]:
    """Restore repository state to a checkpoint while preserving untracked files."""
    root = Path(repo_root).resolve()
    target_tag = _resolve_checkpoint_tag(root, epic_id, tag)
    branch = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], root).stdout.strip()
    head_sha = _run_git(["rev-parse", "HEAD"], root).stdout.strip()
    checkpoint_sha = _run_git(["rev-parse", target_tag], root).stdout.strip()
    if head_sha == checkpoint_sha:
        return {
            "ok": True,
            "status": "NOOP",
            "checkpoint": target_tag,
            "head": head_sha,
            "branch": branch,
            "message": f"Working branch '{branch}' is already at checkpoint '{target_tag}'.",
        }
    commits = [
        ln.strip()
        for ln in _run_git(["log", "--oneline", f"{target_tag}..HEAD"], root, check=False).stdout.splitlines()
        if ln.strip()
    ]
    untracked, dirty_tracked = _git_status_summary(root)
    post_push = is_post_push(root, target_tag, branch)
    result: dict[str, Any] = {
        "ok": True,
        "status": "DRY_RUN" if dry_run else "PENDING",
        "checkpoint": target_tag,
        "checkpoint_sha": checkpoint_sha,
        "head_sha": head_sha,
        "branch": branch,
        "mode": "POST_PUSH" if post_push else "PRE_PUSH",
        "action": "revert" if post_push else "reset",
        "affected_commits": commits,
        "untracked_files": untracked,
    }
    if dry_run:
        return result
    action, new_head = _execute_checkpoint_rollback(root, target_tag, post_push, confirm_destructive, dirty_tracked)
    result["status"] = "RESTORED"
    result["action"] = action
    result["new_head"] = new_head
    return result


def _run_git_bytes(args: list[str], repo_root: Path) -> subprocess.CompletedProcess[bytes]:
    """Execute git command with stripped git env vars and raw byte output."""
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    return subprocess.run(
        ["git", "-C", str(repo_root), "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
        capture_output=True,
        env=clean_env,
        check=False,
    )


def compute_working_tree_digest(repo_root: str | Path) -> Tuple[str, str]:
    """Compute deterministic (head_sha, working_tree_digest) over HEAD, diff, and untracked files."""
    root = Path(repo_root).resolve()
    head_proc = _run_git_bytes(["rev-parse", "--verify", "HEAD"], root)
    head_sha = head_proc.stdout.decode("utf-8", errors="replace").strip() if head_proc.returncode == 0 else ""

    diff_args = (
        ["diff", "--no-ext-diff", "--no-textconv", "HEAD", "--binary"]
        if head_sha
        else ["diff", "--no-ext-diff", "--no-textconv", "--binary"]
    )
    diff_proc = _run_git_bytes(diff_args, root)
    untracked_proc = _run_git_bytes(["ls-files", "--others", "--exclude-standard"], root)

    hasher = hashlib.sha256()
    hasher.update(head_sha.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(diff_proc.stdout)
    hasher.update(b"\x00")

    untracked_lines = sorted(
        ln.strip()
        for ln in untracked_proc.stdout.decode("utf-8", errors="replace").splitlines()
        if ln.strip()
    )
    for rel_path in untracked_lines:
        if rel_path in (".stigmerig", ".worktrees") or rel_path.startswith((".stigmerig/", ".worktrees/")):
            continue
        target = root / rel_path
        try:
            st = target.lstat()
            meta = f"{rel_path}:{st.st_size}:{st.st_mtime_ns}\n"
        except OSError:
            meta = f"{rel_path}:missing\n"
        hasher.update(meta.encode("utf-8"))
    return head_sha, hasher.hexdigest()


def add_gitops_parsers(subparsers: Any, worktree_sub: Any) -> None:
    """Register `worktree recover` and `checkpoint create|restore` CLI parsers."""
    p_rec = worktree_sub.add_parser("recover", help="Detect and remove orphaned git lock files")
    p_rec.add_argument("--root", default=".", help="Git repository root path")
    p_rec.add_argument("--all-locks", action="store_true", help="Scan all *.lock files inside .git")
    rec_mode = p_rec.add_mutually_exclusive_group()
    rec_mode.add_argument("--dry-run", action="store_true", help="Preview lock files without removing them (default)")
    rec_mode.add_argument("--apply", action="store_true", help="Remove stale lock files instead of previewing")
    p_rec.add_argument("--force", action="store_true", help="Remove lock files even if git processes are active")
    p_rec.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cp = subparsers.add_parser("checkpoint", help="Create or safely restore pre-wave checkpoints")
    cp_sub = p_cp.add_subparsers(dest="subcommand", required=True)
    p_c = cp_sub.add_parser("create", help="Create checkpoint/pre-<label> git tag")
    p_c.add_argument("--label", required=True, help="Epic ID or checkpoint label")
    p_c.add_argument("--root", default=".", help="Git repository root path")
    p_c.add_argument("--force", action="store_true", help="Overwrite existing checkpoint tag")
    p_c.add_argument("--json", action="store_true", help="Emit JSON output")

    p_r = cp_sub.add_parser("restore", help="Restore a checkpoint tag under Rule 2 safety gates")
    p_r.add_argument("--epic-id", default=None, help="Epic ID mapped to checkpoint/pre-<EPIC-ID>")
    p_r.add_argument("--tag", default=None, help="Explicit checkpoint tag name")
    p_r.add_argument("--root", default=".", help="Git repository root path")
    p_r.add_argument("--dry-run", action="store_true", help="Preview rollback actions without mutating git state")
    p_r.add_argument("--confirm-destructive", action="store_true", help="Confirm pre-push hard reset")
    p_r.add_argument("--json", action="store_true", help="Emit JSON output")


def run_worktree_recover_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig worktree recover` CLI command."""
    explicit_dry_run = bool(getattr(args, "dry_run", False))
    explicit_apply = bool(getattr(args, "apply", False))
    force = bool(getattr(args, "force", False))
    dry_run = explicit_dry_run or not (explicit_apply or force)
    res = recover_git_locks(
        repo_root=args.root,
        include_all_locks=bool(getattr(args, "all_locks", False)),
        dry_run=dry_run,
        force=force,
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif res["status"] == "CLEAN":
        print(f"[PASS] Clean repository state: zero lock files in {res['git_dir']}")
    elif res["status"] == "BLOCKED":
        detail = res.get("probe_error") or f"Active git processes ({len(res['active_processes'])})"
        print(f"[ABORT] {detail} blocking removal.", file=sys.stderr)
    else:
        print(f"[{res['status']}] Lock files processed={len(res['lock_files'])}, removed={len(res['removed'])}")
    if res["status"] == "BLOCKED":
        return 2
    return 0 if res["ok"] else 1


def run_checkpoint_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig checkpoint create|restore` CLI command."""
    sub = getattr(args, "subcommand", "")
    as_json = bool(getattr(args, "json", False))
    try:
        if sub == "create":
            res = create_checkpoint(args.root, args.label, force=bool(getattr(args, "force", False)))
        else:
            res = restore_checkpoint(
                repo_root=args.root,
                epic_id=getattr(args, "epic_id", None),
                tag=getattr(args, "tag", None),
                dry_run=bool(getattr(args, "dry_run", False)),
                confirm_destructive=bool(getattr(args, "confirm_destructive", False)),
            )
    except PermissionError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2) if as_json else f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except (RuntimeError, subprocess.CalledProcessError, ValueError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[{res['status']}] checkpoint={res['checkpoint']} action={res.get('action', 'create')}")
    return 0
