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


KNOWN_GIT_LOCKS: tuple[str, ...] = ("index.lock", "HEAD.lock", "config.lock", "packed-refs.lock")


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


def find_active_git_processes(repo_root: Optional[str | Path] = None) -> list[str]:
    """Return active OS git process descriptors across Windows and POSIX."""
    _ = repo_root
    processes: list[str] = []
    if sys.platform == "win32":
        res = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq git.exe", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in res.stdout.splitlines():
            clean = line.strip()
            if clean.startswith('"git.exe"') or clean.startswith("git.exe"):
                processes.append(clean)
        return processes
    try:
        res = subprocess.run(["pgrep", "-x", "git"], capture_output=True, text=True, check=False)
        return [f"PID {line.strip()}" for line in res.stdout.splitlines() if line.strip()]
    except OSError:
        return []


def list_git_lock_files(git_dir: Path, include_all_locks: bool = False) -> list[Path]:
    """Discover stale git lock files inside git_dir."""
    found: list[Path] = []
    seen: set[Path] = set()
    resolved_git = git_dir.resolve()

    def _add(p: Path) -> None:
        if p.is_symlink() or not p.is_file():
            return
        try:
            if not p.resolve().is_relative_to(resolved_git):
                return
        except OSError:
            return
        if p not in seen:
            seen.add(p)
            found.append(p)

    if include_all_locks:
        _add(git_dir / "index.lock")
        for p in sorted(git_dir.glob("**/*.lock")):
            _add(p)
        return found

    for name in KNOWN_GIT_LOCKS:
        _add(git_dir / name)
    refs_dir = git_dir / "refs"
    if refs_dir.is_dir():
        for ref_lock in sorted(refs_dir.glob("**/*.lock")):
            _add(ref_lock)
    return found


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


def _recheck_processes(force: bool) -> list[str]:
    """Query active git processes, retrying once after a brief transient pause."""
    procs = find_active_git_processes()
    if procs and not force:
        time.sleep(0.5)
        procs = find_active_git_processes()
    return procs


def recover_git_locks(
    repo_root: str | Path,
    include_all_locks: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Detect and safely unlink orphaned git lock files."""
    root = Path(repo_root).resolve()
    git_dir = resolve_git_dir(root)
    lock_paths = list_git_lock_files(git_dir, include_all_locks=include_all_locks)
    base: dict[str, Any] = {
        "ok": True,
        "status": "CLEAN",
        "repo_root": str(root),
        "git_dir": str(git_dir),
        "lock_files": [],
        "active_processes": [],
        "removed": [],
        "errors": [],
    }
    if not lock_paths:
        return base

    now_ts = time.time()
    base["lock_files"] = [_describe_lock(lp, root, now_ts) for lp in lock_paths]
    procs = _recheck_processes(force or dry_run)
    base["active_processes"] = procs
    if dry_run:
        base["status"] = "DRY_RUN"
        return base
    if procs and not force:
        base["ok"] = False
        base["status"] = "BLOCKED"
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
    p_rec.add_argument("--dry-run", action="store_true", help="Preview lock files without removing them")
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
    res = recover_git_locks(
        repo_root=args.root,
        include_all_locks=bool(getattr(args, "all_locks", False)),
        dry_run=bool(getattr(args, "dry_run", False)),
        force=bool(getattr(args, "force", False)),
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif res["status"] == "CLEAN":
        print(f"[PASS] Clean repository state: zero lock files in {res['git_dir']}")
    elif res["status"] == "BLOCKED":
        print(f"[ABORT] Active git processes ({len(res['active_processes'])}) blocking removal.", file=sys.stderr)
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
