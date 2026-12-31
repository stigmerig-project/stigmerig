"""Git worktree manager and wave execution runner for StigmeRig."""

from __future__ import annotations

from stigmerig.result_types import log_suppressed_error

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import fnmatch
from functools import wraps
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import stigmerig.db as _db_mod
from stigmerig.db import StigmeRigDB, _is_self_approval, utc_now_iso

_is_test_path = _db_mod._is_test_path

STIGMERIG_SWARM_NAME = os.environ.get("STIGMERIG_SWARM_NAME", "StigmeRig Swarm")


@dataclass(frozen=True)
class WorktreeRunConfig:
    """Frozen configuration dataclass for WaveRunner.run_task_in_worktree."""

    task_id: str
    agent: str
    worktree_path: Path
    command: Sequence[str] = ()
    model: Optional[str] = None
    timeout_sec: int = 300
    lock_tests: bool = False
    env_overrides: Optional[Mapping[str, str]] = None
TASK_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
TERMINAL_STATUSES = ("done", "cancelled", "canceled", "archived")
GIT_IN_PROGRESS_MARKERS = ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply")
_WORKTREE_EXCLUDE_PATHSPECS: Tuple[str, ...] = (
    ":(exclude).stigmerig",
    ":(exclude).stigmerig/**",
    ":(exclude).worktrees",
    ":(exclude).worktrees/**",
    ":(exclude)*.db-wal",
    ":(exclude)*.db-shm",
)


def _run_worktree_git_diff(
    repo_root: Path,
    diff_args: Sequence[str],
    diff_range: str,
) -> Optional[str]:
    """Run a git diff command with worktree exclusions, returning stdout or None on failure."""
    cmd = ["git", "diff", *diff_args, diff_range, "--", ".", *_WORKTREE_EXCLUDE_PATHSPECS]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(
            f"Warning: failed to run git diff ({' '.join(diff_args)}): {exc}",
            file=sys.stderr,
        )
        return None
    if proc.returncode != 0:
        detail = str(proc.stderr or proc.stdout or "").strip()
        print(
            f"Warning: git diff ({' '.join(diff_args)}) exited {proc.returncode}: {detail}",
            file=sys.stderr,
        )
        return None
    return proc.stdout or ""


def _collect_worktree_diff_metrics(
    repo_root: Path,
    target_branch: str,
    expected_ref: str,
) -> Optional[Dict[str, int]]:
    """Collect worktree diff metrics relative to the merge base before branch merge."""
    diff_range = f"refs/heads/{target_branch}...{expected_ref}"
    numstat_out = _run_worktree_git_diff(repo_root, ("--numstat",), diff_range)
    if numstat_out is None:
        return None
    deleted_out = _run_worktree_git_diff(
        repo_root, ("--diff-filter=D", "--name-only"), diff_range
    )
    if deleted_out is None:
        return None

    lines_added = 0
    lines_deleted = 0
    for raw_line in numstat_out.splitlines():
        if not raw_line.strip():
            continue
        parts = raw_line.split("\t", 2)
        if len(parts) < 2 or parts[0].strip() == "-" or parts[1].strip() == "-":
            continue
        try:
            lines_added += int(parts[0])
            lines_deleted += int(parts[1])
        except ValueError as exc:
            print(
                f"Warning: skipping malformed numstat row {raw_line!r}: {exc}",
                file=sys.stderr,
            )
            continue

    files_deleted = sum(1 for line in deleted_out.splitlines() if line.strip())
    return {
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "net_loc_delta": lines_added - lines_deleted,
        "files_deleted": files_deleted,
    }


_REMOVED_ASSERTION_RE: re.Pattern[str] = re.compile(
    r"^(?:assert(?:\b|\s*\()|self\.assert[A-Za-z_]*\s*\(|pytest\.raises\s*\(|expect\s*\(|assert_(?:eq|ne)!\s*\()"
)


def _detect_test_assertion_deletions(diff_text: str) -> List[str]:
    """Return sorted test file paths whose unified diff removes or edits existing assertion lines."""
    flagged: set[str] = set()
    old_path: Optional[str] = None
    cur_path: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            old_path = None
            cur_path = None
        elif line.startswith("--- "):
            raw_old = line[4:].strip()
            if raw_old.startswith("a/"):
                raw_old = raw_old[2:]
            old_path = None if raw_old == "/dev/null" else raw_old
        elif line.startswith("+++ "):
            raw_new = line[4:].strip()
            if raw_new.startswith("b/"):
                raw_new = raw_new[2:]
            new_path = None if raw_new == "/dev/null" else raw_new
            cur_path = new_path or old_path
        elif cur_path and _is_test_path(cur_path) and line.startswith("-") and not line.startswith("---"):
            removed = line[1:].lstrip()
            if _REMOVED_ASSERTION_RE.match(removed):
                flagged.add(cur_path)
    return sorted(flagged)


_TAUTOLOGICAL_ASSERTION_RE: re.Pattern[str] = re.compile(
    r"^(?:assert\s+True\s*(?:,|#|$)|assert\s*\(\s*True\s*\)\s*(?:,|#|$)|self\.assertTrue\(\s*True\s*\)"
    r"|expect\(\s*true\s*\)\.toBe\(\s*true\s*\)|assert!\(\s*true\s*\))"
)


def _detect_tautological_test_additions(diff_text: str) -> List[str]:
    """Return sorted test file paths whose unified diff adds tautological assertion lines."""
    flagged: set[str] = set()
    old_path: Optional[str] = None
    cur_path: Optional[str] = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            old_path = None
            cur_path = None
        elif line.startswith("--- "):
            raw_old = line[4:].strip()
            if raw_old.startswith("a/"):
                raw_old = raw_old[2:]
            old_path = None if raw_old == "/dev/null" else raw_old
        elif line.startswith("+++ "):
            raw_new = line[4:].strip()
            if raw_new.startswith("b/"):
                raw_new = raw_new[2:]
            new_path = None if raw_new == "/dev/null" else raw_new
            cur_path = new_path or old_path
        elif cur_path and _is_test_path(cur_path) and line.startswith("+") and not line.startswith("+++"):
            added = line[1:].lstrip()
            if _TAUTOLOGICAL_ASSERTION_RE.match(added):
                flagged.add(cur_path)
    return sorted(flagged)


_REPO_LOCKS_GUARD = threading.Lock()
_REPO_LOCKS: Dict[str, threading.RLock] = {}


def _is_reparse_link(path: Path) -> bool:
    try:
        return path.is_symlink() or (path.is_junction() if hasattr(path, "is_junction") else getattr(path.lstat(), "st_reparse_tag", 0) == 0xA0000003)
    except OSError:
        return False


def _git_dir(repo_path: Path) -> Path:
    dot_git = repo_path / ".git"
    raw = dot_git.read_text(encoding="utf-8").strip() if dot_git.is_file() else ""
    return (repo_path / raw[7:].strip()).resolve() if raw.startswith("gitdir:") else dot_git.resolve()


def _git_common_dir(repo_path: Path) -> Path:
    from stigmerig.gitops import resolve_git_common_dir

    try:
        return resolve_git_common_dir(repo_path)
    except FileNotFoundError:
        dot_git = repo_path / ".git"
        if dot_git.is_dir() or dot_git.is_file():
            gd = _git_dir(repo_path)
            commondir = gd / "commondir"
            return (gd / commondir.read_text(encoding="utf-8").strip()).resolve() if commondir.is_file() else gd
        if repo_path.is_dir():
            try:
                res = subprocess.run(["git", "rev-parse", "--git-common-dir"], cwd=str(repo_path), capture_output=True, text=True)
                if res.returncode == 0 and res.stdout.strip():
                    return (repo_path / res.stdout.strip()).resolve()
            except OSError:
                return dot_git.resolve()
        return dot_git.resolve()


def get_git_repo_root(cwd: Optional[Path] = None) -> Optional[Path]:
    """Find the root of the current git repository using rev-parse."""
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(cwd or Path.cwd()),
            capture_output=True,
            text=True,
            check=True,
        )
        return Path(res.stdout.strip()).resolve()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def _proc_detail(exc: subprocess.CalledProcessError) -> str:
    for raw in (exc.stderr, exc.output):
        if txt := (raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else (raw or "")).strip():
            return txt
    return ""


class _GitProcessError(subprocess.CalledProcessError):
    def __str__(self) -> str:
        base, detail = super().__str__(), _proc_detail(self)
        return f"{base}: {detail}" if detail and detail not in base else base


def _run_checked(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True, **kwargs)
    except subprocess.CalledProcessError as exc:
        raise _GitProcessError(exc.returncode, exc.cmd, exc.output, exc.stderr) from exc


def get_active_branch(repo_root: Path) -> str:
    """Return active branch name."""
    res = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _invalid_meta(agent: Any, *extra: Any) -> bool:
    return (
        not isinstance(agent, str)
        or not agent.strip()
        or any(not isinstance(v, str) or not v.isprintable() for v in (agent, *(x for x in extra if x is not None)))
    )


def _symbolic_head(repo_path: Path) -> str:
    head_file = _git_dir(repo_path) / "HEAD"
    try:
        if head_file.is_file() and not _is_reparse_link(head_file):
            raw = head_file.read_text(encoding="utf-8").strip()
            if raw.startswith("ref: "):
                return raw[5:].strip()
            if raw:
                return ""
    except OSError as exc:
        log_suppressed_error("wave.git_head_read", exc)
    res = subprocess.run(["git", "symbolic-ref", "-q", "HEAD"], cwd=str(repo_path), capture_output=True, text=True)
    return res.stdout.strip() if res.returncode == 0 else ""


def _in_progress_git_op(git_dir: Path) -> Optional[str]:
    return next((m for m in GIT_IN_PROGRESS_MARKERS if (git_dir / m).exists() or _is_reparse_link(git_dir / m)), None)


def _git_locked(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def _wrapped(self: WorktreeManager, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return fn(self, *args, **kwargs)

    return _wrapped


def _remove_worktree_clean(repo_root: Path, worktree_path: Path) -> None:
    """Verify worktree is clean and remove it without --force or rmtree."""
    if not worktree_path.exists():
        return
    status_res = subprocess.run(
        ["git", "status", "--porcelain", "--untracked-files=all"],
        cwd=str(worktree_path),
        capture_output=True,
        text=True,
    )
    if status_res.returncode != 0 or status_res.stdout.strip():
        raise RuntimeError(f"DIRTY_ORPHAN_HOLD: refusing to remove dirty worktree {worktree_path}")
    rm_res = subprocess.run(
        ["git", "worktree", "remove", str(worktree_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if rm_res.returncode != 0:
        detail = (rm_res.stderr or rm_res.stdout).strip()
        raise RuntimeError(f"Failed to remove worktree {worktree_path}: {detail}")


def _remove_worktree_force(repo_root: Path, clean_id: str, worktree_path: Path, common_wt_dir: Path) -> None:
    """Legacy opt-in forced removal of a worktree directory."""
    if not (worktree_path.exists() or (common_wt_dir / clean_id).exists()):
        return
    subprocess.run(
        ["git", "worktree", "remove", "--force", "--force", str(worktree_path)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
    )
    if not worktree_path.exists():
        return
    if not _is_reparse_link(worktree_path / ".git") and (worktree_path / ".git").is_file() and (wt_gd := _git_dir(worktree_path)).is_relative_to(common_wt_dir):
        (wt_gd / "locked").unlink(missing_ok=True)

    def _on_rm_err(fn: Callable[..., Any], target: str, _exc: Any) -> None:
        tp = Path(target)
        if tp.exists() or _is_reparse_link(tp):
            if tp != worktree_path:
                os.chmod(tp.parent, 0o700)
            if not _is_reparse_link(tp):
                os.chmod(tp, 0o700)
            shutil.rmtree(tp, onerror=_on_rm_err) if fn in (os.scandir, os.listdir) else fn(target)

    shutil.rmtree(worktree_path, onerror=_on_rm_err)


class WorktreeManager:
    """Manages isolated git worktrees for tasks."""

    def __init__(
        self,
        repo_root: Optional[Path] = None,
        worktrees_dir: Optional[Path] = None,
        swarm_name: Optional[str] = None,
    ):
        self.repo_root = repo_root or get_git_repo_root()
        if not self.repo_root:
            raise RuntimeError("Not inside a git repository")
        raw_wt = Path(os.path.abspath(worktrees_dir)) if worktrees_dir is not None else (self.repo_root.resolve() / ".worktrees")
        self.repo_root = self.repo_root.resolve()
        self.worktrees_dir = raw_wt if _is_reparse_link(raw_wt) else raw_wt.resolve()
        self.swarm_name = swarm_name or os.environ.get("STIGMERIG_SWARM_NAME", STIGMERIG_SWARM_NAME)
        common_dir = _git_common_dir(self.repo_root)
        self._slots_dir = common_dir / "stigmerig-slots"
        self._slot_lock = threading.Lock()
        self._task_slots: Dict[str, int] = {}
        with _REPO_LOCKS_GUARD:
            self._lock = _REPO_LOCKS.setdefault(os.path.normcase(str(common_dir)), threading.RLock())

    def _find_persisted_slot(self, clean_id: str) -> Optional[int]:
        if not self._slots_dir.is_dir() or _is_reparse_link(self._slots_dir):
            return None
        for entry in sorted(self._slots_dir.iterdir()):
            if not entry.is_dir() or not entry.name.startswith("slot-") or _is_reparse_link(entry):
                continue
            try:
                slot = int(entry.name[5:])
                owner_file = entry / "owner"
                if owner_file.is_file() and not _is_reparse_link(owner_file):
                    if owner_file.read_text(encoding="utf-8").strip().upper() == clean_id:
                        return slot
            except (OSError, ValueError):
                continue
        return None

    def _allocate_slot(self, clean_id: str) -> int:
        with self._slot_lock:
            if clean_id in self._task_slots:
                return self._task_slots[clean_id]
            existing = self._find_persisted_slot(clean_id)
            if existing is not None:
                self._task_slots[clean_id] = existing
                return existing
            self._slots_dir.mkdir(parents=True, exist_ok=True)
            slot = 0
            while True:
                slot_dir = self._slots_dir / f"slot-{slot}"
                try:
                    slot_dir.mkdir(exist_ok=False)
                    break
                except FileExistsError:
                    slot += 1
            try:
                (slot_dir / "owner").write_text(clean_id, encoding="utf-8")
            except OSError as exc:
                log_suppressed_error("wave.slot_owner_write", exc)
            self._task_slots[clean_id] = slot
            return slot

    def _release_slot(self, clean_id: str) -> None:
        with self._slot_lock:
            slot = self._task_slots.pop(clean_id, None)
            if slot is None:
                slot = self._find_persisted_slot(clean_id)
            if slot is not None:
                slot_dir = self._slots_dir / f"slot-{slot}"
                if slot_dir.is_dir() and not _is_reparse_link(slot_dir):
                    try:
                        (slot_dir / "owner").unlink(missing_ok=True)
                        slot_dir.rmdir()
                    except OSError as exc:
                        log_suppressed_error("wave.slot_dir_remove", exc)
            try:
                if self._slots_dir.is_dir() and not _is_reparse_link(self._slots_dir) and not any(self._slots_dir.iterdir()):
                    self._slots_dir.rmdir()
            except OSError as exc:
                log_suppressed_error("wave.slots_rmdir", exc)

    def get_worktree_slot(self, task_id: str) -> int:
        """Return the allocated non-negative integer slot for task_id."""
        clean_id = task_id.strip().upper() if isinstance(task_id, str) else ""
        if not clean_id:
            raise KeyError(f"No worktree slot allocated for task '{task_id}'")
        with self._slot_lock:
            if clean_id in self._task_slots:
                return self._task_slots[clean_id]
            existing = self._find_persisted_slot(clean_id)
            if existing is not None:
                self._task_slots[clean_id] = existing
                return existing
        raise KeyError(f"No worktree slot allocated for task '{clean_id}'")

    def build_worktree_env(
        self,
        task_id: str,
        base_env: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, str]:
        """Return a copy of base_env (or os.environ) with STIGMERIG_WORKTREE_SLOT set."""
        slot = self.get_worktree_slot(task_id)
        env = dict(os.environ if base_env is None else base_env)
        env["STIGMERIG_WORKTREE_SLOT"] = str(slot)
        return env

    def _is_valid_worktree(self, wt_path: Path) -> bool:
        if not wt_path.is_dir() or _is_reparse_link(wt_path / ".git") or not (wt_path / ".git").is_file():
            return False
        res = subprocess.run(["git", "rev-parse", "--show-toplevel", "--git-common-dir"], cwd=str(wt_path), capture_output=True, text=True)
        lines = res.stdout.strip().splitlines() if res.returncode == 0 else []
        common = _git_common_dir(self.repo_root)
        return len(lines) == 2 and Path(lines[0]).resolve() == wt_path.resolve() and (wt_path / lines[1]).resolve() == common

    def _resolve_worktree_target(self, task_id: str) -> Tuple[str, Path]:
        raw = task_id.strip() if isinstance(task_id, str) else ""
        if not TASK_ID_PATTERN.fullmatch(raw):
            raise ValueError(f"Invalid task_id '{task_id}' for worktree operation")
        clean_id = raw.upper()
        base_resolved = self.worktrees_dir.resolve()
        wt_path = (base_resolved / clean_id).resolve()
        if (
            wt_path == base_resolved
            or not wt_path.is_relative_to(base_resolved)
            or _is_reparse_link(self.worktrees_dir)
            or _is_reparse_link(base_resolved / clean_id)
        ):
            raise ValueError(f"Worktree path '{wt_path}' outside containment '{base_resolved}'")
        return clean_id, wt_path

    @_git_locked
    def create_worktree(self, task_id: str) -> Path:
        """Create a dedicated worktree and branch for the task."""
        clean_id, worktree_path = self._resolve_worktree_target(task_id)
        branch_name = f"task/{clean_id}"

        self.worktrees_dir.mkdir(parents=True, exist_ok=True)

        if worktree_path.exists():
            if not self._is_valid_worktree(worktree_path):
                raise RuntimeError(f"Pre-existing path '{worktree_path}' is not a valid git worktree")
            if _symbolic_head(worktree_path) != f"refs/heads/{branch_name}":
                raise RuntimeError(f"Pre-existing worktree '{worktree_path}' is not on refs/heads/{branch_name}")
            if wt_op := _in_progress_git_op(_git_dir(worktree_path)):
                raise RuntimeError(f"Pre-existing worktree '{worktree_path}' has in-progress git operation: {wt_op}")
            self._allocate_slot(clean_id)
            return worktree_path

        _run_checked(["git", "worktree", "prune"], cwd=str(self.repo_root))

        # Check if branch exists
        branch_check = subprocess.run(
            ["git", "show-ref", "--verify", "--quiet", f"refs/heads/{branch_name}"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
        )

        cmd = ["git", "worktree", "add"]
        if branch_check.returncode == 0:
            cmd.extend([str(worktree_path), branch_name])
        else:
            cmd.extend(["-b", branch_name, str(worktree_path)])

        _run_checked(cmd, cwd=str(self.repo_root))
        self._allocate_slot(clean_id)
        return worktree_path

    @_git_locked
    def remove_worktree(self, task_id: str, delete_branch: bool = False, *, require_clean: bool = True) -> None:
        """Prune and remove worktree directory."""
        clean_id, worktree_path = self._resolve_worktree_target(task_id)
        branch_name = f"task/{clean_id}"

        if require_clean:
            _remove_worktree_clean(self.repo_root, worktree_path)
        else:
            common_wt_dir = (_git_common_dir(self.repo_root) / "worktrees").resolve()
            _remove_worktree_force(self.repo_root, clean_id, worktree_path, common_wt_dir)

        subprocess.run(
            ["git", "worktree", "prune"],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
        )

        if delete_branch:
            subprocess.run(
                ["git", "branch", "-D", branch_name],
                cwd=str(self.repo_root),
                capture_output=True,
                text=True,
            )
        self._release_slot(clean_id)

    def _validate_merge_target_and_refs(self, branch_name: str, target_branch: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        if repo_op := _in_progress_git_op(_git_dir(self.repo_root)):
            return None, f"Repository at {self.repo_root} has in-progress git operation: {repo_op}"
        raw_target = get_active_branch(self.repo_root) if target_branch is None else target_branch
        target = raw_target.strip() if isinstance(raw_target, str) else ""
        if not target or target != raw_target or target.upper() == "HEAD" or target.startswith("-") or target == branch_name:
            return None, f"Invalid or detached target branch: {raw_target!r}"
        for ref, label in ((target, f"Target branch {target}"), (branch_name, f"Task branch {branch_name}")):
            if subprocess.run(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{ref}"], cwd=str(self.repo_root), capture_output=True).returncode != 0:
                return None, f"{label} does not exist"
        return target, None

    def _verify_clean_worktree_for_merge(self, worktree_path: Path, branch_name: str) -> Optional[str]:
        if not worktree_path.exists():
            return None
        if not self._is_valid_worktree(worktree_path):
            return f"Worktree at {worktree_path} is not a valid git worktree"
        if _symbolic_head(worktree_path) != f"refs/heads/{branch_name}":
            return f"Worktree at {worktree_path} is not on refs/heads/{branch_name}"
        if wt_op := _in_progress_git_op(_git_dir(worktree_path)):
            return f"Worktree at {worktree_path} has in-progress git operation: {wt_op}"
        status_res = subprocess.run(
            [
                "git", "status", "--porcelain", "--", ".",
                ":(exclude).stigmerig", ":(exclude).stigmerig/**",
                ":(exclude).worktrees", ":(exclude).worktrees/**",
                ":(exclude)*.db-wal", ":(exclude)*.db-shm",
            ],
            cwd=str(worktree_path), capture_output=True, text=True,
        )
        if status_res.returncode != 0:
            return f"Failed to check git status in worktree {worktree_path}: {status_res.stderr.strip()}"
        if status_res.stdout.strip():
            return f"Worktree at {worktree_path} has uncommitted changes"
        return None

    @_git_locked
    def merge_worktree(self, task_id: str, target_branch: Optional[str] = None) -> Tuple[bool, str]:
        """Merge task branch back into the target branch."""
        clean_id, worktree_path = self._resolve_worktree_target(task_id)
        branch_name = f"task/{clean_id}"
        target, err = self._validate_merge_target_and_refs(branch_name, target_branch)
        if err is not None or target is None:
            return False, err or "Invalid target branch"
        if wt_err := self._verify_clean_worktree_for_merge(worktree_path, branch_name):
            return False, wt_err

        initial_branch = get_active_branch(self.repo_root)
        switched, merge_ok = bool(initial_branch != target), False
        try:
            if switched:
                checkout = subprocess.run(["git", "checkout", target], cwd=str(self.repo_root), capture_output=True, text=True)
                if checkout.returncode != 0:
                    return False, f"Failed to checkout {target}: {checkout.stderr}"
            if merge_err := _run_merge_subprocess(self.repo_root, self.swarm_name, clean_id, branch_name):
                return False, merge_err
            merge_ok = True
            self.remove_worktree(clean_id, delete_branch=True, require_clean=False)
            return True, f"Successfully merged {branch_name} into {target}"
        finally:
            if not merge_ok and switched:
                _restore_initial_branch(self.repo_root, initial_branch, target)


def _run_merge_subprocess(repo_root: Path, swarm_name_raw: Optional[str], clean_id: str, branch_name: str) -> Optional[str]:
    """Run git merge --no-ff with orchestrator identity; return error string or None on success."""
    swarm_name = str(swarm_name_raw or "").translate({0: None, 10: None, 13: None}).strip() or "StigmeRig Swarm"
    swarm_slug = re.sub(r"[^a-zA-Z0-9]", "", swarm_name.lower()) or "stigmerig"
    id_name, id_email = f"{swarm_name} [orchestrator]", f"swarm+orchestrator@{swarm_slug}.local"
    env = {**os.environ, "GIT_AUTHOR_NAME": id_name, "GIT_AUTHOR_EMAIL": id_email, "GIT_COMMITTER_NAME": id_name, "GIT_COMMITTER_EMAIL": id_email}
    merge_res = subprocess.run(
        ["git", "merge", "--no-ff", "--no-gpg-sign", "-m", f"Merge task {clean_id}", f"refs/heads/{branch_name}"],
        cwd=str(repo_root), env=env, capture_output=True, text=True,
    )
    if merge_res.returncode == 0:
        return None
    detail, has_mh = (merge_res.stderr or merge_res.stdout).strip(), (_git_dir(repo_root) / "MERGE_HEAD").exists()
    if has_mh:
        subprocess.run(["git", "merge", "--abort"], cwd=str(repo_root), capture_output=True)
    return f"{'Merge conflict' if has_mh else 'Merge failed'}: {detail}"


def _restore_initial_branch(repo_root: Path, initial_branch: Optional[str], target: str) -> None:
    """Restore initial_branch after an aborted or failed target-branch checkout."""
    if not initial_branch or initial_branch in ("HEAD", target) or initial_branch.startswith("-"):
        return
    if get_active_branch(repo_root) != initial_branch:
        subprocess.run(["git", "checkout", initial_branch], cwd=str(repo_root), capture_output=True, text=True)


def _validate_single_wave_spec(idx: int, spec: Any) -> str:
    """Validate one wave task spec dict and return its validated task_id."""
    if not isinstance(spec, dict):
        raise ValueError(f"Task spec at index {idx} must be a dict")
    tid, agent = spec.get("task_id"), spec.get("agent")
    if not isinstance(tid, str) or not TASK_ID_PATTERN.fullmatch(tid):
        raise ValueError(f"Task spec at index {idx} has missing or invalid task_id: {tid!r}")
    if _invalid_meta(agent, spec.get("verifier"), spec.get("archetype")) or _invalid_meta("ok", spec.get("model_id")):
        raise ValueError(f"Task spec at index {idx} has invalid or control-character metadata")
    for flag in ("allow_self_approval", "check_code_health"):
        if flag in spec and not isinstance(spec[flag], bool):
            raise ValueError(f"Task spec at index {idx} has non-boolean {flag}")
    if not callable(spec.get("action")):
        raise ValueError(f"Task spec at index {idx} has non-callable action")
    return tid


def _validate_wave_specs(task_specs: Any, has_worktree_mgr: bool) -> List[Dict[str, Any]]:
    if isinstance(task_specs, (str, bytes, dict)) or not hasattr(task_specs, "__iter__"):
        raise ValueError("task_specs must be an iterable of spec dicts")
    specs, seen_ids, seen_wt = list(task_specs), set(), set()
    for idx, spec in enumerate(specs):
        tid = _validate_single_wave_spec(idx, spec)
        wt_key = tid.upper()
        if tid in seen_ids or (has_worktree_mgr and wt_key in seen_wt):
            raise ValueError(f"Duplicate or colliding task_id {tid!r} in task_specs")
        seen_ids.add(tid)
        seen_wt.add(wt_key)
    return specs


class WaveRunner:
    """Orchestrates rolling wave execution of tasks with worktree isolation."""

    def __init__(
        self,
        db: StigmeRigDB,
        worktree_mgr: Optional[WorktreeManager] = None,
        swarm_name: Optional[str] = None,
    ):
        self.db = db
        self.worktree_mgr = worktree_mgr
        self.swarm_name = (
            swarm_name
            or (worktree_mgr.swarm_name if worktree_mgr else None)
            or os.environ.get("STIGMERIG_SWARM_NAME", STIGMERIG_SWARM_NAME)
        )
        db_lock = getattr(db, "_lock", None)
        self._db_lock = db_lock if db_lock is not None else threading.RLock()

    def _pre_merge_error(self, task_id: str, agent: str, check_lease: bool = True) -> Optional[str]:
        with self._db_lock:
            kids = [c["id"] for c in self.db.list_tasks(parent_id=task_id) if c.get("status") not in TERMINAL_STATUSES] if isinstance(task_id, str) and TASK_ID_PATTERN.fullmatch(task_id) else []
            if kids or not check_lease:
                return f"Cannot complete {task_id}: open child tasks remain ({', '.join(kids)})" if kids else None
            task, now = self.db.get_task(task_id), utc_now_iso()
            if not task or task.get("status") != "working" or task.get("claimed_by") != agent:
                return f"Cannot merge {task_id}: active lease not held by '{agent}'"
            return f"Cannot merge {task_id}: lease expired at {task.get('lease_until')}" if not task.get("lease_until") or task["lease_until"] < now else None

    @staticmethod
    def _commit_staged_worktree(worktree_path: Path, meta: Tuple[str, str, str, str, Optional[str], Optional[str], Optional[str]]) -> None:
        """Commit staged worktree changes with sanitized Swarm author and trailer metadata."""
        task_id, task_title, arch, agent, verifier, effective_model, swarm_raw = meta
        swarm_name = str(swarm_raw or "").translate({0: None, 10: None, 13: None}).strip() or "StigmeRig Swarm"
        swarm_slug = re.sub(r"[^a-zA-Z0-9]", "", swarm_name.lower()) or "stigmerig"
        clean_arch = arch.lower().replace(" ", "_")
        env = {**os.environ, "GIT_AUTHOR_NAME": f"{swarm_name} [{arch}]", "GIT_AUTHOR_EMAIL": f"swarm+{clean_arch}@{swarm_slug}.local", "GIT_COMMITTER_NAME": f"{swarm_name} [orchestrator]", "GIT_COMMITTER_EMAIL": f"swarm+orchestrator@{swarm_slug}.local"}
        commit_msg = f"feat({task_id}): {task_title}\n\nArchetype: {arch}\nClaimant: {agent}\nVerifier: {(verifier or '').strip() or 'independent'}\nTask-ID: {task_id}\n"
        if effective_model is not None:
            commit_msg += f"Model: {effective_model}\n"
        subprocess.run(["git", "commit", "--no-gpg-sign", "-m", commit_msg], cwd=str(worktree_path), env=env, capture_output=True, check=True)

    @staticmethod
    def _validate_worktree_task_flags(
        task_id: str,
        allow_self_approval: Any,
        check_code_health: Any,
        kwargs: Dict[str, Any],
    ) -> Tuple[Any, Optional[str]]:
        health_waiver = kwargs.pop("health_waiver", None)
        if kwargs:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(kwargs))}")
        if health_waiver is not None and allow_self_approval:
            return None, "Health waivers are forbidden with allow_self_approval=True"
        if not isinstance(task_id, str) or not TASK_ID_PATTERN.fullmatch(task_id):
            return None, f"Invalid task_id: {task_id!r}"
        if not isinstance(allow_self_approval, bool):
            return None, "allow_self_approval must be a boolean"
        if not isinstance(check_code_health, bool):
            return None, "check_code_health must be a boolean"
        return health_waiver, None

    @staticmethod
    def _validate_worktree_task_actors(
        agent: str,
        verifier: Optional[str],
        archetype: Optional[str],
        model_id: Optional[str],
        allow_self_approval: bool,
    ) -> Optional[str]:
        bad_model = model_id is not None and (not isinstance(model_id, str) or not model_id.strip() or _invalid_meta("ok", model_id))
        if _invalid_meta(agent, verifier, archetype) or bad_model:
            return "Invalid or control-character metadata in agent, verifier, archetype, or model_id"
        if not allow_self_approval:
            clean_verifier = str(verifier).strip() if verifier is not None else ""
            if not clean_verifier or _is_self_approval(agent, clean_verifier):
                return "Independent verifier required unless allow_self_approval is True"
        return None

    def _claim_task_for_worktree(self, task_id: str, agent: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        with self._db_lock:
            if (child_err := self._pre_merge_error(task_id, agent, check_lease=False)) is not None:
                return None, child_err
            claimed = self.db.claim_task(task_id, agent=agent)
            task_record = (self.db.get_task(task_id) or {}) if claimed else {}
        if not claimed:
            return None, f"Could not claim task {task_id} for {agent}"
        return task_record, None

    def _resolve_task_exec_meta(
        self, task_record: Mapping[str, Any], task_id: str, archetype: Optional[str], model_id: Optional[str]
    ) -> Tuple[str, str, Optional[str]]:
        db_arch = task_record.get("archetype")
        use_arg_arch = bool((archetype or "").strip())
        arch = (archetype or "").strip() if use_arg_arch else (str(db_arch or "").strip() or "diff_synthesizer")
        task_title = str(task_record.get("title") or "").translate({0: None, 10: None, 13: None}).strip() or f"Task {task_id}"
        if (not use_arg_arch and db_arch is not None and _invalid_meta("ok", db_arch)) or _invalid_meta("ok", arch):
            raise ValueError("Invalid or control-character archetype")
        effective_model = self.db.resolve_task_model(arch, explicit_model=model_id)
        return arch, task_title, effective_model

    def _prepare_task_exec_dir(self, task_id: str) -> Tuple[Path, Optional[Path], str, str]:
        if not self.worktree_mgr:
            return self.db.rig_dir.parent, None, "", ""
        with self.worktree_mgr._lock:
            clean_id, _ = self.worktree_mgr._resolve_worktree_target(task_id)
            if repo_op := _in_progress_git_op(_git_dir(self.worktree_mgr.repo_root)):
                raise RuntimeError(f"Repository at {self.worktree_mgr.repo_root} has in-progress git operation: {repo_op}")
            target_branch = get_active_branch(self.worktree_mgr.repo_root)
            bad_branch = (
                not target_branch or target_branch != target_branch.strip()
                or target_branch.upper() == "HEAD" or target_branch.startswith("-")
                or target_branch == f"task/{clean_id}"
                or _symbolic_head(self.worktree_mgr.repo_root) != f"refs/heads/{target_branch}"
            )
            if bad_branch:
                raise RuntimeError(f"Invalid or detached target branch: {target_branch!r}")
            worktree_path = self.worktree_mgr.create_worktree(task_id)
        return worktree_path, worktree_path, clean_id, target_branch

    @staticmethod
    def _parse_batched_git_paths(porcelain_z: bytes, numstat_text: str = "") -> List[str]:
        """Parse git status --porcelain -z and git diff --cached --numstat failing closed on malformed entries."""
        touched: set[str] = set()
        tokens = porcelain_z.split(b"\x00")
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            idx += 1
            if not tok:
                continue
            if len(tok) < 4 or tok[2:3] != b" ":
                raise RuntimeError(f"Malformed git status --porcelain -z entry: {tok!r}")
            xy = tok[:2].decode("utf-8", errors="replace")
            path_str = tok[3:].decode("utf-8", errors="replace").strip()
            if path_str:
                touched.add(path_str)
            if "R" in xy or "C" in xy:
                if idx >= len(tokens) or not tokens[idx]:
                    raise RuntimeError(f"Missing rename/copy source in porcelain entry: {tok!r}")
                touched.add(tokens[idx].decode("utf-8", errors="replace").strip())
                idx += 1
        for line in numstat_text.splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3 and parts[2].strip():
                touched.add(parts[2].strip())
        return sorted(p for p in touched if p)

    def _stage_and_collect_worktree_paths(
        self, worktree_path: Path, task_id: str, agent: str, target_branch: str, clean_id: str
    ) -> Tuple[Optional[List[str]], Optional[str]]:
        expected_ref = f"refs/heads/task/{clean_id}"
        if not self.worktree_mgr._is_valid_worktree(worktree_path):
            raise RuntimeError(f"Worktree '{worktree_path}' is not a valid git worktree")
        if (lease_err := self._pre_merge_error(task_id, agent)) is not None:
            return None, lease_err
        if _symbolic_head(worktree_path) != expected_ref:
            raise RuntimeError(f"Worktree '{worktree_path}' is not on {expected_ref}")
        if wt_op := _in_progress_git_op(_git_dir(worktree_path)):
            raise RuntimeError(f"Worktree '{worktree_path}' has in-progress git operation: {wt_op}")
        subprocess.run(["git", "add", "--all", "--", *_WORKTREE_EXCLUDE_PATHSPECS], cwd=str(worktree_path), capture_output=True, check=True)
        st_proc = subprocess.run(["git", "status", "--porcelain", "-z", "--", *_WORKTREE_EXCLUDE_PATHSPECS], cwd=str(worktree_path), capture_output=True, check=True)
        committed_proc = subprocess.run(["git", "diff", "--name-only", f"refs/heads/{target_branch}...{expected_ref}"], cwd=str(self.worktree_mgr.repo_root), capture_output=True, text=True, check=True)
        touched = set(self._parse_batched_git_paths(st_proc.stdout))
        touched.update(line.strip() for line in committed_proc.stdout.splitlines() if line.strip())
        return sorted(touched), None

    def _check_intentional_friction_gate(
        self, task_id: str, task_record: Mapping[str, Any], touched_paths: Sequence[str], agent: str, ctx: Mapping[str, Any]
    ) -> Optional[str]:
        with self._db_lock:
            triggered = self.db._matches_intentional_friction(task_record, touched_paths)
        if not triggered:
            return None
        friction_err: Optional[str] = None
        if ctx["allow_self_approval"]:
            friction_err = f"Self-approval forbidden by intentional friction gate on task '{task_id}'."
        elif not ctx["evidence_paths"]:
            friction_err = f"Intentional friction gate requires non-empty SHA-256 evidence on task '{task_id}'."
        else:
            try:
                self.db._validate_and_hash_evidence(ctx["evidence_paths"])
            except Exception as ev_exc:
                friction_err = str(ev_exc)
        if friction_err is not None:
            with self._db_lock:
                self.db.fail_task(task_id, agent=agent, reason=friction_err)
        return friction_err

    def _audit_test_diff_warnings(
        self, task_id: str, agent: str, arch: str, worktree_path: Path, target_branch: str, clean_id: str
    ) -> None:
        expected_ref = f"refs/heads/task/{clean_id}"
        cached_u0_proc = subprocess.run(
            ["git", "diff", "--cached", "-U0", "--", ".", *_WORKTREE_EXCLUDE_PATHSPECS],
            cwd=str(worktree_path), capture_output=True, text=True, check=False,
        )
        cached_u0 = cached_u0_proc.stdout if cached_u0_proc.returncode == 0 else ""
        branch_u0 = _run_worktree_git_diff(self.worktree_mgr.repo_root, ("-U0",), f"refs/heads/{target_branch}...{expected_ref}") or ""
        vacuous = sorted(set(_detect_tautological_test_additions(cached_u0)) | set(_detect_tautological_test_additions(branch_u0)))
        if vacuous:
            print(f"Warning: task '{task_id}' ({arch}) added tautological test assertions in: {', '.join(vacuous)}", file=sys.stderr)
            with self._db_lock:
                self.db.log_audit(task_id=task_id, action="vacuous_test_warn", agent=agent, verification_status="warn", payload=json.dumps({"archetype": arch, "test_files": vacuous}))
        if arch.strip().lower() != "unit_tester":
            flagged = sorted(set(_detect_test_assertion_deletions(cached_u0)) | set(_detect_test_assertion_deletions(branch_u0)))
            if flagged:
                print(f"Warning: task '{task_id}' ({arch}) modified or removed test assertions in: {', '.join(flagged)}", file=sys.stderr)
                with self._db_lock:
                    self.db.log_audit(task_id=task_id, action="scope_hygiene_warn", agent=agent, verification_status="warn", payload=json.dumps({"archetype": arch, "test_files": flagged}))

    def _run_test_path_gates(
        self, task_id: str, agent: str, worktree_path: Path, ctx: Mapping[str, Any], touched_paths: Sequence[str]
    ) -> Optional[str]:
        if not any(_is_test_path(p) for p in touched_paths):
            return None
        arch, target_branch, clean_id, task_record = ctx["arch"], ctx["target_branch"], ctx["clean_id"], ctx["task_record"]
        with self._db_lock:
            is_locked = self.db.is_test_lock_active(task_record)
            locked = (
                self.db.resolve_locked_test_paths(touched_paths, base_ref=f"refs/heads/{target_branch}", repo_root=self.worktree_mgr.repo_root)
                if is_locked and arch.strip().lower() != "unit_tester"
                else []
            )
        if locked:
            lock_err = f"Test-lock gate blocked non-unit_tester task '{task_id}' ({arch}) from modifying test files: {', '.join(locked)}"
            with self._db_lock:
                self.db.log_audit(task_id=task_id, action="test_lock_blocked", agent=agent, verification_status="fail", payload=json.dumps({"archetype": arch, "test_files": locked}))
                self.db.fail_task(task_id, agent=agent, reason=lock_err)
            return lock_err
        self._audit_test_diff_warnings(task_id, agent, arch, worktree_path, target_branch, clean_id)
        return None

    def _commit_and_merge_worktree(
        self, worktree_path: Path, target_branch: str, clean_id: str, meta: Tuple[Any, ...]
    ) -> Tuple[Optional[Dict[str, int]], Optional[Tuple[bool, str]]]:
        expected_ref = f"refs/heads/task/{clean_id}"
        task_id = meta[0]
        diff_proc = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=str(worktree_path), capture_output=True)
        if diff_proc.returncode not in (0, 1):
            diff_proc.check_returncode()
        if diff_proc.returncode == 0:
            rev_proc = subprocess.run(["git", "rev-list", "--count", f"refs/heads/{target_branch}..{expected_ref}"], cwd=str(self.worktree_mgr.repo_root), capture_output=True, text=True, check=True)
            if int(rev_proc.stdout.strip()) <= 0:
                self.worktree_mgr.remove_worktree(task_id, delete_branch=True, require_clean=False)
                return None, None
        else:
            self._commit_staged_worktree(worktree_path, meta)
        metrics = _collect_worktree_diff_metrics(self.worktree_mgr.repo_root, target_branch, expected_ref)
        return metrics, self.worktree_mgr.merge_worktree(task_id, target_branch=target_branch)

    def _finalize_worktree_changes(
        self, task_id: str, agent: str, worktree_path: Path, ctx: Mapping[str, Any]
    ) -> Tuple[Optional[List[str]], Optional[Dict[str, int]], Optional[str]]:
        with self.worktree_mgr._lock:
            touched, stage_err = self._stage_and_collect_worktree_paths(worktree_path, task_id, agent, ctx["target_branch"], ctx["clean_id"])
            if stage_err is not None or touched is None:
                return None, None, stage_err
            if (fric_err := self._check_intentional_friction_gate(task_id, ctx["task_record"], touched, agent, ctx)) is not None:
                return touched, None, fric_err
            if (test_err := self._run_test_path_gates(task_id, agent, worktree_path, ctx, touched)) is not None:
                return touched, None, test_err
            if (health_err := self._enforce_worktree_code_health(task_id, agent, worktree_path, ctx["target_branch"], ctx["task_record"], ctx["check_code_health"], health_waiver=ctx["health_waiver"])) is not None:
                return touched, None, health_err
            meta = (task_id, ctx["task_title"], ctx["arch"], agent, ctx["verifier"], ctx["effective_model"], self.swarm_name)
            metrics, merge_outcome = self._commit_and_merge_worktree(worktree_path, ctx["target_branch"], ctx["clean_id"], meta)
        if merge_outcome is not None and not merge_outcome[0]:
            msg = f"Merge failed: {merge_outcome[1]}"
            with self._db_lock:
                self.db.fail_task(task_id, agent=agent, reason=msg)
            return touched, metrics, msg
        return touched, metrics, None

    def _quarantine_worktree_on_exception(self, task_id: str, agent: str, err_msg: str) -> None:
        if not self.worktree_mgr:
            return
        try:
            clean_id, wt_path = self.worktree_mgr._resolve_worktree_target(task_id)
        except ValueError:
            return
        if not wt_path.exists():
            return
        classification = "dirty_orphan"
        reason = "DIRTY_ORPHAN_HOLD"
        try:
            from stigmerig.gitops import classify_orphan_worktrees

            entries = classify_orphan_worktrees(
                self.worktree_mgr.repo_root,
                worktrees_dir=self.worktree_mgr.worktrees_dir,
            )
            match = next((e for e in entries if str(e.get("task_id", "")).upper() == clean_id), None)
            if match:
                classification = str(match.get("classification") or classification)
                reason = str(match.get("reason") or reason)
        except Exception as cls_exc:
            log_suppressed_error("wave.quarantine_classify", cls_exc)
        payload = json.dumps({
            "task_id": clean_id,
            "worktree_path": str(wt_path),
            "classification": classification,
            "reason": reason,
            "error": err_msg,
        })
        with self._db_lock:
            self.db.log_audit(
                task_id=task_id,
                action="worktree_quarantined",
                agent=agent,
                verification_status="warn",
                payload=payload,
            )

    def _handle_task_run_exception(self, task_id: str, agent: str, exc: Exception) -> Tuple[bool, str]:
        err_msg = f"{exc}: {d}" if isinstance(exc, subprocess.CalledProcessError) and (d := _proc_detail(exc)) and d not in str(exc) else str(exc)
        try:
            with self._db_lock:
                self.db.fail_task(task_id, agent=agent, reason=err_msg)
        except Exception as db_exc:
            return False, f"Task error: {err_msg} (fail_task error: {db_exc})"
        try:
            self._quarantine_worktree_on_exception(task_id, agent, err_msg)
        except Exception as q_exc:
            log_suppressed_error("wave.worktree_quarantine", q_exc)
        return False, f"Task error: {err_msg}"

    _RUN_OPT_KEYS = (
        "verifier", "archetype", "allow_self_approval", "evidence_paths", "model_id", "check_code_health",
    )

    def _unpack_run_task_args(self, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
        all_names = ("task_id", "agent", "action_fn", *self._RUN_OPT_KEYS)
        bound: Dict[str, Any] = {
            "verifier": None, "archetype": None, "allow_self_approval": False,
            "evidence_paths": None, "model_id": None, "check_code_health": False,
        }
        extra: Dict[str, Any] = {}
        for k, v in zip(all_names, args):
            bound[k] = v
        for k, v in kwargs.items():
            if k in all_names:
                bound[k] = v
            else:
                extra[k] = v
        if not all(k in bound for k in ("task_id", "agent", "action_fn")):
            raise TypeError("run_task_in_worktree requires 'task_id', 'agent', and 'action_fn'")
        bound["extra"] = extra
        return bound

    def run_task_in_worktree(self, *args: Any, **kwargs: Any) -> Tuple[bool, str]:
        """Execute a single task inside an isolated worktree."""
        b = self._unpack_run_task_args(args, kwargs)
        task_id, agent, action_fn = b["task_id"], b["agent"], b["action_fn"]
        verifier, archetype, allow_self_approval = b["verifier"], b["archetype"], b["allow_self_approval"]
        evidence_paths, model_id, check_code_health = b["evidence_paths"], b["model_id"], b["check_code_health"]
        health_waiver, flag_err = self._validate_worktree_task_flags(task_id, allow_self_approval, check_code_health, b["extra"])
        if flag_err is not None:
            return False, flag_err
        if (actor_err := self._validate_worktree_task_actors(agent, verifier, archetype, model_id, allow_self_approval)) is not None:
            return False, actor_err
        task_record, claim_err = self._claim_task_for_worktree(task_id, agent)
        if claim_err is not None or task_record is None:
            return False, claim_err or f"Could not claim task {task_id} for {agent}"
        try:
            arch, task_title, effective_model = self._resolve_task_exec_meta(task_record, task_id, archetype, model_id)
            exec_dir, worktree_path, clean_id, target_branch = self._prepare_task_exec_dir(task_id)
            if not action_fn(exec_dir):
                with self._db_lock:
                    self.db.fail_task(task_id, agent=agent, reason="Action function returned False")
                return False, f"Task {task_id} execution failed"
            touched_paths: List[str] = []
            captured_diff_metrics: Optional[Dict[str, int]] = None
            if self.worktree_mgr and worktree_path:
                ctx = {
                    "arch": arch, "task_title": task_title, "effective_model": effective_model,
                    "verifier": verifier, "allow_self_approval": allow_self_approval,
                    "evidence_paths": evidence_paths, "check_code_health": check_code_health,
                    "health_waiver": health_waiver, "task_record": task_record,
                    "clean_id": clean_id, "target_branch": target_branch,
                }
                touched_opt, captured_diff_metrics, fin_err = self._finalize_worktree_changes(task_id, agent, worktree_path, ctx)
                if fin_err is not None:
                    return False, fin_err
                touched_paths = touched_opt or []
            waiver_fu = [str(health_waiver["payback_title"])] if isinstance(health_waiver, Mapping) and health_waiver.get("payback_title") else None
            with self._db_lock:
                return self.db.complete_task(
                    task_id=task_id, agent=agent, verifier=verifier, allow_self_approval=allow_self_approval,
                    evidence_paths=evidence_paths, touched_paths=touched_paths, model_id=effective_model,
                    diff_metrics=captured_diff_metrics, archetype=arch, follow_ups=waiver_fu,
                )
        except Exception as exc:
            return self._handle_task_run_exception(task_id, agent, exc)

    def _check_waived_worktree_health(
        self, task_id: str, agent: str, worktree_path: Path, target_branch: str, waiver: Optional[Dict[str, Any]]
    ) -> Optional[str]:
        """Evaluate git diff code health with optional transitional waiver and log audit outcome."""
        from stigmerig.db import _filter_waived_code_health_violations
        from stigmerig.health import audit_git_diff

        res = audit_git_diff(worktree_path, base_ref=f"refs/heads/{target_branch}")
        remaining, waived = _filter_waived_code_health_violations(res["violations"], waiver)
        if not remaining:
            if waived is not None:
                with self._db_lock:
                    self.db.log_audit(task_id=task_id, action="code_health_waiver_approved", agent=agent, verification_status="verified", payload=json.dumps({**(waiver or {}), "waived": waived}))
            return None
        summary = "; ".join(f"{v['path']}:{v['unit']}:{v['metric']}={v['after']}" for v in remaining[:3])
        health_err = f"Code-health gate blocked task '{task_id}': {summary}"
        with self._db_lock:
            self.db.log_audit(task_id=task_id, action="code_health_blocked", agent=agent, verification_status="fail", payload=json.dumps({"violations": remaining}))
            self.db.fail_task(task_id, agent=agent, reason=health_err)
        return health_err

    def _enforce_worktree_code_health(
        self,
        task_id: str,
        agent: str,
        worktree_path: Path,
        target_branch: str,
        task_record: Dict[str, Any],
        check_code_health: bool,
        **kwargs: Any,
    ) -> Optional[str]:
        """Run monotonic code-health audit pre-commit and retain worktree on unwaived violations."""
        raw_waiver = kwargs.pop("health_waiver", None)
        with self._db_lock:
            active = check_code_health or self.db.is_code_health_active(task_record)
            waiver = self.db._normalize_waiver_input(task_record, raw_waiver) if (active and raw_waiver is not None) else None
        if not active:
            return None
        return self._check_waived_worktree_health(task_id, agent, worktree_path, target_branch, waiver)

    def run_wave(
        self,
        task_specs: List[Dict[str, Any]],
        max_concurrency: int = 5,
        check_code_health: bool = False,
    ) -> Dict[str, Tuple[bool, str]]:
        """Run a wave of tasks. Limit concurrency to 3 to 5 tasks per wave."""
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
            raise ValueError(f"max_concurrency must be an integer >= 1, got {max_concurrency!r}")
        task_specs = _validate_wave_specs(task_specs, self.worktree_mgr is not None)
        results: Dict[str, Tuple[bool, str]] = {}
        batch_size = min(max_concurrency, 5)

        for idx in range(0, len(task_specs), batch_size):
            batch = task_specs[idx : idx + batch_size]

            def _exec(spec: Dict[str, Any]) -> Tuple[str, Tuple[bool, str]]:
                t_id = spec["task_id"]
                agent = spec["agent"]
                action_fn = spec["action"]
                verifier = spec.get("verifier")
                arch = spec.get("archetype")
                allow_self_approval = spec.get("allow_self_approval", False)

                ok, msg = self.run_task_in_worktree(
                    task_id=t_id,
                    agent=agent,
                    action_fn=action_fn,
                    verifier=verifier,
                    archetype=arch,
                    allow_self_approval=allow_self_approval,
                    evidence_paths=spec.get("evidence_paths"),
                    model_id=spec.get("model_id"),
                    check_code_health=spec.get("check_code_health", check_code_health),
                    health_waiver=spec.get("health_waiver"),
                )
                return t_id, (ok, msg)

            with ThreadPoolExecutor(max_workers=len(batch)) as pool:
                results.update(pool.map(_exec, batch))

        return results
