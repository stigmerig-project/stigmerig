"""Polyglot epistemic and static trap invariant engine for StigmeRig."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import datetime
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple


POLYGLOT_EXTENSIONS: frozenset[str] = frozenset({
    ".py",
    ".pyi",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".rs",
    ".go",
    ".java",
    ".kt",
    ".kts",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".hpp",
    ".cs",
    ".rb",
    ".php",
    ".swift",
    ".zig",
    ".sql",
    ".sh",
    ".bash",
    ".ps1",
    ".tf",
    ".hcl",
    ".toml",
    ".yaml",
    ".yml",
    ".md",
    ".svelte",
    ".vue",
})

DEFAULT_PRUNED_DIRS: frozenset[str] = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".stigmerig",
    ".worktrees",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    ".next",
    ".nuxt",
    "bin",
    "obj",
    ".gradle",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "coverage",
})

DEFAULT_EXCLUDED_FILENAMES: Tuple[str, ...] = ("traps.json", "stigmerig.traps.json", "Trap_Invariants.json")
MAX_PATTERN_LENGTH: int = 200
MAX_GLOB_LENGTH: int = 512
MAX_VIOLATIONS_PER_FILE: int = 500
MAX_FILE_SIZE: int = 2 * 1024 * 1024

_NON_PRESCRIPTIVE_PLACEHOLDERS: frozenset[str] = frozenset({"n/a", "na", "none", "tbd"})
_BARE_ATOM_PATTERN: re.Pattern[str] = re.compile(r"^ATOM-[A-Za-z0-9_-]+$")
_TRAP_NUM_PATTERN: re.Pattern[str] = re.compile(r"^TRAP-(\d+)$")
_RUST_CHAR_LITERAL_RE: re.Pattern[str] = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\r\n])'"
)

_LINK_REPARSE_TAGS: frozenset[int] = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})

from stigmerig.traps_packs import OPT_IN_TRAP_PACKS, STARTER_TRAP_PACKS, _NON_TEST_CODE_GLOBS

_BUNDLED_TRAP_PATTERNS: frozenset[str] = frozenset(
    str(trap.get("trigger_pattern") or "")
    for pack_group in (STARTER_TRAP_PACKS, OPT_IN_TRAP_PACKS)
    for traps_seq in pack_group.values()
    for trap in traps_seq
    if trap.get("trigger_pattern")
)


def _is_link_or_junction(path: Path) -> bool:
    """Return True if path is a symbolic link or Windows junction/reparse mount."""
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)


def _atomic_write_text(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via sibling temporary file and os.replace."""
    if _is_link_or_junction(path):
        raise OSError(f"Refusing to write trap registry through symbolic link or junction: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        for attempt in range(6):
            try:
                os.replace(tmp_name, path)
                break
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def resolve_traps_registry_path(registry_path: Optional[Path | str] = None) -> Path:
    """Resolve explicit trap registry path or default .stigmerig/traps.json path."""
    if registry_path is not None:
        return Path(registry_path)
    env_root = os.environ.get("STIGMERIG_ROOT")
    if env_root:
        return Path(env_root).resolve() / "traps.json"
    return (Path.cwd() / ".stigmerig").resolve() / "traps.json"


def discover_repo_trap_registries(repo_root: Optional[Path], rig_dir: Path) -> List[Path]:
    """Discover tracked team policy registries plus local rig traps.json in merge order."""
    candidates: List[Path] = []
    trust_repo_traps = os.environ.get("STIGMERIG_TRUST_REPO_TRAPS", "1").strip() != "0"
    repo_resolved = repo_root.resolve() if repo_root is not None else None
    if repo_root is not None:
        repo_cands = (repo_root / "stigmerig.traps.json", repo_root / ".github" / "traps.json")
        if trust_repo_traps:
            for repo_cand in repo_cands:
                try:
                    if repo_resolved is not None and repo_cand.resolve().is_relative_to(repo_resolved):
                        candidates.append(repo_cand)
                except OSError:
                    continue
        else:
            skipped = [str(c) for c in repo_cands if c.is_file()]
            if skipped:
                print(
                    "[WARN] Skipped repository trap registry because STIGMERIG_TRUST_REPO_TRAPS=0 "
                    f"({', '.join(skipped)}). Set STIGMERIG_TRUST_REPO_TRAPS=1 or configure "
                    "traps.registry_path to opt in.",
                    file=sys.stderr,
                )
    candidates.append(rig_dir / "traps.json")

    found: List[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            resolved = candidate
        if resolved in seen:
            continue
        if candidate.is_file():
            seen.add(resolved)
            found.append(resolved)
    return found


def _is_lock_pid_alive(pid: int) -> bool:
    """Return True if pid is currently running on the host OS."""
    if type(pid) is not int or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5
        try:
            exit_code = ctypes.c_uint(0)
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return (not ok) or (exit_code.value == 259)
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _can_steal_stale_lock(lock_path: Path, stale_after: float) -> bool:
    """Return True only when lock_path is older than stale_after and lacks a live owner PID."""
    if stale_after < 0.0:
        return False
    try:
        lock_age = time.time() - lock_path.stat().st_mtime
        if lock_age <= stale_after:
            return False
        raw = lock_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return True
    if isinstance(data, dict) and _is_lock_pid_alive(data.get("pid")):
        return False
    return True


@contextmanager
def trap_file_lock(
    registry_path: Path,
    timeout: float = 5.0,
    stale_after: float = 30.0,
) -> Iterator[Path]:
    """Acquire an exclusive stale-recoverable cross-process lockfile (<registry_path>.lock)."""
    reg_path = Path(registry_path)
    lock_path = reg_path.with_name(f"{reg_path.name}.lock")
    reg_path.parent.mkdir(parents=True, exist_ok=True)

    deadline = time.monotonic() + max(0.0, float(timeout))
    acquired = False

    while not acquired:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                payload = json.dumps({"pid": os.getpid(), "acquired_at": time.time()}) + "\n"
                os.write(fd, payload.encode("utf-8"))
            except BaseException:
                try:
                    os.close(fd)
                finally:
                    lock_path.unlink(missing_ok=True)
                raise
            os.close(fd)
            acquired = True
        except (FileExistsError, PermissionError) as exc:
            if _can_steal_stale_lock(lock_path, stale_after):
                try:
                    lock_path.unlink()
                    continue
                except OSError:
                    pass

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError(
                    f"Timed out acquiring trap registry lock {lock_path} after {timeout:.2f}s"
                ) from exc
            time.sleep(min(0.02, max(0.002, remaining)))

    try:
        yield lock_path
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _scan_glob_bracket(pat: str, i: int) -> Tuple[str, int]:
    """Translate one glob character-class expression `[...]` starting at index `i`."""
    n = len(pat)
    j = i + 1
    if j < n and pat[j] in ("!", "^"):
        j += 1
    if j < n and pat[j] == "]":
        j += 1
    while j < n and pat[j] != "]":
        j += 1
    if j >= n:
        return re.escape("["), i + 1
    inner = pat[i + 1 : j]
    if inner.startswith("!"):
        inner = "^" + inner[1:]
    return f"[{inner.replace(chr(92), chr(92) * 2)}]", j + 1


def _normalize_glob_pattern(glob_pat: str) -> str:
    """Normalize slashes, strip ./ prefixes, and collapse redundant ** runs."""
    pat = glob_pat.strip().replace("\\", "/")
    while pat.startswith("./"):
        pat = pat[2:]
    while "***" in pat:
        pat = pat.replace("***", "**")
    pat = re.sub(r"(?:\*\*/){2,}", "**/", pat)
    while "**/**" in pat:
        pat = pat.replace("**/**", "**")
    return pat


def _consume_glob_token(pat: str, i: int, n: int) -> Tuple[str, int]:
    """Translate one glob token starting at index i into regex fragment and next index."""
    if pat.startswith("**/", i):
        while pat.startswith("**/", i):
            i += 3
        return r"(?:[^/]+/)*", i
    if pat.startswith("/**", i) and i + 3 == n:
        return r"(?:/.*)?", i + 3
    if pat.startswith("/**", i) and i + 3 < n and pat[i + 3] == "/":
        i += 4
        while pat.startswith("**/", i):
            i += 3
        return r"/(?:[^/]+/)*", i
    if pat.startswith("**", i):
        return r".*", i + 2
    ch = pat[i]
    if ch == "*":
        return r"[^/]*", i + 1
    if ch == "?":
        return r"[^/]", i + 1
    if ch == "[":
        return _scan_glob_bracket(pat, i)
    return re.escape(ch), i + 1


@lru_cache(maxsize=512)
def compile_glob_regex(glob_pat: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern into a non-ambiguous segment-aware regular expression."""
    pat = _normalize_glob_pattern(glob_pat)
    if len(pat) > MAX_GLOB_LENGTH:
        return re.compile(r"(?!)")
    if pat == "**":
        return re.compile(r"\A.*\Z")

    parts: List[str] = [r"\A"]
    i, n = 0, len(pat)
    while i < n:
        token, i = _consume_glob_token(pat, i, n)
        parts.append(token)
    parts.append(r"\Z")
    try:
        return re.compile("".join(parts))
    except re.error:
        return re.compile(r"(?!)")


def _normalize_rel_prefixes(prefixes: Sequence[str]) -> Tuple[str, ...]:
    normalized: List[str] = []
    for raw in prefixes:
        clean = raw.strip().replace("\\", "/")
        while clean.startswith("./"):
            clean = clean[2:]
        clean = clean.strip("/")
        if clean:
            normalized.append(clean)
    return tuple(normalized)


def _matches_rel_prefix(rel_posix_str: str, norm_prefixes: Tuple[str, ...], *, is_dir: bool) -> bool:
    if not norm_prefixes or not rel_posix_str or rel_posix_str == ".":
        return False
    check_str = rel_posix_str if is_dir else (rel_posix_str.rsplit("/", 1)[0] if "/" in rel_posix_str else "")
    if not check_str:
        return False
    for prefix in norm_prefixes:
        if check_str == prefix or check_str.startswith(prefix + "/"):
            return True
    return False


def _has_sentinel_in_dir(dir_path: Path, sentinel_files: Sequence[str]) -> bool:
    if not sentinel_files:
        return False
    for sentinel in sentinel_files:
        try:
            if (dir_path / sentinel).exists():
                return True
        except OSError:
            continue
    return False


def _glob_matches(
    rel_posix: PurePosixPath,
    name: str,
    glob_pat: str,
    *,
    is_unanchored_abs: bool = False,
) -> bool:
    norm_pat = glob_pat.strip().replace("\\", "/")
    while norm_pat.startswith("./"):
        norm_pat = norm_pat[2:]

    if norm_pat == "AGENTS.md":
        return name == "AGENTS.md"
    if norm_pat == "CONTEXT.md":
        return name == "CONTEXT.md" and len(rel_posix.parts) == 1 and not is_unanchored_abs
    if norm_pat == "*/CONTEXT.md":
        return name == "CONTEXT.md" and len(rel_posix.parts) == 2 and not is_unanchored_abs

    rel_str = rel_posix.as_posix()
    if compile_glob_regex(norm_pat).match(rel_str) is not None:
        return True

    if is_unanchored_abs and not norm_pat.startswith("/"):
        stripped = rel_str.lstrip("/")
        if norm_pat.startswith("**/"):
            if compile_glob_regex(norm_pat).match(stripped) is not None:
                return True
        else:
            if compile_glob_regex("**/" + norm_pat).match(stripped) is not None:
                return True

    return False


def _walk_has_sentinel(start_dir: Path, sentinel_files: Sequence[str], stop_dir: Optional[Path]) -> bool:
    if not sentinel_files:
        return False
    cur = start_dir
    while True:
        if _has_sentinel_in_dir(cur, sentinel_files):
            return True
        if (stop_dir is not None and cur == stop_dir) or cur.parent == cur:
            return False
        cur = cur.parent


def _resolve_abs_target_context(
    f_path: Path,
    effective_root: Optional[Path],
    sentinel_files: Sequence[str],
) -> Tuple[Optional[PurePosixPath], Tuple[str, ...], bool, bool]:
    try:
        resolved_file = f_path.resolve()
    except OSError:
        resolved_file = f_path
    anchor_root = effective_root
    if anchor_root is None:
        try:
            cwd_res = Path.cwd().resolve()
            resolved_file.relative_to(cwd_res)
            anchor_root = cwd_res
        except (OSError, ValueError):
            anchor_root = None
    if anchor_root is not None:
        try:
            rel_posix = PurePosixPath(resolved_file.relative_to(anchor_root).as_posix())
            blocked = _walk_has_sentinel(resolved_file.parent, sentinel_files, anchor_root)
            return rel_posix, rel_posix.parts[:-1], False, blocked
        except ValueError:
            pass
    rel_posix = PurePosixPath(f_path.as_posix())
    stop_dir: Optional[Path] = None
    try:
        temp_root = Path(tempfile.gettempdir()).resolve()
        check_parts = PurePosixPath(resolved_file.relative_to(temp_root).as_posix()).parts[:-1]
        stop_dir = temp_root
    except (OSError, ValueError):
        check_parts = rel_posix.parts[:-1]
    blocked = _walk_has_sentinel(resolved_file.parent, sentinel_files, stop_dir)
    return rel_posix, check_parts, True, blocked


def _resolve_rel_target_context(
    f_path: Path,
    effective_root: Optional[Path],
    sentinel_files: Sequence[str],
) -> Tuple[PurePosixPath, Tuple[str, ...], bool]:
    raw_posix = f_path.as_posix()
    while raw_posix.startswith("./"):
        raw_posix = raw_posix[2:]
    rel_posix = PurePosixPath(raw_posix)
    check_parts = rel_posix.parts[:-1]
    if sentinel_files:
        accum = effective_root if effective_root is not None else Path.cwd()
        if _has_sentinel_in_dir(accum, sentinel_files):
            return rel_posix, check_parts, True
        for part in check_parts:
            accum = accum / part
            if _has_sentinel_in_dir(accum, sentinel_files):
                return rel_posix, check_parts, True
    return rel_posix, check_parts, False


def _match_target_globs(
    rel_posix: PurePosixPath,
    name: str,
    target_globs: Sequence[str],
    is_unanchored_abs: bool,
) -> bool:
    if not target_globs:
        return True
    neg_globs = [g[1:] for g in target_globs if g.startswith("!")]
    pos_globs = [g for g in target_globs if not g.startswith("!")]
    if any(_glob_matches(rel_posix, name, ng, is_unanchored_abs=is_unanchored_abs) for ng in neg_globs):
        return False
    return (not pos_globs) or any(_glob_matches(rel_posix, name, pg, is_unanchored_abs=is_unanchored_abs) for pg in pos_globs)


def _bind_legacy_kwargs(
    fn_name: str,
    defaults: Mapping[str, Any],
    args: Tuple[Any, ...],
    kwargs: Dict[str, Any],
) -> Dict[str, Any]:
    names = tuple(defaults.keys())
    if len(args) > len(names):
        raise TypeError(f"{fn_name}() takes at most {len(names)} optional positional arguments ({len(args)} given)")
    out = dict(defaults)
    for k, v in zip(names, args):
        out[k] = v
    for k, v in kwargs.items():
        if k not in out:
            raise TypeError(f"{fn_name}() got an unexpected keyword argument '{k}'")
        if names.index(k) < len(args):
            raise TypeError(f"{fn_name}() got multiple values for argument '{k}'")
        out[k] = v
    return out


@dataclass(frozen=True)
class TrapScanOptions:
    """Frozen options dataclass for trap scan invocations."""

    root: str | Path = "."
    paths: Optional[Sequence[str | Path]] = None
    registry_path: Optional[Path] = None
    include_candidates: bool = False
    baseline_path: Optional[Path] = None
    max_files: Optional[int] = None
    changed_only: bool = False
    staged_only: bool = False
    json_mode: bool = False


def is_target_applicable(file_path: Path, target_globs: Sequence[str], *args: Any, **kwargs: Any) -> bool:
    """Check whether file_path is eligible for scanning and matches target_globs."""
    b = _bind_legacy_kwargs(
        "is_target_applicable",
        {
            "repo_root": None,
            "extra_pruned_dirs": (),
            "extra_pruned_rel_prefixes": (),
            "sentinel_files": (),
            "excluded_filenames": DEFAULT_EXCLUDED_FILENAMES,
        },
        args,
        kwargs,
    )
    repo_root = b["repo_root"]
    extra_pruned_dirs = b["extra_pruned_dirs"]
    extra_pruned_rel_prefixes = b["extra_pruned_rel_prefixes"]
    sentinel_files = b["sentinel_files"]
    excluded_filenames = b["excluded_filenames"]
    f_path = Path(file_path)
    if f_path.name in set(excluded_filenames):
        return False
    pruned_lower = {d.lower() for d in DEFAULT_PRUNED_DIRS}
    pruned_lower.update(d.lower() for d in extra_pruned_dirs)
    norm_prefixes = _normalize_rel_prefixes(extra_pruned_rel_prefixes)
    effective_root: Optional[Path] = None
    if repo_root is not None:
        try:
            effective_root = Path(repo_root).resolve()
        except OSError:
            effective_root = Path(repo_root)
    if f_path.is_absolute():
        rel_posix, check_parts, is_unanchored_abs, blocked = _resolve_abs_target_context(f_path, effective_root, sentinel_files)
    else:
        rel_posix, check_parts, blocked = _resolve_rel_target_context(f_path, effective_root, sentinel_files)
        is_unanchored_abs = False
    if blocked or rel_posix is None or any(part.lower() in pruned_lower for part in check_parts):
        return False
    if norm_prefixes and not is_unanchored_abs and _matches_rel_prefix(rel_posix.as_posix(), norm_prefixes, is_dir=False):
        return False
    return _match_target_globs(rel_posix, f_path.name, target_globs, is_unanchored_abs)


def _is_walk_dir_pruned(
    dir_path: Path,
    pruned_lower: set[str],
    norm_prefixes: Tuple[str, ...],
    sentinel_files: Sequence[str],
    prefix_roots: Sequence[Path],
) -> bool:
    if dir_path.name.lower() in pruned_lower:
        return True
    if _has_sentinel_in_dir(dir_path, sentinel_files):
        return True
    if norm_prefixes:
        try:
            resolved_dir = dir_path.resolve()
        except OSError:
            resolved_dir = dir_path
        for root in prefix_roots:
            try:
                rel = resolved_dir.relative_to(root).as_posix()
            except ValueError:
                continue
            if _matches_rel_prefix(rel, norm_prefixes, is_dir=True):
                return True
    return False


def _normalize_scan_filters(
    extensions: Optional[Iterable[str]],
    extra_pruned_dirs: Sequence[str],
    extra_pruned_rel_prefixes: Sequence[str],
    excluded_filenames: Sequence[str],
    repo_root: Optional[Path],
) -> Tuple[set[str], Optional[frozenset[str]], set[str], Tuple[str, ...], List[Path]]:
    excluded_set = set(excluded_filenames)
    norm_exts: Optional[frozenset[str]] = None
    if extensions is not None:
        norm_exts = frozenset(
            ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in extensions
        )
    pruned_lower = {d.lower() for d in DEFAULT_PRUNED_DIRS}
    pruned_lower.update(d.lower() for d in extra_pruned_dirs)
    norm_prefixes = _normalize_rel_prefixes(extra_pruned_rel_prefixes)
    prefix_roots: List[Path] = []
    if repo_root is not None:
        try:
            prefix_roots.append(Path(repo_root).resolve())
        except OSError:
            prefix_roots.append(Path(repo_root))
    return excluded_set, norm_exts, pruned_lower, norm_prefixes, prefix_roots


def _is_scannable_file_ok(
    f_path: Path,
    excluded_set: set[str],
    norm_exts: Optional[frozenset[str]],
    max_file_size: int,
) -> bool:
    if f_path.name in excluded_set:
        return False
    if norm_exts is not None and f_path.suffix.lower() not in norm_exts:
        return False
    try:
        return f_path.stat().st_size <= max_file_size
    except OSError:
        return False


def _has_ancestor_sentinel_between(target: Path, repo_root: Optional[Path], sentinel_files: Sequence[str]) -> bool:
    if repo_root is None or not sentinel_files:
        return False
    try:
        resolved_root = Path(repo_root).resolve()
        cur = target.resolve().parent
        while True:
            if _has_sentinel_in_dir(cur, sentinel_files):
                return True
            if cur == resolved_root or cur.parent == cur:
                return False
            cur = cur.parent
    except OSError:
        return False


def _walk_scannable_dir(
    target: Path,
    filters: Tuple[set[str], Optional[frozenset[str]], set[str], Tuple[str, ...], List[Path]],
    sentinel_files: Sequence[str],
    max_file_size: int,
) -> List[Path]:
    excluded_set, norm_exts, pruned_lower, norm_prefixes, prefix_roots = filters
    scannable: List[Path] = []
    for root_str, dirs, files in os.walk(target, topdown=True, followlinks=False):
        cur_dir = Path(root_str)
        dirs[:] = [
            d
            for d in sorted(dirs)
            if not _is_link_or_junction(cur_dir / d)
            and not _is_walk_dir_pruned(cur_dir / d, pruned_lower, norm_prefixes, sentinel_files, prefix_roots)
        ]
        for fname in sorted(files):
            f_path = cur_dir / fname
            if not _is_link_or_junction(f_path) and _is_scannable_file_ok(f_path, excluded_set, norm_exts, max_file_size):
                scannable.append(f_path)
    return scannable


def collect_scannable_files(target_path: Path, *args: Any, **kwargs: Any) -> List[Path]:
    """Discover polyglot source files under target_path with pruning and link safety."""
    b = _bind_legacy_kwargs(
        "collect_scannable_files",
        {
            "extensions": POLYGLOT_EXTENSIONS,
            "extra_pruned_dirs": (),
            "extra_pruned_rel_prefixes": (),
            "sentinel_files": (),
            "repo_root": None,
            "excluded_filenames": DEFAULT_EXCLUDED_FILENAMES,
            "max_file_size": MAX_FILE_SIZE,
        },
        args,
        kwargs,
    )
    extensions, extra_pruned_dirs = b["extensions"], b["extra_pruned_dirs"]
    extra_pruned_rel_prefixes, sentinel_files = b["extra_pruned_rel_prefixes"], b["sentinel_files"]
    repo_root, excluded_filenames, max_file_size = b["repo_root"], b["excluded_filenames"], b["max_file_size"]
    target = Path(target_path)
    if not target.exists() or _is_link_or_junction(target):
        return []
    filters = _normalize_scan_filters(extensions, extra_pruned_dirs, extra_pruned_rel_prefixes, excluded_filenames, repo_root)
    excluded_set, norm_exts, pruned_lower, norm_prefixes, prefix_roots = filters
    if target.is_file():
        if not _is_scannable_file_ok(target, excluded_set, norm_exts, max_file_size):
            return []
        ok = is_target_applicable(
            target, (), repo_root=repo_root, extra_pruned_dirs=extra_pruned_dirs,
            extra_pruned_rel_prefixes=extra_pruned_rel_prefixes, sentinel_files=sentinel_files,
            excluded_filenames=excluded_filenames,
        )
        return [target] if ok else []
    try:
        resolved_target = target.resolve()
        if resolved_target not in prefix_roots:
            prefix_roots.append(resolved_target)
    except OSError:
        pass
    if _is_walk_dir_pruned(target, pruned_lower, norm_prefixes, sentinel_files, prefix_roots):
        return []
    if _has_ancestor_sentinel_between(target, repo_root, sentinel_files):
        return []
    return _walk_scannable_dir(target, filters, sentinel_files, max_file_size)


def is_prescriptive_remediation(text: str) -> bool:
    """Return True when remediation offers actionable guidance (>= 20 chars, non-stub)."""
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    if len(stripped) < 20:
        return False
    if stripped.lower() in _NON_PRESCRIPTIVE_PLACEHOLDERS:
        return False
    if _BARE_ATOM_PATTERN.fullmatch(stripped) is not None:
        return False
    return True


def _is_quoted_literal_seq(items: Any, parser_mod: Any) -> bool:
    """Return True when items form a symmetric literal-delimited lexer token such as `"..."`."""
    return (
        len(items) >= 3
        and items[0][0] == parser_mod.LITERAL
        and items[-1][0] == parser_mod.LITERAL
        and items[0][1] == items[-1][1]
    )


def _expand_in_leading_chars(in_items: Any, parser_mod: Any) -> Optional[frozenset[int]]:
    """Return leading code points for a non-negated IN node, or None if wildcard/negated."""
    if not in_items or in_items[0][0] == parser_mod.NEGATE:
        return None
    chars: set[int] = set()
    for sub_op, sub_av in in_items:
        if sub_op == parser_mod.LITERAL:
            chars.add(sub_av)
        elif sub_op == parser_mod.RANGE:
            lo, hi = sub_av
            if hi - lo > 256:
                return None
            chars.update(range(lo, hi + 1))
        else:
            return None
    return frozenset(chars)


def _branch_has_overlapping_alts(branches: Sequence[Any], parser_mod: Any) -> bool:
    """Return True if a repeated BRANCH has wildcard or first-character overlapping alternatives."""
    seen_chars: set[int] = set()
    for branch in branches:
        if not branch:
            return True
        op0, av0 = branch[0]
        if op0 == parser_mod.LITERAL:
            leading: Optional[frozenset[int]] = frozenset((av0,))
        elif op0 == parser_mod.IN:
            leading = _expand_in_leading_chars(av0, parser_mod)
        else:
            return True
        if leading is None or (seen_chars & leading):
            return True
        seen_chars.update(leading)
    return False


def _branch_node_has_hazard(
    branches: Sequence[Any],
    effective_inside: bool,
    depth: int,
    parser_mod: Any,
    check_branch_overlap: bool,
) -> bool:
    """Check repeated BRANCH overlap and recurse into alternative AST branches."""
    if check_branch_overlap and effective_inside and _branch_has_overlapping_alts(branches, parser_mod):
        return True
    return any(
        _ast_has_nested_repeat(
            b,
            effective_inside,
            depth + 1,
            parser_mod,
            check_branch_overlap=check_branch_overlap,
        )
        for b in branches
    )


def _ast_has_nested_repeat(
    items: Any,
    inside_repeat: bool,
    depth: int,
    parser_mod: Any,
    *,
    check_branch_overlap: bool = True,
) -> bool:
    """Walk parsed regex AST nodes and detect nested unbounded quantifiers or excess depth."""
    if depth > 16:
        return True
    effective_inside = inside_repeat and not _is_quoted_literal_seq(items, parser_mod)
    for op, av in items:
        if op in (parser_mod.MAX_REPEAT, parser_mod.MIN_REPEAT):
            is_multi = av[1] == parser_mod.MAXREPEAT or av[1] > 1
            if (effective_inside and is_multi) or _ast_has_nested_repeat(
                av[2],
                effective_inside or is_multi,
                depth + 1,
                parser_mod,
                check_branch_overlap=check_branch_overlap,
            ):
                return True
        elif op == parser_mod.SUBPATTERN and _ast_has_nested_repeat(
            av[3],
            effective_inside,
            depth + 1,
            parser_mod,
            check_branch_overlap=check_branch_overlap,
        ):
            return True
        elif op == parser_mod.BRANCH and _branch_node_has_hazard(
            av[1], effective_inside, depth, parser_mod, check_branch_overlap
        ):
            return True
    return False


def _has_nested_quantifier_redos(pattern: str, *, check_branch_overlap: Optional[bool] = None) -> bool:
    """Return True if regex pattern exceeds length bounds or contains nested quantifier hazards."""
    if len(pattern) > MAX_PATTERN_LENGTH:
        return True
    try:
        import re._parser as _re_parser  # type: ignore[import-not-found]
    except ImportError:  # pragma: no cover
        import sre_parse as _re_parser  # type: ignore[no-redef]
    try:
        parsed = _re_parser.parse(pattern)
    except Exception:
        return False
    check_overlap = (pattern not in _BUNDLED_TRAP_PATTERNS) if check_branch_overlap is None else check_branch_overlap
    return _ast_has_nested_repeat(parsed, False, 0, _re_parser, check_branch_overlap=check_overlap)


def _safe_compile_trap_regex(pattern: str, match_mode: str) -> Optional[re.Pattern[str]]:
    """Compile a trap regex only when ReDoS complexity bounds hold."""
    if not pattern or _has_nested_quantifier_redos(pattern):
        return None
    flags = re.MULTILINE if match_mode == "multiline" else 0
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def validate_trap_payload(
    pattern: str,
    pos_fixture: str,
    neg_fixture: str,
    match_mode: str = "line",
) -> Tuple[bool, str]:
    """Validate trigger regex length, complexity, compilation, and positive/negative fixtures."""
    if match_mode not in ("line", "multiline"):
        return False, f"Invalid match_mode: '{match_mode}'. Must be 'line' or 'multiline'."

    if not pattern:
        return False, "Trigger pattern must not be empty."

    if len(pattern) > MAX_PATTERN_LENGTH:
        return (
            False,
            f"Trigger pattern length ({len(pattern)}) exceeds maximum of {MAX_PATTERN_LENGTH} characters.",
        )

    if _has_nested_quantifier_redos(pattern):
        return False, "Trigger pattern rejected: nested quantifier ReDoS complexity hazard."

    try:
        flags = re.MULTILINE if match_mode == "multiline" else 0
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        return False, f"Trigger pattern failed to compile: {exc}"

    if not compiled.search(pos_fixture):
        return False, f"Positive fixture failed to match trigger pattern '{pattern}'."

    if compiled.search(neg_fixture):
        return False, f"Negative fixture falsely matched trigger pattern '{pattern}'."

    return True, "Valid"


def _extract_trap_id(trap: Mapping[str, Any]) -> str:
    return str(trap.get("trap_id") or trap.get("id") or "")


def _extract_forbidden(trap: Mapping[str, Any]) -> str:
    return str(trap.get("forbidden_claim_or_action") or trap.get("reason") or "")


def _extract_remediation(trap: Mapping[str, Any]) -> str:
    rem = str(trap.get("remediation") or "").strip()
    rem_atom = str(trap.get("remediation_atom") or "").strip()
    if is_prescriptive_remediation(rem):
        return rem
    if is_prescriptive_remediation(rem_atom):
        return rem_atom
    return rem or rem_atom


def normalize_trap_record(trap: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a shallow copy exposing both Tier A and Tier B field aliases."""
    normalized: Dict[str, Any] = dict(trap)
    t_id = _extract_trap_id(normalized)
    if t_id:
        normalized.setdefault("trap_id", t_id)
        normalized.setdefault("id", t_id)

    forbidden = _extract_forbidden(normalized)
    if forbidden or "forbidden_claim_or_action" in normalized or "reason" in normalized:
        normalized.setdefault("forbidden_claim_or_action", forbidden)
        normalized.setdefault("reason", forbidden)

    rem = _extract_remediation(normalized)
    if rem or "remediation" in normalized or "remediation_atom" in normalized:
        normalized.setdefault("remediation", rem)
        normalized.setdefault("remediation_atom", rem)

    return normalized


def _verify_single_trap_entry(trap: Mapping[str, Any], require_prescriptive_on_promoted: bool) -> List[str]:
    errs: List[str] = []
    t_id = _extract_trap_id(trap) or "UNKNOWN"
    pattern = str(trap.get("trigger_pattern") or "")
    fixtures = trap.get("fixtures") if isinstance(trap.get("fixtures"), dict) else {}
    pos, neg = str(fixtures.get("positive") or ""), str(fixtures.get("negative") or "")
    if not pattern:
        errs.append(f"[{t_id}] Missing trigger_pattern.")
    elif not pos:
        errs.append(f"[{t_id}] Missing positive fixture.")
    elif not neg:
        errs.append(f"[{t_id}] Missing negative fixture.")
    else:
        valid, msg = validate_trap_payload(pattern, pos, neg, match_mode=str(trap.get("match_mode") or "line"))
        if not valid:
            errs.append(f"[{t_id}] Fixture validation failed: {msg}")
    if require_prescriptive_on_promoted and trap.get("status") == "promoted":
        rem = _extract_remediation(trap)
        if not is_prescriptive_remediation(rem):
            errs.append(f"[{t_id}] Promoted trap remediation is not prescriptive (>= 20 chars, non-stub): {rem!r}")
    return errs


def verify_trap_fixtures(
    registry_path: Path,
    include_candidates: bool = True,
    require_prescriptive_on_promoted: bool = True,
) -> Tuple[bool, List[str], int]:
    """Verify regex patterns, fixtures, and promoted remediation rules across a registry."""
    reg_path = Path(registry_path)
    if not reg_path.exists():
        return False, [f"Registry not found: {reg_path}"], 0
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        data = read_regular_nonlink_json(reg_path)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        return False, [f"Failed to read/parse {reg_path}: {exc}"], 0
    if not isinstance(data, dict) or not isinstance(data.get("traps"), list):
        return False, [f"Invalid trap registry structure in {reg_path}: missing 'traps' list."], 0
    raw_traps = [t for t in data["traps"] if isinstance(t, dict)]
    traps = raw_traps if include_candidates else [t for t in raw_traps if t.get("status") == "promoted"]
    errors: List[str] = []
    for trap in traps:
        errors.extend(_verify_single_trap_entry(trap, require_prescriptive_on_promoted))
    return len(errors) == 0, errors, len(traps)


def load_promoted_traps(
    registry_path: Path,
    include_candidates: bool = False,
) -> List[Dict[str, Any]]:
    """Load and normalize traps from registry_path filtered by status."""
    reg_path = Path(registry_path)
    if not reg_path.exists():
        return []
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        data = read_regular_nonlink_json(reg_path)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        print(f"[ERROR] Failed to load registry {reg_path}: {exc}", file=sys.stderr)
        return []

    if not isinstance(data, dict) or not isinstance(data.get("traps"), list):
        return []

    raw_traps = [t for t in data["traps"] if isinstance(t, dict)]
    selected = [
        t for t in (raw_traps if include_candidates else [t for t in raw_traps if t.get("status") == "promoted"])
        if not _has_nested_quantifier_redos(str(t.get("trigger_pattern") or ""))
    ]

    return [normalize_trap_record(t) for t in selected]


def _is_rust_ident_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _scan_rust_quoted_string(content: str, idx: int, n: int) -> int:
    while idx < n:
        ch = content[idx]
        if ch == "\\":
            idx += 2
        elif ch == '"':
            return idx + 1
        else:
            idx += 1
    return n


def _scan_rust_raw_string(content: str, idx: int, hashes: int, n: int) -> int:
    closing = '"' + ("#" * hashes)
    pos = content.find(closing, idx)
    if pos == -1:
        return n
    return pos + len(closing)


def _skip_rust_comment(content: str, idx: int, n: int) -> int:
    if idx + 1 >= n:
        return idx
    nxt = content[idx + 1]
    if nxt == "/":
        nl = content.find("\n", idx + 2)
        return n if nl == -1 else nl + 1
    if nxt != "*":
        return idx
    depth = 1
    j = idx + 2
    while j < n and depth > 0:
        pair = content[j : min(j + 2, n)]
        if pair == "/*":
            depth += 1
            j += 2
        elif pair == "*/":
            depth -= 1
            j += 2
        else:
            j += 1
    return j


def _skip_rust_raw_string_prefix(content: str, idx: int, n: int) -> Optional[int]:
    ch = content[idx]
    if ch == "r":
        prefix_len = 1
    elif ch in ("b", "c") and idx + 1 < n and content[idx + 1] == "r":
        prefix_len = 2
    else:
        return None
    j = idx + prefix_len
    hashes = 0
    while j < n and content[j] == "#":
        hashes += 1
        j += 1
    if j < n and content[j] == '"':
        return _scan_rust_raw_string(content, j + 1, hashes, n)
    return None


def _skip_rust_prefixed_literal(content: str, idx: int, n: int) -> int:
    raw_end = _skip_rust_raw_string_prefix(content, idx, n)
    if raw_end is not None:
        return raw_end
    ch = content[idx]
    if idx + 1 >= n or ch not in ("b", "c"):
        return idx
    nxt = content[idx + 1]
    if nxt == '"':
        return _scan_rust_quoted_string(content, idx + 2, n)
    if ch == "b" and nxt == "'":
        m = _RUST_CHAR_LITERAL_RE.match(content, idx + 1)
        return m.end() if m is not None else idx
    return idx


def _skip_rust_non_code_token(content: str, idx: int, n: int) -> int:
    """Advance past a Rust comment, string, raw/byte/C string, or char/byte literal."""
    ch = content[idx]
    if ch == "/":
        return _skip_rust_comment(content, idx, n)
    if ch == '"':
        return _scan_rust_quoted_string(content, idx + 1, n)
    if ch in ("r", "b", "c") and (idx == 0 or not _is_rust_ident_char(content[idx - 1])):
        return _skip_rust_prefixed_literal(content, idx, n)
    if ch == "'":
        m = _RUST_CHAR_LITERAL_RE.match(content, idx)
        if m is not None:
            return m.end()
    return idx


def _skip_rust_trivia(content: str, idx: int, n: int) -> int:
    while idx < n:
        if content[idx].isspace():
            idx += 1
            continue
        if content[idx] == "/" and idx + 1 < n and content[idx + 1] in ("/", "*"):
            nxt = _skip_rust_non_code_token(content, idx, n)
            if nxt > idx:
                idx = nxt
                continue
        break
    return idx


def _tokenize_rust_cfg_predicate(pred: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(pred)
    while i < n:
        if pred[i].isspace():
            i += 1
            continue
        if pred[i] == "/" and i + 1 < n and pred[i + 1] in ("/", "*"):
            i = _skip_rust_non_code_token(pred, i, n)
            continue
        nxt = _skip_rust_non_code_token(pred, i, n)
        if nxt > i:
            tokens.append(("LIT", pred[i:nxt]))
            i = nxt
            continue
        ch = pred[i]
        if ch == "_" or ch.isalpha():
            j = i + 1
            while j < n and _is_rust_ident_char(pred[j]):
                j += 1
            tokens.append(("IDENT", pred[i:j]))
            i = j
            continue
        if ch in ("(", ")", ",", "="):
            tokens.append((ch, ch))
        else:
            tokens.append(("OTHER", ch))
        i += 1
    return tokens


def _skip_cfg_item_tail(tokens: Sequence[Tuple[str, str]], pos: int) -> int:
    depth = 0
    n = len(tokens)
    while pos < n:
        kind = tokens[pos][0]
        if kind == "(":
            depth += 1
        elif kind == ")":
            if depth == 0:
                return pos
            depth -= 1
        elif kind == "," and depth == 0:
            return pos
        pos += 1
    return pos


def _parse_cfg_paren_args(tokens: Sequence[Tuple[str, str]], pos: int, name: str) -> Tuple[bool, int]:
    n = len(tokens)
    pos += 1
    arg_results: List[bool] = []
    while pos < n and tokens[pos][0] != ")":
        arg_ok, pos = _parse_cfg_predicate_item(tokens, pos)
        arg_results.append(arg_ok)
        if pos < n and tokens[pos][0] == ",":
            pos += 1
        elif pos < n and tokens[pos][0] != ")":
            pos = _skip_cfg_item_tail(tokens, pos)
            if pos < n and tokens[pos][0] == ",":
                pos += 1
    if pos < n and tokens[pos][0] == ")":
        pos += 1
    if pos < n and tokens[pos][0] not in (",", ")"):
        return False, _skip_cfg_item_tail(tokens, pos)
    return (any(arg_results) if name == "all" else False), pos


def _parse_cfg_predicate_item(tokens: Sequence[Tuple[str, str]], pos: int) -> Tuple[bool, int]:
    n = len(tokens)
    if pos >= n or tokens[pos][0] != "IDENT":
        return False, _skip_cfg_item_tail(tokens, pos)
    name = tokens[pos][1]
    pos += 1
    if pos < n and tokens[pos][0] == "(":
        return _parse_cfg_paren_args(tokens, pos, name)
    if pos < n and tokens[pos][0] in ("=",):
        return False, _skip_cfg_item_tail(tokens, pos)
    if pos < n and tokens[pos][0] not in (",", ")"):
        return False, _skip_cfg_item_tail(tokens, pos)
    return name == "test", pos


def _cfg_predicate_targets_test(pred: str) -> bool:
    tokens = _tokenize_rust_cfg_predicate(pred)
    if not tokens:
        return False
    matched, pos = _parse_cfg_predicate_item(tokens, 0)
    return matched and pos == len(tokens)


def _scan_cfg_paren_end(content: str, pred_start: int, n: int) -> Optional[int]:
    """Scan balanced #[cfg(...)] parentheses, failing fast on invalid attribute delimiters."""
    j = pred_start
    paren_depth = 1
    while j < n and paren_depth > 0:
        nxt = _skip_rust_non_code_token(content, j, n)
        if nxt > j:
            j = nxt
            continue
        ch = content[j]
        if ch in ("#", "{", "}", ";", "[", "]"):
            return None
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth == 0:
                return j
        j += 1
    return None


def _match_cfg_test_attribute(content: str, hash_idx: int, n: int) -> Optional[int]:
    j = _skip_rust_trivia(content, hash_idx + 1, n)
    if j >= n or content[j] != "[":
        return None
    j = _skip_rust_trivia(content, j + 1, n)
    if not content.startswith("cfg", j):
        return None
    ident_end = j + 3
    if ident_end < n and _is_rust_ident_char(content[ident_end]):
        return None
    j = _skip_rust_trivia(content, ident_end, n)
    if j >= n or content[j] != "(":
        return None

    pred_start = j + 1
    pred_end = _scan_cfg_paren_end(content, pred_start, n)
    if pred_end is None:
        return None
    j = _skip_rust_trivia(content, pred_end + 1, n)
    if j >= n or content[j] != "]" or not _cfg_predicate_targets_test(content[pred_start:pred_end]):
        return None
    return j + 1


def _find_rust_item_open_or_semi(content: str, idx: int, n: int) -> Tuple[str, int]:
    paren_depth = 0
    bracket_depth = 0
    while idx < n:
        nxt = _skip_rust_non_code_token(content, idx, n)
        if nxt > idx:
            idx = nxt
            continue
        ch = content[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif paren_depth == 0 and bracket_depth == 0:
            if ch == ";":
                return "semi", idx + 1
            if ch == "{":
                return "open", idx + 1
            if ch == "}":
                return "close", idx
        idx += 1
    return "eof", n


def _scan_balanced_braces(content: str, idx: int, n: int) -> int:
    brace_depth = 1
    while idx < n:
        nxt = _skip_rust_non_code_token(content, idx, n)
        if nxt > idx:
            idx = nxt
            continue
        ch = content[idx]
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth == 0:
                return idx + 1
        idx += 1
    return n


def _find_rust_cfg_test_span_end(content: str, idx: int, n: int) -> Optional[int]:
    kind, pos = _find_rust_item_open_or_semi(content, idx, n)
    if kind in ("semi", "close"):
        return pos
    if kind == "open":
        return _scan_balanced_braces(content, pos, n)
    return None


def _mask_rust_cfg_test_blocks(content: str) -> str:
    """Replace #[cfg(test)] / #[cfg(all(..., test, ...))] spans with ASCII spaces, preserving newlines."""
    if "#" not in content or "cfg" not in content:
        return content

    last_bracket = content.rfind("]")
    if last_bracket == -1:
        return content

    n = len(content)
    chunks: List[str] = []
    last_emit = 0
    i = 0

    while i <= last_bracket:
        nxt = _skip_rust_non_code_token(content, i, n)
        if nxt > i:
            i = nxt
            continue

        if content[i] == "#":
            attr_end = _match_cfg_test_attribute(content, i, n)
            if attr_end is not None:
                span_end = _find_rust_cfg_test_span_end(content, attr_end, n)
                if span_end is not None:
                    if i > last_emit:
                        chunks.append(content[last_emit:i])
                    chunks.append(
                        "".join(ch if ch in ("\n", "\r") else " " for ch in content[i:span_end])
                    )
                    last_emit = span_end
                    i = span_end
                    continue
                i = attr_end
                continue

        i += 1

    if not chunks:
        return content
    if last_emit < n:
        chunks.append(content[last_emit:])
    return "".join(chunks)


def _is_rust_trap_mask_target(f_path: Optional[Path], target_globs: Sequence[str]) -> bool:
    """Return True if trap targets Rust source and excludes test directories."""
    is_rust = (f_path is not None and f_path.suffix.lower() == ".rs") or (
        f_path is None
        and any(str(g).strip().lower().endswith(".rs") for g in target_globs if not str(g).strip().startswith("!"))
    )
    if not is_rust:
        return False
    return any(
        str(g).strip().startswith("!") and ("test" in str(g).lower() or "bench" in str(g).lower())
        for g in target_globs
    )


_C_COMMENT_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs"})
_HASH_COMMENT_EXTS: frozenset[str] = frozenset({".py"})
_C_COMMENT_OR_STRING_RE: re.Pattern[str] = re.compile(
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|`(?:\\.|[^`\\])*`"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?\*/"
)
_PY_COMMENT_OR_STRING_RE: re.Pattern[str] = re.compile(
    r'[rRbBfFuU]{0,2}(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')|#[^\n]*'
)


def _supports_comment_masking(suffix: str) -> bool:
    s = suffix.lower()
    return s in _C_COMMENT_EXTS or s in _HASH_COMMENT_EXTS


def _mask_comment_match(match: re.Match[str], prefixes: Tuple[str, ...]) -> str:
    tok = match.group(0)
    if tok.startswith(prefixes):
        return re.sub(r"[^\n]", " ", tok)
    return tok


def _mask_code_comments(content: str, suffix: str) -> str:
    """Replace comments with spaces (preserving newlines and string literals) for supported languages."""
    s = suffix.lower()
    if s in _C_COMMENT_EXTS:
        if "//" not in content and "/*" not in content:
            return content
        return _C_COMMENT_OR_STRING_RE.sub(lambda m: _mask_comment_match(m, ("//", "/*")), content)
    if s in _HASH_COMMENT_EXTS:
        if "#" not in content:
            return content
        return _PY_COMMENT_OR_STRING_RE.sub(lambda m: _mask_comment_match(m, ("#",)), content)
    return content


def _build_masked_trap_text(
    content: str,
    f_path: Optional[Path],
    rust_cfg: bool,
    strip_comments: bool,
    view_cache: Dict[Tuple[bool, bool], Tuple[str, Optional[List[str]]]],
) -> str:
    """Compute and cache masked scan text for rust cfg(test) and/or comment-stripping."""
    base_entry = view_cache.get((rust_cfg, False))
    base_text = base_entry[0] if base_entry is not None else (_mask_rust_cfg_test_blocks(content) if rust_cfg else content)
    if base_entry is None:
        view_cache[(rust_cfg, False)] = (base_text, None)
    if strip_comments and f_path is not None:
        return _mask_code_comments(base_text, f_path.suffix)
    return base_text


def _select_trap_scan_view(
    content: str,
    lines: List[str],
    f_path: Optional[Path],
    trap: Mapping[str, Any],
    view_cache: Dict[Tuple[bool, bool], Tuple[str, Optional[List[str]]]],
) -> Tuple[str, Sequence[str]]:
    """Return possibly masked (scan_content, scan_lines) for a single trap without mutating line numbers."""
    raw_globs = trap.get("target_globs")
    rust_cfg = _is_rust_trap_mask_target(f_path, raw_globs if isinstance(raw_globs, list) else ())
    strip_comments = bool(trap.get("ignore_comments")) and f_path is not None and _supports_comment_masking(f_path.suffix)
    if not rust_cfg and not strip_comments:
        return content, lines

    key = (rust_cfg, strip_comments)
    cached = view_cache.get(key)
    if cached is None:
        text = _build_masked_trap_text(content, f_path, rust_cfg, strip_comments, view_cache)
        cached = (text, lines if text == content else None)
        view_cache[key] = cached

    scan_text, scan_lines = cached
    if str(trap.get("match_mode") or "line") != "multiline" and scan_lines is None:
        scan_lines = scan_text.splitlines()
        view_cache[key] = (scan_text, scan_lines)
    return scan_text, (scan_lines if scan_lines is not None else lines)


def _collect_single_trap_hits(
    trap: Mapping[str, Any],
    compiled: re.Pattern[str],
    match_mode: str,
    scan_ctx: Tuple[str, Sequence[str], str, Sequence[str], str],
    violations: List[Dict[str, Any]],
) -> None:
    """Append matching trap violations into violations list up to MAX_VIOLATIONS_PER_FILE."""
    scan_content, scan_lines, orig_content, orig_lines, file_path = scan_ctx
    trap_id = _extract_trap_id(trap) or "TRAP-UNKNOWN"
    title, domain = str(trap.get("title") or ""), str(trap.get("domain") or "")
    forbidden, remediation = _extract_forbidden(trap), _extract_remediation(trap)
    if match_mode == "multiline":
        line_no, last_pos = 1, 0
        for match in compiled.finditer(scan_content):
            if len(violations) >= MAX_VIOLATIONS_PER_FILE:
                break
            start = match.start()
            line_no += scan_content.count("\n", last_pos, start)
            last_pos = start
            snippet = re.sub(r"\s+", " ", orig_content[start:match.end()]).strip()[:100]
            violations.append({
                "trap_id": trap_id, "title": title, "domain": domain,
                "forbidden": forbidden, "remediation": remediation,
                "file": file_path, "line": line_no, "snippet": snippet,
            })
        return
    for line_no, line in enumerate(scan_lines, 1):
        if len(violations) >= MAX_VIOLATIONS_PER_FILE:
            break
        if compiled.search(line):
            orig_line = orig_lines[line_no - 1] if 0 <= line_no - 1 < len(orig_lines) else line
            violations.append({
                "trap_id": trap_id, "title": title, "domain": domain,
                "forbidden": forbidden, "remediation": remediation,
                "file": file_path, "line": line_no, "snippet": orig_line.strip()[:100],
            })


def audit_content_for_traps(content: str, traps: Sequence[Mapping[str, Any]], *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
    """Scan text content against active traps with segment-aware glob and multiline support."""
    b = _bind_legacy_kwargs(
        "audit_content_for_traps",
        {
            "file_path": "",
            "repo_root": None,
            "extra_pruned_dirs": (),
            "extra_pruned_rel_prefixes": (),
            "sentinel_files": (),
            "excluded_filenames": DEFAULT_EXCLUDED_FILENAMES,
        },
        args,
        kwargs,
    )
    file_path, repo_root = b["file_path"], b["repo_root"]
    extra_pruned_dirs, extra_pruned_rel_prefixes = b["extra_pruned_dirs"], b["extra_pruned_rel_prefixes"]
    sentinel_files, excluded_filenames = b["sentinel_files"], b["excluded_filenames"]
    violations: List[Dict[str, Any]] = []
    lines = content.splitlines()
    f_path = Path(file_path) if file_path else None
    view_cache: Dict[Tuple[bool, bool], Tuple[str, Optional[List[str]]]] = {}

    for trap in traps:
        if len(violations) >= MAX_VIOLATIONS_PER_FILE:
            break
        raw_globs = trap.get("target_globs")
        target_globs: Sequence[str] = raw_globs if isinstance(raw_globs, list) else ()
        if f_path is not None and not is_target_applicable(
            f_path, target_globs, repo_root=repo_root,
            extra_pruned_dirs=extra_pruned_dirs,
            extra_pruned_rel_prefixes=extra_pruned_rel_prefixes,
            sentinel_files=sentinel_files, excluded_filenames=excluded_filenames,
        ):
            continue
        match_mode = str(trap.get("match_mode") or "line")
        compiled = _safe_compile_trap_regex(str(trap.get("trigger_pattern") or ""), match_mode)
        if compiled is None:
            continue
        scan_content, scan_lines = _select_trap_scan_view(content, lines, f_path, trap, view_cache)
        scan_ctx = (scan_content, scan_lines, content, lines, file_path)
        _collect_single_trap_hits(trap, compiled, match_mode, scan_ctx, violations)

    return violations


def audit_file(file_path: Path, traps: Sequence[Mapping[str, Any]], *args: Any, **kwargs: Any) -> List[Dict[str, Any]]:
    """Audit a single file on disk against traps."""
    b = _bind_legacy_kwargs(
        "audit_file",
        {
            "repo_root": None,
            "extra_pruned_dirs": (),
            "extra_pruned_rel_prefixes": (),
            "sentinel_files": (),
            "excluded_filenames": DEFAULT_EXCLUDED_FILENAMES,
            "max_file_size": MAX_FILE_SIZE,
        },
        args,
        kwargs,
    )
    repo_root, extra_pruned_dirs = b["repo_root"], b["extra_pruned_dirs"]
    extra_pruned_rel_prefixes, sentinel_files = b["extra_pruned_rel_prefixes"], b["sentinel_files"]
    excluded_filenames, max_file_size = b["excluded_filenames"], b["max_file_size"]
    f_path = Path(file_path)
    if f_path.name in set(excluded_filenames) or _is_link_or_junction(f_path):
        return []
    try:
        if f_path.stat().st_size > max_file_size:
            return []
        content = f_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    return audit_content_for_traps(
        content,
        traps,
        str(f_path),
        repo_root=repo_root,
        extra_pruned_dirs=extra_pruned_dirs,
        extra_pruned_rel_prefixes=extra_pruned_rel_prefixes,
        sentinel_files=sentinel_files,
        excluded_filenames=excluded_filenames,
    )


def _extract_trap_meta(trap: Mapping[str, Any]) -> Tuple[str, str, str, str, str]:
    """Return normalized (trap_id, title, domain, forbidden, remediation) tuple."""
    return (
        _extract_trap_id(trap),
        str(trap.get("title") or ""),
        str(trap.get("domain") or ""),
        _extract_forbidden(trap),
        _extract_remediation(trap),
    )


def _fast_scan_hooks() -> Dict[str, Any]:
    return {
        "compile_regex": _safe_compile_trap_regex,
        "compile_glob": compile_glob_regex,
        "extract_meta": _extract_trap_meta,
        "mask_rust": _mask_rust_cfg_test_blocks,
    }


def _build_walk_opts(scan_opts: Mapping[str, Any]) -> Dict[str, Any]:
    extensions = scan_opts.get("extensions", POLYGLOT_EXTENSIONS)
    extra_pruned_dirs = scan_opts.get("extra_pruned_dirs", ())
    extra_pruned_rel_prefixes = scan_opts.get("extra_pruned_rel_prefixes", ())
    sentinel_files = scan_opts.get("sentinel_files", ())
    excluded_filenames = scan_opts.get("excluded_filenames", DEFAULT_EXCLUDED_FILENAMES)
    max_file_size = int(scan_opts.get("max_file_size", MAX_FILE_SIZE))
    excluded_paths = scan_opts.get("excluded_paths", ())

    pruned_lower = {d.lower() for d in DEFAULT_PRUNED_DIRS}
    if extra_pruned_dirs:
        pruned_lower.update(d.lower() for d in extra_pruned_dirs)
    norm_exts = (
        frozenset(ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in extensions)
        if extensions is not None
        else None
    )
    excluded_resolved: set[Path] = set()
    for ep in excluded_paths:
        ep_path = Path(ep)
        try:
            excluded_resolved.add(ep_path.resolve())
        except OSError:
            excluded_resolved.add(ep_path)
    return {
        "pruned_lower": pruned_lower,
        "norm_prefixes": _normalize_rel_prefixes(extra_pruned_rel_prefixes),
        "sentinels": frozenset(sentinel_files),
        "excluded_names": frozenset(excluded_filenames),
        "exts": norm_exts,
        "max_size": max_file_size,
        "excluded_resolved": excluded_resolved,
    }


def scan_paths_with_cache(
    paths: Sequence[Path | str],
    traps: Sequence[Mapping[str, Any]],
    scan_opts: Mapping[str, Any],
) -> Tuple[int, List[Dict[str, Any]]]:
    """Scan paths using precompiled traps, scandir pruning, and optional fail-closed cache."""
    from stigmerig.traps_cache import fast_scan_paths

    walk_opts = _build_walk_opts(scan_opts)
    return fast_scan_paths(
        paths,
        traps,
        scan_opts.get("repo_root"),
        _fast_scan_hooks(),
        walk_opts,
        cache_opts=scan_opts.get("cache_opts"),
    )


def scan_paths(paths: Sequence[Path | str], traps: Sequence[Mapping[str, Any]], *args: Any, **kwargs: Any) -> Tuple[int, List[Dict[str, Any]]]:
    """Scan a sequence of files or directories and return (scanned_count, violations)."""
    b = _bind_legacy_kwargs(
        "scan_paths",
        {
            "extensions": POLYGLOT_EXTENSIONS,
            "extra_pruned_dirs": (),
            "extra_pruned_rel_prefixes": (),
            "sentinel_files": (),
            "repo_root": None,
            "excluded_filenames": DEFAULT_EXCLUDED_FILENAMES,
            "max_file_size": MAX_FILE_SIZE,
            "excluded_paths": (),
        },
        args,
        kwargs,
    )
    extensions, extra_pruned_dirs = b["extensions"], b["extra_pruned_dirs"]
    extra_pruned_rel_prefixes, sentinel_files = b["extra_pruned_rel_prefixes"], b["sentinel_files"]
    repo_root, excluded_filenames = b["repo_root"], b["excluded_filenames"]
    max_file_size, excluded_paths = b["max_file_size"], b["excluded_paths"]
    return scan_paths_with_cache(
        paths,
        traps,
        {
            "extensions": extensions,
            "extra_pruned_dirs": extra_pruned_dirs,
            "extra_pruned_rel_prefixes": extra_pruned_rel_prefixes,
            "sentinel_files": sentinel_files,
            "repo_root": repo_root,
            "excluded_filenames": excluded_filenames,
            "max_file_size": max_file_size,
            "excluded_paths": excluded_paths,
        },
    )


def _read_registry_bytes_nonlink(target_path: Path) -> Optional[bytes]:
    import errno
    import stat

    safe_ancs = _safe_ancestor_roots(target_path.parent)
    if _is_link_or_junction(target_path) or any(
        _is_link_or_junction(anc) for anc in target_path.parents if anc not in safe_ancs
    ):
        raise ValueError(f"Refusing symlink or junction trap registry: {target_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(target_path), flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink or junction trap registry: {target_path}") from exc
        raise ValueError(f"Unable to open trap registry {target_path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Trap registry {target_path} is not a regular file.")
        if st.st_size > MAX_FILE_SIZE:
            raise ValueError(f"Trap registry {target_path} exceeds maximum size ({MAX_FILE_SIZE} bytes).")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(MAX_FILE_SIZE + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw_bytes) > MAX_FILE_SIZE:
        raise ValueError(f"Trap registry {target_path} exceeds maximum size ({MAX_FILE_SIZE} bytes).")
    return raw_bytes


def _read_registry_unlocked(target_path: Path) -> Dict[str, Any]:
    raw_bytes = _read_registry_bytes_nonlink(target_path)
    if raw_bytes is None:
        return {"version": "1.0.0", "traps": []}
    try:
        raw = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid trap registry encoding or nesting in {target_path}.") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid trap registry root in {target_path}: expected JSON object.")
    traps = raw.get("traps")
    if traps is None:
        raw["traps"] = []
    elif not isinstance(traps, list):
        raise ValueError(f"Invalid 'traps' field in {target_path}: expected JSON array.")
    raw.setdefault("version", "1.0.0")
    return raw


def _is_tier_a_registry(target_path: Path, existing_traps: Sequence[Mapping[str, Any]]) -> bool:
    if target_path.name == "Trap_Invariants.json":
        return False
    if target_path.name == "traps.json":
        return True
    return any("id" in t and "trap_id" not in t for t in existing_traps if isinstance(t, Mapping))


def _next_trap_id(existing_traps: Sequence[Mapping[str, Any]]) -> str:
    max_num = 0
    for entry in existing_traps:
        if not isinstance(entry, Mapping):
            continue
        for candidate_id in (entry.get("trap_id"), entry.get("id")):
            if not candidate_id:
                continue
            m = _TRAP_NUM_PATTERN.match(str(candidate_id))
            if m:
                max_num = max(max_num, int(m.group(1)))
    return f"TRAP-{max_num + 1:03d}"


def _safe_positive_int(raw_val: Any, default: int = 1) -> int:
    if isinstance(raw_val, bool):
        return default
    if isinstance(raw_val, int) and raw_val >= 0:
        return raw_val
    if isinstance(raw_val, float) and math.isfinite(raw_val) and raw_val >= 0:
        return int(raw_val)
    return default


def _merge_source_traces(entry: Mapping[str, Any], new_trace: str) -> List[str]:
    raw_traces = entry.get("source_traces")
    traces: List[str] = []
    if isinstance(raw_traces, list):
        for item in raw_traces:
            s_item = str(item).strip()
            if s_item and s_item not in traces:
                traces.append(s_item)
    else:
        seed = str(entry.get("source_trace") or "").strip()
        if seed:
            traces.append(seed)

    clean_new = new_trace.strip()
    if clean_new and clean_new not in traces:
        traces.append(clean_new)
    return traces[-10:]


def _apply_remediation_in_place(entry: Dict[str, Any], remediation_val: str, *, tier_a: bool) -> None:
    has_rem = "remediation" in entry
    has_atom = "remediation_atom" in entry
    if has_rem and not has_atom:
        entry["remediation"] = remediation_val
    elif has_atom and not has_rem:
        entry["remediation_atom"] = remediation_val
    elif tier_a:
        entry["remediation"] = remediation_val
        if has_atom:
            entry["remediation_atom"] = remediation_val
    else:
        entry["remediation_atom"] = remediation_val
        if has_rem:
            entry["remediation"] = remediation_val


import inspect as _inspect


_REGISTER_TRAP_SIG = _inspect.Signature(
    parameters=[
        _inspect.Parameter("domain", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("title", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("pattern", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("forbidden", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("source_trace", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("pos_fixture", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("neg_fixture", _inspect.Parameter.POSITIONAL_OR_KEYWORD),
        _inspect.Parameter("remediation", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=""),
        _inspect.Parameter("status", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default="candidate"),
        _inspect.Parameter("target_globs", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=None),
        _inspect.Parameter("match_mode", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default="line"),
        _inspect.Parameter("trap_id", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=None),
        _inspect.Parameter("registry_path", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=None),
        _inspect.Parameter("enforce_prescriptive_remediation", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=False),
        _inspect.Parameter("ignore_comments", _inspect.Parameter.POSITIONAL_OR_KEYWORD, default=False),
    ]
)


def _validate_register_trap_inputs(opts: Mapping[str, Any]) -> Path:
    target_path = resolve_traps_registry_path(opts["registry_path"])
    if opts["match_mode"] not in ("line", "multiline"):
        raise ValueError(f"Invalid match_mode: '{opts['match_mode']}'. Must be 'line' or 'multiline'.")
    if opts["status"] not in ("candidate", "promoted", "dismissed"):
        raise ValueError(f"Invalid status: '{opts['status']}'. Must be 'candidate', 'promoted', or 'dismissed'.")
    valid, err_msg = validate_trap_payload(opts["pattern"], opts["pos_fixture"], opts["neg_fixture"], match_mode=opts["match_mode"])
    if not valid:
        raise ValueError(err_msg)
    if opts["enforce_prescriptive_remediation"] and not is_prescriptive_remediation(opts["remediation"]):
        raise ValueError("Remediation must be prescriptive (>= 20 chars, non-placeholder, and not a bare ATOM-ID).")
    return target_path


def _dedup_existing_trap(
    existing_traps: List[Dict[str, Any]], opts: Mapping[str, Any], today: str, tier_a: bool
) -> Optional[Dict[str, Any]]:
    norm_pattern = opts["pattern"].strip().lower()
    norm_title = re.sub(r"\s+", " ", opts["title"].strip().lower())
    for entry in existing_traps:
        if str(entry.get("status") or "").strip().lower() == "dismissed":
            continue
        existing_pat = str(entry.get("trigger_pattern") or "").strip().lower()
        existing_title = re.sub(r"\s+", " ", str(entry.get("title") or entry.get("reason") or "").strip().lower())
        if existing_pat != norm_pattern and existing_title != norm_title:
            continue
        entry["occurrences"] = _safe_positive_int(entry.get("occurrences"), 1) + 1
        entry["last_seen_at"] = today
        entry["source_traces"] = _merge_source_traces(entry, opts["source_trace"])
        entry["source_trace"] = opts["source_trace"]
        if opts["target_globs"] is not None:
            entry["target_globs"] = list(opts["target_globs"])
        if opts["match_mode"] != "line":
            entry["match_mode"] = opts["match_mode"]
        if opts["ignore_comments"]:
            entry["ignore_comments"] = True
        if opts["remediation"]:
            _apply_remediation_in_place(entry, opts["remediation"], tier_a=tier_a)
        return entry
    return None


def _assign_register_trap_id(existing_traps: Sequence[Mapping[str, Any]], trap_id: Optional[str]) -> str:
    if not trap_id:
        return _next_trap_id(existing_traps)
    for entry in existing_traps:
        if _extract_trap_id(entry) == trap_id:
            raise ValueError(f"Trap ID collision: {trap_id} is already in use by '{entry.get('title')}'.")
    return trap_id


def _build_new_trap_entry(assigned_id: str, opts: Mapping[str, Any], today: str, tier_a: bool) -> Dict[str, Any]:
    rem_value = opts["remediation"] or "N/A"
    new_entry: Dict[str, Any] = {
        "trap_id": assigned_id,
        "domain": opts["domain"],
        "title": opts["title"],
        "trigger_pattern": opts["pattern"],
        "forbidden_claim_or_action": opts["forbidden"],
        "remediation_atom": rem_value,
        "source_trace": opts["source_trace"],
        "source_traces": [opts["source_trace"]] if opts["source_trace"] else [],
        "occurrences": 1,
        "status": opts["status"],
        "fixtures": {"positive": opts["pos_fixture"], "negative": opts["neg_fixture"]},
    }
    if tier_a:
        new_entry["id"] = assigned_id
        new_entry["reason"] = opts["forbidden"]
        new_entry["remediation"] = rem_value
    if opts["target_globs"]:
        new_entry["target_globs"] = list(opts["target_globs"])
    if opts["match_mode"] != "line":
        new_entry["match_mode"] = opts["match_mode"]
    if opts["ignore_comments"]:
        new_entry["ignore_comments"] = True
    if opts["status"] == "promoted":
        new_entry["promoted_at"] = today
    return new_entry


def register_trap(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """Validate and register or deduplicate a trap invariant with lockfile protection."""
    bound = _REGISTER_TRAP_SIG.bind(*args, **kwargs)
    bound.apply_defaults()
    opts = dict(bound.arguments)
    target_path = _validate_register_trap_inputs(opts)
    today = datetime.date.today().isoformat()
    with trap_file_lock(target_path):
        data = _read_registry_unlocked(target_path)
        existing_traps: List[Dict[str, Any]] = [t for t in data["traps"] if isinstance(t, dict)]
        tier_a = _is_tier_a_registry(target_path, existing_traps)
        entry = _dedup_existing_trap(existing_traps, opts, today, tier_a)
        if entry is None:
            assigned_id = _assign_register_trap_id(existing_traps, opts["trap_id"])
            entry = _build_new_trap_entry(assigned_id, opts, today, tier_a)
            existing_traps.append(entry)
        data["traps"] = existing_traps
        _atomic_write_text(target_path, json.dumps(data, indent=2) + "\n")
        return normalize_trap_record(entry)


register_trap.__signature__ = _REGISTER_TRAP_SIG  # type: ignore[attr-defined]


def _validate_promotion_payload(
    clean_id: str,
    resolved: Tuple[str, str, str, str, str],
    enforce_prescriptive: bool,
) -> None:
    eff_mode, eff_pattern, eff_pos, eff_neg, eff_rem = resolved
    if not eff_pattern:
        raise ValueError(f"Cannot promote {clean_id}: missing trigger_pattern.")
    if not eff_pos or not eff_neg:
        raise ValueError(f"Cannot promote {clean_id}: positive and negative fixtures are required.")
    valid, err_msg = validate_trap_payload(eff_pattern, eff_pos, eff_neg, match_mode=eff_mode)
    if not valid:
        raise ValueError(f"Cannot promote {clean_id}: {err_msg}")
    if enforce_prescriptive and not is_prescriptive_remediation(eff_rem):
        raise ValueError(
            f"Cannot promote {clean_id}: remediation must be prescriptive (>= 20 chars, non-placeholder, not a bare ATOM-ID)."
        )


def _resolve_promotion_inputs(
    clean_id: str,
    matched: Mapping[str, Any],
    overrides: Mapping[str, Any],
    enforce_prescriptive: bool,
) -> Tuple[str, str, str, str, str]:
    eff_mode = overrides["match_mode"] if overrides["match_mode"] is not None else str(matched.get("match_mode") or "line")
    if eff_mode not in ("line", "multiline"):
        raise ValueError(f"Invalid match_mode: '{eff_mode}'. Must be 'line' or 'multiline'.")
    eff_pattern = overrides["pattern"] if overrides["pattern"] is not None else str(matched.get("trigger_pattern") or "")
    fix_dict = matched["fixtures"] if isinstance(matched.get("fixtures"), dict) else {}
    eff_pos = overrides["pos_fixture"] if overrides["pos_fixture"] is not None else str(fix_dict.get("positive") or "")
    eff_neg = overrides["neg_fixture"] if overrides["neg_fixture"] is not None else str(fix_dict.get("negative") or "")
    eff_rem = overrides["remediation"] if overrides["remediation"] is not None else _extract_remediation(matched)
    resolved = (eff_mode, eff_pattern, eff_pos, eff_neg, eff_rem)
    _validate_promotion_payload(clean_id, resolved, enforce_prescriptive)
    return resolved


def _apply_promoted_fields(
    matched: Dict[str, Any],
    resolved: Tuple[str, str, str, str, str],
    overrides: Mapping[str, Any],
    tier_a: bool,
    today: str,
) -> None:
    eff_mode, eff_pattern, eff_pos, eff_neg, eff_rem = resolved
    matched["trigger_pattern"] = eff_pattern
    matched["fixtures"] = {"positive": eff_pos, "negative": eff_neg}
    if eff_rem:
        _apply_remediation_in_place(matched, eff_rem, tier_a=tier_a or ("id" in matched and "trap_id" not in matched))
    for key in ("domain", "title"):
        if overrides[key] is not None:
            matched[key] = overrides[key]
    forbidden = overrides["forbidden"]
    if forbidden is not None:
        if "forbidden_claim_or_action" in matched:
            matched["forbidden_claim_or_action"] = forbidden
        if "reason" in matched or "forbidden_claim_or_action" not in matched:
            matched["reason"] = forbidden
    if overrides["target_globs"] is not None:
        matched["target_globs"] = list(overrides["target_globs"])
    if overrides["match_mode"] is not None and (eff_mode != "line" or "match_mode" in matched):
        matched["match_mode"] = eff_mode
    if "promotion_candidate" in matched:
        matched["promotion_candidate"] = False
    matched["status"] = "promoted"
    matched["promoted_at"] = today


def promote_trap(trap_id: str, *args: Any, **kwargs: Any) -> bool:
    """Promote a candidate trap invariant in-place while preserving provenance traces."""
    b = _bind_legacy_kwargs(
        "promote_trap",
        {
            "registry_path": None,
            "pattern": None,
            "pos_fixture": None,
            "neg_fixture": None,
            "remediation": None,
            "target_globs": None,
            "match_mode": None,
            "domain": None,
            "title": None,
            "forbidden": None,
            "enforce_prescriptive": True,
        },
        args,
        kwargs,
    )
    registry_path, pattern = b["registry_path"], b["pattern"]
    pos_fixture, neg_fixture, remediation = b["pos_fixture"], b["neg_fixture"], b["remediation"]
    target_globs, match_mode, domain = b["target_globs"], b["match_mode"], b["domain"]
    title, forbidden, enforce_prescriptive = b["title"], b["forbidden"], b["enforce_prescriptive"]
    target_path = resolve_traps_registry_path(registry_path)
    if not target_path.exists():
        raise FileNotFoundError(f"Registry not found: {target_path}")
    clean_id = trap_id.strip()
    overrides = {
        "pattern": pattern, "pos_fixture": pos_fixture, "neg_fixture": neg_fixture,
        "remediation": remediation, "target_globs": target_globs, "match_mode": match_mode,
        "domain": domain, "title": title, "forbidden": forbidden,
    }
    with trap_file_lock(target_path):
        data = _read_registry_unlocked(target_path)
        existing_traps: List[Dict[str, Any]] = [t for t in data["traps"] if isinstance(t, dict)]
        matched = next((e for e in existing_traps if _extract_trap_id(e) == clean_id), None)
        if matched is None:
            return False
        resolved = _resolve_promotion_inputs(clean_id, matched, overrides, enforce_prescriptive)
        tier_a = _is_tier_a_registry(target_path, existing_traps)
        _apply_promoted_fields(matched, resolved, overrides, tier_a, datetime.date.today().isoformat())
        data["traps"] = existing_traps
        _atomic_write_text(target_path, json.dumps(data, indent=2) + "\n")
        return True


def dismiss_trap(
    trap_id: str,
    reason: str = "Operator dismissed",
    registry_path: Optional[Path] = None,
) -> bool:
    """Dismiss a candidate or active trap invariant with lockfile protection."""
    target_path = resolve_traps_registry_path(registry_path)
    if not target_path.exists():
        raise FileNotFoundError(f"Registry not found: {target_path}")

    clean_id = trap_id.strip()
    today = datetime.date.today().isoformat()

    with trap_file_lock(target_path):
        data = _read_registry_unlocked(target_path)
        existing_traps: List[Dict[str, Any]] = [t for t in data["traps"] if isinstance(t, dict)]

        found = False
        for entry in existing_traps:
            if _extract_trap_id(entry) == clean_id:
                entry["status"] = "dismissed"
                entry["dismiss_reason"] = reason
                entry["dismissed_at"] = today
                if "promotion_candidate" in entry:
                    entry["promotion_candidate"] = False
                found = True
                break

        if not found:
            return False

        data["traps"] = existing_traps
        _atomic_write_text(target_path, json.dumps(data, indent=2) + "\n")
        return True


def _resolve_pack_templates(pack: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Resolve normalized pack name and trap templates for starter/opt-in pack or 'all'."""
    norm_pack = pack.strip().lower()
    all_packs = {**STARTER_TRAP_PACKS, **OPT_IN_TRAP_PACKS}
    valid_packs = (*all_packs.keys(), "all")
    if norm_pack not in valid_packs:
        raise ValueError(f"Unknown starter pack: '{pack}'. Expected one of: {', '.join(valid_packs)}.")
    if norm_pack == "all":
        return norm_pack, [tpl for pack_items in STARTER_TRAP_PACKS.values() for tpl in pack_items]
    return norm_pack, list(all_packs[norm_pack])


def _index_trap_entry(
    entry: Dict[str, Any],
    by_id: Dict[str, Dict[str, Any]],
    by_pat: Dict[str, Dict[str, Any]],
    by_title: Dict[str, Dict[str, Any]],
) -> None:
    """Index one existing trap entry for O(1) id, pattern, and title lookup."""
    e_id = _extract_trap_id(entry)
    if e_id:
        by_id.setdefault(e_id, entry)
    if str(entry.get("status") or "").strip().lower() == "dismissed":
        return
    e_pat = str(entry.get("trigger_pattern") or "").strip().lower()
    e_title = re.sub(r"\s+", " ", str(entry.get("title") or entry.get("reason") or "").strip().lower())
    if e_pat:
        by_pat.setdefault(e_pat, entry)
    if e_title:
        by_title.setdefault(e_title, entry)


def _build_trap_index(
    existing_traps: List[Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Build O(1) lookup dictionaries over existing trap entries."""
    by_id: Dict[str, Dict[str, Any]] = {}
    by_pat: Dict[str, Dict[str, Any]] = {}
    by_title: Dict[str, Dict[str, Any]] = {}
    for entry in existing_traps:
        _index_trap_entry(entry, by_id, by_pat, by_title)
    return by_id, by_pat, by_title


def _build_seeded_trap_entry(
    tpl: Dict[str, Any],
    source_ref: str,
    status: str,
    today: str,
    tier_a: bool,
) -> Dict[str, Any]:
    """Construct a Tier-A or Tier-B registry entry from a starter template."""
    forbidden = tpl["forbidden_claim_or_action"]
    rem = tpl["remediation"]
    t_mode = str(tpl.get("match_mode") or "line")
    new_entry: Dict[str, Any] = {
        "trap_id": tpl["trap_id"],
        "domain": tpl["domain"],
        "title": tpl["title"],
        "trigger_pattern": tpl["trigger_pattern"],
        "forbidden_claim_or_action": forbidden,
        "remediation_atom": rem,
        "source_trace": source_ref,
        "source_traces": [source_ref],
        "occurrences": 1,
        "status": status,
        "target_globs": list(tpl["target_globs"]),
        "fixtures": {"positive": tpl["fixtures"]["positive"], "negative": tpl["fixtures"]["negative"]},
    }
    if tier_a:
        new_entry["id"] = tpl["trap_id"]
        new_entry["reason"] = forbidden
        new_entry["remediation"] = rem
    if t_mode != "line":
        new_entry["match_mode"] = t_mode
    if status == "promoted":
        new_entry["promoted_at"] = today
    return new_entry


def seed_starter_traps(
    registry_path: Optional[Path] = None,
    pack: str = "all",
    status: str = "promoted",
) -> List[Dict[str, Any]]:
    """Seed opt-in polyglot starter trap packs idempotently into registry_path."""
    target_path = resolve_traps_registry_path(registry_path)
    if status not in ("candidate", "promoted"):
        raise ValueError(f"Invalid starter status: '{status}'. Expected 'candidate' or 'promoted'.")
    norm_pack, templates = _resolve_pack_templates(pack)

    for tpl in templates:
        t_id = tpl["trap_id"]
        t_mode = str(tpl.get("match_mode") or "line")
        valid, msg = validate_trap_payload(
            tpl["trigger_pattern"],
            tpl["fixtures"]["positive"],
            tpl["fixtures"]["negative"],
            match_mode=t_mode,
        )
        if not valid:
            raise ValueError(f"Invalid starter trap {t_id}: {msg}")
        if not is_prescriptive_remediation(tpl["remediation"]):
            raise ValueError(f"Starter trap {t_id} lacks prescriptive remediation.")

    today = datetime.date.today().isoformat()
    seeded: List[Dict[str, Any]] = []

    with trap_file_lock(target_path):
        data = _read_registry_unlocked(target_path)
        existing_traps: List[Dict[str, Any]] = [t for t in data["traps"] if isinstance(t, dict)]
        tier_a = _is_tier_a_registry(target_path, existing_traps)
        by_id, by_pat, by_title = _build_trap_index(existing_traps)

        for tpl in templates:
            tpl_id = tpl["trap_id"]
            tpl_pat = tpl["trigger_pattern"].strip().lower()
            tpl_title = re.sub(r"\s+", " ", tpl["title"].strip().lower())
            matched = by_id.get(tpl_id) or by_pat.get(tpl_pat) or by_title.get(tpl_title)
            if matched is not None:
                seeded.append(normalize_trap_record(matched))
                continue

            source_ref = f"stigmerig:starter-pack:{norm_pack if norm_pack != 'all' else tpl['domain']}"
            new_entry = _build_seeded_trap_entry(tpl, source_ref, status, today, tier_a)
            _index_trap_entry(new_entry, by_id, by_pat, by_title)
            existing_traps.append(new_entry)
            seeded.append(normalize_trap_record(new_entry))

        data["traps"] = existing_traps
        _atomic_write_text(target_path, json.dumps(data, indent=2) + "\n")

    return seeded


def _bad_trap_path_part(part: str) -> bool:
    clean = part.rstrip(". ").lower()
    return clean in {".git", ".env"} or clean.startswith(".env.")


def _safe_ancestor_roots(rig_dir: Optional[Path] = None) -> set[Path]:
    roots: set[Path] = set()
    candidates: List[Path] = [Path(tempfile.gettempdir())]
    try:
        candidates.append(Path.cwd())
    except OSError:
        pass
    if rig_dir is not None:
        candidates.append(Path(rig_dir).parent)
    for base in candidates:
        roots.update((base, *base.parents))
        try:
            res = base.resolve()
            roots.update((res, *res.parents))
        except OSError:
            continue
    return roots


def _assert_no_registry_links(target: Path, abs_target: Path, safe_ancs: set[Path]) -> None:
    if _is_link_or_junction(target) or _is_link_or_junction(abs_target):
        raise ValueError(f"Registry path '{target}' must not be a symlink or junction")
    if any(
        _is_link_or_junction(anc)
        for anc in (*target.parents, *abs_target.parents)
        if anc not in safe_ancs
    ):
        raise ValueError(f"Registry path '{target}' must not traverse a symlink or junction")


def _assert_safe_explicit_registry(target: Path, abs_target: Path, resolved: Path) -> None:
    checked_paths = (target, abs_target, resolved, target.parent.resolve(), *(anc.resolve() for anc in target.parents))
    if any(_bad_trap_path_part(part) for cand in checked_paths for part in cand.parts):
        raise ValueError(f"Registry path '{target}' must not target or traverse '.git' or '.env' paths")
    if resolved.name.lower().startswith(("queue.db", "audit.db")):
        raise ValueError(f"Registry path '{target}' must not target StigmeRig SQLite databases")
    if target.exists() and target.is_dir():
        raise IsADirectoryError(f"Registry path '{target}' is an existing directory")
    if any(
        (anc.exists() or _is_link_or_junction(anc)) and not anc.is_dir()
        for anc in (*target.parents, *abs_target.parents, *resolved.parents)
    ):
        raise ValueError(f"Registry path '{target}' traverses an existing non-directory file")


def _resolve_validated_registry_path(
    raw_registry: Optional[str | os.PathLike[str]],
    rig_dir: Optional[Path] = None,
) -> Path:
    """Validate and resolve a trap registry path against traversal, link, and secret guards."""
    eff_rig = Path(rig_dir) if rig_dir is not None else resolve_traps_registry_path(None).parent
    safe_ancs = _safe_ancestor_roots(eff_rig)
    if raw_registry is None:
        target = eff_rig / "traps.json"
        abs_target = Path(os.path.abspath(str(target)))
        _assert_no_registry_links(target, abs_target, safe_ancs)
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Registry path '{target}' is an existing directory")
        return abs_target
    raw_str = str(os.fspath(raw_registry))
    if not raw_str.strip() or "\x00" in raw_str or any(not c.isprintable() for c in raw_str):
        raise ValueError("--registry path must not be empty, whitespace, or contain control characters")
    target = Path(raw_str)
    abs_target = Path(os.path.abspath(raw_str))
    _assert_no_registry_links(target, abs_target, safe_ancs)
    resolved = target.resolve()
    _assert_safe_explicit_registry(target, abs_target, resolved)
    return resolved


__all__ = [
    "DEFAULT_EXCLUDED_FILENAMES",
    "DEFAULT_PRUNED_DIRS",
    "MAX_FILE_SIZE",
    "MAX_PATTERN_LENGTH",
    "OPT_IN_TRAP_PACKS",
    "POLYGLOT_EXTENSIONS",
    "STARTER_TRAP_PACKS",
    "audit_content_for_traps",
    "audit_file",
    "collect_scannable_files",
    "compile_glob_regex",
    "dismiss_trap",
    "is_prescriptive_remediation",
    "is_target_applicable",
    "load_promoted_traps",
    "normalize_trap_record",
    "promote_trap",
    "register_trap",
    "resolve_traps_registry_path",
    "scan_paths",
    "seed_starter_traps",
    "trap_file_lock",
    "validate_trap_payload",
    "verify_trap_fixtures",
]
