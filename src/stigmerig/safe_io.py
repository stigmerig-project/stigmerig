"""Pure-stdlib fail-closed file-safety and JSON loader helpers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
from typing import Any, IO, Optional, Sequence

_MAX_SAFE_JSON_BYTES: int = 2 * 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_LINK_REPARSE_TAGS: frozenset[int] = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})
_SENTINEL_FILENAME_CF: str = "do_not_read_unless_requested.md"
GIT_ENV_STRIP: frozenset[str] = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
})


def _stat_is_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS:
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def is_reparse_or_junction(path: Path) -> bool:
    """Return True when path is a POSIX symlink or Windows reparse junction."""
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return _stat_is_reparse(st)


def has_ancestor_reparse_link(path: Path, stop_root: Optional[Path] = None) -> bool:
    """Return True when path or any ancestor component is a symlink or junction."""
    abs_path = Path(os.path.abspath(str(path)))
    stop = Path(os.path.abspath(str(stop_root))) if stop_root is not None else None
    for candidate in (path, *path.parents):
        if is_reparse_or_junction(candidate):
            return True
        if stop is not None and Path(os.path.abspath(str(candidate))) == stop:
            break
    for candidate in (abs_path, *abs_path.parents):
        if is_reparse_or_junction(candidate):
            return True
        if stop is not None and candidate == stop:
            break
    return False


def _dir_has_sentinel(node: Path) -> bool:
    if not node.is_dir():
        return False
    try:
        return any(entry.name.casefold() == _SENTINEL_FILENAME_CF for entry in os.scandir(node))
    except OSError:
        return True


def has_sentinel_ancestor(path: Path, stop_root: Optional[Path] = None) -> bool:
    """Return True when path or an ancestor contains the airgap sentinel file."""
    target = Path(os.path.abspath(str(path)))
    stop = Path(os.path.abspath(str(stop_root))) if stop_root is not None else None
    for node in (target, *target.parents):
        if _dir_has_sentinel(node):
            return True
        if stop is not None and node == stop:
            break
    return False


def is_sentinel_guarded_path(raw_path: str, repo_root: Optional[Path] = None) -> bool:
    """Return True when raw_path is lexically sensitive or sits under a sentinel directory."""
    from urllib.parse import unquote

    candidate = raw_path
    for _ in range(3):
        folded = candidate.replace("\\", "/")
        parts = [p.strip().lower() for p in folded.split("/") if p.strip()]
        if any(p in {"restricted", "personal", "do_not_read_unless_requested.md"} for p in parts):
            return True
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
    if repo_root is None or not repo_root.is_dir():
        return False
    cleaned = candidate.strip().replace("\\", "/")
    if not cleaned:
        return False
    rel_cand = Path(cleaned) if Path(cleaned).is_absolute() else (repo_root / cleaned.lstrip("/"))
    try:
        resolved_root = repo_root.resolve()
        abs_cand = Path(os.path.abspath(str(rel_cand)))
        if abs_cand.is_relative_to(resolved_root):
            return has_sentinel_ancestor(abs_cand, stop_root=resolved_root)
    except OSError:
        return False
    return False


def redact_sentinel_text_in_repo(text: str, repo_root: Optional[Path] = None) -> str:
    """Replace sentinel-guarded path tokens in text with [REDACTED_SENTINEL_PATH]."""
    out: list[str] = []
    for tok in text.split():
        trimmed = tok.strip(",;:()[]{}\"'")
        if trimmed and is_sentinel_guarded_path(trimmed, repo_root):
            out.append(tok.replace(trimmed, "[REDACTED_SENTINEL_PATH]"))
        else:
            out.append(tok)
    return " ".join(out)


def _check_no_hardlink_write_target(path: Path) -> None:
    """Refuse existing write targets with more than one hard link (st_nlink > 1)."""
    try:
        st = os.lstat(path)
    except OSError:
        return
    if _stat_is_reparse(st):
        raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
    if stat.S_ISREG(st.st_mode) and getattr(st, "st_nlink", 1) > 1:
        raise ValueError(f"Refusing hardlinked write target (st_nlink={st.st_nlink}): {path}")


def _guard_open_ancestors(path: Path, stop_root: Optional[Path]) -> None:
    if stop_root is not None:
        if has_ancestor_reparse_link(path, stop_root=stop_root):
            raise ValueError(f"Refusing symlink or reparse ancestor: {path}")
        if has_sentinel_ancestor(path, stop_root=stop_root):
            raise ValueError("Refusing sentinel-guarded path: [REDACTED_SENTINEL_PATH]")


def open_regular_nonlink(path: Path, mode: str = "rb", *, stop_root: Optional[Path] = None) -> IO[Any]:
    """Open a regular non-symlink file read-only with O_NOFOLLOW, lstat/fstat identity, and ancestor checks."""
    if mode not in ("rb", "r"):
        raise ValueError(f"Unsupported read mode for open_regular_nonlink: {mode!r}")
    _guard_open_ancestors(path, stop_root)
    if is_reparse_or_junction(path):
        raise ValueError(f"Refusing symlink or reparse junction: {path}")
    try:
        st_l = os.lstat(path)
    except FileNotFoundError as exc:
        raise ValueError(f"Refusing unsafe open for {path}: [Errno 2] No such file or directory") from exc
    except OSError as exc:
        raise ValueError(f"Refusing unsafe open for {path}: {exc}") from exc
    if _stat_is_reparse(st_l) or not stat.S_ISREG(st_l.st_mode):
        raise ValueError(f"Refusing non-regular or reparse file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Refusing unsafe open for {path}: {exc}") from exc
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or _stat_is_reparse(st_f):
            raise ValueError(f"Path is not a regular file: {path}")
        if (st_l.st_dev, st_l.st_ino) != (st_f.st_dev, st_f.st_ino):
            raise ValueError(f"Path identity changed during open (TOCTOU): {path}")
        if mode == "rb":
            return os.fdopen(fd, "rb")
        return os.fdopen(fd, "r", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def _replace_with_windows_retry(tmp_name: str, path: Path) -> None:
    """Replace destination path, retrying transient Windows sharing locks."""
    for attempt in range(8):
        try:
            os.replace(tmp_name, path)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 7:
                raise
            time.sleep(0.01 * (attempt + 1))


def atomic_write_text(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    newline: str = "\n",
) -> None:
    """Write text atomically via sibling temp file and os.replace with pre-mkdir reparse and hardlink checks."""
    if is_reparse_or_junction(path.parent) or is_reparse_or_junction(path):
        raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
    for anc in path.parent.parents:
        if is_reparse_or_junction(anc):
            raise ValueError(f"Refusing symlink or junction ancestor for atomic write: {path}")
    _check_no_hardlink_write_target(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if is_reparse_or_junction(path.parent) or is_reparse_or_junction(path):
        raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as fh:
            fh.write(text)
        if is_reparse_or_junction(path.parent) or is_reparse_or_junction(path):
            raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
        _check_no_hardlink_write_target(path)
        _replace_with_windows_retry(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def run_git_bounded(
    args: Sequence[str],
    cwd: Path,
    timeout: int = 15,
) -> subprocess.CompletedProcess[str]:
    """Run git inside cwd with stripped repo env overrides and bounded timeout."""
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in GIT_ENV_STRIP and not k.startswith("GIT_CONFIG")
    }
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=clean_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def read_regular_nonlink_text(
    path: Path,
    max_bytes: int = _MAX_SAFE_JSON_BYTES,
    *,
    errors: str = "strict",
    stop_root: Optional[Path] = None,
) -> str:
    """Read a regular non-symlink UTF-8 text file within max_bytes or raise ValueError."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError(f"max_bytes must be a non-negative integer: {max_bytes!r}")
    _guard_open_ancestors(path, stop_root)
    if is_reparse_or_junction(path):
        raise ValueError(f"Refusing symlink or reparse junction: {path}")
    try:
        st_l = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Cannot lstat regular file {path}: {exc}") from exc
    if not stat.S_ISREG(st_l.st_mode) or _stat_is_reparse(st_l):
        raise ValueError(f"Path is not a regular file: {path}")
    try:
        with open_regular_nonlink(path, "rb", stop_root=stop_root) as fh:
            if os.fstat(fh.fileno()).st_size > max_bytes:
                raise ValueError(f"Invalid or oversized regular file: {path}")
            raw_bytes = fh.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"File exceeds max_bytes ({max_bytes}): {path}")
        return raw_bytes.decode("utf-8", errors=errors)
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {path}: {exc}") from exc


def read_regular_nonlink_json_value(
    path: Path,
    max_bytes: int = _MAX_SAFE_JSON_BYTES,
    *,
    stop_root: Optional[Path] = None,
) -> dict[str, Any] | list[Any]:
    """Read a JSON object or array from a regular non-symlink file failing closed on errors."""
    text = read_regular_nonlink_text(path, max_bytes=max_bytes, errors="strict", stop_root=stop_root)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(f"Malformed or unsafe JSON in {path}: {exc}") from exc
    if not isinstance(data, (dict, list)):
        raise ValueError(f"Expected JSON object or list in {path}")
    return data


def read_regular_nonlink_json(
    path: Path,
    max_bytes: int = _MAX_SAFE_JSON_BYTES,
    *,
    stop_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Read a JSON object from a regular non-symlink file failing closed on errors."""
    text = read_regular_nonlink_text(path, max_bytes=max_bytes, errors="strict", stop_root=stop_root)
    try:
        data = json.loads(text)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(f"Malformed or unsafe JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data
