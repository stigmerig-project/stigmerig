"""Pure-stdlib fail-closed file-safety and JSON loader helpers."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

_MAX_SAFE_JSON_BYTES: int = 2 * 1024 * 1024
_LINK_REPARSE_TAGS: frozenset[int] = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})


def is_reparse_or_junction(path: Path) -> bool:
    """Return True when path is a POSIX symlink or Windows reparse junction."""
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)


def has_ancestor_reparse_link(path: Path) -> bool:
    """Return True when path or any ancestor component is a symlink or junction."""
    abs_path = Path(os.path.abspath(str(path)))
    for candidate in (path, *path.parents, abs_path, *abs_path.parents):
        if is_reparse_or_junction(candidate):
            return True
    return False


def read_regular_nonlink_text(path: Path, max_bytes: int = _MAX_SAFE_JSON_BYTES, *, errors: str = "strict") -> str:
    """Read a regular non-symlink UTF-8 text file within max_bytes or raise ValueError."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError(f"max_bytes must be a non-negative integer: {max_bytes!r}")
    if is_reparse_or_junction(path):
        raise ValueError(f"Refusing symlink or reparse junction: {path}")
    try:
        st_l = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"Cannot lstat regular file {path}: {exc}") from exc
    if not stat.S_ISREG(st_l.st_mode) or stat.S_ISLNK(st_l.st_mode):
        raise ValueError(f"Path is not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Refusing unsafe open for {path}: {exc}") from exc
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or stat.S_ISLNK(st_f.st_mode) or st_f.st_size > max_bytes:
            raise ValueError(f"Invalid or oversized regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise ValueError(f"File exceeds max_bytes ({max_bytes}): {path}")
        return raw_bytes.decode("utf-8", errors=errors)
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def read_regular_nonlink_json_value(path: Path, max_bytes: int = _MAX_SAFE_JSON_BYTES) -> dict[str, Any] | list[Any]:
    """Read a JSON object or array from a regular non-symlink file failing closed on errors."""
    text = read_regular_nonlink_text(path, max_bytes=max_bytes, errors="strict")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(f"Malformed or unsafe JSON in {path}: {exc}") from exc
    if not isinstance(data, (dict, list)):
        raise ValueError(f"Expected JSON object or list in {path}")
    return data


def read_regular_nonlink_json(path: Path, max_bytes: int = _MAX_SAFE_JSON_BYTES) -> dict[str, Any]:
    """Read a JSON object from a regular non-symlink file failing closed on errors."""
    text = read_regular_nonlink_text(path, max_bytes=max_bytes, errors="strict")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError(f"Malformed or unsafe JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data
