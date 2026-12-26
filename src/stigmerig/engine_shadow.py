"""Isolated WAL-safe shadow-rig snapshot cloning and output parity comparison."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
from typing import Any, Mapping, Sequence

from stigmerig.result_types import log_suppressed_error
from stigmerig.safe_io import is_reparse_or_junction

__all__ = [
    "normalize_volatile_fields",
    "clone_rig_snapshot",
    "compare_command_outputs",
    "run_shadow_comparison",
]

_VOLATILE_KEYS: frozenset[str] = frozenset({
    "created_at",
    "updated_at",
    "lease_until",
    "elapsed_ms",
})
_ULID_RE: re.Pattern[str] = re.compile(r"\b[0-9A-HJKMNP-TV-Z]{26}\b")


def normalize_volatile_fields(obj: Any) -> Any:
    """Recursively normalize volatile timestamps, durations, and ULID tokens."""
    if isinstance(obj, Mapping):
        return {
            str(k): ("<VOLATILE>" if str(k) in _VOLATILE_KEYS else normalize_volatile_fields(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [normalize_volatile_fields(item) for item in obj]
    if isinstance(obj, tuple):
        return [normalize_volatile_fields(item) for item in obj]
    if isinstance(obj, str):
        return _ULID_RE.sub("<ULID>", obj)
    return obj

_SNAPSHOT_DBS: tuple[str, ...] = ("queue.db", "audit.db")
_SNAPSHOT_CONFIGS: tuple[str, ...] = ("rig.json",)


def _backup_sqlite_file(src_db: Path, dst_db: Path) -> None:
    """Copy a SQLite database safely using the sqlite3 backup API."""
    if not src_db.is_file():
        return
    if is_reparse_or_junction(src_db):
        raise PermissionError(f"Refusing symlink or reparse point: {src_db}")
    src_conn = sqlite3.connect(str(src_db), timeout=5.0)
    try:
        try:
            src_conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
        except sqlite3.OperationalError as exc:
            log_suppressed_error("engine_shadow.wal_checkpoint", exc)
        dst_conn = sqlite3.connect(str(dst_db), timeout=5.0)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def clone_rig_snapshot(source_rig_dir: Path, dest_rig_dir: Path) -> Path:
    """Clone queue.db, audit.db, and rig.json into an isolated snapshot directory."""
    src = Path(source_rig_dir)
    dst = Path(dest_rig_dir)
    if is_reparse_or_junction(src):
        raise PermissionError(f"Refusing symlink or reparse point rig dir: {src}")
    dst.mkdir(parents=True, exist_ok=True)
    for db_name in _SNAPSHOT_DBS:
        _backup_sqlite_file(src / db_name, dst / db_name)
    for cfg_name in _SNAPSHOT_CONFIGS:
        cfg_src = src / cfg_name
        if cfg_src.is_file() and not is_reparse_or_junction(cfg_src):
            shutil.copy2(cfg_src, dst / cfg_name)
    return dst


def _normalize_text_for_compare(text: str, strip_paths: Sequence[str] = ()) -> Any:
    """Parse JSON when possible and normalize volatile fields and temp paths."""
    cleaned = text.strip()
    for raw_path in strip_paths:
        if raw_path:
            cleaned = cleaned.replace(raw_path, "<RIG_DIR>")
            cleaned = cleaned.replace(raw_path.replace("\\", "\\\\"), "<RIG_DIR>")
            cleaned = cleaned.replace(raw_path.replace("\\", "/"), "<RIG_DIR>")
    if cleaned.startswith(("{", "[")):
        try:
            parsed = json.loads(cleaned)
            return normalize_volatile_fields(parsed)
        except json.JSONDecodeError:
            return normalize_volatile_fields(cleaned)
    return normalize_volatile_fields(cleaned)


def _diff_values(left: Any, right: Any, path: str = "$") -> list[dict[str, Any]]:
    """Collect structural diffs between two normalized values (bounded)."""
    if type(left) is not type(right):
        return [{"path": path, "python": left, "rust": right}]
    if isinstance(left, Mapping):
        diffs: list[dict[str, Any]] = []
        for key in sorted(set(left.keys()) | set(right.keys())):
            if key not in left:
                diffs.append({"path": f"{path}.{key}", "python": "<MISSING>", "rust": right[key]})
            elif key not in right:
                diffs.append({"path": f"{path}.{key}", "python": left[key], "rust": "<MISSING>"})
            else:
                diffs.extend(_diff_values(left[key], right[key], f"{path}.{key}"))
            if len(diffs) >= 20:
                return diffs[:20]
        return diffs
    if isinstance(left, list):
        if len(left) != len(right):
            return [{"path": f"{path}.len", "python": len(left), "rust": len(right)}]
        diffs = []
        for idx, (lv, rv) in enumerate(zip(left, right)):
            diffs.extend(_diff_values(lv, rv, f"{path}[{idx}]"))
            if len(diffs) >= 20:
                return diffs[:20]
        return diffs
    return [] if left == right else [{"path": path, "python": left, "rust": right}]


def compare_command_outputs(
    py_res: subprocess.CompletedProcess[str],
    rust_res: subprocess.CompletedProcess[str],
    *,
    py_rig_path: str = "",
    rust_rig_path: str = "",
) -> dict[str, Any]:
    """Compare Python and Rust CLI outputs after normalizing volatile fields."""
    diffs: list[dict[str, Any]] = []
    if py_res.returncode != rust_res.returncode:
        diffs.append({
            "path": "returncode",
            "python": py_res.returncode,
            "rust": rust_res.returncode,
        })
    py_norm = _normalize_text_for_compare(py_res.stdout or "", (py_rig_path,))
    rust_norm = _normalize_text_for_compare(rust_res.stdout or "", (rust_rig_path,))
    diffs.extend(_diff_values(py_norm, rust_norm, "stdout"))
    return {
        "match": len(diffs) == 0,
        "exit_codes": {"python": py_res.returncode, "rust": rust_res.returncode},
        "diffs": diffs,
    }


def _run_isolated(cmd: Sequence[str], rig_dir: Path, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("STIGMERIG_ENGINE", None)
    env.pop("STIGMERIG_ROOT", None)
    return subprocess.run(
        [*cmd, "--rig-dir", str(rig_dir), *argv],
        cwd=str(rig_dir.parent),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


def run_shadow_comparison(
    rig_dir: Path,
    argv: Sequence[str],
    py_cmd: Sequence[str],
    rust_cmd: Sequence[str],
) -> dict[str, Any]:
    """Clone separate temporary rigs for each engine and compare normalized output."""
    with tempfile.TemporaryDirectory(prefix="stigmerig-shadow-") as tmp:
        root = Path(tmp)
        py_rig = clone_rig_snapshot(rig_dir, root / "py" / ".stigmerig")
        rust_rig = clone_rig_snapshot(rig_dir, root / "rs" / ".stigmerig")
        py_res = _run_isolated(py_cmd, py_rig, argv)
        rust_res = _run_isolated(rust_cmd, rust_rig, argv)
        return compare_command_outputs(
            py_res,
            rust_res,
            py_rig_path=str(py_rig),
            rust_rig_path=str(rust_rig),
        )
