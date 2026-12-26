"""Read-only multi-project federation helpers for StigmeRig UI."""

from __future__ import annotations

from pathlib import Path
import re
import sqlite3
from typing import Any, Callable, Optional, Sequence
import urllib.parse

from stigmerig import safe_io

_TERMINAL_STATUSES = frozenset({"done", "cancelled", "canceled", "archived"})
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_REQUIRED_RIG_FILES: tuple[str, ...] = ("queue.db", "audit.db")
_OPTIONAL_RIG_FILES: tuple[str, ...] = ("friction.jsonl", "rig.json")


def _is_link_or_junction(path: Path) -> bool:
    return safe_io.is_reparse_or_junction(path)


def _has_ctrl_chars(raw: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _guard_rig_path_ancestors(raw_path: str | Path, *, allow_sentinel: bool, label: str) -> Path:
    raw = str(raw_path)
    if not raw.strip() or "\x00" in raw or _has_ctrl_chars(raw):
        raise ValueError(f"{label} path must not be empty or contain control characters")
    cand = Path(raw)
    if _is_link_or_junction(cand) or safe_io.has_ancestor_reparse_link(cand):
        raise PermissionError(f"{label} path must not be a symlink or junction: {raw}")
    resolved = cand.resolve()
    if _is_link_or_junction(resolved) or safe_io.has_ancestor_reparse_link(resolved):
        raise PermissionError(f"{label} path must not be a symlink or junction: {raw}")
    if not allow_sentinel and safe_io.has_sentinel_ancestor(resolved):
        raise PermissionError(f"Sentinel-protected {label.lower()} is airgapped: {raw}")
    return resolved


def _validate_rig_artifacts(resolved: Path, raw: str) -> None:
    for name in _REQUIRED_RIG_FILES:
        art = resolved / name
        if _is_link_or_junction(art):
            raise PermissionError(f"Federated {name} must not be a symlink or junction: {raw}")
        if not art.is_file():
            raise FileNotFoundError(f"Federated {name} missing or unsafe: {raw}")
    for name in _OPTIONAL_RIG_FILES:
        art = resolved / name
        if _is_link_or_junction(art):
            raise PermissionError(f"Federated {name} must not be a symlink or junction: {raw}")
        if art.exists() and not art.is_file():
            raise ValueError(f"Federated {name} must be a regular file: {raw}")


def validate_federate_rig_dir(
    raw_path: str | Path,
    *,
    allow_sentinel: bool = False,
    primary_rig: Optional[str | Path] = None,
) -> Path:
    """Validate a secondary .stigmerig directory for read-only federation."""
    resolved = _guard_rig_path_ancestors(raw_path, allow_sentinel=allow_sentinel, label="Federated rig")
    raw = str(raw_path)
    if not resolved.is_dir():
        raise FileNotFoundError(f"Federated rig directory does not exist: {raw}")
    _validate_rig_artifacts(resolved, raw)
    if primary_rig is not None:
        _guard_rig_path_ancestors(primary_rig, allow_sentinel=allow_sentinel, label="Primary rig")
    return resolved


def open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite database strictly in read-only URI mode."""
    encoded = urllib.parse.quote(db_path.resolve().as_posix(), safe="/:")
    uri = f"file:{encoded}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _repo_name(rig_dir: Path) -> str:
    parent = rig_dir.resolve().parent
    return parent.name or rig_dir.resolve().name or "project"


def _unique_slug(name: str, used: set[str]) -> str:
    base = _SLUG_RE.sub("-", name.lower()).strip("-") or "project"
    slug = base
    idx = 2
    while slug in used:
        slug = f"{base}-{idx}"
        idx += 1
    used.add(slug)
    return slug


def _iter_unique_rigs(primary_rig: Path, federate_rigs: Sequence[Path]) -> list[tuple[Path, bool]]:
    out: list[tuple[Path, bool]] = []
    seen: set[Path] = set()
    p_res = Path(primary_rig).resolve()
    seen.add(p_res)
    out.append((p_res, True))
    for rig in federate_rigs:
        r_res = Path(rig).resolve()
        if r_res not in seen:
            seen.add(r_res)
            out.append((r_res, False))
    return out


def _read_project_entry(
    rig_dir: Path,
    primary: bool,
    used: set[str],
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> Optional[dict[str, Any]]:
    qdb = rig_dir / "queue.db"
    if _is_link_or_junction(rig_dir) or _is_link_or_junction(qdb) or not qdb.is_file():
        return None
    name = _repo_name(rig_dir)
    repo_id = _unique_slug(name, used)
    conn = open_readonly_sqlite(qdb)
    try:
        rows = conn.execute("SELECT * FROM tasks").fetchall()
        count = sum(1 for r in rows if task_filter is None or task_filter(dict(r)))
    finally:
        conn.close()
    return {
        "id": repo_id,
        "name": name,
        "rig_dir": str(rig_dir),
        "primary": primary,
        "task_count": count,
    }


def build_projects_payload(
    primary_rig: Path,
    federate_rigs: Sequence[Path],
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, Any]:
    """Return deduplicated project rollups across primary and federated rigs."""
    projects: list[dict[str, Any]] = []
    used: set[str] = set()
    for rig_dir, is_primary in _iter_unique_rigs(primary_rig, federate_rigs):
        try:
            entry = _read_project_entry(rig_dir, is_primary, used, task_filter)
        except (OSError, sqlite3.Error):
            entry = None
        if entry is not None:
            projects.append(entry)
    return {"projects": projects}


def _group_epics_and_children(
    visible: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    epic_meta: dict[str, dict[str, Any]] = {}
    children: dict[str, list[dict[str, Any]]] = {}
    for row in visible:
        tags = str(row.get("tags") or "").lower()
        tid = str(row.get("id") or "")
        pid = str(row.get("parent_id") or "")
        if "epic" in tags or tid.startswith("EPC-"):
            epic_meta[tid] = row
        if pid:
            children.setdefault(pid, []).append(row)
    return epic_meta, children


def _build_epic_summary(eid: str, meta: dict[str, Any], kids: list[dict[str, Any]], repo_id: str) -> dict[str, Any]:
    done_cnt = sum(1 for k in kids if str(k.get("status") or "").strip().lower() in _TERMINAL_STATUSES)
    return {
        "id": eid,
        "title": str(meta.get("title") or eid),
        "repo": repo_id,
        "status": str(meta.get("status") or "todo"),
        "total": len(kids),
        "done": done_cnt,
    }


def _collect_rig_epics(
    rig_dir: Path,
    repo_id: str,
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> list[dict[str, Any]]:
    qdb = rig_dir / "queue.db"
    if _is_link_or_junction(rig_dir) or _is_link_or_junction(qdb) or not qdb.is_file():
        return []
    conn = open_readonly_sqlite(qdb)
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM tasks").fetchall()]
    finally:
        conn.close()
    visible = [r for r in rows if task_filter is None or task_filter(r)]
    epic_meta, children = _group_epics_and_children(visible)
    return [_build_epic_summary(eid, epic_meta[eid], children.get(eid, []), repo_id) for eid in sorted(epic_meta)]


def build_epics_payload(
    primary_rig: Path,
    federate_rigs: Sequence[Path],
    *,
    repo_filter: Optional[str] = None,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, Any]:
    """Aggregate epic progress summaries across primary and federated rigs."""
    epics: list[dict[str, Any]] = []
    used: set[str] = set()
    target = (repo_filter or "").strip().lower()
    for rig_dir, _is_primary in _iter_unique_rigs(primary_rig, federate_rigs):
        repo_id = _unique_slug(_repo_name(rig_dir), used)
        if target and target != "all" and repo_id != target:
            continue
        try:
            epics.extend(_collect_rig_epics(rig_dir, repo_id, task_filter))
        except (OSError, sqlite3.Error):
            continue
    return {"epics": epics}
