"""Weekly rust-maint logger and 4-week rolling auto-DEFER evaluator."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from stigmerig.safe_io import is_reparse_or_junction

__all__ = [
    "MAINT_LOG_FILENAME",
    "AVG_4W_LIMIT_MIN",
    "MAX_WEEK_LIMIT_MIN",
    "log_maint_minutes",
    "evaluate_rolling_window",
]

MAINT_LOG_FILENAME = "rust_maint.jsonl"
AVG_4W_LIMIT_MIN = 60.0
MAX_WEEK_LIMIT_MIN = 120


def _current_iso_week() -> str:
    iso = dt.datetime.now(dt.timezone.utc).isocalendar()
    return f"{iso.year:04d}-W{iso.week:02d}"


def _guard_path(path: Path) -> None:
    if is_reparse_or_junction(path):
        raise PermissionError(f"Refusing symlink or reparse point: {path}")


def log_maint_minutes(
    rig_dir: Path,
    minutes: int,
    category: str,
    note: str = "",
    week: str | None = None,
) -> dict[str, Any]:
    """Append a single rust-maint record to .stigmerig/rust_maint.jsonl."""
    if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < 0:
        raise ValueError("minutes must be a non-negative integer")
    clean_category = category.strip()
    if not clean_category:
        raise ValueError("category must be non-empty")
    rig = Path(rig_dir)
    _guard_path(rig)
    rig.mkdir(parents=True, exist_ok=True)
    log_path = rig / MAINT_LOG_FILENAME
    _guard_path(log_path)
    entry: dict[str, Any] = {
        "week": week or _current_iso_week(),
        "minutes": minutes,
        "category": clean_category,
        "note": note.strip(),
        "tag": "rust-maint",
    }
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    return entry


def _read_weekly_totals(log_path: Path) -> dict[str, int]:
    totals: dict[str, int] = {}
    if not log_path.is_file():
        return totals
    _guard_path(log_path)
    for raw in log_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        item = json.loads(line)
        if item.get("tag") != "rust-maint":
            continue
        wk = str(item.get("week", ""))
        mins = int(item.get("minutes", 0))
        if wk:
            totals[wk] = totals.get(wk, 0) + mins
    return totals


def evaluate_rolling_window(rig_dir: Path, weeks: int = 4) -> dict[str, Any]:
    """Evaluate 4-week rolling rust-maint totals and auto-DEFER status."""
    if weeks <= 0:
        raise ValueError("weeks must be positive")
    rig = Path(rig_dir)
    log_path = rig / MAINT_LOG_FILENAME
    totals = _read_weekly_totals(log_path)
    if not totals:
        return {
            "auto_defer": False,
            "avg_4w": 0.0,
            "max_week": 0,
            "window_weeks": weeks,
            "weekly_totals": {},
        }
    recent_keys = sorted(totals.keys())[-weeks:]
    window_map = {wk: totals[wk] for wk in recent_keys}
    avg_4w = round(sum(window_map.values()) / float(weeks), 2)
    max_week = max(window_map.values())
    auto_defer = (avg_4w > AVG_4W_LIMIT_MIN) or (max_week > MAX_WEEK_LIMIT_MIN)
    return {
        "auto_defer": auto_defer,
        "avg_4w": avg_4w,
        "max_week": max_week,
        "window_weeks": weeks,
        "weekly_totals": window_map,
    }
