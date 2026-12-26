"""Local-only cold-CLI vs warm-MCP invocation share and latency bucket telemetry."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from stigmerig.safe_io import is_reparse_or_junction

__all__ = [
    "TELEMETRY_LOG_FILENAME",
    "WARM_MCP_BASELINE_P50_MS",
    "record_invocation",
    "summarize_telemetry",
]

TELEMETRY_LOG_FILENAME = "engine_telemetry.jsonl"
WARM_MCP_BASELINE_P50_MS = 2.216
_VALID_PATHS: frozenset[str] = frozenset({"cold_cli", "warm_mcp"})
_SENTINEL_FILENAME = "DO_NOT_READ_UNLESS_REQUESTED.md"
_BUCKET_ORDER: tuple[str, ...] = ("0-5", "5-20", "20-45", "45-100", ">100")
_VERIFIED_RIG_CACHE: dict[str, Path] = {}


def _ensure_verified_rig(rig: Path) -> Path:
    key = str(rig)
    cached = _VERIFIED_RIG_CACHE.get(key)
    if cached is not None and cached.is_dir():
        return cached
    _check_airgap_and_link(rig)
    rig.mkdir(parents=True, exist_ok=True)
    if len(_VERIFIED_RIG_CACHE) >= 256:
        _VERIFIED_RIG_CACHE.clear()
    _VERIFIED_RIG_CACHE[key] = rig
    return rig


def _check_airgap_and_link(target: Path) -> None:
    if is_reparse_or_junction(target):
        raise PermissionError(f"Refusing symlink or reparse point: {target}")
    probe = target
    for _ in range(8):
        if (probe / _SENTINEL_FILENAME).is_file():
            raise PermissionError(f"Airgap sentinel detected at: {probe}")
        if probe.parent == probe:
            break
        probe = probe.parent


def _bucket_label(elapsed_ms: float) -> str:
    if elapsed_ms <= 5.0:
        return "0-5"
    if elapsed_ms <= 20.0:
        return "5-20"
    if elapsed_ms <= 45.0:
        return "20-45"
    if elapsed_ms <= 100.0:
        return "45-100"
    return ">100"


def record_invocation(
    rig_dir: Path,
    path: str,
    cmd: str,
    elapsed_ms: float,
) -> dict[str, Any]:
    """Append a local invocation record with zero network egress."""
    if path not in _VALID_PATHS:
        raise ValueError(f"path must be one of {sorted(_VALID_PATHS)}, got {path!r}")
    if elapsed_ms < 0:
        raise ValueError("elapsed_ms must be non-negative")
    rig = _ensure_verified_rig(Path(rig_dir))
    log_path = rig / TELEMETRY_LOG_FILENAME
    if is_reparse_or_junction(log_path):
        raise PermissionError(f"Refusing symlink or reparse point: {log_path}")
    entry: dict[str, Any] = {
        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "path": path,
        "cmd": cmd.strip(),
        "elapsed_ms": round(float(elapsed_ms), 3),
    }
    with log_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    return entry


def summarize_telemetry(rig_dir: Path) -> dict[str, Any]:
    """Aggregate cold-CLI vs warm-MCP invocation shares and latency buckets."""
    rig = Path(rig_dir)
    log_path = rig / TELEMETRY_LOG_FILENAME
    buckets = {name: 0 for name in _BUCKET_ORDER}
    cold_count = 0
    warm_count = 0
    if log_path.is_file():
        _check_airgap_and_link(log_path)
        for raw in log_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            item = json.loads(line)
            inv_path = item.get("path")
            if inv_path == "cold_cli":
                cold_count += 1
            elif inv_path == "warm_mcp":
                warm_count += 1
            else:
                continue
            buckets[_bucket_label(float(item.get("elapsed_ms", 0.0)))] += 1
    total = cold_count + warm_count
    warm_pct = round((warm_count / total) * 100.0, 2) if total else 0.0
    cold_pct = round((cold_count / total) * 100.0, 2) if total else 0.0
    return {
        "total": total,
        "cold_cli_count": cold_count,
        "warm_mcp_count": warm_count,
        "cold_cli_pct": cold_pct,
        "warm_mcp_pct": warm_pct,
        "baseline_warm_mcp_p50_ms": WARM_MCP_BASELINE_P50_MS,
        "buckets": buckets,
    }
