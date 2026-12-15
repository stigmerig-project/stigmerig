"""Airgap path containment and rig allowlist validation for StigmeRig MCP."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Optional, Sequence

DEFAULT_SENTINEL_FILES: tuple[str, ...] = ("DO_NOT_READ_UNLESS_REQUESTED.md",)


class AirgapViolation(ValueError):
    """Raised when an MCP path or rig_dir violates airgap or containment rules."""


@dataclass(frozen=True)
class GuardConfig:
    """Resolved containment root, rig allowlist, blocked directories, and sentinels."""

    root: Path
    allowed_rigs: frozenset[str]
    blocked_dirs: frozenset[str]
    sentinel_files: tuple[str, ...] = DEFAULT_SENTINEL_FILES


def _norm_key(path: Path) -> str:
    """Return a normalized case-folded path string for cross-platform comparison."""
    return os.path.normcase(str(path.resolve(strict=False)))


def _assert_relative_input(raw_path: str, label: str = "path") -> str:
    """Reject empty strings and any POSIX, Windows, or UNC absolute path."""
    if not isinstance(raw_path, str):
        raise AirgapViolation(f"{label} must be a string")
    cleaned = raw_path.strip()
    if not cleaned:
        raise AirgapViolation(f"{label} must not be empty")
    if cleaned.startswith(("/", "\\")):
        raise AirgapViolation(f"Absolute or UNC {label} is not allowed: {raw_path}")
    if PureWindowsPath(cleaned).is_absolute() or PurePosixPath(cleaned).is_absolute():
        raise AirgapViolation(f"Absolute {label} is not allowed: {raw_path}")
    if len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha():
        raise AirgapViolation(f"Drive-qualified {label} is not allowed: {raw_path}")
    return cleaned


def _check_blocked_parts(parts: Sequence[str], blocked_dirs: frozenset[str], raw_path: str) -> None:
    """Reject any path segment matching a configured blocked directory name."""
    if not blocked_dirs:
        return
    blocked_lower = {d.casefold() for d in blocked_dirs}
    for part in parts:
        if part.casefold() in blocked_lower:
            raise AirgapViolation(f"Path enters blocked directory '{part}': {raw_path}")


def _check_ancestor_sentinels(
    resolved: Path,
    root: Path,
    sentinel_files: tuple[str, ...],
    raw_path: str,
) -> None:
    """Walk resolved directories up to root and block if any sentinel file exists."""
    if not sentinel_files:
        return
    cur = resolved
    while cur != root and cur.is_relative_to(root):
        if cur.is_dir():
            for sentinel in sentinel_files:
                if (cur / sentinel).exists():
                    raise AirgapViolation(f"Path guarded by sentinel '{sentinel}': {raw_path}")
        cur = cur.parent


def _resolve_contained(
    config: GuardConfig,
    raw_path: str,
    base_dir: Optional[Path] = None,
    label: str = "path",
) -> Path:
    """Resolve a relative path inside config.root and enforce blocked/sentinel rules."""
    cleaned = _assert_relative_input(raw_path, label=label)
    anchor = base_dir.resolve(strict=False) if base_dir is not None else config.root
    if not anchor.is_relative_to(config.root):
        raise AirgapViolation(f"Base directory escapes root: {anchor}")

    rel_parts = tuple(p for p in cleaned.replace("\\", "/").split("/") if p and p != ".")
    _check_blocked_parts(rel_parts, config.blocked_dirs, raw_path)

    candidate = anchor / cleaned
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(config.root):
        raise AirgapViolation(f"{label} escapes containment root: {raw_path}")

    resolved_rel = resolved.relative_to(config.root)
    _check_blocked_parts(resolved_rel.parts, config.blocked_dirs, raw_path)
    _check_ancestor_sentinels(resolved, config.root, config.sentinel_files, raw_path)
    return resolved


def _parse_rig_str_list(raw: Any, label: str) -> list[str]:
    """Validate an optional JSON list of non-empty strings inside rig.json."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise AirgapViolation(f"rig.json '{label}' must be a list of strings")
    return [item.strip() for item in raw if item.strip()]


def _read_rig_mcp_settings(root: Path) -> tuple[frozenset[str], tuple[str, ...]]:
    """Read optional mcp.blocked_dirs and mcp.sentinel_files from <root>/.stigmerig/rig.json."""
    rig_json = root / ".stigmerig" / "rig.json"
    if rig_json.is_symlink():
        raise AirgapViolation(f"Symlinked rig.json is not allowed: {rig_json}")
    if not rig_json.exists():
        return frozenset(), DEFAULT_SENTINEL_FILES
    if not rig_json.is_file():
        raise AirgapViolation(f"Invalid rig.json path: {rig_json}")
    try:
        data = json.loads(rig_json.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AirgapViolation(f"Failed to parse rig.json: {exc}") from exc
    if not isinstance(data, dict):
        raise AirgapViolation("rig.json root must be a JSON object")
    mcp_cfg = data.get("mcp")
    if mcp_cfg is None:
        return frozenset(), DEFAULT_SENTINEL_FILES
    if not isinstance(mcp_cfg, dict):
        raise AirgapViolation("rig.json 'mcp' must be a JSON object")

    blocked = frozenset(item.casefold() for item in _parse_rig_str_list(mcp_cfg.get("blocked_dirs"), "mcp.blocked_dirs"))
    custom_sentinels = _parse_rig_str_list(mcp_cfg.get("sentinel_files"), "mcp.sentinel_files")
    sentinels = tuple(dict.fromkeys([*DEFAULT_SENTINEL_FILES, *custom_sentinels]))
    return blocked, sentinels


def load_guard_config(root: str | Path, allow_rigs: Sequence[str] = ()) -> GuardConfig:
    """Build a GuardConfig from a containment root, rig.json policy, and --allow-rig list."""
    resolved_root = Path(root).resolve()
    blocked_dirs, sentinel_files = _read_rig_mcp_settings(resolved_root)
    base_cfg = GuardConfig(
        root=resolved_root,
        allowed_rigs=frozenset({_norm_key(resolved_root / ".stigmerig")}),
        blocked_dirs=blocked_dirs,
        sentinel_files=sentinel_files,
    )
    allowed = set(base_cfg.allowed_rigs)
    for rel_rig in allow_rigs:
        resolved_rig = _resolve_contained(base_cfg, rel_rig, label="allow_rig")
        allowed.add(_norm_key(resolved_rig))
    return GuardConfig(
        root=resolved_root,
        allowed_rigs=frozenset(allowed),
        blocked_dirs=blocked_dirs,
        sentinel_files=sentinel_files,
    )


def resolve_safe_rig_dir(config: GuardConfig, rig_dir: str = ".stigmerig") -> Path:
    """Validate and resolve a repo-relative rig_dir against allowlist and airgap rules."""
    resolved = _resolve_contained(config, rig_dir, label="rig_dir")
    if _norm_key(resolved) not in config.allowed_rigs:
        raise AirgapViolation(f"rig_dir is not in allowlist: {rig_dir}")
    return resolved


def resolve_safe_repo_path(
    config: GuardConfig,
    raw_path: str,
    base_dir: Optional[Path] = None,
) -> Path:
    """Validate and resolve a repo-relative argument path inside config.root."""
    return _resolve_contained(config, raw_path, base_dir=base_dir, label="path")
