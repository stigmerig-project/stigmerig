"""Airgap path containment, canonical RBAC presets, and rig allowlist validation for StigmeRig MCP."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Mapping, Optional, Sequence

from stigmerig.capabilities import build_canonical_role_presets

DEFAULT_SENTINEL_FILES: tuple[str, ...] = ("DO_NOT_READ_UNLESS_REQUESTED.md",)
_CANONICAL_PRESETS: dict[str, frozenset[str]] = build_canonical_role_presets()
_READONLY_PRESET: frozenset[str] = _CANONICAL_PRESETS["readonly"]


class AirgapViolation(ValueError):
    """Raised when an MCP path or rig_dir violates airgap or containment rules."""


class McpPermissionError(AirgapViolation):
    """Typed RBAC or actor-binding denial raised by MCP guards and handlers."""

    def __init__(self, message: str, *, code: str = "permission_denied") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class GuardConfig:
    """Resolved containment root, rig allowlist, blocked directories, and sentinels."""

    root: Path
    allowed_rigs: frozenset[str]
    blocked_dirs: frozenset[str]
    sentinel_files: tuple[str, ...] = DEFAULT_SENTINEL_FILES
    allowed_tools: Optional[frozenset[str]] = None
    denied_tools: frozenset[str] = frozenset()
    role_tool_allowlists: Mapping[str, frozenset[str]] = field(default_factory=dict)
    audit_rbac: bool = True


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
    if "\x00" in cleaned:
        raise AirgapViolation(f"NUL byte in {label} is not allowed")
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


def _check_no_reparse_components(anchor: Path, rel_parts: Sequence[str], raw_path: str) -> None:
    """Check every component along anchor/rel_parts for symlinks or junctions before resolve()."""
    from stigmerig.safe_io import is_reparse_or_junction

    cur = anchor
    for part in rel_parts:
        cur = cur / part
        if is_reparse_or_junction(cur):
            raise AirgapViolation(f"Path traverses symlink or reparse junction: {raw_path}")


def _check_ancestor_sentinels(
    resolved: Path,
    root: Path,
    sentinel_files: tuple[str, ...],
    raw_path: str,
) -> None:
    """Walk resolved directories up to and including root; block if any sentinel exists."""
    if not sentinel_files:
        return
    cur = resolved
    while cur.is_relative_to(root):
        if cur.is_dir():
            for sentinel in sentinel_files:
                if os.path.lexists(cur / sentinel):
                    raise AirgapViolation(f"Path guarded by sentinel '{sentinel}': {raw_path}")
        if cur == root:
            break
        cur = cur.parent


def _resolve_contained(
    config: GuardConfig,
    raw_path: str,
    base_dir: Optional[Path] = None,
    label: str = "path",
) -> Path:
    """Resolve a relative path inside config.root and enforce link, blocked, and sentinel rules."""
    cleaned = _assert_relative_input(raw_path, label=label)
    anchor = base_dir.resolve(strict=False) if base_dir is not None else config.root
    if not anchor.is_relative_to(config.root):
        raise AirgapViolation(f"Base directory escapes root: {anchor}")

    rel_parts = tuple(p for p in cleaned.replace("\\", "/").split("/") if p and p != ".")
    _check_blocked_parts(rel_parts, config.blocked_dirs, raw_path)
    _check_no_reparse_components(anchor, rel_parts, raw_path)

    candidate = anchor / cleaned.replace("\\", "/")
    resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(config.root):
        raise AirgapViolation(f"{label} escapes containment root: {raw_path}")

    resolved_rel = resolved.relative_to(config.root)
    _check_blocked_parts(resolved_rel.parts, config.blocked_dirs, raw_path)
    _check_no_reparse_components(config.root, resolved_rel.parts, raw_path)
    _check_ancestor_sentinels(resolved, config.root, config.sentinel_files, raw_path)
    return resolved


def _parse_rig_str_list(raw: Any, label: str) -> list[str]:
    """Validate an optional JSON list of non-empty strings inside rig.json."""
    from stigmerig.traps_config import _parse_mcp_str_list

    try:
        return _parse_mcp_str_list(raw, label)
    except ValueError as exc:
        raise AirgapViolation(str(exc)) from exc


def _parse_role_allowlists(raw: Any) -> dict[str, frozenset[str]]:
    """Validate optional mcp.roles mapping of role name to allowed tool names."""
    from stigmerig.traps_config import _parse_mcp_role_allowlists

    try:
        return _parse_mcp_role_allowlists(raw)
    except ValueError as exc:
        raise AirgapViolation(str(exc)) from exc


def _read_rig_mcp_policy(root: Path, rig_json_path: Optional[Path] = None) -> dict[str, Any]:
    """Read optional mcp containment and RBAC policy from rig.json (default audit_rbac=True)."""
    from stigmerig.safe_io import is_reparse_or_junction, read_regular_nonlink_json

    defaults: dict[str, Any] = {
        "blocked_dirs": frozenset(),
        "sentinel_files": DEFAULT_SENTINEL_FILES,
        "allowed_tools": None,
        "denied_tools": frozenset(),
        "role_tool_allowlists": {},
        "audit_rbac": True,
    }
    rig_json = Path(rig_json_path) if rig_json_path is not None else (root / ".stigmerig" / "rig.json")
    if is_reparse_or_junction(rig_json.parent) or is_reparse_or_junction(rig_json):
        raise AirgapViolation(f"Symlinked or junctioned rig.json is not allowed: {rig_json}")
    if not rig_json.exists():
        return defaults
    if not rig_json.is_file():
        raise AirgapViolation(f"Invalid rig.json path: {rig_json}")
    try:
        from stigmerig.safe_io import has_ancestor_reparse_link

        if has_ancestor_reparse_link(rig_json, stop_root=root):
            raise AirgapViolation(f"Symlinked or junctioned ancestor for rig.json: {rig_json}")
        data = read_regular_nonlink_json(rig_json)
    except AirgapViolation:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise AirgapViolation(f"Failed to parse rig.json: {exc}") from exc
    mcp_cfg = data.get("mcp")
    if mcp_cfg is None:
        return defaults
    if not isinstance(mcp_cfg, dict):
        raise AirgapViolation("rig.json 'mcp' must be a JSON object")

    blocked = frozenset(item.casefold() for item in _parse_rig_str_list(mcp_cfg.get("blocked_dirs"), "mcp.blocked_dirs"))
    custom_sentinels = _parse_rig_str_list(mcp_cfg.get("sentinel_files"), "mcp.sentinel_files")
    allowed_raw = mcp_cfg.get("allowed_tools")
    allowed_tools = None if allowed_raw is None else frozenset(_parse_rig_str_list(allowed_raw, "mcp.allowed_tools"))
    denied_tools = frozenset(_parse_rig_str_list(mcp_cfg.get("denied_tools"), "mcp.denied_tools"))
    audit_rbac = mcp_cfg.get("audit_rbac", True)
    if not isinstance(audit_rbac, bool):
        raise AirgapViolation("rig.json 'mcp.audit_rbac' must be a boolean")
    return {
        "blocked_dirs": blocked,
        "sentinel_files": tuple(dict.fromkeys([*DEFAULT_SENTINEL_FILES, *custom_sentinels])),
        "allowed_tools": allowed_tools,
        "denied_tools": denied_tools,
        "role_tool_allowlists": _parse_role_allowlists(mcp_cfg.get("roles")),
        "audit_rbac": audit_rbac,
    }


def _read_rig_mcp_settings(root: Path) -> tuple[frozenset[str], tuple[str, ...]]:
    """Read optional mcp.blocked_dirs and mcp.sentinel_files from <root>/.stigmerig/rig.json."""
    pol = _read_rig_mcp_policy(root)
    return pol["blocked_dirs"], pol["sentinel_files"]


def _eval_configured_roles(
    config: GuardConfig,
    tool_name: str,
    role: Optional[str],
) -> tuple[bool, str]:
    if role is None or not isinstance(role, str) or not role.strip():
        return False, "role_required"
    clean_role = role.strip()
    if clean_role not in config.role_tool_allowlists:
        return False, "unknown_role"
    if tool_name == "stigmerig_resources_list":
        return True, "allowed"
    if tool_name not in config.role_tool_allowlists[clean_role]:
        return False, "role_not_permitted"
    return True, "allowed"


def _eval_default_readonly(tool_name: str, role: Optional[str]) -> tuple[bool, str]:
    clean_role = role.strip() if isinstance(role, str) else ""
    if clean_role and clean_role != "readonly":
        return False, "unknown_role"
    if tool_name not in _READONLY_PRESET:
        return False, "role_readonly_denied"
    return True, "allowed"


def evaluate_tool_access(
    config: GuardConfig,
    tool_name: str,
    *,
    role: Optional[str] = None,
) -> tuple[bool, str]:
    """Return (allowed, stable_reason_code); defaults unset mcp.roles to fail-closed readonly."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        return False, "invalid_tool_name"
    if tool_name in config.denied_tools:
        return False, "denied_tool"
    if config.allowed_tools is not None and tool_name not in config.allowed_tools:
        return False, "not_in_allowed_tools"
    if config.role_tool_allowlists:
        return _eval_configured_roles(config, tool_name, role)
    if config.allowed_tools is None:
        return _eval_default_readonly(tool_name, role)
    return True, "allowed"


def validate_tool_access(
    config: GuardConfig,
    tool_name: str,
    *,
    role: Optional[str] = None,
) -> None:
    """Fail closed with McpPermissionError when tool_name violates policy or role allowlists."""
    ok, reason = evaluate_tool_access(config, tool_name, role=role)
    if ok:
        return
    clean_role = role.strip() if isinstance(role, str) else ""
    msgs = {
        "invalid_tool_name": "tool_name must be a non-empty string",
        "denied_tool": f"MCP tool '{tool_name}' is denied by policy",
        "not_in_allowed_tools": f"MCP tool '{tool_name}' is not in mcp.allowed_tools",
        "role_required": "STIGMERIG_MCP_ROLE is required when mcp.roles is configured",
        "unknown_role": f"Unknown MCP role '{clean_role}'",
        "role_not_permitted": f"MCP tool '{tool_name}' is not permitted for role '{clean_role}'",
        "role_readonly_denied": f"MCP tool '{tool_name}' denied by default readonly role (configure mcp.roles)",
    }
    raise McpPermissionError(msgs.get(reason, f"MCP access denied ({reason})"), code=reason)


def filter_allowed_tools(
    config: GuardConfig,
    tool_names: Sequence[str],
    *,
    role: Optional[str] = None,
) -> list[str]:
    """Return tool_names permitted by denied_tools, allowed_tools, and role allowlists."""
    return [name for name in tool_names if evaluate_tool_access(config, name, role=role)[0]]


def load_guard_config(
    root: str | Path,
    allow_rigs: Sequence[str] = (),
    *,
    rig_json_path: Optional[Path] = None,
) -> GuardConfig:
    """Build a GuardConfig from a containment root, rig.json policy, and --allow-rig list."""
    from stigmerig.safe_io import is_reparse_or_junction

    resolved_root = Path(root).resolve()
    pol = _read_rig_mcp_policy(resolved_root, rig_json_path=rig_json_path)
    base_cfg = GuardConfig(
        root=resolved_root,
        allowed_rigs=frozenset({_norm_key(resolved_root / ".stigmerig")}),
        blocked_dirs=pol["blocked_dirs"],
        sentinel_files=pol["sentinel_files"],
        allowed_tools=pol["allowed_tools"],
        denied_tools=pol["denied_tools"],
        role_tool_allowlists=pol["role_tool_allowlists"],
        audit_rbac=pol["audit_rbac"],
    )
    allowed = set(base_cfg.allowed_rigs)
    for rel_rig in allow_rigs:
        resolved_rig = _resolve_contained(base_cfg, rel_rig, label="allow_rig")
        if is_reparse_or_junction(resolved_rig) or is_reparse_or_junction(resolved_rig / "rig.json"):
            raise AirgapViolation(f"Symlinked or junctioned allow_rig is not allowed: {rel_rig}")
        allowed.add(_norm_key(resolved_rig))
    return GuardConfig(
        root=resolved_root,
        allowed_rigs=frozenset(allowed),
        blocked_dirs=pol["blocked_dirs"],
        sentinel_files=pol["sentinel_files"],
        allowed_tools=pol["allowed_tools"],
        denied_tools=pol["denied_tools"],
        role_tool_allowlists=pol["role_tool_allowlists"],
        audit_rbac=pol["audit_rbac"],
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
