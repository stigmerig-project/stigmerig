"""Opt-in Antigravity MCP plugin installer for StigmeRig (pure stdlib)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from stigmerig import __version__
from stigmerig.safe_io import is_reparse_or_junction as _is_link, read_regular_nonlink_json

PLUGIN_NAME = "stigmerig"
_SENTINEL_FILE = "DO_NOT_READ_UNLESS_REQUESTED.md"
_PLUGIN_DESCRIPTION = (
    "StigmeRig local-first multi-agent control plane and Needs You / Press companion panel."
)
COMPANION_REQUIRED_TOOLS = (
    "open_stigmerig_companion",
    "companion_state",
    "companion_resolve",
    "companion_get_context",
    "companion_press",
    "stigmerig_resources_read",
)


def _has_sentinel(repo_root: Path) -> Optional[Path]:
    for cand in (repo_root, repo_root / ".stigmerig"):
        marker = cand / _SENTINEL_FILE
        if marker.exists():
            return marker
    return None


def _ensure_safe_path(path: Path, anchor: Path) -> None:
    cur = path
    while True:
        if _is_link(cur):
            raise ValueError(f"Refusing symlink or junction MCP plugin path: {cur}")
        if cur == anchor or cur.parent == cur:
            break
        cur = cur.parent


def _resolve_plugin_dir(plugins_root: Optional[Path]) -> tuple[Path, Path]:
    base = plugins_root if plugins_root is not None else (Path.home() / ".gemini" / "config" / "plugins")
    base_resolved = base.resolve()
    target = base / PLUGIN_NAME
    _ensure_safe_path(target, base_resolved)
    return base_resolved, target


def _inspect_rig_mcp_roles(repo_root: Path) -> Optional[Dict[str, List[str]]]:
    cfg_path = repo_root / ".stigmerig" / "rig.json"
    if not cfg_path.is_file():
        return None
    try:
        raw = read_regular_nonlink_json(cfg_path)
    except (OSError, ValueError):
        return None
    mcp = raw.get("mcp") if isinstance(raw, dict) else None
    roles = mcp.get("roles") if isinstance(mcp, dict) else None
    if not isinstance(roles, dict) or not roles:
        return None
    parsed: Dict[str, List[str]] = {}
    for role_name, tools in roles.items():
        if isinstance(role_name, str) and isinstance(tools, list):
            parsed[role_name] = [str(t) for t in tools if isinstance(t, str)]
    return parsed or None


def _validate_mcp_role(
    roles: Optional[Dict[str, List[str]]],
    mcp_role: Optional[str],
) -> tuple[Optional[str], Optional[str]]:
    if not roles:
        return None, None
    if not mcp_role:
        return (
            "rig.json enables mcp.roles (fail-closed); companion tools will stay hidden without STIGMERIG_MCP_ROLE",
            "Re-run with --mcp-role <role> (and ensure the role includes open_stigmerig_companion and companion_*).",
        )
    if mcp_role not in roles:
        raise ValueError(f"Unknown --mcp-role '{mcp_role}' not defined in rig.json mcp.roles")
    missing = [t for t in COMPANION_REQUIRED_TOOLS if t not in roles[mcp_role]]
    if missing:
        joined = ", ".join(missing)
        return (
            f"mcp.roles.{mcp_role} is missing companion tool(s): {joined}",
            f"Add {joined} to mcp.roles.{mcp_role} in .stigmerig/rig.json, then refresh MCP servers.",
        )
    return None, None


def _attach_rbac_notice(
    item: Dict[str, Any],
    warning: Optional[str],
    fix: Optional[str],
) -> Dict[str, Any]:
    if warning:
        item["warning"] = warning
    if fix:
        item["fix"] = fix
    return item


def _build_plugin_manifest() -> Dict[str, str]:
    return {
        "name": PLUGIN_NAME,
        "version": str(__version__),
        "description": _PLUGIN_DESCRIPTION,
    }


def _build_mcp_config(repo_root: Path, mcp_role: Optional[str] = None) -> Dict[str, Any]:
    env: Dict[str, str] = {"PYTHONUTF8": "1"}
    if mcp_role:
        env["STIGMERIG_MCP_ROLE"] = mcp_role
    return {
        "mcpServers": {
            PLUGIN_NAME: {
                "command": str(sys.executable),
                "args": ["-m", "stigmerig", "mcp", "--root", str(repo_root.resolve())],
                "env": env,
            }
        }
    }


def _read_logo_bytes() -> bytes:
    logo = Path(__file__).resolve().parent / "ui" / "favicon.svg"
    if logo.is_file():
        return logo.read_bytes()
    return (
        b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        b'<rect width="64" height="64" rx="14" fill="#151311"/>'
        b'<polygon points="32,16 46,24 46,40 32,48 18,40 18,24" fill="#241a12" stroke="#d97706" stroke-width="3"/>'
        b'<circle cx="32" cy="32" r="5" fill="#fbbf24"/></svg>\n'
    )


def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def _is_plugin_installed(plugin_dir: Path) -> bool:
    return (plugin_dir / "plugin.json").is_file() and (plugin_dir / "mcp_config.json").is_file()


def _apply_plugin_install(
    repo_root: Path,
    plugin_dir: Path,
    mcp_role: Optional[str] = None,
) -> Dict[str, Any]:
    sentinel = _has_sentinel(repo_root)
    if sentinel is not None:
        raise ValueError(f"Refusing MCP plugin install for sentinel-guarded directory: {sentinel}")
    plugin_dir.mkdir(parents=True, exist_ok=True)
    _write_json_atomic(plugin_dir / "plugin.json", _build_plugin_manifest())
    _write_json_atomic(plugin_dir / "mcp_config.json", _build_mcp_config(repo_root, mcp_role=mcp_role))
    assets_dir = plugin_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    logo_path = assets_dir / "logo.svg"
    _ensure_safe_path(logo_path, plugin_dir)
    logo_path.write_bytes(_read_logo_bytes())
    return {
        "client": "antigravity",
        "skill": "stigmerig-mcp-plugin",
        "path": str(plugin_dir),
        "status": "ok",
        "action": "installed_mcp_plugin",
    }


def _apply_plugin_uninstall(plugin_dir: Path) -> Dict[str, Any]:
    if not plugin_dir.exists():
        return {
            "client": "antigravity",
            "skill": "stigmerig-mcp-plugin",
            "path": str(plugin_dir),
            "status": "absent",
            "action": "absent",
        }
    shutil.rmtree(plugin_dir)
    return {
        "client": "antigravity",
        "skill": "stigmerig-mcp-plugin",
        "path": str(plugin_dir),
        "status": "removed",
        "action": "removed_mcp_plugin",
    }


def _check_or_preview(
    action: str,
    resolved_root: Path,
    plugin_dir: Path,
    present: bool,
) -> Dict[str, Any]:
    if action == "preview":
        sentinel = _has_sentinel(resolved_root)
        if sentinel is not None:
            raise ValueError(f"Refusing MCP plugin preview for sentinel-guarded directory: {sentinel}")
        return {
            "client": "antigravity",
            "skill": "stigmerig-mcp-plugin",
            "path": str(plugin_dir),
            "status": "ok" if present else "missing",
            "action": "would_install_mcp_plugin",
        }
    return {
        "client": "antigravity",
        "skill": "stigmerig-mcp-plugin",
        "path": str(plugin_dir),
        "status": "ok" if present else "missing",
    }


def sync_mcp_plugin(
    repo_root: Path,
    clients: Sequence[str],
    *,
    action: str,
    plugins_root: Optional[Path] = None,
    mcp_role: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Inspect, preview, install, or uninstall the Antigravity MCP plugin."""
    if "antigravity" not in clients:
        return []
    resolved_root = repo_root.resolve()
    _, plugin_dir = _resolve_plugin_dir(plugins_root)
    present = _is_plugin_installed(plugin_dir)
    if action == "uninstall_preview":
        return [{
            "client": "antigravity",
            "skill": "stigmerig-mcp-plugin",
            "path": str(plugin_dir),
            "status": "ok" if present else "missing",
            "action": "would_remove_mcp_plugin" if present else "absent",
        }]
    if action == "uninstall_apply":
        return [_apply_plugin_uninstall(plugin_dir)]
    if action not in ("check", "preview", "apply"):
        raise ValueError(f"Unsupported MCP plugin action: {action}")
    roles = _inspect_rig_mcp_roles(resolved_root)
    warning, fix = _validate_mcp_role(roles, mcp_role)
    if action == "apply":
        item = _apply_plugin_install(resolved_root, plugin_dir, mcp_role=mcp_role)
    else:
        item = _check_or_preview(action, resolved_root, plugin_dir, present)
    return [_attach_rbac_notice(item, warning, fix)]
