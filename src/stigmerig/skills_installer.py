"""Client-scanning installer and drift checker for bundled StigmeRig skills."""

from __future__ import annotations

import argparse
import builtins
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from stigmerig.safe_io import is_reparse_or_junction as _is_link

SKILL_PACKS: Dict[str, Tuple[str, ...]] = {
    "core": ("stigmerig",),
    "workflows": ("stigmerig-plan-review", "stigmerig-sprint-batch", "stigmerig-retro", "stigmerig-pushback"),
    "all": ("stigmerig", "stigmerig-plan-review", "stigmerig-sprint-batch", "stigmerig-retro", "stigmerig-pushback"),
}

INSTALLABLE_CLIENTS: Dict[str, Dict[str, Any]] = {
    "antigravity": {"rel_dir": ".agents/skills", "markers": (".agents",)},
    "claude": {"rel_dir": ".claude/skills", "markers": (".claude", "CLAUDE.md")},
}

DETECT_ONLY_CLIENTS: Dict[str, Tuple[str, ...]] = {
    "cursor": (".cursor", ".clinerules", ".clinerules_root"),
    "copilot": ("copilot-instructions.md", ".github/copilot-instructions.md"),
    "vscode": (".vscode",),
}

_UI_HOOK_KEY = "stigmerig-ui-ensure"
_UI_AUTOSTART_CMD_MARKER = "stigmerig ui --ensure"
HOOK_CLIENTS: Tuple[str, ...] = ("antigravity", "claude", "cursor")
_PRETOOL_HOOK_MARKER = "stigmerig-hook-v1"
_PRETOOL_CMD_PREFIX = "stigmerig hook pre-tool"

_STAMP_RE = re.compile(r"^<!--\s*stigmerig:skill\s+sha256=([0-9a-f]{16})\s+version=([^\s>]+)\s*-->$")
_FM_CLOSE_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n", re.DOTALL)


def _package_version() -> str:
    try:
        from stigmerig import __version__

        return str(__version__)
    except Exception:
        return "0.2.3"


def _sha256_16(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()[:16]


def _stamp_skill_markdown(raw_text: str, version: str) -> str:
    """Insert SHA-256 stamp immediately after closing YAML frontmatter delimiter."""
    fm_match = _FM_CLOSE_RE.match(raw_text)
    if not fm_match:
        raise ValueError("Bundled SKILL.md must start at byte 0 with YAML frontmatter")
    header = raw_text[: fm_match.end()].replace("\r\n", "\n")
    rest = raw_text[fm_match.end() :].replace("\r\n", "\n")
    lines = rest.splitlines(keepends=True)
    if lines and _STAMP_RE.match(lines[0].strip()):
        rest = "".join(lines[1:])
    digest = _sha256_16((header + rest).encode("utf-8"))
    stamp = f"<!-- stigmerig:skill sha256={digest} version={version} -->\n"
    return f"{header}{stamp}{rest}"


def _verify_stamped_markdown(text: str, expected_bytes: bytes) -> str:
    """Return 'ok', 'outdated', or 'modified' for an installed SKILL.md."""
    fm_match = _FM_CLOSE_RE.match(text)
    if not fm_match:
        return "modified"
    header = text[: fm_match.end()].replace("\r\n", "\n")
    rest = text[fm_match.end() :].replace("\r\n", "\n")
    lines = rest.splitlines(keepends=True)
    if not lines:
        return "modified"
    m = _STAMP_RE.match(lines[0].strip())
    if not m:
        return "modified"
    body = "".join(lines[1:])
    actual_sha = _sha256_16((header + body).encode("utf-8"))
    if actual_sha != m.group(1):
        return "modified"
    expected_sha = _sha256_16(expected_bytes)
    return "ok" if actual_sha == expected_sha else "outdated"


def _load_bundled_skill_files(skill_name: str) -> Dict[str, bytes]:
    """Read bundled skill files from package directory or importlib.resources."""
    pkg_dir = Path(__file__).resolve().parent / "skills" / skill_name
    if pkg_dir.is_dir():
        files = {
            p.relative_to(pkg_dir).as_posix(): p.read_bytes()
            for p in sorted(pkg_dir.rglob("*"))
            if p.is_file()
        }
        if files:
            return files
    raise FileNotFoundError(f"Bundled skill '{skill_name}' not found at {pkg_dir}")


def _resolve_target_root(repo_root: Path, client: str, scope: str) -> Path:
    """Resolve safe skill root directory for antigravity or claude."""
    base = Path.home().resolve() if scope == "user" else repo_root.resolve()
    rel = INSTALLABLE_CLIENTS[client]["rel_dir"]
    raw_target = base / rel
    check = raw_target
    while True:
        if _is_link(check):
            raise ValueError(f"Refusing symlink or junction skill root: {check}")
        if check == base or check.parent == check:
            break
        check = check.parent
    target = raw_target.resolve()
    if not target.is_relative_to(base):
        raise ValueError(f"Unsafe target directory outside {base}: {target}")
    return target


def _assert_safe_path(path: Path, root: Path) -> None:
    """Reject symlinks, junctions, and parent traversal outside root."""
    check = path
    while True:
        if _is_link(check):
            raise ValueError(f"Refusing symlink or junction path: {check}")
        if check == root or check.parent == check:
            break
        check = check.parent
    if not path.resolve(strict=False).is_relative_to(root.resolve()):
        raise ValueError(f"Path escapes target root {root}: {path}")


def scan_harnesses(repo_root: Path, scope: str = "project") -> Dict[str, Any]:
    """Detect installed agent client surfaces and pointer-only suggestions."""
    root = repo_root.resolve()
    installable: List[str] = []
    for client, spec in INSTALLABLE_CLIENTS.items():
        if scope == "user":
            if (Path.home() / spec["rel_dir"]).parent.exists():
                installable.append(client)
        elif any((root / marker).exists() for marker in spec["markers"]):
            installable.append(client)

    pointer_suggestions: Dict[str, List[str]] = {}
    if scope == "project":
        for client, markers in DETECT_ONLY_CLIENTS.items():
            found = [m for m in markers if (root / m).exists()]
            if found:
                pointer_suggestions[client] = found

    return {
        "repo_root": str(root),
        "scope": scope,
        "detected_installable": installable,
        "pointer_suggestions": pointer_suggestions,
        "recommended_icm": "Run `stigmerig init --sync-icm` or add bounded pointer block.",
    }


def _select_clients(scan: Dict[str, Any], harness: str, scope: str) -> List[str]:
    if harness == "all":
        return list(INSTALLABLE_CLIENTS.keys())
    if harness in INSTALLABLE_CLIENTS:
        return [harness]
    if harness != "auto":
        raise ValueError(f"Unsupported harness {harness!r}; choose auto, antigravity, claude, or all")
    detected = list(scan["detected_installable"])
    if detected:
        return detected
    return ["antigravity"] if scope == "project" else ["antigravity"]


def _extract_stamp_version(text: str) -> Optional[str]:
    """Extract stamped installed version string from a SKILL.md if present."""
    fm_match = _FM_CLOSE_RE.match(text)
    if not fm_match:
        return None
    rest = text[fm_match.end() :].replace("\r\n", "\n")
    lines = rest.splitlines()
    if not lines:
        return None
    m = _STAMP_RE.match(lines[0].strip())
    return m.group(2) if m else None


def _guard_skill_path(path: Path, skill_root: Path, root_verified: bool) -> None:
    """Reject symlink/junction targets and intermediate segments inside skill_root."""
    if not root_verified:
        _assert_safe_path(path, skill_root)
        return
    if ".." in path.parts:
        raise ValueError(f"Unsafe traversal segment in skill path: {path}")
    cur = path
    while cur != skill_root and cur.parent != cur:
        if _is_link(cur):
            raise ValueError(f"Refusing symlink or junction path: {cur}")
        cur = cur.parent
    if cur != skill_root:
        raise ValueError(f"Unsafe skill path outside root: {path}")
    if _is_link(skill_root):
        raise ValueError(f"Refusing symlink or junction path: {skill_root}")


def _inspect_one_skill(
    skill_root: Path,
    skill_name: str,
    version: str,
    *,
    expected: Optional[Dict[str, bytes]] = None,
    root_verified: bool = False,
) -> Dict[str, Any]:
    """Inspect installed skill files against bundled package contents."""
    bundle = expected if expected is not None else _load_bundled_skill_files(skill_name)
    skill_dir = skill_root / skill_name
    _guard_skill_path(skill_dir, skill_root, root_verified)
    if not skill_dir.exists():
        return {"skill": skill_name, "path": str(skill_dir), "status": "missing", "installed_version": None, "bundled_version": version}
    skill_md = skill_dir / "SKILL.md"
    _guard_skill_path(skill_md, skill_root, root_verified)
    if not skill_md.is_file():
        return {"skill": skill_name, "path": str(skill_dir), "status": "modified", "installed_version": None, "bundled_version": version}

    raw_md = skill_md.read_text(encoding="utf-8")
    installed_ver = _extract_stamp_version(raw_md)
    md_status = _verify_stamped_markdown(raw_md, bundle["SKILL.md"])
    if md_status != "ok":
        return {"skill": skill_name, "path": str(skill_dir), "status": md_status, "installed_version": installed_ver, "bundled_version": version}

    for rel, raw_bytes in bundle.items():
        if rel == "SKILL.md":
            continue
        dest = skill_dir / rel
        _guard_skill_path(dest, skill_root, root_verified)
        if not dest.is_file() or dest.read_bytes().replace(b"\r\n", b"\n") != raw_bytes.replace(b"\r\n", b"\n"):
            return {"skill": skill_name, "path": str(skill_dir), "status": "outdated", "installed_version": installed_ver, "bundled_version": version}
    return {"skill": skill_name, "path": str(skill_dir), "status": "ok", "version": version, "installed_version": installed_ver or version, "bundled_version": version}


def _write_one_skill(skill_root: Path, skill_name: str, version: str) -> List[str]:
    """Write stamped SKILL.md and companion files under skill_root."""
    expected = _load_bundled_skill_files(skill_name)
    skill_dir = skill_root / skill_name
    _assert_safe_path(skill_dir, skill_root)
    written: List[str] = []
    for rel, raw_bytes in expected.items():
        dest = skill_dir / rel
        _assert_safe_path(dest, skill_root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if rel == "SKILL.md":
            stamped = _stamp_skill_markdown(raw_bytes.decode("utf-8"), version)
            dest.write_text(stamped, encoding="utf-8", newline="\n")
        else:
            dest.write_bytes(raw_bytes)
        written.append(str(dest))
    return written


def install_skills(
    repo_root: Path,
    pack: str = "core",
    harness: str = "auto",
    scope: str = "project",
    *,
    mode: str = "preview",
    force: bool = False,
) -> Dict[str, Any]:
    """Preview, install, or sync StigmeRig skills into selected client directories."""
    if pack not in SKILL_PACKS:
        raise ValueError(f"Unknown pack {pack!r}")
    if mode not in {"preview", "apply", "sync"}:
        raise ValueError(f"Unknown install mode {mode!r}")
    scan = scan_harnesses(repo_root, scope=scope)
    clients = _select_clients(scan, harness, scope)
    version = _package_version()
    skills = SKILL_PACKS[pack]
    bundles = {s: _load_bundled_skill_files(s) for s in skills}
    results: List[Dict[str, Any]] = []
    blocked = False

    for client in clients:
        root_dir = _resolve_target_root(repo_root, client, scope)
        for skill in skills:
            state = _inspect_one_skill(root_dir, skill, version, expected=bundles[skill], root_verified=True)
            status = state["status"]
            version_drift = status == "ok" and state.get("installed_version") != version
            if mode == "preview":
                label = "version_drift" if version_drift else status
                results.append({"client": client, "action": f"would_install({label})", **state})
                continue
            if status == "modified" and not force:
                blocked = True
                results.append({"client": client, "action": "blocked_modified", **state})
                continue
            if mode == "sync" and status == "ok" and not version_drift and not force:
                results.append({"client": client, "action": "unchanged", **state})
                continue
            files = _write_one_skill(root_dir, skill, version)
            results.append({"client": client, "action": "installed", "files": files, **state})

    return {
        "ok": not blocked,
        "mode": mode,
        "pack": pack,
        "scope": scope,
        "clients": clients,
        "pointer_suggestions": scan["pointer_suggestions"],
        "results": results,
    }


def check_installed_skills(
    repo_root: Path,
    pack: str = "all",
    harness: str = "auto",
    scope: str = "project",
) -> Dict[str, Any]:
    """Verify installed skills match bundled versions without modifying files."""
    if pack not in SKILL_PACKS:
        raise ValueError(f"Unknown pack {pack!r}")
    scan = scan_harnesses(repo_root, scope=scope)
    clients = _select_clients(scan, harness, scope)
    version = _package_version()
    skills = SKILL_PACKS[pack]
    bundles = {s: _load_bundled_skill_files(s) for s in skills}
    results: List[Dict[str, Any]] = []
    for c in clients:
        root_dir = _resolve_target_root(repo_root, c, scope)
        for s in skills:
            results.append({"client": c, **_inspect_one_skill(root_dir, s, version, expected=bundles[s], root_verified=True)})
    all_ok = all(r["status"] == "ok" for r in results)
    version_drift_count = sum(
        1
        for r in results
        if r["status"] != "missing" and r.get("installed_version") not in (None, version)
    )
    return {"ok": all_ok, "mode": "check", "pack": pack, "scope": scope, "version_drift_count": version_drift_count, "results": results}


def summarize_installed_skills(
    repo_root: Path,
    pack: str = "all",
    harness: str = "auto",
    scope: str = "project",
) -> Dict[str, Any]:
    """Return read-only version and drift counts for installed StigmeRig skills."""
    check = check_installed_skills(repo_root, pack=pack, harness=harness, scope=scope)
    bundled_ver = _package_version()
    results = check["results"]
    counts = {"ok": 0, "outdated": 0, "modified": 0, "missing": 0}
    drift_versions: set[str] = set()
    version_drift = 0
    clients: set[str] = set()
    for row in results:
        clients.add(str(row.get("client") or ""))
        st = str(row.get("status") or "missing")
        if st in counts:
            counts[st] += 1
        iv = row.get("installed_version")
        if st != "missing" and isinstance(iv, str) and iv:
            drift_versions.add(iv)
            if iv != bundled_ver:
                version_drift += 1
    installed = counts["ok"] + counts["outdated"] + counts["modified"]
    return {
        "ok": bool(check["ok"]),
        "bundled_version": bundled_ver,
        "clients": sorted(c for c in clients if c),
        "total": len(results),
        "installed": installed,
        "ok_count": counts["ok"],
        "outdated_count": counts["outdated"],
        "modified_count": counts["modified"],
        "missing_count": counts["missing"],
        "version_drift_count": version_drift,
        "installed_versions": sorted(drift_versions),
        "results": results,
    }


def uninstall_skills(
    repo_root: Path,
    pack: str = "all",
    harness: str = "auto",
    scope: str = "project",
    *,
    apply: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    """Preview or remove StigmeRig-managed skill directories safely."""
    if pack not in SKILL_PACKS:
        raise ValueError(f"Unknown pack {pack!r}")
    scan = scan_harnesses(repo_root, scope=scope)
    clients = _select_clients(scan, harness, scope)
    version = _package_version()
    results: List[Dict[str, Any]] = []
    blocked = False
    for client in clients:
        root_dir = _resolve_target_root(repo_root, client, scope)
        for skill in SKILL_PACKS[pack]:
            state = _inspect_one_skill(root_dir, skill, version)
            if state["status"] == "missing":
                results.append({"client": client, "action": "absent", **state})
                continue
            if state["status"] == "modified" and not force:
                blocked = True
                results.append({"client": client, "action": "blocked_modified", **state})
                continue
            if apply:
                shutil.rmtree(Path(state["path"]))
                results.append({"client": client, "action": "removed", **state})
            else:
                results.append({"client": client, "action": "would_remove", **state})
    return {"ok": not blocked, "mode": "uninstall", "apply": apply, "results": results}


def _ui_hook_spec(client: str, scope: str) -> Optional[Tuple[Path, str]]:
    """Return target config path and command string for opt-in UI autostart."""
    if client == "antigravity":
        if scope == "user":
            return Path.home().resolve() / ".gemini" / "config" / "hooks.json", "python -m stigmerig ui --ensure --hook"
        return Path(".agents/hooks.json"), "python -m stigmerig ui --ensure --hook --rig-dir ../.stigmerig"
    if client == "claude":
        if scope == "user":
            return Path.home().resolve() / ".claude" / "settings.json", "python -m stigmerig ui --ensure --quiet"
        return Path(".claude/settings.local.json"), "python -m stigmerig ui --ensure --quiet --rig-dir .stigmerig"
    return None


def _load_hook_json(path: Path, safe_root: Path) -> Dict[str, Any]:
    """Load an existing JSON hook config safely, failing closed on invalid JSON."""
    _assert_safe_path(path, safe_root)
    if not path.exists():
        return {}
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        parsed = read_regular_nonlink_json(path)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Malformed JSON in hook config {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Hook config must be a JSON object: {path}")
    return parsed


def _has_ui_hook(data: Dict[str, Any], client: str) -> bool:
    if client == "antigravity":
        entry = data.get(_UI_HOOK_KEY)
        return isinstance(entry, dict) and isinstance(entry.get("SessionStart"), list)
    hooks = data.get("hooks")
    session_list = hooks.get("SessionStart") if isinstance(hooks, dict) else None
    if not isinstance(session_list, list):
        return False
    return any(
        isinstance(item, dict) and any(
            isinstance(h, dict) and _UI_AUTOSTART_CMD_MARKER in str(h.get("command") or "")
            for h in (item.get("hooks") or [])
        )
        for item in session_list
    )


def _merge_ui_hook_data(data: Dict[str, Any], client: str, command: str) -> Dict[str, Any]:
    out = dict(data)
    if client == "antigravity":
        out[_UI_HOOK_KEY] = {"SessionStart": [{"type": "command", "command": command, "timeout": 5}]}
        return out
    hooks = dict(out.get("hooks") or {}) if isinstance(out.get("hooks"), dict) else {}
    existing = [x for x in (hooks.get("SessionStart") or []) if isinstance(x, dict)]
    cleaned = [
        item for item in existing
        if not any(isinstance(h, dict) and _UI_AUTOSTART_CMD_MARKER in str(h.get("command") or "") for h in (item.get("hooks") or []))
    ]
    cleaned.append({"matcher": "", "hooks": [{"type": "command", "command": command}]})
    hooks["SessionStart"] = cleaned
    out["hooks"] = hooks
    return out


def _strip_ui_hook_data(data: Dict[str, Any], client: str) -> Tuple[Dict[str, Any], bool]:
    out = dict(data)
    if client == "antigravity":
        removed = _UI_HOOK_KEY in out
        out.pop(_UI_HOOK_KEY, None)
        return out, removed
    hooks = dict(out.get("hooks") or {}) if isinstance(out.get("hooks"), dict) else {}
    session_list = hooks.get("SessionStart")
    if not isinstance(session_list, list):
        return out, False
    kept = [
        item for item in session_list
        if not (isinstance(item, dict) and any(isinstance(h, dict) and _UI_AUTOSTART_CMD_MARKER in str(h.get("command") or "") for h in (item.get("hooks") or [])))
    ]
    if len(kept) == len(session_list):
        return out, False
    if kept:
        hooks["SessionStart"] = kept
    else:
        hooks.pop("SessionStart", None)
    if hooks:
        out["hooks"] = hooks
    else:
        out.pop("hooks", None)
    return out, True


def _apply_single_hook_action(
    client: str,
    target: Path,
    base: Path,
    command: str,
    action: str,
) -> Dict[str, Any]:
    """Execute one inspect, preview, apply, or uninstall hook step for a client."""
    data = _load_hook_json(target, base)
    present = _has_ui_hook(data, client)
    if action in ("check", "preview"):
        item = {"client": client, "skill": _UI_HOOK_KEY, "path": str(target), "status": "ok" if present else "missing"}
        if action == "preview":
            item["action"] = "would_install_hook"
        return item
    if action == "uninstall_preview":
        return {"client": client, "skill": _UI_HOOK_KEY, "path": str(target), "status": "ok" if present else "missing", "action": "would_remove_hook" if present else "absent"}
    if action == "uninstall_apply":
        updated, removed = _strip_ui_hook_data(data, client)
        if removed and target.exists():
            target.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8", newline="\n")
        return {"client": client, "skill": _UI_HOOK_KEY, "path": str(target), "status": "removed" if removed else "absent", "action": "removed_hook" if removed else "absent"}
    merged = _merge_ui_hook_data(data, client, command)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {"client": client, "skill": _UI_HOOK_KEY, "path": str(target), "status": "ok", "action": "installed_hook"}


def _sync_ui_autostart_hooks(
    repo_root: Path,
    clients: Sequence[str],
    scope: str,
    *,
    action: str,
) -> List[Dict[str, Any]]:
    """Inspect, apply, check, or remove opt-in UI autostart SessionStart hooks."""
    base = Path.home().resolve() if scope == "user" else repo_root.resolve()
    items: List[Dict[str, Any]] = []
    for client in clients:
        spec = _ui_hook_spec(client, scope)
        if spec is None:
            continue
        rel_or_abs, command = spec
        target = rel_or_abs if rel_or_abs.is_absolute() else (base / rel_or_abs)
        items.append(_apply_single_hook_action(client, target, base, command, action))
    return items


def add_install_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig install` CLI parser."""
    p_inst = subparsers.add_parser("install", help="Scan clients and install or check bundled StigmeRig skills")
    p_inst.add_argument("--pack", default="core", choices=sorted(SKILL_PACKS), help="Skill pack (default: core)")
    p_inst.add_argument("--harness", default="auto", choices=["auto", "antigravity", "claude", "cursor", "all"], help="Target client")
    p_inst.add_argument("--scope", default="project", choices=["project", "user"], help="Install scope (default: project)")
    p_inst.add_argument("--root", default=".", help="Project repository root (default: .)")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview scan and install plan without writing")
    p_inst.add_argument("--apply", action="store_true", help="Write skill files or execute uninstall")
    p_inst.add_argument("--sync", action="store_true", help="Upgrade unmodified managed skills")
    p_inst.add_argument("--check", action="store_true", help="Verify installed skill digests")
    p_inst.add_argument("--uninstall", action="store_true", help="Remove StigmeRig-managed skill directories")
    p_inst.add_argument("--with-hooks", action="store_true", help="Opt-in: manage PreToolUse safety hooks for detected clients")
    p_inst.add_argument("--with-ui-autostart", action="store_true", help="Opt-in: manage SessionStart UI autostart hooks")
    p_inst.add_argument("--with-mcp-plugin", action="store_true", help="Opt-in: manage Antigravity MCP companion plugin")
    p_inst.add_argument("--mcp-role", default=None, help="Explicit STIGMERIG_MCP_ROLE written to plugin mcp_config.json")
    p_inst.add_argument("--target", default=None, help="Compiled client target (claude, antigravity, gemini, hermes, cursor, sep1865, mcp, all)")
    p_inst.add_argument("--verify", action="store_true", help="Verify on-disk compiled client configs against fresh IR compilation")
    p_inst.add_argument("--force", action="store_true", help="Allow overwriting or removing locally modified skills")
    p_inst.add_argument("--json", action="store_true", help="Emit JSON output")
    return p_inst


def _print_install_text(res: Dict[str, Any]) -> None:
    for item in res.get("results", []):
        action = item.get("action") or item.get("status")
        iv, bv = item.get("installed_version"), item.get("bundled_version")
        drift = f" @v{iv}!=v{bv}" if iv and bv and iv != bv and item.get("status") != "missing" else ""
        print(f"[{action}] {item['client']}:{item['skill']}{drift} -> {item['path']}")
        if item.get("warning"):
            print(f"[WARN] {item['warning']}")
        if item.get("fix"):
            print(f"Fix: {item['fix']}")
    for client, markers in res.get("pointer_suggestions", {}).items():
        hint = "add folderOpen task for 'python -m stigmerig ui --ensure --quiet'." if client == "vscode" else "add bounded StigmeRig ICM pointer block."
        print(f"[SUGGEST] Detected {client} ({', '.join(markers)}): {hint}")
    print(f"[{'PASS' if res['ok'] else 'FAIL'}] stigmerig install ({res['mode']})")


def _run_ui_hook_action(args: argparse.Namespace, root: Path, res: Dict[str, Any]) -> None:
    """Append opt-in UI autostart hook inspection or mutation results when enabled."""
    if not getattr(args, "with_ui_autostart", False):
        return
    scan = scan_harnesses(root, scope=args.scope)
    clients = _select_clients(scan, args.harness, args.scope)
    dry_run = bool(getattr(args, "dry_run", False))
    if getattr(args, "check", False):
        hook_items = _sync_ui_autostart_hooks(root, clients, args.scope, action="check")
        if any(it["status"] != "ok" for it in hook_items):
            res["ok"] = False
    elif getattr(args, "uninstall", False):
        act = "uninstall_apply" if (args.apply and not dry_run) else "uninstall_preview"
        hook_items = _sync_ui_autostart_hooks(root, clients, args.scope, action=act)
    elif (getattr(args, "apply", False) or getattr(args, "sync", False)) and not dry_run:
        hook_items = _sync_ui_autostart_hooks(root, clients, args.scope, action="apply")
    else:
        hook_items = _sync_ui_autostart_hooks(root, clients, args.scope, action="preview")
    res.setdefault("results", []).extend(hook_items)


def _run_mcp_plugin_action(args: argparse.Namespace, root: Path, res: Dict[str, Any]) -> None:
    """Append opt-in Antigravity MCP plugin inspection or mutation results."""
    if not getattr(args, "with_mcp_plugin", False):
        return
    from stigmerig.mcp_plugin import sync_mcp_plugin

    scan = scan_harnesses(root, scope=args.scope)
    clients = _select_clients(scan, args.harness, args.scope)
    dry_run = bool(getattr(args, "dry_run", False))
    mcp_role = getattr(args, "mcp_role", None)
    if getattr(args, "check", False):
        items = sync_mcp_plugin(root, clients, action="check", mcp_role=mcp_role)
        if any(it["status"] != "ok" for it in items):
            res["ok"] = False
    elif getattr(args, "uninstall", False):
        act = "uninstall_apply" if (args.apply and not dry_run) else "uninstall_preview"
        items = sync_mcp_plugin(root, clients, action=act)
    elif (getattr(args, "apply", False) or getattr(args, "sync", False)) and not dry_run:
        items = sync_mcp_plugin(root, clients, action="apply", mcp_role=mcp_role)
    else:
        items = sync_mcp_plugin(root, clients, action="preview", mcp_role=mcp_role)
    res.setdefault("results", []).extend(items)


def _print_compiled_install_text(res: Dict[str, Any]) -> None:
    targets = ", ".join(res.get("targets") or ())
    results = res.get("results") or []
    counts: Dict[str, int] = {}
    for row in results:
        key = str(row.get("status", "unknown"))
        counts[key] = counts.get(key, 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"
    print(f"[{'PASS' if res.get('ok') else 'FAIL'}] stigmerig install --target ({res.get('mode')}: {targets})")
    print(f"Airgap: {'ok' if res.get('airgap_ok') else 'blocked'} | Results: {summary}")
    if not res.get("ok") and results:
        first_err = next((r.get("error") for r in results if r.get("error")), None)
        if first_err:
            print(f"Error: {first_err}")


def _run_compiled_target_dispatch(args: argparse.Namespace, root: Path) -> int:
    """Handle `stigmerig install --target ...` with early-return isolation."""
    conflicts = [
        flag for flag, attr in (
            ("--with-ui-autostart", "with_ui_autostart"),
            ("--with-mcp-plugin", "with_mcp_plugin"),
            ("--check", "check"),
            ("--sync", "sync"),
            ("--uninstall", "uninstall"),
        ) if getattr(args, attr, False)
    ]
    if conflicts:
        msg = f"Cannot combine --target with: {', '.join(conflicts)}"
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": "conflicting_install_flags", "conflicts": conflicts, "message": msg}, indent=2))
        else:
            print(f"[ERROR] {msg}", file=sys.stderr)
        return 1
    from stigmerig.client_compiler import DeferredTargetError, run_compiled_install

    dry_run = bool(getattr(args, "dry_run", False) or not getattr(args, "apply", False))
    try:
        res = run_compiled_install(
            root,
            target=str(args.target),
            scope=str(getattr(args, "scope", "project")),
            dry_run=dry_run,
            verify=bool(getattr(args, "verify", False)),
            mcp_role=getattr(args, "mcp_role", None),
        )
    except DeferredTargetError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "code": exc.code, "error": exc.code, "message": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        _print_compiled_install_text(res)
    return 0 if res.get("ok") else 1


def _select_hook_clients(repo_root: Path, harness: str, scope: str) -> List[str]:
    """Select client harnesses eligible for PreToolUse hook management."""
    if harness == "all":
        return list(HOOK_CLIENTS)
    if harness in HOOK_CLIENTS:
        return [harness]
    if harness != "auto":
        raise ValueError(f"Unsupported hook harness {harness!r}")
    root = repo_root.resolve()
    detected: List[str] = []
    if scope == "user":
        home = Path.home().resolve()
        if (home / ".gemini" / "config").exists():
            detected.append("antigravity")
        if (home / ".claude").exists():
            detected.append("claude")
        if (home / ".cursor").exists():
            detected.append("cursor")
        return detected
    if (root / ".agents").exists():
        detected.append("antigravity")
    if (root / ".claude").exists() or (root / "CLAUDE.md").exists():
        detected.append("claude")
    if (root / ".cursor").exists():
        detected.append("cursor")
    return detected


def _pretool_hook_target(repo_root: Path, client: str, scope: str) -> Tuple[Path, Path]:
    """Resolve safe base and config file path for PreToolUse hook installation."""
    base = Path.home().resolve() if scope == "user" else repo_root.resolve()
    if client == "claude":
        rel = Path(".claude/settings.json")
    elif client == "antigravity":
        rel = Path(".agents/hooks.json") if scope == "project" else Path(".gemini/config/hooks.json")
    elif client == "cursor":
        rel = Path(".cursor/hooks.json")
    else:
        raise ValueError(f"Unsupported hook client {client!r}")
    target = base / rel
    _assert_safe_path(target, base)
    return base, target


def _is_stigmerig_pretool_entry(item: Any) -> bool:
    """Return True when a hook entry is managed by StigmeRig PreToolUse installer."""
    if not isinstance(item, dict):
        return False
    if str(item.get("managed_by") or "").startswith("stigmerig"):
        return True
    if _PRETOOL_CMD_PREFIX in str(item.get("command") or ""):
        return True
    nested = item.get("hooks")
    return isinstance(nested, list) and any(_is_stigmerig_pretool_entry(sub) for sub in nested)


def _merge_pretool_hook_data(data: Dict[str, Any], client: str) -> Dict[str, Any]:
    """Merge StigmeRig PreToolUse hook config idempotently while preserving user hooks."""
    out = dict(data)
    hooks = dict(out.get("hooks") or {}) if isinstance(out.get("hooks"), dict) else {}
    if client == "cursor":
        out["version"] = 1
        out["failClosed"] = True
        entry = {"command": f"{_PRETOOL_CMD_PREFIX} --client cursor", "managed_by": _PRETOOL_HOOK_MARKER}
        for ev in ("preToolUse", "beforeShellExecution", "beforeReadFile"):
            kept = [x for x in (hooks.get(ev) or []) if isinstance(x, dict) and not _is_stigmerig_pretool_entry(x)]
            kept.append(dict(entry))
            hooks[ev] = kept
        out["hooks"] = hooks
        return out
    kept = [x for x in (hooks.get("PreToolUse") or []) if isinstance(x, dict) and not _is_stigmerig_pretool_entry(x)]
    if client == "claude":
        kept.append({"matcher": "", "managed_by": _PRETOOL_HOOK_MARKER, "hooks": [{"type": "command", "command": f"{_PRETOOL_CMD_PREFIX} --client claude", "managed_by": _PRETOOL_HOOK_MARKER}]})
    else:
        kept.append({"type": "command", "command": f"{_PRETOOL_CMD_PREFIX} --client antigravity", "managed_by": _PRETOOL_HOOK_MARKER})
    hooks["PreToolUse"] = kept
    out["hooks"] = hooks
    return out


def _strip_pretool_hook_data(data: Dict[str, Any], client: str) -> Tuple[Dict[str, Any], bool]:
    """Remove only StigmeRig-managed PreToolUse entries, preserving user hooks."""
    out = dict(data)
    hooks = dict(out.get("hooks") or {}) if isinstance(out.get("hooks"), dict) else {}
    events = ("preToolUse", "beforeShellExecution", "beforeReadFile") if client == "cursor" else ("PreToolUse",)
    removed = False
    for ev in events:
        items = hooks.get(ev)
        if not isinstance(items, list):
            continue
        kept = [x for x in items if not _is_stigmerig_pretool_entry(x)]
        if len(kept) != len(items):
            removed = True
            if kept:
                hooks[ev] = kept
            else:
                hooks.pop(ev, None)
    if hooks:
        out["hooks"] = hooks
    elif "hooks" in out and client != "cursor":
        out.pop("hooks", None)
    elif client == "cursor" and "hooks" in out:
        out["hooks"] = hooks
    return out, removed


def _backup_hook_file(target: Path, base: Path) -> Optional[str]:
    """Write a timestamped backup next to an existing hook config file."""
    if not target.exists():
        return None
    _assert_safe_path(target, base)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak = target.with_name(f"{target.name}.{ts}.bak")
    if bak.exists():
        bak = target.with_name(f"{target.name}.{ts}.{os.getpid()}.bak")
    _assert_safe_path(bak, base)
    bak.write_bytes(target.read_bytes())
    return str(bak)


def _apply_pretool_hook_for_client(repo_root: Path, client: str, scope: str, mode: str) -> Dict[str, Any]:
    """Execute one preview, apply, or uninstall PreToolUse hook step for a client."""
    base, target = _pretool_hook_target(repo_root, client, scope)
    data = _load_hook_json(target, base)
    if mode in ("preview", "dry_run"):
        return {"client": client, "path": str(target), "action": "would_install_hook"}
    if mode == "uninstall_preview":
        return {"client": client, "path": str(target), "action": "would_remove_hook"}
    if mode == "uninstall_apply":
        updated, removed = _strip_pretool_hook_data(data, client)
        if removed and target.exists():
            bak = _backup_hook_file(target, base)
            target.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8", newline="\n")
            return {"client": client, "path": str(target), "action": "removed_hook", "backup": bak}
        return {"client": client, "path": str(target), "action": "absent"}
    merged = _merge_pretool_hook_data(data, client)
    bak = _backup_hook_file(target, base)
    target.parent.mkdir(parents=True, exist_ok=True)
    _assert_safe_path(target, base)
    target.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8", newline="\n")
    return {"client": client, "path": str(target), "action": "installed_hook", "backup": bak}


def _prompt_hook_install(client: str, target: Path) -> bool:
    """Prompt interactively for PreToolUse hook installation on a single client."""
    try:
        answer = builtins.input(f"Install StigmeRig PreToolUse hook for {client} at {target}? [y/N]: ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def install_pretool_hooks(
    repo_root: Path,
    harness: str = "auto",
    scope: str = "project",
    *,
    apply: bool = False,
    dry_run: bool = False,
    uninstall: bool = False,
) -> Dict[str, Any]:
    """Manage detect-and-ask PreToolUse safety hooks for Claude, Antigravity, and Cursor."""
    clients = _select_hook_clients(repo_root, harness, scope)
    hook_results: List[Dict[str, Any]] = []
    if uninstall:
        eff = "uninstall_apply" if (apply and not dry_run) else "uninstall_preview"
        for client in clients:
            hook_results.append(_apply_pretool_hook_for_client(repo_root, client, scope, eff))
        return {"ok": True, "mode": "uninstall", "harness": harness, "scope": scope, "clients": clients, "hook_results": hook_results}
    if apply and not dry_run:
        for client in clients:
            hook_results.append(_apply_pretool_hook_for_client(repo_root, client, scope, "apply"))
        return {"ok": True, "mode": "apply", "harness": harness, "scope": scope, "clients": clients, "hook_results": hook_results}
    if not dry_run and sys.stdin.isatty():
        for client in clients:
            _, target = _pretool_hook_target(repo_root, client, scope)
            if _prompt_hook_install(client, target):
                hook_results.append(_apply_pretool_hook_for_client(repo_root, client, scope, "apply"))
            else:
                hook_results.append({"client": client, "path": str(target), "action": "skipped_by_user"})
        return {"ok": True, "mode": "apply", "harness": harness, "scope": scope, "clients": clients, "hook_results": hook_results}
    for client in clients:
        hook_results.append(_apply_pretool_hook_for_client(repo_root, client, scope, "dry_run"))
    return {"ok": True, "mode": "dry_run", "harness": harness, "scope": scope, "clients": clients, "hook_results": hook_results}


def _run_hooks_install_dispatch(args: argparse.Namespace, root: Path) -> int:
    """Handle `stigmerig install --with-hooks` with safe defaults and JSON/text output."""
    try:
        res = install_pretool_hooks(
            root,
            harness=str(getattr(args, "harness", "auto")),
            scope=str(getattr(args, "scope", "project")),
            apply=bool(getattr(args, "apply", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            uninstall=bool(getattr(args, "uninstall", False)),
        )
    except (ValueError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        for row in res.get("hook_results", []):
            print(f"[{row['action']}] {row['client']} -> {row['path']}")
        print(f"[{'PASS' if res['ok'] else 'FAIL'}] stigmerig install --with-hooks ({res['mode']})")
    return 0 if res.get("ok") else 1


def run_install_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig install` safely without initializing databases."""
    root = Path(getattr(args, "root", ".")).resolve()
    if not root.is_dir():
        print(f"[ERROR] Root directory does not exist: {root}", file=sys.stderr)
        return 1
    if getattr(args, "target", None) is not None:
        return _run_compiled_target_dispatch(args, root)
    if getattr(args, "with_hooks", False):
        return _run_hooks_install_dispatch(args, root)
    try:
        if getattr(args, "check", False):
            res = check_installed_skills(root, pack=args.pack, harness=args.harness, scope=args.scope)
        elif getattr(args, "uninstall", False):
            res = uninstall_skills(root, pack=args.pack, harness=args.harness, scope=args.scope, apply=bool(args.apply and not args.dry_run), force=bool(args.force))
        else:
            dry_run = bool(getattr(args, "dry_run", False))
            if getattr(args, "sync", False) and not dry_run:
                mode = "sync"
            elif getattr(args, "apply", False) and not dry_run:
                mode = "apply"
            else:
                mode = "preview"
            res = install_skills(root, pack=args.pack, harness=args.harness, scope=args.scope, mode=mode, force=bool(args.force))
        _run_ui_hook_action(args, root, res)
        _run_mcp_plugin_action(args, root, res)
    except (ValueError, OSError) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        _print_install_text(res)
    return 0 if res["ok"] else 1
