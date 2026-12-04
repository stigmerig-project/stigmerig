"""Client-scanning installer and drift checker for bundled StigmeRig skills."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SKILL_PACKS: Dict[str, Tuple[str, ...]] = {
    "core": ("stigmerig",),
    "workflows": ("stigmerig-plan-review", "stigmerig-sprint-batch", "stigmerig-retro"),
    "all": ("stigmerig", "stigmerig-plan-review", "stigmerig-sprint-batch", "stigmerig-retro"),
}

INSTALLABLE_CLIENTS: Dict[str, Dict[str, Any]] = {
    "antigravity": {"rel_dir": ".agents/skills", "markers": (".agents",)},
    "claude": {"rel_dir": ".claude/skills", "markers": (".claude", "CLAUDE.md")},
}

DETECT_ONLY_CLIENTS: Dict[str, Tuple[str, ...]] = {
    "cursor": (".cursor", ".clinerules", ".clinerules_root"),
    "copilot": ("copilot-instructions.md", ".github/copilot-instructions.md"),
}

_STAMP_RE = re.compile(r"^<!--\s*stigmerig:skill\s+sha256=([0-9a-f]{16})\s+version=([^\s>]+)\s*-->$")
_FM_CLOSE_RE = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n", re.DOTALL)


def _is_link(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def _package_version() -> str:
    try:
        from stigmerig import __version__

        return str(__version__)
    except Exception:
        return "0.1.11"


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
    if scope == "user":
        base = Path.home().resolve()
    else:
        base = repo_root.resolve()
    rel = INSTALLABLE_CLIENTS[client]["rel_dir"]
    target = (base / rel).resolve()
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
    if path.exists() and not path.resolve().is_relative_to(root.resolve()):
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


def _inspect_one_skill(skill_root: Path, skill_name: str, version: str) -> Dict[str, Any]:
    """Inspect installed skill files against bundled package contents."""
    expected = _load_bundled_skill_files(skill_name)
    skill_dir = skill_root / skill_name
    _assert_safe_path(skill_dir, skill_root)
    if not skill_dir.exists():
        return {"skill": skill_name, "path": str(skill_dir), "status": "missing"}
    skill_md = skill_dir / "SKILL.md"
    _assert_safe_path(skill_md, skill_root)
    if not skill_md.is_file():
        return {"skill": skill_name, "path": str(skill_dir), "status": "modified"}

    md_status = _verify_stamped_markdown(skill_md.read_text(encoding="utf-8"), expected["SKILL.md"])
    if md_status != "ok":
        return {"skill": skill_name, "path": str(skill_dir), "status": md_status}

    for rel, raw_bytes in expected.items():
        if rel == "SKILL.md":
            continue
        dest = skill_dir / rel
        _assert_safe_path(dest, skill_root)
        if not dest.is_file():
            return {"skill": skill_name, "path": str(skill_dir), "status": "outdated"}
        if dest.read_bytes().replace(b"\r\n", b"\n") != raw_bytes.replace(b"\r\n", b"\n"):
            return {"skill": skill_name, "path": str(skill_dir), "status": "outdated"}
    return {"skill": skill_name, "path": str(skill_dir), "status": "ok", "version": version}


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
    results: List[Dict[str, Any]] = []
    blocked = False

    for client in clients:
        root_dir = _resolve_target_root(repo_root, client, scope)
        for skill in skills:
            state = _inspect_one_skill(root_dir, skill, version)
            status = state["status"]
            if mode == "preview":
                results.append({"client": client, "action": f"would_install({status})", **state})
                continue
            if status == "modified" and not force:
                blocked = True
                results.append({"client": client, "action": "blocked_modified", **state})
                continue
            if mode == "sync" and status == "ok" and not force:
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
    results = [
        {"client": c, **_inspect_one_skill(_resolve_target_root(repo_root, c, scope), s, version)}
        for c in clients
        for s in SKILL_PACKS[pack]
    ]
    all_ok = all(r["status"] == "ok" for r in results)
    return {"ok": all_ok, "mode": "check", "pack": pack, "scope": scope, "results": results}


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


def add_install_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig install` CLI parser."""
    p_inst = subparsers.add_parser("install", help="Scan clients and install or check bundled StigmeRig skills")
    p_inst.add_argument("--pack", default="core", choices=sorted(SKILL_PACKS), help="Skill pack (default: core)")
    p_inst.add_argument("--harness", default="auto", choices=["auto", "antigravity", "claude", "all"], help="Target client")
    p_inst.add_argument("--scope", default="project", choices=["project", "user"], help="Install scope (default: project)")
    p_inst.add_argument("--root", default=".", help="Project repository root (default: .)")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview scan and install plan without writing")
    p_inst.add_argument("--apply", action="store_true", help="Write skill files or execute uninstall")
    p_inst.add_argument("--sync", action="store_true", help="Upgrade unmodified managed skills")
    p_inst.add_argument("--check", action="store_true", help="Verify installed skill digests")
    p_inst.add_argument("--uninstall", action="store_true", help="Remove StigmeRig-managed skill directories")
    p_inst.add_argument("--force", action="store_true", help="Allow overwriting or removing locally modified skills")
    p_inst.add_argument("--json", action="store_true", help="Emit JSON output")
    return p_inst


def _print_install_text(res: Dict[str, Any]) -> None:
    for item in res.get("results", []):
        action = item.get("action") or item.get("status")
        print(f"[{action}] {item['client']}:{item['skill']} -> {item['path']}")
    for client, markers in res.get("pointer_suggestions", {}).items():
        print(f"[SUGGEST] Detected {client} ({', '.join(markers)}): add bounded StigmeRig ICM pointer block.")
    print(f"[{'PASS' if res['ok'] else 'FAIL'}] stigmerig install ({res['mode']})")


def run_install_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig install` safely without initializing databases."""
    root = Path(getattr(args, "root", ".")).resolve()
    if not root.is_dir():
        print(f"[ERROR] Root directory does not exist: {root}", file=sys.stderr)
        return 1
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
