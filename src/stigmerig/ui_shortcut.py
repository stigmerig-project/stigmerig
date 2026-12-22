"""Cross-platform zero-dependency OS shortcut installer for StigmeRig UI."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional

from stigmerig.safe_io import is_reparse_or_junction as _is_link

_SENTINEL_FILE = "DO_NOT_READ_UNLESS_REQUESTED.md"


def _check_sentinel_guard(rig_dir: Path, allow_sentinel: bool) -> Optional[str]:
    if allow_sentinel:
        return None
    for parent in (rig_dir, rig_dir.parent):
        if parent.is_dir() and (parent / _SENTINEL_FILE).exists():
            return f"Refusing UI startup in sentinel-guarded directory: {parent / _SENTINEL_FILE}"
    return None


def _resolve_pythonw_executable() -> str:
    exe = Path(sys.executable)
    if os.name == "nt":
        cand = exe.with_name("pythonw.exe")
        if cand.is_file():
            return str(cand)
    return str(exe)

_SHORTCUT_STEM = "StigmeRig"
_PS_CREATE_LNK = (
    "$ws = New-Object -ComObject WScript.Shell; "
    "$sc = $ws.CreateShortcut($env:STIGMERIG_LNK_PATH); "
    "$sc.TargetPath = $env:STIGMERIG_LNK_TARGET; "
    "$sc.Arguments = $env:STIGMERIG_LNK_ARGS; "
    "$sc.WorkingDirectory = $env:STIGMERIG_LNK_CWD; "
    "$sc.Description = $env:STIGMERIG_LNK_DESC; "
    "if ($env:STIGMERIG_LNK_ICON) { $sc.IconLocation = $env:STIGMERIG_LNK_ICON }; "
    "$sc.Save()"
)


def _normalize_platform(platform_name: Optional[str]) -> str:
    if platform_name:
        return platform_name.lower()
    if os.name == "nt":
        return "nt"
    if sys.platform == "darwin":
        return "darwin"
    return "posix"


def _resolve_icon_path(plat: str) -> Path:
    ui_dir = Path(__file__).resolve().parent / "ui"
    if plat == "nt":
        ico = ui_dir / "stigmerig.ico"
        if ico.is_file():
            return ico
    return ui_dir / "favicon.svg"


def _build_launch_args(rig_dir: Path, federate_rigs: tuple[Path, ...]) -> List[str]:
    args = ["-m", "stigmerig", "ui", "--ensure", "--open", "--app-window", "--rig-dir", str(rig_dir)]
    for fed in federate_rigs:
        args.extend(["--federate", str(fed)])
    return args


def _windows_args_string(args: List[str]) -> str:
    return subprocess.list2cmdline(args)


def _ensure_not_link(path: Path) -> None:
    if _is_link(path) or _is_link(path.parent):
        raise ValueError(f"Refusing symlink or junction shortcut path: {path}")


def _shortcut_targets(plat: str, desktop: bool, target_dir: Optional[Path]) -> List[Path]:
    if plat == "nt":
        if target_dir is not None:
            paths = [target_dir / f"{_SHORTCUT_STEM}.lnk"]
        else:
            appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
            paths = [Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / f"{_SHORTCUT_STEM}.lnk"]
        if desktop:
            paths.append(Path.home() / "Desktop" / f"{_SHORTCUT_STEM}.lnk")
        return paths
    if plat == "darwin":
        base = target_dir if target_dir is not None else (Path.home() / "Applications")
        return [base / f"{_SHORTCUT_STEM}.app"]
    base = target_dir if target_dir is not None else (Path.home() / ".local" / "share" / "applications")
    return [base / "stigmerig.desktop"]


def _write_windows_shortcut(lnk_path: Path, rig_dir: Path, federate_rigs: tuple[Path, ...]) -> None:
    _ensure_not_link(lnk_path)
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
    env = dict(os.environ)
    env["STIGMERIG_LNK_PATH"] = str(lnk_path)
    env["STIGMERIG_LNK_TARGET"] = _resolve_pythonw_executable()
    env["STIGMERIG_LNK_ARGS"] = _windows_args_string(_build_launch_args(rig_dir, federate_rigs))
    env["STIGMERIG_LNK_CWD"] = str(rig_dir.parent)
    env["STIGMERIG_LNK_DESC"] = "StigmeRig Control Plane"
    icon = _resolve_icon_path("nt")
    env["STIGMERIG_LNK_ICON"] = f"{icon},0" if icon.is_file() else ""
    subprocess.run(
        [ps_exe, "-NoProfile", "-NonInteractive", "-Command", _PS_CREATE_LNK],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def _write_macos_app(app_path: Path, rig_dir: Path, federate_rigs: tuple[Path, ...]) -> None:
    _ensure_not_link(app_path)
    macos_dir = app_path / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    exe = shlex.quote(_resolve_pythonw_executable())
    arg_str = " ".join(shlex.quote(a) for a in _build_launch_args(rig_dir, federate_rigs))
    launcher = macos_dir / "stigmerig-launcher"
    launcher.write_text(f"#!/bin/sh\nexec {exe} {arg_str}\n", encoding="utf-8", newline="\n")
    launcher.chmod(0o755)
    plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        '  <key>CFBundleName</key><string>StigmeRig</string>\n'
        '  <key>CFBundleIdentifier</key><string>dev.stigmerig.controlplane</string>\n'
        '  <key>CFBundleExecutable</key><string>stigmerig-launcher</string>\n'
        '  <key>CFBundlePackageType</key><string>APPL</string>\n'
        '</dict></plist>\n'
    )
    (app_path / "Contents" / "Info.plist").write_text(plist, encoding="utf-8", newline="\n")


def _write_linux_desktop(desk_path: Path, rig_dir: Path, federate_rigs: tuple[Path, ...]) -> None:
    _ensure_not_link(desk_path)
    desk_path.parent.mkdir(parents=True, exist_ok=True)
    exe = shlex.quote(_resolve_pythonw_executable())
    arg_str = " ".join(shlex.quote(a) for a in _build_launch_args(rig_dir, federate_rigs))
    icon = _resolve_icon_path("posix")
    body = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=StigmeRig\n"
        "Comment=Local-first multi-agent control plane\n"
        f"Exec={exe} {arg_str}\n"
        f"Icon={icon}\n"
        "Terminal=false\n"
        "Categories=Development;Utility;\n"
        "StartupWMClass=stigmerig\n"
    )
    desk_path.write_text(body, encoding="utf-8", newline="\n")


def install_ui_shortcut(
    rig_dir: Path,
    *,
    apply: bool = False,
    desktop: bool = False,
    allow_sentinel: bool = False,
    federate_rigs: tuple[Path, ...] = (),
    opts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Preview or install an OS launcher shortcut for the chromeless StigmeRig UI."""
    resolved_rig = rig_dir.resolve()
    if guard_err := _check_sentinel_guard(resolved_rig, allow_sentinel):
        return {"ok": False, "error": guard_err}
    cfg = opts or {}
    plat = _normalize_platform(cfg.get("platform_name"))
    target_dir = Path(cfg["target_dir"]) if cfg.get("target_dir") is not None else None
    paths = _shortcut_targets(plat, desktop, target_dir)
    for p in paths:
        _ensure_not_link(p)
    if not apply:
        return {
            "ok": True,
            "mode": "preview",
            "platform": plat,
            "paths": [str(p) for p in paths],
            "args": _build_launch_args(resolved_rig, federate_rigs),
        }
    for p in paths:
        if plat == "nt":
            _write_windows_shortcut(p, resolved_rig, federate_rigs)
        elif plat == "darwin":
            _write_macos_app(p, resolved_rig, federate_rigs)
        else:
            _write_linux_desktop(p, resolved_rig, federate_rigs)
    return {
        "ok": True,
        "mode": "apply",
        "platform": plat,
        "paths": [str(p) for p in paths],
        "args": _build_launch_args(resolved_rig, federate_rigs),
    }


def uninstall_ui_shortcut(
    *,
    apply: bool = False,
    desktop: bool = False,
    target_dir: Optional[Path] = None,
    platform_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Preview or remove installed StigmeRig OS launcher shortcuts."""
    plat = _normalize_platform(platform_name)
    paths = _shortcut_targets(plat, desktop, target_dir)
    existing = [p for p in paths if p.exists()]
    if not apply:
        return {
            "ok": True,
            "mode": "preview",
            "platform": plat,
            "paths": [str(p) for p in existing],
        }
    removed: List[str] = []
    for p in existing:
        _ensure_not_link(p)
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink(missing_ok=True)
        removed.append(str(p))
    return {"ok": True, "mode": "apply", "platform": plat, "removed": removed}
