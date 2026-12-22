"""Hermetic tests for Layer 2 OS shortcuts and --ensure --open --app-window."""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import pytest

from stigmerig import ui_lifecycle, ui_shortcut


def test_ensure_allows_app_window_and_forwards_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ui_lifecycle.add_ui_parser(sub)
    args = parser.parse_args(["ui", "--ensure", "--open", "--app-window", "--rig-dir", str(tmp_path / ".stigmerig")])
    assert ui_lifecycle._validate_ui_args(args) is None

    seen: list[tuple[str, bool]] = []
    monkeypatch.setattr(
        ui_lifecycle,
        "ensure_ui_running",
        lambda *a, **k: {"ok": True, "already_running": True, "port": 8765, "url": "http://127.0.0.1:8765"},
    )
    monkeypatch.setattr(ui_lifecycle, "_open_ui_browser", lambda url, app_win: seen.append((url, app_win)))
    rc = ui_lifecycle.run_ui_command(args)
    assert rc == 0
    assert seen == [("http://127.0.0.1:8765", True)]


def test_shortcut_preview_and_platform_writers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = tmp_path / "proj" / ".stigmerig"
    rig.mkdir(parents=True)
    out_dir = tmp_path / "apps"
    out_dir.mkdir()

    # Dry-run preview writes nothing
    prev = ui_shortcut.install_ui_shortcut(
        rig, apply=False, opts={"platform_name": "posix", "target_dir": out_dir}
    )
    assert prev["ok"] is True and prev["mode"] == "preview"
    assert not (out_dir / "stigmerig.desktop").exists()

    # Linux .desktop
    lin = ui_shortcut.install_ui_shortcut(
        rig, apply=True, opts={"platform_name": "posix", "target_dir": out_dir}
    )
    assert lin["ok"] is True
    desk = (out_dir / "stigmerig.desktop").read_text(encoding="utf-8")
    assert "--ensure" in desk and "--app-window" in desk and "Terminal=false" in desk

    # macOS .app bundle
    mac_dir = tmp_path / "mac"
    mac = ui_shortcut.install_ui_shortcut(
        rig, apply=True, opts={"platform_name": "darwin", "target_dir": mac_dir}
    )
    assert mac["ok"] is True
    plist = mac_dir / "StigmeRig.app" / "Contents" / "Info.plist"
    launcher = mac_dir / "StigmeRig.app" / "Contents" / "MacOS" / "stigmerig-launcher"
    assert plist.is_file() and launcher.is_file()
    assert "--app-window" in launcher.read_text(encoding="utf-8")

    # Windows .lnk env-var invocation (mock subprocess.run)
    captured: list[dict] = []

    def _fake_run(cmd, env=None, check=False, capture_output=False, text=False):
        captured.append({"cmd": cmd, "env": dict(env or {})})
        Path(env["STIGMERIG_LNK_PATH"]).write_bytes(b"lnk")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ui_shortcut.subprocess, "run", _fake_run)
    win_dir = tmp_path / "win"
    win = ui_shortcut.install_ui_shortcut(
        rig, apply=True, opts={"platform_name": "nt", "target_dir": win_dir}
    )
    assert win["ok"] is True
    assert len(captured) == 1
    assert "--app-window" in captured[0]["env"]["STIGMERIG_LNK_ARGS"]
    assert captured[0]["env"]["STIGMERIG_LNK_PATH"].endswith("StigmeRig.lnk")

    # Uninstall preview + apply
    uprev = ui_shortcut.uninstall_ui_shortcut(apply=False, target_dir=out_dir, platform_name="posix")
    assert len(uprev["paths"]) == 1
    uapp = ui_shortcut.uninstall_ui_shortcut(apply=True, target_dir=out_dir, platform_name="posix")
    assert len(uapp["removed"]) == 1
    assert not (out_dir / "stigmerig.desktop").exists()


def test_shortcut_sentinel_and_symlink_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = tmp_path / "secret" / ".stigmerig"
    rig.mkdir(parents=True)
    (rig.parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("airgap", encoding="utf-8")
    blocked = ui_shortcut.install_ui_shortcut(rig, apply=False, opts={"platform_name": "posix", "target_dir": tmp_path})
    assert blocked["ok"] is False and "sentinel" in blocked["error"].lower()

    clean_rig = tmp_path / "clean" / ".stigmerig"
    clean_rig.mkdir(parents=True)
    desk = tmp_path / "stigmerig.desktop"
    monkeypatch.setattr(ui_shortcut, "_is_link", lambda p: Path(p) == desk)
    with pytest.raises(ValueError, match="symlink or junction"):
        ui_shortcut.install_ui_shortcut(clean_rig, apply=False, opts={"platform_name": "posix", "target_dir": tmp_path})
