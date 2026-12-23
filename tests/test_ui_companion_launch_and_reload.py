"""Tests for companion Full UI launcher and live deployment auto-reload."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

from stigmerig import cli, mcp_companion, ui_lifecycle, ui_server
from stigmerig.db import StigmeRigDB

UI_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui"
COMPANION_HTML = UI_DIR / "companion" / "companion.html"


def _req(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode("utf-8")


def test_companion_full_ui_launcher_and_static_invariants(tmp_path: Path, monkeypatch) -> None:
    rig_dir = tmp_path / "repo" / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    calls: list[tuple[str, bool]] = []

    def _fake_ensure(rd: Path, **kwargs):
        calls.append(("ensure", bool(kwargs.get("restart_if_stale"))))
        return {"ok": True, "url": "http://127.0.0.1:8799", "port": 8799}

    def _fake_open(url: str, app_window: bool = False) -> None:
        calls.append((f"open:{url}", app_window))

    monkeypatch.setattr(ui_lifecycle, "ensure_ui_running", _fake_ensure)
    monkeypatch.setattr(ui_lifecycle, "_open_ui_browser", _fake_open)

    rc, raw = mcp_companion.dispatch_companion_tool(
        "companion_state",
        {"ensure_ui": True, "open_browser": True, "restart_if_stale": True},
        rig_dir,
    )
    assert rc == 0
    payload = json.loads(raw)
    assert payload["ui_running"] is True
    assert payload["ui_url"] == "http://127.0.0.1:8799"
    assert calls == [("ensure", True), ("open:http://127.0.0.1:8799", False)]

    html = COMPANION_HTML.read_text(encoding="utf-8")
    assert "Full UI" in html
    assert "ui/open-link" in html
    assert "ensure_ui" in html
    assert "http://" not in html and "https://" not in html
    assert "localStorage" not in html
    for bad in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML"):
        assert bad not in html


def test_ui_server_build_stamps_cache_control_and_restart_guard(tmp_path: Path) -> None:
    rig_dir = tmp_path / "srv" / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    srv = ui_server.create_ui_server(rig_dir=rig_dir, port=0)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        code, hdrs, _ = _req(f"{base}/shell.js")
        assert code == 200 and hdrs.get("cache-control") == "no-cache"

        _, _, hbody = _req(f"{base}/api/health")
        health = json.loads(hbody)
        assert health["ui_build_id"] and health["server_build_id"] and health["started_at"]
        assert health["restart_required"] is False

        _, _, sbody = _req(f"{base}/api/session")
        ses = json.loads(sbody)
        assert ses["ui_build_id"] == health["ui_build_id"]
        assert ses["server_build_id"] == health["server_build_id"]
        assert ses["capabilities"]["self_restart"] is False

        code_r, _, _ = _req(
            f"{base}/api/restart",
            method="POST",
            headers={
                "Origin": base,
                "Content-Type": "application/json",
                "X-CSRF-Token": srv.csrf_token,
            },
            body=b"{}",
        )
        assert code_r == 403
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)


def test_snapshot_detects_ui_build_change_and_stale_restart(tmp_path: Path, monkeypatch) -> None:
    ui_copy = tmp_path / "ui"
    ui_copy.mkdir()
    asset = ui_copy / "shell.js"
    asset.write_text("export const v = 1;\n", encoding="utf-8")
    rig_dir = tmp_path / "rig" / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)

    with rig.get_queue_conn() as conn:
        s1 = ui_server.compute_board_snapshot(conn, rig_dir, {}, ui_dir=ui_copy, server_build_id="abc", started_at="t1")
        asset.write_text("export const v = 222;\n", encoding="utf-8")
        s2 = ui_server.compute_board_snapshot(conn, rig_dir, {}, ui_dir=ui_copy, server_build_id="abc", started_at="t1")
    assert s1["ui_build_id"] != s2["ui_build_id"]
    assert s1["version"] != s2["version"]

    assert ui_lifecycle._is_existing_instance_stale({"version": "0.14.0"}) is True
    assert ui_lifecycle._is_existing_instance_stale({"version": "0.0.1", "server_build_id": "abc"}) is True
    assert ui_lifecycle._is_existing_instance_stale({"restart_required": True, "server_build_id": "abc"}) is True

    events: list[str] = []
    alive = {"on": True}
    monkeypatch.setattr(ui_lifecycle, "_check_existing_instance", lambda _rd: {"ok": True, "port": 8788, "version": "0.14.0"} if alive["on"] else None)
    monkeypatch.setattr(ui_lifecycle, "stop_ui_server", lambda _rd: (alive.update(on=False), events.append("stop"), {"ok": True, "stopped": True})[2])
    monkeypatch.setattr(ui_lifecycle, "_select_available_port", lambda _rd, pref, **_kw: pref or 8788)
    monkeypatch.setattr(ui_lifecycle, "_spawn_and_wait_ui", lambda _rd, p, _f: events.append(f"spawn:{p}") or {"ok": True, "port": p, "url": f"http://127.0.0.1:{p}"})
    res = ui_lifecycle.ensure_ui_running(rig_dir)
    assert res["ok"] is True and events == ["stop", "spawn:8788"]

    alive["on"] = True
    assert cli.main(["ui", "restart", "--rig-dir", str(rig_dir), "--json"]) == 0


def test_plugin_contract_exports_and_restart_method() -> None:
    if node := shutil.which("node"):
        proc = subprocess.run(
            [
                node,
                "--input-type=module",
                "-e",
                "const m = await import('./src/stigmerig/ui/shared/plugin_contract.js');"
                "const k = Object.keys(m).sort().join(',');"
                "if (k !== 'DataStore,DensityBridge,SafeDOM,ThemeBridge,ViewRegistry,WidgetRegistry') process.exit(2);"
                "const s = new m.DataStore();"
                "if (typeof s.requestServerRestart !== 'function') process.exit(3);"
                "if (!s.state.updateState || s.state.updateState.available !== false) process.exit(4);",
            ],
            cwd=str(UI_DIR.parents[2]),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr
