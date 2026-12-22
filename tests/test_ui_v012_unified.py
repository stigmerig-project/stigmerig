"""Hermetic tests for StigmeRig v0.12.0 unified control plane."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading

import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.ui_federation import validate_federate_rig_dir
from stigmerig.ui_server import create_ui_server

UI_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui"


def _req(port: int, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
    hdrs = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    if method == "POST" and body is not None:
        hdrs.setdefault("Origin", f"http://127.0.0.1:{port}")
        hdrs.setdefault("Content-Type", "application/json")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def test_sse_ticket_single_use_and_legacy_token_rejected(tmp_path: Path) -> None:
    p1 = tmp_path / "alpha" / ".stigmerig"
    StigmeRigDB(rig_dir=p1).init_rig(scaffold_icm=False)
    srv = create_ui_server(rig_dir=p1, port=0)
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        _, _, raw = _req(port, "GET", "/api/session")
        csrf = json.loads(raw)["csrf_token"]
        assert _req(port, "POST", "/api/sse-ticket", b"{}")[0] == 403
        st, _, t_raw = _req(port, "POST", "/api/sse-ticket", b"{}", {"X-CSRF-Token": csrf})
        payload = json.loads(t_raw)
        assert st == 200 and payload["ttl_sec"] == 30 and payload["ticket"]
        ticket = payload["ticket"]
        assert _req(port, "GET", f"/api/events/stream?once=1&token={csrf}")[0] == 403
        assert _req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}")[0] == 200
        assert _req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}")[0] == 403
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)


def test_federation_projects_epics_etag_and_sentinel_guard(tmp_path: Path) -> None:
    p1 = tmp_path / "proj-a" / ".stigmerig"
    p2 = tmp_path / "proj-b" / ".stigmerig"
    ps = tmp_path / "secret" / ".stigmerig"
    db1 = StigmeRigDB(rig_dir=p1)
    db1.init_rig(scaffold_icm=False)
    StigmeRigDB(rig_dir=p2).init_rig(scaffold_icm=False)
    StigmeRigDB(rig_dir=ps).init_rig(scaffold_icm=False)
    (ps.parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("airgap", encoding="utf-8")
    with pytest.raises(PermissionError):
        validate_federate_rig_dir(ps)

    db1.create_task(title="Epic A", tags="epic", task_id="EPC-A")
    db1.create_task(title="Task A1", parent_id="EPC-A", task_id="TSK-A1")

    srv = create_ui_server(rig_dir=p1, port=0, federate_rigs=[p2])
    port = srv.server_address[1]
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        st_p, hdr_p, raw_p = _req(port, "GET", "/api/projects")
        assert st_p == 200 and len(json.loads(raw_p)["projects"]) == 2
        assert _req(port, "GET", "/api/projects", headers={"If-None-Match": hdr_p["etag"]})[0] == 304
        st_e, hdr_e, raw_e = _req(port, "GET", "/api/epics")
        epics = json.loads(raw_e)["epics"]
        assert st_e == 200 and len(epics) == 1 and epics[0]["total"] == 1
        assert _req(port, "GET", "/api/epics", headers={"If-None-Match": hdr_e["etag"]})[0] == 304
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)


def test_cli_federate_guards() -> None:
    bad = subprocess.run(
        [sys.executable, "-m", "stigmerig", "ui", "status", "--federate", "x", "--json"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["ok"] is False


def test_modular_ui_static_security_and_plugin_contract() -> None:
    for gone in ("app.js", "inspector.js", "compliance.js"):
        assert not (UI_DIR / gone).exists()
    bad_tokens = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML")
    for js in sorted(UI_DIR.rglob("*.js")):
        raw = js.read_text(encoding="utf-8")
        for tok in bad_tokens:
            assert tok not in raw, f"{tok} found in {js}"
    css = (UI_DIR / "style.css").read_text(encoding="utf-8")
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b", css)
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html
    if node := shutil.which("node"):
        proc = subprocess.run(
            [
                node,
                "--input-type=module",
                "-e",
                "const m = await import('./src/stigmerig/ui/shared/plugin_contract.js');"
                "const k = Object.keys(m).sort();"
                "if (k.join(',') !== 'DataStore,DensityBridge,SafeDOM,ThemeBridge,ViewRegistry,WidgetRegistry') process.exit(2);"
                "if (m.SafeDOM._isSafeHref('javascript:alert(1)')) process.exit(3);"
                "if (m.SafeDOM._isSafeHref('data:text/html,x')) process.exit(4);"
                "if (m.SafeDOM._isSafeHref('//evil.com')) process.exit(5);"
                "if (!m.SafeDOM._isSafeHref('https://example.com')) process.exit(6);"
                "if (!m.SafeDOM._isSafeHref('/api/tasks')) process.exit(7);",
            ],
            cwd=str(UI_DIR.parents[2]),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr
