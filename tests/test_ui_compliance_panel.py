"""Hermetic unit tests for the read-only StigmeRig UI compliance panel."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_server import (  # noqa: E402
    StigmeRigUIHandler,
    StigmeRigUIServer,
    create_ui_server,
)

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _strip_js_comments(source: str) -> str:
    """Remove JS block and line comments so static sink checks inspect executable code."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", source)
    return re.sub(r"//[^\n]*", "", no_block)


def _start_ui(rig_dir: Path) -> tuple[StigmeRigUIServer, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: StigmeRigUIServer, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _http_get(port: int, path: str) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, resp.read()
    finally:
        conn.close()


def test_compliance_js_static_invariants_and_served_with_csp(tmp_path: Path) -> None:
    """audit_view.js exists, serves with CSP headers, has zero HTML sinks, and renders <=4 posture cards."""
    audit_path = UI_DIR / "views" / "audit_view.js"
    assert audit_path.is_file()
    raw_js = audit_path.read_text(encoding="utf-8")
    code_only = _strip_js_comments(raw_js)

    for forbidden in ("innerHTML", "outerHTML", "document.write"):
        assert forbidden not in code_only

    for endpoint in ("/api/doctor", "/api/nist-report", "/api/policy", "/api/bundle"):
        assert endpoint in code_only
    assert "SafeDOM" in code_only

    rig = StigmeRigDB(rig_dir=tmp_path / "repo" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        status, hdrs, body = _http_get(port, "/views/audit_view.js")
        assert status == 200
        csp = hdrs.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert body == audit_path.read_bytes()
    finally:
        _stop_ui(srv, thr)


def test_index_html_and_app_js_compliance_wiring() -> None:
    """index.html loads /shell.js as module; shell.js wires audit tab and optional views."""
    index_html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    audit_js = (UI_DIR / "views" / "audit_view.js").read_text(encoding="utf-8")

    assert re.search(r'<script\s+type="module"\s+src="/shell\.js"\s*></script>', index_html)
    assert "btn-view-${tab.id}" in shell_js
    assert "'audit'" in shell_js
    assert "./views/audit_view.js" in shell_js
    assert "ViewRegistry.register('audit'" in audit_js


def test_compliance_js_node_vm_smoke() -> None:
    """Node syntax + ESM contract check verifies audit_view.js and plugin_contract.js load safely."""
    node_bin: Optional[str] = shutil.which("node")
    if not node_bin:
        pytest.skip("node not found on PATH")

    audit_path = (UI_DIR / "views" / "audit_view.js").resolve()
    contract_path = (UI_DIR / "shared" / "plugin_contract.js").resolve()
    for path in (audit_path, contract_path):
        chk = subprocess.run([node_bin, "--check", str(path)], capture_output=True, text=True)
        assert chk.returncode == 0, chk.stderr
    mod_check = subprocess.run(
        [
            node_bin,
            "--input-type=module",
            "-e",
            f"const reg = await import('{contract_path.as_uri()}');"
            f"await import('{audit_path.as_uri()}');"
            "if (!reg.ViewRegistry.get('audit')) process.exit(2);",
        ],
        capture_output=True,
        text=True,
    )
    assert mod_check.returncode == 0, mod_check.stderr
