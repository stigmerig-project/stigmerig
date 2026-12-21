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
    """compliance.js exists, serves with CSP headers, has zero HTML sinks, and enforces Cowan/row caps."""
    compliance_path = UI_DIR / "compliance.js"
    assert compliance_path.is_file()
    raw_js = compliance_path.read_text(encoding="utf-8")
    code_only = _strip_js_comments(raw_js)

    for forbidden in ("innerHTML", "outerHTML", "document.write"):
        assert forbidden not in code_only

    assert "const MAX_ISSUES = 4;" in code_only
    assert "issues.slice(0, MAX_ISSUES)" in code_only
    assert "const MAX_CONTROLS = 16;" in code_only
    assert ".slice(0, MAX_CONTROLS)" in code_only
    assert "cards.slice(0, 4)" in code_only
    assert "function clipText(" in code_only
    assert "node.textContent = clipText(text)" in code_only

    rig = StigmeRigDB(rig_dir=tmp_path / "repo" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        status, hdrs, body = _http_get(port, "/compliance.js")
        assert status == 200
        csp = hdrs.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert body == compliance_path.read_bytes()
    finally:
        _stop_ui(srv, thr)


def test_index_html_and_app_js_compliance_wiring() -> None:
    """index.html defers /compliance.js and exposes btn-view-compliance; app.js wires view switching."""
    index_html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    app_js = (UI_DIR / "app.js").read_text(encoding="utf-8")

    assert re.search(r'<script\s+src="/compliance\.js"\s+defer\s*></script>', index_html)
    assert 'id="btn-view-compliance"' in index_html

    assert "'btn-view-compliance'" in app_js
    assert "state.view === 'compliance'" in app_js
    assert "window.StigmeRigCompliance.render(board)" in app_js
    assert "window.StigmeRigCompliance.fetchData(renderBoard)" in app_js
    assert "setViewBtn('compliance', 'btn-view-compliance')" in app_js


def test_compliance_js_node_vm_smoke() -> None:
    """Node VM smoke test verifies <=4 cards, Degraded/403 banners, caps, and XSS textContent containment."""
    node_bin: Optional[str] = shutil.which("node")
    if not node_bin:
        pytest.skip("node not found on PATH")

    compliance_path = (UI_DIR / "compliance.js").resolve()
    node_script = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const code = fs.readFileSync(process.argv[1], 'utf8');

class StubNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.className = '';
    this._textContent = '';
    this.children = [];
  }
  get textContent() { return this._textContent; }
  set textContent(v) { this._textContent = String(v); }
  set innerHTML(_) { throw new Error('innerHTML must never be used'); }
  set outerHTML(_) { throw new Error('outerHTML must never be used'); }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...nodes) { this.children = nodes; }
}

function collectTexts(node, out = []) {
  if (node._textContent) out.push(node._textContent);
  for (const c of node.children || []) collectTexts(c, out);
  return out;
}

function collectTags(node, out = []) {
  out.push(node.tagName);
  for (const c of node.children || []) collectTags(c, out);
  return out;
}

let routes = {};
const sandbox = {
  window: {},
  document: {
    createElement: (tag) => new StubNode(tag),
    write: () => { throw new Error('document.write must never be used'); },
  },
  fetch: async (url) => {
    const r = routes[url];
    if (!r) throw new Error('Unexpected URL: ' + url);
    return {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      json: async () => r.body,
    };
  },
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(code, sandbox);

const api = sandbox.window.StigmeRigCompliance;
assert.ok(api && typeof api.render === 'function' && typeof api.fetchData === 'function' && typeof api.clipText === 'function');

(async () => {
  const container = new StubNode('main');

  // 1. Happy path with >4 issues, >16 controls, and >240 char text
  const manyIssues = Array.from({ length: 7 }, (_, i) => ({ level: 'WARN', code: `W${i}`, msg: `Issue ${i}` }));
  const manyControls = Array.from({ length: 20 }, (_, i) => ({ control_id: `CTL-${i}`, status: 'met', evidence: 'ok' }));
  const longNote = 'N'.repeat(300);
  routes = {
    '/api/doctor': {
      status: 200,
      body: {
        verdict: { status: 'healthy' },
        elapsed_ms: 4,
        state_and_audit: { status: 'PASS', issues: manyIssues },
        policy_and_hygiene: { status: 'PASS', issues: [] },
        queue_and_leases: { status: 'PASS', issues: [] },
      },
    },
    '/api/nist-report': {
      status: 200,
      body: {
        summary: { met: 20, partial: 0, unconfigured: 0 },
        audit_merkle_root: 'abcdef0123456789abcdef',
        scope_note: longNote,
        controls: manyControls,
      },
    },
    '/api/policy': {
      status: 200,
      body: {
        status: 'PASS',
        current_profile: 'team',
        next_profile: 'enterprise',
        issues: [],
      },
    },
    '/api/bundle': {
      status: 200,
      body: {
        ok: true,
        degraded: false,
        content_sha256: '0123456789abcdeffedcba9876543210',
      },
    },
  };
  await api.fetchData(() => api.render(container));
  const happyGrid = container.children[0];
  assert.ok(happyGrid.children.length <= 4, 'Happy path must cap at <=4 cards');
  assert.equal(happyGrid.children.length, 3);
  const doctorTexts = collectTexts(happyGrid.children[0]);
  const issueLines = doctorTexts.filter(t => t.startsWith('[WARN] W'));
  assert.equal(issueLines.length, 4, 'Doctor issues must cap at 4');
  const controlRows = happyGrid.children[2].children.filter(c => c.className === 'triage-row');
  assert.equal(controlRows.length, 16, 'Control rows must cap at 16');
  const nistTexts = collectTexts(happyGrid.children[1]);
  assert.ok(nistTexts.some(t => t.length === 240 && t.endsWith('...')), 'Long text must clip at 240');
  assert.ok(nistTexts.includes('Bundle: 0123456789abcdef...'), 'NIST card must show 16-hex bundle prefix');
  assert.ok(nistTexts.includes('ok'), 'Healthy bundle badge must show ok');
  assert.ok(!nistTexts.some(t => t.includes('0123456789abcdeffedcba9876543210')), 'Full digest must not be echoed verbatim');

  // 2. Degraded mode banner
  routes['/api/doctor'] = { status: 200, body: { degraded: true, error_type: 'DatabaseError', verdict: { status: 'critical' } } };
  routes['/api/nist-report'] = { status: 200, body: { degraded: true, summary: { met: 0, partial: 0, unconfigured: 1 }, controls: [] } };
  routes['/api/bundle'] = { status: 200, body: { ok: false, degraded: true, content_sha256: 'deadbeef0123456789abcdef01234567' } };
  await api.fetchData(() => api.render(container));
  const degGrid = container.children[0];
  assert.ok(degGrid.children.length <= 4);
  assert.equal(collectTexts(degGrid.children[0])[0], 'Degraded Mode');
  const degNistTexts = collectTexts(degGrid.children[2]);
  assert.ok(degNistTexts.includes('Bundle: deadbeef01234567...'));
  assert.ok(degNistTexts.includes('degraded'));

  // 3. Airgapped 403 banner (including bundle-only 403)
  routes['/api/doctor'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  routes['/api/nist-report'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  routes['/api/policy'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  routes['/api/bundle'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  await api.fetchData(() => api.render(container));
  const airgapGrid = container.children[0];
  assert.ok(airgapGrid.children.length <= 4);
  assert.equal(collectTexts(airgapGrid.children[0])[0], 'Airgapped (403)');

  // 4. XSS containment strictly in textContent
  const xss = '<img src=x onerror=alert(1)>';
  routes['/api/doctor'] = {
    status: 200,
    body: {
      verdict: { status: 'healthy' },
      state_and_audit: { status: 'PASS', issues: [{ level: 'WARN', code: 'XSS', msg: xss }] },
      policy_and_hygiene: { status: 'PASS', issues: [] },
      queue_and_leases: { status: 'PASS', issues: [] },
    },
  };
  routes['/api/nist-report'] = {
    status: 200,
    body: {
      summary: { met: 1, partial: 0, unconfigured: 0 },
      scope_note: xss,
      controls: [{ control_id: 'XSS-1', status: 'met', evidence: xss }],
    },
  };
  routes['/api/policy'] = {
    status: 200,
    body: { status: 'PASS', current_profile: 'solo', next_profile: 'team', issues: [] },
  };
  routes['/api/bundle'] = {
    status: 200,
    body: { ok: true, degraded: false, content_sha256: xss },
  };
  await api.fetchData(() => api.render(container));
  const allTags = collectTags(container);
  assert.ok(!allTags.includes('IMG'), 'XSS payload must never produce an IMG tag');
  const allTexts = collectTexts(container);
  assert.ok(allTexts.some(t => t.includes(xss)), 'XSS payload must remain strictly in textContent');

  // 5. Bundle-only 403 clears all panels
  routes['/api/bundle'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  await api.fetchData(() => api.render(container));
  const bunAirgapGrid = container.children[0];
  assert.equal(bunAirgapGrid.children.length, 1);
  assert.equal(collectTexts(bunAirgapGrid.children[0])[0], 'Airgapped (403)');

  // 6. Bundle-only 500 and network throw preserve Doctor, Policy, and NIST cards
  routes['/api/bundle'] = { status: 500, body: { error: 'boom' } };
  await api.fetchData(() => api.render(container));
  const b500Grid = container.children[0];
  assert.equal(b500Grid.children.length, 3);
  assert.ok(collectTexts(b500Grid.children[1]).includes('Bundle: unavailable'));
  assert.ok(collectTexts(b500Grid.children[1]).includes('degraded'));

  delete routes['/api/bundle'];
  await api.fetchData(() => api.render(container));
  const bNetGrid = container.children[0];
  assert.equal(bNetGrid.children.length, 3);
  assert.ok(collectTexts(bNetGrid.children[1]).includes('Bundle: unavailable'));
  assert.ok(collectTexts(bNetGrid.children[1]).includes('degraded'));

  process.stdout.write(JSON.stringify({
    ok: true,
    happy_cards: happyGrid.children.length,
    doctor_issues: issueLines.length,
    control_rows: controlRows.length,
    degraded_title: collectTexts(degGrid.children[0])[0],
    airgap_title: collectTexts(airgapGrid.children[0])[0],
    xss_contained: true,
  }));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node_bin, "-e", node_script, str(compliance_path)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM smoke test failed: {proc.stderr}"
    summary = json.loads(proc.stdout)
    assert summary["ok"] is True
    assert summary["happy_cards"] <= 4
    assert summary["doctor_issues"] == 4
    assert summary["control_rows"] == 16
    assert summary["degraded_title"] == "Degraded Mode"
    assert summary["airgap_title"] == "Airgapped (403)"
    assert summary["xss_contained"] is True
