"""Hermetic tests for Phase 6 Needs You one-click resolve wiring and Copy-CLI fallback."""

from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_server import create_ui_server, resolve_ui_dir  # noqa: E402

_NODE_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

class ClassList {
  constructor(el) { this.el = el; this.set = new Set(); }
  _sync(s) { this.set = new Set(String(s || '').split(/\s+/).filter(Boolean)); }
  add(...cs) { cs.forEach(c => this.set.add(c)); }
  remove(...cs) { cs.forEach(c => this.set.delete(c)); }
  toggle(c, f) { const on = f === undefined ? !this.set.has(c) : Boolean(f); on ? this.set.add(c) : this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class MockEl {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.id = '';
    this.type = '';
    this.value = '';
    this.textContent = '';
    this.title = '';
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.classList = new ClassList(this);
  }
  set className(v) { this.classList._sync(v); }
  get className() { return Array.from(this.classList.set).join(' '); }
  append(...nodes) { nodes.forEach(n => this.appendChild(n)); }
  appendChild(n) { if (n) this.children.push(n); return n; }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
  async trigger(ev, evObj = {}) {
    for (const fn of (this.listeners[ev] || [])) await fn({ target: this, preventDefault() {}, ...evObj });
  }
  findAll(pred, out = []) {
    if (pred(this)) out.push(this);
    for (const c of this.children) if (c && c.findAll) c.findAll(pred, out);
    return out;
  }
  findOne(pred) { return this.findAll(pred)[0] || null; }
  querySelectorAll(sel) {
    if (sel.startsWith('.')) {
      const cls = sel.slice(1).split('[')[0];
      return this.findAll(e => e.classList.contains(cls));
    }
    return [];
  }
}

function makeSandbox(fetchHandler) {
  const byId = new Map();
  const root = new MockEl('body');
  const ids = [
    'board', 'toast', 'rig-label', 'status-bar-left', 'theme-swatch', 'theme-label',
    'needs-you-badge', 'refresh-btn', 'btn-view-tasks', 'btn-view-epics',
    'btn-view-needs-you', 'btn-view-press', 'btn-theme', 'modal-cancel', 'modal-confirm',
    'reason-modal', 'reason-input', 'tel-audit', 'tel-wip', 'tel-friction',
    'review-gauge-text', 'review-gauge-fill', 'agents-strip', 'sse-dot',
    'inspector', 'insp-id', 'insp-status', 'insp-pri', 'insp-title', 'insp-body',
    'insp-close', 'insp-action-btn', 'insp-copy-cli', 'btn-cmd', 'palette-overlay',
    'palette-input', 'palette-list', 'ctx-menu'
  ];
  for (const id of ids) { const e = new MockEl('div'); e.id = id; byId.set(id, e); root.appendChild(e); }
  for (const tab of ['decision', 'context', 'pipeline', 'audit']) {
    const b = new MockEl('button'); b.className = 'tab-btn'; b.dataset.tab = tab; root.appendChild(b);
  }
  const docListeners = {};
  const winListeners = {};
  const copied = [];
  const doc = {
    documentElement: { dataset: { theme: 'obsidian' } },
    createElement: tag => new MockEl(tag),
    createTextNode: txt => ({ tagName: '#text', textContent: String(txt), children: [] }),
    getElementById: id => byId.get(id) || null,
    querySelectorAll: sel => root.querySelectorAll(sel),
    querySelector: sel => root.querySelectorAll(sel)[0] || null,
    addEventListener: (ev, fn) => { (docListeners[ev] = docListeners[ev] || []).push(fn); }
  };
  const win = {
    addEventListener: (ev, fn) => { (winListeners[ev] = winListeners[ev] || []).push(fn); }
  };
  const sandbox = {
    window: win, document: doc, location: { port: '8765' },
    navigator: { clipboard: { writeText: async txt => { copied.push(txt); } } },
    localStorage: { getItem: () => null, setItem: () => {} },
    CSS: { escape: s => String(s) },
    fetch: fetchHandler,
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    console, assert,
    _docListeners: docListeners, _byId: byId, _copied: copied
  };
  win.document = doc;
  return sandbox;
}

const [appPath, inspPath] = process.argv.slice(1);
const posts = [];
const gets = [];
let resolveMode = 'sod_403';
const cardItem = {
  task_id: 'TASK-701', title: 'Rotate prod keys', status: 'review', wait_state: 'waiting_human',
  priority: 10, summary: 'Key rotation review', tradeoffs: ['Downtime risk'],
  risk: { high_friction: true },
  gates: { secrets: true, traps: true, health_diff: true, test_lock: true, evidence_attached: true },
  diff: { lines_added: 12, lines_deleted: 2, net_loc_delta: 10, touched_files: ['src/auth/keys.py'] },
  suggested_cli: 'stigmerig task approve --id TASK-701 --verifier human:operator'
};

const fetchHandler = async (url, opts = {}) => {
  const method = (opts.method || 'GET').toUpperCase();
  if (method === 'POST') posts.push({ url, headers: opts.headers || {}, body: JSON.parse(opts.body || '{}') });
  else gets.push({ url, headers: opts.headers || {} });
  if (url === '/api/session') return { ok: true, status: 200, json: async () => ({ csrf_token: 'csrf-tok-1', repo_name: 'StigmeRig', version: '0.3.0', capabilities: {} }) };
  if (url === '/themes.json') return { ok: true, status: 200, json: async () => ([{ id: 'obsidian', label: 'Apiary Obsidian', swatch: '#e5a03b' }]) };
  if (url === '/api/tasks') return { ok: true, status: 200, json: async () => ([{ id: 'TASK-701', title: 'Rotate prod keys', status: 'review', priority: 10, tags: 'security' }]) };
  if (url === '/api/telemetry/summary') return { ok: true, status: 200, json: async () => ({ audit_chain_ok: true, active_wip: 1, friction_count: 0, pending_review: 1, waiting_human_count: 1, max_pending_review: 3 }) };
  if (url === '/api/needs-you') return { ok: true, status: 200, headers: { get: k => k.toLowerCase() === 'etag' ? 'W/"etag-1"' : null }, json: async () => ({ count: 1, waiting_human_count: 1, review_count: 1, blocked_count: 0, items: [cardItem] }) };
  if (url === '/api/review-card/TASK-701') return { ok: true, status: 200, json: async () => cardItem };
  if (url === '/api/tasks/context?task_id=TASK-701') return { ok: true, status: 200, json: async () => ({ content: '# Context' }) };
  if (url === '/api/needs-you/resolve') {
    if (resolveMode === 'sod_403') return { ok: false, status: 403, json: async () => ({ ok: false, error: 'Separation of Duties violation: claimant cannot approve' }) };
    return { ok: true, status: 200, json: async () => ({ ok: true, task_id: 'TASK-701', disposition: 'approve_once' }) };
  }
  return { ok: true, status: 200, json: async () => ({}) };
};

(async () => {
  const sb = makeSandbox(fetchHandler);
  vm.runInNewContext(fs.readFileSync(appPath, 'utf8'), sb);
  vm.runInNewContext(fs.readFileSync(inspPath, 'utf8'), sb);
  for (const fn of (sb._docListeners.DOMContentLoaded || [])) await fn();

  await sb._byId.get('btn-view-needs-you').trigger('click');
  await new Promise(r => setImmediate(r));
  const board = sb._byId.get('board');
  const card = board.findOne(e => e.classList.contains('triage-card'));
  assert(card, 'Expected triage-card rendered in Needs You view');
  const approveBtn = card.findOne(e => e.dataset.action === 'approve-once');
  const rejectBtn = card.findOne(e => e.dataset.action === 'reject-always-ask');
  const copyBtn = card.findOne(e => e.dataset.action === 'copy-cli');
  const errEl = card.findOne(e => e.classList.contains('resolve-error'));
  assert(approveBtn && rejectBtn && copyBtn && errEl, 'Expected triage footer buttons and .resolve-error');
  assert(errEl.classList.contains('hidden'), '.resolve-error starts hidden');

  await rejectBtn.trigger('click');
  assert(!errEl.classList.contains('hidden'), '.resolve-error visible after 403');
  assert(errEl.textContent.includes('Separation of Duties'), 'Inline error displays server error');
  assert(card.findOne(e => e.dataset.action === 'copy-cli'), 'Copy CLI remains after resolve error');
  await copyBtn.trigger('click');
  assert.strictEqual(sb._copied[0], cardItem.suggested_cli);

  resolveMode = 'ok_200';
  await approveBtn.trigger('click');
  assert(errEl.classList.contains('hidden'), '.resolve-error hidden again on 200');
  const lastPost = posts[posts.length - 1];
  assert.strictEqual(lastPost.url, '/api/needs-you/resolve');
  assert.strictEqual(lastPost.headers['Content-Type'], 'application/json');
  assert.strictEqual(lastPost.headers['X-CSRF-Token'], 'csrf-tok-1');
  assert.strictEqual(lastPost.body.principal, 'human:operator');
  assert.strictEqual(lastPost.body.disposition, 'approve_once');
  assert.strictEqual(lastPost.body.scope_glob, 'src/auth/keys.py');

  sb.window.StigmeRigUI.selectTask('TASK-701');
  await new Promise(r => setImmediate(r));
  const inspBody = sb._byId.get('insp-body');
  const inspApprove = inspBody.findOne(e => e.dataset.action === 'approve-once');
  const inspReject = inspBody.findOne(e => e.dataset.action === 'reject-always-ask');
  const inspErr = inspBody.findOne(e => e.classList.contains('resolve-error'));
  const codeBlock = inspBody.findOne(e => e.classList.contains('code-block'));
  assert(inspApprove && inspReject && inspErr && codeBlock, 'Inspector Decision tab renders resolve box and Approval CLI');
  assert(codeBlock.findOne(e => e.textContent.includes('stigmerig task approve --id TASK-701')), 'Approval CLI fallback preserved');

  resolveMode = 'sod_403';
  await inspReject.trigger('click');
  assert(!inspErr.classList.contains('hidden') && inspErr.textContent.includes('Separation of Duties'));
  assert(inspBody.findOne(e => e.classList.contains('code-block')), 'Approval CLI preserved after inspector 403');

  console.log(JSON.stringify({ ok: true, post_count: posts.length, copied: sb._copied.length }));
})();
"""


def _init_rig(base: Path) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / "repo" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _start_ui(rig_dir: Path) -> tuple[Any, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: Any, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _http_req(
    port: int,
    method: str,
    path: str,
    body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.putrequest(method, path)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if body is not None and not any(k.lower() == "content-length" for k in hdrs):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def test_ui_assets_node_syntax_and_zero_external_cdns() -> None:
    """Verify app.js, inspector.js, and index.html pass node --check with zero CDN URLs."""
    ui_dir = resolve_ui_dir()
    assets = ("index.html", "app.js", "inspector.js")
    for name in assets:
        content = (ui_dir / name).read_text(encoding="utf-8")
        urls = [
            u for u in re.findall(r"https?://[^\s\"'<>]+", content)
            if not u.startswith("http://www.w3.org/2000/svg")
        ]
        assert urls == [], f"Unexpected external URL in {name}: {urls}"

    html = (ui_dir / "index.html").read_text(encoding="utf-8")
    assert 'src="/app.js"' in html and 'src="/inspector.js"' in html

    node_bin = shutil.which("node")
    assert node_bin, "Node.js binary required for JS syntax verification"
    for js_name in ("app.js", "inspector.js"):
        proc = subprocess.run(
            [node_bin, "--check", str(ui_dir / js_name)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for {js_name}: {proc.stderr}"


def test_phase6_resolve_wiring_and_copy_cli_contracts() -> None:
    """Verify static Phase 6 resolve wiring and Copy-CLI fallback tokens in app.js and inspector.js."""
    ui_dir = resolve_ui_dir()
    app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
    insp_js = (ui_dir / "inspector.js").read_text(encoding="utf-8")

    for token in (
        "async function submitNeedsYouResolve(",
        "postJSON('/api/needs-you/resolve'",
        "principal: 'human:operator'",
        "'X-CSRF-Token': state.session.csrf_token",
        "'Content-Type': 'application/json'",
        "function buildTriageActionFooter(",
        "function buildTriageCard(",
        "dataset.action = 'approve-once'",
        "dataset.action = 'reject-always-ask'",
        "dataset.action = 'copy-cli'",
        "resolve-error hidden",
        "resolveNeedsYou: submitNeedsYouResolve",
    ):
        assert token in app_js, f"Missing expected token in app.js: {token}"

    for token in (
        "function renderDecisionTab(",
        "function buildDecisionResolveBox(",
        "dataset.action = 'approve-once'",
        "dataset.action = 'reject-always-ask'",
        "resolve-error hidden",
        "buildCodeChunk('Approval CLI'",
        "ui().resolveNeedsYou?.(",
    ):
        assert token in insp_js, f"Missing expected token in inspector.js: {token}"


def test_js_vm_resolve_wiring_error_display_and_copy_cli_fallback() -> None:
    """Execute real app.js and inspector.js in Node VM verifying resolve POST, 403 inline error, and Copy CLI."""
    ui_dir = resolve_ui_dir()
    node_bin = shutil.which("node")
    assert node_bin, "Node.js binary required for VM wiring verification"
    proc = subprocess.run(
        [node_bin, "-e", _NODE_HARNESS, str(ui_dir / "app.js"), str(ui_dir / "inspector.js")],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM harness failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
    summary = json.loads(proc.stdout.strip())
    assert summary["ok"] is True and summary["post_count"] >= 2 and summary["copied"] == 1


def _seed_needs_you_rig(base: Path) -> StigmeRigDB:
    rig = _init_rig(base)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.1.0", "high_friction_tags": ["security"]}),
        encoding="utf-8",
    )
    rig.create_task("TASK-701", "Rotate prod keys", tags="security")
    assert rig.claim_task("TASK-701", "human:alice") is True
    assert rig.submit_for_review(
        "TASK-701", "human:alice", summary="Key rotation", touched_paths=["src/auth/keys.py"]
    )[0] is True
    return rig


def test_e2e_loopback_needs_you_resolve_sod_and_etag_invalidation(tmp_path: Path) -> None:
    """Verify live loopback server serves Phase 6 JS with CSP, enforces SoD 403, resolves 200, and rotates ETag."""
    rig = _seed_needs_you_rig(tmp_path)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        for asset_path, expected in (
            ("/index.html", "btn-view-needs-you"),
            ("/app.js", "submitNeedsYouResolve"),
            ("/inspector.js", "buildDecisionResolveBox"),
        ):
            st, hdrs, raw = _http_req(port, "GET", asset_path)
            assert st == 200 and expected in raw.decode("utf-8")
            assert "script-src 'self'" in hdrs.get("content-security-policy", "")
            assert hdrs.get("x-content-type-options") == "nosniff"

        _, _, sess_raw = _http_req(port, "GET", "/api/session")
        csrf = json.loads(sess_raw)["csrf_token"]

        st_ny, hdrs_ny, raw_ny = _http_req(port, "GET", "/api/needs-you")
        assert st_ny == 200
        etag1 = hdrs_ny["etag"]
        ny_data = json.loads(raw_ny)
        assert ny_data["count"] == 1 and ny_data["items"][0]["task_id"] == "TASK-701"
        assert _http_req(port, "GET", "/api/needs-you", headers={"If-None-Match": etag1})[0] == 304

        post_hdrs = {
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
        }
        sod_body = json.dumps({
            "task_id": "TASK-701", "scope_glob": "src/auth/keys.py",
            "disposition": "approve_once", "decision_class": "general",
            "rationale": "Resolved via UI", "principal": "human:alice",
        }).encode("utf-8")
        st_sod, _, raw_sod = _http_req(port, "POST", "/api/needs-you/resolve", sod_body, post_hdrs)
        sod_json = json.loads(raw_sod)
        assert st_sod == 403 and sod_json["ok"] is False and "Separation of Duties" in sod_json["error"]

        ok_body = json.dumps({
            "task_id": "TASK-701", "scope_glob": "src/auth/keys.py",
            "disposition": "approve_once", "decision_class": "general",
            "rationale": "Resolved via UI", "principal": "human:operator",
        }).encode("utf-8")
        st_ok, _, raw_ok = _http_req(port, "POST", "/api/needs-you/resolve", ok_body, post_hdrs)
        ok_json = json.loads(raw_ok)
        assert st_ok == 200 and ok_json["ok"] is True and ok_json["principal"] == "human:operator"
        assert rig.verify_audit_chain()[0] is True

        st_after, hdrs_after, _ = _http_req(port, "GET", "/api/needs-you", headers={"If-None-Match": etag1})
        assert st_after == 200 and hdrs_after["etag"] != etag1
    finally:
        _stop_ui(srv, thr)
