#!/usr/bin/env python3
"""Offline single-file builder for StigmeRig SEP-1865 MCP App companion HTML."""

from __future__ import annotations

from pathlib import Path
import re
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
THEMES_CSS = REPO_ROOT / "src" / "stigmerig" / "ui" / "themes.css"
OUT_HTML = REPO_ROOT / "src" / "stigmerig" / "ui" / "companion" / "companion.html"

_COMPANION_CSS = """
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg-base);color:var(--ink-primary);font-family:var(--font-body);font-size:13px;line-height:1.45;overflow-x:hidden}
button{font:inherit;color:inherit;background:none;border:none;cursor:pointer}
.mono{font-family:var(--font-mono);font-variant-numeric:tabular-nums}
.muted{color:var(--ink-muted)}
.cmp-shell{display:flex;flex-direction:column;min-height:100vh;padding:10px;gap:10px}
.cmp-head{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;padding-bottom:8px;border-bottom:1px solid var(--border-subtle)}
.cmp-title{font-family:var(--font-display);font-weight:700;font-size:14px}
.cmp-nav{display:flex;gap:5px;flex-wrap:wrap}
.cmp-chip{padding:4px 9px;border-radius:var(--radius-sm);border:1px solid var(--border-strong);background:var(--bg-card);color:var(--ink-primary);font-size:11.5px;min-height:32px;font-weight:600}
.cmp-chip:hover{background:var(--bg-card-hover);border-color:var(--border-accent)}
.cmp-chip.active{background:var(--accent-soft);border-color:var(--border-accent);color:var(--accent-strong);box-shadow:inset 0 -2px 0 var(--accent)}
.cmp-card{background:var(--bg-card);border:1px solid var(--border-subtle);border-radius:var(--radius-md);padding:10px;display:flex;flex-direction:column;gap:6px}
.cmp-card.crit{border-left:3px solid var(--status-blocked)}
.cmp-row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.cmp-primary{padding:5px 10px;border-radius:var(--radius-sm);background:var(--accent);color:var(--accent-ink);font-weight:700;font-size:11.5px}
.cmp-danger{padding:5px 10px;border-radius:var(--radius-sm);border:1px solid color-mix(in oklch,var(--status-blocked) 45%,transparent);color:var(--status-blocked);font-size:11.5px}
.cmp-badge{padding:1px 6px;border-radius:999px;font-family:var(--font-mono);font-size:10px;border:1px solid var(--border-subtle);background:var(--bg-inset)}
.cmp-prose{max-width:72ch}
.cmp-hash{width:100%;font-family:var(--font-mono);font-size:10.5px;padding:4px 6px;background:var(--bg-inset);border:1px solid var(--border-subtle);border-radius:var(--radius-sm);color:var(--ink-secondary)}
.cmp-toast{position:fixed;bottom:10px;right:10px;padding:6px 10px;border-radius:var(--radius-sm);background:var(--bg-elevated);border:1px solid var(--border-strong);font-size:11.5px}
.hidden{display:none!important}
@media (prefers-reduced-motion:reduce){*{transition-duration:0.01ms!important;animation-duration:0.01ms!important}}
"""

_COMPANION_JS = """
(function(){
  const THEME_MODES = ['auto', 'obsidian', 'daylight'];
  const state = { tab: 'needs', themeMode: 'auto', data: null, pressScope: 'front_page', pressId: '', press: null, inlineCtx: {}, seq: 1 };
  const pending = new Map();

  function el(tag, opts, ...children) {
    const n = document.createElement(tag);
    if (opts && typeof opts === 'object') {
      if (opts.className) n.className = opts.className;
      if (opts.text !== undefined && opts.text !== null) n.textContent = String(opts.text);
      if (opts.type) n.type = opts.type;
      if (opts.value !== undefined) n.value = String(opts.value);
      if (opts.readOnly) n.readOnly = true;
      if (opts.on) Object.entries(opts.on).forEach(([k, fn]) => n.addEventListener(k, fn));
    }
    children.flat(Infinity).forEach((c) => {
      if (c === null || c === undefined || c === false) return;
      n.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    });
    return n;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function toast(msg) {
    let t = document.getElementById('cmp-toast');
    if (!t) { t = el('div', { className: 'cmp-toast hidden' }); t.id = 'cmp-toast'; document.body.appendChild(t); }
    t.textContent = String(msg || '');
    t.classList.remove('hidden');
    clearTimeout(toast._tm);
    toast._tm = setTimeout(() => t.classList.add('hidden'), 2400);
  }

  function resolveTheme(mode) {
    if (mode === 'obsidian' || mode === 'daylight') return mode;
    try { return window.matchMedia('(prefers-color-scheme: light)').matches ? 'daylight' : 'obsidian'; }
    catch (_) { return 'obsidian'; }
  }

  function applyTheme(mode) {
    state.themeMode = THEME_MODES.includes(mode) ? mode : 'auto';
    document.documentElement.setAttribute('data-theme', resolveTheme(state.themeMode));
  }

  function cycleTheme() {
    const idx = (THEME_MODES.indexOf(state.themeMode) + 1) % THEME_MODES.length;
    applyTheme(THEME_MODES[idx]);
    render();
  }

  window.addEventListener('message', (ev) => {
    const msg = ev.data;
    if (!msg || typeof msg !== 'object') return;
    if (msg.id && pending.has(msg.id)) {
      const cb = pending.get(msg.id);
      pending.delete(msg.id);
      cb(msg.error ? { error: msg.error } : { result: msg.result });
    }
  });

  function rpc(method, params) {
    const id = state.seq++;
    return new Promise((resolve) => {
      if (!window.parent || window.parent === window) { resolve({ error: { code: -32601, message: 'No host frame' } }); return; }
      const timer = setTimeout(() => { pending.delete(id); resolve({ error: { code: -32601, message: 'Host timeout' } }); }, 2500);
      pending.set(id, (resp) => { clearTimeout(timer); resolve(resp); });
      window.parent.postMessage({ jsonrpc: '2.0', id, method, params: params || {} }, '*');
    });
  }

  async function callTool(name, args) {
    const resp = await rpc('tools/call', { name, arguments: args || {} });
    if (resp.error) { toast(resp.error.message || 'Tool call failed'); return null; }
    const txt = resp.result && resp.result.content && resp.result.content[0] ? resp.result.content[0].text : '';
    try { return JSON.parse(txt); } catch (_) { return { text: txt }; }
  }

  async function refreshState() {
    const res = await callTool('companion_state', {});
    if (res) state.data = res;
    render();
  }

  async function loadPress(scope, id) {
    state.pressScope = scope;
    state.pressId = id || '';
    const res = await callTool('companion_press', { scope, id: state.pressId || undefined });
    if (res) state.press = res;
    render();
  }

  async function openContext(taskId) {
    const res = await rpc('ui/toggle-aux-pane', { task_id: taskId });
    if (res.error && res.error.code === -32601) {
      const ctx = await callTool('companion_get_context', { task_id: taskId });
      state.inlineCtx[taskId] = (ctx && ctx.context_content) || 'Context.md unavailable or sentinel-protected.';
      render();
      return;
    }
    toast('Opened context pane');
  }

  async function resolveCard(taskId, disposition) {
    const res = await callTool('companion_resolve', { task_id: taskId, disposition, rationale: 'Companion action' });
    if (res) { toast('Updated ' + taskId); await refreshState(); }
  }

  function renderNeeds(root) {
    const items = (state.data && Array.isArray(state.data.needs_you)) ? state.data.needs_you : [];
    if (!items.length) { root.appendChild(el('div', { className: 'cmp-card' }, el('span', { className: 'cmp-badge', text: 'ALL CLEAR' }), el('span', { className: 'muted', text: 'Zero pending escalations.' }))); return; }
    items.forEach((it) => {
      const tid = it.task_id || it.id || '';
      const card = el('div', { className: 'cmp-card' + (it.status === 'blocked' ? ' crit' : '') },
        el('div', { className: 'cmp-row' }, el('span', { className: 'mono', text: tid }), el('span', { className: 'cmp-badge', text: String(it.status || 'waiting_human').toUpperCase() })),
        el('strong', { text: it.title || tid }),
        el('span', { className: 'muted', text: it.reason || it.summary || 'Operator review required.' }),
        el('div', { className: 'cmp-row' },
          el('button', { type: 'button', className: 'cmp-primary', text: 'Approve', on: { click: () => resolveCard(tid, 'approve_once') } }),
          el('button', { type: 'button', className: 'cmp-danger', text: 'Reject', on: { click: () => resolveCard(tid, 'reject') } }),
          el('button', { type: 'button', className: 'cmp-chip', text: 'Attach Pill', on: { click: () => rpc('ui/update-model-context', { content: [{ type: 'text', text: 'Focus task ' + tid }] }).then(() => toast('Attached ' + tid)) } }),
          el('button', { type: 'button', className: 'cmp-chip', text: 'Send to Chat', on: { click: () => rpc('ui/message', { role: 'user', content: [{ type: 'text', text: 'Review ' + tid }] }).then(() => toast('Sent to chat')) } }),
          el('button', { type: 'button', className: 'cmp-chip', text: 'New Bg Agent', on: { click: () => rpc('ui/message', { role: 'user', mode: 'background', content: [{ type: 'text', text: 'Handle ' + tid }] }).then(() => toast('Requested agent')) } }),
          el('button', { type: 'button', className: 'cmp-chip', text: 'Context.md', on: { click: () => openContext(tid) } }),
        ),
      );
      if (state.inlineCtx[tid]) card.appendChild(el('pre', { className: 'cmp-hash', text: state.inlineCtx[tid] }));
      root.appendChild(card);
    });
  }

  function renderPress(root) {
    const p = state.press || {};
    if (state.pressScope === 'post') {
      const nav = el('div', { className: 'cmp-row' },
        el('div', { className: 'cmp-nav' },
          p.parent_id ? el('button', { type: 'button', className: 'cmp-chip', text: '← Back to Journal', on: { click: () => loadPress('journal', p.parent_id) } }) : el('button', { type: 'button', className: 'cmp-chip', text: '← Back to Front Page', on: { click: () => loadPress('front_page') } }),
          p.parent_id ? el('button', { type: 'button', className: 'cmp-chip', text: 'Front Page', on: { click: () => loadPress('front_page') } }) : null,
        ),
        el('strong', { text: p.title || state.pressId }),
      );
      root.appendChild(el('div', { className: 'cmp-card cmp-prose' },
        nav,
        el('input', { className: 'cmp-hash', value: String(p.audit_hash || p.entry_hash || 'unavailable'), readOnly: true }),
        p.summary ? el('div', { text: String(p.summary) }) : null,
        el('pre', { className: 'cmp-hash', text: String(p.context_content || p.markdown || 'Context.md unavailable.') }),
      ));
      return;
    }
    if (state.pressScope === 'journal') {
      const posts = p.posts || p.entries || [];
      root.appendChild(el('div', { className: 'cmp-row' },
        el('button', { type: 'button', className: 'cmp-chip', text: '← Back to Front Page', on: { click: () => loadPress('front_page') } }),
        el('strong', { text: (p.title || ('Journal ' + state.pressId)) }),
      ));
      if (!posts.length) { root.appendChild(el('div', { className: 'cmp-card muted', text: 'No posts in this journal yet.' })); return; }
      posts.slice(0, 24).forEach((entry) => {
        const eid = entry.task_id || entry.id || '';
        root.appendChild(el('button', { type: 'button', className: 'cmp-card', on: { click: () => loadPress('post', eid) } },
          el('div', { className: 'cmp-row' }, el('span', { className: 'mono', text: eid }), el('span', { className: 'muted', text: entry.status || '' })),
          el('span', { text: entry.title || entry.summary || eid }),
        ));
      });
      return;
    }
    const journals = p.journals || [];
    const hc = p.headline_counts || {};
    root.appendChild(el('div', { className: 'cmp-row' },
      el('strong', { text: 'StigmeRig Press' }),
      el('span', { className: 'muted', text: (hc.epics || journals.length) + ' epics' }),
    ));
    if (!journals.length) { root.appendChild(el('div', { className: 'cmp-card muted', text: 'No Press entries yet.' })); return; }
    journals.slice(0, 16).forEach((j) => {
      const jid = j.epic_id || j.id || '';
      const cnt = j.counts || {};
      const stat = (cnt.done || 0) + '/' + (cnt.total || 0) + ' done';
      root.appendChild(el('button', { type: 'button', className: 'cmp-card', on: { click: () => loadPress('journal', jid) } },
        el('div', { className: 'cmp-row' }, el('span', { className: 'mono', text: jid }), el('span', { className: 'muted', text: stat })),
        el('span', { text: j.title || jid }),
      ));
    });
  }

  function render() {
    const app = document.getElementById('cmp-root');
    if (!app) return;
    clear(app);
    const themeLabel = state.themeMode.charAt(0).toUpperCase() + state.themeMode.slice(1);
    const nav = el('div', { className: 'cmp-nav' },
      el('button', { type: 'button', className: 'cmp-chip' + (state.tab === 'needs' ? ' active' : ''), text: 'Needs You', on: { click: () => { state.tab = 'needs'; render(); } } }),
      el('button', { type: 'button', className: 'cmp-chip' + (state.tab === 'press' ? ' active' : ''), text: 'Press', on: { click: () => { state.tab = 'press'; loadPress('front_page'); } } }),
      el('button', { type: 'button', className: 'cmp-chip', text: 'Theme: ' + themeLabel, on: { click: cycleTheme } }),
    );
    app.appendChild(el('header', { className: 'cmp-head' }, el('span', { className: 'cmp-title', text: 'StigmeRig' }), nav));
    const body = el('main', { className: 'cmp-shell' });
    if (state.tab === 'press') renderPress(body);
    else renderNeeds(body);
    app.appendChild(body);
  }

  applyTheme('auto');
  render();
  refreshState();
})();
"""


def _extract_oklch_tokens(themes_css: str) -> str:
    stripped = re.sub(r"@font-face\s*\{[^}]*\}", "", themes_css)
    return stripped.strip()


def build_companion_html() -> str:
    """Compile the single-file offline SEP-1865 MCP App HTML asset."""
    tokens_css = _extract_oklch_tokens(THEMES_CSS.read_text(encoding="utf-8"))
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en" data-theme="obsidian">\n'
        "<head>\n"
        '  <meta charset="UTF-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
        "  <title>StigmeRig Companion</title>\n"
        f"  <style>\n{tokens_css}\n{_COMPANION_CSS}\n  </style>\n"
        "</head>\n"
        "<body>\n"
        '  <div id="cmp-root" class="cmp-shell"></div>\n'
        f"  <script>\n{_COMPANION_JS}\n  </script>\n"
        "</body>\n"
        "</html>\n"
    )


def main() -> int:
    html = build_companion_html()
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(html, encoding="utf-8")
    print(f"[OK] Wrote {OUT_HTML} ({len(html)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
