/* Zero-build ES module plugin contract for StigmeRig v0.12.0 UI.
 * Strict TRAP-APP-004 compliance: DOM nodes use createElement/textContent only.
 * Exactly 6 top-level exports: SafeDOM, ViewRegistry, WidgetRegistry,
 * DataStore, ThemeBridge, DensityBridge.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';
const _SCALAR_KEYS = ['className', 'id', 'title', 'type', 'placeholder'];

function _isSafeHref(href) {
  const s = String(href || '').trim();
  if (!s || s.startsWith('//')) return false;
  if (s.startsWith('#') || s.startsWith('/')) return true;
  try {
    const u = (typeof window !== 'undefined' && window.location && window.location.origin)
      ? new URL(s, window.location.origin)
      : new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:' || u.protocol === 'mailto:';
  } catch (_) {
    return false;
  }
}

function _applyScalarProps(node, opts) {
  for (const key of _SCALAR_KEYS) {
    if (opts[key]) node[key] = opts[key];
  }
  if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
  if (opts.value !== undefined) node.value = String(opts.value);
  if (opts.disabled) node.disabled = Boolean(opts.disabled);
  if (opts.href && _isSafeHref(opts.href)) node.href = opts.href;
}

function _applyDomAttrs(node, attrs) {
  if (!attrs) return;
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if ((k === 'href' || k === 'src') && !_isSafeHref(v)) continue;
    node.setAttribute(k, String(v));
  }
}

function _applyDomMaps(node, opts) {
  _applyDomAttrs(node, opts.attrs);
  if (opts.dataset) {
    for (const [k, v] of Object.entries(opts.dataset)) {
      if (v !== undefined && v !== null) node.dataset[k] = String(v);
    }
  }
  if (opts.style) {
    for (const [k, v] of Object.entries(opts.style)) {
      node.style.setProperty(k, String(v));
    }
  }
  if (opts.on) {
    for (const [ev, fn] of Object.entries(opts.on)) {
      node.addEventListener(ev, fn);
    }
  }
}

function _appendChildren(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    const isPrim = typeof child === 'string' || typeof child === 'number';
    node.appendChild(isPrim ? document.createTextNode(String(child)) : child);
  }
}

function _createEl(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (typeof opts === 'string' || typeof opts === 'number') {
    node.textContent = String(opts);
    return node;
  }
  if (opts && typeof opts === 'object') {
    _applyScalarProps(node, opts);
    _applyDomMaps(node, opts);
  }
  _appendChildren(node, children);
  return node;
}

function _createSvgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  _appendChildren(node, children);
  return node;
}

const _INLINE_MD_RE = new RegExp('(\\*\\*[^*]+\\*\\*|`[^`]+`)', 'g');

function _appendInline(parent, rawText) {
  const s = String(rawText || '');
  const tokens = s.split(_INLINE_MD_RE);
  for (const tok of tokens) {
    if (!tok) continue;
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      parent.appendChild(_createEl('strong', { text: tok.slice(2, -2) }));
    } else if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      parent.appendChild(_createEl('code', { className: 'md-inline-code', text: tok.slice(1, -1) }));
    } else {
      parent.appendChild(document.createTextNode(tok));
    }
  }
}

function _renderMarkdownLine(frag, trimmed, state) {
  if (trimmed.startsWith('# ')) {
    state.flush();
    frag.appendChild(_createEl('h4', { className: 'md-h', text: trimmed.slice(2) }));
  } else if (trimmed.startsWith('## ')) {
    state.flush();
    frag.appendChild(_createEl('h5', { className: 'md-h2', text: trimmed.slice(3) }));
  } else if (trimmed.startsWith('- ')) {
    if (!state.listEl) state.listEl = _createEl('ul', { className: 'md-list' });
    const li = _createEl('li');
    _appendInline(li, trimmed.slice(2));
    state.listEl.appendChild(li);
  } else {
    state.flush();
    const p = _createEl('p', { className: 'md-p' });
    _appendInline(p, trimmed);
    frag.appendChild(p);
  }
}

function _renderMarkdown(raw) {
  const frag = document.createDocumentFragment();
  const state = {
    listEl: null,
    flush() {
      if (state.listEl) {
        frag.appendChild(state.listEl);
        state.listEl = null;
      }
    },
  };
  let inCode = false;
  let codeBuf = [];
  for (const line of String(raw || '').split('\n')) {
    if (line.trim().startsWith('```')) {
      if (inCode) {
        frag.appendChild(_createEl('pre', { className: 'md-code', text: codeBuf.join('\n') }));
        codeBuf = [];
      } else {
        state.flush();
      }
      inCode = !inCode;
      continue;
    }
    if (inCode) {
      codeBuf.push(line);
      continue;
    }
    const trimmed = line.trim();
    if (!trimmed) state.flush();
    else _renderMarkdownLine(frag, trimmed, state);
  }
  state.flush();
  if (codeBuf.length) {
    frag.appendChild(_createEl('pre', { className: 'md-code', text: codeBuf.join('\n') }));
  }
  return frag;
}

function _safeStoreSet(key, val) {
  try {
    window.localStorage.setItem(key, val);
  } catch (_) {
    /* opaque iframe safe */
  }
}

function _dispatchUiEvent(name, detail) {
  if (typeof window !== 'undefined' && typeof CustomEvent !== 'undefined') {
    window.dispatchEvent(new CustomEvent(name, { detail }));
  }
}

async function _copyText(text) {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(String(text));
      return true;
    }
  } catch (_) {
    /* caller handles read-only input fallback */
  }
  return false;
}

function _showToast(msg, kind = 'info') {
  if (typeof document === 'undefined' || !document.body) return;
  let host = document.getElementById('sr-toast');
  if (!host) {
    host = _createEl('div', {
      id: 'sr-toast',
      className: 'sr-toast hidden',
      attrs: { role: 'status', 'aria-live': 'polite' },
    });
    document.body.appendChild(host);
  }
  host.className = `sr-toast ${kind}`;
  host.textContent = String(msg || '');
  clearTimeout(_showToast._timer);
  _showToast._timer = setTimeout(() => host.classList.add('hidden'), 2600);
}

export const SafeDOM = {
  _isSafeHref,
  clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  },
  text(str) {
    return document.createTextNode(String(str === undefined || str === null ? '' : str));
  },
  el: _createEl,
  svgEl: _createSvgEl,
  _appendInline,
  renderMarkdown: _renderMarkdown,
  copyText: _copyText,
  toast: _showToast,
};

const _views = new Map();
export const ViewRegistry = {
  register(id, def) {
    if (!id || !def) throw new Error('ViewRegistry.register requires id and definition');
    _views.set(String(id), { id: String(id), ...def });
  },
  get(id) {
    return _views.get(String(id)) || null;
  },
  list() {
    return Array.from(_views.values());
  },
};

const _widgets = new Map();
export const WidgetRegistry = {
  register(id, def) {
    if (!id || !def) throw new Error('WidgetRegistry.register requires id and definition');
    const slot = String(def.viewId || def.slot || 'global');
    if (!_widgets.has(slot)) _widgets.set(slot, []);
    const list = _widgets.get(slot);
    const entry = { id: String(id), ...def };
    const idx = list.findIndex((w) => w.id === entry.id);
    if (idx >= 0) list[idx] = entry;
    else list.push(entry);
  },
  listFor(viewId) {
    return Array.from(_widgets.get(String(viewId)) || []);
  },
};

export const ThemeBridge = {
  KEY: 'stigmerig_theme',
  get() {
    if (typeof document === 'undefined') return 'obsidian';
    return document.documentElement.getAttribute('data-theme') === 'daylight' ? 'daylight' : 'obsidian';
  },
  set(mode) {
    const valid = mode === 'daylight' ? 'daylight' : 'obsidian';
    if (typeof document !== 'undefined') document.documentElement.setAttribute('data-theme', valid);
    _safeStoreSet(ThemeBridge.KEY, valid);
    _dispatchUiEvent('stigmerig:theme', { theme: valid });
    return valid;
  },
  toggle() {
    return ThemeBridge.set(ThemeBridge.get() === 'obsidian' ? 'daylight' : 'obsidian');
  },
};

export const DensityBridge = {
  KEY: 'stigmerig_density',
  get() {
    if (typeof document === 'undefined') return 'compact';
    return document.documentElement.dataset.density === 'roomy' ? 'roomy' : 'compact';
  },
  set(mode) {
    const valid = mode === 'roomy' ? 'roomy' : 'compact';
    if (typeof document !== 'undefined') document.documentElement.dataset.density = valid;
    _safeStoreSet(DensityBridge.KEY, valid);
    _dispatchUiEvent('stigmerig:density', { density: valid });
    return valid;
  },
  toggle() {
    return DensityBridge.set(DensityBridge.get() === 'compact' ? 'roomy' : 'compact');
  },
};

async function _fetchJsonOrFallback(url, fallback) {
  try {
    const res = await fetch(url, { cache: 'no-store' });
    return res.ok ? await res.json() : fallback;
  } catch (_) {
    return fallback;
  }
}

export class DataStore {
  constructor() {
    this.csrfToken = '';
    this.sseState = 'connecting';
    this.sseSource = null;
    this._sseGen = 0;
    this.uiBuildId = '';
    this.serverBuildId = '';
    this.appVersion = '';
    this.serverStartedAt = '';
    this.selfRestart = false;
    this._reconnectTimer = null;
    this._reconnectDelayMs = 1500;
    this.listeners = new Set();
    this.state = {
      projects: [],
      epics: [],
      tasks: [],
      needsYou: { count: 0, waiting_human_count: 0, review_count: 0, blocked_count: 0, items: [] },
      telemetry: null,
      press: null,
      activity: [],
      updateState: { available: false, restartRequired: false, selfRestart: false, reason: '' },
      repoFilter: 'all',
      selectedTaskId: null,
      contextCache: {},
    };
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit() {
    for (const fn of this.listeners) fn(this.state);
  }

  setProject(repoId) {
    this.state.repoFilter = repoId || 'all';
    this.emit();
  }

  selectTask(taskId) {
    this.state.selectedTaskId = taskId;
    this.emit();
  }

  filteredTasks() {
    const repo = this.state.repoFilter;
    if (!repo || repo === 'all') return this.state.tasks;
    return this.state.tasks.filter((t) => (t.repo_id || t.repo) === repo);
  }

  filteredNeedsYou() {
    const repo = this.state.repoFilter;
    const items = (this.state.needsYou && this.state.needsYou.items) || [];
    if (!repo || repo === 'all') return items;
    return items.filter((c) => !c.repo_id || c.repo_id === repo);
  }

  _recordSessionStamp(ses) {
    if (!ses || typeof ses !== 'object') return;
    this.uiBuildId = String(ses.ui_build_id || '');
    this.serverBuildId = String(ses.server_build_id || '');
    this.appVersion = String(ses.version || '');
    this.serverStartedAt = String(ses.started_at || '');
    this.selfRestart = Boolean(ses.capabilities && ses.capabilities.self_restart);
  }

  _hasBuildDrift(ses) {
    if (!ses || typeof ses !== 'object') return false;
    const uiDiff = this.uiBuildId && ses.ui_build_id && ses.ui_build_id !== this.uiBuildId;
    const srvDiff = this.serverBuildId && ses.server_build_id && ses.server_build_id !== this.serverBuildId;
    const verDiff = this.appVersion && ses.version && ses.version !== this.appVersion;
    const startDiff = this.serverStartedAt && ses.started_at && ses.started_at !== this.serverStartedAt;
    return Boolean(uiDiff || srvDiff || verDiff || startDiff);
  }

  _isEditingField() {
    if (typeof document === 'undefined' || !document.activeElement) return false;
    const el = document.activeElement;
    const tag = String(el.tagName || '').toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(el.isContentEditable);
  }

  _triggerAutoReload(reason) {
    let cooledDown = true;
    try {
      const prev = Number(window.sessionStorage.getItem('stigmerig_last_reload_ts') || 0);
      cooledDown = (Date.now() - prev) > 5000;
    } catch (_) {
      cooledDown = true;
    }
    if (cooledDown && !this._isEditingField() && typeof window !== 'undefined' && window.location) {
      try {
        window.sessionStorage.setItem('stigmerig_last_reload_ts', String(Date.now()));
      } catch (_) {
        /* opaque iframe safe */
      }
      window.location.reload();
      return;
    }
    this.state.updateState = { available: true, restartRequired: false, selfRestart: this.selfRestart, reason };
    this.emit();
  }

  _checkSnapshotBuild(rawData) {
    let snap = null;
    try {
      snap = JSON.parse(rawData || '{}');
    } catch (_) {
      return;
    }
    if (!snap || typeof snap !== 'object') return;
    if (snap.restart_required) {
      this.state.updateState = {
        available: true,
        restartRequired: true,
        selfRestart: this.selfRestart,
        reason: 'New StigmeRig server version deployed',
      };
      this.emit();
    } else if (this.uiBuildId && snap.ui_build_id && snap.ui_build_id !== this.uiBuildId) {
      this._triggerAutoReload('New UI assets deployed');
    } else if (this._hasBuildDrift({ server_build_id: snap.server_build_id, version: snap.app_version, started_at: snap.started_at })) {
      this._triggerAutoReload('StigmeRig server restarted with new version');
    }
  }

  _scheduleReconnect(overrideMs) {
    if (this._reconnectTimer) return;
    const wait = typeof overrideMs === 'number' ? overrideMs : this._reconnectDelayMs;
    this._reconnectDelayMs = Math.min(8000, Math.round(this._reconnectDelayMs * 1.8));
    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      const ses = await _fetchJsonOrFallback('/api/session', null);
      if (!ses || typeof ses !== 'object') {
        this._scheduleReconnect();
        return;
      }
      if (this._hasBuildDrift(ses)) {
        this._triggerAutoReload('Server restarted with new build');
        return;
      }
      this._reconnectDelayMs = 1500;
      this.csrfToken = ses.csrf_token || this.csrfToken;
      await this.refresh();
      await this.connectSSE();
    }, wait);
  }

  async init() {
    const ses = await _fetchJsonOrFallback('/api/session', {});
    this.csrfToken = ses.csrf_token || '';
    this._recordSessionStamp(ses);
    await this.refresh();
    await this.connectSSE();
  }

  async acquireSseTicket() {
    if (!this.csrfToken) return '';
    const res = await fetch('/api/sse-ticket', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.csrfToken },
      body: JSON.stringify({}),
    });
    if (!res.ok) return '';
    const data = await res.json();
    return String(data.ticket || '');
  }

  async refresh() {
    const [projectsRes, epicsRes, tasks, needsYou, telemetry, press, activityRes] = await Promise.all([
      _fetchJsonOrFallback('/api/projects', { projects: [] }),
      _fetchJsonOrFallback('/api/epics', { epics: [] }),
      _fetchJsonOrFallback('/api/tasks', []),
      _fetchJsonOrFallback('/api/needs-you', { count: 0, items: [] }),
      _fetchJsonOrFallback('/api/telemetry/summary', null),
      _fetchJsonOrFallback('/api/press?scope=front_page', null),
      _fetchJsonOrFallback('/api/activity?limit=60', { items: [] }),
    ]);
    this.state.projects = Array.isArray(projectsRes.projects) ? projectsRes.projects : [];
    this.state.epics = Array.isArray(epicsRes.epics) ? epicsRes.epics : [];
    this.state.tasks = Array.isArray(tasks) ? tasks : [];
    this.state.needsYou = needsYou;
    this.state.telemetry = telemetry;
    this.state.press = press;
    this.state.activity = (activityRes && Array.isArray(activityRes.items)) ? activityRes.items : [];
    this._ensureSelection();
    this.emit();
  }

  _ensureSelection() {
    const cur = this.state.selectedTaskId;
    if (cur && this.state.tasks.some((t) => t.id === cur)) return;
    const firstEsc = (this.state.needsYou.items || [])[0];
    const firstTask = this.state.tasks[0];
    this.state.selectedTaskId = (firstEsc && firstEsc.task_id) || (firstTask && firstTask.id) || null;
  }

  async connectSSE() {
    const gen = ++this._sseGen;
    if (this.sseSource) {
      this.sseSource.close();
      this.sseSource = null;
    }
    let ticket = '';
    try {
      ticket = await this.acquireSseTicket();
    } catch (_) {
      this.sseState = 'stale';
      this.emit();
      return;
    }
    if (gen !== this._sseGen || !ticket || typeof EventSource === 'undefined') return;
    const es = new EventSource(`/api/events/stream?ticket=${encodeURIComponent(ticket)}`);
    es.addEventListener('sync', (ev) => {
      this.sseState = 'live';
      this._reconnectDelayMs = 1500;
      this._checkSnapshotBuild(ev && ev.data);
      this.emit();
    });
    es.addEventListener('delta', (ev) => {
      this.sseState = 'live';
      this._checkSnapshotBuild(ev && ev.data);
      this.refresh().catch((err) => { console.debug('delta refresh failed', err); });
    });
    es.onerror = () => {
      this.sseState = 'stale';
      es.close();
      if (this.sseSource === es) this.sseSource = null;
      this.emit();
      this._scheduleReconnect();
    };
    this.sseSource = es;
  }

  async _postJson(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': this.csrfToken },
      body: JSON.stringify(body),
    });
    const payload = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, payload };
  }

  async resolveNeedsYou(taskId, disposition, rationale = '', actor = 'ui-operator') {
    const res = await this._postJson('/api/needs-you/resolve', {
      task_id: taskId,
      disposition,
      rationale,
      actor,
    });
    _showToast(res.ok ? `Resolved ${taskId}` : (res.payload.error || `Action refused (${res.status})`), res.ok ? 'ok' : 'err');
    if (res.ok) await this.refresh();
    return res;
  }

  async moveTaskStatus(taskId, status, reason = 'Updated via UI') {
    const res = await this._postJson('/api/tasks/status', {
      task_id: taskId,
      status,
      reason,
      agent: 'ui-operator',
    });
    _showToast(res.ok ? `Moved ${taskId} to ${status}` : (res.payload.error || `Refused (${res.status})`), res.ok ? 'ok' : 'err');
    if (res.ok) await this.refresh();
    return res;
  }

  async fetchTaskContext(taskId) {
    if (!taskId) return null;
    if (this.state.contextCache[taskId]) return this.state.contextCache[taskId];
    const data = await _fetchJsonOrFallback(`/api/tasks/context?task_id=${encodeURIComponent(taskId)}`, null);
    if (data) this.state.contextCache[taskId] = data;
    return data;
  }

  async fetchPress(scope = 'front_page', targetId = '') {
    const qs = new URLSearchParams({ scope });
    if (targetId) qs.set('id', targetId);
    return _fetchJsonOrFallback(`/api/press?${qs.toString()}`, null);
  }

  async fetchActivity(limit = 60, since = '') {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (since) qs.set('since', String(since));
    return _fetchJsonOrFallback(`/api/activity?${qs.toString()}`, { ok: false, items: [], count: 0 });
  }

  async requestServerRestart() {
    const res = await this._postJson('/api/restart', {});
    _showToast(res.ok ? 'Restarting StigmeRig UI server...' : (res.payload.error || `Restart refused (${res.status})`), res.ok ? 'ok' : 'err');
    if (res.ok) {
      this.sseState = 'stale';
      this.emit();
      this._scheduleReconnect(600);
    }
    return res;
  }

  destroy() {
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this.sseSource) {
      this.sseSource.close();
      this.sseSource = null;
    }
  }
}
