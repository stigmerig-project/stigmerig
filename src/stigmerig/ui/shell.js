/* StigmeRig v0.12.0 Unified Shell Entrypoint (ES module).
 * Strict TRAP-APP-004 compliance: zero HTML string injection sinks.
 */

import {
  SafeDOM,
  ViewRegistry,
  WidgetRegistry,
  DataStore,
  ThemeBridge,
  DensityBridge,
} from './shared/plugin_contract.js';
import './views/exceptions_view.js';
import './views/tasks_view.js';

const _TABS = [
  { id: 'exceptions', label: 'Exceptions', key: '1' },
  { id: 'tasks', label: 'All Tasks', key: '2' },
  { id: 'topology', label: 'Topology', key: '3' },
  { id: 'press', label: 'Press', key: '4' },
  { id: 'audit', label: 'Audit', key: '5' },
];

const _OPTIONAL_VIEWS = [
  './views/topology_view.js',
  './views/press_view.js',
  './views/audit_view.js',
];

const _MAX_HISTORY = 50;

const _app = {
  store: new DataStore(),
  activeTab: 'exceptions',
  pendingFilter: '',
  paletteOpen: false,
  history: [],
  subStates: {},
  els: {},
};

function _cloneSubState(sub) {
  return sub && typeof sub === 'object' ? { ...sub } : null;
}

function _currentLabel() {
  const view = ViewRegistry.get(_app.activeTab);
  if (view && typeof view.getLabel === 'function') {
    const custom = view.getLabel(_app.subStates[_app.activeTab] || null);
    if (custom) return custom;
  }
  const tab = _TABS.find((t) => t.id === _app.activeTab);
  return tab ? tab.label : _app.activeTab;
}

function _snapshotCurrent() {
  return {
    tab: _app.activeTab,
    label: _currentLabel(),
    subState: _cloneSubState(_app.subStates[_app.activeTab]),
    selectedTaskId: _app.store.state.selectedTaskId || null,
  };
}

function _pushHistory(snap) {
  _app.history.push(snap);
  if (_app.history.length > _MAX_HISTORY) _app.history.shift();
  try {
    window.history.pushState({ srIdx: _app.history.length }, '');
  } catch (_) {
    /* opaque iframe safe */
  }
}

function _backLabel() {
  return _app.history.length ? _app.history[_app.history.length - 1].label : '';
}

function _goBack() {
  if (!_app.history.length) return;
  const prev = _app.history.pop();
  _app.activeTab = prev.tab;
  if (prev.subState) _app.subStates[prev.tab] = _cloneSubState(prev.subState);
  if (prev.selectedTaskId !== undefined) _app.store.state.selectedTaskId = prev.selectedTaskId;
  const view = ViewRegistry.get(prev.tab);
  if (view && typeof view.restore === 'function') {
    view.restore(prev.subState || null, _buildViewContext());
  }
  _renderActiveView();
}

function _buildBackBar() {
  if (!_app.history.length) return null;
  const label = _backLabel() || 'Previous';
  const btn = SafeDOM.el('button', {
    type: 'button',
    id: 'btn-nav-back',
    className: 'sr-back-btn',
    text: `← Back to ${label}`,
    attrs: { 'aria-label': `Back to ${label}`, title: 'Return to previous view (Alt+Left)' },
    on: { click: () => _goBack() },
  });
  return SafeDOM.el('div', { className: 'sr-back-bar' }, btn);
}

function _loadPrefs() {
  try {
    const t = window.localStorage.getItem(ThemeBridge.KEY);
    if (t === 'daylight' || t === 'obsidian') ThemeBridge.set(t);
    const d = window.localStorage.getItem(DensityBridge.KEY);
    if (d === 'roomy' || d === 'compact') DensityBridge.set(d);
  } catch (_) {
    /* opaque iframe safe */
  }
}

function _buildProjectSwitcher() {
  const sel = SafeDOM.el('select', {
    id: 'sr-project-switch',
    className: 'sr-select',
    attrs: { 'aria-label': 'Filter by project' },
    on: { change: (ev) => _app.store.setProject(ev.target.value) },
  });
  _app.els.projectSelect = sel;
  return sel;
}

function _syncProjectSwitcher() {
  const sel = _app.els.projectSelect;
  if (!sel) return;
  const projects = _app.store.state.projects || [];
  SafeDOM.clear(sel);
  sel.appendChild(SafeDOM.el('option', { value: 'all', text: `All Projects (${Math.max(1, projects.length)})` }));
  for (const p of projects) {
    sel.appendChild(SafeDOM.el('option', { value: p.id, text: `${p.name} (${p.task_count})` }));
  }
  sel.value = _app.store.state.repoFilter || 'all';
  sel.classList.toggle('hidden', projects.length <= 1);
}

function _buildHeader() {
  const dot = SafeDOM.el('span', { id: 'sr-sse-dot', className: 'sr-sse-dot' });
  const brand = SafeDOM.el('div', { className: 'sr-brand' },
    SafeDOM.el('img', { className: 'sr-logo', attrs: { src: '/favicon.svg', alt: 'StigmeRig' } }),
    SafeDOM.el('span', { className: 'sr-brand-title', text: 'StigmeRig' }),
    dot,
  );
  const nav = SafeDOM.el('nav', { className: 'sr-nav', attrs: { 'aria-label': 'Primary views' } });
  _app.els.tabs = {};
  for (const tab of _TABS) {
    const btn = SafeDOM.el('button', {
      type: 'button',
      id: `btn-view-${tab.id}`,
      className: 'sr-tab',
      text: tab.label,
      title: `${tab.label} (Shortcut: ${tab.key})`,
      attrs: { 'aria-label': `${tab.label} (shortcut ${tab.key})` },
      on: { click: () => _setTab(tab.id) },
    });
    _app.els.tabs[tab.id] = btn;
    nav.appendChild(btn);
  }
  const densityBtn = SafeDOM.el('button', {
    type: 'button',
    id: 'btn-density',
    className: 'sr-chip',
    text: DensityBridge.get() === 'roomy' ? 'Roomy' : 'Compact',
    title: 'Toggle density (D)',
    on: { click: () => DensityBridge.toggle() },
  });
  const themeBtn = SafeDOM.el('button', {
    type: 'button',
    id: 'btn-theme',
    className: 'sr-chip',
    text: ThemeBridge.get() === 'daylight' ? 'Daylight' : 'Obsidian',
    title: 'Toggle theme (T)',
    on: { click: () => ThemeBridge.toggle() },
  });
  const cmdBtn = SafeDOM.el('button', {
    type: 'button',
    id: 'btn-cmd',
    className: 'sr-chip',
    text: 'Ctrl+K',
    title: 'Open command palette',
    on: { click: () => _togglePalette(true) },
  });
  _app.els.sseDot = dot;
  _app.els.densityBtn = densityBtn;
  _app.els.themeBtn = themeBtn;
  const actions = SafeDOM.el('div', { className: 'sr-actions' }, _buildProjectSwitcher(), cmdBtn, densityBtn, themeBtn);
  return SafeDOM.el('header', { className: 'sr-header' }, brand, nav, actions);
}

function _buildUpdateBanner() {
  const host = SafeDOM.el('div', { id: 'sr-update-banner', className: 'sr-update-banner hidden', attrs: { role: 'status', 'aria-live': 'polite' } });
  _app.els.updateBanner = host;
  return host;
}

function _syncUpdateBanner() {
  const host = _app.els.updateBanner;
  if (!host) return;
  const upd = (_app.store.state && _app.store.state.updateState) || {};
  SafeDOM.clear(host);
  if (!upd.available) {
    host.classList.add('hidden');
    return;
  }
  host.classList.remove('hidden');
  host.appendChild(SafeDOM.el('span', { text: upd.reason || 'A new StigmeRig UI build is available.' }));
  const actions = SafeDOM.el('div', { className: 'sr-strip-actions' });
  if (upd.restartRequired && upd.selfRestart) {
    actions.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-btn-primary',
      text: 'Restart & Reload',
      on: { click: () => _app.store.requestServerRestart() },
    }));
  }
  actions.appendChild(SafeDOM.el('button', {
    type: 'button',
    className: upd.restartRequired && upd.selfRestart ? 'sr-chip' : 'sr-btn-primary',
    text: upd.restartRequired && upd.selfRestart ? 'Reload' : 'Reload Now',
    on: { click: () => window.location.reload() },
  }));
  host.appendChild(actions);
}

function _buildFooter() {
  const ver = SafeDOM.el('span', { className: 'mono', text: 'stigmerig v0.14.0 loopback 127.0.0.1' });
  _app.els.footerVer = ver;
  return SafeDOM.el('footer', { className: 'sr-footer' },
    ver,
    SafeDOM.el('span', { text: '1-5 views  Alt+Left back  / filter  J/K select  D density  T theme  Ctrl+K palette' }),
  );
}

function _renderFallbackView(tabId) {
  return SafeDOM.el('section', { className: 'sr-card' },
    SafeDOM.el('h2', { className: 'sr-section-title', text: `${tabId.toUpperCase()} view loading` }),
    SafeDOM.el('p', { className: 'muted', text: 'Module scheduled in Wave 3.' }),
  );
}

function _buildViewContext() {
  return {
    store: _app.store,
    widgets: WidgetRegistry,
    navigate: (tabId, filter = '', opts = {}) => {
      const isDrill = Boolean(filter) || opts.drillDown === true;
      if (isDrill) {
        _pushHistory(_snapshotCurrent());
        _app.pendingFilter = filter;
        const tasks = _app.store.state.tasks || [];
        if (filter && tasks.some((t) => t.id === filter)) {
          _app.store.selectTask(filter);
        }
        _setTab(tabId, { preserveHistory: true });
        return;
      }
      _setTab(tabId);
    },
    pushSubView: (label, nextSubState) => {
      const snap = _snapshotCurrent();
      if (label) snap.label = label;
      _pushHistory(snap);
      _app.subStates[_app.activeTab] = _cloneSubState(nextSubState);
    },
    setSubState: (subState) => {
      _app.subStates[_app.activeTab] = _cloneSubState(subState);
    },
    getSubState: () => _cloneSubState(_app.subStates[_app.activeTab]),
    clearHistory: () => { _app.history.length = 0; },
    canGoBack: () => _app.history.length > 0,
    backLabel: _backLabel,
    goBack: _goBack,
    consumePendingFilter: () => {
      const f = _app.pendingFilter;
      _app.pendingFilter = '';
      return f;
    },
  };
}

function _renderActiveView() {
  const main = _app.els.main;
  if (!main) return;
  SafeDOM.clear(main);
  for (const [id, btn] of Object.entries(_app.els.tabs || {})) {
    const active = id === _app.activeTab;
    btn.classList.toggle('active', active);
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  }
  const backBar = _buildBackBar();
  if (backBar) main.appendChild(backBar);
  const view = ViewRegistry.get(_app.activeTab);
  const node = view && typeof view.render === 'function'
    ? view.render(_buildViewContext())
    : _renderFallbackView(_app.activeTab);
  main.appendChild(node);
  if (_app.els.sseDot) _app.els.sseDot.classList.toggle('live', _app.store.sseState === 'live');
  if (_app.els.footerVer && _app.store.appVersion) {
    _app.els.footerVer.textContent = `stigmerig v${_app.store.appVersion} loopback 127.0.0.1`;
  }
  _syncUpdateBanner();
  _syncProjectSwitcher();
}

function _setTab(tabId, opts = {}) {
  if (!_TABS.some((t) => t.id === tabId)) return;
  if (opts.preserveHistory !== true) {
    _app.history.length = 0;
    const view = ViewRegistry.get(tabId);
    if (view && typeof view.reset === 'function') view.reset(_buildViewContext());
  }
  _app.activeTab = tabId;
  _renderActiveView();
}

function _togglePalette(open) {
  _app.paletteOpen = Boolean(open);
  const host = _app.els.paletteHost;
  if (!host) return;
  host.classList.toggle('hidden', !_app.paletteOpen);
  if (_app.paletteOpen && _app.els.paletteInput) {
    _app.els.paletteInput.value = '';
    _app.els.paletteInput.focus();
  }
}

function _paletteActions() {
  const actions = [
    ..._TABS.map((t) => ({ label: `View ${t.label} (${t.key})`, run: () => _setTab(t.id) })),
    { label: 'Toggle Density (D)', run: () => DensityBridge.toggle() },
    { label: 'Toggle Theme (T)', run: () => ThemeBridge.toggle() },
    { label: 'Refresh Queue', run: () => _app.store.refresh() },
    { label: 'Force Reload UI', run: () => window.location.reload() },
  ];
  if (_app.store.selfRestart) {
    actions.push({ label: 'Restart UI Server', run: () => _app.store.requestServerRestart() });
  }
  return actions;
}

function _renderPaletteList(query) {
  const list = _app.els.paletteList;
  if (!list) return;
  SafeDOM.clear(list);
  const q = String(query || '').trim().toLowerCase();
  const items = _paletteActions().filter((a) => !q || a.label.toLowerCase().includes(q));
  for (const item of items) {
    list.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      text: item.label,
      on: {
        click: () => {
          _togglePalette(false);
          item.run();
        },
      },
    }));
  }
}

function _buildPalette() {
  const input = SafeDOM.el('input', {
    className: 'sr-filter-input',
    placeholder: 'Jump to view or run action...',
    on: { input: (ev) => _renderPaletteList(ev.target.value) },
  });
  const list = SafeDOM.el('div', { className: 'sr-col' });
  const backdrop = SafeDOM.el('div', {
    className: 'sr-palette-backdrop hidden',
    on: { click: (ev) => { if (ev.target === backdrop) _togglePalette(false); } },
  }, SafeDOM.el('div', { className: 'sr-palette-box', attrs: { role: 'dialog', 'aria-label': 'Command Palette' } }, input, list));
  _app.els.paletteHost = backdrop;
  _app.els.paletteInput = input;
  _app.els.paletteList = list;
  _renderPaletteList('');
  return backdrop;
}

function _isTypingTarget(target) {
  if (!target) return false;
  const tag = String(target.tagName || '').toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(target.isContentEditable);
}

function _handleGlobalKey(ev) {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
    ev.preventDefault();
    _togglePalette(!_app.paletteOpen);
    return;
  }
  if (ev.key === 'Escape' && _app.paletteOpen) {
    _togglePalette(false);
    return;
  }
  if (_isTypingTarget(ev.target)) return;
  if (ev.altKey && ev.key === 'ArrowLeft') {
    ev.preventDefault();
    _goBack();
    return;
  }
  const tabHit = _TABS.find((t) => t.key === ev.key);
  if (tabHit) {
    _setTab(tabHit.id);
    return;
  }
  if (ev.key === '/') {
    ev.preventDefault();
    _setTab('tasks');
    const inp = document.getElementById('sr-task-filter');
    if (inp) inp.focus();
  } else if (ev.key.toLowerCase() === 'd') {
    DensityBridge.toggle();
  } else if (ev.key.toLowerCase() === 't') {
    ThemeBridge.toggle();
  }
}

async function _loadOptionalViews() {
  for (const modPath of _OPTIONAL_VIEWS) {
    try {
      await import(modPath);
    } catch (_) {
      /* Wave 3 module not yet installed */
    }
  }
}

async function _boot() {
  _loadPrefs();
  const root = document.getElementById('app-root');
  if (!root) return;
  SafeDOM.clear(root);
  const main = SafeDOM.el('main', { className: 'sr-main', id: 'sr-main' });
  _app.els.main = main;
  root.appendChild(_buildHeader());
  root.appendChild(_buildUpdateBanner());
  root.appendChild(main);
  root.appendChild(_buildFooter());
  root.appendChild(_buildPalette());
  window.addEventListener('keydown', _handleGlobalKey);
  window.addEventListener('popstate', () => {
    if (_app.history.length) _goBack();
  });
  window.addEventListener('stigmerig:theme', () => {
    if (_app.els.themeBtn) _app.els.themeBtn.textContent = ThemeBridge.get() === 'daylight' ? 'Daylight' : 'Obsidian';
  });
  window.addEventListener('stigmerig:density', () => {
    if (_app.els.densityBtn) _app.els.densityBtn.textContent = DensityBridge.get() === 'roomy' ? 'Roomy' : 'Compact';
  });
  _app.store.subscribe(_renderActiveView);
  await _loadOptionalViews();
  _renderActiveView();
  await _app.store.init();
}

_boot();
