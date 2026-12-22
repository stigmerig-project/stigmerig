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

const _app = {
  store: new DataStore(),
  activeTab: 'exceptions',
  pendingFilter: '',
  paletteOpen: false,
  els: {},
};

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
      text: `${tab.key} ${tab.label}`,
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

function _buildFooter() {
  return SafeDOM.el('footer', { className: 'sr-footer' },
    SafeDOM.el('span', { className: 'mono', text: 'stigmerig v0.12.0 loopback 127.0.0.1' }),
    SafeDOM.el('span', { text: '1-5 views  / filter  J/K select  D density  T theme  Ctrl+K palette' }),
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
    navigate: (tabId, filter = '') => {
      _app.pendingFilter = filter;
      _setTab(tabId);
    },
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
    btn.classList.toggle('active', id === _app.activeTab);
  }
  const view = ViewRegistry.get(_app.activeTab);
  const node = view && typeof view.render === 'function'
    ? view.render(_buildViewContext())
    : _renderFallbackView(_app.activeTab);
  main.appendChild(node);
  if (_app.els.sseDot) _app.els.sseDot.classList.toggle('live', _app.store.sseState === 'live');
  _syncProjectSwitcher();
}

function _setTab(tabId) {
  if (!_TABS.some((t) => t.id === tabId)) return;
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
  return [
    ..._TABS.map((t) => ({ label: `View ${t.label} (${t.key})`, run: () => _setTab(t.id) })),
    { label: 'Toggle Density (D)', run: () => DensityBridge.toggle() },
    { label: 'Toggle Theme (T)', run: () => ThemeBridge.toggle() },
    { label: 'Refresh Queue', run: () => _app.store.refresh() },
  ];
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
  root.appendChild(main);
  root.appendChild(_buildFooter());
  root.appendChild(_buildPalette());
  window.addEventListener('keydown', _handleGlobalKey);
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
