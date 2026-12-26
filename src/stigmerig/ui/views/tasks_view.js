/* Keyboard-First All Tasks Split Workspace (Tab 2 — P2)
 * Live filter predicates, quick chips, J/K row navigation,
 * A/R/C split inspector, and mobile Needs You jump banner.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { query: '', chip: 'all', boundKeys: false, ctxRef: null };
const _CHIPS = [
  { id: 'all', label: 'All' },
  { id: 'needs', label: 'Needs You' },
  { id: 'working', label: 'Active' },
  { id: 'review', label: 'Review' },
  { id: 'blocked', label: 'Blocked' },
  { id: 'overlap', label: 'Overlap' },
];

function _hasOverlap(task, fileCounts) {
  const files = Array.isArray(task.touched_files) ? task.touched_files : (Array.isArray(task.layer2_files) ? task.layer2_files : []);
  return files.some((f) => (fileCounts.get(f) || 0) > 1);
}

function _buildFileCounts(tasks) {
  const counts = new Map();
  for (const t of tasks) {
    const files = Array.isArray(t.touched_files) ? t.touched_files : (Array.isArray(t.layer2_files) ? t.layer2_files : []);
    for (const f of files) counts.set(f, (counts.get(f) || 0) + 1);
  }
  return counts;
}

function _matchesToken(task, token, fileCounts) {
  const idx = token.indexOf(':');
  if (idx <= 0) {
    const hay = `${task.id || ''} ${task.title || ''} ${task.tags || ''} ${task.claimed_by || ''}`.toLowerCase();
    return hay.includes(token);
  }
  const key = token.slice(0, idx);
  const val = token.slice(idx + 1);
  if (key === 'status') return String(task.status || '').toLowerCase() === val;
  if (key === 'epic') return String(task.parent_id || '').toLowerCase().includes(val);
  if (key === 'tag') return String(task.tags || '').toLowerCase().includes(val);
  if (key === 'repo') return String(task.repo_id || task.repo || '').toLowerCase().includes(val);
  if (key === 'agent') return String(task.claimed_by || '').toLowerCase().includes(val);
  if (key === 'has' && val === 'overlap') return _hasOverlap(task, fileCounts);
  return true;
}

function _matchesChip(task, chip, fileCounts) {
  const st = String(task.status || '').toLowerCase();
  const tags = String(task.tags || '').toLowerCase();
  if (chip === 'all') return true;
  if (chip === 'needs') return st === 'review' || (st === 'blocked' && tags.includes('human-hold'));
  if (chip === 'overlap') return _hasOverlap(task, fileCounts);
  return st === chip;
}

function _filterTasks(tasks, query, chip) {
  const fileCounts = _buildFileCounts(tasks);
  const tokens = String(query || '').trim().toLowerCase().split(/\s+/).filter(Boolean);
  return tasks.filter((t) => _matchesChip(t, chip, fileCounts) && tokens.every((tok) => _matchesToken(t, tok, fileCounts)));
}

function _badgeClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'blocked' || s === 'waiting_human') return 'sr-badge waiting_human';
  if (s === 'review') return 'sr-badge review';
  if (s === 'working') return 'sr-badge working';
  if (s === 'done') return 'sr-badge done';
  return 'sr-badge';
}

const _WAIT_CAP_SEC = 14400;

function _renderHandoffBlock(task) {
  const stageDetail = task.pipeline_stage && task.pipeline_stage.detail;
  const ho = task.handoff || null;
  const subtitle = stageDetail || (ho && ho.summary) || '';
  const trace = ho
    ? `${ho.asked_by || 'agent'} -> ${ho.recipient_id || 'queue'} (return to ${ho.return_to || ho.asked_by || 'agent'})`
    : 'Direct queue task';
  const waitSec = Math.max(0, Number(task.wait_seconds || 0));
  const pct = Math.min(100, Math.round((waitSec / _WAIT_CAP_SEC) * 100));
  const waitLabel = task.wait_label || '<1m';
  const fill = SafeDOM.el('div', { className: 'sr-wait-fill', style: { width: `${pct}%` } });
  const bar = SafeDOM.el('div', { className: 'sr-wait-bar', attrs: { role: 'progressbar', 'aria-valuenow': String(pct), 'aria-valuemin': '0', 'aria-valuemax': '100' } }, fill);
  return SafeDOM.el('div', { className: 'sr-col' },
    subtitle ? SafeDOM.el('p', { className: 'sr-strip-body', text: subtitle }) : null,
    SafeDOM.el('div', {},
      SafeDOM.el('span', { className: 'muted', text: 'WHO ASKED WHOM' }),
      SafeDOM.el('p', { className: 'sr-strip-body mono', text: trace }),
    ),
    SafeDOM.el('div', {},
      SafeDOM.el('span', { className: 'muted', text: `WAIT TIME — ${waitLabel}` }),
      bar,
    ),
  );
}

function _renderInspector(task, store) {
  if (!task) {
    return SafeDOM.el('aside', { className: 'sr-card sr-inspector' },
      SafeDOM.el('p', { className: 'muted', text: 'Select a task with J/K or click a row.' }),
    );
  }
  const st = String(task.status || 'todo').toLowerCase();
  const cliCmd = `stigmerig task get --id ${task.id}`;
  const actions = SafeDOM.el('div', { className: 'sr-strip-actions' },
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-btn-primary',
      text: 'Approve (A)',
      on: { click: () => store.resolveNeedsYou(task.id, 'approve_once', 'Approved from All Tasks') },
    }),
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-btn-danger',
      text: 'Return (R)',
      on: { click: () => store.moveTaskStatus(task.id, 'todo', 'Returned from All Tasks') },
    }),
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-chip',
      text: 'Copy CLI (C)',
      on: { click: async () => SafeDOM.toast((await SafeDOM.copyText(cliCmd)) ? 'CLI copied' : cliCmd, 'ok') },
    }),
  );
  const diagnostics = SafeDOM.el('details', { className: 'sr-details' },
    SafeDOM.el('summary', { text: 'Handoff & diagnostics' }),
    _renderHandoffBlock(task),
    SafeDOM.el('p', { className: 'sr-strip-body', text: `Parent: ${task.parent_id || 'none'}  Agent: ${task.claimed_by || 'unclaimed'}` }),
    SafeDOM.el('p', { className: 'muted', text: 'Completion via HTTP Done stays blocked (403); use CLI verifier handoff.' }),
  );
  return SafeDOM.el('aside', { className: 'sr-card sr-inspector' },
    SafeDOM.el('div', { className: 'sr-strip-head' },
      SafeDOM.el('span', { className: 'mono', text: task.id }),
      SafeDOM.el('span', { className: _badgeClass(st), text: st.toUpperCase() }),
    ),
    SafeDOM.el('h3', { className: 'sr-strip-title', text: task.title || task.id }),
    actions,
    diagnostics,
  );
}

function _isEditable(target) {
  if (!target) return false;
  const tag = String(target.tagName || '').toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(target.isContentEditable);
}

function _moveSelection(ctx, delta) {
  const rows = _filterTasks(ctx.store.filteredTasks(), _state.query, _state.chip);
  if (!rows.length) return;
  const curIdx = rows.findIndex((t) => t.id === ctx.store.state.selectedTaskId);
  const nextIdx = Math.max(0, Math.min(rows.length - 1, (curIdx < 0 ? 0 : curIdx) + delta));
  ctx.store.selectTask(rows[nextIdx].id);
}

function _bindTaskKeys() {
  if (_state.boundKeys) return;
  _state.boundKeys = true;
  window.addEventListener('keydown', (ev) => {
    const ctx = _state.ctxRef;
    if (!ctx || _isEditable(ev.target)) return;
    if (!document.getElementById('sr-task-filter')) return;
    const k = ev.key.toLowerCase();
    if (k === 'j') _moveSelection(ctx, 1);
    else if (k === 'k') _moveSelection(ctx, -1);
    else if (k === 'a' && ctx.store.state.selectedTaskId) ctx.store.resolveNeedsYou(ctx.store.state.selectedTaskId, 'approve_once', 'Hotkey A');
    else if (k === 'r' && ctx.store.state.selectedTaskId) ctx.store.moveTaskStatus(ctx.store.state.selectedTaskId, 'todo', 'Hotkey R');
    else if (k === 'c' && ctx.store.state.selectedTaskId) SafeDOM.copyText(`stigmerig task get --id ${ctx.store.state.selectedTaskId}`);
  });
}

function _renderClearFilterBtn(ctx) {
  if (!_state.query && _state.chip === 'all') return null;
  return SafeDOM.el('button', {
    type: 'button',
    id: 'btn-clear-filter',
    className: 'sr-back-btn',
    text: 'Clear Filter',
    on: {
      click: () => {
        _state.query = '';
        _state.chip = 'all';
        if (typeof ctx.setSubState === 'function') ctx.setSubState({ query: '', chip: 'all' });
        ctx.store.emit();
      },
    },
  });
}

function _renderTasks(ctx) {
  _state.ctxRef = ctx;
  _bindTaskKeys();
  const incoming = ctx.consumePendingFilter();
  if (incoming) _state.query = incoming;

  const root = SafeDOM.el('div');
  const needs = ctx.store.filteredNeedsYou();
  if (needs.length) {
    root.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-banner-jump',
      text: `${needs.length} Needs You escalation(s) — Jump to Exceptions`,
      on: { click: () => ctx.navigate('exceptions') },
    }));
  }

  const input = SafeDOM.el('input', {
    id: 'sr-task-filter',
    className: 'sr-filter-input',
    value: _state.query,
    placeholder: 'Filter: status:review epic:EPC tag:security repo:x agent:y has:overlap',
    on: {
      input: (ev) => {
        _state.query = ev.target.value;
        _updateListHost(ctx);
      },
    },
  });
  const bar = SafeDOM.el('div', { className: 'sr-tasks-bar' }, input);
  for (const chip of _CHIPS) {
    bar.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: `sr-chip${_state.chip === chip.id ? ' active' : ''}`,
      text: chip.label,
      on: {
        click: () => {
          _state.chip = chip.id;
          if (typeof ctx.setSubState === 'function') ctx.setSubState({ query: _state.query, chip: _state.chip });
          ctx.store.emit();
        },
      },
    }));
  }
  const clrBtn = _renderClearFilterBtn(ctx);
  if (clrBtn) bar.appendChild(clrBtn);
  root.appendChild(bar);
  const split = SafeDOM.el('div', { className: 'sr-split', id: 'sr-tasks-split' });
  root.appendChild(split);
  _populateSplit(split, ctx);
  return root;
}

function _updateListHost(ctx) {
  const split = document.getElementById('sr-tasks-split');
  if (split) _populateSplit(split, ctx);
}

function _populateSplit(split, ctx) {
  SafeDOM.clear(split);
  const rows = _filterTasks(ctx.store.filteredTasks(), _state.query, _state.chip);
  const listBox = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!rows.length) {
    listBox.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No matching tasks.' }));
  }
  for (const t of rows) {
    const sel = t.id === ctx.store.state.selectedTaskId;
    listBox.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: `sr-mini-row${sel ? ' selected' : ''}`,
      on: { click: () => ctx.store.selectTask(t.id) },
    },
    SafeDOM.el('span', { className: 'mono', text: t.id }),
    SafeDOM.el('span', { className: 'sr-row-title', text: t.title || t.id }),
    SafeDOM.el('span', { className: _badgeClass(t.status), text: String(t.status || '').toUpperCase() }),
    ));
  }
  const active = rows.find((t) => t.id === ctx.store.state.selectedTaskId) || rows[0] || null;
  split.appendChild(listBox);
  split.appendChild(_renderInspector(active, ctx.store));
}

ViewRegistry.register('tasks', {
  title: 'All Tasks',
  render: _renderTasks,
  getLabel: (sub) => {
    const s = sub || _state;
    return s.query ? `Tasks (${s.query})` : 'All Tasks';
  },
  restore: (subState) => {
    if (!subState) return;
    _state.query = String(subState.query || '');
    _state.chip = String(subState.chip || 'all');
  },
});
