/* Swarm Topology and Wave DAG View (Tab 3 — P3)
 * Programmatic SVG via document.createElementNS only.
 * Balanced 3-column layout for single-status epics, blast-radius dimming,
 * 136px right-side gutter overlap arcs, and mobile vertical wave cards.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { epicId: 'all', selectedId: null, mode: 'dag', replayIndex: null };
const _STAGE_COLS = ['PLANNED', 'ACTIVE', 'REVIEW', 'BLOCKED', 'DONE'];
const _DOT_CLASS = { PLANNED: '', ACTIVE: 'active', REVIEW: 'review', BLOCKED: 'blocked', DONE: 'done' };
const _COL_X = [24, 260, 496];
const _NODE_W = 200;
const _NODE_H = 56;
const _ROW_GAP = 72;
const _GUTTER_W = 136;

function _taskFiles(task) {
  if (Array.isArray(task.touched_files)) return task.touched_files;
  if (Array.isArray(task.layer2_files)) return task.layer2_files;
  return [];
}

function _shortFile(path) {
  const parts = String(path || '').split(/[/\\]/);
  return parts[parts.length - 1] || path;
}

function _scopeTasks(tasks) {
  if (_state.epicId === 'all') return tasks.slice(0, 24);
  return tasks.filter((t) => t.id === _state.epicId || t.parent_id === _state.epicId);
}

function _bucketColumns(tasks) {
  const cols = [[], [], []];
  const statuses = new Set(tasks.map((t) => String(t.status || 'todo').toLowerCase()));
  if (statuses.size <= 1) {
    tasks.forEach((t, idx) => cols[idx % 3].push(t));
    return cols;
  }
  for (const t of tasks) {
    const s = String(t.status || 'todo').toLowerCase();
    if (s === 'working' || s === 'review' || s === 'blocked') cols[1].push(t);
    else if (s === 'done' || s === 'cancelled' || s === 'canceled') cols[2].push(t);
    else cols[0].push(t);
  }
  return cols;
}

function _layoutNodes(cols) {
  const pos = new Map();
  let maxRows = 1;
  cols.forEach((list, cIdx) => {
    if (list.length > maxRows) maxRows = list.length;
    list.forEach((task, rIdx) => {
      pos.set(task.id, { task, x: _COL_X[cIdx], y: 30 + rIdx * _ROW_GAP, col: cIdx });
    });
  });
  return { pos, height: Math.max(180, 60 + maxRows * _ROW_GAP) };
}

function _findOverlaps(tasks) {
  const byFile = new Map();
  for (const t of tasks) {
    for (const f of _taskFiles(t)) {
      if (!byFile.has(f)) byFile.set(f, []);
      byFile.get(f).push(t.id);
    }
  }
  const edges = [];
  for (const [file, ids] of byFile.entries()) {
    const uniq = Array.from(new Set(ids));
    if (uniq.length > 1) edges.push({ file, a: uniq[0], b: uniq[1] });
  }
  return edges.slice(0, 6);
}

function _drawOverlapArc(svg, edge, pos, svgW) {
  const pa = pos.get(edge.a);
  const pb = pos.get(edge.b);
  if (!pa || !pb) return;
  const x1 = pa.x + _NODE_W;
  const y1 = pa.y + _NODE_H / 2;
  const x2 = pb.x + _NODE_W;
  const y2 = pb.y + _NODE_H / 2;
  const cx = svgW - _GUTTER_W + 24;
  const d = `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
  svg.appendChild(SafeDOM.svgEl('path', {
    d,
    fill: 'none',
    stroke: 'var(--status-blocked)',
    'stroke-width': '1.5',
    'stroke-dasharray': '4 3',
  }));
  const midY = (y1 + y2) / 2;
  svg.appendChild(SafeDOM.svgEl('text', {
    x: cx + 6,
    y: midY + 4,
    fill: 'var(--status-blocked)',
    stroke: 'var(--bg-inset)',
    'stroke-width': '3',
    'paint-order': 'stroke',
    'font-size': '10',
    'font-family': 'var(--font-mono)',
  }, _shortFile(edge.file)));
}

function _drawNode(svg, info, overlapIds, rerender) {
  const { task, x, y } = info;
  const dim = _state.selectedId && _state.selectedId !== task.id && !overlapIds.has(task.id);
  const hasOv = overlapIds.has(task.id);
  const g = SafeDOM.svgEl('g', {
    transform: `translate(${x}, ${y})`,
    opacity: dim ? '0.35' : '1',
    style: 'cursor:pointer',
  });
  g.addEventListener('click', () => {
    _state.selectedId = _state.selectedId === task.id ? null : task.id;
    rerender();
  });
  g.appendChild(SafeDOM.svgEl('rect', {
    width: _NODE_W,
    height: _NODE_H,
    rx: '6',
    fill: 'var(--bg-card)',
    stroke: hasOv ? 'var(--status-blocked)' : 'var(--border-strong)',
    'stroke-width': _state.selectedId === task.id ? '2' : '1',
  }));
  g.appendChild(SafeDOM.svgEl('text', {
    x: '10',
    y: '20',
    fill: 'var(--accent-strong)',
    'font-size': '11',
    'font-family': 'var(--font-mono)',
  }, task.id));
  const label = String(task.title || task.id).slice(0, 26);
  g.appendChild(SafeDOM.svgEl('text', {
    x: '10',
    y: '40',
    fill: 'var(--ink-primary)',
    'font-size': '11.5',
  }, label));
  svg.appendChild(g);
}

function _renderMobileCards(tasks, overlapIds) {
  const wrap = SafeDOM.el('div', { className: 'sr-col' });
  for (const t of tasks.slice(0, 12)) {
    const head = SafeDOM.el('div', { className: 'sr-strip-head' },
      SafeDOM.el('span', { className: 'mono', text: t.id }),
      SafeDOM.el('span', { className: 'sr-badge', text: String(t.status || 'todo').toUpperCase() }),
      overlapIds.has(t.id) ? SafeDOM.el('span', { className: 'sr-badge blocked', text: 'OVERLAP' }) : null,
    );
    wrap.appendChild(SafeDOM.el('div', { className: 'sr-card' },
      head,
      SafeDOM.el('div', { className: 'sr-strip-title', text: t.title || t.id }),
    ));
  }
  return wrap;
}

function _mapMatrixColumn(status) {
  const s = String(status || 'todo').toLowerCase();
  if (s === 'working') return 'ACTIVE';
  if (s === 'review') return 'REVIEW';
  if (s === 'blocked' || s === 'human_hold') return 'BLOCKED';
  if (s === 'done' || s === 'cancelled' || s === 'canceled' || s === 'archived') return 'DONE';
  return 'PLANNED';
}

function _buildMatrixRows(tasks) {
  const groups = new Map();
  for (const t of tasks) {
    const key = t.parent_id || t.repo_id || 'Unassigned';
    if (!groups.has(key)) groups.set(key, { PLANNED: 0, ACTIVE: 0, REVIEW: 0, BLOCKED: 0, DONE: 0 });
    groups.get(key)[_mapMatrixColumn(t.status)] += 1;
  }
  return Array.from(groups.entries()).slice(0, 18);
}

function _renderModeToggle(rerender) {
  const mk = (id, label) => SafeDOM.el('button', {
    type: 'button',
    className: `sr-chip${_state.mode === id ? ' active' : ''}`,
    text: label,
    on: {
      click: () => {
        _state.mode = id;
        rerender();
      },
    },
  });
  return SafeDOM.el('div', { className: 'sr-toggle-group', attrs: { role: 'group', 'aria-label': 'Topology view mode' } },
    mk('dag', 'Wave DAG'),
    mk('matrix', 'Live Matrix'),
  );
}

function _renderScrubber(chronoItems, rerender) {
  const maxIdx = Math.max(0, chronoItems.length - 1);
  const current = _state.replayIndex === null ? maxIdx : Math.min(_state.replayIndex, maxIdx);
  const label = _state.replayIndex === null ? `Live (${chronoItems.length})` : `Replay ${current + 1}/${chronoItems.length}`;
  const range = SafeDOM.el('input', {
    type: 'range',
    value: String(current),
    disabled: chronoItems.length <= 1,
    attrs: { min: '0', max: String(maxIdx), 'aria-label': 'Timeline replay scrubber' },
    on: {
      input: (ev) => {
        const val = Number(ev.target.value);
        _state.replayIndex = val >= maxIdx ? null : val;
        rerender();
      },
    },
  });
  const liveBtn = SafeDOM.el('button', {
    type: 'button',
    className: `sr-chip${_state.replayIndex === null ? ' active' : ''}`,
    text: 'Live',
    on: {
      click: () => {
        _state.replayIndex = null;
        rerender();
      },
    },
  });
  return SafeDOM.el('div', { className: 'sr-scrubber' },
    SafeDOM.el('span', { className: 'mono muted', text: label }),
    range,
    liveBtn,
  );
}

function _renderMatrixGrid(tasks) {
  const grid = SafeDOM.el('div', { className: 'sr-card sr-matrix' },
    SafeDOM.el('span', { className: 'muted', text: 'EPIC / GROUP' }),
    _STAGE_COLS.map((c) => SafeDOM.el('span', { className: 'muted', text: c })),
  );
  const rows = _buildMatrixRows(tasks);
  if (!rows.length) {
    grid.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No tasks in current filter.' }));
    return grid;
  }
  for (const [label, counts] of rows) {
    grid.appendChild(SafeDOM.el('span', { className: 'mono sr-row-title', text: label }));
    for (const col of _STAGE_COLS) {
      const n = counts[col];
      grid.appendChild(SafeDOM.el('div', { className: 'sr-matrix-cell' },
        n > 0 ? SafeDOM.el('span', { className: `sr-matrix-dot ${_DOT_CLASS[col]}` }) : null,
        SafeDOM.el('span', { text: String(n) }),
      ));
    }
  }
  return grid;
}

function _renderActivityFeed(chronoItems) {
  const feed = SafeDOM.el('div', { className: 'sr-card sr-feed' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: 'Activity Feed' }),
  );
  if (!chronoItems.length) {
    feed.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No public events recorded yet.' }));
    return feed;
  }
  const endIdx = _state.replayIndex === null ? chronoItems.length - 1 : Math.min(_state.replayIndex, chronoItems.length - 1);
  const slice = chronoItems.slice(0, endIdx + 1).reverse();
  for (const item of slice) {
    feed.appendChild(SafeDOM.el('div', { className: 'sr-mini-row' },
      SafeDOM.el('span', { className: 'mono muted', text: item.wait_label || '<1m' }),
      SafeDOM.el('span', { className: 'sr-row-title', text: item.text || item.topic || 'event' }),
      SafeDOM.el('span', { className: 'sr-badge', text: item.task_id || 'SYS' }),
    ));
  }
  return feed;
}

function _renderLiveMatrix(allTasks, activity, rerender) {
  const chrono = Array.isArray(activity) ? activity.slice().reverse() : [];
  return SafeDOM.el('div', { className: 'sr-col' },
    _renderScrubber(chrono, rerender),
    SafeDOM.el('div', { className: 'sr-matrix-layout' },
      _renderMatrixGrid(allTasks),
      _renderActivityFeed(chrono),
    ),
  );
}

function _renderTopology(ctx) {
  const allTasks = ctx.store.filteredTasks();
  const epics = ctx.store.state.epics || [];
  const rerender = () => ctx.store.emit();

  const sel = SafeDOM.el('select', {
    className: 'sr-select',
    attrs: { 'aria-label': 'Select epic for topology' },
    on: {
      change: (ev) => {
        _state.epicId = ev.target.value;
        _state.selectedId = null;
        rerender();
      },
    },
  });
  sel.appendChild(SafeDOM.el('option', { value: 'all', text: 'All Epics (Top 24)' }));
  for (const ep of epics) {
    sel.appendChild(SafeDOM.el('option', { value: ep.id, text: `${ep.id} — ${ep.done}/${ep.total}` }));
  }
  sel.value = _state.epicId;

  const head = SafeDOM.el('div', { className: 'sr-section-head' },
    SafeDOM.el('h2', { className: 'sr-section-title', text: 'Swarm Topology & Wave DAG' }),
    _renderModeToggle(rerender),
    _state.mode === 'dag' ? sel : null,
  );
  if (_state.mode === 'matrix') {
    return SafeDOM.el('div', { className: 'sr-col' }, head, _renderLiveMatrix(allTasks, ctx.store.state.activity, rerender));
  }

  const scoped = _scopeTasks(allTasks);
  const cols = _bucketColumns(scoped);
  const { pos, height } = _layoutNodes(cols);
  const overlaps = _findOverlaps(scoped);
  const overlapIds = new Set();
  for (const e of overlaps) {
    overlapIds.add(e.a);
    overlapIds.add(e.b);
  }

  const svgW = _COL_X[2] + _NODE_W + _GUTTER_W + 24;
  const svg = SafeDOM.svgEl('svg', { viewBox: `0 0 ${svgW} ${height}`, width: '100%', role: 'img', 'aria-label': 'Swarm topology wave graph' });
  for (const e of overlaps) _drawOverlapArc(svg, e, pos, svgW);
  for (const info of pos.values()) _drawNode(svg, info, overlapIds, rerender);

  const note = SafeDOM.el('p', { className: 'muted', text: `${scoped.length} task(s), ${overlaps.length} file-overlap hotspot arc(s). Click any node to highlight blast radius.` });
  return SafeDOM.el('div', { className: 'sr-col' },
    head,
    note,
    SafeDOM.el('div', { className: 'sr-svg-wrap' }, svg),
    _renderMobileCards(scoped, overlapIds),
  );
}

ViewRegistry.register('topology', {
  title: 'Topology',
  render: _renderTopology,
});
