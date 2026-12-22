/* Swarm Topology and Wave DAG View (Tab 3 — P3)
 * Programmatic SVG via document.createElementNS only.
 * Balanced 3-column layout for single-status epics, blast-radius dimming,
 * 136px right-side gutter overlap arcs, and mobile vertical wave cards.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { epicId: 'all', selectedId: null };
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

  const head = SafeDOM.el('div', { className: 'sr-section-head' },
    SafeDOM.el('h2', { className: 'sr-section-title', text: 'Swarm Topology & Wave DAG' }),
    sel,
  );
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
