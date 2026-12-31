/* Exceptions Mission Control View (Tab 1 — P1)
 * Cowan <= 4-chunk triage strips, unified WAITING HUMAN badges,
 * File Overlap Hotspots rail, and Solo-mode auto-hidden governance widgets.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const STALLED_AFTER_SEC = 3600;

function _computeHeadlineCounts(tasks, escalations) {
  let active = 0;
  let blocked = 0;
  let stalled = 0;
  for (const t of tasks) {
    const st = String(t.status || '').toLowerCase();
    if (st === 'working') {
      active += 1;
      if (Number(t.wait_seconds || 0) >= STALLED_AFTER_SEC) stalled += 1;
    } else if (st === 'blocked' || st === 'human_hold') {
      blocked += 1;
    }
  }
  return { active, waiting: escalations.length, blocked, stalled };
}

function _formatFleetHeadline(tasks, escalations, state) {
  const repo = state.repoFilter || 'all';
  const serverLine = state.needsYou && state.needsYou.fleet_headline;
  if (repo === 'all' && typeof serverLine === 'string' && serverLine.trim()) {
    return serverLine.trim();
  }
  const c = _computeHeadlineCounts(tasks, escalations);
  if (!c.active && !c.waiting && !c.blocked) return '0 active tasks. Queue is clear.';
  const parts = [`${c.active} ${c.active === 1 ? 'task' : 'tasks'} active`];
  if (c.waiting) parts.push(`${c.waiting} waiting on you`);
  if (c.blocked) parts.push(`${c.blocked} blocked`);
  if (c.stalled) parts.push(`${c.stalled} stalled`);
  return `${parts.join(', ')}.`;
}

function _renderFleetHeadline(tasks, escalations, state) {
  return SafeDOM.el('p', {
    className: 'sr-headline',
    text: _formatFleetHeadline(tasks, escalations, state),
  });
}

function _badgeClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'waiting_human' || s === 'blocked') return 'sr-badge waiting_human';
  if (s === 'review') return 'sr-badge review';
  if (s === 'working') return 'sr-badge working';
  if (s === 'done') return 'sr-badge done';
  return 'sr-badge';
}

function _statusLabel(status) {
  const s = String(status || '').toLowerCase();
  return s === 'waiting_human' ? 'WAITING HUMAN' : s.toUpperCase();
}

function _riskBadge(label, value) {
  const isWarn = String(value || 'PASS').toUpperCase() === 'WARN';
  return SafeDOM.el('span', {
    className: isWarn ? 'sr-badge waiting_human' : 'sr-badge done',
    text: `${label}: ${isWarn ? 'WARN' : 'PASS'}`,
  });
}

function _renderEscalationCard(item, store) {
  const tid = item.task_id || item.id || '';
  const isCritical = item.severity === 'critical' || String(item.status || '').toLowerCase() === 'blocked';
  const gates = item.gates || {};
  const head = SafeDOM.el('div', { className: 'sr-strip-head' },
    SafeDOM.el('span', { className: 'mono', text: tid }),
    SafeDOM.el('span', { className: _badgeClass(item.status || 'waiting_human'), text: _statusLabel(item.status || 'waiting_human') }),
  );
  const body = SafeDOM.el('div', {},
    SafeDOM.el('h3', { className: 'sr-strip-title', text: item.title || tid }),
    SafeDOM.el('p', { className: 'sr-strip-body', text: item.reason || item.summary || 'Operator decision required.' }),
    item.risk_reason ? SafeDOM.el('p', { className: 'muted', text: item.risk_reason }) : null,
  );
  const meta = SafeDOM.el('div', { className: 'sr-strip-meta' },
    _riskBadge('Drift', item.scope_drift_badge || gates.scope_drift),
    _riskBadge('Collateral', item.collateral_edit_badge || gates.collateral_edit),
  );
  const actions = SafeDOM.el('div', { className: 'sr-strip-actions' },
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-btn-primary',
      text: 'Approve Once',
      on: { click: () => store.resolveNeedsYou(tid, 'approve_once', 'Approved from Exceptions') },
    }),
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-btn-danger',
      text: 'Reject',
      on: { click: () => store.resolveNeedsYou(tid, 'reject', 'Rejected from Exceptions') },
    }),
    SafeDOM.el('button', {
      type: 'button',
      className: 'sr-chip',
      text: 'Hold',
      on: { click: () => store.resolveNeedsYou(tid, 'defer', 'Deferred from Exceptions') },
    }),
  );
  return SafeDOM.el('article', { className: `sr-card sr-strip${isCritical ? ' critical' : ''}` }, head, body, meta, actions);
}

function _renderRecentClosures(tasks, navigate) {
  const done = tasks.filter((t) => String(t.status || '').toLowerCase() === 'done').slice(0, 6);
  const box = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!done.length) {
    box.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No verified closures yet.' }));
    return box;
  }
  for (const t of done) {
    box.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => navigate('tasks', t.id) },
    },
    SafeDOM.el('span', { className: 'mono', text: t.id }),
    SafeDOM.el('span', { className: 'sr-row-title', text: t.title || t.id }),
    SafeDOM.el('span', { className: 'sr-badge done', text: 'DONE' }),
    ));
  }
  return box;
}

function _collectOverlapHotspots(tasks) {
  const counts = new Map();
  for (const t of tasks) {
    const files = Array.isArray(t.touched_files) ? t.touched_files : (Array.isArray(t.layer2_files) ? t.layer2_files : []);
    for (const f of files) {
      counts.set(f, (counts.get(f) || 0) + 1);
    }
  }
  return Array.from(counts.entries())
    .filter((entry) => entry[1] > 1)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
}

function _renderIntegrityCard(state, escalations) {
  const tel = state.telemetry || {};
  const chainOk = tel.audit_chain_ok !== false;
  return SafeDOM.el('section', { className: 'sr-card' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: 'Integrity' }),
    SafeDOM.el('div', { className: 'sr-stat-grid' },
      SafeDOM.el('div', { className: 'sr-stat' },
        SafeDOM.el('span', { className: 'muted', text: 'Needs You' }),
        SafeDOM.el('span', { className: 'sr-stat-num', text: String(escalations.length) }),
      ),
      SafeDOM.el('div', { className: 'sr-stat' },
        SafeDOM.el('span', { className: 'muted', text: 'WORM Chain' }),
        SafeDOM.el('span', { className: 'sr-stat-num', text: chainOk ? 'VALID' : 'CHECK' }),
      ),
    ),
  );
}

function _renderGovernanceWidget(state, escalations) {
  const tel = state.telemetry || {};
  const rbacDeny = Number((tel.mcp_rbac && tel.mcp_rbac.deny) || 0);
  const budgetWarn = tel.budget_status && tel.budget_status.status && tel.budget_status.status !== 'ok';
  const fleetMode = (state.projects || []).length > 1 || escalations.length > 0 || rbacDeny > 0 || Boolean(budgetWarn);
  if (!fleetMode) return null;
  return SafeDOM.el('section', { className: 'sr-card' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: 'Governance Signals' }),
    SafeDOM.el('div', { className: 'sr-stat-grid' },
      SafeDOM.el('div', { className: 'sr-stat' },
        SafeDOM.el('span', { className: 'muted', text: 'MCP Deny' }),
        SafeDOM.el('span', { className: 'sr-stat-num', text: String(rbacDeny) }),
      ),
      SafeDOM.el('div', { className: 'sr-stat' },
        SafeDOM.el('span', { className: 'muted', text: 'Budget' }),
        SafeDOM.el('span', { className: 'sr-stat-num', text: budgetWarn ? String(tel.budget_status.status).toUpperCase() : 'OK' }),
      ),
    ),
  );
}

function _renderHotspotsCard(tasks, navigate) {
  const spots = _collectOverlapHotspots(tasks);
  if (!spots.length) return null;
  const list = SafeDOM.el('div', { className: 'sr-col' });
  for (const [file, cnt] of spots) {
    list.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-hotspot-btn',
      on: { click: () => navigate('tasks', 'has:overlap') },
    },
    SafeDOM.el('span', { className: 'sr-hotspot-path mono', text: file }),
    SafeDOM.el('span', { className: 'sr-badge review', text: `${cnt}x` }),
    ));
  }
  return SafeDOM.el('section', { className: 'sr-card' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: 'File Overlap Hotspots' }),
    list,
  );
}

function _renderExceptions(ctx) {
  const { store, navigate } = ctx;
  const escalations = store.filteredNeedsYou();
  const tasks = store.filteredTasks();
  const mainCol = SafeDOM.el('div', { className: 'sr-col' },
    _renderFleetHeadline(tasks, escalations, store.state),
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: `Needs You (${escalations.length})` }),
      SafeDOM.el('button', { type: 'button', className: 'sr-chip', text: 'Open All Tasks', on: { click: () => navigate('tasks') } }),
    ),
  );
  if (!escalations.length) {
    mainCol.appendChild(SafeDOM.el('div', { className: 'sr-card' },
      SafeDOM.el('span', { className: 'sr-badge done', text: 'ALL CLEAR' }),
      SafeDOM.el('p', { className: 'muted', text: 'Zero pending escalations.' }),
    ));
  } else {
    for (const item of escalations) mainCol.appendChild(_renderEscalationCard(item, store));
  }
  mainCol.appendChild(SafeDOM.el('h2', { className: 'sr-section-title', text: 'Recent Verified Closures' }));
  mainCol.appendChild(_renderRecentClosures(tasks, navigate));

  const rail = SafeDOM.el('aside', { className: 'sr-col' }, _renderIntegrityCard(store.state, escalations));
  const gov = _renderGovernanceWidget(store.state, escalations);
  if (gov) rail.appendChild(gov);
  const spots = _renderHotspotsCard(tasks, navigate);
  if (spots) rail.appendChild(spots);
  return SafeDOM.el('div', { className: 'sr-exc-grid' }, mainCol, rail);
}

ViewRegistry.register('exceptions', {
  title: 'Exceptions',
  render: _renderExceptions,
});
