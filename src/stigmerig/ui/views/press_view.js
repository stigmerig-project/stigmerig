/* 3-Tier Editorial Press View (Tab 4)
 * Front Page -> Epic Journal -> Verified Post (76ch monograph).
 * Uses SafeDOM.renderMarkdown and copyable WORM hash with input fallback.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { scope: 'front_page', targetId: '', parentEpicId: '', payload: null, loading: false };

function _pressLabel(sub = _state) {
  if (sub.scope === 'journal' && sub.targetId) return `Journal: ${sub.targetId}`;
  if (sub.scope === 'post' && sub.targetId) return `Post: ${sub.targetId}`;
  return 'Press Front Page';
}

async function _loadScope(ctx, scope, targetId = '', opts = {}) {
  const isTop = scope === 'front_page';
  const recordHistory = !isTop && opts.recordHistory !== false;
  const parentEpicId = opts.parentEpicId !== undefined ? opts.parentEpicId : '';
  if (isTop && typeof ctx.clearHistory === 'function') ctx.clearHistory();
  const changed = scope !== _state.scope || targetId !== _state.targetId;
  if (recordHistory && changed && typeof ctx.pushSubView === 'function') {
    ctx.pushSubView(_pressLabel(_state), { scope, targetId, parentEpicId });
  }
  _state.scope = scope;
  _state.targetId = targetId;
  _state.parentEpicId = parentEpicId;
  _state.loading = true;
  if (typeof ctx.setSubState === 'function') {
    ctx.setSubState({ scope, targetId, parentEpicId });
  }
  ctx.store.emit();
  _state.payload = await ctx.store.fetchPress(scope, targetId);
  if (scope === 'post' && _state.payload && _state.payload.parent_id && !_state.parentEpicId) {
    _state.parentEpicId = _state.payload.parent_id;
  }
  _state.loading = false;
  ctx.store.emit();
}

function _renderBreadcrumb(ctx, items) {
  const nav = SafeDOM.el('nav', { className: 'sr-breadcrumb', attrs: { 'aria-label': 'Press breadcrumb' } });
  items.forEach((item, idx) => {
    if (idx > 0) nav.appendChild(SafeDOM.el('span', { className: 'sr-crumb-sep', text: '/' }));
    if (item.onClick) {
      nav.appendChild(SafeDOM.el('button', {
        type: 'button',
        className: 'sr-crumb-btn',
        text: item.label,
        on: { click: item.onClick },
      }));
    } else {
      nav.appendChild(SafeDOM.el('span', { className: 'sr-crumb-current', text: item.label }));
    }
  });
  return nav;
}

function _renderBackActions(ctx, fallbackLabel, fallbackFn) {
  const canBack = typeof ctx.canGoBack === 'function' && ctx.canGoBack();
  const bar = SafeDOM.el('div', { className: 'sr-strip-head' });
  if (!canBack) {
    bar.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-back-btn',
      text: `← ${fallbackLabel}`,
      on: { click: fallbackFn },
    }));
  }
  bar.appendChild(SafeDOM.el('button', {
    type: 'button',
    className: 'sr-chip',
    text: 'Front Page',
    on: { click: () => _loadScope(ctx, 'front_page') },
  }));
  return bar;
}

function _renderProjectRollup(projects) {
  if (!projects.length) return null;
  const roll = SafeDOM.el('div', { className: 'sr-stat-grid' });
  for (const p of projects) {
    roll.appendChild(SafeDOM.el('div', { className: 'sr-stat' },
      SafeDOM.el('span', { className: 'muted', text: p.name }),
      SafeDOM.el('span', { className: 'sr-stat-num', text: String(p.task_count) }),
    ));
  }
  return roll;
}

function _renderEpicJournals(ctx, epics) {
  const epBox = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!epics.length) epBox.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No epic journals recorded yet.' }));
  for (const ep of epics.slice(0, 12)) {
    epBox.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => _loadScope(ctx, 'journal', ep.id) },
    },
    SafeDOM.el('span', { className: 'mono', text: ep.id }),
    SafeDOM.el('span', { className: 'sr-row-title', text: ep.title }),
    SafeDOM.el('span', { className: 'sr-badge', text: `${ep.done}/${ep.total}` }),
    ));
  }
  return epBox;
}

function _renderRecentPosts(ctx, posts) {
  const postBox = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!posts.length) postBox.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No verified closure posts yet.' }));
  for (const p of posts.slice(0, 16)) {
    const pid = p.task_id || p.id || '';
    postBox.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => _loadScope(ctx, 'post', pid) },
    },
    SafeDOM.el('span', { className: 'mono', text: pid }),
    SafeDOM.el('span', { className: 'sr-row-title', text: p.title || p.summary || pid }),
    SafeDOM.el('span', { className: 'sr-badge done', text: 'VERIFIED' }),
    ));
  }
  return postBox;
}

function _extractPosts(press) {
  if (Array.isArray(press.recent_posts) && press.recent_posts.length) return press.recent_posts;
  if (Array.isArray(press.posts) && press.posts.length) return press.posts;
  if (Array.isArray(press.journals)) {
    const out = [];
    for (const j of press.journals) {
      if (j && Array.isArray(j.posts)) out.push(...j.posts);
    }
    if (out.length) return out;
  }
  return [];
}

function _renderSinceYesterday(brief) {
  const sy = brief && brief.since_yesterday;
  if (!sy) return null;
  const stats = [
    ['Finished', sy.finished],
    ['Still Open', sy.open],
    ['Projects', sy.projects],
    ['Waiting on You', sy.waiting_on_you],
  ];
  const strip = SafeDOM.el('div', { className: 'sr-kpi-strip' });
  for (const [label, val] of stats) {
    strip.appendChild(SafeDOM.el('div', { className: 'sr-stat' },
      SafeDOM.el('span', { className: 'muted', text: label }),
      SafeDOM.el('span', { className: 'sr-stat-num', text: String(val ?? 0) }),
    ));
  }
  return strip;
}

function _renderAtRiskBanner(brief, navigate) {
  const items = brief && Array.isArray(brief.at_risk) ? brief.at_risk.slice(0, 4) : [];
  if (!items.length) return null;
  const box = SafeDOM.el('section', { className: 'sr-card sr-at-risk' },
    SafeDOM.el('span', { className: 'sr-badge waiting_human', text: `AT RISK (${items.length})` }),
  );
  for (const item of items) {
    const tid = item.task_id || '';
    box.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => navigate('tasks', tid) },
    },
    SafeDOM.el('span', { className: 'mono', text: tid }),
    SafeDOM.el('span', { className: 'sr-row-title', text: `${item.title || tid} — ${item.reason || 'At risk'}` }),
    SafeDOM.el('span', { className: 'sr-badge blocked', text: String(item.status || 'risk').toUpperCase() }),
    ));
  }
  return box;
}

function _renderFrontPage(ctx) {
  const press = _state.payload || ctx.store.state.press || {};
  const brief = press.studio_brief || null;
  const projects = ctx.store.state.projects || [];
  const epics = ctx.store.state.epics || [];
  const col = SafeDOM.el('div', { className: 'sr-col' },
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: 'StigmeRig Press' }),
      SafeDOM.el('span', { className: 'sr-badge', text: `${projects.length || 1} project(s)` }),
    ),
  );
  const kpi = _renderSinceYesterday(brief);
  if (kpi) col.appendChild(kpi);
  const risk = _renderAtRiskBanner(brief, ctx.navigate);
  if (risk) col.appendChild(risk);
  const roll = _renderProjectRollup(projects);
  if (roll) col.appendChild(roll);
  col.appendChild(SafeDOM.el('h3', { className: 'sr-section-title', text: 'Epic Journals' }));
  col.appendChild(_renderEpicJournals(ctx, epics));
  col.appendChild(SafeDOM.el('h3', { className: 'sr-section-title', text: 'Latest Verified Posts' }));
  col.appendChild(_renderRecentPosts(ctx, _extractPosts(press)));
  return col;
}

function _renderJournal(ctx) {
  const data = _state.payload || {};
  const entries = Array.isArray(data.entries) ? data.entries : (Array.isArray(data.posts) ? data.posts : []);
  const crumb = _renderBreadcrumb(ctx, [
    { label: 'Press', onClick: () => _loadScope(ctx, 'front_page') },
    { label: `Journal: ${_state.targetId}` },
  ]);
  const col = SafeDOM.el('div', { className: 'sr-col' },
    crumb,
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: `Journal: ${_state.targetId}` }),
      _renderBackActions(ctx, 'Back to Press', () => _loadScope(ctx, 'front_page')),
    ),
  );
  const box = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!entries.length) box.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No journal entries found for this epic.' }));
  for (const e of entries) {
    const eid = e.task_id || e.id || '';
    box.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => _loadScope(ctx, 'post', eid, { parentEpicId: _state.targetId }) },
    },
    SafeDOM.el('span', { className: 'mono', text: eid }),
    SafeDOM.el('span', { className: 'sr-row-title', text: e.title || e.summary || eid }),
    SafeDOM.el('span', { className: 'sr-badge done', text: 'POST' }),
    ));
  }
  col.appendChild(box);
  return col;
}

function _buildPostNavMeta(ctx, post) {
  const epicId = _state.parentEpicId || post.parent_id || '';
  const crumbItems = [{ label: 'Press', onClick: () => _loadScope(ctx, 'front_page') }];
  if (epicId) {
    crumbItems.push({ label: `Journal: ${epicId}`, onClick: () => _loadScope(ctx, 'journal', epicId) });
  }
  crumbItems.push({ label: _state.targetId || 'Post' });
  const fallbackLabel = epicId ? `Back to ${epicId}` : 'Back to Press';
  const fallbackFn = epicId ? () => _loadScope(ctx, 'journal', epicId) : () => _loadScope(ctx, 'front_page');
  return {
    crumb: _renderBreadcrumb(ctx, crumbItems),
    back: _renderBackActions(ctx, fallbackLabel, fallbackFn),
  };
}

function _renderPost(ctx) {
  const post = _state.payload || {};
  const hash = String(post.audit_hash || post.entry_hash || 'unavailable');
  const hashInput = SafeDOM.el('input', {
    className: 'sr-hash-input',
    value: hash,
    attrs: { readonly: 'readonly', 'aria-label': 'WORM audit hash' },
  });
  const copyBtn = SafeDOM.el('button', {
    type: 'button',
    className: 'sr-chip',
    text: 'Copy Hash',
    on: {
      click: async () => {
        const ok = await SafeDOM.copyText(hash);
        if (!ok) {
          hashInput.focus();
          hashInput.select();
        }
        SafeDOM.toast(ok ? 'WORM hash copied' : 'Selected hash for manual copy', 'ok');
      },
    },
  });
  const mdBody = SafeDOM.el('div', { className: 'sr-card sr-press-prose' });
  if (post.context_content) mdBody.appendChild(SafeDOM.renderMarkdown(post.context_content));
  else mdBody.appendChild(SafeDOM.el('p', { className: 'muted', text: 'Context.md is unavailable or protected by sentinel airgap.' }));

  const tradeoffs = Array.isArray(post.tradeoffs) ? post.tradeoffs : [];
  const tfNode = tradeoffs.length
    ? SafeDOM.el('ul', { className: 'md-list' }, tradeoffs.map((t) => SafeDOM.el('li', { text: String(t) })))
    : SafeDOM.el('p', { className: 'muted', text: 'No explicit tradeoffs recorded.' });

  const navMeta = _buildPostNavMeta(ctx, post);

  return SafeDOM.el('article', { className: 'sr-col sr-press-prose' },
    navMeta.crumb,
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: post.title || _state.targetId }),
      navMeta.back,
    ),
    SafeDOM.el('div', { className: 'sr-card sr-col' },
      SafeDOM.el('span', { className: 'muted', text: `Task ${_state.targetId} — Diff: ${post.diffstat || 'n/a'}` }),
      SafeDOM.el('div', { className: 'sr-strip-head' }, hashInput, copyBtn),
    ),
    mdBody,
    SafeDOM.el('div', { className: 'sr-card' },
      SafeDOM.el('h3', { className: 'sr-section-title', text: 'Tradeoffs' }),
      tfNode,
    ),
  );
}

function _renderPress(ctx) {
  if (_state.loading) {
    return SafeDOM.el('div', { className: 'sr-card' }, SafeDOM.el('p', { className: 'muted', text: 'Loading Press digest...' }));
  }
  if (_state.scope === 'journal') return _renderJournal(ctx);
  if (_state.scope === 'post') return _renderPost(ctx);
  return _renderFrontPage(ctx);
}

ViewRegistry.register('press', {
  title: 'Press',
  render: _renderPress,
  getLabel: (sub) => _pressLabel(sub || _state),
  reset: () => {
    _state.scope = 'front_page';
    _state.targetId = '';
    _state.parentEpicId = '';
    _state.payload = null;
    _state.loading = false;
  },
  restore: (subState, ctx) => {
    const s = subState || { scope: 'front_page', targetId: '', parentEpicId: '' };
    _loadScope(ctx, s.scope || 'front_page', s.targetId || '', {
      recordHistory: false,
      parentEpicId: s.parentEpicId || '',
    });
  },
});
