/* 3-Tier Editorial Press View (Tab 4)
 * Front Page -> Epic Journal -> Verified Post (76ch monograph).
 * Uses SafeDOM.renderMarkdown and copyable WORM hash with input fallback.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { scope: 'front_page', targetId: '', payload: null, loading: false };

async function _loadScope(ctx, scope, targetId = '') {
  _state.scope = scope;
  _state.targetId = targetId;
  _state.loading = true;
  ctx.store.emit();
  _state.payload = await ctx.store.fetchPress(scope, targetId);
  _state.loading = false;
  ctx.store.emit();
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
  if (Array.isArray(press.recent_posts)) return press.recent_posts;
  if (Array.isArray(press.posts)) return press.posts;
  return [];
}

function _renderFrontPage(ctx) {
  const press = _state.payload || ctx.store.state.press || {};
  const projects = ctx.store.state.projects || [];
  const epics = ctx.store.state.epics || [];
  const col = SafeDOM.el('div', { className: 'sr-col' },
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: 'StigmeRig Press' }),
      SafeDOM.el('span', { className: 'sr-badge', text: `${projects.length || 1} project(s)` }),
    ),
  );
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
  const col = SafeDOM.el('div', { className: 'sr-col' },
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: `Journal: ${_state.targetId}` }),
      SafeDOM.el('button', { type: 'button', className: 'sr-chip', text: 'Front Page', on: { click: () => _loadScope(ctx, 'front_page') } }),
    ),
  );
  const box = SafeDOM.el('div', { className: 'sr-card sr-list-box' });
  if (!entries.length) box.appendChild(SafeDOM.el('p', { className: 'muted', text: 'No journal entries found for this epic.' }));
  for (const e of entries) {
    const eid = e.task_id || e.id || '';
    box.appendChild(SafeDOM.el('button', {
      type: 'button',
      className: 'sr-mini-row',
      on: { click: () => _loadScope(ctx, 'post', eid) },
    },
    SafeDOM.el('span', { className: 'mono', text: eid }),
    SafeDOM.el('span', { className: 'sr-row-title', text: e.title || e.summary || eid }),
    SafeDOM.el('span', { className: 'sr-badge done', text: 'POST' }),
    ));
  }
  col.appendChild(box);
  return col;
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

  return SafeDOM.el('article', { className: 'sr-col sr-press-prose' },
    SafeDOM.el('div', { className: 'sr-section-head' },
      SafeDOM.el('h2', { className: 'sr-section-title', text: post.title || _state.targetId }),
      SafeDOM.el('button', { type: 'button', className: 'sr-chip', text: 'Front Page', on: { click: () => _loadScope(ctx, 'front_page') } }),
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
});
