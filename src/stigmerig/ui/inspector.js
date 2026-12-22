(() => {
  'use strict';

  const STAGES = ['draft', 'spec', 'implement', 'verify', 'review', 'done'];
  const st = {
    tab: 'decision',
    editing: false,
    ctxData: null,
    cardData: null,
    paletteOpen: false,
    paletteIdx: 0,
    paletteItems: [],
    shortcutsOpen: false,
    prevFocusEl: null,
  };

  const VIEW_SHORTCUTS = [
    { key: '1', label: 'View: Tasks', id: 'btn-view-tasks' },
    { key: '2', label: 'View: Epics', id: 'btn-view-epics' },
    { key: '3', label: 'View: Needs You', id: 'btn-view-needs-you' },
    { key: '4', label: 'View: Press', id: 'btn-view-press' },
    { key: '5', label: 'View: Compliance', id: 'btn-view-compliance' },
  ];

  const SHORTCUT_GROUPS = [
    {
      title: 'Navigation',
      rows: [
        ['J / Down', 'Select next card'],
        ['K / Up', 'Select previous card'],
        ['Enter', 'Open task inspector'],
      ],
    },
    {
      title: 'Views',
      rows: [
        ['1 / 2', 'Tasks / Epics'],
        ['3 / 4', 'Needs You / Press'],
        ['5', 'Compliance'],
      ],
    },
    {
      title: 'Actions',
      rows: [
        ['Ctrl+K / /', 'Open command palette'],
        ['Right-Click', 'Card action menu'],
      ],
    },
    {
      title: 'Overlays',
      rows: [
        ['?', 'Toggle keyboard shortcuts'],
        ['Esc', 'Close overlay or blur input'],
      ],
    },
  ];

  function isEditableTarget(target) {
    if (!target) return false;
    const tag = target.tagName || '';
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(target.isContentEditable);
  }

  function clickViewButton(btnId) {
    const btn = document.getElementById(btnId);
    if (btn) btn.click();
  }

  function renderShortcutsBody() {
    const body = document.getElementById('shortcuts-body');
    if (!body) return;
    body.replaceChildren();
    SHORTCUT_GROUPS.forEach(group => {
      const card = el('section', 'shortcut-group');
      card.appendChild(el('h4', 'shortcut-group-title', group.title));
      group.rows.forEach(([keys, desc]) => {
        const row = el('div', 'shortcut-row');
        row.append(el('span', 'shortcut-desc', desc), el('span', 'kbd shortcut-key', keys));
        card.appendChild(row);
      });
      body.appendChild(card);
    });
  }

  function openShortcuts() {
    const ov = document.getElementById('shortcuts-overlay');
    if (!ov) return;
    if (st.paletteOpen) closePalette();
    st.prevFocusEl = document.activeElement;
    renderShortcutsBody();
    st.shortcutsOpen = true;
    ov.classList.remove('hidden');
    document.getElementById('shortcuts-close')?.focus();
  }

  function closeShortcuts() {
    const ov = document.getElementById('shortcuts-overlay');
    if (ov) ov.classList.add('hidden');
    st.shortcutsOpen = false;
    const restore = st.prevFocusEl;
    st.prevFocusEl = null;
    if (restore && typeof restore.focus === 'function') restore.focus();
  }

  function toggleShortcuts() {
    if (st.shortcutsOpen) closeShortcuts();
    else openShortcuts();
  }

  function ui() {
    return window.StigmeRigUI;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function copyText(text, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => ui().toast(`Copied ${label}`)).catch(() => ui().toast('Clipboard blocked'));
    } else {
      ui().toast(text);
    }
  }

  function appendInlineLink(parent, label, href) {
    if (/^https?:\/\//i.test(href)) {
      const a = el('a', '', label);
      a.href = href;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      parent.appendChild(a);
    } else {
      parent.appendChild(document.createTextNode(`${label} (${href})`));
    }
  }

  function appendInlineMarkdown(parent, text) {
    const tokenRe = new RegExp('(\\x60[^\\x60]+\\x60|\\*\\*[^*]+\\*\\*|\\*[^*]+\\*|\\[[^\\]]+\\]\\([^)]+\\))', 'g');
    let last = 0;
    let match;
    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > last) {
        parent.appendChild(document.createTextNode(text.slice(last, match.index)));
      }
      const tok = match[0];
      if (tok.startsWith('`')) {
        parent.appendChild(el('code', '', tok.slice(1, -1)));
      } else if (tok.startsWith('**')) {
        parent.appendChild(el('strong', '', tok.slice(2, -2)));
      } else if (tok.startsWith('*')) {
        parent.appendChild(el('em', '', tok.slice(1, -1)));
      } else {
        const m = tok.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
        if (m) appendInlineLink(parent, m[1], m[2]);
      }
      last = match.index + tok.length;
    }
    if (last < text.length) {
      parent.appendChild(document.createTextNode(text.slice(last)));
    }
  }

  function buildTableElement(rows) {
    const table = el('table');
    rows.forEach((rawRow, rIdx) => {
      if (rIdx === 1 && /^[\s|:-]+$/.test(rawRow)) return;
      const tr = el('tr');
      const cells = rawRow.trim().replace(/^\||\|$/g, '').split('|');
      const cellTag = rIdx === 0 ? 'th' : 'td';
      cells.forEach(cell => {
        const td = el(cellTag);
        appendInlineMarkdown(td, cell.trim());
        tr.appendChild(td);
      });
      table.appendChild(tr);
    });
    return table;
  }

  function consumeListBlock(lines, start, ordered) {
    const tag = ordered ? 'ol' : 'ul';
    const re = ordered ? /^\s*\d+\.\s+(.*)$/ : /^\s*[-*]\s+(.*)$/;
    const list = el(tag);
    let idx = start;
    while (idx < lines.length) {
      const m = lines[idx].match(re);
      if (!m) break;
      const li = el('li');
      appendInlineMarkdown(li, m[1]);
      list.appendChild(li);
      idx += 1;
    }
    return { node: list, nextIdx: idx };
  }

  function consumeMarkdownBlock(lines, idx) {
    const line = lines[idx];
    if (line.trim().startsWith('```')) {
      const buf = [];
      let j = idx + 1;
      while (j < lines.length && !lines[j].trim().startsWith('```')) {
        buf.push(lines[j]);
        j += 1;
      }
      const pre = el('pre');
      pre.appendChild(el('code', '', buf.join('\n')));
      return { node: pre, nextIdx: j + 1 };
    }
    const hd = line.match(/^(#{1,4})\s+(.*)$/);
    if (hd) {
      const node = el(`h${hd[1].length}`);
      appendInlineMarkdown(node, hd[2]);
      return { node, nextIdx: idx + 1 };
    }
    if (/^\s*[-*]\s+/.test(line)) return consumeListBlock(lines, idx, false);
    if (/^\s*\d+\.\s+/.test(line)) return consumeListBlock(lines, idx, true);
    if (line.trim().startsWith('|') && idx + 1 < lines.length && lines[idx + 1].includes('|')) {
      let j = idx;
      while (j < lines.length && lines[j].trim().startsWith('|')) j += 1;
      return { node: buildTableElement(lines.slice(idx, j)), nextIdx: j };
    }
    return null;
  }

  function renderSafeMarkdown(container, markdownText) {
    container.replaceChildren();
    const lines = String(markdownText || '').replace(/\r\n/g, '\n').split('\n');
    let i = 0;
    while (i < lines.length) {
      const raw = lines[i];
      if (!raw.trim()) {
        i += 1;
        continue;
      }
      const block = consumeMarkdownBlock(lines, i);
      if (block) {
        container.appendChild(block.node);
        i = block.nextIdx;
        continue;
      }
      if (raw.startsWith('>')) {
        const bq = el('blockquote');
        appendInlineMarkdown(bq, raw.replace(/^>\s?/, ''));
        container.appendChild(bq);
      } else {
        const p = el('p');
        appendInlineMarkdown(p, raw);
        container.appendChild(p);
      }
      i += 1;
    }
  }

  function buildApproveCommand(task, card) {
    const id = task.id;
    const isHigh = Boolean(card && card.risk && card.risk.high_friction);
    const evPaths = (card && card.gates && card.gates.evidence_paths) || [];
    const base = `stigmerig task approve --id ${id} --verifier <verifier>`;
    if (!isHigh) return base;
    const ev = evPaths[0] || `build/evidence/${id.toLowerCase()}.md`;
    return `${base} --evidence ${ev}`;
  }

  function buildCodeChunk(labelText, cmdText) {
    const box = el('div', 'chunk-box');
    const lbl = el('div', 'chunk-label', labelText);
    const code = el('div', 'code-block');
    code.appendChild(el('span', '', cmdText));
    const btn = el('button', 'copy-btn', 'Copy');
    btn.type = 'button';
    btn.addEventListener('click', () => copyText(cmdText, labelText));
    code.appendChild(btn);
    box.append(lbl, code);
    return box;
  }

  function buildDecisionSummaryBox(card) {
    const summaryBox = el('div', 'chunk-box');
    const summaryText = (card && card.summary) || 'No review summary yet.';
    summaryBox.append(el('div', 'chunk-label', 'Summary'), el('p', 'md-body', summaryText));
    const tradeoffs = (card && Array.isArray(card.tradeoffs)) ? card.tradeoffs.slice(0, 3) : [];
    if (tradeoffs.length) {
      const ul = el('ul', 'tradeoff-list');
      tradeoffs.forEach(t => ul.appendChild(el('li', '', t)));
      summaryBox.appendChild(ul);
    }
    if (card && card.closure_reason) {
      summaryBox.appendChild(el('div', 'mono', `Closure reason: ${card.closure_reason}`));
    }
    return summaryBox;
  }

  function renderDecisionTab(body, task, card) {
    body.appendChild(buildDecisionSummaryBox(card));

    const gatesBox = el('div', 'chunk-box');
    gatesBox.appendChild(el('div', 'chunk-label', 'Gate Matrix'));
    const matrix = el('div', 'gates-matrix');
    const gates = (card && card.gates) || {};
    ['secrets', 'traps', 'health_diff', 'test_lock', 'evidence_attached'].forEach(k => {
      const cell = el('div', 'gate-cell');
      const ok = Boolean(gates[k]);
      cell.append(el('span', '', k), el('span', ok ? 'gate-pass' : 'gate-miss', ok ? 'PASS' : 'MISS'));
      matrix.appendChild(cell);
    });
    gatesBox.appendChild(matrix);
    body.appendChild(gatesBox);

    const diff = (card && card.diff) || {};
    const diffBox = el('div', 'chunk-box');
    diffBox.append(
      el('div', 'chunk-label', 'Diff Footprint'),
      el('div', 'mono', `+${diff.lines_added || 0} / -${diff.lines_deleted || 0} (net ${diff.net_loc_delta || 0})`)
    );
    const files = diff.touched_files || [];
    if (files.length) {
      const ul = el('ul', 'file-list');
      files.forEach(f => ul.appendChild(el('li', '', f)));
      diffBox.appendChild(ul);
    }
    body.appendChild(diffBox);
    body.appendChild(buildDecisionResolveBox(task, card));
    body.appendChild(buildCodeChunk('Approval CLI', buildApproveCommand(task, card)));
  }

  function buildDecisionResolveBox(task, card) {
    const box = el('div', 'chunk-box');
    box.appendChild(el('div', 'chunk-label', 'Needs You Resolution'));
    const errEl = el('div', 'resolve-error hidden', '');
    const row = document.createElement('div');
    row.className = 'triage-actions';
    const files = (card && card.diff && card.diff.touched_files) || [];
    const scopeGlob = files[0] || `task:${task.id}`;
    const btnApprove = el('button', 'btn-primary', 'Approve Once');
    btnApprove.type = 'button';
    btnApprove.dataset.action = 'approve-once';
    btnApprove.addEventListener('click', () => ui().resolveNeedsYou?.(task.id, scopeGlob, 'approve_once', errEl));
    const btnReject = el('button', 'btn-ghost', 'Reject');
    btnReject.type = 'button';
    btnReject.dataset.action = 'reject-always-ask';
    btnReject.addEventListener('click', () => ui().resolveNeedsYou?.(task.id, scopeGlob, 'reject_always_ask', errEl));
    row.append(btnApprove, btnReject);
    box.append(row, errEl);
    return box;
  }

  function renderContextEditor(body, task, data) {
    const box = el('div', 'chunk-box');
    box.appendChild(el('div', 'chunk-label', 'Edit Task Title & Context.md'));
    const titleInput = el('input', 'field-input');
    titleInput.value = String((data && data.title) || task.title || '');
    const area = el('textarea', 'field-textarea');
    area.value = String((data && data.context_content) || '');
    const row = el('div', '');
    row.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;margin-top:8px;';
    const cancel = el('button', 'btn-ghost', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', () => {
      st.editing = false;
      renderActiveTab();
    });
    const save = el('button', 'btn-primary', 'Save');
    save.type = 'button';
    save.addEventListener('click', async () => {
      const res = await ui().postJSON('/api/tasks/edit', {
        task_id: task.id,
        title: titleInput.value,
        priority: Number((data && data.priority) ?? task.priority ?? 100),
        context_content: area.value,
      });
      if (!res.ok) {
        ui().toast(`Save failed (${res.status})`);
        return;
      }
      st.editing = false;
      ui().toast(`Saved ${task.id}`);
      await loadTaskDetails(task.id);
      ui().refresh();
    });
    row.append(cancel, save);
    box.append(titleInput, area, row);
    body.appendChild(box);
  }

  function renderContextTab(body, task, data) {
    if (st.editing) {
      renderContextEditor(body, task, data);
      return;
    }
    const box = el('div', 'chunk-box');
    box.appendChild(el('div', 'chunk-label', 'Context.md Preview'));
    const md = el('div', 'md-body');
    const raw = (data && data.context_content) || '_No CONTEXT.md file attached to this task._';
    renderSafeMarkdown(md, raw);
    box.appendChild(md);
    body.appendChild(box);
  }

  function renderPipelineTab(body, task, events) {
    const box = el('div', 'chunk-box');
    box.appendChild(el('div', 'chunk-label', `6-Stage Pipeline (${task.stage || 'untracked'})`));
    const activeIdx = STAGES.indexOf(String(task.stage || '').toLowerCase());
    STAGES.forEach((name, idx) => {
      const row = el('div', 'audit-row');
      const stateText = idx < activeIdx ? 'DONE' : (idx === activeIdx ? 'ACTIVE' : 'PENDING');
      row.append(el('strong', '', `${idx + 1}. ${name.toUpperCase()} `), el('span', 'mono', `[${stateText}]`));
      box.appendChild(row);
    });
    body.appendChild(box);
    const stageEvents = (events || []).filter(e => String(e.event_type || '').includes('stage'));
    if (stageEvents.length) renderAuditRowsBox(body, 'Stage History', stageEvents);
  }

  function renderAuditRowsBox(body, heading, events) {
    const box = el('div', 'chunk-box');
    box.appendChild(el('div', 'chunk-label', heading));
    if (!events || !events.length) {
      box.appendChild(el('div', 'mono', 'No audit events recorded.'));
    } else {
      events.forEach(ev => {
        const row = el('div', 'audit-row');
        const meta = el('div', 'mono', `${ev.created_at || ''} • ${ev.actor || 'system'} • ${ev.event_type || ''}`);
        const msg = el('div', '', String(ev.message || ''));
        row.append(meta, msg);
        box.appendChild(row);
      });
    }
    body.appendChild(box);
  }

  function renderActiveTab() {
    const body = document.getElementById('insp-body');
    const id = ui().getSelectedId();
    const task = id ? ui().getTask(id) : null;
    if (!body || !task) return;
    body.replaceChildren();
    if (st.tab === 'decision') renderDecisionTab(body, task, st.cardData);
    else if (st.tab === 'context') renderContextTab(body, task, st.ctxData);
    else if (st.tab === 'pipeline') renderPipelineTab(body, task, st.ctxData && st.ctxData.events);
    else renderAuditRowsBox(body, 'Task WORM Events', st.ctxData && st.ctxData.events);
    const actBtn = document.getElementById('insp-action-btn');
    if (actBtn) actBtn.textContent = st.editing ? 'Viewing Preview' : 'Edit Context';
  }

  async function loadTaskDetails(taskId) {
    const [ctxRes, cardRes] = await Promise.all([
      fetch(`/api/tasks/context?task_id=${encodeURIComponent(taskId)}`),
      fetch(`/api/review-card/${encodeURIComponent(taskId)}`),
    ]);
    st.ctxData = ctxRes.ok ? await ctxRes.json() : null;
    st.cardData = cardRes.ok ? await cardRes.json() : null;
    renderActiveTab();
  }

  function openInspector(task) {
    const aside = document.getElementById('inspector');
    if (!aside || !task) {
      if (aside) aside.classList.add('hidden');
      return;
    }
    document.getElementById('insp-id').textContent = task.id;
    document.getElementById('insp-status').textContent = String(task.status || '').toUpperCase();
    document.getElementById('insp-pri').textContent = `P${task.priority ?? 100}`;
    document.getElementById('insp-title').textContent = String(task.title || '');
    aside.classList.remove('hidden');
    st.editing = false;
    loadTaskDetails(task.id);
  }

  function closeInspector() {
    const aside = document.getElementById('inspector');
    if (aside) aside.classList.add('hidden');
    st.editing = false;
  }

  function buildPaletteItems(query) {
    const q = String(query || '').trim().toLowerCase();
    const items = [];
    VIEW_SHORTCUTS.forEach(v => {
      items.push({ label: v.label, kind: `key:${v.key}`, run: () => clickViewButton(v.id) });
    });
    ui().getThemes().forEach(th => {
      items.push({ label: `Theme: Switch to ${th.label}`, kind: 'cmd', run: () => ui().setTheme(th.id) });
    });
    items.push({ label: 'Board: Toggle Done Rail', kind: 'cmd', run: () => ui().toggleColumn('done') });
    items.push({ label: 'Board: Toggle Canceled Rail', kind: 'cmd', run: () => ui().toggleColumn('canceled') });
    items.push({ label: 'Board: Sync / Refresh Queue', kind: 'cmd', run: () => ui().refresh() });
    items.push({ label: 'Help: Keyboard Shortcuts', kind: 'key:?', run: () => openShortcuts() });
    ui().getTasks().forEach(t => {
      items.push({
        label: `${t.id}: ${t.title || ''}`,
        kind: String(t.status || 'todo'),
        search: `${t.id} ${t.title || ''} ${t.tags || ''}`.toLowerCase(),
        run: () => ui().selectTask(t.id),
      });
    });
    return q ? items.filter(it => (it.search || it.label.toLowerCase()).includes(q)).slice(0, 18) : items.slice(0, 18);
  }

  function renderPaletteList() {
    const list = document.getElementById('palette-list');
    if (!list) return;
    list.replaceChildren();
    st.paletteItems.forEach((it, idx) => {
      const row = el('div', `palette-item${idx === st.paletteIdx ? ' active' : ''}`);
      row.append(el('span', '', it.label), el('span', 'mono', it.kind));
      row.addEventListener('click', () => {
        closePalette();
        it.run();
      });
      list.appendChild(row);
    });
  }

  function openPalette() {
    const ov = document.getElementById('palette-overlay');
    const inp = document.getElementById('palette-input');
    if (!ov || !inp) return;
    st.paletteOpen = true;
    st.paletteIdx = 0;
    inp.value = '';
    st.paletteItems = buildPaletteItems('');
    renderPaletteList();
    ov.classList.remove('hidden');
    inp.focus();
  }

  function closePalette() {
    const ov = document.getElementById('palette-overlay');
    if (ov) ov.classList.add('hidden');
    st.paletteOpen = false;
  }

  function moveSelection(delta) {
    const tasks = ui().getTasks();
    if (!tasks.length) return;
    const cur = ui().getSelectedId();
    const idx = Math.max(0, tasks.findIndex(t => t.id === cur));
    const next = tasks[(idx + delta + tasks.length) % tasks.length];
    ui().selectTask(next.id);
    const node = document.querySelector(`.card[data-id="${CSS.escape(next.id)}"]`);
    if (node && node.scrollIntoView) node.scrollIntoView({ block: 'nearest' });
  }

  function hideContextMenu() {
    const menu = document.getElementById('ctx-menu');
    if (menu) menu.classList.add('hidden');
  }

  function showContextMenu(detail) {
    const menu = document.getElementById('ctx-menu');
    const task = ui().getTask(detail.taskId);
    if (!menu || !task) return;
    menu.replaceChildren();
    const actions = [
      { label: 'Inspect Details', run: () => ui().selectTask(task.id) },
      { label: 'Copy Approval CLI', run: () => copyText(buildApproveCommand(task, st.cardData), 'CLI command') },
      { sep: true },
      { label: 'Move to Todo', run: () => quickTransition(task.id, 'todo') },
      { label: 'Mark Blocked', run: () => quickTransition(task.id, 'blocked') },
      { label: 'Cancel Task', run: () => quickTransition(task.id, 'cancelled') },
    ];
    actions.forEach(a => {
      if (a.sep) {
        menu.appendChild(el('div', 'ctx-sep'));
        return;
      }
      const btn = el('button', 'ctx-item', a.label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        hideContextMenu();
        a.run();
      });
      menu.appendChild(btn);
    });
    menu.style.left = `${Math.min(detail.x, window.innerWidth - 230)}px`;
    menu.style.top = `${Math.min(detail.y, window.innerHeight - 220)}px`;
    menu.classList.remove('hidden');
  }

  async function quickTransition(taskId, status) {
    const res = await ui().postJSON('/api/tasks/status', {
      task_id: taskId,
      status,
      reason: `Context menu -> ${status}`,
    });
    if (!res.ok) ui().toast(`Move failed (${res.status})`);
    else ui().toast(`${taskId} -> ${status}`);
    ui().refresh();
  }

  function handlePaletteKeys(e) {
    if (e.key === 'Escape') {
      closePalette();
      return true;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      st.paletteIdx = Math.min(st.paletteItems.length - 1, st.paletteIdx + 1);
      renderPaletteList();
      return true;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      st.paletteIdx = Math.max(0, st.paletteIdx - 1);
      renderPaletteList();
      return true;
    }
    if (e.key === 'Enter' && st.paletteItems[st.paletteIdx]) {
      e.preventDefault();
      const chosen = st.paletteItems[st.paletteIdx];
      closePalette();
      chosen.run();
      return true;
    }
    return false;
  }

  function handleBoardNavKey(e) {
    if (e.key === '?') {
      e.preventDefault();
      toggleShortcuts();
      return;
    }
    const viewHit = VIEW_SHORTCUTS.find(v => v.key === e.key);
    if (viewHit && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      clickViewButton(viewHit.id);
      return;
    }
    if (e.key === '/') {
      e.preventDefault();
      openPalette();
    } else if (e.key === 'j' || e.key === 'ArrowDown') {
      e.preventDefault();
      moveSelection(1);
    } else if (e.key === 'k' || e.key === 'ArrowUp') {
      e.preventDefault();
      moveSelection(-1);
    } else if (e.key === 'Enter' && ui().getSelectedId()) {
      openInspector(ui().getTask(ui().getSelectedId()));
    } else if (e.key === 'Escape') {
      hideContextMenu();
      closeInspector();
    }
  }

  function handleGlobalKeydown(e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (st.shortcutsOpen) closeShortcuts();
      openPalette();
      return;
    }
    if (st.paletteOpen && handlePaletteKeys(e)) return;
    if (st.shortcutsOpen) {
      if (e.key === 'Escape' || e.key === '?') {
        e.preventDefault();
        closeShortcuts();
      }
      return;
    }
    if (isEditableTarget(e.target)) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    handleBoardNavKey(e);
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (!ui()) return;
    ui().onSelect(task => openInspector(task));
    document.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        st.tab = btn.dataset.tab || 'decision';
        st.editing = false;
        renderActiveTab();
      });
    });
    document.getElementById('insp-close')?.addEventListener('click', closeInspector);
    document.getElementById('insp-action-btn')?.addEventListener('click', () => {
      st.tab = 'context';
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'context'));
      st.editing = !st.editing;
      renderActiveTab();
    });
    document.getElementById('insp-copy-cli')?.addEventListener('click', () => {
      const id = ui().getSelectedId();
      const task = id ? ui().getTask(id) : null;
      if (task) copyText(buildApproveCommand(task, st.cardData), 'Approval CLI');
    });
    document.getElementById('btn-cmd')?.addEventListener('click', openPalette);
    document.getElementById('palette-overlay')?.addEventListener('click', e => {
      if (e.target && e.target.id === 'palette-overlay') closePalette();
    });
    document.getElementById('shortcuts-close')?.addEventListener('click', closeShortcuts);
    document.getElementById('shortcuts-overlay')?.addEventListener('click', e => {
      if (e.target && e.target.id === 'shortcuts-overlay') closeShortcuts();
    });
    document.getElementById('palette-input')?.addEventListener('input', e => {
      st.paletteIdx = 0;
      st.paletteItems = buildPaletteItems(e.target.value);
      renderPaletteList();
    });
    window.addEventListener('stigmerig:contextmenu', e => showContextMenu(e.detail));
    document.addEventListener('click', hideContextMenu);
    document.addEventListener('keydown', handleGlobalKeydown);
  });
})();
