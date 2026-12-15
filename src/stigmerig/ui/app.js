(() => {
  'use strict';

  const COLUMNS = [
    { id: 'todo', label: 'Todo', color: 'var(--status-todo)', collapsible: false },
    { id: 'working', label: 'Working', color: 'var(--status-working)', collapsible: false },
    { id: 'review', label: 'Review', color: 'var(--status-review)', collapsible: false },
    { id: 'blocked', label: 'Blocked', color: 'var(--status-blocked)', collapsible: false },
    { id: 'done', label: 'Done', color: 'var(--status-done)', collapsible: true },
    { id: 'canceled', label: 'Canceled', color: 'var(--status-canceled)', collapsible: true }
  ];
  const STAGES = ['claim', 'worktree', 'build', 'gate', 'verifier', 'merge'];
  const TERMINAL_CAP = 25;

  const state = {
    tasks: [],
    themes: [{ id: 'obsidian', label: 'Apiary Obsidian', scheme: 'dark', swatch: '#e5a03b' }],
    session: { csrf_token: '', repo_name: 'StigmeRig', rig_dir: '', version: '', capabilities: {} },
    view: 'task',
    filter: 'all',
    selectedId: null,
    collapsed: { done: true, canceled: true },
    showAll: { done: false, canceled: false },
    maxPendingReview: 3,
    cardCache: new Map(),
    selectListeners: [],
    pendingMove: null,
    sseSource: null,
    sseBackoffMs: 1000,
    fallbackTimer: null
  };

  let toastTimer = null;
  function toast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = String(msg || '');
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  async function initSession() {
    try {
      const res = await fetch('/api/session');
      if (!res.ok) return;
      state.session = await res.json();
      const label = document.getElementById('rig-label');
      const bar = document.getElementById('status-bar-left');
      if (label) label.textContent = `${state.session.repo_name || 'rig'} :${location.port || '80'}`;
      if (bar) {
        const repo = state.session.repo_name || 'rig';
        bar.textContent = `stigmerig v${state.session.version || ''} \u2022 ${repo}/.stigmerig`;
        if (state.session.rig_dir) bar.title = String(state.session.rig_dir);
      }
    } catch (_) {}
  }

  async function postJSON(url, body) {
    const doReq = () => fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': state.session.csrf_token || ''
      },
      body: JSON.stringify(body)
    });
    let res = await doReq();
    if (res.status === 403) {
      await initSession();
      res = await doReq();
    }
    return res;
  }

  async function loadThemes() {
    try {
      const res = await fetch('/themes.json');
      if (res.ok) {
        const list = await res.json();
        if (Array.isArray(list) && list.length) state.themes = list;
      }
    } catch (_) {}
    syncThemeButton();
  }

  function syncThemeButton() {
    const cur = document.documentElement.dataset.theme || 'obsidian';
    const meta = state.themes.find(t => t.id === cur) || state.themes[0];
    const sw = document.getElementById('theme-swatch');
    const lbl = document.getElementById('theme-label');
    if (sw && meta) sw.style.background = meta.swatch;
    if (lbl && meta) lbl.textContent = meta.label.replace('Apiary ', '');
  }

  function setTheme(themeId) {
    document.documentElement.dataset.theme = themeId;
    try { localStorage.setItem('stigmerig.theme', themeId); } catch (_) {}
    syncThemeButton();
  }

  function normalizeColumn(status) {
    const s = String(status || '').toLowerCase().trim();
    if (s === 'cancelled' || s === 'canceled' || s === 'archived') return 'canceled';
    if (s === 'human_hold' || s === 'delegated') return 'blocked';
    if (['todo', 'working', 'review', 'blocked', 'done', 'canceled'].includes(s)) return s;
    return 'todo';
  }

  function inferTaskType(task) {
    if (task.type) return task.type;
    const tags = String(task.tags || '').toLowerCase().split(',').map(s => s.trim());
    return (task.archetype === 'stigmerig_coordinator' || tags.includes('epic')) ? 'epic' : 'task';
  }

  function isHighFriction(task) {
    const tags = String(task.tags || '').toLowerCase().split(',').map(s => s.trim());
    return tags.some(t => ['security', 'migration', 'infra', 'release', 'destructive'].includes(t));
  }

  function getFilteredTasks() {
    return state.tasks.filter(t => {
      if (inferTaskType(t) !== state.view) return false;
      if (state.filter === 'high-friction') return isHighFriction(t);
      if (state.filter !== 'all') {
        const tags = String(t.tags || '').toLowerCase().split(',').map(s => s.trim());
        return tags.includes(state.filter);
      }
      return true;
    });
  }

  function stageIndexFromTask(task) {
    const ps = task.pipeline_stage;
    if (!ps || !ps.stage) return 0;
    const norm = String(ps.stage).toLowerCase();
    const idx = STAGES.findIndex(s => norm.includes(s));
    return idx >= 0 ? idx + 1 : 1;
  }

  function formatLeaseCountdown(leaseUntil) {
    if (!leaseUntil) return { text: '', warn: false };
    const ms = Date.parse(leaseUntil) - Date.now();
    if (!Number.isFinite(ms)) return { text: '', warn: false };
    if (ms <= 0) return { text: 'expired', warn: true };
    const secs = Math.floor(ms / 1000);
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return { text: `${m}m ${String(s).padStart(2, '0')}s`, warn: m < 5 };
  }

  function buildCardSignature(task, colId) {
    const ps = task.pipeline_stage ? `${task.pipeline_stage.stage}|${task.pipeline_stage.created_at}` : '';
    const sel = task.id === state.selectedId ? '1' : '0';
    return `${task.version}|${colId}|${task.priority}|${task.title}|${task.claimed_by || ''}|${task.lease_until || ''}|${ps}|${sel}`;
  }

  function bindCardEvents(card, taskId) {
    card.addEventListener('dragstart', () => card.classList.add('dragging'));
    card.addEventListener('dragend', () => card.classList.remove('dragging'));
    card.addEventListener('click', () => {
      if (!card.classList.contains('dragging')) selectTask(taskId);
    });
    card.addEventListener('contextmenu', e => {
      e.preventDefault();
      window.dispatchEvent(new CustomEvent('stigmerig:contextmenu', {
        detail: { x: e.clientX, y: e.clientY, taskId },
      }));
    });
  }

  function buildCardTop(task, pri) {
    const top = document.createElement('div');
    top.className = 'card-top';
    const idEl = document.createElement('span');
    idEl.className = 'card-id';
    idEl.textContent = String(task.id);
    const priEl = document.createElement('span');
    const priClass = pri <= 10 ? ' p0' : (pri <= 20 ? ' p1' : '');
    priEl.className = `pri-badge${priClass}`;
    priEl.textContent = `P${pri}`;
    top.append(idEl, priEl);
    return top;
  }

  function buildCardReviewStrip(task) {
    const strip = document.createElement('div');
    strip.className = 'gate-strip';
    const p1 = document.createElement('span');
    p1.className = 'gate-dot-pill';
    p1.textContent = 'REVIEW';
    const p2 = document.createElement('span');
    p2.className = 'gate-dot-pill loc';
    p2.textContent = task.claimed_by ? String(task.claimed_by) : 'awaiting verifier';
    strip.append(p1, p2);
    return strip;
  }

  function buildCardFooter(task, colId, hf) {
    const footer = document.createElement('div');
    footer.className = 'card-footer';
    const owner = document.createElement('span');
    owner.className = 'owner-chip';
    if (task.claimed_by) {
      const dot = document.createElement('span');
      dot.className = 'owner-dot';
      owner.append(dot, document.createTextNode(String(task.claimed_by)));
    } else {
      owner.textContent = String(task.archetype || 'unclaimed');
    }
    const tagEl = document.createElement('span');
    const rawTags = String(task.tags || '').split(',').map(s => s.trim()).filter(Boolean);
    const firstTag = rawTags[0] || 'core';
    const tagCls = hf ? ' risk' : (colId === 'blocked' ? ' blocker' : '');
    tagEl.className = `tag-chip${tagCls}`;
    tagEl.textContent = hf ? 'HIGH FRICTION' : firstTag;
    footer.append(owner, tagEl);
    return footer;
  }

  function createOrPatchCard(task, colId) {
    const sig = buildCardSignature(task, colId);
    const cached = state.cardCache.get(task.id);
    if (cached && cached.sig === sig) {
      return cached.el;
    }
    const card = cached ? cached.el : document.createElement('article');
    const hf = isHighFriction(task);
    const selCls = task.id === state.selectedId ? ' selected' : '';
    const hfCls = hf ? ' high-friction' : '';
    card.className = `card${selCls}${hfCls}`;
    card.dataset.id = task.id;
    card.draggable = true;
    if (!cached) {
      bindCardEvents(card, task.id);
    }
    card.replaceChildren();
    const pri = Number(task.priority ?? 100);
    const titleEl = document.createElement('div');
    titleEl.className = 'card-title';
    titleEl.textContent = String(task.title || '');
    card.append(buildCardTop(task, pri), titleEl);
    if (colId === 'working') {
      card.appendChild(buildPipelineElement(task));
    } else if (colId === 'review') {
      card.appendChild(buildCardReviewStrip(task));
    }
    card.appendChild(buildCardFooter(task, colId, hf));
    state.cardCache.set(task.id, { el: card, sig });
    return card;
  }

  function buildPipelineElement(task) {
    const rail = document.createElement('div');
    rail.className = 'pipeline-rail';
    const steps = document.createElement('div');
    steps.className = 'pipeline-steps';
    const stIdx = stageIndexFromTask(task);
    STAGES.forEach((s, i) => {
      const seg = document.createElement('span');
      seg.className = `pipe-seg${i < stIdx - 1 ? ' done' : (i === stIdx - 1 ? ' active' : '')}`;
      seg.title = s;
      steps.appendChild(seg);
    });
    const meta = document.createElement('div');
    meta.className = 'pipeline-meta';
    const stText = document.createElement('span');
    stText.textContent = stIdx > 0 ? `Stage ${stIdx}/6 • ${task.pipeline_stage.stage}` : 'Active lease';
    const timer = document.createElement('span');
    timer.className = 'lease-timer';
    if (task.lease_until) {
      timer.dataset.leaseUntil = task.lease_until;
      const cd = formatLeaseCountdown(task.lease_until);
      timer.textContent = cd.text;
      if (cd.warn) timer.classList.add('warn');
    }
    meta.append(stText, timer);
    rail.append(steps, meta);
    return rail;
  }

  function reconcileList(listEl, tasks, colId) {
    const isTerminal = colId === 'done' || colId === 'canceled';
    const visible = isTerminal && !state.showAll[colId] ? tasks.slice(0, TERMINAL_CAP) : tasks;
    const nodes = visible.map(t => createOrPatchCard(t, colId));
    let idx = 0;
    nodes.forEach(node => {
      const cur = listEl.children[idx];
      if (cur !== node) listEl.insertBefore(node, cur || null);
      idx++;
    });
    while (listEl.children.length > nodes.length) {
      listEl.removeChild(listEl.lastElementChild);
    }
  }

  function buildColumnHeader(col) {
    const header = document.createElement('div');
    header.className = 'col-header';
    const wrap = document.createElement('div');
    wrap.className = 'col-title-wrap';
    const dot = document.createElement('span');
    dot.className = 'col-dot';
    dot.style.background = col.color;
    const title = document.createElement('span');
    title.className = 'col-title';
    title.textContent = col.label;
    const cnt = document.createElement('span');
    cnt.className = 'col-count';
    cnt.id = `count-${col.id}`;
    cnt.textContent = '0';
    wrap.append(dot, title, cnt);
    header.appendChild(wrap);
    if (col.collapsible) {
      const btn = document.createElement('button');
      btn.className = 'col-collapse-btn';
      btn.type = 'button';
      btn.textContent = '«';
      btn.title = `Collapse ${col.label}`;
      btn.addEventListener('click', e => {
        e.stopPropagation();
        state.collapsed[col.id] = true;
        renderBoard();
      });
      header.appendChild(btn);
    }
    return header;
  }

  function buildWormNotice(col) {
    const notice = document.createElement('div');
    notice.className = 'worm-notice';
    notice.id = `notice-${col.id}`;
    const span = document.createElement('span');
    span.textContent = col.id === 'done' ? 'WORM CLI verified' : 'Archived / canceled';
    const showBtn = document.createElement('button');
    showBtn.type = 'button';
    showBtn.id = `showall-${col.id}`;
    showBtn.textContent = 'Show all';
    showBtn.addEventListener('click', () => {
      state.showAll[col.id] = !state.showAll[col.id];
      renderBoard();
    });
    notice.append(span, showBtn);
    return notice;
  }

  function createColumnSection(col) {
    const sec = document.createElement('section');
    sec.className = `column${state.collapsed[col.id] ? ' collapsed' : ''}`;
    sec.dataset.status = col.id;
    sec.id = `col-${col.id}`;
    const collapsedLabel = document.createElement('span');
    collapsedLabel.className = 'collapsed-label hidden';
    collapsedLabel.textContent = col.label;
    const list = document.createElement('div');
    list.className = 'task-list';
    list.id = `list-${col.id}`;
    bindDropzone(list, col.id);
    sec.append(buildColumnHeader(col), collapsedLabel, list);
    if (col.collapsible) {
      sec.appendChild(buildWormNotice(col));
      sec.addEventListener('click', () => {
        if (state.collapsed[col.id]) {
          state.collapsed[col.id] = false;
          renderBoard();
        }
      });
    }
    return sec;
  }

  function ensureBoardColumns() {
    const board = document.getElementById('board');
    if (!board || board.dataset.ready === '1') return;
    board.dataset.ready = '1';
    COLUMNS.forEach(col => board.appendChild(createColumnSection(col)));
  }

  function renderBoard() {
    ensureBoardColumns();
    const filtered = getFilteredTasks();
    const grouped = { todo: [], working: [], review: [], blocked: [], done: [], canceled: [] };
    filtered.forEach(t => grouped[normalizeColumn(t.status)].push(t));

    const activeIds = new Set(filtered.map(t => t.id));
    for (const k of state.cardCache.keys()) {
      if (!activeIds.has(k)) state.cardCache.delete(k);
    }

    COLUMNS.forEach(col => {
      const sec = document.getElementById(`col-${col.id}`);
      const list = document.getElementById(`list-${col.id}`);
      const cnt = document.getElementById(`count-${col.id}`);
      const collapsedLbl = sec.querySelector('.collapsed-label');
      const notice = document.getElementById(`notice-${col.id}`);
      const isCol = Boolean(state.collapsed[col.id]);

      sec.classList.toggle('collapsed', isCol);
      list.classList.toggle('hidden', isCol);
      if (collapsedLbl) collapsedLbl.classList.toggle('hidden', !isCol);
      if (notice) notice.classList.toggle('hidden', isCol);
      if (cnt) cnt.textContent = String(grouped[col.id].length);

      const hdrTitle = sec.querySelector('.col-title');
      const hdrBtn = sec.querySelector('.col-collapse-btn');
      if (hdrTitle) hdrTitle.classList.toggle('hidden', isCol);
      if (hdrBtn) hdrBtn.classList.toggle('hidden', isCol);
      if (isCol) {
        sec.querySelector('.col-header').style.flexDirection = 'column';
        sec.querySelector('.col-title-wrap').style.flexDirection = 'column';
      } else {
        sec.querySelector('.col-header').style.flexDirection = '';
        sec.querySelector('.col-title-wrap').style.flexDirection = '';
      }

      if (!isCol) {
        reconcileList(list, grouped[col.id], col.id);
      }
      const showBtn = document.getElementById(`showall-${col.id}`);
      if (showBtn) {
        const total = grouped[col.id].length;
        showBtn.classList.toggle('hidden', total <= TERMINAL_CAP);
        showBtn.textContent = state.showAll[col.id] ? 'Cap 25' : `All (${total})`;
      }
    });

    updateBackpressureGauge(grouped.review.length, state.maxPendingReview);
    syncFilterChips();
  }

  function syncFilterChips() {
    const container = document.getElementById('filter-chips');
    if (!container) return;
    const tags = new Set();
    state.tasks.forEach(t => {
      String(t.tags || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean).slice(0, 2).forEach(tg => tags.add(tg));
    });
    const wanted = ['all', 'high-friction', ...Array.from(tags).slice(0, 5)];
    container.replaceChildren();
    wanted.forEach(f => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `chip${state.filter === f ? ' active' : ''}`;
      btn.dataset.filter = f;
      btn.textContent = f === 'all' ? 'All Active' : (f === 'high-friction' ? 'High Friction' : f);
      btn.addEventListener('click', () => {
        state.filter = f;
        renderBoard();
      });
      container.appendChild(btn);
    });
  }

  function updateBackpressureGauge(pending, maxCap) {
    state.maxPendingReview = Number.isFinite(maxCap) && maxCap > 0 ? maxCap : state.maxPendingReview;
    const pct = Math.min(100, Math.round((pending / state.maxPendingReview) * 100));
    const txt = document.getElementById('review-gauge-text');
    const fill = document.getElementById('review-gauge-fill');
    if (txt) txt.textContent = `${pending} / ${state.maxPendingReview}`;
    if (fill) {
      fill.style.width = `${pct}%`;
      fill.classList.remove('warn', 'danger');
      if (pending >= state.maxPendingReview) fill.classList.add('danger');
      else if (pending >= Math.max(1, state.maxPendingReview - 1)) fill.classList.add('warn');
    }
  }

  function bindDropzone(list, targetStatus) {
    list.addEventListener('dragover', e => {
      e.preventDefault();
      list.classList.add(targetStatus === 'done' ? 'worm-drop-over' : 'drag-over');
    });
    list.addEventListener('dragleave', () => {
      list.classList.remove('drag-over', 'worm-drop-over');
    });
    list.addEventListener('drop', e => {
      e.preventDefault();
      list.classList.remove('drag-over', 'worm-drop-over');
      const dragging = document.querySelector('.card.dragging');
      if (!dragging) return;
      const taskId = dragging.dataset.id;
      if (dragging.parentElement && dragging.parentElement.id === list.id) return;
      if (targetStatus === 'done') {
        const task = state.tasks.find(t => t.id === taskId);
        const cmd = task && isHighFriction(task)
          ? `stigmerig task approve --id ${taskId} --verifier human-lead --evidence build/evidence/${taskId}.md`
          : `stigmerig task approve --id ${taskId} --verifier human-lead`;
        navigator.clipboard?.writeText(cmd).catch(() => {});
        toast(`WORM Guard: Done requires CLI handoff. Copied: ${cmd}`);
        return;
      }
      state.pendingMove = { taskId, targetStatus };
      document.getElementById('reason-modal').classList.remove('hidden');
      const input = document.getElementById('reason-input');
      input.focus();
      input.select();
    });
  }

  async function fetchTasks() {
    const btn = document.getElementById('refresh-btn');
    try {
      if (btn) btn.textContent = 'Syncing...';
      const res = await fetch('/api/tasks');
      const data = await res.json();
      if (!Array.isArray(data)) throw new Error(data.error || 'Invalid tasks payload');
      state.tasks = data;
      renderBoard();
      fetchTelemetrySummary();
      if (state.session.capabilities && state.session.capabilities.agents) fetchAgents();
      if (btn) btn.textContent = 'Sync';
    } catch (_) {
      if (btn) btn.textContent = 'Retry';
    }
  }

  async function fetchTelemetrySummary() {
    try {
      const res = await fetch('/api/telemetry/summary');
      if (!res.ok) return;
      const d = await res.json();
      const aud = document.getElementById('tel-audit');
      const wip = document.getElementById('tel-wip');
      const fr = document.getElementById('tel-friction');
      if (aud) {
        aud.textContent = d.audit_chain_ok === true ? 'VERIFIED' : (d.audit_chain_ok === false ? 'BROKEN' : 'N/A');
        aud.className = `metric-val ${d.audit_chain_ok === true ? 'metric-ok' : (d.audit_chain_ok === false ? 'metric-err' : '')}`;
      }
      if (wip) wip.textContent = String(d.active_wip ?? 0);
      if (fr) fr.textContent = String(d.friction_count ?? 0);
      updateBackpressureGauge(Number(d.pending_review || 0), Number(d.max_pending_review || state.maxPendingReview));
    } catch (_) {}
  }

  async function fetchAgents() {
    const strip = document.getElementById('agents-strip');
    if (!strip) return;
    try {
      const res = await fetch('/api/agents');
      if (!res.ok) return;
      const agents = await res.json();
      if (!Array.isArray(agents) || !agents.length) {
        strip.classList.add('hidden');
        return;
      }
      strip.classList.remove('hidden');
      strip.replaceChildren();
      agents.slice(0, 8).forEach(ag => {
        const pill = document.createElement('span');
        pill.className = 'agent-pill';
        pill.textContent = `${ag.agent_id} (${ag.status})`;
        strip.appendChild(pill);
      });
    } catch (_) {}
  }

  async function connectSSE() {
    if (typeof EventSource === 'undefined') {
      if (!state.fallbackTimer) state.fallbackTimer = setInterval(fetchTasks, 5000);
      return;
    }
    if (!state.session.csrf_token) await initSession();
    if (state.sseSource) state.sseSource.close();
    const token = encodeURIComponent(state.session.csrf_token || '');
    state.sseSource = new EventSource(`/api/events/stream?token=${token}`);
    const dot = document.getElementById('sse-dot');
    const onEvent = ev => {
      state.sseBackoffMs = 1000;
      if (state.fallbackTimer) { clearInterval(state.fallbackTimer); state.fallbackTimer = null; }
      if (dot) dot.classList.remove('stale');
      try {
        const p = JSON.parse(ev.data);
        if (typeof p.pending_review === 'number') updateBackpressureGauge(p.pending_review, p.max_pending_review);
      } catch (_) {}
      fetchTasks();
    };
    state.sseSource.addEventListener('sync', onEvent);
    state.sseSource.addEventListener('delta', onEvent);
    state.sseSource.onerror = () => {
      if (dot) dot.classList.add('stale');
      state.sseSource.close();
      state.sseSource = null;
      if (!state.fallbackTimer) state.fallbackTimer = setInterval(fetchTasks, 5000);
      const wait = state.sseBackoffMs;
      state.sseBackoffMs = Math.min(15000, state.sseBackoffMs * 2);
      setTimeout(async () => {
        await initSession();
        connectSSE();
      }, wait);
    };
  }

  function selectTask(taskId) {
    state.selectedId = taskId;
    renderBoard();
    const task = state.tasks.find(t => t.id === taskId) || null;
    state.selectListeners.forEach(cb => cb(task));
  }

  function bindGlobalChrome() {
    document.getElementById('refresh-btn')?.addEventListener('click', fetchTasks);
    document.getElementById('btn-view-tasks')?.addEventListener('click', () => {
      state.view = 'task';
      document.getElementById('btn-view-tasks').classList.add('active');
      document.getElementById('btn-view-epics').classList.remove('active');
      renderBoard();
    });
    document.getElementById('btn-view-epics')?.addEventListener('click', () => {
      state.view = 'epic';
      document.getElementById('btn-view-epics').classList.add('active');
      document.getElementById('btn-view-tasks').classList.remove('active');
      renderBoard();
    });
    document.getElementById('btn-theme')?.addEventListener('click', () => {
      const cur = document.documentElement.dataset.theme || 'obsidian';
      const idx = state.themes.findIndex(t => t.id === cur);
      const next = state.themes[(idx + 1) % state.themes.length];
      if (next) setTheme(next.id);
    });
    document.getElementById('modal-cancel')?.addEventListener('click', () => {
      state.pendingMove = null;
      document.getElementById('reason-modal').classList.add('hidden');
    });
    document.getElementById('modal-confirm')?.addEventListener('click', async () => {
      if (!state.pendingMove) return;
      const { taskId, targetStatus } = state.pendingMove;
      const reason = document.getElementById('reason-input').value || 'Force moved via UI by Human';
      state.pendingMove = null;
      document.getElementById('reason-modal').classList.add('hidden');
      try {
        const res = await postJSON('/api/tasks/status', { task_id: taskId, status: targetStatus, reason });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          toast(`Move rejected: ${err.error || res.status}`);
        } else {
          toast(`${taskId} -> ${targetStatus}`);
        }
      } catch (e) {
        toast(`Network error: ${e.message}`);
      }
      fetchTasks();
    });

    setInterval(() => {
      document.querySelectorAll('.lease-timer[data-lease-until]').forEach(el => {
        const cd = formatLeaseCountdown(el.dataset.leaseUntil);
        el.textContent = cd.text;
        el.classList.toggle('warn', cd.warn);
      });
    }, 1000);
  }

  window.StigmeRigUI = {
    getTask: id => state.tasks.find(t => t.id === id) || null,
    getTasks: () => getFilteredTasks(),
    getThemes: () => state.themes.slice(),
    getSelectedId: () => state.selectedId,
    selectTask,
    onSelect: cb => state.selectListeners.push(cb),
    postJSON,
    toast,
    setTheme,
    refresh: fetchTasks,
    toggleColumn: colId => {
      state.collapsed[colId] = !state.collapsed[colId];
      renderBoard();
    }
  };

  document.addEventListener('DOMContentLoaded', async () => {
    bindGlobalChrome();
    await Promise.all([initSession(), loadThemes()]);
    await fetchTasks();
    connectSSE();
  });
})();
