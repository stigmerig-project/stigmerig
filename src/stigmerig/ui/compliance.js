/* Read-only StigmeRig Compliance Panel (Cowan <= 4 cards, zero innerHTML, strict CSP). */
(function () {
  'use strict';

  const MAX_TEXT = 240;
  const MAX_ISSUES = 4;
  const MAX_CONTROLS = 16;

  let lastState = { doctor: null, report: null, policy: null, bundle: null, error: null, loading: false, status: 200 };

  function clipText(val, limit) {
    const s = String(val === null || val === undefined ? '' : val);
    const cap = limit || MAX_TEXT;
    return s.length > cap ? `${s.slice(0, cap - 3)}...` : s;
  }

  function makeEl(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = clipText(text);
    return node;
  }

  function makeBadge(label, ok) {
    const cls = ok ? 'gate-badge pass' : 'gate-badge miss';
    return makeEl('span', cls, String(label || 'unknown'));
  }

  function makeCard(titleText) {
    const card = makeEl('section', 'triage-card');
    card.appendChild(makeEl('h3', 'triage-title', titleText));
    return card;
  }

  function bannerDetails(state) {
    const doc = state.doctor || {};
    const rep = state.report || {};
    const pol = state.policy || {};
    const isAirgap = state.status === 403;
    const isDegraded = Boolean(doc.degraded || rep.degraded || pol.degraded || state.error);
    if (!isAirgap && !isDegraded) return null;
    if (isAirgap) return { title: 'Airgapped (403)', msg: 'Sentinel-protected rig is airgapped. Compliance payloads are blocked.', errType: '' };
    return {
      title: 'Degraded Mode',
      msg: state.error || rep.scope_note || 'Local diagnostics unavailable.',
      errType: doc.error_type || rep.error_type || pol.error_type || '',
    };
  }

  function buildStatusBannerCard(state) {
    const info = bannerDetails(state);
    if (!info) return null;
    const card = makeCard(info.title);
    card.appendChild(makeEl('p', 'triage-meta', info.msg));
    if (info.errType) card.appendChild(makeEl('p', 'triage-meta mono', `Error class: ${info.errType}`));
    return card;
  }

  function appendPolicySummary(card, pol) {
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'triage-meta', `Policy (${pol.current_profile || 'unknown'})`));
    row.appendChild(makeBadge(pol.status || 'UNKNOWN', pol.status === 'PASS'));
    card.appendChild(row);
    if (pol.next_profile) {
      card.appendChild(makeEl('p', 'triage-meta', `Next tier: ${pol.next_profile} (stigmerig policy apply --profile ${pol.next_profile})`));
    }
    (pol.issues || []).slice(0, MAX_ISSUES).forEach(it => {
      card.appendChild(makeEl('p', 'triage-meta mono', `[${it.level || 'WARN'}] ${it.code || 'policy_issue'} (${it.field || 'rig.json'})`));
    });
  }

  function appendBudgetRow(card, doc, bundle) {
    const c2 = (doc && doc.policy_and_hygiene) || {};
    const bDoc = (bundle && bundle.doctor) || {};
    const raw = c2.budget_status || bDoc.budget_status;
    if (!raw) return;
    const status = String(raw);
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'triage-meta', 'Budget'));
    row.appendChild(makeBadge(status.toUpperCase(), status === 'ok' || status === 'unconfigured'));
    card.appendChild(row);
  }

  function appendEscalationRow(card, pol, bundle) {
    const bPol = (bundle && bundle.policy) || {};
    const esc = (pol && pol.escalation_posture) || bPol.escalation_posture;
    if (!esc || !esc.status) return;
    const status = String(esc.status);
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'triage-meta', 'Escalation'));
    row.appendChild(makeBadge(status.toUpperCase(), !esc.degraded && status !== 'invalid'));
    card.appendChild(row);
    const prefix = String(esc.policy_sha256_prefix || '').slice(0, 16);
    if (prefix) card.appendChild(makeEl('p', 'triage-meta mono', `Lock SHA: ${prefix}...`));
  }

  function redactFixHint(val) {
    const rx = new RegExp('(--rig-dir\\s+)(?:"[^"]*"|\'[^\']*\'|\\S+)', 'g');
    return String(val || '').replace(rx, '$1<rig_dir>');
  }

  function appendFixPreviewRow(card, doc) {
    const fp = doc && ((doc.verdict && doc.verdict.fix_preview) || doc.fix_preview);
    if (!fp || typeof fp !== 'object' || Array.isArray(fp)) return;
    const planned = Array.isArray(fp.planned_actions) ? fp.planned_actions : [];
    const blocked = fp.blocked_reason ? String(fp.blocked_reason) : '';
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'triage-meta', 'Auto-Fix'));
    if (blocked) {
      row.appendChild(makeBadge('BLOCKED', false));
      card.appendChild(row);
      card.appendChild(makeEl('p', 'triage-meta mono', `Blocked: ${blocked}`));
      return;
    }
    if (fp.ok === false) {
      row.appendChild(makeBadge('UNAVAILABLE', false));
      card.appendChild(row);
      return;
    }
    if (planned.length > 0) {
      row.appendChild(makeBadge(`${planned.length} PLANNED`, false));
      card.appendChild(row);
      card.appendChild(makeEl('p', 'triage-meta mono', `Run: stigmerig doctor --fix --dry-run (${planned.join(', ')})`));
      return;
    }
    row.appendChild(makeBadge('CLEAN', true));
    card.appendChild(row);
  }

  function buildDoctorCard(doc, pol, bundle) {
    const card = makeCard('Doctor Verdict');
    const verdict = (doc && doc.verdict) || {};
    const status = String(verdict.status || (doc && doc.status) || 'unknown');
    const head = makeEl('div', 'triage-row');
    head.appendChild(makeBadge(status.toUpperCase(), status === 'healthy' || status === 'PASS'));
    if (doc && doc.elapsed_ms !== undefined) head.appendChild(makeEl('span', 'mono triage-meta', `${doc.elapsed_ms} ms`));
    card.appendChild(head);
    const keys = [
      ['state_and_audit', 'State & Audit'],
      ['policy_and_hygiene', 'Policy & Hygiene'],
      ['queue_and_leases', 'Queue & Leases'],
    ];
    const issues = [];
    keys.forEach(([k, label]) => {
      const sub = (doc && doc[k]) || {};
      const row = makeEl('div', 'triage-row');
      row.appendChild(makeEl('span', 'triage-meta', label));
      row.appendChild(makeBadge(sub.status || 'UNKNOWN', sub.status === 'PASS'));
      card.appendChild(row);
      (sub.issues || []).forEach(it => issues.push(it));
    });
    issues.slice(0, MAX_ISSUES).forEach(it => {
      card.appendChild(makeEl('p', 'triage-meta', `[${it.level || 'WARN'}] ${it.code || 'issue'}: ${it.msg || ''}`));
      if (it.fix) card.appendChild(makeEl('p', 'triage-meta mono', `Fix: ${redactFixHint(it.fix)}`));
    });
    appendFixPreviewRow(card, doc);
    if (pol) appendPolicySummary(card, pol);
    appendBudgetRow(card, doc, bundle);
    appendEscalationRow(card, pol, bundle);
    return card;
  }

  function appendBundleSummary(card, bundle) {
    if (!bundle) return;
    const sha = String(bundle.content_sha256 || '').slice(0, 16);
    const degraded = Boolean(bundle.degraded || !sha);
    const ok = !degraded && bundle.ok !== false;
    const label = degraded ? 'degraded' : (ok ? 'ok' : 'warn');
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'mono triage-meta', sha ? `Bundle: ${sha}...` : 'Bundle: unavailable'));
    row.appendChild(makeBadge(label, ok));
    card.appendChild(row);
  }

  function appendWitnessRow(card, rep) {
    const wp = rep && rep.witness_posture;
    if (!wp || typeof wp !== 'object' || Array.isArray(wp)) return;
    const isSigned = wp.witness_verified === true && wp.anchor_signed === true && wp.prefix_only !== true;
    const label = isSigned ? 'SIGNED' : (wp.status === 'invalid' ? 'UNVERIFIED' : 'UNANCHORED');
    const row = makeEl('div', 'triage-row');
    row.appendChild(makeEl('span', 'triage-meta', 'Witness'));
    row.appendChild(makeBadge(label, isSigned));
    card.appendChild(row);
    if (isSigned && typeof wp.anchor === 'string' && wp.anchor) card.appendChild(makeEl('p', 'mono triage-meta', `Anchor: ${wp.anchor}`));
  }

  function buildNistSummaryCard(rep, bundle) {
    const card = makeCard('NIST / CAISI Posture');
    const s = (rep && rep.summary) || {};
    const counts = makeEl('div', 'triage-row');
    counts.appendChild(makeBadge(`met ${s.met || 0}`, true));
    counts.appendChild(makeBadge(`partial ${s.partial || 0}`, false));
    counts.appendChild(makeBadge(`unconfigured ${s.unconfigured || 0}`, false));
    card.appendChild(counts);
    const root = String((rep && rep.audit_merkle_root) || '').slice(0, 16);
    if (root) card.appendChild(makeEl('p', 'mono triage-meta', `Merkle: ${root}...`));
    appendWitnessRow(card, rep);
    appendBundleSummary(card, bundle);
    if (rep && rep.scope_note) card.appendChild(makeEl('p', 'triage-meta', rep.scope_note));
    return card;
  }

  function buildControlsCard(rep) {
    const card = makeCard('Control Evidence');
    const controls = ((rep && rep.controls) || []).slice(0, MAX_CONTROLS);
    if (!controls.length) {
      card.appendChild(makeEl('p', 'triage-meta', 'No automated control records available.'));
      return card;
    }
    controls.forEach(ctrl => {
      const row = makeEl('div', 'triage-row');
      row.appendChild(makeEl('span', 'mono triage-meta', ctrl.control_id || ctrl.id || 'control'));
      row.appendChild(makeBadge(ctrl.status || 'unknown', ctrl.status === 'met'));
      card.appendChild(row);
      if (ctrl.evidence) card.appendChild(makeEl('p', 'triage-meta', ctrl.evidence));
    });
    return card;
  }

  function render(container) {
    if (!container) return;
    container.className = 'oversight-view';
    const grid = makeEl('div', 'triage-grid');
    if (lastState.loading) {
      grid.appendChild(makeCard('Loading Compliance...'));
      container.replaceChildren(grid);
      return;
    }
    const cards = [];
    const banner = buildStatusBannerCard(lastState);
    if (banner) cards.push(banner);
    if (lastState.doctor) cards.push(buildDoctorCard(lastState.doctor, lastState.policy, lastState.bundle));
    if (lastState.report) cards.push(buildNistSummaryCard(lastState.report, lastState.bundle));
    if (lastState.report && cards.length < 4) cards.push(buildControlsCard(lastState.report));
    if (!cards.length) cards.push(makeCard('Compliance Unavailable'));
    cards.slice(0, 4).forEach(c => grid.appendChild(c));
    container.replaceChildren(grid);
  }

  async function safeFetchJson(url) {
    const res = await fetch(url, { cache: 'no-store' });
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    return { status: res.status, ok: res.ok, data };
  }

  function buildComplianceState(docRes, repRes, polRes, bunRes) {
    const any403 = [docRes, repRes, polRes, bunRes].some(r => r.status === 403);
    if (any403) return { doctor: null, report: null, policy: null, bundle: null, error: 'Airgapped (403)', loading: false, status: 403 };
    const polFallback = { status: 'UNAVAILABLE', current_profile: 'unknown', next_profile: null, issues: [], degraded: true };
    const bunFallback = { ok: false, degraded: true, content_sha256: '' };
    if (!docRes.ok || !repRes.ok) {
      return { doctor: docRes.data, report: repRes.data, policy: polRes.ok ? polRes.data : null, bundle: bunRes.ok ? bunRes.data : null, error: 'Compliance endpoint error', loading: false, status: docRes.status || repRes.status };
    }
    return { doctor: docRes.data, report: repRes.data, policy: polRes.ok ? polRes.data : polFallback, bundle: (bunRes.ok && bunRes.data) ? bunRes.data : bunFallback, error: null, loading: false, status: 200 };
  }

  async function fetchData(onDone) {
    lastState = { doctor: null, report: null, policy: null, bundle: null, error: null, loading: true, status: 200 };
    if (typeof onDone === 'function') onDone();
    try {
      const [docRes, repRes, polRes, bunRes] = await Promise.all([
        safeFetchJson('/api/doctor'),
        safeFetchJson('/api/nist-report'),
        safeFetchJson('/api/policy'),
        safeFetchJson('/api/bundle').catch(() => ({ status: 0, ok: false, data: null })),
      ]);
      lastState = buildComplianceState(docRes, repRes, polRes, bunRes);
    } catch (_) {
      lastState = { doctor: null, report: null, policy: null, bundle: null, error: 'Network error fetching compliance data.', loading: false, status: 0 };
    }
    if (typeof onDone === 'function') onDone();
  }

  window.StigmeRigCompliance = { render, fetchData, clipText };
})();
