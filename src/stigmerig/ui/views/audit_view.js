/* Compliance and WORM Audit View (Tab 5)
 * Preserves /api/doctor, /api/nist-report, /api/policy, and /api/bundle parity
 * within Cowan <= 4 top-level posture cards using SafeDOM only.
 */

import { SafeDOM, ViewRegistry } from '../shared/plugin_contract.js';

const _state = { loaded: false, doctor: null, nist: null, policy: null, bundle: null };

async function _fetchJson(url) {
  try {
    const res = await fetch(url, { cache: 'no-store' });
    return res.ok ? await res.json() : { ok: false, status: res.status };
  } catch (_) {
    return { ok: false, status: 0 };
  }
}

async function _loadAuditData(ctx) {
  const [doctor, nist, policy, bundle] = await Promise.all([
    _fetchJson('/api/doctor'),
    _fetchJson('/api/nist-report'),
    _fetchJson('/api/policy'),
    _fetchJson('/api/bundle'),
  ]);
  _state.doctor = doctor;
  _state.nist = nist;
  _state.policy = policy;
  _state.bundle = bundle;
  _state.loaded = true;
  ctx.store.emit();
}

function _postureCard(title, value, detail) {
  return SafeDOM.el('section', { className: 'sr-card' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: title }),
    SafeDOM.el('div', { className: 'sr-stat-num mono', text: String(value) }),
    SafeDOM.el('p', { className: 'muted', text: String(detail) }),
  );
}

function _renderBundleCard(bundle) {
  const sha = String((bundle && bundle.content_sha256) || 'unavailable');
  const input = SafeDOM.el('input', {
    className: 'sr-hash-input',
    value: sha,
    attrs: { readonly: 'readonly', 'aria-label': 'Bundle content SHA-256' },
  });
  const btn = SafeDOM.el('button', {
    type: 'button',
    className: 'sr-chip',
    text: 'Copy SHA-256',
    on: {
      click: async () => {
        const ok = await SafeDOM.copyText(sha);
        if (!ok) {
          input.focus();
          input.select();
        }
        SafeDOM.toast(ok ? 'Bundle SHA-256 copied' : 'Selected SHA-256 for copy', 'ok');
      },
    },
  });
  return SafeDOM.el('section', { className: 'sr-card sr-col' },
    SafeDOM.el('h3', { className: 'sr-section-title', text: 'Compliance Bundle' }),
    SafeDOM.el('div', { className: 'sr-strip-head' }, input, btn),
  );
}

function _renderAudit(ctx) {
  if (!_state.loaded) {
    _loadAuditData(ctx);
    return SafeDOM.el('div', { className: 'sr-card' }, SafeDOM.el('p', { className: 'muted', text: 'Loading compliance posture...' }));
  }
  const doc = _state.doctor || {};
  const pol = _state.policy || {};
  const nist = _state.nist || {};
  const bnd = _state.bundle || {};
  const docLabel = doc.ok ? 'HEALTHY' : `CHECK (${doc.status || 'err'})`;
  const fixCount = Array.isArray(doc.fix_preview) ? doc.fix_preview.length : 0;
  const polTier = String(pol.tier || pol.profile || (pol.ok ? 'ACTIVE' : 'UNAVAILABLE'));
  const nistLabel = nist.ok ? 'VERIFIED' : `CHECK (${nist.status || 'err'})`;

  const grid = SafeDOM.el('div', { className: 'sr-stat-grid' },
    _postureCard('Doctor Posture', docLabel, `Fix preview items: ${fixCount}`),
    _postureCard('Policy Tier', polTier.toUpperCase(), 'Read-only rig.json posture'),
    _postureCard('NIST & WORM Witness', nistLabel, 'Read-only /api/nist-report check'),
    _renderBundleCard(bnd),
  );

  const head = SafeDOM.el('div', { className: 'sr-section-head' },
    SafeDOM.el('h2', { className: 'sr-section-title', text: 'Compliance & WORM Audit' }),
    SafeDOM.el('button', { type: 'button', className: 'sr-chip', text: 'Refresh', on: { click: () => _loadAuditData(ctx) } }),
  );
  return SafeDOM.el('div', { className: 'sr-col' }, head, grid);
}

ViewRegistry.register('audit', {
  title: 'Audit',
  render: _renderAudit,
});
