"""Hermetic unit tests for Cycle 11 Track A: compliance.js (/api/policy) and `audit witness --verify`."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import _load_witness_receipt  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.nist_report import build_audit_witness  # noqa: E402

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def test_compliance_js_track_a_policy_integration_node_vm() -> None:
    """Node VM smoke test for parallel /api/policy fetch, caps, 403/500 handling, and XSS containment."""
    node_bin: Optional[str] = shutil.which("node")
    if not node_bin:
        pytest.skip("node not found on PATH")

    compliance_path = (UI_DIR / "compliance.js").resolve()
    node_script = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const code = fs.readFileSync(process.argv[1], 'utf8');

class StubNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.className = '';
    this._textContent = '';
    this.children = [];
  }
  get textContent() { return this._textContent; }
  set textContent(v) { this._textContent = String(v); }
  set innerHTML(_) { throw new Error('innerHTML must never be used'); }
  set outerHTML(_) { throw new Error('outerHTML must never be used'); }
  appendChild(child) { this.children.push(child); return child; }
  replaceChildren(...nodes) { this.children = nodes; }
}

function collectTexts(node, out = []) {
  if (node._textContent) out.push(node._textContent);
  for (const c of node.children || []) collectTexts(c, out);
  return out;
}

function collectTags(node, out = []) {
  out.push(node.tagName);
  for (const c of node.children || []) collectTags(c, out);
  return out;
}

let routes = {};
let fetchCalls = [];
let pendingResolvers = [];
let deferFetch = false;

const sandbox = {
  window: {},
  document: {
    createElement: (tag) => new StubNode(tag),
    write: () => { throw new Error('document.write must never be used'); },
  },
  fetch: (url) => {
    fetchCalls.push(url);
    const r = routes[url];
    if (!r) return Promise.reject(new Error('Unexpected URL: ' + url));
    const resp = {
      status: r.status,
      ok: r.status >= 200 && r.status < 300,
      json: async () => r.body,
    };
    if (deferFetch) {
      return new Promise((resolve) => pendingResolvers.push(() => resolve(resp)));
    }
    return Promise.resolve(resp);
  },
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(code, sandbox);

const api = sandbox.window.StigmeRigCompliance;
assert.ok(api && typeof api.render === 'function' && typeof api.fetchData === 'function' && typeof api.clipText === 'function');

(async () => {
  const container = new StubNode('main');

  // 1. Parallel fetch + Happy path (team -> enterprise, 6 policy issues, >240 char strings, raw it.message omitted)
  const longField = 'F'.repeat(280);
  const policyIssues = Array.from({ length: 6 }, (_, i) => ({
    level: 'WARN',
    code: `POL_CODE_${i}`,
    field: i === 0 ? longField : `field_${i}`,
    message: `RAW_SECRET_POLICY_MESSAGE_${i}`,
  }));
  const longScopeNote = 'S'.repeat(300);

  routes = {
    '/api/doctor': {
      status: 200,
      body: {
        verdict: { status: 'healthy' },
        elapsed_ms: 3,
        state_and_audit: { status: 'PASS', issues: [] },
        policy_and_hygiene: { status: 'PASS', issues: [] },
        queue_and_leases: { status: 'PASS', issues: [] },
      },
    },
    '/api/nist-report': {
      status: 200,
      body: {
        summary: { met: 5, partial: 1, unconfigured: 0 },
        audit_merkle_root: '0123456789abcdef0123456789abcdef',
        scope_note: longScopeNote,
        controls: [{ control_id: 'NIST-1', status: 'met', evidence: 'verified' }],
      },
    },
    '/api/policy': {
      status: 200,
      body: {
        status: 'FAIL',
        current_profile: 'team',
        next_profile: 'enterprise',
        issues: policyIssues,
        degraded: false,
      },
    },
    '/api/bundle': {
      status: 200,
      body: {
        ok: true,
        degraded: false,
        content_sha256: '0123456789abcdef0123456789abcdef',
      },
    },
  };

  fetchCalls = [];
  pendingResolvers = [];
  deferFetch = true;
  const fetchPromise = api.fetchData(() => api.render(container));
  // All four endpoints must be requested in parallel before any promise settles
  assert.deepEqual(
    fetchCalls.slice().sort(),
    ['/api/bundle', '/api/doctor', '/api/nist-report', '/api/policy'],
    'All four endpoints must be fetched in parallel'
  );
  assert.equal(pendingResolvers.length, 4);
  pendingResolvers.forEach(fn => fn());
  deferFetch = false;
  await fetchPromise;

  const happyGrid = container.children[0];
  assert.ok(happyGrid.children.length <= 4, 'Total cards must be <= 4');
  assert.equal(happyGrid.children.length, 3);

  const doctorCardTexts = collectTexts(happyGrid.children[0]);
  assert.ok(doctorCardTexts.includes('Policy (team)'), 'Policy current_profile must render');
  assert.ok(doctorCardTexts.includes('FAIL'), 'Policy status badge must render');
  assert.ok(
    doctorCardTexts.some(t => t.includes('Next tier: enterprise') && t.includes('--profile enterprise')),
    'next_profile hint must render'
  );

  const polIssueLines = doctorCardTexts.filter(t => t.startsWith('[WARN] POL_CODE_'));
  assert.equal(polIssueLines.length, 4, 'Policy issues must be capped at 4');

  const allHappyTexts = collectTexts(container);
  for (let i = 0; i < 6; i++) {
    assert.ok(
      !allHappyTexts.some(t => t.includes(`RAW_SECRET_POLICY_MESSAGE_${i}`)),
      'Raw it.message must never be rendered'
    );
  }
  assert.ok(
    doctorCardTexts.some(t => t.startsWith('[WARN] POL_CODE_0 (') && t.length === 240 && t.endsWith('...')),
    'Overlong policy issue field must clip at 240 chars'
  );
  assert.ok(
    collectTexts(happyGrid.children[1]).some(t => t.length === 240 && t.endsWith('...')),
    'Overlong scope_note must clip at 240 chars'
  );
  assert.equal(api.clipText('X'.repeat(300)), 'X'.repeat(237) + '...');

  // 2. /api/policy returning 403 sets Airgapped (403) banner and clears doctor/report/policy
  routes['/api/policy'] = { status: 403, body: { error: 'Sentinel-protected rig is airgapped' } };
  await api.fetchData(() => api.render(container));
  const airgapGrid = container.children[0];
  assert.equal(airgapGrid.children.length, 1, 'Airgapped 403 must clear doctor/report/policy cards');
  const airgapTexts = collectTexts(airgapGrid);
  assert.equal(airgapTexts[0], 'Airgapped (403)');
  assert.ok(!airgapTexts.includes('Doctor Verdict'), 'Doctor card must be cleared on 403');
  assert.ok(!airgapTexts.includes('NIST / CAISI Posture'), 'NIST card must be cleared on 403');
  assert.ok(!airgapTexts.some(t => t.includes('Policy (team)')), 'Policy summary must be cleared on 403');

  // 3. /api/policy returning 500 degrades gracefully while keeping Doctor and NIST cards visible
  routes['/api/policy'] = { status: 500, body: { error: 'internal error' } };
  await api.fetchData(() => api.render(container));
  const errGrid = container.children[0];
  assert.ok(errGrid.children.length <= 4, 'Degraded 500 grid must stay <= 4 cards');
  const cardTitles = errGrid.children.map(c => collectTexts(c)[0]);
  assert.ok(cardTitles.includes('Degraded Mode'), '500 /api/policy should surface Degraded Mode banner');
  assert.ok(cardTitles.includes('Doctor Verdict'), 'Doctor card must remain visible on /api/policy 500');
  assert.ok(cardTitles.includes('NIST / CAISI Posture'), 'NIST card must remain visible on /api/policy 500');
  const errTexts = collectTexts(errGrid);
  assert.ok(errTexts.includes('Policy (unknown)'), 'Fallback policy summary must render');
  assert.ok(errTexts.includes('UNAVAILABLE'), 'Fallback policy badge must show UNAVAILABLE');

  // 4. XSS payloads in current_profile, next_profile, and issues[].code stay strictly in textContent
  const xssCur = '<img src=x onerror=alert("cur")>';
  const xssNext = '<script>alert("next")</script>';
  const xssCode = '<svg onload=alert("code")>';
  routes['/api/policy'] = {
    status: 200,
    body: {
      status: 'FAIL',
      current_profile: xssCur,
      next_profile: xssNext,
      issues: [{ level: 'WARN', code: xssCode, field: 'budgets', message: 'do_not_render' }],
      degraded: false,
    },
  };
  await api.fetchData(() => api.render(container));
  const tags = collectTags(container);
  for (const forbiddenTag of ['IMG', 'SCRIPT', 'SVG']) {
    assert.ok(!tags.includes(forbiddenTag), `XSS payload must never create <${forbiddenTag}>`);
  }
  const xssTexts = collectTexts(container);
  assert.ok(xssTexts.some(t => t.includes(xssCur)), 'current_profile XSS payload must stay in textContent');
  assert.ok(xssTexts.some(t => t.includes(xssNext)), 'next_profile XSS payload must stay in textContent');
  assert.ok(xssTexts.some(t => t.includes(xssCode)), 'issues[].code XSS payload must stay in textContent');

  process.stdout.write(JSON.stringify({
    ok: true,
    happy_cards: happyGrid.children.length,
    pol_issues_rendered: polIssueLines.length,
    airgap_cards: airgapGrid.children.length,
    err500_cards: errGrid.children.length,
    xss_safe: true,
  }));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
    proc = subprocess.run(
        [node_bin, "-e", node_script, str(compliance_path)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    assert proc.returncode == 0, f"Node VM smoke test failed: {proc.stderr}"
    summary = json.loads(proc.stdout)
    assert summary["ok"] is True
    assert summary["happy_cards"] <= 4
    assert summary["pol_issues_rendered"] == 4
    assert summary["airgap_cards"] == 1
    assert summary["err500_cards"] <= 4
    assert summary["xss_safe"] is True


def test_audit_witness_verify_valid_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`stigmerig audit witness --verify <path>` exits 0 on a valid witness receipt."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    wit_path = tmp_path / "witness.json"
    wit_path.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(wit_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["prefix_only"] is False
    assert out["anchor_verified"] is False


def test_audit_witness_verify_oversized_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Witness receipt > 1,048,576 bytes exits 1 with error == 'witness_file_too_large'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    oversized = tmp_path / "oversized_witness.json"
    oversized.write_text('{"pad": "' + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized.stat().st_size > 1_048_576

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(oversized)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_file_too_large"


@pytest.mark.parametrize(
    "blocked_path",
    [
        "../x.json",
        ".git/x.json",
        ".worktrees/x.json",
        ".env.local",
        ".git./x.json",
    ],
)
def test_audit_witness_verify_blocked_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    blocked_path: str,
) -> None:
    """Traversal, protected dirs, .env.*, and Windows trailing-dot paths exit 1 with 'witness_path_blocked'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    assert _load_witness_receipt(blocked_path) == (None, "witness_path_blocked")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", blocked_path])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_path_blocked"


def test_audit_witness_verify_symlink_or_junction_blocked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mocked _is_link_or_junction returning True exits 1 with error == 'witness_symlink_blocked'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    target = tmp_path / "linked_witness.json"
    target.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")

    import stigmerig.db as db_mod

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "linked_witness.json")
    assert _load_witness_receipt(str(target)) == (None, "witness_symlink_blocked")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(target)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_symlink_blocked"


@pytest.mark.parametrize(
    "raw_content",
    [
        '{"unclosed": "json"',
        '["not", "a", "dict"]',
        '"just a string"',
        "12345",
    ],
)
def test_audit_witness_verify_malformed_or_nondict_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw_content: str
) -> None:
    """Malformed or non-dict JSON witness files exit 1 with error == 'invalid_witness_json'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    bad_file = tmp_path / "bad_witness.json"
    bad_file.write_text(raw_content, encoding="utf-8")

    assert _load_witness_receipt(str(bad_file)) == (None, "invalid_witness_json")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(bad_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "invalid_witness_json"
