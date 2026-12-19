"""Hermetic unit tests for Cycle 38 Track B: doctor fix_preview, compliance.js Auto-Fix UI, and doc-lock sync."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db_helpers, doctor, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import estimate_text_tokens  # noqa: E402
from stigmerig.doctor import (  # noqa: E402
    _DOCTOR_FIX_BLOCKERS,
    build_doctor_autofix_preview,
    build_doctor_fix_preview,
    run_rig_doctor,
    run_rig_doctor_fix,
)
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _make_rig(
    tmp_path: Path,
    name: str,
    *,
    scaffold_icm: bool = True,
    non_wal: bool = False,
) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=scaffold_icm)
    if non_wal:
        for db_path in (rig.queue_db_path, rig.audit_db_path):
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("PRAGMA journal_mode = DELETE;")
                conn.commit()
    return rig


def _snapshot_tree(root: Path) -> dict[Path, tuple[int, str]]:
    return {
        path.relative_to(root): (
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_build_doctor_fix_preview_plans_without_disk_writes(tmp_path: Path) -> None:
    """build_doctor_autofix_preview plans without writes and preserves 1-arg build_doctor_fix_preview."""
    rig_traps = _make_rig(tmp_path, "preview_traps", scaffold_icm=True, non_wal=False)
    snap_traps = _snapshot_tree(rig_traps.rig_dir)
    rep_traps = run_rig_doctor(rig_traps.rig_dir)
    legacy = build_doctor_fix_preview(rep_traps)
    assert legacy["read_only"] is True and "steps" in legacy and "total_fixes" in legacy
    prev_traps = build_doctor_autofix_preview(rig_traps.rig_dir, rep_traps)
    assert prev_traps["ok"] is True
    assert prev_traps["exit_code"] == 0
    assert prev_traps["dry_run"] is True
    assert prev_traps["blocked_reason"] is None
    assert prev_traps["planned_actions"] == ["seed_traps"]
    assert prev_traps["planned_count"] == 1
    assert prev_traps["before_status"] == rep_traps["status"]
    assert _snapshot_tree(rig_traps.rig_dir) == snap_traps

    rig_wal = _make_rig(tmp_path, "preview_wal_rig", scaffold_icm=False, non_wal=True)
    snap_wal = _snapshot_tree(rig_wal.rig_dir)
    rep_wal = run_rig_doctor(rig_wal.rig_dir)
    prev_wal = build_doctor_autofix_preview(rig_wal.rig_dir, rep_wal)
    assert prev_wal["ok"] is True
    assert prev_wal["planned_actions"] == ["enable_wal", "init_solo_rig_json"]
    assert prev_wal["planned_count"] == 2
    assert _snapshot_tree(rig_wal.rig_dir) == snap_wal

    run_rig_doctor_fix(rig_traps.rig_dir)
    clean_prev = build_doctor_autofix_preview(rig_traps.rig_dir, run_rig_doctor(rig_traps.rig_dir))
    assert clean_prev["ok"] is True
    assert clean_prev["planned_actions"] == []
    assert clean_prev["planned_count"] == 0


@pytest.mark.parametrize("blocker", sorted(_DOCTOR_FIX_BLOCKERS))
def test_build_doctor_fix_preview_blocks_on_blocker_codes(
    tmp_path: Path,
    blocker: str,
) -> None:
    """build_doctor_fix_preview fails closed for every _DOCTOR_FIX_BLOCKERS code."""
    rig = _make_rig(tmp_path, f"blk_{blocker}", scaffold_icm=True)
    snap_before = _snapshot_tree(rig.rig_dir)
    report: dict[str, Any] = {
        "status": "critical",
        "state_and_audit": {"wal_mode": False, "issues": [{"level": "FAIL", "code": blocker}]},
        "policy_and_hygiene": {"issues": [{"level": "WARN", "code": "no_traps"}]},
        "queue_and_leases": {"issues": []},
    }
    preview = build_doctor_autofix_preview(rig.rig_dir, report)
    assert preview == {
        "ok": False,
        "exit_code": 2,
        "dry_run": True,
        "blocked_reason": blocker,
        "planned_actions": [],
        "planned_count": 0,
        "before_status": "critical",
    }
    assert _snapshot_tree(rig.rig_dir) == snap_before


def test_build_doctor_fix_preview_blocks_symlinked_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_doctor_fix_preview returns symlink_blocked when rig path or rig.json is linked."""
    rig = _make_rig(tmp_path, "sym_preview", scaffold_icm=True)
    report = run_rig_doctor(rig.rig_dir)
    snap_before = _snapshot_tree(rig.rig_dir)
    linked = rig.rig_dir / "rig.json"
    orig_check = db_helpers._is_reparse_link
    monkeypatch.setattr(
        db_helpers,
        "_is_reparse_link",
        lambda path: True if Path(path) == linked else orig_check(path),
    )
    preview = build_doctor_autofix_preview(rig.rig_dir, report)
    assert preview["ok"] is False
    assert preview["exit_code"] == 2
    assert preview["blocked_reason"] == "symlink_blocked"
    assert preview["planned_actions"] == []
    assert preview["planned_count"] == 0
    assert _snapshot_tree(rig.rig_dir) == snap_before


def test_build_doctor_payload_includes_fix_preview_and_preserves_fields(tmp_path: Path) -> None:
    """build_doctor_payload attaches fix_preview and keeps all core doctor fields intact."""
    rig = _make_rig(tmp_path, "payload_ok", scaffold_icm=True)
    snap_before = _snapshot_tree(rig.rig_dir)
    code, payload = ui_actions.build_doctor_payload(rig.rig_dir)
    assert code == 200
    for key in (
        "status",
        "schema_version",
        "state_and_audit",
        "policy_and_hygiene",
        "queue_and_leases",
        "verdict",
    ):
        assert key in payload
    assert payload["schema_version"] == ui_actions.SCHEMA_VERSION
    assert len([k for k, v in payload.items() if isinstance(v, dict)]) <= 4
    fp = payload["verdict"]["fix_preview"]
    assert fp["ok"] is True
    assert fp["exit_code"] == 0
    assert fp["dry_run"] is True
    assert fp["blocked_reason"] is None
    assert fp["planned_actions"] == ["seed_traps"]
    assert fp["planned_count"] == 1
    assert _snapshot_tree(rig.rig_dir) == snap_before


def test_build_doctor_payload_malformed_report_preview_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed doctor report falls back to preview_unavailable while returning HTTP 200."""
    rig = _make_rig(tmp_path, "payload_malformed", scaffold_icm=True)
    malformed = {
        "status": "warn",
        "state_and_audit": {"status": "WARN"},
        "policy_and_hygiene": {"status": "PASS"},
        "queue_and_leases": {"status": "PASS"},
        "verdict": {"status": "warn", "issue_count": 0},
    }
    monkeypatch.setattr(doctor, "run_rig_doctor", lambda _rig_dir: malformed)
    code, payload = ui_actions.build_doctor_payload(rig.rig_dir)
    assert code == 200
    assert payload["status"] == "warn"
    assert payload["schema_version"] == ui_actions.SCHEMA_VERSION
    assert payload["verdict"]["fix_preview"] == {
        "ok": False,
        "exit_code": 2,
        "dry_run": True,
        "blocked_reason": "preview_unavailable",
        "planned_actions": [],
        "planned_count": 0,
        "before_status": "warn",
    }


def test_compliance_js_safe_dom_and_fix_preview_contract() -> None:
    """compliance.js has zero innerHTML, keeps Cowan <= 4 cards, and defines appendFixPreviewRow."""
    raw = (UI_DIR / "compliance.js").read_text(encoding="utf-8")
    code = re.sub(r"//[^\n]*", "", re.sub(r"/\*[\s\S]*?\*/", "", raw))

    assert "innerHTML" not in code
    assert "outerHTML" not in code
    assert "document.write" not in code
    assert "cards.slice(0, 4)" in code
    assert "function appendFixPreviewRow(card, doc)" in code
    assert "appendFixPreviewRow(card, doc);" in code
    assert "makeBadge('BLOCKED', false)" in code
    assert "makeBadge(`${planned.length} PLANNED`, false)" in code
    assert "makeBadge('CLEAN', true)" in code
    assert "if (it.fix) card.appendChild(makeEl('p', 'triage-meta mono', `Fix: ${redactFixHint(it.fix)}`));" in code


def test_compliance_js_fix_preview_dom_rendering_node_vm() -> None:
    """Node VM verifies Auto-Fix badges (CLEAN, N PLANNED, BLOCKED) and XSS-safe it.fix rendering."""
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
  constructor(tag) { this.tagName = String(tag).toUpperCase(); this.className = ''; this._text = ''; this.children = []; }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
  set innerHTML(_) { throw new Error('innerHTML forbidden'); }
  set outerHTML(_) { throw new Error('outerHTML forbidden'); }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...nodes) { this.children = nodes; }
}
const texts = (n, out = []) => { if (n._text) out.push(n._text); (n.children || []).forEach(c => texts(c, out)); return out; };
let routes = {};
const sandbox = {
  document: { createElement: t => new StubNode(t) },
  window: { setInterval: () => 1, clearInterval: () => {} },
  fetch: async u => ({ ok: true, status: 200, json: async () => routes[u] }),
  console,
};
sandbox.window.document = sandbox.document;
vm.runInNewContext(code, sandbox);
const cases = [
  { fp: { planned_actions: ['seed_traps'], blocked_reason: null }, fix: '<img onerror=alert(1)>', expect: ['1 PLANNED', 'Run: stigmerig doctor --fix --dry-run (seed_traps)', 'Fix: <img onerror=alert(1)>'] },
  { fp: { planned_actions: [], blocked_reason: null }, fix: '', expect: ['CLEAN'] },
  { fp: { planned_actions: [], blocked_reason: 'audit_chain_broken' }, fix: '', expect: ['BLOCKED', 'Blocked: audit_chain_broken'] },
];
(async () => {
  for (const c of cases) {
    routes = {
      '/api/doctor': { status: c.fp.blocked_reason ? 'critical' : 'warn', verdict: { status: 'warn' }, state_and_audit: { status: 'PASS', issues: c.fix ? [{ level: 'WARN', code: 'no_traps', msg: 'm', fix: c.fix }] : [] }, policy_and_hygiene: { status: 'PASS', issues: [] }, queue_and_leases: { status: 'PASS', issues: [] }, fix_preview: c.fp },
      '/api/nist-report': { summary: { met: 1, partial: 0, unconfigured: 0 }, controls: [] },
      '/api/policy': { status: 'PASS', current_profile: 'solo', issues: [] },
      '/api/bundle': { ok: true, content_sha256: 'a'.repeat(64) },
    };
    const root = new StubNode('div');
    await sandbox.window.StigmeRigCompliance.fetchData(() => sandbox.window.StigmeRigCompliance.render(root));
    assert.ok(root.children[0].children.length <= 4);
    const out = texts(root);
    for (const s of c.expect) assert.ok(out.includes(s), `missing ${s} in ${JSON.stringify(out)}`);
  }
})().catch(e => { console.error(e); process.exit(1); });
"""
    proc = subprocess.run([node_bin, "-e", node_script, str(compliance_path)], capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0, f"stderr={proc.stderr}"


def test_guide_topics_and_docs_doclock_sync(tmp_path: Path) -> None:
    """GUIDE_TOPICS, SOLO_TO_ENTERPRISE.md, and README.md stay synced and L1 <= 250 tokens."""
    doc_topic = GUIDE_TOPICS["doctor"]
    assert "stigmerig doctor --fix --dry-run" in doc_topic["commands"]
    assert {"--fix", "--dry-run", "--fix-preview"}.issubset(doc_topic["flags"])

    pol_topic = GUIDE_TOPICS["policy"]
    assert "stigmerig policy simulate --role <r> --tool <t> --scope <s> --json" in pol_topic["commands"]
    assert {"--role", "--tool", "--scope", "--tags", "--fan-in"}.issubset(pol_topic["flags"])

    aud_topic = GUIDE_TOPICS["audit"]
    assert "stigmerig audit witness --sign --anchor-git-tag <tag>" in aud_topic["commands"]
    assert "stigmerig audit report --witness <path> --format json" in aud_topic["commands"]
    assert {"--sign", "--witness"}.issubset(aud_topic["flags"])

    solo_md = (REPO_ROOT / "docs" / "SOLO_TO_ENTERPRISE.md").read_text(encoding="utf-8")
    readme_md = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for snippet in ("--fix --dry-run", "policy simulate", "audit witness --sign", "--witness"):
        assert snippet in solo_md
    for snippet in ("`--fix`", "`--dry-run`", "`--sign`", "`--witness <path>`"):
        assert snippet in readme_md

    l1_text = render_guide(rig_dir=tmp_path / ".stigmerig", tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
