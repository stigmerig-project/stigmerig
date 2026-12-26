"""Read-only zero-drag NIST AI 600-1 / SP 800-218A / CAISI report and Merkle witness exporter."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.db_helpers import (
    GENESIS_HASH,
    SHA256_HEX_PATTERN,
    _GIT_ENV_STRIP,
    _MAX_RIG_JSON_BYTES,
    _build_audit_detailed_from_snapshot,
    _has_rig_reparse_link,
    _is_reparse_link,
    _read_regular_nonlink_text,
    is_audit_chain_monkeypatched,
    open_sqlite_readonly,
    verify_audit_prefix_readonly,
    verify_audit_snapshot_readonly,
)
from stigmerig.rules import SCHEMA_VERSION

_GIT_TAG_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_WITNESS_CACHE_TTL_S: float = 5.0
_WITNESS_CACHE_MAX_ENTRIES: int = 64
_WITNESS_CACHE_LOCK = threading.Lock()
_WITNESS_CACHE: Dict[Tuple[Any, ...], Tuple[float, Dict[str, Any], Dict[str, Any]]] = {}


def _stat_sig(path: Path) -> Tuple[int, int, int, int]:
    try:
        st = os.lstat(path)
        return (st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size)
    except OSError:
        return (0, 0, 0, 0)


def _discover_local_witness(rig_dir: Path) -> Tuple[Optional[Dict[str, Any]], str, Optional[str]]:
    """Fail-closed optional load of <rig_dir>/audit_witness.json without touching stigmerig.db."""
    wpath = rig_dir / "audit_witness.json"
    if _is_reparse_link(rig_dir) or _is_reparse_link(wpath):
        return None, "", "invalid"
    if not wpath.exists():
        return None, "", None
    try:
        raw_text = _read_regular_nonlink_text(wpath, rig_dir)
        if raw_text is None:
            return None, "", "invalid"
        parsed = json.loads(raw_text)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return None, "", "invalid"
    if not isinstance(parsed, dict):
        return None, "", "invalid"
    digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
    return parsed, digest, None


def _default_witness_posture(status: str = "unanchored_local") -> Dict[str, Any]:
    return {
        "status": status,
        "witness_verified": False,
        "anchor_signed": False,
        "prefix_only": False,
        "anchor": None,
    }


def _has_reparse_in_subpath(root: Path, rel_parts: Sequence[str]) -> bool:
    cur = root
    for part in rel_parts:
        cur = cur / part
        if _is_reparse_link(cur):
            return True
    return False


def _extract_witness_anchor_tag(eff_witness: Mapping[str, Any]) -> Optional[str]:
    anchor_val = eff_witness.get("anchor")
    if not isinstance(anchor_val, Mapping):
        return None
    raw_ref = anchor_val.get("ref")
    if not isinstance(raw_ref, str) or not raw_ref:
        return None
    try:
        return validate_witness_tag_name(raw_ref)
    except ValueError:
        return None


def _build_witness_cache_key(
    target: Path,
    audit: Mapping[str, Any],
    witness_sha: str,
    eff_witness: Mapping[str, Any],
) -> Optional[Tuple[Any, ...]]:
    git_entry = target.parent / ".git"
    if _is_reparse_link(git_entry) or git_entry.is_file() or (git_entry / "commondir").exists():
        return None
    if git_entry.exists() and not git_entry.is_dir():
        return None
    wal_path = target / "audit.db-wal"
    packed_refs = git_entry / "packed-refs"
    git_cfg = git_entry / "config"
    rig_cfg = target / "rig.json"
    policy_lock = target / "policy.lock.json"
    if any(_is_reparse_link(p) for p in (wal_path, packed_refs, git_cfg, rig_cfg, policy_lock)):
        return None
    loose_sig = (0, 0, 0, 0)
    valid_tag = _extract_witness_anchor_tag(eff_witness)
    if valid_tag is not None:
        rel_parts = ("refs", "tags", *valid_tag.split("/"))
        if _has_reparse_in_subpath(git_entry, rel_parts):
            return None
        loose_sig = _stat_sig(git_entry.joinpath(*rel_parts))
    return (
        os.path.normcase(str(target)),
        witness_sha,
        int(audit.get("entries", 0)),
        str(audit.get("merkle_root", "")),
        str(audit.get("head_hash", "")),
        _stat_sig(wal_path),
        _stat_sig(packed_refs),
        _stat_sig(git_cfg),
        _stat_sig(rig_cfg),
        _stat_sig(policy_lock),
        loose_sig,
    )


def _store_witness_cache(
    cache_key: Tuple[Any, ...],
    row: Dict[str, Any],
    posture: Dict[str, Any],
) -> None:
    now_m = time.monotonic()
    with _WITNESS_CACHE_LOCK:
        expired = [k for k, (ts, _, _) in _WITNESS_CACHE.items() if (now_m - ts) >= _WITNESS_CACHE_TTL_S]
        for k in expired:
            del _WITNESS_CACHE[k]
        while len(_WITNESS_CACHE) >= _WITNESS_CACHE_MAX_ENTRIES:
            oldest = min(_WITNESS_CACHE, key=lambda k: _WITNESS_CACHE[k][0])
            del _WITNESS_CACHE[oldest]
        _WITNESS_CACHE[cache_key] = (now_m, dict(row), dict(posture))


def _lookup_witness_cache(cache_key: Optional[Tuple[Any, ...]]) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    if cache_key is None:
        return None
    now_m = time.monotonic()
    with _WITNESS_CACHE_LOCK:
        cached = _WITNESS_CACHE.get(cache_key)
        if cached is not None and (now_m - cached[0]) < _WITNESS_CACHE_TTL_S:
            return dict(cached[1]), dict(cached[2])
    return None


def _build_witness_posture(ver: Mapping[str, Any]) -> Dict[str, Any]:
    ok_signed = bool(ver.get("ok") and not ver.get("prefix_only") and ver.get("anchor_signed"))
    return {
        "status": "signed_git_tag" if ok_signed else ("invalid" if not ver.get("ok") else "unanchored_local"),
        "witness_verified": bool(ver.get("ok") and not ver.get("prefix_only")),
        "anchor_signed": bool(ver.get("anchor_signed")),
        "prefix_only": bool(ver.get("prefix_only")),
        "anchor": ver.get("anchor") if ok_signed else None,
    }


def _evaluate_au10_cached(
    target: Path,
    audit: Mapping[str, Any],
    witness: Optional[Mapping[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Evaluate AU-10 row + witness_posture with short-TTL stat-and-digest caching."""
    if not bool(audit["ok"] and audit["entries"] > 0):
        return _eval_au10_row(target, audit, None), _default_witness_posture("unanchored_local")
    eff_witness: Optional[Mapping[str, Any]] = witness
    cache_key: Optional[Tuple[Any, ...]] = None
    if witness is None:
        eff_witness, w_sha, load_err = _discover_local_witness(target)
        if load_err == "invalid" or eff_witness is None:
            return _eval_au10_row(target, audit, None), _default_witness_posture(load_err or "unanchored_local")
        cache_key = _build_witness_cache_key(target, audit, w_sha, eff_witness)
    hit = _lookup_witness_cache(cache_key)
    if hit is not None:
        return hit
    try:
        ver = verify_audit_witness(target, eff_witness, require_signed=True)
    except (subprocess.TimeoutExpired, OSError):
        return _eval_au10_row(target, audit, None), _default_witness_posture("invalid")
    posture = _build_witness_posture(ver)
    row = _eval_au10_row_from_ver(audit, ver)
    if cache_key is not None:
        _store_witness_cache(cache_key, row, posture)
    return row, posture


def get_local_witness_posture(rig_dir: Path) -> Dict[str, Any]:
    """Return redacted cached witness_posture without altering 1-arg build_nist_compliance_report."""
    raw_rig = Path(rig_dir)
    abs_rig = Path(os.path.abspath(str(raw_rig)))
    if any(_is_reparse_link(p) for p in (raw_rig, *raw_rig.parents, abs_rig, *abs_rig.parents)):
        return _default_witness_posture("invalid")
    target = raw_rig.resolve()
    audit = _collect_audit_head(target)
    _, posture = _evaluate_au10_cached(target, audit, None)
    return posture


def _eval_au10_row_from_ver(audit: Mapping[str, Any], ver: Mapping[str, Any]) -> Dict[str, Any]:
    if ver.get("ok") and not ver.get("prefix_only") and ver.get("anchor_signed"):
        return _row(
            "CAISI Tenet 10 / SP 800-53 AU-10", "audit witness Merkle root",
            "met", f"anchor_status=signed_git_tag, anchor={ver.get('anchor')}, entries={audit['entries']}",
            "Rotate and archive signed witness tags externally",
        )
    return _row(
        "CAISI Tenet 10 / SP 800-53 AU-10", "audit witness Merkle root",
        "partial", f"anchor_status=unanchored_local, entries={audit['entries']}",
        "Anchor witness JSON externally via Sigstore, S3 Object Lock, or signed git tag",
    )


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_rig_json_safe(rig_dir: Path) -> Optional[Dict[str, Any]]:
    rig_path = Path(rig_dir)
    cfg_path = rig_path / "rig.json"
    if _is_reparse_link(rig_path) or _is_reparse_link(cfg_path):
        return None
    text = _read_regular_nonlink_text(cfg_path, rig_path)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _collect_queue_signals(rig_dir: Path) -> Dict[str, Any]:
    raw_rig = Path(rig_dir)
    qpath = raw_rig / "queue.db"
    if _is_reparse_link(raw_rig) or _is_reparse_link(qpath) or not qpath.is_file():
        return {"exists": False, "usage_records": 0, "done_tasks": 0}
    usage_records = 0
    done_tasks = 0
    try:
        conn = open_sqlite_readonly(qpath, raw_rig, timeout=2.0)
        try:
            done_tasks = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'done'").fetchone()[0])
            has_usage = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'").fetchone()
            if has_usage:
                usage_records = int(conn.execute("SELECT COUNT(*) FROM task_usage").fetchone()[0])
        finally:
            conn.close()
    except (sqlite3.DatabaseError, OSError, PermissionError):
        return {"exists": False, "usage_records": 0, "done_tasks": 0}
    return {"exists": True, "usage_records": usage_records, "done_tasks": done_tasks}


def _extract_head_from_snapshot(snap: Optional[Mapping[str, Any]]) -> tuple[int, str]:
    if snap is None or not snap["rows"]:
        return 0, GENESIS_HASH
    last = snap["rows"][-1]
    raw_id = last.get("id")
    if isinstance(raw_id, int) and not isinstance(raw_id, bool):
        return raw_id, str(last.get(snap["hash_col"]) or GENESIS_HASH)
    return 0, GENESIS_HASH


def _collect_audit_head_patched(raw_rig: Path, empty: Dict[str, Any]) -> Dict[str, Any]:
    from stigmerig.db import StigmeRigDB

    db_obj = StigmeRigDB(rig_dir=raw_rig)
    try:
        detail = db_obj.verify_audit_chain_detailed()
    except (PermissionError, FileNotFoundError):
        return empty
    except (sqlite3.DatabaseError, OSError):
        return {**empty, "exists": True}
    head_id, head_hash = 0, GENESIS_HASH
    if detail["ok"] and int(detail["entries"]) > 0:
        try:
            err, p_snap = db_obj._read_audit_snapshot()
            if err is None:
                head_id, head_hash = _extract_head_from_snapshot(p_snap)
        except (PermissionError, sqlite3.DatabaseError, OSError):
            head_id, head_hash = 0, GENESIS_HASH
    return {
        "exists": True, "ok": bool(detail["ok"]), "entries": int(detail["entries"]),
        "head_id": head_id, "head_hash": head_hash, "merkle_root": str(detail["merkle_root"]),
    }


def _collect_audit_head(rig_dir: Path) -> Dict[str, Any]:
    empty = {"exists": False, "ok": False, "entries": 0, "head_id": 0, "head_hash": GENESIS_HASH, "merkle_root": GENESIS_HASH}
    raw_rig = Path(rig_dir)
    apath = raw_rig / "audit.db"
    if _is_reparse_link(raw_rig) or _is_reparse_link(apath) or not apath.is_file():
        return empty
    if is_audit_chain_monkeypatched():
        return _collect_audit_head_patched(raw_rig, empty)
    snap, chain_ok, msg = verify_audit_snapshot_readonly(raw_rig)
    if msg in ("audit.db or rig dir is a symlink/junction", "audit.db does not exist"):
        return empty
    detail = _build_audit_detailed_from_snapshot(snap, None, chain_ok, msg)
    head_id, head_hash = _extract_head_from_snapshot(snap) if chain_ok else (0, GENESIS_HASH)
    return {
        "exists": True, "ok": bool(detail["ok"]), "entries": int(detail["entries"]),
        "head_id": head_id, "head_hash": head_hash, "merkle_root": str(detail["merkle_root"]),
    }


def _tri(met_cond: bool, partial_cond: bool) -> str:
    return "met" if met_cond else ("partial" if partial_cond else "unconfigured")


def _row(cid: str, artifact: str, status: str, evidence: str, fix: str) -> Dict[str, Any]:
    return {"control_id": cid, "artifact": artifact, "status": status, "evidence": evidence, "remediation": fix}


_GIT_SIG_BLOCK_RE: re.Pattern[str] = re.compile(
    r"\n-----BEGIN (?:PGP|SSH|SIGNED) SIGNATURE-----.*", re.DOTALL
)
_GIT_OID_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


def _has_any_reparse_link(path: Path) -> bool:
    return _is_reparse_link(path) or any(_is_reparse_link(p) for p in path.parents if p.exists())


def _strip_git_signature_block(body: str) -> str:
    return _GIT_SIG_BLOCK_RE.sub("", body).strip()


def _verify_git_tag_signature(repo_root: Path, clean_tag: str) -> tuple[bool, str]:
    proc = _run_witness_git(repo_root, "verify-tag", clean_tag)
    if proc.returncode != 0:
        return False, f"Git tag '{clean_tag}' signature verification failed"
    return True, "verified_signature"


def _eval_au10_row(
    target: Path,
    audit: Mapping[str, Any],
    witness: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    audit_populated = bool(audit["ok"] and audit["entries"] > 0)
    if not audit_populated:
        return _row(
            "CAISI Tenet 10 / SP 800-53 AU-10", "audit witness Merkle root",
            "unconfigured", f"anchor_status=unanchored_local, entries={audit['entries']}",
            "Anchor witness JSON externally via Sigstore, S3 Object Lock, or signed git tag",
        )
    if witness is not None:
        ver = verify_audit_witness(target, witness, require_signed=True)
        if ver.get("ok") and not ver.get("prefix_only") and ver.get("anchor_signed"):
            return _row(
                "CAISI Tenet 10 / SP 800-53 AU-10", "audit witness Merkle root",
                "met", f"anchor_status=signed_git_tag, anchor={ver.get('anchor')}, entries={audit['entries']}",
                "Rotate and archive signed witness tags externally",
            )
    return _row(
        "CAISI Tenet 10 / SP 800-53 AU-10", "audit witness Merkle root",
        "partial", f"anchor_status=unanchored_local, entries={audit['entries']}",
        "Anchor witness JSON externally via Sigstore, S3 Object Lock, or signed git tag",
    )


def _build_control_rows(
    cfg: Optional[Dict[str, Any]],
    qsig: Dict[str, Any],
    audit: Dict[str, Any],
    *,
    au10_row: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    has_cfg = cfg is not None
    mcp_cfg = (cfg or {}).get("mcp") if isinstance((cfg or {}).get("mcp"), dict) else {}
    rbac_active = any(mcp_cfg.get(k) for k in ("allowed_tools", "denied_tools", "roles"))
    traps_cfg = (cfg or {}).get("traps") if isinstance((cfg or {}).get("traps"), dict) else {}
    traps_active = bool(traps_cfg.get("registry_path"))
    hf_tags = bool((cfg or {}).get("high_friction_tags"))
    budgets_active = isinstance((cfg or {}).get("budgets"), dict)
    distinct_fam = bool((cfg or {}).get("require_distinct_model_family", False))
    usage_n = int(qsig["usage_records"])
    audit_populated = bool(audit["ok"] and audit["entries"] > 0)
    au10 = au10_row or _eval_au10_row(Path("."), audit, None)
    return [
        _row("SP 800-218A PS.3.2 / AI 600-1 MAP-2.2", "queue.db task_usage & telemetry otel", _tri(usage_n > 0, qsig["exists"]), f"usage_records={usage_n}", "Pass --tokens-in/--tokens-out/--model on review/approve"),
        _row("SP 800-218A PW.4 / AI 600-1 MEASURE-2.7", "rig.json traps registry", _tri(traps_active, has_cfg), f"traps_configured={traps_active}", "Run stigmerig traps seed --pack python"),
        _row("CAISI Tenets 1, 2, 7, 8", "mcp_guard RBAC policy", _tri(rbac_active, has_cfg), f"mcp_rbac={rbac_active}", "Set mcp.roles or mcp.allowed_tools in rig.json"),
        _row("CAISI Tenets 5, 6", "high_friction_tags & anti-self-approval", _tri(hf_tags and qsig["done_tasks"] > 0, qsig["exists"]), f"done_tasks={qsig['done_tasks']}, distinct_family={distinct_fam}", "Set require_distinct_model_family: true in rig.json"),
        _row("CAISI Tenet 9 / AI 600-1 MANAGE-2.4", "rig.json budgets & task_usage", _tri(budgets_active and usage_n > 0, budgets_active or usage_n > 0), f"budgets={budgets_active}, usage_records={usage_n}", "Run stigmerig init --profile enterprise"),
        _row("CAISI Tenet 10 / SP 800-53 AU-9", "audit.db SHA-256 hash chain", _tri(audit_populated, audit["ok"]), f"chain_ok={audit['ok']}, entries={audit['entries']}", "Run stigmerig audit verify --json"),
        au10,
    ]


def _has_any_rig_link(raw_rig: Path) -> bool:
    return _is_reparse_link(raw_rig) or _has_rig_reparse_link(raw_rig)


def build_nist_compliance_report(
    rig_dir: Path,
    *,
    witness: Optional[Mapping[str, Any]] = None,
    include_witness_posture: bool = False,
) -> Dict[str, Any]:
    """Build strictly read-only zero-drag NIST AI / SP 800-218A / CAISI compliance report."""
    raw_rig = Path(rig_dir)
    is_link = _has_any_rig_link(raw_rig)
    target = raw_rig if is_link else raw_rig.resolve()
    cfg = None if is_link else _read_rig_json_safe(target)
    qsig = {"exists": False, "usage_records": 0, "done_tasks": 0} if is_link else _collect_queue_signals(target)
    audit = (
        {"exists": False, "ok": False, "entries": 0, "head_id": 0, "head_hash": GENESIS_HASH, "merkle_root": GENESIS_HASH}
        if is_link
        else _collect_audit_head(target)
    )
    if is_link:
        au10 = None
        witness_posture = _default_witness_posture("invalid")
    else:
        au10, witness_posture = _evaluate_au10_cached(target, audit, witness)
    controls = _build_control_rows(cfg, qsig, audit, au10_row=au10)
    summary = {
        "met": sum(1 for c in controls if c["status"] == "met"),
        "partial": sum(1 for c in controls if c["status"] == "partial"),
        "unconfigured": sum(1 for c in controls if c["status"] == "unconfigured"),
        "total": len(controls),
    }
    report: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "report_type": "stigmerig.nist.compliance.v1",
        "generated_at": _utc_now_iso(),
        "rig_id": target.parent.name,
        "summary": summary,
        "scope_note": "Automated local-artifact subset only; not full regulatory certification.",
        "audit_merkle_root": audit["merkle_root"],
        "controls": controls,
    }
    if include_witness_posture:
        report["witness_posture"] = witness_posture
    return report


def _extract_audit_floor_signals(controls: Sequence[Mapping[str, Any]]) -> tuple[bool, int]:
    """Extract (chain_ok, entries) from the AU-9 control row; fail closed if missing."""
    for row in controls:
        if str(row.get("control_id") or "") == "CAISI Tenet 10 / SP 800-53 AU-9":
            match = re.search(r"chain_ok=(True|False),\s*entries=(\d+)", str(row.get("evidence") or ""))
            if match:
                return (match.group(1) == "True"), int(match.group(2))
            return False, 0
    return False, 0


def _validate_report_min_entries(min_entries: Optional[int]) -> Optional[int]:
    """Validate optional non-negative integer min_entries (rejecting bool)."""
    if min_entries is None:
        return None
    if isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0:
        raise ValueError("--min-entries must be a non-negative integer (>= 0)")
    return min_entries


def _apply_report_audit_floor(
    out: Dict[str, Any],
    controls: Sequence[Mapping[str, Any]],
    min_entries: Optional[int],
) -> bool:
    """Attach anti-truncation floor fields when min_entries is set and return pass status."""
    if min_entries is None:
        return True
    chain_ok, audit_entries = _extract_audit_floor_signals(controls)
    floor_ok = chain_ok and (audit_entries >= min_entries)
    out["min_entries"] = min_entries
    out["min_entries_ok"] = floor_ok
    out["audit_entries"] = audit_entries
    out["chain_ok"] = chain_ok
    return floor_ok


def evaluate_nist_report_assertions(
    report: Mapping[str, Any],
    required_controls: Optional[Sequence[str]] = None,
    *,
    strict: bool = False,
    min_entries: Optional[int] = None,
) -> tuple[Dict[str, Any], int]:
    """Evaluate --require-control, --strict, and --min-entries without mutating default schema."""
    floor = _validate_report_min_entries(min_entries)
    out = dict(report)
    req = list(dict.fromkeys(str(cid).strip() for cid in (required_controls or ())))
    if not req and not strict and floor is None:
        return out, 0
    controls = out.get("controls") or ()
    by_id = {str(c["control_id"]): str(c["status"]) for c in controls}
    req_ok = True
    if req:
        missing = [cid for cid in req if cid not in by_id]
        unmet = [cid for cid in req if cid in by_id and by_id[cid] != "met"]
        req_ok = (not missing) and (not unmet)
        out["assertions"] = {"required": req, "missing": missing, "unmet": unmet, "ok": req_ok}
    floor_ok = _apply_report_audit_floor(out, controls, floor)
    all_met = all(c.get("status") == "met" for c in controls)
    passed = req_ok and (not strict or all_met) and floor_ok
    return out, (0 if passed else 1)


def _format_assertions_markdown(assertions: Mapping[str, Any]) -> str:
    base = (
        f"- **Assertions:** ok={assertions['ok']} | required={len(assertions['required'])} "
        f"| missing={len(assertions['missing'])} | unmet={len(assertions['unmet'])}"
    )
    extras = []
    if assertions.get("missing"):
        extras.append("missing=" + ", ".join(str(x).replace("|", "/") for x in assertions["missing"]))
    if assertions.get("unmet"):
        extras.append("unmet=" + ", ".join(str(x).replace("|", "/") for x in assertions["unmet"]))
    return f"{base} ({'; '.join(extras)})" if extras else base


def render_nist_report_markdown(report: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded NIST compliance markdown report."""
    s = report["summary"]
    lines = [
        f"# NIST AI & CAISI Compliance Report ({report['rig_id']})",
        "",
        f"- **Generated:** `{report['generated_at']}` | **Merkle Root:** `{str(report['audit_merkle_root'])[:16]}`",
        f"- **Summary:** {s['met']} met | {s['partial']} partial | {s['unconfigured']} unconfigured (total={s['total']})",
        f"- **Scope:** {report.get('scope_note', 'Automated local-artifact subset only.')}",
    ]
    if isinstance(a := report.get("assertions"), Mapping):
        lines.append(_format_assertions_markdown(a))
    if isinstance(report.get("min_entries"), int) and not isinstance(report.get("min_entries"), bool):
        lines.append(
            f"- **Audit Floor:** ok={report.get('min_entries_ok')} | entries={report.get('audit_entries')} "
            f"| min_entries={report['min_entries']} | chain_ok={report.get('chain_ok')}"
        )
    lines.extend([
        "",
        "| Control ID | Artifact | Status | Evidence | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for c in report["controls"]:
        lines.append(f"| `{c['control_id']}` | {c['artifact']} | `{c['status']}` | {c['evidence']} | {c['remediation']} |")
    return "\n".join(lines) + "\n"


def _read_policy_file_checked(path: Path, rig_path: Path) -> tuple[Optional[str], Optional[str]]:
    if _is_reparse_link(path):
        return None, f"Refusing symlink/reparse policy file: {path.name}"
    if not os.path.lexists(path):
        return None, None
    text = _read_regular_nonlink_text(path, rig_path, max_bytes=_MAX_RIG_JSON_BYTES)
    if text is None:
        return None, f"Unreadable, non-regular, or oversized policy file: {path.name}"
    return text, None


def _collect_policy_digest(rig_dir: Path) -> Dict[str, Optional[str]]:
    """Collect redacted SHA-256 digests of rig.json and policy.lock.json floor (fail-closed)."""
    rig_path = Path(rig_dir)
    if _is_reparse_link(rig_path):
        return {"rig_json_sha256": None, "policy_lock_floor_sha256": None, "_error": "Refusing symlinked rig_dir"}
    rig_text, rig_err = _read_policy_file_checked(rig_path / "rig.json", rig_path)
    if rig_err:
        return {"rig_json_sha256": None, "policy_lock_floor_sha256": None, "_error": rig_err}
    rig_sha = hashlib.sha256(rig_text.encode("utf-8")).hexdigest() if rig_text is not None else None
    lock_text, lock_err = _read_policy_file_checked(rig_path / "policy.lock.json", rig_path)
    if lock_err:
        return {"rig_json_sha256": rig_sha, "policy_lock_floor_sha256": None, "_error": lock_err}
    floor_sha: Optional[str] = None
    if lock_text is not None:
        try:
            lock_obj = json.loads(lock_text)
        except (ValueError, RecursionError):
            return {"rig_json_sha256": rig_sha, "policy_lock_floor_sha256": None, "_error": "Corrupt policy.lock.json"}
        raw_floor = lock_obj.get("floor_sha256") if isinstance(lock_obj, dict) else None
        if not isinstance(raw_floor, str) or not SHA256_HEX_PATTERN.fullmatch(raw_floor):
            return {"rig_json_sha256": rig_sha, "policy_lock_floor_sha256": None, "_error": "Invalid policy.lock.json floor_sha256"}
        floor_sha = raw_floor.lower()
    return {"rig_json_sha256": rig_sha, "policy_lock_floor_sha256": floor_sha}


def _verify_witness_policy_digest(rig_dir: Path, witness: Mapping[str, Any]) -> tuple[bool, str]:
    """Verify optional policy_digest block; absent/None stays valid for v1 backward compatibility."""
    if "policy_digest" not in witness or witness.get("policy_digest") is None:
        return True, ""
    expected = witness.get("policy_digest")
    if not isinstance(expected, Mapping):
        return False, "Invalid policy_digest object in witness"
    live = _collect_policy_digest(rig_dir)
    if live.get("_error"):
        return False, f"Witness policy_digest check failed: {live['_error']}"
    for key in ("rig_json_sha256", "policy_lock_floor_sha256"):
        exp_val = expected.get(key)
        if exp_val is None:
            if live[key] is not None:
                return False, f"Witness policy_digest.{key} missing for active policy file"
            continue
        if not isinstance(exp_val, str) or not SHA256_HEX_PATTERN.fullmatch(exp_val):
            return False, f"Invalid witness policy_digest.{key} SHA-256 hex digest"
        if live[key] is None or live[key].lower() != exp_val.lower():
            return False, f"Witness policy_digest.{key} mismatch"
    return True, ""


def _verify_live_against_witness(resolved: Path, live: Mapping[str, Any], chain: Mapping[str, Any]) -> tuple[bool, bool, str]:
    """Verify live audit.db matches witness chain digest at full length or historical prefix."""
    w_entries, l_entries = int(chain["entries"]), int(live["entries"])
    if l_entries < w_entries:
        return False, False, f"Live audit.db shrank ({l_entries} < {w_entries})"
    exp_merkle, exp_head = chain["merkle_root"].lower(), chain["head_hash"].lower()
    if l_entries == w_entries:
        if live["merkle_root"].lower() != exp_merkle or live["head_hash"].lower() != exp_head:
            return False, False, "Live audit.db merkle_root or head_hash mismatch"
        return True, False, ""
    pfx = verify_audit_prefix_readonly(resolved, w_entries)
    if not pfx["ok"]:
        return False, True, f"Prefix verification failed: {pfx['message']}"
    if pfx["merkle_root"].lower() != exp_merkle or pfx["head_hash"].lower() != exp_head:
        return False, True, "Live audit.db historical prefix merkle_root or head_hash mismatch"
    return True, True, ""


def build_audit_witness(rig_dir: Path) -> Dict[str, Any]:
    """Emit externally anchorable Merkle witness JSON without raw payloads or local HMAC keys."""
    raw_rig = Path(rig_dir)
    target = raw_rig if _is_reparse_link(raw_rig) else raw_rig.resolve()
    audit = _collect_audit_head(target)
    witness: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "receipt_type": "stigmerig.audit.witness.v1",
        "generated_at": _utc_now_iso(),
        "rig_id": target.parent.name,
        "anchor_status": "unanchored_local",
        "audit_chain": {
            "ok": audit["ok"],
            "entries": audit["entries"],
            "head_id": audit["head_id"],
            "genesis_hash": GENESIS_HASH,
            "head_hash": audit["head_hash"],
            "merkle_root": audit["merkle_root"],
        },
        "anchor": None,
    }
    policy_digest = _collect_policy_digest(target)
    if policy_digest.get("_error"):
        witness["policy_digest"] = {"error": policy_digest["_error"]}
    elif any(v is not None for v in policy_digest.values()):
        witness["policy_digest"] = {
            "rig_json_sha256": policy_digest["rig_json_sha256"],
            "policy_lock_floor_sha256": policy_digest["policy_lock_floor_sha256"],
        }
    return witness


def validate_witness_tag_name(tag_name: str) -> str:
    """Validate git tag name strictly to prevent ref injection and traversal."""
    if not isinstance(tag_name, str) or not _GIT_TAG_NAME_RE.fullmatch(tag_name):
        raise ValueError(f"Invalid git tag name {tag_name!r}")
    if ".." in tag_name or "//" in tag_name or "/." in tag_name or tag_name.endswith(("/", ".")):
        raise ValueError(f"Unsafe git tag name sequence in {tag_name!r}")
    if any(seg.endswith(".lock") for seg in tag_name.split("/")):
        raise ValueError(f"Git tag name must not contain .lock segment: {tag_name!r}")
    return tag_name


def _run_witness_git(repo_root: Path, *git_args: str) -> subprocess.CompletedProcess[str]:
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    return subprocess.run(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *git_args],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


def _validate_witness_structure(witness: Mapping[str, Any]) -> tuple[bool, str, Dict[str, Any]]:
    if not isinstance(witness, Mapping) or witness.get("receipt_type") != "stigmerig.audit.witness.v1":
        return False, "Invalid receipt_type (expected stigmerig.audit.witness.v1)", {}
    chain = witness.get("audit_chain")
    if not isinstance(chain, Mapping):
        return False, "Missing audit_chain object in witness", {}
    entries = chain.get("entries")
    if isinstance(entries, bool) or not isinstance(entries, int) or entries < 0:
        return False, "Invalid audit_chain.entries integer", {}
    for key in ("head_hash", "merkle_root"):
        val = chain.get(key)
        if not isinstance(val, str) or not SHA256_HEX_PATTERN.fullmatch(val):
            return False, f"Invalid audit_chain.{key} SHA-256 hex digest", {}
    return True, "", dict(chain)


def anchor_witness_to_git_tag(
    rig_dir: Path,
    witness: Mapping[str, Any],
    tag_name: str,
    *,
    sign: bool = False,
) -> Dict[str, Any]:
    """Bind a valid audit witness Merkle root into an annotated or signed git tag (no local HMAC keys)."""
    clean_tag = validate_witness_tag_name(tag_name)
    ok_struct, err_struct, chain = _validate_witness_structure(witness)
    if not ok_struct:
        raise ValueError(err_struct)
    if chain.get("ok") is not True:
        raise ValueError("Cannot anchor a witness whose audit_chain.ok is not True")
    raw_rig = Path(rig_dir)
    if _has_any_reparse_link(raw_rig):
        raise PermissionError("Refusing symlink or junction rig directory")
    repo_root = raw_rig.resolve().parent
    if _has_unsafe_witness_git_dir(repo_root):
        raise PermissionError("Refusing symlink, junction, or gitfile .git entry")
    if not (repo_root / ".git").exists():
        raise FileNotFoundError(f"Not a git repository: {repo_root}")
    note_obj: Dict[str, Any] = {
        "receipt_type": "stigmerig.audit.witness.v1",
        "rig_id": str(witness.get("rig_id") or repo_root.name),
        "entries": chain["entries"],
        "head_hash": chain["head_hash"],
        "merkle_root": chain["merkle_root"],
    }
    if isinstance(witness.get("policy_digest"), Mapping):
        note_obj["policy_digest"] = dict(witness["policy_digest"])
    note = json.dumps(note_obj, separators=(",", ":"))
    tag_flag = "-s" if sign else "-a"
    proc = _run_witness_git(repo_root, "tag", tag_flag, clean_tag, "-m", note)
    if proc.returncode != 0:
        raise RuntimeError(f"git tag failed: {(proc.stderr or proc.stdout).strip()}")
    oid_proc = _run_witness_git(repo_root, "rev-parse", "--verify", f"refs/tags/{clean_tag}")
    tag_oid = oid_proc.stdout.strip() if oid_proc.returncode == 0 else ""
    if not _GIT_OID_RE.fullmatch(tag_oid):
        raise RuntimeError(f"Failed to resolve created git tag OID for '{clean_tag}'")
    scope_note = (
        "Cryptographically signed git tag; verify external push for non-repudiation."
        if sign
        else "Local tamper-evidence only; sign tags or use Sigstore/Object Lock for non-repudiation."
    )
    return {
        **dict(witness),
        "anchor_status": "anchored_signed_git_tag" if sign else "anchored_git_tag",
        "anchor": {
            "kind": "git_tag",
            "ref": clean_tag,
            "tag_oid": tag_oid,
            "signed": bool(sign),
            "scope_note": scope_note,
        },
    }


def _parse_tag_anchor_body(
    raw_stdout: str,
    clean_tag: str,
    expected_merkle: str,
    *,
    expected_policy_digest: Optional[Mapping[str, Any]] = None,
) -> tuple[bool, str]:
    raw_body = raw_stdout.split("\n\n", 1)[1] if "\n\n" in raw_stdout else ""
    try:
        parsed = json.loads(_strip_git_signature_block(raw_body))
    except (json.JSONDecodeError, RecursionError):
        return False, f"Git tag '{clean_tag}' annotation is not valid JSON"
    if not isinstance(parsed, dict):
        return False, f"Git tag '{clean_tag}' annotation must be a JSON object"
    if parsed.get("receipt_type") not in (None, "stigmerig.audit.witness.v1"):
        return False, f"Git tag '{clean_tag}' receipt_type mismatch"
    if str(parsed.get("merkle_root") or "").lower() != expected_merkle.lower():
        return False, f"Git tag '{clean_tag}' merkle_root mismatch"
    tag_pd = parsed.get("policy_digest")
    if tag_pd is not None:
        if not isinstance(tag_pd, Mapping) or expected_policy_digest is None or dict(tag_pd) != dict(expected_policy_digest):
            return False, f"Git tag '{clean_tag}' policy_digest mismatch"
    return True, ""


def _resolve_pinned_tag_ref(repo_root: Path, clean_tag: str, anchor: Mapping[str, Any]) -> tuple[bool, str]:
    oid_proc = _run_witness_git(repo_root, "rev-parse", "--verify", f"refs/tags/{clean_tag}")
    live_oid = oid_proc.stdout.strip() if oid_proc.returncode == 0 else ""
    pinned_oid = str(anchor.get("tag_oid") or "").strip().lower()
    if pinned_oid and (not live_oid or live_oid.lower() != pinned_oid):
        return False, f"Git tag '{clean_tag}' OID mismatch"
    return True, (live_oid if _GIT_OID_RE.fullmatch(live_oid) else clean_tag)


def _verify_git_tag_anchor(
    repo_root: Path,
    anchor: Mapping[str, Any],
    expected_merkle: str,
    *,
    require_signed: bool = False,
    expected_policy_digest: Optional[Mapping[str, Any]] = None,
) -> tuple[bool, bool, str]:
    try:
        clean_tag = validate_witness_tag_name(str(anchor.get("ref") or ""))
    except ValueError as exc:
        return False, False, str(exc)
    ok_oid, target_ref = _resolve_pinned_tag_ref(repo_root, clean_tag, anchor)
    if not ok_oid:
        return False, False, target_ref
    proc = _run_witness_git(repo_root, "cat-file", "tag", target_ref)
    if proc.returncode != 0:
        return False, False, f"Git tag anchor not found or not annotated: {clean_tag}"
    ok_body, body_err = _parse_tag_anchor_body(
        proc.stdout, clean_tag, expected_merkle, expected_policy_digest=expected_policy_digest,
    )
    if not ok_body:
        return False, False, body_err
    if anchor.get("signed") is True or require_signed:
        sig_ok, sig_msg = _verify_git_tag_signature(repo_root, target_ref)
        return (sig_ok, sig_ok, f"git_tag:{clean_tag}" if sig_ok else sig_msg)
    return True, False, f"git_tag:{clean_tag}"


def _validate_anchor_receipt_path(repo_root: Path, raw_rel: str) -> tuple[Optional[Path], Optional[str]]:
    """Validate repo-relative non-reparse non-sentinel anchor receipt path."""
    from stigmerig.safe_io import has_ancestor_reparse_link, has_sentinel_ancestor, is_reparse_or_junction

    norm = raw_rel.strip().replace("\\", "/")
    parts = norm.split("/")
    if not norm or norm.startswith("/") or ".." in parts:
        return None, "Invalid or unsafe receipt_path in anchor"
    if any(seg.lower() in ("restricted", "personal", "do_not_read_unless_requested.md") for seg in parts):
        return None, "Anchor receipt_path redacted: [REDACTED_SENTINEL_PATH]"
    rcpt_path = repo_root / norm
    if is_reparse_or_junction(rcpt_path) or has_ancestor_reparse_link(rcpt_path, stop_root=repo_root):
        return None, "Refusing symlink or reparse receipt_path"
    if has_sentinel_ancestor(rcpt_path, stop_root=repo_root):
        return None, "Anchor receipt_path guarded by sentinel: [REDACTED_SENTINEL_PATH]"
    return rcpt_path, None


def _verify_ed25519_receipt_anchor(
    repo_root: Path,
    anchor: Mapping[str, Any],
    expected_merkle: str,
    *,
    rig_dir: Optional[Path] = None,
) -> tuple[bool, bool, bool, str]:
    """Verify an ed25519_receipt witness anchor via db_audit.verify_signed_receipt."""
    from stigmerig.db_audit import verify_signed_receipt

    rcpt_path, err = _validate_anchor_receipt_path(repo_root, str(anchor.get("receipt_path") or ""))
    if err is not None or rcpt_path is None:
        return False, False, False, err or "Invalid receipt_path"
    res = verify_signed_receipt(rcpt_path, rig_dir=rig_dir or (repo_root / ".stigmerig"))
    if not res.get("ok"):
        return False, False, False, f"Receipt verify failed: {res.get('code')} ({res.get('message')})"
    if anchor.get("key_id") and str(anchor["key_id"]) != str(res.get("key_id")):
        return False, False, False, "Anchor key_id mismatch"
    if anchor.get("entry_hash") and str(anchor["entry_hash"]) != str(res.get("entry_hash")):
        return False, False, False, "Anchor entry_hash mismatch"
    if str(res.get("merkle_root") or "") != expected_merkle:
        return False, False, False, "Receipt merkle_root mismatch"
    return True, True, True, f"ed25519_receipt:{res.get('key_id')}"


def _verify_witness_anchor_block(
    repo_root: Path,
    anchor: Any,
    expected_merkle: str,
    *,
    require_signed: bool = False,
    expected_policy_digest: Optional[Mapping[str, Any]] = None,
    rig_dir: Optional[Path] = None,
) -> tuple[bool, bool, bool, str]:
    if anchor is None:
        if require_signed:
            return False, False, False, "Signed git tag anchor required"
        return True, False, False, "unanchored_local"
    if not isinstance(anchor, Mapping):
        return False, False, False, f"Unsupported anchor kind: {anchor!r}"
    anchor_kind = anchor.get("kind") or anchor.get("type")
    if anchor_kind == "ed25519_receipt":
        return _verify_ed25519_receipt_anchor(repo_root, anchor, expected_merkle, rig_dir=rig_dir)
    if anchor_kind != "git_tag":
        return False, False, False, f"Unsupported anchor kind: {anchor!r}"
    ok, signed_ok, msg = _verify_git_tag_anchor(
        repo_root, anchor, expected_merkle,
        require_signed=require_signed, expected_policy_digest=expected_policy_digest,
    )
    return ok, ok, signed_ok, msg


def _has_unsafe_witness_git_dir(repo_root: Path, witness: Optional[Mapping[str, Any]] = None) -> bool:
    git_entry = repo_root / ".git"
    if _is_reparse_link(git_entry) or git_entry.is_file() or (git_entry / "commondir").exists():
        return True
    if git_entry.exists() and not git_entry.is_dir():
        return True
    if _is_reparse_link(git_entry / "packed-refs") or _is_reparse_link(git_entry / "config"):
        return True
    if witness is not None:
        valid_tag = _extract_witness_anchor_tag(witness)
        if valid_tag is not None and _has_reparse_in_subpath(git_entry, ("refs", "tags", *valid_tag.split("/"))):
            return True
    return False


def verify_audit_witness(
    rig_dir: Path,
    witness: Mapping[str, Any],
    *,
    require_signed: bool = False,
) -> Dict[str, Any]:
    """Fail-closed verification of a witness receipt against live audit.db and optional git-tag anchor."""
    ok_struct, err_struct, chain = _validate_witness_structure(witness)
    if not ok_struct:
        return {"ok": False, "prefix_only": False, "anchor_verified": False, "anchor_signed": False, "message": err_struct}
    if chain.get("ok") is not True:
        return {"ok": False, "prefix_only": False, "anchor_verified": False, "anchor_signed": False, "message": "Witness audit_chain.ok is not True"}
    raw_rig = Path(rig_dir)
    if _has_any_rig_link(raw_rig):
        return {"ok": False, "prefix_only": False, "anchor_verified": False, "anchor_signed": False, "message": "Refusing symlink or junction rig directory"}
    resolved = raw_rig.resolve()
    if _has_unsafe_witness_git_dir(resolved.parent, witness):
        return {"ok": False, "prefix_only": False, "anchor_verified": False, "anchor_signed": False, "message": "Refusing symlink, junction, or gitfile .git entry"}
    live = _collect_audit_head(resolved)
    if not live["exists"] or not live["ok"]:
        return {"ok": False, "prefix_only": False, "anchor_verified": False, "anchor_signed": False, "message": "Live audit.db missing or hash chain broken"}
    w_entries, l_entries = int(chain["entries"]), int(live["entries"])
    ok_live, prefix_only, live_err = _verify_live_against_witness(resolved, live, chain)
    if not ok_live:
        return {"ok": False, "prefix_only": prefix_only, "anchor_verified": False, "anchor_signed": False, "message": live_err}
    ok_pol, pol_err = _verify_witness_policy_digest(resolved, witness)
    if not ok_pol:
        return {"ok": False, "prefix_only": prefix_only, "anchor_verified": False, "anchor_signed": False, "message": pol_err}
    raw_pd = witness.get("policy_digest")
    exp_pd = raw_pd if isinstance(raw_pd, Mapping) else None
    ok_anc, anchor_ok, anchor_signed, anchor_msg = _verify_witness_anchor_block(
        resolved.parent, witness.get("anchor"), chain["merkle_root"],
        require_signed=require_signed, expected_policy_digest=exp_pd, rig_dir=resolved,
    )
    if not ok_anc:
        return {"ok": False, "prefix_only": prefix_only, "anchor_verified": False, "anchor_signed": False, "message": anchor_msg}
    msg = f"Witness verified ({anchor_msg}; prefix_only={prefix_only})"
    return {
        "ok": True, "prefix_only": prefix_only, "anchor_verified": anchor_ok,
        "anchor_signed": anchor_signed, "anchor": anchor_msg,
        "entries": w_entries, "live_entries": l_entries, "message": msg,
    }
