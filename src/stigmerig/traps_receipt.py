"""Hunter-Verifier AppSec receipt schema verifier for StigmeRig."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from stigmerig.traps_engine import _is_link_or_junction


_RECEIPT_FINDING_KEYS: Tuple[str, ...] = (
    "id",
    "path",
    "line",
    "check_class",
    "severity",
    "verifier_model",
    "verifier_conversation_id",
    "verdict",
)
_RECEIPT_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})
_RECEIPT_VERDICTS: frozenset[str] = frozenset({
    "CONFIRMED",
    "DISPROVED",
    "FALSE_POSITIVE",
    "OUT_OF_SCOPE",
    "NEEDS_MORE_CONTEXT",
})


def _validate_receipt_finding(entry: Any, idx: int) -> Tuple[Optional[str], bool]:
    """Validate one AppSec finding object and return (error_or_none, is_unresolved_high_crit)."""
    if not isinstance(entry, dict):
        return f"findings[{idx}] must be an object", False
    for key in _RECEIPT_FINDING_KEYS:
        if key not in entry:
            return f"findings[{idx}] missing required key '{key}'", False
        if key != "line":
            val = entry.get(key)
            if not isinstance(val, str) or not val.strip() or not val.isprintable():
                return f"findings[{idx}].{key} must be a non-empty printable string", False
    line_no = entry.get("line")
    if isinstance(line_no, bool) or not isinstance(line_no, int) or line_no < 1:
        return f"findings[{idx}].line must be a positive integer", False
    sev = entry["severity"].strip().upper()
    verdict = entry["verdict"].strip().upper()
    if sev not in _RECEIPT_SEVERITIES:
        return f"findings[{idx}].severity invalid: {entry['severity']!r}", False
    if verdict not in _RECEIPT_VERDICTS:
        return f"findings[{idx}].verdict invalid: {entry['verdict']!r}", False
    return None, (verdict == "NEEDS_MORE_CONTEXT" or (verdict == "CONFIRMED" and sev in {"CRITICAL", "HIGH"}))


def _load_receipt_doc(receipt_path: Path | str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Load and validate top-level AppSec receipt schema fields."""
    target = Path(receipt_path)
    if _is_link_or_junction(target) or not target.is_file():
        return None, f"Receipt file not found or symlinked: {target}"
    try:
        doc = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Invalid JSON in receipt: {exc}"
    if not isinstance(doc, dict):
        return None, "Receipt root must be a JSON object"
    sv, hunters, findings = doc.get("schema_version"), doc.get("hunters"), doc.get("findings")
    if isinstance(sv, bool) or sv != 1:
        return None, f"Invalid schema_version: {sv!r} (expected 1)"
    if not isinstance(hunters, list) or not hunters or any(not isinstance(h, (str, dict)) or (isinstance(h, str) and not h.strip()) for h in hunters):
        return None, "Receipt 'hunters' must be a non-empty list"
    if not isinstance(findings, list):
        return None, "Receipt 'findings' must be a list"
    return doc, None


def verify_appsec_receipt(receipt_path: Path | str) -> Dict[str, Any]:
    """Validate Hunter-Verifier JSON receipt schema and unresolved CRITICAL/HIGH findings."""
    doc, top_err = _load_receipt_doc(receipt_path)
    if top_err or doc is None:
        return {"ok": False, "errors": [top_err or "Invalid receipt"], "unresolved_findings": []}
    hunters, findings = doc["hunters"], doc["findings"]
    errors: List[str] = []
    unresolved: List[str] = []
    for idx, item in enumerate(findings):
        err, is_high_confirmed = _validate_receipt_finding(item, idx)
        if err:
            errors.append(err)
        elif is_high_confirmed:
            unresolved.append(str(item["id"]))
    return {
        "ok": not errors and not unresolved,
        "schema_version": 1,
        "hunters_count": len(hunters),
        "findings_count": len(findings),
        "unresolved_findings": unresolved,
        "errors": errors,
    }


__all__ = [
    "_RECEIPT_FINDING_KEYS",
    "_RECEIPT_SEVERITIES",
    "_RECEIPT_VERDICTS",
    "_load_receipt_doc",
    "_validate_receipt_finding",
    "verify_appsec_receipt",
]
