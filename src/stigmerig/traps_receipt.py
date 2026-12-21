"""Hunter-Verifier AppSec receipt schema verifier for StigmeRig."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from stigmerig.traps_engine import MAX_FILE_SIZE, _is_link_or_junction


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
_RECEIPT_CHECK_CLASSES: frozenset[str] = frozenset({
    "auth_boundary",
    "command_sink",
    "query_sink",
    "dom_sink",
    "cache_integrity",
    "state_concurrency",
    "dos",
    "sql",
})
_KNOWN_MODEL_FAMILIES: Tuple[str, ...] = (
    "qwen",
    "gpt",
    "gemma",
    "claude",
    "gemini",
    "deepseek",
    "llama",
)


def _normalize_model_identity(raw_model: str) -> str:
    """Normalize model string to known family name or collapsed casefolded identifier."""
    collapsed = " ".join(raw_model.strip().casefold().split())
    for fam in _KNOWN_MODEL_FAMILIES:
        if fam in collapsed:
            return fam
    return collapsed


def _extract_hunter_identities(hunters: List[Any]) -> Tuple[Optional[set[str]], Optional[str]]:
    """Validate hunter entries and return normalized hunter identity set or error string."""
    families: set[str] = set()
    for idx, hunter in enumerate(hunters):
        if isinstance(hunter, str):
            raw = hunter
        elif isinstance(hunter, dict):
            raw = hunter.get("model") if hunter.get("model") is not None else hunter.get("name")
        else:
            return None, f"hunters[{idx}] must be a non-empty string or object with model/name"
        if not isinstance(raw, str) or not raw.strip() or not raw.isprintable():
            return None, f"hunters[{idx}] must include a non-empty printable model/name string"
        families.add(_normalize_model_identity(raw))
    return families, None


def _validate_finding_keys(entry: Mapping[str, Any], idx: int) -> Optional[str]:
    """Validate required keys, string non-emptiness, and positive integer line on a finding."""
    for key in _RECEIPT_FINDING_KEYS:
        if key not in entry:
            return f"findings[{idx}] missing required key '{key}'"
        if key == "line":
            continue
        val = entry.get(key)
        if not isinstance(val, str) or not val.strip() or not val.isprintable():
            return f"findings[{idx}].{key} must be a non-empty printable string"
    line_no = entry.get("line")
    if isinstance(line_no, bool) or not isinstance(line_no, int) or line_no < 1:
        return f"findings[{idx}].line must be a positive integer"
    return None


def _validate_receipt_finding(entry: Any, idx: int) -> Tuple[Optional[str], bool]:
    """Validate one AppSec finding object and return (error_or_none, is_unresolved_high_crit)."""
    if not isinstance(entry, dict):
        return f"findings[{idx}] must be an object", False
    key_err = _validate_finding_keys(entry, idx)
    if key_err:
        return key_err, False
    check_cls = entry["check_class"].strip().lower()
    if check_cls not in _RECEIPT_CHECK_CLASSES:
        return f"findings[{idx}].check_class invalid: {entry['check_class']!r}", False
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
        from stigmerig.safe_io import read_regular_nonlink_json

        if target.stat().st_size > MAX_FILE_SIZE:
            return None, f"Receipt exceeds maximum size of {MAX_FILE_SIZE} bytes"
        doc = read_regular_nonlink_json(target, max_bytes=MAX_FILE_SIZE)
    except (OSError, ValueError, RecursionError) as exc:
        return None, f"Invalid JSON in receipt: {exc}"
    if not isinstance(doc, dict):
        return None, "Receipt root must be a JSON object"
    sv, hunters, findings = doc.get("schema_version"), doc.get("hunters"), doc.get("findings")
    if isinstance(sv, bool) or sv != 1:
        return None, f"Invalid schema_version: {sv!r} (expected 1)"
    if not isinstance(hunters, list) or not hunters:
        return None, "Receipt 'hunters' must be a non-empty list"
    _, hunter_err = _extract_hunter_identities(hunters)
    if hunter_err:
        return None, hunter_err
    if not isinstance(findings, list):
        return None, "Receipt 'findings' must be a list"
    return doc, None


def verify_appsec_receipt(receipt_path: Path | str) -> Dict[str, Any]:
    """Validate Hunter-Verifier JSON receipt schema and unresolved CRITICAL/HIGH findings."""
    doc, top_err = _load_receipt_doc(receipt_path)
    if top_err or doc is None:
        return {"ok": False, "errors": [top_err or "Invalid receipt"], "unresolved_findings": []}
    hunters, findings = doc["hunters"], doc["findings"]
    hunter_families, hunter_err = _extract_hunter_identities(hunters)
    errors: List[str] = [hunter_err] if hunter_err else []
    unresolved: List[str] = []
    for idx, item in enumerate(findings):
        err, is_high_confirmed = _validate_receipt_finding(item, idx)
        if err:
            errors.append(err)
            continue
        if hunter_families is not None:
            v_family = _normalize_model_identity(str(item["verifier_model"]))
            if v_family in hunter_families:
                errors.append(
                    f"findings[{idx}].verifier_model ({item['verifier_model']!r}) violates cross-model separation"
                )
                continue
        if is_high_confirmed:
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
    "_RECEIPT_CHECK_CLASSES",
    "_RECEIPT_FINDING_KEYS",
    "_RECEIPT_SEVERITIES",
    "_RECEIPT_VERDICTS",
    "_load_receipt_doc",
    "_validate_receipt_finding",
    "verify_appsec_receipt",
]
