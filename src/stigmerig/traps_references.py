"""Fail-closed verifier for `reference_digest.json` Schema v1 visual reference evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path, PureWindowsPath
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

from stigmerig.safe_io import (
    has_ancestor_reparse_link,
    has_sentinel_ancestor,
    is_reparse_or_junction,
    open_regular_nonlink,
    read_regular_nonlink_json,
)

MAX_DIGEST_BYTES: int = 2 * 1024 * 1024
MAX_SCREENSHOT_BYTES: int = 25 * 1024 * 1024
_CHUNK_BYTES: int = 64 * 1024
_MAX_FUTURE_SKEW: timedelta = timedelta(minutes=5)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_STATUSES: frozenset[str] = frozenset({
    "CAPTURED",
    "GATED_LOGIN",
    "GATED_CAPTCHA",
    "OFFLINE_UNAVAILABLE",
})
_ALLOWED_CAPTURE_METHODS: frozenset[str] = frozenset({
    "playwright_mcp",
    "browser_subagent",
    "human_supplied",
})
_ALLOWED_HTTP_GATE_CODES: frozenset[int] = frozenset({401, 403, 407, 429, 451, 503})
_ALLOWED_PROBE_ERRORS: frozenset[str] = frozenset({
    "DNS_FAIL",
    "TIMEOUT",
    "CONN_REFUSED",
    "ENV_OFFLINE",
})
_REQUIRED_LIST_FIELDS: Tuple[str, ...] = ("screenshots", "adopted_patterns", "intentional_divergences")
_REQUIRED_STR_FIELDS: Tuple[str, ...] = ("slug", "source_url", "captured_at", "capture_method", "status")


@dataclass(frozen=True)
class ReferenceVerifyOptions:
    """Options controlling `verify_reference_digest` strictness, cache root, and clock."""

    max_age_days: int = 90
    strict_ttl: bool = False
    manifest_only: bool = False
    shared_cache_dir: Optional[Path | str] = None
    stop_root: Optional[Path | str] = None
    now: Optional[datetime] = None


def _fail(errors: List[str], status: str = "") -> Dict[str, Any]:
    return {
        "ok": False,
        "schema_version": 1,
        "status": status,
        "verified_files": 0,
        "age_days": None,
        "expired": False,
        "requires_human_ack": status == "OFFLINE_UNAVAILABLE",
        "errors": errors,
        "warnings": [],
    }


def _parse_utc_timestamp(raw: Any, label: str, now_utc: datetime) -> Tuple[Optional[datetime], Optional[str]]:
    if not isinstance(raw, str) or not raw.strip():
        return None, f"{label} must be a non-empty ISO-8601 UTC string"
    text = raw.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None, f"{label} is not a valid ISO-8601 timestamp: {raw!r}"
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        return None, f"{label} must be timezone-aware UTC: {raw!r}"
    if dt > now_utc + _MAX_FUTURE_SKEW:
        return None, f"{label} exceeds allowed future skew (5 min): {raw!r}"
    return dt, None


def _is_valid_http_url(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.strip() or not raw.isprintable():
        return False
    parsed = urlparse(raw.strip())
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _has_image_magic(head: bytes) -> bool:
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if head.startswith(b"\xff\xd8\xff"):
        return True
    return len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP"


def _is_unsafe_rel_screenshot_path(raw: str) -> bool:
    if not raw or "\x00" in raw or not raw.isprintable():
        return True
    if raw.startswith(("/", "\\", "//", "\\\\")):
        return True
    win = PureWindowsPath(raw)
    if win.drive or win.is_absolute():
        return True
    parts = raw.replace("\\", "/").split("/")
    return any(p in ("", ".", "..") for p in parts)


def _validate_top_fields(doc: Mapping[str, Any], now_utc: datetime) -> Tuple[Optional[datetime], List[str]]:
    errors: List[str] = []
    sv = doc.get("schema_version")
    if isinstance(sv, bool) or sv != 1:
        errors.append(f"Invalid schema_version: {sv!r} (expected 1)")
    for key in _REQUIRED_STR_FIELDS:
        val = doc.get(key)
        if not isinstance(val, str) or not val.strip() or not val.isprintable():
            errors.append(f"Missing or invalid required string '{key}'")
    if not _is_valid_http_url(doc.get("source_url")):
        errors.append("source_url must be a valid http:// or https:// URL")
    if not isinstance(doc.get("measured_proportions"), dict):
        errors.append("measured_proportions must be a JSON object")
    for key in _REQUIRED_LIST_FIELDS:
        if not isinstance(doc.get(key), list):
            errors.append(f"'{key}' must be a list")
    cap_dt, cap_err = _parse_utc_timestamp(doc.get("captured_at"), "captured_at", now_utc)
    if cap_err:
        errors.append(cap_err)
    return cap_dt, errors


def _validate_enums_and_method(doc: Mapping[str, Any]) -> List[str]:
    errors: List[str] = []
    status = doc.get("status")
    method = doc.get("capture_method")
    if status not in _ALLOWED_STATUSES:
        errors.append(f"Invalid status: {status!r}")
    if method not in _ALLOWED_CAPTURE_METHODS:
        errors.append(f"Invalid capture_method: {method!r}")
    if method == "human_supplied":
        sup = doc.get("supplied_by")
        if not isinstance(sup, str) or not sup.strip() or not sup.isprintable():
            errors.append("capture_method 'human_supplied' requires non-empty 'supplied_by'")
    return errors


def _validate_gated_status(doc: Mapping[str, Any]) -> List[str]:
    errors: List[str] = []
    note = doc.get("blocker_note")
    if not isinstance(note, str) or len(note.strip()) < 20:
        errors.append(f"{doc.get('status')} requires blocker_note >= 20 chars")
    if not doc.get("screenshots"):
        errors.append(f"{doc.get('status')} requires at least one blocker screenshot")
    http_code = doc.get("http_status")
    has_code = not isinstance(http_code, bool) and isinstance(http_code, int) and http_code in _ALLOWED_HTTP_GATE_CODES
    has_changed_url = False
    final_url = doc.get("final_url")
    if final_url is not None and _is_valid_http_url(final_url) and _is_valid_http_url(doc.get("source_url")):
        src_p = urlparse(str(doc["source_url"]).strip())
        fin_p = urlparse(str(final_url).strip())
        has_changed_url = (fin_p.netloc.lower(), fin_p.path) != (src_p.netloc.lower(), src_p.path)
    if not has_code and not has_changed_url:
        errors.append(f"{doc.get('status')} requires gate-class http_status or changed final_url host/path")
    return errors


def _validate_status_rules(doc: Mapping[str, Any], now_utc: datetime) -> List[str]:
    status = str(doc.get("status") or "")
    if status == "CAPTURED":
        return [] if doc.get("screenshots") else ["CAPTURED status requires at least one screenshot"]
    if status in {"GATED_LOGIN", "GATED_CAPTCHA"}:
        return _validate_gated_status(doc)
    if status == "OFFLINE_UNAVAILABLE":
        errors: List[str] = []
        note = doc.get("blocker_note")
        if not isinstance(note, str) or len(note.strip()) < 20:
            errors.append("OFFLINE_UNAVAILABLE requires blocker_note >= 20 chars")
        if doc.get("probe_error") not in _ALLOWED_PROBE_ERRORS:
            errors.append(f"OFFLINE_UNAVAILABLE invalid probe_error: {doc.get('probe_error')!r}")
        _, p_err = _parse_utc_timestamp(doc.get("probed_at"), "probed_at", now_utc)
        if p_err:
            errors.append(p_err)
        return errors
    return []


def _resolve_safe_root(path: Path, stop_root: Path) -> Optional[str]:
    if is_reparse_or_junction(path) or has_ancestor_reparse_link(path, stop_root=stop_root):
        return f"Path traverses symlink or reparse junction: {path}"
    if has_sentinel_ancestor(path, stop_root=stop_root):
        return "Path blocked by airgap sentinel: [REDACTED_SENTINEL_PATH]"
    return None


def _hash_and_check_image(target: Path, expected_bytes: int, stop_root: Path) -> Tuple[Optional[str], Optional[str]]:
    hasher = hashlib.sha256()
    total = 0
    head = b""
    try:
        with open_regular_nonlink(target, "rb", stop_root=stop_root) as fh:
            while True:
                chunk = fh.read(_CHUNK_BYTES)
                if not chunk:
                    break
                if len(head) < 16:
                    head += chunk[: 16 - len(head)]
                total += len(chunk)
                if total > MAX_SCREENSHOT_BYTES:
                    return None, f"Screenshot exceeds {MAX_SCREENSHOT_BYTES} bytes: {target}"
                hasher.update(chunk)
    except ValueError as exc:
        return None, str(exc)
    if total != expected_bytes:
        return None, f"Screenshot size mismatch for {target}: expected {expected_bytes}, got {total}"
    if not _has_image_magic(head):
        return None, f"Screenshot lacks PNG/JPEG/WebP magic signature: {target}"
    return hasher.hexdigest(), None


def _resolve_shot_candidate(rel: str, digest_dir: Path, cache_dir: Optional[Path]) -> Tuple[Optional[Path], Optional[str]]:
    base_roots = [digest_dir] + ([cache_dir] if cache_dir is not None else [])
    for root in base_roots:
        cand = (root / rel).resolve()
        if not cand.is_relative_to(root.resolve()):
            continue
        if cand.exists():
            return cand, None
    return None, f"Screenshot not found inside allowed root(s): {rel!r}"


def _validate_shot_fields(entry: Any, idx: int) -> Tuple[Optional[Tuple[str, int, str]], Optional[str]]:
    if not isinstance(entry, dict):
        return None, f"screenshots[{idx}] must be an object"
    raw_path, label = entry.get("path"), entry.get("state_label")
    size, sha = entry.get("bytes"), entry.get("sha256")
    if not isinstance(raw_path, str) or _is_unsafe_rel_screenshot_path(raw_path):
        return None, f"screenshots[{idx}].path is unsafe or invalid: {raw_path!r}"
    if not isinstance(label, str) or not label.strip() or not label.isprintable():
        return None, f"screenshots[{idx}].state_label must be non-empty printable"
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return None, f"screenshots[{idx}].bytes must be a positive integer"
    if not isinstance(sha, str) or not _SHA256_HEX_RE.match(sha):
        return None, f"screenshots[{idx}].sha256 must be 64 lowercase hex chars"
    return (raw_path.replace("\\", "/"), size, sha), None


def _validate_screenshot_entry(
    entry: Any,
    idx: int,
    ctx: Mapping[str, Any],
    seen: Tuple[set[str], set[str]],
) -> Optional[str]:
    parsed, err = _validate_shot_fields(entry, idx)
    if err or parsed is None:
        return err
    norm_path, size, sha = parsed
    if norm_path in seen[0] or sha in seen[1]:
        return f"screenshots[{idx}] duplicates path or sha256"
    seen[0].add(norm_path)
    seen[1].add(sha)
    if ctx["manifest_only"]:
        return None
    target, r_err = _resolve_shot_candidate(norm_path, ctx["digest_dir"], ctx["cache_dir"])
    if r_err or target is None:
        return r_err or f"screenshots[{idx}] unresolved"
    if root_err := _resolve_safe_root(target, ctx["stop_root"]):
        return root_err
    actual_sha, h_err = _hash_and_check_image(target, size, ctx["stop_root"])
    if h_err:
        return h_err
    return None if actual_sha == sha else f"screenshots[{idx}].sha256 mismatch for {norm_path}"


def _validate_cache_dir(raw_cache: Optional[Path | str], stop_root: Path) -> Tuple[Optional[Path], Optional[str]]:
    if raw_cache is None:
        return None, None
    cache_path = Path(raw_cache)
    if not cache_path.is_dir():
        return None, f"shared_cache_dir is not an existing directory: {cache_path}"
    if err := _resolve_safe_root(cache_path, stop_root):
        return None, err
    return cache_path.resolve(), None


def _validate_digest_screenshots(
    doc: Mapping[str, Any],
    digest_dir: Path,
    opts: ReferenceVerifyOptions,
    stop_root: Path,
) -> Tuple[int, List[str]]:
    errors: List[str] = []
    cache_dir, cache_err = _validate_cache_dir(opts.shared_cache_dir, stop_root)
    if cache_err:
        errors.append(cache_err)
    raw_shots = doc.get("screenshots")
    shots = raw_shots if isinstance(raw_shots, list) else []
    ctx = {"digest_dir": digest_dir, "cache_dir": cache_dir, "stop_root": stop_root, "manifest_only": opts.manifest_only}
    seen: Tuple[set[str], set[str]] = (set(), set())
    for idx, item in enumerate(shots):
        if s_err := _validate_screenshot_entry(item, idx, ctx, seen):
            errors.append(s_err)
    return len(shots), errors


def _evaluate_digest_ttl(
    cap_dt: Optional[datetime],
    now_utc: datetime,
    opts: ReferenceVerifyOptions,
) -> Tuple[Optional[int], bool, List[str], List[str]]:
    age_days = max(0, (now_utc - cap_dt).days) if cap_dt is not None else None
    expired = age_days is not None and age_days > opts.max_age_days
    warnings = [f"Reference digest is {age_days} days old (exceeds {opts.max_age_days}-day TTL)"] if expired else []
    ttl_errors = list(warnings) if (expired and opts.strict_ttl) else []
    return age_days, expired, warnings, ttl_errors


def verify_reference_digest(
    digest_path: Path | str,
    options: Optional[ReferenceVerifyOptions] = None,
) -> Dict[str, Any]:
    """Validate a `reference_digest.json` Schema v1 manifest and optional binary hashes."""
    opts = options or ReferenceVerifyOptions()
    if isinstance(opts.max_age_days, bool) or not isinstance(opts.max_age_days, int) or opts.max_age_days < 1:
        return _fail([f"max_age_days must be a positive integer: {opts.max_age_days!r}"])
    if opts.stop_root is None:
        return _fail(["stop_root must be provided (non-null) for safe reference verification"])
    target, stop_root = Path(digest_path), Path(opts.stop_root).resolve()
    now_utc = (opts.now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if err := _resolve_safe_root(target, stop_root):
        return _fail([err])
    try:
        doc = read_regular_nonlink_json(target, max_bytes=MAX_DIGEST_BYTES, stop_root=stop_root)
    except ValueError as exc:
        return _fail([f"Invalid reference digest: {exc}"])
    status = str(doc.get("status") or "")
    cap_dt, errors = _validate_top_fields(doc, now_utc)
    errors.extend(_validate_enums_and_method(doc))
    errors.extend(_validate_status_rules(doc, now_utc))
    shot_count, shot_errors = _validate_digest_screenshots(doc, target.resolve().parent, opts, stop_root)
    errors.extend(shot_errors)
    age_days, expired, warnings, ttl_errors = _evaluate_digest_ttl(cap_dt, now_utc, opts)
    errors.extend(ttl_errors)
    return {
        "ok": not errors,
        "schema_version": 1,
        "status": status,
        "verified_files": shot_count if not errors else 0,
        "age_days": age_days,
        "expired": expired,
        "requires_human_ack": status == "OFFLINE_UNAVAILABLE",
        "errors": errors,
        "warnings": warnings,
    }


__all__ = [
    "MAX_DIGEST_BYTES",
    "MAX_SCREENSHOT_BYTES",
    "ReferenceVerifyOptions",
    "verify_reference_digest",
]
