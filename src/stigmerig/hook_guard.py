"""Pure-Python `hook pre-tool` fail-closed guard (STIGMERIG_ENGINE=python fallback)."""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
import shlex
import sqlite3
import sys
from typing import Any, Optional, Sequence
import urllib.parse

from stigmerig.mcp_guard import (
    AirgapViolation,
    _check_ancestor_sentinels,
    _check_blocked_parts,
    _check_no_reparse_components,
)

_MAX_STDIN_BYTES: int = 65536
_SENTINEL_REDACTION: str = "[REDACTED_SENTINEL_PATH]"
_SENTINEL_FILE_CF: str = "do_not_read_unless_requested.md"
_BLOCKED_DIRS: frozenset[str] = frozenset({"restricted", "personal"})
_RIG_CONFIG_FILES: frozenset[str] = frozenset({"rig.json", "policy.lock.json", "traps.json"})

_FILE_WRITE_TOOLS: frozenset[str] = frozenset({
    "Edit",
    "Write",
    "MultiEdit",
    "NotebookEdit",
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "StrReplace",
    "ApplyPatch",
})

_SHELL_TOOLS: frozenset[str] = frozenset({
    "Bash",
    "Shell",
    "run_command",
    "Terminal",
    "execute_command",
})

_SHELL_MUTATORS: frozenset[str] = frozenset({
    "tee",
    "mv",
    "cp",
    "rm",
    "touch",
    "truncate",
    "mkdir",
    "ln",
    "dd",
    "chmod",
    "chown",
    "install",
})


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _deny_payload(client: str, code: str, reason: str, fix: str) -> dict[str, Any]:
    return {
        "ok": False,
        "decision": "deny",
        "code": code,
        "reason": reason,
        "fix": fix if fix.startswith("Fix:") else f"Fix: {fix}",
        "client": client,
    }


def _allow_payload(client: str, warnings: list[str]) -> dict[str, Any]:
    return {
        "ok": True,
        "decision": "allow",
        "warnings": warnings,
        "client": client,
    }


def _log_denial_audit(rig: Any, client: str, code: str, target_label: str) -> None:
    """Synchronously record a WORM audit row on hook denial when audit.db exists."""
    if rig is None or not getattr(rig, "audit_db_path", None) or not rig.audit_db_path.is_file():
        return
    audit_payload = json.dumps({"code": code, "client": client, "target": target_label}, sort_keys=True)
    try:
        rig.log_audit(
            task_id="HOOK-GUARD",
            action="hook_pretool_denied",
            agent=f"hook/{client}",
            verification_status="denied",
            payload=audit_payload,
        )
    except (OSError, ValueError, sqlite3.Error):
        return


def _read_hook_stdin(client: str) -> tuple[Optional[dict[str, Any]], Optional[tuple[str, str, str]]]:
    """Read up to 65537 bytes from stdin; return (payload, None) or (None, error_tuple)."""
    raw = sys.stdin.buffer.read(_MAX_STDIN_BYTES + 1)
    if len(raw) > _MAX_STDIN_BYTES:
        return None, (
            "HOOK_PAYLOAD_TOO_LARGE",
            f"Hook stdin payload exceeds {_MAX_STDIN_BYTES} bytes",
            "Fix: reduce tool_input payload size below 64 KiB.",
        )
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, (
            "HOOK_MALFORMED_JSON",
            f"Malformed hook JSON payload: {exc}",
            "Fix: provide valid UTF-8 JSON object on stdin.",
        )
    if not isinstance(parsed, dict):
        return None, (
            "HOOK_MALFORMED_JSON",
            "Hook stdin JSON must be an object",
            "Fix: provide a JSON object with tool_name and tool_input.",
        )
    return parsed, None


def _decode_and_validate_raw(raw_path: str) -> tuple[str, Optional[str]]:
    """Bounded fixed-point percent decode and reject NUL, UNC, extended-length, ADS, and traversal."""
    cur = raw_path
    for _ in range(8):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    if "\x00" in cur:
        return "", "NUL byte rejected in target path"
    if cur.startswith(("\\\\?\\", "//?/", "\\\\", "//")):
        return "", "Extended-length or UNC path rejected"
    folded = cur.replace("\\", "/")
    if folded.startswith("//"):
        return "", "UNC path prefix rejected"
    body = folded[2:] if len(folded) >= 2 and folded[0].isalpha() and folded[1] == ":" else folded
    if ":" in body:
        return "", "NTFS alternate data stream ':' rejected"
    parts = [p for p in body.split("/") if p and p != "."]
    if ".." in parts:
        return "", "Parent traversal '..' rejected"
    return folded, None


def _resolve_deepest_real(ws_root: Path, rel_parts: Sequence[str]) -> Path:
    """Resolve deepest existing ancestor via os.path.realpath and re-append missing suffix."""
    cur = ws_root
    consumed = 0
    for idx, part in enumerate(rel_parts):
        nxt = cur / part
        if not os.path.lexists(nxt):
            break
        cur = nxt
        consumed = idx + 1
    real_base = Path(os.path.realpath(cur))
    for part in rel_parts[consumed:]:
        real_base = real_base / part
    return real_base


def _load_rig_lock_policy(rig: Any) -> tuple[bool, tuple[str, ...]]:
    """Read enforce_test_lock and test_lock_exclude_globs from rig.json."""
    if rig is None or not getattr(rig, "rig_dir", None):
        return True, ()
    rig_json = rig.rig_dir / "rig.json"
    if not rig_json.is_file():
        return True, ()
    from stigmerig.safe_io import read_regular_nonlink_json

    try:
        cfg = read_regular_nonlink_json(rig_json)
    except (OSError, ValueError):
        return True, ()
    if not isinstance(cfg, dict):
        return True, ()
    enforce = bool(cfg.get("enforce_test_lock", True))
    raw_globs = cfg.get("test_lock_exclude_globs") or ()
    globs = tuple(str(g) for g in raw_globs if isinstance(g, str) and g.strip())
    return enforce, globs


def _is_sentinel_parts(parts: Sequence[str]) -> bool:
    return any(p.casefold() in _BLOCKED_DIRS or p.casefold() == _SENTINEL_FILE_CF for p in parts)


def _match_hook_config_client(cf: Sequence[str]) -> Optional[str]:
    if len(cf) < 2:
        return None
    if cf[0] == ".claude" and cf[1].startswith("settings") and cf[1].endswith(".json"):
        return "Claude"
    if cf[0] == ".cursor" and cf[1] == "hooks.json":
        return "Cursor"
    if cf[0] == ".agents" and cf[1].startswith("hooks"):
        return "Agents"
    return None


def _is_test_lock_blocked(
    cf: Sequence[str],
    rel_posix: str,
    enforce_test_lock: bool,
    exclude_globs: Sequence[str],
    agent: str,
) -> bool:
    if not enforce_test_lock or agent == "unit_tester":
        return False
    is_test_path = cf[0] == "tests" or (len(cf) >= 3 and cf[0] == "crates" and cf[2] == "tests")
    if not is_test_path:
        return False
    return not any(fnmatch.fnmatch(rel_posix, pat) for pat in exclude_globs)


def _match_protected_parts(
    parts: Sequence[str],
    rel_posix: str,
    enforce_test_lock: bool,
    exclude_globs: Sequence[str],
    agent: str,
) -> Optional[tuple[str, str]]:
    """Return (code, reason) if normalized repo-relative parts match a protected target."""
    if not parts:
        return None
    cf = [p.casefold() for p in parts]
    if _is_sentinel_parts(parts):
        return "HOOK_SENTINEL_DENIED", f"Write blocked: target resolves inside {_SENTINEL_REDACTION}"
    if cf[0] == ".stigmerig" or (len(cf) == 1 and cf[0] in _RIG_CONFIG_FILES):
        return "HOOK_RIG_PROTECTED", f"Write blocked on protected rig state: {rel_posix}"
    if (cfg_client := _match_hook_config_client(cf)) is not None:
        return "HOOK_CONFIG_PROTECTED", f"Write blocked on installed {cfg_client} hook config: {rel_posix}"
    if _is_test_lock_blocked(cf, rel_posix, enforce_test_lock, exclude_globs, agent):
        return "HOOK_TEST_LOCK", f"Write blocked by enforce_test_lock: {rel_posix}"
    return None


def _check_target_path(
    raw_target: str,
    ws_root: Path,
    rig: Any,
    agent: str,
) -> tuple[Optional[str], Optional[tuple[str, str, str]]]:
    """Validate and classify a single target path; return (rel_posix, denial_tuple)."""
    folded, err = _decode_and_validate_raw(raw_target)
    if err is not None:
        return None, ("HOOK_PATH_INVALID", err, "Fix: supply a clean repo-relative path without traversal or prefixes.")

    real_root = Path(os.path.realpath(ws_root))
    cand_path = Path(folded)
    if cand_path.is_absolute():
        real_cand = Path(os.path.realpath(cand_path))
        if not real_cand.is_relative_to(real_root):
            return None, ("HOOK_PATH_OUTSIDE_ROOT", "Absolute target escapes workspace root", "Fix: target a file inside the workspace.")
        rel_parts = real_cand.relative_to(real_root).parts
    else:
        rel_parts = tuple(p for p in folded.split("/") if p and p != ".")

    if _is_sentinel_parts(rel_parts):
        return _SENTINEL_REDACTION, (
            "HOOK_SENTINEL_DENIED",
            f"Target blocked by airgap sentinel: {_SENTINEL_REDACTION}",
            "Fix: do not access Restricted, personal, or sentinel-guarded directories.",
        )

    try:
        _check_blocked_parts(rel_parts, _BLOCKED_DIRS, raw_target)
        _check_no_reparse_components(ws_root, rel_parts, raw_target)
        resolved = _resolve_deepest_real(ws_root, rel_parts)
        if not resolved.is_relative_to(real_root):
            return None, (
                "HOOK_SYMLINK_ESCAPE",
                "Target resolves outside workspace root",
                "Fix: do not traverse symlinks or junctions.",
            )
        resolved_rel = resolved.relative_to(real_root)
        _check_blocked_parts(resolved_rel.parts, _BLOCKED_DIRS, raw_target)
        _check_no_reparse_components(real_root, resolved_rel.parts, raw_target)
        _check_ancestor_sentinels(resolved, real_root, ("DO_NOT_READ_UNLESS_REQUESTED.md",), raw_target)
    except AirgapViolation:
        return _SENTINEL_REDACTION, (
            "HOOK_SENTINEL_DENIED",
            f"Target blocked by airgap or reparse policy: {_SENTINEL_REDACTION}",
            "Fix: remove symlinks/junctions and avoid sentinel-guarded paths.",
        )

    rel_posix = "/".join(resolved_rel.parts)
    enforce_lock, exclude_globs = _load_rig_lock_policy(rig)
    match = _match_protected_parts(resolved_rel.parts, rel_posix, enforce_lock, exclude_globs, agent)
    if match is not None:
        code, reason = match
        fix = "Fix: delegate test edits to unit_tester or choose an unprotected source path."
        return (_SENTINEL_REDACTION if code == "HOOK_SENTINEL_DENIED" else rel_posix), (code, reason, fix)
    return rel_posix, None


def _extract_tool_input(payload: dict[str, Any]) -> dict[str, Any]:
    raw_in = payload.get("tool_input")
    if isinstance(raw_in, dict):
        return raw_in
    alt_in = payload.get("input")
    return alt_in if isinstance(alt_in, dict) else {}


def _extract_write_targets(tool_input: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    for key in ("file_path", "path", "TargetFile", "Path"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            targets.append(val.strip())
    for list_key in ("paths", "edits"):
        seq = tool_input.get(list_key)
        if isinstance(seq, list):
            for item in seq:
                if isinstance(item, str) and item.strip():
                    targets.append(item.strip())
                elif isinstance(item, dict):
                    targets.extend(_extract_write_targets(item))
    return list(dict.fromkeys(targets))


def _tokenize_shell_command(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()


def _is_mutating_shell(tokens: Sequence[str], raw_command: str) -> bool:
    if ">" in raw_command:
        return True
    lowered = [t.casefold() for t in tokens]
    if any(t in _SHELL_MUTATORS for t in lowered):
        return True
    return "sed" in lowered and any(t == "-i" or t.startswith("-i") for t in lowered)


def _extract_shell_candidate_paths(tokens: Sequence[str]) -> list[str]:
    candidates: list[str] = []
    for tok in tokens:
        cleaned = tok.lstrip(">")
        if cleaned.startswith("of="):
            cleaned = cleaned[3:]
        if not cleaned or cleaned.startswith("-"):
            continue
        if "/" in cleaned or "\\" in cleaned or "." in cleaned or cleaned.casefold() in _BLOCKED_DIRS:
            candidates.append(cleaned)
    return candidates


def _query_overlap_warnings(rig: Any, rel_paths: Sequence[str]) -> list[str]:
    """Query queue.db read-only for active working tasks overlapping target paths."""
    if rig is None or not getattr(rig, "queue_db_path", None) or not rig.queue_db_path.is_file():
        return []
    norm_targets = {p.replace("\\", "/").lstrip("./").casefold() for p in rel_paths if p}
    if not norm_targets:
        return []
    warnings: list[str] = []
    try:
        conn = sqlite3.connect(f"file:{rig.queue_db_path}?mode=ro", uri=True, timeout=2.0)
    except sqlite3.Error:
        return []
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "claimed_paths_json" not in cols:
            return []
        rows = conn.execute(
            "SELECT id, claimed_by, claimed_paths_json FROM tasks WHERE status = 'working' AND claimed_paths_json IS NOT NULL"
        ).fetchall()
        for task_id, claimed_by, raw_json in rows:
            try:
                claimed = json.loads(raw_json)
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(claimed, list):
                continue
            claimed_cf = {str(p).replace("\\", "/").lstrip("./").casefold() for p in claimed}
            if norm_targets & claimed_cf:
                warnings.append(f"Overlap warning: active task {task_id} (claimed_by={claimed_by or 'unknown'}) claims target path")
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return warnings


def _evaluate_hook_targets(
    targets: Sequence[str],
    ws_root: Path,
    rig: Any,
    agent: str,
    client: str,
) -> tuple[list[str], Optional[int]]:
    rel_paths: list[str] = []
    for raw_target in targets:
        rel_posix, denial = _check_target_path(raw_target, ws_root, rig, agent)
        if denial is not None:
            code, reason, fix = denial
            _log_denial_audit(rig, client, code, rel_posix or "[INVALID_PATH]")
            _emit_json(_deny_payload(client, code, reason, fix))
            return [], 2
        if rel_posix:
            rel_paths.append(rel_posix)
    return rel_paths, None


def _collect_tool_targets(tool_name: str, tool_input: dict[str, Any]) -> Optional[list[str]]:
    if tool_name in _FILE_WRITE_TOOLS:
        return _extract_write_targets(tool_input)
    if tool_name in _SHELL_TOOLS:
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or tool_input.get("CommandLine") or "")
        tokens = _tokenize_shell_command(cmd)
        return _extract_shell_candidate_paths(tokens) if _is_mutating_shell(tokens, cmd) else []
    return None


def run_hook_pretool_cli(args: Any, rig: Any) -> int:
    """Execute `stigmerig hook pre-tool` stdin guard and return 0 (allow) or 2 (deny)."""
    client = str(getattr(args, "client", None) or "generic")
    payload, read_err = _read_hook_stdin(client)
    if read_err is not None or payload is None:
        code, reason, fix = read_err or ("HOOK_MALFORMED_JSON", "Invalid stdin", "Fix: pass valid JSON.")
        _log_denial_audit(rig, client, code, "[STDIN_ERROR]")
        _emit_json(_deny_payload(client, code, reason, fix))
        return 2

    tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
    tool_input = _extract_tool_input(payload)
    targets = _collect_tool_targets(tool_name, tool_input)
    if targets is None:
        _emit_json(_allow_payload(client, []))
        return 0

    agent = str(payload.get("agent") or tool_input.get("agent") or "")
    ws_root = rig.rig_dir.parent.resolve() if rig is not None else Path.cwd().resolve()
    rel_paths, deny_rc = _evaluate_hook_targets(targets, ws_root, rig, agent, client)
    if deny_rc is not None:
        return deny_rc
    warnings = _query_overlap_warnings(rig, rel_paths)
    _emit_json(_allow_payload(client, warnings))
    return 0
