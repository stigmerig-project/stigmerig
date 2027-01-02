"""Pure-Python `hook pre-tool` fail-closed guard (STIGMERIG_ENGINE=python fallback)."""

from __future__ import annotations

from dataclasses import dataclass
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

_FILE_WRITE_TOOLS_CF: frozenset[str] = frozenset({
    "edit",
    "write",
    "multiedit",
    "notebookedit",
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "strreplace",
    "applypatch",
})

_FILE_READ_TOOLS_CF: frozenset[str] = frozenset({
    "read",
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "cat",
})

_SHELL_TOOLS_CF: frozenset[str] = frozenset({
    "bash",
    "shell",
    "run_command",
    "terminal",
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


def _log_hook_audit(
    rig: Any,
    client: str,
    action: str,
    status: str,
    code: str,
    target_label: str,
) -> bool:
    """Synchronously record a WORM audit row; return False on write failure when audit.db exists."""
    if rig is None or not getattr(rig, "audit_db_path", None) or not rig.audit_db_path.is_file():
        return True
    audit_payload = json.dumps({"code": code, "client": client, "target": target_label}, sort_keys=True)
    try:
        rig.log_audit(
            task_id="HOOK-GUARD",
            action=action,
            agent=f"hook/{client}",
            verification_status=status,
            payload=audit_payload,
        )
        return True
    except (OSError, ValueError, sqlite3.Error):
        return False


def _deny_and_log(
    rig: Any,
    client: str,
    code: str,
    reason: str,
    fix: str,
    target_label: str,
) -> int:
    if not _log_hook_audit(rig, client, "hook_pretool_denied", "denied", code, target_label):
        _emit_json(_deny_payload(
            client,
            "HOOK_AUDIT_ERROR",
            "Failed to persist hook denial audit row",
            "Fix: repair audit.db permissions or integrity before retrying.",
        ))
        return 2
    _emit_json(_deny_payload(client, code, reason, fix))
    return 2


def _read_hook_stdin() -> tuple[Optional[dict[str, Any]], Optional[tuple[str, str, str]]]:
    """Read up to 65537 bytes from stdin; return (payload, None) or (None, error_tuple)."""
    raw = sys.stdin.buffer.read(_MAX_STDIN_BYTES + 1)
    if len(raw) > _MAX_STDIN_BYTES:
        return None, (
            "HOOK_PAYLOAD_TOO_LARGE",
            f"Hook stdin payload exceeds {_MAX_STDIN_BYTES} bytes",
            "Fix: reduce tool_input payload size below 64 KiB.",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, (
            "HOOK_INVALID_UTF8",
            f"Hook payload is not valid UTF-8: {exc}",
            "Fix: provide valid UTF-8 JSON object on stdin.",
        )
    if not text.strip():
        return None, (
            "HOOK_EMPTY_STDIN",
            "Hook stdin payload is empty",
            "Fix: provide a JSON object with tool_name and tool_input.",
        )
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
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


def _trim_non_dot_part(raw: str) -> str:
    stripped = raw.strip()
    return stripped if stripped in (".", "..") else stripped.rstrip(".")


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
    parts = [_trim_non_dot_part(p) for p in body.split("/")]
    parts = [p for p in parts if p and p != "."]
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


def _load_rig_hook_policy(rig: Any) -> tuple[bool, tuple[str, ...], str]:
    """Read enforce_test_lock, test_lock_exclude_globs, and policy_tier from rig.json once."""
    if rig is None or not getattr(rig, "rig_dir", None):
        return True, (), "team"
    rig_json = rig.rig_dir / "rig.json"
    if not rig_json.is_file():
        return True, (), "team"
    from stigmerig.safe_io import read_regular_nonlink_json

    try:
        cfg = read_regular_nonlink_json(rig_json)
    except (OSError, ValueError):
        return True, (), "team"
    if not isinstance(cfg, dict):
        return True, (), "team"
    enforce = bool(cfg.get("enforce_test_lock", True))
    raw_globs = cfg.get("test_lock_exclude_globs") or ()
    globs = tuple(str(g) for g in raw_globs if isinstance(g, str) and g.strip())
    from stigmerig.policy_tiers import resolve_policy_tier

    explicit = cfg.get("policy_tier") or cfg.get("profile")
    tier = (
        str(explicit).strip().lower()
        if isinstance(explicit, str) and explicit.strip()
        else resolve_policy_tier(cfg)
    )
    return enforce, globs, tier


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
    policy: tuple[bool, tuple[str, ...], str],
    agent: str,
    read_only: bool = False,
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
    if read_only:
        return rel_posix, None
    enforce_lock, exclude_globs, _ = policy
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


def _is_catastrophic_rm_tokens(tokens: Sequence[str]) -> bool:
    if not tokens or tokens[0].strip("\"'").casefold() != "rm":
        return False
    has_r, has_f = False, False
    for raw in tokens[1:]:
        tok = raw.strip("\"'")
        if tok.startswith("--"):
            low = tok.casefold()
            has_r = has_r or low == "--recursive"
            has_f = has_f or low == "--force"
        elif tok.startswith("-") and len(tok) > 1:
            low = tok.casefold()
            has_r = has_r or ("r" in low)
            has_f = has_f or ("f" in low)
        elif has_r and has_f:
            norm = tok.replace("\\", "/").casefold()
            if norm in {"/", "/*", "~", "~/", "$home", "${home}", "c:/", "c:/*"}:
                return True
    return False


def _is_force_push_tokens(tokens: Sequence[str]) -> bool:
    if len(tokens) < 2:
        return False
    if tokens[0].strip("\"'").casefold() != "git" or tokens[1].strip("\"'").casefold() != "push":
        return False
    return any(t.strip("\"'") in {"-f", "--force"} or t.strip("\"'").startswith("--force-with-lease") for t in tokens[2:])


def _check_shell_command_denylist(cmd: str) -> Optional[tuple[str, str, str]]:
    if "\x00" in cmd or "\x00" in urllib.parse.unquote(cmd):
        return (
            "HOOK_NUL_BYTE",
            "Shell command contains NUL byte",
            "Fix: remove control bytes from shell command.",
        )
    normalized = cmd.replace("&&", ";").replace("||", ";").replace("|", ";").replace("\n", ";")
    for seg in normalized.split(";"):
        tokens = _tokenize_shell_command(seg)
        if _is_catastrophic_rm_tokens(tokens):
            return (
                "HOOK_DESTRUCTIVE_SHELL",
                "Destructive recursive rm targeting root/home is blocked",
                "Fix: avoid destructive recursive rm commands.",
            )
        if _is_force_push_tokens(tokens):
            return (
                "HOOK_DESTRUCTIVE_SHELL",
                "Force git push is blocked by pre-tool guard",
                "Fix: avoid force git push commands.",
            )
    return None


@dataclass(frozen=True)
class _HookEvalCtx:
    ws_root: Path
    rig: Any
    policy: tuple[bool, tuple[str, ...], str]
    agent: str
    client: str
    read_only: bool = False


def _evaluate_hook_targets(
    targets: Sequence[str],
    ctx: _HookEvalCtx,
) -> tuple[list[str], Optional[int]]:
    rel_paths: list[str] = []
    for raw_target in targets:
        rel_posix, denial = _check_target_path(
            raw_target, ctx.ws_root, ctx.policy, ctx.agent, read_only=ctx.read_only
        )
        if denial is not None:
            code, reason, fix = denial
            return [], _deny_and_log(ctx.rig, ctx.client, code, reason, fix, rel_posix or "[INVALID_PATH]")
        if rel_posix:
            rel_paths.append(rel_posix)
    return rel_paths, None


def _dispatch_shell_hook(tool_input: dict[str, Any], ctx: _HookEvalCtx) -> int:
    cmd = str(tool_input.get("command") or tool_input.get("cmd") or tool_input.get("CommandLine") or "")
    shell_err = _check_shell_command_denylist(cmd)
    if shell_err is not None:
        return _deny_and_log(ctx.rig, ctx.client, shell_err[0], shell_err[1], shell_err[2], "[SHELL_COMMAND]")
    tokens = _tokenize_shell_command(cmd)
    targets = _extract_shell_candidate_paths(tokens) if _is_mutating_shell(tokens, cmd) else []
    _, deny_rc = _evaluate_hook_targets(targets, ctx)
    if deny_rc is not None:
        return deny_rc
    _emit_json(_allow_payload(ctx.client, []))
    return 0


def _dispatch_file_hook(tool_input: dict[str, Any], ctx: _HookEvalCtx) -> int:
    targets = _extract_write_targets(tool_input)
    rel_paths, deny_rc = _evaluate_hook_targets(targets, ctx)
    if deny_rc is not None:
        return deny_rc
    warnings = [] if ctx.read_only else _query_overlap_warnings(ctx.rig, rel_paths)
    _emit_json(_allow_payload(ctx.client, warnings))
    return 0


def _classify_tool_kind(tool_name: str) -> str:
    cf = tool_name.strip().casefold()
    if cf in _FILE_WRITE_TOOLS_CF:
        return "write"
    if cf in _FILE_READ_TOOLS_CF:
        return "read"
    if cf in _SHELL_TOOLS_CF:
        return "shell"
    return "unknown"


def _handle_unknown_tool(rig: Any, client: str, tool_name: str, policy_tier: str) -> int:
    if policy_tier == "solo":
        if not _log_hook_audit(rig, client, "hook_pretool_unknown_tool", "warn", "HOOK_UNKNOWN_TOOL_WARN", tool_name):
            _emit_json(_deny_payload(client, "HOOK_AUDIT_ERROR", "Failed to persist warning", "Fix: repair audit.db."))
            return 2
        _emit_json(_allow_payload(client, [f"Unknown hook tool '{tool_name}' allowed under solo profile"]))
        return 0
    return _deny_and_log(
        rig,
        client,
        "HOOK_UNKNOWN_TOOL",
        "Unknown tool denied under team/enterprise policy",
        "Fix: invoke a recognized file or shell tool.",
        tool_name,
    )


def run_hook_pretool_cli(args: Any, rig: Any) -> int:
    """Execute `stigmerig hook pre-tool` stdin guard and return 0 (allow) or 2 (deny)."""
    client = str(getattr(args, "client", None) or "generic")
    payload, read_err = _read_hook_stdin()
    if read_err is not None or payload is None:
        code, reason, fix = read_err or ("HOOK_MALFORMED_JSON", "Invalid stdin", "Fix: pass valid JSON.")
        return _deny_and_log(rig, client, code, reason, fix, "[STDIN_ERROR]")

    raw_tool = payload.get("tool_name")
    if not isinstance(raw_tool, str) or not raw_tool.strip():
        return _deny_and_log(
            rig,
            client,
            "HOOK_MISSING_TOOL",
            "Hook payload missing non-empty string tool_name",
            "Fix: provide a non-empty string tool_name.",
            "[MISSING_TOOL]",
        )
    tool_name = raw_tool.strip()
    tool_input = _extract_tool_input(payload)
    policy = _load_rig_hook_policy(rig)
    kind = _classify_tool_kind(tool_name)
    if kind == "unknown":
        return _handle_unknown_tool(rig, client, tool_name, policy[2])

    ctx = _HookEvalCtx(
        ws_root=rig.rig_dir.parent.resolve() if rig is not None else Path.cwd().resolve(),
        rig=rig,
        policy=policy,
        agent=os.environ.get("STIGMERIG_AGENT", ""),
        client=client,
        read_only=(kind == "read"),
    )
    if kind == "shell":
        return _dispatch_shell_hook(tool_input, ctx)
    return _dispatch_file_hook(tool_input, ctx)
