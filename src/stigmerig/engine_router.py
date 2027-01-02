"""STIGMERIG_ENGINE router defaulting to native Rust with pure-Python fallback."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Sequence

__all__ = [
    "NATIVE_SLICE_TASK_SUBCMDS",
    "FALLBACK_EXIT_CODES",
    "resolve_engine_mode",
    "resolve_rust_binary",
    "is_native_slice_argv",
    "is_scan_slice_argv",
    "dispatch_rust_or_python",
    "dispatch_rust_or_shadow",
]

_VALID_MODES: frozenset[str] = frozenset({"python", "rust"})
NATIVE_SLICE_TASK_SUBCMDS: frozenset[str] = frozenset({"list", "get", "claim", "review"})
FALLBACK_EXIT_CODES: frozenset[str] = frozenset({
    "TRAP_NONLINEAR_PATTERN",
    "PY_AST_PARITY_UNVERIFIED",
})
_MISSING_BIN_PAYLOAD: dict[str, Any] = {
    "ok": False,
    "code": "RUST_BIN_MISSING",
    "violated_invariant": "engine_binary_present",
    "remediation": "Set STIGMERIG_ENGINE=python, install a platform wheel, or build from sdist with cargo/maturin",
}

_TRAPS_SCAN_BOOL: frozenset[str] = frozenset({"--json", "--strict-dfa"})
_TRAPS_SCAN_VAL: frozenset[str] = frozenset({"--root"})
_SECRETS_SCAN_BOOL: frozenset[str] = frozenset({"--entropy", "--allow-large-root", "--json"})
_SECRETS_SCAN_VAL: frozenset[str] = frozenset({"--root", "--max-files"})
_SECRETS_SCAN_MULTI: frozenset[str] = frozenset({"--paths"})
_HEALTH_SCAN_BOOL: frozenset[str] = frozenset({"--json"})
_HEALTH_SCAN_VAL: frozenset[str] = frozenset({"--root", "--max-loc", "--max-cc", "--max-params", "--min-clone-stmts"})
_HEALTH_TOPO_BOOL: frozenset[str] = frozenset({"--include-lazy-imports", "--fail-on-cycles", "--json"})
_HEALTH_TOPO_VAL: frozenset[str] = frozenset({"--root", "--max-fan-in"})
_GATE_BOOL: frozenset[str] = frozenset({"--changed", "--no-cache", "--entropy", "--strict-dfa", "--json"})
_GATE_VAL: frozenset[str] = frozenset({"--task-id"})
_GUIDE_BOOL: frozenset[str] = frozenset({"--json"})
_GUIDE_VAL: frozenset[str] = frozenset({"--tier"})
_REFOCUS_BOOL: frozenset[str] = frozenset({"--no-git", "--json", "--allow-personal"})
_REFOCUS_VAL: frozenset[str] = frozenset({"--task"})
_TASK_LIST_BOOL: frozenset[str] = frozenset({"--all", "--json", "--raw", "--compact"})
_TASK_LIST_VAL: frozenset[str] = frozenset({"--status", "--parent", "--team"})
_TASK_CLAIM_BOOL: frozenset[str] = frozenset({"--force-backpressure", "--json"})
_TASK_CLAIM_VAL: frozenset[str] = frozenset({"--id", "--agent", "--ttl"})
_TASK_CLAIM_REPEAT: frozenset[str] = frozenset({"--paths"})
_TASK_REVIEW_VAL: frozenset[str] = frozenset({"--id", "--agent", "--summary"})
_HOOK_PRETOOL_BOOL: frozenset[str] = frozenset({"--json"})
_HOOK_PRETOOL_VAL: frozenset[str] = frozenset({"--client"})


def resolve_engine_mode() -> str:
    """Read STIGMERIG_ENGINE defaulting to native Rust when unset or empty."""
    raw = os.environ.get("STIGMERIG_ENGINE", "").strip().lower()
    if not raw:
        return "rust"
    return raw


def _split_bin_command(raw: str) -> list[str]:
    text = raw.strip()
    if Path(text).is_file():
        return [text]
    return shlex.split(text, posix=(os.name != "nt"))


def resolve_rust_binary() -> list[str] | None:
    """Resolve stigmerig-cli via STIGMERIG_BIN, PATH, or package-bundled _bin directory."""
    env_bin = os.environ.get("STIGMERIG_BIN", "").strip()
    if env_bin:
        parts = _split_bin_command(env_bin)
        if not parts:
            return None
        if Path(parts[0]).is_file() or shutil.which(parts[0]):
            return parts
        return None
    on_path = shutil.which("stigmerig-cli")
    if on_path:
        return [on_path]
    exe_name = "stigmerig-cli.exe" if os.name == "nt" else "stigmerig-cli"
    bundled = Path(__file__).resolve().parent / "_bin" / exe_name
    return [str(bundled)] if bundled.is_file() else None


def _extract_rig_and_rest(raw_argv: Sequence[str]) -> tuple[Path, list[str]]:
    rig_dir = Path(os.environ.get("STIGMERIG_ROOT") or ".stigmerig")
    rest: list[str] = []
    idx = 0
    while idx < len(raw_argv):
        tok = raw_argv[idx]
        if tok == "--rig-dir" and idx + 1 < len(raw_argv):
            rig_dir = Path(raw_argv[idx + 1])
            idx += 2
            continue
        if tok.startswith("--rig-dir="):
            rig_dir = Path(tok.split("=", 1)[1])
            idx += 1
            continue
        rest.append(tok)
        idx += 1
    return rig_dir, rest


def _consume_multi_values(args: Sequence[str], start: int) -> int:
    idx = start
    while idx < len(args) and not args[idx].startswith("-"):
        idx += 1
    return idx


def _parse_allowed_flags(
    args: Sequence[str],
    bool_flags: frozenset[str],
    value_flags: frozenset[str] = frozenset(),
    multi_flags: frozenset[str] = frozenset(),
    repeat_flags: frozenset[str] = frozenset(),
) -> tuple[set[str], dict[str, str]] | None:
    """Validate argv tokens against strict flag allowlists; return None on mismatch."""
    seen: set[str] = set()
    values: dict[str, str] = {}
    all_val_flags = value_flags | multi_flags | repeat_flags
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in bool_flags:
            seen.add(tok)
            idx += 1
            continue
        if tok in value_flags or tok in repeat_flags:
            if (tok in value_flags and tok in seen) or idx + 1 >= len(args):
                return None
            seen.add(tok)
            values[tok] = args[idx + 1]
            idx += 2
            continue
        if tok in multi_flags:
            end = _consume_multi_values(args, idx + 1)
            if end == idx + 1:
                return None
            seen.add(tok)
            idx = end
            continue
        flag, sep, val = tok.partition("=")
        if not sep or flag not in all_val_flags or (flag in value_flags and flag in seen):
            return None
        seen.add(flag)
        values[flag] = val
        idx += 1
    return seen, values


def _is_scan_slice_rest(rest: Sequence[str]) -> bool:
    if not rest:
        return False
    first = rest[0]
    second = rest[1] if len(rest) >= 2 else ""
    if first == "traps" and second == "scan":
        parsed = _parse_allowed_flags(rest[2:], _TRAPS_SCAN_BOOL, _TRAPS_SCAN_VAL)
        return parsed is not None and "--json" in parsed[0]
    if first == "secrets" and second == "scan":
        return _parse_allowed_flags(rest[2:], _SECRETS_SCAN_BOOL, _SECRETS_SCAN_VAL, _SECRETS_SCAN_MULTI) is not None
    if first == "health" and second == "scan":
        return _parse_allowed_flags(rest[2:], _HEALTH_SCAN_BOOL, _HEALTH_SCAN_VAL) is not None
    if first == "health" and second == "topology":
        return _parse_allowed_flags(rest[2:], _HEALTH_TOPO_BOOL, _HEALTH_TOPO_VAL) is not None
    if first == "gate":
        parsed = _parse_allowed_flags(rest[1:], _GATE_BOOL, _GATE_VAL)
        return parsed is not None and "--changed" in parsed[0]
    return False


def is_scan_slice_argv(raw_argv: Sequence[str]) -> bool:
    """Return True only for native scan subcommands with Rust-supported flags."""
    _, rest = _extract_rig_and_rest(raw_argv)
    return _is_scan_slice_rest(rest)


def _is_native_task_argv(sub: str, tail: Sequence[str]) -> bool:
    if sub == "list":
        parsed = _parse_allowed_flags(tail, _TASK_LIST_BOOL, _TASK_LIST_VAL)
        return parsed is not None and parsed[1].get("--status") != "waiting_human"
    if sub == "get":
        parsed = _parse_allowed_flags(tail, frozenset(), frozenset({"--id"}))
        return parsed is not None and parsed[0] == {"--id"} and len(tail) in (1, 2)
    if sub == "claim":
        parsed = _parse_allowed_flags(tail, _TASK_CLAIM_BOOL, _TASK_CLAIM_VAL, repeat_flags=_TASK_CLAIM_REPEAT)
        return parsed is not None and {"--id", "--agent"}.issubset(parsed[0])
    if sub == "review":
        return _parse_allowed_flags(tail, frozenset(), _TASK_REVIEW_VAL) is not None
    return False


def _is_native_audit_or_hook_argv(rest: Sequence[str]) -> bool:
    if len(rest) < 2:
        return False
    first, second = rest[0], rest[1]
    if first == "audit" and second == "verify":
        return len(rest) == 2 or (len(rest) == 3 and rest[2] == "--json")
    if first == "hook" and second == "pre-tool":
        return _parse_allowed_flags(rest[2:], _HOOK_PRETOOL_BOOL, _HOOK_PRETOOL_VAL) is not None
    return False


def _is_native_core_argv(rest: Sequence[str]) -> bool:
    first = rest[0]
    if first in ("--help", "-h"):
        return len(rest) == 1
    if first == "guide":
        parsed = _parse_allowed_flags(rest[1:], _GUIDE_BOOL, _GUIDE_VAL)
        return parsed is not None and parsed[1].get("--tier", "L1") == "L1"
    if first == "refocus":
        parsed = _parse_allowed_flags(rest[1:], _REFOCUS_BOOL, _REFOCUS_VAL)
        return parsed is not None and ("--no-git" in parsed[0] or "--task" in parsed[0])
    if first == "task" and len(rest) >= 2:
        return _is_native_task_argv(rest[1], rest[2:])
    return _is_native_audit_or_hook_argv(rest)


def is_native_slice_argv(raw_argv: Sequence[str]) -> bool:
    """Return True only for commands and flag subsets implemented in the native Rust slice."""
    _, rest = _extract_rig_and_rest(raw_argv)
    if _is_scan_slice_rest(rest):
        return True
    if not rest:
        return False
    return _is_native_core_argv(rest)


def _parse_fallback_code(stdout_text: str) -> str | None:
    """Extract JSON fallback code strictly when stdout parses as a JSON object."""
    stripped = (stdout_text or "").strip()
    if not stripped.startswith("{"):
        return None
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None
    code = payload.get("code")
    return code if isinstance(code, str) and code in FALLBACK_EXIT_CODES else None


def _maybe_log_cold_cli(rig_dir: Path, cmd_label: str, elapsed_ms: float) -> None:
    if os.environ.get("STIGMERIG_ENGINE_TELEMETRY") != "1":
        return
    try:
        from stigmerig.engine_telemetry import record_invocation

        record_invocation(rig_dir, "cold_cli", cmd_label, elapsed_ms)
    except (OSError, ValueError) as exc:
        from stigmerig.result_types import log_suppressed_error

        log_suppressed_error("engine_router.cold_telemetry", exc)


def _is_refocus_task_argv(raw_argv: Sequence[str]) -> bool:
    _, rest = _extract_rig_and_rest(raw_argv)
    return bool(rest) and rest[0] == "refocus" and any(t == "--task" or t.startswith("--task=") for t in rest[1:])


def _is_self_python_dispatch(bin_cmd: Sequence[str]) -> bool:
    for idx in range(len(bin_cmd) - 1):
        if bin_cmd[idx] == "-m" and bin_cmd[idx + 1] in ("stigmerig", "stigmerig.cli"):
            return True
    return False


def _run_rust_direct(
    bin_cmd: Sequence[str],
    raw_argv: Sequence[str],
    rig_dir: Path,
    python_runner: Callable[[], int],
) -> int:
    is_scan = is_scan_slice_argv(raw_argv)
    do_capture = is_scan or _is_refocus_task_argv(raw_argv)
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        [*bin_cmd, *raw_argv],
        capture_output=do_capture,
        text=do_capture,
        encoding="utf-8" if do_capture else None,
        errors="replace" if do_capture else None,
        env={**os.environ, "_STIGMERIG_ENGINE_DISPATCH": "1"},
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, rest = _extract_rig_and_rest(raw_argv)
    label = " ".join(rest[:2]) if rest else "unknown"
    _maybe_log_cold_cli(rig_dir, label, elapsed_ms)
    if do_capture:
        if is_scan and proc.returncode == 2:
            code = _parse_fallback_code(proc.stdout or "")
            strict_dfa = "--strict-dfa" in raw_argv
            if code == "PY_AST_PARITY_UNVERIFIED" or (
                code == "TRAP_NONLINEAR_PATTERN" and not strict_dfa
            ):
                sys.stderr.write(f"[stigmerig] fallback to python ({code})\n")
                return int(python_runner())
        if proc.stdout:
            sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
    return int(proc.returncode)


def dispatch_rust_or_python(
    raw_argv: Sequence[str],
    python_runner: Callable[[], int],
) -> int | None:
    """Dispatch supported native-slice commands to Rust, or return None for Python."""
    mode = resolve_engine_mode()
    if mode == "python":
        return None
    if mode not in _VALID_MODES:
        err = {"ok": False, "code": "INVALID_ENGINE", "engine": mode, "allowed": sorted(_VALID_MODES)}
        sys.stderr.write(json.dumps(err) + "\n")
        return 2
    if not is_native_slice_argv(raw_argv):
        return None
    rig_dir, rest = _extract_rig_and_rest(raw_argv)
    bin_cmd = resolve_rust_binary()
    if bin_cmd is None:
        if rest in (["--help"], ["-h"]):
            sys.stderr.write("[stigmerig] native binary missing; falling back to Python --help\n")
            return int(python_runner())
        sys.stdout.write(json.dumps(_MISSING_BIN_PAYLOAD) + "\n")
        return 2
    if _is_self_python_dispatch(bin_cmd) or os.environ.get("_STIGMERIG_ENGINE_DISPATCH") == "1":
        return None
    return _run_rust_direct(bin_cmd, raw_argv, rig_dir, python_runner)


def dispatch_rust_or_shadow(
    raw_argv: Sequence[str],
    python_runner: Callable[[], int],
) -> int | None:
    """Compatibility alias forwarding to dispatch_rust_or_python."""
    return dispatch_rust_or_python(raw_argv, python_runner)
