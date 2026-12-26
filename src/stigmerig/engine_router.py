"""STIGMERIG_ENGINE router defaulting safely to pure Python with live shadow support."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence

__all__ = [
    "NATIVE_SLICE_TASK_SUBCMDS",
    "FALLBACK_EXIT_CODES",
    "resolve_engine_mode",
    "resolve_rust_binary",
    "is_native_slice_argv",
    "is_scan_slice_argv",
    "dispatch_rust_or_shadow",
]

_VALID_MODES: frozenset[str] = frozenset({"python", "rust", "shadow"})
NATIVE_SLICE_TASK_SUBCMDS: frozenset[str] = frozenset({"list", "get", "claim", "review"})
FALLBACK_EXIT_CODES: frozenset[str] = frozenset({
    "TRAP_NONLINEAR_PATTERN",
    "PY_AST_PARITY_UNVERIFIED",
})
_MISSING_BIN_PAYLOAD: dict[str, Any] = {
    "ok": False,
    "code": "RUST_BIN_MISSING",
    "violated_invariant": "engine_binary_present",
    "remediation": "Set STIGMERIG_ENGINE=python or install a platform wheel",
}


def resolve_engine_mode() -> str:
    """Read STIGMERIG_ENGINE with safe pure-Python default."""
    raw = os.environ.get("STIGMERIG_ENGINE", "").strip().lower()
    if not raw:
        return "python"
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


def is_scan_slice_argv(raw_argv: Sequence[str]) -> bool:
    """Return True only for the five native v0.20.0 scan subcommands."""
    _, rest = _extract_rig_and_rest(raw_argv)
    if not rest:
        return False
    first = rest[0]
    second = rest[1] if len(rest) >= 2 else ""
    if first == "traps":
        return second == "scan"
    if first == "secrets":
        if second != "scan":
            return False
        blocked = any(
            a == "--git-history" or a.startswith("--git-history=") or a == "--staged"
            for a in rest[2:]
        )
        return not blocked
    if first == "health":
        return second in ("scan", "topology")
    if first == "gate":
        has_changed = "--changed" in rest[1:]
        has_unsupported = any(a in ("--full", "--staged", "--policy-check") for a in rest[1:])
        return has_changed and not has_unsupported
    return False


def is_native_slice_argv(raw_argv: Sequence[str]) -> bool:
    """Return True for commands implemented in the v0.19.0 or v0.20.0 native Rust slice."""
    if is_scan_slice_argv(raw_argv):
        return True
    _, rest = _extract_rig_and_rest(raw_argv)
    if not rest:
        return False
    first = rest[0]
    if first in ("--help", "-h"):
        return len(rest) == 1
    if first in ("guide", "refocus"):
        return True
    if first == "task" and len(rest) >= 2:
        return rest[1] in NATIVE_SLICE_TASK_SUBCMDS
    if first == "audit" and len(rest) >= 2:
        return rest[1] == "verify"
    return False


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


def _run_rust_direct(
    bin_cmd: Sequence[str],
    raw_argv: Sequence[str],
    rig_dir: Path,
    python_runner: Callable[[], int],
) -> int:
    is_scan = is_scan_slice_argv(raw_argv)
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        [*bin_cmd, *raw_argv],
        capture_output=is_scan,
        text=is_scan,
        encoding="utf-8" if is_scan else None,
        errors="replace" if is_scan else None,
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, rest = _extract_rig_and_rest(raw_argv)
    label = " ".join(rest[:2]) if rest else "unknown"
    _maybe_log_cold_cli(rig_dir, label, elapsed_ms)
    if is_scan:
        if proc.returncode == 2:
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


def _record_shadow_entry(rig_dir: Path, entry: dict[str, Any]) -> None:
    try:
        from stigmerig.safe_io import is_reparse_or_junction

        log_path = rig_dir / "engine_shadow.jsonl"
        if is_reparse_or_junction(rig_dir) or is_reparse_or_junction(log_path):
            return
        with log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except (OSError, ValueError) as exc:
        from stigmerig.result_types import log_suppressed_error

        log_suppressed_error("engine_router.shadow_log", exc)


def _run_python_captured(python_runner: Callable[[], int]) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        py_rc = int(python_runner())
    out = buf.getvalue()
    if out:
        sys.stdout.write(out)
    return py_rc, out


def _run_scan_shadow(
    bin_cmd: Sequence[str],
    raw_argv: Sequence[str],
    rig_dir: Path,
    python_runner: Callable[[], int],
) -> int:
    from stigmerig.engine_shadow import compare_command_outputs

    _, rest = _extract_rig_and_rest(raw_argv)
    py_rc, py_out = _run_python_captured(python_runner)
    rust_res = subprocess.run(
        [*bin_cmd, *raw_argv],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    if rust_res.returncode == 2:
        code = _parse_fallback_code(rust_res.stdout or "")
        if code is not None:
            _record_shadow_entry(rig_dir, {"argv": list(rest), "status": "fallback", "code": code})
            return py_rc
    py_res = subprocess.CompletedProcess(
        [sys.executable, "-m", "stigmerig", *raw_argv],
        py_rc,
        stdout=py_out,
        stderr="",
    )
    diff = compare_command_outputs(py_res, rust_res)
    if not diff.get("match"):
        _record_shadow_entry(rig_dir, {"argv": list(rest), "status": "mismatch", "diffs": diff.get("diffs", [])})
    return py_rc


def _run_shadow_mode(
    bin_cmd: Sequence[str] | None,
    raw_argv: Sequence[str],
    rig_dir: Path,
    python_runner: Callable[[], int],
) -> int:
    if bin_cmd is None:
        return int(python_runner())
    if is_scan_slice_argv(raw_argv):
        return _run_scan_shadow(bin_cmd, raw_argv, rig_dir, python_runner)
    if not (rig_dir / "queue.db").is_file():
        return int(python_runner())
    from stigmerig.engine_shadow import clone_rig_snapshot, compare_command_outputs

    _, rest = _extract_rig_and_rest(raw_argv)
    with tempfile.TemporaryDirectory(prefix="stigmerig-live-shadow-") as tmp:
        snap_rig = clone_rig_snapshot(rig_dir, Path(tmp) / ".stigmerig")
        py_rc, py_out = _run_python_captured(python_runner)
        rust_res = subprocess.run(
            [*bin_cmd, "--rig-dir", str(snap_rig), *rest],
            cwd=str(snap_rig.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        py_res = subprocess.CompletedProcess(
            [sys.executable, "-m", "stigmerig", *raw_argv],
            py_rc,
            stdout=py_out,
            stderr="",
        )
        diff = compare_command_outputs(py_res, rust_res, py_rig_path=str(rig_dir), rust_rig_path=str(snap_rig))
        if not diff.get("match"):
            _record_shadow_entry(rig_dir, {"argv": list(rest), "status": "mismatch", "diffs": diff.get("diffs", [])})
        return py_rc


def dispatch_rust_or_shadow(
    raw_argv: Sequence[str],
    python_runner: Callable[[], int],
) -> int | None:
    """Dispatch supported v0.19.0/v0.20.0 slice commands per STIGMERIG_ENGINE."""
    mode = resolve_engine_mode()
    if mode == "python":
        return None
    if mode not in _VALID_MODES:
        err = {"ok": False, "code": "INVALID_ENGINE", "engine": mode, "allowed": sorted(_VALID_MODES)}
        sys.stderr.write(json.dumps(err) + "\n")
        return 2
    if not is_native_slice_argv(raw_argv):
        return None
    rig_dir, _ = _extract_rig_and_rest(raw_argv)
    bin_cmd = resolve_rust_binary()
    if mode == "shadow":
        return _run_shadow_mode(bin_cmd, raw_argv, rig_dir, python_runner)
    if bin_cmd is None:
        sys.stdout.write(json.dumps(_MISSING_BIN_PAYLOAD) + "\n")
        return 2
    return _run_rust_direct(bin_cmd, raw_argv, rig_dir, python_runner)
