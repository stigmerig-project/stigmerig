"""Stdio JSON-RPC 2.0 MCP server wrapping typed StigmeRig CLI tools."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from typing import Any, Callable, Mapping, Optional, Sequence
import uuid

from stigmerig import __version__
from stigmerig.mcp_guard import (
    AirgapViolation,
    GuardConfig,
    load_guard_config,
    resolve_safe_repo_path,
    resolve_safe_rig_dir,
)
from stigmerig.mcp_tools import TOOL_SPECS, ToolSpec, build_argv, list_tool_definitions

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18")
MAX_OUTPUT_BYTES: int = 65536
MAX_INPUT_BYTES: int = 1048576


def negotiate_protocol_version(client_version: Optional[str]) -> str:
    """Echo supported MCP protocol version or return the newest supported version."""
    if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS:
        return client_version
    return SUPPORTED_PROTOCOL_VERSIONS[-1]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _truncate_output(text: str, limit_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Bound UTF-8 output size to limit_bytes without encoding huge payloads."""
    snippet = text if len(text) <= limit_bytes else text[: limit_bytes + 1]
    encoded = snippet.encode("utf-8", errors="replace")
    if len(encoded) <= limit_bytes and len(text) <= limit_bytes:
        return text
    clipped = encoded[:limit_bytes].decode("utf-8", errors="ignore")
    return clipped + "\n... [OUTPUT TRUNCATED AT 64KB]"


def _validate_tool_paths(
    config: GuardConfig,
    spec: ToolSpec,
    arguments: Mapping[str, Any],
    base_dir: Any,
) -> None:
    """Enforce repo-relative airgap containment on all path-typed tool arguments."""
    for field in spec.path_fields:
        val = arguments.get(field)
        if val is not None:
            if not isinstance(val, str):
                raise ValueError(f"Path argument '{field}' must be a string")
            resolve_safe_repo_path(config, val, base_dir=base_dir)
    for field in spec.list_path_fields:
        val = arguments.get(field)
        if val is None:
            continue
        if not isinstance(val, (str, list, tuple)):
            raise ValueError(f"Path argument '{field}' must be a string or list of strings")
        items = [val] if isinstance(val, str) else list(val)
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"Path argument '{field}' entries must be strings")
            resolve_safe_repo_path(config, item, base_dir=base_dir)


_INPROCESS_TOOLS: frozenset[str] = frozenset({
    "stigmerig_guide",
    "stigmerig_plan_phases",
    "stigmerig_plan_advance",
    "stigmerig_task_create",
    "stigmerig_task_list",
    "stigmerig_task_get",
    "stigmerig_task_claim",
    "stigmerig_task_review",
    "stigmerig_task_approve",
    "stigmerig_task_done",
    "stigmerig_task_fail",
    "stigmerig_audit_log",
    "stigmerig_board_sync",
})


def _format_tool_output(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    """Convert subprocess output and exit code into an MCP CallToolResult."""
    stdout_text = (proc.stdout or "").strip()
    stderr_text = (proc.stderr or "").strip()
    parts = [part for part in (stdout_text, stderr_text) if part]
    body = "\n".join(parts) if parts else f"(no output; exit code {proc.returncode})"
    if proc.returncode != 0:
        body = f"Exit code {proc.returncode}\n{body}"
    return {
        "content": [{"type": "text", "text": _truncate_output(body)}],
        "isError": proc.returncode != 0,
    }


def _format_inproc_result(rc: int, body: str) -> dict[str, Any]:
    text = body.strip() or f"(no output; exit code {rc})"
    if rc != 0:
        text = f"Exit code {rc}\n{text}"
    return {"content": [{"type": "text", "text": _truncate_output(text)}], "isError": rc != 0}


def _as_str_list(val: Any) -> Optional[list[str]]:
    if val is None:
        return None
    return [val] if isinstance(val, str) else list(val)


def _open_initialized_rig(resolved_rig: Path) -> Any:
    from stigmerig.db import StigmeRigDB

    rig = StigmeRigDB(rig_dir=resolved_rig)
    missing = [n for n, p in (("queue.db", rig.queue_db_path), ("audit.db", rig.audit_db_path)) if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"Uninitialized StigmeRig directory {rig.rig_dir} (missing {', '.join(missing)}); run 'stigmerig init'")
    return rig


def _inproc_stateless(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    if tool_name == "stigmerig_guide":
        from stigmerig.guide import render_guide

        return 0, render_guide(rig_dir=resolved_rig, tier=arguments.get("tier") or "L1", topic=arguments.get("topic"), as_json=True)
    from stigmerig.plan import discover_plan_phases

    plan_arg = str(arguments["plan"])
    phases = discover_plan_phases(resolved_rig.parent / plan_arg)
    return 0, json.dumps({"ok": True, "plan": plan_arg, "phases": phases}, indent=2)


def _inproc_task_basic(tool_name: str, arguments: Mapping[str, Any], rig: Any) -> Optional[tuple[int, str]]:
    if tool_name == "stigmerig_task_create":
        task = rig.create_task(
            task_id=arguments["id"], title=arguments["title"], parent_id=arguments.get("parent"),
            tags=arguments.get("tags"), author=arguments.get("author"),
            archetype=arguments.get("archetype") or "diff_synthesizer", priority=arguments.get("priority", 100),
        )
        return 0, json.dumps(task, indent=2)
    if tool_name == "stigmerig_task_list":
        status = arguments.get("status")
        tasks = rig.list_tasks(status=status, parent_id=arguments.get("parent"), active_only=(status is None))
        return 0, json.dumps(tasks, indent=2)
    if tool_name == "stigmerig_task_get":
        task = rig.get_task(arguments["id"])
        if not task:
            return 1, f"[ERROR] Task {arguments['id']} not found"
        out = dict(task)
        if rubric := rig.get_high_friction_rubric(task):
            out["high_friction_rubric"] = list(rubric)
        return 0, json.dumps(out, indent=2)
    if tool_name == "stigmerig_task_claim":
        tid, agent = arguments["id"], arguments["agent"]
        ok = rig.claim_task(task_id=tid, agent=agent, ttl_seconds=int(arguments.get("ttl") or 1800))
        if not ok:
            from stigmerig.cli_dispatch import _claim_failure_reason

            return 1, f"[ERROR] Failed to claim task {tid}: {_claim_failure_reason(rig, tid, agent)}"
        payload: dict[str, Any] = {"ok": True, "task_id": tid, "claimed_by": agent}
        if rubric := rig.get_high_friction_rubric(rig.get_task(tid) or {}):
            payload["high_friction_rubric"] = list(rubric)
        return 0, json.dumps(payload, indent=2)
    if tool_name == "stigmerig_task_fail":
        ok = rig.fail_task(task_id=arguments["id"], agent=arguments["agent"], reason=arguments["reason"])
        if not ok:
            return 1, f"[ERROR] Failed to mark task {arguments['id']} blocked"
        if friction := arguments.get("friction"):
            rig.record_friction(arguments["id"], arguments["agent"], "fail", [friction])
        return 0, f"Task {arguments['id']} marked blocked: {arguments['reason']}"
    return None


def _inproc_task_review(tool_name: str, arguments: Mapping[str, Any], rig: Any, session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import detect_git_diff_metrics, detect_git_touched_paths

    tid = arguments["id"]
    touched = _as_str_list(arguments.get("touched"))
    merged_touched = list(dict.fromkeys([*(touched or ()), *detect_git_touched_paths(rig.rig_dir, tid)])) or None
    evidence = _as_str_list(arguments.get("evidence"))
    check_health = bool(arguments.get("check_code_health", False))
    if tool_name == "stigmerig_task_review":
        diff_metrics = detect_git_diff_metrics(rig.rig_dir, tid)
        ok, msg = rig.submit_for_review(
            task_id=tid, agent=arguments["agent"], summary=arguments["summary"],
            verification_cmd=arguments.get("verification_cmd"), evidence_paths=evidence,
            diff_metrics=diff_metrics, touched_paths=merged_touched, check_code_health=check_health,
        )
        if not ok:
            return 1, f"[ERROR] Failed to submit task {tid} for review: {msg}"
        return 0, json.dumps({"ok": True, "task_id": tid, "message": msg}, indent=2)
    follow_ups = _as_str_list(arguments.get("follow_up"))
    fu_ids: list[str] = []
    if tool_name == "stigmerig_task_approve":
        ok, msg = rig.approve_review(
            task_id=tid, verifier=arguments["verifier"], session_id=session_id,
            evidence_paths=evidence, touched_paths=merged_touched, follow_ups=follow_ups,
            follow_up_ids_out=fu_ids, check_code_health=check_health,
        )
    else:
        ok, msg = rig.complete_task(
            task_id=tid, agent=arguments["agent"], verifier=arguments.get("verifier"),
            session_id=session_id, evidence_paths=evidence, touched_paths=merged_touched,
            follow_ups=follow_ups, follow_up_ids_out=fu_ids,
            diff_metrics=detect_git_diff_metrics(rig.rig_dir, tid), check_code_health=check_health,
        )
    if not ok:
        return 1, f"[ERROR] Failed task {tid}: {msg}"
    res: dict[str, Any] = {"ok": True, "task_id": tid, "message": msg, "next_workflow_step": rig.get_next_workflow_step(tid)}
    if fu_ids:
        res["follow_up_ids"] = fu_ids
    return 0, json.dumps(res, indent=2)


def _inproc_misc(tool_name: str, arguments: Mapping[str, Any], rig: Any, resolved_rig: Path) -> tuple[int, str]:
    if tool_name == "stigmerig_plan_advance":
        from stigmerig.plan import advance_plan_phase

        res = advance_plan_phase(
            rig=rig, epic_id=arguments["epic"], plan_path=str(resolved_rig.parent / arguments["plan"]),
            phase_override=arguments.get("phase"), dry_run=bool(arguments.get("dry_run", False)),
            author=arguments.get("author") or "stigmerig",
        )
        return (0 if res.get("ok") else 1), json.dumps(res, indent=2)
    if tool_name == "stigmerig_audit_log":
        entry_hash = rig.log_audit(
            task_id=arguments["task"], action=arguments["action"], agent=arguments["agent"],
            verification_status=arguments["status"], payload=arguments.get("payload") or "",
        )
        return 0, f"Logged audit entry: {entry_hash}"
    return 0, f"Board synchronized: {rig.sync_board()}"


def _dispatch_inprocess(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path, session_id: str) -> dict[str, Any]:
    try:
        if tool_name in ("stigmerig_guide", "stigmerig_plan_phases"):
            rc, body = _inproc_stateless(tool_name, arguments, resolved_rig)
            return _format_inproc_result(rc, body)
        rig = _open_initialized_rig(resolved_rig)
        if (basic := _inproc_task_basic(tool_name, arguments, rig)) is not None:
            return _format_inproc_result(*basic)
        if tool_name in ("stigmerig_task_review", "stigmerig_task_approve", "stigmerig_task_done"):
            return _format_inproc_result(*_inproc_task_review(tool_name, arguments, rig, session_id))
        return _format_inproc_result(*_inproc_misc(tool_name, arguments, rig, resolved_rig))
    except Exception as exc:
        return _format_inproc_result(1, f"[ERROR] {exc}")


def _run_bounded_popen(
    argv: list[str],
    cwd: Path,
    timeout: int,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Execute subprocess via Popen and cap buffered output bytes incrementally."""
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        env=env,
    )
    chunks: list[bytes] = []
    collected = 0

    def _drain() -> None:
        nonlocal collected
        assert proc.stdout is not None
        while True:
            buf = proc.stdout.read(8192)
            if not buf:
                break
            keep = max(0, (MAX_OUTPUT_BYTES + 1) - collected)
            if keep > 0:
                chunks.append(buf[:keep])
                collected += min(len(buf), keep)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        reader.join(timeout=1.0)
        raise
    reader.join(timeout=2.0)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(argv, rc, stdout=text, stderr="")


def _run_subprocess_tool(
    req_id: Any,
    argv: list[str],
    cwd: Path,
    timeout: int,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]],
) -> dict[str, Any]:
    env = {**os.environ, "PYTHONUTF8": "1"}
    try:
        if runner is not None:
            proc = runner(
                argv, cwd=str(cwd), capture_output=True, text=True,
                encoding="utf-8", errors="replace", shell=False, timeout=timeout, env=env,
            )
        else:
            proc = _run_bounded_popen(argv, cwd, timeout, env)
    except subprocess.TimeoutExpired:
        return _jsonrpc_result(req_id, {"content": [{"type": "text", "text": f"Command timed out after {timeout}s"}], "isError": True})
    return _jsonrpc_result(req_id, _format_tool_output(proc))


def _execute_tool_call(
    req_id: Any,
    params: Any,
    config: GuardConfig,
    *,
    session_id: str,
    default_timeout: int,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]],
) -> dict[str, Any]:
    """Validate, contain, and run a single typed MCP tools/call request."""
    if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
        return _jsonrpc_error(req_id, -32602, "tools/call requires string 'name'")
    tool_name = params["name"]
    spec = TOOL_SPECS.get(tool_name)
    if spec is None:
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        return _jsonrpc_error(req_id, -32602, "tools/call 'arguments' must be an object")

    raw_rig = arguments.get("rig_dir", ".stigmerig")
    if not isinstance(raw_rig, str):
        return _jsonrpc_error(req_id, -32602, "'rig_dir' must be a string")

    try:
        resolved_rig = resolve_safe_rig_dir(config, raw_rig)
        _validate_tool_paths(config, spec, arguments, resolved_rig.parent)
        argv = build_argv(tool_name, arguments, resolved_rig, session_id=session_id)
    except AirgapViolation as exc:
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return _jsonrpc_error(req_id, -32602, str(exc))

    if runner is None and tool_name in _INPROCESS_TOOLS:
        return _jsonrpc_result(req_id, _dispatch_inprocess(tool_name, arguments, resolved_rig, session_id))
    return _run_subprocess_tool(req_id, argv, resolved_rig.parent, max(default_timeout, spec.timeout_sec), runner)


def handle_jsonrpc_message(
    raw_line: str,
    config: GuardConfig,
    *,
    session_id: str,
    default_timeout: int = 30,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
) -> Optional[dict[str, Any]]:
    """Parse and dispatch one JSON-RPC 2.0 request line; return None for notifications."""
    try:
        msg = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")
    except RecursionError:
        return _jsonrpc_error(None, -32600, "JSON nesting depth exceeded")

    if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        req_id = msg.get("id") if isinstance(msg, Mapping) else None
        return _jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request")

    method = msg["method"]
    if "id" not in msg:
        return None
    req_id = msg["id"]

    if method == "initialize":
        params = msg.get("params")
        client_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": negotiate_protocol_version(client_ver),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "stigmerig", "version": __version__},
            },
        )
    if method == "ping":
        return _jsonrpc_result(req_id, {})
    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": list_tool_definitions()})
    if method == "tools/call":
        return _execute_tool_call(
            req_id,
            msg.get("params"),
            config,
            session_id=session_id,
            default_timeout=default_timeout,
            runner=runner,
        )
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _read_bounded_line(in_stream: Any, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool]:
    """Read one stdio line up to max_bytes, draining oversized lines to newline or EOF."""
    raw = in_stream.readline(max_bytes + 1)
    if raw == "":
        return "", False
    if len(raw) <= max_bytes:
        return raw, False
    if not raw.endswith("\n"):
        while True:
            chunk = in_stream.readline(max_bytes)
            if not chunk or chunk.endswith("\n"):
                break
    return "", True


def run_stdio_server(
    config: GuardConfig,
    *,
    default_timeout: int = 30,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP loop over stdio until EOF."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    if stdin is None and hasattr(in_stream, "reconfigure"):
        in_stream.reconfigure(encoding="utf-8")
    if stdout is None and hasattr(out_stream, "reconfigure"):
        out_stream.reconfigure(encoding="utf-8")

    session_id = f"mcp-{uuid.uuid4().hex[:12]}"
    while True:
        raw_line, oversized = _read_bounded_line(in_stream)
        if oversized:
            err_resp = _jsonrpc_error(None, -32600, "Request exceeds maximum line size")
            out_stream.write(json.dumps(err_resp, separators=(",", ":")) + "\n")
            out_stream.flush()
            continue
        if raw_line == "":
            break
        if not raw_line.strip():
            continue
        try:
            response = handle_jsonrpc_message(
                raw_line,
                config,
                session_id=session_id,
                default_timeout=default_timeout,
            )
        except Exception as exc:  # pragma: no cover - defensive loop guard
            print(f"[stigmerig-mcp] Internal error: {exc}", file=err_stream, flush=True)
            continue
        if response is not None:
            out_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0


def run_mcp_command(args: argparse.Namespace) -> int:
    """Entry point invoked by `stigmerig mcp` CLI subcommand."""
    root = getattr(args, "root", ".")
    allow_rigs = getattr(args, "allow_rig", None) or ()
    timeout = int(getattr(args, "timeout", 30))
    if timeout <= 0:
        raise ValueError("--timeout must be a positive integer")
    config = load_guard_config(root, allow_rigs=allow_rigs)
    return run_stdio_server(config, default_timeout=timeout)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Standalone CLI entry point for `python -m stigmerig.mcp_server`."""
    parser = argparse.ArgumentParser(prog="stigmerig-mcp", description="StigmeRig stdio MCP server")
    parser.add_argument("--root", default=".", help="Containment root directory")
    parser.add_argument("--allow-rig", action="append", default=None, help="Repeatable allowed relative rig_dir")
    parser.add_argument("--timeout", type=int, default=30, help="Default subprocess timeout in seconds")
    args = parser.parse_args(argv)
    return run_mcp_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
