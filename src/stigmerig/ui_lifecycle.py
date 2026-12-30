"""Clean-room UI lifecycle management: --ensure, --hook, status, and stop."""

from __future__ import annotations

from stigmerig.result_types import log_suppressed_error

import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from typing import Any, Optional, Sequence

DEFAULT_PORT = 8765
_PORT_BASE = 8700
_PORT_SPAN = 300
_PORT_PROBES = 16
_LOCK_STALE_SECS = 10.0
_DETACHED_FLAGS = 0x08000000 | 0x00000008 | 0x00000200


def _read_ui_port_from_rig(rig_dir: Path) -> int:
    cfg_path = rig_dir / "rig.json"
    if not cfg_path.is_file():
        return DEFAULT_PORT
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        raw = read_regular_nonlink_json(cfg_path)
        ui_cfg = raw.get("ui") if isinstance(raw, dict) else None
        port = ui_cfg.get("port") if isinstance(ui_cfg, dict) else None
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            return port
    except (OSError, ValueError) as exc:
        log_suppressed_error("ui_lifecycle.read_port", exc)
    return DEFAULT_PORT


def _check_sentinel_guard(rig_dir: Path, allow_sentinel: bool) -> Optional[str]:
    if allow_sentinel:
        return None
    sentinels = ("DO_NOT_READ_UNLESS_REQUESTED.md",)
    for parent in (rig_dir, rig_dir.parent):
        if parent.is_dir():
            for name in sentinels:
                if (parent / name).exists():
                    return f"Refusing UI startup in sentinel-guarded directory: {parent / name}"
    return None


def _read_bounded_stdin_json(is_hook: bool, timeout_sec: float = 0.15) -> dict[str, Any]:
    if not is_hook or sys.stdin is None or sys.stdin.isatty():
        return {}
    import threading

    buf: list[str] = []

    def _reader() -> None:
        try:
            buf.append(sys.stdin.read(65536))
        except OSError as exc:
            log_suppressed_error("ui_lifecycle.drain_stdin", exc)

    thr = threading.Thread(target=_reader, daemon=True)
    thr.start()
    thr.join(timeout=timeout_sec)
    raw = buf[0] if buf else ""
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def resolve_hook_rig_dir(explicit_rig: Optional[str], stdin_data: dict[str, Any]) -> Path:
    """Resolve target .stigmerig directory from --rig-dir, stdin workspacePaths/cwd, or cwd."""
    if explicit_rig:
        return Path(explicit_rig).resolve()
    env_root = os.environ.get("STIGMERIG_ROOT")
    if env_root:
        return Path(env_root).resolve()
    ws_paths = stdin_data.get("workspacePaths")
    if isinstance(ws_paths, list) and ws_paths and isinstance(ws_paths[0], str) and ws_paths[0].strip():
        return (Path(ws_paths[0].strip()) / ".stigmerig").resolve()
    hook_cwd = stdin_data.get("cwd")
    if isinstance(hook_cwd, str) and hook_cwd.strip():
        return (Path(hook_cwd.strip()) / ".stigmerig").resolve()
    return (Path.cwd() / ".stigmerig").resolve()


def _recv_bounded_http(sock: socket.socket, deadline: float, max_bytes: int = 65536) -> Optional[bytes]:
    """Read HTTP socket payload up to max_bytes within monotonic deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return None
        sock.settimeout(remaining)
        buf = sock.recv(4096)
        if not buf:
            return b"".join(chunks)
        total += len(buf)
        if total > max_bytes:
            return None
        chunks.append(buf)


def _probe_health_socket(port: int, timeout: float = 0.35) -> Optional[dict[str, Any]]:
    """Probe 127.0.0.1:<port>/api/health using raw socket with size and deadline caps."""
    deadline = time.monotonic() + max(0.05, float(timeout))
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            req = f"GET /api/health HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            sock.sendall(req.encode("ascii"))
            raw = _recv_bounded_http(sock, deadline, max_bytes=65536)
    except OSError:
        return None
    if raw is None:
        return None
    sep = raw.find(b"\r\n\r\n")
    if sep == -1:
        return None
    try:
        payload = json.loads(raw[sep + 4 :].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict) and payload.get("ok") is True and payload.get("app") == "stigmerig-ui":
        return payload
    return None


def _post_shutdown_socket(port: int, control_token: str, timeout: float = 1.0) -> bool:
    """Send authenticated POST /api/shutdown over raw loopback socket."""
    origin = f"http://127.0.0.1:{port}"
    req = (
        f"POST /api/shutdown HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n"
        f"Origin: {origin}\r\nContent-Type: application/json\r\n"
        f"X-Control-Token: {control_token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    )
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(req.encode("ascii"))
            resp = sock.recv(1024)
        return b"200" in resp.splitlines()[0] if resp else False
    except OSError:
        return False


def _read_state_file(rig_dir: Path) -> Optional[dict[str, Any]]:
    state_path = rig_dir / "ui.json"
    if not state_path.is_file():
        return None
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        data = read_regular_nonlink_json(state_path)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_state_file_atomic(rig_dir: Path, payload: dict[str, Any]) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    state_path = rig_dir / "ui.json"
    fd, tmp_name = tempfile.mkstemp(prefix=f".ui.{os.getpid()}.", suffix=".tmp", dir=str(rig_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
        os.replace(tmp_name, state_path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return state_path


def _acquire_ui_lock(rig_dir: Path) -> Optional[int]:
    rig_dir.mkdir(parents=True, exist_ok=True)
    lock_path = rig_dir / "ui.lock"
    for _ in range(20):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(fd, str(os.getpid()).encode("ascii"))
            return fd
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > _LOCK_STALE_SECS:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError as exc:
                log_suppressed_error("ui_lifecycle.lock_probe", exc)
            time.sleep(0.05)
    return None


def _release_ui_lock(rig_dir: Path, fd: Optional[int]) -> None:
    if fd is not None:
        try:
            os.close(fd)
        except OSError as exc:
            log_suppressed_error("ui_lifecycle.lock_fd_close", exc)
    try:
        (rig_dir / "ui.lock").unlink(missing_ok=True)
    except OSError as exc:
        log_suppressed_error("ui_lifecycle.lock_unlink", exc)


def _is_port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.15)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def _select_available_port(rig_dir: Path, preferred: Optional[int], allow_fallback: bool) -> Optional[int]:
    base_port = preferred if preferred is not None else _read_ui_port_from_rig(rig_dir)
    if _is_port_free(base_port):
        return base_port
    if preferred is not None and not allow_fallback:
        return None
    seed = int.from_bytes(hashlib.sha256(str(rig_dir).encode("utf-8")).digest()[:2], "big") % _PORT_SPAN
    for offset in range(_PORT_PROBES):
        cand = _PORT_BASE + ((seed + offset) % _PORT_SPAN)
        if _is_port_free(cand):
            return cand
    return None


def _resolve_pythonw_executable() -> str:
    exe = Path(sys.executable)
    if os.name == "nt":
        cand = exe.with_name("pythonw.exe")
        if cand.is_file():
            return str(cand)
    return str(exe)


def _spawn_detached_server(
    rig_dir: Path,
    port: int,
    state_path: Path,
    federate_rigs: tuple[Path, ...] = (),
) -> int:
    import subprocess

    log_path = rig_dir / "ui.log"
    src_root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
    cmd = [
        _resolve_pythonw_executable(),
        "-m",
        "stigmerig.ui_server",
        "--port",
        str(port),
        "--rig-dir",
        str(rig_dir),
        "--control-token-file",
        str(state_path),
    ]
    for fed in federate_rigs:
        cmd.extend(["--federate", str(fed)])
    with open(log_path, "a", encoding="utf-8") as log_fh:
        kwargs: dict[str, Any] = {
            "cwd": str(rig_dir.parent),
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": log_fh,
            "stderr": log_fh,
            "close_fds": True,
        }
        if os.name == "nt":
            kwargs["creationflags"] = _DETACHED_FLAGS
        else:
            kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
    return int(proc.pid)


def _check_existing_instance(rig_dir: Path) -> Optional[dict[str, Any]]:
    state = _read_state_file(rig_dir)
    if not state:
        return None
    port = state.get("port")
    if not isinstance(port, int):
        return None
    health = _probe_health_socket(port)
    if health and Path(str(health.get("rig_dir") or "")).resolve() == rig_dir.resolve():
        return {"ok": True, "already_running": True, "port": port, "url": f"http://127.0.0.1:{port}", **health}
    return None


def _is_existing_instance_stale(health: dict[str, Any]) -> bool:
    """Return True if a running UI instance is outdated or predates build stamps."""
    from stigmerig import __version__

    if health.get("restart_required") is True:
        return True
    if not str(health.get("server_build_id") or "").strip():
        return True
    running_ver = str(health.get("version") or "").strip()
    return bool(running_ver and running_ver != __version__)


def respawn_managed_server(
    rig_dir: Path,
    port: int,
    state_path: Path,
    federate_rigs: tuple[Path, ...] = (),
) -> int:
    """Respawn a managed UI server preserving its state file and update its PID."""
    pid = _spawn_detached_server(rig_dir, port, state_path, federate_rigs=federate_rigs)
    state = _read_state_file(rig_dir) or {}
    state.update({"pid": pid, "port": int(port), "rig_dir": str(rig_dir.resolve())})
    _write_state_file_atomic(rig_dir, state)
    return pid


def _spawn_and_wait_ui(
    resolved_rig: Path,
    chosen_port: int,
    federate_rigs: tuple[Path, ...],
) -> dict[str, Any]:
    import datetime
    import secrets

    token = secrets.token_urlsafe(24)
    state_payload = {
        "pid": 0,
        "port": chosen_port,
        "rig_dir": str(resolved_rig),
        "started_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "control_token": token,
        "version": "",
    }
    state_path = _write_state_file_atomic(resolved_rig, state_payload)
    pid = _spawn_detached_server(resolved_rig, chosen_port, state_path, federate_rigs=federate_rigs)
    state_payload["pid"] = pid
    _write_state_file_atomic(resolved_rig, state_payload)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if health := _probe_health_socket(chosen_port, timeout=0.25):
            state_payload["pid"] = int(health.get("pid") or pid)
            state_payload["version"] = str(health.get("version") or "")
            _write_state_file_atomic(resolved_rig, state_payload)
            return {"ok": True, "already_running": False, "port": chosen_port, "url": f"http://127.0.0.1:{chosen_port}", **health}
        time.sleep(0.05)
    try:
        _terminate_pid(pid)
    except OSError as exc:
        log_suppressed_error("ui_lifecycle.terminate_pid", exc)
    return {"ok": False, "error": f"StigmeRig UI failed to start on port {chosen_port}; check {resolved_rig / 'ui.log'}"}


def _terminate_pid(pid: int) -> None:
    """Terminate a spawned background UI server process best-effort."""
    import signal

    if isinstance(pid, int) and pid > 0:
        os.kill(pid, getattr(signal, "SIGTERM", 15))


def ensure_ui_running(
    rig_dir: Path,
    *,
    port: Optional[int] = None,
    auto_port: bool = False,
    allow_sentinel: bool = False,
    federate_rigs: tuple[Path, ...] = (),
    restart_if_stale: bool = True,
) -> dict[str, Any]:
    """Ensure StigmeRig UI server is running for rig_dir; restart when stale."""
    resolved_rig = rig_dir.resolve()
    if guard_err := _check_sentinel_guard(resolved_rig, allow_sentinel):
        return {"ok": False, "error": guard_err}
    existing = _check_existing_instance(resolved_rig)
    if existing and not (restart_if_stale and _is_existing_instance_stale(existing)):
        return existing
    preferred_port = port if port is not None else (int(existing["port"]) if existing else None)
    if existing:
        stop_ui_server(resolved_rig)
    lock_fd = _acquire_ui_lock(resolved_rig)
    if lock_fd is None:
        return {"ok": False, "error": "Timed out waiting for ui.lock"}
    try:
        if fresh := _check_existing_instance(resolved_rig):
            if not (restart_if_stale and _is_existing_instance_stale(fresh)):
                return fresh
            preferred_port = port if port is not None else int(fresh["port"])
            stop_ui_server(resolved_rig)
        chosen_port = _select_available_port(resolved_rig, preferred_port, allow_fallback=(auto_port or port is None))
        if chosen_port is None:
            return {"ok": False, "error": "No available loopback port for StigmeRig UI"}
        return _spawn_and_wait_ui(resolved_rig, chosen_port, federate_rigs)
    finally:
        _release_ui_lock(resolved_rig, lock_fd)


def restart_ui_server(
    rig_dir: Path,
    *,
    port: Optional[int] = None,
    allow_sentinel: bool = False,
    federate_rigs: tuple[Path, ...] = (),
) -> dict[str, Any]:
    """Force-stop any running UI server for rig_dir and start a fresh instance."""
    resolved_rig = rig_dir.resolve()
    existing = _check_existing_instance(resolved_rig)
    preferred_port = port if port is not None else (int(existing["port"]) if existing else None)
    if existing:
        stop_ui_server(resolved_rig)
    return ensure_ui_running(
        resolved_rig,
        port=preferred_port,
        auto_port=True,
        allow_sentinel=allow_sentinel,
        federate_rigs=federate_rigs,
        restart_if_stale=True,
    )


def get_ui_status(rig_dir: Path) -> dict[str, Any]:
    """Return live status of StigmeRig UI server for rig_dir."""
    resolved_rig = rig_dir.resolve()
    if running := _check_existing_instance(resolved_rig):
        return {**running, "running": True}
    return {"ok": True, "running": False, "rig_dir": str(resolved_rig)}


def stop_ui_server(rig_dir: Path) -> dict[str, Any]:
    """Verify rig identity and stop the running UI server cleanly."""
    resolved_rig = rig_dir.resolve()
    state = _read_state_file(resolved_rig)
    if not state or not isinstance(state.get("port"), int):
        (resolved_rig / "ui.json").unlink(missing_ok=True)
        return {"ok": True, "stopped": False, "already_stopped": True}
    port = int(state["port"])
    health = _probe_health_socket(port)
    if not health or Path(str(health.get("rig_dir") or "")).resolve() != resolved_rig:
        (resolved_rig / "ui.json").unlink(missing_ok=True)
        return {"ok": True, "stopped": False, "already_stopped": True}
    token = str(state.get("control_token") or "")
    if not _post_shutdown_socket(port, token):
        return {"ok": False, "error": f"Shutdown request rejected for port {port}"}
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if _probe_health_socket(port, timeout=0.15) is None:
            (resolved_rig / "ui.json").unlink(missing_ok=True)
            return {"ok": True, "stopped": True, "port": port}
        time.sleep(0.05)
    return {"ok": False, "error": f"Server on port {port} did not exit within 2.0s"}


def _find_chromium_binary() -> Optional[str]:
    import shutil

    for name in ("msedge.exe", "msedge", "chrome.exe", "google-chrome", "chromium"):
        if found := shutil.which(name):
            return found
    if os.name == "nt":
        for cand in (
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ):
            if Path(cand).is_file():
                return cand
    return None


def _open_ui_browser(url: str, app_window: bool) -> None:
    if app_window:
        if binary := _find_chromium_binary():
            import subprocess

            subprocess.Popen([binary, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    import webbrowser

    webbrowser.open(url)


def add_ui_parser(subparsers: Any) -> Any:
    """Register `stigmerig ui` CLI parser with status and stop subcommands."""
    p_ui = subparsers.add_parser("ui", help="Serve or manage the local StigmeRig Kanban UI")
    p_ui.add_argument("--port", type=int, default=None, help="Loopback TCP port (default: 8765)")
    p_ui.add_argument("--ensure", action="store_true", help="Ensure background server is running")
    p_ui.add_argument("--restart", action="store_true", help="Force-restart running server when combined with --ensure")
    p_ui.add_argument("--auto-port", action="store_true", help="Fallback to deterministic port on conflict")
    p_ui.add_argument("--open", action="store_true", help="Open UI URL in browser")
    p_ui.add_argument("--app-window", action="store_true", help="Launch in chromeless browser app window")
    p_ui.add_argument("--hook", action="store_true", help="Run as Antigravity SessionStart hook")
    p_ui.add_argument("--quiet", action="store_true", help="Suppress human-readable output")
    p_ui.add_argument("--allow-sentinel", action="store_true", help="Allow serving sentinel-guarded directories")
    p_ui.add_argument("--federate", action="append", default=[], help="Read-only federated .stigmerig directory")
    p_ui.add_argument("--rig-dir", default=None, help="Explicit .stigmerig directory path")
    p_ui.add_argument("--json", action="store_true", help="Emit JSON output")
    ui_sub = p_ui.add_subparsers(dest="ui_action", required=False)
    for act in ("status", "stop", "restart"):
        p_act = ui_sub.add_parser(act, help=f"{act.title()} local StigmeRig UI server")
        p_act.add_argument("--federate", action="append", default=[], help=argparse.SUPPRESS if "argparse" in globals() else "Unsupported for status/stop")
        p_act.add_argument("--rig-dir", default=None, help="Explicit .stigmerig directory path")
        p_act.add_argument("--json", action="store_true", help="Emit JSON output")
    for act in ("install-shortcut", "uninstall-shortcut"):
        p_sc = ui_sub.add_parser(act, help=f"{act.replace('-', ' ').title()} OS launcher shortcut for chromeless UI")
        p_sc.add_argument("--apply", action="store_true", help="Write or remove shortcut (default: dry-run preview)")
        p_sc.add_argument("--dry-run", action="store_true", help="Preview shortcut paths without modifying disk")
        p_sc.add_argument("--desktop", action="store_true", help="Also manage Desktop shortcut on Windows")
        p_sc.add_argument("--federate", action="append", default=[], help="Read-only federated .stigmerig directory")
        p_sc.add_argument("--allow-sentinel", action="store_true", help="Allow sentinel-guarded directories")
        p_sc.add_argument("--rig-dir", default=None, help="Explicit .stigmerig directory path")
        p_sc.add_argument("--json", action="store_true", help="Emit JSON output")
    return p_ui


def _resolve_federate_rigs(args: Any) -> tuple[tuple[Path, ...], Optional[str]]:
    raw_list = list(getattr(args, "federate", None) or ())
    if not raw_list:
        return (), None
    from stigmerig.ui_federation import validate_federate_rig_dir

    allow_sent = bool(getattr(args, "allow_sentinel", False))
    resolved: list[Path] = []
    for raw in raw_list:
        try:
            resolved.append(validate_federate_rig_dir(raw, allow_sentinel=allow_sent))
        except (ValueError, PermissionError, FileNotFoundError) as exc:
            return (), str(exc)
    return tuple(resolved), None


def _validate_ui_args(args: Any) -> Optional[str]:
    action = getattr(args, "ui_action", None)
    ensure = bool(getattr(args, "ensure", False))
    hook = bool(getattr(args, "hook", False))
    app_win = bool(getattr(args, "app_window", False))
    port = getattr(args, "port", None)
    if action in ("status", "stop", "restart") and list(getattr(args, "federate", None) or ()):
        return "--federate is not supported for status/stop/restart"
    if hook and not ensure:
        return "--hook requires --ensure"
    if app_win and action in ("status", "stop", "restart", "install-shortcut", "uninstall-shortcut"):
        return "--app-window is not supported for this ui subcommand"
    if port is not None and (isinstance(port, bool) or not (1 <= int(port) <= 65535)):
        return "--port must be between 1 and 65535"
    return None


def _emit_hook_result(res: dict[str, Any]) -> int:
    if res.get("ok") and not res.get("already_running") and res.get("url"):
        payload = {
            "injectSteps": [
                {"systemMessage": {"systemMessage": "", "metadata": {"user_markdown": f"StigmeRig UI running at {res['url']}"}}}
            ]
        }
        print(json.dumps(payload))
    else:
        print("{}")
    return 0


def _emit_cli_result(args: Any, res: dict[str, Any], text_line: str) -> int:
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif not getattr(args, "quiet", False):
        stream = sys.stdout if res.get("ok") else sys.stderr
        print(text_line if res.get("ok") else f"[ERROR] {res.get('error', 'Unknown error')}", file=stream)
    return 0 if res.get("ok") else 1


def _run_ensure_ui(args: Any, rig_dir: Path, is_hook: bool) -> int:
    fed_rigs, fed_err = _resolve_federate_rigs(args)
    if fed_err is not None:
        return _emit_hook_result({"ok": False}) if is_hook else _emit_cli_result(args, {"ok": False, "error": fed_err}, "")
    try:
        if getattr(args, "restart", False):
            res = restart_ui_server(
                rig_dir,
                port=getattr(args, "port", None),
                allow_sentinel=bool(getattr(args, "allow_sentinel", False)),
                federate_rigs=fed_rigs,
            )
        else:
            res = ensure_ui_running(
                rig_dir,
                port=getattr(args, "port", None),
                auto_port=bool(getattr(args, "auto_port", False)),
                allow_sentinel=bool(getattr(args, "allow_sentinel", False)),
                federate_rigs=fed_rigs,
            )
    except Exception as exc:
        res = {"ok": False, "error": str(exc)}
    if is_hook:
        return _emit_hook_result(res)
    if res.get("ok") and (getattr(args, "open", False) or getattr(args, "app_window", False)) and res.get("url"):
        _open_ui_browser(str(res["url"]), bool(getattr(args, "app_window", False)))
    return _emit_cli_result(args, res, f"StigmeRig UI running at {res.get('url', '')}")


def _run_shortcut_action(args: Any, rig_dir: Path, action: str) -> int:
    from stigmerig.ui_shortcut import install_ui_shortcut, uninstall_ui_shortcut

    do_apply = bool(getattr(args, "apply", False)) and not bool(getattr(args, "dry_run", False))
    desktop = bool(getattr(args, "desktop", False))
    if action == "uninstall-shortcut":
        res = uninstall_ui_shortcut(apply=do_apply, desktop=desktop)
        msg = f"Removed {len(res.get('removed', []))} shortcut(s)" if do_apply else f"Would remove: {', '.join(res.get('paths', [])) or 'none'}"
        return _emit_cli_result(args, res, msg)
    fed_rigs, fed_err = _resolve_federate_rigs(args)
    if fed_err is not None:
        return _emit_cli_result(args, {"ok": False, "error": fed_err}, "")
    res = install_ui_shortcut(
        rig_dir,
        apply=do_apply,
        desktop=desktop,
        allow_sentinel=bool(getattr(args, "allow_sentinel", False)),
        federate_rigs=fed_rigs,
    )
    label = "Installed" if do_apply else "Would install"
    return _emit_cli_result(args, res, f"{label} shortcut: {', '.join(res.get('paths', []))}")


def run_ui_command(args: Any) -> int:
    """Execute `stigmerig ui` lifecycle or foreground server command."""
    is_hook = bool(getattr(args, "hook", False))
    if err := _validate_ui_args(args):
        if is_hook:
            print("{}")
            return 0
        return _emit_cli_result(args, {"ok": False, "error": err}, "")
    explicit_rig = getattr(args, "rig_dir", None)
    should_read_stdin = is_hook and not explicit_rig and not os.environ.get("STIGMERIG_ROOT")
    stdin_data = _read_bounded_stdin_json(should_read_stdin)
    rig_dir = resolve_hook_rig_dir(explicit_rig, stdin_data)
    action = getattr(args, "ui_action", None)
    if action == "status":
        res = get_ui_status(rig_dir)
        msg = f"Running at {res['url']} (pid={res.get('pid')})" if res.get("running") else "Not running"
        return _emit_cli_result(args, res, msg)
    if action == "stop":
        res = stop_ui_server(rig_dir)
        return _emit_cli_result(args, res, "Stopped StigmeRig UI" if res.get("stopped") else "Already stopped")
    if action == "restart":
        res = restart_ui_server(rig_dir)
        return _emit_cli_result(args, res, f"Restarted StigmeRig UI at {res.get('url', '')}")
    if action in ("install-shortcut", "uninstall-shortcut"):
        return _run_shortcut_action(args, rig_dir, action)
    if getattr(args, "ensure", False):
        return _run_ensure_ui(args, rig_dir, is_hook)
    return _run_foreground_ui(args, rig_dir)


def _run_foreground_ui(args: Any, rig_dir: Path) -> int:
    if guard_err := _check_sentinel_guard(rig_dir, bool(getattr(args, "allow_sentinel", False))):
        return _emit_cli_result(args, {"ok": False, "error": guard_err}, "")
    fed_rigs, fed_err = _resolve_federate_rigs(args)
    if fed_err is not None:
        return _emit_cli_result(args, {"ok": False, "error": fed_err}, "")
    port = getattr(args, "port", None) or _read_ui_port_from_rig(rig_dir)
    if getattr(args, "open", False) or getattr(args, "app_window", False):
        import threading

        url = f"http://127.0.0.1:{port}"
        threading.Timer(0.25, _open_ui_browser, args=(url, bool(getattr(args, "app_window", False)))).start()
    from stigmerig.ui_server import run_ui_server

    run_ui_server(rig_dir=rig_dir, port=int(port), federate_rigs=fed_rigs)
    return 0
