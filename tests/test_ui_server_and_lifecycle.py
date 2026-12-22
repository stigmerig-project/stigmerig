"""Hermetic unit tests for StigmeRig UI actions, loopback HTTP/SSE server, and lifecycle."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig import ui_actions, ui_lifecycle, ui_server  # noqa: E402
from stigmerig.ui_actions import (  # noqa: E402
    apply_ui_status_transition,
    apply_ui_task_edit,
    build_review_card,
    build_telemetry_summary,
    query_public_tasks,
)
from stigmerig.ui_lifecycle import (  # noqa: E402
    _acquire_ui_lock,
    _check_sentinel_guard,
    _emit_hook_result,
    _probe_health_socket,
    _release_ui_lock,
    _select_available_port,
    _write_state_file_atomic,
    ensure_ui_running,
    resolve_hook_rig_dir,
    stop_ui_server,
)
from stigmerig.ui_server import (  # noqa: E402
    ServerHooks,
    StigmeRigUIHandler,
    StigmeRigUIServer,
    create_ui_server,
    is_loopback_hdr_url,
    resolve_ui_dir,
)


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _start_ui(
    rig_dir: Path,
    *,
    hooks: Optional[ServerHooks] = None,
    control_token: Optional[str] = None,
) -> tuple[Any, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks, control_token=control_token)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: Any, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _http_req(
    port: int,
    method: str,
    path: str,
    body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    skip_host = any(k.lower() == "host" for k in hdrs)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.putrequest(method, path, skip_host=skip_host)
        for k, v in hdrs.items():
            conn.putheader(k, v)
        if body is not None and not any(k.lower() == "content-length" for k in hdrs):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, resp.read()
    finally:
        conn.close()


def test_ui_actions_query_public_tasks_epics_and_stages(tmp_path: Path) -> None:
    """query_public_tasks infers v2 epics and attaches stage/swarm.stage metadata."""
    rig = _init_rig(tmp_path)
    rig.create_task("TASK-101", "Standard Task")
    rig.create_task("EPIC-101", "Coordinator Epic", archetype="stigmerig_coordinator")
    rig.create_task("EPIC-102", "Tag Epic", tags="planning, epic")
    rig.emit_stage_event("TASK-101", "implement", "WorkerA", "coding")
    with rig.get_queue_conn() as conn:
        conn.execute(
            "INSERT INTO agent_events (id, author_id, task_id, kind, topic, payload, status, created_at) "
            "VALUES ('ev-2', 'VerifierB', 'EPIC-102', 1, 'swarm.stage.verify', ?, 'acked', '2026-01-01T00:00:00Z')",
            (json.dumps({"stage": "Verify", "detail": "tests green"}),),
        )
        conn.commit()
        rows = {r["id"]: r for r in query_public_tasks(conn)}
        filtered = query_public_tasks(conn, task_filter=lambda r: r["id"] == "TASK-101")
    assert rows["TASK-101"]["type"] == "task"
    assert rows["EPIC-101"]["type"] == "epic"
    assert rows["EPIC-102"]["type"] == "epic"
    assert rows["TASK-101"]["pipeline_stage"]["stage"] == "implement"
    assert rows["EPIC-102"]["pipeline_stage"]["topic"] == "swarm.stage.verify"
    assert rows["EPIC-102"]["pipeline_stage"]["detail"] == "tests green"
    assert [r["id"] for r in filtered] == ["TASK-101"]


def test_ui_actions_status_transitions_and_done_rejection(tmp_path: Path) -> None:
    """apply_ui_status_transition supports CAS transitions and rejects done."""
    rig = _init_rig(tmp_path)
    rig.create_task("TASK-201", "Status Task")

    code_done, body_done = apply_ui_status_transition(rig.rig_dir, "TASK-201", "done")
    assert code_done == 403
    assert "WORM audit" in body_done["error"]

    code_bad, _ = apply_ui_status_transition(rig.rig_dir, "TASK-201", "unknown_state")
    assert code_bad == 400

    for target in ("blocked", "todo", "archived"):
        code, body = apply_ui_status_transition(rig.rig_dir, "TASK-201", target, reason=f"Move to {target}")
        assert code == 200
        assert body["ok"] is True
        assert body["status"] == target
        assert rig.get_task("TASK-201")["status"] == target

    code_term, body_term = apply_ui_status_transition(rig.rig_dir, "TASK-201", "todo", reason="Leave terminal")
    assert code_term == 403
    assert body_term["ok"] is False

    rig.create_task("TASK-202", "Cancel Task")
    code, body = apply_ui_status_transition(rig.rig_dir, "TASK-202", "cancelled", reason="Move to cancelled")
    assert code == 200
    assert body["ok"] is True
    assert body["status"] == "cancelled"
    assert rig.get_task("TASK-202")["status"] == "cancelled"

    code_miss, _ = apply_ui_status_transition(rig.rig_dir, "TASK-999", "todo")
    assert code_miss == 404


def test_ui_actions_task_edit_review_card_and_telemetry(tmp_path: Path) -> None:
    """apply_ui_task_edit, build_review_card, and build_telemetry_summary work cleanly."""
    rig = _init_rig(tmp_path)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"max_pending_review": 4, "high_friction_tags": ["security"]}), encoding="utf-8"
    )
    rig.create_task("TASK-301", "Initial Title", tags="security")

    code_ed, res_ed = apply_ui_task_edit(
        rig.rig_dir,
        {"task_id": "TASK-301", "title": "Updated Title", "priority": 12, "context_content": "# Edited\nBody\n"},
    )
    assert code_ed == 200 and res_ed["success"] is True
    updated = rig.get_task("TASK-301")
    assert updated["title"] == "Updated Title" and updated["priority"] == 12 and updated["version"] == 1
    assert "# Edited" in (rig.tasks_dir / "TASK-301.md").read_text(encoding="utf-8")

    ev_file = rig.rig_dir.parent / "proof.txt"
    ev_file.write_text("verified\n", encoding="utf-8")
    rig.claim_task("TASK-301", "CoderA")
    rig.submit_for_review(
        "TASK-301",
        "CoderA",
        summary="Ready for check",
        evidence_paths=["proof.txt"],
        touched_paths=["src/stigmerig/ui_actions.py"],
        diff_metrics={"lines_added": 20, "lines_deleted": 5, "net_loc_delta": 15, "files_deleted": 0},
    )
    (rig.rig_dir / "friction.jsonl").write_text('{"note":"one"}\n', encoding="utf-8")

    with rig.get_queue_conn() as conn:
        card_code, card = build_review_card(conn, rig.rig_dir, "TASK-301")
        miss_code, _ = build_review_card(conn, rig.rig_dir, "TSK-NONE")
    assert card_code == 200 and miss_code == 404
    assert card["summary"] == "Ready for check"
    assert card["gates"]["evidence_attached"] is True
    assert card["diff"]["net_loc_delta"] == 15
    assert card["risk"]["high_friction"] is True
    assert card["risk"]["max_pending_review"] == 4

    summary = build_telemetry_summary(rig.rig_dir)
    assert summary["audit_chain_ok"] is True
    assert summary["pending_review"] == 1
    assert summary["max_pending_review"] == 4
    assert summary["active_wip"] == 1
    assert summary["friction_count"] == 1


def test_ui_server_get_endpoints_headers_and_static_csp(tmp_path: Path) -> None:
    """Loopback server exposes GET APIs, SSE framing, CSP headers, and clean index.html."""
    rig = _init_rig(tmp_path)
    rig.create_task("TASK-401", "Board Card")
    (rig.rig_dir / "ui-theme.css").write_text(":root { --accent-test: #123456; }\n", encoding="utf-8")
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        st, hdrs, body = _http_req(port, "GET", "/api/health")
        assert st == 200 and json.loads(body)["app"] == "stigmerig-ui"
        csp = hdrs.get("content-security-policy", "")
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert hdrs.get("x-content-type-options") == "nosniff"

        st, _, body = _http_req(port, "GET", "/api/session")
        sess = json.loads(body)
        assert st == 200 and sess["csrf_token"]
        assert sess["capabilities"]["agents"] is False
        assert sess["capabilities"]["custom_theme"] is True

        st, _, body = _http_req(port, "GET", "/api/tasks")
        assert st == 200 and [t["id"] for t in json.loads(body)] == ["TASK-401"]

        st, _, body = _http_req(port, "GET", "/api/telemetry/summary")
        assert st == 200 and json.loads(body)["active_wip"] == 1

        st_tk, _, tk_raw = _http_req(
            port,
            "POST",
            "/api/sse-ticket",
            body=b"{}",
            headers={
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "X-CSRF-Token": sess["csrf_token"],
            },
        )
        assert st_tk == 200
        ticket = json.loads(tk_raw)["ticket"]
        st, hdrs, body = _http_req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}")
        assert st == 200 and "text/event-stream" in hdrs.get("content-type", "")
        text_sse = body.decode("utf-8")
        assert text_sse.startswith("event: sync\ndata: ") and text_sse.endswith("\n\n")

        st, hdrs, body = _http_req(port, "GET", "/api/custom-theme.css")
        assert st == 200 and "text/css" in hdrs.get("content-type", "") and "--accent-test" in body.decode("utf-8")

        st, _, html_bytes = _http_req(port, "GET", "/")
        assert st == 200
        html_text = html_bytes.decode("utf-8")
        assert "http://" not in html_text and "https://" not in html_text
        script_tags = re.findall(r"<script\b([^>]*)>(.*?)</script>", html_text, flags=re.IGNORECASE | re.DOTALL)
        assert script_tags and all("src=" in attrs.lower() and not inner.strip() for attrs, inner in script_tags)
        assert (resolve_ui_dir() / "index.html").is_file()
    finally:
        _stop_ui(srv, thr)


def test_ui_server_post_guards_mutations_and_path_traversal(tmp_path: Path) -> None:
    """POST endpoints enforce CSRF, loopback Origin/Host, done block, and path traversal."""
    rig = _init_rig(tmp_path)
    rig.create_task("TASK-501", "Mutable Task")
    rig.create_task("TASK-502", "Traversal Task")
    with rig.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET context_path = '../../outside.txt' WHERE id = 'TASK-502'")
        conn.commit()
    (tmp_path / "outside.txt").write_text("SECRET\n", encoding="utf-8")

    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        _, _, sess_raw = _http_req(port, "GET", "/api/session")
        csrf = json.loads(sess_raw)["csrf_token"]
        base_hdrs = {
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-CSRF-Token": csrf,
        }
        payload = json.dumps({"task_id": "TASK-501", "status": "blocked"}).encode("utf-8")

        assert _http_req(port, "POST", "/api/tasks/status", payload, {k: v for k, v in base_hdrs.items() if k != "X-CSRF-Token"})[0] == 403
        assert _http_req(port, "POST", "/api/tasks/status", payload, {**base_hdrs, "X-CSRF-Token": "wrong"})[0] == 403
        assert _http_req(port, "POST", "/api/tasks/status", payload, {**base_hdrs, "Origin": f"http://evil.example:{port}"})[0] == 403
        assert _http_req(port, "POST", "/api/tasks/status", payload, {**base_hdrs, "Host": f"evil.example:{port}"})[0] == 403
        assert _http_req(port, "POST", "/api/tasks/status", json.dumps({"task_id": "TASK-501", "status": "done"}).encode("utf-8"), base_hdrs)[0] == 403

        assert _http_req(port, "POST", "/api/tasks/status", payload, base_hdrs)[0] == 200
        assert rig.get_task("TASK-501")["status"] == "blocked"

        assert _http_req(port, "POST", "/api/tasks/move", json.dumps({"task_id": "TASK-501", "status": "todo"}).encode("utf-8"), base_hdrs)[0] == 200
        assert rig.get_task("TASK-501")["status"] == "todo"

        edit_body = json.dumps({"task_id": "TASK-501", "title": "New Title", "priority": 7, "context_content": "# Saved\n"}).encode("utf-8")
        assert _http_req(port, "POST", "/api/tasks/edit", edit_body, base_hdrs)[0] == 200
        assert _http_req(port, "GET", "/api/tasks/context?task_id=TASK-501")[0] == 200
        assert _http_req(port, "GET", "/api/tasks/context?task_id=TASK-502")[0] == 403
    finally:
        _stop_ui(srv, thr)


@pytest.mark.serial
def test_ui_lifecycle_probe_and_warm_hook_benchmark(tmp_path: Path) -> None:
    """In-process probe <= 50ms and warm subprocess --ensure --hook <= 300ms."""
    import os
    import subprocess

    rig = _init_rig(tmp_path)
    srv, port, thr = _start_ui(rig.rig_dir, control_token="bench-tok")
    try:
        _write_state_file_atomic(
            rig.rig_dir,
            {"port": port, "rig_dir": str(rig.rig_dir.resolve()), "control_token": "bench-tok"},
        )
        t0 = time.perf_counter()
        health = _probe_health_socket(port)
        probe_ms = (time.perf_counter() - t0) * 1000.0
        assert health is not None and health["ok"] is True
        assert probe_ms <= 50.0, f"Health probe took {probe_ms:.2f}ms (> 50ms)"

        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        cmd = [sys.executable, "-m", "stigmerig", "ui", "--ensure", "--hook", "--rig-dir", str(rig.rig_dir)]
        subprocess.run(cmd, env=env, input="{}", text=True, capture_output=True, check=True)
        timings: list[float] = []
        for _ in range(3):
            t1 = time.perf_counter()
            proc = subprocess.run(cmd, env=env, input="{}", text=True, capture_output=True, check=False)
            timings.append((time.perf_counter() - t1) * 1000.0)
            assert proc.returncode == 0
            assert json.loads(proc.stdout) == {}
        warm_ms = min(timings)
        assert warm_ms <= 300.0, f"Warm hook subprocess took {warm_ms:.2f}ms (> 300ms); timings={timings}"
    finally:
        _stop_ui(srv, thr)


def test_ui_lifecycle_resolve_hook_rig_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """resolve_hook_rig_dir honors --rig-dir, workspacePaths[0], and cwd."""
    monkeypatch.delenv("STIGMERIG_ROOT", raising=False)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    assert resolve_hook_rig_dir("../.stigmerig", {}) == (tmp_path / ".stigmerig").resolve()
    ws = tmp_path / "ws_proj"
    assert resolve_hook_rig_dir(None, {"workspacePaths": [str(ws)]}) == (ws / ".stigmerig").resolve()
    cwd_proj = tmp_path / "cwd_proj"
    assert resolve_hook_rig_dir(None, {"cwd": str(cwd_proj)}) == (cwd_proj / ".stigmerig").resolve()
    assert resolve_hook_rig_dir(None, {}) == (work / ".stigmerig").resolve()


def test_ui_lifecycle_lock_concurrency_and_port_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """ui.lock serializes concurrent acquirers and port selection uses 16 deterministic slots."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    fd1 = _acquire_ui_lock(rig_dir)
    assert fd1 is not None
    acquired = threading.Event()
    fd2_holder: list[Optional[int]] = []

    def _worker() -> None:
        fd2 = _acquire_ui_lock(rig_dir)
        fd2_holder.append(fd2)
        acquired.set()
        _release_ui_lock(rig_dir, fd2)

    thr = threading.Thread(target=_worker, daemon=True)
    thr.start()
    time.sleep(0.12)
    assert not acquired.is_set()
    _release_ui_lock(rig_dir, fd1)
    thr.join(timeout=2.0)
    assert acquired.is_set() and fd2_holder and fd2_holder[0] is not None

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occ:
        occ.bind(("127.0.0.1", 0))
        occ.listen(16)
        occ_port = occ.getsockname()[1]
        assert _select_available_port(rig_dir, preferred=occ_port, allow_fallback=False) is None
        fb1 = _select_available_port(rig_dir, preferred=occ_port, allow_fallback=True)
        fb2 = _select_available_port(rig_dir, preferred=occ_port, allow_fallback=True)
        assert fb1 is not None and fb1 == fb2 and fb1 != occ_port and 8700 <= fb1 < 9000

    seed = int.from_bytes(hashlib.sha256(str(rig_dir).encode("utf-8")).digest()[:2], "big") % 300
    slot0 = 8700 + seed
    slot1 = 8700 + ((seed + 1) % 300)
    monkeypatch.setattr(ui_lifecycle, "_is_port_free", lambda p: p == slot1)
    assert _select_available_port(rig_dir, preferred=slot0, allow_fallback=True) == slot1
    monkeypatch.setattr(ui_lifecycle, "_is_port_free", lambda _p: False)
    assert _select_available_port(rig_dir, preferred=slot0, allow_fallback=True) is None


def test_ui_lifecycle_hook_fail_open_identity_stop_and_sentinel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """--hook fails open with valid JSON, stop verifies rig identity, and sentinel blocks startup."""
    guarded = tmp_path / "guarded"
    guarded.mkdir()
    (guarded / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    guarded_rig = guarded / ".stigmerig"

    err = ensure_ui_running(guarded_rig)
    assert err["ok"] is False and "sentinel" in err["error"].lower()
    assert cli.main(["ui", "--ensure", "--rig-dir", str(guarded_rig)]) == 1
    capsys.readouterr()
    assert _check_sentinel_guard(guarded_rig, allow_sentinel=True) is None

    monkeypatch.setattr(sys, "stdin", io.StringIO("{bad json"))
    assert cli.main(["ui", "--ensure", "--hook", "--rig-dir", str(guarded_rig)]) == 0
    assert json.loads(capsys.readouterr().out) == {}

    assert _emit_hook_result({"ok": True, "already_running": False, "url": "http://127.0.0.1:8765"}) == 0
    injected = json.loads(capsys.readouterr().out)
    assert "injectSteps" in injected

    rig_a = _init_rig(tmp_path, "proj_a").rig_dir
    rig_b = _init_rig(tmp_path, "proj_b").rig_dir
    srv, port, thr = _start_ui(rig_a, control_token="tok-a")
    try:
        _write_state_file_atomic(rig_a, {"port": port, "rig_dir": str(rig_a.resolve()), "control_token": "tok-a"})
        _write_state_file_atomic(rig_b, {"port": port, "rig_dir": str(rig_b.resolve()), "control_token": "tok-a"})

        mismatch = stop_ui_server(rig_b)
        assert mismatch["stopped"] is False and mismatch["already_stopped"] is True
        assert _probe_health_socket(port) is not None

        stopped = stop_ui_server(rig_a)
        assert stopped == {"ok": True, "stopped": True, "port": port}
        assert not (rig_a / "ui.json").exists()
        assert _probe_health_socket(port) is None
    finally:
        srv.server_close()
        thr.join(timeout=2.0)


def test_ui_lifecycle_hook_never_hangs_on_unclosed_stdin_pipe(tmp_path: Path) -> None:
    """--hook --ensure with unclosed stdin PIPE returns exit 0 promptly without hanging."""
    guarded = tmp_path / "guarded_pipe"
    guarded.mkdir()
    (guarded / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    guarded_rig = guarded / ".stigmerig"

    env = dict(os.environ)
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{pp}" if pp else str(SRC_DIR)

    proc = subprocess.Popen(
        [sys.executable, "-m", "stigmerig", "ui", "--ensure", "--hook", "--rig-dir", str(guarded_rig)],
        cwd=str(tmp_path),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.wait(timeout=3.0) == 0
        out = proc.stdout.read() if proc.stdout else ""
        assert json.loads(out.strip()) == {}

        # Also verify unclosed stdin without --rig-dir times out cleanly via daemon reader.
        proc2 = subprocess.Popen(
            [sys.executable, "-m", "stigmerig", "ui", "--ensure", "--hook"],
            cwd=str(guarded),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc2.wait(timeout=3.0) == 0
            out2 = proc2.stdout.read() if proc2.stdout else ""
            assert json.loads(out2.strip()) == {}
        finally:
            if proc2.stdin:
                proc2.stdin.close()
            if proc2.poll() is None:
                proc2.kill()
    finally:
        if proc.stdin:
            proc.stdin.close()
        if proc.poll() is None:
            proc.kill()


def test_ui_server_rejects_non_loopback_bind_hosts(tmp_path: Path) -> None:
    """StigmeRigUIServer rejects non-loopback or wildcard bind hosts before binding."""
    rig = _init_rig(tmp_path)
    for bad_host in ("0.0.0.0", "", "::", "192.168.1.10"):
        with pytest.raises(ValueError, match="Non-loopback UI bind host forbidden"):
            StigmeRigUIServer((bad_host, 0), StigmeRigUIHandler, rig_dir=rig.rig_dir)


def test_v030_s1_01_sse_token_slots_and_cross_site_fetch_guard(tmp_path: Path) -> None:
    """V030-S1-01: SSE requires token without leaking _SSE_SLOTS; cross-site API fetches return 403."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-S101", "SSE Guard Task")
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        st_s, _, sess_raw = _http_req(port, "GET", "/api/session")
        assert st_s == 200
        csrf = json.loads(sess_raw)["csrf_token"]

        for _ in range(ui_server._MAX_SSE_CLIENTS + 2):
            assert _http_req(port, "GET", "/api/events/stream?once=1")[0] == 403
            assert _http_req(port, "GET", f"/api/events/stream?once=1&token={csrf}")[0] == 403
            assert _http_req(port, "GET", "/api/events/stream?once=1&ticket=wrong-tok")[0] == 403

        st_tk, _, tk_raw = _http_req(
            port,
            "POST",
            "/api/sse-ticket",
            body=b"{}",
            headers={
                "Origin": f"http://127.0.0.1:{port}",
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
            },
        )
        assert st_tk == 200
        ticket = json.loads(tk_raw)["ticket"]
        st_ok, hdrs_ok, body_ok = _http_req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}")
        assert st_ok == 200 and "text/event-stream" in hdrs_ok.get("content-type", "")
        assert body_ok.decode("utf-8").startswith("event: sync\ndata: ")
        # Replayed ticket rejected
        assert _http_req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}")[0] == 403

        cs_hdrs = {"Sec-Fetch-Site": "cross-site"}
        assert _http_req(port, "GET", "/api/tasks", headers=cs_hdrs)[0] == 403
        assert _http_req(port, "GET", f"/api/events/stream?once=1&ticket={ticket}", headers=cs_hdrs)[0] == 403
        assert _http_req(port, "GET", "/", headers=cs_hdrs)[0] == 200
    finally:
        _stop_ui(srv, thr)


def test_v030_s1_02_terminal_status_lock_and_value_error_422(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """V030-S1-02: Terminal statuses reject exit with 403 and ValueError maps cleanly to 422 JSON."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-DONE", "Done Task")
    assert rig.claim_task("TSK-DONE", "dev-a") is True
    assert rig.complete_task("TSK-DONE", "dev-a", verifier="rev-a")[0] is True

    rig.create_task("TSK-CAN", "Cancel Task")
    assert apply_ui_status_transition(rig.rig_dir, "TSK-CAN", "cancelled")[0] == 200
    rig.create_task("TSK-ARC", "Archive Task")
    assert apply_ui_status_transition(rig.rig_dir, "TSK-ARC", "archived")[0] == 200

    for tid, cur_st in (("TSK-DONE", "done"), ("TSK-CAN", "cancelled"), ("TSK-ARC", "archived")):
        code, body = apply_ui_status_transition(rig.rig_dir, tid, "todo")
        assert code == 403 and body["ok"] is False and body["status"] == cur_st

    rig.create_task("TSK-VAL", "ValueError Task")
    monkeypatch.setattr(ui_actions, "_dispatch_native_transition", lambda *_a, **_k: (_ for _ in ()).throw(ValueError("bad transition state")))
    code_v, body_v = apply_ui_status_transition(rig.rig_dir, "TSK-VAL", "blocked")
    assert code_v == 422 and body_v["ok"] is False and "bad transition state" in body_v["error"]

    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        csrf = json.loads(_http_req(port, "GET", "/api/session")[2])["csrf_token"]
        hdrs = {"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json", "X-CSRF-Token": csrf}
        st, _, raw = _http_req(port, "POST", "/api/tasks/status", json.dumps({"task_id": "TSK-VAL", "status": "blocked"}).encode("utf-8"), hdrs)
        parsed = json.loads(raw)
        assert st == 422 and parsed["ok"] is False and "bad transition state" in parsed["error"]
    finally:
        _stop_ui(srv, thr)


def test_v030_s1_03_atomic_state_file_no_tmp_remnants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """V030-S1-03: _write_state_file_atomic writes ui.json cleanly and leaves zero .tmp files on success or failure."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    out = _write_state_file_atomic(rig_dir, {"port": 8765, "rig_dir": str(rig_dir)})
    assert out == rig_dir / "ui.json"
    assert json.loads(out.read_text(encoding="utf-8"))["port"] == 8765
    assert [p for p in rig_dir.iterdir() if ".tmp" in p.name] == []

    monkeypatch.setattr(os, "replace", lambda *_a: (_ for _ in ()).throw(OSError("simulated replace failure")))
    with pytest.raises(OSError, match="simulated replace failure"):
        _write_state_file_atomic(rig_dir, {"port": 9999})
    assert json.loads(out.read_text(encoding="utf-8"))["port"] == 8765
    assert [p for p in rig_dir.iterdir() if ".tmp" in p.name] == []


def _serve_raw_once(payload: bytes, hold_event: Optional[threading.Event] = None) -> tuple[int, threading.Thread]:
    """Bind a disposable loopback socket that sends payload once and optionally holds open."""
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    port = int(srv_sock.getsockname()[1])

    def _run() -> None:
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.settimeout(1.0)
                try:
                    conn.recv(1024)
                except OSError:
                    pass
                conn.sendall(payload)
                if hold_event is not None:
                    hold_event.wait(timeout=1.5)
        finally:
            srv_sock.close()

    thr = threading.Thread(target=_run, daemon=True)
    thr.start()
    return port, thr


def test_v030_s1_04_probe_health_socket_rejects_oversized_and_slow_drip() -> None:
    """V030-S1-04: _probe_health_socket returns None on >65536-byte payloads and slow-drip timeouts."""
    oversized = b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true,"app":"stigmerig-ui","pad":"' + (b"x" * 70000) + b'"}'
    port_big, thr_big = _serve_raw_once(oversized)
    assert _probe_health_socket(port_big, timeout=0.5) is None
    thr_big.join(timeout=1.5)

    hold = threading.Event()
    port_slow, thr_slow = _serve_raw_once(b'HTTP/1.0 200 OK\r\n\r\n{"ok":', hold_event=hold)
    try:
        assert _probe_health_socket(port_slow, timeout=0.1) is None
    finally:
        hold.set()
        thr_slow.join(timeout=1.5)


def test_v030_s1_05_malformed_port_in_host_or_origin_returns_403(tmp_path: Path) -> None:
    """V030-S1-05: Out-of-range or non-numeric ports in Host/Origin return 403 and False without ValueError."""
    assert is_loopback_hdr_url("http://127.0.0.1:99999", 8765) is False
    assert is_loopback_hdr_url("http://127.0.0.1:badport", 8765) is False

    rig = _init_rig(tmp_path)
    rig.create_task("TSK-S105", "Port Guard Task")
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        csrf = json.loads(_http_req(port, "GET", "/api/session")[2])["csrf_token"]
        assert _http_req(port, "GET", "/api/tasks", headers={"Host": "127.0.0.1:99999"})[0] == 403
        assert _http_req(port, "GET", "/api/tasks", headers={"Origin": "http://127.0.0.1:99999"})[0] == 403

        payload = b""
        assert _http_req(port, "POST", "/api/tasks/status", payload, {"Origin": "http://127.0.0.1:99999", "Content-Type": "application/json", "X-CSRF-Token": csrf})[0] == 403
        assert _http_req(port, "POST", "/api/tasks/status", payload, {"Host": "127.0.0.1:99999", "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json", "X-CSRF-Token": csrf})[0] == 403
    finally:
        _stop_ui(srv, thr)
