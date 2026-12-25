"""Hermetic unit tests for Phase 5 escalation CLI, POST resolve API, and 21-tool MCP catalog."""

from __future__ import annotations

import datetime
import http.client
import json
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_tools import (  # noqa: E402
    FORBIDDEN_FLAGS,
    build_argv,
    list_tool_definitions,
)
from stigmerig.ui_server import (  # noqa: E402
    ServerHooks,
    create_ui_server,
)


def _init_rig(tmp_path: Path, name: str = "repo") -> StigmeRigDB:
    ws = tmp_path / name
    rig = StigmeRigDB(rig_dir=ws / ".stigmerig", workspace_root=ws)
    rig.init_rig(scaffold_icm=False)
    return rig


def _install_ticking_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = {"sec": 0}
    origin = datetime.datetime(2026, 12, 18, 12, 0, 0, tzinfo=datetime.timezone.utc)

    def _next_iso() -> str:
        tick["sec"] += 1
        return (origin + datetime.timedelta(seconds=tick["sec"])).strftime("%Y-%m-%dT%H:%M:%SZ")

    monkeypatch.setattr("stigmerig.db.utc_now_iso", _next_iso)


def _run_cli(
    rig: StigmeRigDB,
    sub_argv: list[str],
    capsys: pytest.CaptureFixture[str],
) -> tuple[int, str, str]:
    rc = cli.main(["--rig-dir", str(rig.rig_dir), *sub_argv])
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _start_ui(
    rig_dir: Path,
    hooks: Optional[ServerHooks] = None,
) -> tuple[Any, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: Any, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _http_json(
    port: int,
    method: str,
    path: str,
    payload: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = dict(headers or {})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})
    finally:
        conn.close()


def _db_counts(rig: StigmeRigDB) -> tuple[int, int]:
    with rig.get_queue_conn() as qconn:
        esc_cnt = int(qconn.execute("SELECT COUNT(*) FROM escalation_precedents").fetchone()[0])
    with rig.get_audit_conn() as aconn:
        aud_cnt = int(aconn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
    return esc_cnt, aud_cnt


def _same_origin_headers(port: int, csrf: str) -> dict[str, str]:
    return {
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
    }


def _resolve_cli_args() -> list[str]:
    return [
        "escalation", "resolve",
        "--scope-glob", "src/api/*",
        "--decision-class", "deploy",
        "--disposition", "approve_once",
        "--rationale", "Reviewed API release",
        "--principal", "human:lead",
        "--json",
    ]


def test_escalation_cli_end_to_end_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify CLI resolve, list, check, dry-run simulate, promote after 3 approvals, and JSONL export."""
    _install_ticking_clock(monkeypatch)
    rig = _init_rig(tmp_path)
    rc, out, _ = _run_cli(rig, _resolve_cli_args(), capsys)
    assert rc == 0 and json.loads(out)["ok"] is True

    rc, out, _ = _run_cli(rig, ["escalation", "list", "--json"], capsys)
    assert rc == 0 and len(json.loads(out)["precedents"]) == 1

    check_cmd = ["escalation", "check", "--scope", "src/api/v1.py", "--decision-class", "deploy", "--json"]
    rc, out, _ = _run_cli(rig, check_cmd, capsys)
    assert rc == 0 and json.loads(out)["band"] == "ask_human"

    before_counts = _db_counts(rig)
    rc, out, _ = _run_cli(
        rig,
        ["escalation", "simulate", "--scope", "src/api/*", "--decision-class", "deploy", "--json"],
        capsys,
    )
    sim = json.loads(out)
    assert rc == 0 and sim["dry_run"] is True and sim["matching_precedents"] == 1
    assert _db_counts(rig) == before_counts

    for _ in range(2):
        assert _run_cli(rig, _resolve_cli_args(), capsys)[0] == 0

    rc, out, _ = _run_cli(
        rig,
        [
            "escalation", "promote", "--scope-glob", "src/api/*",
            "--decision-class", "deploy", "--principal", "human:lead", "--json",
        ],
        capsys,
    )
    promo = json.loads(out)
    assert rc == 0 and promo["promoted"] is True and promo["approval_count"] == 3

    rc, out, _ = _run_cli(rig, check_cmd, capsys)
    assert rc == 0 and json.loads(out)["band"] == "delegated_auto"

    rc, out, _ = _run_cli(rig, ["escalation", "export", "--jsonl"], capsys)
    lines = [json.loads(line) for line in out.strip().splitlines() if line.strip()]
    assert rc == 0 and len(lines) == 4
    assert all(row["schema_version"] == 1 and row["scope_glob"] == "src/api/*" for row in lines)
    assert rig.verify_audit_chain()[0] is True


def test_escalation_cli_verified_principal_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify require_verified_principal=True exits 1 when env principal is missing or mismatched."""
    rig = _init_rig(tmp_path)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.1.0", "require_verified_principal": True}),
        encoding="utf-8",
    )
    cmd = [
        "escalation", "resolve",
        "--scope-glob", "src/sec/*",
        "--disposition", "approve_once",
        "--rationale", "Security review",
        "--principal", "human:alice",
        "--json",
    ]
    monkeypatch.delenv("STIGMERIG_VERIFIED_PRINCIPAL", raising=False)
    rc, _, err = _run_cli(rig, cmd, capsys)
    assert rc == 1 and "STIGMERIG_VERIFIED_PRINCIPAL" in err

    monkeypatch.setenv("STIGMERIG_VERIFIED_PRINCIPAL", "human:bob")
    rc, _, err = _run_cli(rig, cmd, capsys)
    assert rc == 1 and "does not match verified principal" in err

    monkeypatch.setenv("STIGMERIG_VERIFIED_PRINCIPAL", "human:alice")
    rc, out, _ = _run_cli(rig, cmd, capsys)
    assert rc == 0 and json.loads(out)["principal"] == "human:alice"


def test_post_needs_you_resolve_origin_csrf_and_airgap(tmp_path: Path) -> None:
    """Verify POST /api/needs-you/resolve enforces Origin, CSRF token, and Personal Airgap hooks."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-PUB", "Public task", tags="api")
    rig.create_task("TSK-PRIV", "Private task", tags="personal")
    hooks = ServerHooks(
        task_filter=lambda row: "personal" not in str(row.get("tags", "")),
        allow_context_task=lambda row: (
            (False, "Personal airgap forbidden")
            if "personal" in str(row.get("tags", ""))
            else (True, "")
        ),
    )
    srv, port, thr = _start_ui(rig.rig_dir, hooks=hooks)
    try:
        st_sess, sess = _http_json(port, "GET", "/api/session")
        assert st_sess == 200
        csrf = sess["csrf_token"]
        payload = {"task_id": "TSK-PUB", "disposition": "approve_once", "principal": "human:bob"}

        st_origin, _ = _http_json(
            port, "POST", "/api/needs-you/resolve", payload,
            headers={"Origin": "https://evil.example", "Content-Type": "application/json", "X-CSRF-Token": csrf},
        )
        assert st_origin == 403

        for bad_csrf in ({}, {"X-CSRF-Token": "wrong-token"}):
            st_csrf, _ = _http_json(
                port, "POST", "/api/needs-you/resolve", payload,
                headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json", **bad_csrf},
            )
            assert st_csrf == 403

        st_airgap, err_airgap = _http_json(
            port, "POST", "/api/needs-you/resolve",
            {"task_id": "TSK-PRIV", "disposition": "approve_once", "principal": "human:bob"},
            headers=_same_origin_headers(port, csrf),
        )
        assert st_airgap == 403 and "airgap" in err_airgap["error"].lower()
    finally:
        _stop_ui(srv, thr)


def test_post_needs_you_resolve_sod_verified_principal_and_worm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify POST /api/needs-you/resolve enforces SoD, verified principal, and writes WORM precedent."""
    rig = _init_rig(tmp_path)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.1.0", "high_friction_tags": ["security"]}),
        encoding="utf-8",
    )
    rig.create_task("TSK-HF", "Rotate prod keys", tags="security")
    assert rig.claim_task("TSK-HF", "human:alice") is True
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        _, sess = _http_json(port, "GET", "/api/session")
        hdrs = _same_origin_headers(port, sess["csrf_token"])
        st_sod, body_sod = _http_json(
            port, "POST", "/api/needs-you/resolve",
            {"task_id": "TSK-HF", "scope_glob": "src/auth/*", "principal": "human:alice"},
            headers=hdrs,
        )
        assert st_sod == 403 and "Separation of Duties" in body_sod["error"]

        (rig.rig_dir / "rig.json").write_text(
            json.dumps({"version": "0.1.0", "high_friction_tags": ["security"], "require_verified_principal": True}),
            encoding="utf-8",
        )
        monkeypatch.setenv("STIGMERIG_VERIFIED_PRINCIPAL", "human:carol")
        st_mismatch, body_mismatch = _http_json(
            port, "POST", "/api/needs-you/resolve",
            {"task_id": "TSK-HF", "scope_glob": "src/auth/*", "principal": "human:bob"},
            headers=hdrs,
        )
        assert st_mismatch == 403 and "does not match verified principal" in body_mismatch["error"]

        st_ok, body_ok = _http_json(
            port, "POST", "/api/needs-you/resolve",
            {
                "task_id": "TSK-HF", "scope_glob": "src/auth/*", "disposition": "approve_once",
                "rationale": "Approved via UI", "principal": "human:carol",
            },
            headers=hdrs,
        )
        assert st_ok == 200 and body_ok["ok"] is True and body_ok["principal"] == "human:carol"
        rows = rig.list_escalation_precedents(scope_glob="src/auth/*")
        assert len(rows) == 1 and rows[0]["audit_hash"] == body_ok["audit_hash"]
        assert rig.verify_audit_chain()[0] is True
    finally:
        _stop_ui(srv, thr)


def test_mcp_catalog_21_tools_readonly_escalation_contract() -> None:
    """Verify MCP catalog has 36 tools and exposes zero mutating escalation subcommands."""
    assert len(CORE_CAPABILITIES) == 36
    assert len(list_tool_definitions()) == 36
    assert all(
        cap.cli_verb[:2] not in (("escalation", "resolve"), ("escalation", "promote"))
        for cap in CORE_CAPABILITIES
    )
    for cap in CORE_CAPABILITIES:
        assert FORBIDDEN_FLAGS.isdisjoint(p.cli_flag for p in cap.params if p.cli_flag is not None)


def test_mcp_build_argv_new_oversight_tools(tmp_path: Path) -> None:
    """Verify build_argv mappings and injection guards for all 4 new read-only oversight tools."""
    rig_dir = tmp_path / ".stigmerig"

    ny_argv = build_argv("stigmerig_needs_you", {"status": "waiting_human", "parent": "EPIC-1"}, rig_dir)
    assert ny_argv[5:] == ["task", "list", "--status", "waiting_human", "--parent", "EPIC-1", "--json"]

    press_argv = build_argv("stigmerig_press", {"scope": "journal", "id": "EPIC-1", "format": "markdown"}, rig_dir)
    assert press_argv[5:] == ["press", "--scope", "journal", "--id", "EPIC-1", "--format", "markdown"]
    assert "--json" not in press_argv

    push_argv = build_argv(
        "stigmerig_pushback_check",
        {"paths": ["src/a.py", "src/b.py"], "task": "TSK-1", "new_subsystem": True},
        rig_dir,
    )
    assert push_argv[5:] == [
        "pushback", "check", "--paths", "src/a.py", "src/b.py", "--task", "TSK-1", "--new-subsystem", "--json",
    ]
    with pytest.raises(ValueError, match="cannot start with '-'"):
        build_argv("stigmerig_pushback_check", {"paths": ["--evil"]}, rig_dir)

    esc_argv = build_argv(
        "stigmerig_escalation_check",
        {"scope": "src/auth/jwt.py", "decision_class": "deploy", "tags": "security", "fan_in": 4},
        rig_dir,
    )
    assert esc_argv[5:] == [
        "escalation", "check", "--scope", "src/auth/jwt.py",
        "--decision-class", "deploy", "--tags", "security", "--fan-in", "4", "--json",
    ]
