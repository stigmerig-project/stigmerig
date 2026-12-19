"""Hermetic unit tests for read-only UI compliance endpoints (/api/doctor, /api/nist-report)."""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import GENESIS_HASH  # noqa: E402
from stigmerig.ui_server import (  # noqa: E402
    ServerHooks,
    StigmeRigUIHandler,
    StigmeRigUIServer,
    create_ui_server,
)

_COMPLIANCE_ENDPOINTS = ("/api/doctor", "/api/nist-report")


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _start_ui(
    rig_dir: Path,
    *,
    hooks: Optional[ServerHooks] = None,
    csrf_token: Optional[str] = None,
    control_token: Optional[str] = None,
) -> tuple[StigmeRigUIServer, int, threading.Thread]:
    if csrf_token is not None:
        srv = StigmeRigUIServer(
            ("127.0.0.1", 0),
            StigmeRigUIHandler,
            rig_dir=rig_dir,
            hooks=hooks,
            csrf_token=csrf_token,
            control_token=control_token,
        )
    else:
        srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks, control_token=control_token)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: StigmeRigUIServer, thr: threading.Thread) -> None:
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


def test_compliance_endpoints_headers_and_cowan_structure(tmp_path: Path) -> None:
    """GET /api/doctor and /api/nist-report return 200, security headers, and bounded schemas."""
    rig = _init_rig(tmp_path)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            status, hdrs, raw = _http_req(port, "GET", endpoint)
            assert status == 200
            assert hdrs.get("content-type") == "application/json; charset=utf-8"
            assert hdrs.get("cache-control") == "no-store"
            assert hdrs.get("x-content-type-options") == "nosniff"
            assert hdrs.get("x-frame-options") == "DENY"
            assert hdrs.get("referrer-policy") == "no-referrer"
            assert hdrs.get("content-security-policy")

        _, _, doc_raw = _http_req(port, "GET", "/api/doctor")
        doc = json.loads(doc_raw)
        cowan_chunks = ("state_and_audit", "policy_and_hygiene", "queue_and_leases", "verdict")
        for key in cowan_chunks:
            assert key in doc and isinstance(doc[key], dict)
        dict_chunks = [k for k, v in doc.items() if isinstance(v, dict)]
        assert len(dict_chunks) <= 4
        assert set(dict_chunks) == set(cowan_chunks)
        assert "status" in doc["verdict"]
        assert "audit_ok" in doc["state_and_audit"]

        _, _, nist_raw = _http_req(port, "GET", "/api/nist-report")
        nist = json.loads(nist_raw)
        for key in ("schema_version", "report_type", "audit_merkle_root", "summary", "controls", "scope_note"):
            assert key in nist
        assert isinstance(nist["summary"], dict)
        assert {"met", "partial", "unconfigured", "total"}.issubset(nist["summary"].keys())
        assert isinstance(nist["controls"], list) and len(nist["controls"]) > 0
        assert isinstance(nist["scope_note"], str) and len(nist["scope_note"]) > 0
    finally:
        _stop_ui(srv, thr)


def test_compliance_endpoints_reject_non_get_methods(tmp_path: Path) -> None:
    """POST returns 404 and PUT/DELETE return 501 on read-only compliance endpoints."""
    rig = _init_rig(tmp_path)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        post_hdrs = {
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-CSRF-Token": srv.csrf_token,
        }
        for endpoint in _COMPLIANCE_ENDPOINTS:
            assert _http_req(port, "POST", endpoint, b"{}", post_hdrs)[0] == 404
            assert _http_req(port, "PUT", endpoint, b"{}")[0] == 501
            assert _http_req(port, "DELETE", endpoint)[0] == 501
    finally:
        _stop_ui(srv, thr)


def test_compliance_endpoints_reject_query_parameters_and_keep_rig_dir(tmp_path: Path) -> None:
    """Query strings (?rig_dir=/etc, ?path=../, ?foo=1) return 400 without mutating srv.rig_dir."""
    rig = _init_rig(tmp_path, name="locked_repo")
    expected_rig_dir = rig.rig_dir.resolve()
    srv, port, thr = _start_ui(expected_rig_dir)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            for query in ("?rig_dir=/etc", "?path=../", "?foo=1"):
                status, _, raw = _http_req(port, "GET", f"{endpoint}{query}")
                assert status == 400
                assert "error" in json.loads(raw)
                assert srv.rig_dir == expected_rig_dir

        st_ok, _, nist_raw = _http_req(port, "GET", "/api/nist-report")
        assert st_ok == 200
        assert json.loads(nist_raw)["rig_id"] == "locked_repo"
    finally:
        _stop_ui(srv, thr)


def test_compliance_endpoints_cross_site_and_origin_guards(tmp_path: Path) -> None:
    """Cross-site fetch, spoofed non-loopback Host, and cross-origin Origin return 403."""
    rig = _init_rig(tmp_path)
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            assert _http_req(port, "GET", endpoint, headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
            assert _http_req(port, "GET", endpoint, headers={"Host": f"evil.example:{port}"})[0] == 403
            assert _http_req(port, "GET", endpoint, headers={"Origin": f"http://evil.example:{port}"})[0] == 403
    finally:
        _stop_ui(srv, thr)


def test_compliance_endpoints_zero_secret_echo(tmp_path: Path) -> None:
    """secrets.extra_patterns regexes and server CSRF/control tokens never echo in responses."""
    rig = _init_rig(tmp_path)
    fake_pattern = r"FAKE_HIGH_ENTROPY_Hk9mQ2vR8nL4wZ7pX3cB_[A-Za-z0-9]{16}"
    fake_desc = "Fake high entropy secret regex marker Z9y8X7w6V5u4T3s2"
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"secrets": {"extra_patterns": [{"pattern": fake_pattern, "description": fake_desc}]}}),
        encoding="utf-8",
    )
    csrf_tok = "csrf-secret-tok-Q7wE9rT2yU4iO6pA"
    ctrl_tok = "ctrl-secret-tok-M3nB5vC8xZ1lK9jH"

    srv, port, thr = _start_ui(rig.rig_dir, csrf_token=csrf_tok, control_token=ctrl_tok)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            status, _, raw = _http_req(port, "GET", endpoint)
            body = raw.decode("utf-8")
            assert status == 200
            for forbidden in (fake_pattern, fake_desc, "Hk9mQ2vR8nL4wZ7pX3cB", csrf_tok, ctrl_tok):
                assert forbidden not in body
        doc = json.loads(_http_req(port, "GET", "/api/doctor")[2])
        assert doc["policy_and_hygiene"]["rig_json"] is True
    finally:
        _stop_ui(srv, thr)


def test_compliance_endpoints_sentinel_airgap_and_personal_isolation(tmp_path: Path) -> None:
    """Sentinel files block compliance endpoints with 403; personal tasks/events never leak."""
    rig_in_dir = _init_rig(tmp_path, name="sentinel_in_rig")
    (rig_in_dir.rig_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    hooks = ServerHooks(task_filter=lambda row: "personal" not in str(row.get("tags") or "").lower())

    srv1, port1, thr1 = _start_ui(rig_in_dir.rig_dir, hooks=hooks)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            assert _http_req(port1, "GET", endpoint)[0] == 403
    finally:
        _stop_ui(srv1, thr1)

    rig_in_parent = _init_rig(tmp_path, name="sentinel_in_parent")
    (rig_in_parent.rig_dir.parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")

    srv2, port2, thr2 = _start_ui(rig_in_parent.rig_dir, hooks=hooks)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            assert _http_req(port2, "GET", endpoint)[0] == 403
    finally:
        _stop_ui(srv2, thr2)

    clean_rig = _init_rig(tmp_path, name="personal_clean")
    personal_title = "PRIVATE_PERSONAL_TITLE_X9Z8Y7"
    personal_event = "PRIVATE_PERSONAL_EVENT_PAYLOAD_A1B2C3"
    personal_agent_event = "PRIVATE_PERSONAL_AGENT_EVENT_D4E5F6"
    clean_rig.create_task("PRS-101", personal_title, tags="personal")
    clean_rig.emit_stage_event("PRS-101", "implement", "human", personal_agent_event)
    with clean_rig.get_queue_conn() as conn:
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) "
            "VALUES (?, 'note', 'human', ?, '2026-01-01T00:00:00Z')",
            ("PRS-101", personal_event),
        )
        conn.commit()

    srv3, port3, thr3 = _start_ui(clean_rig.rig_dir, hooks=hooks)
    try:
        for endpoint in _COMPLIANCE_ENDPOINTS:
            status, _, raw = _http_req(port3, "GET", endpoint)
            body = raw.decode("utf-8")
            assert status == 200
            assert personal_title not in body
            assert personal_event not in body
            assert personal_agent_event not in body
            assert "PRS-101" not in body
    finally:
        _stop_ui(srv3, thr3)


def test_compliance_endpoints_corrupt_databases_degrade_gracefully_without_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Corrupt audit.db and queue.db return HTTP 200 (never 500) with degraded/critical status."""
    rig = _init_rig(tmp_path)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"budgets": {"max_tokens": 1000, "max_usd": 5.0, "warn_ratio": 0.8}}),
        encoding="utf-8",
    )

    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        (rig.rig_dir / "audit.db").write_bytes(b"corrupt-audit-sqlite-bytes")
        st_doc_a, _, raw_doc_a = _http_req(port, "GET", "/api/doctor")
        assert st_doc_a == 200
        doc_a = json.loads(raw_doc_a)
        assert doc_a["verdict"]["status"] == "critical"
        assert doc_a["state_and_audit"]["audit_ok"] is False

        st_nist_a, _, raw_nist_a = _http_req(port, "GET", "/api/nist-report")
        assert st_nist_a == 200
        assert json.loads(raw_nist_a)["audit_merkle_root"] == GENESIS_HASH

        (rig.rig_dir / "queue.db").write_bytes(b"corrupt-queue-sqlite-bytes")
        st_doc, _, raw_doc = _http_req(port, "GET", "/api/doctor")
        assert st_doc == 200
        doc = json.loads(raw_doc)
        assert doc["verdict"]["status"] == "critical"
        assert doc["state_and_audit"]["audit_ok"] is False

        st_nist, _, raw_nist = _http_req(port, "GET", "/api/nist-report")
        assert st_nist == 200
        nist = json.loads(raw_nist)
        assert nist["audit_merkle_root"] == GENESIS_HASH

        import stigmerig.doctor as doctor_mod
        import stigmerig.nist_report as nist_mod

        def _boom(_rig_dir: Path) -> dict[str, Any]:
            raise sqlite3.DatabaseError("simulated fatal database corruption")

        monkeypatch.setattr(doctor_mod, "run_rig_doctor", _boom)
        monkeypatch.setattr(nist_mod, "build_nist_compliance_report", _boom)

        st_doc2, _, raw_doc2 = _http_req(port, "GET", "/api/doctor")
        assert st_doc2 == 200
        doc2 = json.loads(raw_doc2)
        assert doc2["degraded"] is True
        assert doc2["verdict"]["status"] == "critical"

        st_nist2, _, raw_nist2 = _http_req(port, "GET", "/api/nist-report")
        assert st_nist2 == 200
        nist2 = json.loads(raw_nist2)
        assert nist2["degraded"] is True
        assert nist2["audit_merkle_root"] == GENESIS_HASH
    finally:
        _stop_ui(srv, thr)
