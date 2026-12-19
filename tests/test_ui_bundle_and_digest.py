"""Hermetic unit and endpoint tests for Cycle 14 Track A (`GET /api/bundle`, `content_sha256`, `--manifest`)."""

from __future__ import annotations

import http.client
import json
import re
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, cli_dispatch, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_server import (  # noqa: E402
    ServerHooks,
    StigmeRigUIHandler,
    StigmeRigUIServer,
    create_ui_server,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_MANIFEST_KEYS = frozenset({"payload", "payload_hash", "rig_dir", "rig_id", "msg", "message", "fix"})


def _init_enterprise_rig(rig_dir: Path) -> StigmeRigDB:
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    return StigmeRigDB(rig_dir=rig_dir)


def _start_ui(
    rig_dir: Path,
    *,
    hooks: Optional[ServerHooks] = None,
) -> tuple[StigmeRigUIServer, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks)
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


def _collect_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_keys(item))
    return keys


def test_get_api_bundle_headers_schema_and_cli_digest_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """GET /api/bundle returns 200, security headers, valid bundle, and CLI-matching content_sha256."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-10", "Bundle parity task")
    db.log_audit("TSK-10", "check", "agent-1", "ok", payload="verified")
    capsys.readouterr()

    srv, port, thr = _start_ui(rig_dir)
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        assert status == 200
        assert hdrs.get("content-type") == "application/json; charset=utf-8"
        assert hdrs.get("cache-control") == "no-store"
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert hdrs.get("referrer-policy") == "no-referrer"
        assert hdrs.get("content-security-policy")

        http_bundle = json.loads(raw)
        assert http_bundle["schema_version"] == 1
        assert http_bundle["bundle_type"] == "stigmerig.governance.bundle.v1"
        assert http_bundle["ok"] is True
        assert http_bundle["degraded"] is False
        assert _HEX64_RE.fullmatch(http_bundle["content_sha256"])

        rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--json"])
        captured = capsys.readouterr()
        assert rc == 0
        assert captured.err == ""
        cli_bundle = json.loads(captured.out)
        assert http_bundle["content_sha256"] == cli_bundle["content_sha256"]
    finally:
        _stop_ui(srv, thr)


def test_api_bundle_rejects_query_params_post_and_cross_site(tmp_path: Path) -> None:
    """Query params return 400, POST returns 404, and Sec-Fetch-Site: cross-site returns 403."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    expected_rig_dir = rig_dir.resolve()
    srv, port, thr = _start_ui(expected_rig_dir)
    try:
        for query in ("?foo=1", "?rig_dir=/etc"):
            status, _, raw = _http_req(port, "GET", f"/api/bundle{query}")
            assert status == 400
            assert "error" in json.loads(raw)
            assert srv.rig_dir == expected_rig_dir

        post_hdrs = {
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-CSRF-Token": srv.csrf_token,
        }
        post_status, _, _ = _http_req(port, "POST", "/api/bundle", b"{}", post_hdrs)
        assert post_status == 404

        sec_status, _, _ = _http_req(port, "GET", "/api/bundle", headers={"Sec-Fetch-Site": "cross-site"})
        assert sec_status == 403
    finally:
        _stop_ui(srv, thr)


@pytest.mark.parametrize("in_parent", [False, True])
def test_api_bundle_blocks_sentinel_without_task_filter(tmp_path: Path, in_parent: bool) -> None:
    """Sentinel DO_NOT_READ_UNLESS_REQUESTED.md returns 403 no-store even with hooks.task_filter=None."""
    rig_dir = tmp_path / "vault" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    target_dir = rig_dir.parent if in_parent else rig_dir
    (target_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("restricted\n", encoding="utf-8")

    srv, port, thr = _start_ui(rig_dir, hooks=ServerHooks(task_filter=None))
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        assert status == 403
        assert hdrs.get("cache-control") == "no-store"
        assert "sentinel" in json.loads(raw)["error"].lower()
    finally:
        _stop_ui(srv, thr)


@pytest.mark.parametrize("target_kind", ["rig_dir", "leaf_rig_json"])
def test_api_bundle_blocks_symlinked_rig_dir_or_leaf_rig_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target_kind: str
) -> None:
    """Symlinked rig_dir or leaf rig.json returns 403 no-store via _is_link_or_junction."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    resolved_rig = rig_dir.resolve()
    blocked_path = resolved_rig if target_kind == "rig_dir" else (resolved_rig / "rig.json")

    monkeypatch.setattr(ui_actions, "_is_link_or_junction", lambda p: Path(p) == blocked_path)

    srv, port, thr = _start_ui(rig_dir)
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        assert status == 403
        assert hdrs.get("cache-control") == "no-store"
        assert "symlink" in json.loads(raw)["error"].lower()
    finally:
        _stop_ui(srv, thr)


def test_api_bundle_permission_error_from_check_rig_dir_safe_returns_403(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PermissionError from _check_rig_dir_safe fails closed with 403, never degraded 200."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    _init_enterprise_rig(rig_dir)

    def _deny(_rig_dir: Path, _raw_rig_dir: Optional[Path] = None) -> None:
        raise PermissionError("Governance bundle blocked: policy check denied")

    monkeypatch.setattr(ui_actions, "_check_rig_dir_safe", _deny)

    srv, port, thr = _start_ui(rig_dir)
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        assert status == 403
        assert hdrs.get("cache-control") == "no-store"
        assert "denied" in json.loads(raw)["error"].lower()
    finally:
        _stop_ui(srv, thr)


def test_api_bundle_corrupt_dbs_return_degraded_200(tmp_path: Path) -> None:
    """Corrupt queue.db and audit.db return HTTP 200 with ok=False, degraded=True, and 64-hex digest."""
    rig_dir = tmp_path / "corrupt" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    corrupt_bytes = b"not-a-sqlite-db-\x00\xff\xfe"
    (rig_dir / "queue.db").write_bytes(corrupt_bytes)
    (rig_dir / "audit.db").write_bytes(corrupt_bytes)

    srv, port, thr = _start_ui(rig_dir)
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        assert status == 200
        assert hdrs.get("cache-control") == "no-store"
        data = json.loads(raw)
        assert data["ok"] is False
        assert data["degraded"] is True
        assert _HEX64_RE.fullmatch(data["content_sha256"])
    finally:
        _stop_ui(srv, thr)


@pytest.mark.parametrize(
    ("exc_factory", "secret_msg", "expected_type"),
    [
        (lambda msg: sqlite3.DatabaseError(msg), "secret-db-err", "DatabaseError"),
        (lambda msg: OSError(msg), "secret-os-err", "OSError"),
        (lambda msg: ValueError(msg), "secret-val-err", "ValueError"),
    ],
)
def test_api_bundle_internal_exceptions_degrade_without_secret_echo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
    secret_msg: str,
    expected_type: str,
) -> None:
    """Internal DatabaseError/OSError/ValueError degrade to HTTP 200 without echoing raw exception messages."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    _init_enterprise_rig(rig_dir)

    def _boom(_rig_dir: Path) -> dict[str, Any]:
        raise exc_factory(secret_msg)

    monkeypatch.setattr(ui_actions, "_project_doctor_bundle", _boom)

    srv, port, thr = _start_ui(rig_dir)
    try:
        status, hdrs, raw = _http_req(port, "GET", "/api/bundle")
        body = raw.decode("utf-8")
        assert status == 200
        assert hdrs.get("cache-control") == "no-store"
        data = json.loads(body)
        assert data["ok"] is False
        assert data["degraded"] is True
        assert data["error_type"] == expected_type
        assert _HEX64_RE.fullmatch(data["content_sha256"])
        assert secret_msg not in body
    finally:
        _stop_ui(srv, thr)


def test_bundle_content_sha256_deterministic_and_sensitive_to_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Digest ignores generated_at and doctor.elapsed_ms, but changes when rig.json or audit.db changes."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Deterministic digest task")
    capsys.readouterr()

    ts_iter = iter(
        [
            "2026-01-01T00:00:01Z",
            "2026-01-01T00:00:02Z",
            "2026-01-01T00:00:03Z",
            "2026-01-01T00:00:04Z",
            "2026-01-01T00:00:05Z",
            "2026-01-01T00:00:06Z",
        ]
    )
    elapsed_iter = iter([1.25, 987.65, 2.5, 444.44, 3.75, 5.0])
    real_doctor = ui_actions.build_doctor_payload

    def _varied_doctor(rd: Path) -> tuple[int, dict[str, Any]]:
        code, payload = real_doctor(rd)
        cloned = dict(payload)
        cloned["elapsed_ms"] = next(elapsed_iter)
        return code, cloned

    monkeypatch.setattr(ui_actions, "utc_now_iso", lambda: next(ts_iter))
    monkeypatch.setattr(ui_actions, "build_doctor_payload", _varied_doctor)

    srv, port, thr = _start_ui(rig_dir)
    try:
        st1, _, raw1 = _http_req(port, "GET", "/api/bundle")
        st2, _, raw2 = _http_req(port, "GET", "/api/bundle")
        assert st1 == 200 and st2 == 200
        b1, b2 = json.loads(raw1), json.loads(raw2)
        assert b1["generated_at"] != b2["generated_at"]
        assert b1["doctor"]["elapsed_ms"] != b2["doctor"]["elapsed_ms"]
        assert b1["content_sha256"] == b2["content_sha256"]

        assert cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--json"]) == 0
        m1 = json.loads(capsys.readouterr().out)
        assert cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--json"]) == 0
        m2 = json.loads(capsys.readouterr().out)
        assert m1["generated_at"] != m2["generated_at"]
        assert m1["bundle_sha256"] == m2["bundle_sha256"] == b1["content_sha256"]

        rig_cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
        rig_cfg["profile"] = "standard"
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")

        st3, _, raw3 = _http_req(port, "GET", "/api/bundle")
        assert st3 == 200
        b3 = json.loads(raw3)
        assert b3["content_sha256"] != b1["content_sha256"]

        db.log_audit("TSK-1", "post_change", "agent-1", "ok", payload="audit-mutation")
        st4, _, raw4 = _http_req(port, "GET", "/api/bundle")
        assert st4 == 200
        b4 = json.loads(raw4)
        assert b4["content_sha256"] != b3["content_sha256"]
    finally:
        _stop_ui(srv, thr)


def test_telemetry_bundle_manifest_output_atomic_and_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """telemetry bundle --manifest --output writes manifest atomically matching stdout with no forbidden keys."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    out_file = tmp_path / "exports" / "manifest.json"
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--output", str(out_file)])
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    assert out_file.is_file()
    assert [p for p in out_file.parent.iterdir() if p != out_file] == []

    stdout_manifest = json.loads(captured.out)
    file_manifest = json.loads(out_file.read_text(encoding="utf-8"))
    assert file_manifest == stdout_manifest
    assert file_manifest["manifest_type"] == "stigmerig.governance.bundle.manifest.v1"
    assert file_manifest["schema_version"] == 1
    assert len(file_manifest["bundle_sha256"]) == 64
    assert _HEX64_RE.fullmatch(file_manifest["bundle_sha256"])
    assert _collect_keys(file_manifest).isdisjoint(_FORBIDDEN_MANIFEST_KEYS)


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--manifest"],
        ["telemetry", "bundle", "--manifest", "--output", "m.json"],
        ["--rig-dir", "/tmp/rig_m", "telemetry", "bundle", "--manifest", "--output=m.json"],
    ],
)
def test_telemetry_bundle_manifest_fast_path_parser_parity(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for telemetry bundle --manifest."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)

    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)
