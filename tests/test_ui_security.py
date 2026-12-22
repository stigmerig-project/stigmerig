"""Tests for Phase 2 UI CSRF/SSE fail-closed checks, Host header check, and TRAP-APP-002 cleanup."""

from __future__ import annotations

import email.message
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stigmerig import ui_server

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig"


def _make_handler(headers: dict[str, str], csrf_token: object = "tok-123", port: int = 8765):
    msg = email.message.Message()
    for k, v in headers.items():
        msg[k] = v
    handler = object.__new__(ui_server.StigmeRigUIHandler)
    handler.headers = msg
    handler.server = SimpleNamespace(csrf_token=csrf_token, server_port=port, server_address=("127.0.0.1", port))
    return handler


def test_check_csrf_fails_closed_when_token_empty_or_none() -> None:
    for empty_tok in ("", None):
        h = _make_handler({"X-CSRF-Token": ""}, csrf_token=empty_tok)
        assert h._check_csrf() is False
        h2 = _make_handler({"X-CSRF-Token": "anything"}, csrf_token=empty_tok)
        assert h2._check_csrf() is False
    ok = _make_handler({"X-CSRF-Token": "secret-tok"}, csrf_token="secret-tok")
    assert ok._check_csrf() is True


def test_check_sse_token_fails_closed_when_token_empty_or_none() -> None:
    import urllib.parse

    issued = {"good-ticket"}

    def _consume(tok: str) -> bool:
        if tok in issued:
            issued.remove(tok)
            return True
        return False

    h = _make_handler({}, csrf_token="secret-tok")
    h.server.consume_sse_ticket = _consume
    assert h._check_sse_token(urllib.parse.urlparse("/api/events")) is False
    assert h._check_sse_token(urllib.parse.urlparse("/api/events?token=secret-tok")) is False
    assert h._check_sse_token(urllib.parse.urlparse("/api/events?ticket=bad-ticket")) is False
    assert h._check_sse_token(urllib.parse.urlparse("/api/events?ticket=good-ticket")) is True
    # Single-use replay rejected
    assert h._check_sse_token(urllib.parse.urlparse("/api/events?ticket=good-ticket")) is False
    for empty_tok in ("", None):
        h_empty = _make_handler({}, csrf_token=empty_tok)
        assert h_empty._check_sse_token(urllib.parse.urlparse("/api/events?ticket=good-ticket")) is False


def test_missing_or_non_loopback_host_rejected() -> None:
    assert _make_handler({}, port=8765)._check_loopback_origin() is False
    assert _make_handler({"Host": ""}, port=8765)._check_loopback_origin() is False
    assert _make_handler({"Host": "evil.com:8765"}, port=8765)._check_loopback_origin() is False
    assert _make_handler({"Host": "127.0.0.1:8765"}, port=8765)._check_loopback_origin() is True


def test_no_trap_app_002_or_raw_json_read_text_in_t2_modules() -> None:
    raw_pat = re.compile(r"json\.loads\([^\n]*\.read_text\(")
    sql_f_pat = re.compile(r"""\.execute\(\s*f['"]""")
    for mod in ("telemetry.py", "ui_server.py", "db_schema.py"):
        lines = (SRC_DIR / mod).read_text(encoding="utf-8").splitlines()
        raw_hits = [f"{mod}:{i}" for i, l in enumerate(lines, 1) if raw_pat.search(l)]
        sql_hits = [f"{mod}:{i}" for i, l in enumerate(lines, 1) if sql_f_pat.search(l)]
        assert raw_hits == [], f"Raw json.loads(read_text) hits: {raw_hits}"
        assert sql_hits == [], f"TRAP-APP-002 f-string execute hits: {sql_hits}"
