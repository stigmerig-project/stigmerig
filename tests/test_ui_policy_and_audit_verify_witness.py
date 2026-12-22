"""Hermetic unit tests for GET /api/policy and `stigmerig audit verify --witness`."""

from __future__ import annotations

import http.client
import json
import contextlib
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import _load_witness_receipt  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import build_profile_rig_patch  # noqa: E402
from stigmerig.nist_report import build_audit_witness  # noqa: E402
from stigmerig.ui_server import (  # noqa: E402
    ServerHooks,
    StigmeRigUIHandler,
    StigmeRigUIServer,
    create_ui_server,
)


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


def _assert_security_headers(hdrs: dict[str, str]) -> None:
    assert hdrs.get("content-type") == "application/json; charset=utf-8"
    assert hdrs.get("cache-control") == "no-store"
    assert hdrs.get("x-content-type-options") == "nosniff"
    assert hdrs.get("x-frame-options") == "DENY"
    assert hdrs.get("referrer-policy") == "no-referrer"
    assert hdrs.get("content-security-policy")


def test_api_policy_tier_progression_and_security_headers(tmp_path: Path) -> None:
    """GET /api/policy emits security headers and reports none->team->enterprise->None/custom->None."""
    rig = _init_rig(tmp_path)
    cfg_path = rig.rig_dir / "rig.json"
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        # 1. Missing rig.json: none -> team
        if cfg_path.exists():
            cfg_path.unlink()
        st, hdrs, raw = _http_req(port, "GET", "/api/policy")
        assert st == 200
        _assert_security_headers(hdrs)
        data = json.loads(raw)
        assert data["degraded"] is False
        assert data["rig_json"] is False
        assert data["current_profile"] == "none"
        assert data["next_profile"] == "team"
        assert data["next_tier_diff"]["target_profile"] == "team"
        assert data["next_tier_diff"]["ok"] is True

        # 2. solo -> team
        cfg_path.write_text(json.dumps(build_profile_rig_patch("solo")), encoding="utf-8")
        st, hdrs, raw = _http_req(port, "GET", "/api/policy")
        assert st == 200
        _assert_security_headers(hdrs)
        data = json.loads(raw)
        assert data["ok"] is True
        assert data["current_profile"] == "solo"
        assert data["next_profile"] == "team"
        assert data["next_tier_diff"]["target_profile"] == "team"
        assert "max_pending_review" in data["next_tier_diff"]["additions"]
        assert "allowed_teams" in data["next_tier_diff"]["additions"]

        # 3. team -> enterprise
        cfg_path.write_text(json.dumps(build_profile_rig_patch("team")), encoding="utf-8")
        st, _, raw = _http_req(port, "GET", "/api/policy")
        assert st == 200
        data = json.loads(raw)
        assert data["ok"] is True
        assert data["current_profile"] == "team"
        assert data["next_profile"] == "enterprise"
        assert data["next_tier_diff"]["target_profile"] == "enterprise"
        for expected_key in ("budgets", "mcp", "plan_review"):
            assert expected_key in data["next_tier_diff"]["additions"]

        # 4. enterprise -> None
        cfg_path.write_text(json.dumps(build_profile_rig_patch("enterprise")), encoding="utf-8")
        st, _, raw = _http_req(port, "GET", "/api/policy")
        assert st == 200
        data = json.loads(raw)
        assert data["ok"] is True
        assert data["current_profile"] == "enterprise"
        assert data["next_profile"] is None
        assert data["next_tier_diff"] is None

        # 5. custom -> None
        cfg_path.write_text(json.dumps({"budgets": {"max_tokens": 2500, "warn_ratio": 0.8}}), encoding="utf-8")
        st, _, raw = _http_req(port, "GET", "/api/policy")
        assert st == 200
        data = json.loads(raw)
        assert data["ok"] is True
        assert data["current_profile"] == "custom"
        assert data["next_profile"] is None
        assert data["next_tier_diff"] is None
    finally:
        _stop_ui(srv, thr)


def test_api_policy_rejects_query_params_methods_and_cross_site(tmp_path: Path) -> None:
    """/api/policy rejects query params (400), POST (404), PUT/DELETE (501), and cross-site/origin (403)."""
    rig = _init_rig(tmp_path, name="policy_locked")
    expected_rig_dir = rig.rig_dir.resolve()
    srv, port, thr = _start_ui(expected_rig_dir)
    try:
        for query in ("?rig_dir=/etc", "?x=1"):
            st, _, raw = _http_req(port, "GET", f"/api/policy{query}")
            assert st == 400
            assert "error" in json.loads(raw)
            assert srv.rig_dir == expected_rig_dir

        post_hdrs = {
            "Origin": f"http://127.0.0.1:{port}",
            "Content-Type": "application/json",
            "X-CSRF-Token": srv.csrf_token,
        }
        assert _http_req(port, "POST", "/api/policy", b"{}", post_hdrs)[0] == 404
        assert _http_req(port, "PUT", "/api/policy", b"{}")[0] == 501
        assert _http_req(port, "DELETE", "/api/policy")[0] == 501

        assert _http_req(port, "GET", "/api/policy", headers={"Sec-Fetch-Site": "cross-site"})[0] == 403
        assert _http_req(port, "GET", "/api/policy", headers={"Host": f"evil.example:{port}"})[0] == 403
        assert _http_req(port, "GET", "/api/policy", headers={"Origin": f"http://evil.example:{port}"})[0] == 403
    finally:
        _stop_ui(srv, thr)


def test_api_policy_sentinel_airgap_returns_403(tmp_path: Path) -> None:
    """Sentinel file in rig_dir or rig_dir.parent with hooks.task_filter returns 403 on GET /api/policy."""
    hooks = ServerHooks(task_filter=lambda row: "personal" not in str(row.get("tags") or "").lower())

    rig_in_dir = _init_rig(tmp_path, name="sentinel_rig_dir")
    (rig_in_dir.rig_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    srv1, port1, thr1 = _start_ui(rig_in_dir.rig_dir, hooks=hooks)
    try:
        assert _http_req(port1, "GET", "/api/policy")[0] == 403
    finally:
        _stop_ui(srv1, thr1)

    rig_in_parent = _init_rig(tmp_path, name="sentinel_rig_parent")
    (rig_in_parent.rig_dir.parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    srv2, port2, thr2 = _start_ui(rig_in_parent.rig_dir, hooks=hooks)
    try:
        assert _http_req(port2, "GET", "/api/policy")[0] == 403
    finally:
        _stop_ui(srv2, thr2)


def test_api_policy_corrupt_malformed_and_simulated_errors_redact_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Corrupt rig.json and ValueError/OSError return HTTP 200 without echoing secrets or raw keys."""
    rig = _init_rig(tmp_path)
    cfg_path = rig.rig_dir / "rig.json"
    csrf_tok = "csrf-secret-Q8wE9rT2yU4iO6pA"
    ctrl_tok = "ctrl-secret-M3nB5vC8xZ1lK9jH"
    srv, port, thr = _start_ui(rig.rig_dir, csrf_token=csrf_tok, control_token=ctrl_tok)
    try:
        # 1. Secret pasted as unknown key + secrets.extra_patterns marker -> redacted to <redacted_key>
        secret_key = "sk-fake-secret-AbCdEf1234567890XYZ"
        secret_pat = r"FAKE_REGEX_Hk9mQ2vR8nL4wZ7pX3cB"
        cfg_path.write_text(
            json.dumps({
                secret_key: "secret-val-never-echo",
                "secrets": {"extra_patterns": [{"pattern": secret_pat, "description": "secret-desc-marker"}]},
            }),
            encoding="utf-8",
        )
        st, _, raw = _http_req(port, "GET", "/api/policy")
        body = raw.decode("utf-8")
        assert st == 200
        payload = json.loads(body)
        assert payload["degraded"] is False
        assert payload["ok"] is False
        assert any(issue.get("field") == "<redacted_key>" for issue in payload["issues"])
        for forbidden in (secret_key, "secret-val-never-echo", secret_pat, "secret-desc-marker", csrf_tok, ctrl_tok):
            assert forbidden not in body

        # 2. Malformed JSON containing secret-like content -> 200, invalid profile, zero echo
        malformed_secret = "sk-fake-secret-Malformed999888777"
        cfg_path.write_text(f'{{"broken": "{malformed_secret}"', encoding="utf-8")
        st_bad, _, raw_bad = _http_req(port, "GET", "/api/policy")
        body_bad = raw_bad.decode("utf-8")
        assert st_bad == 200
        data_bad = json.loads(body_bad)
        assert data_bad["ok"] is False
        assert data_bad["rig_json"] is False
        assert data_bad["current_profile"] == "invalid"
        assert data_bad["next_profile"] is None
        assert malformed_secret not in body_bad

        # 3. Non-dict JSON -> 200, invalid profile, zero echo
        list_secret = "sk-fake-secret-ArrayItem111222"
        cfg_path.write_text(json.dumps([list_secret]), encoding="utf-8")
        st_arr, _, raw_arr = _http_req(port, "GET", "/api/policy")
        assert st_arr == 200
        assert json.loads(raw_arr)["current_profile"] == "invalid"
        assert list_secret not in raw_arr.decode("utf-8")

        # 4. Simulated ValueError and OSError -> 200 with degraded=True and zero exception-secret echo
        import stigmerig.policy as policy_mod

        for exc_cls, exc_secret in (
            (ValueError, "sk-fake-secret-ValueErrLeak555"),
            (OSError, "sk-fake-secret-OSErrLeak666"),
        ):
            def _boom(_rig_dir: Path, _cls: type[Exception] = exc_cls, _msg: str = exc_secret) -> dict[str, Any]:
                raise _cls(_msg)

            monkeypatch.setattr(policy_mod, "validate_rig_policy", _boom)
            st_err, _, raw_err = _http_req(port, "GET", "/api/policy")
            body_err = raw_err.decode("utf-8")
            assert st_err == 200
            err_data = json.loads(body_err)
            assert err_data["degraded"] is True
            assert err_data["ok"] is False
            assert err_data["error_type"] == exc_cls.__name__
            assert err_data["current_profile"] == "unknown"
            assert err_data["next_profile"] is None
            assert err_data["next_tier_diff"] is None
            assert exc_secret not in body_err
    finally:
        _stop_ui(srv, thr)


def test_cli_audit_verify_witness_valid_and_prefix_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid audit chain + matching unanchored witness (and prefix-only append) exits 0."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="e1")
    rig.log_audit("TSK-2", "verify", "agent-a", "verified", payload="e2")

    wit_path = tmp_path / "witness.json"
    witness = build_audit_witness(rig.rig_dir)
    assert witness["anchor"] is None
    wit_path.write_text(json.dumps(witness, indent=2), encoding="utf-8")

    rc_json = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(wit_path), "--json"])
    assert rc_json == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True
    assert out_json["chain_ok"] is True
    assert out_json["witness"]["ok"] is True
    assert out_json["witness"]["prefix_only"] is False
    assert out_json["witness"]["anchor_verified"] is False

    rc_text = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(wit_path)])
    assert rc_text == 0
    captured = capsys.readouterr()
    assert "Audit verification PASSED" in captured.out
    assert "Witness verification PASSED" in captured.out

    # Appending another entry remains valid as a prefix witness.
    rig.log_audit("TSK-3", "verify", "agent-a", "verified", payload="e3")
    rc_prefix = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(wit_path), "--json"])
    assert rc_prefix == 0
    prefix_json = json.loads(capsys.readouterr().out)
    assert prefix_json["ok"] is True
    assert prefix_json["chain_ok"] is True
    assert prefix_json["witness"]["ok"] is True
    assert prefix_json["witness"]["prefix_only"] is True


def test_cli_audit_verify_witness_tampered_audit_db(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered audit.db + valid witness receipt exits 1 with ok=False, chain_ok=False."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="original")
    wit_path = tmp_path / "witness.json"
    wit_path.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")

    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered-action' WHERE id = 1")
            conn.commit()

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(wit_path), "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["chain_ok"] is False
    assert out["witness"]["ok"] is False

    rc_plain = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(wit_path)])
    assert rc_plain == 1
    assert "FAILED" in capsys.readouterr().err


def test_cli_audit_verify_witness_mismatched_merkle_or_shrunk_entries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid audit.db + mismatched merkle_root or shrunk entries relative to witness exits 1."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="one")
    rig.log_audit("TSK-2", "verify", "agent-a", "verified", payload="two")
    witness = build_audit_witness(rig.rig_dir)

    # 1. Mismatched merkle_root
    bad_merkle: dict[str, Any] = json.loads(json.dumps(witness))
    orig_root = bad_merkle["audit_chain"]["merkle_root"]
    bad_merkle["audit_chain"]["merkle_root"] = ("0" if orig_root[0] != "0" else "1") + orig_root[1:]
    bad_merkle_path = tmp_path / "bad_merkle.json"
    bad_merkle_path.write_text(json.dumps(bad_merkle), encoding="utf-8")

    rc_merkle = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(bad_merkle_path), "--json"])
    assert rc_merkle == 1
    merkle_out = json.loads(capsys.readouterr().out)
    assert merkle_out["ok"] is False
    assert merkle_out["chain_ok"] is True
    assert merkle_out["witness"]["ok"] is False

    # 2. Witness expecting more entries than live DB (shrunk audit.db / bumped witness entries)
    extra_entries: dict[str, Any] = json.loads(json.dumps(witness))
    extra_entries["audit_chain"]["entries"] = int(witness["audit_chain"]["entries"]) + 3
    extra_path = tmp_path / "extra_entries.json"
    extra_path.write_text(json.dumps(extra_entries), encoding="utf-8")

    rc_extra = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(extra_path), "--json"])
    assert rc_extra == 1
    extra_out = json.loads(capsys.readouterr().out)
    assert extra_out["ok"] is False
    assert extra_out["chain_ok"] is True
    assert extra_out["witness"]["ok"] is False

    # 3. Live audit.db rolled back to 1 valid entry against 2-entry witness
    valid_wit_path = tmp_path / "valid_wit.json"
    valid_wit_path.write_text(json.dumps(witness), encoding="utf-8")
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_delete")
            conn.execute("DELETE FROM audit_log WHERE id > 1")
            conn.execute("UPDATE sqlite_sequence SET seq = 1 WHERE name = 'audit_log'")
            conn.commit()

    rc_shrunk = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(valid_wit_path), "--json"])
    assert rc_shrunk == 1
    shrunk_out = json.loads(capsys.readouterr().out)
    assert shrunk_out["ok"] is False
    assert shrunk_out["chain_ok"] is True
    assert shrunk_out["witness"]["ok"] is False
    assert "shrank" in shrunk_out["witness"]["message"]


def test_cli_audit_verify_witness_blocked_paths_and_malformed_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Blocked witness paths, symlinks, >1MB files, and malformed/non-dict JSON exit 1 with zero echo."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="one")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    # Blank strings at helper layer and whitespace via CLI
    assert _load_witness_receipt("") == (None, "invalid_witness_path")
    assert _load_witness_receipt("   ") == (None, "invalid_witness_path")
    assert _load_witness_receipt("../escape.json") == (None, "witness_path_blocked")
    assert _load_witness_receipt(".git/foo.json") == (None, "witness_path_blocked")
    assert _load_witness_receipt(".env.local") == (None, "witness_path_blocked")

    # Prepare bad files inside work dir with unique secret markers to assert zero raw echo.
    (work / ".git").mkdir()
    (work / ".git" / "foo.json").write_text('{"secret": "GIT_SECRET_MARKER_111"}', encoding="utf-8")
    (work / ".env.local").write_text('{"secret": "ENV_SECRET_MARKER_222"}', encoding="utf-8")
    (tmp_path / "escape.json").write_text('{"secret": "ESCAPE_SECRET_MARKER_333"}', encoding="utf-8")

    oversized = work / "oversized.json"
    oversized_marker = "OVERSIZED_SECRET_MARKER_444"
    oversized.write_text('{"blob": "' + oversized_marker + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized.stat().st_size > 1_048_576

    malformed = work / "malformed.json"
    malformed_marker = "MALFORMED_SECRET_MARKER_555"
    malformed.write_text(f'{{"broken": "{malformed_marker}"', encoding="utf-8")

    non_dict = work / "nondict.json"
    nondict_marker = "NONDICT_SECRET_MARKER_666"
    non_dict.write_text(json.dumps([nondict_marker]), encoding="utf-8")

    blocked_cases = [
        ("   ", None),
        ("../escape.json", "ESCAPE_SECRET_MARKER_333"),
        (".git/foo.json", "GIT_SECRET_MARKER_111"),
        (".env.local", "ENV_SECRET_MARKER_222"),
        (str(oversized), oversized_marker),
        (str(malformed), malformed_marker),
        (str(non_dict), nondict_marker),
    ]
    for witness_arg, secret_marker in blocked_cases:
        rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", witness_arg, "--json"])
        assert rc == 1
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert payload["ok"] is False
        assert payload["chain_ok"] is True
        assert payload["witness"]["ok"] is False
        if secret_marker is not None:
            assert secret_marker not in captured.out
            assert secret_marker not in captured.err

    # Symlinked witness: test real symlink if OS allows, and always exercise _is_link_or_junction guard.
    target = work / "real_witness.json"
    target.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")
    symlink_wit = work / "sym_witness.json"
    try:
        symlink_wit.symlink_to(target)
        assert _load_witness_receipt(str(symlink_wit)) == (None, "witness_symlink_blocked")
    except OSError:
        pass

    import stigmerig.db as db_mod

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "real_witness.json")
    assert _load_witness_receipt(str(target)) == (None, "witness_symlink_blocked")
    rc_sym = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "verify", "--witness", str(target), "--json"])
    assert rc_sym == 1
    sym_out = json.loads(capsys.readouterr().out)
    assert sym_out["ok"] is False
    assert sym_out["chain_ok"] is True
    assert sym_out["witness"]["ok"] is False
    assert "witness_symlink_blocked" in sym_out["witness"]["message"]
