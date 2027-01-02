"""Hermetic unit tests for Phase 3 CLI flags, pushback, press, policy chain, and UI backend."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, cli_dispatch  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import load_effective_escalation_policy, resolve_verified_principal  # noqa: E402
from stigmerig.pushback import run_pushback_check  # noqa: E402
from stigmerig.rules import CLOSURE_REASONS, ClosureReceipt  # noqa: E402
from stigmerig.ui_actions import build_needs_you_queue, build_press_payload, build_review_card  # noqa: E402
from stigmerig.ui_server import ServerHooks, compute_oversight_etag, create_ui_server  # noqa: E402


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _valid_gate_receipt() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "source": "cli-file",
        "secrets": True,
        "traps": True,
        "health_diff": True,
        "test_lock": True,
    }


def _http_req(
    port: int,
    method: str,
    path: str,
    headers: Optional[dict[str, str]] = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request(method, path, headers=dict(headers or {}))
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _start_ui(rig_dir: Path, hooks: Optional[ServerHooks] = None) -> tuple[Any, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: Any, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _public_only_filter(row: dict[str, Any]) -> bool:
    tags = {t.strip().lower() for t in str(row.get("tags") or "").split(",") if t.strip()}
    return "personal" not in tags


def _alt_filter_tag(row: dict[str, Any]) -> bool:
    return "internal" not in str(row.get("tags") or "").lower()


def test_validate_gate_receipt_path_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """validate_gate_receipt_path accepts valid repo JSON and fails closed on escapes/symlinks."""
    rig = _init_rig(tmp_path)
    ws = rig.rig_dir.parent
    valid_p = _write_json(ws / "evidence" / "gate.json", _valid_gate_receipt())
    assert cli_dispatch.validate_gate_receipt_path("evidence/gate.json", rig.rig_dir) == valid_p.resolve()

    outside = _write_json(tmp_path / "outside.json", _valid_gate_receipt())
    with pytest.raises(ValueError, match="escapes workspace root"):
        cli_dispatch.validate_gate_receipt_path(str(outside), rig.rig_dir)

    _write_json(ws / ".git" / "gate.json", _valid_gate_receipt())
    with pytest.raises(ValueError, match="denied directory"):
        cli_dispatch.validate_gate_receipt_path(".git/gate.json", rig.rig_dir)

    _write_json(ws / "bad.json", {"secrets": "yes", "traps": True, "health_diff": True, "test_lock": True})
    with pytest.raises(ValueError, match="boolean keys"):
        cli_dispatch.validate_gate_receipt_path("bad.json", rig.rig_dir)

    link_p = ws / "link_gate.json"
    try:
        link_p.symlink_to(valid_p)
    except OSError:
        _write_json(link_p, _valid_gate_receipt())
        orig_is_symlink = Path.is_symlink
        monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "link_gate.json" or orig_is_symlink(self))
    with pytest.raises(ValueError, match="symlink or junction"):
        cli_dispatch.validate_gate_receipt_path("link_gate.json", rig.rig_dir)


def test_cli_review_approve_tradeoff_and_gate_receipt_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """task review and approve enforce <=3 tradeoffs, gate-receipt validation, and auto mode."""
    rig = _init_rig(tmp_path)
    ws = rig.rig_dir.parent
    _write_json(ws / "receipt.json", _valid_gate_receipt())
    _write_json(ws / "bad_receipt.json", {"secrets": True})
    _write_json(tmp_path / "escape.json", _valid_gate_receipt())
    rig.create_task("TSK-10", "Receipt Review Task")
    rig.claim_task("TSK-10", "worker-a")
    base = ["--rig-dir", str(rig.rig_dir)]

    rc_4tr = cli.main([*base, "task", "review", "--id", "TSK-10", "--agent", "worker-a", "--summary", "Done",
                       "--tradeoff", "t1", "--tradeoff", "t2", "--tradeoff", "t3", "--tradeoff", "t4"])
    assert rc_4tr == 1

    rc_bad = cli.main([*base, "task", "review", "--id", "TSK-10", "--agent", "worker-a", "--summary", "Done",
                       "--gate-receipt", "bad_receipt.json"])
    assert rc_bad == 1

    rc_esc = cli.main([*base, "task", "review", "--id", "TSK-10", "--agent", "worker-a", "--summary", "Done",
                       "--gate-receipt", "../escape.json"])
    assert rc_esc == 1

    capsys.readouterr()
    rc_ok = cli.main([*base, "task", "review", "--id", "TSK-10", "--agent", "worker-a", "--summary", "Ready",
                      "--tradeoff", "kept simple", "--closure-reason", "no-follow-on", "--gate-receipt", "auto"])
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    rc_app = cli.main([*base, "task", "approve", "--id", "TSK-10", "--verifier", "rev-a",
                       "--closure-reason", "no-follow-on", "--tradeoff", "verified", "--gate-receipt", "receipt.json"])
    assert rc_app == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_done_and_fail_receipt_flags_and_closure_reasons(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """task done and fail honor --closure-reason, --tradeoff, and --gate-receipt flags."""
    rig = _init_rig(tmp_path)
    _write_json(rig.rig_dir.parent / "receipt.json", _valid_gate_receipt())
    rig.create_task("TSK-11", "Done Receipt Task")
    rig.claim_task("TSK-11", "worker-a")
    rig.create_task("TSK-12", "Fail Receipt Task")
    rig.claim_task("TSK-12", "worker-a")
    base = ["--rig-dir", str(rig.rig_dir)]

    rc_done = cli.main([*base, "task", "done", "--id", "TSK-11", "--agent", "worker-a", "--verifier", "rev-a",
                        "--closure-reason", "handed_off_to", "--tradeoff", "split epic", "--gate-receipt", "receipt.json"])
    assert rc_done == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    rc_fail_bad = cli.main([*base, "task", "fail", "--id", "TSK-12", "--agent", "worker-a", "--reason", "Blocked",
                            "--tradeoff", "a", "--tradeoff", "b", "--tradeoff", "c", "--tradeoff", "d"])
    assert rc_fail_bad == 1

    rc_fail_ok = cli.main([*base, "task", "fail", "--id", "TSK-12", "--agent", "worker-a", "--reason", "Denied upstream",
                           "--closure-reason", "denied", "--tradeoff", "wait", "--gate-receipt", "receipt.json"])
    assert rc_fail_ok == 0

    parser = cli.build_parser()
    for reason in CLOSURE_REASONS:
        ns = parser.parse_args(["task", "done", "--id", "TSK-11", "--agent", "a", "--verifier", "b", "--closure-reason", reason])
        assert ns.closure_reason == reason
    with pytest.raises(SystemExit):
        parser.parse_args(["task", "done", "--id", "TSK-11", "--agent", "a", "--verifier", "b", "--closure-reason", "bogus"])


def test_cli_task_list_waiting_human_and_valid_statuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """task list --status waiting_human filters blocked+human-hold without polluting VALID_TASK_STATUSES."""
    assert "waiting_human" not in cli.VALID_TASK_STATUSES
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-WH", "Needs Human", tags="human-hold, ops")
    rig.fail_task("TSK-WH", "agent-a", "Awaiting confirmation")
    rig.create_task("TSK-STALL", "Stalled Task", tags="backend")
    rig.fail_task("TSK-STALL", "agent-a", "Dependency missing")
    rig.create_task("TSK-TODO", "Todo With Tag", tags="human-hold")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "task", "list", "--status", "waiting_human", "--json"])
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["id"] for r in rows] == ["TSK-WH"]


def test_pushback_check_cli_and_under_150ms_target(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """run_pushback_check runs under 150ms on package-scoped repo and CLI emits schema_version=1."""
    rig = _init_rig(tmp_path, name="pkgrepo")
    ws = rig.rig_dir.parent
    (ws / "pyproject.toml").write_text('[project]\nname = "pkgrepo"\nversion = "0.1.0"\n', encoding="utf-8")
    (ws / "src").mkdir()
    (ws / "src" / "mod_a.py").write_text("VALUE = 1\n", encoding="utf-8")
    (ws / "src" / "mod_b.py").write_text("from mod_a import VALUE\n", encoding="utf-8")

    warm = run_pushback_check(rig.rig_dir, ["src/mod_a.py"], task_id="TSK-PB")
    assert warm["schema_version"] == 1
    assert (rig.rig_dir / "topology_cache.json").is_file()

    t0 = time.perf_counter()
    cached = run_pushback_check(rig.rig_dir, ["src/mod_a.py"], task_id="TSK-PB")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 150.0, f"run_pushback_check took {elapsed_ms:.2f} ms (budget < 150 ms)"
    assert cached["schema_version"] == 1
    assert cached["topology_skipped"] is False

    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig.rig_dir), "pushback", "check", "--paths", "src/mod_a.py", "--new-subsystem", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["schema_version"] == 1
    assert out["triggered"] is True
    assert "new_subsystem_flag" in out["tripwires"]


def test_cli_press_scopes_repo_id_and_events_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """stigmerig press renders front_page/journal/post using raw repo_id and rejects >128 char repo_id."""
    rig = _init_rig(tmp_path)
    _write_json(rig.rig_dir / "rig.json", {"repo_id": "acme/demo-app"})
    rig.create_task("EPIC-1", "Epic One", archetype="stigmerig_coordinator")
    rig.create_task("TSK-P1", "Post Task", parent_id="EPIC-1")
    rig.claim_task("TSK-P1", "dev-a")
    receipt = ClosureReceipt(summary="Implemented", tradeoffs=("none",), closure_reason="no-follow-on", gate_receipt=_valid_gate_receipt())
    rig.submit_for_review("TSK-P1", "dev-a", summary="Implemented", receipt=receipt)
    rig.complete_task("TSK-P1", "dev-a", verifier="rev-a", receipt=receipt)

    for args in (
        ["press", "--scope", "front_page", "--format", "json"],
        ["press", "--scope", "journal", "--id", "EPIC-1", "--format", "json"],
        ["press", "--scope", "post", "--id", "TSK-P1", "--format", "json"],
    ):
        capsys.readouterr()
        assert cli.main(["--rig-dir", str(rig.rig_dir), *args]) == 0
        digest = json.loads(capsys.readouterr().out)
        assert digest["schema_version"] == 1
        assert digest["repo_id"] == "acme/demo-app"

    _write_json(rig.rig_dir / "rig.json", {"repo_id": "r" * 129})
    with pytest.raises(ValueError, match="<= 128"):
        cli_dispatch._read_press_repo_id(rig.rig_dir)
    assert cli.main(["--rig-dir", str(rig.rig_dir), "press", "--scope", "front_page"]) == 1


def test_policy_chain_monotonic_tightening_and_rig_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lower policy layers and rig.json tighten monotonically and cannot relax higher layers."""
    rig = _init_rig(tmp_path)
    org_p = _write_json(tmp_path / "org.json", {
        "approval_threshold": 3,
        "default_expires_days": 14,
        "max_delegated_fan_in": 2,
        "require_verified_principal": True,
        "immutable_tags": ["prod"],
    })
    team_p = _write_json(tmp_path / "team.json", {
        "approval_threshold": 1,
        "default_expires_days": 90,
        "max_delegated_fan_in": 10,
        "require_verified_principal": False,
        "immutable_tags": ["sec"],
    })
    _write_json(rig.rig_dir / "rig.json", {
        "approval_threshold": 4,
        "default_expires_days": 7,
        "max_delegated_fan_in": 1,
        "require_verified_principal": False,
        "repo_id": "org/locked-repo",
    })
    monkeypatch.setenv("STIGMERIG_POLICY_CHAIN", os.pathsep.join([str(org_p), str(team_p)]))

    eff = load_effective_escalation_policy(rig.rig_dir)
    assert eff["approval_threshold"] == 4
    assert eff["default_expires_days"] == 7
    assert eff["max_delegated_fan_in"] == 1
    assert eff["require_verified_principal"] is True
    assert eff["immutable_tags"] == ["prod", "sec"]
    assert eff["repo_id"] == "org/locked-repo"
    assert len(eff["policy_sha256"]) == 64


def test_policy_lock_floor_sha256_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """policy.lock.json floor_sha256 fails closed on missing chain, malformed digest, or mismatch."""
    rig = _init_rig(tmp_path)
    org_p = _write_json(tmp_path / "org.json", {"approval_threshold": 3})
    org_sha = hashlib.sha256(org_p.read_bytes()).hexdigest()

    _write_json(rig.rig_dir / "policy.lock.json", {"floor_sha256": org_sha})
    monkeypatch.delenv("STIGMERIG_POLICY_CHAIN", raising=False)
    with pytest.raises(PermissionError, match="non-empty STIGMERIG_POLICY_CHAIN"):
        load_effective_escalation_policy(rig.rig_dir)

    monkeypatch.setenv("STIGMERIG_POLICY_CHAIN", str(org_p))
    assert load_effective_escalation_policy(rig.rig_dir)["approval_threshold"] == 3

    _write_json(tmp_path / "org.json", {"approval_threshold": 2})
    with pytest.raises(PermissionError, match="mismatch"):
        load_effective_escalation_policy(rig.rig_dir)

    _write_json(rig.rig_dir / "policy.lock.json", {"floor_sha256": "not-a-sha"})
    with pytest.raises(PermissionError, match="64-char SHA-256"):
        load_effective_escalation_policy(rig.rig_dir)


def test_codeowners_and_resolve_verified_principal_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CODEOWNERS loads into policy and resolve_verified_principal fails closed on identity mismatch."""
    rig = _init_rig(tmp_path)
    ws = rig.rig_dir.parent
    (ws / ".github").mkdir(parents=True, exist_ok=True)
    (ws / ".github" / "CODEOWNERS").write_text("# comment\nsrc/** @alice @org/sec-team\n", encoding="utf-8")
    _write_json(rig.rig_dir / "rig.json", {"require_verified_principal": True, "team_members": {"sec-team": ["alice"]}})
    monkeypatch.delenv("STIGMERIG_POLICY_CHAIN", raising=False)

    eff = load_effective_escalation_policy(rig.rig_dir)
    assert eff["codeowners"] == (("src/**", ("human:alice", "team:org/sec-team")),)

    monkeypatch.delenv("STIGMERIG_VERIFIED_PRINCIPAL", raising=False)
    with pytest.raises(PermissionError, match="STIGMERIG_VERIFIED_PRINCIPAL is required"):
        resolve_verified_principal("human:alice", eff)

    monkeypatch.setenv("STIGMERIG_VERIFIED_PRINCIPAL", "alice")
    monkeypatch.setenv("STIGMERIG_VERIFIED_GROUPS", "ops")
    with pytest.raises(PermissionError, match="does not match verified principal"):
        resolve_verified_principal("human:bob", eff)

    principal, groups = resolve_verified_principal("human:alice", eff)
    assert principal == "human:alice"
    assert groups == ("team:ops", "team:sec-team")


def test_ui_build_review_card_honest_gates_and_receipt_fields(tmp_path: Path) -> None:
    """build_review_card reports False gates when unverified and True gates with receipt metadata."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-U1", "Unverified Task")
    rig.claim_task("TSK-U1", "dev-a")
    rig.submit_for_review("TSK-U1", "dev-a", summary="No gate receipt")

    rig.create_task("TSK-V1", "Verified Task")
    rig.claim_task("TSK-V1", "dev-a")
    receipt = ClosureReceipt(
        summary="Verified change",
        tradeoffs=("small API shift", "extra test"),
        closure_reason="no-follow-on",
        gate_receipt={"source": "fresh", "secrets": True, "traps": True, "health_diff": True, "test_lock": True},
    )
    rig.submit_for_review("TSK-V1", "dev-a", summary="Verified change", receipt=receipt)

    with rig.get_queue_conn() as conn:
        code_u, card_u = build_review_card(conn, rig.rig_dir, "TSK-U1")
        code_v, card_v = build_review_card(conn, rig.rig_dir, "TSK-V1")

    assert code_u == 200 and card_u["gates"]["verified_source"] == "unverified"
    assert all(card_u["gates"][k] is False for k in ("secrets", "traps", "health_diff", "test_lock"))
    assert code_v == 200 and card_v["gates"]["verified_source"] == "fresh"
    assert all(card_v["gates"][k] is True for k in ("secrets", "traps", "health_diff", "test_lock"))
    assert card_v["tradeoffs"] == ["small API shift", "extra test"]
    assert card_v["closure_reason"] == "no-follow-on"


def test_ui_server_needs_you_and_press_etag_304_filter_and_airgap(tmp_path: Path) -> None:
    """GET /api/needs-you and /api/press emit weak ETags, return 304, isolate filters, and block personal tasks."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-PUB-WH", "Public Hold", tags="human-hold")
    rig.fail_task("TSK-PUB-WH", "dev-a", "Need approval")
    rig.create_task("TSK-PUB-REV", "Public Review")
    rig.claim_task("TSK-PUB-REV", "dev-a")
    rig.submit_for_review("TSK-PUB-REV", "dev-a", summary="Ready")
    rig.create_task("TSK-PRIV", "Private Task", tags="personal, human-hold")
    rig.fail_task("TSK-PRIV", "dev-a", "Private hold", allow_personal=True)

    with rig.get_queue_conn() as conn:
        etag_a = compute_oversight_etag(conn, rig.rig_dir, ServerHooks(task_filter=_public_only_filter), "needs-you")
        etag_b = compute_oversight_etag(conn, rig.rig_dir, ServerHooks(task_filter=_alt_filter_tag), "needs-you")
        assert etag_a != etag_b
        ny = build_needs_you_queue(conn, rig.rig_dir, task_filter=_public_only_filter)
        assert [i["task_id"] for i in ny["items"]] == ["TSK-PUB-WH", "TSK-PUB-REV"]
        assert build_press_payload(conn, rig.rig_dir, scope="post", target_id="TSK-PRIV", task_filter=_public_only_filter)[0] == 403

    srv, port, thr = _start_ui(rig.rig_dir, hooks=ServerHooks(task_filter=_public_only_filter))
    try:
        st, hdrs, body = _http_req(port, "GET", "/api/needs-you")
        assert st == 200 and hdrs.get("etag", "").startswith('W/"')
        ny_json = json.loads(body)
        assert ny_json["count"] == 2 and ny_json["waiting_human_count"] == 1
        assert _http_req(port, "GET", "/api/needs-you", {"If-None-Match": hdrs["etag"]})[0] == 304

        st_p, hdrs_p, body_p = _http_req(port, "GET", "/api/press?scope=front_page")
        assert st_p == 200 and hdrs_p.get("etag", "").startswith('W/"')
        assert "TSK-PRIV" not in body_p.decode("utf-8")
        assert _http_req(port, "GET", "/api/press?scope=front_page", {"If-None-Match": hdrs_p["etag"]})[0] == 304

        assert _http_req(port, "GET", "/api/press?scope=post&id=TSK-PRIV")[0] == 403
        assert _http_req(port, "GET", "/api/press?scope=journal&id=TSK-PRIV")[0] == 403
    finally:
        _stop_ui(srv, thr)
