"""Live subprocess CLI and loopback UI end-to-end smoke test (Solo -> Enterprise)."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Dict, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _cli_env() -> Dict[str, str]:
    env = dict(os.environ)
    env.pop("STIGMERIG_ROOT", None)
    env["PYTHONPATH"] = str(SRC_DIR)
    return env


def _run_cli(repo: Path, args: list[str], *, expect_rc: int = 0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, "-m", "stigmerig", *args],
        cwd=str(repo),
        env=_cli_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == expect_rc, f"cmd={args} rc={proc.returncode}\nout={proc.stdout}\nerr={proc.stderr}"
    return proc


def _http_get_timed(port: int, path: str) -> Tuple[int, Dict[str, str], str, float]:
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, body, (time.perf_counter() - t0) * 1000.0
    finally:
        conn.close()


def _assert_cli_lifecycle(repo: Path, rig_dir: Path) -> str:
    _run_cli(repo, ["init", "--profile", "enterprise"])
    cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    assert cfg["enforce_code_health"] is True and cfg["budgets"]["max_tokens"] == 500000
    cfg.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    (rig_dir / "rig.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    _run_cli(repo, ["doctor", "--fix", "--json"])
    _run_cli(repo, ["traps", "seed", "--pack", "python", "--json"])
    doc = json.loads(_run_cli(repo, ["doctor", "--strict", "--json"]).stdout)
    assert doc["status"] == "healthy"
    _run_cli(repo, ["task", "create", "--id", "TSK-E2E-1", "--title", "E2E smoke task"])
    _run_cli(repo, ["task", "claim", "--id", "TSK-E2E-1", "--agent", "worker-a"])
    _run_cli(repo, ["task", "review", "--id", "TSK-E2E-1", "--agent", "worker-a", "--summary", "smoke verified", "--gate-receipt", "auto"])
    _run_cli(repo, ["task", "approve", "--id", "TSK-E2E-1", "--verifier", "verifier-b"])
    pol = json.loads(_run_cli(repo, ["policy", "check", "--strict", "--json"]).stdout)
    assert pol["status"] == "PASS"
    exp = json.loads(_run_cli(repo, ["policy", "explain", "budget_halt", "--json"]).stdout)
    assert exp["code"] == "budget_halt"
    wit_path = repo / "witness.json"
    _run_cli(repo, ["audit", "witness", "--output", str(wit_path)])
    wit = json.loads(wit_path.read_text(encoding="utf-8"))
    rep = json.loads(_run_cli(repo, ["audit", "report", "--format", "json"]).stdout)
    assert wit["audit_chain"]["merkle_root"] == rep["audit_merkle_root"]
    press_j = json.loads(_run_cli(repo, ["press", "--scope", "front_page", "--format", "json"]).stdout)
    assert "witness_posture" in press_j and press_j["budget_status"] == "ok"
    return wit["audit_chain"]["merkle_root"]


def _assert_ui_endpoints(port: int, expected_root: str) -> None:
    endpoints = ("/api/doctor", "/api/nist-report", "/api/policy", "/api/bundle", "/api/press")
    # Warm first read, then verify Doherty < 400 ms + strict headers + Cowan <= 4.
    for ep in endpoints:
        _http_get_timed(port, ep)
    for ep in endpoints:
        status, hdrs, body, elapsed_ms = _http_get_timed(port, ep)
        assert status == 200 and elapsed_ms < 400.0, f"{ep} status={status} elapsed={elapsed_ms:.1f}ms"
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert hdrs.get("content-security-policy")
        data = json.loads(body)
        if ep == "/api/doctor":
            assert len([k for k, v in data.items() if isinstance(v, dict)]) <= 4
        elif ep == "/api/nist-report":
            assert data["audit_merkle_root"] == expected_root
            assert "witness_posture" in data
        elif ep == "/api/press":
            assert "witness_posture" in data and len(data.get("journals") or []) <= 4


@pytest.mark.serial
def test_e2e_solo_to_enterprise_cli_and_ui_smoke(tmp_path: Path) -> None:
    """Exercise full enterprise CLI workflow and live loopback UI server end-to-end."""
    repo = tmp_path / "e2e_repo"
    repo.mkdir(parents=True)
    rig_dir = repo / ".stigmerig"
    merkle_root = _assert_cli_lifecycle(repo, rig_dir)
    ui_proc = _run_cli(repo, ["--rig-dir", str(rig_dir), "ui", "--ensure", "--auto-port", "--json"])
    ui_info = json.loads(ui_proc.stdout)
    port = int(ui_info["port"])
    try:
        _assert_ui_endpoints(port, merkle_root)
    finally:
        stop_proc = _run_cli(repo, ["--rig-dir", str(rig_dir), "ui", "stop", "--json"])
        stop_info = json.loads(stop_proc.stdout)
        assert stop_info.get("stopped") is True
