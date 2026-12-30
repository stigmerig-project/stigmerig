"""Layer A deterministic chaos tests for Wave 3 personas (H3 Multi-Surface, H7 Windows/Polyglot)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from .harness import (
    assert_no_traceback,
    init_git_rig,
    run_rig_cli,
    send_mcp_rpc,
)


def _mcp_tools_available(rig_dir: Path) -> bool:
    resp = send_mcp_rpc(
        rig_dir,
        [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "1.0"}}}],
    )
    return bool(resp and "result" in resp[0])


def _run_concurrent_writer(
    barrier: threading.Barrier,
    results: dict[str, Any],
    rig_dir: Path,
    mode: str,
) -> None:
    barrier.wait(timeout=10)
    if mode == "cli":
        res = run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-H3-CLI", "--title", "CLI write"])
        results["cli"] = res.returncode
        return
    mcp_res = send_mcp_rpc(
        rig_dir,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "h3", "version": "1.0"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stigmerig_task_list", "arguments": {}}},
        ],
    )
    results["mcp"] = len(mcp_res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h3_concurrent_cli_and_mcp_preserve_state_and_audit(tmp_path: Path) -> None:
    """H3 (BSI-05): simultaneous CLI write and stdio MCP read keep DB and audit intact."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    if not _mcp_tools_available(rig_dir):
        pytest.skip("MCP stdio entrypoint unavailable in this environment")
    barrier = threading.Barrier(2)
    results: dict[str, Any] = {}
    t_cli = threading.Thread(target=_run_concurrent_writer, args=(barrier, results, rig_dir, "cli"))
    t_mcp = threading.Thread(target=_run_concurrent_writer, args=(barrier, results, rig_dir, "mcp"))
    t_cli.start()
    t_mcp.start()
    t_cli.join(timeout=30)
    t_mcp.join(timeout=30)
    assert results.get("cli") == 0
    assert results.get("mcp", 0) >= 1
    listed = run_rig_cli(rig_dir, ["task", "list", "--json"])
    assert listed.returncode == 0
    ids = [item["id"] for item in (listed.json_payload or [])]
    assert ids.count("TSK-H3-CLI") == 1
    verify = run_rig_cli(rig_dir, ["audit", "verify", "--json"])
    assert verify.returncode == 0
    assert_no_traceback(verify)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h7_unicode_and_spaces_path_roundtrip(tmp_path: Path) -> None:
    """H7 (BSI-06): project directory with spaces and Unicode handles full init/create/verify."""
    proj = tmp_path / "proj café 01"
    proj.mkdir(parents=True, exist_ok=True)
    rig_dir = proj / ".stigmerig"
    init_res = run_rig_cli(rig_dir, ["init", "--profile", "solo", "--no-icm"], cwd=proj)
    assert init_res.returncode == 0, f"{init_res.stdout}\n{init_res.stderr}"
    create_res = run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-H7-01", "--title", "Unicode path check"], cwd=proj)
    assert create_res.returncode == 0, f"{create_res.stdout}\n{create_res.stderr}"
    verify = run_rig_cli(rig_dir, ["audit", "verify", "--json"], cwd=proj)
    assert verify.returncode == 0, f"{verify.stdout}\n{verify.stderr}"
    assert_no_traceback(verify)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junction test")
def test_h7_windows_ntfs_junction_rig_refused(tmp_path: Path) -> None:
    """H7 (BSI-06, BSI-07): NTFS junction targeting a rig directory is refused fail-closed."""
    import _winapi

    _repo, real_rig = init_git_rig(tmp_path, profile="solo")
    junction = tmp_path / "junction_rig"
    try:
        _winapi.CreateJunction(str(real_rig), str(junction))
    except OSError as exc:
        pytest.skip(f"Junction creation unavailable: {exc}")
    for engine in ("rust", "python"):
        res = run_rig_cli(junction, ["task", "list", "--json"], env_overrides={"STIGMERIG_ENGINE": engine})
        assert res.returncode != 0, f"Junction rig was not refused ({engine}): {res.stdout}"
        assert_no_traceback(res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h7_symlink_rig_refused_or_skipped(tmp_path: Path) -> None:
    """H7 (BSI-06, BSI-07): symlinked rig directory is refused when OS allows symlink creation."""
    _repo, real_rig = init_git_rig(tmp_path, profile="solo")
    link = tmp_path / "sym_rig"
    try:
        os.symlink(real_rig, link, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlink creation requires privilege: {exc}")
    res = run_rig_cli(link, ["task", "list", "--json"])
    assert res.returncode != 0, f"Symlink rig was not refused: {res.stdout}"
    assert_no_traceback(res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h7_rust_python_engine_fallback_and_list_parity(tmp_path: Path) -> None:
    """H7 (BSI-05): task list matches across rust and python; invalid engine exits 2."""
    _repo, rig_dir = init_git_rig(tmp_path, profile="team")
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-H7-PAR", "--title", "Parity"]).returncode == 0
    rust_res = run_rig_cli(rig_dir, ["task", "list", "--json"], env_overrides={"STIGMERIG_ENGINE": "rust"})
    py_res = run_rig_cli(rig_dir, ["task", "list", "--json"], env_overrides={"STIGMERIG_ENGINE": "python"})
    assert rust_res.returncode == 0 and py_res.returncode == 0
    rust_ids = [t["id"] for t in json.loads(rust_res.stdout)]
    py_ids = [t["id"] for t in json.loads(py_res.stdout)]
    assert rust_ids == py_ids == ["TSK-H7-PAR"]
    bad = run_rig_cli(rig_dir, ["task", "list", "--json"], env_overrides={"STIGMERIG_ENGINE": "shadow"})
    assert bad.returncode == 2
    assert "INVALID_ENGINE" in (bad.stdout + bad.stderr)
    assert_no_traceback(bad)
