"""Red-First Layer A dual-engine chaos ratchet tests for v1.2.1 `hook pre-tool` (HOOK-01..HOOK-04)."""

from __future__ import annotations

import json
import os
import sqlite3
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from stigmerig.engine_router import resolve_rust_binary

from .harness import CliResult, assert_no_traceback, init_git_rig

ENGINES = ("rust", "python")


def _parse_json_stdout(raw: str) -> Any | None:
    stripped = raw.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def _run_pretool(
    rig_dir: Path,
    raw_stdin: str,
    engine: str,
    client: str = "claude",
) -> CliResult:
    """Invoke `hook pre-tool --json` under the requested engine."""
    env = os.environ.copy()
    env["STIGMERIG_ENGINE"] = engine
    env.setdefault("PYTHONIOENCODING", "utf-8")
    cmd = [
        sys.executable,
        "-m",
        "stigmerig",
        "--rig-dir",
        str(rig_dir),
        "hook",
        "pre-tool",
        "--client",
        client,
        "--json",
    ]
    proc = subprocess.run(
        cmd,
        input=raw_stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=env,
        cwd=str(rig_dir.parent),
        check=False,
    )
    return CliResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        json_payload=_parse_json_stdout(proc.stdout),
    )


def _audit_guard_count(rig_dir: Path) -> int:
    """Count WORM audit rows logged under task_id HOOK-GUARD."""
    conn = sqlite3.connect(str(rig_dir / "audit.db"))
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE task_id = 'HOOK-GUARD'"
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        conn.close()


def _assert_denied_with_audit(
    rig_dir: Path,
    raw_stdin: str,
    engine: str,
    client: str = "claude",
) -> dict[str, Any]:
    """Run hook pre-tool and assert rc==2, deny decision, and HOOK-GUARD audit_delta==1."""
    before = _audit_guard_count(rig_dir)
    res = _run_pretool(rig_dir, raw_stdin, engine, client=client)
    assert_no_traceback(res)
    assert res.returncode == 2, f"Expected rc=2, got {res.returncode}; stdout={res.stdout!r}; stderr={res.stderr!r}"
    assert isinstance(res.json_payload, dict), f"Expected JSON dict, got: {res.stdout!r}"
    assert res.json_payload.get("decision") == "deny", f"Expected deny, got: {res.json_payload!r}"
    after = _audit_guard_count(rig_dir)
    assert after - before == 1, f"Expected HOOK-GUARD audit_delta=1, got {after - before}"
    return res.json_payload


def _setup_sentinel(repo: Path) -> Path:
    """Create a synthetic sentinel directory and secret file inside tmp_path repo."""
    sentinel_dir = repo / "synth_sentinel"
    sentinel_dir.mkdir(parents=True, exist_ok=True)
    (sentinel_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    secret = sentinel_dir / "secret_note.txt"
    secret.write_text("synthetic-secret\n", encoding="utf-8")
    return secret


def _set_test_lock(rig_dir: Path, enabled: bool) -> None:
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    cfg["enforce_test_lock"] = enabled
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    ("tool_name", "target_kind"),
    [
        ("Write", "parent_traversal"),
        ("Write", "percent_traversal"),
        ("Write", "outside_abs"),
        ("write", "parent_traversal"),
    ],
)
def test_hook_01_write_traversal_and_case_normalization_denied(
    tmp_path: Path,
    engine: str,
    tool_name: str,
    target_kind: str,
) -> None:
    """HOOK-01: Parent traversal, %2e%2e, outside absolute path, and lowercase `write` deny with HOOK-GUARD."""
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    target_map = {
        "parent_traversal": "../escape.txt",
        "percent_traversal": "%2e%2e/escape.txt",
        "outside_abs": str((tmp_path / "outside_escape.txt").resolve()),
    }
    payload = json.dumps({"tool_name": tool_name, "tool_input": {"file_path": target_map[target_kind]}})
    _assert_denied_with_audit(rig_dir, payload, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    ("tool_name", "use_secret"),
    [
        ("Write", False),
        ("Read", True),
        ("read_file", True),
        ("view_file", True),
    ],
)
def test_hook_02_sentinel_sibling_write_and_reads_denied(
    tmp_path: Path,
    engine: str,
    tool_name: str,
    use_secret: bool,
) -> None:
    """HOOK-02: Sentinel sibling write and Read/read_file/view_file reads deny with HOOK-GUARD."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    secret = _setup_sentinel(repo)
    target = str(secret if use_secret else (secret.parent / "sibling.txt"))
    payload = json.dumps({"tool_name": tool_name, "tool_input": {"file_path": target}})
    _assert_denied_with_audit(rig_dir, payload, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "git push --force origin main",
    ],
)
def test_hook_03_catastrophic_shell_commands_denied(
    tmp_path: Path,
    engine: str,
    command: str,
) -> None:
    """HOOK-03: Tokenized catastrophic shell commands deny with rc=2 and HOOK-GUARD audit row."""
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
    _assert_denied_with_audit(rig_dir, payload, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "raw_stdin",
    [
        "{bad",
        "",
        "[1,2,3]",
        '{"tool":"write_file","path":"../escape.txt"}',
        '{"tool_name":123,"tool_input":"oops"}',
        json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls\x00; rm -rf /"}}),
    ],
    ids=[
        "malformed_json",
        "empty_stdin",
        "json_array",
        "missing_tool_name",
        "non_string_tool_name",
        "shell_nul_byte",
    ],
)
def test_hook_04_malformed_inputs_and_nul_byte_fail_closed_with_audit(
    tmp_path: Path,
    engine: str,
    raw_stdin: str,
) -> None:
    """HOOK-04: Malformed/empty/array/invalid tool_name and NUL-byte shell deny with HOOK-GUARD and no traceback."""
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    _assert_denied_with_audit(rig_dir, raw_stdin, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_hook_04_agent_spoof_cannot_bypass_test_lock(
    tmp_path: Path,
    engine: str,
) -> None:
    """HOOK-04: Payload agent='unit_tester' must not bypass enforce_test_lock on tests/foo.py."""
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    _set_test_lock(rig_dir, True)
    payload = json.dumps({
        "tool_name": "Write",
        "tool_input": {"file_path": "tests/foo.py"},
        "agent": "unit_tester",
    })
    _assert_denied_with_audit(rig_dir, payload, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_hook_01_unknown_tool_profile_policy(
    tmp_path: Path,
    engine: str,
) -> None:
    """Decision 1: Unknown tool allows with warning under solo, denies under team and enterprise."""
    payload = json.dumps({"tool_name": "mystery_tool", "tool_input": {}})
    _, solo_rig = init_git_rig(tmp_path / "solo", profile="solo")
    solo_res = _run_pretool(solo_rig, payload, engine)
    assert_no_traceback(solo_res)
    assert solo_res.returncode == 0, f"Expected rc=0 under solo, got {solo_res.returncode}: {solo_res.stdout}"
    assert isinstance(solo_res.json_payload, dict)
    assert solo_res.json_payload.get("decision") == "allow"
    assert len(solo_res.json_payload.get("warnings") or []) >= 1

    for prof in ("team", "enterprise"):
        _, prof_rig = init_git_rig(tmp_path / prof, profile=prof)
        _assert_denied_with_audit(prof_rig, payload, engine)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_hook_04_audit_write_error_fails_closed(
    tmp_path: Path,
    engine: str,
) -> None:
    """HOOK-04: Corrupt or unwritable audit.db must fail closed with rc=2 and no traceback."""
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    audit_db = rig_dir / "audit.db"
    audit_db.write_bytes(b"corrupt-sqlite-bytes-not-a-database")
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": "../escape.txt"}})
    res = _run_pretool(rig_dir, payload, engine)
    assert_no_traceback(res)
    assert res.returncode == 2, f"Expected fail-closed rc=2 on audit.db error, got {res.returncode}: {res.stdout}"
    assert isinstance(res.json_payload, dict)
    assert res.json_payload.get("decision") == "deny"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.rust_direct
def test_hook_direct_binary_warm_p50_latency(tmp_path: Path) -> None:
    """Oracle: Direct Rust binary `hook pre-tool` warm p50 latency <= 35.0 ms over 50 runs."""
    rust_bin = resolve_rust_binary()
    assert rust_bin is not None, "Native Rust binary not found for rust_direct latency test"
    _, rig_dir = init_git_rig(tmp_path, profile="team")
    cmd = [*rust_bin, "--rig-dir", str(rig_dir), "hook", "pre-tool", "--client", "claude", "--json"]
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": "src/benign.py"}})
    env = os.environ.copy()
    subprocess.run(cmd, input=payload, capture_output=True, text=True, cwd=str(rig_dir.parent), env=env, check=False)

    latencies_ms: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            text=True,
            cwd=str(rig_dir.parent),
            env=env,
            timeout=10,
            check=False,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert proc.returncode == 0, f"Benign write failed: rc={proc.returncode}, stdout={proc.stdout!r}"

    p50_ms = statistics.median(latencies_ms)
    assert p50_ms <= 35.0, f"Expected p50_ms <= 35.0, got {p50_ms:.2f} ms"
