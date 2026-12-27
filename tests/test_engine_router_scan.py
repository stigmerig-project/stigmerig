"""Tests for STIGMERIG_ENGINE scan routing, JSON fallback codes, and shadow rejection."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from stigmerig import engine_router


def test_default_engine_is_rust_and_python_opt_out(monkeypatch) -> None:
    monkeypatch.delenv("STIGMERIG_ENGINE", raising=False)
    assert engine_router.resolve_engine_mode() == "rust"
    monkeypatch.setenv("STIGMERIG_ENGINE", "python")
    assert engine_router.dispatch_rust_or_python(["traps", "scan", "--json"], lambda: 0) is None


def test_is_scan_slice_argv_routes_supported_and_excludes_unsupported() -> None:
    assert engine_router.is_scan_slice_argv(["traps", "scan", "--root", ".", "--json"])
    assert engine_router.is_scan_slice_argv(["secrets", "scan", "--entropy", "--json"])
    assert engine_router.is_scan_slice_argv(["secrets", "scan", "--paths", "a.py", "b.py", "--json"])
    assert engine_router.is_scan_slice_argv(["health", "scan", "--root", ".", "--json"])
    assert engine_router.is_scan_slice_argv(["health", "topology", "--fail-on-cycles", "--json"])
    assert engine_router.is_scan_slice_argv(["gate", "--changed", "--json"])
    assert engine_router.is_scan_slice_argv(["gate", "--changed", "--task-id", "TSK-1", "--json"])

    assert not engine_router.is_scan_slice_argv(["traps", "seed"])
    assert not engine_router.is_scan_slice_argv(["traps", "promote", "--id", "T1"])
    assert not engine_router.is_scan_slice_argv(["traps", "scan", "a.py", "--json"])
    assert not engine_router.is_scan_slice_argv(["traps", "scan", "--root", "."])
    assert not engine_router.is_scan_slice_argv(["secrets", "scan", "--git-history", "5"])
    assert not engine_router.is_scan_slice_argv(["secrets", "scan", "--staged"])
    assert not engine_router.is_scan_slice_argv(["secrets", "scan", "--output", "out.json"])
    assert not engine_router.is_scan_slice_argv(["health", "topology", "--orphans", "--json"])
    assert not engine_router.is_scan_slice_argv(["gate", "--full", "--json"])
    assert not engine_router.is_scan_slice_argv(["gate", "--changed", "--policy-check", "--json"])
    assert not engine_router.is_scan_slice_argv(["gate", "--changed", "--task", "TSK-1", "--json"])


def test_fallback_codes_delegate_to_python_and_respect_strict_dfa(monkeypatch, capsys) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setattr(engine_router, "resolve_rust_binary", lambda: ["fake-rust"])

    trap_json = json.dumps({"ok": False, "code": "TRAP_NONLINEAR_PATTERN", "nonlinear_trap_ids": ["T1"]})
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 2, stdout=trap_json, stderr=""),
    )
    called = []
    rc = engine_router.dispatch_rust_or_python(["traps", "scan", "--json"], lambda: (called.append(1), 0)[1])
    assert rc == 0
    assert called == [1]
    assert "TRAP_NONLINEAR_PATTERN" in capsys.readouterr().err

    called.clear()
    rc_strict = engine_router.dispatch_rust_or_python(
        ["traps", "scan", "--strict-dfa", "--json"],
        lambda: (called.append(1), 0)[1],
    )
    assert rc_strict == 2
    assert called == []

    py_json = json.dumps({"ok": False, "code": "PY_AST_PARITY_UNVERIFIED"})
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 2, stdout=py_json, stderr=""),
    )
    rc_py = engine_router.dispatch_rust_or_python(
        ["health", "scan", "--json"],
        lambda: (called.append(2), 0)[1],
    )
    assert rc_py == 0
    assert called == [2]


def test_exit_2_without_json_code_does_not_fallback(monkeypatch, capsys) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setattr(engine_router, "resolve_rust_binary", lambda: ["fake-rust"])
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 2, stdout='{"ok":false,"code":"OTHER"}', stderr=""),
    )
    called = []
    rc = engine_router.dispatch_rust_or_python(["traps", "scan", "--json"], lambda: (called.append(1), 0)[1])
    assert rc == 2
    assert called == []
    assert "OTHER" in capsys.readouterr().out


def test_shadow_mode_rejected_exit_2(tmp_path: Path, monkeypatch, capsys) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    monkeypatch.setenv("STIGMERIG_ENGINE", "shadow")
    monkeypatch.setattr(engine_router, "resolve_rust_binary", lambda: ["fake-rust"])
    rc = engine_router.dispatch_rust_or_python(
        ["--rig-dir", str(rig_dir), "health", "scan", "--json"],
        lambda: 0,
    )
    assert rc == 2
    err = json.loads(capsys.readouterr().err)
    assert err["code"] == "INVALID_ENGINE"
    assert not (rig_dir / "engine_shadow.jsonl").exists()
