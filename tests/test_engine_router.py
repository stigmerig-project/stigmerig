"""Tests for STIGMERIG_ENGINE router defaulting safely to pure Python."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import pytest

from stigmerig.engine_router import (
    dispatch_rust_or_shadow,
    is_native_slice_argv,
    resolve_engine_mode,
    resolve_rust_binary,
)


def test_default_engine_is_python(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("STIGMERIG_ENGINE", raising=False)
    assert resolve_engine_mode() == "python"
    assert dispatch_rust_or_shadow(["task", "list"], lambda: 0) is None


def test_invalid_engine_fails_closed(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "wasm")
    rc = dispatch_rust_or_shadow(["--help"], lambda: 0)
    assert rc == 2
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
    assert err["code"] == "INVALID_ENGINE"


def test_native_slice_allowlist() -> None:
    assert is_native_slice_argv(["--help"]) is True
    assert is_native_slice_argv(["--rig-dir", "myrig", "task", "list", "--json"]) is True
    assert is_native_slice_argv(["task", "get", "--id", "TSK-1"]) is True
    assert is_native_slice_argv(["task", "claim", "--id", "TSK-1", "--agent", "a"]) is True
    assert is_native_slice_argv(["task", "review", "--id", "TSK-1", "--agent", "a", "--summary", "ok"]) is True
    assert is_native_slice_argv(["audit", "verify", "--json"]) is True
    assert is_native_slice_argv(["guide", "--json"]) is True
    assert is_native_slice_argv(["refocus", "--no-git"]) is True

    assert is_native_slice_argv(["init"]) is False
    assert is_native_slice_argv(["task", "create", "--id", "T", "--title", "X"]) is False
    assert is_native_slice_argv(["task", "approve", "--id", "T", "--verifier", "v"]) is False
    assert is_native_slice_argv(["gate", "--changed"]) is True
    assert is_native_slice_argv(["gate", "--full"]) is False
    assert is_native_slice_argv(["doctor", "--json"]) is False


def test_missing_binary_returns_typed_rust_bin_missing_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setenv("STIGMERIG_BIN", str(tmp_path / "does-not-exist.exe"))
    assert resolve_rust_binary() is None
    rc = dispatch_rust_or_shadow(["task", "list"], lambda: 0)
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["code"] == "RUST_BIN_MISSING"
    assert payload["violated_invariant"] == "engine_binary_present"


def test_unsupported_command_stays_on_python_even_in_rust_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    assert dispatch_rust_or_shadow(["gate", "--full"], lambda: 0) is None


def test_rust_mode_invokes_fake_binary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = tmp_path / "fake_bin.py"
    fake.write_text("import sys; print('fake-rust-ok'); sys.exit(0)\n", encoding="utf-8")
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setenv("STIGMERIG_BIN", f"{sys.executable} {fake}")
    rc = dispatch_rust_or_shadow(["--help"], lambda: 99)
    assert rc == 0
