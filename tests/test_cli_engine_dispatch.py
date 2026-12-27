"""Tests for STIGMERIG_ENGINE dispatch seam inside cli.py (independent of native binary)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import pytest

from stigmerig import cli


def test_unset_engine_dispatches_to_rust_via_fake_bin(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = tmp_path / "fake_stigmerig.py"
    fake.write_text("import sys; sys.exit(42)\n", encoding="utf-8")
    monkeypatch.delenv("STIGMERIG_ENGINE", raising=False)
    monkeypatch.setenv("STIGMERIG_BIN", f"{sys.executable} {fake}")
    rc = cli.main(["--help"])
    assert rc == 42


def test_python_engine_stays_on_python_help(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "python")
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "Sovereign local-first" in capsys.readouterr().out


def test_shadow_engine_rejected_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "shadow")
    rc = cli.main(["--help"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "INVALID_ENGINE"


def test_missing_bin_help_falls_back_to_python_with_warning(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("STIGMERIG_ENGINE", raising=False)
    monkeypatch.setenv("STIGMERIG_BIN", str(tmp_path / "missing-cli.exe"))
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "Sovereign local-first" in captured.out
    assert "native binary missing" in captured.err


def test_rust_mode_missing_bin_returns_typed_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "rust")
    monkeypatch.setenv("STIGMERIG_BIN", str(tmp_path / "missing-cli.exe"))
    rc = cli.main(["task", "list"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["code"] == "RUST_BIN_MISSING"
    remediation = payload["remediation"].lower()
    assert "sdist" in remediation or "cargo" in remediation


def test_invalid_engine_fails_closed_exit_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("STIGMERIG_ENGINE", "bogus")
    rc = cli.main(["--help"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().err)
    assert payload["code"] == "INVALID_ENGINE"


def test_stigmerig_db_lazy_proxy_preserved() -> None:
    assert callable(cli.StigmeRigDB)
