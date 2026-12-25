"""Hermetic regression tests enforcing zero silent catches and structured errors."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from stigmerig.result_types import (
    Err,
    StigmerigError,
    err_result,
    format_error_json,
    format_error_text,
    log_suppressed_error,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "stigmerig"

REMOVED_V018_ALIASES = (
    "TOOL_SPECS",
    "COMPANION_TOOL_SPECS",
    "_resolve_gate_scan_cache_meta",
)
_ALIAS_PATTERN = re.compile(r"\b(" + "|".join(re.escape(name) for name in REMOVED_V018_ALIASES) + r")\b")


def _iter_source_files() -> list[Path]:
    files = sorted(SRC_ROOT.rglob("*.py"))
    assert files, f"Expected Python source files under {SRC_ROOT}"
    return files


def test_zero_bare_except_handlers() -> None:
    """AST-scan src/stigmerig/ and assert zero bare `except:` handlers."""
    hits: list[str] = []
    for path in _iter_source_files():
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ExceptHandler) and node.type is None:
                rel = path.relative_to(REPO_ROOT).as_posix()
                hits.append(f"{rel}:{node.lineno}")
    assert hits == [], f"Bare except handlers found: {hits}"


def test_zero_except_pass_handlers() -> None:
    """AST-scan src/stigmerig/ and assert zero single-statement `except ...: pass` handlers."""
    hits: list[str] = []
    for path in _iter_source_files():
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ExceptHandler)
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            ):
                rel = path.relative_to(REPO_ROOT).as_posix()
                hits.append(f"{rel}:{node.lineno}")
    assert hits == [], f"Single-statement except-pass handlers found: {hits}"


def test_zero_removed_v018_aliases() -> None:
    """Scan src/stigmerig/ and assert zero references to removed @remove-when v0.18.0 aliases."""
    hits: list[str] = []
    for path in _iter_source_files():
        source = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(source.splitlines(), start=1):
            for match in _ALIAS_PATTERN.finditer(line):
                rel = path.relative_to(REPO_ROOT).as_posix()
                hits.append(f"{rel}:{lineno}:{match.group(1)}")
    assert hits == [], f"Removed v0.18.0 alias references found: {hits}"


def test_stigmerig_error_and_err_result() -> None:
    """Verify StigmerigError and err_result wrap all four required error fields."""
    err = StigmerigError(
        code="GATE_FAIL",
        message="Gate verification failed",
        invariant="INV-GATE-01",
        hint="Re-run gate check after fixing findings",
    )
    wrapped = err_result(
        code=err.code,
        message=err.message,
        invariant=err.invariant,
        hint=err.hint,
    )
    assert isinstance(wrapped, Err)
    assert wrapped.error == err
    assert wrapped.error.code == "GATE_FAIL"
    assert wrapped.error.message == "Gate verification failed"
    assert wrapped.error.invariant == "INV-GATE-01"
    assert wrapped.error.hint == "Re-run gate check after fixing findings"


def test_format_error_json_envelope() -> None:
    """Verify format_error_json emits ok=False and error dict with all 4 fields."""
    err = StigmerigError(
        code="E_TEST",
        message="Something broke",
        invariant="INV-00",
        hint="Check inputs",
    )
    payload = format_error_json(err)
    assert payload == {
        "ok": False,
        "error": {
            "code": "E_TEST",
            "message": "Something broke",
            "invariant": "INV-00",
            "hint": "Check inputs",
        },
    }


def test_format_error_text_includes_all_fields() -> None:
    """Verify format_error_text includes code, message, invariant, and hint."""
    err = StigmerigError(
        code="E_TEXT",
        message="Invalid state",
        invariant="INV-STATE",
        hint="Reset workspace state",
    )
    rendered = format_error_text(err)
    assert "E_TEXT" in rendered
    assert "Invalid state" in rendered
    assert "INV-STATE" in rendered
    assert "Reset workspace state" in rendered


def test_log_suppressed_error_silent_by_default(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify log_suppressed_error returns structured dict and is silent when STIGMERIG_VERBOSE is unset."""
    monkeypatch.delenv("STIGMERIG_VERBOSE", raising=False)
    exc = ValueError("corrupt cache entry")
    record = log_suppressed_error("cache.read", exc)

    captured = capsys.readouterr()
    assert captured.err == ""
    assert record == {
        "scope": "cache.read",
        "error_type": "ValueError",
        "message": "corrupt cache entry",
    }


def test_log_suppressed_error_writes_stderr_when_verbose(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify log_suppressed_error emits diagnostic to stderr when verbose=True."""
    monkeypatch.delenv("STIGMERIG_VERBOSE", raising=False)
    exc = OSError("permission denied")
    record = log_suppressed_error("io.cleanup", exc, verbose=True)

    captured = capsys.readouterr()
    assert record == {
        "scope": "io.cleanup",
        "error_type": "OSError",
        "message": "permission denied",
    }
    assert "io.cleanup" in captured.err
    assert "OSError" in captured.err
    assert "permission denied" in captured.err
