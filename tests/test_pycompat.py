"""Red-first tests for offline Python 3.10 AST compatibility checker (A1.2)."""

from __future__ import annotations

from pathlib import Path

from stigmerig.pycompat import check_python_compat


def test_clean_tree_passes_and_respects_budget() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "stigmerig"
    res = check_python_compat(src_root)
    assert res["ok"] is True
    assert res["files_checked"] >= 40
    assert res["violations"] == []
    assert res["elapsed_ms"] < 3000.0


def test_detects_except_star_syntax_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad_syntax.py"
    bad.write_text("try:\n    pass\nexcept* ValueError:\n    pass\n", encoding="utf-8")
    res = check_python_compat(tmp_path)
    assert res["ok"] is False
    assert res["files_checked"] == 1
    assert any(v["rule"] == "syntax_py310" for v in res["violations"])


def test_detects_py311_stdlib_denylist(tmp_path: Path) -> None:
    sample = tmp_path / "bad_imports.py"
    sample.write_text(
        "import tomllib\n"
        "from datetime import UTC\n"
        "from typing import Self\n"
        "x = ExceptionGroup('m', [])\n",
        encoding="utf-8",
    )
    res = check_python_compat(tmp_path)
    assert res["ok"] is False
    rules = {v["rule"] for v in res["violations"]}
    assert "tomllib" in rules
    assert "datetime.UTC" in rules
    assert "typing.Self" in rules
    assert "ExceptionGroup" in rules


def test_guarded_tomllib_import_passes(tmp_path: Path) -> None:
    guarded = tmp_path / "guarded.py"
    guarded.write_text(
        "try:\n"
        "    import tomllib\n"
        "except ImportError:\n"
        "    tomllib = None\n",
        encoding="utf-8",
    )
    assert check_python_compat(guarded)["ok"] is True


def test_caps_violations_at_20(tmp_path: Path) -> None:
    lines = "\n".join(f"import tomllib as t{i}" for i in range(25))
    (tmp_path / "many.py").write_text(lines + "\n", encoding="utf-8")
    res = check_python_compat(tmp_path)
    assert res["ok"] is False
    assert len(res["violations"]) == 20
