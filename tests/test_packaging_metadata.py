"""Packaging metadata verification tests for maturin ABI3 and pure-Python fallback."""

from __future__ import annotations

from pathlib import Path
import tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_toml(rel_path: str) -> dict:
    return tomllib.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8"))


def test_pyproject_uses_maturin_zero_dependency_abi3() -> None:
    data = _load_toml("pyproject.toml")
    build = data["build-system"]
    assert build["build-backend"] == "maturin"
    assert any(req.startswith("maturin") for req in build["requires"])

    proj = data["project"]
    assert proj["name"] == "stigmerig"
    assert proj["requires-python"] == ">=3.10"
    assert proj["dependencies"] == []
    assert proj["scripts"]["stigmerig"] == "stigmerig.cli:main"

    maturin = data["tool"]["maturin"]
    assert maturin["manifest-path"] == "crates/stigmerig-cli/Cargo.toml"
    assert maturin["module-name"] == "stigmerig._stigmerig_rust"
    assert maturin["python-source"] == "src"
    assert maturin["features"] == ["python"]
    includes = maturin["include"]
    assert "src/stigmerig/skills/**" in includes
    assert "src/stigmerig/ui/**" in includes
    assert "src/stigmerig/_bin/**" in includes


def test_pure_fallback_pyproject_preserves_setuptools_and_version() -> None:
    primary = _load_toml("pyproject.toml")
    pure = _load_toml("packaging/pyproject-pure.toml")

    assert pure["build-system"]["build-backend"] == "setuptools.build_meta"
    assert pure["project"]["version"] == primary["project"]["version"]
    assert pure["project"]["requires-python"] == primary["project"]["requires-python"]
    assert pure["project"]["dependencies"] == []
    assert pure["project"]["scripts"] == primary["project"]["scripts"]
    assert pure["tool"]["setuptools"]["packages"]["find"]["where"] == ["src"]
