"""Hermetic unit tests for stigmerig gate --entropy DLP scanning and cache isolation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import gate as gate_mod  # noqa: E402
from stigmerig import gate_blob_cache  # noqa: E402
from stigmerig.cli_dispatch import _fast_parse_gate, try_fast_stateless_argv  # noqa: E402
from stigmerig.gate import _scan_texts_for_secrets, run_gate  # noqa: E402
from stigmerig.leaks import find_entropy_findings, shannon_entropy  # noqa: E402

# 31 distinct characters (H ~= 4.95 >= 4.5); does not match DEFAULT_SECRET_PATTERNS.
_HIGH_ENTROPY_SECRET = "k9Qm2vL8pR5wZ1nB4cY7jF3xT6hD0gA"
_SHA256_HEX_DIGEST = "0123456789abcdef" * 4


@pytest.fixture(autouse=True)
def _clear_ci_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure CI=true on GitHub Actions does not bypass gate blob cache assertions."""
    monkeypatch.delenv("CI", raising=False)


def _setup_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Tuple[Path, Path]:
    ws_root = tmp_path / "repo"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}, indent=2) + "\n", encoding="utf-8")
    (rig_dir / "traps.json").write_text(json.dumps({"version": 1, "traps": []}, indent=2) + "\n", encoding="utf-8")
    monkeypatch.chdir(ws_root)
    return ws_root, rig_dir


def _install_secret_counter(monkeypatch: pytest.MonkeyPatch) -> Dict[str, int]:
    counts = {"secrets": 0}
    orig_secrets = gate_mod._scan_texts_for_secrets

    def counted_secrets(*args: Any, **kwargs: Any) -> Any:
        counts["secrets"] += 1
        return orig_secrets(*args, **kwargs)

    monkeypatch.setattr(gate_mod, "_scan_texts_for_secrets", counted_secrets)
    return counts


@pytest.mark.parametrize("mode", ["changed", "staged", "full"])
def test_gate_entropy_catches_high_entropy_assignment_across_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """High-entropy assignment (H >= 4.5) is caught in changed, staged, and full modes with --entropy."""
    assert shannon_entropy(_HIGH_ENTROPY_SECRET) >= 4.5
    ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    (ws_root / "app.py").write_text(f'api_key = "{_HIGH_ENTROPY_SECRET}"\n', encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    clean_res = run_gate(rig_dir, mode=mode, entropy=False)
    assert clean_res["ok"] is True
    assert clean_res["gates"]["secrets"] is True
    assert clean_res["violations"] == []

    entropy_res = run_gate(rig_dir, mode=mode, entropy=True)
    assert entropy_res["ok"] is False
    assert entropy_res["mode"] == mode
    assert entropy_res["gates"]["secrets"] is False
    assert len(entropy_res["violations"]) == 1
    assert entropy_res["violations"][0]["gate"] == "secrets"
    assert entropy_res["violations"][0]["path"] == "app.py"
    assert "High-entropy" in entropy_res["violations"][0]["message"]


def test_gate_entropy_cache_isolation_and_toggle_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Toggling entropy busts gate_blob_cache via config_digest without stale leak or false hit."""
    ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    (ws_root / "app.py").write_text(f'token = "{_HIGH_ENTROPY_SECRET}"\n', encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])
    counts = _install_secret_counter(monkeypatch)
    cache_path = gate_blob_cache.cache_file_path(rig_dir.resolve())

    # 1. Cold run with entropy=False misses entropy secret and seeds :entropy=0 cache.
    res_off_1 = run_gate(rig_dir, mode="changed", entropy=False)
    assert res_off_1["ok"] is True
    assert res_off_1["gates"]["secrets"] is True
    assert counts["secrets"] == 1
    cache_1 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cache_1["schema_version"] == 1
    assert isinstance(cache_1["config_digest"], str) and cache_1["config_digest"]

    # 2. Subsequent run with entropy=True busts cache (:entropy=0 -> :entropy=1) and catches secret.
    res_on_1 = run_gate(rig_dir, mode="changed", entropy=True)
    assert res_on_1["ok"] is False
    assert res_on_1["gates"]["secrets"] is False
    assert len(res_on_1["violations"]) == 1
    assert counts["secrets"] == 2
    cache_2 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cache_2["config_digest"] != cache_1["config_digest"]

    # 3. Second entropy=True run is a warm cache hit (counter does not increment).
    res_on_2 = run_gate(rig_dir, mode="changed", entropy=True)
    assert res_on_2 == res_on_1
    assert counts["secrets"] == 2

    # 4. Toggling back to entropy=False busts :entropy=1 cache and does not leak cached entropy finding.
    res_off_2 = run_gate(rig_dir, mode="changed", entropy=False)
    assert res_off_2["ok"] is True
    assert res_off_2["gates"]["secrets"] is True
    assert res_off_2["violations"] == []
    assert counts["secrets"] == 3
    cache_3 = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cache_3["config_digest"] == cache_1["config_digest"]
    assert cache_3["config_digest"] != cache_2["config_digest"]


def test_gate_entropy_suppresses_comments_sha256_placeholders_and_non_scannable_exts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Comments, 64-hex SHA-256 digests, placeholder prefixes, and non-scannable files are ignored."""
    ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    py_content = "\n".join([
        f'# api_key = "{_HIGH_ENTROPY_SECRET}"',
        f'// token = "{_HIGH_ENTROPY_SECRET}"',
        f'/* secret = "{_HIGH_ENTROPY_SECRET}" */',
        f'* password = "{_HIGH_ENTROPY_SECRET}"',
        f'token = "{_SHA256_HEX_DIGEST}"',
        f'api_key = "test_{_HIGH_ENTROPY_SECRET}"',
        f'token = "example_{_HIGH_ENTROPY_SECRET}"',
        f'secret = "dummy_{_HIGH_ENTROPY_SECRET}"',
        f'password = "changeme_{_HIGH_ENTROPY_SECRET}"',
        f'auth = "xxxx_{_HIGH_ENTROPY_SECRET}"',
    ]) + "\n"
    (ws_root / "safe.py").write_text(py_content, encoding="utf-8")
    (ws_root / "data.bin").write_text(f'api_key = "{_HIGH_ENTROPY_SECRET}"\n', encoding="utf-8")

    assert find_entropy_findings("safe.py", py_content) == []
    direct_hits = _scan_texts_for_secrets(
        {"safe.py": py_content, "data.bin": f'api_key = "{_HIGH_ENTROPY_SECRET}"\n'},
        {"secrets": {"extra_patterns": ()}},
        (),
        entropy=True,
    )
    assert direct_hits == []

    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["safe.py", "data.bin"])
    for mode in ("changed", "full"):
        res = run_gate(rig_dir, mode=mode, entropy=True)
        assert res["ok"] is True
        assert res["gates"]["secrets"] is True
        assert res["violations"] == []


def test_fast_parse_gate_and_cli_entropy_compact_json_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """_fast_parse_gate and CLI fast-path handle --entropy with --changed --json --compact."""
    parsed_with = _fast_parse_gate(None, ["--changed", "--json", "--compact", "--entropy"])
    assert parsed_with is not None
    assert parsed_with.command == "gate"
    assert parsed_with.changed is True
    assert parsed_with.json is True
    assert parsed_with.compact is True
    assert parsed_with.entropy is True

    parsed_without = _fast_parse_gate(None, ["--changed", "--json", "--compact"])
    assert parsed_without is not None
    assert parsed_without.entropy is False

    ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    (ws_root / "app.py").write_text(f'secret = "{_HIGH_ENTROPY_SECRET}"\n', encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    argv: List[str] = ["--rig-dir", str(rig_dir), "gate", "--changed", "--json", "--compact", "--entropy"]
    fast_ns = try_fast_stateless_argv(argv)
    assert fast_ns is not None
    assert fast_ns.entropy is True
    assert fast_ns.compact is True
    assert fast_ns.json is True
    assert fast_ns.changed is True

    rc = cli.main(argv)
    assert rc == 1
    out = capsys.readouterr().out.strip()
    assert "\n" not in out
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["gates"]["secrets"] is False
    assert len(payload["violations"]) == 1
