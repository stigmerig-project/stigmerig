"""Cycle 53 regression tests for cold-CLI fast paths (CAND-05 / CAND-11)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
import pytest

from stigmerig.db_helpers import _is_canonical_utc_iso
from stigmerig.policy import _check_budgets_section

SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def _probe_imports(argv: list[str], checked: tuple[str, ...]) -> tuple[int, str, dict[str, bool]]:
    code = (
        f"import json, sys; sys.path.insert(0, {SRC_DIR!r}); "
        "import stigmerig.cli as cli; "
        f"rc = cli.main({argv!r}); "
        f"mods = {{m: (m in sys.modules) for m in {checked!r}}}; "
        "print('__IMPORTS__=' + json.dumps({'rc': rc, 'mods': mods}))"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=False)
    marker = next((ln for ln in proc.stdout.splitlines() if ln.startswith("__IMPORTS__=")), "")
    assert marker, f"Missing marker. stdout={proc.stdout!r} stderr={proc.stderr!r}"
    data = json.loads(marker.split("=", 1)[1])
    out = "\n".join(ln for ln in proc.stdout.splitlines() if not ln.startswith("__IMPORTS__="))
    return int(data["rc"]), out, dict(data["mods"])


def test_policy_check_with_mcp_and_budgets_skips_heavy_imports(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (rig_dir / "rig.json").write_text(
        json.dumps({
            "enforce_code_health": True,
            "budgets": {"max_tokens": 100000, "warn_ratio": 0.8},
            "mcp": {"audit_rbac": True, "roles": {"observer": ["stigmerig_doctor"]}},
        }),
        encoding="utf-8",
    )
    checked = ("stigmerig.mcp_guard", "stigmerig.rules", "sqlite3", "_strptime")
    rc, out, mods = _probe_imports(["--rig-dir", str(rig_dir), "policy", "check", "--json"], checked)
    assert rc == 0
    assert json.loads(out)["ok"] is True
    for mod_name, loaded in mods.items():
        assert loaded is False, f"Unexpected eager import: {mod_name}"


def test_doctor_compact_skips_strptime_and_mcp_guard(tmp_path: Path) -> None:
    from stigmerig.db import StigmeRigDB

    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    checked = ("_strptime", "dataclasses", "inspect", "stigmerig.mcp_guard")
    rc, out, mods = _probe_imports(["--rig-dir", str(rig_dir), "doctor", "--compact"], checked)
    assert rc in (0, 1)
    assert out.strip().startswith("DOCTOR [")
    for mod_name, loaded in mods.items():
        assert loaded is False, f"Unexpected eager import: {mod_name}"


@pytest.mark.parametrize(
    ("ts", "expected"),
    [
        ("2026-12-19T16:50:00Z", True),
        ("2024-02-29T23:59:59Z", True),
        ("2000-02-29T00:00:00Z", True),
        ("1900-02-29T00:00:00Z", False),
        ("2026-02-29T00:00:00Z", False),
        ("2026-02-30T00:00:00Z", False),
        ("2026-13-01T00:00:00Z", False),
        ("2026-12-19T24:00:00Z", False),
        ("0000-12-31T24:00:00Z", False),
        ("0001-00-00T24:00:00Z", False),
        ("2026-12-19T16:50:00+00:00", False),
        ("2026-12-19T16:50:00", False),
    ],
)
def test_is_canonical_utc_iso_calendar_parity(ts: str, expected: bool) -> None:
    assert _is_canonical_utc_iso(ts) is expected


@pytest.mark.parametrize(
    "bad_budget",
    [
        {"warn_ratio": float("nan"), "max_tokens": 100},
        {"warn_ratio": float("inf"), "max_tokens": 100},
        {"warn_ratio": 1.0, "max_tokens": 100},
        {"warn_ratio": 0.0, "max_tokens": 100},
        {"warn_ratio": True, "max_tokens": 100},
        {"max_tokens": 0},
        {"max_tokens": True},
        {"max_usd": float("nan")},
        {"max_usd": -1.0},
        {"warn_ratio": 10**400, "max_tokens": 100},
        {"max_usd": 10**400},
    ],
)
def test_check_budgets_section_matches_rules_validation(bad_budget: dict) -> None:
    issues: list[dict[str, str]] = []
    _check_budgets_section({"budgets": bad_budget}, issues)
    assert any(i["level"] == "FAIL" and i["code"] == "invalid_budgets" for i in issues)
