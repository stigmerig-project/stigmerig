"""Hermetic unit tests for Cycle 31 Track B RBAC stats sanitization and surface parity."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, mcp_server, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.telemetry import _read_mcp_rbac_stats_dir, _safe_rbac_key  # noqa: E402


def _synthetic_canaries() -> dict[str, str]:
    """Construct synthetic secret/canary tokens dynamically to keep entropy scan clean."""
    return {
        "sk_live": "sk_" + "live_" + "abc123def456ghi789",
        "ghp": "gh" + "p_" + ("A" * 24),
        "akia": "AK" + "IA" + ("0" * 16),
        "aiza": "AI" + "za" + ("B" * 35),
        "bearer": "Bea" + "rer " + ("x" * 24),
        "pem": "BEGIN " + "RSA " + "PRIVATE KEY",
    }


def _tampered_payload(canaries: dict[str, str], updated_at: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "allow": 9,
        "deny": 7,
        "by_tool": {
            "stigmerig_doctor": {"allow": 3, "deny": 1, "canary": canaries["sk_live"]},
            "stigmerig_doctor\n": {"allow": 2, "deny": 4},
            canaries["sk_live"]: {"allow": 1, "deny": 2},
            canaries["ghp"]: {"allow": 4, "deny": 3},
            "scalar_tool": 42,
            "list_tool": [1, 2],
            "bad_counts": {"allow": True, "deny": -5},
        },
        "by_role": {
            "default": {"allow": 2, "deny": 1, "canary": canaries["bearer"]},
            "default\r": {"allow": 1, "deny": 2},
            canaries["akia"]: {"allow": 0, "deny": 2},
            "scalar_role": "bad",
            "list_role": ["x"],
            "bad_role": {"allow": -1, "deny": False},
        },
        "by_reason": {
            "allowed": 3,
            "allowed\n": 4,
            "denied_tool": 2,
            canaries["aiza"]: 1,
            canaries["pem"]: 2,
            "bool_reason": True,
            "neg_reason": -2,
            "str_reason": "99",
        },
        "updated_at": updated_at,
    }


def _write_tampered_rig(tmp_path: Path, updated_at: Any = "2026-12-19T01:02:03Z") -> tuple[StigmeRigDB, dict[str, str]]:
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    canaries = _synthetic_canaries()
    (rig.rig_dir / "rig.json").write_text(json.dumps({"mcp": {"audit_rbac": True}}), encoding="utf-8")
    (rig.rig_dir / "mcp_rbac_stats.json").write_text(
        json.dumps(_tampered_payload(canaries, updated_at)),
        encoding="utf-8",
    )
    return rig, canaries


def test_safe_rbac_key_legit_controls_empty_and_truncation() -> None:
    """Legitimate keys pass unchanged; control chars stripped; empty redacted; >64 truncated."""
    for legit in ("stigmerig_doctor", "default", "<other>", "denied_tool"):
        assert _safe_rbac_key(legit) == legit

    assert _safe_rbac_key("allowed\n") == "allowed"
    assert _safe_rbac_key("tool\x1b\x07\r\t\x00\x7f_ok") == "tool_ok"
    assert _safe_rbac_key("\x1b[31mwarn\x1b[0m") == "[31mwarn[0m"
    assert _safe_rbac_key("") == "<redacted>"
    assert _safe_rbac_key("\x1b\n\r\t\x7f") == "<redacted>"

    long_key = "tool_" + ("k" * 80)
    sanitized = _safe_rbac_key(long_key)
    assert len(sanitized) == 64
    assert sanitized == long_key[:64]


def test_safe_rbac_key_redacts_synthetic_secrets() -> None:
    """Synthetic secret/token/PEM patterns in RBAC keys collapse to <redacted>."""
    canaries = _synthetic_canaries()
    for name, token in canaries.items():
        assert _safe_rbac_key(token) == "<redacted>", f"failed to redact {name}"
        assert _safe_rbac_key(f"prefix_{token}_suffix") == "<redacted>", f"failed on wrapped {name}"


def test_read_mcp_rbac_stats_dir_sanitizes_tables_and_collisions(tmp_path: Path) -> None:
    """_read_mcp_rbac_stats_dir strips nested secrets, invalid types, and sums key collisions."""
    rig, _ = _write_tampered_rig(tmp_path)
    stats = _read_mcp_rbac_stats_dir(rig.rig_dir)

    assert stats["enabled"] is True
    assert stats["allow"] == 9
    assert stats["deny"] == 7
    assert stats["updated_at"] == "2026-12-19T01:02:03Z"

    assert stats["by_tool"] == {
        "stigmerig_doctor": {"allow": 5, "deny": 5},
        "<redacted>": {"allow": 5, "deny": 5},
        "bad_counts": {"allow": 0, "deny": 0},
    }
    assert stats["by_role"] == {
        "default": {"allow": 3, "deny": 3},
        "<redacted>": {"allow": 0, "deny": 2},
        "bad_role": {"allow": 0, "deny": 0},
    }
    assert stats["by_reason"] == {
        "allowed": 7,
        "denied_tool": 2,
        "<redacted>": 3,
    }


@pytest.mark.parametrize(
    ("raw_ts", "expected"),
    [
        ("\x1b[31m2026-12-19T01:02:03Z\x1b[0m", None),
        ("sk_" + "live_" + "abc123def456ghi789", None),
        ("2026-12-19T01:02:03." + ("0" * 50) + "Z", None),
        ("2026-12-19T01:02:03Z", "2026-12-19T01:02:03Z"),
    ],
)
def test_read_mcp_rbac_stats_dir_updated_at_sanitization(
    tmp_path: Path, raw_ts: str, expected: str | None
) -> None:
    """Invalid, ANSI, canary, or >64-char updated_at becomes None; valid ISO is preserved."""
    rig, _ = _write_tampered_rig(tmp_path, updated_at=raw_ts)
    stats = _read_mcp_rbac_stats_dir(rig.rig_dir)
    assert stats["updated_at"] == expected


def test_read_mcp_rbac_stats_dir_caps_distinct_keys_at_64_plus_other(tmp_path: Path) -> None:
    """Tables exceeding 64 distinct keys cap at 64 entries plus <other> rollup bucket."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    (rig.rig_dir / "rig.json").write_text(json.dumps({"mcp": {"audit_rbac": True}}), encoding="utf-8")
    payload = {
        "schema_version": 1,
        "allow": 70,
        "deny": 70,
        "by_tool": {f"tool_{i:02d}": {"allow": 1, "deny": 1} for i in range(70)},
        "by_role": {f"role_{i:02d}": {"allow": 1, "deny": 1} for i in range(70)},
        "by_reason": {f"reason_{i:02d}": 1 for i in range(70)},
        "updated_at": "2026-12-19T01:02:03Z",
    }
    (rig.rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(payload), encoding="utf-8")

    stats = _read_mcp_rbac_stats_dir(rig.rig_dir)
    for field in ("by_tool", "by_role", "by_reason"):
        assert len(stats[field]) == 65
        assert "<other>" in stats[field]
    assert stats["by_tool"]["<other>"] == {"allow": 6, "deny": 6}
    assert stats["by_role"]["<other>"] == {"allow": 6, "deny": 6}
    assert stats["by_reason"]["<other>"] == 6


def _run_cli_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[str, dict[str, Any]]:
    rc = cli.main(argv)
    assert rc == 0
    raw = capsys.readouterr().out
    return raw, json.loads(raw)


def test_surface_parity_and_zero_canary_leak_across_outputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """All 5 telemetry/governance surfaces agree on sanitized RBAC stats with zero canary leakage."""
    rig, canaries = _write_tampered_rig(tmp_path)
    capsys.readouterr()

    cli_metrics_raw, cli_metrics = _run_cli_json(["--rig-dir", str(rig.rig_dir), "telemetry", "metrics", "--json"], capsys)
    inproc_rc, inproc_raw = mcp_server._inproc_telemetry("stigmerig_telemetry_metrics", {}, rig)
    assert inproc_rc == 0
    inproc_metrics = json.loads(inproc_raw)

    cli_rbac_raw, cli_rbac = _run_cli_json(["--rig-dir", str(rig.rig_dir), "telemetry", "rbac", "--json"], capsys)
    cli_otel_raw, cli_otel = _run_cli_json(["--rig-dir", str(rig.rig_dir), "telemetry", "otel", "--include-governance"], capsys)
    bundle = ui_actions.build_governance_bundle(rig.rig_dir)
    bundle_raw = json.dumps(bundle)

    for serialized in (cli_metrics_raw, inproc_raw, cli_rbac_raw, cli_otel_raw, bundle_raw):
        for token in canaries.values():
            assert token not in serialized

    assert cli_metrics["mcp_rbac"] == inproc_metrics["mcp_rbac"]
    assert cli_metrics["mcp_rbac"]["by_tool"]["stigmerig_doctor"] == {"allow": 5, "deny": 5}
    assert cli_metrics["mcp_rbac"]["by_reason"]["allowed"] == 7

    assert bundle["rbac"] == cli_rbac
    assert cli_rbac["allow"] == 9 and cli_rbac["deny"] == 7 and cli_rbac["total"] == 16
    assert {"name": "stigmerig_doctor", "deny": 5} in cli_rbac["top_denied_tools"]
    assert {"name": "default", "deny": 3} in cli_rbac["top_denied_roles"]
    assert all(item["reason"] != "allowed" for item in cli_rbac["top_deny_reasons"])
    assert {"reason": "denied_tool", "count": 2} in cli_rbac["top_deny_reasons"]

    spans = cli_otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    rbac_span = next(s for s in spans if s["name"] == "stigmerig.mcp_rbac")
    attrs = {a["key"]: a["value"] for a in rbac_span["attributes"]}
    assert attrs["stigmerig.mcp_rbac.allow_count"] == {"intValue": 9}
    assert attrs["stigmerig.mcp_rbac.deny_count"] == {"intValue": 7}
