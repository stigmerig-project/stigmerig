"""Tests for TSK-V07-41 polyglot Red-First receipt validation and Cowan gate hints."""

from __future__ import annotations

import json
import shlex
import time
from pathlib import Path

import pytest

from stigmerig import cli, gate
from stigmerig.guide import render_guide


@pytest.mark.parametrize(
    ("runner", "content"),
    [
        ("pytest", "FAILED tests/test_foo.py::test_bar - AssertionError: 1 != 2\n1 failed in 0.12s\n"),
        ("go", "--- FAIL: TestHandler (0.01s)\n    handler_test.go:12: got 200, want 401\nFAIL\texample.com/pkg\t0.02s\n"),
        ("cargo", "test tests::rejects_bad_input ... FAILED\r\ntest result: FAILED. 0 passed; 1 failed; 0 ignored\r\n"),
        ("vitest", " FAIL  src/app.test.ts > renders safely\nAssertionError: expected true to be false\n Tests  1 failed (1)\n"),
    ],
)
def test_validate_red_receipt_accepts_all_four_runners(
    tmp_path: Path, runner: str, content: str
) -> None:
    receipt = tmp_path / f"{runner}-red.txt"
    receipt.write_bytes(content.encode("utf-8"))
    res = gate.validate_red_receipt(receipt, runner="auto", ws_root=tmp_path)
    assert res["ok"] is True
    assert res["runner"] == runner
    assert res["valid_red"] is True


@pytest.mark.parametrize(
    "content",
    [
        "",
        "   \n\t\n",
        "4 passed in 0.10s\n",
        "PASS\nok  \texample.com/pkg\t0.01s\n",
        "test result: ok. 5 passed; 0 failed; 0 ignored\n",
        "5 passed, 0 failed in 0.10s\n",
        "1 failed login attempt rejected\n10 passed in 0.1s\n",
        "  FAIL closed check passed\nPASS\n",
        "Tests 3 passed (3)\n",
        "random non-runner log output with no summary\n",
    ],
)
def test_validate_red_receipt_rejects_empty_passing_or_malformed(
    tmp_path: Path, content: str
) -> None:
    receipt = tmp_path / "bad-red.txt"
    receipt.write_text(content, encoding="utf-8")
    res = gate.validate_red_receipt(receipt, runner="auto", ws_root=tmp_path)
    assert res["ok"] is False
    assert res["valid_red"] is False


def test_validate_red_receipt_rejects_import_error_on_existing_module_and_ansi(
    tmp_path: Path,
) -> None:
    mod_file = tmp_path / "src" / "pkg" / "existing.py"
    mod_file.parent.mkdir(parents=True)
    mod_file.write_text("VALUE = 1\n", encoding="utf-8")

    bad_receipt = tmp_path / "bad-import.txt"
    bad_receipt.write_text(
        "\x1b[31mERROR collecting tests/test_x.py\x1b[0m\n"
        "ModuleNotFoundError: No module named 'pkg.existing'\n",
        encoding="utf-8",
    )
    res_bad = gate.validate_red_receipt(bad_receipt, runner="pytest", ws_root=tmp_path)
    assert res_bad["ok"] is False
    assert "existing" in str(res_bad.get("reason", "")).lower()

    good_receipt = tmp_path / "new-module.txt"
    good_receipt.write_text(
        "\x1b[31mERROR collecting tests/test_new.py\x1b[0m\n"
        "ModuleNotFoundError: No module named 'pkg.brand_new_mod'\n",
        encoding="utf-8",
    )
    res_good = gate.validate_red_receipt(good_receipt, runner="pytest", ws_root=tmp_path)
    assert res_good["ok"] is True


def test_module_exists_under_root_blocks_traversal_and_null_byte(tmp_path: Path) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("X = 1\n", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    for bad in ("../outside", "/abs/mod", "C:/mod", "\\win\\mod", "a\x00b", ".", ".."):
        assert gate._module_exists_under_root(ws, bad) is False


def test_validate_red_receipt_blocks_outside_root_and_sentinel(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside-red.txt"
    outside.write_text("FAILED tests/test_a.py::test_x\n1 failed in 0.05s\n", encoding="utf-8")
    res_out = gate.validate_red_receipt(outside, ws_root=ws)
    assert res_out["ok"] is False
    assert "escape" in res_out["reason"].lower()

    sent_dir = ws / "restricted_area"
    sent_dir.mkdir()
    (sent_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    sent_file = sent_dir / "red.txt"
    sent_file.write_text("FAILED tests/test_a.py::test_x\n1 failed in 0.05s\n", encoding="utf-8")
    res_sent = gate.validate_red_receipt(sent_file, ws_root=ws)
    assert res_sent["ok"] is False
    assert "sentinel" in res_sent["reason"].lower()


def test_validate_red_receipt_redos_safe_and_rejects_binary(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    huge_nl = ws / "newlines.txt"
    huge_nl.write_text("\n" * 100_000 + "x", encoding="utf-8")
    t0 = time.perf_counter()
    res_nl = gate.validate_red_receipt(huge_nl, ws_root=ws)
    assert res_nl["ok"] is False
    assert (time.perf_counter() - t0) < 1.0

    binary = ws / "bin.txt"
    binary.write_bytes(b"\xff\xfe\x00\x01")
    res_bin = gate.validate_red_receipt(binary, ws_root=ws)
    assert res_bin["ok"] is False


def test_validate_red_receipt_cli_and_cowan_shlex_hints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws_root = tmp_path / "my rig"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    red_file = ws_root / "my red receipt.txt"
    red_file.write_text("FAILED tests/test_a.py::test_x\n1 failed in 0.05s\n", encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--verify-red", str(red_file), "--runner", "pytest", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["runner"] == "pytest"

    bad_file = ws_root / "my pass receipt.txt"
    bad_file.write_text("1 passed in 0.01s\n", encoding="utf-8")
    rc_bad = cli.main(["--rig-dir", str(rig_dir), "gate", "--verify-red", str(bad_file)])
    assert rc_bad == 1
    out = capsys.readouterr().out.strip()
    lines = [ln for ln in out.splitlines() if ln.strip()]
    assert len(lines) <= 4
    assert shlex.quote(str(bad_file)) in out

    cowan = gate._format_red_receipt_cowan({
        "ok": False,
        "runner": "pytest",
        "reason": "line1\nline2\nline3",
        "next_command": "stigmerig gate --verify-red='a\nb\x1b[31m'",
    })
    assert len([ln for ln in cowan.splitlines() if ln.strip()]) <= 4
    assert "\x1b[" not in cowan


def test_format_gate_text_cowan_cap_and_guide_lists_verify_red() -> None:
    report = {
        "ok": False,
        "mode": "changed",
        "scanned_files": 20,
        "gates": {"secrets": False, "traps": True, "health_diff": True, "test_lock": True, "high_friction": True},
        "violations": [{"gate": "secrets", "path": f"src/f{i}.py", "line": i, "message": "hit"} for i in range(1, 12)],
        "next_action": "fix",
    }
    text = gate._format_gate_text(report)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert len(lines) <= 4, f"Expected <=4 Cowan blocks, got {len(lines)}: {text}"

    guide_gate = json.loads(render_guide(topic="gate", as_json=True))["spec"]
    assert "--verify-red" in guide_gate["flags"]
    assert "--runner" in guide_gate["flags"]
    assert "path" in guide_gate["json_keys"]
    assert "next_command" in guide_gate["json_keys"]
    assert any("--verify-red" in cmd for cmd in guide_gate["commands"])
