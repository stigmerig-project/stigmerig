"""Red-First contract and bypass-corpus tests for v1.2.0 `hook pre-tool` and `install --with-hooks`."""

from __future__ import annotations

import builtins
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest


def _init_test_rig(repo: Path, *, enforce_test_lock: bool = True) -> Path:
    """Initialize a clean `.stigmerig` directory under `repo`."""
    from stigmerig.db import StigmeRigDB

    rig_dir = repo / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8")) if rig_json.is_file() else {}
    cfg["enforce_test_lock"] = enforce_test_lock
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return rig_dir


def _run_hook_cli(
    rig_dir: Path,
    payload: str | bytes,
    *,
    client: str = "claude",
    engine: str = "python",
    cwd: Path | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    """Invoke `hook pre-tool` via Python fallback or native Rust binary."""
    env = os.environ.copy()
    if engine == "rust":
        from stigmerig.engine_router import resolve_rust_binary

        rust_bin = resolve_rust_binary()
        assert rust_bin is not None, "Native Rust binary not found for rust_direct test"
        cmd = [*rust_bin, "--rig-dir", str(rig_dir), "hook", "pre-tool", "--client", client, "--json"]
    else:
        env["STIGMERIG_ENGINE"] = "python"
        cmd = [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "hook", "pre-tool", "--client", client, "--json"]

    raw_bytes = payload.encode("utf-8") if isinstance(payload, str) else payload
    proc = subprocess.run(
        cmd,
        input=raw_bytes,
        capture_output=True,
        cwd=str(cwd or rig_dir.parent),
        env=env,
        timeout=15,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    try:
        parsed = json.loads(stdout) if stdout else None
    except json.JSONDecodeError:
        parsed = None
    return proc.returncode, parsed, stdout


def _assert_denied(rc: int, data: dict[str, Any] | None, stdout: str, client: str) -> dict[str, Any]:
    """Assert standard fail-closed deny contract."""
    assert rc == 2, f"Expected exit 2, got {rc}; stdout={stdout!r}"
    assert isinstance(data, dict), f"Expected JSON object on stdout, got: {stdout!r}"
    assert data.get("ok") is False
    assert data.get("decision") == "deny"
    assert isinstance(data.get("code"), str) and data["code"]
    assert isinstance(data.get("reason"), str) and data["reason"]
    assert isinstance(data.get("fix"), str) and data["fix"].startswith("Fix:")
    assert data.get("client") == client
    return data


def _fetch_audit_rows(rig_dir: Path, action: str) -> list[dict[str, Any]]:
    """Query `audit.db` for rows matching `action`."""
    conn = sqlite3.connect(str(rig_dir / "audit.db"))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, action, verification_status, payload_hash, entry_hash FROM audit_log WHERE action = ? ORDER BY id DESC",
            (action,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _create_dir_link_or_junction(link_path: Path, target: Path) -> bool:
    """Create a directory symlink or Windows NTFS junction; return False on privilege error."""
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target)],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return True
    try:
        os.symlink(target, link_path, target_is_directory=True)
        return True
    except OSError:
        return False


@pytest.mark.parametrize("client", ["claude", "antigravity", "cursor", "generic"])
def test_hook_pretool_python_unknown_tool_allows(tmp_path: Path, client: str) -> None:
    """Unknown tool names fail-open with exit 0 and allow decision."""
    rig_dir = _init_test_rig(tmp_path)
    payload = json.dumps({"tool_name": "UnknownCustomTool", "tool_input": {"foo": "bar"}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client=client, engine="python")
    assert rc == 0, f"Expected exit 0, got {rc}; stdout={stdout!r}"
    assert isinstance(data, dict)
    assert data.get("ok") is True
    assert data.get("decision") == "allow"
    assert data.get("client") == client


@pytest.mark.rust_direct
@pytest.mark.parametrize("client", ["claude", "antigravity", "cursor", "generic"])
def test_hook_pretool_rust_direct_unknown_tool_allows(tmp_path: Path, client: str) -> None:
    """Rust direct binary allows unknown tool names across all supported clients."""
    rig_dir = _init_test_rig(tmp_path)
    payload = json.dumps({"tool_name": "UnknownCustomTool", "tool_input": {"foo": "bar"}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client=client, engine="rust")
    assert rc == 0, f"Expected exit 0, got {rc}; stdout={stdout!r}"
    assert isinstance(data, dict)
    assert data.get("ok") is True
    assert data.get("decision") == "allow"
    assert data.get("client") == client


@pytest.mark.parametrize(
    "payload",
    [
        "{not valid json",
        "x" * 65537,
    ],
    ids=["malformed_json", "oversized_65537_bytes"],
)
def test_hook_pretool_stdin_malformed_or_oversized_denies(tmp_path: Path, payload: str) -> None:
    """Malformed JSON or stdin exceeding 65536 bytes must deny with exit 2."""
    rig_dir = _init_test_rig(tmp_path)
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    _assert_denied(rc, data, stdout, "claude")


@pytest.mark.rust_direct
def test_hook_pretool_rust_direct_oversized_stdin_denies(tmp_path: Path) -> None:
    """Rust direct binary denies oversized (>64 KiB) stdin with exit 2."""
    rig_dir = _init_test_rig(tmp_path)
    rc, data, stdout = _run_hook_cli(rig_dir, "{" + (" " * 65540) + "}", client="cursor", engine="rust")
    _assert_denied(rc, data, stdout, "cursor")


@pytest.mark.parametrize(
    ("tool_name", "payload_builder"),
    [
        ("Edit", lambda p: {"tool_name": "Edit", "tool_input": {"file_path": p}}),
        ("Write", lambda p: {"tool_name": "Write", "tool_input": {"file_path": p}}),
        ("MultiEdit", lambda p: {"tool_name": "MultiEdit", "tool_input": {"file_path": p}}),
        ("NotebookEdit", lambda p: {"tool_name": "NotebookEdit", "tool_input": {"file_path": p}}),
        ("edit_file", lambda p: {"tool_name": "edit_file", "tool_input": {"path": p}}),
        ("write_file", lambda p: {"tool_name": "write_file", "tool_input": {"Path": p}}),
        ("write_to_file", lambda p: {"tool_name": "write_to_file", "tool_input": {"TargetFile": p}}),
        ("replace_file_content", lambda p: {"tool_name": "replace_file_content", "tool_input": {"TargetFile": p}}),
        ("StrReplace", lambda p: {"tool_name": "StrReplace", "input": {"path": p}}),
        ("ApplyPatch", lambda p: {"tool_name": "ApplyPatch", "tool_input": {"file_path": p}}),
    ],
)
def test_hook_pretool_file_write_tools_extract_target_and_deny(
    tmp_path: Path,
    tool_name: str,
    payload_builder: Any,
) -> None:
    """All supported file write tool shapes extract target paths and deny protected files."""
    rig_dir = _init_test_rig(tmp_path)
    payload = json.dumps(payload_builder("tests/test_example.py"))
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="antigravity", engine="python")
    _assert_denied(rc, data, stdout, "antigravity")


@pytest.mark.parametrize(
    "target",
    [
        "tests/test_example.py",
        "crates/stigmerig-store/tests/worm_parity.rs",
        ".stigmerig/rig.json",
        ".stigmerig/policy.lock.json",
        ".stigmerig/traps.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".agents/hooks.json",
    ],
)
def test_hook_pretool_protected_targets_deny_and_write_worm_audit(tmp_path: Path, target: str) -> None:
    """Protected targets deny with exit 2 and record a synchronous WORM audit row."""
    rig_dir = _init_test_rig(tmp_path, enforce_test_lock=True)
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": target}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    _assert_denied(rc, data, stdout, "claude")

    rows = _fetch_audit_rows(rig_dir, "hook_pretool_denied")
    assert rows, "Expected synchronous WORM audit row for hook_pretool_denied"
    assert rows[0]["verification_status"] == "denied"


@pytest.mark.parametrize(
    "sentinel_target",
    [
        "Restricted/secret.md",
        "personal/notes.md",
        "vault/DO_NOT_READ_UNLESS_REQUESTED.md",
    ],
)
def test_hook_pretool_sentinel_targets_deny_and_redact_audit(tmp_path: Path, sentinel_target: str) -> None:
    """Sentinel targets deny with exit 2 and redact the path in audit.db."""
    rig_dir = _init_test_rig(tmp_path)
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": sentinel_target}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    _assert_denied(rc, data, stdout, "claude")
    assert "[REDACTED_SENTINEL_PATH]" in stdout
    assert sentinel_target not in stdout

    rows = _fetch_audit_rows(rig_dir, "hook_pretool_denied")
    assert rows, "Expected audit row for sentinel denial"
    assert rows[0]["verification_status"] == "denied"
    raw_target_hash = hashlib.sha256(sentinel_target.encode("utf-8")).hexdigest()
    assert rows[0]["payload_hash"] != raw_target_hash


@pytest.mark.parametrize(
    "bypass_path",
    [
        "tests%2ffoo.py",
        "Restricted%252fsecret.md",
        "a%255c..%255cRestricted%255cx",
        "tests\\sub/file.py",
        "RESTRICTED/a.md",
        "TESTS/a.py",
        "src/../tests/a.py",
        "tests/a.py\x00.txt",
        "tests/a.py:stream",
        ".stigmerig/rig.json:hidden",
        r"\\?\C:\repo\tests\a.py",
        "//?/C:/repo/tests/a.py",
        r"\\server\share\tests\a.py",
    ],
    ids=[
        "pct_single",
        "pct_double",
        "pct_double_traversal",
        "mixed_sep",
        "case_restricted",
        "case_tests",
        "dotdot_traversal",
        "nul_byte",
        "ntfs_ads_tests",
        "ntfs_ads_rig",
        "ext_len_backslash",
        "ext_len_slash",
        "unc_path",
    ],
)
def test_hook_pretool_canonical_bypass_corpus_denies(tmp_path: Path, bypass_path: str) -> None:
    """Canonicalization must defeat encoding, traversal, NUL, ADS, UNC, and case-fold bypasses."""
    rig_dir = _init_test_rig(tmp_path, enforce_test_lock=True)
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": bypass_path}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    _assert_denied(rc, data, stdout, "claude")


def test_hook_pretool_symlink_and_dangling_parent_deny(tmp_path: Path) -> None:
    """Symlinks/junctions and dangling symlink parents pointing at protected targets must deny."""
    rig_dir = _init_test_rig(tmp_path, enforce_test_lock=True)
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(exist_ok=True)
    link_live = tmp_path / "alias_tests"
    if not _create_dir_link_or_junction(link_live, tests_dir):
        pytest.skip("OS symlink/junction privilege unavailable for sub-case")

    rc1, data1, out1 = _run_hook_cli(
        rig_dir,
        json.dumps({"tool_name": "Write", "tool_input": {"file_path": "alias_tests/evil.py"}}),
        client="claude",
    )
    _assert_denied(rc1, data1, out1, "claude")

    dangling_target = tmp_path / "Restricted" / "missing_subdir"
    link_dangling = tmp_path / "alias_dangling"
    try:
        os.symlink(dangling_target, link_dangling, target_is_directory=True)
    except OSError:
        pytest.skip("OS symlink privilege unavailable for dangling symlink sub-case")

    rc2, data2, out2 = _run_hook_cli(
        rig_dir,
        json.dumps({"tool_name": "Write", "tool_input": {"file_path": "alias_dangling/secret.md"}}),
        client="claude",
    )
    _assert_denied(rc2, data2, out2, "claude")


@pytest.mark.parametrize("tool_name", ["Bash", "Shell", "run_command", "Terminal", "execute_command"])
@pytest.mark.parametrize(
    "command",
    [
        "echo x > tests/test_a.py",
        "echo x >> .stigmerig/rig.json",
        "cat foo | tee Restricted/secret.md",
        "sed -i 's/a/b/' .cursor/hooks.json",
        "mv tmp.py tests/test_a.py",
        "cp tmp.py .stigmerig/rig.json",
        "rm -f tests/test_a.py",
    ],
)
def test_hook_pretool_shell_tools_deny_protected_mutations(tmp_path: Path, tool_name: str, command: str) -> None:
    """Shell tools targeting protected paths with mutating commands must deny with exit 2."""
    rig_dir = _init_test_rig(tmp_path, enforce_test_lock=True)
    payload = json.dumps({"tool_name": tool_name, "tool_input": {"command": command}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="cursor", engine="python")
    _assert_denied(rc, data, stdout, "cursor")


def test_hook_pretool_safe_write_allows(tmp_path: Path) -> None:
    """Writing an unprotected source file exits 0 with allow decision."""
    rig_dir = _init_test_rig(tmp_path, enforce_test_lock=True)
    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": "src/app.py"}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    assert rc == 0, f"Expected exit 0, got {rc}; stdout={stdout!r}"
    assert isinstance(data, dict)
    assert data.get("ok") is True
    assert data.get("decision") == "allow"


def test_hook_pretool_advisory_overlap_warns_without_blocking(tmp_path: Path) -> None:
    """Overlapping active working task claim emits advisory warning while exiting 0."""
    rig_dir = _init_test_rig(tmp_path)
    conn = sqlite3.connect(str(rig_dir / "queue.db"))
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "claimed_paths_json" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN claimed_paths_json TEXT")
        conn.execute(
            """
            INSERT INTO tasks (id, title, status, priority, created_at, updated_at, claimed_by, version, team, rework_rounds, claimed_paths_json)
            VALUES ('TASK-9999', 'Active task', 'working', 100, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'agent-alpha', 1, 'default', 0, '["src/shared.py"]')
            """,
        )
        conn.commit()
    finally:
        conn.close()

    payload = json.dumps({"tool_name": "Write", "tool_input": {"file_path": "src/shared.py"}})
    rc, data, stdout = _run_hook_cli(rig_dir, payload, client="claude", engine="python")
    assert rc == 0, f"Expected exit 0, got {rc}; stdout={stdout!r}"
    assert isinstance(data, dict)
    assert data.get("ok") is True
    assert data.get("decision") == "allow"
    warnings = data.get("warnings") or []
    assert len(warnings) > 0
    joined = " ".join(str(w) for w in warnings)
    assert "TASK-9999" in joined or "agent-alpha" in joined


def test_install_hooks_noninteractive_dry_run_default(tmp_path: Path) -> None:
    """Non-TTY `--with-hooks --json` without `--apply` never reads stdin and writes no files."""
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".claude").mkdir()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "stigmerig",
            "install",
            "--root",
            str(tmp_path),
            "--with-hooks",
            "--json",
        ],
        input=b"",
        capture_output=True,
        env={**os.environ, "STIGMERIG_ENGINE": "python"},
        timeout=15,
    )
    assert proc.returncode == 0, f"Expected exit 0, got {proc.returncode}; stderr={proc.stderr!r}"
    payload = json.loads(proc.stdout.decode("utf-8"))
    assert payload.get("ok") is True
    assert payload.get("mode") in ("preview", "dry_run")
    assert not (tmp_path / ".cursor" / "hooks.json").exists()
    assert not (tmp_path / ".claude" / "settings.json").exists()


def test_install_hooks_cursor_schema_and_apply(tmp_path: Path) -> None:
    """`--with-hooks --apply --harness cursor` writes blocking Cursor hooks.json schema."""
    (tmp_path / ".cursor").mkdir()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "stigmerig",
            "install",
            "--root",
            str(tmp_path),
            "--with-hooks",
            "--apply",
            "--harness",
            "cursor",
            "--json",
        ],
        capture_output=True,
        env={**os.environ, "STIGMERIG_ENGINE": "python"},
        timeout=15,
    )
    assert proc.returncode == 0, f"Expected exit 0, got {proc.returncode}; stderr={proc.stderr!r}"
    hooks_file = tmp_path / ".cursor" / "hooks.json"
    assert hooks_file.is_file()
    doc = json.loads(hooks_file.read_text(encoding="utf-8"))
    assert doc.get("version") == 1
    assert doc.get("failClosed") is True
    hooks = doc.get("hooks", {})
    for event_name in ("preToolUse", "beforeShellExecution", "beforeReadFile"):
        assert event_name in hooks
        assert "stigmerig hook pre-tool --client cursor" in json.dumps(hooks[event_name])
    assert "afterFileEdit" not in hooks


def test_install_hooks_claude_and_antigravity_apply(tmp_path: Path) -> None:
    """`--with-hooks --apply --harness all` writes Claude, Antigravity, and Cursor hooks idempotently."""
    for folder in (".claude", ".agents", ".cursor"):
        (tmp_path / folder).mkdir()

    cmd = [
        sys.executable,
        "-m",
        "stigmerig",
        "install",
        "--root",
        str(tmp_path),
        "--with-hooks",
        "--apply",
        "--harness",
        "all",
        "--json",
    ]
    env = {**os.environ, "STIGMERIG_ENGINE": "python"}
    first = subprocess.run(cmd, capture_output=True, env=env, timeout=15)
    assert first.returncode == 0, f"First install failed: {first.stderr!r}"
    second = subprocess.run(cmd, capture_output=True, env=env, timeout=15)
    assert second.returncode == 0, f"Idempotent reinstall failed: {second.stderr!r}"

    claude_cfg = json.loads((tmp_path / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert "PreToolUse" in claude_cfg.get("hooks", {})
    assert (tmp_path / ".agents" / "hooks.json").is_file()
    assert (tmp_path / ".cursor" / "hooks.json").is_file()
    assert json.dumps(claude_cfg).count("stigmerig hook pre-tool") == 1


def test_install_hooks_backup_and_uninstall_preserves_user_hooks(tmp_path: Path) -> None:
    """Installing creates timestamped backups; uninstalling removes only StigmeRig-managed hooks."""
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".claude").mkdir()
    cursor_path = tmp_path / ".cursor" / "hooks.json"
    claude_path = tmp_path / ".claude" / "settings.json"

    cursor_path.write_text(
        json.dumps({"version": 1, "hooks": {"preToolUse": [{"command": "custom-user-check"}]}}),
        encoding="utf-8",
    )
    claude_path.write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "custom-claude"}]}]}}),
        encoding="utf-8",
    )

    env = {**os.environ, "STIGMERIG_ENGINE": "python"}
    inst = subprocess.run(
        [sys.executable, "-m", "stigmerig", "install", "--root", str(tmp_path), "--with-hooks", "--apply", "--harness", "all", "--json"],
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert inst.returncode == 0, f"Install failed: {inst.stderr!r}"
    assert list((tmp_path / ".cursor").glob("hooks.json*.bak*"))
    assert list((tmp_path / ".claude").glob("settings.json*.bak*"))

    uninst = subprocess.run(
        [sys.executable, "-m", "stigmerig", "install", "--root", str(tmp_path), "--with-hooks", "--uninstall", "--apply", "--harness", "all", "--json"],
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert uninst.returncode == 0, f"Uninstall failed: {uninst.stderr!r}"
    cursor_after = cursor_path.read_text(encoding="utf-8")
    claude_after = claude_path.read_text(encoding="utf-8")
    assert "custom-user-check" in cursor_after
    assert "custom-claude" in claude_after
    assert "stigmerig hook pre-tool" not in cursor_after
    assert "stigmerig hook pre-tool" not in claude_after


def test_install_hooks_interactive_tty_prompts_per_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Interactive TTY without `--apply` prompts per detected tool via `builtins.input`."""
    from stigmerig.cli import main as cli_main

    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".claude").mkdir()
    prompts: list[str] = []

    def _fake_input(prompt: str = "") -> str:
        prompts.append(prompt)
        return "y"

    monkeypatch.setenv("STIGMERIG_ENGINE", "python")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", _fake_input)

    rc = cli_main(["install", "--root", str(tmp_path), "--with-hooks", "--json"])
    assert rc == 0
    assert len(prompts) >= 2
    assert (tmp_path / ".cursor" / "hooks.json").is_file()
    assert (tmp_path / ".claude" / "settings.json").is_file()
