"""Hermetic snapshot, airgap, merge, and CLI tests for client_compiler."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from stigmerig.capabilities import ALL_CAPABILITIES, COMPANION_APP_URI
from stigmerig.cli import main as cli_main
from stigmerig.client_compiler import (
    ACTIVE_CLIENT_TARGETS,
    DEFERRED_POST_V1_TARGETS,
    TARGET_ALIASES,
    CompiledArtifact,
    DeferredTargetError,
    compile_client_artifacts,
    normalize_target_name,
    run_compiled_install,
    verify_airgap_clean,
)


def _run_cli_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    rc = cli_main(argv)
    captured = capsys.readouterr()
    return rc, json.loads(captured.out)


def _synthetic_artifact(
    path: Path,
    content: str,
    *,
    media_type: str = "application/json",
    client: str = "claude",
) -> CompiledArtifact:
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return CompiledArtifact(
        client=client,
        rel_or_abs_path=path,
        content=content,
        content_sha256=digest,
        media_type=media_type,
    )


def test_snapshot_contract_all_active_targets_and_sorted_lf(tmp_path: Path) -> None:
    expected = ("claude", "antigravity", "hermes", "cursor", "sep1865")
    assert ACTIVE_CLIENT_TARGETS == expected
    assert COMPANION_APP_URI == "ui://stigmerig/companion.html"

    for target in expected:
        artifacts = compile_client_artifacts(target, tmp_path)
        assert artifacts
        for art in artifacts:
            assert art.client == target
            assert "\r" not in art.content
            assert art.content.endswith("\n")
            if art.media_type == "application/json":
                parsed = json.loads(art.content)
                assert art.content == json.dumps(parsed, indent=2, sort_keys=True) + "\n"


def test_alias_normalization_and_repeat_compile_determinism(tmp_path: Path) -> None:
    assert TARGET_ALIASES == {"gemini": "antigravity", "mcp": "sep1865"}
    assert normalize_target_name("gemini") == "antigravity"
    assert normalize_target_name("mcp") == "sep1865"

    for alias, canonical in TARGET_ALIASES.items():
        aliased = compile_client_artifacts(alias, tmp_path)
        direct = compile_client_artifacts(canonical, tmp_path)
        assert aliased == direct

    for target in ACTIVE_CLIENT_TARGETS:
        first = [(a.client, a.rel_or_abs_path, a.content_sha256, a.content) for a in compile_client_artifacts(target, tmp_path)]
        second = [(a.client, a.rel_or_abs_path, a.content_sha256, a.content) for a in compile_client_artifacts(target, tmp_path)]
        assert first == second


def test_pure_vendor_mcp_configs_and_sep1865_manifest(tmp_path: Path) -> None:
    claude_mcp = json.loads(compile_client_artifacts("claude", tmp_path)[0].content)
    cursor_mcp = json.loads(compile_client_artifacts("cursor", tmp_path)[0].content)
    for payload in (claude_mcp, cursor_mcp):
        assert set(payload.keys()) == {"mcpServers"}
        assert set(payload["mcpServers"].keys()) == {"stigmerig"}
        assert set(payload["mcpServers"]["stigmerig"].keys()) == {"command", "args", "env"}

    antigravity = json.loads(compile_client_artifacts("antigravity", tmp_path)[0].content)
    assert antigravity["companion_uri"] == COMPANION_APP_URI

    sep1865 = json.loads(compile_client_artifacts("sep1865", tmp_path)[0].content)
    assert sep1865["schema"] == "sep-1865/v1"
    assert len(sep1865["tools"]) == len(ALL_CAPABILITIES)
    assert sep1865["resources"][0]["uri"] == COMPANION_APP_URI


@pytest.mark.parametrize("target", ("windsurf", "codex", "opencode", "aider", "omnigent", "buzz"))
def test_deferred_target_rejected_api_and_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    target: str,
) -> None:
    assert DEFERRED_POST_V1_TARGETS == frozenset({"windsurf", "codex", "opencode", "aider", "omnigent", "buzz"})
    with pytest.raises(DeferredTargetError) as norm_exc:
        normalize_target_name(target)
    assert norm_exc.value.code == "deferred_client_target"

    with pytest.raises(DeferredTargetError) as comp_exc:
        compile_client_artifacts(target, tmp_path)
    assert comp_exc.value.code == "deferred_client_target"

    rc, payload = _run_cli_json(["install", "--root", str(tmp_path), "--target", target, "--json"], capsys)
    assert rc == 1
    assert payload["ok"] is False
    assert payload["code"] == "deferred_client_target"


@pytest.mark.parametrize("flag", ("--with-ui-autostart", "--with-mcp-plugin", "--check", "--sync", "--uninstall"))
def test_conflicting_flags_with_target_all_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    flag: str,
) -> None:
    rc, payload = _run_cli_json(["install", "--root", str(tmp_path), "--target", "all", flag, "--json"], capsys)
    assert rc == 1
    assert payload["ok"] is False
    assert payload["error"] == "conflicting_install_flags"
    assert flag in payload["conflicts"]


def test_merge_target_preserves_user_keys_and_subtree_sha_stability(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mcp_path = tmp_path / ".mcp.json"
    settings_path = tmp_path / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    mcp_path.write_text(json.dumps({"mcpServers": {"otherServer": {"command": "node", "args": ["s.js"]}}, "userNote": "keep"}), encoding="utf-8")
    settings_path.write_text(json.dumps({"permissions": {"allow": ["Bash(git status)"], "deny": ["Read(Secrets/**)"]}, "theme": "dark"}), encoding="utf-8")

    rc_apply, apply_res = _run_cli_json(["install", "--root", str(tmp_path), "--target", "claude", "--apply", "--json"], capsys)
    assert rc_apply == 0
    assert apply_res["ok"] is True

    merged_mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert merged_mcp["userNote"] == "keep"
    assert merged_mcp["mcpServers"]["otherServer"] == {"command": "node", "args": ["s.js"]}
    assert "stigmerig" in merged_mcp["mcpServers"]

    merged_settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert merged_settings["theme"] == "dark"
    assert merged_settings["permissions"]["allow"] == ["Bash(git status)"]
    assert "Read(Secrets/**)" in merged_settings["permissions"]["deny"]

    merged_mcp["mcpServers"]["otherServer"]["args"] = ["mutated.js"]
    merged_mcp["userNote"] = "changed"
    mcp_path.write_text(json.dumps(merged_mcp), encoding="utf-8")
    merged_settings["theme"] = "light"
    merged_settings["permissions"]["deny"].append("Read(Custom/**)")
    settings_path.write_text(json.dumps(merged_settings), encoding="utf-8")

    rc_verify, verify_res = _run_cli_json(["install", "--root", str(tmp_path), "--target", "claude", "--verify", "--json"], capsys)
    assert rc_verify == 0
    assert verify_res["ok"] is True
    assert all(row["status"] == "ok" for row in verify_res["results"])


def test_merge_target_unparseable_existing_json_fails_without_overwrite(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mcp_path = tmp_path / ".mcp.json"
    settings_path = tmp_path / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    mcp_path.write_text("{broken json", encoding="utf-8")
    settings_path.write_text("[1, 2, 3]\n", encoding="utf-8")

    rc, payload = _run_cli_json(["install", "--root", str(tmp_path), "--target", "claude", "--apply", "--json"], capsys)
    assert rc == 1
    assert payload["ok"] is False
    assert all(row["status"] == "error" for row in payload["results"])
    assert all(str(row["error"]).startswith("unparseable_existing_json") for row in payload["results"])
    assert mcp_path.read_text(encoding="utf-8") == "{broken json"
    assert settings_path.read_text(encoding="utf-8") == "[1, 2, 3]\n"


def test_airgap_rejects_restricted_personal_and_sentinel_paths(tmp_path: Path) -> None:
    restricted_art = _synthetic_artifact(tmp_path / "Restricted" / "mcp.json", "{}\n")
    personal_art = _synthetic_artifact(tmp_path / "Personal" / "mcp.json", "{}\n")
    assert verify_airgap_clean([restricted_art], tmp_path)[0].startswith("airgap_path_blocked:")
    assert verify_airgap_clean([personal_art], tmp_path)[0].startswith("airgap_path_blocked:")

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    sentinel_art = _synthetic_artifact(vault / "nested" / "mcp.json", "{}\n")
    assert verify_airgap_clean([sentinel_art], tmp_path)[0].startswith("airgap_sentinel_dir:")

    blocked_res = run_compiled_install(vault, target="claude", dry_run=False)
    assert blocked_res["ok"] is False
    assert blocked_res["airgap_ok"] is False
    assert all(row["status"] == "airgap_blocked" for row in blocked_res["results"])
    assert not (vault / ".mcp.json").exists()


def test_airgap_rejects_symlink_target_or_ancestor(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "linked_dir"
    try:
        os.symlink(real_dir, link_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation requires elevated privileges on this host")

    symlink_art = _synthetic_artifact(link_dir / "mcp.json", "{}\n")
    violations = verify_airgap_clean([symlink_art], tmp_path)
    assert len(violations) == 1
    assert violations[0].startswith("airgap_symlink_blocked:")


def test_airgap_json_and_markdown_rules_fail_closed_and_allow_denylists(tmp_path: Path) -> None:
    bad_val = _synthetic_artifact(tmp_path / "a.json", json.dumps({"notes": "read Restricted/secret.txt"}) + "\n")
    bad_key = _synthetic_artifact(tmp_path / "b.json", json.dumps({"Personal/token": "abc"}) + "\n")
    bad_md = _synthetic_artifact(tmp_path / "c.mdc", "# Guide\nOpen Restricted/notes.md\n", media_type="text/markdown", client="cursor")
    assert verify_airgap_clean([bad_val], tmp_path)[0].startswith("airgap_json_value:")
    assert verify_airgap_clean([bad_key], tmp_path)[0].startswith("airgap_json_key:")
    assert verify_airgap_clean([bad_md], tmp_path)[0].startswith("airgap_markdown_line:")

    ok_json_payload = {
        "blocked_dirs": ["Restricted/", "Personal/"],
        "sentinel_files": ["DO_NOT_READ_UNLESS_REQUESTED.md"],
        "airgap_deny": ["Restricted/**", "Personal/**"],
        "deny": ["Read(Restricted/**)", "Read(**/DO_NOT_READ_UNLESS_REQUESTED.md)"],
    }
    ok_json = _synthetic_artifact(tmp_path / "ok.json", json.dumps(ok_json_payload) + "\n")
    ok_md = _synthetic_artifact(
        tmp_path / "ok.mdc",
        "- Do not read Restricted/ or DO_NOT_READ_UNLESS_REQUESTED.md.\n- Never access Personal/ files.\n",
        media_type="text/markdown",
        client="cursor",
    )
    assert verify_airgap_clean([ok_json, ok_md], tmp_path) == []


def test_cli_target_all_dry_run_apply_verify_and_tamper_drift(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_dry, res_dry = _run_cli_json(["install", "--root", str(tmp_path), "--target", "all", "--dry-run", "--json"], capsys)
    assert rc_dry == 0
    assert res_dry["ok"] is True
    assert res_dry["mode"] == "preview"
    assert all(r["status"] == "would_write" for r in res_dry["results"])
    assert list(tmp_path.iterdir()) == []

    rc_apply, res_apply = _run_cli_json(["install", "--root", str(tmp_path), "--target", "all", "--apply", "--json"], capsys)
    assert rc_apply == 0
    assert res_apply["ok"] is True
    assert res_apply["mode"] == "apply"
    assert all(r["status"] == "written" for r in res_apply["results"])
    assert all(Path(r["path"]).is_file() for r in res_apply["results"])

    rc_ok, res_ok = _run_cli_json(["install", "--root", str(tmp_path), "--target", "all", "--verify", "--json"], capsys)
    assert rc_ok == 0
    assert res_ok["ok"] is True
    assert all(r["status"] == "ok" for r in res_ok["results"])

    hermes_path = tmp_path / ".hermes" / "mcp.json"
    hermes_path.write_text('{"tampered": true}\n', encoding="utf-8")
    rc_drift, res_drift = _run_cli_json(["install", "--root", str(tmp_path), "--target", "all", "--verify", "--json"], capsys)
    assert rc_drift == 1
    assert res_drift["ok"] is False
    hermes_rows = [r for r in res_drift["results"] if r["client"] == "hermes"]
    assert hermes_rows and hermes_rows[0]["status"] == "drift"


def test_cli_target_all_flag_precedence_dry_run_apply_and_verify_apply(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_preview, res_preview = _run_cli_json(
        ["install", "--root", str(tmp_path), "--target", "all", "--dry-run", "--apply", "--json"],
        capsys,
    )
    assert rc_preview == 0
    assert res_preview["ok"] is True
    assert res_preview["mode"] == "preview"
    assert all(r["status"] == "would_write" for r in res_preview["results"])
    assert list(tmp_path.iterdir()) == []

    rc_verify, res_verify = _run_cli_json(
        ["install", "--root", str(tmp_path), "--target", "all", "--verify", "--apply", "--json"],
        capsys,
    )
    assert rc_verify == 1
    assert res_verify["ok"] is False
    assert res_verify["mode"] == "verify"
    assert all(r["status"] == "missing" for r in res_verify["results"])
    assert list(tmp_path.iterdir()) == []
