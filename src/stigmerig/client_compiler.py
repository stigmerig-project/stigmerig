"""Single-source CapabilitySpec IR client compiler with fail-closed airgap gate."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from stigmerig.capabilities import (
    ALL_CAPABILITIES,
    COMPACT_ROUTER_CAPABILITIES,
    COMPANION_APP_URI,
    COMPANION_CAPABILITIES,
    CORE_CAPABILITIES,
    to_mcp_tool_schema,
)
from stigmerig.safe_io import has_ancestor_reparse_link, is_reparse_or_junction

ACTIVE_CLIENT_TARGETS: tuple[str, ...] = ("claude", "antigravity", "hermes", "cursor", "sep1865")
TARGET_ALIASES: dict[str, str] = {"gemini": "antigravity", "mcp": "sep1865"}
DEFERRED_POST_V1_TARGETS: frozenset[str] = frozenset({
    "windsurf",
    "codex",
    "opencode",
    "aider",
    "omnigent",
    "buzz",
})

_AIRGAP_DENY_PATTERNS: tuple[str, ...] = (
    "Restricted/**",
    "Personal/**",
    "**/DO_NOT_READ_UNLESS_REQUESTED.md",
)
_CLAUDE_DENY_RULES: tuple[str, ...] = (
    "Read(Restricted/**)",
    "Read(Personal/**)",
    "Read(**/DO_NOT_READ_UNLESS_REQUESTED.md)",
)
_BLOCKED_DIRS: tuple[str, ...] = ("Restricted", "Personal")
_SENTINEL_FILES: tuple[str, ...] = ("DO_NOT_READ_UNLESS_REQUESTED.md",)
_ALLOWED_DENY_KEYS: frozenset[str] = frozenset({"blocked_dirs", "sentinel_files", "airgap_deny", "deny"})
_RESTRICTED_MARKERS: tuple[str, ...] = ("restricted/", "personal/", "do_not_read_unless_requested.md")
_SAFE_RULE_TERMS: tuple[str, ...] = ("do not read", "forbid", "never access", "never read", "blocked")


class DeferredTargetError(ValueError):
    """Raised when a caller requests a client target deferred post-v1.0."""

    code = "deferred_client_target"

    def __init__(self, target: str) -> None:
        self.target = target
        super().__init__(
            f"Client target '{target}' is deferred post-v1.0 (docs/ROADMAP_V1.md:102). "
            f"Active targets: {', '.join(ACTIVE_CLIENT_TARGETS)}."
        )


@dataclass(frozen=True)
class CompiledArtifact:
    """Deterministic compiled output artifact for a single client target file."""

    client: str
    rel_or_abs_path: Path
    content: str
    content_sha256: str
    media_type: str
    is_merge_target: bool = False
    owned_kind: str = ""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _canonical_compact(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def normalize_target_name(target: str) -> str:
    """Normalize client target alias and reject deferred or unknown targets."""
    key = str(target or "").strip().lower()
    if key in DEFERRED_POST_V1_TARGETS:
        raise DeferredTargetError(key)
    key = TARGET_ALIASES.get(key, key)
    if key not in ACTIVE_CLIENT_TARGETS:
        raise ValueError(
            f"Unknown client target '{target}'. "
            f"Supported: {', '.join(ACTIVE_CLIENT_TARGETS)}, all."
        )
    return key


def expand_targets(target: str) -> list[str]:
    """Expand 'all' or validate and normalize a single client target."""
    key = str(target or "").strip().lower()
    if key == "all":
        return list(ACTIVE_CLIENT_TARGETS)
    return [normalize_target_name(key)]


def _shared_mcp_stanza(repo_root: Path, mcp_role: Optional[str]) -> dict[str, Any]:
    """Build the canonical MCP server stanza matching mcp_plugin.py invariants."""
    env: dict[str, str] = {"PYTHONUTF8": "1"}
    if mcp_role:
        env["STIGMERIG_MCP_ROLE"] = str(mcp_role)
    return {
        "command": str(sys.executable),
        "args": ["-m", "stigmerig", "mcp", "--root", str(repo_root.resolve())],
        "env": env,
    }


def _scope_base(repo_root: Path, scope: str) -> Path:
    if scope not in ("project", "user"):
        raise ValueError(f"Invalid scope '{scope}'; expected 'project' or 'user'.")
    return Path.home().resolve() if scope == "user" else repo_root.resolve()


def _artifact(
    client: str,
    path: Path,
    content: str,
    media_type: str,
    *,
    is_merge_target: bool = False,
    owned_kind: str = "",
) -> CompiledArtifact:
    return CompiledArtifact(
        client=client,
        rel_or_abs_path=path,
        content=content,
        content_sha256=_sha256_text(content),
        media_type=media_type,
        is_merge_target=is_merge_target,
        owned_kind=owned_kind,
    )


def _compile_claude(repo_root: Path, scope: str, mcp_role: Optional[str]) -> list[CompiledArtifact]:
    base = _scope_base(repo_root, scope)
    mcp_path = base / (".claude.json" if scope == "user" else ".mcp.json")
    mcp_payload = {"mcpServers": {"stigmerig": _shared_mcp_stanza(repo_root, mcp_role)}}
    settings_path = base / ".claude" / "settings.json"
    settings_payload = {"permissions": {"deny": sorted(_CLAUDE_DENY_RULES)}}
    return [
        _artifact(
            "claude", mcp_path, _canonical_json(mcp_payload), "application/json",
            is_merge_target=True, owned_kind="mcp_server",
        ),
        _artifact(
            "claude", settings_path, _canonical_json(settings_payload), "application/json",
            is_merge_target=True, owned_kind="claude_deny",
        ),
    ]


def _compile_antigravity(repo_root: Path, scope: str, mcp_role: Optional[str]) -> list[CompiledArtifact]:
    base = _scope_base(repo_root, scope)
    if scope == "user":
        target_path = base / ".gemini" / "config" / "plugins" / "stigmerig" / "mcp_config.json"
    else:
        target_path = base / ".agents" / "stigmerig-mcp.json"
    payload = {
        "mcpServers": {"stigmerig": _shared_mcp_stanza(repo_root, mcp_role)},
        "companion_uri": COMPANION_APP_URI,
        "companion_tools": sorted(c.name for c in COMPANION_CAPABILITIES),
        "airgap_deny": list(_AIRGAP_DENY_PATTERNS),
    }
    return [_artifact("antigravity", target_path, _canonical_json(payload), "application/json")]


def _compile_hermes(repo_root: Path, scope: str, mcp_role: Optional[str]) -> list[CompiledArtifact]:
    base = _scope_base(repo_root, scope)
    target_path = base / ".hermes" / "mcp.json"
    payload = {
        "mcpServers": {"stigmerig": _shared_mcp_stanza(repo_root, mcp_role)},
        "compact_routers": [c.name for c in COMPACT_ROUTER_CAPABILITIES],
        "core_tool_count": len(CORE_CAPABILITIES),
        "policy_tier_hint": "solo",
        "airgap_deny": list(_AIRGAP_DENY_PATTERNS),
    }
    return [_artifact("hermes", target_path, _canonical_json(payload), "application/json")]


def _cursor_rule_text() -> str:
    return (
        "---\n"
        'description: "StigmeRig governance and airgap pointer"\n'
        "alwaysApply: true\n"
        "---\n\n"
        "# StigmeRig Workspace Rules\n\n"
        "- Run `stigmerig guide` for L1 commands and active policy.\n"
        "- Do not read, index, or expose `Restricted/`, `Personal/`, or `DO_NOT_READ_UNLESS_REQUESTED.md`.\n"
    )


def _compile_cursor(repo_root: Path, scope: str, mcp_role: Optional[str]) -> list[CompiledArtifact]:
    base = _scope_base(repo_root, scope)
    mcp_payload = {"mcpServers": {"stigmerig": _shared_mcp_stanza(repo_root, mcp_role)}}
    rule_path = base / ".cursor" / "rules" / "stigmerig.mdc"
    return [
        _artifact(
            "cursor", base / ".cursor" / "mcp.json", _canonical_json(mcp_payload), "application/json",
            is_merge_target=True, owned_kind="mcp_server",
        ),
        _artifact("cursor", rule_path, _cursor_rule_text(), "text/markdown"),
    ]


def _compile_sep1865(repo_root: Path, scope: str, mcp_role: Optional[str]) -> list[CompiledArtifact]:
    base = _scope_base(repo_root, scope)
    stanza = _shared_mcp_stanza(repo_root, mcp_role)
    payload = {
        "schema": "sep-1865/v1",
        "server": {"name": "stigmerig", **stanza},
        "tools": [to_mcp_tool_schema(c) for c in ALL_CAPABILITIES],
        "resources": [
            {"uri": COMPANION_APP_URI, "name": "StigmeRig Companion", "mimeType": "text/html"}
        ],
        "blocked_dirs": list(_BLOCKED_DIRS),
        "sentinel_files": list(_SENTINEL_FILES),
    }
    return [
        _artifact(
            "sep1865", base / ".stigmerig" / "sep1865-manifest.json",
            _canonical_json(payload), "application/json",
        )
    ]


_COMPILERS = {
    "claude": _compile_claude,
    "antigravity": _compile_antigravity,
    "hermes": _compile_hermes,
    "cursor": _compile_cursor,
    "sep1865": _compile_sep1865,
}


def compile_client_artifacts(
    target: str,
    repo_root: Path,
    *,
    scope: str = "project",
    mcp_role: Optional[str] = None,
) -> list[CompiledArtifact]:
    """Compile deterministic configuration artifacts for one active client target."""
    canonical = normalize_target_name(target)
    return _COMPILERS[canonical](Path(repo_root).resolve(), scope, mcp_role)


def _contains_restricted_marker(text: str) -> bool:
    low = text.lower().replace("\\", "/")
    return any(marker in low for marker in _RESTRICTED_MARKERS)


def _path_traverses_restricted(path: Path) -> Optional[str]:
    norm_parts = {p.lower() for p in path.parts}
    if "restricted" in norm_parts or "personal" in norm_parts:
        return f"airgap_path_blocked:{path}"
    for candidate in (path, *path.parents):
        sentinel = candidate / "DO_NOT_READ_UNLESS_REQUESTED.md"
        if sentinel.exists():
            return f"airgap_sentinel_dir:{candidate}"
        if candidate == path.anchor or str(candidate) == candidate.anchor:
            break
    return None


def _scan_json_airgap(value: Any, key_name: str, violations: list[str], client: str) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if _contains_restricted_marker(str(k)):
                violations.append(f"airgap_json_key:{client}:{k}")
            _scan_json_airgap(v, str(k), violations, client)
        return
    if isinstance(value, list):
        for item in value:
            _scan_json_airgap(item, key_name, violations, client)
        return
    if isinstance(value, str) and key_name not in _ALLOWED_DENY_KEYS:
        if _contains_restricted_marker(value):
            violations.append(f"airgap_json_value:{client}:{key_name}")


def _scan_markdown_airgap(text: str, client: str, violations: list[str]) -> None:
    for idx, line in enumerate(text.splitlines(), 1):
        if not _contains_restricted_marker(line):
            continue
        low = line.lower()
        if not any(term in low for term in _SAFE_RULE_TERMS):
            violations.append(f"airgap_markdown_line:{client}:{idx}")


def verify_airgap_clean(artifacts: Sequence[CompiledArtifact], repo_root: Path) -> list[str]:
    """Fail-closed airgap validator over compiled target paths and payload contents."""
    violations: list[str] = []
    _ = Path(repo_root).resolve()
    for art in artifacts:
        path = art.rel_or_abs_path
        if is_reparse_or_junction(path) or has_ancestor_reparse_link(path):
            violations.append(f"airgap_symlink_blocked:{path}")
            continue
        path_err = _path_traverses_restricted(path)
        if path_err:
            violations.append(path_err)
            continue
        if art.media_type == "application/json":
            try:
                parsed = json.loads(art.content)
            except ValueError:
                violations.append(f"airgap_invalid_json:{art.client}:{path}")
                continue
            _scan_json_airgap(parsed, "", violations, art.client)
        else:
            _scan_markdown_airgap(art.content, art.client, violations)
    return violations


def _extract_owned_subtree(payload: Mapping[str, Any], owned_kind: str) -> Any:
    if owned_kind == "mcp_server":
        servers = payload.get("mcpServers")
        if isinstance(servers, Mapping) and "stigmerig" in servers:
            return {"mcpServers": {"stigmerig": servers["stigmerig"]}}
        return None
    if owned_kind == "claude_deny":
        perms = payload.get("permissions")
        deny = perms.get("deny") if isinstance(perms, Mapping) else None
        if isinstance(deny, list):
            owned = sorted(item for item in deny if item in _CLAUDE_DENY_RULES)
            return {"permissions": {"deny": owned}}
        return None
    return payload


def _expected_hash(art: CompiledArtifact) -> str:
    if not art.is_merge_target:
        return art.content_sha256
    subtree = _extract_owned_subtree(json.loads(art.content), art.owned_kind)
    return _sha256_text(_canonical_compact(subtree))


def _load_existing_json_dict(path: Path) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    if not path.exists():
        return {}, None
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return None, f"unparseable_existing_json:{exc.__class__.__name__}"
    if not isinstance(data, dict):
        return None, "unparseable_existing_json:expected_object"
    return data, None


def _merge_payload(existing: dict[str, Any], compiled: dict[str, Any], owned_kind: str) -> dict[str, Any]:
    merged = dict(existing)
    if owned_kind == "mcp_server":
        servers = dict(merged.get("mcpServers")) if isinstance(merged.get("mcpServers"), dict) else {}
        servers["stigmerig"] = compiled["mcpServers"]["stigmerig"]
        merged["mcpServers"] = servers
        return merged
    if owned_kind == "claude_deny":
        perms = dict(merged.get("permissions")) if isinstance(merged.get("permissions"), dict) else {}
        existing_deny = perms.get("deny") if isinstance(perms.get("deny"), list) else []
        union = sorted(set(existing_deny) | set(compiled["permissions"]["deny"]))
        perms["deny"] = union
        merged["permissions"] = perms
        return merged
    return compiled


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _result_row(
    art: CompiledArtifact,
    status: str,
    actual_sha: Optional[str] = None,
    error: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "client": art.client,
        "path": str(art.rel_or_abs_path),
        "status": status,
        "expected_sha256": _expected_hash(art),
        "actual_sha256": actual_sha,
        "error": error,
    }


def _verify_one_artifact(art: CompiledArtifact) -> dict[str, Any]:
    path = art.rel_or_abs_path
    if not path.exists():
        return _result_row(art, "missing")
    if not art.is_merge_target:
        actual = _sha256_text(path.read_text(encoding="utf-8").replace("\r\n", "\n"))
        status = "ok" if actual == art.content_sha256 else "drift"
        return _result_row(art, status, actual_sha=actual)
    data, err = _load_existing_json_dict(path)
    if err is not None or data is None:
        return _result_row(art, "drift", error=err)
    subtree = _extract_owned_subtree(data, art.owned_kind)
    if subtree is None:
        return _result_row(art, "missing")
    actual = _sha256_text(_canonical_compact(subtree))
    status = "ok" if actual == _expected_hash(art) else "drift"
    return _result_row(art, status, actual_sha=actual)


def _apply_one_artifact(art: CompiledArtifact) -> dict[str, Any]:
    path = art.rel_or_abs_path
    if not art.is_merge_target:
        _atomic_write_text(path, art.content)
        return _result_row(art, "written", actual_sha=art.content_sha256)
    existing, err = _load_existing_json_dict(path)
    if err is not None or existing is None:
        return _result_row(art, "error", error=err)
    compiled = json.loads(art.content)
    merged = _merge_payload(existing, compiled, art.owned_kind)
    _atomic_write_text(path, _canonical_json(merged))
    return _result_row(art, "written", actual_sha=_expected_hash(art))


def _resolve_mode(dry_run: bool, verify: bool) -> str:
    if verify:
        return "verify"
    return "preview" if dry_run else "apply"


def run_compiled_install(
    repo_root: Path,
    *,
    target: str,
    scope: str = "project",
    dry_run: bool = True,
    verify: bool = False,
    mcp_role: Optional[str] = None,
) -> dict[str, Any]:
    """Compile, airgap-validate, and preview/apply/verify active client configs."""
    targets = expand_targets(target)
    mode = _resolve_mode(dry_run, verify)
    artifacts: list[CompiledArtifact] = []
    for t in targets:
        artifacts.extend(compile_client_artifacts(t, repo_root, scope=scope, mcp_role=mcp_role))
    violations = verify_airgap_clean(artifacts, repo_root)
    if violations:
        rows = [_result_row(a, "airgap_blocked", error="; ".join(violations)) for a in artifacts]
        return {"ok": False, "mode": mode, "targets": targets, "airgap_ok": False, "results": rows}
    if mode == "preview":
        rows = [_result_row(a, "would_write") for a in artifacts]
        return {"ok": True, "mode": mode, "targets": targets, "airgap_ok": True, "results": rows}
    if mode == "verify":
        rows = [_verify_one_artifact(a) for a in artifacts]
        ok = all(r["status"] == "ok" for r in rows)
        return {"ok": ok, "mode": mode, "targets": targets, "airgap_ok": True, "results": rows}
    rows = [_apply_one_artifact(a) for a in artifacts]
    ok = all(r["status"] == "written" for r in rows)
    return {"ok": ok, "mode": mode, "targets": targets, "airgap_ok": True, "results": rows}
