"""Fail-closed CI validator for StigmeRig rig.json policy coherence (zero secret echo)."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.db_helpers import (
    SHA256_HEX_PATTERN,
    _collect_policy_chain_paths,
    _has_rig_reparse_link,
    _is_reparse_link,
    build_profile_rig_patch,
    load_effective_escalation_policy,
    merge_rig_profile_dict,
    open_sqlite_readonly,
    validate_team_slug,
)
from stigmerig.policy_tiers import (
    DEFERRED_POLICY_TIERS,
    SUPPORTED_POLICY_TIERS,
    build_solo_tier_patch,
    validate_policy_tier_field,
    verify_worm_triggers_intact,
)
from stigmerig.traps_config import (
    _default_rig_config,
    _merge_legacy_rig_config,
    _parse_workflow_and_scan_rig_config,
    _validate_str_list,
)

_SAFE_KEY_RE: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_ESCALATION_KEYS: frozenset[str] = frozenset({
    "escalation_policy",
    "team_members",
    "default_expires_days",
    "max_delegated_fan_in",
    "require_verified_principal",
    "approval_threshold",
    "immutable_tags",
    "immutable_globs",
    "always_ask_globs",
})
_ESCALATION_SUBKEYS: frozenset[str] = _ESCALATION_KEYS - frozenset({"escalation_policy"})
_POLICY_LOCK_ALLOWED_KEYS: frozenset[str] = _ESCALATION_KEYS | frozenset({"floor_sha256", "policy_chain", "repo_id"})
_ESCALATION_INT_KEYS: tuple[str, ...] = ("default_expires_days", "max_delegated_fan_in", "approval_threshold")
_ESCALATION_LIST_KEYS: tuple[str, ...] = ("immutable_tags", "immutable_globs", "always_ask_globs")
_EXTRA_TOP_KEYS: frozenset[str] = frozenset({
    "version",
    "schema_version",
    "allowed_teams",
    "budgets",
    "mcp",
    "require_distinct_model_family",
    "repo_id",
    "versioning",
    "ci",
    "policy_tier",
})
_SECTION_ALLOWED_KEYS: Mapping[str, frozenset[str]] = {
    "traps": frozenset({"registry_path"}),
    "scan": frozenset({"exclude_dirs", "exclude_rel_prefixes", "sentinel_files", "ignore_files", "default_targets"}),
    "secrets": frozenset({"extra_patterns"}),
    "freshness": frozenset({"stale_threshold_days", "protected_globs"}),
    "plan_review": frozenset({"independence_mode"}),
    "mcp": frozenset({"blocked_dirs", "sentinel_files", "allowed_tools", "denied_tools", "roles", "audit_rbac"}),
    "budgets": frozenset({"max_tokens", "max_usd", "warn_ratio"}),
    "escalation_policy": _ESCALATION_SUBKEYS,
    "versioning": frozenset({
        "scheme", "tag_prefix", "bump_source", "pre_1_0_policy",
        "require_human_for", "require_changelog_entry", "changelog_path", "targets",
    }),
    "ci": frozenset({
        "provider", "repo", "require_remote", "required_workflows",
        "require_clean_tree", "digest_max_bytes",
    }),
}
_VERIFY_ARCHETYPES: frozenset[str] = frozenset({"unit_tester", "prose_auditor", "policy_gatekeeper", "security_reviewer"})


def _safe_key_label(key: Any) -> str:
    """Redact arbitrary or high-entropy key names so secrets pasted as keys never leak."""
    if isinstance(key, str) and _SAFE_KEY_RE.fullmatch(key):
        return key
    return "<redacted_key>"


def _add_issue(issues: List[Dict[str, str]], level: str, code: str, field: str, message: str) -> None:
    issues.append({"level": level, "code": code, "field": field, "message": message})


_MAX_POLICY_FILE_BYTES: int = 2 * 1024 * 1024


def _open_regular_nonlink_bytes(
    path: Path,
    *,
    max_bytes: int = _MAX_POLICY_FILE_BYTES,
) -> Tuple[Optional[bytes], Optional[str]]:
    """Read raw bytes from path after symlink/junction, size, and fd fstat checks."""
    if _is_reparse_link(path) or _has_rig_reparse_link(path):
        return None, "policy_symlink_blocked"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "ENXIO", -1)):
            return None, "policy_symlink_blocked"
        if exc.errno == errno.ENOENT:
            return None, "missing_rig_json"
        return None, "invalid_rig_json"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            return None, "policy_symlink_blocked"
        if st.st_size > max_bytes:
            return None, "invalid_rig_json"
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None, "invalid_rig_json"
            return data, None
    except OSError:
        return None, "invalid_rig_json"
    finally:
        if fd >= 0:
            os.close(fd)


def _open_regular_nonlink_text(
    path: Path,
    *,
    max_bytes: int = _MAX_POLICY_FILE_BYTES,
) -> Tuple[Optional[str], Optional[str]]:
    """Read UTF-8 text from path after symlink/junction, size, and fd fstat checks."""
    raw, err_code = _open_regular_nonlink_bytes(path, max_bytes=max_bytes)
    if err_code is not None or raw is None:
        return None, err_code or "invalid_rig_json"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "invalid_rig_json"


def _check_unknown_keys(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    allowed_top = frozenset(_default_rig_config().keys()) | _EXTRA_TOP_KEYS | _ESCALATION_KEYS
    for key in raw:
        if key not in allowed_top:
            label = _safe_key_label(key)
            _add_issue(issues, "FAIL", "unknown_policy_key", label, f"Unknown top-level key '{label}'")
    for section, allowed_sub in _SECTION_ALLOWED_KEYS.items():
        sub = raw.get(section)
        if isinstance(sub, dict):
            for skey in sub:
                if skey not in allowed_sub:
                    slabel = _safe_key_label(skey)
                    _add_issue(issues, "FAIL", "unknown_policy_key", f"{section}.{slabel}", f"Unknown key '{section}.{slabel}'")


def _is_finite_budget_num(val: Any) -> bool:
    import math

    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(val)
    except OverflowError:
        return False


def _budget_bounds_invalid(warn_val: float, max_tok: Any, max_usd: Any) -> bool:
    bad_tok = max_tok is not None and (isinstance(max_tok, bool) or not isinstance(max_tok, int) or max_tok <= 0)
    bad_usd = max_usd is not None and (not _is_finite_budget_num(max_usd) or max_usd <= 0)
    return not (0.0 < warn_val < 1.0) or bad_tok or bad_usd


def _check_versioning_target(item: Any, idx: int, issues: List[Dict[str, str]]) -> None:
    from stigmerig.versioning import _parse_single_target, is_unsafe_rel_path

    fld = f"versioning.targets[{idx}]"
    if not isinstance(item, dict):
        _add_issue(issues, "FAIL", "versioning_invalid_field", fld, "Target entry must be a JSON object")
        return
    if is_unsafe_rel_path(item.get("path")):
        _add_issue(issues, "FAIL", "versioning_unsafe_target", f"{fld}.path", "Target path must be repo-relative without '..'")
        return
    try:
        _parse_single_target(item)
    except ValueError as exc:
        _add_issue(issues, "FAIL", "versioning_invalid_field", fld, str(exc))


def _check_versioning_section(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    if "versioning" not in raw or raw["versioning"] is None:
        return
    block = raw["versioning"]
    if not isinstance(block, dict):
        _add_issue(issues, "FAIL", "versioning_invalid_field", "versioning", "'versioning' must be a JSON object")
        return
    from stigmerig.versioning import is_unsafe_rel_path, load_versioning_config

    if "changelog_path" in block and is_unsafe_rel_path(block.get("changelog_path")):
        _add_issue(issues, "FAIL", "versioning_unsafe_target", "versioning.changelog_path", "changelog_path must be repo-relative without '..'")
    targets = block.get("targets")
    if targets is not None:
        if not isinstance(targets, list):
            _add_issue(issues, "FAIL", "versioning_invalid_field", "versioning.targets", "targets must be a JSON array")
        else:
            for idx, item in enumerate(targets[:20]):
                _check_versioning_target(item, idx, issues)
            for idx, item in enumerate(targets[20:100], start=20):
                if isinstance(item, dict) and is_unsafe_rel_path(item.get("path")):
                    _add_issue(issues, "FAIL", "versioning_unsafe_target", f"versioning.targets[{idx}].path", "Target path must be repo-relative without '..'")
            if len(targets) > 20:
                _add_issue(issues, "FAIL", "versioning_invalid_field", "versioning.targets", "At most 20 targets are allowed")
    try:
        load_versioning_config({"versioning": {k: v for k, v in block.items() if k not in ("targets", "changelog_path")}})
    except ValueError as exc:
        _add_issue(issues, "FAIL", "versioning_invalid_field", "versioning", str(exc))


_CI_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$", re.ASCII)
_CI_PROVIDERS: frozenset[str] = frozenset({"local", "github"})
_CI_WORKFLOW_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml$", re.ASCII)


def ci_policy(cfg: Mapping[str, Any]) -> Dict[str, Any]:
    """Return normalized opt-in rig.json ci configuration with safe defaults."""
    raw = cfg.get("ci") if isinstance(cfg, Mapping) and isinstance(cfg.get("ci"), dict) else {}
    wfs = raw.get("required_workflows")
    return {
        "provider": raw.get("provider", "local"),
        "repo": raw.get("repo", ""),
        "require_remote": bool(raw.get("require_remote", False)),
        "required_workflows": list(wfs) if isinstance(wfs, list) else ["test.yml"],
        "require_clean_tree": True if "require_clean_tree" not in raw else bool(raw.get("require_clean_tree")),
        "digest_max_bytes": raw.get("digest_max_bytes", 2048),
    }


def reject_local_receipt(cfg: Mapping[str, Any], provider: str) -> bool:
    """Return True when policy forbids non-remote CI receipts (fail-closed)."""
    norm = str(provider or "").strip().lower()
    if norm == "github":
        return False
    return bool(ci_policy(cfg).get("require_remote", False)) or _guess_current_profile(cfg) == "enterprise"


def _check_ci_workflows(val: Any, issues: List[Dict[str, str]]) -> None:
    if not isinstance(val, list) or not (1 <= len(val) <= 5):
        _add_issue(issues, "FAIL", "ci_invalid_field", "ci.required_workflows", "required_workflows must list 1-5 .yml files")
        return
    for idx, item in enumerate(val):
        if not isinstance(item, str) or not _CI_WORKFLOW_RE.fullmatch(item):
            _add_issue(issues, "FAIL", "ci_invalid_field", f"ci.required_workflows[{idx}]", "workflow name must end with .yml")


def _check_ci_scalars(block: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    if "provider" in block and block["provider"] not in _CI_PROVIDERS:
        _add_issue(issues, "FAIL", "ci_invalid_field", "ci.provider", "ci.provider must be 'local' or 'github'")
    repo = block.get("repo")
    if "repo" in block and (not isinstance(repo, str) or (repo != "" and not _CI_REPO_RE.fullmatch(repo))):
        _add_issue(issues, "FAIL", "ci_invalid_field", "ci.repo", "ci.repo must match owner/repo or be empty")
    for flag in ("require_remote", "require_clean_tree"):
        if flag in block and not isinstance(block[flag], bool):
            _add_issue(issues, "FAIL", "ci_invalid_field", f"ci.{flag}", f"ci.{flag} must be a boolean")
    if "digest_max_bytes" in block:
        dmb = block["digest_max_bytes"]
        if isinstance(dmb, bool) or not isinstance(dmb, int) or not (256 <= dmb <= 2048):
            _add_issue(issues, "FAIL", "ci_invalid_field", "ci.digest_max_bytes", "ci.digest_max_bytes must be int in [256, 2048]")


def _check_ci_section(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    if "ci" not in raw or raw["ci"] is None:
        return
    block = raw["ci"]
    if not isinstance(block, dict):
        _add_issue(issues, "FAIL", "ci_invalid_field", "ci", "'ci' must be a JSON object")
        return
    _check_ci_scalars(block, issues)
    if "required_workflows" in block:
        _check_ci_workflows(block["required_workflows"], issues)
    if _guess_current_profile(raw) == "enterprise" and block.get("require_remote") is not True:
        _add_issue(issues, "FAIL", "ci_enterprise_requires_remote", "ci.require_remote", "enterprise profile requires ci.require_remote=true")


def _check_budgets_section(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:

    if "budgets" not in raw or raw["budgets"] is None:
        return
    b = raw["budgets"]
    if not isinstance(b, dict):
        _add_issue(issues, "FAIL", "invalid_budgets", "budgets", "'budgets' must be a JSON object")
        return
    warn_raw = 0.80 if b.get("warn_ratio") is None else b.get("warn_ratio")
    if not _is_finite_budget_num(warn_raw):
        _add_issue(issues, "FAIL", "invalid_budgets", "budgets.warn_ratio", "'budgets.warn_ratio' must be a finite number")
        return
    max_tok, max_usd = b.get("max_tokens"), b.get("max_usd")
    if _budget_bounds_invalid(float(warn_raw), max_tok, max_usd):
        _add_issue(issues, "FAIL", "invalid_budgets", "budgets", "Invalid budget bounds or non-finite value")
        return
    if max_tok is None and max_usd is None:
        _add_issue(issues, "WARN", "empty_budgets", "budgets", "No max_tokens or max_usd limit configured")


def _check_teams_section(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    if "allowed_teams" not in raw or raw["allowed_teams"] is None:
        return
    teams = raw["allowed_teams"]
    if not isinstance(teams, list) or not teams:
        _add_issue(issues, "FAIL", "invalid_allowed_teams", "allowed_teams", "'allowed_teams' must be a non-empty list")
        return
    seen: set[str] = set()
    for idx, item in enumerate(teams):
        try:
            slug = validate_team_slug(item)
        except ValueError:
            _add_issue(issues, "FAIL", "invalid_allowed_teams", f"allowed_teams[{idx}]", "Invalid team slug format")
            continue
        if slug in seen:
            _add_issue(issues, "WARN", "duplicate_team", "allowed_teams", "Duplicate team slug configured")
        seen.add(slug)
    if seen and "default" not in seen:
        _add_issue(issues, "WARN", "missing_default_team", "allowed_teams", "Team 'default' omitted from allowed_teams")


def _check_mcp_tool_names(tools: Sequence[str], field: str, issues: List[Dict[str, str]]) -> set[str]:
    from stigmerig.mcp_plugin import COMPANION_REQUIRED_TOOLS
    from stigmerig.mcp_tools import TOOL_SPECS

    valid: set[str] = set()
    for name in tools:
        if name not in TOOL_SPECS and name not in COMPANION_REQUIRED_TOOLS:
            _add_issue(issues, "FAIL", "unknown_mcp_tool", field, "Unknown MCP tool name in policy list")
        else:
            valid.add(name)
    return valid


def _check_mcp_section(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    if "mcp" not in raw or raw["mcp"] is None:
        return
    mcp = raw["mcp"]
    if not isinstance(mcp, dict):
        _add_issue(issues, "FAIL", "invalid_mcp", "mcp", "'mcp' must be a JSON object")
        return
    if "audit_rbac" in mcp and not isinstance(mcp["audit_rbac"], bool):
        _add_issue(issues, "FAIL", "invalid_mcp", "mcp.audit_rbac", "'mcp.audit_rbac' must be a boolean")
    from stigmerig.traps_config import _parse_mcp_role_allowlists, _parse_mcp_str_list

    try:
        allowed = _parse_mcp_str_list(mcp.get("allowed_tools"), "mcp.allowed_tools") if mcp.get("allowed_tools") is not None else None
        denied = _parse_mcp_str_list(mcp.get("denied_tools"), "mcp.denied_tools")
        roles = _parse_mcp_role_allowlists(mcp.get("roles"))
    except ValueError:
        _add_issue(issues, "FAIL", "invalid_mcp", "mcp", "Malformed MCP RBAC policy field")
        return
    allowed_set = _check_mcp_tool_names(allowed, "mcp.allowed_tools", issues) if allowed is not None else None
    denied_set = _check_mcp_tool_names(denied, "mcp.denied_tools", issues)
    if allowed_set is not None and (allowed_set & denied_set):
        _add_issue(issues, "WARN", "mcp_allow_deny_overlap", "mcp", "Tool appears in both allowed_tools and denied_tools")
    for role_name, role_tools in roles.items():
        rfield = f"mcp.roles.{_safe_key_label(role_name)}"
        rset = _check_mcp_tool_names(sorted(role_tools), rfield, issues)
        if rset & denied_set:
            _add_issue(issues, "WARN", "mcp_role_denied_overlap", rfield, "Role allowlist includes a globally denied tool")
        if allowed_set is not None and (rset - allowed_set):
            _add_issue(issues, "WARN", "mcp_role_outside_allowlist", rfield, "Role allowlist includes tools outside allowed_tools")


def _check_model_family_coherence(raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    req = raw.get("require_distinct_model_family", False)
    if not isinstance(req, bool):
        _add_issue(issues, "FAIL", "invalid_model_family_flag", "require_distinct_model_family", "Must be a boolean")
        return
    pr = raw.get("plan_review") if isinstance(raw.get("plan_review"), dict) else {}
    if pr.get("independence_mode") == "cross_model" and "require_distinct_model_family" in raw and not req:
        _add_issue(
            issues,
            "WARN",
            "cross_model_flag_disabled",
            "require_distinct_model_family",
            "plan_review.independence_mode is 'cross_model' while require_distinct_model_family is false",
        )
    arch_map = raw.get("archetype_models")
    if req and isinstance(arch_map, dict):
        from stigmerig.rules import check_distinct_model_family

        impl = [(k, v) for k, v in arch_map.items() if k not in _VERIFY_ARCHETYPES and isinstance(v, str)]
        ver = [(k, v) for k, v in arch_map.items() if k in _VERIFY_ARCHETYPES and isinstance(v, str)]
        for ik, iv in impl:
            for vk, vv in ver:
                ok, _reason = check_distinct_model_family(iv, vv)
                if not ok:
                    _add_issue(issues, "FAIL", "model_family_collision", f"archetype_models.{_safe_key_label(vk)}", f"Archetype '{_safe_key_label(ik)}' and '{_safe_key_label(vk)}' fail distinct family check")


def _check_core_config_sections(raw: Dict[str, Any], rig_dir: Path, issues: List[Dict[str, str]]) -> None:
    defaults = _default_rig_config()
    try:
        _merge_legacy_rig_config(raw, defaults)
        _parse_workflow_and_scan_rig_config(raw, defaults)
    except ValueError:
        _add_issue(issues, "FAIL", "invalid_core_policy", "rig.json", "Core policy section failed schema validation")
    if raw.get("enforce_code_health") is False:
        _add_issue(issues, "WARN", "code_health_disabled", "enforce_code_health", "enforce_code_health is disabled")
    traps_raw = raw.get("traps") if isinstance(raw.get("traps"), dict) else {}
    reg_path = traps_raw.get("registry_path")
    if isinstance(reg_path, str) and reg_path.strip():
        cand = Path(reg_path)
        target = cand if cand.is_absolute() else (rig_dir.parent / cand)
        if not target.is_file():
            _add_issue(issues, "WARN", "missing_trap_registry", "traps.registry_path", "Configured traps.registry_path target not found")


def _check_escalation_scalars(src: Mapping[str, Any], prefix: str, issues: List[Dict[str, str]]) -> None:
    for key in _ESCALATION_INT_KEYS:
        if key not in src or src[key] is None:
            continue
        val = src[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > 365000:
            _add_issue(issues, "FAIL", "invalid_escalation_policy", f"{prefix}{key}", f"{prefix}{key} must be an integer in [1, 365000]")
    if "require_verified_principal" in src and src["require_verified_principal"] is not None:
        if not isinstance(src["require_verified_principal"], bool):
            _add_issue(issues, "FAIL", "invalid_escalation_policy", f"{prefix}require_verified_principal", f"{prefix}require_verified_principal must be a JSON boolean")


def _check_team_members_map(tm: Any, field: str, issues: List[Dict[str, str]]) -> None:
    if not isinstance(tm, dict):
        _add_issue(issues, "FAIL", "invalid_escalation_policy", field, f"{field} must be a JSON object")
        return
    if not tm:
        return
    from stigmerig.rules import normalize_principal

    for team_key, members in tm.items():
        try:
            if not isinstance(team_key, str) or not team_key.isprintable() or not team_key.strip():
                raise ValueError("invalid team key")
            norm_team = normalize_principal(team_key, default_kind="team")
            if not norm_team.startswith("team:"):
                raise ValueError("team key must have team kind")
        except ValueError:
            _add_issue(issues, "FAIL", "invalid_escalation_policy", field, f"{field} contains an invalid team principal key")
            continue
        if not isinstance(members, list):
            _add_issue(issues, "FAIL", "invalid_escalation_policy", field, f"{field} team entry must map to a list of principals")
            continue
        for member in members:
            try:
                if not isinstance(member, str) or not member.isprintable() or not member.strip():
                    raise ValueError("invalid member")
                normalize_principal(member, default_kind="human")
            except ValueError:
                _add_issue(issues, "FAIL", "invalid_escalation_policy", field, f"{field} contains an invalid member principal")
                break


def _check_escalation_lists_and_teams(src: Mapping[str, Any], prefix: str, issues: List[Dict[str, str]]) -> None:
    for key in _ESCALATION_LIST_KEYS:
        if key not in src or src[key] is None:
            continue
        field = f"{prefix}{key}"
        try:
            _validate_str_list(src[key], field)
        except ValueError:
            _add_issue(issues, "FAIL", "invalid_escalation_policy", field, f"{field} must be a list of non-empty printable strings")
    if "team_members" in src and src["team_members"] is not None:
        _check_team_members_map(src["team_members"], f"{prefix}team_members", issues)


def _check_escalation_section(raw: Mapping[str, Any], issues: List[Dict[str, str]], *, prefix: str = "") -> None:
    _check_escalation_scalars(raw, prefix, issues)
    _check_escalation_lists_and_teams(raw, prefix, issues)
    if "escalation_policy" not in raw or raw["escalation_policy"] is None:
        return
    nested = raw["escalation_policy"]
    if not isinstance(nested, dict):
        _add_issue(issues, "FAIL", "invalid_escalation_policy", f"{prefix}escalation_policy", f"{prefix}escalation_policy must be a JSON object")
        return
    for subkey in _ESCALATION_SUBKEYS:
        if subkey in raw and subkey in nested and raw[subkey] != nested[subkey]:
            _add_issue(issues, "WARN", "escalation_key_shadowed", f"{prefix}{subkey}", f"Top-level '{prefix}{subkey}' shadows nested escalation_policy entry")
    nested_prefix = f"{prefix}escalation_policy."
    _check_escalation_scalars(nested, nested_prefix, issues)
    _check_escalation_lists_and_teams(nested, nested_prefix, issues)


def _check_policy_layer_unknown_keys(layer_doc: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    allowed_layer = (
        (_POLICY_LOCK_ALLOWED_KEYS - frozenset({"floor_sha256", "policy_chain"}))
        | frozenset(_default_rig_config().keys())
        | _EXTRA_TOP_KEYS
        | _ESCALATION_KEYS
    )
    for key in layer_doc:
        if key not in allowed_layer:
            label = _safe_key_label(key)
            _add_issue(issues, "FAIL", "unknown_policy_key", f"policy_chain.{label}", f"Unknown key 'policy_chain.{label}'")
    nested = layer_doc.get("escalation_policy")
    if isinstance(nested, dict):
        for skey in nested:
            if skey not in _ESCALATION_SUBKEYS:
                slabel = _safe_key_label(skey)
                _add_issue(issues, "FAIL", "unknown_policy_key", f"policy_chain.escalation_policy.{slabel}", f"Unknown key 'policy_chain.escalation_policy.{slabel}'")


def _read_policy_chain_first_bytes(
    chain_paths: Sequence[Path],
    issues: List[Dict[str, str]],
) -> Tuple[bool, Optional[bytes]]:
    """Validate every policy chain layer file and return (ok, first_layer_raw_bytes)."""
    first_bytes: Optional[bytes] = None
    for idx, layer_path in enumerate(chain_paths):
        lbytes, lerr = _open_regular_nonlink_bytes(layer_path)
        if lerr is not None or lbytes is None:
            code = "policy_symlink_blocked" if lerr == "policy_symlink_blocked" else "invalid_policy_lock"
            _add_issue(issues, "FAIL", code, "policy.lock.json.policy_chain", "Policy chain layer failed symlink or readability check")
            return False, None
        try:
            layer_doc = json.loads(lbytes.decode("utf-8"))
            if not isinstance(layer_doc, dict):
                raise ValueError("not dict")
        except (ValueError, UnicodeDecodeError, RecursionError):
            _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json.policy_chain", "Policy chain layer is not a valid JSON object")
            return False, None
        _check_policy_layer_unknown_keys(layer_doc, issues)
        _check_escalation_section(layer_doc, issues, prefix="policy_chain.")
        if idx == 0:
            first_bytes = lbytes
    return True, first_bytes


def _check_policy_lock_chain(rig_dir: Path, lock_raw: Mapping[str, Any], issues: List[Dict[str, str]]) -> None:
    raw_chain = lock_raw.get("policy_chain")
    if raw_chain is not None:
        try:
            _validate_str_list(raw_chain, "policy.lock.json.policy_chain")
        except ValueError:
            _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json.policy_chain", "policy_chain must be a list of non-empty printable paths")
            return
    raw_floor = lock_raw.get("floor_sha256")
    if raw_floor is not None and (not isinstance(raw_floor, str) or not SHA256_HEX_PATTERN.fullmatch(raw_floor.strip().lower())):
        _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json.floor_sha256", "floor_sha256 must be a 64-char SHA-256 hex digest")
        return
    try:
        chain_paths, floor_sha = _collect_policy_chain_paths(rig_dir, None, lock_raw)
    except PermissionError:
        _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json.floor_sha256", "Invalid policy_chain or floor_sha256 configuration")
        return
    ok, first_bytes = _read_policy_chain_first_bytes(chain_paths, issues)
    if not ok or floor_sha is None:
        return
    if first_bytes is None:
        _add_issue(issues, "FAIL", "policy_floor_mismatch", "policy.lock.json.floor_sha256", "floor_sha256 is set but policy chain is empty")
    elif not hmac.compare_digest(hashlib.sha256(first_bytes).hexdigest(), floor_sha):
        _add_issue(issues, "FAIL", "policy_floor_mismatch", "policy.lock.json.floor_sha256", "First policy chain layer digest does not match floor_sha256")


def _check_policy_lock_file(rig_dir: Path, issues: List[Dict[str, str]]) -> None:
    lock_path = rig_dir / "policy.lock.json"
    if not lock_path.exists() and not _is_reparse_link(lock_path):
        _check_policy_lock_chain(rig_dir, {}, issues)
        return
    raw_bytes, err_code = _open_regular_nonlink_bytes(lock_path)
    if err_code is not None or raw_bytes is None:
        code = "policy_symlink_blocked" if err_code == "policy_symlink_blocked" else "invalid_policy_lock"
        _add_issue(issues, "FAIL", code, "policy.lock.json", "policy.lock.json failed symlink or readability check")
        return
    try:
        lock_raw = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json", "policy.lock.json is not valid UTF-8 JSON")
        return
    if not isinstance(lock_raw, dict):
        _add_issue(issues, "FAIL", "invalid_policy_lock", "policy.lock.json", "policy.lock.json root must be a JSON object")
        return
    for key in lock_raw:
        if key not in _POLICY_LOCK_ALLOWED_KEYS:
            label = _safe_key_label(key)
            _add_issue(issues, "FAIL", "unknown_policy_key", f"policy.lock.json.{label}", f"Unknown key 'policy.lock.json.{label}'")
    nested = lock_raw.get("escalation_policy")
    if isinstance(nested, dict):
        for skey in nested:
            if skey not in _ESCALATION_SUBKEYS:
                slabel = _safe_key_label(skey)
                _add_issue(issues, "FAIL", "unknown_policy_key", f"policy.lock.json.escalation_policy.{slabel}", f"Unknown key 'policy.lock.json.escalation_policy.{slabel}'")
    _check_escalation_section(lock_raw, issues, prefix="policy.lock.json.")
    _check_policy_lock_chain(rig_dir, lock_raw, issues)


def _validate_raw_policy_dict(raw: Dict[str, Any], rig_dir: Path) -> List[Dict[str, str]]:
    issues: List[Dict[str, str]] = []
    _check_unknown_keys(raw, issues)
    issues.extend(validate_policy_tier_field(raw))
    _check_core_config_sections(raw, rig_dir, issues)
    _check_budgets_section(raw, issues)
    _check_teams_section(raw, issues)
    _check_mcp_section(raw, issues)
    _check_model_family_coherence(raw, issues)
    _check_escalation_section(raw, issues)
    _check_versioning_section(raw, issues)
    _check_ci_section(raw, issues)
    return issues


def _with_strict_policy(res: Dict[str, Any], strict: bool) -> Dict[str, Any]:
    """Promote warning-only policy results to exit_code=1 under strict mode while preserving status='WARN'."""
    if not strict:
        return res
    out = {**res, "strict": True}
    warn_count = int((out.get("summary") or {}).get("warn_count", 0))
    if out.get("exit_code") == 0 and (out.get("status") == "WARN" or warn_count > 0):
        out["ok"] = False
        out["exit_code"] = 1
    return out


_ESCALATION_FAIL_CODES: frozenset[str] = frozenset({
    "missing_rig_json",
    "invalid_rig_json",
    "invalid_escalation_policy",
    "invalid_policy_lock",
    "policy_floor_mismatch",
    "policy_symlink_blocked",
})


def _missing_or_escalation_fail(resolved: Path, issues: Sequence[Mapping[str, str]]) -> bool:
    rig_path = resolved / "rig.json"
    if not rig_path.exists() and not _is_reparse_link(rig_path):
        return True
    return any(i.get("level") == "FAIL" and i.get("code") in _ESCALATION_FAIL_CODES for i in issues)


def summarize_escalation_posture(rig_dir: Path | str, issues: Sequence[Mapping[str, str]] = ()) -> Dict[str, Any]:
    """Return redacted escalation and policy-lock posture without raw globs, tags, or members."""
    resolved = Path(rig_dir)
    lock_path = resolved / "policy.lock.json"
    lock_cfg = lock_path.exists() or _is_reparse_link(lock_path)
    invalid: Dict[str, Any] = {
        "status": "invalid",
        "degraded": True,
        "policy_lock_configured": lock_cfg,
        "require_verified_principal": False,
        "default_expires_days": 0,
        "max_delegated_fan_in": 0,
        "approval_threshold": 0,
        "immutable_tags_count": 0,
        "immutable_globs_count": 0,
        "always_ask_globs_count": 0,
        "team_members_count": 0,
        "codeowners_configured": False,
        "policy_sha256_prefix": "",
    }
    if _missing_or_escalation_fail(resolved, issues):
        return invalid
    try:
        eff = load_effective_escalation_policy(resolved)
    except (OSError, ValueError, TypeError, PermissionError):
        return invalid
    req_vp = bool(eff.get("require_verified_principal", False))
    return {
        "status": "locked" if (lock_cfg or req_vp) else "default",
        "degraded": False,
        "policy_lock_configured": lock_cfg,
        "require_verified_principal": req_vp,
        "default_expires_days": int(eff.get("default_expires_days") or 0),
        "max_delegated_fan_in": int(eff.get("max_delegated_fan_in") or 0),
        "approval_threshold": int(eff.get("approval_threshold") or 0),
        "immutable_tags_count": len(eff.get("immutable_tags") or ()),
        "immutable_globs_count": len(eff.get("immutable_globs") or ()),
        "always_ask_globs_count": len(eff.get("always_ask_globs") or ()),
        "team_members_count": len(eff.get("team_members") or {}),
        "codeowners_configured": bool(eff.get("codeowners")),
        "policy_sha256_prefix": str(eff.get("policy_sha256") or "")[:16],
    }


def _finalize_policy_result(
    base: Dict[str, Any],
    resolved: Path,
    issues: List[Dict[str, str]],
    strict: bool,
    include_escalation: bool,
) -> Dict[str, Any]:
    if include_escalation:
        base["escalation_posture"] = summarize_escalation_posture(resolved, issues)
    return _with_strict_policy(base, strict)


def validate_rig_policy(
    rig_dir: Path | str,
    *,
    strict: bool = False,
    include_escalation: bool = True,
) -> Dict[str, Any]:
    """Validate <rig_dir>/rig.json fail-closed without echoing secrets or raw values."""
    resolved = Path(rig_dir)
    cfg_path = resolved / "rig.json"
    issues: List[Dict[str, str]] = []
    text, err_code = _open_regular_nonlink_text(cfg_path)
    if err_code is not None or text is None:
        code = err_code or "invalid_rig_json"
        msg = "rig.json is missing" if code == "missing_rig_json" else "rig.json failed symlink or readability check"
        _add_issue(issues, "FAIL", code, "rig.json", msg)
        base = {"ok": False, "exit_code": 2, "status": "FAIL", "rig_json": False, "issues": issues, "summary": _summarize_policy(None, resolved, issues)}
        return _finalize_policy_result(base, resolved, issues, strict, include_escalation)
    try:
        raw = json.loads(text)
    except (ValueError, RecursionError):
        _add_issue(issues, "FAIL", "invalid_rig_json", "rig.json", "rig.json is not valid JSON")
        base = {"ok": False, "exit_code": 2, "status": "FAIL", "rig_json": False, "issues": issues, "summary": _summarize_policy(None, resolved, issues)}
        return _finalize_policy_result(base, resolved, issues, strict, include_escalation)
    if not isinstance(raw, dict):
        _add_issue(issues, "FAIL", "invalid_rig_json", "rig.json", "rig.json root must be a JSON object")
        base = {"ok": False, "exit_code": 2, "status": "FAIL", "rig_json": False, "issues": issues, "summary": _summarize_policy(None, resolved, issues)}
        return _finalize_policy_result(base, resolved, issues, strict, include_escalation)
    issues = _validate_raw_policy_dict(raw, resolved)
    _check_policy_lock_file(resolved, issues)
    has_fail = any(i["level"] == "FAIL" for i in issues)
    has_ci_fail = any(i["level"] == "FAIL" and i["code"].startswith("ci_") for i in issues)
    status = "FAIL" if has_fail else ("WARN" if issues else "PASS")
    exit_code = 2 if has_ci_fail else (1 if has_fail else 0)
    base = {"ok": not has_fail, "exit_code": exit_code, "status": status, "rig_json": True, "issues": issues, "summary": _summarize_policy(raw, resolved, issues)}
    return _finalize_policy_result(base, resolved, issues, strict, include_escalation)


def _guess_current_profile(existing: Mapping[str, Any]) -> str:
    if not existing:
        return "none"
    has_health = existing.get("enforce_code_health") is True
    has_team = has_health and "allowed_teams" in existing and "max_pending_review" in existing
    mcp_d = existing.get("mcp") if isinstance(existing.get("mcp"), dict) else {}
    pr_d = existing.get("plan_review") if isinstance(existing.get("plan_review"), dict) else {}
    if has_team and "budgets" in existing and "denied_tools" in mcp_d and "independence_mode" in pr_d:
        return "enterprise"
    if has_team:
        return "team"
    if has_health:
        return "solo"
    return "custom"


def _compute_patch_diff(existing: Mapping[str, Any], patch: Mapping[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    additions: Dict[str, Any] = {}
    changes: Dict[str, Any] = {}
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(existing.get(k), dict):
            ex_sub = existing[k]
            for sk, sv in v.items():
                if sk not in ex_sub:
                    additions[f"{k}.{sk}"] = sv
        elif k not in existing:
            additions[k] = v
        elif k == "enforce_code_health" and existing.get(k) is not True:
            prev = existing.get(k)
            changes[k] = {"from": prev if isinstance(prev, bool) else "<non_bool>", "to": True}
    return additions, changes


def _load_existing_rig(rig_dir: Path) -> Tuple[Optional[Dict[str, Any]], bool, Optional[str], Optional[str]]:
    """Read rig.json safely, returning (raw_dict, had_existing, pre_sha256, err_code)."""
    if _is_reparse_link(rig_dir) or _has_rig_reparse_link(rig_dir):
        return None, False, None, "policy_symlink_blocked"
    text, err_code = _open_regular_nonlink_text(rig_dir / "rig.json")
    if err_code == "missing_rig_json":
        return {}, False, None, None
    if err_code is not None or text is None:
        return None, False, None, err_code or "invalid_rig_json"
    try:
        loaded = json.loads(text)
    except (ValueError, RecursionError):
        return None, False, None, "invalid_rig_json"
    if not isinstance(loaded, dict):
        return None, False, None, "invalid_rig_json"
    return loaded, True, hashlib.sha256(text.encode("utf-8")).hexdigest(), None


def diff_rig_profile(rig_dir: Path | str, profile: str) -> Dict[str, Any]:
    """Read-only preview of additive rig.json changes when upgrading to target profile."""
    target = str(profile or "").strip().lower()
    patch = build_profile_rig_patch(target)
    resolved = Path(rig_dir)
    existing, _had_existing, _pre_sha, err_code = _load_existing_rig(resolved)
    if err_code is not None or existing is None:
        return {"ok": False, "exit_code": 2, "target_profile": target, "error": err_code or "invalid_rig_json"}
    try:
        merged_after = merge_rig_profile_dict(existing, target)
    except RecursionError:
        return {"ok": False, "exit_code": 2, "target_profile": target, "error": "invalid_rig_json"}
    additions, changes = _compute_patch_diff(existing, patch)
    warnings_after = _validate_raw_policy_dict(merged_after, resolved)
    return {
        "ok": True,
        "exit_code": 0,
        "current_profile_guess": _guess_current_profile(existing),
        "target_profile": target,
        "additions": additions,
        "changes": changes,
        "policy_warnings_after": warnings_after,
    }


def _rollback_rig_policy(
    cfg_path: Path,
    existing: Dict[str, Any],
    had_existing: bool,
) -> bool:
    from stigmerig.traps_cache import _atomic_write_json

    try:
        if had_existing:
            _atomic_write_json(cfg_path, existing, ".rig.json.", indent=2, trailing_newline=True)
        else:
            cfg_path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _verify_commit_preconditions(
    resolved: Path,
    cfg_path: Path,
    bak_path: Path,
    commit_opts: tuple[bool, bool, Optional[str]],
) -> Optional[Dict[str, Any]]:
    had_existing, backup, pre_sha = commit_opts
    if _is_reparse_link(resolved) or _has_rig_reparse_link(resolved) or _is_reparse_link(cfg_path) or (backup and _is_reparse_link(bak_path)):
        return {"ok": False, "exit_code": 2, "applied": False, "error": "policy_symlink_blocked"}
    cur_text, cur_err = _open_regular_nonlink_text(cfg_path)
    if not had_existing and cur_err is not None and cur_err != "missing_rig_json":
        return {"ok": False, "exit_code": 2, "applied": False, "error": "concurrent_modification"}
    cur_sha = hashlib.sha256(cur_text.encode("utf-8")).hexdigest() if (cur_err is None and cur_text is not None) else None
    if cur_sha != pre_sha:
        return {"ok": False, "exit_code": 2, "applied": False, "error": "concurrent_modification"}
    return None


def _commit_rig_policy(
    resolved: Path,
    existing: Dict[str, Any],
    merged: Dict[str, Any],
    commit_opts: tuple[bool, bool, Optional[str]],
) -> Dict[str, Any]:
    from stigmerig.traps_cache import _atomic_write_json

    had_existing, backup, _pre_sha = commit_opts
    cfg_path = resolved / "rig.json"
    bak_path = resolved / "rig.json.bak"
    err_res = _verify_commit_preconditions(resolved, cfg_path, bak_path, commit_opts)
    if err_res is not None:
        return err_res
    backup_written = False
    try:
        if backup and had_existing:
            _atomic_write_json(bak_path, existing, ".rig.json.bak.", indent=2, trailing_newline=True)
            backup_written = True
        _atomic_write_json(cfg_path, merged, ".rig.json.", indent=2, trailing_newline=True)
    except OSError:
        return {"ok": False, "exit_code": 2, "applied": False, "backup_written": backup_written, "error": "policy_write_failed"}
    post = validate_rig_policy(resolved)
    if not post["ok"]:
        rolled_back = _rollback_rig_policy(cfg_path, existing, had_existing)
        return {"ok": False, "exit_code": int(post["exit_code"]), "applied": False, "rolled_back": rolled_back, "backup_written": backup_written, "issues": post["issues"]}
    return {"ok": True, "exit_code": 0, "applied": True, "rolled_back": False, "backup_written": backup_written, "issues": post["issues"]}


def apply_rig_profile_policy(
    rig_dir: Path | str,
    profile: str,
    *,
    dry_run: bool = False,
    backup: bool = False,
) -> Dict[str, Any]:
    """Safely upgrade rig.json to target profile with pre-flight check, backup, and rollback."""
    target = str(profile or "").strip().lower()
    patch = build_profile_rig_patch(target)
    resolved = Path(rig_dir)
    existing, had_existing, pre_sha, err_code = _load_existing_rig(resolved)
    if err_code is not None or existing is None:
        return {"ok": False, "exit_code": 2, "target_profile": target, "applied": False, "error": err_code or "invalid_rig_json"}
    merged = merge_rig_profile_dict(existing, target)
    additions, changes = _compute_patch_diff(existing, patch)
    issues_after = _validate_raw_policy_dict(merged, resolved)
    base: Dict[str, Any] = {
        "current_profile_guess": _guess_current_profile(existing),
        "target_profile": target,
        "dry_run": bool(dry_run),
        "additions": additions,
        "changes": changes,
        "policy_warnings_after": issues_after,
    }
    if any(i["level"] == "FAIL" for i in issues_after):
        return {**base, "ok": False, "exit_code": 1, "applied": False, "error": "preflight_policy_failed"}
    if dry_run:
        return {**base, "ok": True, "exit_code": 0, "applied": False, "backup_written": False}
    commit_res = _commit_rig_policy(resolved, existing, merged, (had_existing, backup, pre_sha))
    return {**base, **commit_res}


def _summarize_policy(raw: Optional[Mapping[str, Any]], rig_dir: Path, issues: Sequence[Mapping[str, str]]) -> Dict[str, Any]:
    lock_path = rig_dir / "policy.lock.json"
    lock_cfg = lock_path.exists() or _is_reparse_link(lock_path)
    if not isinstance(raw, Mapping):
        return {"teams_configured": False, "budgets_configured": False, "mcp_rbac_configured": False, "traps_configured": False, "policy_lock_configured": lock_cfg, "escalation_configured": False, "fail_count": sum(1 for i in issues if i["level"] == "FAIL"), "warn_count": sum(1 for i in issues if i["level"] == "WARN")}
    mcp_raw = raw.get("mcp") if isinstance(raw.get("mcp"), dict) else {}
    traps_raw = raw.get("traps") if isinstance(raw.get("traps"), dict) else {}
    return {
        "teams_configured": isinstance(raw.get("allowed_teams"), list) and len(raw.get("allowed_teams") or ()) > 0,
        "budgets_configured": isinstance(raw.get("budgets"), dict),
        "mcp_rbac_configured": any(mcp_raw.get(k) for k in ("allowed_tools", "denied_tools", "roles")),
        "traps_configured": bool(traps_raw.get("registry_path")) or (rig_dir / "traps.json").is_file(),
        "policy_lock_configured": lock_cfg,
        "escalation_configured": any(k in raw for k in _ESCALATION_KEYS),
        "fail_count": sum(1 for i in issues if i["level"] == "FAIL"),
        "warn_count": sum(1 for i in issues if i["level"] == "WARN"),
    }


_POLICY_EXPLANATIONS: Mapping[str, Mapping[str, str]] = {
    "policy_symlink_blocked": {"title": "Symlink or junction blocked", "severity": "FAIL", "explanation": "rig.json, its directory, or an ancestor is a symlink or NTFS junction.", "fix_command": "Replace the symlink or junction with a regular directory and file."},
    "missing_rig_json": {"title": "Missing rig.json", "severity": "FAIL", "explanation": "No rig.json policy file exists in the target rig directory.", "fix_command": "stigmerig init --profile solo"},
    "invalid_rig_json": {"title": "Invalid rig.json", "severity": "FAIL", "explanation": "rig.json is unreadable, non-UTF-8, malformed JSON, or not a JSON object.", "fix_command": "stigmerig policy apply --profile solo --backup"},
    "unknown_policy_key": {"title": "Unknown policy key", "severity": "FAIL", "explanation": "An unrecognized top-level or nested key appears in rig.json.", "fix_command": "Remove the unknown key and rerun: stigmerig policy check --json"},
    "invalid_core_policy": {"title": "Invalid core policy section", "severity": "FAIL", "explanation": "A core workflow, trap, scan, or secrets section failed schema validation.", "fix_command": "Fix the invalid section in rig.json and rerun: stigmerig policy check --json"},
    "code_health_disabled": {"title": "Code health disabled", "severity": "WARN", "explanation": "enforce_code_health is set to false in rig.json.", "fix_command": "stigmerig policy apply --profile solo --dry-run"},
    "missing_trap_registry": {"title": "Missing trap registry", "severity": "WARN", "explanation": "Configured traps.registry_path does not point to an existing file.", "fix_command": "stigmerig traps seed --pack python"},
    "invalid_budgets": {"title": "Invalid budgets section", "severity": "FAIL", "explanation": "budgets contains non-finite, boolean, negative, or out-of-range limits.", "fix_command": "Set positive max_tokens/max_usd and warn_ratio in (0, 1)."},
    "empty_budgets": {"title": "Empty budgets section", "severity": "WARN", "explanation": "budgets is an object with neither max_tokens nor max_usd configured.", "fix_command": "stigmerig policy apply --profile enterprise --dry-run"},
    "invalid_allowed_teams": {"title": "Invalid allowed_teams", "severity": "FAIL", "explanation": "allowed_teams is not a non-empty list of valid lowercase team slugs.", "fix_command": "Set allowed_teams to lowercase slugs such as [\"default\", \"platform\"]."},
    "duplicate_team": {"title": "Duplicate team slug", "severity": "WARN", "explanation": "allowed_teams contains duplicate entries.", "fix_command": "Deduplicate entries in allowed_teams inside rig.json."},
    "missing_default_team": {"title": "Default team omitted", "severity": "WARN", "explanation": "Team 'default' is absent from allowed_teams; task create defaults to 'default'.", "fix_command": "Add \"default\" to allowed_teams in rig.json."},
    "unknown_mcp_tool": {"title": "Unknown MCP tool name", "severity": "FAIL", "explanation": "An MCP policy list names a tool absent from TOOL_SPECS.", "fix_command": "Replace the unknown name with a valid StigmeRig MCP tool name."},
    "invalid_mcp": {"title": "Invalid mcp section", "severity": "FAIL", "explanation": "The mcp object or one of its RBAC or boolean fields is malformed.", "fix_command": "Fix mcp fields in rig.json and rerun: stigmerig policy check --json"},
    "mcp_allow_deny_overlap": {"title": "MCP allow/deny overlap", "severity": "WARN", "explanation": "A tool appears in both mcp.allowed_tools and mcp.denied_tools.", "fix_command": "Remove the overlapping tool from allowed_tools or denied_tools."},
    "mcp_role_denied_overlap": {"title": "MCP role includes denied tool", "severity": "WARN", "explanation": "A role allowlist grants a tool that is globally denied.", "fix_command": "Remove the denied tool from mcp.roles or mcp.denied_tools."},
    "mcp_role_outside_allowlist": {"title": "MCP role outside allowlist", "severity": "WARN", "explanation": "A role allowlist includes tools omitted from mcp.allowed_tools.", "fix_command": "Align mcp.roles entries with mcp.allowed_tools."},
    "invalid_model_family_flag": {"title": "Invalid model family flag", "severity": "FAIL", "explanation": "require_distinct_model_family must be a JSON boolean.", "fix_command": "Set require_distinct_model_family to true or false."},
    "cross_model_flag_disabled": {"title": "Cross-model flag disabled", "severity": "WARN", "explanation": "independence_mode is 'cross_model' while require_distinct_model_family is explicitly false.", "fix_command": "Set require_distinct_model_family to true in rig.json."},
    "model_family_collision": {"title": "Model family collision", "severity": "FAIL", "explanation": "Implementer and verifier archetypes resolve to the same or unknown model family.", "fix_command": "Assign distinct model families inside archetype_models in rig.json."},
    "invalid_escalation_policy": {"title": "Invalid escalation policy", "severity": "FAIL", "explanation": "An escalation policy field has an invalid type, bound, glob, or principal format.", "fix_command": "Fix escalation fields in rig.json or policy.lock.json and rerun: stigmerig policy check --json"},
    "escalation_key_shadowed": {"title": "Escalation key shadowed", "severity": "WARN", "explanation": "A top-level escalation key overrides a differing value in nested escalation_policy.", "fix_command": "Keep each escalation key in one place inside rig.json or policy.lock.json."},
    "invalid_policy_lock": {"title": "Invalid policy.lock.json", "severity": "FAIL", "explanation": "policy.lock.json or a referenced policy_chain layer is unreadable, malformed, or invalid.", "fix_command": "Fix policy.lock.json and referenced policy_chain files, then rerun: stigmerig policy check --json"},
    "policy_floor_mismatch": {"title": "Policy floor digest mismatch", "severity": "FAIL", "explanation": "policy.lock.json floor_sha256 does not match the first policy chain layer or the chain is empty.", "fix_command": "Update policy_chain or pin floor_sha256 to the first layer SHA-256 digest."},
    "queue_symlink_blocked": {"title": "Queue database symlink blocked", "severity": "FAIL", "explanation": "rig_dir, queue.db, or a WAL/SHM/journal sidecar is a symlink or junction.", "fix_command": "Replace the linked rig directory or queue database path with a regular path."},
    "missing_queue_db": {"title": "Missing queue database", "severity": "FAIL", "explanation": "queue.db does not exist in the target rig directory.", "fix_command": "stigmerig init"},
    "audit_symlink_blocked": {"title": "Audit database symlink blocked", "severity": "FAIL", "explanation": "rig_dir, audit.db, or a WAL/SHM/journal sidecar is a symlink or junction.", "fix_command": "Replace the linked rig directory or audit database path with a regular path."},
    "audit_chain_broken": {"title": "Audit hash chain broken", "severity": "FAIL", "explanation": "audit.db failed genesis, SHA-256 digest, schema/read, or contiguous ID verification.", "fix_command": "stigmerig audit verify --json"},
    "missing_audit_db": {"title": "Missing audit database", "severity": "FAIL", "explanation": "audit.db does not exist in the target rig directory.", "fix_command": "stigmerig init"},
    "budget_db_error": {"title": "Budget database error", "severity": "FAIL", "explanation": "queue.db or rig.json budget telemetry could not be evaluated safely.", "fix_command": "stigmerig telemetry budget --json"},
    "budget_halt": {"title": "Budget halt circuit breaker", "severity": "FAIL", "explanation": "Recorded token or USD spend reached or exceeded the configured hard budget limit.", "fix_command": "stigmerig telemetry budget --json"},
    "budget_downgrade": {"title": "Budget warning threshold", "severity": "WARN", "explanation": "Recorded token or USD spend reached or exceeded warn_ratio before the hard cap.", "fix_command": "stigmerig telemetry budget --json"},
    "no_traps": {"title": "No traps registry configured", "severity": "WARN", "explanation": "No traps.registry_path is set in rig.json and no traps.json file exists.", "fix_command": "stigmerig doctor --fix --dry-run"},
    "queue_db_error": {"title": "Queue database error", "severity": "FAIL", "explanation": "queue.db could not be opened or queried for queue and lease health.", "fix_command": "stigmerig doctor --json"},
    "expired_leases": {"title": "Expired task leases", "severity": "WARN", "explanation": "One or more working tasks have lease_until timestamps in the past.", "fix_command": "stigmerig task list --status working"},
    "skills_unsafe_path": {"title": "Unsafe skill path blocked", "severity": "FAIL", "explanation": "Skill verification hit a symlink, junction, traversal escape, or read/import error.", "fix_command": "stigmerig doctor --check-skills --json"},
    "skills_drift": {"title": "Skill content drift", "severity": "WARN", "explanation": "One or more installed skills differ from the bundled package files.", "fix_command": "stigmerig install --pack all --sync"},
    "skills_missing": {"title": "Bundled skills missing", "severity": "WARN", "explanation": "Zero bundled skills are installed for the detected client.", "fix_command": "stigmerig install --pack all --apply"},
    "skills_version_drift": {"title": "Skill version drift", "severity": "WARN", "explanation": "Installed skill stamps differ from the package version (flagged under --strict).", "fix_command": "stigmerig install --pack all --sync"},
    "versioning_invalid_field": {"title": "Invalid versioning policy field", "severity": "FAIL", "explanation": "One or more fields under rig.json versioning violate schema, format, or template rules.", "fix_command": "stigmerig policy check --json"},
    "versioning_unsafe_target": {"title": "Unsafe versioning path", "severity": "FAIL", "explanation": "A versioning target path or changelog_path is absolute, drive-qualified, or escapes the repository root.", "fix_command": "Use repo-relative paths without '..' under rig.json versioning."},
    "invalid_policy_tier": {"title": "Invalid policy_tier value", "severity": "FAIL", "explanation": "policy_tier must be either 'solo' or 'team'.", "fix_command": "stigmerig policy tier solo"},
    "deferred_policy_tier": {"title": "Deferred enterprise policy tier", "severity": "FAIL", "explanation": "Enterprise policy tier is deferred post-v1.0 (docs/ROADMAP_V1.md:55,102).", "fix_command": "stigmerig policy tier team --dry-run --json"},
    "worm_triggers_missing": {"title": "WORM audit triggers missing or unreadable", "severity": "FAIL", "explanation": "audit.db is missing one or more required WORM immutability triggers or could not be read.", "fix_command": "stigmerig audit verify --json"},
}


def list_policy_explanations() -> Dict[str, Any]:
    """List all static policy issue codes alphabetically with zero disk I/O."""
    codes = [
        {"code": k, "severity": _POLICY_EXPLANATIONS[k]["severity"], "title": _POLICY_EXPLANATIONS[k]["title"]}
        for k in sorted(_POLICY_EXPLANATIONS)
    ]
    return {"ok": True, "exit_code": 0, "count": len(codes), "codes": codes}


def explain_policy_code(code: str) -> Dict[str, Any]:
    """Return static remediation metadata for a policy issue code without echoing raw input."""
    key = code.strip().lower() if isinstance(code, str) else ""
    entry = _POLICY_EXPLANATIONS.get(key)
    if entry is None:
        return {"ok": False, "exit_code": 1, "error": "unknown_policy_code", "message": "Unknown policy issue code"}
    return {"ok": True, "exit_code": 0, "code": key, **entry}


def _classify_airgap_reason(exc_msg: str) -> str:
    low = exc_msg.lower()
    if "symlink" in low or "junction" in low:
        return "rig_symlink_blocked"
    if "sentinel" in low:
        return "sentinel_blocked"
    if "blocked directory" in low:
        return "blocked_dir"
    if "escapes" in low:
        return "root_escape"
    if "absolute" in low or "drive-qualified" in low:
        return "absolute_path"
    return "airgap_violation"


def _has_any_reparse_link(path: Path) -> bool:
    return _is_reparse_link(path) or any(_is_reparse_link(p) for p in path.parents if p.exists())


def _eval_sim_rbac_layer(guard_cfg: Any, tool: Optional[str], role: Optional[str]) -> Dict[str, Any]:
    if not tool:
        return {"status": "skipped", "allowed": True, "reason_code": "no_tool"}
    from stigmerig.mcp_guard import evaluate_tool_access

    ok, reason = evaluate_tool_access(guard_cfg, tool, role=role)
    return {"status": "allow" if ok else "deny", "allowed": ok, "reason_code": reason}


def _eval_sim_airgap_layer(guard_cfg: Any, rel_path: Optional[str]) -> Dict[str, Any]:
    if not rel_path:
        return {"status": "skipped", "allowed": True, "reason_code": "no_path"}
    if "\x00" in rel_path or not rel_path.isprintable():
        return {"status": "deny", "allowed": False, "reason_code": "invalid_path"}
    from stigmerig.mcp_guard import AirgapViolation, resolve_safe_repo_path

    try:
        resolve_safe_repo_path(guard_cfg, rel_path)
    except AirgapViolation as exc:
        return {"status": "deny", "allowed": False, "reason_code": _classify_airgap_reason(str(exc))}
    except (ValueError, OSError):
        return {"status": "deny", "allowed": False, "reason_code": "invalid_path"}
    return {"status": "allow", "allowed": True, "reason_code": "contained"}


def _load_sim_precedents_readonly(
    rig_dir: Path,
    decision_class: str = "general",
) -> Tuple[Optional[str], Tuple[Dict[str, Any], ...]]:
    import sqlite3

    qpath = rig_dir / "queue.db"
    if _has_any_reparse_link(rig_dir) or _is_reparse_link(qpath):
        return "precedents_symlink_blocked", ()
    if not qpath.is_file():
        return None, ()
    try:
        conn = open_sqlite_readonly(qpath, rig_dir, timeout=2.0)
        try:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='escalation_precedents'").fetchone():
                return None, ()
            rows = conn.execute(
                "SELECT * FROM escalation_precedents WHERE decision_class IN (?, 'general', '*') "
                "ORDER BY created_at DESC, rowid DESC LIMIT 250",
                (decision_class,),
            ).fetchall()
            return None, tuple(reversed([dict(r) for r in rows]))
        finally:
            conn.close()
    except PermissionError:
        return "precedents_symlink_blocked", ()
    except (sqlite3.DatabaseError, OSError):
        return "precedents_unreadable", ()


def _eval_sim_escalation_layer(
    rig_dir: Path,
    rel_path: Optional[str],
    tags: Sequence[str],
    fan_in: int,
    decision_class: str = "general",
) -> Dict[str, Any]:
    if not rel_path and not tags:
        return {"status": "skipped", "allowed": True, "band": None, "reason_code": "no_scope"}
    try:
        eff = load_effective_escalation_policy(rig_dir)
    except (OSError, PermissionError, ValueError) as exc:
        return {"status": "deny", "allowed": False, "band": "invalid", "exit_code": 2, "reason_code": f"policy_error:{type(exc).__name__}"}
    prec_err, precedents = _load_sim_precedents_readonly(rig_dir, decision_class=decision_class)
    if prec_err is not None:
        return {"status": "deny", "allowed": False, "band": "invalid", "exit_code": 2, "reason_code": prec_err}
    from stigmerig.rules import EscalationQuery, resolve_escalation_band

    query = EscalationQuery(
        scope_path=rel_path or "",
        task_tags=tuple(tags),
        decision_class=decision_class,
        current_fan_in=fan_in,
        codeowners_rules=tuple(eff.get("codeowners") or ()),
    )
    band = resolve_escalation_band(query, eff, precedents)
    allowed = band == "delegated_auto"
    return {"status": "allow" if allowed else "deny", "allowed": allowed, "band": band, "reason_code": band}


def _sim_error_result(layer: str, reason: str) -> Dict[str, Any]:
    from stigmerig.rules import SCHEMA_VERSION

    return {"schema_version": SCHEMA_VERSION, "allowed": False, "exit_code": 2, "deciding_layer": layer, "reason_code": reason, "layers": {}}


def _validate_sim_inputs(
    tags: Sequence[str],
    options: Dict[str, Any],
) -> Tuple[Optional[Dict[str, Any]], int, str, Tuple[str, ...]]:
    fan_in = options.pop("fan_in", 1)
    decision_class = options.pop("decision_class", "general")
    if options:
        unexpected = ", ".join(sorted(options))
        raise TypeError(f"simulate_policy_decision() got unexpected keyword argument(s): {unexpected}")
    if isinstance(fan_in, bool) or not isinstance(fan_in, int) or fan_in < 0:
        return _sim_error_result("escalation", "invalid_fan_in"), 0, "general", ()
    if not isinstance(decision_class, str) or not decision_class.strip() or not decision_class.isprintable():
        return _sim_error_result("escalation", "invalid_decision_class"), 0, "general", ()
    if isinstance(tags, (str, bytes, bytearray)) or not isinstance(tags, Sequence):
        return _sim_error_result("escalation", "invalid_tags"), 0, "general", ()
    clean_tags = tuple(t.strip() for t in tags if str(t).strip())
    return None, fan_in, decision_class.strip(), clean_tags


def simulate_policy_decision(
    rig_dir: Path,
    *,
    role: Optional[str] = None,
    tool: Optional[str] = None,
    path: Optional[str] = None,
    tags: Sequence[str] = (),
    **options: Any,
) -> Dict[str, Any]:
    """Read-only 3-layer policy dry-run across MCP RBAC, airgap/sentinels, and escalation."""
    err, fan_in, decision_class, clean_tags = _validate_sim_inputs(tags, options)
    if err is not None:
        return err
    from stigmerig.mcp_guard import AirgapViolation, load_guard_config
    from stigmerig.rules import SCHEMA_VERSION

    raw_rig = Path(rig_dir)
    if _has_any_reparse_link(raw_rig):
        return _sim_error_result("airgap", "rig_symlink_blocked")
    repo_root = raw_rig.resolve().parent
    try:
        guard_cfg = load_guard_config(repo_root, rig_json_path=raw_rig / "rig.json")
    except AirgapViolation as exc:
        reason = _classify_airgap_reason(str(exc))
        layer = "airgap" if reason in ("rig_symlink_blocked", "sentinel_blocked", "blocked_dir", "root_escape") else "rbac"
        return _sim_error_result(layer, reason)
    layers = {
        "rbac": _eval_sim_rbac_layer(guard_cfg, tool, role),
        "airgap": _eval_sim_airgap_layer(guard_cfg, path),
        "escalation": _eval_sim_escalation_layer(raw_rig, path, clean_tags, fan_in, decision_class=decision_class),
    }
    for name in ("rbac", "airgap", "escalation"):
        if not layers[name]["allowed"]:
            return {
                "schema_version": SCHEMA_VERSION, "allowed": False, "exit_code": int(layers[name].get("exit_code", 1)),
                "deciding_layer": name, "reason_code": layers[name]["reason_code"], "layers": layers,
            }
    return {
        "schema_version": SCHEMA_VERSION, "allowed": True, "exit_code": 0,
        "deciding_layer": "none", "reason_code": "allowed", "layers": layers,
    }


def format_policy_simulate_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) policy simulate verdict."""
    verdict = "ALLOW" if result.get("allowed") else "DENY"
    lines = [f"Policy Simulate: {verdict} (layer={result['deciding_layer']}, reason={result['reason_code']}, exit={result['exit_code']})"]
    layers = result.get("layers") or {}
    for key in ("rbac", "airgap", "escalation"):
        if key in layers:
            info = layers[key]
            lines.append(f"  {key}: {info['status']} ({info['reason_code']})")
    return "\n".join(lines)


def _run_policy_simulate(args: Any, rig_dir: Path) -> int:
    raw_tags = str(getattr(args, "tags", "") or "")
    tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
    result = simulate_policy_decision(
        rig_dir,
        role=getattr(args, "role", None),
        tool=getattr(args, "tool", None),
        path=getattr(args, "scope", None),
        tags=tags,
        fan_in=int(getattr(args, "fan_in", 1)),
    )
    print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_simulate_text(result))
    return int(result["exit_code"])


def add_policy_parser(subparsers: Any) -> None:
    """Register `stigmerig policy check|diff|apply|explain|simulate` subcommands."""
    p_pol = subparsers.add_parser("policy", help="Validate, preview, explain, simulate, or safely apply rig.json policy profiles (exit 0 pass, 1 violation, 2 unreadable)")
    pol_sub = p_pol.add_subparsers(dest="subcommand", required=True)
    p_chk = pol_sub.add_parser("check", help="Validate rig.json policy schema and coherence (0=pass, 1=policy fail or strict warn, 2=missing/invalid file)")
    p_chk.add_argument("--json", action="store_true", default=False, help="Emit structured JSON report")
    p_chk.add_argument("--strict", action="store_true", default=False, help="Exit 1 on warnings as well as policy violations")
    p_exp = pol_sub.add_parser("explain", help="Explain a policy check issue code or list all codes (0=found, 1=unknown)")
    p_exp.add_argument("code", type=str, nargs="?", default=None, help="Policy issue code to explain")
    p_exp.add_argument("--list", action="store_true", default=False, help="List all policy issue codes alphabetically")
    p_exp.add_argument("--json", action="store_true", default=False, help="Emit structured JSON explanation")
    p_sim = pol_sub.add_parser("simulate", help="Read-only 3-layer dry-run across MCP RBAC, airgap/sentinels, and escalation (0=allow, 1=deny, 2=error)")
    p_sim.add_argument("--role", default=None, help="Optional MCP role name")
    p_sim.add_argument("--tool", default=None, help="Optional MCP tool name")
    p_sim.add_argument("--scope", default=None, help="Optional repo-relative target path or scope")
    p_sim.add_argument("--tags", default=None, help="Optional comma-separated task tags")
    p_sim.add_argument("--fan-in", type=int, default=1, help="Simulated delegated fan-in count")
    p_sim.add_argument("--json", action="store_true", default=False, help="Emit structured JSON verdict")
    p_diff = pol_sub.add_parser("diff", help="Read-only preview of additive profile upgrade changes")
    p_diff.add_argument("--profile", required=True, choices=("solo", "team", "enterprise"), help="Target profile to preview")
    p_diff.add_argument("--json", action="store_true", default=False, help="Emit structured JSON preview")
    p_app = pol_sub.add_parser("apply", help="Safely apply profile upgrade with pre-flight validation, optional backup, and rollback")
    p_app.add_argument("--profile", required=True, choices=("solo", "team", "enterprise"), help="Target profile to apply")
    p_app.add_argument("--dry-run", action="store_true", default=False, help="Preview changes without modifying disk")
    p_app.add_argument("--backup", action="store_true", default=False, help="Write rig.json.bak atomically before replacing rig.json")
    p_app.add_argument("--json", action="store_true", default=False, help="Emit structured JSON report")
    p_mig = pol_sub.add_parser("migrate", help="Preview or apply solo-to-team RBAC migration (dry-run by default)")
    p_mig.add_argument("--to", dest="target_profile", default="team", choices=("team", "enterprise"), help="Target profile (default: team)")
    p_mig.add_argument("--teams", default="default", help="Comma-separated team slugs for allowed_teams")
    p_mig.add_argument("--witness-anchor", action="store_true", default=False, dest="witness_anchor", help="Include AU-10 signed witness anchor steps in output")
    p_mig.add_argument("--apply", action="store_true", default=False, help="Write validated rig.json changes (default is dry-run preview)")
    p_mig.add_argument("--backup", action="store_true", default=False, help="Write rig.json.bak atomically before replacing rig.json")
    p_mig.add_argument("--json", action="store_true", default=False, help="Emit structured JSON report")
    p_tier = pol_sub.add_parser("tier", help="Graduate rig.json policy_tier (solo or team; enterprise deferred post-v1.0)")
    p_tier.add_argument("tier", type=str, help="Target policy tier: solo or team")
    p_tier.add_argument("--dry-run", action="store_true", default=False, help="Preview tier change without writing disk")
    p_tier.add_argument("--backup", action="store_true", default=False, help="Write rig.json.bak atomically before replacing rig.json")
    p_tier.add_argument("--json", action="store_true", default=False, help="Emit structured JSON report")


def format_policy_explain_list_text(result: Mapping[str, Any]) -> str:
    """Render concise alphabetical catalog of policy issue codes."""
    lines = [f"Policy Codes ({result.get('count', 0)}):"]
    for item in result.get("codes") or ():
        lines.append(f"  [{item['severity']}] {item['code']}: {item['title']}")
    return "\n".join(lines)


def format_policy_explain_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text policy issue explanation."""
    if not result.get("ok"):
        return "Policy Explain: UNKNOWN (exit=1) — run 'stigmerig policy explain --list' to view all codes."
    return f"[{result['severity']}] {result['code']}: {result['title']}\n  {result['explanation']}\n  Fix: {result['fix_command']}"


def _policy_fix_hint(result: Mapping[str, Any]) -> str:
    issues = list(result.get("issues") or ())
    if issues and isinstance(issues[0], Mapping) and issues[0].get("code"):
        exp = explain_policy_code(str(issues[0]["code"]))
        if exp.get("ok") and exp.get("fix_command"):
            return str(exp["fix_command"])
    return "stigmerig policy explain --list"


def _clean_policy_line(text: Any) -> str:
    from stigmerig.term_sanitize import sanitize_cowan_text

    return sanitize_cowan_text(text)


def format_policy_blocked_cowan(result: Mapping[str, Any]) -> str:
    """Render Cowan-capped (<=4 lines) blocked policy summary with one copyable fix command."""
    s = result.get("summary") or {}
    lines = [f"Policy Check: {_clean_policy_line(result['status'])} (exit={result['exit_code']}, fail={s.get('fail_count', 0)}, warn={s.get('warn_count', 0)})"]
    issues = list(result.get("issues") or ())
    if issues:
        top = issues[0]
        extra = f" (+{len(issues) - 1} more)" if len(issues) > 1 else ""
        detail = _clean_policy_line(f"[{top['level']}] {top['code']} ({top['field']}): {top['message']}{extra}")
        lines.append(f"  {detail}")
    if result.get("status") != "PASS" or int(result.get("exit_code") or 0) != 0:
        lines.append(f"  Fix: {_policy_fix_hint(result)}")
    return "\n".join(lines[:4])


def format_policy_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text policy validation summary."""
    s = result.get("summary") or {}
    lines = [f"Policy Check: {result['status']} (exit={result['exit_code']}, fail={s.get('fail_count', 0)}, warn={s.get('warn_count', 0)})"]
    for item in result.get("issues") or ():
        lines.append(f"  [{item['level']}] {item['code']} ({item['field']}): {item['message']}")
    if result.get("status") != "PASS" or int(result.get("exit_code") or 0) != 0:
        lines.append(f"  Fix: {_policy_fix_hint(result)}")
    return "\n".join(lines)


def format_policy_diff_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text profile upgrade diff preview."""
    if not result.get("ok"):
        return f"Policy Diff: FAIL ({result.get('error', 'invalid_rig_json')}, exit={result.get('exit_code', 2)})"
    lines = [f"Policy Diff: {result['current_profile_guess']} -> {result['target_profile']} (add={len(result['additions'])}, change={len(result['changes'])}, issues={len(result['policy_warnings_after'])})"]
    for k, v in (result.get("additions") or {}).items():
        lines.append(f"  + {k}: {json.dumps(v)}")
    for k, ch in (result.get("changes") or {}).items():
        lines.append(f"  ~ {k}: {ch.get('from')} -> {ch.get('to')}")
    for item in result.get("policy_warnings_after") or ():
        lines.append(f"  [{item['level']}] {item['code']} ({item['field']}): {item['message']}")
    return "\n".join(lines)


def format_policy_apply_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text policy apply summary."""
    if not result.get("ok"):
        tag = "ROLLED_BACK" if result.get("rolled_back") else "FAIL"
        return f"Policy Apply: {tag} ({result.get('error', 'preflight_policy_failed')}, exit={result.get('exit_code', 1)})"
    state = "DRY_RUN" if result.get("dry_run") else "APPLIED"
    bak = "yes" if result.get("backup_written") else "no"
    return f"Policy Apply: {state} ({result['current_profile_guess']} -> {result['target_profile']}, add={len(result['additions'])}, change={len(result['changes'])}, backup={bak})"


def _run_policy_explain(args: Any) -> int:
    as_list = bool(getattr(args, "list", False))
    code = getattr(args, "code", None)
    if as_list and code:
        raise ValueError("--list cannot be combined with a policy code")
    if not as_list and not code:
        raise ValueError("Specify a policy code or --list")
    if as_list:
        result = list_policy_explanations()
        print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_explain_list_text(result))
        return 0
    result = explain_policy_code(str(code))
    print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_explain_text(result))
    return int(result["exit_code"])


_STARTER_TEAM_ROLES: Dict[str, List[str]] = {
    "observer": [
        "stigmerig_task_get",
        "stigmerig_task_list",
        "stigmerig_needs_you",
        "stigmerig_press",
        "stigmerig_audit_summary",
        "stigmerig_audit_verify",
        "stigmerig_policy_check",
        "stigmerig_doctor",
    ],
    "builder": [
        "stigmerig_task_get",
        "stigmerig_task_list",
        "stigmerig_task_claim",
        "stigmerig_task_review",
        "stigmerig_task_fail",
        "stigmerig_traps_scan",
        "stigmerig_health_diff",
        "stigmerig_secrets_scan",
        "stigmerig_pushback_check",
        "stigmerig_escalation_check",
    ],
    "verifier": [
        "stigmerig_task_get",
        "stigmerig_task_list",
        "stigmerig_task_approve",
        "stigmerig_task_done",
        "stigmerig_audit_summary",
        "stigmerig_audit_verify",
        "stigmerig_traps_scan",
        "stigmerig_traps_verify_receipt",
        "stigmerig_health_diff",
        "stigmerig_secrets_scan",
        "stigmerig_nist_report",
    ],
    "operator": [
        "open_stigmerig_companion",
        "companion_state",
        "companion_resolve",
        "companion_get_context",
        "companion_press",
        "stigmerig_guide",
        "stigmerig_task_list",
        "stigmerig_task_get",
        "stigmerig_doctor",
        "stigmerig_press",
        "stigmerig_audit_verify",
    ],
}


def _parse_migration_teams(teams: Sequence[str]) -> List[str]:
    if isinstance(teams, (str, bytes)):
        raise ValueError("teams must be a sequence of team slugs, not a bare string")
    cleaned: List[str] = []
    for raw in teams:
        for part in str(raw).split(","):
            slug = part.strip()
            if slug:
                valid = validate_team_slug(slug)
                if valid not in cleaned:
                    cleaned.append(valid)
    return cleaned or ["default"]


def _build_rbac_migration_merged(
    existing: Mapping[str, Any],
    target_profile: str,
    team_list: List[str],
    *,
    policy_tier: Optional[str] = None,
) -> Dict[str, Any]:
    merged = merge_rig_profile_dict(existing, target_profile)
    if "allowed_teams" not in existing:
        merged["allowed_teams"] = list(team_list)
    mcp_existing = existing.get("mcp") if isinstance(existing.get("mcp"), Mapping) else {}
    mcp_merged = dict(merged.get("mcp")) if isinstance(merged.get("mcp"), Mapping) else {}
    if "audit_rbac" not in mcp_existing:
        mcp_merged["audit_rbac"] = True
    if "roles" not in mcp_existing:
        mcp_merged["roles"] = {k: list(v) for k, v in _STARTER_TEAM_ROLES.items()}
    merged["mcp"] = mcp_merged
    if policy_tier is not None:
        merged["policy_tier"] = policy_tier
    return merged


def _build_migration_patch(target_profile: str, team_list: List[str]) -> Dict[str, Any]:
    patch = build_profile_rig_patch(target_profile)
    patch["allowed_teams"] = list(team_list)
    mcp_patch = dict(patch.get("mcp")) if isinstance(patch.get("mcp"), Mapping) else {}
    mcp_patch["audit_rbac"] = True
    mcp_patch["roles"] = {k: list(v) for k, v in _STARTER_TEAM_ROLES.items()}
    patch["mcp"] = mcp_patch
    return patch


def _prepare_rbac_migration(
    rig_dir: Path | str,
    target_profile: str,
    teams: Sequence[str],
    include_witness_anchor: bool,
    *,
    policy_tier: Optional[str] = None,
) -> Tuple[Dict[str, Any], Optional[Tuple[Dict[str, Any], Dict[str, Any], bool, Optional[str]]]]:
    target = str(target_profile or "team").strip().lower()
    if target not in ("team", "enterprise"):
        raise ValueError(f"Unsupported migration target {target!r}; expected team or enterprise")
    team_list = _parse_migration_teams(teams)
    resolved = Path(rig_dir)
    existing, had_existing, pre_sha, err_code = _load_existing_rig(resolved)
    if err_code is not None or existing is None:
        return {"ok": False, "exit_code": 2, "dry_run": True, "error": err_code or "invalid_rig_json"}, None
    try:
        merged = _build_rbac_migration_merged(existing, target, team_list, policy_tier=policy_tier)
    except RecursionError:
        return {"ok": False, "exit_code": 2, "dry_run": True, "error": "invalid_rig_json"}, None
    patch = _build_migration_patch(target, team_list)
    additions, changes = _compute_patch_diff(existing, patch)
    issues = _validate_raw_policy_dict(merged, resolved)
    _check_policy_lock_file(resolved, issues)
    fail_issues = [i for i in issues if i.get("level") == "FAIL"]
    witness_steps = (
        ["Run: stigmerig audit witness --output dist/audit_witness.json --anchor-git-tag witness-v1 --sign"]
        if include_witness_anchor
        else []
    )
    teams_note = "preserved" if "allowed_teams" in existing else ",".join(team_list)
    mcp_ex = existing.get("mcp") if isinstance(existing.get("mcp"), Mapping) else {}
    roles_note = "preserved" if "roles" in mcp_ex else "observer,builder,verifier,operator"
    next_cmd = f"stigmerig policy migrate --to {target} --teams {','.join(team_list)}"
    if include_witness_anchor:
        next_cmd += " --witness-anchor"
    next_cmd += " --apply --backup"
    cowan = [
        f"Plan: {_guess_current_profile(existing)} -> {target} (dry-run, teams={teams_note})",
        f"Diff: {len(additions)} additions, {len(changes)} changes, roles={roles_note}",
        f"Validation: {len(fail_issues)} fail, {len(issues) - len(fail_issues)} warn",
        f"Next: {next_cmd}",
    ]
    preview = {
        "ok": not fail_issues,
        "exit_code": 0 if not fail_issues else 1,
        "dry_run": True,
        "applied": False,
        "current_profile_guess": _guess_current_profile(existing),
        "target_profile": target,
        "teams": team_list,
        "additions": additions,
        "changes": changes,
        "policy_issues_after": issues,
        "witness_anchor_steps": witness_steps,
        "cowan_summary": cowan,
        "next_command": next_cmd,
    }
    return preview, (existing, merged, had_existing, pre_sha)


def build_rbac_migration_preview(
    rig_dir: Path | str,
    *,
    target_profile: str = "team",
    teams: Sequence[str] = ("default",),
    include_witness_anchor: bool = False,
) -> Dict[str, Any]:
    """Read-only dry-run preview for upgrading a solo rig to team/enterprise RBAC."""
    preview, _ctx = _prepare_rbac_migration(rig_dir, target_profile, teams, include_witness_anchor)
    return preview


def migrate_rig_rbac(
    rig_dir: Path | str,
    *,
    target_profile: str = "team",
    teams: Sequence[str] = ("default",),
    include_witness_anchor: bool = False,
    apply: bool = False,
    backup: bool = False,
    **opts: Any,
) -> Dict[str, Any]:
    """Preview or atomically apply solo-to-team RBAC migration with pre-flight checks."""
    unknown = set(opts) - {"policy_tier"}
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    policy_tier = opts.get("policy_tier")
    preview, ctx = _prepare_rbac_migration(
        rig_dir, target_profile, teams, include_witness_anchor, policy_tier=policy_tier,
    )
    if not apply or not preview.get("ok") or ctx is None:
        return preview
    existing, merged, had_existing, pre_sha = ctx
    commit_res = _commit_rig_policy(Path(rig_dir), existing, merged, (had_existing, backup, pre_sha))
    preview.update(commit_res)
    preview["dry_run"] = False
    if commit_res.get("ok"):
        applied_teams = "preserved" if "allowed_teams" in existing else ",".join(preview["teams"])
        preview["cowan_summary"][0] = f"Applied: {preview['current_profile_guess']} -> {preview['target_profile']} (teams={applied_teams})"
    else:
        reason = commit_res.get("error") or ("rolled_back" if commit_res.get("rolled_back") else "apply_failed")
        preview["cowan_summary"] = [f"Policy Migrate: FAIL ({reason}, exit={commit_res.get('exit_code', 1)})"]
    return preview


def format_policy_migrate_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) policy migrate summary."""
    if not result.get("ok"):
        reason = result.get("error") or ("rolled_back" if result.get("rolled_back") else "policy_failed")
        return f"Policy Migrate: FAIL ({reason}, exit={result.get('exit_code', 2)})"
    return "\n".join(result.get("cowan_summary") or ())


def _format_policy_tier_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<= 4 line) policy tier verdict."""
    if not result.get("ok"):
        return f"Policy Tier: FAIL ({result.get('error', 'policy_tier_failed')}, exit={result.get('exit_code', 1)})"
    mode = "dry-run" if result.get("dry_run") else "applied"
    lines = [
        f"Policy Tier: {result.get('target_tier')} ({mode}, db_migration=False, worm_intact={result.get('worm_triggers_intact')})",
    ]
    if result.get("backup_written"):
        lines.append("Backup: rig.json.bak written")
    return "\n".join(lines)


def _emit_policy_tier(result: Dict[str, Any], as_json: bool) -> int:
    print(json.dumps(result, indent=2) if as_json else _format_policy_tier_text(result))
    return int(result["exit_code"])


def _tier_error(code: str, exit_code: int, target_tier: str, message: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "exit_code": exit_code,
        "error": code,
        "target_tier": target_tier,
        "message": message,
        "db_migration_required": False,
    }


def _apply_solo_tier(
    rig_dir: Path,
    existing: Dict[str, Any],
    pre_ctx: Tuple[bool, bool, Optional[str]],
    dry_run: bool,
) -> Dict[str, Any]:
    had_existing, backup, pre_sha = pre_ctx
    merged = build_solo_tier_patch(existing)
    if dry_run:
        return {
            "ok": True, "exit_code": 0, "target_tier": "solo", "dry_run": True,
            "applied": False, "db_migration_required": False, "worm_triggers_intact": True,
        }
    commit_res = _commit_rig_policy(rig_dir, existing, merged, (had_existing, backup, pre_sha))
    post_ok, post_missing = verify_worm_triggers_intact(rig_dir)
    out = {
        **commit_res, "target_tier": "solo", "dry_run": False,
        "db_migration_required": False, "worm_triggers_intact": post_ok,
    }
    if not post_ok:
        out.update({"ok": False, "exit_code": 2, "error": "worm_triggers_missing", "missing_triggers": post_missing})
    return out


def _run_policy_tier(args: Any, rig_dir: Path) -> int:
    as_json = bool(getattr(args, "json", False))
    target = str(getattr(args, "tier", "") or "").strip().lower()
    if target in DEFERRED_POLICY_TIERS:
        return _emit_policy_tier(_tier_error("deferred_policy_tier", 1, target, f"policy_tier '{target}' is deferred post-v1.0 (docs/ROADMAP_V1.md:55,102)."), as_json)
    if target not in SUPPORTED_POLICY_TIERS:
        return _emit_policy_tier(_tier_error("invalid_policy_tier", 1, target, f"Unsupported policy_tier '{target}'; expected 'solo' or 'team'."), as_json)
    existing, had_existing, pre_sha, err_code = _load_existing_rig(rig_dir)
    if err_code is not None or existing is None or not had_existing:
        return _emit_policy_tier(_tier_error(err_code or "missing_rig_json", 2, target, "No existing rig.json found in rig directory."), as_json)
    worm_ok, missing = verify_worm_triggers_intact(rig_dir)
    if not worm_ok:
        res = _tier_error("worm_triggers_missing", 2, target, f"WORM trigger check failed: {', '.join(missing)}")
        res["worm_triggers_intact"] = False
        return _emit_policy_tier(res, as_json)
    lock_issues: List[Dict[str, str]] = []
    _check_policy_lock_file(rig_dir, lock_issues)
    if any(i.get("level") == "FAIL" for i in lock_issues):
        res = _tier_error("invalid_policy_lock", 1, target, "policy.lock.json validation failed.")
        res["issues"] = lock_issues
        return _emit_policy_tier(res, as_json)
    dry_run = bool(getattr(args, "dry_run", False))
    backup = bool(getattr(args, "backup", False))
    if target == "solo":
        return _emit_policy_tier(_apply_solo_tier(rig_dir, existing, (had_existing, backup, pre_sha), dry_run), as_json)
    res = migrate_rig_rbac(rig_dir, target_profile="team", teams=("default",), apply=not dry_run, backup=backup, policy_tier="team")
    post_ok, post_missing = verify_worm_triggers_intact(rig_dir) if not dry_run else (True, [])
    res.update({"target_tier": "team", "db_migration_required": False, "worm_triggers_intact": post_ok})
    if not post_ok:
        res.update({"ok": False, "exit_code": 2, "error": "worm_triggers_missing", "missing_triggers": post_missing})
    return _emit_policy_tier(res, as_json)


def run_policy_command(args: Any, rig_dir: Path) -> int:
    """Execute `stigmerig policy check|diff|apply|explain|simulate|migrate|tier` and return exit code (0/1/2)."""
    sub = getattr(args, "subcommand", "check")
    if sub == "tier":
        return _run_policy_tier(args, rig_dir)
    if sub == "explain":
        return _run_policy_explain(args)
    if sub == "simulate":
        return _run_policy_simulate(args, rig_dir)
    if sub == "migrate":
        teams_arg = (str(getattr(args, "teams", "default") or "default"),)
        result = migrate_rig_rbac(
            rig_dir,
            target_profile=getattr(args, "target_profile", "team"),
            teams=teams_arg,
            include_witness_anchor=bool(getattr(args, "witness_anchor", False)),
            apply=bool(getattr(args, "apply", False)),
            backup=bool(getattr(args, "backup", False)),
        )
        print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_migrate_text(result))
        return int(result["exit_code"])
    if sub == "diff":
        result = diff_rig_profile(rig_dir, getattr(args, "profile", ""))
        print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_diff_text(result))
        return int(result["exit_code"])
    if sub == "apply":
        result = apply_rig_profile_policy(
            rig_dir,
            getattr(args, "profile", ""),
            dry_run=bool(getattr(args, "dry_run", False)),
            backup=bool(getattr(args, "backup", False)),
        )
        print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_apply_text(result))
        return int(result["exit_code"])
    result = validate_rig_policy(rig_dir, strict=True) if getattr(args, "strict", False) else validate_rig_policy(rig_dir)
    print(json.dumps(result, indent=2) if getattr(args, "json", False) else format_policy_text(result))
    return int(result["exit_code"])
