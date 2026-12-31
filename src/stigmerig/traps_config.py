"""Rig configuration loader and schema validators for StigmeRig."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple, Optional


_RIG_CONFIG_CACHE_MAX = 64
_RIG_CONFIG_CACHE: Dict[Path, Tuple[Tuple[int, int, int, int], Dict[str, Any]]] = {}


BAND_METRICS: Tuple[str, ...] = ("exec_seconds", "review_seconds", "diff_lines", "net_loc_delta")
DEFAULT_FRONTIER_MODEL_TOKENS: Tuple[str, ...] = ("opus", "carbon", "argon", "tier-pro", "gpt-5-pro", "o3-pro")
DEFAULT_HOOK_GUARD_PROTECTED_GLOBS: Tuple[str, ...] = (
    ".stigmerig/rig.json",
    ".stigmerig/policy.lock.json",
    ".stigmerig/traps.json",
    ".claude/settings*.json",
    ".cursor/hooks.json",
    ".agents/hooks*",
)
_PLAN_REVIEW_INDEPENDENCE_MODES: frozenset[str] = frozenset({"zero_episode", "cross_model", "advisory"})
_TEST_LOCK_MODES: frozenset[str] = frozenset({"all", "existing_only"})


def _validate_model_string(value: str, label: str) -> str:
    """Validate and strip a non-empty printable model identifier."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(c in value for c in ("\r", "\n", "\t", "\x00"))
        or not value.isprintable()
    ):
        raise ValueError(f"{label} must be a non-empty printable string")
    return value.strip()


def resolve_rig_dir(override: Optional[Path | str] = None) -> Path:
    """Resolve the StigmeRig state directory.

    Order of precedence:
    1. Explicit override argument.
    2. STIGMERIG_ROOT environment variable.
    3. .stigmerig in the current working directory.
    """
    if override:
        return Path(override).resolve()
    env_root = os.environ.get("STIGMERIG_ROOT")
    if env_root:
        return Path(env_root).resolve()
    return (Path.cwd() / ".stigmerig").resolve()


def _validate_printable_str(raw_val: Any, field: str) -> str:
    """Validate a non-empty printable string field in rig.json."""
    if not isinstance(raw_val, str) or not raw_val.strip() or not raw_val.isprintable():
        raise ValueError(f"Invalid {field} in rig.json: must be a non-empty printable string")
    return raw_val.strip()


def _validate_str_list(raw_val: Any, field: str, *, posix_norm: bool = False) -> Tuple[str, ...]:
    """Validate a list of non-empty printable strings from rig.json."""
    if not isinstance(raw_val, list):
        raise ValueError(f"Invalid {field} in rig.json: must be a list of non-empty printable strings")
    items: List[str] = []
    for item in raw_val:
        text = _validate_printable_str(item, field)
        items.append(text.replace("\\", "/") if posix_norm else text)
    return tuple(items)


def _validate_non_neg_int(val: Any, field: str, minimum: int) -> int:
    """Validate an integer field >= minimum, rejecting booleans."""
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise ValueError(f"Invalid {field} in rig.json: {val!r}")
    return val


def _parse_rig_governance_scalars(raw: Dict[str, Any], defaults: Dict[str, Any]) -> None:
    """Validate optional boolean and integer governance limits in rig.json."""
    if raw.get("max_pending_review") is not None:
        defaults["max_pending_review"] = _validate_non_neg_int(
            raw["max_pending_review"], "max_pending_review", 0
        )
    if raw.get("max_active_plans") is not None:
        defaults["max_active_plans"] = _validate_non_neg_int(
            raw["max_active_plans"], "max_active_plans", 1
        )
    for bool_key in ("icm_enabled", "enforce_test_lock", "enforce_code_health", "allow_self_approval"):
        raw_flag = raw.get(bool_key)
        if raw_flag is not None:
            if not isinstance(raw_flag, bool):
                raise ValueError(f"Invalid {bool_key} in rig.json: {raw_flag!r}")
            defaults[bool_key] = raw_flag
    if raw.get("test_lock_mode") is not None:
        mode = _validate_printable_str(raw["test_lock_mode"], "test_lock_mode")
        if mode not in _TEST_LOCK_MODES:
            raise ValueError(f"Invalid test_lock_mode in rig.json: {mode!r}")
        defaults["test_lock_mode"] = mode
    if raw.get("max_health_waiver_overshoot_pct") is not None:
        pct = _validate_non_neg_int(raw["max_health_waiver_overshoot_pct"], "max_health_waiver_overshoot_pct", 0)
        if pct > 50:
            raise ValueError(f"Invalid max_health_waiver_overshoot_pct in rig.json: {pct!r} (max 50)")
        defaults["max_health_waiver_overshoot_pct"] = pct
    if raw.get("max_diff_lines") is not None:
        defaults["max_diff_lines"] = _validate_non_neg_int(
            raw["max_diff_lines"], "max_diff_lines", 1
        )


def _parse_rig_friction_tags_and_globs(raw: Dict[str, Any], defaults: Dict[str, Any]) -> None:
    """Validate optional high_friction_tags and high_friction_globs lists in rig.json."""
    raw_tags = raw.get("high_friction_tags")
    if raw_tags is not None:
        if not isinstance(raw_tags, list) or any(not isinstance(t, str) or not t.strip() for t in raw_tags):
            raise ValueError("Invalid high_friction_tags in rig.json: must be a list of non-empty strings")
        defaults["high_friction_tags"] = frozenset(t.strip().lower() for t in raw_tags)

    raw_globs = raw.get("high_friction_globs")
    if raw_globs is not None:
        if not isinstance(raw_globs, list) or any(not isinstance(g, str) or not g.strip() for g in raw_globs):
            raise ValueError("Invalid high_friction_globs in rig.json: must be a list of non-empty strings")
        defaults["high_friction_globs"] = tuple(g.strip().replace("\\", "/") for g in raw_globs)


def _parse_rig_friction_fields(raw: Dict[str, Any], defaults: Dict[str, Any]) -> None:
    """Validate optional high-friction tags, globs, rubric, test-lock globs, and tokens."""
    _parse_rig_friction_tags_and_globs(raw, defaults)
    raw_rubric = raw.get("high_friction_rubric")
    if raw_rubric is not None:
        rubric_items = _validate_str_list(raw_rubric, "high_friction_rubric")
        if not (1 <= len(rubric_items) <= 12) or any(len(s) > 300 for s in rubric_items):
            raise ValueError("Invalid high_friction_rubric in rig.json: require 1..12 items <= 300 chars")
        defaults["high_friction_rubric"] = rubric_items

    if raw.get("test_lock_exclude_globs") is not None:
        defaults["test_lock_exclude_globs"] = _validate_str_list(
            raw["test_lock_exclude_globs"], "test_lock_exclude_globs", posix_norm=True
        )

    raw_tokens = raw.get("frontier_model_tokens")
    if raw_tokens is not None:
        defaults["frontier_model_tokens"] = tuple(
            t.lower() for t in _validate_str_list(raw_tokens, "frontier_model_tokens")
        )


def _parse_rig_model_mappings(raw: Dict[str, Any], defaults: Dict[str, Any]) -> None:
    """Validate optional archetype_models and platform_targets maps from rig.json."""
    raw_models = raw.get("archetype_models")
    if raw_models is not None:
        if not isinstance(raw_models, dict):
            raise ValueError("Invalid archetype_models in rig.json: must be an object")
        norm_models: Dict[str, str] = {}
        for k, v in raw_models.items():
            norm_models[_validate_printable_str(k, "archetype_models key").lower()] = _validate_model_string(
                v, "archetype_models value"
            )
        defaults["archetype_models"] = norm_models

    raw_targets = raw.get("platform_targets")
    if raw_targets is not None:
        if not isinstance(raw_targets, dict):
            raise ValueError("Invalid platform_targets in rig.json: must be an object")
        norm_targets: Dict[str, str] = {}
        for k, v in raw_targets.items():
            norm_targets[_validate_printable_str(k, "platform_targets key").lower()] = _validate_printable_str(
                v, "platform_targets value"
            )
        defaults["platform_targets"] = norm_targets


def _parse_freshness_rig_config(raw_freshness: Any, base_freshness: Dict[str, Any]) -> Dict[str, Any]:
    """Validate optional freshness threshold and protected glob config from rig.json."""
    if not isinstance(raw_freshness, dict):
        raise ValueError("Invalid freshness in rig.json: must be an object")
    freshness_cfg = dict(base_freshness)
    stale_days = raw_freshness.get("stale_threshold_days")
    if stale_days is not None:
        freshness_cfg["stale_threshold_days"] = _validate_non_neg_int(
            stale_days, "freshness.stale_threshold_days", 1
        )
    protected_globs = raw_freshness.get("protected_globs")
    if protected_globs is not None:
        freshness_cfg["protected_globs"] = _validate_str_list(
            protected_globs, "freshness.protected_globs", posix_norm=True
        )
    return freshness_cfg


def _validate_band_bounds(metric: str, window: Any, min_samples: Any) -> None:
    """Validate window and min_samples bounds for a control_bands metric."""
    if isinstance(window, bool) or not isinstance(window, int) or window < 5:
        raise ValueError(f"Invalid control_bands[{metric!r}].window in rig.json: {window!r}")
    if isinstance(min_samples, bool) or not isinstance(min_samples, int) or min_samples < 5 or min_samples > window:
        raise ValueError(f"Invalid control_bands[{metric!r}].min_samples in rig.json: {min_samples!r}")


def _validate_single_control_band(metric: str, m_cfg: Any, cb_defaults: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a single metric entry inside rig.json control_bands."""
    if not isinstance(m_cfg, dict):
        raise ValueError(f"Invalid control_bands[{metric!r}] in rig.json: must be an object")
    unknown_keys = set(m_cfg.keys()) - frozenset(cb_defaults)
    if unknown_keys:
        raise ValueError(f"Invalid control_bands[{metric!r}] keys in rig.json: {sorted(unknown_keys)!r}")
    merged = {**cb_defaults, **m_cfg}
    _validate_band_bounds(metric, merged["window"], merged["min_samples"])
    direction = merged["direction"]
    if not isinstance(direction, str) or direction not in {"upper", "both"}:
        raise ValueError(f"Invalid control_bands[{metric!r}].direction in rig.json: {direction!r}")
    rules = merged["rules"]
    if not isinstance(rules, str) or rules not in {"western_electric", "sigma"}:
        raise ValueError(f"Invalid control_bands[{metric!r}].rules in rig.json: {rules!r}")
    return merged


def _parse_control_bands_rig_config(raw_cb: Any) -> Dict[str, Dict[str, Any]]:
    """Validate optional SPC control_bands overrides from rig.json."""
    if not isinstance(raw_cb, dict):
        raise ValueError("Invalid control_bands in rig.json: must be an object")
    cb_defaults: Dict[str, Any] = {
        "window": 20,
        "min_samples": 8,
        "direction": "upper",
        "rules": "western_electric",
    }
    norm_cb: Dict[str, Dict[str, Any]] = {}
    for metric, m_cfg in raw_cb.items():
        if metric not in BAND_METRICS:
            raise ValueError(f"Invalid control_bands metric in rig.json: {metric!r}")
        norm_cb[metric] = _validate_single_control_band(metric, m_cfg, cb_defaults)
    return norm_cb


def _merge_legacy_rig_config(raw: Dict[str, Any], defaults: Dict[str, Any]) -> Dict[str, Any]:
    """Parse and merge core governance, friction, model, freshness, and SPC fields from rig.json."""
    _parse_rig_governance_scalars(raw, defaults)
    _parse_rig_friction_fields(raw, defaults)
    _parse_rig_model_mappings(raw, defaults)
    if raw.get("freshness") is not None:
        defaults["freshness"] = _parse_freshness_rig_config(raw["freshness"], defaults["freshness"])
    if raw.get("control_bands") is not None:
        defaults["control_bands"] = _parse_control_bands_rig_config(raw["control_bands"])
    return defaults


def _parse_plan_review_rig_config(raw_pr: Any, base_pr: Dict[str, Any]) -> Dict[str, Any]:
    """Validate optional plan_review configuration from rig.json."""
    if not isinstance(raw_pr, dict):
        raise ValueError("Invalid plan_review in rig.json: must be an object")
    pr_cfg = dict(base_pr)
    mode = raw_pr.get("independence_mode")
    if mode is not None:
        if not isinstance(mode, str) or mode not in _PLAN_REVIEW_INDEPENDENCE_MODES:
            raise ValueError(f"Invalid plan_review.independence_mode in rig.json: {mode!r}")
        pr_cfg["independence_mode"] = mode
    return pr_cfg


def _parse_scan_rig_config(raw_scan: Any, base_scan: Dict[str, Any]) -> Dict[str, Any]:
    """Validate optional scan exclusion and target lists from rig.json."""
    if not isinstance(raw_scan, dict):
        raise ValueError("Invalid scan in rig.json: must be an object")
    scan_cfg = dict(base_scan)
    scan_fields = (
        ("exclude_dirs", False),
        ("exclude_rel_prefixes", True),
        ("sentinel_files", False),
        ("ignore_files", False),
        ("default_targets", True),
    )
    for key, posix_norm in scan_fields:
        if key in raw_scan and raw_scan[key] is not None:
            scan_cfg[key] = _validate_str_list(raw_scan[key], f"scan.{key}", posix_norm=posix_norm)
    return scan_cfg


def _validate_secret_pattern_entry(idx: int, entry: Any) -> Tuple[re.Pattern[str], str]:
    """Validate and compile one secrets.extra_patterns entry from rig.json."""
    if not isinstance(entry, dict):
        raise ValueError(f"Invalid secrets.extra_patterns[{idx}] in rig.json: must be an object")
    pat = entry.get("pattern")
    desc = entry.get("description")
    if not isinstance(pat, str) or not pat.strip():
        raise ValueError(f"Invalid secrets.extra_patterns[{idx}].pattern in rig.json")
    if not isinstance(desc, str) or not desc.strip():
        raise ValueError(f"Invalid secrets.extra_patterns[{idx}].description in rig.json")
    try:
        return (re.compile(pat), desc.strip())
    except re.error as exc:
        raise ValueError(f"Invalid regex in secrets.extra_patterns[{idx}].pattern: {exc}") from exc


def _parse_secrets_rig_config(raw_secrets: Any) -> Tuple[Tuple[re.Pattern[str], str], ...]:
    """Validate and compile secrets.extra_patterns entries from rig.json."""
    if not isinstance(raw_secrets, dict):
        raise ValueError("Invalid secrets in rig.json: must be an object")
    raw_patterns = raw_secrets.get("extra_patterns")
    if raw_patterns is None:
        return ()
    if not isinstance(raw_patterns, list):
        raise ValueError("Invalid secrets.extra_patterns in rig.json: must be a list")
    return tuple(_validate_secret_pattern_entry(idx, entry) for idx, entry in enumerate(raw_patterns))


_EXECUTION_CONTRACT_MAX_ITEMS: int = 4
_EXECUTION_CONTRACT_MAX_CHARS: int = 160


def _parse_execution_contract_rig_config(raw_val: Any) -> Any:
    """Validate optional execution_contract override in rig.json."""
    if raw_val is None or isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, str):
        if raw_val.strip().lower() == "default":
            return "default"
        raise ValueError("Invalid execution_contract in rig.json: string value must be 'default'")
    if not isinstance(raw_val, list):
        raise ValueError("Invalid execution_contract in rig.json: must be bool, 'default', or list of 1..4 strings")
    if not raw_val:
        return ()
    if len(raw_val) > _EXECUTION_CONTRACT_MAX_ITEMS:
        raise ValueError(f"Invalid execution_contract in rig.json: max {_EXECUTION_CONTRACT_MAX_ITEMS} items")
    items: List[str] = []
    for item in raw_val:
        text = _validate_printable_str(item, "execution_contract item")
        if len(text) > _EXECUTION_CONTRACT_MAX_CHARS:
            raise ValueError(f"Invalid execution_contract in rig.json: item exceeds {_EXECUTION_CONTRACT_MAX_CHARS} chars")
        items.append(text)
    return tuple(items)


def _parse_reference_evidence_rig_config(raw_ref: Any, base_ref: Dict[str, Any]) -> Dict[str, Any]:
    """Validate optional reference_evidence policy block from rig.json."""
    if not isinstance(raw_ref, dict):
        raise ValueError("Invalid reference_evidence in rig.json: must be an object")
    ref_cfg = dict(base_ref)
    for bkey in ("enforce", "ci_manifest_only"):
        if raw_ref.get(bkey) is not None:
            if not isinstance(raw_ref[bkey], bool):
                raise ValueError(f"Invalid reference_evidence.{bkey} in rig.json: {raw_ref[bkey]!r}")
            ref_cfg[bkey] = raw_ref[bkey]
    if raw_ref.get("required_tags") is not None:
        tags = _validate_str_list(raw_ref["required_tags"], "reference_evidence.required_tags")
        ref_cfg["required_tags"] = tuple(t.lower() for t in tags)
    if raw_ref.get("ttl_days") is not None:
        ref_cfg["ttl_days"] = _validate_non_neg_int(raw_ref["ttl_days"], "reference_evidence.ttl_days", 1)
    if "shared_cache_dir" in raw_ref:
        raw_cache = raw_ref["shared_cache_dir"]
        ref_cfg["shared_cache_dir"] = None if raw_cache is None else _validate_printable_str(raw_cache, "reference_evidence.shared_cache_dir")
    return ref_cfg


def _parse_hook_guard_rig_config(raw_hg: Any) -> Dict[str, Any]:
    """Validate optional hook_guard block and merge default protected globs."""
    if not isinstance(raw_hg, dict):
        raise ValueError("Invalid hook_guard in rig.json: must be an object")
    enabled = raw_hg.get("enabled", False)
    if enabled is None:
        enabled = False
    if not isinstance(enabled, bool):
        raise ValueError(f"Invalid hook_guard.enabled in rig.json: {enabled!r}")
    raw_globs = raw_hg.get("protected_globs")
    extra_globs: Tuple[str, ...] = ()
    if raw_globs is not None:
        extra_globs = _validate_str_list(raw_globs, "hook_guard.protected_globs", posix_norm=True)
    merged = tuple(dict.fromkeys((*DEFAULT_HOOK_GUARD_PROTECTED_GLOBS, *extra_globs)))
    return {"enabled": enabled, "protected_globs": merged}


def _parse_workflow_and_scan_rig_config(raw: Dict[str, Any], defaults: Dict[str, Any]) -> None:
    """Parse optional workflow, plan-review, trap, scan, and secret patterns from rig.json."""
    for key in ("plans_dir", "retros_dir"):
        if raw.get(key) is not None:
            defaults[key] = _validate_printable_str(raw[key], key)

    if raw.get("plan_review") is not None:
        defaults["plan_review"] = _parse_plan_review_rig_config(raw["plan_review"], defaults["plan_review"])

    raw_traps = raw.get("traps")
    if raw_traps is not None:
        if not isinstance(raw_traps, dict):
            raise ValueError("Invalid traps in rig.json: must be an object")
        traps_cfg = dict(defaults["traps"])
        if raw_traps.get("registry_path") is not None:
            traps_cfg["registry_path"] = _validate_printable_str(raw_traps["registry_path"], "traps.registry_path")
        defaults["traps"] = traps_cfg

    if raw.get("scan") is not None:
        defaults["scan"] = _parse_scan_rig_config(raw["scan"], defaults["scan"])

    if raw.get("secrets") is not None:
        defaults["secrets"] = {"extra_patterns": _parse_secrets_rig_config(raw["secrets"])}

    if raw.get("reference_evidence") is not None:
        defaults["reference_evidence"] = _parse_reference_evidence_rig_config(raw["reference_evidence"], defaults["reference_evidence"])

    if "execution_contract" in raw:
        defaults["execution_contract"] = _parse_execution_contract_rig_config(raw["execution_contract"])

    if raw.get("hook_guard") is not None:
        defaults["hook_guard"] = _parse_hook_guard_rig_config(raw["hook_guard"])


def _default_rig_config() -> Dict[str, Any]:
    """Return default StigmeRig rig.json configuration values."""
    return {
        "icm_enabled": True,
        "max_pending_review": None,
        "max_active_plans": None,
        "high_friction_tags": frozenset(),
        "high_friction_globs": (),
        "high_friction_rubric": None,
        "archetype_models": {},
        "frontier_model_tokens": DEFAULT_FRONTIER_MODEL_TOKENS,
        "platform_targets": {},
        "freshness": {
            "stale_threshold_days": 180,
            "protected_globs": ("**/migrations/**", "**/contracts/**"),
        },
        "enforce_test_lock": False,
        "test_lock_mode": "all",
        "test_lock_exclude_globs": (),
        "enforce_code_health": False,
        "allow_self_approval": None,
        "max_health_waiver_overshoot_pct": 25,
        "max_diff_lines": 400,
        "control_bands": {},
        "plans_dir": "docs/plans",
        "retros_dir": ".stigmerig/retros",
        "plan_review": {"independence_mode": "zero_episode"},
        "traps": {"registry_path": None},
        "scan": {
            "exclude_dirs": (".git", ".worktrees", ".stigmerig", "node_modules", ".venv", "__pycache__", "Restricted", "Personal", "restricted", "personal"),
            "exclude_rel_prefixes": (),
            "sentinel_files": ("DO_NOT_READ_UNLESS_REQUESTED.md",),
            "ignore_files": (),
            "default_targets": (),
        },
        "secrets": {"extra_patterns": ()},
        "reference_evidence": {
            "enforce": False,
            "required_tags": ("ui-reference",),
            "ttl_days": 90,
            "ci_manifest_only": False,
            "shared_cache_dir": None,
        },
        "execution_contract": None,
    }


_MAX_RIG_JSON_BYTES: int = 2 * 1024 * 1024


def _is_rig_link_local(path: Path) -> bool:
    from stigmerig.safe_io import is_reparse_or_junction

    return is_reparse_or_junction(path)


def _read_rig_json_nonlink(rig_json: Path) -> str:
    from stigmerig.safe_io import read_regular_nonlink_text

    if _is_rig_link_local(rig_json):
        raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
    return read_regular_nonlink_text(rig_json, max_bytes=_MAX_RIG_JSON_BYTES, errors="strict")


def load_rig_config(rig_dir: Optional[Path | str] = None) -> Dict[str, Any]:
    """Load and validate rig.json from rig_dir without creating any directory or database."""
    resolved_dir = resolve_rig_dir(rig_dir)
    defaults = _default_rig_config()
    rig_json = resolved_dir / "rig.json"
    abs_dir = Path(os.path.abspath(str(resolved_dir)))
    if _is_rig_link_local(rig_json) or any(_is_rig_link_local(p) for p in (resolved_dir, *resolved_dir.parents, abs_dir, *abs_dir.parents)):
        raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
    try:
        st = os.lstat(rig_json)
    except FileNotFoundError:
        return defaults
    except OSError as exc:
        raise ValueError(f"Invalid rig.json at {rig_json}: {exc}") from exc

    try:
        stat_sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_size)
        cache_key = rig_json.resolve()
        cached = _RIG_CONFIG_CACHE.get(cache_key)
        if cached is not None and cached[0] == stat_sig:
            return copy.deepcopy(cached[1])
        raw = json.loads(_read_rig_json_nonlink(rig_json))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid rig.json at {rig_json}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Invalid rig.json at {rig_json}: root must be a JSON object")

    _merge_legacy_rig_config(raw, defaults)
    _parse_workflow_and_scan_rig_config(raw, defaults)
    if len(_RIG_CONFIG_CACHE) >= _RIG_CONFIG_CACHE_MAX:
        _RIG_CONFIG_CACHE.clear()
    _RIG_CONFIG_CACHE[cache_key] = (stat_sig, copy.deepcopy(defaults))
    return defaults


def _parse_mcp_str_list(raw: Any, label: str) -> List[str]:
    """Validate an optional JSON list of non-empty strings inside rig.json (zero dataclasses import)."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ValueError(f"rig.json '{label}' must be a list of strings")
    return [item.strip() for item in raw if item.strip()]


def _parse_mcp_role_allowlists(raw: Any) -> Dict[str, frozenset[str]]:
    """Validate optional mcp.roles mapping of role name to allowed tool names."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("rig.json 'mcp.roles' must be an object mapping role -> list[str]")
    parsed: Dict[str, frozenset[str]] = {}
    for role_name, tools in raw.items():
        if not isinstance(role_name, str) or not role_name.strip():
            raise ValueError("rig.json 'mcp.roles' keys must be non-empty strings")
        parsed[role_name.strip()] = frozenset(_parse_mcp_str_list(tools, f"mcp.roles.{role_name}"))
    return parsed


def _load_traps_rig_defaults(rig_dir: Optional[Path]) -> Dict[str, Any]:
    """Load traps.registry_path and scan defaults from rig.json without circular imports."""
    cfg = load_rig_config(rig_dir)
    raw_reg = cfg.get("traps", {}).get("registry_path")
    resolved_reg: Optional[Path] = None
    if raw_reg is not None:
        from stigmerig.traps_engine import _resolve_validated_registry_path

        cand = Path(raw_reg)
        if not cand.is_absolute():
            base_dir = Path(rig_dir).parent if rig_dir is not None else Path.cwd()
            cand = base_dir / cand
        resolved_reg = _resolve_validated_registry_path(cand, rig_dir)
    return {"registry_path": resolved_reg, "scan": cfg.get("scan", {})}


__all__ = [
    "BAND_METRICS",
    "DEFAULT_FRONTIER_MODEL_TOKENS",
    "DEFAULT_HOOK_GUARD_PROTECTED_GLOBS",
    "_PLAN_REVIEW_INDEPENDENCE_MODES",
    "_TEST_LOCK_MODES",
    "_default_rig_config",
    "_load_traps_rig_defaults",
    "_merge_legacy_rig_config",
    "_parse_control_bands_rig_config",
    "_parse_freshness_rig_config",
    "_parse_hook_guard_rig_config",
    "_parse_plan_review_rig_config",
    "_parse_rig_friction_fields",
    "_parse_rig_friction_tags_and_globs",
    "_parse_rig_governance_scalars",
    "_parse_rig_model_mappings",
    "_parse_scan_rig_config",
    "_parse_secrets_rig_config",
    "_parse_workflow_and_scan_rig_config",
    "_validate_band_bounds",
    "_validate_model_string",
    "_validate_non_neg_int",
    "_validate_printable_str",
    "_validate_secret_pattern_entry",
    "_validate_single_control_band",
    "_validate_str_list",
    "load_rig_config",
    "resolve_rig_dir",
]
