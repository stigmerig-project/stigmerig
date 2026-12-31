"""Pure Layer-0 table-driven fast-path CLI argument parsers."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Mapping, Optional, Sequence

_DOCTOR_BOOL_FLAGS: dict[str, str] = {
    "--json": "json",
    "--compact": "compact",
    "--fix-preview": "fix_preview",
    "--guided": "guided",
    "--fix": "fix",
    "--dry-run": "dry_run",
    "--check-skills": "check_skills",
    "--release-check": "release_check",
    "--check-python-compat": "check_python_compat",
    "--markdown": "markdown",
    "--strict": "strict",
}

_BUNDLE_VALUE_FLAGS: dict[str, tuple[str, bool]] = {
    "--output": ("output", True),
    "--verify-manifest": ("verify_manifest", False),
    "--verify-bundle": ("verify_bundle", False),
    "--min-entries": ("min_entries", False),
}

_GATE_BOOL_FLAGS: dict[str, str] = {
    "--changed": "changed",
    "--staged": "staged",
    "--full": "full",
    "--json": "json",
    "--compact": "compact",
    "--progress": "progress",
    "--entropy": "entropy",
    "--policy-check": "policy_check",
    "--no-cache": "no_cache",
}

_UI_BOOL_FLAGS: dict[str, str] = {
    "--ensure": "ensure",
    "--hook": "hook",
    "--quiet": "quiet",
    "--json": "json",
    "--auto-port": "auto_port",
    "--allow-sentinel": "allow_sentinel",
    "--open": "open",
    "--app-window": "app_window",
}


def _coerce_flag_value(val: str, check: Any) -> tuple[bool, Any]:
    """Validate and coerce a single flag string value per its table rule."""
    if check == "int":
        try:
            return True, int(val)
        except ValueError:
            return False, None
    if check == "no_dash":
        return (not val.startswith("-")), val
    if check == "isdigit":
        return (True, int(val)) if val.isdigit() else (False, None)
    if isinstance(check, (set, frozenset)):
        return (val in check), val
    return True, val


def _parse_flag_table(
    tokens: Sequence[str],
    bool_flags: Mapping[str, str],
    value_flags: Mapping[str, tuple[str, Any]],
    defaults: Mapping[str, Any],
) -> Optional[dict[str, Any]]:
    """Parse boolean and value flags via declarative tables; return None on unknown tokens."""
    vals = dict(defaults)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in bool_flags:
            vals[bool_flags[tok]] = True
            i += 1
            continue
        if "=" in tok:
            flag, raw_val, nxt = tok.split("=", 1)[0], tok.split("=", 1)[1], i + 1
        else:
            if i + 1 >= len(tokens):
                return None
            flag, raw_val, nxt = tok, tokens[i + 1], i + 2
        spec = value_flags.get(flag)
        if spec is None:
            return None
        ok, coerced = _coerce_flag_value(raw_val, spec[1])
        if not ok:
            return None
        vals[spec[0]] = coerced
        i = nxt
    return vals


def _fast_parse_refocus(rig_dir: Optional[str], tokens: Sequence[str]) -> Optional[SimpleNamespace]:
    vals = _parse_flag_table(
        tokens,
        {"--no-git": "no_git", "--json": "json", "--allow-personal": "allow_personal"},
        {"--limit": ("limit", "int"), "--team": ("team", "any"), "--task": ("task", "any")},
        {"limit": 5, "team": None, "no_git": False, "json": False, "task": None, "allow_personal": False},
    )
    return None if vals is None else SimpleNamespace(command="refocus", rig_dir=rig_dir, **vals)


def _consume_bundle_flag_value(tail: Sequence[str], idx: int) -> Optional[tuple[str, str, int]]:
    tok = tail[idx]
    flag, val, nxt = (tok.split("=", 1)[0], tok.split("=", 1)[1], idx + 1) if "=" in tok else (tok, None, idx + 2)
    spec = _BUNDLE_VALUE_FLAGS.get(flag)
    if spec is None:
        return None
    if val is None:
        if idx + 1 >= len(tail):
            return None
        val = tail[idx + 1]
        if not spec[1] and val.startswith("-"):
            return None
    return spec[0], val, nxt


def _fast_parse_telemetry_bundle(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    vals = _parse_flag_table(
        tail,
        {"--json": "json", "--manifest": "manifest"},
        {
            "--output": ("output", "any"),
            "--verify-manifest": ("verify_manifest", "no_dash"),
            "--verify-bundle": ("verify_bundle", "no_dash"),
            "--min-entries": ("min_entries", "int"),
        },
        {"output": None, "verify_manifest": None, "verify_bundle": None, "min_entries": None, "json": False, "manifest": False},
    )
    return None if vals is None else SimpleNamespace(command="telemetry", subcommand="bundle", rig_dir=rig_dir, **vals)


def _fast_parse_policy_profile(sub: str, rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    bools = {"--json": "json"}
    defaults: dict[str, Any] = {"profile": None, "json": False}
    if sub == "apply":
        bools.update({"--dry-run": "dry_run", "--backup": "backup"})
        defaults.update({"dry_run": False, "backup": False})
    vals = _parse_flag_table(tail[1:], bools, {"--profile": ("profile", frozenset({"solo", "team", "enterprise"}))}, defaults)
    if vals is None or vals["profile"] is None:
        return None
    return SimpleNamespace(command="policy", subcommand=sub, rig_dir=rig_dir, **vals)


def _fast_parse_policy_explain(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    as_json, as_list, code = False, False, None
    for tok in tail:
        if tok == "--json":
            as_json = True
        elif tok == "--list":
            as_list = True
        elif tok.startswith("-") or code is not None:
            return None
        else:
            code = tok
    if not ((as_list and code is None) or (not as_list and code is not None)):
        return None
    return SimpleNamespace(command="policy", subcommand="explain", code=code, list=as_list, rig_dir=rig_dir, json=as_json)


def _consume_version_flag(tail: Sequence[str], idx: int, vals: dict[str, Any], allowed: dict[str, Optional[frozenset[str]]]) -> Optional[int]:
    tok = tail[idx]
    if "=" in tok:
        flag, val, nxt = tok.split("=", 1)[0], tok.split("=", 1)[1], idx + 1
    else:
        if idx + 1 >= len(tail) or tail[idx + 1].startswith("-"):
            return None
        flag, val, nxt = tok, tail[idx + 1], idx + 2
    if flag not in allowed or (allowed[flag] is not None and val not in allowed[flag]):
        return None
    vals[flag.lstrip("-").replace("-", "_")] = val
    return nxt


def _fast_parse_version(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    from stigmerig.versioning import BUMP_LEVELS, PRE_LABELS

    if not tail or tail[0] not in ("check", "next", "bump"):
        return None
    sub = tail[0]
    if sub == "check":
        vals = _parse_flag_table(tail[1:], {"--json": "json"}, {}, {"json": False})
        return None if vals is None else SimpleNamespace(command="version", subcommand="check", rig_dir=rig_dir, **vals)
    bools = {"--json": "json"}
    defaults: dict[str, Any] = {"level": "auto", "pre": "rc", "json": False}
    vflags: dict[str, tuple[str, Any]] = {"--level": ("level", BUMP_LEVELS), "--pre": ("pre", PRE_LABELS)}
    if sub == "bump":
        bools.update({"--dry-run": "dry_run", "--apply": "apply", "--confirm-major": "confirm_major"})
        defaults.update({"dry_run": False, "apply": False, "confirm_major": False, "task": None})
        vflags["--task"] = ("task", "no_dash")
    vals = _parse_flag_table(tail[1:], bools, vflags, defaults)
    return None if vals is None else SimpleNamespace(command="version", subcommand=sub, rig_dir=rig_dir, **vals)


def _fast_parse_doctor(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    defaults: dict[str, Any] = {attr: False for attr in _DOCTOR_BOOL_FLAGS.values()}
    defaults["output"] = None
    vals = _parse_flag_table(tail, _DOCTOR_BOOL_FLAGS, {"--output": ("output", "any")}, defaults)
    return None if vals is None else SimpleNamespace(command="doctor", rig_dir=rig_dir, **vals)


def _fast_parse_policy(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    if not tail:
        return None
    sub = tail[0]
    if sub == "check":
        vals = _parse_flag_table(tail[1:], {"--json": "json", "--strict": "strict"}, {}, {"json": False, "strict": False})
        return None if vals is None else SimpleNamespace(command="policy", subcommand="check", rig_dir=rig_dir, **vals)
    if sub == "explain":
        return _fast_parse_policy_explain(rig_dir, tail[1:])
    if sub in ("diff", "apply"):
        return _fast_parse_policy_profile(sub, rig_dir, tail)
    return None


def _fast_parse_gate(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    defaults: dict[str, Any] = {
        "changed": False, "staged": False, "full": False, "json": False, "compact": False,
        "progress": False, "entropy": False, "policy_check": False, "no_cache": False,
        "verify_red": None, "ci_record": False, "ci_watch": False, "provider": "local",
        "ref": "", "timeout": 1200.0, "agent": None, "runner": "auto", "task": None,
    }
    vals = _parse_flag_table(tail, _GATE_BOOL_FLAGS, {"--task": ("task", "no_dash")}, defaults)
    if vals is None or (vals["changed"] + vals["staged"] + vals["full"]) > 1:
        return None
    return SimpleNamespace(command="gate", rig_dir=rig_dir, **vals)


def _fast_parse_guide(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    vals = _parse_flag_table(
        tail,
        {"--json": "json"},
        {"--tier": ("tier", frozenset({"L1"})), "--topic": ("topic", "no_dash")},
        {"tier": "L1", "topic": None, "json": False},
    )
    return None if vals is None else SimpleNamespace(command="guide", rig_dir=rig_dir, **vals)


def _fast_parse_ui(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    defaults: dict[str, Any] = {attr: False for attr in _UI_BOOL_FLAGS.values()}
    defaults.update({"port": None, "ui_action": None, "rig_dir": rig_dir})
    vals = _parse_flag_table(tail, _UI_BOOL_FLAGS, {"--port": ("port", "isdigit"), "--rig-dir": ("rig_dir", "any")}, defaults)
    return None if vals is None else SimpleNamespace(command="ui", **vals)


def _fast_parse_traps_scan(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    bools = {"--json": "json", "--staged": "staged", "--full": "full", "--include-candidates": "include_candidates"}
    vals = {attr: False for attr in bools.values()}
    paths: list[str] = []
    for tok in tail:
        if tok in bools:
            vals[bools[tok]] = True
        elif tok.startswith("-"):
            return None
        else:
            paths.append(tok)
    return SimpleNamespace(
        rig_dir=rig_dir, command="traps", subcommand="scan", paths=paths or None,
        registry=None, write_baseline=None, baseline=None, **vals,
    )
