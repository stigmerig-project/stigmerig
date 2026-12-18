"""Stateless constants, validators, ICM helpers, and rubric formatters for StigmeRigDB."""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import hmac
import json
import math
import os
import posixpath
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig import __version__
import stigmerig.traps as _traps_mod


GENESIS_HASH: str = "0" * 64

SHA256_HEX_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")

TIER_B_AUDIT_MARKERS: frozenset[str] = frozenset({"entry_hash", "payload_hash", "verification_status"})

_LINK_REPARSE_TAGS: frozenset[int] = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})

_ASCII_UINT_RE: re.Pattern[str] = re.compile(r"^[0-9]+$")

_DIFFSTAT_KV_RE: re.Pattern[str] = re.compile(r"^\s*([A-Za-z_]+)\s*=\s*(-?[0-9]+)\s*$")

_DIFFSTAT_SHORTSTAT_RE: re.Pattern[str] = re.compile(
    r"^(?:"
    r"(?P<files>[0-9]+)\s+files?\s+changed"
    r"(?:\s*,\s*(?P<ins1>[0-9]+)\s+insertions?\(\+\))?"
    r"(?:\s*,\s*(?P<del1>[0-9]+)\s+deletions?\(-\))?"
    r"|"
    r"(?P<ins2>[0-9]+)\s+insertions?\(\+\)"
    r"(?:\s*,\s*(?P<del2>[0-9]+)\s+deletions?\(-\))?"
    r"|"
    r"(?P<del3>[0-9]+)\s+deletions?\(-\)"
    r")"
    r"(?:(?:\s*,\s*|\s+)files_deleted\s*=\s*(?P<fdel>[0-9]+))?$",
    re.IGNORECASE,
)

_DIFFSTAT_KV_KEYS: Dict[str, str] = {
    "added": "lines_added",
    "lines_added": "lines_added",
    "deleted": "lines_deleted",
    "lines_deleted": "lines_deleted",
    "files_deleted": "files_deleted",
}

HIGH_FRICTION_PR_RUBRIC: Tuple[str, ...] = (
    "PR Rubric [root_cause]: Verify the change resolves the underlying root cause rather than masking symptoms.",
    "PR Rubric [edge_cases]: Verify boundary inputs, empty states, and error paths are handled.",
    "PR Rubric [scope_hygiene]: Enforce minimal diff scope with zero edits to existing test assertions. Cap review nits at 5 and skip linter-enforced rules.",
    "PR Rubric [verification]: Show targeted checks fail before the change and pass after it, or state why no pre-change failure exists. Cite pass/fail counts as --evidence.",
)

BAND_METRICS: Tuple[str, ...] = _traps_mod.BAND_METRICS

def _validate_diff_metrics(metrics: Optional[Mapping[str, Any]]) -> Optional[Dict[str, int]]:
    """Validate and normalize a diff_metrics mapping."""
    if metrics is None:
        return None
    if not isinstance(metrics, Mapping):
        raise ValueError("diff_metrics must be a mapping")

    normalized: Dict[str, int] = {}
    for field in ("lines_added", "lines_deleted", "files_deleted"):
        if field not in metrics:
            raise ValueError(f"diff_metrics missing required field '{field}'")
        val = metrics[field]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"diff_metrics.{field} must be a non-negative integer")
        normalized[field] = val

    expected_delta = normalized["lines_added"] - normalized["lines_deleted"]
    net_delta = metrics.get("net_loc_delta")
    if net_delta is not None:
        if isinstance(net_delta, bool) or not isinstance(net_delta, int):
            raise ValueError("diff_metrics.net_loc_delta must be an integer")
        if net_delta != expected_delta:
            raise ValueError(
                f"diff_metrics.net_loc_delta ({net_delta}) does not match lines_added - lines_deleted ({expected_delta})"
            )

    return {
        "lines_added": normalized["lines_added"],
        "lines_deleted": normalized["lines_deleted"],
        "net_loc_delta": expected_delta,
        "files_deleted": normalized["files_deleted"],
    }

def _parse_numstat_metrics(text: str) -> Dict[str, int]:
    """Parse git diff --numstat multi-line rows into raw diff metric counts."""
    lines_added = 0
    lines_deleted = 0
    valid_rows = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3 or not parts[2].strip():
            raise ValueError(f"Invalid git diff --numstat row: {line!r}")
        added_str, deleted_str, _ = parts
        if added_str == "-" and deleted_str == "-":
            valid_rows += 1
            continue
        if not _ASCII_UINT_RE.fullmatch(added_str) or not _ASCII_UINT_RE.fullmatch(deleted_str):
            raise ValueError(f"Invalid counts in git diff --numstat row: {line!r}")
        lines_added += int(added_str)
        lines_deleted += int(deleted_str)
        valid_rows += 1
    if valid_rows == 0:
        raise ValueError("git diff --numstat contained zero valid rows")
    return {
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "files_deleted": 0,
    }

def _parse_kv_diffstat_metrics(text: str) -> Dict[str, int]:
    """Parse comma-separated key=value diffstat strings into raw diff metric counts."""
    parsed_kv: Dict[str, int] = {}
    for chunk in text.split(","):
        kv_match = _DIFFSTAT_KV_RE.fullmatch(chunk)
        if kv_match is None:
            raise ValueError(f"Invalid key-value diffstat segment: {chunk.strip()!r}")
        canonical = _DIFFSTAT_KV_KEYS.get(kv_match.group(1).lower())
        if canonical is None:
            raise ValueError(f"Unknown key in diffstat: {kv_match.group(1)!r}")
        if canonical in parsed_kv:
            raise ValueError(f"Duplicate key in diffstat: {kv_match.group(1)!r}")
        parsed_kv[canonical] = int(kv_match.group(2))
    if "lines_added" not in parsed_kv or "lines_deleted" not in parsed_kv:
        raise ValueError("Key-value diffstat requires 'added' and 'deleted' fields")
    parsed_kv.setdefault("files_deleted", 0)
    return parsed_kv

def parse_diffstat_metrics(raw: str) -> Dict[str, int]:
    """Parse diff metrics from key-value, git --shortstat, or git --numstat text."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("diffstat must be a non-empty string")

    text = raw.strip()
    metrics_dict: Dict[str, int]
    if "\t" in text:
        metrics_dict = _parse_numstat_metrics(text)
    elif (shortstat_match := _DIFFSTAT_SHORTSTAT_RE.fullmatch(text)) is not None:
        added_raw = shortstat_match.group("ins1") or shortstat_match.group("ins2") or "0"
        deleted_raw = (
            shortstat_match.group("del1")
            or shortstat_match.group("del2")
            or shortstat_match.group("del3")
            or "0"
        )
        fdel_raw = shortstat_match.group("fdel") or "0"
        metrics_dict = {
            "lines_added": int(added_raw),
            "lines_deleted": int(deleted_raw),
            "files_deleted": int(fdel_raw),
        }
    elif "=" in text:
        metrics_dict = _parse_kv_diffstat_metrics(text)
    else:
        raise ValueError(f"Unrecognized diffstat format: {text!r}")

    validated = _validate_diff_metrics(metrics_dict)
    if validated is None:
        raise ValueError("Invalid diff_metrics")
    return validated


WORKFLOW_RAILS: Tuple[str, ...] = ("diff_synthesizer", "unit_tester", "policy_gatekeeper")

VERIFY_ONLY_ARCHETYPES: frozenset[str] = frozenset({
    "unit_tester",
    "prose_auditor",
    "policy_gatekeeper",
    "topology_reader",
})

DEFAULT_FRONTIER_MODEL_TOKENS: Tuple[str, ...] = _traps_mod.DEFAULT_FRONTIER_MODEL_TOKENS

TASK_ID_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

_TRAP_STOP_WORDS: frozenset[str] = frozenset({
    "with", "from", "that", "this", "have", "been", "were", "when", "what",
    "where", "which", "while", "into", "onto", "upon", "over", "under",
    "after", "before", "because", "during", "through", "about", "against",
    "between", "without", "within", "cannot", "could", "should", "would",
    "task", "failed", "blocked", "error", "issue", "problem", "unable",
})

def _normalize_blocker_signature(reason: str) -> str:
    """Extract deterministic keyword signature (>= 4 chars excluding stop words) from blocker reason."""
    clean = (reason or "").strip().lower()
    raw_tokens = re.findall(r"[a-z0-9_]+", clean)
    keywords = list(
        dict.fromkeys(t for t in raw_tokens if len(t) >= 4 and t not in _TRAP_STOP_WORDS)
    )
    if not keywords:
        keywords = list(dict.fromkeys(t for t in raw_tokens if len(t) >= 2))
    return " ".join(keywords) if keywords else clean

_AGENTS_MANAGED_BODY = """## Autonomous Operation Invariants

1. **Local-First Stigmergy**: Agents coordinate indirectly through `.stigmerig` task state and filesystem artifacts.
2. **Worktree Isolation**: Implementers isolate execution branches in dedicated git worktrees.
3. **Anti-Self-Approval**: Verification must be performed by an independent verifier before completing tasks.
4. **Append-Only WORM Audit**: All state transitions and completion records are hash-chained in the audit ledger.
5. **Deterministic Trap Ratchet**: Run `stigmerig traps scan` across polyglot source files and bind verification outputs via `--evidence`.

## Workflow

1. Run `stigmerig guide --tier L1` (or load the `stigmerig` skill) for CLI & `rig.json` discovery, then list tasks via `stigmerig task list --status todo`.
2. Claim a task with lease TTL via `stigmerig task claim --id <id> --agent <agent>`.
3. Scan traps via `stigmerig traps scan` and complete verification via `stigmerig task done --id <id> --agent <agent> --verifier <verifier> --evidence <path>` (pass `--model <model>` or `STIGMERIG_MODEL` for lineage)."""

def _compute_icm_sha256(body: str) -> str:
    """Compute canonical 16-hex-char SHA-256 digest of LF-normalized ICM directive text."""
    normalized = body.replace("\r\n", "\n").strip("\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]

CANONICAL_AGENTS_SHA256: str = _compute_icm_sha256(_AGENTS_MANAGED_BODY)

_ICM_BEGIN_MARKER_RE: re.Pattern[str] = re.compile(
    r"^[ \t]*<!--\s*stigmerig:begin\s+sha256=([0-9a-fA-F]{16})\s*-->[ \t]*$"
)

_ICM_END_MARKER_RE: re.Pattern[str] = re.compile(
    r"^[ \t]*<!--\s*stigmerig:end\s*-->[ \t]*$"
)

_ICM_MARKER_PREFIX_RE: re.Pattern[str] = re.compile(r"^[ \t]*<!--\s*stigmerig:")

_LINE_SPLIT_RE: re.Pattern[str] = re.compile(r"([^\r\n]*)(\r\n|\r|\n|$)")

def _render_icm_block(newline: str = "\n") -> str:
    """Render bounded managed AGENTS block using the given line ending."""
    body = _AGENTS_MANAGED_BODY.replace("\n", newline)
    return (
        f"<!-- stigmerig:begin sha256={CANONICAL_AGENTS_SHA256} -->{newline}"
        f"{body}{newline}"
        f"<!-- stigmerig:end -->"
    )

def _split_lines_with_endings(text: str) -> List[Tuple[str, str]]:
    """Split text into (line, eol) pairs without normalizing CRLF or LF."""
    lines: List[Tuple[str, str]] = []
    for match in _LINE_SPLIT_RE.finditer(text):
        if match.start() == len(text):
            break
        lines.append((match.group(1), match.group(2)))
    return lines

def _parse_icm_markers(
    text: str,
) -> Optional[Tuple[List[Tuple[str, str]], int, int, str, str]]:
    """Parse bounded stigmerig markers from raw text.

    Returns None when zero line-anchored markers exist, otherwise returns
    (lines, begin_idx, end_idx, header_sha256, actual_sha256).
    Raises ValueError on malformed, duplicate, nested, reversed, or unclosed markers.
    """
    lines = _split_lines_with_endings(text)
    begin_idx: Optional[int] = None
    header_sha256: Optional[str] = None
    end_idx: Optional[int] = None
    closed = False

    for idx, (line_body, _) in enumerate(lines):
        begin_match = _ICM_BEGIN_MARKER_RE.match(line_body)
        if begin_match:
            if begin_idx is not None:
                kind = "Duplicate" if closed else "Nested"
                raise ValueError(f"{kind} stigmerig:begin marker at line {idx + 1}")
            begin_idx = idx
            header_sha256 = begin_match.group(1).lower()
            continue

        if _ICM_END_MARKER_RE.match(line_body):
            if begin_idx is None:
                raise ValueError(f"Reversed or orphan stigmerig:end marker at line {idx + 1}")
            if closed:
                raise ValueError(f"Duplicate stigmerig:end marker at line {idx + 1}")
            end_idx = idx
            closed = True
            continue

        if _ICM_MARKER_PREFIX_RE.match(line_body):
            raise ValueError(f"Malformed stigmerig marker at line {idx + 1}")

    if begin_idx is not None and not closed:
        raise ValueError(f"Unclosed stigmerig:begin marker at line {begin_idx + 1}")

    if begin_idx is None:
        return None

    assert end_idx is not None and header_sha256 is not None
    inner = "".join(line + eol for line, eol in lines[begin_idx + 1 : end_idx])
    actual_sha256 = _compute_icm_sha256(inner)
    return lines, begin_idx, end_idx, header_sha256, actual_sha256

def _detect_line_ending(
    lines: Sequence[Tuple[str, str]], begin_idx: int, end_idx: int
) -> str:
    """Detect CRLF vs LF preference from outer prose lines, falling back to full file."""
    outer_eols = [
        eol for _, eol in (*lines[:begin_idx], *lines[end_idx:]) if eol in ("\r\n", "\n")
    ]
    sample = outer_eols or [eol for _, eol in lines if eol in ("\r\n", "\n")]
    crlf_count = sample.count("\r\n")
    lf_count = sample.count("\n")
    return "\r\n" if crlf_count > 0 and crlf_count >= lf_count else "\n"

def _replace_icm_block(
    lines: Sequence[Tuple[str, str]], begin_idx: int, end_idx: int
) -> str:
    """Replace lines[begin_idx..end_idx] while preserving surrounding prose and EOLs."""
    line_sep = _detect_line_ending(lines, begin_idx, end_idx)
    prefix = "".join(line + eol for line, eol in lines[:begin_idx])
    suffix = "".join(line + eol for line, eol in lines[end_idx + 1 :])
    end_eol = lines[end_idx][1]
    return f"{prefix}{_render_icm_block(line_sep)}{end_eol}{suffix}"

DEFAULT_AGENTS_TEMPLATE = f"# AGENTS\n\n{_render_icm_block()}\n"

DEFAULT_CONTEXT_TEMPLATE = """# Project Context

## Overview
Active multi-agent coordination environment managed by StigmeRig.

## Current State
- Coordination Engine: Active
- Task State: `.stigmerig/`
"""

DEFAULT_RIG_JSON_TEMPLATE = f"""{{
  "version": "{__version__}",
  "icm_enabled": true,
  "enforce_code_health": true,
  "max_pending_review": 3,
  "high_friction_tags": [
    "security",
    "migration",
    "infra",
    "release",
    "destructive"
  ],
  "platform_targets": {{}},
  "freshness": {{
    "stale_threshold_days": 180,
    "protected_globs": [
      "**/migrations/**",
      "**/contracts/**"
    ]
  }}
}}
"""

def _match_segment_glob(path_str: str, pattern_str: str) -> bool:
    """Match a POSIX path against a glob pattern with segment-aware * and **."""
    norm_path = path_str.strip().replace("\\", "/").lstrip("./").strip("/")
    norm_pat = pattern_str.strip().replace("\\", "/").lstrip("./").strip("/")
    if not norm_path or not norm_pat:
        return False

    path_parts = [p for p in norm_path.split("/") if p]
    if "/" not in norm_pat and norm_pat != "**":
        return fnmatch.fnmatchcase(path_parts[-1], norm_pat)

    pat_parts = [p for p in norm_pat.split("/") if p]
    memo: Dict[Tuple[int, int], bool] = {}

    def _match(pi: int, si: int) -> bool:
        key = (pi, si)
        if key in memo:
            return memo[key]
        if pi == len(pat_parts) and si == len(path_parts):
            res = True
        elif pi < len(pat_parts) and pat_parts[pi] == "**":
            res = _match(pi + 1, si) or (si < len(path_parts) and _match(pi, si + 1))
        elif pi == len(pat_parts) or si == len(path_parts):
            res = False
        else:
            res = fnmatch.fnmatchcase(path_parts[si], pat_parts[pi]) and _match(pi + 1, si + 1)
        memo[key] = res
        return res

    return _match(0, 0)

def derive_seat(agent: Optional[str] = None) -> str:
    """Derive seat attribution from environment or agent identifier."""
    env_seat = os.environ.get("STIGMERIG_SEAT") or os.environ.get("AGENT_SEAT") or os.environ.get("SEAT")
    if env_seat:
        return env_seat.strip()
    if agent:
        for sep in ("/", "@", ":"):
            if sep in agent:
                part = agent.split(sep)[0].strip()
                if part:
                    return part
        return agent.strip()
    return "default"

_validate_model_string = _traps_mod._validate_model_string

def resolve_model_id(model_id: Optional[str] = None) -> Optional[str]:
    """Validate explicit model_id or fall back to STIGMERIG_MODEL environment variable."""
    if model_id is not None:
        return _validate_model_string(model_id, "model_id")
    env_model = os.environ.get("STIGMERIG_MODEL")
    if env_model is None or env_model == "":
        return None
    return _validate_model_string(env_model, "STIGMERIG_MODEL")

def _extract_agent_principal(ident: str) -> str:
    """Extract normalized leaf principal token from an agent identity string."""
    cleaned = ident.strip().lstrip("@").lower().split("@", 1)[0]
    parts = [p for p in re.split(r"[/:]+", cleaned) if p]
    return parts[-1] if parts else ""

def _is_self_approval(actor: Optional[str], verifier: Optional[str]) -> bool:
    """Check if verifier matches actor identity or leaf agent principal."""
    if not actor or not verifier:
        return False
    actor_str = str(actor).strip()
    verifier_str = str(verifier).strip()
    if not actor_str or not verifier_str:
        return False

    if actor_str.lower() == verifier_str.lower():
        return True

    pa = _extract_agent_principal(actor_str)
    pv = _extract_agent_principal(verifier_str)
    return bool(pa) and pa == pv

def _is_test_path(rel_path: str) -> bool:
    """Return True when rel_path resides in a test directory or matches common test file naming."""
    norm = rel_path.strip().replace("\\", "/").lstrip("/")
    if not norm:
        return False
    parts = [p.lower() for p in norm.split("/") if p]
    if not parts:
        return False
    if any(seg in {"test", "tests", "__tests__"} for seg in parts[:-1]):
        return True
    base = parts[-1]
    return any(fnmatch.fnmatch(base, pat) for pat in ("test_*.*", "*_test.*", "*.test.*", "*.spec.*"))

UTC_ISO_TIMESTAMP_PATTERN: re.Pattern[str] = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

def _is_canonical_utc_iso(value: str) -> bool:
    if not isinstance(value, str) or not UTC_ISO_TIMESTAMP_PATTERN.fullmatch(value):
        return False
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True

def _validate_audit_header_fields(task_id: str, action: str, agent: str, verification_status: str) -> Optional[str]:
    if not isinstance(task_id, str) or not TASK_ID_PATTERN.fullmatch(task_id):
        return f"invalid task_id {task_id!r}"
    if not isinstance(agent, str) or not agent.strip() or not agent.isprintable():
        return "agent must be non-empty"
    for name, val in (("action", action), ("verification_status", verification_status)):
        if not isinstance(val, str) or not val.strip() or ":" in val or not val.isprintable():
            return f"invalid {name}"
    return None

def _escape_md_cell(value: Any) -> str:
    """Escape markdown table cell values to prevent breaking column layout."""
    if value is None:
        return ""
    text = str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", r"\|")

def estimate_text_tokens(text: str) -> Dict[str, Any]:
    """Estimate subword/token counts using three stdlib heuristics and their average."""
    char_count = len(text)
    word_count = len(re.findall(r"\b\w+\b", text))
    regex_token_count = len(re.findall(r"\w+|[^\w\s]", text))
    heur_char = round(char_count / 4.0, 1)
    heur_word_bpe = round(word_count * 1.33, 1)
    heur_regex = float(regex_token_count)
    composite_avg = round((heur_char + heur_word_bpe + heur_regex) / 3.0)
    return {
        "char_count": char_count,
        "word_count": word_count,
        "heuristics": {
            "heuristic_a_chars": heur_char,
            "heuristic_b_bpe_subword": heur_word_bpe,
            "heuristic_c_regex_tokens": heur_regex,
        },
        "estimated_tokens_composite": composite_avg,
    }


resolve_rig_dir = _traps_mod.resolve_rig_dir

_PLAN_REVIEW_INDEPENDENCE_MODES: frozenset[str] = _traps_mod._PLAN_REVIEW_INDEPENDENCE_MODES

_validate_printable_str = _traps_mod._validate_printable_str

_validate_str_list = _traps_mod._validate_str_list

_validate_non_neg_int = _traps_mod._validate_non_neg_int

_TEST_LOCK_MODES: frozenset[str] = _traps_mod._TEST_LOCK_MODES

_WAIVER_METRICS: frozenset[str] = frozenset({"loc", "cc", "params"})

def _canonicalize_rel_posix_path(raw_path: str) -> str:
    """Normalize a relative POSIX path and reject escaping '..' or '.' segments."""
    cleaned = raw_path.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        raise ValueError(f"Invalid empty relative path: {raw_path!r}")
    norm = posixpath.normpath(cleaned)
    if norm in (".", "..") or norm.startswith("../"):
        raise ValueError(f"Invalid escaping or dot relative path: {raw_path!r}")
    return norm


def _git_head_exists_or_error(root: Path) -> bool:
    """Return False only when git cleanly reports missing HEAD (unborn repo); fail closed otherwise."""
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "rev-parse", "--verify", "--quiet", "HEAD"],
            cwd=str(root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    return proc.returncode not in (1, 128)


_GIT_ENV_STRIP: frozenset[str] = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
})

_parse_rig_governance_scalars = _traps_mod._parse_rig_governance_scalars

_parse_rig_friction_fields = _traps_mod._parse_rig_friction_fields

_parse_rig_model_mappings = _traps_mod._parse_rig_model_mappings

_parse_freshness_rig_config = _traps_mod._parse_freshness_rig_config

_validate_band_bounds = _traps_mod._validate_band_bounds

_validate_single_control_band = _traps_mod._validate_single_control_band

_parse_control_bands_rig_config = _traps_mod._parse_control_bands_rig_config

_merge_legacy_rig_config = _traps_mod._merge_legacy_rig_config

_parse_plan_review_rig_config = _traps_mod._parse_plan_review_rig_config

_parse_scan_rig_config = _traps_mod._parse_scan_rig_config

_parse_secrets_rig_config = _traps_mod._parse_secrets_rig_config

_parse_workflow_and_scan_rig_config = _traps_mod._parse_workflow_and_scan_rig_config

_default_rig_config = _traps_mod._default_rig_config

def _parse_health_waiver_target(raw_target: str) -> Dict[str, str]:
    """Parse and validate <path:unit:metric> health waiver target."""
    if not isinstance(raw_target, str) or not raw_target.strip() or not raw_target.isprintable():
        raise ValueError("--health-waiver must be a non-empty printable '<path>:<unit>:<metric>' string")
    parts = raw_target.strip().rsplit(":", 2)
    if len(parts) != 3:
        raise ValueError("--health-waiver must have format '<path>:<unit>:<metric>'")
    norm_path = parts[0].strip().replace("\\", "/").lstrip("./").lstrip("/")
    unit_name = parts[1].strip()
    metric = parts[2].strip().lower()
    if not norm_path or not unit_name or metric not in _WAIVER_METRICS:
        raise ValueError("--health-waiver must specify non-empty path, unit, and metric in {loc, cc, params}")
    return {"path": norm_path, "unit": unit_name, "metric": metric, "target": f"{norm_path}:{unit_name}:{metric}"}

def _validate_waiver_payback_title(raw_title: str) -> str:
    """Validate payback follow-up title contains <=90d \x40remove-when tag."""
    if (
        not isinstance(raw_title, str)
        or any(c in raw_title for c in ("\r", "\n", "\t", "\x00"))
        or not raw_title.isprintable()
    ):
        raise ValueError("--waiver-payback must be a single-line printable string")
    title = raw_title.strip()
    if not title or len(title) > 240:
        raise ValueError("--waiver-payback must be 1..240 characters")
    if "@remove-when" not in title.lower():
        raise ValueError("--waiver-payback must include an '\x40remove-when' payback horizon (<=90d)")
    matched_horizon = False
    if day_m := re.search(r"@remove-when(?::|\s)+(\d+)\s*d\b", title, re.IGNORECASE):
        matched_horizon = True
        days = int(day_m.group(1))
        if days < 1 or days > 90:
            raise ValueError(f"--waiver-payback horizon {days}d exceeds 90d maximum")
    if date_m := re.search(r"@remove-when(?::|\s)+(\d{4}-\d{2}-\d{2})\b", title, re.IGNORECASE):
        matched_horizon = True
        try:
            due = datetime.date.fromisoformat(date_m.group(1))
        except ValueError as exc:
            raise ValueError(f"Invalid \x40remove-when date in --waiver-payback: {date_m.group(1)}") from exc
        delta_days = (due - datetime.datetime.now(datetime.timezone.utc).date()).days
        if delta_days < 0 or delta_days > 90:
            raise ValueError(f"--waiver-payback date {due.isoformat()} must be within 0..90 days")
    if not matched_horizon:
        raise ValueError("--waiver-payback '\x40remove-when' requires a '<N>d' (1..90d) or 'YYYY-MM-DD' horizon")
    return title

def build_health_waiver_request(
    health_waiver: Optional[str],
    waiver_reason: Optional[str],
    waiver_payback: Optional[str],
    max_overshoot_pct: int = 25,
) -> Optional[Dict[str, Any]]:
    """Validate and construct a structured transitional code-health waiver payload."""
    supplied = [health_waiver is not None, waiver_reason is not None, waiver_payback is not None]
    if not any(supplied):
        return None
    if not all(supplied):
        raise ValueError("--health-waiver, --waiver-reason, and --waiver-payback must all be provided together")
    target_info = _parse_health_waiver_target(health_waiver or "")
    if (
        not isinstance(waiver_reason, str)
        or any(c in waiver_reason for c in ("\r", "\n", "\t", "\x00"))
        or not waiver_reason.isprintable()
        or len(waiver_reason.strip()) < 20
    ):
        raise ValueError("--waiver-reason must be a single-line printable string of at least 20 characters")
    payback = _validate_waiver_payback_title(waiver_payback or "")
    return {
        **target_info,
        "reason": waiver_reason.strip(),
        "payback_title": payback,
        "max_overshoot_pct": int(max_overshoot_pct),
    }

def _filter_waived_code_health_violations(
    violations: Sequence[Mapping[str, Any]],
    waiver: Optional[Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Filter at most one single-unit metric breach covered within waiver overshoot cap."""
    if not violations or not waiver:
        return [dict(v) for v in violations], None
    w_path = str(waiver.get("path") or "").replace("\\", "/").lstrip("./").lstrip("/")
    w_unit = str(waiver.get("unit") or "")
    w_metric = str(waiver.get("metric") or "").lower()
    pct = int(waiver.get("max_overshoot_pct", 25))
    remaining: List[Dict[str, Any]] = []
    matched: Optional[Dict[str, Any]] = None
    for v in violations:
        v_path = str(v.get("path") or "").replace("\\", "/").lstrip("./").lstrip("/")
        if matched is None and v_path == w_path and v.get("unit") == w_unit and str(v.get("metric") or "").lower() == w_metric:
            before = v.get("before")
            limit = int(v["limit"])
            ceiling = limit if before is None else max(limit, int(before))
            waived_ceil = math.floor(ceiling * (1 + pct / 100))
            if int(v["after"]) <= waived_ceil:
                matched = {**dict(v), "ceiling": ceiling, "waived_ceiling": waived_ceil}
                continue
        remaining.append(dict(v))
    return remaining, matched

def _extract_task_deps(task: Mapping[str, Any]) -> Tuple[str, ...]:
    """Parse explicit depends_on fields or `dep:<ID>` tag tokens from a task row."""
    deps: List[str] = []
    raw_deps = task.get("depends_on")
    if isinstance(raw_deps, (list, tuple)):
        deps.extend(str(d).strip() for d in raw_deps if str(d).strip())
    elif isinstance(raw_deps, str) and raw_deps.strip():
        deps.extend(tok.strip() for tok in raw_deps.split(",") if tok.strip())
    raw_tags = str(task.get("tags") or "")
    for tok in raw_tags.split(","):
        s = tok.strip()
        if s.lower().startswith("dep:") and len(s) > 4:
            deps.append(s[4:].strip())
    return tuple(dict.fromkeys(deps))


def _is_epic_or_parent_task(task: Mapping[str, Any], parent_ids: set[str]) -> bool:
    """Return True if task is an epic container rather than a claimable leaf task."""
    tid = str(task.get("id") or "")
    if tid in parent_ids:
        return True
    tags = {tok.strip().lower() for tok in str(task.get("tags") or "").split(",") if tok.strip()}
    return "epic" in tags


def _task_claim_sort_key(task: Mapping[str, Any]) -> Tuple[int, str, str]:
    """Return deterministic priority, creation time, ID sort key."""
    raw_prio = task.get("priority")
    prio = int(raw_prio) if raw_prio is not None else 100
    return prio, str(task.get("created_at") or ""), str(task.get("id") or "")


def _filter_claimable_candidates(
    tasks: Sequence[Mapping[str, Any]],
    parent_id: Optional[str],
) -> List[Mapping[str, Any]]:
    """Filter todo non-epic tasks whose dependencies are all completed."""
    done_ids = {str(t["id"]) for t in tasks if str(t.get("status") or "") == "done" and t.get("id")}
    parent_ids = {str(t["parent_id"]) for t in tasks if t.get("parent_id")}
    out: List[Mapping[str, Any]] = []
    for t in tasks:
        if str(t.get("status") or "") != "todo":
            continue
        if parent_id is not None and t.get("parent_id") != parent_id:
            continue
        if _is_epic_or_parent_task(t, parent_ids):
            continue
        if any(dep not in done_ids for dep in _extract_task_deps(t)):
            continue
        out.append(t)
    return out


def select_next_claimable_task(
    tasks: Sequence[Mapping[str, Any]],
    *,
    max_pending_review: Optional[int] = None,
    force_backpressure: bool = False,
    parent_id: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Pick highest-priority unblocked todo task respecting review backpressure."""
    if max_pending_review is not None and not force_backpressure:
        pending = sum(1 for t in tasks if str(t.get("status") or "") == "review")
        if pending >= int(max_pending_review):
            return None, f"Review backpressure active ({pending}/{max_pending_review} pending review)"
    candidates = _filter_claimable_candidates(tasks, parent_id)
    if not candidates:
        return None, "No claimable todo tasks available"
    candidates.sort(key=_task_claim_sort_key)
    return dict(candidates[0]), "ok"


load_rig_config = _traps_mod.load_rig_config

_CODEOWNERS_CANDIDATES: Tuple[str, ...] = ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")


def _is_reparse_link(path: Path) -> bool:
    """Return True when path is a POSIX symlink or Windows reparse junction."""
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)


def _check_safe_policy_file(path: Path, label: str) -> None:
    """Fail closed if a policy or lock file is a symlink or unreadable."""
    resolved_ancs = path.parents
    if _is_reparse_link(path) or any(_is_reparse_link(p) for p in resolved_ancs if p.exists()):
        raise PermissionError(f"{label} must not be or traverse a symlink or junction: {path}")


def _read_json_policy_file(path: Path, label: str) -> Dict[str, Any]:
    """Read and validate a JSON policy or lock object, failing closed on error."""
    _check_safe_policy_file(path, label)
    if not path.is_file():
        raise PermissionError(f"Missing {label}: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PermissionError(f"Invalid {label} JSON ({path}): {exc}") from exc
    if not isinstance(raw, dict):
        raise PermissionError(f"Expected JSON object in {label}: {path}")
    return raw


def _collect_policy_chain_paths(
    rig_dir: Path,
    policy_chain: Optional[Sequence[str | Path]],
    lock_cfg: Mapping[str, Any],
) -> Tuple[List[Path], Optional[str]]:
    """Resolve ordered external policy paths and optional pinned floor_sha256."""
    raw_floor = lock_cfg.get("floor_sha256")
    floor_sha: Optional[str] = None
    if raw_floor is not None:
        floor_sha = str(raw_floor).strip().lower()
        if not SHA256_HEX_PATTERN.fullmatch(floor_sha):
            raise PermissionError("policy.lock.json floor_sha256 must be a 64-char SHA-256 hex digest")
    raw_paths: List[str | Path] = []
    if policy_chain is not None:
        raw_paths = [p for p in policy_chain if str(p).strip()]
    elif (env_chain := os.environ.get("STIGMERIG_POLICY_CHAIN", "").strip()):
        raw_paths = [tok.strip() for tok in env_chain.split(os.pathsep) if tok.strip()]
    elif (env_pair := [os.environ.get(k, "").strip() for k in ("STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY")]):
        raw_paths = [p for p in env_pair if p]
    if not raw_paths and isinstance(lock_cfg.get("policy_chain"), Sequence) and not isinstance(lock_cfg.get("policy_chain"), (str, bytes)):
        raw_paths = [str(p).strip() for p in lock_cfg["policy_chain"] if str(p).strip()]
    resolved: List[Path] = []
    for item in raw_paths:
        cand = Path(item)
        resolved.append(cand if cand.is_absolute() else (rig_dir.parent / cand))
    return resolved, floor_sha


def _verify_floor_sha256(chain_paths: Sequence[Path], floor_sha: Optional[str]) -> None:
    """Enforce policy.lock.json floor_sha256 against the first layer file."""
    if not floor_sha:
        return
    if not chain_paths:
        raise PermissionError("policy.lock.json requires a non-empty STIGMERIG_POLICY_CHAIN first layer")
    first = chain_paths[0]
    _check_safe_policy_file(first, "policy floor layer")
    if not first.is_file():
        raise PermissionError(f"Policy floor layer not found: {first}")
    actual_sha = hashlib.sha256(first.read_bytes()).hexdigest().lower()
    if not hmac.compare_digest(actual_sha, floor_sha):
        raise PermissionError(f"Policy floor_sha256 mismatch for {first.name}")


def _extract_layer_mapping(raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Merge top-level escalation policy keys and nested escalation_policy block."""
    out = dict(raw)
    nested = raw.get("escalation_policy")
    if isinstance(nested, Mapping):
        for k, v in nested.items():
            out.setdefault(k, v)
    return out


def _normalize_team_members_map(raw_map: Any) -> Dict[str, List[str]]:
    """Normalize team_members dict keys as team: and values as normalized principals."""
    from stigmerig.rules import normalize_principal

    if not isinstance(raw_map, Mapping):
        return {}
    out: Dict[str, List[str]] = {}
    for raw_team, raw_members in raw_map.items():
        team_id = normalize_principal(str(raw_team), default_kind="team")
        members: List[str] = []
        if isinstance(raw_members, Sequence) and not isinstance(raw_members, (str, bytes)):
            for m in raw_members:
                members.append(normalize_principal(str(m), default_kind="human"))
        out[team_id] = sorted(set(members))
    return out


def _apply_monotonic_scalars(eff: Dict[str, Any], layer: Mapping[str, Any]) -> None:
    """Apply scalar monotonic tightening rules to effective policy."""
    thresh = layer.get("approval_threshold")
    if isinstance(thresh, int) and not isinstance(thresh, bool):
        eff["approval_threshold"] = max(int(eff["approval_threshold"]), max(1, int(thresh)))
    exp = layer.get("default_expires_days")
    if isinstance(exp, int) and not isinstance(exp, bool):
        eff["default_expires_days"] = min(int(eff["default_expires_days"]), max(1, int(exp)))
    fan = layer.get("max_delegated_fan_in")
    if isinstance(fan, int) and not isinstance(fan, bool):
        eff["max_delegated_fan_in"] = min(int(eff["max_delegated_fan_in"]), max(1, int(fan)))
    if bool(layer.get("require_verified_principal", False)):
        eff["require_verified_principal"] = True
    rid = layer.get("repo_id")
    if isinstance(rid, str) and rid.strip() and rid.strip().isprintable() and len(rid.strip()) <= 128:
        eff["repo_id"] = rid.strip()


def _apply_monotonic_policy_layer(eff: Dict[str, Any], raw_layer: Mapping[str, Any]) -> None:
    """Apply one policy layer ensuring lower layers can only tighten or keep equal."""
    layer = _extract_layer_mapping(raw_layer)
    for list_key in ("immutable_tags", "immutable_globs", "always_ask_globs"):
        vals = layer.get(list_key)
        if isinstance(vals, Sequence) and not isinstance(vals, (str, bytes)):
            eff[list_key] = sorted(set(eff[list_key]) | {str(v).strip() for v in vals if str(v).strip()})
    if "team_members" in layer:
        for team_id, members in _normalize_team_members_map(layer["team_members"]).items():
            eff["team_members"][team_id] = sorted(set(eff["team_members"].get(team_id, ())) | set(members))
    _apply_monotonic_scalars(eff, layer)


def _load_repo_codeowners(repo_root: Path) -> Tuple[Tuple[str, Tuple[str, ...]], ...]:
    """Parse the first non-symlink CODEOWNERS file found under repo_root."""
    from stigmerig.rules import parse_codeowners

    for rel in _CODEOWNERS_CANDIDATES:
        cand = repo_root / rel
        if cand.is_file() and not _is_reparse_link(cand):
            return parse_codeowners(cand.read_text(encoding="utf-8", errors="replace"))
    return ()


def load_effective_escalation_policy(
    rig_dir: Path,
    *,
    policy_chain: Optional[Sequence[str | Path]] = None,
) -> Dict[str, Any]:
    """Load monotonically tightened escalation policy across org/team chain and rig.json."""
    resolved_rig = Path(rig_dir).resolve()
    lock_path = resolved_rig / "policy.lock.json"
    lock_cfg: Dict[str, Any] = _read_json_policy_file(lock_path, "policy.lock.json") if (lock_path.exists() or _is_reparse_link(lock_path)) else {}
    chain_paths, floor_sha = _collect_policy_chain_paths(resolved_rig, policy_chain, lock_cfg)
    _verify_floor_sha256(chain_paths, floor_sha)

    eff: Dict[str, Any] = {
        "default_expires_days": 60,
        "max_delegated_fan_in": 5,
        "require_verified_principal": False,
        "approval_threshold": 3,
        "immutable_tags": [],
        "immutable_globs": [],
        "always_ask_globs": [],
        "team_members": {},
        "repo_id": None,
    }
    for path in chain_paths:
        _apply_monotonic_policy_layer(eff, _read_json_policy_file(path, "policy chain layer"))
    if lock_cfg:
        _apply_monotonic_policy_layer(eff, lock_cfg)
    rig_cfg_path = resolved_rig / "rig.json"
    if rig_cfg_path.exists() or _is_reparse_link(rig_cfg_path):
        _apply_monotonic_policy_layer(eff, _read_json_policy_file(rig_cfg_path, "rig.json"))
    eff["codeowners"] = _load_repo_codeowners(resolved_rig.parent)
    digest_payload = {k: v for k, v in eff.items() if k != "codeowners"}
    digest_payload["codeowners"] = [[pat, list(owners)] for pat, owners in eff["codeowners"]]
    eff["policy_sha256"] = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return eff


def resolve_verified_principal(
    claimed_principal: Optional[str],
    effective_policy: Mapping[str, Any],
) -> Tuple[str, Tuple[str, ...]]:
    """Resolve typed principal and groups, failing closed when require_verified_principal=True."""
    from stigmerig.rules import normalize_principal

    team_map = effective_policy.get("team_members") or {}
    groups: set[str] = set()
    raw_groups = os.environ.get("STIGMERIG_VERIFIED_GROUPS", "").strip()
    if raw_groups:
        for tok in raw_groups.split(","):
            if tok.strip():
                groups.add(normalize_principal(tok.strip(), default_kind="team"))

    if bool(effective_policy.get("require_verified_principal", False)):
        env_p = os.environ.get("STIGMERIG_VERIFIED_PRINCIPAL", "").strip()
        if not env_p:
            raise PermissionError("STIGMERIG_VERIFIED_PRINCIPAL is required by effective policy")
        verified = normalize_principal(env_p, default_kind="human")
        if not claimed_principal or not str(claimed_principal).strip():
            raise PermissionError("Explicit claimed principal required when verified identity lock is active")
        claimed_norm = normalize_principal(claimed_principal, default_kind="human")
        if claimed_norm != verified:
            raise PermissionError(f"Claimed principal {claimed_norm!r} does not match verified principal {verified!r}")
        principal = verified
    else:
        principal = normalize_principal(claimed_principal or "human:operator", default_kind="human")

    for team_id, members in team_map.items():
        if principal in (members or ()):
            groups.add(str(team_id))
    return principal, tuple(sorted(groups))
