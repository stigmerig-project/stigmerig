"""Stateless constants, validators, ICM helpers, and rubric formatters for StigmeRigDB."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import fnmatch
import hashlib
import json
import math
import os
import posixpath
import re
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig import __version__
import stigmerig.traps_config as _traps_mod

if TYPE_CHECKING:
    import sqlite3

_LAZY_STDLIB_MODULES: frozenset[str] = frozenset({"datetime", "hmac", "sqlite3", "subprocess", "tempfile"})


def __getattr__(name: str) -> Any:
    if name in _LAZY_STDLIB_MODULES:
        import importlib

        mod = importlib.import_module(name)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


GENESIS_HASH: str = "0" * 64

SHA256_HEX_PATTERN: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")

TIER_B_AUDIT_MARKERS: frozenset[str] = frozenset({"entry_hash", "payload_hash", "verification_status"})

from stigmerig.safe_io import _LINK_REPARSE_TAGS, is_reparse_or_junction as _is_reparse_link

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

def _dp_match_parts(pat_parts: List[str], path_parts: List[str]) -> bool:
    memo: Dict[Tuple[int, int], bool] = {}

    def _step(pi: int, si: int) -> bool:
        key = (pi, si)
        if key in memo:
            return memo[key]
        if pi == len(pat_parts) and si == len(path_parts):
            res = True
        elif pi < len(pat_parts) and pat_parts[pi] == "**":
            res = _step(pi + 1, si) or (si < len(path_parts) and _step(pi, si + 1))
        elif pi == len(pat_parts) or si == len(path_parts):
            res = False
        else:
            res = fnmatch.fnmatchcase(path_parts[si], pat_parts[pi]) and _step(pi + 1, si + 1)
        memo[key] = res
        return res

    return _step(0, 0)


def _match_segment_glob(path_str: str, pattern_str: str) -> bool:
    """Match a POSIX path against a glob pattern with segment-aware * and **."""
    norm_path = path_str.strip().replace("\\", "/").lstrip("./").strip("/")
    norm_pat = pattern_str.strip().replace("\\", "/").lstrip("./").strip("/")
    if not norm_path or not norm_pat:
        return False
    path_parts = [p for p in norm_path.split("/") if p]
    if "/" not in norm_pat and norm_pat != "**":
        return fnmatch.fnmatchcase(path_parts[-1], norm_pat)
    return _dp_match_parts([p for p in norm_pat.split("/") if p], path_parts)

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
    import datetime

    try:
        datetime.datetime(
            int(value[0:4]), int(value[5:7]), int(value[8:10]),
            int(value[11:13]), int(value[14:16]), int(value[17:19]),
        )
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
    import subprocess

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
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_NAMESPACE",
    "GIT_REPLACE_REF_BASE",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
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
        import datetime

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


_MAX_TELEMETRY_FILE_BYTES: int = 1_048_576
_MAX_RIG_JSON_BYTES: int = 2 * 1024 * 1024


def _read_regular_nonlink_text(
    path: Path,
    rig_dir: Optional[Path] = None,
    max_bytes: int = _MAX_TELEMETRY_FILE_BYTES,
    *,
    errors: str = "strict",
) -> Optional[str]:
    """Read a regular non-symlink file within max_bytes without following symlinks."""
    from stigmerig.safe_io import read_regular_nonlink_text

    if rig_dir is not None and _is_reparse_link(rig_dir):
        return None
    if _is_reparse_link(path) or not path.is_file():
        return None
    try:
        return read_regular_nonlink_text(path, max_bytes=max_bytes, errors=errors)
    except (ValueError, OSError):
        return None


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
        from stigmerig.safe_io import read_regular_nonlink_json

        raw = read_regular_nonlink_json(path)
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
    import hmac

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
    for rel in _CODEOWNERS_CANDIDATES:
        cand = repo_root / rel
        if cand.is_file() and not _is_reparse_link(cand):
            from stigmerig.rules import parse_codeowners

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


def validate_usage_metrics(usage: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate optional provider-agnostic token, cost, and duration usage metrics."""
    out: Dict[str, Any] = {
        "tokens_in": 0,
        "tokens_out": 0,
        "model": None,
        "cost_usd": None,
        "duration_ms": None,
        "agent": None,
    }
    for key in ("tokens_in", "tokens_out", "duration_ms"):
        val = usage.get(key)
        if val is None:
            continue
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"Invalid {key}: must be a non-negative integer")
        out[key] = val
    cost = usage.get("cost_usd")
    if cost is not None:
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or not math.isfinite(cost) or cost < 0:
            raise ValueError("Invalid cost_usd: must be a finite non-negative number")
        out["cost_usd"] = round(float(cost), 6)
    for key in ("model", "agent"):
        val = usage.get(key)
        if val is not None:
            text = _validate_printable_str(val, key)
            out[key] = text
    return out


TEAM_SLUG_PATTERN: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def validate_team_slug(team: Any) -> str:
    """Validate and normalize a tenant team slug (defaulting None to 'default')."""
    if team is None:
        return "default"
    if not isinstance(team, str) or not TEAM_SLUG_PATTERN.fullmatch(team):
        raise ValueError(f"Invalid team {team!r}: must match ^[a-z0-9][a-z0-9._-]{{0,63}}$")
    return team


def _has_rig_reparse_link(rig_dir: Path) -> bool:
    """Return True if rig_dir or any existing parent (including above cwd) is a symlink or junction."""
    abs_rig = Path(os.path.abspath(str(rig_dir)))
    seen: set[Path] = set()
    for base in (rig_dir, abs_rig):
        for p in (base, *base.parents):
            if p not in seen:
                seen.add(p)
                if _is_reparse_link(p):
                    return True
    return False


def load_allowed_teams(rig_dir: Path) -> Optional[Tuple[str, ...]]:
    """Load optional allowed_teams allowlist from rig.json (fail-closed; None means absent/unrestricted)."""
    raw = _read_rig_json_strict(rig_dir)
    if raw is None or "allowed_teams" not in raw or raw["allowed_teams"] is None:
        return None
    teams = raw["allowed_teams"]
    if not isinstance(teams, list) or not teams:
        raise ValueError("rig.json allowed_teams must be a non-empty list of team slugs")
    return tuple(validate_team_slug(t) for t in teams)


def compute_audit_merkle_root(entry_hashes: Sequence[str]) -> str:
    """Compute deterministic pairwise SHA-256 binary Merkle root over audit entry hashes."""
    if not entry_hashes:
        return GENESIS_HASH
    level = [str(h).lower() for h in entry_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{level[idx]}:{level[idx + 1]}".encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


_AUDIT_READ_CACHE: ContextVar[Optional[Dict[str, Tuple[Optional[Dict[str, Any]], bool, str]]]] = ContextVar(
    "_stigmerig_audit_read_cache", default=None
)


@contextmanager
def audit_read_cache():
    """Scope a read-only audit snapshot cache per rig directory (nested-safe)."""
    if _AUDIT_READ_CACHE.get() is not None:
        yield
        return
    token = _AUDIT_READ_CACHE.set({})
    try:
        yield
    finally:
        _AUDIT_READ_CACHE.reset(token)


def invalidate_audit_read_cache(rig_dir: Optional[Path] = None) -> None:
    """Clear cached read-only audit snapshot for one rig (or all rigs when None)."""
    cache = _AUDIT_READ_CACHE.get()
    if cache is None:
        return
    if rig_dir is None:
        cache.clear()
        return
    cache.pop(os.path.normcase(str(Path(rig_dir).resolve())), None)


def open_sqlite_readonly(
    db_path: Path,
    rig_dir: Optional[Path] = None,
    *,
    timeout: float = 2.0,
) -> sqlite3.Connection:
    """Open a SQLite DB strictly read-only without creating -wal/-shm sidecars when absent."""
    raw_db = Path(db_path)
    if rig_dir is not None and _is_reparse_link(Path(rig_dir)):
        raise PermissionError("Refusing symlink or junction rig directory")
    if _is_reparse_link(raw_db):
        raise PermissionError("Refusing symlink or junction database")
    if not raw_db.is_file():
        raise FileNotFoundError("Database file not found")
    wal_path = raw_db.with_name(raw_db.name + "-wal")
    shm_path = raw_db.with_name(raw_db.name + "-shm")
    journal_path = raw_db.with_name(raw_db.name + "-journal")
    if _is_reparse_link(wal_path) or _is_reparse_link(shm_path) or _is_reparse_link(journal_path):
        raise PermissionError("Refusing symlink or junction SQLite sidecar")
    suffix = "?mode=ro" if (wal_path.exists() or shm_path.exists() or journal_path.exists()) else "?mode=ro&immutable=1"
    import sqlite3
    from urllib.parse import quote

    posix_db = raw_db.resolve().as_posix()
    is_win_drive = len(posix_db) >= 3 and posix_db[0].isascii() and posix_db[0].isalpha() and posix_db[1:3] == ":/"
    file_uri = f"file:///{posix_db[:2]}{quote(posix_db[2:], safe='/')}" if is_win_drive else f"file://{quote(posix_db, safe='/')}"
    conn = sqlite3.connect(file_uri + suffix, uri=True, timeout=timeout)
    conn.row_factory = sqlite3.Row
    return conn


def _read_audit_snapshot_from_conn(conn: sqlite3.Connection) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Read audit_log rows and sqlite_sequence inside one consistent read snapshot."""
    tier_b_cols = ("timestamp", "task_id", "action", "agent", "verification_status", "payload_hash", "previous_hash")
    conn.execute("BEGIN;")
    try:
        cur = conn.cursor()
        master = cur.execute("SELECT type, sql FROM sqlite_master WHERE name='audit_log'").fetchone()
        if not master or master["type"] != "table" or "VIRTUAL TABLE" in (master["sql"] or "").upper():
            return ("audit_log table does not exist" if not master else "audit_log must be a base table"), None
        cols = {r["name"] for r in cur.execute("PRAGMA table_info(audit_log)").fetchall()}
        hash_col = "entry_hash" if "entry_hash" in cols else "hash"
        is_tier_b = bool({c.lower() for c in cols} & TIER_B_AUDIT_MARKERS)
        required = {"id", hash_col, *(tier_b_cols if is_tier_b else ("previous_hash",))}
        if (is_tier_b and hash_col != "entry_hash") or not required.issubset(cols):
            return "audit_log schema invalid", None
        rows = [dict(r) for r in cur.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()]
        has_seq = cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'").fetchone()
        seq_vals = [r["seq"] for r in cur.execute("SELECT seq FROM sqlite_sequence WHERE name='audit_log'").fetchall()] if has_seq else []
        return None, {"master_sql": master["sql"] or "", "hash_col": hash_col, "is_tier_b": is_tier_b, "rows": rows, "seq_vals": seq_vals}
    finally:
        if conn.in_transaction:
            conn.rollback()


def read_audit_snapshot_readonly(rig_dir: Path) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Open audit.db strictly read-only and read one consistent snapshot."""
    raw_rig = Path(rig_dir)
    conn = open_sqlite_readonly(raw_rig / "audit.db", raw_rig, timeout=2.0)
    try:
        return _read_audit_snapshot_from_conn(conn)
    finally:
        conn.close()


def _verify_tier_b_audit_row(row: Mapping[str, Any], current_hash: Any) -> Optional[str]:
    tier_b_cols = ("timestamp", "task_id", "action", "agent", "verification_status", "payload_hash", "previous_hash")
    if not all(isinstance(row.get(c), str) for c in tier_b_cols):
        return f"Invalid Tier B header column type at ID {row['id']}"
    if not _is_canonical_utc_iso(row["timestamp"]):
        return f"Invalid Tier B timestamp at ID {row['id']}"
    header_err = _validate_audit_header_fields(row["task_id"], row["action"], row["agent"], row["verification_status"])
    if header_err is not None:
        return f"Invalid Tier B header at ID {row['id']}: {header_err}"
    raw_header = (
        f"{row['timestamp']}:{row['task_id']}:{row['action']}:"
        f"{row['agent']}:{row['verification_status']}:{row['payload_hash']}:{row['previous_hash']}"
    )
    calculated_hash = hashlib.sha256(raw_header.encode("utf-8")).hexdigest()
    if calculated_hash != current_hash:
        return f"Hash mismatch at ID {row['id']}: calculated {calculated_hash}, stored {current_hash}"
    if not isinstance(row.get("payload_hash"), str) or not SHA256_HEX_PATTERN.fullmatch(row["payload_hash"]):
        return f"Invalid payload_hash format at ID {row['id']}"
    return None


def _verify_audit_row_link(
    idx: int,
    row: Mapping[str, Any],
    prev_hash: Optional[str],
    ctx: Tuple[str, bool, Tuple[Any, ...]],
) -> Optional[str]:
    hash_col, is_tier_b, allowed_genesis = ctx
    if isinstance(row.get("id"), bool) or not isinstance(row.get("id"), int) or row.get("id") != idx + 1:
        return f"Non-contiguous audit ID: expected {idx + 1}, got {row.get('id')!r}"
    current_hash = row.get(hash_col)
    previous_hash = row.get("previous_hash")
    if idx == 0:
        if previous_hash not in allowed_genesis:
            return f"Hash break at genesis ID {row['id']}: expected genesis, got {previous_hash}"
    elif not isinstance(previous_hash, str) or not SHA256_HEX_PATTERN.fullmatch(previous_hash):
        return f"Invalid previous_hash format at ID {row['id']}"
    elif previous_hash != prev_hash:
        return f"Hash break at ID {row['id']}: expected previous {prev_hash}, got {previous_hash}"
    if is_tier_b and (err := _verify_tier_b_audit_row(row, current_hash)) is not None:
        return err
    if not isinstance(current_hash, str) or not SHA256_HEX_PATTERN.fullmatch(current_hash):
        return f"Invalid hash format at ID {row['id']}"
    return None


def _verify_audit_snapshot_rows(snap: Mapping[str, Any]) -> Tuple[bool, str]:
    master_sql, hash_col, is_tier_b = snap["master_sql"], snap["hash_col"], snap["is_tier_b"]
    rows, seq_vals = snap["rows"], snap["seq_vals"]
    if len(seq_vals) > 1 or ("AUTOINCREMENT" in master_sql.upper() and rows and not seq_vals):
        return False, "Audit sequence metadata corrupted"
    if seq_vals and (isinstance(seq_vals[0], bool) or not isinstance(seq_vals[0], int) or seq_vals[0] < 1 or seq_vals[0] != len(rows)):
        return False, f"Invalid or tampered audit sequence: seq={seq_vals[0]!r}, rows={len(rows)}"
    if not rows:
        return True, "Audit log is empty"
    ctx: Tuple[str, bool, Tuple[Any, ...]] = (hash_col, is_tier_b, (GENESIS_HASH,) if is_tier_b else (GENESIS_HASH, None, ""))
    prev_hash: Optional[str] = None
    for i, row in enumerate(rows):
        if (err := _verify_audit_row_link(i, row, prev_hash, ctx)) is not None:
            return False, err
        prev_hash = row.get(hash_col)
    return True, f"Verified {len(rows)} audit entries with intact hash chain"


def _build_audit_detailed_from_snapshot(
    snap: Optional[Mapping[str, Any]],
    min_entries: Optional[int],
    chain_ok: bool,
    msg: str,
) -> Dict[str, Any]:
    entries = 0
    merkle_root = GENESIS_HASH
    if chain_ok and snap is not None:
        hcol = snap["hash_col"]
        hashes = [str(r[hcol]) for r in snap["rows"]]
        entries = len(hashes)
        merkle_root = compute_audit_merkle_root(hashes)
    if min_entries is None:
        return {"ok": chain_ok, "entries": entries, "merkle_root": merkle_root, "message": msg}
    min_ok = bool(chain_ok and entries >= min_entries)
    if chain_ok and not min_ok:
        msg = f"Audit entry count {entries} is below --min-entries {min_entries} (possible tail-truncation or rollback)"
    return {
        "ok": min_ok,
        "chain_ok": chain_ok,
        "entries": entries,
        "min_entries": min_entries,
        "min_entries_ok": min_ok,
        "merkle_root": merkle_root,
        "message": msg,
    }


def _sanitize_audit_label(raw: Any) -> str:
    s = "".join(ch for ch in str(raw) if ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127)
    return s[:64] if s else "<redacted>"


def _safe_iso_ts(raw: Any) -> Optional[str]:
    s = str(raw).strip() if raw is not None else ""
    return s if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})", s) else None


def _aggregate_audit_rows(
    rows: Sequence[Any],
    top_n: int,
) -> Tuple[Optional[str], Optional[str], Dict[str, int], List[Dict[str, Any]]]:
    action_counts: Dict[str, int] = {}
    status_counts: Dict[str, int] = {}
    first_ts: Optional[str] = None
    last_ts: Optional[str] = None
    for r in rows:
        ts = _safe_iso_ts(r["timestamp"] if "timestamp" in r.keys() else None)
        if ts is not None:
            first_ts = ts if first_ts is None else first_ts
            last_ts = ts
        act = _sanitize_audit_label(r["action"] if "action" in r.keys() else "")
        action_counts[act] = action_counts.get(act, 0) + 1
        st_val = _sanitize_audit_label(r["verification_status"] if "verification_status" in r.keys() else "")
        status_counts[st_val] = status_counts.get(st_val, 0) + 1
    top_actions = [
        {"action": k, "count": v}
        for k, v in sorted(action_counts.items(), key=lambda pair: (-pair[1], pair[0]))[: max(0, top_n)]
    ]
    return first_ts, last_ts, dict(sorted(status_counts.items())), top_actions


def is_audit_chain_monkeypatched() -> bool:
    """Return True when StigmeRigDB audit read/verify hooks are monkeypatched."""
    db_mod = sys.modules.get("stigmerig.db")
    if db_mod is None:
        return False
    cls = getattr(db_mod, "StigmeRigDB", None)
    base_verify = getattr(db_mod, "_BASE_VERIFY_AUDIT_CHAIN", None)
    base_conn = getattr(db_mod, "_BASE_GET_AUDIT_CONN", None)
    base_snap = getattr(db_mod, "_BASE_READ_AUDIT_SNAPSHOT", None)
    if cls is None:
        return False
    if base_verify is not None and cls.verify_audit_chain is not base_verify:
        return True
    if base_conn is not None and cls.get_audit_conn is not base_conn:
        return True
    return base_snap is not None and cls._read_audit_snapshot is not base_snap


def verify_audit_snapshot_readonly(
    rig_dir: Path,
    *,
    use_cache: bool = True,
) -> Tuple[Optional[Dict[str, Any]], bool, str]:
    """Read and verify audit.db strictly read-only, reusing audit_read_cache when active."""
    raw_rig = Path(rig_dir)
    apath = raw_rig / "audit.db"
    if _is_reparse_link(raw_rig) or _is_reparse_link(apath):
        return None, False, "audit.db or rig dir is a symlink/junction"
    if not apath.is_file():
        return None, False, "audit.db does not exist"
    cache = _AUDIT_READ_CACHE.get() if use_cache else None
    key = os.path.normcase(str(raw_rig.resolve())) if cache is not None else ""
    if cache is not None and key in cache:
        return cache[key]
    import sqlite3

    try:
        err, snap = read_audit_snapshot_readonly(raw_rig)
    except PermissionError:
        return None, False, "audit.db or rig dir is a symlink/junction"
    except FileNotFoundError:
        return None, False, "audit.db does not exist"
    except (sqlite3.DatabaseError, OSError) as exc:
        result: Tuple[Optional[Dict[str, Any]], bool, str] = (None, False, f"audit.db database error: {type(exc).__name__}")
    else:
        if err is not None or snap is None:
            result = (None, False, err or "audit_log schema invalid")
        else:
            chain_ok, msg = _verify_audit_snapshot_rows(snap)
            result = (snap, chain_ok, msg)
    if cache is not None:
        cache[key] = result
    return result


def verify_audit_prefix_readonly(rig_dir: Path, prefix_entries: int) -> Dict[str, Any]:
    """Verify live audit.db hash chain and return head/Merkle root at exact entry prefix length."""
    if isinstance(prefix_entries, bool) or not isinstance(prefix_entries, int) or prefix_entries < 0:
        return {"ok": False, "entries": 0, "live_entries": 0, "head_hash": "", "merkle_root": "", "message": "Invalid prefix_entries"}
    snap, chain_ok, msg = verify_audit_snapshot_readonly(rig_dir, use_cache=False)
    if not chain_ok or snap is None:
        return {"ok": False, "entries": 0, "live_entries": 0, "head_hash": "", "merkle_root": "", "message": msg}
    rows = snap["rows"]
    live_entries = len(rows)
    if live_entries < prefix_entries:
        return {
            "ok": False, "entries": prefix_entries, "live_entries": live_entries,
            "head_hash": "", "merkle_root": "", "message": f"Live audit.db shrank ({live_entries} < {prefix_entries})",
        }
    if prefix_entries == 0:
        return {
            "ok": True, "entries": 0, "live_entries": live_entries,
            "head_hash": GENESIS_HASH, "merkle_root": GENESIS_HASH, "message": "Empty prefix verified",
        }
    hcol = snap["hash_col"]
    prefix_hashes = [str(r[hcol]) for r in rows[:prefix_entries]]
    return {
        "ok": True, "entries": prefix_entries, "live_entries": live_entries,
        "head_hash": prefix_hashes[-1], "merkle_root": compute_audit_merkle_root(prefix_hashes),
        "message": f"Verified prefix of {prefix_entries} audit entries",
    }


def _read_budget_rig_dict(raw_rig: Path, *, fail_closed: bool) -> Optional[Dict[str, Any]]:
    cfg_path = raw_rig / "rig.json"
    if fail_closed and (_is_reparse_link(raw_rig) or _is_reparse_link(cfg_path)):
        raise PermissionError("rig.json or rig dir is a symlink/junction")
    if not cfg_path.is_file():
        if fail_closed:
            try:
                if not stat.S_ISREG(os.lstat(cfg_path).st_mode):
                    raise ValueError("rig.json is not a regular file")
            except FileNotFoundError:
                return None
        return None
    text = _read_regular_nonlink_text(cfg_path, raw_rig)
    if text is None:
        if fail_closed:
            raise ValueError("rig.json unreadable, oversized, or invalid UTF-8")
        return None
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        if fail_closed:
            raise ValueError(f"Invalid rig.json JSON: {exc}") from exc
        return None
    if not isinstance(raw, dict):
        if fail_closed:
            raise ValueError("rig.json root must be a JSON object")
        return None
    return raw


def load_budget_envelope(rig_dir: Path, *, fail_closed: bool = False) -> Optional[Any]:
    """Load optional budgets envelope from rig.json (returns None when absent)."""
    raw = _read_budget_rig_dict(Path(rig_dir), fail_closed=fail_closed)
    if raw is None or "budgets" not in raw or raw["budgets"] is None:
        return None
    b = raw["budgets"]
    if not isinstance(b, dict):
        raise ValueError("rig.json 'budgets' must be a JSON object")
    from stigmerig.rules import BudgetEnvelope, _is_finite_number

    warn_raw = 0.80 if b.get("warn_ratio") is None else b["warn_ratio"]
    if not _is_finite_number(warn_raw):
        raise ValueError("rig.json 'budgets.warn_ratio' must be a finite number")
    return BudgetEnvelope(
        max_tokens=b.get("max_tokens"),
        max_usd=b.get("max_usd"),
        warn_ratio=float(warn_raw),
    )


def _zero_resource_meter(budget_status: str) -> Dict[str, Any]:
    return {
        "total_tokens": 0,
        "cache_hit_ratio": None,
        "cost_usd": 0.0,
        "duration_ms": 0,
        "budget_status": budget_status,
    }


def _resolve_meter_budget_status(rig_dir: Path, total_tokens: int, cost_usd: float) -> str:
    try:
        envelope = load_budget_envelope(rig_dir, fail_closed=True)
    except (OSError, ValueError):
        return "error"
    if envelope is None:
        return "unconfigured"
    from stigmerig.rules import evaluate_budget_envelope

    return str(evaluate_budget_envelope(total_tokens, cost_usd, envelope).status)


def query_resource_meter_ro(rig_dir: Path) -> Dict[str, Any]:
    """Read-only stateless rollup of task_usage and budget status (zero stigmerig.db import)."""
    import sqlite3

    target_rig = Path(rig_dir)
    queue_path = target_rig / "queue.db"
    if not queue_path.is_file():
        return _zero_resource_meter("unconfigured")
    sql = (
        "SELECT COALESCE(SUM(tokens_in), 0), COALESCE(SUM(tokens_out), 0), "
        "COALESCE(SUM(cost_usd), 0.0), COALESCE(SUM(duration_ms), 0) FROM task_usage"
    )
    try:
        conn = sqlite3.connect(f"{queue_path.resolve().as_uri()}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute(sql).fetchone()
        finally:
            conn.close()
    except sqlite3.OperationalError as exc:
        return _zero_resource_meter("unconfigured" if "no such table" in str(exc).lower() else "error")
    except (OSError, sqlite3.Error):
        return _zero_resource_meter("error")
    t_in, t_out, cost, dur = row if row is not None else (0, 0, 0.0, 0)
    total_tokens = int(t_in or 0) + int(t_out or 0)
    cost_usd = round(float(cost or 0.0), 6)
    duration_ms = int(dur or 0)
    return {
        "total_tokens": total_tokens,
        "cache_hit_ratio": None,
        "cost_usd": cost_usd,
        "duration_ms": duration_ms,
        "budget_status": _resolve_meter_budget_status(target_rig, total_tokens, cost_usd),
    }


POLICY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "solo": {"enforce_code_health": True},
    "team": {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
    },
    "enterprise": {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    },
}


def build_profile_rig_patch(profile: str) -> Dict[str, Any]:
    """Return additive rig.json policy defaults for solo, team, or enterprise profiles."""
    import copy

    key = str(profile or "").strip().lower()
    if key in POLICY_TEMPLATES:
        return copy.deepcopy(POLICY_TEMPLATES[key])
    raise ValueError(f"Unknown profile {profile!r}; expected one of: solo, team, enterprise")


def merge_rig_profile_dict(existing: Mapping[str, Any], profile: str) -> Dict[str, Any]:
    """Pure additive merge of a progressive profile patch onto an existing rig.json mapping."""
    import copy

    patch = build_profile_rig_patch(profile)
    out = copy.deepcopy(dict(existing))
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            merged_sub = copy.deepcopy(v)
            merged_sub.update(out[k])
            out[k] = merged_sub
        elif k not in out or k == "enforce_code_health":
            out[k] = copy.deepcopy(v)
    return out


def _replace_with_windows_retry(tmp_name: str, path: Path) -> None:
    """Replace destination path, retrying transient Windows sharing/access locks."""
    import time

    for attempt in range(8):
        try:
            os.replace(tmp_name, path)
            return
        except PermissionError:
            if os.name != "nt" or attempt == 7:
                raise
            time.sleep(0.01 * (attempt + 1))


def atomic_write_text(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via sibling temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_link(path.parent) or _is_reparse_link(path):
        raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
    import tempfile

    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        if _is_reparse_link(path.parent) or _is_reparse_link(path):
            raise ValueError(f"Refusing symlink or junction for atomic write: {path}")
        _replace_with_windows_retry(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _read_rig_json_strict(rig_dir: Path) -> Optional[Dict[str, Any]]:
    """Read rig.json strictly; return None only when absent, raise ValueError on any safety/parse defect."""
    cfg_path = rig_dir / "rig.json"
    if _has_rig_reparse_link(rig_dir) or _is_reparse_link(cfg_path):
        raise ValueError(f"Refusing symlink or junction for rig.json: {cfg_path}")
    try:
        st = os.lstat(cfg_path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"Unreadable rig.json: {cfg_path}") from exc
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise ValueError(f"rig.json is not a regular file: {cfg_path}")
    raw_text = _read_regular_nonlink_text(cfg_path, rig_dir, max_bytes=_MAX_RIG_JSON_BYTES)
    if raw_text is None:
        raise ValueError(f"Unreadable, oversized, or invalid UTF-8 rig.json: {cfg_path}")
    try:
        loaded = json.loads(raw_text)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid or deeply nested rig.json: {cfg_path}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"rig.json root must be a JSON object: {cfg_path}")
    return loaded


def apply_rig_profile(rig_dir: Path, profile: str) -> Dict[str, Any]:
    """Idempotently and atomically merge a progressive profile patch into <rig_dir>/rig.json."""
    cfg_path = rig_dir / "rig.json"
    existing = _read_rig_json_strict(rig_dir) or {}
    try:
        merged = merge_rig_profile_dict(existing, profile)
        payload = json.dumps(merged, indent=2) + "\n"
    except RecursionError as exc:
        raise ValueError(f"Invalid deeply nested rig.json: {cfg_path}") from exc
    atomic_write_text(cfg_path, payload)
    return merged


def load_require_distinct_model_family(rig_dir: Path) -> bool:
    """Read optional opt-in require_distinct_model_family boolean from rig.json (fail-closed)."""
    raw = _read_rig_json_strict(rig_dir)
    if raw is None:
        return False
    val = raw.get("require_distinct_model_family", False)
    if not isinstance(val, bool):
        raise ValueError("rig.json 'require_distinct_model_family' must be a boolean")
    return val


