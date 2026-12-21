"""Pure stdlib work-rules, receipt, tripwire, and escalation domain validators."""

from __future__ import annotations

from dataclasses import dataclass
import datetime
import fnmatch
import math
import re
import unicodedata
from typing import Any, Mapping, Optional, Sequence

SCHEMA_VERSION: int = 1
CLOSURE_REASONS: tuple[str, ...] = (
    "no-follow-on",
    "handed_off_to",
    "superseded",
    "denied",
    "canceled",
    "escalation",
)
_VALID_PRINCIPAL_KINDS = frozenset({"human", "team", "agent"})
_GATE_BOOL_KEYS: tuple[str, ...] = ("secrets", "traps", "health_diff", "test_lock")
_MAX_TRADEOFFS = 3
_DEFAULT_EXPIRES_DAYS = 60
_DEFAULT_MAX_FAN_IN = 5


@dataclass(frozen=True)
class ClosureReceipt:
    """Typed completion or review rationale and verification proof bundle."""

    summary: Optional[str] = None
    tradeoffs: Sequence[str] = ()
    closure_reason: Optional[str] = None
    gate_receipt: Optional[Mapping[str, Any]] = None
    evidence_paths: Sequence[str] = ()
    is_human_gated: bool = False


@dataclass(frozen=True)
class ReceiptValidationResult:
    """Explicit validation verdict for a ClosureReceipt."""

    ok: bool
    schema_version: int
    normalized_tradeoffs: tuple[str, ...]
    closure_reason: Optional[str]
    error: Optional[str] = None


@dataclass(frozen=True)
class EscalationQuery:
    """Inputs evaluated to determine escalation band for a target scope."""

    scope_path: str
    task_tags: Sequence[str] = ()
    decision_class: str = "general"
    current_fan_in: int = 0
    codeowners_rules: Sequence[tuple[str, tuple[str, ...]]] = ()


@dataclass(frozen=True)
class TripwireSignals:
    """Deterministic signals evaluated by evaluate_pushback_tripwires."""

    blast_radius_count: int = 0
    has_cycles: bool = False
    recent_churn_files: Sequence[str] = ()
    contradicts_active_task: bool = False
    high_friction_without_checkpoint: bool = False
    new_subsystem: bool = False


@dataclass(frozen=True)
class PushbackVerdict:
    """Deterministic verdict returned by evaluate_pushback_tripwires."""

    schema_version: int
    triggered: bool
    tripwires: tuple[str, ...]
    recommended_action: str


@dataclass(frozen=True)
class TaskCompletionRequest:
    """Typed request payload for StigmeRigDB.complete_task."""

    task_id: str
    agent: str
    summary: Optional[str] = None
    evidence_paths: Sequence[str] = ()
    follow_ups: Sequence[str] = ()
    friction: Optional[str] = None
    rework_rounds: int = 0
    tokens_in: Optional[int] = None
    tokens_out: Optional[int] = None
    cost_usd: Optional[float] = None
    duration_ms: Optional[int] = None
    closure_reason: Optional[str] = None
    gate_receipt: Optional[Mapping[str, Any]] = None


@dataclass(frozen=True)
class ReviewSubmission:
    """Typed request payload for StigmeRigDB.submit_for_review."""

    task_id: str
    agent: str
    summary: str
    evidence_paths: Sequence[str] = ()
    tradeoff: Sequence[str] = ()
    lock_tests: bool = False
    model: Optional[str] = None
    friction: Optional[str] = None
    tokens_in: Optional[int] = None
    tokens_out: Optional[int] = None


@dataclass(frozen=True)
class ApproveReviewRequest:
    """Typed request payload for StigmeRigDB.approve_review."""

    task_id: str
    verifier: str
    note: Optional[str] = None
    evidence_paths: Sequence[str] = ()
    model: Optional[str] = None
    approve_health_waiver: bool = False
    friction: Optional[str] = None


def normalize_principal(raw: str, default_kind: str = "human") -> str:
    """Normalize a principal identifier to <kind>:<id> (human, team, or agent)."""
    if default_kind not in _VALID_PRINCIPAL_KINDS:
        raise ValueError(f"Unsupported default principal kind: {default_kind!r}")
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("Principal identifier cannot be blank")
    if ":" not in cleaned:
        return f"{default_kind}:{cleaned}"
    kind, _, ident = cleaned.partition(":")
    norm_kind = kind.strip().lower()
    norm_ident = ident.strip()
    if norm_kind not in _VALID_PRINCIPAL_KINDS or not norm_ident:
        raise ValueError(f"Invalid principal format: {raw!r}")
    return f"{norm_kind}:{norm_ident}"


def _extract_remote_repo_path(remote_url: str) -> str:
    """Strip scheme, credentials, host, and .git suffix from a remote URL."""
    no_scheme = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", remote_url.strip())
    no_creds = re.sub(r"^[^/@]+@", "", no_scheme)
    sep = ":" if (":" in no_creds and "/" in no_creds and no_creds.index(":") < no_creds.index("/")) else "/"
    _, _, path_part = no_creds.partition(sep)
    cleaned = path_part.strip().strip("/")
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def sanitize_repo_id(
    remote_url: Optional[str],
    fallback_dir_name: str,
    override: Optional[str] = None,
) -> str:
    """Derive a credential-free org/repo label from remote URL or directory name."""
    if override is not None and str(override).strip():
        clean_ovr = str(override).strip()
        if not clean_ovr.isprintable() or len(clean_ovr) > 128:
            raise ValueError("repo_id override must be printable and <= 128 chars")
        return clean_ovr
    fallback = str(fallback_dir_name or "workspace").strip() or "workspace"
    raw = str(remote_url or "").strip()
    if not raw:
        return fallback
    parts = [p for p in _extract_remote_repo_path(raw).split("/") if p]
    if len(parts) >= 2:
        return "/".join(parts[-2:])
    return parts[0] if parts else fallback


def _normalize_codeowner_token(token: str) -> Optional[str]:
    cleaned = token.strip()
    if not cleaned or cleaned.startswith("#"):
        return None
    if cleaned.startswith("@"):
        handle = cleaned[1:]
        if not handle:
            return None
        return f"team:{handle}" if "/" in handle else f"human:{handle}"
    if "@" in cleaned:
        return f"human:{cleaned}"
    return normalize_principal(cleaned)


def parse_codeowners(text: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Parse GitHub-style CODEOWNERS lines into (pattern, normalized_owners) pairs."""
    parsed: list[tuple[str, tuple[str, ...]]] = []
    for raw_line in str(text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 2:
            continue
        owners = tuple(
            norm
            for tok in tokens[1:]
            if (norm := _normalize_codeowner_token(tok)) is not None
        )
        if owners:
            parsed.append((tokens[0], owners))
    return tuple(parsed)


def match_scope_glob(scope_path: str, pattern: str) -> bool:
    """Match a POSIX path against a glob pattern using segment/fnmatch semantics."""
    norm_path = str(scope_path or "").strip().replace("\\", "/").lstrip("./").strip("/")
    norm_pat = str(pattern or "").strip().replace("\\", "/").lstrip("./").strip("/")
    if not norm_path or not norm_pat:
        return False
    if norm_pat in ("*", "**"):
        return True
    if "/" not in norm_pat:
        return fnmatch.fnmatchcase(norm_path.rsplit("/", 1)[-1], norm_pat)
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].strip("/")
        return norm_path == prefix or norm_path.startswith(prefix + "/")
    return fnmatch.fnmatchcase(norm_path, norm_pat)


def match_codeowners(
    scope_path: str,
    rules_list: Sequence[tuple[str, tuple[str, ...]]],
) -> tuple[str, ...]:
    """Return owning principals for scope_path using GitHub last-match-wins precedence."""
    matched: tuple[str, ...] = ()
    for pattern, owners in rules_list:
        if match_scope_glob(scope_path, pattern):
            matched = tuple(owners)
    return matched


def _validate_gate_receipt_flags(gate_receipt: Optional[Mapping[str, Any]]) -> Optional[str]:
    if gate_receipt is None:
        return None
    if not isinstance(gate_receipt, Mapping):
        return "gate_receipt must be a mapping"
    for key in _GATE_BOOL_KEYS:
        if key in gate_receipt and not isinstance(gate_receipt[key], bool):
            return f"gate_receipt[{key!r}] must be a boolean"
    return None


def validate_closure_receipt(status: str, receipt: ClosureReceipt) -> ReceiptValidationResult:
    """Validate closure rationale and evidence with zero friction on routine tasks."""
    norm_status = str(status or "").strip().lower()
    reason = str(receipt.closure_reason).strip() if receipt.closure_reason is not None else None
    if reason is not None and reason not in CLOSURE_REASONS:
        return ReceiptValidationResult(False, SCHEMA_VERSION, (), reason, f"Invalid closure_reason: {reason!r}")

    tradeoffs = tuple(str(t).strip() for t in receipt.tradeoffs if str(t).strip())
    if len(tradeoffs) > _MAX_TRADEOFFS:
        return ReceiptValidationResult(False, SCHEMA_VERSION, tradeoffs, reason, "At most 3 tradeoffs allowed")

    if gate_err := _validate_gate_receipt_flags(receipt.gate_receipt):
        return ReceiptValidationResult(False, SCHEMA_VERSION, tradeoffs, reason, gate_err)

    summary = str(receipt.summary or "").strip()
    evidence = tuple(str(p).strip() for p in receipt.evidence_paths if str(p).strip())
    gated = bool(receipt.is_human_gated or norm_status == "human_hold")
    if gated:
        if not summary:
            return ReceiptValidationResult(False, SCHEMA_VERSION, tradeoffs, reason, "Human-gated tasks require non-empty summary")
        if not tradeoffs:
            return ReceiptValidationResult(False, SCHEMA_VERSION, tradeoffs, reason, "Human-gated tasks require >= 1 tradeoff or 'none'")
        if not evidence:
            return ReceiptValidationResult(False, SCHEMA_VERSION, tradeoffs, reason, "Human-gated tasks require >= 1 evidence path")

    return ReceiptValidationResult(True, SCHEMA_VERSION, tradeoffs, reason, None)


def classify_wait_state(
    status: str,
    tags: Sequence[str],
    blocked_on_human: bool = False,
    prompt_waiting: bool = False,
) -> str:
    """Derive waiting_human vs stalled without persisting waiting_human in SQLite."""
    norm_status = str(status or "").strip().lower()
    norm_tags = {str(t).strip().lower() for t in tags if str(t).strip()}
    if norm_status in ("human_hold", "waiting_human"):
        return "waiting_human"
    if norm_status == "blocked" and ("human-hold" in norm_tags or blocked_on_human or prompt_waiting):
        return "waiting_human"
    if norm_status == "blocked":
        return "stalled"
    return norm_status or "todo"


def evaluate_pushback_tripwires(signals: TripwireSignals) -> PushbackVerdict:
    """Evaluate the 4 deterministic pushback tripwires into a structured verdict."""
    fired: list[str] = []
    if signals.has_cycles or signals.blast_radius_count >= 5:
        fired.append("blast_radius_jump")
    if any(str(p).strip() for p in signals.recent_churn_files) or signals.contradicts_active_task:
        fired.append("recent_churn_reversal")
    if signals.high_friction_without_checkpoint:
        fired.append("uncheckpointed_high_friction")
    if signals.new_subsystem:
        fired.append("new_subsystem_flag")

    if not fired:
        return PushbackVerdict(SCHEMA_VERSION, False, (), "proceed")
    if "uncheckpointed_high_friction" in fired:
        action = "checkpoint_first"
    elif len(fired) >= 2 or "new_subsystem_flag" in fired:
        action = "shrink_scope"
    else:
        action = "confirm_or_park"
    return PushbackVerdict(SCHEMA_VERSION, True, tuple(fired), action)


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime.datetime]:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=datetime.timezone.utc)


def _principal_matches_owners(
    principal: str,
    owners: Sequence[str],
    team_members: Mapping[str, Sequence[str]],
) -> bool:
    if not owners:
        return True
    if principal in owners:
        return True
    for owner in owners:
        members = team_members.get(owner, ())
        if principal in members:
            return True
    return False


def _latest_matching_precedent(
    scope_path: str,
    decision_class: str,
    precedents: Sequence[Mapping[str, Any]],
) -> Optional[Mapping[str, Any]]:
    matched = [
        p
        for p in precedents
        if match_scope_glob(scope_path, str(p.get("scope_glob") or ""))
        and str(p.get("decision_class") or "general") in (decision_class, "*", "general")
    ]
    if not matched:
        return None
    epoch_min = datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    matched.sort(key=lambda p: _parse_iso_utc(p.get("created_at")) or epoch_min)
    return matched[-1]


def _is_delegation_valid(
    latest: Mapping[str, Any],
    owners: Sequence[str],
    effective_policy: Mapping[str, Any],
) -> bool:
    if str(latest.get("disposition") or "") != "approve_and_delegate_scope":
        return False
    now_dt = _parse_iso_utc(str(effective_policy.get("now_iso") or "")) or datetime.datetime.now(datetime.timezone.utc)
    exp_dt = _parse_iso_utc(latest.get("expires_at"))
    if exp_dt is None:
        created_dt = _parse_iso_utc(latest.get("created_at"))
        days = int(effective_policy.get("default_expires_days", _DEFAULT_EXPIRES_DAYS))
        exp_dt = (created_dt + datetime.timedelta(days=days)) if created_dt else None
    if exp_dt is None or exp_dt <= now_dt:
        return False
    principal = str(latest.get("principal") or "")
    team_members = effective_policy.get("team_members") or {}
    return _principal_matches_owners(principal, owners, team_members)


def resolve_escalation_band(
    query: EscalationQuery,
    effective_policy: Mapping[str, Any],
    precedents: Sequence[Mapping[str, Any]],
) -> str:
    """Resolve immutable_floor, delegated_auto, or ask_human monotonically."""
    tags = {str(t).strip().lower() for t in query.task_tags if str(t).strip()}
    imm_tags = {str(t).strip().lower() for t in (effective_policy.get("immutable_tags") or ())}
    if tags & imm_tags:
        return "immutable_floor"
    if any(match_scope_glob(query.scope_path, g) for g in (effective_policy.get("immutable_globs") or ())):
        return "immutable_floor"

    max_fan_in = int(effective_policy.get("max_delegated_fan_in", _DEFAULT_MAX_FAN_IN))
    if query.current_fan_in > max_fan_in:
        return "ask_human"
    if any(match_scope_glob(query.scope_path, g) for g in (effective_policy.get("always_ask_globs") or ())):
        return "ask_human"

    latest = _latest_matching_precedent(query.scope_path, query.decision_class, precedents)
    if latest is None:
        return "ask_human"
    if str(latest.get("disposition") or "") in ("reject_always_ask", "rollback"):
        return "ask_human"
    owners = match_codeowners(query.scope_path, query.codeowners_rules)
    return "delegated_auto" if _is_delegation_valid(latest, owners, effective_policy) else "ask_human"


@dataclass(frozen=True)
class BudgetEnvelope:
    """Optional token and USD cost budget limits with warning downgrade ratio."""

    max_tokens: Optional[int] = None
    max_usd: Optional[float] = None
    warn_ratio: float = 0.80


@dataclass(frozen=True)
class BudgetVerdict:
    """Deterministic budget gate verdict for autonomous agent sessions."""

    status: str
    recommended_action: str
    token_ratio: float
    cost_ratio: float
    reason: str


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


def _validate_budget_inputs(spent_tokens: int, spent_usd: float, envelope: BudgetEnvelope) -> None:
    if isinstance(spent_tokens, bool) or not isinstance(spent_tokens, int) or spent_tokens < 0:
        raise ValueError("spent_tokens must be a non-negative integer")
    if not _is_finite_number(spent_usd) or spent_usd < 0:
        raise ValueError("spent_usd must be a finite non-negative number")
    if not _is_finite_number(envelope.warn_ratio) or not (0.0 < envelope.warn_ratio < 1.0):
        raise ValueError("envelope.warn_ratio must be strictly between 0.0 and 1.0")
    if envelope.max_tokens is not None and (isinstance(envelope.max_tokens, bool) or not isinstance(envelope.max_tokens, int) or envelope.max_tokens <= 0):
        raise ValueError("envelope.max_tokens must be a positive integer")
    if envelope.max_usd is not None and (not _is_finite_number(envelope.max_usd) or envelope.max_usd <= 0):
        raise ValueError("envelope.max_usd must be a finite positive number")


def evaluate_budget_envelope(spent_tokens: int, spent_usd: float, envelope: BudgetEnvelope) -> BudgetVerdict:
    """Evaluate token and USD spend against a BudgetEnvelope (warn -> downgrade, >=1.0 -> halt)."""
    _validate_budget_inputs(spent_tokens, spent_usd, envelope)
    token_ratio = round(spent_tokens / envelope.max_tokens, 4) if envelope.max_tokens is not None else 0.0
    cost_ratio = round(float(spent_usd) / float(envelope.max_usd), 4) if envelope.max_usd is not None else 0.0
    peak = max(token_ratio, cost_ratio)
    if peak >= 1.0:
        return BudgetVerdict(
            status="halt",
            recommended_action="halt_circuit_breaker",
            token_ratio=token_ratio,
            cost_ratio=cost_ratio,
            reason=f"Budget ceiling reached (peak_ratio={peak:.4f} >= 1.0)",
        )
    if peak >= envelope.warn_ratio:
        return BudgetVerdict(
            status="downgrade",
            recommended_action="downgrade_model",
            token_ratio=token_ratio,
            cost_ratio=cost_ratio,
            reason=f"Budget warning threshold reached (peak_ratio={peak:.4f} >= {envelope.warn_ratio:.2f})",
        )
    return BudgetVerdict(
        status="ok",
        recommended_action="proceed",
        token_ratio=token_ratio,
        cost_ratio=cost_ratio,
        reason="Spend within budget envelope",
    )


_ZERO_WIDTH_RE: re.Pattern[str] = re.compile(r"[\u200b\u200c\u200d\ufeff]+")
_MODEL_TOKEN_SPLIT_RE: re.Pattern[str] = re.compile(r"[\s\-_.]+")
_MODEL_FAMILY_ALIASES: Mapping[str, str] = {
    "case_a_l4_western_moe": "openai",
    "case-a-l4-western-moe": "openai",
}
_MODEL_FAMILY_TOKENS: tuple[tuple[str, frozenset[str]], ...] = (
    ("gemini", frozenset({"gemini"})),
    ("claude", frozenset({"claude", "opus", "sonnet", "haiku"})),
    ("openai", frozenset({"gpt", "o1", "o3", "o4", "codex", "chatgpt", "openai"})),
    ("qwen", frozenset({"qwen", "qwq"})),
    ("llama", frozenset({"llama"})),
    ("phi", frozenset({"phi"})),
    ("deepseek", frozenset({"deepseek"})),
    ("mistral", frozenset({"mistral", "mixtral", "codestral"})),
    ("gemma", frozenset({"gemma"})),
)


def classify_model_family(model_id: Optional[str]) -> str:
    """Map provider-prefixed model identifiers to a canonical model family or 'unknown'."""
    if not isinstance(model_id, str):
        return "unknown"
    nfkc = unicodedata.normalize("NFKC", model_id)
    cleaned = "".join(ch for ch in nfkc if unicodedata.category(ch) not in ("Cf", "Mn"))
    norm = _ZERO_WIDTH_RE.sub("", cleaned).strip().casefold()
    if not norm:
        return "unknown"
    if norm in _MODEL_FAMILY_ALIASES:
        return _MODEL_FAMILY_ALIASES[norm]
    segments = [seg for seg in re.split(r"[/:]", norm) if seg]
    for seg in reversed(segments):
        if seg in _MODEL_FAMILY_ALIASES:
            return _MODEL_FAMILY_ALIASES[seg]
        tokens = set(_MODEL_TOKEN_SPLIT_RE.split(seg))
        for family, keys in _MODEL_FAMILY_TOKENS:
            if any(tok in keys or (family != "phi" and any(tok.startswith(k) for k in keys if len(k) >= 3)) for tok in tokens):
                return family
    return "unknown"


def check_distinct_model_family(author_model: Optional[str], verifier_model: Optional[str]) -> tuple[bool, str]:
    """Fail closed when either model family is unknown or both resolve to the same family."""
    a_fam = classify_model_family(author_model)
    v_fam = classify_model_family(verifier_model)
    if a_fam == "unknown":
        return False, f"Author model family is unknown ({author_model!r}); distinct model family required"
    if v_fam == "unknown":
        return False, f"Verifier model family is unknown ({verifier_model!r}); distinct model family required"
    if a_fam == v_fam:
        return False, f"Cross-model independence violated: author ({a_fam}) and verifier ({v_fam}) share model family"
    return True, f"Distinct model families verified: {a_fam} vs {v_fam}"
