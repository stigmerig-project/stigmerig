"""Pure leaf module defining declarative solo-to-team policy tiers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Mapping, Optional

from stigmerig.db_helpers import open_sqlite_readonly

SUPPORTED_POLICY_TIERS: tuple[str, ...] = ("solo", "team")
DEFERRED_POLICY_TIERS: frozenset[str] = frozenset({"enterprise"})
REQUIRED_WORM_TRIGGERS: frozenset[str] = frozenset({
    "prevent_audit_delete",
    "prevent_audit_update",
    "verify_hash_chain",
    "enforce_contiguous_audit_id",
})
_MAX_HINT_CHARS = 160
_WHITESPACE_RE = re.compile(r"\s+")


def resolve_policy_tier(raw: Mapping[str, Any]) -> str:
    """Resolve effective policy tier, inferring 'solo' or 'team' for legacy rig.json."""
    explicit = raw.get("policy_tier")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        if norm in SUPPORTED_POLICY_TIERS:
            return norm
    allowed_teams = raw.get("allowed_teams")
    if isinstance(allowed_teams, list) and len(allowed_teams) > 0:
        return "team"
    mcp_cfg = raw.get("mcp")
    if isinstance(mcp_cfg, Mapping) and mcp_cfg.get("audit_rbac") is True:
        return "team"
    return "solo"


def validate_policy_tier_field(raw: Mapping[str, Any]) -> list[dict[str, str]]:
    """Validate optional policy_tier field in rig.json, failing closed on deferred values."""
    if "policy_tier" not in raw:
        return []
    val = raw.get("policy_tier")
    if isinstance(val, bool) or not isinstance(val, str):
        return [{
            "level": "FAIL",
            "code": "invalid_policy_tier",
            "field": "policy_tier",
            "message": "policy_tier must be 'solo' or 'team'.",
        }]
    norm = val.strip().lower()
    if norm in SUPPORTED_POLICY_TIERS:
        return []
    if norm in DEFERRED_POLICY_TIERS:
        return [{
            "level": "FAIL",
            "code": "deferred_policy_tier",
            "field": "policy_tier",
            "message": (
                f"policy_tier '{norm}' is deferred post-v1.0 (docs/ROADMAP_V1.md:55,102). "
                "Use 'solo' or 'team'."
            ),
        }]
    return [{
        "level": "FAIL",
        "code": "invalid_policy_tier",
        "field": "policy_tier",
        "message": f"Unsupported policy_tier '{val}'; expected 'solo' or 'team'.",
    }]


def format_solo_init_chunks(rig_dir: Path, icm_hint: Optional[str] = None) -> list[str]:
    """Return <= 3 concise Cowan working-memory lines for zero-knob solo init."""
    lines = [f"Initialized StigmeRig in {rig_dir} (policy_tier=solo, WORM+Airgap active)"]
    if icm_hint:
        collapsed = _WHITESPACE_RE.sub(" ", str(icm_hint)).strip()
        if collapsed:
            if len(collapsed) > _MAX_HINT_CHARS:
                collapsed = collapsed[: _MAX_HINT_CHARS - 3] + "..."
            lines.append(collapsed)
    lines.append("Next: stigmerig guide")
    return lines


def verify_worm_triggers_intact(rig_dir: Path) -> tuple[bool, list[str]]:
    """Read-only check confirming all 4 WORM triggers exist in audit.db when present."""
    audit_db = Path(rig_dir) / "audit.db"
    if not audit_db.exists():
        return True, []
    import sqlite3

    try:
        conn = open_sqlite_readonly(audit_db)
        try:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            ).fetchall()
        finally:
            conn.close()
    except (PermissionError, sqlite3.DatabaseError, OSError) as exc:
        return False, [f"unreadable_audit_db:{exc.__class__.__name__}"]
    present = {str(r[0]) for r in rows}
    missing = sorted(REQUIRED_WORM_TRIGGERS - present)
    if missing:
        return False, missing
    return True, []


def build_solo_tier_patch(existing: Mapping[str, Any]) -> dict[str, Any]:
    """Return non-destructive shallow copy setting policy_tier to 'solo'."""
    out = dict(existing)
    out["policy_tier"] = "solo"
    return out
