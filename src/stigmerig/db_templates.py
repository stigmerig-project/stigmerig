"""Pure Layer-0 static rig templates, policy defaults, and genesis constants."""

from __future__ import annotations

from typing import Any, Dict

from stigmerig import __version__

GENESIS_HASH: str = "0" * 64

VERIFY_ONLY_ARCHETYPES: frozenset[str] = frozenset({
    "unit_tester",
    "prose_auditor",
    "policy_gatekeeper",
    "topology_reader",
})

LAYER2_EXECUTION_CONTRACT_TITLE: str = "Execution Contract (Layer 2):"
LAYER2_EXECUTION_CONTRACT: tuple[str, str] = (
    "Run tools directly without pre-call narration; report passes, failures, and blockers neutrally with file or command citations.",
    "Verify inputs, references, and tests before editing; stay within task scope and escalate ambiguity instead of guessing.",
)


def format_execution_contract_block(lines: tuple[str, ...] | list[str]) -> str:
    """Render the Layer-2 execution contract title and bullet lines."""
    bullets = "\n".join(f"- {line}" for line in lines)
    return f"{LAYER2_EXECUTION_CONTRACT_TITLE}\n{bullets}"


def resolve_execution_contract(cfg_val: Any, *, for_scaffold: bool = False) -> tuple[str, ...] | None:
    """Resolve optional rig.json execution_contract value for claim output or task scaffolds."""
    if cfg_val is False or cfg_val == () or cfg_val == []:
        return None
    if cfg_val is None:
        return LAYER2_EXECUTION_CONTRACT if for_scaffold else None
    if cfg_val is True or cfg_val == "default":
        return LAYER2_EXECUTION_CONTRACT
    if isinstance(cfg_val, (tuple, list)):
        return tuple(str(item) for item in cfg_val)
    return None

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

POLICY_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "solo": {"enforce_code_health": True},
    "team": {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    },
    "enterprise": {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    },
}

__all__ = [
    "DEFAULT_RIG_JSON_TEMPLATE",
    "GENESIS_HASH",
    "LAYER2_EXECUTION_CONTRACT",
    "LAYER2_EXECUTION_CONTRACT_TITLE",
    "POLICY_TEMPLATES",
    "VERIFY_ONLY_ARCHETYPES",
    "format_execution_contract_block",
    "resolve_execution_contract",
]
