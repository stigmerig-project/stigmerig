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

__all__ = [
    "DEFAULT_RIG_JSON_TEMPLATE",
    "GENESIS_HASH",
    "POLICY_TEMPLATES",
    "VERIFY_ONLY_ARCHETYPES",
]
