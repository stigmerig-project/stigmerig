"""Zero-dependency on-demand capability and rig policy guide for StigmeRig."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional

GUIDE_TOPICS: Dict[str, Dict[str, Any]] = {
    "init": {
        "summary": "Initialize state, AGENTS.md markers, and rig.json.",
        "commands": ["stigmerig init", "stigmerig init --check", "stigmerig init --sync-icm"],
        "flags": ["--path", "--no-icm", "--check", "--sync-icm", "--max-lines", "--max-tokens", "--skills-dir", "--max-skill-bytes"],
        "exit_codes": {"0": "Initialized or ICM check passed", "1": "Drift or budget breach"},
        "json_keys": [],
    },
    "guide": {
        "summary": "Emit L1 overview or topic L2/L3 reference.",
        "commands": ["stigmerig guide --tier L1", "stigmerig guide --topic <group>"],
        "flags": ["--tier", "--topic", "--json"],
        "exit_codes": {"0": "Guide rendered", "1": "Unknown topic or invalid rig.json"},
        "json_keys": ["tier", "topic", "commands", "policy"],
    },
    "install": {
        "summary": "Scan clients and install or sync skills.",
        "commands": ["stigmerig install", "stigmerig install --pack all --apply", "stigmerig install --check"],
        "flags": ["--pack", "--harness", "--scope", "--root", "--dry-run", "--apply", "--sync", "--check", "--uninstall", "--force", "--json"],
        "exit_codes": {"0": "Preview or operation succeeded", "1": "Drift, local modification, or unsafe path"},
        "json_keys": ["ok", "mode", "detected", "actions", "skills"],
    },
    "task": {
        "summary": "Create, list, claim, review, approve, or close tasks.",
        "commands": ["stigmerig task create", "stigmerig task list", "stigmerig task claim", "stigmerig task review", "stigmerig task approve", "stigmerig task done", "stigmerig task fail"],
        "flags": ["--id", "--title", "--archetype", "--agent", "--verifier", "--ttl", "--evidence", "--follow-up", "--friction", "--reason", "--json"],
        "exit_codes": {"0": "Transition committed", "1": "Lease, backpressure, self-approval, or friction error"},
        "json_keys": ["id", "status", "version", "next_workflow_step"],
    },
    "audit": {
        "summary": "Append and verify WORM SHA-256 audit chains.",
        "commands": ["stigmerig audit log", "stigmerig audit verify"],
        "flags": ["--task", "--action", "--agent", "--status", "--payload"],
        "exit_codes": {"0": "Audit recorded or chain valid", "1": "Tampered or broken chain"},
        "json_keys": [],
    },
    "board": {
        "summary": "Sync read-only Task_Board.md from SQLite queue.",
        "commands": ["stigmerig board sync"],
        "flags": ["--rig-dir"],
        "exit_codes": {"0": "Board synchronized", "1": "Missing queue database"},
        "json_keys": [],
    },
    "telemetry": {
        "summary": "Export handoff diagrams, Anti-DMV metrics, and bands.",
        "commands": ["stigmerig telemetry sequence", "stigmerig telemetry metrics --json", "stigmerig telemetry bands --json", "stigmerig telemetry friction --json"],
        "flags": ["--task", "--limit", "--archive", "--output", "--json"],
        "exit_codes": {"0": "Telemetry exported", "1": "Database error"},
        "json_keys": ["verify_only_ratio", "dmv_alert", "rework_rate", "control_bands"],
    },
    "worktree": {
        "summary": "Prune worktrees or recover stale git locks.",
        "commands": ["stigmerig worktree prune", "stigmerig worktree recover --dry-run"],
        "flags": ["--delete-branches", "--dry-run", "--all-locks", "--force", "--json"],
        "exit_codes": {"0": "Clean or recovered", "2": "Active git process blocked recovery"},
        "json_keys": ["status", "removed", "active_processes"],
    },
    "traps": {
        "summary": "Scan sources, verify fixtures, and manage traps.",
        "commands": ["stigmerig traps scan", "stigmerig traps verify", "stigmerig traps register", "stigmerig traps freshness"],
        "flags": ["--registry", "--include-candidates", "--baseline", "--write-baseline", "--json"],
        "exit_codes": {"0": "Zero violations", "1": "Trap violation or fixture failure"},
        "json_keys": ["ok", "active_traps", "scanned_files", "violations"],
    },
    "health": {
        "summary": "Check diff health ceilings and dependency cycles.",
        "commands": ["stigmerig health diff", "stigmerig health scan", "stigmerig health topology --fail-on-cycles --json"],
        "flags": ["--root", "--base", "--target", "--fail-on-cycles", "--max-fan-in", "--json"],
        "exit_codes": {"0": "Health and topology gates passed", "1": "Ceiling, clone, or cycle breach"},
        "json_keys": ["ok", "cycles", "violations", "max_fan_in"],
    },
    "secrets": {
        "summary": "Scan tree, staged files, or history for secrets.",
        "commands": ["stigmerig secrets scan --staged --json", "stigmerig secrets scan --git-history 5"],
        "flags": ["--root", "--staged", "--paths", "--git-history", "--json"],
        "exit_codes": {"0": "No leaks detected", "1": "Secret pattern matched"},
        "json_keys": ["ok", "scanned_files", "findings", "warnings"],
    },
    "checkpoint": {
        "summary": "Create or restore checkpoint tags under Rule 2.",
        "commands": ["stigmerig checkpoint create <label>", "stigmerig checkpoint restore --epic-id <id> --dry-run"],
        "flags": ["--epic-id", "--tag", "--dry-run", "--confirm-destructive", "--json"],
        "exit_codes": {"0": "Created or restored", "2": "Confirmation required for destructive reset"},
        "json_keys": ["status", "checkpoint", "action", "mode"],
    },
    "plan": {
        "summary": "Inspect plan phases and advance rolling-wave tasks.",
        "commands": ["stigmerig plan phases --plan <path> --json", "stigmerig plan advance --epic <id> --plan <path>"],
        "flags": ["--plan", "--epic", "--phase", "--author", "--dry-run", "--json"],
        "exit_codes": {"0": "Phases parsed or seeded", "1": "Active tasks remain or wave cap exceeded"},
        "json_keys": ["phases", "phase_id", "unchecked_count", "created"],
    },
}


def _load_guide_policy(rig_dir: Optional[Path | str]) -> Dict[str, Any]:
    """Load rig.json policy safely without creating files or databases."""
    from stigmerig.db import load_rig_config, resolve_rig_dir

    resolved = resolve_rig_dir(rig_dir)
    cfg = load_rig_config(resolved)
    return {
        "rig_dir": str(resolved),
        "plans_dir": cfg.get("plans_dir", "docs/plans"),
        "retros_dir": cfg.get("retros_dir", ".stigmerig/retros"),
        "plan_review": cfg.get("plan_review", {"independence_mode": "zero_episode"}),
        "max_pending_review": cfg.get("max_pending_review"),
        "enforce_test_lock": bool(cfg.get("enforce_test_lock", False)),
        "enforce_code_health": bool(cfg.get("enforce_code_health", False)),
        "max_diff_lines": int(cfg.get("max_diff_lines", 400)),
        "high_friction_tags": sorted(cfg.get("high_friction_tags", ())),
        "traps_registry": cfg.get("traps", {}).get("registry_path"),
    }


def _render_l1_markdown(policy: Dict[str, Any]) -> str:
    """Render compact L1 capability router under 300 tokens."""
    lines = ["# StigmeRig L1 Index", ""]
    for name, info in GUIDE_TOPICS.items():
        lines.append(f"- `{name}`: {info['summary']}")
    tags = ", ".join(policy["high_friction_tags"]) or "none"
    lines.extend([
        "",
        f"Policy: plans={policy['plans_dir']}, retros={policy['retros_dir']}, "
        f"review={policy['plan_review'].get('independence_mode')}, "
        f"diff<={policy['max_diff_lines']}, friction=[{tags}].",
        "Run `stigmerig guide --topic <group>` for flags, exit codes, and JSON keys.",
    ])
    return "\n".join(lines)


def _render_topic_markdown(topic: str, info: Dict[str, Any], policy: Dict[str, Any]) -> str:
    """Render L2/L3 command details for one StigmeRig command group."""
    cmds = "\n".join(f"- `{c}`" for c in info["commands"])
    flags = ", ".join(f"`{f}`" for f in info["flags"])
    exits = "; ".join(f"`{k}`: {v}" for k, v in info["exit_codes"].items())
    jkeys = ", ".join(f"`{k}`" for k in info["json_keys"]) or "none"
    return (
        f"# stigmerig {topic}\n\n"
        f"{info['summary']}\n\n"
        f"## Commands\n{cmds}\n\n"
        f"- **Flags**: {flags}\n"
        f"- **Exit Codes**: {exits}\n"
        f"- **JSON Keys**: {jkeys}\n"
        f"- **Active Rig**: `{policy['rig_dir']}`"
    )


def render_guide(
    rig_dir: Optional[Path | str] = None,
    tier: str = "L1",
    topic: Optional[str] = None,
    as_json: bool = False,
) -> str:
    """Render L1 overview or per-topic L2/L3 StigmeRig guide in markdown or JSON."""
    policy = _load_guide_policy(rig_dir)
    if topic is not None:
        key = topic.strip().lower()
        if key not in GUIDE_TOPICS:
            raise ValueError(f"Unknown guide topic {topic!r}; valid: {', '.join(GUIDE_TOPICS)}")
        info = GUIDE_TOPICS[key]
        if as_json:
            return json.dumps({"ok": True, "tier": "L2", "topic": key, "spec": info, "policy": policy}, indent=2)
        return _render_topic_markdown(key, info, policy)

    tier_norm = (tier or "L1").strip().upper()
    if tier_norm != "L1":
        raise ValueError(f"Unsupported guide tier {tier!r}; supported: L1")
    if as_json:
        return json.dumps({"ok": True, "tier": "L1", "topics": GUIDE_TOPICS, "policy": policy}, indent=2)
    return _render_l1_markdown(policy)


def add_guide_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig guide` CLI parser."""
    p_guide = subparsers.add_parser("guide", help="Show on-demand CLI capabilities and rig.json policy")
    p_guide.add_argument("--tier", default="L1", choices=["L1"], help="Context depth tier (default: L1)")
    p_guide.add_argument("--topic", default=None, choices=sorted(GUIDE_TOPICS), help="Command group topic")
    p_guide.add_argument("--json", action="store_true", help="Emit machine-readable JSON guide")
    return p_guide


def run_guide_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig guide` without initializing queue or audit databases."""
    import sys

    try:
        out = render_guide(
            rig_dir=getattr(args, "rig_dir", None),
            tier=getattr(args, "tier", "L1"),
            topic=getattr(args, "topic", None),
            as_json=bool(getattr(args, "json", False)),
        )
    except ValueError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    print(out)
    return 0
