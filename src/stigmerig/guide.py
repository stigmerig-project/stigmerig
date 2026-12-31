"""Zero-dependency on-demand capability and rig policy guide for StigmeRig."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional

GUIDE_TOPICS: Dict[str, Dict[str, Any]] = {
    "init": {
        "summary": "Initialize state, AGENTS.md markers, and rig.json.",
        "commands": ["stigmerig init", "stigmerig init --profile team", "stigmerig init --profile enterprise --dry-run --json", "stigmerig init --check", "stigmerig init --sync-icm"],
        "flags": ["--path", "--profile", "--dry-run", "--json", "--no-icm", "--check", "--sync-icm", "--max-lines", "--max-tokens", "--skills-dir", "--max-skill-bytes"],
        "exit_codes": {"0": "Initialized, previewed, or ICM check passed", "1": "Drift, budget breach, or invalid flags", "2": "Symlink/junction or malformed rig.json during --dry-run"},
        "json_keys": ["ok", "dry_run", "rig_dir", "initialized", "profile", "current_profile_guess", "would_create", "rig_json_additions", "rig_json_changes", "policy_warnings_after", "icm_action"],
    },
    "doctor": {
        "summary": "Run 4-chunk health triage (read-only unless --fix without --dry-run).",
        "commands": ["stigmerig doctor", "stigmerig doctor --compact", "stigmerig doctor --guided", "stigmerig doctor --guided --json", "stigmerig doctor --release-check --json", "stigmerig doctor --release-check --check-python-compat --json", "stigmerig doctor --fix-preview", "stigmerig doctor --fix --dry-run", "stigmerig doctor --check-skills --json", "stigmerig doctor --check-skills --strict --json", "stigmerig doctor --markdown", "stigmerig doctor --markdown --strict --output <file>", "stigmerig doctor --json", "stigmerig doctor --strict"],
        "flags": ["--rig-dir", "--json", "--compact", "--guided", "--release-check", "--check-python-compat", "--fix-preview", "--fix", "--dry-run", "--check-skills", "--markdown", "--strict", "--output"],
        "exit_codes": {"0": "Healthy (or warnings without --strict)", "1": "Critical defect, warning with --strict, skipped --fix action, or post-fix critical", "2": "Unsafe --fix state blocked"},
        "json_keys": ["schema_version", "ok", "exit_code", "dry_run", "status", "before_status", "after_status", "elapsed_ms", "state_and_audit", "policy_and_hygiene", "queue_and_leases", "verdict", "read_only", "total_fixes", "steps", "mode", "truncated_steps", "cards", "cowan_summary", "next_command", "skills", "blocked_reason", "applied", "skipped"],
    },
    "guide": {
        "summary": "Emit L1 overview or topic L2/L3 reference.",
        "commands": ["stigmerig guide --tier L1", "stigmerig guide --topic <group>"],
        "flags": ["--tier", "--topic", "--json"],
        "exit_codes": {"0": "Guide rendered", "1": "Unknown topic or invalid rig.json"},
        "json_keys": ["tier", "topic", "commands", "policy"],
    },
    "install": {
        "summary": "Scan clients, install skills, or compile active client configs (--target/--verify).",
        "commands": ["stigmerig install", "stigmerig install --pack all --apply", "stigmerig install --check", "stigmerig install --target all --dry-run --json", "stigmerig install --target all --verify --json"],
        "flags": ["--pack", "--harness", "--target", "--verify", "--scope", "--root", "--dry-run", "--apply", "--sync", "--check", "--uninstall", "--with-ui-autostart", "--with-mcp-plugin", "--mcp-role", "--force", "--json"],
        "exit_codes": {"0": "Preview or operation succeeded", "1": "Drift, deferred target, flag conflict, or unsafe path"},
        "json_keys": ["ok", "mode", "detected", "actions", "skills", "targets", "airgap_ok", "results"],
    },
    "task": {
        "summary": "Create, list, claim (with --paths), review, approve, or close tasks.",
        "commands": ["stigmerig task create", "stigmerig task list", "stigmerig task claim", "stigmerig task claim --paths <path>", "stigmerig task review", "stigmerig task approve", "stigmerig task done", "stigmerig task fail"],
        "flags": ["--id", "--title", "--archetype", "--team", "--agent", "--verifier", "--ttl", "--paths", "--summary", "--tradeoff", "--closure-reason", "--gate-receipt", "--evidence", "--follow-up", "--friction", "--rework-rounds", "--tokens-in", "--tokens-out", "--cost-usd", "--duration-ms", "--reason", "--json"],
        "exit_codes": {"0": "Transition committed", "1": "Lease, backpressure, self-approval, or friction error"},
        "json_keys": ["id", "status", "version", "claimed_paths", "next_workflow_step"],
    },
    "audit": {
        "summary": "Append, verify, summarize, witness, and report WORM audit chains.",
        "commands": ["stigmerig audit log", "stigmerig audit verify --json", "stigmerig audit verify --min-entries <n> --json", "stigmerig audit verify --witness <path> --json", "stigmerig audit summary --json", "stigmerig audit summary --min-entries <n> --json", "stigmerig audit report --format markdown", "stigmerig audit report --witness <path> --format json", "stigmerig audit report --require-control <id> --format json", "stigmerig audit report --strict --format json", "stigmerig audit report --min-entries <n> --format json", "stigmerig audit witness --anchor-git-tag <tag>", "stigmerig audit witness --sign --anchor-git-tag <tag>", "stigmerig audit witness --verify <path>", "stigmerig audit witness --verify <path> --min-entries <n>"],
        "flags": ["--task", "--action", "--agent", "--status", "--payload", "--format", "--output", "--anchor-git-tag", "--sign", "--verify", "--witness", "--min-entries", "--require-control", "--strict", "--json"],
        "exit_codes": {"0": "Audit recorded, chain valid, or report exported", "1": "Tampered, broken chain, below min-entries, failed witness, or unmet report control"},
        "json_keys": ["ok", "chain_ok", "entries", "live_entries", "min_entries", "min_entries_ok", "merkle_root", "merkle_root_prefix", "first_ts", "last_ts", "by_status", "top_actions", "message", "witness", "anchor_signed", "assertions", "report_type", "receipt_type"],
    },
    "board": {
        "summary": "Sync read-only Task_Board.md from SQLite queue.",
        "commands": ["stigmerig board sync"],
        "flags": ["--rig-dir"],
        "exit_codes": {"0": "Board synchronized", "1": "Missing queue database"},
        "json_keys": [],
    },
    "version": {
        "summary": "Check parity, compute next version, and preview/apply multi-file bumps.",
        "commands": ["stigmerig version check --json", "stigmerig version next --json", "stigmerig version bump --dry-run --json", "stigmerig version bump --level patch --apply --json", "stigmerig version manifest --json"],
        "flags": ["--rig-dir", "--level", "--pre", "--dry-run", "--apply", "--confirm-major", "--task", "--output", "--witness", "--json"],
        "exit_codes": {"0": "Parity ok, next computed, previewed, or applied", "1": "Drift, missing changelog, human hold, nothing to release, or rollback", "2": "Invalid config, unsafe path, flag conflict, or missing audit.db"},
        "json_keys": ["ok", "version", "targets", "changelog_ok", "issues", "current", "next", "level", "reason", "human_required", "last_tag", "dry_run", "applied", "changes", "blocked_reason"],
    },
    "telemetry": {
        "summary": "Export handoff diagrams, Anti-DMV metrics, RBAC stats, governance bundle, OTel spans, and bands.",
        "commands": ["stigmerig telemetry sequence", "stigmerig telemetry metrics --json", "stigmerig telemetry rbac --json", "stigmerig telemetry rbac --strict --json", "stigmerig telemetry bundle --json", "stigmerig telemetry bundle --manifest --json", "stigmerig telemetry bundle --verify-manifest <file> --json", "stigmerig telemetry bundle --verify-manifest <m> --min-entries <n> --json", "stigmerig telemetry bundle --verify-bundle <file> --json", "stigmerig telemetry bundle --verify-bundle <b> --min-entries <n> --json", "stigmerig telemetry bundle --verify-bundle <b> --verify-manifest <m> --json", "stigmerig telemetry bundle --verify-bundle <b> --verify-manifest <m> --min-entries <n> --json", "stigmerig telemetry bands --json", "stigmerig telemetry friction --json", "stigmerig telemetry budget --json", "stigmerig telemetry budget --strict --json", "stigmerig telemetry otel --include-governance"],
        "flags": ["--task", "--limit", "--archive", "--raw", "--include-durations", "--include-governance", "--manifest", "--verify-manifest", "--verify-bundle", "--min-entries", "--output", "--strict", "--json"],
        "exit_codes": {"0": "Telemetry exported or bundle/manifest verified", "1": "Database error, digest mismatch, below min-entries, invalid input, RBAC deny > 0 with --strict, or budget downgrade with --strict", "2": "Budget halt circuit breaker fired"},
        "json_keys": ["verify_only_ratio", "dmv_alert", "rework_rate", "control_bands", "token_usage", "budget_status", "strict", "mcp_rbac", "deny_rate", "top_denied_tools", "bundle_type", "content_sha256", "bundle_sha256", "audit_entries", "min_entries", "min_entries_ok", "verified"],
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
        "summary": "Scan tree, staged files, or history for secrets (defaults --root to explicit --rig-dir parent).",
        "commands": ["stigmerig secrets scan --staged --json", "stigmerig secrets scan --git-history 5", "stigmerig secrets scan --entropy --json"],
        "flags": ["--root", "--staged", "--paths", "--git-history", "--entropy", "--max-files", "--allow-large-root", "--json"],
        "exit_codes": {"0": "No leaks detected", "1": "Secret pattern matched"},
        "json_keys": ["ok", "scanned_files", "findings", "warnings"],
    },
    "checkpoint": {
        "summary": "Create or restore checkpoint tags under Rule 2.",
        "commands": ["stigmerig checkpoint create --label <label>", "stigmerig checkpoint restore --epic-id <id> --dry-run"],
        "flags": ["--epic-id", "--tag", "--dry-run", "--confirm-destructive", "--json"],
        "exit_codes": {"0": "Created or restored", "2": "Confirmation required for destructive reset"},
        "json_keys": ["status", "checkpoint", "action", "mode"],
    },
    "plan": {
        "summary": "Inspect plan phases, check WIP caps, and advance rolling-wave tasks.",
        "commands": [
            "stigmerig plan phases --plan <path> --json",
            "stigmerig plan advance --epic <id> --plan <path>",
            "stigmerig plan wip --json",
        ],
        "flags": ["--plan", "--epic", "--phase", "--author", "--dry-run", "--plans-dir", "--max-active", "--json"],
        "exit_codes": {"0": "Phases parsed, seeded, or WIP within cap", "1": "Active tasks remain, wave cap or plan WIP cap exceeded"},
        "json_keys": ["phases", "phase_id", "unchecked_count", "created", "active_plans", "max_active_plans"],
    },
    "mcp": {
        "summary": "Run native stdio MCP server with 36 typed tools, RBAC, and airgap containment.",
        "commands": ["stigmerig mcp --root <repo>", "stigmerig mcp --root <repo> --allow-rig sub/.stigmerig"],
        "flags": ["--root", "--allow-rig", "--timeout"],
        "exit_codes": {"0": "Stdio server exited cleanly on EOF", "1": "Invalid configuration or airgap violation"},
        "json_keys": ["jsonrpc", "result", "error", "tools"],
    },
    "gate": {
        "summary": "Run unified secrets, traps, health, test-lock, and polyglot Red-First receipt gate.",
        "commands": [
            "stigmerig gate --changed --json",
            "stigmerig gate --staged --json",
            "stigmerig gate --full --json",
            "stigmerig gate --changed --progress --entropy --policy-check --json",
            "stigmerig gate --verify-red <file> --runner auto --json",
            "stigmerig gate --ci-record --provider local --agent <id> --json",
            "stigmerig gate --ci-watch [--ref <sha|tag>] [--timeout <sec>] --json",
        ],
        "flags": ["--changed", "--staged", "--full", "--task", "--progress", "--entropy", "--policy-check", "--verify-red", "--ci-record", "--ci-watch", "--provider", "--ref", "--timeout", "--agent", "--runner", "--compact", "--json"],
        "exit_codes": {"0": "All hard gates or Red-First receipt passed", "1": "Secret, trap, health, test-lock, policy, or Red-First receipt FAIL violation"},
        "json_keys": ["ok", "mode", "scanned_files", "gates", "policy", "high_friction_matches", "violations", "next_action", "valid_red", "runner", "path", "reason", "next_command"],
    },
    "policy": {
        "summary": "Validate, preview, explain, simulate, migrate, graduate policy tier, or apply rig.json profiles.",
        "commands": ["stigmerig policy check", "stigmerig policy check --strict --json", "stigmerig policy explain --list --json", "stigmerig policy explain <code> --json", "stigmerig policy simulate --role <r> --tool <t> --scope <s> --json", "stigmerig policy diff --profile enterprise --json", "stigmerig policy apply --profile team --dry-run --backup --json", "stigmerig policy migrate --to team --teams default --json", "stigmerig policy tier team --dry-run --json"],
        "flags": ["--rig-dir", "--profile", "--to", "--teams", "--witness-anchor", "--apply", "--dry-run", "--backup", "--list", "--strict", "--role", "--tool", "--scope", "--tags", "--fan-in", "--json"],
        "exit_codes": {"0": "Policy check, explain, simulate allow, diff, migrate, tier, or apply passed (warnings allowed unless --strict)", "1": "Policy violation, deferred tier, warning with --strict, simulate deny, unknown code, or coherence failure", "2": "Missing, symlinked, unreadable, or malformed rig.json, missing WORM triggers, invalid --fan-in, airgap violation, or unreadable precedents"},
        "json_keys": ["ok", "exit_code", "status", "strict", "rig_json", "issues", "summary", "code", "codes", "count", "title", "explanation", "fix_command", "current_profile_guess", "target_profile", "target_tier", "db_migration_required", "worm_triggers_intact", "additions", "changes", "policy_warnings_after", "dry_run", "applied", "backup_written", "rolled_back", "allowed", "deciding_layer", "reason_code", "layers", "cowan_summary", "next_command"],
    },
    "ui": {
        "summary": "Manage loopback Kanban UI server, SessionStart autostart, and read-only /api/doctor, /api/nist-report, /api/policy & /api/bundle endpoints.",
        "commands": ["stigmerig ui --ensure", "stigmerig ui status --json", "stigmerig ui stop", "stigmerig ui --open"],
        "flags": ["--ensure", "--port", "--auto-port", "--open", "--app-window", "--hook", "--quiet", "--allow-sentinel", "--json"],
        "exit_codes": {"0": "UI running, already healthy, or hook succeeded", "1": "Sentinel refusal, port conflict, or shutdown failure"},
        "json_keys": ["ok", "running", "already_running", "url", "port", "pid", "rig_dir"],
    },
    "pushback": {
        "summary": "Run deterministic preflight tripwires before large or risky changes.",
        "commands": ["stigmerig pushback check --paths <paths> --json"],
        "flags": ["--paths", "--task", "--new-subsystem", "--json"],
        "exit_codes": {"0": "Pushback check completed", "1": "Invalid paths or repository error"},
        "json_keys": ["schema_version", "triggered", "tripwires", "recommended_action"],
    },
    "press": {
        "summary": "Render three-tier and federated progress digests.",
        "commands": ["stigmerig press --scope front_page --limit 4 --format markdown", "stigmerig press --scope journal --id <EPIC-ID>", "stigmerig press --federate <rig_dir> --limit 4", "stigmerig press --federate <rig_dir> --strict", "stigmerig press --federate <rig_dir> --snapshot --strict --min-repos 2 --json", "stigmerig press --federate <rig_dir> --json --output <file>"],
        "flags": ["--scope", "--id", "--format", "--limit", "--include-markdown", "--include-posts", "--federate", "--strict", "--snapshot", "--min-repos", "--json", "--output"],
        "exit_codes": {"0": "Digest rendered", "1": "Target not found, invalid arguments, skipped repo, min-repos breach, or federated policy/budget/audit failure with --strict", "2": "Empty or invalid federated snapshot with --snapshot --strict"},
        "json_keys": ["schema_version", "snapshot_schema", "snapshot_digest", "tier", "repo_id", "headline_counts", "policy_status", "budget_status", "mcp_rbac_deny", "journals", "top_epics", "skipped_repos", "cowan_chunks"],
    },
    "hook": {
        "summary": "Run fail-closed PreToolUse airgap and protected-path guard hooks.",
        "commands": ["stigmerig hook pre-tool", "stigmerig hook pre-tool --client <name> --json"],
        "flags": ["--client", "--json"],
        "exit_codes": {"0": "Tool call allowed", "1": "Invalid hook payload or runtime error", "2": "Tool call denied by airgap or policy guard"},
        "json_keys": ["ok", "decision", "code", "reason", "fix", "client"],
    },
    "refocus": {
        "summary": "Emit compact post-compaction queue anchor or read-only --task packet.",
        "commands": ["stigmerig refocus", "stigmerig refocus --no-git --json", "stigmerig refocus --task <ID> --json", "stigmerig refocus --task <ID> --allow-personal --json"],
        "flags": ["--limit", "--team", "--no-git", "--task", "--allow-personal", "--json"],
        "exit_codes": {"0": "Anchor or task packet emitted", "1": "Task not found or personal task refused without --allow-personal"},
        "json_keys": ["task", "claimed_paths", "active_traps", "last_audit_hash", "head_commit", "counts", "active_tasks"],
    },
    "escalation": {
        "summary": "Inspect, resolve, promote, simulate, and export escalation precedents.",
        "commands": ["stigmerig escalation list --json", "stigmerig escalation resolve", "stigmerig escalation promote", "stigmerig escalation check --json", "stigmerig escalation simulate --scope <glob> --json", "stigmerig escalation export --jsonl"],
        "flags": ["--task", "--scope-glob", "--decision-class", "--disposition", "--rationale", "--principal", "--expires-days", "--scope", "--jsonl", "--json"],
        "exit_codes": {"0": "Escalation command succeeded", "1": "Policy violation, unverified principal, or invalid disposition"},
        "json_keys": ["schema_version", "band", "precedents", "promoted"],
    },
}


def _resolve_guide_rig_dir(rig_dir: Optional[Path | str]) -> Path:
    """Resolve .stigmerig directory without importing stigmerig.db."""
    import os

    if rig_dir:
        return Path(rig_dir).resolve()
    env_root = os.environ.get("STIGMERIG_ROOT")
    if env_root:
        return Path(env_root).resolve()
    return (Path.cwd() / ".stigmerig").resolve()


def _parse_high_friction_globs(raw: Any) -> list[str]:
    """Validate and normalize high_friction_globs from rig.json."""
    if raw is None:
        return []
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ValueError("Invalid high_friction_globs in rig.json: must be a list of strings")
    return [item.strip() for item in raw]


def _load_guide_policy(rig_dir: Optional[Path | str]) -> Dict[str, Any]:
    """Load rig.json policy safely without importing db or creating files."""
    resolved = _resolve_guide_rig_dir(rig_dir)
    cfg_path = resolved / "rig.json"
    cfg: Dict[str, Any] = {}
    if cfg_path.is_file():
        try:
            from stigmerig.safe_io import read_regular_nonlink_json

            raw = read_regular_nonlink_json(cfg_path)
        except (OSError, ValueError) as exc:
            raise ValueError(f"Invalid rig.json in {resolved}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"Invalid rig.json in {resolved}: expected JSON object")
        cfg = raw
    plan_review = cfg.get("plan_review") or {"independence_mode": "zero_episode"}
    if not isinstance(plan_review, dict):
        raise ValueError("Invalid plan_review in rig.json: must be an object")
    mode = plan_review.get("independence_mode", "zero_episode")
    if mode not in ("zero_episode", "cross_model", "advisory"):
        raise ValueError(f"Invalid plan_review.independence_mode in rig.json: {mode!r}")
    traps_cfg = cfg.get("traps") or {}
    if not isinstance(traps_cfg, dict):
        raise ValueError("Invalid traps in rig.json: must be an object")
    tags = cfg.get("high_friction_tags")
    norm_tags = sorted(str(t).strip().lower() for t in tags) if isinstance(tags, list) else []
    norm_globs = _parse_high_friction_globs(cfg.get("high_friction_globs"))
    from stigmerig.policy_tiers import resolve_policy_tier

    return {
        "rig_dir": str(resolved),
        "policy_tier": resolve_policy_tier(cfg),
        "plans_dir": cfg.get("plans_dir", "docs/plans"),
        "retros_dir": cfg.get("retros_dir", ".stigmerig/retros"),
        "plan_review": {"independence_mode": mode},
        "max_pending_review": cfg.get("max_pending_review"),
        "max_active_plans": cfg.get("max_active_plans"),
        "enforce_test_lock": bool(cfg.get("enforce_test_lock", False)),
        "enforce_code_health": bool(cfg.get("enforce_code_health", False)),
        "max_diff_lines": int(cfg.get("max_diff_lines", 400)),
        "high_friction_tags": norm_tags,
        "high_friction_globs": norm_globs,
        "capabilities": _capability_summary(),
        "traps_registry": traps_cfg.get("registry_path"),
    }


_L1_GOLDEN_PATH: tuple[str, ...] = (
    "stigmerig task claim --next --agent <name> — Claim top unblocked task",
    "stigmerig gate --changed --json — Verify secrets, traps, health, test-lock",
    "stigmerig task review --id <ID> / done — Verify & close with --evidence",
    "stigmerig refocus — Compact post-compaction queue anchor",
)


def _render_l1_markdown(policy: Dict[str, Any]) -> str:
    """Render 4-verb Golden Path L1 guide strictly under 250 tokens."""
    tags = ", ".join(policy["high_friction_tags"]) or "none"
    topic_list = ", ".join(GUIDE_TOPICS)
    lines = [
        "# StigmeRig L1 Golden Path",
        "",
        *[f"{idx}. `{step.split(' — ')[0]}` — {step.split(' — ')[1]}" for idx, step in enumerate(_L1_GOLDEN_PATH, 1)],
        "",
        f"Topics (`--topic <name>`): {topic_list}",
        f"Policy: plans={policy['plans_dir']}, retros={policy['retros_dir']}, "
        f"review={policy['plan_review'].get('independence_mode')}, "
        f"diff<={policy['max_diff_lines']}, friction=[{tags}].",
    ]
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


def _capability_summary() -> Dict[str, int]:
    """Return capability counts projected lazily from stigmerig.capabilities."""
    from stigmerig.capabilities import (
        COMPACT_ROUTER_CAPABILITIES,
        COMPANION_CAPABILITIES,
        CORE_CAPABILITIES,
    )

    return {
        "core": len(CORE_CAPABILITIES),
        "compact": len(COMPACT_ROUTER_CAPABILITIES),
        "companion": len(COMPANION_CAPABILITIES),
    }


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
            return json.dumps(
                {
                    "ok": True,
                    "tier": "L2",
                    "topic": key,
                    "spec": info,
                    "policy": policy,
                },
                indent=2,
            )
        return _render_topic_markdown(key, info, policy)

    tier_norm = (tier or "L1").strip().upper()
    if tier_norm != "L1":
        raise ValueError(f"Unsupported guide tier {tier!r}; supported: L1")
    if as_json:
        topic_summaries = [{"name": k, "summary": v["summary"]} for k, v in GUIDE_TOPICS.items()]
        return json.dumps(
            {
                "ok": True,
                "tier": "L1",
                "golden_path": list(_L1_GOLDEN_PATH),
                "topics": topic_summaries,
                "policy": policy,
            },
            indent=2,
        )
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
