---
name: stigmerig
description: >
  On-demand capability router and operational guide for the StigmeRig
  local-first multi-agent coordination CLI, gates, traps, code health,
  secret scanning, checkpoints, and telemetry.
version: 1.0.0
scope: procedure
evidence_type: empirical_evaluation
confidence: high
status: active
provenance:
  upstream:
    - repo: stigmerig-project/stigmerig
      url: https://github.com/stigmerig-project/stigmerig
      author: StigmeRig Contributors
      license: MIT
  adapted_by: StigmeRig
  adaptation_date: 2026-12-04
tags: [stigmerig, coordination, governance, cli, icm]
wiki_concept: "stigmerig-architecture"
---

# StigmeRig On-Demand Router

Load this skill whenever working with task queues, trap ratchets, code health, secret scans, checkpoints, plans, or telemetry.

## 1. On-Demand Discovery (Zero-Drift CLI Guide)

Never memorize flags or guess subcommand behavior. Query the live CLI for exact capabilities and active `.stigmerig/rig.json` policy:

- **L1 Overview (~250 tokens):**
  `stigmerig guide --tier L1`
- **L2/L3 Topic Reference (flags, exit codes, JSON keys):**
  `stigmerig guide --topic <init|guide|install|task|gate|audit|board|telemetry|worktree|traps|health|secrets|checkpoint|plan|ui|mcp|pushback|press|escalation|doctor|policy|version>`
- **Machine-Readable Policy & Contract:**
  `stigmerig guide --json`

## 2. Standard Coordination Cycle

1. **Discover:** Run `stigmerig task list --status todo` (or `--status waiting_human`) for compact JSON. Pass `--raw` or `--json` for full records.
2. **Preflight Pushback & Escalation Check:** Before risky changes or new subsystems, run `stigmerig pushback check --paths <path...> --json` and `stigmerig escalation check --scope <path> --json` (or `simulate` for dry-run).
3. **Claim:** Run `stigmerig task claim --next --agent <agent>` for the top unblocked task. Pass `--id <id>` for a specific lease.
4. **Verify Before Commit:** Run `stigmerig gate --changed --json` to check secrets, traps, health diff, and test locks in one pass. Validate polyglot TDD receipts with `stigmerig gate --verify-red <file> --runner auto|pytest|go|cargo|vitest`.
5. **Review & Approve (Separation of Duties):**
   - Submit work with `stigmerig task review --id <id> --agent <agent> --summary "<summary>" --evidence <path>`. Attach repeatable `--tradeoff "<item>"`, `--closure-reason <reason>`, and `--gate-receipt auto|<path>` when closing decisions.
   - Independent verifier closes with `stigmerig task approve --id <id> --verifier <verifier> --evidence <path>`.
   - Low-friction single-step close uses `stigmerig task done --id <id> --agent <agent> --verifier <verifier>`.
6. **Digests, Telemetry, Follow-Ups, & Friction:** Run `stigmerig press --scope front_page|journal|post` for tiered progress digests. Run `stigmerig telemetry metrics` for an L1 summary, or pass `--raw` for full duration tables. Pass repeatable `--follow-up "<title>"` flags on `approve`/`done` for non-blocking items. Pass repeatable `--friction "<note>"` flags on `review`/`done`/`fail` to record papercuts in `.stigmerig/friction.jsonl`.

## 3. Repository Configuration, Migrations, & Overlays

- Configure repo paths and gates in `.stigmerig/rig.json`: `plans_dir`, `retros_dir`, `plan_review.independence_mode`, `traps.registry_path`, `scan`, `secrets.extra_patterns`, `escalation_policy` (paired with optional `policy.lock.json` and `CODEOWNERS`), `max_pending_review`, `enforce_test_lock`, and `max_diff_lines`.
- **Throwaway Migration Skills:** Pair one-off migration rules with `stigmerig traps scan --baseline <path>`. Delete the temporary skill once baseline hits `0`.
- If `.stigmerig/overlays/<skill-name>.md` exists, read and apply its local rules on top of any `stigmerig-*` skill.
- Manage client skill installs with `stigmerig install` (dry-run scan), `--apply`, `--check`, `--sync`, `--uninstall`, and opt-in `--with-ui-autostart`.
- Check release parity with `stigmerig doctor --release-check --json`, and manage opt-in version rules with `stigmerig version check|next|bump` (dry-run default).
- Ensure or check the local Kanban UI server with `stigmerig ui --ensure`, `stigmerig ui status --json`, or `stigmerig ui stop`.
