---
name: stigmerig-sprint-batch
description: >
  Automated translation of approved plans into StigmeRig rolling waves,
  worktree execution, separation-of-duties review gates, and telemetry
  closure. Use when orchestrating multi-task sprint execution.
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
    - repo: t3dotgg/tstack
      url: https://github.com/t3dotgg/tstack
      author: Theo Browne
      license: MIT
  adapted_by: StigmeRig
  adaptation_date: 2026-12-04
tags: [orchestration, subagents, agile, batch-execution, stigmergy, stigmerig]
wiki_concept: "sprint-batch-standards"
---

# StigmeRig Sprint-Batch Execution Playbook

This skill coordinates rolling multi-agent execution from an approved plan using StigmeRig CLI gates and SQLite state.

## 1. Intent Declaration & Overlay Hook

Declare: `[skill: stigmerig-sprint-batch | engine: stigmerig | mode: stigmergic-handoff | wave-ceiling: 5]`

1. **Local Overlay Hook:** If `.stigmerig/overlays/stigmerig-sprint-batch.md` exists, read and apply its repository-specific queue tools, model routing, and isolation rules before creating tasks.
2. **CLI Reference:** Run `stigmerig guide --topic task` or `--topic plan` whenever exact flags are needed.

## 2. Input Resolution & Pre-Flight Gates

1. **Resolve Plan:** Use explicit argument, active session plan, or most recent active file in configured `plans_dir` (`stigmerig guide --json`, default `docs/plans`, excluding `completed/` and `deferred/`).
2. **Approval Check:** Inspect `## Revision Log` for `APPROVED FOR SPRINT-BATCH` (or surface a prominent notice if provisional). Reject batching if unescaped `\[UNVERIFIED\]` tags remain.
3. **Phase Inspection:** Run `stigmerig plan phases --plan <path> --json` to verify disjoint waves (`<= 5` tasks per wave).

## 3. Five-Stage Execution Pipeline

### Stage 1: Task Seeding & Pre-Batch Checkpoint
1. Seed the first phase (`stigmerig plan advance --epic <id> --plan <path> --phase 1`, or overlay queue tool).
2. Create a safe pre-batch tag: `stigmerig checkpoint create --label <epic-id>` (rollback via `stigmerig checkpoint restore --epic-id <id> --dry-run`; clear stale git locks via `stigmerig worktree recover`).

### Stage 2: Rolling Wave Concurrency (3-5 Ceiling)
- Keep 3 to 5 active tasks in flight per wave. Await wave completion before advancing to the next phase.

### Stage 3: Separation of Duties & Diff-Shrink Rework
- Implementers acquire CAS leases (`stigmerig task claim --id <id> --agent <agent>`).
- Never self-approve tasks. Route verification to independent verifiers or leaf subagents using native delegation with explicit file paths and output schemas.
- Apply targeted edits with unique surrounding context anchors so non-adjacent patch hunks never collide or match ambiguous lines.
- Enforce test immutability during builder waves via `enforce_test_lock` in `.stigmerig/rig.json`, task tag `lock-tests`, or `factory/tools/stigmerig/New_AgentWorktree.py --lock-tests` after `unit_tester` lands failing tests.
- **Diff-Shrink Rework Rule:** Cap rework at 2 rounds (`3` total dispatches). Pass only failing criteria, stderr, and diffs. Escalate after round 2 via `stigmerig task fail`. Include a brief plain-language summary of the blocker and needed decision.

### Stage 4: Pre-Commit Quality Gates & Handoff
Before committing on the current target branch:
1. Run `stigmerig gate --staged --json` as the default single-process pre-commit check (or `secrets scan --staged`, `traps scan`, and `health diff` individually when granular output is needed).
2. Verify behavior across non-linear state transitions (mid-flight resets, rapid mode toggles, and runtime theme switches) alongside happy-path checks.
3. Transition via `stigmerig task review` + `stigmerig task approve` (or `stigmerig task done --verifier <v> --evidence <path>`). Pass `--rework-rounds <n>` to record review rework loops, `--friction "<note>"` on every gate failure, and repeatable `--follow-up "<title>"` flags for non-blocking `DEFER` items.
4. Save failing Red-First test output under `<rig_dir>/evidence/<TASK-ID>-red.txt` before editing production code.
5. Commit modified task files cleanly (`git add <explicit-paths> && git commit -m "<type>(<id>): <summary>"`).

### Stage 5: Wave Retro, Swarm Traps, & Plan Archiving
1. Run `stigmerig telemetry metrics --json` after each wave to inspect `dmv_alert` (`verify_only_ratio <= 0.30`), `review_bottleneck_alert`, `oversized_diff_tasks`, and auto-harvested blocker traps in `traps.json`.
2. When the final wave closes, run `stigmerig audit verify` and update plan frontmatter to `status: completed`. Move the plan file and any sibling `.html` companion into `<plans_dir>/completed/`.
