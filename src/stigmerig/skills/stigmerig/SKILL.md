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
  `stigmerig guide --topic <init|guide|install|task|audit|board|telemetry|worktree|traps|health|secrets|checkpoint|plan>`
- **Machine-Readable Policy & Contract:**
  `stigmerig guide --json`

## 2. Standard Coordination Cycle

1. **Discover:** Run `stigmerig task list --status todo` (or inspect local `.stigmerig/overlays/` if present).
2. **Claim:** Acquire an atomic CAS lease via `stigmerig task claim --id <id> --agent <agent>`.
3. **Verify Before Commit:**
   - `stigmerig secrets scan --staged`
   - `stigmerig traps scan`
   - `stigmerig health diff`
4. **Review & Approve (Separation of Duties):**
   - Submit work with `stigmerig task review --id <id> --agent <agent> --evidence <path>`.
   - Independent verifier closes with `stigmerig task approve --id <id> --verifier <verifier> --evidence <path>`.
   - Low-friction single-step close uses `stigmerig task done --id <id> --agent <agent> --verifier <verifier>`.
5. **Follow-Ups, Friction, & Failure:** Pass repeatable `--follow-up "<title>"` flags on `approve`/`done` for non-blocking items. Pass repeatable `--friction "<note>"` flags on `review`/`done`/`fail` to record tooling papercuts in `.stigmerig/friction.jsonl`.

## 3. Repository Configuration, Migrations, & Overlays

- Configure repo paths and gates in `.stigmerig/rig.json`: `plans_dir`, `retros_dir`, `plan_review.independence_mode`, `traps.registry_path`, `scan`, `secrets.extra_patterns`, `max_pending_review`, `enforce_test_lock`, and `max_diff_lines`.
- **Throwaway Migration Skills:** Pair one-off migration rules with `stigmerig traps --baseline`. Delete the temporary skill once baseline hits `0`.
- If `.stigmerig/overlays/<skill-name>.md` exists, read and apply its local rules on top of any `stigmerig-*` skill.
- Manage client skill installs with `stigmerig install` (dry-run scan), `--apply`, `--check`, `--sync`, and `--uninstall`.
