---
name: stigmerig-retro
description: >
  Agent-led engineering retrospective protocol grounded in StigmeRig
  telemetry, control bands, code-health diffs, and trap ratchets.
  Trigger phrases: retro, retrospective, sprint retro, session retro.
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
tags: [retrospective, agile, telemetry, workflow-optimization, stigmerig]
wiki_concept: "retrospective-standards"
---

# StigmeRig Retrospective Protocol

This skill drives blameless, evidence-backed engineering retrospectives downstream of sprint execution.

## 1. Intent Declaration & Overlay Hook

Declare: `[skill: stigmerig-retro | mode: agent-led-reflection | verify: stigmerig-telemetry]`

If `.stigmerig/overlays/stigmerig-retro.md` exists, read and apply its local isolation, memory, and persistence rules before collecting evidence.

## 2. Input Resolution Hierarchy

1. **Explicit Target:** Review the argument supplied (for example, an epic ID, task ID, or branch).
2. **Active Context:** Review immediate sprint work completed in the current conversation.
3. **Recent Activity:** Inspect `git log -n 5 --stat` and `stigmerig task list`.
4. **Disambiguation Gate:** Prompt the operator if no target resolves.

## 3. Native Telemetry & Health Discovery

Gather objective sprint signals before drafting findings:

1. `stigmerig telemetry metrics --json` (`verify_only_ratio`, `dmv_alert`, `ceremony_ratio`, `rework_rate`, `review_wait_ratio`, `net_loc_delta_total`, `oversized_diff_tasks`)
2. `stigmerig telemetry bands --json` (Western Electric drift signals)
3. `stigmerig telemetry sequence` (handoff flow on multi-agent epics)
4. `stigmerig health diff` (complexity, LOC, and near-clone deltas over sprint range)
5. `stigmerig traps freshness` and `.stigmerig/traps.json` (`promotion_candidate` items at `occurrences >= 3`)
6. `stigmerig telemetry friction --json` (active post-ship agent friction log entries)

## 4. Five Mandatory Lenses, Anti-DMV, & Trap Capture

Evaluate all five lenses using [references/lenses-and-output-template.md](references/lenses-and-output-template.md):

- **Anti-DMV Gate:** For every adjustment, state whether a deterministic check or deleted step replaces prompt prose.
- **Runtime Trap & Friction Triage:**
  - Register new recurring failure patterns via `stigmerig traps register --title "<Title>" --pattern "<regex>" --positive-fixture "<Pass>" --negative-fixture "<Fail>" --forbidden "<Why>"`.
  - Triage `promotion_candidate` blocker traps via `stigmerig traps promote --id <id>` or `stigmerig traps dismiss --id <id>`.
  - Convert recurring `--friction` papercuts into tasks or traps, then rotate triaged entries via `stigmerig telemetry friction --archive`.

## 5. Output Schema

Lead the report with a plain-language summary under 1 paragraph. Cover what shipped, the main slowdown, and one next change.
Render the five-section schema in [references/lenses-and-output-template.md](references/lenses-and-output-template.md). When persistence is requested, write to `<retros_dir>/RETRO-<slug>-<date>.md` (`retros_dir` from `stigmerig guide --json`, default `.stigmerig/retros`).
