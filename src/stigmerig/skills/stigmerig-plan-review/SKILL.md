---
name: stigmerig-plan-review
description: >
  Multidisciplinary peer review and collaborative plan refinement protocol
  for StigmeRig. Evaluates execution plans, architecture proposals, and
  rolling-wave phases before batching.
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
    - repo: google/elephant-goldfish-model
      url: https://github.com/google/elephant-goldfish-model
      author: Google LLC
      license: Apache-2.0
  adapted_by: StigmeRig
  adaptation_date: 2026-12-04
tags: [planning, architecture, governance, peer-review, stigmerig]
wiki_concept: "plan-review-standards"
---

# StigmeRig Plan Review Protocol

This skill governs structured multidisciplinary peer review and collaborative plan refinement prior to execution.

## 1. Intent Declaration and Debiasing Invariants

Declare: `[skill: stigmerig-plan-review | panel: core3+dynamic | mode: cooperative-deliberation]`

1. **Symmetric Burden of Proof:** Both `Pass` and `Blocker` findings require cited file paths, line numbers, or command outputs.
2. **Independence Ladder:** Read `plan_review.independence_mode` from `stigmerig guide --json` (`zero_episode` default, `cross_model`, or `advisory`):
   - `zero_episode` (default): Require a fresh zero-history auditor subagent (`references/zero-episode-auditor-prompt.md`) or fresh session before issuing `APPROVED FOR SPRINT-BATCH`. If unavailable, cap at `PROVISIONAL PASS [SINGLE-SESSION]`.
   - `cross_model`: Require an independent model family in `R-2` before `APPROVED FOR SPRINT-BATCH` (authoring round caps at `PROVISIONAL PASS - AWAITING CROSS-MODEL R-2`). Evaluate full, untruncated `R-2` critique output; never clear cross-model `R-2` on truncated output or models below your configured gate floor.
   - `advisory`: Single-round review permitted.
3. **Diff-Verified Mutations:** Every item under `Mutations:` in `## Revision Log` must match an actual edit applied in that turn.

## 2. Input Resolution and Pre-Flight Gates

1. **Resolve Target:** Use explicit argument, active session plan, or most recent active plan inside configured `plans_dir` (`stigmerig guide --json`, default `docs/plans`, excluding `completed/` and `deferred/`). Serialize unpersisted conversation plans to `<plans_dir>/PLAN-<slug>.md` with `## Revision Log`.
2. **Local Overlay Hook:** If `.stigmerig/overlays/stigmerig-plan-review.md` exists, read and enforce its local workspace gates (memory recall, airgap, prose linters, ledgers) before panel review.
3. **Native Pre-Flight Checks:**
   - Parse phases: `stigmerig plan phases --plan <path> --json`
   - If the plan modifies `AGENTS.md`: `stigmerig init --check`
   - If the plan modifies trap definitions: `stigmerig traps verify`
   - Run topology & health checks on `[MODIFY]` roots: `stigmerig health topology --root <dir> --fail-on-cycles --json` and `stigmerig health scan --root <target> --json`
4. **Zero-Episode Subagent Gate:** Spawn the auditor from [references/zero-episode-auditor-prompt.md](references/zero-episode-auditor-prompt.md) passing file paths only (`AGENTS.md`, plan path, and up to 5 `[MODIFY]` files). Bypass for `SPK-` (`learning` or `evaluation`) and `LRN-` plans.

## 3. Core-3 + Dynamic Panel Review

Evaluate `INV` (machinery invariants, AST topology, wave limits) separately from `DOM` (domain logic):

1. **Systems Architect:** Verify blast radius (`health topology`), existing paths on disk (`[NEW]`/`[CREATE]`/`[DELETE]` tags), and a 1-line Pre-Mortem. Also verify rollback paths, completion claims against disk, and disjoint Class A files per wave.
2. **Context Economics Strategist:** Enforce 3-to-5 task wave ceiling (`compute_wave_capacity`), `<= 30%` verify-only ratio (Anti-DMV), and Anti-Moonbase simplicity.
3. **Governance Gatekeeper:** Pull active `high_friction_tags`, `enforce_test_lock`, and `max_diff_lines` from `stigmerig guide --json`. Verify `--evidence` criteria on high-friction tasks and clean task sub-bullets (`files:`, `context:`, `criteria:` without extra colons or leading backticks).
4. **Dynamic Extensions:** Activate Security Sentinel, State/Concurrency Engineer, Domain Specialist, Portability Sentinel (flag hardcoded loopback URLs, DOM/platform coupling inside domain cores, and relative path fragility across sub-rigs), or TRIZ Contradiction Auditor ([references/triz-contradiction-catalog.md](references/triz-contradiction-catalog.md)) as needed.

## 4. Revision Log, Triage, and R-3 Cap

Classify findings into `PROPOSE_FIX`, `CONTEST`, `ESCALATE` (`HUMAN_HOLD`), or `DECLINE` (`--follow-up`). Mark settled findings, reject `Churn` without new evidence, enforce the `R-3` round cap, and ensure zero `\[UNVERIFIED\]` tags remain (promote to `[ACK: <test_target>]`).

Append under `## Revision Log`:
```markdown
### Revision [R-N] - [YYYY-MM-DD] - [Model Identifier]
- **Role / Panel Focus**: [Core-3 + Extensions]
- **Blind Paraphrase**: [Summary of goal and invariants]
- **Findings**: [Risks with file/line citations]
- **Triage & Settled Findings**: [Counts and settled IDs]
- **Mutations**: [Real edits applied in this turn]
- **Epistemic Dissent**: [Dissent block with cited INVARIANTS/ADR section IDs or None]
- **Handoff Note for Next Reviewer**: [Open questions]
```

## 5. Readiness Truth Table & Output

Derive `Verdict` from: `script_gates_clean`, `paraphrase_match`, `disjoint_waves_verified`, `archetype_bounds_valid`, `zero_open_escalations`, `independence_verified` (true for single-round `SPK-` `learning`/`evaluation` and `LRN-`).

| Condition | Verdict |
| :--- | :--- |
| Any boolean false with `ESCALATE` or `R-3` cap | `HUMAN_HOLD` |
| Only `independence_verified` false | `PROVISIONAL PASS - AWAITING INDEPENDENT REVIEW` |
| Any non-escalation boolean false | `REVISE AND RESUBMIT` |
| All six booleans true (single-round spike/learning) | `APPROVED FOR SPRINT-BATCH (SPIKE SINGLE-ROUND)` |
| All six booleans true | `APPROVED FOR SPRINT-BATCH` |

Lead `# Plan Review Evaluation: [Title]` with a plain-language summary (under 1 paragraph). Explain what changes and why.
Follow with Context Gates / Overlay status, a 1-line Pre-Mortem, and `## 1. Panel Assessment`.
Finish with `## 2. Identified Risks & Applied Edits` and `## 3. Approval Recommendation` (Readiness Booleans, Verdict, Door Classification).
On `HUMAN_HOLD` or `ESCALATE`, state the concrete trade-off and recommended option in plain language.
Offer an optional sibling `PLAN-<slug>.html` companion for complex plans (over 3 phases, 6 files, or multi-service scope).
Keep the HTML file self-contained offline, derived from the Markdown plan, and stamped with the revision round.
