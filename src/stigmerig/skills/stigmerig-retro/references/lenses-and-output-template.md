# StigmeRig Retrospective Lenses and Output Template

Companion reference for `stigmerig-retro/SKILL.md`.

## 1. The Five Mandatory Retrospective Lenses

Every retrospective evaluates all five lenses with cited commits, telemetry metrics, file paths, or task identifiers:

1. **Lens 1: Execution Trajectory and Velocity (Planned vs Delivered)**
   - Compare initial goals against delivered code, tests, and documentation.
   - Tabulate `stigmerig telemetry metrics --json` values (`verify_only_ratio`, `rework_rate`, `review_wait_ratio`, `net_loc_delta_total`, `oversized_diff_tasks`) alongside `git log` counts.
2. **Lens 2: Anchor Practices and Accelerators (What Worked)**
   - Highlight clean refactors, fast hermetic tests, and effective subagent boundaries to standardize.
3. **Lens 3: Friction, Escaped Defects, and Waste (What Broke or Slowed)**
   - Document thrash, retried commands, `stigmerig telemetry bands --json` alerts, `stigmerig health diff` regressions, and ambiguous specs.
4. **Lens 4: Tooling and System Calibration (INV vs DOM)**
   - Separate machinery invariants (`INV`) from domain logic (`DOM`).
   - Audit `stigmerig traps freshness` (`@remove-when` expirations and stale paths) and triage `promotion_candidate` blocker traps.
5. **Lens 5: Actionable Adjustments and Commitments**
   - Organize adjustments across Immediate, Next Sprint, and Backlog horizons with explicit owners and target paths.
   - **Anti-DMV Gate:** State whether a deterministic check or deleted step replaces prompt prose.

## 2. Output Template

```markdown
# Retrospective: [Target]
- Date: [YYYY-MM-DD]
- Target: [Task ID, Epic, Session, or Toolchain]
- Evidence Sources: [Git commits, stigmerig telemetry/health outputs, task contexts]

## Plain-Language Summary
[At most 1 paragraph stating what shipped, the main slowdown, and one key next change.]

## 1. Execution Trajectory & Velocity
| Metric | Value | Observation |
| :--- | :--- | :--- |

## 2. Anchor Practices (What Worked)
- [Finding with concrete file, telemetry, or commit citation]

## 3. Friction, Escaped Defects & Waste
- [Finding with error trace, band alert, or thrash citation]

## 4. Tooling & System Calibration (INV vs DOM)
- [Machinery health, freshness, and trap triage evaluation]

## 5. Actionable Adjustments & Commitments
| Horizon | Adjustment | Owner | Target Path / Mechanism |
| :--- | :--- | :--- | :--- |
| Immediate | [Action] | [Agent / Operator] | [File or rule path] |
| Next Sprint | [Action] | [Agent / Operator] | [Workflow habit] |
| Backlog | [Action] | [Agent / Operator] | [New test or trap rule] |
```
