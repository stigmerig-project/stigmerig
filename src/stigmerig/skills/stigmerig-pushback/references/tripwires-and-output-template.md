# Pushback Tripwires and Output Template

## 1. Deterministic Zero-Wiki Tripwires

1. `blast_radius_jump`: Target modules show import cycles or fan-in/blast-radius count of five or higher.
2. `recent_churn_reversal`: Target files changed in the past 48 hours or contradict an active queued task.
3. `uncheckpointed_high_friction`: Edits touch high-friction tags or globs without a recent safety checkpoint.
4. `new_subsystem_flag`: Request proposes a new daemon, background service, or package beyond a bounded edit.

## 2. Three-Question Premature Complexity Filter

Ask before adding new infrastructure:

1. What concrete failure does this fix today?
2. How easily can the team revert it?
3. What is the smallest reversible test of this idea?

## 3. Exact 4-Chunk Output Template (Max 15 Lines)

```text
1. Observed Signal: <tripwire_name> on <path_or_module> (<metric_or_conflict>).
2. 1-Line Pre-Mortem: <how this breaks at agent speed without a safety rail>.
3. Smallest Reversible Step: <checkpoint or bounded minimal edit>.
4. Choice: 1 Proceed as requested | 2 Checkpoint first | 3 Shrink scope | 4 Park in Needs You
```
