---
name: stigmerig-pushback
description: >
  Lightweight upward pushback circuit breaker for StigmeRig. Fires on
  deterministic blast-radius, churn, missing-checkpoint, or complexity signals
  without requiring a formal workspace wiki.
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
  adaptation_date: 2026-12-18
tags: [pushback, debiasing, governance, preflight, stigmerig]
wiki_concept: "stigmerig-architecture"
---

# StigmeRig Upward Pushback Protocol

Run this preflight circuit breaker before large edits, reversals, or architectural additions.

## 1. Intent Declaration and Debiasing Invariants

Declare: `[skill: stigmerig-pushback | mode: deterministic-preflight | cap: 1-round]`

1. **Non-Sycophancy Floor**: Report verified risks plainly without agreeing blindly with flawed direction.
2. **No Theatrical Negativity**: Cite concrete files, topology counts, or queue conflicts without lecturing.
3. **Behavior Over Motive**: Evaluate proposed code actions, never operator intent or character.
4. **Symmetric Burden of Proof**: Pair every pushback claim with a command result or path citation.
5. **Non-Paternalistic Agency**: Present reversible options clearly and let the operator decide.
6. **Hard 1-Round Cap**: Push back once per decision; never nag after an explicit operator override.

## 2. Deterministic Tripwire Check

Run the single-command preflight check (or the read-only MCP tool `stigmerig_pushback_check`):

```bash
stigmerig pushback check --paths <comma-separated-paths> --json
```

If `.stigmerig/overlays/stigmerig-pushback.md` exists, read and apply its local repository rules too.
Consult [tripwires-and-output-template.md](references/tripwires-and-output-template.md) for the exact tripwire definitions and output layout.

## 3. Four-Chunk Response Limit

When `triggered` is `true`, emit at most 15 lines in four concise chunks:

1. **Observed Signal**: Cite the exact tripwire, topology fan-in, churn file, or missing checkpoint.
2. **1-Line Pre-Mortem**: State how the change fails at agent speed if rushed.
3. **Smallest Reversible Step**: Propose the minimal bounded test or checkpoint before editing.
4. **Operator Choice**: Offer `1 Proceed as requested`, `2 Checkpoint first and proceed`, `3 Shrink scope`, or `4 Park in Needs You`.

## 4. Operator Override Audit Receipt

If the operator chooses `1` (`Proceed as requested`), log the override once and continue work:

```bash
stigmerig audit log --task <TASK_ID|PREFLIGHT> --action pushback_override --agent <agent> --status override --payload "{\"tripwire\":\"<name>\"}"
```
