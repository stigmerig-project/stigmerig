# TRIZ Contradiction Catalog (Adapted for Software Architecture)

Activate this catalog during `/stigmerig-plan-review` when a proposal accepts a performance, coupling, or reliability trade-off as unavoidable.
Adapted from `google/elephant-goldfish-model` (`agents/inventive_catalyst.md`, Apache-2.0).

---

## Early-Exit Guardrail

Check first whether a genuine technical contradiction exists in the plan.
If the architecture is balanced and accepts no false compromise, output `"No false compromise detected"` and exit immediately.
Never manufacture speculative transforms on clean designs.
Immutable system bounds (CAP limits, cryptographic invariants) are not contradictions.

---

## Ten Software Contradiction Patterns

1. **Segmentation**: Split monolithic structures into decoupled units (worker pools, sharded state, modular packages).
   - *Secondary Operational Liabilities*: Coordination overhead and serialization across boundaries.
2. **Extraction**: Separate interfering or cross-cutting concerns (sidecars, interceptors, out-of-process workers).
   - *Secondary Operational Liabilities*: Inter-process latency and extra deployment artifacts.
3. **Preliminary Action**: Pre-compute or pre-allocate expensive state (memoization, cache warming, connection pools).
   - *Secondary Operational Liabilities*: Idle memory usage and startup initialization delay.
4. **Beforehand Cushioning**: Pre-stage fallback mitigations (circuit breakers, stale-while-revalidate caches, bounded fallback queues).
   - *Secondary Operational Liabilities*: Potential data staleness and fallback path maintenance.
5. **Inversion**: Invert control flow or data access (reactive streams, inversion of control, pull vs. push).
   - *Secondary Operational Liabilities*: Execution indirection and harder stack-trace debugging.
6. **Dynamics**: Adapt system behavior at runtime by workload (adaptive batching, autoscaling, dynamic rate limits).
   - *Secondary Operational Liabilities*: Unpredictable behavior under boundary load spikes.
7. **Blessing in Disguise**: Convert failure signals into control actions (backpressure signals, dead-letter re-routing, fault injection).
   - *Secondary Operational Liabilities*: Extra orchestration state and queue management.
8. **Intermediary**: Decouple contending components with a coordinator (event buses, message queues, API gateways).
   - *Secondary Operational Liabilities*: Extra network hops and single-point-of-failure risk without redundancy.
9. **Self-Service**: Let components self-heal or self-manage (reconciliation loops, watchdogs, bounded auto-recovery).
   - *Secondary Operational Liabilities*: Oscillation loops when health probes are flawed.
10. **Cheap Dispensables**: Replace stateful instances with ephemeral workers (stateless runners, disposable containers).
    - *Secondary Operational Liabilities*: Cold-start latency and loss of local disk state.

---

## Output Format

When a false compromise is found, report each finding with these five fields:
1. **Severity**: `Major` or `Nit` (advisory)
2. **Affected Scope**: Plan section or subsystem
3. **False Compromise**: Accepted trade-off in the plan text
4. **Proposed Resolution**: Pattern name from the catalog above
5. **Secondary Operational Liabilities**: Operational cost or complexity added by the pattern
