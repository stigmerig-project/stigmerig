# StigmeRig v0.23.0 Release Notes (Chaos Proof and Persistent MCP — Local Release)

Status: Released locally on `main` (`v0.23.0` tagged; no `git push` executed).
`pyproject.toml` is `0.23.0` with `dependencies = []`.
Baseline tag: `v0.22.0` (`4cd1541`).

## Summary

`v0.23.0` proves process-crash durability across `10,050` randomized transitions and `105` live hard kills.
It cuts warm persistent stdio MCP latency below `1 ms` p95.
It adds preview-first orphan worktree reconciliation and enforces airgap boundaries across federated Press digests.
Versions are bumped (`0.22.0 -> 0.23.0`), `PLAN-stigmerig-v023-chaos-and-mcp.{md,html}` are archived under `docs/plans/completed/`, and local annotated tag `v0.23.0` is created on `main`.

## Scope and Locked Decisions

Three architectural decisions lock Option `1` across this release:

- Decision 1 (Transport): Ship stdio-only MCP in `v0.23.0` and amend `docs/ROADMAP_V1.md` line 84 to `stdio MCP`. Defer HTTP MCP and native Rust MCP past `v1.0` GA.
- Decision 2 (Cross-DB Atomicity): Treat `audit.db` as authoritative across coupled `queue.db` and `audit.db` WAL commits. Emit `TORN_COUPLED_TX` repair events to `doctor` whenever queue and audit rows mismatch.
- Decision 3 (Worktree Reconciliation): Default `worktree prune` and `worktree recover` to `--dry-run`. Require `require_clean=True` on `remove_worktree` and quarantine dirty orphans inside waves instead of auto-deleting.

## Chaos Proof Metrics

All chaos runs executed with `STIGMERIG_CHAOS_SEED=20260230`:

- Property suite (`test_chaos_10k_property_transitions`): Executed `10,050` transitions and `1,395` audit entries in `86.76 s`. WORM triggers, `PRAGMA quick_check`, contiguous audit IDs, Merkle root, and `detect_torn_coupled_tx` all passed.
- Live hard-kill suite (`test_chaos_live_hard_kill_100_cycles`): Ran `105` `TerminateProcess` (`proc.kill()`) cycles in `122.36 s`. Recorded `73` `IN_TX` kills (`69.5%`), verified `32` acked commits, and hit `0` undetected torn states.
- Synthetic torn checks: Verified both `queue_without_audit` and `audit_without_queue` faults emit `TORN_COUPLED_TX` with `authoritative="audit.db"`.

## Persistent Stdio MCP Latency

Each profile measured `200` warm tool calls after `20` warmup calls:

| Profile | `p50` (ms) | `p95` (ms) | Notes |
| :--- | ---: | ---: | :--- |
| Baseline (`audit_rbac=True`) | `20.3057` | `25.6936` | Synchronous stats file writes and `67` `rig.json` reads |
| Baseline (`audit_rbac=False`) | `2.9057` | `4.4144` | `resolve_rig_dir` overhead and `67` `rig.json` reads |
| Post-fix profiler (`audit_rbac=True`) | `0.5503` | `1.4431` | Buffered stats, single-stat `rig.json` cache, skipped `build_argv` |
| Post-fix profiler (`audit_rbac=False`) | `0.5866` | `1.3067` | `audit_rbac` delta `p95 = 0.1364 ms` |
| Phase 6 release gate (`STIGMERIG_MCP_P95_MS=2.0`) | `0.510` | `0.923` | `test_persistent_warm_readonly_latency_p95` PASS |

`_log_rbac_deny_worm` stays strictly synchronous on every denial.
`mcp_rbac_stats.json` uses best-effort buffered telemetry flushing every `2.0 s`, every `50` calls, on EOF, on SIGTERM, or when `STIGMERIG_MCP_STATS_FLUSH=sync`.

## Worktree Reconciler and Federated Press Airgap

- `worktree prune` and `worktree recover` classify `clean_orphan`, `dirty_orphan`, and `live_pid` entries under `--dry-run` before `--apply`.
- `wave.py` places dirty worktrees in a `quarantined` bucket (`DIRTY_ORPHAN_HOLD`, `exit_code=0`) without calling `--force --force`.
- `ui_federation.py` unifies sentinel ancestor checks onto `safe_io` across `audit.db`, `friction.jsonl`, `rig.json`, and `primary_rig`.
- `press.py` excludes sentinel and personal items by default unless `allow_personal=True` with `admin` role and explicit `--allow-personal`.
- MCP Press schema (`tests/fixtures/mcp_schema_golden_v015.json`) exposes `federated` and `rigs` only and excludes `allow_personal`.

## Verification Metrics

- Python suite: `2,325` passed, `11` skipped, `0` failed (`2,298` parallel, `4` CLI startup, `5` MCP latency, `16` UI lifecycle, `2` chaos).
- Rust suite: `52/52` release tests passed. `cargo +1.101.0 clippy --workspace --all-targets -- -D warnings` passed with `0` warnings.
- Conformance: `7/7` default and `12/12` shadow parity passed.
- Health and topology: `2,192` units checked (`max_unit_cc=15`, `0` violations). `75` nodes, `264` edges, `0` cycles, `max_fan_in=39`, `component_balance_gini=0.0`.
- Security and traps: `0` secret findings, `0` trap violations (`traps verify --json` `ok: true`).
- Ledger and doctor: `1,211` intact audit entries verified. `doctor --release-check --json` passed (`ok: true`).
- Runtime dependencies: `dependencies = []` (`0` runtime dependencies).

## Local Release Closure and Fallback Notice

- Versions are bumped (`0.22.0 -> 0.23.0`), local annotated tag `v0.23.0` is created on `main`, and no `git push` ran.
- `docs/plans/PLAN-stigmerig-v023-chaos-and-mcp.{md,html}` are archived under `docs/plans/completed/`.
- `STIGMERIG_ENGINE=python` fallback stays supported through `v0.23.0`.
- External workspace `ToolRegistry.md` updates stay deferred to post-release Orchestrator Tier-1 Doc-Lock.
- Linux/macOS CI runs await first repository push.
