# StigmeRig v0.21.0 Release Notes (Subtractive Hardening II — Local Release)

Status: Released locally on `main` (`v0.21.0` tagged; no `git push` executed).
Baseline tag: `v0.20.0` (`6e15080`).

## Summary

`v0.21.0` delivers Subtractive Hardening II while preserving the pure-Python fallback engine through `v0.23.0`.
The release trims redundant code across scanner, gate, CLI, database, telemetry, and policy modules.
It also migrates promoted traps to linear Thompson DFA patterns and splits UI mutations cleanly.

## Key Changes

### Linear DFA Trap Migration and Rust Fixes

- Fixed dual `id` and `trap_id` serde loading in `crates/stigmerig-scan/src/traps.rs`.
- Fixed comment masking so non-Rust files retain comment traps during Rust scans.
- Rewrote `TRAP-PY-002`, `TRAP-VER-001`, and `TRAP-STIG-003` into linear DFA patterns.
- Split `TRAP-VER-002` into scoped `TRAP-VER-002A`, `TRAP-VER-002B`, and `TRAP-VER-002C` traps.
- Kept `TRAP-PY-001` allowlisted with a deterministic indent post-check in `traps_engine.py`.
- Added `--strict-dfa` support to `traps verify` and `traps scan`.

### Subtractive Module Slimming

- Consolidated duplicate helpers across `traps_engine.py`, `traps_cli.py`, and `leaks.py`.
- Converted CLI subparser registration and stateless dispatch into table-driven specs.
- Deduplicated validation and link checks in `gate.py`, `db_helpers.py`, `db_tasks.py`, `telemetry.py`, and `policy.py`.
- Preserved the live Mermaid renderer at `telemetry.py:361-436`.
- Preserved all four WORM triggers and SQLite schemas in `db_schema.py`.

### UI Companion Split and Density Hardening

- Moved UI mutation handlers into `src/stigmerig/ui_mutations.py` with zero direct or deferred import cycles.
- Re-exported legacy test patch hooks from `src/stigmerig/ui_actions.py`.
- Removed the unused private import in `src/stigmerig/ui_server.py`.
- Quarantined diagnostic metadata into collapsible drawers across `tasks_view.js` and `companion.html`.
- Fixed mobile `390x844` header clipping with a two-row flex layout.

## Verification Metrics

- Python LOC (`src/stigmerig/**/*.py`): `39,583` raw (`-586`) and `34,921` non-blank (`-501`) across `66` files.
- `git diff --shortstat v0.20.0 -- src/stigmerig/`: `19 files changed, 1120 insertions(+), 1678 deletions(-)`.
- Topology: `0` cycles, `0` deferred cycles, `max_fan_in = 35`, `component_balance_gini = 0.3919`.
- Health scan: `0` violations and `0` clones across `2,062` units (`max_unit_cc = 15`).
- Tests: `2,085` pytest passed (`11` skipped, `0` failed), including serial timing suites.
- Rust: `43/43` workspace release tests passed.
- Conformance: `7/7` standard and `12/12` shadow parity passed.
- Audit chain: `1,101` intact entries verified.
- Playwright UI: `0` errors, `0` overflow, `92.8%` desktop canvas share, and `90.0%` mobile canvas share.

## Remaining Debt and Fallback Contract

- Remaining `-10,623` net Python deletion debt is deferred to `v1.0.0` GA cutover.
- `STIGMERIG_ENGINE=python` remains supported through `v0.23.0` per `docs/ROADMAP_V1.md`.
- Versions are bumped (`0.20.0 -> 0.21.0`), `PLAN-stigmerig-v021-*` artifacts are archived under `docs/plans/completed/`, and local annotated tag `v0.21.0` is created on `main`.
- No `git push` or remote configuration was executed; Linux/macOS CI runs await first repository push.
