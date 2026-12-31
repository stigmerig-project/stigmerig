# StigmeRig v1.2.0 Release Notes

Status: General Availability (2026-12-31).
Baseline tag: `v1.1.1` (`c6ee9e0`).
Runtime Python `dependencies` stay `[]`, and default dispatch stays on the compiled Rust core (`STIGMERIG_ENGINE=rust`).

## Summary

`v1.2.0` adds deterministic pre-tool hook enforcement, advisory path leases, and cold task refocus packets.
It adds blast-radius triage in the local UI, race-free worktree slots, and fail-closed worktree policy bans.
All changes preserve SemVer `1.0` contracts in [docs/CONTRACTS_V1.md](CONTRACTS_V1.md) with zero breaking migrations.

## Capabilities

- **Pre-Tool Hook Guard (`hook pre-tool`):** Runs a `<= 35 ms` Rust check with a Python `hook_guard.py` fallback.
  Enforces canonical path containment and shell mutation checks before tool writes.
  Logs synchronous WORM `hook_pretool_denied` audit rows and redacts sentinel paths.
- **Detect-and-Ask Hook Installer (`install --with-hooks`):** Configures hooks for Claude Code, Antigravity, and Cursor `.cursor/hooks.json`.
  Writes `version: 1` and `failClosed: true` for `preToolUse`, `beforeShellExecution`, and `beforeReadFile` with exit `2` deny.
  Creates timestamped backups, supports idempotent reinstalls, and removes hooks cleanly via `--uninstall --with-hooks`.
- **Advisory Path Leases & Drift Signals:** Adds `task claim --paths` to declare intended edit paths and warn on sibling overlaps.
  Logs non-blocking `scope_drift` events on unclaimed edits.
  Emits `collateral_edit_warn` in `gate --changed` when high-fan-in exported symbols change.
- **Cold Refocus Packets (`refocus --task <ID>`):** Emits `<= 400`-token context packets with `head_commit`, `claimed_paths`, active traps, and last audit hash.
  Applies fail-closed `[REDACTED_SENTINEL_PATH]` redaction and refuses personal-queue tasks without `--allow-personal`.
- **Blast-Radius `Needs You` Triage:** Sorts `Needs You` cards by deterministic `risk_score` with a 1-line `risk_reason`.
  Pins the `waiting_human` tier and adds `task_filter` in `build_review_card`.
  Renders compact `Drift` and `Collateral` `PASS`/`WARN` SafeDOM badges with zero `innerHTML` and `<= 4` Cowan chunks.
- **Worktree Slot & Disk Telemetry:** Allocates `STIGMERIG_WORKTREE_SLOT` via atomic slot directories without mutating `os.environ`.
  Reports stale worktree counts and disk MB telemetry in `stigmerig doctor`.
- **Fail-Closed Worktree Policy & Schema Parity:** Bans repo-defined worktree scripts (`POLICY_WORKTREE_SCRIPT_BANNED`, `CVE-2026-41679`).
  Bans `.env` copying (`POLICY_WORKTREE_ENV_COPY_BANNED`) to prevent secret sprawl.
  Adds opt-in `hook_guard` defaults and additive nullable `claimed_paths_json` parity (`PRAGMA user_version = 0`).

## Explicit Exclusions

- Zero background daemons are required for CLI or hook execution.
- Zero built-in subagent spawning is added to the core runtime.
- Zero `.env` file copying occurs during worktree provisioning.
- Zero repo-defined worktree shell hooks execute automatically.

## Verified Benchmark Metrics

Local benchmark run (`runs=30`, `warmup=3`, `overall_pass: true`):

| Command / Check | p50 (ms) | p95 (ms) | Limit / Ceiling |
| :--- | :--- | :--- | :--- |
| `hook_pretool` | `17.325` | `23.516` | `<= 35 ms` |
| `refocus_task` | `81.331` | `144.125` | `<= 400 ms` |
| `task_list` | `16.706` | `30.545` | `<= 25 ms` p50 |
| `help` | `11.34` | - | `<= 20 ms` p50 |
| `guide` | `11.529` | - | `<= 20 ms` p50 |
| `refocus` | `16.315` | - | `<= 25 ms` p50 |
| `gate_changed` | `21.178` | - | - |
| `ReDoS` regex max | `3.446` | - | - |

## Upgrade Notes and Rollback

The `claimed_paths_json` column is additive and nullable, so existing `.stigmerig/queue.db` files require zero manual migrations.
Both engines read and write the same SQLite WAL databases.
Set `STIGMERIG_ENGINE=python` at any time for instant rollback without database changes.
