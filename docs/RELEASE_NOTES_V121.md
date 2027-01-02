# StigmeRig v1.2.1 Release Notes

Status: Release Candidate (awaiting Human-Hold sign-off for version bump, tag, and push).
Baseline tag: `v1.2.0` (`b2c64e5`).
Runtime Python `dependencies` stay `[]`, and default dispatch stays on the compiled Rust core (`STIGMERIG_ENGINE=rust`).

## Summary

`v1.2.1` remediates the defects found during the 14-persona Layer B Chaos Game Day against `v1.2.0`.
It closes fail-open paths in `hook pre-tool` across both Rust and Python.
It enforces default personal-queue exclusion across CLI, refocus, and stdio MCP surfaces.
It hardens sentinel ancestor redaction, Windows junction checks, Unicode staged diffs, governance receipts, and Rust CLI parity.
All 79 new Layer A chaos ratchet tests pass on both engines.

## Decisions Locked and Implemented

1. **Hook Pre-Tool Scope (Decision 1):** Normalized tool names case-insensitively and blocked read tools (`Read`, `read_file`, `view_file`) on sentinel paths.
   Added tokenized checks for catastrophic shell commands (`rm -rf /`, `git push --force`) and rejected NUL bytes.
   Unknown tool names log an audit warning under `solo` and deny under `team` and `enterprise`.
2. **Personal Airgap Scope (Decision 2):** Excluded `personal` team and tag tasks by default on `task list`, `task get`, `task claim --next`, queue-mode `refocus`, `refocus --task`, and stdio MCP.
   Returned uniform not-found results in MCP so personal task IDs do not leak.
   Added keyword-only `allow_personal: bool = False` on `StigmeRigDB.fail_task` to keep default write isolation.
3. **Collateral Edit Trigger (Decision 3):** Kept `--task <ID>` explicit for multi-task queues.
   Auto-bound `collateral_edit_warn` to the sole active `working` task across both Python `gate.py` and Rust `gate.rs`.
4. **Governance Hardening (Decision 4):** Required `secrets`, `traps`, `health_diff`, and `test_lock` to equal `true` in `--gate-receipt`.
   Rejected `source=cache` and stale `head_sha` values in external gate receipts.
   Blocked manual `audit log` calls with reserved `hook_*` action names through both CLI and MCP.
   Required SHA-256 evidence on `security`-tagged tasks under `team` and `enterprise` profiles without weakening unconditional friction checks.
   Required a non-empty `--reason` on `traps dismiss`.

## Security and Parity Fixes

- **Rust and Python Hook Guard (`security.rs`, `hook.rs`, `hook_guard.py`):** Preserved `..` segments during path normalization so traversal checks run.
  Checked reparse ancestors before `canonicalize` and enforced canonical root containment.
  Failed closed (exit `2`) on missing or non-string `tool_name`, invalid JSON, symlink errors, and audit-write failures.
  Aligned denial `task_id` to `HOOK-GUARD` and wrote synchronous WORM audit rows on every exit `2` path.
- **Sentinel Redaction and Secrets Scan (`safe_io.py`, `ui_actions.py`, `leaks.py`, `leaks.rs`):** Checked sentinel ancestors across `refocus`, `task review`, UI cards, and `task done --evidence`.
  Pruned sentinel subfolders during `secrets scan --paths .` and aligned Rust warnings to `{type, path, message}` objects.
- **Windows and NUL-Delimited Diffs (`gate.py`, `gate.rs`, `traps_cli.py`, `cli.py`, `cli_dispatch.py`):** Switched staged diff parsing to raw-byte NUL-delimited `-z` output for Unicode filenames.
  Replaced leaf-only junction checks with ancestor reparse checks.
- **Rust CLI Parity and Worktree Telemetry (`commands.rs`, `models.rs`, `queries.rs`, `doctor.py`, `gitops.py`):** Expanded Rust `guide --json` to 24 topics and exposed `claimed_paths_json` in `task get`.
  Normalized `task claim --paths` slashes to POSIX `/` and logged `task_scope_drift` on native text `task review`.
  Added `hook` to top-level `--help` and `Fix:` hints for CWD drift and stateless subcommands (`version`, `policy`).
  Fixed prunable worktree classification, disk MB telemetry, and 3-tuple unpacking in `gitops.py`.

## Chaos Ratchet Coverage

Three new Layer A test suites lock every fixed defect across both `rust` and `python`:

- `tests/chaos/test_v121_hook_pretool_ratchet.py` (39 tests, warm direct-binary p50 `<= 35 ms`).
- `tests/chaos/test_v121_airgap_and_sentinel_ratchet.py` (16 tests).
- `tests/chaos/test_v121_windows_gov_parity_ratchet.py` (24 tests).

## Upgrade Notes and Rollback

No database schema migrations are required.
Both engines read and write the same SQLite WAL databases.
Set `STIGMERIG_ENGINE=python` at any time for instant rollback.
Version numbers, git tag `v1.2.1`, and `git push` remain held for operator sign-off.
