# Changelog

All notable public changes to StigmeRig are documented in this file.
This project uses Semantic Versioning and keeps zero runtime dependencies (`dependencies = []`).

## [1.2.1] - 2027-01-01

### Security

- **Fail-Closed `hook pre-tool` Parity (`security.rs`, `hook.rs`, `hook_guard.py`):** Preserved `..` segments during normalization. Enforced canonical root containment and ancestor reparse checks before `canonicalize`. Normalized tool names case-insensitively and blocked read tools on sentinel paths. Added tokenized catastrophic shell checks. Denied missing or non-string `tool_name` and NUL bytes. Applied `solo` warn vs `team`/`enterprise` deny for unknown tools. Logged synchronous `HOOK-GUARD` WORM denials on every exit `2` path.
- **Default Personal Airgap Exclusion (`db_tasks.py`, `db.py`, `queries.rs`, `args.rs`, `commands.rs`, `cli.py`, `cli_dispatch.py`):** Excluded `personal` team and tag tasks by default. Covered `task list`, `task get`, `task claim --next`, `refocus`, `refocus --task`, and stdio MCP with uniform not-found responses. Added keyword-only `allow_personal: bool = False` on `StigmeRigDB.fail_task`.
- **Sentinel Ancestor Redaction & Secrets Scan (`safe_io.py`, `ui_actions.py`, `leaks.py`, `leaks.rs`):** Enforced ancestor sentinel checks in `refocus`, `task review`, `ui_actions.py` projections, and `task done --evidence`. Pruned sentinel subfolders during `secrets scan --paths .` instead of rejecting `.` and aligned Rust warnings to `{type, path, message}` objects.
- **Governance Hardening (`cli_dispatch.py`, `rules.py`, `mcp_inproc.py`, `db_tasks.py`, `traps_cli.py`):** Required all four gate-receipt booleans to be `true`. Rejected `source=cache` and stale `head_sha` external receipts. Blocked reserved `hook_*` actions in manual CLI and MCP `audit log`. Required SHA-256 evidence for `security`-tagged tasks on `team`/`enterprise` profiles. Required a non-empty `--reason` on `traps dismiss`.

### Fixed

- **Windows Junction & Unicode Staged Scans (`gate.py`, `gate.rs`, `traps_cli.py`, `cli.py`, `cli_dispatch.py`):** Replaced leaf-only reparse checks with ancestor reparse checks. Switched staged diffs to raw-byte NUL-delimited parsing (`-z`). Auto-bound `collateral_edit_warn` to the sole `working` task across both engines.
- **Rust CLI Parity & Worktree Telemetry (`commands.rs`, `models.rs`, `queries.rs`, `doctor.py`, `gitops.py`):** Expanded Rust `guide --json` to 24 topics and exposed `claimed_paths_json` in `task get`. Normalized claim path slashes to POSIX `/`. Wired `task_scope_drift` into native text `task review`. Listed `hook` in top-level `--help`. Added `Fix:` hints on CWD drift and stateless subcommands (`version`, `policy`). Fixed prunable worktree classification and 3-tuple unpacking.
- **Engine Router Self-Dispatch Guard (`engine_router.py`):** Added a recursion guard (`-m stigmerig` detection and `_STIGMERIG_ENGINE_DISPATCH=1`). Setting `STIGMERIG_BIN` to `python -m stigmerig` under `STIGMERIG_ENGINE=rust` now falls back to Python.

## [1.2.0] - 2026-12-31

### Added

- **Pre-Tool Hook Guard (`hook.rs`, `hook_guard.py`):** Added `hook pre-tool` (`<= 35 ms` Rust guard) to block unsafe writes before execution.
- **Hook Wiring Installer (`install --with-hooks`):** Added detect-and-ask hook installation for Claude Code, Antigravity, and Cursor `.cursor/hooks.json`.
- **Advisory Path Claims & Drift Warnings:** Added `task claim --paths` with advisory `scope_drift` and `collateral_edit_warn` telemetry.
- **Task Refocus Evidence Packets (`refocus --task`):** Added `<= 400`-token task evidence packets with sentinel redaction and `--allow-personal` gating.
- **Blast-Radius Risk Triage (`Needs You`):** Added blast-radius risk sorting and SafeDOM badges for `Needs You` triage cards.
- **Worktree Slot & Disk Telemetry (`STIGMERIG_WORKTREE_SLOT`, `doctor`):** Added race-free worktree slot assignment and stale worktree disk MB reporting.

### Security

- **Fail-Closed Worktree Policy Bans (`policy.py`):** Added `POLICY_WORKTREE_SCRIPT_BANNED` (`CVE-2026-41679`) and `POLICY_WORKTREE_ENV_COPY_BANNED` policy checks.
- **Schema Parity (`db_schema.py`, `schema.rs`):** Added nullable `claimed_paths_json` column across Python and Rust (`PRAGMA user_version = 0`).
- **Hook Guard Defaults (`hook_guard.py`, `hook.rs`):** Added opt-in `hook_guard` defaults protecting `.stigmerig/` files and installed hook configs.

## [1.1.1] - 2026-12-30

### Fixed

- **MCP Companion Resource RBAC (`mcp_plugin.py`, `policy.py`, `policy_format.py`):** Added `stigmerig_resources_read` to `COMPANION_REQUIRED_TOOLS` and `_STARTER_TEAM_ROLES["operator"]`. Accepted `RESOURCE_CAPABILITIES_ROLES` names in `_check_mcp_tool_names`.
- **Release Wheel Packaging (`wheels.yml`):** Removed the `src/stigmerig/_bin/` ignore line inside ephemeral wheel jobs. `maturin build` now bundles `stigmerig-cli` in `win_amd64`, `macosx_arm64`, and `manylinux_x86_64` wheels.
- **Linux Symlink Test Parity (`test_telemetry_bundle_verify_manifest.py`):** Accepted `Refusing symlink or junction rig directory` stderr when real OS symlinks are blocked.

## [1.1.0] - 2026-12-30

### Added

- **Reference Evidence Verifier (`traps_references.py`, `traps verify-references`):** Added fail-closed Schema v1 validation for `reference_digest.json` captures, chunked SHA-256 and PNG/JPEG/WebP magic-byte verification, pre-resolve path confinement, `safe_io` non-null `stop_root`, `--manifest-only`, TTL checks, and anti-gaming checks for `GATED_*` and `OFFLINE_UNAVAILABLE` (`human:<id>` approval). Wired shared gate into `task done` and `task approve` under optional `rig.json` `reference_evidence`.
- **Balanced Layer-2 Execution Contract (`db_templates.py`, `cli_dispatch.py`, `commands.rs`):** Added a balanced 39-word Layer-2 contract to `TSK-*.md` scaffolds and opt-in `rig.json` `execution_contract` (`"default"`, `true`, or `1..4` lines `<= 160` chars) with matching Python and Rust `task claim` output. Added `conformance.py --include-claim-parity` while preserving the locked 7-case `run_conformance()` contract.
- **TypeScript Trap & Co-Change Topology (`eaba5f0`):** Added `TRAP-TS-003` and git co-change coupling metrics in `health topology`.
- **Behavioral Persona Chaos Suite (`8c94434`):** Added 4-wave persona chaos tests (`tests/chaos/`) and CLI/policy/parity hardening.

### Fixed

- **UI Delta Refresh & Lifecycle Cleanup (`plugin_contract.js:531`, `ui_lifecycle.py`):** Replaced empty `.catch(() => {})` (`TRAP-TS-002`) with debug logging and defined `_terminate_pid(pid)` for background UI startup cleanup.
- **Policy & Claim Test Parity:** Aligned stale test expectations in `test_mcp_policy_diff_tool.py`, `test_policy_apply.py`, `test_policy_diff.py`, `test_profiles_and_doctor.py`, and `test_review_backpressure_and_friction.py` with `allow_self_approval: False` and claim metadata (`lease_until`, `context_path`).

## [1.0.0] - 2026-12-26

### Added

- **Frozen SemVer 1.0 Contracts (`docs/CONTRACTS_V1.md`):** Locked SQLite WAL storage (six tables, seven queue indexes, four WORM triggers, `PRAGMA user_version = 0`), stdio JSON-RPC 2.0 MCP (`41` full tools, `4` compact routers), `24` CLI commands, exit codes, and `sdist`/`cargo` source-build policy.
- **Rust Queue Schema Parity (`crates/stigmerig-store/src/schema.rs`):** Added `task_usage`, `escalation_precedents`, and all seven queue indexes to match Python schema DDL exactly.
- **Cargo Version Parity Check (`versioning.py`, `doctor.py`):** Added `Cargo.toml` workspace version validation and `cargo_version_parity` reporting under `doctor --release-check`.
- **Bounded Live WORM Certification (`tests/fixtures/worm_tag_anchors_v100.json`):** Certified live `.stigmerig/audit.db` from `2026-11-13T20:06:17Z` (`EPC-DOGFOOD-01`) through HEAD (`1,257` certified rows at P4-T4, Merkle `bd4e7053...`; `1,267` intact rows at P5, Merkle `ee1b9551...`) with `20` real release tag anchors (`12` `version_bumped`, `8` nearest preceding rows), golden vector `TSK-GOLD-001`, and parent workspace `.stigmerig/audit.db` excluded.
- **Calibrated GA Latency Gates & Pre-Tag Notes (`scripts/bench_rust_core.py`, `docs/RELEASE_NOTES_V100.md`):** Added Decision 4 Option 1 five-command gates (`--help` and `guide --tier L1` `<= 20 ms` p50 with separate `os_spawn_overhead` and `in_process_parse` logging) and updated [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

### Changed

- **Rust Default Dispatch Cutover (`engine_router.py`, `conformance.py`):** Flipped default `STIGMERIG_ENGINE` to `rust` with instant `python` rollback. Setting `STIGMERIG_ENGINE=shadow` now returns `INVALID_ENGINE` (exit `2`). Retained `dispatch_rust_or_shadow` alias, solo `--help` Python fallback warning, and `RUST_BIN_MISSING` exit-`2` remediation. Slimmed `conformance.py` (`safe_io`) to `7` black-box cases plus golden vectors.
- **Packaging & 3-OS CI Verification:** Bumped `pyproject.toml`, `Cargo.toml`, `src/stigmerig/__init__.py`, `README.md`, and `packaging/pyproject-pure.toml` to `1.0.0` (`Development Status :: 5 - Production/Stable`, `dependencies = []`). Verified `Build Wheels` (`win_amd64`, `manylinux_x86_64`, `macosx_arm64`, `sdist`, `py3-none-any`) and `Test Suite` (Ubuntu Python 3.10/3.11/3.12 and Windows Python 3.12) green on GitHub Actions.

### Removed

- **Retired Transition Shims (`-510` deleted LOC, `-441` net LOC in `29592c3`):** Deleted `src/stigmerig/engine_shadow.py` (`195` LOC), `src/stigmerig/rust_maint.py` (`110` LOC), and four retired test files (`tests/test_engine_shadow.py`, `tests/test_conformance_shadow.py`, `tests/test_conformance_scan_shadow.py`, `tests/test_rust_maint.py`; `205` LOC) with whole-file retirement waivers archived internally.

### Fixed

- **Non-Git `gate.rs` Parity (`crates/stigmerig-scan/src/gate.rs`):** Returned a clean empty report when running `gate --changed` outside a git repository.
- **`STIGMERIG_ROOT` Validation (`crates/stigmerig-cli/src/args.rs`):** Rejected empty, whitespace-only, control-character, and invalid UTF-8 `STIGMERIG_ROOT` and `--rig-dir` values while allowing `--help` without env failure.

### Verification

- **Phase 5 Windows Exit Gates:** `55/55` Rust release tests (`clippy` `0` warnings), `2,326` pytest passed (`11` skipped, `0` failed; after `1` `0.0222 ms` jitter rerun), chaos `10,050` transitions + `105` kills (`0` undetected torn, `122.36 s`), `7/7` Rust + `7/7` Python conformance, MCP `p50=0.489 ms` / `p95=0.682 ms`, `--help` `16.017 ms`, `guide` `15.858 ms`, `refocus` `22.340 ms`, `task list` `21.741 ms`, warm `gate --changed` `28.527 ms` (`16.184 ms` OS spawn floor, `0.057 ms` parse), `0` cycles / traps / secrets, `0` runtime `Requires-Dist`, and `doctor --release-check` `ok: true`.

## [0.23.0] - 2026-12-26

### Added

- **10k Chaos Proof & Live Hard-Kill Suite (`tests/test_chaos_*`, `-m chaos`):** Executed `10,050` randomized transitions (`1,395` audit entries, `86.76 s`) and `105` live `TerminateProcess` hard-kill cycles (`73` `IN_TX` kills / `69.5%`, `32` acked commits, `0` undetected torn states, `122.36 s`) with `STIGMERIG_CHAOS_SEED=20260230`. Enforced `audit.db`-authoritative `TORN_COUPLED_TX` reconciliation on coupled `queue.db` + `audit.db` WAL commits.
- **Preview-First Worktree Reconciler & Quarantine (`gitops.py`, `wave.py`, `doctor.py`):** Extended `worktree prune` and `worktree recover` with `--dry-run` default and `clean_orphan` / `dirty_orphan` / `live_pid` classification. Added `require_clean=True` on `remove_worktree` (no `--force --force` in reconcile paths) and `DIRTY_ORPHAN_HOLD` quarantine inside waves (`exit_code=0`).

### Changed

- **Persistent Stdio MCP `< 1 ms` p95 (`mcp_server.py`, `mcp_inproc.py`):** Shipped stdio-only MCP (deferring HTTP MCP and native Rust MCP past `v1.0` GA). Cut warm p95 from `25.6936 ms` (`audit_rbac=True`) down to **`0.510 ms` p50 / `0.923 ms` p95** (`STIGMERIG_MCP_P95_MS=2.0`, `200` samples after `20` warmups) via single-stat `rig.json` caching and buffered best-effort `mcp_rbac_stats.json` flushing while keeping `_log_rbac_deny_worm` synchronous.
- **Federated Press Airgap Hardening (`ui_federation.py`, `press.py`):** Unified sentinel ancestor checks onto `safe_io` across federated reads, excluded sentinel/personal items by default unless `admin` passes explicit `--allow-personal`, and excluded `allow_personal` from MCP Press schema.
- **Verification & Release Notes:** `2,325` pytest passed (`11` skipped, `0` failed), `52/52` Rust release tests (`clippy` `0` warnings), `7/7` + `12/12` shadow conformance, `0` cycles / secrets / traps, `1,218` intact audit entries, `dependencies = []`. Updated [docs/RELEASE_NOTES_V023.md](docs/RELEASE_NOTES_V023.md) for local `v0.23.0` closure; see [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

## [0.22.0] - 2026-12-26

### Added

- **Option `1b` Detached Ed25519 Receipts (`crates/stigmerig-domain/src/receipts.rs`, `src/stigmerig/ed25519_verify.py`):** Added pure-Rust `ed25519-dalek` signing (seed read directly into `Zeroizing<[u8; 32]>`, hand-rolled RFC 4648 base64 codec, single `BTreeMap` canonicalizer with `STIGMERIG-RECEIPT-V1` prefix) plus a pure-stdlib RFC 8032 Python verifier fallback (`dependencies = []`). Added `receipts.trusted_public_keys` allowlist in `rig.json` with `--public-key` override (`RECEIPT_UNTRUSTED_KEY` exit `1`), `audit receipt --entry-id --out`, `audit verify --receipt --public-key`, and `ed25519_receipt` witness anchor verification in `nist_report.py`.
- **Canonical 36-Tool x 5-Role MCP RBAC & Actor Binding (`capabilities.py`, `mcp_guard.py`, `mcp_server.py`):** Generated `readonly`, `builder`, `verifier`, `auditor`, and `admin` presets across all 36 in-process tools; added `McpPermissionError(AirgapViolation)` mapped to `-32001`; wired `_COMPANION_SPECS` path checks and `resources/list` + `resources/read` RBAC; enforced exact `STIGMERIG_MCP_ACTOR` match when set and synthetic `mcp:<role>:<session_id>` anti-self-approval when unset; cached ancestor sentinel scans above `config.repo_root` once at startup.
- **150-Vector Adversarial Manifest (`tests/data/adversarial_vectors_v022.json`):** Verified `150` distinct exploit pairs (`184` adversarial tests passed, `2` Windows symlink skips, `0` failures) alongside `41` RBAC tests, `2,300` total pytest passed (`0` failed, serial MCP `p50=2.486 ms` / `p95=4.358 ms`), `52/52` Rust release tests, `7/7` standard and `12/12` shadow conformance, `0` cycles, `0` clones, and `0` secrets findings.

### Changed

- **Six-Class I/O, Terminal, and Path Hardening (`safe_walk.rs`, `safe_io.py`, `crates/stigmerig-store`):** Enforced Unix `O_CLOEXEC`, Windows std-only `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, reparse attribute (`0x400`) and hardlink (`st_nlink > 1`) write-target refusal, ancestor/`-wal`/`-shm` sidecar guards before `ATTACH`/`BEGIN IMMEDIATE`, Python `lstat`-before/`fstat`-after `(st_dev, st_ino)` checks, unified escape/Unicode sanitizers, and bounded two-pass percent-decode sentinel path redaction.
- **Breaking Upgrade Note (`MCP_ROLES_UNSET_READONLY`):** Unset `mcp.roles` in `.stigmerig/rig.json` now fails closed to `readonly`, `mcp.audit_rbac` defaults to `True`, and `stigmerig doctor` emits `MCP_ROLES_UNSET_READONLY`. Sigstore, RFC 6962 proofs, and NIST/CAISI bundles remain deferred post-`v1.0`; `STIGMERIG_ENGINE=python` fallback stays supported through `v0.23.0`.
- **Release Notes:** Updated [docs/RELEASE_NOTES_V022.md](docs/RELEASE_NOTES_V022.md) for local `v0.22.0` closure; see [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

## [0.21.0] - 2026-12-26

### Added

- **Linear DFA Trap Migration & `--strict-dfa` (`traps_engine.py`, `traps_packs.py`, `.stigmerig/traps.json`):** Rewrote `TRAP-PY-002`, `TRAP-VER-001`, and `TRAP-STIG-003` into linear Thompson DFA patterns (`flags: "MULTILINE"`), split `TRAP-VER-002` into language-scoped `TRAP-VER-002A/B/C` (`15` starter traps), kept `TRAP-PY-001` allowlisted with a deterministic indent post-check and Python fallback, and added `--strict-dfa` support to `traps verify` and `traps scan`.
- **UI Mutation Split (`src/stigmerig/ui_mutations.py`):** Extracted UI mutation handlers into `ui_mutations.py` with zero direct or deferred import cycles while preserving legacy test patch re-exports in `ui_actions.py`.

### Changed

- **Subtractive Hardening II (`-558` net Python LOC):** Trimmed redundant helpers across `traps_engine.py`, `traps_cli.py`, `leaks.py`, `gate.py`, `cli.py`, `cli_dispatch.py`, `db_helpers.py`, `db_tasks.py`, `telemetry.py` (Mermaid renderer kept live), and `policy.py` (`39,583` raw / `34,921` non-blank LOC, `-586` raw / `-501` non-blank across `66` files; `max_fan_in = 35`, `gini = 0.3919`, `0` cycles, `0` clones, `0` expired `@remove-when`). Remaining `-10,623` deletion debt carried to `v1.0.0` GA cutover; `STIGMERIG_ENGINE=python` fallback preserved through `v0.23.0`.
- **4-Chunk UI Companion Density & Mobile Header:** Quarantined diagnostic metadata into collapsible drawers across `tasks_view.js` and `companion.html`, tightened `style.css` / `shell.js`, removed the unused private import in `ui_server.py`, and fixed mobile `390x844` header clipping with a two-row flex layout (`92.8%` desktop / `90.0%` mobile canvas, `0` errors).
- **Release Notes:** Updated [docs/RELEASE_NOTES_V021.md](docs/RELEASE_NOTES_V021.md) for local `v0.21.0` closure; see [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

### Fixed

- **Rust Trap Loader & Comment Masking (`crates/stigmerig-scan/src/traps.rs`):** Fixed dual `id`/`trap_id` serde loading and comment masking so non-Rust files retain comment traps during Rust scans (`43/43` workspace release tests, `12/12` shadow parity, `2,085` pytest passed).

## [0.20.0] - 2026-12-26

### Added

- **Acyclic Four-Crate Rust Scan Engine (`crates/stigmerig-scan`):** Added parallel native scanners (`safe_walk.rs`, `lexer.rs`, `blob_cache.rs`, `traps.rs` Thompson DFA, `leaks.rs` Shannon-entropy DLP with `EphemeralSecret`, `health.rs`, leaf `clones.rs`, `topology.rs`, and `gate.rs`) depending only on `stigmerig-domain` with zero `stigmerig-store` or `rusqlite` coupling.
- **Domain Sanitizer (`crates/stigmerig-domain/src/sanitize.rs`):** Exported `sanitize_cowan_text` and `redact_sentinel_or_marker_path` for ANSI, BiDi, control-byte, and sentinel-marker redaction.
- **Pure-Rust Warm Gate Fast-Path & Benchmarks:** Added `GitChangedSnapshot` caching inside `cache/gate_blobs_v1.json` avoiding Windows `git.exe` spawns on warm runs (`gate --changed --json` `p50 = 25.538 ms`, `p95 = 31.094 ms`; `--help` `p50 = 15.774 ms`; `task list --json` `p50 = 18.764 ms`, `p95 = 23.021 ms`; 100 KB ReDoS DFA `3.631..4.501 ms`).
- **CLI Scan Wiring, Shadow Conformance & Adversarial Airgap Suite:** Wired five scan subcommands into `stigmerig-cli` (`traps scan`, `secrets scan`, `health scan`, `health topology`, `gate --changed`), extended `conformance.py --shadow` from 8 to 12 cases (`12/12` passing), and verified `33` adversarial airgap checks (`2` Windows symlink skips, `0` failures).

### Changed

- **Explicit Fail-Closed Python Fallback (`engine_router.py`):** Kept `STIGMERIG_ENGINE=python` default with zero runtime dependencies (`dependencies = []`). Non-linear traps emit `TRAP_NONLINEAR_PATTERN` (exit `2`, unless `--strict-dfa`) and `.py` health/gate scans emit `PY_AST_PARITY_UNVERIFIED` (exit `2`), both routing back to pure Python explicitly.
- **Security Hardening:** Enforced `O_NOFOLLOW`/NTFS reparse-point immunity, traversal/leading-slash/drive-prefix/NUL blocking, ANSI/BiDi payload sanitization, and fail-closed Personal Airgap Sentinel enforcement across Rust and Python scanners.
- **Release Notes & Guide:** Updated [docs/RELEASE_NOTES_V020.md](docs/RELEASE_NOTES_V020.md) for local `v0.20.0` closure; see [docs/RUST_SCAN_GUIDE.md](docs/RUST_SCAN_GUIDE.md) and [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

## [0.19.0] - 2026-12-25

### Added

- **Acyclic Three-Crate Rust Core (`crates/stigmerig-domain`, `stigmerig-store`, `stigmerig-cli`):** Added pure zero-I/O domain rules, bundled `rusqlite >= 0.37` (SQLite `3.50.2`) WAL storage with all 4 WORM triggers and coupled `ATTACH DATABASE` rollback, standalone `stigmerig-cli` binary (`2,177,536 B`, `0` external DLLs), and optional `PyO3` `abi3-py310` module (`stigmerig._stigmerig_rust`).
- **Opt-In Engine Routing & Rollback (`engine_router.py`, `engine_shadow.py`, `cli.py`):** Added `STIGMERIG_ENGINE=rust|python|shadow` defaulting to pure Python with instant zero-migration rollback. Live `shadow` mode keeps Python authoritative while comparing Rust output against an isolated `sqlite3` backup clone.
- **Dual-SQLite Health, Benchmarks, and Maintenance Governance (`doctor.py`, `conformance.py`, `scripts/bench_rust_core.py`, `rust_maint.py`, `engine_telemetry.py`, `mcp_server.py`):** Added `python_sqlite_version` and `rust_sqlite_version` to `doctor --json`, `conformance --shadow` parity runner (`8/8` passing), cold-process benchmark harness (`--help p50 = 14.265 ms`, `task list p50 = 18.976 ms`, `p95 = 24.752 ms`), weekly `rust-maint` auto-DEFER evaluator, and opt-in `STIGMERIG_ENGINE_TELEMETRY=1` logging.
- **Packaging, Tests, and Operator Guide (`pyproject.toml`, `packaging/pyproject-pure.toml`, `.github/workflows/wheels.yml`, `docs/RUST_CORE_GUIDE.md`):** Switched primary builds to `maturin` with zero runtime dependencies (`dependencies = []`), preserved pure-Python `setuptools` fallback wheel metadata, added 3-OS wheel/sdist/bench CI workflow, and added Windows concurrent Python+Rust WAL stress testing (`48/48` audit entries, identical Merkle root).

### Changed

- **Read-Only Live Store Safety (`stigmerig-store/src/tx.rs`):** Enforced `?mode=ro` URI opens with NTFS reparse-point and Unix `SQLITE_OPEN_NOFOLLOW` guards on live rigs. Restricted `immutable=1` to detached snapshot copies only.
- **Release Notes & Guide:** Added [docs/RELEASE_NOTES_V019.md](docs/RELEASE_NOTES_V019.md) and [docs/RUST_CORE_GUIDE.md](docs/RUST_CORE_GUIDE.md). Linux and macOS CI runner verification awaits first repository push (Option A local release).

## [0.18.0] - 2026-12-25

### Added

- **Extracted Leaf & Application Modules (`db_audit.py`, `db_templates.py`, `traps_lexer.py`, `cli_fast_parse.py`, `policy_format.py`, `mcp_inproc.py`):** Split pure lexers, static templates, WAL/audit ledger helpers, table-driven fast parsers, policy formatters, and all 36 in-process MCP tool handlers into focused modules.
- **Persistent Python MCP Session Cache (`mcp_server.py`, `db.py`, `db_audit.py`):** Added `_McpSessionCache`, pooled `queue.db` connection reuse via `enable_persistent_mode()`, and mtime/size-keyed `rig.json` caching (`p50=2.216 ms`, `p95=3.654 ms`, `0` child `stigmerig` spawns across all 36 core tools).
- **Predictive-Coding Errors & Guard Suites (`result_types.py`, `tests/test_mcp_persistent_latency.py`, `tests/test_zero_silent_catches.py`):** Added `format_error_text`, `err_result`, `log_suppressed_error`, persistent MCP latency/zero-spawn tests, and AST guards enforcing zero silent catches and retired aliases.

### Changed

- **Shared `safe_io.py` Primitives & 3-Layer Acyclic DAG:** Consolidated `atomic_write_text`, `has_sentinel_ancestor`, `open_regular_nonlink`, `GIT_ENV_STRIP`, and `run_git_bounded`. Slimmed all 12 oversized modules (`>1,100` LOC) while keeping `src/` `max_fan_in=30` (`<= 80`), `0` cycles, and `0` clones.
- **Zero Silent Catches:** Eliminated all 27 `except ...: pass` handlers across 14 source files with explicit narrow-exception handling or structured `log_suppressed_error` diagnostics.

### Removed

- **Retired `@remove-when v0.18.0` Aliases:** Removed `TOOL_SPECS` (`mcp_tools.py`), `COMPANION_TOOL_SPECS` (`mcp_companion.py`), and `_resolve_gate_scan_cache_meta` / legacy dual scan cache (`gate.py`).

## [0.17.0] - 2026-12-25

### Added

- **One-Command Client Compiler (`client_compiler.py`, `skills_installer.py`):** Added declarative adapter compilation from `capabilities.py` targeting active operator clients (`Claude Code`, `Gemini/Antigravity`, `Hermes`, `Cursor`) plus generic `SEP-1865 MCP` with fail-closed airgap exclusions.
- **Pure-Leaf Policy Tiers (`policy_tiers.py`, `policy.py`):** Added declarative `solo` to `team` policy tier graduation without database migration or WORM disruption, keeping SQLite audit triggers and Personal Airgap Sentinel always-on.
- **Snapshot & Tier Test Suites (`tests/test_client_compiler_snapshots.py`, `tests/test_policy_tiers.py`):** Added deterministic snapshot contract tests for compiled client outputs and policy tier graduation tests.

### Changed

- **Solo Init & Guide Integration (`cli.py`, `guide.py`, `policy.py`):** Wired client compiler CLI commands, policy tier facade, zero-knob solo `init` defaults, and updated `explain` surface counts (`41` to `44`).

### Fixed

- **Lazy `sqlite3` Import (`policy_tiers.py`):** Deferred `sqlite3` import to keep the pure policy-tier leaf module lightweight.

## [0.16.0] - 2026-12-24

### Added

- **Pure Result Kernel & Single Capability Registry (`result_types.py`, `capabilities.py`):** Added frozen `Ok`, `Err`, and `StigmerigError` types plus `format_error_json`. Added a declarative `CapabilitySpec` registry covering all 36 core MCP tools, 4 compact routers, and 5 SEP-1865 companion tools.
- **Reparse-Safe Blob-SHA Gate Cache (`gate_blob_cache.py`, `gate.py`):** Added content-addressed per-file caching at `.stigmerig/cache/gate_blobs_v1.json` with `safe_io` symlink/reparse checks, airgap exclusions, dict-order LRU eviction (`10,000` entries), atomic `os.replace` skip-and-warn handling, and `--no-cache` / `CI` / `release_check` bypass while preserving legacy `gate_scan_cache.json` compatibility.
- **Black-Box Differential Conformance Runner (`conformance.py`, `tests/test_differential_conformance.py`):** Added a stdlib-only `STIGMERIG_BIN` runner validating `--help`, `guide --json`, distinct-SoD task lifecycle and self-approval rejection, `gate --changed --json`, `traps scan --root`, `audit verify --json`, and WORM SHA-256 chain vectors with normalized volatile fields.
- **Regression & Golden Schema Tests (`tests/test_mcp_schema_golden.py`, `tests/test_capabilities_registry.py`, `tests/test_gate_blob_cache.py`):** Froze v0.15.0 MCP full, compact, and companion schemas and added unit coverage for registry parity, cache eviction/bypass, doctor reinstall hints, and guide policy validation.

### Changed

- **MCP & Guide Registry Projection (`mcp_tools.py`, `mcp_companion.py`, `guide.py`):** Projected `TOOL_SPECS` (`@remove-when v0.18.0`), `COMPACT_TOOL_MAP`, `_COMPACT_DESCRIPTIONS`, and `COMPANION_TOOL_SPECS` (`@remove-when v0.18.0`) from `capabilities.py`. Exposed validated `high_friction_globs` and capability counts in `guide --json` while keeping L1 markdown within 250 tokens.
- **SQLite Memory Mapping & Deferred Trap Imports (`db.py`):** Applied `PRAGMA mmap_size = 268435456` on queue, audit, and coupled `main`/`audit_db` connections with narrow `OperationalError` fallback and deferred `trap_file_lock` imports into call sites.

### Fixed

- **CLI Diagnostics & Grammar Alignment (`traps_cli.py`, `doctor.py`, `cli_dispatch.py`):** Added `traps scan --root <dir>` with `CONFLICTING_FLAGS` exit 2 on `--root` + `--staged`, added the one-line editable reinstall hint on `doctor --release-check` version mismatch, and updated `_fast_parse_gate` for `--no-cache` parity.

## [0.15.0] - 2026-12-23

### Added

- **MCP Task Cancel & Defer Tools (`cli.py`, `cli_dispatch.py`, `mcp_server.py`, `mcp_tools.py`, `guide.py`, `tests/test_task_cancel_and_defer.py`):** Added `task_cancel` and `task_defer` typed MCP tools, expanding `mcp_tools.py` `TOOL_SPECS` from 34 to 36 tools.

### Fixed

- **CLI Fix-Hint and Guide Alignment (`gate.py`, `guide.py`):** Replaced invalid `traps scan --changed` hint in `_GATE_FIX_HINTS` with `traps scan --staged` and updated `checkpoint create <label>` guidance to `checkpoint create --label <label>`.
- **Packaged Skill Flag Alignment (`skills/stigmerig/SKILL.md`, `skills/stigmerig-sprint-batch/SKILL.md`):** Replaced `stigmerig traps --baseline` with `stigmerig traps scan --baseline <path>`, positional `checkpoint create <epic-id>` with `--label <epic-id>`, and non-existent `--lock-tests` CLI wording with `enforce_test_lock` / `lock-tests` tag guidance.

## [0.14.0] - 2026-12-22

### Added

- **Antigravity MCP Plugin Installer (`mcp_plugin.py`, `skills_installer.py`, `guide.py`):** Added opt-in `--with-mcp-plugin` flag on `stigmerig install` (dry-run default, `--apply`, `--check`, `--uninstall`) writing `plugin.json`, `mcp_config.json`, and `assets/logo.svg` to `~/.gemini/config/plugins/stigmerig/` with sentinel and symlink/junction guards.
- **Layer 2 Zero-Dependency OS Shortcut Launcher (`ui_shortcut.py`, `ui_lifecycle.py`, `ui/stigmerig.ico`):** Added `stigmerig ui install-shortcut` / `uninstall-shortcut` (dry-run default, `--apply`, `--desktop`, `--federate`) for Windows `.lnk` (via PowerShell env vars), macOS `.app`, and Linux `.desktop`. Allowed `--ensure --open --app-window` in `ui_lifecycle.py`.
- **Desktop Native Feel Polish (`ui/manifest.json`, `ui/style.css`):** Added offline `64x64` `stigmerig.ico` to `manifest.json`, `overscroll-behavior: none`, and selective `user-select: none` on navigation chrome while keeping selectable inputs, code, hashes, and Press prose.

### Fixed

- **Antigravity Companion Entrypoints (`mcp_companion.py`):** Moved `aux_pane` and `global` entrypoints under `_meta["com.google.antigravity/ui"]` with display title `StigmeRig` while preserving standard SEP-1865 `_meta["ui"]["resourceUri"]`.

## [0.13.0] - 2026-12-22

### Added

- **Native SEP-1865 MCP App Companion (`mcp_companion.py`, `mcp_server.py`, `ui/companion/companion.html`):** Advertised `capabilities.resources`, added `resources/list` and `resources/read` serving `ui://stigmerig/companion.html` (`text/html;profile=mcp-app`; `-32002` unknown URI, `-32603` missing file), and bundled an offline single-file HTML companion via `scripts/build_mcp_companion.py` (`dependencies = []`).
- **Companion Tool Bridge (`COMPANION_TOOL_SPECS`):** Added `open_stigmerig_companion` (`aux_pane` + `global` entrypoints, optional args) and app-only `companion_state`, `companion_resolve`, `companion_get_context`, and `companion_press` routed ahead of `build_argv` while keeping `mcp_tools.py` `TOOL_SPECS` unchanged at `34` (`39` tools on `full` surface).
- **Companion Ergonomics:** Includes Needs You triage, 3-tier Press reader, `Auto`/`Obsidian`/`Daylight` theme cycle, zero `localStorage` usage (opaque-iframe safe), and host-gated `Attach Pill` (`ui/update-model-context`), `Send to Chat` / `New Bg Agent` (`ui/message`), and `Context.md` (`ui/toggle-aux-pane` with `-32601` inline fallback).

## [0.12.0] - 2026-12-22

### Added

- **Five-Tab Unified Control Plane (`src/stigmerig/ui/`):** Replaced monolithic `app.js`/`inspector.js`/`compliance.js` with a zero-build ES module shell (`shell.js`, `shared/plugin_contract.js`) exporting `SafeDOM`, `ViewRegistry`, `WidgetRegistry`, `DataStore`, `ThemeBridge`, and `DensityBridge`.
- **Views (`ui/views/`):** Added `Exceptions` (`1`, 4-chunk `Needs You` strips + File Overlap Hotspots + Solo-mode auto-hidden governance), `All Tasks` (`2`, `/` filter predicates + `J`/`K` + `A`/`R`/`C` split inspector), `Topology` (`3`, programmatic SVG wave DAG + `136px` gutter overlap arcs + mobile wave cards), `Press` (`4`, 3-tier Front Page -> Journal -> `76ch` Post monograph), and `Audit` (`5`, 4-card read-only compliance posture).
- **Read-Only Multi-Project Federation (`ui_federation.py`, `ui_lifecycle.py`, `ui_server.py`):** Added repeatable `--federate <rig_dir>` flag (rejecting `status`/`stop`, symlinks/junctions, and `DO_NOT_READ_UNLESS_REQUESTED.md` sentinels) plus `GET /api/projects` and `GET /api/epics` with weak `ETag`/`304` and `?mode=ro` SQLite connections.

### Security

- **Single-Use SSE Tickets (`ui_server.py`):** Added `POST /api/sse-ticket` (30s TTL, max 64 bounded store, atomic single-use consumption) and removed legacy `?token=<csrf>` query auth from `/api/events/stream`.
- **URL Scheme Allowlist (`plugin_contract.js`):** Added `_isSafeHref` rejecting `javascript:`, `data:`, and protocol-relative `//` URLs.

## [0.11.0] - 2026-12-22

### Security

- **Fail-Closed Witness Verification & Policy Binding (`db_helpers.py`, `nist_report.py`):** Added `verify_audit_prefix_readonly` to reject prefix equivocation attacks, embedded `policy_digest` inside annotated/signed git tag notes, failed closed on corrupt/symlinked/oversized `rig.json` and `policy.lock.json` (`_MAX_RIG_JSON_BYTES`), included policy and `.git/config` stat signatures in `_WITNESS_CACHE`, and added `--no-replace-objects` plus expanded `GIT_*` env stripping (`GIT_CONFIG`, `GIT_EXEC_PATH`, `GIT_NAMESPACE`, `GIT_REPLACE_REF_BASE`, `GIT_GRAFT_FILE`, `GIT_SHALLOW_FILE`).
- **Pushback & Gitops Hardening (`pushback.py`, `gitops.py`, `traps_config.py`):** Pinned `_has_recent_checkpoint` to the main repository whenever it is a real `.git` directory (`R2-H01`), rejected symlink/junction/gitfile `.git` entries, normalized `..` paths via `posixpath.normpath`, enforced strict schema validation and a 30s TTL on non-git topology caches, added `--no-replace-objects`, `--no-ext-diff`, and `--no-textconv` to `compute_working_tree_digest` (`R2-H02`), and supplied safe default `scan.exclude_dirs`.
- **TRAP-005 Test Hygiene (`tests/`):** Wrapped all 44 `sqlite3.connect` calls across 25 test files with `contextlib.closing()` (`44 -> 0` violations).

### Added

- **Keyboard Shortcuts & Responsive UI (`ui/`):** Added zero-`innerHTML` `1`-`5` view shortcuts, an accessible 4-group `?` keyboard shortcuts modal, editable-target guards, palette view actions, responsive `960px`/`640px` OKLCH media queries (`0px` horizontal overflow, `>= 44x44px` mobile touch targets), and 3 new deterministic Playwright screenshots (`shortcuts-modal`, `mobile-390`, `tablet-768`).
- **CLI Latency Contracts (`tests/test_cli_ergonomics.py`):** Protected cold `--help` (`SystemExit(0)` parity) and `refocus --no-git --json` latency contracts.

### Performance & Refactoring

- **Fast `--help`, Single-Pass `pycompat`, & Fewer Git Spawns (`cli.py`, `cli_dispatch.py`, `pycompat.py`, `wave.py`):** Added a lazy top-level `--help` fast path (`344.1 ms -> 129.8 ms` cold median), capped `press --format markdown` front page to 4 epics, replaced the double `ast.walk` in `pycompat.py` with a single-pass walker (`1163.5 ms -> 1072.7 ms`), and dropped 2 redundant `git.exe` spawns per worktree stage in `wave.py`.
- **Subtractive Consolidation (`safe_io.py`, `traps_freshness.py`, `telemetry.py`, `ui_actions.py`):** Consolidated duplicate `_LINK_REPARSE_TAGS` and `_is_link_or_junction` guards onto leaf `safe_io.py` (`-38` net LOC) and simplified 3 `CC=15` units (`traps_freshness.py` `15->9`, `telemetry.py` `15->11`, `ui_actions.py` `15->13`; `-53` net LOC).

## [0.10.0] - 2026-12-21

### Added

- **Opt-In CI Policy & Enterprise Local-Receipt Guard (`policy.py`):** Added opt-in `rig.json` `"ci"` block validation (`provider`, `repo`, `require_remote`, `required_workflows`, `require_clean_tree`, `digest_max_bytes`), `ci_policy()`, and `reject_local_receipt()`.
- **Offline Python 3.10 Compatibility Checker (`pycompat.py`, `doctor.py`):** Added opt-in `stigmerig doctor --release-check --check-python-compat` using `ast.parse(..., feature_version=(3, 10))` plus a guarded 3.11+ stdlib denylist, keeping default `--release-check` under `400 ms`.
- **Stage 1 & Stage 2 CI Receipts (`gate.py`, `ci_watch.py`, `cli.py`, `cli_dispatch.py`):** Added `gate --ci-record --provider local --agent <id>` and `gate --ci-watch [--ref <sha|tag>] [--timeout <sec>]` writing `ci_verified` entries to the WORM SHA-256 `audit.db` chain with `<2 KB` regex-allowlisted failure digests, ANSI/control/bidi stripping, and post-poll TOCTOU HEAD/clean re-verification.
- **Deterministic Release Manifest (`versioning.py`, `cli_dispatch.py`, `guide.py`, `docs/SOLO_TO_ENTERPRISE.md`):** Added `stigmerig version manifest [--output <file>] [--witness <file>] --json` emitting a deterministic SHA-256 manifest under `8,192` bytes, with updated guide L2 topics and graduation docs.
- **CI Workflow Hardening (`.github/workflows/test.yml`):** Added `tags: ["v*"]` push trigger and two-speed pytest split (`-n 2 --dist=worksteal -m "not serial"` plus `-n 0 -m serial`).

### Security

- Hardened `ci_watch.py`, `policy.py`, `gate.py`, and `versioning.py` with `cwd` forwarding, `GIT_*` env stripping, `--end-of-options` guards, ASCII regex validation, digits-only run IDs, read-only SQLite URI opens, non-symlink/size-bounded witness handling, and `contextlib.closing()` (`TRAP-005`).

## [0.9.1] - 2026-12-21

### Fixed

- **Public Trap Registry Sync (`stigmerig.traps.json`, `tests/test_appsec_prereview_traps.py`):** Synced `TRAP-APP-002` (`promoted`) and `TRAP-STIG-005` (`promoted`) into `stigmerig.traps.json`, and updated `_active_registries()` so clean-room exports check the public registry while dev checkouts verify both registries.
- **Python 3.10–3.12 Compatibility (`tests/test_versioning_core.py`):** Replaced Python 3.13+ `Path.read_text(newline="")` with `Path.read_bytes().decode("utf-8")` when asserting CRLF preservation.
- **Cross-Platform CI Test Fixes (`tests/test_cycle35_hardening.py`, `tests/test_telemetry_rbac_and_badge.py`, `tests/test_ui_compliance_panel.py`):** Used mixed-case `NormCase_Inv` with POSIX-safe path aliasing in `audit_read_cache`, gated Windows backslash CLI path checks on `os.name == "nt"`, and compared raw HTTP response bytes against `compliance_path.read_bytes()` under CRLF checkouts.
- **Schema DDL Test Alignment (`tests/test_db_facade_decomposition.py`):** Updated `test_db_schema_preserves_genesis_hash_trigger_ddl` to match the Phase 2 `TRAP-APP-002`-clean concatenation and assert `GENESIS_HASH` directly inside SQLite's `verify_hash_chain` trigger SQL.

## [0.9.0] - 2026-12-20

### Added

- **Compact Default Output Budgets (`press.py`, `telemetry.py`, `guide.py`, `cli.py`, `cli_dispatch.py`):** Capped default JSON outputs under `8,192` bytes (`press --scope front_page` default `--limit 4` omitting markdown/posts unless opted in; `telemetry metrics` emitting `durations_summary` unless `--include-durations`; `guide --tier L1` returning summary topic list).
- **MCP Least-Privilege & Compact 4-Tool Surface (`mcp_server.py`, `mcp_tools.py`, `mcp_guard.py`, `cli.py`, `cli_dispatch.py`):** Filtered `tools/list` via `evaluate_tool_access()` with `mcp.roles`, added `--surface full|compact` exposing 4 router tools on both `mcp_server.py` and `stigmerig mcp` fast/full CLI parsers, and logged RBAC denials to WORM `audit.db` (`mcp_rbac_deny` with UUID4 `denial_id`) alongside an atomic `mcp_rbac_stats.json` compatibility cache.
- **CLI Ergonomics & Compound Submit (`cli.py`, `cli_dispatch.py`, `health.py`):** Grouped `--help` into 4 Cowan tiers, added `nist report` alias, accepted optional positional path on `health scan`, and added `task submit --id --gate-changed --evidence --format terse|json`.
- **Test Velocity & Contract Canary (`canary.py`, `wave.py`, `tests/conftest.py`, `pyproject.toml`):** Registered `unit`, `sqlite`, and `git_io` pytest markers, added `run_cli_inproc`, batched `wave.py::_stage_and_collect_worktree_paths` into `git status --porcelain -z` plus `git diff --cached --numstat` (fail-closed), and added topology-aware `select_affected_tests()` with `fallback_reason` metadata.
- **Core-4 Zero-Debt Request Dataclasses (`rules.py`, `db.py`, `db_helpers.py`, `plan.py`, `traps_engine.py`, `traps_cli.py`, `telemetry.py`, `wave.py`):** Introduced frozen `TaskCompletionRequest`, `ReviewSubmission`, `ApproveReviewRequest`, `TrapScanOptions`, and `WorktreeRunConfig` dataclasses with kwargs forwarding; achieved `0` Core-4 breaches across `1,680` units (`max_unit_cc: 15`) and `0` import cycles.
- **Promoted Ratchet Traps (`.stigmerig/traps.json`):** Registered and promoted `TRAP-STIG-005` (raw `json.loads(...read_text())`) and promoted `TRAP-APP-002` (`13` verified traps, `0` violations across `56` files).

### Security

- **Unified Safe JSON I/O (`safe_io.py` + 19 modules):** Added `read_regular_nonlink_json_value()` accepting dict/list JSON with recursion/size/symlink guards, migrated all raw `json.loads(...read_text())` sites, and removed duplicate `_is_link_safe` from `mcp_server.py`.
- **UI & Query Hardening (`ui_server.py`, `telemetry.py`, `db_schema.py`):** Eliminated all 4 `TRAP-APP-002` matches via static SQL query maps and validated `GENESIS_HASH` DDL concatenation; made `_check_csrf()` and `_check_sse_token()` fail closed when unset and required a loopback `Host` header.
- **Expanded Secret Scanning (`leaks.py`):** Added 8 hex-escaped provider key patterns (`ASIA*`, `sk-ant-*`, `sk-proj-*`, `xox[baprs]-*`, `hf_*`, `glpat-*`, `npm_*`, `gsk_*`), UTF-16LE BOM decoding across pattern and entropy scans, and staged `.env*` blob scanning via `git show :path`.
- **Self-Dogfooded Policy Lock (`.stigmerig/rig.json`, `.stigmerig/policy.floor.json`, `.stigmerig/policy.lock.json`):** Enabled `budgets`, `mcp.audit_rbac`, `mcp.roles`, expanded `high_friction_globs`, and exact SHA-256 `policy.lock.json` verification (`escalation_posture.status="locked"`).

## [0.8.0] - 2026-12-20

### Added

- **Deterministic Versioning Policy & Pure Core (`versioning.py`):** Added opt-in `rig.json` `versioning` policy supporting SemVer and CalVer (UTC clock), Conventional Commit classification (subject `!:` and `BREAKING CHANGE:` / `BREAKING-CHANGE:` footers), `conservative` / `standard` / `explicit` pre-`1.0.0` policies, prerelease cycling (`alpha`/`beta`/`rc`, PEP 440 rendering), auto-detection (`pyproject.toml`, `package.json`, `Cargo.toml`, `VERSION`), and literal `{version}` templates (no raw user regex).
- **Safe Multi-File Bump CLI & Guide (`cli_dispatch.py`, `cli.py`, `guide.py`):** Added `stigmerig version check`, `next`, and dry-run-default `bump` (`--apply`, `--confirm-major`, `--task`) on the fast-stateless dispatch path without increasing `cli.py:main` complexity, with Cowan-capped (`<= 4` lines) text output, human hold on major/`1.0.0` jumps, `audit.db` `version_bumped` logging, and atomic rollback on failure.
- **Policy Schema Validation (`policy.py`):** Added full `versioning` schema validation with lowercase explain codes `versioning_invalid_field` and `versioning_unsafe_target` (catalog count `39 -> 41`).
- **Polyglot Doctor Delegation (`doctor.py`):** Delegated `readme_pin_parity` in `doctor --release-check` to `check_version_targets` when `versioning` is configured (zero git calls, preserving single `pyproject.toml` read when absent).

### Security

- Enforced per-write path containment, denied segments (`.git`, `.worktrees`, `.stigmerig`, `.env*`, NTFS ADS), ancestor symlink/junction and `DO_NOT_READ_UNLESS_REQUESTED.md` sentinel re-checks, strict TOML/JSON duplicate-key and CRLF/array-table guards, duplicate-target normcase rejection, structured `DriftError`/`RollbackError` reporting, pre-write `task_id` validation, and hardened git subprocess invocation (`--end-of-options`, `-z` NUL framing, env stripping, UTF-8 decoding, `10s` timeout).

## [0.7.0] - 2026-12-20

### Added

- **Polyglot Red-First Receipt Validator (`gate.py`, `guide.py`):** Added `validate_red_receipt` and `gate --verify-red <file> --runner auto|pytest|go|cargo|vitest` with fail-closed validation across four runners, ANSI stripping, CRLF support, ancestor symlink/sentinel guards, and Cowan-capped (`<= 4` lines) quoted output.
- **Worker-Safe Test Fixtures (`tests/conftest.py`):** Added session-scoped `git` environment tuning, guarded per-worker `init_rig` template cloning, and reusable `rig_template_dir` / `git_repo_template` fixtures.
- **Delphi Roadmap:** Recorded weighted 3-seat live `NVIDIA L4` expert panel consensus and `v0.8.0` deferrals.

### Changed

- **Storage Facade Decomposition (`db.py`, `db_schema.py`, `db_tasks.py`):** Reduced `db.py` from `3,629` LOC to `1,935` LOC via acyclic `_DBSchemaMixin` and `_DBTasksMixin` mixins preserving monkeypatch hooks, zero lazy-import cycles, and co-located CAS status transitions.
- **Sub-400 ms Release Check (`doctor.py`):** Cut `doctor --release-check --json` cold median from `860.28 ms` to `169.15 ms` (`5.1x` faster) using a single `pyproject.toml` read and overlapped `gh auth token` probe with `DEVNULL` streams.
- **Fast-Parser Parity (`cli_dispatch.py`):** Aligned `_fast_parse_gate` defaults with `add_gate_parser` for `--verify-red` and `--runner`.

### Security

- Hardened `validate_red_receipt` against module-name traversal, null bytes, symlink/junction escapes, sentinel directories, outside-`ws_root` reads, ReDoS regex backtracking, and ANSI/BiDi terminal injection.
- Added `_RELEASE_UNSET` sentinel and `stdin=subprocess.DEVNULL` on the `doctor --release-check` GitHub auth probe, plus symlink/atomic-write guards on `_write_task_scaffold`.

## [0.6.1] - 2026-12-20

### Added

- **Scoped Scan Roots & `--max-files` Guard (`leaks.py`, `health.py`):** Defaulted unscoped scans to the rig's parent root instead of sweeping unrelated workspace directories, and added a `--max-files` cap to bound scan duration.
- **Shared Safe I/O & Terminal Sanitizers (`safe_io.py`, `term_sanitize.py`):** Extracted reusable regular non-link JSON readers and terminal/markdown sanitization helpers across CLI, policy, gate, and doctor paths.
- **Rework Telemetry (`db.py`, `telemetry.py`, `cli.py`):** Added `rework_rounds` tracking on task completions and telemetry rollups.
- **Release Readiness Check (`doctor.py`, `cli.py`):** Added `doctor --release-check` to detect editable package version drift, manifest release-pin mismatch, and expired task leases.
- **AppSec Pre-Review Traps (`stigmerig.traps.json`):** Added `TRAP-STIG-001` through `TRAP-STIG-003` to catch recurring security and quoting defects before review.

### Changed

- **Upstream Sprint Batch Skill (`stigmerig-sprint-batch/SKILL.md`):** Hardened with Red-First TDD evidence gates, two-speed pytest execution, scoped secrets scans, and pre-review trap checks.

### Security

- Hardened regular non-link JSON I/O with `O_NOFOLLOW | O_NONBLOCK`, `os.fstat`, Windows reparse-point checks, and `RecursionError` guards (`safe_io.py`).
- Hardened terminal and markdown sanitizers against OSC/CSI/C1/BiDi control sequences and enforced shell-safe `--rig-dir` quoting (`term_sanitize.py`).

## [0.6.0] - 2026-12-19

### Added

- **Federated Witness Posture & `--min-repos` (`press.py`, `cli_dispatch.py`, `cli.py`):** Attached allowlisted `witness_status` and strict-boolean `anchor_signed` per repo inside `build_federated_snapshot_v1()`, deduplicated `safe_path`/`repo_id` in `_run_federated_press()`, and added validated `--min-repos` (requiring `--snapshot --strict`).
- **Guided Doctor & Blocked-Gate Fix Hints (`doctor.py`, `gate.py`, `policy.py`, `guide.py`):** Added read-only `doctor --guided` (`<= 4` Cowan repair cards, zero disk writes, `--output` blocked), `format_gate_blocked_cowan()`, `format_policy_blocked_cowan()`, and `Fix:` remediation lines on blocked plain-text outputs.
- **SSH Git-Tag Witness Signing Guide (`docs/CI_SIGNED_WITNESS_RECIPE.md`):** Added hardened `git config --local gpg.format ssh` alternative with `set -euo pipefail`, `EXIT` cleanup, `allowed_signers`, and post-anchor verification.

### Changed

- **Cold-CLI Fast Path (`db_helpers.py`, `traps_config.py`, `mcp_guard.py`, `policy.py`):** Eliminated `_strptime`, `stigmerig.mcp_guard`, and eager `stigmerig.rules` imports from `policy check --json` (`231.1 ms -> 180.8 ms`, `-21.8%`) and `doctor --compact` (`295.2 ms -> 262.5 ms` quiet run, min `245.6 ms`).
- **Guide Sync (`guide.py`):** Documented `policy migrate`, `press --snapshot --min-repos`, exit code `2`, and `doctor --guided`.

### Security

- Hardened `verify_audit_witness()` and `anchor_witness_to_git_tag()` with shared `_has_unsafe_witness_git_dir()` checks (symlinks, junctions, gitfiles, `commondir`, `packed-refs`, `config`, tag ref subpaths).
- Hardened `load_rig_config()` with ancestor reparse-link checks, `O_NOFOLLOW | O_NONBLOCK`, `os.fstat`, `2 MiB` cap, 4-tuple cache key, and `RecursionError` guards; routed `_read_press_repo_id()` through `_read_rig_json_strict()`.
- Failed closed in `_is_strict_repo_ok()` when `witness_status == "invalid"`, caught `OverflowError` in `_is_finite_budget_num()`, enforced exact `datetime.datetime(...)` validation rejecting `T24:00:00Z`, and hardened Cowan sanitizers against OSC/C1/BiDi controls and spaced `--rig-dir` quoting.

## [0.5.0] - 2026-12-19

### Added

- **Federated Snapshot Envelope (`press.py`, `cli_dispatch.py`):** Added opt-in `--snapshot` (`stigmerig.press.federated.v1`) with canonical sorting, `allow_nan=False` SHA-256 `snapshot_digest`, `cowan_chunks <= 4`, and deterministic exit codes (`0`/`1`/`2`), preserving the 12-key base contract.
- **AU-10 Witness CI Recipe (`docs/CI_SIGNED_WITNESS_RECIPE.md`):** Added a hardened copy-paste GitHub Actions workflow covering isolated GPG signing, pre-sign anti-truncation checks, split governance bundle export, and strict federated fleet checks.
- **Dry-Run RBAC Migration (`policy.py`):** Added `stigmerig policy migrate --to team|enterprise` defaulting to read-only previews with starter `observer`, `builder`, and `verifier` roles and zero solo drag.

### Changed

- **Cold-CLI Lazy Dispatch (`traps_config.py`, `db_helpers.py`, `policy.py`, `plan.py`):** Decoupled `traps_config` from `traps_engine` and deferred heavy stdlib/domain imports via PEP 562 `__getattr__`. Cold 5-run medians improved to `185.3 ms` (`refocus --no-git --json`, `-28.6%`), `208.2 ms` (`policy check --json`, `-17.0%`), and `292.8 ms` (`doctor --compact`).
- **Deterministic Tie-Breaking:** Added `(repo_id, epic_id)` tie-breaker before the `limit` slice in `build_federated_press_digest()`.

### Security

- Closed all three verified LOW AppSec items from the Cycle 46 release audit (`nist_report.py`, `db.py`, `db_helpers.py`).
- Hardened `_read_rig_json_strict()` (`2 MiB` cap, `O_NOFOLLOW | O_NONBLOCK`, `os.fstat`, `RecursionError`) and routed `apply_rig_profile()`, `load_require_distinct_model_family()`, and `load_allowed_teams()` through it.
- Hardened `_load_blocker_traps_doc()` so corrupt, oversized, nested, or linked registries never clobber `traps.json`.
- Extended witness cache keys with mapping-only `anchor["ref"]` validation, 4-tuple stat signatures, and full `.git`/`packed-refs`/tag reparse-link bypasses.
- Hardened `--snapshot --strict` to exit `1` on partial `skipped_repos` and checked `abspath` ancestors in `_validate_federated_rig_path()`.

## [0.4.0] - 2026-12-19

### Added

- **Progressive Profiles & Policy CLI (`policy.py`):**
  - Added `init --profile solo|team|enterprise` for additive, idempotent graduation.
  - Added `policy check [--strict]`, `policy diff`, `policy apply`, `policy explain`, and `policy simulate`.
- **Doctor Remediation & Compliance UI (`doctor.py`, `ui/compliance.js`):**
  - Added `doctor --compact`, `--fix-preview`, `--fix [--dry-run]`, `--check-skills`, and `--markdown`.
  - Added the Compliance panel (`GET /api/policy`, `GET /api/bundle`, `GET /api/nist-report`) with strict-boolean witness badges.
- **Multi-Team Tenancy & MCP RBAC:**
  - Added `--team`, `allowed_teams`, and `mcp.roles` (`STIGMERIG_MCP_ROLE`) across `34` typed MCP tools (`26` in-process).
  - Added `telemetry rbac`, `telemetry budget`, `telemetry otel`, `telemetry bundle`, and cross-model verifier gates.
- **NIST AI Evidence & Witness Anchoring (`nist_report.py`):**
  - Added read-only `audit report` (`--require-control`, `--strict`, `--min-entries`) for local artifact subsets.
  - Added `audit witness` (`--sign`, `--anchor-git-tag`, `--verify`) and `audit verify --witness`.
  - Added `press --federate` with witness posture rollups and `gate --policy-check --entropy`.
- **Tests:** Added live E2E smoke test (`tests/test_e2e_solo_to_enterprise_smoke.py`), 300-case deterministic fuzz tests, and loader hardening regressions.

### Changed

- **Cold-CLI Performance:** Replaced `Path.as_uri()` with `urllib.parse.quote` in `open_sqlite_readonly()` and deferred `concurrent.futures` import in `traps_freshness.py`.
- **Read-Only `refocus` Bypass:** Skipped `stigmerig.db` import during `refocus` (`doctor --compact` `294.1 ms`, `policy check` `273.5 ms`, `refocus --no-git` `259.2 ms` medians).
- **Complexity Reduction:** Lowered whole-repo maximum cyclomatic complexity from `102` to `<=25` across `wave.py`, `traps_cli.py`, `traps_freshness.py`, `traps_engine.py`, `telemetry.py`, and `db.py` with zero import cycles.

### Security

- Enforced fail-closed `STIGMERIG_MCP_ROLE` checks when `mcp.roles` is configured.
- Hardened JSON and trap registry loaders with `O_NOFOLLOW | O_NONBLOCK`, `os.fstat` regular-file checks, size caps, and `RecursionError` guards.
- Checked raw un-resolved rig paths for symlinks/junctions before `Path.resolve()` in `refocus`.
- Added explicit SQLite handle closing in `refocus` and bounded Windows `PermissionError` retry in `atomic_write_text()`.

## [0.3.4] - 2026-12-18

### Changed

- Updated the bundled `stigmerig` skill router across all `21` command groups.
- Refreshed public documentation, policy schemas, and sanitized UI screenshots for `Needs You` and `Press`.
