# StigmeRig

[![Test Suite](https://github.com/stigmerig-project/stigmerig/actions/workflows/test.yml/badge.svg)](https://github.com/stigmerig-project/stigmerig/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/downloads/)

StigmeRig is a local CLI tool that coordinates multiple AI coding agents inside one git repository.
Instead of passing fragile prompt chains, agents share task state in SQLite and edit files in isolated git worktrees.

![StigmeRig: Multi-Agent Coordination and Orchestration Engine](assets/stigmerig-social-preview.png)

## Why It Exists

Unconstrained AI coding teams create three operational risks: self-approved changes, missing audit trails, and review bottlenecks.
StigmeRig enforces deterministic governance locally on SQLite and git worktrees without cloud brokers or required daemons.
Engineering leaders gain tamper-evident verification receipts and measurable governance ratios before adopting multi-agent workflows.

## In Plain English: How StigmeRig Works

StigmeRig runs locally with zero runtime Python dependencies (`dependencies = []`) using a compiled Rust core (`STIGMERIG_ENGINE=rust` default, pure-Python rollback available) so multiple AI coding agents can share one repository without overwriting files or bloating chat prompts:

1. **Initialize once (`stigmerig init`)**: Creates `.stigmerig/`, `AGENTS.md`, and `CONTEXT.md` in your repository.
2. **Install AI skills (`stigmerig install --pack all --apply`)**: Installs `stigmerig`, `stigmerig-plan-review`, `stigmerig-sprint-batch`, `stigmerig-retro`, and `stigmerig-pushback` for agent clients.
3. **Discover rules on demand (`stigmerig guide --tier L1`)**: Gives agents a compact (`<= 300` token) command router instead of loading huge startup files.
4. **Build in isolated branches**: Agents claim tasks with expiring SQLite leases, edit inside `.worktrees/<ID>`, and run secret, trap, and code-health checks.
5. **Require independent sign-off**: A second verifier reviews and closes changes with SHA-256 file receipts logged to an append-only SQLite hash chain.

## Quick Install

Install StigmeRig from GitHub with `pip` or `uv`:

```bash
pip install "git+https://github.com/stigmerig-project/stigmerig.git@v1.2.1"
uv tool install "git+https://github.com/stigmerig-project/stigmerig.git@v1.2.1"
stigmerig --help
```

### Building from Source (sdist / Cargo)

Prebuilt `abi3-py310` wheels target `win_amd64`, `manylinux_x86_64`, and `macosx_arm64` with `dependencies = []`.
Unsupported hosts build from `sdist` using `cargo` (`rustc 1.101.0`) and `maturin`:

```bash
maturin build --release --features python
```

The pure-Python fallback wheel (`packaging/pyproject-pure.toml`) stays retained until Linux and macOS CI runs pass after push.
Default `STIGMERIG_ENGINE` is `rust`; set `STIGMERIG_ENGINE=python` for instant rollback.

## Design Context

StigmeRig applies biological stigmergy (Grasse, 1959) so agents coordinate via SQLite state instead of long prompt chains.
Following Brooks and Goldratt, it caps wave concurrency and requires verification receipts to prevent integration bottlenecks.
See [docs/ARCHITECTURE_LINEAGE.md](docs/ARCHITECTURE_LINEAGE.md) for architectural trade-offs and design decisions.

## Control Plane Architecture

StigmeRig runs work across five stages backed by SQLite WAL state and isolated git worktrees.

![StigmeRig Control Plane Architecture](assets/stigmerig-architecture.png)

1. **ICM and Atomic Queue (`.stigmerig/queue.db`)**: Scaffolds startup files and coordinates task claims with Compare-And-Swap leases and review backpressure.
2. **Worktree Waves (`stigmerig.wave`)**: Bounds parallel work to 3 to 5 tasks inside isolated `.worktrees/<ID>` git branches.
3. **Asynchronous Review State (`task review`)**: Moves finished work to `review`, clears the worker lease, and binds SHA-256 evidence files.
4. **Separation of Duties (`task approve`)**: Blocks self-approvals, enforces Intentional Friction rules, and records independent verifier receipts.
5. **Append-Only Audit and Telemetry (`audit.db` and `traps.json`)**: Writes trigger-protected SHA-256 hash chains, wave metrics, and deduplicated blocker traps.

## Swarm Failure Modes and Architectural Defenses

Multi-agent swarms fail predictably when unconstrained. StigmeRig provides deterministic defenses against twelve failure modes:

| Swarm Failure Mode | Pathological Behavior | StigmeRig Architectural Defense |
| :--- | :--- | :--- |
| **Split-Brain Contention** | Multiple agents claim the same task simultaneously and overwrite files. | SQLite WAL mode with atomic Compare-And-Swap (CAS) `version` leases and automated `--ttl` expiration. |
| **Self-Approval Collusion** | An implementing agent reviews or approves its own changes via identity aliases. | Rejects missing verifiers and parses composite seat components across `/`, `@`, and `:` delimiters. |
| **Audit Ledger Tampering** | Agents rewrite task history or delete failed execution traces. | Unkeyed SHA-256 hash chain with SQLite triggers blocking `UPDATE` and `DELETE` operations. |
| **Context Window Blowout** | Agents pass unbounded conversational history, exhausting token budgets. | Environmental stigmergy coordinates through compact SQLite state transitions and scoped task files. |
| **Recursive Swarm Traps** | Agents cycle endlessly on edge cases or expand task scope. | Workflow rails guide archetype transitions (`diff_synthesizer` to `unit_tester` to `policy_gatekeeper`). |
| **Verification Bureaucracy ("DMV Trap")** | Review ceremony outnumbers implementation work and stalls delivery. | Tracks `verify_only_ratio <= 0.30`, `dmv_alert`, and `ceremony_ratio` across leaf archetypes. |
| **Downstream Review Flood** | High-velocity agents generate excessive pull requests that overwhelm reviewer capacity and stall releases. | Atomic review-queue backpressure (`max_pending_review`) in `rig.json` throttles new claims until reviews complete. |
| **Unverified Critical-Path Self-Approval** | Autonomous agents bypass oversight or self-approve high-risk security, infrastructure, or release tasks. | Intentional Friction gates (`high_friction_tags`, `high_friction_globs`) forbid self-approval and mandate SHA-256 evidence. |
| **Brownfield Trap Overload** | Enabling strict static traps on mature legacy repositories produces overwhelming scan noise and blocks adoption. | Baseline ratchets (`--baseline` and `--write-baseline`) snapshot legacy violations and fail only on net-new infractions. |
| **Amnesiac Repeat Failures** | Agents hit identical blockers repeatedly without retaining institutional memory. | Deduplicates normalized failure signatures in `.stigmerig/traps.json`, flagging `promotion_candidate` at `occurrences >= 3`. |
| **Parallel Branch Collisions** | Concurrent workers corrupt shared working trees or leave half-merged conflicts. | `WorktreeManager` and `WaveRunner` enforce 3 to 5 wave caps, clean-tree checks, and `git merge --abort` rollback. |
| **Parent-Board Clobbering** | Subproject swarms overwrite root workspace queues, boards, or trap registries. | `--rig-dir` and `STIGMERIG_ROOT` isolate local `queue.db`, `<rig_dir>/Task_Board.md`, and `<rig_dir>/traps.json`. |

## Threat Model and Scope Boundaries

StigmeRig coordinates cooperative local agents inside a shared repository. It is not a kernel sandbox or asymmetric non-repudiation gateway.

- **Local Process Isolation**: Git worktrees, resolved path containment, and atomic SQLite leases isolate concurrent branch edits and block path escapes.
- **Cooperative Identity Boundaries**: CLI flags (`--agent`, `--verifier`) enforce workflow separation and anti-self-approval rails across cooperative processes rather than adversarial OS boundaries.
- **Optional External Sandboxes**: Pair StigmeRig with external containers (Docker, Podman, Firecracker), proxies, or model gateways for untrusted code or network isolation.
- **Target Scale (`1-5` Engineers)**: Ships prebuilt `abi3-py310` Rust wheels (`dependencies = []`) plus a pure-Python rollback for under `50` active tasks. CLI workflows run with zero required daemons, and `stigmerig ui` adds an optional loopback board.
- **Excluded Overhead**: Per-task file allowlists (`--allowed-globs`), local HMAC key rotation, lockfile re-hashing, issue-polling mirrors, and embedded vector stores stay external to protect velocity.

## Security and Concurrency Invariants (v0.3.0)

StigmeRig enforces operational security and concurrency invariants across all workflows:

- **Lease-Bound Compare-And-Swap (`CAS`) Transitions**: Status changes verify active lease ownership, unexpired timestamps, and atomic version checks. Parent epics also verify child task completion before closing.
- **Review and Approval Separation**: `task review` transitions tasks to `review`, clears the lease, and binds SHA-256 evidence. `task approve` transitions `review` to `done` and enforces distinct verifiers.
- **Atomic Review-Queue Backpressure**: SQLite subqueries throttle new claims when pending reviews reach `max_pending_review` in `rig.json`.
- **Intentional Friction on Critical Paths**: Tasks matching `high_friction_tags` or `high_friction_globs` forbid self-approval and require independent verification evidence.
- **Resolved Path Containment**: Task identifiers must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`. Task files and `.worktrees/<TASK_ID>` directories enforce resolved path containment.
- **Forensic Worktree Retention**: When an action raises an exception, StigmeRig marks the task `blocked`. The runner retains the isolated worktree on disk for inspection.
- **Coupled Queue-Audit Transactions**: Single-connection `ATTACH DATABASE` writes roll back `queue.db` and `audit.db` together on runtime exceptions. SQLite WAL mode keeps multi-file commits atomic per file during `SIGKILL` crashes or power loss.
- **Cooperative Trust Boundary**: CLI flags such as `--agent` and `--verifier` enforce workflow separation across cooperative local agents.

## v1.2.0 Highlights

See [docs/RELEASE_NOTES_V120.md](docs/RELEASE_NOTES_V120.md) and [CHANGELOG.md](CHANGELOG.md) for full release details.

```bash
stigmerig install --with-hooks --harness auto
stigmerig task claim --id TSK-1 --agent builder/a --paths src/module.py
stigmerig refocus --task TSK-1
```

- **Pre-Tool Hook Guard (`hook pre-tool`)**: Runs a `<= 35 ms` Rust pre-tool guard before agent file writes.
- **Client Hook Installer (`install --with-hooks`)**: Detects Claude Code, Antigravity, and Cursor `.cursor/hooks.json` and asks before wiring hooks.
- **Advisory Path Claims (`task claim --paths`)**: Declares intended edit paths and records `scope_drift` and `collateral_edit_warn` signals.
- **Scoped Task Refocus (`refocus --task`)**: Emits `<= 400`-token evidence packets with sentinel redaction and explicit `--allow-personal` gating.
- **Blast-Radius Triage (`Needs You`)**: Sorts `Needs You` cards by blast-radius risk with SafeDOM badges.
- **Worktree Slot & Disk Telemetry**: Adds race-free `STIGMERIG_WORKTREE_SLOT` allocation and stale worktree disk MB reporting in `doctor`.

## v1.1.0 Highlights

- **Reference Evidence Verifier (`traps verify-references`)**: Validates `reference_digest.json` Schema v1 captures, SHA-256 hashes, magic bytes, and anti-gaming rules. Opt in via `rig.json` `reference_evidence` (`enforce`, `required_tags`, `ttl_days`, `ci_manifest_only`, `shared_cache_dir`).
- **Balanced Layer-2 Execution Contract (`rig.json` `execution_contract`)**: Embeds a 39-word neutral execution contract in `TSK-*.md` scaffolds. Opt in via `execution_contract: "default"` or custom lines for matching Python and Rust `task claim` output.
- **TypeScript Hygiene & Co-Change Topology**: Adds `TRAP-TS-003` and git co-change coupling analysis in `health topology`.

## v1.0.0 GA Highlights

`v1.0.0` promotes StigmeRig to `Production/Stable` with frozen SemVer `1.0` contracts and zero runtime Python dependencies (`dependencies = []`). See [docs/RELEASE_NOTES_V100.md](docs/RELEASE_NOTES_V100.md) and [CHANGELOG.md](CHANGELOG.md):

- **Rust-Default Core & Parallel Scan Engine**: Routes hot-path CLI and scan commands through four acyclic crates (`stigmerig-domain`, `stigmerig-store`, `stigmerig-scan`, `stigmerig-cli`). Default `STIGMERIG_ENGINE=rust` keeps instant rollback via `STIGMERIG_ENGINE=python`. See [docs/RUST_CORE_GUIDE.md](docs/RUST_CORE_GUIDE.md) and [docs/RUST_SCAN_GUIDE.md](docs/RUST_SCAN_GUIDE.md).
- **Linear-Time Thompson DFA Traps (`--strict-dfa`)**: Compiles active trap rules into non-backtracking `O(n)` automata (`3.4-4.0 ms` on 100 KB pathological inputs). Non-linear traps fall back explicitly to Python unless `--strict-dfa` is passed.
- **Detached Ed25519 Receipts & 5-Role MCP RBAC**: Signs audit entries with pure-Rust `ed25519-dalek` (`audit receipt`, `audit verify --receipt`) and verifies via a pure-stdlib RFC 8032 verifier against `receipts.trusted_public_keys`. Unset `mcp.roles` fails closed to `readonly` across all `41` full MCP tools (`36` core + `5` companion) and `4` compact routers.
- **Sub-Millisecond Persistent Stdio MCP**: Serves warm tool calls at `p50=0.489 ms` / `p95=0.682 ms` (`STIGMERIG_MCP_P95_MS=2.0`) with synchronous WORM deny logging and buffered telemetry stats.
- **10k Chaos Proof & Torn-Commit Reconciliation**: Verified across `10,050` randomized transitions and `105` live hard kills (`0` undetected torn states). Enforces `audit.db`-authoritative `TORN_COUPLED_TX` diagnostics, preview-first `worktree prune/recover --dry-run`, and airgap-enforced `press --federate`.
- **Frozen Contracts & Roadmap**: Normative SQLite WAL, JSON-RPC `2.0`, CLI, and wheel/`sdist` specs live in [docs/CONTRACTS_V1.md](docs/CONTRACTS_V1.md) and [docs/ROADMAP_V1.md](docs/ROADMAP_V1.md).

## v0.8.0 Release Notes

Release `v0.8.0` adds opt-in deterministic versioning controls with zero runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md):

- **Deterministic Versioning Policy (`versioning.py`)**: Configures SemVer or CalVer (UTC clock) rules once inside `rig.json`. Supports Conventional Commits (`!:` subjects and `BREAKING CHANGE:` footers), `conservative`/`standard`/`explicit` pre-`1.0.0` policies, prerelease cycling, and PEP 440 rendering.
- **Safe Multi-File Bump CLI (`stigmerig version`)**: Adds `check`, `next`, and dry-run-default `bump` (`--apply`, `--confirm-major`, `--task`) on the fast-stateless dispatch path. Uses literal `{version}` templates (no raw user regex) and holds major/`1.0.0` jumps for human confirmation.
- **Atomic Rollback & Audit Ordering**: Re-verifies path containment, sentinel directories, and SHA-256 hashes before each write. Restores modified files on write or `audit.db` `version_bumped` failures with structured `DriftError` and `RollbackError` states.
- **Policy Schema & Polyglot Doctor Delegation**: Validates `versioning` in `policy check` with lowercase codes `versioning_invalid_field` and `versioning_unsafe_target` (`41` explain codes). Delegates `readme_pin_parity` in `doctor --release-check` to `check_version_targets` without running git.

### v0.7.0 Highlights

Release `v0.7.0` improved storage modularity, test speed, and polyglot TDD validation with zero runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md):

- **Polyglot Red-First Receipt Validator (`gate --verify-red`)**: Validates failing TDD receipts across `pytest`, `go`, `cargo`, and `vitest` (`--runner auto|pytest|go|cargo|vitest`). Strips ANSI codes, blocks symlink/sentinel escapes, and caps text output to four Cowan lines.
- **Storage Facade Decomposition (`db_schema.py`, `db_tasks.py`)**: Split `db.py` from `3,629` LOC to `1,935` LOC via acyclic mixins. Keeps core CAS status transitions co-located with coupled queue-audit transactions and zero lazy-import cycles.
- **Worker-Safe Test Fixtures (`tests/conftest.py`)**: Added guarded per-worker `init_rig` template cloning and session-scoped git environment settings for parallel test runs.
- **Sub-400 ms Release Check (`doctor --release-check`)**: Cut cold median runtime from `860.28 ms` to `169.15 ms` using one `pyproject.toml` read and an overlapped `gh auth token` probe.

## v0.6.1 Release Notes

Patch release `v0.6.1` hardens scanning, I/O safety, rework telemetry, and release verification with zero external runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md):

- **Scoped Scan Roots & `--max-files`**: Defaults `secrets scan` and `health` scans to the rig's parent root with a `--max-files` cap.
- **Shared `safe_io.py` & `term_sanitize.py`**: Centralizes non-link regular JSON I/O (`O_NOFOLLOW | O_NONBLOCK`, `os.fstat`, Windows reparse-point checks, `RecursionError` guard) and OSC/CSI/C1/BiDi sanitization.
- **Rework Telemetry & `doctor --release-check`**: Adds `rework_rounds` tracking and `doctor --release-check` for editable version drift, README/manifest parity, expired leases, `gh` auth, and skill stamp drift.
- **AppSec Pre-Review Traps**: Adds `TRAP-STIG-001` through `TRAP-STIG-003` and hardens the bundled `stigmerig-sprint-batch` skill.

### v0.6.0 Highlights

Post-`v0.5.0` work was released as `v0.6.0` with zero external runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md), [docs/SOLO_TO_ENTERPRISE.md](docs/SOLO_TO_ENTERPRISE.md), and [docs/CI_SIGNED_WITNESS_RECIPE.md](docs/CI_SIGNED_WITNESS_RECIPE.md):

- **Federated Witness Posture & `--min-repos`**: `press --federate --snapshot` attaches allowlisted `witness_status` and strict-boolean `anchor_signed` per repo, deduplicates `safe_path`/`repo_id`, and supports `--min-repos` (with `--snapshot --strict`).
- **Guided Doctor & Blocked-Gate Fix Hints**: Read-only `stigmerig doctor --guided` emits `<= 4` Cowan repair cards (`--output` blocked, zero disk writes). Blocked `gate` and `policy check` plain-text outputs include single-line `Fix:` remediation lines.
- **Cold-CLI Fast Path**: Removed eager `_strptime`, `mcp_guard`, and `rules` imports from `policy check --json` (`180.8 ms` median) and `doctor --compact` (`262.5 ms` quiet median, `245.6 ms` min).
- **SSH Witness Signing & Loader Hardening**: Added SSH git-tag signing to [docs/CI_SIGNED_WITNESS_RECIPE.md](docs/CI_SIGNED_WITNESS_RECIPE.md) and hardened `load_rig_config()`, witness `.git` checks, and Cowan control-character sanitization.

### v0.5.0 Highlights

Post-`v0.4.0` work was released as `v0.5.0` with zero external runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md), [docs/SOLO_TO_ENTERPRISE.md](docs/SOLO_TO_ENTERPRISE.md), and [docs/CI_SIGNED_WITNESS_RECIPE.md](docs/CI_SIGNED_WITNESS_RECIPE.md):

- **Federated Snapshot Envelope**: Opt-in `press --federate --snapshot` (`stigmerig.press.federated.v1`) with canonical SHA-256 `snapshot_digest`, `cowan_chunks <= 4`, and exit codes `0`/`1`/`2`.
- **AU-10 Witness CI Recipe & Dry-Run RBAC Migration**: Added [docs/CI_SIGNED_WITNESS_RECIPE.md](docs/CI_SIGNED_WITNESS_RECIPE.md) and read-only-by-default `stigmerig policy migrate --to team|enterprise`.
- **Lazy CLI Dispatch & AppSec Hardening**: Decoupled `traps_config.py` with PEP 562 `__getattr__` (`refocus --no-git --json` `185.3 ms` median) and hardened `_read_rig_json_strict()` and non-clobbering `_load_blocker_traps_doc()`.

### v0.4.0 Highlights

Post-`v0.3.4` work was released as `v0.4.0` with zero external runtime dependencies (`dependencies = []`). See [CHANGELOG.md](CHANGELOG.md) and [docs/SOLO_TO_ENTERPRISE.md](docs/SOLO_TO_ENTERPRISE.md):

- **Progressive Profiles & Policy CLI**: `stigmerig init --profile solo|team|enterprise` merges additive policy tiers idempotently. `stigmerig policy check [--strict] | diff | apply --profile <tier> [--dry-run] [--backup] [--json]` validates `rig.json` fail-closed (exit `0/1/2`), previews upgrades without secrets, and rolls back on failure. `stigmerig doctor [--compact] [--fix-preview] [--check-skills] [--markdown] [--json] [--strict]` runs 4-chunk checks in under `300 ms` and exports redacted Markdown reports.
- **Tenancy, MCP RBAC & Cross-Model Gate**: Adds `--team` and `allowed_teams` scoping with per-tool `mcp.roles` (`STIGMERIG_MCP_ROLE`) across `34` typed MCP tools. Supports opt-in `mcp.audit_rbac` counters (`telemetry rbac [--strict] --json`, `stigmerig_telemetry_rbac`, `stigmerig_telemetry_bundle`, `stigmerig_telemetry_bands`, `stigmerig_telemetry_metrics`, `stigmerig_telemetry_friction`, and `stigmerig_policy_diff`) and `require_distinct_model_family` verification.
- **Telemetry, Budgets & DLP**: Tracks `--tokens-in/--tokens-out/--cost-usd` usage and `telemetry budget [--strict] --json` circuit breakers. Exports `telemetry otel` GenAI and governance spans (`mcp_rbac`, `audit_chain`; MCP: `stigmerig_telemetry_otel`). Adds `gate --progress --entropy` with `gate_scan_cache.json` and `secrets scan --entropy`.
- **NIST Evidence, Witness & Federation**: Adds read-only `audit report [--require-control <id>] [--strict] [--min-entries <n>]` (local subset only), `audit witness --anchor-git-tag` / `--verify [--min-entries <n>]`, and `audit verify --witness <path> [--min-entries <n>] [--json]` (MCP: `stigmerig_audit_verify`). Exports and offline-verifies redacted bundles via `telemetry bundle [--manifest | --verify-manifest <m> | --verify-bundle <b>] [--min-entries <n>]`. `gate --policy-check` adds opt-in policy gating. `press --federate <rig_dir> [--strict]` rolls up `policy_status` and `mcp_rbac_deny`.

## v0.3.4 Release Notes

StigmeRig `v0.3.4` updates public documentation, skills, policy references, and UI screenshots for the `v0.3.3` oversight suite:

- **Core Skill Router Sync (`stigmerig`)**: Updates `stigmerig guide --topic` coverage to all `21` command groups (`pushback`, `press`, `escalation`, `doctor`, `policy`) and documents preflight and digest steps.
- **Public Docs & Policy Schemas**: Documents `Needs You` and `Press` controls in `docs/UI_AND_THEMING.md` and OpenRig updates in `docs/ARCHITECTURE_LINEAGE.md`. Adds `escalation_policy`, `policy.lock.json`, and environment variables to `README.md`.
- **Refreshed Sanitized Screenshots**: Adds clean synthetic captures for the `Needs You` triage deck and 3-tier `Press` view alongside updated Apiary Daylight and Obsidian views.

## v0.3.3 Release Notes

StigmeRig `v0.3.3` adds Altitude Oversight (`Needs You` and 3-tier `Press`), preflight pushback tripwires, structured closure receipts, and enterprise escalation precedents:

- **Altitude Oversight (`Needs You` & `Press`)**: `stigmerig press` emits 3-tier `front_page`, `journal`, and `post` digests. The loopback UI (`GET /api/needs-you`, `GET /api/press`, `POST /api/needs-you/resolve`) serves `ETag`/`304` triage cards, honest `PASS`/`MISS` badges, one-click resolution, and `Copy CLI` fallbacks.
- **Deterministic Preflight & `stigmerig-pushback`**: `stigmerig pushback check` evaluates cycles, blast radius, 48-hour git churn, active overlaps, and high-friction checkpoints. Bundled pack installers now distribute the `stigmerig-pushback` skill across client harnesses.
- **Structured Closure Receipts & Human-Wait Filter**: `task review`, `approve`, `done`, and `fail` record `--summary`, `--tradeoff`, `--closure-reason`, and `--gate-receipt`. `task list --status waiting_human` filters blocked tasks tagged `human-hold`.
- **Enterprise Escalation Precedents & MCP Expansion**: `stigmerig escalation` (`list`, `resolve`, `promote`, `check`, `simulate`, `export`) persists TTL-bound precedents with monotonic `policy.lock.json` floors and `CODEOWNERS` enforcement. The stdio MCP catalog adds four read-only oversight tools (`21` total).

## v0.3.2 Release Notes

StigmeRig `v0.3.2` adds concurrency hardening, isolation guards, hot-path caching, SQL query speedups, and compact machine JSON output:

- **Concurrency & Atomicity Hardening**: Wrapped `verify_audit_chain` in a single WAL snapshot and locked `archive_friction` across processes. Coupled `apply_ui_task_edit` inside queue-audit transactions and added PID-aware stale lock recovery in `trap_file_lock`.
- **Isolation & Validation Guards**: Skipped symlinks and NTFS junctions during topology walks and git lock recovery. Enforced unconditional `skills_installer` containment, stateless CLI path checks, MCP list-path typing, and `wave` boolean validation.
- **Hot-Path Performance & Ergonomics**: Added stat-keyed `load_rig_config` caching with deep-copy isolation and `O(1)` dict-indexed starter trap seeding. Added lazy instance-cached `agent_events` DDL and SQL-sorted `get_next_workflow_step`. Added `bisect` brace offsets, nested `.git` resolution in `health diff`, and `--compact` JSON output.

## v0.3.1 Security Notes

StigmeRig `v0.3.1` hardens traps, gates, SQLite transactions, MCP stdio/guard checks, and the loopback UI board:

- **Repository Traps Opt-Out & ReDoS Guard**: Repository trap auto-discovery preserves backwards compatibility when `STIGMERIG_TRUST_REPO_TRAPS` is unset (`1`). Setting `STIGMERIG_TRUST_REPO_TRAPS=0` skips `stigmerig.traps.json` and `.github/traps.json`, emits one stderr warning naming `STIGMERIG_TRUST_REPO_TRAPS=1` and `traps.registry_path`, and continues honoring explicit `--registry` flags. Non-bundled registries reject overlapping or wildcard repeated regex alternations, and per-file matches cap at `500`.
- **Loopback SSE & Origin Hardening (`stigmerig ui`)**: API handlers reject `Sec-Fetch-Site: cross-site` (`403`) and fail closed on malformed ports. SSE streams require `?token=<csrf_token>` before slot acquisition, and terminal transitions return `403`.
- **Fail-Closed Gate Git Enumeration**: `stigmerig gate` fails closed when `git` status or diff enumeration fails inside a git repository. Failures set `"git_enum": false` in `gates` while leaving success keys unchanged.
- **Cross-Model Receipt Enforcement (`traps verify-receipt`)**: Rejects empty `hunters` objects and same-family `verifier_model` self-verification (`qwen`, `gpt`, `gemma`, `claude`, `gemini`, `deepseek`, `llama`). Validates `check_class` against the allowlist and enforces `2 MiB` file limits.

## Core Features

- **Local-First SQLite WAL State**: Coordinates concurrent readers and writers in `.stigmerig/queue.db` with zero network brokers.
- **Append-Only Audit Log (SQLite Triggers + Unkeyed SHA-256 Chain)**: Protects `.stigmerig/audit.db` with SHA-256 hash chaining and SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers.
- **Review-Queue Backpressure**: Atomic SQLite subqueries throttle builder claims when unreviewed tasks reach `max_pending_review`.
- **Intentional Friction and 4-Axis PR Rubric**: Blocks self-approval, requires SHA-256 evidence, attaches `high_friction_rubric`, and logs `scope_hygiene_warn` on removed test assertions.
- **ICM Startup Scaffolding and Sync**: Generates `AGENTS.md`, `CONTEXT.md`, and `.stigmerig/rig.json` with sidecar fallback. Verifies markers and `AGENTS.md` or `SKILL.md` size ceilings via `--check` (`--max-lines`, `--max-tokens`, `--skills-dir`, `--max-skill-bytes`).
- **Post-Ship Agent Friction Log (`--friction` / `telemetry friction`)**: Captures tooling papercuts in `.stigmerig/friction.jsonl` on task close and rotates triaged entries via `--archive`.
- **Composite Anti-Self-Approval Gate**: Blocks direct and aliased self-verification across `seat/agent`, `agent@host`, and `role:agent` identifiers.
- **Non-Blocking Follow-Up Spawning**: Repeatable `--follow-up` flags on `task done` and `task approve` atomically spawn top-level `FU-` backlog tasks.
- **Rolling Git Worktree Waves**: Executes 3 to 5 tasks per batch in `.worktrees/<ID>` with archetype commit attribution and `--no-ff` merges.
- **Anti-DMV and Wave Topology Telemetry**: Computes `verify_only_ratio`, `ceremony_ratio`, `review_wait_ratio`, epic `phase_depth`, and Mermaid handoff diagrams.
- **Statistical Control Bands and Test Locks**: Evaluates Western Electric bands (`stigmerig telemetry bands`) and flags large diffs (`max_diff_lines`). Enforces `existing_only` tree test locks, `test_lock_exclude_globs`, and bounded health waivers (`--health-waiver`, `--approve-health-waiver`).
- **Subtractive Evergreen Telemetry and Freshness**: Tracks `@remove-when` expiration (`TRAP-EVG-001`), stale files, `net_loc_delta_total`, and `subtractive_task_count`.
- **Config-Driven Model Lineage and Tier Telemetry**: Maps archetype models via `rig.json` `archetype_models`, adds `WaveRunner` `Model:` trailers, and tracks `tier_overprovisioned_alert`.
- **Brownfield Baseline Ratchets**: Suppresses legacy violations using multiset fingerprints while catching net-new regressions.
- **Verification Trap Pack**: Catches skipped tests, blanket linter suppressions, ReDoS-prone regex patterns, and unverified documentation stubs.
- **Diff-Scoped Vacuous Test Guard**: Flags net-new tautological test assertions across worktree diffs and records vacuous_test_warn audit entries.
- **Rust Never-Crash Trap Pack**: Enforces `TRAP-RS-003` and `TRAP-RS-004` on production Rust code with lazy inline `#[cfg(test)]` masking.
- **Normalized Blocker Trap Harvesting**: Deduplicates recurring failure signatures in `.stigmerig/traps.json` and promotes persistent traps at three occurrences.
- **On-Demand Capability Discovery (`stigmerig guide`)**: Renders token-bounded L1 overviews (`<= 300` tokens) and L2/L3 topic references from live `rig.json` policy across 24 command groups.
- **Bundled Workflow Skills & Client Installer (`stigmerig install`)**: Installs SHA-256 stamped clean-room skills for Antigravity and Claude with `.stigmerig/overlays/<skill>.md` customization hooks.
- **Stateless ICM Sync (`init --sync-icm`)**: Updates bounded `AGENTS.md` markers on existing `.stigmerig/` setups without opening legacy `audit.db` files or creating new tables.
- **Staged & Sentinel Secret Scanning (`stigmerig secrets scan`)**: Scans working trees, `--staged` changes, and git history while honoring `rig.json` exclusions and sentinel markers.
- **Zero Runtime Package Dependencies**: Ships compiled `abi3-py310` Rust wheels and `sdist` builds with `dependencies = []` plus pure-Python stdlib fallback.

## Quick Start: The Coordination Cycle

### 1. Initialize Your Repository

Run `stigmerig init` inside any code repository to scaffold the local coordination environment:

```bash
stigmerig init
```

This generates `.stigmerig/rig.json`, initializes SQLite databases, and scaffolds `AGENTS.md` and `CONTEXT.md` onboarding files.
If `AGENTS.md` already exists, it writes `.stigmerig/AGENTS.stigmerig.md` sidecar instructions to prevent overwriting your existing directives.
Check bounded `AGENTS.md` markers, L0 limits, or `SKILL.md` byte budgets without SQLite writes. Sync markers via `--sync-icm`:

```bash
stigmerig init --check --max-lines 110 --max-tokens 2000 --skills-dir .agents/skills --max-skill-bytes 12000
stigmerig init --sync-icm
```

### 2. Create Tasks

Register work items with priority, archetype, and tags.
Priority ranks lower numbers first, so priority 10 runs before default 100:

```bash
stigmerig task create --id TASK-001 --title "Implement feature" --archetype diff_synthesizer --priority 10
```

### 3. Claim Tasks with Atomic Lease Protection

Agents claim tasks using atomic Compare-And-Swap (CAS) leases. Leases expire after a configurable TTL:

```bash
stigmerig task claim --id TASK-001 --agent AgentAlpha --ttl 1800
```

Pass `--json` to return structured claim output. High-friction tasks attach a 4-axis `high_friction_rubric` in both `task claim --json` and `task get`:

```bash
stigmerig task claim --id TASK-001 --agent AgentAlpha --json
```

### 4. Submit Tasks for Asynchronous Review

Agents submit completed work for review with SHA-256 verification evidence and optional structured closure receipts:

```bash
stigmerig task review --id TASK-001 --agent AgentAlpha --summary "Implemented auth feature" --evidence auth.py --tradeoff "Keeps 60s token cache TTL" --closure-reason no-follow-on --gate-receipt auto
```

Run deterministic preflight checks, tiered digests, and escalation simulations directly from the CLI:

```bash
stigmerig pushback check --paths src/auth.py --json
stigmerig press --scope front_page --format markdown
stigmerig escalation simulate --scope src/auth.py --decision-class security --json
```

This transitions the task to `review`, clears the lease, and records SHA-256 evidence.

### 5. Approve Reviews and Verify Hash Chains

An independent verifier validates artifacts and closes the task:

```bash
stigmerig task approve --id TASK-001 --verifier AgentBeta --evidence auth.py
```

StigmeRig rejects approvals from agents that implemented the task.
If verification fails, a reviewer rejects the submission back to `blocked` for rework:

```bash
stigmerig task fail --id TASK-001 --agent AgentBeta --reason "Missing negative boundary test"
```

Direct completion remains supported for low-friction tasks:

```bash
stigmerig task done --id TASK-001 --agent AgentAlpha --verifier AgentBeta --session-id "session-001"
```

Attach repeatable `--evidence <path>` flags to bind verification artifacts to the completion event. Each path must resolve inside the repository root. StigmeRig hashes each file in 64 KiB chunks into `task_events.payload` and `audit.db` `payload_hash`.

Capture non-blocking findings during `task approve` or `task done` with repeatable `--follow-up` flags:

```bash
stigmerig task approve --id TASK-001 --verifier AgentBeta --follow-up "Add edge test coverage"
```

Each flag atomically spawns a top-level `FU-<ORIGIN>-<SEQ>` `todo` task without blocking parent epic closure.

Log workflow papercuts during `task review`, `task done`, or `task fail` with repeatable `--friction` flags:

```bash
stigmerig task review --id TASK-001 --agent AgentAlpha --summary "Done" --friction "Missing flag docs"
```

Verify append-only SHA-256 hash chain integrity:

```bash
stigmerig audit verify
```

## Rolling Wave and Git Worktree Orchestration

Multi-process agents coordinate through `stigmerig` CLI claims, while `stigmerig.wave` pairs `WorktreeManager` with `WaveRunner` to run embedded Python callbacks across isolated worktrees.

```python
import subprocess
import sys
from pathlib import Path
from stigmerig.db import StigmeRigDB
from stigmerig.wave import WaveRunner, WorktreeManager

db = StigmeRigDB()
wt = WorktreeManager()
runner = WaveRunner(db=db, worktree_mgr=wt)

def run_tests(worktree_dir: Path) -> bool:
    return subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=worktree_dir, check=False).returncode == 0

results = runner.run_wave(
    [
        {
            "task_id": "TASK-001",
            "agent": "BuilderAlpha",
            "verifier": "TesterBeta",
            "archetype": "diff_synthesizer",
            "action": run_tests,
        }
    ],
    max_concurrency=3,
)
```

`WaveRunner` and CLI lifecycle transitions enforce seven deterministic execution invariants:

- **Bounded Concurrency**: Clamps `max_concurrency` to a ceiling of 5 tasks per wave (recommended 3 to 5).
- **Isolated Task Branches**: Creates `.worktrees/<ID>` bound to branch `task/<ID>` before invoking the worker callback.
- **Archetype Git Attribution**: Commits staged changes under `<Swarm> [<archetype>]` author metadata and `<Swarm> [orchestrator]` committer metadata.
- **Safe Non-Fast-Forward Merge**: Verifies a clean worktree, merges with `git merge --no-ff`, or runs `git merge --abort` on conflict.
- **Model Lineage and Diff Metrics**: Appends resolved `Model:` commit trailers and records `lines_added`, `lines_deleted`, `net_loc_delta`, and `files_deleted`.
- **Worktree Test Diff Audits**: Logs `vacuous_test_warn` on net-new tautological test assertions and `scope_hygiene_warn` upon builder assertion deletions.
- **Test-Suite Immutability Lock (`lock-tests`)**: Rejects non-`unit_tester` edits to `tests/` or `test_*` paths across `WaveRunner` worktrees and CLI `review`, `approve`, or `done` transitions. Blocked attempts log `test_lock_blocked` to `audit.db`. Seed `unit_tester` first to land failing tests, then run builders with `lock-tests`.
- **Polyglot Code Health & Topology Ratchets (`stigmerig health`)**: Audits Python, TypeScript/JS, Rust, and Go diffs against unit size, complexity, parameter, and near-clone limits. Runs stdlib cycle and fan-in checks without external packages.
- **Native Operational Hygiene (`secrets`, `worktree recover`, `checkpoint`, `plan`)**: Scans staged paths for leaks and clears stale git locks. Manages gated checkpoints, phase tasks, and `AGENTS.md` L0 budgets.

## Deterministic Telemetry and Trap Tracking

StigmeRig computes task durations, governance overhead, epic wave shapes, and recurring blockers directly from SQLite logs.

Render a human-readable Markdown summary table:

```bash
stigmerig telemetry metrics
```

Export structured metrics as JSON for automated CI gates or dashboards:

```bash
stigmerig telemetry metrics --json
stigmerig telemetry bands --json
stigmerig telemetry friction --limit 50 --json
```

Rotate triaged papercuts to `.stigmerig/friction.archived.jsonl` during retrospectives with `stigmerig telemetry friction --archive`.

Generate Mermaid sequence diagrams of agent handoffs with `stigmerig telemetry sequence`, or inspect drift tiers with `stigmerig telemetry bands [--json] [--output <path>]`.

### Anti-DMV Governance Ratios

| Metric Group | Key Fields | Purpose |
| :--- | :--- | :--- |
| **Anti-DMV Ratios** | `verify_only_ratio`, `dmv_alert`, `ceremony_ratio` | Keeps verify-only leaf tasks (`unit_tester`, `prose_auditor`, `policy_gatekeeper`, `topology_reader`) `<= 0.30`. |
| **Rework & Review** | `rework_tasks`, `rework_rate`, `pending_review_tasks`, `review_wait_ratio`, `review_bottleneck_alert` | Tracks contention, blocked rework, and asynchronous review wait bottlenecks. |
| **Evidence & Tiers** | `unverified_completion_rate`, `tier_overprovisioned_count`, `tier_overprovisioned_alert` | Audits SHA-256 verification receipts and frontier model overprovisioning. |
| **Subtractive Deltas** | `subtractive_task_count`, `net_loc_delta_total`, `lines_added_total`, `lines_deleted_total`, `files_deleted_total` | Measures net code reduction across completed worktree diffs. |
| **Control Bands & Diff Guard** | `control_bands`, `max_diff_lines`, `max_task_diff_lines`, `oversized_diff_tasks` | Tracks Western Electric drift tiers (`1sigma`–`3sigma`) and flags oversized task diffs (`> 400` lines by default). |
| **Epic Wave Topology** | `phase_depth`, `max_wave_width`, `topology_class` | Uses claim timestamps and Doc-Lock anchoring to classify epics (`single`, `concurrent`, `linear`, `hybrid_dag`) and wave width. |

### Deduplicated Blocker Traps

Marking a task blocked via `stigmerig task fail` records a normalized failure signature in `.stigmerig/traps.json`:

```bash
stigmerig task fail --id TASK-001 --agent AgentAlpha --reason "SQLite lock timeout on queue.db"
```

Repeated failures matching the same normalized signature increment `occurrences` instead of creating duplicate entries.
When `occurrences` reaches `>= 3`, StigmeRig sets `promotion_candidate` to `true` and surfaces the trap in telemetry reports.

### Deterministic Trap Ratchet (`stigmerig traps`)

`stigmerig traps` turns recurring blockers and anti-patterns into enforced static regex checks across 30+ polyglot file extensions.
All trap commands run standalone in CI or developer checkouts without requiring an initialized `queue.db`.

Seed opt-in starter packs when native linters are absent:

```bash
stigmerig traps seed --pack all
stigmerig traps verify
stigmerig traps scan . --json
```

Available starter packs include `generic`, `python`, `typescript`, `rust`, `go`, `verification`, and opt-in `appsec`.
Validate signed scan outputs with `stigmerig traps verify-receipt`.
The `verification` pack blocks unjustified skipped tests, blanket linter suppressions, and unresolved documentation placeholders.
The `rust` pack adds `never-crash` rules `TRAP-RS-003` and `TRAP-RS-004`.
Both rules block `.unwrap()`, `.expect(`, `panic!(`, `todo!(`, and `unimplemented!(`.
Lazy inline `#[cfg(test)]` masking exempts colocated Rust tests from production rules while keeping `TRAP-VER-001` active.
Remediations cite native static analyzer rules including `ruff PGH004`, `clippy`, and `eslint-comments`.

For mature repositories, use baseline ratchets to suppress legacy violations:

```bash
stigmerig traps scan . --write-baseline .stigmerig/traps-baseline.json
stigmerig traps scan . --baseline .stigmerig/traps-baseline.json
```

Pair one-off codebase migrations with a temporary migration skill and `--baseline` ratchets. Delete the temporary skill once baseline hits zero.

Check expiring temporary annotations (`@remove-when`) and stale tracked files against configured runtime floors:

```bash
stigmerig traps freshness . --targets-json targets.json --stale-days 180 --fail-on-expired --json
```

`traps freshness` leaves `traps scan` baseline fingerprints unchanged. Pass `--fail-on-expired` to exit `1` only on expired annotations (`TRAP-EVG-001`).

The baseline stores multiset counts per relative path, trap identifier, and snippet hash.
Scans pass when existing violations match baseline counts and fail on net-new infractions.

Promote harvested blocker candidates in-place by attaching a regex pattern, positive and negative fixtures, and prescriptive remediation (`>= 20` characters):

```bash
stigmerig traps promote --id TRAP-001 \
  --pattern '\bsqlite3\.connect\([^)]*\)' \
  --positive-fixture 'conn = sqlite3.connect(db_path)' \
  --negative-fixture 'conn = sqlite3.connect(db_path, timeout=5.0)' \
  --remediation 'Pass an explicit timeout parameter to sqlite3.connect() to prevent SQLITE_BUSY lock failures.'
```

Promotion preserves `source_traces` and `occurrences` while locking `traps.json` across concurrent processes.

## CLI and Environment Reference

Pass `--rig-dir <path>` before any subcommand to target an isolated `.stigmerig` state directory.

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `stigmerig init` | Initialize SQLite databases, `Task_Board.md`, and check or sync bounded `AGENTS.md` markers and skill budgets. | `--path <dir>`, `--no-icm`, `--check`, `--sync-icm`, `--max-lines`, `--max-tokens`, `--skills-dir`, `--max-skill-bytes` |
| `stigmerig doctor` | Run 4-chunk health triage, skill drift checks, Markdown summary, and safe allowlisted remediation. | `--compact`, `--fix-preview`, `--fix`, `--dry-run`, `--check-skills`, `--markdown`, `--json`, `--strict` |
| `stigmerig guide` | Emit L1 capability overviews (`<= 300` tokens) or L2/L3 topic details with `rig.json` policy. | `--tier L1`, `--topic <group>`, `--json` |
| `stigmerig install` | Scan client surfaces and install, sync, verify, or remove bundled skills. | `--pack`, `--harness`, `--scope`, `--dry-run`, `--apply`, `--sync`, `--check`, `--uninstall`, `--force`, `--json` |
| `stigmerig task create` | Register a task in `queue.db` and scaffold its Markdown context. | `--id`, `--title`, `--parent`, `--archetype`, `--priority`, `--tags`, `--author` |
| `stigmerig task list` | Query tasks ordered by priority and creation timestamp. | `--status <todo\|working\|review\|done\|blocked\|waiting_human>`, `--parent <id>` |
| `stigmerig task get` | Inspect full JSON metadata for a single task. | `--id` |
| `stigmerig task claim` | Acquire an atomic CAS task lease with expiration TTL. | `--id`, `--agent`, `--ttl <seconds>`, `--force-backpressure`, `--json` |
| `stigmerig task review` | Submit a working task for review with receipts and optional friction notes. | `--id`, `--agent`, `--summary`, `--verification-cmd`, `--diffstat`, `--evidence`, `--touched`, `--model`, `--tradeoff`, `--closure-reason`, `--gate-receipt`, `--friction`, `--check-code-health`, `--health-waiver` |
| `stigmerig task approve` | Approve a reviewed task with an independent verifier and optional follow-ups. | `--id`, `--verifier`, `--session-id`, `--evidence`, `--touched`, `--model`, `--summary`, `--tradeoff`, `--closure-reason`, `--gate-receipt`, `--follow-up`, `--check-code-health`, `--approve-health-waiver` |
| `stigmerig task done` | Close a task after independent verification, spawn follow-ups, record friction or diff metrics, and compute next rail step. | `--id`, `--agent`, `--verifier`, `--session-id`, `--evidence`, `--touched`, `--model`, `--diffstat`, `--summary`, `--tradeoff`, `--closure-reason`, `--gate-receipt`, `--allow-self-approval`, `--follow-up`, `--friction`, `--check-code-health` |
| `stigmerig task fail` | Mark a task blocked and deduplicate its blocker signature in `traps.json`. | `--id`, `--agent`, `--reason`, `--summary`, `--tradeoff`, `--closure-reason`, `--gate-receipt`, `--friction` |
| `stigmerig audit log` | Append a custom SHA-256 hash-chained entry to `audit.db`. | `--task`, `--action`, `--agent`, `--status`, `--payload` |
| `stigmerig audit verify` | Validate genesis continuity, SHA-256 digests, Merkle root, entry floor, witness receipt, or detached Ed25519 receipt. | `--json`, `--witness <path>`, `--receipt <path>`, `--public-key <b64>`, `--min-entries <n>` |
| `stigmerig audit receipt` | Emit a detached Ed25519-signed receipt JSON for an `audit.db` entry (requires native Rust extension). | `--entry-id <n>`, `--out <file>` |
| `stigmerig audit witness` | Export, git-tag anchor (optionally signed), or verify a redacted Merkle audit witness receipt. | `--output <file>`, `--anchor-git-tag <tag>`, `--sign`, `--verify <path>`, `--min-entries <n>` |
| `stigmerig audit report` | Export local NIST/CAISI report, verify signed witnesses, and assert required controls in CI. | `--format`, `--witness <path>`, `--require-control <id>`, `--strict`, `--output <file>` |
| `stigmerig nist report` | Alias for `stigmerig audit report` exporting local NIST/CAISI compliance summaries. | `--format`, `--witness <path>`, `--require-control <id>`, `--strict`, `--output <file>` |
| `stigmerig refocus` | Emit compact (`<= 4` chunk) current-state orientation for resuming agents. | `--no-git`, `--json` |
| `stigmerig mcp` | Launch the persistent stdio JSON-RPC 2.0 MCP server (`41` full tools or `4` compact routers). | `--surface <full\|compact>`, `--rig-dir <dir>` |
| `stigmerig version` | Check, compute next, emit release manifest, or dry-run-default bump configured version targets. | `check`, `next`, `manifest`, `bump`, `--apply`, `--confirm-major`, `--json` |
| `stigmerig board sync` | Regenerate `<rig_dir>/Task_Board.md` from `queue.db`. | None |
| `stigmerig telemetry sequence` | Emit a Mermaid sequence diagram of recorded agent handoffs. | `--task <id>`, `--output <file>` |
| `stigmerig telemetry metrics` | Export task durations, Anti-DMV ratios, wave shapes, subtractive `diff_metrics`, `mcp_rbac`, and recurring traps. | `--raw`, `--json`, `--output <file>` |
| `stigmerig telemetry bands` | Evaluate Western Electric control bands across duration and diff metrics. | `--json`, `--output <file>` |
| `stigmerig telemetry friction` | Export active post-ship friction notes or rotate triaged entries to archive. | `--limit <n>`, `--archive`, `--json`, `--output <file>` |
| `stigmerig telemetry budget` | Evaluate recorded token and USD spend against `rig.json` budgets. | `--strict`, `--json` |
| `stigmerig telemetry otel` | Export OTLP-compatible GenAI semantic and opt-in governance summary spans (`mcp_rbac`, `audit_chain`). | `--include-governance`, `--output <file>` |
| `stigmerig telemetry rbac` | Display read-only aggregate MCP RBAC allow/deny counters (stateless). | `--strict`, `--json` |
| `stigmerig telemetry bundle` | Export redacted governance bundle or verify saved bundles and manifests offline. | `--manifest`, `--verify-manifest <file>`, `--verify-bundle <file>`, `--min-entries <n>`, `--output <file>`, `--json` |
| `stigmerig traps` | Seed, register, promote, dismiss, verify, scan traps, and check annotation freshness. | `scan`, `verify-receipt`, `freshness`, `verify`, `seed`, `register`, `promote`, `dismiss`, `--registry`, `--baseline`, `--write-baseline`, `--targets-json`, `--stale-days`, `--fail-on-expired`, `--pack`, `--json` |
| `stigmerig health` | Run Core-4 polyglot unit size/CC/clone ratchets, orphan checks, and dependency cycle topology checks. | `diff`, `scan`, `topology`, `--root`, `--base`, `--fail-on-cycles`, `--max-fan-in`, `--include-lazy-imports`, `--orphans`, `--orphan-min-age-days`, `--json` |
| `stigmerig secrets` | Scan repository files, staged changes, or commit history for credential leaks. | `scan`, `--root`, `--staged`, `--paths`, `--git-history`, `--json` |
| `stigmerig worktree` | Manage isolated task worktrees or recover stale git lock files safely. | `prune`, `recover`, `--delete-branches`, `--all-locks`, `--dry-run`, `--force` |
| `stigmerig checkpoint` | Create pre-wave checkpoint tags or restore checkpoints under safety gates. | `create`, `restore`, `--tag`, `--epic-id`, `--dry-run`, `--confirm-destructive`, `--json` |
| `stigmerig plan` | Inspect Markdown plan phases and advance unseeded phases into `queue.db`. | `phases`, `advance`, `--plan`, `--epic`, `--phase`, `--dry-run`, `--json` |
| `stigmerig gate` | Run unified secrets, traps, health, test-lock, and opt-in policy checks with `gate_scan_cache.json`. | `--changed`, `--staged`, `--full`, `--task`, `--progress`, `--entropy`, `--policy-check`, `--json`, `--compact` |
| `stigmerig policy` | Validate, explain, simulate, preview, or safely apply `rig.json` policy profiles (exit `0/1/2`). | `check`, `explain`, `simulate`, `diff`, `apply`, `--profile`, `--role`, `--tool`, `--scope`, `--dry-run`, `--backup`, `--strict`, `--json` |
| `stigmerig ui` | Launch or manage the local loopback Kanban web UI. | `--ensure`, `--port`, `--open`, `--hook`, `status`, `stop`, `--json` |
| `stigmerig pushback check` | Evaluate preflight blast radius, cycles, 48-hour churn, overlap, and high-friction checkpoints. | `--paths`, `--task`, `--new-subsystem`, `--json` |
| `stigmerig press` | Emit `schema_version: 1` `front_page`, `journal`, `post`, or federated progress digests. | `--scope`, `--id`, `--format`, `--limit`, `--federate <rig_dir>`, `--strict` |
| `stigmerig escalation` | Inspect, resolve, promote, simulate, and export escalation precedents. | `list`, `resolve`, `promote`, `check`, `simulate`, `export`, `--scope`, `--scope-glob`, `--disposition`, `--principal`, `--jsonl`, `--json` |

Environment variables configure default runtime resolution:

- **`STIGMERIG_ROOT`**: Overrides the default `.stigmerig` directory when `--rig-dir` is omitted.
- **`STIGMERIG_MODEL`**: Sets fallback foundation model attribution for `task review`, `task approve`, and `task done` audit payloads.
- **`STIGMERIG_SEAT`**: Sets explicit seat attribution in completion audit payloads (falls back to `AGENT_SEAT` or agent prefix).
- **`STIGMERIG_SWARM_NAME`**: Customizes git author and committer prefixes for `WorktreeManager` and `WaveRunner` commits.
- **`STIGMERIG_POLICY_CHAIN`**: Comma-separated list of ordered enterprise escalation policy JSON files (`org -> team`) loaded before `.stigmerig/rig.json`.
- **`STIGMERIG_VERIFIED_PRINCIPAL`**: Supplies an identity-verified principal string (`<kind>:<id>`) required when `require_verified_principal` is enabled.
- **`STIGMERIG_TRUST_REPO_TRAPS`**: Set to `0` to skip auto-discovered `stigmerig.traps.json` and `.github/traps.json` while still honoring explicit `--registry` flags.

### Policy Configuration (`.stigmerig/rig.json`)

Newly initialized rigs scaffold `.stigmerig/rig.json` with default backpressure and Intentional Friction policies:

```json
{
  "version": "0.1.0",
  "icm_enabled": true,
  "max_pending_review": 3,
  "enforce_code_health": false,
  "high_friction_tags": ["security", "migration", "infra", "release", "destructive"],
  "high_friction_globs": [".github/workflows/**", "migrations/**"]
}
```

Omitted keys disable each gate so existing rigs keep backward-compatible behavior until configured.

Optional routing and evergreen freshness keys configure model lineage, tier alerts, and `traps freshness` floors:

```json
{
  "archetype_models": {
    "diff_synthesizer": "claude-sonnet-4-5",
    "prose_auditor": "claude-haiku-4-5"
  },
  "frontier_model_tokens": ["opus", "gpt-5-pro", "o3-pro"],
  "platform_targets": {
    "python": "3.10"
  },
  "freshness": {
    "stale_threshold_days": 180,
    "protected_globs": ["**/migrations/**", "**/contracts/**"]
  }
}
```

Workflow, scanner, and review settings also live in `.stigmerig/rig.json`:

- **`plans_dir` and `retros_dir`**: Set workspace directories for active plans (`docs/plans`) and retrospectives (`.stigmerig/retros`).
- **`plan_review.independence_mode`**: Select `zero_episode` (default zero-history auditor subagent), `cross_model` (independent round-2 model family), or `advisory`.
- **`traps.registry_path`**: Point trap scans to a custom registry path instead of `.stigmerig/traps.json`.
- **`scan` (`exclude_dirs`, `sentinel_filenames`, `ignore_files`) and `secrets.extra_patterns`**: Configure excluded directories, sentinel skip markers, ignored file paths, and extra secret regex rules.
- **`escalation_policy` & `policy.lock.json`**: Configure `approval_threshold`, `default_expires_days` (default `60`), `max_delegated_fan_in` (default `5`), `require_verified_principal`, `immutable_tags`, `immutable_globs`, `always_ask_globs`, and `team_members`. Pair with `.stigmerig/policy.lock.json` (`floor_sha256`) and repo `CODEOWNERS` for monotonic enterprise floors.
- **`mcp.blocked_dirs`, `mcp.sentinel_files`, `mcp.allowed_tools`, `mcp.denied_tools`, `mcp.roles`, & `mcp.audit_rbac`**: Configure directory/sentinel containment, per-tool RBAC allowlists, and opt-in bounded aggregate deny/allow counters (`mcp_rbac_stats.json`).
- **`budgets`**: Configure optional `max_tokens`, `max_usd`, and `warn_ratio` circuit-breaker ceilings evaluated by `telemetry budget [--strict] --json` and `doctor`.
- **`versioning`**: Configure opt-in SemVer or CalVer rules, Conventional Commit bump policies, `require_human_for` stops, changelog checks, and literal `{version}` file targets.

Query live CLI capabilities and active `rig.json` policy on demand without initializing databases:

```bash
stigmerig guide --tier L1
stigmerig guide --topic task --json
```

`stigmerig guide --tier L1` bounds output to `<= 300` tokens. Pass `--topic <group>` for flags, exit codes, and JSON keys.

## Deterministic Versioning (`stigmerig version`)

Add an optional `versioning` block to `.stigmerig/rig.json` to keep versions aligned across any codebase. Repositories without this block keep default behavior unchanged.

```json
{
  "versioning": {
    "scheme": "semver",
    "tag_prefix": "v",
    "bump_source": "conventional_commits",
    "pre_1_0_policy": "conservative",
    "require_human_for": ["major", "1.0.0"],
    "require_changelog_entry": true,
    "changelog_path": "CHANGELOG.md",
    "targets": [
      { "path": "pyproject.toml", "format": "toml", "table": "project", "key": "version", "render": "pep440" },
      { "path": "src/pkg/__init__.py", "format": "template", "template": "__version__ = \"{version}\"" }
    ]
  }
}
```

Run checks and preview bumps before writing files:

```bash
stigmerig version check --json
stigmerig version next --json
stigmerig version bump --dry-run --json
stigmerig version bump --level minor --apply --task TASK-101 --json
```

- **Target Formats**: Supports table-scoped `toml` edits (Python `3.10+`, no `tomllib` write dependency), strict `json` top-level keys, and literal `{version}` `template` matches (max `200` chars).
- **Auto-Detection**: When `targets` is omitted, checks `pyproject.toml`, `package.json`, `Cargo.toml` (skips `version.workspace = true`), and `VERSION`.
- **Safety & Audit**: `bump` defaults to dry-run and holds `major`/`1.0.0` jumps unless `--confirm-major` is passed. `--apply` requires an initialized `audit.db`, logs `version_bumped`, and restores originals on failure.

## Agent Runtime Integration and Sub-Project Isolation

Any coding runtime integrates with StigmeRig through CLI commands without proprietary plugins:

- **Instruction Files (`CLAUDE.md`, `.cursorrules`, `.windsurfrules`)**: Direct agents to inspect `stigmerig task list --status todo`, claim tasks via `stigmerig task claim --id <ID> --agent <name>`, and close work via `task review` or `task done --verifier <name>`.
- **Shell & Branch Workflows**: Headless subagents and CLI tools (such as Aider) invoke `stigmerig` commands over subprocess calls across isolated branches or worktrees.

### Bundled Skills and Client Installer (`stigmerig install`)

StigmeRig bundles five clean-room skills across two packs:

- **`core` (`stigmerig`)**: Provides an on-demand CLI router backed by `stigmerig guide`.
- **`workflows` (`stigmerig-plan-review`, `stigmerig-sprint-batch`, `stigmerig-retro`, `stigmerig-pushback`)**: Drives peer review, rolling-wave execution, telemetry retrospectives, and upward pushback.

`stigmerig-plan-review` defaults to `zero_episode` mode, requiring a zero-history auditor subagent or fresh session. Set `plan_review.independence_mode` to `cross_model` to require an independent model family in round two. Create `.stigmerig/overlays/<skill>.md` to layer local workspace rules onto any bundled skill without editing stamped files.

Scan client directories and manage bundled skills with `stigmerig install`:

```bash
stigmerig install --pack all --harness auto --scope project --dry-run
stigmerig install --pack all --harness all --apply
stigmerig install --check --json
```

- **Targets**: Pass `--harness auto|antigravity|claude|all` to install into Antigravity (`.agents/skills/`) and Claude (`.claude/skills/`). Auto mode detects installed clients and emits pointer-only suggestions for Cursor and Copilot.
- **Packs & Scope**: Choose `--pack core|workflows|all` at `--scope project|user`.
- **Lifecycle Modes**: Preview with `--dry-run`, write with `--apply`, upgrade with `--sync`, verify with `--check`, or remove with `--uninstall`. Pass `--force` to overwrite locally modified files and `--json` for machine output. `--sync` re-stamps unmodified skills on version drift; `--check` reports `version_drift_count` and `@v<installed>!=v<bundled>`.
- **Opt-In UI Auto-Start**: Pass `--with-ui-autostart --apply` to register SessionStart hooks without touching existing hooks. Combine `--uninstall --with-ui-autostart` to remove only the managed entry.

Isolate sub-project sandboxes from parent workspace boards with `--rig-dir` or `STIGMERIG_ROOT`:

```bash
stigmerig --rig-dir ./subproject/.stigmerig task list
STIGMERIG_ROOT=./subproject/.stigmerig stigmerig board sync
```

Isolated rigs maintain local `queue.db`, `<rig_dir>/Task_Board.md`, and `<rig_dir>/traps.json` separately without clobbering parent boards.
StigmeRig reads flat `tasks/<ID>.md` files or nested `tasks/<ID>/context.md` layouts and normalizes task event schemas and hash-chain formats automatically.

## Local Kanban UI (`stigmerig ui`)

StigmeRig includes an optional, offline-first Kanban mission control served on `127.0.0.1` using the Python standard library, bundled `.woff2` fonts, and pluggable OKLCH dark/light themes.

| Apiary Daylight (Board & Review Inspector) | Apiary Obsidian (Context & Command Palette) |
| :---: | :---: |
| ![Apiary Daylight Kanban Board](assets/stigmerig-ui-daylight.png) | ![Apiary Obsidian Command Palette](assets/stigmerig-ui-obsidian.png) |

| Needs You Triage View | 3-Tier Press Digest View |
| :---: | :---: |
| ![Needs You Triage Cards](assets/stigmerig-ui-needs-you.png) | ![3-Tier Press Digests](assets/stigmerig-ui-press.png) |

```bash
stigmerig ui --ensure --open
stigmerig ui status --json
stigmerig ui stop
```

- **Pluggable Themes**: Toggle between **Apiary Obsidian** (`obsidian`) and **Apiary Daylight** (`daylight`), or override tokens per repository in `.stigmerig/ui-theme.css`. See [docs/UI_AND_THEMING.md](docs/UI_AND_THEMING.md).
- **WORM & Security Guards**: Enforces `X-CSRF-Token`, `script-src 'self'` CSP, and sentinel checks (`DO_NOT_READ_UNLESS_REQUESTED.md`). HTTP moves cannot mark tasks `done`; approvals still require `stigmerig task approve --verifier ...`.
- **Altitude Oversight (`Needs You` & `Press`)**: `Needs You` triage cards and 3-tier `Press` digests (`Front Page -> Journal -> Post`) serve weak `ETag` (`304`) updates. Cards display honest `PASS`/`MISS` gate badges, `tradeoffs`, one-click `POST /api/needs-you/resolve` actions, and `Copy CLI` fallbacks.
- **Compliance Panel (`GET /api/doctor`, `GET /api/nist-report`, `GET /api/policy`, `GET /api/bundle`)**: Renders up to 4 Cowan-capped read-only posture cards (`src/stigmerig/ui/compliance.js`, zero `innerHTML`) plus a header deny-spike badge (`#tel-rbac-wrap`). The NIST card renders the 16-hex `content_sha256` prefix and bundle status badge. Endpoints return `400` on query params, `403` on sentinel rigs, and `Cache-Control: no-store`.
- **Keyboard Navigation**: `Ctrl+K` or `/` opens the Command Palette, `j`/`k`/`Enter` navigate cards and open the Unified Slide-Over Inspector, and `Esc` unwinds panels cleanly.

## Preflight Pushback, Press Digests, and Escalation Policy

- **Deterministic Preflight (`stigmerig pushback check`)**: Checks package-scoped dependency cycles, blast radius, 48-hour git churn, active task overlaps, and high-friction checkpoints via `pushback.py`.
- **Structured Closure Receipts**: `task review`, `task approve`, `task done`, and `task fail` accept `--summary`, repeatable `--tradeoff` (max 3), `--closure-reason`, and `--gate-receipt` (`auto` or repo-contained JSON path).
- **Derived Human-Wait Filter**: `task list --status waiting_human` filters `blocked` tasks tagged `human-hold` while keeping persisted status enums unchanged.
- **Press Digests (`stigmerig press`)**: Emits `schema_version: 1` `front_page`, `journal`, or `post` JSON and markdown digests using `rules.sanitize_repo_id()`. Pass `--federate <rig_dir>` for airgap-safe multi-repo digests with worst-case `policy_status` and summed `mcp_rbac_deny`. Add `--strict` to exit `1` on `FAIL` policy or degraded audit chains.
- **Escalation Precedents (`stigmerig escalation`)**: Exposes `list`, `resolve`, `promote`, `check`, `simulate` (dry-run), and `export --jsonl` backed by `escalation_precedents`. Enforces 60-day TTLs, fan-in (`> 5`) auto-demotion, monotonic `STIGMERIG_POLICY_CHAIN` / `policy.lock.json` (`floor_sha256`), `CODEOWNERS`, and optional `STIGMERIG_VERIFIED_PRINCIPAL`.

## Native MCP Server and Companion App (`stigmerig mcp`)

StigmeRig ships a zero-dependency `stdio` MCP server for host AI clients on Windows, macOS, and Linux.
It exposes 41 tools on the `full` surface (36 core CLI-backed tools plus 5 SEP-1865 MCP App companion tools serving `ui://stigmerig/companion.html`) and 4 routers on `--surface compact`.
Write escalation actions (`escalation resolve` and `escalation promote`) stay excluded from the CLI-backed catalog.

### Layer 1: Antigravity Plugin Companion (One Command)

Install skills and the Antigravity MCP companion plugin together (preview by default; pass `--apply` to write):

```bash
stigmerig install --pack all --harness antigravity --root /path/to/repo --with-mcp-plugin --apply
stigmerig install --pack all --harness antigravity --root /path/to/repo --with-mcp-plugin --mcp-role operator --apply
stigmerig install --pack all --harness antigravity --root /path/to/repo --with-mcp-plugin --check
stigmerig install --pack all --harness antigravity --with-mcp-plugin --uninstall --apply
```

On RBAC repos with `mcp.roles` in `rig.json`, pass `--mcp-role <role>` to set `STIGMERIG_MCP_ROLE`.
The installer validates that `<role>` exists and warns if companion tools are missing (never editing `rig.json`).
This writes `plugin.json`, `mcp_config.json`, and `assets/logo.svg` under `~/.gemini/config/plugins/stigmerig/`.
Open **StigmeRig** from the side-pane `+` menu or left sidebar after refreshing MCP servers.

### Layer 2: Desktop Launcher Shortcut (No Browser Tab Needed)

Create a Start Menu shortcut on Windows, an app bundle on macOS, or a `.desktop` entry on Linux:

```bash
stigmerig ui install-shortcut --rig-dir .stigmerig
stigmerig ui install-shortcut --rig-dir .stigmerig --apply
stigmerig ui install-shortcut --rig-dir .stigmerig --desktop --apply
stigmerig ui uninstall-shortcut --apply
```

Each shortcut runs `stigmerig ui --ensure --open --app-window` over loopback `127.0.0.1` with zero new runtime dependencies.

### Windows Client Setup (Claude Code / Desktop / Cursor / VS Code)

Set `PYTHONUTF8` to `1` and pass an absolute `--root` path because host MCP clients inherit their own working directory:

```yaml
mcp_servers:
  stigmerig:
    command: python
    args:
      - "-m"
      - "stigmerig"
      - "mcp"
      - "--root"
      - "D:\\Projects\\my-repo"
      - "--allow-rig"
      - "subproject/.stigmerig"
    env:
      PYTHONUTF8: "1"
```

### macOS and Linux Client Setup (Claude / Cursor / VS Code)

```json
{
  "mcpServers": {
    "stigmerig": {
      "command": "python3",
      "args": [
        "-m",
        "stigmerig",
        "mcp",
        "--root",
        "/Users/alice/projects/my-repo",
        "--allow-rig",
        "subproject/.stigmerig"
      ]
    }
  }
}
```

### Airgap and Rig Allowlist Policy

- **Default Allowlist**: Only `<root>/.stigmerig` is permitted unless you pass repeatable `--allow-rig <rel_path>` flags.
- **Sentinel and Blocked Directories**: Configure optional `mcp.blocked_dirs` and `mcp.sentinel_files` lists inside `<root>/.stigmerig/rig.json`. By default, `DO_NOT_READ_UNLESS_REQUESTED.md` blocks any directory subtree and its children.

## Development and Contributor Testing

Install editable development dependencies (`pytest`, `pytest-cov`, `pytest-xdist`, `pytest-timeout`) and run the verification suite before submitting changes:

```bash
pip install -e ".[dev]"
pytest tests -n 2 --timeout=120 -q
python -m stigmerig secrets scan --staged
python -m stigmerig traps scan .
python -m stigmerig health diff
```

Use `-n 2` for parallel test runs so `@pytest.mark.serial` concurrency stress tests avoid barrier contention.
