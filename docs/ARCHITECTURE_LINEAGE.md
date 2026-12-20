# StigmeRig Architectural Decisions and Lineage

This document records StigmeRig design trade-offs, deferred scope, and rejected patterns.
Direct attribution credits the papers and open-source tools behind key modules.

## 1. Architectural Decisions (`Adopt` / `Adapt` / `Defer` / `Reject`)

StigmeRig classifies external agent patterns into four explicit engineering dispositions.
Each decision trades distributed complexity for deterministic local execution and human verification.

### Adopt

- **SQLite State Over Chat Relay**: Workers coordinate through `.stigmerig/queue.db` rows instead of long conversational prompt chains.
- **Lease-Fenced CAS Claims**: Atomic version checks and TTL leases prevent duplicate claims. Expired leases recover stalled work automatically.
- **Isolated Git Worktrees**: Parallel workers run inside `.worktrees/<ID>` branches before merging verified diffs into `main`.
- **Builder and Verifier Separation**: Closing reviewed tasks requires an independent verifier principal. Critical paths also require SHA-256 evidence.
- **Zero-Dependency Loopback UI and Pluggable Themes**: Serves optional views on `127.0.0.1` via stdlib threads, local `.woff2` fonts, and Keyed DOM updates without Electron. Release builds compile screenshots via `scripts/build_ui_screenshots.py` with DOM leak checks.
- **Bounded Waves and Review Backpressure**: Waves cap concurrency at 5 tasks. Setting `max_pending_review` throttles new claims before review queues flood.
- **Structured Altitude Oversight (`Needs You` & `Press`)**: Derives `Front Page -> Journal -> Post` digests from structured `ClosureReceipt` fields in SQLite instead of maintaining stateful persona threads.
- **Deterministic Preflight Pushback (`stigmerig-pushback`)**: Evaluates dependency cycles, blast radius, 48-hour git churn, active task overlaps, and high-friction checkpoints before edits start.
- **Deterministic Multi-File Versioning (`versioning.py`)**: Enforces SemVer or CalVer rules from `rig.json` using literal `{version}` templates instead of raw user regex. Stages changes in memory, verifies SHA-256 hashes before each write, and restores originals on failure.
- **Polyglot Red-First Receipt Gates (`gate --verify-red`)**: Validates failing TDD outputs for `pytest`, `go`, `cargo`, and `vitest` before builders modify production code.
- **Acyclic Storage Mixins (`db_schema.py`, `db_tasks.py`)**: Separates schema DDL and CRUD helpers from core CAS status transitions in `db.py` with zero lazy-import cycles.

### Adapt

- **Ratcheted Trap Baselines**: Recurring defects become `stigmerig traps --baseline` rules. Baselines block new regressions without breaking legacy files.
- **Locked Test Suites (`lock-tests`)**: `unit_tester` tasks land failing tests first. Builders cannot edit `tests/` files across waves or CLI transitions.
- **Diff Hygiene Guards**: Automated checks flag deleted assertions (`scope_hygiene_warn`), tautological tests (`vacuous_test_warn`), and oversized diffs (`max_diff_lines`).
- **Local Statistical Drift Bands**: `stigmerig telemetry bands` flags duration and diff-size outliers from SQLite without external telemetry servers.
- **Post-Ship Friction Capture and Archival**: Repeatable `--friction` flags append workflow papercuts to `friction.jsonl`. `telemetry friction --archive` rotates triaged entries during retrospectives.
- **Automated L0 and Skill Size Ceilings**: `stigmerig init --check` enforces line, token, and `SKILL.md` byte budgets (`--skills-dir`, `--max-skill-bytes`) before prompt bloat spreads.
- **Archetype Model Tiering**: `rig.json` assigns stronger models to planning and flags overprovisioned leaf checks (`tier_overprovisioned_alert`).
- **Scheduled Debt Eviction (`@remove-when`)**: `TRAP-EVG-001` tracks temporary shims and platform targets so obsolete compatibility code gets removed cleanly.
- **Learned Escalation Precedents (`escalation_precedents`)**: Persists scope-level human resolutions with 60-day TTL decay, blast-radius (`fan-in > 5`) auto-demotion, monotonic `policy.lock.json` floors, and `CODEOWNERS` enforcement.

### Defer

- **Networked Brokers and Daemons**: Single-repository workflows need no Redis, NATS, or consensus clusters. Multi-host coordination belongs in a separate layer.
- **Multi-Developer Cloud Replay**: Deterministic cloud session replay for `>10` concurrent engineers exceeds single-repository scope.
- **Autonomous Issue Triage Bots**: Background daemons polling `1,000+` remote issues belong in external CI pipelines instead of this CLI.
- **External Theorem Provers**: Standalone SMT and TLA+ solvers add heavy specification drag beyond fast `--baseline` trap checks.
- **Unguarded Massive Agent Bursts**: Running dozens of concurrent writers creates review debt faster than humans verify changes.

### Reject

- **Unstructured Peer-Chat Swarms**: Free-form agent group chats burn tokens, hide state transitions, and obscure failure attribution.
- **Self-Modifying Instruction Files**: Autonomous `AGENTS.md` edits cause policy drift. `stigmerig init --check` enforces deterministic SHA-256 markers instead.
- **Unverified Critical-Path Self-Approval**: Letting builders approve their own security or infrastructure diffs defeats independent review gates.

## 2. Direct Attribution and Lineage

- **Stigmergy**: Pierre-Paul Grasse (1959, *Insectes Sociaux* `6(1)`) defined indirect coordination through shared environment state.
- **Interpretable Context (`ICM`)**: Jake Van Clief and David McDermott ([arXiv:2603.16021](https://arxiv.org/abs/2603.16021 "paper")) formalized layered `AGENTS.md` and `CONTEXT.md` files.
- **OpenRig**: Marcus Schwarz ([mvschwarz/openrig](https://github.com/mvschwarz/openrig "repo")) inspired `--rig-dir` isolation, workflow rails, and verification overhead ratios. It also informed `Needs You` triage, tiered `Press` digests, learned escalation, and upward pushback.
- **Verification Trap Baselines**: Cursor `pstack` ([SKILL.md](https://github.com/cursor/plugins/blob/main/pstack/skills/create-formal-verification-skill/SKILL.md "skill")) and [lacuna-research-mcp](https://github.com/tiptreesystems/lacuna-research-mcp "repo") informed trap baselines and normalized blocker harvesting.
- **Deterministic Rails and Worktrees**: Anthropic ([Building Effective Agents](https://www.anthropic.com/research/building-effective-agents "essay")) and [affaan-m/ecc](https://github.com/affaan-m/ecc "repo") informed workflow rails and git worktree isolation.
- **Friction Logs, L0 Ceilings, and Throwaway Migrations**: Kent C. Dodds (*Closing the Agentic Loop*) informed post-ship friction logs and L0 size caps. Justin Poehnelt (*Agent Migrations with ast-grep*) informed pairing throwaway migration skills with shrinking baselines.

## 3. Scope and Trust Boundary

- **Independent Lineage**: Cited papers and repositories represent design inspiration rather than endorsement by any author.
- **Cooperative Local CLI**: Task leases, unkeyed SHA-256 audit chains, and `--agent` / `--verifier` flags coordinate cooperative local agents.
- **SQLite WAL Durability**: Coupled `ATTACH DATABASE` writes roll back together on runtime errors. `SIGKILL` crashes or power loss remain atomic per file.
- **Host Security Boundary**: Kernel sandboxes, workload credentials, and network firewalls belong in external host infrastructure.
