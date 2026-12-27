---
id: stigmerig_roadmap_v1
slug: roadmap-v1
title: StigmeRig Master Release Roadmap to v1.0.0
type: architecture-roadmap
status: approved
baseline_version: 0.15.0
target_version: 1.0.0
consensus_ref: factory/runs/stigmerig_v1_roadmap/CONSENSUS_REPORT.md
---

# StigmeRig Master Release Roadmap to v1.0.0

StigmeRig moves from `v0.15.0` to `v1.0.0` via a nine-release Strangler-Fig extraction into a compiled Rust core wrapped in a zero-dependency Python wheel (`dependencies = []`).
A single-family Delphi panel selected Option B (`CAND-01`, weighted score `14.5`, zero vetoes), and cross-model `R-2` confirmed the `v0.16-v0.18` foundation with a `v0.19` go/no-go gate.
Every existing SQLite WAL database, trigger-protected WORM chain, and black-box conformance contract stays intact across the full release train.

## Target Architecture: Three-Layer Hexagonal DAG

The compiled core separates pure business logic from I/O using four acyclic Rust crates (`LOC <= 60`, `CC <= 15`, `params <= 6`):

1. **Domain Core (`crates/stigmerig-domain`):** Pure Functional Core (`FC`) with zero filesystem, network, or clock I/O. Houses task state machines, CAS lease math, composite anti-self-approval, Cowan output budgeting, and `Result<T, StigmerigError>` types.
2. **Application Layer (`crates/stigmerig-store` and `crates/stigmerig-scan`):** Imperative Shell (`IS`) adapters run `rusqlite` bundled WAL transactions and `ATTACH DATABASE` rollback. They also run parallel AST health checks, linear-time Thompson DFA trap regexes, and Shannon-entropy DLP.
3. **Perimeter Layer (`crates/stigmerig-cli` and thin Python SDK shim):** Parses `CapabilitySpec` IR into a native `maturin` CLI binary, JSON-RPC 2.0 MCP tools (`full` 41 tools, `compact` 4 routers), SEP-1865 UI companion bindings, and active client adapters. Python ships only as a typed SDK shim so CLI startup avoids CPython floor latency.

No reverse dependency arrow is permitted.
`v1.0.0` ships a Hybrid Rust-Core and Python-SDK architecture.
Python retains `65` modules (`41,949` raw / `36,996` non-blank LOC) with `15` live Python subsystems.
Rust spans `39` files (`8,848` LOC) across four acyclic crates.

## Seven Non-Negotiable Invariants

| # | Invariant | Enforcement Mechanism | CI Gate |
| ---: | :--- | :--- | :--- |
| 1 | Local-first SQLite WAL, zero daemons | `.stigmerig/queue.db` and `audit.db` WAL files plus filesystem artifacts only | Zero background service test |
| 2 | Atomic CAS leases and backpressure | `BEGIN IMMEDIATE` TTL Compare-And-Swap claims and `max_pending_review` cap | Concurrent claim stress suite |
| 3 | Worktree isolation | `.worktrees/<TASK_ID>` execution with forensic retention and rollback | Merge-conflict rollback suite |
| 4 | Separation of duties and test lock | Composite `seat/agent`, `agent@host`, `role:agent` checks plus `enforce_test_lock` | Self-approval and Red-First tests |
| 5 | Trigger-protected WORM audit chain | `prevent_audit_delete`, `prevent_audit_update`, `verify_hash_chain`, `enforce_contiguous_audit_id` (`db_schema.py:224-259`) plus golden hash vectors | Tamper injection plus hash-vector check |
| 6 | Deterministic trap and Core-4 ratchets | `--baseline`, `LOC <= 60`, `CC <= 15`, `params <= 6`, clones `< 12` statements, `0` cycles | `health scan`, `topology`, `traps scan` |
| 7 | Fail-closed Personal Airgap Sentinel | Block `Restricted/`, `Personal/`, and `DO_NOT_READ_UNLESS_REQUESTED.md` on CLI, MCP, UI, egress | Sentinel traversal and redaction suite |

## Eight 10x Multipliers Scorecard

Windows baseline measurements reflect 5-run medians from live `v0.15.0` verification on `2026-12-23`.

| Multiplier | `v0.15.0` Measured Baseline | Midpoint Gate (`v0.20.0`) | `v1.0.0` Exit Gate | Gain |
| :--- | :--- | :--- | :--- | :--- |
| **1. Speed (`--help`)** | `166.9 ms` (`152.7..225.5 ms`) | `<= 20 ms` | `<= 20 ms` p50 (D4 Opt 1; `16.017 ms` measured, `16.184 ms` OS spawn floor, `0.057 ms` parse) | `10.4x` |
| **1. Speed (`guide --tier L1`)** | `190.6 ms` (`158.1..261.0 ms`) | `<= 25 ms` | `<= 20 ms` p50 (D4 Opt 1; `15.858 ms` measured, `16.184 ms` OS spawn floor, `0.057 ms` parse) | `12.0x` |
| **1. Speed (`refocus --no-git`)** | `408.0 ms` (`355.3..668.6 ms`) | `<= 40 ms` | `<= 25 ms` | `16.3x` |
| **1. Speed (`task list --json`)** | `568.4 ms` (`451.5..803.2 ms`) | `<= 45 ms` | `<= 25 ms` | `22.7x` |
| **1. Speed (`gate --changed`)** | `435.4 ms` (`315.8..572.0 ms`) | `<= 45 ms` (warm) | `<= 35 ms` (warm) | `12.4x` |
| **1. Speed (persistent MCP)** | `~420 ms` per subprocess spawn | `<= 5 ms` (Python at `v0.18.0`) | `<= 2 ms` | `>200x` |
| **2. Reliability** | Untyped catches, `<25` crash cases, `editable_version_parity` fail | `Result` kernel, `2,500` fault cases | `0` silent catches, `>= 10,000` `SIGKILL`/property transitions, `<1 ms` domain tests | `>400x` |
| **3. Cross-Client** | `1-2` manual skill targets | Active operator clients + MCP (`v0.17.0`) | `Claude Code`, `Gemini/Antigravity`, `Hermes`, `Cursor`, generic MCP via `stigmerig install` | `>=4x` |
| **4. Security** | Python `safe_io`, backtracking `re`, `~15` exploit vectors | DFA regex, `O_NOFOLLOW`, Windows reparse checks | Full 6-class AppSec, Ed25519 receipts, `>= 150` exploit vectors (Sigstore/RFC 6962 post-`v1.0` on external adoption) | `10x` |
| **5. Solo-to-Enterprise** | `20+` upfront `rig.json` keys | `0` required solo knobs (`<= 3` chunks) | `solo -> team` tiers (enterprise tiers & NIST/CAISI bundles post-`v1.0` on external adoption) | `>=5x` |
| **6. Maintainability** | `36,624` Py LOC, `12` files `>1,100` LOC, `max_fan_in=137`, `gini=0.5039` | `max_fan_in <= 45`, `>= -11,500` net Py LOC | Decision 1 Opt 1: `~41,949` raw Py LOC Hybrid, `0` cycles, `max_fan_in=36`, `component_balance_gini=0.0` | `Hybrid` |
| **7. Feature Velocity** | `4-6` files (`~200` boilerplate LOC) per command or tool | `1` `CapabilitySpec` module | `1` `CapabilitySpec` module (`<= 20` boilerplate LOC), auto-derived CLI/MCP/RBAC/docs | `10x` |
| **8. Pattern Alignment** | `traps scan <pos>` vs `--root`, omitted `high_friction_globs`, mixed `db.py` | Uniform CLI verbs, `FC/IS` boundary | Canonical Hexagonal `FC/IS`, CQRS, JSON-RPC 2.0, `<= 1%` zero-shot LLM flag errors | `>12x` |

## Cognitive Ergonomics and Factory Engineering Gates

Every release checks six empirical human and agent ergonomics invariants before tagging:

- **Cowan Working-Memory Budget:** Default CLI and `solo` onboarding views group output into at most `4` cognitive chunks (`<= 3` in `solo` mode).
- **Doherty Latency Threshold:** Interactive commands stay under `400 ms` from `v0.16.0` onward and reach `12-35 ms` at `v1.0.0`.
- **Labor Illusion Tickers:** Any cold scan or release check expected to exceed `400 ms` prints an occupied step ticker on stderr.
- **Predictive Coding Error Shape:** Every error suppresses surprise by returning typed `code`, `violated_invariant`, and one copy-pasteable remediation command.
- **Hick-Hyman Progressive Disclosure:** Documentation ships in tiered `L0/L1/L2` payloads while MCP defaults to `4` compact routers with `41` full tools on demand.
- **Reeves and Brooks Wave Discipline:** Design equals code in version control. Sprint waves cap at `3-5` disjoint tasks to avoid `O(n^2)` merge coordination loss.

## Nine-Release Train (`v0.16.0` to `v1.0.0`)

Every third release is a mandatory **Subtractive Debt and Ergonomics Hardening** cycle with a net-negative Python LOC exit gate.

| Release | Target | Theme | Primary Deliverables | Exit Gate |
| :--- | :--- | :--- | :--- | :--- |
| **`v0.16.0`** | `2026-12` | Foundation and Single IR | `result_types.py`, `capabilities.py`, `mcp_tools`/`companion` projection, `guide` `high_friction_globs`, `traps scan --root`, `doctor` remediation hint, SQLite `mmap_size`, blob-SHA `gate` cache, `STIGMERIG_BIN` conformance runner | `41`/`4` MCP parity, warm `gate < 95 ms`, `task list < 220 ms`, `doctor --release-check` green |
| **`v0.17.0`** | `2027-01` | Client Compiler and Tiers | One-command `stigmerig install` for active clients (`Claude Code`, `Gemini/Antigravity`, `Hermes`, `Cursor`) plus generic MCP (`SEP-1865`). Declarative `solo -> team` graduation | Zero-knob `solo` init (`<= 3` chunks), active adapter snapshot tests passing |
| **`v0.18.0`** | `2027-02` | **Subtractive Hardening I + Rust Go/No-Go** | Split 12 god-modules into 3-layer Python DAG. Persistent Python MCP server (`<= 5 ms`) and scorecard re-baseline. One-session `SPK-` Rust spike (`maturin` CI wheel, `rusqlite` audit hash check, native `--help` timing) | **Net-negative `>= -3,500` Python LOC**, `max_fan_in <= 80`, `0` silent catches, `SPK-` go/no-go signed |
| **`v0.19.0`** | `2027-03` | Rust Core I (Store and CLI) | **Completed locally on Windows (`2026-12-25`, Option A; Linux/macOS CI pending push).** Wave 0 passed (`rusqlite 0.37`, SQLite `3.50.2`, `N=30` phase timers, drift check). Shipped `crates/stigmerig-domain`, `stigmerig-store` (live `mode=ro`, reparse/NOFOLLOW guards, 4 WORM triggers, `ATTACH DATABASE` tx), and `stigmerig-cli` + PyO3 `abi3-py310` wheel (`0` runtime `Requires-Dist`, `0` external DLLs). Added `STIGMERIG_ENGINE=rust|python|shadow` (default `python`), `conformance --shadow`, `doctor` dual `sqlite_version`, `rust_maint.py`, `engine_telemetry.py`, `scripts/bench_rust_core.py`, and 3-OS `wheels.yml` | **Local Windows PASSED:** `8/8` shadow parity, `--help p50 = 14.265 ms`, `task list p50 = 18.976 ms` / `p95 = 24.752 ms`, `doctor` `3.50.4`/`3.50.2`, `2,041` pytest passing (`0` failed), `48/48` concurrent WAL audit parity; Linux/macOS CI runs pending push |
| **`v0.20.0`** | `2027-04` | Rust Core II (Parallel Scan) | **Completed locally on Windows (`2026-12-26`, `v0.20.0` tagged; Linux/macOS CI pending push).** Added acyclic `crates/stigmerig-scan` (`stigmerig-domain` only) with `safe_walk`, polyglot `lexer`, `blob_cache` + pure-Rust git fast-path, Thompson DFA `traps`, Shannon-entropy DLP `leaks`, `health`/`clones` (leaf), `topology`, and `gate`. Wired five CLI subcommands, JSON exit-2 fallbacks (`TRAP_NONLINEAR_PATTERN`, `PY_AST_PARITY_UNVERIFIED`), `12/12` shadow parity, and adversarial airgap suite | **Local Windows PASSED:** warm `gate --changed` `p50 = 25.538 ms` / `p95 = 31.094 ms`, ReDoS `< 5 ms` (`3.631..4.501 ms`), `12/12` shadow parity, `42/42` Rust release tests, `0` topology cycles, `33` adversarial passes (`2` Windows symlink skips) |
| **`v0.21.0`** | `2027-05` | **Subtractive Hardening II** | **Completed locally on Windows (`2026-12-26`, `v0.21.0` tagged; Linux/macOS CI pending push).** Fixed two Rust `traps.rs` bugs (dual `id`/`trap_id` serde and comment masking). Migrated `15` linear DFA traps (`TRAP-PY-001` allowlisted with indent post-check). Slimmed `traps_engine`, `leaks`, `gate`, `cli`, `cli_dispatch`, `db_helpers`, `db_tasks`, `telemetry` (Mermaid kept live), and `policy`. Split `ui_mutations.py` (`66` files, `0` cycles) and tightened 4-chunk UI density with mobile 2-row header fix. Remaining `-10,623` deletion debt carried to `v1.0.0` GA cutover | **Local Windows PASSED:** `-586` raw / `-501` non-blank Python LOC (`git diff` `-558`), `max_fan_in = 35`, `gini = 0.3919`, `0` cycles, `0` expired `@remove-when`, `2,085` pytest passing, `43/43` Rust tests, `7/7` + `12/12` conformance, Playwright `0` errors |
| **`v0.22.0`** | `2027-06` | AppSec Kernel | **Completed locally on Windows (`2026-12-26`, `v0.22.0` tagged; Linux/macOS CI pending push).** Added `O_CLOEXEC`, Windows `FILE_FLAG_OPEN_REPARSE_POINT`, hardlink write refusal, and Python `lstat`/`fstat` checks. Unified escape and Unicode sanitizers with two-pass percent-decode sentinel redaction. Added 5-role 36-tool MCP RBAC with fail-closed `readonly` default, actor binding, `resources/*` checks, and ancestor sentinel caching. Shipped Option `1b` Ed25519 receipts (`ed25519-dalek` sign, stdlib RFC 8032 verify, `receipts.trusted_public_keys`). Sigstore, RFC 6962, and NIST/CAISI bundles stay deferred post-`v1.0`. Python fallback remains intact through `v0.23.0` | **Local Windows PASSED:** `150` manifest adversarial vectors (`184` pass, `2` symlink skips), `41` RBAC tests, `2,300` pytest (`0` failed), `52` Rust tests, `7/7` + `12/12` conformance, `0` cycles, `0` runtime deps |
| **`v0.23.0`** | `2027-07` | Chaos Proof and Persistent MCP | **Completed locally on Windows (`2026-12-26`, `v0.23.0` tagged; Linux/macOS CI pending push).** Proved `10,050` property transitions and `105` live hard kills (`73` `IN_TX`, `69.5%`, `0` undetected torn states in `122.36 s`). Enforced `TORN_COUPLED_TX` policy (`audit.db` authoritative). Added `worktree prune`/`recover` dry-run defaults and dirty quarantine. Tuned persistent stdio MCP (`<= 2 ms`). Deferred HTTP MCP and native Rust MCP past `v1.0` GA per Decision 1 Option 1. Hardened federated Press airgap guards. Python fallback stays intact through `v0.23.0` | **Local Windows PASSED:** `10,050` transitions + `105` kills (`122.36 s`, `0` undetected torn states). Persistent stdio MCP `p50=0.510 ms` / `p95=0.923 ms` (`STIGMERIG_MCP_P95_MS=2.0`, `200` samples). Federated Press airgap verified. `2,325` pytest (`0` failed), `52/52` Rust tests, `clippy` `0` warnings. `7/7` + `12/12` conformance, `0` cycles, `max_fan_in=39`, `0` runtime deps |
| **`v1.0.0`** | `2027-08` | **Subtractive Cutover and GA** | **Phases 1-6 complete locally on Windows; awaiting Human-Hold tag sign-off and post-push Linux/macOS CI.** Deleted `engine_shadow.py`, `rust_maint.py`, and retired shadow tests. Flipped default `STIGMERIG_ENGINE=rust` with `python` rollback. Froze `docs/CONTRACTS_V1.md`, wired `Cargo.toml` version parity, and retained `packaging/pyproject-pure.toml` (Decision 2 Option B). Certified live `.stigmerig/audit.db` (`2026-11-13` through HEAD, `1,257` certified rows at P4-T4, `1,267` intact rows at P5, `20` real tag anchors, root `audit.db` excluded) | **Local Windows PASSED (Pre-Tag Human-Hold):** `55/55` Rust tests, `2,326` pytest passed (`0` failed), MCP `p50=0.489 ms` / `p95=0.682 ms`, chaos `10,050` transitions + `105` kills (`0` torn), `7/7` Rust + `7/7` Python conformance, `0` cycles, `0` traps, `0` secrets, `0` runtime deps |

## WORM Ledger Continuity and Cutover Contract

Existing `.stigmerig/queue.db` and `.stigmerig/audit.db` ledgers never require destructive migration or history replay:

1. **Shared SQLite WAL Format and Feature Floor:** Python `sqlite3` and Rust `rusqlite >= 0.37` (bundled SQLite `>= 3.50.2`, patching CVE-2025-6965 and the 3.49.1 `concat_ws` DoS) share identical SQLite WAL schemas. `PRAGMA user_version` is unused in `v0.18.0` (`audit_log` v2 is detected via column presence at `src/stigmerig/db_schema.py:217-223`), and future migrations remain additive-only. Migrations use only SQLite features supported by Python 3.10's minimum linked SQLite, and `doctor` reports both `sqlite_version` values. Windows concurrent Python+Rust WAL stress testing plus coupled `ATTACH DATABASE` plus `BEGIN IMMEDIATE` rollback stay mandatory.
2. **Database-Resident WORM Triggers and Golden Hash Vectors:** All four triggers (`prevent_audit_delete`, `prevent_audit_update`, `verify_hash_chain`, `enforce_contiguous_audit_id` at `src/stigmerig/db_schema.py:224-258`) enforce row immutability and chain linkage inside SQLite. Conformance golden vectors enforce identical SHA-256 payload hashing across Python and Rust.
3. **Differential Shadow Mode:** From `v0.19.0` through `v0.23.0`, CI runs `STIGMERIG_ENGINE=shadow` against separate temporary rigs per engine (never dual-writing one append-only chain). Comparisons normalize or strip `created_at`, `updated_at`, lease expiry, and ULIDs before asserting byte-identical JSON and row hashes.
4. **Two-Way Rollback Before GA:** Setting `STIGMERIG_ENGINE=python` reverts execution instantly to the pure-Python engine with zero schema downgrade through `v0.23.0`.
5. **Wheel Matrix, Source Build, and Redaction:** Prebuilt `maturin` wheels target `win_amd64`, `manylinux_x86_64`, and `macosx_arm64`. Hosts lacking a prebuilt wheel fall back to pure Python through `v0.23.0`. From `v1.0.0`, those hosts use documented `cargo` source builds (`sdist`), and receipt payloads redact sentinel paths before export.

## Release Governance and Human-Hold Gates

- Every release runs `doctor --release-check --json`, `health scan`, `health topology --fail-on-cycles`, `traps scan --root . --json`, and `audit verify --json`.
- Tagging `v1.0.0` requires explicit human approval per `.stigmerig/rig.json` (`require_human_for: ["major", "1.0.0"]`).
- Weekly `rust-maint` logging retired at `v1.0.0` GA prep (`rust_maint.py` deleted). Pre-GA extraction tracking ended after `v0.23.0` local closure.
- Post-`v1.0` Backlog (External-User Triggered): Sigstore receipts, RFC 6962 proofs, NIST/CAISI bundles, and enterprise tiers wait for active external users. Secondary client adapters also wait for external demand.
