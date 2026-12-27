# StigmeRig v1.0.0 GA Release Notes

Status: General Availability (2026-12-26).
Phases 1-6 and 3-OS GitHub Actions checks are complete.
`pyproject.toml`, `Cargo.toml`, `src/stigmerig/__init__.py`, `README.md`, and `packaging/pyproject-pure.toml` are at `1.0.0`.
Classifier is `Development Status :: 5 - Production/Stable`, and runtime `dependencies` stay `[]`.
Baseline tag: `v0.23.0` (`df461b7`).

## Summary

`v1.0.0` flips default hot-path CLI dispatch to the compiled Rust core (`STIGMERIG_ENGINE=rust`).
It keeps instant zero-migration rollback via `STIGMERIG_ENGINE=python`.
It locks SemVer `1.0` contracts in [docs/CONTRACTS_V1.md](CONTRACTS_V1.md) across SQLite WAL storage, stdio MCP, CLI commands, and packaging.
It closes Rust queue schema parity, adds `Cargo.toml` version parity checks, and certifies the live WORM ledger from `2026-11-13` through release `HEAD`.
It retires migration-only shadow and maintenance shims and passes all Phase 5 Windows GA exit gates.

## Locked Decisions

Four architectural decisions govern this GA cutover:

- Decision 1 (Option 1 — Hybrid Cutover): Flip default dispatch to Rust and delete transition shims. Retain `15` live Python subsystems (`65` modules, `41,949` raw / `36,996` non-blank LOC) alongside `39` Rust files (`8,848` LOC).
- Decision 2 (Option B — Local-Only GA Prep): Complete Phases 1-6 locally on Windows. Retain `packaging/pyproject-pure.toml` until Linux and macOS `wheels.yml` pass post-push. Document `cargo` source builds and enforce `Cargo.toml` version parity.
- Decision 3 (Option 1 — Schema Parity and Bounded WORM): Close compiled queue DDL parity (six tables and seven indexes). Certify live `.stigmerig/audit.db` with `20` real tag anchors and golden vectors. Exclude parent workspace `.stigmerig/audit.db`.
- Decision 4 (Option 1 — Calibrated Windows Latency Gates): Set direct-binary `p50` ceilings to `<= 20 ms` for `--help` and `guide --tier L1`. Log `os_spawn_overhead` (`16.184 ms`) and `in_process_parse` (`0.057 ms`) separately.

## Frozen SemVer 1.0 Contracts

Full normative specifications live in [docs/CONTRACTS_V1.md](CONTRACTS_V1.md).
Any incompatible change after tagging `v1.0.0` requires a major version bump.

- SQLite WAL storage: Six canonical tables (`tasks`, `task_events`, `agent_events`, `task_usage`, `escalation_precedents`, `audit_log`), seven queue indexes, and four database-resident WORM triggers. `PRAGMA user_version` stays `0`, and `audit.db` is authoritative on `TORN_COUPLED_TX`.
- Engine dispatch and rollback: Default `STIGMERIG_ENGINE` is `rust`. Allowed values are `python` and `rust`. Setting `shadow` returns `INVALID_ENGINE` (exit `2`). Compatibility alias `dispatch_rust_or_shadow` forwards to `dispatch_rust_or_python`.
- Missing binary fallback: Command dispatch emits `RUST_BIN_MISSING` (exit `2`) with `python` rollback and `sdist` build guidance. Solo `--help` falls back to Python with a one-line stderr warning.
- Stdio JSON-RPC 2.0 MCP: `41` full tools (`36` core plus `5` companion) and `4` compact routers. Protocol versions cover `2024-11-05`, `2025-03-26`, and `2025-06-18`. `allow_personal` stays excluded, unset `mcp.roles` fails closed to `readonly`, and `_log_rbac_deny_worm` stays synchronous.
- CLI surface: `24` canonical top-level commands preserve `--json` schemas and `4`-chunk Cowan budgets. Exit codes remain `0` (ok), `1` (domain error), and `2` (usage, gate block, missing binary, or invalid engine). `worktree prune` and `worktree recover` default to `--dry-run`.
- Validation and parity fixes: `crates/stigmerig-cli/src/args.rs` rejects empty, whitespace, control-character, and invalid UTF-8 `STIGMERIG_ROOT` values. `crates/stigmerig-scan/src/gate.rs` returns a clean empty report outside git repositories. `doctor --release-check` verifies `cargo_version_parity` between Python and Rust manifests.

## Retired Transition Shims

Phase 4 deleted six transition-only files totaling `510` removed LOC (`-441` net LOC in commit `29592c3` including the `69`-line WORM certification doc).
Zero positive imports remain across `src/`, `tests/`, `scripts/`, and `.github/`.

- Removed `src/stigmerig/engine_shadow.py` (`195` LOC) and `src/stigmerig/rust_maint.py` (`110` LOC).
- Removed four test files (`205` LOC): `tests/test_engine_shadow.py`, `tests/test_conformance_shadow.py`, `tests/test_conformance_scan_shadow.py`, and `tests/test_rust_maint.py`.
- Whole-file test retirement waivers are archived in `evidence/v100/p4-del-shadow.log` and `evidence/v100/p4-del-rust-maint.log`.
- Conformance (`src/stigmerig/conformance.py`) drops `--shadow` mode and retains `7` black-box cases plus golden hash vectors.

## WORM Certification Summary

Full anchor records and verification logs live in [evidence/v100/WORM_CERTIFICATION_V100.md](../evidence/v100/WORM_CERTIFICATION_V100.md).

- Certified live ledger: `StigmeRig/.stigmerig/audit.db` starting at row `1` (`EPC-DOGFOOD-01`, `2026-11-13T20:06:17Z`, `task_created`).
- Excluded ledger: Parent workspace `.stigmerig/audit.db` is excluded from StigmeRig GA certification.
- Phase 4 certification snapshot (`2026-12-26T21:32:07Z`): `1,257` entries verified identically by Python and Rust with Merkle root `bd4e7053d4b634c061e7cdb3cdb2200846428fc6e8656aed970370a374e226d6`.
- Phase 5 final snapshot: `1,267` intact entries verified with Merkle root `ee1b95519f187ab1b6b28144413850e511412b72694c0695a0519c25aa271755`.
- Tag anchors (`tests/fixtures/worm_tag_anchors_v100.json`, SHA-256 `ebfacced3e3de376feab20ffad387423dda64c5f20e2ea9823643ae4e21f6359`): `20` real anchors (`v0.6.0` through `v0.23.0`). Twelve link to `version_bumped` rows and eight anchor to the nearest preceding live row.
- Golden vector `TSK-GOLD-001`: Python and Rust both compute `6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc`.

## Scorecard: v0.15.0 to v1.0.0

Measured Phase 5 values reflect an idle Windows host (`30` runs, `3` warmups in `evidence/v100/p5-bench-ga.json`).
Spawn decomposition measured `16.184 ms` `os_spawn_overhead`, `0.057 ms` `in_process_parse`, `5.388 ms` `sqlite_open_query`, `0.218 ms` `json_serialize`, and `5.657 ms` `internal_total`.

| Multiplier | `v0.15.0` Baseline | Exit Gate | Phase 5 Measured Value | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Speed: `--help` | `166.9 ms` | `<= 20 ms` p50 (D4 Opt 1) | `16.017 ms` (`p95 24.005 ms`) | `10.4x` faster; `16.184 ms` OS spawn floor |
| Speed: `guide --tier L1` | `190.6 ms` | `<= 20 ms` p50 (D4 Opt 1) | `15.858 ms` (`p95 20.734 ms`) | `12.0x` faster; `0.057 ms` in-process parse |
| Speed: `refocus --no-git` | `408.0 ms` | `<= 25 ms` | `22.340 ms` (`p95 34.178 ms`) | `18.3x` faster; meets `<= 25 ms` |
| Speed: `task list --json` | `568.4 ms` | `<= 25 ms` | `21.741 ms` (`p95 24.454 ms`) | `26.1x` faster; `5.388 ms` SQLite query |
| Speed: `gate --changed` | `435.4 ms` | `<= 35 ms` warm | `28.527 ms` (`p95 43.871 ms`) | `15.3x` faster; ReDoS `3.431..3.953 ms` |
| Speed: persistent MCP | `~420 ms` spawn | `<= 2.0 ms` | `p50=0.489 ms`, `p95=0.682 ms` | `858.9x` faster across `200` warm calls |
| Reliability | `<25` crash cases | `>= 10,000` transitions | `10,050` transitions, `105` kills, `0` torn | `55/55` Rust; `2,326` pytest passed |
| Cross-client | `1-2` targets | `4+` clients + MCP | Active adapters + MCP `41`/`4` parity | `41` full tools and `4` compact routers |
| Security | `~15` vectors | `>= 150` vectors, DFA, Ed25519 | `15/15` traps, `0/516` secrets, Ed25519 | `5`-role `36`-tool RBAC and airgap guards |
| Solo-to-enterprise | `20+` keys | `solo -> team` tiers | `solo` zero-knob init + `team` active | Enterprise and NIST bundles post-`v1.0` |
| Maintainability | `36,624` Py LOC | Hybrid, `0` cycles | `0` cycles, `max_fan_in=36`, `gini=0.0` | `41,949` Py LOC (`65`); `8,848` Rust LOC (`39`) |
| Feature velocity | `4-6` files per cmd | `1` `CapabilitySpec` module | `CapabilitySpec` IR drives CLI and MCP | Strict four-crate Rust DAG |
| Pattern alignment | Mixed verbs and `db.py` | Hexagonal `FC/IS` + JSON-RPC `2.0` | `7/7` Rust + `7/7` Python conformance | Unified `--root`, `0` topology cycles |

One clean rerun cleared a `0.0222 ms` parallel jitter miss on `test_warm_telemetry_overhead_measured` (`5.0222 ms` vs `< 5.0 ms`).
All other checks in [evidence/v100/GA_SCORECARD_CHECKLIST_V100.md](../evidence/v100/GA_SCORECARD_CHECKLIST_V100.md) passed.
Results include `clippy` `0` warnings, `2,185` health units (`max_unit_cc=15`, `0` clones), and `73` topology nodes (`260` edges, `0` cycles).
Scans recorded `0/506` trap findings, `0/516` secret findings, and `doctor --release-check` `ok: true`.

## Packaging and Post-Push CI

Prebuilt `abi3-py310` `maturin` wheels declare `dependencies = []` (`0` runtime `Requires-Dist`).
Hosts without a prebuilt wheel build from `sdist` via `cargo` and `maturin>=1.7,<2.0`.
`packaging/pyproject-pure.toml` stays intact at `1.0.0` as a zero-dependency fallback.
Linux (`manylinux_x86_64`), macOS (`macosx_arm64`), and Windows (`win_amd64`) `wheels.yml` jobs all passed on GitHub Actions.

| Artifact | Size (Bytes) | SHA-256 Digest |
| :--- | ---: | :--- |
| `src/stigmerig/_bin/stigmerig-cli.exe` | `4,848,128` | `539104a2464e52b9e23130beacc9d095021a17c4ed3e6333c267528385b4ace9` |
| `dist/stigmerig-0.23.0-cp310-abi3-win_amd64.whl` | `4,067,852` | `f83a15e83dd34a61b430e331c74fcbd2546135bd9f4869bf8a25409e86f15052` |
| `dist/stigmerig-0.23.0.tar.gz` | `2,936,892` | `aba74230a8aec1526fa012e4b86bd3ba0617833bfd5645a6aa2da240dc1b36d4` |
| `tests/fixtures/worm_tag_anchors_v100.json` | `21,507` | `ebfacced3e3de376feab20ffad387423dda64c5f20e2ea9823643ae4e21f6359` |

## Deferred Post-v1.0 Backlog and GA Cutover Record

Post-`v1.0` items stay deferred pending active external adoption:

- Cryptographic and compliance extensions: Sigstore receipts, RFC 6962 proofs, and NIST/CAISI bundles.
- Transport and platform extensions: HTTP MCP transport, native Rust MCP server, enterprise policy tiers, and secondary client adapters.

Completed GA cutover steps for `v1.0.0`:

- Bumped versions from `0.23.0` to `1.0.0` in `pyproject.toml`, `Cargo.toml`, `src/stigmerig/__init__.py`, `README.md`, and `packaging/pyproject-pure.toml`.
- Updated `pyproject.toml` and `packaging/pyproject-pure.toml` classifiers to `Development Status :: 5 - Production/Stable`.
- Verified `Build Wheels` (`5/5` targets) and `Test Suite` (`4/4` matrix jobs) green on GitHub Actions.
- Archived `docs/plans/PLAN-stigmerig-v100-ga-cutover.{md,html}` under `docs/plans/completed/`.
- Created annotated git tag `v1.0.0` and synced clean-room release to `stigmerig-project/stigmerig`.
- Updated external workspace `ToolRegistry.md` line `11` to `41` MCP tools during Step 1 doc-lock sync.
