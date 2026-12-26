# StigmeRig v0.20.0 Release Notes (Rust Core II — Local Release)

StigmeRig `v0.20.0` adds the acyclic `crates/stigmerig-scan` crate behind opt-in `STIGMERIG_ENGINE`.
Pure Python remains the default engine with zero runtime dependencies (`dependencies = []`).
Version numbers are bumped to `0.20.0` and tagged locally as `v0.20.0` (no `git push` executed).

## Summary of Changes

- **Acyclic four-crate workspace:** Added `crates/stigmerig-scan` depending only on `stigmerig-domain`. It carries zero `stigmerig-store` or `rusqlite` dependency. `clones.rs` is a leaf module with zero cycle back to `health.rs`.
- **Domain sanitizer:** Added `crates/stigmerig-domain/src/sanitize.rs` exporting `sanitize_cowan_text` and `redact_sentinel_or_marker_path` for ANSI, BiDi, control-byte, and sentinel-marker redaction.
- **Parallel native scanners:** Implemented `safe_walk.rs`, `lexer.rs`, `blob_cache.rs`, `traps.rs` (Thompson DFA), `leaks.rs` (Shannon-entropy DLP with `EphemeralSecret`), `health.rs`, `clones.rs`, `topology.rs`, and `gate.rs`.
- **Explicit fallback contracts:** Non-linear traps emit `"code": "TRAP_NONLINEAR_PATTERN"` (exit `2`) unless `--strict-dfa` is passed. Python `.py` health and gate scans emit `"code": "PY_AST_PARITY_UNVERIFIED"` (exit `2`). Both fall back explicitly to pure Python inside `engine_router.py`.
- **Pure-Rust warm gate fast-path:** `gate.rs` hashes `.git` refs, `.git/index`, and `walk_safe` metadata into `GitChangedSnapshot` inside `cache/gate_blobs_v1.json`. Warm runs avoid Windows `git.exe` spawn overhead.
- **12-case shadow parity and CLI wiring:** Wired five scan subcommands into `stigmerig-cli` (`traps scan`, `secrets scan`, `health scan`, `health topology`, `gate --changed`). Extended `conformance.py --shadow` from 8 cases to 12 cases using a Go-only subtree for real native parity.
- **Adversarial airgap fixes:** Hardened both Rust and Python scanners against junctions, traversal escapes, leading slashes, drive prefixes, and NUL bytes. Blocked ANSI/BiDi payloads, `Restricted/`, `Personal/`, and sentinel marker ancestors.

## Verified Windows Metrics (`2026-12-26`)

| Gate | Measured Result | Limit |
| :--- | :--- | :--- |
| Native `--help` (`N=30`, `3` warmups) | `p50 = 15.774 ms` | `<= 20.0 ms` |
| Native `task list --json` (`N=30`, `3` warmups) | `p50 = 18.764 ms`, `p95 = 23.021 ms` | `<= 45.0 ms` / `<= 60.0 ms` |
| Warm native `gate --changed --json` (`N=30`, `3` warmups) | `p50 = 25.538 ms`, `p95 = 31.094 ms` | `<= 45.0 ms` / `<= 60.0 ms` |
| ReDoS 100 KB DFA match (`STIGMERIG_TIMING=1`) | `(a+)+$`: `4.501 ms`, `([a-zA-Z]+)*$`: `3.631 ms`, `(a|aa)+$`: `3.706 ms` | `< 5.0 ms` |
| Shadow conformance (`--shadow`, real release binary) | `12/12` passed (`ok: true`) | `100%` |
| Black-box Python conformance | `7/7` passed (`ok: true`) | `100%` |
| Rust workspace release tests | `42/42` passed (`clippy -D warnings` clean, default + `--features python`) | `0` warnings |
| `maturin develop --release` (`ABI3_FLAG=1`) | `cp310-abi3` wheel installed (`rust_ext: pong 3.50.2`, `dependencies = []`) | Zero runtime deps |
| Adversarial airgap suite | `33` passed, `2` skipped (`WinError 1314`), `0` failed | `0` failures |
| Full Python test suite | `2,075` passed initially; `8` fixed and re-verified (`97` passed, `2` skipped, `0` failed) | `0` failures |
| Topology (`--include-lazy-imports --fail-on-cycles`) | `336` nodes, `1,023` edges, `0` cycles | `0` cycles |
| `doctor --release-check --json` | `5/5` ok (`version=0.20.0`, `drift=0`, `expired=0`) | `ok: true` |

## Local Release Closure

Versions are bumped (`0.19.0 -> 0.20.0`), `docs/plans/PLAN-stigmerig-v020-rust-scan.{md,html}` are archived under `docs/plans/completed/`, and local annotated tag `v0.20.0` is created on `main`.
No `git push` or remote configuration was executed; Linux/macOS CI runs await first repository push.
See [RUST_SCAN_GUIDE.md](RUST_SCAN_GUIDE.md) and [ROADMAP_V1.md](ROADMAP_V1.md).
