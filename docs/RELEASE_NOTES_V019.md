# StigmeRig v0.19.0 Release Notes (Rust Core I)

StigmeRig `v0.19.0` adds an opt-in compiled core behind `STIGMERIG_ENGINE`.
Pure Python remains the default engine for all commands.
Zero schema migrations occur when switching between engines.

## Summary of Changes

- **Three-crate acyclic workspace:** `crates/stigmerig-domain` (pure zero-I/O rules), `crates/stigmerig-store` (bundled `rusqlite 0.37.0` / SQLite `3.50.2`), and `crates/stigmerig-cli` (standalone binary plus optional `PyO3` `abi3-py310` module).
- **Safe engine routing:** `STIGMERIG_ENGINE=rust|python|shadow` defaults to `python`. Unmigrated commands run on Python automatically.
- **Live read-only protection:** Rust opens live rigs with SQLite URI `mode=ro` and refuses symlinks and NTFS reparse points. `immutable=1` is limited to detached snapshots.
- **WORM integrity parity:** All four SQLite triggers (`prevent_audit_delete`, `prevent_audit_update`, `verify_hash_chain`, `enforce_contiguous_audit_id`) abort tampering, and coupled `ATTACH DATABASE` transactions roll back cleanly.
- **Zero-dependency packaging:** `maturin` builds `cp310-abi3` wheels with zero runtime `Requires-Dist` entries. [packaging/pyproject-pure.toml](../packaging/pyproject-pure.toml) preserves a `py3-none-any` fallback wheel.
- **Governance and telemetry:** Added `doctor` dual `sqlite_version` reporting, `conformance --shadow`, `scripts/bench_rust_core.py`, `rust_maint.py` auto-DEFER tracking, and opt-in `STIGMERIG_ENGINE_TELEMETRY=1` logging.

## Verified Windows Metrics (`2026-12-25`)

| Check | Measured Result | Gate |
| :--- | :--- | :--- |
| Native `--help` (`N=30`, `3` warmups) | `p50 = 14.265 ms` | `<= 20.0 ms` |
| Native `task list --json` (`N=30`, `3` warmups) | `p50 = 18.976 ms`, `p95 = 24.752 ms` (nearest) / `24.680 ms` (linear) | `<= 45.0 ms` / `<= 60.0 ms` |
| Phase medians (`task list --json`) | parse `0.056 ms`, SQLite `3.099 ms`, JSON `0.199 ms`, spawn `15.568 ms` | Reported |
| Shadow conformance (`--shadow`, real binary) | `8/8` cases passed (`100%` parity) | `100%` |
| Concurrent Python+Rust WAL stress | `16` tasks, `48/48` audit rows, identical Merkle root | Zero corruption |
| `doctor --json` dual SQLite | Python `3.50.4`, Rust `3.50.2` | Both `>= 3.50.2` |
| Standalone binary imports | `2,177,536 B`, Windows OS/CRT DLLs only | `0` external DLLs |
| Full Python test suite | `2,019` parallel + `22` serial = `2,041` passed, `0` failed | `0` failures |
| Rust workspace checks | `cargo test --workspace` and `clippy -D warnings` exit `0` | `0` warnings |
| Opt-in warm-MCP telemetry delta | `0.000 ms` disabled; `0.989 ms` enabled (`STIGMERIG_ENGINE_TELEMETRY=1`) | Opt-in only |

## Instant Rollback

No downgrade or data export is required.
Run `unset STIGMERIG_ENGINE` (or `Remove-Item Env:STIGMERIG_ENGINE` on PowerShell), or set `STIGMERIG_ENGINE=python`.

## Release Scope Note (Option A Local Release)

This release commit is applied locally without a `git push` or `v0.19.0` tag.
Run `.github/workflows/wheels.yml` on `ubuntu-latest` (`manylinux_x86_64`) and `macos-latest` (`macosx_arm64`) after pushing `main` before publishing the `v0.19.0` tag.
See [docs/RUST_CORE_GUIDE.md](RUST_CORE_GUIDE.md) for architecture and fallback build instructions.
