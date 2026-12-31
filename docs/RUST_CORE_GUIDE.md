# Rust Core Operator Guide

StigmeRig uses the compiled Rust core by default behind `STIGMERIG_ENGINE`.
Pure Python remains available as an instant rollback target for all commands.
This guide covers the crate architecture, runtime toggles, rollback steps, and packaging fallbacks.

## Architecture

The Cargo workspace contains four acyclic crates under `crates/`:

1. `crates/stigmerig-domain` holds pure domain rules, error types, hash chaining, and security helpers.
   It performs zero file, network, or clock I/O.
2. `crates/stigmerig-store` owns bundled SQLite (`rusqlite >= 0.37`, SQLite `>= 3.50.2`).
   It enforces reparse guards, WAL pragmas, WORM triggers, and coupled `ATTACH DATABASE` transactions.
3. `crates/stigmerig-scan` runs parallel native `gate`, `health`, `leaks`, `topology`, and `traps` scans.
   It depends only on `stigmerig-domain` with zero `stigmerig-store` dependency.
4. `crates/stigmerig-cli` builds the standalone `stigmerig-cli` binary and optional `PyO3` `abi3-py310` module (`stigmerig._stigmerig_rust`).

Dependencies flow strictly in one direction: `stigmerig-domain` feeds `stigmerig-store` and `stigmerig-scan`, and all three feed `stigmerig-cli`.
Schema rules follow [src/stigmerig/db_schema.py](../src/stigmerig/db_schema.py).
Audit rules follow [src/stigmerig/db_audit.py](../src/stigmerig/db_audit.py).
Conformance helpers live in [src/stigmerig/conformance.py](../src/stigmerig/conformance.py).

## Native Command Slice

The compiled binary handles these commands natively:

- `--help` and `-h`
- `guide`
- `hook pre-tool`
- `refocus` and `refocus --task`
- `task list`, `task get`, `task claim` (including `--paths`), and `task review`
- `audit verify`
- `gate`, `health`, `leaks`, `topology`, and `traps`

Unmigrated commands (`init`, `task create`, `task approve`, `doctor`, `mcp`, `version`) run on Python.

## Engine Toggle

Set `STIGMERIG_ENGINE` to choose the active execution engine:

- Unset or `rust`: dispatch supported slice commands to `stigmerig-cli`.
  If the binary is missing, normal commands emit `RUST_BIN_MISSING` JSON and exit with code `2`.
  Solo `--help` falls back to Python help with a one-line stderr warning when the binary is missing.
- `python`: run pure Python with zero native subprocess dispatch.
- `shadow`: retired; setting `STIGMERIG_ENGINE=shadow` emits `INVALID_ENGINE` JSON and exits with code `2`.

The router checks `STIGMERIG_BIN`, then `PATH`, then package-bundled `stigmerig/_bin/`.
Set `STIGMERIG_ENGINE_TELEMETRY=1` to log local cold-CLI and warm-MCP timing samples to `.stigmerig/engine_telemetry.jsonl`.

## Instant Rollback

No schema migration occurs when you toggle engines.
Both engines read and write the same SQLite WAL databases and WORM audit chains.
To revert immediately to pure Python, set `STIGMERIG_ENGINE=python`:

```sh
export STIGMERIG_ENGINE=python
```

On PowerShell:

```powershell
$env:STIGMERIG_ENGINE = "python"
```

No database repair or data export is required.

## Live Read-Only Safety

The Rust store opens live rigs with SQLite URI `mode=ro` and refuses symlinks and NTFS reparse points.
It never passes `immutable=1` against a live rig directory.
Only detached snapshot copies and static fixtures may use `immutable=1`.

## Packaging and Source Builds

Release automation builds zero-dependency `abi3-py310` wheels for:

- `win_amd64` (`x86_64-pc-windows-msvc`)
- `manylinux_x86_64` (`x86_64-unknown-linux-gnu`)
- `macosx_arm64` (`aarch64-apple-darwin`)

Each wheel bundles `stigmerig-cli` under `src/stigmerig/_bin/`.
Two fallback paths cover unsupported hosts and CI verification:

1. **Source distribution (`sdist` / Cargo):** compile locally with `cargo` (`rustc 1.101.0`) and `maturin>=1.7,<2.0`.
   The `sdist` CI job in `.github/workflows/wheels.yml` extracts the tarball and runs `cargo check --workspace`.
2. **Pure-Python wheel (`py3-none-any`):** built from [packaging/pyproject-pure.toml](../packaging/pyproject-pure.toml) with no Rust toolchain required.
   This fallback stays retained until post-push Linux and macOS `wheels.yml` CI runs pass.

```sh
maturin build --release --features python
```

## Maintenance Auto-DEFER Policy

Weekly `rust-maint` logging in `.stigmerig/rust_maint.jsonl` via `src/stigmerig/rust_maint.py` is retired at the `v1.0.0` GA cutover.
Prior maintenance logs remain readable as historical telemetry only.
