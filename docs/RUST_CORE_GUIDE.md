# Rust Core I Operator Guide

StigmeRig ships an opt-in compiled core behind `STIGMERIG_ENGINE`.
Pure Python remains the default engine for all commands.
This guide covers the crate architecture, runtime toggles, rollback steps, and maintenance limits.

## Architecture

The Cargo workspace contains three acyclic crates under `crates/`:

1. `crates/stigmerig-domain` holds pure domain rules, error types, hash chaining, and security helpers.
   It performs zero file, network, or clock I/O.
2. `crates/stigmerig-store` owns bundled SQLite (`rusqlite >= 0.37`, SQLite `>= 3.50.2`).
   It enforces reparse guards, WAL pragmas, WORM triggers, and coupled `ATTACH DATABASE` transactions.
3. `crates/stigmerig-cli` builds the standalone `stigmerig-cli` binary and optional `PyO3` `abi3-py310` module (`stigmerig._stigmerig_rust`).

Dependencies flow strictly in one direction: `stigmerig-domain -> stigmerig-store -> stigmerig-cli`.
Schema rules follow [src/stigmerig/db_schema.py](../src/stigmerig/db_schema.py).
Audit rules follow [src/stigmerig/db_audit.py](../src/stigmerig/db_audit.py).
Conformance helpers live in [src/stigmerig/conformance.py](../src/stigmerig/conformance.py).

## Native Command Slice

The compiled binary handles these commands in `v0.19.0`:

- `--help` and `-h`
- `guide`
- `refocus`
- `task list`, `task get`, `task claim`, and `task review`
- `audit verify`

Unmigrated commands (`init`, `task create`, `task approve`, `gate`, `traps`, `doctor`, `mcp`) run on Python.

## Engine Toggle

Set `STIGMERIG_ENGINE` to choose the active execution engine:

- Unset or `python`: run pure Python with zero extra import overhead.
- `rust`: dispatch supported slice commands to `stigmerig-cli`.
  If the binary is missing, the CLI emits `RUST_BIN_MISSING` JSON and exits with code `2`.
- `shadow`: run Python authoritatively on the live rig and run Rust on an isolated backup snapshot.
  Normalized diffs append to `.stigmerig/engine_shadow.jsonl`.

The router checks `STIGMERIG_BIN`, then `PATH`, then package-bundled `stigmerig/_bin/`.
Set `STIGMERIG_ENGINE_TELEMETRY=1` to log local cold-CLI and warm-MCP timing samples to `.stigmerig/engine_telemetry.jsonl`.

## Instant Rollback

No schema migration occurs when you toggle engines.
Both engines read and write the same SQLite WAL databases and WORM audit chains.
To revert immediately to pure Python:

```sh
unset STIGMERIG_ENGINE
```

On PowerShell:

```powershell
Remove-Item Env:STIGMERIG_ENGINE -ErrorAction SilentlyContinue
```

Alternatively, set `STIGMERIG_ENGINE=python`.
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
Two fallback options cover unsupported platforms:

1. **Pure-Python wheel (`py3-none-any`):** built from [packaging/pyproject-pure.toml](../packaging/pyproject-pure.toml) with no Rust toolchain required.
2. **Source distribution (`sdist`):** compile locally with `rustc 1.101.0` and `maturin>=1.7,<2.0`.

```sh
maturin build --release --features python
```

## Maintenance Auto-DEFER Policy

Log weekly Rust maintenance minutes in `.stigmerig/rust_maint.jsonl` via `src/stigmerig/rust_maint.py`.
Automatic deferral triggers when either threshold is exceeded:

- Four-week rolling average exceeds `60` minutes per week.
- Any single week exceeds `120` minutes.

When `auto_defer` is true, pause non-critical native expansion and keep Python as the default engine.
