# StigmeRig Rust Core II Scan Architecture Guide

The `crates/stigmerig-scan` crate provides compiled parallel scanning under default `STIGMERIG_ENGINE=rust`.
Zero runtime package dependencies (`dependencies = []`) and pure-Python fallback (`STIGMERIG_ENGINE=python`) remain preserved.

## Acyclic Four-Crate Workspace

`stigmerig-scan` depends only on `stigmerig-domain` and never touches `stigmerig-store` or `rusqlite`.
The dependency graph forms a strict directed acyclic graph:

```text
stigmerig-domain  <--  stigmerig-store
stigmerig-domain  <--  stigmerig-scan
stigmerig-domain, stigmerig-store, stigmerig-scan  <--  stigmerig-cli
```

Task-scoped gate context travels from `stigmerig-cli` through the plain `TaskGateContext` struct.
This boundary keeps filesystem scanning decoupled from SQLite queue state.

## Linear-Time Thompson DFA Trap Rules

Native trap scanning compiles active `trigger_pattern` entries with Rust `regex` Thompson DFA automata.
Matching runs in linear time `O(n)` without backtracking stalls on untrusted input.

Legacy traps that use backreferences or lookarounds fail linear-time compilation.
Native `traps scan` and `gate --changed` never skip those traps silently.
Before scanning any file, the engine prints JSON with `"code": "TRAP_NONLINEAR_PATTERN"` and exits `2`.

Without `--strict-dfa`, `engine_router.py` prints one stderr notice and falls back to Python.
Pass `--strict-dfa` to fail closed at exit `2` instead of falling back.
Setting `STIGMERIG_ENGINE=shadow` was retired in `v1.0.0` and exits `2` with `INVALID_ENGINE`.

## Python Health Parity Fallback

The Python health reference counts `body_stmts` and clone hashes via stdlib `ast`.
Native `health scan` and `gate --changed` emit `"code": "PY_AST_PARITY_UNVERIFIED"` and exit `2` when `.py` files appear.
The router detects that exact JSON code and delegates the invocation to pure Python.
Go, Rust, TypeScript, and JavaScript units execute natively with deterministic `rayon` sorting.

## Blob Cache and Bypass Flags

Incremental `gate --changed` stores per-blob verdicts in `.stigmerig/cache/gate_blobs_v1.json`.
Cache keys bind file SHA-256 digests, `schema_version = 1`, `tool_version`, and a length-prefixed `config_digest`.
Set `CI=1`, pass `--no-cache`, or pass `--release-check` to bypass cache reads and writes.
Atomic sibling temp replacement retries transient Windows sharing locks.

## Personal Airgap Sentinel and Path Guards

Every scanner traverses repositories through `safe_walk::walk_safe` with max depth `64`.
The walker rejects POSIX symlinks, NTFS junctions, reparse points, NUL bytes, leading slashes, drive prefixes, and `..` segments.
Unix file opens apply `O_NOFOLLOW | O_NONBLOCK` and verify regular-file status via `fstat`.

Traversal prunes `.stigmerig`, `.worktrees`, `restricted`, and `personal` case-insensitively.
Every visited directory and ancestor up to the repository root is checked for `DO_NOT_READ_UNLESS_REQUESTED.md`.
Unreadable directories fail closed, and error messages redact sentinel paths via `redact_sentinel_or_marker_path`.

## Rollback and Telemetry

Disable native scanning at any time by setting `STIGMERIG_ENGINE=python`.
No database migration or cache wipe is required to switch between engines.
See [ROADMAP_V1.md](ROADMAP_V1.md) and [RUST_CORE_GUIDE.md](RUST_CORE_GUIDE.md) for workspace context.
