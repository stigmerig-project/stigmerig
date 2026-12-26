# StigmeRig v0.22.0 Release Notes (AppSec Kernel — Local Release)

Status: Released locally on `main` (`v0.22.0` tagged; no `git push` executed).
`pyproject.toml` is `0.22.0` with `dependencies = []`.
Baseline tag: `v0.21.0` (`6547717`).

## Summary

`v0.22.0` hardens six AppSec boundaries across both the Rust core and Python fallback engine.
The package keeps zero runtime Python dependencies and preserves pure-Python fallback through `v0.23.0`.
Audit ledger tables and all four SQLite WORM triggers remain unchanged.

## Breaking Upgrade Note: `MCP_ROLES_UNSET_READONLY`

Unset `mcp.roles` in `.stigmerig/rig.json` now fails closed to the `readonly` preset.
`mcp.audit_rbac` now defaults to `True`.
`stigmerig doctor` emits warning `MCP_ROLES_UNSET_READONLY` when `mcp.roles` is omitted.
Existing installs that call mutating MCP tools without `mcp.roles` must configure explicit roles before upgrade.

```json
{
  "mcp": {
    "roles": {
      "readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"],
      "builder": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_task_claim", "stigmerig_task_review", "stigmerig_traps_scan", "stigmerig_secrets_scan", "stigmerig_health_diff"]
    }
  }
}
```

## Key Changes

### Six-Class File, Terminal, and Path Hardening

- Added Unix `O_CLOEXEC` and Windows std-only `FILE_FLAG_OPEN_REPARSE_POINT` plus `FILE_FLAG_BACKUP_SEMANTICS` in `crates/stigmerig-scan/src/safe_walk.rs`.
- Rejected reparse attributes (`0x400`) and hardlinked write targets (`st_nlink > 1`) in Rust and Python.
- Hardened `walk_dir_recursive` and guarded ancestors, `-wal`, and `-shm` sidecars before `ATTACH` and `BEGIN IMMEDIATE` in `crates/stigmerig-store`.
- Added Python `stop_root`, pre-`mkdir` reparse checks, and `lstat`-before / `fstat`-after `(st_dev, st_ino)` identity comparison in `src/stigmerig/safe_io.py`.
- Python fallback on Windows narrows the TOCTOU window. Rust remains the strict engine path.
- Unified escape state machines in Rust and Python to strip malformed CSI, DCS/SOS/PM/APC, 2-byte ESC, C1 escapes, NUL, zero-width chars, and Unicode tags.
- Expanded sentinel path redaction with bounded two-pass percent-decoding for `%2f`, `%252f`, `%5c`, bare names, and `..` segments.

### Canonical MCP RBAC, Actor Binding, and Sentinel Cache

- Generated five canonical role presets (`readonly`, `builder`, `verifier`, `auditor`, `admin`) from `src/stigmerig/capabilities.py`.
- Assigned explicit role metadata across all 36 in-process MCP tools with zero empty role entries.
- Added `McpPermissionError` subclassing `AirgapViolation` with a typed `code` field mapped to JSON-RPC `-32001`.
- Wired `_COMPANION_SPECS` path validation and `resources/list` plus `resources/read` RBAC in `src/stigmerig/mcp_server.py`.
- Required exact actor match when `STIGMERIG_MCP_ACTOR` is set.
- Recorded synthetic `mcp:<role>:<session_id>` actors when unset and blocked self-approval on `task_approve` and `task_done`.
- Cached ancestor sentinel scans above `config.repo_root` once per server startup.
- Restart the MCP server to pick up new sentinel files placed above `config.repo_root`.

### Option `1b` Detached Ed25519 Receipts

- Added pure-Rust `ed25519-dalek` signing in `crates/stigmerig-domain/src/receipts.rs` with zero Python runtime dependencies.
- Rust reads `STIGMERIG_RECEIPT_KEY_B64` directly into `Zeroizing<[u8; 32]>`. The seed never enters Python memory.
- Hand-rolled an RFC 4648 base64 codec and a single `BTreeMap` canonicalizer with prefix `STIGMERIG-RECEIPT-V1`.
- Exported `sign_receipt_json` and `verify_receipt_json` through `_stigmerig_rust`.
- Added pure-stdlib RFC 8032 verifier fallback in `src/stigmerig/ed25519_verify.py` (cofactorless, rejecting non-canonical `S >= L`).
- Stored detached files under `.stigmerig/receipts/<entry_id>.receipt.json` without editing `db_schema.py`.
- Pinned trusted public keys in `rig.json` under `receipts.trusted_public_keys` with optional `--public-key` CLI override.
- Added CLI commands `audit receipt --entry-id --out` and `audit verify --receipt --public-key`.
- Untrusted `key_id` values fail with exit code `1` and `RECEIPT_UNTRUSTED_KEY`.
- Signing without the native wheel returns exit code `2` JSON with `ED25519_NATIVE_REQUIRED`.
- Added `ed25519_receipt` witness anchor verification alongside `git_tag` in `src/stigmerig/nist_report.py`.

## Adversarial Vector Suite Breakdown

The manifest `tests/data/adversarial_vectors_v022.json` covers 150 distinct exploit pairs.

- Terminal and Unicode escapes: `30` vectors.
- Path reparse, UNC, ADS, and hardlinks: `30` vectors.
- Sentinel traversal and percent-encoding: `20` vectors.
- MCP RBAC, actor spoofing, and JSON-RPC: `30` vectors.
- Receipts including untrusted key rejection: `15` vectors.
- TOCTOU link swaps: `10` vectors.
- ReDoS detect-only checks: `10` vectors.
- Confusable identifier detect-only checks: `5` vectors.

## Verification Metrics

- Python LOC (`src/stigmerig/**/*.py`): `40,537` raw and `35,752` non-blank across `67` files.
- Packaging: `pyproject.toml` version `0.22.0`, `dependencies = []`, wheel runtime `Requires-Dist: 0`.
- Rust: `cargo clippy --workspace --all-targets -- -D warnings` clean. `52` release tests passed (`cli`: 3, `domain`: 14, `scan`: 27, `store`: 8).
- Pytest parallel (`-n 2`): `2,277` passed, `11` skipped, `0` failed.
- Pytest serial timing suites: `test_cli_lazy_startup.py` (`4` passed), `test_mcp_persistent_latency.py` (`3` passed, `p50=2.486ms`, `p95=4.358ms`), `test_ui_server_and_lifecycle.py` (`16` passed).
- Total pytest: `2,300` passed, `11` skipped, `0` failed.
- RBAC suite: `41` passed, `0` failed.
- Adversarial suite: `184` passed, `2` skipped (Windows symlink privilege), `0` failed.
- Conformance: `7/7` standard and `12/12` shadow parity passed.
- Secrets scan: `136` files scanned, `0` findings.
- Traps: `traps verify --strict-dfa` passed. `15` active traps scanned `499` files with `0` violations.
- Health scan: `2,105` units checked, `max_unit_cc = 15`, `0` violations, `0` clones.
- Topology: `0` cycles, `0` deferred cycles, `max_fan_in = 37`, `component_balance_gini = 0.3933`.
- Audit chain: `1,166` intact entries verified (Merkle root `2347a43fbed749d018cae4d947fa44885c85e150ee3eed0e0f446125fdb8fe3e`).
- Doctor release check: `ok: true` with `0` failing checks.

## Deferrals and Fallback Contract

- `STIGMERIG_ENGINE=python` remains supported through `v0.23.0` per `docs/ROADMAP_V1.md`.
- Sigstore keyless signing, RFC 6962 proofs, and NIST/CAISI export bundles remain deferred post-`v1.0`.
- Versions are bumped (`0.21.0 -> 0.22.0`), `docs/plans/PLAN-stigmerig-v022-appsec-kernel.{md,html}` are archived under `docs/plans/completed/`, and local annotated tag `v0.22.0` is created on `main`.
- No `git push` or remote configuration was executed; Linux/macOS CI runs await first repository push.
