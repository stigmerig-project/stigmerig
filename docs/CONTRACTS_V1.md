# StigmeRig v1.0.0 Contract Specification

## Status

- **Status:** Frozen SemVer `1.0` contract specification (live in `v1.0.0` GA).
- **Target release:** `v1.0.0` (tagged on `main` at `33ee1aa`).
- **Baseline:** `v0.23.0` (`df461b7`) upgraded to `v1.0.0` (`33ee1aa`).
- **Breaking-change rule:** Any incompatible change to these contracts requires a major version bump.

Additive changes remain compatible within `1.x`.
Default hot-path CLI dispatch runs on the compiled Rust core (`STIGMERIG_ENGINE=rust`).

---

## 1. SQLite WAL Storage Contract

StigmeRig persists state in two local SQLite WAL databases inside `.stigmerig/`: `queue.db` and `audit.db`.
Both engines (`python` and `rust`) read and write identical schemas without conversion or migration.

### 1.1 Pragmas and Safety

- Both read-write connections apply `journal_mode = WAL`, `synchronous = NORMAL`, and `busy_timeout = 5000`.
- Both engines set `cache_size = -64000`, `temp_store = MEMORY`, and `mmap_size = 268435456`.
- Live read-only checks open databases with SQLite URI `mode=ro`.
- Live rig directories never use `immutable=1`.
- Symlinks and NTFS reparse points are rejected before opening database handles.

### 1.2 Tables (Six Canonical Tables)

| Table | Database | Python Creation | Rust Creation | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `tasks` | `queue.db` | Eager in queue init | Eager in `init_queue_schema` | Task records, leases, hierarchy, team, and rework counters. |
| `task_events` | `queue.db` | Eager in queue init | Eager in `init_queue_schema` | Append-only task transition history. |
| `agent_events` | `queue.db` | Lazy on first stage event | Eager in `init_queue_schema` | Structured inter-agent event telemetry. |
| `task_usage` | `queue.db` | Eager in queue init | Eager in `init_queue_schema` | Token, cost, model, and duration records per task stage. |
| `escalation_precedents` | `queue.db` | Eager in queue init | Eager in `init_queue_schema` | Recorded escalation dispositions linked to audit hashes. |
| `audit_log` | `audit.db` | Eager in audit init | Eager in `init_audit_schema_and_triggers` | Schema v2 hash-chained WORM ledger (`entry_hash` required). |

Legacy `audit_log` schemas missing `entry_hash` fail closed with a schema error.

### 1.3 Queue Indexes (Seven Canonical Indexes)

1. `idx_tasks_status_priority_created_id` on `tasks(status, priority, created_at, id)`.
2. `idx_tasks_parent_status` on `tasks(parent_id, status)`.
3. `idx_tasks_team_status` on `tasks(team, status)`.
4. `idx_task_events_task_id` on `task_events(task_id, id)`.
5. `idx_task_events_type_task_id` on `task_events(event_type, task_id, id DESC)`.
6. `idx_task_usage_task_id` on `task_usage(task_id)`.
7. `idx_escalation_scope_created` on `escalation_precedents(scope_glob, decision_class, created_at DESC)`.

### 1.4 WORM Triggers (Four Database-Resident Triggers)

Every initialized `audit.db` installs four SQLite triggers on `audit_log`:

1. `prevent_audit_delete`: aborts any `DELETE` on `audit_log`.
2. `prevent_audit_update`: aborts any `UPDATE` on `audit_log`.
3. `verify_hash_chain`: aborts inserts where `NEW.previous_hash` differs from the latest `entry_hash` or `GENESIS_HASH`.
4. `enforce_contiguous_audit_id`: aborts inserts where `NEW.id` breaks contiguous `1..N` numbering.

`GENESIS_HASH` is 64 lowercase hexadecimal zeros.

### 1.5 Schema Evolution and Cross-DB Atomicity

- `PRAGMA user_version` stays `0` (unused) in `v1.0`.
- Future `1.x` schema changes must be additive-only within Python `3.10` minimum linked SQLite features.
- `v1.2.0` adds the nullable `claimed_paths_json TEXT` column to `tasks` across Python and Rust while keeping `PRAGMA user_version = 0`.
- `stigmerig doctor` reports both Python and Rust `sqlite_version` values.
- Coupled `queue.db` and `audit.db` commits treat `audit.db` as authoritative.
- Torn cross-file commits emit `TORN_COUPLED_TX` during `doctor` detection and repair.

---

## 2. WORM Audit Certification Scope

Certification binds the unbroken historical chain inside this repository's live ledger:

- **Ledger:** Live `.stigmerig/audit.db`.
- **Time window:** `2026-11-13T20:06:17Z` through release `HEAD`.
- **Genesis row:** ID `1`, task `EPC-DOGFOOD-01`, action `task_created`, agent `orchestrator/loop`, status `unverified`.
- **Genesis entry hash:** `381ec1a2bb85140140c603c291a44a176d1b2b4c642c4c845824523df25f16ba`.
- **Excluded ledger:** Parent workspace `.stigmerig/audit.db` is excluded from StigmeRig GA certification.

### 2.1 Per-Tag Anchors

Fixture `tests/fixtures/worm_tag_anchors_v100.json` records 20 real git tag anchors spanning `v0.6.0` through `v0.23.0`.
No synthetic or fabricated rows exist in the fixture.

- **Tags with `version_bumped` rows (12):** `v0.8.0`, `v0.9.0`, `v0.9.1`, `v0.10.0`, `v0.11.0`, `v0.12.0`, `v0.13.0`, `v0.15.0`, `v0.16.0`, `v0.17.0`, `v0.18.0`, and `v0.19.0`.
- **Tags anchored to nearest preceding live row (8):** `v0.6.0`, `v0.6.1`, `v0.7.0`, `v0.14.0`, `v0.20.0`, `v0.21.0`, `v0.22.0`, and `v0.23.0`.

### 2.2 Cross-Engine Golden Vector

Both Python and Rust must produce identical SHA-256 entry hashes for golden vector `TSK-GOLD-001`.

- **Timestamp:** `2026-01-01T00:00:00Z`.
- **Action:** `task_claimed` by `builder/agent-a` with status `in_progress`.
- **Payload:** `{}` (`payload_hash`: `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`).
- **Expected `entry_hash`:** `6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc`.

---

## 3. JSON-RPC 2.0 Stdio MCP Contract

StigmeRig exposes a local stdio JSON-RPC 2.0 MCP server in `v1.0`.
HTTP MCP transport and native Rust MCP remain deferred past `v1.0` GA.

### 3.1 Tool Surfaces and Protocol Versions

- **Full surface (41 tools):** `36` core tools plus `5` companion tools.
- **Compact surface (4 routers):** `stigmerig_discover`, `stigmerig_task`, `stigmerig_gate`, and `stigmerig_oversight`.
- **Supported protocol versions:** `2024-11-05`, `2025-03-26`, and `2025-06-18`.
- **Airgap schema lock:** `allow_personal` stays excluded from all MCP tool schemas.
- **Payload bounds:** Maximum input size is `1,048,576` bytes. Maximum output size is `65,536` bytes.

### 3.2 RBAC Presets and Telemetry

- Unset `mcp.roles` fails closed to `readonly`.
- Configured presets cover `readonly`, `builder`, `verifier`, `auditor`, and canonical `admin`.
- `_log_rbac_deny_worm` stays strictly synchronous on every RBAC denial.
- `mcp_rbac_stats.json` uses best-effort buffered telemetry.
- Buffered stats flush every `2.0 s`, every `50` calls, on EOF, or on SIGTERM.
- Setting `STIGMERIG_MCP_STATS_FLUSH=sync` restores synchronous stats writes immediately.

---

## 4. CLI Surface, Exit Codes, and Cowan Budgets

The CLI freezes `24` canonical top-level commands in `v1.0`, plus the additive 25th `hook` command in `v1.2.0`:

`audit`, `board`, `checkpoint`, `doctor`, `escalation`, `gate`, `guide`, `health`, `hook`, `init`, `install`, `mcp`, `nist`, `plan`, `policy`, `press`, `pushback`, `refocus`, `secrets`, `task`, `telemetry`, `traps`, `ui`, `version`, `worktree`.

### 4.1 Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Command succeeded with no gate violations. |
| `1` | Domain error, policy failure, or failing verification check. |
| `2` | Usage error, blocked gate, missing Rust binary, or invalid `STIGMERIG_ENGINE` value. |

### 4.2 Output Stability and Safety Defaults

- `--json` output schemas remain backward-compatible within `1.x`.
- Human-facing terminal summaries stay capped at `4` Cowan chunks.
- `worktree prune` and `worktree recover` default to `--dry-run` preview mode.
- Destructive worktree removal requires explicit apply flags and clean-state checks.

---

## 5. Engine Dispatch and Rollback Contract

In `v1.0`, the compiled Rust core (`stigmerig-cli`) becomes the default engine for migrated slice commands.

### 5.1 Dispatch Mode Rules

- Default `STIGMERIG_ENGINE` value is `"rust"`.
- Allowed values are `_VALID_MODES = ("python", "rust")`.
- Setting `STIGMERIG_ENGINE=shadow` emits `INVALID_ENGINE` and exits `2`.
- Setting `STIGMERIG_ENGINE=python` triggers instant zero-migration rollback to pure Python.
- Compatibility alias `dispatch_rust_or_shadow` remains exported and forwards to `dispatch_rust_or_python`.
- Binary lookup checks `STIGMERIG_BIN`, then `PATH`, then bundled `stigmerig/_bin/`.

### 5.2 Native Slice and Fallback Behavior

Native Rust dispatch covers `--help` (`-h`), `guide`, `refocus`, `task {list,get,claim,review}`, and `audit verify`.
It also covers `traps scan`, `secrets scan` (without `--git-history` or `--staged`), `health {scan,topology}`, and `gate --changed` (without `--full`, `--staged`, or `--policy-check`).

- Missing binary on command dispatch emits `RUST_BIN_MISSING` JSON and exits `2`.
- `RUST_BIN_MISSING` remediation instructs users to set `STIGMERIG_ENGINE=python` or build from `sdist` via `cargo`.
- Solo `--help` falls back to Python help with a one-line stderr warning when the binary is absent.
- Exit-2 scan response `TRAP_NONLINEAR_PATTERN` falls back to Python unless `--strict-dfa` is passed.
- Exit-2 scan response `PY_AST_PARITY_UNVERIFIED` always falls back to Python.

---

## 6. Packaging, Source Builds, Redaction, and Latency Ceilings

### 6.1 Wheel and Source Distribution Policy

- Prebuilt `abi3-py310` `maturin` wheels target `win_amd64`, `manylinux_x86_64`, and `macosx_arm64`.
- All published wheels declare `dependencies = []` (zero runtime Python dependencies).
- Unsupported hosts build from `sdist` using `cargo` and `maturin>=1.7,<2.0`.
- `packaging/pyproject-pure.toml` and the CI `pure-wheel` job stay retained until Linux and macOS CI clear post-push.
- `Cargo.toml` (`workspace.package.version`) participates in lockstep versioning.
- `doctor --release-check` verifies `cargo_version_parity` between Python and Rust manifests.
- Receipt exports redact sentinel-guarded paths as `[REDACTED_SENTINEL_PATH]`.

### 6.2 Windows Direct-Binary Latency Gates

Per locked Decision 4 Option 1, direct-binary `p50` gates on Windows apply these ceilings:

| Command or Check | `p50` Ceiling | Measurement Rule |
| :--- | ---: | :--- |
| `--help` | `<= 20 ms` | Direct binary timing. Log OS spawn overhead separately. |
| `guide --tier L1` | `<= 20 ms` | Direct binary timing. Log OS spawn overhead separately. |
| `refocus --no-git` | `<= 25 ms` | Direct binary timing on seeded fixture rig. |
| `task list --json` | `<= 25 ms` | Direct binary timing on seeded fixture rig. |
| Warm `gate --changed` | `<= 35 ms` | Direct binary timing with warm blob cache. |
| ReDoS `100 KB` trap scan | `< 5 ms` | Linear-time DFA engine guarantee. |

In-process Rust parse latency and OS process spawn overhead are recorded as separate metrics.

---

## 7. Human-Hold and Post-Release Actions

- Creating git tag `v1.0.0` requires explicit human approval per `.stigmerig/rig.json` (`require_human_for: ["major", "1.0.0"]`).
- Automated agents stop before version bump execution, tag creation, and remote push.
- Post-release Tier-1 Doc-Lock updates external workspace `ToolRegistry.md` line `11` outside this repository.
- That update replaces `34-tool MCP CLI` with `41` tools to match Section 3.
- Runtime rollback requires no data migration: set `STIGMERIG_ENGINE=python` or `STIGMERIG_MCP_STATS_FLUSH=sync`.
