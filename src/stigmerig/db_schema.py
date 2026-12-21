"""Schema, DDL, and ICM scaffolding mixin for StigmeRigDB (zero stigmerig.db imports)."""

from __future__ import annotations

import json as _stdlib_json
import os
import re
import sqlite3
import stat
import sys
from pathlib import Path
from typing import Any, List, Optional, Tuple

from stigmerig.db_helpers import (
    CANONICAL_AGENTS_SHA256,
    DEFAULT_AGENTS_TEMPLATE,
    DEFAULT_CONTEXT_TEMPLATE,
    DEFAULT_RIG_JSON_TEMPLATE,
    GENESIS_HASH,
    _LINK_REPARSE_TAGS,
    _parse_icm_markers,
    _replace_icm_block,
    atomic_write_text as _dh_atomic_write_text,
)


def _db_attr(name: str, default: Any) -> Any:
    """Resolve optional monkeypatched attributes from stigmerig.db without importing it."""
    mod = sys.modules.get("stigmerig.db")
    return getattr(mod, name, default) if mod is not None else default


def _fallback_is_link(path: Path) -> bool:
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)


def _is_link(path: Path) -> bool:
    return bool(_db_attr("_is_link_or_junction", _fallback_is_link)(path))


def _atomic_write(path: Path, text: str) -> None:
    _db_attr("_atomic_write_text", _dh_atomic_write_text)(path, text)


def _json_mod() -> Any:
    return _db_attr("json", _stdlib_json)


class _DBSchemaMixin:
    """SQLite schema initialization, migrations, and ICM scaffolding methods."""

    rig_dir: Path
    tasks_dir: Path
    board_path: Path
    queue_db_path: Path
    audit_db_path: Path

    def _validate_icm_paths(self, *, include_icm_files: bool = True) -> None:
        """Reject symlinks and NTFS junctions on parent_dir, rig_dir, AGENTS.md, and sidecar."""
        rig_candidates: List[Path] = [self.rig_dir]
        for cand in (getattr(self, "_raw_rig_dir", None), getattr(self, "_input_rig_dir", None)):
            if isinstance(cand, Path) and cand not in rig_candidates:
                rig_candidates.append(cand)
        parent_candidates: List[Path] = []
        for rig_cand in rig_candidates:
            parent_cand = rig_cand.parent
            if parent_cand not in parent_candidates:
                parent_candidates.append(parent_cand)
        checks: List[Tuple[str, Path]] = [
            *(("parent_dir", p) for p in parent_candidates),
            *(("rig_dir", p) for p in rig_candidates),
        ]
        if include_icm_files:
            checks.extend(("AGENTS.md", p / "AGENTS.md") for p in parent_candidates)
            checks.extend(("AGENTS.stigmerig.md", p / "AGENTS.stigmerig.md") for p in rig_candidates)
        for label, target in checks:
            if _is_link(target):
                raise ValueError(f"Refusing symlink or junction for {label}: {target}")

    @staticmethod
    def _read_icm_text(path: Path) -> str:
        """Read UTF-8 bytes from a regular ICM file without newline translation."""
        if not path.is_file():
            raise ValueError(f"Expected regular file for ICM target: {path}")
        try:
            return path.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid UTF-8 in {path}: {exc}") from exc

    @staticmethod
    def _ensure_agent_events_table(conn: sqlite3.Connection) -> None:
        """Create the agent_events telemetry table during queue initialization."""
        conn.execute(
            """CREATE TABLE IF NOT EXISTS agent_events (
                id TEXT PRIMARY KEY,
                author_id TEXT NOT NULL,
                recipient_id TEXT,
                task_id TEXT,
                kind INTEGER NOT NULL DEFAULT 1,
                topic TEXT NOT NULL,
                payload TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'acked',
                claimed_by TEXT,
                lease_until TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0,
                acked_at TEXT,
                created_at TEXT NOT NULL
            )"""
        )

    @classmethod
    def _init_queue_schema_and_indexes(cls, conn: sqlite3.Connection) -> None:
        """Initialize tasks, task_events, agent_events tables and queue indexes."""
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'todo',
                priority INTEGER DEFAULT 100,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                claimed_by TEXT,
                lease_until TEXT,
                version INTEGER DEFAULT 0,
                context_path TEXT,
                parent_id TEXT,
                tags TEXT,
                author TEXT,
                archetype TEXT DEFAULT 'diff_synthesizer'
            );
        """)
        cols = [c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()]
        if "archetype" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN archetype TEXT DEFAULT 'diff_synthesizer';")
        if "team" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN team TEXT NOT NULL DEFAULT 'default';")
        if "rework_rounds" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN rework_rounds INTEGER NOT NULL DEFAULT 0;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS task_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                agent TEXT NOT NULL,
                payload TEXT,
                timestamp TEXT NOT NULL
            );
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_tasks_status_priority_created_id "
            "ON tasks(status, priority, created_at, id);"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tasks_parent_status ON tasks(parent_id, status);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tasks_team_status ON tasks(team, status);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_task_events_task_id ON task_events(task_id, id);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_task_events_type_task_id ON task_events(event_type, task_id, id DESC);")
        cls._ensure_escalation_precedents_table(conn)
        cls._ensure_task_usage_table(conn)
        conn.commit()

    @staticmethod
    def _ensure_task_usage_table(conn: sqlite3.Connection) -> None:
        """Create additive provider-agnostic task_usage table and index."""
        conn.execute(
            """CREATE TABLE IF NOT EXISTS task_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                model TEXT,
                tokens_in INTEGER NOT NULL DEFAULT 0,
                tokens_out INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL,
                duration_ms INTEGER,
                agent TEXT,
                created_at TEXT NOT NULL
            );"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_task_usage_task_id ON task_usage(task_id);")

    @staticmethod
    def _ensure_escalation_precedents_table(conn: sqlite3.Connection) -> None:
        """Create additive escalation_precedents ledger table and lookup index."""
        conn.execute(
            """CREATE TABLE IF NOT EXISTS escalation_precedents (
                id TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL DEFAULT 1,
                task_id TEXT NOT NULL,
                scope_glob TEXT NOT NULL,
                decision_class TEXT NOT NULL,
                proposed_action TEXT NOT NULL,
                disposition TEXT NOT NULL,
                rationale TEXT NOT NULL,
                principal TEXT NOT NULL,
                required_approver_group TEXT,
                policy_sha256 TEXT,
                expires_at TEXT,
                created_at TEXT NOT NULL,
                audit_hash TEXT NOT NULL
            );"""
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_escalation_scope_created "
            "ON escalation_precedents(scope_glob, decision_class, created_at DESC);"
        )

    def _init_audit_schema_and_triggers(self, conn: sqlite3.Connection) -> None:
        """Create append-only audit_log table, validate schema v2, and install integrity triggers."""
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                task_id TEXT NOT NULL,
                action TEXT NOT NULL,
                agent TEXT NOT NULL,
                verification_status TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
        """)
        audit_cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if "entry_hash" not in audit_cols:
            raise RuntimeError(
                f"Legacy audit_log schema detected in {self.audit_db_path} "
                "(missing 'entry_hash'). Pass --rig-dir to use an isolated v2 "
                "state directory or archive the legacy audit.db."
            )
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
            BEFORE DELETE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log entries are append-only and cannot be deleted');
            END;
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS prevent_audit_update
            BEFORE UPDATE ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'audit_log entries are append-only and cannot be updated');
            END;
        """)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", GENESIS_HASH):
            raise ValueError("GENESIS_HASH must be a 64-character hex string")
        verify_trigger_ddl = (
            "CREATE TRIGGER IF NOT EXISTS verify_hash_chain\n"
            "BEFORE INSERT ON audit_log\n"
            "BEGIN\n"
            "    SELECT RAISE(ABORT, 'Hash chain broken: previous_hash does not match the latest entry_hash')\n"
            "    WHERE NEW.previous_hash IS NOT COALESCE(\n"
            "        (SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1),\n"
            "        '" + GENESIS_HASH + "'\n"
            "    );\n"
            "END;"
        )
        conn.execute(verify_trigger_ddl)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS enforce_contiguous_audit_id
            AFTER INSERT ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'Audit ID break: id must be contiguous 1..N')
                WHERE NEW.id < 1 OR NEW.id IS NOT (SELECT COUNT(*) FROM audit_log);
            END;
        """)
        conn.commit()

    def init_rig(
        self,
        scaffold_icm: bool = True,
        sync_icm: bool = False,
        profile: Optional[str] = None,
    ) -> Optional[str]:
        """Initialize directory layout, SQLite databases with WAL pragmas, and ICM scaffolding."""
        if sync_icm and not scaffold_icm:
            raise ValueError("Cannot combine sync_icm=True with scaffold_icm=False")
        if profile:
            from stigmerig.db_helpers import build_profile_rig_patch

            build_profile_rig_patch(profile)
        if (scaffold_icm or profile) and _is_link(self.rig_dir / "rig.json"):
            raise ValueError(f"Refusing symlink or junction for rig.json: {self.rig_dir / 'rig.json'}")
        self._validate_icm_paths(include_icm_files=scaffold_icm)
        if scaffold_icm and sync_icm:
            agents_file = self.rig_dir.parent / "AGENTS.md"
            if agents_file.exists():
                _parse_icm_markers(self._read_icm_text(agents_file))
        self.rig_dir.mkdir(parents=True, exist_ok=True)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
            self._init_queue_schema_and_indexes(conn)
        with self.get_audit_conn() as conn:  # type: ignore[attr-defined]
            self._init_audit_schema_and_triggers(conn)
        if not self.board_path.exists():
            self.sync_board()  # type: ignore[attr-defined]
        if scaffold_icm:
            return self.scaffold_icm(sync_icm=sync_icm, profile=profile)
        if profile:
            self._write_initial_or_merged_profile(profile, include_base=False)
        return None

    def _write_initial_or_merged_profile(self, profile: str, *, include_base: bool = True) -> None:
        """Write rig.json once with base template + profile when absent, or merge idempotently."""
        from stigmerig.db_helpers import apply_rig_profile, merge_rig_profile_dict

        if self._has_rig_instance_link():  # type: ignore[attr-defined]
            raise ValueError(f"Refusing symlink or junction rig directory: {self.rig_dir}")
        rig_json = self.rig_dir / "rig.json"
        if _is_link(rig_json):
            raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
        if not rig_json.exists():
            json_mod = _json_mod()
            base = json_mod.loads(DEFAULT_RIG_JSON_TEMPLATE) if include_base else {}
            merged = merge_rig_profile_dict(base, profile)
            _atomic_write(rig_json, json_mod.dumps(merged, indent=2) + "\n")
        else:
            apply_rig_profile(self.rig_dir, profile)

    def _scaffold_agents_target(self, agents_file: Path, sidecar_file: Path, sync_icm: bool) -> Optional[str]:
        """Create or synchronize AGENTS.md and fallback sidecar instructions."""
        if not agents_file.exists():
            _atomic_write(agents_file, DEFAULT_AGENTS_TEMPLATE)
            return None
        if not sync_icm:
            if not sidecar_file.exists():
                _atomic_write(sidecar_file, DEFAULT_AGENTS_TEMPLATE)
            return f"AGENTS.md already exists; wrote sidecar instructions to .stigmerig/{sidecar_file.name} (include it in your AGENTS.md)"
        raw_text = self._read_icm_text(agents_file)
        parsed = _parse_icm_markers(raw_text)
        if parsed is not None:
            lines, begin_idx, end_idx, _, _ = parsed
            updated_text = _replace_icm_block(lines, begin_idx, end_idx)
            if updated_text != raw_text:
                _atomic_write(agents_file, updated_text)
            return f"Synchronized bounded ICM block in {agents_file.name} (sha256={CANONICAL_AGENTS_SHA256})"
        _atomic_write(sidecar_file, DEFAULT_AGENTS_TEMPLATE)
        return (
            f"AGENTS.md already exists without stigmerig markers; wrote sidecar instructions "
            f"to .stigmerig/{sidecar_file.name}. Embed the bounded block in AGENTS.md:\n"
            f"<!-- stigmerig:begin sha256={CANONICAL_AGENTS_SHA256} -->\n"
            f"<!-- stigmerig:end -->"
        )

    def scaffold_icm(self, sync_icm: bool = False, profile: Optional[str] = None) -> Optional[str]:
        """Scaffold or synchronize ICM files (AGENTS.md, CONTEXT.md, rig.json)."""
        self._validate_icm_paths(include_icm_files=True)
        parent_dir = self.rig_dir.parent
        rig_json = self.rig_dir / "rig.json"
        if _is_link(rig_json):
            raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
        if profile:
            self._write_initial_or_merged_profile(profile)
        elif not rig_json.exists():
            _atomic_write(rig_json, DEFAULT_RIG_JSON_TEMPLATE)
        hint = self._scaffold_agents_target(parent_dir / "AGENTS.md", self.rig_dir / "AGENTS.stigmerig.md", sync_icm)
        context_file = parent_dir / "CONTEXT.md"
        if _is_link(context_file):
            raise ValueError(f"Refusing symlink or junction for CONTEXT.md: {context_file}")
        if not context_file.exists():
            _atomic_write(context_file, DEFAULT_CONTEXT_TEMPLATE)
        return hint

    def _check_icm_sidecar(self, agents_file: Path, sidecar_file: Path) -> Tuple[bool, str]:
        """Validate fallback .stigmerig/AGENTS.stigmerig.md directive hash."""
        if not sidecar_file.exists():
            if agents_file.exists():
                return (
                    False,
                    f"{agents_file.name} contains no bounded stigmerig markers and "
                    f".stigmerig/{sidecar_file.name} is missing; run 'stigmerig init --sync-icm'",
                )
            return (
                False,
                f"ICM directives missing ({agents_file.name} and .stigmerig/{sidecar_file.name} not found); "
                f"run 'stigmerig init --sync-icm'",
            )
        parsed = _parse_icm_markers(self._read_icm_text(sidecar_file))
        if parsed is None:
            return (
                False,
                f"Sidecar .stigmerig/{sidecar_file.name} contains no bounded stigmerig markers; "
                f"run 'stigmerig init --sync-icm'",
            )
        _, _, _, header_sha, actual_sha = parsed
        if actual_sha == header_sha == CANONICAL_AGENTS_SHA256:
            return True, f"ICM directives in .stigmerig/{sidecar_file.name} match canonical sha256={CANONICAL_AGENTS_SHA256}"
        return (
            False,
            f"ICM directive drift in .stigmerig/{sidecar_file.name} "
            f"(canonical={CANONICAL_AGENTS_SHA256}, header={header_sha}, actual={actual_sha}); "
            f"run 'stigmerig init --sync-icm'",
        )

    def check_icm(self) -> Tuple[bool, str]:
        """Verify ICM directive digests read-only without creating files or databases."""
        self._validate_icm_paths(include_icm_files=False)
        if not self._load_rig_config().get("icm_enabled", True):  # type: ignore[attr-defined]
            return True, "ICM directives check skipped (icm_enabled: false in rig.json)"
        self._validate_icm_paths(include_icm_files=True)
        agents_file = self.rig_dir.parent / "AGENTS.md"
        sidecar_file = self.rig_dir / "AGENTS.stigmerig.md"
        if agents_file.exists():
            parsed = _parse_icm_markers(self._read_icm_text(agents_file))
            if parsed is not None:
                _, _, _, header_sha, actual_sha = parsed
                if actual_sha == header_sha == CANONICAL_AGENTS_SHA256:
                    return True, f"ICM directives in {agents_file.name} match canonical sha256={CANONICAL_AGENTS_SHA256}"
                return (
                    False,
                    f"ICM directive drift in {agents_file.name} "
                    f"(canonical={CANONICAL_AGENTS_SHA256}, header={header_sha}, actual={actual_sha}); "
                    f"run 'stigmerig init --sync-icm'",
                )
        return self._check_icm_sidecar(agents_file, sidecar_file)
