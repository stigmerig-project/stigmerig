"""StigmeRig local-first database and state engine."""

from __future__ import annotations

from contextlib import contextmanager
import datetime
import fnmatch
import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig import __version__
import stigmerig.traps as _traps_mod
from stigmerig.rules import (
    SCHEMA_VERSION,
    ClosureReceipt,
    EscalationQuery,
    match_codeowners,
    resolve_escalation_band,
    sanitize_repo_id,
    validate_closure_receipt,
)
from stigmerig.traps import trap_file_lock

from stigmerig.db_helpers import (
    GENESIS_HASH,
    SHA256_HEX_PATTERN,
    TIER_B_AUDIT_MARKERS,
    _LINK_REPARSE_TAGS,
    _ASCII_UINT_RE,
    _DIFFSTAT_KV_RE,
    _DIFFSTAT_SHORTSTAT_RE,
    _DIFFSTAT_KV_KEYS,
    HIGH_FRICTION_PR_RUBRIC,
    BAND_METRICS,
    _validate_diff_metrics,
    _parse_numstat_metrics,
    _parse_kv_diffstat_metrics,
    parse_diffstat_metrics,
    WORKFLOW_RAILS,
    VERIFY_ONLY_ARCHETYPES,
    DEFAULT_FRONTIER_MODEL_TOKENS,
    TASK_ID_PATTERN,
    _TRAP_STOP_WORDS,
    _normalize_blocker_signature,
    _AGENTS_MANAGED_BODY,
    _compute_icm_sha256,
    CANONICAL_AGENTS_SHA256,
    _ICM_BEGIN_MARKER_RE,
    _ICM_END_MARKER_RE,
    _ICM_MARKER_PREFIX_RE,
    _LINE_SPLIT_RE,
    _render_icm_block,
    _split_lines_with_endings,
    _parse_icm_markers,
    _detect_line_ending,
    _replace_icm_block,
    DEFAULT_AGENTS_TEMPLATE,
    DEFAULT_CONTEXT_TEMPLATE,
    DEFAULT_RIG_JSON_TEMPLATE,
    _match_segment_glob,
    derive_seat,
    _validate_model_string,
    resolve_model_id,
    _extract_agent_principal,
    _is_self_approval,
    _is_test_path,
    UTC_ISO_TIMESTAMP_PATTERN,
    _is_canonical_utc_iso,
    _validate_audit_header_fields,
    _escape_md_cell,
    estimate_text_tokens,
    resolve_rig_dir,
    _PLAN_REVIEW_INDEPENDENCE_MODES,
    _validate_printable_str,
    _validate_str_list,
    _validate_non_neg_int,
    _TEST_LOCK_MODES,
    _WAIVER_METRICS,
    _GIT_ENV_STRIP,
    _canonicalize_rel_posix_path,
    _git_head_exists_or_error,
    _parse_rig_governance_scalars,
    _parse_rig_friction_fields,
    _parse_rig_model_mappings,
    _parse_freshness_rig_config,
    _validate_band_bounds,
    _validate_single_control_band,
    _parse_control_bands_rig_config,
    _merge_legacy_rig_config,
    _parse_plan_review_rig_config,
    _parse_scan_rig_config,
    _parse_secrets_rig_config,
    _parse_workflow_and_scan_rig_config,
    _default_rig_config,
    _parse_health_waiver_target,
    _validate_waiver_payback_title,
    build_health_waiver_request,
    _filter_waived_code_health_violations,
    load_rig_config,
    load_effective_escalation_policy,
    resolve_verified_principal,
    validate_usage_metrics,
    validate_team_slug,
    load_allowed_teams,
    load_require_distinct_model_family,
    compute_audit_merkle_root,
    _has_rig_reparse_link,
    _MAX_TELEMETRY_FILE_BYTES,
    _read_regular_nonlink_text,
    _AUDIT_READ_CACHE,
    _read_audit_snapshot_from_conn,
    read_audit_snapshot_readonly,
    _verify_tier_b_audit_row as _dh_verify_tier_b_audit_row,
    _verify_audit_row_link as _dh_verify_audit_row_link,
    _verify_audit_snapshot_rows as _dh_verify_audit_snapshot_rows,
    _build_audit_detailed_from_snapshot as _dh_build_audit_detailed_from_snapshot,
    _sanitize_audit_label as _dh_sanitize_audit_label,
    _safe_iso_ts as _dh_safe_iso_ts,
    _aggregate_audit_rows as _dh_aggregate_audit_rows,
    verify_audit_snapshot_readonly,
    invalidate_audit_read_cache,
)


_RIG_LOCKS_GUARD = threading.Lock()

_RIG_LOCKS: Dict[str, threading.RLock] = {}

def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)

def _atomic_write_text(path: Path, content: str) -> None:
    from stigmerig.db_helpers import atomic_write_text

    atomic_write_text(path, content)


def measure_agents_l0_budget(
    agents_path: str | Path,
    max_lines: int = 80,
    max_tokens: int = 1200,
) -> Dict[str, Any]:
    """Measure AGENTS.md line count and composite token budget safely."""
    if max_lines <= 0 or max_tokens <= 0:
        raise ValueError("max_lines and max_tokens must be positive integers")
    target = Path(agents_path)
    if _is_link_or_junction(target):
        raise ValueError(f"Refusing symlink or junction for L0 budget check: {target}")
    if not target.is_file():
        raise FileNotFoundError(f"AGENTS budget target not found: {target}")
    text = target.read_text(encoding="utf-8", errors="replace")
    line_count = len(text.splitlines())
    token_stats = estimate_text_tokens(text)
    lines_ok = line_count <= max_lines
    tokens_ok = token_stats["estimated_tokens_composite"] <= max_tokens
    return {
        "ok": lines_ok and tokens_ok,
        "path": str(target.resolve()),
        "line_count": line_count,
        "max_lines": max_lines,
        "lines_ok": lines_ok,
        "estimated_tokens_composite": token_stats["estimated_tokens_composite"],
        "max_tokens": max_tokens,
        "tokens_ok": tokens_ok,
        "token_stats": token_stats,
    }

def measure_skills_budget(
    skills_dir: str | Path,
    max_skill_bytes: int = 12000,
    max_lines: int = 250,
) -> Dict[str, Any]:
    """Measure SKILL.md byte size and line count ceilings across a skills directory."""
    if (
        isinstance(max_skill_bytes, bool)
        or not isinstance(max_skill_bytes, int)
        or max_skill_bytes <= 0
        or isinstance(max_lines, bool)
        or not isinstance(max_lines, int)
        or max_lines <= 0
    ):
        raise ValueError("max_skill_bytes and max_lines must be positive integers")
    root = Path(skills_dir)
    if _is_link_or_junction(root):
        raise ValueError(f"Refusing symlink or junction for skill budget check: {root}")
    if not root.is_dir():
        raise FileNotFoundError(f"Skills budget directory not found: {root}")

    skills: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    for skill_file in sorted(root.glob("*/SKILL.md")):
        if _is_link_or_junction(skill_file.parent) or _is_link_or_junction(skill_file):
            raise ValueError(f"Refusing symlink or junction in skill budget check: {skill_file}")
        raw_bytes = skill_file.read_bytes()
        byte_size = len(raw_bytes)
        line_count = len(raw_bytes.decode("utf-8", errors="replace").splitlines())
        bytes_ok = byte_size <= max_skill_bytes
        lines_ok = line_count <= max_lines
        entry = {
            "name": skill_file.parent.name,
            "path": str(skill_file.resolve()),
            "byte_size": byte_size,
            "max_skill_bytes": max_skill_bytes,
            "bytes_ok": bytes_ok,
            "line_count": line_count,
            "max_lines": max_lines,
            "lines_ok": lines_ok,
            "ok": bytes_ok and lines_ok,
        }
        skills.append(entry)
        if not entry["ok"]:
            violations.append(entry)

    return {
        "ok": len(violations) == 0,
        "skills_dir": str(root.resolve()),
        "skills_checked": len(skills),
        "max_skill_bytes": max_skill_bytes,
        "max_lines": max_lines,
        "violations": violations,
        "skills": skills,
    }


def utc_now_iso() -> str:
    """Return current UTC time in ISO format."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StigmeRigDB:
    """Manages SQLite WAL queue, WORM audit chain, and markdown task files."""

    def __init__(
        self,
        rig_dir: Optional[Path | str] = None,
        workspace_root: Optional[Path | str] = None,
    ):
        raw_input = (
            Path(rig_dir)
            if rig_dir
            else (
                Path(env_root)
                if (env_root := os.environ.get("STIGMERIG_ROOT"))
                else Path.cwd() / ".stigmerig"
            )
        )
        self._input_rig_dir: Path = raw_input
        self._raw_rig_dir: Path = Path(os.path.abspath(str(raw_input)))
        self.rig_dir = resolve_rig_dir(rig_dir)
        self.workspace_root: Optional[Path] = (
            Path(workspace_root).resolve() if workspace_root else None
        )
        self.queue_db_path = self.rig_dir / "queue.db"
        self.audit_db_path = self.rig_dir / "audit.db"
        self.tasks_dir = self.rig_dir / "tasks"
        self.board_path = self.rig_dir / "Task_Board.md"
        self.friction_path = self.rig_dir / "friction.jsonl"
        self.friction_archive_path = self.rig_dir / "friction.archived.jsonl"
        with _RIG_LOCKS_GUARD:
            self._lock = _RIG_LOCKS.setdefault(str(self.rig_dir), threading.RLock())
        self._agent_events_ready: bool = False

    def _load_rig_config(self) -> Dict[str, Any]:
        """Parse optional review backpressure and intentional friction settings from rig.json."""
        return load_rig_config(self.rig_dir)

    def resolve_task_model(
        self,
        archetype_or_seat: Optional[str],
        explicit_model: Optional[str] = None,
    ) -> Optional[str]:
        """Resolve explicit model_id or fall back to rig.json archetype_models mapping."""
        resolved = resolve_model_id(explicit_model)
        if resolved is not None:
            return resolved
        key = (archetype_or_seat or "").strip().lower()
        if not key:
            return None
        return self._load_rig_config()["archetype_models"].get(key)

    @staticmethod
    def _validate_touched_paths(touched_paths: Optional[Sequence[str | Path]]) -> Tuple[str, ...]:
        """Validate and normalize touched_paths into POSIX strings."""
        if touched_paths is None:
            return ()
        if isinstance(touched_paths, (str, bytes, bytearray, Path)) or not isinstance(touched_paths, Sequence):
            raise ValueError("touched_paths must be a sequence of paths, not a bare string/bytes")
        normalized: List[str] = []
        for item in touched_paths:
            if not isinstance(item, (str, Path)):
                raise ValueError(f"Invalid touched path: {item!r}")
            s = str(item).strip()
            if not s or not s.isprintable():
                raise ValueError(f"Invalid touched path: {item!r}")
            normalized.append(_canonicalize_rel_posix_path(s))
        return tuple(normalized)

    def _matches_intentional_friction(self, task: Dict[str, Any], touched_paths: Sequence[str]) -> bool:
        """Return True if task tags or touched_paths match configured intentional friction rules."""
        cfg = self._load_rig_config()
        hf_tags: frozenset[str] = cfg["high_friction_tags"]
        if hf_tags:
            task_tags = {t.strip().lower() for t in (task.get("tags") or "").split(",") if t.strip()}
            if task_tags & hf_tags:
                return True

        hf_globs: Tuple[str, ...] = cfg["high_friction_globs"]
        if hf_globs and touched_paths:
            for tp in touched_paths:
                for pat in hf_globs:
                    if _match_segment_glob(tp, pat):
                        return True
        return False

    def get_high_friction_rubric(
        self,
        task: Mapping[str, Any],
        touched_paths: Sequence[str] = (),
    ) -> Tuple[str, ...]:
        """Return configured or default PR rubric criteria when task triggers intentional friction."""
        if not isinstance(task, Mapping):
            return ()
        norm_touched = self._validate_touched_paths(touched_paths)
        if self._matches_intentional_friction(dict(task), norm_touched):
            cfg = self._load_rig_config()
            return cfg.get("high_friction_rubric") or HIGH_FRICTION_PR_RUBRIC
        return ()

    def is_test_lock_active(self, task: Mapping[str, Any]) -> bool:
        """Return True if rig-wide test lock is enforced or the task carries the lock-tests tag."""
        if not isinstance(task, Mapping):
            return False
        cfg = self._load_rig_config()
        if cfg["enforce_test_lock"]:
            return True
        task_tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
        return "lock-tests" in task_tags

    @staticmethod
    def _filter_existing_git_test_paths(root: Path, cands: List[str], base_ref: str) -> List[str]:
        """Filter candidate test paths against git ls-tree HEAD, failing closed on error."""
        clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
        try:
            proc = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "ls-tree", "-r", "--name-only", base_ref],
                cwd=str(root), env=clean_env, capture_output=True, text=True, timeout=5, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return cands if _git_head_exists_or_error(root) else []
        if proc.returncode != 0:
            return cands if _git_head_exists_or_error(root) else []
        existing = {ln.strip().replace("\\", "/").lstrip("/") for ln in proc.stdout.splitlines() if ln.strip()}
        return [p for p in cands if p in existing]

    def resolve_locked_test_paths(
        self,
        touched_paths: Sequence[str],
        base_ref: str = "HEAD",
        repo_root: Optional[Path] = None,
    ) -> List[str]:
        """Return sorted test paths subject to test-lock under mode and exclude globs."""
        if not touched_paths:
            return []
        cfg = self._load_rig_config()
        excludes: Tuple[str, ...] = cfg.get("test_lock_exclude_globs") or ()
        canon_cands: List[str] = []
        for raw_p in touched_paths:
            try:
                cp = _canonicalize_rel_posix_path(str(raw_p))
            except ValueError:
                continue
            if _is_test_path(cp) and not any(_match_segment_glob(cp, pat) for pat in excludes):
                canon_cands.append(cp)
        cands = sorted(set(canon_cands))
        if not cands or cfg.get("test_lock_mode", "all") != "existing_only":
            return cands
        root = Path(repo_root or self.rig_dir.parent).resolve()
        if not (root / ".git").exists():
            return cands
        return self._filter_existing_git_test_paths(root, cands, base_ref)

    def detect_dirty_locked_tests(self, repo_root: Optional[Path] = None) -> List[str]:
        """Return sorted modified test files that enforce_test_lock would lock."""
        if not self._load_rig_config().get("enforce_test_lock"):
            return []
        root = Path(repo_root or self.rig_dir.parent).resolve()
        if not (root / ".git").exists():
            return []
        clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
        touched: List[str] = []
        for git_args in (["diff", "--no-ext-diff", "--name-only", "HEAD", "--", "."], ["ls-files", "--others", "--exclude-standard"]):
            try:
                proc = subprocess.run(
                    ["git", "-c", "core.fsmonitor=false", *git_args],
                    cwd=str(root), env=clean_env, capture_output=True, text=True, timeout=5, check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return []
            if proc.returncode == 0:
                touched.extend(
                    ln.strip().replace("\\", "/").lstrip("/") for ln in proc.stdout.splitlines() if ln.strip()
                )
        return sorted(self.resolve_locked_test_paths(touched, repo_root=root)) if touched else []

    def _record_task_and_stage_event(
        self,
        conn: sqlite3.Connection,
        task_id: str,
        agent: str,
        tx_now: str,
        event_meta: Tuple[str, str, Optional[Tuple[str, str]]],
    ) -> None:
        """Insert a task_events row and emit a stage event if agent_events exists."""
        event_type, payload_json, stage_spec = event_meta
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            (task_id, event_type, agent, payload_json, tx_now),
        )
        if stage_spec is not None:
            self._emit_stage_event_if_present(conn, task_id, agent, stage_spec[0], stage_spec[1], tx_now)

    @staticmethod
    def _emit_stage_event_if_present(
        conn: sqlite3.Connection,
        task_id: str,
        author_id: str,
        stage: str,
        detail: str,
        created_at: str,
    ) -> None:
        """Record a CLI stage transition row when queue.db defines agent_events."""
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_events'").fetchone():
            return
        cols = {row[1] for row in conn.execute("PRAGMA table_info(agent_events)").fetchall()}
        eid = f"stg-{uuid.uuid4().hex[:12]}"
        topic = f"stage.{stage.lower()}"
        payload = json.dumps({"stage": stage, "detail": detail})
        if "recipient_id" in cols:
            conn.execute(
                "INSERT INTO agent_events (id, author_id, recipient_id, task_id, kind, topic, payload, status, created_at) "
                "VALUES (?, ?, '__telemetry__', ?, 1, ?, ?, 'acked', ?)",
                (eid, author_id, task_id, topic, payload, created_at),
            )
        else:
            conn.execute(
                "INSERT INTO agent_events (id, author_id, task_id, kind, topic, payload, status, created_at) "
                "VALUES (?, ?, ?, 1, ?, ?, 'acked', ?)",
                (eid, author_id, task_id, topic, payload, created_at),
            )

    def emit_stage_event(self, task_id: str, stage: str, author_id: str, detail: str = "") -> None:
        """Lazily create agent_events once per DB instance and record a deterministic stage event."""
        self._ensure_queue_ready()
        now = utc_now_iso()
        with self.get_queue_conn() as conn:
            if not self._agent_events_ready:
                self._ensure_agent_events_table(conn)
                self._agent_events_ready = True
            self._emit_stage_event_if_present(conn, task_id, author_id, stage, detail, now)
            conn.commit()

    def _enforce_test_lock_if_active(
        self,
        task: Mapping[str, Any],
        touched_paths: Sequence[str],
        audit_agent: str,
        archetype_override: Optional[str] = None,
        base_ref: str = "HEAD",
        repo_root: Optional[Path] = None,
    ) -> None:
        """Block non-unit_tester tasks from mutating locked test paths under active test lock."""
        if not touched_paths or not self.is_test_lock_active(task):
            return
        arch = str(archetype_override or task.get("archetype") or "diff_synthesizer").strip()
        if arch.lower() == "unit_tester":
            return
        locked = self.resolve_locked_test_paths(touched_paths, base_ref=base_ref, repo_root=repo_root)
        if not locked:
            return
        safe_agent = (audit_agent or "unknown").replace("\r", " ").replace("\n", " ")
        self.log_audit(
            task_id=str(task["id"]),
            action="test_lock_blocked",
            agent=safe_agent,
            verification_status="fail",
            payload=json.dumps({"archetype": arch, "test_files": locked}),
        )
        raise PermissionError(
            f"Test-lock gate blocked non-unit_tester task '{task['id']}' ({arch}) "
            f"from modifying test files: {', '.join(locked)}"
        )

    def is_code_health_active(
        self,
        task: Optional[Mapping[str, Any]] = None,
        explicit_flag: bool = False,
    ) -> bool:
        """Return True if --check-code-health, enforce_code_health config, or tag applies."""
        if explicit_flag:
            return True
        cfg = self._load_rig_config()
        if cfg.get("enforce_code_health"):
            return True
        if isinstance(task, Mapping):
            task_tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
            if "code-health" in task_tags:
                return True
        return False

    def _enforce_code_health_if_active(
        self,
        task: Mapping[str, Any],
        touched_paths: Sequence[str],
        audit_agent: str,
        check_code_health: bool = False,
        health_waiver: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Run lazy stigmerig.health diff ratchet and block unwaived breaches."""
        if not self.is_code_health_active(task, explicit_flag=check_code_health):
            return None
        repo_root = self.rig_dir.parent
        if not (repo_root / ".git").exists():
            return None
        from stigmerig.health import audit_git_diff
        from stigmerig.traps import load_rig_config

        scan_cfg = load_rig_config(self.rig_dir)["scan"]
        result = audit_git_diff(
            repo_root,
            base_ref="HEAD",
            paths=touched_paths or None,
            extra_pruned_dirs=(*scan_cfg["exclude_dirs"], *scan_cfg["exclude_rel_prefixes"]),
            sentinel_files=scan_cfg["sentinel_files"],
        )
        remaining, waived = _filter_waived_code_health_violations(result["violations"], health_waiver)
        if not remaining:
            return waived
        safe_agent = (audit_agent or "unknown").replace("\r", " ").replace("\n", " ")
        self.log_audit(
            task_id=str(task["id"]),
            action="code_health_blocked",
            agent=safe_agent,
            verification_status="fail",
            payload=json.dumps({"violations": remaining}),
        )
        summary = "; ".join(f"{v['path']}:{v['unit']}:{v['metric']}={v['after']}" for v in remaining[:3])
        raise PermissionError(f"Code-health gate blocked task '{task['id']}': {summary}")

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
            if _is_link_or_junction(target):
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

    @staticmethod
    def _init_queue_schema_and_indexes(conn: sqlite3.Connection) -> None:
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
        StigmeRigDB._ensure_escalation_precedents_table(conn)
        StigmeRigDB._ensure_task_usage_table(conn)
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
        conn.execute(f"""
            CREATE TRIGGER IF NOT EXISTS verify_hash_chain
            BEFORE INSERT ON audit_log
            BEGIN
                SELECT RAISE(ABORT, 'Hash chain broken: previous_hash does not match the latest entry_hash')
                WHERE NEW.previous_hash IS NOT COALESCE(
                    (SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1),
                    '{GENESIS_HASH}'
                );
            END;
        """)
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
        if (scaffold_icm or profile) and _is_link_or_junction(self.rig_dir / "rig.json"):
            raise ValueError(f"Refusing symlink or junction for rig.json: {self.rig_dir / 'rig.json'}")
        self._validate_icm_paths(include_icm_files=scaffold_icm)
        if scaffold_icm and sync_icm:
            agents_file = self.rig_dir.parent / "AGENTS.md"
            if agents_file.exists():
                _parse_icm_markers(self._read_icm_text(agents_file))

        self.rig_dir.mkdir(parents=True, exist_ok=True)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)

        with self.get_queue_conn() as conn:
            self._init_queue_schema_and_indexes(conn)

        with self.get_audit_conn() as conn:
            self._init_audit_schema_and_triggers(conn)

        if not self.board_path.exists():
            self.sync_board()

        hint: Optional[str] = None
        if scaffold_icm:
            hint = self.scaffold_icm(sync_icm=sync_icm, profile=profile)
        elif profile:
            self._write_initial_or_merged_profile(profile, include_base=False)

        return hint

    def _write_initial_or_merged_profile(self, profile: str, *, include_base: bool = True) -> None:
        """Write rig.json once with base template + profile when absent, or merge idempotently."""
        from stigmerig.db_helpers import apply_rig_profile, merge_rig_profile_dict

        if self._has_rig_instance_link():
            raise ValueError(f"Refusing symlink or junction rig directory: {self.rig_dir}")
        rig_json = self.rig_dir / "rig.json"
        if _is_link_or_junction(rig_json):
            raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
        if not rig_json.exists():
            base = json.loads(DEFAULT_RIG_JSON_TEMPLATE) if include_base else {}
            merged = merge_rig_profile_dict(base, profile)
            _atomic_write_text(rig_json, json.dumps(merged, indent=2) + "\n")
        else:
            apply_rig_profile(self.rig_dir, profile)

    def scaffold_icm(self, sync_icm: bool = False, profile: Optional[str] = None) -> Optional[str]:
        """Scaffold or synchronize ICM files (AGENTS.md, CONTEXT.md, rig.json)."""
        self._validate_icm_paths(include_icm_files=True)
        parent_dir = self.rig_dir.parent
        rig_json = self.rig_dir / "rig.json"
        if _is_link_or_junction(rig_json):
            raise ValueError(f"Refusing symlink or junction for rig.json: {rig_json}")
        if profile:
            self._write_initial_or_merged_profile(profile)
        elif not rig_json.exists():
            _atomic_write_text(rig_json, DEFAULT_RIG_JSON_TEMPLATE)

        agents_file = parent_dir / "AGENTS.md"
        sidecar_file = self.rig_dir / "AGENTS.stigmerig.md"
        hint: Optional[str] = None

        if not agents_file.exists():
            _atomic_write_text(agents_file, DEFAULT_AGENTS_TEMPLATE)
        elif sync_icm:
            raw_text = self._read_icm_text(agents_file)
            parsed = _parse_icm_markers(raw_text)
            if parsed is not None:
                lines, begin_idx, end_idx, _, _ = parsed
                updated_text = _replace_icm_block(lines, begin_idx, end_idx)
                if updated_text != raw_text:
                    _atomic_write_text(agents_file, updated_text)
                hint = (
                    f"Synchronized bounded ICM block in {agents_file.name} "
                    f"(sha256={CANONICAL_AGENTS_SHA256})"
                )
            else:
                _atomic_write_text(sidecar_file, DEFAULT_AGENTS_TEMPLATE)
                hint = (
                    f"AGENTS.md already exists without stigmerig markers; wrote sidecar instructions "
                    f"to .stigmerig/{sidecar_file.name}. Embed the bounded block in AGENTS.md:\n"
                    f"<!-- stigmerig:begin sha256={CANONICAL_AGENTS_SHA256} -->\n"
                    f"<!-- stigmerig:end -->"
                )
        else:
            if not sidecar_file.exists():
                _atomic_write_text(sidecar_file, DEFAULT_AGENTS_TEMPLATE)
            hint = f"AGENTS.md already exists; wrote sidecar instructions to .stigmerig/{sidecar_file.name} (include it in your AGENTS.md)"

        context_file = parent_dir / "CONTEXT.md"
        if _is_link_or_junction(context_file):
            raise ValueError(f"Refusing symlink or junction for CONTEXT.md: {context_file}")
        if not context_file.exists():
            _atomic_write_text(context_file, DEFAULT_CONTEXT_TEMPLATE)

        return hint

    def check_icm(self) -> Tuple[bool, str]:
        """Verify ICM directive digests read-only without creating files or databases."""
        self._validate_icm_paths(include_icm_files=False)
        if not self._load_rig_config().get("icm_enabled", True):
            return True, "ICM directives check skipped (icm_enabled: false in rig.json)"
        self._validate_icm_paths(include_icm_files=True)
        agents_file = self.rig_dir.parent / "AGENTS.md"
        sidecar_file = self.rig_dir / "AGENTS.stigmerig.md"

        if agents_file.exists():
            raw_agents = self._read_icm_text(agents_file)
            parsed_agents = _parse_icm_markers(raw_agents)
            if parsed_agents is not None:
                _, _, _, header_sha, actual_sha = parsed_agents
                if actual_sha == header_sha == CANONICAL_AGENTS_SHA256:
                    return (
                        True,
                        f"ICM directives in {agents_file.name} match canonical sha256={CANONICAL_AGENTS_SHA256}",
                    )
                return (
                    False,
                    f"ICM directive drift in {agents_file.name} "
                    f"(canonical={CANONICAL_AGENTS_SHA256}, header={header_sha}, actual={actual_sha}); "
                    f"run 'stigmerig init --sync-icm'",
                )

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

        raw_sidecar = self._read_icm_text(sidecar_file)
        parsed_sidecar = _parse_icm_markers(raw_sidecar)
        if parsed_sidecar is None:
            return (
                False,
                f"Sidecar .stigmerig/{sidecar_file.name} contains no bounded stigmerig markers; "
                f"run 'stigmerig init --sync-icm'",
            )
        _, _, _, header_sha, actual_sha = parsed_sidecar
        if actual_sha == header_sha == CANONICAL_AGENTS_SHA256:
            return (
                True,
                f"ICM directives in .stigmerig/{sidecar_file.name} match canonical sha256={CANONICAL_AGENTS_SHA256}",
            )
        return (
            False,
            f"ICM directive drift in .stigmerig/{sidecar_file.name} "
            f"(canonical={CANONICAL_AGENTS_SHA256}, header={header_sha}, actual={actual_sha}); "
            f"run 'stigmerig init --sync-icm'",
        )

    @contextmanager
    def get_queue_conn(self):
        """Create a connection to queue.db with WAL pragmas, closing on context exit."""
        conn = sqlite3.connect(str(self.queue_db_path), timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA cache_size = -64000;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            conn.close()

    @contextmanager
    def get_audit_conn(self):
        """Create a connection to audit.db with WAL pragmas, closing on context exit."""
        conn = sqlite3.connect(str(self.audit_db_path), timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA cache_size = -64000;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            conn.close()

    def _ensure_queue_ready(self) -> None:
        if not self.queue_db_path.is_file():
            raise FileNotFoundError(f"Uninitialized queue database: {self.queue_db_path}; run 'stigmerig init'")
        with self.get_queue_conn() as conn:
            rows = {
                r["name"]: r["sql"] or ""
                for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('tasks', 'task_events')")
            }
            if any(t not in rows or re.search(r"\bVIRTUAL\s+TABLE\b", rows[t], re.IGNORECASE) for t in ("tasks", "task_events")):
                raise sqlite3.OperationalError("tasks and task_events must be non-virtual base tables")

    def _ensure_audit_ready(self) -> None:
        if not self.audit_db_path.is_file():
            raise FileNotFoundError(f"Uninitialized audit database: {self.audit_db_path}")
        with self.get_audit_conn() as conn:
            row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'").fetchone()
            if not row or "VIRTUAL TABLE" in (row["sql"] or "").upper():
                raise sqlite3.OperationalError("audit_log must be a non-virtual base table")

    def _commit_and_invalidate_audit(self, conn: sqlite3.Connection) -> None:
        conn.execute("COMMIT;")
        invalidate_audit_read_cache(self.rig_dir)

    def _run_coupled_queue_audit_tx(
        self,
        queue_fn: Callable[[sqlite3.Connection, str], Optional[List[Tuple[str, str, str, str, str]]]],
        now: Optional[str] = None,
    ) -> Tuple[bool, List[str]]:
        """Execute queue mutations and chained audit inserts in one attached transaction.

        Provides single-connection runtime atomicity that rolls back both queue.db
        and audit.db on in-process exceptions; SQLite WAL multi-database commits
        still remain per-file atomic across abrupt process termination (SIGKILL,
        crash) or sudden power loss.
        """
        tx_now = now or utc_now_iso()
        with self._lock:
            if not self.queue_db_path.is_file():
                raise FileNotFoundError(f"Uninitialized queue database: {self.queue_db_path}; run 'stigmerig init'")
            if not self.audit_db_path.is_file():
                raise FileNotFoundError(f"Uninitialized audit database: {self.audit_db_path}")

            conn = sqlite3.connect(str(self.queue_db_path), timeout=10.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
                conn.execute("PRAGMA busy_timeout = 5000;")
                conn.execute("ATTACH DATABASE ? AS audit_db", (str(self.audit_db_path),))
                conn.execute("PRAGMA audit_db.synchronous = NORMAL;")
                conn.execute("BEGIN IMMEDIATE;")

                q_rows = {
                    r["name"]: r["sql"] or ""
                    for r in conn.execute(
                        "SELECT name, sql FROM main.sqlite_master WHERE type='table' AND name IN ('tasks', 'task_events')"
                    )
                }
                if any(
                    t not in q_rows or re.search(r"\bVIRTUAL\s+TABLE\b", q_rows[t], re.IGNORECASE)
                    for t in ("tasks", "task_events")
                ):
                    raise sqlite3.OperationalError("tasks and task_events must be non-virtual base tables")

                a_row = conn.execute(
                    "SELECT sql FROM audit_db.sqlite_master WHERE type='table' AND name='audit_log'"
                ).fetchone()
                if not a_row or re.search(r"\bVIRTUAL\s+TABLE\b", a_row["sql"] or "", re.IGNORECASE):
                    raise sqlite3.OperationalError("audit_log must be a non-virtual base table")

                audit_specs = queue_fn(conn, tx_now)
                if audit_specs is None:
                    conn.execute("ROLLBACK;")
                    return False, []

                row = conn.execute("SELECT entry_hash FROM audit_db.audit_log ORDER BY id DESC LIMIT 1").fetchone()
                previous_hash = row["entry_hash"] if row else GENESIS_HASH
                hashes: List[str] = []

                for aud_task_id, action, aud_agent, verification_status, payload_str in audit_specs:
                    self._validate_task_id(aud_task_id)
                    header_err = _validate_audit_header_fields(aud_task_id, action, aud_agent, verification_status)
                    if header_err is not None or not isinstance(payload_str, str):
                        raise ValueError(header_err or "payload must be a string")

                    payload_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
                    raw_header = (
                        f"{tx_now}:{aud_task_id}:{action}:{aud_agent}:"
                        f"{verification_status}:{payload_hash}:{previous_hash}"
                    )
                    entry_hash = hashlib.sha256(raw_header.encode("utf-8")).hexdigest()

                    conn.execute(
                        """
                        INSERT INTO audit_db.audit_log (
                            timestamp, task_id, action, agent,
                            verification_status, payload_hash, previous_hash, entry_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tx_now,
                            aud_task_id,
                            action,
                            aud_agent,
                            verification_status,
                            payload_hash,
                            previous_hash,
                            entry_hash,
                        ),
                    )
                    previous_hash = entry_hash
                    hashes.append(entry_hash)

                self._commit_and_invalidate_audit(conn)
                return True, hashes
            except BaseException:
                if conn.in_transaction:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                try:
                    conn.execute("DETACH DATABASE audit_db")
                except sqlite3.Error:
                    pass
                conn.close()

    def _validate_task_id(self, task_id: str) -> str:
        """Validate task identifier syntax preventing directory traversal."""
        if not isinstance(task_id, str) or not TASK_ID_PATTERN.fullmatch(task_id):
            raise ValueError(f"Invalid task_id '{task_id}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$")
        return task_id

    def get_task_file(self, task_id: str) -> Path:
        """Resolve task markdown file supporting both flat tasks/<ID>.md and nested tasks/<ID>/context.md."""
        self._validate_task_id(task_id)
        tasks_root = self.tasks_dir.resolve()
        nested = self.tasks_dir / task_id / "context.md"
        flat = self.tasks_dir / f"{task_id}.md"

        if nested.exists():
            candidate = nested
        elif flat.exists():
            candidate = flat
        else:
            candidate = nested if (self.tasks_dir / task_id).is_dir() else flat

        resolved_candidate = candidate.resolve()
        try:
            if not resolved_candidate.is_relative_to(tasks_root):
                raise ValueError(f"Task file traversal detected: '{candidate}' escapes '{tasks_root}'")
        except (ValueError, AttributeError):
            raise ValueError(f"Task file traversal detected: '{candidate}' escapes '{tasks_root}'")

        if candidate.is_symlink() and not candidate.resolve().is_relative_to(tasks_root):
            raise ValueError(f"Task symlink escapes tasks directory: '{candidate}'")

        return candidate

    def _ensure_tasks_team_column(self, conn: sqlite3.Connection) -> None:
        cols = [c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()]
        if "team" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN team TEXT NOT NULL DEFAULT 'default';")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_tasks_team_status ON tasks(team, status);")
        if "rework_rounds" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN rework_rounds INTEGER NOT NULL DEFAULT 0;")

    def _load_claim_cfg_for_team(self, task: Mapping[str, Any]) -> Dict[str, Any]:
        self._enforce_allowed_team(str(task.get("team") or "default"))
        return self._load_rig_config()

    def _enforce_allowed_team(self, team: str) -> None:
        allowed = load_allowed_teams(self.rig_dir)
        if allowed is not None and team not in allowed:
            raise PermissionError(f"Team {team!r} is not in rig.json allowed_teams {list(allowed)}")

    @staticmethod
    def _validate_create_meta(task_id: str, parent_id: Any, author: Any, tags: Any) -> None:
        """Validate optional parent_id, author, and tags metadata for create_task."""
        if parent_id is not None and (not isinstance(parent_id, str) or not TASK_ID_PATTERN.fullmatch(parent_id) or parent_id == task_id):
            raise ValueError(f"Invalid parent_id {parent_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ and not reference itself")
        if author is not None and (not isinstance(author, str) or not author.strip() or not author.isprintable()):
            raise ValueError("Invalid author: must be a non-empty printable string")
        if tags is not None and (not isinstance(tags, str) or not tags.isprintable() or any(not seg.strip() for seg in tags.split(","))):
            raise ValueError("Invalid tags: must be comma-separated non-empty printable segments")

    def _validate_create_inputs(self, task_id: str, title: str, fields: Mapping[str, Any]) -> str:
        """Validate create_task scalar fields and tenant allowlist."""
        self._validate_task_id(task_id)
        norm_team = validate_team_slug(fields.get("team", "default"))
        self._enforce_allowed_team(norm_team)
        archetype, priority = fields.get("archetype", "diff_synthesizer"), fields.get("priority", 100)
        if not isinstance(title, str) or not title.strip() or not title.replace("\t", " ").replace("\n", " ").replace("\r", " ").isprintable():
            raise ValueError("Invalid title: must be a non-empty string without control characters")
        if not isinstance(archetype, str) or not archetype.strip() or not archetype.isprintable():
            raise ValueError("Invalid archetype: must be a non-empty printable string")
        if isinstance(priority, bool) or not isinstance(priority, int) or not (-(1 << 63) <= priority < (1 << 63)):
            raise ValueError("Invalid priority: must be a 64-bit signed integer")
        self._validate_create_meta(task_id, fields.get("parent_id"), fields.get("author"), fields.get("tags"))
        return norm_team

    def create_task(
        self,
        task_id: str,
        title: str,
        parent_id: Optional[str] = None,
        tags: Optional[str] = None,
        author: Optional[str] = None,
        **opts: Any,
    ) -> Dict[str, Any]:
        """Create a new task record in SQLite and write its markdown scaffold (opts: archetype, priority, team)."""
        archetype = opts.get("archetype", "diff_synthesizer")
        priority = opts.get("priority", 100)
        norm_team = self._validate_create_inputs(
            task_id, title, {"parent_id": parent_id, "tags": tags, "author": author, "archetype": archetype, "priority": priority, "team": opts.get("team", "default")}
        )
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        now = utc_now_iso()
        task_file = self.get_task_file(task_id)
        tasks_root = self.tasks_dir.resolve()
        resolved_file = task_file.resolve()
        if not resolved_file.is_relative_to(tasks_root):
            raise ValueError(f"Task file traversal detected: '{task_file}' escapes '{tasks_root}'")
        context_path = str(resolved_file.relative_to(self.rig_dir.parent.resolve()))

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> List[Tuple[str, str, str, str, str]]:
            self._ensure_tasks_team_column(conn)
            try:
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, title, status, priority, created_at, updated_at,
                        claimed_by, lease_until, version, context_path,
                        parent_id, tags, author, archetype, team
                    ) VALUES (?, ?, 'todo', ?, ?, ?, NULL, NULL, 0, ?, ?, ?, ?, ?, ?)
                    """,
                    (task_id, title, priority, tx_now, tx_now, context_path, parent_id, tags, author, archetype, norm_team),
                )
            except sqlite3.IntegrityError as exc:
                if "tasks.id" in str(exc) or getattr(exc, "sqlite_errorname", "") == "SQLITE_CONSTRAINT_PRIMARYKEY":
                    raise sqlite3.IntegrityError(f"Task '{task_id}' already exists") from exc
                raise
            conn.execute(
                """
                INSERT INTO task_events (task_id, event_type, agent, payload, timestamp)
                VALUES (?, 'created', ?, ?, ?)
                """,
                (task_id, author or "system", json.dumps({"title": title, "archetype": archetype}), tx_now),
            )
            return [
                (
                    task_id,
                    "task_created",
                    author or "system",
                    "unverified",
                    json.dumps({"title": title, "parent_id": parent_id}),
                )
            ]

        self._run_coupled_queue_audit_tx(_queue_fn, now=now)

        if not task_file.exists():
            task_file.parent.mkdir(parents=True, exist_ok=True)
            scaffold = f"""# {task_id}: {title}

- **Parent**: {parent_id or "None"}
- **Archetype**: `{archetype}`
- **Tags**: {tags or "None"}
- **Author**: {author or "unknown"}
- **Created**: {now}

## Description

Add task details and acceptance criteria here.
"""
            task_file.write_text(scaffold, encoding="utf-8")

        self.sync_board()
        return self.get_task(task_id) or {}

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single task by ID."""
        self._ensure_queue_ready()
        with self.get_queue_conn() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM tasks WHERE id = ?", (task_id,))
            row = cur.fetchone()
            if not row:
                return None
            return dict(row)

    def list_tasks(
        self,
        status: Optional[str] = None,
        parent_id: Optional[str] = None,
        active_only: bool = False,
        team: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List tasks matching optional filters."""
        self._ensure_queue_ready()
        norm_team = validate_team_slug(team) if team is not None else None
        query = "SELECT * FROM tasks WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        elif active_only:
            query += " AND status NOT IN ('done', 'cancelled', 'canceled', 'archived')"
        if parent_id:
            query += " AND parent_id = ?"
            params.append(parent_id)
        with self.get_queue_conn() as conn:
            if norm_team is not None:
                cols = {c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()}
                if "team" in cols:
                    query += " AND team = ?"
                    params.append(norm_team)
                elif norm_team != "default":
                    return []
            query += " ORDER BY priority ASC, created_at ASC, id ASC"
            cur = conn.cursor()
            cur.execute(query, params)
            return [dict(row) for row in cur.fetchall()]

    def _validate_claim_inputs(
        self,
        task_id: str,
        agent: str,
        ttl_seconds: Any,
        ignore_backpressure: Any,
    ) -> Tuple[datetime.datetime, datetime.datetime]:
        self._validate_task_id(task_id)
        if not isinstance(ignore_backpressure, bool):
            raise ValueError("ignore_backpressure must be a bool")
        if not isinstance(agent, str) or not agent.strip() or not agent.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("agent must be a non-empty string")
        try:
            bad_ttl = isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0
            if bad_ttl:
                raise ValueError(f"ttl_seconds must be a finite number > 0, got {ttl_seconds!r}")
            now_dt = datetime.datetime.now(datetime.timezone.utc)
            return now_dt, now_dt + datetime.timedelta(seconds=ttl_seconds)
        except OverflowError as exc:
            raise ValueError(f"ttl_seconds out of range: {ttl_seconds!r}") from exc

    def _build_claim_update_spec(
        self,
        task_id: str,
        task: Mapping[str, Any],
        agent: str,
        times: Tuple[str, str],
        ignore_backpressure: bool,
    ) -> Optional[Tuple[str, Tuple[Any, ...]]]:
        now_str, lease_until_str = times
        status = task.get("status")
        if status not in ("todo", "working"):
            return None
        rig_cfg = self._load_claim_cfg_for_team(task)
        max_pending = rig_cfg["max_pending_review"]
        archetype = (task.get("archetype") or "diff_synthesizer").strip().lower()
        apply_bp = status == "todo" and max_pending is not None and archetype not in VERIFY_ONLY_ARCHETYPES and not ignore_backpressure
        claimant, lease = task.get("claimed_by"), task.get("lease_until")
        can_claim = (claimant == agent) or (lease is None or lease < now_str) or (status == "todo" and claimant is None)
        if not can_claim:
            return None
        params: List[Any] = [agent, lease_until_str, now_str, task.get("id", task_id), task.get("version", 0), agent, now_str]
        bp_clause = ""
        if apply_bp:
            bp_clause = "AND (status = 'working' OR (SELECT COUNT(*) FROM tasks WHERE status = 'review') < ?)"
            params.append(max_pending)
        return bp_clause, tuple(params)

    def claim_task(
        self,
        task_id: str,
        agent: str,
        ttl_seconds: int = 1800,
        ignore_backpressure: bool = False,
    ) -> bool:
        """Atomic Compare-And-Swap task lease claiming."""
        now_dt, lease_until_dt = self._validate_claim_inputs(task_id, agent, ttl_seconds, ignore_backpressure)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        task = self.get_task(task_id)
        if not task:
            return False
        now_str = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        lease_until_str = lease_until_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        spec = self._build_claim_update_spec(task_id, task, agent, (now_str, lease_until_str), ignore_backpressure)
        if spec is None:
            return False
        bp_clause, update_params = spec

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[Tuple[str, str, str, str, str]]]:
            cur = conn.cursor()
            cur.execute(
                f"UPDATE tasks SET claimed_by = ?, lease_until = ?, status = 'working', version = version + 1, updated_at = ? "
                f"WHERE id = ? AND version = ? AND status IN ('todo', 'working') "
                f"AND (claimed_by = ? OR lease_until IS NULL OR lease_until < ? OR (status = 'todo' AND claimed_by IS NULL)) {bp_clause}",
                update_params,
            )
            if cur.rowcount != 1:
                return None
            payload_json = json.dumps({"lease_until": lease_until_str})
            self._record_task_and_stage_event(conn, task_id, agent, tx_now, ("claimed", payload_json, ("Claim", lease_until_str)))
            return [(task_id, "task_claimed", agent.replace("\r", " ").replace("\n", " "), "in_progress", payload_json)]

        success, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=now_str)
        if success:
            self.sync_board()
        return success

    @staticmethod
    def _assert_no_link_ancestors(cand: Path, abs_cand: Path, strict_ws_ancs: set[Path], raw_path: Any) -> None:
        link_parents = (*cand.parents, *abs_cand.parents)
        if _is_link_or_junction(cand) or _is_link_or_junction(abs_cand) or any(_is_link_or_junction(a) for a in link_parents if a not in strict_ws_ancs):
            raise ValueError(f"Evidence path must not be or traverse a symlink or junction: {raw_path}")

    @staticmethod
    def _resolve_candidate_ancestors(cand: Path, ws_ancs: set[Path]) -> List[Path]:
        anc_res: List[Path] = []
        for a in cand.parents:
            if a in ws_ancs:
                continue
            r = a.resolve()
            if ".." not in a.parts and r in ws_ancs:
                continue
            anc_res.append(r)
        return anc_res

    @classmethod
    def _resolve_evidence_candidate(
        cls,
        raw_path: Any,
        allowed_root: Path,
        strict_ws_ancs: set[Path],
        ws_ancs: set[Path],
    ) -> Tuple[Path, Path, List[Path]]:
        if not isinstance(raw_path, (str, Path)):
            raise ValueError(f"Invalid evidence path: {raw_path!r}")
        raw_str = str(raw_path)
        if not raw_str.strip() or not raw_str.isprintable():
            raise ValueError(f"Invalid evidence path: {raw_path!r}")
        p = Path(raw_str)
        cand = p if p.is_absolute() else (allowed_root / p)
        cls._assert_no_link_ancestors(cand, Path(os.path.abspath(str(cand))), strict_ws_ancs, raw_path)
        try:
            resolved = cand.resolve()
            anc_res = cls._resolve_candidate_ancestors(cand, ws_ancs)
        except OSError as exc:
            raise ValueError(f"Invalid evidence path: {raw_path!r}") from exc
        if resolved == allowed_root or not resolved.is_relative_to(allowed_root) or any(not r.is_relative_to(allowed_root) for r in anc_res):
            raise ValueError(f"Evidence path escapes allowed root: {raw_path}")
        if _is_link_or_junction(resolved) or any(_is_link_or_junction(a) for a in resolved.parents if a not in ws_ancs):
            raise ValueError(f"Evidence path must not be or traverse a symlink or junction: {raw_path}")
        return p, resolved, anc_res

    @staticmethod
    def _check_evidence_deny_policy(
        raw_path: Any,
        p: Path,
        resolved: Path,
        anc_res: Sequence[Path],
        roots: Tuple[Path, Path],
    ) -> Path:
        allowed_root, rig_resolved = roots
        rel = resolved.relative_to(allowed_root)
        sub_ancs = [r for r in anc_res if r != allowed_root and r.is_relative_to(allowed_root)]
        check_parts = (
            *(pt for c in (resolved, *sub_ancs) for pt in c.relative_to(allowed_root).parts),
            *(() if p.is_absolute() else p.parts),
        )
        norm_parts = [part.rstrip(". ").lower() for part in check_parts]
        name_lower = resolved.name.rstrip(". ").lower()
        denied_dir = any(d in norm_parts for d in (".stigmerig", ".git", ".worktrees"))
        denied_env = any(part == ".env" or part.startswith(".env.") for part in norm_parts) or name_lower == ".env" or name_lower.startswith(".env.")
        denied_db = name_lower.startswith("queue.db") or name_lower.startswith("audit.db")
        if resolved.is_relative_to(rig_resolved) or any(r.is_relative_to(rig_resolved) for r in sub_ancs) or denied_dir or denied_env or denied_db:
            raise ValueError(f"Evidence path matches denied pattern: {raw_path}")
        return rel

    @staticmethod
    def _stat_and_hash_evidence_file(
        raw_path: Any,
        resolved: Path,
        rel: Path,
        seen: Tuple[set[str], set[Tuple[int, int]]],
        case_fold: bool,
    ) -> Dict[str, Any]:
        seen_paths, seen_files = seen
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"Evidence file not found: {raw_path}")
        st = resolved.stat()
        if st.st_size <= 0:
            raise ValueError(f"Evidence file must be non-empty: {raw_path}")
        path_key = os.path.normcase(str(resolved)).casefold() if case_fold else os.path.normcase(str(resolved))
        file_id = (st.st_dev, st.st_ino) if (st.st_dev and st.st_ino) else None
        if path_key in seen_paths or (file_id is not None and file_id in seen_files):
            raise ValueError(f"Duplicate evidence path: {raw_path}")
        seen_paths.add(path_key)
        if file_id is not None:
            seen_files.add(file_id)
        digest = hashlib.sha256()
        with resolved.open("rb") as fh:
            while chunk := fh.read(65536):
                digest.update(chunk)
        return {"path": rel.as_posix(), "sha256": digest.hexdigest(), "bytes": st.st_size}

    def _validate_and_hash_evidence(
        self,
        evidence_paths: Sequence[str | Path],
    ) -> List[Dict[str, Any]]:
        """Validate evidence paths against workspace boundaries and return SHA-256 metadata."""
        if isinstance(evidence_paths, (str, bytes, bytearray, Path)) or not isinstance(evidence_paths, Sequence):
            raise ValueError(
                "evidence_paths must be a sequence of paths (for example: evidence_paths=['path/to/evidence.md']), "
                "not a bare string, bytes, or Path"
            )
        if not evidence_paths:
            raise ValueError("evidence_paths must not be empty")
        rig_resolved = self.rig_dir.resolve()
        allowed_root = self.workspace_root if self.workspace_root is not None else rig_resolved.parent
        strict_ws_ancs = set(allowed_root.parents)
        ws_ancs = {allowed_root, *strict_ws_ancs}
        case_fold = os.path.normcase("A") == "a"
        seen: Tuple[set[str], set[Tuple[int, int]]] = (set(), set())
        records: List[Dict[str, Any]] = []
        for raw_path in evidence_paths:
            p, resolved, anc_res = self._resolve_evidence_candidate(raw_path, allowed_root, strict_ws_ancs, ws_ancs)
            rel = self._check_evidence_deny_policy(raw_path, p, resolved, anc_res, (allowed_root, rig_resolved))
            records.append(self._stat_and_hash_evidence_file(raw_path, resolved, rel, seen, case_fold))
        return records

    @staticmethod
    def _format_follow_up_prefix(task_id: str) -> str:
        """Build sanitized uppercase follow-up ID prefix truncated to stay within 64 chars."""
        sanitized = re.sub(r"[^A-Z0-9._-]", "", task_id.upper())[:56]
        if not sanitized:
            sanitized = "TASK"
        return f"FU-{sanitized}-"

    @staticmethod
    def _validate_follow_ups(
        follow_ups: Optional[Sequence[str]],
        follow_up_ids_out: Optional[List[str]],
    ) -> Tuple[str, ...]:
        """Validate optional follow-up titles and output list upfront."""
        if follow_up_ids_out is not None and not isinstance(follow_up_ids_out, list):
            raise ValueError("follow_up_ids_out must be a list when provided")
        if follow_ups is None:
            return ()
        if isinstance(follow_ups, (str, bytes, bytearray, os.PathLike)) or not isinstance(follow_ups, (list, tuple)):
            raise ValueError("follow_ups must be a list or tuple of strings")
        if len(follow_ups) > 10:
            raise ValueError("follow_ups supports at most 10 items per completion")
        normalized: List[str] = []
        for item in follow_ups:
            if (
                not isinstance(item, str)
                or any(c in item for c in ("\r", "\n", "\t", "\x00"))
                or not item.isprintable()
            ):
                raise ValueError("Each follow_up title must be a single-line printable string")
            stripped = item.strip()
            if not stripped or len(stripped) > 240:
                raise ValueError("Each follow_up title must have stripped length between 1 and 240 characters")
            normalized.append(stripped)
        return tuple(normalized)

    def _insert_follow_up_tasks(
        self,
        conn: sqlite3.Connection,
        *,
        origin_task_id: str,
        origin_parent_id: Optional[str],
        fu_author: str,
        follow_ups: Tuple[str, ...],
        now: str,
    ) -> List[Tuple[str, str, Path]]:
        """Allocate sequential FU-<ORIGIN>-NNN IDs and insert follow-up rows inside an active write lock."""
        prefix = self._format_follow_up_prefix(origin_task_id)
        like_pattern = prefix.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        suffix_re = re.compile(rf"^{re.escape(prefix)}(\d+)$")

        max_seq = 0
        existing_upper: set[str] = set()
        rows = conn.execute(
            "SELECT id FROM tasks WHERE UPPER(id) LIKE ? ESCAPE '!'",
            (like_pattern,),
        ).fetchall()
        for row in rows:
            cand_upper = str(row["id"]).upper()
            existing_upper.add(cand_upper)
            match = suffix_re.fullmatch(cand_upper)
            if match:
                max_seq = max(max_seq, int(match.group(1)))

        if self.tasks_dir.is_dir():
            for entry in self.tasks_dir.iterdir():
                name = entry.name
                stem = (
                    name[:-3]
                    if name.lower().endswith(".md")
                    else (name if (entry.is_dir() or _is_link_or_junction(entry)) else "")
                )
                if not stem:
                    continue
                cand_upper = stem.upper()
                existing_upper.add(cand_upper)
                match = suffix_re.fullmatch(cand_upper)
                if match:
                    max_seq = max(max_seq, int(match.group(1)))

        tasks_root = self.tasks_dir.resolve()
        rig_parent_root = self.rig_dir.parent.resolve()
        created: List[Tuple[str, str, Path]] = []
        seq = max_seq + 1
        created_payload_base = {
            "archetype": "diff_synthesizer",
            "origin_task_id": origin_task_id,
            "origin_parent_id": origin_parent_id,
        }

        for fu_title in follow_ups:
            while f"{prefix}{seq:03d}".upper() in existing_upper:
                seq += 1
            fu_id = f"{prefix}{seq:03d}"
            seq += 1
            existing_upper.add(fu_id.upper())
            self._validate_task_id(fu_id)
            fu_file = self.get_task_file(fu_id)
            if (
                _is_link_or_junction(self.tasks_dir)
                or _is_link_or_junction(fu_file)
                or _is_link_or_junction(fu_file.parent)
                or _is_link_or_junction(self.tasks_dir / fu_id)
            ):
                raise ValueError(f"Refusing symlink or junction for follow-up task file: {fu_file}")
            resolved_file = fu_file.resolve()
            if not resolved_file.is_relative_to(tasks_root):
                raise ValueError(f"Task file traversal detected: '{fu_file}' escapes '{tasks_root}'")
            context_path = str(resolved_file.relative_to(rig_parent_root))

            conn.execute(
                """
                INSERT INTO tasks (
                    id, title, status, priority, created_at, updated_at,
                    claimed_by, lease_until, version, context_path,
                    parent_id, tags, author, archetype
                ) VALUES (?, ?, 'todo', 100, ?, ?, NULL, NULL, 0, ?, NULL, 'follow-up', ?, 'diff_synthesizer')
                """,
                (fu_id, fu_title, now, now, context_path, fu_author),
            )
            conn.execute(
                """
                INSERT INTO task_events (task_id, event_type, agent, payload, timestamp)
                VALUES (?, 'created', ?, ?, ?)
                """,
                (
                    fu_id,
                    fu_author,
                    json.dumps({"title": fu_title, **created_payload_base}),
                    now,
                ),
            )
            created.append((fu_id, fu_title, fu_file))

        return created

    _NO_OPEN_CHILDREN_SQL = (
        " AND NOT EXISTS (SELECT 1 FROM tasks c WHERE c.parent_id = tasks.id "
        "AND LOWER(TRIM(c.status)) NOT IN ('done', 'cancelled', 'canceled', 'archived'))"
    )

    def _find_open_child_ids(self, conn: sqlite3.Connection, task_id: str) -> List[str]:
        """Return IDs of non-terminal child tasks using the caller's transaction connection."""
        rows = conn.execute(
            "SELECT id FROM tasks WHERE parent_id = ? "
            "AND LOWER(TRIM(status)) NOT IN ('done', 'cancelled', 'canceled', 'archived')",
            (task_id,),
        ).fetchall()
        return [str(r["id"]) for r in rows]

    def _precheck_completion_tx(
        self,
        conn: sqlite3.Connection,
        task: Mapping[str, Any],
        event_payload: Mapping[str, Any],
    ) -> Optional[str]:
        """Check open children and epic waiver limit inside the completion write lock."""
        task_id = str(task["id"])
        open_child_ids = self._find_open_child_ids(conn, task_id)
        if open_child_ids:
            return f"Cannot complete {task_id}: open child tasks remain ({', '.join(open_child_ids)})"
        if "health_waiver_approved" in event_payload:
            self._enforce_epic_waiver_limit(task, conn=conn)
        return None

    def _commit_completion_and_follow_ups(
        self,
        *,
        task: Dict[str, Any],
        cas_sql: str,
        cas_params: Tuple[Any, ...],
        cas_fail_msg: str,
        event_agent: str,
        audit_agent: str,
        verification_status: str,
        event_payload: Dict[str, Any],
        fu_author: str,
        norm_follow_ups: Tuple[str, ...],
        follow_up_ids_out: Optional[List[str]],
        now: str,
        success_msg: str,
    ) -> Tuple[bool, str]:
        """Execute CAS completion, optional follow-up inserts, scaffolds, and audit logs."""
        task_id, origin_parent_id = str(task["id"]), task.get("parent_id")
        created_fu_records: List[Tuple[str, str, Path]] = []
        tx_fail_msg = cas_fail_msg

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[Tuple[str, str, str, str, str]]]:
            nonlocal tx_fail_msg
            if block_msg := self._precheck_completion_tx(conn, task, event_payload):
                tx_fail_msg = block_msg
                return None
            cur = conn.cursor()
            cur.execute(cas_sql, cas_params)
            if cur.rowcount != 1:
                return None
            if norm_follow_ups:
                created_fu_records.extend(self._insert_follow_up_tasks(
                    conn, origin_task_id=task_id, origin_parent_id=origin_parent_id,
                    fu_author=fu_author, follow_ups=norm_follow_ups, now=tx_now,
                ))
                if created_fu_ids := [fu_id for fu_id, _, _ in created_fu_records]:
                    event_payload["follow_up_ids"] = list(created_fu_ids)
            payload_json = json.dumps(event_payload)
            stage_spec = ("Approved", success_msg) if "approved" in success_msg.lower() else None
            self._record_task_and_stage_event(conn, task_id, event_agent, tx_now, ("completed", payload_json, stage_spec))
            return self._build_completion_audit_specs(
                task, (audit_agent, verification_status, payload_json, fu_author), event_payload, created_fu_records,
            )

        ok, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=now)
        if not ok:
            return False, tx_fail_msg
        self._scaffold_follow_up_files(task_id, fu_author, now, created_fu_records)
        if follow_up_ids_out is not None and created_fu_records:
            follow_up_ids_out.extend(fu_id for fu_id, _, _ in created_fu_records)
        self.sync_board()
        return True, success_msg

    def _build_completion_audit_specs(
        self,
        task: Mapping[str, Any],
        audit_meta: Tuple[str, str, str, str],
        event_payload: Mapping[str, Any],
        created_fu_records: Sequence[Tuple[str, str, Path]],
    ) -> List[Tuple[str, str, str, str, str]]:
        """Assemble completion, optional health-waiver, and follow-up audit entries."""
        task_id = str(task["id"])
        origin_parent_id = task.get("parent_id")
        audit_agent, verification_status, payload_json, fu_author = audit_meta
        specs: List[Tuple[str, str, str, str, str]] = [(task_id, "task_completed", audit_agent, verification_status, payload_json)]
        if waiver_approved := event_payload.get("health_waiver_approved"):
            specs.append((task_id, "code_health_waiver_approved", audit_agent, verification_status, json.dumps(waiver_approved)))
        fu_audit_author = fu_author.replace("\r", " ").replace("\n", " ").strip()
        for fu_id, fu_title, _ in created_fu_records:
            specs.append((fu_id, "task_created", fu_audit_author, "unverified", json.dumps({"title": fu_title, "parent_id": None, "origin_task_id": task_id, "origin_parent_id": origin_parent_id})))
        return specs

    @staticmethod
    def _scaffold_follow_up_files(task_id: str, fu_author: str, now: str, created_fu_records: Sequence[Tuple[str, str, Path]]) -> None:
        """Create markdown scaffolds for newly spawned follow-up tasks."""
        for fu_id, fu_title, fu_file in created_fu_records:
            if not fu_file.exists() and not _is_link_or_junction(fu_file):
                scaffold = f"# {fu_id}: {fu_title}\n\n- **Parent**: None\n- **Origin**: {task_id}\n- **Archetype**: `diff_synthesizer`\n- **Tags**: follow-up\n- **Author**: {fu_author}\n- **Created**: {now}\n\n## Description\n\nFollow-up task spawned from {task_id}.\n"
                _atomic_write_text(fu_file, scaffold)

    def _record_closure_receipt(
        self,
        task: Mapping[str, Any],
        status: str,
        receipt: Optional[ClosureReceipt],
        event_payload: Dict[str, Any],
        touched_paths: Sequence[str] = (),
    ) -> None:
        """Validate optional ClosureReceipt and embed schema_version=1 metadata."""
        if receipt is None:
            return
        if not isinstance(receipt, ClosureReceipt):
            raise ValueError("receipt must be a ClosureReceipt instance")
        verdict = validate_closure_receipt(status, receipt)
        if not verdict.ok:
            raise ValueError(verdict.error or "Invalid closure receipt")
        if (
            self._matches_intentional_friction(task, touched_paths)
            and isinstance(receipt.gate_receipt, Mapping)
            and receipt.gate_receipt.get("source") == "cache"
        ):
            raise ValueError("High-friction tasks require a fresh gate scan (source='cache' rejected)")
        event_payload["schema_version"] = verdict.schema_version
        if receipt.summary and str(receipt.summary).strip():
            event_payload["summary"] = str(receipt.summary).strip()
        if verdict.normalized_tradeoffs:
            event_payload["tradeoffs"] = list(verdict.normalized_tradeoffs)
        if verdict.closure_reason is not None:
            event_payload["closure_reason"] = verdict.closure_reason
        if receipt.gate_receipt is not None:
            event_payload["gate_receipt"] = dict(receipt.gate_receipt)

    @staticmethod
    def _validate_verifier_and_session(verifier: Optional[str], session_id: Optional[str]) -> Optional[str]:
        clean_verifier: Optional[str] = None
        if verifier is not None:
            if not isinstance(verifier, str):
                raise ValueError("verifier must be a string")
            clean_verifier = verifier.strip() or None
            if clean_verifier is not None and not clean_verifier.isprintable():
                raise ValueError("verifier must be printable")
        if session_id is not None and (not isinstance(session_id, str) or not session_id.strip() or not session_id.isprintable()):
            raise ValueError("session_id must be a non-empty printable string")
        return clean_verifier

    def _validate_complete_inputs(
        self,
        task_id: str,
        agent: str,
        verifier: Optional[str],
        opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        self._validate_task_id(task_id)
        if not isinstance(opts["allow_self_approval"], bool):
            raise ValueError("allow_self_approval must be a bool")
        if not isinstance(agent, str) or not agent.strip() or not agent.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("agent must be a non-empty printable string")
        clean_verifier = self._validate_verifier_and_session(verifier, opts["session_id"])
        norm_fu = self._validate_follow_ups(opts["follow_ups"], opts["follow_up_ids_out"])
        if norm_fu and (_is_link_or_junction(self.tasks_dir) or (self.tasks_dir.exists() and not self.tasks_dir.is_dir())):
            raise ValueError(f"Invalid tasks directory (symlink or junction) for follow-ups: {self.tasks_dir}")
        return {
            "verifier": clean_verifier,
            "resolved_model": resolve_model_id(opts["model_id"]),
            "norm_touched": self._validate_touched_paths(opts["touched_paths"]),
            "norm_diff_metrics": _validate_diff_metrics(opts["diff_metrics"]),
            "norm_follow_ups": norm_fu,
        }

    def _check_complete_preconditions(
        self,
        task_id: str,
        agent: str,
        norm_follow_ups: Sequence[Any],
        now: str,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[bool, str]]]:
        task = self.get_task(task_id)
        if not task:
            return None, (False, f"Task {task_id} not found")
        if task["status"] == "done":
            if norm_follow_ups:
                return None, (False, f"Cannot attach follow-up tasks to '{task_id}': task is already completed")
            return None, (True, f"Task {task_id} already completed")
        self._enforce_allowed_team(str(task.get("team") or "default"))
        with self.get_queue_conn() as conn:
            open_children = [
                dict(r) for r in conn.execute(
                    "SELECT id, status FROM tasks WHERE parent_id = ? AND status NOT IN ('done', 'cancelled', 'canceled', 'archived')",
                    (task_id,),
                ).fetchall()
            ]
        if open_children:
            return None, (False, f"Cannot complete {task_id}: open child tasks remain ({', '.join(r['id'] for r in open_children)})")
        if task["status"] != "working":
            return None, (False, f"Cannot complete task '{task_id}': status is '{task['status']}' (must be 'working')")
        if task.get("claimed_by") != agent:
            return None, (False, f"Cannot complete task '{task_id}': claimed by '{task.get('claimed_by')}', not '{agent}'")
        if task.get("lease_until") is not None and task.get("lease_until") < now:
            return None, (False, f"Cannot complete task '{task_id}': lease expired at {task.get('lease_until')}")
        return task, None

    def _enforce_complete_gates(
        self,
        task: Mapping[str, Any],
        agent: str,
        verifier: Optional[str],
        parsed: Mapping[str, Any],
        opts: Mapping[str, Any],
    ) -> List[Dict[str, Any]]:
        task_id = str(task["id"])
        norm_touched = parsed["norm_touched"]
        allow_self = bool(opts["allow_self_approval"])
        self._enforce_test_lock_if_active(task, norm_touched, agent, archetype_override=opts["archetype"])
        self._enforce_code_health_if_active(task, norm_touched, agent, check_code_health=bool(opts["check_code_health"]))
        friction = self._matches_intentional_friction(task, norm_touched)
        if friction and allow_self:
            raise PermissionError(f"Self-approval forbidden by intentional friction gate on task '{task_id}'.")
        if not allow_self:
            if verifier is None:
                raise PermissionError("Independent --verifier is required unless --allow-self-approval is set.")
            if _is_self_approval(agent, verifier) or _is_self_approval(task.get("claimed_by"), verifier):
                raise PermissionError(f"Self-approval forbidden: verifier '{verifier}' matches agent '{agent}' or claimant '{task.get('claimed_by')}'.")
        ev_paths = opts["evidence_paths"]
        records = self._validate_and_hash_evidence(ev_paths) if ev_paths is not None else []
        if friction and not records:
            raise ValueError(f"Intentional friction gate requires non-empty SHA-256 evidence on task '{task_id}'.")
        return records

    def _build_complete_payload(
        self,
        task: Mapping[str, Any],
        agent: str,
        parsed: Mapping[str, Any],
        evidence_records: List[Dict[str, Any]],
        opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        resolved_model = parsed["resolved_model"] or self.resolve_task_model(task.get("archetype"))
        payload: Dict[str, Any] = {
            "verifier": parsed["verifier"],
            "implementer": task.get("claimed_by") or agent,
            "seat": derive_seat(agent),
            "session_id": opts["session_id"],
        }
        if resolved_model is not None:
            payload["model_id"] = resolved_model
        if parsed["norm_diff_metrics"] is not None:
            payload["diff_metrics"] = parsed["norm_diff_metrics"]
        if evidence_records:
            payload["evidence"] = evidence_records
        self._record_closure_receipt(task, "done", opts["receipt"], payload, parsed["norm_touched"])
        return payload

    @staticmethod
    def _validate_rework_rounds(extra: Mapping[str, Any]) -> int:
        unexpected = set(extra) - {"rework_rounds"}
        if unexpected:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unexpected))}")
        raw = extra.get("rework_rounds", 0)
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            raise ValueError("rework_rounds must be a non-negative integer")
        return raw

    def complete_task(
        self, task_id: str, agent: str, verifier: Optional[str] = None,
        allow_self_approval: bool = False, session_id: Optional[str] = None,
        evidence_paths: Optional[Sequence[str | Path]] = None,
        touched_paths: Optional[Sequence[str | Path]] = None,
        model_id: Optional[str] = None, follow_ups: Optional[Sequence[str]] = None,
        follow_up_ids_out: Optional[List[str]] = None,
        diff_metrics: Optional[Mapping[str, Any]] = None, archetype: Optional[str] = None,
        check_code_health: bool = False, receipt: Optional[ClosureReceipt] = None,
        **extra: Any,
    ) -> Tuple[bool, str]:
        """Mark task as done enforcing anti-self-approval and intentional friction when required."""
        rework_rounds = self._validate_rework_rounds(extra)
        opts: Dict[str, Any] = {
            "allow_self_approval": allow_self_approval, "session_id": session_id,
            "evidence_paths": evidence_paths, "touched_paths": touched_paths,
            "model_id": model_id, "follow_ups": follow_ups, "follow_up_ids_out": follow_up_ids_out,
            "diff_metrics": diff_metrics, "archetype": archetype,
            "check_code_health": check_code_health, "receipt": receipt,
            "rework_rounds": rework_rounds,
        }
        parsed = self._validate_complete_inputs(task_id, agent, verifier, opts)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        now = utc_now_iso()
        task, early = self._check_complete_preconditions(task_id, agent, parsed["norm_follow_ups"], now)
        if early is not None or task is None:
            return early or (False, f"Task {task_id} not found")
        evidence_records = self._enforce_complete_gates(task, agent, parsed["verifier"], parsed, opts)
        event_payload = self._build_complete_payload(task, agent, parsed, evidence_records, opts)
        if rework_rounds > 0:
            event_payload["rework_rounds"] = rework_rounds
        version = task.get("version", 0)
        return self._commit_completion_and_follow_ups(
            task=task,
            cas_sql=(
                "UPDATE tasks SET status = 'done', lease_until = NULL, rework_rounds = ?, version = version + 1, "
                "updated_at = ? WHERE id = ? AND status = 'working' AND claimed_by = ? "
                "AND version = ? AND (lease_until IS NULL OR lease_until >= ?)"
                + self._NO_OPEN_CHILDREN_SQL
            ),
            cas_params=(rework_rounds, now, task_id, agent, version, now),
            cas_fail_msg=f"Concurrent modification detected or lease lost on task '{task_id}' (expected version {version})",
            event_agent=agent,
            audit_agent=agent.replace("\r", " ").replace("\n", " "),
            verification_status="verified" if parsed["verifier"] else "unverified",
            event_payload=event_payload,
            fu_author=(parsed["verifier"] or agent).strip(),
            norm_follow_ups=parsed["norm_follow_ups"],
            follow_up_ids_out=follow_up_ids_out,
            now=now,
            success_msg="Task completed successfully",
        )

    def _normalize_waiver_input(
        self,
        task: Mapping[str, Any],
        raw_waiver: Any,
    ) -> Optional[Dict[str, Any]]:
        """Validate health waiver payload or tuple against rig overshoot cap and epic limit."""
        if raw_waiver is None:
            return None
        max_pct = int(self._load_rig_config().get("max_health_waiver_overshoot_pct", 25))
        if isinstance(raw_waiver, Mapping):
            waiver = build_health_waiver_request(
                str(raw_waiver.get("target") or ""),
                str(raw_waiver.get("reason") or ""),
                str(raw_waiver.get("payback_title") or ""),
                max_overshoot_pct=max_pct,
            )
        else:
            raise ValueError("health_waiver must be a mapping")
        assert waiver is not None
        self._enforce_epic_waiver_limit(task)
        return waiver

    def _check_sibling_waiver(self, conn: sqlite3.Connection, parent_id: str, sib: Mapping[str, Any]) -> None:
        """Raise PermissionError if a sibling task holds an active or approved epic health waiver."""
        sid = str(sib["id"])
        rows = conn.execute(
            "SELECT event_type, payload FROM task_events WHERE task_id = ? "
            "AND event_type IN ('review_submitted', 'completed') ORDER BY id DESC",
            (sid,),
        ).fetchall()
        for row in rows:
            try:
                payload = json.loads(row["payload"] or "{}")
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            if sib["status"] == "done" and payload.get("health_waiver_approved"):
                raise PermissionError(f"Epic '{parent_id}' already used its 1 health waiver on task '{sid}'.")
            if sib["status"] == "review" and row["event_type"] == "review_submitted":
                if payload.get("health_waiver_request"):
                    raise PermissionError(f"Epic '{parent_id}' already has an active health waiver on task '{sid}'.")
                break

    def _enforce_epic_waiver_limit(self, task: Mapping[str, Any], conn: Optional[sqlite3.Connection] = None) -> None:
        """Enforce at most 1 active/approved health waiver per parent_id epic."""
        parent_id = task.get("parent_id")
        if not parent_id:
            return
        task_id = str(task.get("id") or "")
        if conn is not None:
            sibs = conn.execute(
                "SELECT id, status FROM tasks WHERE parent_id = ? AND id != ? AND status IN ('review', 'done')",
                (parent_id, task_id),
            ).fetchall()
            for sib in sibs:
                self._check_sibling_waiver(conn, str(parent_id), sib)
            return
        with self.get_queue_conn() as local_conn:
            self._enforce_epic_waiver_limit(task, conn=local_conn)

    @staticmethod
    def _extract_valid_evidence(raw_ev: Any) -> List[Dict[str, Any]]:
        """Filter valid SHA-256 evidence records from a review payload list."""
        if not isinstance(raw_ev, list):
            return []
        return [
            it for it in raw_ev
            if isinstance(it, dict)
            and isinstance(it.get("path"), str)
            and isinstance(it.get("sha256"), str)
            and SHA256_HEX_PATTERN.fullmatch(it["sha256"])
        ]

    def _merge_review_submitted_fields(
        self,
        state: Dict[str, Any],
        parsed: Dict[str, Any],
        seen: Dict[str, bool],
    ) -> None:
        """Populate latest evidence, diff_metrics, touched_paths, and health_waiver_request."""
        if not state["evidence"]:
            if valid_ev := self._extract_valid_evidence(parsed.get("evidence")):
                state["evidence"] = valid_ev
        if not seen["diff"]:
            seen["diff"] = True
            if isinstance(parsed.get("diff_metrics"), dict):
                try:
                    state["diff_metrics"] = _validate_diff_metrics(parsed["diff_metrics"])
                except ValueError:
                    state["diff_metrics"] = None
        if not seen["touched"]:
            seen["touched"] = True
            if isinstance(parsed.get("touched_paths"), list):
                try:
                    state["touched"] = list(self._validate_touched_paths(parsed["touched_paths"]))
                except ValueError:
                    state["touched"] = []
        if not seen["waiver"]:
            seen["waiver"] = True
            if isinstance(parsed.get("health_waiver_request"), dict):
                state["waiver"] = dict(parsed["health_waiver_request"])

    def _verify_approval_independence(self, history: Mapping[str, Any], verifier: str, resolved_model: Optional[str]) -> bool:
        for imp in sorted(history["implementers"]):
            if _is_self_approval(imp, verifier):
                raise PermissionError(f"Self-approval forbidden: verifier '{verifier}' matches pre-review implementer '{imp}'.")
        eff_model = resolved_model if resolved_model is not None else self.resolve_task_model(derive_seat(verifier))
        return self._check_distinct_family_gate(history["author_models"], eff_model)

    def _check_distinct_family_gate(self, author_models: Any, verifier_model: Optional[str]) -> bool:
        """Enforce opt-in require_distinct_model_family policy from rig.json."""
        self._last_distinct_family_error = ""
        if self._has_rig_instance_link():
            raise ValueError(f"Refusing symlink or junction rig directory: {self.rig_dir}")
        if not load_require_distinct_model_family(self.rig_dir):
            return True
        from stigmerig.rules import check_distinct_model_family

        if not author_models:
            ok, msg = check_distinct_model_family(None, verifier_model)
            self._last_distinct_family_error = msg
            return ok
        for a_model in sorted(author_models):
            ok, msg = check_distinct_model_family(a_model, verifier_model)
            if not ok:
                self._last_distinct_family_error = msg
                return False
        return True

    def _extract_review_history_state(self, task_id: str, initial_claimant: Optional[str]) -> Dict[str, Any]:
        """Extract implementers, latest review evidence, diff metrics, touched paths, and waiver request."""
        implementers: set[str] = {str(initial_claimant)} if initial_claimant else set()
        state: Dict[str, Any] = {"implementers": implementers, "author_models": set(), "evidence": [], "diff_metrics": None, "touched": [], "implementer": initial_claimant, "waiver": None}
        seen = {"diff": False, "touched": False, "waiver": False}
        with self.get_queue_conn() as conn:
            rows = conn.execute("SELECT event_type, agent, payload FROM task_events WHERE task_id = ? ORDER BY id DESC", (task_id,)).fetchall()
        for row in rows:
            ev_type = row["event_type"]
            if ev_type == "blocked":
                break
            if ev_type not in ("claimed", "review_submitted"):
                continue
            if row["agent"]:
                implementers.add(str(row["agent"]))
            try:
                parsed = json.loads(row["payload"]) if row["payload"] else None
            except json.JSONDecodeError:
                parsed = None
            if not isinstance(parsed, dict):
                continue
            if parsed.get("implementer"):
                implementers.add(str(parsed["implementer"]))
                if state["implementer"] is None:
                    state["implementer"] = str(parsed["implementer"])
            if parsed.get("model_id"):
                state["author_models"].add(str(parsed["model_id"]))
            if ev_type == "review_submitted":
                self._merge_review_submitted_fields(state, parsed, seen)
        return state

    @staticmethod
    def _validate_printable_field(value: Optional[str], field: str, *, allow_ws: bool = True) -> Optional[str]:
        """Validate an optional printable string field and return stripped value."""
        if value is None:
            return None
        cleaned = value.replace("\t", " ").replace("\n", " ").replace("\r", " ") if allow_ws else value
        if not isinstance(value, str) or not value.strip() or not cleaned.isprintable():
            raise ValueError(f"{field} must be a non-empty printable string")
        return value.strip()

    def _validate_review_inputs(
        self, agent: str, summary: str, verification_cmd: Optional[str], diffstat: Optional[str], session_id: Optional[str]
    ) -> Tuple[Optional[str], Optional[str]]:
        """Validate string review parameters and return stripped optional commands."""
        if not isinstance(agent, str) or not agent.strip() or not agent.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("agent must be a non-empty printable string")
        self._validate_printable_field(summary, "summary")
        v_cmd = self._validate_printable_field(verification_cmd, "verification_cmd")
        d_stat = self._validate_printable_field(diffstat, "diffstat")
        self._validate_printable_field(session_id, "session_id", allow_ws=False)
        return v_cmd, d_stat

    @staticmethod
    def _build_review_event_payload(
        summary: str,
        task: Mapping[str, Any],
        agent: str,
        meta: Mapping[str, Any],
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "summary": summary.strip(),
            "implementer": task.get("claimed_by") or agent,
            "seat": derive_seat(agent),
            "session_id": meta["session_id"],
        }
        for key in ("model_id", "verification_cmd", "diffstat", "diff_metrics", "touched_paths", "evidence", "health_waiver_request"):
            val = meta.get(key)
            if val is not None and (key not in ("touched_paths", "evidence") or val):
                payload[key] = list(val) if key == "touched_paths" else val
        return payload

    def _validate_submit_task_state(self, task: Optional[Mapping[str, Any]], task_id: str, agent: str, now: str) -> Optional[Tuple[bool, str]]:
        if not task:
            return False, f"Task {task_id} not found"
        self._enforce_allowed_team(str(task.get("team") or "default"))
        if task["status"] != "working":
            return False, f"Cannot submit task '{task_id}' for review: status is '{task['status']}' (must be 'working')"
        if task.get("claimed_by") != agent:
            return False, f"Cannot submit task '{task_id}' for review: claimed by '{task.get('claimed_by')}', not '{agent}'"
        if task.get("lease_until") is not None and task.get("lease_until") < now:
            return False, f"Cannot submit task '{task_id}' for review: lease expired at {task.get('lease_until')}"
        return None

    def submit_for_review(
        self,
        task_id: str,
        agent: str,
        summary: str,
        verification_cmd: Optional[str] = None,
        diffstat: Optional[str] = None,
        evidence_paths: Optional[Sequence[str | Path]] = None,
        session_id: Optional[str] = None,
        model_id: Optional[str] = None,
        diff_metrics: Optional[Mapping[str, Any]] = None,
        touched_paths: Optional[Sequence[str | Path]] = None,
        check_code_health: bool = False,
        **kwargs: Any,
    ) -> Tuple[bool, str]:
        """Transition a working task to review with verification receipt and SHA-256 evidence."""
        raw_waiver, raw_receipt = kwargs.pop("health_waiver", None), kwargs.pop("receipt", None)
        if kwargs:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(kwargs))}")
        self._validate_task_id(task_id)
        verification_cmd, diffstat = self._validate_review_inputs(agent, summary, verification_cmd, diffstat, session_id)
        resolved_model = resolve_model_id(model_id)
        norm_diff_metrics = _validate_diff_metrics(diff_metrics)
        norm_touched = self._validate_touched_paths(touched_paths)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        task, now = self.get_task(task_id), utc_now_iso()
        err = self._validate_submit_task_state(task, task_id, agent, now)
        if err is not None or task is None:
            return err or (False, f"Task {task_id} not found")
        validated_waiver = self._normalize_waiver_input(task, raw_waiver)
        self._enforce_test_lock_if_active(task, norm_touched, agent)
        self._enforce_code_health_if_active(task, norm_touched, agent, check_code_health=check_code_health, health_waiver=validated_waiver)
        evidence_records = self._validate_and_hash_evidence(evidence_paths) if evidence_paths is not None else []
        if resolved_model is None:
            resolved_model = self.resolve_task_model(task.get("archetype"))
        event_payload = self._build_review_event_payload(summary, task, agent, {
            "session_id": session_id, "model_id": resolved_model, "verification_cmd": verification_cmd,
            "diffstat": diffstat, "diff_metrics": norm_diff_metrics, "touched_paths": norm_touched,
            "evidence": evidence_records, "health_waiver_request": validated_waiver,
        })
        self._record_closure_receipt(task, "review", raw_receipt, event_payload, norm_touched)
        version = task.get("version", 0)
        ok, _ = self._run_coupled_queue_audit_tx(
            lambda conn, tx_now: self._apply_review_submission_tx(conn, task, (agent, summary.strip(), version, tx_now), event_payload),
            now=now,
        )
        if not ok:
            return False, f"Concurrent modification detected or lease lost on task '{task_id}' (expected version {version})"
        self.sync_board()
        return True, "Task submitted for review"

    def _apply_review_submission_tx(
        self,
        conn: sqlite3.Connection,
        task: Mapping[str, Any],
        tx_meta: Tuple[str, str, int, str],
        event_payload: Mapping[str, Any],
    ) -> Optional[List[Tuple[str, str, str, str, str]]]:
        """Enforce atomic waiver cap and CAS transition to review inside BEGIN IMMEDIATE."""
        agent, summary_text, version, tx_now = tx_meta
        task_id = str(task["id"])
        if "health_waiver_request" in event_payload:
            self._enforce_epic_waiver_limit(task, conn=conn)
        cur = conn.execute(
            "UPDATE tasks SET status = 'review', lease_until = NULL, version = version + 1, updated_at = ? "
            "WHERE id = ? AND status = 'working' AND claimed_by = ? AND version = ? AND (lease_until IS NULL OR lease_until >= ?)",
            (tx_now, task_id, agent, version, tx_now),
        )
        if cur.rowcount != 1:
            return None
        payload_json = json.dumps(event_payload)
        self._record_task_and_stage_event(conn, task_id, agent, tx_now, ("review_submitted", payload_json, ("Review", summary_text[:80])))
        return [(task_id, "task_review_submitted", agent.replace("\r", " ").replace("\n", " "), "pending_review", payload_json)]

    def _validate_approve_inputs(
        self,
        task_id: str,
        verifier: str,
        session_id: Optional[str],
        opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        self._validate_task_id(task_id)
        if not isinstance(verifier, str) or not verifier.strip() or not verifier.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("verifier must be a non-empty printable string")
        clean_verifier = verifier.strip()
        if session_id is not None and (not isinstance(session_id, str) or not session_id.strip() or not session_id.isprintable()):
            raise ValueError("session_id must be a non-empty printable string")
        norm_fu = self._validate_follow_ups(opts["follow_ups"], opts["follow_up_ids_out"])
        if norm_fu and (_is_link_or_junction(self.tasks_dir) or (self.tasks_dir.exists() and not self.tasks_dir.is_dir())):
            raise ValueError(f"Invalid tasks directory (symlink or junction) for follow-ups: {self.tasks_dir}")
        return {
            "verifier": clean_verifier,
            "resolved_model": resolve_model_id(opts["model_id"]),
            "norm_touched": self._validate_touched_paths(opts["touched_paths"]),
            "norm_follow_ups": norm_fu,
        }

    def _check_approve_preconditions(
        self,
        task_id: str,
        norm_follow_ups: Sequence[Any],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[bool, str]]]:
        task = self.get_task(task_id)
        if not task:
            return None, (False, f"Task {task_id} not found")
        if task["status"] == "done":
            if norm_follow_ups:
                return None, (False, f"Cannot attach follow-up tasks to '{task_id}': task is already completed")
            return None, (True, f"Task {task_id} already completed")
        self._enforce_allowed_team(str(task.get("team") or "default"))
        with self.get_queue_conn() as conn:
            open_children = [
                dict(r) for r in conn.execute(
                    "SELECT id, status FROM tasks WHERE parent_id = ? AND status NOT IN ('done', 'cancelled', 'canceled', 'archived')",
                    (task_id,),
                ).fetchall()
            ]
        if open_children:
            return None, (False, f"Cannot complete {task_id}: open child tasks remain ({', '.join(r['id'] for r in open_children)})")
        if task["status"] != "review":
            return None, (False, f"Cannot approve task '{task_id}': status is '{task['status']}' (must be 'review')")
        return task, None

    def _apply_approve_waiver_and_gates(
        self,
        task: Mapping[str, Any],
        history: Mapping[str, Any],
        parsed: Dict[str, Any],
        opts: Mapping[str, Any],
    ) -> Tuple[Any, Tuple[str, ...], List[Dict[str, Any]]]:
        task_id, verifier = str(task["id"]), parsed["verifier"]
        approve_waiver = bool(opts["approve_health_waiver"])
        pending_waiver = history["waiver"]
        norm_fu = list(parsed["norm_follow_ups"])
        if pending_waiver is not None:
            if not approve_waiver:
                raise PermissionError(f"Task '{task_id}' carries health waiver '{pending_waiver.get('target')}'; pass --approve-health-waiver to approve.")
            self._enforce_epic_waiver_limit(task)
            payback = str(pending_waiver.get("payback_title") or "").strip()
            if payback and payback not in norm_fu:
                norm_fu = self._validate_follow_ups([payback, *norm_fu], opts["follow_up_ids_out"])
        elif approve_waiver:
            raise ValueError(f"Cannot pass --approve-health-waiver: task '{task_id}' has no health_waiver_request")
        parsed["norm_follow_ups"] = norm_fu
        combined_touched = tuple(dict.fromkeys([*history["touched"], *parsed["norm_touched"]]))
        self._enforce_test_lock_if_active(task, combined_touched, verifier)
        self._enforce_code_health_if_active(task, combined_touched, verifier, check_code_health=bool(opts["check_code_health"]), health_waiver=pending_waiver)
        ev_paths = opts["evidence_paths"]
        evidence_records = self._validate_and_hash_evidence(ev_paths) if ev_paths is not None else history["evidence"]
        if self._matches_intentional_friction(task, combined_touched) and not evidence_records:
            raise ValueError(f"Intentional friction gate requires non-empty SHA-256 evidence on task '{task_id}'.")
        return pending_waiver, combined_touched, evidence_records

    def _build_approve_payload(
        self,
        task: Mapping[str, Any],
        history: Mapping[str, Any],
        parsed: Mapping[str, Any],
        waiver_state: Tuple[Any, Tuple[str, ...], List[Dict[str, Any]]],
        opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        pending_waiver, combined_touched, evidence_records = waiver_state
        verifier = parsed["verifier"]
        verifier_seat = derive_seat(verifier)
        resolved_model = parsed["resolved_model"] if parsed["resolved_model"] is not None else self.resolve_task_model(verifier_seat)
        payload: Dict[str, Any] = {
            "verifier": verifier, "implementer": history["implementer"] or verifier,
            "seat": verifier_seat, "session_id": opts["session_id"],
        }
        if resolved_model is not None:
            payload["model_id"] = resolved_model
        if history["diff_metrics"] is not None:
            payload["diff_metrics"] = history["diff_metrics"]
        if evidence_records:
            payload["evidence"] = evidence_records
        if pending_waiver is not None:
            payload["health_waiver_approved"] = pending_waiver
        self._record_closure_receipt(task, "done", opts["raw_receipt"], payload, combined_touched)
        return payload

    def approve_review(
        self,
        task_id: str,
        verifier: str,
        session_id: Optional[str] = None,
        evidence_paths: Optional[Sequence[str | Path]] = None,
        touched_paths: Optional[Sequence[str | Path]] = None,
        model_id: Optional[str] = None,
        follow_ups: Optional[Sequence[str]] = None,
        follow_up_ids_out: Optional[List[str]] = None,
        check_code_health: bool = False,
        **kwargs: Any,
    ) -> Tuple[bool, str]:
        """Approve a task in review and transition it to done with independent verifier enforcement."""
        approve_health_waiver = bool(kwargs.pop("approve_health_waiver", False))
        raw_receipt = kwargs.pop("receipt", None)
        if kwargs:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(kwargs))}")
        opts: Dict[str, Any] = {
            "evidence_paths": evidence_paths, "touched_paths": touched_paths, "model_id": model_id,
            "follow_ups": follow_ups, "follow_up_ids_out": follow_up_ids_out,
            "check_code_health": check_code_health, "approve_health_waiver": approve_health_waiver,
            "raw_receipt": raw_receipt, "session_id": session_id,
        }
        parsed = self._validate_approve_inputs(task_id, verifier, session_id, opts)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        task, early = self._check_approve_preconditions(task_id, parsed["norm_follow_ups"])
        if early is not None or task is None:
            return early or (False, f"Task {task_id} not found")
        history = self._extract_review_history_state(task_id, task.get("claimed_by"))
        if not self._verify_approval_independence(history, parsed["verifier"], parsed["resolved_model"]):
            return False, self._last_distinct_family_error
        waiver_state = self._apply_approve_waiver_and_gates(task, history, parsed, opts)
        event_payload = self._build_approve_payload(task, history, parsed, waiver_state, opts)
        now, version = utc_now_iso(), task.get("version", 0)
        return self._commit_completion_and_follow_ups(
            task=task,
            cas_sql=(
                "UPDATE tasks SET status = 'done', lease_until = NULL, version = version + 1, "
                "updated_at = ? WHERE id = ? AND status = 'review' AND version = ?"
                + self._NO_OPEN_CHILDREN_SQL
            ),
            cas_params=(now, task_id, version),
            cas_fail_msg=f"Concurrent modification detected on task '{task_id}' (expected version {version})",
            event_agent=parsed["verifier"],
            audit_agent=parsed["verifier"].replace("\r", " ").replace("\n", " "),
            verification_status="verified",
            event_payload=event_payload,
            fu_author=parsed["verifier"].strip(),
            norm_follow_ups=parsed["norm_follow_ups"],
            follow_up_ids_out=follow_up_ids_out,
            now=now,
            success_msg="Task review approved and completed",
        )

    def get_next_workflow_step(self, task_id: str) -> Dict[str, Any]:
        """Compute next workflow step under parent task or epic enforcing workflow rails."""
        self._ensure_queue_ready()
        task = self.get_task(task_id)
        if not task:
            return {}

        parent_id = task.get("parent_id")
        if not parent_id:
            return {}

        current_arch = (task.get("archetype") or "").strip()

        with self.get_queue_conn() as conn:
            todo_siblings = self._fetch_todo_siblings_ordered(conn, parent_id, task_id)
        if not todo_siblings:
            return {}

        if current_arch in WORKFLOW_RAILS:
            idx = WORKFLOW_RAILS.index(current_arch)
            preferred = list(WORKFLOW_RAILS[idx + 1:])
        else:
            preferred = list(WORKFLOW_RAILS)

        selected: Optional[Dict[str, Any]] = None
        for target_arch in preferred:
            selected = next((s for s in todo_siblings if s.get("archetype") == target_arch), None)
            if selected is not None:
                break

        if selected is None:
            selected = todo_siblings[0]

        return {
            "task_id": selected["id"],
            "title": selected["title"],
            "archetype": selected.get("archetype"),
            "priority": selected.get("priority", 100),
            "parent_id": parent_id,
        }

    @staticmethod
    def _fetch_todo_siblings_ordered(
        conn: sqlite3.Connection,
        parent_id: str,
        task_id: str,
    ) -> List[Dict[str, Any]]:
        """Fetch ordered pending sibling tasks from SQLite for next-step routing."""
        rows = conn.execute(
            "SELECT * FROM tasks WHERE parent_id = ? AND id != ? AND status = 'todo' "
            "ORDER BY COALESCE(priority, 100), created_at, id",
            (parent_id, task_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def _build_fail_task_sql(self, conn: sqlite3.Connection, task: Mapping[str, Any], tx_now: str, agent: str, expected_version: int) -> None:
        task_id = str(task["id"])
        cur = conn.cursor()
        if task["status"] == "todo" and task.get("claimed_by") is None:
            cur.execute("UPDATE tasks SET status = 'blocked', lease_until = NULL, version = version + 1, updated_at = ? WHERE id = ? AND version = ? AND status = 'todo' AND claimed_by IS NULL", (tx_now, task_id, expected_version))
        else:
            cur.execute(
                "UPDATE tasks SET status = 'blocked', lease_until = NULL, version = version + 1, updated_at = ? "
                "WHERE id = ? AND version = ? AND status NOT IN ('done', 'cancelled', 'canceled', 'archived') "
                "AND NOT (status = 'working' AND claimed_by IS NOT NULL AND TRIM(claimed_by) != '' AND claimed_by != ? "
                "AND (lease_until IS NULL OR TRIM(lease_until) = '' OR lease_until >= ?))",
                (tx_now, task_id, expected_version, agent, tx_now),
            )
        if cur.rowcount != 1:
            raise PermissionError(f"Concurrent modification detected on task '{task_id}' (expected version {expected_version}).")

    def fail_task(
        self,
        task_id: str,
        agent: str,
        reason: str,
        receipt: Optional[ClosureReceipt] = None,
    ) -> bool:
        """Mark task as blocked or failed."""
        self._validate_task_id(task_id)
        header_err = _validate_audit_header_fields(task_id, "task_blocked", agent, "failed")
        if header_err is not None or not isinstance(reason, str) or not reason.strip() or not reason.replace("\t", " ").replace("\n", " ").replace("\r", " ").isprintable():
            raise ValueError(header_err or "reason must be a non-empty printable string without control characters")
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        task = self.get_task(task_id)
        if not task:
            raise KeyError(f"Task '{task_id}' not found.")
        self._enforce_allowed_team(str(task.get("team") or "default"))
        now, expected_version = utc_now_iso(), task.get("version", 0)
        self._assert_transition_allowed(task, task_id, agent, now)

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> List[Tuple[str, str, str, str, str]]:
            self._build_fail_task_sql(conn, task, tx_now, agent, expected_version)
            payload_dict: Dict[str, Any] = {"reason": reason}
            self._record_closure_receipt(task, "blocked", receipt, payload_dict)
            payload_json = json.dumps(payload_dict)
            conn.execute("INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'blocked', ?, ?, ?)", (task_id, agent, payload_json, tx_now))
            return [(task_id, "task_blocked", agent, "failed", payload_json)]

        self._run_coupled_queue_audit_tx(_queue_fn, now=now)
        self.sync_board()
        try:
            self._record_blocker_trap(task_id=task_id, agent=agent, reason=reason)
        except OSError as exc:
            logging.getLogger(__name__).warning("Failed to persist trap for %s: %s", task_id, exc)
        return True

    @staticmethod
    def _assert_transition_allowed(task: Mapping[str, Any], task_id: str, agent: str, now: str) -> None:
        """Reject terminal-status mutations and non-owner active-lease overwrites."""
        status = str(task.get("status") or "")
        if status in ("done", "cancelled", "canceled", "archived"):
            raise PermissionError(f"Cannot transition task '{task_id}' in terminal status '{status}'.")
        claimed_by = task.get("claimed_by")
        lease_until = task.get("lease_until")
        if (
            status == "working"
            and claimed_by is not None
            and str(claimed_by).strip() != ""
            and claimed_by != agent
            and (lease_until is None or not str(lease_until).strip() or lease_until >= now)
        ):
            raise PermissionError(f"Task '{task_id}' is actively leased by '{claimed_by}'; '{agent}' cannot transition it.")

    def transition_status(
        self,
        task_id: str,
        new_status: str,
        agent: str,
        reason: str,
        extra_tag: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Atomically move a task to todo, blocked, cancelled, or archived."""
        allowed = {"todo", "blocked", "cancelled", "archived"}
        if new_status not in allowed:
            raise ValueError(f"Unsupported non-terminal status transition: {new_status}")
        self._validate_task_id(task_id)
        header_err = _validate_audit_header_fields(task_id, f"status_{new_status}", agent, "verified")
        if header_err is not None or not isinstance(reason, str):
            raise ValueError(header_err or "reason must be a non-empty printable string")
        self._validate_printable_field(reason, "reason")
        task = self.get_task(task_id)
        if not task:
            return False, f"Task {task_id} not found"
        now = utc_now_iso()
        self._assert_transition_allowed(task, task_id, agent, now)
        tags = str(task.get("tags") or "")
        if extra_tag and extra_tag.lower() not in tags.lower():
            tags = f"{tags}, {extra_tag}" if tags else extra_tag
        expected_ver = int(task.get("version", 0))
        payload_json = json.dumps({"reason": reason})

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[Tuple[str, str, str, str, str]]]:
            cur = conn.execute(
                "UPDATE tasks SET status = ?, tags = ?, updated_at = ?, "
                "claimed_by = NULL, lease_until = NULL, version = version + 1 "
                "WHERE id = ? AND version = ? "
                "AND status NOT IN ('done', 'cancelled', 'canceled', 'archived') "
                "AND NOT (status = 'working' AND claimed_by IS NOT NULL AND TRIM(claimed_by) != '' "
                "AND claimed_by != ? AND (lease_until IS NULL OR TRIM(lease_until) = '' OR lease_until >= ?))",
                (new_status, tags or None, tx_now, task_id, expected_ver, agent, tx_now),
            )
            if cur.rowcount != 1:
                return None
            conn.execute(
                "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) "
                "VALUES (?, ?, ?, ?, ?)",
                (task_id, f"status_{new_status}", agent, payload_json, tx_now),
            )
            return [(task_id, f"status_{new_status}", agent, "verified", payload_json)]

        ok, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=now)
        if not ok:
            return False, "CAS_CONFLICT"
        self.sync_board()
        return True, new_status

    def _record_blocker_trap(
        self,
        task_id: str,
        agent: str,
        reason: str,
    ) -> Optional[Dict[str, Any]]:
        """Persist deduplicated blocker trap candidates into traps.json (failure-soft)."""
        with self._lock:
            return self._record_blocker_trap_unlocked(task_id=task_id, agent=agent, reason=reason)

    def _resolve_blocker_traps_path(self) -> Path:
        """Resolve configured traps.registry_path via rig_dir.parent, falling back to rig_dir/traps.json."""
        if self._has_rig_instance_link():
            raise ValueError(f"Refusing symlink or junction rig directory: {self.rig_dir}")
        reg_rel = self._load_rig_config().get("traps", {}).get("registry_path")
        if not reg_rel:
            fallback = self.rig_dir / "traps.json"
            if _is_link_or_junction(fallback):
                raise ValueError(f"Refusing symlink or junction for traps.json: {fallback}")
            return fallback
        ws_root = self.rig_dir.parent.resolve()
        cand = Path(reg_rel)
        if not cand.is_absolute():
            cand = ws_root / cand
        if _is_link_or_junction(cand) or any(_is_link_or_junction(a) for a in cand.parents if a not in {ws_root, *ws_root.parents}):
            raise ValueError(f"Refusing symlink or junction for traps.registry_path: {reg_rel}")
        resolved = cand.resolve()
        if resolved == ws_root or not resolved.is_relative_to(ws_root):
            raise ValueError(f"traps.registry_path escapes workspace root: {reg_rel}")
        return resolved

    @staticmethod
    def _load_blocker_traps_doc(traps_path: Path) -> Optional[Dict[str, Any]]:
        """Load blocker traps JSON safely; return None on error so writers never clobber existing data."""
        doc: Dict[str, Any] = {"version": "1.0.0", "traps": []}
        if _is_link_or_junction(traps_path) or _has_rig_reparse_link(traps_path.parent):
            return None
        try:
            st = os.lstat(traps_path)
        except FileNotFoundError:
            return doc
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            return None
        raw_text = _read_regular_nonlink_text(traps_path, max_bytes=_MAX_TELEMETRY_FILE_BYTES)
        if raw_text is None:
            return None
        try:
            loaded = json.loads(raw_text)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
            return None
        if isinstance(loaded, dict) and isinstance(loaded.get("traps"), list):
            loaded.setdefault("version", "1.0.0")
            return loaded
        return None

    @staticmethod
    def _match_existing_blocker_trap(
        traps: Sequence[Dict[str, Any]],
        trigger_pattern: str,
        norm_title: str,
    ) -> Optional[Dict[str, Any]]:
        for entry in traps:
            if not isinstance(entry, dict) or str(entry.get("status") or "").strip().lower() == "dismissed":
                continue
            existing_pattern = str(entry.get("trigger_pattern") or "").strip().lower()
            existing_title = str(entry.get("title") or entry.get("reason") or "").strip().lower()
            if (
                (trigger_pattern and existing_pattern == trigger_pattern)
                or existing_title == norm_title
                or (trigger_pattern and _normalize_blocker_signature(existing_title) == trigger_pattern)
            ):
                return entry
        return None

    @staticmethod
    def _update_or_create_blocker_trap(
        traps: List[Dict[str, Any]],
        matched: Optional[Dict[str, Any]],
        meta: Tuple[str, str, str, str],
    ) -> Dict[str, Any]:
        clean_reason, trigger_pattern, now, trace_entry = meta
        if matched is not None:
            raw_occ, raw_traces = matched.get("occurrences"), matched.get("source_traces")
            valid_occ = (
                not isinstance(raw_occ, bool)
                and (isinstance(raw_occ, int) or (isinstance(raw_occ, float) and math.isfinite(raw_occ)))
                and raw_occ >= 0
            )
            occurrences = (int(raw_occ) if valid_occ else 0) + 1
            matched["occurrences"] = occurrences
            matched["last_seen_at"] = now
            traces = [str(x) for x in raw_traces] if isinstance(raw_traces, list) else []
            traces.append(trace_entry)
            matched["source_traces"] = traces[-10:]
            matched["promotion_candidate"] = occurrences >= 3
            return matched
        max_num = 0
        for entry in traps:
            if isinstance(entry, dict):
                m = re.match(r"^TRAP-(\d+)$", str(entry.get("id") or entry.get("trap_id") or ""))
                if m:
                    max_num = max(max_num, int(m.group(1)))
        created = {
            "id": f"TRAP-{max(max_num, len(traps)) + 1:03d}",
            "title": clean_reason[:120],
            "reason": clean_reason,
            "trigger_pattern": trigger_pattern,
            "status": "candidate",
            "occurrences": 1,
            "promotion_candidate": False,
            "first_seen_at": now,
            "last_seen_at": now,
            "source_traces": [trace_entry],
        }
        traps.append(created)
        return created

    def _record_blocker_trap_unlocked(self, task_id: str, agent: str, reason: str) -> Optional[Dict[str, Any]]:
        clean_reason = (reason or "").strip() or "unspecified blocker"
        trigger_pattern = _normalize_blocker_signature(clean_reason)
        traps_path = self._resolve_blocker_traps_path()
        meta = (clean_reason, trigger_pattern, utc_now_iso(), f"Task {task_id} ({agent})")
        with trap_file_lock(traps_path):
            doc = self._load_blocker_traps_doc(traps_path)
            if doc is None:
                return None
            traps: List[Dict[str, Any]] = doc["traps"]
            matched = self._match_existing_blocker_trap(traps, trigger_pattern, clean_reason.lower())
            result = self._update_or_create_blocker_trap(traps, matched, meta)
            _atomic_write_text(traps_path, json.dumps(doc, indent=2) + "\n")
            return result

    def log_audit(
        self,
        task_id: str,
        action: str,
        agent: str,
        verification_status: str,
        payload: str = "",
    ) -> str:
        """Append an entry to the SHA-256 hash-chained WORM audit ledger."""
        self._validate_task_id(task_id)
        header_err = _validate_audit_header_fields(task_id, action, agent, verification_status)
        if header_err is not None or not isinstance(payload, str):
            raise ValueError(header_err or "payload must be a string")
        payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        with self._lock:
            if not self.audit_db_path.is_file():
                raise FileNotFoundError(f"Uninitialized audit database: {self.audit_db_path}")
            return self._log_audit_unlocked(task_id, action, agent, verification_status, payload_hash)

    def _log_audit_unlocked(self, task_id: str, action: str, agent: str, verification_status: str, payload_hash: str) -> str:
        now = utc_now_iso()

        conn = sqlite3.connect(str(self.audit_db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.cursor()
            if not (tbl := cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'").fetchone()) or "VIRTUAL TABLE" in (tbl["sql"] or "").upper():
                raise sqlite3.OperationalError("audit_log table does not exist")
            cur.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
            previous_hash = row["entry_hash"] if row else GENESIS_HASH

            raw_header = f"{now}:{task_id}:{action}:{agent}:{verification_status}:{payload_hash}:{previous_hash}"
            entry_hash = hashlib.sha256(raw_header.encode("utf-8")).hexdigest()

            cur.execute(
                """
                INSERT INTO audit_log (
                    timestamp, task_id, action, agent,
                    verification_status, payload_hash, previous_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    task_id,
                    action,
                    agent,
                    verification_status,
                    payload_hash,
                    previous_hash,
                    entry_hash,
                ),
            )
            conn.execute("COMMIT;")
            invalidate_audit_read_cache(self.rig_dir)
            return entry_hash
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error as rb_exc:
                logging.getLogger(__name__).debug("Audit rollback failed: %s", rb_exc)
            raise
        finally:
            conn.close()

    def _has_rig_instance_link(self) -> bool:
        return any(
            cand is not None and (_is_link_or_junction(cand) or _has_rig_reparse_link(cand))
            for cand in (getattr(self, "_raw_rig_dir", None), getattr(self, "_input_rig_dir", None), self.rig_dir)
        )

    def _read_audit_snapshot(self) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Read audit_log rows and sqlite_sequence inside one consistent WAL read snapshot."""
        if self._has_rig_instance_link():
            raise PermissionError("Refusing symlink or junction rig directory")
        if type(self).get_audit_conn is _BASE_GET_AUDIT_CONN and "get_audit_conn" not in self.__dict__:
            return read_audit_snapshot_readonly(self.rig_dir)
        with self.get_audit_conn() as conn:
            return _read_audit_snapshot_from_conn(conn)

    @staticmethod
    def _verify_tier_b_audit_row(row: Mapping[str, Any], current_hash: Any) -> Optional[str]:
        return _dh_verify_tier_b_audit_row(row, current_hash)

    @staticmethod
    def _verify_audit_row_link(idx: int, row: Mapping[str, Any], prev_hash: Optional[str], ctx: Tuple[str, bool, Tuple[Any, ...]]) -> Optional[str]:
        return _dh_verify_audit_row_link(idx, row, prev_hash, ctx)

    @classmethod
    def _verify_audit_snapshot_rows(cls, snap: Mapping[str, Any]) -> Tuple[bool, str]:
        return _dh_verify_audit_snapshot_rows(snap)

    def _is_verify_audit_chain_patched(self) -> bool:
        return type(self).verify_audit_chain is not _BASE_VERIFY_AUDIT_CHAIN or "verify_audit_chain" in self.__dict__

    def _is_audit_read_unpatched(self) -> bool:
        return (
            not self._is_verify_audit_chain_patched()
            and type(self).get_audit_conn is _BASE_GET_AUDIT_CONN
            and "get_audit_conn" not in self.__dict__
            and type(self)._read_audit_snapshot is _BASE_READ_AUDIT_SNAPSHOT
            and "_read_audit_snapshot" not in self.__dict__
        )

    def _build_audit_detailed_from_snapshot(
        self,
        snap: Optional[Mapping[str, Any]],
        min_entries: Optional[int],
        chain_ok: bool,
        msg: str,
    ) -> Dict[str, Any]:
        return _dh_build_audit_detailed_from_snapshot(snap, min_entries, chain_ok, msg)

    def _read_and_verify_audit_once(self) -> Tuple[Optional[Dict[str, Any]], bool, str]:
        if self._has_rig_instance_link() or _is_link_or_junction(self.audit_db_path):
            return None, False, "audit.db or rig dir is a symlink/junction"
        if self._is_audit_read_unpatched() and _AUDIT_READ_CACHE.get() is not None:
            return verify_audit_snapshot_readonly(self.rig_dir, use_cache=True)
        if not self.audit_db_path.is_file():
            return None, False, "audit.db does not exist"
        try:
            err, snap = self._read_audit_snapshot()
        except PermissionError:
            return None, False, "audit.db or rig dir is a symlink/junction"
        except (sqlite3.DatabaseError, OSError) as exc:
            return None, False, f"audit.db database error: {type(exc).__name__}"
        if err is not None or snap is None:
            return None, False, err or "audit_log schema invalid"
        chain_ok, msg = self._verify_audit_snapshot_rows(snap)
        return snap, chain_ok, msg

    def verify_audit_chain(self) -> Tuple[bool, str]:
        """Validate hash chain link integrity across all entries in audit_log supporting Tier A and Tier B."""
        _snap, chain_ok, msg = self._read_and_verify_audit_once()
        return chain_ok, msg

    def verify_audit_chain_detailed(self, min_entries: Optional[int] = None) -> Dict[str, Any]:
        """Verify audit chain integrity and optional anti-truncation entry floor in a single snapshot read."""
        if min_entries is not None and (isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0):
            raise ValueError("min_entries must be a non-negative integer")
        if self._is_verify_audit_chain_patched():
            chain_ok, msg = self.verify_audit_chain()
            snap: Optional[Dict[str, Any]] = None
            if chain_ok and not _is_link_or_junction(self.audit_db_path) and self.audit_db_path.is_file():
                try:
                    err, loaded = self._read_audit_snapshot()
                    snap = loaded if err is None else None
                except (PermissionError, sqlite3.DatabaseError, OSError):
                    snap = None
            return self._build_audit_detailed_from_snapshot(snap, min_entries, chain_ok, msg)
        snap, chain_ok, msg = self._read_and_verify_audit_once()
        return self._build_audit_detailed_from_snapshot(snap, min_entries, chain_ok, msg)

    @staticmethod
    def _sanitize_audit_label(raw: Any) -> str:
        return _dh_sanitize_audit_label(raw)

    @staticmethod
    def _safe_iso_ts(raw: Any) -> Optional[str]:
        return _dh_safe_iso_ts(raw)

    def _aggregate_audit_rows(self, rows: Sequence[Any], top_n: int) -> Tuple[Optional[str], Optional[str], Dict[str, int], List[Dict[str, Any]]]:
        return _dh_aggregate_audit_rows(rows, top_n)

    def summarize_audit_log(self, top_n: int = 10) -> Dict[str, Any]:
        """Return compact read-only audit digest in a single snapshot read without echoing payloads."""
        try:
            first_ts: Optional[str] = None
            last_ts: Optional[str] = None
            by_status: Dict[str, int] = {}
            top_actions: List[Dict[str, Any]] = []
            if self._is_verify_audit_chain_patched():
                detail = self.verify_audit_chain_detailed()
                if self.audit_db_path.is_file():
                    err, snap = self._read_audit_snapshot()
                    if err is None and snap is not None:
                        first_ts, last_ts, by_status, top_actions = self._aggregate_audit_rows(snap["rows"], top_n)
            else:
                snap, chain_ok, msg = self._read_and_verify_audit_once()
                if not chain_ok and msg.startswith("audit.db database error:"):
                    raise sqlite3.DatabaseError(msg)
                detail = self._build_audit_detailed_from_snapshot(snap, None, chain_ok, msg)
                if snap is not None:
                    first_ts, last_ts, by_status, top_actions = self._aggregate_audit_rows(snap["rows"], top_n)
            root = str(detail["merkle_root"])
            return {
                "ok": bool(detail["ok"]),
                "entries": int(detail["entries"]),
                "merkle_root": root,
                "merkle_root_prefix": root[:16],
                "first_ts": first_ts,
                "last_ts": last_ts,
                "by_status": by_status,
                "top_actions": top_actions,
                "message": str(detail["message"]),
            }
        except (sqlite3.DatabaseError, OSError) as exc:
            return {
                "ok": False,
                "entries": 0,
                "merkle_root": GENESIS_HASH,
                "merkle_root_prefix": GENESIS_HASH[:16],
                "first_ts": None,
                "last_ts": None,
                "by_status": {},
                "top_actions": [],
                "message": f"Audit summary unavailable: {type(exc).__name__}",
            }

    def sync_board(self) -> Path:
        """Render markdown board partitioned by status into Task_Board.md."""
        with self._lock:
            return self._sync_board_unlocked()

    def _sync_board_unlocked(self) -> Path:
        self._ensure_queue_ready()
        tasks = self.list_tasks()
        sections: Dict[str, List[Dict[str, Any]]] = {
            "todo": [],
            "working": [],
            "done": [],
            "blocked": [],
        }

        for t in tasks:
            st = "cancelled" if t["status"] in ("cancelled", "canceled", "archived") else t["status"]
            if st not in sections:
                sections[st] = []
            sections[st].append(t)

        now = utc_now_iso()
        content = [
            f"# StigmeRig Task Board",
            f"",
            f"*Last synchronized: {now}*",
            f"",
        ]

        status_display = [
            ("working", "Active / In Progress"),
            ("todo", "To Do / Backlog"),
            ("blocked", "Blocked / Human Hold"),
            ("done", "Completed"),
        ]
        if sections.get("review"):
            status_display.insert(1, ("review", "Pending Review / Verification"))
        if sections.get("cancelled"):
            status_display.append(("cancelled", "Cancelled / Archived"))

        for st_key, display_name in status_display:
            items = sections.get(st_key, [])
            content.append(f"## {display_name} ({len(items)})")
            content.append("")
            if not items:
                content.append("_No tasks._")
            else:
                content.append("| ID | Title | Archetype | Claimant | Updated |")
                content.append("| :--- | :--- | :--- | :--- | :--- |")
                for item in items:
                    claimant = _escape_md_cell(item.get("claimed_by") or "-")
                    arch = _escape_md_cell(item.get("archetype") or "diff_synthesizer")
                    clean_id = _escape_md_cell(item["id"])
                    clean_title = _escape_md_cell(item["title"])
                    clean_updated = _escape_md_cell(item["updated_at"])
                    content.append(f"| `{clean_id}` | {clean_title} | `{arch}` | {claimant} | {clean_updated} |")
            content.append("")

        _atomic_write_text(self.board_path, "\n".join(content) + "\n")
        return self.board_path

    def record_friction(
        self,
        task_id: str,
        agent: str,
        stage: str,
        notes: Sequence[str],
    ) -> int:
        """Append sanitized post-ship friction notes to friction.jsonl under the rig lock."""
        if stage not in ("done", "review", "fail"):
            raise ValueError(f"Invalid friction stage '{stage}': must be done, review, or fail")
        if not isinstance(notes, (list, tuple)) or not notes:
            raise ValueError("notes must be a non-empty sequence of strings")
        cleaned: List[str] = []
        for raw_note in notes:
            if not isinstance(raw_note, str):
                raise ValueError("Friction notes must be strings")
            stripped = raw_note.strip()
            if (
                not stripped
                or len(stripped) > 500
                or "\x00" in raw_note
                or "\r" in raw_note
                or "\n" in raw_note
                or not stripped.isprintable()
            ):
                raise ValueError("Friction notes must be non-empty single-line printable strings (<= 500 chars)")
            cleaned.append(stripped)

        with self._lock:
            if _is_link_or_junction(self.rig_dir) or _is_link_or_junction(self.friction_path):
                raise ValueError(f"Refusing symlink or junction for friction log: {self.friction_path}")
            self.rig_dir.mkdir(parents=True, exist_ok=True)
            ts = utc_now_iso()
            lines = [
                json.dumps(
                    {
                        "ts": ts,
                        "task_id": task_id,
                        "agent": agent,
                        "stage": stage,
                        "note": note,
                    },
                    ensure_ascii=False,
                )
                for note in cleaned
            ]
            with self.friction_path.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            return len(cleaned)

    def read_friction(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Read the latest active friction entries from friction.jsonl, skipping malformed lines."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        for cand in (getattr(self, "_raw_rig_dir", None), getattr(self, "_input_rig_dir", None), self.rig_dir, self.friction_path):
            if cand is not None and _is_link_or_junction(cand):
                raise ValueError(f"Refusing symlink or junction for friction log: {cand}")
        text = _read_regular_nonlink_text(self.friction_path, self.rig_dir, errors="replace")
        if text is None:
            return []
        entries: List[Dict[str, Any]] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                entries.append(parsed)
        return entries[-limit:]

    @staticmethod
    def _is_doc_lock_child(row: Mapping[str, Any]) -> bool:
        """Return True if an epic child row represents a doc-lock closing task."""
        tags = {t.strip().lower() for t in str(row.get("tags") or "").split(",") if t.strip()}
        if "doc-lock" in tags:
            return True
        title = str(row.get("title") or "").lower()
        return "doc-lock" in title or "doc lock" in title

    @staticmethod
    def _merge_wave_tags(epic_tags: Optional[str], task_tags: Sequence[str]) -> Optional[str]:
        """Inherit non-epic tags from parent epic and merge per-task tags."""
        merged: list[str] = []
        seen: set[str] = set()
        raw_parts = [t.strip() for t in str(epic_tags or "").split(",") if t.strip()]
        for tok in (*raw_parts, *(str(t).strip() for t in task_tags if str(t).strip())):
            low = tok.lower()
            if low == "epic" or low in seen:
                continue
            seen.add(low)
            merged.append(tok)
        return ",".join(merged) or None

    @staticmethod
    def _validate_single_wave_spec(spec: Mapping[str, Any]) -> Dict[str, Any]:
        """Validate and normalize a single task spec for seed_epic_wave."""
        title = str(spec.get("title") or "")
        arch = str(spec.get("archetype") or "diff_synthesizer")
        pri = spec.get("priority", 100)
        if not title.strip() or not title.replace("\t", " ").replace("\n", " ").replace("\r", " ").isprintable():
            raise ValueError("Invalid title: must be a non-empty string without control characters")
        if not arch.strip() or not arch.isprintable():
            raise ValueError("Invalid archetype: must be a non-empty printable string")
        if isinstance(pri, bool) or not isinstance(pri, int) or not (-(1 << 63) <= pri < (1 << 63)):
            raise ValueError("Invalid priority: must be a 64-bit signed integer")
        tags = tuple(str(t).strip() for t in (spec.get("tags") or ()) if str(t).strip())
        return {"title": title, "archetype": arch, "priority": pri, "tags": tags}

    def _prepare_wave_task_specs(
        self,
        specs: Sequence[Mapping[str, Any]],
        author: str,
    ) -> List[Dict[str, Any]]:
        """Validate normalized task specs and author string."""
        if not isinstance(author, str) or not author.strip() or not author.isprintable():
            raise ValueError("Invalid author: must be a non-empty printable string")
        return [self._validate_single_wave_spec(spec) for spec in specs]

    def _check_wave_seed_capacity(
        self,
        conn: sqlite3.Connection,
        epic_id: str,
        requested: int,
        max_wave_tasks: int,
    ) -> Tuple[Optional[sqlite3.Row], Optional[Dict[str, Any]]]:
        """Verify epic exists, no blocking children remain, and wave fits capacity."""
        epic = conn.execute("SELECT * FROM tasks WHERE id = ?", (epic_id,)).fetchone()
        if not epic:
            return None, {"ok": False, "error": f"Epic '{epic_id}' not found"}
        children = conn.execute("SELECT * FROM tasks WHERE parent_id = ?", (epic_id,)).fetchall()
        done_set = {"done", "cancelled", "canceled", "archived"}
        active = [dict(c) for c in children if str(c["status"] or "").strip().lower() not in done_set]
        blocking = [c for c in active if not self._is_doc_lock_child(c)]
        if blocking:
            return None, {"ok": False, "error": "ACTIVE_TASKS_REMAIN", "active_tasks": [c["id"] for c in blocking]}
        cap = max(0, int(max_wave_tasks) - (len(active) - len(blocking)))
        if requested > cap:
            return None, {"ok": False, "error": "ROLLING_WAVE_CAP_EXCEEDED", "available_capacity": cap, "requested": requested}
        return epic, None

    def _insert_wave_row(
        self,
        conn: sqlite3.Connection,
        meta: Tuple[str, str, Optional[str], str],
        spec: Mapping[str, Any],
        tx_now: str,
    ) -> Tuple[str, str, Dict[str, Any]]:
        """Resolve context path, insert task + created event row, and return (tid, ctx_p, row)."""
        tid, epic_id, merged_tags, author = meta
        self._validate_task_id(tid)
        task_file = self.get_task_file(tid)
        tasks_root = self.tasks_dir.resolve()
        resolved_file = task_file.resolve()
        if not resolved_file.is_relative_to(tasks_root):
            raise ValueError(f"Task file traversal detected: '{task_file}' escapes '{tasks_root}'")
        context_path = str(resolved_file.relative_to(self.rig_dir.parent.resolve()))
        conn.execute(
            "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, "
            "claimed_by, lease_until, version, context_path, parent_id, tags, author, archetype) "
            "VALUES (?, ?, 'todo', ?, ?, ?, NULL, NULL, 0, ?, ?, ?, ?, ?)",
            (tid, spec["title"], spec["priority"], tx_now, tx_now, context_path, epic_id, merged_tags, author, spec["archetype"]),
        )
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'created', ?, ?, ?)",
            (tid, author or "system", json.dumps({"title": spec["title"], "archetype": spec["archetype"]}), tx_now),
        )
        return tid, context_path, {
            "id": tid, "title": spec["title"], "parent_id": epic_id,
            "tags": merged_tags, "author": author, "archetype": spec["archetype"],
            "priority": spec["priority"], "created_at": tx_now,
        }

    def seed_epic_wave(
        self,
        *,
        epic_id: str,
        specs: Sequence[Mapping[str, Any]],
        author: str = "stigmerig",
        max_wave_tasks: int = 5,
    ) -> Dict[str, Any]:
        """Atomically verify epic children, allocate TSK-NNN IDs, and seed a wave."""
        self._validate_task_id(epic_id)
        cleaned = self._prepare_wave_task_specs(specs, author)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        err_result: Optional[Dict[str, Any]] = None
        seeded_meta: List[Tuple[str, str, Dict[str, Any]]] = []

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[Tuple[str, str, str, str, str]]]:
            nonlocal err_result
            epic, cap_err = self._check_wave_seed_capacity(conn, epic_id, len(cleaned), max_wave_tasks)
            if cap_err is not None or epic is None:
                err_result = cap_err
                return None
            max_num = max((int(m.group(1)) for r in conn.execute("SELECT id FROM tasks").fetchall()
                           if (m := re.fullmatch(r"TSK-(\d+)", str(r["id"] or ""), re.IGNORECASE))), default=0)
            audit_specs: List[Tuple[str, str, str, str, str]] = []
            for idx, spec in enumerate(cleaned, 1):
                merged_tags = self._merge_wave_tags(epic["tags"], spec["tags"])
                tid, ctx_p, row_meta = self._insert_wave_row(conn, (f"TSK-{max_num + idx:03d}", epic_id, merged_tags, author), spec, tx_now)
                seeded_meta.append((tid, ctx_p, row_meta))
                audit_specs.append((tid, "task_created", author or "system", "unverified", json.dumps({"title": spec["title"], "parent_id": epic_id})))
            return audit_specs

        ok, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=utc_now_iso())
        if not ok:
            return err_result or {"ok": False, "error": "Wave seed transaction aborted"}
        for tid, _, meta in seeded_meta:
            t_file = self.get_task_file(tid)
            if not t_file.exists() and not _is_link_or_junction(t_file):
                scaffold = f"# {tid}: {meta['title']}\n\n- **Parent**: {epic_id}\n- **Archetype**: `{meta['archetype']}`\n- **Tags**: {meta['tags'] or 'None'}\n- **Author**: {author or 'unknown'}\n- **Created**: {meta['created_at']}\n\n## Description\n\nAdd task details and acceptance criteria here.\n"
                _atomic_write_text(t_file, scaffold)
        self.sync_board()
        return {"ok": True, "epic_id": epic_id, "seeded_count": len(seeded_meta), "tasks": [self.get_task(tid) or m for tid, _, m in seeded_meta]}

    def archive_friction(self) -> Dict[str, Any]:
        """Rotate active friction entries to friction.archived.jsonl via atomic os.replace staging."""
        with self._lock:
            if _is_link_or_junction(self.friction_path) or _is_link_or_junction(self.friction_archive_path):
                raise ValueError("Refusing symlink or junction during friction log archive")
            with trap_file_lock(self.friction_archive_path):
                staging_path = self.rig_dir / f".friction.{os.getpid()}.{time.time_ns()}.archiving"
                moved = False
                for attempt in range(6):
                    try:
                        os.replace(self.friction_path, staging_path)
                        moved = True
                        break
                    except FileNotFoundError:
                        return {"archived_count": 0, "archive_path": str(self.friction_archive_path)}
                    except PermissionError:
                        if attempt == 5:
                            raise
                        time.sleep(0.01 * (attempt + 1))
                if not moved:
                    return {"archived_count": 0, "archive_path": str(self.friction_archive_path)}
                archived_at = utc_now_iso()
                records: List[Dict[str, Any]] = []
                try:
                    for raw_line in staging_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            parsed = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(parsed, dict):
                            item = dict(parsed)
                            item["archived_at"] = archived_at
                            records.append(item)
                    if records:
                        self.rig_dir.mkdir(parents=True, exist_ok=True)
                        payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n"
                        with self.friction_archive_path.open("a", encoding="utf-8") as fh:
                            fh.write(payload)
                finally:
                    staging_path.unlink(missing_ok=True)
                return {"archived_count": len(records), "archive_path": str(self.friction_archive_path)}

    @staticmethod
    def _find_escalation_pkg_root(repo_root: Path, clean: str) -> Path:
        """Locate the nearest nested package manifest root within repo_root for scope_path."""
        probe = (repo_root / clean).resolve()
        if not probe.is_relative_to(repo_root):
            return repo_root
        cur = probe if probe.is_dir() else probe.parent
        while cur != repo_root and cur.is_relative_to(repo_root):
            if any((cur / m).is_file() for m in ("pyproject.toml", "package.json", "Cargo.toml", "go.mod")):
                return cur
            cur = cur.parent
        return repo_root

    def _escalation_live_fan_in(self, scope_path: str) -> int:
        """Compute live fan-in / blast radius for scope_path from cache or package topology."""
        clean = str(scope_path or "").strip().replace("\\", "/").lstrip("./")
        if not clean:
            return 0
        cache_path = self.rig_dir / "topology_cache.json"
        if cache_path.is_file() and not _is_link_or_junction(cache_path):
            try:
                adj = json.loads(cache_path.read_text(encoding="utf-8")).get("adj") or {}
                if isinstance(adj, Mapping) and adj:
                    return sum(1 for deps in adj.values() if isinstance(deps, Sequence) and clean in deps)
            except (OSError, ValueError):
                pass
        repo_root = self.rig_dir.parent.resolve()
        pkg_root = self._find_escalation_pkg_root(repo_root, clean)
        from stigmerig.topology import build_polyglot_topology, get_module_blast_radius

        graph, _ = build_polyglot_topology(pkg_root)
        try:
            rel_key = (repo_root / clean).resolve().relative_to(pkg_root.resolve()).as_posix()
        except ValueError:
            rel_key = clean
        return len(get_module_blast_radius(graph, rel_key)) if rel_key in set(graph.nodes()) else 0

    def list_escalation_precedents(
        self,
        *,
        scope_glob: Optional[str] = None,
        decision_class: Optional[str] = None,
        include_wildcard_classes: bool = False,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List recorded escalation precedents ordered newest-first without mutating state."""
        self._ensure_queue_ready()
        with self.get_queue_conn() as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='escalation_precedents'"
            ).fetchone()
            if not has_tbl:
                return []
            clauses: List[str] = []
            params: List[Any] = []
            if scope_glob:
                clauses.append("scope_glob = ?")
                params.append(scope_glob)
            if decision_class:
                if include_wildcard_classes:
                    clauses.append("decision_class IN (?, '*', 'general')")
                else:
                    clauses.append("decision_class = ?")
                params.append(decision_class)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(max(1, int(limit)))
            rows = conn.execute(
                f"SELECT * FROM escalation_precedents {where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def _check_escalation_guards(
        self,
        task_id: str,
        scope_glob: str,
        disposition: str,
        identity: Tuple[str, Sequence[str]],
        eff: Mapping[str, Any],
    ) -> Optional[str]:
        """Enforce disposition enum, Separation of Duties, and CODEOWNERS team delegation."""
        norm_principal, groups = identity
        valid = ("approve_once", "approve_and_delegate_scope", "reject_always_ask", "rollback")
        if disposition not in valid:
            raise ValueError(f"Invalid escalation disposition {disposition!r}; must be in {valid}")
        if not scope_glob.strip() or not scope_glob.isprintable():
            raise ValueError("scope_glob must be a non-empty printable string")
        task = self.get_task(task_id) if task_id and task_id != "PREFLIGHT" else None
        if task and self._matches_intentional_friction(task, [scope_glob]):
            if _is_self_approval(task.get("claimed_by"), norm_principal):
                raise PermissionError(f"Separation of Duties: {norm_principal} cannot self-approve high-friction escalation")
        owners = match_codeowners(scope_glob, eff.get("codeowners") or ())
        if disposition == "approve_and_delegate_scope" and owners:
            allowed = set(owners)
            if not ({norm_principal, *groups} & allowed):
                raise PermissionError(f"CODEOWNERS sign-off required by one of {sorted(allowed)}")
        return ",".join(owners) if owners else None

    def _persist_escalation_precedent(
        self,
        row: Tuple[Any, ...],
        payload_str: str,
        now: str,
    ) -> str:
        """Atomically insert escalation_precedents row and matching WORM audit record."""
        row_id, _, task_id, _, _, _, disp, _, norm_p = row[:9]
        with self.get_queue_conn() as init_c:
            self._ensure_escalation_precedents_table(init_c)
            init_c.commit()

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> List[Tuple[str, str, str, str, str]]:
            prev = conn.execute("SELECT entry_hash FROM audit_db.audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_h = prev["entry_hash"] if prev else GENESIS_HASH
            p_h = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
            exp_h = hashlib.sha256(f"{tx_now}:{task_id}:escalation_{disp}:{norm_p}:{disp}:{p_h}:{prev_h}".encode("utf-8")).hexdigest()
            conn.execute(
                """INSERT INTO escalation_precedents (
                    id, schema_version, task_id, scope_glob, decision_class, proposed_action,
                    disposition, rationale, principal, required_approver_group, policy_sha256,
                    expires_at, created_at, audit_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (*row, tx_now, exp_h),
            )
            return [(task_id, f"escalation_{disp}", norm_p, disp, payload_str)]

        _, hashes = self._run_coupled_queue_audit_tx(_queue_fn, now=now)
        return hashes[0] if hashes else ""

    def record_escalation_resolution(
        self,
        task_id: str,
        scope_glob: str,
        disposition: str,
        principal: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Record an operator escalation precedent and commit coupled WORM audit entry."""
        self._validate_task_id(task_id)
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        eff = load_effective_escalation_policy(self.rig_dir, policy_chain=kwargs.get("policy_chain"))
        norm_p, groups = resolve_verified_principal(principal, eff)
        d_cls = str(kwargs.get("decision_class") or "general").strip() or "general"
        p_act = str(kwargs.get("proposed_action") or "proceed").strip() or "proceed"
        rat = str(kwargs.get("rationale") or "Operator resolution").strip() or "Operator resolution"
        derived_grp = self._check_escalation_guards(task_id, scope_glob, disposition, (norm_p, groups), eff)
        req_grp = kwargs.get("required_approver_group") or derived_grp
        now = utc_now_iso()
        exp_days = max(1, int(kwargs.get("expires_days") or eff.get("default_expires_days", 60)))
        exp_at = (datetime.datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ") + datetime.timedelta(days=exp_days)).strftime("%Y-%m-%dT%H:%M:%SZ") if disposition == "approve_and_delegate_scope" else None
        row_id = f"ESC-{uuid.uuid4().hex[:12]}"
        payload = json.dumps({"scope_glob": scope_glob, "decision_class": d_cls, "disposition": disposition, "principal": norm_p})
        audit_hash = self._persist_escalation_precedent(
            (row_id, SCHEMA_VERSION, task_id, scope_glob, d_cls, p_act, disposition, rat, norm_p, req_grp, eff["policy_sha256"], exp_at),
            payload,
            now,
        )
        return {
            "ok": True, "id": row_id, "schema_version": SCHEMA_VERSION, "task_id": task_id,
            "scope_glob": scope_glob, "decision_class": d_cls, "disposition": disposition,
            "principal": norm_p, "required_approver_group": req_grp, "policy_sha256": eff["policy_sha256"],
            "expires_at": exp_at, "created_at": now, "audit_hash": audit_hash,
        }

    def check_escalation_requirement(
        self,
        scope_path: str,
        task_tags: Sequence[str] = (),
        decision_class: str = "general",
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Determine effective escalation band factoring policy chain, precedents, CODEOWNERS, and fan-in drift."""
        eff = load_effective_escalation_policy(self.rig_dir, policy_chain=kwargs.get("policy_chain"))
        raw_fan_in = kwargs.get("current_fan_in")
        fan_in = int(raw_fan_in) if raw_fan_in is not None else self._escalation_live_fan_in(scope_path)
        precedents = list(
            reversed(
                self.list_escalation_precedents(
                    decision_class=decision_class,
                    include_wildcard_classes=True,
                    limit=250,
                )
            )
        )
        query = EscalationQuery(
            scope_path=scope_path,
            task_tags=tuple(task_tags),
            decision_class=decision_class,
            current_fan_in=fan_in,
            codeowners_rules=eff.get("codeowners") or (),
        )
        band = resolve_escalation_band(query, eff, precedents)
        max_fan = int(eff.get("max_delegated_fan_in", 5))
        return {
            "schema_version": SCHEMA_VERSION,
            "band": band,
            "scope_path": scope_path,
            "decision_class": decision_class,
            "current_fan_in": fan_in,
            "max_delegated_fan_in": max_fan,
            "fan_in_demoted": fan_in > max_fan,
            "codeowners": list(match_codeowners(scope_path, eff.get("codeowners") or ())),
            "policy_sha256": eff["policy_sha256"],
        }

    def promote_escalation_scope(
        self,
        scope_glob: str,
        decision_class: str,
        principal: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Promote scope to delegated_auto after threshold consistent approvals without reject or fan-in drift."""
        eff = load_effective_escalation_policy(self.rig_dir, policy_chain=kwargs.get("policy_chain"))
        norm_principal, groups = resolve_verified_principal(principal, eff)
        owners = match_codeowners(scope_glob, eff.get("codeowners") or ())
        if owners and not ({norm_principal, *groups} & set(owners)):
            raise PermissionError(f"CODEOWNERS owning-team delegation required ({sorted(set(owners))})")
        req_n = max(int(eff.get("approval_threshold", 3)), int(kwargs.get("min_approvals") or eff.get("approval_threshold", 3)))
        fan_in = self._escalation_live_fan_in(scope_glob) if kwargs.get("current_fan_in") is None else int(kwargs["current_fan_in"])
        if fan_in > int(eff.get("max_delegated_fan_in", 5)):
            return {"ok": False, "promoted": False, "approval_count": 0, "required_approvals": req_n, "reason": f"Fan-in drift ({fan_in} > {eff.get('max_delegated_fan_in', 5)}) blocks promotion"}
        streak = 0
        for row in self.list_escalation_precedents(scope_glob=scope_glob, decision_class=decision_class, limit=250):
            disp = str(row.get("disposition") or "")
            if disp in ("reject_always_ask", "rollback"):
                break
            if disp in ("approve_once", "approve_and_delegate_scope"):
                streak += 1
        if streak < req_n:
            return {"ok": False, "promoted": False, "approval_count": streak, "required_approvals": req_n, "reason": f"Need {req_n} unbroken approvals (found {streak})"}
        rec = self.record_escalation_resolution(
            task_id=str(kwargs.get("task_id") or "PREFLIGHT"),
            scope_glob=scope_glob,
            disposition="approve_and_delegate_scope",
            principal=norm_principal,
            decision_class=decision_class,
            rationale=str(kwargs.get("rationale") or f"Promoted after {streak} consistent approvals"),
            expires_days=kwargs.get("expires_days") or eff.get("default_expires_days", 60),
            policy_chain=kwargs.get("policy_chain"),
        )
        return {"ok": True, "promoted": True, "approval_count": streak, "required_approvals": req_n, **rec}

    def simulate_escalation_policy(
        self,
        scope_glob: str,
        decision_class: str = "general",
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Dry-run read-only simulation of effective escalation band with zero DB mutations."""
        res = self.check_escalation_requirement(
            scope_glob,
            task_tags=kwargs.get("task_tags") or (),
            decision_class=decision_class,
            current_fan_in=kwargs.get("current_fan_in"),
            policy_chain=kwargs.get("policy_chain"),
        )
        from stigmerig.rules import match_scope_glob

        all_prec = self.list_escalation_precedents(
            decision_class=decision_class,
            include_wildcard_classes=True,
            limit=250,
        )
        matching = [
            row for row in all_prec if match_scope_glob(scope_glob, str(row.get("scope_glob") or ""))
        ]
        return {**res, "dry_run": True, "matching_precedents": len(matching)}

    def export_escalation_precedents(
        self,
        *,
        scope_glob: Optional[str] = None,
        as_jsonl: bool = False,
    ) -> Any:
        """Export versioned escalation_precedents rows (list of dicts or schema_version=1 JSONL)."""
        eff = load_effective_escalation_policy(self.rig_dir)
        repo_id = sanitize_repo_id(None, self.rig_dir.parent.name, override=eff.get("repo_id"))
        rows = [
            {**row, "schema_version": SCHEMA_VERSION, "repo_id": repo_id}
            for row in self.list_escalation_precedents(scope_glob=scope_glob, limit=1000)
        ]
        if as_jsonl:
            return "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else "")
        return rows

    def record_task_usage(self, task_id: str, stage: str, usage: Mapping[str, Any]) -> Dict[str, Any]:
        """Validate and persist provider-agnostic token, cost, and duration usage for a task."""
        self._validate_task_id(task_id)
        clean_stage = str(stage or "").strip().lower()
        if clean_stage not in ("claim", "review", "approve", "done", "fail"):
            raise ValueError(f"Invalid usage stage {stage!r}")
        validated = validate_usage_metrics(usage)
        now = utc_now_iso()
        with self._lock:
            self._ensure_queue_ready()
            with self.get_queue_conn() as conn:
                self._ensure_task_usage_table(conn)
                cur = conn.execute(
                    """INSERT INTO task_usage (
                        task_id, stage, model, tokens_in, tokens_out,
                        cost_usd, duration_ms, agent, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        task_id,
                        clean_stage,
                        validated["model"],
                        validated["tokens_in"],
                        validated["tokens_out"],
                        validated["cost_usd"],
                        validated["duration_ms"],
                        validated["agent"],
                        now,
                    ),
                )
                row_id = int(cur.lastrowid or 0)
                conn.commit()
        return {"id": row_id, "task_id": task_id, "stage": clean_stage, "created_at": now, **validated}

    def get_task_usage_summary(self, task_id: Optional[str] = None) -> Dict[str, Any]:
        """Return read-only per-task, per-epic, and total token/cost usage rollups."""
        empty = {"records": 0, "tokens_in": 0, "tokens_out": 0, "total_tokens": 0, "cost_usd": 0.0, "duration_ms": 0}
        if not self.queue_db_path.is_file():
            return {"totals": empty, "by_task": {}, "by_epic": {}}
        with self.get_queue_conn() as conn:
            has_tbl = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'").fetchone()
            if not has_tbl:
                return {"totals": empty, "by_task": {}, "by_epic": {}}
            sql = "SELECT u.task_id, u.tokens_in, u.tokens_out, u.cost_usd, u.duration_ms, t.parent_id FROM task_usage u LEFT JOIN tasks t ON t.id = u.task_id"
            params: Tuple[Any, ...] = ()
            if task_id is not None:
                self._validate_task_id(task_id)
                sql += " WHERE u.task_id = ?"
                params = (task_id,)
            rows = conn.execute(sql, params).fetchall()
        totals = dict(empty)
        by_task: Dict[str, Dict[str, Any]] = {}
        by_epic: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            tin, tout = int(r["tokens_in"] or 0), int(r["tokens_out"] or 0)
            cost, dur = float(r["cost_usd"] or 0.0), int(r["duration_ms"] or 0)
            for bucket in (
                totals,
                by_task.setdefault(str(r["task_id"]), dict(empty)),
                by_epic.setdefault(str(r["parent_id"] or r["task_id"]), dict(empty)),
            ):
                bucket["records"] += 1
                bucket["tokens_in"] += tin
                bucket["tokens_out"] += tout
                bucket["total_tokens"] += tin + tout
                bucket["cost_usd"] = round(bucket["cost_usd"] + cost, 6)
                bucket["duration_ms"] += dur
        return {"totals": totals, "by_task": by_task, "by_epic": by_epic}


_BASE_VERIFY_AUDIT_CHAIN = StigmeRigDB.verify_audit_chain
_BASE_GET_AUDIT_CONN = StigmeRigDB.get_audit_conn
_BASE_READ_AUDIT_SNAPSHOT = StigmeRigDB._read_audit_snapshot
