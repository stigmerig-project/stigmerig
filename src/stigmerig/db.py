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


def trap_file_lock(*args: Any, **kwargs: Any) -> Any:
    """Lazy proxy preserving stigmerig.db.trap_file_lock monkeypatch compatibility."""
    from stigmerig.traps import trap_file_lock as _trap_file_lock

    return _trap_file_lock(*args, **kwargs)


from stigmerig.rules import (
    SCHEMA_VERSION,
    ApproveReviewRequest,
    ClosureReceipt,
    EscalationQuery,
    ReviewSubmission,
    TaskCompletionRequest,
    match_codeowners,
    resolve_escalation_band,
    sanitize_repo_id,
    validate_closure_receipt,
)
from stigmerig.db_schema import _DBSchemaMixin
from stigmerig.db_tasks import _DBTasksMixin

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
    from stigmerig.safe_io import is_reparse_or_junction

    return is_reparse_or_junction(path)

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


class StigmeRigDB(_DBSchemaMixin, _DBTasksMixin):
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

    @staticmethod
    def _apply_mmap_pragma(conn: sqlite3.Connection, schema: str = "main") -> None:
        """Apply 256 MB memory-mapped I/O pragma for an allowed SQLite schema."""
        if schema not in ("main", "audit_db"):
            raise ValueError(f"Unsupported SQLite schema for mmap pragma: {schema!r}")
        pragma_sql = "PRAGMA mmap_size = 268435456;" if schema == "main" else "PRAGMA audit_db.mmap_size = 268435456;"
        try:
            conn.execute(pragma_sql)
        except sqlite3.OperationalError:
            pass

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
            self._apply_mmap_pragma(conn, "main")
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
            self._apply_mmap_pragma(conn, "main")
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

    def _open_coupled_tx_conn(self) -> sqlite3.Connection:
        if not self.queue_db_path.is_file():
            raise FileNotFoundError(f"Uninitialized queue database: {self.queue_db_path}; run 'stigmerig init'")
        if not self.audit_db_path.is_file():
            raise FileNotFoundError(f"Uninitialized audit database: {self.audit_db_path}")
        conn = sqlite3.connect(str(self.queue_db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        self._apply_mmap_pragma(conn, "main")
        conn.execute("ATTACH DATABASE ? AS audit_db", (str(self.audit_db_path),))
        self._apply_mmap_pragma(conn, "audit_db")
        conn.execute("PRAGMA audit_db.synchronous = NORMAL;")
        conn.execute("BEGIN IMMEDIATE;")
        return conn

    @staticmethod
    def _verify_coupled_base_tables(conn: sqlite3.Connection) -> None:
        q_rows = {
            r["name"]: r["sql"] or ""
            for r in conn.execute(
                "SELECT name, sql FROM main.sqlite_master WHERE type='table' AND name IN ('tasks', 'task_events')"
            )
        }
        if any(t not in q_rows or re.search(r"\bVIRTUAL\s+TABLE\b", q_rows[t], re.IGNORECASE) for t in ("tasks", "task_events")):
            raise sqlite3.OperationalError("tasks and task_events must be non-virtual base tables")
        a_row = conn.execute("SELECT sql FROM audit_db.sqlite_master WHERE type='table' AND name='audit_log'").fetchone()
        if not a_row or re.search(r"\bVIRTUAL\s+TABLE\b", a_row["sql"] or "", re.IGNORECASE):
            raise sqlite3.OperationalError("audit_log must be a non-virtual base table")

    def _append_coupled_audit_rows(
        self,
        conn: sqlite3.Connection,
        tx_now: str,
        audit_specs: List[Tuple[str, str, str, str, str]],
    ) -> List[str]:
        row = conn.execute("SELECT entry_hash FROM audit_db.audit_log ORDER BY id DESC LIMIT 1").fetchone()
        previous_hash = row["entry_hash"] if row else GENESIS_HASH
        hashes: List[str] = []
        for aud_task_id, action, aud_agent, verification_status, payload_str in audit_specs:
            self._validate_task_id(aud_task_id)
            header_err = _validate_audit_header_fields(aud_task_id, action, aud_agent, verification_status)
            if header_err is not None or not isinstance(payload_str, str):
                raise ValueError(header_err or "payload must be a string")
            payload_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
            raw_header = f"{tx_now}:{aud_task_id}:{action}:{aud_agent}:{verification_status}:{payload_hash}:{previous_hash}"
            entry_hash = hashlib.sha256(raw_header.encode("utf-8")).hexdigest()
            conn.execute(
                "INSERT INTO audit_db.audit_log (timestamp, task_id, action, agent, verification_status, payload_hash, previous_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (tx_now, aud_task_id, action, aud_agent, verification_status, payload_hash, previous_hash, entry_hash),
            )
            previous_hash = entry_hash
            hashes.append(entry_hash)
        return hashes

    def _run_coupled_queue_audit_tx(
        self,
        queue_fn: Callable[[sqlite3.Connection, str], Optional[List[Tuple[str, str, str, str, str]]]],
        now: Optional[str] = None,
    ) -> Tuple[bool, List[str]]:
        """Execute queue mutations and chained audit inserts in one attached transaction."""
        tx_now = now or utc_now_iso()
        with self._lock:
            conn = self._open_coupled_tx_conn()
            try:
                self._verify_coupled_base_tables(conn)
                audit_specs = queue_fn(conn, tx_now)
                if audit_specs is None:
                    conn.execute("ROLLBACK;")
                    return False, []
                hashes = self._append_coupled_audit_rows(conn, tx_now, audit_specs)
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

    _COMPLETE_OPT_KEYS = (
        "allow_self_approval", "session_id", "evidence_paths", "touched_paths",
        "model_id", "follow_ups", "follow_up_ids_out", "diff_metrics",
        "archetype", "check_code_health", "receipt", "rework_rounds",
    )

    def _unpack_complete_request_obj(self, req: TaskCompletionRequest, kwargs: Dict[str, Any]) -> Tuple[str, str, Optional[str], Dict[str, Any]]:
        bad = set(kwargs) - {"verifier", *self._COMPLETE_OPT_KEYS}
        if bad:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(bad))}")
        has_rec = bool(req.summary or req.closure_reason or req.gate_receipt)
        rec = ClosureReceipt(summary=req.summary, closure_reason=req.closure_reason, gate_receipt=req.gate_receipt, evidence_paths=req.evidence_paths) if has_rec else None
        defaults = {
            "evidence_paths": req.evidence_paths or None,
            "follow_ups": req.follow_ups or None,
            "receipt": rec,
            "rework_rounds": req.rework_rounds,
        }
        opts = {k: kwargs.get(k, defaults.get(k, False if k in ("allow_self_approval", "check_code_health") else None)) for k in self._COMPLETE_OPT_KEYS}
        return req.task_id, req.agent, kwargs.get("verifier"), opts

    def _unpack_complete_args(self, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Tuple[str, str, Optional[str], Dict[str, Any]]:
        if args and isinstance(args[0], TaskCompletionRequest):
            if len(args) > 1:
                raise TypeError("Too many positional arguments with TaskCompletionRequest")
            return self._unpack_complete_request_obj(args[0], kwargs)
        all_names = ("task_id", "agent", "verifier", *self._COMPLETE_OPT_KEYS)
        bound = dict(zip(all_names, args))
        for k, v in kwargs.items():
            if k in bound:
                raise TypeError(f"Multiple values for argument '{k}'")
            bound[k] = v
        if "task_id" not in bound or "agent" not in bound:
            raise TypeError("complete_task requires 'task_id' and 'agent'")
        task_id, agent, verifier = bound.pop("task_id"), bound.pop("agent"), bound.pop("verifier", None)
        bad = set(bound) - set(self._COMPLETE_OPT_KEYS)
        if bad:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(bad))}")
        rework_rounds = self._validate_rework_rounds({"rework_rounds": bound["rework_rounds"]} if "rework_rounds" in bound else {})
        opts = {k: bound.get(k, False if k in ("allow_self_approval", "check_code_health") else None) for k in self._COMPLETE_OPT_KEYS}
        opts["rework_rounds"] = rework_rounds
        return task_id, agent, verifier, opts

    def complete_task(self, *args: Any, **kwargs: Any) -> Tuple[bool, str]:
        """Mark task as done enforcing anti-self-approval and intentional friction when required."""
        task_id, agent, verifier, opts = self._unpack_complete_args(args, kwargs)
        rework_rounds = int(opts.get("rework_rounds", 0))
        follow_up_ids_out = opts.get("follow_up_ids_out")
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
        cas_spec = {
            "sql": (
                "UPDATE tasks SET status = 'done', lease_until = NULL, rework_rounds = ?, version = version + 1, "
                "updated_at = ? WHERE id = ? AND status = 'working' AND claimed_by = ? "
                "AND version = ? AND (lease_until IS NULL OR lease_until >= ?)" + self._NO_OPEN_CHILDREN_SQL
            ),
            "params": (rework_rounds, now, task_id, agent, version, now),
            "fail_msg": f"Concurrent modification detected or lease lost on task '{task_id}' (expected version {version})",
        }
        audit_spec = {
            "event_agent": agent, "audit_agent": agent.replace("\r", " ").replace("\n", " "),
            "verification_status": "verified" if parsed["verifier"] else "unverified",
            "event_payload": event_payload, "success_msg": "Task completed successfully",
        }
        fu_spec = {"author": (parsed["verifier"] or agent).strip(), "follow_ups": parsed["norm_follow_ups"], "ids_out": follow_up_ids_out}
        return self._commit_completion_tx(task, cas_spec, audit_spec, fu_spec, now)

    _REVIEW_OPT_KEYS = (
        "verification_cmd", "diffstat", "evidence_paths", "session_id",
        "model_id", "diff_metrics", "touched_paths", "check_code_health",
        "health_waiver", "receipt",
    )

    def _unpack_review_args(self, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
        if args and isinstance(args[0], ReviewSubmission):
            req = args[0]
            if len(args) > 1 or kwargs:
                raise TypeError("Unexpected argument(s) with ReviewSubmission")
            return {
                "task_id": req.task_id, "agent": req.agent, "summary": req.summary,
                "evidence_paths": req.evidence_paths or None, "model_id": req.model,
                "verification_cmd": None, "diffstat": None, "session_id": None,
                "diff_metrics": None, "touched_paths": None, "check_code_health": False,
                "health_waiver": None, "receipt": ClosureReceipt(summary=req.summary, tradeoffs=req.tradeoff, evidence_paths=req.evidence_paths) if req.tradeoff else None,
            }
        all_names = ("task_id", "agent", "summary", *self._REVIEW_OPT_KEYS)
        bound = dict(zip(all_names, args))
        for k, v in kwargs.items():
            if k in bound:
                raise TypeError(f"Multiple values for argument '{k}'")
            bound[k] = v
        bad = set(bound) - set(all_names)
        if bad:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(bad))}")
        if not all(k in bound for k in ("task_id", "agent", "summary")):
            raise TypeError("submit_for_review requires 'task_id', 'agent', and 'summary'")
        return bound

    def submit_for_review(self, *args: Any, **kwargs: Any) -> Tuple[bool, str]:
        """Transition a working task to review with verification receipt and SHA-256 evidence."""
        b = self._unpack_review_args(args, kwargs)
        task_id, agent, summary = b["task_id"], b["agent"], b["summary"]
        self._validate_task_id(task_id)
        v_cmd, diffstat = self._validate_review_inputs(agent, summary, b.get("verification_cmd"), b.get("diffstat"), b.get("session_id"))
        resolved_model = resolve_model_id(b.get("model_id"))
        norm_diff_metrics = _validate_diff_metrics(b.get("diff_metrics"))
        norm_touched = self._validate_touched_paths(b.get("touched_paths"))
        self._ensure_queue_ready()
        self._ensure_audit_ready()
        task, now = self.get_task(task_id), utc_now_iso()
        err = self._validate_submit_task_state(task, task_id, agent, now)
        if err is not None or task is None:
            return err or (False, f"Task {task_id} not found")
        validated_waiver = self._normalize_waiver_input(task, b.get("health_waiver"))
        self._enforce_test_lock_if_active(task, norm_touched, agent)
        self._enforce_code_health_if_active(task, norm_touched, agent, check_code_health=bool(b.get("check_code_health", False)), health_waiver=validated_waiver)
        ev_paths = b.get("evidence_paths")
        evidence_records = self._validate_and_hash_evidence(ev_paths) if ev_paths is not None else []
        resolved_model = resolved_model if resolved_model is not None else self.resolve_task_model(task.get("archetype"))
        event_payload = self._build_review_event_payload(summary, task, agent, {
            "session_id": b.get("session_id"), "model_id": resolved_model, "verification_cmd": v_cmd,
            "diffstat": diffstat, "diff_metrics": norm_diff_metrics, "touched_paths": norm_touched,
            "evidence": evidence_records, "health_waiver_request": validated_waiver,
        })
        self._record_closure_receipt(task, "review", b.get("receipt"), event_payload, norm_touched)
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

    _APPROVE_OPT_KEYS = (
        "session_id", "evidence_paths", "touched_paths", "model_id",
        "follow_ups", "follow_up_ids_out", "check_code_health",
        "approve_health_waiver", "receipt",
    )

    def _unpack_approve_args(self, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Tuple[str, str, Optional[str], Dict[str, Any]]:
        if args and isinstance(args[0], ApproveReviewRequest):
            req = args[0]
            if len(args) > 1 or kwargs:
                raise TypeError("Unexpected argument(s) with ApproveReviewRequest")
            opts: Dict[str, Any] = {
                "evidence_paths": req.evidence_paths or None, "touched_paths": None, "model_id": req.model,
                "follow_ups": None, "follow_up_ids_out": None, "check_code_health": False,
                "approve_health_waiver": bool(req.approve_health_waiver),
                "raw_receipt": ClosureReceipt(summary=req.note, evidence_paths=req.evidence_paths) if req.note else None,
                "session_id": None,
            }
            return req.task_id, req.verifier, None, opts
        all_names = ("task_id", "verifier", *self._APPROVE_OPT_KEYS)
        bound = dict(zip(all_names, args))
        for k, v in kwargs.items():
            if k in bound:
                raise TypeError(f"Multiple values for argument '{k}'")
            bound[k] = v
        bad = set(bound) - set(all_names)
        if bad:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(bad))}")
        if "task_id" not in bound or "verifier" not in bound:
            raise TypeError("approve_review requires 'task_id' and 'verifier'")
        opts = {
            "evidence_paths": bound.get("evidence_paths"), "touched_paths": bound.get("touched_paths"),
            "model_id": bound.get("model_id"), "follow_ups": bound.get("follow_ups"),
            "follow_up_ids_out": bound.get("follow_up_ids_out"),
            "check_code_health": bool(bound.get("check_code_health", False)),
            "approve_health_waiver": bool(bound.get("approve_health_waiver", False)),
            "raw_receipt": bound.get("receipt"), "session_id": bound.get("session_id"),
        }
        return bound["task_id"], bound["verifier"], bound.get("session_id"), opts

    def approve_review(self, *args: Any, **kwargs: Any) -> Tuple[bool, str]:
        """Approve a task in review and transition it to done with independent verifier enforcement."""
        task_id, verifier, session_id, opts = self._unpack_approve_args(args, kwargs)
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
        cas_spec = {
            "sql": (
                "UPDATE tasks SET status = 'done', lease_until = NULL, version = version + 1, "
                "updated_at = ? WHERE id = ? AND status = 'review' AND version = ?" + self._NO_OPEN_CHILDREN_SQL
            ),
            "params": (now, task_id, version),
            "fail_msg": f"Concurrent modification detected on task '{task_id}' (expected version {version})",
        }
        audit_spec = {
            "event_agent": parsed["verifier"], "audit_agent": parsed["verifier"].replace("\r", " ").replace("\n", " "),
            "verification_status": "verified", "event_payload": event_payload,
            "success_msg": "Task review approved and completed",
        }
        fu_spec = {"author": parsed["verifier"].strip(), "follow_ups": parsed["norm_follow_ups"], "ids_out": opts.get("follow_up_ids_out")}
        return self._commit_completion_tx(task, cas_spec, audit_spec, fu_spec, now)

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
                from stigmerig.safe_io import read_regular_nonlink_json

                adj = read_regular_nonlink_json(cache_path).get("adj") or {}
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
