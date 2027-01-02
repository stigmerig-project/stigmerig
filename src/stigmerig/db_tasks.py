"""Task CRUD, validation, evidence, review-helper, and wave-seeding mixin for StigmeRigDB."""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json as _stdlib_json
import math
import os as _stdlib_os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.db_helpers import (
    SHA256_HEX_PATTERN, TASK_ID_PATTERN, VERIFY_ONLY_ARCHETYPES, WORKFLOW_RAILS,
    _is_self_approval, _validate_diff_metrics, atomic_write_text as _dh_atomic_write_text,
    build_health_waiver_request, derive_seat, load_allowed_teams,
    load_require_distinct_model_family, resolve_model_id, validate_team_slug,
)
from stigmerig.rules import ClosureReceipt, TaskCompletionRequest, validate_closure_receipt
from stigmerig.safe_io import is_reparse_or_junction as _safe_is_link


def _db_attr(name: str, default: Any) -> Any:
    """Resolve optional monkeypatched attributes from stigmerig.db without importing it."""
    mod = sys.modules.get("stigmerig.db")
    return getattr(mod, name, default) if mod is not None else default


def _fallback_utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_iso() -> str:
    return str(_db_attr("utc_now_iso", _fallback_utc_now_iso)())


def _is_link(path: Path) -> bool:
    return bool(_db_attr("_is_link_or_junction", _safe_is_link)(path))


def _atomic_write(path: Path, text: str) -> None:
    _db_attr("_atomic_write_text", _dh_atomic_write_text)(path, text)


def _json_mod() -> Any:
    return _db_attr("json", _stdlib_json)


def _os_mod() -> Any:
    return _db_attr("os", _stdlib_os)


class _DBTasksMixin:
    """Non-status-mutating task CRUD, validation, evidence, follow-up, and wave methods."""

    rig_dir: Path
    tasks_dir: Path
    workspace_root: Optional[Path]
    _last_distinct_family_error: str

    _NO_OPEN_CHILDREN_SQL = (
        " AND NOT EXISTS (SELECT 1 FROM tasks c WHERE c.parent_id = tasks.id "
        "AND LOWER(TRIM(c.status)) NOT IN ('done', 'cancelled', 'canceled', 'archived'))"
    )

    def _validate_task_id(self, task_id: str) -> str:
        """Validate task identifier syntax preventing directory traversal."""
        if not isinstance(task_id, str) or not TASK_ID_PATTERN.fullmatch(task_id):
            raise ValueError(f"Invalid task_id '{task_id}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$")
        return task_id

    def get_task_file(self, task_id: str) -> Path:
        """Resolve task markdown file supporting flat and nested task layouts."""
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
        if "claimed_paths_json" not in cols:
            conn.execute("ALTER TABLE tasks ADD COLUMN claimed_paths_json TEXT;")

    @staticmethod
    def normalize_claimed_paths(raw_paths: Optional[Sequence[str]]) -> Optional[List[str]]:
        """Normalize optional advisory POSIX glob lease paths and deduplicate preserving order."""
        if raw_paths is None:
            return None
        out: List[str] = []
        seen: set[str] = set()
        for raw in raw_paths:
            norm = str(raw).strip().replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            if not norm or norm in seen:
                continue
            seen.add(norm)
            out.append(norm)
        return out or None

    @staticmethod
    def _globs_overlap(pat_a: str, pat_b: str) -> bool:
        """Return True if two normalized POSIX globs overlap."""
        a, b = pat_a.casefold(), pat_b.casefold()
        if a == b or fnmatch.fnmatchcase(a, b) or fnmatch.fnmatchcase(b, a):
            return True
        if any(ch in a for ch in "*?[") and any(ch in b for ch in "*?["):
            pa = [seg for seg in a.split("/") if seg]
            pb = [seg for seg in b.split("/") if seg]
            for sa, sb in zip(pa, pb):
                if any(ch in sa for ch in "*?[") or any(ch in sb for ch in "*?["):
                    return True
                if sa != sb:
                    return False
            return True
        return False

    @staticmethod
    def _parse_task_claimed_paths(task: Mapping[str, Any]) -> List[str]:
        raw = task.get("claimed_paths_json")
        if not raw or not isinstance(raw, str):
            return []
        try:
            parsed = _json_mod().loads(raw)
        except ValueError:
            return []
        if not isinstance(parsed, list):
            return []
        return [str(p).strip().replace("\\", "/").removeprefix("./") for p in parsed if str(p).strip()]

    def find_overlapping_claimed_paths(self, task_id: str, claimed_paths: Sequence[str]) -> List[str]:
        """Return non-blocking overlap warnings against active working sibling tasks."""
        norm_new = self.normalize_claimed_paths(claimed_paths) or []
        if not norm_new:
            return []
        warnings: List[str] = []
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
            cols = {c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()}
            if "claimed_paths_json" not in cols:
                return []
            rows = conn.execute(
                "SELECT id, claimed_by, claimed_paths_json FROM tasks "
                "WHERE status = 'working' AND id != ? AND claimed_paths_json IS NOT NULL",
                (task_id,),
            ).fetchall()
        for row in rows:
            existing = self._parse_task_claimed_paths(dict(row))
            if any(self._globs_overlap(n, e) for n in norm_new for e in existing):
                owner = row["claimed_by"] or "unknown"
                warnings.append(f"Overlap warning: active task {row['id']} (claimed_by={owner}) overlaps claimed paths")
        return warnings

    def _compute_scope_drift(self, task: Mapping[str, Any], touched_paths: Sequence[str]) -> Tuple[List[str], List[str]]:
        """Return (claimed_paths, drifted_paths) where drifted paths match no claimed glob."""
        claimed = self._parse_task_claimed_paths(task)
        if not claimed or not touched_paths:
            return claimed, []
        drifted: List[str] = []
        for raw in touched_paths:
            norm = str(raw).strip().replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            if not norm:
                continue
            cf = norm.casefold()
            if not any(fnmatch.fnmatchcase(cf, pat.casefold()) for pat in claimed):
                drifted.append(norm)
        return claimed, list(dict.fromkeys(drifted))

    def _load_claim_cfg_for_team(self, task: Mapping[str, Any]) -> Dict[str, Any]:
        self._enforce_allowed_team(str(task.get("team") or "default"))
        return self._load_rig_config()  # type: ignore[attr-defined]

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

    def _insert_created_task_row(
        self, conn: sqlite3.Connection, row_spec: Mapping[str, Any], tx_now: str,
    ) -> List[Tuple[str, str, str, str, str]]:
        """Insert a new task row and created event inside an active queue transaction."""
        task_id, title, parent_id, author, archetype = row_spec["task_id"], row_spec["title"], row_spec["parent_id"], row_spec["author"], row_spec["archetype"]
        self._ensure_tasks_team_column(conn)
        try:
            conn.execute(
                "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, claimed_by, lease_until, version, context_path, parent_id, tags, author, archetype, team) "
                "VALUES (?, ?, 'todo', ?, ?, ?, NULL, NULL, 0, ?, ?, ?, ?, ?, ?)",
                (task_id, title, row_spec["priority"], tx_now, tx_now, row_spec["context_path"], parent_id, row_spec["tags"], author, archetype, row_spec["team"]),
            )
        except sqlite3.IntegrityError as exc:
            if "tasks.id" in str(exc) or getattr(exc, "sqlite_errorname", "") == "SQLITE_CONSTRAINT_PRIMARYKEY":
                raise sqlite3.IntegrityError(f"Task '{task_id}' already exists") from exc
            raise
        json_mod = _json_mod()
        conn.execute("INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'created', ?, ?, ?)", (task_id, author or "system", json_mod.dumps({"title": title, "archetype": archetype}), tx_now))
        return [(task_id, "task_created", author or "system", "unverified", json_mod.dumps({"title": title, "parent_id": parent_id}))]

    @staticmethod
    def _format_scaffold_contract_section(contract_lines: Optional[Tuple[str, ...]]) -> str:
        if not contract_lines:
            return ""
        bullets = "\n".join(f"- {line}" for line in contract_lines)
        return f"\n## Execution Contract\n\n{bullets}\n"

    @staticmethod
    def _write_task_scaffold(
        task_file: Path, row_spec: Mapping[str, Any], now: str,
        contract_lines: Optional[Tuple[str, ...]] = None,
    ) -> None:
        if task_file.exists():
            return
        if _is_link(task_file) or _is_link(task_file.parent):
            raise ValueError(f"Refusing symlink or junction for task scaffold: {task_file}")
        task_file.parent.mkdir(parents=True, exist_ok=True)
        contract_sec = (
            f"\n## Execution Contract\n\n" + "\n".join(f"- {line}" for line in contract_lines) + "\n"
            if contract_lines
            else ""
        )
        scaffold = (
            f"# {row_spec['task_id']}: {row_spec['title']}\n\n"
            f"- **Parent**: {row_spec['parent_id'] or 'None'}\n"
            f"- **Archetype**: `{row_spec['archetype']}`\n"
            f"- **Tags**: {row_spec['tags'] or 'None'}\n"
            f"- **Author**: {row_spec['author'] or 'unknown'}\n"
            f"- **Created**: {now}\n"
            f"{contract_sec}\n"
            f"## Description\n\nAdd task details and acceptance criteria here.\n"
        )
        _atomic_write(task_file, scaffold)

    def create_task(
        self, task_id: str, title: str, parent_id: Optional[str] = None,
        tags: Optional[str] = None, author: Optional[str] = None, **opts: Any,
    ) -> Dict[str, Any]:
        """Create a new task record in SQLite and write its markdown scaffold."""
        archetype = opts.get("archetype", "diff_synthesizer")
        priority = opts.get("priority", 100)
        norm_team = self._validate_create_inputs(
            task_id, title,
            {"parent_id": parent_id, "tags": tags, "author": author, "archetype": archetype, "priority": priority, "team": opts.get("team", "default")},
        )
        self._ensure_queue_ready()  # type: ignore[attr-defined]
        self._ensure_audit_ready()  # type: ignore[attr-defined]
        now = _now_iso()
        task_file = self.get_task_file(task_id)
        tasks_root, resolved_file = self.tasks_dir.resolve(), task_file.resolve()
        if not resolved_file.is_relative_to(tasks_root):
            raise ValueError(f"Task file traversal detected: '{task_file}' escapes '{tasks_root}'")
        row_spec = {
            "task_id": task_id, "title": title, "parent_id": parent_id, "tags": tags,
            "author": author, "archetype": archetype, "priority": priority, "team": norm_team,
            "context_path": str(resolved_file.relative_to(self.rig_dir.parent.resolve())),
        }
        self._run_coupled_queue_audit_tx(lambda conn, tx_now: self._insert_created_task_row(conn, row_spec, tx_now), now=now)  # type: ignore[attr-defined]
        from stigmerig.db_templates import resolve_execution_contract

        contract_lines = resolve_execution_contract(self._load_rig_config().get("execution_contract"), for_scaffold=True)  # type: ignore[attr-defined]
        self._write_task_scaffold(task_file, row_spec, now, contract_lines=contract_lines)
        self.sync_board()  # type: ignore[attr-defined]
        return self.get_task(task_id, allow_personal=True) or {}

    @staticmethod
    def _is_private_scope_task_row(row: Mapping[str, Any]) -> bool:
        if str(row.get("team") or "").strip().lower() == "personal":
            return True
        raw_tags = row.get("tags")
        if not raw_tags:
            return False
        text = str(raw_tags).strip()
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return any(str(t).strip().lower() == "personal" for t in parsed)
            except json.JSONDecodeError:
                parsed = None
        return any(part.strip().lower() == "personal" for part in text.split(","))

    def get_task(self, task_id: str, *, allow_personal: bool = False) -> Optional[Dict[str, Any]]:
        """Fetch a single task by ID, hiding personal-queue tasks unless allow_personal=True."""
        self._ensure_queue_ready()  # type: ignore[attr-defined]
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                return None
            data = dict(row)
            if not allow_personal and self._is_private_scope_task_row(data):
                return None
            return data

    def list_tasks(
        self, status: Optional[str] = None, parent_id: Optional[str] = None,
        active_only: bool = False, team: Optional[str] = None,
        *, allow_personal: bool = False,
    ) -> List[Dict[str, Any]]:
        """List tasks matching optional filters, excluding personal-queue tasks by default."""
        self._ensure_queue_ready()  # type: ignore[attr-defined]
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
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
            if norm_team is not None:
                cols = {c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()}
                if "team" in cols:
                    query += " AND team = ?"
                    params.append(norm_team)
                elif norm_team != "default":
                    return []
            query += " ORDER BY priority ASC, created_at ASC, id ASC"
            rows = [dict(row) for row in conn.execute(query, params).fetchall()]
        if allow_personal:
            return rows
        return [row for row in rows if not self._is_private_scope_task_row(row)]

    def _validate_claim_inputs(
        self, task_id: str, agent: str, ttl_seconds: Any, ignore_backpressure: Any,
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
        self, task_id: str, task: Mapping[str, Any], agent: str,
        times: Tuple[str, str], ignore_backpressure: bool,
    ) -> Optional[Tuple[str, Tuple[Any, ...]]]:
        now_str, lease_until_str = times
        status = task.get("status")
        if status not in ("todo", "working"):
            return None
        max_pending = self._load_claim_cfg_for_team(task)["max_pending_review"]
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

    @staticmethod
    def _assert_no_link_ancestors(cand: Path, abs_cand: Path, strict_ws_ancs: set[Path], raw_path: Any) -> None:
        link_parents = (*cand.parents, *abs_cand.parents)
        if _is_link(cand) or _is_link(abs_cand) or any(_is_link(a) for a in link_parents if a not in strict_ws_ancs):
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
        cls, raw_path: Any, allowed_root: Path, strict_ws_ancs: set[Path], ws_ancs: set[Path],
    ) -> Tuple[Path, Path, List[Path]]:
        if not isinstance(raw_path, (str, Path)):
            raise ValueError(f"Invalid evidence path: {raw_path!r}")
        raw_str = str(raw_path)
        if not raw_str.strip() or not raw_str.isprintable():
            raise ValueError(f"Invalid evidence path: {raw_path!r}")
        p = Path(raw_str)
        cand = p if p.is_absolute() else (allowed_root / p)
        cls._assert_no_link_ancestors(cand, Path(_os_mod().path.abspath(str(cand))), strict_ws_ancs, raw_path)
        try:
            resolved = cand.resolve()
            anc_res = cls._resolve_candidate_ancestors(cand, ws_ancs)
        except OSError as exc:
            raise ValueError(f"Invalid evidence path: {raw_path!r}") from exc
        if resolved == allowed_root or not resolved.is_relative_to(allowed_root) or any(not r.is_relative_to(allowed_root) for r in anc_res):
            raise ValueError(f"Evidence path escapes allowed root: {raw_path}")
        if _is_link(resolved) or any(_is_link(a) for a in resolved.parents if a not in ws_ancs):
            raise ValueError(f"Evidence path must not be or traverse a symlink or junction: {raw_path}")
        return p, resolved, anc_res

    @staticmethod
    def _check_evidence_deny_policy(
        raw_path: Any, p: Path, resolved: Path, anc_res: Sequence[Path], roots: Tuple[Path, Path],
    ) -> Path:
        from stigmerig.safe_io import has_sentinel_ancestor

        allowed_root, rig_resolved = roots
        rel = resolved.relative_to(allowed_root)
        sub_ancs = [r for r in anc_res if r != allowed_root and r.is_relative_to(allowed_root)]
        check_parts = (*(pt for c in (resolved, *sub_ancs) for pt in c.relative_to(allowed_root).parts), *(() if p.is_absolute() else p.parts))
        norm_parts = [part.rstrip(". ").lower() for part in check_parts]
        name_lower = resolved.name.rstrip(". ").lower()
        denied = (
            any(d in norm_parts for d in (".stigmerig", ".git", ".worktrees"))
            or any(part == ".env" or part.startswith(".env.") for part in (*norm_parts, name_lower))
            or name_lower.startswith(("queue.db", "audit.db"))
        )
        sentinel = (
            any(part in ("restricted", "personal", "do_not_read_unless_requested.md") for part in norm_parts)
            or has_sentinel_ancestor(resolved, stop_root=allowed_root)
        )
        if sentinel:
            raise ValueError("Evidence path matches sentinel airgap policy: [REDACTED_SENTINEL_PATH]")
        if resolved.is_relative_to(rig_resolved) or any(r.is_relative_to(rig_resolved) for r in sub_ancs) or denied:
            raise ValueError(f"Evidence path matches denied pattern: {raw_path}")
        return rel

    @staticmethod
    def _stat_and_hash_evidence_file(
        raw_path: Any, resolved: Path, rel: Path, seen: Tuple[set[str], set[Tuple[int, int]]], case_fold: bool,
    ) -> Dict[str, Any]:
        seen_paths, seen_files = seen
        if not resolved.exists() or not resolved.is_file():
            raise FileNotFoundError(f"Evidence file not found: {raw_path}")
        st = resolved.stat()
        if st.st_size <= 0:
            raise ValueError(f"Evidence file must be non-empty: {raw_path}")
        os_mod = _os_mod()
        path_key = os_mod.path.normcase(str(resolved)).casefold() if case_fold else os_mod.path.normcase(str(resolved))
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

    def _validate_and_hash_evidence(self, evidence_paths: Sequence[str | Path]) -> List[Dict[str, Any]]:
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
        case_fold = _os_mod().path.normcase("A") == "a"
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
        sanitized = re.sub(r"[^A-Z0-9._-]", "", task_id.upper())[:56] or "TASK"
        return f"FU-{sanitized}-"

    @staticmethod
    def _validate_follow_ups(
        follow_ups: Optional[Sequence[str]], follow_up_ids_out: Optional[List[str]],
    ) -> Tuple[str, ...]:
        """Validate optional follow-up titles and output list upfront."""
        if follow_up_ids_out is not None and not isinstance(follow_up_ids_out, list):
            raise ValueError("follow_up_ids_out must be a list when provided")
        if follow_ups is None:
            return ()
        if isinstance(follow_ups, (str, bytes, bytearray, _os_mod().PathLike)) or not isinstance(follow_ups, (list, tuple)):
            raise ValueError("follow_ups must be a list or tuple of strings")
        if len(follow_ups) > 10:
            raise ValueError("follow_ups supports at most 10 items per completion")
        normalized: List[str] = []
        for item in follow_ups:
            if not isinstance(item, str) or any(c in item for c in ("\r", "\n", "\t", "\x00")) or not item.isprintable():
                raise ValueError("Each follow_up title must be a single-line printable string")
            stripped = item.strip()
            if not stripped or len(stripped) > 240:
                raise ValueError("Each follow_up title must have stripped length between 1 and 240 characters")
            normalized.append(stripped)
        return tuple(normalized)

    def _scan_existing_follow_ups(self, conn: sqlite3.Connection, prefix: str) -> Tuple[int, set[str]]:
        """Collect existing follow-up IDs and max numeric suffix from DB and tasks_dir."""
        like_pattern = prefix.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        suffix_re = re.compile(rf"^{re.escape(prefix)}(\d+)$")
        max_seq = 0
        existing_upper: set[str] = set()
        for row in conn.execute("SELECT id FROM tasks WHERE UPPER(id) LIKE ? ESCAPE '!'", (like_pattern,)).fetchall():
            cand_upper = str(row["id"]).upper()
            existing_upper.add(cand_upper)
            if match := suffix_re.fullmatch(cand_upper):
                max_seq = max(max_seq, int(match.group(1)))
        if self.tasks_dir.is_dir():
            for entry in self.tasks_dir.iterdir():
                name = entry.name
                stem = name[:-3] if name.lower().endswith(".md") else (name if (entry.is_dir() or _is_link(entry)) else "")
                if not stem:
                    continue
                cand_upper = stem.upper()
                existing_upper.add(cand_upper)
                if match := suffix_re.fullmatch(cand_upper):
                    max_seq = max(max_seq, int(match.group(1)))
        return max_seq, existing_upper

    def _insert_single_follow_up_row(
        self, conn: sqlite3.Connection, fu_spec: Mapping[str, Any], roots: Tuple[Path, Path],
    ) -> Path:
        """Validate path boundaries and insert one follow-up row + created event."""
        fu_id, fu_title = fu_spec["fu_id"], fu_spec["fu_title"]
        tasks_root, rig_parent_root = roots
        self._validate_task_id(fu_id)
        fu_file = self.get_task_file(fu_id)
        if _is_link(self.tasks_dir) or _is_link(fu_file) or _is_link(fu_file.parent) or _is_link(self.tasks_dir / fu_id):
            raise ValueError(f"Refusing symlink or junction for follow-up task file: {fu_file}")
        resolved_file = fu_file.resolve()
        if not resolved_file.is_relative_to(tasks_root):
            raise ValueError(f"Task file traversal detected: '{fu_file}' escapes '{tasks_root}'")
        context_path = str(resolved_file.relative_to(rig_parent_root))
        conn.execute(
            "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, claimed_by, lease_until, "
            "version, context_path, parent_id, tags, author, archetype) "
            "VALUES (?, ?, 'todo', 100, ?, ?, NULL, NULL, 0, ?, NULL, 'follow-up', ?, 'diff_synthesizer')",
            (fu_id, fu_title, fu_spec["now"], fu_spec["now"], context_path, fu_spec["fu_author"]),
        )
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'created', ?, ?, ?)",
            (fu_id, fu_spec["fu_author"], _json_mod().dumps({"title": fu_title, **fu_spec["payload_base"]}), fu_spec["now"]),
        )
        return fu_file

    def _insert_follow_up_tasks(
        self, conn: sqlite3.Connection, *, origin_task_id: str, origin_parent_id: Optional[str],
        fu_author: str, follow_ups: Tuple[str, ...], now: str,
    ) -> List[Tuple[str, str, Path]]:
        """Allocate sequential FU-<ORIGIN>-NNN IDs and insert follow-up rows inside a write lock."""
        prefix = self._format_follow_up_prefix(origin_task_id)
        max_seq, existing_upper = self._scan_existing_follow_ups(conn, prefix)
        roots = (self.tasks_dir.resolve(), self.rig_dir.parent.resolve())
        payload_base = {"archetype": "diff_synthesizer", "origin_task_id": origin_task_id, "origin_parent_id": origin_parent_id}
        created: List[Tuple[str, str, Path]] = []
        seq = max_seq + 1
        for fu_title in follow_ups:
            while f"{prefix}{seq:03d}".upper() in existing_upper:
                seq += 1
            fu_id = f"{prefix}{seq:03d}"
            seq += 1
            existing_upper.add(fu_id.upper())
            fu_file = self._insert_single_follow_up_row(
                conn,
                {"fu_id": fu_id, "fu_title": fu_title, "fu_author": fu_author, "now": now, "payload_base": payload_base},
                roots,
            )
            created.append((fu_id, fu_title, fu_file))
        return created

    def _find_open_child_ids(self, conn: sqlite3.Connection, task_id: str) -> List[str]:
        """Return IDs of non-terminal child tasks using the caller's transaction connection."""
        rows = conn.execute(
            "SELECT id FROM tasks WHERE parent_id = ? "
            "AND LOWER(TRIM(status)) NOT IN ('done', 'cancelled', 'canceled', 'archived')",
            (task_id,),
        ).fetchall()
        return [str(r["id"]) for r in rows]

    def _precheck_completion_tx(
        self, conn: sqlite3.Connection, task: Mapping[str, Any], event_payload: Mapping[str, Any],
    ) -> Optional[str]:
        """Check open children and epic waiver limit inside the completion write lock."""
        task_id = str(task["id"])
        open_child_ids = self._find_open_child_ids(conn, task_id)
        if open_child_ids:
            return f"Cannot complete {task_id}: open child tasks remain ({', '.join(open_child_ids)})"
        if "health_waiver_approved" in event_payload:
            self._enforce_epic_waiver_limit(task, conn=conn)
        return None

    def _commit_completion_tx(
        self, task: Dict[str, Any], cas_spec: Mapping[str, Any], audit_spec: Mapping[str, Any],
        fu_spec: Mapping[str, Any], now: str,
    ) -> Tuple[bool, str]:
        """Execute CAS completion, optional follow-up inserts, scaffolds, and audit logs."""
        task_id, origin_parent_id = str(task["id"]), task.get("parent_id")
        created_fu_records: List[Tuple[str, str, Path]] = []
        tx_fail_msg = str(cas_spec["fail_msg"])
        event_payload: Dict[str, Any] = audit_spec["event_payload"]
        norm_follow_ups: Tuple[str, ...] = fu_spec["follow_ups"]

        def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[Tuple[str, str, str, str, str]]]:
            nonlocal tx_fail_msg
            if block_msg := self._precheck_completion_tx(conn, task, event_payload):
                tx_fail_msg = block_msg
                return None
            cur = conn.cursor()
            cur.execute(cas_spec["sql"], cas_spec["params"])
            if cur.rowcount != 1:
                return None
            if norm_follow_ups:
                created_fu_records.extend(self._insert_follow_up_tasks(
                    conn, origin_task_id=task_id, origin_parent_id=origin_parent_id,
                    fu_author=fu_spec["author"], follow_ups=norm_follow_ups, now=tx_now,
                ))
                if created_fu_ids := [fu_id for fu_id, _, _ in created_fu_records]:
                    event_payload["follow_up_ids"] = list(created_fu_ids)
            payload_json = _json_mod().dumps(event_payload)
            msg = str(audit_spec["success_msg"])
            stage_spec = ("Approved", msg) if "approved" in msg.lower() else None
            self._record_task_and_stage_event(conn, task_id, audit_spec["event_agent"], tx_now, ("completed", payload_json, stage_spec))  # type: ignore[attr-defined]
            return self._build_completion_audit_specs(
                task, (audit_spec["audit_agent"], audit_spec["verification_status"], payload_json, fu_spec["author"]),
                event_payload, created_fu_records,
            )

        ok, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=now)  # type: ignore[attr-defined]
        if not ok:
            return False, tx_fail_msg
        self._scaffold_follow_up_files(task_id, fu_spec["author"], now, created_fu_records)
        out_list = fu_spec["ids_out"]
        if out_list is not None and created_fu_records:
            out_list.extend(fu_id for fu_id, _, _ in created_fu_records)
        self.sync_board()  # type: ignore[attr-defined]
        return True, str(audit_spec["success_msg"])

    def _build_completion_audit_specs(
        self, task: Mapping[str, Any], audit_meta: Tuple[str, str, str, str],
        event_payload: Mapping[str, Any], created_fu_records: Sequence[Tuple[str, str, Path]],
    ) -> List[Tuple[str, str, str, str, str]]:
        """Assemble completion, optional health-waiver, and follow-up audit entries."""
        task_id, origin_parent_id = str(task["id"]), task.get("parent_id")
        audit_agent, verification_status, payload_json, fu_author = audit_meta
        json_mod = _json_mod()
        specs: List[Tuple[str, str, str, str, str]] = [(task_id, "task_completed", audit_agent, verification_status, payload_json)]
        if drifted := event_payload.get("scope_drift"):
            drift_payload = json_mod.dumps({"claimed_paths": self._parse_task_claimed_paths(task), "scope_drift": list(drifted)})
            specs.append((task_id, "task_scope_drift", audit_agent, "warn", drift_payload))
        if waiver_approved := event_payload.get("health_waiver_approved"):
            specs.append((task_id, "code_health_waiver_approved", audit_agent, verification_status, json_mod.dumps(waiver_approved)))
        fu_audit_author = fu_author.replace("\r", " ").replace("\n", " ").strip()
        for fu_id, fu_title, _ in created_fu_records:
            specs.append((fu_id, "task_created", fu_audit_author, "unverified", json_mod.dumps({"title": fu_title, "parent_id": None, "origin_task_id": task_id, "origin_parent_id": origin_parent_id})))
        return specs

    @staticmethod
    def _scaffold_follow_up_files(task_id: str, fu_author: str, now: str, created_fu_records: Sequence[Tuple[str, str, Path]]) -> None:
        """Create markdown scaffolds for newly spawned follow-up tasks."""
        for fu_id, fu_title, fu_file in created_fu_records:
            if not fu_file.exists() and not _is_link(fu_file):
                scaffold = f"# {fu_id}: {fu_title}\n\n- **Parent**: None\n- **Origin**: {task_id}\n- **Archetype**: `diff_synthesizer`\n- **Tags**: follow-up\n- **Author**: {fu_author}\n- **Created**: {now}\n\n## Description\n\nFollow-up task spawned from {task_id}.\n"
                _atomic_write(fu_file, scaffold)

    def _record_closure_receipt(
        self, task: Mapping[str, Any], status: str, receipt: Optional[ClosureReceipt],
        event_payload: Dict[str, Any], touched_paths: Sequence[str] = (),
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
            self._matches_intentional_friction(task, touched_paths)  # type: ignore[attr-defined]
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
        self, task_id: str, agent: str, verifier: Optional[str], opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        self._validate_task_id(task_id)
        if not isinstance(opts["allow_self_approval"], bool):
            raise ValueError("allow_self_approval must be a bool")
        if not isinstance(agent, str) or not agent.strip() or not agent.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("agent must be a non-empty printable string")
        clean_verifier = self._validate_verifier_and_session(verifier, opts["session_id"])
        norm_fu = self._validate_follow_ups(opts["follow_ups"], opts["follow_up_ids_out"])
        if norm_fu and (_is_link(self.tasks_dir) or (self.tasks_dir.exists() and not self.tasks_dir.is_dir())):
            raise ValueError(f"Invalid tasks directory (symlink or junction) for follow-ups: {self.tasks_dir}")
        return {
            "verifier": clean_verifier,
            "resolved_model": resolve_model_id(opts["model_id"]),
            "norm_touched": self._validate_touched_paths(opts["touched_paths"]),  # type: ignore[attr-defined]
            "norm_diff_metrics": _validate_diff_metrics(opts["diff_metrics"]),
            "norm_follow_ups": norm_fu,
        }

    def _check_complete_preconditions(
        self, task_id: str, agent: str, norm_follow_ups: Sequence[Any], now: str,
        evidence_paths: Optional[Sequence[Any]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[bool, str]]]:
        task = self.get_task(task_id)
        if not task:
            return None, (False, f"Task {task_id} not found")
        if task["status"] == "done":
            if evidence_paths:
                self._validate_and_hash_evidence(evidence_paths)
                return None, (False, f"Cannot attach evidence to '{task_id}': task is already completed")
            if norm_follow_ups:
                return None, (False, f"Cannot attach follow-up tasks to '{task_id}': task is already completed")
            return None, (True, f"Task {task_id} already completed")
        self._enforce_allowed_team(str(task.get("team") or "default"))
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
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

    def _requires_profile_security_evidence(self, task: Mapping[str, Any]) -> bool:
        from stigmerig.policy_tiers import resolve_policy_tier
        from stigmerig.safe_io import read_regular_nonlink_json

        rig_json = self.rig_dir / "rig.json"  # type: ignore[attr-defined]
        try:
            raw_cfg = read_regular_nonlink_json(rig_json) if rig_json.is_file() else {}
        except (OSError, ValueError):
            raw_cfg = {}
        if not isinstance(raw_cfg, dict) or resolve_policy_tier(raw_cfg) not in ("team", "enterprise"):
            return False
        tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
        return "security" in tags

    def _enforce_complete_gates(
        self, task: Mapping[str, Any], agent: str, verifier: Optional[str],
        parsed: Mapping[str, Any], opts: Mapping[str, Any],
    ) -> List[Dict[str, Any]]:
        task_id, norm_touched = str(task["id"]), parsed["norm_touched"]
        allow_self = bool(opts["allow_self_approval"])
        self._enforce_test_lock_if_active(task, norm_touched, agent, archetype_override=opts["archetype"])  # type: ignore[attr-defined]
        self._enforce_code_health_if_active(task, norm_touched, agent, check_code_health=bool(opts["check_code_health"]))  # type: ignore[attr-defined]
        friction = self._matches_intentional_friction(task, norm_touched)  # type: ignore[attr-defined]
        if allow_self and self._load_rig_config().get("allow_self_approval") is False:  # type: ignore[attr-defined]
            raise PermissionError(f"Self-approval forbidden by rig policy (allow_self_approval=false) on task '{task_id}'.")
        if friction and allow_self:
            raise PermissionError(f"Self-approval forbidden by intentional friction gate on task '{task_id}'.")
        if not allow_self:
            if verifier is None:
                raise PermissionError("Independent --verifier is required unless --allow-self-approval is set.")
            if _is_self_approval(agent, verifier) or _is_self_approval(task.get("claimed_by"), verifier):
                raise PermissionError(f"Self-approval forbidden: verifier '{verifier}' matches agent '{agent}' or claimant '{task.get('claimed_by')}'.")
        ev_paths = opts["evidence_paths"]
        records = self._validate_and_hash_evidence(ev_paths) if ev_paths is not None else []
        if (friction or self._requires_profile_security_evidence(task)) and not records:
            raise ValueError(f"Intentional friction gate requires non-empty SHA-256 evidence on task '{task_id}'.")
        self._enforce_reference_evidence_gate(task, records, verifier=verifier, is_approve=False)
        return records

    @staticmethod
    def _is_human_verifier(verifier: Optional[str]) -> bool:
        if not isinstance(verifier, str):
            return False
        text = verifier.strip()
        return text.casefold().startswith("human:") and bool(text[6:].strip())

    def _task_requires_reference_evidence(self, task: Mapping[str, Any], ref_cfg: Mapping[str, Any]) -> bool:
        if not ref_cfg.get("enforce", False):
            return False
        req_tags = {str(t).strip().lower() for t in (ref_cfg.get("required_tags") or ()) if str(t).strip()}
        if not req_tags:
            return True
        task_tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
        return bool(task_tags & req_tags)

    def _check_reference_candidate(
        self, cand: Path, task_id: str, opts: Any,
        *, verifier: Optional[str], is_approve: bool,
    ) -> Optional[str]:
        from stigmerig.traps_references import verify_reference_digest

        res = verify_reference_digest(cand, options=opts)
        if not res.get("ok"):
            return "; ".join(res.get("errors") or ("invalid reference_digest.json",))
        if not res.get("requires_human_ack"):
            return None
        if not is_approve:
            raise PermissionError(
                f"OFFLINE_UNAVAILABLE reference_digest.json on '{task_id}' requires review + "
                "`stigmerig task approve --verifier human:<id>`."
            )
        if not self._is_human_verifier(verifier):
            raise PermissionError(
                f"OFFLINE_UNAVAILABLE reference_digest.json on '{task_id}' requires a `human:<id>` verifier."
            )
        return None

    def _enforce_reference_evidence_gate(
        self, task: Mapping[str, Any], evidence_records: Sequence[Mapping[str, Any]],
        *, verifier: Optional[str], is_approve: bool,
    ) -> None:
        from stigmerig.traps_references import ReferenceVerifyOptions

        ref_cfg = self._load_rig_config().get("reference_evidence", {})  # type: ignore[attr-defined]
        if not self._task_requires_reference_evidence(task, ref_cfg):
            return
        task_id = str(task["id"])
        allowed_root = self.workspace_root if self.workspace_root is not None else self.rig_dir.resolve().parent
        opts = ReferenceVerifyOptions(
            max_age_days=int(ref_cfg.get("ttl_days", 90)),
            strict_ttl=True,
            manifest_only=False,
            shared_cache_dir=ref_cfg.get("shared_cache_dir"),
            stop_root=allowed_root,
        )
        candidates = [
            allowed_root / str(rec["path"])
            for rec in evidence_records
            if str(rec.get("path") or "").lower().endswith("reference_digest.json")
        ]
        if not candidates:
            raise ValueError(f"Reference evidence gate requires a passing reference_digest.json on task '{task_id}'.")
        last_err = ""
        for cand in candidates:
            err = self._check_reference_candidate(cand, task_id, opts, verifier=verifier, is_approve=is_approve)
            if err is None:
                return
            last_err = err
        raise ValueError(f"reference_digest.json verification failed on task '{task_id}': {last_err}")

    def _build_complete_payload(
        self, task: Mapping[str, Any], agent: str, parsed: Mapping[str, Any],
        evidence_records: List[Dict[str, Any]], opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        resolved_model = parsed["resolved_model"] or self.resolve_task_model(task.get("archetype"))  # type: ignore[attr-defined]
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

    def _normalize_waiver_input(self, task: Mapping[str, Any], raw_waiver: Any) -> Optional[Dict[str, Any]]:
        """Validate health waiver payload against rig overshoot cap and epic limit."""
        if raw_waiver is None:
            return None
        max_pct = int(self._load_rig_config().get("max_health_waiver_overshoot_pct", 25))  # type: ignore[attr-defined]
        if not isinstance(raw_waiver, Mapping):
            raise ValueError("health_waiver must be a mapping")
        waiver = build_health_waiver_request(
            str(raw_waiver.get("target") or ""), str(raw_waiver.get("reason") or ""),
            str(raw_waiver.get("payback_title") or ""), max_overshoot_pct=max_pct,
        )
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
        json_mod = _json_mod()
        for row in rows:
            try:
                payload = json_mod.loads(row["payload"] or "{}")
            except ValueError:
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
        with self.get_queue_conn() as local_conn:  # type: ignore[attr-defined]
            self._enforce_epic_waiver_limit(task, conn=local_conn)

    @staticmethod
    def _extract_valid_evidence(raw_ev: Any) -> List[Dict[str, Any]]:
        """Filter valid SHA-256 evidence records from a review payload list."""
        if not isinstance(raw_ev, list):
            return []
        return [
            it for it in raw_ev
            if isinstance(it, dict) and isinstance(it.get("path"), str)
            and isinstance(it.get("sha256"), str) and SHA256_HEX_PATTERN.fullmatch(it["sha256"])
        ]

    def _merge_review_submitted_fields(self, state: Dict[str, Any], parsed: Dict[str, Any], seen: Dict[str, bool]) -> None:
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
                    state["touched"] = list(self._validate_touched_paths(parsed["touched_paths"]))  # type: ignore[attr-defined]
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
        eff_model = resolved_model if resolved_model is not None else self.resolve_task_model(derive_seat(verifier))  # type: ignore[attr-defined]
        return self._check_distinct_family_gate(history["author_models"], eff_model)

    def _check_distinct_family_gate(self, author_models: Any, verifier_model: Optional[str]) -> bool:
        """Enforce opt-in require_distinct_model_family policy from rig.json."""
        self._last_distinct_family_error = ""
        if self._has_rig_instance_link():  # type: ignore[attr-defined]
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
        json_mod = _json_mod()
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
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
                parsed = json_mod.loads(row["payload"]) if row["payload"] else None
            except ValueError:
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
        self, agent: str, summary: str, verification_cmd: Optional[str], diffstat: Optional[str], session_id: Optional[str],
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
    def _build_review_event_payload(summary: str, task: Mapping[str, Any], agent: str, meta: Mapping[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"summary": summary.strip(), "implementer": task.get("claimed_by") or agent, "seat": derive_seat(agent), "session_id": meta["session_id"]}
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

    def _validate_approve_inputs(
        self, task_id: str, verifier: str, session_id: Optional[str], opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        self._validate_task_id(task_id)
        if not isinstance(verifier, str) or not verifier.strip() or not verifier.replace("\r", " ").replace("\n", " ").isprintable():
            raise ValueError("verifier must be a non-empty printable string")
        self._validate_printable_field(session_id, "session_id", allow_ws=False)
        norm_fu = self._validate_follow_ups(opts["follow_ups"], opts["follow_up_ids_out"])
        if norm_fu and (_is_link(self.tasks_dir) or (self.tasks_dir.exists() and not self.tasks_dir.is_dir())):
            raise ValueError(f"Invalid tasks directory (symlink or junction) for follow-ups: {self.tasks_dir}")
        return {"verifier": verifier.strip(), "resolved_model": resolve_model_id(opts["model_id"]), "norm_touched": self._validate_touched_paths(opts["touched_paths"]), "norm_follow_ups": norm_fu}  # type: ignore[attr-defined]

    def _check_approve_preconditions(
        self, task_id: str, norm_follow_ups: Sequence[Any],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[bool, str]]]:
        task = self.get_task(task_id)
        if not task:
            return None, (False, f"Task {task_id} not found")
        if task["status"] == "done":
            if norm_follow_ups:
                return None, (False, f"Cannot attach follow-up tasks to '{task_id}': task is already completed")
            return None, (True, f"Task {task_id} already completed")
        self._enforce_allowed_team(str(task.get("team") or "default"))
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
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
        self, task: Mapping[str, Any], history: Mapping[str, Any], parsed: Dict[str, Any], opts: Mapping[str, Any],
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
                norm_fu = list(self._validate_follow_ups([payback, *norm_fu], opts["follow_up_ids_out"]))
        elif approve_waiver:
            raise ValueError(f"Cannot pass --approve-health-waiver: task '{task_id}' has no health_waiver_request")
        parsed["norm_follow_ups"] = tuple(norm_fu)
        combined_touched = tuple(dict.fromkeys([*history["touched"], *parsed["norm_touched"]]))
        self._enforce_test_lock_if_active(task, combined_touched, verifier)  # type: ignore[attr-defined]
        self._enforce_code_health_if_active(task, combined_touched, verifier, check_code_health=bool(opts["check_code_health"]), health_waiver=pending_waiver)  # type: ignore[attr-defined]
        ev_paths = opts["evidence_paths"]
        evidence_records = self._validate_and_hash_evidence(ev_paths) if ev_paths is not None else history["evidence"]
        if (self._matches_intentional_friction(task, combined_touched) or self._requires_profile_security_evidence(task)) and not evidence_records:  # type: ignore[attr-defined]
            raise ValueError(f"Intentional friction gate requires non-empty SHA-256 evidence on task '{task_id}'.")
        self._enforce_reference_evidence_gate(task, evidence_records, verifier=verifier, is_approve=True)
        return pending_waiver, combined_touched, evidence_records

    def _build_approve_payload(
        self, task: Mapping[str, Any], history: Mapping[str, Any], parsed: Mapping[str, Any],
        waiver_state: Tuple[Any, Tuple[str, ...], List[Dict[str, Any]]], opts: Mapping[str, Any],
    ) -> Dict[str, Any]:
        pending_waiver, combined_touched, evidence_records = waiver_state
        verifier, verifier_seat = parsed["verifier"], derive_seat(parsed["verifier"])
        resolved_model = parsed["resolved_model"] if parsed["resolved_model"] is not None else self.resolve_task_model(verifier_seat)  # type: ignore[attr-defined]
        payload: Dict[str, Any] = {"verifier": verifier, "implementer": history["implementer"] or verifier, "seat": verifier_seat, "session_id": opts["session_id"]}
        for k, v in (("model_id", resolved_model), ("diff_metrics", history["diff_metrics"]), ("evidence", evidence_records or None), ("health_waiver_approved", pending_waiver)):
            if v is not None:
                payload[k] = v
        self._record_closure_receipt(task, "done", opts["raw_receipt"], payload, combined_touched)
        return payload

    def get_next_workflow_step(self, task_id: str) -> Dict[str, Any]:
        """Compute next workflow step under parent task or epic enforcing workflow rails."""
        self._ensure_queue_ready()  # type: ignore[attr-defined]
        task = self.get_task(task_id)
        if not task or not task.get("parent_id"):
            return {}
        parent_id = task["parent_id"]
        current_arch = (task.get("archetype") or "").strip()
        with self.get_queue_conn() as conn:  # type: ignore[attr-defined]
            todo_siblings = self._fetch_todo_siblings_ordered(conn, parent_id, task_id)
        if not todo_siblings:
            return {}
        preferred = list(WORKFLOW_RAILS[WORKFLOW_RAILS.index(current_arch) + 1:]) if current_arch in WORKFLOW_RAILS else list(WORKFLOW_RAILS)
        selected = next((s for arch in preferred for s in todo_siblings if s.get("archetype") == arch), todo_siblings[0])
        return {"task_id": selected["id"], "title": selected["title"], "archetype": selected.get("archetype"), "priority": selected.get("priority", 100), "parent_id": parent_id}

    @staticmethod
    def _fetch_todo_siblings_ordered(conn: sqlite3.Connection, parent_id: str, task_id: str) -> List[Dict[str, Any]]:
        """Fetch ordered pending sibling tasks from SQLite for next-step routing."""
        rows = conn.execute(
            "SELECT * FROM tasks WHERE parent_id = ? AND id != ? AND status = 'todo' "
            "ORDER BY COALESCE(priority, 100), created_at, id",
            (parent_id, task_id),
        ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _assert_transition_allowed(task: Mapping[str, Any], task_id: str, agent: str, now: str) -> None:
        """Reject terminal-status mutations and non-owner active-lease overwrites."""
        status = str(task.get("status") or "")
        if status in ("done", "cancelled", "canceled", "archived"):
            raise PermissionError(f"Cannot transition task '{task_id}' in terminal status '{status}'.")
        claimed_by, lease_until = task.get("claimed_by"), task.get("lease_until")
        if (
            status == "working" and claimed_by is not None and str(claimed_by).strip() != ""
            and claimed_by != agent and (lease_until is None or not str(lease_until).strip() or lease_until >= now)
        ):
            raise PermissionError(f"Task '{task_id}' is actively leased by '{claimed_by}'; '{agent}' cannot transition it.")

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

    def _prepare_wave_task_specs(self, specs: Sequence[Mapping[str, Any]], author: str) -> List[Dict[str, Any]]:
        """Validate normalized task specs and author string."""
        if not isinstance(author, str) or not author.strip() or not author.isprintable():
            raise ValueError("Invalid author: must be a non-empty printable string")
        return [self._validate_single_wave_spec(spec) for spec in specs]

    def _check_wave_seed_capacity(
        self, conn: sqlite3.Connection, epic_id: str, requested: int, max_wave_tasks: int,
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
        self, conn: sqlite3.Connection, meta: Tuple[str, str, Optional[str], str],
        spec: Mapping[str, Any], tx_now: str,
    ) -> Tuple[str, str, Dict[str, Any]]:
        """Resolve context path, insert task + created event row, and return (tid, ctx_p, row)."""
        tid, epic_id, merged_tags, author = meta
        self._validate_task_id(tid)
        task_file = self.get_task_file(tid)
        tasks_root, resolved_file = self.tasks_dir.resolve(), task_file.resolve()
        if not resolved_file.is_relative_to(tasks_root):
            raise ValueError(f"Task file traversal detected: '{task_file}' escapes '{tasks_root}'")
        context_path = str(resolved_file.relative_to(self.rig_dir.parent.resolve()))
        conn.execute(
            "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, claimed_by, lease_until, version, context_path, parent_id, tags, author, archetype) "
            "VALUES (?, ?, 'todo', ?, ?, ?, NULL, NULL, 0, ?, ?, ?, ?, ?)",
            (tid, spec["title"], spec["priority"], tx_now, tx_now, context_path, epic_id, merged_tags, author, spec["archetype"]),
        )
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'created', ?, ?, ?)",
            (tid, author or "system", _json_mod().dumps({"title": spec["title"], "archetype": spec["archetype"]}), tx_now),
        )
        return tid, context_path, {"id": tid, "title": spec["title"], "parent_id": epic_id, "tags": merged_tags, "author": author, "archetype": spec["archetype"], "priority": spec["priority"], "created_at": tx_now}

    def seed_epic_wave(
        self, *, epic_id: str, specs: Sequence[Mapping[str, Any]],
        author: str = "stigmerig", max_wave_tasks: int = 5,
    ) -> Dict[str, Any]:
        """Atomically verify epic children, allocate TSK-NNN IDs, and seed a wave."""
        self._validate_task_id(epic_id)
        cleaned = self._prepare_wave_task_specs(specs, author)
        self._ensure_queue_ready()  # type: ignore[attr-defined]
        self._ensure_audit_ready()  # type: ignore[attr-defined]
        err_result: Optional[Dict[str, Any]] = None
        seeded_meta: List[Tuple[str, str, Dict[str, Any]]] = []
        json_mod = _json_mod()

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
                audit_specs.append((tid, "task_created", author or "system", "unverified", json_mod.dumps({"title": spec["title"], "parent_id": epic_id})))
            return audit_specs

        ok, _ = self._run_coupled_queue_audit_tx(_queue_fn, now=_now_iso())  # type: ignore[attr-defined]
        if not ok:
            return err_result or {"ok": False, "error": "Wave seed transaction aborted"}
        from stigmerig.db_templates import resolve_execution_contract

        contract_lines = resolve_execution_contract(self._load_rig_config().get("execution_contract"), for_scaffold=True)  # type: ignore[attr-defined]
        contract_sec = self._format_scaffold_contract_section(contract_lines)
        for tid, _, meta in seeded_meta:
            t_file = self.get_task_file(tid)
            if not t_file.exists() and not _is_link(t_file):
                scaffold = f"# {tid}: {meta['title']}\n\n- **Parent**: {epic_id}\n- **Archetype**: `{meta['archetype']}`\n- **Tags**: {meta['tags'] or 'None'}\n- **Author**: {author or 'unknown'}\n- **Created**: {meta['created_at']}\n{contract_sec}\n## Description\n\nAdd task details and acceptance criteria here.\n"
                _atomic_write(t_file, scaffold)
        self.sync_board()  # type: ignore[attr-defined]
        return {"ok": True, "epic_id": epic_id, "seeded_count": len(seeded_meta), "tasks": [self.get_task(tid) or m for tid, _, m in seeded_meta]}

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
        rework_rounds = self._validate_rework_rounds({"rework_rounds": bound["rework_rounds"]} if "rework_rounds" in bound else {})  # type: ignore[attr-defined]
        opts = {k: bound.get(k, False if k in ("allow_self_approval", "check_code_health") else None) for k in self._COMPLETE_OPT_KEYS}
        opts["rework_rounds"] = rework_rounds
        return task_id, agent, verifier, opts
