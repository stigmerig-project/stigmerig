"""Red-First tests for TSK-V07-31 (TASK-1858) db.py facade decomposition."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig"


def _imports_stigmerig_db(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "stigmerig.db" or alias.name.startswith("stigmerig.db."):
                    hits.append(f"import {alias.name}:{node.lineno}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "stigmerig.db" or mod.startswith("stigmerig.db."):
                hits.append(f"from {mod}:{node.lineno}")
    return hits


def test_db_schema_and_db_tasks_modules_exist_and_expose_mixins() -> None:
    db_schema = importlib.import_module("stigmerig.db_schema")
    db_tasks = importlib.import_module("stigmerig.db_tasks")
    assert hasattr(db_schema, "_DBSchemaMixin")
    assert hasattr(db_tasks, "_DBTasksMixin")


def test_extracted_modules_have_zero_db_imports_including_lazy() -> None:
    for mod_name in ("db_schema.py", "db_tasks.py"):
        mod_path = SRC_DIR / mod_name
        assert mod_path.is_file(), f"Missing {mod_path}"
        assert _imports_stigmerig_db(mod_path) == []


def test_db_facade_inherits_mixins_and_drops_below_2000_loc() -> None:
    import stigmerig.db as db_mod
    import stigmerig.db_schema as db_schema
    import stigmerig.db_tasks as db_tasks

    assert issubclass(db_mod.StigmeRigDB, db_schema._DBSchemaMixin)
    assert issubclass(db_mod.StigmeRigDB, db_tasks._DBTasksMixin)
    db_loc = len((SRC_DIR / "db.py").read_text(encoding="utf-8").splitlines())
    assert db_loc < 2000, f"db.py still {db_loc} LOC; expected < 2000"


def test_db_monkeypatch_hooks_intercept_extracted_methods(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stigmerig.db as db_mod

    rig_dir = tmp_path / ".stigmerig"
    db = db_mod.StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)

    monkeypatch.setattr(db_mod, "utc_now_iso", lambda: "2026-12-20T00:00:00Z")
    task = db.create_task("TSK-HOOK-01", "Hook test")
    assert task["created_at"] == "2026-12-20T00:00:00Z"

    calls: list[Path] = []
    orig_link = db_mod._is_link_or_junction

    def _spy_link(p: Path) -> bool:
        calls.append(Path(p))
        return orig_link(p)

    monkeypatch.setattr(db_mod, "_is_link_or_junction", _spy_link)
    db.check_icm()
    assert calls, "check_icm should honor monkeypatched stigmerig.db._is_link_or_junction"


def test_db_schema_preserves_genesis_hash_trigger_ddl(tmp_path: Path) -> None:
    import stigmerig.db as db_mod

    schema_src = (SRC_DIR / "db_schema.py").read_text(encoding="utf-8")
    assert "verify_hash_chain" in schema_src
    assert "GENESIS_HASH" in schema_src

    db = db_mod.StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    with db.get_audit_conn() as conn:
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='verify_hash_chain'"
        ).fetchone()
    assert row is not None and db_mod.GENESIS_HASH in row[0]
