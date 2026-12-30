"""Hermetic Core-4 polyglot tests for stigmerig health, topology, CLI, and wave gates."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

import stigmerig.cli as cli
from stigmerig.db import StigmeRigDB
from stigmerig.health import (
    CODE_HEALTH_EXTENSIONS,
    audit_git_diff,
    find_cross_module_clones,
    measure_units,
)
from stigmerig.topology import (
    build_polyglot_topology,
    compute_topology_metrics,
    get_module_blast_radius,
)
from stigmerig.wave import WaveRunner, WorktreeManager


_BARE_GIT_TMPL_DIR: tempfile.TemporaryDirectory[str] | None = None
_BARE_GIT_TMPL_PATH: Path | None = None


def _get_bare_git_template() -> Path:
    global _BARE_GIT_TMPL_DIR, _BARE_GIT_TMPL_PATH
    if _BARE_GIT_TMPL_PATH is None or not _BARE_GIT_TMPL_PATH.exists():
        _BARE_GIT_TMPL_DIR = tempfile.TemporaryDirectory()
        tmpl = Path(_BARE_GIT_TMPL_DIR.name) / "bare_git"
        tmpl.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-b", "main"], cwd=str(tmpl), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(tmpl), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmpl), check=True, capture_output=True)
        _BARE_GIT_TMPL_PATH = tmpl
    return _BARE_GIT_TMPL_PATH


def _git_init_commit(repo_dir: Path, files: dict[str, str], message: str = "init") -> None:
    """Create a hermetic git repo commit for diff ratchet and WaveRunner tests."""
    if not (repo_dir / ".git").exists():
        tmpl = _get_bare_git_template()
        if repo_dir.exists():
            shutil.copytree(tmpl / ".git", repo_dir / ".git", symlinks=True)
        else:
            shutil.copytree(tmpl, repo_dir, symlinks=True)
    for rel, body in files.items():
        fpath = repo_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", message], cwd=str(repo_dir), check=True, capture_output=True)


class TestPolyglotHealthAndTopology(unittest.TestCase):
    """Verify Core-4 measurement, clone detection, diff ratchets, topology, CLI, and gates."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_measure_units_core4_languages(self) -> None:
        py_src = textwrap.dedent(
            """
            class Svc:
                def run(self, cls_arg, flag=False):
                    if flag and cls_arg > 0:
                        return cls_arg
                    return 0
            """
        )
        py_units = measure_units("svc.py", py_src)
        self.assertEqual(len(py_units), 1)
        self.assertEqual(py_units[0]["name"], "Svc.run")
        self.assertEqual(py_units[0]["params"], 2)
        self.assertEqual(py_units[0]["cc"], 3)

        ts_src = textwrap.dedent(
            """
            // if (false) {}
            export function compute(a: number, b: number): number {
                const msg = "while (true) && || ?";
                if (a > 0 && b > 0) {
                    return a + b;
                }
                return 0;
            }
            """
        )
        ts_units = measure_units("calc.ts", ts_src)
        self.assertEqual(ts_units[0]["name"], "compute")
        self.assertEqual(ts_units[0]["params"], 2)
        self.assertEqual(ts_units[0]["cc"], 3)

        rs_src = textwrap.dedent(
            """
            pub fn process(&mut self, val: i32, limit: i32) -> i32 {
                if val > limit {
                    return limit;
                }
                val
            }
            #[cfg(test)]
            mod tests {
                fn helper_in_test() {
                    if true { println!("ignored"); }
                }
            }
            """
        )
        rs_units = measure_units("lib.rs", rs_src)
        self.assertEqual([u["name"] for u in rs_units], ["process"])
        self.assertEqual(rs_units[0]["params"], 2)
        self.assertEqual(rs_units[0]["cc"], 2)

        go_src = textwrap.dedent(
            """
            package store
            func (s *Store) Save(id string, retry bool) error {
                if retry || id == "" {
                    return nil
                }
                return nil
            }
            """
        )
        go_units = measure_units("store.go", go_src)
        self.assertEqual(go_units[0]["name"], "Save")
        self.assertEqual(go_units[0]["params"], 2)
        self.assertEqual(go_units[0]["cc"], 3)

    def test_cross_module_type2_clones_and_intra_file_allowance(self) -> None:
        body_tpl = "\n".join(
            f"    {v} = {i}" if i == 0 else f"    {v} = {v} + {i}"
            for i, v in enumerate(["x"] * 12)
        )
        file_a = self.tmp_dir / "mod_a.py"
        file_b = self.tmp_dir / "mod_b.py"
        body_b = "\n".join(
            f"    val = {i}" if i == 0 else f"    val = val + {i}"
            for i in range(12)
        )
        file_a.write_text(f"def f1(x):\n{body_tpl}\n    return x\n\ndef f2(x):\n{body_tpl}\n    return x\n", encoding="utf-8")
        intra_only = find_cross_module_clones([file_a], min_statements=12, include_intra_file=False)
        self.assertEqual(intra_only, [])

        file_b.write_text(f"def other(val):\n{body_b}\n    return val\n", encoding="utf-8")
        cross = find_cross_module_clones([file_a, file_b], min_statements=12)
        self.assertEqual(len(cross), 1)
        self.assertGreaterEqual(cross[0]["statement_count"], 12)

    def test_audit_git_diff_monotonic_ratchet_and_untracked_clones(self) -> None:
        legacy_fn = "def legacy_big(a):\n" + "\n".join(f"    if a == {i}: return {i}" for i in range(16)) + "\n    return 0\n"
        peer_body = "\n".join("    acc = acc + 1" for _ in range(12))
        repo = self.tmp_dir / "repo"
        _git_init_commit(
            repo,
            {
                "src/app.py": legacy_fn,
                "src/peer.py": f"def compute_peer(acc):\n{peer_body}\n    return acc\n",
            },
        )
        # Non-worsening edit to legacy oversized function passes
        (repo / "src" / "app.py").write_text(legacy_fn + "\n# harmless comment\n", encoding="utf-8")
        ok_res = audit_git_diff(repo)
        self.assertTrue(ok_res["ok"], ok_res)

        # Worsening edit breaches monotonic ratchet
        worsened = legacy_fn.replace("\n    return 0\n", "\n    if a == 99:\n        return 99\n    return 0\n")
        (repo / "src" / "app.py").write_text(worsened, encoding="utf-8")
        bad_res = audit_git_diff(repo)
        self.assertFalse(bad_res["ok"])
        self.assertTrue(any(v["metric"] == "cc" and v["unit"] == "legacy_big" for v in bad_res["violations"]))

        # Restore legacy_big and add untracked Type-2 clone
        (repo / "src" / "app.py").write_text(legacy_fn, encoding="utf-8")
        cloned_body = "\n".join("    item = item + 1" for _ in range(12))
        (repo / "src" / "copy_mod.py").write_text(
            f"def clone_fn(item):\n{cloned_body}\n    return item\n",
            encoding="utf-8",
        )
        clone_res = audit_git_diff(repo)
        self.assertFalse(clone_res["ok"])
        self.assertEqual(clone_res["cross_module_clones"], 1)
        self.assertTrue(any(v["metric"] == "clone" for v in clone_res["violations"]))

    def test_polyglot_topology_resolution_cycles_and_blast_radius(self) -> None:
        ws = self.tmp_dir / "poly"
        (ws / "pkg").mkdir(parents=True)
        (ws / "other").mkdir()
        (ws / "pkg" / "dup.py").write_text("VALUE = 1\n", encoding="utf-8")
        (ws / "other" / "dup.py").write_text("VALUE = 2\n", encoding="utf-8")
        (ws / "pkg" / "main.py").write_text(
            "import dup\ndef lazy():\n    import pkg.other_mod\n",
            encoding="utf-8",
        )
        (ws / "pkg" / "other_mod.py").write_text("def ok(): pass\n", encoding="utf-8")
        (ws / "ui.ts").write_text("import { helper } from './helper';\nexport const x = helper;\n", encoding="utf-8")
        (ws / "helper.ts").write_text("export const helper = 1;\n", encoding="utf-8")
        (ws / "go.mod").write_text("module example.com/app\n", encoding="utf-8")
        (ws / "cmd").mkdir()
        (ws / "core").mkdir()
        (ws / "cmd" / "main.go").write_text('package main\nimport "example.com/app/core"\nfunc main(){}\n', encoding="utf-8")
        (ws / "core" / "core.go").write_text("package core\nfunc Run(){}\n", encoding="utf-8")

        graph, _ = build_polyglot_topology(ws, include_lazy_imports=False)
        self.assertTrue(graph.has_edge("pkg/main.py", "pkg/dup.py"))
        self.assertFalse(graph.has_edge("pkg/main.py", "other/dup.py"))
        self.assertFalse(graph.has_edge("pkg/main.py", "pkg/other_mod.py"))
        self.assertTrue(graph.has_edge("ui.ts", "helper.ts"))
        self.assertTrue(graph.has_edge("cmd", "core"))
        self.assertEqual(get_module_blast_radius(graph, "core"), ["cmd"])
        metrics = compute_topology_metrics(graph)
        self.assertEqual(metrics["cycles"], [])
        self.assertEqual(metrics["component_independence"], 1.0)

    def test_cli_health_without_initialized_rig(self) -> None:
        repo = self.tmp_dir / "cli_repo"
        _git_init_commit(repo, {"a.py": "def ok(x):\n    return x\n", "b.py": "import a\n"})
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(["health", "topology", "--root", str(repo), "--fail-on-cycles", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["total_nodes"], 2)
        self.assertEqual(payload["total_edges"], 1)

    def test_db_and_waverunner_code_health_gates(self) -> None:
        repo = self.tmp_dir / "wave_repo"
        _git_init_commit(repo, {"app.py": "def ok():\n    return 1\n"})
        rig_dir = repo / ".stigmerig"
        db = StigmeRigDB(rig_dir=rig_dir)
        db.init_rig(scaffold_icm=True)
        cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
        cfg["enforce_code_health"] = True
        (rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")

        db.create_task("TSK-CH-1", "Check db gate")
        db.claim_task("TSK-CH-1", "AgentA")
        (repo / "bad.py").write_text("def many(a, b, c, d, e, f, g):\n    return a\n", encoding="utf-8")
        with self.assertRaises(PermissionError):
            db.complete_task("TSK-CH-1", agent="AgentA", verifier="VerifierB", touched_paths=["bad.py"])

        # WaveRunner blocks bad commit/merge and preserves worktree
        (repo / "bad.py").unlink()
        db.create_task("TSK-CH-2", "Check wave gate")

        def bad_action(wt: Path) -> bool:
            (wt / "bad_wt.py").write_text("def too_many(a, b, c, d, e, f, g):\n    return a\n", encoding="utf-8")
            return True

        runner = WaveRunner(db, WorktreeManager(repo))
        ok, msg = runner.run_task_in_worktree(
            "TSK-CH-2",
            agent="BuilderA",
            action_fn=bad_action,
            verifier="ReviewerB",
            check_code_health=True,
        )
        self.assertFalse(ok)
        self.assertIn("Code-health gate blocked", msg)
        self.assertTrue((repo / ".worktrees" / "TSK-CH-2").exists())

    def test_self_dogfood_health_and_topology_modules(self) -> None:
        pkg_dir = Path(__file__).resolve().parent.parent / "src" / "stigmerig"
        for mod_name in ("health.py", "topology.py"):
            units = measure_units(pkg_dir / mod_name)
            bad = [u for u in units if u["loc"] > 60 or u["cc"] > 15 or u["params"] > 6]
            self.assertEqual(bad, [], f"{mod_name} breached its own limits: {bad}")
        graph, _ = build_polyglot_topology(pkg_dir)
        metrics = compute_topology_metrics(graph)
        self.assertEqual(metrics["cycles"], [])
        lazy_graph, _ = build_polyglot_topology(pkg_dir, include_lazy_imports=True)
        lazy_metrics = compute_topology_metrics(lazy_graph)
        self.assertEqual(lazy_metrics["cycles"], [])
        self.assertGreater(len(CODE_HEALTH_EXTENSIONS), 8)

    def test_topology_orphans_exclusions_and_git_age_gate(self) -> None:
        repo = self.tmp_dir / "orphan_repo"
        _git_init_commit(
            repo,
            {
                "pyproject.toml": '[project.scripts]\nmytool = "pkg.entry:run"\n',
                "pkg/__init__.py": "",
                "pkg/__main__.py": "pass\n",
                "pkg/cli.py": "pass\n",
                "pkg/entry.py": "def run():\n    return 1\n",
                "pkg/script_guard.py": "if __name__ == '__main__':\n    pass\n",
                "pkg/used.py": "X = 1\n",
                "pkg/main.py": "import pkg.used\n",
                "pkg/dead_old.py": "OLD = 1\n",
            },
        )
        # Backdate dead_old.py commit to 2020 so git age >= 90 days; leave dead_new.py untracked (age_days=None).
        old_env = {**os.environ, "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z"}
        subprocess.run(["git", "commit", "--amend", "--no-edit", "--date=2020-01-01T00:00:00Z"], cwd=str(repo), env=old_env, check=True, capture_output=True)
        (repo / "pkg" / "dead_new.py").write_text("UNTRACKED = 1\n", encoding="utf-8")

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = cli.main(["health", "topology", "--root", str(repo), "--orphans", "--json"])
        self.assertEqual(rc, 0)
        orphans = {o["path"]: o for o in json.loads(out_buf.getvalue())["orphans"]}
        self.assertEqual(set(orphans.keys()), {"pkg/dead_new.py", "pkg/dead_old.py"})
        self.assertIsNone(orphans["pkg/dead_new.py"]["age_days"])
        self.assertGreaterEqual(orphans["pkg/dead_old.py"]["age_days"], 90)

        out_fail = io.StringIO()
        with redirect_stdout(out_fail):
            rc_fail = cli.main(["health", "topology", "--root", str(repo), "--fail-on-orphans", "--min-age-days", "90", "--json"])
        self.assertEqual(rc_fail, 1)
        self.assertFalse(json.loads(out_fail.getvalue())["ok"])

        # Subtree scan where caller imports via outer package prefix (`from outer.pkg.lib.helper import fn`)
        sub = repo / "outer" / "pkg"
        (sub / "lib").mkdir(parents=True)
        (sub / "lib" / "helper_mod.py").write_text("VAL = 42\n", encoding="utf-8")
        (sub / "runner.py").write_text("from outer.pkg.lib.helper_mod import VAL\nif __name__ == '__main__':\n    print(VAL)\n", encoding="utf-8")
        sub_graph, _ = build_polyglot_topology(sub)
        self.assertGreaterEqual(sub_graph.in_degree("lib/helper_mod.py"), 1)

    def _seed_co_change_repo(self, repo: Path) -> None:
        """Create separate hidden, static, sentinel, and bulk commits for co-change tests."""
        _git_init_commit(
            repo,
            {
                "secret/DO_NOT_READ_UNLESS_REQUESTED.md": "private\n",
                "secret/priv_a.py": "P = 1\n",
                "secret/priv_b.py": "Q = 1\n",
            },
            message="init sentinel",
        )
        for idx in range(1, 4):
            _git_init_commit(
                repo,
                {
                    "hidden_a.py": f"A = {idx}\n",
                    "hidden_b.py": f"B = {idx}\n",
                    "secret/priv_a.py": f"P = {idx}\n",
                    "secret/priv_b.py": f"Q = {idx}\n",
                },
                message=f"hidden co-commit {idx}",
            )
        for idx in range(1, 4):
            _git_init_commit(
                repo,
                {
                    "static_a.py": f"import static_b\nX = {idx}\n",
                    "static_b.py": f"S = {idx}\n",
                },
                message=f"static co-commit {idx}",
            )
        _git_init_commit(repo, {f"bulk_{i}.py": f"V = {i}\n" for i in range(25)}, message="bulk commit")

    def test_topology_co_change_hidden_first_bulk_skip_sentinel_and_fallback(self) -> None:
        from stigmerig.engine_router import is_native_slice_argv
        from stigmerig.topology import CoChangeConfig, find_co_change_pairs

        repo = self.tmp_dir / "co_change_repo"
        self._seed_co_change_repo(repo)
        cfg = CoChangeConfig(days=90, min_co_commits=3, min_coupling=0.5, max_files_per_commit=20, sentinel_files=("DO_NOT_READ_UNLESS_REQUESTED.md",))
        res = find_co_change_pairs(repo, graph=None, config=cfg)
        self.assertEqual(res["bulk_commits_skipped"], 1)
        self.assertEqual(res["hidden_pairs"], 1)
        self.assertEqual(len(res["pairs"]), 2)
        expected_keys = {"a", "b", "co_commits", "commits_a", "commits_b", "coupling", "has_static_edge"}
        self.assertEqual(set(res["pairs"][0].keys()), expected_keys)
        self.assertEqual((res["pairs"][0]["a"], res["pairs"][0]["b"], res["pairs"][0]["has_static_edge"]), ("hidden_a.py", "hidden_b.py", False))
        self.assertEqual(res["pairs"][0]["coupling"], 1.0)
        self.assertEqual((res["pairs"][1]["a"], res["pairs"][1]["b"], res["pairs"][1]["has_static_edge"]), ("static_a.py", "static_b.py", True))
        self.assertFalse(any("secret/" in p["a"] or "secret/" in p["b"] for p in res["pairs"]))

        out_plain = io.StringIO()
        with redirect_stdout(out_plain):
            self.assertEqual(cli.main(["health", "topology", "--root", str(repo), "--json"]), 0)
        self.assertNotIn("co_change", json.loads(out_plain.getvalue()))

        out_co = io.StringIO()
        with redirect_stdout(out_co):
            self.assertEqual(cli.main(["health", "topology", "--root", str(repo), "--co-change", "--json"]), 0)
        self.assertIn("co_change", json.loads(out_co.getvalue()))
        self.assertFalse(is_native_slice_argv(["health", "topology", "--co-change", "--json"]))


if __name__ == "__main__":
    unittest.main()
