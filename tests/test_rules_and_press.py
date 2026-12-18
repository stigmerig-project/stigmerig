"""Hermetic unit tests for stigmerig.rules, stigmerig.press, and gitops.compute_working_tree_digest."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import subprocess

import pytest

from stigmerig import gitops, press, rules


_FORBIDDEN_NET_MODULES = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
    }
)


def _collect_imported_roots(source_path: Path) -> set[str]:
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


def test_rules_and_press_have_zero_db_subprocess_or_network_imports() -> None:
    rules_src = Path(rules.__file__)
    press_src = Path(press.__file__)

    rules_imports = _collect_imported_roots(rules_src)
    press_imports = _collect_imported_roots(press_src)

    assert "sqlite3" not in rules_imports
    assert "subprocess" not in rules_imports
    assert not (rules_imports & _FORBIDDEN_NET_MODULES)
    assert "__import__" not in rules_src.read_text(encoding="utf-8")

    assert "sqlite3" not in press_imports
    assert "subprocess" not in press_imports
    assert not (press_imports & _FORBIDDEN_NET_MODULES)
    assert "__import__" not in press_src.read_text(encoding="utf-8")


def test_normalize_principal_variants_and_errors() -> None:
    assert rules.normalize_principal("alice") == "human:alice"
    assert rules.normalize_principal("platform/core", default_kind="team") == "team:platform/core"
    assert rules.normalize_principal("codex", default_kind="agent") == "agent:codex"
    assert rules.normalize_principal(" HUMAN : Alice ") == "human:Alice"
    assert rules.normalize_principal("Team:org/ops") == "team:org/ops"
    assert rules.normalize_principal("AGENT:worker-01") == "agent:worker-01"

    for bad_raw in ("", "   ", "\t\n", None, "bot:helper", ":alice", "human:", "team:   ", "unknown:x"):
        with pytest.raises(ValueError):
            rules.normalize_principal(bad_raw)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        rules.normalize_principal("alice", default_kind="bot")


def test_sanitize_repo_id_urls_fallbacks_and_overrides() -> None:
    assert rules.sanitize_repo_id("https://user:s3cr3t@github.com/AcmeOrg/my-repo.git", "fallback") == "AcmeOrg/my-repo"
    assert rules.sanitize_repo_id("https://github.com/AcmeOrg/my-repo/", "fallback") == "AcmeOrg/my-repo"
    assert rules.sanitize_repo_id("git@github.com:AcmeOrg/my-repo.git", "fallback") == "AcmeOrg/my-repo"
    assert rules.sanitize_repo_id("ssh://git@gitlab.com/group/sub/project.git", "fallback") == "sub/project"
    assert rules.sanitize_repo_id("https://example.com/solo.git", "fallback") == "solo"
    assert rules.sanitize_repo_id(None, "LocalDir") == "LocalDir"
    assert rules.sanitize_repo_id("", "") == "workspace"

    assert rules.sanitize_repo_id("https://github.com/a/b.git", "dir", override="  custom/repo  ") == "custom/repo"
    max_ok = "a" * 128
    assert rules.sanitize_repo_id(None, "dir", override=max_ok) == max_ok
    assert rules.sanitize_repo_id(None, "dir", override="   ") == "dir"

    for bad_ovr in ("x" * 129, "bad\nrepo", "bad\x00repo", "bad\x1brepo", "bad\trepo"):
        with pytest.raises(ValueError):
            rules.sanitize_repo_id("https://github.com/a/b.git", "dir", override=bad_ovr)


def test_parse_and_match_codeowners_precedence() -> None:
    content = """
    # Global fallback
    * @default-user

    # Line without owners should be ignored
    ignored-pattern

    src/** @org/platform # inline comment
    src/security/*.py sec@example.com @sec-lead
    """
    parsed = rules.parse_codeowners(content)
    assert parsed == (
        ("*", ("human:default-user",)),
        ("src/**", ("team:org/platform",)),
        ("src/security/*.py", ("human:sec@example.com", "human:sec-lead")),
    )

    assert rules.match_codeowners("docs/guide.md", parsed) == ("human:default-user",)
    assert rules.match_codeowners("src/core/engine.py", parsed) == ("team:org/platform",)
    assert rules.match_codeowners("src/security/auth.py", parsed) == (
        "human:sec@example.com",
        "human:sec-lead",
    )
    assert rules.match_codeowners("README.md", parsed[1:]) == ()


def test_validate_closure_receipt_routine_and_rejection_rules() -> None:
    routine = rules.validate_closure_receipt("done", rules.ClosureReceipt())
    assert routine.ok is True
    assert routine.schema_version == 1
    assert routine.normalized_tradeoffs == ()
    assert routine.closure_reason is None
    assert routine.error is None

    for reason in rules.CLOSURE_REASONS:
        res = rules.validate_closure_receipt("done", rules.ClosureReceipt(closure_reason=reason))
        assert res.ok is True
        assert res.closure_reason == reason

    bad_reason = rules.validate_closure_receipt("done", rules.ClosureReceipt(closure_reason="invalid_reason"))
    assert bad_reason.ok is False

    too_many = rules.validate_closure_receipt(
        "done",
        rules.ClosureReceipt(tradeoffs=("t1", "t2", "t3", "t4")),
    )
    assert too_many.ok is False

    bad_mapping = rules.validate_closure_receipt(
        "done",
        rules.ClosureReceipt(gate_receipt=["not-a-mapping"]),  # type: ignore[arg-type]
    )
    assert bad_mapping.ok is False

    for flag_key in ("secrets", "traps", "health_diff", "test_lock"):
        for bad_val in (1, 0, "true", None):
            bad_gate = rules.validate_closure_receipt(
                "done",
                rules.ClosureReceipt(gate_receipt={flag_key: bad_val}),
            )
            assert bad_gate.ok is False


def test_validate_closure_receipt_human_gated_requirements() -> None:
    for gated_status, gated_flag in (("done", True), ("human_hold", False)):
        no_sum = rules.validate_closure_receipt(
            gated_status,
            rules.ClosureReceipt(is_human_gated=gated_flag, tradeoffs=("none",), evidence_paths=("a.txt",)),
        )
        assert no_sum.ok is False

        no_tr = rules.validate_closure_receipt(
            gated_status,
            rules.ClosureReceipt(is_human_gated=gated_flag, summary="Done", tradeoffs=("  ",), evidence_paths=("a.txt",)),
        )
        assert no_tr.ok is False

        no_ev = rules.validate_closure_receipt(
            gated_status,
            rules.ClosureReceipt(is_human_gated=gated_flag, summary="Done", tradeoffs=("none",), evidence_paths=()),
        )
        assert no_ev.ok is False

        valid_gated = rules.validate_closure_receipt(
            gated_status,
            rules.ClosureReceipt(
                is_human_gated=gated_flag,
                summary="Verified release gate",
                tradeoffs=("kept legacy path",),
                closure_reason="no-follow-on",
                gate_receipt={"secrets": True, "traps": True, "health_diff": False, "test_lock": True},
                evidence_paths=("artifacts/report.json",),
            ),
        )
        assert valid_gated.ok is True
        assert valid_gated.schema_version == 1
        assert valid_gated.normalized_tradeoffs == ("kept legacy path",)


def test_classify_wait_state_transitions() -> None:
    assert rules.classify_wait_state("blocked", ["human-hold"]) == "waiting_human"
    assert rules.classify_wait_state("blocked", ["Human-Hold"]) == "waiting_human"
    assert rules.classify_wait_state("blocked", [], blocked_on_human=True) == "waiting_human"
    assert rules.classify_wait_state("blocked", [], prompt_waiting=True) == "waiting_human"
    assert rules.classify_wait_state("human_hold", []) == "waiting_human"
    assert rules.classify_wait_state("waiting_human", []) == "waiting_human"
    assert rules.classify_wait_state("blocked", ["ci-flake"]) == "stalled"
    assert rules.classify_wait_state("working", ["human-hold"]) == "working"
    assert rules.classify_wait_state("todo", []) == "todo"
    assert rules.classify_wait_state("", []) == "todo"


def test_evaluate_pushback_tripwires_all_signals_and_actions() -> None:
    clean = rules.evaluate_pushback_tripwires(rules.TripwireSignals(blast_radius_count=4))
    assert clean.schema_version == 1
    assert clean.triggered is False
    assert clean.tripwires == ()
    assert clean.recommended_action == "proceed"

    t_blast_count = rules.evaluate_pushback_tripwires(rules.TripwireSignals(blast_radius_count=5))
    assert t_blast_count.schema_version == 1
    assert t_blast_count.triggered is True
    assert t_blast_count.tripwires == ("blast_radius_jump",)
    assert t_blast_count.recommended_action == "confirm_or_park"

    t_blast_cycle = rules.evaluate_pushback_tripwires(rules.TripwireSignals(has_cycles=True))
    assert t_blast_cycle.tripwires == ("blast_radius_jump",)
    assert t_blast_cycle.recommended_action == "confirm_or_park"

    t_churn = rules.evaluate_pushback_tripwires(rules.TripwireSignals(recent_churn_files=("src/a.py",)))
    assert t_churn.tripwires == ("recent_churn_reversal",)
    assert t_churn.recommended_action == "confirm_or_park"

    t_contradict = rules.evaluate_pushback_tripwires(rules.TripwireSignals(contradicts_active_task=True))
    assert t_contradict.tripwires == ("recent_churn_reversal",)
    assert t_contradict.recommended_action == "confirm_or_park"

    t_friction = rules.evaluate_pushback_tripwires(rules.TripwireSignals(high_friction_without_checkpoint=True))
    assert t_friction.tripwires == ("uncheckpointed_high_friction",)
    assert t_friction.recommended_action == "checkpoint_first"

    t_subsys = rules.evaluate_pushback_tripwires(rules.TripwireSignals(new_subsystem=True))
    assert t_subsys.tripwires == ("new_subsystem_flag",)
    assert t_subsys.recommended_action == "shrink_scope"

    t_multi = rules.evaluate_pushback_tripwires(
        rules.TripwireSignals(blast_radius_count=6, contradicts_active_task=True)
    )
    assert t_multi.tripwires == ("blast_radius_jump", "recent_churn_reversal")
    assert t_multi.recommended_action == "shrink_scope"

    t_all = rules.evaluate_pushback_tripwires(
        rules.TripwireSignals(
            blast_radius_count=7,
            has_cycles=True,
            recent_churn_files=("a.py",),
            contradicts_active_task=True,
            high_friction_without_checkpoint=True,
            new_subsystem=True,
        )
    )
    assert t_all.schema_version == 1
    assert t_all.triggered is True
    assert t_all.tripwires == (
        "blast_radius_jump",
        "recent_churn_reversal",
        "uncheckpointed_high_friction",
        "new_subsystem_flag",
    )
    assert t_all.recommended_action == "checkpoint_first"


def _escalation_fixture() -> tuple[tuple[tuple[str, tuple[str, ...]], ...], dict[str, object], list[dict[str, object]]]:
    codeowners = rules.parse_codeowners("src/** @org/platform\n")
    base_policy: dict[str, object] = {
        "now_iso": "2026-02-01T00:00:00Z",
        "immutable_tags": ["security", "prod-secrets"],
        "immutable_globs": ["infra/iam/**"],
        "always_ask_globs": ["src/billing/**"],
        "team_members": {"team:org/platform": ["human:alice"]},
    }
    valid_precedent = [
        {
            "scope_glob": "src/**",
            "decision_class": "general",
            "disposition": "approve_and_delegate_scope",
            "principal": "human:alice",
            "created_at": "2026-01-01T00:00:00Z",
        }
    ]
    return codeowners, base_policy, valid_precedent


def test_resolve_escalation_band_immutable_fanin_and_always_ask() -> None:
    codeowners, base_policy, valid_precedent = _escalation_fixture()

    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", task_tags=("Security",), codeowners_rules=codeowners),
            base_policy,
            valid_precedent,
        )
        == "immutable_floor"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("infra/iam/policy.tf", codeowners_rules=codeowners),
            base_policy,
            valid_precedent,
        )
        == "immutable_floor"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", current_fan_in=5, codeowners_rules=codeowners),
            base_policy,
            valid_precedent,
        )
        == "delegated_auto"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", current_fan_in=6, codeowners_rules=codeowners),
            base_policy,
            valid_precedent,
        )
        == "ask_human"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/billing/charge.py", codeowners_rules=codeowners),
            base_policy,
            valid_precedent,
        )
        == "ask_human"
    )


def test_resolve_escalation_band_ttl_and_ratchet_up() -> None:
    codeowners, base_policy, valid_precedent = _escalation_fixture()

    just_before_expiry = {**base_policy, "now_iso": "2026-03-01T23:59:59Z"}
    at_exact_expiry = {**base_policy, "now_iso": "2026-03-02T00:00:00Z"}
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", codeowners_rules=codeowners),
            just_before_expiry,
            valid_precedent,
        )
        == "delegated_auto"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", codeowners_rules=codeowners),
            at_exact_expiry,
            valid_precedent,
        )
        == "ask_human"
    )

    for ratchet_disp in ("reject_always_ask", "rollback"):
        ratchet_precedents = [
            *valid_precedent,
            {
                "scope_glob": "src/**",
                "decision_class": "general",
                "disposition": ratchet_disp,
                "principal": "human:alice",
                "created_at": "2026-01-10T00:00:00Z",
            },
        ]
        assert (
            rules.resolve_escalation_band(
                rules.EscalationQuery("src/app.py", codeowners_rules=codeowners),
                base_policy,
                ratchet_precedents,
            )
            == "ask_human"
        )


def test_resolve_escalation_band_codeowners_team_membership() -> None:
    codeowners, base_policy, valid_precedent = _escalation_fixture()
    non_member_precedent = [{**valid_precedent[0], "principal": "human:bob"}]
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", codeowners_rules=codeowners),
            base_policy,
            non_member_precedent,
        )
        == "ask_human"
    )
    assert (
        rules.resolve_escalation_band(
            rules.EscalationQuery("src/app.py", codeowners_rules=()),
            base_policy,
            non_member_precedent,
        )
        == "delegated_auto"
    )


def test_build_post_digest_receipt_and_audit_hash() -> None:
    audit_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    post = press.build_post_digest(
        task={"id": "TSK-10", "parent_id": "EPIC-1", "title": "Harden rules", "status": "blocked", "tags": "human-hold"},
        events=[
            {"payload": '{"summary": "Initial draft", "tradeoffs": ["t0"]}'},
            {
                "payload": {
                    "summary": "Final summary",
                    "tradeoffs": ["pure stdlib", "strict bools", "ttl cap", "ignored-fourth"],
                    "closure_reason": "handed_off_to",
                    "gate_receipt": {"secrets": True, "traps": True},
                    "diff_metrics": {"files": 2},
                }
            },
        ],
        audit_hash=audit_hex,
        repo_id="acme/rig",
    )
    assert post["schema_version"] == 1
    assert post["tier"] == "post"
    assert post["repo_id"] == "acme/rig"
    assert post["wait_state"] == "waiting_human"
    assert post["summary"] == "Final summary"
    assert post["tradeoffs"] == ["pure stdlib", "strict bools", "ttl cap"]
    assert post["closure_reason"] == "handed_off_to"
    assert post["audit_hash"] == audit_hex
    assert f"Audit Hash: `{audit_hex[:16]}`" in post["markdown"]


def test_build_journal_and_front_page_digests_with_airgap() -> None:
    epic = {"id": "EPIC-1", "title": "Press Rollout", "status": "working", "tags": "epic"}
    children = [
        {"id": "TSK-1", "parent_id": "EPIC-1", "title": "Done child", "status": "done", "tags": ""},
        {"id": "FU-1", "parent_id": "EPIC-1", "title": "Open follow-up", "status": "review", "tags": ""},
        {"id": "FU-2", "parent_id": "EPIC-1", "title": "Closed follow-up", "status": "done", "tags": ""},
        {"id": "TSK-2", "parent_id": "EPIC-1", "title": "Waiting child", "status": "blocked", "tags": "human-hold"},
    ]
    events_by_task = {
        "TSK-1": [{"payload": {"summary": "Shipped module"}}],
        "FU-1": [{"payload": {"summary": "Awaiting review"}}],
    }
    friction = [
        {"task_id": "TSK-2", "note": "Needs human confirmation"},
        {"task_id": "OTHER-99", "note": "Unrelated friction"},
        {"task_id": "PRIV-1", "note": "Private friction"},
    ]
    journal = press.build_journal_digest(epic, children, events_by_task, friction, repo_id="acme/rig")
    assert journal["schema_version"] == 1
    assert journal["tier"] == "journal"
    assert journal["repo_id"] == "acme/rig"
    assert journal["counts"] == {"total": 4, "done": 2, "review": 1, "waiting_human": 1, "blocked": 1}
    assert journal["open_follow_ups"] == ["FU-1"]
    assert journal["friction_notes"] == [{"task_id": "TSK-2", "note": "Needs human confirmation"}]

    all_tasks = [
        epic,
        *children,
        {"id": "UNASS-1", "title": "Standalone", "status": "todo", "tags": ""},
        {"id": "PRIV-1", "parent_id": "EPIC-1", "title": "Secret Personal Task", "status": "blocked", "tags": "personal"},
    ]
    front = press.build_front_page_digest(
        tasks=all_tasks,
        events_by_task=events_by_task,
        friction_entries=friction,
        telemetry_summary={"audit_chain_ok": True},
        task_filter=lambda t: "personal" not in str(t.get("tags") or "").lower(),
        repo_id="acme/rig",
    )
    assert front["schema_version"] == 1
    assert front["tier"] == "front_page"
    assert front["repo_id"] == "acme/rig"
    assert front["headline_counts"] == {
        "visible_tasks": 6,
        "epics": 1,
        "needs_you": 2,
        "friction_count": 1,
        "audit_chain_ok": True,
    }
    assert front["needs_you_count"] == 2
    assert [p["task_id"] for p in front["unassigned_posts"]] == ["UNASS-1"]
    assert "PRIV-1" not in front["markdown"]
    assert "Secret Personal Task" not in front["markdown"]
    assert all(p["task_id"] != "PRIV-1" for j in front["journals"] for p in j["posts"])


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return res.stdout.strip()


def test_compute_working_tree_digest_unborn_committed_and_mutations(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")

    # Unborn repo returns empty head_sha and stable sha256 digest
    head0, dig0 = gitops.compute_working_tree_digest(repo)
    assert head0 == ""
    assert len(dig0) == 64
    assert gitops.compute_working_tree_digest(repo) == (head0, dig0)

    # Adding and modifying an untracked file changes digest on unborn repo
    untracked = repo / "scratch.txt"
    untracked.write_text("alpha", encoding="utf-8")
    head1, dig1 = gitops.compute_working_tree_digest(repo)
    assert head1 == ""
    assert dig1 != dig0

    untracked.write_text("alpha-beta", encoding="utf-8")
    st = untracked.stat()
    os.utime(untracked, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    head2, dig2 = gitops.compute_working_tree_digest(repo)
    assert head2 == ""
    assert dig2 != dig1

    # Committed HEAD produces non-empty head_sha and stable digest
    tracked = repo / "tracked.txt"
    tracked.write_text("v1\n", encoding="utf-8")
    untracked.unlink()
    _git(repo, "add", "tracked.txt")
    _git(repo, "-c", "user.name=Tester", "-c", "user.email=tester@example.com", "commit", "-m", "initial")

    head_c1, dig_c1 = gitops.compute_working_tree_digest(repo)
    assert len(head_c1) == 40
    assert len(dig_c1) == 64
    assert gitops.compute_working_tree_digest(repo) == (head_c1, dig_c1)

    # Modifying tracked file keeps head_sha unchanged and updates digest
    tracked.write_text("v2\n", encoding="utf-8")
    head_dirty, dig_dirty = gitops.compute_working_tree_digest(repo)
    assert head_dirty == head_c1
    assert dig_dirty != dig_c1

    # Restoring tracked file restores exact clean digest
    tracked.write_text("v1\n", encoding="utf-8")
    assert gitops.compute_working_tree_digest(repo) == (head_c1, dig_c1)

    # Adding then modifying an untracked file on committed repo mutates digest
    extra = repo / "notes.md"
    extra.write_text("one", encoding="utf-8")
    head_u1, dig_u1 = gitops.compute_working_tree_digest(repo)
    assert head_u1 == head_c1
    assert dig_u1 != dig_c1

    extra.write_text("one-two", encoding="utf-8")
    st_extra = extra.stat()
    os.utime(extra, ns=(st_extra.st_atime_ns, st_extra.st_mtime_ns + 1_000_000))
    head_u2, dig_u2 = gitops.compute_working_tree_digest(repo)
    assert head_u2 == head_c1
    assert dig_u2 != dig_u1
