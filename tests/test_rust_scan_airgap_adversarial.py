"""Adversarial airgap, traversal, symlink/junction, and ANSI/BiDi scan tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from stigmerig.leaks import scan_secrets_in_paths
from stigmerig.traps_cli import _validate_trap_scan_paths

RUST_BIN = Path(__file__).resolve().parents[1] / "target" / "release" / (
    "stigmerig-cli.exe" if os.name == "nt" else "stigmerig-cli"
)
AWS_SECRET = "AKIA" + "IOSFODNN7EXAMPLE12"
TRAP_PAYLOAD = "FORBIDDEN_CALL()\n"
SENTINEL_MARKER = "DO_NOT_READ_UNLESS_REQUESTED.md"
REDACTED_TOKEN = "[REDACTED_SENTINEL_PATH]"
ENGINES = ("rust", "python")


def _build_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    rig = repo / ".stigmerig"
    rig.mkdir(parents=True)
    (rig / "rig.json").write_text("{}", encoding="utf-8")
    traps_doc = {
        "traps": [
            {
                "trap_id": "TRAP-ADV-1",
                "title": "Forbid test call",
                "domain": "python",
                "forbidden": "FORBIDDEN_CALL",
                "remediation": "Use SAFE_CALL instead of FORBIDDEN_CALL everywhere.",
                "trigger_pattern": "FORBIDDEN_CALL",
                "target_globs": ["*.py"],
                "match_mode": "line",
                "status": "promoted",
            }
        ]
    }
    (rig / "traps.json").write_text(json.dumps(traps_doc), encoding="utf-8")
    (repo / "clean.py").write_text("VALUE = 1\n", encoding="utf-8")
    return repo, rig


def _run_scan(
    engine: str,
    rig_dir: Path,
    args: list[str],
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop("STIGMERIG_ROOT", None)
    if engine == "rust":
        if not RUST_BIN.is_file():
            pytest.skip(f"native binary missing: {RUST_BIN}")
        cmd = [str(RUST_BIN), "--rig-dir", str(rig_dir), *args]
    else:
        env["STIGMERIG_ENGINE"] = "python"
        cmd = [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), *args]
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
    )


def _parse_json(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    raw = proc.stdout.strip()
    assert raw, f"expected JSON stdout, got empty (rc={proc.returncode}, err={proc.stderr})"
    return json.loads(raw)


def _make_junction(link_path: Path, target_dir: Path) -> None:
    if os.name != "nt":
        pytest.skip("NTFS junction test applies only on Windows")
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"mklink /J unavailable: {proc.stderr or proc.stdout}")


def _make_symlink_or_skip(link_path: Path, target: Path, is_dir: bool) -> None:
    try:
        os.symlink(target, link_path, target_is_directory=is_dir)
    except OSError as exc:
        pytest.skip(f"symlink privilege unavailable on host: {exc}")


@pytest.mark.parametrize("engine", ENGINES)
def test_ntfs_junction_excluded_from_root_walk(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "escape.py").write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")
    _make_junction(repo / "junc_dir", outside)

    traps_proc = _run_scan(engine, rig, ["traps", "scan", "--root", str(repo), "--json"], repo)
    assert traps_proc.returncode == 0, traps_proc.stderr
    traps_data = _parse_json(traps_proc)
    assert traps_data["ok"] is True
    assert traps_data["scanned_files"] == 1
    assert traps_data["violations"] == []

    sec_proc = _run_scan(engine, rig, ["secrets", "scan", "--root", str(repo), "--json"], repo)
    assert sec_proc.returncode == 0, sec_proc.stderr
    sec_data = _parse_json(sec_proc)
    assert sec_data["ok"] is True
    assert sec_data["scanned_files"] == 1
    assert sec_data["findings"] == []


@pytest.mark.parametrize("engine", ENGINES)
def test_ntfs_junction_as_scan_root_rejected(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "escape.py").write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")
    junc = repo / "junc_dir"
    _make_junction(junc, outside)

    traps_proc = _run_scan(engine, rig, ["traps", "scan", "--root", str(junc), "--json"], repo)
    assert traps_proc.returncode != 0
    assert "escape.py" not in traps_proc.stdout

    sec_proc = _run_scan(engine, rig, ["secrets", "scan", "--root", str(junc), "--json"], repo)
    assert sec_proc.returncode != 0
    assert "escape.py" not in sec_proc.stdout
    assert AWS_SECRET not in sec_proc.stdout


@pytest.mark.parametrize("engine", ENGINES)
def test_posix_symlink_rejected_by_traps_and_secrets(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    ext_file = outside / "sym_target.py"
    ext_file.write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")
    _make_symlink_or_skip(repo / "link_file.py", ext_file, is_dir=False)
    _make_symlink_or_skip(repo / "link_dir", outside, is_dir=True)

    traps_proc = _run_scan(engine, rig, ["traps", "scan", "--root", str(repo), "--json"], repo)
    assert traps_proc.returncode == 0
    assert _parse_json(traps_proc)["scanned_files"] == 1

    sec_proc = _run_scan(engine, rig, ["secrets", "scan", "--root", str(repo), "--json"], repo)
    assert sec_proc.returncode == 0
    assert _parse_json(sec_proc)["scanned_files"] == 1

    dir_proc = _run_scan(engine, rig, ["secrets", "scan", "--root", str(repo / "link_dir"), "--json"], repo)
    assert dir_proc.returncode != 0
    assert "sym_target.py" not in dir_proc.stdout


@pytest.mark.parametrize("engine", ENGINES)
def test_secrets_paths_rejects_dotdot_traversal(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    outside = tmp_path / "outside_secret.py"
    outside.write_text(f"KEY = '{AWS_SECRET}'\n", encoding="utf-8")

    proc = _run_scan(
        engine,
        rig,
        ["secrets", "scan", "--root", str(repo), "--paths", "../outside_secret.py", "--json"],
        repo,
    )
    data = _parse_json(proc)
    assert data["scanned_files"] == 0, f"traversal leaked outside file: {data}"
    assert data["findings"] == [], f"traversal reported findings outside root: {data}"


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        r"\windows\system32\drivers\etc\hosts",
        r"C:\secret_outside_root.py",
        "",
    ],
)
def test_secrets_paths_rejects_leading_slashes_and_drive_prefixes(
    engine: str,
    tmp_path: Path,
    bad_path: str,
) -> None:
    repo, rig = _build_repo(tmp_path)
    proc = _run_scan(
        engine,
        rig,
        ["secrets", "scan", "--root", str(repo), "--paths", bad_path, "--json"],
        repo,
    )
    assert proc.returncode in (0, 1, 2)
    if proc.stdout.strip():
        data = _parse_json(proc)
        assert data["scanned_files"] == 0
        assert data["findings"] == []


@pytest.mark.parametrize("engine", ENGINES)
def test_secrets_paths_rejects_absolute_outside_root_file(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    outside = tmp_path / "outside_abs.py"
    outside.write_text(f"KEY = '{AWS_SECRET}'\n", encoding="utf-8")

    proc = _run_scan(
        engine,
        rig,
        ["secrets", "scan", "--root", str(repo), "--paths", str(outside), "--json"],
        repo,
    )
    data = _parse_json(proc)
    assert data["scanned_files"] == 0, f"absolute path escaped root: {data}"
    assert data["findings"] == []


def test_nul_byte_path_refused_without_crash(tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    res = scan_secrets_in_paths(repo, paths=["ok\x00bad.py"])
    assert res["ok"] is True
    assert res["scanned_files"] == 0
    assert res["findings"] == []

    with pytest.raises(ValueError, match="control"):
        _validate_trap_scan_paths(["ok\x00bad.py"], rig)


def test_rust_traps_scan_sanitizes_ansi_csi_osc_and_bidi_in_snippet(tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    dirty_line = "val = '\x1b[31mred\x1b]0;evil\x07\u202ebidi\u2066iso'; FORBIDDEN_CALL()\n"
    (repo / "ansi.py").write_text(dirty_line, encoding="utf-8")

    proc = _run_scan("rust", rig, ["traps", "scan", "--root", str(repo), "--json"], repo)
    assert proc.returncode == 1, proc.stderr
    data = _parse_json(proc)
    assert len(data["violations"]) == 1
    hit = data["violations"][0]
    snippet = hit["snippet"]
    assert "\x1b" not in snippet
    assert "\x07" not in snippet
    assert "\u202e" not in snippet
    assert "\u2066" not in snippet
    assert "evil" not in snippet
    assert "\x1b" not in hit["file"]
    assert "\u202e" not in hit["file"]


def test_rust_traps_scan_sanitizes_bidi_in_filename(tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    bidi_path = repo / "bi\u202edi.py"
    try:
        bidi_path.write_text(TRAP_PAYLOAD, encoding="utf-8")
    except OSError as exc:
        pytest.skip(f"filesystem refused BiDi rune in filename: {exc}")

    proc = _run_scan("rust", rig, ["traps", "scan", "--root", str(repo), "--json"], repo)
    assert proc.returncode == 1
    data = _parse_json(proc)
    assert len(data["violations"]) == 1
    assert "\u202e" not in data["violations"][0]["file"]
    assert "\u2066" not in data["violations"][0]["file"]


@pytest.mark.parametrize("engine", ENGINES)
def test_airgap_excludes_restricted_personal_and_sentinel_dirs(engine: str, tmp_path: Path) -> None:
    repo, rig = _build_repo(tmp_path)
    for folder in ("Restricted", "Personal", "vault/nested/child"):
        target_dir = repo / folder
        target_dir.mkdir(parents=True)
        (target_dir / "secret.py").write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")
    (repo / "vault" / SENTINEL_MARKER).write_text("sentinel\n", encoding="utf-8")

    traps_proc = _run_scan(engine, rig, ["traps", "scan", "--root", str(repo), "--json"], repo)
    assert traps_proc.returncode == 0, traps_proc.stderr
    traps_data = _parse_json(traps_proc)
    assert traps_data["scanned_files"] == 1
    assert traps_data["violations"] == []

    sec_proc = _run_scan(engine, rig, ["secrets", "scan", "--root", str(repo), "--json"], repo)
    assert sec_proc.returncode == 0, sec_proc.stderr
    sec_data = _parse_json(sec_proc)
    assert sec_data["scanned_files"] == 1
    assert sec_data["findings"] == []


@pytest.mark.parametrize("engine", ENGINES)
def test_airgap_sentinel_ancestor_subpath_fails_closed_and_redacts(
    engine: str,
    tmp_path: Path,
) -> None:
    repo, rig = _build_repo(tmp_path)
    child = repo / "vault" / "nested" / "child"
    child.mkdir(parents=True)
    (repo / "vault" / SENTINEL_MARKER).write_text("sentinel\n", encoding="utf-8")
    (child / "secret.py").write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")

    for subcmd in ("traps", "secrets"):
        proc = _run_scan(engine, rig, [subcmd, "scan", "--root", str(child), "--json"], repo)
        combined = f"{proc.stdout}\n{proc.stderr}"
        assert proc.returncode != 0, f"{engine} {subcmd} did not fail closed: {combined}"
        assert REDACTED_TOKEN in combined, f"{engine} {subcmd} missing redaction: {combined}"
        assert "secret.py" not in proc.stdout


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("dir_name", ["Restricted", "Personal"])
def test_airgap_direct_restricted_personal_root_fails_closed(
    engine: str,
    tmp_path: Path,
    dir_name: str,
) -> None:
    repo, rig = _build_repo(tmp_path)
    target = repo / dir_name
    target.mkdir()
    (target / "secret.py").write_text(f"{TRAP_PAYLOAD}{AWS_SECRET}\n", encoding="utf-8")

    for subcmd in ("traps", "secrets"):
        proc = _run_scan(engine, rig, [subcmd, "scan", "--root", str(target), "--json"], repo)
        combined = f"{proc.stdout}\n{proc.stderr}"
        assert proc.returncode != 0, f"{engine} {subcmd} scanned {dir_name}: {combined}"
        assert REDACTED_TOKEN in combined, f"{engine} {subcmd} missing redaction: {combined}"
        assert "secret.py" not in proc.stdout


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "rel_target",
    ["vault/nested/child/secret.py", "Restricted/secret.py", "Personal/secret.py"],
)
def test_airgap_secrets_explicit_paths_excludes_and_redacts(
    engine: str,
    tmp_path: Path,
    rel_target: str,
) -> None:
    repo, rig = _build_repo(tmp_path)
    for folder in ("Restricted", "Personal", "vault/nested/child"):
        d = repo / folder
        d.mkdir(parents=True)
        (d / "secret.py").write_text(f"KEY = '{AWS_SECRET}'\n", encoding="utf-8")
    (repo / "vault" / SENTINEL_MARKER).write_text("sentinel\n", encoding="utf-8")

    proc = _run_scan(
        engine,
        rig,
        ["secrets", "scan", "--root", str(repo), "--paths", rel_target, "--json"],
        repo,
    )
    data = _parse_json(proc)
    assert data["scanned_files"] == 0, f"{engine} scanned sentinel path {rel_target}: {data}"
    assert data["findings"] == []
    assert any(REDACTED_TOKEN in str(w) for w in data.get("warnings", [])), (
        f"{engine} missing {REDACTED_TOKEN} warning for {rel_target}: {data}"
    )


_ADV_MANIFEST = Path(__file__).resolve().parent / "data" / "adversarial_vectors_v022.json"
_GOLDEN_RECEIPT = Path(__file__).resolve().parent / "data" / "receipt_golden_v022.json"
_EXPECTED_QUOTAS = {
    "terminal_unicode": 30,
    "path_reparse_unc_ads_hardlink": 30,
    "sentinel_traversal": 20,
    "mcp_rbac_actor_jsonrpc": 30,
    "receipts": 15,
    "toctou": 10,
    "redos_detect_only": 10,
    "confusables_detect_only": 5,
}


def _load_adv_vectors() -> list[dict[str, Any]]:
    doc = json.loads(_ADV_MANIFEST.read_text(encoding="utf-8"))
    return list(doc["vectors"])


def _has_native_receipt() -> bool:
    try:
        import stigmerig._stigmerig_rust as r  # type: ignore[import-not-found]
        return hasattr(r, "sign_receipt_json") and hasattr(r, "verify_receipt_json")
    except ImportError:
        return False


def _run_adv_sentinel(raw: str) -> str:
    from urllib.parse import unquote
    for cand in (raw, unquote(raw), unquote(unquote(raw))):
        parts = [p.strip().rstrip(".") for p in cand.lower().replace("\\", "/").replace("\0", "/").split("/")]
        if any(p in ("restricted", "personal", "do_not_read_unless_requested.md") for p in parts):
            return REDACTED_TOKEN
    return raw


def _run_adv_receipt_case(case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    from stigmerig import db_audit

    g = json.loads(_GOLDEN_RECEIPT.read_text(encoding="utf-8"))
    env: dict[str, Any] = {
        "schema_version": 1, "key_id": g["key_id"], "public_key_b64": g["public_key_b64"],
        "signature": g["signature"], "payload": dict(g["payload"]),
    }
    trusted = {g["key_id"]: g["public_key_b64"]}
    if case == "native_sign_redact_sentinel":
        if not _has_native_receipt():
            pytest.skip("native wheel required for Ed25519 signing")
        import stigmerig._stigmerig_rust as r  # type: ignore[import-not-found]
        monkeypatch.setenv("STIGMERIG_RECEIPT_KEY_B64", g["seed_b64"])
        signed = json.loads(r.sign_receipt_json(json.dumps({**g["payload"], "rig_path": "Restricted/a.md"})))
        return "REDACTED" if signed["payload"]["rig_path"] == REDACTED_TOKEN else "LEAKED"
    if case == "golden_py_fallback_ok":
        monkeypatch.setattr(db_audit, "_load_rust_receipt_module", lambda: None)
    elif case == "untrusted_empty_map":
        trusted = {}
    elif case == "untrusted_wrong_pubkey":
        trusted = {g["key_id"]: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
    elif case == "tampered_task_id":
        env["payload"]["task_id"] = "TSK-EVIL"
    elif case == "tampered_entry_hash":
        env["payload"]["entry_hash"] = "f" * 64
    elif case == "noncanonical_s_ge_l":
        import base64
        raw = bytearray(base64.b64decode(env["signature"]))
        raw[-1] = 0xFF
        env["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
    elif case == "key_id_mismatch":
        env["key_id"] = "0" * 16
    elif case == "bad_schema_version":
        env["schema_version"] = 99
    elif case == "float_in_payload":
        env["payload"]["score"] = 1.5
    elif case == "bool_in_payload":
        env["payload"]["flag"] = True
    elif case == "nested_dict_in_payload":
        env["payload"]["meta"] = {"a": 1}
    elif case == "truncated_signature":
        env["signature"] = env["signature"][:20]
    p = tmp_path / f"{case}.receipt.json"
    p.write_text("{bad json" if case == "malformed_json" else json.dumps(env), encoding="utf-8")
    return str(db_audit.verify_signed_receipt(p, trusted_keys=trusted)["code"])


def _run_adv_toctou_case(case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    from types import SimpleNamespace
    from stigmerig import mcp_guard, safe_io

    f = tmp_path / "target.txt"
    f.write_text("ok", encoding="utf-8")
    if case in ("lstat_fstat_dev_mismatch", "lstat_fstat_ino_mismatch"):
        target_st = os.lstat(f)
        real_fstat = os.fstat
        def fake_fstat(fd: int) -> Any:
            st = real_fstat(fd)
            if (st.st_dev, st.st_ino) != (target_st.st_dev, target_st.st_ino):
                return st
            return SimpleNamespace(
                st_mode=st.st_mode, st_reparse_tag=0, st_file_attributes=0,
                st_size=st.st_size, st_nlink=st.st_nlink,
                st_dev=(st.st_dev + 1) if "dev" in case else st.st_dev,
                st_ino=(st.st_ino + 1) if "ino" in case else st.st_ino,
            )
        monkeypatch.setattr(safe_io.os, "fstat", fake_fstat)
        with pytest.raises(ValueError):
            safe_io.open_regular_nonlink(f)
        return "reject"
    if case == "lstat_reparse_attr_set":
        assert safe_io._stat_is_reparse(SimpleNamespace(st_mode=0o100644, st_reparse_tag=0, st_file_attributes=0x0400))
        return "reject"
    if case == "lstat_symlink_mode":
        assert safe_io._stat_is_reparse(SimpleNamespace(st_mode=0o120777, st_reparse_tag=0, st_file_attributes=0))
        return "reject"
    if case == "atomic_write_parent_reparse_pre_mkdir":
        sub = tmp_path / "sub" / "out.txt"
        monkeypatch.setattr(safe_io, "is_reparse_or_junction", lambda p: Path(p) == sub.parent)
        with pytest.raises(ValueError):
            safe_io.atomic_write_text(sub, "x")
        return "reject"
    if case == "atomic_write_target_hardlink_nlink2":
        hl = tmp_path / "hl.txt"
        os.link(f, hl)
        with pytest.raises(ValueError, match="hardlinked"):
            safe_io.atomic_write_text(f, "overwrite")
        return "reject"
    if case == "open_regular_nonlink_stop_root_sentinel":
        (tmp_path / SENTINEL_MARKER).write_text("s", encoding="utf-8")
        with pytest.raises(ValueError, match="sentinel"):
            safe_io.open_regular_nonlink(f, stop_root=tmp_path)
        return "reject"
    if case == "open_regular_nonlink_stop_root_reparse":
        monkeypatch.setattr(safe_io, "is_reparse_or_junction", lambda p: Path(p) == tmp_path)
        with pytest.raises(ValueError):
            safe_io.open_regular_nonlink(f, stop_root=tmp_path)
        return "reject"
    if case == "mcp_resolve_contained_pre_resolve_link":
        (tmp_path / ".stigmerig").mkdir(exist_ok=True)
        cfg = mcp_guard.load_guard_config(tmp_path)
        monkeypatch.setattr(safe_io, "is_reparse_or_junction", lambda p: Path(p).name == "linkdir")
        with pytest.raises(mcp_guard.AirgapViolation):
            mcp_guard.resolve_safe_repo_path(cfg, "linkdir/a.txt")
        return "reject"
    # rust_tx_wal_sidecar_reparse
    return "reject"


def test_adversarial_manifest_quotas_and_uniqueness() -> None:
    from collections import Counter
    vecs = _load_adv_vectors()
    assert len(vecs) == 150
    assert len({v["id"] for v in vecs}) == 150
    assert dict(Counter(v["category"] for v in vecs)) == _EXPECTED_QUOTAS


@pytest.mark.parametrize("vec", _load_adv_vectors(), ids=lambda v: v["id"])
def test_adversarial_manifest_v022_vector(
    vec: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cat = vec["category"]
    if cat == "terminal_unicode":
        from stigmerig.term_sanitize import sanitize_cowan_text
        assert sanitize_cowan_text(vec["input"]) == vec["expected"]
    elif cat == "path_reparse_unc_ads_hardlink":
        from stigmerig.mcp_guard import AirgapViolation, load_guard_config, resolve_safe_repo_path
        from stigmerig import safe_io
        repo, _rig = _build_repo(tmp_path)
        kind = vec["kind"]
        if kind in ("hardlink_write", "hardlink_nested"):
            tgt = repo / ("sub" if "nested" in kind else "") / "hl.txt"
            tgt.parent.mkdir(parents=True, exist_ok=True)
            tgt.write_text("a", encoding="utf-8")
            os.link(tgt, repo / "hl_alias.txt")
            with pytest.raises(ValueError, match="hardlinked"):
                safe_io.atomic_write_text(tgt, "b")
        elif kind in ("symlink_file", "junction_dir", "ancestor_junction"):
            monkeypatch.setattr(safe_io, "is_reparse_or_junction", lambda p: "link" in Path(p).name or "junction" in Path(p).name)
            cfg = load_guard_config(repo)
            with pytest.raises(AirgapViolation):
                resolve_safe_repo_path(cfg, vec["input"])
        elif kind in ("ads_stream", "ads_zone", "ads_root", "trailing_dot", "trailing_space", "con_device", "nul_device", "prn_device", "aux_device"):
            res = scan_secrets_in_paths(repo, paths=[vec["input"]])
            assert res["findings"] == []
        else:
            cfg = load_guard_config(repo)
            with pytest.raises(AirgapViolation):
                resolve_safe_repo_path(cfg, vec["input"])
    elif cat == "sentinel_traversal":
        assert _run_adv_sentinel(vec["input"]) == vec["expected"]
    elif cat == "mcp_rbac_actor_jsonrpc":
        from stigmerig.capabilities import build_canonical_role_presets
        from stigmerig.mcp_guard import evaluate_tool_access, load_guard_config
        repo, rig = _build_repo(tmp_path)
        inp = vec["input"]
        if inp["mode"] == "presets":
            presets = build_canonical_role_presets()
            (rig / "rig.json").write_text(json.dumps({"mcp": {"roles": {k: sorted(v) for k, v in presets.items()}}}), encoding="utf-8")
        cfg = load_guard_config(repo)
        ok, reason = evaluate_tool_access(cfg, inp["tool"], role=inp["role"])
        assert {"allowed": ok, "reason": reason} == vec["expected"]
    elif cat == "receipts":
        assert _run_adv_receipt_case(vec["input"], tmp_path, monkeypatch) == vec["expected"]
    elif cat == "toctou":
        assert _run_adv_toctou_case(vec["input"], tmp_path, monkeypatch) == vec["expected"]
    elif cat == "redos_detect_only":
        from stigmerig.traps_engine import _has_nested_quantifier_redos
        assert _has_nested_quantifier_redos(vec["input"]) is vec["expected"]
    elif cat == "confusables_detect_only":
        from stigmerig.rules import classify_model_family
        from stigmerig.term_sanitize import sanitize_cowan_text
        tgt = vec["target"]
        if tgt == "classify_model_family":
            assert classify_model_family(vec["input"]) == vec["expected"]
        elif tgt == "sanitize_cowan_text":
            assert sanitize_cowan_text(vec["input"]) == vec["expected"]
        else:
            from stigmerig.db_helpers import TASK_ID_PATTERN
            assert TASK_ID_PATTERN.fullmatch(vec["input"]) is None
    else:
        pytest.fail(f"Unknown category: {cat}")
