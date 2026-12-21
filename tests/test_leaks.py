"""Tests for expanded leaks.py patterns, UTF-16LE BOM decoding, and staged .env blob scanning."""

from __future__ import annotations

import subprocess
from pathlib import Path

from stigmerig import leaks

LEAKS_SRC = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "leaks.py"


def _positive_samples() -> list[tuple[str, str]]:
    return [
        ("aws_session", "AS" + "IA" + "IOSFODNN7EXAMPLE"),
        ("anthropic", "sk-" + "ant-" + "api03-" + ("A" * 24)),
        ("openai_proj", "sk-" + "proj-" + ("B" * 24)),
        ("slack_bot", "xo" + "xb-" + "1234567890-abcdef"),
        ("huggingface", "hf" + "_" + ("C" * 26)),
        ("gitlab", "glp" + "at-" + ("D" * 24)),
        ("npm", "np" + "m_" + ("E" * 36)),
        ("groq", "gs" + "k_" + ("F" * 24)),
    ]


def test_expanded_secret_patterns_match_positive_and_ignore_negative(tmp_path: Path) -> None:
    for label, token in _positive_samples():
        f = tmp_path / f"{label}.txt"
        f.write_text(f"TOKEN={token}\n", encoding="utf-8")
        findings = leaks.scan_file_for_secrets(f, root=tmp_path)
        assert len(findings) >= 1, f"Expected match for {label}"
    neg = tmp_path / "clean.txt"
    neg.write_text("TOKEN=example_short\nURL=https://example.com\n", encoding="utf-8")
    assert leaks.scan_file_for_secrets(neg, root=tmp_path) == []


def test_utf16le_bom_secret_and_entropy_detection(tmp_path: Path) -> None:
    tok = "sk-" + "ant-" + ("X" * 24)
    f = tmp_path / "secret_utf16.txt"
    f.write_bytes(f'TOKEN="{tok}"\n'.encode("utf-16"))
    assert len(leaks.scan_file_for_secrets(f, root=tmp_path)) == 1

    ent_val = "Zx9#kQ2!mP7@vL4&rT8$wN1%yB6^cD3"
    ef = tmp_path / "ent_utf16.txt"
    ef.write_bytes(f'api_key = "{ent_val}"\n'.encode("utf-16"))
    res = leaks.run_secret_scan(tmp_path, paths=[ef], entropy=True)
    assert any(item.get("source") == "entropy" for item in res["findings"])


def test_staged_env_blob_emits_findings(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    env_file = repo / ".env.local"
    tok = "glp" + "at-" + ("Z" * 24)
    env_file.write_text(f"GITLAB_TOKEN={tok}\n", encoding="utf-8")
    subprocess.run(["git", "add", ".env.local"], cwd=str(repo), check=True)
    # Overwrite working tree to prove staged blob (git show :path) is scanned
    env_file.write_text("CLEAN=1\n", encoding="utf-8")

    res = leaks.run_secret_scan(repo, staged_only=True)
    assert res["ok"] is False
    assert any(".env.local" in f.get("path", "") for f in res["findings"])
    assert any("GitLab" in f.get("description", "") for f in res["findings"])


def test_leaks_source_has_zero_self_matches() -> None:
    findings = leaks.scan_file_for_secrets(LEAKS_SRC)
    assert findings == [], f"Self-match in leaks.py: {findings}"
