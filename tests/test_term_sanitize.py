"""Red-First tests for stigmerig.term_sanitize pure-stdlib leaf helper."""

from __future__ import annotations

import shlex
from pathlib import Path

from stigmerig.term_sanitize import quote_rig_dir_flag, sanitize_cowan_text


def test_sanitize_cowan_text_strips_ansi_osc_c0_c1_bidi_and_newlines() -> None:
    dirty = (
        "ok\x1b[31mRED\x1b[0m"
        "\x1b]0;spoof-title\x07"
        "\x1b]8;;https://evil.invalid\x1b\\link\x1b]8;;\x1b\\"
        "\x9b32mC1\x00\x07\x7f\x85"
        "\u202eRIGHT\u202c\u2066ISO\u2069"
        "\r\nnext\tline"
    )
    cleaned = sanitize_cowan_text(dirty)
    assert "\x1b" not in cleaned
    assert "\x9b" not in cleaned
    assert "\x00" not in cleaned
    assert "\x07" not in cleaned
    assert "\x7f" not in cleaned
    assert "\x85" not in cleaned
    assert "\u202e" not in cleaned
    assert "\u2066" not in cleaned
    assert "\n" not in cleaned
    assert "\r" not in cleaned
    assert "spoof-title" not in cleaned
    assert "RED" in cleaned
    assert "next line" in cleaned


def test_quote_rig_dir_flag_handles_spaces_and_metachars() -> None:
    simple = quote_rig_dir_flag(Path("/tmp/.stigmerig"))
    assert "stigmerig" in simple

    weird = r"/tmp/my rig; echo pwn & $(id)"
    quoted = quote_rig_dir_flag(weird)
    assert quoted == shlex.quote(weird)
    assert quoted.startswith("'") and quoted.endswith("'")
