"""Pure-stdlib terminal sanitization and CLI argument quoting helpers.

Mirrors `crates/stigmerig-domain/src/sanitize.rs` state-machine semantics.
"""

from __future__ import annotations

from pathlib import Path
import shlex
from typing import Any

_STRING_ESC_CODES: frozenset[int] = frozenset({0x50, 0x58, 0x5E, 0x5F})  # P X ^ _
_C1_STRING_CODES: frozenset[int] = frozenset({0x90, 0x98, 0x9E, 0x9F})


def _is_stripped_invisible(cp: int) -> bool:
    if cp == 0 or cp == 0x061C or cp == 0xFEFF:
        return True
    if 0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return True
    return 0xE0000 <= cp <= 0xE007F


def _is_ctrl_or_ws(cp: int) -> bool:
    if cp in (0x09, 0x0A, 0x0D, 0x2028, 0x2029):
        return True
    return (0x01 <= cp <= 0x1F) or (0x7F <= cp <= 0x9F)


def _consume_csi(raw: str, start: int) -> int:
    """Discard CSI parameters, intermediates, and optional final byte."""
    n, idx = len(raw), start
    while idx < n and 0x30 <= ord(raw[idx]) <= 0x3F:
        idx += 1
    while idx < n and 0x20 <= ord(raw[idx]) <= 0x2F:
        idx += 1
    if idx < n and 0x40 <= ord(raw[idx]) <= 0x7E:
        return idx + 1
    return idx


def _consume_string_escape(raw: str, start: int, allow_bel: bool) -> int:
    """Consume OSC/DCS/SOS/PM/APC payload until BEL (OSC only), ST, or EOF."""
    n, idx = len(raw), start
    while idx < n:
        cp = ord(raw[idx])
        idx += 1
        if allow_bel and cp == 0x07:
            break
        if cp == 0x9C:
            break
        if cp == 0x1B and idx < n and raw[idx] == "\\":
            idx += 1
            break
    return idx


def _consume_esc_other(raw: str, start: int) -> int:
    """Consume a 2-byte or nF ESC sequence."""
    n, idx = len(raw), start
    while idx < n and 0x20 <= ord(raw[idx]) <= 0x2F:
        idx += 1
    if idx < n and 0x30 <= ord(raw[idx]) <= 0x7E:
        return idx + 1
    return idx


def _try_consume_escape(raw: str, idx: int) -> int | None:
    cp = ord(raw[idx])
    if cp == 0x1B:
        if idx + 1 >= len(raw):
            return idx + 1
        nxt = ord(raw[idx + 1])
        if nxt == 0x5B:  # '['
            return _consume_csi(raw, idx + 2)
        if nxt == 0x5D:  # ']'
            return _consume_string_escape(raw, idx + 2, allow_bel=True)
        if nxt in _STRING_ESC_CODES:
            return _consume_string_escape(raw, idx + 2, allow_bel=False)
        return _consume_esc_other(raw, idx + 1)
    if cp == 0x9B:
        return _consume_csi(raw, idx + 1)
    if cp == 0x9D:
        return _consume_string_escape(raw, idx + 1, allow_bel=True)
    if cp in _C1_STRING_CODES:
        return _consume_string_escape(raw, idx + 1, allow_bel=False)
    return None


def sanitize_cowan_text(text: Any) -> str:
    """Strip ANSI/C1 escapes, NUL, BiDi, zero-width, and Unicode tags; collapse controls."""
    raw = str(text or "")
    out: list[str] = []
    idx, n = 0, len(raw)
    in_ctrl_run = False
    while idx < n:
        end = _try_consume_escape(raw, idx)
        if end is not None:
            idx = end
            continue
        ch = raw[idx]
        cp = ord(ch)
        idx += 1
        if _is_stripped_invisible(cp):
            continue
        if _is_ctrl_or_ws(cp):
            if not in_ctrl_run:
                out.append(" ")
                in_ctrl_run = True
            continue
        in_ctrl_run = False
        out.append(ch)
    return "".join(out).strip()


def quote_rig_dir_flag(rig_dir: str | Path) -> str:
    """Quote a --rig-dir path safely for copyable CLI remediation commands."""
    return shlex.quote(str(rig_dir))
