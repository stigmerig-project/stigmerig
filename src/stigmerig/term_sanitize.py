"""Pure-stdlib terminal sanitization and CLI argument quoting helpers."""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any

_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")
_BIDI_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_CTRL_WS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def sanitize_cowan_text(text: Any) -> str:
    """Strip ANSI CSI, OSC, C0/C1 controls, BiDi overrides, and collapse newlines."""
    no_osc = _OSC_RE.sub("", str(text or ""))
    no_csi = _CSI_RE.sub("", no_osc)
    no_bidi = _BIDI_RE.sub("", no_csi)
    return _CTRL_WS_RE.sub(" ", no_bidi).strip()


def quote_rig_dir_flag(rig_dir: str | Path) -> str:
    """Quote a --rig-dir path safely for copyable CLI remediation commands."""
    return shlex.quote(str(rig_dir))
