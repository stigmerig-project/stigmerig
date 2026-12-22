#!/usr/bin/env python3
"""
scripts/build_ui_screenshots.py

Deterministic, extensible public screenshot compiler for StigmeRig UI.
Spins up a synthetic ephemeral rig, validates rendered DOM text and network
isolation before capture, strips ancillary PNG metadata chunks, and updates
assets/manifest.json with SHA-256 provenance digests.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import threading
import time
from typing import Any, Iterable, Optional, Sequence
import urllib.parse

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.rules import ClosureReceipt  # noqa: E402
from stigmerig.leaks import DEFAULT_SECRET_PATTERNS  # noqa: E402
from stigmerig.ui_server import create_ui_server  # noqa: E402

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
FORBIDDEN_PNG_CHUNKS = frozenset({b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"})
PATH_LEAK_REGEXES = (
    re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+", re.IGNORECASE),
    re.compile(r"/Users/[^/\s]+"),
    re.compile(r"/home/[^/\s]+"),
    re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    re.compile(r"\b[A-Za-z0-9.-]+\.(?:home\.arpa|lan)\b", re.IGNORECASE),
)


class ScreenshotSanitizationError(RuntimeError):
    """Raised when rendered UI DOM, network, console, or PNG metadata leaks."""


def strip_png_metadata(raw_bytes: bytes) -> bytes:
    """Return PNG bytes with ancillary text, exif, and timestamp chunks removed."""
    if not raw_bytes.startswith(PNG_SIGNATURE):
        raise ScreenshotSanitizationError("Captured image does not start with valid PNG signature.")
    out = bytearray(PNG_SIGNATURE)
    pos = len(PNG_SIGNATURE)
    while pos + 8 <= len(raw_bytes):
        length = struct.unpack(">I", raw_bytes[pos : pos + 4])[0]
        ctype = raw_bytes[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(raw_bytes):
            raise ScreenshotSanitizationError("Truncated PNG chunk encountered while stripping metadata.")
        if ctype not in FORBIDDEN_PNG_CHUNKS:
            out.extend(raw_bytes[pos:chunk_end])
        pos = chunk_end
        if ctype == b"IEND":
            break
    return bytes(out)


def _collect_forbidden_tokens(extra_tokens: Sequence[str]) -> list[str]:
    tokens = {
        getpass.getuser().strip(),
        Path.home().name.strip(),
        *(t.strip() for t in extra_tokens if t and t.strip()),
    }
    env_raw = os.environ.get("STIGMERIG_SCREENSHOT_FORBID_TOKENS", "")
    for item in env_raw.split(","):
        if item.strip():
            tokens.add(item.strip())
    return sorted(t for t in tokens if len(t) >= 3)


def check_text_for_leaks(text: str, forbid_tokens: Sequence[str]) -> Optional[str]:
    """Check visible text and attributes for secrets, home paths, and forbidden tokens."""
    for pat, label in DEFAULT_SECRET_PATTERNS:
        if pat.search(text):
            return f"secret pattern matched: {label}"
    for rx in PATH_LEAK_REGEXES:
        if m := rx.search(text):
            return f"sensitive path or host pattern matched: {m.group(0)}"
    for tok in forbid_tokens:
        if re.search(rf"(?<![A-Za-z0-9]){re.escape(tok)}(?![A-Za-z0-9])", text, re.IGNORECASE):
            return f"forbidden token matched: {tok}"
    return None


def assert_clean_dom(page: Any, shot_id: str, forbid_tokens: Sequence[str]) -> None:
    """Verify rendered page text and visible link/media URLs contain zero leaks before capture."""
    snapshot = page.evaluate(
        """() => {
            const attrs = [];
            document.querySelectorAll('[href],[src]').forEach(el => {
                ['href', 'src'].forEach(k => {
                    const v = el.getAttribute(k);
                    if (v) attrs.push(v);
                });
            });
            return {
                title: document.title || '',
                text: document.body ? document.body.innerText : '',
                attrs: attrs.join(' | ')
            };
        }"""
    )
    combined = "\n".join([snapshot.get("title", ""), snapshot.get("text", ""), snapshot.get("attrs", "")])
    if reason := check_text_for_leaks(combined, forbid_tokens):
        raise ScreenshotSanitizationError(f"Shot '{shot_id}' failed DOM leak gate: {reason}")


def _submit_synthetic_review(
    rig: StigmeRigDB,
    repo_root: Path,
    tid: str,
    agent: str,
    task: dict[str, Any],
) -> None:
    ev_paths: list[str] = []
    if rel_ev := task.get("evidence_rel"):
        ev_file = repo_root / str(rel_ev)
        ev_file.parent.mkdir(parents=True, exist_ok=True)
        ev_file.write_text(str(task.get("evidence_text") or "# Evidence\n"), encoding="utf-8")
        ev_paths.append(str(rel_ev))
    raw_tradeoffs = [str(t) for t in (task.get("tradeoffs") or ()) if str(t).strip()][:3]
    summary = str(task.get("summary") or f"Review {tid}")
    receipt = ClosureReceipt(
        summary=summary,
        tradeoffs=tuple(raw_tradeoffs),
        closure_reason=str(task.get("closure_reason") or "no-follow-on"),
        gate_receipt={"secrets": True, "traps": True, "health_diff": True, "test_lock": True},
    )
    rig.submit_for_review(
        tid,
        agent,
        summary=summary,
        verification_cmd=str(task.get("verification_cmd") or ""),
        touched_paths=[str(p) for p in (task.get("touched_paths") or ())],
        evidence_paths=ev_paths,
        receipt=receipt,
    )


def _seed_synthetic_task(rig: StigmeRigDB, rig_dir: Path, task: dict[str, Any]) -> None:
    tid = str(task["id"])
    rig.create_task(
        tid,
        str(task["title"]),
        parent_id=task.get("parent_id"),
        priority=int(task.get("priority", 100)),
        tags=task.get("tags"),
    )
    status = str(task.get("status", "todo")).lower()
    agent = str(task.get("agent") or "worker-alpha")
    if status != "todo":
        rig.claim_task(tid, agent)
    if stage := task.get("stage"):
        rig.emit_stage_event(tid, str(stage), agent, str(task.get("stage_detail") or ""))
    if status == "review":
        _submit_synthetic_review(rig, rig_dir.parent, tid, agent, task)
    elif status == "blocked":
        rig.fail_task(tid, agent, reason=str(task.get("reason") or "Blocked"))
    elif status == "done":
        rig.complete_task(tid, agent, verifier=str(task.get("verifier") or "reviewer-1"))
    if ctx := task.get("context_markdown"):
        (rig_dir / "tasks" / f"{tid}.md").write_text(str(ctx), encoding="utf-8")


def seed_synthetic_rig(base_dir: Path, fixture: dict[str, Any]) -> Path:
    """Create an isolated temporary rig populated purely with synthetic fixture data."""
    repo_root = base_dir / str(fixture.get("repo_name") or "acme-demo")
    rig_dir = repo_root / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    cfg = {
        "max_pending_review": int(fixture.get("max_pending_review") or 3),
        "high_friction_tags": list(fixture.get("high_friction_tags") or ["security", "infra"]),
    }
    (rig_dir / "rig.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    for task in fixture.get("tasks") or ():
        _seed_synthetic_task(rig, rig_dir, task)
    return rig_dir


def _run_shot_action(page: Any, action: dict[str, Any]) -> None:
    kind = str(action.get("type") or "")
    sel = str(action.get("selector") or "")
    if kind == "click":
        page.locator(sel).click()
    elif kind == "wait_for_selector":
        page.locator(sel).first.wait_for(state="visible", timeout=5000)
    elif kind == "wait_for_text":
        expected = str(action.get("contains") or "")
        page.wait_for_function(
            "([s, text]) => { const el = document.querySelector(s); return Boolean(el && el.innerText.includes(text)); }",
            arg=[sel, expected],
            timeout=5000,
        )
    elif kind == "press":
        page.keyboard.press(str(action.get("key") or "Escape"))
    else:
        raise ValueError(f"Unsupported shot action type: {kind!r}")


def _verify_loopback_requests(urls: Iterable[str], expected_port: int, shot_id: str) -> None:
    for url in urls:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme in ("http", "https"):
            if parsed.hostname not in ("127.0.0.1", "localhost") or parsed.port != expected_port:
                raise ScreenshotSanitizationError(f"Shot '{shot_id}' made non-loopback request: {url}")


@dataclass(frozen=True)
class ShotContext:
    """Shared execution context for rendering a screenshot shot."""

    base_url: str
    port: int
    out_dir: Path
    forbid_tokens: tuple[str, ...]
    check_only: bool


def _capture_single_shot(
    playwright: Any,
    shot: dict[str, Any],
    ctx: ShotContext,
) -> tuple[str, list[int], str]:
    shot_id = str(shot["id"])
    filename = str(shot["filename"])
    viewport = [int(v) for v in (shot.get("viewport") or [1440, 900])]
    browser = playwright.chromium.launch()
    try:
        context = browser.new_context(viewport={"width": viewport[0], "height": viewport[1]}, device_scale_factor=1)
        page = context.new_page()
        errors: list[str] = []
        req_urls: list[str] = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("request", lambda req: req_urls.append(req.url))

        page.goto(ctx.base_url, wait_until="domcontentloaded")
        page.locator(".sr-header").first.wait_for(state="visible", timeout=5000)
        page.evaluate("() => document.fonts ? document.fonts.ready : true")
        if theme := shot.get("theme"):
            page.evaluate("(th) => document.documentElement.setAttribute('data-theme', th)", str(theme))
        for act in shot.get("actions") or ():
            _run_shot_action(page, act)
        page.wait_for_timeout(int(shot.get("wait_ms") or 120))
        metrics = page.evaluate(
            """() => {
                const hdr = document.querySelector('.sr-header');
                const overflow = document.documentElement.scrollWidth - window.innerWidth;
                const badTouch = [];
                if (window.innerWidth <= 520) {
                    document.querySelectorAll('.sr-tab,.sr-chip,.sr-btn-primary,.sr-btn-danger,.sr-hotspot-btn,.sr-select').forEach(el => {
                        const r = el.getBoundingClientRect();
                        if (r.width > 0 && r.height > 0 && (r.height < 44 || r.width < 44)) badTouch.push(el.id || el.className);
                    });
                }
                return { overflow, headerH: hdr ? hdr.getBoundingClientRect().height : 0, badTouch };
            }"""
        )
        if metrics["overflow"] > 0:
            raise ScreenshotSanitizationError(f"Shot '{shot_id}' horizontal overflow: {metrics['overflow']}px")
        if viewport[0] <= 520 and metrics["headerH"] >= 120:
            raise ScreenshotSanitizationError(f"Shot '{shot_id}' mobile header >= 120px: {metrics['headerH']}")
        if metrics["badTouch"]:
            raise ScreenshotSanitizationError(f"Shot '{shot_id}' mobile touch target <44px: {metrics['badTouch']}")

        if errors:
            raise ScreenshotSanitizationError(f"Shot '{shot_id}' console/page errors: {errors}")
        _verify_loopback_requests(req_urls, ctx.port, shot_id)
        assert_clean_dom(page, shot_id, ctx.forbid_tokens)

        clean_bytes = strip_png_metadata(page.screenshot(type="png"))
        digest = hashlib.sha256(clean_bytes).hexdigest()
        if not ctx.check_only:
            ctx.out_dir.mkdir(parents=True, exist_ok=True)
            (ctx.out_dir / filename).write_bytes(clean_bytes)
        return filename, viewport, digest
    finally:
        browser.close()


def _update_assets_manifest(
    out_dir: Path,
    captured: Sequence[tuple[str, list[int], str]],
    source_rel: str,
) -> None:
    manifest_path = out_dir / "manifest.json"
    if manifest_path.is_file():
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    else:
        data = {
            "slug": "stigmerig-brand-avatar",
            "concept": "StigmeRig brand marks and deterministic UI screenshots",
            "archetype": "instrumentation",
            "engine": "html",
            "provenance": {"generator": "html-playwright", "source_script": "scripts/build_branding.py", "viewports": {}},
            "files": {},
        }
    prov = data.setdefault("provenance", {})
    prov["generator"] = "html-playwright"
    prov.setdefault("source_script", "scripts/build_branding.py")
    sources = list(prov.get("source_scripts") or [prov["source_script"]])
    if source_rel not in sources:
        sources.append(source_rel)
    prov["source_scripts"] = sources
    viewports = prov.setdefault("viewports", {})
    files = data.setdefault("files", {})
    for name, vp, digest in captured:
        viewports[name] = vp
        files[name] = digest
    data["timestamp"] = datetime.now(tz=timezone.utc).isoformat()
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def build_screenshots(
    shots_file: Path,
    out_dir: Path,
    shot_filter: Optional[Sequence[str]] = None,
    forbid_tokens: Sequence[str] = (),
    check_only: bool = False,
) -> list[tuple[str, list[int], str]]:
    """Run synthetic UI server and capture all requested sanitized screenshots."""
    from playwright.sync_api import sync_playwright

    spec = json.loads(shots_file.read_text(encoding="utf-8"))
    selected = [
        s for s in (spec.get("shots") or ())
        if not shot_filter or s.get("id") in shot_filter
    ]
    if not selected:
        raise ValueError("No matching shots found in shots specification.")
    tokens = _collect_forbidden_tokens(forbid_tokens)

    with tempfile.TemporaryDirectory(prefix="sr_shots_") as tmp:
        tmp_path = Path(tmp)
        rig_dir = seed_synthetic_rig(tmp_path, spec.get("fixture") or {})
        srv = create_ui_server(rig_dir=rig_dir, port=0)
        port = int(srv.server_address[1])
        thr = threading.Thread(target=srv.serve_forever, daemon=True)
        thr.start()
        try:
            ctx = ShotContext(
                base_url=f"http://127.0.0.1:{port}",
                port=port,
                out_dir=out_dir,
                forbid_tokens=tuple(tokens),
                check_only=check_only,
            )
            with sync_playwright() as pw:
                captured = [_capture_single_shot(pw, shot, ctx) for shot in selected]
        finally:
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=3.0)
    if not check_only:
        _update_assets_manifest(out_dir, captured, "scripts/build_ui_screenshots.py")
    return captured


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Compile sanitized public UI screenshots for StigmeRig.")
    parser.add_argument("--shots-file", default="scripts/ui_shots.json", help="Declarative shot spec JSON")
    parser.add_argument("--shot", action="append", default=None, help="Filter by shot id (repeatable)")
    parser.add_argument("--out-dir", default="assets", help="Target assets directory")
    parser.add_argument("--forbid-token", action="append", default=[], help="Extra forbidden DOM leak token")
    parser.add_argument("--check-only", action="store_true", help="Verify DOM/network gates without writing PNGs")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    shots_path = Path(args.shots_file)
    if not shots_path.is_absolute():
        shots_path = REPO_ROOT / shots_path
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = REPO_ROOT / out_dir
    captured = build_screenshots(
        shots_file=shots_path,
        out_dir=out_dir,
        shot_filter=args.shot,
        forbid_tokens=args.forbid_token,
        check_only=bool(args.check_only),
    )
    for name, vp, digest in captured:
        print(f"[OK] {name} ({vp[0]}x{vp[1]}) sha256={digest[:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
