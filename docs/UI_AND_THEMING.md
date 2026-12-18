# Local Kanban UI, OKLCH Themes, and Sanitized Screenshots

StigmeRig ships an optional, zero-dependency local web interface served from loopback (`127.0.0.1`).
Every font, script, and stylesheet bundles directly inside the package without CDN requests or background cloud telemetry.

## 1. Quick Start (`stigmerig ui`)

Ensure the background UI daemon is running, query its status, or shut it down cleanly:

```bash
stigmerig ui --ensure --open
stigmerig ui status --json
stigmerig ui stop
```

- **Auto Port Allocation**: Defaults to `127.0.0.1:8765` (configurable via `.stigmerig/rig.json` `ui.port`). Pass `--auto-port` to probe 16 deterministic fallback ports in `8700..8999`.
- **Standalone App Window**: Pass `--app-window` with foreground `stigmerig ui` to open a chromeless Edge or Chrome window.
- **Sentinel Guard**: Refuses startup inside directories containing `DO_NOT_READ_UNLESS_REQUESTED.md` unless `--allow-sentinel` is passed.

## 2. Opt-In Harness Auto-Start

Enable lightweight SessionStart background checks (~170 ms warm) for Antigravity, Claude Code, VS Code, or Hermes Desktop:

```bash
stigmerig install --pack all --harness auto --with-ui-autostart --apply
stigmerig install --uninstall --with-ui-autostart --apply
```

Plain `stigmerig install --apply` never edits hook config files unless `--with-ui-autostart` is passed explicitly.

## 3. Pluggable OKLCH Theme Contract

Built-in presets live in `src/stigmerig/ui/themes.css` and `src/stigmerig/ui/themes.json`:

- **Apiary Obsidian (`obsidian`)**: Low-glare dark workspace using amber focus accents.
- **Apiary Daylight (`daylight`)**: Warm parchment light theme tuned for bright environments.

### Adding a New Theme or Project Override

1. **Per-repository override**: Drop valid CSS custom property overrides into `.stigmerig/ui-theme.css`. The server exposes the file automatically at `/api/custom-theme.css` up to `65536` bytes.
2. **Built-in preset**: Add a 22-token `[data-theme="<id>"]` block in `themes.css` (`chroma <= 0.03` on neutrals, `<= 0.18` on accents) and register `{ "id", "label", "scheme", "swatch" }` in `themes.json`.

Required tokens: `--bg-base`, `--bg-chrome`, `--bg-column`, `--bg-card`, `--bg-card-hover`, `--bg-inset`, `--bg-elevated`, `--border-subtle`, `--border-strong`, `--border-accent`, `--ink-primary`, `--ink-secondary`, `--ink-muted`, `--accent`, `--accent-strong`, `--accent-soft`, `--accent-ink`, `--status-todo`, `--status-working`, `--status-review`, `--status-blocked`, `--status-done`, `--status-canceled`.

## 4. Altitude Oversight Views (`Needs You` & `Press`)

The top navigation switcher includes two dedicated oversight tabs alongside `Tasks` and `Epics`:

- **`Needs You` (`GET /api/needs-you`)**: Surfaces `review`, `blocked` + `human-hold`, and high-friction tasks as triage cards. Cards render `PASS`/`MISS` gate badges, recorded `tradeoffs`, `Copy CLI` fallbacks, and one-click `Approve Once` / `Reject` actions (`POST /api/needs-you/resolve`).
- **`Press` (`GET /api/press`)**: Renders a 3-tier progress hierarchy (**Front Page** -> **Journal** -> **Post**) from structured closure receipts. Task posts link directly to their WORM Audit entries.
- **Caching & Live Updates**: Both endpoints support weak `ETag` (`304 Not Modified`) polling alongside SSE invalidation events when tasks transition.

## 5. Security and Governance Boundaries

- **Loopback + CSRF + CSP**: Binds exclusively to `127.0.0.1`, validates loopback `Host`/`Origin` headers, enforces per-instance `X-CSRF-Token` on `POST`, and sends `script-src 'self'` with `frame-ancestors 'none'`.
- **Safe Markdown Inspector**: Renders `Context.md` previews through a strict DOM node allowlist (`document.createElement` + `textContent`) with zero `innerHTML` injection.
- **WORM `Done` Guard**: Board moves support `todo`, `blocked`, and `cancelled` transitions. Marking tasks `done` over HTTP returns `403`; operators must close work via `stigmerig task approve` with an independent `--verifier`.
- **Escalation Resolution Controls (`POST /api/needs-you/resolve`)**: Enforces `X-CSRF-Token`, loopback origin, airgap rig allowlists, `STIGMERIG_VERIFIED_PRINCIPAL` checks when required, and separation-of-duties (`403` when the actor implemented the task).

## 6. Extensible Sanitized Public Screenshots

Public screenshots in `assets/` compile deterministically from synthetic fixtures via `scripts/build_ui_screenshots.py` and `scripts/ui_shots.json`:

1. Append a declarative entry under `"shots"` in `scripts/ui_shots.json` (`id`, `filename`, `theme`, `viewport`, `actions`).
2. Run `python scripts/build_ui_screenshots.py` inside the repository root.
3. The compiler renders the synthetic `acme-payments` rig on an ephemeral loopback port and checks DOM text for leaks.
4. It strips ancillary PNG metadata chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) and updates `assets/manifest.json` SHA-256 digests.
