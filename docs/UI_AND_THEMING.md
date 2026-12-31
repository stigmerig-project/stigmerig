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
- **Standalone App Window**: Pass `--app-window` with `stigmerig ui` or `stigmerig ui --ensure --open --app-window` to open a chromeless Edge or Chrome window.
- **OS Launcher Shortcut (`v0.14.0`)**: Run `stigmerig ui install-shortcut --rig-dir .stigmerig --apply` (dry-run by default; add `--desktop` on Windows, remove with `uninstall-shortcut --apply`). Creates a Windows `.lnk` (with offline `stigmerig.ico` and `pythonw.exe`), macOS `~/Applications/StigmeRig.app`, or Linux `~/.local/share/applications/stigmerig.desktop`.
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

## 4. Five-Tab Unified Control Plane (`v0.12.0`)

`src/stigmerig/ui/shell.js` mounts a zero-build ES module shell (`src/stigmerig/ui/shared/plugin_contract.js`) exporting six primitives: `SafeDOM`, `ViewRegistry`, `WidgetRegistry`, `DataStore`, `ThemeBridge`, and `DensityBridge`.

- **`1` Exceptions (`exceptions_view.js`)**: Default landing view with 4-chunk `Needs You` strips and unified `WAITING HUMAN` badges. Sorts `Needs You` cards by deterministic blast-radius `risk_score` with a 1-line `risk_reason` and compact `Drift`/`Collateral` `PASS`/`WARN` SafeDOM badges. Shows Recent Verified Closures, Integrity card, clickable File Overlap Hotspots, and Solo-mode auto-hidden Governance Signals.
- **`2` All Tasks (`tasks_view.js`)**: Global `/` filter focus (`status:`, `epic:`, `tag:`, `repo:`, `agent:`, `has:overlap`) with quick chips. Supports `J`/`K` navigation, `A`/`R`/`C` split inspector, and mobile `Needs You` jump banner.
- **`3` Topology (`topology_view.js`)**: Epic-scoped programmatic SVG wave DAG (`document.createElementNS` only) with balanced 3-column layout for single-status epics. Renders blast-radius dimming, `136px` gutter overlap arcs with masked filenames, and mobile vertical wave cards.
- **`4` Press (`press_view.js`)**: 3-tier hierarchy (**Front Page** -> **Epic Journal** -> **Verified Post**) with a `76ch` monograph. Shows copyable WORM hash (with read-only input fallback), tradeoffs, and safe Markdown `Context.md`.
- **`5` Audit (`audit_view.js`)**: Read-only compliance posture within 4 cards (`/api/doctor`, `/api/nist-report`, `/api/policy`, `/api/bundle`).
- **Global Controls**: `Compact` (`32px`) / `Roomy` (`44px`) density toggle (`D`), OKLCH theme toggle (`T`), and `Ctrl+K` command palette. Includes read-only Multi-Project Switcher (`--federate <rig_dir>` on `stigmerig ui`, rejecting symlinks/sentinels).

## 5. Security and Governance Boundaries

- **Loopback + Single-Use SSE Tickets + CSRF + CSP**: Binds exclusively to `127.0.0.1`, validates loopback `Host`/`Origin`, and enforces `X-CSRF-Token` on `POST`. Issues single-use 30-second SSE tickets via `POST /api/sse-ticket` (max 64; legacy `?token=` returns `403`). Sends `script-src 'self'` with `frame-ancestors 'none'`.
- **Safe Markdown Inspector**: Renders `Context.md` previews through a strict DOM node allowlist (`document.createElement` + `textContent`) with zero `innerHTML` injection.
- **WORM `Done` Guard**: Board moves support `todo`, `blocked`, and `cancelled` transitions. Marking tasks `done` over HTTP returns `403`; operators must close work via `stigmerig task approve` with an independent `--verifier`.
- **Escalation Resolution Controls (`POST /api/needs-you/resolve`)**: Enforces `X-CSRF-Token`, loopback origin, airgap rig allowlists, `STIGMERIG_VERIFIED_PRINCIPAL` checks when required, and separation-of-duties (`403` when the actor implemented the task).

## 6. Extensible Sanitized Public Screenshots

Public screenshots in `assets/` compile deterministically from synthetic fixtures via `scripts/build_ui_screenshots.py` and `scripts/ui_shots.json`:

1. Append a declarative entry under `"shots"` in `scripts/ui_shots.json` (`id`, `filename`, `theme`, `viewport`, `actions`).
2. Run `python scripts/build_ui_screenshots.py` inside the repository root.
3. The compiler renders the synthetic `acme-payments` rig on an ephemeral loopback port and checks DOM text for leaks.
4. It strips ancillary PNG metadata chunks (`tEXt`, `iTXt`, `zTXt`, `eXIf`, `tIME`) and updates `assets/manifest.json` SHA-256 digests.

## 7. Native SEP-1865 MCP App Companion (`v0.13.0` / `v0.14.0`)

The stdio MCP server (`src/stigmerig/mcp_server.py`) serves a pre-built offline companion asset at `ui://stigmerig/companion.html` (`text/html;profile=mcp-app`) via `resources/list` and `resources/read`.

- **Install in Antigravity (`v0.14.0`)**: Run `stigmerig install --pack all --harness antigravity --root <repo> --with-mcp-plugin --apply`. Pass `--mcp-role <role>` on repos with `mcp.roles` to set `STIGMERIG_MCP_ROLE` without mutating `rig.json`. Writes `plugin.json`, `mcp_config.json`, and `assets/logo.svg` to `~/.gemini/config/plugins/stigmerig/`. Check with `--check` or remove with `--uninstall --apply`.
- **Tools (`COMPANION_TOOL_SPECS`)**: Exposes `open_stigmerig_companion` (`com.google.antigravity/ui` `aux_pane` and `global` entrypoints titled `StigmeRig`, optional args). Also exposes app-only `companion_state`, `companion_resolve`, `companion_get_context`, and `companion_press` (`39` tools total on `full` surface).
- **Theme & Opaque-Iframe Safety**: Cycles `Auto` (`prefers-color-scheme`), `Obsidian`, and `Daylight` in memory with zero `localStorage` reliance.
- **Host-Gated Bridge**: `Attach Pill` uses `ui/update-model-context`, `Send to Chat` and `New Bg Agent` use `ui/message`, and `Context.md` uses `ui/toggle-aux-pane` with a clean `-32601` inline fallback via `companion_get_context`.
- **Rebuild Asset**: Run `python scripts/build_mcp_companion.py` (pure stdlib, zero npm dependencies).
