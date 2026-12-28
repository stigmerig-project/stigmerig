# StigmeRig Solo-to-Enterprise Graduation Guide

Start with zero configuration as a solo developer. Add team, budget, security, and NIST evidence controls only when needed.

## Stage 1: Solo Developer (Zero Drag)

- Initialize a local rig: `stigmerig init` (or `stigmerig init --profile solo`).
- Keep `rig.json` minimal with no tenant locks and no budget halts.
- Run `stigmerig doctor --compact` (or `--guided`, `--fix-preview`, `--fix --dry-run`, `--check-skills`, `--markdown`) to check databases and skills.
- Run `stigmerig doctor --release-check --json` (`<400 ms`) to check editable version parity, version targets, expired leases, `gh` auth, and skill stamps. Add `--check-python-compat` for offline Python `>=3.10` AST validation.
- Record Stage 1 local release verification offline with `stigmerig gate --ci-record --provider local --agent <id> --json` (clean tree required; writes WORM `ci_verified` receipt).
- Use `stigmerig doctor --guided` for read-only plain-English repair cards (`--output` blocked, zero disk writes). Blocked `gate` and `policy check` plain-text outputs also include single-line `Fix:` remediation hints.
- Apply allowlisted idempotent fixes safely with `stigmerig doctor --fix` after previewing changes.
- Re-stamp drifted unmodified skills with `stigmerig install --pack all --sync` (preview drift via `--check`).
- Track daily work with `stigmerig refocus --no-git` (`<400 ms`) and `stigmerig press --scope front_page --limit 4 --format markdown`.

## Stage 2: Small Team (3 to 20 Engineers)

- Graduate idempotently: `stigmerig init --profile team`.
- Preview starter RBAC roles without modifying `rig.json`: `stigmerig policy migrate --to team` (pass `--apply` to write).
- This enables `enforce_code_health: true`, `max_pending_review: 3`, and `allowed_teams: ["default"]`.
- Tag work by namespace with `stigmerig task create --team platform` and filter via `stigmerig task list --team platform`.
- Track provider-agnostic spend with `--tokens-in`, `--tokens-out`, and `--cost-usd` on `task review`, `approve`, or `done`.
- Verify failing Red-First TDD receipts across languages with `stigmerig gate --verify-red <receipt> --runner auto|pytest|go|cargo|vitest`.
- Add an opt-in `versioning` block in `rig.json` to run `stigmerig version check|next|bump`. Bumps default to dry-run and hold `major` or `1.0.0` jumps for human approval.

## Stage 3: Enterprise Multi-Team Fleet

- Graduate idempotently: `stigmerig init --profile enterprise`.
- Preview enterprise RBAC migration without modifying `rig.json`: `stigmerig policy migrate --to enterprise` (pass `--apply` to write).
- Configure `budgets` (`max_tokens`, `max_usd`, `warn_ratio: 0.8`); check via `stigmerig telemetry budget --json` (exit `2` on `halt`, `--strict` exits `1` on `downgrade`).
- Lock down MCP tools in `rig.json` using `mcp.allowed_tools`, `mcp.denied_tools`, and `mcp.roles` (`STIGMERIG_MCP_ROLE`). The stdio server exposes `36` core CLI-backed tools plus `5` companion tools (`41` total on `full` surface, serving `ui://stigmerig/companion.html`) and `4` compact routers. Check RBAC counters with `stigmerig telemetry rbac --strict --json`.
- Enable opt-in Shannon-entropy DLP scanning (`stigmerig secrets scan --entropy --json`) and export spans with `stigmerig telemetry otel --include-governance` (or MCP `stigmerig_telemetry_otel`).
- Inspect redacted policy and bundle posture inside the `v0.12.0` five-tab UI Audit view (`GET /api/policy`, `GET /api/bundle`). Pass repeatable `--federate <rig_dir>` to `stigmerig ui` for read-only multi-project switching (`GET /api/projects`, `GET /api/epics`) enforcing sentinel airgap checks and single-use `POST /api/sse-ticket` streaming auth.
- Launch the control plane natively with zero extra dependencies. Install the Antigravity MCP plugin with `stigmerig install --pack all --harness antigravity --with-mcp-plugin --apply` (Layer 1). Create an OS shortcut with `stigmerig ui install-shortcut --rig-dir .stigmerig --apply` (Layer 2).
- Aggregate multi-repo oversight with `stigmerig press --federate <rig_dir>` to roll up `policy_status` and `mcp_rbac_deny`. Add `--snapshot --strict --min-repos <n>` (`stigmerig.press.federated.v1`, exit `0`/`1`/`2`) to enforce witness posture and repo count floors across fleets.

## Stage 4: NIST AI Evidence & External Anchoring

- Run `stigmerig audit report --format markdown` for a read-only local artifact summary (`met`, `partial`, `unconfigured`). Add `--require-control <id>`, `--strict`, or `--min-entries <n>` in CI to assert required controls and block truncation.
- Note that `audit report` covers an automated local subset only, not full regulatory certification.
- Run `stigmerig policy check --json` in CI (exit `0/1/2`; add `--strict` on warnings).
- Run `stigmerig policy explain --list` for remediation steps.
- Run `stigmerig policy simulate --role <r> --tool <t> --scope <s> --json` to preview 3-layer decisions.
- Run `stigmerig audit summary --json` for a compact CI digest without raw payloads.
- Export a redacted governance bundle with `stigmerig telemetry bundle --json` (or `--manifest --json` for `bundle_sha256`).
- Verify a saved manifest against live rig state with `stigmerig telemetry bundle --verify-manifest manifest.json --json`. Add `--min-entries <n>` to block truncation.
- Verify a saved bundle offline with `stigmerig telemetry bundle --verify-bundle bundle.json --json`. Add `--verify-manifest manifest.json` to cross-verify both offline. Add `--min-entries <n>` to enforce a floor.
- Export a redacted Merkle receipt with `stigmerig audit witness --output witness.json`.
- Sign and tag a receipt with `stigmerig audit witness --sign --anchor-git-tag <tag>`.
- Pass `--witness witness.json` to `stigmerig audit report` to verify signed `SP 800-53 AU-10` anchoring.
- Verify chain and receipt together with `stigmerig audit verify --witness witness.json --json` (or MCP `stigmerig_audit_verify`). Add `--min-entries 1` (or on `audit witness --verify`) to block truncation.
- Add `stigmerig gate --changed --policy-check --json` in CI to enforce `rig.json` policy beside secrets, traps, and health checks.
- Watch remote GitHub Actions runs with `stigmerig gate --ci-watch [--ref <sha|tag>] [--timeout <sec>] --json` (writes WORM `ci_verified` on green; emits `<2 KB` allowlisted pytest node IDs on red).
- Emit a deterministic SHA-256 release manifest with `stigmerig version manifest [--output release-manifest.json] [--witness witness.json] --json` (`<8192` bytes).
- Anchor `witness.json` externally via one optional operator recipe below to close `SP 800-53 AU-10`. For a copy-paste GitHub Actions workflow covering GPG or SSH witness signing and fleet checks, see [docs/CI_SIGNED_WITNESS_RECIPE.md](CI_SIGNED_WITNESS_RECIPE.md).

### Optional Operator Witness Anchoring Recipes

These external tools are optional operator steps. StigmeRig keeps zero runtime dependencies (`dependencies = []`).

#### 1. Sigstore Cosign (Keyless OIDC + Rekor)

```bash
stigmerig audit witness --output witness.json
cosign sign-blob --bundle witness.sigstore.json witness.json
cosign verify-blob --bundle witness.sigstore.json \
  --certificate-identity "<operator@org>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  witness.json
```

#### 2. AWS S3 Object Lock (WORM Compliance Mode)

```bash
stigmerig audit witness --output witness.json
aws s3api put-object --bucket "<worm-audit-bucket>" \
  --key "stigmerig/$(date -u +%Y%m%dT%H%M%SZ)-witness.json" \
  --body witness.json \
  --object-lock-mode COMPLIANCE \
  --object-lock-retain-until-date "$(date -u -d '+365 days' +%Y-%m-%dT%H:%M:%SZ)"
```

#### 3. Immutable Bare Git Mirror with Signed Tag

```bash
stigmerig audit witness --output witness.json
TAG="witness-$(date -u +%Y%m%dT%H%M%SZ)"
git tag -s "$TAG" -F witness.json
git push "<immutable-bare-mirror-remote>" "refs/tags/$TAG"
git verify-tag "$TAG"
```
