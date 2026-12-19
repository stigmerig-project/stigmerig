# Signed Audit Witness CI Action Recipe (`AU-10`)

This guide provides a copy-paste GitHub Actions workflow for `AU-10` signed witness anchoring.
It also covers offline bundle verification and strict federated fleet checks.
No external Python dependencies are required.

## Prerequisites

- Store a dedicated signing key in protected environment secrets (`WITNESS_GPG_PRIVATE_KEY` and `WITNESS_GPG_PASSPHRASE`).
- Store the minimum expected audit entry count in a repository variable (`AUDIT_MIN_ENTRIES`).
- Pin every third-party Action to a full commit SHA before production use.
- Never trigger this signing workflow from `pull_request` events.

## GitHub Actions Workflow

Save this file as `.github/workflows/stigmerig-witness.yml`.

```yaml
name: StigmeRig AU-10 Witness Gate

on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * *"

permissions:
  contents: read

jobs:
  anchor-and-verify:
    runs-on: ubuntu-latest
    environment: witness-anchor
    permissions:
      contents: write
    steps:
      - name: Checkout repository
        # Replace tag with a verified full commit SHA in production.
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python
        # Replace tag with a verified full commit SHA in production.
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install StigmeRig (stdlib only)
        run: python -m pip install --no-deps .

      - name: Import GPG signing key into isolated directory
        env:
          GPG_KEY: ${{ secrets.WITNESS_GPG_PRIVATE_KEY }}
          GPG_PASS: ${{ secrets.WITNESS_GPG_PASSPHRASE }}
        run: |
          GNUPGHOME="$(mktemp -d)"
          chmod 700 "$GNUPGHOME"
          echo "GNUPGHOME=$GNUPGHOME" >> "$GITHUB_ENV"
          export GNUPGHOME
          printf 'allow-preset-passphrase\nallow-loopback-pinentry\n' > "$GNUPGHOME/gpg-agent.conf"
          gpgconf --reload gpg-agent
          KEY_FILE="$GNUPGHOME/import.asc"
          (umask 077 && printf '%s' "$GPG_KEY" > "$KEY_FILE")
          printf '%s' "$GPG_PASS" | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --import "$KEY_FILE"
          rm -f "$KEY_FILE"
          KEY_ID="$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/ {print $5; exit}')"
          test -n "$KEY_ID"
          KEYGRIP="$(gpg --list-secret-keys --with-colons --with-keygrip "$KEY_ID" | awk -F: '/^grp:/ {print $10; exit}')"
          test -n "$KEYGRIP"
          printf '%s' "$GPG_PASS" | /usr/lib/gnupg/gpg-preset-passphrase --preset "$KEYGRIP"
          git config --global user.name "stigmerig-witness-bot"
          git config --global user.email "witness-bot@example.invalid"
          git config --global user.signingkey "$KEY_ID"
          git config --global gpg.program gpg

      - name: Verify live audit chain and anti-truncation floor before signing
        env:
          MIN_ENTRIES: ${{ vars.AUDIT_MIN_ENTRIES }}
        run: |
          test -n "$MIN_ENTRIES"
          python -m stigmerig audit verify --min-entries "$MIN_ENTRIES"

      - name: Anchor signed witness tag
        run: |
          mkdir -p dist
          TAG="witness-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
          python -m stigmerig audit witness \
            --output dist/audit_witness.json \
            --anchor-git-tag "$TAG" \
            --sign
          git push origin "refs/tags/$TAG"

      - name: Verify witness receipt and AU-10 signed-tag status
        env:
          MIN_ENTRIES: ${{ vars.AUDIT_MIN_ENTRIES }}
        run: |
          test -n "$MIN_ENTRIES"
          python -m stigmerig audit witness \
            --verify dist/audit_witness.json \
            --min-entries "$MIN_ENTRIES"
          python -m stigmerig audit report \
            --witness dist/audit_witness.json \
            --require-control AU-10

      - name: Export and verify offline governance bundle
        run: |
          mkdir -p dist
          python -m stigmerig telemetry bundle \
            --output dist/governance_bundle.json
          python -m stigmerig telemetry bundle \
            --manifest \
            --output dist/governance_bundle.manifest.json
          python -m stigmerig telemetry bundle \
            --verify-bundle dist/governance_bundle.json \
            --verify-manifest dist/governance_bundle.manifest.json

      - name: Upload witness and bundle artifacts
        # Replace tag with a verified full commit SHA in production.
        uses: actions/upload-artifact@v4
        with:
          name: stigmerig-au10-evidence
          path: |
            dist/audit_witness.json
            dist/governance_bundle.json
            dist/governance_bundle.manifest.json
          retention-days: 90

      - name: Clean up temporary GPG keyring
        if: always()
        run: |
          if [ -n "${GNUPGHOME:-}" ] && [ -d "$GNUPGHOME" ]; then
            gpgconf --kill gpg-agent || true
            rm -rf "$GNUPGHOME"
          fi
```

## Multi-Repo Fleet Gate

Pass `--rig-dir` pointing to an initialized anchor rig and enable `--snapshot --strict` for canonical `v1` snapshots.

```bash
mkdir -p dist
python -m stigmerig \
  --rig-dir repos/api/.stigmerig \
  press \
  --federate repos/api/.stigmerig \
  --federate repos/web/.stigmerig \
  --snapshot \
  --strict \
  --json > dist/fleet_snapshot.json
```

Snapshot exit codes are deterministic:
- `0`: all repositories pass strict policy, audit, budget, and escalation checks.
- `1`: at least one repository failed a strict governance check or was skipped.
- `2`: zero valid repositories were loaded or the snapshot input was invalid.

## SSH Git-Tag Signing Alternative

Teams that prefer SSH keys over GPG can sign witness tags using built-in OpenSSH support (`git -c gpg.format=ssh`).
No extra Python packages are required.

```bash
set -euo pipefail
test -n "${WITNESS_SSH_PRIVATE_KEY:-}"
test -n "${AUDIT_MIN_ENTRIES:-}"

KEY_DIR="$(mktemp -d)"
chmod 700 "$KEY_DIR"
cleanup() {
  git config --local --unset-all gpg.format || true
  git config --local --unset-all user.signingkey || true
  git config --local --unset-all gpg.ssh.allowedSignersFile || true
  git config --local --unset-all user.name || true
  git config --local --unset-all user.email || true
  rm -rf "$KEY_DIR"
}
trap cleanup EXIT

(umask 077 && printf '%s\n' "$WITNESS_SSH_PRIVATE_KEY" > "$KEY_DIR/id_ed25519")
mkdir -p dist
TAG="witness-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"

python -m stigmerig audit verify --min-entries "$AUDIT_MIN_ENTRIES"
git config --local gpg.format ssh
git config --local user.signingkey "$KEY_DIR/id_ed25519"
git config --local gpg.ssh.allowedSignersFile "$PWD/.github/allowed_signers"
git config --local user.name "stigmerig-witness-bot"
git config --local user.email "witness-bot@example.invalid"

python -m stigmerig \
  audit witness --output dist/audit_witness.json --anchor-git-tag "$TAG" --sign
python -m stigmerig \
  audit witness --verify dist/audit_witness.json --min-entries "$AUDIT_MIN_ENTRIES"
python -m stigmerig \
  audit report --witness dist/audit_witness.json --require-control AU-10
git push origin "refs/tags/$TAG"
```

Store trusted public keys in `.github/allowed_signers` so verification stays offline and pinned.
