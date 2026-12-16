# DCENT_OS Trust Tooling (`tools/trust/`)

Make DCENT_OS's structural trust advantage — commit-pinned reproducible
builds, signed artifacts + channel feed, verifiable dependency evidence —
**visible, checkable, and marketable**. Campaign:
 wave1
(DCENT_Security). Desk-side only; never touches signing keys or live
hardware.

## Contents

| File | What it does |
|---|---|
| `sbom_from_drop.py` | Generates CycloneDX 1.6 + SPDX 2.3 SBOMs from an existing drop release set's signed dependency evidence (`*.rust-dependencies.json` + `*.buildroot-legal.json`). Deterministic; preserves the evidence's honesty (no overstated reachability/license claims). |
| `verify_release.py` | Public "verify a DCENT release" tool: pins the release public key fingerprint (SHA-256 of DER), verifies the drop manifest, every per-artifact Ed25519 signature, every file digest, and the signed beta channel feed. Fail-closed. |
| `evidence_manifest.py` | Builds the machine-readable superiority evidence manifest from the git tree: verifies cited commits (existence/date/ancestry), suite existence at the evidence commit and HEAD, sha256 of cited run artifacts, parses test counts from committed evidence reports; hand-adjudicated tiers carry a provenance marker (anti-laundering, C8-F12(b)). |
| `generate_scorecard.py` | Renders the GENERATED public superiority scorecard (markdown + JSON) from the manifest: auto-STALE rows, BLOCKED do-not-cite banners, ADJ-1/C6-F2 dissent, dev-key transitional label, axis-4 methodology annex with zero numbers. |
| `check_export_claims.py` | Claims-honesty gate: bans superlative-class stems, unscoped efficiency percentages, unqualified wall-watt claims, and tier-unlocked-early wording from public copy; enforces the dev-key transitional notice on trust surfaces and the fund-link rule on README-class surfaces. Positive + negative self-tests. |
| `dependency_edges.py` | VEX wave-2 precursor: retains cargo graph edges from a v1 rust-dependency inventory into a v2 schema (`edges[]` with dep kinds/targets), emits the read-only unsigned dependency vulnerability report (every component honestly `under_investigation` / `exploitability: unknown`). Data-only; no OSV claims. |
| `docs/VERIFY_A_RELEASE.md` | Public doc — verify a release in 3 commands (download → verify → optionally reproduce). |
| `docs/KEY_CEREMONY_TEMPLATE.md` | Template runbook for the production Ed25519 key ceremony, rotation, revocation, compromise playbook. No keys. |
| `docs/AUDIT_PREP_CHECKLIST.md` | Third-party audit prep: scope (supply chain, signing, daemon network surface), artifact bundle, access model, success criteria. |
| `docs/NO_TELEMETRY_STATEMENT.md` | Public no-telemetry attestation draft + technical backing (default-off, opt-in local receipts, falsifiable egress claim). |

## Transitional signing key (binding notice)

Current release signatures use the **TRANSITIONAL development beta key**
(published fingerprint — see `docs/KEY_CEREMONY_TEMPLATE.md`); the production
multi-custodian ceremony runbook is public. This notice appears on every
public trust artifact and rotates off in one publish when the ceremony
completes. No tool here ever touches key material.

## Quick start (Windows Git Bash; `py -3`, never `python`)

```bash
# SBOM for one release set (evidence dir is treated read-only; output elsewhere):
py -3 sbom_from_drop.py <drop-run-dir>/publish/beta/<board>/<sha> --out-dir /tmp/sboms

# Verify a whole drop tree (29 s for drop-1's 9.6 GB / 709 files / 88 sigs):
py -3 verify_release.py --root <drop-run-dir>/publish \
    --manifest <drop-run-dir>/MANIFEST_DROP1_20261002.json \
    --pubkey release-beta.pub.pem --feed <drop-run-dir>/beta.json
```

## Placement note

This lives in a NEW `tools/trust/` directory rather than `scripts/` on
purpose: `scripts/ci_offline_gates.sh` sweeps `scripts/` + `br2_external_dcentos/`
(shell syntax/LF gates, hooks) and the Toolbox install-route catalog drift gate
pins `install_route_catalog.json` against `release_train.TARGETS`; an unrelated
new module belongs with the other standalone evidence tools under `tools/`
(zero gate exposure, same convention as the `*_evidence.py` tooling).

## Fund / support DCENT_

**<https://d-central.tech/fund/>** — also pinned in every tool's `--help`
footer, both SBOM formats' metadata, and the verify report JSON.
