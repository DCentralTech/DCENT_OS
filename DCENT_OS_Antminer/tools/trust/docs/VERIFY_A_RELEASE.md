# Verify a DCENT_OS Release

You should not have to trust us — you should be able to check us. Every DCENT_OS
release image is built from a pinned public commit, signed with an Ed25519
release key, and published with a per-drop manifest that binds every file's
SHA-256. You can check the signatures and digests locally after downloading the assets.

> **Transitional signing key (binding notice).** Current release signatures use the TRANSITIONAL development beta key (published fingerprint — see `KEY_CEREMONY_TEMPLATE.md`); the production multi-custodian ceremony runbook is public. This notice rotates off in one publish when the ceremony completes.

**Fund / support DCENT_:** https://d-central.tech/fund/

## What you need

* `python 3.9+` (on Windows: `py -3`) and `openssl` on PATH (Git Bash, WSL,
  macOS, and most Linux distros ship both),
* `verify_release.py` from
  [DCENT_OS — tools/trust](https://github.com/DCentralTech/DCENT_OS) (mirror
  path `tools/trust/verify_release.py`),
* the independently retained Drop-1 **public key**. The verifier also checks its pinned SHA-256 fingerprint.

## Verify the v0.11.0 GitHub prerelease on Linux

Download every asset into a new directory. Keep your verifier and your independently verified Drop-1 public key outside that directory. The tag names the public mirror commit D. The public manifest records the binary freeze commit F in `source_commit`. The tag's `PROVENANCE.txt` records both commits.

```bash
gh release download v0.11.0 --repo DCentralTech/DCENT_OS --dir download-0.11.0
cd download-0.11.0
```

Read `KEY-ADVISORY-0.11.0.md` for the transitional signing key's exposure history and rotation plan. D1 retains the Drop-1 public key for verification. Set `DROP1_PEM` to your independently verified copy and compare its exact bytes before using the downloaded key.

```bash
set -eu
key=DCENTOS_BETA_RELEASE_ED25519.pub.pem
cmp "$key" "${DROP1_PEM:?set DROP1_PEM to the verified Drop-1 public key}"
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --strict --check SHA256SUMS
```

Run the verifier from the tagged public source tree. Set `VERIFIER` to the path of its `tools/trust/verify_release.py`.

```bash
python3 -I "$VERIFIER" --root . --manifest MANIFEST_0.11.0.json --pubkey "$key"
```

The signed manifest binds each flat asset name, its original producer filename, size and digest. Each firmware file has an adjacent detached signature. A `.runtime-image.sig` authenticates the corresponding `.runtime-image.json`. The CycloneDX and SPDX files each have their own signature. The verifier also compares the signed checksum list with the entire download. Save any verification report outside the download directory.

Use Toolbox with the verified local files for offline OTA. The signed `beta.json` channel feed belongs to the historical Drop-1 procedure.

### Verify a historical Drop-1 download

Keep the original `beta/<board>/<digest>/` directory layout. With the dated manifest, its adjacent signature and the signed feed from that drop, run:

```bash
python3 -I "$VERIFIER" --root "$DROP1_TREE" --manifest "$DROP1_RUN/MANIFEST_DROP1_20261002.json" \
    --pubkey "$DROP1_PEM" --feed "$DROP1_RUN/beta.json"
```

Exit code `0` + `PASS` means every claim held. Anything else — stop, do not
flash, and tell us (see report below).

### Reproduce a historical Drop-1 build

The manifest pins `source_commit` (drop 1:
`c0c78663092cb7830fc0e9248c3b452aa4d326dd`, tag
`dcentos-drop1-beta-20261002`) and each release set carries a signed
`*.source-closure.json` binding the exact inputs.

```bash
git clone https://github.com/DCentralTech/DCENT_OS && cd DCENT_OS
git checkout dcentos-drop1-beta-20261002
bash scripts/build_in_docker.sh am3-s19jpro-aml   # or your board target
sha256sum dcentos-sysupgrade-*.tar               # compare with the manifest
```

A matching hash means the image you are about to flash is bit-for-bit the
image built from public source. (Reproducibility is commit-pinned and
`SOURCE_DATE_EPOCH`-stamped; see the release notes for the exact toolchain
image each drop used. If a target does not reproduce for you, open an issue —
that is a bug we treat as release-blocking.)

## Why this matters

Competitor firmwares ship opaque binaries over plain HTTP mirrors. DCENT_OS
ships a trust chain you can follow: public commit → signed manifest → signed
per-artifact evidence → reproducible build. If our download mirror, a CDN, or
a pool of luck is compromised, these checks still catch it — because the
signature is not a formality, it is the product.

## Reporting a verification failure

Open an issue at https://github.com/DCentralTech/DCENT_OS with the verify
output (`--report report.json` saves it). Include the manifest filename and
your `openssl version`. Never paste private keys — we will never ask for one.

---

*DCENT_ is D-Central Technologies' open firmware, tooling, and hardware line.
If this work earns you custody of your own hardware, consider supporting it:
**https://d-central.tech/fund/** *
