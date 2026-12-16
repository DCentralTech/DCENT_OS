# Antminer S19k — first steps with DCENT_OS

**Board target: `am3-s19k` (6-MTD) / `am3-s19kpro` (7-MTD UBIFS) · chip: BM1366 · control board: Amlogic · status: installable today (public beta).**

Both S19k Amlogic layouts carry a **public-beta first-install route** in `v0.11.0`,
strictly separated by live `/proc/mtd` layout: `am3-s19k` uses the 6-MTD rootfs-window
writer with GPIO437 SafeOff readback, and `am3-s19kpro` (NoPic) uses the 7-MTD UBIFS
`nvdata` A/B installer (`mtd0..mtd5` untouched, Ed25519 `NATIVE_BOOT.sig`).

## What you need

- Your S19k on your network, and a computer with **Python 3.9+** running
  [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox).
- Everything below is read-only — no image download, no SD card needed today.

## What preflight checks (2 minutes, read-only)

```bash
dcent preflight 203.0.113.50 --model am3-s19k
```

Expect the honest **engine-beta** verdict plus computer and reachability checks.
The S19k Pro is a *different* board target (`am3-s19kpro`, not yet supported) —
`dcent identify` sorts out which one your sticker means.

## What happens today

- **Manage and monitor**: read-only status, diagnostics and pool view through the
  toolbox. Nothing is installed and nothing on the miner changes.
- **Watch the releases page** for the S19k's first-install route.

## What's coming (not available yet — stated plainly)

The S19k first-install capsule is **designed and prepared on our side, waiting on
the signed-release machinery** (a production key ceremony that is operator-gated).
Status: **coming — see the [releases page](https://github.com/DCentralTech/DCENT_OS/releases)**.
Nothing today installs DCENT_OS onto a stock S19k, and no step in this guide
implies otherwise.

## How to go back

Nothing to go back from — every S19k-available action today is read-only. When the
install route ships it will follow the same dry-run → backup → commit → revert
structure as the S9.

## Questions?

- [Coverage table](../ANTMINER-COVERAGE.md) — every board's honest status
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default.
