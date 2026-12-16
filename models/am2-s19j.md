# Antminer S19j / S19j Pro (Xilinx control board) — first steps with DCENT_OS

**Board target: `am2-s19j` · chip: BM1362 · control board: Xilinx Zynq · status: installable today (public beta).**

The S19j and S19j Pro on the stock **Xilinx** control board (`am2-s19j`, plus
`am2-s19j-classic`) carry a **public-beta first-install and self-update route**
in `v0.11.0`, protected by backup-first verification, Ed25519 signature checks,
and the AM2 `RSA_EN` eFuse `0x400` preflight guard.

## What you need

- Your S19j / S19j Pro (Xilinx board) on your network, and a computer with
  **Python 3.9+** running [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox).
- Nothing else changes hands today — everything below is read-only.

## What preflight checks (2 minutes, read-only)

```bash
dcent preflight 203.0.113.50 --model am2-s19j
```

Expect the honest verdict: **engine-beta** — `WARN model_support` wording that says
exactly what that means (beta engine; first install not a supported route yet), plus
your computer checks and reachability. If your unit turns out to have a different
control board (some S19j Pros shipped with Amlogic, BeagleBone, CVitek or BCB100
boards — support differs BY BOARD), `dcent identify` or `dcent fingerprint <ip>`
will say so; see the [S19j Pro control-board guide](am2-s19jpro.md).

## What happens today

- **Manage and monitor**: the toolbox talks to your miner read-only (status,
  diagnostics, pool view). Nothing is installed, nothing is written.
- **Watch the releases page**: engine beta means the engine exists; the missing
  piece is the public first-install route.

## What's coming (not available yet — stated plainly)

The S19j first-install capsule is **designed and prepared on our side, waiting on
the signed-release machinery** (a production key ceremony that is operator-gated).
Status: **coming — see the [releases page](https://github.com/DCentralTech/DCENT_OS/releases)**.
Nothing in this guide or the toolbox will install DCENT_OS onto a stock S19j today,
and we won't imply otherwise.

## How to go back

There is nothing to go back from: every action available to this target today is
read-only. When the install route ships, its guide will carry the same
dry-run → backup → commit → revert structure the S9 has.

## Questions?

- [Coverage table](../ANTMINER-COVERAGE.md) — every board's honest status
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default.
