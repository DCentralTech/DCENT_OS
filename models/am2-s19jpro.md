# Antminer S19j Pro — which control board do you have? (first steps)

**Status depends 100% on the control board · chip: BM1362 · honest per-board statuses below.**

"S19j Pro" is one sticker on at least five different control-board builds. DCENT_OS
support is keyed on the **board, not the sticker** — so step one is figuring out
which small computer is inside your miner. Nothing on this page installs anything.

## Step 1 — Identify your control board

```bash
dcent identify
```

Answer the plain questions (cooling, sticker model, control board if you know it).
For a powered-on miner, `dcent fingerprint <ip>` reads the exact board from the
running system — that answer beats any sticker.

| Control board | Board target | Honest status today |
|---|---|---|
| Xilinx Zynq (standard Bitmain) | `am2-s19j` | **installable today** — public beta A/B sysupgrade and SD media ([guide](am2-s19j.md)) |
| BeagleBone (BB) | `am3-bb-s19jpro` | **installable today** — public beta SD payload with backup-first 12-MTD check |
| Amlogic (7-MTD UBIFS) | `am3-s19jproa` / `am3-s19jproplus` / `am3-s19jpro-aml` | **installable today** — public beta 7-MTD UBIFS `nvdata` A/B install (`mtd0..mtd5` untouched) |
| CVitek CV1835 | `cv1835-s19jpro` | **installable today** — public beta reversible `/nvdata` service and backup-first `p3` overlay (`fip.bin`/`gpt.img`/`p1` untouched) |
| BCB100 (STM32) | `bcb100-s19jpro` | **research captured** — management/diagnostics only |

The same table, generated from the firmware registry (so it can never overclaim),
lives in the [coverage table](../ANTMINER-COVERAGE.md).

## What preflight checks (2 minutes, read-only)

```bash
dcent preflight 203.0.113.50 --model <board target from the table>
```

You'll get the honest tier for YOUR board plus computer and reachability checks.
If you can't get the board figured out, run preflight with `--model "S19j Pro"` —
it will list the matching boards instead of guessing, because support differs by
control board.

## What happens today

- **Xilinx board**: read-only management/monitoring + the beta engine channel
  (units already running DCENT_OS update themselves).
- **Every other board**: read-only management and diagnostics.

## What's coming (not available yet — stated plainly)

First-install capsules for the S19j Pro lanes are **prepared but unpublished**:
signed release artifacts are an operator-gated step (production key ceremony).
Status: **coming — see the [releases page](https://github.com/DCentralTech/DCENT_OS/releases)**.
Until it ships, no guide, button or command installs DCENT_OS onto a stock S19j Pro.

## How to go back

Nothing to go back from — everything available today is read-only.

## Questions?

- [Coverage table](../ANTMINER-COVERAGE.md) · [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default.
