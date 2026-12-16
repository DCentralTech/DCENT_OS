# Antminer S9 — first steps with DCENT_OS

**Board target: `am1-s9` · chip: BM1387 · control board: Xilinx Zynq · status: installable today (public beta).**

The S9 is the one Antminer with a complete first-install product route today: the
toolbox can install DCENT_OS onto it from the firmware it already runs — with a
dry-run plan, a backup, and a way back. This guide is the short version of the
[main quickstart](../QUICKSTART.md) (the full 5-step walkthrough lives there).

## What you need

- An **Antminer S9** (air-cooled, standard Bitmain Xilinx control board) that you own,
  on your home network. S9i/S9j/S9 SE/S9k are *different board targets* — see the
  [coverage table](../ANTMINER-COVERAGE.md) for their honest (trial-boot) status.
- A computer on the same network with **Python 3.9+** (Windows, macOS or Linux).
- [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox) installed
  (`pip install -e .` from the repo).
- 15 minutes, and the willingness to read one plan before you commit to it.

Not sure your unit is really an S9? `dcent identify` asks a few plain questions and
maps you to the exact board target.

## What preflight checks (2 minutes, read-only)

```bash
dcent preflight 203.0.113.50 --model am1-s9
```

Three things, in plain PASS / FIX / WARN rows: **your computer** (Python, OS, SSH
library), **your miner's model support** (am1-s9 → installable — the honest generated
verdict, not a promise), and **reachability** (SSH, web, CGMiner API). Every non-PASS
row says exactly what to do next. Stock Bitmain firmware often ships with SSH
disabled — preflight will tell you and point at `dcent unlock <ip> --plan` (web-based,
no disassembly).

## What happens

1. **Find the miner** (if needed): `dcent scan --range 203.0.113.0/24`.
2. **Health-check it**: `dcent doctor <ip>` — read-only; ends with a suggested next
   command.
3. **Get the signed S9 image** from the
   [releases page](https://github.com/DCentralTech/DCENT_OS/releases) and verify it
   (`dcent package inspect dcentos-sysupgrade-am1-s9.tar`).
4. **Dry-run the install — nothing is written**:
   `dcent install <ip> --image dcentos-sysupgrade-am1-s9.tar --dry-run`
5. **Commit only after reading the plan**:
   the same command with `--yes`. The install takes a backup first; `upload_accepted`
   means written-and-pending-reboot — power-cycle when the tool tells you to.
6. **Prove it's mining**: `dcent verify-mining <ip> --wait 180` (rising accepted
   shares on your pool's worker page).

## How to go back

The install keeps a restore path: `dcent recovery stock <ip>` runs the exact
saved-stock SSH restore transaction for the S9, and `dcent revert <ip> --plan` shows
the stock-restore plan first. Keep the backup until you're sure you're staying.

## Questions?

- **Full step-by-step install: [the S9 quickstart card](../install/s9.md)** (the certified 15-minute path)
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md) · [Coverage table](../ANTMINER-COVERAGE.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; if it
  helps you, this keeps the ports coming.

*Installing firmware is something you do to hardware **you own** — start with the
dry-run, keep the backup.*
