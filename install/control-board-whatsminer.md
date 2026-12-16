# MicroBT WhatsMiner control boards — the held-lab class card

**Class: `microbt-cb6` (MicroBT's own CB6 control board, Allwinner H616
sun50iw9p1, quad Cortex-A53) · storage: held corpus says secure-boot eMMC/SD
order but with zero boot receipts · proven install channels: none — the lab
unit has never been contacted.**

WhatsMiner M60/M60S units carry MicroBT's own control board — a different
silicon family from every Bitmain board class, with its own (Allwinner H616)
boot chain. Nothing that works on a Bitmain class transfers: the atlas row for
this board exists so the toolbox can *name* the class honestly, not because
any install route exists.

**Evidence this page stands on:** the control-board atlas row `microbt-cb6`
at evidence tier T2-held — the 2025 stock CSV roster (66 M60-family rows),
the INI `[M60VK20]`/`[M60VK40]` binning records, and a held lab unit
(M60S_VK10) that D-Central owns but has **never contacted** (gate G-A: the
Phase-0 UART bench is an explicit operator-authorized step). The SoC identity
is held-byte-proven (DTB/boot0/TOC1 corpus). The SD boot order on this board
is classified tractable-now by the scope study, but **no boot or install
receipt exists** — treating it as one would be the atlas's only
desk-inference-vs-reality divergence, so the guide renders it with its
zero-receipts caveat.

---

## What exists on this class (the honest inventory)

- **Read-only toolbox support (available now):** identify, fingerprint,
  health checks — the "looking, not touching" set, once a unit is reachable.
- **The held lab unit:** owned, shelved, and waiting on the operator-gated
  Phase-0 UART bench before any boot claim is made. No packet has ever been
  sent to it from this workspace.
- **No DCENT_OS install lane:** every rail for this target is staged or
  not-built. The guide shows those states and refuses to proceed — that
  refusal is the product working.

## The exact steps you can take today (all read-only)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (`pip install -e .` from the repo), then `dcent scan --range <your-subnet>/24`.
2. `dcent fingerprint <miner-ip>` — WhatsMiner units identify as their own
   class; nothing Bitmain-specific applies.
3. `dcent install --guide <miner-ip>` — the per-rail honest classifications.

**What good looks like:** the fingerprint names the unit as WhatsMiner-class;
the guide shows every rail staged or not-built; nothing you ran wrote
anything.

## If something goes wrong

- A WhatsMiner that will not boot: [RECOVERY.md](../RECOVERY.md) — note the
  recovery page's Bitmain-class paths do not apply here; the coverage table
  marks this class held-lab, and the vendor's own recovery flow is the only
  lane today.
- An unrecognized error: [FAQ](../FAQ.md), then the [glossary](../GLOSSARY.md).

## What would change this page

The operator-authorized Phase-0 UART bench on the held unit: a boot receipt,
a storage-map receipt, and then a rehearsed install route and signed image —
the same graduation ladder every other class climbs. Until then, this page's
whole job is to name the board, name its evidence tier, and say what does not
exist.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by
  default; funding is what buys benches, boards, and the time to turn
  held-lab classes into install classes.

*Installing firmware is something you do to hardware **you own** — on this
class the honest install step today is none.*
