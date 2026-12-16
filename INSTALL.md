# Installing DCENT_OS — which Antminer do you have?

**One page to find your miner, understand what "installing" means, and land on the
right guide — with an honest status on every route.**

This is the front door for installation. You do not need to know Linux, and you do not
need to have opened a terminal before: every guide we link gives you the exact command
to paste, what you should see after you paste it, and what to do if it goes wrong.
Every unfamiliar word is defined in the [glossary](GLOSSARY.md).

> **The one-line honest summary:** **46 Antminer S9–S21 board targets** carry a
> published, signed public-beta image in `v0.11.0` (covering Xilinx Zynq air and hydro,
> Amlogic 6-MTD and 7-MTD UBIFS, and BeagleBone SD, with SD trial-boot images also
> published where supported). Eight additional engine-enabled targets (`am1-t9plus`,
> `am3-t21`, and six CV1835 Layer-B targets) sit in `route designed` awaiting stock boot
> inputs or Layer-B overlay builds (with 12 signed CV1835 Layer-A service bundles staged
> separately), and twenty-nine uncaptured or out-of-scope models stay honestly labeled as
> research-captured or read-only — model by model below.

---

## Step 0 — Which Antminer do you have? (60 seconds)

Find the model sticker on the side of the miner (it reads like "Antminer S9" or
"S19j Pro"). Then answer one more question DCENT_OS cares about that the sticker does
**not** answer: **which control board** — the small computer inside the miner — does
yours carry? Two miners with the same sticker can have different control boards, and
support follows the board, not the sticker.

You have two easy ways to sort this out:

- **Ask the toolbox.** After [installing DCENT_Toolbox](QUICKSTART.md#step-1--check-your-computer-1-minute-nothing-installed-yet)
  (`pip install -e .` from the [repo](https://github.com/DCentralTech/DCENT_Toolbox)),
  run `dcent identify` and answer its plain questions. If the miner is powered on and
  on your network, `dcent fingerprint <miner-ip>` reads the exact board from the
  running system — that answer beats any sticker.
- **Use the routing table below**, then confirm with `dcent preflight <miner-ip> --model <board target>`.

### Routing table — family → guide → honest status

| Your Antminer family | Typical models on the sticker | Guide | Honest status today |
|---|---|---|---|
| **S9 generation** (2016–2018) | S9, S9i, S9j, S9 SE, S9k, S9d, S11, S15, T9, T9+, T15, R4 | [S9 install card](install/s9.md) | **Public beta installable** on S9, S9i, S9j, S9 SE, S9k, S15, and T15 (sysupgrade or verified SD media). T9+ (`am1-t9plus`) sits in `route designed` awaiting stock boot input; S9d, S9 Hydro, S11, T9, and R4 stay research/read-only. |
| **S17 generation** (2019) | S17, S17 Pro, S17+, S17e, T17, T17e, T17+ | [S17-family install card](install/s17-family.md) | **Public beta installable** on all six standard Xilinx Zynq boards (`am2-s17p`, `am2-s17plus`, `am2-t17`, `am2-t17plus`, `am2-s17e`, `am2-t17e`) via signed sysupgrade or SD boot media. |
| **S19 generation** (2020–2022) | S19, S19 Pro, S19+, S19a, S19a Pro, T19, S19j, S19j Pro, S19k, S19k Pro, S19 XP, S19j XP, hydro variants | [S19-family install card](install/s19-family.md) | **Public beta installable** across Xilinx Zynq air and hydro, Amlogic 6-MTD & 7-MTD UBIFS, and BeagleBone SD — identify your exact control board first. Sophgo CV1835 targets sit in `route designed` (signed Layer-A service bundles built; Layer-B overlay pending); uncaptured variants (`am2-s19i`, `am2-s19proa`, `am2-s19pro-hydro-120`, `bcb100-s19jpro`) stay read-only. |
| **T21 / S21 generation** (2022+) | T21, S21, S21 Pro, S21 XP, S21 Hydro, S21+ Hydro, S21 XP Hydro, S21e Hydro, S21e XP Hydro | [T21/S21 install card](install/t21-s21-family.md) | **Public beta installable** on Amlogic S21, S21 Pro, S21 XP, and all Xilinx Zynq S21 hydro variants. Amlogic T21 (`am3-t21`) and CV1835 T21 / S21+ Hydro sit in `route designed` awaiting stock boot inputs; untraced Amlogic immersion/S21+/Pro+/U3S21EXPH rows stay read-only. |
| **S23 and other models** | S23 Hydro, U3S23H, and unlisted models | [Not-yet card](install/not-yet.md) | S23 Hydro and U3S23H have read-only identification and diagnostics. Check the exact board in the coverage table for its status. |

### Routing table 2 — by control-board class (the hardware the sticker hides)

The same sticker can sit on several different control boards, and support follows
the board. These cards are the deep, board-class view — the rails each class of
hardware actually has, the exact read-only steps that work today, and each card
names its evidence:

| Your miner's control board | Typical carriers | Class card | Honest state of the class |
|---|---|---|---|
| **Xilinx Zynq** (S9 era and S17/S19/S21-hydro era) | S9, S17, S19, and Zynq hydro units | [Zynq class card](install/control-board-zynq.md) | Public beta installable via signed A/B sysupgrade (with eFuse check) or verified SD boot media. |
| **Amlogic** (6-MTD rootfs-window & 7-MTD UBIFS) | S19j-family, S19k/S19k Pro, S19 XP, S21/Pro/XP, T21 units | [Amlogic class card](install/control-board-amlogic.md) | Public beta installable on traced boards via backup-first 6-MTD rootfs-window or 7-MTD UBIFS `nvdata` A/B routes (mutually exclusive). |
| **BeagleBone-class "BB"** (SD payload class) | S19j Pro BB units | [BB class card](install/control-board-beaglebone.md) | Public beta SD payload route (`am3-bb-s19jpro`) with backup-first 12-MTD verification. |
| **Cvitek CV1835** (internal storage only) | S19j Pro, S19k Pro, S19 XP, S19j XP, T21, S21+ Hydro | [CV1835 class card](install/control-board-cv1835.md) | **No SD path exists — structurally.** Public beta reversible `/nvdata` service and backup-first `p3` overlay (`fip.bin`, `gpt.img`, and `p1` untouched). |
| **STM32MP15 / BCB100** (third-party replacement) | re-boarded units | [BCB100 class card](install/control-board-stm32mp15.md) | Research class, corpus-evidenced, no held unit — read-only. |
| **Kendryte K230D** | Canaan Avalon Nano 3 and 3S | [K230 class card](install/control-board-k230.md) | Read-only identification and diagnostics. Held stock images document the USB update path. |
| **MicroBT CB6** | WhatsMiner M60 and M60S family | [WhatsMiner class card](install/control-board-whatsminer.md) | Read-only identification and diagnostics. The documented boot order still needs a bench test. |

The wizard joins both views: `dcent install --guide <miner-ip>` prints YOUR
miner's control-board class and one honestly-classified line per install rail
(network / removable media / recovery), derived from the generated
hardware-enablement matrix — never hand-typed per model.

The generated [coverage table](ANTMINER-COVERAGE.md) gives the release status of
each registered control-board target. The class cards also describe related
hardware and the evidence available for each class.

---

## What "installing DCENT_OS" actually means (the 60-second primer)

People use "install" for three very different things. Knowing which one you want saves
you an hour:

### 1. The SD card (trying it — nothing on the miner is changed)

An **SD card** (secure digital — the little memory card from a camera) is prepared on
your computer, slid into the miner's card slot, and a small switch (a *jumper*) tells
the miner "boot from the card instead of your own storage". The miner runs DCENT_OS
straight off the card.

- **What it does to the miner:** nothing permanent. The original firmware sits
  untouched on the miner's own storage the whole time.
- **How you undo it:** power off, pull the card, move the jumper back. Your original
  firmware boots exactly as before.
- **The catch:** the card has to stay inserted while DCENT_OS runs.
- **Who it's for:** everyone trying DCENT_OS for the first time. This is the
  lowest-risk path that exists.

### 2. The firmware upgrade (installing it — the miner's own storage is rewritten)

The toolbox connects to the miner over your network and installs DCENT_OS onto the
miner's internal storage, replacing the firmware that's there (with that firmware
backed up first, so you can go back).

- **What it does to the miner:** rewrites its internal storage. A full backup of your
  current firmware is taken **before** anything is written, and the whole plan is shown
  to you as a dry-run **before** you commit.
- **How you undo it:** `dcent revert <miner-ip> --plan` — restores the backup.
- **Who it's for:** people who have decided to keep DCENT_OS on any of the **46**
  published public-beta S9–S21 board targets listed in the coverage table.

### 3. The toolbox (managing it — nothing is installed at all)

[DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox) — the helper program the
other two paths also use — can *look at* a miner read-only: identify it, check its
health, read its pool settings, diagnose it. For most not-yet-supported models this is
the only thing available today, and it is exactly what it sounds like: looking, not
touching.

---

## The honest support matrix

This documentation makes one promise: **the status we print for your miner is the
status the firmware source code implements — nothing more.** The table below was
cross-checked row by row against the DCENT_OS hardware registry
(`dcentrald-common/src/board_desc.rs`, `BoardDesc::all_registered()`), and against the
generated [coverage table](ANTMINER-COVERAGE.md) that CI keeps honest.

**Registry facts verified against the generated matrix**

- The registry contains **83 board rows** in total.
- Exactly **54 rows** have `first_install_supported = true`: a first install from the
  miner's current firmware is an implemented public-beta product route (spanning Xilinx
  Zynq air & hydro, Amlogic 6-MTD and 7-MTD UBIFS, BeagleBone SD, and reversible Sophgo
  CV1835 overlays).
- 54 rows publish a mining engine on the beta channel, and 29 rows are on the
  unsupported channel (research-captured or read-only management).

**What that becomes on this site (the six honest statuses):**

| Status | What it means for you | Boards today |
|---|---|---|
| **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). | **46** |
| **trial-boot (beta)** | You can TRY DCENT_OS from an SD card — nothing on the miner is written; the card stays inserted while it runs. | 0 |
| **beta-manage** | The DCENT_OS mining engine exists on a public beta channel (for units already running it); the toolbox manages/monitors — but a FIRST install from stock firmware is not offered yet. | 0 |
| **route designed** | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; nothing to install today. | 8 |
| **research captured** | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed; read-only management/diagnostics. | 16 |
| **not yet** | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. | 13 |

46 + 0 + 0 + 8 + 16 + 13 = **83** — every registry row has exactly one honest status,
and the per-model list lives in the generated [coverage table](ANTMINER-COVERAGE.md).

### What "installable" means — and how a model graduates to it

A model graduates to an installable public-beta route only when **all** of
these are true:

1. **A mining engine exists for its chip** (the driver that actually runs the mining
   silicon) and is published on the beta channel.
2. **A first-install product route is implemented** — the toolbox can take the miner
   from its current firmware to DCENT_OS with a dry-run plan, a full backup, and a
   tested way back. (In the registry this is literally the
   `first_install_supported` flag — false for 29 of 83 rows.)
3. **Signed release artifacts are published** — images cryptographically signed at a
   production key ceremony. This step is operator-gated on our side; a route can be
   fully designed ("route designed" status) and still wait here.
4. **The whole journey has been rehearsed end-to-end** — boot, first hardware census
   (the miner proving it can see its own mining chips), and genuine mining work — in
   our hardware-accurate emulator, using the exact published image bytes. The S9
   passed this rehearsal (2026-10-13); no other model has yet.

Until a model has all four, its guide card says exactly which stages are missing.
That's the deal: staged means staged, research means research, and "not covered"
means we have nothing for it yet — nothing hidden, nothing implied.

---

## Where to go next

- **Base S9 owner:** [the S9 install card](install/s9.md) — you're 15 minutes away.
- **S17 / S19 / T21 / S21 owner:** your family card above, or
  [the not-yet card](install/not-yet.md).
- **Something went wrong during or after an install:** [RECOVERY.md](RECOVERY.md) —
  power loss, won't boot, "I want my old firmware back".
- **Want to see it before touching hardware:** [TESTING.md](TESTING.md) (drive the
  dashboard with mock telemetry, zero hardware).
- **Making a video or walking a friend through it:** [STORYBOARD.md](STORYBOARD.md).

[Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; if this
page saved you an evening, funding keeps the install routes coming.

*Installing firmware is something you do to hardware **you own** — start with the
dry-run, keep the backup, and never install a sibling model's image.*
