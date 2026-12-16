# DCENT_OS hardware coverage — Antminer S9–S23 and other registered miners

<!-- GENERATED FILE — DO NOT HAND-EDIT.
Source of truth: dcentrald/dcentrald-common/src/board_desc.rs (DCENT_OS_Antminer)
(BoardDesc::all_registered()), projected through the generated
SUPPORT_MATRIX_GENERATED.md + the install-route catalog.
Regenerate: python3 tools/public-release/gen-antminer-coverage.py --write
Drift gate:  projects/dcent-toolbox pytest tests/test_antminer_coverage_doc.py -->

This table lists every control-board target in the DCENT_OS hardware registry and its current status. The S23 Hydro and U3S23H entries cover management and diagnostics. Check the exact board target to see whether trial boot or first install is available.

Don't know which one you have? Run `dcent identify` — it asks a few plain questions (sticker, fans vs water, control board) and maps you onto this table. Then `dcent preflight --model <board target>` checks your exact unit's readiness.

## Status legend

| Status | What it means for you | Models today |
|---|---|---|
| **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model <target>`. | 46 |
| **trial-boot (beta)** | You can TRY DCENT_OS by booting it from an SD card — nothing on the miner is written, the card simply stays inserted while it runs. Beta images live on the releases page. | 0 |
| **beta-manage** | The DCENT_OS mining engine exists on a public beta channel (for units that already run it), and the toolbox manages/monitors the miner — but a FIRST install from stock firmware is not offered yet. | 0 |
| **route designed** | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. | 8 |
| **research captured** | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. | 16 |
| **not yet** | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. | 13 |

**46 Antminer S9–S21 board targets** carry a published, signed public-beta image in `v0.11.0` (spanning Xilinx Zynq air and hydro, Amlogic 6-MTD and 7-MTD UBIFS, and BeagleBone SD) — start with `dcent identify` and `dcent preflight --model <board target>` (or see the [S9 first-steps guide](models/am1-s9.md)). 8 additional engine-enabled targets (`route designed`) await stock boot inputs or Layer-B overlay builds (with 12 signed CV1835 Layer-A service bundles staged separately), and everything else is honestly labeled as research-captured or management-only.

## S9 generation (2016–2018)

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| R4 | `am1-r4` | runtime-discovered | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S11 | `am1-s11` | runtime-discovered | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S15 | `am1-s15` | BM1391 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s15`. |
| S9 | `am1-s9` | BM1387 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s9`. |
| S9 Hydro | `am1-s9-hydro` | BM1387 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S9d | `am1-s9d` | BM1387 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S9i | `am1-s9i` | BM1387 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s9i`. |
| S9j | `am1-s9j` | BM1387 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s9j`. |
| S9k | `am1-s9k` | BM1393 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s9k`. |
| S9 SE | `am1-s9se` | BM1393 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-s9se`. |
| T15 | `am1-t15` | BM1391 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am1-t15`. |
| T9 | `am1-t9` | BM1387 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| T9+ | `am1-t9plus` | BM1387 | Xilinx Zynq | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed v0.11.0 image awaiting stock boot input) |

## S17 generation (2019)

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| S17e | `am2-s17e` | BM1396 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s17e`. |
| S17 Pro | `am2-s17p` | BM1397 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s17p`. |
| S17+ | `am2-s17plus` | BM1397 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s17plus`. |
| T17 | `am2-t17` | BM1397 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t17`. |
| T17e | `am2-t17e` | BM1396 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t17e`. |
| T17+ | `am2-t17plus` | BM1397 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t17plus`. |

## S19 generation (2020–2022)

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| S19 | `am2-s19` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19`. |
| Hydro | `am2-s19-hydro` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19-hydro`. |
| S19a | `am2-s19a` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19a`. |
| S19a Pro | `am2-s19apro` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19apro`. |
| S19e XP Hydro | `am2-s19exp-hydro` | BM1366 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19exp-hydro`. |
| S19i | `am2-s19i` | runtime-discovered | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S19j / S19j Pro (Xilinx) | `am2-s19j` | BM1362 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19j`. |
| S19j (classic control board) | `am2-s19j-classic` | BM1362 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19j-classic`. |
| S19+ | `am2-s19plus` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19plus`. |
| S19 Pro | `am2-s19pro` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19pro`. |
| S19 Pro Hydro | `am2-s19pro-hydro` | BM1362 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19pro-hydro`. |
| S19 Pro Hydro (120) | `am2-s19pro-hydro-120` | runtime-discovered | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S19 Pro+ Hydro | `am2-s19pro-plus-hydro` | BM1362 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19pro-plus-hydro`. |
| S19 Pro-A | `am2-s19proa` | BM1398 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S19 XP Hydro | `am2-s19xp-hydro` | BM1366 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s19xp-hydro`. |
| S19 XP+ Hydro | `am2-s19xp-plus-hydro` | BM1368 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| T19 | `am2-t19` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t19`. |
| T19 Hydro | `am2-t19-hydro` | BM1398 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t19-hydro`. |
| T19 Pro Hydro | `am2-t19pro-hydro` | BM1366 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-t19pro-hydro`. |
| BeagleBone control board (S19-family) | `am3-bb` | BM1362 | BeagleBone | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S19j Pro (BeagleBone control board) | `am3-bb-s19jpro` | BM1362 | BeagleBone | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-bb-s19jpro`. |
| S19 (126) | `am3-s19-126` | BM1362 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S19 (88) | `am3-s19-88` | BM1362 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S19j+ | `am3-s19jplus` | BM1362 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S19j Pro (Amlogic, lab lane) | `am3-s19jpro-aml` | BM1362 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19jpro-aml`. |
| S19j Pro (Amlogic control board) | `am3-s19jproa` | BM1362 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19jproa`. |
| S19j Pro+ (Amlogic control board) | `am3-s19jproplus` | BM1362 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19jproplus`. |
| S19j XP | `am3-s19jxp` | BM1366 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19jxp`. |
| S19k | `am3-s19k` | BM1366 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19k`. |
| S19k Pro | `am3-s19kpro` | BM1366 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19kpro`. |
| S19 XP | `am3-s19xp` | BM1366 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s19xp`. |
| S19 XP+ | `am3-s19xp-plus` | BM1368 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S19j Pro (BCB100 control board) | `bcb100-s19jpro` | runtime-discovered | STM32 (BCB100) | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S19j Pro (CV1835 control board) | `cv1835-s19jpro` | BM1362 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed reversible Layer-A service bundle built; Layer-B overlay image pending) |
| S19jxp | `cv1835-s19jxp` | BM1366 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed reversible Layer-A service bundle built; Layer-B overlay image pending) |
| S19k Pro | `cv1835-s19kpro` | BM1366 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed reversible Layer-A service bundle built; Layer-B overlay image pending) |
| S19 XP | `cv1835-s19xp` | BM1366 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed reversible Layer-A service bundle built; Layer-B overlay image pending) |
| U3 (S19 XP Hydro container, CV1835) | `cv1835-u3s19xph` | runtime-discovered | CVitek CV1835 | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| U3s19xpplush | `cv1835-u3s19xpplush` | BM1368 | CVitek CV1835 | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |

## S21 generation (2022+)

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| S21 Hydro | `am2-s21-hydro` | BM1368 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21-hydro`. |
| S21e Hydro | `am2-s21e-hydro` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21e-hydro`. |
| S21e XP Hydro | `am2-s21e-xp-hydro` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21e-xp-hydro`. |
| S21+ Hydro | `am2-s21plus-hydro` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21plus-hydro`. |
| Hv | `am2-s21plus-hydro-hv` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21plus-hydro-hv`. |
| S21 XP Hydro | `am2-s21xp-hydro` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21xp-hydro`. |
| Hv | `am2-s21xp-hydro-hv` | BM1370 | Xilinx Zynq | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am2-s21xp-hydro-hv`. |
| U3 (S21 XP Hydro container) | `am2-u3s21exph` | BM1370 | Xilinx Zynq | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| S21 | `am3-s21` | BM1368 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s21`. |
| S21 Pro | `am3-s21pro` | BM1370 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s21pro`. |
| S21 XP | `am3-s21xp` | BM1370 | Amlogic | **installable today** | You can install DCENT_OS onto this miner from the firmware it runs today (public beta). Start with `dcent preflight --model am3-s21xp`. |
| T21 | `am3-t21` | BM1368 | Amlogic | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed v0.11.0 image awaiting stock boot input) |
| S21e Hydro | `amlogic-s21ehydro` | BM1370 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21 (immersion) | `amlogic-s21imm` | BM1368 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21+ | `amlogic-s21plus` | BM1370 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21++ | `amlogic-s21plusplus` | BM1370 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21 Pro+ | `amlogic-s21proplus` | BM1370 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21 XP (immersion) | `amlogic-s21xpimm` | BM1370 | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| S21+ Hydro | `cv1835-s21plus-hydro` | BM1370 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed v0.11.0 image awaiting stock boot input) |
| T21 | `cv1835-t21` | BM1368 | CVitek CV1835 | route designed | The first-install route is designed and prepared, waiting on the signed-release machinery (an operator-gated step) — coming; watch the status/releases page, nothing to install today. (signed v0.11.0 image awaiting stock boot input) |

## S23 generation

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| S23 Hydro | `amlogic-s23` | runtime-discovered | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |
| U3S23H | `amlogic-u3s23h` | runtime-discovered | Amlogic | not yet | No DCENT_OS engine for this hardware yet — read-only management and diagnostics only. |

## Other Bitmain products

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| Antminer U2L9H (Scrypt) | `amlogic-u2l9h` | runtime-discovered | Amlogic | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |

## Other manufacturers

| Model | Board target | Chip | Control board | Status | What this means for you |
|---|---|---|---|---|---|
| Canaan Avalon Nano 3S | `avalon-nano3s` | runtime-discovered | Kendryte K230D | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |
| MicroBT WhatsMiner M60S (CB6) | `whatsminer-m60s` | runtime-discovered | MicroBT CB6 | research captured | No DCENT_OS engine for this hardware yet; the unit's firmware and hardware are captured and analyzed (research), and the toolbox offers read-only management/diagnostics. |

## How to go from this table to a running miner

1. `dcent identify` — figure out which row is yours (plain questions).
2. `dcent preflight --model <board target>` — honest readiness check for your computer, your miner, and its tier.
3. For any **installable today** target: run `dcent preflight --model <board target>` and follow its model/family guide (such as [am1-s9](models/am1-s9.md), [am2-s19jpro](models/am2-s19jpro.md), [am3-s19k](models/am3-s19k.md), or [am3-s21](models/am3-s21.md)); for trial-boot rows, grab the signed beta SD image for your exact board from the [releases page](https://github.com/DCentralTech/DCENT_OS/releases) and verify it before you flash.
4. Everything else: watch the [releases page](https://github.com/DCentralTech/DCENT_OS/releases) — new tiers appear there first, this table regenerates with them.

## Honesty notes

- "Route designed" rows have their install capsule prepared but NOT published: signed release artifacts are an operator-gated step (key ceremony) — status: coming. Nothing on this page implies you can install them today.
- "Trial-boot" rows boot from an SD card and never write to the miner's own storage; the miner's original firmware stays untouched and running DCENT_OS requires the card to stay inserted.
- Tiers come from the generated hardware registry and are drift-gated in CI; hand-editing this file is pointless — it regenerates.

[Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; if it saves you money, funding keeps the ports coming.
