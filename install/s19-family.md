# Antminer S19 family — the honest mixed-status card

**Statuses in this family: installable today (public beta) across Xilinx Zynq air and hydro, Amlogic 6-MTD and 7-MTD UBIFS, BeagleBone SD, and reversible Sophgo CV1835 overlays · research captured / read-only on uncaptured variants (`am2-s19i`, `am2-s19proa`, `am2-s19pro-hydro-120`, `bcb100-s19jpro`).**

"S19-family" spans the widest support spread in the registry. This card's whole job is
to route you to the *one honest sentence* that matches your exact unit before you
touch anything. One rule up front: **support follows the control board, not the
sticker** — two "S19j Pro" miners can need entirely different handling.

## Which S19 do you have? (read the row that matches, ignore the rest)

| Your unit | Board target(s) | Honest status | What you can do today |
|---|---|---|---|
| S19, S19a, S19a Pro, S19+, S19 Pro, T19 (standard Xilinx Zynq board) | `am2-s19`, `am2-s19a`, `am2-s19apro`, `am2-s19plus`, `am2-s19pro`, `am2-t19` | **installable today** | Public beta A/B sysupgrade (with eFuse check and backup-first rollback) or verified SD boot media. |
| S19j / S19j Pro (Xilinx board) | `am2-s19j`, `am2-s19j-classic` | **installable today** | Public beta A/B sysupgrade and SD media. |
| S19j Pro (BeagleBone board) | `am3-bb-s19jpro` | **installable today** | Public beta SD payload with backup-first 12-MTD verification. |
| S19j Pro / S19j Pro-A / S19j Pro+ (Amlogic 7-MTD UBIFS) | `am3-s19jpro-aml`, `am3-s19jproa`, `am3-s19jproplus` | **installable today** | Public beta 7-MTD UBIFS `nvdata` A/B install (`mtd0..mtd5` untouched, Ed25519 `NATIVE_BOOT.sig`). |
| S19k (6-MTD) / S19k Pro NoPic (7-MTD) | `am3-s19k` · `am3-s19kpro` | **installable today** | Public beta Amlogic 6-MTD (`am3-s19k`) or 7-MTD UBIFS (`am3-s19kpro`) — layouts strictly separated. |
| S19 XP / S19j XP (Amlogic 6-MTD) | `am3-s19xp`, `am3-s19jxp` | **installable today** | Public beta Amlogic 6-MTD rootfs-window install with backup-first and rollback. |
| Sophgo CV1835 S19j Pro / S19k Pro / S19 XP / S19j XP | `cv1835-s19jpro`, `cv1835-s19kpro`, `cv1835-s19xp`, `cv1835-s19jxp` | **installable today** | Public beta reversible `/nvdata` service and backup-first `p3` overlay (`fip.bin`, `gpt.img`, `p1` untouched). |
| **Zynq Hydro (water-cooled) S19/T19 variants** — S19 Hydro, T19 Hydro, S19 Pro Hydro, S19 Pro+ Hydro, S19 XP Hydro, S19e XP Hydro, T19 Pro Hydro | `am2-s19-hydro`, `am2-t19-hydro`, `am2-s19pro-hydro`, `am2-s19pro-plus-hydro`, `am2-s19xp-hydro`, `am2-s19exp-hydro`, `am2-t19pro-hydro` | **installable today** | Public beta Zynq Hydro A/B sysupgrade with live external-loop sensors and reverse-flow/stale-feed `SafeStop`. |
| Uncaptured variants (`am2-s19i`, `am2-s19proa`, `am2-s19pro-hydro-120`, `am2-s19xp-plus-hydro`, `bcb100-s19jpro`, `cv1835-u3*`, S19 88/126) | see [coverage table](../ANTMINER-COVERAGE.md) | **research captured / not yet** | Read-only management/diagnostics only until silicon/hardware capture lands. |

`dcent identify` (sticker questions) or `dcent fingerprint <miner-ip>` (reads the
board from the running system) maps your unit to one row; when a sticker spans boards,
`dcent preflight <ip> --model "S19j Pro"` lists the candidates instead of guessing.

## The trial-boot path (S19 / S19a / S19+ / S19 Pro / T19 on the standard Zynq board)

Same shape as the [S17 family card](s17-family.md) — the short version:

1. **Verify first.** Download the beta SD image for your **exact** board target from
   the [releases page](https://github.com/DCentralTech/DCENT_OS/releases) and verify
   the signature with the three commands in
   [`VERIFY_A_RELEASE.md`](../DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md).
   Never substitute a sibling's image (S19 Pro image ≠ S19 image).
2. **Prepare the card** (SD card 2 GB+, its contents erased):
   ```bash
   dcent sdcard native prepare --board-target <your-target> --image <downloaded-image>
   ```
   (`am2-s19pro` uses exactly this flow; `dcent sdcard matrix` lists every variant's
   SD readiness.) Write the prepared image to the card, wait for write-verify, eject.
3. **Set the boot selection with power OFF.** Open the cover; on the common Zynq C71
   control board the SD-boot selector is the **JP4** 4-pin header near the Zynq chip
   (factory pins 1-2, SD pins 3-4). Print the reference for your model with
   `dcent sdcard guide --model <model>` — and if what you see doesn't match the
   guide, stop and ask ([RECOVERY.md](../RECOVERY.md)) rather than guessing.
4. **Boot.** Fans spin up and settle; one to three quiet minutes; the miner appears
   in your router's list; `http://<miner-ip>` loads the dashboard — mining off by
   default until you add a pool and press Start.
5. **Roll back.** Stop in the dashboard, power off, remove the card, restore the
   selector's factory position, power on — your original firmware, untouched.

Honest edge, stated plainly: a verified image and a good card write prove the image
and the card — not that your specific unit cold-boots it. The rollback is part of the
trial, not an apology.

## The S19j Pro note — one sticker, many boards

"S19j Pro" ships on at least five different control boards and DCENT_OS support
follows the board. The dedicated [S19j Pro control-board guide](../models/am2-s19jpro.md)
walks identification and per-board install routes in detail: Xilinx (`am2-s19j`),
BeagleBone (`am3-bb-s19jpro`), Amlogic 7-MTD UBIFS (`am3-s19jpro-aml`, `am3-s19jproa`,
`am3-s19jproplus`), and reversible Sophgo CV1835 (`cv1835-s19jpro`) are all
**installable today (public beta)**; only `bcb100-s19jpro` stays research-only.

## The hydro note — Zynq Hydro is public beta; uncaptured hydro SKUs stay gated

All 7 held-topology Zynq S19/T19 Hydro variants (`am2-s19-hydro`, `am2-t19-hydro`,
`am2-s19pro-hydro`, `am2-s19pro-plus-hydro`, `am2-s19xp-hydro`, `am2-s19exp-hydro`,
`am2-t19pro-hydro`) are **installable today (public beta)** with live external-loop
telemetry, APW11/APW11-HV PSU control, and reverse-flow/stale-feed `SafeStop`. Never
substitute an air-cooled image onto a hydro unit. Uncaptured hydro variants
(`am2-s19pro-hydro-120` BM1360, `am2-s19xp-plus-hydro`, `cv1835-u3*`) remain honestly
gated as read-only.

## If something goes wrong

Boot failure, power loss mid-trial, dashboard never appears, "I want my firmware
back": [RECOVERY.md](../RECOVERY.md) covers every tier with concrete steps and a
clear stop-and-ask line.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) — every board's honest status
- [S19j Pro control-board guide](../models/am2-s19jpro.md) ·
  [S19j Xilinx guide](../models/am2-s19j.md) · [S19k guide](../models/am3-s19k.md)
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  funding is what graduates staged routes to certified ones.

*Whatever your S19 is: the honest status above is the whole truth — staged means
staged, research means research.*
