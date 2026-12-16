# Xilinx Zynq control boards — the SD + network class card

**Class: `xilinx-zynq-7010-am1` (S9 era) and `xilinx-zynq-7007s-am2` (S17/S19 era) ·
storage: the miner's own NAND plus an SD card slot it can start from · proven
install channels: SD swap and toolbox flash (witnessed live by D-Central).**

This is the control-board class most Antminers from 2016 through 2023 carry, and it
is the class DCENT_OS knows best. If your miner's [family card](../INSTALL.md)
says "standard Zynq board", this page is the deeper, board-class view: what the
board itself can do, which of the two install rails (SD card, or over-the-network)
is open for YOUR exact model, and the exact steps for each.

**Not sure this is your board?** Run `dcent identify` and answer its questions, or
— with the miner on and reachable — `dcent fingerprint <miner-ip>`, which reads
the exact board from the running system. The sticker alone cannot tell you: the
same sticker shipped on several board classes (see
[the S19 family card](s19-family.md) for the S19j Pro example).

**Evidence this page stands on:** the control-board atlas rows
`xilinx-zynq-7010-am1` and `xilinx-zynq-7007s-am2` (evidence tier T4-witnessed —
D-Central has run this exact class live, mining, for months: the live S9 fleet
and the live S19j Pro units), the Zynq 7010 / 7007S boot-chain analysis, and
the generated hardware-enablement matrix that the toolbox prints its rail
classifications from (`dcent install --guide <miner-ip>` shows them, per model,
with the facts behind each).

---

## The two rails of this class

### Rail 1 — the SD card (trying DCENT_OS; nothing on the miner is changed)

Write a card on your computer, put it in the miner's SD slot, and the miner
starts DCENT_OS from the card. Power off, pull the card: your original firmware
is exactly as it was. This is the lowest-risk path that exists on this class.

**Which models it is open for:** all promoted public-beta Zynq targets across
AM1 (`am1-s9`, `am1-s9i`, `am1-s9j`, `am1-s9se`, `am1-s9k`, `am1-t9plus`,
`am1-s15`, `am1-t15`), AM2 air (`am2-s17p`, `am2-s17plus`, `am2-t17`,
`am2-t17plus`, `am2-s17e`, `am2-t17e`, `am2-s19`, `am2-s19pro`, `am2-s19a`,
`am2-s19apro`, `am2-s19plus`, `am2-t19`, `am2-s19j`, `am2-s19j-classic`), and
14 AM2 Zynq Hydro targets — see the [coverage table](../ANTMINER-COVERAGE.md)
and `dcent install --guide <miner-ip>` for your exact model.

**Exact steps:** follow [the S9 card](s9.md), [the S17 family card](s17-family.md),
or [the S19 family card](s19-family.md) — same class, same steps. In short:
verify the signed image you downloaded, dry-run the card write, write the card,
and boot with the card in.

**The S17/S19-generation card comes in three shapes** (the image name tells you
which; the builder is `build_sd_image.sh` with `DCENTOS_AM2_BOARD_TARGET`):

- **`…-sd` / `…-sd-swap` (the full card — the default advice).** The card
  carries its own complete boot chain, so it starts the miner no matter what
  is on the miner's own storage. Use the boot jumper/switch to select the SD
  card (note the factory position first). Works on an untouched unit too —
  and either way, nothing on the miner's storage is written.
- **`…-sd-piggyback` (needs the original firmware's loader intact).** The
  card deliberately carries no boot ROM of its own: the miner's own loader
  hands over to the card at power-on. Leave the boot selection alone, insert
  the card, power on. Same zero-writes rule; the way back is power off and
  pull the card. If the piggyback card does not start the miner, use the
  full card instead.

For both S17/S19-generation shapes: check your exact board target in the
[coverage table](../ANTMINER-COVERAGE.md) and start with `--dry-run` before
writing media.

### Rail 2 — over the network (installing to A/B NAND)

The toolbox sends DCENT_OS to the miner over your network, checks AM2 `RSA_EN`
eFuse bit `0x400`, takes a full backup first, writes the inactive A/B slot, and
verifies before switching slots.

**Which models it is open for:** all promoted public-beta A/B Zynq targets
(AM1 `am1-s9`/`s9se`/`s9k`, AM2 S17/T17/S19/T19 air, and the 14 promoted AM2
Zynq Hydro targets; `am1-s9i`/`s9j`/`t9plus`/`s15`/`t15` use SD cards).
Uncaptured targets (`am2-s19i`, `am2-s19proa`, `am2-s19pro-hydro-120`,
`am2-u3s21exph`, `am1-s9-hydro`, `am1-t9`, `am1-s9d`, `am1-s11`, `am1-r4`)
remain refused fail-closed. The entry point is the same everywhere:

```bash
dcent install --guide <miner-ip>
```

The guide walks detect → rails → checks → backup → typed go-ahead → after-install
card, and hands off to the standard pipeline (every gate, dry-run posture, and
the `--yes` destructive authority stay in force).

---

## Media prep for this class (the short version)

- Card: 2 GB or larger, contents erased by the write.
- Find the card device (`lsblk` on Linux, `diskutil list` on macOS, Disk
  Management on Windows) — **double-check; the wrong device erases a disk**.
- Always dry-run first:

```bash
dcent sdcard install --board-target <your-board-target> --payload <your-image> --device <card-device> --dry-run
```

- Boot selection on these boards is a jumper or boot-switch near the biggest
  chip: `dcent sdcard guide` prints the reference for your model. Note the
  factory position before you move anything.

**What good looks like:** fans spin up, settle within a minute or two; a new
device appears in your router; `http://<miner-ip>` shows the DCENT_OS dashboard
(dark screen, one big hashrate number); `dcent verify <miner-ip>` passes.

---

## If something goes wrong

- Card in, no boot: power off, re-check the jumper position, try the card in
  another reader/writer, then see [RECOVERY.md](../RECOVERY.md) — power off,
  remove the card, and the board is back on its own storage.
- After a network install, the web page still looks old after five minutes: do
  NOT retry — run `dcent verify <miner-ip>` and read what it says.
- The way back is always named in the after-install card
  (`dcent install <miner-ip> --revert-to-stock` plus your KEEP-THIS backup).

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [FAQ](../FAQ.md) ·
  [Glossary](../GLOSSARY.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  if this card got your Zynq-board miner humming again, funding keeps the next
  model's card coming.

*Installing firmware is something you do to hardware **you own** — start with the
SD trial or the dry-run, keep the backup, and never install a sibling model's
image.*
