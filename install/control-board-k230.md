# Canaan Avalon Nano 3 / 3S — the K230 home-miner class card

**Class: `canaan-k230-nano3s` (Canaan Kendryte K230D SiP: dual-core RISC-V
C908, Linux core ~800 MHz + RT-Smart core 1.6 GHz, 112 MiB on-package SiP
RAM) · storage: Winbond W25N02KW 256 MiB SPI-NAND, **no SD-card route exists
on either K230 device** · proven install channels: none — bench acquisition
pending.**

The Avalon Nano 3 and Nano 3S are Canaan's home/mini miners — a completely
different device class from the rack Antminers: RISC-V K230 silicon, SPI-NAND
storage, a whole-device stock update image (USB stick), and no SD slot
anywhere in the held stock image map. Nothing that works on a Zynq/Amlogic
Bitmain class transfers.

**Evidence this page stands on:** the control-board atlas row
`canaan-k230-nano3s` at evidence tier T2-held — whole-device stock sources
(the 3S stock `USB_UP.AUP` and the whole-device `aup.img` upgrade image,
SHA-pinned), which pin the full NANO3S image map (SPL/uboot/env/rtt/linux/
rootfs/app/data across the W25N02KW SPI-NAND), plus the TNA-OS v0.4.7 ELF and
board strings for the firmware lineage. The negative is load-bearing and
byte-proven: **no SD-card route exists on either K230 device** — the stock
update path is the USB whole-device image. A Nano 3S bench unit is on the
acquisition list; until it arrives every claim here is corpus-level.

---

## What exists on this class (the honest inventory)

- **Read-only toolbox support (available now):** identify, fingerprint,
  health checks — the "looking, not touching" set.
- **Held stock ground truth:** the whole-device stock images are held and
  SHA-pinned; the image map is decoded; the recovery-media research lane has
  the sources it needs to design a route.
- **No DCENT_OS install lane:** every rail for this target is staged or
  not-built. The guide shows those states and refuses to proceed — that
  refusal is the product working. In particular, no SD-card media can exist
  for this class at all; any tool that offers you one is wrong.

## The exact steps you can take today (all read-only)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (`pip install -e .` from the repo), then `dcent scan --range <your-subnet>/24`.
2. `dcent fingerprint <miner-ip>` — the fingerprint names the unit as the
   K230 class before anything else is planned.
3. `dcent install --guide <miner-ip>` — the per-rail honest classifications.

**What good looks like:** the fingerprint names the device (or honestly says
it cannot); the guide's rail list shows staged/not-built states; nothing you
ran wrote anything.

## If something goes wrong

- A Nano 3/3S that will not boot: [RECOVERY.md](../RECOVERY.md) — note the
  recovery page's Bitmain-class paths do not apply; the vendor's own USB
  whole-device re-image flow is the right lane today, and the coverage table
  marks this class research-captured.
- An unrecognized error: [FAQ](../FAQ.md), then the [glossary](../GLOSSARY.md).

## What would change this page

The bench unit (acquisition pending), a decoded first-boot witness, and then
a rehearsed install route against the held stock image map and a signed
image — the same graduation ladder every other class climbs. Until then,
this page's whole job is to name the board, name its evidence tier, and say
what does not exist.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by
  default; funding is what buys benches, boards, and the time to turn
  research classes into install classes.

*Installing firmware is something you do to hardware **you own** — on this
class the honest install step today is none.*
