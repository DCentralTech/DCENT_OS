# BeagleBone-class control boards — the SD boot card class card

**Class: `ti-am335x-bbctrl` (TI AM335x, the "BB" boards on S19-era miners) ·
storage: internal 12-MTD NAND plus an SD-card boot path the board loads before
its own storage · install channel: SD boot card public beta in v0.11.0 for
`am3-bb-s19jpro` (internal NAND stays untouched).**

Some S19-generation Antminers (notably S19j Pro units) carry a BeagleBone-class
TI AM335x control board instead of a Xilinx board. This was the first non-Zynq
board DCENT_OS mined real shares on, and in v0.11.0 `am3-bb-s19jpro` installs
cleanly via a signed SD boot card while leaving internal NAND untouched.

**Not sure this is your board?** `dcent identify` or
`dcent fingerprint <miner-ip>`. The S19j Pro sticker covers several board
classes; the [S19 family card](s19-family.md) has that story.

**Evidence this page stands on:** the control-board atlas row
`ti-am335x-bbctrl` (evidence tier T4-witnessed — live accepted shares and clean
guarded shutdowns on D-Central's S19j Pro BB unit), the 12-MTD AM335x
boot-chain verification, and the generated hardware-enablement matrix
(`dcent install --guide <miner-ip>`).

---

## The SD boot card rail (v0.11.0 public beta)

A BB-class board checks its SD slot before its own storage. Writing the signed
`am3-bb-s19jpro` SD image boots DCENT_OS straight from the card with the
board's internal 12-MTD NAND untouched. Power off and remove the card, and the
miner boots its factory NAND exactly as before.

Note that the generic `am3-bb` target remains management-only until matched to
a concrete model (`am3-bb-s19jpro`).

## Exact steps (dry-run first)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (`pip install -e .` from the repo), then `dcent scan --range <your-subnet>/24`.
2. Confirm the exact board target: `dcent fingerprint <miner-ip>` (returns
   `am3-bb-s19jpro`).
3. Download and verify the signed `am3-bb-s19jpro` SD release image, then
   dry-run before writing the card:
   ```bash
   dcent sdcard install --board-target am3-bb-s19jpro --payload <signed-image> --device <card-device> --dry-run
   ```
4. Re-run without `--dry-run` once the target device matches your SD card,
   power off the miner, insert the card, and power on. Once your pool is
   configured and verified, DCENT_OS mines by default.

## Safety rules for this class

- Always dry-run the card write first (`--dry-run`), and never raw-write the
  board's own 12-MTD NAND.
- Keep your SD card and read [RECOVERY.md](../RECOVERY.md) if the board does
  not boot — removing the card returns immediately to factory NAND.

## If something goes wrong

- A BB-board miner that will not boot: [RECOVERY.md](../RECOVERY.md).
- An unrecognized error: [FAQ](../FAQ.md), then the [glossary](../GLOSSARY.md);
  `dcent install --list-routes --explain <miner-ip>` shows every route and why
  each applies or refuses.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [S19 family card](s19-family.md) ·
  [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  funding keeps BeagleBone support growing.

*Installing firmware is something you do to hardware **you own** — always
dry-run first, keep your backup, and never raw-write internal NAND.*
