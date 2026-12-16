# STM32MP15 / BCB100 replacement boards — the third-party class card

The Braiins BCB100 replacement board uses an STM32MP157CAB3, eMMC and microSD.
The default and P03 A1.2 revisions have model-qualified DCENT_OS diagnostic SD
images. Physical boot and persistent installation are pending qualification.

The BCB100 is not a Bitmain board: it is a third-party replacement control board
(Braiins' BCB100) that retrofit-style builds use in place of a failed original
board, connected to the same hashboard connectors. If your "S19j Pro" was
re-boarded at some point in its life, it may carry one — and its install
picture is entirely different from any Bitmain board class.

**Not sure this is your board?** This is exactly the case where the sticker
tells you nothing: open the case and look, or run `dcent fingerprint <miner-ip>`
when the unit is reachable. The registry target for this class is
`bcb100-s19jpro`.

The control-board atlas describes the board's published design, and the
historical hardware-enablement matrix records read-only diagnostics for this target. The two exact
diagnostic images reached U-Boot handoff and a read-only Linux management
runtime in separate models.

---

## Verify and prepare a diagnostic SD image

Supply a qualified diagnostic image to Toolbox. It checks the complete SHA-256
and reports the board revision and root partition UUID.

```sh
dcent sdcard install --board-target bcb100-s19jpro \
  --payload /path/to/bcb100-diagnostic.img --dry-run
dcent sdcard install --board-target bcb100-s19jpro \
  --payload /path/to/bcb100-diagnostic.img --output /path/to/new-directory
```

The second command uses the Linux file-copy backend and reads back the complete
prepared image. Use `dcent support --flash-readiness` for the current policy and
`dcent package bcb100-evidence` for the held open-hardware and eMMC package
inventory.

## If something goes wrong

- A re-boarded miner that will not boot: [RECOVERY.md](../RECOVERY.md) — note
  the recovery page's Bitmain-class paths do not apply to a third-party board;
  the board vendor's own recovery flow is the right lane there, and the
  coverage table marks this class research-captured.
- An unrecognized error: [FAQ](../FAQ.md), then the [glossary](../GLOSSARY.md).

## What would change this page

The remaining checks cover first-stage boot and MMC on a physical BCB100,
eMMC recovery, mining, and cooling. A customer installation release would also
need its signed artifact.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by
  default; funding is what buys benches, boards, and the time to turn research
  classes into install classes.

*Installing firmware is something you do to hardware **you own** — on this
class the honest install step today is none.*
