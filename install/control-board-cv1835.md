# Cvitek CV1835 control boards — the reversible `/nvdata` overlay class card

**Class: `cvitek-cv1835-cvctrl` · storage: eMMC in a fixed seven-partition
layout — **no SD card path exists, and that is by design** · install channel:
reversible `/nvdata` service + `p3` overlay (public beta in v0.11.0 for
`cv1835-s19jpro`, `cv1835-s19kpro`, `cv1835-s19xp`, `cv1835-s19jxp`,
`cv1835-t21`, `cv1835-s21plus-hydro`; `fip.bin`, `gpt.img`, and `p1` are never
modified).**

Some S19-generation and S21-generation Antminers carry a Cvitek/Sophgo CV1835
control board. Two facts keep CV1835 boards alive:
1. **An SD card install is structurally impossible on this board.** Never try
   to boot a CV1835 board from an SD card image.
2. **DCENT_OS never touches `fip.bin`, `gpt.img`, or `p1` (the stock boot
   chain).** Instead, DCENT_OS installs as an Ed25519-verified (`dcentos-cv-service/v1`)
   reversible `/nvdata` service and `p3` overlay. Removing the overlay returns
   immediately to the untouched stock system.

**Not sure this is your board?** `dcent identify` or
`dcent fingerprint <miner-ip>`.

**Evidence this page stands on:** the control-board atlas row
`cvitek-cv1835-cvctrl`, the CV1835 7-partition GPT/eMMC analysis, the verified
stock FDT hash (`5b62a37d`) + `uart_trans` handoff checks, and the generated
hardware-enablement matrix (`dcent install --guide <miner-ip>`).

---

## Supported targets vs gated containers

- **Installable today (public beta, reversible `/nvdata` + `p3` overlay):**
  `cv1835-s19jpro`, `cv1835-s19kpro`, `cv1835-s19xp`, `cv1835-s19jxp`,
  `cv1835-t21`, and `cv1835-s21plus-hydro`.
- **Honestly gated (read-only / research):** ANTSPACE container rows
  `cv1835-u3s19xph` and `cv1835-u3s19xpplush` remain read-only until captured.
- **No SD lane, ever:** `external_media_mode: none` stays permanent for this
  carrier.

## Exact steps (dry-run first)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (`pip install -e .` from the repo), then `dcent scan --range <your-subnet>/24`.
2. `dcent fingerprint <miner-ip>` — confirm your exact board target (for
   example `cv1835-s19jpro`).
3. Verify the signed `.cpio.gz` overlay from the releases page and dry-run the
   plan (writes nothing):
   ```bash
   dcent install --guide <miner-ip>
   dcent install <miner-ip> --image <signed-cv1835-p3-overlay.cpio.gz> --dry-run
   ```
4. Commit with `--yes` once the dry-run confirms your exact board target,
   verified stock FDT identity, and backup path. To revert, uninstall the
   `/nvdata` service / overlay and reboot directly into untouched stock.

## If something goes wrong

- A CV-board miner that will not boot (including after third-party firmware):
  [RECOVERY.md](../RECOVERY.md) — the SD-rescue steps there are for Zynq and
  BeagleBone boards; for CV1835, stock `fip.bin`/`p1` remains intact when using
  DCENT_OS's reversible overlay, and vendor recovery applies if a third-party
  tool altered eMMC partitions.
- An unrecognized error: [FAQ](../FAQ.md), then the [glossary](../GLOSSARY.md).

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [S19 family card](s19-family.md) ·
  [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by
  default; funding keeps CV1835 support growing.

*Installing firmware is something you do to hardware **you own** — on CV1835,
use only the reversible `/nvdata` overlay and never touch `fip.bin`, `gpt.img`,
or `p1`.*
