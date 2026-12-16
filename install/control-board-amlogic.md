# Amlogic control boards — the host-driven NAND class card

**Class: `amlogic-axg-bhb42` (S19j Pro AML/A/+), `amlogic-axg-bhb56`
(S19k / S19k Pro / S19 XP / S19j XP) and `amlogic-bhb68-s21` (S21 / S21 Pro / S21 XP / T21) ·
storage: raw NAND (6-MTD or 7-MTD depending on the carrier) · install channels:
host-driven 6-MTD rootfs-window and 7-MTD UBIFS `nvdata` A/B (public beta in v0.11.0;
NO DCENT-authored SD-card install).**

From roughly the S19j onward, Bitmain shipped many Antminers on Amlogic-based
control boards instead of Xilinx. These boards boot from raw NAND in two distinct
partition layouts — **6-MTD** (`mtd5 = system` rootfs window) and **7-MTD**
(`mtd5 = config`, `mtd6 = nvdata` UBIFS) — and **DCENT_OS enforces strict live
6-MTD vs 7-MTD mutual exclusion** so a 6-MTD writer never touches a 7-MTD board
and vice versa.

**Not sure this is your board?** Run `dcent identify` or
`dcent fingerprint <miner-ip>`. The S19j Pro in particular shipped on several
different board classes with the same sticker — the
[S19 family card](s19-family.md) explains that story.

**Evidence this page stands on:** the control-board atlas rows for the Amlogic
board classes (`amlogic-axg-bhb42`, `amlogic-axg-bhb56`, `amlogic-bhb68-s21`),
the Amlogic 6-MTD and 7-MTD boot-chain analyses, and the generated
hardware-enablement matrix whose per-model rail classifications the toolbox
prints (`dcent install --guide <miner-ip>`).

---

## Install routes on this class (v0.11.0 public beta)

1. **6-MTD rootfs-window public beta (`am3-s19k`, `am3-s19xp`, `am3-s19jxp`,
   `am3-s21`, `am3-s21pro`, `am3-s21xp`, `am3-t21`).** Host-driven install over
   SSH after verifying the Ed25519 release signature, confirming the live
   6-partition `/proc/mtd` layout, capturing a full backup of `nand_env` and
   `mtd5`, and verifying `GPIO437` SafeOff readback before any NAND write.

2. **7-MTD UBIFS `nvdata` A/B public beta (`am3-s19jpro-aml`, `am3-s19jproa`,
   `am3-s19jproplus`, `am3-s19kpro`).** Host-driven A/B slot staging onto the
   UBIFS `nvdata` partition (`mtd6`) with Ed25519 verification, backup-first,
   atomic slot switch, and automatic rollback if the new slot does not confirm
   health. Stock `boot`/`recovery` partitions are never overwritten.

3. **Honestly gated variants (read-only management only).** Amlogic variants
   whose GPIO437 polarity or TAS5782M voltage law has not yet been traced
   (`amlogic-s21plus`, `amlogic-s21proplus`, `amlogic-s21plusplus`,
   `amlogic-s21imm`, `amlogic-s21xpimm`, `amlogic-s21ehydro`, `amlogic-s23`,
   `amlogic-u3s23h`, `amlogic-u2l9h`) stay fail-closed and read-only until
   captured.

4. **No DCENT-authored SD burn card.** Amlogic SDC-burn payloads are
   AES-encrypted under a per-SoC OTP key D-Central does not hold. **Never
   raw-write (`dd`) an Amlogic board's NAND or try to flash a Zynq SD image.**

## Exact steps (dry-run first)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (`pip install -e .` from the repo), then find your miner:
   `dcent scan --range <your-subnet>/24`.
2. Identify the exact board target: `dcent fingerprint <miner-ip>`.
3. Inspect your model's rails and dry-run the install (writes nothing):
   ```bash
   dcent install --guide <miner-ip>
   dcent install <miner-ip> --image <signed-amlogic-tar> --dry-run
   ```
4. Once the dry-run plan matches your exact target and MTD geometry, run with
   `--yes`. The installer backs up `nand_env` and partition metadata before
   writing and prints the exact revert command.

## If something goes wrong

- A miner that will not boot or needs stock recovery:
  [RECOVERY.md](../RECOVERY.md) — including the "stop and ask for help" line.
- An unrecognized error: [FAQ](../FAQ.md) then the [glossary](../GLOSSARY.md);
  `dcent install --list-routes --explain <miner-ip>` shows every route and why
  each applies or refuses.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [T21/S21 family card](t21-s21-family.md) ·
  [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  funding keeps Amlogic hardware support growing.

*Installing firmware is something you do to hardware **you own** — always run
`--dry-run` first, verify the signature, and keep your backup.*
