# Upgrading from DCENT_OS v0.9.0-beta.1 (Drop 1) to v0.11.0

**Applies to:** DCENT_OS `v0.9.0-beta.1` (Drop 1) → `v0.11.0`

This guide covers upgrading an existing DCENT_OS Drop-1 installation to `v0.11.0`, verifying signatures before writing, and rolling back if anything fails.

## Before you upgrade

1. **Check the Drop-1 errata and signing key advisory:**
   - Review [`ERRATA-v0.9.0-beta.1.md`](ERRATA-v0.9.0-beta.1.md) for the 11 defective Drop-1 assets and the Drop-1 Stratum V2 header byte-order advisory.
   - Review [`KEY-ADVISORY-0.11.0.md`](KEY-ADVISORY-0.11.0.md): `v0.11.0` retains the `131d0f08` signing key (`e56e4fe6…` PEM) under D1, so existing Drop-1 units trust `v0.11.0` signatures without a bridge image.
2. **Verify your downloaded v0.11.0 package offline first:**
   - Verify `SHA256SUMS.sig`, `MANIFEST_0.11.0.json.sig`, and your exact model/controller package against the pinned `release_ed25519.pub` (`e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3`) using [`VERIFY_A_RELEASE.md`](DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md).
   - Inspect the package locally with DCENT_Toolbox (`dcent package inspect <package>`). Never flash an image for a sibling model or a different control board.
3. **Keep a verified backup off the miner:**
   - DCENT_Toolbox takes a backup before writing. For Amlogic window routes, an exact-device restore-verified backup is mandatory before any write (`--skip-backup` applies to configuration export only).

## Upgrade procedure (Toolbox offline OTA)

1. **Dry-run first (writes nothing):**
   ```bash
   dcent doctor <miner-ip>
   dcent install <miner-ip> --image <dcentos-0.11.0-package> --dry-run
   ```
   Confirm the target board identity, exact route, channel (`beta`, `experimental`, or `lab-preview`), and evidence class.
2. **Commit the update:**
   ```bash
   dcent install <miner-ip> --image <dcentos-0.11.0-package> --yes
   ```
   Wait for upload, inactive-slot verification, and readback to complete. Follow the reboot/power-cycle instruction printed by Toolbox.
3. **Confirm boot and accepted shares:**
   - Open the local web dashboard and confirm the running version reports `0.11.0`.
   - Confirm your pool configuration and check for rising **accepted shares** at your pool (`dcent verify-mining <miner-ip> --wait 180`). Connected or uploaded does not by itself prove hashing.

## Configuration changes between 0.9.0-beta.1 and 0.11.0

- **Dashboard mode names (D11):** Modes are renamed to **Heating** (*Heat first, sats second*), **Standard** (*Maximize hashrate and efficiency*), and **Advanced** (*Build, break and fix miners*). Legacy stored mode IDs migrate automatically; existing config values remain accepted as aliases.
- **0% default voluntary donation (D19):** Voluntary donation defaults to **0%** (`0.0%`). Any optional contribution (1–5%) is opt-in, visible while active, and one tap off.
- **Stratum V1 default & SV2 migration:** Shipped configs default to `[pool].protocol = "sv1"`. If a pre-0.11 configuration selected `sv2` or `v2`, `0.11.0` migrates it to `sv1` and records an upgrade notice. Re-enabling experimental SV2 requires explicitly setting `protocol = "sv2"` and `[sv2].experimental_ack = true` (see [`KNOWN-ISSUES-0.11.md`](KNOWN-ISSUES-0.11.md)).
- **Explicit risk consent on gap routes (A7):** Every `0.11.0` image mines once a pool is configured. Routes with a documented crash-cut gap require reviewing the on-device risk notice and confirming `--accept-crash-cut-gap` bound to the specific device, revision, route, and image (and `--accept-ds4432u-risk` on listed ESP DS4432U revisions). See [`MINING-CONSENT.md`](MINING-CONSENT.md).
- **Autotuner defaults OFF:** The autotuner ships disabled by default. S9 per-chip frequency tuning is an opt-in Experimental feature; S9 voltage tuning remains disabled.

## Rolling back to 0.9.0-beta.1

If `0.11.0` does not behave as expected on your unit:
- On A/B Zynq/BeagleBone targets, use Toolbox's revert flow (`dcent revert <miner-ip> --plan`, then `dcent revert <miner-ip> --yes`). On rollback, the destination config preflight strips `[sv2].experimental_ack` so older daemons do not reject the config file.
- For full recovery steps (including power loss during an update and Amlogic vendor recovery), see [`RECOVERY.md`](RECOVERY.md).

---

DCENT_OS is GPL-3.0 open source with **0% default voluntary donation**. Support ongoing firmware and hardware reverse engineering: [https://d-central.tech/fund/](https://d-central.tech/fund/)
