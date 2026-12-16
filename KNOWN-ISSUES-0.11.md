# Known Issues and Advisories — DCENT_OS v0.11.0

**Applies to:** DCENT_OS `v0.11.0`

## Stratum mining in 0.11

Configure a Stratum V1 pool and worker for ordinary mining. The shipped configuration selects `[pool].protocol = "sv1"`. An SV2 URL by itself leaves Auto on V1.

SV2 mining is experimental and pool-unverified. For a controlled trial, explicitly select `protocol = "sv2"` on the primary pool, set `[sv2].experimental_ack = true`, and configure the peer and its authority. Use a single pool. A Standard channel requires a known nominal hashrate of at most 1 TH/s. Use Extended for higher or unknown nominal rates. A refused explicit SV2 configuration stays disconnected.

**Upgrade and rollback.** When 0.11 migrates a pre-0.11 configuration that selected `sv2` or `v2`, it selects SV1 and records an upgrade notice. A valid owner-configured SV1 endpoint and worker can resume mining. If the old address was SV2-only, a sample or ambiguous, confirm your SV1 endpoint and worker in setup. Images with a crash-cut gap show the risk first and require `--accept-crash-cut-gap`. DS4432U revisions require `--accept-ds4432u-risk`. Each consent applies to the specific device, revision, install route and image. Pool setup grants neither risk consent nor experimental SV2 consent. To use SV2 again, explicitly select it and set the separate acknowledgement. An omitted dialect uses LegacyBraiins. Select `sri_min_ntime` explicitly for SRI peers.

Older daemons reject `experimental_ack`, even when false. The 0.11 writer stores it only when true. On rollback, the destination config preflight removes the field for a compatible previous slot. Review any separate incompatibility before confirming the rollback.

The offline Standard-channel regression reconstructs the Bitcoin developer guide’s header and verifies the published nonce through the production work builder. The Extended, Job Declaration and V1 proxy paths also have offline regression vectors. These tests establish header handling. Compatibility with a public pool or a particular SRI mining route still requires independent, matched pool acceptance.

SV2 evaluates the pool's assigned 256-bit integer target directly. A hash qualifies when its unsigned value is at most that target. V1 fractional-difficulty policy applies separately. Donation accounting credits seconds actually spent mining and reports cycle completion, exhaustion of donation endpoints or pipeline closure as separate outcomes.

**Standard S9 PIC16.** S9 voltage tuning is disabled. In offline replay, a historical flush changed the DAC to 0 or 85, and a DISABLE write could succeed without the modeled PIC parsing a disable command. A DAC setting or a write acknowledgement cannot confirm that a rail powered down. An unresolved heartbeat ends the mining run. The controller watchdog remains a backstop with unmeasured physical cutoff time. Beta requires the WP-50 PIC16 bench on the exact image. The S9, S9i and S9j standard-daemon routes lack a verified synchronous panic cut. They require `--accept-crash-cut-gap` after risk display for the specific device, revision, route and image. A pool setting alone cannot authorize energization.

## DS4432U source advisory (ESP32 / Bitaxe-class — source-only in 0.11.0)

DCENT_OS `v0.11.0` ships **ESP source only** (`DCENT_OS_ESP`); no prebuilt ESP binaries are published in the `v0.11.0` Antminer firmware release assets.

The following DS4432U hardware revisions carry an electrical voltage-rail advisory and are classified as **Experimental Lab previews** with host evidence only:
- `bitaxe-max` revisions `2.2`, `102`
- `bitaxe-ultra` revisions `0.11`, `201`, `202`, `203`, `204`, `205`
- `bitaxe-supra` revisions `400`, `401`
- `nerdaxe` revision `4004`

Core voltage on these DS4432U revisions may exceed the requested value, and software has not verified actual rail voltage or a reliable cutoff on these revisions. On older sources, a `1.20 V` command can leave a calculated `1.46–1.50 V` on the rail with reset held; `bitaxe-ultra` revision `204` lacks a verified rail cut. Mining on a listed DS4432U revision requires reviewing the on-device warning and confirming `--accept-ds4432u-risk` bound to the displayed device, revision, route, and image (revocation reboots into the inhibited state).

## Amlogic stock recovery and withdrawn burn cards

The Toolbox stock auto-burn card composer withdraws the encrypted vendor burn kits for **S21**, **S21 Pro**, and **T21** (those kits erase the bootloader and entire flash and reboot automatically). Use Bitmain's vendor recovery procedure for the exact controller model and revision, and keep an exact-device restore-verified backup off the miner before any Amlogic window install. See [`RECOVERY.md`](RECOVERY.md).

## Signing key posture (D1), dashboard modes (D11), and donation default (D19)

- **Signing key (`131d0f08`):** `v0.11.0` retains `131d0f08` in offline custody and defers `RK-2` rotation to `0.11.x` / `0.12`. See [`KEY-ADVISORY-0.11.0.md`](KEY-ADVISORY-0.11.0.md).
- **Mode names (D11):** Dashboard modes are **Heating**, **Standard**, and **Advanced** (legacy config IDs remain accepted as aliases).
- **Voluntary donation (D19):** Defaults to **0%** (off until explicitly enabled).
- **GPL corresponding source (RG-26 / D8):** Any firmware artifact whose corresponding kernel/bootloader source or legal-approved written offer cannot be produced is withheld from publication.

[Support the D-Central Fund](https://d-central.tech/fund/)
