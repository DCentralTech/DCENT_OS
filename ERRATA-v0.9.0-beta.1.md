# Errata — DCENT_OS v0.9.0-beta.1 (Drop 1)

**Status:** Superseded by DCENT_OS `v0.11.0` (see [`UPGRADE-0.9-TO-0.11.md`](UPGRADE-0.9-TO-0.11.md)).

## 1. Defective Drop-1 firmware assets (11 assets — do not flash)

Eleven assets published in `v0.9.0-beta.1` (Drop 1) contain boot or early-init defects and are superseded by `v0.11.0`:

- **S9i / S9j (2 assets):** Boot script invoked raw `fpga load` instead of `fpga loadb` for the bitstream format.
- **AM2 S19-family (2 assets):** Packaging/runtime exit `80` defect.
- **AM2 S17-family (1 asset):** Packaging/runtime exit `1` defect.
- **AML3 Amlogic roots (6 assets):** Root filesystems shipped without the required early-init wiring.

Do not install those 11 Drop-1 assets on miners. Upgrade to verified `v0.11.0` images or follow [`RECOVERY.md`](RECOVERY.md) if a unit needs stock restoration.

## 2. Drop-1 advisory for Stratum V2 (SV2) mining

DCENT_OS v0.9.0-beta.1 (Drop-1) can build the wrong Bitcoin header from a Standard SV2 mining job. The adapter and work builder disagree about the byte order of the previous block hash. A valid published nonce can then miss its target.

The offline Bitcoin developer guide fixture has expected block hash `000000000000000009a11b3972c8e532fe964de937c9e0096b43814e67af3728`. The Drop-1 transformation gives `0c539d02f46d5814389814a4a982efa4aa27959a813de5ae3901bf6643291025` for the same job and nonce.

**Workaround:** Set the primary pool protocol to `"sv1"` and use the pool’s Stratum V1 endpoint. Remove any pool-level SV2 override. Check for accepted shares at your pool. The `0.11.0` header fix has offline regression coverage; live pool compatibility remains unverified.

## 3. Compliance and signing posture notes

- Drop-1 shipped without per-artifact signed SPDX/CycloneDX SBOMs or bundled Buildroot `legal-info` / corresponding source archives; `v0.11.0` enforces **RG-26** per-artifact SPDX + source/legal-info compliance.
- Signing key `131d0f08` is disclosed in [`KEY-ADVISORY-0.11.0.md`](KEY-ADVISORY-0.11.0.md).

[Support the D-Central Fund](https://d-central.tech/fund/)
