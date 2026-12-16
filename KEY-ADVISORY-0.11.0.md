# DCENT_OS v0.11.0 Signing Key Advisory (D1)

**Applies to:** DCENT_OS `v0.11.0` (and Drop-1 `v0.9.0-beta.1`)
**Decision:** D1 — Retain `131d0f08` for `v0.11.0`; defer key rotation (`RK-2`) to `0.11.x` / `0.12`

## Facts and key identities

| Role | Key ID (prefix) | Full Ed25519 public key (hex) | PEM SHA-256 | DER SHA-256 | Status in 0.11.0 |
|---|---|---|---|---|---|
| **Release signing & sole device rootfs/ELF trust anchor** | `131d0f08` (`RK-BETA-1`) | `131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec` | `e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3` | `2bf0da8301d883f05d6964435feb720b8bda97021eeac0146ba3fdba09743336` | **Current** (`release_signing`, `device_anchor`, `host_verify`) |
| **Historical June 2026 Xilinx beta key** | `26985575` | `26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83` | `9bc29b603d392bb8589a8835f76d3b717e2d91d6615ed0cd542872b49b2244b4` | `644c88278dd712e273abf5b53ba6548ef8f7e9a943d4af55b88fba26835c4908` | **Legacy verify-only** (D2; never a device rootfs anchor or release signer) |

## Disclosure

1. **Beta host signing custody:** For the `v0.11.0` public-beta release, the `131d0f08` (`RK-BETA-1`) private signing key remains on the maintainer's Linux build host outside any Git checkout (staged mode `0600` in RAM-backed `/run/user` only for the duration of a signing session and shredded immediately afterward). No offline HSM/vault key-rotation ceremony has been performed yet for this test release.
2. **Never committed to version control:** The private key has never been committed to any Git repository, public mirror, or release archive. Automated repository gates (`check_private_keys.py` and `check_release_gates.py --policy-check`) refuse any private key matching a published anchor, including inside archives.
3. **Repository-checkout & emulation isolation:** Release producers refuse any signing key path inside a Git repository checkout or with group/world permissions, and automated tests/emulation use ephemeral per-run test keys (`KEY_PEM`).
4. **Deferred rotation (`RK-2`):** Under operator decision D1, `131d0f08` remains the `v0.11.0` beta release signing key and sole installed device trust anchor (exact 113-byte PEM `e56e4fe6…`) so existing Drop-1 miners and Toolbox 2.6.0 verify `v0.11.0` builds cleanly. Multi-anchor membership support (WP-11) and single-source key registry validation (WP-12) ship in `v0.11.0` so that offline custody migration and the scheduled `RK-2` key-rotation ceremony (WP-10b) can proceed in `0.11.x` / `0.12` without locking existing devices out of OTA updates.

## Verifying a v0.11.0 release

Always verify `SHA256SUMS.sig`, `MANIFEST_0.11.0.json.sig`, and every firmware package `.sig` against the pinned 113-byte `release_ed25519.pub` (`e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3`) before flashing. See [`VERIFY_A_RELEASE.md`](DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md).

---

DCENT_OS is free and open source under GPL-3.0 with **0% default voluntary donation** (optional 1–5%, off until enabled). Support sovereign open-source mining development: [https://d-central.tech/fund/](https://d-central.tech/fund/)
