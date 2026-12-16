# Changelog

All notable changes to DCENT_OS, dcentrald, and the surrounding D-Central
mining-hacker tooling are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Individual project changelogs carry the per-binary entries. This file records cross-project release milestones and security and economic disclosures.

## [v0.11.0] — 2026-12-15

### Security, Signing & Compliance
- **Signing key posture (D1 / WP-10 / WP-11 / WP-12):** Retains `131d0f08` (`e56e4fe6…` PEM) as the `v0.11.0` release signing key and sole installed device trust anchor after offline encrypted custody migration; `26985575` stays verify-only legacy (D2). Multi-anchor OTA membership lands in `0.11.0` ahead of scheduled `RK-2` rotation in `0.11.x` / `0.12`. See `KEY-ADVISORY-0.11.0.md`.
- **GPL corresponding source, Buildroot `legal-info`, and SPDX SBOMs (WP-35 / RG-26):** Every published `v0.11.0` firmware asset requires signed CycloneDX 1.6 + SPDX 2.3 SBOMs bound to final artifact SHA-256 bytes, deterministic Buildroot `legal-info` retention, and verified corresponding source archives (or legal-approved written offer with retained fulfillment bundle under D8). Third-party notices corrected (`Mujina` updated to `GPL-3.0-or-later`; `skot/amlogic-cb-tools` pinned to `2439d6061c20d0294da66875f2fa6390c25b0ffb`; generic upstream-link GPL claim replaced).
- **Drop-1 errata and supersession (WP-60):** Documents the 11 defective `v0.9.0-beta.1` (Drop-1) assets and the Drop-1 Standard SV2 header byte-order defect in `ERRATA-v0.9.0-beta.1.md`, with upgrade/rollback instructions in `UPGRADE-0.9-TO-0.11.md` and `RECOVERY.md`.

### Product, UX & Policy
- **Dashboard mode names (D11 / WP-24c):** Standardized to **Heating** (*Heat first, sats second*), **Standard** (*Maximize hashrate and efficiency*), and **Advanced** (*Build, break and fix miners*) with automatic migration from legacy stored mode IDs. Added S9 `HEATING-QUICKSTART.md`.
- **0% default voluntary donation (D19):** Voluntary donation defaults to `0.0%` across firmware and config defaults (optional 1–5%, opt-in, one tap off). Canonical funding link `https://d-central.tech/fund/` enforced on all release guides.
- **Mining capability & explicit risk consent (A7 / WP-24d):** Every published `v0.11.0` firmware image mines once an owner pool is configured. Routes with a crash-cut gap require explicit risk disclosure and `--accept-crash-cut-gap` bound to device, revision, route, and image; listed ESP DS4432U revisions (source-only in `0.11.0`) require `--accept-ds4432u-risk` (see `KNOWN-ISSUES-0.11.md` and `MINING-CONSENT.md`).
- **Stratum V1 default & SV2 hardening:** Ships `[pool].protocol = "sv1"` by default; pre-0.11 `sv2` configs migrate to `sv1` with an upgrade notice, and experimental SV2 requires explicit `[sv2].experimental_ack = true` (stripped automatically on rollback).
- **Autotuner safety defaults:** Autotuner ships OFF by default; S9 voltage tuning remains disabled.

## [Unreleased] — 2026-10 Fleet Tools Staging (Drop-2 split, not yet published)

### Added
- **`dcent-fleet-demo`** — the P1 offline-proof recorder (controller `demo` feature:
  boots the controller + a 50-node simulated fleet on 127.0.0.1 and machine-asserts the
  full Phase-B surface — discovery, mTLS enrollment, signed push, three denylist walls,
  3-ring staged rollout with journal receipts, the A8 curtailment drill, no-egress
  counters). Exit 0 only if every assertion holds; `summary.json` records verdicts.
  The retained offline recording passed all 25 checks.
- **A8 curtailment ladder in `dcent-fleet-sim`** — hash cut immediately on accepted
  command, ~25 W sleep floor within the 5 s ladder budget (reboot-persistent intent
  file), 60 s wake ramp; surfaced as `curtailment` in `dcentos.fleet-status/v1`.

### Changed
- Fleet SAFETY_DENYLIST count corrected across fleet docs: **92 exact + 34 family = 126
  rules** (the older "101-rule" figure was the pre-H2/H5/H6-sweep snapshot count). The
  three independent walls (push composition, controller verify gate, device byte-pinned
  copy) and the cross-crate identity pin tests are unchanged.
- Fleet READMEs brought current (Phase B + A8 landed; honest "remains deliberately
  unbuilt" scope).

### Release train
- `tools/public-release/export-dcent-fleet-tools.sh` declares the Drop-2
  "DCENT Fleet Tools" split release (drop2-freeze-checklist §2): standalone
  self-building workspace, pinned workspace glue, scrub + hard gates, CI + fund link.
  **Publication is operator-gated** — the exporter stops before git/push; staged on
  `prod-ready/fleet-tools-20261012`, declared in `public-releases/RELEASE_READINESS.md`.

## [Unreleased] — Production Hardening 2026-Q2

This entry consolidates the 9-wave production-readiness sprint that
closed 2026-05-07 following a comprehensive cross-platform production-readiness
review. The table below records the per-platform verdicts. The review required a corresponding code change for each completed research item.

### Security
- Default-credential lockdown: dropbear ships `NO_START` until the
  first-boot wizard completes. SSH only activates after Argon2id
  `auth.json` or an `authorized_keys` upload. (W1.1)
- Wallet-address masking in tracing logs. Worker name and pool URL are
  redacted at the tracing-subscriber layer, not at the call site, so
  every future log path inherits the masking automatically. (W1.4)
- `/data/dcent/auth.json` hardened to `0600`/`0700`. (W1.5)
- am3-aml hashboard EEPROM I²C addresses `[0x50..=0x57]` write-denied
  at the HAL bus layer (am3-aml platform module). Reads still work;
  writes return an error and bump a counter exposed to the diagnostics
  dashboard. Closes the observed hashboard-2 EEPROM-corruption class on
  S21/S19j Pro Aml/S19K Pro. (W3.1)
- Manifest pin CI gate: production builds fail closed without
  `DCENT_MANIFEST_PUBLIC_KEY_HEX` baked in at compile time. (W1.2)
- BB AM335x `daemons:22322` firewall: bring-up overlay drops the latent
  `recv→sprintf→system()` privesc surface inherited from stock Bitmain
  BB firmware. (W7.7)
- VNish IOC detection (`atlas@anthill.farm` SSH key, `hotelfee.json`,
  Hashcore universal root hash) and `SECURE_BOOT_SET` hash blocklist
  added to the `dcent install` preflight. The eFuse blocklist is
  hash-pinned with no override flag — eFuse damage is unrecoverable.
  (W7.6)

### Architecture
- `daemon.rs` split into `runtime/*` and `bringup/*` modules; new
  `MiningRuntime` trait collapses 5 mining-mode files behind a single
  trait. (W2.1, W2.2, W2.5)
- `I2cBus::open(0)` locked to the platform module so the
  single-I²C-owner contract is type-enforced — am2/am3-aml platforms
  hand out `I2cServiceHandle`s instead of raw fds. (W2.3)
- `ZynqVariant::S17` routing landed in `dcentrald-hal::platform::zynq`
  with `/etc/dcentos/board_target=am1-s17` disambiguation. Code-only
  until a live S17 unit is available — every protocol detail is marked
  `// XXX: confirm against live S17`. (W2.4)
- BM1362 byte-pinned cold-boot constants (W2.5) — broadcast `0x28`
  fast-baud, triple-write `0x18`, no `0x40C100B7` ghost.

### Hardware
- Amlogic GPIO falling-edge fan tach (gpio447-450) replacing the
  synthesized RPM that incorrectly returned non-zero when fans were
  spinning. The FanFailure path now actually fires. (W3.2)
- BB AM335x GPIO falling-edge fan tach (gpio7/20/110/112). (W3.3)
- Crash-fan target Amlogic 23600 -> 30000 RPM; BB read-back scale
  fix (`/127` -> `/100`). (W3.4)
- APW121215f fw=0x76 driver framework with telemetry-fail-closed.
  Mirror of the APW121215a fw=0x71 path, but the new firmware revision
  exposes voltage/current/power telemetry, so cold-boot fail-closed is
  no longer a no-op. (W3.5)
- Per-platform PIC heartbeat matrix: tick interval, watchdog timeout,
  NACK-flush rules codified per platform. (W3.6)

### Build / Deploy
- Cross-platform CI matrix (`armv7` + `aarch64` + `aarch64-bb`). (W4.1)
- Buildroot rebuild orchestrator with `sha256_pins.txt` for each
  defconfig — output binaries are hash-pinned to detect silent
  rebuild drift. (W4.2)
- `/tmp` -> `/data` sysupgrade staging migration. `/tmp` is 64 MB
  tmpfs on S9; staging tarballs there OOMs the daemon. (W4.3)
- Dashboard `include_str!` gitignore exception + `build.rs` check.
  Production builds fail closed if the dashboard SPA isn't on disk
  (previously failed silently with stale string). (W4.4)
- am3-bb signed manifest + flashable SD-recovery `.img`. (W4.5)
- Defconfig consolidation: `am3-aml-common` + workspace `common`
  defconfig fragments. 142 duplicate keys removed across the family
  defconfigs. (W4.6)
- `panic=abort` CI gate. The S9 `[profile.release]` MUST keep
  `panic="abort"` or the rootfs.squashfs grows past the 21 MB UBI
  volume — historical regression cost a brick. (W4.7)
- `clippy::unwrap_used` workspace lint at warn-then-deny on the
  hardware-facing crates. (W4.7)

### Software / API / UX
- Dashboard decoupled from the binary. `--dashboard-only` deploy
  ships in 30 seconds (was: full sysupgrade for every CSS tweak). (W5.1)
- `rest.rs` partial split: SV2 + JD modules moved to `routes/sv2.rs`
  and `routes/jd.rs`. Top-level router still merges from
  `routes::*::router()`. (W5.2)
- Stratum V2 auto-default for new configs; Extended channels for
  hashrate >= 5 TH/s. (W5.3)
- `extranonce2_size` sentinel + assertion at the V1 client boundary;
  catches the `0`-extranonce2 misconfiguration that emptied the nonce
  search space on S9. (W5.4)
- Donation route visibility: `/api/pools` carries a `donation` object
  describing the active route (user_pool / donation_primary /
  donation_fallback), and the UI renders a "DONATING (FALLBACK)"
  tooltip when the visible Braiins fallback worker is in use. (W5.5)
- BTU/h pill in the Hacker-mode topbar. Every miner is a heater —
  the pill makes the heat output visible in every mode, not just
  Heater. (W5.6)
- `modelProfiles` -> `/api/profiles/silicon` API fetch with
  hardcoded fallback. Closes the 14/24-out-of-date ACH name drift
  noted in the dashboard-firmware-string-sync feedback rule. (W5.7)
- W9.5: `/api/donation/info` public endpoint (read-only,
  unauthenticated). Returns the donation pool URL, the on-chain
  payout address, and a pre-built block-explorer link. The
  DonationFeeCard renders a "Verify on-chain" block below the
  slider; the AboutPage shows a "Coming from VNish?" disclosure.
  Trust-but-verify disclosure per security review.
- W9.7: dashboard "Production Hardening 2026-Q2" notice banner on
  the homepage. Dismissable; persists in `localStorage` under
  `dcentos.productionHardening.2026Q2.dismissed`.

### Testing
- 24 h soak harness (`fleet_soak.py`, mockable for CI; operator
  runs against live miners). (W6.1)
- Share-validation regression e2e: 7 chip families × 5 mutations =
  42 assertions, plus a dedicated regression-pinning suite for the
  S19 Pro `extranonce2_size` and BM1362 byte-pinned init. (W6.2)
- AcceptanceTracker rolling 30-min window + autotuner step-up
  gate — autotuner refuses a frequency step if the rolling
  acceptance rate is below threshold. (W6.3)
- Per-chip `HwErrTracker` EWMA. (W6.4)
- 5 new CI grep guards (panic-without-context, `unwrap()` in
  hardware-facing modules, hardcoded credential strings, devfee
  references in user-facing copy, etc.). (W6.5)
- 7 per-platform never-regress checklists, one per supported
  platform. (W6.6)
- Fan PWM ≤ 30 cap CI test (5 platforms × 5 safety-override
  paths). The "fan blast on safety override" footgun has burned
  the operator repeatedly; this test fails the build if any new
  safety path bypasses the home-mining cap. (W6.7)
- `cores_per_chip` drift fix: autotuner now consumes the single
  `MinerProfile` source-of-truth instead of the legacy
  per-platform constant table. (W6.8)

### KB Wire-Up
- New `dcentrald-re-catalog` crate. Reverse-engineering catalog
  data (chip register maps, init ladder constants, EEPROM headers,
  PSU model fingerprints) is now a Rust-typed catalog the
  read-only `/api/re/catalog/*` routes serve directly. Closes the
  "research wave shipped, code wave forgot" pattern. (W7.1, W7.2,
  W7.4)
- BM1360 / BM1491 / BM1373 stubs gated behind the
  `experimental_chips` Cargo feature. (W7.3)

### Economics
- Autotuner default flipped from `Hashrate` to `Efficiency` for
  Heater + Mining modes; Hacker mode keeps `Hashrate` as the
  default because Hacker users opt in to hashrate maximization
  with full knowledge of the J/TH cost. Single biggest economic
  improvement of the wave. (W1.3)
- Heat credit v2: climate-zone × heating-season × displaced-fraction
  model replaces the binary "heater-mode on/off" toggle. The
  profitability calculator now answers "how much of my mining
  power bill is offset by avoided heating?" per geography. (W8.1)
- Per-platform economic verdict badges: `profitable` /
  `heat-credit-only` / `uneconomic`. The dashboard shows the
  honest verdict instead of a single global "is mining
  profitable?" boolean. (W8.4)
- 120V/15A circuit-limit guard + solo-mining variance warning.
  (W8.2, W8.5)
- Halving-2028-aware profitability + 4-year amortization. (W8.3)
- `getWallWatts()` consistency across all economic surfaces. (W8.6)
- `dcent diag bundle --redact` toolbox subcommand. (W8.7)

### Known issues / deferred
- W7.5 VNish XOR Rust port — design complete, code deferred to
  next sprint.
- W8.8 self-signed TLS on `:8080` — design review complete; code
  split into PR1 (TLS) + PR2 (proof-of-presence) for next sprint.
- W8.9 first-boot proof-of-presence — same split as W8.8.

### Strategic
- Cross-platform production-readiness review.
- KB-Wires-To-Code Pattern document establishes the
  "research wave closes with a code wave" rule going forward.
- 0% forced devfee preserved; historical May 2026 decision noted a 2%
  voluntary default (superseded by decision D19 in `v0.11.0`, which
  sets the voluntary donation default to **0%**). The donation slider
  keeps its `0..=5` percent envelope, fully disableable.
- Donation pool address publicly verifiable on mempool.space via
  the new `/api/donation/info` route. (W9.5)

### Per-platform readiness verdicts from May 2026

| Platform | Before | After | Notes |
| --- | --- | --- | --- |
| S9 am1 | CONDITIONAL GO | CONDITIONAL GO | Production gate still requires a 24 h soak baseline on live hardware. |
| S21 am3-aml | CONDITIONAL GO | CONDITIONAL GO | Same gate (24 h soak). |
| S19 Pro am2 | CONDITIONAL GO (passthrough only) | CONDITIONAL GO (passthrough only) | Native takeover still gated on chain UART RX path. |
| S19j Pro Amlogic test unit | CONDITIONAL GO after S21 ships | CONDITIONAL GO after S21 ships | Live test pending (W22). |
| S19j Pro test units (Zynq am2) | NO-GO | RECLASSIFIED — research/recovery target | Wave 1-4 synthesis stands; not on production gate. |
| Zynq test unit with a damaged second hashboard | HARD NO-GO | RETIRED (codified) | hb2 EEPROM corruption + dsPIC fw=0x86 lockout. Toolbox preflight blocks by MAC. (W1.6) |
| S17 / S19K Pro / BB AM335x | NO-GO | NO-GO | Hardware-gated; no live unit on the fleet to drive native bring-up. |

---

## Earlier history

The dcentrald and DCENT_OS sysupgrade, DCENT Pool, expansion pack and RALPH port projects each maintain their own pre-2026-Q2 history.
