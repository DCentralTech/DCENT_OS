# DCENT_OS for ESP devices - DCENT_axe Mining Firmware

> AI-native open-source firmware for the BitAxe-class ESP32-S3 family, built by
> [D-Central Technologies](https://d-central.tech/).
> An original Rust firmware for BitAxe-class hardware (informed by the
> open-source ESP-Miner project, not a fork) with a built-in
> **MCP (Model Context Protocol) server** — supported BitAxe-class
> devices expose a local AI-control surface while preserving the current
> proof boundary for live mining validation.

**DCENT_axe** is the ESP32 product identity inside the
[DCENT_OS](https://github.com/DCentralTech/DCENT_OS) family. It targets the same
home-miner audience, with the same philosophy — *quiet by default,
transparent, locally controlled, no cloud account, no mandatory fee* —
but on ESP32-S3 BitAxe-class boards instead of industrial Antminers. The
D-Central DCENT_axe open-hardware boards live in `projects/dcent-axe/` and
run this firmware.

It is an **original rewrite in Rust**, informed by the public
[ESP-Miner](https://github.com/bitaxeorg/ESP-Miner) project as a protocol
reference, but not a fork: every line of `dcentaxe` is D-Central's own,
GPL-3.0 from day one.

[![Fund the Sovereign Stack](https://img.shields.io/badge/Fund%20the%20Sovereign%20Stack-%E2%9A%A1%20Bitcoin%20%7C%20Card-F7931A)](https://d-central.tech/fund/go?source=dcent_axe&placement=release_notes)

> D-Central gives this away under GPL-3.0. If it helps you, [keep it alive](https://d-central.tech/fund/) — in Bitcoin or by card. Not a licence; commercial use is always free.

---

Built by the **Mining Hackers** at [D-Central Technologies](https://d-central.tech/) — Canada's leading
Bitcoin mining technology company since 2016, based in Laval, Québec. 2,500+ miners repaired,
400+ products shipped. This is the bench we use ourselves, released so every operator can own, repair,
and understand their own hardware.

---

## Why this exists

The BitAxe is the most exciting open-hardware Bitcoin product of the last
decade. The default firmware (ESP-Miner) is great, and the ecosystem around
it is healthy. So why build another firmware?

Three reasons:

1. **Memory-safe Rust on ESP-IDF v5.3+.** The BitAxe runs on an ESP32-S3
   with ~300 KB of internal heap. Rust's ownership model plus a ground-up
   architecture make it possible to fix entire bug *classes* (use-after-free
   on shared work objects, partial-frame UART corruption, allocator
   fragmentation under sustained mining) instead of one report at a time.
2. **AI-native control, by design.** DCENT_axe ships an
   [MCP](https://modelcontextprotocol.io/) server over JSON-RPC 2.0 with
   12+ tools and 4 live resources, so any MCP-aware AI client (Claude,
   Cursor, custom agents, your own scripts) can read miner state and drive
   it directly. Set frequency, swap pools, run an autotune, query the
   block-tile, fetch history — over a documented protocol, not a scraped
   HTML form.
3. **Home-miner UX, not datacenter UX.** Quiet boot, BTU/h headlines, a
   Tamagotchi-style OLED carousel, and a cyberpunk terminal dashboard.
   Every BitAxe ships as both a miner *and* a useful piece of desk
   furniture.

DCENT_axe stays neutral toward existing pools and existing AxeOS workflows.
It is not pool-locked, not vendor-locked, and not D-Central-locked, and it
ships with a disclosed, voluntary donation: **ON by default at 2%**, adjustable
from 0–5%, and one-toggle OFF. It is time-sliced rather than a second
simultaneous pool and never overrides user-pool failover.

### Donation and update consent

The default is a trust-sensitive change for existing installations: after an
OTA to this release, a legacy config with no donation field adopts the disclosed
2% default. The first-boot wizard, dashboard, release notes, and public
`GET /api/donation/info` surface the setting, current routing state, pool,
firmware-baked payout address, and an on-chain verification link. Turn the
toggle off (or set the percentage to 0) for 100% user-pool time. We call this a
**donation**, always—never a hidden fee.

---

## How it works

```
+---------------+    +-----------------------------------+    +---------------+
|  Bitcoin pool | <- |  DCENT_axe (Rust on ESP-IDF v5.3) | -> |  BM1366 /     |
|  (V1; opt V2) |    |  - dispatcher (work + slot scan)  |    |  BM1368 /     |
+---------------+    |  - Stratum V1 / optional V2       |    |  BM1370 /     |
                     |  - autotuner (Hz / W / J/TH / T)  |    |  BM1397       |
+---------------+    |  - power: TPS546 + DS4432U        |    |  ASICs over   |
|  AI client    | -> |  - thermal: EMC2101 / EMC2103     |    |  UART daisy   |
|  (Claude etc.)|    |  - MCP JSON-RPC 2.0 server        |    |  chain        |
|  via MCP      |    |  - HA-compatible REST API         |    +---------------+
+---------------+    +------------------+----------------+
                                        |
                                        | local LAN (HTTP + MCP)
                                        v
                  +------------------------------------------+
                  |  Web dashboard (cyberpunk terminal v8)   |
                  |  + Tamagotchi OLED carousel (8 pages)    |
                  +------------------------------------------+
```

The firmware is a multi-crate Rust workspace targeting `xtensa-esp32s3-espidf`:

- `dcentaxe/` — main binary + embedded web dashboard.
- `dcentaxe-asic/` — BM1366 / BM1368 / BM1370 / BM1397 drivers, CRC, PLL,
  and the `AsicDriver` trait.
- `dcentaxe-hal/` — board detection, UART, I²C, TPS546 power, fan PWM, GPIO,
  EMC2101/EMC2103/TPS546 temperature.
- `dcentaxe-mining/` — work dispatcher, rolling hashrate, share tracking.
- `dcentaxe-stratum/` — Stratum V1 client (shared with DCENT_OS).
- `dcentaxe-stratum-v2/` — optional Stratum V2 implementation; non-V2 builds
  fail closed when a V2 pool is configured.
- `dcentaxe-bap/` — BAP UART accessory protocol crate for Bitaxe Touch-style
  displays and the [DCENT_ExpansionPack](https://github.com/DCentralTech/DCENT_ExpansionPack)
  BAP header. Live BAP server/control is scaffolded and not advertised as
  spawned in the shipping binary yet.
- `dcentaxe-design-bundle/` — design system tokens shared with DCENT_OS.

---

## Key features

- **Build targets and drivers for current BitAxe variants** — Max
  (BM1397), Ultra (BM1366), Supra (BM1368), Gamma / legacy BM1370 dual-chip lab context, Hex
  Ultra (6× BM1366), Hex Supra (6× BM1368). See the hardware table for
  live bring-up versus host-tested status.
- **Rust on ESP-IDF v5.3+.** Memory-safe core, alloc-free panic + OOM
  hooks, NVS breadcrumb on crash for post-mortem.
- **PSRAM enabled (where the module provides it).** Adds ~8 MB of heap on
  supported S3 modules; designed for low heap drift — bench soaks on lab
  hardware showed internal-heap drift under ~15 KB (per-board public soak
  evidence pending), and a captured OOM is preserved as an NVS breadcrumb for
  post-mortem.
- **Robust UART recovery.** Fallback slot scan + frame-recovery clear on
  partial reads. Took Hex board hashrate from 476 GH/s → 3.7 TH/s (rated;
  full live soak pending) by fixing the BM1368 job-id mismatch class.
- **Per-chip stats.** Real per-ASIC hashrate / shares / errors on Hex
  boards — not just an aggregate.
- **Cyberpunk terminal dashboard (v8).** Modular component front-end
  on top of a pre-rendered shell. Mining-core sphere, ASIC silicon SVG,
  flow ribbon, rich block modal with solo-verification chip drill-down.
- **Tamagotchi OLED carousel.** 8-page rotating display with pixel art,
  sparklines, and live mining stats.
- **AI-native MCP server.** JSON-RPC 2.0 over HTTP at `/mcp`, 12+ tools,
  4 live resources. Drive your miner from any MCP-compatible AI client.
- **Space Heater mode.** Room-temperature targeting, BTU/h headline,
  thermostat-style control surface.
- **Advanced autotuner.** User-selectable target — max hashrate, target
  watts, target J/TH, or target temperature.
- **Home Assistant via MQTT auto-discovery (opt-in, default-OFF).** Point the
  firmware at your MQTT broker and the miner appears in Home Assistant
  automatically — sensor entities for hashrate, ASIC temperature, input power,
  fan RPM, accepted/rejected shares and uptime, plus a mining-active
  binary_sensor (the "Bitcoin space heater" surface). Telemetry is publish-only.
  An additional default-off control surface can set autotuner watts, mode, and
  chip-temperature target through a bounded non-blocking subscriber; it is
  clamped and enabled only when deployment/board policy permits mutations.
  Identity-only targets stay read-only and stale retained HA controls are
  removed. No HTTP handler is added. *Status: implemented + host-unit-tested and
  Xtensa-built; live broker/control delivery is not yet field-proven.*
  HA can also still poll the AxeOS-style REST API directly.
- **Stratum V1, with optional Stratum V2 builds.** Non-V2 builds fail closed if
  a V2 pool is configured. SV2 is implemented and unit-tested; live delivery
  remains pending and the API reports that maturity explicitly.
- **Signed OTA release path & A/B bootloader rollback (WP-28).** Public release
  packages are Ed25519-signed and require `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`
  in the matching IDF `sdkconfig`. Newly flashed OTA images boot in
  `ESP_OTA_IMG_PENDING_VERIFY` state, must prove 120 s of continuous healthy
  local Wi-Fi + ASIC operation before calling
  `esp_ota_mark_app_valid_cancel_rollback` (and only then advancing the NVS
  anti-rollback floor), and cut power + roll back automatically on hard safety
  faults or failed bring-up. Repeated crash resets (`TASK_WDT`, `INT_WDT`,
  `PANIC`, or `BROWNOUT` — 3 within a 300 s window) latch **Safe Mode** with
  ASIC reset held and mining disabled while keeping the dashboard and
  `POST /api/system/clear-safe-mode` (durably verified before reboot) reachable.
  Manifest-checked update slot fit and single-build rollback provenance are
  enforced by `scripts/package-firmware.{sh,ps1}` and `scripts/rollback_build_inputs.py`.
- **AxeOS crossgrade & pool migration (Experimental).** Crossgrading a running
  stock AxeOS / ESP-Miner device to DCENT_axe via OTA preserves the stock `"main"`
  NVS namespace and migrates pool settings on first boot, whereas a full USB
  serial flash with NVS erase starts from blank setup. On first boot without an
  existing DCENT `"dcentaxe"` config blob, the importer reads typed AxeOS v2.15.1
  pool slots (`pool_1`..`pool_8`) with `primary_pool` / `secondary_pool`
  selectors first (mapping the secondary slot to `fallback_pool`, never
  `split_pool`), falling back to legacy global `stratum*` keys only on genuine
  legacy-only stock units. Unsupported TLS/SSL Stratum endpoints
  (`stratum+ssl://`, `stratum+tls://`, `ssl://`, `tls://`, or stock `tls: true`)
  are rejected with a redacted transport error before normalization, persistence,
  DNS, or TCP connect. Any reserved factory/placeholder payout address, corrupt
  selector, unsafe primary pool, or unverified flash save routes the device to
  owner provisioning before mining (retaining safe board identity and leaving
  stock NVS intact). *Evidence limits: pool migration, TLS rejection, and
  Stratum V1 cursor/epoch rules are host-tested with in-memory NVS doubles;
  physical AxeOS-to-DCENT_axe crossgrade, retained NVS across OTA, boot, and
  rollback on hardware remain unverified and Experimental.*
- **Local-first.** All dashboard assets ship with the firmware. No CDN
  fonts, no telemetry phone-home, no remote-management backdoor.
- **Transparent donation, default ON at 2%.** No mandatory fee and no pool
  lock-in. Donation windows are time-sliced, visible in status, subordinate to
  user-pool failover, and can be disabled with one toggle. The firmware-baked
  payout address and `/api/donation/info` endpoint support independent
  verification. Fully open source (GPL-3.0).

---

## Hardware support

| ASIC    | BitAxe boards                | Hashrate (typical)  | Status |
| ------- | ---------------------------- | ------------------- | ------ |
| BM1397  | Max; DCENT_axe BM1397        | ~400 GH/s           | Driver proven / host-tested; DCENT_axe first-article bring-up pending |
| BM1366  | Ultra, Hex Ultra (6× BM1366) | ~500 GH/s / ~3 TH/s | Ultra: driver proven / host-tested. **Hex Ultra: EXPERIMENTAL** — 6×BM1366 (the largest Bitaxe topology) |
| BM1368  | Supra, Hex Supra (6× BM1368) | ~600 GH/s / ~3.6 TH/s | Driver proven / host-tested; Hex Supra dispatcher/job-id fix live-proven, ~3.7 TH/s rated (live soak pending) |
| BM1370  | Gamma (1× BM1370), legacy dual-chip lab context (2× BM1370) | ~1.2 TH/s / ~2.7 TH/s | Driver proven / host-tested; Gamma live bring-up confirmed (sustained soak pending); legacy BM1370 lab evidence remains internal context |
| BM1366  | **Lucky Miner LV06 (1×), LV07 (2×), LV08 (9× BM1366)** | vendor-rated 40 W / 40 W / 140 W | **EXPERIMENTAL — no live hardware.** `LiveProof::None`: no Lucky unit exists on any bench, so nothing here is live-proven, soaked or field-validated. Registration + host tests only |

Lucky Miner LVxx are third-party ESP32-S3 (N16R8, 16 MB) BitAxe-class boards
reusing the stock BitAxe pinout. LV08 is a **9-chip** single-UART daisy chain —
a topology beyond the 6-chip Hex boards — on **one** voltage domain with chips
in parallel at ~1.2 V. Support is registration-level and experimental: images
build and pass host tests, and nothing more has been demonstrated.

Toolbox recognizes six public Bitaxe-class family identities: Max, Ultra, Supra,
Gamma, Hex Ultra, and Hex Supra. They run from the same Rust workspace with a
build feature per board (`--features bitaxe-gamma` etc.) for the right fan
controller and ASIC count.

**DS4432U electrical risk (source builders).** Max 2.2/102, Ultra 0.11/201–205,
Supra 400/401 and NerdAxe 4004 are Experimental Lab previews. Older sources map a 1200 mV
request to DAC code 0x80. Depending on the fitted feedback resistors, the
calculated nominal rail is 1.46–1.50 V and can be present even with reset held. Ultra 204 has no verified rail-enable
actuator. The actual VCORE field stays null until a measured sample exists.

On first setup, enter the revision printed on the PCB. On the running image,
review the dashboard electrical warning and the displayed
device MAC, PCB revision, mining route and image SHA-256. Check the PCB marking,
sign in as owner and select `--accept-ds4432u-risk`. Firmware saves that binding
and reboots. A configured pool can then mine subject to the normal interlocks.
Select `--revoke-ds4432u-risk` to withdraw consent and reboot with the rail
inhibited. Revision, route or image changes require fresh consent. USB, OTA and
pool setup grant no mining consent. Ultra 207, Supra 402/403 and both Hex
families use TPS546. DCENT_OS 0.11.0 distributes ESP source only. ESP-line
packages for all four DS-capable families await verification in the exact image.
Hold the next ESP release tag until independent review verifies the consent gate
in the release candidate.

For a historical bundle, use the verifier and registry from its recorded source
revision to check its payload and signatures. New package admission checks the
current registry and the policy stamp in the compiled image.

LoRa mesh support is wired behind the optional `lora` feature and remains
default-OFF. A LoRa build may select gateway-solo or mesh-solo during first
boot; ordinary images disable and server-side reject those choices. The radio,
mesh tip relay, and solo candidate path are implemented and host-tested, but
live radio/submit delivery remains pending. This ESP tier is not presented as
having passed the industrial two-Xilinx public-beta gate used by the Antminer
side of DCENT_OS.

---

## AI-native control via MCP

DCENT_axe exposes an [MCP](https://modelcontextprotocol.io/) JSON-RPC 2.0
server at `http://<bitaxe-ip>/mcp`. The same protocol Claude and Cursor
already speak.

**Tools (callable):**

```
get_status        get_asic_info     set_frequency     set_core_voltage
set_fan_speed     set_pool          get_network       get_history
restart_mining    identify_device   get_swarm         run_autotune
```

(`ota_check` is planned, not yet callable; mutating tools require
`authorize_mcp_control`.)

**Resources (subscribable):**

```
bitaxe://status     live status snapshot
bitaxe://history    rolling per-minute history
bitaxe://config     current configuration
bitaxe://swarm      local swarm metadata + reported peers
```

That means you can hand a Claude chat session your BitAxe's IP and ask:

> *"What's the J/TH on this BitAxe right now? If it's above 22, drop the
> frequency 5%, then run an autotune for max efficiency, and let me know
> when it converges."*

…and the model will actually do it, because the protocol underneath is
a real, documented, type-checked surface — not screen-scraping.

For multi-miner fleets, the same MCP surface works against every
DCENT_axe on the LAN, and the upcoming swarm coordinator (v1.1) will
expose the fleet itself as a single MCP server.

---

## Status

DCENT_axe is at **v0.3.0 with 16 stability + UX phases shipped**. The
driver and dispatcher stack is proven by host tests and focused live runs:
Gamma had live bring-up confirmed (sustained soak pending); legacy BM1370 dual-chip lab evidence remains internal context; Hex Supra dispatcher/job-id recovery is live-proven in a focused run;
Max/Ultra/Supra drivers are proven by host tests; Bitaxe Hex Ultra
(6× BM1366) is EXPERIMENTAL — the largest Bitaxe topology. Internal-heap
management is hardened (Phase A–T): designed for low heap drift — bench soaks
on lab hardware showed freeHeap drift under ~15 KB (per-board public soak
evidence pending), and a captured OOM is preserved as an NVS breadcrumb for
post-mortem.

Selected milestones from the engineering log:

- **Hex Supra dispatcher path fixed** — ~3.7 TH/s rated (live soak pending); legacy BM1370 dual-chip lab
  first-boot/live verification reached ~2.7 TH/s.
- **Supported board families are driver-proven/host-tested.** Gamma has
  live bring-up confirmed (sustained soak pending), legacy BM1370 lab evidence remains internal context,
  and Hex Supra has live-proven dispatcher/job-id recovery (~3.7 TH/s rated, live soak pending).
  **Bitaxe Hex Ultra (6× BM1366) is EXPERIMENTAL — the largest Bitaxe
  topology (6 chips on a single daisy-chain).**
  Production install proof still requires
  per-board factory flash, signed OTA, reboot/version, accepted-share, and soak
  evidence.
- **BM1368/BM1370 job-id mismatch class fixed** — Hex Supra
  476 GH/s → 3.7 TH/s after fallback slot scan + UART frame recovery.
- **BM1370 job-id extraction mask matched to ESP-Miner** — legacy BM1370 dual-chip lab context
  163 GH/s → 2.7 TH/s after fixing `(id & 0xf0) >> 1` and
  `DispatcherConfig::for_bm1370` with `job_id_step=8`.
- **TPS546 CML + phantom-overvoltage recovery** — clean recovery from
  PMBus fault states without bricking the buck regulator.
- **Coredump streaming** — chunked download of post-crash coredumps
  through the dashboard.
- **Alloc-free panic + OOM hook → NVS breadcrumb** — raw FFI
  `nvs_set_blob`, zero `format!` / `String` allocations in the panic
  path. Live-proven.
- **PSRAM enabled (+8 MB heap)** — single biggest stability win.
- **Periodic restart + heap watchdog** — defensive bounds for soak runs.
- **Streaming chips JSON + HTTP buffer pool** — eliminated >5 KB
  per-handler allocations on the hot HTTP path.
- **`/api/system/info` Serialize-derive** — 158-field DTO, JSON byte-
  identical, hammer-tested with 50 parallel pollers.
- **Modular dashboard wired end-to-end** — Phase 2.A-3.2 components,
  canonical lockup logo, Logs page, coinbase decoder feeding the
  block-tile solo-verification path.
- **Block-tile rich modal** — AGE / TXS / REWARD / DIFF / hash preview,
  LIVE pill, "Hashrate · 10m Average" caption.

Per-board live soak for the six public family identities is still
pending and is operator/hardware-gated; it is not yet shipped as evidence in
this repository.

---

## Build and flash

DCENT_axe is built with the **esp-rs** Rust toolchain on
ESP-IDF v5.3+ targeting `xtensa-esp32s3-espidf`.

### Build (Windows path-length workaround)

ESP-IDF requires short build paths. Use `CARGO_TARGET_DIR`:

```bash
cd DCENT_OS_ESP
CARGO_TARGET_DIR=C:/bt cargo build --release -p dcentaxe
```

The built artifact is an **ELF** at
`C:/bt/xtensa-esp32s3-espidf/release/dcentaxe`. It is not a raw `.bin`
— flashing tools that don't understand ELF will brick the app slot.

For board-specific builds, use the matching feature:

```bash
# Bitaxe Gamma (BM1370)
cargo build --release -p dcentaxe \
  --no-default-features --features bitaxe-gamma
```

| Board | ASIC | Build feature | OTA payload | Factory payload | Status |
| --- | --- | --- | --- | --- | --- |
| Bitaxe Max | BM1397 | `bitaxe-max` | — | — | Both revisions lab-only, compile coverage only |
| Bitaxe Ultra | BM1366 | `bitaxe-ultra` | `dcentaxe-bitaxe-ultra-<version>-update.bin` | `dcentaxe-bitaxe-ultra-<version>-factory.bin` | Driver proven / host-tested |
| Bitaxe Supra | BM1368 | `bitaxe-supra` | `dcentaxe-bitaxe-supra-<version>-update.bin` | `dcentaxe-bitaxe-supra-<version>-factory.bin` | Driver proven / host-tested |
| Bitaxe Gamma | BM1370 | `bitaxe-gamma` | `dcentaxe-bitaxe-gamma-<version>-update.bin` | `dcentaxe-bitaxe-gamma-<version>-factory.bin` | Driver proven / host-tested; Gamma live bring-up confirmed (sustained soak pending); legacy BM1370 lab evidence is internal context |
| Bitaxe Hex Ultra | 6× BM1366 | `bitaxe-hex-ultra` | `dcentaxe-bitaxe-hex-ultra-<version>-update.bin` | `dcentaxe-bitaxe-hex-ultra-<version>-factory.bin` | **EXPERIMENTAL** — 6×BM1366 (the largest Bitaxe topology) |
| Bitaxe Hex Supra | 6× BM1368 | `bitaxe-hex-supra` | `dcentaxe-bitaxe-hex-supra-<version>-update.bin` | `dcentaxe-bitaxe-hex-supra-<version>-factory.bin` | Hex dispatcher path host-tested, including BM1368 job-id fix; ~3.7 TH/s rated (live soak pending) |

Gamma Duo, legacy BM1370 dual-chip lab targets, Touch-class, Nerd, DCENT_axe first-article,
Hammer (`hammer-bc0x` / `hammer-dc0x`) and Lucky Miner (`lucky-lv06` / `lucky-lv07` /
`lucky-lv08`) targets remain internal/lab build targets. They can still be built
deliberately with a manual feature/package invocation, or included in the matrix with
`INCLUDE_INTERNAL_TARGETS=1` / `-IncludeInternalTargets`, but the current public
Toolbox routes intentionally accept only the six rows above.

Hammer and Lucky are **16 MB (N16R8)** boards and need the shared 16 MB flash
geometry — the build matrix selects it automatically:

```bash
ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.16mb" \
  cargo build --release -p dcentaxe --no-default-features --features lucky-lv08
```

Packaging those targets by hand must pass the matching table
(`PARTITIONS_CSV=partitions-16mb.csv` / `-PartitionsCsv`), or the manifest's
`ota.slotSize` describes the 8 MB layout instead of the board's real one.
Return-to-stock note for Lucky: the LVXX stock layout keeps a ~4 MB `factory`
partition that this pure-OTA scheme does not reproduce, so going back to vendor
firmware is a full serial re-flash, not an OTA.

### Flash

Three supported paths:

```bash
# espflash (preferred — handles ELF + partition table automatically)
espflash flash --port COM3 \
  --partition-table partitions.csv \
  C:/bt/xtensa-esp32s3-espidf/release/dcentaxe

# DCENT Toolbox
dcent flash --serial COM3 -f firmware.bin
dcent build-flash COM3

# OTA over Wi-Fi
# Open http://<bitaxe-ip>/ → Advanced → Firmware Update
```

`scripts/package-firmware.sh` (and the PowerShell equivalent) is the
canonical packaging gate — it reads `partitions.csv`, verifies the
update image fits the OTA app slot, and writes a manifest with
`updateFitsSlot`, `slotSize`, and SHA-256 fields. The dashboard refuses
uploads when the manifest is dishonest.

`scripts/build-matrix.sh` and `scripts/build-matrix.ps1` default to the same six
public build targets. Max and NerdAxe receive compile coverage only. Internal targets are opt-in.

All 37 compiled board identities and their release/evidence policies now come
from `esp-targets.json`; packaging and CI no longer maintain parallel target
lists. Within the Nerd family, `nerdaxe` (row `4004`) is the 1×BM1366
Ultra-equivalent board (DS4432U + TPS40305), `nerdaxe-gamma` (row `4005`) is
the 1×BM1370 TPS546 board, and `nerdqaxe-pp` supports both pre-rev7 (row
`4007`, 3-phase TPS53647 1-domain 100 W) and Rev 7 (row `502`, TPS546
`0x24`/`0x6b` 2-series-domain ~2.3 V 120 W, auto-detected at boot via
`probe_nerdqaxe_pp_rev7_buck`). The legacy 4×BM1366 `QAxe` is an end-of-life
STM32L072CB USB-DFU board — not an ESP32-S3 — and is intentionally excluded
from the ESP32 target registry. Run `python scripts/target_matrix.py readiness --scope all` for the honest
per-model support view, or use the retrying offline workflow documented in
[`docs/ESP_PRODUCTION_GAUNTLET.md`](docs/ESP_PRODUCTION_GAUNTLET.md). A green
compile/package ledger is code readiness only—Lucky remains lab-only without
bench proof, and Hammer remains identity-only/install-blocked until exact-SKU
rail-cut and thermal evidence exists.

Production promotion is receipt-bound, not a metadata label. Retained
exact-SKU receipts and hashed gate artifacts live under `hardware-evidence/`;
the validator requires a witnessed 72-hour soak, safe boot/power-cut/thermal,
accepted-share, OTA rollback, and MQTT round-trip evidence. Package manifests
carry the bound receipt ID and evidence-index SHA-256. Production readiness also
requires the package version and update SHA-256 to equal the tested image and
both package signatures to verify, so a registry-only edit, stale receipt, or unsigned build
cannot promote an image.

The exact-binary path is also fail-closed. `promotion_candidate.py` only creates
qualification descriptors from a clean committed repository checkout, and the
gauntlet can build one as a signed, explicitly non-publishable candidate. The
future receipt ID is compiled into `/api/system/info`; packagers refuse an ELF
that does not contain it. `hardware_session.py` then provides offline planning,
exact operator authorization, resumable typed gate status, and witnessed
finalization. See
[`docs/ESP_PRODUCTION_GAUNTLET.md`](docs/ESP_PRODUCTION_GAUNTLET.md) and
[`hardware-evidence/README.md`](hardware-evidence/README.md). No retained
receipt exists yet, so no model is being newly claimed production-ready here.

---

## Repository layout

```
dcentos-esp/
├── dcentaxe/             Main binary + embedded web dashboard
├── dcentaxe-asic/        BM1366 / BM1368 / BM1370 / BM1397 drivers
├── dcentaxe-hal/         Board detection, UART, I²C, power, fan, GPIO, temp
├── dcentaxe-mining/      Work dispatcher + hashrate / share tracking
├── dcentaxe-stratum/     Stratum V1 client (shared with DCENT_OS)
├── dcentaxe-stratum-v2/  Stratum V2 client
├── dcentaxe-bap/         BAP UART accessory protocol (Bitaxe Touch + DCENT_XPack)
├── dcentaxe-design-bundle/  Design system tokens shared with DCENT_OS
├── partitions.csv        Flash layout (3 MB app, 2 MB LittleFS)
├── sdkconfig.defaults    ESP-IDF config (PSRAM on, 32 KB main stack, etc.)
├── docs/                 Architecture, reviews, ship-readiness reports
├── scripts/              Package, flash, soak, and bring-up helpers
└── releases/             Retained release artifacts; public bundles/manifests are generated by the release matrix
```

---

## About D-Central

[D-Central Technologies](https://d-central.tech/) is Canada's leading
Bitcoin mining technology company. Founded in 2016 in Laval, Québec.
Self-described *Mining Hackers*. 2,500+ miners repaired, 400+ products,
and a stubborn belief that **every Bitcoin miner deserves to be open,
auditable, and hackable**.

## The D-Central open-source Bitcoin mining ecosystem

All under one roof at **[github.com/DCentralTech](https://github.com/DCentralTech)** — decentralize
every layer: mining, tools, hardware, communication.

- **[DCENT_OS](https://github.com/DCentralTech/DCENT_OS)** — open-source mining firmware for industrial
  Antminers (S9→S21) and ESP32 Bitaxe-class miners (Avalon + WhatsMiner scaffolded).
- **[DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)** — the open-source bench tool: scan,
  unlock, audit, flash, and prove — from your own machine.
- **[DCENT_axe](https://github.com/DCentralTech/DCENT_axe)** — open-hardware Bitaxe-class boards
  (Solo / Quad / Hex) with integrated LoRa mesh.
- **[DCENT_Raven](https://github.com/DCentralTech/DCENT_Raven)** — LoRa-mesh accessory for any Bitaxe.

---

## Acknowledgments

DCENT_axe is an original implementation, and it stands on the shoulders of
public work that made the BitAxe ecosystem what it is:

- **[BitAxe](https://bitaxe.org/)** and **[ESP-Miner](https://github.com/bitaxeorg/ESP-Miner)**
  by [@skot](https://github.com/skot) and the BitAxe community — the
  open hardware and the protocol reference that this firmware is built
  to be compatible with.
- **[Mujina](https://github.com/skygate/mujina)** — Rust-on-Zynq mining
  firmware reference work.
- **[BraiinsOS / Bosminer](https://github.com/braiins/braiins)** — public
  reverse-engineering effort that informed the broader DCENT stack.

---

## License

DCENT_axe is licensed under [**GPL-3.0**](LICENSE). Forks, audits, and
community contributions are explicitly welcome under that license.

---

## Contributing

Bug reports and beta-tester feedback are welcome via GitHub Issues.
Pull requests should target the active development branch and include:

- The board variant you tested on (Max / Ultra / Supra / Gamma / legacy BM1370 lab target /
  Hex Ultra / Hex Supra).
- A serial log from a flashed board if your change touches ASIC drivers,
  Stratum, the dispatcher, or the OTA path.
- A soak result (`soak*.json`) for changes that affect long-running
  stability — heap, dispatcher, HTTP buffer pool, or panic / OOM paths.

If you find a security issue (auth bypass, OTA-signing flaw, MCP-tool
injection, dashboard XSS), please email **security@d-central.tech**
instead of opening a public issue.
