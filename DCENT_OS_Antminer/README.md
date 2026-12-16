<div align="center">

# DCENT_OS — Open-Source Bitcoin Mining Firmware for Select Antminer and Bitaxe-Class Targets

**Turn an industrial or desktop Bitcoin ASIC into a quiet, efficient home mining space heater.**
Rust firmware · Buildroot Linux and ESP32-S3 targets · local web dashboard · zero mandatory dev fee · GPL-3.0.

Built by the Mining Hackers at **[D-Central Technologies](https://d-central.tech/)** — Canada's
leading Bitcoin mining technology company since 2016.

[Website](https://d-central.tech/dcent-os/) ·
[Quick start](#-quick-start) ·
[Platforms](#-supported-hardware) ·
[FAQ](#-faq) ·
[Governance](GOVERNANCE.md)

![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-FAA500)
![Language: Rust](https://img.shields.io/badge/daemon-Rust-FAA500)
![Antminer: select targets](https://img.shields.io/badge/Antminer-select%20targets-FAA500)
![Bitaxe-class: release gated](https://img.shields.io/badge/Bitaxe--class-release%20gated-FAA500)
![Dev fee: 0%](https://img.shields.io/badge/mandatory%20dev%20fee-0%25-22C55E)

[![Fund the Sovereign Stack](https://img.shields.io/badge/Fund%20the%20Sovereign%20Stack-%E2%9A%A1%20Bitcoin%20%7C%20Card-F7931A)](https://d-central.tech/fund/go?source=dcent_os&placement=release_notes)

_D-Central gives this away under GPL-3.0. If it helps you, [keep it alive](https://d-central.tech/fund/) — in Bitcoin or by card. Not a licence; commercial use is always free._

</div>

---

Built by the **Mining Hackers** at [D-Central Technologies](https://d-central.tech/) — Canada's leading
Bitcoin mining technology company since 2016, based in Laval, Québec. 2,500+ miners repaired,
400+ products shipped. This is the bench we use ourselves, released so every operator can own, repair,
and understand their own hardware.

---

## What is DCENT_OS?

**DCENT_OS** is D-Central's original, open-source firmware family for two Bitcoin-mining hardware
classes: selected industrial Bitmain Antminers and ESP32-S3 Bitaxe-class miners, with exact model
readiness shown in the matrix below. On
Antminer it replaces the stock firmware with a modern **Rust mining daemon (`dcentrald`)**, a
**Buildroot Linux** image, and a **local-first web dashboard**. On ESP devices, the `dcentaxe`
Rust workspace is the DCENT_OS-for-ESP member; see [`docs/ESP_DEVICES.md`](docs/ESP_DEVICES.md).

> **Readiness boundary (2026-06-26):** DCENT_OS is one firmware family, but
> public production install readiness is not claimed for every model in the
> S9-to-S21 and Bitaxe-class range. Antminer rows below separate mining/lab
> evidence from public-install readiness; S9 is the only public-beta
> first-install target, while S19j Pro Xilinx public-beta authorization is
> scoped to guarded update on an already-running DCENT_OS image. ESP rows are
> DCENT_OS-for-ESP driver/build targets with Gamma
> live verification and legacy BM1370 lab context called out explicitly. Use DCENT Toolbox route dry-runs and
> per-platform install notes before any live write.

If you have a used S9, S17, S19, S21, or a Bitaxe-class desk miner in a closet, a basement, or a
workshop and you want it to run **quiet, efficient, fully under your control, and as a real space
heater** — this is the firmware family built for you, by a company that has done **thousands of
repairs** and shipped **hundreds of different products** doing exactly that.

It is the result of years of work — accelerating hard over the last six months — across hardware
captures, reverse engineering, on-bench validation of the Antminer fleet, and host/live validation of
the ESP32 Bitaxe-class tier. It is **open source under GPL-3.0**: compile it, study it, audit it, fork
it, build on it.

> **New here?** Start with the [Quick start](#-quick-start), then read
> [`docs/PLATFORMS.md`](docs/PLATFORMS.md) for your exact miner.

---

## Why DCENT_OS exists

DCENT_OS gives home miners a local dashboard for heat output, fan feedback and
pool settings. The cooling policy cuts hash before increasing fan noise. Donation
is off (0%) by default. Owners can choose a rate from 1% to 5% and turn it off
again in settings.

DCENT_OS is **original code** — a clean rewrite, not a fork of BraiinsOS or VNish. It is informed
by public reverse-engineering work (BraiinsOS, ESP-Miner, Mujina), but every line of `dcentrald`
is D-Central's own, under GPL-3.0.

---

## ✨ Key features

- **Autotuning** ships off by default. S9 owners can opt into Experimental per-chip frequency
  tuning within the board's safety limits.
- **Universal hash-board compatibility** — ChipID auto-detection across **BM1387, BM1397, BM1398,
  BM1362, BM1368/BM1366**. The validated/lab path can use an inexpensive S9 control board to
  drive supported later-generation hash boards while DCENT_OS loads the right driver. This is a
  compatibility capability, not a blanket production-install promise for every board mix.
- **PSU bypass & 120 V home mining** — three modes (Bypass / Auto-Detect / PMBus Monitor). No
  whitelist or Loki board on supported lanes; Amlogic/BB bypass remains live-soak gated.
- **Quiet home mining** — low-PWM fan boot, PID thermal control, real physical RPM reporting, and
  a **BTU/h** heat-output readout in every dashboard mode.
- **Stratum V1 today, Stratum V2 under gate** — BIP 320 version rolling, ASICBoost-aware share
  validation, nonce dedup, and default-off SV2/SmartSwitch surfaces while submit/accept and live
  failover soak remain open.
- **A/B sysupgrade OTA** — inactive-slot writes, atomic U-Boot env flip, and signed update bundles.
  Failed-boot recovery is platform/runbook-gated; keep a serial or SD recovery path.
- **Three-mode dashboard** — Heating / Standard / Advanced, local-first (no cloud, no telemetry,
  no Google Fonts, no CDN calls).
- **Safety-first firmware** — EEPROM write-protection at the hardware-abstraction layer, thermal
  supervision with graded throttling, and a teardown that cuts hash power before fan noise.
- **Open APIs** — REST + WebSocket, plus a CGMiner-compatible API on port 4028, so `pyasic` and
  the rest of the ecosystem work out of the box.
- **Donation, not dev fee** — **off by default (0%, no mandatory fee, ever)**. Opt in at 1–5%
  and it stays transparent and always visible on the dashboard while active. Routes to
  **DCENT_Pool**, D-Central's [Solo/Guild pool](#-dcent_pool--the-sologuild-pool); or support the
  project directly at [d-central.tech/fund](https://d-central.tech/fund/).

---

## 🖥️ The dashboard

DCENT_OS ships a local React/TypeScript dashboard served straight off the miner — **no account, no
cloud, no phone-home.** It has three skins for three kinds of operator:

- **🔥 Heating** — Heat first, sats second. Set a heat target and monitor BTU/h.
- **⛏️ Standard** — Maximize hashrate and efficiency. Monitor shares and manage pools.
- **💻 Advanced** — Build, break and fix miners. Inspect diagnostics and tools for your platform.

### 🐾 Your companion — chat with your miner

Every dashboard has a companion you can **talk to**. Connect your own LLM — a **local** model via
[Ollama](https://ollama.com) or [LM Studio](https://lmstudio.ai) (recommended; nothing leaves your
network) or a cloud provider — and just ask. *"My miner is noisy, what can we do?"* → it reads the
live state and offers to act, with your confirmation. Off by default, local-first, and your API key
never leaves the browser.

![DCENT_OS companion chat — ask "my miner is noisy" and it offers to enable quiet mode](docs/media/companion-chat.png)

### 🎚️ Honest tuning — "Tune by Priority"

Choose a tuning priority to preview its setpoints. Power and before-and-after predictions are
**modeled estimates**. Check the source label when comparing a prediction with telemetry.
Autotuning ships off by default. On S9, Experimental per-chip tuning adjusts frequency only.

![DCENT_OS autotuner — Tune by Priority with an honest before→after predicted estimate](docs/media/autotuner-tune-by-priority.png)

> 📸 More screenshots and a live walkthrough GIF are in [`docs/media/`](docs/media/).

---

## 🤖 A built-in MCP server — your miner is AI-controllable

Your miner speaks **MCP** — the [Model Context Protocol](https://modelcontextprotocol.io) that AI
agents use to discover and call tools. `dcentrald` exposes an MCP endpoint right on the box, so any
agent on your network can **read** the miner and — with your permission — **run** it:

- **Read** — live hashrate, per-chip temperatures, fan RPM, pool and share state, system health, even
  raw FPGA registers and PIC status.
- **Act** — switch pools, restart mining, set fan speed, run diagnostics, change config, and trigger
  the identify LED. On a release image every control tool requires an authenticated owner session
  (read stays open).

Point your agent at it — **Claude Code, Codex, Hermes, OpenClaw, NanoClaw**, or anything that speaks
MCP — and it can operate a miner the way you would, just faster and around the clock.

**You stay in control.** On a release image, reads are open but every write/control tool is
**bearer-token gated and fails closed** — no token, no actions. You decide exactly what an agent may
touch, and you can revoke it at any time.

### Why this matters

This is the missing link between **AI** and **proof-of-work**. With a miner that's natively
agent-controllable, an agent can watch J/TH, room temperature, electricity prices, and the mempool
and **tune your hashrate continuously** — AI-optimized mining instead of a static config. And it
points at something bigger: **agents that own and operate their own miners** — earning, spending, and
securing real bitcoin without a human in the loop.

D-Central shipped one of the first Bitcoin-mining MCP servers because that future isn't a someday.
**The future is now** — and it's open source.

---

## ☀️ Off-grid ready — solar, battery, direct-to-DC

A Bitcoin miner is the most flexible electrical load on earth: it can throttle in seconds and run on
whatever power you have. DCENT_OS leans all the way into that — the off-grid and renewable tooling is
**built in and open**, not a paid add-on:

- **Solar-aware mining** — connect your solar production (provider integrations + a guided setup) and
  mine the surplus; the built-in **power-flow view** shows sun → battery → miner at a glance.
- **Battery integration** — a battery state-of-charge gauge and inverter hooks (e.g. **Victron**,
  **Tesla**) so the miner backs off as the pack drains and ramps as it fills.
- **Direct-to-DC / flexible PSU paths** — PSU bypass means **no smart-PSU requirement and no Loki
  board** on proven lanes. APW/generic/DC-source coverage is per-platform and remains live-gated
  where the matrix says so.
- **Power targets** — save a watt budget and check whether the runtime adopted it. Compare
  the target with source-labelled telemetry. A modeled power reading estimates consumption.
- **Curtailment** — drop to ~25 W in seconds and wake back up in under a minute, so the miner can
  **follow the sun** (or a battery, or a price signal) without a hard stop.
- **Time-of-use + demand response** — schedule mining around cheap/free power and respond to grid signals.

Turn a stranded solar array, a flare, or an oversized battery into **sats and heat** — fully under
your control, fully open source.

---

## ⚙️ How it works

```
+--------------+        +---------------------------+        +-----------------+
|  Bitcoin     | Stratum|  dcentrald (Rust)         |  UART  |  Hash boards    |
|  pool        | <----> |  - autotuner              | <----> |  BM1387/1397/   |
|  (or your    |        |  - Stratum V1/V2 client   |  I2C   |  1398/1362/1368 |
|   DCENT_Pool)|        |  - thermal + fan PID      |  GPIO  |  (S9 .. S21)    |
+--------------+        |  - PSU control            |        +-----------------+
                        |  - REST + WebSocket API   |
                        +-----------+---------------+
                                    | local LAN
                                    v
                +------------------------------------------+
                |  Web dashboard (React/TypeScript)        |
                |  3 modes: Heating / Standard / Advanced |
                +------------------------------------------+
```

On industrial miners, DCENT_OS runs as a Buildroot Linux image on the miner's existing control board. `dcentrald` talks
directly to the FPGA via **UIO + `/dev/mem`** — *no proprietary kernel modules* — which is what
makes the universal-hash-board story possible. Full architecture:
[`docs/DCENTRALD_ARCHITECTURE.md`](docs/DCENTRALD_ARCHITECTURE.md).

On ESP32-S3 Bitaxe-class miners, DCENT_OS for ESP keeps the `dcentaxe` product identity and crate
names. It is the same family, not a source-wide rename; see [`docs/ESP_DEVICES.md`](docs/ESP_DEVICES.md).

For Wi-Fi onboarding, pair it with the
[**DCENT Expansion Pack**](https://github.com/DCentralTech/DCENT_ExpansionPack) — a small ESP32-C6
+ W5500 bridge that gives DCENT_OS Wi-Fi, mDNS, and external temperature feedback without ever
seeing your Wi-Fi password.

---

## 🔌 Supported hardware

DCENT_OS targets one OS family across two hardware classes. This table is a
status map, not a blanket production-install promise. Antminer coverage separates
mining evidence from bring-up and install gating; the ESP32 tier is
host-tested, with live validation called out where it exists.

| Family | Hardware | ASIC | Mining / driver evidence | Public install readiness |
| --- | --- | --- | --- | --- |
| Industrial Antminer | **Antminer S9** | BM1387 | **Mining achieved** — sustained standalone cold-boot mining with accepted pool shares | Public-gated route. Signed Stock95 updates require the exact DCENT_OS source and device attestation. A public artifact and witnessed live-install capstone are still required. |
| Industrial Antminer | **Antminer S9 SE** | BM1393 | Dedicated Ctrl_C43 runtime with host-tested work handling and signed idle SD boot in the ARM model | Dedicated C43 SD qualification. Physical boot, mining and cutoff tests are pending. Persistent install is denied. |
| Industrial Antminer | **Antminer S19 Pro** | BM1398 | Historical `a lab unit` cold-boot produced 146K nonces at 3x114, but no pool-accepted share was proven; the new desk-runtime contract remains electrically fail-closed | Current candidate lacks a callable hardware runtime and a customer write route. |
| Industrial Antminer | **Antminer S19j Pro** (Zynq) | BM1362 | **Mining achieved** — standalone cold-boot mining with accepted pool shares | Guarded DCENT_OS-source self-update only; vendor-source first install is evidence-gap |
| Industrial Antminer | **Antminer S19j Pro** (BeagleBone) | BM1362 | Historical accepted-share proof; current retained-GPIO59/watchdog lifecycle is **EXPERIMENTAL**, host-validated, and not bench-revalidated | The tested image used `watchdog.enabled=false`. SD runtime validation and a general persistent-install receipt are pending. |
| Industrial Antminer | **Antminer S21** | BM1368 | **Mining achieved** — sustained hashing with accepted pool shares (runtime path); untested on latest binaries | Lab-gated route: runtime evidence exists; stock AMLCtrl in-place install remains blocked |
| Industrial Antminer | **Antminer S21 XP** | BM1370 | Exact 3×91 A3HB70501/02/03 topology and package format are documented. Mining qualification is pending. | Package-only; install/update/recovery writes blocked |
| Industrial Antminer | **Antminer S17 / S17 Pro** | BM1397 | Package and driver evidence exists. The current descriptor lacks a mining runtime. | Gated lab registration (wave-20): DCENT_OS-to-DCENT_OS sysupdate route registered, no live unit, no public install |
| Industrial Antminer | **Antminer S17+** | BM1397 | Package and driver evidence exists. Mining qualification is pending. | Gated lab registration (wave-19): DCENT_OS-to-DCENT_OS sysupdate route registered, no live unit, no public install |
| Industrial Antminer | **Antminer T17** | BM1397 | Identity and driver evidence exists. Mining qualification is pending. | Gated lab registration (wave-19): DCENT_OS-to-DCENT_OS sysupdate route registered, no live unit, no public install |
| Industrial Antminer | **Antminer T17+** | BM1397 | Identity and driver evidence exists. Mining qualification is pending. | Gated lab registration (wave-19): DCENT_OS-to-DCENT_OS sysupdate route registered, no live unit, no public install |
| Industrial Antminer | **Antminer S19** | BM1398 | Package and identity evidence exists. Mining qualification is pending. | Boot logs support diagnosis. Mining and install qualification are pending. |
| Industrial Antminer | **Antminer T19** (CVITEK) | BM1398 | Model identity is documented. Chip geometry and mining qualification are pending. | Boot logs support diagnosis. Mining and install qualification are pending. |
| Industrial Antminer | **Antminer S19 XP / S19j XP** | BM1366 | Exact packages and identities exist; TD-003 intercepts both targets before mining-runtime dispatch | Boot logs support diagnosis. Mining and install qualification are pending. |
| Industrial Antminer | **Antminer S19j Pro+ (Amlogic)** | BM1362 | Exact identity/package evidence exists; TD-003 intercepts the target before mining-runtime dispatch | Mining qualification and an install route are pending. |
| Industrial Antminer | **Antminer T21** | BM1368 | Exact 3×108 desk geometry and package-format evidence exist; controller/PIC/PSU/runtime remain unvalidated | Package-only; install/update/recovery writes blocked |
| Industrial Antminer | **Antminer S19k Pro** | BM1366 | Track-1 `/tmp` proved accepted shares on both tested UARTs and checked SafeOff. The separate `am3-s19kpro` NoPic image reached idle NAND startup in one supervised experiment. | Track-1 is lab-only. The NoPic result covers startup. Sustained standalone mining and public persistent install remain pending. |
| ESP32 / Bitaxe-class | **Bitaxe Max** | BM1397 | Experimental, host-tested driver path | ESP packaging awaits in-image verification of revision-specific consent. |
| ESP32 / Bitaxe-class | **Bitaxe Ultra** | BM1366 | Experimental, host-tested driver path | ESP packaging awaits in-image verification of revision-specific consent. |
| ESP32 / Bitaxe-class | **Bitaxe Supra** | BM1368 | Experimental, host-tested driver path | ESP packaging awaits in-image verification of revision-specific consent. |
| ESP32 / Bitaxe-class | **Bitaxe Gamma** | BM1370 | Host-tested driver path; Gamma live-verified; legacy BM1370 lab evidence remains internal context | ESP release-gated route: install/reboot/soak proof still required |
| ESP32 / Bitaxe-class | **Hex Ultra / Hex Supra** | 6× BM1366 / BM1368 | **Hex Ultra: EXPERIMENTAL** — host-tested only, zero live proof on the 6× BM1366 topology; Hex Supra dispatcher/job-id path documented with internal 3.7 TH/s lab evidence | ESP release-gated route: Hex Ultra soak pending; Hex Supra install/soak proof still required |
| ESP32 / Bitaxe-class | **DCENT_axe BM1397 / Quad / Hex** | BM1397 | Open-hardware boards that run DCENT_OS for ESP; first-article bring-up pending | Hardware first-article gated |
| 0.11.0 mining qualification | **Avalon Nano 3S (Canaan)** | — | In development — see [`dcentos-avalon`](https://github.com/DCentralTech) | Not public-install-ready |
| 0.11.0 mining qualification | **WhatsMiner (M-series)** | — | In development — see [`dcentos-whatsminer`](https://github.com/DCentralTech) | Not public-install-ready |

> **Mining achieved** means DCENT_OS has produced accepted pool shares on that hardware on our
> bench; cold-boot or nonce evidence alone does not earn that label. Rows marked *untested on latest
> binaries* achieved mining on an earlier build and haven't been re-run on current release binaries —
> we don't re-claim a live proof we haven't re-run. Published live-capture evidence has operator
> IP/MAC addresses rewritten to RFC 5737 documentation values as a privacy measure. The ESP32 tier is not being
> presented as having passed the industrial two-Xilinx public-beta gate. LoRa mesh is planned/default-OFF
> and is not included in this release route. Always keep a known-good
> recovery path before flashing experimental firmware, and read [`docs/PLATFORMS.md`](docs/PLATFORMS.md)
> for the per-model specifics.

---

## 🚀 Quick start

> Full, copy-pasteable install guides per platform live in
> [`docs/INSTALL/`](docs/INSTALL/). The short version:

```bash
# 1. Build the Rust daemon for your miner's SoC
cd dcentrald
cargo build --release --target armv7-unknown-linux-musleabihf   # Zynq (S9/S17/S19)
# or aarch64-unknown-linux-musl for Amlogic (S19j Pro / S19k Pro / S21)

# 2. Build a production S9 image through the immutable-source release capsule.
#    NOTE: a full flashable image reuses non-redistributable SoC boot
#    components (kernel / FPGA bitstream / U-Boot) that are NOT shipped in
#    this repo — see DEVELOPMENT.md ("What builds from this repo, and what
#    needs vendor artifacts"). Most users flash a prebuilt signed release
#    image instead of building one. Other production targets remain blocked
#    until they implement the same capsule boundary.
cd ..
make release RELEASE_TARGET=s9

# 3. Plan the route before any write
dcent doctor <MINER_IP>
dcent support --flash-readiness --json
dcent install --list-routes
dcent install <MINER_IP> -f <signed-package> --dry-run
# Commit only from a model-specific runbook after the route gates pass.
```

Building the dashboard on Linux requires Node/npm and Zopfli-enabled `pigz`
(tested with 2.8; see [dashboard build instructions](dashboard/README.md)):

```bash
sudo apt-get install pigz
cd dashboard && npm ci && npm run build
```

For source checkouts, install the local commit/push gates once:

```bash
cd DCENT_OS_Antminer
make install-hooks
```

`make release` runs `make verify` before building release artifacts; the hook-only
`DCENT_SKIP_VERIFY=1` bypass does not skip release verification.
The legacy direct `build_in_docker.sh` and `make dev` image lanes cannot satisfy
the current receipt contract and are intentionally fail closed. See
[`docs/RC_BUILD_RUNBOOK.md`](docs/RC_BUILD_RUNBOOK.md).

For 0.11.0, every published image must mine once its owner configures a pool.
The hardware table records the evidence available today. Publication waits for
the required mining receipts.

A crash-cut gap can leave a board powered after a daemon crash. The BM1397
targets `am2-s17p`, `am2-s17plus`, `am2-t17` and `am2-t17plus` and the BM1398
targets `am2-s19pro`, `am2-s19`, `am2-t19`, `am2-s19a` and `am2-s19plus`
require `--accept-crash-cut-gap` while the gap exists.

On DS4432U ESP boards, the voltage shown is the commanded setpoint. Actual
core voltage and physical cutoff are unverified. Max 2.2 and 102, Ultra 0.11
and 201–205, Supra 400 and 401, and NerdAxe 4004 require
`--accept-ds4432u-risk` before energizing. Ultra 207, Supra 402/403 and Hex
use TPS546 controls. ESP binaries ship on a separate release line. The 0.11.0
assets contain no ESP binaries.

For either flag, the owner sees the risk first and confirms it for that device,
revision, route and image. Changing any of the four requires fresh consent.
Setting a pool, a generic acknowledgement or a fleet default cannot grant it.

---

## 🎮 DCENT_Pool — the Solo/Guild pool

DCENT_OS's default donation route and recommended pool is **DCENT_Pool**, D-Central's own pool —
and it's not a normal pool. It's a **Solo/Guild pool**: a trustless, MMORPG-style take on solo
mining.

- **Go solo** — hunt for a whole block yourself and keep the entire reward (minus nothing).
- **Or join a guild** — band together with other miners to smooth out variance and **share the
  block reward trustlessly**, with no custodian holding your coins.

It's solo mining's "lottery" upside with an optional party of allies — fully non-custodial. (Choose
any pool you like; DCENT_OS has zero lock-in. DCENT_Pool is simply the home team.)

---

## ❓ FAQ

**Is DCENT_OS really free, with no dev fee?**
Yes. DCENT_OS ships with the donation **off — 0% by default, no mandatory fee, ever**, and no
license server. Nothing is taken from your hashrate unless you opt in to the *optional*,
fully-visible donation (1–5%). D-Central earns its living repairing and selling mining
hardware — not by skimming your hashrate.


**Why Rust?**
Your miner is critical infrastructure sitting in your home. A memory-safety bug in firmware can
brick hardware or worse. Rust eliminates that entire class of bug by construction.

**Which miners actually work today?**
The ones marked **Mining achieved** above have produced accepted pool shares on real hardware. ESP32
Bitaxe-class support is driver-proven/host-tested, with Gamma live-verified and legacy BM1370 lab evidence kept
as BM1370 lab context; other ESP rows are honest bring-up status. See
[`docs/PLATFORMS.md`](docs/PLATFORMS.md).

**Can I mine to any pool?**
Yes — zero lock-in. DCENT_Pool is the default, but you can point DCENT_OS at any Stratum pool.

**Can I contribute?**
Yes — it's GPL-3.0, fork and build freely. Note that **D-Central sets the project's direction and
decides what merges upstream** — see [Governance](#-governance) and [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 🧭 Governance

DCENT_OS is open source under **GPL-3.0**. Its **direction is determined solely by D-Central
Technologies.** We decide which contributions are merged upstream, and we reserve all rights to
accept or decline any contribution for any reason.

That is the deal with open source, and we think it's a good one: the GPL guarantees your freedom to
use, study, modify, **and fork** this software. If you disagree with a decision we make, you are
free to fork DCENT_OS and take it your own way — that's the whole point. 🙂

Full policy: [`GOVERNANCE.md`](GOVERNANCE.md) · How to contribute: [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 📂 Repository layout

```
DCENT_OS/
├── dcentrald/             Rust mining daemon (multi-crate workspace)
├── br2_external_dcentos/  Buildroot external tree (defconfigs, overlay, init)
├── dashboard/             React/TypeScript local web dashboard
├── scripts/               Build, deploy, flash, and image tooling
└── docs/                  Architecture, install guides, platforms, FAQ
```

Highlights:
[`docs/DCENTRALD_ARCHITECTURE.md`](docs/DCENTRALD_ARCHITECTURE.md) (system architecture) ·
[`docs/PLATFORMS.md`](docs/PLATFORMS.md) ·
[`docs/INSTALL/`](docs/INSTALL/) ·
[`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) ·
[`docs/FAQ.md`](docs/FAQ.md) ·
[`docs/security/AMLCTRL_BOUNDARY.md`](docs/security/AMLCTRL_BOUNDARY.md) (compliance boundary).

---

## 🏔️ About D-Central

[**D-Central Technologies**](https://d-central.tech/) is Canada's leading Bitcoin mining technology
company, founded in 2016 in Laval, Québec. Self-described **Mining Hackers**: a workshop full of
engineers who mine, build, and repair. **Thousands of repairs. Hundreds of different products.** A stubborn belief
that **every industrial ASIC deserves a second life as a home space heater.**

DCENT_OS is one pillar of an open-source ecosystem D-Central is building to **decentralize every
layer of the Bitcoin mining stack**.

---

## The D-Central open-source Bitcoin mining ecosystem

All under one roof at **[github.com/DCentralTech](https://github.com/DCentralTech)** — decentralize
every layer: mining, tools, hardware, communication.

- **[DCENT_OS](https://github.com/DCentralTech/DCENT_OS)** — open-source mining firmware for selected
  industrial Antminer and ESP32 Bitaxe-class targets, with Avalon and WhatsMiner work in development.
- **[DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)** — the open-source bench tool: scan,
  unlock, audit, flash, and prove — from your own machine.
- **[DCENT_axe](https://github.com/DCentralTech/DCENT_axe)** — open-hardware Bitaxe-class boards
  (Solo / Quad / Hex) with integrated LoRa mesh.
- **[DCENT_Raven](https://github.com/DCentralTech/DCENT_Raven)** — LoRa-mesh accessory for any Bitaxe.

---

## 📜 License

DCENT_OS is released under the [**GNU General Public License v3.0**](LICENSE).

- **Firmware** (`dcentrald`, Buildroot tree, dashboard, and `dcentos-esp` / `dcentaxe` crates): **GPL-3.0**
- **Tools and helper scripts**: covered by the repository's GPL-3.0 license unless a file states otherwise
- **Hardware designs** (e.g., DCENT Expansion Pack): CERN-OHL-S-2.0

DCENT_OS reuses some boot-critical components (BraiinsOS-derived FSBL / U-Boot / FPGA / kernel),
ships a Dropbear patch, and depends on a number of Rust/npm crates. Their upstream licenses and
attributions are enumerated in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

Security issues? Please see [`SECURITY.md`](SECURITY.md) and email **security@d-central.tech** —
do not open a public issue.

---

<div align="center">

**Built by the Mining Hackers at [D-Central Technologies](https://d-central.tech/).**
*Decentralize every layer. Heat your home. Stack sats.*

</div>
