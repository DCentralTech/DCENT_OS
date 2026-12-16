<div align="center">

# DCENT_OS — Open-Source Bitcoin Mining Firmware for Antminer & Bitaxe-Class Miners

**Turn an industrial Antminer or a desktop Bitaxe into a quiet, efficient, fully-owned Bitcoin
mining space heater — no cloud account, no telemetry, no license server, no mandatory dev fee.**

Rust mining daemon · Buildroot Linux & ESP32-S3 · local web dashboard · AI-native (built-in MCP server) · GPL-3.0

[![CI](https://github.com/DCentralTech/DCENT_OS/actions/workflows/ci.yml/badge.svg)](https://github.com/DCentralTech/DCENT_OS/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
![Language: Rust](https://img.shields.io/badge/daemon-Rust-FAA500)
![Mandatory dev fee: 0%](https://img.shields.io/badge/mandatory%20dev%20fee-0%25-22C55E)
[![Security policy](https://img.shields.io/badge/security-disclosure%20policy-informational)](SECURITY.md)

[![Fund the Sovereign Stack](https://img.shields.io/badge/Fund%20the%20Sovereign%20Stack-%E2%9A%A1%20Bitcoin%20%7C%20Card-F7931A)](https://d-central.tech/fund/)

_D-Central gives this away under GPL-3.0. If it helps you, [keep it alive](https://d-central.tech/fund/) — in Bitcoin or by card. Not a licence; commercial use is always free._

[Quick start](QUICKSTART.md) ·
[Screenshots](#see-it-running) ·
[Supported hardware](#one-firmware-family-many-miners) ·
[Test it yourself](TESTING.md) ·
[Security](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

</div>

---

Built by the **Mining Hackers** at [D-Central Technologies](https://d-central.tech/) — Canada's leading
Bitcoin mining technology company since 2016, based in Laval, Québec. 2,500+ miners repaired,
400+ products shipped. This is the firmware we run ourselves, released so every operator can own, repair,
and understand their own hardware.

**DCENT_OS** is home-mining firmware for two hardware classes: selected industrial **Bitmain
Antminers** (S9 → S21 era, Zynq / Amlogic / BeagleBone control boards) and **ESP32-S3 Bitaxe-class**
desk miners (BM1397 / BM1366 / BM1368 / BM1370). It replaces stock firmware with a modern **Rust
mining daemon**, a **local-first three-mode dashboard**, an **opt-in S9 frequency tuner**, **Stratum V1 + V2**,
and a built-in **MCP server** so a local AI agent can monitor — and, with owner authentication,
control — the miner.

> **Decentralize every layer.** Heat your home. Stack sats.

## See it running

**Heating mode** — a thermostat, not a spreadsheet. Room temperature, BTU/h output, and an
honest "earning sats while heating" ledger. Quiet-first: DCENT_OS cuts hash power before it ever
raises fan noise.

![DCENT_OS Heating mode — thermostat-style Bitcoin mining space heater dashboard](DCENT_OS_Antminer/docs/media/dashboard-heater.png)

**Standard mode** — live hashrate, silicon telemetry down to individual chips, current-block hero,
share quality, and pool state. Every number is evidence-gated: *connected ≠ mining, scheduled ≠
flashed, upload ≠ mined*.

![DCENT_OS Standard mode — Antminer S9 hashrate and silicon telemetry dashboard](DCENT_OS_Antminer/docs/media/dashboard-standard.png)

**The Companion** — one of the first miner firmwares with an AI-native control surface. Point it at
a local LLM (LM Studio / Ollama — your model, your machine, no cloud), ask *"my miner is noisy,
what can we do?"*, and it proposes a guarded action you explicitly approve:

<p align="center"><img src="DCENT_OS_Antminer/docs/media/companion-chat.png" alt="DCENT_OS Companion chat — local-LLM AI assistant proposing a quiet-mode action with explicit consent" width="560"></p>

**The autotuner** ships off by default. S9 per-chip frequency tuning is an Experimental opt-in.
The dashboard labels predicted power and efficiency as estimates.

![DCENT_OS autotuner — tune by priority with honest predicted estimates](DCENT_OS_Antminer/docs/media/autotuner-tune-by-priority.png)

## One firmware family, many miners

```
DCENT_OS/
├── DCENT_OS_Antminer/     → industrial Antminers (S9 → S21): Rust dcentrald daemon + Buildroot Linux + dashboard + docs/
├── DCENT_OS_ESP/          → ESP32-S3 Bitaxe-class miners (BM1397/1366/1368/1370): original Rust firmware + MCP
├── DCENT_OS_AvalonMiner/  → Avalon (Canaan) K230/K210 — experimental port: board support, daemon crates,
│                             recovery tooling, gauntlets (see DCENT_OS_AvalonMiner/README.md)
├── DCENT_OS_WhatsMiner/   → WhatsMiner (MicroBT) support — in development (see DCENT_OS_WhatsMiner/README.md)
└── shared/                → crates shared across the family (dcent-schema)
```

| Platform | Where | Hashes in 0.11.0 | Status & Evidence Class |
|---|---|---|---|
| **Antminer** S9 (`am1-s9`) | `DCENT_OS_Antminer/` | **Yes** (pool-configured; see `CHANNELS.json` per-tuple receipts) | **Beta candidate** — physical S9 capstone & recovery path; historical Drop-1 proofs carry historical proof on an earlier tree, not re-witnessed until re-run on the exact `v0.11.0` freeze binary. See [`DCENT_OS_Antminer/docs/PLATFORMS.md`](DCENT_OS_Antminer/docs/PLATFORMS.md). |
| **Antminer** S17 / S19 / S19 Pro / S19j Pro / S19k Pro / S21 / Zynq Hydro | `DCENT_OS_Antminer/` | **Yes (mine by default)** — every published `0.11.0` image starts hashing automatically once you configure a pool (crash-cut telemetry is surfaced as a transparent advisory without blocking hashing) | **Public beta** across 46 published S9–S21 board targets (Xilinx Zynq air & hydro, Amlogic 6-MTD and 7-MTD UBIFS, BeagleBone SD), with 8 additional engine-enabled targets in `route designed` awaiting stock boot inputs or CV1835 Layer-B overlays (12 signed CV1835 Layer-A service bundles staged separately); per-tuple evidence classes published in `CHANNELS.json` and [`ANTMINER-COVERAGE.md`](ANTMINER-COVERAGE.md). |
| **Bitaxe-class** (ESP32-S3) | `DCENT_OS_ESP/` | **Source only in 0.11.0** | Gamma has live bring-up evidence (historical proof on an earlier tree, not re-witnessed in Antminer binary assets). Hex Ultra and Hex Supra use TPS546. Max 2.2/102, Ultra 0.11/201–205, Supra 400/401 and NerdAxe 4004 are **Experimental Lab previews** on DS4432U with host evidence (`--accept-ds4432u-risk` required). |
| **Avalon** (Canaan) Nano 3 / Nano 3S / K230 / K210 | `DCENT_OS_AvalonMiner/` | **No** (experimental port) | **Experimental** — DCENT_OS userspace, persistence, and recovery have earlier-tree evidence on a Nano 3 while **stock `btcminer` retained all hardware ownership**; the hashrate and accepted shares in that milestone were stock's, not ours. **No accepted-share proof for DCENT_OS's own mining path**, and unattended production is closed. See [`DCENT_OS_AvalonMiner/README.md`](DCENT_OS_AvalonMiner/README.md). |
| **WhatsMiner** (MicroBT) | `DCENT_OS_WhatsMiner/` | **No** | **In development** — reverse engineering + bring-up underway; no mining claim yet. |

We publish an **honest readiness taxonomy**: *physical capstone* means accepted pool shares and verified recovery on real hardware for the exact release binary — nothing weaker earns the label, and where an earlier proof has not been re-run on the `v0.11.0` freeze binaries the table explicitly states **historical proof on an earlier tree, not re-witnessed**. Published live-capture evidence has operator IP/MAC addresses rewritten to RFC 5737 documentation values as a privacy measure; the captures come from real bench hardware.

## Quick start

> **DCENT_OS v0.11.0** — signed Antminer images labelled `beta` / `experimental` / `lab-preview`
> per `CHANNELS.json`, with per-artifact signed SPDX 2.3 & CycloneDX 1.6 SBOMs and RG-26 GPL source
> compliance. Grab yours from the [Releases page](https://github.com/DCentralTech/DCENT_OS/releases),
> review [`KEY-ADVISORY-0.11.0.md`](KEY-ADVISORY-0.11.0.md), [`KNOWN-ISSUES-0.11.md`](KNOWN-ISSUES-0.11.md),
> [`UPGRADE-0.9-TO-0.11.md`](UPGRADE-0.9-TO-0.11.md), [`HEATING-QUICKSTART.md`](HEATING-QUICKSTART.md),
> and [`ERRATA-v0.9.0-beta.1.md`](ERRATA-v0.9.0-beta.1.md), and verify signatures before you flash —
> [`DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md`](DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md)
> turns the signed drop manifest into proof on your own machine in three commands.

**In a hurry with an Antminer S9?** [`QUICKSTART.md`](QUICKSTART.md) is the five-step
walkthrough from zero to installed — exact commands, what you'll see, and what to do when
something goes wrong ([glossary](GLOSSARY.md) · [FAQ](FAQ.md)).

**Not sure your miner is supported, or which model you have?** The
[`ANTMINER-COVERAGE.md`](ANTMINER-COVERAGE.md) table lists every Antminer control board in
the generated hardware registry with its honest status (installable today / trial-boot /
beta-manage / route designed / research captured / not yet), and the per-model first-steps
guides live under [`models/`](models/) — today: the
[S9](models/am1-s9.md) (installable), [S19j](models/am2-s19j.md),
[S19j Pro](models/am2-s19jpro.md), [S19k](models/am3-s19k.md) and
[S21](models/am3-s21.md). DCENT_Toolbox's `dcent identify` walks you from a sticker to the
right row in that table.

Pick your platform and follow its guide:

- **Antminer:** [`DCENT_OS_Antminer/README.md`](DCENT_OS_Antminer/README.md) → flash a prebuilt signed
  release with [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox), or build the signed
  sysupgrade in Docker (a full flashable image needs non-redistributable SoC boot components, which
  the Toolbox route sources from your own unit — see
  [`DCENT_OS_Antminer/DEVELOPMENT.md`](DCENT_OS_Antminer/DEVELOPMENT.md)).
- **Bitaxe-class (ESP32):** [`DCENT_OS_ESP/README.md`](DCENT_OS_ESP/README.md) → build with the esp-rs
  toolchain. Check the board revision before USB or OTA. DCENT_OS 0.11.0 ships
  ESP source only. On affected DS4432U revisions, review the voltage and crash-cut warning on the running image.
  Mining requires owner confirmation with `--accept-ds4432u-risk` for the displayed
  device, revision, mining route and image. Revocation reboots into the inhibited state. A 1.20 V command on older sources can leave a calculated 1.46–1.50 V
  on the rail with reset held. Ultra 204 lacks a
  verified rail cut. Report source-built images with board revision, source
  commit and image digest in the [issue tracker](https://github.com/DCentralTech/DCENT_OS/issues).
- **Just want to try it?** [`TESTING.md`](TESTING.md) walks you from **zero-hardware** (run the test
  suite, drive the full dashboard with mock telemetry) through a **reversible `/tmp` trial** on a
  real Antminer to a persistent install — with an undo path at every tier.

## What makes DCENT_OS different

- **0% fee by default — no mandatory dev fee, ever.** The optional donation is off until you
  turn it on (1–5%), fully visible on the dashboard while active, and one tap off.
- **Quiet by default.** Low-PWM boot, PID thermal control, and a hard policy that **cuts hash power
  before raising fan noise** — firmware designed for the room you live in, not a warehouse.
- **Original open code.** GPL-3.0, no forked proprietary code. Every ASIC constant is documented
  with its source (live probe, datasheet, or our own reverse engineering), and open-source lineage
  (ESP-Miner, cgminer, BraiinsOS components) is attributed in
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- **Local-first.** Web dashboard, REST + WebSocket APIs, CGMiner-compatible API (port 4028,
  `pyasic`/Home-Assistant friendly), and MCP — all on your LAN. No cloud, no account, no phone-home.
- **AI-native.** Built-in MCP (Model Context Protocol) server: read-only monitoring for any agent,
  authenticated owner sessions for control. The dashboard Companion speaks to your own local LLM.
- **Tuning targets.** Save a watt budget and check the runtime response for adoption. Power
  is modeled. S9 per-chip tuning adjusts frequency within the board limits.
- **Stratum V1 + V2.** Multi-pool failover with anti-flap failback on V1; a native Stratum V2 stack
  (Noise encryption, certificate auth, job declaration) under an explicit readiness gate.
- **Safety-first engineering.** EEPROM write-protection at the HAL, fail-closed signed OTA with
  mandatory backup and dry-run-first, and thermal supervision with graded response. Configure
  a pool to start mining immediately (mine by default). Review [mining and risk advisory](MINING-CONSENT.md) for crash-cut telemetry details on Antminers and `--accept-ds4432u-risk` on listed ESP revisions.
- **Honest by design.** The UI and docs keep every claim evidence-gated — upload ≠ mined,
  scheduled ≠ flashed, connected ≠ mining.

## Test it yourself

You can verify almost everything in this repo without owning a miner — and everything with one.
Start with [`TESTING.md`](TESTING.md):

1. **Tier 0 (no hardware):** `cargo test` the daemon workspace; run the dashboard against the
   bundled mock-telemetry server; cross-compile the real ARM binary.
2. **Tier 1 (a $100-class Bitaxe):** verify the revision and electrical-risk guidance above before USB flashing.
3. **Tier 2 (an Antminer, zero persistent writes):** run `dcentrald` from `/tmp` over SSH — a
   reboot restores the incumbent firmware untouched.
4. **Tier 3 (persistent):** signed packages through DCENT_Toolbox with backup-first, dry-run-first
   safety gates.

Community test reports — success or failure — are how bring-up models get promoted. Use the
platform-bring-up issue template.

## The D-Central open-source Bitcoin mining ecosystem

All under one roof at **[github.com/DCentralTech](https://github.com/DCentralTech)** — decentralize every
layer: mining, tools, hardware, communication.

- **[DCENT_OS](https://github.com/DCentralTech/DCENT_OS)** — this repo: open-source mining firmware for
  industrial Antminers and ESP32 Bitaxe-class miners, plus an experimental Avalon (Canaan) port
  (WhatsMiner scaffolded).
- **[DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)** — the open-source bench tool: scan,
  unlock, audit, flash, and prove — from your own machine.
- **[DCENT_axe](https://github.com/DCentralTech/DCENT_axe)** — open-hardware Bitaxe-class boards
  (Solo / Quad / Hex) with integrated LoRa mesh.
- **[DCENT_Raven](https://github.com/DCentralTech/DCENT_Raven)** — LoRa-mesh accessory for any Bitaxe.

## Support / Fund D-Central

DCENT_OS and the whole ecosystem are free and open under GPL-3.0 — no license server, no mandatory
dev fee. If it helps you, help keep the lights on: **[d-central.tech/fund](https://d-central.tech/fund/)**
(Bitcoin ⚡ or card). Funding pays for the reverse engineering, firmware, and open-hardware work that
makes the sovereign mining stack possible. Commercial use is always free — this is a thank-you, not a toll.

## License, security & governance

GPL-3.0 — the [`LICENSE`](LICENSE) file is the verbatim license text; copyright and third-party
attribution live in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Vulnerabilities: see
[`SECURITY.md`](SECURITY.md) (coordinated disclosure, safe harbor). Contributions welcome — see
[`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md), and
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). DCENT_OS is steered by D-Central Technologies and built
in the open for the whole mining community.
