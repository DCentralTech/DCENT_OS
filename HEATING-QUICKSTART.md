# DCENT_OS v0.11.0 Heating Quickstart (Antminer S9)

**Applies to:** DCENT_OS `v0.11.0` — **Antminer S9 (`am1-s9`)** home space-heating setup

Turn a verified Antminer S9 into a quiet, local-first Bitcoin mining space heater using DCENT_OS **Heating** mode (*Heat first, sats second*) — no cloud account, no license server, and **0% default voluntary donation** (D19).

> **Scope honesty:** This heating quickstart applies to the **Antminer S9 (`am1-s9`)** route. Other Antminer models, Avalon ports, and ESP32 Bitaxe-class miners carry separate evidence classes and routes; check [`KNOWN-ISSUES-0.11.md`](KNOWN-ISSUES-0.11.md) and [`ANTMINER-COVERAGE.md`](ANTMINER-COVERAGE.md) before configuring non-S9 hardware.

## Dashboard modes in v0.11.0 (D11)

DCENT_OS uses three local dashboard modes:
- **Heating** — *Heat first, sats second*: thermostat-style controls, quiet-first acoustic limits, and estimated BTU/h output.
- **Standard** — *Maximize hashrate and efficiency*: pool, share-quality, and per-chain telemetry.
- **Advanced** — *Build, break and fix miners*: chip-level diagnostics, logs, and local MCP/API controls.

## Quiet-first thermal safety rules

- **Cut hash power before raising fan noise:** Heating mode enforces the DCENT_OS quiet-home policy — when chip or board temperatures approach the thermal ceiling, `dcentrald` reduces hash frequency before allowing fans to ramp above the quiet-home PWM ceiling (default **PWM-30** cap in quiet home configurations).
- **Honest modeled estimates:** Power draw, efficiency, and BTU/h figures displayed in the dashboard without an external calibrated wall meter are **modeled estimates**, not measured wall wattage. Do not rely on software estimates for electrical circuit sizing — size your breaker, wiring, and outlet conservatively for the PSU's full rated load.
- **No S9 voltage tuning:** Autotuner ships **OFF** by default, and S9 voltage tuning remains disabled in `v0.11.0` (see [`KNOWN-ISSUES-0.11.md`](KNOWN-ISSUES-0.11.md)).

## Step-by-step Heating mode setup (Antminer S9)

1. **Install and verify DCENT_OS v0.11.0:**
   - Complete the verified S9 install path in [`QUICKSTART.md`](QUICKSTART.md) (signature verification + dry-run + backup-first install).
   - Keep your stock backup directory off the miner so you can return to stock firmware at any time (`dcent revert <miner-ip> --plan`).
2. **Open the local web dashboard and complete first-boot auth:**
   - Browse to `http://<miner-ip>/` on your LAN and set your owner password (SSH remains disabled until owner authentication is configured).
3. **Select Heating mode:**
   - Choose **Heating** (*Heat first, sats second*) in the setup wizard or mode switcher.
   - Set your room comfort target and acoustic fan limit (keep the quiet-home PWM-30 ceiling for living spaces, and verify airflow intake/exhaust clearance).
4. **Configure your Stratum V1 pool:**
   - Enter your Stratum V1 pool URL and worker name (`[pool].protocol = "sv1"`).
   - Voluntary donation defaults to **0%** (off); any optional 1–5% contribution is strictly opt-in and one tap off.
   - Review the on-device risk notice if your route carries a crash-cut gap and provide explicit owner confirmation (`--accept-crash-cut-gap` bound to your device, revision, route, and image — see [`MINING-CONSENT.md`](MINING-CONSENT.md)).
5. **Confirm safe operation and accepted shares:**
   - Verify board temperatures stabilize below thermal limits, fans stay within your acoustic limit, and **accepted shares** increment at your pool.

## Safety and recovery

- Never leave a newly configured miner unattended before confirming stable temperatures and fan telemetry.
- Never block exhaust airflow or place the unit on combustible surfaces.
- If anything looks wrong, stop hashing from the dashboard or power off cleanly, and follow [`RECOVERY.md`](RECOVERY.md).

---

DCENT_OS is free and open source under GPL-3.0 (**0% default voluntary donation**). Support sovereign open-source mining development: [https://d-central.tech/fund/](https://d-central.tech/fund/)
