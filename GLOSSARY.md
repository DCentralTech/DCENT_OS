# DCENT_OS Glossary — plain-language definitions

Every term you'll meet on this repo and in the toolbox output, defined the way a friend
would explain it. Linked from the [Quick Start](QUICKSTART.md); if a word is missing,
please open an issue.

## Hardware

- **Miner** — a Bitcoin mining machine. Here: an Antminer (industrial, loud, made by
  Bitmain) or a Bitaxe-class device (a desk-sized, ESP32-based micro-miner).
- **Control board** — the small computer inside an Antminer that runs its firmware.
  DCENT_OS support is decided by the *exact* control board, not just the model name.
- **XIL / Zynq** — one family of Antminer control boards (Xilinx Zynq chip). S9 and S19j
  Pro units usually carry one. Appears in tool output as targets like `am1-s9`,
  `am2-s19jpro-zynq`.
- **AML / Amlogic** — a second control-board family (Amlogic chip), common in S19k/S21-era
  units. Different install rules than XIL — this is why "S19j Pro" alone can be ambiguous.
- **BB / BeagleBone** — a third control-board family (BeagleBone Black), found in some
  S19j Pro units.
- **Hashboard** — the board holding the mining chips. An Antminer has up to three plus the
  control board.
- **ASIC** — the mining chip itself (e.g. BM1387 in an S9). Each generation needs its own
  driver — that's what "engine-beta" is about.

## Firmware words

- **Firmware** — the software running on the miner's control board. "Stock" = the
  manufacturer's original.
- **Stock / BraiinsOS / VNish / LuxOS** — firmwares your miner might be running *today*.
  The install route depends on which one — the toolbox detects this for you.
- **DCENT_OS** — this project's firmware: a Rust mining daemon plus a local web dashboard.
- **dcentrald** — the DCENT_OS mining daemon (the program that actually hashes).
- **DCENT_Toolbox** — the companion command-line tool (`dcent ...`) that installs,
  inspects, and manages DCENT_OS on your miner from your own computer.
- **U-Boot** — the miner's first-stage boot program (like the BIOS on a PC). You never
  touch it directly; the toolbox handles boot setup for you.
- **NAND / eMMC** — the miner's on-board storage, where firmware lives. "NAND install"
  = writing the new firmware to that storage.
- **Sysupgrade** — DCENT_OS's update package format (a `.tar` file with a manifest).
- **A/B slots (redundant slots)** — two copies of firmware, only one active. An update
  writes the *inactive* copy and swaps — this is what makes updates safely reversible.
- **SD trial boot** — booting DCENT_OS from an SD card without touching installed
  firmware. Pull the card, original firmware is back. The "try before you buy" tier.

## Safety and honesty vocabulary

- **Dry-run / plan** — the tool prints exactly what it *would* do, changing nothing.
  Destructive commands only act when you add `--yes`.
- **Signed image / manifest** — the release file plus a cryptographic signature the
  toolbox verifies, so you can prove the file came from D-Central and wasn't tampered
  with. See `VERIFY_A_RELEASE.md`.
- **Proof ladder** — the toolbox's honesty scale for what actually happened:
  `upload_accepted` = written, reboot pending; `device_online_after_upload` = it's back
  up; `expected_version_observed` = it's running the new version. The toolbox never says
  "success" when it means "probably".
- **Installable / Engine-beta / Management-only** — the three support tiers, from the
  generated support matrix. See the [Quick Start](QUICKSTART.md#honest-support-status-read-this-first).
- **Unlock / enabler** — a toolbox step that enables SSH on stock firmware that shipped
  with it disabled (over the web interface, on hardware you own).
- **IOC** — "indicators of compromise": signs the firmware currently on the miner contains
  unwanted remote-access or telemetry. The toolbox audits for these before installing.

## Mining words

- **Stratum** — the protocol miners speak to a mining pool (V1 and V2 exist; DCENT_OS
  speaks both).
- **Pool / worker** — where your hashrate points (the pool URL), and the name your device
  uses there.
- **Hashrate / TH** — mining speed. One TH (terahash) = a trillion hashes per second.
- **J/TH (efficiency)** — joules per terahash: how much energy each unit of hashrate
  costs. Lower is better; the autotuner optimizes for this.
- **Heating mode** — DCENT_OS's home profile: quiet fans, heat first, mining income
  as a bonus.

---

[Fund the work](https://d-central.tech/fund/) · [Quick Start](QUICKSTART.md) ·
[FAQ](FAQ.md) · [TESTING.md](TESTING.md)
