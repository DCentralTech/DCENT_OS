# DCENT_OS — FAQ

Short answers to the questions new users actually ask. Terms are defined in the
[glossary](GLOSSARY.md); the step-by-step walkthrough is the
[Quick Start](QUICKSTART.md). *(This page is a growing stub — missing a question you had?
Open an issue; the answer will be added here.)*

## Is my miner supported?

Run `dcent preflight <miner-ip> --model "<model>"` — it answers in plain language using
the generated support matrix (installable / engine-beta / management-only). Today **46**
Antminer S9–S21 board targets carry a published, signed public-beta image across Xilinx
Zynq (air and hydro), Amlogic (6-MTD and 7-MTD UBIFS), and BeagleBone SD, with 8
additional engine-enabled targets in `route designed` awaiting stock boot inputs or
CV1835 Layer-B overlays (12 signed CV1835 Layer-A service bundles staged separately); 0 more boards sit in engine-beta
without a first-install path, while 29 uncaptured targets stay read-only. The honest,
always-current list:
[`ANTMINER-COVERAGE.md`](ANTMINER-COVERAGE.md) and [`DCENT_OS_Antminer/docs/PLATFORMS.md`](DCENT_OS_Antminer/docs/PLATFORMS.md).

## Do I need to know Linux?

No. The toolbox runs on Windows, macOS, and Linux and walks each step in plain language.
You paste one command at a time. If a message confuses you, the
[glossary](GLOSSARY.md) defines every term it uses.

## Can this brick my miner?

The toolbox is built fail-closed: dry-run plans before every write, a backup of your
current firmware before install, `--yes` required for anything destructive, and no
automatic reboots. Reverting to your previous firmware is a first-class command
(`dcent revert <ip> --plan`), and the SD trial-boot tier never writes to the miner's
storage at all. Zero risk is not a promise any software can make on hardware — that's
why the backup step is not optional.

## Will I lose my pool settings?

The install flow retains your pool configuration where the route supports it, and the
pre-install backup captures it regardless. Verify with `dcent pools get <ip>` after
install.

## What does it cost? Are there fees?

DCENT_OS is GPL-3.0 open source with a **0% mandatory fee** — no license server, no
forced dev fee. An optional, opt-in donation (1–5%, always visible, one tap off) exists
if you want to fund development; there is also a
[fund page](https://d-central.tech/fund/).

## What is "engine-beta" vs "installable"?

*Installable* = the toolbox can put DCENT_OS on that exact miner from its current
firmware today. *Engine-beta* = the mining engine for that board exists and is published
on a beta channel, but the first-install route isn't a supported product path yet
(self-update and SD trial-boot are separate doors). *Management-only* = no engine yet.
The tiers are generated from the firmware source, so they can't overclaim.

## I got "no viable install plans" / a FIX row in preflight. Now what?

Every refusal prints what happened and what to do next. The two most useful commands:
`dcent install --list-routes --explain <ip>` (why each route does or doesn't apply) and
`dcent doctor <ip>` (a full read-only health check with a suggested next command).

## How do I go back to stock firmware?

`dcent revert <ip> --plan` shows the restore plan (from the backup taken at install);
add `--yes` to run it. For SD trial-boot users: remove the SD card.

## Where do the images come from and are they safe?

Signed images are published on the
[Releases page](https://github.com/DCentralTech/DCENT_OS/releases). Verify any image
before flashing with the three commands in
[`DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md`](DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md)
— the toolbox also refuses unsigned ESP/OTA images by default.

---

[Fund the work](https://d-central.tech/fund/) · [Quick Start](QUICKSTART.md) ·
[Glossary](GLOSSARY.md) · [TESTING.md](TESTING.md)
