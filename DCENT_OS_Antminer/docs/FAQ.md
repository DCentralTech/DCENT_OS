# DCENT_OS — Frequently Asked Questions

## Is DCENT_OS really free, with no developer fee?

Yes. DCENT_OS ships with **0% donation by default — no mandatory fee, ever, and no license
server**. Nothing is taken from your hashrate unless you explicitly opt in. The *optional*
donation (off by default; opt in at 1-5% if you want to fund development) is always visible on
the dashboard when active and is one tap off. D-Central makes its living repairing and selling
mining hardware — not by skimming your hashrate. Prefer not to touch hashrate at all?
[Support the project directly](https://d-central.tech/fund/).

## What features does DCENT_OS offer?

DCENT_OS is **fully open source (GPL-3.0)**, has **no mandatory fee**, avoids smart-PSU lock-in on
supported lanes, **auto-detects supported hash boards** via ChipID, and is designed **home-first as
a space heater**.

## Which Antminer models actually work?

Antminer **S9, S19j Pro (Zynq and BeagleBone), and S21** have bench mining proof
on real hardware. S9 is the current public-beta first-install target. S19j Pro
Zynq has a public-beta signed artifact and guarded update path only when
DCENT_OS is already running; vendor-source first install remains an evidence
gap. **S19 Pro** is Experimental, with cold-boot and nonce evidence; its
accepted-share and persistent-install promotion gates remain open. S17, S19,
the Amlogic S19j Pro, and S19k Pro are in active bring-up. See
[`PLATFORMS.md`](PLATFORMS.md).

## Why is it written in Rust?

Your miner is critical infrastructure sitting in your home, controlling real voltage and heat. A
memory-safety bug in firmware can brick hardware or worse. Rust eliminates that entire class of bug
by construction, which is why `dcentrald` is written in it.

## What is the "universal hash board" feature?

The Zynq-era Antminers share an 18-pin connector and UART protocol. DCENT_OS detects the chip type
automatically and loads the right driver. In validated/lab configurations this lets an inexpensive
S9 control board drive supported later-generation hash boards. Treat mixed-generation rigs as
per-route lab work until their exact control board, hash board, power, and recovery path is listed
in [`PLATFORMS.md`](PLATFORMS.md).

## Can I mine to any pool?

Yes. DCENT_OS has **zero lock-in** — point it at any Stratum V1/V2 pool. The default and recommended
pool is **DCENT_Pool**, D-Central's [Solo/Guild pool](#what-is-dcent_pool).

On a native image with a crash-cut gap, configuring a pool saves the pool. Before mining, review the separate warning for that device. Power can remain on at the hashboards if mining software crashes. Use the setup wizard or `dcent fleet rail --device <ip> --dry-run` to review the board revision, running image and route. Enter the displayed scope with `--accept-crash-cut-gap` and confirm the physical revision with `--pcb-revision <ip>=<revision>`. The running device must confirm the grant. To withdraw it, use `--revoke-crash-cut-gap` with the current scope and revision.

On DS4432U revisions, the electrical warning also covers excessive core voltage and the unverified cutoff. These revisions have a separate `--accept-ds4432u-risk` and corresponding revoke action. Each decision applies to the individual device and image.

## What is DCENT_Pool?

DCENT_Pool is D-Central's own **Solo/Guild pool** — a trustless, MMORPG-style take on solo mining.
Mine **solo** and keep a whole block reward when you find one, or join a **guild** to share the
block reward with other miners trustlessly, with no custodian holding your coins.

## Will DCENT_OS make my miner quieter?

Yes — that's a core design goal. Fans boot at a low PWM and are PID-controlled, and the safety
policy **cuts hash power before raising fan noise**. For home and night use it's much quieter than
stock firmware, which pins fans at 100% from boot.

## What affects efficiency?

Use measurements for the exact board, power supply and cooling conditions when choosing a tuning profile.

## Can I run an old miner as a space heater?

That's the whole point. DCENT_OS shows **BTU/h** in every dashboard mode, has a Heating mode
with thermostat-style control, and can drive hashrate from *room* temperature when paired with an
external sensor (e.g. the [DCENT Expansion Pack](https://github.com/DCentralTech/DCENT_ExpansionPack)).

## Does it phone home or need a cloud account?

No. The dashboard is served locally off the miner, with no cloud account, no telemetry phone-home,
and no remote-management backdoor. All UI assets ship with the firmware (no Google Fonts, no CDN).

## How do I install it?

See [`INSTALL/`](INSTALL/) for per-platform guides. In short, you build a flashable image and install
it (the DCENT Toolbox auto-detects the stock firmware). On 0.11.0, a fresh install waits for your pool and worker.
If the mining route lacks a verified crash cut, review the displayed device, image and risk before acknowledging it.

## Can I contribute? Who decides what gets merged?

Yes — it's GPL-3.0, fork and build freely. D-Central sets the project's direction and decides what
merges upstream (see [`GOVERNANCE.md`](../GOVERNANCE.md)). If our direction isn't yours, the GPL
guarantees your right to fork — and we genuinely encourage it.

## Is there a developer/community to talk to?

D-Central is at [d-central.tech](https://d-central.tech/). Bug reports and bring-up findings go
through GitHub Issues; security issues go to **security@d-central.tech** (see
[`SECURITY.md`](../SECURITY.md)).
