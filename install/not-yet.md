# Not on the list yet — the honest not-yet card

**For the S23 series, unlisted Antminer models, and everything we don't support yet: what "not covered" means, what's coming, and what you can honestly do today.**

If your miner didn't match any family card — the [S9](s9.md), [S17](s17-family.md),
[S19](s19-family.md) or [T21/S21](t21-s21-family.md) — this is your page. Nothing on
it installs anything, and that's the point: an honest "no" today beats a vague
"maybe" that bricks your hardware tomorrow.

## What "not in the registry" means

The [support matrix](../INSTALL.md#the-honest-support-matrix) lists exact model
and control-board combinations. The coverage table gives the status of each combination. Research and management
entries identify a board and document the evidence available for it. Use the
install or trial-boot instructions for the exact target listed on the table.

## The S23 series (and other current-generation units)

Earlier inventory recorded **S23 Hydro** (`amlogic-s23`) and **U3S23H**
(`amlogic-u3s23h`) for identification and read-only diagnostics only. A public mining engine, trial boot, and first install
for those boards are still pending; for `0.11.0`, check the exact mining implementation, route, and evidence class before choosing media. Flashing a sibling image can brick either
board. Treat third-party instructions that suggest substituting an image as
unverified. Check the exact board target in the coverage table before choosing media.

**Don't just take our word for what's new:** the generated
[coverage table](../ANTMINER-COVERAGE.md) regenerates from the firmware source, so
when an S23 lane ever graduates, that table and the
[releases page](https://github.com/DCentralTech/DCENT_OS/releases) are the first
places it appears — with a dated status, not a rumor.

## Other D-Central firmware lines (neutral pointers, no promises)

- **WhatsMiner (MicroBT)** — an in-development port; see its README in this
  repository's WhatsMiner section. No mining claim yet.
- **Avalon (Canaan)** — an experimental port; DCENT_OS userspace and recovery are
  live-proven there while stock firmware retained hardware ownership. No
  accepted-share proof for DCENT_OS's own mining path on that line yet.
- **Bitaxe-class (ESP32) desk miners** — a different, shorter path with its own
  guide in this repository's ESP section.

Each line documents its own honest state; nothing in this card overrides it.

## What you can honestly do today

1. **Identify what you actually have** (works on almost any network miner, read-only):
   install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox)
   (Python 3.9+: `git clone https://github.com/DCentralTech/DCENT_Toolbox.git` then
   `cd DCENT_Toolbox && pip install -e .`) and run `dcent identify`, or
   `dcent doctor <miner-ip>` for a read-only health report.
2. **Read-only management and diagnostics** through the toolbox where your unit's
   board is known to it — status, pool view, diagnostics. Nothing changes on the
   miner.
3. **Watch the releases page** — new tiers appear first at
   [github.com/DCentralTech/DCENT_OS/releases](https://github.com/DCentralTech/DCENT_OS/releases).
4. **Tell us what you hold.** Community reports of "I own X, I'd try DCENT_OS on it"
   genuinely steer which lane gets built next — open an issue with the model and, if
   you know it, the control board.

## How a model graduates from this page

The same ladder every supported board climbed — engine implemented, beta channel,
first-install product route, signed artifacts published, and the end-to-end install
journey rehearsed in our hardware-accurate emulator — is described in
[INSTALL.md](../INSTALL.md#what-certified-means--and-how-a-model-graduates-to-it).
Until a model has all of it, it stays on this page. That's the deal.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) — every covered board's honest status
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  funding is what turns "not yet" into a certified install card.

*"Not yet" is a promise to be honest now — not a promise about tomorrow.*
