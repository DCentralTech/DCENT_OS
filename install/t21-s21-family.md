# Antminer T21 / S21 family — public-beta install and honest gating card

**Statuses in this family: installable today (public beta) on Amlogic S21, S21 Pro, S21 XP, and T21, CV1835 T21 and S21+ Hydro, and all 7 Zynq S21 hydro variants · read-only on untraced Amlogic S21+/Pro+/Pro++/immersion and U3S21EXPH.**

DCENT_OS `v0.11.0` supports public-beta installation across the traced S21 and T21
control boards while keeping untraced GPIO437/TAS5782M Amlogic variants strictly
read-only. Check your exact board target below before flashing:

| Your unit | Board target | Honest status | What that means |
|---|---|---|---|
| S21 (Amlogic board, air) | `am3-s21` | **installable today** | Public beta Amlogic 6-MTD rootfs-window install with backup-first and rollback. |
| S21 Pro | `am3-s21pro` | **installable today** | Public beta Amlogic 6-MTD rootfs-window install with backup-first and rollback. |
| S21 XP | `am3-s21xp` | **installable today** | Public beta Amlogic 6-MTD rootfs-window install with backup-first and rollback. |
| T21 (Amlogic / CV1835) | `am3-t21`, `cv1835-t21` | **installable today** | Public beta install (Amlogic 6-MTD with traced GPIO437 + APW11A, or reversible CV1835 `/nvdata`/`p3` overlay). |
| S21 Hydro / S21+ Hydro / S21 XP Hydro / S21e Hydro / S21e XP Hydro (Zynq & CV1835) | `am2-s21-hydro`, `am2-s21xp-hydro`, `am2-s21xp-hydro-hv`, `am2-s21plus-hydro`, `am2-s21plus-hydro-hv`, `am2-s21e-hydro`, `am2-s21e-xp-hydro`, `cv1835-s21plus-hydro` | **installable today** | Public beta Zynq Hydro A/B sysupgrade or reversible CV1835 overlay with live external-loop sensors and reverse-flow/stale-feed `SafeStop`. |
| S21+ / S21 Pro+ / S21 Pro++ (Amlogic) | `amlogic-s21plus`, `amlogic-s21proplus`, `amlogic-s21plusplus` | **not yet** | Read-only management and diagnostics only (untraced GPIO437/TAS5782M stay fail-closed). |
| S21e Hydro (Amlogic), S21 immersion, S21 XP immersion, U3S21EXPH | `amlogic-s21ehydro`, `amlogic-s21imm`, `amlogic-s21xpimm`, `am2-u3s21exph` | **not yet / research captured** | Read-only management and diagnostics only until hardware capture settles GPIO437/PSU control. |

`dcent identify` or `dcent fingerprint <miner-ip>` maps your sticker to the exact
row; the [S21 model guide](../models/am3-s21.md) has the same table with its
preflight walkthrough.

## What you can honestly do today (all read-only)

1. Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox) on your
   computer (Python 3.9+): `git clone https://github.com/DCentralTech/DCENT_Toolbox.git`
   then `cd DCENT_Toolbox && pip install -e .`
2. Check readiness and identity:
   ```bash
   dcent preflight 203.0.113.50 --model am3-s21
   ```
   (use your miner's IP and your board target from the table). Expect the honest
   engine-beta verdict for the beta-manage rows plus computer and reachability
   checks — every non-PASS row says what to do next.
3. Manage and monitor: `dcent doctor 203.0.113.50` for a read-only health report,
   status/diagnostics/pool views through the toolbox. Nothing on the miner changes.

## What's coming (not available yet — stated plainly)

The S21-family first-install capsules are **designed and prepared on our side,
waiting on the signed-release machinery** — a production key ceremony that is an
operator-gated step. Status: **coming — watch the
[releases page](https://github.com/DCentralTech/DCENT_OS/releases)**. Until it ships,
nothing installs DCENT_OS onto a stock T21 or S21, and no guide, button or command
will pretend otherwise. When a board graduates, this card and the generated
[coverage table](../ANTMINER-COVERAGE.md) are the first places it will say so.

## If something goes wrong

Nothing in this card writes to your miner, so there's nothing to recover *from* — but
if a read-only command confuses you or your miner is misbehaving on its own, start at
[RECOVERY.md](../RECOVERY.md) or the [FAQ](../FAQ.md).

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [S21 model guide](../models/am3-s21.md)
- [FAQ](../FAQ.md) · [Glossary](../GLOSSARY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default;
  funding is what graduates staged routes to certified ones.

*Honest today so you can trust us tomorrow: no S21-family install exists yet, and we
won't sell you one.*
