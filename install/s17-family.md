# Antminer S17 family — the SD trial-boot card

**Board targets: `am2-s17p` · `am2-s17plus` · `am2-s17e` · `am2-t17` · `am2-t17plus` · `am2-t17e` · status: installable today (public beta) on all six standard Xilinx Zynq boards — signed A/B sysupgrade and SD boot media both available.**

The S17 generation (S17, S17 Pro, S17+, S17e, T17, T17e, T17+ — the standard Xilinx
Zynq control board) supports both verified **SD boot** (non-destructive trial) and
signed **A/B sysupgrade** installation (public beta, with AM2 `RSA_EN` eFuse `0x400`
pre-check and backup-first rollback). Always start with `dcent preflight --model <target>`.

> **Honest edges of the trial, stated plainly.**
> - The card must stay inserted while DCENT_OS runs; remove it (after a clean
>   shutdown) and your original firmware is in charge again, untouched.
> - Each board target needs its **own exact image**. An S17 Pro image must never be
>   written for an S17+ or a T17 — sibling-swapping is the classic way miners get
>   bricked.
> - A verified signature and a successful card write prove the image and the card —
>   not that *your* unit will cold-boot it. First boot is the experiment; that's why
>   the rollback below is step one, not an afterthought.

## You will need

- Your S17-family miner (Xilinx Zynq control board — `dcent identify` or
  `dcent fingerprint <miner-ip>` confirms; BeagleBone/Amlogic/CVitek boards in
  S19-family stickers use different formats entirely), powered off.
- A computer with **Python 3.9+** and
  [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox) installed
  (`git clone https://github.com/DCentralTech/DCENT_Toolbox.git` then
  `cd DCENT_Toolbox && pip install -e .`).
- An **SD card of 2 GB or larger** (its contents will be erased) and a card reader.
- A **Phillips screwdriver** to reach the control board.
- 20 minutes and your router's admin page (to spot the miner's address after boot).

## Step 1 — Get YOUR exact image and verify it (5 minutes)

From the [releases page](https://github.com/DCentralTech/DCENT_OS/releases) download
the beta SD image whose name matches your **exact** board target from the list above
(not sure which? `dcent identify` tells you; when a sticker spans boards, preflight
lists the candidates instead of guessing). Verify the signature before anything else —
the three copy-paste commands in
[`VERIFY_A_RELEASE.md`](../DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md)
turn the release signature into proof on your own machine.

**You should see:** verification success naming your exact file. A mismatch means
stop, re-download, and if it persists, open an issue — don't use the file.

## Step 2 — Prepare the card (5 minutes)

The toolbox checks and prepares the exact image bytes for your variant (it keeps the
complete card layout — never just copy the visible files onto a separately formatted
card):

```bash
dcent sdcard native prepare --board-target <your-target> --image <downloaded-image>
```

(For the `am2-s17e` / `am2-t17e` pair the equivalent check is
`dcent sdcard bm1396 inspect --board-target <your-target> --image <downloaded-image> --pubkey <release-public-key> --version <release-version>`.)
`dcent sdcard matrix` lists every variant's SD readiness if you're unsure which flow
applies. Then write the prepared image to the card with your usual card-writing tool
(the image and a manifest come out of the prepare step together), wait for the
write-verify to finish, and eject.

**You should see:** a verification report and a prepared image plus manifest. **If a
check fails:** the toolbox refuses with the reason — fix that, don't work around it.

## Step 3 — Boot selection and first boot (10 minutes, power OFF)

1. Unplug the miner. Open the cover (screws) to reach the control board.
2. Follow the SD boot selection for **your** control board: on the common Zynq
   control boards this is a **JP4** header (a 4-pin jumper near the largest chip;
   factory position pins 1-2 = internal storage, pins 3-4 = SD). The reference for
   your exact model prints on demand with `dcent sdcard guide --model <model>` —
   **do not guess a jumper position from another board**; if the header you see
   doesn't match the guide, stop and ask (see [RECOVERY.md](../RECOVERY.md)).
3. Insert the card, close up, power on.

**You should see, in order:** fans spin up and settle to the quiet boot profile; one
to three unremarkable minutes of booting; then the miner appears in your router's
device list (or `dcent scan --range <your-subnet>/24` finds it); then
`http://<miner-ip>` loads the DCENT_OS dashboard, mining off, waiting for you.

## First start

In the dashboard: check the board, fan and temperature readouts, and add your mining
pool. DCENT_OS 0.11.0 mines by default once your pool and worker are configured and the
signed runtime verifies. Terms you haven't met are in the [glossary](../GLOSSARY.md).

## Going back (the rollback)

In the dashboard press **Stop** and wait for a clean shutdown. Power off, open up,
remove the SD card, restore the boot selection you found in step 3 (jumper back to
its factory position), close up, power on — your original firmware boots, untouched
by anything the trial did. Keep the card.

## Persistent install (public beta)

Once you have verified your exact board with `dcent preflight --model <your-target>`,
you can install onto internal storage via `dcent install <ip> -f <signed-sysupgrade.tar> --dry-run`
followed by `--yes` (backup-first, eFuse `0x400` checked, and revertible with `dcent revert`).
Signed release artifacts live on the [releases page](https://github.com/DCentralTech/DCENT_OS/releases).

## If something goes wrong

Card written but no boot, fans only, dashboard never appears, or anything unexpected:
[RECOVERY.md](../RECOVERY.md) covers power loss, won't-boot and "I want my firmware
back" for every install tier — including the SD trial.

## Questions?

- [INSTALL.md](../INSTALL.md) — the front door (routing, primer, support matrix)
- [Coverage table](../ANTMINER-COVERAGE.md) · [FAQ](../FAQ.md) ·
  [Glossary](../GLOSSARY.md) · [Recovery](../RECOVERY.md)
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; if
  the trial worked for you, funding is what turns trials into install routes.

*Trying firmware is something you do to hardware **you own** — exact image, verified
signature, jumper noted before you move it.*
