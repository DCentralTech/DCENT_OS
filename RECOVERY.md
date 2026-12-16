# DCENT_OS — Recovery: when an install goes wrong

**Applies to: 0.11.0**

**One page, three situations, concrete steps for each — and a clear line for when to
stop and ask for help. Read the section that matches you; you don't need the others.**

Before anything else, two facts that shape everything below:

1. **The SD trial tier never wrote to your miner.** If you were booting from an SD
   card, your miner's own storage is untouched — recovery is almost always "power
   off, remove the card, restore the boot selector".
2. **The network install tier took a backup before writing.** If you installed
   permanently through the toolbox, a full backup of your previous firmware exists
   and the restore path is a first-class command, not an apology.

> **When to stop and ask for help (applies to every section below):** stop and open
> an issue at [github.com/DCentralTech/DCENT_OS/issues](https://github.com/DCentralTech/DCENT_OS/issues)
> — with your model, board target (`dcent identify` tells you), and exactly what you
> did and saw — **before** you attempt any of these: a second install attempt after
> a failed one, any jumper you can't positively identify, any command someone on a
> forum suggested that isn't in our docs, a burnt smell, visible damage, or water
> (hydro units). Hardware you own deserves one careful attempt, then experienced
> eyes. Include the toolbox output; refusing commands print their reason, and that
> reason is the diagnosis.

---

## Situation 1 — Power loss during an install

**What you'll notice:** the miner or your computer lost power mid-flow; the toolbox
run ended without a completion message.

1. **Do not re-run the install.** Don't panic-retry; don't power-cycle repeatedly.
2. **Restore power and let the miner sit for one full minute.** Fans may run; that's
   fine.
3. **Check where things actually stand** from your computer (read-only):
   ```bash
   dcent doctor <miner-ip>
   ```
   - **Miner answers and reports your original firmware** → the install likely died
     before any write. Re-run the *dry-run* first (`dcent install <ip> --image
     <image> --dry-run`), read the plan, and only then decide.
   - **Miner answers as DCENT_OS** → the write completed; continue at "Prove it's
     mining" in the [S9 card](install/s9.md) (step B5) or the
     [quickstart](QUICKSTART.md).
   - **Miner doesn't answer at all** → continue to Situation 2 (won't boot).
4. **If the toolbox mentioned a session file** (an interrupted install prints a
   resume note): follow that resume procedure exactly — do **not** start a fresh
   install over a half-finished one.

**SD trial variant:** power loss during an SD trial is the mildest case — the card
may simply have a corrupted run. Power everything off, re-seat or re-write the card
(the [S17 card](install/s17-family.md) step 2 re-prepares it), and boot again. Your
miner's own storage was never touched.

---

## Situation 2 — Miner won't boot after an install

**What you'll notice:** fans spin (or the unit seems dead), but the miner never
appears on your network and the dashboard doesn't load. Give it a honest 5 minutes
first — some boards are simply slow on first boot.

**If you installed from an SD card (trial tier):**

1. Power off (switch on the power supply at the back), unplug.
2. Open the cover, **remove the SD card**, and **restore the boot selector to its
   factory position** (the position you noted before moving it — pins 1-2 on the
   common JP4 header; `dcent sdcard guide --model <model>` prints the reference).
3. Close up, power on. Your original firmware should boot — it was never written.
4. If it does: the *card* or the *cold boot on your exact unit* failed, not your
   miner. A verified signature and good card write prove the image, not that your
   specific unit cold-boots it. Re-verify the card (step 1-2 of your family card)
   before trying again; keep the failing card and the exact model/board target for
   the issue below.
5. If it doesn't: stop — see the stop-line above.

**If you installed permanently (toolbox/network tier):**

1. **Power-cycle once, fully:** switch off at the power supply, wait 30 seconds,
   switch on. Some routes finish with "written, reboot pending" and need exactly
   this.
2. **If it still won't boot, restore your backup from the toolbox** (this is why the
   install took one):
   ```bash
   dcent recovery stock <miner-ip>
   ```
   or preview the restore plan first with `dcent revert <miner-ip> --plan`. These
   run the saved-stock restore transaction for your exact unit.
3. **If the miner is unreachable so even recovery can't reach it** — no network
   answer, no fans, or the restore refuses — **stop here.** Do not open the miner
   hunting for jumpers, do not try a sibling model's SD image, do not attempt raw
   storage writes suggested elsewhere. Open an issue with: your model, board target,
   which path you used (A or B), the last toolbox output, and what the miner does
   (fans? lights? nothing?). That report is exactly what our recovery lanes are built
   around.

---

## Situation 3 — "I want my old firmware back"

Totally legitimate — this is a first-class path, not a failure.

**You were on the SD trial:** power off, remove the card, restore the boot selector
to its factory position, power on. Done — the original firmware was untouched. Keep
the card if you might try again.

**You installed permanently with the toolbox:** restore from the backup the install
took:

```bash
dcent revert <miner-ip> --plan     # shows the plan first — read it
dcent revert <miner-ip> --yes      # then runs it
```

(`dcent recovery stock <miner-ip>` is the S9's exact saved-stock restore
transaction.) Keep the backup directory until the miner has demonstrably booted its
old firmware and reconnected to your pool.

**On the S9 specifically** (the one certified install route): the revert and
stock-recovery paths above are part of what "certified" means — the way back was
rehearsed with the way in. See the [S9 card](install/s9.md).

**You never installed anything** (read-only management only): there is nothing to go
back from — no toolbox management command writes to the miner.

---

## Amlogic stock recovery and Lab preview tars (0.11.0)

For S21, S21 Pro, S21 XP and T21, follow Bitmain's SD/USB recovery procedure for the exact controller model and revision. Verify the stock kit against the vendor recovery instructions before inserting media. A DCENT_OS tar or rootfs-window backup covers only its stated storage region.

The Toolbox stock burn card composer withdraws the encrypted vendor auto-burn kits for S21, S21 Pro and T21 because those kits erase the bootloader and the entire flash, then reboot automatically. S21 XP has its own board identity and requires its own vendor recovery kit. For the S19 XP Lab preview, use the vendor recovery procedure; preparing its separately registered Toolbox stock card also requires the named full-flash erase acknowledgement and the model and physical revision read from the board.

An Amlogic window install requires an exact-device backup and verified restore before any write. Keep the backup and its readback together off the miner. If a write ends with an indeterminate result, retain the journal and use independently verified recovery before another write or reboot.

## The recovery rules that apply to everything

- **Never install a sibling model's image** to "fix" an unbootable miner — the
  classic brick.
- **Never bypass a refusal.** If the toolbox refuses (identity, signature, recovery
  or safety), the refusal text is the diagnosis; do not add override flags you found
  on a forum.
- **Keep your artifacts:** the install backup directory, the SD card you used, and
  the toolbox output. They are what makes an issue fixable.
- **Zero-risk is not a promise any software can make on hardware** — which is why
  the dry-run and the backup are never optional steps in our cards.

[Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; the
recovery paths are a funded engineering effort, not an afterthought.

*Front door: [INSTALL.md](INSTALL.md) · family cards: [S9](install/s9.md) ·
[S17](install/s17-family.md) · [S19](install/s19-family.md) ·
[T21/S21](install/t21-s21-family.md) · [not-yet](install/not-yet.md).*
