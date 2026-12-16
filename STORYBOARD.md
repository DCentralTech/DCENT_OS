# DCENT_OS — Install video storyboards (text form)

**Three three-minute videos, one per top family: the S9 (the emulated-journey anchor), the
S17 family (SD and A/B sysupgrade public beta), and the S19 family (the multi-carrier card).**

These are shooting scripts: every row is one shot with its on-screen text and spoken
line, written so a person who has never opened a terminal can follow by pausing the
video. No jargon survives to on-screen text; where a technical word must appear
(board target, SSH), the line underneath defines it in six words or fewer. Timings
assume a calm, unhurried pace — total 3:00 per video, ~5 seconds of black between
acts.

**Universal rules for all three videos:**
- Every command shown on screen is also in the linked card, verbatim — the video
  never invents a step the docs don't have.
- The honest status of the family appears in the first 15 seconds AND the last 10.
- Hands, hardware and screen are always the same frame or a natural cut — the viewer
  should always know "is this my computer or the miner?"
- Example addresses use `203.0.113.50` (documentation-only) — never a real one.
- Every video ends on the same card: the front-door link, the recovery link, and the
  fund link.

---

## Video 1 — "Install DCENT_OS on your Antminer S9" (3:00)

**Family card:** [install/s9.md](install/s9.md) · **Honest status on screen:
"Base S9: installable today (public beta, emulated-journey certified anchor)."**

| # | Seconds | The viewer sees | On-screen text | The voiceover says (plain) |
|---|---|---|---|---|
| 1 | 0:00-0:12 | Slow push-in on a dusty S9 on a desk, fans idle. | **Antminer S9 + DCENT_OS — the 15-minute install** · d-central.tech | "This is an Antminer S9. Today it runs the factory firmware it shipped with. In fifteen minutes it can run DCENT_OS — free, open-source firmware with no mandatory fee. Here's the honest way to do it." |
| 2 | 0:12-0:24 | Title card over blurred bench photo. | **Base S9 only.** S9i / S9j / S9 SE / S9k are *different machines*. Check yours: `dcent identify` | "First, the one rule that keeps miners alive: this video is for the *base S9* only. The S9i, S9j, and friends look identical but need different software. The coverage table link below tells you which one you have." |
| 3 | 0:24-0:38 | Desk flat-lay, items appearing one by one as named. | **You need:** computer · Python 3.9+ · SD card 2 GB+ · card reader · Phillips screwdriver · 15 minutes | "Here's everything you need. A computer. Python — a free program runner. An SD card, two gigabytes or bigger. A screwdriver. Nothing else." |
| 4 | 0:38-0:58 | Screen recording: releases page, clicking the S9 item; then a terminal running the three verify commands. | **Download the S9 image — then VERIFY it** · 3 commands: VERIFY_A_RELEASE.md (link) | "Download the image whose name says exactly S9. Then — before anything touches hardware — run the three verification commands from the link. They prove the file is genuinely ours. A mismatch means stop." |
| 5 | 0:58-1:20 | Screen: SD card inserted; device name found; the dry-run command typing out. | **Try the plan first — nothing is written:** `dcent sdcard install --board-target am1-s9 --payload <your-release> --dry-run` | "We install the toolbox's helper, put the card in, and ask for a dry run. A dry run writes nothing — it shows you exactly what would happen. Read it. This is your yes-or-no moment." |
| 6 | 1:20-1:34 | Screen: the real write command; progress bar; verified line. | **Write the card:** same command + `--device /dev/sdX` · *check the device name twice* | "Happy? Run it for real, pointed at the card — and check that device name twice, because the wrong one erases a disk. The tool verifies its own write." |
| 7 | 1:34-1:52 | Hands: power switch off, cover screws, cover off; close-up of control board. | **Power OFF first.** The SD slot + the JP4 jumper live on the control board | "Now the miner. Power off, unplug, open the cover. This small board is the miner's computer. Two things live here: the card slot, and a tiny pin block called JP4." |
| 8 | 1:52-2:08 | Macro shot: jumper cap moving from pins 1-2 to 3-4; then card clicking in. | **JP4:** factory = pins 1-2 → SD boot = pins 3-4 · remember where it started! | "Move the little plastic cap from the first two pins to the last two — that tells the miner 'boot from card'. Take a phone photo of where it started. Then slide the card in until it clicks." |
| 9 | 2:08-2:26 | Cover on, power on; fans spin; router admin page refreshing; new device highlighted. | **Power on → fans, then quiet → watch your router** · 1-3 minutes | "Close up, power on. Fans first, then it settles quiet. One to three minutes later a new device appears in your router's list. That address is your miner." |
| 10 | 2:26-2:44 | Browser: DCENT_OS dashboard loading; adding a pool; hashrate rising. | **Dashboard: `http://<miner-ip>`** · add your pool — mines automatically once verified | "Open that address and the DCENT_OS dashboard appears. Add your pool, check your temperature and fan readings, and DCENT_OS starts mining automatically as soon as your pool is saved and the signed runtime verifies." |
| 11 | 2:44-2:56 | Hands: power off, card out, jumper back to pins 1-2, power on; stock interface back. | **Going back = 1 minute:** power off · remove card · JP4 back to pins 1-2 | "Changed your mind? Power off, pull the card, put the cap back where your photo says. Your factory firmware boots exactly as before — it was never touched." |
| 12 | 2:56-3:00 | End card. | **Full card + recovery: INSTALL.md links below** · [Fund the work](https://d-central.tech/fund/) — 0% fee, always | "The complete written card — and the just-in-case recovery page — are linked below. If this saved your S9, the fund link keeps the next model's guide coming." |

---

## Video 2 — "Install DCENT_OS on your S17 — SD card or A/B sysupgrade" (3:00)

**Family card:** [install/s17-family.md](install/s17-family.md) · **Honest status on
screen: "S17 family: installable today (public beta) on all 6 Zynq S17/T17 boards — start with SD or install via A/B sysupgrade."**

| # | Seconds | The viewer sees | On-screen text | The voiceover says (plain) |
|---|---|---|---|---|
| 1 | 0:00-0:14 | S17 on a bench next to a laptop; a hand holds up an SD card. | **Run DCENT_OS from SD — or install to NAND A/B** · S17 · S17 Pro · S17+ · S17e · T17 · T17e · T17+ | "This S17 is about to run DCENT_OS. You can boot it from an SD card without touching NAND, or install permanently to the A/B slot after the eFuse and backup checks." |
| 2 | 0:14-0:26 | Title card. | **Public beta on all 6 S17/T17 targets.** Start with SD or run `dcent install --dry-run` first | "One honest rule up front: check your exact board target first, and start with a dry-run or SD card before touching internal NAND." |
| 3 | 0:26-0:40 | Flat-lay of the checklist. | **You need:** the exact image for YOUR board · SD card 2 GB+ · screwdriver · 20 minutes | "You need your miner's *exact* image — the six S17-family boards each have their own, and swapping them is how miners get bricked — plus a card, a screwdriver, and twenty minutes." |
| 4 | 0:40-1:00 | Screen: `dcent identify` answering plain questions; releases page with the six names visible. | **Which one is mine?** `dcent identify` answers in plain questions | "Not sure which S17 you have? The identify command asks simple questions — fans, sticker, board — and names your machine. Download that exact name from the releases page." |
| 5 | 1:00-1:18 | Screen: the three verify commands; then the prepare command output with its report. | **Verify → prepare:** `dcent sdcard native prepare --board-target <yours> --image <image>` | "Verify the signature first — always. Then the prepare command checks the image for your exact board and lays out the card's contents. Wait for the green write-verify before you eject." |
| 6 | 1:18-1:40 | Hands: power off, cover off, control board visible; macro of the JP4-style header; guide text on a phone beside it. | **Power OFF.** Find the SD boot selector · reference: `dcent sdcard guide --model <model>` · **don't guess — match the guide** | "Power off and open up. On the common board there's a four-pin block near the biggest chip — factory position on the first two pins. The guide command prints the reference for your exact model. If what you see doesn't match the guide, stop and ask — don't guess." |
| 7 | 1:40-1:56 | Jumper moves; card in; cover on; power on; fans settle. | **Card in → power on** · the next owner of your miner: the card | "Cap to the SD position, card in, close up, power on. From this moment the card *is* the miner's system — treat it gently." |
| 8 | 1:56-2:16 | Router page; new device; browser opens dashboard; tour of the main panels. | **Dashboard: `http://<miner-ip>`** · add your pool — mines by default once configured | "Same rhythm as always: fans, a quiet minute or two, then the miner appears on your router. Open the dashboard, add your pool, and DCENT_OS starts mining automatically once verified." |
| 9 | 2:16-2:32 | Dashboard: Stop button pressed; screen shows clean shutdown. | **Quitting properly:** press **Stop**, wait for shutdown | "When you're done, press stop and let it shut down cleanly — don't just yank power. Ten seconds of patience keeps the card healthy." |
| 10 | 2:32-2:48 | Hands: power off, card out, jumper back to factory; power on; original interface. | **Rollback:** power off · card out · selector back to factory | "Rolling back from SD is straightforward: power off, card out, cap back where it started. Your original firmware was never touched — it just waited." |
| 11 | 2:48-3:00 | End card. | **Your board's exact card + recovery links below** · [Fund the work](https://d-central.tech/fund/) | "The written card for your exact board and the recovery page are linked below. Funding keeps the whole fleet moving forward." |

---

## Video 3 — "Which S19 do you have? The honest answer first" (3:00)

**Family card:** [install/s19-family.md](install/s19-family.md) · **Honest status on
screen: "S19 family: installable today (public beta) across Zynq, BeagleBone, Amlogic 6-MTD/7-MTD, CV1835, and 14 Zynq Hydro SKUs — uncaptured SKUs stay gated."**

| # | Seconds | The viewer sees | On-screen text | The voiceover says (plain) |
|---|---|---|---|---|
| 1 | 0:00-0:14 | Three different S9-era-to-S19 miners side by side; camera racks focus to an S19j Pro sticker. | **"S19" is many machines** · the sticker doesn't tell the whole truth | "These are all S19-family miners. They look alike, and the stickers nearly lie: under the lid they carry different small computers — and the install path follows the computer, not the sticker." |
| 2 | 0:14-0:26 | Title card. | **The honest status table** — Zynq · BeagleBone · Amlogic · CV1835 · Hydro · gated | "So before any how-to, this video is a which-one: the exact control board inside your S19, and the exact install rail built for it. No guessing, no 'close enough'." |
| 3 | 0:26-0:44 | Screen: `dcent identify` Q&A, then `dcent fingerprint` reading a live board. | **Two commands that know your machine:** `dcent identify` · `dcent fingerprint <miner-ip>` | "Two commands end the guessing. Identify asks you plain questions. Fingerprint reads the board straight from the running miner — that answer beats any sticker." |
| 4 | 0:44-1:06 | The family card's status table on screen, camera scrolling row by row; rows light up as named. | **Zynq & Hydro: SD or A/B** · **BeagleBone: SD** · **Amlogic: 6-MTD or 7-MTD UBIFS** · **CV1835: `/nvdata` p3 overlay** | "Zynq air and hydro boards boot from SD or install to A/B NAND. BeagleBone boots from SD. Amlogic uses host-driven 6-MTD or 7-MTD UBIFS depending on the live `/proc/mtd` layout, and CV1835 uses a reversible `/nvdata` overlay without touching `fip.bin` or `p1`." |
| 5 | 1:06-1:26 | Close-up of an S19j Pro with its cover off; three different control boards on the bench. | **"S19j Pro" = at least 5 boards** Xilinx · BeagleBone · Amlogic · CVitek · BCB100 | "Here's why S19j Pro gets its own minute: one sticker, at least five different control boards. Xilinx, BeagleBone, Amlogic, and CVitek are all installable in v0.11.0 using their own board-specific rails; third-party BCB100 remains honestly research-only." |
| 6 | 1:26-1:44 | Animated overlay: water-cooled miner and gated-SKU checklist. | **14 Zynq Hydro SKUs: Public Beta (SafeStop enforced)** · uncaptured BM1360 / placeholder SKUs stay gated | "Fourteen Zynq hydro models are installable with live coolant-flow SafeStop, while genuinely uncaptured silicon such as S19i, S19 Pro Hydro 120, and S19 Pro-A stay honestly gated until captured." |
| 7 | 1:44-2:04 | Screen: preflight running against an S19; PASS/WARN rows highlighted. | **The command that never lies:** `dcent preflight 203.0.113.50 --model <your-target>` | "Whatever you hold, preflight gives you your board's honest verdict in plain rows — computer, model, eFuse and partition safety checks. Always run `--dry-run` before `--yes`." |
| 8 | 2:04-2:24 | Screen: releases page bookmarked; coverage table regenerated, dates visible. | **Where every status lives:** the releases page · the generated coverage table | "The generated coverage table is built straight from the firmware's own source, so every row matches what the installer actually allows." |
| 9 | 2:24-2:40 | Bench shot: operator updating the card on screen, then closing the miner's cover. | **Do today:** identify → preflight → `--dry-run` → `--yes` | "So, today: run identify, run preflight, read your row, dry-run first, keep your backup, and install with the exact signed package for your board." |
| 10 | 2:40-2:50 | Recovery page on screen, then the issue tracker. | **Anything unexpected → RECOVERY.md · then the issue tracker** | "And if anything ever goes sideways mid-install, the recovery page has concrete steps and a clear stop-and-ask line. Use it — that's what it's for." |
| 11 | 2:50-3:00 | End card. | **INSTALL.md — the front door** · every family's card linked · [Fund the work](https://d-central.tech/fund/) | "The front door links every family's card — S9 through not-yet. If honesty this plain helps you decide, the fund link keeps it coming." |

---

## Production notes (all three videos)

- **Pause-friendly:** every command shot stays on screen at least 4 seconds; the
  linked card is the canonical text (say so in the description).
- **No jargon on screen:** SSH appears only as "remote login"; "board target"
  appears with the sub-line "the miner's exact computer model"; JP4 is always "the
  four-pin block".
- **Never show:** a real IP or wallet, an override flag, a jumper being guessed, a
  sibling image being written.
- **Caption files:** ship `.srt` with the on-screen text as the caption base.
- **Description box:** links to INSTALL.md, the family card, RECOVERY.md, the
  releases page, and https://d-central.tech/fund/ — in that order.

[Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; these
storyboards are free to film, remix and translate (GPL-3.0, like the docs they
mirror).
