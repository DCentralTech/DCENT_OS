# DCENT_OS — Quick Start

**From “I just found this on GitHub” to “DCENT_OS is installed on my miner” in five steps.**
You need: a miner you own on your home network, a computer on the same network, and the
ability to paste one command at a time into a terminal. No soldering, no disassembly, no
knowledge of U-Boot required — every unfamiliar word is in the [glossary](GLOSSARY.md).

**0.11.0 support.** 46 Antminer S9–S21 board targets carry a published, signed public-beta image in `v0.11.0` (with 8 additional engine-enabled targets in `route designed` awaiting stock boot/Layer-B inputs), and DCENT_OS mines by default once you configure your pool and worker (with crash-cut telemetry surfaced transparently as an advisory). Check your exact control board in [`ANTMINER-COVERAGE.md`](ANTMINER-COVERAGE.md). See [Mining defaults and risk advisories](MINING-CONSENT.md), [Upgrading from 0.9 to 0.11](UPGRADE-0.9-TO-0.11.md), and the [S9 Heating Quickstart](HEATING-QUICKSTART.md).

Earlier Toolbox releases used the labels **Installable**, **Engine-beta** and **Management-only**. Those labels describe the capabilities reported by those releases. For the historical board inventory see [Antminer platforms](DCENT_OS_Antminer/docs/PLATFORMS.md).

The five steps below cover the **Antminer S9 first-install path**. Bitaxe/ESP32
owners: your path is shorter — [`DCENT_OS_ESP/README.md`](DCENT_OS_ESP/README.md).

---

## Step 1 — Check your computer (1 minute, nothing installed yet)

Install [DCENT_Toolbox](https://github.com/DCentralTech/DCENT_Toolbox), the companion tool
that does the installing (GPL-3.0, no fee). Until the PyPI package is published, install
from the repo:

```bash
git clone https://github.com/DCentralTech/DCENT_Toolbox.git
cd DCENT_Toolbox
pip install -e .
```

> Requires Python 3.9 or newer. Windows, macOS and Linux all work.

Then run the readiness check — it checks **your computer**, your miner's **model support**,
and whether the miner **answers** on your network, in plain language:

```bash
dcent preflight 203.0.113.50 --model am1-s9
```

*(replace the IP with your miner's — Step 2 finds it if you don't know. `am1-s9` is the
S9's board target; preflight accepts a model name too — `--model "S9"` — and, when a
name spans several control boards, it lists them and asks you to pick, because support
differs by control board. `dcent doctor`, next step, tells you the exact board target.)*

**What you'll see:** a short table of `PASS / FIX / WARN / INFO` rows. Each non-PASS row
tells you exactly what to do next, e.g.

```
FIX   python_version   This computer runs Python 3.8; DCENT_Toolbox needs 3.9 or newer.
                      → Install Python 3.9+ and re-install the toolbox inside it.
PASS  model_support    am1-s9 — an implemented product route installs DCENT_OS onto
                      this exact miner from its current firmware (public beta).
```

**If it goes wrong:**
- *“Nothing answered on 203.0.113.50”* → wrong IP or wrong subnet; go to Step 2.
- *“answered on web but NOT on SSH”* → stock firmware often ships SSH disabled; the
  toolbox's `dcent unlock` step (inside the install flow) enables it over the web
  interface.
- If preflight reports a historical tier, check the available route and evidence for the exact image before choosing media.

## Step 2 — Find your miner (2 minutes)

If you don't know your miner's IP address, scan your network from the same computer:

```bash
dcent scan --range 203.0.113.0/24
```

> Don't know your subnet? Run `ip a` (Linux/macOS) or `ipconfig` (Windows) and look for
> an address like `192.168.1.x` — scan that range.

**What you'll see:** a table of every miner answering on your network, with vendor and
firmware for each.

**If it goes wrong:** *“No miners found”* → check the miner is powered (fans spinning) and
that your computer is on the same network (guest Wi-Fi and VPNs are common culprits).

## Step 3 — Health-check the miner (2 minutes, read-only)

```bash
dcent doctor 203.0.113.50
```

**What you'll see:** a read-only report — vendor, firmware, control board, reachability —
and a *suggested next command* at the bottom. Nothing is changed on the miner.

**If it goes wrong:**
- *“could not read this miner over SSH”* → the password isn't one the toolbox knows
  (stock defaults include `root/root` and `miner/miner`), or SSH is disabled —
  `dcent password 203.0.113.50` tries the known defaults; `dcent unlock <ip> --plan`
  shows the plan that enables SSH over the web interface.

## Step 4 — Get the firmware image and verify it (5 minutes)

Grab the signed DCENT_OS release for your miner from the
[Releases page](https://github.com/DCentralTech/DCENT_OS/releases), then **verify it before
you flash** — three commands that turn the signed manifest into proof on your own machine:

→ [`DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md`](DCENT_OS_Antminer/tools/trust/docs/VERIFY_A_RELEASE.md)

You can also have the toolbox inspect the file locally (no device contact):

```bash
dcent package inspect dcentos-sysupgrade-am1-s9.tar
```

**If it goes wrong:** *“Package validation failed”* → the guidance printed under the error
says what to fix (usually: wrong file or truncated download — re-download and re-inspect
before any install).

## Step 5 — Install (plan first, then commit)

**5a. Dry-run — nothing is written.** The guided flow resolves your image, checks
compatibility against the generated matrix, and prints a plain-language plan:

```bash
dcent install 203.0.113.50 --image dcentos-sysupgrade-am1-s9.tar --dry-run
```

**5b. Commit.** Same command with `--yes` after you've read the plan. The install takes a
backup first and never touches your miner without the explicit gate:

```bash
dcent install 203.0.113.50 --image dcentos-sysupgrade-am1-s9.tar --yes
```

**What you'll see:** progress for upload → install → verify, ending in a proof-ladder
state. The one that matters: `upload_accepted` means *written, reboot pending* — power-cycle
the miner when the tool tells you to; it never reboots the unit for you.

**5c. Prove it's really mining:**

```bash
dcent verify-mining 203.0.113.50 --wait 180
```

**If it goes wrong:**
- *“No viable install plans”* → run `dcent install --list-routes --explain <ip>` to see
  every route and why each doesn't apply; or `dcent preflight <ip> --model <model>`.
- *SSH refused mid-flow* → the flow will point you at `dcent unlock <ip> --plan`.
- Anything else → [FAQ](FAQ.md) first, then open an issue with the doctor output.

---

## Going back

DCENT_OS keeps a path back: the toolbox's revert command restores the stock firmware from
the backup the install made (`dcent revert <ip> --plan` shows the plan first). The SD
trial-boot tier never touches the installed firmware at all — pull the card and you're back.

## Questions?

- [FAQ](FAQ.md) — the short answers
- [Glossary](GLOSSARY.md) — every term in plain language
- [`TESTING.md`](TESTING.md) — try DCENT_OS with zero hardware first
- [Fund the work](https://d-central.tech/fund/) — DCENT_OS is 0% fee by default; if it
  helps you, this keeps the lights on. Commercial use is always free.

*DCENT_OS and DCENT_Toolbox are GPL-3.0 open source by
[D-Central Technologies](https://d-central.tech/). Installing firmware is something you do
to hardware **you own** — start with the dry-run, keep the backup.*
