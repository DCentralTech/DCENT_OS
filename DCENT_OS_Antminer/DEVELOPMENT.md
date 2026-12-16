# Developing DCENT_OS

This is the orientation guide for developers working on DCENT_OS. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) first for the contribution workflow and the project's safety
rules; this document goes deeper on architecture and the build.

## The big picture

**Architecture navigation (decade-scale):** start at
[`docs/architecture/`](docs/architecture/README.md) — composition model, module map,
env-var surface, and the ranked offline backlog (ADR-0009..0012). Prefer that handbook
over forking another mining path or inventing a new `DCENT_AM2_*` flag.

This directory is the industrial Antminer member of the DCENT_OS family. It
replaces the firmware on supported Bitmain Antminer control boards. The
ESP32-S3 / Bitaxe-class member lives in `../dcentos-esp/`. The Antminer member
has three parts:

1. **`dcentrald`** — the Rust mining daemon. It talks to the hash boards and the power/thermal
   hardware, runs the Stratum client, and serves the API. This is the heart of the project.
2. **Buildroot Linux** (`br2_external_dcentos/`) — a minimal embedded Linux image that boots the
   miner and runs `dcentrald`.
3. **The dashboard** (`dashboard/`) — a local React/TypeScript web UI served off the miner.

A defining design choice: `dcentrald` reaches the FPGA through **UIO + `/dev/mem`**, with **no
proprietary kernel modules.** That decoupling from the kernel ABI is what lets one firmware
auto-detect the ASIC (via its ChipID) and drive supported/lab-validated hash boards in the
Zynq-era fleet.

## The `dcentrald` workspace

`dcentrald/` is a multi-crate Cargo workspace. The main crates:

| Crate | Responsibility |
| --- | --- |
| `dcentrald` | Daemon entry point, mining orchestration, config, runtime |
| `dcentrald-hal` | Hardware abstraction: UIO, I2C, GPIO, FPGA, PSU, serial, platform detection |
| `dcentrald-asic` | ASIC chip drivers (BM1387 / BM1397 / BM1398 / BM1362 / BM1368) + work/nonce codecs |
| `dcentrald-stratum` | Stratum V1 + V2 client, share validation, BIP320 version rolling, pool failover |
| `dcentrald-thermal` | PID fan control, thermal telemetry, emergency throttling |
| `dcentrald-autotuner` | Runtime frequency/voltage tuning with hard safety clamps |
| `dcentrald-api` / `-api-types` | REST + WebSocket API (axum) and its serializable types |
| `dcentrald-silicon-profiles` | Per-chip voltage/frequency envelopes and PVT limits |
| `dcentrald-common` | Shared types and helpers (e.g. wallet/worker masking) |

Some crates depend on Linux-only HAL code, so they build for the target rather than the host — see
testing notes below.

## Building

```bash
# Cross-compile the daemon for the miner's SoC:
cd dcentrald
cargo build --release --target armv7-unknown-linux-musleabihf   # Zynq (S9/S17/S19)
cargo build --release --target aarch64-unknown-linux-musl       # Amlogic (S19j Pro/S21)

# Build a production S9 image from the repository root. This requires the
# restricted manifest inputs, release keys, and digest-pinned builder described
# in docs/RC_BUILD_RUNBOOK.md:
cd ..
make release RELEASE_TARGET=s9

# Dashboard:
cd ../dashboard && npm install && npm run build
```

The cross-compile uses `rust-lld` (no external GCC cross-compiler needed for the Rust side); the
Docker image build handles the C toolchain for crates that need it.

### What builds from this repo, and what needs vendor artifacts

- **The `dcentrald` daemon builds cleanly from a fresh clone** with the `cargo build` commands above —
  that is the supported from-source build, and it is all most contributors need. (A bare `cargo build`
  from `dcentrald/` builds the daemon stack via the workspace's `default-members`; it does **not** build
  the optional `pic-recovery` tool — see below.)
- **The optional `pic-recovery` package is diagnostic-only.** It is excluded from the default workspace
  build and needs no vendor bitstream; build it explicitly with `cargo build -p pic-recovery`. Its only
  hardware command is exact S9 PIC16 one-byte inspection after platform-identity and daemon-exclusivity
  checks. `dspic-flash` exposes only an offline availability status. All software mutation routes remain
  disabled; physical ICSP is the deterministic controller-flash recovery path.
- **A full flashable firmware image** is different. DCENT_OS reuses some boot-critical, non-redistributable
  components from each miner's stock/BraiinsOS firmware (the SoC kernel, FPGA bitstream, FSBL/U-Boot). We
  cannot ship those binaries in an open-source repo, so the release capsule expects them to be supplied
  locally and hash-valid against `scripts/build_inputs.manifest`. Only the S9 production capsule is admitted
  today; direct packaging and `make dev` image generation are fail closed. If you
  just want to run DCENT_OS, **use the prebuilt, signed release images** rather than building one yourself.
  Producing your own S9 image means extracting those artifacts from firmware you are authorized to use and
  following `docs/RC_BUILD_RUNBOOK.md`.

## Testing

```bash
# Host-side Rust unit/integration tests (run from dcentrald/):
cargo test                 # pure + host-testable crates
cargo fmt --all --check
cargo clippy --all-targets

# Dashboard:
cd dashboard && npm run build && npx vitest run
```

Crates with Linux-specific HAL code are validated on the target / in CI rather than on a Windows
host. When you change a shared struct, grep for ALL its fixtures — including feature-gated ones
(`--features mock-pool`) and other crates' integration tests — so you don't miss a test that
the default `cargo check --tests` skips.

## Commit gates on the desk host

`make install-hooks` (from this directory) installs the tracked `scripts/git-hooks/pre-commit`
and `pre-push` into Git's effective hook directory — for linked worktrees that is the shared
common-dir hooks folder. The pre-commit hook resolves everything from
`git rev-parse --show-toplevel`, so the SAME hook file runs each checkout's own gate copy:
never patch a worktree path into a hook.

**Why the blocking tier usually runs as root.** The blocking battery asserts root-owned /
root-only-mode fixtures and drops privileges to prove unprivileged refusals; it was exercised
as root from the WSL era onward. As an unprivileged user ~13 suites fail for that reason alone.

**Root delegation (tracked since 2026-10-11).** When the committer is unprivileged and
`~/bin/dcent-gates-as-root` exists and is executable, the hook delegates the whole blocking
tier to that wrapper: it elevates only the gate run (`sudo -n`), reuses the developer's Rust
toolchain and cargo cache, and hands root-created files back afterwards. The hook exports
`DCENT_REPO` (the invoking checkout) and `DCENT_HEAVY_LOCK` so the wrapper can never gate a
different tree or take a foreign lock. Without the wrapper the hook still runs the tier
directly and prints a clear note that root-asserting suites will fail unprivileged — which
keeps root environments (CI, WSL-era) and wrapper-less machines working. The wrapper lives in
`~/bin` OUTSIDE the repository on purpose (the elevation path must not be writable by the repo
it guards); the tracked template with install instructions is
`scripts/git-hooks/dcent-gates-as-root.sh`:

```bash
install -m 0755 scripts/git-hooks/dcent-gates-as-root.sh ~/bin/dcent-gates-as-root
```

**Heavy lock scoping (per checkout, since 2026-10-11).** The battery, its signing fixtures and
the api compile-honesty `cargo check` serialize on a lock keyed on the checkout's absolute
path: `/tmp/dcent-heavy.<first 16 hex of sha256(checkout-root)>.lock`. Parallel lane worktrees
hold disjoint locks and certify concurrently; two commits racing inside ONE checkout still
exclude each other. Every consumer derives the identical path (pre-commit hook, the wrapper,
`scripts/test_l12_amlogic_install.sh`, `dcentrald/dcentrald-thermal/src/verify_liquid.py`).
Set `DCENT_HEAVY_LOCK` to pin a specific lock for diagnostics — the hook honors it and
exports it. A root-owned 0666 lock file is the compatible shape in sticky `/tmp`
(`fs.protected_regular=2`); either creation order inter-operates (root opens any owner's lock
via `CAP_FOWNER`). The desk-global `/tmp/dcent-heavy.lock` of the 2026-10-10 model is retired
for new runs and may be deleted once no old wrapper holds it.

**Desk-host integrator checklist** (things outside this repo):
1. Install the tracked hooks: `cd DCENT_OS_Antminer && make install-hooks` — this replaces the
   hand-patched `.git/hooks/pre-commit`; the local patch is obsolete and should be dropped.
2. Review and install the wrapper template (command above). The 2026-10-10 `~/bin` version
   still works (it ignores `DCENT_REPO`/`DCENT_HEAVY_LOCK` and locks the global path), so the
   update is not urgent — but until it is updated, root-delegated battery runs still serialize
   desk-wide on the old global lock.

### Bootstrapping a fresh lane worktree (held gate/test assets)

A worktree cut from git carries only tracked bytes, but part of the gate/test surface reads
gitignored assets that exist only in the canonical checkout
(`$DCENT_CANONICAL_CHECKOUT`; evidence: master-plan TASKS.md "Fresh-worktree caveat" and the
`lane-notes/{daemon-drift,e15-harvest}.md` journals). `scripts/bootstrap-lane-worktree.sh`
provisions exactly that set, idempotently and fail-closed:

```bash
# from the lane worktree (donor defaults to $DCENT_CANONICAL_CHECKOUT):
bash DCENT_OS_Antminer/scripts/bootstrap-lane-worktree.sh                 # provision (--fix default)
bash DCENT_OS_Antminer/scripts/bootstrap-lane-worktree.sh --check         # verify only (CI-able)
# or from anywhere, right after `git worktree add ... /path/to/lane-wt`:
bash DCENT_OS_Antminer/scripts/bootstrap-lane-worktree.sh /path/to/lane-wt        # provision it
bash DCENT_OS_Antminer/scripts/bootstrap-lane-worktree.sh --check /path/to/lane-wt # verify it
```

Classes it covers — (A) untracked workspace `Cargo.lock` files (dcent-pool's pins the
yanked-upstream `bip322 0.0.10`, so a fresh resolve fails without the lock); (B) the pinned
`toolchain-cache/u-boot-2026.04-mkimage/mkimage` (hardlink when possible so the gate's
tamper check guards the donor too; pin verified on both ends — a mismatched donor is refused,
never propagated); (C) the AM2 donor image `braiins-os_am2-s17_sd.img` as a REAL copy (never a
hardlink: read-write image tooling must not alias the canonical evidence; size+sha256 pinned);
(D) the 18 corpus fixtures behind the 12 known `dcentrald-common` fixture-absence test reads
(9 s9se + 3 s19k tests — the exact documented fresh-worktree residual set; content authority
stays with the tests' own pins); (E) dashboard dist assets — `DCENT_OS_Antminer/dashboard/dist`
is tracked in git (sanity-asserted only), while `projects/dcent-pool/dashboard/dist` is
gitignored and embedded by the pool bin at compile time (RustEmbed — the pool workspace does
not build without it; copied as a tree, rebuildable with `npm run build`).
Hash-pinned *build* inputs are a separate class: use `scripts/provision_build_inputs.sh`.

 interface (bash + `set -euo pipefail`): the helper takes an optional positional
`<worktree-path>` — so you can provision a freshly cut worktree from anywhere, e.g. right
after `git worktree add` — and an explicit `--fix` (the default mode) next to `--check`
(the two are mutually exclusive). Exit codes are machine-readable: `0` bootstrapped / no
gaps, `1` gaps remain (either found by `--check` or not cleared by `--fix`), `2` usage or
environment error. The script never touches the network (donor copies only; bip322 comes
from the copied lock + the local cargo cache, never a re-resolve). Hermetic regression
coverage: `scripts/test_bootstrap_lane_worktree.py` (12 checks — gap reporting, provisioning,
idempotency, donor-tamper refusal, usage errors, pin single-sourcing).


## Coding standards

- **Rust:** memory-safe, async (`tokio`). Log with `tracing` (never `println!`). No `unsafe` without
  a comment explaining why. Every hardware constant cites its source (live probe / datasheet / RE).
- **Hardware constants** must match verified probe data, not open-source docs (which contain errors).
- **Comments** are written for an outside contributor: explain *why*, avoid private jargon.
- **Attribution:** new source files carry the header
  `// SPDX-License-Identifier: GPL-3.0-or-later` + `// Copyright (c) D-Central Technologies — https://d-central.tech`.
- **Honesty:** user-facing surfaces never claim an untrue state (connected ≠ mining, scheduled ≠
  flashed, pool-target ≠ achieved difficulty).

## Safety architecture (do not regress)

DCENT_OS runs on hardware that controls real voltage and heat. Several guards are load-bearing —
they exist to prevent a class of physical damage and must not be weakened:

- **Fan-PWM home cap** — home/quiet profiles cap commanded fan PWM; the daemon cuts hash power
  before raising fan noise. Fan blast is reserved for measured thermal need.
- **EEPROM write-protection** — the HAL refuses writes to hash-board EEPROM I²C addresses
  (`0x50–0x57` on AM2). Reads still work; writes are denied to prevent board-identity corruption.
- **Thermal fail-safe** — when board temp sensors are unavailable, the controller falls back to the
  SoC die temperature rather than mis-triggering an emergency.
- **No shipped controller-recovery executor exists** — destructive protocol research remains behind a
  Cargo feature with no runtime consumer, while the optional package is diagnostic-only and excluded
  from default/release builds.
- **Voltage envelopes** are bounded by per-chip silicon profiles with hard clamps you can't exceed
  from config.

If a change touches voltage, thermal, fan, PIC/dsPIC, PSU, or chain/UART code, call it out in your
PR — it gets an extra review pass.

## Where to go deeper

- [`docs/DCENTRALD_ARCHITECTURE.md`](docs/DCENTRALD_ARCHITECTURE.md) — the full runtime/system design.
- [`docs/PLATFORMS.md`](docs/PLATFORMS.md) — per-model status and the universal-hash-board model.
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) — the `dcentrald.toml` reference.

---

*Built by the Mining Hackers at [D-Central Technologies](https://d-central.tech/).*
