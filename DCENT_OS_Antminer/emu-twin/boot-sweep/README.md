# boot-sweep — DCENT_OS Exact Signed-Artifact QEMU Qualification (WP-40 / W9-F)

Offline class-S QEMU qualification harness for DCENT_OS release artifacts.
Produces one fresh, independently verifiable `QUALIFICATION.json` per declared
`(board_target, starting_firmware, route_kind, sha256)` tuple, reconciled
against `CHANNELS.json` and consumed by `check_release_gates.py --rg 15`.

## Honesty & Evidence Scope

- Simulation evidence is **class S (modeled only)**. It never certifies
  physical cold boot, physical revert, electrical SafeOff, or Beta promotion
  (WP-50 / WP-51 own physical capstones).
- No safety overrides (`DCENT_ALLOW_DEGRADED_FW`, disabled thermal supervision,
  modified guest ELFs) can earn qualification.
- Direct-kernel boots bypass donor U-Boot and FPGA `loadb`; OMAP recovery-only
  runs (`SD storage unavailable`) and Amlogic carrier-kernel boots explicitly
  record unreached stages and never masquerade as full passes.

## Candidate Inventory (`$ML/WP-40/INPUTS.json`)

Freeze `$ML/WP-40/INPUTS.json` (`schema: "dcentos-wp40-inputs/v1"`) from WP-32 /
WP-33 / WP-33s outputs before starting the sweep. Every tuple row pins:

- `source_commit` (freeze commit `F`) and `rc` (e.g. `v0.11.0-rc.1`)
- `board_target`, `starting_firmware`, `route_kind`, `channel`
- `artifact_path`, `artifact_kind` (`sysupgrade-tar`, `native-sd-image`,
  `bb-sd-image`, `aml-tar`), `sha256`, `size`, and detached `sig_path`
- `expected_daemon_sha256`, `rss_budget_kib` (positive integer, KiB), `adapter`
- `dcent_image`, `hashes`, and optional `model_sha256` / `expected_stages`

## Signature & Custody Layers

1. **Trust root**: `DCENT_OS_Antminer/scripts/release_key_registry.json`
   (production `signing_hex = 131d0f08...`, RK-BETA-1 under D1).
2. **Detached artifact signature**: verified via `openssl pkeyutl -verify -rawin`
   on a private `0400` staged copy before extraction or launch.
3. **Inner sysupgrade tar**: verified via `scripts/verify_sysupgrade_signature.sh`
   (pre-extraction archive admission, `MANIFEST.json`, `MANIFEST.sig`, and
   fatal `SHA256SUMS` verification in `prepare_sku.sh`).
4. **SD images**: FAT p1 files are extracted using byte offsets and `mtools`
   (`mcopy`/`mdir` with `$SD@@$P1_START` — zero host loop devices, no `loop11`).
   Power-of-2 padded copies are re-checked for exact candidate prefix SHA-256
   and zero-filled padding tail.

## Live Guest Observation & Memory Budgets

Every passing qualification captures in **one live daemon process lifetime**:

- Real init boot completion (bare `# ` prompts never pass)
- Board target (`/etc/dcentos/board_target`) and daemon-originated log lines
- Live PID (`> 1`) and `/proc/<pid>/stat` `start_ticks` identical before and
  after probing (preventing PID reuse or post-crash passes)
- `/proc/<pid>/exe` SHA-256 matching `expected_daemon_sha256`
- Guest loopback `GET http://127.0.0.1:8080/api/status` returning HTTP `200`
  with a real `dcentrald` JSON status payload
- Positive numeric `/proc/<pid>/status` `VmRSS` samples (unit: **KiB**;
  `VmHWM` retained alongside) satisfying `max(VmRSS) <= rss_budget_kib`
- Clean shutdown and zero emulator exit code (forced timeouts invalidate any
  earlier favorable markers)

## Route Adapters

| Adapter | Entry Point | Scope / Notes |
|---|---|---|
| `zynq-boot-sweep` | `boot-sweep/boot_session.py` | Zynq tar & SD qualification, offline (`-nic none`), ephemeral ports, host QEMU lock |
| `am2-sd-mode` | `qemu/boot_sd_mode.sh --qualify` | AM2 3-partition SD geometry/prefix + required guest evidence + propagated QEMU rc |
| `s9-journey` | `qemu/run_s9_journey.sh` | WP-23 candidate-bound S9 mining trace (`RG-16`), rebuilt SD carrier labeled `twin_rebuilt_sd_fixture` |
| `am2-phase-a` | `qemu/phase_a_run.py` + `harness/build_phase_a_evidence.py` | BM1362 safety interlocks using offline `qemu-patched/profiles/wp40-bm1362-observation.patch` (0 EEPROM writes `0x50..0x57` + framed `fw=0x86` refusal + 0 voltage enable) |
| `bbb-omap` | `qemu/boot_bbb_release.py` | BB OMAP offline carrier + separate U-Boot sandbox receipt; recovery-only (`SD storage unavailable`) stays `RECOVERY-ONLY` |
| `aml-a53` | `qemu/aml/aml_session.py` | Cortex-A53 no-NIC (`-nic none`) boot/release mode; records carrier vs candidate kernel digests and `/tmp` staged route scope |

## Output Paths, Retries & Offline Execution

- Per-attempt artifacts land in `$ML/WP-40/<rc>/<tuple-id>/<attempt>/` with
  `QUALIFICATION.json`, `SOURCE.sha256`, and relative raw logs.
- Before any retry, the previous current `QUALIFICATION.json` / `result.json`
  is invalidated; old attempt directories remain retained for diagnosis.
- All QEMU launches run offline (`-nic none` where applicable) and serialize
  under `/tmp/dcent-qemu-arm.lock` (shared with WP-41).

## Release Qualification & Independent RG-15 Verification

```bash
# Run WP-40 exact signed-artifact qualification campaign:
python3 -I DCENT_OS_Antminer/emu-twin/boot-sweep/sweep.py \
  --release-inputs "$ML/WP-40/INPUTS.json" \
  --channels "$ML/CHANNELS.json" \
  --trusted-pubkey "$DROP1_PEM" \
  --out "$ML/WP-40"

# Independently verify RG-15 against CHANNELS.json:
python3 -I DCENT_OS_Antminer/scripts/check_release_gates.py \
  --rg 15 --channels "$ML/CHANNELS.json" --receipts "$ML/WP-40"
```

## Historical Drop-1 Sweep Invocation

The historical Drop-1 inventory workflow remains available for diagnostic
comparison (not release qualification):

```bash
python3 inventory.py
python3 sweep.py am1-s9 am2-s19 ...
```

Support DCENT_OS open development: <https://d-central.tech/fund/>
