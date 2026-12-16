# Nano 3S install and OTA rehearsal

The rehearsal consumes two verified bundles from the pinned Canaan SDK. It
loads the baseline full KDIMG into an ordinary temporary file, verifies all
15 installed regions, and applies the candidate AUP to the inactive slots in
both directions. It checks every modeled interruption before selector commit,
injects a corrupt readback in each updated component, and verifies that the
active firmware, SPL, both factory environment seeds, reserved RTT and user
data bytes survive staging unchanged.

```sh
python3 scripts/rehearse_nano3s_sdk_ota.py \
  --sdk /path/to/pinned-canaan-sdk \
  --baseline /path/to/baseline-lab-bundle \
  --candidate /path/to/changed-lab-bundle > rehearsal.json
```

At least one of U-Boot, Linux, rootfs or app must differ. The full-image and
OTA files must pass the SDK bundle verifier. For a host-only fixture, use two
synthetic lab bundles signed by the pinned SDK development key. Report fixture
results separately from building or testing the native image.

Add `--sdk-stream-check` to compile the pinned SDK's C verifier with the
native C compiler and OpenSSL development headers. The check streams both
verified AUP files in small chunks, then exercises a changed signature, a
changed app payload, and a truncated app payload. The C check runs without an
MTD sink. The regular-file rehearsal covers inactive-slot staging separately.

## Boot selection and recovery

Canaan verifies staged input before erasing an inactive partition. When every
component succeeds, its OTA path stores the slot selection in the environment.
A faulty boot leaves that selection in place. The rehearsal reports that
behavior next to a proposed one-attempt policy. Under that policy, a persisted
attempt marker precedes candidate boot. A reset before health confirmation
selects the previous tuple. Health can commit only the attempted slot. [Pinned Canaan OTA and boot rules](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/docs/CROSS-LAYER-RULES.md#miner-aup-ota)

The file model checks payload reads and writes. It represents selector changes
as atomic state transitions. When the running and candidate U-Boot payloads
differ, the trial report records refusal because SPL selects U-Boot before the
trial code could run. Shipping the one-attempt policy requires a trial-aware
bootloader, a redundant environment write protocol and slot-bound boot-health
evidence. Physical NAND timing, ECC, bad-block handling, CPU boot and the
A3197S remain outside this model.

## Reproduce the checks

```sh
python3 scripts/test_rehearse_nano3s_sdk_ota.py
DCENT_NANO3S_RISCV_CC=/path/to/riscv64-unknown-linux-gnu-gcc \
  python3 scripts/test_nano3s_status_qemu.py
```

The pinned Canaan host `mm_ota` and `ota_state` suites independently exercise
the actual C updater and its state machine with mocked I/O. Use their results
alongside the file-backed rehearsal to distinguish tested vendor behavior from
the proposed boot policy. [Canaan host test runner](https://github.com/Canaan-Creative/canaan_sdk_for_linux/blob/07fe73fae805007c8d84a268dfbbcb6ed669658f/test/scripts/host_tests.sh)

Run `scripts/test_nano3s_ota_readback.sh /path/to/pinned-canaan-sdk` to check
the patched updater and MTD reader against the Canaan host fixtures. The
fixtures cover successful-looking corrupt writes, logical reads around bad
blocks, short reads, and ECC results.

The QEMU user-mode test separately runs the compiled RISC-V status program
against a local fixture on the documented mining API, exercises each read-only
verb, and checks the truncated-response and write-command refusal paths.
Set `DCENT_NANO3S_ROOTFS` to the built Yocto rootfs to exercise its installed
binary and libc. This mode uses the T-Head QEMU CPU and fixture port 4028. Run
it in a private network namespace with loopback enabled.

When native `mkenvimage`, `fw_printenv` and `fw_setenv` are present, the
rehearsal test also sets all four slot keys in a single operation on two
regular environment files. Truncating the newest copy exercises recovery of
the prior tuple, recovery of the pending trial after a torn attempt marker and
selection of the previous slot after a torn health commit.
