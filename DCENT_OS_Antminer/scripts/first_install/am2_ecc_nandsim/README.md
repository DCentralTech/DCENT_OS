# AM2 deterministic NAND ECC regression

Run this fixture as an ordinary Linux user from a checkout:

```sh
python3 scripts/first_install/run_am2_ecc_nandsim.py \
  --donor /path/to/readable-arm-target \
  --kernel /path/to/debian-armmp-extraction \
  --work /path/to/new-work \
  --arm-cc /usr/bin/arm-linux-gnueabihf-gcc \
  --qemu /usr/bin/qemu-system-arm \
  --cpio /usr/bin/cpio
```

The default mode is `--ecc-mode uncorrectable`, preserving the existing command.
Use `--ecc-mode correctable` to exercise a one-bit error that the kernel restores.
Each invocation selects one mode and requires a fresh `--work` directory; use
different work paths for the two modes. Only that mode's seeder and init are
staged. There is no implicit both-mode run.

Both modes default to first and last pages in separate fresh VMs after one build.
`--page first` or `--page last` selects one case. `--checkout DIR` selects the
checkout containing `scripts/first_install/am2_nand_window.c`; it defaults to
this script's repository. Use that option when reviewing a staged candidate.

The donor must be a recursively readable ARM root tree with the shell, Python 3
standard library and ordinary mount/insmod/poweroff utilities used by `init.sh`.
It must contain no device nodes, sockets or FIFOs. Ownership is not preserved
when copying; `cpio --owner=0:0` supplies virtual guest-root ownership. A Root
private donor needs an accessible copy; the runner never skips unreadable files.
No SquashFS image, OTA package, signing key or session receipt is required.

The kernel prefix must contain `boot/vmlinuz-6.1.0-52-armmp` and
`lib/modules/6.1.0-52-armmp/kernel/drivers/mtd/nand/raw/nandsim.ko` from Debian
`linux-image-6.1.0-52-armmp` version `6.1.180-1`. Exact known hashes are enforced;
other kernels fail with an explicit unsupported-profile error.

All three executables are compiled as static ARM EABI5 hard-float binaries.
The current helper comes from the checkout. The pre-fix control is a frozen
test-only `.c.inc` snapshot, not an ordinary standalone source target. Its
generated wrapper checks ARM, dummy-virt, the exact kernel/RAM identity and only
`read dual10 fpga1 /run/ecc/baseline.capture` before entering the old main.
It admits only the four literal first/last RAM profiles for `ecc-negative` and
`ecc-correctable`. Each seeder separately checks fresh unmasked simulator
identity before mutation. The old seeder, init, snapshot and strict host verifier
remain unchanged; correctable mode has distinct sources, schemas and markers.

Uncorrectable success requires a genuine two-bit ECC premise, the old helper's
successful corrupted 2 MiB capture and failed-counter rise, and the current
helper's exact ECC refusal, zero-byte capture and another failed-counter rise.
Correctable success requires a genuine one-bit premise and restored all-AA
2 MiB captures from both helpers, both successful captured-state outputs, no
stderr, a corrected-counter rise for each helper, and failed counters always
zero. The host independently derives the expected all-AA SHA and checks the
strict counter chain. Prefixes and schemas differ, so one mode cannot pass by
ignoring the other mode's records.
The guest checks whole capture bytes, modes and metadata; the host independently
checks the expected whole SHA and strict process/protocol/counter evidence.

QEMU uses TCG, virt/cortex-a15, 2 CPUs and 1 GiB. It receives only kernel/initramfs
files: no host device, disk, filesystem share or network backend. The runner
performs no host insmod, mknod or MTD operations, needs no root or nested user
namespace, and never executes an ARM fixture directly on the host. External
private-device/network containment can additionally constrain the host process.

Each VM has CPU 300/wall 360 seconds and AS 4 GiB. Fresh work and logs are retained
on failure, with per-child CPU/RSS measurements and `RESULT.json`. This proves
the selected Debian simulator boundary, not physical NAND, a vendor MTD ABI,
model admission or an installed firmware boot. It installs nothing and adds no
automatic CI job.

[Support D-Central's open-source mining work](https://d-central.tech/fund/)
