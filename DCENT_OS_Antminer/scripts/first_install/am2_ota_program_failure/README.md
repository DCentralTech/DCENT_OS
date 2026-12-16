# AM2 OTA NAND program-failure fixture

Root reviewed one fresh ARM QEMU nandsim run as PASS: 353.744620 seconds,
four real proxy events with exits 0/0/0/1, and page 11264 program failure after
backing mutation. FPGA2 became FIT first 2048 bytes plus an erased tail across
2 MiB (SHA256 `4ce885748aa3679051a45469dbbaba4a7b99c53556e6933149035cd78d096ae7`).
Raw protected partitions, both environment copies (flags 1/0), and active UBI
kernel/rootfs contents remained unchanged; no real-MTD environment commit ran.
All four recorded FD9-presence flags were false with empty forwarded lists;
this is not independent child-identity proof.

The run used the current updater as an offline, nondeployed signed-fixture
transaction. Root review: `root-AM2-OTA-program-failure-actual-review-20261025.json`,
SHA256 `9baa4e063a14b3d869cab9a7173650a86928ee0b0b1b9d790b6b4f1d6e51c8a7`.
This is not power loss, physical/vendor-MTD, release or new-model qualification.
The earlier import and combined FD9-assertion failures remain retained.

## Inputs

Supply a complete readable prepared ARM OTA runtime explicitly. No private
guest path is an interface, and these assets are not a fresh-checkout runner.
The tree must contain only directories, regular files and symlinks, retaining
its signed package/matching trusted PEM, held kernel/rootfs/FIT, identity files,
matched helper/scripts, updater participants, ARM executable/DSO closure,
BusyBox, OpenSSL, UBI tools and `/usr/bin/fw_setenv -> fw_printenv` alias.

Require exact Debian `6.1.0-52-armmp` kernel/seven modules selected by
`prepare_am2_arm_guest.py`, `linux,dummy-virt`, and guest Python stdlib including
`base64`/`binascii`, `hashlib`, `json`, `struct`, `pathlib` and `subprocess`.
No `zlib` or guest cryptography is needed. Cloning needs no compiler or fresh
signing. Fresh preparation remains `prepare_am2_ota_guest.py` with donor,
kernel, rootfs, matched payload (or tools), host cryptography, toolbox Source
and its held firmware inputs.

## Clone, overlay, pack and boot

Use the reviewed private-device/private-network/read-only-host environment;
never invoke init or guard on the host. Set `AM2_PREPARED`, `AM2_KERNEL` (kernel
extraction prefix), `AM2_FIXTURE` (this directory), `AM2_QEMU`, and a nonexistent
absolute `AM2_WORK` disjoint from inputs. Any normal refresh must precede the
fault overlay: later refresh restores the positive init.

```sh
set -euo pipefail
set -o noclobber
umask 077
mkdir "$AM2_WORK"
cp -a --no-preserve=ownership "$AM2_PREPARED" "$AM2_WORK/guest"
install -m 0755 "$AM2_FIXTURE/init.sh" "$AM2_WORK/guest/init"
install -m 0644 "$AM2_FIXTURE/guard.py" \
    "$AM2_WORK/guest/i01/am2_ota_program_failure_guard.py"
```

Generate `guest/i01/program-failure-inputs.json` with exactly
`{"schema":"AM2-OTA-program-failure-inputs/v1","files":{...}}`.
Each key below has exactly `{path,sha256}` for the complete intended regular
file. Resolve aliases inside the guest tree, reject escape, and retain virtual
alias paths for execution. No private receipt is consumed by the guest.

| Key | Guest path |
| --- | --- |
| helper | `/usr/libexec/dcentos/am2-nand-window` |
| updater | `/i01/sysupgrade` |
| participant | `/usr/libexec/dcentos/am2-native-ota.sh` |
| ota_tool | `/usr/libexec/dcentos/am2_ota_boot.py` |
| package | `/i01/native-ota.tar` |
| fit | `/i01/am2-fabric.itb` |
| fw_setenv | `/usr/bin/fw_setenv` |
| fw_printenv | `/usr/bin/fw_printenv` |

The retained research recipe
`/tmp/compose_AM2_program_failure_guest_v2_SOURCE_20261025.py` takes explicit
`--template`, `--guest`, `--init` and `--guard` under its reviewed Root build
profile. It demonstrates resolution/checks and only three overlays: init,
guard and filled manifest. It is a reference, not a portable product runner.
After these overlays, pack directly without another refresh or recopy:

```sh
( cd "$AM2_WORK/guest" && find . -print0 | LC_ALL=C sort -z | \
    cpio --null -o --format=newc --owner=0:0 | gzip -n -1 ) \
    > "$AM2_WORK/guest.cpio.gz"
"$AM2_QEMU" -accel tcg -machine virt -cpu cortex-a15 -smp 2 -m 1024 \
    -display none -serial stdio -monitor none -nic none -no-reboot \
    -kernel "$AM2_KERNEL/boot/vmlinuz-6.1.0-52-armmp" \
    -initrd "$AM2_WORK/guest.cpio.gz" \
    -append 'console=ttyAMA0 rdinit=/init dcent_i01_guest=native-ota-program-failure panic=-1'
```

The illustrative QEMU argv exposes no host MTD/block device/shared filesystem.
Use the reviewed retained runtime controller for isolation, bounded logs,
child CPU/RSS, semantic checks and limits: CPU 900 seconds, wall 1080 seconds,
address space 4 GiB. Do not use the smaller ECC-only budget.

## Verdict and boundaries

This explicit fault profile loads only `weakpages=11264:0` and seeds FPGA1
alone. Production installers, the positive OTA recipe and generic no-fault
`guest_nand.py` remain unchanged. One accepted premise, one accepted pass and
`DCENT_ARM_GUEST_EXIT=0` must occur in order; duplicate, partial, missing or
refusal frames cannot qualify. A producer Boolean/footer alone is insufficient:
check actual package admission, helper/updater errors, kernel event, partial
bytes and preserved state. FD9 is a transient package input; preserve it when
present and record truthful Boolean/list fields. Diagnostics are failure-only.

Preservation covers full raw mtd0/1/2/4/5/6/9, all 512 KiB of environment, both
CRC-valid copies with each copy's own complete map/flags and old slot1 selectors,
and full active UBI kernel/rootfs logical contents. Whole writable mtd7 or
rootfs_data immutability is not asserted. Inactive UBI may already change;
FPGA2 is partial and invalid. No environment commit, boot switch, observer,
rollback, success custody, mining or endurance claim follows.

[Support D-Central's open-source mining work](https://d-central.tech/fund/)
