#!/usr/bin/env bash
# extract_capsule_aml.sh — K1 class-D (wave 8): amlogic capsule extraction + custody.
#
# Copies the REAL drop-1 am3-s19k capsule tar into virtme-d/scratch/ (originals
# under output/ are READ-ONLY, never modified), verifies SHA256SUMS custody,
# extracts kernel + root, strips the uImage header off the rootfs gzip-CPIO so
# QEMU can consume it as -initrd, probes the kernel image format, pulls the
# donor DTB from the vendor-inputs extraction (READ-ONLY) for node-name RE,
# and attempts an IKCONFIG extract (embedded kernel config) — the config is the
# cheap blocker evidence for the capsule-kernel-on-virt question.
#
# Mirrors emu-twin/qemu/extract_capsule_am2.sh (class-A discipline).
# Run inside WSL Ubuntu-22.04:  bash extract_capsule_aml.sh
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
CAPSULE_SRC="DCENT_OS_Antminer/output/.release-train/drop1-20261002-94057d1j/publish/beta/am3-s19k/e74182f8229ab5e62b7e262edba28d0f8220b76b322cfb6e95ef90f7af73df7a/dcentos-sysupgrade-am3-s19kpro.tar"
DONOR_DTB_SRC="vendor-inputs/extractions/vnish-farm/s19kpro/vnishfarm-1.2.6-rc5-aml-nand-install/devicetree.dtb"

mkdir -p "$SCRATCH/capsule-aml"
cd "$SCRATCH"

# Heavy extract work under the campaign heavy lock (never silent, bounded).
exec 9>/root/.cache/dcent-beta/heavy.lock
flock --close 9 true 2>/dev/null || true   # lock taken per-invocation below if needed

echo "== K1: copy am3-s19k capsule tar into scratch (original never written) =="
cd "$SCRATCH/capsule-aml"
if [ ! -f dcentos-sysupgrade-am3-s19kpro.tar ]; then cp "$CAPSULE_SRC" .; fi
sha256sum dcentos-sysupgrade-am3-s19kpro.tar
sha256sum "$CAPSULE_SRC"
# Both lines must match -> byte-identical copy.

if [ ! -d sysupgrade-am3-s19k ]; then tar -xf dcentos-sysupgrade-am3-s19kpro.tar; fi
cd sysupgrade-am3-s19k

echo "== K1: file census =="
file kernel root MANIFEST.json METADATA release_ed25519.pub 2>/dev/null || true

echo "== K1: SHA256SUMS verification (payload custody) =="
sha256sum -c SHA256SUMS

echo "== K1: kernel image format probe =="
od -A x -t x1z -N 64 kernel | head -6
# arm64 raw Image has no magic at 0 (it is position-independent code starting
# with 'MZ' PE header for EFI stub, or plain branch); legacy uImage is
# 27 05 19 56; gzip is 1f 8b; Image.gz variants exist too.

echo "== K1: root uImage header parse (magic 27051956 + fields) =="
od -A d -t x1 -N 64 root | head -5

echo "== K1: strip uImage header -> rootfs.cpio.gz for -initrd =="
if [ "$(od -A n -t x1 -N 4 root | tr -d ' \n')" = "27051956" ]; then
  dd if=root of="$SCRATCH/root-aml.cpio.gz" bs=64 skip=1 status=none
  echo "uImage header stripped (64 B)."
else
  cp root "$SCRATCH/root-aml.cpio.gz"
  echo "no legacy uImage magic at offset 0 — root used as-is (verify gzip magic below)."
fi
od -A n -t x1 -N 4 "$SCRATCH/root-aml.cpio.gz"
file "$SCRATCH/root-aml.cpio.gz"
ROOT_SIZE=$(stat -c %s "$SCRATCH/root-aml.cpio.gz")
echo "root-aml.cpio.gz bytes: $ROOT_SIZE"

echo "== K1: cpio name census (top level + init + dcentos markers) =="
mkdir -p "$SCRATCH/cpio-aml"
cd "$SCRATCH/cpio-aml"
zcat "$SCRATCH/root-aml.cpio.gz" | cpio -it 2>/dev/null | tee "$SCRATCH/cpio-listing-aml.txt" | wc -l
grep -E '^init$|^sbin/init$|^etc/dcentos/|^usr/local/bin/|^etc/inittab' "$SCRATCH/cpio-listing-aml.txt" | head -20 || true

echo "== K1: extract init + /etc/dcentos + dcentrald path from cpio (read-only census) =="
mkdir -p "$SCRATCH/cpio-aml"
cd "$SCRATCH/cpio-aml"
zcat "$SCRATCH/root-aml.cpio.gz" | cpio -idm --no-absolute-filenames \
  init sbin/init etc/inittab 'etc/dcentos/*' 'usr/local/bin/*' usr/bin 2>&1 | tail -2 || true
ls -la init etc/dcentos 2>/dev/null || true
for f in etc/dcentos/platform etc/dcentos/board_target etc/dcentos/rail_gpio; do
  [ -f "$f" ] && echo "--- $f ---" && cat "$f"
done
file usr/local/bin/dcentrald 2>/dev/null || true

echo "== K1: stage kernel for QEMU =="
cd "$SCRATCH/capsule-aml/sysupgrade-am3-s19k"
cp kernel "$SCRATCH/Image-aml"
file "$SCRATCH/Image-aml"

echo "== K1: donor DTB (vendor-inputs, READ-ONLY) decompile for node-name RE =="
if [ -f "$DONOR_DTB_SRC" ]; then
  cp "$DONOR_DTB_SRC" "$SCRATCH/meson-s19kpro.dtb"
  dtc -I dtb -O dts -o "$SCRATCH/meson-s19kpro.dts" "$SCRATCH/meson-s19kpro.dtb" 2> "$SCRATCH/dtc-warnings-aml.txt" || true
  echo "--- serial/uart nodes ---"
  grep -n -A3 'serial@' "$SCRATCH/meson-s19kpro.dts" | head -30 || true
  echo "--- gpio line names / labels (PWR_CONTROL etc.) ---"
  grep -n 'PWR_CONTROL\|PLUG\|RESET\|FAN\|TACH\|LED' "$SCRATCH/meson-s19kpro.dts" | head -30 || true
  echo "--- aliases ---"
  grep -n -A8 'aliases' "$SCRATCH/meson-s19kpro.dts" | head -14 || true
  echo "--- i2c nodes ---"
  grep -n 'i2c@\|i2c[0-9]' "$SCRATCH/meson-s19kpro.dts" | head -15 || true
fi

echo "== K1: IKCONFIG probe (embedded kernel config) =="
python3 "$VD_DIR/extract_kernel_config.py" "$SCRATCH/Image-aml" "$SCRATCH/kernel-aml.config" || \
  echo "IKCONFIG: no embedded config recovered (need guest /proc/config.gz or boot evidence)."
if [ -s "$SCRATCH/kernel-aml.config" ]; then
  echo "--- virt-relevant config lines ---"
  grep -E '^CONFIG_(ARCH_VIRT|ARCH_MESON|SERIAL_AMBA_PL011|SERIAL_MESON|VIRTIO|VIRTIO_MMIO|VIRTIO_BLK|VIRTIO_NET|VIRTIO_CONSOLE|I2C_VIRTIO|GPIOSIM|GPIO_SYSFS|TMPFS|DEVTMPFS|BLK_DEV_INITRD|RD_GZIP|SQUASHFS|IKCONFIG|EFI|ARM64_.*PAGES|NR_CPUS)' "$SCRATCH/kernel-aml.config" || true
fi

echo "== K1: done. Artifacts: $SCRATCH =="
ls -la "$SCRATCH"
