#!/usr/bin/env bash
# make_virt_kernel.sh — K1 class-D unblock path A: build a FOREIGN virt-capable
# aarch64 kernel (kernel.org 5.4.242, arm64 defconfig + virt fragment) for the
# virtme-style route: capsule rootfs + capsule dcentrald UNMODIFIED, kernel
# disclosed-foreign ("kernel: virtme-foreign" tier label).
#
# Source tree: /root/dcent-i02-kernel-v4/linux-5.4.242 (kernel.org tarball,
# pin sha256 per scripts/build_am3_bb_recovery_kernel.py) — used READ-ONLY via
# an out-of-tree O= build (the i02 lane's tree stays pristine).
# Cross: aarch64-linux-gnu-gcc (apt gcc-aarch64-linux-gnu).
# Output: scratch/Image-virt (copied for run_aml.sh KERNEL=virt).
#
# Run inside WSL under the campaign heavy lock; bounded, logs to scratch/.
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
SRC=/root/dcent-i02-kernel-v4/linux-5.4.242
OUT=/root/dcent-k1-virt-build
JOBS=$(nproc)
LOG="$SCRATCH/virt-kernel-build.log"

cd "$SRC"
mkdir -p "$OUT"

echo "== K1: arm64 defconfig (out-of-tree O=$OUT) =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" defconfig >> "$LOG" 2>&1

echo "== K1: virt fragment (built-ins the twin needs; no modules for the cpio rootfs) =="
cat >> "$OUT/.config" <<'EOF'
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_VIRTIO=y
CONFIG_VIRTIO_MMIO=y
CONFIG_VIRTIO_PCI=y
CONFIG_VIRTIO_BLK=y
CONFIG_VIRTIO_NET=y
CONFIG_VIRTIO_CONSOLE=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_TMPFS=y
CONFIG_EXT4_FS=y
CONFIG_IKCONFIG=y
CONFIG_IKCONFIG_PROC=y
CONFIG_I2C_CHARDEV=y
CONFIG_GPIO_SYSFS=y
CONFIG_EEPROM_AT24=m
CONFIG_SENSORS_LM75=m
CONFIG_PANIC_TIMEOUT=5
EOF
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" olddefconfig >> "$LOG" 2>&1

echo "== K1: verify the load-bearing lines survived olddefconfig =="
grep -E '^CONFIG_(ARCH_VIRT|SERIAL_AMBA_PL011|SERIAL_AMBA_PL011_CONSOLE|VIRTIO_MMIO|VIRTIO_BLK|VIRTIO_NET|VIRTIO_CONSOLE|BLK_DEV_INITRD|DEVTMPFS_MOUNT)=' "$OUT/.config" || true

echo "== K1: make -j$JOBS Image =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" -j"$JOBS" Image >> "$LOG" 2>&1

file "$OUT/arch/arm64/boot/Image"
cp "$OUT/arch/arm64/boot/Image" "$SCRATCH/Image-virt"
sha256sum "$SCRATCH/Image-virt"
echo "== K1: done — scratch/Image-virt ready (KERNEL=virt run_aml.sh) =="
