#!/usr/bin/env bash
# make_virt_kernel2.sh — K1R class-D admission-march kernel rebuild.
#
# Same source tree + cross toolchain as K1's make_virt_kernel.sh (kernel.org
# 5.4.242, out-of-tree O= build from the cached i02 tarball, READ-ONLY source),
# with the class-D platform built-ins the admission march needs:
#   SERIAL_MESON (+ARCH_MESON to satisfy the Kconfig) — real meson_uart driver
#     (driver name "meson_uart") for the ttyS1-3 kernel/driver join.
#   GPIO_MOCKUP — gpiochip at fixed base 437 (cmdline gpio_mockup_ranges).
#   PWM + PWM_SYSFS + PWM_BRCMSTB — pwmchip0 2-ch sysfs PWM (shadow-state
#     readback; see wave8/k1r-classd-march.md §1.4).
#   I2C_CADENCE — for the patched-QEMU cadence-i2c adapters (i2c-0/i2c-1).
#   DEBUG_FS — gpio-mockup pull/edge control.
# Output: scratch/Image-virt2 (never overwrites K1's Image-virt).
# Run inside WSL under the campaign heavy lock; bounded, logs to scratch/.
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
SRC=/root/dcent-i02-kernel-v4/linux-5.4.242
OUT=/root/dcent-k1r-virt-build
JOBS=$(nproc)
LOG="$SCRATCH/virt2-kernel-build.log"

cd "$SRC"
mkdir -p "$OUT"

echo "== K1R: arm64 defconfig (out-of-tree O=$OUT) =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" defconfig >> "$LOG" 2>&1

echo "== K1R: class-D admission fragment =="
cat >> "$OUT/.config" <<'EOF'
# --- K1's original virt fragment (kept identical) ---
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
# --- K1R admission-march additions ---
CONFIG_ARCH_MESON=y
CONFIG_SERIAL_MESON=y
CONFIG_GPIO_MOCKUP=y
CONFIG_PWM=y
CONFIG_PWM_SYSFS=y
CONFIG_PWM_BRCMSTB=y
CONFIG_I2C=y
CONFIG_I2C_CADENCE=y
CONFIG_DEBUG_FS=y
EOF
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" olddefconfig >> "$LOG" 2>&1

echo "== K1R: verify the load-bearing lines survived olddefconfig =="
grep -E '^CONFIG_(ARCH_MESON|SERIAL_MESON|GPIO_MOCKUP|PWM|PWM_SYSFS|PWM_BRCMSTB|I2C_CADENCE|DEBUG_FS|DEVTMPFS_MOUNT|SERIAL_AMBA_PL011_CONSOLE|VIRTIO_CONSOLE)=' "$OUT/.config" || true

echo "== K1R: make -j$JOBS Image =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" -j"$JOBS" Image >> "$LOG" 2>&1

file "$OUT/arch/arm64/boot/Image"
cp "$OUT/arch/arm64/boot/Image" "$SCRATCH/Image-virt2"
sha256sum "$SCRATCH/Image-virt2"
echo "== K1R: done — scratch/Image-virt2 ready =="
