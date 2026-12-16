#!/usr/bin/env bash
# make_virt_kernel3.sh — K1R phase-3 kernel: PRIVATE COPY of the cached
# kernel.org 5.4.242 tree with a ONE-LINE donor-parity patch:
#   AML_UART_DEV_NAME "ttyAML" -> "ttyS"
# The mainline 5.4 meson driver names its ports ttyAML; the vnish donor
# kernel (the capsule's real kernel) names them ttyS1-3 — the daemon's
# chain-UART contract (config validation + /sys/class/tty names) requires
# the donor naming. The i02 lane tree stays pristine; the copy lives at
# /root/dcent-k1r-kernel-src. Everything else identical to virt2.
# Output: scratch/Image-virt3. Heavy build under the campaign heavy.lock
# (this script BLOCKS on the lock — meant to run after in-flight builds).
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
ORIG=/root/dcent-i02-kernel-v4/linux-5.4.242
SRC=/root/dcent-k1r-kernel-src
OUT=/root/dcent-k1r-virt3-build
JOBS=$(nproc)
LOG="$SCRATCH/virt3-kernel-build.log"

if [ ! -d "$SRC/drivers" ]; then
  echo "== K1R: one-time private copy of the 5.4.242 tree =="
  cp -a "$ORIG" "$SRC"
fi

if ! grep -q '"ttyS"' "$SRC/drivers/tty/serial/meson_uart.c"; then
  echo "== K1R: applying the one-line donor-parity patch (ttyAML -> ttyS) =="
  sed -i 's/#define AML_UART_DEV_NAME\t\t"ttyAML"/#define AML_UART_DEV_NAME\t\t"ttyS"/' \
    "$SRC/drivers/tty/serial/meson_uart.c"
  grep -n 'AML_UART_DEV_NAME' "$SRC/drivers/tty/serial/meson_uart.c" | head -2
fi

cd "$SRC"
mkdir -p "$OUT"

echo "== K1R: arm64 defconfig (out-of-tree O=$OUT) =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" defconfig >> "$LOG" 2>&1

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
CONFIG_EEPROM_AT24=y
CONFIG_SENSORS_LM75=m
CONFIG_PANIC_TIMEOUT=5
CONFIG_ARCH_MESON=y
CONFIG_SERIAL_MESON=y
CONFIG_GPIO_MOCKUP=y
CONFIG_PWM=y
CONFIG_PWM_SYSFS=y
CONFIG_PWM_MESON=y
CONFIG_I2C=y
CONFIG_I2C_CADENCE=y
CONFIG_DEBUG_FS=y
EOF
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" olddefconfig >> "$LOG" 2>&1

grep -E '^CONFIG_(SERIAL_MESON|GPIO_MOCKUP|PWM_BRCMSTB|I2C_CADENCE)=' "$OUT/.config" || true

echo "== K1R: make -j$JOBS Image (heavy.lock) =="
exec 9>/root/.cache/dcent-beta/heavy.lock
flock 9
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" -j"$JOBS" Image >> "$LOG" 2>&1

file "$OUT/arch/arm64/boot/Image"
cp "$OUT/arch/arm64/boot/Image" "$SCRATCH/Image-virt3"
sha256sum "$SCRATCH/Image-virt3"
echo "== K1R: done — scratch/Image-virt3 ready (donor tty naming) =="
