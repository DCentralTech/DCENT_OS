#!/usr/bin/env bash
# make_virt_kernel5.sh — K1R2 phase-5 kernel: virt4 (ttyS naming +
# Hardware:Amlogic) + WATCHDOG support for the native serial NoPic cold-start
# gate ("requires an armed SoC watchdog before energizing hardware: failed to
# open /dev/watchdog"). The twin uses the QEMU-emulated Intel 6300ESB PCI
# watchdog (-device i6300esb -watchdog-action none — expiry only logs, no
# reboot storms when a refused daemon fails to disarm; DISCLOSED twin seam:
# a PCI card the real am3-s19k board does not carry, in place of the amlogic
# SoC watchdog). Output: scratch/Image-virt5. Incremental over the virt3/4
# build tree. Heavy build under the campaign heavy.lock.
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
SRC=/root/dcent-k1r-kernel-src
OUT=/root/dcent-k1r-virt3-build
JOBS=$(nproc)
LOG="$SCRATCH/virt5-kernel-build.log"

python3 "$SCRATCH/k1r2_cpuinfo_patch.py"   # idempotent (virt4 delta retained)
cd "$SRC"
mkdir -p "$OUT"

grep -q 'CONFIG_WATCHDOG_CORE=y' "$OUT/.config" 2>/dev/null || true
echo "== K1R2: config += watchdog (i6300esb) =="
cat >> "$OUT/.config" <<'EOF'
CONFIG_WATCHDOG=y
CONFIG_WATCHDOG_CORE=y
CONFIG_I6300ESB_WDT=y
EOF
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" olddefconfig >> "$LOG" 2>&1
grep -E '^CONFIG_(WATCHDOG_CORE|I6300ESB_WDT)=' "$OUT/.config"

echo "== K1R2: make -j$JOBS Image (heavy.lock, incremental) =="
exec 9>/root/.cache/dcent-beta/heavy.lock
flock 9
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" -j"$JOBS" Image >> "$LOG" 2>&1

file "$OUT/arch/arm64/boot/Image"
cp "$OUT/arch/arm64/boot/Image" "$SCRATCH/Image-virt5"
sha256sum "$SCRATCH/Image-virt5"
echo "== K1R2: done — scratch/Image-virt5 ready (virt4 + i6300esb watchdog) =="
