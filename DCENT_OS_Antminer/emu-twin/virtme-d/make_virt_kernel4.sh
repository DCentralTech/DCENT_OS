#!/usr/bin/env bash
# make_virt_kernel4.sh — K1R2 phase-4 kernel: the SAME private tree copy and
# config as Image-virt3 (K1R) plus ONE more donor-parity line:
#   arm64 /proc/cpuinfo "Hardware : Amlogic" (vendor machine-desc line the
#   vnish donor kernel prints; s19k_validate_cpuinfo requires exactly one).
# Output: scratch/Image-virt4. Incremental over the virt3 build tree (the
# tree is already built; only cpuinfo.c recompiles + relink).
# Heavy build under the campaign heavy.lock.
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
SRC=/root/dcent-k1r-kernel-src
OUT=/root/dcent-k1r-virt3-build
JOBS=$(nproc)
LOG="$SCRATCH/virt4-kernel-build.log"

python3 "$SCRATCH/k1r2_cpuinfo_patch.py"
grep -n 'Hardware' "$SRC/arch/arm64/kernel/cpuinfo.c" | head -3

cd "$SRC"
mkdir -p "$OUT"

echo "== K1R2: config unchanged from virt3 (olddefconfig) =="
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" olddefconfig >> "$LOG" 2>&1

echo "== K1R2: make -j$JOBS Image (heavy.lock, incremental) =="
exec 9>/root/.cache/dcent-beta/heavy.lock
flock 9
make ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- O="$OUT" -j"$JOBS" Image >> "$LOG" 2>&1

file "$OUT/arch/arm64/boot/Image"
cp "$OUT/arch/arm64/boot/Image" "$SCRATCH/Image-virt4"
sha256sum "$SCRATCH/Image-virt4"
echo "== K1R2: done — scratch/Image-virt4 ready (ttyS naming + Hardware:Amlogic) =="
