#!/usr/bin/env bash
# run_aml.sh — K1 class-D capsule boot runner on qemu-system-aarch64 -M virt.
#
# Boots the REAL am3-s19k capsule kernel + uImage-stripped gzip-CPIO rootfs
# (as -initrd — the capsule's own rootfs contract is initrd-class, "uImage-
# wrapped gzip CPIO", so NO disk image is needed on this route) on the generic
# 'virt' machine (virtme-style: generic virtio platform instead of emulating
# the Amlogic A113D meson SoC). Timeout-bounded, never unbounded.
#
# Usage: run_aml.sh <attempt-name> <timeout-secs> [console-port]
#   console-port  TCP chardev for the console PL011 (default 46461).
#   Chain UART seam (virtio-serial vport0p1..3 placeholders) is wired only
#   when CHAIN_PORTS="17031,17032,17033" is exported (foreign-kernel runs).
# Kernel selection via KERNEL=env (default scratch/Image-aml = capsule kernel;
# KERNEL=virt for a foreign virt-capable kernel at scratch/Image-virt).
# APPEND_EXTRA env appends extra cmdline.
# Log -> scratch/boot-aml-<attempt-name>.log ; dtb dump -> scratch/virt.dtb
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
NAME="$1"; TMO="$2"; CONSOLE_PORT="${3:-46461}"
KERNEL_PATH="$SCRATCH/Image-aml"
[ "${KERNEL:-capsule}" = "virt" ] && KERNEL_PATH="$SCRATCH/Image-virt"
INITRD="$SCRATCH/root-aml.cpio.gz"

APPEND="console=ttyAMA0 rdinit=/init quiet${APPEND_EXTRA:+ $APPEND_EXTRA}"
LOG="$SCRATCH/boot-aml-$NAME.log"
: > "$LOG"

SERIALS=(-display none
  -chardev "socket,id=con0,host=127.0.0.1,port=$CONSOLE_PORT,server=on,wait=off,logfile=$SCRATCH/console-aml-$NAME.log"
  -serial chardev:con0)

EXTRA=()
if [ -n "${CHAIN_PORTS:-}" ]; then
  IFS=',' read -r P1 P2 P3 <<< "$CHAIN_PORTS"
  EXTRA+=(-device virtio-serial-pci,id=vser0
    -chardev "socket,id=ch1,host=127.0.0.1,port=$P1,server=on,wait=off" -device virtserialport,bus=vser0.0,chardev=ch1,name=chain0
    -chardev "socket,id=ch2,host=127.0.0.1,port=$P2,server=on,wait=off" -device virtserialport,bus=vser0.0,chardev=ch2,name=chain1
    -chardev "socket,id=ch3,host=127.0.0.1,port=$P3,server=on,wait=off" -device virtserialport,bus=vser0.0,chardev=ch3,name=chain2)
fi

echo "== K1: attempt $NAME kernel=$KERNEL_PATH timeout=${TMO}s ==" | tee -a "$LOG"
if [ -n "${DUMPDTB:-}" ]; then
  timeout --foreground "$TMO" qemu-system-aarch64 \
    -M virt -cpu cortex-a53 -m 1024 -smp 4 \
    -kernel "$KERNEL_PATH" -initrd "$INITRD" -append "$APPEND" \
    "${SERIALS[@]}" ${EXTRA[@]+"${EXTRA[@]}"} \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
    -machine "dumpdtb=$SCRATCH/virt-$NAME.dtb" \
    >> "$LOG" 2>&1 || true
fi
set +e
timeout --foreground "$TMO" qemu-system-aarch64 \
  -M virt -cpu cortex-a53 -m 1024 -smp 4 \
  -kernel "$KERNEL_PATH" \
  -initrd "$INITRD" \
  -append "$APPEND" \
  "${SERIALS[@]}" ${EXTRA[@]+"${EXTRA[@]}"} \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  >> "$LOG" 2>&1
RC=$?
set -e

echo "== K1: attempt $NAME exit=$RC log=$LOG console-log=$SCRATCH/console-aml-$NAME.log ==" | tee -a "$LOG"
exit "$RC"
