#!/usr/bin/env bash
# build_qemu_classd.sh — K1R: build the class-D patched QEMU (aarch64) in an
# OWN copy — /root/dcent-k1r-qemu — from the pinned qemu-6.2.0 tarball (same
# sha256 as the F1 provenance mirror) + models copied READ-ONLY from
# emu-twin/qemu-patched/ + the fresh K1R models mirrored in
# virtme-d/qemu-src-mirror/. The J3R/M1 tree /root/qemu-dcent is never
# touched. Heavy build under the campaign heavy.lock (this script BLOCKS on
# the lock — it is meant to run after any in-flight kernel build).
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
MIRROR="$VD_DIR/qemu-src-mirror"
QMIRROR='DCENT_OS_Antminer/emu-twin/qemu-patched'
ROOT=/root/dcent-k1r-qemu
SRC="$ROOT/src"
BUILD="$ROOT/build"
TARBALL=/root/qemu-dcent/tarballs/qemu-6.2.0.tar.xz
LOG="$VD_DIR/scratch/qemu-classd-build.log"

mkdir -p "$ROOT"

if [ ! -d "$SRC/hw" ]; then
  echo "== K1R: extracting the pinned qemu-6.2.0 tarball into $SRC =="
  mkdir -p "$SRC"
  tar -xf "$TARBALL" -C "$SRC" --strip-components=1
fi

echo "== K1R: staging model sources =="
cp "$QMIRROR/upstream/cadence_i2c.c"      "$SRC/hw/i2c/cadence_i2c.c"
# K1R2: at24c_identity now comes from THIS mirror (fixed romfile-load bug —
# the provenance-mirror copy stores the glib buffer POINTER into the image
# array; see qemu-src-mirror/models/at24c_identity.c header).
cp "$MIRROR/models/at24c_identity.c"      "$SRC/hw/i2c/at24c_identity.c"
cp "$MIRROR/models/dcent_apw12_pmbus.c"   "$SRC/hw/i2c/dcent_apw12_pmbus.c"
cp "$MIRROR/models/meson_uart.c"          "$SRC/hw/char/meson_uart.c"
cp "$MIRROR/board/virt_classd_wiring.c"   "$SRC/hw/arm/virt_classd_wiring.c"
for f in hw/i2c/cadence_i2c.c hw/i2c/at24c_identity.c hw/i2c/dcent_apw12_pmbus.c hw/char/meson_uart.c hw/arm/virt_classd_wiring.c; do
  [ -s "$SRC/$f" ] || { echo "FATAL copy $f"; exit 1; }
done

python3 - "$SRC" <<'EOF'
import sys
from pathlib import Path
src = Path(sys.argv[1])

def patch(path, old, new):
    p = src / path
    t = p.read_text()
    if new in t:
        print(f"already: {path}")
        return
    assert old in t, f"anchor missing in {path}: {old[:70]!r}"
    p.write_text(t.replace(old, new, 1))
    print(f"patched: {path}")

# --- build plumbing for the four new units ---
patch("hw/char/meson.build",
      "softmmu_ss.add(when: 'CONFIG_PL011', if_true: files('pl011.c'))\n",
      "softmmu_ss.add(when: 'CONFIG_PL011', if_true: files('pl011.c'))\n"
      "softmmu_ss.add(when: 'CONFIG_PL011', if_true: files('meson_uart.c'))\n")
patch("hw/i2c/meson.build",
      "softmmu_ss.add_all(when: 'CONFIG_I2C', if_true: i2c_ss)\n",
      "softmmu_ss.add_all(when: 'CONFIG_I2C', if_true: i2c_ss)\n"
      "softmmu_ss.add(when: 'CONFIG_I2C', if_true: files('cadence_i2c.c'))\n"
      "softmmu_ss.add(when: 'CONFIG_I2C', if_true: files('at24c_identity.c'))\n"
      "softmmu_ss.add(when: 'CONFIG_I2C', if_true: files('dcent_apw12_pmbus.c'))\n")
patch("hw/arm/meson.build",
      "arm_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('virt.c'))\n",
      "arm_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('virt.c'))\n"
      "arm_ss.add(when: 'CONFIG_ARM_VIRT', if_true: files('virt_classd_wiring.c'))\n")
patch("hw/arm/Kconfig",
      "    select PL011 # UART\n",
      "    select PL011 # UART\n    select I2C\n    select TMP105\n")

# --- the one-line virt.c hook (before the bootinfo/arm_load_kernel tail) ---
patch("hw/arm/virt.c",
      "    vms->bootinfo.ram_size = machine->ram_size;\n",
      "    /* DCENT emu-twin (K1R wave 8): class-D surfaces — Meson chain\n"
      "     * UARTs (chardev-gated) + Cadence I2C adapters + bus-1 slaves.\n"
      "     * Every seam disclosed in wave8/k1r-classd-march.md §2. */\n"
      "    dcent_classd_wire(vms);\n"
      "    vms->bootinfo.ram_size = machine->ram_size;\n")
patch("hw/arm/virt.c",
      "static void create_gic(VirtMachineState *vms, MemoryRegion *mem)\n",
      "/* DCENT emu-twin class-D wiring (virt_classd_wiring.c, K1R). */\n"
      "void dcent_classd_wire(VirtMachineState *vms);\n\n"
      "static void create_gic(VirtMachineState *vms, MemoryRegion *mem)\n")
EOF

echo "== K1R: configure aarch64-softmmu =="
mkdir -p "$BUILD"
cd "$BUILD"
../src/configure --target-list=aarch64-softmmu --disable-docs \
  --prefix="$ROOT/install" >> "$LOG" 2>&1

echo "== K1R: ninja (under heavy.lock; polled via log) =="
exec 9>/root/.cache/dcent-beta/heavy.lock
flock 9
ninja -j"$(nproc)" >> "$LOG" 2>&1

"$ROOT/install/bin/qemu-system-aarch64" --version || true
ls -la "$BUILD/qemu-system-aarch64" 2>/dev/null || \
  ls -la "$BUILD"/build/qemu-system-aarch64 2>/dev/null || true
echo "== K1R: qemu-classd build done =="
