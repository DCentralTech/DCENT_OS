#!/usr/bin/env bash
# build_dtb_classd.sh — K1R: build the class-D virt DTB.
#
# 1. Dump QEMU's own generated 'virt' DTB for THIS machine shape
#    (cpu/mem/smp must match run_aml2.sh — the DTB encodes them).
# 2. Decompile, inject the class-D platform nodes (all disclosed seams):
#      serial@ffd24000 / serial@ffd23000 / serial@ff804000  (donor chain
#        UART addresses; compatible amlogic,meson-uart; IRQ SPIs 200-202 =
#        the numbers the patched-QEMU wiring uses; 24 MHz fixed clock)
#      aliases serial1/serial2/serial3 -> those nodes (ttyS1/2/3 by
#        of_alias_get_id, the 5.4 meson driver's line rule)
#      i2c@0b000000 (bus 0, EMPTY) + i2c@0b001000 (bus 1, management)
#        cdns,i2c-r1p10, IRQ SPIs 210/211, 100 kHz
#      pwm@0b002000 brcm,bcm7038-pwm + 5 MHz fixed clock (pwmchip0; the
#        MMIO is unmodeled — kernel shadow-state readback satisfies the
#        S37 write/readback contract; no electrical PWM exists)
# 3. Recompile -> scratch/virt-classd.dtb
# Run in WSL (qemu-system-aarch64 + dtc). LIGHT (no guest boots).
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
QEMU_BIN=${QEMU_BIN:-qemu-system-aarch64}
RAW="$SCRATCH/virt-classd-raw.dtb"
DTS="$SCRATCH/virt-classd.dts"
DTB="$SCRATCH/virt-classd.dtb"

echo "== K1R: dump QEMU's generated virt DTB (5 s bounded, -S) =="
timeout 5 "$QEMU_BIN" -M virt,dumpdtb="$RAW" -cpu cortex-a53 -m 1024 -smp 4 \
    -display none -S >/dev/null 2>&1 || true
[ -s "$RAW" ] || { echo "FATAL: dumpdtb produced nothing"; exit 1; }
ls -la "$RAW"

dtc -I dtb -O dts -o "$DTS" "$RAW" 2>/dev/null

python3 - "$DTS" <<'EOF'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
t = p.read_text()

# --- aliases: serial1/2/3 -> the chain UART root nodes (create the node
# if the generated DTB has none — QEMU 6.2 virt emits no aliases) ---
aliases_add = (
    "\taliases {\n"
    "\t\tserial1 = &serial1;\n"
    "\t\tserial2 = &serial2;\n"
    "\t\tserial3 = &serial3;\n"
    "\t};\n\n"
)
import re as _re
anchor = _re.search(r"aliases \{", t)
if anchor:
    block_end = t.index("}", anchor.start())
    t = t[:block_end] + (
        "\t\tserial1 = &serial1;\n"
        "\t\tserial2 = &serial2;\n"
        "\t\tserial3 = &serial3;\n"
    ) + t[block_end:]
else:
    # insert after the root's properties (before the first root subnode —
    # dtc requires properties before subnodes)
    first_sub = _re.search(r"\n\t[a-zA-Z][a-zA-Z0-9,@_-]* \{", t)
    assert first_sub, "no root subnode found to anchor aliases before"
    pos = first_sub.start() + 1
    t = t[:pos] + aliases_add + t[pos:]

NODES = '''
\t/* K1R class-D twin additions (wave8/k1r-classd-march.md §2) —
\t * donor chain-UART addresses, meson_uart driver; IRQ SPIs match the
\t * patched-QEMU wiring (200/201/202). */
\tserial1: serial@ffd24000 {
\t\tcompatible = "amlogic,meson-uart";
\t\treg = <0x00 0xffd24000 0x00 0x18>;
\t\tinterrupts = <0x00 0x6e 0x04>;
\t\tclocks = <&k1r_xtal>;
\t\tstatus = "okay";
\t};

\tserial2: serial@ffd23000 {
\t\tcompatible = "amlogic,meson-uart";
\t\treg = <0x00 0xffd23000 0x00 0x18>;
\t\tinterrupts = <0x00 0x6f 0x04>;
\t\tclocks = <&k1r_xtal>;
\t\tstatus = "okay";
\t};

\tserial3: serial@ff804000 {
\t\tcompatible = "amlogic,meson-uart";
\t\treg = <0x00 0xff804000 0x00 0x18>;
\t\tinterrupts = <0x00 0x70 0x04>;
\t\tclocks = <&k1r_xtal>;
\t\tstatus = "okay";
\t};

\t/* Management I2C pair: bus 0 EMPTY (protected spawn), bus 1 populated
\t * by the patched-QEMU slaves (EEPROMs/LM75/APW). */
\ti2c@0b000000 {
\t\tcompatible = "cdns,i2c-r1p10";
\t\treg = <0x00 0x0b000000 0x00 0x1000>;
\t\tinterrupts = <0x00 0x64 0x04>;
\t\tclocks = <&k1r_xtal>;
\t\tclock-frequency = <0x000186a0>;
\t\t#address-cells = <0x01>;
\t\t#size-cells = <0x00>;
\t\tstatus = "okay";
\t};

\ti2c@0b001000 {
\t\tcompatible = "cdns,i2c-r1p10";
\t\treg = <0x00 0x0b001000 0x00 0x1000>;
\t\tinterrupts = <0x00 0x65 0x04>;
\t\tclocks = <&k1r_xtal>;
\t\tclock-frequency = <0x000186a0>;
\t\t#address-cells = <0x01>;
\t\t#size-cells = <0x00>;
\t\tstatus = "okay";

\t\t/* Hashboard EEPROMs (the daemon's energize gate reads the KERNEL
\t\t * at24 sysfs eeprom file 1-00xx/eeprom; the native identity path
\t\t * re-reads the same slaves via raw I2C_RDWR). */
\t\teeprom@50 {
\t\t\tcompatible = "atmel,24c02";
\t\t\treg = <0x50>;
\t\t\tpagesize = <0x10>;
\t\t};
\t\teeprom@51 {
\t\t\tcompatible = "atmel,24c02";
\t\t\treg = <0x51>;
\t\t\tpagesize = <0x10>;
\t\t};
\t\teeprom@52 {
\t\t\tcompatible = "atmel,24c02";
\t\t\treg = <0x52>;
\t\t\tpagesize = <0x10>;
\t\t};
\t};

\t/* Fan PWM: kernel-side pwmchip0 (the REAL amlogic driver on unmodeled
\t * MMIO — writes fire-and-forget, sysfs readback = kernel shadow state). */
\tpwm@0b002000 {
\t\tcompatible = "amlogic,meson-gxbb-pwm";
\t\treg = <0x00 0x0b002000 0x00 0x1000>;
\t\tclocks = <&k1r_xtal &k1r_xtal>;
\t\tclock-names = "clkin0", "clkin1";
\t\t#pwm-cells = <0x03>;
\t\tstatus = "okay";
\t};

\t/* The pwm-meson clock mux resolves parents BY NAME (gxbb: "xtal",
\t * "hdmi_pll", "fclk_div4", "fclk_div3"); a fixed-clock's NAME is its
\t * node name. REG_MISC=0 selects parent 0 = xtal (24 MHz). */
\tk1r_xtal: xtal {
\t\tcompatible = "fixed-clock";
\t\t#clock-cells = <0x00>;
\t\tclock-frequency = <0x016e3600>;
\t};
'''

# Insert before the final closing brace of the root node: use the last
# "};" at column 0 (dtc emits root children at one tab, root close at col 0).
last = t.rindex("\n};")
t = t[:last] + NODES + t[last:]

p.write_text(t)
print("nodes injected")
EOF

dtc -I dts -O dtb -o "$DTB" "$DTS" 2>&1 | grep -v Warning || true
ls -la "$DTB"
echo "== K1R: DTB ready: $DTB =="
