#!/usr/bin/env python3
"""prune_dtb.py — W9-F (wave 9, E-6): generic zynq capsule-DTB pruner.

Two family profiles, both reusing the PROVEN wave-3/8 recipes verbatim
(attributed per step); every step is tolerant-if-absent and REPORTS whether
it applied, so the per-SKU prep record carries the exact DTB delta.

am1 profile (i3 recipe, qemu/make_boot.sh, full-userspace proven on am1-s9):
  1. remove amba_pl (PL: UIO chains, fan-control, xps-gpio, xps-iic)
  2. remove fpga-full (fpga-region; no FPGA in QEMU)
  3. disable memory-controller@e000e000 (PL353 SMC/NAND unmodeled)
  4. disable devcfg@f8007000 (4.4 xdevcfg probe freezes without fabric —
     i3 attempt-2 evidence)
  5. drop aliases dangling into removed amba_pl

am2 profile (J3R s19 recipe, qemu/make_boot_s19.sh, proven through the
class-B r18/r19 march + W9-A r23/r24 T2 runs):
  1. disable devcfg@f8007000
  2. disable memory-controller@e000e000
  3. enable i2c@e0004000 (PS cadence i2c on the patched-QEMU model) @100kHz
  4. remove amba_pl/i2c@41600000 (axi-iic unmodeled)
  5. disable amba_pl PL UARTs uart@41011000/41021000/41031000 (keep 41001000
     — the patched QEMU board-wires serial_hd(2) there)
  6. retarget alias i2c0 axi-iic -> PS i2c@e0004000
  amba_pl itself is KEPT (chain UIO groups served by the patched-QEMU
  dcent.fpga-chain model — platform classification matches real hardware).

Usage: python3 prune_dtb.py <family am1|am2> <raw.dts> <out.dts> <report.json>
"""
import json
import re
import sys


def _node_span(lines, start):
    depth = 0
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0:
            return i
    return None


def _find_node(lines, label):
    for i, line in enumerate(lines):
        if re.match(r"^\s*" + re.escape(label) + r"\s*\{", line):
            return i
    return None


def remove_node(src, name):
    lines = src.split("\n")
    i = _find_node(lines, name)
    if i is None:
        return src, False
    end = _node_span(lines, i)
    if end is None:
        return src, False
    return "\n".join(lines[:i] + lines[end + 1:]), True


def set_status(src, label, status):
    lines = src.split("\n")
    i = _find_node(lines, label)
    if i is None:
        return src, "absent"
    end = _node_span(lines, i)
    for j in range(i + 1, end):
        if re.match(r"^\s*status\s*=", lines[j]):
            lines[j] = re.sub(r'status\s*=\s*"[^"]*"',
                              f'status = "{status}"', lines[j])
            return "\n".join(lines), "set"
    lines.insert(i + 1, '\t\t\tstatus = "%s";' % status)
    return "\n".join(lines), "inserted"


def enable_i2c(src):
    src, how = set_status(src, "i2c@e0004000", "okay")
    lines = src.split("\n")
    i = _find_node(lines, "i2c@e0004000")
    if i is not None:
        end = _node_span(lines, i)
        body = "\n".join(lines[i:end])
        if "clock-frequency" not in body:
            lines.insert(i + 1, "\t\t\tclock-frequency = <0x186a0>;")
            src = "\n".join(lines)
    return src, how


def drop_dangling_aliases(src):
    """Remove /aliases entries pointing into a removed /amba_pl."""
    return re.sub(r'\n\t\t([A-Za-z0-9_]+) = "/amba_pl/[^"]*";', "", src)


def retarget_i2c0(src):
    return src.replace('i2c0 = "/amba_pl/i2c@41600000";',
                       'i2c0 = "/amba/i2c@e0004000";')


def main():
    family, raw_path, out_path, report_path = sys.argv[1:5]
    src = open(raw_path).read()
    steps = {}

    if family == "am1":
        src, ok = remove_node(src, "amba_pl");        steps["remove_amba_pl"] = ok
        src, ok = remove_node(src, "fpga-full");      steps["remove_fpga_full"] = ok
        src, how = set_status(src, "memory-controller@e000e000", "disabled")
        steps["disable_pl353_smc"] = how
        src, how = set_status(src, "devcfg@f8007000", "disabled")
        steps["disable_devcfg"] = how
        n0 = len(re.findall(r'/amba_pl/', src))
        src = drop_dangling_aliases(src)
        steps["drop_dangling_aliases"] = n0 != len(re.findall(r'/amba_pl/', src))
    elif family == "am2":
        src, how = set_status(src, "devcfg@f8007000", "disabled")
        steps["disable_devcfg"] = how
        src, how = set_status(src, "memory-controller@e000e000", "disabled")
        steps["disable_pl353_smc"] = how
        src, how = enable_i2c(src);                   steps["enable_ps_i2c0"] = how
        src, ok = remove_node(src, "i2c@41600000");   steps["remove_axi_iic"] = ok
        for u in ("uart@41011000", "uart@41021000", "uart@41031000"):
            src, how = set_status(src, u, "disabled")
            steps[f"disable_{u}"] = how
        n0 = src.count('i2c0 = "/amba_pl/i2c@41600000";')
        src = retarget_i2c0(src)
        steps["retarget_i2c0_alias"] = n0 > 0
    else:
        raise SystemExit(f"unknown family {family}")

    open(out_path, "w").write(src)
    report = {"family": family, "steps": steps,
              "nodes_out": src.count("{"), "nodes_in":
              open(raw_path).read().count("{")}
    json.dump(report, open(report_path, "w"), indent=1)
    print(json.dumps(report))


if __name__ == "__main__":
    main()
