"""Describe the base-S21 mapping in a disposable nandsim guest.

The simulator's seventh extent is an unmapped guard. This read-only geometry
probe never projects board labels into /proc/mtd or calls a product writer.
"""
import json
import re
import uuid
from pathlib import Path

ERASE = 131072
# Registered six-row map in Toolbox amlogic_window_geometry.SIX_MTD_ROWS.
REGIONS = (("bootloader", 16), ("tpl", 64), ("stock_system", 400),
           ("stock_config", 40), ("overlay", 256), ("system", 1224),
           ("simulator-only-guard", 48))


def describe(boot_id, proc_mtd, sysfs):
    if str(uuid.UUID(boot_id)) != boot_id:
        raise ValueError("invalid guest boot identity")
    lines = proc_mtd.splitlines()
    if len(lines) != len(REGIONS) + 1 or lines[0].split() != ["dev:", "size", "erasesize", "name"]:
        raise ValueError("unexpected MTD table")
    mapping = []
    for index, ((role, blocks), line) in enumerate(zip(REGIONS, lines[1:])):
        name = f"NAND simulator partition {index}"
        expected = [f"mtd{index}:", f"{blocks * ERASE:08x}", f"{ERASE:08x}", f'"{name}"']
        if line.split(maxsplit=3) != expected:
            raise ValueError(f"missing simulator identity or incorrect extent for mtd{index}")
        values = sysfs[index]
        if (values["name"] != name or int(values["size"]) != blocks * ERASE
                or int(values["erasesize"]) != ERASE or int(values["writesize"]) != 2048
                or values["type"] != "nand" or values["dev"] != f"90:{2 * index}"):
            raise ValueError(f"sysfs differs from simulator geometry for mtd{index}")
        mapping.append({"kernel_mtd": index, "role_in_model": role, **values})
    if len({row["dev"] for row in mapping}) != len(mapping):
        raise ValueError("duplicate MTD device identity")
    return {"target": "am3-s21", "cut": "geometry-only", "guest_boot_id": boot_id,
            "proc_mtd": proc_mtd, "mapping": mapping, "medium": "nandsim",
            "product_write_observed": False, "restart_observed": False}


def collect():
    if "dcent.offline_nandsim=1" not in Path("/proc/cmdline").read_text().split():
        raise ValueError("dedicated guest kernel marker missing")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    receipt = Path("/run/dcent-nandsim-private-root")
    if receipt.read_text().splitlines() != ["schema=dcent-nandsim-private-root-v1", f"boot_id={boot_id}"]:
        raise ValueError("private guest identity missing")
    if not Path("/sys/module/nandsim").is_dir():
        raise ValueError("kernel simulator is absent")
    mtd = Path("/sys/class/mtd")
    expected = {f"mtd{i}" for i in range(len(REGIONS))}
    if {p.name for p in mtd.iterdir() if re.fullmatch(r"mtd\d+", p.name)} != expected:
        raise ValueError("unexpected kernel MTD devices")
    fields = ["name", "size", "erasesize", "writesize", "type", "dev"]
    sysfs = [{k: (mtd / f"mtd{i}" / k).read_text().strip() for k in fields} for i in range(len(REGIONS))]
    return describe(boot_id, Path("/proc/mtd").read_text(), sysfs)


if __name__ == "__main__":
    result = collect()
    print(json.dumps(result, sort_keys=True))
    print("OFFLINE_NANDSIM_GEOMETRY_PROOF_OK target=am3-s21 cut=geometry-only")
