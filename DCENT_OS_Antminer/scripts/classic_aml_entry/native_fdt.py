# SPDX-License-Identifier: GPL-3.0-only
"""Pure FDT adapter and reservation model for the measured native AML loader.

The decoder consumes supplied integers. It performs no MMIO, board detection
or hardware admission. Its native body/literal authority is retained in
CLASSIC-S21-RSVMEM-EXACT-JOIN-v1.json; callers still bind exact source DTBs.
"""
from __future__ import annotations

import struct

PROFILE = "dcentos.aml-native-rsvmem-fdt/v1"
RENAMES = {
    "/reserved-memory/secmon_reserved": "/reserved-memory/linux,secmon",
    "/reserved-memory/secos@5300000": "/reserved-memory/linux,secos",
}
DEFAULT_RAMOOPS = (0x07400000, 0x07500000)
POOL_ALIGNMENT = 0x400000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def resident_nodes(original):
    """Rename only the two actual consumer mismatches; retain every property."""
    require(all(old in original and new not in original for old, new in RENAMES.items()),
            "native reservation source/destination names differ")
    require(original["/reserved-memory/secmon_reserved"]["compatible"] == b"shared-dma-pool\0"
            and original["/reserved-memory/secos@5300000"]["compatible"] == b"amlogic, aml_secos_memory\0",
            "native reservation driver compatible values differ")
    require(original["/reserved-memory"]["#address-cells"] == struct.pack(">I", 2)
            and original["/reserved-memory"]["#size-cells"] == struct.pack(">I", 2),
            "native reservation cell widths differ")
    # These exact donor nodes are leaves. Do not silently orphan descendants.
    require(not any(path.startswith(old + "/") for old in RENAMES for path in original),
            "unexpected reservation node descendants")
    changed = {RENAMES.get(path, path): dict(props) for path, props in original.items()}
    for path, props in original.items():
        require(changed[RENAMES.get(path, path)] == props, "reservation property changed")
    require(changed["/secmon"]["memory-region"] == changed["/reserved-memory/linux,secmon"]["phandle"],
            "secmon driver phandle binding differs")
    return changed


def serialize(nodes, reservations=()):
    """Serialize complete property bytes and explicit BE64 reserve records."""
    require("/" in nodes and all(isinstance(p, dict) for p in nodes.values()), "FDT nodes differ")
    strings, structure, offsets = bytearray(), bytearray(), {}
    for path, properties in nodes.items():
        require(path == "/" or path.startswith("/") and not path.endswith("/"), "invalid FDT path")
        if path != "/":
            require((path.rsplit("/", 1)[0] or "/") in nodes, "orphan FDT node")
        for name, value in properties.items():
            require(isinstance(name, str) and name and "\0" not in name and isinstance(value, bytes),
                    "invalid FDT property")
            if name not in offsets:
                offsets[name] = len(strings)
                strings.extend(name.encode("ascii") + b"\0")

    def emit(path):
        name = "" if path == "/" else path.rsplit("/", 1)[1]
        require("\0" not in name and len(path.split("/")) < 13, "invalid/deep FDT node")
        structure.extend(struct.pack(">I", 1) + name.encode("ascii") + b"\0")
        structure.extend(bytes(-len(structure) % 4))
        for name, value in nodes[path].items():
            structure.extend(struct.pack(">III", 3, len(value), offsets[name]) + value)
            structure.extend(bytes(-len(structure) % 4))
        for child in nodes:
            if child != "/" and (child.rsplit("/", 1)[0] or "/") == path:
                emit(child)
        structure.extend(struct.pack(">I", 2))

    emit("/")
    structure.extend(struct.pack(">I", 9))
    reserve = bytearray()
    for address, size in reservations:
        require(type(address) is int and type(size) is int and 0 < address < address + size <= 2**64,
                "invalid FDT reservation")
        reserve.extend(struct.pack(">QQ", address, size))
    reserve.extend(bytes(16))
    start = 40 + len(reserve)
    strings_at = start + len(structure)
    total = strings_at + len(strings)
    require(total <= 65536, "native FDT exceeds bounded reader")
    return struct.pack(">10I", 0xD00DFEED, total, start, strings_at, 40, 17, 16, 0,
                       len(strings), len(structure)) + reserve + structure + strings


def boot_fdt(original, bootargs, ram_start, ram_end, fdt_address=0x056a2000,
             dram_bytes=0x10000000, work_margin=0x5000):
    """Derive names, declared RAM and chosen data with the native work reserve."""
    nodes = resident_nodes(original)
    require("/chosen" not in nodes and nodes["/"]["#address-cells"] == struct.pack(">I", 2)
            and nodes["/"]["#size-cells"] == struct.pack(">I", 2),
            "native source chosen/address widths differ")
    require(isinstance(bootargs, bytes) and bootargs.endswith(b"\0")
            and b"\0" not in bootargs[:-1], "native bootargs differ")
    require(0 < fdt_address < ram_start - 64 < ram_end <= dram_bytes
            and work_margin >= 0x5000, "native FDT/initrd/DRAM work bounds differ")
    nodes["/memory"]["reg"] = struct.pack(">QQ", 0, dram_bytes)
    nodes["/chosen"] = {"bootargs": bootargs, "linux,initrd-start": struct.pack(">Q", ram_start),
                        "linux,initrd-end": struct.pack(">Q", ram_end)}
    # Reserve records have fixed width, so the size pass and final pass agree.
    initial = serialize(nodes, [(fdt_address, 1), (ram_start, ram_end - ram_start)])
    allocated = (len(initial) + work_margin + 4095) & ~4095
    require(fdt_address + allocated <= ram_start - 64, "native FDT workspace overlaps ramdisk header")
    return serialize(nodes, [(fdt_address, allocated), (ram_start, ram_end - ram_start)])


def reservation_ranges(size_word, bl31_base, bl32_base, dram_bytes=0x10000000):
    """Model the actual shared-dma-pool branch before payload loading.

    The native masks are retained exactly, and truncation, misalignment,
    zero/partial BL31, separate-pool overlap and out-of-DRAM spans are refused.
    No exact raw register tuple is required. A 3MiB BL31 and 4MiB BL31 both have
    a 4MiB effective pool, unlike the predecessor's exact 4MiB raw-value gate.
    """
    require(all(type(value) is int and 0 <= value <= 0xffffffff
                for value in (size_word, bl31_base, bl32_base, dram_bytes)),
            "reservation inputs must be u32 integers")
    bl31_bytes = (size_word >> 16) * 1024
    bl32_bytes = (size_word & 0xffff) * 1024
    require(bl31_bytes > 0 and bl31_base > 0, "active observed BL31 base/size required")
    require(bl31_base % POOL_ALIGNMENT == 0, "BL31 pool base alignment differs")
    require(not bl32_bytes or bl32_base > 0, "active BL32 size without base")
    contiguous = bool(bl32_bytes) and bl31_base + bl31_bytes == bl32_base
    raw_pool = bl31_bytes + (bl32_bytes if contiguous else 0)
    native_mask = 0x1fc00000 if contiguous else 0x0fc00000
    native_pool = (raw_pool + POOL_ALIGNMENT - 1) & native_mask
    require(native_pool == (raw_pool + POOL_ALIGNMENT - 1) // POOL_ALIGNMENT * POOL_ALIGNMENT,
            "native pool round/mask truncates")
    spans = {"secmon_pool": (bl31_base, bl31_base + native_pool)}
    if contiguous:
        # Actual native expression aligns the absolute end, not just size.
        end = bl31_base + bl31_bytes + bl32_bytes
        ramoops_base = (end + POOL_ALIGNMENT - 1) & 0xffc00000
        require(ramoops_base >= end, "native ramoops round wraps")
        spans["ramoops"] = (ramoops_base, ramoops_base + 0x100000)
    else:
        spans["ramoops"] = DEFAULT_RAMOOPS
        if bl32_bytes:
            require(bl32_base % 4096 == 0 and bl32_bytes % 4096 == 0,
                    "separate BL32 page alignment differs")
            spans["secos"] = (bl32_base, bl32_base + bl32_bytes)
    for index, (name, (begin, end)) in enumerate(spans.items()):
        require(0 < begin < end <= dram_bytes, "effective reservation outside declared DRAM: " + name)
        for other_name, (lo, hi) in list(spans.items())[:index]:
            require(end <= lo or hi <= begin, "effective reservations overlap: " + name + "/" + other_name)
    return {"profile": PROFILE, "raw_bl31_bytes": bl31_bytes, "raw_bl32_bytes": bl32_bytes,
            "contiguous_bl32": contiguous, "native_pool_bytes": native_pool, "spans": spans,
            "physical_registers_observed": False}


def require_disjoint_payloads(decoded, payloads, dram_bytes=0x10000000):
    """Check full load/work/probe ranges against actual effective reservations."""
    admitted = dict(decoded["spans"])
    for name, span in payloads.items():
        require(isinstance(span, (tuple, list)) and len(span) == 2
                and all(type(v) is int for v in span), "invalid payload span")
        begin, end = span
        require(0 < begin < end <= dram_bytes, "payload outside declared DRAM: " + name)
        for other_name, (lo, hi) in admitted.items():
            require(end <= lo or hi <= begin, "payload overlaps " + other_name + ": " + name)
        require(name not in admitted, "duplicate reserved/payload role")
        admitted[name] = (begin, end)
    return admitted
