"""Current S19j/X19 SD boot composition from exact retained source bytes.

The .139 FIT describes Linux4.4.92, but its admitted zImage contains the actual
Linux4.4.0-xilinx banner. Historical S17 kernel/FDT pins remain separate.
No device, signing key, NAND environment or hardware recipe is accessed here.
"""
from __future__ import annotations

import hashlib
import lzma
import struct
import zlib

import extract_am2_s17_kernel as donor_parser
import prepare_am2_s19j_sd_boot as fabric
from lib.am2_ota_boot import fit_from_raw

TARGET = "am2-s19j"
SOURCE_FIT_PIN = (2_920_448, "b2bf659de0fcb33ec7541bf5a62201d2e95bc52e8e1c497ab9229d7cf350b253")
KERNEL_PIN = (2_828_328, "5661c5bbcc26b18a5add74101e5b52754f6a6c43674f3adfdecb1ab2ac390956")
DTB_PIN = (16_454, "df4d95d1aa81dce246918c31358ac9e698508024f4ce56b940fffd4ed4cc7dc2")
VMLINUX_PIN = (8_073_888, "0a073af0e84a6ca66ad49f40eb858aa6325cbfcaee8c7d33a9fcdf9e23849cad")
EPOCH = 1_700_000_000


def check(raw: bytes, expected: tuple[int, str], name: str) -> None:
    if type(raw) is not bytes or (len(raw), hashlib.sha256(raw).hexdigest()) != expected:
        raise ValueError("exact held S19j SD component required: " + name)


def extract_kernel_fit(source: bytes) -> tuple[bytes, bytes]:
    check(source, SOURCE_FIT_PIN, "X19 source FIT partition")
    extent = struct.unpack_from(">I", source, 4)[0]
    if extent != 2_846_124 or source[extent:] != b"\xff" * (SOURCE_FIT_PIN[0] - extent):
        raise ValueError("exact held X19 FIT extent and FF tail required")
    props = donor_parser._fdt_properties(source[:extent], "held X19 FIT")
    if (props["/configurations"].get("default") != b"config@1\0"
            or props["/configurations/config@1"].get("kernel") != b"kernel@1\0"
            or props["/configurations/config@1"].get("fdt") != b"fdt@1\0"):
        raise ValueError("exact held X19 kernel/FDT configuration required")
    node = props["/images/kernel@1"]
    expected = {"type": b"kernel\0", "arch": b"arm\0", "os": b"linux\0",
                "compression": b"none\0", "load": struct.pack(">I", 0x8000), "entry": struct.pack(">I", 0x8000)}
    if any(node.get(name) != value for name, value in expected.items()):
        raise ValueError("exact held X19 kernel ABI required")
    kernel, dtb = node["data"], props["/images/fdt@1"]["data"]
    check(kernel, KERNEL_PIN, "X19 ARM kernel")
    check(dtb, DTB_PIN, "X19 device tree")
    tree = donor_parser._fdt_properties(dtb, "X19 device tree")
    if tree["/"].get("model") != b"Antminer X19 Miner Control Board\0":
        raise ValueError("exact X19 control-board DTB required")
    if (struct.unpack_from("<III", kernel, 0x24) != (0x016F2818, 0, len(kernel))
            or kernel[0x3720:0x3726] != b"\xfd7zXZ\0"):
        raise ValueError("exact X19 ARM zImage header required")
    decoder = lzma.LZMADecompressor()
    image = decoder.decompress(kernel[0x3720:], max_length=VMLINUX_PIN[0] + 1)
    check(image, VMLINUX_PIN, "X19 decompressed kernel")
    if not decoder.eof or len(decoder.unused_data) != 64:
        raise ValueError("exact X19 kernel compressed extent required")
    for symbol in (b"Linux version 4.4.0-xilinx", b"ext4_fill_super", b"squashfs_inode_cache",
                   b"mmc_blk_issue_rw_rq", b"uio_pdrv_genirq", b"xz_dec_run"):
        if symbol not in image:
            raise ValueError("required X19 SD/kernel implementation is absent")
    return kernel, dtb


def legacy_kernel(kernel: bytes) -> bytes:
    check(kernel, KERNEL_PIN, "X19 ARM kernel")
    header = bytearray(struct.pack(">7I4B32s", 0x27051956, 0, EPOCH, len(kernel),
                                  0x8000, 0x8000, zlib.crc32(kernel), 5, 2, 2, 0,
                                  b"DCENT_OS X19 Linux4.4.0-xilinx"))
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    return bytes(header) + kernel


def environment() -> bytes:
    values = fabric.boot_environment()
    for key in ("bootargs", "bootargs_dcent"):
        values[key] = values[key].replace(" dcent.sd_lab=1", "")
    header = (
        "# DCENT_OS am2-s19j native SD: exact X19 kernel/FDT and verified AM2 fabric.\n"
        "# Held split SPL/U-Boot uses sd_uenvcmd; every returned boot path stops.\n"
        "# Dedicated native early-init alone admits this card's exact UUID/data partition.\n"
        "# No NAND writer, stock fallback, unit stamp or hardware/mining permission is supplied.\n"
    )
    return (header + "".join(f"{name}={value}\n" for name, value in values.items())).encode("ascii")


# Current target-specific pins. No S17 or historical native28/30 pin changes.
INPUT_PINS = {
    "boot.bin": fabric.SPL_PIN,
    "u-boot.img": fabric.UBOOT_PIN,
    "system.bit": (fabric.fabric.BITSTREAM_SIZE, fabric.fabric.BITSTREAM_SHA256),
    "am2-fabric.itb": (2_084_295, "f95b9bbefa405430fb86484f45507d69480760736750edcea3e408cc5a01e588"),
    "uImage": (2_828_392, "5d7554f213d4e214f1d1dc9e56e11435106229e824a77f1134da95a1e91cb686"),
    "devicetree.dtb": DTB_PIN,
    "uEnv.txt": (2385, "3e9d2bf7eaab1fb2b18898300a5636ab648725e5c021d3682825985f55d587c1"),
}


def compose(spl: bytes, uboot: bytes, source_fit: bytes, source_fabric: bytes) -> dict[str, bytes]:
    fabric.admit_split_chain(spl, uboot)
    kernel, dtb = extract_kernel_fit(source_fit)
    raw, _ = fabric.normalize(source_fabric)
    values = {"boot.bin": spl, "u-boot.img": uboot, "system.bit": raw,
              "am2-fabric.itb": fit_from_raw(raw), "uImage": legacy_kernel(kernel),
              "devicetree.dtb": dtb, "uEnv.txt": environment()}
    return checked_assets(values)


def checked_assets(inputs: dict[str, bytes]) -> dict[str, bytes]:
    if set(inputs) != set(INPUT_PINS):
        raise ValueError("exact complete current S19j SD boot input set required")
    for name, pin in INPUT_PINS.items():
        check(inputs[name], pin, name)
    return dict(inputs)
