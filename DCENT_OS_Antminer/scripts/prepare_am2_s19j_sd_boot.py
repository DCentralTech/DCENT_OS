#!/usr/bin/env python3
"""Normalize the exact held AM2 fabric and author a fail-stop legacy SD hook.

This host transform grants neither signed-image authority nor writable storage,
hardware admission or mining permission. The caller owns its private workspace.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import zlib
from pathlib import Path

import prepare_am2_fabric_boot as fabric
from lib import am2_ota_boot

GZIP_SIZE = 259_234
GZIP_SHA256 = "7102a9f204a4be3edfbf2096f68e6a9b24b1a2845c8257e29563ce459a597c8b"
PADDED_SIZE = 2_097_152
PADDED_SHA256 = "f9317611efc031705af33d1b595db20c62802f7aa45a3afc64cedbb62527d005"
SOURCE_FORMS = {
    (GZIP_SIZE, GZIP_SHA256): "held-gzip-member",
    (PADDED_SIZE, PADDED_SHA256): "held-gzip-ff-padded-partition",
    (fabric.BITSTREAM_SIZE, fabric.BITSTREAM_SHA256): "admitted-raw-bitstream",
}
SPL_PIN = (78_039, "60a60746f4c92d5493bfb6af36c02e3ac9574c46d5718bcb70106563b8e6c654")
UBOOT_PIN = (572_780, "af8a04e7b108f545eb029f97fb810296e05257425dae93657e5c9d6fa5868f6d")


def admit_split_chain(spl: bytes, uboot: bytes) -> dict:
    """Only the held split AM2 chain has authority here; shape is insufficient."""
    records = {}
    for name, raw, pin in (("BOOT.bin", spl, SPL_PIN), ("u-boot.img", uboot, UBOOT_PIN)):
        if (len(raw), hashlib.sha256(raw).hexdigest()) != pin:
            raise ValueError("exact held split AM2 boot chain required: " + name)
        records[name] = {"size_bytes": pin[0], "sha256": pin[1], "header_hex": raw[:24].hex()}
    return {
        "mode": "held-am2-split-spl-uboot",
        "trust_scope": "exact-held-boot-bytes-only",
        "bootrom_admission": "depends-on-actual-unit-fuse-and-boot-selection",
        "held_donor": {
            "path": "vendor-inputs/firmware-archive/braiins-os_am2-s17_sd.img",
            "size_bytes": 112_197_632,
            "sha256": "b0444ad2a5e9b9e2b021ec756a40cb1448128545a42c77bdabb4363617d03579",
        },
        "artifacts": records,
    }


def bounded_decode(source: bytes) -> tuple[bytes, int]:
    """Decode one complete gzip member, with only the captured FF tail allowed."""
    if len(source) > PADDED_SIZE:
        raise ValueError("AM2 fabric source exceeds the held partition extent")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = decoder.decompress(source, fabric.BITSTREAM_SIZE + 1)
    except zlib.error as error:
        raise ValueError("AM2 fabric gzip member is corrupt") from error
    if not decoder.eof or decoder.unconsumed_tail or len(raw) != fabric.BITSTREAM_SIZE:
        raise ValueError("AM2 fabric gzip member is truncated or has a different decoded size")
    tail = decoder.unused_data
    if tail and (len(source) != PADDED_SIZE or tail != b"\xff" * (PADDED_SIZE - GZIP_SIZE)):
        raise ValueError("AM2 fabric gzip member has an unadmitted trailing extent")
    if len(source) - len(tail) != GZIP_SIZE:
        raise ValueError("AM2 fabric gzip member extent differs")
    return raw, len(tail)


def normalize(source: bytes) -> tuple[bytes, dict]:
    source_sha = hashlib.sha256(source).hexdigest()
    encoding = SOURCE_FORMS.get((len(source), source_sha))
    if encoding is None:
        raise ValueError("AM2 fabric source is not an exact held encoding")
    padding = 0
    raw = source
    if encoding != "admitted-raw-bitstream":
        raw, padding = bounded_decode(source)
    if (len(raw), hashlib.sha256(raw).hexdigest()) != (fabric.BITSTREAM_SIZE, fabric.BITSTREAM_SHA256):
        raise ValueError("AM2 fabric does not match the native raw authority")
    receipt = {
        "schema": "dcentos.am2-s19j-sd-fabric-normalization.v1",
        "board_target": "am2-s19j",
        "trust_scope": "exact-held-fabric-normalization-only",
        "persistent_install_authorized": False,
        "nand_mutation_authorized": False,
        "hardware_qualification_claimed": False,
        "source": {"encoding": encoding, "size_bytes": len(source), "sha256": source_sha,
                   "header_hex": source[:24].hex()},
        "gzip_member": None if encoding == "admitted-raw-bitstream" else {
            "size_bytes": GZIP_SIZE, "sha256": GZIP_SHA256, "padding_ff_bytes": padding},
        "system.bit": {"size_bytes": len(raw), "sha256": fabric.BITSTREAM_SHA256,
                       "header_hex": raw[:24].hex()},
    }
    return raw, receipt


def boot_environment(*, include_uenvcmd: bool = False) -> dict[str, str]:
    # Reuse the ratified FIT property-pin + imxtract verifier. Standalone hash
    # command availability is NOT established for the held 2016.03 U-Boot.
    native = fabric.boot_environment()
    verify = native["bm_load_bitstream"].replace(
        "load mmc 0 ${bm_bitstream_load_addr} am2-fabric.itb",
        "load mmc 0:1 0x01000000 am2-fabric.itb",
    ).replace("${bm_bitstream_load_addr}", "0x01000000").replace(
        "${bm_bitstream_addr}", "0x00100000"
    )
    args = (
        "console=ttyPS0,115200 earlyprintk root=/dev/mmcblk0p2"
        " rootfstype=squashfs ro rootwait panic=5 dcent.platform=zynq-bm3-am2"
        " dcent.sd_lab=1 dcent.fpga_load_completed=${dcent_fpga_load_completed}"
        f" dcent.fpga_sha256={fabric.BITSTREAM_SHA256}"
    )
    env = {
        "kloadaddr": "0x02080000",
        "fdtaddr": "0x02000000",
        "dcent_fpga_load_completed": "0",
        "dcent_fpga_hash_pin": native["dcent_fpga_hash_pin"],
        "dcent_load_fabric": verify,
        # Exact held .139 FCLK sequence. No persistent environment mutation.
        "dcent_fabric_clocks": (
            "mw.l 0xF8000008 0x0000DF0D && mw.l 0xF8000170 0x00400400"
            " && mw.l 0xF8000004 0x0000767B"
        ),
        "bootargs": args.replace("${dcent_fpga_load_completed}", "0"),
        "bootargs_dcent": "setenv bootargs " + args,
        "loaduimage_dcent": "load mmc 0:1 ${kloadaddr} uImage && iminfo ${kloadaddr}",
        "loadfdt_dcent": "load mmc 0:1 ${fdtaddr} devicetree.dtb && fdt addr ${fdtaddr}",
        "dcent_boot_stop": (
            "echo DCENT_OS SD boot stopped - power off and remove SD for NAND recovery;"
            " while true; do sleep 1; done"
        ),
        "sd_uenvcmd": (
            "if setenv dcent_fpga_load_completed 0"
            " && run dcent_fabric_clocks && run dcent_load_fabric"
            " && setenv dcent_fpga_load_completed 1 && run loaduimage_dcent"
            " && run loadfdt_dcent && run bootargs_dcent;"
            " then bootm ${kloadaddr} - ${fdtaddr}; fi; run dcent_boot_stop"
        ),
    }
    if include_uenvcmd:
        env["uenvcmd"] = "run sd_uenvcmd"
    return env


def render_environment() -> bytes:
    header = (
        "# DCENT_OS am2-s19j legacy SD: exact verified fabric before kernel.\n"
        "# Held Braiins 2016.03 runs sd_uenvcmd; stock U-Boot runs uenvcmd.\n"
        "# Every returned path stops; returning to vendor sdboot could boot an unrelated image.\n"
        "# This hook has no NAND writes; signatures and hardware/mining gates stay separate.\n"
        "# Legacy p3 is an inspection/staging copy; this hook does not mount it.\n"
    )
    return (
        header
        + "".join(
            f"{key}={value}\n"
            for key, value in boot_environment(include_uenvcmd=True).items()
        )
    ).encode("ascii")


def read_source(source: Path, maximum: int) -> bytes:
    before = source.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
        raise ValueError("AM2 source must be a bounded direct regular file")

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as handle:
        if identity(before) != identity(os.fstat(handle.fileno())):
            raise ValueError("AM2 fabric source was replaced before reading")
        source_bytes = handle.read(maximum + 1)
        after = os.fstat(handle.fileno())
        if identity(before) != identity(after) or identity(before) != identity(source.lstat()):
            raise ValueError("AM2 fabric source changed while reading")
    return source_bytes


def prepare(source: Path, output: Path, boot_bin: Path | None = None,
            uboot: Path | None = None) -> dict:
    if (boot_bin is None) != (uboot is None):
        raise ValueError("the held SPL requires its exact second-stage u-boot.img")
    chain = None
    if boot_bin is not None:
        chain = admit_split_chain(read_source(boot_bin, 5 * 1024**2), read_source(uboot, 2 * 1024**2))
    source_bytes = read_source(source, PADDED_SIZE)
    raw, receipt = normalize(source_bytes)
    receipt["boot_chain"] = chain
    fit = am2_ota_boot.fit_from_raw(raw)
    am2_ota_boot.validate_fit(fit)
    receipt["am2-fabric.itb"] = {"size_bytes": len(fit), "sha256": hashlib.sha256(fit).hexdigest(),
                                 "producer": "lib.am2_ota_boot.fit_from_raw"}
    files = {"system.bit": raw, "am2-fabric.itb": fit, "uEnv.txt": render_environment()}
    receipt["uEnv.txt"] = {"size_bytes": len(files["uEnv.txt"]), "sha256": hashlib.sha256(files["uEnv.txt"]).hexdigest()}
    files["fabric-normalization.json"] = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("ascii")
    if output.is_symlink() or not output.is_dir() or any(output.iterdir()):
        raise ValueError("an empty private AM2 SD boot workspace is required")
    for name, data in files.items():
        with (output / name).open("xb") as handle:
            handle.write(data)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--boot-bin", type=Path)
    parser.add_argument("--u-boot", type=Path)
    args = parser.parse_args()
    try:
        prepare(args.source, args.output_dir, args.boot_bin, args.u_boot)
    except (OSError, ValueError) as error:
        parser.exit(1, f"ERROR: {error}\n")
    print("AM2_S19J_SD_FABRIC_READY exact_native_raw=true")


if __name__ == "__main__":
    main()
