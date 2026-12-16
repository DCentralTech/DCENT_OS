#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare the pinned VNish 1.2.6 Amlogic S19j Pro donor files locally."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import subprocess
import tarfile
import tempfile
import zlib

from s19k_persistent_image_verify import _bounded_gzip, _parse_newc, _root_regular


ARCHIVE_SIZE = 19_015_297
ARCHIVE_SHA256 = "32d3e5453b2c63ee71bbab051548ad15179f26ab8038a885ba41080ac6a18636"
TARGET = "am3-s19jpro-aml"
MEMBERS = {"vmlinux.bin", "devicetree.dtb", "uramdisk.image.gz"}
FW_INFO = "rootfs/etc/fw-info"
GATE = (
    Path(__file__).resolve().parents[1]
    / "br2_external_dcentos/board/amlogic/require-exact-build-inputs.sh"
)


def read_donor(archive: Path) -> dict[str, bytes]:
    if archive.is_symlink() or not archive.is_file():
        raise ValueError("donor archive must be a regular file")
    with archive.open("rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != ARCHIVE_SIZE:
            raise ValueError(f"donor archive must be exactly {ARCHIVE_SIZE} bytes")
        source = stream.read(ARCHIVE_SIZE + 1)
    if hashlib.sha256(source).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("donor archive SHA256 differs from the pinned VNish package")

    files = {}
    with tarfile.open(fileobj=io.BytesIO(source), mode="r:gz") as package:
        for member in package:
            name = member.name.removeprefix("./")
            if name not in MEMBERS:
                continue
            if name in files or not member.isfile() or not 0 < member.size < ARCHIVE_SIZE:
                raise ValueError(f"invalid package member: {name}")
            with package.extractfile(member) as content:
                files[name] = content.read()
    if files.keys() != MEMBERS:
        raise ValueError("donor archive is missing the kernel, DTB or ramdisk")

    ramdisk = files.pop("uramdisk.image.gz")
    if len(ramdisk) <= 64:
        raise ValueError("vendor U-Boot ramdisk is truncated")
    magic, header_crc, _, size, _, _, data_crc, os_id, arch, kind, compression = (
        struct.unpack(">7I4B", ramdisk[:32])
    )
    payload = ramdisk[64:]
    if (magic, os_id, kind, compression) != (0x27051956, 5, 3, 1) or arch not in (2, 22):
        raise ValueError("expected a Linux ARM/ARM64 gzip U-Boot ramdisk")
    if (
        zlib.crc32(ramdisk[:4] + bytes(4) + ramdisk[8:64]) != header_crc
        or size != len(payload)
        or zlib.crc32(payload) != data_crc
    ):
        raise ValueError("vendor U-Boot ramdisk size or checksum differs")
    files[FW_INFO] = _root_regular(_parse_newc(_bounded_gzip(payload)), "etc/fw-info", 299)
    return files


def prepare(archive: Path, output: Path) -> None:
    files = read_donor(archive)
    with tempfile.TemporaryDirectory(prefix=".s19jpro-donor-", dir=output.parent) as scratch:
        stage = Path(scratch)
        for relative, data in files.items():
            path = stage / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        env = os.environ | {
            "DCENT_AM3_AML_KERNEL": str(stage / "vmlinux.bin"),
            "DCENT_AM3_AML_DTB": str(stage / "devicetree.dtb"),
            "DCENT_AM3_AML_FW_INFO": str(stage / FW_INFO),
        }
        subprocess.run(
            ["sh", "-c", '. "$1" && dcent_require_exact_amlogic_build_inputs "$2"',
             "check-build-inputs", str(GATE), TARGET],
            env=env,
            check=True,
        )
        output.mkdir(mode=0o700)
        (output / FW_INFO).parent.mkdir(parents=True)
        for relative in files:
            os.link(stage / relative, output / relative)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="operator-supplied VNish 1.2.6 NAND tar.gz")
    parser.add_argument("output", type=Path, help="new directory for the three checked inputs")
    args = parser.parse_args()
    try:
        prepare(args.archive, args.output)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"error: {error}\n")
    print(args.output)


if __name__ == "__main__":
    main()
