#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bind the installed S21 read-only NAND helper to the image that will be signed."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import zlib

HELPER = "usr/libexec/dcentos/dcent-s21-mtd-window"
RECEIPT = "usr/share/dcentos/s21-mtd-window.json"
BOARD = "etc/dcentos/board_target"
UIMAGE = struct.Struct(">7I4B32s")
MAX_HELPER = 4 * 1024**2
MAX_ROOT = 40 * 1024**2
MAX_CPIO = 128 * 1024**2


def need(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def bounded_file(path: Path, maximum: int, mode: int | None = None) -> bytes:
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= maximum,
         f"{path} must be a bounded regular file")
    if mode is not None:
        need(stat.S_IMODE(info.st_mode) == mode, f"{path} has unexpected permissions")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        opened = os.fstat(source.fileno())
        need(os.path.samestat(info, opened) and info.st_mode == opened.st_mode and
             info.st_size == opened.st_size, f"{path} changed before receipt readback")
        data = source.read(maximum + 1)
        after = os.fstat(source.fileno())
    need(len(data) == info.st_size and os.path.samestat(after, path.lstat()) and
         (opened.st_size, opened.st_ctime_ns, opened.st_mtime_ns, opened.st_nlink) ==
         (after.st_size, after.st_ctime_ns, after.st_mtime_ns, after.st_nlink),
         f"{path} changed during receipt readback")
    return data


def helper_receipt(data: bytes) -> bytes:
    need(64 <= len(data) <= MAX_HELPER and data[:7] == b"\x7fELF\x02\x01\x01",
         "S21 helper must be a bounded little-endian ELF64 executable")
    kind, machine, version, entry, phoff = struct.unpack_from("<HHIQQ", data, 16)
    header_size, phsize, phnum = struct.unpack_from("<HHH", data, 52)
    need((kind, machine, version, header_size, phsize) == (2, 183, 1, 64, 56) and entry and
         phoff >= 64 and phnum and phoff + phnum * phsize <= len(data),
         "S21 helper must be an AArch64 executable with valid program headers")
    types = {struct.unpack_from("<I", data, phoff + index * phsize)[0] for index in range(phnum)}
    need(1 in types and not types.intersection({2, 3}), "S21 helper must be statically linked")
    receipt = {
        "schema": "dcentos.s21-mtd-window-rootfs-binding/v1",
        "board_target": "am3-s21",
        "capability": "read-only-preflight",
        "path": "/" + HELPER,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "write_authorized": False,
    }
    return (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()


def cpio_members(data: bytes) -> dict[str, bytes]:
    wanted = {HELPER: 0o755, RECEIPT: 0o644, BOARD: 0o644}
    results: dict[str, bytes] = {}
    offset = 0
    while offset + 110 <= len(data):
        header = data[offset:offset + 110]
        need(header[:6] == b"070701", "S21 rootfs requires a single newc CPIO archive")
        numbers = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, uid, gid, links, size, name_length = (numbers[i] for i in (1, 2, 3, 4, 6, 11))
        start = offset + 110
        stop = start + name_length
        need(1 < name_length <= 4096 and stop <= len(data) and data[stop - 1] == 0,
             "S21 CPIO member name is invalid")
        name = data[start:stop - 1].decode("ascii").removeprefix("./")
        body = (stop + 3) & ~3
        offset = (body + size + 3) & ~3
        need(offset <= len(data), "S21 CPIO member is truncated")
        if name == "TRAILER!!!":
            need(size == 0 and not any(data[offset:]) and results.keys() == wanted.keys(),
                 "S21 CPIO lacks a complete single helper, receipt and board identity")
            return results
        if name in wanted:
            need(name not in results and stat.S_ISREG(mode) and stat.S_IMODE(mode) == wanted[name]
                 and uid == gid == 0 and links == 1,
                 f"S21 CPIO member {name} has duplicate or unexpected metadata")
            results[name] = data[body:body + size]
    raise ValueError("S21 CPIO lacks its complete trailer")


def inspect_uimage(raw: bytes) -> tuple[bytes, bytes]:
    need(UIMAGE.size < len(raw) <= MAX_ROOT, "S21 root uImage exceeds its bounded size")
    fields = UIMAGE.unpack_from(raw)
    need(fields[0] == 0x27051956 and fields[3] == len(raw) - UIMAGE.size and fields[7:11] == (5, 22, 3, 1),
         "S21 root must be a complete AArch64 gzip Linux ramdisk uImage")
    header = raw[:4] + b"\0" * 4 + raw[8:UIMAGE.size]
    compressed = raw[UIMAGE.size:]
    need(zlib.crc32(header) == fields[1] and zlib.crc32(compressed) == fields[6],
         "S21 root uImage failed header or data CRC")
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as archive:
        data = archive.read(MAX_CPIO + 1)
    need(len(data) <= MAX_CPIO, "S21 unpacked CPIO exceeds its size bound")
    members = cpio_members(data)
    need(members[BOARD] == b"am3-s21\n", "S21 CPIO carries a different board identity")
    need(members[RECEIPT] == helper_receipt(members[HELPER]), "S21 CPIO helper differs from its digest receipt")
    return members[HELPER], members[RECEIPT]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--verify-uimage", type=Path)
    args = parser.parse_args()
    try:
        need(bounded_file(args.target / BOARD, 32, 0o644) == b"am3-s21\n",
             "S21 Buildroot helper requires the exact base S21 target")
        installed = bounded_file(args.target / HELPER, MAX_HELPER, 0o755)
        receipt = helper_receipt(installed)
        if args.verify_uimage:
            image = bounded_file(args.verify_uimage, MAX_ROOT)
            need(inspect_uimage(image) == (installed, receipt) and
                 bounded_file(args.target / RECEIPT, 4096, 0o644) == receipt,
                 "S21 uImage helper differs from final installed Buildroot bytes")
        else:
            path = args.target / RECEIPT
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(dir=path.parent, prefix=".s21-binding-")
            staged = Path(name)
            try:
                with os.fdopen(fd, "wb") as temporary:
                    temporary.write(receipt)
                    os.fchmod(temporary.fileno(), 0o644)
                staged.replace(path)
            finally:
                staged.unlink(missing_ok=True)
        return 0
    except (OSError, ValueError, EOFError, struct.error) as error:
        print(f"S21 MTD window receipt failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
