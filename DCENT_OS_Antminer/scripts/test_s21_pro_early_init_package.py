# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the S21 Pro release guard on complete ordinary CPIO fixtures."""

import gzip
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zlib

import pytest

BOARD = Path(__file__).resolve().parents[1] / "br2_external_dcentos/board/amlogic/am3-s21pro"
ROLE = "etc/dcentos-early-init.sh"
EXPECTED = BOARD.parent / "rootfs-overlay" / ROLE


def cpio_entry(name, mode, content=b"", owner=0):
    encoded = name.encode("ascii") + b"\0"
    fields = (0, mode, owner, 0, 1, 0, len(content), 0, 0, 0, 0, len(encoded), 0)
    header = b"070701" + b"".join(f"{word:08x}".encode() for word in fields) + encoded
    return header + b"\0" * (-len(header) % 4) + content + b"\0" * (-len(content) % 4)


@pytest.mark.parametrize("fault", [None, "missing", "changed", "link", "mode", "owner",
                                   "sibling", "writable-marker", "duplicate", "crc",
                                   "stat-missing", "stat-link", "stat-regular", "busybox-foreign",
                                   "busybox-truncated", "busybox-stale"])
def test_s21_pro_early_init_guard(tmp_path, fault):
    ordinary = stat.S_IFREG
    board = b"am3-s21\n" if fault == "sibling" else b"am3-s21pro\n"
    root = cpio_entry("etc", stat.S_IFDIR | 0o755)
    root += cpio_entry("etc/dcentos", stat.S_IFDIR | 0o755)
    root += cpio_entry("bin", stat.S_IFDIR | 0o755)
    marker_mode = 0o664 if fault == "writable-marker" else 0o755
    root += cpio_entry("etc/dcentos/board_target", ordinary | marker_mode, board)
    root += cpio_entry("etc/dcentos/platform", ordinary | 0o644, b"am3-aml-s21pro\n")
    if fault != "missing":
        mode = stat.S_IFLNK | 0o777 if fault == "link" else ordinary | (0o644 if fault == "mode" else 0o755)
        payload = EXPECTED.read_bytes()
        if fault == "changed":
            payload = payload.replace(b"#!/bin/sh", b"#!/bin/xx", 1)
        root += cpio_entry(ROLE, mode, payload, owner=1000 if fault == "owner" else 0)
        if fault == "duplicate":
            root += cpio_entry("./" + ROLE, mode, payload)
    busybox = bytearray(64)
    busybox[:7] = b"\x7fELF\x02\x01\x01"
    busybox[18:20] = b"\x3e\x00" if fault == "busybox-foreign" else b"\xb7\x00"
    if fault == "busybox-stale":
        busybox.extend(b"[\0[[\0sh\0zcat\0\0stat\0")
    else:
        busybox.extend(b"[\0[[\0sh\0stat\0zcat\0\0")
    root += cpio_entry("bin/busybox", ordinary | 0o755, busybox[:20] if fault == "busybox-truncated" else busybox)
    if fault != "stat-missing":
        stat_mode = ordinary | 0o755 if fault == "stat-regular" else stat.S_IFLNK | 0o777
        root += cpio_entry("bin/stat", stat_mode, b"otherbox" if fault == "stat-link" else b"busybox")
    root = gzip.compress(root + cpio_entry("TRAILER!!!", 0))
    header = bytearray(struct.pack(">7I4B32s", 0x27051956, 0, 0, len(root), 0, 0,
                                   zlib.crc32(root), 5, 22, 3, 1, b"S21 Pro"))
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    archive = tmp_path / "root"
    archive.write_bytes(header + (root + b"x" if fault == "crc" else root))

    result = subprocess.run([sys.executable, BOARD / "verify-early-init.py", archive], capture_output=True)
    assert (result.returncode == 0) == (fault is None), result.stderr.decode()
    if fault is not None:
        assert b"S21 Pro early-init release verification failed" in result.stderr
