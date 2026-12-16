#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify S21 Pro identity and required early boot roles in the staged ramdisk."""

from pathlib import Path
import stat
import sys

BOARD = Path(__file__).resolve().parent
EARLY_INIT = "etc/dcentos-early-init.sh"
APPLET_TABLE_PREFIX = b"[\0[[\0"
MAX_APPLET_TABLE_BYTES = 16 * 1024
sys.path.insert(0, str(BOARD.parents[4] / "dcent-toolbox/src"))

from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip, regular_bytes
from dcent_toolbox.core.nopic_aml_candidate import _ramdisk_from_uimage


def verify_busybox_applets(binary: bytes) -> None:
    # BusyBox's applet_tables.c generates a sorted, NUL-delimited C array.
    # The two test aliases start the table in this Buildroot configuration.
    # The final C string terminator produces an empty element after the names.
    start = binary.find(APPLET_TABLE_PREFIX)
    if start < 0 or binary.find(APPLET_TABLE_PREFIX, start + len(APPLET_TABLE_PREFIX)) >= 0:
        raise ValueError("rootfs BusyBox applet table is missing or ambiguous")
    end = binary.find(b"\0\0", start, start + MAX_APPLET_TABLE_BYTES)
    if end < 0:
        raise ValueError("rootfs BusyBox applet table is incomplete")
    applets = binary[start:end].split(b"\0")
    if applets != sorted(set(applets)) or b"stat" not in applets:
        raise ValueError("rootfs compiled BusyBox applet table does not provide stat")


def verify(rootfs: Path) -> None:
    entries = {}
    ramdisk = _ramdisk_from_uimage(regular_bytes(rootfs, 40 * 1024**2))
    for name, entry in cpio_entries(gunzip(ramdisk, 256 * 1024**2)).items():
        name = name.removeprefix("./")
        if name in entries:
            raise ValueError(f"duplicate normalized rootfs member {name}")
        entries[name] = entry

    for name in ("etc", "etc/dcentos", "bin"):
        fields, _ = entries[name]
        if not stat.S_ISDIR(fields[1]) or fields[2:4] != [0, 0]:
            raise ValueError(f"unexpected rootfs directory {name}")

    early_init = regular_bytes(BOARD.parent / "rootfs-overlay" / EARLY_INIT, 65536)
    required = {
        EARLY_INIT: early_init,
        "etc/dcentos/board_target": b"am3-s21pro\n",
        "etc/dcentos/platform": b"am3-aml-s21pro\n",
    }
    for name, expected in required.items():
        fields, actual = entries[name]
        mode = stat.S_IMODE(fields[1])
        if (not stat.S_ISREG(fields[1]) or fields[2:5] != [0, 0, 1] or mode & 0o022
                or (name == EARLY_INIT and mode != 0o755) or actual != expected):
            raise ValueError(f"rootfs member differs from the required build input {name}")

    # Native boot policy and daemon admission use stat -c. The normal BusyBox
    # install generates this symlink only when the applet is built.
    stat_fields, stat_target = entries["bin/stat"]
    if not stat.S_ISLNK(stat_fields[1]) or stat_fields[2:5] != [0, 0, 1] or stat_target != b"busybox":
        raise ValueError("rootfs /bin/stat must be the rooted Buildroot BusyBox link")
    busybox_fields, busybox = entries["bin/busybox"]
    mode = busybox_fields[1]
    if (len(busybox) < 64 or not stat.S_ISREG(mode)
            or busybox_fields[2:5] != [0, 0, 1] or mode & 0o022 or not mode & stat.S_IXUSR
            or not busybox.startswith(b"\x7fELF\x02\x01\x01") or busybox[18:20] != b"\xb7\x00"):
        raise ValueError("rootfs /bin/busybox must be a rooted executable AArch64 ELF")
    verify_busybox_applets(busybox)


if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]))
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"S21 Pro early-init release verification failed: {error}")
    print("S21 Pro early init, product identity and compiled BusyBox stat verified in staged ramdisk")
