#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify the T21 management startup roles in the final packaged ramdisk."""

from pathlib import Path
import stat
import struct
import sys

BOARD = Path(__file__).resolve().parent
OVERLAY = BOARD / "rootfs-overlay"
EARLY_INIT = "etc/dcentos-early-init.sh"
PID_ONE = "sbin/init"
DAEMON = "usr/local/bin/dcentrald"
FOREIGN_STORAGE_ROLES = (
    "etc/init.d/S45persistent",
    "usr/libexec/dcentos/classic-aml-storage.py",
    "usr/libexec/dcentos/classic-native-boot.py",
    "usr/sbin/revert_to_stock_am3_aml_s19jpro.sh",
    "usr/sbin/lib/am3_geometry.sh",
)
sys.path.insert(0, str(BOARD.parents[4] / "dcent-toolbox/src"))

from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip, regular_bytes
from dcent_toolbox.core.nopic_aml_candidate import _ramdisk_from_uimage


def verify(target: Path, image: Path) -> None:
    entries = {}
    compressed = _ramdisk_from_uimage(regular_bytes(image, 40 * 1024**2))
    for name, entry in cpio_entries(gunzip(compressed, 256 * 1024**2)).items():
        name = name.removeprefix("./")
        if name in entries:
            raise ValueError(f"duplicate normalized T21 root path {name}")
        entries[name] = entry

    for name in FOREIGN_STORAGE_ROLES:
        if name in entries:
            raise ValueError(f"T21 management root contains a foreign storage role {name}")

    settings = {
        "bin/busybox": (0o755, regular_bytes(target / "bin/busybox", 16 * 1024**2)),
        EARLY_INIT: (0o755, regular_bytes(BOARD.parent / "rootfs-overlay" / EARLY_INIT, 65536)),
        PID_ONE: (0o755, regular_bytes(target / PID_ONE, 16 * 1024**2)),
        "etc/init.d/S82dcentrald": (0o755, regular_bytes(BOARD.parent / "rootfs-overlay/etc/init.d/S82dcentrald", 65536)),
        "etc/dcentrald.toml": (0o644, regular_bytes(OVERLAY / "etc/dcentrald.toml", 1024**2)),
        "etc/dcentos-platform": (0o644, b"am3-aml-t21\n"),
        "etc/dcentos/platform": (0o644, b"am3-aml-t21\n"),
        "etc/dcentos/board_family": (0o644, b"am3-aml-t21\n"),
        "etc/dcentos/board_target": (0o644, b"am3-t21\n"),
        "etc/dcentos/mutation_policy": (0o644, b"boot-safeoff\ndaemon-hardware\nota-storage\n"),
        DAEMON: (0o755, regular_bytes(target / DAEMON, 256 * 1024**2)),
    }
    # The held T21 root supplies the supervisor's /bin/sh interpreter this way.
    fields, link = entries["bin/sh"]
    if fields[1:5] != [stat.S_IFLNK | 0o777, 0, 0, 1] or link != b"busybox":
        raise ValueError("T21 root has an unexpected supervisor interpreter bin/sh")

    for name, (mode, expected) in settings.items():
        for parent in Path(name).parents:
            if parent != Path("."):
                fields, _ = entries[parent.as_posix()]
                if not stat.S_ISDIR(fields[1]) or fields[2:4] != [0, 0]:
                    raise ValueError(f"T21 root path traverses unexpected directory {parent}")
        fields, actual = entries[name]
        if fields[1:5] != [stat.S_IFREG | mode, 0, 0, 1] or actual != expected:
            raise ValueError(f"T21 root member differs from its management build input {name}")


if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, KeyError, struct.error) as error:
        sys.exit(f"T21 management root verification failed: {error}")
    print("T21 management root roles verified in the final ramdisk")
