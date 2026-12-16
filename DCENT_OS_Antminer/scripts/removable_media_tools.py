#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Remove the exact Buildroot environment-writer entry from SD userspace.

The libubootenv read and write commands share an executable selected by argv[0].
Unlink the write entry itself; never follow its symlink or alter its read peer.
This is composition cleanup, not a claim that arbitrary root code cannot write.
"""
from __future__ import annotations

import stat
from pathlib import Path

ENVIRONMENT_WRITER = "usr/bin/fw_setenv"


def remove_environment_writer(root: Path) -> None:
    """Unlink one direct regular file or symlink, preserving every target."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("ordinary private root directory required")
    path = root
    for part in ENVIRONMENT_WRITER.split("/")[:-1]:
        path /= part
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("environment writer parent must be a direct directory")
    path /= ENVIRONMENT_WRITER.split("/")[-1]
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        raise ValueError("environment writer must be a regular file or final symlink")
    path.unlink()
