#!/usr/bin/env python3
"""Bind package version to its actual Squashfs runtime without executing it."""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

from stock95_target_runtime import Squashfs


def verify(image: Path, expected: str) -> dict[str, str]:
    if not expected or not re.fullmatch(r"[A-Za-z0-9._+:-]+", expected):
        raise ValueError("invalid expected package version")
    target = Squashfs(image)
    metadata = target.read("etc/dcentos-version", limit=256).decode("ascii").strip()
    if metadata != expected:
        raise ValueError(
            f"packaged /etc/dcentos-version {metadata!r} != manifest version {expected!r}"
        )
    binary_path = "usr/local/bin/dcentrald"
    entry = target.entry(binary_path)
    if entry["mode"][0] != "-" or entry["mode"][3] != "x":
        raise ValueError("packaged dcentrald must be a regular executable")
    binary = target.read(binary_path, limit=64 * 1024 * 1024, direct=True)
    # A plain numeric version may abut another Rust string (ConfigPool).
    # Only '-' and '+' open the alphabetic SemVer suffixes. Compare complete
    # maximal suffixes: beta must never silently accept beta.1 or git1/git123.
    # A suffix concatenated with ambiguous text cannot prove equality and
    # therefore refuses; target code is never executed to guess a version.
    pattern = (
        rb"dcentrald/([vV]?[0-9]+(?:\.[0-9]+){1,2}"
        rb"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
        rb"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)(?![0-9.+:-])"
    )
    versions = set(re.findall(pattern, binary))
    if versions != {expected.encode("ascii")}:
        raise ValueError("packaged dcentrald version strings differ from manifest/rootfs version")
    return {"version": expected, "rootfs": str(image), "binary": binary_path}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", required=True, type=Path)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        result = verify(args.rootfs, args.version)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"package_sysupgrade: ERROR: actual packaged runtime version: {error}\n")
    print(f"package_sysupgrade: packaged rootfs/dcentrald version matches manifest ({result['version']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
