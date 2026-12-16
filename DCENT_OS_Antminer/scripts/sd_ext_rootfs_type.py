#!/usr/bin/env python3
"""Detect an ext-family SD ramdisk filesystem from decoded content, not its name."""
from __future__ import annotations

import argparse
import gzip
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_DECODED_BYTES = 512 * 1024 * 1024


class RootfsTypeError(ValueError):
    """The staged payload has no unambiguous supported ext-family type."""


def detect_ext_type(path: Path, *, max_decoded_bytes: int = MAX_DECODED_BYTES) -> str:
    """Fully decode a bounded regular artifact before libblkid probes its bytes.

    Completing gzip decoding checks its trailer/CRC before accepting any type.
    The caller probes the actual staged payload that mkimage will wrap.
    """
    if type(max_decoded_bytes) is not int or not 0 < max_decoded_bytes <= MAX_DECODED_BYTES:
        raise RootfsTypeError("invalid decoded rootfs probe bound")
    with tempfile.TemporaryDirectory(prefix="dcent-sd-rootfs-type-") as directory:
        decoded_path = Path(directory) / "decoded-rootfs"
        with Path(path).open("rb") as source, decoded_path.open("xb") as output:
            magic = source.read(2)
            source.seek(0)
            decoded = gzip.GzipFile(fileobj=source) if magic == b"\x1f\x8b" else source
            try:
                count = 0
                while True:
                    block = decoded.read(min(1024 * 1024, max_decoded_bytes - count + 1))
                    if not block:
                        break
                    count += len(block)
                    if count > max_decoded_bytes:
                        raise RootfsTypeError(f"decoded rootfs exceeds probe bound ({max_decoded_bytes} bytes)")
                    output.write(block)
            finally:
                if decoded is not source:
                    decoded.close()
        result = subprocess.run(
            ["blkid", "--probe", "--usages", "filesystem", "--output", "value",
             "--match-tag", "TYPE", "--", str(decoded_path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=20, check=False,
        )
        if result.returncode != 0:
            raise RootfsTypeError(f"blkid could not identify one filesystem (status {result.returncode})")
        try:
            values = result.stdout.decode("ascii", "strict").splitlines()
        except UnicodeDecodeError as error:
            raise RootfsTypeError("blkid returned a non-ASCII filesystem type") from error
        if len(values) != 1 or values[0] not in ("ext2", "ext3", "ext4"):
            raise RootfsTypeError("staged ext-family rootfs is not unambiguously ext2, ext3 or ext4")
        return values[0]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    args = parser.parse_args()
    try:
        filesystem = detect_ext_type(args.payload)
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as error:
        print(f"Cannot select SD root filesystem type: {error}", file=sys.stderr)
        return 1
    print(filesystem)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
