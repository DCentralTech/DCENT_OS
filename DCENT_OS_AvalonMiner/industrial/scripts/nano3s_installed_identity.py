#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bind a Nano 3S installed-service trace to verified rootfs/app bytes.

Produces the image-identity input to WP-23. A caller independently establishes
signature custody, the running process observations and the validating ledger.
"""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import tempfile

from build_nano3s_sdk import SDK_RELEASE
from rehearse_nano3s_sdk_ota import read_bundle

PATHS = {
    "app": {"linux/app/mm_miner": "/mntapp/release/linux/app/mm_miner",
            "linux/app/core_miner": "/mntapp/release/linux/app/core_miner",
            "asic/asic_miner": "/mntapp/release/asic/asic_miner"},
    "rootfs": {"etc/init.d/avalon-miner": "/etc/init.d/avalon-miner"}
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def volume_files(payload, component, directory):
    # ubi_reader is the offline producer's optional extraction dependency.
    from ubireader.ubi import ubi
    from ubireader.ubi_io import ubi_file, leb_virtual_file
    from ubireader.ubifs import ubifs, walk
    from ubireader.ubifs.defines import UBIFS_BLOCK_SIZE, UBIFS_S_KEY_BLOCK_MASK
    from ubireader.ubifs.misc import decompress

    source = directory / (component + ".ubi")
    source.write_bytes(payload)
    handle = ubi_file(str(source), 131072, 0, None)
    try:
        chip = ubi(handle)
        image, = chip.images
        volume, = image.volumes.values()
        if volume.name != ("ubi_" + component + "_part").encode():
            raise ValueError(f"unexpected {component} volume")
        fs = ubifs(leb_virtual_file(chip, volume.get_blocks(chip.blocks)))
        inodes, bad = {}, []
        walk.index(fs, fs.master_node.root_lnum, fs.master_node.root_offs, inodes, bad)
        if bad:
            raise ValueError(f"UBIFS tree error in {component}")
        result = {}
        for relative, installed in PATHS[component].items():
            inode = inodes[1]
            for part in relative.split("/"):
                matches = [d for d in inode.get("dent", []) if d.name == part]
                if len(matches) != 1:
                    raise ValueError(f"missing or ambiguous installed path {installed}")
                inode = inodes[matches[0].inum]
            meta = inode["ino"]
            if not stat.S_ISREG(meta.mode) or not meta.mode & 0o111 or not 0 < meta.size <= 32 << 20:
                raise ValueError(f"invalid installed executable {installed}")
            content = bytearray(meta.size)
            seen = set()
            for chunk in inode.get("data", []):
                # The retained ubi_reader exposes the full simple-key word, including its type.
                number = chunk.key["khash"] & UBIFS_S_KEY_BLOCK_MASK
                start = number * UBIFS_BLOCK_SIZE
                fs.file.seek(chunk.offset)
                raw = decompress(chunk.compr_type, chunk.size, fs.file.read(chunk.compr_len))
                if (number in seen or start < 0 or len(raw) != chunk.size or
                        len(raw) > UBIFS_BLOCK_SIZE or start + len(raw) > len(content)):
                    raise ValueError(f"invalid file data for {installed}")
                seen.add(number)
                content[start:start + len(raw)] = raw
            if component == "app":
                # ELF64 little-endian RISC-V, as installed on K230.
                if content[:6] != b"\x7fELF\x02\x01" or content[18:20] != b"\xf3\x00":
                    raise ValueError(f"unexpected executable format for {installed}")
            elif not content.startswith(b"#!"):
                raise ValueError("invalid miner launcher")
            result[installed] = {"sha256": digest(content), "mode": oct(stat.S_IMODE(meta.mode)), "bytes": meta.size}
        return result
    finally:
        handle.close()


def identify(bundle, public, profile):
    artifacts, aup_digest, _, items = read_bundle(bundle, public, profile=profile)
    identity = {"sdk": SDK_RELEASE, "profile": profile, "aup_sha256": aup_digest,
                "kdimg_gz_sha256": next(v for name, v in artifacts.items() if name.endswith(".kdimg.gz")),
                "volumes": {}, "installed": {}}
    with tempfile.TemporaryDirectory() as tmp:
        for component in PATHS:
            identity["volumes"][component] = digest(items[component])
            identity["installed"].update(volume_files(items[component], component, Path(tmp)))
    return identity


def check_observations(identity, trace):
    if trace.get("artifact_identity") != identity:
        raise ValueError("trace and verified candidate differ")
    expected = {name: data["sha256"] for name, data in identity["installed"].items()}
    if trace.get("executed_files") != expected:
        raise ValueError("launcher or child execution digests differ")
    # This function supplies one input to the validating pool / WP-23 gate.
    return {"matched_installed_files": len(expected), "aup_sha256": identity["aup_sha256"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--trusted-public", type=Path, required=True)
    parser.add_argument("--profile", choices=["lab","production"], required=True)
    parser.add_argument("--trace", type=Path)
    args = parser.parse_args()
    identity = identify(args.bundle, args.trusted_public, args.profile)
    if args.trace:
        check_observations(identity, json.loads(args.trace.read_bytes()))
    print(json.dumps(identity, indent=2))


if __name__ == "__main__":
    main()
