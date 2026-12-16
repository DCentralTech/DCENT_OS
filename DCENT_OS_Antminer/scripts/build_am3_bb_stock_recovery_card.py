#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare and verify an exact BBCtrl stock recovery rehearsal image on Linux."""

from __future__ import annotations

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path


TOOLBOX_SOURCE = Path(__file__).resolve().parents[2] / "dcent-toolbox" / "src"
if TOOLBOX_SOURCE.is_dir():
    sys.path.insert(0, str(TOOLBOX_SOURCE))

from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.am3_bb_sd_authoring import MIB, P1_START, run
from dcent_toolbox.core.am3_bb_stock_recovery_auth import (
    FAT_BYTES, IMAGE_BYTES, LABEL, MODEL_FIELDS, SECTOR_BYTES,
    held_stock_inputs, image_mbr, verify_stock_signatures,
)


def check_fat(fat: Path, roles: dict[str, bytes], scratch: Path) -> None:
    with fat.open("rb") as stream:
        header = stream.read(SECTOR_BYTES)
    if (fat.stat().st_size != FAT_BYTES or header[510:512] != b"\x55\xaa"
            or header[54:62] != b"FAT16   " or header[43:54] != LABEL.ljust(11).encode("ascii")
            or struct.unpack_from("<H", header, 11)[0] != SECTOR_BYTES
            or struct.unpack_from("<II", header, 28) != (P1_START, FAT_BYTES // SECTOR_BYTES)):
        raise ValueError("Unexpected stock rehearsal FAT geometry")
    run(["fsck.fat", "-n", str(fat)], cwd=scratch)
    names = run(["mdir", "-a", "-b", "-s", "-i", str(fat), "::"], cwd=scratch).splitlines()
    if set(names) != {"::/bin/", *("::/" + name for name in roles)} or len(names) != len(roles) + 1:
        raise ValueError("Stock recovery FAT file inventory differs")
    for index, (name, expected) in enumerate(roles.items()):
        destination = scratch / f"fat-readback-{index}"
        run(["mcopy", "-i", str(fat), "::/" + name, str(destination)], cwd=scratch)
        if destination.read_bytes() != expected:
            raise ValueError(f"Stock recovery FAT member differs: {name}")


def readback(image: ordinary._File, roles: dict[str, bytes], scratch: Path) -> None:
    if image.size != IMAGE_BYTES or os.pread(image.fd, SECTOR_BYTES, 0) != image_mbr():
        raise ValueError("Stock recovery card partition table differs")
    fat = scratch / "readback.fat"
    with fat.open("xb") as volume:
        for chunk in image.chunks(SECTOR_BYTES):
            volume.write(chunk)
    check_fat(fat, roles, scratch)
    image.check()


def prepare_image(roles: dict[str, bytes], scratch: Path) -> Path:
    fat = scratch / "stage.fat"
    with fat.open("xb") as volume:
        volume.truncate(FAT_BYTES)
    # The independent reader expects the FAT to span the complete LBA-1 extent.
    run(["mkfs.fat", "--invariant", "-a", "-F", "16", "-h", str(P1_START), "-n", LABEL, str(fat)], cwd=scratch)
    run(["mmd", "-i", str(fat), "::/bin"], cwd=scratch)
    for index, (name, body) in enumerate(roles.items()):
        source = scratch / f"stock-role-{index}"
        with source.open("xb") as staged:
            staged.write(body)
        run(["mcopy", "-i", str(fat), str(source), "::/" + name], cwd=scratch)
    image = scratch / "stock-recovery.img"
    with image.open("xb") as output, fat.open("rb") as volume:
        output.write(image_mbr())
        for chunk in iter(lambda: volume.read(MIB), b""):
            if chunk.strip(b"\0"):
                output.write(chunk)
            else:
                output.seek(len(chunk), os.SEEK_CUR)
        output.truncate(IMAGE_BYTES)
        output.flush()
        os.fchmod(output.fileno(), 0o600)
        os.fsync(output.fileno())
    return image


def process_card(action: str, target: str, archive: Path, exported: Path, image: Path,
                 *, expected_image_sha256: str | None = None) -> dict:
    ordinary._require_backend()
    if action not in ("compose", "verify") or target not in MODEL_FIELDS:
        raise ValueError("Choose an exact supported BBCtrl target and compose or verify")
    image = ordinary._canonical(image)
    if image.suffix != ".img":
        raise ValueError("Choose an ordinary .img path")
    if expected_image_sha256 is not None and (action != "verify" or len(expected_image_sha256) != 64
            or any(c not in "0123456789abcdef" for c in expected_image_sha256)):
        raise ValueError("Image verification accepts a lowercase SHA-256 pin")
    if action == "compose" and image.exists():
        raise ValueError("Choose a new output image")

    with held_stock_inputs(target, archive, exported) as (source, roles, check_sources), ordinary._resources() as resources:
        parent = ordinary._Directory(image.parent)
        resources.append(parent)
        if action == "compose":
            parent_info = os.fstat(parent.fd)
            if parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o022:
                raise ValueError("Choose an owned output parent without group or world write permission")
        with tempfile.TemporaryDirectory(prefix=".dcent-bb-stock-", dir=parent.path if action == "compose" else None) as folder:
            scratch = Path(folder)
            signatures = verify_stock_signatures(target, roles, scratch)
            if action == "compose":
                staged = prepare_image(roles, scratch)
                directory = ordinary._Directory(scratch, parent=parent)
                resources.append(directory)
                candidate = ordinary._File(directory, staged.name, IMAGE_BYTES)
                resources.append(candidate)
            else:
                candidate = ordinary._File(parent, image.name, IMAGE_BYTES)
                resources.append(candidate)
            if expected_image_sha256 is not None and candidate.sha != expected_image_sha256:
                raise ValueError("Stock recovery image differs from its independent SHA-256 pin")
            readback(candidate, roles, scratch)
            check_sources()
            if action == "compose":
                candidate_info = os.fstat(candidate.fd)
                candidate.check()
                parent.check()
                os.link(staged.name, image.name, src_dir_fd=directory.fd, dst_dir_fd=parent.fd, follow_symlinks=False)
                os.unlink(staged.name, dir_fd=directory.fd)
                published = ordinary._File(parent, image.name, IMAGE_BYTES)
                resources.append(published)
                if not os.path.samestat(candidate_info, os.fstat(published.fd)) or published.sha != candidate.sha:
                    raise ValueError("Published stock recovery image differs from its verified stage")
                os.fsync(parent.fd)
                published.check()
            digest = candidate.sha

    result = {"schema": "dcentos.bbctrl-stock-recovery-rehearsal/v1", "action": action, "state": "verified",
            "board_target": target, "stock_release": source["stock_release"], "source_archive": source["source_archive"],
            "image_path": str(image), "image_bytes": IMAGE_BYTES, "image_sha256": digest,
            "filesystem": "FAT16", "partition_lba": P1_START,
            "files": {name: {"bytes": len(body), "sha256": sha256(body).hexdigest()} for name, body in roles.items()},
            **signatures, "stock_recovery_can_write_nand_on_boot": True,
            "physical_boot_verified": False, "boot_or_install_authority": False, "device_contact": "none"}
    if "stock_hardware_variant" in source:
        result["stock_hardware_variant"] = source["stock_hardware_variant"]
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("compose", "verify"):
        command = commands.add_parser(action)
        command.add_argument("--board-target", required=True, choices=MODEL_FIELDS)
        command.add_argument("--stock-archive", required=True, type=Path)
        command.add_argument("--verified-directory", required=True, type=Path)
        command.add_argument("--image", required=True, type=Path)
        if action == "verify":
            command.add_argument("--expected-image-sha256")
    args = parser.parse_args(argv)
    try:
        result = process_card(args.action, args.board_target, args.stock_archive.expanduser(),
                              args.verified_directory.expanduser(), args.image.expanduser(),
                              expected_image_sha256=getattr(args, "expected_image_sha256", None))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps({"state": "refused", "board_target": args.board_target, "error": str(error)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
