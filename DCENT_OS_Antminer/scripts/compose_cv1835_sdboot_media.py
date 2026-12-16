#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose a FAT-partition-1 SD media image for the stock CV1835 sdboot rail.

Desk-only composition of offline bytes: wraps an ALIGNED, unsigned diagnostic
``sdboot.itb`` (a FIT carrying the ``config@cv1835_miner_emmc`` configuration,
as produced by ``cv1835_bootstrap/boot-entry/boot_entry.py align``) into an
MBR + FAT-p1 disk image together with a content manifest, then verifies the
composed image by reading the payload back out of the FAT (mtools, no
mounting, no loop device, no privileged operation).

Honesty contract (2026-11-01, CVI_VERIFY_MEMO):

* The stock ``sdboot`` script runs ``cvi_enable_secureboot`` and then
  ``cvi_verify`` before ``bootm``; RE of the held S19kPro BL33 shows
  verification is UNCONDITIONAL (fail-closed) and the eFuse anchor is
  self-provisioned from compiled bytes on the first stock boot. An unsigned
  FIT therefore does NOT pass on any unit that has ever run the stock chain.
  This composer exists for bench/diagnostic media experiments under an
  explicit future trust-anchor decision — its manifest records that gate.
* No physical card write happens here. The intended first-party physical
  write path is the guarded Toolbox SD writer
  (``dcent_toolbox.core.sdcard_write.write_sdcard``) whose sampled readback
  includes the final partial chunk (round-3 tail fix); this script only
  names that contract and authorizes nothing.
* Staging geometry: the stock script fatloads the FIT to 0x110080000, above
  the DTB-declared RAM top 0x110000000. ``tools/arm64_boot_layout.py
  --allow-above-declared-ram`` classifies exactly that placement; the
  manifest records the classification, never physical-RAM knowledge.

Determinism: builds are byte-reproducible. With ``--source-date-epoch`` the
FAT volume id, MBR disk id and FAT directory times derive from the epoch
(mkfs.vfat -i/--invariant, mcopy under SOURCE_DATE_EPOCH + TZ=UTC, matching
build_sd_image.sh's contract); without it a fixed epoch-0 constant is used
(the default mode is deterministic too — never a random per-run id).

Support open-source mining development: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools"))
from firmware_fit_inventory import inspect_fit

FIT_NAME = "sdboot.itb"
MANIFEST_NAME = "manifest.json"
IMAGE_NAME = "cv1835-sdboot-media.img"
RECEIPT_NAME = "cv1835-sdboot-media.receipt.json"
REQUIRED_CONFIGURATION = "config@cv1835_miner_emmc"
MEDIA_SCHEMA = "dcentos.cv1835-sdboot-media/v1"
STAGING_ADDRESS = 0x110080000      # stock sdboot uimage_addr (BL33 env)
DECLARED_RAM_TOP = 0x110000000     # DTB-declared memory top (CV_BOOT_ENTRY)
SECTOR_BYTES = 512
PARTITION_START_LBA = 2048         # 1 MiB, classic alignment
FAT_TYPE_BYTE = 0x0E               # FAT16 with LBA
MAX_FIT_BYTES = 64 * 1024 * 1024
MIN_FS_BYTES = 16 * 1024 * 1024   # Enough clusters for FAT16 with mkfs.vfat defaults
FS_SLACK_BYTES = 1024 * 1024
FIXED_EPOCH = 0                    # deterministic default (never random)
MEMO_RELATIVE = ""
WRITER_CONTRACT = ("dcent_toolbox.core.sdcard_write.write_sdcard: sampled "
                   "readback including the final partial chunk (round-3 tail fix)")


class ComposerError(ValueError):
    """Any fail-closed refusal of the composition contract."""


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require_tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise ComposerError(f"required host tool {name!r} is not installed")
    return path


def _aligned_to(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _read_fit(path: Path, pin: str | None) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ComposerError(f"regular non-symlink FIT input required: {path.name}")
    with path.open("rb") as handle:
        raw = handle.read(MAX_FIT_BYTES + 1)
    if not 0 < len(raw) <= MAX_FIT_BYTES:
        raise ComposerError("FIT input must be nonempty and at most 64 MiB")
    if len(raw) < 8 or struct.unpack_from(">I", raw, 0)[0] != 0xD00DFEED:
        raise ComposerError("input is not a FIT/FDT image (magic 0xd00dfeed missing)")
    if pin is not None and _digest(raw) != pin:
        raise ComposerError("FIT bytes differ from the supplied SHA-256 pin")
    return raw


def _require_alignment(fit: bytes) -> dict:
    """The stock script boots `bootm ${uimage_addr}#config@cv1835_miner_emmc`
    — a media FIT without that configuration cannot be selected by it."""
    try:
        report = inspect_fit(fit)
    except Exception as error:  # inventory refusal is ours to wrap
        raise ComposerError(f"FIT inventory refused the input: {error}") from error
    images = {image["name"]: image for image in report["images"]}
    configurations = {entry["name"]: entry for entry in report["configurations"]}
    selected = configurations.get(REQUIRED_CONFIGURATION)
    if selected is None:
        raise ComposerError(
            f"FIT lacks the required {REQUIRED_CONFIGURATION!r} configuration; "
            "align it first with cv1835_bootstrap/boot-entry/boot_entry.py"
        )
    references = selected["references"]
    role_types = {"kernel": "kernel", "ramdisk": "ramdisk", "fdt": "flat_dt"}
    if references.keys() != role_types.keys() or any(len(names) != 1 for names in references.values()):
        raise ComposerError("FIT selector requires exactly one kernel, ramdisk and fdt")

    components = {}
    for role, required_type in role_types.items():
        image = images[references[role][0]]
        properties = image["properties"]
        if properties.get("type") != [required_type] or properties.get("arch") != ["arm64"]:
            raise ComposerError(f"FIT {role} component requires type {required_type!r} and arch 'arm64'")
        if not image["bytes"] or not image["integrity_verified"]:
            raise ComposerError(f"FIT {role} component is empty or lacks verified payload hashes")
        components[role] = {key: image[key] for key in ("name", "bytes", "sha256")}
    return {"inventory_configurations": sorted(configurations),
            "inventory_images": sorted(images), "selected_components": components}


def _fs_bytes_for(fit_bytes: int) -> int:
    return max(MIN_FS_BYTES, _aligned_to(fit_bytes + FS_SLACK_BYTES + 64 * 1024, 1024 * 1024))


def _epoch_id(epoch: int) -> str:
    return f"{epoch & 0xFFFFFFFF:08x}"


def _build_filesystem(fit: bytes, manifest: bytes, *, epoch: int,
                      workdir: Path, fs_bytes: int) -> Path:
    mkfs = _require_tool("mkfs.vfat")
    mcopy = _require_tool("mcopy")
    if fs_bytes % 1024:
        raise ComposerError("filesystem size must be a whole number of KiB")
    fs_path = workdir / "p1-fat.img"
    # mkfs.vfat -C sizes the file in 1024-byte BLOCKS (not bytes)
    subprocess.run([mkfs, "-C", "-F", "16", "-S", str(SECTOR_BYTES),
                    "-h", str(PARTITION_START_LBA),
                    "-n", "DCENTSD", "--invariant",
                    "-i", _epoch_id(epoch), str(fs_path), str(fs_bytes // 1024)],
                   check=True, capture_output=True)
    if fs_path.stat().st_size != fs_bytes:  # fail loud on any unit drift
        raise ComposerError(
            f"mkfs.vfat produced {fs_path.stat().st_size} bytes, expected {fs_bytes}")
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch), TZ="UTC")
    for name, payload in ((FIT_NAME, fit), (MANIFEST_NAME, manifest)):
        staged = workdir / name
        staged.write_bytes(payload)
        subprocess.run([mcopy, "-i", str(fs_path), "-o", str(staged), "::"],
                       check=True, capture_output=True, env=env)
    return fs_path


def _readback(fs_path: Path, names: tuple[str, ...], *, partition_one: bool = False,
              workdir: Path) -> dict[str, bytes]:
    """Read a bare filesystem or select partition 1 from the shipped disk."""
    mcopy = _require_tool("mcopy")
    command = [mcopy, "-i", str(fs_path), "-o"]
    source = "::"
    env = None
    if partition_one:
        # Use a fixed local filename from our staging directory. A byte
        # offset would let mcopy succeed with an undiscoverable partition.
        config = workdir / "partition.mtoolsrc"
        config.write_text(f'drive i: file="{IMAGE_NAME}" partition=1\n',
                          encoding="ascii")
        command = [mcopy, "-o"]
        source = "i:"
        env = dict(os.environ, MTOOLSRC=str(config.resolve()))
    recovered: dict[str, bytes] = {}
    for name in names:
        destination = workdir / f"readback-{name}"
        try:
            subprocess.run([*command, f"{source}{name}", str(destination.resolve())],
                           cwd=workdir, env=env, check=True, capture_output=True)
        except subprocess.CalledProcessError as error:
            detail = error.stderr.decode(errors="replace").strip()
            raise ComposerError(f"FAT readback of {name} failed: {detail}") from error
        recovered[name] = destination.read_bytes()
    return recovered


def _assemble_image(fs_path: Path, *, epoch: int, destination: Path) -> None:
    fs_bytes = fs_path.stat().st_size
    partition_lbas = fs_bytes // SECTOR_BYTES
    mbr = bytearray(SECTOR_BYTES)
    # partition entry 1: bootable=0, CHS heads stub, type, LBA start/size
    struct.pack_into("<B3sB3sII", mbr, 446 + 16 * 0,
                     0x00, b"\xfe\xff\xff", FAT_TYPE_BYTE, b"\xfe\xff\xff",
                     PARTITION_START_LBA, partition_lbas)
    struct.pack_into("<I", mbr, 440, epoch & 0xFFFFFFFF)  # disk signature
    mbr[510:512] = b"\x55\xaa"
    with destination.open("wb") as image, fs_path.open("rb") as filesystem:
        image.write(mbr)
        image.write(b"\x00" * ((PARTITION_START_LBA - 1) * SECTOR_BYTES))
        shutil.copyfileobj(filesystem, image)


def _verify_partition(image_path: Path, partition_bytes: int) -> None:
    with image_path.open("rb") as image:
        mbr = image.read(SECTOR_BYTES)
        if len(mbr) != SECTOR_BYTES or mbr[510:512] != b"\x55\xaa":
            raise ComposerError("assembled image lacks the DOS MBR signature")
        flags, _, kind, _, start, sectors = struct.unpack_from("<B3sB3sII", mbr, 446)
        expected = (0, FAT_TYPE_BYTE, PARTITION_START_LBA, partition_bytes // SECTOR_BYTES)
        if (flags, kind, start, sectors) != expected or any(mbr[462:510]):
            raise ComposerError("assembled image has unexpected partition 1 geometry")
        if image.seek(0, os.SEEK_END) != (start + sectors) * SECTOR_BYTES:
            raise ComposerError("assembled image length disagrees with partition 1 geometry")
        image.seek(start * SECTOR_BYTES)
        boot = image.read(SECTOR_BYTES)

    if len(boot) != SECTOR_BYTES or boot[510:512] != b"\x55\xaa":
        raise ComposerError("partition 1 lacks the FAT boot sector signature")
    sector_size, cluster_size, reserved, copies, root_entries, short_size, _, fat_size = (
        struct.unpack_from("<HBHBHHBH", boot, 11)
    )
    hidden, long_size = struct.unpack_from("<II", boot, 28)
    if (sector_size != SECTOR_BYTES or hidden != start or (short_size or long_size) != sectors
            or not cluster_size or cluster_size > 128 or cluster_size & (cluster_size - 1)
            or not all((reserved, copies, root_entries, fat_size))):
        raise ComposerError("FAT boot sector geometry disagrees with partition 1")
    root_sectors = _aligned_to(root_entries * 32, sector_size) // sector_size
    clusters = (sectors - reserved - copies * fat_size - root_sectors) // cluster_size
    if not 4085 <= clusters < 65525:
        raise ComposerError("partition 1 is outside the FAT16 cluster range")


def _publish(image_path: Path, receipt_path: Path, output_dir: Path) -> None:
    directory = os.open(output_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        # Publish the receipt last so interruption cannot leave a stale seal.
        try:
            os.unlink(RECEIPT_NAME, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.replace(image_path, IMAGE_NAME, dst_dir_fd=directory)
        os.replace(receipt_path, RECEIPT_NAME, dst_dir_fd=directory)
    finally:
        os.close(directory)


def compose_sdboot_media(fit_path: Path, output_dir: Path, *,
                         fit_sha256: str | None = None,
                         source_date_epoch: int | None = None) -> dict:
    """Build the ordinary SD image and return its sidecar receipt."""
    epoch = FIXED_EPOCH if source_date_epoch is None else int(source_date_epoch)
    if epoch < 0:
        raise ComposerError("source date epoch must be a non-negative integer")
    fit = _read_fit(fit_path, fit_sha256)
    inventory = _require_alignment(fit)
    output_dir.mkdir(parents=True, exist_ok=True)
    fs_bytes = _fs_bytes_for(len(fit))
    manifest = {
        "schema": MEDIA_SCHEMA,
        "fit": {"name": FIT_NAME, "bytes": len(fit), "sha256": _digest(fit),
                "required_configuration": REQUIRED_CONFIGURATION,
                "configuration_present": True,
                "selected_components": inventory["selected_components"]},
        "partition": {"index": 1, "type_byte": FAT_TYPE_BYTE,
                      "start_lba": PARTITION_START_LBA, "bytes": fs_bytes,
                      "filesystem": "fat16"},
        "staging": {
            "address": STAGING_ADDRESS,
            "declared_dtb_ram_top": DECLARED_RAM_TOP,
            "classification": "above_declared_ram_operator_allowed",
            "classification_tool": "tools/arm64_boot_layout.py --allow-above-declared-ram",
            "physical_memory_observed": False,
            "note": ("stock sdboot fatloads the FIT above the DTB-declared RAM "
                     "top; the classification is a recorded operator decision, "
                     "never evidence that RAM exists there"),
        },
        "boot_gate": {
            "cvi_verify": "unconditional (fail-closed)",
            "unsigned_fit_passes_stock_units": False,
            "evidence": MEMO_RELATIVE,
        },
        "physical_write": {"authorized": False, "performed": False,
                           "guarded_writer_contract": WRITER_CONTRACT},
        "determinism": {"mode": "epoch" if source_date_epoch is not None else "fixed",
                        "source_date_epoch": epoch,
                        "fat_volume_id": _epoch_id(epoch),
                        "mbr_disk_id": _epoch_id(epoch)},
        "hardware_boot_acceptance_established": False,
    }
    with tempfile.TemporaryDirectory(prefix=".cv-sdboot-media-", dir=output_dir) as tmp:
        workdir = Path(tmp).resolve()
        fs_path = _build_filesystem(fit, _json_bytes(manifest), epoch=epoch,
                                    workdir=workdir, fs_bytes=fs_bytes)
        recovered = _readback(fs_path, (FIT_NAME, MANIFEST_NAME), workdir=workdir)
        if recovered[FIT_NAME] != fit:
            raise ComposerError("FAT readback of sdboot.itb differs from the source FIT")
        if recovered[MANIFEST_NAME] != _json_bytes(manifest):
            raise ComposerError("FAT readback of manifest.json differs from the manifest")
        image_path = workdir / IMAGE_NAME
        _assemble_image(fs_path, epoch=epoch, destination=image_path)
        _verify_partition(image_path, fs_bytes)
        final = _readback(image_path, (FIT_NAME, MANIFEST_NAME),
                          partition_one=True, workdir=workdir)
        if final[FIT_NAME] != fit or final[MANIFEST_NAME] != _json_bytes(manifest):
            raise ComposerError("post-assembly readback from the final image differs")
        receipt = dict(manifest)
        receipt.update({
            "image": {"path": image_path.name, "bytes": image_path.stat().st_size,
                      "sha256": _digest_file(image_path)},
            "fit_inventory": inventory,
            "mbr_signature": "55aa",
            "readback_partition": 1,
            "readback_verified": True,
        })
        receipt_path = workdir / RECEIPT_NAME
        receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        _publish(image_path, receipt_path, output_dir)
        return receipt


def _json_bytes(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fit", type=Path, required=True,
                        help="aligned sdboot.itb (FIT carrying config@cv1835_miner_emmc)")
    parser.add_argument("--fit-sha256", default=None,
                        help="optional SHA-256 pin the input must match")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--source-date-epoch", type=int, default=None,
                        help="epoch for deterministic FAT/MBR ids and FAT times "
                             "(default: fixed epoch 0 — still deterministic)")
    args = parser.parse_args()
    try:
        receipt = compose_sdboot_media(args.fit, args.output_dir,
                                       fit_sha256=args.fit_sha256,
                                       source_date_epoch=args.source_date_epoch)
    except (OSError, ComposerError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
