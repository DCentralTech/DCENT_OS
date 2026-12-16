#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose a verified Classic native SD card for the resident recovery entry.

This regular-file image carries no burn loader, INI or raw NAND writer. The
exact resident Classic recovery_from_sdcard discovers root aml_autoscript
after an operator enters that recovery/update path. Insertion-only boot is
not claimed. The vendor's initial script load has no byte cap; media must be
trusted, and its verify environment must be absent or enabled. Console entry
is separately bounded and forces verify=yes before autoscr.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from classic_aml_entry import prepare_native_boot as native

SECTOR = 512
START = 2048
IMAGE_BYTES = 64 * 1024 * 1024
PARTITION_SECTORS = IMAGE_BYTES // SECTOR - START
SCHEMA = "dcentos.classic-native-sd/v1"
TOOLS = {"mkfs": "mkfs.fat", "copy": "mcopy", "mkdir": "mmd", "list": "mdir", "read": "mtype"}


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def run(argv, *, env=None):
    result = subprocess.run(argv, capture_output=True, timeout=60, env=env)
    native.signed.require(result.returncode == 0,
                          "native SD tool failed: " + Path(argv[0]).name + ": "
                          + result.stderr[-1500:].decode(errors="replace"))
    return result.stdout


def mbr():
    result = bytearray(SECTOR)
    result[446:462] = struct.pack("<B3sB3sII", 0x80, b"\xfe\xff\xff", 0x0E,
                                  b"\xfe\xff\xff", START, PARTITION_SECTORS)
    result[510:512] = b"\x55\xaa"
    return bytes(result)


def expected_directories(files):
    result = set()
    for name in files:
        parent = Path(name).parent
        while str(parent) != ".":
            result.add(parent.as_posix())
            parent = parent.parent
    return result


def verify_card(path, files, tools=None):
    """Independent mtools lookup and complete file readback, not a FAT builder."""
    tools = TOOLS if tools is None else tools
    image = native.signed.layout.reader.regular_bytes(path, IMAGE_BYTES)
    native.signed.require(len(image) == IMAGE_BYTES and image[:SECTOR] == mbr(), "native SD MBR/size differs")
    native.signed.require(not any(image[SECTOR:START * SECTOR]), "native SD reserved gap differs from zero")
    boot = image[START * SECTOR:(START + 1) * SECTOR]
    sectors = struct.unpack_from("<H", boot, 19)[0] or struct.unpack_from("<I", boot, 32)[0]
    reserved, fats, roots, fat_size = struct.unpack_from("<H", boot, 14)[0], boot[16], struct.unpack_from("<H", boot, 17)[0], struct.unpack_from("<H", boot, 22)[0]
    cluster_size = boot[13]
    native.signed.require(boot[510:512] == b"\x55\xaa" and struct.unpack_from("<H", boot, 11)[0] == SECTOR
                          and struct.unpack_from("<I", boot, 28)[0] == START
                          and sectors == PARTITION_SECTORS and reserved > 0 and fats == 2
                          and roots > 0 and fat_size > 0 and 0 < cluster_size <= 128
                          and cluster_size & (cluster_size - 1) == 0 and boot[54:62] == b"FAT16   ",
                          "native SD FAT16 geometry differs")
    clusters = (sectors - reserved - fats * fat_size - (roots * 32 + SECTOR - 1) // SECTOR) // cluster_size
    native.signed.require(4085 <= clusters < 65525 and fat_size * SECTOR // 2 >= clusters + 2,
                          "native SD FAT16 cluster table is out of bounds")
    first_fat = (START + reserved) * SECTOR
    fat_bytes = fat_size * SECTOR
    native.signed.require(image[first_fat:first_fat + fat_bytes]
                          == image[first_fat + fat_bytes:first_fat + 2 * fat_bytes],
                          "native SD FAT copies differ")
    device = str(path) + "@@" + str(START * SECTOR)
    listing = run([tools["list"], "-a", "-b", "-s", "-i", device, "::/"]).decode("utf-8").splitlines()
    observed_files, directories = set(), set()
    for line in listing:
        native.signed.require(line.startswith("::/"), "unexpected mtools directory output")
        name = line[3:].rstrip("/")
        if line.endswith("/"):
            directories.add(name)
        else:
            native.signed.require(name not in observed_files, "duplicate FAT file name")
            observed_files.add(name)
    native.signed.require(observed_files == set(files) and directories == expected_directories(files),
                          "native SD file/directory roster differs")
    readback = {}
    for name, body in sorted(files.items()):
        actual = run([tools["read"], "-i", device, "::/" + name])
        native.signed.require(actual == body, "native SD mtools readback differs: " + name)
        readback[name] = native.pin(actual)
    return {"image": native.pin(image), "files": readback, "directories": sorted(directories),
            "mtools_complete_readback": True, "fat_clusters": clusters}


def compose_card(output, report, files, tools=None):
    tools = TOOLS if tools is None else tools
    image = output / "native-sd.img"
    fd = os.open(image, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "r+b") as stream:
        stream.truncate(IMAGE_BYTES)
        stream.write(mbr())
        stream.flush()
        os.fsync(stream.fileno())
    before = image.lstat()
    native.signed.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular SD image required")
    run([tools["mkfs"], "--invariant", "-F", "16", "-h", str(START), "-i",
         report["authenticated_manifest_sha256"][:8], "-n", "DCENTCLASS", "--offset=" + str(START),
         str(image), str(PARTITION_SECTORS // 2)])
    device = str(image) + "@@" + str(START * SECTOR)
    # mtools uses this epoch for directory and file creation timestamps.
    env = dict(os.environ, TZ="UTC", SOURCE_DATE_EPOCH=str(report["source_date_epoch"]))
    for directory in sorted(expected_directories(files), key=lambda name: (name.count("/"), name)):
        run([tools["mkdir"], "-i", device, "::/" + directory], env=env)
    with tempfile.TemporaryDirectory(prefix=".native-sd-files-", dir=output) as directory:
        source = Path(directory) / "input"
        for name, body in sorted(files.items()):
            source.write_bytes(body)
            os.utime(source, (report["source_date_epoch"], report["source_date_epoch"]))
            run([tools["copy"], "-m", "-i", device, str(source), "::/" + name], env=env)
    after = image.lstat()
    native.signed.require((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
                          and after.st_nlink == 1 and after.st_size == IMAGE_BYTES, "SD image identity changed")
    with image.open("rb") as stream:
        os.fsync(stream.fileno())
    result = verify_card(image, files, tools)
    native.signed.layout.reader._sync_directory(output)
    return result


def prepare(package, public_key, dtb, resident, output, *, tools=None, **native_options):
    reader = native.signed.layout.reader
    output = reader._plain_path(output)
    native.signed.require(not output.exists(), "native SD output must be a fresh directory")
    output.mkdir(mode=0o700)
    report = native.prepare(package, public_key, dtb, resident, output / "native", **native_options)
    prefix = report["copy_directory"].lstrip("/") + "/"
    files = {}
    for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-sd.scr", "boot-ubifs.scr"):
        raw = reader.regular_bytes(output / "native" / name, native.signed.MAX_PACKAGE)
        expected = report["scripts"][name[5:-4]] if name.endswith(".scr") else report["members"][name]
        native.signed.require(native.pin(raw) == expected, "native SD input changed: " + name)
        files[prefix + name] = raw
    manifest = reader.regular_bytes(output / "native/NATIVE_BOOT.json", 32768)
    native.signed.require(manifest == canonical(report), "native SD report changed")
    files[prefix + "NATIVE_BOOT.json"] = manifest
    if native_options.get("signing_key") is not None:
        files[prefix + "NATIVE_BOOT.sig"] = reader.regular_bytes(output / "native/publish/NATIVE_BOOT.sig", 64)
    root_script = files[prefix + "boot-sd.scr"]
    native.signed.require(64 < len(root_script) < native.SCRIPT_MAX, "recovery entry script exceeds64KiB")
    files["aml_autoscript"] = root_script
    files["DCENT-CONSOLE.cmd"] = native.launch_command(report, "sd")
    files["DCENT-CLASSIC-README.txt"] = (
        "DCENT_OS exact Classic S19j Pro native SD recovery-entry card\n"
        "No burn INI, encrypted loader, NAND writes or boot-selector changes.\n"
        "Enter the resident loader's recovery/update SD path; insertion-only boot is not qualified.\n"
        "The resident recovery_from_sdcard reads root aml_autoscript and executes it.\n"
        "Its initial fatload has no byte cap: use trusted, verified media. This root script is below64KiB.\n"
        "Default absent verify enables script CRC. An existing verify=no must be corrected to yes\n"
        "before recovery entry, or use the bounded console commands below (which force yes first).\n"
        "If boot stops, save the serial output starting with DCENT_OS Classic SD boot attempt.\n"
        "The last stage before the stop or restore message identifies the check the script reached.\n"
        "CRC detects corruption; the resident bootloader does not authenticate the RAM guard.\n"
        "Source package signature was checked by the host; this is not a secure-boot claim.\n"
        "Returning from the script leaves original NAND boot selection unchanged.\n"
        "No physical boot, storage or hashing witness is supplied by this host composition.\n\n"
        + files["DCENT-CONSOLE.cmd"].decode()).encode()
    card = {"schema": SCHEMA, "board_target": native.signed.TARGET,
            "authenticated_manifest_sha256": report["authenticated_manifest_sha256"],
            "native_report": native.pin(manifest), "image_bytes": IMAGE_BYTES,
            "partition_start_sector": START, "partition_sectors": PARTITION_SECTORS,
            "entry": "resident Classic recovery_from_sdcard -> aml_autoscript -> native booti",
            "resident_recovery_entry_required": True, "insertion_only_boot_proven": False,
            "root_script_bytes": len(root_script), "root_script_max_bytes": native.SCRIPT_MAX - 1,
            "vendor_outer_fatload_bounded": False, "trusted_verified_media_required": True,
            "outer_autoscr_crc": "verify absent (-1) or enabled (1); verify=no (0) disables it",
            "console_forces_verify_yes_before_autoscr": True,
            "package_signature_verified_by_host": True, "bootloader_authenticates_guard": False,
            "boot_selector_changed": False, "burn_slot_used": False,
            "physical_boot_witnessed": False, "device_contact": "none",
            "files": {name: native.pin(body) for name, body in sorted(files.items())}}
    files["DCENT-CLASSIC-SD.json"] = canonical(card)
    result = compose_card(output, report, files, tools)
    result.update({"schema": SCHEMA, "board_target": native.signed.TARGET,
                   "entry_contract": card, "source_date_epoch": report["source_date_epoch"]})
    reader._write_new(output / "NATIVE_SD.json", canonical(result))
    reader._write_new(output / "native-sd.img.sha256", (result["image"]["sha256"] + "  native-sd.img\n").encode())
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "public-key", "donor-dtb", "resident-bl33", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    parser.add_argument("--objcopy", default="aarch64-linux-gnu-objcopy")
    parser.add_argument("--mkimage", default="mkimage")
    args = parser.parse_args()
    try:
        result = prepare(args.package, args.public_key, args.donor_dtb, args.resident_bl33, args.output,
                         compiler=args.compiler, objcopy=args.objcopy, mkimage=args.mkimage,
                         signing_key=args.signing_key)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
