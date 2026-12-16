#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose pinned ePIC UMC STM32 boot stages and an optional management root on SD."""

from __future__ import annotations

import argparse
import json
import os
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import tempfile
from uuid import NAMESPACE_URL, uuid5
from zlib import crc32

import build_s23e_u2h_qemu_sd as model
from dcent_toolbox.core.epic_umc_sd_recovery import _FIP_ENTRY, _FIP_ROLES, _fip_roles, _gpt_header


IMAGE = "epic-umc-source-early-boot.img"
MANAGEMENT_IMAGE = "epic-umc-source-management.img"
RECEIPT = "SOURCE-SD.json"
SECTOR = 512
IMAGE_BYTES = 540053504
LINUX_GPT_TYPE = "0fc63daf-8483-4772-8e79-3d69d8477de4"
PARTITIONS = (
    ("fsbl1", 34, 1024), ("fsbl2", 1058, 1024), ("fip", 2082, 4096),
    ("rootfs", 6178, 524288), ("rootfs2", 530466, 524288),
)
PINS = {
    "tf-a.stm32": (217533, "070c4b8ee49e23a0905e0cdaf53d3c27bd5aa3cc7bd50208d89015fff50ae5e7"),
    "tee-header_v2.bin": (28, "cc84b6694b60d58237d77c708a5ef328213b7f0758ae64d605d94f2714b03af6"),
    "tee-pager_v2.bin": (294520, "166bcb611df57734da58bd9e77e16f61c98a32af01c69c8991dd9fda759ad3ea"),
    "u-boot-nodtb.bin": (1173360, "a80405d552d8e057a2f020f1d0f9b234126c4ec53f9e4e47fee839785ba76fa7"),
    "fw-config.dtb": (490, "35154f092a43843954ca64a01cd49e0f9dc8898b07106e7e91f1d717da28037a"),
    "u-boot.dtb": (85192, "9fd11a94d1446e9a0f7e4875392b60ce31d42cb72bd1a4019ecc0bd409f4aeb5"),
}
ROLE_FILES = {"bl32_header": "tee-header_v2.bin", "bl32_pager": "tee-pager_v2.bin", "bl33": "u-boot-nodtb.bin",
              "fw_config": "fw-config.dtb", "hw_config": "u-boot.dtb"}
GUIDS = {role: str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcentos/epic-umc-source-sd/v1/{role}"))
         for role in ("disk", *(entry[0] for entry in PARTITIONS))}


def _make_fip(work, pins=PINS):
    offset = 16 + (len(_FIP_ROLES) + 1) * _FIP_ENTRY.size
    toc = bytearray(struct.pack("<IIQ", 0xAA640001, 0x12345678, 0))
    payloads = []
    for identifier, role in _FIP_ROLES.items():
        body = (work / ROLE_FILES[role]).read_bytes()
        toc.extend(_FIP_ENTRY.pack(identifier, offset, len(body), 0))
        offset += len(body)
        payloads.append(body)
    toc.extend(_FIP_ENTRY.pack(bytes(16), offset, 0, 0))
    package = b"".join((toc, *payloads))
    roles, _ = _fip_roles(package)
    for role, filename in ROLE_FILES.items():
        model.runtime.need((roles[role]["bytes"], roles[role]["sha256"]) == pins[filename],
                           f"Composed FIP readback differs for {filename}")
    return package, roles


def _make_disk(work, payloads, *, name=IMAGE):
    disk = work / name
    with disk.open("xb") as output:
        output.truncate(IMAGE_BYTES)
    options = ["sgdisk", "--set-alignment=1", f"--disk-guid={GUIDS['disk']}"]
    for index, (name, first, sectors) in enumerate(PARTITIONS, 1):
        options.extend((f"--new={index}:{first}:{first + sectors - 1}", f"--typecode={index}:{LINUX_GPT_TYPE}",
                        f"--change-name={index}:{name}", f"--partition-guid={index}:{GUIDS[name]}"))
    model._run(work, *options, "--attributes=4:set:2", disk)
    with disk.open("r+b") as output:
        for name, first, sectors in PARTITIONS:
            if name not in payloads:
                continue
            body = payloads[name]
            model.runtime.need(len(body) <= sectors * SECTOR, f"{name} exceeds its SD partition")
            output.seek(first * SECTOR)
            output.write(body)
        output.flush()
        os.fsync(output.fileno())
    return disk


def _readback(work, disk, payloads):
    model._run(work, "sgdisk", "--verify", disk)
    gpt = json.loads(model._run(work, "sfdisk", "--json", disk))["partitiontable"]
    expected = [(name, first, sectors, GUIDS[name], "LegacyBIOSBootable" if name == "rootfs" else None)
                for name, first, sectors in PARTITIONS]
    observed = [(p["name"], p["start"], p["size"], p["uuid"].lower(), p.get("attrs")) for p in gpt["partitions"]]
    model.runtime.need(gpt["label"] == "gpt" and gpt["id"].lower() == GUIDS["disk"] and gpt["sectorsize"] == SECTOR
                       and observed == expected and all(p["type"].lower() == LINUX_GPT_TYPE for p in gpt["partitions"]),
                       "Source SD GPT geometry or identities differ")
    last_lba = IMAGE_BYTES // SECTOR - 1
    entries = 128 * 128
    backup_lba = last_lba - entries // SECTOR
    zero_chunk = bytes(1024 * 1024)
    with disk.open("rb") as image:
        protective_mbr = image.read(SECTOR)
        model.runtime.need(protective_mbr[510:512] == b"\x55\xaa" and protective_mbr[450] == 0xEE
                           and struct.unpack_from("<II", protective_mbr, 454) == (1, last_lba)
                           and not any(protective_mbr[462:510]), "Source SD protective MBR differs")
        primary = _gpt_header(image.read(SECTOR), 1, last_lba, 2)
        primary_entries = image.read(entries)
        image.seek(backup_lba * SECTOR)
        backup_entries = image.read(entries)
        backup = _gpt_header(image.read(SECTOR), last_lba, 1, backup_lba)
        model.runtime.need(primary == backup and primary_entries == backup_entries
                           and crc32(primary_entries) == primary[3],
                           "Primary and backup source SD GPT records differ")
        for name, first, sectors in PARTITIONS:
            image.seek(first * SECTOR)
            body = payloads.get(name, b"")
            model.runtime.need(image.read(len(body)) == body, f"{name} payload readback differs")
            remaining = sectors * SECTOR - len(body)
            while remaining:
                length = min(remaining, len(zero_chunk))
                model.runtime.need(image.read(length) == zero_chunk[:length], f"Unexpected data in {name}")
                remaining -= length
    return tuple({"name": name, "first_lba": first, "sectors": sectors} for name, first, sectors in PARTITIONS)


def build_source_sd(inputs, output, *, management_witness_directory=None, management_witness_public_key=None,
                    rail=None):
    model.ordinary._require_backend()
    inputs = model.ordinary._canonical(inputs)
    output = model.ordinary._canonical(output)
    model.runtime.need(not output.exists(), "Select a new ordinary source SD output directory")
    has_management = management_witness_directory is not None
    model.runtime.need(has_management == (management_witness_public_key is not None) == (rail is not None),
                       "Select an exact management witness directory, public key, and ePIC rail together")
    pins = {name: {"bytes": size, "sha256": digest} for name, (size, digest) in PINS.items()}
    with ExitStack() as resources:
        parent = model.ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".epic-umc-source-", dir=parent.path)))
        held = [model._capture(inputs / name, pin, work / name, resources) for name, pin in pins.items()]
        first = (work / "tf-a.stm32").read_bytes()
        fip, roles = _make_fip(work)
        (work / "fip.bin").write_bytes(fip)
        payloads = {"fsbl1": first, "fsbl2": first, "fip": fip}
        image_name = IMAGE
        output_names = ["fip.bin"]
        management = None
        if has_management:
            from build_epic_umc_management_root import ROOT_IMAGE, compose_management_root

            payloads["rootfs"], management = compose_management_root(
                work, Path(management_witness_directory), management_witness_public_key, rail,
                GUIDS["rootfs"], resources,
            )
            output_names.append(ROOT_IMAGE)
            image_name = MANAGEMENT_IMAGE
        disk = _make_disk(work, payloads, name=image_name)
        partitions = _readback(work, disk, payloads)
        for item in held:
            item.check()
        files = {name: model._digest_file(work / name) for name in (image_name, *output_names)}
        report = {"schema": "dcentos.epic-umc-source-sd/v1", "state": "source_built_early_boot_sd_prepared",
                  "board_family": "epic-umc-stm32mp153", "source_inputs": pins, "fip_roles": roles,
                  "partitions": partitions, "both_gpt_copies_match": True, "boot_partition_readback": True,
                  "root_slots_empty": True, "files": files, "device_contact": "none",
                  "physical_boot_verified": False, "permits_hardware_publication": False}
        if management is not None:
            report.update(schema="dcentos.epic-umc-source-management-sd/v1",
                          state="source_built_management_sd_prepared", root_slots_empty=False,
                          secondary_root_slot_empty=True, source_loader_default="serial marker only",
                          management_root=management)
        model._publish(parent, output, work, files, report, resources, receipt_name=RECEIPT)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True, help="Directory containing the six pinned stage files")
    parser.add_argument("--output", type=Path, required=True, help="New ordinary directory for the checked SD image")
    parser.add_argument("--management-witness-directory", type=Path, help="Verified first-party management witness")
    parser.add_argument("--management-witness-public-key", type=Path, help="Independent public key for that witness")
    parser.add_argument("--rail", choices=("antminer", "legacy-s19", "dual-antminer"),
                        help="Exact kernel and board tree for the management filesystem")
    try:
        report = build_source_sd(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"ePIC UMC source SD preparation failed: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
