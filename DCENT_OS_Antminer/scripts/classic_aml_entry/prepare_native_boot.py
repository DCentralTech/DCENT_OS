#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare signed 7-MTD Amlogic images for the held loader's native booti path.

Supports all four 7-MTD Amlogic A113D targets (`am3-s19jpro-aml`, `am3-s19jproa`,
`am3-s19jproplus`, `am3-s19kpro`) that share the exact pinned kernel 4.9.113,
AXG DTB, and 7-MTD `mtd6` (`nvdata` / `ubi0:nvdada_log`) layout.

The exact held BL33 has no `hash` command or `source` alias. Its normal bootm
entry also applies the vendor secure-monitor signature gate. This route uses
bounded loads, a returning first-party SHA256 application and normal booti with
a legacy ramdisk and plaintext FDT. SD and existing nvdata UBIFS scripts use
the same exact bytes. No raw MTD writer exists here; `mtd0..mtd5` are never
mutated. CRC32 detects corruption of the guard, not authenticity or secure boot.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:
    import tomllib
except ImportError:
    import tomli as tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from classic_aml_entry import prepare_signed as signed
from classic_aml_entry import native_fdt

HERE = Path(__file__).resolve().parent
GUARD_ADDRESS = 0x07800000
GUARD_MAX = 0x10000
CRC_ADDRESS = 0x0781F000
BOOT_ENV_ADDRESS = 0x07820000
BOOT_ENV_MAX = 0x10000
BOOT_ENV_CRC = BOOT_ENV_ADDRESS + BOOT_ENV_MAX
BOOT_ENV_READBACK_CRC = BOOT_ENV_CRC + 4
BOOT_ENV_KEYS = "verify bootargs dtb_mem_addr fdt_high initrd_high"
SCRIPT_ADDRESS = 0x07C00000
SCRIPT_MAX = 0x10000
SCHEMA = "dcentos.classic-native-boot/v1"
SLOT_AGNOSTIC_TOKEN = "slot-ab"
SLOT_AGNOSTIC_COPY_DIR = "/dcentos/native-boot/slot-${dcent_slot}"
VALID_UBIFS_SLOTS = ("slot-a", "slot-b", SLOT_AGNOSTIC_TOKEN)

# All four 7-MTD Amlogic A113D targets share the byte-identical held kernel
# (KERNEL_SHA) and DTB (FDT_SHA) verified by require-exact-build-inputs.sh.
ADMITTED_7MTD_TARGETS = {
    "am3-s19jpro-aml": {
        "build_targets": ("am3-s19jpro-aml", "dcentos_am3_s19jpro_aml_defconfig"),
        "label": "Classic",
        "publication_scope": "classic-existing-nvdata-boot-files/v1",
        "allow_a7_empty_pool": False,
    },
    "am3-s19jproa": {
        "build_targets": ("am3-s19jproa", "dcentos_am3_s19jproa_defconfig"),
        "label": "S19j Pro A126",
        "publication_scope": "amlogic-7mtd-nvdata-boot-files/v1",
        "allow_a7_empty_pool": True,
    },
    "am3-s19jproplus": {
        "build_targets": ("am3-s19jproplus", "dcentos_am3_s19jproplus_defconfig"),
        "label": "S19j Pro+ 120",
        "publication_scope": "amlogic-7mtd-nvdata-boot-files/v1",
        "allow_a7_empty_pool": True,
    },
    "am3-s19kpro": {
        "build_targets": (
            "am3-s19kpro",
            "am3-s19kpro-nopic",
            "dcentos_am3_s19kpro_nopic_defconfig",
        ),
        "label": "S19k Pro NoPic",
        "publication_scope": "amlogic-7mtd-nvdata-boot-files/v1",
        "allow_a7_empty_pool": True,
    },
}


def _target_spec(target: str) -> dict:
    spec = ADMITTED_7MTD_TARGETS.get(target)
    signed.require(
        spec is not None,
        f"unadmitted 7-MTD native-boot target: {target!r} "
        f"(admitted: {', '.join(sorted(ADMITTED_7MTD_TARGETS))})",
    )
    return spec


def _package_members_for_target(raw: bytes, target: str) -> dict[str, bytes]:
    if target == signed.TARGET:
        return signed.package_members(raw)
    signed.require(0 < len(raw) <= signed.MAX_PACKAGE, "package size exceeds 7-MTD bound")
    prefix = f"sysupgrade-{target}/"
    members: dict[str, bytes] = {}
    directories: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                signed.require(
                    member.name.startswith(prefix) or member.name == prefix[:-1],
                    f"package has a foreign or unsafe member path for {target}",
                )
                signed.require(not member.pax_headers, "extended tar member metadata refused")
                if member.isdir():
                    signed.require(
                        member.name.rstrip("/") == prefix[:-1]
                        and member.name.rstrip("/") not in directories,
                        "unexpected or duplicate package directory",
                    )
                    directories.add(member.name.rstrip("/"))
                    continue
                name = member.name[len(prefix):]
                signed.require(
                    member.isfile() and name in signed.MEMBERS and name not in members,
                    "package member is unexpected, duplicated or indirect",
                )
                limit = signed.MAX_PACKAGE if name in ("kernel", "root") else 65536
                signed.require(0 < member.size <= limit, "package member size exceeds bound")
                body = archive.extractfile(member).read(limit + 1)
                signed.require(len(body) == member.size, "short package member")
                members[name] = body
            signed.require(
                len(raw) >= archive.offset + 1024 and not any(raw[archive.offset:]),
                "nonzero/short tar padding or concatenated archive",
            )
    except tarfile.TarError as error:
        raise ValueError("plain sysupgrade tar required") from error
    signed.require(set(members) == signed.MEMBERS, f"complete signed {target} package required")
    return members


def authenticated_package_for_target(raw: bytes, caller_public_key: bytes, target: str):
    """Authenticate a signed 7-MTD sysupgrade package for any admitted 7-MTD target."""
    spec = _target_spec(target)
    if target == signed.TARGET:
        return signed.authenticated_package(raw, caller_public_key, target)
    prefix = f"sysupgrade-{target}/"
    members = _package_members_for_target(raw, target)
    key = signed.public_key(caller_public_key)
    embedded = signed.public_key(members["release_ed25519.pub"])
    encoding = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    signed.require(
        key.public_bytes(*encoding) == embedded.public_bytes(*encoding),
        "embedded key differs from caller-pinned key",
    )
    try:
        key.verify(members["MANIFEST.sig"], members["MANIFEST.json"])
    except (InvalidSignature, ValueError) as error:
        raise ValueError("current package signature is invalid") from error
    manifest = signed.layout.reader.object_json(members["MANIFEST.json"])
    for field, expected in {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": "sysupgrade",
        "board_family": "am3",
        "board": target,
        "board_target": target,
    }.items():
        signed.require(
            type(manifest.get(field)) is type(expected) and manifest[field] == expected,
            f"signed package {field} differs",
        )
    signed.require(
        manifest.get("status") in ("release", "production", "stable"),
        "signed release posture required",
    )
    signed.require(type(manifest.get("installable")) is bool, "explicit package installation status required")
    signed.require(isinstance(manifest.get("version"), str) and manifest["version"].strip(), "package version required")
    provenance = manifest.get("provenance")
    signed.require(
        isinstance(provenance, dict) and provenance.get("build_target") in spec["build_targets"],
        f"exact source build target required for {target}",
    )
    signed.require(
        re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", str(provenance.get("source_commit", "")))
        and provenance.get("source_tree_state") in ("clean", "exact_git_object_snapshot"),
        "authenticated source provenance required",
    )
    signed.require(
        type(provenance.get("source_date_epoch")) is int
        and provenance["source_date_epoch"] >= 0
        and type(provenance.get("source_commit_epoch")) is int
        and provenance["source_commit_epoch"] == provenance["source_date_epoch"],
        "source epoch provenance differs",
    )
    payloads = manifest.get("payloads")
    names = {
        "kernel": "kernel",
        "rootfs": "root",
        "metadata": "METADATA",
        "verification_key": "release_ed25519.pub",
    }
    signed.require(isinstance(payloads, dict) and set(payloads) == set(names), "exact signed payload roster required")
    for role, name in names.items():
        row = payloads[role]
        signed.require(
            isinstance(row, dict)
            and set(row) == {"path", "size", "sha256"}
            and row["path"] == prefix + name
            and type(row["size"]) is int
            and row["size"] == len(members[name])
            and row["sha256"] == signed.digest(members[name]),
            f"signed payload differs: {role}",
        )
    sums = {}
    for line in members["SHA256SUMS"].decode("ascii").splitlines():
        parts = line.split("  ")
        signed.require(
            len(parts) == 2 and parts[1] in names.values() and parts[1] not in sums,
            "invalid package checksum roster",
        )
        sums[parts[1]] = parts[0]
    signed.require(
        sums == {name: signed.digest(members[name]) for name in names.values()},
        "package checksum roster differs",
    )
    signed.require(
        signed.digest(members["kernel"]) == signed.layout.KERNEL_SHA,
        "exact held A113D 7-MTD kernel required",
    )
    return members, manifest


def initrd_from_uimage_for_target(raw: bytes, target: str) -> bytes:
    """Validate uImage ramdisk CPIO markers and startup config for any admitted 7-MTD target."""
    spec = _target_spec(target)
    if target == signed.TARGET:
        return signed.initrd_from_uimage(raw)
    signed.require(64 < len(raw) <= signed.MAX_INITRD + 64, "rootfs uImage exceeds entry bound")
    fields = struct.unpack(">7I4B32s", raw[:64])
    body = raw[64:]
    signed.require(
        fields[0] == 0x27051956
        and fields[1] == zlib.crc32(raw[:4] + bytes(4) + raw[8:64])
        and fields[3] == len(body)
        and fields[6] == zlib.crc32(body)
        and (fields[4], fields[5], *fields[7:11]) == (0, 0, 5, 22, 3, 1),
        "rootfs uImage header, CRC, architecture or ramdisk type differs",
    )
    entries = {}
    for name, entry in signed.layout.reader.cpio_entries(
        signed.layout.reader.gunzip(body, signed.MAX_CPIO)
    ).items():
        name = name[2:] if name.startswith("./") else name
        if name in ("", ".") and entry[0][1] & 0o170000 == 0o040000:
            continue
        signed.require(
            all(part not in ("", ".", "..") for part in name.split("/")) and name not in entries,
            "aliased rootfs path",
        )
        entries[name] = entry

    def regular(name: str) -> bytes:
        signed.require(
            name in entries
            and entries[name][0][1] & 0o170000 == 0o100000
            and entries[name][0][4] == 1
            and entries[name][0][2:4] == [0, 0],
            f"regular rootfs marker required: {name}",
        )
        for parent in Path(name).parents:
            parent_str = parent.as_posix()
            signed.require(
                parent_str not in entries or entries[parent_str][0][1] & 0o170000 == 0o040000,
                "rootfs marker parent is not a directory",
            )
        return entries[name][1]

    signed.require(
        regular("etc/dcentos/board_target").strip() == target.encode(),
        "rootfs board target differs from authenticated package",
    )
    signed.require(regular("etc/dcentos/release-image").strip(), "release image marker required")
    try:
        config = tomllib.loads(regular("etc/dcentrald.toml").decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError("invalid signed startup config") from error
    mining, platform = config.get("mining"), config.get("platform")
    signed.require(isinstance(mining, dict), "startup config mining section required")
    mining_enabled = mining.get("enabled")
    if mining_enabled is False:
        pass
    elif spec["allow_a7_empty_pool"] and mining_enabled is True:
        pool = config.get("pool")
        pools = config.get("pools")
        empty_pool = (
            (isinstance(pool, dict) and str(pool.get("url", "")).strip() == "")
            or (
                isinstance(pools, list)
                and len(pools) > 0
                and all(isinstance(p, dict) and str(p.get("url", "")).strip() == "" for p in pools)
            )
        )
        signed.require(empty_pool, "A7 enabled=true startup config must ship with an empty pool URL")
    else:
        raise ValueError("entry image must boot idle (mining.enabled=false or A7 empty pool)")
    signed.require(
        isinstance(platform, dict) and platform.get("board_target") == target,
        "startup config target differs",
    )
    return body


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def itest_u32(address, value):
    """Compare exactly four LE bytes through the measured halfword reader.

    This resident's itest.l dereference is LDR X0 and reads eight bytes.
    Its itest.w path uses LDRH W0, so two comparisons avoid adjacent state.
    """
    signed.require(type(address) is int and address % 2 == 0 and 0 < address < 0xfffffffe
                   and type(value) is int and 0 <= value <= 0xffffffff,
                   "bounded aligned u32 comparison required")
    return [f"itest.w *0x{address:x} == 0x{value & 0xffff:x} &&",
            f"itest.w *0x{address + 2:x} == 0x{value >> 16:x} &&"]


def memory_preflight():
    """Admit the donor's 80MiB BL31 pool with a dynamic 3–4MiB raw size.

    Native rounding maps this entire range to the same4MiB pool. BL32 is
    absent in this delivery profile; the broader pure decoder is separate.
    Actual register values are read, never supplied or changed by the card.
    """
    return ["itest.w *0xff80024c == 0x0 &&",  # Raw BL32 KiB count.
            "itest.w *0xff80024e -ge 0xc00 &&",
            "itest.w *0xff80024e -le 0x1000 &&",
            *itest_u32(0xff800254, 0x05000000)]


def compose(package, public_key, dtb, resident, *, target=signed.TARGET, slot=None):
    spec = _target_spec(target)
    if slot is not None:
        signed.require(
            slot in VALID_UBIFS_SLOTS,
            f"invalid 7-MTD UBIFS slot: {slot!r} (expected slot-a, slot-b, or slot-ab)",
        )
    members, manifest = authenticated_package_for_target(package, public_key, target)
    if target == signed.TARGET:
        signed.require(
            resident is not None and len(resident) == signed.RESIDENT_BYTES
            and signed.digest(resident) == signed.RESIDENT_SHA,
            "exact held Classic BL33 source required",
        )
        # Reuse the current signed entry's independent kernel, rootfs and memory
        # checks; no direct-entry execution or descriptor is used by this route.
        signed.compose(package, public_key, signed.TARGET, dtb, resident)
        initrd = signed.initrd_from_uimage(members["root"])
    else:
        if resident is not None:
            signed.require(
                len(resident) == signed.RESIDENT_BYTES and signed.digest(resident) == signed.RESIDENT_SHA,
                "resident BL33 digest differs from held A113D loader",
            )
        signed.require(signed.digest(dtb) == signed.layout.FDT_SHA, "exact held A113D 7-MTD DTB required")
        kernel = members["kernel"]
        signed.require(
            len(kernel) == 14960648
            and struct.unpack_from("<QQQ", kernel, 8) == (signed.layout.KERNEL_ADDRESS, 0xF2B000, 0xA)
            and kernel[56:60] == b"ARM\x64",
            "7-MTD A113D kernel effective extent differs",
        )
        initrd = initrd_from_uimage_for_target(members["root"], target)
    # The bounded loader probes one extra byte to detect an oversized file.
    # Keep that byte below the reserved ramoops boundary even when the
    # authenticated initrd size is exactly page-aligned.
    start = (signed.layout.INITRD_HIGH - 1 - len(initrd)) & ~4095
    ramdisk_address = start - 64
    donor_nodes, _ = signed.layout.reader.parse_fdt(dtb)
    final_dtb = native_fdt.boot_fdt(donor_nodes, signed.layout.BOOTARGS, start, start + len(initrd))
    allocated_fdt = (len(final_dtb) + 0x5000 + 4095) & ~4095
    signed.require(signed.layout.FDT_ADDRESS + allocated_fdt + 1 <= ramdisk_address,
                   "legacy ramdisk header overlaps final DTB")
    files = {"Image": members["kernel"], "ramdisk.uimage": members["root"], "final.dtb": final_dtb}
    spans = [
        (signed.layout.KERNEL_ADDRESS, signed.layout.KERNEL_ADDRESS + 0xF2B000),
        (signed.layout.FDT_ADDRESS, signed.layout.FDT_ADDRESS + allocated_fdt + 1),
        (ramdisk_address, ramdisk_address + len(members["root"]) + 1),
        (GUARD_ADDRESS, GUARD_ADDRESS + GUARD_MAX), (CRC_ADDRESS, CRC_ADDRESS + 4),
        (BOOT_ENV_ADDRESS, BOOT_ENV_READBACK_CRC + 4),
        (SCRIPT_ADDRESS, SCRIPT_ADDRESS + SCRIPT_MAX),
        (0x05000000, 0x05400000), (0x07400000, 0x07500000),
    ]
    for index, (begin, end) in enumerate(spans):
        signed.require(0 < begin < end <= 0x10000000, "native boot memory span exceeds DRAM")
        for other_begin, other_end in spans[:index]:
            signed.require(end <= other_begin or other_end <= begin, "native boot memory spans overlap")
    identity = hashlib.sha256(members["MANIFEST.json"]).hexdigest()
    if slot == SLOT_AGNOSTIC_TOKEN:
        copy_dir = SLOT_AGNOSTIC_COPY_DIR
    elif slot is not None:
        copy_dir = f"/dcentos/native-boot/{slot}"
    else:
        copy_dir = "/dcentos/native-boot/" + identity
    report = {
        "schema": SCHEMA, "board_target": target,
        "authenticated_manifest_sha256": identity, "package": pin(package),
        "held_bl33": pin(resident) if resident is not None else None,
        "source_dtb": pin(dtb),
        "native_fdt_profile": native_fdt.PROFILE, "native_fdt_node_renames": native_fdt.RENAMES,
        "native_memory_profile": {"dram_bytes_required": 0x10000000,
                                  "bl31_base": 0x05000000, "raw_bl31_bytes_range": [0x300000, 0x400000],
                                  "rounded_bl31_pool_bytes": 0x400000, "raw_bl32_bytes": 0,
                                  "physical_registers_observed": False},
        "copy_directory": copy_dir,
        "addresses": {"Image": signed.layout.KERNEL_ADDRESS, "ramdisk.uimage": ramdisk_address,
                      "final.dtb": signed.layout.FDT_ADDRESS, "boot-guard.bin": GUARD_ADDRESS},
        "members": {name: pin(body) for name, body in files.items()},
        "native_commands": ["fatload", "ubi", "ubifsmount", "ubifsumount", "ubifsload", "crc32", "itest",
                            "dcache", "icache", "go", "env", "cmp", "setenv", "booti", "autoscr", "echo"],
        "script_address": SCRIPT_ADDRESS, "script_max_bytes": SCRIPT_MAX,
        "guard_crc32_is_authentication": False, "bootloader_authenticates_guard": False,
        "source_package_signature_verified": True, "boot_selector_changed": False,
        "vendor_data_reformatted": False, "device_contact": "none", "physical_boot_witnessed": False,
        "version": manifest["version"],
        "source_date_epoch": manifest["provenance"]["source_date_epoch"],
        "publication_scope": spec["publication_scope"],
    }
    if slot is not None:
        report["ubifs_slot"] = slot
    return files, report


def guard_header(files, report):
    lines = ["/* Authenticated package-specific pure-RAM SHA256 inputs. */"]
    for role, name in (("KERNEL", "Image"), ("RAMDISK", "ramdisk.uimage"), ("FDT", "final.dtb")):
        lines += [f"#define DCENT_{role}_BYTES {len(files[name])}ULL",
                  f"#define DCENT_{role}_ADDRESS 0x{report['addresses'][name]:x}ULL",
                  f"static const unsigned char dcent_{role.lower()}_sha[32] = {{"
                  + ",".join(f"0x{value:02x}" for value in hashlib.sha256(files[name]).digest()) + "};"]
    return ("\n".join(lines) + "\n").encode()


def build_guard(header, compiler="aarch64-linux-gnu-gcc", objcopy="aarch64-linux-gnu-objcopy"):
    # Resident AArch64 U-Boot reserves x18 for gd across returning `go` calls.
    # Generic AAPCS64's platform-register freedom is insufficient here.
    with tempfile.TemporaryDirectory(prefix="classic-boot-guard-") as directory:
        work = Path(directory)
        (work / "boot-inputs.h").write_bytes(header)
        (work / "entry.ld").write_text(
            f"ENTRY(dcent_boot_guard)\nSECTIONS {{ . = 0x{GUARD_ADDRESS:x}; "
            ".text : { KEEP(*(.text.entry)) *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } "
            "/DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) } }\n")
        argv = [compiler, "-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic",
                "-fno-pie", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-ffixed-x18", "-mgeneral-regs-only",
                "-mstrict-align", "-fno-tree-loop-distribute-patterns", "-nostdlib", "-static", "-no-pie",
                "-Wl,--build-id=none", "-Wl,-T," + str(work / "entry.ld"), "-I", str(work), "-I", str(HERE),
                str(HERE / "boot_guard.c"), "-o", str(work / "guard.elf")]
        run = subprocess.run(argv, capture_output=True, timeout=60)
        signed.require(run.returncode == 0, "native SHA256 guard build failed: " + run.stderr[-2000:].decode(errors="replace"))
        elf = (work / "guard.elf").read_bytes()
        signed.require(elf[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", elf, 18)[0] == 183
                       and struct.unpack_from("<Q", elf, 24)[0] == GUARD_ADDRESS,
                       "guard ELF architecture or entry differs")
        run = subprocess.run([objcopy, "-O", "binary", str(work / "guard.elf"), str(work / "guard.bin")],
                             capture_output=True, timeout=30)
        signed.require(run.returncode == 0, "native guard binary extraction failed")
        raw = (work / "guard.bin").read_bytes()
        signed.require(0 < len(raw) < GUARD_MAX, "native guard and probe exceed their bounded RAM span")
        return raw, elf


def boot_command(files, report, mode):
    signed.require(mode in ("sd", "ubifs"), "unknown native boot source")
    directory = report["copy_directory"]
    signed.require(
        re.fullmatch(r"/dcentos/native-boot/(?:[0-9a-f]{64}|slot-[ab]|slot-\$\{dcent_slot\})", directory),
        "noncanonical native boot directory",
    )
    # Close a possible launcher-owned UBIFS mount before the guarded chain.
    # A missing mount may make unmount fail, so it must stay outside that chain.
    lines = ["ubifsumount"] if mode == "ubifs" else []
    source_manifest = directory.rsplit("/", 1)[1]
    label = _target_spec(report.get("board_target", signed.TARGET))["label"]
    lines += [f"echo 'DCENT_OS {label} {mode.upper()} boot attempt {source_manifest}'",
              f"echo 'DCENT_OS {label} checking resident memory layout'"]
    preflight = memory_preflight()
    if mode == "ubifs":
        preflight += [f"echo 'DCENT_OS {label} opening the nvdata filesystem' &&",
                      "ubi part nvdata &&", "ubifsmount ubi0:nvdada_log &&"]
    loads = []
    loader = "fatload mmc 0:1" if mode == "sd" else "ubifsload"
    for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
        count = len(files[name])
        address = report["addresses"][name]
        loads += [f"echo 'DCENT_OS {label} loading {name}' &&",
                  f"{loader} 0x{address:x} {directory}/{name} 0x{count + 1:x} &&",
                  f"test \"${{filesize}}\" = \"{count:x}\" &&"]
    crc = zlib.crc32(files["boot-guard.bin"])
    # The exact crc32 hash function byte-swaps its result before copying the
    # four digest bytes to RAM (0x108a588 REV W0). Compare their two native
    # little-endian halfwords without consuming the following RAM word.
    crc_word = int.from_bytes(crc.to_bytes(4, "big"), "little")
    checks = [f"echo 'DCENT_OS {label} checking the boot guard CRC' &&",
              f"crc32 0x{GUARD_ADDRESS:x} 0x{len(files['boot-guard.bin']):x} 0x{CRC_ADDRESS:x} &&"]
    checks += itest_u32(CRC_ADDRESS, crc_word)
    # The resident can continue into vendor recovery when autoscr returns.
    # Use the bounded text export. The old binary/checksum export can use the
    # resident build's ENV_SIZE instead of the caller's requested size.
    checksum = f"crc32 0x{BOOT_ENV_ADDRESS:x} 0x{BOOT_ENV_MAX:x}"
    checks += [
        f"echo 'DCENT_OS {label} verifying the Linux payloads' &&",
        "dcache flush &&", "icache flush &&", f"go 0x{GUARD_ADDRESS:x} &&",
        f"echo 'DCENT_OS {label} saving resident boot settings' &&",
        f"env export -t -s 0x{BOOT_ENV_MAX:x} 0x{BOOT_ENV_ADDRESS:x} {BOOT_ENV_KEYS} &&",
        f"{checksum} 0x{BOOT_ENV_CRC:x}; then",
    ]
    boot = [
        f"echo 'DCENT_OS {label} preparing the Linux boot settings' &&",
        "setenv verify yes &&",
        "setenv bootargs 'console=ttyAML0,115200n8 rdinit=/init' &&",
        f"setenv dtb_mem_addr 0x{signed.layout.FDT_ADDRESS:x} &&",
        "setenv fdt_high ffffffffffffffff &&", "setenv initrd_high ffffffffffffffff &&",
        f"echo 'DCENT_OS {label} calling Linux booti' &&",
        f"booti 0x{signed.layout.KERNEL_ADDRESS:x} 0x{report['addresses']['ramdisk.uimage']:x} 0x{signed.layout.FDT_ADDRESS:x}",
    ]
    # Clear only the temporary settings so absent originals stay absent.
    # Keep the operands of each Hush short-circuit list on the same line.
    restore = [
        f"echo 'DCENT_OS {label} restoring resident boot settings'",
        f"if {checksum} 0x{BOOT_ENV_READBACK_CRC:x} && "
        f"cmp.b 0x{BOOT_ENV_CRC:x} 0x{BOOT_ENV_READBACK_CRC:x} 4; then",
        f"    env delete {BOOT_ENV_KEYS}",
        f"    if env import -t 0x{BOOT_ENV_ADDRESS:x} 0x{BOOT_ENV_MAX:x}; then",
        f"        echo 'DCENT_OS {label} saved boot settings imported'",
        "    else",
        "        echo 'DCENT_OS could not restore the saved boot environment'",
        "    fi",
        "else",
        "    echo 'DCENT_OS saved boot environment checksum changed'",
        "fi",
    ]
    lines += [
        "if " + " ".join(preflight).removesuffix(" &&") + "; then",
        "    if " + " ".join(loads).removesuffix(" &&") + "; then",
        "        if " + " ".join(checks),
        "            " + " ".join(boot),
        *("            " + line for line in restore),
        "        fi",
        "    fi",
        "fi",
        "echo 'DCENT_OS native boot stopped; original NAND boot selection is unchanged'",
        "false",
    ]
    return ("\n".join(lines) + "\n").encode()


def launch_command(report, mode):
    """Bound the legacy script and enable its data CRC BEFORE autoscr."""
    signed.require(mode in ("sd", "ubifs"), "unknown native launch source")
    directory = report["copy_directory"]
    signed.require(
        re.fullmatch(r"/dcentos/native-boot/(?:[0-9a-f]{64}|slot-[ab]|slot-\$\{dcent_slot\})", directory),
        "noncanonical native boot directory",
    )
    count = report["scripts"][mode]["bytes"]
    signed.require(type(count) is int and 64 < count < SCRIPT_MAX, "native script and probe exceed RAM allocation")
    label = _target_spec(report.get("board_target", signed.TARGET))["label"]
    lines = ["ubifsumount"] if mode == "ubifs" else []
    lines.append(f"echo 'DCENT_OS {label} console checking resident memory layout'")
    checks = memory_preflight() + ["setenv verify yes &&"]
    if mode == "ubifs":
        checks += ["ubi part nvdata &&", "ubifsmount ubi0:nvdada_log &&"]
    loader = "fatload mmc 0:1" if mode == "sd" else "ubifsload"
    checks += [f"echo 'DCENT_OS {label} console loading the native script' &&",
               f"{loader} 0x{SCRIPT_ADDRESS:x} {directory}/boot-{mode}.scr 0x{count + 1:x} &&",
               f"test \"${{filesize}}\" = \"{count:x}\" &&",
               f"echo 'DCENT_OS {label} console submitting the native script to autoscr' &&",
               f"autoscr 0x{SCRIPT_ADDRESS:x}"]
    lines += [" ".join(checks),
              "echo 'DCENT_OS native launch returned; original NAND boot selection is unchanged'", "false"]
    return ("\n".join(lines) + "\n").encode()


def prepare(package, public_key, dtb, resident, output, *, compiler="aarch64-linux-gnu-gcc",
            objcopy="aarch64-linux-gnu-objcopy", mkimage="mkimage", signing_key=None,
            target=signed.TARGET, slot=None):
    reader = signed.layout.reader
    inputs = [(package, signed.MAX_PACKAGE), (public_key, 4096), (dtb, 65536)]
    if resident is not None:
        inputs.append((resident, signed.RESIDENT_BYTES))
    raw = [reader.regular_bytes(path, limit) for path, limit in inputs]
    resident_bytes = raw[3] if resident is not None else None
    files, report = compose(raw[0], raw[1], raw[2], resident_bytes, target=target, slot=slot)
    header = guard_header(files, report)
    guard, elf = build_guard(header, compiler, objcopy)
    files["boot-guard.bin"] = guard
    report["members"]["boot-guard.bin"] = pin(guard)
    report["guard_crc32"] = f"{zlib.crc32(guard):08x}"
    files["boot-inputs.h"] = header
    files["boot-guard.elf"] = elf
    files["release.tar"] = raw[0]
    for mode in ("sd", "ubifs"):
        files[f"boot-{mode}.cmd"] = boot_command(files, report, mode)
    output = reader._plain_path(output)
    signed.require(not output.exists(), "native boot output must be a fresh directory")
    output.mkdir(mode=0o700)
    for name, body in files.items():
        reader._write_new(output / name, body)
    script_label = f"DCENT {_target_spec(target)['label']} native "
    for mode in ("sd", "ubifs"):
        run = subprocess.run([mkimage, "-A", "arm64", "-O", "linux", "-T", "script", "-C", "none",
                              "-n", (script_label + mode)[:32], "-d", f"boot-{mode}.cmd", f"boot-{mode}.scr"],
                             cwd=output, capture_output=True, timeout=30,
                             env=dict(os.environ, SOURCE_DATE_EPOCH=str(report["source_date_epoch"])))
        signed.require(run.returncode == 0, "native boot script build failed")
        script = reader.regular_bytes(output / f"boot-{mode}.scr", SCRIPT_MAX)
        fields = struct.unpack(">7I4B32s", script[:64])
        signed.require(fields[0] == 0x27051956 and fields[7:11] == (5, 22, 6, 0)
                       and fields[1] == zlib.crc32(script[:4] + bytes(4) + script[8:64])
                       and fields[3] == len(script) - 64 and fields[6] == zlib.crc32(script[64:]),
                       "native script image metadata or CRC differs")
        report.setdefault("scripts", {})[mode] = pin(script)
    for mode in ("sd", "ubifs"):
        reader._write_new(output / f"launch-{mode}.cmd", launch_command(report, mode))
    report_bytes = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    reader._write_new(output / "NATIVE_BOOT.json", report_bytes)
    if signing_key is not None:
        key_bytes = reader.regular_bytes(signing_key, 4096)
        key_stat = Path(signing_key).lstat()
        signed.require(key_stat.st_uid == os.geteuid() and key_stat.st_mode & 0o077 == 0,
                       "native envelope signing key must be private to its owner")
        key = serialization.load_pem_private_key(key_bytes, password=None)
        signed.require(isinstance(key, Ed25519PrivateKey), "native envelope requires an Ed25519 key")
        encoding = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        signed.require(key.public_key().public_bytes(*encoding) == signed.public_key(raw[1]).public_bytes(*encoding),
                       "native envelope key differs from authenticated release authority")
        signature = key.sign(report_bytes)
        bundle = output / "publish"
        bundle.mkdir(mode=0o700)
        for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-sd.scr", "boot-ubifs.scr"):
            body = reader.regular_bytes(output / name, signed.MAX_PACKAGE)
            reader._write_new(bundle / name, body)
        reader._write_new(bundle / "NATIVE_BOOT.json", report_bytes)
        reader._write_new(bundle / "NATIVE_BOOT.sig", signature)
        signed.require(reader.regular_bytes(signing_key, 4096) == key_bytes, "native signing key changed")
        reader._sync_directory(bundle)
    signed.require(all(reader.regular_bytes(path, limit) == before for (path, limit), before in zip(inputs, raw)),
                   "native boot source changed")
    signed.require(all(reader.regular_bytes(output / name, signed.MAX_PACKAGE) == body for name, body in files.items()),
                   "native boot output readback differs")
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "public-key", "donor-dtb", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--resident-bl33", type=Path, default=None)
    parser.add_argument("--target", default=signed.TARGET, choices=tuple(ADMITTED_7MTD_TARGETS))
    parser.add_argument("--slot", default=None, choices=VALID_UBIFS_SLOTS,
                        help="Optional A/B UBIFS slot mode (slot-ab for dynamic slot-${dcent_slot}, slot-a, or slot-b); defaults to hash-addressed directory")
    parser.add_argument("--compiler", default="aarch64-linux-gnu-gcc")
    parser.add_argument("--objcopy", default="aarch64-linux-gnu-objcopy")
    parser.add_argument("--mkimage", default="mkimage")
    parser.add_argument("--signing-key", type=Path, help="Optional matching release Ed25519 key; seals an existing-nvdata publication bundle")
    args = parser.parse_args()
    if args.target == signed.TARGET and args.resident_bl33 is None:
        parser.error("--resident-bl33 is required for am3-s19jpro-aml")
    try:
        report = prepare(args.package, args.public_key, args.donor_dtb, args.resident_bl33, args.output,
                         compiler=args.compiler, objcopy=args.objcopy, mkimage=args.mkimage,
                         signing_key=args.signing_key, target=args.target, slot=args.slot)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
