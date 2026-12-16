#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect held CV1835 boot entry or align an unsigned diagnostic FIT config.

Offline bytes only. No vendor code, signing, eFuse, device access or installation.
Support open-source mining development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / "tools"))
from firmware_fit_inventory import inspect_fit
from vnish_aml_boot_package.vnish_aml_boot_package import parse_fdt

MAX_INPUT = 64 * 1024 * 1024
BL33_UUID = bytes.fromhex("d6d0eea7fcead54b97829934f234b6e4")
KNOWN_BL33 = "71c680e16c75167fd584339da0aacfb2a7a3aa9908d0eb98056fb37939682dc0"
CONFIG = "config@cv1835_miner_emmc"
SOURCE_CONFIG = "dcentos"


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def plain(path: Path) -> Path:
    path = path.absolute()
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("symlinked input/output paths are not admitted")
    return path


def pinned(path: Path, expected: str) -> bytes:
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("complete lowercase SHA-256 pin required")
    path = plain(path)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_INPUT:
            raise ValueError("bounded nonempty regular input required")
        raw = source.read(MAX_INPUT + 1)
        after = os.fstat(source.fileno())
    identity = lambda item: (item.st_dev, item.st_ino, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    if identity(before) != identity(after) or len(raw) != before.st_size or digest(raw) != expected:
        raise ValueError("input changed or differs from supplied SHA-256")
    return raw


def inspect_fip(raw: bytes) -> dict:
    """Bound the standard TF-A table; vendor stages remain uninterpreted."""
    if not 56 <= len(raw) <= MAX_INPUT:
        raise ValueError("FIP size outside bounds")
    magic, serial, flags = struct.unpack_from("<IIQ", raw)
    if magic != 0xaa640001:
        raise ValueError("standard TF-A FIP magic absent")
    entries, seen = [], set()
    for ordinal in range(65):
        position = 16 + ordinal * 40
        if position + 40 > len(raw):
            raise ValueError("truncated FIP table")
        uuid, offset, size, entry_flags = struct.unpack_from("<16sQQQ", raw, position)
        if uuid == bytes(16):
            if size or entry_flags or not position + 40 <= offset <= len(raw):
                raise ValueError("invalid FIP terminator")
            table_end, payload_end = position + 40, offset
            break
        if ordinal == 64 or uuid in seen or not size or offset + size > len(raw):
            raise ValueError("duplicate UUID, oversized table or invalid FIP span")
        seen.add(uuid)
        entries.append({"uuid_bytes": uuid.hex(), "offset": offset, "bytes": size,
                        "flags": entry_flags, "sha256": digest(raw[offset:offset + size])})
    if not entries:
        raise ValueError("empty FIP")
    ordered = sorted(entries, key=lambda item: item["offset"])
    end = table_end
    for entry in ordered:
        if entry["offset"] < end or entry["offset"] + entry["bytes"] > payload_end:
            raise ValueError("FIP spans overlap table/each other or exceed terminal extent")
        end = entry["offset"] + entry["bytes"]
    result = {"sha256": digest(raw), "bytes": len(raw), "header": {"magic": magic,
              "serial": serial, "flags": flags}, "table_end": table_end,
              "payload_end": payload_end, "entries": entries, "bl33": None,
              "compiled_route_profile": None, "authentication_verified": False}
    match = next((item for item in entries if item["uuid_bytes"] == BL33_UUID.hex()), None)
    if match is None:
        return result
    packed = raw[match["offset"]:match["offset"] + match["bytes"]]
    if not packed.startswith(b"LZMA"):
        return result
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 * 1024 * 1024)
    try:
        expanded = decoder.decompress(packed[4:], max_length=8 * 1024 * 1024 + 1)
    except lzma.LZMAError as error:
        raise ValueError("invalid or memory-limited BL33 LZMA") from error
    if len(expanded) > 8 * 1024 * 1024 or not decoder.eof or decoder.unused_data:
        raise ValueError("BL33 LZMA exceeds bounds, is truncated or has trailing data")
    result["bl33"] = {"expanded_bytes": len(expanded), "expanded_sha256": digest(expanded),
                      "wrapper": "LZMA + FORMAT_ALONE"}
    if digest(expanded) == KNOWN_BL33:
        result["compiled_route_profile"] = {
            "identity": "held-s19xp-20221031-cv1835-uboot",
            "required_configuration": CONFIG, "sd_filename": "sdboot.itb",
            "bootcmd": "cvi_update || run emmcboot",
            "saved_environment_observed": False,
            "sdboot_default_selection_established": False,
            "external_cvi_verify_required_by_compiled_sdboot": True,
            "trust_transition_excluded": "compiled sdboot also invokes cvi_enable_secureboot; never run here"}
    return result


def inspect_entry(fip: bytes, fit: bytes) -> dict:
    firmware, inventory = inspect_fip(fip), inspect_fit(fit)
    route = firmware["compiled_route_profile"]
    return {"schema": "dcentos.cv1835-boot-entry/v1", "fip": firmware, "fit": inventory,
            "required_configuration_present": (any(item["name"] == CONFIG for item in
                inventory["configurations"]) if route else None),
            "authentication_verified": False, "execution_observed": False,
            "hardware_boot_acceptance_established": False}


def node_values(raw: bytes) -> dict:
    return {path: {key: value[0] for key, value in props.items()}
            for path, props in parse_fdt(raw)[1].items()}


def reserve_map(raw: bytes) -> bytes:
    header, _ = parse_fdt(raw)
    position = header["reserve_offset"]
    for _ in range(1024):
        if position + 16 > header["total_size"]:
            break
        address, size = struct.unpack_from(">QQ", raw, position)
        position += 16
        if address == size == 0:
            return raw[header["reserve_offset"]:position]
    raise ValueError("unbounded FDT reservation map")


def eligible_fit(raw: bytes) -> dict:
    inventory = inspect_fit(raw)
    header, nodes = parse_fdt(raw)
    if header["total_size"] != len(raw) or any(item["carrier"] != "data" for item in inventory["images"]):
        raise ValueError("alignment requires a complete inline FIT without external data")
    if any(part.startswith("signature") for path in nodes for part in path.split("/")):
        raise ValueError("signed FIT/configuration rewrite is excluded")
    if not inventory["all_image_hashes_verified"]:
        raise ValueError("all component integrity hashes must verify")
    if inventory["default_configuration"] != SOURCE_CONFIG:
        raise ValueError("expected first-party dcentos default configuration")
    source = nodes.get("/configurations/" + SOURCE_CONFIG, {})
    if {key: source.get(key, (None, 0))[0] for key in ("kernel", "ramdisk", "fdt")} != {
            "kernel": b"kernel\0", "ramdisk": b"ramdisk\0", "fdt": b"fdt\0"}:
        raise ValueError("expected explicit first-party kernel/ramdisk/fdt references")
    if "/configurations/" + CONFIG in nodes:
        raise ValueError("required alias already exists; input is not an unaligned candidate")
    if any(path.startswith("/configurations/" + SOURCE_CONFIG + "/") for path in nodes):
        raise ValueError("source configuration with child nodes is excluded")
    return inventory


def align_fit(raw: bytes, output: Path, *, fdtput: str = "fdtput", fip_sha256: str | None = None) -> dict:
    """Add one unsigned alias; prove every original property byte survives."""
    before_inventory = eligible_fit(raw)
    before = node_values(raw)
    output = plain(output)
    if output.exists() or not output.parent.is_dir():
        raise ValueError("output directory must be absent with an existing parent")
    alias = "/configurations/" + CONFIG
    commands = []
    with tempfile.TemporaryDirectory(prefix=".cv-fit-align-", dir=output.parent) as temporary:
        stage = Path(temporary)
        image = stage / "sdboot.itb"
        image.write_bytes(raw)
        def run(arguments: list[str]) -> None:
            result = subprocess.run([fdtput, *arguments], capture_output=True, text=True, timeout=30, check=False)
            commands.append({"argv": [fdtput, *arguments], "returncode": result.returncode,
                             "stdout": result.stdout, "stderr": result.stderr})
            if result.returncode:
                raise ValueError("fdtput failed: " + result.stderr)
        run(["-c", str(image), alias])
        for key, value in before["/configurations/" + SOURCE_CONFIG].items():
            if len(value) > 4096:
                raise ValueError("configuration property exceeds bounded command size")
            run(["-t", "bx", str(image), alias, key, *[f"{byte:02x}" for byte in value]])
        derived = image.read_bytes()
        after = node_values(derived)
        if (set(after) != set(before) | {alias} or any(after[path] != props for path, props in before.items())
                or after[alias] != before["/configurations/" + SOURCE_CONFIG]
                or reserve_map(raw) != reserve_map(derived)):
            raise ValueError("derivative changed original property bytes or reservations")
        before_header, after_header = parse_fdt(raw)[0], parse_fdt(derived)[0]
        if any(before_header[key] != after_header[key] for key in
               ("version", "last_compatible_version", "boot_cpu")):
            raise ValueError("derivative changed FDT interpretation fields")
        inventory = inspect_fit(derived)
        if not inventory["all_image_hashes_verified"] or inventory["default_configuration"] != SOURCE_CONFIG:
            raise ValueError("derivative integrity/default changed")
        receipt = {"schema": "dcentos.cv1835-fit-config-alignment/v1", "source_sha256": digest(raw),
                   "source_bytes": len(raw), "output_sha256": digest(derived), "output_bytes": len(derived),
                   "fip_sha256": fip_sha256,
                   "source_configuration": SOURCE_CONFIG, "added_configuration": CONFIG,
                   "original_node_count": len(before), "all_original_property_bytes_preserved": True,
                   "reservation_map_preserved": True, "component_payloads_preserved": [
                       {"name": item["name"], "bytes": item["bytes"], "sha256": item["sha256"]}
                       for item in before_inventory["images"]], "commands": commands,
                   "authentication_verified": False, "execution_observed": False,
                   "hardware_boot_acceptance_established": False}
        (stage / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        output.mkdir(mode=0o700)
        try:
            for path in stage.iterdir():
                path.replace(output / path.name)
        except BaseException:
            for path in output.iterdir():
                path.unlink()
            output.rmdir()
            raise
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "align"))
    parser.add_argument("--fip", required=True, type=Path)
    parser.add_argument("--fip-sha256", required=True)
    parser.add_argument("--fit", required=True, type=Path)
    parser.add_argument("--fit-sha256", required=True)
    parser.add_argument("--output-directory", type=Path)
    args = parser.parse_args()
    try:
        fip, fit = pinned(args.fip, args.fip_sha256), pinned(args.fit, args.fit_sha256)
        report = inspect_entry(fip, fit)
        if args.action == "align":
            if not report["fip"]["compiled_route_profile"] or args.output_directory is None:
                raise ValueError("alignment requires the exact observed boot profile and an output directory")
            report["alignment"] = align_fit(fit, args.output_directory, fip_sha256=digest(fip))
        elif args.output_directory is not None:
            raise ValueError("inspect does not create an output directory")
        print(json.dumps(report, indent=2))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
