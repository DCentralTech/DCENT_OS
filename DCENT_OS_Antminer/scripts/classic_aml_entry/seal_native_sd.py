#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Seal an independently read-back Classic card for the Toolbox importer.

This release-producer step needs mtools and explicit package/release trust
inputs. The resulting importer needs only the prebuilt image, its manifest
and detached signature. Source-package and outer release authorities are
separate explicit inputs so a retained package never supplies its own trust.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import stat
import struct
import sys
import zlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from classic_aml_entry import prepare_native_sd as card

native = card.native
reader = native.signed.layout.reader
SCHEMA = "dcentos.classic-native-sd-release/v1"
PURPOSE = "classic-resident-recovery-native-boot"
ENTRY = {
    "resident_recovery_entry_required": True, "insertion_only_boot_proven": False,
    "vendor_outer_fatload_bounded": False, "trusted_verified_media_required": True,
    "outer_autoscr_crc": "verify absent (-1) or enabled (1); verify=no (0) disables it",
    "console_forces_verify_yes_before_autoscr": True, "bootloader_authenticates_guard": False,
    "boot_selector_changed": False, "burn_slot_used": False, "physical_boot_witnessed": False,
}


def unique(pairs):
    result = {}
    for key, value in pairs:
        native.signed.require(key not in result, "duplicate release JSON field")
        result[key] = value
    return result


def document(path, limit):
    raw = reader.regular_bytes(path, limit)
    value = json.loads(raw, object_pairs_hook=unique)
    native.signed.require(card.canonical(value) == raw, "canonical producer/provenance JSON required")
    return raw, value


def script(raw, command):
    native.signed.require(72 < len(raw) < native.SCRIPT_MAX, "bounded native script required")
    fields = struct.unpack(">7I4B32s", raw[:64])
    native.signed.require(fields[0] == 0x27051956 and fields[7:11] == (5, 22, 6, 0)
                          and fields[1] == zlib.crc32(raw[:4] + bytes(4) + raw[8:64])
                          and fields[3] == len(raw) - 64 and fields[6] == zlib.crc32(raw[64:])
                          and raw[64:72] == struct.pack(">II", len(command), 0) and raw[72:] == command,
                          "native script header/CRC/executable command differs")


def seal(directory, package, package_public_key, release_public_key, signing_key, provenance, output, *, release_zip=False):
    directory, output = reader._plain_path(directory), reader._plain_path(output)
    native.signed.require(directory.is_dir() and not output.exists(), "existing direct source and fresh output required")
    card_path, boot_path = directory / "NATIVE_SD.json", directory / "native/NATIVE_BOOT.json"
    card_bytes, report = document(card_path, 128 * 1024)
    boot_bytes, boot = document(boot_path, 32768)
    source_bytes, source = document(provenance, 4096)
    native.signed.require(isinstance(source, dict) and set(source) == {
        "source_commit", "source_manifest_sha256", "role_source_commit", "qualification_sha256"},
        "explicit source/role/qualification provenance required")
    for name, value in source.items():
        count = 40 if name.endswith("commit") else 64
        native.signed.require(isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(count) + "}", value),
                              "invalid source provenance digest")
    package_bytes = reader.regular_bytes(package, native.signed.MAX_PACKAGE)
    package_key = reader.regular_bytes(package_public_key, 4096)
    release_key = reader.regular_bytes(release_public_key, 4096)
    members, _ = native.signed.authenticated_package(package_bytes, package_key, native.signed.TARGET)
    native.signed.initrd_from_uimage(members["root"])
    native.signed.require(boot.get("schema") == native.SCHEMA and report.get("schema") == card.SCHEMA
                          and boot.get("board_target") == report.get("board_target") == native.signed.TARGET
                          and boot.get("package") == native.pin(package_bytes)
                          and boot.get("authenticated_manifest_sha256") == native.signed.digest(members["MANIFEST.json"])
                          and boot.get("held_bl33") == {"bytes": native.signed.RESIDENT_BYTES, "sha256": native.signed.RESIDENT_SHA}
                          and boot.get("source_package_signature_verified") is True,
                          "native producer/package/resident identity differs")
    contract = report.get("entry_contract", {})
    native.signed.require(isinstance(contract, dict) and all(card.canonical(contract.get(k)) == card.canonical(v)
                          for k, v in ENTRY.items()) and contract.get("native_report") == native.pin(boot_bytes),
                          "exact resident recovery entry/report required")
    prefix = "dcentos/native-boot/" + boot["authenticated_manifest_sha256"] + "/"
    names = {"aml_autoscript", "DCENT-CONSOLE.cmd", "DCENT-CLASSIC-README.txt"} | {
        prefix + name for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin",
                                  "boot-sd.scr", "boot-ubifs.scr", "NATIVE_BOOT.json")}
    pins = contract.get("files", {})
    native.signed.require(isinstance(pins, dict) and set(pins) in (names, names | {prefix + "NATIVE_BOOT.sig"}),
                          "exact native card file census required")
    image = directory / "native-sd.img"
    before_image = reader.regular_bytes(image, card.IMAGE_BYTES)
    native.signed.require(native.pin(before_image) == report.get("image"), "source card image differs from producer report")
    files = {}
    device = str(image) + "@@" + str(card.START * card.SECTOR)
    for name, pin in pins.items():
        body = card.run([card.TOOLS["read"], "-i", device, "::/" + name])
        native.signed.require(native.pin(body) == pin, "card member differs from producer: " + name)
        files[name] = body
    native.signed.require(files[prefix + "Image"] == members["kernel"]
                          and files[prefix + "ramdisk.uimage"] == members["root"]
                          and files[prefix + "NATIVE_BOOT.json"] == boot_bytes,
                          "authenticated package/card boot payload differs")
    if prefix + "NATIVE_BOOT.sig" in files:
        native.signed.public_key(package_key).verify(files[prefix + "NATIVE_BOOT.sig"], boot_bytes)
    payloads = {name: files[prefix + name] for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin")}
    for mode in ("sd", "ubifs"):
        script(files[prefix + "boot-" + mode + ".scr"], native.boot_command(payloads, boot, mode))
    native.signed.require(files["aml_autoscript"] == files[prefix + "boot-sd.scr"]
                          and files["DCENT-CONSOLE.cmd"] == native.launch_command(boot, "sd"),
                          "recovery script/console launcher differs")
    files["DCENT-CLASSIC-SD.json"] = card.canonical(contract)
    observed = card.verify_card(image, files)
    native.signed.require(observed == {k: report[k] for k in observed}, "independent complete card report differs")
    envelope = {"schema": SCHEMA, "purpose": PURPOSE, "board_target": native.signed.TARGET,
                "version": boot["version"], "image": {"name": "native-sd.img", **report["image"]},
                "resident_bl33": boot["held_bl33"], "kernel": boot["members"]["Image"],
                "source_dtb": boot["source_dtb"], "native_boot": boot, "native_sd": report,
                "release_source": source, "entry": ENTRY}
    metadata = card.canonical(envelope)
    native.signed.require(len(metadata) <= 128 * 1024, "release manifest exceeds bound")
    key_bytes = reader.regular_bytes(signing_key, 4096)
    key_stat = Path(signing_key).lstat()
    native.signed.require(key_stat.st_uid == os.geteuid() and key_stat.st_mode & 0o077 == 0,
                          "release signing key must be private to its owner")
    key = serialization.load_pem_private_key(key_bytes, password=None)
    native.signed.require(isinstance(key, Ed25519PrivateKey), "Ed25519 release key required")
    encoding = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    native.signed.require(key.public_key().public_bytes(*encoding) == native.signed.public_key(release_key).public_bytes(*encoding),
                          "signing key differs from explicit release authority")
    signature = key.sign(metadata)
    native.signed.public_key(release_key).verify(signature, metadata)
    inputs = [(image, card.IMAGE_BYTES, before_image), (card_path, 128 * 1024, card_bytes),
              (boot_path, 32768, boot_bytes), (Path(provenance), 4096, source_bytes),
              (Path(package), native.signed.MAX_PACKAGE, package_bytes),
              (Path(package_public_key), 4096, package_key), (Path(release_public_key), 4096, release_key),
              (Path(signing_key), 4096, key_bytes)]
    native.signed.require(all(reader.regular_bytes(p, bound) == raw for p, bound, raw in inputs), "sealing input changed")
    output.mkdir(mode=0o700)
    release_files = (("native-sd.img", before_image), ("native-sd.img.manifest.json", metadata), ("native-sd.img.sig", signature))
    for name, body in release_files:
        reader._write_new(output / name, body)
        native.signed.require(reader.regular_bytes(output / name, max(len(body), 64)) == body, "sealed output readback differs")
    archive_report = {}
    if release_zip:
        packed = io.BytesIO()
        with ZipFile(packed, "w", allowZip64=False) as archive:
            for name, body in release_files:
                member = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                member.create_system = 3
                member.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(member, body, compress_type=ZIP_DEFLATED, compresslevel=6)
        archive_bytes = packed.getvalue()
        archive_path = output / "native-sd.img.zip"
        reader._write_new(archive_path, archive_bytes)
        native.signed.require(reader.regular_bytes(archive_path, len(archive_bytes)) == archive_bytes,
                              "sealed ZIP output readback differs")
        archive_report = {"release_archive": {"path": str(archive_path), **native.pin(archive_bytes)}}
    native.signed.require(all(reader.regular_bytes(p, bound) == raw for p, bound, raw in inputs), "sealing input changed after publication")
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return {"schema": SCHEMA, "output_image": str(output / "native-sd.img"), "image": envelope["image"],
            "manifest": native.pin(metadata), "release_source": source, "complete_mtools_readback": True,
            "physical_boot_witnessed": False, **archive_report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("card-directory", "package", "package-public-key", "release-public-key", "signing-key", "source-provenance", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--release-zip", action="store_true", help="Also pack the signed release into native-sd.img.zip")
    args = parser.parse_args()
    result = seal(args.card_directory, args.package, args.package_public_key, args.release_public_key,
                  args.signing_key, args.source_provenance, args.output, release_zip=args.release_zip)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
