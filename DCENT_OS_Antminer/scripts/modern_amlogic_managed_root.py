#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Derive an exact S21 DEVELOPMENT ramdisk with a caller's SSH public key.

Only one new ordinary CPIO file is added. All existing records, including
the external-media marker, init, runtime, shadow and hardware policy, remain
byte-exact. This offline content producer neither boots init nor starts SSH.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import modern_amlogic_console_sd as console  # noqa: E402

need, pin, reader = console.need, console.pin, console.reader
SCHEMA = "dcentos.modern-aml-public-key-derived-root/v1"
SOURCE_ROOT = {"bytes": 29708013, "sha256": "22dd658649ac94b1ef9014bec25abad2d565d75e44d5dff8d3c42093b6c089bb"}
INIT = {"bytes": 465944, "sha256": "a9c31ad6b5700c97deaf184a6e0389683f79e07cb4106d9d9c3ab7338cc9604b"}
EARLY = {"bytes": 22881, "sha256": "6e993ee8b9339178971a857b2d67381c07f7d01077609b9c222cdd78915ea7e4"}
KEY_PATH = "etc/dcentos/management-authorized-key.pub"
CPIO_KEY_PATH = "./" + KEY_PATH
MARKER = "etc/dcentos/external-media-ephemeral-root"


def public_operator(raw):
    """Match the retained management worker's single Ed25519 public-line law."""
    need(type(raw) is bytes and 0 < len(raw) <= 1024 and raw.endswith(b"\n")
         and raw.count(b"\n") == 1 and b"\r" not in raw, "one bounded SSH public key line required")
    parts = raw[:-1].split(b" ", 2)
    need(len(parts) in (2, 3) and parts[0] == b"ssh-ed25519" and all(parts)
         and (len(parts) == 2 or all(32 <= byte <= 126 for byte in parts[2])),
         "option-free SSH Ed25519 public key required")
    try:
        wire = base64.b64decode(parts[1], validate=True)
    except ValueError as failure:
        raise ValueError("invalid public key base64") from failure
    need(len(wire) == 51 and wire[:4] == struct.pack(">I", 11) and wire[4:15] == b"ssh-ed25519"
         and wire[15:19] == struct.pack(">I", 32) and base64.b64encode(wire) == parts[1],
         "exact SSH Ed25519 public wire required")
    return raw


def normalized_entries(raw):
    entries = {}
    for name, entry in reader.cpio_entries(raw).items():
        name = name[2:] if name.startswith("./") else name
        if name in ("", "."):
            continue
        need(not name.startswith("/") and all(part not in ("", ".", "..") for part in name.split("/"))
             and name not in entries, "aliased CPIO namespace refused")
        entries[name] = entry
    return entries


def trailer_offset(raw):
    """Locate the real newc trailer while retaining every original record byte."""
    at = 0
    maximum_inode = 0
    while at + 110 <= len(raw):
        need(raw[at:at + 6] == b"070701", "exact newc format required")
        try:
            fields = [int(raw[at + 6 + i * 8:at + 14 + i * 8], 16) for i in range(13)]
        except ValueError as failure:
            raise ValueError("malformed newc header") from failure
        size, namesize = fields[6], fields[11]
        need(0 < namesize <= 4096 and at + 110 + namesize <= len(raw), "bounded newc name required")
        name = raw[at + 110:at + 110 + namesize]
        need(name.endswith(b"\0") and b"\0" not in name[:-1], "exact newc name terminator required")
        begin = (at + 110 + namesize + 3) & ~3
        end = (begin + size + 3) & ~3
        need(end <= len(raw), "truncated newc payload")
        if name == b"TRAILER!!!\0":
            need(size == 0 and not any(raw[end:]), "canonical empty trailer and zero padding required")
            return at, end, maximum_inode
        maximum_inode = max(maximum_inode, fields[0])
        at = end
    raise ValueError("newc trailer missing")


def insert_public_key(raw, key, epoch):
    key = public_operator(key)
    need(type(epoch) is int and 0 <= epoch <= 0xffffffff, "u32 source epoch required")
    original = normalized_entries(raw)
    need(KEY_PATH not in original, "existing operator key must not be replaced")
    for parent in ("etc", "etc/dcentos"):
        need(parent in original and original[parent][0][1] & 0o170000 == 0o040000,
             "ordinary original public-key parents required")
    offset, end, inode = trailer_offset(raw)
    need(inode < 0xffffffff, "newc inode domain exhausted")
    name = CPIO_KEY_PATH.encode() + b"\0"
    fields = [inode + 1, 0o100644, 0, 0, 1, epoch, len(key), 0, 0, 0, 0, len(name), 0]
    record = b"070701" + b"".join(f"{value:08x}".encode() for value in fields) + name
    record += bytes(-len(record) % 4)
    record += key
    record += bytes(-len(record) % 4)
    derived = raw[:offset] + record + raw[offset:end]
    derived += bytes(-len(derived) % 512)
    observed = normalized_entries(derived)
    need(set(observed) == set(original) | {KEY_PATH} and all(observed[n] == v for n, v in original.items()),
         "original CPIO member metadata or body changed")
    need(observed[KEY_PATH] == (fields, key), "derived public-key metadata differs")
    need(derived[:offset] == raw[:offset], "original CPIO record prefix changed")
    return derived, {"original_members": len(original), "derived_members": len(observed),
                     "all_original_records_and_member_metadata_unchanged": True,
                     "original_record_prefix": pin(raw[:offset]), "added_cpio_path": CPIO_KEY_PATH,
                     "added_file_mode": 0o100644, "added_file_uid_gid_nlink": [0, 0, 1],
                     "added_public_key": pin(key), "source_cpio": pin(raw), "derived_cpio": pin(derived)}


def ramdisk(cpio, epoch):
    compressed = gzip.compress(cpio, compresslevel=9, mtime=0)
    header = struct.pack(">7I4B32s", 0x27051956, 0, epoch, len(compressed), 0, 0,
                         zlib.crc32(compressed), 5, 22, 3, 1, b"DCENT S21 DEV restricted root")
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + compressed


def decode_ramdisk(raw, maximum):
    need(64 < len(raw) < 32 * 1024**2, "bounded derived ramdisk extent required")
    h = struct.unpack(">7I4B32s", raw[:64])
    need(h[0] == 0x27051956 and h[1] == zlib.crc32(raw[:4] + bytes(4) + raw[8:64])
         and h[3] == len(raw) - 64 and h[6] == zlib.crc32(raw[64:])
         and h[4:6] + h[7:11] == (0, 0, 5, 22, 3, 1),
         "derived ramdisk header/CRC/architecture/type/compression differs")
    return reader.gunzip(raw[64:], maximum)


def derive(root, key, epoch):
    console.exact(root, SOURCE_ROOT, "retained S21 ramdisk")
    original_runtime = console.userspace(root)
    raw = reader.gunzip(root[64:], console.CPIO["bytes"])
    entries = normalized_entries(raw)
    need(entries[MARKER][0][1] & 0o170000 == 0o100000 and entries[MARKER][1] == b"",
         "original external-media marker required")
    console.exact(entries["sbin/init"][1], INIT, "retained first-party PID1")
    console.exact(entries["usr/libexec/dcentos/s21-ephemeral-management.py"][1], EARLY,
                  "retained volatile management worker")
    new_cpio, changes = insert_public_key(raw, key, epoch)
    output = ramdisk(new_cpio, epoch)
    # Reparse the actual compressed result, rather than crediting a source buffer.
    reread = decode_ramdisk(output, console.CPIO["bytes"] + 4096)
    need(reread == new_cpio, "derived ramdisk compression roundtrip differs")
    report = {"schema": SCHEMA, "status": "DEVELOPMENT_DERIVED_ROOT_CONTENT_ONLY",
              "board_target": console.TARGET, "source_root": SOURCE_ROOT, "source_runtime": original_runtime,
              "source_date_epoch": epoch, "derivation": changes, "derived_ramdisk": pin(output),
              "original_init_and_early_worker_unchanged": True, "external_media_marker_unchanged": True,
              "passwords_and_mutation_policy_unchanged": True, "runtime_roles_unchanged": True,
              "operator_public_key_supplied_by_caller": True, "operator_key_ownership_proven": False,
              "runtime_development_signature_inherited_on_unchanged_roles": True,
              "new_release_signature_created": False, "normal_service_posture_forced": False,
              "early_readiness_or_storage_state_fabricated": False, "init_or_SSH_executed": False,
              "managed_card_produced": False, "physical_boot_witnessed": False, "device_contact": "none"}
    return output, report


def prepare(package, public_key, output):
    output = reader._plain_path(output)
    need(not output.exists(), "fresh derived-root output directory required")
    package_bytes = reader.regular_bytes(package, console.PACKAGE["bytes"])
    key = reader.regular_bytes(public_key, 1024)
    members, manifest = console.package_members(package_bytes)
    root, report = derive(members["root"], key, manifest["provenance"]["source_date_epoch"])
    report["source_package"] = pin(package_bytes)
    output.mkdir(mode=0o700)
    reader._write_new(output / "ramdisk.uimage", root)
    reader._write_new(output / "DERIVED_ROOT.json", console.canonical(report))
    need(reader.regular_bytes(package, console.PACKAGE["bytes"]) == package_bytes
         and reader.regular_bytes(public_key, 1024) == key, "selected derivation input changed")
    reader._sync_directory(output)
    reader._sync_directory(output.parent)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--operator-public-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.package, args.operator_public_key, args.output), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
