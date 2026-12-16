#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bind a verified T21 lab ramdisk and authenticated stock identity to a QEMU model."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import subprocess
import tarfile

from build_s21_immersion_management_model import (
    IMAGE, KERNEL, KERNEL_SHA, LIMIT, RECEIPT, SIGNATURE, STOCK_WITNESS, _ramdisk_from_uimage,
    cpio_upsert, gunzip, gzip_deterministic, indexed_cpio, pin, regular_bytes, sign_manifest, verify_signature,
)
from dcent_toolbox.core.amlogic_model_lineage import MODEL_DAEMON_PATH, T21_LAB_KEY_SHA256
from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import process_stock_boot_inputs
from dcent_toolbox.core.s23_hydro_model_media import T21, verify_management


def build(args):
    stock = process_stock_boot_inputs(T21.target, args.stock_bmu, "inspect")["receipt"]
    if (stock["source_bmu"]["sha256"] != T21.stock["sha256"] or stock["stock_subtype"] != T21.stock["subtype"]
            or not stock["selected_inner_bmu_and_component_signatures_verified"]):
        raise ValueError("Authenticated T21 FR-1.20 Amlogic member required")
    archive = regular_bytes(args.source, 64 * 1024**2)
    custody = regular_bytes(args.source_receipt, 8192)
    if pin(archive) != T21.lab_archive or pin(custody)["sha256"] != T21.lab_receipt_sha256:
        raise ValueError("Exact T21 lab archive and original custody receipt required")
    verify_signature(custody, regular_bytes(args.source_signature, 64), args.source_public_key,
                     key_sha256=T21_LAB_KEY_SHA256, key_name="T21 lab custody key")
    evidence = json.loads(custody)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
        name = "sysupgrade-am3-t21/root"
        members = [item for item in source if item.name == name]
        if len(members) != 1 or not members[0].isfile() or not 64 < members[0].size <= LIMIT:
            raise ValueError("Exact T21 packaged ramdisk required")
        compressed = _ramdisk_from_uimage(source.extractfile(members[0]).read())
    root_pin = {"bytes": len(compressed), "sha256": hashlib.sha256(compressed).hexdigest()}
    if root_pin != evidence["exact_gzip_cpio_after_64_byte_uboot_header"]:
        raise ValueError("T21 lab ramdisk differs from the signed custody receipt")

    kernel = regular_bytes(args.model_kernel, LIMIT)
    daemon = regular_bytes(args.model_daemon, LIMIT)
    if pin(kernel)["sha256"] != KERNEL_SHA or pin(daemon)["sha256"] != T21.daemon_sha256:
        raise ValueError("Pinned first-party AArch64 model kernel and daemon required")
    config_path = Path(__file__).with_name("fixtures") / "t21_amlogic_management_model.toml"
    config = config_path.read_bytes()
    if pin(config)["sha256"] != T21.config_sha256:
        raise ValueError("Pinned T21 loopback configuration required")

    cpio = gunzip(compressed, 256 * 1024**2)
    entries = indexed_cpio(cpio)
    for name in ("init", "sbin/init", "etc/dcentos-early-init.sh", "etc/init.d/S82dcentrald"):
        _, fields, content = entries[name]
        if (fields[1:5] != [stat.S_IFREG | 0o755, 0, 0, 1]
                or pin(content)["sha256"] != evidence["root_members"][name]["sha256"]):
            raise ValueError(f"Exact T21 protected boot entry required for {name}")
    disabled = b"#!/bin/sh\nexit 0\n"
    replacements = {
        "etc/dcentrald.toml": config, MODEL_DAEMON_PATH: daemon,
        "etc/init.d/S40network": b"#!/bin/sh\n[ \"$1\" != start ] || ip link set lo up\n",
        "etc/init.d/S50dropbear": disabled, "etc/init.d/S70ip_reporter": disabled,
        "etc/init.d/S80dashboard": disabled, "etc/init.d/S81mcp": disabled,
    }
    if any(not stat.S_ISREG(entries[name][1][1]) or entries[name][1][2:5] != [0, 0, 1]
           for name in replacements):
        raise ValueError("Expected root-owned T21 model inputs")
    updates = {entries[name][0]: content for name, content in replacements.items()}
    updates[STOCK_WITNESS] = (json.dumps(T21.stock, sort_keys=True) + "\n").encode()
    root = gzip_deterministic(cpio_upsert(cpio, updates))
    if T21.ramdisk_sha256 is not None and pin(root)["sha256"] != T21.ramdisk_sha256:
        raise ValueError("T21 management ramdisk differs from the qualified bytes")
    receipt = {
        "schema": T21.management_schema, "board_target": T21.target, "platform": T21.platform,
        "source_development_archive": pin(archive), "source_lab_receipt_sha256": T21.lab_receipt_sha256,
        "stock_identity_evidence": T21.stock, "hardware_policy": "management-only", "network": "isolated-loopback",
        "physical_boot_authorized": False, "install_authorized": False, "model_daemon": pin(daemon),
        "payloads": {IMAGE: pin(root), KERNEL: pin(kernel)},
    }
    encoded = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
    signature = sign_manifest(encoded, args.signing_key)
    verify_signature(encoded, signature, args.public_key)
    args.output.mkdir(mode=0o700)
    for name, payload in ((IMAGE, root), (KERNEL, kernel), (SIGNATURE, signature), (RECEIPT, encoded)):
        with (args.output / name).open("xb") as file:
            file.write(payload)
    return verify_management(args.output, args.public_key, model=T21)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("build", "verify"):
        child = actions.add_parser(action, allow_abbrev=False)
        flags = ["output", "public-key"]
        if action == "build":
            flags.extend(("stock-bmu", "source", "source-receipt", "source-signature", "source-public-key",
                          "model-kernel", "model-daemon", "signing-key"))
        for flag in flags:
            child.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = build(args) if args.action == "build" else verify_management(args.output, args.public_key, model=T21)
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"T21 Amlogic management model refused: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
