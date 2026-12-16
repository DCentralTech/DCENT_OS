#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Copy measured outside-SITE first-party sources into a private supplement.

No target writes, source execution, archive extraction, network or publishing.
This covers the nine audited assets and recipe/license context, not firmware
source completeness or a legal-compliance determination.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path, PurePosixPath

PROJECT = Path(__file__).resolve().parent.parent
OVERLAY = "br2_external_dcentos/board/zynq/rootfs-overlay/"
ASSETS = (
    ("dcentos-tools", OVERLAY + "root/web/server.py", "root/web/server.py"),
    ("dcentos-tools", OVERLAY + "root/web/mcp_server.py", "root/web/mcp_server.py"),
    ("dcentos-tools", OVERLAY + "root/web/static/diagnostic-banner.js", "root/web/static/diagnostic-banner.js"),
    ("dcentos-tools", OVERLAY + "root/web/static/diagnostic.html", "root/web/static/diagnostic.html"),
    ("dcentos-tools", OVERLAY + "root/web/static/recovery.html", "root/web/static/recovery.html"),
    ("am2-nand-window", "scripts/lib/am2_ota_boot.py", "usr/libexec/dcentos/am2_ota_boot.py"),
    ("am2-nand-window", "scripts/prepare_am2_fabric_boot.py", "usr/libexec/dcentos/prepare_am2_fabric_boot.py"),
    ("am2-nand-window", OVERLAY + "usr/libexec/dcentos/am2-native-ota.sh", "usr/libexec/dcentos/am2-native-ota.sh"),
    ("am2-nand-window", OVERLAY + "usr/sbin/dcent-am2-ota-rollback", "usr/sbin/dcent-am2-ota-rollback"),
)
CONTEXT = ("LICENSE", "br2_external_dcentos/packages/dcentos-tools/dcentos-tools.mk",
           "br2_external_dcentos/packages/am2-nand-window/am2-nand-window.mk")
LEGAL_PACKAGES = (
    ("sources/dcentos-tools-0.1.0", "dcentos-tools-0.1.0.tar.gz"),
    ("sources/am2-nand-window-1.0.0", "am2-nand-window-1.0.0.tar.gz"),
    ("host-sources/m4-1.4.20", "0001-parenthesize-qualifier-generic-declarations.patch"),
    ("host-sources/dtc-1.7.2", "0001-preserve-search-input-qualifiers.patch"),
    ("host-sources/libunistring-1.4.1", "0001-parenthesize-qualifier-generic-declarations.patch"),
    ("sources/libubootenv-0.3.6", "0001-bound-ubi-volume-and-sysfs-parsing.patch"),
)
LEGAL_FILES = ("README", "manifest.csv", "buildroot.config", "legal-info.sha256") + tuple(
    directory + "/" + name for directory, name in LEGAL_PACKAGES
) + tuple(directory + "/series" for directory, _ in LEGAL_PACKAGES[2:])
MAX_INPUT = 16 * 1024 * 1024
LIMITS = ["Only nine audited direct-install text assets, project LICENSE and two package recipes are copied.",
          "Existing legal-info archives and patches are hashed and referenced, not copied or extracted.",
          "Buildroot/toolchain/Rust/post-build/overlay/transitive dependencies remain distinct source-closure work.",
          "This is neither whole-firmware source completeness nor a legal-compliance determination."]


def plain(path):
    path = Path(os.path.abspath(path))
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("symlink path component: " + str(path))
    return path


def observe(root, relative, text=False):
    name = PurePosixPath(relative)
    if name.is_absolute() or ".." in name.parts or str(name) != relative:
        raise ValueError("input path must be canonical and relative")
    path = plain(root / relative)
    initial = path.stat()
    if not stat.S_ISREG(initial.st_mode) or initial.st_size > MAX_INPUT:
        raise ValueError("input must be a bounded regular file: " + relative)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        opened = os.fstat(source.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("input ceased to be a regular file: " + relative)
        raw = source.read(MAX_INPUT + 1)
        final = os.fstat(source.fileno())
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_size,
                             item.st_mtime_ns, item.st_ctime_ns)
    if (len(raw) > MAX_INPUT or identity(initial) != identity(opened)
            or identity(opened) != identity(final) or identity(final) != identity(path.stat())):
        raise ValueError("input changed while reading: " + relative)
    if text:
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("source is not UTF-8 text: " + relative) from error
        if b"\0" in raw:
            raise ValueError("binary/bytecode source is excluded: " + relative)
    metadata = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "mode": stat.S_IMODE(opened.st_mode)}
    return raw, metadata, identity(opened)


def copy_source(output, relative, body):
    destination = output / "sources" / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as stream:
        stream.write(body)
    destination.chmod(0o644)
    os.utime(destination, (0, 0))


def export(project_root, buildroot_output, output):
    project_root, buildroot_output, output = plain(project_root), plain(buildroot_output), plain(output)
    target, legal = buildroot_output / "target", buildroot_output / "legal-info"
    if output.is_relative_to(target):
        raise ValueError("supplement output must be outside the target tree")
    if output.exists():
        raise ValueError("output must be a fresh directory")
    source_inputs, target_inputs, legal_inputs, records = {}, {}, {}, []
    for package, source, installed in ASSETS:
        original = observe(project_root, source, text=True)
        emitted = observe(target, installed, text=True)
        if original[0] != emitted[0]:
            raise ValueError("installed target bytes differ from source: " + installed)
        source_inputs[source], target_inputs[installed] = original, emitted
        records.append({"package": package, "source": source, "installed": installed,
                        "source_metadata": original[1], "installed_metadata": emitted[1]})
    for source in CONTEXT:
        source_inputs[source] = observe(project_root, source, text=True)
    for relative in LEGAL_FILES:
        legal_inputs[relative] = observe(legal, relative)
    inventory = {}
    for line in legal_inputs["legal-info.sha256"][0].decode("utf-8").splitlines():
        checksum, separator, relative = line.partition("  ")
        if not separator or not re.fullmatch(r"[0-9a-f]{64}", checksum) or relative in inventory:
            raise ValueError("invalid/duplicate legal-info SHA-256 inventory entry")
        inventory[relative] = checksum
    for relative, original in legal_inputs.items():
        if relative != "legal-info.sha256" and inventory.get(relative) != original[1]["sha256"]:
            raise ValueError("retained legal-info bytes differ from SHA-256 inventory: " + relative)
    for directory, filename in LEGAL_PACKAGES[2:]:
        entries = legal_inputs[directory + "/series"][0].decode("utf-8").splitlines()
        if filename not in entries:
            raise ValueError("retained external patch is missing from series: " + filename)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir(mode=0o700)
    # Output is private and incomplete until the final manifest is created.
    for relative, original in source_inputs.items():
        copy_source(output, relative, original[0])
        copied = observe(output, "sources/" + relative, text=True)
        if copied[0] != original[0] or copied[1]["mode"] != 0o644:
            raise ValueError("exported source bytes/mode differ: " + relative)
    for root, inputs, kind in ((project_root, source_inputs, "source"),
                               (target, target_inputs, "target"), (legal, legal_inputs, "legal-info")):
        for relative, original in inputs.items():
            if observe(root, relative) != original:
                raise ValueError(kind + " input changed during export: " + relative)
    manifest = {"schema": "dcent.local-package-source-supplement.v1", "status": "complete",
                "direct_install_assets": records,
                "copied_sources": [{"source": relative, **original[1], "export_mode": 0o644,
                                    "export_path": "sources/" + relative}
                                   for relative, original in source_inputs.items()],
                "retained_legal_info": [{"path": relative, **original[1]}
                                        for relative, original in legal_inputs.items()],
                "source_target_joins_verified_before_and_after": True, "target_writes": False,
                "source_execution": False, "archive_extraction": False, "network_or_publication": False,
                "limitations": LIMITS}
    with (output / "manifest.json").open("x") as stream:
        stream.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Support open-source mining development: https://d-central.tech/fund/")
    parser.add_argument("--project-root", type=Path, default=PROJECT)
    parser.add_argument("--buildroot-output", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        manifest = export(args.project_root, args.buildroot_output, args.output)
        print(json.dumps({"status": manifest["status"], "direct_install_assets": len(ASSETS),
                          "copied_source_files": len(manifest["copied_sources"]),
                          "manifest": str(args.output / "manifest.json")}, sort_keys=True))
        return 0
    except (OSError, ValueError, UnicodeError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
