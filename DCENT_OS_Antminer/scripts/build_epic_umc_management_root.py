#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose a read-only ePIC UMC development filesystem from the signed witness."""

import json
from pathlib import Path
import tarfile
from uuid import NAMESPACE_URL, uuid5

import build_epic_umc_qemu_sd as qemu
import build_s23e_u2h_qemu_sd as model
from dcent_toolbox.core.epic_umc_root_handoff import BOARD_FILENAME, ROOT_BYTES, ROOT_IMAGE, verify_native_memory
from dcent_toolbox.core.flattened_device_tree import parse_fdt


EPOCH = 1700000000
BOARD_PIN = qemu._pin(62623, "eb0b8e48ce43ab3138e315ae438466f228d054eecc0b36bf2f2a055ee00143ec")
ROLE_FILES = {
    "bin/busybox": 0o755, "usr/bin/dcentrald": 0o755, "etc/dcentrald.toml": 0o644,
    "etc/passwd": 0o644, "etc/group": 0o644,
}
INIT_SOURCE = Path(__file__).with_name("epic_umc_development_root_init.c")
MANAGEMENT_SOURCE = Path(__file__).with_name("epic_umc_development_root_init.sh")


def _root_tar(root, output):
    def metadata(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = "root"
        entry.mtime = EPOCH
        if entry.isdir():
            entry.mode = 0o755
        elif entry.issym():
            entry.mode = 0o777
        return entry

    with tarfile.open(output, "x", format=tarfile.GNU_FORMAT) as archive:
        archive.add(root, arcname=".", filter=metadata)


def _read_filesystem(work, root, filesystem):
    model._run(work, "e2fsck", "-f", "-n", filesystem)
    readback = work / "root-readback"
    files = {}
    for path in sorted(p for p in root.rglob("*") if p.is_symlink()):
        relative = path.relative_to(root).as_posix()
        inode = model._run(work, "debugfs", "-R", f"stat /{relative}", filesystem)
        target = path.readlink().as_posix()
        model.runtime.need(f'Fast link dest: "{target}"'.encode() in inode,
                           f"Development root filesystem link differs for /{relative}")
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(root).as_posix()
        if readback.exists():
            readback.unlink()
        model._run(work, "debugfs", "-R", f"dump /{relative} {readback.name}", filesystem)
        pin = model._digest_file(path)
        model.runtime.need(readback.is_file() and model._digest_file(readback) == pin,
                           f"Development root filesystem readback differs for /{relative}")
        files[relative] = pin
    return files


def compose_management_root(work, witness, public_key, rail, root_guid, resources):
    model.runtime.need(rail in qemu.KERNELS, "Select an exact ePIC management rail")
    kernel_rail, kernel_bytes, kernel_sha = qemu.KERNELS[rail]
    kernel_path = f"rails/{kernel_rail}/zImage"
    board_path = f"rails/{kernel_rail}/board.dtb"
    root = work / "management-root"
    for directory in ("proc", "sys", "dev", "run", "tmp", "data", "boot/extlinux", "sbin",
                      "bin", "etc", "usr/bin", "usr/libexec"):
        (root / directory).mkdir(parents=True, exist_ok=True)

    held = []
    for source, path, pin in (
        (witness / "sealed/MANIFEST.json", work / "witness.json", qemu.MANIFEST),
        (witness / "sealed/MANIFEST.sig", work / "witness.sig", qemu.MANIFEST_SIGNATURE),
        (public_key, work / "witness.pub", qemu.WITNESS_KEY),
    ):
        held.append(model._capture(source, qemu._pin(*pin), path, resources))
    model._run(work, "openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "witness.pub",
               "-in", "witness.json", "-sigfile", "witness.sig")
    files = json.loads((work / "witness.json").read_bytes())
    model.runtime.need(files["schema"] == qemu.WITNESS_SCHEMA, "Unexpected ePIC UMC witness schema")
    signed = files["files"]
    sources = {
        kernel_path: ("boot/zImage", qemu._pin(kernel_bytes, kernel_sha), 0o644),
        board_path: (f"boot/{BOARD_FILENAME}", BOARD_PIN, 0o644),
    }
    for relative, mode in ROLE_FILES.items():
        name = f"deterministic-model/root/{relative}"
        sources[name] = (relative, qemu._pin(signed[name]["size"], signed[name]["sha256"]), mode)
    for name, (relative, pin, mode) in sources.items():
        model.runtime.need(signed[name] == {"size": pin["bytes"], "sha256": pin["sha256"]},
                           f"Signed witness differs for {name}")
        held.append(model._capture(witness / name, pin, root / relative, resources))
        (root / relative).chmod(mode)
    verify_native_memory(parse_fdt((root / f"boot/{BOARD_FILENAME}").read_bytes()))

    root_argument = f"root=PARTUUID={root_guid}"
    model._run(work, "arm-linux-gnueabihf-gcc", "-static", "-Os", "-Wall", "-Wextra", "-Werror",
               "-march=armv7-a", "-marm", "-mfpu=vfpv3-d16", f'-DEPIC_DISK_ROOT="{root_argument}"',
               "-o", root / "sbin/init", INIT_SOURCE)
    (root / "sbin/init").chmod(0o755)
    (root / "bin/epic-root-log").symlink_to("../sbin/init")
    (root / "bin/sh").symlink_to("busybox")
    (root / "etc/mtab").symlink_to("/proc/mounts")
    script = root / "usr/libexec/epic-root-management"
    script.write_bytes(MANAGEMENT_SOURCE.read_bytes())
    script.chmod(0o755)
    bootargs = (f"{root_argument} rootwait rootfstype=ext4 ro init=/sbin/init "
                "console=ttySTM0,115200 dcent.epic_root=umc-v1284")
    boot_config = root / "boot/extlinux/extlinux.conf"
    boot_config.write_text(
        "default dcent-epic-root\n"
        "label dcent-epic-root\n"
        "  kernel /boot/zImage\n"
        f"  devicetree /boot/{BOARD_FILENAME}\n"
        f"  append {bootargs}\n",
        encoding="ascii",
    )
    boot_config.chmod(0o644)

    root_tar = work / "management-root.tar"
    _root_tar(root, root_tar)
    filesystem = work / ROOT_IMAGE
    with filesystem.open("xb") as stream:
        stream.truncate(ROOT_BYTES)
    fs_uuid = str(uuid5(NAMESPACE_URL, f"https://d-central.tech/dcentos/epic-umc-root/v1/{rail}"))
    model._run(work, "env", f"E2FSPROGS_FAKE_TIME={EPOCH}", "mke2fs", "-q", "-F", "-t", "ext2", "-b", "4096",
               "-m", "0", "-U", fs_uuid, "-E", f"root_owner=0:0,hash_seed={fs_uuid}", "-d", root_tar, filesystem)
    readback = _read_filesystem(work, root, filesystem)
    for item in held:
        item.check()
    return filesystem.read_bytes(), {
        "rail": rail, "filesystem_uuid": fs_uuid, "kernel_bootargs": bootargs, "root_partition_guid": root_guid,
        "first_party_root_sources": {src.name: model._digest_file(src) for src in (INIT_SOURCE, MANAGEMENT_SOURCE)},
        "verified_files": readback, "witness_signature_verified": True,
        "readback_verified": True, "empty_secondary_slot_required": True, "verified_ram_root_supported": True,
        "boot_file": "/boot/extlinux/extlinux.conf",
    }
