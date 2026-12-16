#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Compose a private CV1835 bootstrap FIT and separate first-party nvdata tree.

This is a local artifact composer, not an installer or a trust-transition tool.
Caller-pinned kernel, DTB and static ARM64 tools remain untrusted components.
Support development: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools"))
from arm64_boot_layout import (
    inspect_arm64_image,
    inspect_boot_layout,
    inspect_embedded_kernel_config,
)
from firmware_fit_inventory import inspect_fit
from vnish_aml_boot_package.vnish_aml_boot_package import parse_fdt

SOURCE = Path(__file__).with_name("cv1835_bootstrap")
TARGET = "cv1835-s19jpro"
MAX_INPUT = 64 * 1024 * 1024
APPLETS = ("sh", "mount", "mkdir", "chmod", "dd", "sha256sum", "tar", "sleep", "cat", "uname")
NETWORK_APPLETS = ("cp", "ip", "udhcpc", "ifconfig", "route")


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def plain(path: Path) -> Path:
    path = Path(path).absolute()
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("symlinked input/output paths are not admitted")
    return path


def regular(path: Path, maximum: int = MAX_INPUT) -> bytes:
    path = plain(path)
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= maximum:
            raise ValueError("a bounded single-link regular input is required: " + str(path))
        raw = handle.read(maximum + 1)
        after = os.fstat(handle.fileno())
    identity = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                             item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    if identity(before) != identity(after) or len(raw) != before.st_size:
        raise ValueError("input changed during read: " + str(path))
    return raw


def pinned(path: Path, expected: str) -> bytes:
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("caller must supply a complete lowercase SHA-256 pin")
    raw = regular(path)
    if digest(raw) != expected:
        raise ValueError("caller input SHA-256 differs: " + str(path))
    return raw


def static_elf(raw: bytes, abi: str = "arm64") -> None:
    bits, machine, header, phwidth = (2, 183, 64, 56) if abi == "arm64" else (1, 40, 52, 32)
    if (len(raw) < header or raw[:6] != b"\x7fELF" + bytes((bits, 1)) or
            struct.unpack_from("<H", raw, 18)[0] != machine or
            struct.unpack_from("<H", raw, 16)[0] not in (2, 3)):
        raise ValueError("static little-endian " + abi + " ELF tool required")
    offset = struct.unpack_from("<Q" if bits == 2 else "<I", raw, 32 if bits == 2 else 28)[0]
    width, count = struct.unpack_from("<HH", raw, 54 if bits == 2 else 42)
    if width != phwidth or not count or count > 128 or offset + count * width > len(raw):
        raise ValueError("invalid ELF program-header table")
    types = [struct.unpack_from("<I", raw, offset + width * index)[0] for index in range(count)]
    if 1 not in types or 2 in types or 3 in types:
        raise ValueError("tool must have a load segment and no dynamic loader/dependencies")
    for index, kind in enumerate(types):
        if kind == 1:
            fields = struct.unpack_from("<IIQQQQQQ" if bits == 2 else "<IIIIIIII", raw, offset + index * width)
            position, size, memory = (fields[2], fields[5], fields[6]) if bits == 2 else (fields[1], fields[4], fields[5])
            if position + size > len(raw) or size > memory:
                raise ValueError("ELF load segment is out of range")


def payload_archive(root: Path, abi: str = "arm64") -> tuple[bytes, list[dict]]:
    root = plain(root)
    if not root.is_dir():
        raise ValueError("payload root must be a plain directory")
    output = io.BytesIO()
    records = []
    total = 0
    entry_body = None
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root).as_posix()
            if (len(relative.encode()) > 100 or any(part in {".", ".."} for part in Path(relative).parts)
                    or re.fullmatch(r"[A-Za-z0-9_.+/-]+", relative) is None):
                raise ValueError("payload member path is not admitted: " + relative)
            mode = path.lstat().st_mode
            if path.is_symlink() or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError("payload allows only regular files/directories")
            item = tarfile.TarInfo(relative)
            item.uid = item.gid = item.mtime = 0
            if stat.S_ISDIR(mode):
                item.type, item.mode = tarfile.DIRTYPE, 0o755
                archive.addfile(item)
                continue
            raw = regular(path)
            if relative == "entry":
                entry_body = raw
            total += len(raw)
            if total > MAX_INPUT:
                raise ValueError("expanded payload exceeds 64 MiB bootstrap budget")
            item.size = len(raw)
            item.mode = 0o755 if mode & 0o111 else 0o644
            archive.addfile(item, io.BytesIO(raw))
            records.append({"path": relative, "bytes": len(raw), "sha256": digest(raw), "mode": item.mode})
    entry = next((record for record in records if record["path"] == "entry"), None)
    if entry is None or entry["mode"] != 0o755:
        raise ValueError("payload root needs an executable regular entry")
    body = entry_body
    if body.startswith(b"\x7fELF"):
        static_elf(body, abi)
    elif not body.startswith(b"#!/bin/sh\n"):
        raise ValueError("payload entry must be static ARM64 ELF or a /bin/sh script")
    packed = output.getvalue()
    if len(packed) > MAX_INPUT:
        raise ValueError("complete runtime archive exceeds 64 MiB bootstrap budget")
    return packed, records


def cpio(entries: dict[str, tuple[int, bytes, int, int]]) -> bytes:
    """Deterministic newc archive, root-owned, without external cpio execution."""
    result = bytearray()
    for inode, (name, (mode, body, major, minor)) in enumerate(
            [*sorted(entries.items()), ("TRAILER!!!", (0, b"", 0, 0))], start=1):
        fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, major, minor, len(name.encode()) + 1, 0)
        result.extend(b"070701" + b"".join(f"{value:08x}".encode() for value in fields))
        result.extend(name.encode() + b"\0")
        result.extend(bytes((-len(result)) % 4))
        result.extend(body)
        result.extend(bytes((-len(result)) % 4))
    result.extend(bytes((-len(result)) % 512))
    return bytes(result)


def bootstrap(busybox: bytes, runtime: bytes, *, dropbear: bytes | None = None,
              key: bytes | None = None, interface: str = "", abi: str = "arm64",
              sources: dict[str, bytes] | None = None) -> bytes:
    static_elf(busybox, abi)
    if bool(dropbear) != bool(key) or bool(key) != bool(interface):
        raise ValueError("network recovery requires pinned Dropbear, owner key and explicit interface together")
    if interface and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,14}", interface) is None:
        raise ValueError("invalid recovery interface")
    entries = {name: (stat.S_IFDIR | 0o755, b"", 0, 0) for name in (
        "bin", "sbin", "dev", "proc", "sys", "run", "nvdata", "root", "etc",
        "etc/dcentos", "lib", "lib/dcentos")}
    entries["dev/console"] = (stat.S_IFCHR | 0o600, b"", 5, 1)
    entries["dev/null"] = (stat.S_IFCHR | 0o666, b"", 1, 3)
    entries["bin/busybox"] = (stat.S_IFREG | 0o755, busybox, 0, 0)
    for applet in APPLETS + (NETWORK_APPLETS if interface else ()):
        entries["bin/" + applet] = (stat.S_IFLNK | 0o777, b"busybox", 0, 0)
    for source, target in (("init", "init"), ("bootstrap.sh", "lib/dcentos/bootstrap.sh"),
                           ("recovery.sh", "lib/dcentos/recovery.sh"), ("udhcpc.sh", "lib/dcentos/udhcpc.sh")):
        body = sources[source] if sources is not None else regular(SOURCE / source)
        entries[target] = (stat.S_IFREG | 0o755, body, 0, 0)
    if len(runtime) % 512:
        raise ValueError("runtime tar must contain complete 512-byte records")
    config = (f"DCENT_RUNTIME_SHA256='{digest(runtime)}'\n"
              f"DCENT_RUNTIME_SECTORS='{len(runtime) // 512}'\n"
              f"DCENT_RECOVERY_INTERFACE='{interface}'\n").encode()
    entries["etc/dcentos/bootstrap.conf"] = (stat.S_IFREG | 0o600, config, 0, 0)
    entries["etc/passwd"] = (stat.S_IFREG | 0o644, b"root:*:0:0:root:/root:/bin/sh\n", 0, 0)
    entries["etc/group"] = (stat.S_IFREG | 0o644, b"root:x:0:\n", 0, 0)
    if interface:
        static_elf(dropbear, abi)
        from cryptography.hazmat.primitives.serialization import load_ssh_public_key
        public = load_ssh_public_key(key.strip())
        if hasattr(public, "key_size") and public.key_size < 2048:
            raise ValueError("recovery RSA key must be at least 2048 bits")
        entries["sbin/dropbearmulti"] = (stat.S_IFREG | 0o755, dropbear, 0, 0)
        entries["etc/dcentos/recovery.pub"] = (stat.S_IFREG | 0o600, key.strip() + b"\n", 0, 0)
    return gzip.compress(cpio(entries), mtime=0)


def command(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    run = subprocess.run(argv, check=False, cwd=cwd, capture_output=True, timeout=60, env=env)
    if run.returncode:
        raise ValueError("artifact tool failed: " + run.stderr[-2000:].decode(errors="replace"))


def patch_dtb(path: Path, initrd: int, length: int) -> None:
    _, nodes = parse_fdt(path.read_bytes())
    chosen = nodes.get("/chosen", {})
    arguments = chosen.get("bootargs", (b"", 0))[0].rstrip(b"\0").decode("ascii").split()
    arguments = [arg for arg in arguments if not arg.startswith(("initrd=", "rdinit="))]
    arguments.append("rdinit=/init")
    command(["fdtput", "-p", "-t", "s", str(path), "/chosen", "bootargs", " ".join(arguments)])
    for name, value in (("linux,initrd-start", initrd), ("linux,initrd-end", initrd + length)):
        command(["fdtput", "-p", "-t", "x", str(path), "/chosen", name,
                 f"{value >> 32:x}", f"{value & 0xffffffff:x}"])


def its(kernel_load: int, kernel_entry: int, ramdisk_load: int, dtb_load: int) -> bytes:
    def cells(value):
        return f"<0x{value >> 32:x} 0x{value & 0xffffffff:x}>"
    return f'''/dts-v1/;
/ {{
    description = "DCENT_OS CV1835 local bootstrap candidate";
    #address-cells = <2>;
    images {{
        kernel {{ data = /incbin/("kernel.gz"); type = "kernel"; arch = "arm64";
            os = "linux"; compression = "gzip"; load = {cells(kernel_load)};
            entry = {cells(kernel_entry)}; hash-1 {{ algo = "sha256"; }}; }};
        ramdisk {{ data = /incbin/("rootfs.cpio.gz"); type = "ramdisk"; arch = "arm64";
            os = "linux"; compression = "none"; load = {cells(ramdisk_load)};
            hash-1 {{ algo = "sha256"; }}; }};
        fdt {{ data = /incbin/("patched.dtb"); type = "flat_dt"; arch = "arm64";
            compression = "none"; load = {cells(dtb_load)}; hash-1 {{ algo = "sha256"; }}; }};
    }};
    configurations {{ default = "dcentos";
        dcentos {{ kernel = "kernel"; ramdisk = "ramdisk"; fdt = "fdt"; }};
    }};
}};
'''.encode()


def compose(args) -> dict:
    epoch = args.source_date_epoch
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch <= 0xffffffff:
        raise ValueError("source date epoch must be a uint32 Unix timestamp")
    kernel, dtb, busybox = [pinned(getattr(args, name), getattr(args, name + "_sha256"))
                             for name in ("kernel", "dtb", "busybox")]
    if inspect_arm64_image(kernel)["compression"] != "gzip":
        raise ValueError("this FIT composer requires a gzip ARM64 kernel")
    embedded_config = inspect_embedded_kernel_config(kernel)
    embedded_values = embedded_config["configuration"] or {}
    for feature in ("CONFIG_BLK_DEV_INITRD", "CONFIG_RD_GZIP"):
        if embedded_values.get(feature) == "n":
            raise ValueError("embedded kernel configuration disables bootstrap requirement: " + feature)
    dropbear = pinned(args.dropbearmulti, args.dropbearmulti_sha256) if args.dropbearmulti else None
    key = regular(args.recovery_authorized_key, 8192) if args.recovery_authorized_key else None
    compat_config = None
    if args.busybox_abi == "arm32-compat":
        if embedded_config["present"] and embedded_values.get("CONFIG_COMPAT") != "y":
            raise ValueError("embedded kernel configuration lacks CONFIG_COMPAT=y")
        if not args.kernel_compat_config and embedded_values.get("CONFIG_COMPAT") != "y":
            raise ValueError("ARM32 tools require caller-pinned CONFIG_COMPAT=y kernel configuration evidence")
        if args.kernel_compat_config:
            compat_config = pinned(args.kernel_compat_config, args.kernel_compat_config_sha256)
            if b"CONFIG_COMPAT=y" not in compat_config.splitlines():
                raise ValueError("kernel configuration evidence lacks CONFIG_COMPAT=y")
            if embedded_config["present"] and digest(compat_config) != embedded_config["config_sha256"]:
                raise ValueError("caller kernel configuration differs from the embedded configuration")
    runtime, members = payload_archive(args.payload_root, args.busybox_abi)
    sources = {name: regular(SOURCE / name) for name in ("init", "bootstrap.sh", "recovery.sh", "udhcpc.sh")}
    initrd = bootstrap(busybox, runtime, dropbear=dropbear, key=key,
                       interface=args.recovery_interface, abi=args.busybox_abi, sources=sources)
    if args.kernel_entry != args.kernel_load:
        raise ValueError("this ARM64 Image entry must equal the explicit kernel load")
    output = plain(args.output)
    if output.exists():
        raise ValueError("output must be a fresh directory")
    output.mkdir(mode=0o700, parents=True)
    for name, body in (("kernel.gz", kernel), ("patched.dtb", dtb), ("rootfs.cpio.gz", initrd)):
        (output / name).write_bytes(body)
    patch_dtb(output / "patched.dtb", args.ramdisk_load, len(initrd))
    final_dtb = regular(output / "patched.dtb")
    layout = inspect_boot_layout(kernel, final_dtb, kernel_load=args.kernel_load,
                                initrd_load=args.ramdisk_load, initrd_size=len(initrd), dtb_load=args.dtb_load)
    (output / "boot.its").write_bytes(its(args.kernel_load, args.kernel_entry, args.ramdisk_load, args.dtb_load))
    command([args.mkimage, "-f", "boot.its", "kernel_rootfs.fit"], cwd=output,
            env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)})
    fit = regular(output / "kernel_rootfs.fit")
    inspection = inspect_fit(fit)
    if (inspection["default_configuration"] != "dcentos" or inspection["configurations"] != [
            {"name": "dcentos", "references": {"kernel": ["kernel"], "fdt": ["fdt"],
             "ramdisk": ["ramdisk"]}, "signature_nodes": []}]):
        raise ValueError("compiled FIT boot selection differs")
    expected = {"kernel": kernel, "ramdisk": initrd, "fdt": final_dtb}
    addresses = {"kernel": args.kernel_load, "ramdisk": args.ramdisk_load, "fdt": args.dtb_load}
    _, fit_nodes = parse_fdt(fit)
    for component in inspection["images"]:
        name = component["name"]
        props = component["properties"]
        if (props.get("arch") != ["arm64"] or props.get("load") != addresses[name]
                or len(fit_nodes["/images/" + name]["load"][0]) != 8
                or props.get("compression") != ["gzip" if name == "kernel" else "none"]):
            raise ValueError("compiled FIT architecture, compression or 64-bit load differs")
        if name == "kernel" and (props.get("entry") != args.kernel_entry or
                                  len(fit_nodes["/images/kernel"]["entry"][0]) != 8):
            raise ValueError("compiled FIT 64-bit kernel entry differs")
        if not component["integrity_verified"] or component["sha256"] != digest(expected.pop(component["name"])):
            raise ValueError("compiled FIT component differs")
    if expected:
        raise ValueError("compiled FIT components missing")
    nvdata = output / "nvdata/dcentos/bootstrap-v1"
    nvdata.mkdir(mode=0o700, parents=True)
    (nvdata / "runtime.tar").write_bytes(runtime)
    report = {"schema": "dcentos.cv1835.bootstrap-candidate/v1", "board_target": TARGET,
              "device_contact": "none", "storage_write_authorized": False,
              "boot_trust_transition_authorized": False, "physical_qualification": "pending",
              "kernel_dtb_authentication_verified": False, "release_grade": False,
              "source_date_epoch": epoch,
              "runtime_owner": "/nvdata/dcentos/bootstrap-v1", "runtime_sha256": digest(runtime),
              "runtime_bytes": len(runtime), "runtime_members": members,
              "fit_sha256": digest(fit), "fit_bytes": len(fit), "layout": layout,
              "fit_inspection": inspection, "busybox_sha256": digest(busybox),
              "busybox_abi": args.busybox_abi,
              "embedded_kernel_configuration": embedded_config,
              "kernel_compat_config_sha256": digest(compat_config) if compat_config else None,
              "compat_configuration_kernel_relationship": (
                  "embedded in selected Image; not authenticated" if embedded_config["present"] else
                  "caller-supplied; not authenticated" if compat_config else None),
              "required_busybox_applets": list(APPLETS + (NETWORK_APPLETS if key else ())),
              "recovery_network": bool(key), "source_sha256": {name: digest(body) for name, body in sources.items()}}
    (output / "BOOTSTRAP.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "dtb", "busybox"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--payload-root", type=Path, required=True)
    parser.add_argument("--busybox-abi", choices=("arm64", "arm32-compat"), default="arm64")
    parser.add_argument("--kernel-compat-config", type=Path)
    parser.add_argument("--kernel-compat-config-sha256", default="")
    parser.add_argument("--output", type=Path, required=True)
    for name in ("kernel-load", "kernel-entry", "ramdisk-load", "dtb-load"):
        parser.add_argument("--" + name, type=lambda value: int(value, 0), required=True)
    parser.add_argument("--dropbearmulti", type=Path)
    parser.add_argument("--dropbearmulti-sha256", default="")
    parser.add_argument("--recovery-authorized-key", type=Path)
    parser.add_argument("--recovery-interface", default="")
    parser.add_argument("--mkimage", default="mkimage")
    parser.add_argument("--source-date-epoch", type=int, default=0,
                        help="explicit uint32 FIT timestamp; default 0, independent of ambient build time")
    args = parser.parse_args()
    try:
        report = compose(args)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps({name: report[name] for name in ("schema", "fit_sha256", "fit_bytes", "runtime_sha256", "runtime_owner")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
