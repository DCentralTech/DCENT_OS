#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Build and read back one ordinary BCB100 or Braiins Mini Miner diagnostic SD image."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from uuid import UUID, uuid5

from dcent_toolbox.core.bcb100_braiins_package import _fip, _stm32_stage
from dcent_toolbox.core.flattened_device_tree import FdtFormatError, parse_fdt

HERE = Path(__file__).resolve().parent
SCHEMA = "dcentos.bcb100-diagnostic-media/v1"
KERNEL_BUILD_SCHEMA = "dcentos.bcb100-diagnostic-kernel/v1"
REVISION = {
    "default": "stm32mp157c-ii1-am2",
    "p03_a12": "stm32mp157c-ii1-am2_p03_a12",
}
BMM101_BOARD = "stm32mp157c-ii2-bmm1"
TARGETS = ("bcb100-s19jpro", "bmm100", "bmm101")
SECTOR = 512
LAYOUT = (
    ("fsbl1", 8192, 2048),
    ("fsbl2", 10240, 2048),
    ("fip", 12288, 12288),
    ("rootfs", 24576, 327680),
    ("nvdata", 352256, 2048),
)
IMAGE_BYTES = 354344 * SECTOR
NAMESPACE = UUID("5bdfc461-5799-4911-8bad-df48fe8e63ee")
FDT_MAGIC = bytes.fromhex("d00dfeed")


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read(path: Path, limit: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError(f"{path.name} must be a nonempty regular file within {limit} bytes")
        raw = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    if len(raw) != before.st_size or (
        before.st_size, before.st_mtime_ns, before.st_ctime_ns
    ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError(f"{path.name} changed during inspection")
    return raw


def _compatible(raw: bytes) -> tuple[str, ...]:
    return parse_fdt(raw).string_list("/", "compatible")


def _check_fsbl(raw: bytes, compatible: tuple[str, ...]) -> None:
    _stm32_stage(raw)
    cursor = 256
    while (offset := raw.find(FDT_MAGIC, cursor)) != -1:
        cursor = offset + len(FDT_MAGIC)
        if cursor + 4 > len(raw):
            break
        length = struct.unpack_from(">I", raw, cursor)[0]
        if length > len(raw) - offset:
            continue
        try:
            if _compatible(raw[offset : offset + length]) == compatible:
                return
        except FdtFormatError:
            continue
    raise ValueError("SD first-stage device tree does not match the selected board revision")


def _check_arm_elf(raw: bytes, role: str) -> None:
    if len(raw) < 52 or raw[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError(f"{role} must be a static ARM ELF32 executable")
    kind, machine = struct.unpack_from("<HH", raw, 16)
    start = struct.unpack_from("<I", raw, 28)[0]
    size, count = struct.unpack_from("<HH", raw, 42)
    if (kind, machine) != (2, 40) or size != 32 or not count or start + size * count > len(raw):
        raise ValueError(f"{role} must be a static ARM ELF32 executable")
    if any(struct.unpack_from("<I", raw, start + i * size)[0] == 3 for i in range(count)):
        raise ValueError(f"{role} carries an ELF interpreter")


def _run(args: list[str], *, epoch: int | None = None) -> bytes:
    env = {**os.environ, "TZ": "UTC"}
    if epoch is None:
        env.pop("SOURCE_DATE_EPOCH", None)
    else:
        env["SOURCE_DATE_EPOCH"] = str(epoch)
    return subprocess.run(args, capture_output=True, check=True, env=env).stdout


def _make_root(directory: Path, files: dict[str, bytes], epoch: int) -> Path:
    tree = directory / "root"
    for name in ("dev", "proc", "sys", "run", "data", "tmp"):
        (tree / name).mkdir(parents=True)
    for name, payload in files.items():
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        path.chmod(0o755 if name.startswith(("bin/", "sbin/", "usr/bin/")) else 0o644)
    tree.chmod(0o755)
    for path in tree.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    fs = directory / "rootfs.squashfs"
    _run([
        "mksquashfs", str(tree), str(fs), "-noappend", "-all-root", "-no-xattrs",
        "-comp", "gzip", "-processors", "1", "-mkfs-time", str(epoch), "-all-time", str(epoch),
    ])
    return fs


def _pack_disk(disk: Path, payloads: dict[str, bytes], guids: dict[str, UUID]) -> None:
    with disk.open("xb") as image:
        image.truncate(IMAGE_BYTES)
    disk.chmod(0o600)
    options = ["sgdisk", "--set-alignment=1", f"--disk-guid={guids['disk']}"]
    for i, (name, start, count) in enumerate(LAYOUT, 1):
        options += [
            f"--new={i}:{start}:{start + count - 1}", f"--typecode={i}:0700",
            f"--change-name={i}:{name}", f"--partition-guid={i}:{guids[name]}",
        ]
    _run([*options, "--attributes=4:set:2", str(disk)])
    with disk.open("r+b") as image:
        for name, start, count in LAYOUT:
            body = payloads.get(name, b"")
            if len(body) > count * SECTOR:
                raise ValueError(f"{name} exceeds its partition")
            image.seek(start * SECTOR)
            image.write(body)
        image.flush()
        os.fsync(image.fileno())


def _readback(disk: Path, fs: Path, payloads: dict[str, bytes], files: dict[str, bytes],
              guids: dict[str, UUID]) -> str:
    _run(["sgdisk", "--verify", str(disk)])
    table = json.loads(_run(["sfdisk", "--json", str(disk)]))["partitiontable"]
    if table["label"] != "gpt" or table["id"].lower() != str(guids["disk"]) or table["sectorsize"] != SECTOR:
        raise ValueError("GPT disk identity changed after composition")
    expected = [(name, start, count, str(guids[name])) for name, start, count in LAYOUT]
    actual = [(p["name"], p["start"], p["size"], p["uuid"].lower()) for p in table["partitions"]]
    if actual != expected or table["partitions"][3].get("attrs") != "LegacyBIOSBootable":
        raise ValueError("GPT partition geometry or rootfs attribute changed")
    with disk.open("rb") as image:
        for name, start, count in LAYOUT:
            image.seek(start * SECTOR)
            expected_body = payloads.get(name, bytes(count * SECTOR) if name == "nvdata" else b"")
            observed = image.read(len(expected_body))
            if observed != expected_body:
                raise ValueError(f"{name} partition readback mismatch")
            if name == "rootfs":
                fs.write_bytes(observed)
        image.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: image.read(1024 * 1024), b""):
            digest.update(chunk)
    for name, data in files.items():
        if _run(["unsquashfs", "-cat", str(fs), name]) != data:
            raise ValueError(f"SquashFS readback disagrees with staged {name}")
    return digest.hexdigest()


def _boot_source(target: str, board: str) -> bytes:
    script = (HERE / "boot.cmd").read_text(encoding="ascii")
    if target == "bmm101":
        first = script.index('    if test "${dcent_compatible}"')
        fallback = script.index("    else\n", first)
        guard = f'    if test "${{dcent_compatible}}" = braiins,{board}; then\n        setenv dcent_dtb {board}.dtb\n'
        script = script[:first] + guard + script[fallback:]
    return script.replace("BCB100", target.upper() if target != "bcb100-s19jpro" else "BCB100").encode("ascii")


def compose(
    inputs: Path, revision: str, output: Path, epoch: int, *,
    kernel_build: Path | None = None, target: str = "bcb100-s19jpro",
) -> dict:
    if target not in TARGETS or revision not in REVISION or (target == "bmm101" and revision != "default"):
        raise ValueError("Unknown diagnostic target and board revision combination")
    board = BMM101_BOARD if target == "bmm101" else REVISION[revision]
    compatible = (f"braiins,{board}", "st,stm32mp157")
    limits = {
        "tf-a.stm32": 1024**2,
        "fip.bin": 6 * 1024**2,
        "zImage": 16 * 1024**2,
        f"{board}.dtb": 1024**2,
        "busybox": 4 * 1024**2,
        "dcentrald": 48 * 1024**2,
    }
    if not 0 <= epoch <= 0xFFFFFFFF:
        raise ValueError("source epoch must fit the SquashFS timestamp")
    parent = output.parent.resolve(strict=True)
    if not parent.is_dir() or any(parent.is_relative_to(path) for path in ("/dev", "/proc", "/sys")):
        raise ValueError("output requires an ordinary directory")
    destination = parent / output.name
    if destination.exists() or destination.is_symlink():
        raise ValueError("output image already exists")

    kernel_names = ("zImage", f"{board}.dtb")
    blobs = {
        name: _read((kernel_build if kernel_build is not None and name in kernel_names else inputs) / name, limit)
        for name, limit in limits.items()
    }
    build_receipt_sha256 = None
    if kernel_build is not None:
        receipt_bytes = _read(kernel_build / "kernel-build.json", 16 * 1024)
        receipt = json.loads(receipt_bytes)
        if (not isinstance(receipt, dict) or receipt.get("schema") != KERNEL_BUILD_SCHEMA
                or not isinstance(receipt.get("artifact_sha256"), dict)):
            raise ValueError("Invalid BCB100 kernel build receipt")
        for name in kernel_names:
            if receipt["artifact_sha256"].get(name) != _digest(blobs[name]):
                raise ValueError(f"BCB100 kernel build receipt differs from {name}")
        build_receipt_sha256 = _digest(receipt_bytes)
    _check_fsbl(blobs["tf-a.stm32"], compatible)
    aliases = ("mmc0", "mmc1", "mmc2") if target == "bmm101" else ("mmc0", "mmc1")
    _fip(blobs["fip.bin"], compatible[0], aliases)
    if _compatible(blobs[f"{board}.dtb"]) != compatible:
        raise ValueError("Linux device tree does not match the selected board revision")
    kernel = blobs["zImage"]
    if len(kernel) < 48:
        raise ValueError("expected a Linux ARM zImage")
    magic, start, end = struct.unpack_from("<III", kernel, 36)
    if magic != 0x016F2818 or not 48 <= end - start <= len(kernel):
        raise ValueError("invalid Linux ARM zImage header or declared extent")
    for app in ("busybox", "dcentrald"):
        _check_arm_elf(blobs[app], app)

    with tempfile.TemporaryDirectory(prefix=".bcb100-sd-", dir=parent) as work:
        private = Path(work)
        label = "BCB100" if target == "bcb100-s19jpro" else target.upper()
        boot_source = private / "boot.cmd"
        boot_source.write_bytes(_boot_source(target, board))
        boot_script = private / "boot.scr"
        _run([
            "mkimage", "-A", "arm", "-O", "linux", "-T", "script", "-C", "none",
            "-n", f"DCENT_OS {label} SD", "-d", str(boot_source), str(boot_script),
        ], epoch=epoch)
        files = {
            "boot/boot.scr": boot_script.read_bytes(),
            "boot/zImage": kernel,
            f"boot/{board}.dtb": blobs[f"{board}.dtb"],
            "bin/busybox": blobs["busybox"],
            "usr/bin/dcentrald": blobs["dcentrald"],
            "sbin/init": (HERE / "diagnostic-init.sh").read_bytes().replace(b"DCENT_BCB100_", f"DCENT_{label}_".encode("ascii")),
            "etc/dcentrald.toml": (HERE / "diagnostic-dcentrald.toml").read_bytes().replace(b"bcb100", label.lower().encode("ascii")),
            "etc/dcentos/board_target": f"{target}\n".encode("ascii"),
            "etc/dcentos/board_revision": f"{revision}\n".encode("ascii"),
        }
        digest_map = {path: _digest(body) for path, body in {**blobs, **files}.items()}
        release = _digest(json.dumps([SCHEMA, revision, epoch, digest_map], sort_keys=True).encode())
        guids = {
            role: uuid5(NAMESPACE, f"{release}/{role}")
            for role in ("disk", *(name for name, _, _ in LAYOUT))
        }
        manifest = {
            "schema": SCHEMA,
            "board_target": target,
            "board_revision": revision,
            "source_date_epoch": epoch,
            "root_partuuid": str(guids["rootfs"]),
            "boot_medium": "sd",
            "runtime": "read-only-diagnostic",
            "sha256_by_role": digest_map,
        }
        files["etc/dcentos/diagnostic-media.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
        fs = _make_root(private, files, epoch)
        rootfs = _read(fs, LAYOUT[3][2] * SECTOR)
        payloads = {
            "fsbl1": blobs["tf-a.stm32"], "fsbl2": blobs["tf-a.stm32"],
            "fip": blobs["fip.bin"], "rootfs": rootfs,
        }
        disk = private / "candidate.img"
        _pack_disk(disk, payloads, guids)
        checksum = _readback(disk, fs, payloads, files, guids)
        os.link(disk, destination)
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    report = {**manifest, "image_sha256": checksum, "size": IMAGE_BYTES, "output": str(destination)}
    if build_receipt_sha256 is not None:
        report["kernel_build_receipt_sha256"] = build_receipt_sha256
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--kernel-build", type=Path, help="Directory produced by the BCB100 kernel builder")
    parser.add_argument("--revision", choices=tuple(REVISION), required=True)
    parser.add_argument("--target", choices=TARGETS, default="bcb100-s19jpro")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-date-epoch", type=int, default=1700000000)
    args = parser.parse_args()
    try:
        report = compose(
            args.inputs, args.revision, args.output, args.source_date_epoch,
            kernel_build=args.kernel_build, target=args.target,
        )
    except subprocess.CalledProcessError as error:
        print(error.stderr.decode("utf-8", errors="replace").strip(), file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
