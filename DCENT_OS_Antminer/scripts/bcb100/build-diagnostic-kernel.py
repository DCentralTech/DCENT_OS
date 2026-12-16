#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Build STM32MP157 diagnostic Linux inputs from the pinned source archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SCHEMA = "dcentos.bcb100-diagnostic-kernel/v1"
LINUX_REVISION = "2aca87d7aa4707aa42bbbfd2a6868df15d4df916"
LINUX_VERSION = "5.10.176"
SOURCE_SHA256 = "d2c5f32c408da10f0fc71b85341310e422f06a6d484630e951f4e08621153190"
SOURCE_BYTES = 186_278_544
CONFIG = HERE / "linux-diagnostic.config"
PATCH = HERE / "linux-bounded-rootwait.patch"
DTBS = ("stm32mp157c-ii1-am2.dtb", "stm32mp157c-ii1-am2_p03_a12.dtb")
BMM101_DTB = "stm32mp157c-ii2-bmm1.dtb"
TARGET_DTBS = {"bcb100": DTBS, "bmm101": (BMM101_DTB,)}
BUILD_ENV = {
    "PATH": "/usr/bin:/usr/sbin:/bin",
    "LC_ALL": "C",
    "TZ": "UTC",
    "ARCH": "arm",
    "CROSS_COMPILE": "arm-linux-gnueabihf-",
    "KBUILD_BUILD_TIMESTAMP": "2026-11-19 00:00:00 UTC",
    "KBUILD_BUILD_VERSION": "9",
    "KBUILD_BUILD_USER": "dcent",
    "KBUILD_BUILD_HOST": "offline",
}


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def _stage_source(archive: Path, work: Path) -> Path:
    pinned = work / "linux-source.tar.gz"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(archive, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != SOURCE_BYTES:
            raise ValueError("Expected the pinned BCB100 Linux source as an ordinary archive")
        observed = hashlib.sha256()
        remaining = SOURCE_BYTES
        with pinned.open("xb") as target:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError("Linux source archive grew while staging")
                observed.update(chunk)
                target.write(chunk)
    if remaining or observed.hexdigest() != SOURCE_SHA256:
        raise ValueError("Linux source archive SHA-256 differs from the pinned BCB100 source")
    subprocess.run(["tar", "-xzf", str(pinned), "-C", str(work)], check=True, stdout=sys.stderr)
    return work / f"linux-stm-{LINUX_REVISION}"


def _sandbox(source: Path, build: Path, config: Path) -> list[str]:
    argv = [
        "bwrap", "--unshare-all", "--die-with-parent", "--clearenv", "--tmpfs", "/",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--ro-bind", "/etc", "/etc",
        "--ro-bind", str(source), "/source", "--bind", str(build), "/out",
        "--ro-bind", str(config), "/diag.config", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--chdir", "/out",
    ]
    for key, value in BUILD_ENV.items():
        argv.extend(("--setenv", key, value))
    return argv


def _publish(staged: Path, destination: Path, file_names: tuple[str, ...]) -> None:
    destination.mkdir(mode=0o700)
    for name in file_names:
        path = staged / name
        with path.open("rb") as emitted:
            os.fsync(emitted.fileno())
        os.link(path, destination / name)
    for directory in (destination, destination.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def build(archive: Path, output: Path, jobs: int, *, target: str = "bcb100") -> dict:
    if target not in TARGET_DTBS:
        raise ValueError("Unknown STM32MP157 diagnostic kernel target")
    dtbs = TARGET_DTBS[target]
    parent = output.parent.resolve(strict=True)
    destination = parent / output.name
    if not parent.is_dir() or any(parent.is_relative_to(path) for path in ("/dev", "/proc", "/sys")):
        raise ValueError("Kernel output requires an ordinary directory")
    if destination.exists() or destination.is_symlink():
        raise ValueError("Kernel output already exists")

    with tempfile.TemporaryDirectory(prefix=".bcb100-kernel-", dir=parent) as tmp:
        work = Path(tmp)
        source = _stage_source(archive, work)
        config, patch = work / CONFIG.name, work / PATCH.name
        shutil.copyfile(CONFIG, config)
        shutil.copyfile(PATCH, patch)
        with patch.open("rb") as delta:
            subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-d", str(source)],
                           stdin=delta, stdout=sys.stderr, check=True)
        build_dir = work / "build"
        build_dir.mkdir()
        sandbox = _sandbox(source, build_dir, config)
        make = ["make", "-C", "/source", "O=/out"]
        version = subprocess.check_output([*sandbox, *make, "-s", "kernelversion"], text=True).strip()
        if version != LINUX_VERSION:
            raise ValueError(f"Unexpected pinned kernel version {version}")
        compiler = subprocess.check_output([*sandbox, "arm-linux-gnueabihf-gcc", "--version"], text=True).splitlines()[0]
        subprocess.run([*sandbox, *make, "KCONFIG_ALLCONFIG=/diag.config", "allnoconfig"],
                       check=True, stdout=sys.stderr)
        subprocess.run([*sandbox, *make, f"-j{jobs}", "zImage", *dtbs], check=True, stdout=sys.stderr)

        staged = work / "release"
        staged.mkdir()
        boot = build_dir / "arch/arm/boot"
        shutil.copyfile(boot / "zImage", staged / "zImage")
        for name in dtbs:
            shutil.copyfile(boot / "dts" / name, staged / name)
        shutil.copyfile(build_dir / ".config", staged / "linux.config")
        artifacts = ("zImage", *dtbs, "linux.config")
        receipt = {
            "schema": SCHEMA,
            "linux_revision": LINUX_REVISION,
            "linux_version": version,
            "source_archive_sha256": SOURCE_SHA256,
            "config_fragment_sha256": _digest(config),
            "patch_sha256": _digest(patch),
            "compiler": compiler,
            "build_number": int(BUILD_ENV["KBUILD_BUILD_VERSION"]),
            "artifact_sha256": {name: _digest(staged / name) for name in artifacts},
        }
        (staged / "kernel-build.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        _publish(staged, destination, (*artifacts, "kernel-build.json"))
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target", choices=tuple(TARGET_DTBS), default="bcb100")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 8))
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    try:
        receipt = build(args.source_archive, args.output, args.jobs, target=args.target)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 2
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
