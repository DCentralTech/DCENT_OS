#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare/build the pinned offline CV1835 diagnostic kernel, or inspect an Image.

No downloads, package installation, media access, networking or mining claims.
Supplier code executes only when the operator selects configure/build.
"""
from __future__ import annotations

import argparse
import fcntl
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from arm64_boot_layout import inspect_arm64_image, inspect_embedded_kernel_config

COMMIT = "83dd23c2d86a4a6b8eda0e5da7e2734d2f0bbc56"
ARCHIVE_ROOT = "linux_5.10-" + COMMIT
ARCHIVE_SHA256 = "21c13f82e448b873315b04a0ae1273d5d4e3a34f6e1eaa24ec170c7c74708f65"
CONFIG = HERE / "cv1835_bootstrap/kernel-configs/cv1835-diagnostic.config"
CONFIG_SHA256 = "90b8008f4d8391db72b63be6cbe8fa9b7563298ddf6e2882f45c4af6f68033dc"
PATCH = HERE / "cv1835_bootstrap/kernel-patches/0001-cvitek-conditional-ion-selection.patch"
PATCH_SHA256 = "bf3d94535d30019a120dd8bf230acf256a2f3b6440547318e3f1286ad409cf19"
PATCH_TARGET = "arch/arm64/Kconfig.platforms"
PATCHED_SHA256 = "e0e8cdde17849e0f725fd455363b6f83a4597f4d5eb7dd52eb97046d55355cfd"
BUILD_ENV = {"KBUILD_BUILD_USER": "dcent", "KBUILD_BUILD_HOST": "dcent-native",
             "KBUILD_BUILD_VERSION": "1", "KBUILD_BUILD_TIMESTAMP": "Thu Jan 1 00:00:00 UTC 1970"}
REQUIRED = ("ARM64", "ARCH_CV183X", "COMPAT", "BLK_DEV_INITRD", "RD_GZIP", "IKCONFIG",
            "IKCONFIG_PROC", "DEVTMPFS", "EXT4_FS", "EFI_PARTITION", "MMC_SDHCI_CVI",
            "SERIAL_8250_DW", "SERIAL_AMBA_PL011", "VIRTIO_BLK", "DW_WATCHDOG", "CV1835_THERMAL")
DISABLED = ("KEXEC", "ION", "ION_CVITEK", "CVITEK_PHY", "WATCHDOG_NOWAYOUT")
LIMITATIONS = ["Diagnostic profile only: CVITEK_PHY, KEXEC and Android ION disabled.",
              "Supplier pinctrl stub and missing PWM_CVITEK owner remain unresolved.",
              "Embedded configuration can be stale; inspection alone does not prove execution.",
              "No physical CV boot/eMMC/network/watchdog/mining or boot trust qualification."]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def plain(path):
    path = Path(os.path.abspath(path))
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("symlink path component: " + str(path))
    return path


def regular(path, limit=256 * 1024 * 1024):
    path = plain(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("expected bounded regular file: " + str(path))
    return path


def file_hash(path):
    result = hashlib.sha256()
    with regular(path).open("rb") as source:
        for block in iter(lambda: source.read(4 * 1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def pinned(path, expected):
    path = regular(path)
    if file_hash(path) != expected:
        raise ValueError("SHA-256 differs: " + str(path))
    return path


def fresh(path):
    path = plain(path)
    if path.exists():
        raise ValueError("output must be a fresh directory")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.mkdir(mode=0o700)
    return path


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def archive_entries(archive):
    """Preflight every member before creating output; never delegate extraction."""
    entries, seen, links, total = [], set(), set(), 0
    for member in archive:
        name = member.name.rstrip("/")
        parts = PurePosixPath(name).parts
        if (not parts or str(PurePosixPath(name)) != name or parts[0] != ARCHIVE_ROOT or ".." in parts
                or name.startswith("/") or "\\" in name or name in seen):
            raise ValueError("unsafe or duplicate archive path: " + name)
        seen.add(name)
        if len(seen) > 100000 or member.size > 64 * 1024 * 1024:
            raise ValueError("archive count/member bound exceeded")
        if not (member.isdir() or member.isfile() or member.issym()):
            raise ValueError("unsupported archive member type: " + name)
        if member.issym():
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
            if (member.linkname.startswith("/") or "\\" in member.linkname
                    or not target.startswith(ARCHIVE_ROOT + "/")):
                raise ValueError("escaping archive symlink: " + name)
            links.add(name)
        total += member.size
        if total > 2 * 1024 * 1024 * 1024:
            raise ValueError("archive total bound exceeded")
        entries.append(member)
    if not entries or not any(x.name.rstrip("/") == ARCHIVE_ROOT and x.isdir() for x in entries):
        raise ValueError("missing supplier archive root")
    for member in entries:
        if any(str(p) in links for p in PurePosixPath(member.name).parents):
            raise ValueError("archive member beneath symlink: " + member.name)
    return entries


def extract(archive, entries, destination):
    manifest = {}
    for member in entries:
        relative = PurePosixPath(member.name).relative_to(ARCHIVE_ROOT)
        path = destination / str(relative)
        if member.isdir():
            path.mkdir(parents=True, exist_ok=True)
        elif member.isfile():
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target)
            path.chmod(member.mode & 0o777)
            os.utime(path, (member.mtime, member.mtime))
            manifest[str(relative)] = {"sha256": file_hash(path), "mode": member.mode & 0o777}
    # No writes can traverse an archive symlink: create all links last.
    for member in entries:
        if member.issym():
            relative = PurePosixPath(member.name).relative_to(ARCHIVE_ROOT)
            (destination / str(relative)).symlink_to(member.linkname)
            manifest[str(relative)] = {"link": member.linkname}
    return manifest


def inputs():
    return pinned(CONFIG, CONFIG_SHA256), pinned(PATCH, PATCH_SHA256)


def prepare(archive_path, output):
    configuration, patch = inputs()
    archive_path = pinned(archive_path, ARCHIVE_SHA256)
    # Kernel make recipes do not reliably quote workspace names.
    if not re.fullmatch(r"[A-Za-z0-9_./+-]+", str(plain(output))):
        raise ValueError("kernel workspace path must use simple shell-safe characters")
    with tarfile.open(archive_path, "r:gz") as archive:
        entries = archive_entries(archive)
        output = fresh(output)
        source, build = output / "source", output / "build"
        source.mkdir()
        build.mkdir()
        manifest = extract(archive, entries, source)
    with (output / "patch.log").open("xb") as log:
        for extra in (["--dry-run"], []):
            result = subprocess.run(["patch", "--batch", "--fuzz=0", *extra, "-p1", "-d",
                                     str(source), "-i", str(patch)], check=False, stdout=log, stderr=subprocess.STDOUT)
            if result.returncode:
                raise ValueError("supplier patch failed; partial output retained")
    if file_hash(source / PATCH_TARGET) != PATCHED_SHA256:
        raise ValueError("unexpected patched source bytes")
    manifest[PATCH_TARGET]["sha256"] = PATCHED_SHA256
    shutil.copyfile(configuration, build / ".config")
    write_json(output / "source-files.json", manifest)
    record = {"schema": "dcent.cv1835-diagnostic-kernel-workspace.v1", "state": "prepared",
              "workspace": str(output), "supplier_commit": COMMIT, "archive": str(archive_path),
              "archive_sha256": ARCHIVE_SHA256, "config_sha256": CONFIG_SHA256,
              "patch_sha256": PATCH_SHA256, "source_manifest_sha256": file_hash(output / "source-files.json"),
              "source_regular_files": sum("sha256" in x for x in manifest.values()),
              "source_symlinks": sum("link" in x for x in manifest.values()),
              "limitations": LIMITATIONS}
    write_json(output / "producer.json", record)
    return record


def owned_workspace(workspace):
    inputs()
    workspace = plain(workspace)
    record = json.loads(regular(workspace / "producer.json", 1024 * 1024).read_text())
    if (record.get("schema") != "dcent.cv1835-diagnostic-kernel-workspace.v1"
            or record.get("workspace") != str(workspace) or record.get("supplier_commit") != COMMIT
            or record.get("config_sha256") != CONFIG_SHA256 or record.get("patch_sha256") != PATCH_SHA256):
        raise ValueError("workspace ownership/input receipt differs")
    pinned(record["archive"], ARCHIVE_SHA256)
    pinned(workspace / "build/.config", CONFIG_SHA256)
    manifest_path = pinned(workspace / "source-files.json", record["source_manifest_sha256"])
    manifest = json.loads(manifest_path.read_text())
    source = workspace / "source"
    actual = {str(p.relative_to(source)): p for p in source.rglob("*") if p.is_symlink() or p.is_file()}
    if set(actual) != set(manifest):
        raise ValueError("source file inventory differs")
    for name, expected in manifest.items():
        path = actual[name]
        if "link" in expected:
            if not path.is_symlink() or os.readlink(path) != expected["link"]:
                raise ValueError("source symlink differs: " + name)
        elif (file_hash(path) != expected["sha256"]
              or stat.S_IMODE(path.stat().st_mode) != expected["mode"]):
            raise ValueError("source bytes/mode differ: " + name)
    return workspace, record


def make_kernel(workspace, jobs, cross_compile, configure_only=False):
    if not 1 <= jobs <= 16 or not re.fullmatch(r"[A-Za-z0-9_./+-]+-", cross_compile):
        raise ValueError("jobs must be 1..16 and cross prefix must be a simple prefix ending in -")
    lock_path = plain(workspace) / ".producer.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("workspace producer is already running") from error
        return _make_kernel(workspace, jobs, cross_compile, configure_only)


def _make_kernel(workspace, jobs, cross_compile, configure_only):
    workspace, record = owned_workspace(workspace)
    tools = {}
    for name in ("make", "cc", cross_compile + "gcc", cross_compile + "ld"):
        path = shutil.which(name)
        if path is None:
            raise ValueError("required existing tool unavailable: " + name)
        resolved = Path(path).resolve(strict=True)
        banner = subprocess.check_output([path, "--version"], text=True).splitlines()[0]
        tools[name] = {"path": path, "resolved": str(resolved), "sha256": file_hash(resolved), "banner": banner}
    # Do not import caller make/compiler injection settings into this recipe.
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
    env.update(BUILD_ENV, LC_ALL="C", TZ="UTC")
    argv = [tools["make"]["path"], "-C", str(workspace / "source"),
            "O=" + str(workspace / "build"), "ARCH=arm64", "CROSS_COMPILE=" + cross_compile]
    attempt = len(record.get("attempts", [])) + 1
    run = {"number": attempt, "tools": tools, "environment": {**BUILD_ENV, "LC_ALL": "C", "TZ": "UTC"},
           "configure_argv": argv + ["olddefconfig"], "build_argv": argv + ["-j" + str(jobs), "Image"]}
    record.setdefault("attempts", []).append(run)
    record["state"] = "configuring"
    write_json(workspace / "producer.json", record)
    for target, command in [("configure", run["configure_argv"])] + ([] if configure_only else [("build", run["build_argv"])]):
        with (workspace / (target + "-" + str(attempt) + ".log")).open("xb") as log:
            status = subprocess.run(command, check=False, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        run[target + "_terminal_exit_code"] = status
        record["state"] = target + ("-passed" if status == 0 else "-failed")
        write_json(workspace / "producer.json", record)
        if status:
            raise ValueError(target + " failed; terminal status/log retained")
        run[target + "_config_sha256"] = file_hash(workspace / "build/.config")
        if run[target + "_config_sha256"] != CONFIG_SHA256:
            record["state"] = "configuration-drift"
            write_json(workspace / "producer.json", record)
            raise ValueError("resolved configuration differs; no subsequent build/verification admitted")
        write_json(workspace / "producer.json", record)
    if not configure_only:
        verification = verify(workspace / "build/arch/arm64/boot/Image", workspace / "build/.config",
                              workspace / ("verified-" + str(attempt)))
        record["state"] = "verified"
        record["verification"] = verification
        write_json(workspace / "producer.json", record)
    return record


def verify(image_path, configuration_path, output):
    inputs()
    configuration = pinned(configuration_path, CONFIG_SHA256).read_bytes()
    image_path = regular(image_path, 128 * 1024 * 1024)
    image = image_path.read_bytes()
    header = inspect_arm64_image(image)
    embedded = inspect_embedded_kernel_config(image)
    if (header["compression"] != "none" or not header["allocation_known"]
            or not embedded["present"] or embedded["config_sha256"] != digest(configuration)):
        raise ValueError("raw ARM64 Image must embed the exact pinned configuration")
    values = embedded["configuration"]
    if (any(values.get("CONFIG_" + key) != "y" for key in REQUIRED)
            or any(values.get("CONFIG_" + key, "n") != "n" for key in DISABLED)
            or values.get("CONFIG_INITRAMFS_SOURCE") != '\"\"'):
        raise ValueError("diagnostic kernel feature/configuration requirements differ")
    output = fresh(output)
    compressed_stream = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=compressed_stream, compresslevel=9, mtime=0) as stream:
        stream.write(image)
    compressed = compressed_stream.getvalue()
    for name, raw in (("Image", image), ("Image.gz", compressed), ("kernel.config", configuration)):
        with (output / name).open("xb") as stream:
            stream.write(raw)
    record = {"schema": "dcent.cv1835-diagnostic-kernel-inspection.v1", "image_sha256": digest(image),
              "gzip_sha256": digest(compressed), "config_sha256": digest(configuration),
              "image_header": header, "embedded_configuration": embedded,
              "output": str(output), "execution_proven": False, "source_build_proven_by_inspection": False,
              "limitations": LIMITATIONS}
    write_json(output / "verification.json", record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="Support open-source mining development: https://d-central.tech/fund/")
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare", help="extract pinned local source into a fresh private workspace")
    prepare_parser.add_argument("--archive", required=True, type=Path)
    prepare_parser.add_argument("--output", required=True, type=Path)
    for action in ("configure", "build"):
        command = commands.add_parser(action, help="run existing toolchain in a producer-owned workspace")
        command.add_argument("--workspace", required=True, type=Path)
        command.add_argument("--jobs", type=int, default=2)
        command.add_argument("--cross-compile", default="aarch64-linux-gnu-")
    verify_parser = commands.add_parser("verify", help="inspect an existing Image/config into a fresh output; no make")
    verify_parser.add_argument("--image", required=True, type=Path)
    verify_parser.add_argument("--config", required=True, type=Path)
    verify_parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            result = prepare(args.archive, args.output)
        elif args.command == "verify":
            result = verify(args.image, args.config, args.output)
        else:
            result = make_kernel(args.workspace, args.jobs, args.cross_compile, args.command == "configure")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
