#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build and validate a DCENT_OS Nano 3S lab image with Canaan's Yocto SDK."""

from __future__ import annotations

import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import zlib

PROJECT = Path(__file__).resolve().parents[1]
LAYER = PROJECT / "meta-dcent-nano3s"
SDK_REVISION = "07fe73fae805007c8d84a268dfbbcb6ed669658f"
SDK_VERSION = "1.1.2"
SDK_LAB_PUBLIC = Path(__file__).with_name("nano3s-sdk-lab.pub")
TOOLBOX = PROJECT.parent / "dcent-toolbox" / "src"
MIB = 1024 * 1024
XUANTIE_TREE = "xuantie-yocto-0ff6ba270ee1838da932d20c7e20352d15e984a0"
XUANTIE_URL = "https://github.com/XUANTIE-RV/xuantie-yocto/archive"
XUANTIE_LAYER_SHA256 = "7b63e9eb8f51f25462c2e3df7e338306b0099e8b31b0b1045a73d79b8989f71b"
XUANTIE_TOOLCHAIN_URL = "https://yocbook.oss-cn-hangzhou.aliyuncs.com/linux_image/XuanTie_V1.3.2"
# The same archives and SHA-256 pins as docker/Dockerfile in the pinned SDK.
XUANTIE_ARCHIVES = {
    "Xuantie-900-gcc-linux-6.6.36-glibc-x86_64-V3.4.1.tar.gz":
        "0c7baf2e9fcd202487775730f11e8357d444e5a149aab20c53586094c0aae7ec",
    "Xuantie-900-llvm-linux-6.6.36-glibc-x86_64-V2.4.2.tar.gz":
        "b3ded2166a06fdc84686c3fb48ba72f9ee71aa302c953b516c5fa3bbf89571dc",
    "Xuantie-900-gcc-linux-6.6.36-musl64-x86_64-V3.4.1.tar.gz":
        "f60dfafd842827d9dda4185220fa1d042a0460bbfb4c3104f1c511d38bd70c04",
    "Xuantie-900-gcc-linux-6.6.36-musl32-x86_64-V3.4.1.tar.gz":
        "c5d02b622fbde15bcecba69f1d882ce9344808da6f7c2ff5c699ef93e3076828",
}
XUANTIE_LAYOUT = {
    "riscv-toolchain-gcc": ("bin",),
    "riscv-toolchain-clang": ("bin",),
    "riscv-toolchain-gcc-muslc": ("rv32/bin", "rv64/bin"),
}
NATIVE_TOOLS = (
    "bison", "bzip2", "chrpath", "cmake", "cpio", "curl", "diffstat", "file", "flex",
    "g++", "gawk", "gcc", "git", "gzip", "locale", "lz4", "make", "makeinfo", "openssl",
    "pahole", "patch", "perl", "python", "python3", "quilt", "repo", "socat", "tar", "unzip",
    "wget", "xz", "zstd",
)
PACK_IMPORTS = "import cryptography; from Crypto.Cipher import AES"

sys.path.insert(0, str(TOOLBOX))
from dcent_toolbox.core.k230_aup import parse_k230_aup  # noqa: E402
from dcent_toolbox.core.k230_secure_image import K230_ENC_HASH, parse_k230_secure_image  # noqa: E402
from dcent_toolbox.core.kdimg import (  # noqa: E402
    KDIMG_HEADER_SIZE,
    KDIMG_PART_STRUCT_SIZE,
    parse_kdimg,
)
from dcent_toolbox.core.ubi_image import analyze_ubi_image  # noqa: E402

# Offsets and erase lengths in the Nano 3S SDK genimage/OTA configs.
# The stock RT-Smart layout uses different Linux, rootfs and app regions.
NAND_SLOTS = {
    "uboot_spl_a": (0, MIB // 2), "uboot_spl_b": (MIB // 2, MIB // 2),
    "uboot_a": (MIB, 2 * MIB), "uboot_b": (3 * MIB, 2 * MIB),
    "uboot_env_a": (5 * MIB, MIB // 2), "uboot_env_b": (0x580000, MIB // 2),
    "rtt_a": (6 * MIB, 4 * MIB), "rtt_b": (10 * MIB, 4 * MIB),
    "linux_a": (14 * MIB, 8 * MIB), "linux_b": (22 * MIB, 8 * MIB),
    "rootfs_a": (30 * MIB, 48 * MIB), "rootfs_b": (78 * MIB, 48 * MIB),
    "app_a": (126 * MIB, 14 * MIB), "app_b": (140 * MIB, 14 * MIB),
    "data": (200 * MIB, 56 * MIB),
}
# The genimage `size` excludes a 1 MiB reserve inside each UBI erase range.
UBI_VOLUMES = {
    "rootfs_a": "ubi_rootfs_part",
    "rootfs_b": "ubi_rootfs_part",
    "app_a": "ubi_app_part",
    "app_b": "ubi_app_part",
    "data": "ubi_data_part",
}
OTA_TARGETS = ("uboot", "uboot_env", "linux", "rootfs", "app")
KDIMG_MAX_BYTES = 257 * MIB
AUP_MAX_BYTES = sum(NAND_SLOTS[f"{name}_a"][1] for name in OTA_TARGETS) + 2048
SDK_RELEASE = {"revision": SDK_REVISION, "version": SDK_VERSION}
MODEL = "Avalon Nano 3S"
LAB_KEY = "canaan-public-development-key"
LAB_QUALIFICATION = "lab-build"
FLASH_FILENAME = re.compile(r"AvalonHome_nano3s_[a-zA-Z0-9._-]+_(dcent[0-9a-f]{12})\.kdimg\.gz")
ENV_SEED = {
    "HW": "N_MM1v1_X1", "SW": "MM319", "quick_boot": "false", "autoload": "0",
    "uboot_partition": "A", "linux_partition": "A", "rootfs_partition": "A",
    "app_partition": "A", "bootcmd": "k230_boot auto auto_boot",
}


def command_output(*args: str | Path) -> str:
    return subprocess.check_output(args, text=True).strip()


def check_sdk(sdk: Path) -> None:
    if Path(command_output("git", "-C", sdk, "rev-parse", "--show-toplevel")) != sdk:
        raise ValueError("--sdk must be the root of the Canaan SDK checkout")
    revision = command_output("git", "-C", sdk, "rev-parse", "HEAD")
    if revision != SDK_REVISION or (sdk / "VERSION").read_text().strip() != SDK_VERSION:
        raise ValueError(f"Nano 3S requires Canaan SDK {SDK_VERSION} at {SDK_REVISION}")
    if command_output("git", "-C", sdk, "status", "--porcelain", "--untracked-files=no",
                      "--ignore-submodules=untracked"):
        raise ValueError("Canaan SDK contains tracked changes")
    if any(char.isspace() for char in str(LAYER)):
        raise ValueError("CANAAN_EXTRA_LAYERS requires a workspace path without whitespace")


def sha256_file(path: Path) -> str:
    with path.open("rb") as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(MIB), b""):
            digest.update(chunk)
    return digest.hexdigest()


def python_imports(python: str | Path, source: str) -> bool:
    return subprocess.run(
        [python, "-c", source],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
    ).returncode == 0


def check_native_host(sdk: Path | None) -> None:
    """Check host tools and the SDK packer's interpreter before setup."""
    errors = []
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        errors.append("the pinned tools and packer require x86-64 Linux")
    if os.geteuid() == 0:
        errors.append("run as a regular user so Yocto can use Pseudo")
    missing = [tool for tool in NATIVE_TOOLS if not shutil.which(tool)]
    if missing:
        errors.append("missing commands: " + ", ".join(missing))
    if shutil.which("locale"):
        result = subprocess.run(
            ["locale", "charmap"], env={**os.environ, "LC_ALL": "en_US.UTF-8"},
            text=True, capture_output=True, check=False,
        )
        if result.returncode or result.stderr or result.stdout.strip() != "UTF-8":
            errors.append("enable the en_US.UTF-8 locale")
    if shutil.which("python3"):
        if not python_imports("python3", "import git, jinja2, pexpect, subunit, venv"):
            errors.append("python3 needs git, jinja2, pexpect, subunit and venv")
        if not python_imports("python3", "import ctypes; ctypes.CDLL('libtinfo.so.5')"):
            errors.append("install libtinfo.so.5 for the pinned XuanTie Clang")
        pack_python = sdk / "build/.pack-venv/bin/python3" if sdk else None
        if not (
            pack_python and pack_python.is_file() and python_imports(pack_python, PACK_IMPORTS)
        ) and not python_imports("python3", PACK_IMPORTS):
            errors.append("the SDK packer needs cryptography and pycryptodome")
    libc, version = platform.libc_ver()
    print(f"Native host: {platform.machine()}, {libc} {version}", flush=True)
    if errors:
        raise ValueError("native SDK prerequisites:\n  " + "\n  ".join(errors))


def checked_download(url: str, path: Path, digest: str, *, offline: bool = False) -> None:
    """Reuse a pinned archive or publish a download after verifying it.

    In offline mode (``offline=True`` or ``DCENT_NANO3S_OFFLINE=1``), any cache
    miss fails closed without invoking ``curl``.
    """
    if path.is_file():
        if sha256_file(path) != digest:
            raise ValueError(f"SHA-256 mismatch for cached archive {path}")
        return
    if offline or os.environ.get("DCENT_NANO3S_OFFLINE", "").strip().lower() in {"1", "true", "yes"}:
        raise ValueError(
            f"offline mode prohibits downloading missing archive {path.name} ({url}); "
            f"pre-stage verified cache with SHA-256 {digest}"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, partial_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    os.close(fd)
    partial = Path(partial_name)
    try:
        subprocess.run(
            ["curl", "--fail", "--location", "--connect-timeout", "15", "--retry", "3",
             "--speed-limit", "10240", "--speed-time", "60", "--output", partial, url],
            check=True,
        )
        if sha256_file(partial) != digest:
            raise ValueError(f"SHA-256 mismatch for download {url}")
        partial.replace(path)
    finally:
        partial.unlink(missing_ok=True)


def seed_native_toolchains(sdk: Path, env: dict[str, str], *, offline: bool = False) -> None:
    yocto = sdk / "build/yocto"
    missing = []
    for name, bins in XUANTIE_LAYOUT.items():
        target = yocto / name
        if not target.is_symlink() and all((target / path).is_dir() for path in bins):
            continue
        if target.exists() or target.is_symlink():
            raise ValueError(f"incomplete XuanTie toolchain directory: {target}")
        missing.append(name)
    if not missing:
        return

    layers = sdk / ".xuantie-yocto-src" / f"{XUANTIE_TREE}.tar.gz"
    ref = XUANTIE_TREE.removeprefix("xuantie-yocto-")
    checked_download(f"{XUANTIE_URL}/{ref}.tar.gz", layers, XUANTIE_LAYER_SHA256, offline=offline)
    cache = yocto / "xuantie-build/downloads"
    yocto.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".dcent-toolchains-", dir=yocto) as directory:
        stage = Path(directory)
        downloads = stage / "xuantie-build/downloads"
        downloads.mkdir(parents=True)
        for name, digest in XUANTIE_ARCHIVES.items():
            checked_download(f"{XUANTIE_TOOLCHAIN_URL}/{name}", cache / name, digest, offline=offline)
            (downloads / name).symlink_to(cache / name)
        subprocess.run(
            ["tar", "-xzf", layers, "--strip-components=1", "-C", stage,
             f"{XUANTIE_TREE}/meta-xuantie"],
            check=True,
        )
        initializer = stage / "meta-xuantie/conf/distro/include/xuantie-toolchain-init.sh"
        subprocess.run(
            ["bash", initializer], cwd=stage,
            env={**env, "XUANTIE_TOOLCHAIN_CONFIG": "6.6"}, check=True,
        )
        for name in missing:
            if not all((stage / name / path).is_dir() for path in XUANTIE_LAYOUT[name]):
                raise ValueError(f"XuanTie initializer did not prepare {name}")
        for name in missing:
            (stage / name).rename(yocto / name)


def verify_sdk_signature(data: bytes, trusted_public: Path) -> None:
    """Verify the signed fixed header using an independently supplied public key."""
    if len(data) < 1320:
        raise ValueError("incomplete Nano 3S signed header")
    with tempfile.TemporaryDirectory() as directory:
        signature = Path(directory) / "aup.sig"
        signature.write_bytes(data[1192:1320])
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", trusted_public, "-signature", signature],
            input=data[:1192], check=True, stdout=subprocess.DEVNULL,
        )


def same_sdk_content(flash: memoryview, ota: bytes) -> bool:
    """Compare content across genimage's 4 KiB and AUP's 32-byte padding."""
    if not flash or not ota or len(ota) % 32:
        return False
    # The true payload ends within the last 32 bytes of the OTA payload.
    shortest = max(1, len(ota) - 31)
    if flash[:shortest] != memoryview(ota)[:shortest]:
        return False
    for size in range(shortest, len(ota) + 1):
        flash_size = size if size <= 4096 else (size + 4095) // 4096 * 4096
        if flash_size != len(flash):
            continue
        if flash[shortest:size] != memoryview(ota)[shortest:size] or any(ota[size:]):
            continue
        padding = flash[size:].tobytes()
        if padding == bytes(len(padding)) or padding == b"\xff" * len(padding):
            return True
    return False


def verify_env_seed(payload: bytes) -> None:
    """Require the exact board identity and initial slot selectors in mkenvimage -r output."""
    data = payload[5:]
    if len(payload) != 0x10000 or int.from_bytes(payload[:4], "little") != zlib.crc32(data):
        raise ValueError("SDK Nano 3S U-Boot environment size or redundant CRC is invalid")
    entries, separator, _ = data.partition(b"\0\0")
    if not separator:
        raise ValueError("SDK Nano 3S U-Boot environment has no terminator")
    values = {}
    for entry in entries.decode("ascii").split("\0"):
        key, equals, value = entry.partition("=")
        if not key or not equals or key in values:
            raise ValueError("SDK Nano 3S U-Boot environment has a malformed or duplicate setting")
        values[key] = value
    for key, expected in ENV_SEED.items():
        if values.get(key) != expected:
            raise ValueError(f"SDK Nano 3S U-Boot environment requires {key}={expected}")


def verify_ubi_volume(data: memoryview, name: str) -> None:
    """Verify the pinned SDK mount volume and its NAND geometry."""
    report = analyze_ubi_image(bytes(data))
    if (report.peb_size, report.vid_header_offset, report.data_offset) != (131072, 2048, 4096):
        raise ValueError(f"unexpected UBI geometry for {name}")
    if len(report.volumes) != 1:
        raise ValueError(f"expected one UBI volume named {name}")
    volume = report.volumes[0]
    if (volume.volume_id, volume.name, volume.volume_type, volume.payload_kind) != (
        0, name, "dynamic", "ubifs",
    ) or not volume.autoresize or volume.ubifs_min_io_size != 2048:
        raise ValueError(f"unexpected UBI volume profile for {name}")


def verify_artifacts(flash: Path, ota: Path, trusted_public: Path, suffix: str) -> None:
    with gzip.open(flash, "rb") as source:
        raw = source.read(KDIMG_MAX_BYTES + 1)
    if len(raw) > KDIMG_MAX_BYTES:
        raise ValueError("decompressed KDIMG exceeds the Nano 3S image limit")
    image = parse_kdimg(raw)
    geometry = {
        part.name: (part.nand_offset, part.erase_size) for part in image.partitions
    }
    if (image.chip_info, image.board_info, image.image_info, image.version, image.flag) != (
        "K230", "K230_nano3s", "v1.1.0", 2, 0,
    ) or (
        len(image.partitions) != len(NAND_SLOTS) or geometry != NAND_SLOTS
    ):
        raise ValueError("KDIMG does not use the SDK Nano 3S NAND layout")
    table_end = KDIMG_HEADER_SIZE + len(image.partitions) * KDIMG_PART_STRUCT_SIZE
    for part in image.partitions:
        max_size = part.erase_size - MIB if part.name in UBI_VOLUMES else part.erase_size
        if not (
            0 < part.content_size <= max_size
            and part.content_size == part.part_size
            and part.max_size == max_size
            and part.content_offset >= table_end
        ):
            raise ValueError(f"KDIMG has invalid content bounds for {part.name}")
    image.verify_all()
    raw_view = memoryview(raw)
    contents = {
        part.name: raw_view[part.content_offset:part.content_offset + part.content_size]
        for part in image.partitions
    }
    if contents["uboot_spl_a"] != contents["uboot_spl_b"]:
        raise ValueError("KDIMG Nano 3S SPL copies differ")
    # This SDK boots only Linux. Canaan's packer erases both complete RTT slots.
    for name in ("rtt_a", "rtt_b"):
        if contents[name] != b"\xff" * NAND_SLOTS[name][1]:
            raise ValueError(f"KDIMG Nano 3S reserved slot {name} is not erased")

    with ota.open("rb") as source:
        data = source.read(AUP_MAX_BYTES + 1)
    if not 2048 <= len(data) <= AUP_MAX_BYTES:
        raise ValueError("AUP is outside the Nano 3S OTA size bounds")
    package = parse_k230_aup(data)
    if (
        (package.vendor, package.product, package.soc) != ("canaan", "Nano3s", "k230")
        or (package.hardware_tag, package.software_tag) != ("N_MM1v1_X1", "MM319")
        or data[0xA8:0xB8].rstrip(b"\0") != b"OTA"
        or int.from_bytes(data[0x40:0x44], "big") != len(OTA_TARGETS)
        or int.from_bytes(data[0x44:0x48], "big") != len(data)
        or tuple(item.name for item in package.items) != OTA_TARGETS
        or not package.firmware_name.endswith(f"_{SDK_REVISION[:8]}_{suffix}")
    ):
        raise ValueError("unexpected SDK Nano 3S AUP identity or OTA targets")
    verify_sdk_signature(data, trusted_public)
    for item in package.items:
        a, b = f"{item.name}_a", f"{item.name}_b"
        if (item.nand_a, item.nand_b) != (NAND_SLOTS[a], NAND_SLOTS[b]):
            raise ValueError(f"AUP has unexpected NAND geometry for {item.name}")
        payload = item.payload(data)
        if item.name == "uboot_env":
            verify_env_seed(payload)
        for name in (a, b):
            if not same_sdk_content(contents[name], payload):
                raise ValueError(f"KDIMG and AUP payloads differ for {name}")
    # The packer feeds each A/B pair from the same source file. At erase-block
    # alignment the AUP comparison above proves both copies have those bytes.
    for label in ("rootfs_a", "app_a", "data"):
        verify_ubi_volume(contents[label], UBI_VOLUMES[label])
    for stage in ("uboot_spl", "uboot", "linux"):
        for slot in ("a", "b"):
            label = f"{stage}_{slot}"
            try:
                boot_image = parse_k230_secure_image(contents[label].tobytes())
                if boot_image.enc_type != K230_ENC_HASH or boot_image.data_len == 0:
                    raise ValueError("expected a nonempty SDK hash envelope")
                boot_image.verify()
            except ValueError as exc:
                raise ValueError(f"KDIMG has invalid K230 boot header for {label}: {exc}") from exc


def verify_bundle(bundle: Path, trusted_public: Path, profile: str = "lab") -> None:
    """Recheck a transferred bundle using trust selected independently of its contents."""
    receipt = json.loads((bundle / "build.json").read_text())
    if profile == "production":
        from nano3s_aup_producer import check_profile
        public_sha = hashlib.sha256(check_profile(trusted_public, profile)).hexdigest()
        if not isinstance(receipt, dict) or (
            receipt.get("verifier_spki_sha256") != public_sha
            or receipt.get("dcent_release") != "0.11.0"
            or receipt.get("artifact_maturity") != "experimental"
        ):
            raise ValueError("production bundle public authority or release profile mismatch")
    elif profile != "lab":
        raise ValueError("unknown AUP verification profile")
    if not isinstance(receipt, dict) or (
        receipt.get("model") != MODEL
        or receipt.get("sdk") != SDK_RELEASE
        or receipt.get("qualification") != (LAB_QUALIFICATION if profile == "lab" else "rc-build")
        or receipt.get("ota_signing") != (LAB_KEY if profile == "lab" else "production-rsa1024")
    ):
        raise ValueError("build.json does not identify a bundle for the selected Nano 3S SDK profile")
    hashes = receipt.get("artifacts")
    if not isinstance(hashes, dict) or len(hashes) != 2:
        raise ValueError("build.json must identify one KDIMG and its paired AUP")
    images = [(name, match) for name in hashes if (match := FLASH_FILENAME.fullmatch(name))]
    if len(images) != 1:
        raise ValueError("build.json has no uniquely named SDK Nano 3S KDIMG")
    flash_name, match = images[0]
    ota_name = flash_name.removesuffix(".kdimg.gz") + ".aup"
    if ota_name not in hashes:
        raise ValueError("build.json is missing the paired Nano 3S AUP")
    flash, ota = bundle / flash_name, bundle / ota_name
    for path in (flash, ota):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"bundle artifact must be a regular file: {path.name}")
        if sha256_file(path) != hashes[path.name]:
            raise ValueError(f"build.json SHA-256 mismatch for {path.name}")
    verify_artifacts(flash, ota, trusted_public, match.group(1))


def build(sdk: Path, output: Path, setup: bool, *, docker: bool = False, offline: bool = False) -> None:
    if output.exists() or output.is_symlink():
        raise ValueError(f"output directory already exists: {output}")
    sdk_images = sdk / "build" / "images"
    suffix = f"dcent{uuid.uuid4().hex[:12]}"
    env = os.environ.copy()
    for key in ("CANAAN_IN_CONTAINER", "CANAAN_BUILD_IMAGE", "CANAAN_SDK_VERSION",
                "AUP_SIGN_CMD", "AUP_VERIFY_KEY", "AUP_VER", "ROOTFS_DIR"):
        env.pop(key, None)
    env.update(
        CANAAN_EXTRA_LAYERS=str(LAYER),
        CANAAN_BUILD_REV_SUFFIX=suffix,
        CANAAN_FW_TYPE="Debug",
        CANAAN_IMAGE_TYPE="dbg",
    )
    if docker:
        subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], check=True)
    else:
        check_native_host(sdk)
        # The pinned SDK uses this marker to enter its setup/BitBake/pack body.
        env.update(CANAAN_IN_CONTAINER="1", LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8")
    with (sdk / "build" / ".dcent-nano3s.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if setup:
            if not docker:
                if offline:
                    seed_native_toolchains(sdk, env, offline=True)
                else:
                    seed_native_toolchains(sdk, env)
            subprocess.run(["./build.sh", "setup"], cwd=sdk, env=env, check=True)
        check_sdk(sdk)
        subprocess.run(["./build.sh", "nano3s"], cwd=sdk, env=env, check=True)
        flashes = list(sdk_images.glob(f"AvalonHome_nano3s_*_{suffix}.kdimg.gz"))
        if len(flashes) != 1:
            raise ValueError("SDK did not produce exactly one fresh Nano 3S KDIMG")
        flash = flashes[0]
        ota = flash.with_name(flash.name.removesuffix(".kdimg.gz") + ".aup")
        verify_artifacts(flash, ota, SDK_LAB_PUBLIC, suffix)
        hashes = {path.name: sha256_file(path) for path in (flash, ota)}
        if (flash.with_name(flash.name + ".sha256").read_text().split()
                != [hashes[flash.name], flash.name]):
            raise ValueError("SDK KDIMG checksum sidecar does not match")
        metadata = {
            "model": MODEL,
            "builder": "docker" if docker else "native",
            "sdk": SDK_RELEASE,
            "layer": {
                str(path.relative_to(LAYER)): sha256_file(path)
                for path in sorted(LAYER.rglob("*")) if path.is_file()
            },
            "ota_signing": LAB_KEY,
            "qualification": LAB_QUALIFICATION,
            "artifacts": hashes,
        }
        output.mkdir(parents=True)
        bundle_files = [output / flash.name, output / ota.name, output / "build.json"]
        try:
            for path, target in zip((flash, ota), bundle_files):
                shutil.copyfile(path, target)
            bundle_files[-1].write_text(json.dumps(metadata, indent=2) + "\n")
        except OSError:
            for path in bundle_files:
                path.unlink(missing_ok=True)
            output.rmdir()
            raise
    print(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="pinned Canaan SDK checkout")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check-sdk", action="store_true", help="validate only the SDK checkout")
    action.add_argument("--check-host", action="store_true", help="check native build prerequisites")
    action.add_argument("--verify-bundle", type=Path, help="verify a Nano 3S lab bundle offline")
    action.add_argument("--output", type=Path, help="new directory for the verified lab artifacts")
    parser.add_argument("--setup", action="store_true", help="run Canaan SDK setup before building")
    parser.add_argument("--docker", action="store_true", help="use the upstream Docker builder")
    parser.add_argument("--offline", action="store_true", help="refuse network downloads on cache miss")
    parser.add_argument("--trusted-public", type=Path, help="independently trusted AUP public verifier")
    parser.add_argument("--profile", choices=["lab", "production"], default="lab")
    args = parser.parse_args()
    if args.profile == "production" and not (args.verify_bundle and args.trusted_public):
        parser.error("production verification requires --verify-bundle and --trusted-public")
    if (args.setup or args.docker) and not args.output:
        parser.error("--setup and --docker require --output")
    if args.trusted_public and not args.verify_bundle:
        parser.error("--trusted-public requires --verify-bundle")
    if not (args.check_host or args.verify_bundle) and args.sdk is None:
        parser.error("--sdk is required for SDK checks and builds")
    try:
        if args.check_host:
            check_native_host(args.sdk)
            print("Native host prerequisites are available.")
            return 0
        if args.verify_bundle:
            verify_bundle(args.verify_bundle, args.trusted_public or SDK_LAB_PUBLIC, args.profile)
            print(f"Verified Nano 3S SDK {args.profile} bundle: {args.verify_bundle}")
            return 0
        sdk = args.sdk.resolve(strict=True)
        check_sdk(sdk)
        if args.output:
            build(sdk, args.output.absolute(), args.setup, docker=args.docker, offline=args.offline)
        else:
            print(f"Canaan SDK {SDK_VERSION} at {SDK_REVISION}")
    except (OSError, ValueError, EOFError, zlib.error, subprocess.CalledProcessError) as exc:
        print(f"Nano 3S SDK build: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
