# SPDX-License-Identifier: GPL-3.0-only
"""Host tests for the SDK Nano 3S artifact boundary."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

import build_nano3s_sdk as builder
from dcent_toolbox.core.k230_aup import K230AupItemSpec, build_k230_aup
from dcent_toolbox.core.k230_secure_image import K230_DATA_OFFSET, K230_ENC_HASH, K230_MAGIC
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg


class SdkImages(unittest.TestCase):
    def pair_fixture(self, sdk):
        key = sdk / "fixture" / "ephemeral-rsa"
        key.parent.mkdir(parents=True)
        subprocess.run(
            ["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt",
             "rsa_keygen_bits:1024", "-out", key],
            check=True,
        )
        public = sdk / "fixture.pub"
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
        suffix = "dcent0123456789ab"
        contents = {name: name.encode() * 813 for name in builder.OTA_TARGETS}
        for name in ("uboot_spl", "uboot", "linux"):
            payload = name.encode() * 813
            header = struct.pack("<4sII", K230_MAGIC, len(payload), K230_ENC_HASH)
            contents[name] = (header + hashlib.sha256(payload).digest()).ljust(K230_DATA_OFFSET, b"\0") + payload
        settings = b"\0".join(
            f"{key}={value}".encode() for key, value in builder.ENV_SEED.items()
        )
        env_data = (settings + b"\0\0").ljust(0x10000 - 5, b"\xff")
        contents["uboot_env"] = struct.pack("<IB", zlib.crc32(env_data), 1) + env_data
        tree = sdk / "tree"
        tree.mkdir()
        (tree / "hello").write_text("test payload\n")
        ubifs = sdk / "fixture.ubifs"
        subprocess.run(
            ["mkfs.ubifs", "-r", tree, "-m", "2048", "-e", "126976", "-c", "80",
             "-U", "-x", "zlib", "-o", ubifs],
            check=True,
        )
        for name in ("rootfs", "app", "data"):
            volume = sdk / f"{name}.ubi"
            config = sdk / f"{name}.ini"
            config.write_text(
                f"[volume]\nmode=ubi\nimage={ubifs}\nvol_id=0\nvol_type=dynamic\n"
                f"vol_name=ubi_{name}_part\nvol_flags=autoresize\nvol_size=10485760\n"
            )
            subprocess.run(
                ["ubinize", "-o", volume, "-m", "2048", "-p", "131072",
                 "-s", "2048", "-O", "2048", config],
                check=True,
            )
            contents[name] = volume.read_bytes()
        items = []
        for name in builder.OTA_TARGETS:
            blob = contents[name]
            items.append(K230AupItemSpec(
                name, blob.ljust((len(blob) + 31) // 32 * 32, b"\0"),
                builder.NAND_SLOTS[f"{name}_a"], builder.NAND_SLOTS[f"{name}_b"],
            ))
        package = bytearray(build_k230_aup(
            items, product="Nano3s", hardware_tag="N_MM1v1_X1", software_tag="MM319",
            firmware_name=f"Avalon_Nano3s_dbg_OTA_2026112001_{builder.SDK_REVISION[:8]}_{suffix}",
        ))
        struct.pack_into(">II", package, 0x40, len(items), len(package))
        package[0xA8:0xAB] = b"OTA"
        package[1192:1320] = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key], input=package[:1192],
        )
        return contents, package, public, suffix

    @unittest.skipUnless(
        shutil.which("mkfs.ubifs") and shutil.which("ubinize"), "mtd-utils host tools required",
    )
    def test_verified_pair_rejects_stale_tampered_and_mixed_payloads(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            contents, package, public, suffix = self.pair_fixture(sdk)
            base = f"AvalonHome_nano3s_fixture_{suffix}"
            flash, ota = sdk / f"{base}.kdimg.gz", sdk / f"{base}.aup"
            ota.write_bytes(package)

            def write_flash(replacement: dict[str, bytes] | None = None) -> None:
                parts = []
                for name, (offset, erase_size) in builder.NAND_SLOTS.items():
                    if name in ("rtt_a", "rtt_b"):
                        content = b"\xff" * erase_size
                    else:
                        content = contents.get(name.rsplit("_", 1)[0], b"board fixture")
                    content = (replacement or {}).get(name, content)
                    if len(content) > 4096:
                        content = content.ljust((len(content) + 4095) // 4096 * 4096, b"\0")
                    max_size = erase_size - builder.MIB if name in builder.UBI_VOLUMES else erase_size
                    parts.append(
                        KdimgPartSpec(name, content, offset, len(content), erase_size, max_size)
                    )
                flash.write_bytes(gzip.compress(build_kdimg(
                    parts, chip_info="K230", board_info="K230_nano3s", image_info="v1.1.0",
                ).data, compresslevel=1))

            write_flash()
            builder.verify_artifacts(flash, ota, public, suffix)
            receipt = {
                "model": builder.MODEL,
                "sdk": builder.SDK_RELEASE,
                "qualification": builder.LAB_QUALIFICATION,
                "ota_signing": builder.LAB_KEY,
                "artifacts": {path.name: builder.sha256_file(path) for path in (flash, ota)},
            }
            (sdk / "build.json").write_text(json.dumps(receipt))
            builder.verify_bundle(sdk, public)
            with self.assertRaisesRegex(ValueError, "identity"):
                builder.verify_artifacts(flash, ota, public, "previous-build")
            package[-1] ^= 1
            ota.write_bytes(package)
            with self.assertRaisesRegex(ValueError, "build.json SHA-256 mismatch"):
                builder.verify_bundle(sdk, public)
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                builder.verify_artifacts(flash, ota, public, suffix)
            package[-1] ^= 1
            ota.write_bytes(package)
            write_flash({"linux_b": b"other kernel"})
            with self.assertRaisesRegex(ValueError, "payloads differ for linux_b"):
                builder.verify_artifacts(flash, ota, public, suffix)
            write_flash({"rtt_a": b"active RTT image"})
            with self.assertRaisesRegex(ValueError, "reserved slot rtt_a is not erased"):
                builder.verify_artifacts(flash, ota, public, suffix)
            write_flash({"uboot_spl_b": b"different SPL"})
            with self.assertRaisesRegex(ValueError, "SPL copies differ"):
                builder.verify_artifacts(flash, ota, public, suffix)
            damaged_spl = bytearray(contents["uboot_spl"])
            damaged_spl[-1] ^= 1
            write_flash({"uboot_spl_a": bytes(damaged_spl), "uboot_spl_b": bytes(damaged_spl)})
            with self.assertRaisesRegex(ValueError, "invalid K230 boot header for uboot_spl_a"):
                builder.verify_artifacts(flash, ota, public, suffix)
            write_flash({"data": contents["app"]})
            with self.assertRaisesRegex(ValueError, "unexpected UBI volume profile for ubi_data_part"):
                builder.verify_artifacts(flash, ota, public, suffix)

    def test_environment_rejects_wrong_slot_even_with_valid_crc(self):
        changed_settings = {**builder.ENV_SEED, "rootfs_partition": "B"}
        env_data = b"\0".join(
            f"{key}={value}".encode() for key, value in changed_settings.items()
        )
        env_data = (env_data + b"\0\0").ljust(0x10000 - 5, b"\xff")
        with self.assertRaisesRegex(ValueError, "requires rootfs_partition=A"):
            builder.verify_env_seed(struct.pack("<IB", zlib.crc32(env_data), 1) + env_data)


class NativeSdkBuild(unittest.TestCase):
    def test_native_setup_reuses_verified_archives_and_seeds_the_sdk_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            downloads = sdk / "build/yocto/xuantie-build/downloads"
            downloads.mkdir(parents=True)
            (downloads / "toolchain.tar.gz").write_bytes(b"pinned toolchain fixture")

            archive = sdk / ".xuantie-yocto-src" / f"{builder.XUANTIE_TREE}.tar.gz"
            archive.parent.mkdir()
            initializer = b"""set -eu
test "$XUANTIE_TOOLCHAIN_CONFIG" = 6.6
test -f xuantie-build/downloads/toolchain.tar.gz
mkdir -p riscv-toolchain-gcc/bin riscv-toolchain-clang/bin \
    riscv-toolchain-gcc-muslc/rv32/bin riscv-toolchain-gcc-muslc/rv64/bin
"""
            with tarfile.open(archive, "w:gz") as tree:
                layer = f"{builder.XUANTIE_TREE}/meta-xuantie"
                entry = tarfile.TarInfo(layer)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                tree.addfile(entry)
                entry = tarfile.TarInfo(f"{layer}/conf/distro/include/xuantie-toolchain-init.sh")
                entry.size = len(initializer)
                tree.addfile(entry, io.BytesIO(initializer))
            pins = {"toolchain.tar.gz": hashlib.sha256(b"pinned toolchain fixture").hexdigest()}
            with patch.object(builder, "XUANTIE_ARCHIVES", pins), patch.object(
                builder, "XUANTIE_LAYER_SHA256", builder.sha256_file(archive),
            ):
                builder.seed_native_toolchains(sdk, {})
            for name, bins in builder.XUANTIE_LAYOUT.items():
                for bin_path in bins:
                    self.assertTrue((sdk / "build/yocto" / name / bin_path).is_dir())
            with patch.object(builder, "checked_download") as download:
                builder.seed_native_toolchains(sdk, {})
                download.assert_not_called()
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                builder.checked_download("https://example.invalid/fixture", archive, "0" * 64)

    def test_build_runs_upstream_setup_and_pack_directly_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            (sdk / "build").mkdir()
            script = sdk / "build.sh"
            script.write_text(
                """#!/bin/bash
set -eu
test "$CANAAN_IN_CONTAINER" = 1
test -d "$CANAAN_EXTRA_LAYERS"
if [ "$1" = setup ]; then
    touch build/setup-ran
    exit 0
fi
test "$1" = nano3s
test -f build/setup-ran
mkdir build/images
file="AvalonHome_nano3s_fixture_${CANAAN_BUILD_REV_SUFFIX}"
cd build/images
printf image > "$file.kdimg.gz"
printf package > "$file.aup"
sha256sum "$file.kdimg.gz" > "$file.kdimg.gz.sha256"
"""
            )
            script.chmod(0o755)
            output = sdk / "output"
            with patch.object(builder, "check_sdk"), patch.object(
                builder, "check_native_host",
            ), patch.object(builder, "seed_native_toolchains") as seed, patch.object(
                builder, "verify_artifacts",
            ) as verify:
                builder.build(sdk, output, setup=True)
                seed.assert_called_once()
                verify.assert_called_once()
                self.assertEqual(seed.call_args.args[1]["CANAAN_IN_CONTAINER"], "1")
            receipt = json.loads((output / "build.json").read_text())
            self.assertEqual(receipt["builder"], "native")
            self.assertEqual(len(receipt["artifacts"]), 2)

    def test_offline_checked_download_fails_closed_without_calling_curl(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing = root / "missing-archive.tar.gz"
            cached = root / "cached-archive.tar.gz"
            cached.write_bytes(b"verified-cached-bytes")
            digest = hashlib.sha256(b"verified-cached-bytes").hexdigest()
            with patch.object(builder.subprocess, "run") as run_mock:
                # Cache hit succeeds offline without touching curl.
                builder.checked_download("https://example.invalid/cached", cached, digest, offline=True)
                run_mock.assert_not_called()
                # Cache miss with offline=True fails closed without invoking curl.
                with self.assertRaisesRegex(ValueError, "offline mode prohibits downloading"):
                    builder.checked_download("https://example.invalid/missing", missing, digest, offline=True)
                run_mock.assert_not_called()
                # Cache miss with DCENT_NANO3S_OFFLINE=1 also fails closed without invoking curl.
                with patch.dict(builder.os.environ, {"DCENT_NANO3S_OFFLINE": "1"}):
                    with self.assertRaisesRegex(ValueError, "offline mode prohibits downloading"):
                        builder.checked_download("https://example.invalid/missing", missing, digest)
                run_mock.assert_not_called()
