#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Desk tests for compose_cv1835_sdboot_media.py (no device, no mount, no root).

Builds a synthetic aligned FIT with mkimage and checks payload round-trip,
matching partition and filesystem geometry, reproducibility, and rejection of
incomplete or corrupt diagnostic inputs.
Support open-source mining development: https://d-central.tech/fund/
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

from compose_cv1835_sdboot_media import (
    PARTITION_START_LBA,
    ComposerError,
    _assemble_image,
    compose_sdboot_media,
)

TOOLS = {
    name: shutil.which(name) for name in ("mkfs.vfat", "mcopy", "dtc", "mkimage", "fdtput")
}


def synthetic_fit() -> bytes:
    """Build the three selected roles with real FIT hashes."""
    dts = """/dts-v1/;
/ { #address-cells = <2>;
 description = "desk CV1835 test";
 images {
  kernel { description = "desk kernel";
   data = /incbin/ ("kernel.bin");
   type = "kernel"; arch = "arm64"; os = "linux";
   compression = "none"; load = <0x1 0x00200000>; entry = <0x1 0x00200000>;
   hash-1 { algo = "sha256"; };
  };
  ramdisk { description = "desk ramdisk";
   data = /incbin/ ("ramdisk.bin");
   type = "ramdisk"; arch = "arm64"; os = "linux";
   compression = "none"; load = <0x1 0x0e000000>;
   hash-1 { algo = "sha256"; };
  };
  fdt { description = "desk FDT";
   data = /incbin/ ("fdt.bin");
   type = "flat_dt"; arch = "arm64";
   compression = "none"; load = <0x1 0x0f000000>;
   hash-1 { algo = "sha256"; };
  };
 };
 configurations {
  default = "dcentos";
  dcentos { kernel = "kernel"; ramdisk = "ramdisk"; fdt = "fdt"; };
  config@cv1835_miner_emmc { kernel = "kernel"; ramdisk = "ramdisk"; fdt = "fdt"; };
 };
};
"""
    with tempfile.TemporaryDirectory(prefix="cv-fit-") as tmp:
        root = Path(tmp)
        for role in ("kernel", "ramdisk", "fdt"):
            (root / f"{role}.bin").write_bytes(f"desk payload for {role}".encode())
        (root / "fit.its").write_text(dts, encoding="ascii")
        subprocess.run(["mkimage", "-f", "fit.its", "fit.itb"], cwd=root,
                       check=True, capture_output=True)
        return (root / "fit.itb").read_bytes()


class AssembleImageTests(unittest.TestCase):
    def test_mbr_signature_uses_dos_byte_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            filesystem = Path(tmp) / "partition.bin"
            filesystem.write_bytes(bytes(512))
            destination = Path(tmp) / "media.img"
            _assemble_image(filesystem, epoch=0, destination=destination)
            with destination.open("rb") as image:
                image.seek(510)
                self.assertEqual(image.read(2), b"\x55\xaa")


@unittest.skipUnless(all(TOOLS.values()), "requires dosfstools, mtools, dtc and mkimage")
class ComposeSdbootMediaTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="cv-sdboot-media-")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.fit_path = self.root / "sdboot.itb"
        self.fit_path.write_bytes(synthetic_fit())
        self.output = self.root / "media"

    def compose(self, **overrides):
        return compose_sdboot_media(
            self.fit_path, self.output, **{"source_date_epoch": None, **overrides})

    def test_composes_reads_back_and_records_the_gate_honestly(self):
        receipt = self.compose()
        image = self.output / "cv1835-sdboot-media.img"
        self.assertTrue(image.stat().st_size > PARTITION_START_LBA * 512 + 4096)
        raw = image.read_bytes()
        self.assertEqual(raw[510:512], b"\x55\xaa")
        bootable, _chs1, type_byte, _chs2, start, size = struct.unpack_from(
            "<B3sB3sII", raw, 446)
        self.assertEqual((bootable, type_byte, start),
                         (0x00, 0x0E, PARTITION_START_LBA))
        self.assertEqual(size, (len(raw) - PARTITION_START_LBA * 512) // 512)
        boot_sector = raw[start * 512:(start + 1) * 512]
        self.assertEqual(boot_sector[54:62], b"FAT16   ")
        self.assertEqual(struct.unpack_from("<I", boot_sector, 28)[0], start)
        # readback verified against the FINAL image, not just the bare fs
        self.assertTrue(receipt["readback_verified"])
        self.assertEqual(receipt["readback_partition"], 1)
        self.assertEqual(receipt["fit"]["sha256"],
                         hashlib.sha256(self.fit_path.read_bytes()).hexdigest())
        self.assertFalse(receipt["fit"]["configuration_present"] is not True)
        # the honesty contract from CVI_VERIFY_MEMO is embedded
        self.assertFalse(receipt["boot_gate"]["unsigned_fit_passes_stock_units"])
        self.assertIn("CVI_VERIFY_MEMO.md", receipt["boot_gate"]["evidence"])
        self.assertFalse(receipt["physical_write"]["authorized"])
        self.assertFalse(receipt["staging"]["physical_memory_observed"])
        self.assertEqual(receipt["staging"]["classification"],
                         "above_declared_ram_operator_allowed")
        self.assertEqual(receipt["staging"]["address"], 0x110080000)
        self.assertFalse(receipt["hardware_boot_acceptance_established"])
        # the in-FAT manifest equals the receipt minus the image digest block
        mcopy = TOOLS["mcopy"]
        destination = self.root / "fat-manifest.json"
        subprocess.run([mcopy, "-i", f"{image}@@{PARTITION_START_LBA * 512}",
                        "-o", "::manifest.json", str(destination)],
                       check=True, capture_output=True)
        fat_manifest = json.loads(destination.read_text())
        self.assertEqual(fat_manifest["schema"], receipt["schema"])
        self.assertNotIn("image", fat_manifest)  # no self-referential digest

    def test_builds_are_byte_deterministic_in_both_modes(self):
        first = self.compose()
        second = self.compose()
        image = self.output / "cv1835-sdboot-media.img"
        self.assertEqual(first["image"]["sha256"], second["image"]["sha256"])
        deterministic_first = self.compose(source_date_epoch=1730419200)
        digest = image.read_bytes()
        deterministic_second = self.compose(source_date_epoch=1730419200)
        self.assertEqual(image.read_bytes(), digest)
        self.assertEqual(deterministic_first["image"]["sha256"],
                         deterministic_second["image"]["sha256"])
        self.assertNotEqual(deterministic_first["image"]["sha256"],
                            first["image"]["sha256"])
        self.assertEqual(deterministic_first["determinism"]["fat_volume_id"],
                         f"{1730419200 & 0xFFFFFFFF:08x}")
        self.assertEqual(first["determinism"]["mode"], "fixed")
        self.assertEqual(deterministic_first["determinism"]["mode"], "epoch")

    def test_refuses_malformed_partition_without_replacing_the_previous_output(self):
        good = self.compose()
        image = self.output / "cv1835-sdboot-media.img"
        receipt = self.output / "cv1835-sdboot-media.receipt.json"
        original_receipt = receipt.read_bytes()
        for offset, replacement, reason in (
            (510, b"\xaa\x55", "MBR signature"),
            (454, struct.pack("<I", 4096), "partition 1 geometry"),
            (458, struct.pack("<I", 2), "partition 1 geometry"),
            (450, b"\x83", "partition 1 geometry"),
            (PARTITION_START_LBA * 512 + 13, b"\x10", "FAT16 cluster range"),
        ):
            with self.subTest(offset=offset):
                def assemble_damaged(fs_path, *, epoch, destination):
                    _assemble_image(fs_path, epoch=epoch, destination=destination)
                    with destination.open("r+b") as handle:
                        handle.seek(offset)
                        handle.write(replacement)

                with patch("compose_cv1835_sdboot_media._assemble_image", assemble_damaged):
                    with self.assertRaisesRegex(ComposerError, reason):
                        self.compose(source_date_epoch=1730419200)
                self.assertEqual(hashlib.sha256(image.read_bytes()).hexdigest(),
                                 good["image"]["sha256"])
                self.assertEqual(receipt.read_bytes(), original_receipt)

    def test_interrupted_receipt_publication_leaves_no_stale_receipt(self):
        self.compose()
        receipt = self.output / "cv1835-sdboot-media.receipt.json"
        rename = os.replace

        def fail_on_receipt(source, destination, **kwargs):
            if destination == receipt.name:
                raise OSError("receipt publication interrupted")
            rename(source, destination, **kwargs)

        with patch("compose_cv1835_sdboot_media.os.replace", fail_on_receipt):
            with self.assertRaisesRegex(OSError, "receipt publication interrupted"):
                self.compose(source_date_epoch=1730419200)
        self.assertFalse(receipt.exists())
        recovered = self.compose(source_date_epoch=1730419200)
        image = self.output / "cv1835-sdboot-media.img"
        self.assertEqual(recovered["image"]["sha256"], hashlib.sha256(image.read_bytes()).hexdigest())

    def test_refuses_fit_without_the_required_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            unaligned = Path(tmp) / "unaligned.itb"
            dts = ('/dts-v1/;\n/ { images { kernel@1 { data = [de ad]; '
                   'type = "kernel"; arch = "arm64"; compression = "none"; }; }; '
                   'configurations { default = "dcentos"; '
                   'dcentos { kernel = "kernel@1"; }; }; };\n')
            (Path(tmp) / "u.dts").write_text(dts, encoding="ascii")
            subprocess.run(["dtc", "-I", "dts", "-O", "dtb",
                            "-o", str(unaligned), str(Path(tmp) / "u.dts")],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(ComposerError, "config@cv1835_miner_emmc"):
                compose_sdboot_media(unaligned, self.root / "refused")

    def test_refuses_non_fit_input_and_digest_pin_mismatch(self):
        junk = self.root / "junk.itb"
        junk.write_bytes(b"\x00" * 512)
        with self.assertRaisesRegex(ComposerError, "0xd00dfeed"):
            compose_sdboot_media(junk, self.root / "refused1")
        with self.assertRaisesRegex(ComposerError, "SHA-256 pin"):
            self.compose(fit_sha256="0" * 64)
        pin = hashlib.sha256(self.fit_path.read_bytes()).hexdigest()
        receipt = self.compose(fit_sha256=pin)
        self.assertEqual(receipt["fit"]["sha256"], pin)

    def test_refuses_corrupt_component_even_when_whole_file_pin_matches(self):
        original = self.fit_path.read_bytes()
        damaged = original.replace(b"desk payload for kernel", b"dEsk payload for kernel", 1)
        self.assertNotEqual(original, damaged)
        self.fit_path.write_bytes(damaged)
        with self.assertRaisesRegex(ComposerError, "kernel.*hash"):
            self.compose(fit_sha256=hashlib.sha256(damaged).hexdigest())
        self.assertFalse(self.output.exists())

    def test_refuses_incomplete_stock_selector(self):
        subprocess.run(["fdtput", "-d", str(self.fit_path),
                        "/configurations/config@cv1835_miner_emmc", "ramdisk"],
                       check=True, capture_output=True)
        with self.assertRaisesRegex(ComposerError, "kernel, ramdisk and fdt"):
            self.compose()
        self.assertFalse(self.output.exists())

    def test_refuses_mislabelled_component_role(self):
        subprocess.run(["fdtput", "-t", "s", str(self.fit_path),
                        "/images/ramdisk", "type", "kernel"],
                       check=True, capture_output=True)
        with self.assertRaisesRegex(ComposerError, "ramdisk.*type"):
            self.compose()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
