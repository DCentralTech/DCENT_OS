# SPDX-License-Identifier: GPL-3.0-only
"""S23e model-only authorization, layout, and publication regressions."""

import os
import shutil
import struct
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import build_s23e_u2h_qemu_sd as model


@unittest.skipUnless(model.ordinary._backend_available(), "requires Linux anchored ordinary files")
class QemuMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key_work = self.root / "keys"
        self.key_work.mkdir(mode=0o700)
        self.output = self.root / "published"
        self.bundle = self.root / "runtime"
        self.bundle.mkdir()
        for name in model.RUNTIME_FILES:
            (self.bundle / name).write_bytes(name.encode())
        self.arguments = {
            "stock_bmu": self.root / "stock.bmu", "stock_inputs": self.root / "stock",
            "runtime_bundle": self.bundle, "development_signature": self.root / "root.sig",
            "trusted_development_key": self.root / "root.pem", "model_loader": self.root / "loader",
            "model_control": self.root / "control", "model_fit_checker": self.root / "fit-check",
            "model_data_fixture": self.root / "fixture", "test_key_work_dir": self.key_work,
            "output": self.output,
        }
        self.signed = {
            "daemon_cohort": model.runtime.THERMAL_DAEMON_COHORT,
            "runtime_development_signature_verified": True,
            "files": {name: model._digest_file(self.bundle / name) for name in model.RUNTIME_FILES},
        }
        self.stock = {"files": dict(self.signed["files"])}

    def test_unsigned_or_legacy_runtime_refuses_before_key_creation(self):
        for different in ({"runtime_development_signature_verified": False}, {"daemon_cohort": "legacy"}):
            with self.subTest(different=different), \
                 patch.object(model.runtime, "_authenticated_stock_inputs", return_value=self.stock), \
                 patch.object(model.runtime, "inspect_bundle", return_value={**self.signed, **different}):
                with self.assertRaisesRegex(ValueError, "independently signed S23e thermal"):
                    model.build_qemu_sd(**self.arguments)
                self.assertFalse(self.output.exists())
                self.assertEqual(list(self.key_work.iterdir()), [])

    def test_runtime_boot_member_must_match_independently_authenticated_stock(self):
        self.stock["files"]["devicetree.dtb"] = self.stock["files"]["stock-kernel.zImage"]
        with patch.object(model.runtime, "_authenticated_stock_inputs", return_value=self.stock), \
             patch.object(model.runtime, "inspect_bundle", return_value=self.signed), \
             self.assertRaisesRegex(ValueError, "Authenticated stock and runtime disagree for devicetree.dtb"):
            model.build_qemu_sd(**self.arguments)
        self.assertFalse(self.output.exists())

    def test_other_loader_is_refused_before_signing(self):
        self.arguments["model_loader"].write_bytes(b"unqualified loader")
        with patch.object(model.runtime, "_authenticated_stock_inputs", return_value=self.stock), \
             patch.object(model.runtime, "inspect_bundle", return_value=self.signed), \
             patch.object(model, "_fit") as signing, \
             self.assertRaisesRegex(ValueError, "Qualified input bytes differ for u-boot-nodtb.bin"):
            model.build_qemu_sd(**self.arguments)
        signing.assert_not_called()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.key_work.iterdir()), [])

    def test_existing_output_is_never_replaced(self):
        self.output.mkdir()
        sentinel = self.output / "operator-file"
        sentinel.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "Select a new ordinary QEMU model output directory"):
            model.build_qemu_sd(**self.arguments)
        self.assertEqual(sentinel.read_bytes(), b"keep")

    def test_receipt_name_cannot_replace_a_staged_artifact(self):
        artifact = self.bundle / "media.json"
        artifact.write_bytes(b"already staged")
        with ExitStack() as resources, self.assertRaisesRegex(ValueError, "Receipt name collides"):
            model._publish(None, self.output, self.bundle, {artifact.name: model._digest_file(artifact)}, {},
                           resources, receipt_name=artifact.name)
        self.assertEqual(artifact.read_bytes(), b"already staged")
        self.assertFalse(self.output.exists())

    def test_fit_keeps_linux_gzip_bytes_opaque(self):
        root = model.ITS.split("root {", 1)[1].split("hash-1", 1)[0]
        self.assertIn('data = /incbin/("runtime.ext2.gz")', root)
        self.assertIn('compression = "none"', root)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk"', model.ITS)

    @unittest.skipUnless(shutil.which("mkfs.vfat") and shutil.which("mcopy"), "requires FAT host tools")
    def test_card_uses_fat32_preserves_mbr_gap_and_data(self):
        fixture = self.root / "fixture.raw"
        mbr = bytearray(model.SECTOR_BYTES)
        mbr[-2:] = b"\x55\xaa"
        mbr[450], mbr[466] = 0x0c, 0x83
        struct.pack_into("<II", mbr, 454, model.BOOT_START, model.DATA_START - model.BOOT_START)
        struct.pack_into("<II", mbr, 470, model.DATA_START, 16384)
        with fixture.open("wb") as out:
            out.truncate(model.CARD_BYTES)
            out.write(mbr)
            out.write(b"retained gap")
            out.seek(model.DATA_OFFSET)
            out.write(b"retained DATA")
        (self.root / model.FIT_NAME).write_bytes(b"FAT staging and readback control")

        model._media(self.root)

        with (self.root / model.IMAGE_NAME).open("rb") as out:
            self.assertEqual(out.read(model.SECTOR_BYTES), mbr)
            self.assertEqual(out.read(12), b"retained gap")
            out.seek(model.BOOT_OFFSET)
            boot = out.read(model.SECTOR_BYTES)
            self.assertEqual(boot[82:90], b"FAT32   ")
            self.assertEqual(struct.unpack_from("<I", boot, 28)[0], model.BOOT_START)
            out.seek(model.DATA_OFFSET)
            self.assertEqual(out.read(13), b"retained DATA")

    def test_final_sync_fault_revokes_published_files_and_receipt(self):
        staging = self.root / "staging"
        staging.mkdir()
        (staging / model.IMAGE_NAME).write_bytes(b"ordinary image fixture")
        files = {model.IMAGE_NAME: model._digest_file(staging / model.IMAGE_NAME)}
        base_fsync = os.fsync

        def failed_sync(fd):
            if (self.output / model.RECEIPT_NAME).exists():
                raise OSError("final directory sync failed")
            base_fsync(fd)

        with ExitStack() as resources:
            parent = model.ordinary._Directory(self.root)
            resources.callback(parent.close)
            with patch.object(os, "fsync", failed_sync), self.assertRaisesRegex(OSError, "final directory sync failed"):
                model._publish(parent, self.output, staging, files, {"model_only": True}, resources)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
