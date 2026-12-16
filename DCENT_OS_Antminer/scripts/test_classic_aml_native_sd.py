"""Actual regular FAT16 image and independent mtools recovery-entry readback."""
import filecmp
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from classic_aml_entry import prepare_native_sd as card
import test_classic_aml_signed_entry as fixture


class ClassicNativeSdTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.SignedClassicEntryTest.setUpClass()
        source = fixture.SignedClassicEntryTest
        cls.work = tempfile.TemporaryDirectory(prefix="classic-native-card-")
        root = Path(cls.work.name)
        cls.inputs = [root / name for name in ("release.tar", "trusted.pub", "donor.dtb", "resident.bin")]
        for path, raw in zip(cls.inputs, (source.package, source.public, source.dtb, source.resident)):
            path.write_bytes(raw)
        cls.output = root / "card"
        cls.result = card.prepare(*cls.inputs, cls.output)
        prefix = "/dcentos/native-boot/" + cls.result["entry_contract"]["authenticated_manifest_sha256"]
        cls.prefix = prefix.lstrip("/")
        image = cls.output / "native-sd.img"
        device = str(image) + "@@" + str(card.START * card.SECTOR)
        cls.files = {name: subprocess.run(["mtype", "-i", device, "::/" + name],
                                         check=True, capture_output=True, timeout=30).stdout
                     for name in cls.result["files"]}

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def test_real_fat_card_has_exact_recovery_entry_and_content_addressed_triplet(self):
        result = card.verify_card(self.output / "native-sd.img", self.files)
        self.assertEqual(result["image"], self.result["image"])
        self.assertEqual(result["files"], self.result["files"])
        self.assertEqual((self.output / "native-sd.img").stat().st_size, card.IMAGE_BYTES)
        contract = json.loads(self.files["DCENT-CLASSIC-SD.json"])
        self.assertFalse(contract["vendor_outer_fatload_bounded"])
        self.assertFalse(contract["insertion_only_boot_proven"])
        self.assertTrue(contract["resident_recovery_entry_required"])
        self.assertTrue(contract["console_forces_verify_yes_before_autoscr"])
        self.assertLess(len(self.files["aml_autoscript"]), 65536)
        self.assertEqual(self.files["aml_autoscript"], self.files[self.prefix + "/boot-sd.scr"])
        self.assertEqual(self.files[self.prefix + "/Image"], (self.output / "native/Image").read_bytes())
        self.assertIn("verify absent (-1)", contract["outer_autoscr_crc"])
        for forbidden in ("aml_sdc_burn.ini", "aml_sdc_burn.UBOOT.ENC", "aml_upgrade_package_enc.img"):
            self.assertNotIn(forbidden, self.files)
        self.assertTrue(result["mtools_complete_readback"])
        self.assertEqual(len(self.files), 11)

    def test_whole_image_is_reproducible_across_clock_and_caller_environment(self):
        report = json.loads((self.output / "native/NATIVE_BOOT.json").read_bytes())
        with tempfile.TemporaryDirectory(prefix="classic-card-reproducibility-") as temporary:
            root = Path(temporary)
            initial, later = root / "initial", root / "later"
            initial.mkdir()
            later.mkdir()
            with patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1700000000", "TZ": "UTC+8"}):
                first = card.compose_card(initial, report, self.files)
            # FAT stores modification and creation times to two-second precision.
            time.sleep(2.1)
            with patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1800000000", "TZ": "UTC-5"}):
                second = card.compose_card(later, report, self.files)
            self.assertEqual(first, second)
            self.assertTrue(filecmp.cmp(initial / "native-sd.img", later / "native-sd.img", shallow=False))

    def test_independent_readback_refuses_changed_payload_extra_file_and_wrong_mbr(self):
        with tempfile.TemporaryDirectory(prefix="classic-card-corruption-") as temporary:
            root = Path(temporary)
            for case in ("payload", "extra", "mbr", "fat-copy", "reserved-gap"):
                with self.subTest(case=case):
                    image = root / (case + ".img")
                    shutil.copyfile(self.output / "native-sd.img", image)
                    device = str(image) + "@@" + str(card.START * card.SECTOR)
                    if case == "mbr":
                        with image.open("r+b") as stream:
                            stream.seek(454); stream.write(b"\x01")
                    elif case == "reserved-gap":
                        with image.open("r+b") as stream:
                            stream.seek(card.SECTOR); stream.write(b"TEST_HIDDEN_RAW_PAYLOAD")
                    elif case == "fat-copy":
                        with image.open("r+b") as stream:
                            stream.seek(card.START * card.SECTOR)
                            boot = stream.read(card.SECTOR)
                            reserved = struct.unpack_from("<H", boot, 14)[0]
                            size = struct.unpack_from("<H", boot, 22)[0]
                            stream.seek((card.START + reserved + size) * card.SECTOR + 10)
                            old = stream.read(1)
                            stream.seek(-1, 1); stream.write(bytes([old[0] ^ 1]))
                    else:
                        bad = root / "changed"
                        bad.write_bytes(b"changed bytes")
                        target = self.prefix + "/boot-guard.bin" if case == "payload" else "extra-file.txt"
                        subprocess.run(["mcopy", "-o", "-i", device, str(bad), "::/" + target],
                                       check=True, capture_output=True, timeout=30)
                        if case == "extra":
                            subprocess.run(["mattrib", "-i", device, "+h", "::/" + target],
                                           check=True, capture_output=True, timeout=30)
                    with self.assertRaisesRegex(ValueError, "differ"):
                        card.verify_card(image, self.files)

    def test_output_no_clobber_and_sibling_loader_refusal(self):
        before = (self.output / "native-sd.img").read_bytes()
        with self.assertRaisesRegex(ValueError, "fresh directory"):
            card.prepare(*self.inputs, self.output)
        self.assertEqual((self.output / "native-sd.img").read_bytes(), before)
        with tempfile.TemporaryDirectory(prefix="classic-wrong-loader-") as temporary:
            root = Path(temporary)
            wrong = root / "sibling.bin"; wrong.write_bytes(b"sibling loader")
            with self.assertRaisesRegex(ValueError, "held Classic BL33"):
                card.prepare(*self.inputs[:3], wrong, root / "out")
            self.assertFalse((root / "out/native-sd.img").exists())


if __name__ == "__main__":
    unittest.main()
