# SPDX-License-Identifier: GPL-3.0-only
"""Check ordinary custody in the exact U3S21EXPH stock-input command."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import export_u3s21exph_stock_boot as exporter


@unittest.skipUnless(exporter.ordinary._backend_available(), "requires Linux anchored ordinary files")
class U3BootExportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.source = self.work / "FR-1.76(260202-U3S21EXPH).bmu"
        self.output = self.work / "outputs"

    def test_expected_filename_does_not_admit_wrong_input(self):
        self.source.write_bytes(b"different archive under the expected model name")
        with patch.object(exporter.custody, "verify_bmu") as verifier:
            with self.assertRaisesRegex(ValueError, "Exact qualified U3S21EXPH"):
                exporter.produce(self.source, self.output, "export")
        verifier.assert_not_called()
        self.assertFalse(self.output.exists())

    def test_verification_checks_original_again_and_rejects_changed_output(self):
        held = Mock()
        receipt = {"board_target": exporter.TARGET}
        contents = {"devicetree.dtb": b"original-DTB"}
        with (patch.object(exporter.custody, "_open_release", return_value=(held, exporter.PROFILE)),
              patch.object(exporter.custody, "_authenticate", return_value=(receipt, contents)) as verified):
            created = exporter.produce(self.source, self.output, "export")
            observed = exporter.produce(self.source, self.output, "verify")
            self.assertEqual(created["receipt"], observed["receipt"])
            self.assertEqual(verified.call_count, 2)
            altered = self.output / "devicetree.dtb"
            altered.write_bytes(b"modified-DTB")
            with self.assertRaisesRegex(ValueError, "Published boot-input bytes differ: devicetree.dtb"):
                exporter.produce(self.source, self.output, "verify")
            self.assertEqual(verified.call_count, 3)

    def test_export_leaves_existing_destination_untouched(self):
        self.output.mkdir()
        marker = self.output / "previous-output"
        marker.write_bytes(b"preserve")
        with patch.object(exporter.custody, "_open_release") as verified:
            with self.assertRaisesRegex(ValueError, "Select a new ordinary"):
                exporter.produce(self.source, self.output, "export")
        verified.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"preserve")


if __name__ == "__main__":
    unittest.main()
