# SPDX-License-Identifier: GPL-3.0-only
"""Check exact release selection and readback for the S21 XP Hydro stock export."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import export_s21_xp_hydro_stock_boot as exporter


@unittest.skipUnless(exporter.custody.ordinary._backend_available(), "requires Linux anchored ordinary files")
class S21XpHydroStockExportTests(unittest.TestCase):
    def test_named_release_uses_only_its_own_exact_pin(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(exporter.custody, "verify_bmu") as verify:
            root = Path(temporary)
            source = root / "FR-1.70(260108-S21 XP Hyd.).bmu"
            source.write_bytes(b"different package named for the exact release")
            with self.assertRaisesRegex(ValueError, "Exact qualified S21 XP Hydro FR-1.70"):
                exporter.produce(source, root / "result", "export")
            verify.assert_not_called()
            self.assertFalse((root / "result").exists())

    def test_verify_requires_exact_receipt_from_reauthenticated_source(self):
        report = {"board_target": exporter.TARGET, "source_bmu": exporter.SOURCE}
        held = Mock()
        members = {"stock-kernel.zImage": b"exact kernel"}
        with (tempfile.TemporaryDirectory() as temporary,
              patch.object(exporter.custody, "_open_release", return_value=(held, exporter.PROFILE)),
              patch.object(exporter.custody, "_authenticate", return_value=(report, members)) as authenticate):
            root = Path(temporary)
            source, outcome = root / "source", root / "result"
            self.assertEqual(exporter.produce(source, outcome, "export")["receipt"], report)
            self.assertEqual(exporter.produce(source, outcome, "verify")["receipt"], report)
            receipt = outcome / exporter.RECEIPT
            receipt.write_bytes(receipt.read_bytes().replace(b"am2-s21xp-hydro", b"am2-u3s21exph"))
            with self.assertRaisesRegex(ValueError, exporter.RECEIPT):
                exporter.produce(source, outcome, "verify")
            self.assertEqual(authenticate.call_count, 3)


if __name__ == "__main__":
    unittest.main()
