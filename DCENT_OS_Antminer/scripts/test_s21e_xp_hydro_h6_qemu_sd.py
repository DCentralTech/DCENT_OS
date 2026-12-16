# SPDX-License-Identifier: GPL-3.0-only
"""Check exact H6 model trust, selection and stock output custody."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import build_s21e_xp_hydro_h6_qemu_sd as media


@unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
class H6QemuMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_h6_fit_uses_only_its_own_signed_profile(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-xil-s21e-xp-hydro")
        self.assertIn(f'default = "{media.FIT_CONFIGURATION}";', profile.its)
        self.assertIn(f'key-name-hint = "{media.FIT_KEY}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        self.assertNotIn(media.idle.FIT_KEY, profile.its)
        self.assertNotEqual(profile.data_uuid, media.idle.DATA_UUID)
        self.assertNotEqual(profile.pid1, media.idle.PID1)

    def test_wrong_stock_input_refused_before_signature_verification(self):
        source = self.root / "Antminer-S21e-XP-Hyd.-release-202501061507.bmu"
        output = self.root / "output"
        source.write_bytes(b"wrong BMU under original H6 filename")
        with patch.object(media.stock.custody, "verify_bmu") as verifier:
            with self.assertRaisesRegex(ValueError, "Exact qualified S21e XP Hydro H6"):
                media.stock.produce(source, output, "export")
        verifier.assert_not_called()
        self.assertFalse(output.exists())

    def test_export_verify_reconstructs_and_checks_receipt(self):
        source = self.root / "h6.bmu"
        output = self.root / "output"
        receipt = {"board_target": media.stock.TARGET}
        with (
            patch.object(media.stock.custody, "_open_release", return_value=(Mock(), media.stock.PROFILE)),
            patch.object(media.stock.custody, "_authenticate", return_value=(receipt, {"uImage": b"original"})) as auth,
        ):
            media.stock.produce(source, output, "export")
            (output / media.stock.RECEIPT).write_bytes(b"{}\n")
            with self.assertRaisesRegex(ValueError, "Published boot-input bytes differ"):
                media.stock.produce(source, output, "verify")
        self.assertEqual(auth.call_count, 2)

    def test_wrong_verified_board_stops_before_development_signing(self):
        args = {name: self.root / name for name in (
            "stock_bmu", "stock_inputs", "daemon", "pid1", "model_loader", "model_control", "model_fit_checker",
            "test_key_work_dir", "output")}
        sibling = {"receipt": {"board_target": media.idle.stock.TARGET}}
        with patch.object(media.stock, "produce", return_value=sibling), patch.object(media.idle, "_fit") as sign:
            with self.assertRaisesRegex(ValueError, "Authenticated boot inputs differ from the selected model profile"):
                media.build(**args)
        sign.assert_not_called()
        self.assertFalse(args["output"].exists())


if __name__ == "__main__":
    unittest.main()
