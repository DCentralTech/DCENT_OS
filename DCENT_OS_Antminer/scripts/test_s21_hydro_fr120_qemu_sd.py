# SPDX-License-Identifier: GPL-3.0-only
"""Check exact FR-1.20 selection, ordinary receipt custody and model trust."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import build_s21_hydro_fr120_qemu_sd as media
import build_s21e_xp_hydro_h6_qemu_sd as h6


@unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
class S21HydroFr120QemuTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_release_name_cannot_select_different_bytes(self):
        source = self.root / "FR-1.20(260224-S21 Hyd.).bmu"
        target = self.root / "ordinary-output"
        source.write_bytes(b"different archive under the right filename")
        with patch.object(media.stock.custody, "verify_bmu") as verifier:
            with self.assertRaisesRegex(ValueError, "Exact qualified S21 Hydro FR-1.20"):
                media.stock.produce(source, target, "export")
        verifier.assert_not_called()
        self.assertFalse(target.exists())

    def test_verify_reauthenticates_source_and_compares_exact_receipt(self):
        source = self.root / "board.bmu"
        target = self.root / "ordinary-output"
        receipt = {"board_target": media.stock.TARGET, "stock_subtype": media.stock.SUBTYPE}
        with (
            patch.object(media.stock.custody, "_open_release", return_value=(Mock(), media.stock.PROFILE)),
            patch.object(media.stock.custody, "_authenticate", return_value=(receipt, {"uImage": b"original"})) as auth,
        ):
            media.stock.produce(source, target, "export")
            path = target / media.stock.RECEIPT
            path.write_bytes(path.read_bytes().replace(b"HHB68XXX", b"HHB70XXX"))
            with self.assertRaisesRegex(ValueError, media.stock.RECEIPT):
                media.stock.produce(source, target, "verify")
        self.assertEqual(auth.call_count, 2)

    def test_wrong_authenticated_target_stops_before_key_work(self):
        args = {name: self.root / name for name in (
            "stock_bmu", "stock_inputs", "daemon", "pid1", "model_loader", "model_control", "model_fit_checker",
            "test_key_work_dir", "output")}
        verify_h6 = {"receipt": {"board_target": h6.stock.TARGET}}
        with patch.object(media.stock, "produce", return_value=verify_h6), patch.object(media.idle, "_fit") as sign:
            with self.assertRaisesRegex(ValueError, "Authenticated boot inputs differ from the selected model profile"):
                media.build(**args)
        sign.assert_not_called()
        self.assertFalse(args["output"].exists())
        self.assertFalse(args["test_key_work_dir"].exists())

    def test_fit_binds_separate_profile_and_all_three_roles(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-s21-hydro")
        self.assertIn(f'default = "{media.FIT_CONFIGURATION}";', profile.its)
        self.assertIn(f'key-name-hint = "{media.FIT_KEY}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        for sibling in (media.idle.U3, h6.PROFILE):
            self.assertNotIn(sibling.fit_key, profile.its)
            self.assertNotEqual(profile.data_uuid, sibling.data_uuid)
            self.assertNotEqual(profile.marker, sibling.marker)


if __name__ == "__main__":
    unittest.main()
