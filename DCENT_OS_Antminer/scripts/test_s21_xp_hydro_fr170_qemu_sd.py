# SPDX-License-Identifier: GPL-3.0-only
"""Verify exact FR-1.70 model custody and trust selection."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_s21_xp_hydro_fr170_qemu_sd as media
import recover_s21_xp_hydro_fr170_qemu_sd as recovery


class S21XpHydroFr170ModelTests(unittest.TestCase):
    def test_fit_and_data_use_the_exact_fr170_profile(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-s21xp-hydro")
        self.assertEqual(profile.text["etc/dcentos/board_target"], b"am2-s21xp-hydro\n")
        self.assertIn(b"FR-1.70 signed idle management model", profile.marker)
        self.assertIn("dcent.model=s21-xp-hydro-fr170-idle-v1", profile.bootargs)
        self.assertIn(f'default = "{media.FIT_CONFIGURATION}";', profile.its)
        self.assertIn(f'key-name-hint = "{media.FIT_KEY}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        self.assertNotIn(media.idle.FIT_KEY, profile.its)
        self.assertNotEqual(profile.data_uuid, profile.root_uuid)
        self.assertNotEqual(profile.data_uuid, media.idle.DATA_UUID)

    def test_stock_readback_remains_pinned_to_fr170(self):
        source = Path("/owned/fr170.bmu")
        directory = Path("/owned/fr170-export")
        expected = {"receipt": {"board_target": media.PROFILE.target}}
        with patch.object(media.stock.custody, "_produce", return_value=expected) as verify:
            self.assertIs(media._verify_stock(source, directory, "verify"), expected)
        verify.assert_called_once_with(source, directory, "verify", profiles=(media.stock.PROFILE,))

    def test_preview_uses_exact_profile_without_publication_path(self):
        stock, roles, current, used, replacement, checker = (
            Path("/owned") / name for name in ("stock", "roles", "current", "used", "replacement", "checker")
        )
        current_pin, replacement_pin = "1" * 64, "2" * 64
        arguments = ["preview", "--stock-bmu", str(stock), "--stock-inputs", str(roles),
                     "--current-base", str(current), "--current-receipt-sha256", current_pin,
                     "--used-card", str(used), "--replacement-base", str(replacement),
                     "--replacement-receipt-sha256", replacement_pin, "--model-fit-checker", str(checker)]
        with (patch.object(recovery.recovery, "_recover", return_value={"output_created": False}) as recover,
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(recovery.main(arguments), 0)
        self.assertIs(recovery.PROFILE.idle, media.PROFILE)
        recover.assert_called_once_with(recovery.PROFILE, media._verify_stock, stock_bmu=stock,
                                        stock_inputs=roles, current_base=current,
                                        current_receipt_sha256=current_pin, used_card=used,
                                        replacement_base=replacement, replacement_receipt_sha256=replacement_pin,
                                        model_fit_checker=checker, output=None)

    @unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_verified_h6_board_stops_before_model_signing(self):
        with tempfile.TemporaryDirectory() as lane:
            args = {name: Path(lane) / name for name in (
                "stock_bmu", "stock_inputs", "daemon", "pid1", "model_loader", "model_control",
                "model_fit_checker", "test_key_work_dir", "output")}
            sibling = {"receipt": {"board_target": media.stock.custody.S21E_XP_HYDRO_H6.target}}
            with patch.object(media, "_verify_stock", return_value=sibling), patch.object(media.idle, "_fit") as sign:
                with self.assertRaisesRegex(ValueError, "Authenticated boot inputs differ"):
                    media.build(**args)
            sign.assert_not_called()
            self.assertFalse(args["output"].exists())


if __name__ == "__main__":
    unittest.main()
