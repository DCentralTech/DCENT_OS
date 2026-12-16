# SPDX-License-Identifier: GPL-3.0-only
"""Exact S21e Hydro FR-1.42 model and stock-input boundaries."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_s21e_hydro_fr142_qemu_sd as media


class S21eHydroQemuMediaTests(unittest.TestCase):
    def test_fit_and_data_use_the_exact_s21e_hydro_profile(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-s21e-hydro")
        self.assertIn('default = "s21e-hydro-fr142-model";', profile.its)
        self.assertIn('key-name-hint = "s21e-hydro-fr142-qemu-only";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        self.assertIn("dcent.model=s21e-hydro-fr142-idle-v1", profile.bootargs)
        self.assertEqual(profile.text["etc/dcentos/board_target"], b"am2-s21e-hydro\n")
        self.assertNotEqual(profile.marker, media.idle.U3.marker)

    @unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_wrong_stock_receipts_cannot_reach_signing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            arguments = {name: root / name for name in (
                "stock_bmu", "stock_inputs", "daemon", "pid1", "model_loader", "model_control",
                "model_fit_checker", "test_key_work_dir", "output",
            )}
            cases = (
                ({"board_target": "am2-s21plus-hydro", "source_bmu": media.S21E_HYDRO.source_pin},
                 "differ from the selected model"),
                ({"board_target": "am2-s21e-hydro", "source_bmu": {"bytes": 1, "sha256": "0" * 64}},
                 "requires the exact FR-1.42 stock release"),
            )
            for receipt, reason in cases:
                with self.subTest(receipt=receipt), \
                     patch.object(media, "process_stock_boot_inputs", return_value={"receipt": receipt}) as verify, \
                     patch.object(media.idle, "_fit") as signer:
                    with self.assertRaisesRegex(ValueError, reason):
                        media.build(**arguments)
                    verify.assert_called_once_with(
                        "am2-s21e-hydro", arguments["stock_bmu"], "verify", arguments["stock_inputs"],
                    )
                    signer.assert_not_called()
                    self.assertFalse(arguments["output"].exists())


if __name__ == "__main__":
    unittest.main()
