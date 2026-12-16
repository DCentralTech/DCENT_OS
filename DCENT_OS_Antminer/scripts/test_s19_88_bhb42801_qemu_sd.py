# SPDX-License-Identifier: GPL-3.0-only
"""Check the isolated S19 (88) model profile and its exact source gate."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_s19_88_bhb42801_qemu_sd as media


class S1988QemuTests(unittest.TestCase):
    def test_model_uses_distinct_idle_sd_and_required_fit(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-s19-88")
        self.assertEqual(profile.text["etc/dcentos/board_target"], b"am2-s19-88\n")
        self.assertIn(b"[mining]\nenabled = false\n", profile.text["etc/dcentrald-model.toml"])
        self.assertIn(b"BHB42801", profile.marker)
        self.assertIn(f'default = "{profile.fit_configuration}";', profile.its)
        self.assertIn(f'key-name-hint = "{profile.fit_key}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        self.assertNotIn(media.idle.U3.fit_key, profile.its)
        self.assertNotEqual(profile.data_uuid, media.idle.U3.data_uuid)

    @unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_other_receipts_never_reach_key_generation(self):
        exact = media.stock.S19_88
        receipt = {"board_target": exact.target, "schema": exact.schema, "source_bmu": exact.source_pin}
        carrier = Path("carrier.bmu")
        roles = Path("roles")
        with patch.object(media.stock, "process_stock_boot_inputs", return_value={"receipt": receipt}) as verify:
            self.assertIs(media._verify_stock(carrier, roles, "verify")["receipt"], receipt)
        verify.assert_called_once_with("am2-s19-88", carrier, "verify", roles)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            keys = Path(temporary) / "keys"
            for change in ({"schema": "other-release"}, {"source_bmu": media.stock.S19I.source_pin}):
                with (self.subTest(change=change), patch.object(media.stock, "process_stock_boot_inputs",
                      return_value={"receipt": {**receipt, **change}}), patch.object(media.idle, "_fit") as signer):
                    with self.assertRaisesRegex(ValueError, "Exact December 2022 S19 \\(88\\) BHB42801"):
                        media.build(stock_bmu=carrier, stock_inputs=roles, daemon=Path("daemon"), pid1=Path("pid1"),
                                    model_loader=Path("loader"), model_control=Path("control"),
                                    model_fit_checker=Path("checker"), test_key_work_dir=keys, output=output)
                    signer.assert_not_called()
                    self.assertFalse(keys.exists())
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
