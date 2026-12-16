# SPDX-License-Identifier: GPL-3.0-only
"""Exact source identity and development trust controls for U3 model media."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build_u3s21exph_qemu_sd as media


@unittest.skipUnless(media.ordinary._backend_available(), "requires Linux anchored ordinary files")
class U3QemuMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        self.args = {name: self.root / name for name in ("stock_bmu", "stock_inputs", "daemon", "pid1",
                                                          "model_loader", "model_control", "model_fit_checker", "output")}
        self.args["test_key_work_dir"] = keys

    def test_fit_binds_own_configuration_and_all_roles(self):
        self.assertIn('default = "u3-model";', media.ITS)
        self.assertIn('key-name-hint = "u3s21exph-qemu-only";', media.ITS)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', media.ITS)
        self.assertNotIn("s23e-qemu-only", media.ITS)
        self.assertIn("dcent.model=u3s21exph-idle-v1", media.BOOTARGS)

    def test_stock_refusal_precedes_development_signing(self):
        with patch.object(media.stock, "produce", side_effect=ValueError("Exact U3 release required")) as verify, \
             patch.object(media, "_fit") as signer:
            with self.assertRaisesRegex(ValueError, "Exact U3 release"):
                media.build(**self.args)
        verify.assert_called_once_with(self.args["stock_bmu"], self.args["stock_inputs"], "verify")
        signer.assert_not_called()
        self.assertFalse(self.args["output"].exists())
        self.assertEqual(list(self.args["test_key_work_dir"].iterdir()), [])

    def test_unqualified_daemon_never_reaches_signing(self):
        self.args["daemon"].write_bytes(b"different first-party daemon build")
        pins = {name: {"bytes": 1, "sha256": "0" * 64} for name in media.model.RUNTIME_FILES[:2]}
        receipt = {"board_target": media.stock.TARGET, "files": pins}
        with patch.object(media.stock, "produce", return_value={"receipt": receipt}), \
             patch.object(media, "_fit") as signer:
            with self.assertRaisesRegex(ValueError, "Qualified input bytes differ for dcentrald"):
                media.build(**self.args)
        signer.assert_not_called()
        self.assertFalse(self.args["output"].exists())
        self.assertEqual(list(self.args["test_key_work_dir"].iterdir()), [])


if __name__ == "__main__":
    unittest.main()
