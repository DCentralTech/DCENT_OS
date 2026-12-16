# SPDX-License-Identifier: GPL-3.0-only
"""Check exact FR-1.27 selection and isolated model trust."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import build_s19_xp_plus_hydro_fr127_qemu_sd as media
import build_s21_hydro_fr120_qemu_sd as s21
import build_s21e_xp_hydro_h6_qemu_sd as h6
from cryptography import x509
from cryptography.x509.oid import NameOID


class XPPlusHydroQemuTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_model_separates_identity_sd_and_required_fit(self):
        profile = media.PROFILE
        self.assertEqual(profile.target, "am2-s19xp-plus-hydro")
        self.assertEqual(profile.text["etc/dcentos/board_target"], b"am2-s19xp-plus-hydro\n")
        self.assertIn(b"[mining]\nenabled = false\n", profile.text["etc/dcentrald-model.toml"])
        self.assertIn(f'default = "{profile.fit_configuration}";', profile.its)
        self.assertIn(f'key-name-hint = "{profile.fit_key}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        for sibling in (s21.PROFILE, h6.PROFILE, media.idle.U3):
            self.assertNotIn(sibling.fit_key, profile.its)
            self.assertNotEqual(profile.root_uuid, sibling.root_uuid)
            self.assertNotEqual(profile.data_uuid, sibling.data_uuid)
            self.assertNotEqual(profile.marker, sibling.marker)

    @unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_exact_source_and_wrong_authenticated_target_precede_signing(self):
        paths = {name: self.root / name for name in (
            "stock_bmu", "stock_inputs", "daemon", "pid1", "model_loader", "model_control",
            "model_fit_checker", "test_key_work_dir", "output")}
        sibling = {"receipt": {"board_target": s21.PROFILE.target}}
        with (patch.object(media.stock, "process_stock_boot_inputs", return_value=sibling) as verify,
              patch.object(media.idle, "_fit") as signer):
            with self.assertRaisesRegex(ValueError, "Authenticated boot inputs differ from the selected model profile"):
                media.build(**paths)
        verify.assert_called_once_with("am2-s19xp-plus-hydro", paths["stock_bmu"], "verify", paths["stock_inputs"])
        signer.assert_not_called()
        self.assertFalse(paths["test_key_work_dir"].exists())
        self.assertFalse(paths["output"].exists())

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL certificate creation")
    def test_openssl_accepts_literal_model_subject_and_cleans_keys(self):
        class CertificateCreated(Exception):
            pass

        keys = self.root / "keys"
        keys.mkdir()
        parent = Mock(path=keys)
        for profile in (media.PROFILE, s21.PROFILE, h6.PROFILE, media.idle.U3):
            with self.subTest(profile=profile.target):
                def run(work, *command):
                    if command[0] == "fdtget":
                        return b"/amba/serial@e0001000\n"
                    if command[0] == "openssl":
                        result = subprocess.run(command, cwd=work, capture_output=True, check=True)
                        if command[1] == "req":
                            cert = x509.load_pem_x509_certificate(Path(command[-1]).read_bytes())
                            self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
                                             f"{profile.label} QEMU Model Only")
                            raise CertificateCreated
                        return result.stdout

                with patch.object(media.idle.model, "_run", side_effect=run), self.assertRaises(CertificateCreated):
                    media.idle._fit(self.root, parent, profile)
                self.assertEqual(list(keys.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
