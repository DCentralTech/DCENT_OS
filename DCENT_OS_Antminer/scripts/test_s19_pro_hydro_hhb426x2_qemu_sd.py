# SPDX-License-Identifier: GPL-3.0-only
"""Check exact HHB426X2 media identity and ordinary model command routing."""

import io
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_s19_xp_plus_hydro_fr127_qemu_sd as xp_plus
import s19_pro_hydro_hhb426x2_qemu_sd as media


class ProHydroQemuSdTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        common = ("stock_bmu", "stock_inputs", "model_fit_checker")
        self.common = {name: self.root / name for name in common}
        self.build = {**self.common, **{name: self.root / name for name in
                      ("daemon", "pid1", "model_loader", "model_control", "test_key_work_dir", "output")}}
        self.recover = {**self.common, **{name: self.root / name for name in ("current_base", "used_card", "replacement_base")},
                        "current_receipt_sha256": "1" * 64, "replacement_receipt_sha256": "2" * 64}

    def arguments(self, operation, paths):
        return [operation, *(word for name, path in paths.items() for word in ("--" + name.replace("_", "-"), str(path)))]

    def test_only_exact_registered_model_owns_fit_and_data(self):
        profile = media.PROFILE
        self.assertIs(media.RECOVERY.idle, profile)
        self.assertEqual(profile.target, "am2-s19pro-hydro")
        self.assertEqual(profile.text["etc/dcentos/board_target"], b"am2-s19pro-hydro\n")
        self.assertIn(b"[mining]\nenabled = false\n", profile.text["etc/dcentrald-model.toml"])
        self.assertIn(f'key-name-hint = "{profile.fit_key}";', profile.its)
        self.assertIn('sign-images = "kernel", "fdt", "ramdisk";', profile.its)
        self.assertNotEqual(profile.data_uuid, xp_plus.PROFILE.data_uuid)
        self.assertNotEqual(profile.marker, xp_plus.PROFILE.marker)

    def test_commands_dispatch_one_exact_profile_and_preview_has_no_output(self):
        output = self.root / "recovered"
        with (patch.object(media.idle, "_build", return_value={}) as build,
              patch.object(media.recovery, "_recover", return_value={}) as recover,
              redirect_stdout(io.StringIO())):
            self.assertEqual(media.main(self.arguments("build", self.build)), 0)
            self.assertEqual(media.main(self.arguments("preview", self.recover)), 0)
            self.assertEqual(media.main(self.arguments("prepare", {**self.recover, "output": output})), 0)
        build.assert_called_once_with(media.PROFILE, media._verify_stock,
                                     profile_for_stock=media._profile_for_stock, **self.build)
        recover.assert_any_call(media.RECOVERY, media._verify_stock, output=None, **self.recover)
        recover.assert_any_call(media.RECOVERY, media._verify_stock, output=output, **self.recover)
        self.assertEqual(recover.call_count, 2)
        with patch.object(media.recovery, "_recover") as recover, redirect_stderr(io.StringIO()):
            for args in (self.arguments("preview", {**self.recover, "output": output}),
                         self.arguments("prepare", self.recover)):
                with self.assertRaises(SystemExit) as error:
                    media.main(args)
                self.assertEqual(error.exception.code, 2)
        recover.assert_not_called()
        self.assertFalse(output.exists())

    def test_fit_description_uses_verified_release_and_preserves_february_template(self):
        profile = media.PROFILE
        february = media.stock.S19_PRO_HYDRO.release
        march = "202303081529"
        self.assertEqual(media._profile_for_stock(profile, {"stock_release": february}), profile)
        translated = media._profile_for_stock(profile, {"stock_release": march})
        self.assertIn(march, translated.its)
        self.assertEqual(translated.its.replace(march, february), profile.its)
        self.assertEqual(translated.fit_configuration, profile.fit_configuration)
        self.assertEqual(translated.fit_key, profile.fit_key)

    @unittest.skipUnless(media.idle.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_foreign_stock_and_matching_foreign_receipt_stop_before_signing_or_publication(self):
        sibling = {"receipt": {"board_target": xp_plus.PROFILE.target}}
        with (patch.object(media.stock, "process_stock_boot_inputs", return_value=sibling),
              patch.object(media.idle, "_fit") as sign,
              patch.object(media.idle.model, "_capture") as snapshot):
            with self.assertRaisesRegex(ValueError, "Authenticated boot inputs differ"):
                media.build(**self.build)
            with self.assertRaisesRegex(ValueError, "Authenticated stock boot inputs differ"):
                media.recover(output=None, **self.recover)
        sign.assert_not_called()
        snapshot.assert_not_called()
        receipt = self.root / media.idle.model.RECEIPT_NAME
        receipt.write_bytes(media.idle.ordinary._encoded({
            "board_target": xp_plus.PROFILE.target, "schema": xp_plus.PROFILE.schema,
        }))
        sha = media.idle.model._digest_file(receipt)["sha256"]
        with ExitStack() as resources, patch.object(media.idle, "_verify_fit") as verify:
            with self.assertRaisesRegex(ValueError, "Exact independently authenticated .* producer package"):
                media.recovery._package(self.root, sha, None, self.root / "snapshot", None, resources, media.RECOVERY)
        verify.assert_not_called()
        self.assertFalse((self.root / "snapshot").exists())


if __name__ == "__main__":
    unittest.main()
