# SPDX-License-Identifier: GPL-3.0-only
"""Check exact XP+ signed model recovery selection and preview semantics."""

import io
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import build_s21_hydro_fr120_qemu_sd as s21
import recover_s19_xp_plus_hydro_fr127_qemu_sd as xp_plus

recovery = xp_plus.recovery


class XPPlusHydroRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.paths = {name: self.root / name for name in (
            "stock_bmu", "stock_inputs", "current_base", "used_card", "replacement_base", "model_fit_checker")}
        self.inputs = {**self.paths, "current_receipt_sha256": "1" * 64, "replacement_receipt_sha256": "2" * 64}
        self.arguments = [part for name, path in self.inputs.items()
                          for part in ("--" + name.replace("_", "-"), str(path))]

    def test_preview_has_no_publish_path_but_prepare_requires_one(self):
        with patch.object(recovery, "_recover", return_value={}) as core, redirect_stdout(io.StringIO()):
            self.assertEqual(xp_plus.main(["preview", *self.arguments]), 0)
        core.assert_called_once_with(xp_plus.PROFILE, xp_plus.xp_plus._verify_stock, output=None, **self.inputs)
        output = self.root / "requested-output"
        with patch.object(recovery, "_recover") as core, redirect_stderr(io.StringIO()):
            for arguments in (["preview", "--output", str(output)], ["prepare"]):
                with self.assertRaises(SystemExit) as error:
                    xp_plus.main([*arguments, *self.arguments])
                self.assertEqual(error.exception.code, 2)
        core.assert_not_called()
        self.assertFalse(output.exists())

    @unittest.skipUnless(recovery.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_independently_pinned_sibling_receipt_cannot_enter_xp_plus_fit(self):
        source = self.root / recovery.model.RECEIPT_NAME
        source.write_bytes(recovery.ordinary._encoded({"schema": s21.PROFILE.schema, "board_target": s21.PROFILE.target}))
        actual = recovery.model._digest_file(source)["sha256"]
        stage = self.root / "uncreated"
        with ExitStack() as resources, patch.object(recovery.u3, "_verify_fit") as verify:
            for digest, message in (("0" * 64, "independently supplied SHA-256"),
                                    (actual, "Exact independently authenticated S19 XP\\+ Hydro FR-1.27")):
                with self.assertRaisesRegex(ValueError, message):
                    recovery._package(self.root, digest, None, stage, {}, resources, xp_plus.PROFILE)
        verify.assert_not_called()
        self.assertFalse(stage.exists())

    @unittest.skipUnless(recovery.ordinary._backend_available(), "requires Linux anchored ordinary files")
    def test_verified_foreign_stock_cannot_proceed_to_snapshot(self):
        foreign_stock = {"receipt": {"board_target": s21.PROFILE.target}}
        with (patch.object(xp_plus.xp_plus, "_verify_stock", return_value=foreign_stock),
              patch.object(recovery.model, "_capture") as snapshot):
            with self.assertRaisesRegex(ValueError, "Authenticated stock boot inputs differ"):
                xp_plus.recover(output=None, **self.inputs)
        snapshot.assert_not_called()


if __name__ == "__main__":
    unittest.main()
