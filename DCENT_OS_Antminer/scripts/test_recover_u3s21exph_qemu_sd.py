# SPDX-License-Identifier: GPL-3.0-only
"""Exercise exact U3 model recovery trust and full DATA custody."""

import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import recover_u3s21exph_qemu_sd as recovery


@unittest.skipUnless(recovery.ordinary._backend_available(), "requires Linux anchored ordinary files")
class U3RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def card(self, name, boot, data=b""):
        path = self.root / name
        with path.open("xb") as image:
            image.truncate(recovery.model.CARD_BYTES)
            image.seek(recovery.model.BOOT_OFFSET)
            image.write(boot)
            image.seek(recovery.model.DATA_OFFSET)
            image.write(data)
        return path

    def test_wrong_independent_receipt_stops_before_package_read(self):
        (self.root / recovery.model.RECEIPT_NAME).write_text("{}\n")
        snapshot = self.root / "snapshot"
        with ExitStack() as resources, patch.object(recovery, "_require_pristine") as validate:
            with self.assertRaisesRegex(ValueError, "differs from the independently supplied SHA-256"):
                recovery._package(self.root, "0" * 64, None, snapshot, None, resources)
        validate.assert_not_called()
        self.assertFalse(snapshot.exists())

    def test_matching_receipt_pin_does_not_admit_foreign_board(self):
        report = {"schema": recovery.u3.SCHEMA, "board_target": "am2-s23e-u2h"}
        path = self.root / recovery.model.RECEIPT_NAME
        path.write_bytes(recovery.ordinary._encoded(report))
        snapshot = self.root / "snapshot"
        with ExitStack() as resources, patch.object(recovery.u3, "_verify_fit") as fit:
            with self.assertRaisesRegex(ValueError, "Exact independently authenticated U3 QEMU producer package"):
                recovery._package(self.root, recovery.model._digest_file(path)["sha256"], None, snapshot, None, resources)
        fit.assert_not_called()
        self.assertFalse(snapshot.exists())

    def test_used_boot_requires_exact_pinned_current_card(self):
        current = self.card("current.raw", b"current BOOT")
        replacement = self.card("replacement.raw", b"replacement BOOT")
        used = self.card("used.raw", b"replacement BOOT")
        with patch.object(recovery.model, "_run") as filesystem:
            with self.assertRaisesRegex(ValueError, "Used U3 MBR, gap and BOOT do not match the pinned current base"):
                recovery._retained_data(self.root, used, current, replacement)
        filesystem.assert_not_called()

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("mke2fs", "e2fsck", "debugfs")),
                         "requires ordinary EXT2 host tools")
    def test_retained_entire_data_extent_and_exact_marker(self):
        contents = self.root / "contents"
        contents.mkdir()

        def filesystem(name, fixture, marker):
            (contents / "model-tag").write_bytes(marker)
            (contents / "fixture-auth").write_bytes(fixture)
            path = self.root / name
            with path.open("xb") as image:
                image.truncate(recovery.DATA_BYTES)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", "-U", recovery.u3.DATA_UUID,
                            "-d", contents, path], check=True, capture_output=True, timeout=15)
            return path.read_bytes()

        pristine = filesystem("pristine.ext2", b"empty fixture", recovery.u3.MARKER)
        retained = filesystem("used.ext2", b"persisted operator fixture", recovery.u3.MARKER)
        changed = filesystem("incompatible.ext2", b"persisted operator fixture", b"foreign model DATA\n")
        current = self.card("current.raw", b"current BOOT", pristine)
        replacement = self.card("replacement.raw", b"replacement BOOT", pristine)
        used = self.card("used.raw", b"current BOOT", retained)
        self.assertEqual(recovery._retained_data(self.root, used, current, replacement), retained)
        bad = self.card("foreign.raw", b"current BOOT", changed)
        with self.assertRaisesRegex(ValueError, "Exact U3 idle model DATA marker required"):
            recovery._retained_data(self.root, bad, current, replacement)


if __name__ == "__main__":
    unittest.main()
