# SPDX-License-Identifier: GPL-3.0-only
"""Check the ePIC UMC FIT geometry used by the ARM Linux handoff."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import build_epic_umc_qemu_sd as epic


@unittest.skipUnless(shutil.which("mkimage") and shutil.which("dtc"), "requires U-Boot FIT host tools")
class EpicFitGeometryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        (self.work / "model.its").write_text(epic.ITS, encoding="ascii")
        (self.work / "zImage").write_bytes(b"kernel fixture")
        (self.work / "initrd.cpio.gz").write_bytes(b"odd initramfs payload")
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", "model.dtb"],
                       cwd=self.work, input=b"/dts-v1/; / { chosen {}; };\n", check=True)

    def build_fit(self, alignment):
        subprocess.run(["mkimage", "-E", "-B", f"{alignment:x}", "-f", "model.its", "fit.itb"],
                       cwd=self.work, check=True, capture_output=True)
        return (self.work / "fit.itb").read_bytes()

    def test_page_aligned_roles_keep_the_dtb_out_of_the_initrd_pages(self):
        fit = self.build_fit(4096)
        self.assertEqual(epic._fit_members(fit, self.work)["initrd.cpio.gz"]["bytes"], 21)
        positions = {entry["name"]: entry for entry in epic.fat.inspect_fit(fit)["images"]}
        initrd, dtb = positions["root"], positions["board"]
        initrd_last_byte = initrd["file_offset"] + initrd["bytes"] - 1
        self.assertLess(initrd_last_byte // 4096, dtb["file_offset"] // 4096)

    def test_eight_byte_alignment_is_insufficient(self):
        fit = self.build_fit(8)
        with self.assertRaisesRegex(ValueError, "FIT payload alignment"):
            epic._fit_members(fit, self.work)


if __name__ == "__main__":
    unittest.main()
