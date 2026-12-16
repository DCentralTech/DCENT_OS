"""Exercise the mapped NAND library on a RAM medium with fake MTD syscalls."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parent / "first_install" / "am3_bb_mapped"


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("gcc"),
                     "Linux GCC and sanitizer runtime required")
class MappedNandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix="bb-mapped-c-test-")
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.output = Path(cls.workspace.name)
        compiler = shutil.which("gcc")
        flags = ["-std=c11", "-D_GNU_SOURCE", "-D_FILE_OFFSET_BITS=64",
                 "-Wall", "-Wextra", "-Werror", "-O1", "-g",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-pie",
                 "-I", str(SOURCE)]
        for name in ("mapped_writer", "mapped_mtd_io", "capture_file",
                     "test_mapped_writer", "test_mtd_io", "test_capture"):
            subprocess.run([compiler, *flags, "-c", str(SOURCE / (name + ".c")),
                            "-o", str(cls.output / (name + ".o"))],
                           capture_output=True, text=True, check=True, timeout=30)
        for test in ("test_mapped_writer", "test_mtd_io", "test_capture"):
            # The MTD fixture includes the actual adapter with syscall endpoints
            # replaced in that translation unit. The production object above
            # compiles separately and is never invoked against a live device.
            subprocess.run([compiler, "-fsanitize=address,undefined", "-no-pie",
                            str(cls.output / (test + ".o")),
                            str(cls.output / "mapped_writer.o"),
                            "-o", str(cls.output / test)],
                           capture_output=True, text=True, check=True, timeout=30)

    def run_cases(self, name, expected):
        result = subprocess.run([str(self.output / name)], check=False, capture_output=True,
                                text=True, timeout=60,
                                env=dict(os.environ, LC_ALL="C",
                                         ASAN_OPTIONS="detect_leaks=1:abort_on_error=1"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)
        self.assertEqual(result.stderr, "")

    def test_mapped_core_install_restore_and_faults(self):
        self.run_cases("test_mapped_writer",
                       "26 mapped-writer cases passed; RAM fixtures only\n")

    def test_actual_adapter_ecc_io_identity_and_full_transaction(self):
        self.run_cases("test_mtd_io",
                       "31 MTD adapter cases passed; fake syscalls and RAM only\n")


    def test_readonly_capture_and_ram_candidate_failures(self):
        self.run_cases("test_capture",
                       "34 capture-only HOST shim cases passed; no real MTD/mount/target\n")


if __name__ == "__main__":
    unittest.main()
