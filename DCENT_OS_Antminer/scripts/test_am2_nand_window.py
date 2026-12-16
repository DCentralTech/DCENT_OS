#!/usr/bin/env python3
"""AM2 fixed-window NAND read-health regression for Linux with GCC.

Run unprivileged: python3 scripts/test_am2_nand_window.py
Linux MTD UAPI headers are required. The repository C is compile-checked, and
its logic executes only through the test-only ordinary-file syscall wrapper.
No firmware, real MTD device, device node or kernel module is used.
"""
import os
from pathlib import Path
import shutil
import struct
import sys
import subprocess
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parent
MIB = 1024 * 1024
PAGE = 2048
ERASE = 131072
LAYOUTS = {
    "stock8": (("BOOT.bin-dts-marker-kernel", 40*MIB), ("ramfs", 32*MIB),
               ("configs", 8*MIB), ("sig", 2*MIB), ("reserve1", 14*MIB),
               ("upgrade-ramfs", 16*MIB), ("upgrade-file", 56*MIB), ("reserve2", 88*MIB)),
    "dual10": (("boot", 8*MIB), ("boot-failover", 12*MIB), ("fpga1", 2*MIB),
               ("fpga2", 2*MIB), ("uboot_env", MIB//2), ("miner_cfg", MIB//2),
               ("recovery", 87*MIB), ("firmware1", 57*MIB),
               ("firmware2", 57*MIB), ("factory", 30*MIB)),
}


@unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc"), "Linux GCC and MTD UAPI headers required")
class AM2EccTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="am2-ecc-build-")
        cls.binary = Path(cls.build.name) / "am2-ecc-fixture"
        selected = ROOT / "first_install/am2_nand_window.c"
        for source, output in (
            (selected, Path(cls.build.name)/"am2-production"),
            (ROOT/"first_install/test_am2_nand_shim.c", cls.binary),
        ):
            subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                            str(source), "-o", str(output)],
                           check=True, capture_output=True, text=True, timeout=60)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="am2-ecc-files-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def fixture(self, layout):
        root = self.root/layout
        for directory in ("dev", "proc", "sys/class/mtd"):
            (root/directory).mkdir(parents=True, exist_ok=True)
        rows = ["dev: size erasesize name\n"]
        for index, (name, size) in enumerate(LAYOUTS[layout]):
            with (root/f"dev/mtd{index}").open("wb") as file:
                file.truncate(size)
            sysdir = root/f"sys/class/mtd/mtd{index}"
            sysdir.mkdir()
            for key, value in (("name", name), ("size", size), ("erasesize", ERASE),
                               ("dev", f"90:{2*index}")):
                (sysdir/key).write_text(str(value)+"\n")
            rows.append(f'mtd{index}: {size:08x} 00020000 "{name}"\n')
        (root/"proc/mtd").write_text("".join(rows))
        (root/"proc/cmdline").write_text("console=ttyPS0 root=/dev/ram0\n")
        part, window, size = (4, "fpga-staging", MIB) if layout == "stock8" else (2, "fpga1", 2*MIB)
        snapshot = b"Source-authored AM2 capture fixture\n"
        with (root/f"dev/mtd{part}").open("r+b") as file:
            file.write(snapshot)
        payload = root/"payload"
        payload.write_bytes(b"Source-authored FPGA write fixture\n" + b"X"*PAGE)
        body = b"fixture=present\0\0".ljust(ERASE-5, b"\0")
        crc = struct.pack("<I", zlib.crc32(body))
        env_part, env_offset = (0, 24*MIB) if layout == "stock8" else (4, 0)
        with (root/f"dev/mtd{env_part}").open("r+b") as file:
            file.seek(env_offset)
            file.write(crc+b"\x01"+body)
            file.write(crc+b"\x00"+body)
        (root/"expected-env").write_text("fixture=present\n")
        return root, part, window, size, snapshot, payload

    def invoke(self, root, *args, fault=""):
        return subprocess.run([str(self.binary), *map(str,args)], text=True,
                              capture_output=True, timeout=30,
                              env=dict(os.environ, AM2_ECC_FIXTURE_ROOT=str(root),
                                       AM2_ECC_FAULT=fault))

    def refused(self, result):
        self.assertEqual(result.returncode, 1, result.stdout+result.stderr)
        self.assertIn("ECC", result.stderr)
        for forbidden in ("state=captured", "state=readback_verified",
                          "state=redundant_environment_verified"):
            self.assertNotIn(forbidden, result.stdout)

    def test_hidden_uncorrectable_capture_is_refused(self):
        # Exact captured bytes alone cannot qualify a NAND read when the
        # independently reported failed-ECC counter increases.
        root, part, window, size, snapshot, payload = self.fixture("stock8")
        result = self.invoke(root, "read", "stock8", window, root/"capture", fault="failed-first")
        self.refused(result)
        self.assertFalse((root/"events").exists())
        self.assertEqual((root/f"dev/mtd{part}").read_bytes()[:len(snapshot)], snapshot)

    def test_capture_refuses_late_page_wrap_and_missing_stats_both_layouts(self):
        for layout in LAYOUTS:
            for fault in ("failed-last", "failed-wrap", "stats-before", "stats-after"):
                with self.subTest(layout=layout, fault=fault):
                    root, part, window, size, snapshot, payload = self.fixture(layout)
                    result = self.invoke(root, "read", layout, window, root/"capture", fault=fault)
                    self.refused(result)
                    self.assertFalse((root/"events").exists())
                    shutil.rmtree(root)

    def test_both_redundant_env_copies_and_key_verifier_use_ecc_gate(self):
        for layout in LAYOUTS:
            for command in ("verify-env", "verify-env-keys"):
                for fault in ("failed-first", "failed-second-copy", "failed-wrap", "stats-before", "stats-after"):
                    with self.subTest(layout=layout, command=command, fault=fault):
                        root, part, window, size, snapshot, payload = self.fixture(layout)
                        args = [command, layout]
                        if command.endswith("-keys"):
                            args.append(root/"expected-env")
                        self.refused(self.invoke(root, *args, fault=fault))
                        self.assertFalse((root/"events").exists())
                        shutil.rmtree(root)

    def test_postclose_payload_tail_last_page_and_stats_never_report_verified(self):
        for layout in LAYOUTS:
            for fault in ("readback-first", "readback-tail", "readback-last", "failed-wrap",
                          "readback-stats-before", "readback-stats-after"):
                with self.subTest(layout=layout, fault=fault):
                    root, part, window, size, snapshot, payload = self.fixture(layout)
                    self.refused(self.invoke(root, "write", layout, window, payload, fault=fault))
                    self.assertIn("erase", (root/"events").read_text())
                    self.assertIn("write", (root/"events").read_text())
                    # Deliberately matching data proves hash/memcmp alone is
                    # insufficient; no corrupt-byte injection occurs in shim.
                    raw = (root/f"dev/mtd{part}").read_bytes()
                    expected = payload.read_bytes()
                    self.assertEqual(raw[:len(expected)], expected)
                    self.assertEqual(raw[len(expected):size], b"\xff"*(size-len(expected)))
                    shutil.rmtree(root)

    def test_clean_corrected_and_preexisting_failed_counts_remain_compatible(self):
        for layout in LAYOUTS:
            for fault in ("", "corrected", "preexisting-failed"):
                with self.subTest(layout=layout, fault=fault):
                    root, part, window, size, snapshot, payload = self.fixture(layout)
                    for command in ("verify-env", "verify-env-keys"):
                        args = [command, layout]
                        if command.endswith("-keys"):
                            args.append(root/"expected-env")
                        result = self.invoke(root, *args, fault=fault)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("state=redundant_environment_verified", result.stdout)
                    result = self.invoke(root, "read", layout, window, root/"capture", fault=fault)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("state=captured", result.stdout)
                    self.assertEqual((root/"capture").read_bytes(), (snapshot+b"\0"*size)[:size])
                    result = self.invoke(root, "write", layout, window, payload, fault=fault)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("state=readback_verified", result.stdout)
                    shutil.rmtree(root)


if __name__ == "__main__":
    unittest.main()
