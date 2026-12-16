"""Exact retained S21 input and offline console-script controls; no target run."""
from pathlib import Path
import copy
import os
import struct
import subprocess
import tempfile
import unittest
import zlib

import modern_amlogic_console_sd as modern


class ModernPureFormatTest(unittest.TestCase):
    def test_legacy_script_crc_and_length_table_need_no_private_corpus(self):
        command = b"echo 'public deterministic format control'\nfalse\n"
        raw = modern.legacy_script(command, 1700000000)
        fields = struct.unpack(">7I4B32s", raw[:64])
        self.assertEqual(fields[0], 0x27051956)
        self.assertEqual(fields[1], zlib.crc32(raw[:4] + bytes(4) + raw[8:64]))
        self.assertEqual(fields[3], len(raw) - 64)
        self.assertEqual(fields[6], zlib.crc32(raw[64:]))
        self.assertEqual(fields[7:11], (5, 22, 6, 0))
        self.assertEqual(raw[64:72], struct.pack(">II", len(command), 0))
        self.assertEqual(raw[72:], command)

    def test_launcher_retains_extra_probe_and_size_gate_before_autoscr(self):
        report = {"copy_directory": "/dcentos/s21-console/" + "1" * 64}
        raw = modern.launcher(report, 1024).decode()
        self.assertIn("boot-console.scr 0x401 &&", raw)
        self.assertIn('test "${filesize}" = "400" &&', raw)
        self.assertLess(raw.index('test "${filesize}"'), raw.index("autoscr "))
        self.assertLess(raw.index("setenv verify yes"), raw.index("autoscr "))
        for count in (64, modern.guard.SCRIPT_MAX):
            with self.subTest(count=count), self.assertRaises(ValueError):
                modern.launcher(report, count)


@unittest.skipUnless(all(os.environ.get(name) for name in (
    "DCENT_MODERN_CONSOLE_PACKAGE", "DCENT_MODERN_CONSOLE_DTB", "DCENT_MODERN_CONSOLE_RESIDENT")),
    "optional held S21 cohort requires three explicit private input paths")
class ModernConsoleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = Path(os.environ["DCENT_MODERN_CONSOLE_PACKAGE"]).read_bytes()
        cls.dtb = Path(os.environ["DCENT_MODERN_CONSOLE_DTB"]).read_bytes()
        cls.resident = Path(os.environ["DCENT_MODERN_CONSOLE_RESIDENT"]).read_bytes()
        cls.files, cls.report = modern.compose(cls.package, cls.dtb, cls.resident)

    def test_real_retained_package_runtime_and_shell_closure(self):
        self.assertEqual(self.report["source_package"], modern.PACKAGE)
        self.assertEqual(self.report["userspace"]["cpio"], modern.CPIO)
        self.assertEqual(len(self.report["userspace"]["shell_elf_closure"]), 7)
        self.assertTrue(self.report["runtime_development_signature_verified"])
        self.assertEqual(self.report["userspace"]["runtime_public"], modern.DEVELOPMENT_PUBLIC.hex())
        for field in ("source_package_release_signature_verified", "normal_init_started", "daemon_started",
                      "boot_selector_changed", "physical_boot_witnessed", "hardware_tuple_observed"):
            self.assertIs(self.report[field], False)

    def test_any_input_identity_change_refuses(self):
        values = [self.package, self.dtb, self.resident]
        for index in range(3):
            bad = list(values)
            bad[index] = bad[index][:-1] + bytes([bad[index][-1] ^ 1])
            with self.subTest(index=index), self.assertRaises(ValueError):
                modern.compose(*bad)
        with self.assertRaises(ValueError):
            modern.compose(self.package, self.dtb, self.resident[:-1])

    def test_ramdisk_header_and_actual_cpio_refuse_corruption(self):
        members, _ = modern.package_members(self.package)
        root = members["root"]
        for position in (0, 6, 20, 64, len(root) - 1):
            bad = bytearray(root)
            bad[position] ^= 1
            with self.subTest(position=position), self.assertRaises(ValueError):
                modern.userspace(bytes(bad))
        bad = bytearray(root)
        bad[-1] ^= 1
        struct.pack_into(">I", bad, 24, zlib.crc32(bad[64:]))
        struct.pack_into(">I", bad, 4, zlib.crc32(bad[:4] + bytes(4) + bad[8:64]))
        with self.assertRaises(ValueError):
            modern.userspace(bytes(bad))

    def test_final_fdt_independent_dtc_and_fdtget(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "console.dtb"
            path.write_bytes(self.files["final.dtb"])
            run = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", str(path)], capture_output=True, timeout=20)
            self.assertEqual(run.returncode, 0, run.stderr)
            run = subprocess.run(["fdtget", str(path), "/chosen", "bootargs"], capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.strip().decode(), modern.BOOTARGS)
            self.assertNotIn(b"rdinit=/init", run.stdout)
            memory = subprocess.run(["fdtget", "-t", "x", str(path), "/memory", "reg"], capture_output=True, timeout=10)
            self.assertEqual(memory.returncode, 0, memory.stderr)
            self.assertEqual(memory.stdout.strip(), b"0 0 0 10000000")

    def test_script_format_matches_normal_mkimage_bytes(self):
        command = b"echo 'DCENT format control'\nfalse\n"
        expected = modern.legacy_script(command, self.report["source_date_epoch"])
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "script.cmd").write_bytes(command)
            run = subprocess.run(["mkimage", "-A", "arm64", "-O", "linux", "-T", "script", "-C", "none",
                                  "-n", "DCENT S21 DEVELOPMENT console", "-d", "script.cmd", "script.scr"],
                                 cwd=work, env=dict(os.environ, SOURCE_DATE_EPOCH=str(self.report["source_date_epoch"])),
                                 capture_output=True, timeout=20)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual((work / "script.scr").read_bytes(), expected)

    def test_every_script_mutation_gate_blocks_handoff_in_shell_model(self):
        files = dict(self.files, **{"boot-guard.bin": b"authored-script-model-guard"})
        command = modern.command(files, self.report).decode()
        shim = """step=0
admit() { step=$((step+1)); [ "$step" != "$FAIL" ]; }
fatload() { admit || return 1; case "$*" in
 *Image*) filesize=KERNEL;; *ramdisk.uimage*) filesize=RAMDISK;;
 *final.dtb*) filesize=FDT;; *boot-guard.bin*) filesize=GUARD;; esac; }
setenv() { admit; }
crc32() { admit; }
itest() { admit; }
dcache() { admit; }
icache() { admit; }
go() { admit; }
booti() { echo HANDOFF; }
"""
        for token, name in (("KERNEL", "Image"), ("RAMDISK", "ramdisk.uimage"),
                            ("FDT", "final.dtb"), ("GUARD", "boot-guard.bin")):
            shim = shim.replace("filesize=" + token, f"filesize={len(files[name]):x}")
        # This is an explicit POSIX control-flow model, not U-Boot execution.
        model = (shim + command).replace("itest.w ", "itest ")
        gate_count = 21
        for failure in range(1, gate_count + 2):
            run = subprocess.run(["sh", "-s"], input=f"FAIL={failure}\n" + model,
                                 text=True, capture_output=True, timeout=10)
            self.assertEqual("HANDOFF" in run.stdout, failure > gate_count,
                             (failure, run.stdout, run.stderr))
        for forbidden in ("bootm ", "saveenv", "nandwrite", "flash_erase", "fw_setenv", "store write", "run update"):
            self.assertNotIn(forbidden, command)
        self.assertTrue(command.startswith("\n".join(modern.guard.memory_preflight()) + "\n"))
        self.assertIn("setenv verify yes &&\nsetenv ramdump_enable 0 &&\n", command)

    def test_launcher_refuses_wrong_lengths_and_checks_crc_first(self):
        command = modern.launcher(self.report, 2048).decode()
        self.assertIn("0x801 &&", command)
        self.assertIn('test "${filesize}" = "800" &&', command)
        self.assertLess(command.index("setenv verify yes"), command.index("autoscr "))
        for count in (0, 64, 65536, 65537):
            with self.subTest(count=count), self.assertRaises(ValueError):
                modern.launcher(self.report, count)

    def test_pinned_userspace_is_preserved_in_console_files(self):
        members, _ = modern.package_members(self.package)
        self.assertEqual(self.files["Image"], members["kernel"])
        self.assertEqual(self.files["ramdisk.uimage"], members["root"])
        self.assertEqual(modern.pin(self.resident), modern.RESIDENT)
        report = copy.deepcopy(self.report)
        self.assertEqual(modern.canonical(report), modern.canonical(self.report))


if __name__ == "__main__":
    unittest.main()
