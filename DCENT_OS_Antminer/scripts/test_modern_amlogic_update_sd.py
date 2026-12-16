"""Public update-console script controls; no reboot, firmware or device execution."""
import struct
import subprocess
import unittest
import zlib

import modern_amlogic_update_sd as update


class ModernUpdateFormatTest(unittest.TestCase):
    def test_entry_wraps_the_bounded_launcher_verbatim(self):
        launcher = update.console.launcher({"copy_directory": "/dcentos/control"}, 1385)
        script = update.entry_script(launcher, 1700000000)
        header = struct.unpack(">7I4B32s", script[:64])
        self.assertEqual(header[0], 0x27051956)
        self.assertEqual(header[1], zlib.crc32(script[:4] + bytes(4) + script[8:64]))
        self.assertEqual(header[3], len(script) - 64)
        self.assertEqual(header[6], zlib.crc32(script[64:]))
        self.assertEqual(header[7:11], (5, 22, 6, 0))
        self.assertEqual(script[64:72], struct.pack(">II", len(launcher), 0))
        self.assertEqual(script[72:], launcher)
        self.assertLess(launcher.index(b"setenv verify yes"), launcher.index(b"fatload "))
        self.assertLess(launcher.index(b"fatload "), launcher.index(b'test "${filesize}"'))
        self.assertLess(launcher.index(b'test "${filesize}"'), launcher.index(b"autoscr "))
        self.assertIn(b"boot-console.scr 0x56a &&", launcher)
        for count in (0, update.console.guard.SCRIPT_MAX - 72):
            with self.subTest(count=count), self.assertRaises(ValueError):
                update.entry_script(b"x" * count, 1700000000)

    def test_each_bootstrap_gate_prevents_nested_script_on_failure(self):
        launcher = update.console.launcher({"copy_directory": "/dcentos/control"}, 1385).decode()
        shim = """step=0
admit() { step=$((step+1)); [ "$step" != "$FAIL" ]; }
itest() { admit; }
setenv() { admit; }
fatload() { admit || return 1; filesize=569; }
autoscr() { echo NESTED_SCRIPT; }
"""
        # A shell control-flow model of the exact launcher; no U-Boot code.
        model = shim + launcher.replace("itest.w ", "itest ")
        for failure in range(1, 9):
            run = subprocess.run(["sh", "-s"], input=f"FAIL={failure}\n" + model,
                                 capture_output=True, text=True, timeout=10)
            self.assertEqual("NESTED_SCRIPT" in run.stdout, failure == 8,
                             (failure, run.stdout, run.stderr))
        wrong_size = model.replace("filesize=569", "filesize=56a")
        run = subprocess.run(["sh", "-s"], input="FAIL=999\n" + wrong_size,
                             capture_output=True, text=True, timeout=10)
        self.assertNotIn("NESTED_SCRIPT", run.stdout)

    def test_roster_rejects_burn_fallback_and_alias_additions(self):
        files = dict.fromkeys(update.ORIGINAL_FILES | update.ADDED_FILES, b"fixture")
        update.check_roster(files)
        self.assertEqual(len(files), 12)
        for name in ("aml_sdc_burn.ini", "recovery.img", "UBOOT.USB", "../aml_autoscript",
                     "./aml_autoscript", "AML_AUTOSCRIPT", "unclaimed.bin"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                update.check_roster(dict(files, **{name: b"foreign"}))
        for name in files:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                update.check_roster({key: body for key, body in files.items() if key != name})

    def test_unqualified_inputs_refuse_before_parsing_or_execution(self):
        with self.assertRaisesRegex(ValueError, "exact qualified corrected manual card identity"):
            update.admit_inputs(b"wrong", b"wrong", b"wrong", b"wrong", b"wrong")

    def test_operator_instructions_distinguish_interfaces_and_scope(self):
        text = update.entry_readme().decode()
        for token in ("Linux RESTART2", "U-Boot reboot update", "ARM32 BusyBox reboot update",
                      "CAP_SYS_BOOT", update.HELPER["sha256"], "rdinit=/bin/sh", "--describe",
                      "--reboot-update", "no byte cap", "not authentication", "not been witnessed"):
            self.assertIn(token, text)
        for command in ("saveenv", "fw_setenv", "nandwrite", "flash_erase"):
            self.assertNotIn(command, text)


if __name__ == "__main__":
    unittest.main()
