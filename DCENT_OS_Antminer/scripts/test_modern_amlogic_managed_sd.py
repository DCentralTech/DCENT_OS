"""Public deterministic restricted-init media controls; no target execution."""
import copy
import subprocess
import unittest

import modern_amlogic_managed_sd as media


def fixture():
    files = {"Image": b"authored-kernel" * 19, "ramdisk.uimage": b"authored-root" * 79,
             "final.dtb": b"authored-tree" * 43, "boot-guard.bin": b"authored-guard" * 23}
    addresses, _, _, _ = media.memory_recipe(len(files["ramdisk.uimage"]), len(files["final.dtb"]))
    report = {"copy_directory": media.PREFIX + media.pin(files["ramdisk.uimage"])["sha256"],
              "addresses": addresses, "bootargs": media.BOOTARGS}
    return files, report


class ManagedSdFormatTest(unittest.TestCase):
    def test_real_extent_recipe_keeps_probes_and_native_workspace_disjoint(self):
        for count in (29675559, 29675560, 29708013):
            addresses, spans, start, end = media.memory_recipe(count, 21193)
            self.assertEqual(addresses["ramdisk.uimage"], start - 64)
            self.assertEqual(end - start, count - 64)
            self.assertLess(end, 0x7400000)
            self.assertEqual(start % 4096, 0)
            self.assertEqual(spans[1], (0x56a2000, 0x56ad000))
            self.assertEqual(spans[2], (start - 64, end + 1))
            for index, (a, b) in enumerate(spans):
                for x, y in spans[:index]:
                    self.assertTrue(b <= x or y <= a)
        for root, fdt in ((True, 1024), (64, 1024), (32 * 1024**2, 1024),
                          (32 * 1024**2 - 1, 1024), (29675559, False),
                          (29675559, 40), (29675559, 65536)):
            with self.subTest(root=root, fdt=fdt), self.assertRaises(ValueError):
                media.memory_recipe(root, fdt)

    def test_each_payload_command_gate_blocks_booti_and_uses_original_init(self):
        files, report = fixture()
        command = media.command(files, report).decode()
        self.assertIn("setenv bootargs 'console=ttyAML0,115200n8 rdinit=/init' &&", command)
        self.assertNotIn("rdinit=/bin/sh", command)
        self.assertTrue(command.startswith("\n".join(media.guard.memory_preflight()) + "\n"))
        self.assertEqual(command.count(" &&\n"), 25)
        self.assertIn(f"ramdisk.uimage 0x{len(files['ramdisk.uimage']) + 1:x} &&", command)
        for forbidden in ("saveenv", "fw_setenv", "nandwrite", "flash_erase", "store write",
                          "bootm ", "early-ready", "hardware-session", "modprobe", "mount "):
            self.assertNotIn(forbidden, command)
        shim = """step=0
admit() { step=$((step+1)); [ "$step" != "$FAIL" ]; }
fatload() { admit || return 1; case "$*" in
 *Image*) filesize=KERNEL;; *ramdisk.uimage*) filesize=ROOT;;
 *final.dtb*) filesize=FDT;; *boot-guard.bin*) filesize=GUARD;; esac; }
setenv() { admit; }
crc32() { admit; }
itest() { admit; }
dcache() { admit; }
icache() { admit; }
go() { admit; }
booti() { echo HANDOFF; }
"""
        for token, name in (("KERNEL", "Image"), ("ROOT", "ramdisk.uimage"),
                            ("FDT", "final.dtb"), ("GUARD", "boot-guard.bin")):
            shim = shim.replace("filesize=" + token, f"filesize={len(files[name]):x}")
        # Explicit POSIX sequencing model, not resident or target execution.
        model = shim + command.replace("itest.w ", "itest ")
        # Twenty-one command stubs and four actual shell filesize predicates
        # cover all twenty-five sequenced gates independently.
        for failure in range(1, 23):
            run = subprocess.run(["sh", "-s"], input=f"FAIL={failure}\n" + model,
                                 text=True, capture_output=True, timeout=10)
            self.assertEqual("HANDOFF" in run.stdout, failure == 22, (failure, run.stdout, run.stderr))
        for name, body in files.items():
            wrong_size = model.replace(f"filesize={len(body):x}", "filesize=1")
            run = subprocess.run(["sh", "-s"], input="FAIL=999\n" + wrong_size,
                                 text=True, capture_output=True, timeout=10)
            with self.subTest(wrong_size=name):
                self.assertNotIn("HANDOFF", run.stdout)

    def test_bound_directory_address_and_bootargs_reject_foreign_command_inputs(self):
        files, report = fixture()
        for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                media.command({n: b for n, b in files.items() if n != name}, report)
        for field, value in (("copy_directory", media.PREFIX + "0" * 64),
                             ("copy_directory", media.PREFIX + "1" * 64 + "'; echo forged"),
                             ("copy_directory", "/dcentos/s21-console/" + "1" * 64),
                             ("bootargs", "rdinit=/bin/sh")):
            bad = copy.deepcopy(report)
            bad[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                media.command(files, bad)
        bad = copy.deepcopy(report)
        bad["addresses"]["ramdisk.uimage"] += 4096
        with self.assertRaises(ValueError):
            media.command(files, bad)

    def test_automatic_entry_is_bounded_and_ten_file_roster_excludes_burn_payloads(self):
        _, report = fixture()
        raw = media.launcher(report, 1385)
        self.assertIn(b"boot-managed.scr 0x56a &&", raw)
        self.assertIn(b'test "${filesize}" = "569" &&', raw)
        self.assertLess(raw.index(b"setenv verify yes"), raw.index(b"fatload "))
        self.assertLess(raw.index(b'test "${filesize}"'), raw.index(b"autoscr "))
        for length in (0, 64, True, media.guard.SCRIPT_MAX):
            with self.subTest(length=length), self.assertRaises(ValueError):
                media.launcher(report, length)
        prefix = report["copy_directory"].lstrip("/") + "/"
        names = media.ROOT_NAMES | {prefix + n for n in (*media.PAYLOAD_NAMES, "boot-managed.scr")}
        files = dict.fromkeys(names, b"authored format control")
        media.check_roster(files, report)
        self.assertEqual(len(files), 10)
        for name in ("aml_sdc_burn.ini", "recovery.img", "UBOOT.USB", "./aml_autoscript",
                     "AML_AUTOSCRIPT", "../aml_autoscript", "unclaimed.bin"):
            with self.subTest(added=name), self.assertRaises(ValueError):
                media.check_roster(dict(files, **{name: b"foreign"}), report)
        for name in files:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                media.check_roster({n: b for n, b in files.items() if n != name}, report)

    def test_instructions_preserve_helper_and_real_startup_authority(self):
        text = media.readme().decode()
        for token in ("rdinit=/init", "original external-media marker", "real mount, PTY",
                      "proves no key ownership", "Linux RESTART2(update)", "U-Boot reboot update",
                      "ARM32 BusyBox reboot update", "CAP_SYS_BOOT", "--describe", "--reboot-update",
                      "Outer script load is unbounded", "CRC is not authentication",
                      media.update.HELPER["sha256"], "No physical", "hashing is witnessed"):
            self.assertIn(token, text)
        for command in ("saveenv", "fw_setenv", "nandwrite", "flash_erase"):
            self.assertNotIn(command, text)


if __name__ == "__main__":
    unittest.main()
