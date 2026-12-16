"""Exact Classic signed-package handoff: native guard and bounded boot scripts."""
from pathlib import Path
import ctypes
import subprocess
import tempfile
import unittest
import zlib

from classic_aml_entry import prepare_native_boot as native
import test_classic_aml_signed_entry as fixture


class NativeClassicBootTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.SignedClassicEntryTest.setUpClass()
        source = fixture.SignedClassicEntryTest
        cls.package, cls.public, cls.dtb, cls.resident = source.package, source.public, source.dtb, source.resident
        cls.files, cls.report = native.compose(cls.package, cls.public, cls.dtb, cls.resident)
        cls.header = native.guard_header(cls.files, cls.report)
        cls.guard, cls.elf = native.build_guard(cls.header)
        cls.files["boot-guard.bin"] = cls.guard
        cls.report["members"]["boot-guard.bin"] = native.pin(cls.guard)

    def test_real_signed_input_builds_both_native_script_images(self):
        with tempfile.TemporaryDirectory(prefix="classic-native-") as directory:
            root = Path(directory)
            inputs = [root / name for name in ("release.tar", "trusted.pub", "donor.dtb", "resident.bin")]
            for path, raw in zip(inputs, (self.package, self.public, self.dtb, self.resident)):
                path.write_bytes(raw)
            output = root / "new"
            report = native.prepare(*inputs, output)
            self.assertEqual(report["guard_crc32"], f"{zlib.crc32(self.guard):08x}")
            self.assertEqual((output / "boot-guard.bin").read_bytes(), self.guard)
            self.assertEqual((output / "ramdisk.uimage").read_bytes()[64:], self.files["ramdisk.uimage"][64:])
            for mode in ("sd", "ubifs"):
                listing = subprocess.run(["mkimage", "-l", str(output / f"boot-{mode}.scr")],
                                         capture_output=True, text=True, timeout=10)
                self.assertEqual(listing.returncode, 0, listing.stderr)
                self.assertIn("Script", listing.stdout)
            self.assertFalse(report["boot_selector_changed"])
            self.assertFalse(report["bootloader_authenticates_guard"])
            self.assertTrue(report["source_package_signature_verified"])
            with self.assertRaisesRegex(ValueError, "fresh directory"):
                native.prepare(*inputs, output)

    def test_wrong_key_dtb_resident_and_unsigned_package_refuse(self):
        for values in ((self.package, b"0" * 64, self.dtb, self.resident),
                       (self.package, self.public, b"sibling DTB", self.resident),
                       (self.package, self.public, self.dtb, self.resident[:-1]),
                       (b"unsigned archive", self.public, self.dtb, self.resident)):
            with self.subTest(values=tuple(map(len, values))), self.assertRaises(ValueError):
                native.compose(*values)

    def test_page_aligned_initrd_retains_the_extra_load_probe_inside_dram(self):
        compressed = self.files["ramdisk.uimage"][64:]
        # Use a valid gzip FEXTRA field, rather than disallowed trailing data.
        self.assertEqual(compressed[3], 0)
        extra = (-len(compressed) - 2) % 4096
        header = bytearray(compressed[:10]); header[3] |= 4
        aligned = bytes(header) + extra.to_bytes(2, "little") + bytes(extra) + compressed[10:]
        package = fixture.SignedClassicEntryTest().with_rootfs(compressed=aligned)
        files, report = native.compose(package, self.public, self.dtb, self.resident)
        self.assertEqual((len(files["ramdisk.uimage"]) - 64) % 4096, 0)
        self.assertLessEqual(report["addresses"]["ramdisk.uimage"] + len(files["ramdisk.uimage"]) + 1,
                             native.signed.layout.INITRD_HIGH)

    def test_host_compiled_guard_checks_all_three_complete_buffers(self):
        with tempfile.TemporaryDirectory(prefix="classic-native-host-") as directory:
            root = Path(directory)
            (root / "boot-inputs.h").write_bytes(self.header)
            library = root / "guard.so"
            subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-I", str(root), "-I", str(native.HERE),
                            str(native.HERE / "boot_guard.c"), "-o", str(library)], check=True, capture_output=True)
            module = ctypes.CDLL(str(library))
            verify = module.dcent_boot_verify
            verify.argtypes = (ctypes.c_void_p,) * 3
            verify.restype = ctypes.c_int
            buffers = [ctypes.create_string_buffer(self.files[name]) for name in ("Image", "ramdisk.uimage", "final.dtb")]
            self.assertEqual(verify(*buffers), 0)
            for index, expected in enumerate((11, 12, 13)):
                # Corrupt the last admitted byte, beyond a sampled header.
                position = len(self.files[("Image", "ramdisk.uimage", "final.dtb")[index]]) - 1
                old = buffers[index][position]
                buffers[index][position] = bytes([old[0] ^ 1])
                self.assertEqual(verify(*buffers), expected)
                buffers[index][position] = old
            self.assertEqual(verify(*buffers), 0)

    def test_actual_arm64_binary_runs_and_refuses_under_qemu(self):
        with tempfile.TemporaryDirectory(prefix="classic-native-arm64-") as directory:
            root = Path(directory)
            for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
                (root / name).write_bytes(self.files[name])
            names = ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin")
            rows = ",".join(f'{{"{name}",0x{self.report["addresses"][name]:x}UL,{len(self.files[name])}UL}}' for name in names)
            source = r'''
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
struct row { const char *name; unsigned long address, size; };
static const struct row rows[] = { ROWS };
int main(int argc, char **argv) {
 if (argc != 3 || chdir(argv[1])) return 90;
 for (unsigned int i=0;i<4;i++) {
  const struct row *r=&rows[i]; unsigned long base=r->address&~4095UL;
  unsigned long count=(r->size+r->address-base+4095UL)&~4095UL;
  void *p=mmap((void *)base,count,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);
  if (p==MAP_FAILED) return 91;
  int fd=open(r->name,O_RDONLY); if(fd<0) return 92;
  unsigned long done=0;
  while(done<r->size) { long n=read(fd,(void *)(r->address+done),r->size-done); if(n<=0)return 93; done+=n; }
  close(fd);
 }
 int fault=atoi(argv[2]);
 if (fault>0 && fault<4) *((unsigned char *)(rows[fault-1].address+rows[fault-1].size-1))^=1;
 __builtin___clear_cache((char *)rows[3].address,(char *)(rows[3].address+rows[3].size));
 int (*guard)(int,char **)= (void *)rows[3].address;
 char *args[] = {"07800000",0};
 return guard(fault==4?2:1,args);
}
'''.replace("ROWS", rows)
            (root / "runner.c").write_text(source)
            runner = root / "runner"
            subprocess.run(["aarch64-linux-gnu-gcc", "-static", "-Os", str(root / "runner.c"), "-o", str(runner)],
                           check=True, capture_output=True, timeout=60)
            for fault, expected in ((0, 0), (1, 11), (2, 12), (3, 13), (4, 10)):
                with self.subTest(fault=fault):
                    run = subprocess.run(["qemu-aarch64", str(runner), str(root), str(fault)],
                                         capture_output=True, timeout=60)
                    self.assertEqual(run.returncode, expected, run.stderr)

    def test_actual_script_only_boots_after_every_admitted_step(self):
        for mode in ("sd", "ubifs"):
            command = native.boot_command(self.files, self.report, mode).decode()
            payload_names = ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin")
            counts = [len(self.files[name]) for name in payload_names]
            stages = ["checking resident memory layout"] * len(native.memory_preflight())
            if mode == "ubifs":
                stages += ["opening the nvdata filesystem"] * 2
            stages += [f"loading {name}" for name in payload_names]
            stages += ["checking the boot guard CRC"] * 3
            stages += ["verifying the Linux payloads"] * 3
            stages += ["saving resident boot settings"] * 2
            stages += ["preparing the Linux boot settings"] * 5
            manifest_digest = self.report["authenticated_manifest_sha256"]
            for fail in range(1, 27):
                shim = '''step=0
admit() { step=$((step+1)); [ "$step" != "$FAIL" ]; }
ubi() { admit; }
ubifsmount() { admit; }
ubifsumount() { return 1; }
load() { admit || return 1; case "$*" in
 *Image*) filesize=KERNEL;; *ramdisk.uimage*) filesize=RAMDISK;; *final.dtb*) filesize=FDT;; *boot-guard.bin*) filesize=GUARD;; esac; }
fatload() { load "$@"; }
ubifsload() { load "$@"; }
crc32() { admit; }
itest() { admit; }
dcache() { admit; }
icache() { admit; }
go() { admit; }
env() {
 case "$1" in
  export) admit;;
  delete) echo ENV_DELETED;;
  import) echo ENV_RESTORED;;
 esac
}
compare() { [ "$BAD_SNAPSHOT" != 1 ]; }
setenv() { admit; }
booti() { echo BOOT_CALLED; }
'''
                for name, count in zip(("KERNEL", "RAMDISK", "FDT", "GUARD"), counts):
                    shim = shim.replace("filesize=" + name, f"filesize={count:x}")
                # POSIX shells cannot define a function with a dotted name;
                # model the exact itest.w command without changing its args.
                script = (shim + command).replace("itest.w ", "itest ").replace("cmp.b ", "compare ")
                run = subprocess.run(["sh", "-s"], input=f"FAIL={fail}\n" + script,
                                     text=True, capture_output=True, timeout=10)
                with self.subTest(mode=mode, failed_step=fail):
                    prefix = "DCENT_OS Classic "
                    diagnostics = [line.removeprefix(prefix) for line in run.stdout.splitlines()
                                   if line.startswith(prefix)]
                    self.assertEqual(diagnostics[0], f"{mode.upper()} boot attempt {manifest_digest}")
                    before_restore = diagnostics
                    if "restoring resident boot settings" in diagnostics:
                        before_restore = diagnostics[:diagnostics.index("restoring resident boot settings")]
                    expected = stages[fail - 1] if fail <= len(stages) else "calling Linux booti"
                    self.assertEqual(before_restore[-1], expected)
                    self.assertEqual("BOOT_CALLED" in run.stdout, fail > len(stages))
                    self.assertEqual(run.returncode, 1)
            for forbidden in ("bootm ", "hash sha256", "saveenv", "fw_setenv", "nandwrite", "flash_erase"):
                self.assertNotIn(forbidden, command)
            crc_word = int.from_bytes(zlib.crc32(self.guard).to_bytes(4, "big"), "little")
            for line in native.itest_u32(native.CRC_ADDRESS, crc_word):
                self.assertIn(line, command)
            self.assertNotIn("itest.l ", command)
            self.assertIn("setenv dtb_mem_addr", command)
            self.assertIn("dcache flush && icache flush && go ", command)
            self.assertNotIn("&&\n", command)
            self.assertLess(command.index("env export -t -s"), command.index("setenv verify yes"))
            self.assertLess(command.index("cmp.b "), command.index("env delete "))
            self.assertIn(f"env delete {native.BOOT_ENV_KEYS}", command)
            self.assertNotIn("env import -t -d", command)

            corrupt = subprocess.run(["sh", "-s"], input="FAIL=100\nBAD_SNAPSHOT=1\n" + script,
                                     text=True, capture_output=True, timeout=10)
            self.assertIn("BOOT_CALLED", corrupt.stdout)
            self.assertIn("saved boot environment checksum changed", corrupt.stdout)
            self.assertNotIn("ENV_DELETED", corrupt.stdout)
            self.assertNotIn("saved boot settings imported", corrupt.stdout)
            self.assertEqual(corrupt.returncode, 1)

    def test_launcher_enables_crc_before_bounded_autoscr(self):
        for mode in ("sd", "ubifs"):
            report = dict(self.report, scripts={mode: {"bytes": 2048}})
            command = native.launch_command(report, mode).decode()
            self.assertIn("setenv verify yes && ", command)
            self.assertNotIn("&&\n", command)
            self.assertLess(command.index("setenv verify yes"), command.index("autoscr "))
            self.assertIn(f"0x{native.SCRIPT_ADDRESS:x} {report['copy_directory']}/boot-{mode}.scr 0x801", command)
            self.assertIn('test "${filesize}" = "800" &&', command)
            shim = '''step=0; verified=no
admit() { step=$((step+1)); [ "$step" != "$FAIL" ]; }
setenv() { admit || return 1; verified=yes; }
ubi() { admit; }
ubifsmount() { admit; }
ubifsumount() { return 1; }
itest() { admit; }
fatload() { admit || return 1; filesize=$SIZE; }
ubifsload() { fatload "$@"; }
autoscr() { [ "$verified" = yes ] || exit 91; echo SCRIPT_CALLED; }
'''
            script = (shim + command).replace("itest.w ", "itest ")
            total = len(native.memory_preflight()) + (2 if mode == "sd" else 4)
            for fail in range(1, total + 2):
                run = subprocess.run(["sh", "-s"], input=f"FAIL={fail}; SIZE=800\n" + script,
                                     text=True, capture_output=True, timeout=10)
                self.assertEqual("SCRIPT_CALLED" in run.stdout, fail > total, (mode, fail, run.stderr))
                self.assertEqual(run.returncode, 1)
            for size in ("7ff", "801"):
                run = subprocess.run(["sh", "-s"], input=f"FAIL=99; SIZE={size}\n" + script,
                                     text=True, capture_output=True, timeout=10)
                self.assertNotIn("SCRIPT_CALLED", run.stdout)
                self.assertIn("console loading the native script", run.stdout)
                self.assertNotIn("console submitting the native script to autoscr", run.stdout)


if __name__ == "__main__":
    unittest.main()
