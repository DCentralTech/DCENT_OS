#!/usr/bin/env python3
"""Execute generated AM2 SD commands with a transparent U-Boot I/O adapter.

The adapter proves branch selection, command ordering and failure containment.
It does not emulate U-Boot, NAND, cache hardware or a physical miner.
"""
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import prepare_am2_fabric_boot as fabric
import prepare_release_am2_boot as release


def environment(target="am2-s17p"):
    raw = fabric.compose_environment(release.source_environment(), target)
    return raw, dict(line.split("=", 1) for line in raw.decode().splitlines()
                     if line and not line.startswith("#"))


@unittest.skipUnless(shutil.which("bash"), "Bash command adapter required")
class RecoveryCommandsTests(unittest.TestCase):
    def invoke(self, *, target="am2-s17p", flag="absent", failure="", hook="sd_uenvcmd"):
        raw, values = environment(target)
        assignments = "\n".join(key + "=" + shlex.quote(value) for key, value in values.items())
        adapter = r'''
TRACE=$1
FLAG=$2
FAILURE=$3
setenv() { local key=$1; shift; printf -v "$key" '%s' "$*"; }
run() { local key; for key in "$@"; do eval "${!key}" || return $?; done; }
fatsize() { echo "FLAG $*" >> "$TRACE"; filesize=ffff; [ "$FLAG" != absent ] || return 1; filesize=$FLAG; }
load() { echo "LOAD $*" >> "$TRACE"; filesize=0x1fcc13; [ "$FAILURE" != load ]; }
fatload() { echo "FATLOAD $*" >> "$TRACE"; [ "$FAILURE" != sd-image ]; }
mw.l() { :; }
fdt() {
  if [ "$1" = addr ] && [ "$2" = 0x3000000 ]; then
    echo "STOCK_DTB $*" >> "$TRACE"; [ "$FAILURE" != dtb ]; return $?
  fi
  case "${3:-}" in
    dcent_hash_algo) dcent_hash_algo=sha256 ;;
    dcent_hash_size) dcent_hash_size=0x20 ;;
    dcent_hash_addr) dcent_hash_addr=0x011ffff0 ;;
  esac
}
itest() { [ "$1" = "$3" ]; }
cmp.b() { :; }
imxtract() { echo "NATIVE_FIT $*" >> "$TRACE"; filesize=0x1fcc13; }
nand() { echo "NAND $*" >> "$TRACE"; [ "$1" = read ] && [ "$FAILURE" != nand ]; }
iminfo() { echo "CRC $*" >> "$TRACE"; [ "$FAILURE" != "crc-$1" ]; }
unzip() { echo "UNZIP $*" >> "$TRACE"; filesize=0x1fcc13; [ "$FAILURE" != unzip ]; }
fpga() { echo "FPGA $*" >> "$TRACE"; [ "$FAILURE" != fpga ]; }
bootm() { echo "BOOT $* | $bootargs" >> "$TRACE"; [ "$FAILURE" = bootm ] && return 1; exit 0; }
dcache() { echo "DCACHE $*" >> "$TRACE"; [ "$FAILURE" != dcache ]; }
icache() { echo "ICACHE $*" >> "$TRACE"; [ "$FAILURE" != icache ]; }
go() { echo "GO $*" >> "$TRACE"; [ "$FAILURE" = go ] && return 1; exit 0; }
sleep() { echo STOP >> "$TRACE"; exit 73; }
saveenv() { echo FORBIDDEN_SAVE >> "$TRACE"; exit 99; }
fatwrite() { echo FORBIDDEN_FAT_WRITE >> "$TRACE"; exit 99; }
'''
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace"
            result = subprocess.run(
                ["bash", "-c", adapter + assignments + "\nrun " + hook,
                 "uboot-adapter", str(trace), flag, failure],
                check=False, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.stderr, "")
            return result.returncode, trace.read_text(), raw

    def test_absent_flag_preserves_native_fabric_and_squashfs_boot(self):
        code, trace, _ = self.invoke()
        self.assertEqual(code, 0)
        self.assertIn("NATIVE_FIT", trace)
        self.assertIn("dcent.fpga_load_completed=1", trace)
        self.assertIn("root=/dev/mmcblk0p2 rootfstype=squashfs ro", trace)
        self.assertNotIn("NAND", trace)
        self.assertNotIn("system_bm.bit.gz", trace)

    def test_empty_and_nonempty_flags_persist_and_select_only_stock(self):
        for target in sorted(fabric.S17_STOCK_RECOVERY_TARGETS):
            for flag in ("0", "1", "100"):
                with self.subTest(target=target, flag=flag):
                    code, trace, _ = self.invoke(target=target, flag=flag)
                    self.assertEqual(code, 0)
                    self.assertIn("NAND read 0x2000000 0x2000000 0x800000", trace)
                    self.assertIn("NAND read 0x3000000 0x1a00000 0x20000", trace)
                    self.assertIn("NAND read 0x4000000 0x2800000 0x2000000", trace)
                    self.assertIn("BOOT 0x2000000 0x4000000 0x3000000", trace)
                    self.assertNotIn("NATIVE_FIT", trace)
                    self.assertNotIn("FATLOAD", trace)
                    self.assertNotIn("FORBIDDEN", trace)
                    self.assertLess(trace.index("CRC 0x4000000"), trace.index("system_bm.bit.gz"))
                    self.assertLess(trace.index("STOCK_DTB"), trace.index("system_bm.bit.gz"))

    def test_failed_stock_request_never_falls_through_to_dcent_or_loader(self):
        for failure in ("nand", "crc-0x2000000", "crc-0x4000000", "dtb", "load", "unzip", "fpga", "bootm"):
            with self.subTest(failure=failure):
                code, trace, _ = self.invoke(flag="0", failure=failure)
                self.assertEqual(code, 73)
                self.assertIn("STOP", trace)
                self.assertNotIn("NATIVE_FIT", trace)
                self.assertNotIn("FATLOAD", trace)
                self.assertNotIn("FORBIDDEN", trace)
                if failure in ("nand", "crc-0x2000000", "crc-0x4000000", "dtb"):
                    self.assertNotIn("FPGA", trace)

    def test_other_images_have_no_inferred_s17_stock_recovery(self):
        for target in ("", "am2-s19pro", "am2-s19", "am2-t19", "am2-s19plus", "am2-s19a", "am2-s17e"):
            with self.subTest(target=target):
                code, trace, _ = self.invoke(target=target, flag="0")
                self.assertEqual(code, 73)
                self.assertNotIn("NAND", trace)
                self.assertNotIn("FPGA", trace)
                self.assertNotIn("BOOT", trace)

    def test_older_loader_bridge_flushes_both_caches_before_jump(self):
        code, trace, _ = self.invoke(hook="uenvcmd")
        self.assertEqual(code, 0)
        self.assertLess(trace.index("u-boot.img"), trace.index("DCACHE flush"))
        self.assertLess(trace.index("DCACHE flush"), trace.index("ICACHE flush"))
        self.assertLess(trace.index("ICACHE flush"), trace.index("GO 0x4000000"))
        for failure in ("load", "dcache", "icache", "go"):
            with self.subTest(failure=failure):
                code, failed, _ = self.invoke(hook="uenvcmd", failure=failure)
                self.assertEqual(code, 73)
                self.assertNotIn("NATIVE_FIT", failed)
                if failure != "go":
                    self.assertNotIn("GO", failed)

    def test_sd_image_failure_stops_before_missing_fit_fallthrough(self):
        code, trace, _ = self.invoke(failure="sd-image")
        self.assertEqual(code, 73)
        self.assertNotIn("BOOT", trace)

    def test_composition_is_deterministic_and_rejects_duplicate_keys(self):
        raw, _ = environment()
        self.assertEqual(fabric.compose_environment(raw, "am2-s17p"), raw)
        self.assertNotIn(b"saveenv", raw)
        self.assertNotIn(b"fatwrite", raw)
        self.assertNotIn(b"nand write", raw)
        with self.assertRaisesRegex(ValueError, "unique"):
            fabric.compose_environment(raw + b"sd_uenvcmd=ambiguous\n")

    def test_nand_ota_generator_carries_no_card_recovery_dependencies(self):
        for slot in (1, 2):
            raw = "\n".join(fabric.nand_boot_environment(slot, "run stock").values())
            for card_only in ("fatsize", "boot_stock", "dcent_boot_stop", "system_bm.bit.gz"):
                self.assertNotIn(card_only, raw)


if __name__ == "__main__":
    unittest.main()
