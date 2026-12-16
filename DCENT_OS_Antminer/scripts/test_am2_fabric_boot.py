#!/usr/bin/env python3
"""Exercise AM2 FPGA packaging and the actual early-boot receipt helper."""

import gzip
import hashlib
import json
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import prepare_am2_fabric_boot as fabric

PROJECT = Path(__file__).resolve().parents[1]
WORKSPACE = PROJECT.parents[1]
HELPER = PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/am2-fabric-identity.sh"
BRAIINS_IMAGE = WORKSPACE / "vendor-inputs/firmware-archive/braiins-os_am2-s17_sd.img"
HYDRO_BOOT = WORKSPACE / "vendor-inputs/extractions/asicminingsupplies/s19-hydro-20221217/components/BOOT.bin"
HYDRO_RAW_SHA256 = "927a635c212dfa5b37e0103435eb325cf6a3fc45f1da30b58fb600e6c0c3f89e"


def require_corpus_input(path):
    try:
        path.lstat()
    except FileNotFoundError:
        raise unittest.SkipTest(f"missing FIT corpus input: {path}")


class FabricPackagingTests(unittest.TestCase):
    def test_uboot_hash_pin_materializes_all_expected_digest_bytes(self):
        env = fabric.boot_environment()
        materialized = bytearray(32)
        for command in env["dcent_fpga_hash_pin"].split(" && "):
            _, address, value, count = command.split()
            self.assertEqual(count, "1")
            offset = int(address, 16) - fabric.HASH_ADDRESS
            materialized[offset:offset + 4] = int(value, 16).to_bytes(4, "little")
        self.assertEqual(materialized.hex(), fabric.BITSTREAM_SHA256)
        command = env["bm_load_bitstream"]
        self.assertLess(command.index("cmp.b"), command.index("imxtract"))
        self.assertLess(command.index("imxtract"), command.index("fpga loadb"))
        self.assertIn("setenv verify yes", command)

    def test_modified_payload_never_invokes_mkimage_or_changes_boot_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            donor = root / "bad.gz"
            donor.write_bytes(gzip.compress(b"wrong fabric"))
            uenv = root / "uEnv.txt"
            uenv.write_text("unchanged\n")
            with self.assertRaises(ValueError):
                fabric.prepare(donor, root, uenv, "must-not-be-invoked")
            self.assertEqual(uenv.read_text(), "unchanged\n")

    def test_hydro_boot_environment_has_reviewed_fabric_identity(self):
        fifo_sha256 = "4e2f7a0bb5d65b8f7ad43bea1290c8646c5f7b49321c768418bdfdc9e04afe22"
        for target, expected in (("am2-s19-hydro", HYDRO_RAW_SHA256), ("am2-s19", fifo_sha256),
                                 ("am2-s19pro-hydro", fifo_sha256), ("am2-s19-hydro-120", fifo_sha256)):
            env = fabric.boot_environment(target)
            words = env["dcent_fpga_hash_pin"].split(" && ")
            self.assertEqual(len(words), 8)
            digest = bytearray()
            for index, word in enumerate(words):
                verb, address, value, count = word.split()
                self.assertEqual((verb, int(address, 16), count), ("mw.l", 0x01F00000 + 4 * index, "1"))
                digest.extend(int(value, 16).to_bytes(4, "little"))
            self.assertEqual(digest.hex(), expected)
            fields = [field for field in env["bm_set_bootargs"].split() if field.startswith("dcent.fpga_")]
            expected_fields = [
                "dcent.fpga_load_completed=${dcent_fpga_load_completed}",
                f"dcent.fpga_sha256={expected}",
            ]
            if target == "am2-s19-hydro":
                expected_fields += [
                    "dcent.fpga_profile=s19-hydro-stock",
                    "dcent.fpga_board_target=am2-s19-hydro",
                    "dcent.fpga_board_name=HHB28601",
                ]
            self.assertCountEqual(fields, expected_fields)

    @unittest.skipUnless(shutil.which("mkimage") and shutil.which("fdtget"), "Linux FIT tools required")
    def test_actual_fit_contains_exact_payload_and_independent_sha256(self):
        # Derive from the immutable held archive, not an old session's tmp/.
        import extract_am2_s17_kernel as donor_parser
        require_corpus_input(BRAIINS_IMAGE)
        donor_parser.admit_donor(BRAIINS_IMAGE)
        files = donor_parser._fat16_files(BRAIINS_IMAGE.read_bytes())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            donor = root / "system.bit.gz"
            donor.write_bytes(files["SYSTEM.BIT.GZ"])
            uenv = root / "uEnv.txt"
            uenv.write_text("bm_load_bitstream=old\nbm_set_bootargs=old\nsd_uenvcmd=old\n")
            fit = fabric.prepare(donor, root, uenv, "mkimage")
            raw = (root / "am2-system.bit").read_bytes()
            digest = subprocess.check_output(["fdtget", "-t", "bx", str(fit), "/images/system-bit/hash-1", "value"], text=True)
            decoded = bytes(int(word, 16) for word in digest.split())
            self.assertEqual(decoded, hashlib.sha256(raw).digest())
            self.assertEqual(decoded.hex(), fabric.BITSTREAM_SHA256)
            self.assertEqual(len(raw), fabric.BITSTREAM_SIZE)
            self.assertLessEqual(fit.stat().st_size, 2 * 1024**2, "NAND FPGA partition must hold entire FIT")
            self.assertIn("dcent.fpga_load_completed=${dcent_fpga_load_completed}", uenv.read_text())

    @unittest.skipUnless(shutil.which("mkimage") and shutil.which("fdtget"), "Linux FIT tools required")
    def test_actual_hydro_fit_uses_the_held_stock_configuration_not_fifo_fabric(self):
        import extract_am2_s17_kernel as donor_parser
        require_corpus_input(BRAIINS_IMAGE)
        donor_parser.admit_donor(BRAIINS_IMAGE)
        files = donor_parser._fat16_files(BRAIINS_IMAGE.read_bytes())
        self.assertEqual(len(files["SYSTEM_BM.BIT.GZ"]), 365657)
        self.assertEqual(hashlib.sha256(files["SYSTEM_BM.BIT.GZ"]).hexdigest(),
                         "e2454a146c196b15bd59b59a1321a289109afefc80f7e7e587ef0e6c96ff5897")
        require_corpus_input(HYDRO_BOOT)
        stock_boot = HYDRO_BOOT.read_bytes()
        self.assertEqual(hashlib.sha256(stock_boot).hexdigest(), "d48645b3a7e6c04b0dcb5049ff8c920abd480bbfe48f100927389d1032839498")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            donor = root / "system_bm.bit.gz"
            donor.write_bytes(files["SYSTEM_BM.BIT.GZ"])
            uenv = root / "uEnv.txt"
            original = b"bm_load_bitstream=old\nbm_set_bootargs=old\nsd_uenvcmd=old\n"
            uenv.write_bytes(original)
            completed = subprocess.run(
                [sys.executable, "-I", "-B", fabric.__file__, "--bitstream-gzip", str(donor),
                 "--output-dir", str(root), "--uenv", str(uenv), "--board-target", "am2-s19-hydro"],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("S19 Hydro loads the FPGA fabric from SD at each boot.", completed.stdout)
            self.assertIn("Power loss clears the fabric configuration.", completed.stdout)
            fit = root / "am2-fabric.itb"
            raw = (root / "am2-system.bit").read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), fabric.S19_HYDRO_BITSTREAM_SHA256)
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (2_083_859, HYDRO_RAW_SHA256))
            digest = subprocess.check_output(["fdtget", "-t", "bx", str(fit), "/images/system-bit/hash-1", "value"], text=True)
            self.assertEqual(bytes(int(word, 16) for word in digest.split()), hashlib.sha256(raw).digest())
            self.assertIn("HHB28601 stock fabric", subprocess.check_output(["fdtget", str(fit), "/images/system-bit", "description"], text=True))
            # Independent held boot header/table join, not a generated codec
            # oracle. Standalone .bit has its own header and big-endian words.
            self.assertEqual(raw[114:115], b"e")
            payload_size = struct.unpack_from(">I", raw, 115)[0]
            payload = raw[119:]
            self.assertEqual(len(payload), payload_size)
            partition_header = struct.unpack_from("<16I", stock_boot, 0xcc0)
            self.assertEqual(sum(partition_header) & 0xffffffff, 0xffffffff)
            offset, size = partition_header[5] * 4, partition_header[0] * 4
            partition = stock_boot[offset:offset + size]
            swapped = b"".join(payload[i:i + 4][::-1] for i in range(0, len(payload), 4))
            self.assertEqual(swapped + bytes.fromhex("00000020"), partition)
            text = uenv.read_text()
            self.assertIn("dcent.fpga_profile=s19-hydro-stock", text)
            self.assertIn("dcent.fpga_board_target=am2-s19-hydro", text)
            self.assertIn("dcent.fpga_board_name=HHB28601", text)
            self.assertNotIn(fabric.BITSTREAM_SHA256, text)
            # Neither profile may accept the other source as a fallback.
            for selected, body in [("", files["SYSTEM_BM.BIT.GZ"]),
                                   (fabric.S19_HYDRO_BOARD_TARGET, files["SYSTEM.BIT.GZ"])]:
                donor.write_bytes(body)
                uenv.write_bytes(original)
                with self.assertRaises(ValueError):
                    fabric.prepare(donor, root / "wrong", uenv, "must-not-run", selected)
                self.assertEqual(uenv.read_bytes(), original)


@unittest.skipUnless(sys.platform == "linux" and shutil.which("bash"), "Linux shell execution required")
class NandBootEnvironmentTests(unittest.TestCase):
    def invoke(self, slot, *, selected=None, failure=""):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "boot.trace"
            env = fabric.nand_boot_environment(slot, 'echo VENDOR >> "$TRACE"; exit 0')
            env.update(firmware=str(selected or slot), auto_recovery="true")
            assignments = "\n".join(f"{key}={shlex.quote(value)}" for key, value in env.items())
            # Execute generated boot commands with a transparent command adapter.
            # This validates composition/fallback; it is not a U-Boot hardware run.
            script = r'''set -eu
TRACE=$1
FAILURE=$2
setenv() { local key=$1; shift; printf -v "$key" '%s' "$*"; }
run() { local key=$1; eval "${!key}"; }
mw.l() { :; }
nand() { echo "NAND $*" >> "$TRACE"; [ "$FAILURE" != nand ]; }
fdt() {
  case "${3:-}" in
    dcent_hash_algo) dcent_hash_algo=sha256 ;;
    dcent_hash_size) dcent_hash_size=0x20 ;;
    dcent_hash_addr) dcent_hash_addr=0x011ffff0 ;;
  esac
}
itest() { [ "$1" = "$3" ]; }
cmp.b() { [ "$FAILURE" != digest ]; }
imxtract() { echo "EXTRACT $*" >> "$TRACE"; filesize=0x1fcc13; [ "$FAILURE" != payload ]; }
fpga() { echo "FPGA $*" >> "$TRACE"; [ "$FAILURE" != fpga ]; }
ubi() { echo "UBI $*" >> "$TRACE"; [ "$FAILURE" != kernel ]; }
bootm() { echo "BOOT $bootargs" >> "$TRACE"; exit 0; }
saveenv() { echo "SAVE firmware=$firmware upgrade_stage=$upgrade_stage first_boot=$first_boot" >> "$TRACE"; }
''' + assignments + "\nrun nandboot\n"
            result = subprocess.run(["bash", "-c", script, "boot-model", str(trace), failure], check=False, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return trace.read_text()

    def test_both_slots_program_exact_pair_before_kernel_and_completion(self):
        for slot in (1, 2):
            with self.subTest(slot=slot):
                trace = self.invoke(slot)
                self.assertIn(f"NAND read 0x01000000 fpga{slot} 0x200000", trace)
                self.assertIn("EXTRACT 0x01000000 system-bit 0x01800000", trace)
                self.assertIn("FPGA loadb 0 0x01800000 0x1fcc13", trace)
                self.assertLess(trace.index("FPGA"), trace.index("UBI"))
                self.assertIn(f"ubi.mtd={6 + slot}", trace)
                self.assertIn("dcent.fpga_load_completed=1", trace)
                self.assertIn(fabric.BITSTREAM_SHA256, trace)
                self.assertNotIn("VENDOR", trace)
                self.assertNotIn("SAVE", trace)

    def test_load_failure_restores_previous_boot_without_native_completion(self):
        for slot in (1, 2):
            for failure in ("nand", "digest", "payload", "fpga", "kernel"):
                with self.subTest(slot=slot, failure=failure):
                    trace = self.invoke(slot, failure=failure)
                    self.assertIn(f"SAVE firmware={3 - slot} upgrade_stage= first_boot=", trace)
                    self.assertIn("VENDOR", trace)
                    self.assertNotIn("BOOT ", trace)

    def test_rollback_selects_preserved_vendor_without_touching_fpga(self):
        self.assertEqual(self.invoke(2, selected=1), "VENDOR\n")

    def test_invalid_slot_or_nested_transition_refuses(self):
        for slot in (0, 3, True, "2"):
            with self.assertRaises(ValueError):
                fabric.nand_boot_environment(slot, "run vendor")
        for old in ("", "run dcent_nandboot", "run vendor\nsaveenv"):
            with self.assertRaises(ValueError):
                fabric.nand_boot_environment(2, old)


@unittest.skipUnless(sys.platform == "linux" and shutil.which("sh"), "Linux POSIX shell required")
class BootObserverTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.paths = [self.root / name for name in ("board", "cmdline", "boot", "prog_done", "fclk_export", "rate", "run")]
        values = ["am2-s17p", f"console=ttyPS0 dcent.fpga_load_completed=1 dcent.fpga_sha256={fabric.BITSTREAM_SHA256}", "12345678-1234-1234-1234-123456789abc", "1", "", "100000000"]
        for path, value in zip(self.paths, values):
            path.write_text(value + "\n")

    def invoke(self):
        return subprocess.run(["sh", "-c", '. "$1"; shift; dcent_am2_fabric_identity "$@"', "observer", str(HELPER), *map(str, self.paths)], check=False, capture_output=True, text=True)

    def test_success_records_current_boot_and_actual_programming(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((self.paths[-1] / "s17-fabric.json").read_text())
        self.assertEqual(receipt, {"schema": 1, "boot_id": self.paths[2].read_text().strip(), "bitstream_sha256": fabric.BITSTREAM_SHA256, "load_completed": True, "prog_done": 1})
        self.assertEqual(self.paths[4].read_text(), "\n")
        self.assertEqual(self.paths[5].read_text(), "100000000\n")

    def test_failed_or_ambiguous_boot_removes_old_receipt(self):
        original = self.paths[1].read_text()
        for command_line in [original.replace("completed=1", "completed=0"), original.replace(fabric.BITSTREAM_SHA256, "0" * 64), original + " dcent.fpga_load_completed=1", "console=ttyPS0"]:
            with self.subTest(command_line=command_line):
                self.paths[-1].mkdir(exist_ok=True)
                stale = self.paths[-1] / "s17-fabric.json"
                stale.write_text("stale")
                self.paths[1].write_text(command_line)
                self.assertNotEqual(self.invoke().returncode, 0)
                self.assertFalse(stale.exists())

    def test_missing_hardware_program_done_refuses_receipt(self):
        self.paths[3].write_text("0\n")
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse((self.paths[-1] / "s17-fabric.json").exists())

    def test_bm1398_receipt_uses_its_distinct_runtime_path(self):
        # F-2 (wave 8, J3R + C-critic): the WHOLE BM1398 native family must
        # write the receipt — drop-1 shipped am2-s19/s19a/s19plus/t19 falling
        # through to the no-op case, so the daemon's BM1398 route failed
        # closed on real hardware. All five SKUs are pinned here.
        for board in ("am2-s19pro", "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19"):
            with self.subTest(board_target=board):
                shutil.rmtree(self.paths[-1], ignore_errors=True)
                self.paths[0].write_text(f"{board}\n")
                self.assertEqual(self.invoke().returncode, 0)
                self.assertTrue((self.paths[-1] / "bm1398-fabric.json").is_file())
                self.assertFalse((self.paths[-1] / "s17-fabric.json").exists())

    @unittest.skipUnless(shutil.which("bash"), "Boot command adapter requires bash")
    def test_generated_hydro_load_completion_reaches_actual_observer(self):
        # Execute the real produced commands with transparent U-Boot command
        # adapters. FIT/source bytes are independently exercised above. This
        # is control-flow qualification, not execution by a miner bootloader.
        env = fabric.boot_environment(fabric.S19_HYDRO_BOARD_TARGET)
        env.update(bm_bitstream_load_addr="0x1000000", bm_bitstream_addr="0x1800000",
                   bm_kernel_addr="0x2000000", bm_devicetree_addr="0x3000000",
                   bm_load_sd_images="true")
        assignments = "\n".join(f"{key}={shlex.quote(value)}" for key, value in env.items())
        script = r'''set -eu
FAILURE=$1
setenv() { local key=$1; shift; printf -v "$key" '%s' "$*"; }
run() { local key=$1; eval "${!key}"; }
load() { :; }
fdt() {
  case "${3:-}" in
    dcent_hash_algo) dcent_hash_algo=sha256 ;;
    dcent_hash_size) dcent_hash_size=0x20 ;;
    dcent_hash_addr) dcent_hash_addr=0x011ffff0 ;;
  esac
}
mw.l() { :; }
itest() { [ "$1" = "$3" ]; }
cmp.b() { [ "$FAILURE" != digest ]; }
imxtract() { filesize=0x1fcc13; [ "$FAILURE" != payload ]; }
fpga() { [ "$FAILURE" != fpga ]; }
bootm() { printf 'BOOTARGS=%s\n' "$bootargs"; exit 0; }
''' + assignments + "\nrun dcent_sd_boot\n"
        self.paths[0].write_text(fabric.S19_HYDRO_BOARD_TARGET + "\n")
        for failure in ("", "digest", "payload", "fpga"):
            with self.subTest(failure=failure):
                generated = subprocess.run(["bash", "-c", script, "boot-model", failure], capture_output=True, text=True, check=False)
                self.assertEqual(generated.returncode, 0, generated.stderr)
                command_line = next(line[len("BOOTARGS="):] for line in generated.stdout.splitlines() if line.startswith("BOOTARGS="))
                self.paths[1].write_text(command_line + "\n")
                self.paths[-1].mkdir(exist_ok=True)
                receipt_path = self.paths[-1] / "hydro-s19-stock-fabric.json"
                receipt_path.write_text("stale")
                result = self.invoke()
                if failure:
                    self.assertIn("dcent.fpga_load_completed=0", command_line)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(receipt_path.exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    receipt = json.loads(receipt_path.read_text())
                    self.assertEqual(receipt, {
                        "schema": 1, "boot_id": self.paths[2].read_text().strip(),
                        "board_target": "am2-s19-hydro", "census_row": "am2-s19-hydro",
                        "expected_board_name": "HHB28601", "fabric_profile": "s19-hydro-stock",
                        "bitstream_sha256": fabric.S19_HYDRO_BITSTREAM_SHA256,
                        "load_completed": True, "prog_done": 1, "observed_fclk0_hz": 100000000,
                    })
                    self.assertFalse((self.paths[-1] / "bm1398-fabric.json").exists())
                    self.assertEqual(self.paths[4].read_text(), "\n")
                    self.assertEqual(self.paths[5].read_text(), "100000000\n")

    def test_hydro_source_identity_requires_actual_program_done_and_unambiguous_profile(self):
        self.paths[0].write_text("am2-s19-hydro\n")
        base = (f"dcent.fpga_load_completed=1 dcent.fpga_sha256={HYDRO_RAW_SHA256}"
                " dcent.fpga_profile=s19-hydro-stock dcent.fpga_board_target=am2-s19-hydro"
                " dcent.fpga_board_name=HHB28601")
        for command_line in [base.replace(HYDRO_RAW_SHA256, fabric.BITSTREAM_SHA256),
                             base.replace("HHB28601", "HHB28602"),
                             base.replace("fpga_board_target=am2-s19-hydro", "fpga_board_target=am2-s19"),
                             base.replace("fpga_profile=s19-hydro-stock", "fpga_profile=am2-fifo"),
                             base + " dcent.fpga_profile=s19-hydro-stock"]:
            with self.subTest(command_line=command_line):
                self.paths[1].write_text(command_line + "\n")
                self.assertNotEqual(self.invoke().returncode, 0)
                self.assertFalse((self.paths[-1] / "hydro-s19-stock-fabric.json").exists())
        self.paths[1].write_text(base + "\n")
        self.paths[3].write_text("0\n")
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertFalse((self.paths[-1] / "hydro-s19-stock-fabric.json").exists())


class RescuePhase1LadderLawTests(unittest.TestCase):
    """RESCUE-PHASE-1 (2026-11-05): every boot tuple this script authors
    rides the stock auto_recovery ladder and carries panic=5 in the
    bootargs WE author — a panicking DCENT kernel re-enters U-Boot where
    the armed ladder reverts the trial slot (OTA2-RESCUE-DESIGN §3.1(a)).
    The stock-recovery donor shape in dcent_stock_boot is preserved
    verbatim: panic policy is never forced onto stock-preserved values."""

    def test_sd_bootargs_carry_panic_law(self):
        self.assertIn("panic=5", fabric.boot_environment()["bm_set_bootargs"])

    def test_nand_boot_runs_ladder_and_carries_panic_law(self):
        vendor_nandboot = "echo vendor; bootm 0x2000000"
        for slot in (1, 2):
            with self.subTest(slot=slot):
                env = fabric.nand_boot_environment(slot, vendor_nandboot)
                boot = env["dcent_nandboot"]
                self.assertLess(
                    boot.index("run auto_recovery;"),
                    boot.index("bootm 0x02000000"),
                    "the ladder must run before the native kernel boots",
                )
                self.assertIn("panic=5", boot)

    def test_stock_recovery_bootargs_stay_donor_shaped(self):
        self.assertNotIn("panic=", fabric.boot_environment()["dcent_stock_boot"])


if __name__ == "__main__":
    unittest.main()
