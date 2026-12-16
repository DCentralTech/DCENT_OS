#!/usr/bin/env python3
"""Held-fabric and file-image tests; command adapters are not hardware proof."""

import gzip
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import prepare_am2_s19j_sd_boot as boot
import test_am2_s19jpro_sd_builder_hardening as fixtures
from held_assets import held_root

SCRIPTS = Path(__file__).resolve().parent
WORKSPACE = SCRIPTS.parents[2]
HELD = held_root(WORKSPACE) / "extractions/s19j/fpga_bitstream.bit"
REQUIRED_TOOLS = ("bash", "sfdisk", "mkfs.vfat", "mkfs.ext2", "mcopy", "dumpimage", "fdtget",
                  "dd", "sha256sum", "stat", "mktemp", "awk", "date", "mkdir", "cp", "chmod", "rm", "readlink", "od",
                  "cat", "dirname", "basename", "tr")


def require_gate_prerequisites():
    """Required behavior must run against held bytes; no missing-input skips."""
    if not sys.platform.startswith("linux") or sys.version_info < (3, 9):
        raise RuntimeError("AM2 S19j SD qualification requires Linux and Python3.9+")
    missing = [name for name in REQUIRED_TOOLS if not shutil.which(name)]
    if missing:
        raise RuntimeError("AM2 S19j SD qualification tools missing: " + ", ".join(missing))
    try:
        raw = boot.read_source(HELD, boot.PADDED_SIZE)
        if (len(raw), hashlib.sha256(raw).hexdigest()) != (boot.PADDED_SIZE, boot.PADDED_SHA256):
            raise ValueError("exact held .139 padded fabric capture is required")
        boot.normalize(raw)
        files = fixtures.held_boot_files()
        boot.admit_split_chain(files["BOOT.BIN"], files["U-BOOT.IMG"])
    except (OSError, ValueError, SystemExit) as error:
        raise RuntimeError("AM2 S19j SD qualification requires the exact held AM2 card and .139 fabric: " + str(error)) from error


def setUpModule():
    require_gate_prerequisites()


class FabricTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.padded = HELD.read_bytes()
        cls.raw, _ = boot.normalize(cls.padded)
        cls.gzip = cls.padded[:boot.GZIP_SIZE]

    def test_gate_prerequisites_refuse_missing_tools_sources_and_wrong_encoding(self):
        actual_which = shutil.which
        with patch.object(shutil, "which", side_effect=lambda name: None if name == "fdtget" else actual_which(name)), \
                self.assertRaisesRegex(RuntimeError, "tools missing: fdtget"):
            require_gate_prerequisites()
        with patch.object(boot, "read_source", side_effect=FileNotFoundError("held source missing")), \
                self.assertRaisesRegex(RuntimeError, "requires the exact held AM2 card and .139 fabric"):
            require_gate_prerequisites()
        with patch.object(boot, "read_source", return_value=self.raw), \
                self.assertRaisesRegex(RuntimeError, "padded fabric capture is required"):
            require_gate_prerequisites()

    def test_three_exact_forms_have_identical_native_payload_and_honest_receipts(self):
        for source, encoding, padding in (
            (self.padded, "held-gzip-ff-padded-partition", boot.PADDED_SIZE - boot.GZIP_SIZE),
            (self.gzip, "held-gzip-member", 0),
            (self.raw, "admitted-raw-bitstream", 0),
        ):
            with self.subTest(encoding=encoding):
                raw, receipt = boot.normalize(source)
                self.assertEqual(raw, self.raw)
                self.assertEqual(receipt["source"]["encoding"], encoding)
                self.assertEqual(receipt["source"]["sha256"], hashlib.sha256(source).hexdigest())
                self.assertEqual(receipt["system.bit"]["sha256"], boot.fabric.BITSTREAM_SHA256)
                self.assertFalse(receipt["hardware_qualification_claimed"])
                self.assertFalse(receipt["nand_mutation_authorized"])
                if receipt["gzip_member"]:
                    self.assertEqual(receipt["gzip_member"]["padding_ff_bytes"], padding)

    def test_corrupt_foreign_reencoded_and_nonexact_tails_refuse(self):
        for source in (
            b"", self.raw[:-1], self.raw[:-1] + bytes([self.raw[-1] ^ 1]),
            self.padded[:-1], self.padded[:-1] + b"\0", self.gzip[:-1],
            self.gzip + self.gzip, gzip.compress(self.raw, mtime=0),
            gzip.compress(b"foreign FPGA", mtime=0),
        ):
            with self.subTest(length=len(source)), self.assertRaises(ValueError):
                boot.normalize(source)

    def test_decoder_bounds_and_crc_are_checked_independently_of_source_pin(self):
        bad_crc = bytearray(self.gzip)
        bad_crc[-8] ^= 1
        for source in (bytes(bad_crc), self.gzip[:-1], self.gzip + self.gzip,
                       self.padded[:-1] + b"\0", gzip.compress(b"x" * (boot.fabric.BITSTREAM_SIZE + 1))):
            with self.subTest(length=len(source)), self.assertRaises(ValueError):
                boot.bounded_decode(source)

    def test_actual_fit_roundtrip_and_property_digest_are_independent(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            receipt = boot.prepare(HELD, output)
            fit = output / "am2-fabric.itb"
            extracted = output / "extracted.bit"
            subprocess.run(["dumpimage", "-T", "flat_dt", "-p", "0", "-o", str(extracted), str(fit)],
                           check=True, capture_output=True)
            self.assertEqual(extracted.read_bytes(), self.raw)
            digest = subprocess.check_output(["fdtget", "-t", "bx", str(fit),
                                              "/images/system-bit/hash-1", "value"], text=True)
            self.assertEqual(bytes(int(word, 16) for word in digest.split()).hex(), boot.fabric.BITSTREAM_SHA256)
            self.assertEqual(json.loads((output / "fabric-normalization.json").read_text()), receipt)
            self.assertLess(fit.stat().st_size, 2 * 1024**2)
            self.assertEqual((output / "system.bit").read_bytes(), self.raw)

    def test_bad_source_and_nonprivate_destination_do_not_clobber(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.write_bytes(b"foreign")
            output = root / "output"
            output.mkdir()
            with self.assertRaises(ValueError):
                boot.prepare(source, output)
            self.assertEqual(list(output.iterdir()), [])
            sentinel = output / "system.bit"
            sentinel.write_bytes(b"keep")
            with self.assertRaises(ValueError):
                boot.prepare(HELD, output)
            self.assertEqual(sentinel.read_bytes(), b"keep")
            linked = root / "linked"
            linked.symlink_to(output, target_is_directory=True)
            with self.assertRaises(ValueError):
                boot.prepare(HELD, linked)
            linked_source = root / "source-link"
            linked_source.symlink_to(HELD)
            with self.assertRaises(ValueError):
                boot.prepare(linked_source, output)

    def test_only_the_exact_held_split_boot_chain_is_admitted(self):
        files = fixtures.held_boot_files()
        spl, uboot = files["BOOT.BIN"], files["U-BOOT.IMG"]
        receipt = boot.admit_split_chain(spl, uboot)
        self.assertEqual(receipt["mode"], "held-am2-split-spl-uboot")
        self.assertEqual(receipt["artifacts"]["u-boot.img"]["sha256"], boot.UBOOT_PIN[1])
        for candidate_spl, candidate_uboot in ((spl, b""), (spl, uboot[:-1]),
                                               (spl[:-1], uboot), (spl + uboot, uboot)):
            with self.subTest(spl_bytes=len(candidate_spl), uboot_bytes=len(candidate_uboot)), self.assertRaises(ValueError):
                boot.admit_split_chain(candidate_spl, candidate_uboot)


class BootCommandTests(unittest.TestCase):
    def invoke(self, failure=""):
        # Execute the actual authored commands with transparent command adapters.
        # A returned bootm must hit the actual stop loop; sleep exits the adapter
        # process to bound the test instead of altering the authored environment.
        values = boot.boot_environment()
        script = r'''
set -u
FAILURE=$1
setenv() {
  key=$1; shift
  echo "SET $key $*"
  if [ "$FAILURE" = reset ] && [ "$key $*" = "dcent_fpga_load_completed 0" ]; then return 1; fi
  if [ "$FAILURE" = setverify ] && [ "$key" = verify ]; then return 1; fi
  if [ "$FAILURE" = bootargs ] && [ "$key" = bootargs ]; then return 1; fi
  if [ "$FAILURE" = completion ] && [ "$key $*" = "dcent_fpga_load_completed 1" ]; then return 1; fi
  printf -v "$key" '%s' "$*"
}
run() { local name; for name in "$@"; do eval "${!name}" || return; done; }
mw.l() { echo "MW $*"; [ "$FAILURE" != "mw-$1" ]; }
load() { echo "LOAD $*"; filesize=0x200000; [ "$FAILURE" != "$4" ]; }
fdt() {
  echo "FDT $*"
  [ "$FAILURE" != "fdt-$1-$2" ] || return 1
  case "$1 $2" in
    'get value') dcent_hash_algo=sha256; [ "$FAILURE" != algo ] || dcent_hash_algo=sha1 ;;
    'get size') dcent_hash_size=0x20; [ "$FAILURE" != hash-size ] || dcent_hash_size=0x10 ;;
    'get addr') dcent_hash_addr=0x01000100 ;;
  esac
  return 0
}
itest() { [ "$1" = "$3" ]; }
cmp.b() { echo 'COMPARE DIGEST'; [ "$FAILURE" != digest ]; }
imxtract() { echo "EXTRACT $*"; filesize=0x1fcc13; [ "$FAILURE" != raw-size ] || filesize=0x1fcc12; [ "$FAILURE" != extract ]; }
fpga() { echo "FPGA $*"; [ "$FAILURE" != fpga ]; }
iminfo() { echo "IMINFO $*"; [ "$FAILURE" != kernel-crc ]; }
bootm() { echo "BOOT $bootargs"; [ "$FAILURE" != bootm-return ] || return 1; exit 0; }
sleep() { echo STOP; exit 73; }
''' + "\n".join(f"{key}={shlex.quote(value)}" for key, value in values.items()) + "\nrun sd_uenvcmd\necho VENDOR_FALLTHROUGH\n"
        return subprocess.run(["bash", "-c", script, "boot-adapter", failure],
                              text=True, capture_output=True, timeout=15, check=False)

    def test_verified_program_before_kernel_and_complete_bootargs(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        trace = result.stdout
        for before, after in (("COMPARE DIGEST", "EXTRACT"), ("EXTRACT", "FPGA"),
                              ("FPGA", "LOAD mmc 0:1 0x02080000"), ("IMINFO", "BOOT ")):
            self.assertLess(trace.index(before), trace.index(after))
        self.assertIn("dcent.fpga_load_completed=1", trace)
        self.assertIn(boot.fabric.BITSTREAM_SHA256, trace)
        self.assertIn("root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait", trace)
        self.assertNotIn("STOP", trace)
        self.assertNotIn("VENDOR_FALLTHROUGH", trace)

    def test_every_clock_load_verify_program_failure_stops_without_boot_or_fallthrough(self):
        for failure in ("reset", "setverify", "mw-0xF8000008", "mw-0xF8000170", "mw-0xF8000004",
                        "am2-fabric.itb", "fdt-addr-0x01000000", "fdt-get-value", "algo",
                        "fdt-get-size", "hash-size", "fdt-get-addr", "mw-0x1f00000",
                        "digest", "extract", "raw-size", "fpga", "completion", "uImage",
                        "kernel-crc", "devicetree.dtb", "fdt-addr-0x02000000", "bootargs"):
            with self.subTest(failure=failure):
                result = self.invoke(failure)
                self.assertEqual(result.returncode, 73, result.stdout + result.stderr)
                self.assertIn("STOP", result.stdout)
                self.assertNotIn("BOOT ", result.stdout)
                self.assertNotIn("VENDOR_FALLTHROUGH", result.stdout)

    def test_returned_bootm_is_trapped_and_environment_has_no_persistent_mutation(self):
        result = self.invoke("bootm-return")
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertIn("BOOT ", result.stdout)
        self.assertIn("STOP", result.stdout)
        self.assertNotIn("VENDOR_FALLTHROUGH", result.stdout)
        environment = boot.render_environment().decode("ascii")
        for mutation in ("saveenv", "nand write", "nand erase", "fatwrite", "mmc write"):
            self.assertNotIn(mutation, environment)


class FileImageTests(unittest.TestCase):
    def test_missing_or_unknown_second_stage_and_unqualified_combined_boot_refuse(self):
        factory = fixtures.Am2S19jproSdBuilderHardeningTests()
        for case in ("missing", "foreign-uboot", "combined"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                payload = factory.stage_payload(root)
                artifacts = factory.stage_artifacts(root)
                manifest_path = artifacts / "artifacts.manifest.json"
                manifest = json.loads(manifest_path.read_text())
                if case == "missing":
                    (artifacts / "u-boot.img").unlink()
                    manifest["artifacts"]["u-boot.img"] = {"present": False}
                else:
                    name = "u-boot.img" if case == "foreign-uboot" else "BOOT.bin"
                    value = b"foreign U-Boot" if case == "foreign-uboot" else (artifacts / "BOOT.bin").read_bytes() + (artifacts / "u-boot.img").read_bytes()
                    (artifacts / name).write_bytes(value)
                    manifest["artifacts"][name].update(bytes=len(value), sha256=hashlib.sha256(value).hexdigest())
                manifest_path.write_text(json.dumps(manifest))
                result = factory.run_preflight(root, payload, artifacts)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("AM2_S19JPRO_SD_INPUTS_READY", result.stdout)
                self.assertFalse((root / "output/sd_card_am2_s19jpro/dcentos-am2-s19jpro.img").exists())

    def test_normalization_does_not_allow_clobbering_original_source(self):
        factory = fixtures.Am2S19jproSdBuilderHardeningTests()
        for suffix in ("", ".manifest.json"):
            with self.subTest(output=suffix), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                payload = factory.stage_payload(root)
                artifacts = factory.stage_artifacts(root)
                output = root / "output/sd_card_am2_s19jpro"
                output.mkdir(parents=True)
                alias = output / ("dcentos-am2-s19jpro.img" + suffix)
                alias.hardlink_to(artifacts / "system.bit")
                before = alias.read_bytes()
                result = subprocess.run(["bash", str(SCRIPTS / "build_am2_s19jpro_sd_disk_image.sh"),
                                         "--payload-dir", str(payload), "--artifacts", str(artifacts),
                                         "--bitstream", str(artifacts / "system.bit")],
                                        env={**os.environ, "BUILDROOT_OUTPUT": str(root / "output")},
                                        text=True, capture_output=True, check=False, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("refusing multiply-linked output", result.stderr)
                self.assertEqual(alias.read_bytes(), before)
                self.assertEqual((artifacts / "system.bit").read_bytes(), before)

    def test_written_fat_uses_decoded_bitstream_and_verified_fit(self):
        # Deliberately synthetic kernel/root fixtures qualify image composition,
        # not Linux boot, physical silicon, signed release or hardware admission.
        factory = fixtures.Am2S19jproSdBuilderHardeningTests()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = factory.stage_payload(root)
            source = factory.stage_artifacts(root)
            artifacts = root / "staged"
            staged = subprocess.run([sys.executable, str(SCRIPTS / "stage_am2_sd_artifacts.py"),
                                     "--artifacts-dir", str(source), "--output-dir", str(artifacts)],
                                    capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(staged.returncode, 0, staged.stdout + staged.stderr)
            result = subprocess.run(["bash", str(SCRIPTS / "build_am2_s19jpro_sd_disk_image.sh"),
                                     "--payload-dir", str(payload), "--artifacts", str(artifacts),
                                     "--bitstream", str(artifacts / "system.bit")],
                                    env={**os.environ, "BUILDROOT_OUTPUT": str(root / "output")},
                                    text=True, capture_output=True, check=False, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            image = root / "output/sd_card_am2_s19jpro/dcentos-am2-s19jpro.img"
            for name in ("BOOT.bin", "u-boot.img", "system.bit", "am2-fabric.itb", "uEnv.txt", "fabric-normalization.json"):
                subprocess.run(["mcopy", "-i", f"{image}@@1048576", f"::{name}", str(root / name)],
                               check=True, capture_output=True)
            raw, _ = boot.normalize(HELD.read_bytes())
            self.assertEqual((root / "system.bit").read_bytes(), raw)
            self.assertEqual((root / "BOOT.bin").read_bytes(), fixtures.held_boot_files()["BOOT.BIN"])
            self.assertEqual((root / "u-boot.img").read_bytes(), fixtures.held_boot_files()["U-BOOT.IMG"])
            boot.am2_ota_boot.validate_fit((root / "am2-fabric.itb").read_bytes())
            self.assertEqual((root / "uEnv.txt").read_bytes(), boot.render_environment())
            manifest = json.loads(Path(str(image) + ".manifest.json").read_text())
            receipt = json.loads((root / "fabric-normalization.json").read_text())
            self.assertEqual(manifest["fabric_normalization"], receipt)
            self.assertEqual(receipt["boot_chain"]["artifacts"]["u-boot.img"]["sha256"], boot.UBOOT_PIN[1])
            self.assertEqual(manifest["artifact_provenance"]["u-boot.img"]["sha256"], boot.UBOOT_PIN[1])
            self.assertEqual(manifest["artifact_provenance"]["system.bit"]["sha256"], boot.fabric.BITSTREAM_SHA256)
            self.assertTrue(manifest["artifacts"]["am2-fabric.itb"])
            self.assertFalse(manifest["data_partition"]["runtime_mount_provided"])
            self.assertFalse(manifest["nand_mutation_authorized"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--check-prerequisites"]:
        try:
            require_gate_prerequisites()
        except RuntimeError as error:
            raise SystemExit(f"ERROR: {error}") from error
        print("AM2_S19J_SD_QUALIFICATION_INPUTS_READY exact_held_card=true exact_fabric=true tools=true")
    else:
        unittest.main()
