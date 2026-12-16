"""Finite actual AArch64 caller-sentinel oracle, without firmware/MMIO execution."""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

from classic_aml_entry import prepare_native_boot as native


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class FixedGuardPlatformAbiTest(unittest.TestCase):
    def test_compiler_reserves_the_resident_platform_register(self):
        # This source check also runs where the cross tools are unavailable.
        source = Path(native.__file__).read_text()
        self.assertIn('"-ffixed-x18"', source)
        self.assertIn('"-mgeneral-regs-only"', source)

    def test_self_contained_fixed_guard_preserves_platform_abi(self):
        required = ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-objcopy", "qemu-aarch64")
        missing = [name for name in required if shutil.which(name) is None]
        if missing:
            message = "AArch64 guard ABI tools unavailable: " + ", ".join(missing)
            if os.environ.get("DCENT_GUARD_ABI_REQUIRE_TOOLS") == "1":
                self.fail(message)
            self.skipTest(message)
        # Three distinct deterministic whole buffers force SHA compression
        # rounds and all three final-byte refusal paths, without private kits.
        bodies = {name: bytes((i * multiplier + bias) % 256 for i in range(count))
                  for name, count, multiplier, bias in (
                      ("Image", 513, 17, 3), ("ramdisk.uimage", 769, 29, 7),
                      ("final.dtb", 1025, 43, 11))}
        report = {"addresses": {"Image": 0x02000000,
                                "ramdisk.uimage": 0x03000000, "final.dtb": 0x04000000}}
        header = native.guard_header(bodies, report)
        retained = os.environ.get("DCENT_GUARD_ABI_FIXED_OUTPUT")
        with tempfile.TemporaryDirectory(prefix="classic-guard-fixed-ABI-") as directory:
            output = Path(retained) if retained else Path(directory) / "oracle"
            self.assertFalse(output.exists())
            output.mkdir(mode=0o700)
            for name, body in {**bodies, "boot-inputs.h": header}.items():
                (output / name).write_bytes(body)
            guard, elf = native.build_guard(header)
            (output / "fixed-guard.bin").write_bytes(guard)
            (output / "fixed-guard.elf").write_bytes(elf)
            command = ["aarch64-linux-gnu-gcc", "-O2", "-static", "-ffixed-x18",
                       "-fno-pie", "-no-pie", "-MD", "-MF", str(output / "harness.d"),
                       "-I", str(output), str(native.HERE / "guard_abi_harness.c"),
                       str(native.HERE / "guard_abi_call.S"), "-o", str(output / "abi-harness.elf")]
            compiled = subprocess.run(command, capture_output=True, text=True, timeout=60)
            (output / "compile.stdout").write_text(compiled.stdout)
            (output / "compile.stderr").write_text(compiled.stderr)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run(["qemu-aarch64", str(output / "abi-harness.elf"),
                                     str(output), "fixed-guard.bin"],
                                    capture_output=True, text=True, timeout=30)
            (output / "fixed.stdout").write_text(result.stdout)
            (output / "fixed.stderr").write_text(result.stderr)
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual([row["case"] for row in rows], list(range(5)))
            self.assertEqual([row["guard_return"] for row in rows], [0, 11, 12, 13, 10])
            self.assertEqual([row["mask"] for row in rows], [0] * 5)
            for row in rows:
                self.assertEqual(row["sp_before"], row["sp_after"])
                self.assertEqual(row["sp_before"] % 16, 0)
                self.assertEqual((row["fpcr"], row["fpsr"]), (0x400000, 0x8000000))
            receipt = {"schema": "dcent-self-contained-AArch64-guard-platform-ABI/v1",
                       "passed": True, "exit_code": result.returncode, "rows": rows,
                       "guard": pin(guard), "elf": pin(elf), "header": pin(header),
                       "inputs": {name: pin(body) for name, body in bodies.items()},
                       "sentinels": "x18; x19-x29; exact16-aligned SP; lower64 d8-d15; FPCR/FPSR",
                       "private_artifacts_required": False,
                       "no_MMIO_or_firmware_entry_or_miner_main_or_device_network": True}
            (output / "ABI-RESULT.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")


@unittest.skipUnless(all(os.environ.get(name) for name in (
    "DCENT_GUARD_ABI_BASELINE", "DCENT_GUARD_ABI_PAYLOADS", "DCENT_GUARD_ABI_OUTPUT")),
    "optional held-baseline oracle requires its three explicit private input/output paths")
class GuardPlatformAbiTest(unittest.TestCase):
    def test_actual_old_guard_clobbers_and_fixed_guard_preserves_platform_abi(self):
        baseline = Path(os.environ["DCENT_GUARD_ABI_BASELINE"])
        payloads = Path(os.environ["DCENT_GUARD_ABI_PAYLOADS"])
        output = Path(os.environ["DCENT_GUARD_ABI_OUTPUT"])
        self.assertFalse(output.exists())
        header = (baseline / "boot-inputs.h").read_bytes()
        old_binary = (baseline / "boot-guard.bin").read_bytes()
        old_elf = (baseline / "boot-guard.elf").read_bytes()
        self.assertEqual(pin(header), {"bytes": 934, "sha256": "0fae358a6cca7ec67b320c2ebde884a225e5e18585b043dae640f8c55c1ff458"})
        self.assertEqual(pin(old_binary), {"bytes": 1432, "sha256": "887ac2fad885f3791f262c2a4a8438a185ef02c9e0cb4336dddc78637381e7f0"})
        self.assertEqual(pin(old_elf), {"bytes": 67896, "sha256": "d9b29b04015f9ef6226d31324f0bafc775b15146f0dc03c339369899fac3d021"})
        expected = {
            "Image": "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6",
            "ramdisk.uimage": "5fd741c8a094d4be4383e63457fd6bb64760300592d49418ddbde2018f25a43e",
            "final.dtb": "db1ce8bb0113201226a2f3a075629e8f07bcdd8ec9906fc7701c94289debdd13"}
        bodies = {name: (payloads / name).read_bytes() for name in expected}
        for name, body in bodies.items():
            self.assertEqual(hashlib.sha256(body).hexdigest(), expected[name])
            self.assertGreater(len(body), 128)  # Real SHA compression rounds, including both old x18 writes.
        output.mkdir(mode=0o700)
        for name, body in {**bodies, "boot-inputs.h": header, "old-guard.bin": old_binary, "old-guard.elf": old_elf}.items():
            (output / name).write_bytes(body)
        fixed_binary, fixed_elf = native.build_guard(header)
        (output / "fixed-guard.bin").write_bytes(fixed_binary)
        (output / "fixed-guard.elf").write_bytes(fixed_elf)
        self.assertEqual(fixed_elf[:6], b"\x7fELF\x02\x01")
        self.assertEqual(struct.unpack_from("<Q", fixed_elf, 24)[0], 0x07800000)
        assembly = {}
        for name in ("old", "fixed"):
            result = subprocess.run(["aarch64-linux-gnu-objdump", "-d", str(output / (name + "-guard.elf"))],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            assembly[name] = result.stdout
            (output / (name + "-guard-disassembly.txt")).write_text(result.stdout)
        self.assertRegex(assembly["old"], r"mov\s+w18,\s*w10")
        self.assertRegex(assembly["old"], r"mov\s+w18,\s*w2")
        self.assertIsNone(re.search(r"\b[wx]18\b", assembly["fixed"]))
        command = ["aarch64-linux-gnu-gcc", "-O2", "-static", "-ffixed-x18", "-fno-pie", "-no-pie",
                   "-MD", "-MF", str(output / "harness.d"), "-I", str(output),
                   str(native.HERE / "guard_abi_harness.c"), str(native.HERE / "guard_abi_call.S"),
                   "-o", str(output / "abi-harness.elf")]
        compile_result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (output / "compile.stdout").write_text(compile_result.stdout)
        (output / "compile.stderr").write_text(compile_result.stderr)
        self.assertEqual(compile_result.returncode, 0, compile_result.stderr)
        reports = {}
        for name, expected_return in (("old", 42), ("fixed", 0)):
            result = subprocess.run(["qemu-aarch64", str(output / "abi-harness.elf"), str(output), name + "-guard.bin"],
                                    capture_output=True, text=True, timeout=120)
            (output / (name + ".stdout")).write_text(result.stdout)
            (output / (name + ".stderr")).write_text(result.stderr)
            self.assertEqual(result.returncode, expected_return, (name, result.stdout, result.stderr))
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual([row["case"] for row in rows], list(range(5)))
            self.assertEqual([row["guard_return"] for row in rows], [0, 11, 12, 13, 10])
            self.assertEqual([row["mask"] for row in rows], [1, 1, 1, 1, 0] if name == "old" else [0] * 5)
            for row in rows:
                self.assertEqual(row["sp_before"], row["sp_after"])
                self.assertEqual(row["sp_before"] % 16, 0)
                self.assertEqual((row["fpcr"], row["fpsr"]), (0x400000, 0x8000000))
            reports[name] = {"exit_code": result.returncode, "rows": rows,
                             "guard": pin(old_binary if name == "old" else fixed_binary)}
        report = {"schema": "dcent-resident-AArch64-go-guard-platform-ABI/v1", "passed": True,
                  "old_actual_guard_ABI_passed": False, "old_actual_counterexample_observed": True,
                  "fixed_guard_ABI_passed": True, "domains": reports,
                  "sentinels": "x18; x19-x29; exact16-aligned SP; lower64 d8-d15; FPCR/FPSR",
                  "normal_return_and_SHA_success_and_three_full_buffer_mutations_and_argc_refusal": True,
                  "actual_payloads": {name: pin(body) for name, body in bodies.items()},
                  "no_MMIO_or_firmware_entry_or_miner_main_or_device_network": True}
        (output / "ABI-RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps({"actual_old_ABI_passed": False, "actual_fixed_ABI_passed": True,
                          "native_caller_cases": 10, "receipt": str(output / "ABI-RESULT.json")}))


if __name__ == "__main__":
    unittest.main()
