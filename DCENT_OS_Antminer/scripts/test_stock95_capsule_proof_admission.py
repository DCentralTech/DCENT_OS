#!/usr/bin/env python3
"""Ordinary-file process controls for the VM proof's non-optional assertions."""

import importlib.util
import io
import subprocess
import sys
import tarfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent


class ProofInterpreterAdmissionTests(unittest.TestCase):
    def test_optimized_interpreters_refuse_before_argument_or_guest_admission(self):
        for name in (
            "run_s9_stock95_capsule_proof.py",
            "s9_stock95_capsule_offline_nandsim.py",
        ):
            with self.subTest(driver=name):
                result = subprocess.run(
                    [sys.executable, "-O", str(SCRIPTS / name), "--help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires Python optimization disabled", result.stderr)
                self.assertNotIn("STOCK95_OFFLINE_LAUNCHER_PID", result.stdout)
                self.assertNotIn("OFFLINE_NANDSIM_GUEST_ROOT_OK", result.stdout)

    def test_normal_help_needs_no_vm_modules_artifacts_or_root(self):
        for name in (
            "run_s9_stock95_capsule_proof.py",
            "s9_stock95_capsule_offline_nandsim.py",
        ):
            with self.subTest(driver=name):
                result = subprocess.run(
                    [sys.executable, str(SCRIPTS / name), "--help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--package-sha256", result.stdout)
                self.assertIn("--release-key-sha256", result.stdout)

    def test_arm_udev_fixture_refuses_host_before_reading_inputs_or_controlling_daemon(
        self,
    ):
        program = """
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('fixture', pathlib.Path(sys.argv[1]))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.ArmUdevFixture(pathlib.Path('/must-not-read-arm-root'),
                      pathlib.Path('/must-not-read-interpreter'), 1).start()
"""
        for options in ([], ["-O"]):
            with self.subTest(options=options):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        *options,
                        "-c",
                        program,
                        str(SCRIPTS / "lib/offline_arm_udev.py"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("must-not-read", result.stderr.splitlines()[-1])
                self.assertNotIn("FileNotFoundError", result.stderr)
                if options:
                    self.assertIn("requires optimization disabled", result.stderr)
                else:
                    self.assertRegex(
                        result.stderr, "dedicated (disposable VM|VM boot marker)"
                    )


class CapsuleStagingAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "stock95_guest_proof", SCRIPTS / "s9_stock95_capsule_offline_nandsim.py"
        )
        cls.driver = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.driver)
        spec = importlib.util.spec_from_file_location(
            "stock95_contract", SCRIPTS / "lib/sysupgrade_stock95_capsule.py"
        )
        cls.contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.contract)

    def archive(
        self,
        *,
        bad_name=None,
        special=False,
        duplicate=False,
        missing=False,
        mode=0o700,
    ):
        result = io.BytesIO()
        with tarfile.open(
            fileobj=result, mode="w:", format=tarfile.USTAR_FORMAT
        ) as archive:
            for index, name in enumerate(self.contract.MEMBERS):
                if missing and index == 0:
                    continue
                member = tarfile.TarInfo(bad_name if index == 0 and bad_name else name)
                member.mode = mode
                if index == 0 and special:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/tmp/escape"
                    archive.addfile(member)
                else:
                    member.size = len(b"TEST_ONLY runtime member")
                    archive.addfile(member, io.BytesIO(b"TEST_ONLY runtime member"))
                    if index == 0 and duplicate:
                        archive.addfile(member, io.BytesIO(b"TEST_ONLY runtime member"))
        return result.getvalue()

    def test_complete_canonical_runtime_is_admitted_without_filesystem_writes(self):
        result = self.driver.capsule_runtime(self.archive())
        self.assertEqual(set(result), set(self.contract.MEMBERS))

    def test_traversal_absolute_special_duplicate_and_incomplete_members_refuse(self):
        for options in (
            {"bad_name": "../escape"},
            {"bad_name": "/tmp/escape"},
            {"special": True},
            {"duplicate": True},
            {"missing": True},
            {"mode": 0o755},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.driver.capsule_runtime(self.archive(**options))

    def test_oversized_declared_member_refuses_before_extracting_bytes(self):
        member = tarfile.TarInfo(self.contract.MEMBERS[0])
        member.mode = 0o700
        member.size = self.contract.CAPSULE_MAX + 1
        data = member.tobuf(format=tarfile.USTAR_FORMAT) + b"\0" * 1024
        with self.assertRaisesRegex(ValueError, "oversized"):
            self.driver.capsule_runtime(data)


if __name__ == "__main__":
    unittest.main()
