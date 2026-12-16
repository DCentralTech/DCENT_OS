#!/usr/bin/env python3
"""Unit tests for run_required_cargo_tests.py (WP-01r 0-Rust-tests blocking guard)."""
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
RUNNER = SCRIPTS_DIR / "run_required_cargo_tests.py"


def _write_fake_cargo(directory: Path, body: str) -> Path:
    cargo = directory / "cargo"
    cargo.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    cargo.chmod(cargo.stat().st_mode | stat.S_IXUSR)
    return cargo


class RequiredCargoTestsGuard(unittest.TestCase):
    def _run(self, cargo_body: str, *extra_args: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            cargo = _write_fake_cargo(tdp, cargo_body)
            return subprocess.run(
                [sys.executable, "-I", str(RUNNER), *extra_args, "--", str(cargo), "test", "--lib"],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_genuine_exact_rust_test_passes(self):
        res = self._run(
            "echo 'running 1 test'\n"
            "echo 'test bm1393::tests::issue2_captured_vil_read_is_crc5_32 ... ok'\n"
            "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 99 filtered out; finished in 0.01s'\n"
            "exit 0",
            "--require-test",
            "bm1393::tests::issue2_captured_vil_read_is_crc5_32",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("issue2_captured_vil_read_is_crc5_32 ... ok", res.stdout)

    def test_zero_matching_tests_fails_even_when_cargo_exits_zero(self):
        res = self._run(
            "echo 'running 0 tests'\n"
            "echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out; finished in 0.00s'\n"
            "exit 0",
            "--require-test",
            "bm1393::tests::issue2_captured_vil_read_is_crc5_32",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("0 Rust tests passed", res.stderr)
        self.assertIn("required Rust test did not pass", res.stderr)

    def test_zero_matching_tests_without_require_flag_also_fails(self):
        res = self._run(
            "echo 'running 0 tests'\n"
            "echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 50 filtered out'\n"
            "exit 0",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("0 Rust tests passed", res.stderr)

    def test_renamed_or_wrong_test_passing_fails_required_selector(self):
        res = self._run(
            "echo 'running 1 test'\n"
            "echo 'test bm1393::tests::renamed_other_test ... ok'\n"
            "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 99 filtered out'\n"
            "exit 0",
            "--require-test",
            "bm1393::tests::issue2_captured_vil_read_is_crc5_32",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("required Rust test did not pass", res.stderr)

    def test_ignored_rust_test_fails(self):
        res = self._run(
            "echo 'running 1 test'\n"
            "echo 'test bm1393::tests::issue2_captured_vil_read_is_crc5_32 ... ignored'\n"
            "echo 'test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 99 filtered out'\n"
            "exit 0",
            "--require-test",
            "bm1393::tests::issue2_captured_vil_read_is_crc5_32",
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ignored", res.stderr)

    def test_missing_summary_line_fails(self):
        res = self._run("echo 'compiling dcentrald-asic'\nexit 0")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no Rust test result summary line", res.stderr)

    def test_nonzero_cargo_exit_propagates(self):
        res = self._run("echo 'test result: FAILED. 0 passed; 1 failed; 0 ignored;'\nexit 101")
        self.assertEqual(res.returncode, 101)


if __name__ == "__main__":
    unittest.main()
