#!/usr/bin/env python3
"""Real ordinary child/pipe controls; no MTD device is opened on this host."""

import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "stock95_stream", Path(__file__).resolve().parent / "lib/sysupgrade_s9_stock95.py"
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PADDED = (m.RECOVERY_BYTES + 2047) // 2048 * 2048
EMIT = f"sys.stdout.buffer.write(b'R'*{m.RECOVERY_BYTES}+b'\\xff'*{PADDED - m.RECOVERY_BYTES});sys.stdout.buffer.flush();"


class RecoveryStreamTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="stock95-pipe-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.system = m.System(self.root)
        self.children = []

    def reader(self, script):
        def start(arguments):
            self.assertEqual(
                arguments,
                [
                    "nanddump",
                    "--omitoob",
                    "--bb=skipbad",
                    "--length",
                    str(PADDED),
                    "--start",
                    "0",
                    "/dev/mtd6",
                ],
            )
            process = subprocess.Popen(
                [sys.executable, "-B", "-c", "import os,sys,time;" + script],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
            )
            self.children.append(process)
            return process

        return patch.object(self.system, "_recovery_process", side_effect=start)

    def assert_reaped(self):
        self.assertTrue(self.children)
        for child in self.children:
            self.assertIsNotNone(child.poll())
            self.assertTrue(child.stdout.closed)
            self.assertTrue(child.stderr.closed)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)

    def test_complete_digest_needs_no_data_run_tmp_or_bulk_scratch(self):
        with (
            self.reader(EMIT),
            patch.object(
                self.system, "data_scratch", side_effect=AssertionError("bulk write")
            ),
        ):
            self.assertEqual(
                self.system.recovery_hash(),
                hashlib.sha256(b"R" * m.RECOVERY_BYTES).hexdigest(),
            )
        self.assertEqual(list(self.root.iterdir()), [])
        self.assert_reaped()

    def test_short_output_and_missing_padding_refuse(self):
        for length in (0, m.RECOVERY_BYTES - 1, m.RECOVERY_BYTES, PADDED - 1):
            with (
                self.subTest(length=length),
                self.reader(f"sys.stdout.buffer.write(b'R'*{length});"),
                self.assertRaisesRegex(m.Refusal, "short|padding"),
            ):
                self.system.recovery_hash()
        self.assert_reaped()

    def test_non_ff_padding_refuses(self):
        with (
            self.reader(
                f"sys.stdout.buffer.write(b'R'*{m.RECOVERY_BYTES}+b'X'*{PADDED - m.RECOVERY_BYTES});"
            ),
            self.assertRaisesRegex(m.Refusal, "noncanonical.*padding"),
        ):
            self.system.recovery_hash()
        self.assert_reaped()

    def test_oversized_output_refuses_and_reaps_writer(self):
        with (
            self.reader(
                EMIT
                + "sys.stdout.buffer.write(b'X');sys.stdout.buffer.flush();time.sleep(60);"
            ),
            self.assertRaisesRegex(m.Refusal, "oversized"),
        ):
            self.system.recovery_hash()
        self.assert_reaped()

    def test_large_stderr_before_stdout_cannot_deadlock_or_change_digest(self):
        with self.reader(
            "sys.stderr.buffer.write(b'N'*(5*1024*1024));sys.stderr.buffer.flush();"
            + EMIT
        ):
            self.assertEqual(
                self.system.recovery_hash(),
                hashlib.sha256(b"R" * m.RECOVERY_BYTES).hexdigest(),
            )
        self.assert_reaped()

    def test_full_output_with_failed_exit_still_refuses_bounded_escaped_diagnostic(
        self,
    ):
        with (
            self.reader(
                EMIT + "sys.stderr.buffer.write(b'\\x00\\x1b'*(1024*1024));sys.exit(7);"
            ),
            self.assertRaises(m.Refusal) as error,
        ):
            self.system.recovery_hash()
        message = str(error.exception)
        self.assertIn("rc=7", message)
        self.assertLess(len(message), 9000)
        self.assertFalse(any(ord(character) < 32 for character in message))
        self.assert_reaped()

    def test_silent_and_slow_readers_have_one_total_deadline_and_are_reaped(self):
        for script in (
            "time.sleep(60)",
            "exec('while True:\\n sys.stdout.buffer.write(b\\\"R\\\");sys.stdout.buffer.flush();time.sleep(.05)')",
        ):
            begin = time.monotonic()
            with (
                self.subTest(script=script),
                self.reader(script),
                patch.object(m, "RECOVERY_READ_SECONDS", 0.25),
                self.assertRaisesRegex(m.Refusal, "deadline"),
            ):
                self.system.recovery_hash()
            self.assertLess(time.monotonic() - begin, 3)
        self.assert_reaped()

    def test_closed_output_pipes_do_not_grant_success_before_child_exit(self):
        with (
            self.reader(EMIT + "os.close(1);os.close(2);time.sleep(60);"),
            patch.object(m, "RECOVERY_READ_SECONDS", 0.25),
            self.assertRaisesRegex(m.Refusal, "deadline"),
        ):
            self.system.recovery_hash()
        self.assert_reaped()


if __name__ == "__main__":
    unittest.main()
