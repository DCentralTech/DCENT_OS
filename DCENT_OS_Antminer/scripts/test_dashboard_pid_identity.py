#!/usr/bin/env python3
"""Observe real private sleeper/wrapper PIDs; no mining executable is run."""
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import test_dashboard_tls as tls_harness


class DashboardProcessIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-pid-observer-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        sleeper = self.root / "dcentrald"
        shutil.copyfile("/bin/sleep", sleeper)
        sleeper.chmod(0o755)
        child = self.root / "launched.pid"
        self.wrapper = subprocess.Popen(["/bin/sh", "-c", '"$1" 60 & echo "$!" > "$2"; wait',
            "owned-test-supervisor", str(sleeper), str(child)], start_new_session=True)
        self.addCleanup(self.stop_owned_processes)
        deadline = time.monotonic() + 3
        while not child.exists() and time.monotonic() < deadline:
            self.assertIsNone(self.wrapper.poll())
            time.sleep(0.01)
        self.pid = int(child.read_text())
        self.ticks = Path(f"/proc/{self.pid}/stat").read_text().rpartition(") ")[2].split()[19]
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.harness = tls_harness.DashboardTlsTests()
        self.harness.setUp()
        self.addCleanup(self.harness.tearDown)

    def stop_owned_processes(self):
        if self.wrapper.poll() is None:
            os.killpg(self.wrapper.pid, signal.SIGTERM)
        self.wrapper.wait(timeout=3)

    def observer(self, family, record):
        module = self.harness.overlay(family)
        module.DCENTRALD_CHILD_PIDFILE = str(self.root / "child.record")
        module.DCENTRALD_PIDFILE = str(self.root / "wrapper.record")
        Path(module.DCENTRALD_CHILD_PIDFILE).write_text(record)
        Path(module.DCENTRALD_PIDFILE).write_text(str(self.wrapper.pid))
        return module

    def test_actual_supervisor_four_field_record_returns_child(self):
        for family in ("zynq", "amlogic"):
            with self.subTest(family=family):
                module = self.observer(family, f"{self.pid} {self.ticks} test-session {self.boot}\n")
                with patch.object(module, "run_cmd", return_value=""):
                    self.assertEqual(module.get_dcentrald_pid(), self.pid)

    def test_legacy_child_records_remain_observable(self):
        for family in ("zynq", "amlogic"):
            for record in (str(self.pid), f"{self.pid} {self.ticks}\n"):
                with self.subTest(family=family, record=record):
                    module = self.observer(family, record)
                    with patch.object(module, "run_cmd", return_value=""):
                        self.assertEqual(module.get_dcentrald_pid(), self.pid)

    def test_stale_start_or_boot_record_does_not_count_wrapper(self):
        for family in ("zynq", "amlogic"):
            for ticks, boot in ((str(int(self.ticks) + 1), self.boot),
                                (self.ticks, "00000000-0000-0000-0000-000000000000")):
                with self.subTest(family=family, ticks=ticks, boot=boot):
                    module = self.observer(family, f"{self.pid} {ticks} token {boot}\n")
                    with patch.object(module, "run_cmd", return_value=""):
                        self.assertIsNone(module.get_dcentrald_pid())

    def test_wrapper_arguments_do_not_make_it_a_daemon(self):
        for family in ("zynq", "amlogic"):
            with self.subTest(family=family):
                module = self.observer(family, str(self.wrapper.pid))
                with patch.object(module, "run_cmd", return_value=""):
                    self.assertIsNone(module.get_dcentrald_pid())

    def test_fallback_candidates_are_checked_individually(self):
        for family in ("zynq", "amlogic"):
            with self.subTest(family=family):
                module = self.observer(family, "malformed record")
                with patch.object(module, "run_cmd", return_value=f"{self.wrapper.pid} {self.pid}"):
                    self.assertEqual(module.get_dcentrald_pid(), self.pid)

    def test_unreadable_process_identity_is_not_replaced_by_trusting_pidfile(self):
        real_open = open
        for family in ("zynq", "amlogic"):
            with self.subTest(family=family):
                module = self.observer(family, str(self.pid))
                def denied(path, *args, **kwargs):
                    if os.fspath(path).startswith("/proc/"):
                        raise PermissionError("owned test: proc identity unavailable")
                    return real_open(path, *args, **kwargs)

                with patch.object(module, "run_cmd", return_value=""), patch("builtins.open", side_effect=denied):
                    self.assertIsNone(module.get_dcentrald_pid())


if __name__ == "__main__":
    unittest.main()
