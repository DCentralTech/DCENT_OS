#!/usr/bin/env python3
"""Exercise the complete Zynq dashboard service with owned files and processes."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
SERVICE = PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S80dashboard"
SUCCESS_BANNER = "[OK] dashboard supervisor started (HTTPS :443, redirect :80)"


class DashboardSupervisorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="dcentos-dashboard-supervisor-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        source = SERVICE.read_text()
        for name, original in (
            ("SERVER", "/root/web/server.py"),
            ("PIDFILE", "/var/run/dashboard.pid"),
            ("CHILD_PIDFILE", "/var/run/dashboard-child.pid"),
            ("EXPECTFILE", "/tmp/dashboard.expected_exit.pid"),
            ("LOGFILE", "/tmp/dashboard.log"),
            ("PROXY_NONCE_DIR", "/run/dcentos"),
        ):
            setting = f'{name}="{original}"\n'
            self.assertEqual(source.count(setting), 1)
            source = source.replace(setting, f'{name}="{self.root / name}"\n')
        self.script = self.root / "S80dashboard"
        self.script.write_text(source)
        (self.root / "SERVER").touch()
        nonce = self.root / "PROXY_NONCE_DIR"
        nonce.mkdir(mode=0o700)
        (nonce / "proxy_nonce").touch(mode=0o600)
        launcher = self.root / "start-stop-daemon"
        launcher.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > "$LAUNCH_ARGUMENTS"\n'
            'exit "$LAUNCH_STATUS"\n'
        )
        launcher.chmod(0o700)
        self.arguments = self.root / "launcher-arguments"

    def service(self, action, launcher_status=0):
        return subprocess.run(
            ["/bin/sh", str(self.script), action],
            env={"PATH": f"{self.root}:/usr/bin:/bin", "LAUNCH_STATUS": str(launcher_status),
                 "LAUNCH_ARGUMENTS": str(self.arguments)},
            timeout=3, capture_output=True, text=True,
        )

    def test_start_propagates_launcher_failure(self):
        failed = self.service("start", launcher_status=7)
        self.assertEqual(failed.returncode, 7, failed)
        self.assertIn("[FAIL] dashboard supervisor launch failed (exit 7)", failed.stderr)
        self.assertNotIn(SUCCESS_BANNER, failed.stdout)

    def test_start_keeps_asynchronous_supervisor_launch(self):
        started = self.service("start")
        self.assertEqual(started.returncode, 0, started)
        self.assertIn(SUCCESS_BANNER, started.stdout)
        args = self.arguments.read_text().splitlines()
        self.assertEqual(args[:9], ["-S", "-b", "-m", "-p", str(self.root / "PIDFILE"),
                                    "-x", "/bin/sh", "--", "-c"])
        self.assertIn("wait $CHILD_PID", self.arguments.read_text())

    def test_status_reports_the_child_process_without_assuming_listener_readiness(self):
        (self.root / "CHILD_PIDFILE").write_text(f"{os.getpid()}\n")
        running = self.service("status")
        self.assertEqual(running.returncode, 0, running)
        self.assertEqual(running.stdout, f"dashboard process is running (PID {os.getpid()})\n")


if __name__ == "__main__":
    unittest.main()
