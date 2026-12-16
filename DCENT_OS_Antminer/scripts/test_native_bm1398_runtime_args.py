#!/usr/bin/env python3
"""Exercise actual rendered supervisor arguments without running any daemon."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from native_zynq_sd import assets, current_release

ROOT = Path(__file__).resolve().parents[3]


class NativeBm1398RuntimeArguments(unittest.TestCase):
    def observe(self, target, token="", work=""):
        rendered = current_release.source_assets(ROOT, target)["etc/init.d/S82dcentrald"].content.decode()
        start = rendered.index('        set -- "$DAEMON" --config "$CONFIG"\n')
        end = rendered.index('        SUPERVISOR_PID=$!', start)
        with tempfile.TemporaryDirectory(prefix="dcent-native-argv-") as directory:
            path = Path(directory)
            capture = path / "argv.nul"
            helper = path / "fake-session-latch"
            helper.write_text("#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$CAPTURE\"\n")
            helper.chmod(0o755)
            script = path / "supervisor-fragment.sh"
            script.write_text("#!/bin/sh\nset -eu\n" + rendered[start:end] + "\nwait\n")
            env = {**os.environ, "DAEMON": str(path / "daemon with space"),
                   "CONFIG": str(path / "config with space.toml"),
                   "SESSION_LATCH_HELPER": str(helper), "SESSION_TOKEN": "bounded-test-session",
                   "FIRSTLIGHT_CENSUS_TOKEN": token, "FIRSTLIGHT_WORK_SECONDS": work,
                   "SCRIPT": str(path / "S82"), "LOGFILE": str(path / "log"),
                   "CHILD_PIDFILE": str(path / "child"), "EXPECTFILE": str(path / "expect"),
                   "PIDFILE": str(path / "pid"), "CAPTURE": str(capture)}
            result = subprocess.run(["/bin/sh", str(script)], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            parts = capture.read_bytes().split(b"\0")
            self.assertEqual(parts[-1], b"")
            argv = [part.decode() for part in parts[:-1]]
            return argv[0], argv[6:], [env["DAEMON"], "--config", env["CONFIG"]]

    def test_bm1398_ordinary_start_chooses_its_native_serial_executor(self):
        for target in current_release.BM1398_DEFAULTS:
            with self.subTest(target=target):
                mode, argv, prefix = self.observe(target)
                self.assertEqual(mode, "supervise")
                self.assertEqual(argv, prefix + ["--serial-mining"])

    def test_firstlight_retains_exclusive_route_selection(self):
        for target in current_release.BM1398_DEFAULTS:
            for work in ("", "12"):
                with self.subTest(target=target, work=work):
                    mode, argv, prefix = self.observe(target, "census-token", work)
                    if work:
                        self.assertEqual(mode, "supervise-firstlight-work")
                        self.assertEqual(argv, prefix + ["--firstlight-work", "census-token", "--firstlight-seconds", work])
                    else:
                        self.assertEqual(mode, "supervise-census")
                        self.assertEqual(argv, prefix + ["--firstlight-census", "census-token"])
                    self.assertNotIn("--serial-mining", argv)

    def test_other_native_profiles_keep_their_existing_supervisor(self):
        for target in current_release.TARGETS - current_release.BM1398_DEFAULTS.keys():
            with self.subTest(target=target):
                actual = current_release.source_assets(ROOT, target)["etc/init.d/S82dcentrald"]
                expected = (assets._render_supervisor(ROOT) if target in current_release.S19J_TARGETS
                            else assets.source_assets(ROOT, target)["etc/init.d/S82dcentrald"])
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
