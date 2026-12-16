#!/usr/bin/env python3
"""Execute the first-party CV diagnostic against inert sysfs snapshots."""

import io
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

import compose_cv1835_bootstrap as cv

SCRIPT = (Path(__file__).parent / "cv1835_bootstrap" / "diagnostic-runtime"
          / "bin" / "dcent-cv-watchdog-status")


class WatchdogDiagnosticsTest(unittest.TestCase):
    def test_actual_runtime_archive_contains_executable_diagnostic_owner(self):
        raw, records = cv.payload_archive(SCRIPT.parent.parent)
        record = next(row for row in records if row["path"] == "bin/dcent-cv-watchdog-status")
        self.assertEqual(record["mode"], 0o755)
        self.assertEqual(record["sha256"], cv.digest(SCRIPT.read_bytes()))
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            member = archive.getmember("bin/dcent-cv-watchdog-status")
            self.assertEqual(member.mode, 0o755)
            self.assertEqual(archive.extractfile(member).read(), SCRIPT.read_bytes())
            diagnostics = archive.extractfile("bin/dcent-cv-diagnostics").read()
            self.assertIn(b"/run/dcentos/runtime/bin/dcent-cv-watchdog-status", diagnostics)

    def test_absent_sysfs_does_not_infer_absent_hardware(self):
        with tempfile.TemporaryDirectory() as root:
            run = subprocess.run(["sh", str(SCRIPT), root], capture_output=True,
                                 text=True, timeout=10, check=True)
        self.assertIn("watchdog_class_nodes=unavailable", run.stdout)
        self.assertIn("character device not opened", run.stdout)
        self.assertIn("do not prove an armed owner", run.stdout)
        self.assertEqual(run.stderr, "")

    def test_legacy_misc_driver_and_nowayout_are_reported_verbatim(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            node = root / "class/misc/watchdog"
            (node / "device").mkdir(parents=True)
            (node / "dev").write_text("10:130\n")
            (node / "device/uevent").write_text("DRIVER=dw_wdt\n")
            parameter = root / "module/cv183x_wdt/parameters/nowayout"
            parameter.parent.mkdir(parents=True)
            parameter.write_text("Y\n")
            run = subprocess.run(["sh", str(SCRIPT), str(root)], capture_output=True,
                                 text=True, timeout=10, check=True)
        self.assertIn("[class/misc/watchdog]", run.stdout)
        self.assertIn("dev=10:130", run.stdout)
        self.assertIn("DRIVER=dw_wdt", run.stdout)
        self.assertIn("[module/cv183x_wdt/parameters/nowayout]\nY", run.stdout)
        self.assertNotIn("watchdog_class_nodes=unavailable", run.stdout)

    def test_modern_class_values_remain_observations(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            for number, state in [(0, "active"), (1, "inactive")]:
                node = root / f"class/watchdog/watchdog{number}"
                node.mkdir(parents=True)
                for field, value in [("state", state), ("timeout", "32"),
                                     ("identity", "Synopsys DesignWare Watchdog")]:
                    (node / field).write_text(value + "\n")
            before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            run = subprocess.run(["sh", str(SCRIPT), str(root)], capture_output=True,
                                 text=True, timeout=10, check=True)
            self.assertEqual(before, {p: p.read_bytes() for p in before})
        self.assertIn("[class/watchdog/watchdog0]", run.stdout)
        self.assertIn("[class/watchdog/watchdog1]", run.stdout)
        self.assertIn("state=active", run.stdout)
        self.assertIn("state=inactive", run.stdout)
        self.assertIn("timeout=32", run.stdout)
        self.assertIn("do not prove an armed owner", run.stdout)


if __name__ == "__main__":
    unittest.main()
