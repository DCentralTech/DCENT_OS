#!/usr/bin/env python3
"""Exercise startup waits using private GPIO files and real harmless processes."""
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
BOARD = PROJECT / "br2_external_dcentos/board"
SERVICE = BOARD / "amlogic/rootfs-overlay/etc/init.d/S82dcentrald"
EARLY = BOARD / "zynq/rootfs-overlay/etc/dcentos-early-init.sh"
# Only definitions and constant assignments; none of the lifecycle cases run.
DEFINITIONS = SERVICE.read_text().split('\ncase "$1" in')[0]


class SupervisedStartupTests(unittest.TestCase):
    def run_wait(self, *, record_kind="valid", delayed=False, alive=True,
                 fractional_supported=True):
        with tempfile.TemporaryDirectory(prefix="dcent-startup-") as directory:
            job = Path(directory)
            daemon = job / "dcentrald"
            shutil.copyfile(shutil.which("sleep"), daemon)
            daemon.chmod(0o755)
            child = subprocess.Popen([str(daemon), "30"])
            writer = None
            try:
                stat = Path(f"/proc/{child.pid}/stat").read_text().split()
                ticks = stat[21]
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                token = "fixture-session"
                records = {
                    "valid": f"{child.pid} {ticks} {token} {boot}\n",
                    "other-session": f"{child.pid} {ticks} stale {boot}\n",
                    "other-boot": f"{child.pid} {ticks} {token} stale\n",
                    "other-start": f"{child.pid} {int(ticks) + 1} {token} {boot}\n",
                    "malformed": f"{child.pid} {ticks} {token} {boot} extra\n",
                    "missing": None,
                }
                record = job / "child.pid"
                value = records[record_kind]
                if value is not None:
                    if delayed:
                        writer = threading.Timer(0.15, record.write_text, args=(value,))
                        writer.start()
                    else:
                        record.write_text(value)
                if not alive:
                    child.terminate()
                    child.wait(timeout=3)
                bindir = job / "bin"
                bindir.mkdir()
                calls = job / "calls"
                sleeper = bindir / "sleep"
                # Time only the delayed publication case. Other negative
                # cases consume the finite retry budget without a 3s delay.
                sleeper.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "$*" >> "$WAIT_CALLS"\n'
                    + ('' if fractional_supported else '[ "$1" != 0.1 ] || exit 1\n')
                    + ('exec /bin/sleep "$@"\n' if delayed else 'exit 0\n')
                )
                sleeper.chmod(0o755)
                script = DEFINITIONS + "\n" + "\n".join([
                    "DAEMON=" + shlex.quote(str(daemon)),
                    "CHILD_PIDFILE=" + shlex.quote(str(record)),
                    "SESSION_TOKEN=" + shlex.quote(token),
                    "wait_for_supervised_child || exit 42",
                    'printf "STARTED=%s\\n" "$STARTED_CHILD_PID"',
                ])
                result = subprocess.run(
                    ["/bin/sh"], check=False, input=script, text=True, capture_output=True,
                    env={**os.environ, "PATH": str(bindir) + ":/usr/bin:/bin",
                         "WAIT_CALLS": str(calls)}, timeout=5,
                )
                sleeps = calls.read_text().splitlines() if calls.exists() else []
                return result, sleeps, child.pid
            finally:
                if writer is not None:
                    writer.join()
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=3)

    def test_exact_live_child_returns_without_a_blind_wait(self):
        result, sleeps, pid = self.run_wait()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"STARTED={pid}\n")
        self.assertEqual(sleeps, [])

    def test_delayed_supervisor_publication_is_retried(self):
        result, sleeps, pid = self.run_wait(delayed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"STARTED={pid}", result.stdout)
        self.assertGreaterEqual(len(sleeps), 1)
        self.assertLess(len(sleeps), 29)
        self.assertEqual(set(sleeps), {"0.1"})

    def test_stale_missing_and_malformed_records_exhaust_a_finite_budget(self):
        for record in ("other-session", "other-boot", "other-start", "malformed", "missing"):
            with self.subTest(record=record):
                result, sleeps, _ = self.run_wait(record_kind=record)
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertEqual(sleeps, ["0.1"] * 29)

    def test_dead_child_cannot_report_running(self):
        result, sleeps, _ = self.run_wait(alive=False)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(len(sleeps), 29)

    def test_integer_only_sleep_keeps_a_real_retry_delay(self):
        result, sleeps, _ = self.run_wait(record_kind="missing", fractional_supported=False)
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(sleeps, ["0.1", "1"] * 29)

    def test_different_executable_cannot_satisfy_child_identity(self):
        # An exact PID and start time alone are insufficient. The executable
        # retained by /proc must match the image daemon as well.
        source = DEFINITIONS + '''
DAEMON=/not/the/fixture/daemon
child_identity_is_live "$$" "$(awk '{print $22}' /proc/$$/stat)"
'''
        result = subprocess.run(["/bin/sh"], check=False, input=source, text=True,
                                capture_output=True, timeout=3)
        self.assertNotEqual(result.returncode, 0)


class S9ResetHoldTests(unittest.TestCase):
    def test_boot_continues_with_all_resets_asserted(self):
        source = EARLY.read_text()
        section = source.split("    # am1-s9: S9-specific FPGA GPIO\n", 1)[1]
        section = section.split("\nfi\n\n# --- I2C controller", 1)[0]
        with tempfile.TemporaryDirectory(prefix="dcent-reset-hold-") as directory:
            job = Path(directory)
            gpio = job / "gpio"
            gpio.mkdir()
            for number in (902, 903, 904, 893, 894, 895):
                (gpio / f"gpio{number}").mkdir()
            calls = job / "calls"
            for name in ("devmem", "sleep"):
                command = job / name
                command.write_text(f'#!/bin/sh\nprintf "{name}|%s\\n" "$*" >> "$RESET_CALLS"\n')
                command.chmod(0o755)
            result = subprocess.run(
                ["/bin/sh"], check=False, input=section.replace("/sys/class/gpio", str(gpio)),
                text=True, capture_output=True,
                env={"PATH": str(job), "RESET_CALLS": str(calls)}, timeout=3,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for number in (893, 894, 895):
                self.assertEqual((gpio / f"gpio{number}/value").read_text(), "0\n")
            self.assertEqual(calls.read_text().splitlines(), [
                "devmem|0x41210000 32 0x00000E01", "devmem|0x41210000 32 0x00000001",
            ])
            self.assertIn("Hash boards held in RESET", result.stdout)


if __name__ == "__main__":
    unittest.main()
