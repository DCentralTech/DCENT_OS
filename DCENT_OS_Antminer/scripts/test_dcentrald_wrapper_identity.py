#!/usr/bin/env python3
"""Actual owned-process controls for the managed-stop wrapper predicate."""

import ctypes
import os
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

HELPER = (
    Path(__file__).resolve().parents[1]
    / 'br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos'
    / 'dcentrald-process-identity.sh'
)


class WrapperIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='dcent-wrapper-state-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.pidfile = self.root / 'wrapper.pid'
        self.child = os.fork()
        if self.child == 0:
            # Parent deliberately retains wait ownership through the zombie check.
            ctypes.CDLL(None).prctl(15, b'wrapper ) Z q', 0, 0, 0)
            while True:
                signal.pause()
        self.addCleanup(self.reap_child)
        self.pidfile.write_text(str(self.child) + '\n')
        deadline = time.monotonic() + 3
        while Path(f'/proc/{self.child}/comm').read_text().rstrip('\n') != 'wrapper ) Z q':
            self.assertLess(time.monotonic(), deadline, 'owned child naming deadline')
            time.sleep(0.01)

    def reap_child(self):
        if self.child is None:
            return
        try:
            os.kill(self.child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        waited, _ = os.waitpid(self.child, 0)
        self.assertEqual(waited, self.child)
        self.assertFalse(Path(f'/proc/{self.child}').exists())
        self.child = None

    def state(self):
        return Path(f'/proc/{self.child}/stat').read_text().rsplit(') ', 1)[1].split()[0]

    def query(self, *, prefix=''):
        return subprocess.run(
            ['/bin/sh', '-c', prefix + '. "$1"; dcent_wrapper_may_execute "$2"',
             'probe', str(HELPER), str(self.pidfile)],
            capture_output=True, timeout=3, check=False,
        ).returncode

    def test_live_then_same_unreaped_zombie(self):
        self.assertEqual(self.query(), 0)
        os.kill(self.child, signal.SIGKILL)
        deadline = time.monotonic() + 3
        while self.state() != 'Z':
            self.assertLess(time.monotonic(), deadline, 'owned zombie deadline')
            time.sleep(0.01)
        os.kill(self.child, 0)  # Actual kill-0 still succeeds; it cannot prove execution.
        self.assertEqual(self.query(), 1)

    def test_missing_and_malformed_identity(self):
        self.pidfile.unlink()
        self.assertEqual(self.query(), 1)
        for invalid in ['', 'not-a-pid\n', f'{self.child} trailing\n']:
            self.pidfile.write_text(invalid)
            self.assertEqual(self.query(), 0, 'unverifiable record stays conservative')

    def test_reaped_owned_pid_is_absent(self):
        self.reap_child()
        self.assertEqual(self.query(), 1)

    def test_unreadable_proc_does_not_admit_live_wrapper(self):
        # Fail only the production stat read, preserving the actual pidfile read.
        self.assertEqual(self.query(prefix='cat() { case "$1" in /proc/*/stat) return 1;; *) /bin/cat "$@";; esac; }; '), 0)


if __name__ == '__main__':
    unittest.main()
