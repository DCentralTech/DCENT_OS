#!/usr/bin/env python3
"""Full AML status script with closed fake commands; no daemon or hardware.

Only literal `status` is selected. Top level assigns constants and checks
config-file existence with shell builtins; hardware helpers are definitions
and unselected start/stop/restart/safety branches. No function is copied out.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
SERVICE = PROJECT / 'br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S82dcentrald'


class AmlogicServiceStatusTests(unittest.TestCase):
    def run_status(self, pidof_result):
        with tempfile.TemporaryDirectory(prefix='dcent-aml-status-') as temporary:
            job = Path(temporary)
            commands = job / 'bin'
            commands.mkdir()
            calls = job / 'calls'
            # Run the complete reviewed script, byte-for-byte, with no source
            # function extraction, lifecycle-option changes or product test gate.
            script = job / 'S82dcentrald'
            script.write_bytes(SERVICE.read_bytes())
            pidof = commands / 'pidof'
            pidof.write_text('''#!/bin/sh
printf 'pidof|%s\\n' "$*" >> "$FIXTURE_CALLS"
[ "$#" = 1 ] && [ "$1" = dcentrald ] || exit 99
if [ "$FIXTURE_PIDOF_RESULT" = 0 ]; then
    printf '424242\\n'
fi
exit "$FIXTURE_PIDOF_RESULT"
''', encoding='utf-8')
            pidof.chmod(0o755)
            # Closed PATH has no real pidof or lifecycle utilities. These
            # negative spies fail and leave evidence if unexpectedly reached.
            for name in ('start-stop-daemon', 'pkill', 'sleep', 'cat', 'awk',
                         'date', 'python3', 'sync', 'reboot', 'rm', 'mkdir', 'chmod'):
                command = commands / name
                command.write_text('''#!/bin/sh
printf 'FORBIDDEN|%s|%s\\n' "$0" "$*" >> "$FIXTURE_CALLS"
exit 97
''', encoding='utf-8')
                command.chmod(0o755)
            environment = {'PATH': str(commands), 'LC_ALL': 'C',
                           'HOME': str(job), 'TMPDIR': str(job),
                           'FIXTURE_CALLS': str(calls),
                           'FIXTURE_PIDOF_RESULT': str(pidof_result)}
            result = subprocess.run(['/bin/sh', str(script), 'status'], cwd=job,
                                    env=environment, capture_output=True, text=True,
                                    timeout=3, check=False)
            observed = calls.read_text(encoding='utf-8').splitlines() if calls.exists() else []
            self.assertFalse(any(line.startswith('FORBIDDEN|') for line in observed), observed)
            self.assertEqual(result.stderr, '')
            return result, observed

    def test_running_status_retains_zero_and_existing_output(self):
        result, calls = self.run_status(0)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout,
                         'dcentrald: running (PID 424242, REST/WebSocket :8080)\n')
        self.assertEqual(calls, ['pidof|dcentrald', 'pidof|dcentrald'])

    def test_stopped_status_returns_three(self):
        result, calls = self.run_status(1)
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertEqual(result.stdout, 'dcentrald: stopped\n')
        self.assertEqual(calls, ['pidof|dcentrald'])

    def test_failed_process_query_cannot_report_success(self):
        result, calls = self.run_status(127)
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertEqual(result.stdout, 'dcentrald: stopped\n')
        self.assertEqual(calls, ['pidof|dcentrald'])


if __name__ == '__main__':
    unittest.main()
