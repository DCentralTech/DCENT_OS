#!/usr/bin/env python3
"""Whole S82 status scripts with private path operands and closed fake commands.

These fixtures deliberately bypass helper sourcing, installed config/identity,
proc/sys/device trees and all real PID probes. They qualify status dispatch,
output and exit codes only, not hardware, startup, process identity or readiness.
No service functions are extracted and no production test switch is enabled.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
# Fixed operand prefixes, applied simultaneously, including in unselected bodies.
# /dev/null becomes an ordinary private sink; no real device path is opened.
PATH_PREFIXES = (
    '/usr/libexec/dcentos', '/usr/local/bin/dcentrald', '/usr/bin/bosminer',
    '/var/run', '/data', '/etc', '/proc', '/sys', '/dev', '/tmp', '/run',
)


def executable(path, source):
    path.write_text('#!/bin/sh\n' + source, encoding='utf-8')
    path.chmod(0o755)


def private_source(source, job):
    """Replace fixed operands only; verify the complete reverse byte mapping."""
    mappings = []
    result = source
    for index, original in enumerate(PATH_PREFIXES):
        token = '__DCENT_STATUS_PATH_%02d__' % index
        assert token not in source
        replacement = str(job / ('fs%02d' % index))
        assert replacement not in source
        mappings.append((original, token, replacement))
        result = result.replace(original, token)
    for _, token, replacement in mappings:
        result = result.replace(token, replacement)
    reversed_source = result
    for original, _, replacement in mappings:
        reversed_source = reversed_source.replace(replacement, original)
    assert reversed_source == source
    return result, {original: Path(replacement) for original, _, replacement in mappings}


class S82SiblingStatusTests(unittest.TestCase):
    def check_status(self, relative, beaglebone, probe_result):
        source = (PROJECT / relative).read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory(prefix='dcent-s82-status-') as temporary:
            job = Path(temporary)
            commands = job / 'bin'
            commands.mkdir()
            calls = job / 'calls'
            remapped, paths = private_source(source, job)
            # Only PIDFILE and redirection sink exist. Every helper, installed
            # identity, configuration, /data environment and hardware path is absent.
            paths['/var/run'].mkdir()
            pidfile = paths['/var/run'] / 'dcentrald.pid'
            pidfile.write_text('424242\n', encoding='utf-8')
            paths['/dev'].mkdir()
            sink = paths['/dev'] / 'null'
            sink.write_bytes(b'')
            for prefix, path in paths.items():
                if prefix not in ('/var/run', '/dev'):
                    self.assertFalse(path.exists(), str(path))
            script = job / 'S82dcentrald'
            script.write_text(remapped, encoding='utf-8')
            executable(commands / 'pidof', """line=pidof
for arg do line="$line|$arg"; done
printf '%s\n' "$line" >> "$FIXTURE_CALLS"
[ "$#" = 1 ] && [ "$1" = dcentrald ] || exit 99
[ "$FIXTURE_PROBE_RESULT" != 0 ] || printf '424242\n'
exit "$FIXTURE_PROBE_RESULT"
""")
            # Non-signalling authored query only. It never executes a real SSD.
            executable(commands / 'start-stop-daemon', """line=start-stop-daemon
for arg do line="$line|$arg"; done
printf '%s\n' "$line" >> "$FIXTURE_CALLS"
[ "$#" = 5 ] && [ "$1" = -K ] && [ "$2" = -p ] \\
    && [ "$3" = "$FIXTURE_PIDFILE" ] && [ "$4" = -t ] && [ "$5" = -q ] || exit 99
exit "$FIXTURE_PROBE_RESULT"
""")
            executable(commands / 'cat', """line=cat
for arg do line="$line|$arg"; done
printf '%s\n' "$line" >> "$FIXTURE_CALLS"
[ "$#" = 1 ] && [ "$1" = "$FIXTURE_PIDFILE" ] || exit 99
printf '424242\n'
""")
            for name in ('dcentrald', 'bosminer', 'pkill', 'killall', 'sleep',
                         'awk', 'date', 'python3', 'sync', 'reboot', 'rm', 'mv',
                         'mkdir', 'chmod', 'chown', 'grep', 'stat', 'readlink',
                         'devmem', 'i2cset', 'i2cget', 'fw_setenv', 'fw_printenv'):
                executable(commands / name, """printf 'FORBIDDEN|%s|%s\n' "$0" "$*" >> "$FIXTURE_CALLS"
exit 97
""")
            environment = {'PATH': str(commands), 'LC_ALL': 'C',
                           'HOME': str(job), 'TMPDIR': str(job),
                           'FIXTURE_CALLS': str(calls),
                           'FIXTURE_PIDFILE': str(pidfile),
                           'FIXTURE_PROBE_RESULT': str(probe_result)}
            result = subprocess.run(['/bin/sh', str(script), 'status'], cwd=job,
                                    env=environment, capture_output=True, text=True,
                                    timeout=3, check=False)
            observed = calls.read_text(encoding='utf-8').splitlines() if calls.exists() else []
            self.assertEqual(result.stderr, '')
            self.assertEqual(sink.read_bytes(), b'424242\n' if beaglebone and probe_result == 0 else b'')
            expected_rc = 0 if probe_result == 0 else 3
            self.assertEqual(result.returncode, expected_rc, (result.stdout, observed))
            if beaglebone:
                output = ('dcentrald: running (PID 424242, REST/WebSocket :8080)\n'
                          if probe_result == 0 else 'dcentrald: stopped\n')
                expected = ['pidof|dcentrald'] * (2 if probe_result == 0 else 1)
            else:
                output = ('dcentrald is running (PID 424242)\n'
                          if probe_result == 0 else 'dcentrald is not running\n')
                expected = ['start-stop-daemon|-K|-p|%s|-t|-q' % pidfile]
                if probe_result == 0:
                    expected.append('cat|%s' % pidfile)
            self.assertEqual(result.stdout, output)
            self.assertEqual(observed, expected)
            self.assertEqual(pidfile.read_text(encoding='utf-8'), '424242\n')
            for prefix, path in paths.items():
                if prefix not in ('/var/run', '/dev'):
                    self.assertFalse(path.exists(), str(path))

    def test_bb_s19jpro_running(self):
        self.check_status('br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', True, 0)

    def test_bb_s19jpro_stopped(self):
        self.check_status('br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', True, 1)

    def test_bb_s19jpro_query_error(self):
        self.check_status('br2_external_dcentos/board/beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', True, 127)

    def test_am2_s17plus_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_s17plus_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_s17plus_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_am2_s17pro_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_s17pro_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_s17pro_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s17pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_am2_s19jpro_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_s19jpro_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_s19jpro_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_am2_s19pro_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_s19pro_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_s19pro_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-s19pro/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_am2_t17_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_t17_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_t17_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_am2_t17plus_running(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_am2_t17plus_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_am2_t17plus_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/am2-t17plus/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)

    def test_zynq_generic_running(self):
        self.check_status('br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S82dcentrald', False, 0)

    def test_zynq_generic_stopped(self):
        self.check_status('br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S82dcentrald', False, 1)

    def test_zynq_generic_query_error(self):
        self.check_status('br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S82dcentrald', False, 127)


if __name__ == '__main__':
    unittest.main()
