#!/usr/bin/env python3
"""Ordinary-file fixtures for AML S99 WAL replay and command-status propagation."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
S99 = ROOT / 'br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S99upgrade'
POLICY_HELPER = ROOT / 'br2_external_dcentos/board/amlogic/rootfs-overlay/usr/libexec/dcentos/mutation-policy.sh'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')


class ReplayStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid() != 0:
            raise RuntimeError('Run inside the Root/UID0 fixture namespace for the real mutation-policy ownership gate')
        if not S99.is_file() or not POLICY_HELPER.is_file():
            raise RuntimeError('Exact S99 Source and production mutation-policy helper are required')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='aml-wal-replay-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.data, self.shim = self.work / 'data', self.work / 'shim'
        self.data.mkdir()
        self.shim.mkdir()
        self.pending = self.data / '.firstboot-pending'
        self.events = self.work / 'events'
        self.environment = self.work / 'env.state'
        self.flag = self.work / 'mtd5.ordinary-file'
        self.policy = self.work / 'mutation_policy'
        self.events.write_text('')
        self.policy.write_text('ota-storage\n')
        self.policy.chmod(0o600)
        self.stub('fw_printenv', '''
printf 'fw_printenv\\n' >> "$S99_TEST_EVENTS"
count=0
[ ! -f "$S99_TEST_PRINTENV_COUNT" ] || count=$(cat "$S99_TEST_PRINTENV_COUNT")
count=$((count + 1))
printf '%s\\n' "$count" > "$S99_TEST_PRINTENV_COUNT"
case "$S99_TEST_PRINTENV_FAULT:$count" in
    precheck-valid-error:1|readback-valid-error:2) printf 'firstboot=0\\n'; exit 74 ;;
    missing-precheck:1) exit 1 ;;
esac
printf 'firstboot=%s\\n' "$(cat "$S99_TEST_ENV_STATE")"
''')
        self.stub('fw_setenv', '''
printf 'fw_setenv:%s\\n' "$*" >> "$S99_TEST_EVENTS"
[ "$#" -eq 2 ] && [ "$1" = firstboot ] && [ "$2" = 0 ] || exit 78
case "$S99_TEST_ENV_FAULT" in
    write-fail) exit 73 ;;
    readback-fail) exit 0 ;;
    healthy) printf '0\\n' > "$S99_TEST_ENV_STATE" ;;
    *) exit 78 ;;
esac
''')
        self.stub('nanddump', '''
printf 'nanddump\\n' >> "$S99_TEST_EVENTS"
start=0
length=1
while [ "$#" -gt 0 ]; do
    case "$1" in
        -s) start=$2; shift 2 ;;
        -l) length=$2; shift 2 ;;
        --bb=*|--omitoob) shift ;;
        *) shift ;;
    esac
done
dd if="$S99_TEST_FLAG_STATE" bs=1 skip="$((start))" count="$length" 2>/dev/null
''')
        self.stub('sync', '''
printf 'sync\\n' >> "$S99_TEST_EVENTS"
if [ "$S99_TEST_CLEANUP_FAULT" = sync-fail ] && [ -f "$S99_TEST_CLEAR_STAGE" ]; then exit 76; fi
exit 0
''')
        self.stub('rm', '''
if [ "$#" -eq 2 ] && [ "$1" = -f ] && [ "$2" = "$S99_TEST_PENDING" ]; then
    printf 'pending-rm\\n' >> "$S99_TEST_EVENTS"
    [ "$S99_TEST_CLEANUP_FAULT" != rm-fail ] || exit 75
    /bin/rm "$@"
    [ "$S99_TEST_CLEANUP_FAULT" != rm-mutating-fail ] || exit 75
    printf 'removed\\n' > "$S99_TEST_CLEAR_STAGE"
    exit 0
fi
exec /bin/rm "$@"
''')
        # These operations must never run in any selected replay fixture.
        for command in ('flash_erase', 'nandwrite', 'pidof', 'wget', 'ip', 'netstat', 'sleep'):
            self.stub(command, 'printf "UNEXPECTED:%s\\n" "${0##*/}" >> "$S99_TEST_EVENTS"\nexit 79\n')

    def stub(self, name, body):
        path = self.shim / name
        path.write_text('#!/bin/sh\nset -eu\n' + body)
        path.chmod(0o755)

    def healthy_firstboot(self):
        alive = subprocess.Popen(['/bin/sleep', '300'], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if alive.poll() is None:
                alive.terminate()
            alive.wait(timeout=5)
        self.addCleanup(stop)
        self.stub('ip', "printf '    inet 192.0.2.10/24 scope global eth0\\n'\n")
        self.stub('netstat', "printf 'tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN\\n'\n")
        self.stub('pidof', "printf '%s\\n' " + str(alive.pid) + "\n")
        self.stub('wget', '''
case "$*" in *api/system/health*) printf '%s' '{"daemon":{"uptime_s":42}}' ;; esac
exit 0
''')
        self.stub('sleep', 'exit 0\n')
        (self.work / 'erased').write_bytes(b'\xff' * 131072)
        self.stub('flash_erase', '''
printf 'flash_erase\\n' >> "$S99_TEST_EVENTS"
[ "$#" -eq 3 ] && [ "$1" = "$S99_TEST_FLAG_STATE" ] && [ "$2" = 0x00000000 ] && [ "$3" = 1 ] || exit 78
cp "$S99_TEST_ERASED" "$S99_TEST_FLAG_STATE"
''')
        self.stub('nandwrite', '''
printf 'nandwrite\\n' >> "$S99_TEST_EVENTS"
[ "$#" -eq 5 ] && [ "$1" = -p ] && [ "$2" = -s ] && [ "$3" = 0x00000000 ] && [ "$4" = "$S99_TEST_FLAG_STATE" ] || exit 78
cp "$5" "$S99_TEST_FLAG_STATE"
''')

    def run_start(self, *, fault='write-fail', pending=True, firstboot='1', flag=3, s21=False,
                  printenv_fault='none', cleanup_fault='none', postcommit=False, retained=False):
        if postcommit:
            self.assertFalse(pending)
            self.assertEqual(flag, 2)
            self.assertTrue(s21)
            self.healthy_firstboot()
        self.environment.write_text(firstboot + '\n')
        self.flag.write_bytes(bytes([flag]) + b'\x5a' * 131071)
        original_flag = self.flag.read_bytes()
        original_flag_sha = hashlib.sha256(original_flag).hexdigest()
        if pending:
            self.pending.write_bytes(b'pending-companion-intent\n')
            self.pending.chmod(0o600)
            original_pending = self.pending.read_bytes()
            pending_stat = self.pending.stat()
        else:
            original_pending = pending_stat = None
        self.retained_rows = {}
        if retained:
            self.assertEqual(flag, 3)
            transaction = self.data / '.s99-recovery-flag.fixture'
            transaction.mkdir(mode=0o700)
            before = b'\x02' + original_flag[1:]
            for name, body in (('eraseblock.before.bin', before), ('eraseblock.before-duplicate.bin', before),
                               ('eraseblock.expected.bin', original_flag), ('eraseblock.readback.bin', original_flag)):
                path = transaction / name
                path.write_bytes(body)
                self.retained_rows[path] = (body, path.stat())
        platform, target = (('am3-aml-s21', 'am3-s21') if s21 else ('am3-aml-s19k', 'am3-s19k'))
        platform_file, target_file = self.work / 'platform', self.work / 'board_target'
        platform_file.write_text(platform + '\n')
        target_file.write_text(target + '\n')
        env = dict(os.environ)
        env.update(PATH=str(self.shim) + ':/usr/bin:/bin',
                   S99_TEST_EVENTS=str(self.events), S99_TEST_ENV_STATE=str(self.environment),
                   S99_TEST_ENV_FAULT=fault, S99_TEST_FLAG_STATE=str(self.flag),
                   S99_TEST_PRINTENV_FAULT=printenv_fault, S99_TEST_PRINTENV_COUNT=str(self.work / 'printenv.count'),
                   S99_TEST_CLEANUP_FAULT=cleanup_fault, S99_TEST_PENDING=str(self.pending),
                   S99_TEST_CLEAR_STAGE=str(self.work / 'clear.stage'), S99_TEST_ERASED=str(self.work / 'erased'),
                   DCENTOS_SYSTEM_MTD=str(self.flag), DCENTOS_LOCAL_RECOVERY_FLAGS_OFFSET='0x00000000',
                   DCENTOS_FIRSTBOOT_PENDING_FILE=str(self.pending), DCENTOS_RECOVERY_STAGING_ROOT=str(self.data),
                   DCENTOS_PLATFORM_FILE=str(platform_file), DCENTOS_BOARD_TARGET_FILE=str(target_file),
                   DCENTOS_MUTATION_POLICY_FILE=str(self.policy), DCENTOS_MUTATION_POLICY_HELPER=str(POLICY_HELPER),
                   DCENTOS_BOOT_SUCCESS_WINDOW_S='1')
        process = subprocess.run(['/bin/sh', str(S99), 'start'], env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=False)
        expected_flag = b'\x03' + original_flag[1:] if postcommit else original_flag
        self.assertEqual(self.flag.read_bytes(), expected_flag, process.stdout)
        self.assertEqual(hashlib.sha256(self.flag.read_bytes()).hexdigest(),
                         hashlib.sha256(expected_flag).hexdigest() if postcommit else original_flag_sha)
        events = self.events.read_text().splitlines()
        self.assertFalse(any(event.startswith('UNEXPECTED:') for event in events), (events, process.stdout))
        return process, events, original_pending, pending_stat

    def assert_failed_intent_preserved(self, result):
        process, events, original, before = result
        self.assertEqual(process.returncode, 1, (process.stdout, process.stderr, events))
        self.assertIn(b'WAL replay failed; will retry on next boot', process.stdout)
        self.assertNotIn(b'WAL replay succeeded', process.stdout)
        self.assertNotIn('nanddump', events, 'No flag read or later first-boot branch may mask replay failure')
        self.assertEqual(events.count('fw_setenv:firstboot 0'), 1)
        self.assertEqual(self.pending.read_bytes(), original)
        after = self.pending.stat()
        self.assertTrue(all(getattr(after, key) == getattr(before, key) for key in FIELDS))
        self.assertEqual(self.environment.read_text(), '1\n')

    def test_failed_companion_replay_returns_failure_and_preserves_pending_intent(self):
        self.assert_failed_intent_preserved(self.run_start())

    def test_env_readback_failure_is_not_hidden_by_already_committed_flag(self):
        self.assert_failed_intent_preserved(self.run_start(fault='readback-fail'))

    def test_failed_replay_stops_before_firstboot_health_or_nand_branch(self):
        self.assert_failed_intent_preserved(self.run_start(flag=2, s21=True))

    def test_healthy_replay_clears_intent_and_preserves_committed_flag(self):
        process, events, _, _ = self.run_start(fault='healthy')
        self.assertEqual(process.returncode, 0, (process.stdout, process.stderr))
        self.assertIn(b'WAL replay succeeded', process.stdout)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.environment.read_text(), '0\n')
        self.assertEqual(events.count('fw_setenv:firstboot 0'), 1)
        self.assertEqual(events.count('nanddump'), 1)
        self.assertLess(events.index('fw_setenv:firstboot 0'), events.index('nanddump'))

    def test_no_pending_intent_keeps_normal_committed_boot_unchanged(self):
        process, events, _, _ = self.run_start(pending=False)
        self.assertEqual(process.returncode, 0, (process.stdout, process.stderr))
        self.assertEqual(events, ['nanddump'])
        self.assertEqual(self.environment.read_text(), '1\n')
        self.assertFalse(self.pending.exists())

    def test_already_cleared_env_replay_is_idempotent_without_another_write(self):
        process, events, _, _ = self.run_start(firstboot='0')
        self.assertEqual(process.returncode, 0, (process.stdout, process.stderr))
        self.assertIn(b'firstboot already 0', process.stdout)
        self.assertFalse(any(event.startswith('fw_setenv:') for event in events))
        self.assertEqual(events.count('nanddump'), 1)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.environment.read_text(), '0\n')


    def assert_cleanup_failure(self, result, *, removed, retained=False):
        process, events, original, before = result
        self.assertEqual(process.returncode, 1, (process.stdout, process.stderr, events))
        self.assertNotIn(b'WAL replay succeeded', process.stdout)
        self.assertIn(b'WAL removed visibly' if removed else b'WAL removal failed', process.stdout)
        self.assertEqual(self.environment.read_text(), '0\n')
        self.assertEqual(events.count('pending-rm'), 1)
        self.assertEqual(events.count('nanddump'), 2 if retained else 0)
        if removed:
            self.assertFalse(self.pending.exists())
        else:
            self.assertEqual(self.pending.read_bytes(), original)
            after = self.pending.stat()
            self.assertTrue(all(getattr(after, key) == getattr(before, key) for key in FIELDS))
        return process, events

    def test_nonzero_precheck_with_zero_output_does_not_skip_failed_setter(self):
        process, events, original, before = self.run_start(firstboot='0', printenv_fault='precheck-valid-error')
        self.assertEqual(process.returncode, 1, (process.stdout, process.stderr, events))
        self.assertEqual(events, ['fw_printenv', 'fw_setenv:firstboot 0'])
        self.assertNotIn(b'firstboot already 0', process.stdout)
        self.assertEqual(self.pending.read_bytes(), original)
        self.assertTrue(all(getattr(self.pending.stat(), key) == getattr(before, key) for key in FIELDS))

    def test_nonzero_readback_with_zero_output_retains_intent(self):
        process, events, original, before = self.run_start(fault='healthy', printenv_fault='readback-valid-error')
        self.assertEqual(process.returncode, 1, (process.stdout, process.stderr, events))
        self.assertEqual(events, ['fw_printenv', 'fw_setenv:firstboot 0', 'fw_printenv'])
        self.assertIn(b'did not read back as 0', process.stdout)
        self.assertNotIn(b'WAL replay succeeded', process.stdout)
        self.assertEqual(self.environment.read_text(), '0\n')
        self.assertEqual(self.pending.read_bytes(), original)
        self.assertTrue(all(getattr(self.pending.stat(), key) == getattr(before, key) for key in FIELDS))

    def test_nonzero_precheck_retries_setter_before_success(self):
        process, events, _, _ = self.run_start(fault='healthy', firstboot='0', printenv_fault='precheck-valid-error')
        self.assertEqual(process.returncode, 0, (process.stdout, process.stderr, events))
        self.assertEqual(events, ['fw_printenv', 'fw_setenv:firstboot 0', 'fw_printenv', 'pending-rm', 'sync', 'nanddump'])
        self.assertFalse(self.pending.exists())
        self.assertIn(b'firstboot=0 committed', process.stdout)

    def test_missing_precheck_value_still_allows_verified_setter(self):
        process, events, _, _ = self.run_start(fault='healthy', printenv_fault='missing-precheck')
        self.assertEqual(process.returncode, 0, (process.stdout, process.stderr, events))
        self.assertEqual(events.count('fw_setenv:firstboot 0'), 1)
        self.assertEqual(events.count('fw_printenv'), 2)
        self.assertIn(b'WAL replay succeeded', process.stdout)
        self.assertFalse(self.pending.exists())

    def test_replay_failed_unlink_retains_intent_and_returns_failure(self):
        _, events = self.assert_cleanup_failure(self.run_start(fault='healthy', cleanup_fault='rm-fail'), removed=False)
        self.assertNotIn('sync', events)

    def test_replay_unlink_that_mutates_then_fails_is_not_success(self):
        process, events, _, _ = self.run_start(fault='healthy', cleanup_fault='rm-mutating-fail')
        self.assertEqual(process.returncode, 1, (process.stdout, process.stderr, events))
        self.assertIn(b'WAL removal failed; clearance is unproven', process.stdout)
        self.assertNotIn(b'WAL replay succeeded', process.stdout)
        self.assertFalse(self.pending.exists(), 'Failed rm is not proof of unchanged namespace')
        self.assertNotIn('sync', events)
        self.assertNotIn('nanddump', events)
        self.assertEqual(self.environment.read_text(), '0\n')

    def test_replay_failed_sync_reports_unproven_clearance(self):
        _, events = self.assert_cleanup_failure(self.run_start(fault='healthy', cleanup_fault='sync-fail'), removed=True)
        self.assertEqual(events.count('sync'), 1)

    def test_replay_failed_sync_keeps_reconciled_transaction(self):
        self.assert_cleanup_failure(self.run_start(fault='healthy', cleanup_fault='sync-fail', retained=True), removed=True, retained=True)
        for path, (body, before) in self.retained_rows.items():
            self.assertEqual(path.read_bytes(), body)
            self.assertTrue(all(getattr(path.stat(), key) == getattr(before, key) for key in FIELDS))

    def assert_postcommit(self, cleanup_fault):
        process, events, _, _ = self.run_start(fault='healthy', pending=False, flag=2, s21=True,
                                              postcommit=True, cleanup_fault=cleanup_fault)
        self.assertEqual(process.returncode, 0 if cleanup_fault == 'none' else 1,
                         (process.stdout, process.stderr, events))
        self.assertIn(b'Health checks passed', process.stdout)
        self.assertIn(b'recovery flag promoted 0x02 -> 0x03 by verified full-eraseblock rewrite', process.stdout)
        self.assertEqual(events.count('flash_erase'), 1)
        self.assertEqual(events.count('nandwrite'), 1)
        self.assertEqual(events.count('fw_setenv:firstboot 0'), 1)
        self.assertEqual(self.environment.read_text(), '0\n')
        self.assertEqual(events.count('pending-rm'), 1)
        self.assertLess(events.index('nandwrite'), events.index('fw_setenv:firstboot 0'))
        self.assertLess(events.index('fw_setenv:firstboot 0'), events.index('pending-rm'))
        if cleanup_fault == 'rm-fail':
            self.assertEqual(self.pending.read_bytes(), b'')
            self.assertIn(b'WAL removal failed', process.stdout)
        else:
            self.assertFalse(self.pending.exists())
        if cleanup_fault == 'sync-fail':
            self.assertIn(b'directory durability is unproven', process.stdout)
        self.assertFalse(list(self.data.glob('.s99-recovery-flag.*')))

    def test_postcommit_failed_unlink_returns_failure_with_committed_state(self):
        self.assert_postcommit('rm-fail')

    def test_postcommit_failed_sync_returns_failure_with_committed_state(self):
        self.assert_postcommit('sync-fail')

    def test_postcommit_success_clears_intent_after_verified_commit(self):
        self.assert_postcommit('none')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--s99', type=Path, default=S99)
    parser.add_argument('--policy-helper', type=Path, default=POLICY_HELPER)
    args, rest = parser.parse_known_args()
    S99, POLICY_HELPER = args.s99.resolve(strict=True), args.policy_helper.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *rest])
