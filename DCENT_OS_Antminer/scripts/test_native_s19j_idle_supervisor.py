#!/usr/bin/env python3
"""Execute the actual supervisor terminal branch with private protocol adapters.

These tests check shell dispatch/custody only. Rust tests and isolated real ARM
boots own signature, device, exact-child and listener-retirement proof.
"""
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
LATCH=ROOT/'br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentrald-session-latch.sh'


class NativeInitialIdleSupervisorTests(unittest.TestCase):
    def run_case(self,case,shell='dash'):
        source=LATCH.read_text()
        prefix=source.rsplit('\ncase "${1:-}" in',1)[0]
        begin=source.index('    # A matching typed child-never-started closeout')
        end=source.index('\n}\n',begin)
        terminal=source[begin:end]
        with tempfile.TemporaryDirectory(prefix='native-idle-supervisor-') as temporary:
            base=Path(temporary);state=base/'data/dcent';state.mkdir(parents=True);state.chmod(0o700)
            mounts=base/'mounts';mounts.write_text(f'ubi0:data {base}/data ubifs rw,relatime 0 0\n')
            safety=base/'safety';safety.write_text('#!/bin/sh\nprintf "safety\\n" >> "$TEST_ROOT/events"\nexit "${TEST_SAFETY_RC:-1}"\n');safety.chmod(0o755)
            validator=base/'validator';validator.write_text('''#!/usr/bin/python3
from pathlib import Path
import os,sys
root=Path(os.environ['TEST_ROOT']);state=root/'data/dcent'
with (root/'events').open('a') as f:f.write('validator:'+sys.argv[1]+'\\n')
expected=[os.environ['TEST_CHILD'], '456', 'test-boot', 'test-session']
if sys.argv[2:]!=expected:sys.exit(9)
if sys.argv[1]=='--check-native-sd-idle-closeout' and os.environ['TEST_NATIVE_RC']=='0':
 (state/'dcentrald-native-sd-idle-owner-v1').unlink()
 (state/'dcentrald-native-sd-idle-closeout-v1').unlink()
 sys.exit(0)
if sys.argv[1]=='--check-software-closeout' and os.environ.get('TEST_V1_RC')=='0':sys.exit(0)
sys.exit(1)
''');validator.chmod(0o755)
            setup=f'''
TEST_ROOT={shlex.quote(str(base))}
export TEST_ROOT TEST_NATIVE_RC TEST_V1_RC TEST_CHILD TEST_SAFETY_RC
PERSISTENCE_PATH="$TEST_ROOT/data"
STATE_DIR="$PERSISTENCE_PATH/dcent"
UNRESOLVED_FILE="$STATE_DIR/dcentrald-hardware-session.unresolved"
CRASH_LATCH_FILE="$STATE_DIR/dcentrald-hardware-session.crash-latched"
LOCK_DIR="$STATE_DIR/.dcentrald-session-latch.lock"
NATIVE_IDLE_OWNER_FILE="$STATE_DIR/dcentrald-native-sd-idle-owner-v1"
NATIVE_IDLE_RECEIPT_FILE="$STATE_DIR/dcentrald-native-sd-idle-closeout-v1"
MOUNTS_FILE="$TEST_ROOT/mounts"
CLOSEOUT_VALIDATOR="$TEST_ROOT/validator"
SAFETY_SCRIPT="$TEST_ROOT/safety"
LOGFILE="$TEST_ROOT/log"
CHILD_PIDFILE="$TEST_ROOT/child"
CHILD_PID=123
CHILD_START_TICKS=456
CHILD_BOOT_ID=test-boot
ADMISSION_TOKEN=test-session
EXPECTED_PID=123
EXPECTED_STOP_REASON=requested-stop
EXIT_CODE=0
REASON=expected-zero-awaiting-typed-disposition
CENSUS_EXPECTED_EXIT=0
TEST_NATIVE_RC=0
TEST_V1_RC=1
TEST_CHILD=123
TEST_SAFETY_RC=1
sync_state() {{ return 0; }}
printf 'unresolved-fixture\\n' > "$UNRESOLVED_FILE"
printf 'owner-fixture\\n' > "$NATIVE_IDLE_OWNER_FILE"
printf 'receipt-fixture\\n' > "$NATIVE_IDLE_RECEIPT_FILE"
printf '123\\n' > "$CHILD_PIDFILE"
'''
            changes={
                'valid':'',
                'missing-owner':'rm "$NATIVE_IDLE_OWNER_FILE"\n',
                'missing-receipt':'rm "$NATIVE_IDLE_RECEIPT_FILE"\n',
                'validator-refused':'TEST_NATIVE_RC=1\n',
                'wrong-child':'EXPECTED_PID=124\n',
                'nonzero':'EXIT_CODE=1\n',
                'forced-stop':'EXPECTED_STOP_REASON=forced-stop-timeout\n',
                'unmarked':'EXPECTED_PID=\n',
                'invalid-reason':'EXPECTED_STOP_REASON=invalid-stop-reason\n',
                'foreign-crash':'printf "foreign-hardware-owner\\n" > "$CRASH_LATCH_FILE"\n',
                'ordinary-v1':'rm "$NATIVE_IDLE_OWNER_FILE" "$NATIVE_IDLE_RECEIPT_FILE"\nTEST_V1_RC=0\nTEST_SAFETY_RC=0\n',
            }
            script=base/'case.sh';script.write_text(prefix+'\n'+setup+changes[case]+'\nterminal_fixture() {\n'+terminal+'\n}\nterminal_fixture\nresult=$?\nprintf "RESULT=%s\\n" "$result"\nexit 0\n')
            command=[shutil.which(shell) or shell,str(script)] if shell!='busybox' else [shutil.which('busybox'),'ash',str(script)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            events=(base/'events').read_text().splitlines() if (base/'events').exists() else []
            return {'stdout':result.stdout,'stderr':result.stderr,'events':events,
                'unresolved':(state/'dcentrald-hardware-session.unresolved').exists(),
                'crash':(state/'dcentrald-hardware-session.crash-latched').read_text() if (state/'dcentrald-hardware-session.crash-latched').exists() else None,
                'owner':(state/'dcentrald-native-sd-idle-owner-v1').exists(),
                'receipt':(state/'dcentrald-native-sd-idle-closeout-v1').exists()}

    def test_exact_distinct_child_receipt_clears_without_emergency_action(self):
        for shell in ['dash','busybox']:
            with self.subTest(shell=shell):
                result=self.run_case('valid',shell)
                self.assertIn('RESULT=0',result['stdout'])
                self.assertEqual(result['events'],['validator:--check-native-sd-idle-closeout'])
                self.assertFalse(result['unresolved']);self.assertIsNone(result['crash'])
                self.assertFalse(result['owner']);self.assertFalse(result['receipt'])

    def test_invalid_or_foreign_proof_keeps_emergency_and_latch(self):
        for case in ['missing-owner','missing-receipt','validator-refused','wrong-child','nonzero',
                     'forced-stop','unmarked','invalid-reason','foreign-crash']:
            with self.subTest(case=case):
                result=self.run_case(case)
                self.assertIn('RESULT=1',result['stdout'])
                self.assertIn('safety',result['events']);self.assertIsNotNone(result['crash'])
                if case=='foreign-crash':self.assertEqual(result['crash'],'foreign-hardware-owner\n')
                else:self.assertIn('safeoff-failed',result['crash'])
                if case!='validator-refused':self.assertNotIn('validator:--check-native-sd-idle-closeout',result['events'])
                if case=='validator-refused':
                    self.assertLess(result['events'].index('validator:--check-native-sd-idle-closeout'),result['events'].index('safety'))

    def test_ordinary_v1_still_requires_emergency_before_its_validator(self):
        result=self.run_case('ordinary-v1')
        self.assertIn('RESULT=0',result['stdout'])
        self.assertEqual(result['events'],['safety','validator:--check-software-closeout'])
        self.assertFalse(result['unresolved']);self.assertIsNone(result['crash'])


if __name__=='__main__':unittest.main()
