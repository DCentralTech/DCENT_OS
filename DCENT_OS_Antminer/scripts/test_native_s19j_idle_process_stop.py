#!/usr/bin/env python3
"""Real-process tests for the shared stop consumer's native software receipt.

The private C worker is a protocol adapter, not firmware. These tests prove
process death, lock serialization and fallback ordering; real ARM boots own
runtime signature/media/never-started authority.
"""
from pathlib import Path
import os
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
LIBRARY=ROOT/'br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentrald-process-identity.sh'

C_SOURCE=r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
static volatile sig_atomic_t stopped=0;
static void stop(int s){(void)s;stopped=1;}
static void event(const char *value){char path[4096];snprintf(path,sizeof(path),"%s/events",getenv("TEST_ROOT"));FILE*f=fopen(path,"a");if(f){fprintf(f,"%s\n",value);fclose(f);}}
int main(int argc,char**argv){
 alarm(90);
 if(argc>1){
  if(argc!=6||strcmp(argv[1],"--consume-native-sd-idle-stop"))return 11;
  if(strcmp(argv[2],getenv("TEST_PID"))||strcmp(argv[3],getenv("TEST_START"))||strcmp(argv[4],"test-boot")||strcmp(argv[5],"test-session"))return 12;
  char path[4096],token[256]={0};snprintf(path,sizeof(path),"%s/data/dcent/.dcentrald-session-latch.lock/admission-token",getenv("TEST_ROOT"));
  FILE*f=fopen(path,"r");if(!f)return 13;fgets(token,sizeof(token),f);fclose(f);if(strcmp(token,"test-session\n"))return 14;
  event("validator-lock-held");
  if(atoi(getenv("TEST_NATIVE_RC")))return 1;
  if(unlink(getenv("TEST_ACK")))return 15;
  event("ack-consumed");return 0;
 }
 if(getenv("TEST_IGNORE_TERM"))signal(SIGTERM,SIG_IGN);else signal(SIGTERM,stop);
 while(!stopped)pause();return 0;
}
'''


class NativeInitialIdleProcessStopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name!='posix' or os.geteuid()!=0:
            raise RuntimeError('real managed-stop fixture requires the root Linux runner')
        compiler=shutil.which('cc')
        if not compiler:raise RuntimeError('host C compiler required')
        cls.scratch=tempfile.TemporaryDirectory(prefix='native-idle-stop-build-');cls.base=Path(cls.scratch.name)
        source=cls.base/'worker.c';source.write_text(C_SOURCE);cls.worker=cls.base/'TEST-idle-worker'
        subprocess.run([compiler,'-O2','-Wall','-Wextra','-o',str(cls.worker),str(source)],capture_output=True,check=True,timeout=30)

    @classmethod
    def tearDownClass(cls):cls.scratch.cleanup()

    def run_case(self,case,shell='dash'):
        with tempfile.TemporaryDirectory(prefix='native-idle-process-stop-') as temporary:
            base=Path(temporary);state=base/'data/dcent';state.mkdir(parents=True);state.chmod(0o700)
            ackdir=base/'run/dcentos/native-sd-idle-closeouts';ackdir.mkdir(parents=True);ackdir.chmod(0o700)
            childfile=base/'child';wrapperfile=base/'wrapper';expected=base/'expected'
            wrapper=base/'dcentrald-session-latch.sh';wrapper.write_text('''#!/bin/sh
"$TEST_DAEMON" &
pid=$!
start=$(awk '{print $22}' "/proc/$pid/stat")
printf '%s %s test-session test-boot\\n' "$pid" "$start" > "$TEST_ROOT/child.tmp"
mv "$TEST_ROOT/child.tmp" "$TEST_ROOT/child"
printf '%s\\n' "$$" > "$TEST_ROOT/wrapper"
wait "$pid"
printf 'fixture-validated-child-never-started\\n' > "$TEST_ROOT/run/dcentos/native-sd-idle-closeouts/test-boot.$pid.$start.test-session"
chmod 600 "$TEST_ROOT/run/dcentos/native-sd-idle-closeouts/test-boot.$pid.$start.test-session"
rm "$TEST_ROOT/child"
printf 'wrapper-retired\\n' >> "$TEST_ROOT/events"
exit 0
''');wrapper.chmod(0o755)
            env=dict(os.environ,TEST_ROOT=str(base),TEST_DAEMON=str(self.worker))
            if case=='forced':env['TEST_IGNORE_TERM']='1'
            process=subprocess.Popen(['/bin/sh',str(wrapper)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            reaper=threading.Thread(target=process.wait,daemon=True);reaper.start()
            try:
                deadline=time.monotonic()+10
                while not childfile.exists():
                    if time.monotonic()>deadline:raise RuntimeError('fixture child identity not published')
                    time.sleep(.01)
                fields=childfile.read_text().split();self.assertEqual(len(fields),4)
                pid,start=fields[:2];ack=ackdir/f'test-boot.{pid}.{start}.test-session'
                if case=='busy':
                    lock=state/'.dcentrald-session-latch.lock';lock.mkdir(mode=0o700);(lock/'admission-token').write_text('foreign-new-owner\n');(lock/'admission-token').chmod(0o600)
                safety=base/'safety';safety.write_text('''#!/bin/sh
if test -d "$TEST_ROOT/data/dcent/.dcentrald-session-latch.lock"; then
 printf 'safety-lock-held\\n' >> "$TEST_ROOT/events"
else
 printf 'safety-no-lock\\n' >> "$TEST_ROOT/events"
fi
exit "${TEST_SAFETY_RC:-1}"
''');safety.chmod(0o755)
                setup=f'''
. {shlex.quote(str(LIBRARY))}
DCENT_NATIVE_SD_IDLE_STOP_DIRECTORY={shlex.quote(str(ackdir))}
export TEST_ROOT={shlex.quote(str(base))}
export TEST_PID={pid} TEST_START={start} TEST_ACK={shlex.quote(str(ack))}
export TEST_NATIVE_RC={1 if case=='bad-proof' else 0}
export TEST_SAFETY_RC=1
# Tests isolate the protocol from unrelated desk processes; no target hardware
# exists in this fixture. Exact child identity uses the real /proc paths.
dcent_pidof_dcentrald() {{ return 1; }}
dcent_stop_managed_session {shlex.quote(str(childfile))} {shlex.quote(str(expected))} \\
 {shlex.quote(str(self.worker))} {shlex.quote(str(wrapperfile))} {shlex.quote(str(state/'crash'))} \\
 {shlex.quote(str(safety))} {shlex.quote(str(base/'log'))} 1 2 5
result=$?
printf 'RESULT=%s\\n' "$result"
exit 0
'''
                command=[shutil.which(shell),'-c',setup] if shell!='busybox' else [shutil.which('busybox'),'ash','-c',setup]
                result=subprocess.run(command,env=env,capture_output=True,text=True,timeout=20)
                reaper.join(timeout=5)
                self.assertIsNotNone(process.poll(),'owned wrapper not reaped')
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                events=(base/'events').read_text().splitlines() if (base/'events').exists() else []
                lock=state/'.dcentrald-session-latch.lock'
                return {'stdout':result.stdout,'stderr':result.stderr,'events':events,'lock':lock.exists(),
                    'token':(lock/'admission-token').read_text() if (lock/'admission-token').exists() else None,
                    'ack':ack.exists(),'wrapper_pidfile':wrapperfile.exists(),'expected':expected.exists()}
            finally:
                if process.poll() is None:
                    os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)
                reaper.join(timeout=5)

    def test_exact_stopped_child_ack_avoids_duplicate_hardware_action(self):
        for shell in ['dash','busybox']:
            with self.subTest(shell=shell):
                result=self.run_case('valid',shell)
                self.assertIn('RESULT=0',result['stdout'])
                self.assertEqual(result['events'],['wrapper-retired','validator-lock-held','ack-consumed'])
                self.assertFalse(result['lock']);self.assertFalse(result['ack'])
                self.assertFalse(result['wrapper_pidfile']);self.assertFalse(result['expected'])

    def test_rejected_ack_keeps_fallback_serialized_and_reports_failure(self):
        result=self.run_case('bad-proof')
        self.assertIn('RESULT=1',result['stdout'])
        self.assertEqual(result['events'],['wrapper-retired','validator-lock-held','safety-lock-held'])
        self.assertFalse(result['lock']);self.assertTrue(result['ack'])

    def test_foreign_new_owner_lock_is_preserved_without_a_competing_writer(self):
        result=self.run_case('busy')
        self.assertIn('RESULT=1',result['stdout'])
        self.assertEqual(result['events'],['wrapper-retired'])
        self.assertTrue(result['lock']);self.assertEqual(result['token'],'foreign-new-owner\n')

    def test_forced_stop_cannot_reuse_initial_idle_ack(self):
        result=self.run_case('forced')
        self.assertIn('RESULT=1',result['stdout'])
        self.assertNotIn('ack-consumed',result['events']);self.assertNotIn('validator-lock-held',result['events'])
        self.assertIn('safety-no-lock',result['events'])


if __name__=='__main__':unittest.main()
