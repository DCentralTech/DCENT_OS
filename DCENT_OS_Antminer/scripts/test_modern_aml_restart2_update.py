"""First-party Linux helper: recorded arguments/errno; never an actual reboot."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RECORDER = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
long dcent_restart2_syscall(unsigned long a, unsigned long b, unsigned long c, const char *d) {
 if (a != 0xfee1deadUL || b != 0x28121969UL || c != 0xa1b2c3d4UL || strcmp(d,"update")) exit(93);
 const char *path = getenv("RECORDER");
 FILE *f = path ? fopen(path,"wx") : NULL;
 if (!f) exit(94);
 fprintf(f,"{\"magic1\":%lu,\"magic2\":%lu,\"command\":%lu,\"reason\":\"%s\"}\n",a,b,c,d);
 if (fclose(f)) exit(95);
 const char *result = getenv("STUB_RESULT");
 return result ? strtol(result,NULL,10) : -1;
}
'''


class Restart2HelperTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        arch = os.environ.get('DCENT_RESTART2_TEST_ARCH', 'host')
        if arch not in ('host', 'aarch64'):
            raise RuntimeError('unknown first-party recorder test architecture')
        compiler = 'aarch64-linux-gnu-gcc' if arch == 'aarch64' else 'cc'
        cls.prefix = ['qemu-aarch64'] if arch == 'aarch64' else []
        required = [compiler, *cls.prefix]
        if any(shutil.which(tool) is None for tool in required):
            if os.environ.get('DCENT_RESTART2_REQUIRE_TOOLS') == '1':
                raise RuntimeError('required recorder compiler/runner unavailable')
            raise unittest.SkipTest('recorder compiler/runner unavailable')
        cls.tmp = tempfile.TemporaryDirectory(prefix='dcent-restart2-recorded-')
        cls.root = Path(cls.tmp.name)
        (cls.root / 'recorder.c').write_text(RECORDER)
        result = subprocess.run([compiler, *(['-static'] if arch == 'aarch64' else []),
                                 '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                                 str(HERE / 'modern_aml_restart2_update.c'), str(cls.root / 'recorder.c'),
                                 '-o', str(cls.root / 'recorded-helper')], capture_output=True, timeout=30)
        if result.returncode:
            cls.tmp.cleanup()
            raise AssertionError(result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def invoke(self, args, result=-1):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            record = Path(directory) / 'actual-arguments.json'
            child = subprocess.run([*self.prefix, str(self.root / 'recorded-helper'), *args], capture_output=True,
                                   text=True, timeout=10, env={'LC_ALL': 'C', 'RECORDER': str(record),
                                                             'STUB_RESULT': str(result)})
            return child, json.loads(record.read_text()) if record.exists() else None

    def test_describe_and_all_invalid_invocations_make_no_syscall(self):
        child, record = self.invoke(['--describe'])
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIsNone(record)
        self.assertFalse(json.loads(child.stdout)['reboot_requested'])
        self.assertEqual(json.loads(child.stdout)['syscall_number'], 142)
        for args in ([], ['update'], ['--reboot'], ['--reboot-update', 'extra'], ['--describe', 'extra']):
            with self.subTest(args=args):
                child, record = self.invoke(args)
                self.assertEqual(child.returncode, 64, child.stderr)
                self.assertIsNone(record)

    def test_explicit_request_records_all_four_arguments_and_negative_errno(self):
        for error in (1, 22, 38):
            with self.subTest(errno=error):
                child, record = self.invoke(['--reboot-update'], -error)
                self.assertEqual(child.returncode, 1)
                self.assertEqual(record, {'magic1': 0xfee1dead, 'magic2': 0x28121969,
                                          'command': 0xa1b2c3d4, 'reason': 'update'})
                self.assertIn(f'errno={error} (', child.stderr)
                self.assertNotIn('completion is established', child.stderr)

    def test_returned_zero_positive_and_invalid_errno_never_report_success(self):
        for result in (0, 1, -4096):
            with self.subTest(result=result):
                child, record = self.invoke(['--reboot-update'], result)
                self.assertEqual(child.returncode, 1)
                self.assertIsNotNone(record)
                self.assertIn('no reboot completion is established', child.stderr)


if __name__ == '__main__':
    unittest.main()
