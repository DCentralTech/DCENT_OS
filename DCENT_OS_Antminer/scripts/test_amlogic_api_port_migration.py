"""Complete S82 start prefix in private fixtures, stopping before daemon launch.

This bypasses installed authority/identity/board-safe-state checks with private
query stubs. It qualifies config migration only, never real startup/readiness.
No function is extracted; fixed path remaps reverse to the complete script.
"""
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_s82_sibling_service_status import executable, private_source

PROJECT = Path(__file__).resolve().parents[1]
SERVICE = PROJECT / 'br2_external_dcentos/board/amlogic/rootfs-overlay/etc/init.d/S82dcentrald'
TOOLS = {name: '/usr/bin/' + name for name in
         ('cat', 'mkdir', 'chmod', 'grep', 'awk', 'mv', 'rm', 'rmdir')}


class AmlogicApiPortMigrationTests(unittest.TestCase):
    def check_config(self, before, after, migrated):
        source = SERVICE.read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory(prefix='dcent-aml-api-port-') as temporary:
            job = Path(temporary)
            script_body, paths = private_source(source, job)
            for prefix in ('/etc', '/data', '/dev', '/tmp', '/var/run', '/run', '/usr/libexec/dcentos'):
                paths[prefix].mkdir()
            (paths['/dev'] / 'null').write_bytes(b'')
            identity = paths['/etc'] / 'dcentos'
            identity.mkdir()
            for name, value in (('platform', 'am3-aml-s21'), ('board_target', 'am3-s21'), ('rail_gpio', '437')):
                (identity / name).write_text(value + '\n', encoding='utf-8')
            config_dir = paths['/etc'] / 'dcentrald'
            config_dir.mkdir()
            config = config_dir / 'dcentrald.toml'
            config.write_text(before, encoding='utf-8')
            calls = job / 'calls'
            commands = job / 'bin'
            commands.mkdir()
            # Every real utility is a fixed host path with an argv gate: all
            # absolute path operands must remain inside this private fixture.
            # grep/awk are the actual implementations, not migration oracles.
            for name, real in TOOLS.items():
                self.assertTrue(Path(real).is_file(), real)
                executable(commands / name, '''printf '%s\n' "${0##*/}" >> "$FIXTURE_CALLS"
for arg do
    case "$arg" in
        /*) case "$arg" in "$FIXTURE_ROOT"/*) ;; *) printf 'FORBIDDEN_PATH\n' >> "$FIXTURE_CALLS"; exit 97 ;; esac ;;
    esac
done
exec ''' + real + ''' "$@"
''')
            # Private fixture-only authority and board query. Neither sources
            # installed policy nor performs any hardware action.
            policy = paths['/usr/libexec/dcentos'] / 'mutation-policy.sh'
            policy.write_text('''dcent_mutation_policy_has() {
    printf 'fixture-authority\n' >> "$FIXTURE_CALLS"
    [ "$#" = 2 ] && [ "$1" = "$FIXTURE_POLICY" ] && [ "$2" = daemon-hardware ]
}
''', encoding='utf-8')
            init = paths['/etc'] / 'init.d'
            init.mkdir()
            executable(init / 'S37board_setup', '''printf 'fixture-board-query\n' >> "$FIXTURE_CALLS"
[ "$#" = 1 ] && [ "$1" = verify-start-safe-state ] || exit 97
''')
            executable(paths['/usr/local/bin/dcentrald'], '''printf 'FORBIDDEN_DAEMON\n' >> "$FIXTURE_CALLS"
exit 97
''')
            executable(commands / 'pidof', '''printf 'fixture-pidof\n' >> "$FIXTURE_CALLS"
[ "$#" = 1 ] && [ "$1" = dcentrald ] || exit 97
printf '424242\n'
''')
            for name in ('start-stop-daemon', 'pkill', 'killall', 'sleep', 'date',
                         'python3', 'sync', 'reboot', 'chown', 'stat', 'readlink',
                         'devmem', 'i2cset', 'i2cget', 'fw_setenv', 'fw_printenv'):
                executable(commands / name, '''printf 'FORBIDDEN_COMMAND\n' >> "$FIXTURE_CALLS"
exit 97
''')
            script = job / 'S82dcentrald'
            script.write_text(script_body, encoding='utf-8')
            environment = {'PATH': str(commands), 'LC_ALL': 'C', 'HOME': str(job),
                           'TMPDIR': str(job), 'FIXTURE_ROOT': str(job),
                           'FIXTURE_CALLS': str(calls),
                           'FIXTURE_POLICY': str(identity / 'mutation_policy')}
            result = subprocess.run(['/bin/sh', str(script), 'start'], cwd=job,
                                    env=environment, capture_output=True, text=True,
                                    timeout=3, check=False)
            observed = calls.read_text(encoding='utf-8').splitlines()
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr, observed))
            self.assertEqual(result.stderr, '')
            self.assertIn('[FAIL] Refusing a second dcentrald owner (PID(s): 424242)', result.stdout)
            self.assertEqual(observed.count('fixture-pidof'), 1, observed)
            self.assertEqual(observed.count('fixture-authority'), 1, observed)
            self.assertEqual(observed.count('fixture-board-query'), 1, observed)
            self.assertFalse(any(x.startswith('FORBIDDEN') for x in observed), observed)
            self.assertEqual(config.read_text(encoding='utf-8'), after)
            self.assertEqual('[MIGRATE]' in result.stdout, migrated)
            self.assertFalse((paths['/run'] / 'dcentos/dcentrald-lifecycle-operation.lock').exists())
            self.assertEqual(list(config_dir.iterdir()), [config])
            self.assertFalse((paths['/usr/libexec/dcentos'] / 'dcentrald-session-latch.sh').exists())

    def test_commented_api_header(self):
        self.check_config('[api] # dashboard backend\nhttp_port = 80\n',
                          '[api] # dashboard backend\nhttp_port = 8080\n', True)

    def test_indented_tab_comment_header_and_value(self):
        self.check_config('\t[api]\t# backend\n  http_port = 80 # legacy\n',
                          '\t[api]\t# backend\n  http_port = 8080 # legacy\n', True)

    def test_comment_without_intervening_space(self):
        self.check_config('[api]# backend\nhttp_port=80\n',
                          '[api]# backend\nhttp_port=8080\n', True)

    def test_commented_other_header_leaves_api_section(self):
        value = '[api]\nhttp_port=8080\n[other] # unrelated\nhttp_port=80\n'
        self.check_config(value, value, True)

    def test_commented_other_header_after_legacy_api(self):
        self.check_config('[api] # backend\nhttp_port=80\n[other] # unrelated\nhttp_port=80\n',
                          '[api] # backend\nhttp_port=8080\n[other] # unrelated\nhttp_port=80\n', True)

    def test_plain_array_table_leaves_api_section(self):
        self.check_config('[api]\nhttp_port=80\n[[pool]]\nhttp_port=80\n',
                          '[api]\nhttp_port=8080\n[[pool]]\nhttp_port=80\n', True)

    def test_commented_array_table_leaves_api_section(self):
        self.check_config('[api] # backend\nhttp_port=80\n  [[pool]] # backup\nhttp_port=80\n',
                          '[api] # backend\nhttp_port=8080\n  [[pool]] # backup\nhttp_port=80\n', True)

    def test_existing_plain_header_legacy_port(self):
        self.check_config('[api]\nhttp_port = 80\n', '[api]\nhttp_port = 8080\n', True)

    def test_correct_port_remains_byte_equal(self):
        value = '[api] # backend\nhttp_port=8080\n'
        self.check_config(value, value, False)

    def test_non_api_legacy_value_remains_byte_equal(self):
        value = '[other] # unrelated\nhttp_port=80\n'
        self.check_config(value, value, True)


if __name__ == '__main__':
    unittest.main()
