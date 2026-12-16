"""Exercise the actual pure argument block consumed by the remote launcher.

Only its string assignments run in a shell. No deployment, SSH, daemon,
configuration, native compiler, or hardware process is started.
"""

from pathlib import Path
import shlex
import subprocess
import unittest


SCRIPT = Path(__file__).with_name("dev_deploy.sh")


def launcher_argument_block():
    source = SCRIPT.read_text(encoding="utf-8")
    start = source.index("START_SCRIPT=$(cat <<EOF\n")
    end = source.index("\nEOF\n)", start)
    body = source[start:end]
    begin = body.index('EXTRA_ARGS=""\n')
    finish = body.index('launch_authorized=', begin)
    # Execute these same consumed assignments, stopping before authorization,
    # file changes and nohup. Do not reimplement a family-to-engine lookup.
    return body[begin:finish]


class DevDeployEngineArgumentTests(unittest.TestCase):
    def _arguments(self, family):
        result = subprocess.run(
            ["/bin/sh", "-c", "set -eu\n" + launcher_argument_block()
             + '\nprintf "%s\\n" "$EXTRA_ARGS"\n'],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PLATFORM_FAMILY": family},
            capture_output=True, text=True, check=False, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return shlex.split(result.stdout)

    def test_am2_carrier_does_not_override_exact_daemon_protocol_selection(self):
        # An AM2 carrier can contain BM1362, BM1397 or BM1398. The existing
        # daemon captures exact platform/board identity and owns its dispatch
        # admission; this launcher has only the broad carrier classification.
        self.assertEqual(self._arguments("am2"), [])

    def test_amlogic_keeps_its_existing_serial_entry(self):
        self.assertEqual(self._arguments("amlogic"), ["--serial-mining"])

    def test_other_or_missing_family_cannot_invent_an_engine_override(self):
        for family in ("am1", "beaglebone", "", "unrecognized"):
            with self.subTest(family=family):
                self.assertEqual(self._arguments(family), [])


if __name__ == "__main__":
    unittest.main()
