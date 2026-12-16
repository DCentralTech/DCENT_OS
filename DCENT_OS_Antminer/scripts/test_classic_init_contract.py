"""Execute the Classic init handoff without host mounts or special devices.

Only absolute command/device paths are redirected to ordinary fixture paths.
Actual devtmpfs flags are separately qualified in a native Linux guest.
"""
import json
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
BOARD = PROJECT / "br2_external_dcentos/board/amlogic/am3-s19jpro-aml"
INIT = BOARD / "rootfs-overlay/init"
PRODUCER = BOARD / "post-build.sh"


class ClassicInitContractTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="classic-init-contract-")
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)

    def execute_handoff(self, *, console=True):
        mount = self.root / "mount"
        child = self.root / "init-child"
        transcript = self.root / "mount.json"
        handoff = self.root / "handoff.json"
        terminal = self.root / "console"
        if console:
            terminal.write_bytes(b"")
        # Otherwise keep the probe path absent, exercising the inherited
        # no-console fallback without opening a host device.
        mount.write_text("#!" + sys.executable + "\nimport json,sys\n"
                         + "open(" + repr(str(transcript)) + ", 'x').write(json.dumps(sys.argv[1:]))\n")
        child.write_text("#!" + sys.executable + "\nimport json,os,sys\n"
                         + "fds=[(os.fstat(n).st_dev,os.fstat(n).st_ino) for n in range(3)]\n"
                         + "open(" + repr(str(handoff)) + ", 'x').write(json.dumps({'args':sys.argv[1:],'fds':fds,'stdin':"
                         + ("None" if console else "os.read(0,128).decode()") + "}))\n"
                         + "print('actual child output')\nraise SystemExit(23)\n")
        mount.chmod(0o755)
        child.chmod(0o755)
        script = INIT.read_text().replace("/bin/mount", shlex.quote(str(mount))).replace(
            "/sbin/init", shlex.quote(str(child))).replace("/dev/console", shlex.quote(str(terminal)))
        wrapper = self.root / "wrapper"
        wrapper.write_text(script)
        arguments = ["single", "value with spaces", "", "*literal*"]
        run = subprocess.run(["/bin/sh", str(wrapper), *arguments], input="fallback input\n",
                             capture_output=True, text=True, timeout=10, check=False,
                             env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(run.returncode, 23, run.stderr)
        self.assertEqual(json.loads(transcript.read_text()),
                         ["-t", "devtmpfs", "-o", "mode=0755,nosuid", "devtmpfs", "/dev"])
        result = json.loads(handoff.read_text())
        self.assertEqual(result["args"], arguments)
        if console:
            self.assertEqual(result["fds"], [[terminal.stat().st_dev, terminal.stat().st_ino]] * 3)
        else:
            self.assertEqual(result["stdin"], "fallback input\n")
        self.assertEqual(terminal.read_text() if console else run.stdout, "actual child output\n")

    def test_real_shell_preserves_console_and_exact_init_arguments(self):
        self.execute_handoff()

    def test_missing_console_preserves_the_inherited_descriptor_fallback(self):
        self.execute_handoff(console=False)

    def test_postbuild_replaces_readonly_inherited_init_and_sets_exact_mode(self):
        target = self.root / "target"
        target.mkdir()
        output = target / "init"
        output.write_bytes(b"inherited init without explicit mount flags\n")
        output.chmod(0o555)
        source = PRODUCER.read_text().split("# BEGIN Classic ramdisk init\n", 1)[1].split(
            "# END Classic ramdisk init\n", 1)[0]
        for mask in ("002", "022"):
            with self.subTest(umask=mask):
                run = subprocess.run(["/bin/sh", "-c", "set -eu\numask " + mask + "\n" + source],
                                     capture_output=True, text=True, timeout=10, check=False,
                                     env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TARGET_DIR": str(target),
                                          "BR2_EXTERNAL_DCENTOS_PATH": str(PROJECT / "br2_external_dcentos")})
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(output.read_bytes(), INIT.read_bytes())
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o755)
                self.assertEqual(output.stat().st_nlink, 1)


if __name__ == "__main__":
    unittest.main()
