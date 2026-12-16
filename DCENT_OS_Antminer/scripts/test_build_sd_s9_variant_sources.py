"""Run the actual S9 variant wrapper and preparer with ordinary image-tool fixtures.

The image tools and final media builder only record their calls. These tests do
not create valid filesystems, sign media, access devices, or qualify booting.
"""

from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


SCRIPTS = Path(__file__).resolve().parent
CONFIGS = SCRIPTS.parent / "dcentrald/configs/beta"

# Architecture-header-only ELF32/LE/EM_ARM40 fixture, not a runnable executable.
ARM32_METADATA_HEADER_HEX = "7f454c46010100000000000000000000000028000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"


class VariantWrapperSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.sequence = 0

    def _fixture(self, target, *, missing_default=False):
        self.sequence += 1
        work = self.root / str(self.sequence)
        scripts = work / "firmware/scripts"
        configs = work / "firmware/dcentrald/configs/beta"
        tools = work / "tools"
        for directory in (scripts, configs, tools, work / "tmp"):
            directory.mkdir(parents=True)
        for name in ("build_sd_s9_variant.sh", "prepare_s9_variant_rootfs.py"):
            shutil.copyfile(SCRIPTS / name, scripts / name)
        for supported in ("am1-s9i", "am1-s9j"):
            if not (missing_default and supported == target):
                shutil.copyfile(CONFIGS / (supported + "-baked-default.toml"),
                                configs / (supported + "-baked-default.toml"))
        # No legacy *-experimental.toml is staged. The real preparer no longer
        # consumes one; its normal immutable daemon admission remains intact.
        self.assertEqual(list(configs.glob("*-experimental.toml")), [])

        def tool(name, body):
            path = tools / name
            path.write_text("#!" + sys.executable + "\n" + textwrap.dedent(body),
                            encoding="utf-8")
            path.chmod(0o755)

        tool("unsquashfs", """\
            from pathlib import Path
            import os, sys
            with open(os.environ["DCENT_FIXTURE_TOOL_RECORD"], "a") as stream:
                stream.write("unsquashfs\\n")
            root = Path(sys.argv[sys.argv.index("-d") + 1])
            (root / "etc/dcentos").mkdir(parents=True)
            (root / "usr/bin").mkdir(parents=True)
            (root / "etc/dcentos/board_target").write_text("am1-s9\\n")
            (root / "etc/dcentrald.toml").write_text("original fixture config\\n")
            daemon = root / "usr/bin/dcentrald"
            # ELF32/LE/EM_ARM40 metadata only; not a runnable executable.
            daemon.write_bytes(bytes.fromhex("7f454c46010100000000000000000000000028000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"))
            daemon.chmod(0o755)
            """)
        tool("mksquashfs", """\
            from pathlib import Path
            import json, os, sys, tomllib
            with open(os.environ["DCENT_FIXTURE_TOOL_RECORD"], "a") as stream:
                stream.write("mksquashfs\\n")
            root = Path(sys.argv[1])
            observed = {
                "board_target": (root / "etc/dcentos/board_target").read_text().strip(),
                "config": tomllib.loads((root / "etc/dcentrald.toml").read_text()),
                "daemon_hex": (root / "usr/bin/dcentrald").read_bytes().hex(),
                "legacy_policy_installed": (root / "etc/dcentrald-experimental.toml").exists(),
            }
            Path(os.environ["DCENT_FIXTURE_PREPARED_ROOT"]).write_text(json.dumps(observed))
            Path(sys.argv[2]).write_bytes(b"modeled squashfs output; not a filesystem")
            """)
        # The wrapper's final media builder is an explicit model: inspect the
        # handoff only. The copied prepare_s9_variant_rootfs.py above is genuine.
        (scripts / "build_sd_image.sh").write_text(textwrap.dedent("""\
            #!/bin/bash
            set -eu
            printf '%s\\n' "$DCENTOS_S9_BOARD_TARGET" "$@" > "$DCENT_FIXTURE_HANDOFF"
            [ -f "$DCENTOS_BUILDROOT_IMAGES/rootfs.squashfs" ]
            printf '%s\\n' 'modeled SD media; not a bootable image' > "$DCENTOS_SD_OUTPUT_DIR/dcentos-sd.img"
            """), encoding="utf-8")
        source = work / "source.squashfs"
        source.write_bytes(b"ordinary fixture input; not a filesystem")
        environment = {
            "PATH": os.pathsep.join((str(tools), str(Path(sys.executable).parent),
                                     "/usr/bin", "/bin")),
            "LC_ALL": "C",
            "TMPDIR": str(work / "tmp"),
            "DCENT_FIXTURE_TOOL_RECORD": str(work / "tool-record"),
            "DCENT_FIXTURE_PREPARED_ROOT": str(work / "prepared-root.json"),
            "DCENT_FIXTURE_HANDOFF": str(work / "handoff"),
        }
        command = ["/bin/sh", str(scripts / "build_sd_s9_variant.sh"), target,
                   str(source), str(work / "output")]
        result = subprocess.run(command, env=environment, capture_output=True,
                                text=True, timeout=15, check=False)
        return work, result

    def test_both_targets_reach_genuine_preparer_without_legacy_policy(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                work, result = self._fixture(target)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((work / "tool-record").read_text().splitlines(),
                                 ["unsquashfs", "mksquashfs"])
                prepared = json.loads((work / "prepared-root.json").read_text())
                self.assertEqual(prepared["board_target"], target)
                self.assertEqual(prepared["config"]["mining"]["model"], target[4:])
                self.assertIs(prepared["config"]["mining"]["enabled"], True)
                self.assertEqual(prepared["config"]["pool"]["url"], "")
                self.assertFalse(prepared["legacy_policy_installed"])
                self.assertEqual(prepared["daemon_hex"], ARM32_METADATA_HEADER_HEX)
                self.assertEqual((work / "handoff").read_text().splitlines(),
                                 [target, "--standalone", "--disk-image"])
                self.assertEqual((work / "output/rootfs.squashfs").read_bytes(),
                                 b"modeled squashfs output; not a filesystem")
                self.assertTrue((work / "output/dcentos-sd.img").is_file())

    def test_missing_baked_default_refuses_before_any_image_tool(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                work, result = self._fixture(target, missing_default=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Missing regular beta source:", result.stderr)
                self.assertFalse((work / "tool-record").exists())
                self.assertFalse((work / "handoff").exists())
                self.assertFalse((work / "output").exists())

    def test_wrong_targets_refuse_before_any_image_tool(self):
        for target in ("am1-s9", "am1-s9se", "am2-s19pro"):
            with self.subTest(target=target):
                work, result = self._fixture(target)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Unsupported exact BM1387 beta target:", result.stderr)
                self.assertFalse((work / "tool-record").exists())
                self.assertFalse((work / "handoff").exists())
                self.assertFalse((work / "output").exists())


if __name__ == "__main__":
    unittest.main()
