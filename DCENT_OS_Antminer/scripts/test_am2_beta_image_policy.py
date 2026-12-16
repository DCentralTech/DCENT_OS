#!/usr/bin/env python3
"""Exercise the real AM2 builder's target selection and beta-policy install."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
BUILDER = SCRIPT_DIR / "build_sd_s19pro.sh"


class Am2BetaPolicyTests(unittest.TestCase):
    def test_selected_image_installs_exact_policy_without_mutating_pool_config(self):
        if os.name == "nt":
            bash = str(
                Path(os.environ.get("ProgramFiles", "C:/Program Files"))
                / "Git/bin/bash.exe"
            )
            if not Path(bash).is_file():
                self.skipTest("Git Bash unavailable")
        else:
            bash = shutil.which("bash")
            if not bash:
                self.skipTest("Bash unavailable")
        # 26213c6be removed the beta experimental-policy install (the old
        # DCENTOS_BETA_POLICY -> etc/dcentrald-experimental.toml copy); the
        # builder now installs the exact per-variant baked-default config with
        # a geometry-only patch. Same contract, current mechanism.
        source = BUILDER.read_text(encoding="utf-8")
        selection = (
            'case "$VARIANT" in'
            + source.split('case "$VARIANT" in', 1)[1].split("\nesac", 1)[0]
            + "\nesac\n"
        )
        assignment = (
            'DCENTOS_CONFIG="$PROJ/DCENT_OS_Antminer/dcentrald/configs/$CONFIG_NAME"\n'
        )
        install = (
            '[ -f "$DCENTOS_CONFIG" ]'
            + source.split('[ -f "$DCENTOS_CONFIG" ]', 1)[1].split("# Fix dropbear", 1)[0]
        )
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            etc = work / "rootfs_new/etc"
            etc.mkdir(parents=True)
            config = etc / "dcentrald.toml"
            idle_config = b'[pool]\nurl = ""\nworker = ""\n[mining]\nenabled = false\n'
            config.write_bytes(idle_config)
            runner = work / "policy.sh"
            runner.write_text(
                "set -eu\n" + selection + assignment + install,
                encoding="utf-8",
                newline="\n",
            )

            def pool_section(text: str) -> str:
                _, _, tail = text.partition("\n[pool]")
                self.assertTrue(tail, "missing [pool] section")
                return "[pool]" + tail.split("\n[", 1)[0]

            configs = ROOT / "DCENT_OS_Antminer/dcentrald/configs"
            for variant, baked, chips, model in [
                ("s19pro", "dcentrald_s19pro_am2_baked_default.toml", None, None),
                ("s17p", "dcentrald_s17pro_am2_baked_default.toml", None, None),
                ("s17", "dcentrald_s17pro_am2_baked_default.toml", None, None),
                ("s17plus", "dcentrald_s17pro_am2_baked_default.toml", 65, "s17+"),
                ("t17", "dcentrald_s17pro_am2_baked_default.toml", 30, "t17"),
                ("t17plus", "dcentrald_s17pro_am2_baked_default.toml", 44, "t17+"),
            ]:
                with self.subTest(variant=variant):
                    environment = dict(
                        os.environ,
                        VARIANT=variant,
                        PROJ=ROOT.as_posix(),
                        WORKDIR=work.as_posix(),
                        SUDO="",
                    )
                    result = subprocess.run(
                        [bash, runner.as_posix()],
                        env=environment,
                        text=True,
                        capture_output=True,
                        timeout=15,
                    )
                    self.assertEqual(
                        result.returncode, 0, result.stdout + result.stderr
                    )
                    expected = (configs / baked).read_text(encoding="utf-8")
                    installed = config.read_text(encoding="utf-8")
                    if chips is None:
                        self.assertEqual(installed, expected)
                    else:
                        # Geometry-only patch: chip count/model change and
                        # nothing else outside [mining].
                        self.assertIn(f"serial_chip_count = {chips}", installed)
                        self.assertIn(f'model = "{model}"', installed)
                    self.assertEqual(pool_section(installed), pool_section(expected))
            before = config.read_bytes()
            environment["VARIANT"] = "s17e"
            result = subprocess.run(
                [bash, runner.as_posix()],
                env=environment,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(config.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
