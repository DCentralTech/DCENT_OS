#!/usr/bin/env python3
"""Regression tests for warm Buildroot local-source invalidation."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from buildroot_local_source_digest import DigestError, digest_tree

PACKAGE = (
    Path(__file__).resolve().parents[1]
    / "br2_external_dcentos/packages/am2-nand-window/am2-nand-window.mk"
)


class LocalSourceDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "external"
        (self.root / "packages" / "example" / "src").mkdir(parents=True)
        self.source = self.root / "packages" / "example" / "src" / "main.c"
        self.source.write_bytes(b"int main(void) { return 0; }\n")
        self.source.chmod(0o644)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_repeated_digest_is_stable(self) -> None:
        first = digest_tree(self.root)
        os.utime(self.source, (1_000_000_000, 1_000_000_000))
        self.assertEqual(first, digest_tree(self.root))

    def test_content_change_invalidates_warm_tree(self) -> None:
        first = digest_tree(self.root)
        self.source.write_bytes(b"int main(void) { return 1; }\n")
        self.assertNotEqual(first, digest_tree(self.root))

    def test_relative_path_change_invalidates_warm_tree(self) -> None:
        first = digest_tree(self.root)
        self.source.rename(self.source.with_name("renamed.c"))
        self.assertNotEqual(first, digest_tree(self.root))

    def test_empty_directory_changes_invalidate_warm_tree(self) -> None:
        first = digest_tree(self.root)
        (self.root / "board" / "empty-overlay-dir").mkdir(parents=True)
        self.assertNotEqual(first, digest_tree(self.root))

    @unittest.skipIf(os.name == "nt", "Windows does not preserve POSIX execute modes")
    def test_output_relevant_mode_change_invalidates_warm_tree(self) -> None:
        first = digest_tree(self.root)
        self.source.chmod(stat.S_IMODE(self.source.stat().st_mode) | 0o111)
        self.assertNotEqual(first, digest_tree(self.root))

    @unittest.skipIf(os.name == "nt", "Windows does not preserve POSIX directory modes")
    def test_directory_mode_change_invalidates_warm_tree(self) -> None:
        directory = self.source.parent
        first = digest_tree(self.root)
        directory.chmod(0o700)
        self.assertNotEqual(first, digest_tree(self.root))

    @unittest.skipIf(os.name == "nt", "ordinary Windows test users may not create symlinks")
    def test_symlinked_source_is_refused(self) -> None:
        link = self.source.with_name("alias.c")
        link.symlink_to(self.source.name)
        with self.assertRaises(DigestError):
            digest_tree(self.root)


@unittest.skipUnless(
    sys.platform == "linux" and shutil.which("make") and shutil.which("cc"),
    "GNU Make and C compiler are required for this package test",
)
class Am2PackageWarmInputTests(unittest.TestCase):
    def test_warm_build_refreshes_the_matched_package_content(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dcent-am2-package-") as temporary:
            root = Path(temporary)
            external = root / "external"
            external.mkdir()
            output = root / "out"
            output.mkdir()
            c_relative = "scripts/first_install/am2_nand_window.c"
            source_contents = {
                c_relative: b"int main(void) { return 1; }\n",
                "scripts/lib/am2_ota_boot.py": b"# receipt verifier 1\n",
                "scripts/prepare_am2_fabric_boot.py": b"# boot tuple 1\n",
                "external/board/zynq/rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh": b"# native writer 1\n",
                "external/board/zynq/rootfs-overlay/usr/sbin/dcent-am2-ota-rollback": b"# rollback 1\n",
            }
            for relative, content in source_contents.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            source_c = root / c_relative
            shutil.copy2(source_c, output / source_c.name)
            (output / ".stamp_rsynced").touch()
            (output / ".stamp_configured").touch()
            (root / "Makefile").write_text(
                f"BR2_EXTERNAL_DCENTOS_PATH = {external}\n"
                f"AM2_NAND_WINDOW_DIR = {output}\n"
                "AM2_NAND_WINDOW_OVERRIDE_SRCDIR = $(AM2_NAND_WINDOW_SITE)\n"
                "AM2_NAND_WINDOW_TARGET_RSYNC = $(AM2_NAND_WINDOW_DIR)/.stamp_rsynced\n"
                "AM2_NAND_WINDOW_TARGET_CONFIGURE = $(AM2_NAND_WINDOW_DIR)/.stamp_configured\n"
                "AM2_NAND_WINDOW_TARGET_BUILD = $(AM2_NAND_WINDOW_DIR)/.stamp_built\n"
                f"TARGET_DIR = {root / 'target'}\n"
                "TARGET_CC = cc\n"
                ".DEFAULT_GOAL := all\n"
                f"include {PACKAGE}\n"
                "all: $(AM2_NAND_WINDOW_DIR)/.stamp_installed\n"
                "$(AM2_NAND_WINDOW_TARGET_CONFIGURE): | $(AM2_NAND_WINDOW_TARGET_RSYNC)\n"
                "\t@touch $@\n"
                "$(AM2_NAND_WINDOW_TARGET_BUILD): $(AM2_NAND_WINDOW_TARGET_CONFIGURE)\n"
                "\t$(AM2_NAND_WINDOW_BUILD_CMDS)\n\t@touch $@\n"
                "$(AM2_NAND_WINDOW_DIR)/.stamp_installed: $(AM2_NAND_WINDOW_TARGET_BUILD)\n"
                "\t$(AM2_NAND_WINDOW_INSTALL_TARGET_CMDS)\n\t@touch $@\n",
                encoding="utf-8",
            )

            def build(*options: str, success: bool = True) -> str:
                result = subprocess.run(
                    ["make", "-j2", *options],
                    cwd=root, text=True, capture_output=True, timeout=30,
                )
                self.assertEqual(result.returncode == 0, success, result.stderr)
                return result.stdout

            def assert_contents(expected: dict[str, bytes]) -> None:
                self.assertEqual(
                    (output / source_c.name).read_bytes(), expected[c_relative]
                )
                for relative, content in expected.items():
                    if relative == c_relative:
                        continue
                    name = Path(relative).name
                    target_dir = (
                        "usr/sbin" if name == "dcent-am2-ota-rollback"
                        else "usr/libexec/dcentos"
                    )
                    self.assertEqual((root / "target" / target_dir / name).read_bytes(), content)

            build()
            assert_contents(source_contents)
            installed_stamp = output / ".stamp_installed"
            installed_time = installed_stamp.stat().st_mtime_ns
            self.assertNotIn("-std=c11", build())
            self.assertEqual(installed_stamp.stat().st_mtime_ns, installed_time)

            expected = source_contents.copy()
            for relative, content in source_contents.items():
                with self.subTest(relative=relative):
                    path = root / relative
                    metadata = path.stat()
                    expected[relative] = content.replace(b"1", b"2")
                    path.write_bytes(expected[relative])
                    os.utime(path, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))
                    self.assertIn("-std=c11", build())
                    assert_contents(expected)
                    self.assertNotIn("-std=c11", build())

            removed = root / "scripts/lib/am2_ota_boot.py"
            removed.unlink()
            installed_time = installed_stamp.stat().st_mtime_ns
            build(success=False)
            self.assertEqual(installed_stamp.stat().st_mtime_ns, installed_time)
            assert_contents(expected)
            removed.write_bytes(source_contents["scripts/lib/am2_ota_boot.py"])
            expected["scripts/lib/am2_ota_boot.py"] = removed.read_bytes()
            self.assertIn("-std=c11", build())
            assert_contents(expected)
            alternate = root / "alternate-am2-source"
            alternate.mkdir()
            (alternate / source_c.name).write_bytes(b"int main(void) { return 3; }\n")
            self.assertIn(
                "-std=c11", build(f"AM2_NAND_WINDOW_OVERRIDE_SRCDIR={alternate}")
            )
            assert_contents({**expected, c_relative: (alternate / source_c.name).read_bytes()})
            self.assertIn("-std=c11", build())
            assert_contents(expected)


if __name__ == "__main__":
    unittest.main()
