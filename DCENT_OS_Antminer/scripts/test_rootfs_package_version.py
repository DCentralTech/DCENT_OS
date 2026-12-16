#!/usr/bin/env python3
"""Exercise the version gate on real Squashfs bytes, never target code."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS / "lib"))
import rootfs_package_version as gate


@unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"), "Squashfs tools required")
class ActualRootfsVersion(unittest.TestCase):
    def image(self, directory, *, metadata=b"0.9.0\n", binary=b"\0dcentrald/0.9.0ConfigPool\0", mode=0o755):
        root = directory / "root"
        (root / "etc").mkdir(parents=True)
        (root / "usr/local/bin").mkdir(parents=True)
        if metadata is not None:
            (root / "etc/dcentos-version").write_bytes(metadata)
            (root / "etc/dcentos-version").chmod(0o644)
        if binary is not None:
            daemon = root / "usr/local/bin/dcentrald"
            daemon.write_bytes(binary)
            daemon.chmod(mode)
        output = directory / "rootfs.squashfs"
        subprocess.run(
            ["mksquashfs", str(root), str(output), "-all-root", "-noappend", "-no-progress", "-processors", "1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        return output

    def test_matching_image_without_buildroot_target_and_adjacent_rust_string(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary))
            self.assertEqual(gate.verify(image, "0.9.0")["version"], "0.9.0")
            self.assertFalse((Path(temporary) / "buildroot/output/target").exists())

    def test_manifest_override_does_not_relabel_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary))
            with self.assertRaisesRegex(ValueError, "manifest version"):
                gate.verify(image, "0.9.1")

    def test_version_metadata_is_insufficient_if_binary_differs(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary), metadata=b"0.9.1\n")
            with self.assertRaisesRegex(ValueError, "version strings"):
                gate.verify(image, "0.9.1")

    def test_missing_invalid_or_conflicting_runtime_refuses(self):
        cases = (
            {"metadata": None}, {"metadata": b"0.9.0\nother-version\n"},
            {"metadata": b"0.9.0\0"}, {"binary": None}, {"binary": b"unversioned"},
            {"binary": b"dcentrald/0.9.0\0dcentrald/0.9.1\0"}, {"mode": 0o644},
        )
        for settings in cases:
            with self.subTest(settings=settings), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), **settings)
                with self.assertRaises(ValueError):
                    gate.verify(image, "0.9.0")

    def test_explicit_prerelease_and_build_metadata_are_retained(self):
        for version in ("0.9.0-beta.1", "0.9.0+git123", "v0.9.0"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temporary:
                raw = version.encode()
                image = self.image(Path(temporary), metadata=raw + b"\n", binary=b"dcentrald/" + raw + b"\0")
                self.assertEqual(gate.verify(image, version)["version"], version)

    def test_symlink_version_does_not_follow_host_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            image = self.image(directory, metadata=None)
            image.unlink()
            (directory / "root/etc/dcentos-version").symlink_to("/etc/hostname")
            subprocess.run(
                ["mksquashfs", str(directory / "root"), str(image), "-all-root", "-noappend", "-no-progress", "-processors", "1"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            with self.assertRaises(ValueError):
                gate.verify(image, "0.9.0")

    def test_suffix_prefixes_and_conflicting_suffixes_do_not_match(self):
        cases = (
            ("0.9.0-beta", b"dcentrald/0.9.0-beta.1\0"),
            ("0.9.0+git1", b"dcentrald/0.9.0+git123\0"),
            ("0.9.0-beta.1", b"dcentrald/0.9.0-beta.1\0dcentrald/0.9.0-beta.2\0"),
            ("0.9.0-beta", b"dcentrald/0.9.0-betaConfigPool\0"),
            ("0.9.0", b"dcentrald/0.9.0.1\0"),
            ("0.9.0", b"dcentrald/0.9.0-\0"),
            ("0.9.0", b"dcentrald/0.9.0:other\0"),
        )
        for expected, binary in cases:
            with self.subTest(expected=expected, binary=binary), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), metadata=expected.encode() + b"\n", binary=binary)
                with self.assertRaisesRegex(ValueError, "version strings"):
                    gate.verify(image, expected)

    def test_cli_refuses_and_packager_checks_staged_payload_before_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary))
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / "lib/rootfs_package_version.py"), "--rootfs", str(image), "--version", "0.9.1"],
                check=False, capture_output=True, text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("actual packaged runtime version", result.stderr)
        script = (SCRIPTS / "package_sysupgrade.sh").read_text()
        copy = script.index('cp "$ROOTFS" "$SYSUPGRADE_DIR/root"')
        check = script.index('python3 "$SCRIPT_DIR/lib/rootfs_package_version.py"')
        manifest = script.index('cat > "$SYSUPGRADE_DIR/MANIFEST.json"', check)
        self.assertLess(copy, check)
        self.assertLess(check, manifest)
        self.assertIn('--rootfs "$SYSUPGRADE_DIR/root" --version "$PACKAGE_VERSION"', script)
        self.assertNotIn('BUILD_TARGET_DIR="$FIRMWARE_DIR/buildroot/output/target"', script)


if __name__ == "__main__":
    unittest.main()
