#!/usr/bin/env python3
"""Execute stock95 publisher env-config admission on real SquashFS inodes."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS / "lib"))
import stock95_target_runtime as runtime


@unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"), "SquashFS tools required")
class ActualBootEnvironmentABI(unittest.TestCase):
    def image(self, directory, *, data=None, mode=0o644, alias=False, symlink=False,
              missing=False, owner=0, compressor="gzip"):
        root = directory / "root"
        (root / "etc").mkdir(parents=True)
        config = root / "etc/fw_env.config"
        if symlink:
            config.symlink_to("/etc/hostname")
        elif not missing:
            config.write_bytes(runtime.FW_ENV_CONFIG_BYTES if data is None else data)
            config.chmod(mode)
            if alias:
                os.link(config, root / "etc/other-config-name")
        output = directory / "rootfs.squashfs"
        command = ["mksquashfs", str(root), str(output), "-all-root", "-noappend", "-no-progress",
                   "-processors", "1", "-no-xattrs", "-comp", compressor]
        if owner:
            command += ["-force-uid", str(owner)]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return output

    def verify(self, image):
        return runtime.verify_boot_environment(runtime.Squashfs(image))

    def test_canonical_real_inode_is_accepted_gzip_and_xz(self):
        for compressor in ("gzip", "xz"):
            with self.subTest(compressor=compressor), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), compressor=compressor)
                record = self.verify(image)
                self.assertEqual(record["size"], 72)
                self.assertEqual(record["mode"], "0644")
                self.assertEqual((record["uid"], record["gid"], record["nlink"]), (0, 0, 1))
                self.assertFalse((Path(temporary) / "squashfs-root").exists())

    def test_0600_and_historical_0755_modes_refuse_before_sealing(self):
        for mode in (0o600, 0o755):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), mode=mode)
                with self.assertRaisesRegex(ValueError, "0644"):
                    self.verify(image)

    def test_wrong_copy_offset_erase_size_and_sector_count_refuse(self):
        expected = runtime.FW_ENV_CONFIG_BYTES
        for changed in (
            expected.replace(b"0x20000 0x20000 0x20000 1", b"0x40000 0x20000 0x20000 1"),
            expected.replace(b"0x20000 1", b"0x40000 1"),
            expected.replace(b"0x20000 1", b"0x20000 2"),
            expected.splitlines(keepends=True)[0],
            expected + b"\n",
        ):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), data=changed)
                with self.assertRaises(ValueError):
                    self.verify(image)

    def test_symlink_never_resolves_the_host_target(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary), symlink=True)
            with self.assertRaises(ValueError):
                self.verify(image)

    def test_hardlink_is_detected_in_image_not_hidden_by_single_path_extraction(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = self.image(Path(temporary), alias=True)
            # A normal listing/cat looks entirely valid. The independent
            # immutable-inode check must still reject its second link name.
            listing = runtime.Squashfs(image)
            self.assertEqual(listing.entry("etc/fw_env.config")["mode"], "-rw-r--r--")
            self.assertEqual(listing.read("etc/fw_env.config"), runtime.FW_ENV_CONFIG_BYTES)
            with self.assertRaisesRegex(ValueError, "exactly one link"):
                runtime.verify_boot_environment(listing)

    def test_missing_config_and_nonroot_image_owner_refuse(self):
        for changed in ({"missing": True}, {"owner": 123}):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temporary:
                image = self.image(Path(temporary), **changed)
                with self.assertRaises(ValueError):
                    self.verify(image)


if __name__ == "__main__":
    unittest.main()
