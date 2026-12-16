#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Ordinary-file regression checks for the populated ePIC UMC source SD."""

from pathlib import Path
import shutil
import tarfile
from tempfile import TemporaryDirectory
import unittest

import build_epic_umc_management_root as root
import build_epic_umc_source_sd as source


class SourceManagementTests(unittest.TestCase):
    def test_management_witness_options_are_atomic(self):
        with TemporaryDirectory() as base:
            parent = Path(base)
            output = parent / "sd"
            with self.assertRaisesRegex(ValueError, "public key, and ePIC rail together"):
                source.build_source_sd(parent, output, management_witness_directory=parent)
            self.assertFalse(output.exists())

    def test_filesystem_input_tar_normalizes_owner_and_keeps_links(self):
        with TemporaryDirectory() as base:
            parent = Path(base)
            tree = parent / "root"
            tree.mkdir()
            (tree / "regular").write_bytes(b"hello")
            (tree / "link").symlink_to("regular")
            output = parent / "tree.tar"
            root._root_tar(tree, output)
            with tarfile.open(output) as archive:
                for item in archive.getmembers():
                    self.assertEqual((item.uid, item.gid, item.mtime), (0, 0, root.EPOCH))
                self.assertEqual(archive.getmember("./link").linkname, "regular")

    @unittest.skipUnless(shutil.which("sfdisk") and shutil.which("sgdisk"), "GPT tools required")
    def test_primary_root_payload_and_secondary_zero_are_verified(self):
        with TemporaryDirectory() as base:
            work = Path(base)
            payloads = {"rootfs": b"first party root"}
            disk = source._make_disk(work, payloads, name=source.MANAGEMENT_IMAGE)
            partitions = source._readback(work, disk, payloads)
            backup = partitions[-1]
            self.assertEqual(backup["name"], "rootfs2")
            with disk.open("r+b") as stream:
                stream.seek(backup["first_lba"] * source.SECTOR)
                stream.write(b"x")
            with self.assertRaisesRegex(ValueError, "Unexpected data in rootfs2"):
                source._readback(work, disk, payloads)


if __name__ == "__main__":
    unittest.main()
