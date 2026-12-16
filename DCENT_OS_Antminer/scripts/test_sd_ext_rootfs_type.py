#!/usr/bin/env python3
"""Genuine ordinary-file ext2/ext3/ext4 fixtures and S9 SD payload/bootarg joins."""
from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sd_ext_rootfs_type import RootfsTypeError, detect_ext_type

TOOLS = ("mke2fs", "blkid")
FEATURES = {
    "ext2": "none,filetype,sparse_super,large_file",
    "ext3": "none,filetype,sparse_super,large_file,has_journal",
    "ext4": "none,filetype,sparse_super,large_file,has_journal,extent,64bit,flex_bg,metadata_csum",
}


def make_filesystem(path: Path, filesystem: str) -> bytes:
    with path.open("wb") as stream:
        stream.truncate(16 * 1024 * 1024)
    subprocess.run(
        ["mke2fs", "-q", "-F", "-t", filesystem, "-b", "1024", "-I", "256",
         "-O", FEATURES[filesystem], "-E", "lazy_itable_init=0,lazy_journal_init=0", str(path)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=True, timeout=30,
    )
    return path.read_bytes()


@unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), "mke2fs and blkid required")
class ExtRootfsTypeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sd-ext-type-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def test_real_ext_filesystems_keep_their_type_under_the_ext2_basename(self):
        for filesystem in FEATURES:
            with self.subTest(filesystem=filesystem):
                path = self.work / "rootfs.ext2"
                body = make_filesystem(path, filesystem)
                self.assertEqual(body[1080:1082], b"\x53\xef")
                self.assertEqual(detect_ext_type(path), filesystem)
                compressed = self.work / "rootfs.ext2.gz"
                compressed.write_bytes(gzip.compress(body, mtime=0))
                self.assertEqual(detect_ext_type(compressed), filesystem)

    def test_gzip_suffix_does_not_force_decompression_of_raw_ext3(self):
        path = self.work / "misleading.ext2.gz"
        make_filesystem(path, "ext3")
        self.assertEqual(detect_ext_type(path), "ext3")

    def test_truncated_gzip_is_not_accepted_from_its_valid_ext4_prefix(self):
        raw = make_filesystem(self.work / "raw.ext2", "ext4")
        path = self.work / "truncated.ext2.gz"
        path.write_bytes(gzip.compress(raw, mtime=0)[:-5])
        with self.assertRaises((EOFError, OSError)):
            detect_ext_type(path)

    def test_bad_gzip_crc_is_not_accepted_from_its_valid_ext4_prefix(self):
        raw = make_filesystem(self.work / "raw.ext2", "ext4")
        compressed = bytearray(gzip.compress(raw, mtime=0))
        compressed[-8] ^= 1
        path = self.work / "bad-crc.ext2.gz"
        path.write_bytes(compressed)
        with self.assertRaises(OSError):
            detect_ext_type(path)

    def test_unknown_content_is_not_guessed_from_ext2_name(self):
        path = self.work / "rootfs.ext2"
        path.write_bytes(b"not a filesystem\n")
        with self.assertRaises(RootfsTypeError):
            detect_ext_type(path)

    def test_decoded_size_limit_also_bounds_compressed_input(self):
        path = self.work / "oversize.ext2.gz"
        path.write_bytes(gzip.compress(b"x" * 2048, mtime=0))
        with self.assertRaises(RootfsTypeError):
            detect_ext_type(path, max_decoded_bytes=1024)

    def test_nonzero_probe_status_is_not_hidden_by_plausible_stdout(self):
        path = self.work / "rootfs.ext2"
        path.write_bytes(b"fixture")
        shim = self.work / "bin"
        shim.mkdir()
        command = shim / "blkid"
        command.write_text("#!/bin/sh\nprintf 'ext4\\n'\nexit 8\n")
        command.chmod(0o755)
        with mock.patch.dict(os.environ, PATH=str(shim) + os.pathsep + os.defpath):
            with self.assertRaises(RootfsTypeError):
                detect_ext_type(path)


BUILDER_TOOLS = TOOLS + ("mkimage", "dumpimage", "gzip", "mkfs.vfat", "sfdisk", "mcopy")


@unittest.skipUnless(all(shutil.which(tool) for tool in BUILDER_TOOLS), "S9 sandbox builder tools required")
class ExtRootfsBuilderTests(unittest.TestCase):
    def test_both_sd_boot_entries_select_the_actual_wrapped_filesystem(self):
        from test_sd_image_determinism import EPOCH, make_sandbox, run_builder
        for filesystem in FEATURES:
            with self.subTest(filesystem=filesystem), tempfile.TemporaryDirectory(prefix="sd-ext-builder-") as directory:
                work = Path(directory)
                firmware = make_sandbox(work)
                images = firmware / "buildroot/output/images"
                body = make_filesystem(images / "rootfs.ext2", filesystem)
                # Exercise both resolver branches: preferred compressed ext4,
                # raw ext2/ext3 converted to gzip by the real builder.
                if filesystem == "ext4":
                    (images / "rootfs.ext2.gz").write_bytes(gzip.compress(body, mtime=0))
                    (images / "rootfs.ext2").unlink()
                output = work / "output"
                result = run_builder(firmware, output, str(EPOCH))
                self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
                env = dict(line.split("=", 1) for line in (output / "uEnv.txt").read_text().splitlines() if "=" in line)
                self.assertIn("rootfstype=" + filesystem, env["bootargs"].split())
                self.assertIn("rw", env["bootargs"].split())
                self.assertEqual(env["uenvcmd"], env["sd_uenvcmd"])
                self.assertIn("bootm", env["uenvcmd"])
                wrapped = (output / "uramdisk.image.gz").read_bytes()
                self.assertEqual(wrapped[:4], bytes.fromhex("27051956"))
                self.assertEqual(gzip.decompress(wrapped[64:]), body)


if __name__ == "__main__":
    unittest.main()
