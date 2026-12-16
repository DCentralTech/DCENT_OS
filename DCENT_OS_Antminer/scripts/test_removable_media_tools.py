#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exact writer-entry removal without following links or changing read peers."""
import os
import stat
import tempfile
import unittest
from pathlib import Path

from removable_media_tools import ENVIRONMENT_WRITER, remove_environment_writer


def peer_custody(path):
    info = path.lstat()
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, path.read_bytes())


def install_writer_fixture(root, content=b"libubootenv read/write executable fixture"):
    peer = root / "usr/bin/fw_printenv"
    peer.parent.mkdir(parents=True, exist_ok=True)
    peer.write_bytes(content)
    peer.chmod(0o755)
    (root / ENVIRONMENT_WRITER).symlink_to("fw_printenv")
    return peer_custody(peer)


class EnvironmentWriterCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sd-writer-cleanup-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "root"
        self.root.mkdir()

    def test_actual_buildroot_alias_removed_with_read_peer_inode_and_bytes_unchanged(self):
        expected = install_writer_fixture(self.root)
        remove_environment_writer(self.root)
        self.assertFalse((self.root / ENVIRONMENT_WRITER).is_symlink())
        self.assertFalse((self.root / ENVIRONMENT_WRITER).exists())
        self.assertEqual(peer_custody(self.root / "usr/bin/fw_printenv"), expected)

    def test_absolute_relative_and_dangling_final_links_are_unlinked_without_following(self):
        outside = self.base / "outside-canary"
        outside.write_bytes(b"outside content")
        outside.chmod(0o640)
        original = peer_custody(outside)
        for target in (str(outside), "../../../outside-canary", "missing-peer", "fw_setenv"):
            with self.subTest(target=target):
                path = self.root / ENVIRONMENT_WRITER
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(target)
                remove_environment_writer(self.root)
                self.assertFalse(path.is_symlink())
                self.assertEqual(peer_custody(outside), original)

    def test_direct_regular_writer_removed_without_peer_or_basename_search(self):
        path = self.root / ENVIRONMENT_WRITER
        path.parent.mkdir(parents=True)
        path.write_bytes(b"standalone writer")
        unrelated = self.root / "usr/bin/fw_setenv.backup"
        unrelated.write_bytes(b"unrelated")
        remove_environment_writer(self.root)
        self.assertFalse(path.exists())
        self.assertEqual(unrelated.read_bytes(), b"unrelated")

    def test_absent_entry_and_absent_parents_do_not_create_files(self):
        remove_environment_writer(self.root)
        self.assertEqual(list(self.root.iterdir()), [])
        (self.root / "usr/bin").mkdir(parents=True)
        remove_environment_writer(self.root)
        self.assertEqual(list((self.root / "usr/bin").iterdir()), [])

    def test_directory_and_special_writer_entries_are_refused(self):
        path = self.root / ENVIRONMENT_WRITER
        path.parent.mkdir(parents=True)
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "regular file or final symlink"):
            remove_environment_writer(self.root)
        self.assertTrue(path.is_dir())
        path.rmdir()
        os.mkfifo(path)
        with self.assertRaisesRegex(ValueError, "regular file or final symlink"):
            remove_environment_writer(self.root)
        self.assertTrue(stat.S_ISFIFO(path.lstat().st_mode))

    def test_symlinked_parent_or_root_never_removes_an_outside_entry(self):
        outside = self.base / "outside"
        (outside / "bin").mkdir(parents=True)
        canary = outside / "bin/fw_setenv"
        canary.write_bytes(b"outside writer canary")
        expected = peer_custody(canary)
        (self.root / "usr").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "direct directory"):
            remove_environment_writer(self.root)
        alias = self.base / "root-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ordinary private root"):
            remove_environment_writer(alias)
        self.assertEqual(peer_custody(canary), expected)


if __name__ == "__main__":
    unittest.main()
