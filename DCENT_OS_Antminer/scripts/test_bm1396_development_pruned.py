#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""BM1396-specific custody keeps its canonical predecessor and exact scope."""
import copy
import unittest

import build_bm1396_sd_development as predecessor
import build_bm1396_sd_development_pruned as development
import test_ext2_fresh_development_pruned as fixtures


class PrunedBm1396Tests(unittest.TestCase):
    def tree(self):
        return fixtures.PrunedFreshExt2Tests().tree()

    def test_actual_alias_removal_is_only_new_deletion_allowance(self):
        before = self.tree()
        after = copy.deepcopy(before)
        del after["usr/bin/fw_setenv"]
        with self.assertRaises(ValueError):
            predecessor.check_changes(before, after)
        self.assertEqual(set(development.check_changes(before, after)), {"usr/bin/fw_setenv"})

    def test_retained_writer_and_other_alias_removal_are_refused(self):
        before = self.tree()
        with self.assertRaisesRegex(ValueError, "writer remains"):
            development.check_changes(before, before)
        before["usr/bin/other"] = before["usr/bin/fw_setenv"].copy()
        after = copy.deepcopy(before)
        del after["usr/bin/fw_setenv"]
        del after["usr/bin/other"]
        with self.assertRaises(ValueError):
            development.check_changes(before, after)

    def test_peer_account_library_and_ordinary_metadata_changes_remain_refused(self):
        before = self.tree()
        before["etc/passwd"] = before["usr/bin/fw_printenv"].copy()
        before["lib/libc.so"] = before["usr/bin/fw_printenv"].copy()
        for path, key, value in (("usr/bin/fw_printenv", "sha256", "b" * 64),
                                ("etc/passwd", "sha256", "c" * 64),
                                ("lib/libc.so", "mode", 0o777),
                                ("var/www", "uid", 0), ("tmp", "mode", 0o755)):
            with self.subTest(path=path):
                after = copy.deepcopy(before)
                del after["usr/bin/fw_setenv"]
                after[path][key] = value
                with self.assertRaises(ValueError):
                    development.check_changes(before, after)

    def test_regular_writer_and_dangling_alias_are_supported_but_not_directory(self):
        for row in ({"kind": "file", "bytes": 1, "sha256": "a" * 64, "mode": 0o755, "uid": 0, "gid": 0},
                    {"kind": "symlink", "target": "/missing", "mode": 0o777, "uid": 0, "gid": 0}):
            development.check_changes({"usr/bin/fw_setenv": row}, {})
        with self.assertRaisesRegex(ValueError, "directory or special"):
            development.check_changes({"usr/bin/fw_setenv": {"kind": "directory", "mode": 0o755, "uid": 0, "gid": 0}}, {})


if __name__ == "__main__":
    unittest.main()
