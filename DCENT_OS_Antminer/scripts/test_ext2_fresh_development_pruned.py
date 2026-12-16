#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Narrow v2 custody exception without changing the sealed v1 constructor."""
import copy
import unittest

import build_ext2_fresh_development as predecessor
import build_ext2_fresh_development_pruned as development


class PrunedFreshExt2Tests(unittest.TestCase):
    def tree(self):
        return {"usr/bin/fw_setenv": {"kind": "symlink", "target": "fw_printenv",
                    "uid": 0, "gid": 0, "mode": 0o777},
                "usr/bin/fw_printenv": {"kind": "file", "bytes": 8, "sha256": "e" * 64,
                    "mode": 0o755, "uid": 0, "gid": 0},
                "tmp": {"kind": "directory", "mode": 0o1777, "uid": 0, "gid": 0},
                "var/www": {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33}}

    def test_exact_alias_deletion_passes_v2_and_fails_sealed_predecessor(self):
        for target in development.TARGETS:
            before = self.tree()
            after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    predecessor.check_changes(before, after, target)
                changes = development.check_changes(before, after, target)
                self.assertEqual(set(changes), {"usr/bin/fw_setenv"})

    def test_regular_and_dangling_alias_deletions_need_no_read_peer(self):
        for row in ({"kind": "symlink", "target": "/missing", "mode": 0o777, "uid": 0, "gid": 0},
                    {"kind": "file", "bytes": 1, "sha256": "a" * 64, "mode": 0o755, "uid": 0, "gid": 0}):
            with self.subTest(kind=row["kind"]):
                development.check_changes({"usr/bin/fw_setenv": row}, {}, "am1-s9se")

    def test_other_symlink_deletion_and_read_peer_mutation_are_rejected(self):
        before = self.tree()
        before["usr/bin/unrelated"] = copy.deepcopy(before["usr/bin/fw_setenv"])
        for defect in ("other-alias", "peer-bytes", "peer-mode", "www-owner", "tmp-mode"):
            with self.subTest(defect=defect):
                after = copy.deepcopy(before)
                del after["usr/bin/fw_setenv"]
                if defect == "other-alias":
                    del after["usr/bin/unrelated"]
                elif defect == "peer-bytes":
                    after["usr/bin/fw_printenv"]["sha256"] = "f" * 64
                elif defect == "peer-mode":
                    after["usr/bin/fw_printenv"]["mode"] = 0o644
                elif defect == "www-owner":
                    after["var/www"]["uid"] = 0
                else:
                    after["tmp"]["mode"] = 0o755
                with self.assertRaises(ValueError):
                    development.check_changes(before, after, "am1-s9se")

    def test_directory_deletion_or_writer_retarget_is_not_pruning(self):
        before = self.tree()
        after = copy.deepcopy(before)
        with self.assertRaisesRegex(ValueError, "writer remains"):
            development.check_changes(before, after, "am1-s9se")
        after["usr/bin/fw_setenv"]["target"] = "other"
        with self.assertRaises(ValueError):
            development.check_changes(before, after, "am1-s9se")
        before["usr/bin/fw_setenv"] = {"kind": "directory", "mode": 0o755, "uid": 0, "gid": 0}
        del after["usr/bin/fw_setenv"]
        with self.assertRaisesRegex(ValueError, "directory or special"):
            development.check_changes(before, after, "am1-s9se")


if __name__ == "__main__":
    unittest.main()
