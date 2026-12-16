#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Explicit dashboard update joins without broadening fresh media custody."""
import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_ext2_current_development as development


class CurrentExt2Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="current-ext2-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def row(self, content=b"old server\n"):
        return {"kind": "file", "mode": 0o755, "uid": 0, "gid": 0,
                "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest(),
                "links": 1, "hardlinks": [development.SERVER]}

    def tree(self):
        return {development.SERVER: self.row(),
                "usr/bin/fw_setenv": {"kind": "symlink", "target": "fw_printenv",
                    "mode": 0o777, "uid": 0, "gid": 0},
                "usr/bin/fw_printenv": {"kind": "file", "bytes": 1, "sha256": "e" * 64,
                    "mode": 0o755, "uid": 0, "gid": 0},
                "etc/shadow": {"kind": "file", "bytes": 7, "sha256": "a" * 64,
                    "mode": 0o600, "uid": 0, "gid": 0},
                "usr/lib/libpython3.13.so.1.0": {"kind": "file", "sha256": "b" * 64},
                "tmp": {"kind": "directory", "mode": 0o1777, "uid": 0, "gid": 0},
                "var/www": {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33}}

    def selected(self, path):
        return SimpleNamespace(dashboard_server=path,
            dashboard_server_sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def source_args(self):
        project = development.native.PROJECT
        source = project / "output/rea-boot-enablement-20261018/am1-pyonly-candidate/context/output/images/rootfs.squashfs"
        if not source.is_file():
            self.skipTest("accepted genuine AM1 PY_ONLY packaging fixture unavailable")
        self.assertEqual(development.native.pin(source), {"bytes": 16822272,
            "sha256": "5e9c06270ed4d9def17fc16b003781db85dd01931389e2407edb35dbdf36fbae"})
        return SimpleNamespace(userspace_rootfs=source,
            userspace_rootfs_sha256="5e9c06270ed4d9def17fc16b003781db85dd01931389e2407edb35dbdf36fbae",
            userspace_public_key=project / "output/rea-lab-sd-20261018/authority/development-only.pub.pem",
            version="0.10.0")

    def test_exact_current_server_and_writer_cleanup_preserve_other_custody(self):
        selected = development.inode.pin(b"explicit replacement\n")
        for target in development.TARGETS:
            before = self.tree()
            after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER] = {**before[development.SERVER], **selected}
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "root/web/server.py"):
                    development.predecessor.check_changes(before, after, target)
                changes = development.check_changes(before, after, target, selected)
                self.assertEqual(set(changes), {development.SERVER, "usr/bin/fw_setenv"})
                self.assertEqual(after["var/www"], before["var/www"])
                self.assertEqual(after["tmp"], before["tmp"])

    def test_server_exception_cannot_change_metadata_or_accept_wrong_selected_bytes(self):
        selected = development.inode.pin(b"new server\n")
        for key, value in (("uid", 33), ("gid", 33), ("mode", 0o644), ("links", 2),
                           ("hardlinks", [development.SERVER, "root/other"]),
                           ("kind", "symlink"), ("sha256", "f" * 64), ("bytes", 1)):
            before = self.tree()
            after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER].update(selected)
            after[development.SERVER][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "dashboard replacement"):
                development.check_changes(before, after, "am1-s9se", selected)

    def test_exception_does_not_admit_accounts_libraries_other_links_or_owner_normalization(self):
        selected = development.inode.pin(b"new server\n")
        for name, key, value in (("etc/shadow", "sha256", "c" * 64),
                                 ("usr/lib/libpython3.13.so.1.0", "sha256", "d" * 64),
                                 ("usr/bin/fw_printenv", "sha256", "f" * 64),
                                 ("tmp", "mode", 0o755), ("var/www", "uid", 0)):
            before = self.tree()
            after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER].update(selected)
            after[name][key] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                development.check_changes(before, after, "am1-s15", selected)

    def test_source_server_must_be_present_ordinary_and_one_link(self):
        row = self.row()
        for changed in (None, {**row, "kind": "symlink"}, {**row, "links": 2},
                        {**row, "hardlinks": [development.SERVER, "elsewhere"]}):
            with self.subTest(row=changed), self.assertRaisesRegex(ValueError, "ordinary single-link"):
                development.server_row(changed, development.inode.pin(b"new\n"))

    def test_explicit_server_digest_and_path_are_bounded_direct_inputs(self):
        source = self.work / "server.py"
        source.write_bytes(b"print('explicit input')\n")
        args = self.selected(source)
        self.assertEqual(development.selected_server(args)[0], source.read_bytes())
        for digest in ("0" * 64, "A" * 64, "short"):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                development.selected_server(SimpleNamespace(dashboard_server=source, dashboard_server_sha256=digest))
        link = self.work / "alias.py"
        link.symlink_to(source)
        parent = self.work / "linked"
        parent.symlink_to(self.work, target_is_directory=True)
        for path in (link, parent / "server.py", self.work):
            with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                development.selected_server(SimpleNamespace(dashboard_server=path,
                    dashboard_server_sha256=args.dashboard_server_sha256))
        other = self.work / "hardlinked.py"
        os.link(source, other)
        with self.assertRaises(ValueError):
            development.selected_server(args)

    def test_verified_py_only_source_enters_exact_server_transition_without_relabeling(self):
        source_args = self.source_args()
        server = development.native.PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/root/web/server.py"
        content, selected = development.selected_server(self.selected(server))
        _, before, root, original = development.prepare_source(source_args, self.work, content, selected)
        self.assertEqual(original["board_target"], "am1-s9")
        self.assertEqual((root / "etc/dcentos/board_target").read_text().strip(), "am1-s9")
        self.assertEqual(before[development.SERVER]["sha256"],
            "7e974c93258ec14b371091106260d13951314055c26239802448be9fb156c7ff")
        after = development.inode.host_tree(root)
        expected = copy.deepcopy(before)
        expected[development.SERVER] = {**before[development.SERVER], **selected}
        expected[development.SERVER].pop("path")
        self.assertEqual(after, expected)
        self.assertEqual(development.metadata.ordinary_ledger(after), {
            "tmp": {"kind": "directory", "mode": 0o1777, "uid": 0, "gid": 0},
            "var/www": {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33}})
        self.assertTrue((root / "usr/lib/python3.13/argparse.py").is_file())
        self.assertFalse((root / "usr/lib/python3.13/argparse.pyc").exists())

    def test_wrong_authority_cannot_reach_server_install(self):
        args = self.source_args()
        args.userspace_public_key = development.native.WORKSPACE / "public-releases/dcent-os-release-assets/v0.9.0-beta.1/DCENTOS_BETA_RELEASE_ED25519.pub.pem"
        with patch.object(development, "install_server", side_effect=AssertionError("must not replace")), \
                self.assertRaises(ValueError):
            development.prepare_source(args, self.work, b"replacement", development.inode.pin(b"replacement"))
        root = self.work / "root"
        self.assertEqual((root / "etc/dcentos/board_target").read_text().strip(), "am1-s9")
        self.assertEqual(hashlib.sha256((root / development.SERVER).read_bytes()).hexdigest(),
            "7e974c93258ec14b371091106260d13951314055c26239802448be9fb156c7ff")
        self.assertFalse((root / "etc/dcentos/development-media.json").exists())

    def test_source_digest_refusal_precedes_extraction_and_replacement(self):
        source = self.work / "rootfs.squashfs"
        source.write_bytes(b"untrusted bytes")
        args = SimpleNamespace(userspace_rootfs=source, userspace_rootfs_sha256="0" * 64)
        with patch.object(development.metadata, "squash_tree", side_effect=AssertionError("must not decode")), \
                patch.object(development, "install_server", side_effect=AssertionError("must not replace")), \
                self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            development.prepare_source(args, self.work, b"new", development.inode.pin(b"new"))
        self.assertFalse((self.work / "root").exists())

    def test_stage_rejects_changed_or_linked_source_before_overwrite(self):
        root = self.work / "root"
        server = root / development.SERVER
        server.parent.mkdir(parents=True)
        server.write_bytes(b"original\n")
        before = development.inode.host_tree(root)
        server.write_bytes(b"changed\n")
        with self.assertRaisesRegex(ValueError, "changed after authentication"):
            development.install_server(root, before, b"new", development.inode.pin(b"new"))
        self.assertEqual(server.read_bytes(), b"changed\n")
        os.link(server, server.with_name("other.py"))
        linked = development.inode.host_tree(root)
        with self.assertRaisesRegex(ValueError, "ordinary single-link"):
            development.install_server(root, linked, b"new", development.inode.pin(b"new"))
        self.assertEqual(server.read_bytes(), b"changed\n")


if __name__ == "__main__":
    unittest.main()
