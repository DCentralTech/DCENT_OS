#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Explicit recovery HTML joins preserve authenticated userspace custody."""
import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_ext2_recovery_development as development
import test_ext2_current_development as fixtures


class RecoveryExt2Tests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="recovery-ext2-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.fixture = fixtures.CurrentExt2Tests()

    def tree(self):
        rows = self.fixture.tree()
        rows[development.RECOVERY] = {"kind": "file", "mode": 0o644, "uid": 0, "gid": 0,
            **development.inode.pin(b"old recovery"), "links": 1, "hardlinks": [development.RECOVERY]}
        return rows

    def selected(self, path):
        return SimpleNamespace(dashboard_recovery=path,
            dashboard_recovery_sha256=hashlib.sha256(path.read_bytes()).hexdigest())

    def test_exact_additional_html_delta_rejected_by_predecessor_and_preserves_full_ledger(self):
        server, recovery = development.inode.pin(b"server"), development.inode.pin(b"recovery")
        for target in development.TARGETS:
            before = self.tree(); after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER].update(server)
            after[development.RECOVERY].update(recovery)
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "root/web/static/recovery.html"):
                    development.predecessor.check_changes(before, after, target, server)
                self.assertEqual(set(development.check_changes(before, after, target, server, recovery)),
                                 {development.SERVER, development.RECOVERY, "usr/bin/fw_setenv"})

    def test_html_exception_rejects_metadata_link_or_selected_byte_mismatch(self):
        server, recovery = development.inode.pin(b"server"), development.inode.pin(b"recovery")
        for key, value in (("uid", 33), ("gid", 33), ("mode", 0o755), ("links", 2),
                           ("hardlinks", [development.RECOVERY, "elsewhere"]),
                           ("kind", "symlink"), ("sha256", "f" * 64), ("bytes", 1)):
            before = self.tree(); after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER].update(server); after[development.RECOVERY].update(recovery)
            after[development.RECOVERY][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "recovery replacement"):
                development.check_changes(before, after, "am1-s9se", server, recovery)
        for source in (None, {**self.tree()[development.RECOVERY], "kind": "symlink"},
                       {**self.tree()[development.RECOVERY], "links": 2}):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "ordinary single-link"):
                development.recovery_row(source, recovery)

    def test_html_exception_cannot_change_accounts_libraries_read_peer_or_special_owners(self):
        server, recovery = development.inode.pin(b"server"), development.inode.pin(b"recovery")
        for name, key, value in (("etc/shadow", "sha256", "c" * 64),
                                 ("usr/lib/libpython3.13.so.1.0", "sha256", "d" * 64),
                                 ("usr/bin/fw_printenv", "sha256", "f" * 64),
                                 ("tmp", "mode", 0o755), ("var/www", "uid", 0),
                                 ("root/web/static/another.html", "sha256", "b" * 64)):
            before = self.tree(); after = copy.deepcopy(before)
            del after["usr/bin/fw_setenv"]
            after[development.SERVER].update(server); after[development.RECOVERY].update(recovery)
            if name not in after:
                after[name] = {"kind": "file", "bytes": 1, "sha256": "a" * 64}
            after[name][key] = value
            with self.subTest(path=name), self.assertRaisesRegex(ValueError, "read peer|unexpected inherited userspace mutation"):
                development.check_changes(before, after, "am1-s15", server, recovery)

    def test_explicit_html_sha_type_size_symlink_and_hardlink_inputs(self):
        source = self.work / "recovery.html"; source.write_bytes(b"<html>Explicit input</html>")
        args = self.selected(source)
        self.assertEqual(development.selected_recovery(args)[0], source.read_bytes())
        for value in ("0" * 64, "A" * 64, "short"):
            with self.subTest(digest=value), self.assertRaises(ValueError):
                development.selected_recovery(SimpleNamespace(dashboard_recovery=source, dashboard_recovery_sha256=value))
        link = self.work / "alias"; link.symlink_to(source)
        parent = self.work / "linked-parent"; parent.symlink_to(self.work, target_is_directory=True)
        for path in (link, parent / source.name, self.work):
            with self.subTest(path=path), self.assertRaises((ValueError, OSError)):
                development.selected_recovery(SimpleNamespace(dashboard_recovery=path,
                    dashboard_recovery_sha256=args.dashboard_recovery_sha256))
        source.write_bytes(b"x" * (1024 * 1024 + 1))
        with self.assertRaises(ValueError):
            development.selected_recovery(self.selected(source))
        source.write_bytes(b"ordinary"); os.link(source, self.work / "other.html")
        with self.assertRaises(ValueError):
            development.selected_recovery(self.selected(source))

    def test_actual_authenticated_source_has_only_explicit_server_and_recovery_changes(self):
        args = self.fixture.source_args()
        server = development.native.PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/root/web/server.py"
        content, selected = development.selected_server(self.fixture.selected(server))
        html = development.native.PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/root/web/static/recovery.html"
        html_content, html_selected = development.selected_recovery(self.selected(html))
        _, before, root, original = development.prepare_source(args, self.work, content, selected, html_content, html_selected)
        self.assertEqual(original["board_target"], "am1-s9")
        self.assertEqual((root / "etc/dcentos/board_target").read_text().strip(), "am1-s9")
        self.assertEqual(before[development.RECOVERY]["sha256"], "0b71b8263b955ca1a4d9001a6638e0c7e7223028600b301e761e3f1ec5c29429")
        after = development.inode.host_tree(root)
        expected = copy.deepcopy(before)
        expected[development.SERVER] = development.server_row(before[development.SERVER], selected)
        expected[development.RECOVERY] = development.recovery_row(before[development.RECOVERY], html_selected)
        self.assertEqual(after, expected)
        self.assertEqual((after[development.RECOVERY]["uid"], after[development.RECOVERY]["gid"], after[development.RECOVERY]["mode"]), (0, 0, 0o644))
        self.assertEqual(after["var/www"]["uid"], 33)
        self.assertEqual(after["tmp"]["mode"], 0o1777)

    def test_wrong_production_authority_cannot_reach_either_replacement(self):
        args = self.fixture.source_args()
        args.userspace_public_key = development.native.WORKSPACE / "public-releases/dcent-os-release-assets/v0.9.0-beta.1/DCENTOS_BETA_RELEASE_ED25519.pub.pem"
        with patch.object(development.predecessor, "install_server", side_effect=AssertionError("server overwrite")), \
             patch.object(development, "install_recovery", side_effect=AssertionError("HTML overwrite")), \
             self.assertRaises(ValueError):
            development.prepare_source(args, self.work, b"server", development.inode.pin(b"server"), b"html", development.inode.pin(b"html"))
        self.assertEqual(hashlib.sha256((self.work / "root" / development.RECOVERY).read_bytes()).hexdigest(),
                         "0b71b8263b955ca1a4d9001a6638e0c7e7223028600b301e761e3f1ec5c29429")

    def test_source_digest_refusal_precedes_decode_and_both_installers(self):
        source = self.work / "untrusted.squashfs"; source.write_bytes(b"untrusted")
        args = SimpleNamespace(userspace_rootfs=source, userspace_rootfs_sha256="0" * 64)
        with patch.object(development.metadata, "squash_tree", side_effect=AssertionError("decode")), \
             patch.object(development.predecessor, "install_server", side_effect=AssertionError("server overwrite")), \
             patch.object(development, "install_recovery", side_effect=AssertionError("HTML overwrite")), \
             self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            development.prepare_source(args, self.work, b"server", {}, b"html", {})
        self.assertFalse((self.work / "root").exists())

    def test_authenticated_html_cannot_change_or_gain_alias_before_overwrite(self):
        root = self.work / "root"; path = root / development.RECOVERY; path.parent.mkdir(parents=True)
        path.write_bytes(b"original"); path.chmod(0o644)
        before = development.inode.host_tree(root)
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed after authentication"):
            development.install_recovery(root, before, b"new", development.inode.pin(b"new"))
        os.link(path, path.with_name("alias"))
        with self.assertRaisesRegex(ValueError, "ordinary single-link"):
            development.install_recovery(root, development.inode.host_tree(root), b"new", development.inode.pin(b"new"))
        self.assertEqual(path.read_bytes(), b"changed")


if __name__ == "__main__":
    unittest.main()
