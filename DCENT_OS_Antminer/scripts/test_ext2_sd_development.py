#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Real held boot joins and ext2 ownership/materialization boundaries; no devices."""
import copy
import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_ext2_sd_development as development


class Ext2DevelopmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        report = development.native.WORKSPACE / ""
        if not report.is_file():
            raise unittest.SkipTest("held exact ext2 carrier readbacks absent")
        selected = {r["target"]: r["observed"] for r in json.loads(report.read_text())["results"]}
        cls.sources = {}
        for target in ("am1-s9se", "am1-s15"):
            record = selected[target]
            raw = Path(record["image_path"]).read_bytes()
            if hashlib.sha256(raw).hexdigest() != record["image_sha256"]:
                raise AssertionError("held carrier changed since authenticated readback")
            root, _, parts, _, _ = development.reader.native_contents(raw, target)
            cls.sources[target] = root, parts

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ext2-dev-test-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def tree(self, target="am1-s9se", root=None):
        original, _parts = self.sources[target]
        source = self.work / "source.ext2"
        source.write_bytes((root or original).fs.raw)
        return development.capture_tree(root or original, source, self.work)

    def test_only_existing_ext2_profiles_are_selected(self):
        self.assertEqual(development.TARGETS, {"am1-s9se", "am1-s9k", "am1-s15", "am1-t15"})
        for target in ("am1-s9", "am1-s9i", "am2-t17e", "am2-s17e", "S15"):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "exact existing"):
                development.build(SimpleNamespace(board_target=target))

    def test_actual_raw_boot_sources_derive_all_six_authenticated_assets(self):
        for target, (_, parts) in self.sources.items():
            with self.subTest(target=target):
                stage = self.work / target
                stage.mkdir()
                raw, sources, joined = development.capture_boot(target, parts, stage)
                self.assertEqual(len(joined), 6)
                self.assertEqual(set(raw), set(sources))
                for name, observed in joined.items():
                    self.assertEqual(observed, development.pin(parts[name]))

    def test_static_fpga_dtb_and_environment_substitution_fail_source_join(self):
        target = "am1-s15"
        for name in ("bm1391-system.bin", "devicetree.dtb", "uEnv.txt"):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.work) as directory:
                parts = dict(self.sources[target][1])
                parts[name] = b"coherent-looking replacement"
                with self.assertRaisesRegex(ValueError, "differ from authenticated carrier"):
                    development.capture_boot(target, parts, Path(directory))

    def test_changed_raw_kernel_cannot_derive_a_known_carrier(self):
        read = development.runtime.regular_bytes

        def changed(path, maximum, **kwargs):
            content = read(path, maximum, **kwargs)
            return content[:-1] + bytes([content[-1] ^ 1]) if path.name == "uImage" else content

        with patch.object(development.runtime, "regular_bytes", side_effect=changed), self.assertRaises(ValueError):
            development.capture_boot("am1-s9se", self.sources["am1-s9se"][1], self.work)

    def test_materialization_preserves_actual_inode_bytes_modes_and_links(self):
        rows, contents, groups, sparse = self.tree()
        self.assertGreater(len(rows), 1000)
        self.assertEqual(len(sparse), 2)
        self.assertEqual(rows["usr/bin/dcentrald"]["hardlinks"], ["usr/bin/dcentrald", "usr/local/bin/dcentrald"])
        development.materialize(self.work / "root", rows, contents, groups)
        self.assertEqual(development.host_tree(self.work / "root"), rows)

    def test_current_dashboard_replaces_only_the_two_inherited_files(self):
        rows, contents, groups, _ = self.tree()
        root = self.work / "root"
        development.materialize(root, rows, contents, groups)
        frozen = development.source_inputs("am1-s9se")
        dashboard = development.current_dashboard("am1-s9se", frozen)
        self.assertEqual(set(dashboard), set(development.DASHBOARD_FILES))
        self.assertTrue(all(development.pin(body)["sha256"] != rows[name]["sha256"]
                            for name, body in dashboard.items()))

        foreign = copy.deepcopy(rows)
        foreign["root/web/server.py"]["hardlinks"].append("root/web/alias.py")
        with self.assertRaisesRegex(ValueError, "protected direct dashboard carrier"):
            development.install_current_dashboard(root, foreign, dashboard)
        self.assertEqual(development.host_tree(root), rows)

        expected = development.install_current_dashboard(root, rows, dashboard)
        self.assertEqual(development.host_tree(root), {**rows, **expected})
        for name, body in dashboard.items():
            self.assertEqual(expected[name], {**rows[name], **development.pin(body)})

    def test_original_inode_ownership_is_checked_before_materialization(self):
        for path in ("", "etc/shadow", "bin/sh"):
            with self.subTest(path=path):
                root = self.sources["am1-s9se"][0]
                raw = bytearray(root.fs.raw)
                number = root.fs.find(path) if path else 2
                at = root.fs.table * 4096 + (number - 1) * root.fs.inode_size
                struct.pack_into("<H", raw, at + 2, 1000)
                changed = development.reader.Root(type(root.fs)(bytes(raw)))
                with self.assertRaisesRegex(ValueError, "root-owned"):
                    self.tree(root=changed)

    def test_hardlink_count_cannot_hide_an_unobserved_alias(self):
        root = self.sources["am1-s9se"][0]
        raw = bytearray(root.fs.raw)
        number = root.fs.find("usr/bin/dcentrald")
        at = root.fs.table * 4096 + (number - 1) * root.fs.inode_size
        struct.pack_into("<H", raw, at + 26, 3)
        changed = development.reader.Root(type(root.fs)(bytes(raw)))
        with self.assertRaisesRegex(ValueError, "hardlink count|e2fsck"):
            self.tree(root=changed)

    def test_sparse_tool_exit_zero_without_exact_size_is_rejected(self):
        root = self.sources["am1-s9se"][0]
        inode = root.fs.find("usr/lib/libpython3.13.so.1.0")

        def incomplete(*args, **kwargs):
            if args[0] == "/usr/sbin/e2fsck":
                return b""
            self.assertEqual(args[2], f"dump <{inode}> inode-output")
            (Path(kwargs["cwd"]) / "inode-output").write_bytes(b"short")

        with patch.object(development.native, "command", side_effect=incomplete), self.assertRaisesRegex(ValueError, "exact bounded regular"):
            development.sparse_bytes(inode, root.fs.inode(inode), self.work / "source.ext2", self.work)

    def test_other_filesystem_features_are_rejected_by_unchanged_reader(self):
        root = self.sources["am1-s9se"][0]
        raw = bytearray(root.fs.raw)
        struct.pack_into("<I", raw, 1120, 0x42)
        with self.assertRaisesRegex(ValueError, "geometry/features"):
            type(root.fs)(bytes(raw))

    def test_account_and_inherited_library_mutations_are_not_allowed(self):
        before = {"etc/passwd": {"sha256": "original"}, "usr/lib/library.so": {"sha256": "original"}}
        for name in before:
            after = copy.deepcopy(before)
            after[name]["sha256"] = "changed"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unexpected inherited"):
                development.check_changes(before, after, "am1-s9se")

    def test_inherited_root_accepts_only_the_environment_writer_cleanup(self):
        writer, reader = "usr/bin/fw_setenv", "usr/bin/fw_printenv"
        before = {writer: {"kind": "symlink", "target": "fw_printenv"},
                  reader: {"kind": "file", "sha256": "original"}}
        after = {reader: before[reader]}
        for target in sorted(development.TARGETS):
            with self.subTest(target=target):
                self.assertEqual(development.check_inherited_root_changes(before, after, target),
                                 {writer: {"before": before[writer], "after": None}})
        with self.assertRaisesRegex(ValueError, "writer remains"):
            development.check_inherited_root_changes(before, before, "am1-s15")
        with self.assertRaisesRegex(ValueError, "preserve the read peer"):
            development.check_inherited_root_changes(before, {}, "am1-s15")
        invalid = {**before, writer: {"kind": "directory"}}
        with self.assertRaisesRegex(ValueError, "directory or special"):
            development.check_inherited_root_changes(invalid, after, "am1-s15")

    def test_invalid_carrier_stops_before_boot_capture_or_output_creation(self):
        carrier = self.work / "carrier.img"
        carrier.write_bytes(b"inert bundle image")
        carrier.with_suffix(".img.sig").write_bytes(bytes(64))
        carrier.with_suffix(".img.manifest.json").write_text("{}")
        args = SimpleNamespace(board_target="am1-s9se", development_key=self.work / "key",
                               development_public_key=self.work / "public", carrier_public_key=self.work / "carrier-public",
                               job_root=self.work / "job", carrier=carrier, carrier_version="0.9.0")
        with patch.object(os, "geteuid", return_value=0), \
                patch.object(development.common, "development_authority", return_value=b"key"), \
                patch.object(development.reader, "validate_current_native_release", side_effect=ValueError("wrong target/signature")), \
                patch.object(development, "capture_boot", side_effect=AssertionError("must not derive")), \
                self.assertRaisesRegex(ValueError, "wrong target/signature"):
            development.build(args)
        self.assertFalse(args.job_root.exists())


if __name__ == "__main__":
    unittest.main()
