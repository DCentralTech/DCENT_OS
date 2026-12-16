#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact BM1396 source joins and new development-entry boundaries; no devices."""
import copy
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_bm1396_sd_development as development


class Bm1396DevelopmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = development.native.WORKSPACE / ""
        if not path.is_file():
            raise unittest.SkipTest("held authenticated BM1396 boot joins absent")
        cls.parts = {}
        for row in json.loads(path.read_text())["cases"]:
            files = {}
            for name, expected in row["derived_boot_matches_carrier"].items():
                value = (Path(row["private_derivation"]) / "derived" / name).read_bytes()
                if development.inode.pin(value) != expected:
                    raise AssertionError("boot reference changed since signed carrier join")
                files[name] = value
            cls.parts[row["target"]] = files

    def test_expected_writer_removal_retains_the_read_peer(self):
        writer = "usr/bin/fw_setenv"
        read_peer = "usr/bin/fw_printenv"
        read_record = {"kind": "file", "sha256": "original"}
        after = {read_peer: read_record}
        for kind in ("file", "symlink"):
            with self.subTest(kind=kind):
                writer_record = {"kind": kind}
                before = {writer: writer_record, **after}
                self.assertEqual(development.check_changes(before, after),
                                 {writer: {"before": writer_record, "after": None}})
                with self.assertRaisesRegex(ValueError, "preserve the read peer"):
                    development.check_changes(before, {read_peer: {"kind": "file", "sha256": "changed"}})
                with self.assertRaisesRegex(ValueError, "writer remains"):
                    development.check_changes(before, before)
        with self.assertRaisesRegex(ValueError, "directory or special entry"):
            development.check_changes({writer: {"kind": "directory"}, **after}, after)

    @classmethod
    def ext_fixture(cls):
        path = development.native.PROJECT / "output/bm1396-development-20261018/am2-s17e-inherited-trial1/input-root.ext2"
        data = path.read_bytes()
        if development.inode.pin(data)["sha256"] != "8475da82ab7325332427af1a0801701fcd56621d699d6e1be66731786bf21a4e":
            raise AssertionError("authenticated S17e root fixture changed")
        return development.reader.ExtFiles(data)

    def test_real_ordinary_directories_preserve_sticky_mode_and_www_data_ownership(self):
        fs = self.ext_fixture()
        for path in ("tmp", "var/www"):
            number = fs.find(path)
            parent = 2 if path == "tmp" else fs.find("var")
            self.assertEqual(development.ordinary_empty_directory(fs, number, parent, path), {".": number, "..": parent})
        self.assertEqual(struct.unpack_from("<HH", fs.inode(fs.find("tmp"))), (0o41777, 0))
        self.assertEqual(struct.unpack_from("<H", fs.inode(fs.find("var/www")), 24)[0], 33)

    def test_real_empty_directory_rejects_records_allocation_and_behavioral_metadata(self):
        original = self.ext_fixture()
        number = original.find("var/www")
        inode_at = original.table * 4096 + (number - 1) * original.inode_size
        block = struct.unpack_from("<I", original.inode(number), 40)[0]
        block_at = block * 4096
        mutations = {
            "nonempty entry": (block_at + 8, b"x"),
            "wrong parent": (block_at + 12, struct.pack("<I", number)),
            "wrong dot": (block_at, struct.pack("<I", 2)),
            "invalid record length": (block_at + 4, b"\x00\x00"),
            "immutable flag": (inode_at + 32, struct.pack("<I", 0x10)),
            "external ACL": (inode_at + 104, struct.pack("<I", block)),
            "link count": (inode_at + 26, struct.pack("<H", 3)),
            "unallocated block": (original.block_bitmap * 4096 + block // 8,
                                  bytes([original.raw[original.block_bitmap * 4096 + block // 8] & ~(1 << (block % 8))])),
            "unallocated inode": (original.inode_bitmap * 4096 + (number - 1) // 8,
                                  bytes([original.raw[original.inode_bitmap * 4096 + (number - 1) // 8] & ~(1 << ((number - 1) % 8))])),
        }
        parent = original.find("var")
        for name, (offset, value) in mutations.items():
            with self.subTest(name=name):
                data = bytearray(original.raw)
                data[offset:offset + len(value)] = value
                fs = copy.copy(original)
                fs.raw = bytes(data)
                with self.assertRaises(ValueError):
                    development.ordinary_empty_directory(fs, number, parent, "var/www")

    def test_full_observer_rejects_nonroot_file_symlink_and_inode_flags_acl(self):
        original = self.ext_fixture()
        # Top-level mutations stop before sparse inherited library decoding.
        cases = [(2, 32, struct.pack("<I", 0x20)), (2, 104, struct.pack("<I", 42)),
                 (original.find("bin/busybox"), 2, struct.pack("<H", 33)),
                 (original.find("bin/ash"), 24, struct.pack("<H", 33))]
        for number, field, value in cases:
            with self.subTest(inode=number, field=field):
                data = bytearray(original.raw)
                offset = original.table * 4096 + (number - 1) * original.inode_size + field
                data[offset:offset + len(value)] = value
                fs = copy.copy(original)
                fs.raw = bytes(data)
                path = self.work / "malformed.ext2"
                path.write_bytes(fs.raw)
                with self.assertRaises(ValueError):
                    development.capture_tree(development.reader.current.Root(fs), path, self.work)

    def test_current_pinned_fresh_base_keeps_www_data_and_complete_link_custody(self):
        path = development.native.PROJECT / "output/rea-boot-enablement-20261018/buildroot/output/images/rootfs.squashfs"
        data = path.read_bytes()
        self.assertEqual(development.inode.pin(data)["sha256"], "3ba30abd4c911ff56d93e746005285857a17f0e9e5e3f88812b4429b06fb1bdb")
        rows, contents, groups = development.squash_tree(data)
        self.assertEqual(rows["var/www"], {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33})
        self.assertEqual(rows["tmp"]["mode"], 0o1777)
        self.assertEqual(len(rows), 1483)
        self.assertEqual(set(development.ordinary_ledger(rows)), {"tmp", "var/www"})
        for number, names in groups.items():
            for name in names:
                self.assertEqual(rows[name]["links"], len(names))
                if rows[name]["kind"] == "file":
                    self.assertEqual(development.inode.pin(contents[number])["sha256"], rows[name]["sha256"])

    def test_optional_root_requires_exact_digest_and_squashfs_format(self):
        source = self.work / "source"
        source.write_bytes(b"unsigned, different format")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            development.common.userspace_input(SimpleNamespace(userspace_rootfs=source, userspace_rootfs_sha256="0" * 64), b"inherited")
        with self.assertRaises(ValueError):
            development.squash_tree(source.read_bytes())
        with self.assertRaisesRegex(ValueError, "required together"):
            development.common.userspace_input(SimpleNamespace(userspace_rootfs=source, userspace_rootfs_sha256=None), b"inherited")

    def test_family_cleanup_permits_only_declared_file_deletion(self):
        before = {"usr/sbin/nandwrite": {"kind": "file", "sha256": "original", "uid": 0},
                  "etc/init.d/S99upgrade": {"kind": "file", "sha256": "original", "uid": 0},
                  "usr/lib/retained.so": {"kind": "file", "sha256": "original", "uid": 0}}
        retained = {"usr/lib/retained.so": before["usr/lib/retained.so"]}
        self.assertEqual(set(development.check_changes(before, retained)), {"usr/sbin/nandwrite", "etc/init.d/S99upgrade"})
        for changed in ({}, {**retained, "usr/sbin/nandwrite": {"kind": "file", "sha256": "replacement", "uid": 0}}):
            with self.assertRaisesRegex(ValueError, "unexpected inherited BM1396"):
                development.check_changes(before, changed)

    def test_owner_creation_context_keeps_protected_files_0644_and_restores_umask(self):
        previous = os.umask(0o002)
        try:
            with self.assertRaisesRegex(RuntimeError, "stop"), development.creation_mask():
                file = self.work / "new-identity"
                file.write_text("new protected metadata")
                self.assertEqual(file.stat().st_mode & 0o7777, 0o644)
                raise RuntimeError("stop")
            observed = os.umask(0o002)
            self.assertEqual(observed, 0o002)
        finally:
            os.umask(previous)

    def test_only_format_owned_empty_lost_found_directory_may_be_added(self):
        expected = {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}
        self.assertEqual(set(development.check_changes({}, {"lost+found": expected})), {"lost+found"})
        for changed in ({**expected, "uid": 33}, {**expected, "mode": 0o777}):
            with self.assertRaisesRegex(ValueError, "unexpected inherited BM1396"):
                development.check_changes({}, {"lost+found": changed})

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="bm1396-development-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def test_both_real_raw_tuples_join_the_six_exact_carrier_outputs(self):
        for target, parts in self.parts.items():
            stage = self.work / target
            stage.mkdir()
            files, inputs, joined = development.capture_boot(target, parts, stage)
            self.assertEqual(len(joined), 6)
            self.assertEqual(len(inputs), 3)
            for name in joined:
                self.assertEqual(files[name], parts[name])

    def test_foreign_fpga_dma_dtb_and_sibling_command_line_cannot_join(self):
        parts = self.parts["am2-s17e"]
        replacements = {"bm1396-system.bin": b"C43 or BM1397 fabric is different",
                        "devicetree.dtb": parts["devicetree.dtb"][:-1] + bytes([parts["devicetree.dtb"][-1] ^ 1]),
                        "uEnv.txt": self.parts["am2-t17e"]["uEnv.txt"]}
        for name, value in replacements.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.work) as directory:
                changed = {**parts, name: value}
                with self.assertRaisesRegex(ValueError, "derived boot differs"):
                    development.capture_boot("am2-s17e", changed, Path(directory))

    def test_modified_raw_boot_fails_existing_resident_pin(self):
        read = development.runtime.regular_bytes

        def altered(path, maximum, **kwargs):
            data = read(path, maximum, **kwargs)
            return data[:-1] + bytes([data[-1] ^ 1]) if path.name == "BOOT.bin" else data

        with patch.object(development.runtime, "regular_bytes", side_effect=altered), self.assertRaises(ValueError):
            development.capture_boot("am2-t17e", self.parts["am2-t17e"], self.work)

    def test_bm1397_c43_and_alias_names_stop_before_any_authority_or_file_access(self):
        for target in ("am2-s17", "am2-s17p", "am1-s9se", "am2-s17e-zynq", "S17e"):
            with self.subTest(target=target), \
                    patch.object(development.os, "geteuid", side_effect=AssertionError("must stop before staging")), \
                    self.assertRaisesRegex(ValueError, "exact BM1396"):
                development.build(SimpleNamespace(board_target=target))

    def test_invalid_carrier_cannot_derive_boot_or_create_a_job(self):
        carrier = self.work / "carrier.img"
        carrier.write_bytes(b"inert bundle image")
        carrier.with_suffix(".img.sig").write_bytes(bytes(64))
        carrier.with_suffix(".img.manifest.json").write_text("{}")
        args = SimpleNamespace(board_target="am2-t17e", development_key=self.work / "key",
            development_public_key=self.work / "public", carrier_public_key=self.work / "carrier-public",
            carrier=carrier, carrier_version="0.9.0", job_root=self.work / "job")
        with patch.object(development.os, "geteuid", return_value=0), \
                patch.object(development.common, "development_authority", return_value=b"key"), \
                patch.object(development.reader, "validate_bm1396_image", side_effect=ValueError("signature/target mismatch")), \
                patch.object(development, "capture_boot", side_effect=AssertionError("must not derive")), \
                self.assertRaisesRegex(ValueError, "signature/target mismatch"):
            development.build(args)
        self.assertFalse(args.job_root.exists())

    def test_dashboard_source_scope_restores_the_previous_value_after_failure(self):
        with patch.dict(os.environ, {"DCENT_RELEASE_DASHBOARD_DIR": "original"}):
            with self.assertRaisesRegex(RuntimeError, "stop"), development.dashboard(self.work):
                self.assertEqual(os.environ["DCENT_RELEASE_DASHBOARD_DIR"], str(self.work))
                raise RuntimeError("stop")
            self.assertEqual(os.environ["DCENT_RELEASE_DASHBOARD_DIR"], "original")

    def test_inherited_accounts_and_libraries_cannot_be_changed_by_family_composition(self):
        before = {"etc/passwd": {"sha256": "original", "uid": 0},
                  "usr/lib/libpython3.13.so.1.0": {"sha256": "original", "uid": 0}}
        for name in before:
            changed = copy.deepcopy(before)
            changed[name]["uid"] = 33
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unexpected inherited BM1396"):
                development.check_changes(before, changed)


if __name__ == "__main__":
    unittest.main()
