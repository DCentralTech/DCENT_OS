#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Fresh AM1 entry boundaries, actual held boot joins and metadata custody."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_ext2_fresh_development as development


class FreshExt2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        project = development.native.PROJECT
        fixtures = [project / "output/rea-boot-enablement-20261018/buildroot/output/images/rootfs.squashfs",
                    development.native.WORKSPACE / ""]
        if any(not path.is_file() for path in fixtures):
            raise unittest.SkipTest("held authenticated firmware fixtures unavailable")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="fresh-ext2-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)

    def source_args(self, path):
        return SimpleNamespace(userspace_rootfs=path,
            userspace_rootfs_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), version="0.10.0",
            userspace_public_key=development.native.PROJECT /
                "output/rea-lab-sd-20261018/authority/development-only.pub.pem")

    def am2_fixture(self):
        path = development.native.PROJECT / "output/rea-boot-enablement-20261018/buildroot/output/images/rootfs.squashfs"
        self.assertEqual(development.inode.pin(path.read_bytes())["sha256"],
                         "3ba30abd4c911ff56d93e746005285857a17f0e9e5e3f88812b4429b06fb1bdb")
        return path

    def am1_fixture(self):
        evidence = development.native.WORKSPACE / ""
        if not evidence.is_file():
            self.skipTest("accepted genuine S9 base receipt unavailable")
        receipt = json.loads(evidence.read_text())
        self.assertEqual(receipt["status"], "passed")
        path = Path(receipt["rootfs"]["path"])
        self.assertEqual(development.inode.pin(path.read_bytes()),
                         {"bytes": 18046976, "sha256": "27091b232e31aa7fc592e53011e4f7baa8f71c78a422fd76e819afe7e653025d"})
        return path

    def test_accepted_genuine_s9_source_verifies_before_any_target_transition(self):
        content, rows, root, original = development.capture_source(self.source_args(self.am1_fixture()), self.work)
        self.assertEqual(original["board_target"], "am1-s9")
        self.assertEqual((root / "etc/dcentos/board_target").read_text().strip(), "am1-s9")
        self.assertEqual(len(rows), 1407)
        self.assertEqual(development.metadata.ordinary_ledger(rows), {
            "tmp": {"kind": "directory", "mode": 0o1777, "uid": 0, "gid": 0},
            "var/www": {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33}})
        self.assertEqual(len(content), 18046976)
        self.assertEqual(development.inode.pin((root / "sbin/init").read_bytes())["sha256"],
                         "cc7e357832197cb94e66967996b190379e8921a84125a88abe6e7f111e8eabd2")

    def test_genuine_source_rejects_wrong_authority_before_replacement(self):
        args = self.source_args(self.am1_fixture())
        args.userspace_public_key = development.native.WORKSPACE / "public-releases/dcent-os-release-assets/v0.9.0-beta.1/DCENTOS_BETA_RELEASE_ED25519.pub.pem"
        with self.assertRaises(ValueError):
            development.capture_source(args, self.work)
        self.assertFalse((self.work / "root/etc/dcentos/development-media.json").exists())

    def test_bad_digest_rejected_before_extraction_or_staging(self):
        path = self.work / "source.squashfs"
        path.write_bytes(b"bounded input")
        args = self.source_args(path)
        args.userspace_rootfs_sha256 = "0" * 64
        with patch.object(development.metadata, "squash_tree", side_effect=AssertionError("must not decode")), \
                self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            development.capture_source(args, self.work)
        self.assertFalse((self.work / "root").exists())

    def test_digest_alone_cannot_admit_other_filesystem_formats(self):
        path = self.work / "source.squashfs"
        path.write_bytes(b"not a SquashFS" * 10)
        with self.assertRaises(ValueError):
            development.capture_source(self.source_args(path), self.work)
        self.assertFalse((self.work / "root").exists())

    def test_actual_signed_am2_base_is_not_an_am1_alias(self):
        with self.assertRaisesRegex(ValueError, "genuine signed am1-s9"):
            development.capture_source(self.source_args(self.am2_fixture()), self.work)

    def test_changing_a_marker_cannot_borrow_a_signed_am2_runtime(self):
        materialize = development.inode.materialize
        def relabeled(root, *args):
            materialize(root, *args)
            (root / "etc/dcentos/board_target").write_text("am1-s9\n")
        with patch.object(development.inode, "materialize", side_effect=relabeled), self.assertRaises(ValueError):
            development.capture_source(self.source_args(self.am2_fixture()), self.work)

    def test_reused_observer_materializes_actual_www_and_tmp_without_normalizing(self):
        rows, contents, groups = development.metadata.squash_tree(self.am2_fixture().read_bytes())
        self.assertEqual(rows["var/www"], {"kind": "directory", "mode": 0o755, "uid": 33, "gid": 33})
        self.assertEqual(rows["tmp"]["mode"], 0o1777)
        development.inode.materialize(self.work / "root", rows, contents, groups)
        actual = development.inode.host_tree(self.work / "root")
        self.assertEqual(actual, rows)
        self.assertEqual(development.metadata.ordinary_ledger(actual), development.metadata.ordinary_ledger(rows))

    def test_four_existing_targets_have_exact_owner_cleanup(self):
        for target in development.TARGETS:
            with self.subTest(target=target):
                paths = development.cleanup_paths(target)
                self.assertIn("etc/init.d/S15pic_boot", paths)
                self.assertIn("etc/init.d/S99upgrade", paths)
                self.assertIn("usr/libexec/dcentos/am2-native-ota.sh", paths)
                self.assertIn("usr/sbin/fw_setenv", paths)
                self.assertNotIn("usr/sbin/dcent-am2-ota-rollback", paths)
                before = {name: {"kind": "file", "sha256": "source"} for name in paths}
                self.assertEqual(set(development.check_changes(before, {}, target)), paths)

    def test_removal_declarations_do_not_allow_replacement_or_nonregular_deletion(self):
        for path in ("etc/init.d/S15pic_boot", "usr/libexec/dcentos/am2-native-ota.sh", "usr/sbin/fw_setenv"):
            with self.subTest(path=path):
                before = {path: {"kind": "file", "sha256": "source"}}
                with self.assertRaises(ValueError):
                    development.check_changes(before, {path: {"kind": "file", "sha256": "replacement"}}, "am1-s9se")
                for kind in ("directory", "symlink"):
                    with self.assertRaisesRegex(ValueError, "regular file"):
                        development.check_changes({path: {"kind": kind}}, {}, "am1-s9se")

    def test_shared_rollback_account_and_library_bytes_are_not_adapter_cleanup(self):
        for name in ("usr/sbin/dcent-am2-ota-rollback", "etc/shadow", "usr/lib/libpython3.13.so.1.0"):
            before = {name: {"kind": "file", "sha256": "source", "uid": 0}}
            after = copy.deepcopy(before)
            after[name]["uid"] = 33
            for changed in ({}, after):
                with self.subTest(name=name, after=changed), self.assertRaises(ValueError):
                    development.check_changes(before, changed, "am1-s15")

    def test_only_exact_empty_root_owned_format_recovery_directory_can_be_added(self):
        row = {"kind": "directory", "mode": 0o700, "uid": 0, "gid": 0}
        self.assertIn("lost+found", development.check_changes({}, {"lost+found": row}, "am1-s9se"))
        for changed in ({**row, "uid": 33}, {**row, "mode": 0o755}):
            with self.assertRaises(ValueError):
                development.check_changes({}, {"lost+found": changed}, "am1-s9se")
        with self.assertRaisesRegex(ValueError, "remain empty"):
            development.check_changes({}, {"lost+found": row, "lost+found/unexpected": {"kind": "file"}}, "am1-s9se")

    def test_held_two_family_boot_joins_and_modified_fabric_are_distinct(self):
        path = development.native.WORKSPACE / ""
        references = {row["target"]: row["observed"] for row in json.loads(path.read_text())["results"]}
        for target in ("am1-s9se", "am1-s15"):
            record = references[target]
            raw = Path(record["image_path"]).read_bytes()
            self.assertEqual(development.inode.pin(raw)["sha256"], record["image_sha256"])
            _, _, parts, _, _ = development.reader.native_contents(raw, target)
            with tempfile.TemporaryDirectory(dir=self.work) as temporary:
                _, _, joined = development.inode.capture_boot(target, parts, Path(temporary))
                self.assertEqual(len(joined), 6)
            prefix = development.inode.family(target)[3]
            changed = bytearray(parts[prefix + "-fabric.itb"])
            at = changed.find(parts[prefix + "-system.bin"])
            self.assertGreaterEqual(at, 0)
            changed[at] ^= 1  # Preserve the bounded FIT and timestamp structure.
            parts[prefix + "-fabric.itb"] = bytes(changed)
            with tempfile.TemporaryDirectory(dir=self.work) as temporary, self.assertRaisesRegex(ValueError, "differ from authenticated"):
                development.inode.capture_boot(target, parts, Path(temporary))

    def test_alias_targets_stop_before_authority_or_staging(self):
        for target in ("S9SE", "am1-s9", "am1-s9se-extra", "am2-s17e"):
            with patch.object(development.os, "geteuid", side_effect=AssertionError("must not stage")), self.assertRaises(ValueError):
                development.build(SimpleNamespace(board_target=target))

    def test_invalid_carrier_stops_before_source_and_boot_capture(self):
        args = SimpleNamespace(board_target="am1-s9se", development_key=self.work / "key",
            development_public_key=self.work / "public", carrier_public_key=self.work / "carrier-public",
            carrier=self.work / "carrier", carrier_version="0.9.0", job_root=self.work / "job")
        with patch.object(development.common, "development_authority", return_value=b"key"), \
                patch.object(development.reader, "validate_current_native_release", side_effect=ValueError("signature refused")), \
                patch.object(development, "capture_source", side_effect=AssertionError("must not extract")), \
                self.assertRaisesRegex(ValueError, "signature refused"):
            development.build(args)
        self.assertFalse(args.job_root.exists())


if __name__ == "__main__":
    unittest.main()
