#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline producer input, archive ownership and embedded-config binding tests."""
from __future__ import annotations

import contextlib
import fcntl
import gzip
import io
import json
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import build_cv1835_diagnostic_kernel as kernel


class DiagnosticKernelTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-kernel-producer-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.original = (b"\n" * 328 + b'config ARCH_CVITEK\n    bool "Cvitek SoC Family"\n'
                         b"    select ION_CVITEK\n    select SCHED_CVIOPTIMIZE\n    help\n"
                         b"      This enables support for Cvitek SoC family.\n")

    def archive(self, additions=()):
        path = self.root / "source.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, body, kind, target in [
                (kernel.ARCHIVE_ROOT, b"", tarfile.DIRTYPE, ""),
                (kernel.ARCHIVE_ROOT + "/" + kernel.PATCH_TARGET, self.original, tarfile.REGTYPE, ""),
                *additions,
            ]:
                member = tarfile.TarInfo(name)
                member.type, member.linkname, member.mode = kind, target, 0o755
                member.size = len(body) if kind == tarfile.REGTYPE else 0
                archive.addfile(member, io.BytesIO(body) if kind == tarfile.REGTYPE else None)
        return path

    def prepare(self, additions=()):
        archive = self.archive(additions)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(kernel, "ARCHIVE_SHA256", kernel.file_hash(archive)))
            stack.enter_context(patch.object(kernel, "PATCHED_SHA256", kernel.digest(
                self.original.replace(b"select ION_CVITEK\n", b"select ION_CVITEK if ION\n"))))
            record = kernel.prepare(archive, self.root / "workspace")
            return record, kernel.owned_workspace(self.root / "workspace")

    def image(self, configuration=None):
        if configuration is None:
            configuration = kernel.CONFIG.read_bytes()
        raw = bytearray(4096)
        struct.pack_into("<QQQ", raw, 8, 0, 0x200000, 0xa)
        raw[56:60] = b"ARM\x64"
        raw.extend(b"IKCFG_ST" + gzip.compress(configuration, mtime=0) + b"IKCFG_ED")
        path = self.root / "Image"
        path.write_bytes(raw)
        return path

    def test_wrong_archive_pin_rejected_before_output(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            kernel.prepare(self.archive(), self.root / "workspace")
        self.assertFalse((self.root / "workspace").exists())

    def test_traversal_absolute_duplicate_and_devices_rejected_before_extraction(self):
        cases = [(kernel.ARCHIVE_ROOT + "/../escape", tarfile.REGTYPE, ""),
                 ("/absolute", tarfile.REGTYPE, ""),
                 (kernel.ARCHIVE_ROOT + "/" + kernel.PATCH_TARGET, tarfile.REGTYPE, ""),
                 (kernel.ARCHIVE_ROOT + "/device", tarfile.CHRTYPE, ""),
                 (kernel.ARCHIVE_ROOT + "/hard", tarfile.LNKTYPE, kernel.ARCHIVE_ROOT + "/file")]
        for name, kind, target in cases:
            with self.subTest(name=name), tarfile.open(self.archive([(name, b"", kind, target)])) as archive, self.assertRaises(ValueError):
                kernel.archive_entries(archive)
        self.assertFalse((self.root / "escape").exists())

    def test_escaping_symlink_and_member_below_symlink_rejected(self):
        for additions in [
            [(kernel.ARCHIVE_ROOT + "/link", b"", tarfile.SYMTYPE, "../../outside")],
            [(kernel.ARCHIVE_ROOT + "/link", b"", tarfile.SYMTYPE, "arch"),
             (kernel.ARCHIVE_ROOT + "/link/payload", b"write", tarfile.REGTYPE, "")],
        ]:
            with tarfile.open(self.archive(additions)) as archive, self.assertRaises(ValueError):
                kernel.archive_entries(archive)

    def test_real_patch_and_safe_relative_symlink_prepare_owned_workspace(self):
        record, (_, checked) = self.prepare([
            (kernel.ARCHIVE_ROOT + "/shortcut", b"", tarfile.SYMTYPE, kernel.PATCH_TARGET)])
        self.assertEqual(record["state"], "prepared")
        self.assertEqual(record["source_symlinks"], 1)
        self.assertEqual(checked, record)
        source = self.root / "workspace/source"
        self.assertEqual((source / "shortcut").read_bytes(), self.original.replace(
            b"select ION_CVITEK\n", b"select ION_CVITEK if ION\n"))
        self.assertEqual((self.root / "workspace").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / "workspace/build/.config").read_bytes(), kernel.CONFIG.read_bytes())

    def test_existing_output_and_symlink_parent_never_overwritten(self):
        (self.root / "occupied").mkdir()
        (self.root / "occupied/keep").write_bytes(b"retained")
        with self.assertRaisesRegex(ValueError, "fresh directory"):
            kernel.fresh(self.root / "occupied")
        (self.root / "alias").symlink_to(self.root / "occupied", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            kernel.fresh(self.root / "alias/child")
        self.assertEqual((self.root / "occupied/keep").read_bytes(), b"retained")

    def test_modified_or_extra_source_rejected_before_make(self):
        record, _ = self.prepare()
        archive = Path(record["archive"])
        with patch.object(kernel, "ARCHIVE_SHA256", kernel.file_hash(archive)):
            target = self.root / "workspace/source" / kernel.PATCH_TARGET
            original = target.read_bytes()
            target.write_bytes(original + b"tampered\n")
            with self.assertRaisesRegex(ValueError, "source bytes/mode"):
                kernel.owned_workspace(self.root / "workspace")
            target.write_bytes(original)
            (self.root / "workspace/source/unrecorded").write_bytes(b"new")
            with self.assertRaisesRegex(ValueError, "source file inventory"):
                kernel.owned_workspace(self.root / "workspace")

    def test_configuration_drift_rejected_before_make(self):
        record, _ = self.prepare()
        (self.root / "workspace/build/.config").write_bytes(b"CONFIG_COMPAT=n\n")
        with patch.object(kernel, "ARCHIVE_SHA256", kernel.file_hash(Path(record["archive"]))), self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            kernel.owned_workspace(self.root / "workspace")

    def test_raw_image_exact_embedded_config_and_deterministic_gzip(self):
        image = self.image()
        first = kernel.verify(image, kernel.CONFIG, self.root / "verified-1")
        second = kernel.verify(image, kernel.CONFIG, self.root / "verified-2")
        self.assertEqual(first["gzip_sha256"], second["gzip_sha256"])
        self.assertEqual((self.root / "verified-1/Image").read_bytes(), image.read_bytes())
        self.assertFalse(first["execution_proven"])
        self.assertFalse(first["source_build_proven_by_inspection"])
        self.assertEqual(first["embedded_configuration"]["config_sha256"], kernel.CONFIG_SHA256)

    def test_stale_embedded_config_and_compressed_image_rejected(self):
        image = self.image(kernel.CONFIG.read_bytes().replace(b"CONFIG_COMPAT=y", b"# CONFIG_COMPAT is not set"))
        with self.assertRaisesRegex(ValueError, "exact pinned configuration"):
            kernel.verify(image, kernel.CONFIG, self.root / "rejected")
        self.assertFalse((self.root / "rejected").exists())
        image = self.image()
        image.write_bytes(gzip.compress(image.read_bytes(), mtime=0))
        with self.assertRaisesRegex(ValueError, "raw ARM64 Image"):
            kernel.verify(image, kernel.CONFIG, self.root / "compressed")
        self.assertFalse((self.root / "compressed").exists())

    def test_required_feature_drift_rejected_even_with_matching_local_pin(self):
        configuration = kernel.CONFIG.read_bytes().replace(b"CONFIG_RD_GZIP=y", b"# CONFIG_RD_GZIP is not set")
        config = self.root / "configuration"
        config.write_bytes(configuration)
        with patch.object(kernel, "CONFIG", config), patch.object(kernel, "CONFIG_SHA256", kernel.digest(configuration)), self.assertRaisesRegex(ValueError, "feature/configuration requirements"):
            kernel.verify(self.image(configuration), config, self.root / "disabled")
        self.assertFalse((self.root / "disabled").exists())

    def test_unknown_image_allocation_is_not_published(self):
        image = self.image()
        raw = bytearray(image.read_bytes())
        struct.pack_into("<Q", raw, 16, 0)
        image.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "raw ARM64 Image"):
            kernel.verify(image, kernel.CONFIG, self.root / "unknown-allocation")
        self.assertFalse((self.root / "unknown-allocation").exists())

    def test_cross_prefix_and_jobs_rejected_before_source_or_make(self):
        for jobs, prefix in [(0, "aarch64-linux-gnu-"), (17, "aarch64-linux-gnu-"),
                             (2, "$(touch /tmp/unwanted)-"), (2, "aarch64-linux-gnu")]:
            with self.subTest(jobs=jobs, prefix=prefix), self.assertRaisesRegex(ValueError, "jobs must"):
                kernel.make_kernel(self.root / "missing", jobs, prefix)

    def test_manifest_receipt_tamper_rejected(self):
        record, _ = self.prepare()
        receipt = self.root / "workspace/producer.json"
        value = json.loads(receipt.read_text())
        value["workspace"] = "/unowned"
        receipt.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "ownership/input receipt"):
            kernel.owned_workspace(self.root / "workspace")
        self.assertEqual(record["state"], "prepared")

    def test_concurrent_producer_cannot_enter_owned_workspace(self):
        _, (workspace, _) = self.prepare()
        with (workspace / ".producer.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "already running"):
                kernel.make_kernel(workspace, 2, "aarch64-linux-gnu-")

    def test_configure_failure_preserves_terminal_status_without_build(self):
        record, (workspace, _) = self.prepare()
        with patch.object(kernel, "owned_workspace", return_value=(workspace, record)), \
             patch.object(kernel.shutil, "which", return_value="/usr/bin/true"), \
             patch.object(kernel.subprocess, "check_output", return_value="test tool\n"), \
             patch.object(kernel.subprocess, "run", return_value=SimpleNamespace(returncode=7)) as run, \
             self.assertRaisesRegex(ValueError, "configure failed"):
            kernel.make_kernel(workspace, 2, "aarch64-linux-gnu-")
        self.assertEqual(run.call_count, 1)
        receipt = json.loads((workspace / "producer.json").read_text())
        self.assertEqual(receipt["state"], "configure-failed")
        self.assertEqual(receipt["attempts"][0]["configure_terminal_exit_code"], 7)
        self.assertNotIn("verification", receipt)

    def test_successful_make_with_changed_resolved_config_never_builds_image(self):
        record, (workspace, _) = self.prepare()
        def drift(*args, **kwargs):
            (workspace / "build/.config").write_bytes(b"CONFIG_COMPAT=n\n")
            return SimpleNamespace(returncode=0)
        with patch.object(kernel, "owned_workspace", return_value=(workspace, record)), \
             patch.object(kernel.shutil, "which", return_value="/usr/bin/true"), \
             patch.object(kernel.subprocess, "check_output", return_value="test tool\n"), \
             patch.object(kernel.subprocess, "run", side_effect=drift) as run, \
             self.assertRaisesRegex(ValueError, "resolved configuration differs"):
            kernel.make_kernel(workspace, 2, "aarch64-linux-gnu-")
        self.assertEqual(run.call_count, 1)
        receipt = json.loads((workspace / "producer.json").read_text())
        self.assertEqual(receipt["state"], "configuration-drift")
        self.assertEqual(receipt["attempts"][0]["configure_terminal_exit_code"], 0)
        self.assertNotIn("verification", receipt)


if __name__ == "__main__":
    unittest.main()
