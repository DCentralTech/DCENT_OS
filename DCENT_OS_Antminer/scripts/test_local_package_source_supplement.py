#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Boundary tests for the measured source-only supplement; no target execution."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import export_local_package_source_supplement as supplement


class SourceSupplementTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-source-supplement-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.project, self.build, self.output = self.fixture(self.base / "fixture")

    def fixture(self, base):
        project, build = base / "project", base / "build"
        for _, relative, installed in supplement.ASSETS:
            source, target = project / relative, build / "target" / installed
            source.parent.mkdir(parents=True, exist_ok=True)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = ("source text: " + relative + "\n").encode()
            source.write_bytes(raw)
            target.write_bytes(raw)
            source.chmod(0o644)
            target.chmod(0o755)
        for relative in supplement.CONTEXT:
            source = project / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("source context: " + relative + "\n")
        legal = build / "legal-info"
        for relative in supplement.LEGAL_FILES:
            path = legal / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("retained metadata: " + relative + "\n").encode())
        for directory, name in supplement.LEGAL_PACKAGES[2:]:
            (legal / directory / "series").write_text(name + "\n")
        lines = []
        for relative in supplement.LEGAL_FILES:
            if relative != "legal-info.sha256":
                lines.append(hashlib.sha256((legal / relative).read_bytes()).hexdigest() + "  " + relative)
        (legal / "legal-info.sha256").write_text("\n".join(lines) + "\n")
        return project, build, base / "export"

    def test_exact_twelve_source_files_and_nine_joins_with_no_bytecode(self):
        (self.project / "unlisted.pyc").write_bytes(b"\xff\x00bytecode")
        result = supplement.export(self.project, self.build, self.output)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(len(result["direct_install_assets"]), 9)
        self.assertEqual(len(result["copied_sources"]), 12)
        self.assertEqual(len(result["retained_legal_info"]), 14)
        self.assertFalse(result["target_writes"])
        self.assertFalse(result["source_execution"])
        self.assertFalse(result["archive_extraction"])
        copied = {p.relative_to(self.output / "sources").as_posix()
                  for p in (self.output / "sources").rglob("*") if p.is_file()}
        self.assertEqual(copied, {x[1] for x in supplement.ASSETS} | set(supplement.CONTEXT))
        for item in result["copied_sources"]:
            output = self.output / item["export_path"]
            self.assertEqual(output.read_bytes(), (self.project / item["source"]).read_bytes())
            self.assertEqual(output.stat().st_mode & 0o777, 0o644)
            self.assertEqual(output.stat().st_mtime_ns, 0)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual(json.loads((self.output / "manifest.json").read_text()), result)
        self.assertNotIn(str(self.base), (self.output / "manifest.json").read_text())

    def test_mismatched_target_rejected_before_output(self):
        target = self.build / "target" / supplement.ASSETS[0][2]
        target.write_text("different emitted bytes\n")
        with self.assertRaisesRegex(ValueError, "target bytes differ"):
            supplement.export(self.project, self.build, self.output)
        self.assertFalse(self.output.exists())

    def test_output_reuse_and_target_destination_leave_sentinels_untouched(self):
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "fresh directory"):
            supplement.export(self.project, self.build, self.output)
        self.assertEqual(sentinel.read_bytes(), b"keep")
        forbidden = self.build / "target/source-supplement"
        with self.assertRaisesRegex(ValueError, "outside the target tree"):
            supplement.export(self.project, self.build, forbidden)
        self.assertFalse(forbidden.exists())

    def test_source_target_and_output_symlinks_never_followed(self):
        for label in ("source-leaf", "source-parent", "target-leaf", "target-parent", "output", "output-parent"):
            with self.subTest(label=label):
                project, build, output = self.fixture(self.base / label)
                source = project / supplement.ASSETS[0][1]
                target = build / "target" / supplement.ASSETS[0][2]
                outside = self.base / (label + "-outside")
                outside.mkdir()
                sentinel = outside / "keep"
                sentinel.write_bytes(b"external sentinel")
                if label.endswith("leaf"):
                    selected = source if label.startswith("source") else target
                    body = selected.read_bytes()
                    selected.unlink()
                    held = outside / "held"
                    held.write_bytes(body)
                    selected.symlink_to(held)
                elif label in {"source-parent", "target-parent"}:
                    selected = (source if label.startswith("source") else target).parent
                    moved = selected.with_name(selected.name + "-retained")
                    selected.rename(moved)
                    selected.symlink_to(moved, target_is_directory=True)
                elif label == "output":
                    output.symlink_to(outside, target_is_directory=True)
                else:
                    alias = output.parent / "alias"
                    alias.symlink_to(outside, target_is_directory=True)
                    output = alias / "export"
                with self.assertRaisesRegex(ValueError, "symlink"):
                    supplement.export(project, build, output)
                self.assertEqual(sentinel.read_bytes(), b"external sentinel")
                self.assertFalse((outside / "export").exists())

    def test_source_or_target_drift_during_copy_leaves_no_complete_manifest(self):
        for label in ("source", "target"):
            with self.subTest(label=label):
                project, build, output = self.fixture(self.base / ("drift-" + label))
                original_copy = supplement.copy_source
                drift_path = (project / supplement.ASSETS[0][1] if label == "source"
                              else build / "target" / supplement.ASSETS[0][2])
                changed = False
                def mutate(destination, relative, raw, copy=original_copy, path=drift_path):
                    nonlocal changed
                    copy(destination, relative, raw)
                    if not changed:
                        path.write_bytes(b"changed during export\n")
                        changed = True
                with patch.object(supplement, "copy_source", side_effect=mutate), self.assertRaisesRegex(ValueError, label + " input changed"):
                    supplement.export(project, build, output)
                self.assertTrue(output.is_dir())
                self.assertFalse((output / "manifest.json").exists())

    def test_corrupted_legal_info_reference_rejected_before_output(self):
        archive = self.build / "legal-info" / supplement.LEGAL_FILES[4]
        archive.write_bytes(b"changed retained archive")
        with self.assertRaisesRegex(ValueError, "SHA-256 inventory"):
            supplement.export(self.project, self.build, self.output)
        self.assertFalse(self.output.exists())

    def test_binary_source_and_non_regular_input_are_not_exported(self):
        source = self.project / supplement.ASSETS[0][1]
        target = self.build / "target" / supplement.ASSETS[0][2]
        source.write_bytes(b"\x7fELF\x00binary")
        target.write_bytes(source.read_bytes())
        with self.assertRaisesRegex(ValueError, "binary/bytecode"):
            supplement.export(self.project, self.build, self.output)
        source.unlink()
        source.mkdir()
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            supplement.export(self.project, self.build, self.output)
        self.assertFalse(self.output.exists())

    def test_patch_series_membership_is_required(self):
        legal = self.build / "legal-info"
        relative = supplement.LEGAL_PACKAGES[2][0] + "/series"
        path = legal / relative
        path.write_text("unrelated.patch\n")
        inventory = legal / "legal-info.sha256"
        lines = inventory.read_text().splitlines()
        lines = [(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + relative)
                 if line.endswith("  " + relative) else line for line in lines]
        inventory.write_text("\n".join(lines) + "\n")
        with self.assertRaisesRegex(ValueError, "missing from series"):
            supplement.export(self.project, self.build, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
