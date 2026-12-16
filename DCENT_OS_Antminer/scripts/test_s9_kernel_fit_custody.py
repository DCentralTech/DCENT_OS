#!/usr/bin/env python3
"""Real synthetic-FIT fixtures for S9 kernel cache identity and first-extraction closeout."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_sd_image_determinism import EPOCH, make_sandbox, run_builder

TOOLS = ("mkimage", "dumpimage", "gzip", "cmp", "mktemp", "mkfs.vfat", "sfdisk", "mcopy")
F = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")


@unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), "S9 sandbox builder tools required")
class KernelFitCustodyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="s9-fit-custody-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.firmware = make_sandbox(self.work)
        self.extractions = self.work / "extractions/s9"
        self.cache = self.extractions / "kernel.bin"
        self.expected = self.cache.read_bytes()
        self.output = self.work / "output"

    def rebuild_fit(self, payload):
        source = self.extractions / "fit-payload.bin"
        source.write_bytes(payload)
        its = self.extractions / "custody.its"
        its.write_text(
            '/dts-v1/;\n/ { description = "kernel-custody"; #address-cells = <1>;\n'
            'images { kernel@1 { description = "k"; data = /incbin/("fit-payload.bin"); '
            'type = "kernel"; arch = "arm"; os = "linux"; compression = "none"; '
            'load = <0x8000>; entry = <0x8000>; }; };\n'
            'configurations { default = "c"; c { description = "c"; kernel = "kernel@1"; }; }; };\n'
        )
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH))
        subprocess.run(["mkimage", "-f", str(its), "-r", str(self.extractions / "mtd6_recovery.bin")],
                       cwd=self.extractions, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30)

    def build(self):
        return run_builder(self.firmware, self.output, str(EPOCH))

    def assert_wrapped_kernel(self, result, expected):
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        wrapped = (self.output / "uImage").read_bytes()
        self.assertEqual(wrapped[:4], bytes.fromhex("27051956"))
        self.assertEqual(wrapped[64:], expected)
        self.assertEqual(self.cache.read_bytes(), expected)

    def assert_not_published(self, result):
        self.assertNotEqual(result.returncode, 0, (result.stdout, result.stderr))
        self.assertFalse((self.output / "uImage").exists())
        self.assertFalse((self.output / "dcentos-sd.img").exists())

    def extraction_fault(self, returned, *, shorten=False):
        # A real dumpimage first extracts the real synthetic FIT. Inject its
        # output/status fault only afterwards, while listing remains genuine.
        real = shutil.which("dumpimage")
        shim = self.work / "bin"
        shim.mkdir()
        script = (
            '#!/bin/sh\n' + shlex.quote(real) + ' "$@" || exit $?\n'
            'previous=\noutput=\nfor argument do\n'
            '  [ "$previous" != -o ] || output=$argument\n'
            '  previous=$argument\ndone\n'
            '[ -n "$output" ] || exit 0\n'
        )
        if shorten:
            script += 'dd if="$output" of="$output.partial" bs=1 count=128 2>/dev/null && mv "$output.partial" "$output" || exit 1\n'
        script += 'exit ' + str(returned) + '\n'
        command = shim / "dumpimage"
        command.write_text(script)
        command.chmod(0o755)
        return str(shim) + os.pathsep + os.environ.get("PATH", os.defpath)

    def test_missing_cache_is_extracted_and_whole_wrapped_payload_matches_fit(self):
        self.cache.unlink()
        self.assert_wrapped_kernel(self.build(), self.expected)

    def test_same_size_and_magic_wrong_cache_self_heals_from_actual_fit(self):
        wrong = bytearray(self.expected)
        wrong[200] ^= 1
        self.cache.write_bytes(wrong)
        self.assert_wrapped_kernel(self.build(), self.expected)

    def test_valid_cache_keeps_its_original_full9_identity(self):
        before = self.cache.stat()
        self.assert_wrapped_kernel(self.build(), self.expected)
        after = self.cache.stat()
        self.assertTrue(all(getattr(before, key) == getattr(after, key) for key in F))

    def test_changed_valid_fit_wins_over_equally_sized_old_cache(self):
        changed = bytearray(self.expected)
        changed[300] ^= 1
        self.rebuild_fit(bytes(changed))
        self.assert_wrapped_kernel(self.build(), bytes(changed))

    def test_first_extraction_rejects_valid_fit_with_non_zimage_payload(self):
        invalid = bytearray(self.expected)
        invalid[36:40] = b"\0" * 4
        self.rebuild_fit(bytes(invalid))
        self.cache.unlink()
        self.assert_not_published(self.build())
        self.assertFalse(self.cache.exists())

    def test_invalid_fresh_reference_preserves_existing_cache(self):
        invalid = bytearray(self.expected)
        invalid[36:40] = b"\0" * 4
        self.rebuild_fit(bytes(invalid))
        before = self.cache.stat()
        self.assert_not_published(self.build())
        self.assertEqual(self.cache.read_bytes(), self.expected)
        after = self.cache.stat()
        self.assertTrue(all(getattr(before, key) == getattr(after, key) for key in F))

    def test_success_status_with_short_first_extraction_cannot_publish(self):
        from unittest import mock
        self.cache.unlink()
        with mock.patch.dict(os.environ, PATH=self.extraction_fault(0, shorten=True)):
            self.assert_not_published(self.build())
        self.assertFalse(self.cache.exists())

    def test_directory_cache_is_not_used_as_a_move_destination(self):
        self.cache.unlink()
        self.cache.mkdir()
        self.assert_not_published(self.build())
        self.assertTrue(self.cache.is_dir())
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_symlink_directory_cache_is_replaced_without_writing_into_directory(self):
        self.cache.unlink()
        directory = self.work / "unrelated-directory"
        directory.mkdir()
        sentinel = directory / "keep"
        sentinel.write_bytes(b"unrelated bytes\n")
        before = sentinel.stat()
        self.cache.symlink_to(directory, target_is_directory=True)
        self.assert_wrapped_kernel(self.build(), self.expected)
        self.assertFalse(self.cache.is_symlink())
        self.assertEqual(sorted(path.name for path in directory.iterdir()), ["keep"])
        self.assertEqual(sentinel.read_bytes(), b"unrelated bytes\n")
        after = sentinel.stat()
        self.assertTrue(all(getattr(before, key) == getattr(after, key) for key in F))

    def test_failed_extraction_cannot_fall_back_to_unbound_dd_offsets(self):
        from unittest import mock
        before = self.cache.stat()
        with mock.patch.dict(os.environ, PATH=self.extraction_fault(7)):
            self.assert_not_published(self.build())
        self.assertEqual(self.cache.read_bytes(), self.expected)
        after = self.cache.stat()
        self.assertTrue(all(getattr(before, key) == getattr(after, key) for key in F))


if __name__ == "__main__":
    unittest.main()
