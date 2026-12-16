#!/usr/bin/env python3
"""Independent GPT structure/CRC checks for newly synthesized CV carriers."""
from __future__ import annotations

import importlib.util
import struct
import tempfile
import unittest
import zlib
from itertools import pairwise
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "qemu/cv/make_emmc_cv.py"
SPEC = importlib.util.spec_from_file_location("cv_emmc_geometry", SOURCE)
geometry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(geometry)


class CvEmmcGeometryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cv-gpt-geometry-")
        self.addCleanup(self.temporary.cleanup)
        self.image = Path(self.temporary.name) / "carrier.img"
        self.record = geometry.build_image(self.image, carrier=True)
        self.raw = self.image.read_bytes()

    def header_and_entries(self, lba):
        sector = self.raw[lba * 512:(lba + 1) * 512]
        self.assertEqual(sector[:8], b"EFI PART")
        size, stored_crc = struct.unpack_from("<II", sector, 12)
        self.assertEqual(size, 92)
        header = bytearray(sector[:size])
        header[16:20] = bytes(4)
        self.assertEqual(zlib.crc32(header) & 0xffffffff, stored_crc)
        current, alternate, first, last = struct.unpack_from("<QQQQ", sector, 24)
        entries_lba = struct.unpack_from("<Q", sector, 72)[0]
        count, width, stored_crc = struct.unpack_from("<III", sector, 80)
        table = self.raw[entries_lba * 512:entries_lba * 512 + count * width]
        self.assertEqual(len(table), count * width)
        self.assertEqual(zlib.crc32(table) & 0xffffffff, stored_crc)
        return current, alternate, first, last, entries_lba, table

    def test_both_gpt_copies_have_independent_valid_crcs_and_disjoint_metadata(self):
        self.assertEqual(len(self.raw), self.record["bytes"])
        self.assertEqual(len(self.raw) % 512, 0)
        total = len(self.raw) // 512
        primary = self.header_and_entries(1)
        backup = self.header_and_entries(total - 1)
        self.assertEqual(primary[:2], (1, total - 1))
        self.assertEqual(backup[:2], (total - 1, 1))
        self.assertEqual(primary[2:4], backup[2:4])
        self.assertEqual(primary[5], backup[5])
        self.assertLess(primary[4] + len(primary[5]) // 512 - 1, primary[2])
        self.assertLess(primary[3], backup[4])
        self.assertLess(backup[4] + len(backup[5]) // 512 - 1, backup[0])

    def test_carrier_partitions_are_disjoint_and_marker_bytes_are_zero(self):
        # Read primary entries independently even when the backup is broken,
        # so partition overlap is a separate regression from backup CRCs.
        _, _, first, last, _, table = self.header_and_entries(1)
        spans = []
        for offset in range(0, len(table), 128):
            entry = table[offset:offset + 128]
            if entry[:16] == bytes(16):
                continue
            start, end = struct.unpack_from("<QQ", entry, 32)
            name = entry[56:128].decode("utf-16-le").rstrip("\0")
            self.assertLessEqual(first, start)
            self.assertLessEqual(start, end)
            self.assertLessEqual(end, last)
            spans.append((start, end, name))
            if name == "marker":
                self.assertEqual(self.raw[start * 512:(end + 1) * 512], bytes((end - start + 1) * 512))
        self.assertEqual(len(spans), 7)
        spans.sort()
        for left, right in pairwise(spans):
            self.assertLess(left[1], right[0], f"overlapping partitions: {left}, {right}")


if __name__ == "__main__":
    unittest.main()
