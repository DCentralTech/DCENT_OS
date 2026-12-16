#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bounded malformed-input and runtime dependency controls; no vendor execution."""
import struct
import unittest
import zlib

from build_embedded import (
    REQUIRED_CONFIG,
    cpio_entries,
    elf_info,
    gunzip,
    legacy_payload,
    resolve,
    verify_resolved_config,
)


class EmbeddedInputTests(unittest.TestCase):
    def test_resolved_config_requires_actual_boot_mechanisms(self):
        config = "".join(f"CONFIG_{key}=y\n" for key in REQUIRED_CONFIG)
        verify_resolved_config(config, {})
        for key in REQUIRED_CONFIG:
            with self.assertRaises(ValueError):
                verify_resolved_config(config.replace(f"CONFIG_{key}=y\n", ""), {})
        with self.assertRaises(ValueError):
            verify_resolved_config(config, {"CONFIG_INITRAMFS_SOURCE": '"missing"'})

    def test_legacy_crc_and_exact_length(self):
        body = b"compressed input"
        header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(body), 0, 0,
                             zlib.crc32(body), 5, 2, 3, 0, b"test")
        image = header[:4]+struct.pack(">I", zlib.crc32(header))+header[8:]+body
        self.assertEqual(legacy_payload(image), body)
        for damaged in (image[:-1], image+b"x", image[:64]+b"X"+image[65:]):
            with self.assertRaises(ValueError):
                legacy_payload(damaged)

    def test_gzip_bound_truncation_and_concatenation(self):
        import gzip
        stream = gzip.compress(b"A"*1024)
        self.assertEqual(gunzip(stream, 1024), b"A"*1024)
        for raw, limit in ((stream, 1023), (stream[:-1], 2048), (stream+stream, 2048)):
            with self.assertRaises(ValueError):
                gunzip(raw, limit)

    def test_elf_machine_table_bounds(self):
        header = b"\x7fELF\x01\x01\x01"+bytes(9)
        header += struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, 52, 0,
                              0x5000400, 52, 32, 0, 0, 0, 0)
        self.assertTrue(elf_info(header)["hard_float_flag"])
        for offset, value in ((18, 62), (44, 1)):
            damaged = bytearray(header)
            struct.pack_into("<H", damaged, offset, value)
            with self.assertRaises(ValueError):
                elf_info(bytes(damaged))

    def test_symlink_resolution_missing_and_cycle(self):
        entries = {"bin": {"mode": 0o120777, "data": b"usr/bin"},
                   "usr/bin/sh": {"mode": 0o120777, "data": b"busybox"},
                   "usr/bin/busybox": {"mode": 0o100755, "data": b"ELF"}}
        self.assertEqual(resolve(entries, "/bin/sh")[0], "/usr/bin/busybox")
        with self.assertRaises(ValueError):
            resolve(entries, "/lib/missing.so")
        entries["usr/bin/busybox"] = {"mode": 0o120777, "data": b"sh"}
        with self.assertRaises(ValueError):
            resolve(entries, "/bin/sh")

    def test_cpio_truncated_and_unsafe_member(self):
        with self.assertRaises(ValueError):
            cpio_entries(b"070701")
        name = b"../escape\0"
        fields = (1, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0)
        archive = b"070701"+b"".join(f"{value:08x}".encode() for value in fields)+name
        with self.assertRaises(ValueError):
            cpio_entries(archive)


if __name__ == "__main__":
    unittest.main()
