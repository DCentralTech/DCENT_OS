#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Host-only boot-entry parser and FIT rewrite regressions using real dtc tools."""
import lzma
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import boot_entry as entry


def fip(payload=b"unknown U-Boot profile", *, uuid=entry.BL33_UUID):
    packed = b"LZMA" + lzma.compress(payload, format=lzma.FORMAT_ALONE)
    start = 96
    return (struct.pack("<IIQ", 0xaa640001, 0x12345678, 0)
            + struct.pack("<16sQQQ", uuid, start, len(packed), 0)
            + struct.pack("<16sQQQ", bytes(16), start + len(packed), 0, 0) + packed)


class BootEntryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for program in ("mkimage", "dtc", "fdtput", "dumpimage"):
            self.assertIsNotNone(shutil.which(program), "required independent host tool " + program)
        self.fit = self.root / "fixture.fit"
        for name in ("kernel", "ramdisk", "fdt"):
            (self.root / name).write_bytes((name + "-independent-payload").encode() * 13)
        images = "\n".join(f'''{name} {{ data = /incbin/("{name}");
            type = "{kind}"; arch = "arm64"; compression = "none";
            load = <1 0x00200000>; hash-1 {{ algo = "sha256"; }}; }};'''
            for name, kind in (("kernel", "kernel"), ("ramdisk", "ramdisk"), ("fdt", "flat_dt")))
        (self.root / "fixture.its").write_text('''/dts-v1/;
            /memreserve/ 0x12340000 0x1000;
            / { description = "DCENT diagnostic test"; #address-cells = <2>;
            images { ''' + images + ''' }; configurations { default = "dcentos";
            dcentos { description = "original config"; kernel = "kernel";
            ramdisk = "ramdisk"; fdt = "fdt"; }; }; };''')
        self.run_tool("mkimage", "-f", "fixture.its", "fixture.fit")
        self.raw = self.fit.read_bytes()

    def run_tool(self, *args):
        return subprocess.run(args, cwd=self.root, capture_output=True, check=True, timeout=30)

    def test_positive_alias_exact_original_nodes_payloads_and_reservations(self):
        output = self.root / "aligned"
        receipt = entry.align_fit(self.raw, output)
        derived = (output / "sdboot.itb").read_bytes()
        before, after = entry.node_values(self.raw), entry.node_values(derived)
        self.assertEqual(set(after) - set(before), {"/configurations/" + entry.CONFIG})
        for path, props in before.items():
            self.assertEqual(props, after[path])
        self.assertEqual(after["/configurations/" + entry.CONFIG], before["/configurations/dcentos"])
        self.assertEqual(entry.reserve_map(self.raw), entry.reserve_map(derived))
        self.assertEqual(self.fit.read_bytes(), self.raw)
        self.assertTrue(receipt["all_original_property_bytes_preserved"])
        self.assertFalse(receipt["authentication_verified"])
        self.run_tool("dumpimage", "-l", str(output / "sdboot.itb"))
        for index, image in enumerate(entry.inspect_fit(derived)["images"]):
            extracted = self.root / (image["name"] + ".extracted")
            self.run_tool("dumpimage", "-T", "flat_dt", "-p", str(index), "-o", str(extracted),
                          str(output / "sdboot.itb"))
            self.assertEqual(extracted.read_bytes(), (self.root / image["name"]).read_bytes())

    def test_output_no_clobber(self):
        output = self.root / "existing"
        output.mkdir()
        marker = output / "keep"
        marker.write_bytes(b"untouched")
        with self.assertRaisesRegex(ValueError, "absent"):
            entry.align_fit(self.raw, output)
        self.assertEqual(marker.read_bytes(), b"untouched")

    def test_wrong_hash_and_symlink_input(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            entry.pinned(self.fit, "0" * 64)
        link = self.root / "link"
        link.symlink_to(self.fit)
        with self.assertRaisesRegex(ValueError, "symlink"):
            entry.pinned(link, entry.digest(self.raw))

    def test_corrupt_component_rejected_without_output(self):
        image = entry.inspect_fit(self.raw)["images"][0]
        corrupt = bytearray(self.raw)
        corrupt[image["file_offset"]] ^= 1
        with self.assertRaisesRegex(ValueError, "integrity"):
            entry.align_fit(bytes(corrupt), self.root / "rejected")
        self.assertFalse((self.root / "rejected").exists())

    def test_existing_conflicting_alias_rejected(self):
        self.run_tool("fdtput", "-c", str(self.fit), "/configurations/" + entry.CONFIG)
        with self.assertRaisesRegex(ValueError, "already exists"):
            entry.align_fit(self.fit.read_bytes(), self.root / "rejected")

    def test_signature_nodes_rejected(self):
        self.run_tool("fdtput", "-c", str(self.fit), "/configurations/dcentos/signature-1")
        with self.assertRaisesRegex(ValueError, "signed FIT"):
            entry.align_fit(self.fit.read_bytes(), self.root / "rejected")

    def test_external_data_rejected(self):
        self.run_tool("mkimage", "-E", "-f", "fixture.its", "external.fit")
        with self.assertRaisesRegex(ValueError, "inline FIT"):
            entry.align_fit((self.root / "external.fit").read_bytes(), self.root / "rejected")

    def test_fdtput_failure_leaves_no_published_directory(self):
        with self.assertRaisesRegex(ValueError, "fdtput failed"):
            entry.align_fit(self.raw, self.root / "rejected", fdtput="false")
        self.assertFalse((self.root / "rejected").exists())

    def test_unknown_profile_has_no_route_inference(self):
        report = entry.inspect_entry(fip(), self.raw)
        self.assertIsNone(report["fip"]["compiled_route_profile"])
        self.assertIsNone(report["required_configuration_present"])
        self.assertEqual(report["fip"]["bl33"]["expanded_sha256"], entry.digest(b"unknown U-Boot profile"))

    def test_fip_duplicate_uuid_and_overlapping_spans(self):
        payload = b"x" * 12
        for second_uuid, second_offset in ((entry.BL33_UUID, 148), (b"y" * 16, 140)):
            raw = (struct.pack("<IIQ", 0xaa640001, 1, 0)
                   + struct.pack("<16sQQQ", entry.BL33_UUID, 136, 12, 0)
                   + struct.pack("<16sQQQ", second_uuid, second_offset, 12, 0)
                   + struct.pack("<16sQQQ", bytes(16), 160, 0, 0) + payload * 2)
            with self.assertRaises(ValueError):
                entry.inspect_fip(raw)

    def test_fip_truncation_table_overlap_and_bad_terminal(self):
        original = fip()
        malformed = [original[:50], original[:-3]]
        for offset, value in ((32, 80), (72, len(original) + 1), (80, 1)):
            raw = bytearray(original)
            struct.pack_into("<Q", raw, offset, value)
            malformed.append(bytes(raw))
        for raw in malformed:
            with self.assertRaises(ValueError):
                entry.inspect_fip(raw)

    def test_lzma_bomb_and_trailing_bytes_rejected(self):
        with self.assertRaisesRegex(ValueError, "bounds"):
            entry.inspect_fip(fip(b"x" * (8 * 1024 * 1024 + 1)))
        raw = bytearray(fip())
        raw.extend(b"trailing")
        struct.pack_into("<Q", raw, 40, len(raw) - 96)
        struct.pack_into("<Q", raw, 72, len(raw))
        with self.assertRaisesRegex(ValueError, "trailing"):
            entry.inspect_fip(bytes(raw))

    def test_cli_unknown_profile_align_fails_before_output(self):
        path = self.root / "unknown.fip"
        path.write_bytes(fip())
        output = self.root / "rejected"
        result = subprocess.run(["python3", str(Path(entry.__file__)), "align", "--fip", str(path),
            "--fip-sha256", entry.digest(path.read_bytes()), "--fit", str(self.fit),
            "--fit-sha256", entry.digest(self.raw), "--output-directory", str(output)],
            capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exact observed boot profile", result.stderr)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
