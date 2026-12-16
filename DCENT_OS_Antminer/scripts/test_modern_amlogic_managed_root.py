"""Public key/newc controls using independent GNU cpio and the normal reader."""
import base64
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib

import modern_amlogic_managed_root as managed


def public_key():
    # Explicit constructed PUBLIC syntax fixture, never an operator credential.
    wire = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes(range(32))
    return b"ssh-ed25519 " + base64.b64encode(wire) + b" CONTROL-ONLY-no-live-authority\n"


class ManagedRootPublicTest(unittest.TestCase):
    def require_tool(self, name):
        if shutil.which(name) is None:
            if os.environ.get("DCENT_MANAGED_ROOT_REQUIRE_TOOLS") == "1":
                self.fail("required independent archive tool missing: " + name)
            self.skipTest("independent archive tool unavailable: " + name)

    def source(self):
        self.require_tool("cpio")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "etc/dcentos").mkdir(parents=True)
            (root / "etc/shadow").write_bytes(b"constructed-lock-placeholder\n")
            (root / "etc/dcentos/external-media-ephemeral-root").write_bytes(b"")
            run = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root,
                                 input=b".\netc\netc/dcentos\netc/shadow\netc/dcentos/external-media-ephemeral-root\n",
                                 capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            return run.stdout

    def test_only_one_public_record_added_with_original_metadata_preserved(self):
        raw = self.source()
        derived, report = managed.insert_public_key(raw, public_key(), 1700000000)
        original = managed.normalized_entries(raw)
        entries = managed.normalized_entries(derived)
        self.assertEqual(set(entries) - set(original), {managed.KEY_PATH})
        for name, row in original.items():
            self.assertEqual(entries[name], row)
        self.assertEqual(entries[managed.KEY_PATH][0][1:6], [0o100644, 0, 0, 1, 1700000000])
        self.assertEqual(entries[managed.KEY_PATH][1], public_key())
        self.assertTrue(report["all_original_records_and_member_metadata_unchanged"])
        self.assertEqual(derived[:managed.trailer_offset(raw)[0]], raw[:managed.trailer_offset(raw)[0]])
        run = subprocess.run(["cpio", "-t", "--quiet", "--numeric-uid-gid"], input=derived,
                             capture_output=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        names = run.stdout.decode().splitlines()
        self.assertEqual(len(names), 6)
        self.assertIn(managed.CPIO_KEY_PATH, names)

    def test_existing_key_and_bad_parent_do_not_get_overwritten(self):
        raw, _ = managed.insert_public_key(self.source(), public_key(), 1700000000)
        with self.assertRaisesRegex(ValueError, "existing operator key"):
            managed.insert_public_key(raw, public_key(), 1700000000)
        source = self.source()
        # Alter exactly the parent directory's mode to a symlink in a valid
        # fixture archive; production never admits a changed held source hash.
        marker = b"etc/dcentos\0"
        name_at = source.index(marker)
        header_at = name_at - 110
        bad = bytearray(source)
        bad[header_at + 14:header_at + 22] = b"0000a1ff"
        with self.assertRaisesRegex(ValueError, "ordinary original public-key parents"):
            managed.insert_public_key(bytes(bad), public_key(), 1700000000)

    def test_public_line_refuses_options_private_multiline_and_malformed_wire(self):
        good = public_key()
        self.assertEqual(managed.public_operator(good), good)
        wire = base64.b64decode(good.split()[1])
        bad_wire = wire[:15] + struct.pack(">I", 31) + wire[19:]
        for value in (b"", good.rstrip(), good + good, good.replace(b"\n", b"\r\n"),
                      b"command=anything " + good, b"-----BEGIN PRIVATE KEY-----\n",
                      b"ssh-rsa " + good.split()[1] + b"\n", b"ssh-ed25519 not-base64!\n",
                      b"ssh-ed25519 " + base64.b64encode(bad_wire) + b"\n"):
            with self.subTest(value=value[:30]), self.assertRaises(ValueError):
                managed.public_operator(value)

    def test_real_compressed_legacy_header_and_crc_controls(self):
        cpio, _ = managed.insert_public_key(self.source(), public_key(), 1700000000)
        raw = managed.ramdisk(cpio, 1700000000)
        h = struct.unpack(">7I4B32s", raw[:64])
        self.assertEqual(h[0], 0x27051956)
        self.assertEqual(h[1], zlib.crc32(raw[:4] + bytes(4) + raw[8:64]))
        self.assertEqual(h[3], len(raw) - 64)
        self.assertEqual(h[6], zlib.crc32(raw[64:]))
        self.assertEqual(h[4:6] + h[7:11], (0, 0, 5, 22, 3, 1))
        self.assertEqual(managed.decode_ramdisk(raw, len(cpio)), cpio)
        for at in (0, 4, 24, 64, len(raw) - 1):
            broken = bytearray(raw)
            broken[at] ^= 1
            with self.subTest(at=at), self.assertRaises(ValueError):
                managed.decode_ramdisk(bytes(broken), len(cpio))
        broken = bytearray(raw)
        broken[30] = 6  # A CRC-correct script container is not a ramdisk.
        struct.pack_into(">I", broken, 4, zlib.crc32(broken[:4] + bytes(4) + broken[8:64]))
        with self.assertRaises(ValueError):
            managed.decode_ramdisk(bytes(broken), len(cpio))

    def test_unqualified_full_root_refuses_before_derivation(self):
        with self.assertRaisesRegex(ValueError, "exact retained S21 ramdisk identity"):
            managed.derive(b"not the qualified root", public_key(), 1700000000)

    def test_container_matches_normal_mkimage_without_private_inputs(self):
        self.require_tool("mkimage")
        cpio, _ = managed.insert_public_key(self.source(), public_key(), 1700000000)
        expected = managed.ramdisk(cpio, 1700000000)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "payload.gz").write_bytes(expected[64:])
            run = subprocess.run(["mkimage", "-A", "arm64", "-O", "linux", "-T", "ramdisk",
                                  "-C", "gzip", "-a", "0", "-e", "0",
                                  "-n", "DCENT S21 DEV restricted root", "-d", "payload.gz", "root.uimage"],
                                 cwd=work, env=dict(os.environ, SOURCE_DATE_EPOCH="1700000000"),
                                 capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual((work / "root.uimage").read_bytes(), expected)


if __name__ == "__main__":
    unittest.main()
