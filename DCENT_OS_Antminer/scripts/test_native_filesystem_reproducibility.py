#!/usr/bin/env python3
"""Compare real ordinary ext images from the release filesystem constructor.

Run under the outer heavy lock. No block devices, mounts, firmware or signing.
Only the filesystem constructor is exercised; full release reproducibility
also depends on its source tree, toolchain, configuration and timestamps.
"""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

import release_native_sd as native


class NativeFilesystemReproducibility(unittest.TestCase):
    def check_filesystem(self, kind, size, *, populated=False):
        identity = "a970508d-8427-5998-a732-08c4de3afe1a"
        with tempfile.TemporaryDirectory(prefix="native-fs-repro-") as temporary:
            directory = Path(temporary)
            root = None
            if populated:
                root = directory / "root"
                for name in (native.runtime.DAEMON, "sbin/init", "usr/bin/dcentos-discovery"):
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"TEST_ONLY_NOT_EXECUTED\n")
                    path.chmod(0o755)
                for path in [root, *root.rglob("*")]:
                    os.utime(path, (1700000000, 1700000000))
            with patch.dict(os.environ, {
                "E2FSPROGS_FAKE_TIME": "1700000000",
                "SOURCE_DATE_EPOCH": "1700000000",
                "MKE2FS_CONFIG": "/etc/mke2fs.conf",
                "LC_ALL": "C",
            }):
                for name in ("first", "second"):
                    native.new_filesystem(directory / name, size, kind,
                                          identity, "DCENT_TEST", root=root)
            first, second = ((directory / name).read_bytes()
                             for name in ("first", "second"))
            self.assertEqual(len(first), size)
            self.assertEqual(first[1024 + 0xEC:1024 + 0xFC],
                             uuid.UUID(identity).bytes)
            self.assertEqual(hashlib.sha256(first).digest(),
                             hashlib.sha256(second).digest(),
                             "same inputs must produce byte-identical empty filesystems")

    def test_ext2_same_uuid_and_epoch_are_reproducible(self):
        self.check_filesystem("ext2", 16 * 1024**2)

    def test_ext4_same_uuid_and_epoch_are_reproducible(self):
        self.check_filesystem("ext4", 64 * 1024**2)

    def test_populated_ext2_same_source_tree_is_reproducible(self):
        self.check_filesystem("ext2", 16 * 1024**2, populated=True)

    def test_protected_path_command_syntax_refused_before_output(self):
        with tempfile.TemporaryDirectory(prefix="native-fs-path-") as temporary:
            directory = Path(temporary)
            for name in ("lib/space name.so", "lib/line\nbreak.so", "lib/quote\".so", "lib/../../outside"):
                output = directory / "image"
                with self.subTest(name=name), self.assertRaises(ValueError):
                    native.new_filesystem(output, 16 * 1024**2, "ext2",
                                          "a970508d-8427-5998-a732-08c4de3afe1a",
                                          "DCENT_TEST", protected_files=(name,))
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
