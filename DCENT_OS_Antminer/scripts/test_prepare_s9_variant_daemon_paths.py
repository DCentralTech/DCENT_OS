"""Exercise the real preparer against Source-derived daemon placement layouts.

Every executable is a 64-byte architecture-header-only fixture, never run.
The local-only layout matches zynq/post-build.sh and S82dcentrald. The native
SD-shaped layout uses a real temporary hardlink as finalize_root.py does. It
retains the preparer's required am1-s9 donor marker, not a finalized variant. These
filesystem/API tests do not build, sign, boot or admit a production image.
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("prepare_s9_variant_rootfs.py")
SPEC = importlib.util.spec_from_file_location("prepare_s9_daemon_paths", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
PROJECT = SCRIPT.parent.parent
TARGETS = ("am1-s9i", "am1-s9j")
NAMES = ("dcentrald", "dcentos-discovery", "dcentos-init")
LOCAL = "usr/local/bin/dcentrald"
LEGACY = "usr/bin/dcentrald"


def arm_header(tag=0):
    data = bytearray(64)
    data[:6] = b"\x7fELF\x01\x01"
    struct.pack_into("<H", data, 18, 40)
    data[-1] = tag
    return bytes(data)


def foreign_headers():
    aarch64 = bytearray(arm_header())
    aarch64[4] = 2
    struct.pack_into("<H", aarch64, 18, 183)
    x86 = bytearray(arm_header())
    struct.pack_into("<H", x86, 18, 3)
    big = bytearray(arm_header())
    big[5] = 2
    struct.pack_into(">H", big, 18, 40)
    return {"plaintext": b"not an ELF", "short": arm_header()[:63],
            "aarch64": bytes(aarch64), "x86": bytes(x86), "big_endian": bytes(big)}


def snapshot(root):
    result = {}
    for path in (root, *sorted(root.rglob("*"))):
        info = path.lstat()
        metadata = (info.st_mode, info.st_ino, info.st_nlink, info.st_size,
                    info.st_mtime_ns, info.st_ctime_ns)
        if path.is_symlink():
            body = ("link", str(path.readlink()))
        elif path.is_dir():
            body = ("dir", tuple(sorted(item.name for item in path.iterdir())))
        else:
            body = ("file", path.read_bytes())
        result[str(path.relative_to(root))] = (metadata, body)
    return result


class BootSelectedDaemonPathTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.sequence = 0
        # These anchors come from independent production consumers, rather
        # than from the preparer's destination list under test.
        post = (PROJECT / "br2_external_dcentos/board/zynq/post-build.sh").read_text()
        service = (PROJECT / "br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S82dcentrald").read_text()
        finalizer = (PROJECT / "scripts/native_zynq_sd/finalize_root.py").read_text()
        self.assertIn('STAGED_BIN="${TARGET_DIR}/usr/local/bin/dcentrald"', post)
        self.assertIn('        DAEMON="/usr/local/bin/dcentrald"', service)
        self.assertIn('        set -- "$DAEMON" --config "$CONFIG"', service)
        self.assertIn('    os.link(daemon, alias)', finalizer)

    def rootfs(self, layout, *, local=None, legacy=None):
        self.sequence += 1
        root = self.base / str(self.sequence) / "rootfs"
        (root / "etc/dcentos").mkdir(parents=True)
        (root / "etc/dcentos/board_target").write_text("am1-s9\n")
        (root / "etc/dcentrald.toml").write_text("original config\n")
        # Opaque pre-existing signed metadata stays opaque and unchanged.
        # This preparer neither mints nor bypasses signed-image authority.
        (root / "etc/dcentos/runtime-image.json").write_bytes(b"opaque signed metadata fixture\n")
        (root / "etc/dcentos/runtime-image.sig").write_bytes(b"opaque signature fixture\n")
        if layout in ("local", "split", "hardlink"):
            path = root / LOCAL
            path.parent.mkdir(parents=True)
            path.write_bytes(arm_header(17) if local is None else local)
            path.chmod(0o755)
        if layout in ("legacy", "split", "hardlink"):
            path = root / LEGACY
            path.parent.mkdir(parents=True)
            if layout == "hardlink":
                os.link(root / LOCAL, path)
            else:
                path.write_bytes(arm_header(23) if legacy is None else legacy)
                path.chmod(0o755)
        return root

    def replacements(self, root):
        binaries = root.parent / "binaries"
        binaries.mkdir()
        for tag, name in enumerate(NAMES, 41):
            (binaries / name).write_bytes(arm_header(tag))
        return binaries

    def assert_identity_and_signed_metadata(self, root, target):
        self.assertEqual((root / "etc/dcentos/board_target").read_text(), target + "\n")
        self.assertEqual((root / "etc/dcentos/runtime-image.json").read_bytes(), b"opaque signed metadata fixture\n")
        self.assertEqual((root / "etc/dcentos/runtime-image.sig").read_bytes(), b"opaque signature fixture\n")

    def assert_replacement_receipts(self, root, binaries, daemon_paths):
        receipt = json.loads((root / "etc/dcentos/native-runtime-inputs.json").read_text())
        self.assertEqual(set(receipt), set(NAMES))
        for name in NAMES:
            data = (binaries / name).read_bytes()
            paths = daemon_paths if name == "dcentrald" else (
                "sbin/init" if name == "dcentos-init" else "usr/bin/dcentos-discovery",
            )
            for relative in paths:
                installed = root / relative
                self.assertEqual(installed.read_bytes(), data, relative)
                self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            self.assertEqual(receipt[name], {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        for name in ("dcentrald", "dcentos-init"):
            self.assertEqual((root / ("etc/dcentos/" + name + ".sha256")).read_text(), receipt[name]["sha256"] + "\n")
        self.assertEqual((root / "etc/dcentos/dcentrald.md5").read_text(),
                         hashlib.md5((binaries / "dcentrald").read_bytes(), usedforsecurity=False).hexdigest() + "\n")

    def test_post_build_local_only_default_is_accepted_and_preserved(self):
        for target in TARGETS:
            with self.subTest(target=target):
                root = self.rootfs("local")
                before = (root / LOCAL).stat()
                MODULE.prepare(root, target)
                after = (root / LOCAL).stat()
                self.assertEqual((after.st_ino, after.st_mode, after.st_mtime_ns),
                                 (before.st_ino, before.st_mode, before.st_mtime_ns))
                self.assertEqual((root / LOCAL).read_bytes(), arm_header(17))
                self.assertFalse((root / LEGACY).exists())
                self.assert_identity_and_signed_metadata(root, target)

    def test_legacy_usrbin_only_default_remains_supported(self):
        for target in TARGETS:
            with self.subTest(target=target):
                root = self.rootfs("legacy")
                MODULE.prepare(root, target)
                self.assertEqual((root / LEGACY).read_bytes(), arm_header(23))
                self.assertFalse((root / LOCAL).exists())
                self.assert_identity_and_signed_metadata(root, target)

    def test_native_hardlink_layout_survives_default_and_replacements(self):
        for target in TARGETS:
            with self.subTest(target=target):
                root = self.rootfs("hardlink")
                inode = (root / LOCAL).stat().st_ino
                MODULE.prepare(root, target)
                self.assertEqual((root / LOCAL).read_bytes(), arm_header(17))
                (root / "etc/dcentos/board_target").write_text("am1-s9\n")
                binaries = self.replacements(root)
                MODULE.prepare(root, target, binaries)
                self.assert_replacement_receipts(root, binaries, (LOCAL, LEGACY))
                for relative in (LOCAL, LEGACY):
                    self.assertEqual((root / relative).stat().st_ino, inode)
                    self.assertEqual((root / relative).stat().st_nlink, 2)
                self.assert_identity_and_signed_metadata(root, target)

    def test_distinct_valid_default_paths_are_both_preserved(self):
        for target in TARGETS:
            with self.subTest(target=target):
                root = self.rootfs("split")
                inodes = [(root / path).stat().st_ino for path in (LOCAL, LEGACY)]
                self.assertNotEqual(*inodes)
                MODULE.prepare(root, target)
                self.assertEqual((root / LOCAL).read_bytes(), arm_header(17))
                self.assertEqual((root / LEGACY).read_bytes(), arm_header(23))
                self.assertEqual([(root / path).stat().st_ino for path in (LOCAL, LEGACY)], inodes)

    def test_each_present_foreign_default_path_refuses_before_any_write(self):
        for target in TARGETS:
            for relative in (LOCAL, LEGACY):
                for label, data in foreign_headers().items():
                    with self.subTest(target=target, path=relative, payload=label):
                        root = self.rootfs("split")
                        (root / relative).write_bytes(data)
                        before = snapshot(root)
                        with self.assertRaisesRegex(ValueError, "current ARMv7 ELF required: dcentrald"):
                            MODULE.prepare(root, target)
                        self.assertEqual(snapshot(root), before)

    def test_all_three_replacements_repair_every_present_consumed_daemon_path(self):
        for target in TARGETS:
            for layout in ("local", "split", "hardlink"):
                with self.subTest(target=target, layout=layout):
                    # In the split case usr/bin is already ARM32, but the
                    # production service selects the foreign local-bin file.
                    root = self.rootfs(layout, local=foreign_headers()["aarch64"])
                    inode = (root / LOCAL).stat().st_ino
                    binaries = self.replacements(root)
                    MODULE.prepare(root, target, binaries)
                    paths = (LOCAL,) if layout == "local" else (LOCAL, LEGACY)
                    self.assert_replacement_receipts(root, binaries, paths)
                    self.assertEqual((root / LOCAL).stat().st_ino, inode)
                    if layout == "hardlink":
                        self.assertEqual((root / LEGACY).stat().st_ino, inode)
                        self.assertEqual((root / LOCAL).stat().st_nlink, 2)
                    self.assert_identity_and_signed_metadata(root, target)

    def test_each_bad_replacement_refuses_over_valid_split_paths_before_any_write(self):
        for name in NAMES:
            for label, data in foreign_headers().items():
                with self.subTest(name=name, payload=label):
                    root = self.rootfs("split")
                    binaries = self.replacements(root)
                    (binaries / name).write_bytes(data)
                    before = snapshot(root)
                    with self.assertRaisesRegex(ValueError, "current ARMv7 ELF required: " + name):
                        MODULE.prepare(root, "am1-s9j", binaries)
                    self.assertEqual(snapshot(root), before)

    def test_present_nonregular_or_nonexecutable_paths_and_missing_daemon_refuse(self):
        for relative in (LOCAL, LEGACY):
            for gate in ("nonexec", "symlink", "directory"):
                with self.subTest(path=relative, gate=gate):
                    root = self.rootfs("split")
                    path = root / relative
                    if gate == "nonexec":
                        path.chmod(0o644)
                    else:
                        path.unlink()
                        if gate == "directory":
                            path.mkdir()
                        else:
                            path.symlink_to(root / (LEGACY if relative == LOCAL else LOCAL))
                    before = snapshot(root)
                    with self.assertRaises(ValueError):
                        MODULE.prepare(root, "am1-s9i")
                    self.assertEqual(snapshot(root), before)
        root = self.rootfs("legacy")
        (root / LEGACY).unlink()
        before = snapshot(root)
        with self.assertRaises(ValueError):
            MODULE.prepare(root, "am1-s9i")
        self.assertEqual(snapshot(root), before)


if __name__ == "__main__":
    unittest.main()
