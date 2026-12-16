"""Exercise the real S9 preparer with architecture-header-only fixtures.

The 64-byte ELF32 little-endian EM_ARM fixtures supply only the architecture
metadata that this preparer already checks. They are not runnable executables
and do not qualify a filesystem, release provenance, signing, or hardware boot.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import struct
import tempfile
import tomllib
import unittest


SCRIPT = Path(__file__).with_name("prepare_s9_variant_rootfs.py")
SPEC = importlib.util.spec_from_file_location("prepare_s9_baked_abi", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
NAMES = ("dcentrald", "dcentos-discovery", "dcentos-init")


def arm32_header(tag=0):
    data = bytearray(64)
    data[:6] = b"\x7fELF\x01\x01"
    struct.pack_into("<H", data, 18, 40)
    data[-1] = tag
    return bytes(data)


def foreign_headers():
    aarch64 = bytearray(arm32_header())
    aarch64[4] = 2
    struct.pack_into("<H", aarch64, 18, 183)
    x86 = bytearray(arm32_header())
    struct.pack_into("<H", x86, 18, 3)
    big_endian = bytearray(arm32_header())
    big_endian[5] = 2
    struct.pack_into(">H", big_endian, 18, 40)
    return {
        "non_elf": b"executable plaintext is not an ARM executable",
        "short_arm_header": arm32_header()[:63],
        "elf64_aarch64": bytes(aarch64),
        "elf32_x86": bytes(x86),
        "elf32_arm_big_endian": bytes(big_endian),
    }


def snapshot(root):
    observed = {}
    for path in (root, *sorted(root.rglob("*"))):
        status = path.lstat()
        identity = (status.st_mode, status.st_ino, status.st_size,
                    status.st_mtime_ns, status.st_ctime_ns)
        if path.is_symlink():
            contents = ("symlink", str(path.readlink()))
        elif path.is_dir():
            contents = ("directory", tuple(sorted(child.name for child in path.iterdir())))
        else:
            contents = ("file", path.read_bytes())
        observed[str(path.relative_to(root))] = (identity, contents)
    return observed


class BakedDaemonAbiTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.sequence = 0

    def rootfs(self, daemon_bytes):
        self.sequence += 1
        root = self.base / str(self.sequence) / "rootfs"
        (root / "etc/dcentos").mkdir(parents=True)
        (root / "usr/bin").mkdir(parents=True)
        (root / "etc/dcentos/board_target").write_text("am1-s9\n")
        (root / "etc/dcentrald.toml").write_text("original config\n")
        daemon = root / "usr/bin/dcentrald"
        daemon.write_bytes(daemon_bytes)
        daemon.chmod(0o755)
        return root

    def replacements(self, root):
        binaries = root.parent / "binaries"
        binaries.mkdir()
        for tag, name in enumerate(NAMES, 1):
            (binaries / name).write_bytes(arm32_header(tag))
        return binaries

    def assert_identity(self, root, target):
        self.assertEqual((root / "etc/dcentos/board_target").read_text(), target + "\n")
        config = tomllib.loads((root / "etc/dcentrald.toml").read_text())
        self.assertEqual(config["mining"]["model"], target.removeprefix("am1-"))
        self.assertIs(config["mining"]["enabled"], True)
        self.assertEqual(config["pool"]["url"], "")
        self.assertFalse((root / "etc/dcentrald-experimental.toml").exists())

    def test_valid_default_arm32_daemon_is_preserved_for_both_targets(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                payload = arm32_header(17)
                root = self.rootfs(payload)
                before = (root / "usr/bin/dcentrald").stat()
                MODULE.prepare(root, target)
                after = (root / "usr/bin/dcentrald").stat()
                self.assertEqual((root / "usr/bin/dcentrald").read_bytes(), payload)
                self.assertEqual((after.st_ino, after.st_mode, after.st_mtime_ns),
                                 (before.st_ino, before.st_mode, before.st_mtime_ns))
                self.assert_identity(root, target)
                self.assertFalse((root / "etc/dcentos/native-runtime-inputs.json").exists())

    def test_foreign_default_daemon_refuses_before_any_write(self):
        for label, payload in foreign_headers().items():
            for target in ("am1-s9i", "am1-s9j"):
                with self.subTest(payload=label, target=target):
                    root = self.rootfs(payload)
                    before = snapshot(root)
                    with self.assertRaisesRegex(ValueError, "current ARMv7 ELF required: dcentrald"):
                        MODULE.prepare(root, target)
                    self.assertEqual(snapshot(root), before)

    def test_valid_replacements_repair_foreign_baked_daemon(self):
        for label in ("non_elf", "elf64_aarch64"):
            for target in ("am1-s9i", "am1-s9j"):
                with self.subTest(baked=label, target=target):
                    root = self.rootfs(foreign_headers()[label])
                    binaries = self.replacements(root)
                    MODULE.prepare(root, target, binaries)
                    self.assert_identity(root, target)
                    receipts = json.loads((root / "etc/dcentos/native-runtime-inputs.json").read_text())
                    self.assertEqual(set(receipts), set(NAMES))
                    for name in NAMES:
                        installed = root / ("sbin/init" if name == "dcentos-init" else "usr/bin/" + name)
                        data = (binaries / name).read_bytes()
                        self.assertEqual(installed.read_bytes(), data)
                        self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
                        self.assertEqual(receipts[name], {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                    for name in ("dcentrald", "dcentos-init"):
                        self.assertEqual((root / f"etc/dcentos/{name}.sha256").read_text(), receipts[name]["sha256"] + "\n")
                    self.assertEqual((root / "etc/dcentos/dcentrald.md5").read_text(),
                                     hashlib.md5((binaries / "dcentrald").read_bytes(), usedforsecurity=False).hexdigest() + "\n")

    def test_each_bad_replacement_refuses_over_good_baked_daemon_before_any_write(self):
        for name in NAMES:
            for label, payload in foreign_headers().items():
                with self.subTest(replacement=name, payload=label):
                    root = self.rootfs(arm32_header(17))
                    binaries = self.replacements(root)
                    (binaries / name).write_bytes(payload)
                    before = snapshot(root)
                    with self.assertRaisesRegex(ValueError, "current ARMv7 ELF required: " + name):
                        MODULE.prepare(root, "am1-s9j", binaries)
                    self.assertEqual(snapshot(root), before)

    def test_existing_daemon_and_identity_gates_still_refuse_before_any_write(self):
        for gate in ("missing_daemon", "non_executable", "symlink", "wrong_marker", "persistent_override"):
            with self.subTest(gate=gate):
                root = self.rootfs(arm32_header(17))
                daemon = root / "usr/bin/dcentrald"
                if gate == "missing_daemon":
                    daemon.unlink()
                elif gate == "non_executable":
                    daemon.chmod(0o644)
                elif gate == "symlink":
                    outside = root.parent / "outside-daemon"
                    outside.write_bytes(arm32_header(19))
                    outside.chmod(0o755)
                    daemon.unlink()
                    daemon.symlink_to(outside)
                elif gate == "wrong_marker":
                    (root / "etc/dcentos/board_target").write_text("am2-s19pro\n")
                else:
                    (root / "data").mkdir()
                    (root / "data/dcentrald.toml").write_text("persistent pool override\n")
                before = snapshot(root)
                with self.assertRaises(ValueError):
                    MODULE.prepare(root, "am1-s9i")
                self.assertEqual(snapshot(root), before)


if __name__ == "__main__":
    unittest.main()
