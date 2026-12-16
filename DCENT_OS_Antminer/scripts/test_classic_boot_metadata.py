"""Execute the producer's boot-metadata section against the real Storage reader.

The host fixture projects only UID/GID to the root ownership used by the CPIO
producer. File modes, types, links, descriptor IO and identity bytes remain
real. This is an offline regression, not live storage or boot qualification.
"""
import contextlib
import importlib.util
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
BOARD = PROJECT / "br2_external_dcentos/board/amlogic/am3-s19jpro-aml"
PRODUCER = BOARD / "post-build.sh"
HELPER = BOARD / "rootfs-overlay/usr/libexec/dcentos/classic-aml-storage.py"
SPEC = importlib.util.spec_from_file_location("classic_boot_storage", HELPER)
storage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(storage)
IDENTITY = {
    "etc/dcentos/board_target": b"am3-s19jpro-aml\n",
    "etc/dcentos-platform": b"am3-aml-s19jpro\n",
    "etc/dcentos/platform": b"am3-aml-s19jpro\n",
    "etc/dcentos/rail_gpio": b"437\n",
    "etc/hostname": b"dcentos-s19jpro-aml\n",
}


@contextlib.contextmanager
def archive_root_ownership():
    original_lstat, original_fstat = Path.lstat, os.fstat

    def project(row):
        fields = list(row)
        fields[4:6] = [0, 0]
        return os.stat_result(fields)

    def lstat(path, *args, **kwargs):
        return project(original_lstat(path, *args, **kwargs))

    with patch.object(Path, "lstat", lstat), patch.object(os, "fstat", lambda fd: project(original_fstat(fd))):
        yield


class ClassicBootMetadataTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="classic-boot-metadata-")
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name) / "target"
        self.root.mkdir(mode=0o755)
        for name in ("etc", "etc/dcentos", "etc/init.d", "tmp", "var", "var/run", "var/run/dropbear"):
            path = self.root / name
            path.mkdir(mode=0o755)
            path.chmod(0o755)
        for name, body in IDENTITY.items():
            (self.root / name).write_bytes(body)
            (self.root / name).chmod(0o664)
        # These are the observed inherited modes and alias, not fixture defaults.
        (self.root / "etc/dcentos/platform").chmod(0o644)
        (self.root / "etc/hostname").chmod(0o644)
        self.baseline = self.root / "etc/init.d/S37board_setup"
        self.baseline.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.baseline.chmod(0o775)
        (self.root / "tmp").chmod(0o775)
        (self.root / "etc/dropbear").symlink_to("/var/run/dropbear")
        self.key = self.root / "var/run/dropbear/kept-key"
        self.key.write_bytes(b"offline key-material preservation canary\n")
        self.key.chmod(0o600)
        source = PRODUCER.read_text()
        self.section = source.split("# BEGIN Classic protected boot metadata\n", 1)[1].split(
            "# END Classic protected boot metadata\n", 1)[0]

    def produce(self, mask="002"):
        script = "set -eu\numask " + mask + "\n" + self.section
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TARGET_DIR": str(self.root)}
        return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=10, check=False)

    def assert_storage_inputs(self):
        with archive_root_ownership():
            owner = storage.Storage(self.root)
            for name, body in IDENTITY.items():
                self.assertEqual(owner.protected_read("/" + name), body.decode().strip())
            descriptor = owner.regular_descriptor(storage.BASELINE, maximum=128 * 1024, mode=0o755)
            os.close(descriptor)
            self.assertEqual(owner.secure_directory("/etc/dropbear"), self.root / "etc/dropbear")
        self.assertEqual(stat.S_IMODE((self.root / "tmp").stat().st_mode), 0o1777)
        self.assertEqual(stat.S_IMODE((self.root / "etc/dropbear").stat().st_mode), 0o755)
        self.assertEqual(self.key.read_bytes(), b"offline key-material preservation canary\n")
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o600)

    def test_inherited_metadata_is_refused_by_the_real_reader(self):
        with archive_root_ownership():
            owner = storage.Storage(self.root)
            for name in ("etc/dcentos/board_target", "etc/dcentos-platform", "etc/dcentos/rail_gpio"):
                with self.subTest(name=name), self.assertRaises(storage.Refused):
                    owner.protected_read("/" + name)
            with self.assertRaises(storage.Refused):
                owner.regular_descriptor(storage.BASELINE, mode=0o755)
            with self.assertRaises(storage.Refused):
                owner.secure_directory("/etc/dropbear")

    def test_umask002_and_repeat_preserve_bytes_and_satisfy_storage(self):
        before = {name: (self.root / name).read_bytes() for name in IDENTITY}
        baseline = self.baseline.read_bytes()
        for mask in ("002", "002"):
            with self.subTest(umask=mask):
                run = self.produce(mask)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual({name: (self.root / name).read_bytes() for name in IDENTITY}, before)
                self.assertEqual(self.baseline.read_bytes(), baseline)
                self.assert_storage_inputs()

    def test_fresh_umask022_satisfies_storage_contract(self):
        before = {name: (self.root / name).read_bytes() for name in IDENTITY}
        run = self.produce("022")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual({name: (self.root / name).read_bytes() for name in IDENTITY}, before)
        self.assert_storage_inputs()

    def test_fresh_generated_identity_leaves_are_created_securely(self):
        for name in ("etc/dcentos/board_target", "etc/dcentos/platform"):
            (self.root / name).unlink()
        run = self.produce("002")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assert_storage_inputs()

    def test_foreign_alias_and_non_directory_preserve_their_targets(self):
        alias = self.root / "etc/dropbear"
        for target in ("/foreign/keys", "../var/run/dropbear"):
            alias.unlink()
            alias.symlink_to(target)
            with self.subTest(target=target):
                self.assertNotEqual(self.produce().returncode, 0)
                self.assertEqual(os.readlink(alias), target)
                self.assertEqual(self.key.read_bytes(), b"offline key-material preservation canary\n")
        alias.unlink()
        alias.write_bytes(b"preserved foreign file")
        self.assertNotEqual(self.produce().returncode, 0)
        self.assertEqual(alias.read_bytes(), b"preserved foreign file")

    def test_existing_real_key_directory_keeps_all_bytes(self):
        directory = self.root / "etc/dropbear"
        directory.unlink()
        directory.mkdir(mode=0o700)
        key = directory / "previous-key"
        key.write_bytes(b"existing key canary")
        key.chmod(0o600)
        self.assertEqual(self.produce().returncode, 0)
        self.assert_storage_inputs()
        self.assertEqual(key.read_bytes(), b"existing key canary")
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_indirect_identity_and_tmp_alias_do_not_modify_other_files(self):
        marker = self.root / "etc/dcentos/board_target"
        original = marker.read_bytes()
        marker.unlink()
        marker.symlink_to(self.key)
        self.assertNotEqual(self.produce().returncode, 0)
        self.assertEqual(self.key.read_bytes(), b"offline key-material preservation canary\n")
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o600)
        marker.unlink()
        marker.write_bytes(original)
        mode_before_link = stat.S_IMODE(marker.stat().st_mode)
        os.link(marker, self.root / "linked-marker")
        self.assertNotEqual(self.produce().returncode, 0)
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), mode_before_link)
        (self.root / "linked-marker").unlink()
        temporary = self.root / "tmp"
        temporary.rmdir()
        temporary.symlink_to(self.root / "var/run/dropbear")
        self.assertNotEqual(self.produce().returncode, 0)
        self.assertEqual(stat.S_IMODE((self.root / "var/run/dropbear").stat().st_mode), 0o755)


if __name__ == "__main__":
    unittest.main()
