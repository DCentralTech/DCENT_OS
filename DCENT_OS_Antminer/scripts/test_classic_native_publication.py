"""Ordinary-file qualification of the exact Classic native namespace owner."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from classic_aml_entry import prepare_native_boot as native
import test_classic_aml_signed_entry as fixture

HELPER = (Path(__file__).resolve().parents[1] / "br2_external_dcentos/board/amlogic/am3-s19jpro-aml"
          / "rootfs-overlay/usr/libexec/dcentos/classic-native-boot.py")
spec = importlib.util.spec_from_file_location("classic_native_publication", HELPER)
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)


class FixtureStorage:
    def __init__(self, root):
        self.root, self.checks, self.change_at = root, 0, None
        self.foreign_mounts = []

    def path(self, path):
        return self.root / path.lstrip("/")

    def check(self):
        self.checks += 1

    def mounted(self):
        return {"volume_mount_id": "2" if self.change_at and self.checks >= self.change_at else "1"}

    def mounts(self):
        return [{"target": point} for point in self.foreign_mounts]

    def secure_directory(self, name, create=False, mode=0o755):
        path = self.root
        for component in Path(name).parts[1:]:
            path /= component
            if create and not path.exists() and not path.is_symlink():
                path.mkdir(mode=mode)
            row = path.lstat()
            publisher.require(stat.S_ISDIR(row.st_mode) and row.st_uid == os.geteuid()
                              and row.st_mode & 0o022 == 0, "unsafe test directory")
        return path


class AllocatedSpace:
    """Bounded-capacity fixture using actual allocated, inode-deduplicated IO.

    This is a conservation model around real ordinary files, not a UBIFS or
    physical power-loss claim. Sparse logical length never becomes free space.
    """
    def __init__(self, storage, free):
        self.storage = storage
        self.volume = storage.secure_directory("/mnt/dcentos-nvdata", create=True, mode=0o700)
        self.capacity = free + self.allocated()
        self.queries = []

    def allocated(self):
        seen, total = set(), 0
        for path in [self.volume, *self.volume.rglob("*")]:
            row = path.lstat()
            identity = row.st_dev, row.st_ino
            if identity not in seen:
                seen.add(identity)
                total += row.st_blocks * 512
        return total

    def __call__(self, path):
        if Path(path) != self.storage.path(publisher.BASE):
            raise AssertionError("unexpected publication space query")
        free = (self.capacity - self.allocated()) // 4096
        self.queries.append({"allocated": self.allocated(), "available_bytes": free * 4096})
        return SimpleNamespace(f_bavail=free, f_frsize=4096)


class ClassicNativePublicationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.SignedClassicEntryTest.setUpClass()
        cls.source = fixture.SignedClassicEntryTest
        cls.work = tempfile.TemporaryDirectory(prefix="classic-publication-source-")
        root = Path(cls.work.name)
        paths = [root / name for name in ("release.tar", "trusted.pub", "donor.dtb", "resident.bin")]
        for path, raw in zip(paths, (cls.source.package, cls.source.public, cls.source.dtb, cls.source.resident)):
            path.write_bytes(raw)
        key = root / "TEST-key.pem"
        key.write_bytes(cls.source.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
        key.chmod(0o600)
        cls.report = native.prepare(*paths, root / "out", signing_key=key)
        cls.bundle = root / "out/publish"
        cls.identity = cls.report["authenticated_manifest_sha256"]

    @classmethod
    def tearDownClass(cls):
        cls.work.cleanup()

    def setUp(self):
        self.workdir = tempfile.TemporaryDirectory(prefix="classic-publication-test-")
        self.addCleanup(self.workdir.cleanup)
        self.root = Path(self.workdir.name)
        self.storage = FixtureStorage(self.root / "target")
        self.storage.root.mkdir(mode=0o700)
        anchor = self.storage.path("/etc/dcentos/release_ed25519.pub")
        anchor.parent.mkdir(parents=True, mode=0o700)
        anchor.write_bytes(self.source.public)
        anchor.chmod(0o600)
        self.input = self.root / "bundle"
        shutil.copytree(self.bundle, self.input)
        self.owner = publisher.Publisher(self.storage, owner=os.geteuid())

    def test_publishes_exact_signed_files_and_preserves_vendor_and_previous_namespace(self):
        base = self.storage.secure_directory(publisher.BASE, create=True, mode=0o700)
        (base.parent / "vendor-log").write_bytes(b"held vendor log")
        previous = base / ("a" * 64)
        previous.mkdir(mode=0o700)
        (previous / "old-selection").write_bytes(b"unchanged")
        result = self.owner.publish(self.input)
        target = base / self.identity
        self.assertFalse(result["boot_selector_changed"])
        self.assertEqual({p.name for p in target.iterdir()}, publisher.FILES | {"PUBLISHED.json"})
        inodes = {name: (target / name).stat().st_ino for name in publisher.FILES}
        for name in publisher.FILES:
            self.assertEqual((target / name).read_bytes(), (self.input / name).read_bytes())
        self.assertEqual(self.owner.publish(self.input), result)
        self.assertEqual(inodes, {name: (target / name).stat().st_ino for name in publisher.FILES})
        self.assertEqual((previous / "old-selection").read_bytes(), b"unchanged")
        self.assertEqual((base.parent / "vendor-log").read_bytes(), b"held vendor log")
        self.assertGreater(self.storage.checks, 10)

    def test_unauthenticated_aliases_corruption_extra_and_unbounded_inputs_do_not_mutate_namespace(self):
        cases = ("signature", "corrupt", "extra", "symlink", "hardlink", "oversized", "wrong-anchor")
        original = {name: (self.input / name).read_bytes() for name in publisher.FILES}
        for case in cases:
            with self.subTest(case=case):
                shutil.rmtree(self.input)
                self.input.mkdir(mode=0o700)
                for name, raw in original.items():
                    (self.input / name).write_bytes(raw)
                if case == "signature":
                    (self.input / "NATIVE_BOOT.sig").write_bytes(b"x" * 64)
                elif case == "corrupt":
                    raw = bytearray(original["Image"]); raw[-1] ^= 1
                    (self.input / "Image").write_bytes(raw)
                elif case == "extra":
                    (self.input / "unknown").write_bytes(b"extra")
                elif case in ("symlink", "hardlink"):
                    (self.input / "Image").unlink()
                    if case == "symlink":
                        (self.input / "Image").symlink_to(self.bundle / "Image")
                    else:
                        os.link(self.bundle / "Image", self.input / "Image")
                elif case == "oversized":
                    with (self.input / "boot-guard.bin").open("r+b") as stream:
                        stream.truncate(65537)
                else:
                    self.storage.path("/etc/dcentos/release_ed25519.pub").write_bytes(
                        Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.PEM,
                                                                              serialization.PublicFormat.SubjectPublicKeyInfo))
                with self.assertRaises((ValueError, OSError)):
                    self.owner.publish(self.input)
                self.assertFalse(self.storage.path(publisher.BASE).exists())

    def test_signed_path_escape_foreign_scope_and_noncanonical_json_refuse(self):
        original = (self.input / "NATIVE_BOOT.json").read_bytes()
        for case in ("escape", "scope", "noncanonical", "duplicate"):
            with self.subTest(case=case):
                document = json.loads(original)
                if case == "escape":
                    document["copy_directory"] = "/dcentos/native-boot/../config"
                elif case == "scope":
                    document["board_target"] = "am3-s21"
                raw = publisher.canonical(document)
                if case == "noncanonical": raw = json.dumps(document).encode()
                if case == "duplicate": raw = raw.replace(b'{\n', b'{\n  "schema": "duplicate",\n', 1)
                (self.input / "NATIVE_BOOT.json").write_bytes(raw)
                (self.input / "NATIVE_BOOT.sig").write_bytes(self.source.key.sign(raw))
                with self.assertRaises(ValueError): self.owner.publish(self.input)
                self.assertFalse(self.storage.path(publisher.BASE).exists())

    def test_reserve_and_mount_owner_are_checked_before_file_publication(self):
        with patch.object(publisher.os, "statvfs", return_value=SimpleNamespace(f_bavail=0, f_frsize=4096)):
            with self.assertRaisesRegex(ValueError, "reserve"):
                self.owner.publish(self.input)
        self.assertFalse(self.storage.path(publisher.BASE + "/" + self.identity).exists())
        self.storage.change_at = self.storage.checks + 2
        with self.assertRaisesRegex(ValueError, "ownership changed"):
            self.owner.publish(self.input)
        self.assertFalse(self.storage.path(publisher.BASE + "/" + self.identity).exists())

    def test_foreign_mounts_cannot_redirect_the_owned_native_namespace(self):
        for point in ("/mnt/dcentos-nvdata/dcentos", publisher.BASE,
                      publisher.BASE + "/" + self.identity, publisher.BASE + "/child\\040name"):
            with self.subTest(point=point):
                self.storage.foreign_mounts = [point]
                with self.assertRaisesRegex(ValueError, "foreign mount"):
                    self.owner.publish(self.input)
                self.assertFalse(self.storage.path(publisher.BASE).exists())
        self.storage.foreign_mounts = ["/mnt/dcentos-nvdata", "/data", "/etc/dropbear",
                                      publisher.BASE + "-other", publisher.BASE + "\\040other",
                                      "/mnt/dcentos-nvdata/dcentos-other"]
        self.owner.publish(self.input)

    def test_interrupted_publish_preserves_previous_namespace_and_resumes_exact_completed_files(self):
        base = self.storage.secure_directory(publisher.BASE, create=True, mode=0o700)
        previous = base / ("b" * 64)
        previous.mkdir(mode=0o700)
        (previous / "selected").write_bytes(b"previous boot remains selected")
        def interrupt(name):
            if name == "boot-guard.bin": raise RuntimeError("injected interruption after fsync")
        self.owner.checkpoint = interrupt
        with self.assertRaisesRegex(RuntimeError, "injected interruption"):
            self.owner.publish(self.input)
        target = base / self.identity
        self.assertFalse((target / "PUBLISHED.json").exists())
        before = {p.name: p.stat().st_ino for p in target.iterdir()}
        self.owner.checkpoint = lambda name: None
        self.owner.publish(self.input)
        for name, inode in before.items(): self.assertEqual((target / name).stat().st_ino, inode)
        self.assertEqual((previous / "selected").read_bytes(), b"previous boot remains selected")
        # Corruption of an already committed final is refused, never rewritten.
        (target / "Image").write_bytes(b"torn")
        with self.assertRaisesRegex(ValueError, "existing namespace differs"):
            self.owner.publish(self.input)
        self.assertEqual((previous / "selected").read_bytes(), b"previous boot remains selected")

    def test_torn_staging_writes_and_link_before_unlink_crashes_resume(self):
        for phase in ("partial:Image", "partial:PUBLISHED.json", "linked:Image", "linked:PUBLISHED.json"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix="classic-torn-") as temporary:
                storage = FixtureStorage(Path(temporary))
                anchor = storage.path("/etc/dcentos/release_ed25519.pub")
                anchor.parent.mkdir(parents=True, mode=0o700)
                anchor.write_bytes(self.source.public)
                anchor.chmod(0o600)
                base = storage.secure_directory(publisher.BASE, create=True, mode=0o700)
                previous = base / ("c" * 64)
                previous.mkdir(mode=0o700)
                (previous / "selected").write_bytes(b"original selection")
                def interrupt(name):
                    if name == phase: raise RuntimeError("actual interrupted write/link")
                owner = publisher.Publisher(storage, owner=os.geteuid(), checkpoint=interrupt)
                with self.assertRaisesRegex(RuntimeError, "actual interrupted"):
                    owner.publish(self.input)
                name = phase.split(":")[1]
                target, staging = base / self.identity, base / (".staging-" + self.identity)
                expected = (self.input / name).read_bytes() if name in publisher.FILES else publisher.canonical({
                    "schema": "dcentos.classic-native-published/v1",
                    "manifest_sha256": hashlib.sha256((self.input / "NATIVE_BOOT.json").read_bytes()).hexdigest(),
                    "copy_directory": "/dcentos/native-boot/" + self.identity, "boot_selector_changed": False})
                if phase.startswith("partial:"):
                    self.assertFalse((target / name).exists())
                    self.assertEqual((staging / name).stat().st_size, len(expected) // 2)
                else:
                    self.assertEqual((target / name).stat().st_nlink, 2)
                    self.assertEqual((target / name).read_bytes(), expected)
                owner.checkpoint = lambda name: None
                owner.publish(self.input)
                self.assertTrue((target / "PUBLISHED.json").is_file())
                self.assertFalse(staging.exists())
                self.assertEqual((target / name).read_bytes(), expected)
                self.assertEqual((target / name).stat().st_nlink, 1)
                self.assertEqual((previous / "selected").read_bytes(), b"original selection")

    def space_owner(self, directory):
        storage = FixtureStorage(Path(directory))
        anchor = storage.path("/etc/dcentos/release_ed25519.pub")
        anchor.parent.mkdir(parents=True, mode=0o700)
        anchor.write_bytes(self.source.public)
        anchor.chmod(0o600)
        volume = storage.secure_directory("/mnt/dcentos-nvdata", create=True, mode=0o700)
        canary = volume / "vendor-canary"
        canary.write_bytes(b"previous vendor bytes")
        total = sum((self.input / name).stat().st_size for name in publisher.FILES)
        space = AllocatedSpace(storage, total + publisher.RESERVE + 1024**2)
        owner = publisher.Publisher(storage, owner=os.geteuid())
        return storage, owner, space, canary, total

    def test_committed_payload_and_receipt_resume_with_only_remaining_space(self):
        for phase in ("Image", "linked:Image", "partial:PUBLISHED.json", "linked:PUBLISHED.json"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix="classic-space-") as directory:
                storage, owner, space, canary, total = self.space_owner(directory)
                def interrupt(name, phase=phase):
                    if name == phase: raise RuntimeError("actual interrupted completed Image")
                owner.checkpoint = interrupt
                with patch.object(publisher.os, "statvfs", space):
                    with self.assertRaisesRegex(RuntimeError, "interrupted completed Image"):
                        owner.publish(self.input)
                    target = storage.path(publisher.BASE) / self.identity
                    image = target / "Image"
                    inode = image.stat().st_ino
                    free = space(storage.path(publisher.BASE)).f_bavail * 4096
                    remaining = sum((self.input / name).stat().st_size for name in publisher.FILES
                                    if not (target / name).exists())
                    self.assertLess(remaining + publisher.RESERVE, free)
                    self.assertLess(free, total + publisher.RESERVE)
                    owner.checkpoint = lambda name: None
                    owner.publish(self.input)
                    self.assertGreaterEqual(space(storage.path(publisher.BASE)).f_bavail * 4096, publisher.RESERVE)
                self.assertEqual(image.stat().st_ino, inode)
                self.assertEqual(image.stat().st_nlink, 1)
                self.assertTrue((target / "PUBLISHED.json").is_file())
                self.assertEqual(canary.read_bytes(), b"previous vendor bytes")

    def test_torn_staging_is_cleaned_before_observing_actual_reclaimed_space(self):
        with tempfile.TemporaryDirectory(prefix="classic-partial-space-") as directory:
            storage, owner, space, canary, total = self.space_owner(directory)
            def interrupt(name):
                if name == "partial:Image": raise RuntimeError("actual interrupted partial Image")
            owner.checkpoint = interrupt
            with patch.object(publisher.os, "statvfs", space):
                with self.assertRaisesRegex(RuntimeError, "interrupted partial Image"):
                    owner.publish(self.input)
                staging = storage.path(publisher.BASE) / (".staging-" + self.identity)
                partial = staging / "Image"
                self.assertGreater(partial.stat().st_blocks, 0)
                before = space.allocated()
                self.assertLess(space(storage.path(publisher.BASE)).f_bavail * 4096, total + publisher.RESERVE)
                space.queries.clear()
                owner.checkpoint = lambda name: None
                owner.publish(self.input)
            self.assertLess(space.queries[0]["allocated"], before)
            self.assertFalse(staging.exists())
            self.assertEqual(canary.read_bytes(), b"previous vendor bytes")

    def test_sparse_staging_logical_length_cannot_grant_missing_space(self):
        base = self.storage.secure_directory(publisher.BASE, create=True, mode=0o700)
        target = base / self.identity
        target.mkdir(mode=0o700)
        staging = base / (".staging-" + self.identity)
        staging.mkdir(mode=0o700)
        pending = staging / "Image"
        with pending.open("xb") as stream:
            stream.truncate((self.input / "Image").stat().st_size)
        pending.chmod(0o600)
        self.assertEqual(pending.stat().st_blocks, 0)
        space = AllocatedSpace(self.storage, publisher.RESERVE + 1024**2)
        with patch.object(publisher.os, "statvfs", space), self.assertRaisesRegex(ValueError, "reserve"):
            self.owner.publish(self.input)
        self.assertFalse(pending.exists())
        self.assertFalse((target / "Image").exists())
        self.assertFalse((target / "PUBLISHED.json").exists())
        self.assertLessEqual(space.queries[0]["available_bytes"], publisher.RESERVE + 1024**2)

    def test_foreign_final_and_unexplained_staging_links_are_not_credited_or_removed(self):
        for case in ("corrupt-final", "unpaired-hardlink", "wrong-inode", "three-links"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(prefix="classic-space-alias-") as directory:
                storage, owner, space, canary, _ = self.space_owner(directory)
                base = storage.secure_directory(publisher.BASE, create=True, mode=0o700)
                target, staging = base / self.identity, base / (".staging-" + self.identity)
                target.mkdir(mode=0o700)
                staging.mkdir(mode=0o700)
                final, pending = target / "Image", staging / "Image"
                if case == "corrupt-final":
                    final.write_bytes(b"foreign final body")
                    final.chmod(0o600)
                    other = staging / "NATIVE_BOOT.json"
                    other.write_bytes(b"disposable only after full validation")
                    other.chmod(0o600)
                elif case == "unpaired-hardlink":
                    outside = Path(directory) / "outside"
                    outside.write_bytes(b"unexplained linked inode")
                    outside.chmod(0o600)
                    os.link(outside, pending)
                else:
                    final.write_bytes((self.input / "Image").read_bytes())
                    final.chmod(0o600)
                    if case == "wrong-inode":
                        pending.write_bytes(final.read_bytes())
                        pending.chmod(0o600)
                    else:
                        os.link(final, pending)
                        os.link(final, Path(directory) / "third-name")
                before = {str(p.relative_to(base)): (p.lstat().st_ino, p.read_bytes())
                          for p in base.rglob("*") if p.is_file()}
                with patch.object(publisher.os, "statvfs", space), self.assertRaises(ValueError):
                    owner.publish(self.input)
                self.assertEqual({str(p.relative_to(base)): (p.lstat().st_ino, p.read_bytes())
                                  for p in base.rglob("*") if p.is_file() and p.name != ".publish.lock"}, before)
                self.assertEqual(canary.read_bytes(), b"previous vendor bytes")

    def test_receipt_rounding_and_metadata_headroom_are_required_before_creation(self):
        total = sum((self.input / name).stat().st_size for name in publisher.FILES)
        # Enough for the old unrounded eight payloads, but not a separately
        # allocated completion receipt and both names/inode of every new leaf.
        free = ((total + 4095) // 4096) * 4096 + publisher.RESERVE
        with (patch.object(publisher.os, "statvfs", return_value=SimpleNamespace(f_bavail=free // 4096, f_frsize=4096)),
              self.assertRaisesRegex(ValueError, "reserve")):
            self.owner.publish(self.input)
        self.assertFalse(self.storage.path(publisher.BASE + "/" + self.identity).exists())
        for unit in (0, -1, 1024**2 + 1):
            with (self.subTest(unit=unit), patch.object(publisher.os, "statvfs", return_value=SimpleNamespace(f_bavail=2**40, f_frsize=unit)),
                  self.assertRaisesRegex(ValueError, "allocation unit")):
                self.owner.publish(self.input)


if __name__ == "__main__":
    unittest.main()
