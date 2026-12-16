#!/usr/bin/env python3
"""Real detached-signature/bootstrap proofs on private ordinary files."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("capsule", SCRIPTS / "lib/sysupgrade_stock95_capsule.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CapsuleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-stock95-capsule-")
        self.addCleanup(self.temporary.cleanup)
        self.fs = Path(self.temporary.name)
        self.nonce = "a" * 64
        self.root = "/data/.dcent-stock95." + self.nonce
        self.real = self.fs / self.root.lstrip("/")
        for directory in (self.fs / "data", self.real, self.real / "libexec", self.real / "libexec/dcentos", self.fs / "run", self.fs / "etc/dcentos"):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key = self.fs / "key.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.key)], check=True, capture_output=True)
        self.pub = self.fs / "etc/dcentos/release_ed25519.pub"
        subprocess.run(["openssl", "pkey", "-in", str(self.key), "-pubout", "-out", str(self.pub)], check=True, capture_output=True)
        self.pub.chmod(0o644)
        self.payloads = {name: ("ordinary file proof: " + name + "\n").encode() for name in m.MEMBERS}
        for name, data in self.payloads.items():
            target = self.real / name
            target.write_bytes(data)
            target.chmod(0o700)
        self.capsule = self.archive(self.payloads)
        capsule_path = self.real / "stock95-updater.tar"
        capsule_path.write_bytes(self.capsule); capsule_path.chmod(0o600)
        self.manifest = {
            "manifest_profile": "dcentos.sysupgrade-authority/v1", "storage_profile": "am1-s9-stock95-v1",
            "initialize_inactive": True, "board": "am1-s9", "board_target": "am1-s9",
            "toolbox": {"install_mode": "target_sysupgrade"},
            "artifacts": {"updater": {"file": "stock95-updater.tar", "size": len(self.capsule),
                                      "sha256": hashlib.sha256(self.capsule).hexdigest()}},
        }
        self.package()

    @staticmethod
    def archive(payloads):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in payloads.items():
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = len(data), 0o700
                archive.addfile(entry, io.BytesIO(data))
        return buffer.getvalue()

    def package(self, key=None):
        self.message = json.dumps(self.manifest, indent=2).encode()
        message = self.fs / "manifest-to-sign"
        message.write_bytes(self.message)
        signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key or self.key),
                                    "-in", str(message)], check=True, capture_output=True).stdout
        files = {"MANIFEST.json": self.message, "MANIFEST.sig": signature,
                 "release_ed25519.pub": self.pub.read_bytes(), "kernel": b"kernel", "root": b"root",
                 "METADATA": b"test", "SHA256SUMS": b"not authority", "stock95-updater.tar": self.capsule}
        if hasattr(self, "recovery"):
            files["recovery.itb"] = self.recovery
        target = self.real / "package.tar"
        target.write_bytes(self.archive({"sysupgrade-am1-s9/" + key: value for key, value in files.items()}))
        target.chmod(0o600)

    def verify(self, nonce=None):
        return m.verify(self.root + "/sysupgrade", self.root, self.root + "/stock95-updater.tar",
                        ["--request-nonce", nonce or self.nonce, "--stop-miner", self.root + "/package.tar"], self.fs)

    def test_actual_detached_signature_and_complete_staged_inventory(self):
        manifest_sha, capsule_sha = self.verify()
        self.assertEqual(manifest_sha, hashlib.sha256(self.message).hexdigest())
        self.assertEqual(capsule_sha, hashlib.sha256(self.capsule).hexdigest())

    def test_signed_package_may_carry_independent_recovery_artifact(self):
        self.recovery = b"source-authored recovery artifact; device independently checks the production pin"
        self.manifest["artifacts"]["recovery"] = {"file": "recovery.itb", "size": len(self.recovery),
                                                   "sha256": hashlib.sha256(self.recovery).hexdigest()}
        self.package()
        manifest_sha, _ = self.verify()
        self.assertEqual(manifest_sha, hashlib.sha256(self.message).hexdigest())

    def test_ordinary_profile_refuses_recovery_companion_in_bootstrap(self):
        self.recovery = b"ordinary-profile recovery companion must be refused"
        self.manifest["storage_profile"] = "legacy"
        self.manifest["artifacts"]["recovery"] = {"file": "recovery.itb", "size": len(self.recovery),
                                                   "sha256": hashlib.sha256(self.recovery).hexdigest()}
        self.package()
        with self.assertRaisesRegex(ValueError, "explicit signed stock95"):
            self.verify()

    def test_package_embedded_self_signed_key_is_not_trusted(self):
        other = self.fs / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)], check=True, capture_output=True)
        original = self.pub.read_bytes()
        subprocess.run(["openssl", "pkey", "-in", str(other), "-pubout", "-out", str(self.pub)], check=True, capture_output=True)
        self.package(other)  # Package embeds the matching attacker's key.
        self.pub.write_bytes(original)  # Installed authority remains independent.
        with self.assertRaisesRegex(ValueError, "installed release key"): self.verify()

    def test_member_tamper_extra_link_and_nonce_cannot_remap_helpers(self):
        helper = self.real / "libexec/dcentos/sysupgrade-s9-stock95.py"
        original = helper.read_bytes()
        helper.write_bytes(b"tampered runtime")
        with self.assertRaisesRegex(ValueError, "differs"): self.verify()
        helper.write_bytes(original)
        extra = self.real / "unexpected"
        extra.write_text("not signed")
        with self.assertRaisesRegex(ValueError, "extra/missing"): self.verify()
        extra.unlink()
        other = self.fs / "outside"
        other.write_bytes(original)
        helper.unlink(); helper.symlink_to(other)
        with self.assertRaises(ValueError): self.verify()
        helper.unlink(); helper.write_bytes(original); helper.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "custody differs"): self.verify("b" * 64)

    def test_contradictory_first_install_or_typed_profile_refuses(self):
        for changes in ({"initialize_inactive": "true"}, {"storage_profile": "legacy"},
                        {"toolbox": {"install_mode": "first_install_only"}}, {"board_target": "am2-s19j"}):
            with self.subTest(changes=changes):
                before = dict(self.manifest)
                self.manifest.update(changes); self.package()
                with self.assertRaisesRegex(ValueError, "explicit signed stock95"): self.verify()
                self.manifest = before

    def test_missing_member_hardlink_and_nonprivate_ancestry_refuse(self):
        target = self.real / "launch"
        original = target.read_bytes()
        target.unlink()
        with self.assertRaises(OSError): self.verify()
        target.write_bytes(original); target.chmod(0o700)
        os.link(target, self.fs / "hardlink")
        with self.assertRaisesRegex(ValueError, "unsafe input"): self.verify()
        (self.fs / "hardlink").unlink()
        self.real.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "not private"): self.verify()

    def test_embedded_bootstrap_has_exact_single_source(self):
        writer = SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"
        text = writer.read_text()
        start = text.index("<<'DCENT_STOCK95_BOOTSTRAP_PY'\n") + len("<<'DCENT_STOCK95_BOOTSTRAP_PY'\n")
        end = text.index("\nDCENT_STOCK95_BOOTSTRAP_PY", start)
        self.assertEqual(text[start:end] + "\n", (SCRIPTS / "lib/sysupgrade_stock95_capsule.py").read_text())
        self.assertLess(text.index("# END stock95 authenticated capsule bootstrap"), text.index('. "$PERSIST_HELPER"'))


class RecoveryPublisherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(SCRIPTS))
        import build_stock95_capsule
        cls.builder = build_stock95_capsule

    def test_optional_artifact_is_emitted_exactly_with_its_signed_descriptor(self):
        b = self.builder
        fabric, recovery = b"test fabric", b"test recovery FIT"
        with tempfile.TemporaryDirectory(prefix="stock95-publisher-") as directory:
            root = Path(directory)
            (root / "input.gz").write_bytes(fabric)
            (root / "input.itb").write_bytes(recovery)
            with patch.multiple(b, FPGA_BYTES=len(fabric), FPGA_SHA256=hashlib.sha256(fabric).hexdigest(),
                                RECOVERY_BYTES=len(recovery), RECOVERY_SHA256=hashlib.sha256(recovery).hexdigest()), \
                 patch.object(b, "recovery_descriptor", return_value={"file": "recovery.itb", "size": len(recovery),
                                                                    "sha256": hashlib.sha256(recovery).hexdigest()}), \
                 patch.object(b, "assemble", return_value=({"launch": b"test runtime"}, {"test": True})):
                artifacts = b.build(root / "stock95-updater.tar", root / "input.gz", "not-used", 0,
                                    recovery_fit=root / "input.itb")
            self.assertEqual((root / "recovery.itb").read_bytes(), recovery)
            self.assertEqual(artifacts["recovery"], {"file": "recovery.itb", "size": len(recovery),
                                                     "sha256": hashlib.sha256(recovery).hexdigest()})

    def test_foreign_recovery_refuses_before_runtime_build_or_any_output(self):
        b = self.builder
        with tempfile.TemporaryDirectory(prefix="stock95-publisher-") as directory:
            root = Path(directory)
            (root / "input.gz").write_bytes(b"test fabric")
            (root / "input.itb").write_bytes(b"foreign FIT")
            with patch.multiple(b, FPGA_BYTES=11, FPGA_SHA256=hashlib.sha256(b"test fabric").hexdigest()), \
                 patch.object(b, "assemble", side_effect=AssertionError("compiler must not run")), \
                 self.assertRaisesRegex(ValueError, "Recovery FIT is not the exact"):
                b.build(root / "stock95-updater.tar", root / "input.gz", "not-used", 0,
                        recovery_fit=root / "input.itb")
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["input.gz", "input.itb"])


class RecoveryExtractedLeafTests(unittest.TestCase):
    """Execute the shipped post-extraction leaf and profile gates in both shells."""

    @classmethod
    def setUpClass(cls):
        import shutil

        cls.shells = ([shutil.which("dash") or "/bin/sh"], [shutil.which("busybox") or "busybox", "ash"])
        writer = SCRIPTS.parent / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"
        text = writer.read_text()
        start = text.index("validate_extracted_package_leaves() {")
        end = text.index("\nvalidate_manifest_payload_binding() {", start)
        cls.leaf_gate = text[start:end]
        # Keep the actual production elif predicate/body. The preceding
        # authenticated stock95 branch is outside this negative-profile test.
        start = text.index('    elif [ -e "$PACKAGE_SUBDIR/stock95-updater.tar"')
        end = text.index("\n    fi", start) + len("\n    fi")
        cls.profile_gate = ('if [ "$PACKAGE_STORAGE_PROFILE" = am1-s9-stock95-v1 ]; then\n :\n'
                            + text[start:end])

    def run_gate(self, gate, root, *, profile="legacy"):
        results = []
        for shell in self.shells:
            command = ('PACKAGE_SUBDIR=$1\nPACKAGE_STORAGE_PROFILE=$2\n' + gate)
            results.append(subprocess.run(shell + ["-c", command, "leaf-proof", str(root), profile],
                                          capture_output=True, text=True, timeout=10))
        return results

    def test_optional_recovery_regular_file_passes_actual_extracted_leaf_gate(self):
        with tempfile.TemporaryDirectory(prefix="stock95-leaf-") as directory:
            root = Path(directory)
            (root / "kernel").write_bytes(b"kernel")
            (root / "root").write_bytes(b"rootfs")
            (root / "recovery.itb").write_bytes(b"leaf-only; typed owner verifies exact signature and FIT pin")
            for result in self.run_gate(self.leaf_gate + "\nvalidate_extracted_package_leaves", root):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_optional_recovery_symlink_and_fifo_refuse_actual_leaf_gate(self):
        for kind in ("symlink", "fifo"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="stock95-leaf-") as directory:
                root = Path(directory)
                if kind == "symlink":
                    (root / "kernel").write_bytes(b"not recovery")
                    (root / "recovery.itb").symlink_to(root / "kernel")
                else:
                    os.mkfifo(root / "recovery.itb")
                for result in self.run_gate(self.leaf_gate + "\nvalidate_extracted_package_leaves", root):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("direct regular file", result.stdout)

    def test_nested_and_unknown_leaves_still_refuse(self):
        for kind in ("nested", "unknown"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="stock95-leaf-") as directory:
                root = Path(directory)
                if kind == "nested":
                    (root / "recovery.itb").mkdir()
                    (root / "recovery.itb/hidden").write_bytes(b"nested")
                else:
                    (root / "foreign.itb").write_bytes(b"not in the package contract")
                for result in self.run_gate(self.leaf_gate + "\nvalidate_extracted_package_leaves", root):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("nested" if kind == "nested" else "unknown", result.stdout)

    def test_optional_recovery_cannot_enter_a_nonstock95_profile(self):
        with tempfile.TemporaryDirectory(prefix="stock95-profile-") as directory:
            root = Path(directory)
            # A legacy package without stock95 artifacts remains valid.
            for result in self.run_gate(self.profile_gate, root):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            (root / "recovery.itb").write_bytes(b"leaf-only")
            for result in self.run_gate(self.profile_gate, root):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("explicit signed storage profile", result.stdout)
            for result in self.run_gate(self.profile_gate, root, profile="am1-s9-stock95-v1"):
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
