#!/usr/bin/env python3
"""Execute the producer's exact registry load and real keypair proof.

All keys are disposable TEST keys. The private script view contains only the
actual registry loader and ceremony verifier; no build, Docker or device runs.
The full capsule driver separately joins this admission to signed packages.
"""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent


def seal_fixture_contract(artifact, private, public, board, mode="target_sysupgrade"):
    """Wrap an existing private root fixture in the actual typed signed contract.

    Kernel bytes are explicitly a fixture, with no boot qualification. Root
    bytes stay unchanged, preserving the separately verified real runtime ELF.
    This function is used only by tests over their own temporary artifacts.
    """
    from cryptography.hazmat.primitives import serialization
    import sign_release_artifact

    artifact, private, public = Path(artifact), Path(private), Path(public)
    prefix = "sysupgrade-" + board
    with tarfile.open(artifact, "r:*") as archive:
        members = [member for member in archive.getmembers() if member.name == prefix + "/root"]
        if len(members) != 1 or not members[0].isfile():
            raise ValueError("exact regular private fixture root required")
        root = archive.extractfile(members[0]).read()
    payloads = {"kernel": b"TEST package fixture; not a bootable kernel\n",
                "root": root, "METADATA": b'{"version":"1.2.3"}\n',
                "release_ed25519.pub": public.read_bytes()}
    manifest = {"schema": 1, "manifest_profile": "dcentos.sysupgrade-authority/v1",
                "product": "DCENT_OS", "package_type": "sysupgrade", "installable": True,
                "artifact_maturity": "experimental", "board": board, "board_target": board,
                "version": "1.2.3", "status": "test_fixture", "payloads": {}}
    for kind, leaf in (("kernel", "kernel"), ("rootfs", "root"),
                       ("metadata", "METADATA"), ("verification_key", "release_ed25519.pub")):
        value = payloads[leaf]
        manifest["payloads"][kind] = {"path": prefix + "/" + leaf, "size": len(value),
                                     "sha256": hashlib.sha256(value).hexdigest()}
    if mode is not None:
        manifest["toolbox"] = {"install_mode": mode}
    message = json.dumps(manifest, sort_keys=True).encode()
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    payloads.update({"MANIFEST.json": message, "MANIFEST.sig": key.sign(message)})
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for leaf, value in sorted(payloads.items()):
            member = tarfile.TarInfo(prefix + "/" + leaf)
            member.mode, member.uid, member.gid, member.mtime, member.size = 0o644, 0, 0, 1, len(value)
            archive.addfile(member, io.BytesIO(value))
    artifact.write_bytes(output.getvalue())
    signature = Path(str(artifact) + ".sig")
    if signature.exists():
        signature.unlink()  # Replace only this test's prior fixture signature.
    sign_release_artifact.sign_artifact(argparse.Namespace(
        artifact=str(artifact), key=str(private), pubkey=str(public), output_sig=str(signature)))


class CapsuleRegistryAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("bash", "openssl", "od", "python3"):
            if shutil.which(tool) is None:
                raise RuntimeError("required registry admission test tool: " + tool)
        cls.scratch = tempfile.TemporaryDirectory(prefix="capsule-registry-tests-")
        cls.root = Path(cls.scratch.name)
        cls.keys = []
        for index in range(3):
            private = cls.root / ("TEST-private-%d.pem" % index)
            public = cls.root / ("TEST-public-%d.pem" % index)
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(private)],
                           check=True, capture_output=True, timeout=10)
            private.chmod(0o600)
            subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                           check=True, capture_output=True, timeout=10)
            der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER"],
                                 check=True, capture_output=True, timeout=10).stdout
            if len(der) != 44 or der[:12].hex() != "302a300506032b6570032100":
                raise RuntimeError("TEST Ed25519 key generation changed shape")
            cls.keys.append((private, public, der[-32:].hex()))

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def document(self, rotation=False):
        rows = [{"hex": self.keys[0][2], "status": "current"}]
        if rotation:
            rows.append({"hex": self.keys[1][2], "status": "previous"})
        return {"schema": 1, "keys": rows}

    def run_admission(self, document, *, private=0, public=None, inherited=False):
        source = (SCRIPTS / "build_release_capsule.sh").read_text()
        begin = source.index("# BEGIN source-owned release registry admission\n")
        end_marker = '    "$RELEASE_REGISTRY_TRY_LIST" >/dev/null\n'
        end = source.index(end_marker, begin) + len(end_marker)
        first_check = source.index('bash "$SCRIPT_DIR/verify_release_keypair.sh"')
        self.assertLess(begin, first_check)
        block = source[begin:end]
        with tempfile.TemporaryDirectory(prefix="capsule-registry-case-") as name:
            scripts = Path(name)
            (scripts / "lib").mkdir()
            shutil.copy2(SCRIPTS / "lib/release_key_registry.py", scripts / "lib/release_key_registry.py")
            shutil.copy2(SCRIPTS / "verify_release_keypair.sh", scripts / "verify_release_keypair.sh")
            value = document if isinstance(document, str) else json.dumps(document)
            (scripts / "release_key_registry.json").write_text(value)
            script = scripts / "admission.sh"
            script.write_text("set -eu\n" + block +
                              '\nprintf "%s\\n%s\\n" "$RELEASE_REGISTRY_CURRENT_HEX" "$RELEASE_REGISTRY_TRY_LIST"\n')
            env = dict(os.environ, SCRIPT_DIR=str(scripts),
                       DCENT_RELEASE_SIGNING_KEY=str(self.keys[private][0]),
                       DCENT_RELEASE_PUBKEY_FILE=str(self.keys[private if public is None else public][1]))
            env.pop("RELEASE_REGISTRY_CURRENT_HEX", None)
            env.pop("RELEASE_REGISTRY_TRY_LIST", None)
            if inherited:
                # A foreign inherited selection must never become authority.
                env.update(RELEASE_REGISTRY_CURRENT_HEX=self.keys[2][2],
                           RELEASE_REGISTRY_TRY_LIST=self.keys[2][2])
            return subprocess.run(["bash", str(script)], env=env, capture_output=True,
                                  text=True, timeout=20)

    def test_one_key_is_loaded_before_first_proof_with_unset_or_poisoned_environment(self):
        for inherited in (False, True):
            with self.subTest(inherited=inherited):
                result = self.run_admission(self.document(), inherited=inherited)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), [self.keys[0][2]] * 2)

    def test_rotation_keeps_current_separate_from_full_ordered_try_list(self):
        result = self.run_admission(self.document(rotation=True), inherited=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [self.keys[0][2],
                         self.keys[0][2] + "," + self.keys[1][2]])
        self.assertNotIn("\t", result.stdout)

    def test_malformed_or_missing_authority_cannot_reuse_inherited_values(self):
        cases = ["not JSON", {"schema": 1, "keys": []},
                 {"schema": 2, "keys": self.document()["keys"]},
                 {"schema": 1, "keys": [{"hex": "XYZ", "status": "current"}]},
                 {"schema": 1, "keys": [self.document()["keys"][0]] * 2},
                 {"schema": 1, "keys": list(reversed(self.document(rotation=True)["keys"]))}]
        for value in cases:
            with self.subTest(value=value):
                result = self.run_admission(value, private=2, inherited=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_mismatched_private_public_pair_refuses(self):
        result = self.run_admission(self.document(), private=0, public=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does NOT match", result.stderr)

    def test_matching_foreign_pair_cannot_replace_registry_current(self):
        result = self.run_admission(self.document(), private=2, inherited=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CURRENT key", result.stderr)

    def test_previous_pair_is_verification_only_and_cannot_sign_current_release(self):
        result = self.run_admission(self.document(rotation=True), private=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CURRENT key", result.stderr)

    def test_actual_typed_reader_resolves_sibling_toolbox_and_refuses_missing_mode(self):
        source = (SCRIPTS / "build_release_capsule.sh").read_text()
        begin = source.index("<<'PYMODE'\n") + len("<<'PYMODE'\n")
        block = source[begin:source.index("\nPYMODE", begin)]
        for mode in ("target_sysupgrade", "first_install_only", None):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="capsule-mode-fixture-") as name:
                artifact = Path(name) / "TEST-package.tar"
                with tarfile.open(artifact, "w:") as archive:
                    value = b"hsqsTEST reader fixture; not a bootable rootfs"
                    member = tarfile.TarInfo("sysupgrade-am1-s9/root")
                    member.size = len(value)
                    archive.addfile(member, io.BytesIO(value))
                seal_fixture_contract(artifact, self.keys[0][0], self.keys[0][1], "am1-s9", mode)
                result = subprocess.run(["python3", "-", str(SCRIPTS), str(artifact)], input=block,
                                        capture_output=True, text=True, timeout=20)
                if mode is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("carries no toolbox.install_mode", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), mode)


if __name__ == "__main__":
    unittest.main()
