#!/usr/bin/env python3
"""Authored HOST packages qualify native rootfs publication, never devices."""
from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
EXTRACTOR = PROJECT / "scripts/build_amlogic_native_install.sh"
ROOT = b"\x27\x05\x19\x56AUTHORED-native-rootfs-publication-only\n"


class NativeInstallPublicationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-native-publication-")
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)

    def package(self, output: Path, variant: str = "s21", *, valid: bool = True,
                root: bytes = ROOT) -> Path:
        output.mkdir()
        board = "am3-" + variant
        prefix = "sysupgrade-" + board
        bodies = {
            "kernel": bytes(56) + b"ARM\x64AUTHORED-kernel\n",
            "root": root,
            "METADATA": ("board=" + board + "\n").encode(),
        }
        payloads = {}
        for key, name in (("kernel", "kernel"), ("rootfs", "root"), ("metadata", "METADATA")):
            payloads[key] = {"path": prefix + "/" + name, "size": len(bodies[name]),
                             "sha256": hashlib.sha256(bodies[name]).hexdigest()}
        doc = {
            "schema": 1, "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
            "product": "DCENT_OS" if valid else "AUTHORED_WRONG_PRODUCT",
            "package_type": "sysupgrade", "installable": True,
            "artifact_maturity": "experimental", "board": board,
            "board_target": board, "version": "0.0.0-authored-publication-test",
            "status": "lab_unsigned", "payloads": payloads,
            "toolbox": {
                "install_command": "dcent install <ip> -f <artifact> --artifact-dir <restore_verified_dir>",
                "update_command": "dcent ota update-fleet <ip> -f <artifact> --artifact-dir <restore_verified_dir>",
                "upload_endpoint": "/cgi-bin/upgrade.cgi",
                "board_target_header": "X-DCENT-Board-Target",
                "requires_inactive_slot": False, "install_mode": "target_sysupgrade",
                "target_side_sysupgrade": True,
            },
        }
        bodies["MANIFEST.json"] = (json.dumps(doc, indent=2) + "\n").encode()
        bodies["SHA256SUMS"] = "".join(
            hashlib.sha256(bodies[name]).hexdigest() + "  " + name + "\n"
            for name in ("kernel", "root", "METADATA")
        ).encode()
        package = output / ("dcentos-sysupgrade-" + board + ".tar")
        with tarfile.open(package, "w", format=tarfile.USTAR_FORMAT) as archive:
            directory = tarfile.TarInfo(prefix + "/")
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
            for name, body in bodies.items():
                entry = tarfile.TarInfo(prefix + "/" + name)
                entry.size = len(body)
                entry.mode = 0o644
                archive.addfile(entry, io.BytesIO(body))
        return package

    def run_extract(self, output: Path, tmp: Path, variant: str = "s21", *, shim: Path | None = None):
        env = {"PATH": os.defpath, "LANG": "C", "TMPDIR": str(tmp)}
        if shim is not None:
            env["PATH"] = str(shim) + os.pathsep + env["PATH"]
        return subprocess.run(
            ["bash", str(EXTRACTOR), "--variant", variant, "--output-dir", str(output), "--lab-unsigned"],
            env=env, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=20, check=False,
        )

    def assert_clean(self, output: Path, foreign: Path) -> None:
        self.assertEqual(list(output.glob(".native-install.*")), [])
        self.assertEqual(list(foreign.iterdir()), [])

    def different_filesystem(self):
        for root in (Path("/tmp"), Path("/dev/shm")):
            if not root.is_dir() or root.stat().st_dev == self.work.stat().st_dev:
                continue
            try:
                temporary = tempfile.TemporaryDirectory(prefix="dcent-native-foreign-", dir=root)
            except OSError:
                continue
            self.addCleanup(temporary.cleanup)
            return Path(temporary.name)
        self.skipTest("No writable independent HOST temporary filesystem is available")

    def test_s21_and_s21pro_publish_with_real_foreign_tmpdir(self) -> None:
        foreign = self.different_filesystem()
        self.assertNotEqual(foreign.stat().st_dev, self.work.stat().st_dev)
        for variant in ("s21", "s21pro"):
            with self.subTest(variant=variant):
                output = self.work / variant
                package = self.package(output, variant)
                digest = hashlib.sha256(package.read_bytes()).hexdigest()
                result = self.run_extract(output, foreign, variant)
                self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
                self.assertIn(b"PACKAGE-ONLY VALIDATION PASSED", result.stdout)
                destination = output / ("dcentos-amlogic-" + variant + ".bin")
                self.assertEqual(destination.read_bytes(), ROOT)
                self.assertEqual(destination.stat().st_nlink, 1)
                self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(), digest)
                self.assert_clean(output, foreign)

    def test_existing_regular_symlink_and_hardlink_outputs_are_preserved(self) -> None:
        for kind in ("regular", "symlink", "hardlink", "directory", "symlink-directory"):
            with self.subTest(kind=kind):
                output = self.work / kind
                self.package(output)
                foreign = self.work / (kind + "-temporary")
                foreign.mkdir()
                victim = output / "victim"
                victim.write_bytes(b"AUTHORED-existing-data\n")
                destination = output / "dcentos-amlogic-s21.bin"
                if kind == "regular":
                    destination.write_bytes(b"AUTHORED-existing-output\n")
                elif kind == "symlink":
                    destination.symlink_to(victim.name)
                elif kind == "hardlink":
                    os.link(victim, destination)
                else:
                    directory = destination if kind == "directory" else output / "directory-victim"
                    directory.mkdir()
                    (directory / "sentinel").write_bytes(b"AUTHORED-directory-data\n")
                    if kind == "symlink-directory":
                        destination.symlink_to(directory.name, target_is_directory=True)
                content = None if destination.is_dir() else destination.read_bytes()
                before = destination.lstat()
                result = self.run_extract(output, foreign)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"refusing to replace existing", result.stderr)
                after = destination.lstat()
                keys = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                        "st_size", "st_mtime_ns", "st_ctime_ns")
                self.assertEqual(tuple(getattr(after, key) for key in keys),
                                 tuple(getattr(before, key) for key in keys))
                if content is None:
                    self.assertEqual(sorted(p.name for p in destination.iterdir()), ["sentinel"])
                    self.assertEqual((destination / "sentinel").read_bytes(), b"AUTHORED-directory-data\n")
                else:
                    self.assertEqual(destination.read_bytes(), content)
                self.assertEqual(victim.read_bytes(), b"AUTHORED-existing-data\n")
                self.assert_clean(output, foreign)

    def test_validation_refusal_never_stages_or_publishes(self) -> None:
        output = self.work / "invalid"
        package = self.package(output, valid=False)
        foreign = self.work / "validation-temporary"
        foreign.mkdir()
        before = sorted(path.name for path in output.iterdir())
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        result = self.run_extract(output, foreign)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"PACKAGE-ONLY VALIDATION PASSED", result.stdout)
        self.assertEqual(sorted(path.name for path in output.iterdir()), before)
        self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(), digest)
        self.assert_clean(output, foreign)

    def test_racing_outputs_are_preserved_and_owned_stage_is_removed(self) -> None:
        real_ln = shutil.which("ln", path=os.defpath)
        self.assertIsNotNone(real_ln)
        for kind in ("regular", "directory", "symlink-directory"):
            with self.subTest(kind=kind):
                output = self.work / ("race-" + kind)
                self.package(output)
                foreign = self.work / ("race-temporary-" + kind)
                foreign.mkdir()
                shim = self.work / ("bin-" + kind)
                shim.mkdir()
                wrapper = shim / "ln"
                create = 'printf "AUTHORED-raced-output\\n" > "$destination"'
                if kind == "directory":
                    create = 'mkdir "$destination"\nprintf "AUTHORED-directory-data\\n" > "$destination/sentinel"'
                elif kind == "symlink-directory":
                    witness = output / "directory-victim"
                    witness.mkdir()
                    (witness / "sentinel").write_bytes(b"AUTHORED-directory-data\n")
                    create = shlex.quote(str(real_ln)) + ' -s ' + shlex.quote(str(witness)) + ' "$destination"'
                wrapper.write_text('#!/bin/sh\nset -eu\nfor destination do :; done\n' + create + '\nexec ' + shlex.quote(str(real_ln)) + ' "$@"\n')
                wrapper.chmod(0o755)
                result = self.run_extract(output, foreign, shim=shim)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"output appeared during publication", result.stderr)
                destination = output / "dcentos-amlogic-s21.bin"
                if kind == "regular":
                    self.assertEqual(destination.read_bytes(), b"AUTHORED-raced-output\n")
                else:
                    self.assertTrue(destination.is_dir())
                    self.assertEqual(sorted(p.name for p in destination.iterdir()), ["sentinel"])
                    self.assertEqual((destination / "sentinel").read_bytes(), b"AUTHORED-directory-data\n")
                    if kind == "symlink-directory":
                        self.assertTrue(destination.is_symlink())
                self.assert_clean(output, foreign)


    def assert_public_input_race_preserves_validated_root(self, mode: str) -> None:
        real_tar = shutil.which("tar", path=os.defpath)
        self.assertIsNotNone(real_tar)
        output = self.work / ("input-race-" + mode)
        package = self.package(output)
        replacement_root = b"\x27\x05\x19\x56AUTHORED-replacement-after-validation-only\n"
        replacement = self.package(self.work / ("replacement-" + mode), root=replacement_root)
        replacement_digest = hashlib.sha256(replacement.read_bytes()).hexdigest()
        temporary = self.work / ("input-temporary-" + mode)
        temporary.mkdir()
        shim = self.work / ("input-bin-" + mode)
        shim.mkdir()
        trace = self.work / ("input-trace-" + mode)
        public = shlex.quote(str(package))
        other = shlex.quote(str(replacement))
        if mode == "replace":
            action = "cp " + other + " " + public + ".next\nmv -f " + public + ".next " + public
        else:
            self.assertEqual(mode, "inplace")
            action = "cat " + other + " > " + public
        # The validator extracts its entire package with four arguments. This
        # exact five-argument root-only extraction is the later consumer seam.
        (shim / "tar").write_text(
            '#!/bin/sh\nset -eu\n'
            'if [ "$#" -eq 5 ] && [ "$1" = -xf ] && [ "$5" = sysupgrade-am3-s21/root ]; then\n'
            + action + '\n'
            + "printf '%s\\n' 'PUBLIC_INPUT_CHANGED_AFTER_VALIDATION=" + mode + "' >> "
            + shlex.quote(str(trace)) + '\nfi\nexec ' + shlex.quote(str(real_tar)) + ' "$@"\n'
        )
        (shim / "tar").chmod(0o755)
        result = self.run_extract(output, temporary, shim=shim)
        self.assertEqual(result.returncode, 0, result.stdout.decode() + result.stderr.decode())
        self.assertIn(b"PACKAGE-ONLY VALIDATION PASSED", result.stdout)
        self.assertEqual(trace.read_text(), "PUBLIC_INPUT_CHANGED_AFTER_VALIDATION=" + mode + "\n")
        self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(), replacement_digest)
        self.assertEqual(hashlib.sha256(replacement.read_bytes()).hexdigest(), replacement_digest)
        destination = output / "dcentos-amlogic-s21.bin"
        self.assertEqual(destination.read_bytes(), ROOT,
                         "published root must be the bytes validated before the public-input race")
        self.assertEqual(destination.stat().st_nlink, 1)
        self.assert_clean(output, temporary)

    def test_public_archive_replacement_after_validation_keeps_validated_root(self) -> None:
        self.assert_public_input_race_preserves_validated_root("replace")

    def test_public_archive_inplace_mutation_after_validation_keeps_validated_root(self) -> None:
        self.assert_public_input_race_preserves_validated_root("inplace")



if __name__ == "__main__":
    unittest.main()
