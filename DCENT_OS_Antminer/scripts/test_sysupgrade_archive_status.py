#!/usr/bin/env python3
"""Ordinary-file fault tests for sysupgrade tar-listing status custody.

These test only the pre-extraction archive envelope, without installation,
signing or device access. The library is selected adjacent to this script so
the same tests can run against baseline and candidate Source overlays.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

LIBRARY = Path(__file__).resolve().parent / "lib/sysupgrade_archive_admission.sh"
WRAPPER = r"""#!/bin/sh
printf '%s\n' "$1" >> "$DCENT_TEST_TAR_TRACE"
case "$DCENT_TEST_TAR_FAULT:$1" in
    first-list-failure:tf)
        "$DCENT_TEST_REAL_TAR" "$@" || exit $?
        exit 72
        ;;
    type-list-failure:tvf)
        "$DCENT_TEST_REAL_TAR" "$@" || exit $?
        exit 73
        ;;
    short-type-list:tvf)
        "$DCENT_TEST_REAL_TAR" "$@" | sed '$d'
        exit 0
        ;;
    *) exec "$DCENT_TEST_REAL_TAR" "$@" ;;
esac
"""


class ArchiveListingStatusTests(unittest.TestCase):
    def setUp(self):
        self.real_tar = shutil.which("tar")
        if self.real_tar is None or not LIBRARY.is_file():
            raise RuntimeError("tar and the adjacent admission Source are required")
        self.work = tempfile.TemporaryDirectory(prefix="dcent-archive-status-")
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.bin = self.root / "bin"
        self.bin.mkdir(mode=0o700)
        wrapper = self.bin / "tar"
        wrapper.write_text(WRAPPER)
        wrapper.chmod(0o700)
        self.trace = self.root / "tar.trace"
        self.archive = self.root / "fixture.tar"
        prefix = "sysupgrade-am1-s9"
        manifest = json.dumps({"schema": 1, "payloads": {
            key: {"path": prefix + "/" + leaf}
            for key, leaf in (("kernel", "kernel"), ("rootfs", "root"),
                              ("metadata", "METADATA"))
        }}, indent=2).encode()
        with tarfile.open(self.archive, "w", format=tarfile.USTAR_FORMAT) as archive:
            directory = tarfile.TarInfo(prefix + "/")
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o700
            archive.addfile(directory)
            for leaf, data in (("kernel", b"kernel-fixture\n"),
                               ("root", b"root-fixture\n"),
                               ("METADATA", b"board=am1-s9\n"),
                               ("MANIFEST.json", manifest)):
                info = tarfile.TarInfo(prefix + "/" + leaf)
                info.size = len(data)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(data))
        self.before_sha = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def admit(self, fault):
        environment = dict(os.environ)
        environment.update(PATH=str(self.bin) + os.pathsep + environment.get("PATH", "/usr/bin:/bin"),
                           DCENT_TEST_REAL_TAR=self.real_tar,
                           DCENT_TEST_TAR_TRACE=str(self.trace),
                           DCENT_TEST_TAR_FAULT=fault)
        result = subprocess.run([
            "/bin/sh", "-c", '. "$1"; dcent_sysupgrade_archive_admit "$2" "$3" "$4"',
            "archive-status-test", str(LIBRARY), str(self.archive), "am1-s9", str(self.scratch)
        ], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        calls = self.trace.read_text().splitlines()
        self.assertEqual(hashlib.sha256(self.archive.read_bytes()).hexdigest(), self.before_sha)
        self.assertEqual(list(self.scratch.iterdir()), [], "all admission temporaries are removed")
        return result, calls

    def test_healthy_listing_still_admits(self):
        result, calls = self.admit("none")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual(calls, ["tf", "tvf", "-xOf"])

    def test_signed_profile_recovery_leaf_reconciles_only_when_declared(self):
        with tarfile.open(self.archive) as archive:
            files = {member.name: archive.extractfile(member).read()
                     for member in archive if member.isfile()}
        prefix = "sysupgrade-am1-s9/"
        manifest = json.loads(files[prefix + "MANIFEST.json"])
        recovery = b"source-authored FIT envelope fixture"
        files[prefix + "recovery.itb"] = recovery
        # This layer reconciles structural member names only; it grants no
        # recovery-write authority (ordinary OTA rejects stock95 artifacts
        # without signed storage_profile=am1-s9-stock95-v1).
        manifest["artifacts"] = {"recovery": {"file": "recovery.itb", "size": len(recovery),
                                                "sha256": hashlib.sha256(recovery).hexdigest()}}
        for declared in (True, False):
            with self.subTest(declared=declared):
                value = manifest if declared else {key: value for key, value in manifest.items() if key != "artifacts"}
                files[prefix + "MANIFEST.json"] = json.dumps(value, indent=2).encode()
                with tarfile.open(self.archive, "w", format=tarfile.USTAR_FORMAT) as archive:
                    directory = tarfile.TarInfo(prefix)
                    directory.type, directory.mode = tarfile.DIRTYPE, 0o700
                    archive.addfile(directory)
                    for name, data in files.items():
                        info = tarfile.TarInfo(name)
                        info.mode, info.size = 0o600, len(data)
                        archive.addfile(info, io.BytesIO(data))
                self.before_sha = hashlib.sha256(self.archive.read_bytes()).hexdigest()
                result, _ = self.admit("none")
                self.assertEqual(result.returncode, 0 if declared else 1,
                                 result.stderr.decode(errors="replace"))

    def test_complete_type_listing_requires_tar_success(self):
        result, calls = self.admit("type-list-failure")
        self.assertEqual(result.returncode, 1, "complete output must not hide tar exit73")
        self.assertIn(b"archive member types cannot be listed", result.stderr)
        self.assertEqual(calls, ["tf", "tvf"], "no manifest extraction after type-list failure")

    def test_complete_first_listing_failure_is_still_refused(self):
        result, calls = self.admit("first-list-failure")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"archive cannot be listed", result.stderr)
        self.assertEqual(calls, ["tf"])

    def test_successful_but_short_type_listing_is_still_refused(self):
        result, calls = self.admit("short-type-list")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"member/type listing counts disagree", result.stderr)
        self.assertEqual(calls, ["tf", "tvf"])


if __name__ == "__main__":
    unittest.main()
