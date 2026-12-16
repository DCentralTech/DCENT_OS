#!/usr/bin/env python3
"""Real FIT composition and command-substitution failure qualification.

Only disposable regular files are used. No target code or device is executed.
The shell bodies are extracted from the production packager so its actual
errexit, private-workspace and archive-pipeline behavior is exercised.
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
PACKAGER = SCRIPTS / "package_sysupgrade.sh"
SOURCE = PACKAGER.read_text()
FUNCTIONS = SOURCE[SOURCE.index("file_magic_hex() {"):SOURCE.index("require_unsigned_lab_override() {")]
CALLER_START = SOURCE.index("            ensure_nand_fit_workspace ||")
CALLER_END = SOURCE.index('\n        fi', CALLER_START)
CALLER = SOURCE[CALLER_START:CALLER_END]
SELECTOR = SOURCE[SOURCE.index("# Find kernel\n"):SOURCE.index("# BUG 1 (build) fix:")]
PRELUDE = '''set -euo pipefail
error() { printf '%s\\n' "$*" >&2; exit 1; }
info() { :; }
FIT_WORKDIR=""
'''


@unittest.skipUnless(all(shutil.which(tool) for tool in ("bash", "dtc", "mkimage", "dumpimage")),
                     "FIT tools required")
class NandFitWorkspace(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-nand-fit-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.images = self.root / "readonly-images"
        self.images.mkdir()
        self.tmp = self.root / "private temp"
        self.tmp.mkdir()
        self.inputs = self.root / "donors"
        self.inputs.mkdir()
        self.kernel = self.inputs / "kernel.bin"
        payload = bytearray(b"AUTHORED TEST KERNEL\0" * 512)
        payload[36:40] = bytes.fromhex("18286f01")
        self.kernel.write_bytes(payload)
        self.dtb = self.inputs / "s9_devicetree.dtb"
        dts = self.inputs / "source.dts"
        dts.write_text('/dts-v1/; / { model = "AUTHORED S9 FIT test"; compatible = "test,s9"; };\n')
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(self.dtb), str(dts)], check=True)
        # This is the exact stale-workspace shape that previously survived
        # a failed copy. Neither it nor the input directory may be modified.
        self.stale = self.images / "nand-kernel-fit-am1-s9"
        self.stale.mkdir()
        (self.stale / "s9_devicetree.dtb").write_bytes(b"FOREIGN STALE DTB")
        (self.stale / "s9_devicetree.dtb").chmod(0o555)
        self.stale.chmod(0o555)
        self.images.chmod(0o555)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.env = os.environ | {
            "TMPDIR": str(self.tmp), "IMAGES_DIR": str(self.images), "KERNEL": str(self.kernel),
            "FIT_DTB": str(self.dtb), "BOARD_NAME": "am1-s9", "CASE_ROOT": str(self.root),
            "EXTRACTIONS_DIR": str(self.inputs),
            "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
        }
        self.addCleanup(self.images.chmod, 0o755)
        self.addCleanup(self.stale.chmod, 0o755)

    def tool(self, name, body):
        path = self.tools / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    def invoke(self, postlude="", *, recovery=False):
        script = PRELUDE + FUNCTIONS + "\n" + (SELECTOR if recovery else "") + CALLER + '''
printf '%s\\n' "$KERNEL" > "$CASE_ROOT/result-path"
dumpimage -T flat_dt -p 0 -o "$CASE_ROOT/readback-kernel" "$KERNEL" >/dev/null
dumpimage -T flat_dt -p 1 -o "$CASE_ROOT/readback-dtb" "$KERNEL" >/dev/null
''' + postlude
        return subprocess.run(["bash", "-c", script], check=False, env=self.env, capture_output=True, text=True, timeout=20)

    def assert_clean(self):
        self.assertEqual(list(self.tmp.iterdir()), [], "temporary wrapping workspace leaked")
        self.assertEqual((self.stale / "s9_devicetree.dtb").read_bytes(), b"FOREIGN STALE DTB")
        self.assertEqual(sorted(path.name for path in self.images.iterdir()), [self.stale.name])

    def test_readonly_inputs_wrap_exact_donors_and_each_run_owns_a_fresh_workspace(self):
        paths = []
        before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.kernel, self.dtb)}
        for _ in range(2):
            result = self.invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            paths.append((self.root / "result-path").read_text().strip())
            self.assertEqual((self.root / "readback-kernel").read_bytes(), self.kernel.read_bytes())
            self.assertEqual((self.root / "readback-dtb").read_bytes(), self.dtb.read_bytes())
            self.assert_clean()
        self.assertNotEqual(paths[0], paths[1])
        self.assertTrue(all(str(self.tmp) in path and str(self.images) not in path for path in paths))
        self.assertEqual(before, {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                 for path in (self.kernel, self.dtb)})

    def recovery_only_inputs(self):
        expected = self.kernel.read_bytes()
        result = self.invoke('cp -- "$KERNEL" "$CASE_ROOT/recovery.itb"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.root / "recovery.itb").replace(self.inputs / "mtd6_recovery.bin")
        self.kernel.unlink()
        (self.root / "result-path").unlink()
        return expected

    def test_recovery_fit_only_inputs_extract_and_wrap_without_writing_images(self):
        expected = self.recovery_only_inputs()
        result = self.invoke(recovery=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "readback-kernel").read_bytes(), expected)
        self.assertEqual((self.root / "readback-dtb").read_bytes(), self.dtb.read_bytes())
        self.assertFalse((self.images / "kernel.bin").exists())
        self.assert_clean()

    def test_failed_or_empty_recovery_extraction_never_reaches_the_wrapper(self):
        self.recovery_only_inputs()
        real_dumpimage = shutil.which("dumpimage")
        for code, output in ((9, "printf partial"), (0, ":")):
            with self.subTest(code=code):
                self.tool("dumpimage", f'''case "$7" in
*/mtd6_recovery.bin) {output} > "$6"; exit {code};;
esac
exec "{real_dumpimage}" "$@"''')
                self.tool("mkimage", 'touch "$CASE_ROOT/mkimage-ran"; exit 0')
                result = self.invoke(recovery=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "result-path").exists())
                self.assertFalse((self.root / "mkimage-ran").exists())
                self.assertFalse((self.images / "kernel.bin").exists())
                self.assert_clean()

    def test_each_pre_mkimage_failure_refuses_even_inside_command_substitution(self):
        faults = {
            "mkdir": ("mkdir", "exit 9"),
            "kernel-copy": ("cp", 'case "$2" in */kernel.bin) exit 9;; esac\nexec /bin/cp "$@"'),
            "dtb-copy": ("cp", 'case "$2" in */s9_devicetree.dtb) exit 9;; esac\nexec /bin/cp "$@"'),
            "copy-content": ("cp", 'case "$2" in */s9_devicetree.dtb) printf foreign > "$3"; exit 0;; esac\nexec /bin/cp "$@"'),
            "its-write": ("cat", "exit 9"),
        }
        for name, (tool, body) in faults.items():
            with self.subTest(fault=name):
                self.tool(tool, body)
                self.tool("mkimage", 'touch "$CASE_ROOT/mkimage-ran"; exit 0')
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse((self.root / "result-path").exists())
                self.assertFalse((self.root / "mkimage-ran").exists(), "mkimage ran after failed staging")
                self.assert_clean()
                (self.tools / tool).unlink()
                (self.tools / "mkimage").unlink()

    def test_mktemp_failure_does_not_use_the_old_images_workspace(self):
        self.tool("mktemp", "exit 9")
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("allocate a private FIT", result.stderr)
        self.assert_clean()

    def test_mkimage_error_or_false_success_cannot_publish_a_kernel(self):
        for body in ('printf partial > nand-kernel.itb.tmp; exit 9',
                     'printf "\\047\\005\\031\\126fake legacy image" > nand-kernel.itb; exit 0'):
            with self.subTest(body=body):
                self.tool("mkimage", body)
                result = self.invoke()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.root / "result-path").exists())
                self.assert_clean()

    def test_later_failure_and_signal_cleanup_preserve_original_failure_status(self):
        for postlude, status in (("exit 17\n", 17), ("kill -TERM $$\n", 143)):
            with self.subTest(status=status):
                result = self.invoke(postlude)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assert_clean()


@unittest.skipUnless(shutil.which("bash") and shutil.which("tar"), "archive tools required")
class ArchiveListingVerification(unittest.TestCase):
    def block(self):
        start = SOURCE.index("# Drain the complete listing:")
        return SOURCE[start:SOURCE.index("# Generate checksums", start)]

    def verify(self, root, archive, *, tools=None):
        env = os.environ | {"OUTPUT_FILE": str(archive), "SYSUPGRADE_SUBDIR": "sysupgrade-am1-s9",
                            "SIGNED_PACKAGE": "true", "CASE_ROOT": str(root)}
        if tools:
            env["PATH"] = str(tools) + os.pathsep + env["PATH"]
        return subprocess.run(["bash", "-c", PRELUDE + self.block() + "printf ACCEPTED"],
                              check=False, env=env, capture_output=True, text=True, timeout=20)

    def archive(self, root, *, missing=None):
        path = root / "package.tar"
        with tarfile.open(path, "w") as archive:
            for leaf in ("MANIFEST.json", "MANIFEST.sig", "release_ed25519.pub"):
                name = leaf if leaf != missing else leaf + ".extra"
                entry = tarfile.TarInfo("sysupgrade-am1-s9/" + name)
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
            # The valid members occur before a listing much larger than the
            # OS pipe. An early-exit grep would terminate tar with SIGPIPE.
            for index in range(6000):
                archive.addfile(tarfile.TarInfo("sysupgrade-am1-s9/" + "padding-" * 16 + str(index)))
        return path

    def test_large_real_archive_listing_is_fully_drained(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = self.verify(root, self.archive(root))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "ACCEPTED")

    def test_exact_member_paths_are_required(self):
        for missing in ("MANIFEST.json", "MANIFEST.sig", "release_ed25519.pub"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = self.verify(root, self.archive(root, missing=missing))
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ACCEPTED", result.stdout)

    def test_late_tar_failure_still_refuses_after_matching_member(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tools = root / "tools"
            tools.mkdir()
            fake = tools / "tar"
            fake.write_text('''#!/bin/sh
printf '%s\\n' sysupgrade-am1-s9/MANIFEST.json
i=0
while [ "$i" -lt 10000 ]; do
    printf 'late-archive-tail-%s-padding-padding-padding\\n' "$i" || exit 141
    i=$((i + 1))
done
touch "$CASE_ROOT/listing-drained"
exit 23
''')
            fake.chmod(0o755)
            result = self.verify(root, root / "authored.tar", tools=tools)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("ACCEPTED", result.stdout)
            self.assertTrue((root / "listing-drained").exists(), "verification terminated the listing early")


if __name__ == "__main__":
    unittest.main()
