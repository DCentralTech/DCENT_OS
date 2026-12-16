#!/usr/bin/env python3
"""Offline CV bootstrap compiler, real FIT/CPIO oracles and shell control flow."""
from __future__ import annotations

import gzip
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import compose_cv1835_bootstrap as cv


def elf(abi="arm64", dynamic=False):
    arm64 = abi == "arm64"
    width, header = (56, 64) if arm64 else (32, 52)
    raw = bytearray(header + width)
    raw[:6] = b"\x7fELF" + bytes((2 if arm64 else 1, 1))
    struct.pack_into("<HH", raw, 16, 2, 183 if arm64 else 40)
    struct.pack_into("<Q" if arm64 else "<I", raw, 32 if arm64 else 28, header)
    struct.pack_into("<HH", raw, 54 if arm64 else 42, width, 1)
    if arm64:
        struct.pack_into("<IIQQQQQQ", raw, header, 2 if dynamic else 1, 5, 0, 0, 0, len(raw), len(raw), 4096)
    else:
        struct.pack_into("<IIIIIIII", raw, header, 2 if dynamic else 1, 0, 0, 0, len(raw), len(raw), 5, 4096)
    return bytes(raw)


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="dcent-cv-bootstrap-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        image = bytearray(4096)
        struct.pack_into("<QQQ", image, 8, 0x80000, 0x200000, 0xa)
        image[56:60] = b"ARM\x64"
        self.kernel = self.root / "kernel.gz"
        self.kernel.write_bytes(gzip.compress(image, mtime=0))
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(elf())
        self.payload = self.root / "payload"
        self.payload.mkdir()
        (self.payload / "entry").write_text("#!/bin/sh\nprintf 'ENTRY_EXECUTED\\n'\n")
        (self.payload / "entry").chmod(0o755)
        self.dtb = self.root / "input.dtb"
        self.dts = self.root / "input.dts"
        self.dts.write_text('''/dts-v1/;
/ { #address-cells=<2>; #size-cells=<2>;
    memory@100000000 { device_type="memory"; reg=<1 0 0 0x10000000>; };
    chosen { bootargs="console=ttyS0 initrd=0x10e957000,0x5c1def rdinit=/old"; };
};''')
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", str(self.dtb), str(self.dts)],
                       check=True, capture_output=True, timeout=15)

    def args(self, **values):
        result = {"kernel": self.kernel, "kernel_sha256": cv.digest(self.kernel.read_bytes()),
                  "dtb": self.dtb, "dtb_sha256": cv.digest(self.dtb.read_bytes()),
                  "busybox": self.busybox, "busybox_sha256": cv.digest(self.busybox.read_bytes()),
                  "payload_root": self.payload, "output": self.root / "output", "busybox_abi": "arm64",
                  "kernel_compat_config": None, "kernel_compat_config_sha256": "", "dropbearmulti": None,
                  "dropbearmulti_sha256": "", "recovery_authorized_key": None, "recovery_interface": "",
                  "kernel_load": 0x100080000, "kernel_entry": 0x100080000,
                  "ramdisk_load": 0x10e000000, "dtb_load": 0x10d000000, "mkimage": "mkimage", "source_date_epoch": 0}
        result.update(values)
        return SimpleNamespace(**result)

    def test_real_mkimage_dtc_cpio_oracles_validate_first_party_bootstrap(self):
        args = self.args()
        report = cv.compose(args)
        self.assertFalse(report["recovery_network"])
        self.assertFalse(report["boot_trust_transition_authorized"])
        self.assertFalse(report["kernel_dtb_authentication_verified"])
        self.assertIn("rdinit=/init", report["layout"]["bootargs"])
        self.assertNotIn("initrd=", report["layout"]["bootargs"])
        listing = subprocess.run(["dumpimage", "-l", str(args.output / "kernel_rootfs.fit")],
                                 check=False, capture_output=True, text=True, timeout=15)
        self.assertEqual(listing.returncode, 0, listing.stderr)
        self.assertIn("100080000", listing.stdout)
        archive = gzip.decompress((args.output / "rootfs.cpio.gz").read_bytes())
        init = subprocess.run(["cpio", "-i", "--to-stdout", "init"], input=archive,
                              check=False, capture_output=True, timeout=15)
        self.assertEqual(init.returncode, 0, init.stderr)
        self.assertEqual(init.stdout, (cv.SOURCE / "init").read_bytes())
        names = subprocess.run(["cpio", "-it"], check=False, input=archive, capture_output=True, timeout=15)
        self.assertEqual(names.returncode, 0, names.stderr)
        self.assertIn(b"bin/cat\n", names.stdout)
        self.assertIn(b"bin/uname\n", names.stdout)
        self.assertNotIn(b"sbin/dropbearmulti", names.stdout)
        runtime = (args.output / "nvdata/dcentos/bootstrap-v1/runtime.tar").read_bytes()
        self.assertEqual(cv.digest(runtime), report["runtime_sha256"])
        with self.assertRaisesRegex(ValueError, "fresh directory"):
            cv.compose(args)

    def test_complete_archive_bytes_and_deterministic_output(self):
        first = cv.payload_archive(self.payload)
        second = cv.payload_archive(self.payload)
        self.assertEqual(first, second)
        self.assertEqual(cv.bootstrap(elf(), first[0]), cv.bootstrap(elf(), second[0]))
        with patch.object(cv, "MAX_INPUT", 1000), self.assertRaisesRegex(ValueError, "complete runtime archive"):
            cv.payload_archive(self.payload)

    def test_archived_entry_is_the_exact_body_validated(self):
        original = cv.regular
        reads = []
        def changing(path, *args):
            if Path(path).name == "entry":
                reads.append(path)
                return b"#!/not-an-installed-interpreter\n" if len(reads) == 1 else b"#!/bin/sh\n"
            return original(path, *args)
        with patch.object(cv, "regular", changing), self.assertRaisesRegex(ValueError, "payload entry"):
            cv.payload_archive(self.payload)
        self.assertEqual(len(reads), 1)

    def test_wrong_pin_dynamic_tool_and_unknown_interpreter_are_refused(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            cv.compose(self.args(kernel_sha256="0" * 64))
        self.assertFalse((self.root / "output").exists())
        with self.assertRaisesRegex(ValueError, "dynamic loader"):
            cv.static_elf(elf(dynamic=True))
        (self.payload / "entry").write_text("#!/bin/python\n")
        with self.assertRaisesRegex(ValueError, "payload entry"):
            cv.payload_archive(self.payload)

    def test_symlinked_payload_and_input_are_refused(self):
        (self.payload / "link").symlink_to("entry")
        with self.assertRaisesRegex(ValueError, "regular files/directories"):
            cv.payload_archive(self.payload)
        alias = self.root / "alias"
        alias.symlink_to(self.kernel)
        with self.assertRaisesRegex(ValueError, "symlinked"):
            cv.pinned(alias, cv.digest(self.kernel.read_bytes()))

    def test_arm32_requires_explicit_pinned_compat_configuration(self):
        self.busybox.write_bytes(elf("arm32-compat"))
        with self.assertRaisesRegex(ValueError, "CONFIG_COMPAT"):
            cv.compose(self.args(busybox_abi="arm32-compat"))
        config = self.root / "kernel.config"
        config.write_text("CONFIG_COMPAT=y\n")
        report = cv.compose(self.args(busybox_abi="arm32-compat", kernel_compat_config=config,
                            kernel_compat_config_sha256=cv.digest(config.read_bytes())))
        self.assertEqual(report["busybox_abi"], "arm32-compat")
        self.assertIn("not authenticated", report["compat_configuration_kernel_relationship"])

    def embedded_config(self, config):
        image = gzip.decompress(self.kernel.read_bytes())
        self.kernel.write_bytes(gzip.compress(image + b"IKCFG_ST" + gzip.compress(config, mtime=0)
                                              + b"IKCFG_ED", mtime=0))

    def test_arm32_uses_configuration_embedded_in_the_selected_image(self):
        self.busybox.write_bytes(elf("arm32-compat"))
        self.embedded_config(b"CONFIG_ARM64=y\nCONFIG_COMPAT=y\nCONFIG_BLK_DEV_INITRD=y\nCONFIG_RD_GZIP=y\n")
        report = cv.compose(self.args(busybox_abi="arm32-compat"))
        self.assertTrue(report["embedded_kernel_configuration"]["present"])
        self.assertEqual(report["compat_configuration_kernel_relationship"],
                         "embedded in selected Image; not authenticated")
        self.assertIsNone(report["kernel_compat_config_sha256"])

    def test_external_compat_config_cannot_override_embedded_configuration(self):
        self.busybox.write_bytes(elf("arm32-compat"))
        self.embedded_config(b"CONFIG_COMPAT=y\n")
        config = self.root / "external.config"
        config.write_bytes(b"CONFIG_COMPAT=y\nCONFIG_UNRELATED=y\n")
        with self.assertRaisesRegex(ValueError, "differs from the embedded"):
            cv.compose(self.args(busybox_abi="arm32-compat", kernel_compat_config=config,
                                 kernel_compat_config_sha256=cv.digest(config.read_bytes())))
        self.assertFalse((self.root / "output").exists())

    def test_disabled_embedded_initrd_or_compat_requirement_is_detected_before_output(self):
        original = self.kernel.read_bytes()
        for key in ("CONFIG_BLK_DEV_INITRD", "CONFIG_RD_GZIP", "CONFIG_COMPAT"):
            with self.subTest(key=key):
                self.kernel.write_bytes(original)
                self.embedded_config(("# " + key + " is not set\n").encode())
                self.busybox.write_bytes(elf("arm32-compat"))
                with self.assertRaisesRegex(ValueError, "configuration"):
                    cv.compose(self.args(busybox_abi="arm32-compat"))
                self.assertFalse((self.root / "output").exists())

    def test_raw_kernel_wrong_memory_and_entry_are_refused(self):
        self.kernel.write_bytes(gzip.decompress(self.kernel.read_bytes()))
        with self.assertRaisesRegex(ValueError, "gzip ARM64"):
            cv.compose(self.args())
        self.kernel.write_bytes(gzip.compress(self.kernel.read_bytes(), mtime=0))
        with self.assertRaisesRegex(ValueError, "entry must equal"):
            cv.compose(self.args(kernel_entry=0x100000000))
        with self.assertRaisesRegex(ValueError, "overlapping boot placement"):
            cv.compose(self.args(ramdisk_load=0x100080000))

    def test_network_recovery_never_appears_without_explicit_tool_key_interface(self):
        runtime, _ = cv.payload_archive(self.payload)
        with self.assertRaisesRegex(ValueError, "network recovery requires"):
            cv.bootstrap(elf(), runtime, interface="eth0")

    def test_actual_shell_hash_and_archive_entry_are_ordered_before_execution(self):
        runtime, _ = cv.payload_archive(self.payload)
        source = self.root / "runtime.tar"
        source.write_bytes(runtime)
        for defect in ("none", "hash", "mount"):
            with self.subTest(defect=defect):
                workspace = self.root / defect
                workspace.mkdir()
                (workspace / "runtime").mkdir()
                # Only the mount/path namespace is modeled. dd, sha256sum,
                # tar, the exact source helper and archived entry run for real.
                shim = f'''DCENT_RUNTIME_SHA256={cv.digest(runtime) if defect != 'hash' else '0' * 64}
DCENT_RUNTIME_SECTORS={len(runtime) // 512}
mount() {{ return {1 if defect == 'mount' else 0}; }}
dd() {{ command dd if='{source}' of='{workspace}/runtime.tar' bs=512 count="$DCENT_RUNTIME_SECTORS"; }}
sha256sum() {{ read expected ignored; printf '%s  %s\\n' "$expected" '{workspace}/runtime.tar' | command sha256sum -c -; }}
mkdir() {{ :; }}
tar() {{ command tar -xf '{workspace}/runtime.tar' -C '{workspace}/runtime'; }}
cd() {{ command cd '{workspace}/runtime'; }}
. '{cv.SOURCE}/bootstrap.sh'
dcent_bootstrap_main
'''
                run = subprocess.run(["sh", "-s"], check=False, input=shim, text=True, capture_output=True, timeout=15)
                self.assertEqual("ENTRY_EXECUTED" in run.stdout, defect == "none", run.stderr)
                self.assertEqual(run.returncode == 0, defect == "none", run.stderr)

    def test_fit_timestamp_is_explicit_and_independent_of_ambient_epoch(self):
        outputs = []
        for index, ambient in enumerate(("100", "2000000000")):
            output = self.root / ("reproducible-" + str(index))
            with patch.dict(os.environ, {"SOURCE_DATE_EPOCH": ambient}):
                report = cv.compose(self.args(output=output, source_date_epoch=42))
            self.assertEqual(report["source_date_epoch"], 42)
            fit = (output / "kernel_rootfs.fit").read_bytes()
            _, nodes = cv.parse_fdt(fit)
            self.assertEqual(int.from_bytes(nodes["/"]["timestamp"][0], "big"), 42)
            outputs.append(fit)
        self.assertEqual(*outputs)
        for value in (-1, 1 << 32, True):
            with self.assertRaisesRegex(ValueError, "uint32"):
                cv.compose(self.args(source_date_epoch=value))

    def test_source_report_pins_exact_bytes_packed_not_a_second_read(self):
        original = cv.regular
        init = (cv.SOURCE / "init").read_bytes()
        reads = []
        def changing(path, *args):
            if Path(path) == cv.SOURCE / "init":
                reads.append(path)
                return init if len(reads) == 1 else b"changed after packing"
            return original(path, *args)
        with patch.object(cv, "regular", changing):
            report = cv.compose(self.args())
        self.assertEqual(len(reads), 1)
        self.assertEqual(report["source_sha256"]["init"], cv.digest(init))
        archive = gzip.decompress((self.root / "output/rootfs.cpio.gz").read_bytes())
        extracted = subprocess.run(["cpio", "-i", "--to-stdout", "init"], check=False,
                                   input=archive, capture_output=True, timeout=15)
        self.assertEqual(extracted.returncode, 0, extracted.stderr)
        self.assertEqual(extracted.stdout, init)


if __name__ == "__main__":
    unittest.main()
