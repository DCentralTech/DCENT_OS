# SPDX-License-Identifier: GPL-3.0-only
"""Exercise exact S23e model recovery input and DATA custody rules."""

import shutil
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import build_s23e_u2h_qemu_sd as producer
import recover_s23e_u2h_qemu_sd as recovery


@unittest.skipUnless(recovery.ordinary._backend_available(), "requires Linux anchored ordinary files")
class S23eRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def make_card(self, name, boot, data=b""):
        card = self.root / name
        with card.open("xb") as image:
            image.truncate(recovery.model.CARD_BYTES)
            image.seek(recovery.model.BOOT_OFFSET)
            image.write(boot)
            image.seek(recovery.model.DATA_OFFSET)
            image.write(data)
        return card

    def test_wrong_independent_receipt_stops_before_fit_validation(self):
        (self.root / recovery.model.RECEIPT_NAME).write_text("{}\n")
        with ExitStack() as resources, patch.object(recovery, "_verify_fit") as fit:
            with self.assertRaisesRegex(ValueError, "differs from the independently supplied SHA-256"):
                recovery._package(self.root, "0" * 64, None, self.root / "snapshot", resources)
        fit.assert_not_called()
        self.assertFalse((self.root / "snapshot").exists())

    @unittest.skipUnless(shutil.which("dtc"), "requires device-tree compiler")
    def test_fit_configuration_must_select_the_three_readback_roles(self):
        source = self.root / "fixture.its"
        fit = self.root / "fixture.itb"
        for name in recovery.model.RUNTIME_FILES[:3]:
            (self.root / name).write_bytes(name.encode())
        source.write_text(producer.ITS.replace('kernel = "linux";', 'kernel = "root";'))
        subprocess.run(["dtc", "-I", "dts", "-O", "dtb", "-o", fit, source], check=True, capture_output=True)
        with self.assertRaisesRegex(ValueError, "must select the verified kernel, DTB and ramdisk"):
            recovery._verify_fit_profile(fit, {})

    @unittest.skipUnless(all(shutil.which(name) for name in ("dtc", "fdtput", "mkimage", "openssl")),
                         "requires host FIT authoring tools")
    def test_builtin_fit_validation_matches_mkimage_and_checks_boot_key_parameters(self):
        layout = recovery.model
        inputs = self.root
        members = {}
        for name in layout.RUNTIME_FILES[:3]:
            (inputs / name).write_bytes(name.encode())
            members[name] = layout._digest_file(inputs / name)
        (inputs / "fixture.its").write_text(producer.ITS)
        (inputs / "control.dts").write_text("/dts-v1/; / {};")
        keys = inputs / "keys"
        keys.mkdir()
        private_key = keys / f"{layout.FIT_KEY}.key"
        certificate = keys / f"{layout.FIT_KEY}.crt"
        control = inputs / layout.CONTROL_NAME
        layout._run(inputs, "dtc", "-I", "dts", "-O", "dtb", "-o", control, "control.dts")
        layout._run(inputs, "openssl", "genpkey", "-algorithm", "RSA", "-out", private_key,
                    "-pkeyopt", "rsa_keygen_bits:2048")
        layout._run(inputs, "openssl", "req", "-batch", "-new", "-x509", "-key", private_key,
                    "-subj", "/CN=S23e host test/", "-out", certificate)
        (inputs / layout.PUBLIC_KEY_NAME).write_bytes(
            layout._run(inputs, "openssl", "pkey", "-in", private_key, "-pubout")
        )
        fit = inputs / layout.FIT_NAME
        layout._run(inputs, "mkimage", "-f", "fixture.its", "-K", control, "-k", keys, "-r", fit)
        public = layout._verify_fit_key(inputs)
        raw, tree, signature, nodes = recovery._verify_fit_profile(fit, members)
        recovery.verify_fit_configuration_signature(raw, tree, signature, nodes, public)

        region, = (record for record in tree.structure_regions
                   if record.path == signature and record.property_name == "value")
        changed = bytearray(raw)
        changed[region.start + 12] ^= 1
        fit.write_bytes(changed)
        raw, tree, signature, nodes = recovery._verify_fit_profile(fit, members)
        with self.assertRaisesRegex(ValueError, "FIT configuration signature verification failed"):
            recovery.verify_fit_configuration_signature(raw, tree, signature, nodes, public)

        layout._run(inputs, "fdtput", "-tx", control, f"/signature/key-{layout.FIT_KEY}", "rsa,n0-inverse", "0")
        with self.assertRaisesRegex(ValueError, "n0-inverse differs"):
            layout._verify_fit_key(inputs)

    def test_recovered_receipt_cannot_be_used_as_a_pristine_replacement(self):
        raw = recovery.ordinary._encoded({
            "schema": recovery.SCHEMA,
            "state": "signed_qemu_model_data_recovery_prepared",
            "board_target": "am2-s23e-u2h",
            "model_only": True,
            "fit_required_key_verified": True,
            "required_model_configuration": recovery.model.FIT_CONFIGURATION,
            "permits_hardware_publication": False,
        })
        (self.root / recovery.model.RECEIPT_NAME).write_bytes(raw)
        with (
            ExitStack() as resources, patch.object(recovery, "_verify_fit") as fit,
            self.assertRaisesRegex(ValueError, "Exact pristine signed S23e U2H QEMU producer package required"),
        ):
            recovery._package(self.root, sha256(raw).hexdigest(), None, self.root / "snapshot", resources)
        fit.assert_not_called()

    def test_chained_receipt_uses_exact_roles_and_independent_receipt_checks(self):
        candidate = {
            "schema": recovery.SCHEMA,
            "state": "signed_qemu_model_data_recovery_prepared",
            "board_target": "am2-s23e-u2h",
            "model_only": True,
            "fit_required_key_verified": True,
            "required_model_configuration": recovery.model.FIT_CONFIGURATION,
            "permits_hardware_publication": False,
            "physical_boot_verified": False,
            "resident_loader_admission_verified": False,
            "device_contact": "none",
            "network_contact": "none",
            "current_base_role": "recovered",
            "externally_pinned_current_and_replacement_receipts_verified": True,
            "current_receipt_sha256": "a" * 64,
            "replacement_receipt_sha256": "b" * 64,
            "both_signed_fits_reverified": True,
            "used_card_matches_signed_current_boot": True,
            "replacement_boot_readback_matches": True,
            "retained_ext2_read_only_check_passed": True,
            "retained_data_byte_identical": True,
        }
        for updates, message in (
            ({}, "Exact model package file roster required"),
            ({"current_base_role": "producer"}, "must identify both independently pinned inputs"),
            ({"externally_pinned_producer_receipts_verified": True}, "must identify both independently pinned inputs"),
            ({"physical_boot_verified": True}, "must preserve guest-only authority"),
        ):
            with self.subTest(updates=updates):
                raw = recovery.ordinary._encoded(candidate | updates)
                (self.root / recovery.model.RECEIPT_NAME).write_bytes(raw)
                with ExitStack() as resources, self.assertRaisesRegex(ValueError, message):
                    recovery._package(self.root, sha256(raw).hexdigest(), None, self.root / "snapshot", resources,
                                      allow_recovered=True)
        self.assertFalse((self.root / "snapshot").exists())

    def test_recovered_package_data_is_bound_to_its_independent_receipt(self):
        mbr = bytes(recovery.model.SECTOR_BYTES)
        data = b"retained independent EXT2"
        pin = {"offset": recovery.model.DATA_OFFSET, "bytes": recovery.DATA_BYTES, "sha256": sha256(data).hexdigest()}
        report = {"schema": recovery.SCHEMA, "retained_data": pin}
        with (
            patch.object(recovery, "FIXTURE_MBR_SHA256", sha256(mbr).hexdigest()),
            patch.object(recovery, "_extent", side_effect=[mbr, data, mbr, data + b"changed"]),
            patch.object(recovery, "_filesystem_id", return_value=recovery.FIXTURE_EXT2_ID),
            patch.object(recovery, "_check_model_data") as filesystem,
        ):
            self.assertEqual(recovery._verify_package_data(self.root, report), pin)
            with self.assertRaisesRegex(ValueError, "Recovered DATA differs from its pinned receipt"):
                recovery._verify_package_data(self.root, report)
        filesystem.assert_called_once_with(self.root, data)

    def test_verification_arguments_select_only_the_read_only_consumer(self):
        package = self.root / "package"
        checker = self.root / "fit_check_sign"
        argv = ["--verify", str(package), "--receipt-sha256", "a" * 64, "--model-fit-checker", str(checker)]
        with (
            patch.object(recovery, "verify_package", return_value={"model_only": True}) as verify,
            patch.object(recovery, "recover") as recover,
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(recovery.main(argv), 0)
        verify.assert_called_once_with(package, "a" * 64, checker)
        recover.assert_not_called()
        with self.assertRaises(SystemExit) as error, redirect_stderr(StringIO()):
            recovery.main(argv + ["--output", str(self.root / "must-not-be-created")])
        self.assertEqual(error.exception.code, 2)
        self.assertFalse((self.root / "must-not-be-created").exists())

    def test_used_card_must_match_current_boot_even_with_a_valid_replacement(self):
        current = self.make_card("current", b"current BOOT")
        replacement = self.make_card("replacement", b"replacement BOOT")
        used = self.make_card("used", b"replacement BOOT")
        with patch.object(recovery.model, "_run") as filesystem:
            with self.assertRaisesRegex(ValueError, "Used card MBR, gap and BOOT"):
                recovery._retained_data(self.root, used, current, replacement)
        filesystem.assert_not_called()

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("mke2fs", "e2fsck", "debugfs")),
                         "requires ordinary EXT2 host tools")
    def test_retained_data_bytes_and_marker(self):
        contents = self.root / "contents"
        contents.mkdir()
        marker = contents / "model-tag"
        marker.write_bytes(recovery.MARKER)
        auth = contents / "fixture-auth"
        fs = self.root / "data.ext2"
        uuid = "33110146-d99a-46d6-9b57-660aeb0bf439"

        def filesystem(label, content):
            destination = self.root / label
            auth.write_bytes(content)
            with destination.open("xb") as image:
                image.truncate(recovery.DATA_BYTES)
            subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", "-U", uuid, "-d", contents, destination],
                           check=True, capture_output=True, timeout=15)
            return destination.read_bytes()

        pristine = filesystem(fs.name, b"empty fixture")
        retained = filesystem("retained.ext2", b"observed operator state")
        current = self.make_card("current", b"current BOOT", pristine)
        replacement = self.make_card("replacement", b"replacement BOOT", pristine)
        used = self.make_card("used", b"current BOOT", retained)
        self.assertEqual(recovery._retained_data(self.root, used, current, replacement), retained)
        marker.write_bytes(b"incompatible model data\n")
        changed = filesystem("incompatible.ext2", b"observed operator state")
        bad = self.make_card("foreign", b"current BOOT", changed)
        with self.assertRaisesRegex(ValueError, "Exact S23e thermal model DATA marker"):
            recovery._retained_data(self.root, bad, current, replacement)


if __name__ == "__main__":
    unittest.main()
