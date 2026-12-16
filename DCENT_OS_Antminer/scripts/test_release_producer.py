#!/usr/bin/env python3
"""Producer identity and strict result parser tests; no build or device access."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import release_producer as producer
import release_train


class Producers(unittest.TestCase):
    def test_toolbox_filename_catalog_covers_all_native_sd_producers(self):
        toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
        sys.path.insert(0, str(toolbox))
        try:
            from dcent_toolbox.core.native_sd_release_names import NATIVE_SD_RELEASE_STEMS
        finally:
            sys.path.pop(0)
        expected = {row.board_target: row.release_stem for row in producer.list_producers(include_media=True)
                    if row.artifact_kind == "native-sd-image"}
        self.assertEqual(NATIVE_SD_RELEASE_STEMS, expected)

    def test_toolbox_filename_catalog_covers_all_sysupgrade_producers(self):
        toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
        sys.path.insert(0, str(toolbox))
        try:
            from dcent_toolbox.core.published_sysupgrade import SYSUPGRADE_RELEASE_STEMS
        finally:
            sys.path.pop(0)
        expected = {row.board_target: row.release_stem for row in producer.list_producers()
                    if row.artifact_kind == "sysupgrade-tar"}
        self.assertEqual(SYSUPGRADE_RELEASE_STEMS, expected)

    def test_all_current_beta_rows_have_an_exact_producer(self):
        beta = {board for board, channel in release_train.load_admissions().items() if channel == "Beta"}
        rows = producer.list_producers()
        self.assertEqual(len(rows), 54)
        self.assertEqual(beta, {row.board_target for row in rows} | set(producer.MISSING_PRODUCERS))
        self.assertEqual(set(producer.MISSING_PRODUCERS), set())
        for row in rows:
            self.assertNotEqual(release_train.load_admissions()[row.board_target], "Unsupported")

    def test_s19k_build_spelling_does_not_alias_unsupported_board(self):
        row = producer.get_producer("am3-s19k")
        self.assertEqual((row.build_target, row.board_target), ("am3-s19kpro", "am3-s19k"))
        nopic = producer.get_producer("am3-s19kpro")
        self.assertEqual((nopic.build_target, nopic.board_target), ("am3-s19kpro-nopic", "am3-s19kpro"))
        self.assertNotEqual(row.build_target, nopic.build_target)
        with self.assertRaises(producer.ProducerError):
            producer.get_producer("am1-t9")

    def test_declared_routes_preserve_storage_facets(self):
        rows = producer.list_producers()
        fi = [row.producer for row in rows if row.install_route == "first_install_and_self_update"]
        self.assertEqual(len(fi), 34)
        self.assertIn("s9", fi)
        self.assertIn("am3-s19kpro", fi)
        self.assertIn("cv1835-s19jpro", fi)
        self.assertEqual(sum(row.artifact_kind == "native-sd-image" for row in rows), 18)
        self.assertEqual(sum(row.artifact_kind == "cv1835-overlay-cpio" for row in rows), 6)
        self.assertEqual(producer.get_producer("am2-t17e").runtime_root, "partition2-ext2")
        self.assertEqual(producer.get_producer("am3-bb-s19jpro").artifact_kind, "sd-payload-tar")
        self.assertEqual(producer.get_producer("am3-bb-s19jpro").install_route, "operator_staged")
        self.assertEqual(producer.get_producer("am2-s19jpro").install_route, "self_update_only")
        for board in ("am3-s19xp", "am3-s19jxp", "am3-s19jproa", "am3-s21xp"):
            self.assertEqual(producer.get_producer(board).install_route, "first_install_and_self_update")

    def test_cohorts_require_unique_producers_of_one_architecture(self):
        self.assertEqual(len(producer.cohort(["s9", "am2-s19jpro"])), 2)
        self.assertEqual(len(producer.cohort(["am2-t17e", "s9"])), 2)
        for names in ([], ["s9", "s9"], ["s9", "am3-s21"], ["am2-s17e-other"], "s9", [None], [["s9"]]):
            with self.subTest(names=names), self.assertRaises(producer.ProducerError):
                producer.cohort(names)

    def test_invalid_channels_dates_and_unknown_producers_refused(self):
        for name in ("am2-s17e-other", "s19k", "", "../s9", None, ["s9"]):
            with self.subTest(name=name), self.assertRaises(producer.ProducerError):
                producer.get_producer(name)
        for channel, date in (("lab", "20260913"), ("beta", "20260230"), ("beta", "2026-09-13")):
            with self.subTest(channel=channel, date=date), self.assertRaises(producer.ProducerError):
                producer.release_name(producer.get_producer("s9"), channel, date)


class NativeZipPublication(unittest.TestCase):
    def test_success_requires_destination_directory_sync_after_publication(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        toolbox = Path(__file__).resolve().parents[2] / "dcent-toolbox/src"
        sys.path.insert(0, str(toolbox))
        self.addCleanup(sys.path.remove, str(toolbox))
        from dcent_toolbox.core import current_sd_install, native_sd_zip

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            artifact = directory / "offline-fixture.img"
            pubkey = directory / "test.pub"
            output = directory / "fixture.zip"
            raw = b"ordinary-file fixture"
            key = Ed25519PrivateKey.generate()
            signature = key.sign(raw)
            artifact.write_bytes(raw)
            artifact.with_suffix(".img.sig").write_bytes(signature)
            pubkey.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

            def inspect_pair(path, target, version, channel, verifier, body, detached):
                verifier.verify(detached, body)
                return {"hardware_recipe": "board-default", "version": version,
                        "image_bytes": len(body), "image_sha256": hashlib.sha256(body).hexdigest()}

            def sync_published(destination):
                self.assertEqual(destination, directory)
                self.assertEqual(list(directory.glob(".dcent-native-zip-*")), [])
                self.assertEqual(native_sd_zip.read_native_pair_zip(output)[:3], (artifact.name, raw, signature))
                producer_fsync_directory(destination)

            producer_fsync_directory = producer.fsync_directory
            args = (artifact, producer.get_producer("am1-s9se"), "1.2.3", "beta", pubkey, output)
            with patch.object(current_sd_install, "_inspect_native_pair", side_effect=inspect_pair):
                with patch.object(producer, "fsync_directory", side_effect=sync_published) as sync:
                    self.assertEqual(producer.package_native_media(*args)["state"], "signed_native_sd_zip_prepared")
                    sync.assert_called_once_with(directory)
                with self.assertRaisesRegex(producer.ProducerError, "already exists"):
                    producer.package_native_media(*args)
                output.unlink()
                with patch.object(producer, "fsync_directory", side_effect=OSError("offline sync failure")):
                    with self.assertRaisesRegex(OSError, "offline sync failure"):
                        producer.package_native_media(*args)
                self.assertEqual(native_sd_zip.read_native_pair_zip(output)[:3], (artifact.name, raw, signature))


class ResultRefusals(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.row = producer.get_producer("s9")
        self.primary = self.row.primary_artifact
        for suffix in ("", ".sig", ".runtime-image.json", ".runtime-image.sig"):
            (self.root / (self.primary + suffix)).write_bytes(b"fixture; intentionally not a signed artifact")
        self.document = producer.create_result(self.root, self.row, "a" * 40, "0.1.0", "beta", self.primary, [],
                                              install_mode="target_sysupgrade")

    def reject(self, document):
        with self.assertRaises((ValueError, OSError)):
            producer.verify_result(document, self.root, self.row, "a" * 40, "0.1.0", "beta", self.root / "missing-trust-key")

    def test_every_identity_field_must_match_callers_expectation(self):
        for key in set(self.document) - {"files", "ancillary"}:
            with self.subTest(key=key):
                changed = copy.deepcopy(self.document)
                changed[key] = "wrong"
                self.reject(changed)

    def test_unknown_and_missing_fields_refused(self):
        for key in self.document:
            changed = copy.deepcopy(self.document)
            del changed[key]
            self.reject(changed)
        changed = copy.deepcopy(self.document)
        changed["verified"] = True
        self.reject(changed)

    def test_duplicate_json_fields_refused(self):
        path = self.root / "result.json"
        path.write_text('{"producer":"s9","producer":"am3-s21"}', encoding="utf-8")
        with self.assertRaisesRegex(producer.ProducerError, "duplicate"):
            producer.load_result(path)

    def test_changed_files_and_boolean_size_refused(self):
        changed = copy.deepcopy(self.document)
        changed["files"]["primary"]["size"] = True
        self.reject(changed)
        (self.root / self.primary).write_bytes(b"tampered")
        self.reject(self.document)

    def test_path_traversal_and_ambiguous_paths_refused_before_open(self):
        for path in ("../outside", "/absolute", "a/../x", "./x", "a//b", "a\\b", "C:/x", "a\nfile"):
            with self.subTest(path=path), self.assertRaises(producer.ProducerError):
                producer.regular_path(self.root, path)

    def test_hardlink_and_symlink_files_refused(self):
        linked = self.root / "linked"
        os.link(self.root / self.primary, linked)
        with self.assertRaisesRegex(producer.ProducerError, "single-link"):
            producer.file_record(self.root, "linked")
        if os.name == "posix":
            linked.unlink()
            linked.symlink_to(self.root / self.primary)
            with self.assertRaisesRegex(producer.ProducerError, "symlink"):
                producer.file_record(self.root, "linked")


class TesterReadmeContentGate(unittest.TestCase):
    """SD-ADV-H1: a native-SD README must be procedural, not merely present.

    The published beta READMEs omitted the mandatory boot-selector step, the
    concrete write command and the concrete signature-verification command —
    an operator following them produced a silent non-boot. The gate demands
    all three elements in the shipped bytes.
    """

    PUBLISHED_BETA_README = (
        "DCENT_OS am1-s15 signed native SD trial media\n\n"
        "Write the complete .img to removable SD media. The SD must remain inserted.\n"
        "This is not a NAND installer or an authorization to change U-Boot environment.\n"
        "Mining starts disabled; configure the miner and press Start.\n"
        "Boot, rail polarity, thermals and hashrate still require the exact board bench check.\n"
        "Verify the artifact signature and runtime companions before use.\n\n"
        "Fund DCENT_OS development: https://d-central.tech/fund/\n"
    )

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def _record(self, text: str) -> dict:
        (self.root / "TESTER_README.txt").write_text(text, encoding="utf-8")
        return producer.file_record(self.root, "TESTER_README.txt")

    def test_the_published_beta_readme_shape_is_refused(self):
        record = self._record(self.PUBLISHED_BETA_README)
        with self.assertRaisesRegex(producer.ProducerError, "SD-ADV-H1"):
            producer._verify_native_tester_readme(self.root, record, "am1-s15")

    def test_each_missing_procedural_element_is_named(self):
        selector_only = (
            "3. MANDATORY BOOT-SELECTOR STEP: power off and select SD boot "
            "(boot selection per controller). A NAND-strapped board ignores the card.\n"
        )
        with self.assertRaisesRegex(producer.ProducerError, "write command"):
            producer._verify_native_tester_readme(self.root, self._record(selector_only), "am1-s9i")
        no_verify = selector_only + (
            "2. dcent sdcard write dcentos-sd.img --device <sd-device> "
            "--expected-sha256 <sha256>\n"
        )
        with self.assertRaisesRegex(producer.ProducerError, "signature-verification"):
            producer._verify_native_tester_readme(self.root, self._record(no_verify), "am1-s9i")
        no_selector = (
            "2. dcent sdcard write dcentos-sd.img --device <sd-device> "
            "--expected-sha256 <sha256>\n"
            "1. openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in img -sigfile img.sig\n"
        )
        with self.assertRaisesRegex(producer.ProducerError, "boot-selector"):
            producer._verify_native_tester_readme(self.root, self._record(no_selector), "am1-s9i")

    def test_a_readme_swap_after_the_record_is_refused(self):
        passing = (
            "Selector: set the boot selection to SD.\n"
            "dcent sdcard write img --device dev --expected-sha256 abc\n"
            "openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in img -sigfile img.sig\n"
        )
        record = self._record(passing)
        (self.root / "TESTER_README.txt").write_text(passing + "plus a swap\n", encoding="utf-8")
        with self.assertRaisesRegex(producer.ProducerError, "changed while verifying"):
            producer._verify_native_tester_readme(self.root, record, "am1-s9i")

    def test_the_shipped_native_lane_readme_passes_for_every_board_class(self):
        import release_native_sd
        for board in ("am1-s9i", "am1-s9se", "am1-s9k", "am1-s15", "am2-s17p"):
            with self.subTest(board=board):
                text = release_native_sd.tester_readme_text(board, "dcentos-sd.img", "a" * 64)
                producer._verify_native_tester_readme(self.root, self._record(text), board)

    def test_the_bm1396_lane_readme_heredoc_passes_the_gate(self):
        script = (Path(producer.__file__).parent / "build_sd_bm1396.sh").read_text(encoding="utf-8")
        start = script.index("<<README\n") + len("<<README\n")
        body = script[start:script.index("\nREADME\n", start)]
        # Expand the heredoc exactly as /bin/sh would for the two rails
        # (unquoted delimiter: '\\' collapses to '\', variables expand).
        for model, target in (("T17e", "am2-t17e"), ("S17e", "am2-s17e")):
            with self.subTest(target=target):
                expanded = (body.replace("$dcent_model", model)
                                .replace("$dcent_target", target)
                                .replace("$dcent_image_sha", "b" * 64)
                                .replace("\\\\", "\\"))
                producer._verify_native_tester_readme(self.root, self._record(expanded), target)


class CrossCarrierDiscriminatorGate(unittest.TestCase):
    """S22-5 (ADVERSARIAL-S22): a cross-carrier target's README must carry the
    alternate-carrier discriminator. The atlas records S9k units on the
    RISC-V BM1880 board (bitmain-bm1880-s9k, no DCENT rail); a README naming
    only the C43 class hands that owner the H2-class silent non-boot."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def _record(self, text: str) -> dict:
        (self.root / "TESTER_README.txt").write_text(text, encoding="utf-8")
        return producer.file_record(self.root, "TESTER_README.txt")

    def test_the_census_names_the_s9k_alternate_carrier(self):
        self.assertEqual(
            producer.cross_carrier_alternates("am1-s9k"),
            ("bitmain-bm1880-s9k",),
        )
        # The single-carrier lanes stay single-carrier (no false
        # discriminator may render for them).
        for board in ("am1-s9se", "am1-s9i", "am1-s15", "am2-s17p", "am2-t17e"):
            self.assertEqual(producer.cross_carrier_alternates(board), (), board)

    def test_the_s9k_readme_names_the_alternate_and_the_no_rail_law(self):
        import release_native_sd
        text = release_native_sd.tester_readme_text("am1-s9k", "dcentos-sd.img", "a" * 64)
        lowered = text.lower()
        self.assertIn("bitmain-bm1880-s9k", lowered)
        self.assertIn("identify first", lowered)
        self.assertIn("no install rail", lowered)
        self.assertIn("c43", lowered)  # the served class is still named
        producer._verify_native_tester_readme(self.root, self._record(text), "am1-s9k")

    def test_single_carrier_readmes_carry_no_alternate_warning(self):
        import release_native_sd
        for board in ("am1-s9se", "am1-s9i", "am1-s15"):
            text = release_native_sd.tester_readme_text(board, "dcentos-sd.img", "a" * 64)
            self.assertNotIn("identify first", text.lower(), board)

    def test_a_cross_carrier_readme_without_the_discriminator_refuses(self):
        # All three original elements present, the S22-5 discriminator
        # missing — the exact pre-S22-5 am1-s9k README shape.
        lacking = (
            "3. MANDATORY BOOT-SELECTOR STEP: select SD boot (boot selection).\n"
            "2. dcent sdcard write dcentos-sd.img --device <sd-device> "
            "--expected-sha256 <sha256>\n"
            "1. openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in img -sigfile img.sig\n"
        )
        with self.assertRaisesRegex(producer.ProducerError, "alternate-carrier"):
            producer._verify_native_tester_readme(self.root, self._record(lacking), "am1-s9k")
        # The SAME bytes pass for a single-carrier board — the needle is
        # demanded exactly where the atlas records an alternate.
        producer._verify_native_tester_readme(self.root, self._record(lacking), "am1-s9se")


if __name__ == "__main__":
    unittest.main()
