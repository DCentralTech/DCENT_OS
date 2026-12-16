#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Development signing boundaries; no target compiler, device or miner access."""
import gzip
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

import build_native_sd_development as development
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class DevelopmentMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="dcent-dev-boundaries-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.key, self.public = self.authority("development")
        _, self.carrier_public = self.authority("carrier")

    def authority(self, name):
        key = Ed25519PrivateKey.generate()
        secret, public = self.root / (name + ".key"), self.root / (name + ".pub")
        secret.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        secret.chmod(0o600)
        public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
        return secret, public

    def test_published_carrier_reuses_the_authenticated_capture(self):
        image = self.root / "published.img"
        body = b"inert carrier bytes"
        image.write_bytes(body)
        private = serialization.load_pem_private_key(
            (self.root / "carrier.key").read_bytes(), password=None
        )
        signature = private.sign(body)
        image.with_suffix(".img.sig").write_bytes(signature)
        report = {"image_sha256": hashlib.sha256(body).hexdigest()}
        observed = []

        def verify(path, target, version, channel, key, source, detached):
            self.assertEqual((path, target, version, channel),
                             (image, "am2-s19", "0.9.0", "beta"))
            self.assertEqual(detached, signature)
            key.verify(detached, source)
            observed.append(source)
            path.write_bytes(b"later bytes at the carrier path")
            return report, {}

        with patch.object(development.current_sd_install, "_verify_published_snapshot", verify), \
                patch.object(development.reader, "validate_current_native_release",
                             side_effect=AssertionError("published input reached the bundle reader")):
            result, captured = development.authenticated_carrier(
                image, "am2-s19", "0.9.0", self.carrier_public
            )
        self.assertIs(result, report)
        self.assertIs(captured, observed[0])
        self.assertEqual(captured, body)

    def test_zip_carrier_authenticates_and_keeps_the_captured_pair(self):
        archive = self.root / "transport.img.zip"
        member = "DCENTOS_XIL3_S19_beta20261002.img"
        body = b"inert carrier bytes"
        private = serialization.load_pem_private_key((self.root / "carrier.key").read_bytes(), password=None)
        signature = private.sign(body)
        with ZipFile(archive, "x") as packed:
            packed.writestr(member, body)
            packed.writestr(member + ".sig", signature)
        archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        image_sha = hashlib.sha256(body).hexdigest()

        def verify(path, target, version, channel, key, source, detached):
            self.assertEqual((path, target, version, channel),
                             (archive.with_name(member), "am2-s19", "0.9.0", "beta"))
            key.verify(detached, source)
            archive.write_bytes(b"later bytes at the archive path")
            return {"image_sha256": image_sha}, {}

        with patch.object(development.current_sd_install, "_verify_published_snapshot", verify), \
                patch.object(development.reader, "validate_current_native_release",
                             side_effect=AssertionError("archive reached the loose bundle reader")):
            result, captured = development.authenticated_carrier(archive, "am2-s19", "0.9.0", self.carrier_public)
        self.assertEqual(captured, body)
        self.assertEqual(result["image_sha256"], image_sha)
        self.assertEqual(result["image_path"], str(archive))
        self.assertEqual(result["source_archive"], {"sha256": archive_sha, "image_member": member})
        self.assertEqual(development.carrier_file_sha256(result), archive_sha)
        self.assertEqual(development.carrier_file_sha256({"image_sha256": image_sha}), image_sha)

    def test_zip_carrier_keeps_the_specific_builder_size_limit(self):
        archive = self.root / "transport.img.zip"
        with ZipFile(archive, "x") as packed:
            packed.writestr("release.img", b"eight123")
            packed.writestr("release.img.sig", b"detached" * 8)
        with patch.object(development.current_sd_install, "_verify_published_snapshot",
                          side_effect=AssertionError("oversized input reached authentication")):
            with self.assertRaisesRegex(ValueError, "ZIP image exceeds the carrier size bound"):
                development.authenticated_carrier(archive, "am2-s19", "0.9.0", self.carrier_public, maximum=7)

    def test_partial_bundle_keeps_the_existing_strict_validation_path(self):
        image = self.root / "bundle.img"
        image.write_bytes(b"inert carrier bytes")
        image.with_suffix(".img.sig").write_bytes(b"invalid detached signature")
        image.with_suffix(".img.manifest.json").write_text("{}")
        with patch.object(development.current_sd_install, "_verify_published_snapshot",
                          side_effect=AssertionError("partial bundle reached the published reader")), \
                patch.object(development.reader, "validate_current_native_release",
                             side_effect=ValueError("incomplete bundle")) as reader:
            with self.assertRaisesRegex(ValueError, "incomplete bundle"):
                development.authenticated_carrier(image, "am2-s19", "0.9.0", self.carrier_public)
        reader.assert_called_once_with(
            image, "am2-s19", version="0.9.0", channel="beta", pubkey=self.carrier_public
        )

    def test_published_carrier_signature_errors_point_to_builder_inputs(self):
        image = self.root / "published.img"
        image.write_bytes(b"inert carrier bytes")
        with self.assertRaisesRegex(ValueError, r"adjacent detached \.sig"):
            development.authenticated_carrier(image, "am2-s19", "0.9.0", self.carrier_public)
        image.with_suffix(".img.sig").write_bytes(bytes(64))
        with self.assertRaisesRegex(ValueError, "--carrier-public-key"):
            development.authenticated_carrier(image, "am2-s19", "0.9.0", self.carrier_public)

    def test_all_existing_squashfs_native_routes_are_exposed_without_ext2_or_aliases(self):
        self.assertEqual(development.TARGETS, {
            "am1-s9", "am1-s9i", "am1-s9j", "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
            "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus", "am2-s19j",
        })

    def test_unknown_alias_and_distinct_ext2_routes_stop_before_authentication(self):
        for target in ("am1-s9-dual", "am2-s17", "am1-s9se", "am2-s17e", "am3-s21"):
            with self.subTest(target=target), \
                    patch.object(development.os, "geteuid", side_effect=AssertionError("must not inspect ownership")), \
                    self.assertRaisesRegex(ValueError, "exact current native"):
                development.build(SimpleNamespace(board_target=target))

    def s9_inputs(self):
        assets = development.held_root(development.native.WORKSPACE)
        paths = {}
        for name, relative in zip(development.native.boot_assets.S9_INPUTS,
                                  development.AM1_S9_NATIVE_INPUTS):
            root, path = development.input_location(development.native.WORKSPACE, relative, assets)
            source = root / path
            if not source.is_file():
                self.skipTest("exact held S9 raw boot source tuple is absent")
            paths[name] = source
        return {name: path.read_bytes() for name, path in paths.items()}

    def test_am1_raw_sources_join_the_actual_pinned_static_carrier_assets(self):
        inputs = self.s9_inputs()
        for target in ("am1-s9", "am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                carrier = development.native.current_release.am1_boot_assets(target, inputs)
                captured, pins = development.authenticated_boot_inputs(target, carrier)
                self.assertEqual(captured, inputs)
                self.assertEqual({row["source"] for row in pins.values()}, set(development.AM1_S9_NATIVE_INPUTS))
                for name in inputs:
                    self.assertEqual((pins[name]["bytes"], pins[name]["sha256"]),
                                     development.native.boot_assets.S9_INPUTS[name])

    def test_am1_valid_raw_inputs_cannot_replace_a_different_carrier_static_asset(self):
        carrier = development.native.current_release.am1_boot_assets("am1-s9i", self.s9_inputs())
        carrier["system.bit"] = b"foreign FPGA bytes"
        with self.assertRaisesRegex(ValueError, "differ from the authenticated carrier"):
            development.authenticated_boot_inputs("am1-s9i", carrier)

    def test_am1_historical_raw_load_carrier_is_not_the_current_container_profile(self):
        carrier = development.native.boot_assets.s9_static_assets("am1-s9i", self.s9_inputs())
        with self.assertRaisesRegex(ValueError, "differ from the authenticated carrier"):
            development.authenticated_boot_inputs("am1-s9i", carrier)

    def test_am1_changed_raw_source_fails_its_original_boot_pin(self):
        carrier = development.native.current_release.am1_boot_assets("am1-s9i", self.s9_inputs())
        read = development.runtime.regular_bytes

        def changed(path, maximum, **kwargs):
            content = read(path, maximum, **kwargs)
            return content[:-1] + bytes([content[-1] ^ 1]) if path.name == "kernel.bin" else content

        with patch.object(development.runtime, "regular_bytes", side_effect=changed), \
                self.assertRaisesRegex(ValueError, "exact held boot component required: kernel.bin"):
            development.authenticated_boot_inputs("am1-s9i", carrier)

    def test_am2_requires_the_exact_complete_authenticated_input_tuple(self):
        for target in ("am2-s17p", "am2-t17plus", "am2-s19pro", "am2-s19"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "lacks exact AM2"):
                    development.authenticated_boot_inputs(target, {})
                corrupt = {name: b"different boot bytes" for name in development.native.boot_assets.AM2_BOOT_PINS}
                with self.assertRaisesRegex(ValueError, "exact held boot component"):
                    development.authenticated_boot_inputs(target, corrupt)

    def test_distinct_disposable_authority_is_accepted(self):
        raw = development.development_authority(self.key, self.public, self.carrier_public)
        self.assertEqual(len(raw), 32)

    def test_userspace_defaults_to_authenticated_carrier_bytes(self):
        content, origin = development.userspace_input(SimpleNamespace(), b"carrier")
        self.assertEqual((content, origin), (b"carrier", "authenticated-carrier"))

    def test_separate_userspace_is_captured_with_its_exact_digest(self):
        source = self.root / "userspace.squashfs"
        source.write_bytes(b"separately signed filesystem input")
        expected = hashlib.sha256(source.read_bytes()).hexdigest()
        args = SimpleNamespace(userspace_rootfs=source, userspace_rootfs_sha256=expected)
        content, origin = development.userspace_input(args, b"carrier")
        self.assertEqual(content, source.read_bytes())
        self.assertEqual(origin, "supplied-authenticated-rootfs")
        source.write_bytes(b"changed after digest selection")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            development.userspace_input(args, b"carrier")
        self.assertEqual(content, b"separately signed filesystem input")

    def test_unpaired_or_malformed_userspace_pin_is_rejected_before_reading(self):
        absent = self.root / "does-not-exist"
        for path, digest in ((absent, None), (None, "0" * 64), (absent, "bad"),
                             (absent, "A" * 64)):
            with self.subTest(path=path, digest=digest), self.assertRaises(ValueError):
                development.userspace_input(
                    SimpleNamespace(userspace_rootfs=path, userspace_rootfs_sha256=digest), b"carrier")

    def test_production_and_carrier_authorities_cannot_be_reused(self):
        production = self.root / "production-public.pem"
        production.write_bytes(Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(development.DEFAULT_RELEASE_PUBKEY_HEX)).public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        for public in (production, self.carrier_public):
            with self.subTest(kind=public.name), self.assertRaisesRegex(ValueError, "must differ"):
                development.development_authority(self.key, public, self.carrier_public)

    def test_dashboard_override_uses_only_the_exact_chosen_assets(self):
        html = b'<html><script src="/static/diagnostic-banner.js"></script>' + b" " * 100_000 + b"</html>"
        digest = hashlib.sha256(html).hexdigest()
        gzip_path = self.root / "index.html.gz"
        compressed = gzip.compress(html)
        (self.root / "index.html").write_bytes(html)
        (self.root / "index.html.sha256").write_bytes((digest + "\n").encode())
        gzip_path.write_bytes(compressed)
        (self.root / "unrelated.txt").write_text("do not include in the image")
        args = SimpleNamespace(dashboard_dist=self.root, dashboard_html_sha256=digest)
        plan = development.dashboard_input(args)
        index = development.DASHBOARD_DIRECTORY + "/index.html"
        self.assertEqual(set(plan), {index, index + ".gz", index + ".sha256"})
        self.assertEqual((plan[index].content, plan[index].mode), (html, 0o644))
        gzip_path.write_bytes(compressed + gzip.compress(b""))
        with self.assertRaisesRegex(ValueError, "gzip must exactly"):
            development.dashboard_input(args)
        gzip_path.write_bytes(compressed)
        args.dashboard_html_sha256 = "a" * 64
        with self.assertRaisesRegex(ValueError, "expected SHA-256"):
            development.dashboard_input(args)
        with self.assertRaisesRegex(ValueError, "required together"):
            development.dashboard_input(SimpleNamespace(dashboard_dist=self.root))

    def test_exposed_key_permissions_fail_before_signing(self):
        self.key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "0600"):
            development.development_authority(self.key, self.public, self.carrier_public)

    def test_signer_environment_is_restored_even_after_failure(self):
        with patch.dict(os.environ, {"DCENT_RELEASE_SIGNING_KEY": "original-key",
                                     "DCENT_RELEASE_CHANNEL": "stable",
                                     "SOURCE_DATE_EPOCH": "1900000000", "TZ": "America/Toronto"}):
            with self.assertRaisesRegex(RuntimeError, "test interruption"), development.scoped_signer(self.key, self.public):
                self.assertEqual(os.environ["DCENT_RELEASE_SIGNING_KEY"], str(self.key))
                self.assertEqual(os.environ["DCENT_RELEASE_CHANNEL"], "beta")
                self.assertEqual(os.environ["SOURCE_DATE_EPOCH"], str(development.native.boot_assets.EPOCH))
                self.assertEqual(os.environ["TZ"], "UTC")
                raise RuntimeError("test interruption")
            self.assertEqual(os.environ["DCENT_RELEASE_SIGNING_KEY"], "original-key")
            self.assertEqual(os.environ["DCENT_RELEASE_CHANNEL"], "stable")
            self.assertEqual(os.environ["SOURCE_DATE_EPOCH"], "1900000000")
            self.assertEqual(os.environ["TZ"], "America/Toronto")

    def test_release_entry_refuses_development_root_before_runtime_mutation(self):
        root = self.root / "root"
        (root / "etc/dcentos").mkdir(parents=True)
        (root / "etc/dcentos/development-media.json").write_text("{}\n")
        with patch.object(development.native, "settings", return_value=(self.key, self.public, "beta", "board-default")), \
                patch.object(development.native.runtime, "verify", side_effect=AssertionError("must not reach runtime")), \
                self.assertRaisesRegex(ValueError, "development carrier"):
            development.native.prepare_root(root, "am2-s19", self.root)

    def test_packed_non_init_source_change_or_mode_change_is_detected(self):
        asset = SimpleNamespace(content=b"#!/bin/sh\n", mode=0o755)
        root = SimpleNamespace(_entry=lambda _: (2, 0o100755, 0, 0, 1, None),
                               read=lambda *args: asset.content)
        plan = {"etc/init.d/S82dcentrald": asset}
        development.verify_packed_sources(root, plan)
        root.read = lambda *args: b"changed non-init source"
        with self.assertRaisesRegex(ValueError, "frozen plan"):
            development.verify_packed_sources(root, plan)
        root.read = lambda *args: asset.content
        root._entry = lambda _: (2, 0o100644, 0, 0, 1, None)
        with self.assertRaisesRegex(ValueError, "frozen plan"):
            development.verify_packed_sources(root, plan)


if __name__ == "__main__":
    unittest.main()
