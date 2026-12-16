#!/usr/bin/env python3
"""Authenticated cumulative-drop projection; synthetic release records only."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import release_channel_feed as emitter
from release_producer import list_producers


def fixture(directory):
    key = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32)
    private, public = directory / "private.pem", directory / "public.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    rows = []
    commit = "a" * 40
    for producer in list_producers():
        files = []
        for suffix, size in (("", 1024), (".sig", 64), (".runtime-image.json", 512), (".runtime-image.sig", 64)):
            path = f"beta/{producer.board_target}/{'b' * 64}/{producer.primary_artifact}{suffix}"
            files.append({"path": path, "url": "https://releases.example.invalid/" + path,
                          "sha256": "c" * 64, "size": size})
        # The s9 lane models the PUBLISHED reality: its producer route is
        # self-update but the sealed package carries the typed over-window
        # denial — the one-way map makes it operator_staged (A3a).
        if producer.producer == "s9":
            packaged_mode, feed_route = "first_install_only", "operator_staged"
        elif producer.install_route in ("first_install_and_self_update", "self_update_only"):
            packaged_mode, feed_route = "target_sysupgrade", producer.install_route
        else:
            # Informational producer routes keep their route; the artifact
            # is external-media first-install (the native-sd contract).
            packaged_mode, feed_route = "first_install_only", producer.install_route
        rows.append({"producer": producer.producer, "board_target": producer.board_target,
            "release_channel": "beta", "version": "1.2.3", "source_commit": commit,
            "hardware_recipe": producer.hardware_recipe, "install_route": feed_route,
            "install_mode": packaged_mode,
            "reproducibility": {"compared": True, "identical": True}, "files": files})
    document = {"manifest_profile": "dcentos-release-train-drop-manifest/v2", "drop": 1,
        "source_commit": commit, "release_channel": "beta", "complete_selected_beta": True,
        "fund_url": "https://d-central.tech/dcentos/", "targets": rows}
    manifest = directory / "drop.json"
    def save(value):
        raw = (json.dumps(value, sort_keys=True) + "\n").encode()
        manifest.write_bytes(raw)
        Path(str(manifest) + ".sig").write_bytes(key.sign(raw))
    save(document)
    return document, save, manifest, private, public


class FeedEmitterTests(unittest.TestCase):
    def test_actual_signer_roundtrip_all_beta_and_manual_route_retention(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            document, _, manifest, key, pubkey = fixture(directory)
            output = directory / "beta.json"
            emitter.emit(manifest, output, key, pubkey, "0.9.0")
            payload, _ = emitter.feed.load(output, pubkey, "beta")
            self.assertEqual(len(payload["targets"]), len(document["targets"]))
            by_board = {row["board_target"]: row for row in payload["targets"]}
            self.assertEqual(by_board["am2-s17e"]["install_route"], "sd_trial_boot_only")
            # A3a: the s9 denial maps one-way to an informational row that
            # is still present (completeness) but NOT self-update admitted.
            self.assertEqual(by_board["am1-s9"]["install_route"], "operator_staged")
            self.assertEqual(by_board["am2-s19j"]["install_route"], "self_update_only")
            # The packaged mode rides the DROP row (the device payload schema
            # is deny-unknown-fields and carries routes only).
            drop_rows = {row["board_target"]: row for row in document["targets"]}
            self.assertEqual(drop_rows["am1-s9"]["install_mode"], "first_install_only")
            self.assertEqual(drop_rows["am2-s19j"]["install_mode"], "target_sysupgrade")
            self.assertEqual(by_board["am3-bb-s19jpro"]["artifact_kind"], "sd-payload-tar")
            self.assertEqual(by_board["am3-bb-s19jpro"]["install_route"], "operator_staged")
            self.assertEqual(by_board["am3-s21xp"]["install_route"], "first_install_and_self_update")
            with self.assertRaises(FileExistsError):
                emitter.emit(manifest, output, key, pubkey, "0.9.0")

    def test_unsigned_or_modified_drop_never_creates_feed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            _, _, manifest, key, pubkey = fixture(directory)
            manifest.write_bytes(manifest.read_bytes() + b" ")
            output = directory / "beta.json"
            with self.assertRaises(emitter.feed.FeedError):
                emitter.emit(manifest, output, key, pubkey, "0.9.0")
            self.assertFalse(output.exists())

    def test_signed_incomplete_foreign_or_missing_primary_never_creates_feed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            original, save, manifest, key, pubkey = fixture(directory)
            changes = [
                lambda value: value.update(complete_selected_beta=False),
                lambda value: value["targets"].pop(),
                lambda value: value["targets"][0].update(board_target="am2-s19"),
                lambda value: value["targets"][0].update(release_channel="unsupported"),
                lambda value: value["targets"][0]["files"].pop(0),
                lambda value: value["targets"][0]["files"][0].update(url="http://example.invalid/unsigned.tar"),
            ]
            for change in changes:
                value = json.loads(json.dumps(original))
                change(value)
                save(value)
                output = directory / "beta.json"
                with self.assertRaises(ValueError):
                    emitter.emit(manifest, output, key, pubkey, "0.9.0")
                self.assertFalse(output.exists())

    def test_explicit_minimum_version_must_be_valid_and_not_newer_than_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            document, *_ = fixture(Path(temporary))
            for value in ("", "0", "v0.9.0", "1.2.4"):
                with self.assertRaises(ValueError):
                    emitter.payload_from_drop(document, value)


if __name__ == "__main__":
    if sys.argv[1:] == ["--schema-fixture"]:
        # Used by the Rust schema integration test: actual production emitter
        # and signer, with the same public throwaway fixture key as the schema.
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            _, _, manifest, key, pubkey = fixture(directory)
            output = directory / "beta.json"
            with contextlib.redirect_stdout(io.StringIO()):
                emitter.emit(manifest, output, key, pubkey, "0.9.0")
            sys.stdout.buffer.write(output.read_bytes())
    else:
        unittest.main()


class FeedOneWayRouteLawTests(unittest.TestCase):
    """A3a negatives: the one-way map is enforced at emit time."""

    def _emit_with_mutation(self, mutate):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            document, save, manifest, private, public = fixture(directory)
            mutate(document)
            save(document)
            out = directory / "beta.json"
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    emitter.emit(manifest, out, private, public, "1.0.0")
                except (ValueError, OSError) as error:
                    return None, str(error)
            return out.read_bytes(), None

    def test_denial_artifact_with_self_update_route_refuses(self):
        def mutate(document):
            row = next(r for r in document["targets"] if r["board_target"] == "am1-s9")
            row["install_mode"] = "first_install_only"
            row["install_route"] = "first_install_and_self_update"
        _, error = self._emit_with_mutation(mutate)
        self.assertIsNone(_)
        self.assertIn("one-way map", error)

    def test_unknown_packaged_mode_refuses(self):
        def mutate(document):
            row = next(r for r in document["targets"] if r["board_target"] == "am2-s19j")
            row["install_mode"] = "teleport"
        _, error = self._emit_with_mutation(mutate)
        self.assertIsNone(_)
        self.assertIn("outside the typed contract", error)

    def test_capable_artifact_route_drift_refuses(self):
        def mutate(document):
            row = next(r for r in document["targets"] if r["board_target"] == "am2-s19j")
            row["install_route"] = "operator_staged"  # mode says capable; route drifted
        _, error = self._emit_with_mutation(mutate)
        self.assertIsNone(_)
        self.assertIn("exact producer route", error)
