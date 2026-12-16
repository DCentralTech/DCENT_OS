#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""The signed recovery-media index: emit/verify laws (E4 parity lane)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

import release_recovery_media as rrm  # noqa: E402


def fixture_keypair(directory: Path, name: str = "", seed: int = 23) -> tuple[Path, Path]:
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    private = directory / f"{name}private.pem"
    public = directory / f"{name}public.pem"
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private, public


class EmitVerifyRoundtrip(unittest.TestCase):
    def test_emit_then_verify(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            envelope = rrm.emit(out, key, pubkey)
            self.assertEqual(envelope["profile"], rrm.ENVELOPE_PROFILE)
            index = out / rrm.INDEX_NAME
            self.assertTrue(index.exists())
            summary = rrm.verify(index, pubkey)
            self.assertGreaterEqual(summary["staged_rails"], 18)

    def test_emit_is_exclusive_create(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            rrm.emit(out, key, pubkey)
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.emit(out, key, pubkey)

    def test_verify_refuses_wrong_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root, name="signer-")
            _, other_pubkey = fixture_keypair(root, name="other-", seed=41)
            out = root / "publish"
            out.mkdir()
            rrm.emit(out, key, pubkey)
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.verify(out / rrm.INDEX_NAME, other_pubkey)

    def test_verify_refuses_tampered_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            rrm.emit(out, key, pubkey)
            index = out / rrm.INDEX_NAME
            envelope = json.loads(index.read_bytes())
            document = json.loads(envelope["payload"])
            refused = next(
                e for e in document["rails"] if e["posture"] == "staged"
            )
            refused["posture"] = "operator_composed"
            envelope["payload"] = json.dumps(document)
            index.write_bytes(
                (json.dumps(envelope) + "\n").encode()
            )
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.verify(index, pubkey)

    def test_emit_refuses_on_producer_drift(self) -> None:
        original = rrm.producer_rows

        def drifted() -> list[dict]:
            rows = original()
            return [
                r for r in rows
                if not (r["board_target"] == "am1-s9i"
                        and r["artifact_kind"] == "native-sd-image")
            ]

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            rrm.producer_rows = drifted
            try:
                with self.assertRaises(rrm.RecoveryMediaCatalogError):
                    rrm.build_document()
            finally:
                rrm.producer_rows = original

    def test_verify_refuses_noncanonical_payload(self) -> None:
        """A signature over re-serialized bytes is not a signature over the document."""
        import argparse

        import sign_release_artifact

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            document = rrm.recovery_media_index()
            # Same document, non-canonical serialization (indented).
            payload = (json.dumps(document, indent=2) + "\n").encode()
            with tempfile.TemporaryDirectory(dir=out) as staging:
                source = Path(staging) / "index.json"
                signed = Path(staging) / "index.sig"
                source.write_bytes(payload)
                sign_release_artifact.sign_artifact(argparse.Namespace(
                    artifact=str(source), output_sig=str(signed),
                    key=str(key), pubkey=str(pubkey),
                ))
                envelope = {
                    "profile": rrm.ENVELOPE_PROFILE,
                    "payload": payload.decode("utf-8"),
                    "signature": signed.read_bytes().hex(),
                }
            index = out / rrm.INDEX_NAME
            index.write_bytes(
                (json.dumps(envelope, sort_keys=True) + "\n").encode()
            )
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.verify(index, pubkey)


class Projections(unittest.TestCase):
    def test_producer_rows_cover_the_media_kinds(self) -> None:
        rows = rrm.producer_rows()
        kinds = {r["artifact_kind"] for r in rows}
        self.assertIn("native-sd-image", kinds)
        self.assertIn("sd-payload-tar", kinds)


if __name__ == "__main__":
    unittest.main()


class SourceCommitBinding(unittest.TestCase):
    """ADV-S17 M1/M2: the signature binds to the emitting checkout, and the
    signed summary must recompute from the rails it summarizes."""

    def test_emit_carries_source_commit_and_verify_accepts(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            rrm.emit(out, key, pubkey)
            envelope = json.loads((out / rrm.INDEX_NAME).read_bytes())
            document = json.loads(envelope["payload"])
            self.assertIn("source_commit", document)
            self.assertRegex(document["source_commit"], r"^[0-9a-f]{40}$")
            rrm.verify(out / rrm.INDEX_NAME, pubkey)

    def test_emit_refuses_wrong_expected_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.emit(out, key, pubkey, expect_commit="0" * 40)

    def test_verify_refuses_drifted_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, pubkey = fixture_keypair(root)
            out = root / "publish"
            out.mkdir()
            rrm.emit(out, key, pubkey)
            # Tamper the summary INSIDE a re-signed envelope: the signature
            # verifies, but the catalog law must still refuse the drift.
            import argparse

            import sign_release_artifact
            envelope = json.loads((out / rrm.INDEX_NAME).read_bytes())
            document = json.loads(envelope["payload"])
            document["summary"]["staged_rails"] += 1
            payload = rrm.canonical_index_bytes(document)
            with tempfile.TemporaryDirectory(dir=out) as staging:
                source = Path(staging) / "index.json"
                signed = Path(staging) / "index.sig"
                source.write_bytes(payload)
                sign_release_artifact.sign_artifact(argparse.Namespace(
                    artifact=str(source), output_sig=str(signed),
                    key=str(key), pubkey=str(pubkey),
                ))
                forged = {
                    "profile": rrm.ENVELOPE_PROFILE,
                    "payload": payload.decode("utf-8"),
                    "signature": signed.read_bytes().hex(),
                }
            (out / "index-forged.json").write_bytes(
                (json.dumps(forged, sort_keys=True) + "\n").encode()
            )
            with self.assertRaises(rrm.RecoveryMediaCatalogError):
                rrm.verify(out / "index-forged.json", pubkey)
