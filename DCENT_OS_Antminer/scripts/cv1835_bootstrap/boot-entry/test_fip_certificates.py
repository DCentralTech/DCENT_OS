#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Host-only corruption controls; generated test keys never leave memory."""

import datetime
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import fip_certificates as inventory
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier


def package(payloads):
    start = 16 + 40 * (len(payloads) + 1)
    table, data = [], b""
    for ordinal, payload in enumerate(payloads):
        table.append(
            struct.pack(
                "<16sQQQ",
                (ordinal + 1).to_bytes(16, "little"),
                start + len(data),
                len(payload),
                0,
            )
        )
        data += payload
    table.append(struct.pack("<16sQQQ", bytes(16), start + len(data), 0, 0))
    return struct.pack("<IIQ", 0xAA640001, 0x12345678, 0) + b"".join(table) + data


def certificate(public, signer, extensions):
    now = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test subject")])
        )
        .issuer_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "untrusted label")])
        )
        .public_key(public)
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    for oid, value in extensions:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(oid), value), critical=True
        )
    kwargs = (
        {"rsa_padding": padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)}
        if isinstance(signer, rsa.RSAPrivateKey)
        else {}
    )
    return builder.sign(signer, hashes.SHA256(), **kwargs).public_bytes(
        serialization.Encoding.DER
    )


class CertificateInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.content_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.payload = b"opaque boot-stage bytes; no target instructions run" * 7
        cls.key_cert = certificate(
            cls.root_key.public_key(),
            cls.root_key,
            [
                (
                    "1.3.6.1.4.1.4128.2100.302",
                    inventory.spki(cls.content_key.public_key()),
                )
            ],
        )
        cls.digest_value = inventory.SHA256_DIGEST_INFO + bytes.fromhex(
            inventory.digest(cls.payload)
        )
        # Different subject key forces verification through the embedded key.
        cls.content_cert = certificate(
            cls.root_key.public_key(),
            cls.content_key,
            [("1.3.6.1.4.1.4128.2100.201", cls.digest_value)],
        )

    def normal(self):
        return package([self.payload, self.key_cert, self.content_cert])

    def test_exact_span_and_embedded_key_signature_without_trust(self):
        result = inventory.inventory(self.normal())
        self.assertEqual(result["observed_certificate_count"], 2)
        self.assertEqual(result["observed_payload_digest_count"], 1)
        self.assertIs(result["all_observed_certificate_signatures_match"], True)
        self.assertIs(result["all_observed_payload_digests_match"], True)
        content = result["certificate_candidates"][1]
        self.assertNotIn(
            content["subject_spki_sha256"], content["signature_matches_public_keys"]
        )
        self.assertEqual(content["extensions"][0]["matching_fip_entries"], [0])
        for field in [
            "x509_trust_path_validated",
            "manufacturer_root_authenticated",
            "device_trust_anchor_observed",
            "installation_acceptance_established",
        ]:
            self.assertIs(result[field], False)

    def test_payload_corruption_does_not_forge_signature_failure(self):
        bad = bytes([self.payload[0] ^ 1]) + self.payload[1:]
        result = inventory.inventory(package([bad, self.key_cert, self.content_cert]))
        self.assertIs(result["all_observed_certificate_signatures_match"], True)
        self.assertIs(result["all_observed_payload_digests_match"], False)

    def test_signature_corruption_does_not_forge_payload_failure(self):
        bad = self.content_cert[:-1] + bytes([self.content_cert[-1] ^ 1])
        result = inventory.inventory(package([self.payload, self.key_cert, bad]))
        self.assertEqual(result["observed_certificate_count"], 2)
        self.assertIs(result["all_observed_certificate_signatures_match"], False)
        self.assertIs(result["all_observed_payload_digests_match"], True)

    def test_trailing_certificate_bytes_are_not_ignored(self):
        result = inventory.inventory(
            package([self.payload, self.key_cert, self.content_cert + b"x"])
        )
        self.assertFalse(result["certificate_candidates"][1]["certificate_parsed"])
        self.assertIs(result["all_observed_certificate_signatures_match"], False)

    def test_unknown_critical_extension_keeps_bytes_uninterpreted(self):
        extra = certificate(
            self.root_key.public_key(),
            self.root_key,
            [("1.2.3.4.5.6", b"unknown policy")],
        )
        result = inventory.inventory(package([extra]))
        row = result["certificate_candidates"][0]["extensions"][0]
        self.assertEqual(row["sha256"], inventory.digest(b"unknown policy"))
        self.assertNotIn("format", row)
        self.assertFalse(result["unknown_critical_extensions_interpreted_as_policy"])

    def test_digest_info_must_match_exact_whole_encoding(self):
        for value in [
            self.digest_value + b"x",
            self.digest_value[:-1],
            b"x" + self.digest_value[1:],
        ]:
            with self.subTest(value=value[:4]):
                cert = certificate(
                    self.root_key.public_key(), self.root_key, [("1.2.3.4.5", value)]
                )
                result = inventory.inventory(package([self.payload, cert]))
                self.assertEqual(result["observed_payload_digest_count"], 0)
                self.assertIsNone(result["all_observed_payload_digests_match"])

    def test_no_certificate_is_not_vacuous_success(self):
        result = inventory.inventory(package([self.payload]))
        self.assertIsNone(result["all_observed_certificate_signatures_match"])
        self.assertIsNone(result["all_observed_payload_digests_match"])

    def test_non_rsa_signature_is_explicitly_unsupported(self):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = certificate(key.public_key(), key, [])
        result = inventory.inventory(package([cert]))
        self.assertIn("signature_error", result["certificate_candidates"][0])
        self.assertIs(result["all_observed_certificate_signatures_match"], False)

    def test_oversized_candidate_is_bounded_without_parsing(self):
        result = inventory.inventory(
            package([b"\x30" + bytes(inventory.MAX_CERTIFICATE)])
        )
        self.assertEqual(result["observed_certificate_count"], 0)
        self.assertIn("exceeds", result["certificate_candidates"][0]["parse_error"])

    def test_cli_requires_pin_and_keeps_source_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.fip"
            raw = self.normal()
            path.write_bytes(raw)
            command = [
                sys.executable,
                str(Path(inventory.__file__)),
                "--fip",
                str(path),
                "--sha256",
            ]
            bad = subprocess.run(
                command + ["0" * 64], capture_output=True, timeout=30, check=False
            )
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(bad.stdout, b"")
            good = subprocess.run(
                command + [inventory.digest(raw), "--require-internal-links"],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertFalse(json.loads(good.stdout)["manufacturer_root_authenticated"])
            self.assertEqual(path.read_bytes(), raw)

    def test_cli_reports_corruption_without_installation_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.fip"
            raw = package([self.payload + b"bad", self.key_cert, self.content_cert])
            path.write_bytes(raw)
            result = subprocess.run(
                [
                    sys.executable,
                    str(Path(inventory.__file__)),
                    "--fip",
                    str(path),
                    "--sha256",
                    inventory.digest(raw),
                    "--require-internal-links",
                ],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIs(
                json.loads(result.stdout)["all_observed_payload_digests_match"], False
            )
            self.assertFalse(
                json.loads(result.stdout)["installation_acceptance_established"]
            )


if __name__ == "__main__":
    unittest.main()
