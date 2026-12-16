#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Inventory public certificate/key/content links in offline TF-A FIP bytes.

Internal signatures are observations, never manufacturer or device authority.
Support open-source mining development: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import cryptography
from boot_entry import digest, inspect_fip, pinned
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

# Exact DER DigestInfo: SHA-256 AlgorithmIdentifier with NULL, 32-byte digest.
# Other encodings/algorithms remain uninterpreted extension bytes.
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")
MAX_CERTIFICATE = 128 * 1024
MAX_PUBLIC_KEY = 8192
MAX_EXTENSIONS = 64


def spki(key) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def inventory(raw: bytes) -> dict:
    """Join exact spans and public-key signatures without building a trust path."""
    fip = inspect_fip(raw)
    certificates, objects, keys = [], {}, {}

    def add_key(encoded: bytes, source: dict) -> str | None:
        if not 1 <= len(encoded) <= MAX_PUBLIC_KEY:
            return None
        try:
            key = serialization.load_der_public_key(encoded)
            if spki(key) != encoded:
                return None
        except (ValueError, UnsupportedAlgorithm):
            return None
        identity = digest(encoded)
        if identity not in keys:
            keys[identity] = {"key": key, "sources": [], "spki_bytes": len(encoded)}
        keys[identity]["sources"].append(source)
        return identity

    for ordinal, entry in enumerate(fip["entries"]):
        payload = raw[entry["offset"] : entry["offset"] + entry["bytes"]]
        if not payload.startswith(b"\x30"):
            continue
        observation = {
            "ordinal": ordinal,
            "entry": entry,
            "certificate_parsed": False,
        }
        certificates.append(observation)
        if len(payload) > MAX_CERTIFICATE:
            observation["parse_error"] = "certificate candidate exceeds 128 KiB"
            continue
        try:
            cert = x509.load_der_x509_certificate(payload)
            if cert.public_bytes(serialization.Encoding.DER) != payload:
                raise ValueError("certificate DER does not cover the exact entry")
            extensions = list(cert.extensions)
            if len(extensions) > MAX_EXTENSIONS:
                raise ValueError("certificate extension count exceeds bound")
            public_key = add_key(spki(cert.public_key()), {"certificate": ordinal})
            if public_key is None:
                raise ValueError("unsupported or oversized subject public key")
            extension_rows = []
            for extension in extensions:
                row = {
                    "oid": extension.oid.dotted_string,
                    "critical": extension.critical,
                    "type": type(extension.value).__name__,
                }
                if isinstance(extension.value, x509.UnrecognizedExtension):
                    value = extension.value.value
                    row.update(bytes=len(value), sha256=digest(value))
                    if len(value) == len(SHA256_DIGEST_INFO) + 32 and value.startswith(
                        SHA256_DIGEST_INFO
                    ):
                        expected = value[len(SHA256_DIGEST_INFO) :].hex()
                        row.update(
                            format="exact-sha256-digest-info",
                            payload_sha256=expected,
                            matching_fip_entries=[
                                index
                                for index, item in enumerate(fip["entries"])
                                if item["sha256"] == expected
                            ],
                        )
                    elif value.startswith(b"\x30"):
                        embedded = add_key(
                            value, {"certificate": ordinal, "extension_oid": row["oid"]}
                        )
                        if embedded is not None:
                            row.update(
                                format="canonical-subject-public-key-info",
                                spki_sha256=embedded,
                            )
                extension_rows.append(row)
            observation.update(
                certificate_parsed=True,
                subject=cert.subject.rfc4514_string(),
                issuer=cert.issuer.rfc4514_string(),
                signature_algorithm_oid=cert.signature_algorithm_oid.dotted_string,
                subject_spki_sha256=public_key,
                extensions=extension_rows,
            )
            objects[ordinal] = cert
        except (
            ValueError,
            UnsupportedAlgorithm,
            x509.DuplicateExtension,
            x509.UnsupportedGeneralNameType,
            x509.InvalidVersion,
        ) as error:
            observation["parse_error"] = type(error).__name__ + ": " + str(error)

    for observation in certificates:
        cert = objects.get(observation["ordinal"])
        if cert is None:
            continue
        matching, unsupported = [], []
        try:
            parameters = cert.signature_algorithm_parameters
            algorithm = cert.signature_hash_algorithm
            if (
                not isinstance(parameters, (padding.PSS, padding.PKCS1v15))
                or algorithm is None
            ):
                raise UnsupportedAlgorithm(
                    "only observed RSA certificate signatures supported"
                )
            for identity, record in sorted(keys.items()):
                key = record["key"]
                if (
                    not isinstance(key, rsa.RSAPublicKey)
                    or not 512 <= key.key_size <= 8192
                ):
                    unsupported.append(identity)
                    continue
                try:
                    key.verify(
                        cert.signature,
                        cert.tbs_certificate_bytes,
                        parameters,
                        algorithm,
                    )
                except InvalidSignature:
                    continue
                matching.append(identity)
            observation.update(
                signature_matches_public_keys=matching,
                unsupported_candidate_keys=unsupported,
            )
        except (ValueError, UnsupportedAlgorithm) as error:
            observation["signature_error"] = type(error).__name__ + ": " + str(error)

    digests = [
        row
        for cert in certificates
        for row in cert.get("extensions", [])
        if row.get("format") == "exact-sha256-digest-info"
    ]
    return {
        "schema": "dcentos.fip-public-certificate-inventory/v1",
        "fip": fip,
        "cryptography_version": cryptography.__version__,
        "certificate_candidates": certificates,
        "public_keys": {
            identity: {"sources": record["sources"], "spki_bytes": record["spki_bytes"]}
            for identity, record in sorted(keys.items())
        },
        "observed_certificate_count": len(objects),
        "observed_payload_digest_count": len(digests),
        "all_observed_certificate_signatures_match": (
            all(
                cert.get("certificate_parsed")
                and cert.get("signature_matches_public_keys")
                for cert in certificates
            )
            if certificates
            else None
        ),
        "all_observed_payload_digests_match": (
            all(row["matching_fip_entries"] for row in digests) if digests else None
        ),
        "unknown_critical_extensions_interpreted_as_policy": False,
        "x509_trust_path_validated": False,
        "manufacturer_root_authenticated": False,
        "device_trust_anchor_observed": False,
        "installation_acceptance_established": False,
        "execution_observed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fip", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument(
        "--require-internal-links",
        action="store_true",
        help="Return 2 for absent/mismatched observed signatures or digest links; never grants trust.",
    )
    args = parser.parse_args()
    try:
        result = inventory(pinned(args.fip, args.sha256))
    except (ValueError, OSError, UnsupportedAlgorithm) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    if args.require_internal_links and not (
        result["all_observed_certificate_signatures_match"] is True
        and result["all_observed_payload_digests_match"] is True
    ):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
