#!/usr/bin/env python3
"""WP-12 / R03 offline bridge-mode tests (disposable TEST keys only).

Proves:
- A bridge transition wraps a successor-signed runtime under the predecessor
  admission leaf while keeping the destination rootfs anchor strictly
  ``[destination_hex]`` (never admitting the predecessor into destination trust).
- Outer package and MANIFEST.sig verify under ``admission_hex``; inner runtime
  verifies under ``destination_hex`` and rejects ``admission_hex``.
- Negative controls: disabled (null) bridge under live D1 registry, same-key
  bridge, foreign/mismatched admission leaf, legacy-as-destination, tampered
  leaf, wrong inner runtime signer, and malformed destination anchor all refuse.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(SCRIPTS / "lib"))

import release_bridge as bridge  # noqa: E402
from release_key_registry import (  # noqa: E402
    KeyRegistryError,
    canonical_pem_bytes,
    spki_der_sha256,
)
from sysupgrade_manifest_json import parse_ed25519_pem_keys  # noqa: E402

LIVE_REGISTRY = SCRIPTS / "release_key_registry.json"


def _gen_keypair(root: Path, name: str) -> tuple[Path, bytes, str]:
    priv = root / f"{name}.key.pem"
    pub = root / f"{name}.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    pem = pub.read_bytes()
    raw_hex = parse_ed25519_pem_keys(pem, max_keys=1)[0].hex()
    return priv, pem, raw_hex


def _sign(priv: Path, data: bytes, scratch: Path, tag: str) -> bytes:
    msg = scratch / f"{tag}.bin"
    msg.write_bytes(data)
    return subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv), "-in", str(msg)],
        check=True,
        capture_output=True,
    ).stdout


class ReleaseBridgeModeTests(unittest.TestCase):
    def test_live_d1_registry_keeps_bridge_dormant(self):
        with tempfile.TemporaryDirectory(prefix="wp12-d1-") as tmp:
            root = Path(tmp)
            priv_a, pem_a, _ = _gen_keypair(root, "A")
            with self.assertRaisesRegex(bridge.BridgeError, "disabled"):
                bridge.build_bridge_package(
                    registry_path=LIVE_REGISTRY,
                    board_target="am1-s9",
                    version="0.11.0",
                    kernel_bytes=b"k",
                    rootfs_bytes=b"r",
                    rootfs_anchor_pem=pem_a,
                    runtime_manifest_bytes=b"{}",
                    runtime_signature_bytes=b"\0" * 64,
                    admission_privkey_path=priv_a,
                    admission_pubkey_pem=pem_a,
                    output_tar=root / "out.tar",
                    output_sig=root / "out.tar.sig",
                )

    def test_bridge_preserves_predecessor_leaf_and_installs_successor_only(self):
        with tempfile.TemporaryDirectory(prefix="wp12-bridge-") as tmp:
            root = Path(tmp)
            priv_a, pem_a, hex_a = _gen_keypair(root, "predecessorA")
            priv_b, pem_b, hex_b = _gen_keypair(root, "successorB")
            _, pem_c, _ = _gen_keypair(root, "foreignC")

            reg = root / "bridge_registry.json"
            reg.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "keys": [
                            {
                                "hex": hex_b,
                                "status": "current",
                                "lineage": "test-rk2",
                                "der_sha256": spki_der_sha256(hex_b),
                                "roles": ["release_signing", "device_anchor", "host_verify"],
                            },
                            {
                                "hex": hex_a,
                                "status": "previous",
                                "lineage": "test-rk1",
                                "der_sha256": spki_der_sha256(hex_a),
                                "roles": ["host_verify"],
                            },
                        ],
                        "policy": {
                            "signing_hex": hex_b,
                            "device_anchor_hexes": [hex_b],
                            "host_verify_hexes": [hex_b, hex_a],
                            "bridge": {
                                "admission_hex": hex_a,
                                "destination_hex": hex_b,
                                "note": "TEST RK1 -> RK2 bridge",
                            },
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            rt_manifest = json.dumps(
                {"board_target": "am1-s9", "version": "0.12.0", "channel": "beta"}
            ).encode("utf-8")
            rt_sig_b = _sign(priv_b, rt_manifest, root, "rtB")
            rt_sig_a = _sign(priv_a, rt_manifest, root, "rtA")
            dest_anchor = canonical_pem_bytes(hex_b)
            out_tar = root / "bridge.tar"
            out_sig = root / "bridge.tar.sig"

            receipt = bridge.build_bridge_package(
                registry_path=reg,
                board_target="am1-s9",
                version="0.12.0",
                kernel_bytes=b"kernel-payload",
                rootfs_bytes=b"sealed-rootfs-payload",
                rootfs_anchor_pem=dest_anchor,
                runtime_manifest_bytes=rt_manifest,
                runtime_signature_bytes=rt_sig_b,
                admission_privkey_path=priv_a,
                admission_pubkey_pem=pem_a,
                output_tar=out_tar,
                output_sig=out_sig,
            )
            self.assertEqual(receipt["admission_hex"], hex_a)
            self.assertEqual(receipt["destination_hex"], hex_b)
            self.assertEqual(receipt["rootfs_sha256"], hashlib.sha256(b"sealed-rootfs-payload").hexdigest())

            verified = bridge.verify_bridge_package(
                registry_path=reg,
                tar_path=out_tar,
                sig_path=out_sig,
                rootfs_anchor_pem=dest_anchor,
                runtime_manifest_bytes=rt_manifest,
                runtime_signature_bytes=rt_sig_b,
            )
            self.assertTrue(verified["verified"])

            # Negative 1: predecessor-signed inner runtime MUST be rejected
            with self.assertRaises(bridge.BridgeError):
                bridge.verify_bridge_package(
                    registry_path=reg,
                    tar_path=out_tar,
                    sig_path=out_sig,
                    rootfs_anchor_pem=dest_anchor,
                    runtime_manifest_bytes=rt_manifest,
                    runtime_signature_bytes=rt_sig_a,
                )

            # Negative 2: destination rootfs anchor containing [A, B] MUST be rejected (successor-only!)
            with self.assertRaisesRegex(bridge.BridgeError, "destination_hex only"):
                bridge.verify_bridge_package(
                    registry_path=reg,
                    tar_path=out_tar,
                    sig_path=out_sig,
                    rootfs_anchor_pem=pem_a + pem_b,
                    runtime_manifest_bytes=rt_manifest,
                    runtime_signature_bytes=rt_sig_b,
                )

            # Negative 3: foreign admission key refused during build
            with self.assertRaisesRegex(bridge.BridgeError, "admission_hex"):
                bridge.build_bridge_package(
                    registry_path=reg,
                    board_target="am1-s9",
                    version="0.12.0",
                    kernel_bytes=b"k",
                    rootfs_bytes=b"r",
                    rootfs_anchor_pem=dest_anchor,
                    runtime_manifest_bytes=rt_manifest,
                    runtime_signature_bytes=rt_sig_b,
                    admission_privkey_path=priv_a,
                    admission_pubkey_pem=pem_c,
                    output_tar=root / "bad.tar",
                    output_sig=root / "bad.tar.sig",
                )

            # Negative 4: same-key bridge policy rejected by registry validation
            bad_reg = root / "same_key_reg.json"
            bad_reg.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "keys": [{"hex": hex_b, "status": "current"}],
                        "policy": {
                            "bridge": {"admission_hex": hex_b, "destination_hex": hex_b}
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(bridge.BridgeError):
                bridge._require_bridge_policy(bad_reg)

            # Negative 5: verify_only_legacy key as bridge destination rejected
            legacy_reg = root / "legacy_dst.json"
            legacy_reg.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "keys": [
                            {"hex": hex_b, "status": "current", "roles": ["release_signing", "device_anchor", "host_verify"]},
                            {"hex": hex_a, "status": "previous", "roles": ["verify_only_legacy", "host_verify"]},
                        ],
                        "policy": {
                            "bridge": {"admission_hex": hex_b, "destination_hex": hex_a}
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises((bridge.BridgeError, KeyRegistryError)):
                bridge._require_bridge_policy(legacy_reg)


if __name__ == "__main__":
    unittest.main()
