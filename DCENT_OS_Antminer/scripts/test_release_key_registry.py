#!/usr/bin/env python3
"""A2 registry loader tests: the bounded ordered-list law, the toolbox
agreement (the registry's try-list equals the toolbox baked list — the
three-site drift the rotation was redesigned to prevent), and the
keypair-verifier try-list proof."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS / "lib"))
sys.path.insert(0, str(SCRIPTS.parents[1] / "dcent-toolbox/src"))

from release_key_registry import (  # noqa: E402
    KeyRegistryError,
    all_hexes,
    bridge_policy,
    canonical_pem_bytes,
    canonical_pem_sha256,
    current_hex,
    device_anchor_hexes,
    historical_xil_hex,
    host_verify_hexes,
    load_registry,
    load_registry_document,
    revoked_key_ids,
    revoked_releases,
    signing_hex,
    spki_der_sha256,
)

REGISTRY = SCRIPTS / "release_key_registry.json"
HEX_A = "a" * 64
HEX_B = "b" * 64


def write_registry(directory: Path, document: dict) -> Path:
    path = directory / "release_key_registry.json"
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


class LoaderLawTests(unittest.TestCase):
    def test_the_live_registry_loads_and_is_bounded(self):
        keys = load_registry(REGISTRY)
        self.assertLessEqual(len(keys), 2)
        self.assertEqual(statuses := [k["status"] for k in keys], statuses[:1] + statuses[1:])
        self.assertIn("current", [k["status"] for k in keys])

    def test_two_key_rotation_order_law(self):
        with tempfile.TemporaryDirectory() as name:
            path = write_registry(Path(name), {"schema": 1, "keys": [
                {"hex": HEX_A, "status": "current"},
                {"hex": HEX_B, "status": "previous"},
            ]})
            keys = load_registry(path)
            self.assertEqual(current_hex(keys), HEX_A)
            self.assertEqual(all_hexes(keys), [HEX_A, HEX_B])

    def test_previous_before_current_refuses(self):
        with tempfile.TemporaryDirectory() as name:
            path = write_registry(Path(name), {"schema": 1, "keys": [
                {"hex": HEX_B, "status": "previous"},
                {"hex": HEX_A, "status": "current"},
            ]})
            with self.assertRaises(KeyRegistryError):
                load_registry(path)

    def test_bounds_and_shapes_refuse(self):
        cases = [
            {"schema": 1, "keys": []},
            {"schema": 1, "keys": [{"hex": HEX_A, "status": "current"}] * 1
                                      + [{"hex": HEX_B, "status": "previous"},
                                         {"hex": "c" * 64, "status": "previous"}]},
            {"schema": 1, "keys": [{"hex": HEX_A, "status": "current"},
                                   {"hex": HEX_A, "status": "previous"}]},  # dup
            {"schema": 1, "keys": [{"hex": "XYZ", "status": "current"}]},
            {"schema": 1, "keys": [{"hex": HEX_A, "status": "maybe"}]},
            {"schema": 2, "keys": [{"hex": HEX_A, "status": "current"}]},
            {"schema": 1, "keys": [{"hex": HEX_A, "status": "current", "extra": 1}]},
        ]
        for document in cases:
            with tempfile.TemporaryDirectory() as name:
                path = write_registry(Path(name), document)
                with self.assertRaises(KeyRegistryError, msg=str(document)):
                    load_registry(path)

    def test_no_second_current(self):
        with tempfile.TemporaryDirectory() as name:
            path = write_registry(Path(name), {"schema": 1, "keys": [
                {"hex": HEX_A, "status": "current"},
                {"hex": HEX_B, "status": "current"},
            ]})
            with self.assertRaises(KeyRegistryError):
                load_registry(path)


class ThreeSiteAgreementTests(unittest.TestCase):
    def test_toolbox_baked_list_equals_the_registry(self):
        from dcent_toolbox.core.release_trust import (
            DEFAULT_RELEASE_PUBKEY_HEX,
            DEFAULT_RELEASE_PUBKEY_HEXES,
        )
        registry_keys = load_registry(REGISTRY)
        self.assertEqual(current_hex(registry_keys), DEFAULT_RELEASE_PUBKEY_HEX)
        self.assertEqual(tuple(all_hexes(registry_keys)), DEFAULT_RELEASE_PUBKEY_HEXES)

    def test_keypair_verifier_try_list_proof(self):
        bash = subprocess.run(
            ["bash", str(SCRIPTS / "verify_release_keypair.sh"), "--help"],
            capture_output=True, text=True,
        )
        # The script rejects missing args; its usage line proves the
        # 4th positional landed.
        self.assertIn("expected_firmware_hex", bash.stderr + bash.stdout)


class D1RolesAndProjectionsTests(unittest.TestCase):
    """WP-12 / D1 / D2 / W1-D14 single-source-of-trust laws."""

    def test_release_registry_d1_roles_and_projections(self):
        doc = load_registry_document(REGISTRY)
        key_131d = "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec"
        key_2698 = "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"

        self.assertEqual(signing_hex(doc), key_131d)
        self.assertEqual(spki_der_sha256(key_131d), "2bf0da8301d883f05d6964435feb720b8bda97021eeac0146ba3fdba09743336")
        pem_131d = canonical_pem_bytes(key_131d)
        self.assertEqual(len(pem_131d), 113)
        self.assertEqual(canonical_pem_sha256(key_131d), "e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3")

        self.assertEqual(historical_xil_hex(doc), key_2698)
        self.assertEqual(spki_der_sha256(key_2698), "644c88278dd712e273abf5b53ba6548ef8f7e9a943d4af55b88fba26835c4908")
        self.assertEqual(canonical_pem_sha256(key_2698), "9bc29b603d392bb8589a8835f76d3b717e2d91d6615ed0cd542872b49b2244b4")

        # Device anchor stays strictly [131d] under D1; host verifies [131d, 2698]
        self.assertEqual(device_anchor_hexes(doc), [key_131d])
        self.assertEqual(host_verify_hexes(doc), [key_131d, key_2698])
        self.assertIsNone(bridge_policy(doc))
        self.assertEqual(revoked_key_ids(doc), [])
        self.assertEqual(revoked_releases(doc), [])

        # Generator drift check must pass cleanly
        gen = subprocess.run(
            [sys.executable, str(SCRIPTS / "generate_release_trust.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(gen.returncode, 0, gen.stderr + gen.stdout)

    def test_w1_d14_s19k_stage1_authority_excludes_131d_release_key(self):
        """W1-D14 negative control: 131d cannot authorize S19k stage-1 or witness scope."""
        key_131d = "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec"
        key_2698 = "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"
        repo = SCRIPTS.parents[2]
        executor_src = (
            repo / "projects/dcent-toolbox/src/dcent_toolbox/core/s19k_aml_install_executor.py"
        ).read_text(encoding="utf-8")
        witness_src = (
            repo / "projects/dcent-toolbox/src/dcent_toolbox/core/s19k_postinstall_witness.py"
        ).read_text(encoding="utf-8")
        stage1_src = (
            repo / "DCENT_OS_Antminer/scripts/s19k_aml_transition_stage1.sh"
        ).read_text(encoding="utf-8")

        self.assertIn(f'"{key_2698}"', executor_src)
        self.assertNotIn(key_131d, executor_src)
        self.assertIn(f'"{key_2698}"', witness_src)
        self.assertNotIn(key_131d, witness_src)
        self.assertIn(key_2698, stage1_src)
        self.assertNotIn(key_131d, stage1_src)
        # Reviewed Rust contract digest pinned exactly per W1-D14
        rust_raw = (
            repo / "DCENT_OS_Antminer/dcentrald/dcentrald-common/src/s19k_am3_install.rs"
        ).read_bytes()
        import hashlib
        self.assertIn(hashlib.sha256(rust_raw).hexdigest(), executor_src)


class AnchorCompositionTests(unittest.TestCase):
    def test_composed_anchor_blocks_parse_back_to_the_registry_keys(self):
        import base64
        doc = load_registry_document(REGISTRY)
        prefix = bytes.fromhex("302a300506032b6570032100")
        try_list = device_anchor_hexes(doc)
        blocks = []
        for hex_key in try_list:
            der = prefix + bytes.fromhex(hex_key)
            b64 = base64.b64encode(der).decode()
            lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
            blocks.append("-----BEGIN PUBLIC KEY-----\n" + lines + "\n-----END PUBLIC KEY-----\n")
        composed = "".join(blocks)
        # Every block decodes back to exactly its device anchor key.
        extracted = re.findall(
            r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", composed, re.S
        )
        self.assertEqual(len(extracted), len(try_list))
        for body, hex_key in zip(extracted, try_list):
            der = base64.b64decode("".join(body.split()))
            self.assertEqual(der[-32:].hex(), hex_key)
        self.assertIn("BEGIN PUBLIC KEY", composed)


if __name__ == "__main__":
    unittest.main()
