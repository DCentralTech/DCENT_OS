#!/usr/bin/env python3
"""Actual compiled ELF/trusted-key/compile-observation join for releases."""
import json
import os
from pathlib import Path
import tempfile
import unittest

import release_build_identity as binding
import runtime_image_manifest as runtime
from test_runtime_image_manifest import fixture


def write_registry(path: Path, rows):
    path.write_text(json.dumps({"schema": 1, "keys": [
        {"hex": hex_value, "status": status} for hex_value, status in rows]}), encoding="utf-8")
    return path


@unittest.skipUnless(os.name == "posix", "real cross ELF fixture uses WSL Rust toolchain")
class BuildIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temporary.name)
        _, cls.pubkey, cls.binary = fixture(cls.base / "production")
        cls.key = runtime.public_key_bytes(cls.pubkey).hex()

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def observation(self, text=None):
        path = self.base / "compile-env.txt"
        path.write_text(text if text is not None else f"DCENT_OTA_PUBLIC_KEY_HEX={self.key}\n")
        return path

    def test_actual_compiled_key_version_and_observation_agree(self):
        binding.verify(self.binary, self.observation(), self.pubkey, "1.2.3")

    def test_missing_or_duplicate_compile_observation_refuses(self):
        for text in ("CARGO_BUILD_PROFILE=release\n", f"DCENT_OTA_PUBLIC_KEY_HEX={self.key}\n" * 2,
                     "DCENT_OTA_PUBLIC_KEY_HEX=" + "00" * 32 + "\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                binding.verify(self.binary, self.observation(text), self.pubkey, "1.2.3")

    def test_independently_trusted_key_disagrees_with_caller(self):
        self.assertEqual(binding.key_hex(self.pubkey, self.key), self.key)
        for text in ("", "ff" * 32, "not-hex"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                binding.key_hex(self.pubkey, text)

    def test_real_elf_version_mismatch_refuses(self):
        with self.assertRaisesRegex(ValueError, "actual daemon ELF"):
            binding.verify(self.binary, self.observation(), self.pubkey, "9.9.9")

    def test_different_trusted_key_refuses_even_with_matching_compile_text(self):
        key, pubkey = self.base / "different-key.pem", self.base / "different-public.pem"
        runtime.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        runtime.openssl("pkey", "-in", key, "-pubout", "-out", pubkey)
        text = "DCENT_OTA_PUBLIC_KEY_HEX=" + runtime.public_key_bytes(pubkey).hex() + "\n"
        with self.assertRaisesRegex(ValueError, "actual daemon ELF"):
            binding.verify(self.binary, self.observation(text), pubkey, "1.2.3")


@unittest.skipUnless(os.name == "posix", "real cross ELF fixture uses WSL Rust toolchain")
class RotationRegistryTests(unittest.TestCase):
    """S22-1: the registry-driven try-list forge/verify across the producer chain."""

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temporary.name)
        # One shared CURRENT keypair pre-seeded into both fixture dirs so the
        # single-key ELF and the rotation ELF carry the same current key.
        shared = cls.base / "shared"
        shared.mkdir()
        cls.current_key, cls.current_pub = shared / "test-key.pem", shared / "test-pub.pem"
        runtime.openssl("genpkey", "-algorithm", "ED25519", "-out", cls.current_key)
        runtime.openssl("pkey", "-in", cls.current_key, "-pubout", "-out", cls.current_pub)
        cls.current = runtime.public_key_bytes(cls.current_pub).hex()
        cls.previous_key, cls.previous_pub = shared / "previous-key.pem", shared / "previous-pub.pem"
        runtime.openssl("genpkey", "-algorithm", "ED25519", "-out", cls.previous_key)
        runtime.openssl("pkey", "-in", cls.previous_key, "-pubout", "-out", cls.previous_pub)
        cls.previous = runtime.public_key_bytes(cls.previous_pub).hex()
        single_dir, rotation_dir = cls.base / "single", cls.base / "rotation"
        for path in (cls.current_key, cls.current_pub):
            for directory in (single_dir, rotation_dir):
                directory.mkdir(parents=True, exist_ok=True)
                (directory / path.name).write_bytes(path.read_bytes())
        _, _, cls.single_binary = fixture(single_dir)
        _, _, cls.rotation_binary = fixture(rotation_dir, previous_hex=cls.previous)
        cls.registry_one = write_registry(cls.base / "registry-one.json", [(cls.current, "current")])
        cls.registry_two = write_registry(cls.base / "registry-two.json",
                                          [(cls.current, "current"), (cls.previous, "previous")])
        cls.try_list = cls.current + "," + cls.previous

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def observation(self, pin):
        path = self.base / "rotation-compile-env.txt"
        path.write_text(f"DCENT_OTA_PUBLIC_KEY_HEX={pin}\n", encoding="utf-8")
        return path

    def test_registry_forges_the_ordered_try_list(self):
        self.assertEqual(binding.registry_pin(self.current_pub, self.registry_two), self.try_list)
        self.assertEqual(binding.registry_pin(self.current_pub, self.registry_one), self.current)
        self.assertEqual(binding.registry_pin(self.current_pub, self.registry_two, self.try_list), self.try_list)

    def test_registry_forge_refuses_drift(self):
        # Not the registry's current key; unordered expectation; collapsed or
        # reordered expectation; unordered/malformed/over-bound registries.
        cases = [
            (self.previous_pub, self.registry_two, None),
            (self.current_pub, self.registry_two, self.current),
            (self.current_pub, self.registry_two, self.previous + "," + self.current),
            (self.current_pub, write_registry(self.base / "registry-unordered.json",
                                              [(self.previous, "previous"), (self.current, "current")]), None),
            (self.current_pub, write_registry(self.base / "registry-three.json",
                                              [(self.current, "current"), (self.previous, "previous"),
                                               ("11" * 32, "previous")]), None),
            (self.current_pub, write_registry(self.base / "registry-dup.json",
                                              [(self.current, "current"), (self.current, "previous")]), None),
        ]
        for pubkey, registry, expected in cases:
            with self.subTest(registry=registry.name), self.assertRaises(ValueError):
                binding.registry_pin(pubkey, registry, expected)

    def test_rotation_release_verifies_against_the_two_key_registry(self):
        binding.verify(self.rotation_binary, self.observation(self.try_list),
                       self.current_pub, "1.2.3", self.registry_two)
        binding.verify(self.single_binary, self.observation(self.current),
                       self.current_pub, "1.2.3", self.registry_one)
        # The historical single-key contract still holds for a single-key ELF.
        binding.verify(self.single_binary, self.observation(self.current), self.current_pub, "1.2.3")

    def test_observation_pin_drift_refuses(self):
        for pin in (self.current, self.previous, self.previous + "," + self.current,
                    self.current + "," + self.previous + "," + self.current,
                    self.try_list + ","):
            with self.subTest(pin=pin), self.assertRaisesRegex(ValueError, "compile observation"):
                binding.verify(self.rotation_binary, self.observation(pin),
                               self.current_pub, "1.2.3", self.registry_two)

    def test_pin_shape_disagreement_refuses(self):
        # A rotation-built ELF must never pass a single-key expectation, and a
        # two-key registry must never admit a single-key-built ELF — the
        # consumer's try-list knowledge and the compiled flag must agree.
        with self.assertRaisesRegex(ValueError, "pin shape"):
            binding.verify(self.rotation_binary, self.observation(self.current),
                           self.current_pub, "1.2.3")
        with self.assertRaisesRegex(ValueError, "pin shape"):
            binding.verify(self.rotation_binary, self.observation(self.current),
                           self.current_pub, "1.2.3", self.registry_one)
        with self.assertRaisesRegex(ValueError, "pin shape"):
            binding.verify(self.single_binary, self.observation(self.try_list),
                           self.current_pub, "1.2.3", self.registry_two)

    def test_rotation_verify_demands_the_registry_current_key(self):
        with self.assertRaisesRegex(ValueError, "independently trusted"):
            binding.verify(self.rotation_binary, self.observation(self.try_list),
                           self.previous_pub, "1.2.3", self.registry_two)


if __name__ == "__main__":
    unittest.main()
