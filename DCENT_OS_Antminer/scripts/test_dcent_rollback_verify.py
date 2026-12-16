#!/usr/bin/env python3
"""REVERT-RAIL verifier core tests (wave 17).

Pure-core tests for scripts/lib/dcent_rollback_verify.py: the
never-destructive law's evidence layer. A corrupted previous slot can
never pass these checks, so the executor that consumes them can never
best-effort-flip onto a broken image.
"""
import binascii
import hashlib
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "lib" / "dcent_rollback_verify.py"
SPEC = importlib.util.spec_from_file_location("v", HELPER)
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)

PROC_MTD = """dev:    size   erasesize  name
mtd0: 00800000 00020000 "boot"
mtd1: 00c00000 00020000 "boot-failover"
mtd4: 00080000 00020000 "uboot_env"
mtd7: 03900000 00020000 "firmware1"
mtd8: 03900000 00020000 "firmware2"
"""


def make_uimage(payload: bytes, timestamp: int = 1792300000) -> bytes:
    header = bytearray(64)
    struct.pack_into(">I", header, 0, v.UIMAGE_MAGIC)
    struct.pack_into(">I", header, 8, timestamp)
    struct.pack_into(">I", header, 12, len(payload))
    struct.pack_into(">I", header, 24, binascii.crc32(payload) & 0xFFFFFFFF)
    struct.pack_into(">I", header, 28, 1)  # os = linux
    struct.pack_into(">I", header, 32, 5)  # arch = arm
    struct.pack_into(">I", header, 36, 2)  # type = kernel
    hcrc = binascii.crc32(bytes(header)) & 0xFFFFFFFF
    struct.pack_into(">I", header, 4, hcrc)
    return bytes(header) + payload


def make_squashfs(bytes_used: int) -> bytes:
    blob = bytearray(96)
    blob[0:4] = v.SQUASHFS_MAGIC
    struct.pack_into("<Q", blob, 40, bytes_used)
    return bytes(blob)


class UImageTests(unittest.TestCase):
    def test_valid_kernel_passes_both_crcs(self):
        payload = b"kernel payload bytes" * 1000
        header = v.verify_uimage(make_uimage(payload))
        self.assertEqual(header["size"], len(payload))
        self.assertTrue(header["data_crc_ok"])

    def test_wrong_magic_refuses(self):
        blob = make_uimage(b"x" * 64)
        corrupt = bytearray(blob)
        struct.pack_into(">I", corrupt, 0, 0xDEADBEEF)
        with self.assertRaises(v.VerificationError):
            v.verify_uimage(bytes(corrupt))

    def test_header_corruption_refuses(self):
        blob = bytearray(make_uimage(b"payload" * 32))
        blob[20] ^= 0xFF  # corrupt the load address inside the hcrc scope
        with self.assertRaises(v.VerificationError):
            v.verify_uimage(bytes(blob))

    def test_payload_corruption_refuses(self):
        blob = bytearray(make_uimage(b"payload" * 32))
        blob[-1] ^= 0xFF
        with self.assertRaises(v.VerificationError):
            v.verify_uimage(bytes(blob))

    def test_truncated_payload_refuses(self):
        blob = make_uimage(b"z" * 4096)
        # A truncated prefix passes magic-only guards (the recovery-rails
        # wave-9 class) but never the full verify.
        with self.assertRaises(v.VerificationError):
            v.verify_uimage(blob[:-1])

    def test_shorter_than_header_refuses(self):
        with self.assertRaises(v.VerificationError):
            v.verify_uimage(b"\x27\x05\x19\x56")


class RootfsTests(unittest.TestCase):
    def test_squashfs_magic_and_geometry_pass(self):
        kind = v.verify_rootfs_magic(make_squashfs(1024 * 1024), 4 * 1024 * 1024)
        self.assertEqual(kind, "squashfs")

    def test_squashfs_declared_size_over_volume_refuses(self):
        with self.assertRaises(v.VerificationError):
            v.verify_rootfs_magic(make_squashfs(99 * 1024 * 1024), 4 * 1024 * 1024)

    def test_ubifs_magic_passes(self):
        kind = v.verify_rootfs_magic(v.UBIFS_MAGIC + b"\x00" * 92, 1024 * 1024)
        self.assertEqual(kind, "ubifs")

    def test_garbage_magic_refuses(self):
        with self.assertRaises(v.VerificationError):
            v.verify_rootfs_magic(b"JUNK" + b"\x00" * 92, 1024 * 1024)


class ProcMtdTests(unittest.TestCase):
    def test_slot_pair_resolves(self):
        slots = v.slot_pair_from_proc_mtd(PROC_MTD)
        self.assertTrue(slots["present"])
        self.assertEqual(slots["firmware1"]["index"], 7)
        self.assertEqual(slots["firmware2"]["index"], 8)

    def test_missing_slot_reports_absent(self):
        text = PROC_MTD.replace('mtd8: 03900000 00020000 "firmware2"\n', "")
        slots = v.slot_pair_from_proc_mtd(text)
        self.assertFalse(slots["present"])

    def test_duplicate_partition_names_refuse(self):
        text = PROC_MTD + 'mtd9: 03900000 00020000 "firmware1"\n'
        with self.assertRaises(v.VerificationError):
            v.slot_pair_from_proc_mtd(text)

    def test_zynq_slot_mtd_mapping(self):
        self.assertEqual(v.ZYNQ_SLOT_MTDS["1"], (7, 8))
        self.assertEqual(v.ZYNQ_SLOT_MTDS["2"], (8, 7))


class EnvTests(unittest.TestCase):
    def test_parse_and_flip(self):
        env = v.parse_env("firmware=2\nbootcount=7\n")
        self.assertEqual(env["firmware"], "2")
        self.assertEqual(v.flip_value("2"), "1")
        self.assertEqual(v.flip_value("a"), "b")
        with self.assertRaises(v.VerificationError):
            v.flip_value("3")

    def test_flip_script_is_minimal_and_allowlisted(self):
        script = v.build_flip_script({}, "firmware", "1")
        self.assertEqual(script, b"firmware=1\x00")
        with self.assertRaises(v.VerificationError):
            v.build_flip_script({}, "upgrade_stage", "1")
        with self.assertRaises(v.VerificationError):
            v.build_flip_script({}, "firmware", "3")

    def test_classification_law(self):
        before = {"firmware": "2"}
        self.assertEqual(
            v.classify_env_transition(before, {"firmware": "1"}, "firmware", "1"),
            "committed",
        )
        self.assertEqual(
            v.classify_env_transition(before, {"firmware": "2"}, "firmware", "1"),
            "unchanged",
        )
        self.assertEqual(
            v.classify_env_transition(before, {"firmware": "banana"}, "firmware", "1"),
            "indeterminate",
        )

    def test_duplicate_env_keys_refuse(self):
        with self.assertRaises(v.VerificationError):
            v.parse_env("firmware=1\nfirmware=2\n")


class SlotVolumeTests(unittest.TestCase):
    def test_verified_slot_evidence(self):
        kernel = make_uimage(b"kernel bytes" * 500)
        rootfs = make_squashfs(512 * 1024)
        evidence = v.verify_slot_volumes(kernel, rootfs, 4 * 1024 * 1024)
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["rootfs_kind"], "squashfs")
        self.assertNotIn("kernel_sha256_ok", evidence)

    def test_verified_slot_evidence_with_recorded_digest(self):
        kernel = make_uimage(b"kernel bytes" * 500)
        digest = hashlib.sha256(kernel).hexdigest()
        evidence = v.verify_slot_volumes(
            kernel, make_squashfs(512 * 1024), 4 * 1024 * 1024, digest
        )
        self.assertTrue(evidence.get("kernel_sha256_ok"))

    def test_digest_mismatch_refuses(self):
        kernel = make_uimage(b"kernel bytes" * 500)
        with self.assertRaises(v.VerificationError):
            v.verify_slot_volumes(
                kernel, make_squashfs(512 * 1024), 4 * 1024 * 1024, "f" * 64
            )


class DestinationConfigTests(unittest.TestCase):
    def test_destination_config_preflight_precedes_env_commit(self):
        """Check the executable order, then exercise the exact verifier on files."""
        import json
        import tempfile

        project = HELPER.parents[2]
        executor = (project / "br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin"
                    / "dcent-rollback-slot-flip").read_text()
        body = executor.split("# --- Resolve + verify the target slot", 1)[1]
        self.assertIn('TARGET_MTD_INDEX=$(python3 - /proc/mtd "$VERIFY_TOOL" "$ACTUAL_TARGET"', body)
        self.assertIn("v.destination_config_schema(", body)
        self.assertLess(body.index("v.destination_config_schema("), body.index("release_data_mount || exit"))
        self.assertLess(body.index("release_data_mount || exit"), body.index("fw_setenv -c"))
        for current, expected in [("1", 8), ("2", 7), ("a", 8), ("b", 7)]:
            self.assertEqual(v.destination_mtd_index(PROC_MTD, v.flip_value(current)), expected)
        with self.assertRaises(v.VerificationError):
            v.destination_mtd_index(PROC_MTD.replace("mtd7", "mtd6"), "1")
        with self.assertRaises(v.VerificationError):
            v.destination_mtd_index(PROC_MTD.replace('00020000 "firmware2"', '00040000 "firmware2"'), "1")
        fixtures = project / "dcentrald/dcentrald/tests/fixtures/config_migration"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            primary = dest / "dcentrald.toml"
            self.assertEqual(v.destination_config_schema(True, dest)["source"], "baked")
            for fixture in sorted(fixtures.glob("drop1_*.toml")):
                primary.write_bytes(fixture.read_bytes())
                result = v.destination_config_schema(True, dest)
                self.assertEqual(result["status"], "compatible", (fixture.name, result))
                self.assertEqual(result["source"], "primary")
            primary.write_text("[datum]\nenabled=true")
            self.assertEqual(v.destination_config_schema(True, dest)["field"], "datum")
            for data in (
                "[datum]\nenabled=true",
                "[pool.failover1]\nurl=7",
                "[power.psu_override]\nno_smbus_peer='wrong'",
                "[mining]\nfrequency_mhz=65536",
                "[invalid-document",
                "[general]\nprivate_fixture_key='private_fixture_value'",
            ):
                primary.write_text(data)
                result = v.destination_config_schema(True, dest)
                self.assertEqual(result["status"], "incompatible", result)
                self.assertNotIn("private_fixture", json.dumps(result))
                self.assertEqual(v.destination_config_schema(False, dest)["status"], "unknown")
            primary.write_text("[power.psu_override]\nno_smbus_peer=true\npsu_hardware_variant='historical'")
            self.assertEqual(v.destination_config_schema(True, dest)["status"], "compatible")
            primary.unlink()
            primary.symlink_to(dest / "absent")
            self.assertNotEqual(v.destination_config_schema(True, dest).get("source"), "baked")
            self.assertEqual(v.destination_config_schema(True, None)["status"], "unknown")
            self.assertEqual(v.destination_config_schema(True, dest / "missing")["status"], "unknown")

    def test_known_incompatibility_needs_reviewed_slot_or_atomic_snapshot(self):
        import re
        import tempfile

        # Base reaches its env arm without an incompatibility branch. Keep the
        # entry-point ordering assertion ahead of calls to the new pure core.
        executor = (HELPER.parents[2] / "br2_external_dcentos/board/zynq/rootfs-overlay"
                    / "usr/sbin/dcent-rollback-slot-flip").read_text()
        body = executor.split("# --- Resolve + verify the target slot", 1)[1]
        self.assertIn("v.rollback_config_action(", body)
        self.assertLess(body.index("v.rollback_config_action("), body.index("fw_setenv -c"))
        self.assertLess(body.index("v.install_rollback_repair("), body.index("dcent_sysupgrade_lock_arm_env_commit"))
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            dest = data / "dcentrald.toml"
            dest.write_bytes(b"[new_section]\nfeature=true\n")
            original = dest.read_bytes()
            binding = ["this-boot", "2", "firmware", "kernel", "root"]
            observed = v.destination_config_schema(True, data)
            plan = {"target_id": "slot:2", "confirm_string_typed": "ROLL BACK FIRMWARE"}
            with self.assertRaisesRegex(v.VerificationError, "management-only with mining disabled") as warn:
                v.rollback_config_action(observed, data, binding, plan)
            token = re.search(r"--accept-incompatible-rollback-config ([0-9a-f]{64})", str(warn.exception)).group(1)
            consent = dict(plan, accept_incompatible_rollback_config=token)
            self.assertEqual(v.rollback_config_action(observed, data, binding, consent), ("acknowledged_incompatible", None))
            for wrong in (dict(consent, target_id="slot:1"), dict(consent, confirm_string_typed=None)):
                with self.assertRaises(v.VerificationError):
                    v.rollback_config_action(observed, data, binding, wrong)
            for idx in range(len(binding)):
                changed = binding.copy()
                changed[idx] += "changed"
                with self.assertRaises(v.VerificationError):
                    v.rollback_config_action(observed, data, changed, consent)
            dest.write_bytes(original + b"# edited\n")
            with self.assertRaises(v.VerificationError):
                v.rollback_config_action(observed, data, binding, consent)
            with self.assertRaises(v.VerificationError):
                v.rollback_config_action({"status": "unknown"}, data, binding, consent)
            dest.write_bytes(original)
            snapshot = data / "dcentrald.toml.pre-0.11.0"
            snapshot.write_bytes(b'[general]\nhostname="original"\n')
            snapshot.chmod(0o600)
            active = data / "running-bank"
            active.mkdir()
            active_snapshot = active / snapshot.name
            snapshot.rename(active_snapshot)
            self.assertEqual(v.rollback_config_action(observed, data, binding, plan, active)[1][1], active_snapshot.read_bytes())
            active_snapshot.chmod(0o644)
            with self.assertRaises(v.VerificationError):
                v.rollback_config_action(observed, data, binding, consent, active)
            active_snapshot.chmod(0o600)
            active_snapshot.rename(snapshot)
            action, (digest, repair) = v.rollback_config_action(observed, data, binding, plan)
            self.assertEqual(action, "restore_snapshot")
            self.assertEqual(dest.read_bytes(), original, "planning is read-only")
            v.install_rollback_repair(data, digest, repair)
            self.assertEqual(dest.read_bytes(), snapshot.read_bytes())
            backup = data / ("dcentrald.toml.pre-rollback-" + digest)
            self.assertEqual(backup.read_bytes(), original)
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
            snapshot.unlink()
            modern = b'[sv2]\nexperimental_ack=true\n'
            self.assertEqual(v.rollback_repair(data, modern), ("remove_sv2_ack", b"[sv2]\n"))


if __name__ == "__main__":
    unittest.main()
