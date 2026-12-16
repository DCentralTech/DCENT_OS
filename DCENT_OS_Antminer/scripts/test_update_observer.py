#!/usr/bin/env python3
"""Exercise persistent job/boot joins on disposable Linux directories."""

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from lib import am2_ota_boot as ota
import test_am2_native_ota as fixtures

sys.modules["am2_ota_boot"] = ota
HELPER = (
    Path(__file__).resolve().parents[1]
    / "br2_external_dcentos/board/common/rootfs-overlay/usr/libexec/dcentos/dcentos-update-observer.py"
)
SPEC = importlib.util.spec_from_file_location("update_observer", HELPER)
OBSERVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OBSERVER)


@unittest.skipUnless(
    sys.platform == "linux", "Linux persistent file ownership contract"
)
class UpdateObserverTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.jobs = self.root / "jobs"
        self.receipts = self.root / "receipts"
        self.jobs.mkdir(mode=0o700)
        self.receipts.mkdir(mode=0o700)
        self.fixture = fixtures.PreparedJobBindingTests()
        self.receipt, self.environment, self.cmdline = self.fixture.prepared()
        self.running_mtd = "8"
        self.job = self.jobs / self.fixture.JOB
        self.job.mkdir(mode=0o700)
        self.status = self.job / "status.json"
        self.write(
            self.status,
            {
                "schema": 1,
                "job_id": self.fixture.JOB,
                "package_sha256": self.fixture.PACKAGE,
                "source_boot_id": self.fixture.BEFORE,
                "state": "running",
                "boot_verified": False,
            },
        )
        self.receipt_dir = self.receipts / "exact-transaction"
        self.receipt_dir.mkdir(mode=0o700)
        self.write(self.receipt_dir / "receipt.json", self.receipt)

    @staticmethod
    def write(path, record):
        path.write_text(json.dumps(record))
        path.chmod(0o600)

    def observe(self):
        return OBSERVER.observe(
            self.environment,
            self.cmdline,
            self.fixture.AFTER,
            running_mtd=self.running_mtd,
            journal_root=self.jobs,
            receipt_root=self.receipts,
        )

    def test_exact_join_publishes_private_observation_without_rewriting_worker(self):
        before = self.status.read_bytes()
        results = self.observe()
        self.assertEqual(len(results), 1)
        path = self.job / "boot-observation.json"
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_text())["job_id"], self.fixture.JOB)
        self.assertFalse(results[0]["physical_hashing_verified"])
        self.assertEqual(self.status.read_bytes(), before)
        self.assertFalse(list(self.job.glob(".boot-observation-*")))

    def test_pending_commit_and_foreign_job_never_publish(self):
        self.environment["upgrade_stage"] = "1"
        self.assertEqual(self.observe(), [])
        del self.environment["upgrade_stage"]
        status = json.loads(self.status.read_text())
        status["package_sha256"] = "f" * 64
        self.write(self.status, status)
        self.assertEqual(self.observe(), [])
        self.assertFalse((self.job / "boot-observation.json").exists())

    def test_exact_fallback_resolves_the_worker_on_both_source_slots(self):
        before = self.status.read_bytes()
        for previous in (1, 2):
            with self.subTest(previous=previous):
                self.receipt, self.environment, self.cmdline = self.fixture.prepared(previous)
                self.write(self.receipt_dir / "receipt.json", self.receipt)
                self.environment["firmware"] = str(previous)
                self.running_mtd = str(6 + previous)
                self.cmdline = self.cmdline.replace(
                    f"ubi.mtd={9 - previous}", f"ubi.mtd={6 + previous}"
                )
                results = self.observe()
                self.assertEqual(len(results), 1)
                self.assertEqual(
                    results[0]["schema"], "dcentos.am2-native-boot-fallback-observation.v1"
                )
                self.assertFalse(results[0]["boot_environment_committed"])
                self.assertFalse(results[0]["physical_hashing_verified"])
                self.assertEqual(results[0]["firmware"], previous)
                self.assertEqual(results[0]["destination_firmware"], 3 - previous)
                with self.assertRaisesRegex(ValueError, "returned to the previous slot"):
                    ota.verify_committed(
                        self.receipt, self.environment, self.cmdline, self.fixture.AFTER
                    )
                path = self.job / "boot-observation.json"
                self.assertEqual(json.loads(path.read_text()), results[0])
                self.assertEqual(self.status.read_bytes(), before)

    def test_fallback_requires_the_live_source_slot_and_exact_reverted_environment(self):
        self.environment["firmware"] = "1"
        self.cmdline = self.cmdline.replace("ubi.mtd=8", "ubi.mtd=7")
        expected = self.environment.copy()
        self.assertEqual(self.observe(), [])  # Real UBI0 still points at destination.
        self.running_mtd = "7"
        for change in (
            {"dcent_native_transaction": "e" * 64},
            {"upgrade_stage": "1"},
            {"first_boot": ""},
            {"dcent_native_previous": "2"},
            {"bootdelay": "9"},
        ):
            with self.subTest(change=change):
                self.environment = {**expected, **change}
                self.assertEqual(self.observe(), [])
        self.environment = fixtures.full(self.receipt, "before")
        self.assertEqual(self.observe(), [])  # Reboot before the selector was armed.
        self.environment = expected
        self.cmdline += " ubi.mtd="
        self.assertEqual(self.observe(), [])
        self.assertFalse((self.job / "boot-observation.json").exists())

    def test_duplicate_receipt_custody_is_ambiguous(self):
        duplicate = self.receipts / "duplicate"
        duplicate.mkdir(mode=0o700)
        self.write(duplicate / "receipt.json", self.receipt)
        self.assertEqual(self.observe(), [])

    def test_symlink_and_mutable_status_cannot_supply_job_authority(self):
        saved = self.job / "saved.json"
        self.status.rename(saved)
        self.status.symlink_to(saved)
        self.assertEqual(self.observe(), [])
        self.status.unlink()
        saved.rename(self.status)
        self.status.chmod(0o666)
        self.assertEqual(self.observe(), [])

    def test_missing_roots_and_foreign_receipt_do_not_promote(self):
        self.assertEqual(
            OBSERVER.observe(
                {},
                "",
                self.fixture.AFTER,
                running_mtd="7",
                journal_root=self.root / "absent",
                receipt_root=self.receipts,
            ),
            [],
        )
        self.receipt["after"]["dcent_native_transaction"] = "e" * 64
        self.write(self.receipt_dir / "receipt.json", self.receipt)
        self.assertEqual(self.observe(), [])

    def test_evidence_root_permissions_are_checked(self):
        self.receipts.chmod(0o777)
        with self.assertRaises(ValueError):
            self.observe()


if __name__ == "__main__":
    unittest.main(verbosity=2)
