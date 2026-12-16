#!/usr/bin/env python3
"""Execute native AM2 recovery admission against ordinary files, never devices."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lib import am2_ota_boot as ota
from test_am2_native_ota import NONCE, full, source

ROOT = Path(__file__).resolve().parent
PARTICIPANT = ROOT.parent / (
    "br2_external_dcentos/board/zynq/rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh"
)


def committed_native(slot=1, legacy=False):
    return {
        **source(slot),
        **ota.native_environment(3 - slot, NONCE, legacy_panic_policy=legacy),
    }


class NativeRecoveryAdmissionTests(unittest.TestCase):
    def test_new_transactions_author_panic_reset_without_rewriting_stock_bootcmd(self):
        for slot in (1, 2):
            for before in (source(slot), committed_native(slot), committed_native(slot, True)):
                receipt, _, rollback = ota.transition(before, slot, "b" * 64)
                self.assertEqual(receipt["schema"], ota.RECEIPT_SCHEMA)
                self.assertEqual(receipt["unchanged"]["bootcmd"], "run $modeboot")
                for boot in ("dcent_native_boot1", "dcent_native_boot2"):
                    self.assertIn(" earlyprintk panic=5 ", receipt["after"][boot])
                self.assertEqual(ota.recovery_posture(full(receipt, "after")), "native_previous_slot")
                restored = dict(full(receipt, "after"))
                for line in rollback.decode().splitlines():
                    key, _, value = line.partition("=")
                    if value:
                        restored[key] = value
                    else:
                        restored.pop(key, None)
                self.assertEqual(restored, before)

    def test_frozen_v1_receipt_still_verifies_and_rolls_back_byte_exactly(self):
        frozen = json.loads((ROOT / "testdata/am2-native-ota-v1.json").read_text())
        receipt = frozen["receipt"]
        self.assertEqual(receipt["schema"], ota.LEGACY_RECEIPT_SCHEMA)
        ota.validate_receipt(receipt)
        ota.verify_environment(receipt, full(receipt, "after"), "after")
        _, forward, _ = ota._transition(
            full(receipt, "before"), 1, NONCE, ota.LEGACY_RECEIPT_SCHEMA
        )
        self.assertEqual(forward.decode(), frozen["forward"])
        self.assertEqual(
            ota.rollback_script(receipt, full(receipt, "after"), 2).decode(),
            frozen["rollback"],
        )
        migrated = full(receipt, "after")
        del migrated["first_boot"], migrated["upgrade_stage"]
        upgraded, _, _ = ota.transition(migrated, 2, "b" * 64)
        self.assertEqual(upgraded["schema"], ota.RECEIPT_SCHEMA)
        for boot in ("dcent_native_boot1", "dcent_native_boot2"):
            self.assertNotIn("panic=5", receipt["after"][boot])
            self.assertIn("panic=5", upgraded["after"][boot])

    def test_exact_pre_rescue_first_install_tuple_migrates(self):
        for slot in (1, 2):
            before = source(slot)
            before["dcent_nandboot"] = before["dcent_nandboot"].replace(
                " earlyprintk panic=5 ", " earlyprintk "
            )
            receipt, _, _ = ota.transition(before, slot, NONCE)
            self.assertIn("panic=5", receipt["after"]["dcent_native_boot1"])
            before["dcent_nandboot"] += "; bootm 0x1234"
            with self.assertRaises(ValueError):
                ota.transition(before, slot, NONCE)

    def test_missing_dead_late_or_foreign_entry_paths_refuse(self):
        for bootcmd, modeboot in (
            (None, None), ("true", None), ("bootm 0; run nandboot", None),
            ("run sdboot", None), ("run $modeboot", "sdboot"),
            ("run ${modeboot}", "otherboot"), ("run nandboot; true", None),
        ):
            before = committed_native()
            if bootcmd is None:
                before.pop("bootcmd")
            else:
                before["bootcmd"] = bootcmd
            if modeboot is not None:
                before["modeboot"] = modeboot
            with self.subTest(bootcmd=bootcmd, modeboot=modeboot):
                with self.assertRaises(ValueError):
                    ota.transition(before, 1, NONCE)
                with self.assertRaises(ValueError):
                    ota.recovery_posture(before)
        for entry in ("run nandboot", "run $modeboot", "run ${modeboot}"):
            before = {**committed_native(), "bootcmd": entry}
            self.assertEqual(ota.recovery_posture(before), "native_previous_slot")

    def test_every_executable_native_helper_is_byte_exact_not_a_substring_claim(self):
        before = committed_native()
        for key in ota.native_environment(2, NONCE):
            changed = {**before, key: before[key] + "; true"}
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    ota.recovery_posture(changed)
                with self.assertRaises(ValueError):
                    ota.transition(changed, 1, NONCE)
        for stage in ("2", "unknown", ""):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                ota.recovery_posture({**before, "upgrade_stage": stage})

    def test_cli_probe_consumes_one_bounded_snapshot_and_rejects_duplicates(self):
        command = [sys.executable, str(Path(ota.__file__)),
                   "recovery-posture", "--environment", "-"]
        for legacy in (False, True):
            env = committed_native(legacy=legacy)
            raw = "".join(f"{key}={value}\n" for key, value in env.items())
            good = subprocess.run(command, input=raw, text=True, capture_output=True, timeout=10)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(good.stdout.strip(), "native_previous_slot")
            for bad in (raw + "firmware=1\n", raw.replace("run dcent_native_dispatch", "true"),
                        "x=" + "a" * 131073, ""):
                result = subprocess.run(command, input=bad, text=True, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


class ExecutedBeforeWriterGateTests(unittest.TestCase):
    def test_unknown_source_refuses_before_any_mtd_helper_or_commit(self):
        # Execute the real installed participant + CLI. Only environment
        # acquisition and the MTD helper are test adapters; no device is used.
        cases = [source(), {**source(), "bootcmd": "run foreign_boot"},
                 {**source(), "dcent_nandboot": "true"},
                 {**committed_native(), "dcent_native_dispatch": "true"},
                 {**committed_native(), "upgrade_stage": "1"}]
        cases[0].pop("bootcmd")
        for before in cases:
            with self.subTest(before=before), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "snapshot").write_text("".join(f"{k}={v}\n" for k, v in before.items()))
                writer = root / "writer"
                writer.write_text('#!/bin/sh\nprintf "MTD\\n" >> "$TRACE"\nexit 1\n')
                writer.chmod(0o700)
                script = r'''
set -eu
. "$PARTICIPANT"
am2_ota_probe_environment_tools() { return 0; }
dcent_sysupgrade_workspace_path() { printf '%s/%s\n' "$CASE" "$1"; }
dcent_sysupgrade_workspace_require_absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
fw_printenv() { cat "$CASE/snapshot"; }
fw_setenv() { printf 'ENV_COMMIT\n' >> "$TRACE"; }
if am2_ota_prepare; then
    printf 'UNEXPECTED_PREPARE\n' >> "$TRACE"
    exit 2
fi
'''
                result = subprocess.run(["sh", "-c", script], env={
                    **os.environ, "PARTICIPANT": str(PARTICIPANT), "CASE": str(root),
                    "TRACE": str(root / "trace"), "AM2_OTA_TOOL": str(Path(ota.__file__)),
                    "AM2_OTA_WRITER": str(writer), "FW_ENV_CONFIG": str(root / "config"),
                    "CURRENT_FW": "1", "INACTIVE_FW": "2",
                }, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse((root / "trace").exists(), result.stdout)
                self.assertFalse((root / "am2-native-boot").exists())

    def test_all_six_variant_callers_admit_before_their_first_nand_mutation(self):
        board = ROOT.parent / "br2_external_dcentos/board/zynq"
        variants = sorted(board.glob("am2-*/rootfs-overlay/usr/sbin/sysupgrade"))
        self.assertEqual(len(variants), 14)
        for variant in variants:
            text = variant.read_text()
            admission = text.index("\nam2_ota_prepare ||")
            for mutation in ("\nif ! flash_erase", "\nif ! ubiformat", "\nif ! ubiupdatevol",
                             "\nam2_ota_write_fabric ||", "\nif ! am2_ota_apply_environment;"):
                if mutation in text:
                    self.assertLess(admission, text.index(mutation), str(variant))


if __name__ == "__main__":
    unittest.main()
