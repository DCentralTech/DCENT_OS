# SPDX-License-Identifier: GPL-3.0-only

import hashlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from build_nano3s_sdk import ENV_SEED
from rehearse_nano3s_sdk_ota import COMPONENTS, TrialSelection, rehearse, same_uboot_image
from dcent_toolbox.core.k230_secure_image import K230_DATA_OFFSET, K230_ENC_HASH, K230_MAGIC


class Nano3sRehearsalTests(unittest.TestCase):
    def setUp(self):
        names = [f"{name}_{slot}" for name in COMPONENTS for slot in ("a", "b")]
        names += ["uboot_env_a", "uboot_env_b", "data"]
        self.partitions = {name: (index * 32, 32) for index, name in enumerate(names)}
        self.factory = {name: b"old" for name in self.partitions}
        self.candidate = {name: bytes([index]) * 10 for index, name in enumerate(COMPONENTS)}
        self.candidate["uboot"] = b"old"

    def test_rehearse_both_directions_against_regular_file(self):
        for active, inactive in (("A", "B"), ("B", "A")):
            with self.subTest(active=active), tempfile.TemporaryFile() as file:
                report = rehearse(file, self.factory, self.candidate, active, partitions=self.partitions)
                self.assertEqual(report["initial_image_readback_regions"], sorted(self.partitions))
                self.assertEqual(len(report["cut_points"]), 20)
                self.assertEqual({point["boot_slot"] for point in report["cut_points"]}, {active})
                self.assertEqual(report["pinned_sdk_after_candidate_boot_failure"], inactive)
                self.assertEqual(report["proposed_trial_policy"], {
                    "first_boot": inactive,
                    "after_reset_without_health_confirmation": active,
                    "subsequent_boot_after_revert": active,
                    "subsequent_boot_after_health_confirmation": inactive,
                })
                for name in COMPONENTS:
                    file.seek(self.partitions[f"{name}_{active.lower()}"][0])
                    self.assertEqual(file.read(3), b"old")
                    file.seek(self.partitions[f"{name}_{inactive.lower()}"][0])
                    self.assertEqual(file.read(32), self.candidate[name].ljust(32, b"\xff"))
                self.assertIn("data", report["unchanged_regions"])
                self.assertIn("uboot_env_a", report["unchanged_regions"])

    def test_oversized_image_refuses_to_enter_rehearsal(self):
        self.candidate["rootfs"] = b"\x00" * 33
        with tempfile.TemporaryFile() as file, self.assertRaisesRegex(ValueError, "rootfs does not fit"):
            rehearse(file, self.factory, self.candidate, "A", partitions=self.partitions)

    def test_health_must_come_from_the_pending_running_slot(self):
        trial = TrialSelection("A", "B")
        with self.assertRaises(ValueError):
            trial.accept("B")
        _, attempted = trial.start_boot()
        with self.assertRaises(ValueError):
            attempted.accept("A")
        _, reverted = attempted.start_boot()
        with self.assertRaises(ValueError):
            reverted.accept("B")

    def test_unsupported_trial_refuses_changed_uboot_and_invalid_selector_state(self):
        self.candidate["uboot"] = b"changed-uboot"
        with tempfile.TemporaryFile() as file:
            result = rehearse(file, self.factory, self.candidate, "A", partitions=self.partitions)
        self.assertEqual(result["proposed_trial_policy"], {
            "state": "refused_changed_uboot", "committed_slot": "A",
        })
        for state in [("A", "A", False), ("A", None, True), ("A", "C", False), ("C", "A", False)]:
            with self.subTest(state=state), self.assertRaises(ValueError):
                TrialSelection(*state)

    def test_uboot_comparison_accepts_only_zero_padding_after_the_verified_envelope(self):
        payload = b"synthetic U-Boot"
        header = struct.pack("<4sII", K230_MAGIC, len(payload), K230_ENC_HASH)
        image = (header + hashlib.sha256(payload).digest()).ljust(K230_DATA_OFFSET, b"\0") + payload
        self.assertTrue(same_uboot_image(image + b"\0" * 2048, image))
        self.assertFalse(same_uboot_image(image + b"\0\x01", image))
        self.assertFalse(same_uboot_image(image[:-1] + b"X", image))

    @unittest.skipUnless(
        all(shutil.which(tool) for tool in ("mkenvimage", "fw_printenv", "fw_setenv")),
        "native U-Boot environment tools required",
    )
    def test_redundant_environment_recovers_previous_tuple_after_torn_new_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            seed, primary, redundant = (work / name for name in ("seed", "primary", "redundant"))
            seed.write_text("".join(f"{key}={value}\n" for key, value in ENV_SEED.items()))
            subprocess.run([
                "mkenvimage", "-r", "-s", "0x10000", "-o", primary, seed,
            ], check=True, timeout=10)
            original = primary.read_bytes()
            redundant.write_bytes(original)
            config = work / "fw_env.config"
            config.write_text("".join(f"{path} 0x0 0x10000 0x10000\n" for path in (primary, redundant)))
            selectors = [f"{component}_partition" for component in COMPONENTS]

            def read_slots():
                current = subprocess.check_output([
                    "fw_printenv", "-c", config, *selectors,
                ], text=True, timeout=10)
                return dict(line.split("=", 1) for line in current.splitlines())

            self.assertEqual(read_slots(), dict.fromkeys(selectors, "A"))
            edits = work / "switch"
            edits.write_text("".join(f"{key}=B\n" for key in selectors))
            subprocess.run(["fw_setenv", "-c", config, "-s", edits], check=True, timeout=10)
            self.assertEqual(read_slots(), dict.fromkeys(selectors, "B"))
            newest, = [path for path in (primary, redundant) if path.read_bytes() != original]
            newest.write_bytes(newest.read_bytes()[:512].ljust(len(original), b"\xff"))
            self.assertEqual(read_slots(), dict.fromkeys(selectors, "A"))

            # Exercise the contemplated Linux-only trial protocol using the
            # same two real environment files. The committed tuple remains
            # selected until health confirms the exact attempted kernel slot.
            primary.write_bytes(original)
            redundant.write_bytes(original)

            def store(selection):
                values = dict.fromkeys(selectors, selection.committed)
                values.update(dcent_trial_slot=selection.pending or "none",
                              dcent_trial_attempted=str(int(selection.attempted)))
                edits.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
                subprocess.run(["fw_setenv", "-c", config, "-s", edits], check=True, timeout=10)

            def selected_trial():
                raw = subprocess.check_output(["fw_printenv", "-c", config], text=True, timeout=10)
                state = dict(line.split("=", 1) for line in raw.splitlines())
                slot, = {state[key] for key in selectors}
                pending = state["dcent_trial_slot"]
                return TrialSelection(slot, None if pending == "none" else pending,
                                      state["dcent_trial_attempted"] == "1")

            pending = TrialSelection("A", "B")
            store(pending)
            self.assertEqual(selected_trial(), pending)
            candidate_slot, attempted = selected_trial().start_boot()
            store(attempted)
            self.assertEqual(selected_trial(), attempted)
            newest_attempt, = [path for path in (primary, redundant)
                               if b"dcent_trial_attempted=1\0" in path.read_bytes()]
            newest_attempt.write_bytes(newest_attempt.read_bytes()[:512].ljust(len(original), b"\xff"))
            self.assertEqual(selected_trial(), pending)
            store(attempted)
            self.assertEqual(selected_trial().start_boot()[0], "A")

            confirmed = selected_trial().accept(candidate_slot)
            store(confirmed)
            self.assertEqual(selected_trial().start_boot()[0], "B")
            newest_commit, = [path for path in (primary, redundant)
                              if b"linux_partition=B\0" in path.read_bytes()]
            newest_commit.write_bytes(newest_commit.read_bytes()[:512].ljust(len(original), b"\xff"))
            self.assertEqual(selected_trial(), attempted)
            self.assertEqual(selected_trial().start_boot()[0], "A")


if __name__ == "__main__":
    unittest.main()
