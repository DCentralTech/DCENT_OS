#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exercise synthetic replay provenance, refusal, and held-out validation."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from replay_efficiency_policy import BASELINE, PROFILES, SCENARIOS, replay


SCENARIO = {scenario.name: scenario for scenario in SCENARIOS}
SEED = 20261120


class SyntheticReplayTests(unittest.TestCase):
    def test_reproducible_scored_evidence_uses_separate_phases_and_epochs(self):
        first = replay([SCENARIO["nominal"]], SEED, 1, 120, details=True)
        second = replay([SCENARIO["nominal"]], SEED, 1, 120, details=True)
        self.assertEqual(first, second)
        self.assertEqual(first["scope"], "synthetic")
        self.assertFalse(first["physical_qualification"])
        self.assertFalse(first["can_apply_to_miner"])
        trial = first["scenarios"][0]["trials"][0]
        selection = trial["observations"]["selection"]
        validation = trial["observations"]["validation"]
        for index, (chosen, held_out) in enumerate(zip(selection, validation)):
            for ref, fresh in zip(chosen, held_out):
                self.assertNotEqual(ref["pool_capture_sha256"], fresh["pool_capture_sha256"])
                self.assertNotEqual(ref["meter_samples_sha256"], fresh["meter_samples_sha256"])
                self.assertNotEqual(ref["window"]["scope"]["run_id"], fresh["window"]["scope"]["run_id"])
                self.assertEqual(ref["window"]["point"]["point_id"], index + 1)
        self.assertIn(trial["point_estimate"]["selected"], {"near_floor", "balanced"})

    def test_validation_faults_withhold_paired_gain_and_keep_zero_work_energy(self):
        names = ["meter_gap", "unknown_credit", "meter_identity_change", "zero_work"]
        result = replay([SCENARIO[name] for name in names], SEED, 1, 120, details=True)
        expected_reasons = [
            "meter_coverage_gap", "unknown_accepted_pool_credit",
            "validation_provenance_changed", "no_accepted_pool_work",
        ]
        for row, reason in zip(result["scenarios"], expected_reasons):
            trial = row["trials"][0]
            self.assertIn(reason, trial["point_estimate"]["validation_limitations"])
            self.assertIsNone(trial["point_estimate"]["validation_jth_ratio"])
            self.assertFalse(trial["point_estimate"]["validation_constraints_passed"])
        zero = result["scenarios"][-1]["trials"][0]["observations"]["validation"][1][0]
        self.assertGreater(zero["window"]["wall_energy_j"], 0)
        self.assertEqual(zero["window"]["accepted_shares"], 0)
        self.assertIsNone(zero["score"]["estimated_j_per_accepted_th"])
        gap = result["scenarios"][0]["trials"][0]["observations"]["validation"][1][0]["window"]
        self.assertTrue(gap["credit_complete"])
        self.assertEqual(gap["power_max_gap_ms"], 20_000)

    def test_exports_shared_scope_alternating_windows_for_rust(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            replay([SCENARIO["nominal"]], SEED, 1, 120, fixture_dir=target)
            first = json.loads((target / f"nominal-{SEED}-selection.json").read_text())
            second = json.loads((target / f"nominal-{SEED}-validation.json").read_text())
        self.assertNotEqual(first["baseline"][0]["scope"], second["baseline"][0]["scope"])
        groups = [first["baseline"], *first["candidates"]]
        windows = sorted((window for group in groups for window in group), key=lambda row: row["start_ms"])
        self.assertEqual(len(windows), 2 * len(PROFILES))
        self.assertTrue(all(window["scope"] == windows[0]["scope"] for window in windows))
        self.assertTrue(all(window["scope"]["source"] == "synthetic" for window in windows))
        self.assertTrue(all(left["end_ms"] <= right["acknowledged_at_ms"]
                            for left, right in zip(windows, windows[1:])))
        self.assertLessEqual(windows[-1]["end_ms"] - windows[0]["start_ms"], first["policy"]["max_pair_span_ms"])

    def test_rust_validation_cannot_choose_a_different_candidate(self):
        def decision(point, source="synthetic"):
            return dict(decision=dict(decision="recommend", point=point, source=source))

        def offline(_, payload, __):
            if len(payload["candidates"]) > 1:
                return decision(payload["candidates"][1][0]["point"])
            group, = payload["candidates"]
            self.assertEqual(group[0]["point"]["point_id"], 3)
            self.assertIn("/validation", group[0]["scope"]["run_id"])
            return dict(decision=dict(decision="hold", reason="no_comparable_point"))

        with patch("replay_efficiency_policy.run_rust", side_effect=offline) as adapter:
            report = replay([SCENARIO["meter_gap"]], SEED, 1, 120, evaluator=Path("unused-fixture"))
        self.assertEqual(adapter.call_count, 2)
        trial = report["scenarios"][0]["trials"][0]
        self.assertEqual(trial["rust_evaluator"]["selected"], "near_floor")
        self.assertFalse(trial["rust"]["confirmed_selection"])
        self.assertEqual(trial["rust"]["shadow_decision"], BASELINE)


if __name__ == "__main__":
    unittest.main()
