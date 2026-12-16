#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import compare_firmware_benchmarks as benchmark


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.stock = {
            "schema": benchmark.SCHEMA,
            "conditions": {"model": "Avalon Nano 3S", "board": "N_MM1v1_X1",
                           "unit": "bench-1", "mode": "normal", "test_profile": "room-1/pool-1"},
            "firmware_sha256": "a" * 64,
            "duration_s": 3600,
            "measurements": {"wall_energy_wh": 140, "accepted_difficulty": 5_000_000,
                             "rejected_difficulty": 100_000, "stale_difficulty": 100_000,
                             "noise_laeq_dba": 40, "unavailable_s": 180},
        }
        self.candidate = copy.deepcopy(self.stock)
        self.candidate["firmware_sha256"] = "b" * 64

    def read(self, name, run):
        path = self.directory / name
        path.write_text(json.dumps(run), encoding="utf-8")
        return benchmark.read_run(path)

    def test_pool_work_and_meter_energy_drive_the_comparison(self):
        self.candidate["measurements"].update(
            wall_energy_wh=130, accepted_difficulty=5_500_000, reported_ths=7,
            noise_laeq_dba=41, unavailable_s=0,
        )
        stock = self.read("stock.json", self.stock)
        comparison = benchmark.compare(stock, self.read("candidate.json", self.candidate))
        metrics = comparison["stock"]["metrics"]
        deltas = comparison["candidate_minus_stock"]
        self.assertEqual(metrics["wall_mean_w"], 140)
        self.assertAlmostEqual(metrics["accepted_ths_estimate"], 5_000_000 * 2**32 / 3600 / 10**12)
        self.assertAlmostEqual(metrics["wall_j_per_accepted_th"], 140 / metrics["accepted_ths_estimate"])
        self.assertAlmostEqual(metrics["rejected_difficulty_pct"], 100_000 / 5_200_000 * 100)
        self.assertAlmostEqual(deltas["availability_pct"], 5)
        self.assertLess(deltas["wall_j_per_accepted_th"], 0)
        self.assertEqual(deltas["noise_laeq_dba"], 1)
        self.assertIsNone(deltas["reported_ths"])
        input_hash = hashlib.sha256((self.directory / "stock.json").read_bytes()).hexdigest()
        self.assertEqual(comparison["stock"]["input_sha256"], input_hash)

    def test_no_share_denominators_are_unavailable(self):
        self.candidate["measurements"].update(
            accepted_difficulty=0, rejected_difficulty=0, stale_difficulty=0, reported_ths=6,
        )
        metrics = benchmark.metrics(self.read("no-share.json", self.candidate))
        self.assertEqual(metrics["accepted_ths_estimate"], 0)
        self.assertIsNone(metrics["wall_j_per_accepted_th"])
        self.assertIsNone(metrics["rejected_difficulty_pct"])
        self.assertIsNone(metrics["stale_difficulty_pct"])

    def test_mismatched_conditions_refuse_a_comparison(self):
        stock = self.read("stock.json", self.stock)
        self.candidate["conditions"]["board"] = "Q_MM1v1_X1"
        self.candidate["duration_s"] = 7200
        with self.assertRaisesRegex(ValueError, "board, duration_s"):
            benchmark.compare(stock, self.read("other.json", self.candidate))

    def test_refuse_invalid_measurements(self):
        for field, value in (("accepted_difficulty", True), ("wall_energy_wh", 0),
                             ("noise_laeq_dba", float("nan")), ("unavailable_s", 3601),
                             ("hardware_errors", 1.5), ("restarts", -1)):
            with self.subTest(field=field):
                candidate = copy.deepcopy(self.candidate)
                candidate["measurements"][field] = value
                with self.assertRaisesRegex(ValueError, field):
                    self.read("bad.json", candidate)

    def test_duplicate_field_refused(self):
        path = self.directory / "duplicate.json"
        path.write_text('{"wall_energy_wh": 140, "wall_energy_wh": 110}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate field wall_energy_wh"):
            benchmark.read_run(path)


if __name__ == "__main__":
    unittest.main()
