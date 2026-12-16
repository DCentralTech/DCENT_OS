#!/usr/bin/env python3
"""Offline qualification for deterministic meter and pool window selection."""

import json
from pathlib import Path
from random import Random
import subprocess
import sys
import tempfile
import unittest

from compare_wall_work import OBSERVATION_PLAN_SCHEMA
from select_wall_work_window import longest_window
from test_score_wall_work import SCRIPT as SCORE_SCRIPT, START, V1_CAPTURE_SCHEMA, digest, fixture, receipt_ledger


SCRIPT = Path(__file__).resolve().with_name("select_wall_work_window.py")


def relay(rows):
    initial = [("start", -1, {"schema": V1_CAPTURE_SCHEMA})]
    return "".join(
        json.dumps(dict(event=event, sequence=index, unix_ms=START + elapsed) | fields) + "\n"
        for index, (event, elapsed, fields) in enumerate(initial + rows, 1)
    ).encode()


class WindowSelectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        pool, self.meter = fixture()
        self.run_bounds = pool["run"]

    def emit(self, name, value):
        data = (json.dumps(value, sort_keys=True) + "\n").encode()
        (self.folder / name).write_bytes(data)
        return digest(data)

    def select(self, capture, samples, *, minimum=1000, gap=2500, expected=0, pins=None, exact=None):
        meter_csv = ("wall_unix_ms,power_mw\n" + "".join(
            f"{START + at},3000000\n" for at in samples
        )).encode()
        (self.folder / "meter.csv").write_bytes(meter_csv)
        (self.folder / "pool.jsonl").write_bytes(capture)
        measured = self.meter | {"samples_sha256": digest(meter_csv)}
        plan = {
            "schema": OBSERVATION_PLAN_SCHEMA,
            "meter_max_gap_ms": gap,
            "minimum_settled_window_ms": minimum,
        }
        if exact is not None:
            plan["exact_settled_window_ms"] = exact
        digests = {
            "settled-run": self.emit("run.json", self.run_bounds),
            "meter": self.emit("meter.json", measured),
            "pool-capture": digest(capture),
            "observation-plan": self.emit("plan.json", plan),
        } | (pins or {})
        command = [sys.executable, str(SCRIPT), "--settled-run", "run.json",
                   "--pool-capture", "pool.jsonl", "--meter", "meter.json", "--meter-csv", "meter.csv",
                   "--observation-plan", "plan.json"]
        for option, pin in digests.items():
            command.extend((f"--{option}-sha256", pin))
        process = subprocess.run(command, cwd=self.folder, capture_output=True, timeout=15)
        self.assertEqual(process.returncode, expected, process.stdout + process.stderr)
        return json.loads(process.stdout)

    def score_selected(self, result, expected=0):
        self.assertEqual(result["status"], "selected")
        self.emit("chosen-pool.json", result["pool_manifest"])
        self.emit("chosen-meter.json", result["meter_manifest"])
        process = subprocess.run(
            [sys.executable, str(SCORE_SCRIPT), "--pool", "chosen-pool.json", "--pool-capture", "pool.jsonl",
             "--meter", "chosen-meter.json", "--meter-csv", "meter.csv"],
            cwd=self.folder, capture_output=True, timeout=15,
        )
        self.assertEqual(process.returncode, expected, process.stdout + process.stderr)
        return json.loads(process.stdout)

    def test_v1_intersection_uses_real_samples_and_does_not_cut_an_ack(self):
        capture = relay([
            ("submit", 10, {"share": 1}),
            ("outcome", 21, {"share": 1, "kind": "accepted", "credit": 25.125}),
            ("submit", 25, {"share": 2}),
            ("outcome", 32, {"share": 2, "kind": "rejected", "credit": None}),
            ("end", 38, {}),
        ])
        result = self.select(capture, [3, 10, 21, 30, 34, 39], minimum=20)
        window = result["pool_manifest"]["run"]
        self.assertEqual((window["start_unix_ms"], window["end_unix_ms"]), (START + 3, START + 34))
        self.assertEqual(result["longest_eligible_window_ms"], 31)
        self.assertEqual(result["meter_manifest"]["max_gap_ms"], 2500)
        score = self.score_selected(result)
        self.assertEqual(score["outcomes"], {"accepted": 1, "rejected": 1, "stale": 0})
        self.assertEqual(score["total_accepted_difficulty"], "25.125")
        self.assertEqual(score["meter_sample_count"], 5)

    def test_v2_batch_remains_whole_and_retains_raw_large_integer_credit(self):
        credit = (1 << 55) + 1
        capture = receipt_ledger(self.run_bounds, "stratum-v2", [
            ("submit", 10, {"epoch": "a", "share_id": "1", "assigned_difficulty": None}),
            ("submit", 20, {"epoch": "a", "share_id": "2", "assigned_difficulty": None}),
            ("outcome", 30, {"epoch": "a", "share_ids": ["1", "2"], "kind": "accepted", "raw_credit": credit}),
            ("end", 40, {}),
        ])
        result = self.select(capture, [4, 17, 22, 30, 40], minimum=20)
        self.assertEqual(result["pool_manifest"]["events"][0]["credit"], credit)
        score = self.score_selected(result)
        self.assertEqual(score["total_accepted_difficulty"], str(credit))
        self.assertEqual(score["outcomes"]["accepted"], 2)

    def test_equal_windows_choose_earlier_time_even_when_only_later_has_work(self):
        capture = relay([
            ("submit", 41, {"share": 1}),
            ("outcome", 43, {"share": 1, "kind": "accepted", "credit": 125}),
            ("end", 60, {}),
        ])
        result = self.select(capture, [10, 20, 40, 50], minimum=10, gap=10)
        self.assertEqual(result["pool_manifest"]["run"]["start_unix_ms"], START + 10)
        self.assertEqual(self.score_selected(result, expected=3)["reason"], "no_accepted_pool_work")

    def test_exact_window_uses_earliest_legal_bounds_with_actual_meter_samples(self):
        capture = relay([
            ("submit", 11, {"share": 1}),
            ("outcome", 16, {"share": 1, "kind": "accepted", "credit": 150}),
            ("end", 40, {}),
        ])
        times = [10, 15, 20, 25, 30, 35]
        result = self.select(capture, times, minimum=5, gap=5, exact=10)
        selected = result["pool_manifest"]["run"]
        self.assertEqual((selected["start_unix_ms"], selected["end_unix_ms"]), (START + 10, START + 20))
        self.assertEqual(self.score_selected(result)["total_accepted_difficulty"], "150.0")
        unavailable = self.select(capture, times, minimum=5, gap=5, exact=7, expected=3)
        self.assertEqual(unavailable["reason"], "no_complete_sample_bounded_window_at_planned_duration")
        self.assertIsNone(unavailable["pool_manifest"])

    def test_inflight_v1_submit_bounds_all_later_windows(self):
        capture = relay([("submit", 15, {"share": 1}), ("end", 50, {})])
        result = self.select(capture, [10, 20, 30, 40], minimum=6, expected=3)
        self.assertEqual(result["reason"], "no_complete_sample_bounded_window")
        self.assertIsNone(result["pool_manifest"])

    def test_ledger_pending_submit_splits_at_its_half_open_boundary(self):
        capture = receipt_ledger(self.run_bounds, "stratum-v2", [
            ("submit", 20, {"epoch": "a", "share_id": "1", "assigned_difficulty": None}),
            ("end", 60, {}),
        ])
        result = self.select(capture, [7, 10, 20, 30, 50], minimum=12)
        run = result["pool_manifest"]["run"]
        self.assertEqual((run["start_unix_ms"], run["end_unix_ms"]), (START + 30, START + 50))
        self.assertEqual(self.score_selected(result, expected=3)["reason"], "no_accepted_pool_work")

    def test_short_and_incomplete_windows_emit_no_scoring_manifests(self):
        capture = relay([("end", 40, {})])
        result = self.select(capture, [10, 20, 33], minimum=30, expected=3)
        self.assertEqual(result["longest_eligible_window_ms"], 23)
        self.assertEqual(result["reason"], "complete_window_below_minimum_settled_duration")
        self.assertIsNone(result["meter_manifest"])
        partial = self.select(relay([]), [10, 20, 33], minimum=10, expected=3)
        self.assertEqual(partial["reason"], "pool_capture_end_missing")

    def test_operator_pins_and_raw_schema_are_checked(self):
        capture = relay([("end", 40, {})])
        for option in ("settled-run", "meter", "pool-capture", "observation-plan"):
            result = self.select(capture, [10, 33], expected=2, pins={option: "0" * 64})
            self.assertEqual(result["status"], "invalid")
            self.assertIn("digest", result["reason"])
        malformed = self.select(capture.replace(b'"sequence": 2', b'"sequence": 4'),
                                [10, 20], minimum=10, expected=2)
        self.assertIn("gap or duplicate", malformed["reason"])

    def test_window_selector_matches_independent_exhaustive_small_controls(self):
        rng = Random(48)
        for _ in range(300):
            samples = sorted(rng.sample(range(1, 42), rng.randint(2, 15)))
            spans = [tuple(sorted(rng.sample(range(1, 42), 2))) for _ in range(rng.randint(0, 7))]
            pending = rng.sample(range(1, 42), rng.randint(0, 5))
            gap = rng.randint(5, 12)
            candidates = []
            for i, start in enumerate(samples):
                for j in range(i + 1, len(samples)):
                    end = samples[j]
                    if any(right - left > gap for left, right in zip(samples[i:j], samples[i+1:j+1])):
                        continue
                    if any(first < start <= ack or first < end <= ack for first, ack in spans):
                        continue
                    if any(start <= at < end for at in pending):
                        continue
                    candidates.append((start, end))
            expected = min(candidates, key=lambda item: (item[0] - item[1], item[0]), default=None)
            self.assertEqual(longest_window(samples, spans, pending, gap), expected)
            duration = rng.randint(2, 30)
            expected_exact = min((item for item in candidates if item[1] - item[0] == duration), default=None)
            self.assertEqual(longest_window(samples, spans, pending, gap, exact_duration_ms=duration), expected_exact)


if __name__ == "__main__":
    unittest.main()
