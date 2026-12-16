#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Re-run the paired CLI against original receipts as well as malformed joins."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from acoustic_bench import ACOUSTIC_SCHEMA, CAPTURE_SCHEMA
from compare_wall_work import (
    CONDITIONS_SCHEMA, OBSERVATION_PLAN_SCHEMA, POLICY_SCHEMA, PROFILE_SCHEMA, SCHEMA, SERIES_SCHEMA,
    SERIES_ORDER_PLAN_SCHEMA, TRANSITION_PAIR_SCHEMA,
)
from room_heat_bench import ROOM_SCHEMA
from score_wall_work import TRANSITION_SCHEMA, normalize_bench_ledger
from test_score_wall_work import REPO, digest, fixture, receipt_ledger, unix_ms


SCRIPT = Path(__file__).with_name("compare_wall_work.py").resolve()
CONTROLS = {"operating_point": "fixed target", "thermal_setup": "fixture room",
            "ac_supply": "fixture feed", "pool_path": "fixture test pool"}


class PairedWallWorkTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for role in ("reference", "candidate"):
            (self.root / role).mkdir()
        self.conditions = {"schema": CONDITIONS_SCHEMA}
        self.pair = {"schema": SCHEMA}

    def encode(self, path, document):
        raw = (json.dumps(document, sort_keys=True) + "\n").encode()
        path.write_bytes(raw)
        return digest(raw)

    def bind(self, side, pool, original, meter=None, samples=None, *, firmware=True, controls=CONTROLS):
        directory = self.root / side
        (directory / "original-pool-capture.txt").write_bytes(original)
        meter_digest = None
        if meter is not None:
            (directory / "meter.csv").write_bytes(samples)
            meter_digest = self.encode(directory / "meter.json", meter | {"samples_sha256": digest(samples)})
        self.pair[side] = {
            "firmware_label": "test firmware " + side,
            "firmware_sha256": digest(side.encode()) if firmware else None,
            "pool_manifest_sha256": self.encode(directory / "pool.json", pool | {"capture_sha256": digest(original)}),
            "meter_manifest_sha256": meter_digest,
        }
        self.conditions[side] = {"run_id": pool["run"]["run_id"], "controls": dict(controls)}

    def synthetic(self, side, *, protocol="stratum-v1", shift=None, unit=None, raw=None, no_meter=False,
                  unknown=False, average=None, clock=None, p=10000):
        pool, meter = fixture(protocol)
        candidate = side == "candidate"
        elapsed = (20000 if candidate else 0) if shift is None else shift
        run = pool["run"]
        run.update(run_id=side, clock_alignment_id=clock or side + " monotonic to UTC")
        if unit is not None:
            run["unit_identity_sha256"] = digest(unit)
        for name in ("start_unix_ms", "end_unix_ms"):
            run[name] += elapsed
        for key in ("counters_before", "counters_after"):
            pool[key]["unix_ms"] += elapsed
        for event in pool["events"]:
            for name in ("first_submit_unix_ms", "last_submit_unix_ms", "ack_unix_ms"):
                event[name] += elapsed
            if candidate and event["credit"] is not None:
                event["credit"] *= 2
        if unknown:
            pool["events"][0]["credit"] = None
        meter.update(run=dict(run), accuracy_ppm=p)
        watts_mw = (2700000 if candidate else 3000000) if average is None else average
        samples = (f"wall_unix_ms,power_mw\n{run['start_unix_ms']},{watts_mw}\n"
                   f"{run['start_unix_ms'] + 5000},{watts_mw}\n{run['end_unix_ms']},{watts_mw}\n").encode()
        original = raw if raw is not None else json.dumps(pool).encode()
        self.bind(side, pool, original, None if no_meter else meter, samples)

    def seal(self):
        self.pair["conditions_sha256"] = self.encode(self.root / "conditions.json", self.conditions)
        self.encode(self.root / "pair.json", self.pair)

    def run_pair(self, expected="compared", *, plan=(), exit_code=None):
        process = subprocess.run([sys.executable, str(SCRIPT), "--pair", "pair.json", "--conditions", "conditions.json",
                                  "--reference", "reference", "--candidate", "candidate", *plan], cwd=self.root,
                                 text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(process.stderr, "")
        code = {"compared": 0, "invalid": 2, "unscored": 3}[expected] if exit_code is None else exit_code
        self.assertEqual(process.returncode, code, process.stdout)
        result = json.loads(process.stdout)
        self.assertEqual(result["status"], expected)
        if expected != "compared":
            self.assertIsNone(result.get("observed_window_metrics"))
        return result

    def observation_plan(self, *, gap=5000, window=10000, exact=None):
        path = self.root / "observation-plan.json"
        plan = {
            "schema": OBSERVATION_PLAN_SCHEMA, "meter_max_gap_ms": gap, "minimum_settled_window_ms": window,
        }
        if exact is not None:
            plan["exact_settled_window_ms"] = exact
        pin = self.encode(path, plan)
        return ("--observation-plan", str(path), "--observation-plan-sha256", pin)

    def prepare_policy_pair(self, *, equal_settings=False, base_shift=0, first="reference", separation=20000,
                            candidate_duration=10000):
        self.pair["schema"] = POLICY_SCHEMA
        image = b"archived synthetic executable image"
        for index, side in enumerate(("reference", "candidate")):
            pool, meter = fixture("stratum-v2")
            run = pool["run"]
            shift = base_shift + (0 if side == first else separation)
            run_id = f"{side}-{base_shift}"
            start = run["start_unix_ms"] + shift
            duration = candidate_duration if side == "candidate" else 10000
            run.update(run_id=run_id, start_unix_ms=start, end_unix_ms=start + duration)
            credit = 2500 + 1500 * index
            capture = receipt_ledger(run, "stratum-v2", [
                ("submit", 10, {"epoch": "session", "share_id": "1", "assigned_difficulty": None}),
                ("outcome", 100, {"epoch": "session", "share_ids": ["1"], "kind": "accepted", "raw_credit": credit}),
                ("end", duration + 1000, {}),
            ])
            pool = normalize_bench_ledger(capture, run)
            meter["run"] = dict(run)
            samples = ("wall_unix_ms,power_mw\n" + "".join(
                f"{run['start_unix_ms'] + offset},{3000000 - index * 200000}\n"
                for offset in (0, duration // 2, duration)
            )).encode()
            self.bind(side, pool, capture, meter, samples)
            directory = self.root / side
            (directory / "firmware.img").write_bytes(image)
            self.pair[side]["firmware_sha256"] = digest(image)
            self.pair[side]["effective_profile_sha256"] = self.encode(directory / "effective-profile.json", dict(
                schema=PROFILE_SCHEMA, run_id=run_id, firmware_sha256=digest(image),
                settings={"frequency_mhz": 558 if equal_settings else 558 - index * 20},
            ))
        self.seal()

    def policy_series(self, firsts, *, stride=40000, separation=20000, candidate_duration=10000):
        base = self.root
        paths = []
        for index, first in enumerate(firsts):
            self.root = base / f"pair-{index}"
            for side in ("reference", "candidate"):
                (self.root / side).mkdir(parents=True)
            self.prepare_policy_pair(base_shift=stride * index, first=first, separation=separation,
                                     candidate_duration=candidate_duration)
            paths.append(dict(directory=self.root.name, pair_manifest_sha256=digest((self.root / "pair.json").read_bytes())))
        self.root = base
        self.encode(base / "series.json", {"schema": SERIES_SCHEMA, "pairs": paths})
        pool, _ = fixture()
        return pool["run"]["unit_identity_sha256"]

    def series_order(self, firsts, unit):
        schedule = {"schema": SERIES_ORDER_PLAN_SCHEMA, "pairs": [
            {"directory": f"pair-{index}", "unit_identity_sha256": unit, "first_in_time": first}
            for index, first in enumerate(firsts)
        ]}
        path = self.root / "order.json"
        pin = self.encode(path, schedule)
        return "--series-order-plan", str(path), "--series-order-plan-sha256", pin

    def run_series(self, expected, *options):
        result = subprocess.run([sys.executable, str(SCRIPT), "--series", "series.json", *options], cwd=self.root,
                                text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, {"compared": 0, "invalid": 2, "unscored": 3}[expected], result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], expected)
        return report

    def prepare_transition_pair(self, *, candidate_ack=2000, reference_ack=4000, candidate_duration=10_000,
                                candidate_grace=500, candidate_capture_end=None):
        self.pair["schema"] = TRANSITION_PAIR_SCHEMA
        for index, side in enumerate(("reference", "candidate")):
            candidate = side == "candidate"
            directory = self.root / side
            pool, meter = fixture("stratum-v2")
            duration = candidate_duration if candidate else 10_000
            grace = candidate_grace if candidate else 500
            start = pool["run"]["start_unix_ms"] + index * 20_000
            run = pool["run"] | {"run_id": side, "start_unix_ms": start, "end_unix_ms": start + duration}
            ack = candidate_ack if candidate else reference_ack
            rows = []
            if ack is not None:
                rows.extend([
                    ("submit", 100, {"epoch": "session", "share_id": "1", "assigned_difficulty": None}),
                    ("outcome", ack, {"epoch": "session", "share_ids": ["1"], "kind": "accepted", "raw_credit": 1000}),
                ])
            cutoff = candidate_capture_end if candidate and candidate_capture_end is not None else duration + grace + 1
            capture = receipt_ledger(run, "stratum-v2", rows + [("end", cutoff, {})])
            (directory / "original-pool-capture.txt").write_bytes(capture)
            samples = ("wall_unix_ms,power_mw\n" + "".join(
                f"{start + offset},{3_000_000 - index * 300_000}\n" for offset in (0, duration // 2, duration)
            )).encode()
            (directory / "meter.csv").write_bytes(samples)
            meter_pin = self.encode(directory / "meter.json", meter | {"run": run, "samples_sha256": digest(samples)})
            transition_pin = self.encode(directory / "transition.json", {
                "schema": TRANSITION_SCHEMA, "run": run, "capture_sha256": digest(capture),
                "meter_manifest_sha256": meter_pin, "ack_deadline_unix_ms": start + duration + grace,
            })
            image = ("synthetic image " + side).encode()
            (directory / "firmware.img").write_bytes(image)
            firmware = digest(image)
            self.pair[side] = {"firmware_label": side, "firmware_sha256": firmware,
                               "transition_manifest_sha256": transition_pin,
                               "effective_profile_sha256": self.encode(directory / "effective-profile.json", {
                                   "schema": PROFILE_SCHEMA, "run_id": side, "firmware_sha256": firmware,
                                   "settings": {"frequency_mhz": 500},
                               })}
            self.conditions[side] = {"run_id": side, "controls": CONTROLS}
        self.seal()

    def test_transition_pair_compares_first_acceptance_and_energy_under_same_window(self):
        self.prepare_transition_pair()
        result = self.run_pair(plan=self.observation_plan())
        metrics = result["observed_window_metrics"]
        self.assertEqual(metrics["candidate_first_pool_acceptance"]["elapsed_ms"], 2000)
        self.assertEqual(metrics["candidate_minus_reference_first_pool_acceptance_ms"], -2000)
        self.assertEqual(Decimal(metrics["candidate_minus_reference_ac_joules"]), Decimal(-3000))
        self.assertEqual(result["observation_plan"]["observed"]["candidate"]["transition_window_ms"], 10_000)

    def room_bench(self, *, candidate_samples=((0, 19000), (5000, 21000), (10000, 21000)), dwell_ms=3000):
        self.prepare_transition_pair(candidate_ack=None)
        bench = {
            "schema": ROOM_SCHEMA,
            "pair_manifest_sha256": digest((self.root / "pair.json").read_bytes()),
            "target_millicelsius": 21000, "tolerance_millicelsius": 500,
            "minimum_settling_dwell_ms": dwell_ms, "maximum_sample_gap_ms": 5000,
            "maximum_initial_delta_millicelsius": 100,
            "probe": {"source": "external_room_thermometer", "instrument_id": "fixture thermometer",
                      "calibration_id": "fixture calibration", "accuracy_millicelsius": 100},
        }
        for side, readings in (("reference", ((0, 19000), (5000, 23000), (10000, 21000))),
                               ("candidate", candidate_samples)):
            directory = self.root / side
            run = json.loads((directory / "transition.json").read_bytes())["run"]
            raw = ("wall_unix_ms,temp_millicelsius\n" + "".join(
                f"{run['start_unix_ms'] + offset},{temp}\n" for offset, temp in readings
            )).encode()
            (directory / "room.csv").write_bytes(raw)
            bench[side] = digest(raw)
        self.encode(self.root / "room.json", bench)
        return "--room-bench", "room.json"

    def test_room_bench_reports_integrated_error_and_censored_settling(self):
        result = self.run_pair(plan=self.room_bench())
        heating = result["room_heating"]
        self.assertEqual(heating["reference"]["settling_status"], "right_censored")
        self.assertEqual(heating["candidate"]["settling_status"], "observed")
        self.assertEqual(Decimal(heating["candidate"]["settling_ms"]), 4000)
        self.assertEqual(heating["candidate_minus_reference"]["max_overshoot_millicelsius"], -2000)
        self.assertIsNone(heating["candidate_minus_reference"]["settling_ms"])
        self.assertEqual(Decimal(heating["candidate_minus_reference"]["mean_absolute_error_millicelsius"]), -500)
        self.assertEqual(Decimal(heating["candidate_minus_reference"]["time_within_uncertainty_adjusted_tolerance_ms"]), 4000)
        self.assertEqual(Decimal(result["candidate"]["score"]["estimated_ac_joules"]), 27000)

    def test_room_bench_keeps_observations_when_settling_dwell_exceeds_window(self):
        result = self.run_pair(plan=self.room_bench(dwell_ms=11_000))
        heating = result["room_heating"]
        self.assertEqual(heating["candidate"]["settling_status"], "right_censored")
        self.assertEqual(heating["candidate"]["observation_window_ms"], 10_000)
        self.assertIsNone(heating["candidate_minus_reference"]["settling_ms"])
        self.assertEqual(heating["candidate_minus_reference"]["max_overshoot_millicelsius"], -2000)

    def test_room_bench_withholds_comparison_across_an_unobserved_gap(self):
        plan = self.room_bench(candidate_samples=((0, 19000), (10000, 21000)))
        result = self.run_pair("unscored", plan=plan)
        self.assertIn("candidate:room_sample_gap_exceeds_plan", result["reasons"])
        self.assertIsNone(result["room_heating"]["candidate_minus_reference"])

    def test_room_bench_requires_matched_initial_temperature(self):
        plan = self.room_bench(candidate_samples=((0, 19500), (5000, 21000), (10000, 21000)))
        result = self.run_pair("unscored", plan=plan)
        self.assertIn("initial_room_temperature_difference_exceeds_plan", result["reasons"])

    def test_room_bench_refuses_changed_capture_after_manifest_pin(self):
        plan = self.room_bench()
        capture = self.root / "candidate" / "room.csv"
        capture.write_bytes(capture.read_bytes().replace(b",21000", b",21100"))
        result = self.run_pair("invalid", plan=plan)
        self.assertIn("room thermometer CSV differs", result["reason"])

    def acoustic_bench(self, *, candidate_intervals=((0, 10000, 60000),), candidate_background=45000,
                       candidate_meter=None, background_age=1000, candidate_clock=None, prepare=True):
        if prepare:
            self.prepare_transition_pair(candidate_ack=None, reference_ack=None)
        bench = {
            "schema": ACOUSTIC_SCHEMA, "pair_manifest_sha256": digest((self.root / "pair.json").read_bytes()),
            "minimum_background_margin_millidba": 10000, "maximum_background_delta_millidba": 2000,
            "maximum_background_age_ms": 2000, "minimum_background_window_ms": 5000,
        }
        for side, blocks in (("reference", ((0, 2000, 70000), (2000, 10000, 60000))),
                             ("candidate", candidate_intervals)):
            directory = self.root / side
            run = json.loads((directory / "transition.json").read_bytes())["run"]
            start = run["start_unix_ms"]

            def capture(name, intervals):
                csv = ("start_unix_ms,end_unix_ms,laeq_millidba\n" + "".join(
                    f"{start + left},{start + right},{level}\n" for left, right, level in intervals
                )).encode()
                (directory / name).write_bytes(csv)
                return digest(csv)

            age = background_age if side == "candidate" else 1000
            ambient = candidate_background if side == "candidate" else 45000
            meter = {"source": "external_sound_level_meter", "instrument_id": "fixture SLM",
                     "calibration_id": "fixture calibration", "placement_id": "fixture mic at fixed distance",
                     "accuracy_millidba": 500}
            if side == "candidate" and candidate_meter:
                meter.update(candidate_meter)
            bench[side] = self.encode(directory / "acoustic.json", {
                "schema": CAPTURE_SCHEMA, "run_id": run["run_id"],
                "clock_alignment_id": candidate_clock if side == "candidate" and candidate_clock else run["clock_alignment_id"],
                "meter": meter, "noise_sha256": capture("acoustic.csv", blocks),
                "background_sha256": capture("acoustic-background.csv", ((-age - 5000, -age, ambient),)),
            })
        self.encode(self.root / "acoustic-bench.json", bench)
        return "--acoustic-bench", "acoustic-bench.json"

    def test_acoustic_compares_duration_weighted_energy_with_two_idle_runs(self):
        result = self.run_pair(plan=self.acoustic_bench())
        sound = result["acoustic"]
        self.assertEqual(sound["status"], "compared")
        self.assertEqual(sound["reference"]["laeq_dba"], "64.472")
        self.assertEqual(sound["candidate"]["laeq_dba"], "60.000")
        self.assertEqual(sound["candidate_minus_reference_laeq_dba"], "-4.472")
        self.assertEqual(sound["meter_accuracy_bounds_dba"], {"lower": "-5.472", "upper": "-3.471"})
        for side in ("reference", "candidate"):
            self.assertEqual(result[side]["score"]["first_pool_acceptance"]["status"], "right_censored")
            self.assertIsNone(result[side]["score"]["estimated_j_per_accepted_th"])

    def test_acoustic_incomplete_windows_leave_verified_electrical_metrics(self):
        for blocks in (((0, 2000, 60000), (5000, 10000, 60000)), ((-1, 10000, 60000),)):
            with self.subTest(blocks=blocks):
                result = self.run_pair(plan=self.acoustic_bench(candidate_intervals=blocks), exit_code=3)
                self.assertIn("candidate:sound_intervals_do_not_cover_exact_run_window", result["acoustic"]["reasons"])
                self.assertIsNone(result["acoustic"]["candidate_minus_reference_laeq_dba"])
                self.assertEqual(Decimal(result["observed_window_metrics"]["candidate_minus_reference_ac_joules"]), -3000)

    def test_acoustic_rejects_background_and_microphone_mismatches(self):
        for change, reason in (
            ({"candidate_background": 50000}, "candidate:insufficient_margin_above_background"),
            ({"candidate_background": 48000}, "background_difference_exceeds_plan"),
            ({"background_age": 2001}, "candidate:background_outside_pre_run_window"),
            ({"candidate_meter": {"placement_id": "fixture moved microphone"}}, "different_sound_meter_calibration_or_placement"),
        ):
            with self.subTest(change=change):
                result = self.run_pair(plan=self.acoustic_bench(**change), exit_code=3)
                self.assertIn(reason, result["acoustic"]["reasons"])
                self.assertIsNone(result["acoustic"]["candidate_minus_reference_laeq_dba"])

    def test_acoustic_refuses_tampered_capture_and_unaligned_clock(self):
        plan = self.acoustic_bench()
        capture = self.root / "candidate" / "acoustic.csv"
        capture.write_bytes(capture.read_bytes().replace(b",60000", b",70000"))
        self.assertIn("differs from its recorded sound capture digest", self.run_pair("invalid", plan=plan)["reason"])
        plan = self.acoustic_bench(candidate_clock="not the run clock")
        self.assertIn("does not match the run or its clock alignment", self.run_pair("invalid", plan=plan)["reason"])

    def test_acoustic_refuses_a_reused_background_even_when_correctly_pinned(self):
        args = self.acoustic_bench()
        candidate = self.root / "candidate"
        background = (self.root / "reference" / "acoustic-background.csv").read_bytes()
        (candidate / "acoustic-background.csv").write_bytes(background)
        manifest = candidate / "acoustic.json"
        capture = json.loads(manifest.read_bytes()) | {"background_sha256": digest(background)}
        plan = self.root / "acoustic-bench.json"
        bench = json.loads(plan.read_bytes()) | {"candidate": self.encode(manifest, capture)}
        self.encode(plan, bench)
        result = self.run_pair("invalid", plan=args)
        self.assertIn("sound captures must be independent", result["reason"])

    def test_room_and_acoustic_can_share_the_same_verified_pair(self):
        room_args = self.room_bench(candidate_samples=((0, 19000), (10000, 21000)))
        sound_args = self.acoustic_bench(prepare=False)
        result = self.run_pair("unscored", plan=(*room_args, *sound_args))
        self.assertEqual(result["room_heating"]["status"], "unscored")
        self.assertEqual(result["acoustic"]["status"], "compared")
        self.assertEqual(result["acoustic"]["candidate_minus_reference_laeq_dba"], "-4.472")

    def test_transition_pair_keeps_censored_run_with_zero_work_and_positive_energy(self):
        self.prepare_transition_pair(candidate_ack=None)
        result = self.run_pair()
        metrics = result["observed_window_metrics"]
        self.assertEqual(metrics["candidate_first_pool_acceptance"], {
            "status": "right_censored", "elapsed_ms": None, "observation_window_ms": 10_000,
        })
        self.assertIsNone(metrics["candidate_minus_reference_first_pool_acceptance_ms"])
        self.assertEqual(Decimal(result["candidate"]["score"]["estimated_ac_joules"]), 27_000)
        self.assertIsNone(result["candidate"]["score"]["estimated_j_per_accepted_th"])

    def test_transition_pair_separates_missing_capture_from_no_accepted_share(self):
        self.prepare_transition_pair(candidate_capture_end=5000)
        result = self.run_pair("unscored")
        self.assertIn("candidate:pool_capture_does_not_cover_outcome_deadline", result["reasons"])
        self.assertEqual(result["candidate"]["score"]["first_pool_acceptance"]["status"], "unobserved")

    def test_transition_pair_refuses_unmatched_intervals_and_changed_manifest(self):
        self.prepare_transition_pair(candidate_duration=11_000, candidate_grace=1000)
        result = self.run_pair("unscored")
        self.assertEqual(result["reasons"], ["different_transition_windows", "different_transition_ack_grace_periods"])
        path = self.root / "candidate/transition.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.assertIn("transition.json does not match", self.run_pair("invalid")["reason"])

    def test_compares_verified_distinct_policies_of_same_image_and_derives_v2_credit(self):
        self.prepare_policy_pair()
        result = self.run_pair()
        self.assertEqual(result["schema"], POLICY_SCHEMA)
        self.assertEqual(result["reference"]["firmware_sha256"], result["candidate"]["firmware_sha256"])
        self.assertEqual(Decimal(result["candidate"]["score"]["total_accepted_difficulty"]), 4000)
        self.assertEqual(result["candidate"]["effective_profile"]["frequency_mhz"], 538)

    def test_policy_ab_rejects_semantically_identical_profiles_and_mutated_artifacts(self):
        self.prepare_policy_pair(equal_settings=True)
        self.assertIn("same_effective_policy", self.run_pair("unscored")["reasons"])
        (self.root / "candidate/firmware.img").write_bytes(b"another image")
        self.assertIn("firmware.img does not match", self.run_pair("invalid")["reason"])

    def test_policy_ab_rejects_rewritten_pool_receipts_and_profile(self):
        self.prepare_policy_pair()
        profile = self.root / "candidate/effective-profile.json"
        saved = profile.read_bytes()
        profile.write_bytes(saved + b" ")
        self.assertIn("effective-profile.json does not match", self.run_pair("invalid")["reason"])
        profile.write_bytes(saved)
        pool_path = self.root / "candidate/pool.json"
        pool = json.loads(pool_path.read_bytes())
        pool["events"][0]["credit"] += 1
        self.pair["candidate"]["pool_manifest_sha256"] = self.encode(pool_path, pool)
        self.seal()
        self.assertIn("disagrees with its source ledger", self.run_pair("invalid")["reason"])

    def test_pinned_observation_plan_checks_both_matched_windows(self):
        self.prepare_policy_pair()
        args = self.observation_plan()
        report = self.run_pair(plan=args)
        plan = report.pop("observation_plan")
        self.assertEqual(report, self.run_pair())
        self.assertTrue(plan["passed"])
        self.assertEqual(plan["sha256"], args[-1])
        for side in ("reference", "candidate"):
            self.assertEqual(plan["observed"][side], {
                "settled_window_ms": 10000, "meter_max_gap_ms": 5000, "meter_sample_count": 3,
            })
        shortened = self.run_pair("unscored", plan=self.observation_plan(window=10001))
        self.assertFalse(shortened["observation_plan"]["passed"])
        self.assertEqual(shortened["reasons"], ["reference:observation_plan_window_too_short",
                                                 "candidate:observation_plan_window_too_short"])

    def test_observation_plan_refuses_missing_interior_sample_with_a_relaxed_run_manifest(self):
        self.prepare_policy_pair()
        meter_path = self.root / "candidate/meter.json"
        samples_path = self.root / "candidate/meter.csv"
        header, first, _, last = samples_path.read_bytes().splitlines(keepends=True)
        sparse = header + first + last
        samples_path.write_bytes(sparse)
        meter = json.loads(meter_path.read_bytes())
        meter.update(max_gap_ms=10000, samples_sha256=digest(sparse))
        self.pair["candidate"]["meter_manifest_sha256"] = self.encode(meter_path, meter)
        self.seal()

        self.assertEqual(self.run_pair()["candidate"]["score"]["meter_sample_count"], 2)
        result = self.run_pair("unscored", plan=self.observation_plan())
        self.assertEqual(result["reasons"], ["candidate:observation_plan_meter_gap_exceeded"])
        self.assertEqual(result["observation_plan"]["observed"]["candidate"]["meter_max_gap_ms"], 10000)
        self.assertFalse(result["observation_plan"]["passed"])

    def test_invalid_observation_plan_pin_or_bounds_are_refused(self):
        self.prepare_policy_pair()
        args = self.observation_plan()
        reason = self.run_pair("invalid", plan=(*args[:-1], "0" * 64))["reason"]
        self.assertIn("observation-plan.json does not match its recorded manifest digest", reason)
        reason = self.run_pair("invalid", plan=self.observation_plan(gap=0))["reason"]
        self.assertIn("observation plan maximum meter gap", reason)
        reason = self.run_pair("invalid", plan=self.observation_plan(exact=9999))["reason"]
        self.assertIn("observation plan exact settled window", reason)

    def test_exact_window_plan_rejects_an_unbalanced_pair_duration(self):
        self.prepare_policy_pair(candidate_duration=5000)
        self.run_pair(plan=self.observation_plan(window=5000))
        result = self.run_pair("unscored", plan=self.observation_plan(window=5000, exact=10000))
        self.assertEqual(result["reasons"], ["candidate:observation_plan_window_not_exact_duration"])
        self.assertEqual(result["observation_plan"]["observed"]["candidate"]["settled_window_ms"], 5000)

    def test_same_unit_series_scores_repetitions_and_refuses_reused_captures(self):
        series_root = self.root
        pairs = []
        for index in range(4):
            self.root = series_root / f"pair-{index}"
            for side in ("reference", "candidate"):
                (self.root / side).mkdir(parents=True)
            self.prepare_policy_pair(base_shift=40_000 * index)
            pairs.append(dict(directory=self.root.name, pair_manifest_sha256=digest((self.root / "pair.json").read_bytes())))
        self.encode(series_root / "series.json", dict(schema=SERIES_SCHEMA, pairs=pairs))
        cli = [sys.executable, str(SCRIPT), "--series", "series.json"]
        process = subprocess.run(cli, cwd=series_root, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        report = json.loads(process.stdout)
        self.assertEqual(report["equal_unit_weighted_ratio"]["samples"], 1)
        (unit,) = report["per_unit"].values()
        self.assertEqual(unit["samples"], 4)
        self.assertIsNotNone(unit["bootstrap_95_percent_interval"])
        plan = self.observation_plan()
        process = subprocess.run([*cli, *plan], cwd=series_root, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        strict = json.loads(process.stdout)
        self.assertEqual(strict.pop("observation_plan")["sha256"], plan[-1])
        for row in strict["pairs"]:
            self.assertEqual(row.pop("observation_plan_observed")["candidate"]["meter_max_gap_ms"], 5000)
        self.assertEqual(strict, report)
        self.encode(series_root / "series.json", dict(schema=SERIES_SCHEMA, pairs=[pairs[0], pairs[0]]))
        process = subprocess.run(cli, cwd=series_root, text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(process.returncode, 2, process.stdout + process.stderr)
        self.assertIn("reused a run or independent capture", json.loads(process.stdout)["reason"])

    def test_counterbalanced_series_matches_pinned_unit_pair_set_and_measured_order(self):
        unit = self.policy_series(("reference", "candidate"))
        options = self.series_order(("reference", "candidate"), unit)
        accepted = self.run_series("compared", *options)
        order = accepted.pop("series_order_plan")
        self.assertTrue(order["passed"])
        self.assertEqual(order["sha256"], options[-1])
        self.assertEqual([row["first_in_time"] for row in order["observed"]], ["reference", "candidate"])
        self.assertEqual(accepted, self.run_series("compared"))

        wrong_unit = self.run_series("unscored", *self.series_order(("reference", "candidate"), "0" * 64))
        self.assertIsNone(wrong_unit["equal_unit_weighted_ratio"])
        self.assertEqual(wrong_unit["reasons"], ["pair-0:series_order_plan_unit_mismatch",
                                                 "pair-1:series_order_plan_unit_mismatch"])
        path = self.root / "order.json"
        incomplete = json.loads(path.read_bytes())
        incomplete["pairs"][1]["directory"] = "unmeasured-pair"
        incomplete["pairs"][0]["unit_identity_sha256"] = unit
        incomplete["pairs"][1]["unit_identity_sha256"] = unit
        mismatch = self.run_series("unscored", *options[:-1], self.encode(path, incomplete))
        self.assertEqual(mismatch["reasons"], ["series_order_plan_pair_set_mismatch"])

        incomplete["pairs"][1].update(directory="pair-1", unit_identity_sha256="0" * 64)
        mixed_units = self.run_series("invalid", *options[:-1], self.encode(path, incomplete))
        self.assertIn("candidate-first pairs on each unit", mixed_units["reason"])

    def test_same_order_measured_pairs_are_unscored_against_counterbalanced_plan(self):
        unit = self.policy_series(("reference", "reference"))
        options = self.series_order(("reference", "candidate"), unit)
        report = self.run_series("unscored", *options)
        self.assertFalse(report["series_order_plan"]["passed"])
        self.assertIsNone(report["equal_unit_weighted_ratio"])
        self.assertIsNone(report["per_unit"])
        self.assertEqual(report["reasons"], ["pair-1:series_order_plan_first_run_mismatch"])
        self.assertIn("recorded manifest digest", self.run_series("invalid", *options[:-1], "0" * 64)["reason"])
        self.assertIn("equal reference-first and candidate-first",
                      self.run_series("invalid", *self.series_order(("reference", "reference"), unit))["reason"])

    def test_exact_window_plan_keeps_counterbalanced_but_cropped_series_unscored(self):
        unit = self.policy_series(("reference", "candidate"), candidate_duration=5000)
        order = self.series_order(("reference", "candidate"), unit)
        self.run_series("compared", *order, *self.observation_plan(window=5000))
        report = self.run_series("unscored", *order, *self.observation_plan(window=5000, exact=10000))
        self.assertTrue(report["series_order_plan"]["passed"])
        self.assertIsNone(report["equal_unit_weighted_ratio"])
        self.assertIsNone(report["per_unit"])
        failed = report["observation_plan"]["failed_pairs"]
        self.assertEqual(set(failed), {"pair-0", "pair-1"})
        for row in failed.values():
            self.assertEqual(row["reasons"], ["candidate:observation_plan_window_not_exact_duration"])
            self.assertEqual(row["observed"]["candidate"]["settled_window_ms"], 5000)

    def test_series_order_plan_rejects_interleaved_pairs_even_with_matching_first_sides(self):
        unit = self.policy_series(("reference", "candidate"), stride=20000, separation=40000)
        report = self.run_series("unscored", *self.series_order(("reference", "candidate"), unit))
        self.assertIsNone(report["equal_unit_weighted_ratio"])
        self.assertEqual(report["reasons"], ["pair-1:series_order_plan_pairs_interleaved_or_out_of_order"])

    def test_scores_wall_power_and_accepted_work_from_each_original(self):
        self.synthetic("reference")
        self.synthetic("candidate")
        self.seal()
        result = self.run_pair()
        self.assertEqual(result["reference"]["score"]["run"]["scope"], "synthetic")
        values = result["observed_window_metrics"]
        self.assertEqual(Decimal(values["reference"]["wall_watts"]), 3000)
        self.assertEqual(Decimal(values["candidate"]["wall_watts"]), 2700)
        changes = values["candidate_change_percent"]
        self.assertEqual(Decimal(changes["wall_watts"]), -10)
        self.assertEqual(Decimal(changes["accepted_th_per_s"]), 100)
        self.assertAlmostEqual(Decimal(changes["j_per_accepted_th"]), -55, places=25)
        bounds = values["candidate_to_reference_efficiency_ratio_meter_accuracy_only"]
        self.assertLess(Decimal(bounds["lower"]), Decimal("0.45"))
        self.assertGreater(Decimal(bounds["upper"]), Decimal("0.45"))

    def test_scores_v2_in_reverse_run_order_and_reports_unbounded_interval(self):
        self.synthetic("reference", protocol="stratum-v2", shift=20000, p=1000000)
        self.synthetic("candidate", protocol="stratum-v2", shift=0)
        self.seal()
        result = self.run_pair()
        self.assertIsNone(result["candidate"]["score"]["share_sampling_rse_approx"])
        self.assertIsNone(result["observed_window_metrics"]["candidate_to_reference_efficiency_ratio_meter_accuracy_only"]["upper"])

    def test_pair_rejects_a_manifest_replacement_even_with_valid_capture_fields(self):
        self.synthetic("reference")
        self.synthetic("candidate")
        self.seal()
        path = self.root / "candidate/pool.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertIn("pool.json does not match", self.run_pair("invalid")["reason"])

    def test_conditions_replacement_and_crossed_run_bindings(self):
        self.synthetic("reference")
        self.synthetic("candidate")
        self.seal()
        path = self.root / "conditions.json"
        self.conditions["candidate"]["run_id"] = "reference"
        self.encode(path, self.conditions)
        self.assertIn("conditions.json does not match", self.run_pair("invalid")["reason"])
        self.seal()
        self.assertIn("identifies a different run", self.run_pair("invalid")["reason"])

    def test_refuses_non_independent_or_unmatched_results(self):
        original = b"held original bytes reused by both runs"
        self.synthetic("reference", raw=original)
        self.synthetic("candidate", raw=original, unit=b"different", shift=5000, protocol="stratum-v2", unknown=True)
        self.conditions["candidate"]["controls"]["ac_supply"] = "different supply"
        self.seal()
        report = self.run_pair("unscored")
        self.assertEqual(set(report["reasons"]), {"reused_capture_bytes", "different_units", "overlapping_windows",
                                                 "different_pool_protocols", "different_operating_conditions",
                                                 "candidate:unknown_accepted_pool_credit"})

    def test_zero_meter_value_with_accepted_work_cannot_produce_a_comparison(self):
        self.synthetic("reference", average=0)
        self.synthetic("candidate")
        self.seal()
        self.assertIn("power must be positive", self.run_pair("invalid")["reason"])

    def test_meter_pair_is_pinned_and_an_unbound_meter_is_refused(self):
        self.synthetic("reference")
        self.synthetic("candidate")
        self.pair["candidate"]["meter_manifest_sha256"] = None
        self.seal()
        self.assertIn("without a pinned meter", self.run_pair("invalid")["reason"])
        shutil.copyfile(self.root / "reference/meter.json", self.root / "candidate/meter.json")
        self.pair["candidate"]["meter_manifest_sha256"] = self.pair["reference"]["meter_manifest_sha256"]
        self.seal()
        self.assertIn("pool and meter run", self.run_pair("invalid")["reason"])

    def test_retained_physical_logs_do_not_compare_without_instrumentation(self):
        # FU-14: only a clean public export lacking the private docs/dev tree
        # may skip the retained physical-capture control; partial internal
        # inputs or digest drift remain hard failures.
        if not (REPO / "docs" / "dev").is_dir():
            self.skipTest("public export without internal docs/dev retained-capture corpus")
        inputs = (
            ("reference", ""
             "dcentos-am3bb-thermal-supervisor-accepted-79-20260514T0005Z.log",
             "e8d1bc0bcb56e1875e51de5b95f001a2e542a7bb488e0add6e6f53fe4cc38b37",
             "",
             "2026-05-14T00:05:17.533184Z", "2026-05-14T00:08:05.694079Z"),
            ("candidate", ""
             "wave54-DCENT_OS-MINING-on-25-20260524.log",
             "df0327752a1a62661dcfb276ec5698f058c3a7ceae25c81decd7b1572541cda3",
             "",
             "2026-05-24T15:53:42.247999Z", "2026-05-24T15:57:02.271008Z"),
        )
        for side, relative, pin, source_id, start, end in inputs:
            original = (REPO / relative).read_bytes()
            self.assertEqual(digest(original), pin)
            pool, _ = fixture()
            pool["run"].update(run_id="retained " + side, scope="physical",
                               unit_identity_sha256=digest((REPO / source_id).read_bytes()),
                               start_unix_ms=unix_ms(start), end_unix_ms=unix_ms(end))
            pool.update(coverage="partial", counters_before=None, counters_after=None, events=[])
            self.bind(side, pool, original, firmware=False, controls=dict.fromkeys(CONTROLS))
        self.seal()
        self.assertEqual(set(self.run_pair("unscored")["reasons"]), {
            "different_units", "operating_conditions_missing", "firmware_identity_missing",
            "reference:missing_external_ac_meter", "candidate:missing_external_ac_meter",
        })


if __name__ == "__main__":
    unittest.main()
