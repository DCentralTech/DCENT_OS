#!/usr/bin/env python3
"""Offline CLI tests for matching AC energy and accepted pool work."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from score_wall_work import AVAILABILITY_SCHEMA, LEDGER_SCHEMA, TRANSITION_SCHEMA

SCRIPT = Path(__file__).resolve().with_name("score_wall_work.py")
REPO = SCRIPT.parents[3]
SCHEMA = "dcentos-wall-work-join/v1"
START = 1_800_000_000_000
END = START + 10_000
METER_SAMPLES = (
    f"wall_unix_ms,power_mw\n{START},3000000\n{START + 4_000},3200000\n{END},2800000\n"
).encode("ascii")
V1_CAPTURE_SCHEMA = "dcentos-stratum-v1-bench-events/v1"


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def outcome(receipt_id, kind, first_ms, last_ms, ack_ms, count, credit):
    return {
        "receipt_id": receipt_id,
        "kind": kind,
        "first_submit_unix_ms": START + first_ms,
        "last_submit_unix_ms": START + last_ms,
        "ack_unix_ms": START + ack_ms,
        "count": count,
        "credit": credit,
    }


def fixture(protocol="stratum-v1"):
    run = {
        "run_id": "synthetic-" + protocol,
        "unit_identity_sha256": digest(b"Synthetic unit"),
        "clock_alignment_id": "synthetic-clock",
        "scope": "synthetic",
        "start_unix_ms": START,
        "end_unix_ms": END,
    }
    before = {"epoch": "pool-session-1", "unix_ms": START, "accepted": 20, "rejected": 3, "stale": 2}
    if protocol == "stratum-v1":
        events = [
            outcome("1/request-1", "accepted", 1_000, 1_000, 2_500, 1, 100000.25),
            outcome("1/request-2", "rejected", 3_000, 3_000, 3_100, 1, None),
            outcome("1/request-3", "stale", 4_000, 4_000, 4_100, 1, None),
            outcome("1/request-4", "accepted", 5_000, 5_000, 7_000, 1, 150000),
        ]
        after = before | {"unix_ms": END, "accepted": 22, "rejected": 4, "stale": 3}
    else:
        events = [
            outcome("1/channel-1/last-19", "accepted", 800, 1_400, 3_000, 2, 250000),
            outcome("1/channel-1/last-20", "accepted", 4_800, 4_800, 7_600, 1, 50000),
        ]
        after = before | {"unix_ms": END, "accepted": 23}
    pool = {
        "schema": SCHEMA,
        "run": run,
        "protocol": protocol,
        "coverage": "complete_correlated_outcomes",
        "counters_before": before,
        "counters_after": after,
        "events": events,
    }
    meter = {
        "schema": SCHEMA,
        "run": dict(run),
        "source": "external_ac_true_power",
        "instrument_id": "synthetic-instrument",
        "calibration_id": "synthetic-calibration",
        "max_gap_ms": 6_000,
        "accuracy_ppm": 10_000,
        "samples_sha256": digest(METER_SAMPLES),
    }
    return pool, meter


def unix_ms(stamp: str) -> int:
    delta = datetime.fromisoformat(stamp) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86_400 + delta.seconds) * 1_000 + delta.microseconds // 1_000


def receipt_ledger(run, protocol, rows):
    rows = [("start", -1, {"schema": LEDGER_SCHEMA, "protocol": protocol}), *rows]
    return "".join(
        json.dumps(dict(event=event, sequence=sequence, unix_ms=run["start_unix_ms"] + elapsed) | fields) + "\n"
        for sequence, (event, elapsed, fields) in enumerate(rows, 1)
    ).encode()


class WallWorkCliTests(unittest.TestCase):
    def score_transition(self, rows, *, protocol="stratum-v2", power=(2000, 0, 0, 4000), expected=0, intervals=None):
        pool, meter = fixture(protocol)
        run = pool["run"]
        capture = receipt_ledger(run, protocol, rows)
        samples = ("wall_unix_ms,power_mw\n" + "".join(
            f"{START + offset},{value}\n" for offset, value in zip((0, 2500, 7500, 10000), power)
        )).encode()
        meter["samples_sha256"] = digest(samples)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "capture.jsonl").write_bytes(capture)
            (path / "meter.csv").write_bytes(samples)
            meter_json = json.dumps(meter).encode()
            (path / "meter.json").write_bytes(meter_json)
            manifest = dict(schema=TRANSITION_SCHEMA, run=run, capture_sha256=digest(capture),
                            meter_manifest_sha256=digest(meter_json), ack_deadline_unix_ms=END + 500)
            cli = [sys.executable, str(SCRIPT), "--transition", "transition.json", "--pool-capture",
                   "capture.jsonl", "--meter", "meter.json", "--meter-csv", "meter.csv"]
            if intervals is not None:
                trace = json.dumps(dict(schema=AVAILABILITY_SCHEMA, run=run, intervals=[
                    dict(start_unix_ms=START + begin, end_unix_ms=START + end, state=state)
                    for begin, end, state in intervals
                ])).encode()
                (path / "availability.json").write_bytes(trace)
                manifest["availability_sha256"] = digest(trace)
                cli.extend(("--availability", "availability.json"))
            (path / "transition.json").write_text(json.dumps(manifest))
            process = subprocess.run(cli, cwd=path, text=True, capture_output=True, timeout=15, check=False)
            self.assertEqual(process.returncode, expected, process.stdout + process.stderr)
            return json.loads(process.stdout)

    def test_transition_counts_delayed_ack_and_reused_submit_ids_across_epochs(self):
        result = self.score_transition([
            ("submit", 1000, {"epoch": "old", "share_id": "1", "assigned_difficulty": None}),
            ("submit", 9000, {"epoch": "new", "share_id": "1", "assigned_difficulty": None}),
            ("outcome", 9500, {"epoch": "new", "share_ids": ["1"], "kind": "rejected", "raw_credit": None}),
            ("outcome", 10200, {"epoch": "old", "share_ids": ["1"], "kind": "accepted", "raw_credit": 1000}),
            ("end", 10700, {}),
        ])
        self.assertEqual(result["outcomes"], {"accepted": 1, "stale": 0, "rejected": 1})
        self.assertEqual(result["acknowledged_after_window"], 1)
        self.assertEqual(result["first_pool_acceptance"], {
            "status": "right_censored", "elapsed_ms": None, "observation_window_ms": 10_000,
        })
        self.assertEqual(result["unanswered"], 0)
        self.assertEqual(Decimal(result["rejected_percent_of_submits"]), 50)
        self.assertEqual(Decimal(result["estimated_ac_joules"]), Decimal("7.5"))
        self.assertEqual(result["zero_power_sample_interval_ms"], 5000)
        self.assertIsNotNone(result["estimated_j_per_accepted_th"])

    def test_transition_keeps_no_work_energy_and_explicit_unanswered_shares(self):
        empty = self.score_transition([("end", 10700, {})], power=(0, 0, 0, 0))
        self.assertEqual(Decimal(empty["estimated_ac_joules"]), 0)
        self.assertEqual(empty["zero_power_sample_interval_ms"], 10000)
        self.assertIsNone(empty["estimated_j_per_accepted_th"])
        result = self.score_transition([
            ("submit", 1000, {"epoch": "old", "share_id": "1", "assigned_difficulty": None}),
            ("submit", 2500, {"epoch": "old", "share_id": "2", "assigned_difficulty": None}),
            ("outcome", 10600, {"epoch": "old", "share_ids": ["1"], "kind": "accepted", "raw_credit": 10}),
            ("end", 10700, {}),
        ], expected=3)
        self.assertEqual(result["unanswered"], 2)
        self.assertEqual(result["acknowledged_after_deadline"], 1)
        self.assertEqual(Decimal(result["estimated_ac_joules"]), Decimal("7.5"))
        self.assertIsNone(result["estimated_j_per_accepted_th"])

    def test_transition_availability_includes_powered_product_outages_and_unobserved_time(self):
        result = self.score_transition([("end", 10700, {})], intervals=[
            (0, 2000, "available"), (2000, 4000, "product_unavailable"),
            (4000, 9000, "planned_outage"), (9000, 10000, "unobserved"),
        ])
        self.assertEqual(result["availability"]["duration_ms"]["product_unavailable"], 2000)
        self.assertEqual(Decimal(result["availability"]["observed_available_lower_bound_pct"]), 20)
        self.assertIsNone(result["availability"]["available_pct"])
        invalid = self.score_transition([("end", 10700, {})], intervals=[
            (0, 2000, "available"), (3000, 10000, "product_unavailable"),
        ], expected=2)
        self.assertIn("contiguous", invalid["reason"])

    def test_transition_refuses_credit_without_submit_and_withholds_cross_window_batch_credit(self):
        invalid = self.score_transition([
            ("outcome", 500, {"epoch": "old", "share_ids": ["1"], "kind": "accepted", "raw_credit": 256}),
            ("end", 10700, {}),
        ], expected=2)
        self.assertIn("unique", invalid["reason"])
        result = self.score_transition([
            ("submit", 0, {"epoch": "old", "share_id": "1", "assigned_difficulty": None}),
            ("submit", 10000, {"epoch": "old", "share_id": "2", "assigned_difficulty": None}),
            ("outcome", 10100, {"epoch": "old", "share_ids": ["1", "2"], "kind": "accepted", "raw_credit": 256}),
            ("end", 10700, {}),
        ], expected=3)
        self.assertEqual(result["outcomes"]["accepted"], 1)
        self.assertEqual(result["accepted_unknown_count"], 1)
        self.assertIsNone(result["estimated_j_per_accepted_th"])

    def normalize_proxy(self, path, rows, run, *, invalid=None):
        capture = path / "proxy.jsonl"
        capture.write_bytes(b"".join(
            (json.dumps(dict(
                event=event, sequence=sequence, unix_ms=START + offset,
            ) | fields) + "\n").encode()
            for sequence, (event, offset, fields) in enumerate(rows, 1)
        ))
        run_path = path / "run.json"
        run_path.write_text(json.dumps(run))
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--normalize-stratum-v1", str(run_path),
             "--pool-capture", str(capture)],
            cwd=path, text=True, capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(proc.stderr, "")
        self.assertEqual(proc.returncode, 2 if invalid else 0, proc.stdout)
        manifest = json.loads(proc.stdout)
        if invalid:
            self.assertIn(invalid, manifest["reason"])
        return capture, manifest

    def test_proxy_normalizes_out_of_order_outcomes_and_checks_manifest_custody(self):
        pool, meter = fixture()
        rows = [
            ("start", -1_000, {"schema": V1_CAPTURE_SCHEMA}),
            ("submit", -500, {"share": 1}),
            ("outcome", -200, {"share": 1, "kind": "stale", "credit": None}),
            ("submit", 1_000, {"share": 2}),
            ("submit", 2_000, {"share": 3}),
            ("outcome", 2_500, {"share": 3, "kind": "accepted", "credit": 1024.1}),
            ("outcome", 3_000, {"share": 2, "kind": "accepted", "credit": 256}),
            ("submit", 4_000, {"share": 4}),
            ("outcome", 5_000, {"share": 4, "kind": "rejected", "credit": None}),
            ("submit", 10_001, {"share": 5}),
            ("end", 10_002, {}),
        ]
        with tempfile.TemporaryDirectory() as directory:
            capture, normalized = self.normalize_proxy(Path(directory), rows, pool["run"])
            result = self.run_cli(normalized, meter, capture=capture)
            self.assertEqual(result["outcomes"], {"accepted": 2, "rejected": 1, "stale": 0})
            self.assertEqual(Decimal(result["total_accepted_difficulty"]), Decimal("1280.1"))
            self.assertEqual(normalized["counters_before"]["stale"], 1)
            self.assertEqual(normalized["counters_after"]["stale"], 1)
            normalized["events"][1]["credit"] = 1024
            self.run_cli(
                normalized, meter, capture=capture, expected_status="invalid",
                reason="disagrees with its Stratum V1 capture",
            )

    def test_proxy_unsettled_windows_and_unknown_credit_cannot_score(self):
        pool, meter = fixture()
        header = ("start", -1_000, {"schema": V1_CAPTURE_SCHEMA})
        footer = ("end", 11_000, {})
        for rows in (
            [header, ("submit", -1, {"share": 1}),
             ("outcome", 1, {"share": 1, "kind": "accepted", "credit": 2}), footer],
            [header, ("submit", 1, {"share": 1}),
             ("outcome", 10_000, {"share": 1, "kind": "stale", "credit": None}), footer],
            [header, ("submit", 1, {"share": 1}), footer],
            [header],
        ):
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as directory:
                capture, normalized = self.normalize_proxy(Path(directory), rows, pool["run"])
                self.assertEqual(normalized["coverage"], "partial")
                self.run_cli(
                    normalized, meter, capture=capture, expected_status="unscored",
                    reason="incomplete_pool_receipts",
                )
        with tempfile.TemporaryDirectory() as directory:
            rows = [
                header, ("submit", 1, {"share": 1}),
                ("outcome", 2, {"share": 1, "kind": "accepted", "credit": None}), footer,
            ]
            capture, normalized = self.normalize_proxy(Path(directory), rows, pool["run"])
            self.run_cli(
                normalized, meter, capture=capture, expected_status="unscored",
                reason="unknown_accepted_pool_credit",
            )

    def test_proxy_refuses_clock_regression_and_invalid_share_records(self):
        pool, _ = fixture()
        header = ("start", 0, {"schema": V1_CAPTURE_SCHEMA})
        submit = ("submit", 1, {"share": 1})
        accept = ("outcome", 2, {"share": 1, "kind": "accepted", "credit": 256})
        for rows, reason in (
            ([header, ("submit", -1, {"share": 1})], "clock regressed"),
            ([header, ("submit", 1, {"share": 2})], "not consecutive"),
            ([header, accept], "lacks a unique submit"),
            ([header, submit, accept, accept], "lacks a unique submit"),
            ([header, ("end", 1, {}), accept], "after Stratum V1 capture end"),
            ([header, ("submit", 1, {"share": 1, "sequence": 3})], "gap or duplicate"),
            ([header, submit, ("outcome", 2, {
                "share": 1, "kind": "accepted", "credit": True,
            })], "requires submitted assigned difficulty"),
        ):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                self.normalize_proxy(Path(directory), rows, pool["run"], invalid=reason)

    def run_cli(
        self,
        pool,
        meter=None,
        samples=METER_SAMPLES,
        *,
        capture=None,
        patch_pool=None,
        expected_status="scored",
        reason=None,
    ):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            if capture is None:
                capture = scratch / "pool-origin.json"
                capture.write_text(json.dumps({"synthetic": True, "events": pool["events"]}))
            pool = pool | {"capture_sha256": digest(capture.read_bytes())}
            if patch_pool is not None:
                pool.update(patch_pool)
            (scratch / "pool.json").write_text(json.dumps(pool))
            command = [
                sys.executable, str(SCRIPT), "--pool", "pool.json", "--pool-capture", str(capture),
            ]
            if meter is not None:
                (scratch / "meter.json").write_text(json.dumps(meter))
                (scratch / "meter.csv").write_bytes(samples)
                command.extend(("--meter", "meter.json", "--meter-csv", "meter.csv"))
            env = os.environ.copy()
            env.pop("PYTHONPATH", None)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            process = subprocess.run(
                command, cwd=scratch, env=env, text=True, capture_output=True, timeout=15, check=False,
            )
        self.assertEqual(process.stderr, "")
        self.assertEqual(
            process.returncode, {"scored": 0, "invalid": 2, "unscored": 3}[expected_status], process.stdout,
        )
        result = json.loads(process.stdout)
        self.assertEqual(result["status"], expected_status)
        if reason is not None:
            self.assertIn(reason, result["reason"])
        if expected_status != "scored":
            self.assertIsNone(result.get("estimated_j_per_accepted_th"))
        return result

    def test_v1_uses_exact_assigned_targets_across_a_change(self):
        pool, meter = fixture()
        result = self.run_cli(pool, meter)
        work = Decimal("250000.25") * 2**32 / 10**12
        self.assertEqual(result["run"]["scope"], "synthetic")
        self.assertEqual(result["outcomes"], {"accepted": 2, "rejected": 1, "stale": 1})
        self.assertEqual(Decimal(result["estimated_ac_joules"]), 30400)
        self.assertEqual(Decimal(result["estimated_accepted_th"]), work)
        self.assertAlmostEqual(Decimal(result["estimated_j_per_accepted_th"]), 30400 / work, places=25)
        self.assertGreater(Decimal(result["share_sampling_rse_approx"]), 0)

    def test_v2_credits_each_raw_batch_once(self):
        pool, meter = fixture("stratum-v2")
        result = self.run_cli(pool, meter)
        self.assertEqual(result["outcomes"], {"accepted": 3, "rejected": 0, "stale": 0})
        self.assertEqual(Decimal(result["total_accepted_difficulty"]), 300000)
        self.assertIsNone(result["share_sampling_rse_approx"])

    def test_unknown_credit_blocks_the_whole_estimate(self):
        for protocol, credit, legacy in (
            ("stratum-v1", None, False), ("stratum-v2", 0, False), ("stratum-v2", None, True),
        ):
            with self.subTest(protocol=protocol, credit=credit, legacy=legacy):
                pool, meter = fixture(protocol)
                first = pool["events"][0]
                first["credit"] = credit
                if legacy:
                    first.update(count=1, last_submit_unix_ms=first["first_submit_unix_ms"])
                    pool["counters_after"]["accepted"] -= 1
                result = self.run_cli(pool, meter, expected_status="unscored", reason="unknown_accepted")
                self.assertEqual(result["accepted_unknown_count"], first["count"])
                self.assertEqual(result["known_accepted_difficulty"], "150000" if protocol == "stratum-v1" else "50000")
                self.assertIsNone(result["total_accepted_difficulty"])

    def test_pool_and_meter_must_identify_the_same_run(self):
        pool, meter = fixture()
        for key, different in {
            "run_id": "another-run",
            "unit_identity_sha256": digest(b"Another unit"),
            "clock_alignment_id": "different-clock",
            "scope": "physical",
            "end_unix_ms": END + 1,
        }.items():
            with self.subTest(field=key):
                wrong = meter | {"run": meter["run"] | {key: different}}
                self.run_cli(pool, wrong, expected_status="invalid", reason="run, unit, clock")

    def test_refuses_incomplete_or_wrong_meter_evidence(self):
        pool, meter = fixture()
        head, first, middle, last = METER_SAMPLES.splitlines(keepends=True)
        for samples, reason in (
            (head, "has no observations"),
            (head + first + middle, "both interval boundaries"),
            (head + first + last, "declared coverage bound"),
            (head + first + last + middle, "strictly increasing"),
            (METER_SAMPLES.replace(b"power_mw", b"power_w"), "header is not canonical"),
            (head + b'"' + first + middle + last, "CSV syntax is invalid"),
            (head + first[:-1] + b"\v" + middle + last, "field count"),
        ):
            with self.subTest(reason=reason):
                revised = meter | {"samples_sha256": digest(samples)}
                self.run_cli(pool, revised, samples, expected_status="invalid", reason=reason)
        self.run_cli(
            pool, meter, METER_SAMPLES.replace(b"3200000", b"3200001"),
            expected_status="invalid", reason="capture digest",
        )
        self.run_cli(
            pool, meter | {"source": "miner_psu_estimate"},
            expected_status="invalid", reason="independent AC true-power",
        )
        self.run_cli(pool, expected_status="unscored", reason="missing_external_ac_meter")

    def test_counter_reset_duplicates_and_boundary_crossings_are_invalid(self):
        pool, meter = fixture()
        for change, reason in (
            (lambda p: p["counters_after"].update(epoch="other"), "counter epoch changed"),
            (lambda p: p["counters_before"].update(unix_ms=START + 1), "outside its declared boundary"),
            (lambda p: p["counters_after"].update(accepted=19), "counter regressed"),
            (lambda p: p["events"].pop(), "counters do not match"),
            (lambda p: p["events"].append(p["events"][0]), "duplicate pool receipt"),
            (lambda p: p["events"][1].update(credit=1), "cannot carry accepted credit"),
            (lambda p: p["events"][-1].update(ack_unix_ms=END), "crosses the measurement interval"),
        ):
            with self.subTest(reason=reason):
                wrong = copy.deepcopy(pool)
                change(wrong)
                self.run_cli(wrong, meter, expected_status="invalid", reason=reason)
        pool, meter = fixture("stratum-v2")
        pool["events"][0]["first_submit_unix_ms"] = START - 1
        self.run_cli(pool, meter, expected_status="invalid", reason="crosses the measurement interval")

    def test_complete_pool_receipts_are_validated_without_an_ac_meter(self):
        pool, _ = fixture()
        for change, reason in (
            (lambda p: p["events"].append(p["events"][0]), "duplicate pool receipt"),
            (lambda p: p["counters_after"].update(epoch="other"), "counter epoch changed"),
            (lambda p: p["events"].clear(), "counters do not match"),
            (lambda p: p["events"][-1].update(ack_unix_ms=END), "crosses the measurement interval"),
        ):
            with self.subTest(reason=reason):
                wrong = copy.deepcopy(pool)
                change(wrong)
                self.run_cli(wrong, expected_status="invalid", reason=reason)

    def test_partial_receipts_and_empty_work_remain_unscored(self):
        pool, meter = fixture()
        self.run_cli(
            pool | {"coverage": "partial"}, meter,
            expected_status="unscored", reason="incomplete_pool_receipts",
        )
        pool["events"] = []
        pool["counters_after"] = pool["counters_before"] | {"unix_ms": END}
        self.run_cli(pool, meter, expected_status="unscored", reason="no_accepted_pool_work")

    def test_capture_custody_and_independence(self):
        pool, meter = fixture()
        self.run_cli(
            pool, meter, patch_pool={"capture_sha256": "0" * 64},
            expected_status="invalid", reason="manifest digest",
        )
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory, "original.csv")
            capture.write_bytes(METER_SAMPLES)
            self.run_cli(pool, meter, capture=capture, expected_status="invalid", reason="independent captures")

    def test_retained_physical_ack_captures_without_ac_are_unscored(self):
        # FU-14: only a clean public export lacking the private docs/dev tree
        # may skip the retained physical-capture control; partial internal
        # inputs or digest drift remain hard failures.
        if not (REPO / "docs" / "dev").is_dir():
            self.skipTest("public export without internal docs/dev retained-capture corpus")
        for unit, relative, custody, pinned, log_bounds, expected in (
            (
                "79",
                ""
                "dcentos-am3bb-thermal-supervisor-accepted-79-20260514T0005Z.log",
                "",
                "e8d1bc0bcb56e1875e51de5b95f001a2e542a7bb488e0add6e6f53fe4cc38b37",
                ("2026-05-14T00:05:17.533184Z", "2026-05-14T00:08:05.694079Z"),
                [("1", "256"), ("2", "256"), ("3", "256"), ("4", "256")],
            ),
            (
                "25",
                ""
                "wave54-DCENT_OS-MINING-on-25-20260524.log",
                "",
                "df0327752a1a62661dcfb276ec5698f058c3a7ceae25c81decd7b1572541cda3",
                ("2026-05-24T15:53:42.247999Z", "2026-05-24T15:57:02.271008Z"),
                [("1", "256"), ("2", "256"), ("3", "256"), ("10", "1024")],
            ),
        ):
            with self.subTest(unit=unit):
                capture = REPO / relative
                raw = capture.read_bytes()
                self.assertEqual(digest(raw), pinned)
                clean = re.sub(r"\x1b\[[0-9;]*m", "", raw.decode())
                observed = re.findall(
                    r"Share (?:ACCEPTED by pool|accepted) \(#(\d+) at pool target diff(?:iculty)? ([\d.]+)",
                    clean,
                )
                self.assertEqual(observed, expected)
                self.assertTrue(all(bound in clean for bound in log_bounds))
                pool, _ = fixture()
                pool["run"].update(
                    run_id=f"retained-dcentos-unit-{unit}",
                    unit_identity_sha256=digest((REPO / custody).read_bytes()),
                    clock_alignment_id="retained-host-clock-no-external-join",
                    scope="physical",
                    start_unix_ms=unix_ms(log_bounds[0]),
                    end_unix_ms=unix_ms(log_bounds[1]),
                )
                pool.update(coverage="partial", counters_before=None, counters_after=None, events=[])
                result = self.run_cli(
                    pool, capture=capture, expected_status="unscored", reason="missing_external_ac_meter",
                )
                self.assertEqual(result["run"]["scope"], "physical")
                self.assertIsNone(result["estimated_ac_joules"])
                self.assertIsNone(result["total_accepted_difficulty"])


if __name__ == "__main__":
    unittest.main()
