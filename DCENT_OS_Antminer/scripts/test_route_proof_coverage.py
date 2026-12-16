#!/usr/bin/env python3
"""Tests for route_proof_coverage.py (the K2 route-proof rot detector).

Stdlib only, desk-only.  Run from DCENT_OS_Antminer (or scripts/):

    py -3 -m unittest scripts.test_route_proof_coverage -v
    py -3 -m pytest scripts/test_route_proof_coverage.py -q
"""

from __future__ import annotations

import dataclasses
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import route_proof_coverage as rpc  # noqa: E402


class HealthyTableTests(unittest.TestCase):
    def test_live_table_has_zero_failures(self):
        self.assertEqual(rpc.check_transitions(), [])

    def test_summary_counts_are_consistent(self):
        summary = rpc.summarize()
        self.assertEqual(summary["route_classes"], 7)
        self.assertEqual(summary["feed_lanes"], 29)
        self.assertEqual(
            summary["transitions"], summary["covered"] + summary["gapped"]
        )
        self.assertGreater(summary["covered"], 0)
        self.assertGreater(summary["gapped"], 0)
        total_per_route = sum(
            stats["covered"] + stats["gapped"]
            for stats in summary["per_route"].values()
        )
        self.assertEqual(total_per_route, summary["transitions"])
        self.assertEqual(
            len(summary["gap_steps"]), summary["gapped"]
        )

    def test_every_gap_row_carries_a_remedy(self):
        for row in rpc.TRANSITIONS:
            if row.gap:
                self.assertTrue(
                    row.remedy.strip(),
                    f"{row.route}/{row.step}: gap without remedy",
                )

    def test_every_covered_row_carries_check_and_evidence(self):
        for row in rpc.TRANSITIONS:
            if not row.gap:
                self.assertTrue(row.checks, f"{row.route}/{row.step}: no check")
                self.assertTrue(
                    row.evidence.startswith(("T0", "T1")),
                    f"{row.route}/{row.step}: bad evidence class {row.evidence!r}",
                )

    def test_route_ids_are_known_and_lanes_sum_to_feed_total(self):
        known = {route.route_id for route in rpc.ROUTES}
        for row in rpc.TRANSITIONS:
            self.assertIn(row.route, known)
        self.assertEqual(sum(len(r.lanes) for r in rpc.ROUTES), 29)


class RotDetectionTests(unittest.TestCase):
    """Each test mutates a COPY and requires the checker to flag it."""

    def _copy(self):
        return [dataclasses.replace(row) for row in rpc.TRANSITIONS]

    @staticmethod
    def _mutated(match=None, **overrides):
        """TRANSITIONS with ONE row replaced.

        ``match`` is a (route, step) tuple selecting the row; row 0 when None.
        """
        rows = [dataclasses.replace(row) for row in rpc.TRANSITIONS]
        index = 0
        if match is not None:
            route, step = match
            index = next(i for i, row in enumerate(rows)
                         if row.route == route and row.step == step)
        rows[index] = dataclasses.replace(rows[index], **overrides)
        return rows

    def test_missing_check_file_is_detected(self):
        covered = next(row for row in self._copy() if not row.gap)
        rows = self._mutated(
            (covered.route, covered.step),
            checks=({"path": "scripts/does-not-exist-xyz.py",
                     "symbols": ["class X"]},),
        )
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("check file missing" in f and covered.step in f
                            for f in failures))

    def test_missing_check_symbol_is_detected(self):
        covered = next(row for row in self._copy() if not row.gap)
        rows = self._mutated(
            (covered.route, covered.step),
            checks=({"path": covered.checks[0]["path"],
                     "symbols": ["def no_such_symbol_xyz"]},),
        )
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("check symbol" in f for f in failures))

    def test_missing_mechanism_file_is_detected(self):
        covered = next(row for row in self._copy() if not row.gap)
        rows = self._mutated(
            (covered.route, covered.step),
            mech=({"path": "br2_external_dcentos/nope/missing.sh",
                   "symbols": []},),
        )
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("mechanism file missing" in f for f in failures))

    def test_gap_without_remedy_is_detected(self):
        gap = next(row for row in self._copy() if row.gap)
        rows = self._mutated((gap.route, gap.step), remedy="")
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("without cheapest-remedy" in f for f in failures))

    def test_stale_absent_file_pin_is_detected(self):
        covered = next(row for row in self._copy() if not row.gap)
        # A file that certainly exists: the pin must now be flagged stale.
        rows = self._mutated(
            (covered.route, covered.step), gap=True,
            remedy="test remedy", check="none", checks=(), evidence="",
            absent_files=("scripts/route_proof_coverage.py",),
        )
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("stale gap pin" in f for f in failures))

    def test_covered_row_without_check_is_detected(self):
        covered = next(row for row in self._copy() if not row.gap)
        rows = self._mutated((covered.route, covered.step), checks=())
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("without a machine-check citation" in f for f in failures))

    def test_unknown_route_id_is_detected(self):
        rows = self._mutated(route="RC99-UNKNOWN")
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("unknown route id" in f for f in failures))

    def test_duplicate_step_is_detected(self):
        first = rpc.TRANSITIONS[0]
        rows = list(rpc.TRANSITIONS) + [first]
        failures = rpc.check_transitions(rows)
        self.assertTrue(any("duplicate step" in f for f in failures))

    def test_repo_escape_is_rejected(self):
        covered = next(row for row in self._copy() if not row.gap)
        rows = self._mutated(
            (covered.route, covered.step),
            mech=({"path": "../../../outside-repo.sh", "symbols": []},),
        )
        with self.assertRaises(ValueError):
            rpc.check_transitions(rows)


class CliTests(unittest.TestCase):
    def test_exit_zero_and_summary_line_on_healthy_table(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = rpc.main([])
        self.assertEqual(code, 0)
        self.assertIn("OK: every cited mechanism/check file+symbol exists", buffer.getvalue())

    def test_json_output_shape(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = rpc.main(["--json"])
        self.assertEqual(code, 0)
        report = json.loads(buffer.getvalue())
        self.assertIn("summary", report)
        self.assertIn("failures", report)
        self.assertEqual(report["failures"], [])
        self.assertEqual(report["summary"]["feed_lanes"], 29)

    def test_exit_one_when_table_rotten(self):
        original = rpc.TRANSITIONS
        rotten = [dataclasses.replace(row) for row in original]
        rotten[0] = dataclasses.replace(
            rotten[0],
            mech=({"path": "scripts/missing-xyz.py", "symbols": []},),
        )
        try:
            rpc.TRANSITIONS = tuple(rotten)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = rpc.main([])
        finally:
            rpc.TRANSITIONS = original
        self.assertEqual(code, 1)
        self.assertIn("FAILURES (proof rot)", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
