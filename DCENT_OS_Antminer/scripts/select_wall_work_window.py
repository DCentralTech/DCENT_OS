#!/usr/bin/env python3
"""Find a settled wall-work window with real meter timestamps and complete pool receipts."""

from __future__ import annotations

import argparse
from bisect import bisect_left
from collections.abc import Iterable
import json
from pathlib import Path

from compare_wall_work import read_observation_plan
from s19k_endurance_verify import load_meter, stable_regular_bytes
from score_wall_work import (
    CAPTURE_MAX_BYTES,
    LEDGER_SCHEMA,
    V1_CAPTURE_SCHEMA,
    InvalidEvidence,
    PoolCaptureTimeline,
    hash_value,
    identifier,
    normalize_bench_ledger,
    normalize_stratum_v1,
    read_json,
    read_meter_manifest,
    run_identity,
    sha256,
    uint,
)

SCHEMA = "dcentos-wall-work-window-selection/v1"
POLICY = "longest-eligible-window-then-earliest-start"
EXACT_DURATION_POLICY = "earliest-eligible-window-at-predeclared-duration"
RUN_IDENTITY_FIELDS = ("run_id", "unit_identity_sha256", "clock_alignment_id", "scope")


def longest_window(
    samples: Iterable[int],
    correlations: Iterable[tuple[int, int]],
    unanswered: Iterable[int],
    max_gap_ms: int,
    *,
    exact_duration_ms: int | None = None,
) -> tuple[int, int] | None:
    """Choose by custody and time. A completed receipt forbids a cut in (submit, ACK]."""
    spans = iter(sorted(correlations))
    span = next(spans, None)
    unanswered = sorted(unanswered)
    rightmost_ack = 0
    earliest = previous = None
    best = None
    best_duration = 0
    possible_starts = set()
    for at in samples:
        if previous is not None:
            pending = bisect_left(unanswered, previous)
            crossed_pending = pending < len(unanswered) and unanswered[pending] < at
            if at - previous > max_gap_ms or crossed_pending:
                earliest = None
                possible_starts.clear()
        previous = at
        while span is not None and span[0] < at:
            rightmost_ack = max(rightmost_ack, span[1])
            span = next(spans, None)
        if at <= rightmost_ack:
            continue
        if exact_duration_ms is not None:
            start = at - exact_duration_ms
            if start in possible_starts:
                return start, at
            possible_starts.add(at)
            continue
        if earliest is None:
            earliest = at
        duration = at - earliest
        if duration > best_duration:
            best = (earliest, at)
            best_duration = duration
    return best


def select_window(
    settled_run_path: Path,
    pool_capture_path: Path,
    meter_manifest_path: Path,
    samples_path: Path,
    observation_plan_path: Path,
    *,
    settled_run_sha256: str,
    pool_capture_sha256: str,
    meter_manifest_sha256: str,
    observation_plan_sha256: str,
) -> dict:
    settled = run_identity({"run": read_json(settled_run_path, settled_run_sha256)})
    plan = read_observation_plan(observation_plan_path, observation_plan_sha256)
    meter = read_meter_manifest(meter_manifest_path, meter_manifest_sha256)
    meter_run = run_identity(meter)
    if any(meter_run[field] != settled[field] for field in RUN_IDENTITY_FIELDS):
        raise InvalidEvidence("meter and settled plan identify different runs, units, clocks or scopes")
    lo, hi = settled["start_unix_ms"], settled["end_unix_ms"]
    if meter_run["start_unix_ms"] > lo or meter_run["end_unix_ms"] < hi:
        raise InvalidEvidence("meter manifest does not cover the declared settled bounds")
    if meter["source"] != "external_ac_true_power":
        raise InvalidEvidence("power source must be an independent AC true-power meter")
    identifier(meter["instrument_id"], "instrument identity")
    identifier(meter["calibration_id"], "instrument calibration receipt")
    if uint(meter["accuracy_ppm"], "meter stated accuracy") > 1_000_000:
        raise InvalidEvidence("meter stated accuracy exceeds 100 percent")
    max_gap = min(uint(meter["max_gap_ms"], "declared meter gap", minimum=1), plan["meter_max_gap_ms"])
    samples, meter_bytes = load_meter(samples_path)
    meter_sha = sha256(meter_bytes)
    if meter_sha != hash_value(meter["samples_sha256"], "meter CSV"):
        raise InvalidEvidence("meter CSV does not match its capture digest")

    capture = stable_regular_bytes(pool_capture_path, "original pool capture", CAPTURE_MAX_BYTES)
    capture_sha = sha256(capture)
    if capture_sha != hash_value(pool_capture_sha256, "original pool capture"):
        raise InvalidEvidence("pool capture does not match its recorded digest")
    if capture_sha == meter_sha:
        raise InvalidEvidence("pool and meter must be independent captures")
    header = capture.partition(b"\n")[0]
    relay = V1_CAPTURE_SCHEMA.encode() in header
    if relay:
        normalize = normalize_stratum_v1
    elif LEDGER_SCHEMA.encode() in header:
        normalize = normalize_bench_ledger
    else:
        raise InvalidEvidence("window selection requires a correlated V1 relay or V1/V2 source ledger")
    timeline = PoolCaptureTimeline()
    normalize(capture, settled, timeline=timeline)
    exact_duration = plan.get("exact_settled_window_ms")
    result = {
        "schema": SCHEMA,
        "selection_policy": POLICY if exact_duration is None else EXACT_DURATION_POLICY,
        "settled_run": settled,
        "observation_plan": plan,
        "effective_meter_max_gap_ms": max_gap,
        "inputs": {
            "settled_run_sha256": settled_run_sha256,
            "meter_manifest_sha256": meter_manifest_sha256,
            "meter_samples_sha256": meter_sha,
            "pool_capture_sha256": capture_sha,
        },
        "status": "unavailable",
        "pool_manifest": None,
        "meter_manifest": None,
        "longest_eligible_window_ms": 0,
    }
    if timeline.end is None:
        return result | {"reason": "pool_capture_end_missing"}
    lo, hi = max(lo, timeline.start), min(hi, timeline.end)
    # A V1 relay has stricter coverage for pending submits before the window.
    if relay and timeline.unanswered:
        hi = min(hi, min(timeline.unanswered))
    times = [at for at, _ in samples if lo <= at <= hi]
    selected = longest_window(times, timeline.correlations, () if relay else timeline.unanswered, max_gap,
                              exact_duration_ms=exact_duration)
    if selected is None:
        reason = ("no_complete_sample_bounded_window" if exact_duration is None else
                  "no_complete_sample_bounded_window_at_planned_duration")
        return result | {"reason": reason}
    start, end = selected
    duration = end - start
    result["longest_eligible_window_ms"] = duration
    if duration < plan["minimum_settled_window_ms"]:
        return result | {"reason": "complete_window_below_minimum_settled_duration"}

    run = settled | {"start_unix_ms": start, "end_unix_ms": end}
    pool = normalize(capture, run)
    if pool["coverage"] != "complete_correlated_outcomes":
        raise InvalidEvidence("selected boundaries failed independent pool normalization")
    return result | {
        "status": "selected",
        "reason": None,
        "pool_manifest": pool,
        "meter_manifest": meter | {"run": run, "max_gap_ms": max_gap},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--settled-run", type=Path, required=True, help="declared run identity and settled bounds")
    parser.add_argument("--settled-run-sha256", required=True)
    parser.add_argument("--pool-capture", type=Path, required=True, help="original correlated pool JSONL")
    parser.add_argument("--pool-capture-sha256", required=True)
    parser.add_argument("--meter", type=Path, required=True, help="original AC meter manifest")
    parser.add_argument("--meter-sha256", required=True)
    parser.add_argument("--meter-csv", type=Path, required=True, help="original watt samples")
    parser.add_argument("--observation-plan", type=Path, required=True, help="shared maximum gap and minimum duration")
    parser.add_argument("--observation-plan-sha256", required=True)
    args = parser.parse_args()
    try:
        report = select_window(
            args.settled_run, args.pool_capture, args.meter, args.meter_csv, args.observation_plan,
            settled_run_sha256=args.settled_run_sha256,
            pool_capture_sha256=args.pool_capture_sha256,
            meter_manifest_sha256=args.meter_sha256,
            observation_plan_sha256=args.observation_plan_sha256,
        )
    except (OSError, ValueError) as error:
        print(json.dumps({"schema": SCHEMA, "status": "invalid", "reason": str(error)}))
        return 2
    # V1 assigned difficulty is f64. V2 batch credit remains an exact integer.
    print(json.dumps(report, default=float, indent=2))
    return 0 if report["status"] == "selected" else 3


if __name__ == "__main__":
    raise SystemExit(main())
