#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compare two recorded Avalon firmware runs using pool and wall measurements."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys


SCHEMA = "dcent.avalon.firmware-benchmark.v1"
CONDITIONS = ("model", "board", "unit", "mode", "test_profile")
REQUIRED_MEASUREMENTS = (
    "wall_energy_wh", "accepted_difficulty", "rejected_difficulty", "stale_difficulty",
)
OPTIONAL_MEASUREMENTS = (
    "reported_ths", "peak_chip_temp_c", "noise_laeq_dba", "hardware_errors", "restarts",
    "unavailable_s", "install_s", "first_accepted_share_s", "restore_s",
)
DIFFICULTY_ONE_TERAHASHES = 2**32 / 10**12


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate field {key}")
        result[key] = value
    return result


def number(value: object, field: str, *, minimum: float = 0) -> int | float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < minimum:
        raise ValueError(f"{field} must be a finite number >= {minimum}")
    return value


def read_run(path: Path) -> dict:
    raw = path.read_bytes()
    try:
        run = json.loads(raw, object_pairs_hook=unique_object)
        if not isinstance(run, dict) or run.get("schema") != SCHEMA:
            raise ValueError(f"schema must be {SCHEMA}")
        conditions = run["conditions"]
        if not isinstance(conditions, dict) or set(conditions) != set(CONDITIONS):
            raise ValueError("conditions must contain model, board, unit, mode and test_profile")
        for name, value in conditions.items():
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"conditions.{name} must be a nonempty string without outer whitespace")

        digest = run["firmware_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("firmware_sha256 must be a lowercase SHA-256 digest")
        duration = number(run["duration_s"], "duration_s")
        if duration == 0:
            raise ValueError("duration_s must be positive")

        raw_measurements = run["measurements"]
        if not isinstance(raw_measurements, dict):
            raise ValueError("measurements must be an object")
        unexpected = raw_measurements.keys() - set(REQUIRED_MEASUREMENTS + OPTIONAL_MEASUREMENTS)
        if unexpected:
            raise ValueError(f"unknown measurements: {', '.join(sorted(unexpected))}")
        measurements = {name: number(raw_measurements[name], name) for name in REQUIRED_MEASUREMENTS}
        if measurements["wall_energy_wh"] == 0:
            raise ValueError("wall_energy_wh must be positive")
        for name in OPTIONAL_MEASUREMENTS:
            value = raw_measurements.get(name)
            lower_bound = -273.15 if name == "peak_chip_temp_c" else 0
            measurements[name] = None if value is None else number(value, name, minimum=lower_bound)
        for name in ("hardware_errors", "restarts"):
            value = raw_measurements.get(name)
            if value is not None and type(value) is not int:
                raise ValueError(f"{name} must be an integer count")
        if measurements["unavailable_s"] is not None and measurements["unavailable_s"] > duration:
            raise ValueError("unavailable_s cannot exceed duration_s")
    except (KeyError, ValueError, OverflowError) as exc:
        raise ValueError(f"{path}: {exc}") from exc

    return {
        "conditions": conditions,
        "firmware_sha256": digest,
        "duration_s": duration,
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "measurements": measurements,
    }


def metrics(run: dict) -> dict:
    measure = run["measurements"]
    duration = run["duration_s"]
    accepted = measure["accepted_difficulty"]
    total = accepted + measure["rejected_difficulty"] + measure["stale_difficulty"]
    accepted_ths = accepted / duration * DIFFICULTY_ONE_TERAHASHES
    wall_watts = measure["wall_energy_wh"] / duration * 3600
    unavailable = measure["unavailable_s"]
    return {
        **measure,
        "accepted_ths_estimate": accepted_ths,
        "wall_mean_w": wall_watts,
        "wall_j_per_accepted_th": wall_watts / accepted_ths if accepted_ths else None,
        "rejected_difficulty_pct": measure["rejected_difficulty"] / total * 100 if total else None,
        "stale_difficulty_pct": measure["stale_difficulty"] / total * 100 if total else None,
        "availability_pct": (1 - unavailable / duration) * 100 if unavailable is not None else None,
    }


def compare(stock: dict, candidate: dict) -> dict:
    mismatches = [
        name for name in CONDITIONS if stock["conditions"][name] != candidate["conditions"][name]
    ]
    if stock["duration_s"] != candidate["duration_s"]:
        mismatches.append("duration_s")
    if mismatches:
        raise ValueError(f"comparison requires matching conditions: {', '.join(mismatches)}")

    stock_metrics = metrics(stock)
    candidate_metrics = metrics(candidate)
    deltas = {}
    for name, candidate_value in candidate_metrics.items():
        stock_value = stock_metrics[name]
        deltas[name] = (
            candidate_value - stock_value if candidate_value is not None and stock_value is not None else None
        )
    return {
        "schema": "dcent.avalon.firmware-benchmark-comparison.v1",
        "conditions": stock["conditions"],
        "duration_s": stock["duration_s"],
        "stock": {
            "firmware_sha256": stock["firmware_sha256"],
            "input_sha256": stock["input_sha256"],
            "metrics": stock_metrics,
        },
        "candidate": {
            "firmware_sha256": candidate["firmware_sha256"],
            "input_sha256": candidate["input_sha256"],
            "metrics": candidate_metrics,
        },
        "candidate_minus_stock": deltas,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, help="normalized stock measurement JSON")
    parser.add_argument("candidate", type=Path, help="normalized candidate measurement JSON")
    args = parser.parse_args()
    try:
        result = compare(read_run(args.stock), read_run(args.candidate))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError) as exc:
        print(f"Avalon firmware benchmark: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
