"""Score matched heating steps from an external room thermometer."""

from __future__ import annotations

import csv
import io
import re
from decimal import Decimal, localcontext
from pathlib import Path

from s19k_endurance_verify import stable_regular_bytes
from score_wall_work import InvalidEvidence, hash_value, identifier, read_json, sha256, uint, validate_keys


ROOM_SCHEMA = "dcentos-room-heating-bench/v1"
SIDES = ("reference", "candidate")


def temperature(value: object) -> int:
    if type(value) is not int or not -273_150 <= value <= 999_999:
        raise InvalidEvidence("temperature must be an integer number of millidegrees Celsius")
    return value


def read_room_bench(path: Path) -> dict:
    fields = (
        "schema", "pair_manifest_sha256", "target_millicelsius", "tolerance_millicelsius",
        "minimum_settling_dwell_ms", "maximum_sample_gap_ms", "maximum_initial_delta_millicelsius",
        "probe", *SIDES,
    )
    bench = validate_keys(read_json(path), fields, "room bench")
    if bench["schema"] != ROOM_SCHEMA:
        raise InvalidEvidence("room bench schema is unsupported")
    hash_value(bench["pair_manifest_sha256"], "transition pair")
    temperature(bench["target_millicelsius"])
    tolerance = uint(bench["tolerance_millicelsius"], "room tolerance", minimum=1)
    uint(bench["minimum_settling_dwell_ms"], "minimum settling dwell", minimum=1)
    uint(bench["maximum_sample_gap_ms"], "maximum thermometer gap", minimum=1)
    uint(bench["maximum_initial_delta_millicelsius"], "maximum start-temperature difference")
    probe = validate_keys(
        bench["probe"], ("source", "instrument_id", "calibration_id", "accuracy_millicelsius"), "room probe"
    )
    if probe["source"] != "external_room_thermometer":
        raise InvalidEvidence("room measurements require an independent thermometer")
    identifier(probe["instrument_id"], "thermometer identity")
    identifier(probe["calibration_id"], "thermometer calibration")
    if uint(probe["accuracy_millicelsius"], "thermometer accuracy") >= tolerance:
        raise InvalidEvidence("room tolerance must exceed stated thermometer uncertainty")
    for side in SIDES:
        hash_value(bench[side], f"{side} thermometer samples")
    return bench


def read_room_samples(path: Path, digest: str) -> list[tuple[int, int]]:
    raw = stable_regular_bytes(path, "original room thermometer capture", 8 * 1024 * 1024)
    if sha256(raw) != digest:
        raise InvalidEvidence("room thermometer CSV differs from its recorded digest")
    csv_rows = csv.reader(io.StringIO(raw.decode("ascii"), newline=""), strict=True)
    try:
        if next(csv_rows, None) != ["wall_unix_ms", "temp_millicelsius"]:
            raise InvalidEvidence("room thermometer CSV header is invalid")
        samples = []
        for row in csv_rows:
            if (len(row) != 2 or not re.fullmatch(r"[0-9]{1,20}", row[0])
                    or not re.fullmatch(r"-?[0-9]{1,6}", row[1])):
                raise InvalidEvidence("room thermometer CSV requires integer timestamps and millidegrees")
            timestamp = uint(int(row[0]), "room sample timestamp", minimum=1)
            if samples and timestamp <= samples[-1][0]:
                raise InvalidEvidence("room thermometer timestamps must strictly increase")
            samples.append((timestamp, temperature(int(row[1]))))
    except csv.Error as error:
        raise InvalidEvidence("room thermometer CSV is malformed") from error
    return samples


def tolerance_span(first: int, last: int, tolerance: int) -> tuple[Decimal, Decimal] | None:
    if first == last:
        return (Decimal(0), Decimal(1)) if abs(first) <= tolerance else None
    crossing_a = Decimal(-tolerance - first) / (last - first)
    crossing_b = Decimal(tolerance - first) / (last - first)
    left, right = max(Decimal(0), min(crossing_a, crossing_b)), min(Decimal(1), max(crossing_a, crossing_b))
    return (left, right) if left < right else None


def score_room_step(samples: list[tuple[int, int]], run: dict, bench: dict) -> dict:
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    window = [(timestamp, temp) for timestamp, temp in samples if start <= timestamp <= end]
    if len(window) < 2 or window[0][0] != start or window[-1][0] != end:
        return {"status": "unscored", "reason": "missing_room_window_boundary"}
    gap = max(last[0] - first[0] for first, last in zip(window, window[1:]))
    if gap > bench["maximum_sample_gap_ms"]:
        return {"status": "unscored", "reason": "room_sample_gap_exceeds_plan", "maximum_sample_gap_ms": gap}
    target = bench["target_millicelsius"]
    # Reduce the band by stated measurement uncertainty. Interpolation models
    # linear change between samples, including crossings of the target.
    band = bench["tolerance_millicelsius"] - bench["probe"]["accuracy_millicelsius"]
    absolute_area = time_in_band = Decimal(0)
    band_start = band_end = None
    for (t1, measured_first), (t2, measured_last) in zip(window, window[1:]):
        first, last = measured_first - target, measured_last - target
        dt = t2 - t1
        heights = abs(first) + abs(last)
        absolute_area += (Decimal(dt * (first * first + last * last)) / (2 * heights)
                          if first * last < 0 else Decimal(dt * heights) / 2)
        span = tolerance_span(first, last, band)
        if span is not None:
            left, right = t1 + dt * span[0], t1 + dt * span[1]
            time_in_band += right - left
            if left != band_end:
                band_start = left
            band_end = right
    settled = (band_end == end and band_start is not None
               and end - band_start >= bench["minimum_settling_dwell_ms"])
    return {
        "status": "scored",
        "observation_window_ms": end - start,
        "samples": len(window),
        "maximum_sample_gap_ms": gap,
        "initial_millicelsius": window[0][1],
        "final_millicelsius": window[-1][1],
        "max_overshoot_millicelsius": max(0, max(temp for _, temp in window) - target),
        "mean_absolute_error_millicelsius": absolute_area / (end - start),
        "time_within_uncertainty_adjusted_tolerance_ms": time_in_band,
        "settling_status": "observed" if settled else "right_censored",
        "settling_ms": band_start - start if settled else None,
    }


def attach_room_comparison(result: dict, bench: dict, directories: tuple[Path, Path]) -> None:
    prior_captures = set().union(*(result[side]["source_capture_sha256"] for side in SIDES))
    pins = [bench[side] for side in SIDES]
    if len(set(pins)) != 2 or prior_captures.intersection(pins):
        raise InvalidEvidence("room thermometer captures must be distinct from each other and from AC and pool captures")
    room = bench.copy()
    with localcontext() as context:
        context.prec = 50
        for side, directory, pin in zip(SIDES, directories, pins):
            samples = read_room_samples(directory / "room.csv", pin)
            room[side] = {"samples_sha256": pin, **score_room_step(samples, result[side]["score"]["run"], bench)}
        old, new = room["reference"], room["candidate"]
        reasons = [f"{side}:{room[side]['reason']}" for side in SIDES if room[side]["status"] != "scored"]
        if not reasons and abs(new["initial_millicelsius"] - old["initial_millicelsius"]) > bench["maximum_initial_delta_millicelsius"]:
            reasons.append("initial_room_temperature_difference_exceeds_plan")
        room["candidate_minus_reference"] = None
        if reasons:
            result["status"] = "unscored"
            result["reasons"].extend(reasons)
            result["observed_window_metrics"] = None
        elif result["status"] == "compared":
            metrics = ("mean_absolute_error_millicelsius", "max_overshoot_millicelsius",
                       "time_within_uncertainty_adjusted_tolerance_ms", "settling_ms")
            room["candidate_minus_reference"] = {
                metric: new[metric] - old[metric] if None not in (new[metric], old[metric]) else None
                for metric in metrics
            }
        room["status"] = result["status"]
        result["room_heating"] = room
