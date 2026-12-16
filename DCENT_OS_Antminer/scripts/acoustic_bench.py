"""Score matched A-weighted sound levels from independent meter captures."""

from __future__ import annotations

import csv
import io
import re
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, localcontext
from pathlib import Path

from s19k_endurance_verify import stable_regular_bytes
from score_wall_work import InvalidEvidence, hash_value, identifier, read_json, sha256, uint, validate_keys


ACOUSTIC_SCHEMA = "dcentos-acoustic-bench/v1"
CAPTURE_SCHEMA = "dcentos-acoustic-capture/v1"
SIDES = ("reference", "candidate")
INTERVAL_HEADER = ["start_unix_ms", "end_unix_ms", "laeq_millidba"]


def read_acoustic_bench(path: Path) -> dict:
    bench = validate_keys(read_json(path), (
        "schema", "pair_manifest_sha256", "maximum_background_age_ms", "minimum_background_window_ms",
        "minimum_background_margin_millidba", "maximum_background_delta_millidba", *SIDES,
    ), "acoustic bench")
    if bench["schema"] != ACOUSTIC_SCHEMA:
        raise InvalidEvidence("acoustic bench schema is unsupported")
    for field in ("pair_manifest_sha256", *SIDES):
        hash_value(bench[field], field)
    for field in ("minimum_background_margin_millidba", "minimum_background_window_ms"):
        uint(bench[field], field, minimum=1)
    for field in ("maximum_background_age_ms", "maximum_background_delta_millidba"):
        uint(bench[field], field)
    return bench


def read_intervals(path: Path, expected: str) -> list[tuple[int, int, int]]:
    raw = stable_regular_bytes(path, "sound level capture", 8 * 1024 * 1024)
    if sha256(raw) != expected:
        raise InvalidEvidence(f"{path.name} differs from its recorded sound capture digest")
    rows = csv.reader(io.StringIO(raw.decode("ascii"), newline=""), strict=True)
    try:
        if next(rows, None) != INTERVAL_HEADER:
            raise InvalidEvidence("sound CSV requires start_unix_ms, end_unix_ms and laeq_millidba")
        intervals = []
        for row in rows:
            if (len(row) != 3 or not all(re.fullmatch(r"[0-9]{1,20}", value) for value in row[:2])
                    or not re.fullmatch(r"-?[0-9]{1,6}", row[2])):
                raise InvalidEvidence("sound CSV requires integer timestamps and millidecibels")
            start = uint(int(row[0]), "sound interval start", minimum=1)
            end = uint(int(row[1]), "sound interval end", minimum=start + 1)
            level = int(row[2])
            if not -200_000 <= level <= 200_000:
                raise InvalidEvidence("sound levels must be between -200 and 200 dBA")
            if intervals and start < intervals[-1][1]:
                raise InvalidEvidence("sound intervals must be ordered and must not overlap")
            intervals.append((start, end, level))
    except csv.Error as error:
        raise InvalidEvidence("sound CSV is malformed") from error
    return intervals


def window_level(intervals: list[tuple[int, int, int]], start: int, end: int) -> Decimal | None:
    """Use complete recorded Leq blocks, whose energy cannot be split further."""
    covered_to = start
    energy = Decimal(0)
    for left, right, level in intervals:
        if right <= start or left >= end:
            continue
        if left != covered_to or right > end:
            return None
        energy += (right - left) * Decimal(10) ** (Decimal(level) / 10_000)
        covered_to = right
    if covered_to != end or end <= start:
        return None
    return Decimal(10) * (energy / (end - start)).log10()


def read_side(directory: Path, pin: str, run: dict, bench: dict) -> tuple[dict, tuple[str, str]]:
    capture = validate_keys(read_json(directory / "acoustic.json", pin), (
        "schema", "run_id", "clock_alignment_id", "meter", "noise_sha256", "background_sha256",
    ), "acoustic capture manifest")
    if (capture["schema"] != CAPTURE_SCHEMA or capture["run_id"] != run["run_id"]
            or capture["clock_alignment_id"] != run["clock_alignment_id"]):
        raise InvalidEvidence("acoustic capture does not match the run or its clock alignment")
    meter = validate_keys(capture["meter"], (
        "source", "instrument_id", "calibration_id", "placement_id", "accuracy_millidba",
    ), "acoustic meter")
    if meter["source"] != "external_sound_level_meter":
        raise InvalidEvidence("acoustic evidence requires an independent sound level meter")
    for field in ("instrument_id", "calibration_id", "placement_id"):
        identifier(meter[field], field)
    uint(meter["accuracy_millidba"], "sound meter accuracy", minimum=1)
    noise_pin = hash_value(capture["noise_sha256"], "sound level capture")
    background_pin = hash_value(capture["background_sha256"], "background sound capture")
    noise = read_intervals(directory / "acoustic.csv", noise_pin)
    background = read_intervals(directory / "acoustic-background.csv", background_pin)
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    measured = window_level(noise, start, end)
    background_ms, room_level = None, None
    reasons = []
    if measured is None:
        reasons.append("sound_intervals_do_not_cover_exact_run_window")
    if background:
        background_start, background_end = background[0][0], background[-1][1]
        background_ms = background_end - background_start
        room_level = window_level(background, background_start, background_end)
        if background_ms < bench["minimum_background_window_ms"]:
            reasons.append("background_window_too_short")
        if not 0 <= start - background_end <= bench["maximum_background_age_ms"]:
            reasons.append("background_outside_pre_run_window")
    if room_level is None:
        reasons.append("background_intervals_missing_or_incomplete")
    if measured is not None and room_level is not None:
        margin = measured - room_level - Decimal(2 * meter["accuracy_millidba"]) / 1000
        if margin < Decimal(bench["minimum_background_margin_millidba"]) / 1000:
            reasons.append("insufficient_margin_above_background")
    return ({"run_id": run["run_id"], "scope": run["scope"], "meter": meter, "manifest_sha256": pin,
             "noise_sha256": noise_pin, "background_sha256": background_pin,
             "observation_window_ms": end - start, "background_window_ms": background_ms,
             "laeq_dba": measured, "background_laeq_dba": room_level, "reasons": reasons},
            (noise_pin, background_pin))


def attach_acoustic_comparison(result: dict, bench: dict, directories: tuple[Path, Path], *, pair_compared: bool) -> None:
    acoustic = bench.copy()
    pins = []
    with localcontext() as context:
        context.prec = 40
        for side, directory in zip(SIDES, directories):
            reading, captures = read_side(directory, bench[side], result[side]["score"]["run"], bench)
            acoustic[side] = reading
            pins.extend(captures)
        prior_captures = set().union(*(result[side]["source_capture_sha256"] for side in SIDES))
        if len(set(pins)) != len(pins) or prior_captures.intersection(pins):
            raise InvalidEvidence("sound captures must be independent of one another and of AC and pool captures")
        old, new = acoustic["reference"], acoustic["candidate"]
        reasons = [f"{side}:{reason}" for side in SIDES for reason in acoustic[side]["reasons"]]
        if old["meter"] != new["meter"]:
            reasons.append("different_sound_meter_calibration_or_placement")
        if old["observation_window_ms"] != new["observation_window_ms"]:
            reasons.append("different_sound_observation_window_lengths")
        old_background, new_background = old["background_laeq_dba"], new["background_laeq_dba"]
        if None not in (old_background, new_background):
            if abs(new_background - old_background) > Decimal(bench["maximum_background_delta_millidba"]) / 1000:
                reasons.append("background_difference_exceeds_plan")
        if not pair_compared:
            reasons.append("wall_work_pair_unscored")
        acoustic.update(status="unscored" if reasons else "compared", reasons=reasons,
                        candidate_minus_reference_laeq_dba=None, meter_accuracy_bounds_dba=None)
        if not reasons:
            delta = new["laeq_dba"] - old["laeq_dba"]
            accuracy = Decimal(sum(side["meter"]["accuracy_millidba"] for side in (old, new))) / 1000
            acoustic["candidate_minus_reference_laeq_dba"] = delta.quantize(Decimal("0.001"))
            acoustic["meter_accuracy_bounds_dba"] = {
                "lower": (delta - accuracy).quantize(Decimal("0.001"), rounding=ROUND_FLOOR),
                "upper": (delta + accuracy).quantize(Decimal("0.001"), rounding=ROUND_CEILING),
            }
        for side in (old, new):
            for field in ("laeq_dba", "background_laeq_dba"):
                if side[field] is not None:
                    side[field] = side[field].quantize(Decimal("0.001"))
    result["acoustic"] = acoustic
