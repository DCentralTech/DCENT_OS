#!/usr/bin/env python3
"""Compare archived same-unit firmware runs using accepted work and AC energy."""

from __future__ import annotations

import argparse
from decimal import Decimal, localcontext
import json
import math
import os
import random
import statistics
from pathlib import Path

from acoustic_bench import attach_acoustic_comparison, read_acoustic_bench
from room_heat_bench import attach_room_comparison, read_room_bench
from s19k_endurance_verify import require_real_directory, stable_regular_bytes
from score_wall_work import (
    InvalidEvidence,
    hash_value,
    identifier,
    read_capture_inputs,
    read_json,
    score,
    score_transition,
    sha256,
    uint,
    validate_keys,
)


SCHEMA = "dcentos-wall-work-pair/v1"
VERIFIED_SCHEMA = "dcentos-wall-work-verified-pair/v1"
POLICY_SCHEMA = "dcentos-wall-work-policy-pair/v1"
TRANSITION_PAIR_SCHEMA = "dcentos-wall-work-transition-pair/v1"
PROFILE_SCHEMA = "dcentos-effective-mining-profile/v1"
SERIES_SCHEMA = "dcentos-wall-work-pair-series/v1"
CONDITIONS_SCHEMA = "dcentos-wall-work-pair-conditions/v1"
OBSERVATION_PLAN_SCHEMA = "dcentos-wall-work-observation-plan/v1"
SERIES_ORDER_PLAN_SCHEMA = "dcentos-wall-work-series-order-plan/v1"
SIDES = ("reference", "candidate")
CONTROL_FIELDS = ("operating_point", "thermal_setup", "ac_supply", "pool_path")


def read_side(directory: Path, binding: dict, condition: dict, pair_schema: str) -> tuple[dict, tuple[str, ...]]:
    transition = pair_schema == TRANSITION_PAIR_SCHEMA
    fields = ("firmware_label", "firmware_sha256")
    fields += ("transition_manifest_sha256",) if transition else ("pool_manifest_sha256", "meter_manifest_sha256")
    if pair_schema != SCHEMA:
        fields += ("effective_profile_sha256",)
    binding = validate_keys(binding, fields, "firmware run binding")
    firmware = identifier(binding["firmware_label"], "firmware label")
    firmware_pin = binding["firmware_sha256"]
    if firmware_pin is not None:
        hash_value(firmware_pin, "firmware artifact")
    require_real_directory(directory, "capture directory")
    if pair_schema != SCHEMA:
        image = stable_regular_bytes(directory / "firmware.img", "immutable firmware image", 512 * 1024 * 1024)
        if sha256(image) != hash_value(firmware_pin, "firmware artifact"):
            raise InvalidEvidence("firmware.img does not match its recorded digest")
        del image
    meter_path, samples_path = directory / "meter.json", directory / "meter.csv"
    capture_path = directory / "original-pool-capture.txt"
    if transition:
        availability = directory / "availability.json"
        scored = score_transition(
            directory / "transition.json", capture_path, meter_path, samples_path,
            availability if os.path.lexists(availability) else None,
            manifest_sha256=hash_value(binding["transition_manifest_sha256"], "transition manifest"),
        )
        captures = tuple(scored["source_capture_sha256"])
        instrument = scored["meter"]
    else:
        pool_pin = hash_value(binding["pool_manifest_sha256"], "pool manifest")
        meter_pin = binding["meter_manifest_sha256"]
        if meter_pin is None:
            if any(os.path.lexists(path) for path in (meter_path, samples_path)):
                raise InvalidEvidence("meter inputs exist without a pinned meter manifest")
            meter_path = samples_path = None
        else:
            hash_value(meter_pin, "meter manifest")
        pool, meter = read_capture_inputs(directory / "pool.json", capture_path, meter_path,
                                          pool_sha256=pool_pin, meter_sha256=meter_pin,
                                          require_derived=pair_schema != SCHEMA)
        scored = score(pool, meter, samples_path)
        captures = (pool["capture_sha256"],)
        instrument = None
        if meter is not None:
            captures += (meter["samples_sha256"],)
            instrument = {"instrument_id": meter["instrument_id"], "calibration_id": meter["calibration_id"]}
    condition = validate_keys(condition, ("run_id", "controls"), "condition record")
    if identifier(condition["run_id"], "condition run ID") != scored["run"]["run_id"]:
        raise InvalidEvidence("condition record identifies a different run")
    controls = validate_keys(condition["controls"], CONTROL_FIELDS, "matched controls")
    controls = {key: identifier(value, key) if value is not None else None for key, value in controls.items()}
    result = {"firmware_label": firmware, "firmware_sha256": firmware_pin, "controls": controls,
              "meter": instrument, "score": scored}
    if pair_schema != SCHEMA:
        profile_pin = hash_value(binding["effective_profile_sha256"], "effective profile")
        profile = validate_keys(
            read_json(directory / "effective-profile.json", profile_pin),
            ("schema", "run_id", "firmware_sha256", "settings"),
            "effective mining profile",
        )
        if profile["schema"] != PROFILE_SCHEMA or profile["run_id"] != scored["run"]["run_id"]:
            raise InvalidEvidence("effective mining profile identifies a different run or schema")
        if profile["firmware_sha256"] != firmware_pin:
            raise InvalidEvidence("effective mining profile identifies a different firmware image")
        if not isinstance(profile["settings"], dict) or not profile["settings"]:
            raise InvalidEvidence("effective mining profile settings must be a nonempty object")
        result.update(effective_profile_sha256=profile_pin, effective_profile=profile["settings"],
                      source_capture_sha256=list(captures))
    return result, captures


def metrics(scored: dict) -> dict[str, Decimal]:
    run = scored["run"]
    seconds = Decimal(run["end_unix_ms"] - run["start_unix_ms"]) / 1000
    outcomes = scored["outcomes"]
    submitted = sum(outcomes.values())
    return {
        "wall_watts": Decimal(scored["estimated_ac_joules"]) / seconds,
        "accepted_th_per_s": Decimal(scored["estimated_accepted_th_per_s"]),
        "j_per_accepted_th": Decimal(scored["estimated_j_per_accepted_th"]),
        "rejected_percent": 100 * Decimal(outcomes["rejected"]) / submitted,
        "stale_percent": 100 * Decimal(outcomes["stale"]) / submitted,
    }


def summarize(reference: dict, candidate: dict) -> dict:
    with localcontext() as context:
        context.prec = 50
        old, new = metrics(reference), metrics(candidate)
        ratio = new["j_per_accepted_th"] / old["j_per_accepted_th"]
        old_error = Decimal(reference["meter_accuracy_ppm"]) / 1_000_000
        new_error = Decimal(candidate["meter_accuracy_ppm"]) / 1_000_000
        old_rse, new_rse = reference["share_sampling_rse_approx"], candidate["share_sampling_rse_approx"]
        within_window_rse = (Decimal(old_rse) ** 2 + Decimal(new_rse) ** 2).sqrt() if old_rse is not None and new_rse is not None else None
        return {
            "approximate_efficiency_ratio_share_sampling_rse": str(within_window_rse) if within_window_rse is not None else None,
            "reference": {name: str(value) for name, value in old.items()},
            "candidate": {name: str(value) for name, value in new.items()},
            "candidate_change_percent": {
                name: str(100 * (new[name] / old[name] - 1))
                for name in ("wall_watts", "accepted_th_per_s", "j_per_accepted_th")
            },
            "candidate_change_percentage_points": {
                name: str(new[name] - old[name]) for name in ("rejected_percent", "stale_percent")
            },
            "candidate_to_reference_efficiency_ratio_meter_accuracy_only": {
                "lower": str(ratio * (1 - new_error) / (1 + old_error)),
                "upper": str(ratio * (1 + new_error) / (1 - old_error)) if old_error < 1 else None,
            },
        }


def summarize_transition(reference: dict, candidate: dict) -> dict:
    old, new = reference["first_pool_acceptance"], candidate["first_pool_acceptance"]
    old_ms, new_ms = old["elapsed_ms"], new["elapsed_ms"]
    with localcontext() as context:
        context.prec = 50
        energy_diff = Decimal(candidate["estimated_ac_joules"]) - Decimal(reference["estimated_ac_joules"])
        work_diff = Decimal(candidate["known_accepted_th"]) - Decimal(reference["known_accepted_th"])
        return {
            "reference_first_pool_acceptance": old,
            "candidate_first_pool_acceptance": new,
            "candidate_minus_reference_first_pool_acceptance_ms": (
                new_ms - old_ms if new_ms is not None and old_ms is not None else None
            ),
            "candidate_minus_reference_ac_joules": str(energy_diff),
            "candidate_minus_reference_known_accepted_th": str(work_diff),
        }


def read_observation_plan(path: Path, expected_sha256: str) -> dict:
    document = read_json(path, expected_sha256)
    fields = ("schema", "meter_max_gap_ms", "minimum_settled_window_ms")
    if "exact_settled_window_ms" in document:
        fields += ("exact_settled_window_ms",)
    plan = validate_keys(
        document, fields,
        "bench observation plan",
    )
    if plan["schema"] != OBSERVATION_PLAN_SCHEMA:
        raise InvalidEvidence("bench observation plan schema is unsupported")
    uint(plan["meter_max_gap_ms"], "observation plan maximum meter gap", minimum=1)
    minimum = uint(plan["minimum_settled_window_ms"], "observation plan minimum settled window", minimum=1)
    if "exact_settled_window_ms" in plan:
        uint(plan["exact_settled_window_ms"], "observation plan exact settled window", minimum=minimum)
    return plan | {"sha256": expected_sha256}


def check_observation_plan(plan: dict, scores: tuple[dict, dict], *, transition=False) -> tuple[dict, list[str]]:
    observations = {}
    reasons = []
    duration_key = "transition_window_ms" if transition else "settled_window_ms"
    for side, scored in zip(SIDES, scores):
        run = scored["run"]
        duration = run["end_unix_ms"] - run["start_unix_ms"]
        gap = scored["meter_max_gap_ms"]
        observations[side] = {
            duration_key: duration,
            "meter_max_gap_ms": gap,
            "meter_sample_count": scored["meter_sample_count"],
        }
        if gap is None:
            reasons.append(f"{side}:observation_plan_meter_gap_unavailable")
        elif gap > plan["meter_max_gap_ms"]:
            reasons.append(f"{side}:observation_plan_meter_gap_exceeded")
        if duration < plan["minimum_settled_window_ms"]:
            reasons.append(f"{side}:observation_plan_window_too_short")
        if "exact_settled_window_ms" in plan and duration != plan["exact_settled_window_ms"]:
            reasons.append(f"{side}:observation_plan_window_not_exact_duration")
    return plan | {"passed": not reasons, "observed": observations}, reasons


def compare(pair_path: Path, conditions_path: Path, reference_dir: Path, candidate_dir: Path,
            *, pair_sha256: str | None = None, observation_plan: dict | None = None) -> dict:
    pair = validate_keys(read_json(pair_path, pair_sha256), ("schema", "conditions_sha256", *SIDES), "paired firmware manifest")
    pair_schema = pair["schema"]
    if pair_schema not in (SCHEMA, VERIFIED_SCHEMA, POLICY_SCHEMA, TRANSITION_PAIR_SCHEMA):
        raise InvalidEvidence("paired firmware manifest schema is unsupported")
    conditions_pin = hash_value(pair["conditions_sha256"], "pair conditions")
    conditions = validate_keys(read_json(conditions_path, conditions_pin), ("schema", *SIDES), "paired conditions")
    if conditions["schema"] != CONDITIONS_SCHEMA:
        raise InvalidEvidence("paired conditions schema is unsupported")
    reference, ref_captures = read_side(reference_dir, pair["reference"], conditions["reference"], pair_schema)
    candidate, cand_captures = read_side(candidate_dir, pair["candidate"], conditions["candidate"], pair_schema)
    ref_score, cand_score = reference["score"], candidate["score"]
    old, new = ref_score["run"], cand_score["run"]
    transition = pair_schema == TRANSITION_PAIR_SCHEMA
    same_firmware = reference["firmware_sha256"] == candidate["firmware_sha256"]
    checks = (
        (old["run_id"] == new["run_id"], "same_run_id"),
        (old["scope"] != new["scope"], "different_scopes"),
        (old["unit_identity_sha256"] != new["unit_identity_sha256"], "different_units"),
        (max(old["start_unix_ms"], new["start_unix_ms"]) < min(old["end_unix_ms"], new["end_unix_ms"]),
         "overlapping_windows"),
        (ref_score["protocol"] != cand_score["protocol"], "different_pool_protocols"),
        (reference["controls"] != candidate["controls"], "different_operating_conditions"),
        (any(None in side["controls"].values() for side in (reference, candidate)), "operating_conditions_missing"),
        (bool(set(ref_captures) & set(cand_captures)), "reused_capture_bytes"),
        (pair_schema != SCHEMA and reference["meter"] != candidate["meter"], "different_meter_calibration"),
        (None in (reference["firmware_sha256"], candidate["firmware_sha256"]), "firmware_identity_missing"),
        (pair_schema != POLICY_SCHEMA and same_firmware and reference["firmware_sha256"] is not None,
         "same_firmware_artifact"),
        (pair_schema == POLICY_SCHEMA and not same_firmware, "different_policy_firmware_artifacts"),
        (pair_schema == POLICY_SCHEMA and reference.get("effective_profile") == candidate.get("effective_profile"),
         "same_effective_policy"),
    )
    reasons = [reason for present, reason in checks if present]
    for side, result in zip(SIDES, (ref_score, cand_score)):
        if result["status"] != "scored":
            if transition:
                reasons.extend(f"{side}:{reason}" for reason in result["reasons"])
            else:
                reasons.append(f"{side}:{result['reason']}")
    if transition:
        if old["end_unix_ms"] - old["start_unix_ms"] != new["end_unix_ms"] - new["start_unix_ms"]:
            reasons.append("different_transition_windows")
        if ref_score["ack_deadline_unix_ms"] - old["end_unix_ms"] != cand_score["ack_deadline_unix_ms"] - new["end_unix_ms"]:
            reasons.append("different_transition_ack_grace_periods")
    plan_report = {}
    if observation_plan is not None:
        observed, failures = check_observation_plan(observation_plan, (ref_score, cand_score), transition=transition)
        reasons.extend(failures)
        plan_report["observation_plan"] = observed
    return {
        "schema": pair_schema, "status": "unscored" if reasons else "compared", "reasons": reasons,
        "conditions_sha256": conditions_pin, "reference": reference, "candidate": candidate,
        "observed_window_metrics": None if reasons else (
            summarize_transition(ref_score, cand_score) if transition else summarize(ref_score, cand_score)
        ),
        **plan_report,
    }


def ratio_summary(log_ratios: list[float]) -> dict:
    center = statistics.mean(log_ratios)
    summary = {"samples": len(log_ratios), "geometric_mean_ratio": math.exp(center),
               "ratio_observed_range": [math.exp(min(log_ratios)), math.exp(max(log_ratios))],
               "between_sample_log_ratio_stdev": statistics.stdev(log_ratios) if len(log_ratios) > 1 else None,
               "bootstrap_95_percent_interval": None}
    # Small samples disclose their observed spread without attaching a
    # misleading percentile interval. Resample whole units or paired windows.
    if len(log_ratios) >= 4:
        sampler = random.Random(0)
        means = sorted(statistics.mean(sampler.choices(log_ratios, k=len(log_ratios))) for _ in range(5000))
        summary["bootstrap_95_percent_interval"] = [math.exp(means[125]), math.exp(means[4874])]
    return summary


def series_pair_name(value: object) -> str:
    name = identifier(value, "series pair directory")
    if Path(name).name != name or name in (".", ".."):
        raise InvalidEvidence("series pair directory must be a direct child of the series")
    return name


def read_series_order_plan(path: Path, expected_sha256: str) -> dict:
    digest = hash_value(expected_sha256, "series order plan")
    plan = validate_keys(read_json(path, digest), ("schema", "pairs"), "series order plan")
    planned = plan["pairs"]
    if plan["schema"] != SERIES_ORDER_PLAN_SCHEMA or not isinstance(planned, list) or not 2 <= len(planned) <= 200:
        raise InvalidEvidence("series order plan requires 2 to 200 scheduled pairs")
    seen = set()
    counts = {}
    for entry in planned:
        fields = ("directory", "unit_identity_sha256", "first_in_time")
        row = validate_keys(entry, fields, "series order plan pair")
        name = series_pair_name(row["directory"])
        unit = hash_value(row["unit_identity_sha256"], "series order plan unit")
        first = row["first_in_time"]
        if name in seen or first not in SIDES:
            raise InvalidEvidence("series order plan requires unique pair names and reference or candidate first")
        seen.add(name)
        count = counts.setdefault(unit, dict.fromkeys(SIDES, 0))
        count[first] += 1
    if any(count["reference"] != count["candidate"] for count in counts.values()):
        raise InvalidEvidence("series order plan must schedule equal reference-first and candidate-first pairs on each unit")
    return plan | {"sha256": digest}


def check_series_order_plan(plan: dict, observed: dict) -> tuple[dict, list[str]]:
    planned = {row["directory"]: row for row in plan["pairs"]}
    reasons = []
    if planned.keys() != observed.keys():
        reasons.append("series_order_plan_pair_set_mismatch")
    end_by_unit = {}
    for name, expected in planned.items():
        current = observed.get(name)
        if current is None:
            continue
        unit = expected["unit_identity_sha256"]
        if current["unit_identity_sha256"] != unit:
            reasons.append(f"{name}:series_order_plan_unit_mismatch")
            continue
        if expected["first_in_time"] != current["first_in_time"]:
            reasons.append(f"{name}:series_order_plan_first_run_mismatch")
        if unit in end_by_unit and current["start_unix_ms"] < end_by_unit[unit]:
            reasons.append(f"{name}:series_order_plan_pairs_interleaved_or_out_of_order")
        end_by_unit[unit] = max(end_by_unit.get(unit, 0), current["end_unix_ms"])
    return plan | {"passed": not reasons, "observed": list(observed.values())}, reasons


def compare_series(path: Path, *, observation_plan: dict | None = None, order_plan: dict | None = None) -> dict:
    document = validate_keys(read_json(path), ("schema", "pairs"), "comparison series")
    pairs = document["pairs"]
    if document["schema"] != SERIES_SCHEMA or not isinstance(pairs, list) or not 2 <= len(pairs) <= 200:
        raise InvalidEvidence("comparison series requires 2 to 200 digest-pinned pairs")
    owners = {}
    records = []
    all_captures = set()
    all_runs = set()
    windows = {}
    conditions = None
    observed_order = {}
    duration_failures = {}
    for binding in pairs:
        binding = validate_keys(binding, ("directory", "pair_manifest_sha256"), "series pair")
        name = series_pair_name(binding["directory"])
        directory = path.parent / name
        require_real_directory(directory, "series pair directory")
        pair = compare(directory / "pair.json", directory / "conditions.json",
                       directory / "reference", directory / "candidate",
                       pair_sha256=hash_value(binding["pair_manifest_sha256"], "series pair"),
                       observation_plan=observation_plan)
        wrong_duration = any(reason.endswith(":observation_plan_window_not_exact_duration")
                             for reason in pair["reasons"])
        if pair["schema"] not in (VERIFIED_SCHEMA, POLICY_SCHEMA) or (
            pair["status"] != "compared" and not wrong_duration
        ):
            raise InvalidEvidence(f"series pair {name} needs verified, comparable receipts: {pair['reasons']}")
        sides = [pair[side] for side in SIDES]
        custody = (pair["schema"], [(side["firmware_sha256"], side["effective_profile"], side["controls"],
                                     side["score"]["protocol"], side["score"]["run"]["scope"]) for side in sides])
        if conditions is None:
            conditions = custody
        elif conditions != custody:
            raise InvalidEvidence("series pairs changed protocol, conditions, firmware or effective profile")
        for side in sides:
            run = side["score"]["run"]
            key = (run["unit_identity_sha256"], run["run_id"])
            capture = set(side["source_capture_sha256"])
            if key in all_runs or all_captures & capture:
                raise InvalidEvidence("series reused a run or independent capture")
            all_runs.add(key)
            all_captures.update(capture)
            unit_windows = windows.setdefault(run["unit_identity_sha256"], [])
            begin, end = run["start_unix_ms"], run["end_unix_ms"]
            if any(max(begin, previous_begin) < min(end, previous_end) for previous_begin, previous_end in unit_windows):
                raise InvalidEvidence("series reused overlapping windows on one physical unit")
            unit_windows.append((begin, end))
        unit = sides[0]["score"]["run"]["unit_identity_sha256"]
        side_runs = [side["score"]["run"] for side in sides]
        first = "reference" if side_runs[0]["start_unix_ms"] < side_runs[1]["start_unix_ms"] else "candidate"
        if order_plan is not None:
            observed_order[name] = {"directory": name, "unit_identity_sha256": unit, "first_in_time": first,
                                    "start_unix_ms": min(run["start_unix_ms"] for run in side_runs),
                                    "end_unix_ms": max(run["end_unix_ms"] for run in side_runs)}
        if wrong_duration:
            duration_failures[name] = {"reasons": pair["reasons"], "observed": pair["observation_plan"]["observed"]}
            continue
        old, new = [Decimal(side["score"]["estimated_j_per_accepted_th"]) for side in sides]
        owners.setdefault(unit, []).append(float((new / old).ln()))
        record = {"directory": name, "unit_identity_sha256": unit, "candidate_to_reference_j_per_th_ratio": str(new / old),
                  "first_in_time": first}
        if observation_plan is not None:
            record["observation_plan_observed"] = pair["observation_plan"]["observed"]
        records.append(record)
    order_report = {}
    reasons = []
    if order_plan is not None:
        report, reasons = check_series_order_plan(order_plan, observed_order)
        order_report["series_order_plan"] = report
    if duration_failures:
        reasons.extend(f"{name}:{reason}" for name, row in duration_failures.items() for reason in row["reasons"])
        order_report["observation_plan"] = observation_plan | {"passed": False, "failed_pairs": duration_failures}
    if reasons:
        return {"schema": SERIES_SCHEMA, "status": "unscored", "reasons": reasons,
                "equal_unit_weighted_ratio": None, "per_unit": None, **order_report}
    units = {unit: ratio_summary(own) for unit, own in owners.items()}
    return {
        "schema": SERIES_SCHEMA, "status": "compared", "pairs": records, "per_unit": units,
        "equal_unit_weighted_ratio": ratio_summary([statistics.mean(own) for own in owners.values()]),
        **({"observation_plan": observation_plan | {"passed": True}} if observation_plan is not None else {}),
        **order_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pair", type=Path, help="digest-pinned paired run manifest")
    source.add_argument("--series", type=Path, help="series of independent, verified matched pairs")
    parser.add_argument("--conditions", type=Path, help="saved run and operating condition record")
    parser.add_argument("--reference", type=Path, help="reference capture directory")
    parser.add_argument("--candidate", type=Path, help="candidate capture directory")
    parser.add_argument("--room-bench", type=Path, help="External room thermometer evidence for a matched transition pair")
    parser.add_argument("--acoustic-bench", type=Path, help="Independent A-weighted sound captures for a matched pair")
    parser.add_argument("--observation-plan", type=Path, help="Common predeclared meter gap and settled-window limits")
    parser.add_argument("--observation-plan-sha256", help="Independent SHA-256 of the observation plan")
    parser.add_argument("--series-order-plan", type=Path, help="Predeclared per-unit order for matched repetitions")
    parser.add_argument("--series-order-plan-sha256", help="Independent SHA-256 of the series order plan")
    args = parser.parse_args()
    pair_args = (args.conditions, args.reference, args.candidate)
    if args.pair and any(value is None for value in pair_args):
        parser.error("--pair requires --conditions, --reference and --candidate")
    if args.series and any(value is not None for value in pair_args):
        parser.error("--series supplies its own pair directories")
    if args.room_bench and args.series:
        parser.error("--room-bench requires --pair")
    if args.acoustic_bench and args.series:
        parser.error("--acoustic-bench requires --pair")
    if (args.observation_plan is None) != (args.observation_plan_sha256 is None):
        parser.error("--observation-plan and --observation-plan-sha256 must be supplied together")
    if (args.series_order_plan is None) != (args.series_order_plan_sha256 is None):
        parser.error("--series-order-plan and --series-order-plan-sha256 must be supplied together")
    if args.series_order_plan is not None and args.series is None:
        parser.error("--series-order-plan requires --series")
    try:
        observation_plan = (read_observation_plan(args.observation_plan, args.observation_plan_sha256)
                            if args.observation_plan is not None else None)
        order_plan = (read_series_order_plan(args.series_order_plan, args.series_order_plan_sha256)
                      if args.series_order_plan is not None else None)
        if args.series:
            result = compare_series(args.series, observation_plan=observation_plan, order_plan=order_plan)
        else:
            room_bench = read_room_bench(args.room_bench) if args.room_bench else None
            acoustic_bench = read_acoustic_bench(args.acoustic_bench) if args.acoustic_bench else None
            pair_pins = {bench["pair_manifest_sha256"] for bench in (room_bench, acoustic_bench) if bench is not None}
            if len(pair_pins) > 1:
                raise InvalidEvidence("room and acoustic captures identify different comparison pairs")
            pair_pin = next(iter(pair_pins), None)
            result = compare(args.pair, *pair_args, pair_sha256=pair_pin, observation_plan=observation_plan)
            verified_pair_compared = result["status"] == "compared"
            if room_bench is not None:
                if result["schema"] != TRANSITION_PAIR_SCHEMA:
                    raise InvalidEvidence("room measurements require a matched transition pair")
                attach_room_comparison(result, room_bench, (args.reference, args.candidate))
            if acoustic_bench is not None:
                if result["schema"] == SCHEMA:
                    raise InvalidEvidence("acoustic measurements require digest-verified firmware and run inputs")
                attach_acoustic_comparison(result, acoustic_bench, (args.reference, args.candidate),
                                           pair_compared=verified_pair_compared)
    except (OSError, ValueError, ArithmeticError) as error:
        schema = SERIES_SCHEMA if args.series else SCHEMA
        print(json.dumps({"schema": schema, "status": "invalid", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2, default=str))
    acoustic_status = result.get("acoustic", {}).get("status", "compared")
    return 0 if result["status"] == acoustic_status == "compared" else 3


if __name__ == "__main__":
    raise SystemExit(main())
