#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Replay synthetic tuning trials through the wall-work scorer."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import random
import statistics
import subprocess
import tempfile

from score_wall_work import (
    HASHES_PER_DIFFICULTY_ONE,
    LEDGER_SCHEMA,
    SCHEMA as SCORE_SCHEMA,
    TERA,
    InvalidEvidence,
    estimate_energy,
    normalize_bench_ledger,
    pool_work,
    score,
    sha256,
)


SCHEMA = "dcentos-synthetic-efficiency-replay/v1"
RUST_SCHEMA = "dcentos.efficiency-replay.v1"
BASELINE = "fixed_baseline"
PHASES = ("selection", "validation")
SAMPLE_SECONDS = 10
WINDOWS_PER_POINT = 2
METER_ACCURACY_PPM = 10_000


@dataclass(frozen=True)
class Profile:
    name: str
    accepted_th_per_s: float
    wall_watts: float
    peak_temp_c: float


# Fictional operating points. The wire fixture binds them to invented
# coordinates for Rust range and slew checks.
PROFILES = (
    Profile(BASELINE, 100, 3020, 70),
    Profile("low_work", 72, 1640, 59),
    Profile("near_floor", 94, 2300, 65),
    Profile("balanced", 100, 2460, 68),
    Profile("high_load", 110, 3430, 81),
)


@dataclass(frozen=True)
class Scenario:
    name: str
    assigned_difficulty: int = 6144
    candidate_power_scale: float = 1.0
    validation_warming_c: float = 0.0
    validation_fault: str | None = None


SCENARIOS = (
    Scenario("nominal"),
    Scenario("weak_gain", candidate_power_scale=1.19),
    Scenario("sparse_shares", assigned_difficulty=131072),
    Scenario("hotter_validation", validation_warming_c=18),
    Scenario("meter_gap", validation_fault="meter_gap"),
    Scenario("unknown_credit", validation_fault="unknown_credit"),
    Scenario("meter_identity_change", validation_fault="meter_identity_change"),
    Scenario("zero_work", validation_fault="zero_work"),
)


def compact_json(document: object) -> bytes:
    return json.dumps(document, separators=(",", ":"), allow_nan=False).encode()


def simulated_ledger(run: dict, difficulty: int, work_rate: float, fault: str | None, rng: random.Random) -> bytes:
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    rows = [dict(event="start", unix_ms=start, schema=LEDGER_SCHEMA, protocol="stratum-v1")]
    if work_rate > 0 and fault != "zero_work":
        rate_per_ms = work_rate * TERA / (HASHES_PER_DIFFICULTY_ONE * difficulty * 1000)
        elapsed_ms = rng.expovariate(rate_per_ms)
        epoch = run["run_id"]
        while start + int(elapsed_ms) + 1 < end:
            stamp = start + int(elapsed_ms)
            share_id = str(len(rows))
            rows.append(dict(event="submit", unix_ms=stamp, epoch=epoch, share_id=share_id,
                             assigned_difficulty=None if fault == "unknown_credit" else difficulty))
            rows.append(dict(event="outcome", unix_ms=stamp + 1, epoch=epoch,
                             share_ids=[share_id], kind="accepted", raw_credit=None))
            elapsed_ms += rng.expovariate(rate_per_ms)
        rows.sort(key=lambda row: row["unix_ms"])
    rows.append(dict(event="end", unix_ms=end))
    return b"".join(compact_json(dict(sequence=sequence, **row)) + b"\n"
                    for sequence, row in enumerate(rows, 1))


def simulated_observation(
    scenario: Scenario,
    seed: int,
    phase: str,
    block: int,
    point_index: int,
    duration_seconds: int,
    meter_path: Path,
) -> dict:
    profile = PROFILES[point_index]
    # Each block shares ambient perturbations. Validation uses independent
    # share and meter draws, avoiding evaluation on the same sample used to choose a point.
    environment = random.Random(f"environment/{seed}/{phase}/{block}")
    observation_id = f"{seed}/{phase}/{block}/{profile.name}"
    meter_rng = random.Random(f"meter/{observation_id}")
    pool_rng = random.Random(f"pool/{observation_id}")
    order = point_index if block % 2 == 0 else len(PROFILES) - point_index - 1
    epoch = block * len(PROFILES) + order + 1
    elapsed_ms = epoch * (duration_seconds + SAMPLE_SECONDS) * 1000
    start_ms = 1_800_000_000_000 + elapsed_ms
    scope_run_id = f"synthetic/{scenario.name}/{seed}/{phase}"
    run = dict(
        run_id=f"{scope_run_id}/{block}/{profile.name}",
        unit_identity_sha256=sha256(f"synthetic-unit/{seed}".encode()),
        clock_alignment_id="simulated-common-clock",
        scope="synthetic",
        start_unix_ms=start_ms,
        end_unix_ms=start_ms + duration_seconds * 1000,
    )
    validation = phase == "validation"
    warming = scenario.validation_warming_c if validation else 0.0
    fault = scenario.validation_fault if validation and point_index else None
    work_rate = profile.accepted_th_per_s * environment.uniform(0.985, 1.015) * (1 - warming / 300)
    scale = scenario.candidate_power_scale if point_index else 1.0
    wall_watts = profile.wall_watts * scale * environment.uniform(0.99, 1.01) + 4 * warming
    peak_temp_c = profile.peak_temp_c + warming + environment.uniform(-1.0, 1.0)
    samples = [
        (start_ms + seconds * 1000, round(wall_watts * meter_rng.uniform(0.99, 1.01) * 1000))
        for seconds in range(0, duration_seconds + 1, SAMPLE_SECONDS)
    ]
    if fault == "meter_gap":
        del samples[len(samples) // 2]
    sample_csv = ("wall_unix_ms,power_mw\n" + "".join(f"{stamp},{power}\n" for stamp, power in samples)).encode()
    meter_path.write_bytes(sample_csv)
    meter = dict(
        schema=SCORE_SCHEMA, run=run, source="external_ac_true_power",
        instrument_id=("simulated-replacement-instrument" if fault == "meter_identity_change"
                       else "simulated-true-power-instrument"),
        calibration_id="simulated-meter-error-model",
        max_gap_ms=SAMPLE_SECONDS * 1000, accuracy_ppm=METER_ACCURACY_PPM,
        samples_sha256=sha256(sample_csv),
    )
    pool = normalize_bench_ledger(simulated_ledger(run, scenario.assigned_difficulty, work_rate, fault, pool_rng), run)
    try:
        scored = score(pool, meter, meter_path)
    except InvalidEvidence as error:
        # Unexpected scorer refusals indicate a replay generator defect.
        if fault != "meter_gap" or str(error) != "meter sample gap exceeds its declared coverage bound":
            raise
        scored = dict(status="unscored", reason="meter_coverage_gap")
    power_max_gap_ms = max(right[0] - left[0] for left, right in zip(samples, samples[1:]))
    joules = scored.get("estimated_ac_joules")
    if joules is None:
        # Record the interpolated energy with its true gap in the Rust fixture.
        # Keeping work complete isolates the gap gate from the credit gate.
        joules, _, _, _ = estimate_energy(meter | {"max_gap_ms": power_max_gap_ms}, run, meter_path)
        outcomes, difficulty, unknown, _ = pool_work(pool, run)
    else:
        outcomes = scored["outcomes"]
        difficulty = scored["known_accepted_difficulty"]
        unknown = scored["accepted_unknown_count"]
    difficulty_sum = float(difficulty)
    window = dict(
        scope=dict(run_id=scope_run_id, hardware_id=run["unit_identity_sha256"], firmware_id="synthetic-firmware",
                   pool_route_id="synthetic-stratum-v1", meter_id=meter["instrument_id"],
                   calibration_id=meter["calibration_id"], source="synthetic"),
        point=dict(point_id=point_index + 1, chains=[dict(chain_id=0, rail_mv=1000 - 5 * point_index,
                                                        chip_mhz=[500 - 5 * point_index])]),
        applied_epoch=epoch,
        acknowledged_at_ms=elapsed_ms - SAMPLE_SECONDS * 1000,
        start_ms=elapsed_ms,
        end_ms=elapsed_ms + duration_seconds * 1000,
        wall_energy_j=float(joules),
        wall_meter_relative_error=METER_ACCURACY_PPM / 1_000_000,
        peak_wall_watts=max(power for _, power in samples) / 1000,
        power_max_gap_ms=power_max_gap_ms,
        peak_chip_temp_c=peak_temp_c,
        thermal_max_gap_ms=SAMPLE_SECONDS * 1000,
        thermal_throttled=False,
        credit_complete=(unknown == 0),
        accepted_shares=outcomes["accepted"],
        accepted_difficulty_sum=difficulty_sum,
        accepted_difficulty_sum_squares=difficulty_sum * scenario.assigned_difficulty,
    )
    return dict(
        score=scored, window=window,
        pool_capture_sha256=pool["capture_sha256"],
        meter_samples_sha256=meter["samples_sha256"],
    )


def rust_policy(duration_seconds: int) -> dict:
    return dict(
        min_window_ms=duration_seconds * 1000, max_observation_gap_ms=SAMPLE_SECONDS * 1000,
        min_settle_ms=SAMPLE_SECONDS * 1000, min_windows=WINDOWS_PER_POINT, min_effective_shares=200,
        min_accepted_ths=89.0, max_wall_watts=3250.0, max_chip_temp_c=79.0,
        min_frequency_mhz=450, max_frequency_mhz=550, min_voltage_mv=950, max_voltage_mv=1050,
        max_frequency_step_mhz=30, max_voltage_step_mv=30,
        max_pair_span_ms=(duration_seconds + SAMPLE_SECONDS) * 1000 * len(PROFILES) * WINDOWS_PER_POINT,
        minimum_relative_improvement=0.02,
    )


def rust_payload(observations: list[list[dict]], duration_seconds: int) -> dict:
    windows = [[row["window"] for row in group] for group in observations]
    return dict(schema=RUST_SCHEMA, policy=rust_policy(duration_seconds), baseline=windows[0], candidates=windows[1:])


def observed_metrics(group: list[dict]) -> tuple[float, float, float] | None:
    scored = [row["score"] for row in group]
    if any(row["status"] != "scored" for row in scored):
        return None
    joules = sum(float(row["estimated_ac_joules"]) for row in scored)
    th = sum(float(row["estimated_accepted_th"]) for row in scored)
    seconds = sum((row["run"]["end_unix_ms"] - row["run"]["start_unix_ms"]) / 1000 for row in scored)
    return joules / th, th / seconds, joules / seconds


def choose_point_estimate(groups: list[list[dict]], policy: dict) -> int:
    reference = observed_metrics(groups[0])
    if reference is None:
        return 0
    viable = [(reference[0], 0)]
    for index, group in enumerate(groups[1:], 1):
        score = observed_metrics(group)
        if score is None or score[1] < policy["min_accepted_ths"]:
            continue
        if any(row["window"]["peak_wall_watts"] > policy["max_wall_watts"]
               or row["window"]["peak_chip_temp_c"] > policy["max_chip_temp_c"] for row in group):
            continue
        viable.append((score[0], index))
    return min(viable)[1]


def assess_on_validation(groups: list[list[dict]], point_index: int, policy: dict) -> dict:
    group = groups[point_index]
    reference = observed_metrics(groups[0])
    score = observed_metrics(group)
    reasons = [row["score"]["reason"] for row in group if row["score"]["status"] != "scored"]
    matched_scope = all(row["window"]["scope"] == groups[0][0]["window"]["scope"] for row in group)
    if not matched_scope:
        reasons.append("validation_provenance_changed")
    if score is not None and score[1] < policy["min_accepted_ths"]:
        reasons.append("below_accepted_work_floor")
    if any(row["window"]["peak_wall_watts"] > policy["max_wall_watts"] for row in group):
        reasons.append("above_wall_power_cap")
    if any(row["window"]["peak_chip_temp_c"] > policy["max_chip_temp_c"] for row in group):
        reasons.append("above_thermal_cap")
    paired = matched_scope and score is not None and reference is not None
    if not paired:
        reasons.append("paired_validation_unscored")
    return dict(
        selected=PROFILES[point_index].name,
        validation_constraints_passed=not reasons,
        validation_limitations=sorted(set(reasons)),
        validation_jth_ratio=(score[0] / reference[0]) if paired else None,
        validation_accepted_th_per_s=score[1] if score is not None else None,
        validation_wall_watts=score[2] if score is not None else None,
    )


def run_rust(evaluator: Path, payload: dict, input_path: Path) -> dict:
    input_path.write_bytes(compact_json(payload))
    process = subprocess.run([str(evaluator), str(input_path)], capture_output=True, text=True, timeout=30)
    if process.returncode:
        raise ValueError(f"Rust replay failed ({process.returncode}): {process.stderr.strip()}")
    result = json.loads(process.stdout)
    if (not isinstance(result, dict) or result.get("mode") != "offline_shadow"
            or result.get("hardware_actuation") is not False or result.get("publication_admissible") is not False):
        raise ValueError("Rust evaluator did not return a non-actuating shadow replay")
    return result


def rust_point_index(result: dict) -> int:
    decision = result.get("decision")
    if decision is None:
        return 0
    if not isinstance(decision, dict):
        raise ValueError("Rust evaluator returned an invalid shadow decision")
    if decision.get("decision") == "hold":
        return 0
    if decision.get("decision") != "recommend" or decision.get("source") != "synthetic":
        raise ValueError("Rust evaluator returned an unknown shadow decision")
    point = decision.get("point")
    point_id = point.get("point_id") if isinstance(point, dict) else None
    if type(point_id) is not int or not 2 <= point_id <= len(PROFILES):
        raise ValueError("Rust evaluator recommended a point outside the replay")
    return point_id - 1


def run_trial(
    scenario: Scenario,
    seed: int,
    duration_seconds: int,
    staging: Path,
    *,
    details: bool,
    fixture_dir: Path | None,
    evaluator: Path | None,
) -> dict:
    by_phase = {
        phase: [
            [simulated_observation(scenario, seed, phase, block, index, duration_seconds, staging / "meter.csv")
             for block in range(WINDOWS_PER_POINT)] for index in range(len(PROFILES))
        ] for phase in PHASES
    }
    point_policy = rust_policy(duration_seconds)
    selected = choose_point_estimate(by_phase["selection"], point_policy)
    summary = dict(
        seed=seed,
        fixed_baseline=assess_on_validation(by_phase["validation"], 0, point_policy),
        point_estimate=assess_on_validation(by_phase["validation"], selected, point_policy),
    )
    if details:
        summary["observations"] = by_phase
    if fixture_dir is None and evaluator is None:
        return summary
    payloads = {phase: rust_payload(by_phase[phase], duration_seconds) for phase in PHASES}
    if fixture_dir is not None:
        for phase, payload in payloads.items():
            path = fixture_dir / f"{scenario.name}-{seed}-{phase}.json"
            path.write_bytes(compact_json(payload) + b"\n")
    if evaluator is not None:
        input_path = staging / "rust-evidence.json"
        selection = run_rust(evaluator, payloads["selection"], input_path)
        selected = rust_point_index(selection)
        validation = None
        confirmed = False
        if selected:
            payload = payloads["validation"]
            # Freeze the selection before evaluating held-out data. Other points
            # cannot become winners through a second pass over validation evidence.
            payload["candidates"] = [payload["candidates"][selected - 1]]
            validation = run_rust(evaluator, payload, input_path)
            confirmed = rust_point_index(validation) == selected
        summary["rust"] = dict(
            selection=selection, validation=validation,
            confirmed_selection=confirmed, shadow_decision=PROFILES[selected if confirmed else 0].name,
        )
        summary["rust_evaluator"] = assess_on_validation(by_phase["validation"], selected, point_policy)
        if selected and not confirmed:
            summary["rust_evaluator"]["validation_constraints_passed"] = False
            summary["rust_evaluator"]["validation_limitations"].append("rust_held_out_evidence_refused")
    return summary


def replay(
    scenarios: list[Scenario],
    seed: int,
    repetitions: int,
    duration_seconds: int,
    *,
    details: bool = False,
    fixture_dir: Path | None = None,
    evaluator: Path | None = None,
) -> dict:
    results = []
    with tempfile.TemporaryDirectory(prefix="dcent-efficiency-replay-") as directory:
        staging = Path(directory)
        for scenario in scenarios:
            trials = [
                run_trial(
                    scenario, trial_seed, duration_seconds, staging,
                    details=details, fixture_dir=fixture_dir, evaluator=evaluator,
                ) for trial_seed in range(seed, seed + repetitions)
            ]
            summaries = {}
            policies = (BASELINE, "point_estimate", "rust_evaluator") if evaluator else (BASELINE, "point_estimate")
            for name in policies:
                rows = [trial[name] for trial in trials]
                ratios = [row["validation_jth_ratio"] for row in rows if row["validation_jth_ratio"] is not None]
                eligible_ratios = [
                    row["validation_jth_ratio"] for row in rows
                    if row["selected"] != BASELINE and row["validation_constraints_passed"]
                ]
                summaries[name] = dict(
                    selections=dict(Counter(row["selected"] for row in rows)),
                    validation_limit_violations=sum(not row["validation_constraints_passed"] for row in rows),
                    paired_validation_count=len(ratios),
                    median_jth_ratio=statistics.median(ratios) if ratios else None,
                    eligible_candidate_count=len(eligible_ratios),
                    median_eligible_candidate_jth_ratio=statistics.median(eligible_ratios) if eligible_ratios else None,
                )
            if evaluator:
                summaries["rust_evaluator"].update(
                    confirmed_selections=sum(trial["rust"]["confirmed_selection"] for trial in trials),
                    shadow_decisions=dict(Counter(trial["rust"]["shadow_decision"] for trial in trials)),
                )
            results.append(dict(scenario=asdict(scenario), policies=summaries, trials=trials))
    return dict(
        schema=SCHEMA, scope="synthetic", physical_qualification=False, can_apply_to_miner=False,
        parameters=dict(seed=seed, repetitions=repetitions, window_seconds=duration_seconds,
                        profiles=[asdict(profile) for profile in PROFILES], policy=rust_policy(duration_seconds)),
        scenarios=results,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    scenarios = {scenario.name: scenario for scenario in SCENARIOS}
    parser.add_argument("--scenario", action="append", choices=scenarios, help="repeat to restrict the scenario set")
    parser.add_argument("--seed", type=int, default=20261120, help="first matched trial seed")
    parser.add_argument("--repetitions", type=int, default=4)
    parser.add_argument("--window-seconds", type=int, default=480)
    parser.add_argument("--details", action="store_true", help="include source digests and synthetic window observations")
    parser.add_argument("--write-rust-fixtures", type=Path, help="create a new directory of synthetic Rust evidence inputs")
    parser.add_argument("--evaluator", type=Path, help="run this local Rust replay executable against each evidence set")
    args = parser.parse_args()
    if not 0 <= args.seed < 2**32 or not 1 <= args.repetitions <= 64:
        parser.error("choose a 32-bit nonnegative seed and 1 to 64 repetitions")
    if not 60 <= args.window_seconds <= 1800 or args.window_seconds % SAMPLE_SECONDS:
        parser.error("window length must be a multiple of 10 seconds between 60 and 1800")
    try:
        fixture_dir = args.write_rust_fixtures
        evaluator = args.evaluator.resolve(strict=True) if args.evaluator else None
        if fixture_dir is not None:
            fixture_dir.mkdir()
        output = replay(
            [scenarios[name] for name in dict.fromkeys(args.scenario or scenarios)], args.seed, args.repetitions,
            args.window_seconds, details=args.details, fixture_dir=fixture_dir, evaluator=evaluator,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"efficiency replay: {error}\n")
    print(json.dumps(output, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
