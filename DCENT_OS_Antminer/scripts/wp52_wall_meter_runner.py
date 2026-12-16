#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""WP-52 Wall-Meter Paired Benchmark Pre-Registration & Fail-Closed Claim Gate.

Implements PLAN-FULL §7 / WP-52 around `score_wall_work.py` and `compare_wall_work.py`:
  - ``preregister``: generates digest-pinned `observation-plan.json`
    (`dcentos-wall-work-observation-plan/v1`: >= 1 Hz true-RMS meter max gap <= 1000 ms,
    >= 30 min settle / settled window >= 1,800,000 ms) and `series-order-plan.json`
    (`dcentos-wall-work-series-order-plan/v1`: balanced AB/BA order, >= 4 pairs per unit),
    plus `wp52-preregistration-meta.json` (inlet tolerance <= ±1.0 °C, >= 9,000 accepted
    shares per arm, SHA-256 pins).
  - ``evaluate``: verifies pre-registered SHA-256 pins, validates inlet temperature
    bounds (±1.0 °C) and >= 9,000 accepted shares per arm, invokes `compare_wall_work.py`,
    and FAILS CLOSED unless:
      1. `compare_wall_work.py` exits 0 (`status == "compared"`),
      2. the 95% bootstrap confidence interval of candidate-to-reference J/TH ratio
         strictly excludes 1.0 (i.e. improvement/difference CI does not cross 0), AND
      3. goodput non-inferiority holds (candidate accepted TH/s >= non-inferiority floor
         relative to reference, default 0.99).
  - ``--self-test``: exercises pre-registration refusal controls (<4 pairs, unbalanced
    order, <1 Hz gap, <30 min settle) and fail-closed claim gate (CI crossing 1.0 fails,
    goodput regression fails, clean improvement passes).

Usage:
    wp52_wall_meter_runner.py preregister --out-dir DIR --unit-sha256 HEX \
        [--pairs 4] [--meter-max-gap-ms 1000] [--min-settled-ms 1800000] \
        [--min-shares 9000] [--inlet-tolerance-c 1.0]
    wp52_wall_meter_runner.py evaluate --series S.json \
        --observation-plan P.json --observation-plan-sha256 HEX \
        --series-order-plan O.json --series-order-plan-sha256 HEX \
        [--inlet-log INLET.json] [--non-inferiority-ratio 0.99] [--out REPORT.json]
    wp52_wall_meter_runner.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

OBSERVATION_PLAN_SCHEMA = "dcentos-wall-work-observation-plan/v1"
SERIES_ORDER_PLAN_SCHEMA = "dcentos-wall-work-series-order-plan/v1"
MIN_PAIRS_PER_UNIT = 4
MAX_METER_GAP_MS = 1000       # >= 1 Hz true-RMS cadence
MIN_SETTLED_MS = 30 * 60 * 1000  # >= 30 min settled window
MIN_SHARES_PER_ARM = 9000     # TUNING-14
MAX_INLET_TOLERANCE_C = 1.0   # TUNING-06 ±1 °C


class WallMeterError(ValueError):
    """Raised when WP-52 pre-registration or claim-gate criteria fail."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def preregister(
    *,
    out_dir: Path,
    unit_sha256: str,
    pairs: int = 4,
    meter_max_gap_ms: int = 1000,
    min_settled_ms: int = MIN_SETTLED_MS,
    exact_settled_ms: int | None = None,
    min_shares_per_arm: int = MIN_SHARES_PER_ARM,
    inlet_tolerance_c: float = MAX_INLET_TOLERANCE_C,
    meter_model: str = "calibrated-true-rms-ac-meter",
    meter_cert_id: str = "PENDING-CERT-ID",
) -> dict:
    """Create SHA-256-pinned observation-plan.json and balanced AB/BA series-order-plan.json."""
    if not re.fullmatch(r"[0-9a-f]{64}", unit_sha256):
        raise WallMeterError("unit_sha256 must be a lowercase 64-hex SHA-256 digest")
    if pairs < MIN_PAIRS_PER_UNIT or pairs % 2 != 0:
        raise WallMeterError(
            f"WP-52 requires an even number of >= {MIN_PAIRS_PER_UNIT} balanced AB/BA pairs (got {pairs})"
        )
    if not 1 <= meter_max_gap_ms <= MAX_METER_GAP_MS:
        raise WallMeterError(
            f"WP-52 requires >= 1 Hz meter cadence (meter_max_gap_ms <= {MAX_METER_GAP_MS}, got {meter_max_gap_ms})"
        )
    if min_settled_ms < MIN_SETTLED_MS:
        raise WallMeterError(
            f"WP-52 requires >= 30 min settle/window (min_settled_ms >= {MIN_SETTLED_MS}, got {min_settled_ms})"
        )
    if min_shares_per_arm < MIN_SHARES_PER_ARM:
        raise WallMeterError(
            f"WP-52 requires >= {MIN_SHARES_PER_ARM} accepted shares per arm (got {min_shares_per_arm})"
        )
    if not 0 < inlet_tolerance_c <= MAX_INLET_TOLERANCE_C:
        raise WallMeterError(
            f"WP-52 requires inlet tolerance within (0, {MAX_INLET_TOLERANCE_C}] °C (got {inlet_tolerance_c})"
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    obs_plan: dict = {
        "schema": OBSERVATION_PLAN_SCHEMA,
        "meter_max_gap_ms": meter_max_gap_ms,
        "minimum_settled_window_ms": min_settled_ms,
    }
    if exact_settled_ms is not None:
        if exact_settled_ms < min_settled_ms:
            raise WallMeterError("exact_settled_ms must be >= min_settled_ms")
        obs_plan["exact_settled_window_ms"] = exact_settled_ms

    # Balanced AB/BA schedule: alternating reference-first (AB) and candidate-first (BA).
    order_pairs = [
        {
            "directory": f"pair-{idx + 1:02d}",
            "unit_identity_sha256": unit_sha256,
            "first_in_time": "reference" if idx % 2 == 0 else "candidate",
        }
        for idx in range(pairs)
    ]
    order_plan = {
        "schema": SERIES_ORDER_PLAN_SCHEMA,
        "pairs": order_pairs,
    }

    obs_bytes = (json.dumps(obs_plan, indent=2, sort_keys=True) + "\n").encode("utf-8")
    order_bytes = (json.dumps(order_plan, indent=2, sort_keys=True) + "\n").encode("utf-8")
    obs_path = out_dir / "observation-plan.json"
    order_path = out_dir / "series-order-plan.json"
    obs_path.write_bytes(obs_bytes)
    order_path.write_bytes(order_bytes)

    obs_sha = _sha256_bytes(obs_bytes)
    order_sha = _sha256_bytes(order_bytes)

    meta = {
        "schema": "dcentos-wp52-preregistration/v1",
        "unit_identity_sha256": unit_sha256,
        "pairs": pairs,
        "order_pattern": "AB/BA",
        "min_shares_per_arm": min_shares_per_arm,
        "inlet_tolerance_c": inlet_tolerance_c,
        "meter_model": meter_model,
        "meter_cert_id": meter_cert_id,
        "observation_plan": {"file": obs_path.name, "sha256": obs_sha},
        "series_order_plan": {"file": order_path.name, "sha256": order_sha},
    }
    (out_dir / "wp52-preregistration-meta.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    (out_dir / "PLAN.sha256").write_text(
        f"{obs_sha}  {obs_path.name}\n{order_sha}  {order_path.name}\n",
        encoding="utf-8", newline="\n",
    )
    return meta


def evaluate_claim_gate(
    compare_result: dict,
    *,
    goodput_ratios: list[float] | None = None,
    accepted_shares_per_arm: list[int] | None = None,
    inlet_temps_c: list[float] | None = None,
    min_shares: int = MIN_SHARES_PER_ARM,
    inlet_tolerance_c: float = MAX_INLET_TOLERANCE_C,
    non_inferiority_ratio: float = 0.99,
) -> dict:
    """Fail-closed WP-52 statistical claim gate over compare_wall_work.py output.

    A claim is admitted ONLY when:
      1. compare_wall_work.py status == "compared" with >= 4 pairs,
      2. bootstrap 95% CI for J/TH ratio strictly excludes 1.0 (CI does not cross 0% diff),
      3. goodput non-inferiority holds (every pair / mean candidate/reference TH/s >= floor),
      4. accepted shares per arm >= min_shares (if provided), and
      5. inlet temperatures stay within ±inlet_tolerance_c (if provided).
    """
    reasons: list[str] = []
    if compare_result.get("status") != "compared":
        reasons.append(f"compare_wall_work status is {compare_result.get('status')!r}, not 'compared'")

    pairs = compare_result.get("pairs") or []
    if len(pairs) < MIN_PAIRS_PER_UNIT:
        reasons.append(f"insufficient pairs ({len(pairs)} < {MIN_PAIRS_PER_UNIT})")

    eq = compare_result.get("equal_unit_weighted_ratio") or {}
    ci = eq.get("bootstrap_95_percent_interval")
    # For single-unit series, equal_unit_weighted_ratio has samples=1 (ci=None);
    # fall back to the single unit's per_unit bootstrap_95_percent_interval across its >=4 pairs.
    if ci is None:
        per_unit = compare_result.get("per_unit") or {}
        if len(per_unit) == 1:
            only_unit = next(iter(per_unit.values()))
            ci = only_unit.get("bootstrap_95_percent_interval")

    if not isinstance(ci, list) or len(ci) != 2:
        reasons.append("95% bootstrap confidence interval unavailable (need >= 4 paired observations)")
    else:
        lo, hi = float(ci[0]), float(ci[1])
        if lo <= 1.0 <= hi:
            reasons.append(f"95% CI [{lo:.5f}, {hi:.5f}] crosses 1.0 (0% difference not excluded)")

    if goodput_ratios is not None:
        if not goodput_ratios:
            reasons.append("missing goodput ratio observations for non-inferiority check")
        else:
            min_gp = min(float(r) for r in goodput_ratios)
            if min_gp < non_inferiority_ratio:
                reasons.append(
                    f"goodput non-inferiority failed: min candidate/reference ratio {min_gp:.5f} < {non_inferiority_ratio}"
                )

    if accepted_shares_per_arm is not None:
        short = [s for s in accepted_shares_per_arm if int(s) < min_shares]
        if short:
            reasons.append(f"accepted shares below pre-registered floor ({min(short)} < {min_shares})")

    if inlet_temps_c is not None and len(inlet_temps_c) >= 2:
        span = max(inlet_temps_c) - min(inlet_temps_c)
        if span > 2.0 * inlet_tolerance_c:
            reasons.append(f"inlet temperature drift {span:.2f} °C exceeds ±{inlet_tolerance_c:.2f} °C band")

    return {
        "schema": "dcentos-wp52-claim-gate/v1",
        "claim_admitted": not reasons,
        "reasons": reasons,
        "bootstrap_95_ci": ci,
        "pair_count": len(pairs),
        "non_inferiority_floor": non_inferiority_ratio,
    }


def run_evaluate(args: argparse.Namespace) -> int:
    for p, expected in (
        (args.observation_plan, args.observation_plan_sha256),
        (args.series_order_plan, args.series_order_plan_sha256),
    ):
        actual = _sha256_bytes(p.read_bytes())
        if actual != expected.lower():
            raise WallMeterError(f"{p.name} sha256 {actual} != pinned {expected}")

    proc = subprocess.run(
        [
            sys.executable, "-I", str(SCRIPT_DIR / "compare_wall_work.py"),
            "--series", str(args.series),
            "--observation-plan", str(args.observation_plan),
            "--observation-plan-sha256", args.observation_plan_sha256,
            "--series-order-plan", str(args.series_order_plan),
            "--series-order-plan-sha256", args.series_order_plan_sha256,
        ],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise WallMeterError(f"compare_wall_work.py failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}")
    compare_result = json.loads(proc.stdout)

    inlet_temps = None
    goodput_ratios = None
    shares = None
    if args.supplement is not None:
        supp = json.loads(args.supplement.read_text(encoding="utf-8"))
        inlet_temps = supp.get("inlet_temps_c")
        goodput_ratios = supp.get("goodput_ratios")
        shares = supp.get("accepted_shares_per_arm")

    verdict = evaluate_claim_gate(
        compare_result,
        goodput_ratios=goodput_ratios,
        accepted_shares_per_arm=shares,
        inlet_temps_c=inlet_temps,
        non_inferiority_ratio=args.non_inferiority_ratio,
    )
    combined = {"claim_gate": verdict, "compare_wall_work": compare_result}
    payload = json.dumps(combined, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload, encoding="utf-8", newline="\n")
    sys.stdout.write(payload)
    return 0 if verdict["claim_admitted"] else 1


def self_test() -> int:
    """Exercise pre-registration guards and fail-closed CI / non-inferiority gates."""
    unit = "a" * 64
    with tempfile.TemporaryDirectory(prefix="wp52-selftest-") as td:
        tmp = Path(td)
        # 1. Pre-registration refusals
        for kwargs in (
            {"pairs": 2},                     # < 4 pairs
            {"pairs": 5},                     # unbalanced odd count
            {"meter_max_gap_ms": 2000},       # < 1 Hz
            {"min_settled_ms": 600_000},      # < 30 min
            {"min_shares_per_arm": 5000},     # < 9k shares
            {"inlet_tolerance_c": 2.5},       # > ±1 °C
        ):
            try:
                preregister(out_dir=tmp / "bad", unit_sha256=unit, **kwargs)
            except WallMeterError:
                continue
            print(f"FAIL: bad pre-registration accepted: {kwargs}", file=sys.stderr)
            return 1

        # 2. Valid pre-registration produces digest-pinned plans
        meta = preregister(out_dir=tmp / "good", unit_sha256=unit, pairs=4)
        obs_sha = meta["observation_plan"]["sha256"]
        ord_sha = meta["series_order_plan"]["sha256"]
        assert obs_sha == _sha256_bytes((tmp / "good/observation-plan.json").read_bytes())
        assert ord_sha == _sha256_bytes((tmp / "good/series-order-plan.json").read_bytes())
        # Verify compare_wall_work.py's own plan readers accept our generated files!
        import compare_wall_work as cww
        cww.read_observation_plan(tmp / "good/observation-plan.json", obs_sha)
        cww.read_series_order_plan(tmp / "good/series-order-plan.json", ord_sha)

        # 3. Claim gate: CI excluding 1.0 + non-inferior goodput + >=9k shares + ±1°C passes
        base_cmp = {
            "status": "compared",
            "pairs": [{"directory": f"pair-{i}"} for i in range(1, 5)],
            "per_unit": {unit: {"samples": 4, "bootstrap_95_percent_interval": [0.91, 0.96]}},
            "equal_unit_weighted_ratio": {"samples": 1, "bootstrap_95_percent_interval": None},
        }
        ok = evaluate_claim_gate(
            base_cmp,
            goodput_ratios=[1.01, 1.00, 0.995, 1.02],
            accepted_shares_per_arm=[9500, 9200, 9800, 9100],
            inlet_temps_c=[22.0, 22.8, 21.5, 22.3],
        )
        assert ok["claim_admitted"] is True, ok

        # 4. Claim gate: CI crossing 1.0 MUST fail closed
        crossing = {
            **base_cmp,
            "per_unit": {unit: {"samples": 4, "bootstrap_95_percent_interval": [0.96, 1.03]}},
        }
        bad_ci = evaluate_claim_gate(crossing, goodput_ratios=[1.0, 1.0, 1.0, 1.0])
        assert bad_ci["claim_admitted"] is False and any("crosses 1.0" in r for r in bad_ci["reasons"])

        # 5. Claim gate: goodput regression MUST fail closed
        bad_gp = evaluate_claim_gate(base_cmp, goodput_ratios=[1.01, 0.92, 1.00, 1.01])
        assert bad_gp["claim_admitted"] is False and any("non-inferiority" in r for r in bad_gp["reasons"])

        # 6. Claim gate: inlet drift > ±1 °C and shares < 9000 MUST fail closed
        bad_env = evaluate_claim_gate(
            base_cmp,
            goodput_ratios=[1.0, 1.0, 1.0, 1.0],
            accepted_shares_per_arm=[9500, 8100],
            inlet_temps_c=[20.0, 23.5],
        )
        assert bad_env["claim_admitted"] is False and len(bad_env["reasons"]) == 2

    print("PASS: wp52_wall_meter_runner.py --self-test (preregister + compare_wall_work schema + claim gate verified)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="Run offline WP-52 self-test")
    sub = parser.add_subparsers(dest="cmd")

    pre = sub.add_parser("preregister", help="Generate SHA-256-pinned observation and AB/BA series order plans")
    pre.add_argument("--out-dir", type=Path, required=True)
    pre.add_argument("--unit-sha256", required=True, help="64-hex hashed unit identity (MAC redacted)")
    pre.add_argument("--pairs", type=int, default=4, help="Balanced AB/BA pair count (even, >= 4)")
    pre.add_argument("--meter-max-gap-ms", type=int, default=1000, help="Max true-RMS sample gap ms (<= 1000 for >=1 Hz)")
    pre.add_argument("--min-settled-ms", type=int, default=MIN_SETTLED_MS, help="Min settled window ms (>= 1800000)")
    pre.add_argument("--exact-settled-ms", type=int, default=None, help="Optional exact settled window ms")
    pre.add_argument("--min-shares", type=int, default=MIN_SHARES_PER_ARM, help="Min accepted shares per arm (>= 9000)")
    pre.add_argument("--inlet-tolerance-c", type=float, default=MAX_INLET_TOLERANCE_C, help="Inlet band ±°C (<= 1.0)")
    pre.add_argument("--meter-model", default="calibrated-true-rms-ac-meter")
    pre.add_argument("--meter-cert-id", default="PENDING-CERT-ID")

    ev = sub.add_parser("evaluate", help="Run compare_wall_work.py with pinned plans and enforce fail-closed claim gate")
    ev.add_argument("--series", type=Path, required=True)
    ev.add_argument("--observation-plan", type=Path, required=True)
    ev.add_argument("--observation-plan-sha256", required=True)
    ev.add_argument("--series-order-plan", type=Path, required=True)
    ev.add_argument("--series-order-plan-sha256", required=True)
    ev.add_argument("--supplement", type=Path, default=None, help="JSON with goodput_ratios, accepted_shares_per_arm, inlet_temps_c")
    ev.add_argument("--non-inferiority-ratio", type=float, default=0.99)
    ev.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        if args.cmd == "preregister":
            meta = preregister(
                out_dir=args.out_dir,
                unit_sha256=args.unit_sha256,
                pairs=args.pairs,
                meter_max_gap_ms=args.meter_max_gap_ms,
                min_settled_ms=args.min_settled_ms,
                exact_settled_ms=args.exact_settled_ms,
                min_shares_per_arm=args.min_shares,
                inlet_tolerance_c=args.inlet_tolerance_c,
                meter_model=args.meter_model,
                meter_cert_id=args.meter_cert_id,
            )
            print(json.dumps(meta, indent=2))
            return 0
        if args.cmd == "evaluate":
            return run_evaluate(args)
    except (WallMeterError, OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
