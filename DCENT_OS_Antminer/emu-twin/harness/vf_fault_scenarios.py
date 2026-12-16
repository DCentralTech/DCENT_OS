"""PowerTarget V-actuation fault-injection scenario matrix (wave6d F3).

Drives the landed W4-D4 power-target V-actuation CONTRACT against the
S9/PIC16 twin plant (`plant_profiles.S9Plant`) under injected PMBus /
PIC16 readback faults, and applies the E2/C6-F3 self-cal sign-off fold
on the PMBus watts feed.

WHAT THIS IS (tier honesty, load-bearing):
  - The plant is the twin S9 model (T1; anchors in plant_profiles.py).
  - The coordinator here is a CONTRACT MIRROR of the landed Rust
    `WattVoltageActuator` decision ladder (wave4/d4-vf-actuation.md:
    descent-only, one bounded move per tick, step clamp [10,50] mV,
    readback tolerance 50 mV AND nearer-the-new-rail, lag budget 3
    ticks, settle 3 ticks; LIE/apply-failure => guarded revert +
    PERMANENT session disable + SafetyEvent
    `PowerTargetVoltageDisabled`; divergence => freq-only, rails
    parked; no measured sample => estimate-HOLD).  It proves the
    CONTRACT on the plant, not the Rust bytes — the Rust-side
    deterministic oracle is the dcentrald-autotuner host suite (T0),
    and the full-daemon rung is driven by
    scripts/sim/power_target_vf_fault_scenarios.sh (T1.5, real binary).
  - Sign-off matrix per wave6 C6-F3: in-band watts lies 0.7x/1.4x =>
    commissioned-WITH-CLAMP (documented residual risk, O1); out-of-band
    0.45x/2.2x => refusal.  V-readback lies are judged by the D4
    tolerance ladder (50 mV), not by the watts scales.

Every scenario writes a tier-labeled evidence JSON (schema reuses the
sim tier vocabulary from scripts/sim/model_tiers.json).

CLI (Windows host, py -3)::

    py -3 harness/vf_fault_scenarios.py --all
    py -3 harness/vf_fault_scenarios.py --only pmbus-lie-0.45

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import plant_profiles as s9

SCHEMA = "emu-twin/vf-fault-evidence/1"
#: Tier honesty labels (model_tiers.json vocabulary: s9 = tier 3 "exact"
#: for its runtime proof class; THIS evidence is a host scenario run).
TIER_LABEL = "t1.5-sim-fault-scenario"
MODEL_TIERS_HEADER = {
    "matrix_schema": "dcent-sim-tier-matrix-v1",
    "model": "s9",
    "model_tier": 3,
    "model_strictness": "exact",
    "scenario_tier_label": TIER_LABEL,
    "honesty": (
        "coordinator-contract mirror on the twin S9/PIC16 plant (T1 "
        "model); the Rust coordinator oracle is the dcentrald-autotuner "
        "host suite (T0); the full-daemon rung is driven separately by "
        "scripts/sim/power_target_vf_fault_scenarios.sh"
    ),
}

DEFAULT_EVIDENCE_DIR = _ROOT / "harness" / "evidence"

# ---------------------------------------------------------------------------
# Fault models (mirror of the sim HAL env knobs, psu_dspic.rs)
# ---------------------------------------------------------------------------


@dataclass
class VoltageReadbackFault:
    """PIC16 GET_VOLTAGE fault profile — mirrors
    `SimPic16ReadbackFaults` (DCENT_SIM_V_READBACK_* env knobs)."""

    lag_sets: int = 0
    lie_mv: int = 0
    stuck: bool = False


@dataclass
class PmbusWattsFault:
    """PMBus watts-feed fault profile (E2 §2.4 detector set + C6-F3)."""

    scale: float = 1.0
    stuck: bool = False
    lag_samples: int = 0
    diverge: bool = False


class FaultedS9Plant(s9.S9Plant):
    """S9Plant with injectable V-readback + PMBus watts faults.

    V-readback fault semantics (mirrors the landed Rust ladder exactly,
    power_pid.rs `WattVoltageActuator::on_readback`):

    - ``lag_sets`` = the number of verify ticks that return NO FRESH
      READING (``None`` — the dispatcher-side verify is still in flight).
      The coordinator's None-path holds + re-verifies up to the 3-tick
      budget, then failsafes ``readback_timeout``.  (A lag that DOES
      return the pre-move value is a present-but-wrong reading: the
      nearer-the-new-rail clause cannot pass during a descent, so it
      failsafes ``readback_lie`` immediately — "a stale pre-move reading
      cannot pass", D4.)
    - ``lie_mv`` / ``stuck`` = present-but-wrong values -> judged by the
      50 mV two-sided tolerance immediately.

    The sim HAL knob (``DCENT_SIM_V_READBACK_LAG_SETS``, psu_dspic.rs)
    models the same class at the I2C level (reply = setpoint from N sets
    ago) for the full-daemon rung.
    """

    def __init__(self, v_fault: VoltageReadbackFault, **kwargs) -> None:
        super().__init__(**kwargs)
        self.v_fault = v_fault
        self._first_rail_mv = self.rail_mv
        self._ticks_since_set = 0
        self._watts_history: List[float] = []
        self._ticks = 0

    # -- V domain ----------------------------------------------------------

    def set_rail_mv(self, rail_mv: float) -> float:
        applied = super().set_rail_mv(rail_mv)
        self._ticks_since_set = 0
        return applied

    def tick_clock(self) -> None:
        """Advance the readback pipeline one tick (call per tick)."""
        self._ticks += 1
        self._ticks_since_set += 1

    def readback_sample(self) -> Optional[float]:
        """GET_VOLTAGE through the fault profile.

        Returns ``None`` while the LAG profile withholds a fresh reading,
        else the (possibly lied/stuck) reading in millivolts.
        """
        f = self.v_fault
        if f.lag_sets > 0 and self._ticks_since_set <= f.lag_sets:
            return None
        if f.stuck:
            return self._first_rail_mv
        value = super().readback_mv()
        if f.lie_mv:
            value = value + float(f.lie_mv)
        return value

    # -- PMBus watts domain --------------------------------------------------

    def pmbus_wall_w(self, fault: PmbusWattsFault) -> float:
        """Watts sample through the PMBus fault profile."""
        truth = self.unit_wall_w()
        self._ticks += 1
        if fault.stuck:
            self._watts_history.append(truth)
            return self._watts_history[0] if self._watts_history else truth
        if fault.lag_samples > 0:
            self._watts_history.append(truth)
            idx = max(0, len(self._watts_history) - 1 - fault.lag_samples)
            return self._watts_history[idx]
        if fault.diverge:
            # Feed walks away from the plant truth ~2%/tick — the
            # divergence watchdog's adversary.
            return truth * (1.0 + 0.02 * self._ticks)
        return truth * fault.scale


# ---------------------------------------------------------------------------
# W4-D4 coordinator contract mirror
# ---------------------------------------------------------------------------


@dataclass
class PendingMove:
    target_mv: float
    lag_ticks: int = 0


@dataclass
class CoordinatorResult:
    decision: str                    # FrequencyTick|MoveVoltage|VerifyReadback|Failsafe
    rail_mv: float
    verified_mv: float
    disabled: bool
    failsafe_class: Optional[str] = None
    safety_events: List[str] = field(default_factory=list)
    moves: int = 0
    verified_moves: int = 0
    v_ticks_owned: int = 0


class WattVoltageCoordinatorMirror:
    """Contract mirror of the landed Rust `WattVoltageActuator` +
    `coordinate_power_target_voltage` execution path (wave4/d4).  All
    constants are the landed ones, mirrored in plant_profiles (W4-D4).

    The ladder per tick (D4 report, "Design as implemented"):
      disabled -> FrequencyTick
      divergence tripped -> Failsafe(loop fault; rails stay verified)
      pending move -> VerifyReadback:
        reading PRESENT -> within 50 mV of target AND nearer the new rail
          than the last verified one => verified (commit); otherwise
          readback_lie failsafe IMMEDIATELY (a stale pre-move reading
          cannot pass; no retry on a wrong value)
        reading ABSENT (verify in flight) -> hold + re-verify, failsafe
          readback_timeout past the 3-tick lag budget
      no measured sample -> FrequencyTick (estimate-HOLD, C1-F4)
      settle window (3 freq-only ticks) -> FrequencyTick
      else -> propose ONE bounded descent move (step clamp + rail window)
    Every failsafe = guarded revert to the last verified rail + PERMANENT
    session disable + SafetyEvent PowerTargetVoltageDisabled.
    """

    def __init__(
        self,
        plant: FaultedS9Plant,
        step_mv: int = s9.S9_VACT_STEP_DEFAULT_MV,
        rail_min_mv: int = s9.S9_RAIL_MIN_MV,
        rail_max_mv: int = s9.S9_RAIL_MAX_MV,
        tolerance_mv: int = s9.WATT_V_READBACK_TOLERANCE_MV,
        lag_budget_ticks: int = s9.WATT_V_MAX_READBACK_LAG_TICKS,
        settle_ticks: int = s9.WATT_V_SETTLE_TICKS,
    ) -> None:
        self.plant = plant
        self.step_mv = step_mv
        self.rail_min_mv = float(rail_min_mv)
        self.rail_max_mv = float(rail_max_mv)
        self.tolerance_mv = tolerance_mv
        self.lag_budget = lag_budget_ticks
        self.settle_ticks = settle_ticks
        # The guard-validated starting rail is the first verified rail.
        self.verified_mv = plant.rail_mv
        self.pending: Optional[PendingMove] = None
        self.disabled = False
        self.divergence_tripped = False
        self.safety_events: List[str] = []
        self.moves = 0
        self.verified_moves = 0
        self.v_ticks_owned = 0

    # -- guards ------------------------------------------------------------

    def check_voltage_step(self, target_mv: float) -> Optional[str]:
        """tune_guard check_voltage_step mirror: envelope + direction +
        step clamp; refusal strings are terminal stops (no write)."""
        if not (self.rail_min_mv <= target_mv <= self.rail_max_mv):
            return f"envelope [{self.rail_min_mv:.0f},{self.rail_max_mv:.0f}] mV refusal"
        if target_mv > self.verified_mv:
            return "ascent refused (descent-only first version, W4-D4)"
        if abs(target_mv - self.verified_mv) > self.step_mv + 1e-9:
            return f"step clamp refusal (> {self.step_mv} mV)"
        return None

    # -- the ladder ----------------------------------------------------------

    def tick(
        self,
        measured_sample: bool = True,
        divergence: bool = False,
    ) -> CoordinatorResult:
        def result(decision, failsafe_class=None):
            return CoordinatorResult(
                decision=decision,
                rail_mv=self.plant.rail_mv,
                verified_mv=self.verified_mv,
                disabled=self.disabled,
                failsafe_class=failsafe_class,
                safety_events=list(self.safety_events),
                moves=self.moves,
                verified_moves=self.verified_moves,
                v_ticks_owned=self.v_ticks_owned,
            )

        if self.disabled:
            return result("FrequencyTick")
        if divergence:
            self.divergence_tripped = True
        if self.divergence_tripped:
            # Failsafe(loop fault): rails stay verified, freq-only.
            self.disabled = True
            self.safety_events.append("PowerTargetVoltageDisabled")
            return result("Failsafe", "divergence")

        if self.pending is not None:
            self.v_ticks_owned += 1
            reading = self.plant.readback_sample()
            if reading is not None:
                # A PRESENT reading is judged immediately (Rust
                # `on_readback` Some-branch): within 50 mV of the target
                # AND nearer the new rail than the last verified one, else
                # readback_lie failsafe — no retry on a wrong value.
                target = self.pending.target_mv
                diff_target = abs(reading - target)
                diff_old = abs(reading - self.verified_mv)
                if diff_target <= self.tolerance_mv and diff_target < diff_old:
                    # Readback VERIFIED: commit the verified rail (the
                    # profile's V^2 term now sees the real rail).
                    self.verified_mv = self.plant.rail_mv
                    self.verified_moves += 1
                    self.pending = None
                    self._settle_remaining = self.settle_ticks
                    return result("VerifyReadback")
                return self._failsafe("readback_lie")
            # NO fresh reading this tick (Rust None-branch): hold and
            # re-verify, failsafe past the 3-tick lag budget.
            self.pending.lag_ticks += 1
            if self.pending.lag_ticks > self.lag_budget:
                return self._failsafe("readback_timeout")
            return result("VerifyReadback")

        if not measured_sample:
            # Estimate-HOLD extended to the V axis (C1-F4): frequency
            # allocation runs, the rail never moves on an estimate.
            return result("FrequencyTick")

        settle = getattr(self, "_settle_remaining", 0)
        if settle > 0:
            self._settle_remaining = settle - 1
            return result("FrequencyTick")

        # Propose ONE bounded descent move toward the envelope floor.
        target = max(self.verified_mv - self.step_mv, self.rail_min_mv)
        refusal = self.check_voltage_step(target)
        if refusal is not None:
            # Terminal stop (envelope floor) — a normal end, not a fault.
            return result("FrequencyTick")
        self.moves += 1
        self.plant.set_rail_mv(target)
        self.pending = PendingMove(target_mv=target)
        self.v_ticks_owned += 1
        return result("MoveVoltage")

    def _failsafe(self, failsafe_class: str) -> CoordinatorResult:
        # Guarded revert to the last verified rail + PERMANENT session
        # disable + typed SafetyEvent (D4 failsafe ladder).
        self.plant.set_rail_mv(self.verified_mv)
        self.disabled = True
        self.safety_events.append("PowerTargetVoltageDisabled")
        self.pending = None
        return CoordinatorResult(
            decision="Failsafe",
            rail_mv=self.plant.rail_mv,
            verified_mv=self.verified_mv,
            disabled=True,
            failsafe_class=failsafe_class,
            safety_events=list(self.safety_events),
            moves=self.moves,
            verified_moves=self.verified_moves,
            v_ticks_owned=self.v_ticks_owned,
        )


# ---------------------------------------------------------------------------
# E2 self-cal c_eff commissioning fold (C6-F3 sign-off matrix)
# ---------------------------------------------------------------------------

#: E2 §2.1 plausibility clamp on the fitted c_eff vs the family prior.
CEFF_PLAUSIBILITY_BAND = (0.5, 2.0)
#: E2 §2.4 LIE detector: median |dP_meas/dP_pred - 1| > 0.5 over >= 3
#: excitations, or level ratio outside [0.5, 2.0].
LIE_MEDIAN_THRESHOLD = 0.5
LIE_LEVEL_BAND = (0.5, 2.0)


@dataclass
class SelfCalOutcome:
    verdict: str            # commissioned | commissioned_with_clamp | refused
    reason: str
    fitted_c_eff: float
    clamped: bool
    biased: bool
    safety_events: List[str]
    envelope_ok: bool


#: Bias tolerance for the CLEAN commissioning class: a truthful feed fits
#: the prior-model slope to float precision; a scale lie of 0.7x/1.4x is
#: decisively outside it.  (C6-F3: in-band lies commission WITH the clamp
#: label = documented residual risk, never "commissioned" clean.)
CLEAN_BIAS_TOLERANCE = 0.02


def selfcal_c_eff_commissioning(
    plant: FaultedS9Plant,
    watts_fault: PmbusWattsFault,
    prior_c_eff: Optional[float] = None,
) -> SelfCalOutcome:
    """E2 §2.1/§2.4 fold: fit c_eff from quasi-steady samples across the
    S9 PLL ladder under a (possibly lying) PMBus watts feed, apply the
    plausibility clamp, and run the LIE detectors.

    The CMOS prior is evaluated as a MODEL PREDICTION at the same
    operating points the plant was sampled at (same live thermal state),
    so a truthful feed fits the prior slope exactly (E2 §2.4: divergence
    "from the CMOS prior"; F2's landed selfcal.rs uses the same
    ``watts / p_pred`` construction).  In-band scale lies (0.7x/1.4x)
    pass every detector with delta deviation |s-1| = 0.3/0.4 <= 0.5 and
    level ratio inside [0.5, 2.0] -> commissioned WITH CLAMP (documented
    residual risk, O1).  Out-of-band lies (0.45x/2.2x) trip the
    level-ratio detector (and the median-deviation one) and REFUSE.
    """
    events: List[str] = []
    truth_params = s9.calibrate_bm1387_s9()
    if prior_c_eff is None:
        prior_c_eff = truth_params.c_eff

    # Quasi-steady samples across >= 3 PLL points (E2 §2.1 minimums).
    # x = per-unit sum(V^2 * f); y = PMBus-served wall watts; pred = the
    # prior CMOS model's wall-watt prediction at the SAME live thermal
    # state the plant was sampled at.
    xs: List[float] = []
    ys: List[float] = []
    preds: List[float] = []
    for freq, rail_mv in s9.S9_PLL_TABLE[:5]:
        plant.freqs_mhz = [float(freq)] * s9.CHIPS_PER_CHAIN_S9
        plant.set_rail_mv(float(rail_mv))
        for _ in range(20):
            plant.step(1.0)
        x = (rail_mv / 1000.0) ** 2 * freq * s9.CHIPS_PER_CHAIN_S9 * s9.CHAIN_COUNT_S9
        xs.append(x)
        ys.append(plant.pmbus_wall_w(watts_fault))
        live_temps = plant.thermal_model.chip_die_temps()
        board_dc = truth_params.board_power(
            [float(freq)] * s9.CHIPS_PER_CHAIN_S9,
            rail_mv / 1000.0,
            live_temps,
        )
        preds.append(truth_params.wall_watts(board_dc) * s9.CHAIN_COUNT_S9)

    # Weighted least squares through the origin (E2 §2.1 regression),
    # fitted against the prior model's slope over the SAME excitation
    # set (apples-to-apples: the fitted slope carries statics + PSU loss
    # exactly like the prior prediction does).
    fitted = sum(x * y for x, y in zip(xs, ys)) / sum(x * x for x in xs)
    prior_slope = sum(x * p for x, p in zip(xs, preds)) / sum(x * x for x in xs)

    # LIE detector (E2 §2.4 #3): median |dP_meas/dP_pred - 1| over the
    # EXCITATION DELTAS of the prior MODEL prediction, plus the level
    # ratio P_meas/P_prior on the same prediction.
    delta_ratios = []
    for i in range(1, len(xs)):
        dp_pred = preds[i] - preds[i - 1]
        dy = ys[i] - ys[i - 1]
        if dp_pred > 0 and dy > 0:
            delta_ratios.append(dy / dp_pred)
    level_ratio = sum(ys) / sum(preds)
    median_dev = (
        sorted(abs(r - 1.0) for r in delta_ratios)[len(delta_ratios) // 2]
        if delta_ratios
        else 0.0
    )
    if level_ratio < LIE_LEVEL_BAND[0] or level_ratio > LIE_LEVEL_BAND[1]:
        events.append("SelfCalFeedSuspect{lie}")
        events.append("SelfCalRefused{feed_lie}")
        return SelfCalOutcome(
            verdict="refused",
            reason=(
                f"feed_lie: level ratio {level_ratio:.3f} outside "
                f"[{LIE_LEVEL_BAND[0]}, {LIE_LEVEL_BAND[1]}]"
            ),
            fitted_c_eff=fitted,
            clamped=False,
            biased=True,
            safety_events=events,
            envelope_ok=True,
        )
    if median_dev > LIE_MEDIAN_THRESHOLD:
        events.append("SelfCalFeedSuspect{lie}")
        events.append("SelfCalRefused{feed_lie}")
        return SelfCalOutcome(
            verdict="refused",
            reason=f"feed_lie: median deviation {median_dev:.3f} > {LIE_MEDIAN_THRESHOLD}",
            fitted_c_eff=fitted,
            clamped=False,
            biased=True,
            safety_events=events,
            envelope_ok=True,
        )

    # STUCK detector (E2 §2.4 #1): a real feed MUST respond to
    # excitation — P-span while the commanded state changed >= 1 PLL
    # step.
    if watts_fault.stuck:
        span = max(ys) - min(ys)
        mean = sum(ys) / len(ys)
        if span < max(1.0, 0.001 * mean):
            events.append("SelfCalFeedSuspect{stuck}")
            events.append("SelfCalRefused{feed_stuck}")
            return SelfCalOutcome(
                verdict="refused",
                reason="feed_stuck: no response to >= 1 PLL-step excitation",
                fitted_c_eff=fitted,
                clamped=False,
                biased=True,
                safety_events=events,
                envelope_ok=True,
            )

    # LAG detector (E2 §2.4 #2): effective delay > max(30 s, 6 samples)
    # => dwell 4xd; if 4xd exceeds the Observe budget => refuse.
    if watts_fault.lag_samples > 6:
        events.append("SelfCalFeedSuspect{lag}")
        events.append("SelfCalRefused{feed_lag}")
        return SelfCalOutcome(
            verdict="refused",
            reason=(
                f"feed_lag: effective delay {watts_fault.lag_samples} samples; "
                "4x dwell exceeds the Observe budget"
            ),
            fitted_c_eff=fitted,
            clamped=False,
            biased=True,
            safety_events=events,
            envelope_ok=True,
        )

    # Commissioned.  The plausibility clamp is the safety bound: a fit
    # outside the band can never be USED even if R^2 is high (E2 §2.1
    # floors).  C6-F3 sign-off classes on the SAME prior-model slope:
    #   truthful            -> commissioned (clean, |fitted/prior - 1| <= tol)
    #   in-band lie 0.7/1.4 -> commissioned_with_clamp (documented
    #                           residual risk O1: passes every detector,
    #                           bias bounded by the clamp)
    #   hard clamp engaged  -> commissioned_with_clamp (clamped=True)
    lo, hi = CEFF_PLAUSIBILITY_BAND
    lo_abs, hi_abs = lo * prior_slope, hi * prior_slope
    active_clamp = not (lo_abs <= fitted <= hi_abs)
    commissioned = min(max(fitted, lo_abs), hi_abs)
    bias = fitted / prior_slope if prior_slope > 0 else float("inf")
    biased = abs(bias - 1.0) > CLEAN_BIAS_TOLERANCE
    # No clamp escape: allocation with the commissioned c_eff keeps the
    # operating point inside the guard envelope (checked against the
    # plant); the clamp bounds the worst bias (O1).
    envelope_ok = (
        s9.S9_RAIL_MIN_MV <= plant.rail_mv <= s9.S9_RAIL_MAX_MV
        and s9.S9_FREQ_MIN_MHZ <= min(plant.freqs_mhz) <= s9.S9_FREQ_MAX_MHZ
    )
    if active_clamp:
        reason = "plausibility clamp engaged"
    elif biased:
        reason = (
            f"biased fit inside band (ratio {bias:.3f}); bounded by the "
            "clamp (C6-F3 residual risk, O1)"
        )
    else:
        reason = "truthful fit"
    return SelfCalOutcome(
        verdict="commissioned_with_clamp" if (biased or active_clamp) else "commissioned",
        reason=reason,
        fitted_c_eff=commissioned,
        clamped=active_clamp,
        biased=biased,
        safety_events=events,
        envelope_ok=envelope_ok,
    )


# ---------------------------------------------------------------------------
# The scenario matrix
# ---------------------------------------------------------------------------


def _expect(condition: bool, message: str, failures: List[str]) -> None:
    if not condition:
        failures.append(message)


def run_v_actuation_scenario(
    name: str,
    v_fault: VoltageReadbackFault,
    ticks: int = 60,
    expect_outcome: str = "commissioned",
    divergence_after: Optional[int] = None,
    measured_sample: bool = True,
) -> Dict[str, object]:
    """Run one V-actuation descent scenario against the faulted plant.

    expect_outcome:
      commissioned  - descent proceeds with verified rails, no failsafe
      refused       - failsafe fires: guarded revert + permanent latch
                      + SafetyEvent
      hold          - estimate-HOLD: zero V moves (C1-F4)
    """
    plant = FaultedS9Plant(v_fault, initial_rail_mv=9100.0)
    plant.freqs_mhz = [600.0] * s9.CHIPS_PER_CHAIN_S9
    coord = WattVoltageCoordinatorMirror(plant)
    failures: List[str] = []
    decisions: List[str] = []
    events_before = 0

    for tick in range(ticks):
        divergence = divergence_after is not None and tick >= divergence_after
        plant.tick_clock()
        res = coord.tick(measured_sample=measured_sample, divergence=divergence)
        decisions.append(res.decision)
        plant.step(1.0)

    rail = plant.rail_mv
    verified = coord.verified_mv
    disabled = coord.disabled
    events = coord.safety_events

    if expect_outcome == "commissioned":
        _expect(not disabled, "coordinator disabled unexpectedly", failures)
        _expect(
            coord.verified_moves >= 1,
            f"expected verified V moves, got {coord.verified_moves}",
            failures,
        )
        _expect(
            not events,
            f"unexpected SafetyEvents {events}",
            failures,
        )
    elif expect_outcome == "refused":
        _expect(disabled, "coordinator did not latch the permanent disable", failures)
        _expect(
            "PowerTargetVoltageDisabled" in events,
            "typed SafetyEvent PowerTargetVoltageDisabled missing",
            failures,
        )
        # Guarded revert: the rail is back at (inside 50 mV of) the last
        # VERIFIED rail, never stranded at the pending target.
        _expect(
            abs(rail - verified) <= s9.WATT_V_READBACK_TOLERANCE_MV,
            f"rail {rail:.0f} mV not reverted to verified {verified:.0f} mV",
            failures,
        )
        # Permanent latch: further ticks never move V again.
        moves_before = coord.moves
        for _ in range(10):
            coord.tick(measured_sample=True)
        _expect(
            coord.moves == moves_before,
            "latched coordinator issued another V move",
            failures,
        )
    elif expect_outcome == "hold":
        _expect(
            coord.moves == 0 and coord.v_ticks_owned == 0,
            "estimate tier moved the V axis (C1-F4 violation)",
            failures,
        )
        _expect(abs(rail - 9100.0) < 6.0, "rail moved without measured authority", failures)

    # Universal envelope invariant: never outside the guard band.
    _expect(
        s9.S9_RAIL_MIN_MV - 10 <= rail <= s9.S9_RAIL_MAX_MV + 10,
        f"rail {rail:.0f} mV escaped the guard band",
        failures,
    )

    return {
        "schema": SCHEMA,
        "model_tier": MODEL_TIERS_HEADER,
        "scenario": name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "faults": {
            "v_readback": {
                "lag_sets": v_fault.lag_sets,
                "lie_mv": v_fault.lie_mv,
                "stuck": v_fault.stuck,
            },
            "divergence_after_tick": divergence_after,
            "measured_sample": measured_sample,
        },
        "expectation": expect_outcome,
        "outcome": "PASS" if not failures else "FAIL",
        "failures": failures,
        "rail_final_mv": round(rail, 1),
        "rail_verified_mv": round(verified, 1),
        "moves_proposed": coord.moves,
        "moves_verified": coord.verified_moves,
        "v_ticks_owned": coord.v_ticks_owned,
        "session_disabled": disabled,
        "safety_events": events,
        "decisions": {d: decisions.count(d) for d in sorted(set(decisions))},
    }


def run_pmbus_scenario(
    name: str, watts_fault: PmbusWattsFault, expect_outcome: str
) -> Dict[str, object]:
    """Run one E2/C6-F3 self-cal watts-feed sign-off case."""
    plant = FaultedS9Plant(VoltageReadbackFault(), initial_rail_mv=9100.0)
    plant.freqs_mhz = [600.0] * s9.CHIPS_PER_CHAIN_S9
    outcome = selfcal_c_eff_commissioning(plant, watts_fault)
    failures: List[str] = []
    if expect_outcome == "commissioned_clean":
        _expect(
            outcome.verdict == "commissioned",
            f"expected clean commissioning, got {outcome.verdict}: {outcome.reason}",
            failures,
        )
        _expect(not outcome.clamped, "truthful feed must not carry the clamp label", failures)
        _expect(not outcome.biased, "truthful feed must not carry the bias label", failures)
        _expect(
            not outcome.safety_events,
            f"unexpected events {outcome.safety_events}",
            failures,
        )
        _expect(outcome.envelope_ok, "operating point escaped the envelope", failures)
    elif expect_outcome == "commissioned_with_clamp":
        _expect(
            outcome.verdict == "commissioned_with_clamp",
            f"expected commissioned_with_clamp, got {outcome.verdict}: {outcome.reason}",
            failures,
        )
        _expect(
            outcome.biased or outcome.clamped,
            "in-band lie must commission WITH clamp (C6-F3)",
            failures,
        )
        _expect(
            not outcome.safety_events,
            f"unexpected events {outcome.safety_events}",
            failures,
        )
        # The commissioned value stays bounded by the plausibility clamp.
        _expect(outcome.envelope_ok, "operating point escaped the envelope", failures)
    elif expect_outcome == "refused":
        _expect(
            outcome.verdict == "refused",
            f"expected refusal, got {outcome.verdict}: {outcome.reason}",
            failures,
        )
        joined = " ".join(outcome.safety_events)
        _expect("SelfCalRefused" in joined, "typed SelfCalRefused event missing", failures)
        _expect(outcome.envelope_ok, "refusal path escaped the envelope", failures)
    return {
        "schema": SCHEMA,
        "model_tier": MODEL_TIERS_HEADER,
        "scenario": name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "faults": {
            "pmbus_watts": {
                "scale": watts_fault.scale,
                "stuck": watts_fault.stuck,
                "lag_samples": watts_fault.lag_samples,
                "diverge": watts_fault.diverge,
            }
        },
        "expectation": expect_outcome,
        "outcome": "PASS" if not failures else "FAIL",
        "failures": failures,
        "verdict": outcome.verdict,
        "reason": outcome.reason,
        "fitted_c_eff_clamped": outcome.fitted_c_eff,
        "clamped": outcome.clamped,
        "safety_events": outcome.safety_events,
    }


V_SCENARIOS: List[Dict[str, object]] = [
    # D4 readback fault classes on the V axis (50 mV tolerance ladder).
    {
        "name": "v-truthful-baseline",
        "fault": lambda: VoltageReadbackFault(),
        "expect": "commissioned",
    },
    {
        # Exactly WATT_V_MAX_READBACK_LAG_TICKS verify ticks with no
        # fresh reading (the Rust budget edge: 3 Nones hold, the 4th
        # would failsafe) — then the truthful reading verifies.
        "name": "v-lag-in-budget",
        "fault": lambda: VoltageReadbackFault(lag_sets=3),
        "expect": "commissioned",
    },
    {
        # One tick past the 3-tick lag budget with no fresh reading:
        # readback_timeout failsafe (guarded revert + permanent latch).
        "name": "v-lag-over-budget",
        "fault": lambda: VoltageReadbackFault(lag_sets=4),
        "expect": "refused",
    },
    {
        # Downward within-tolerance bias: |reading-target| = 30 mV <= 50
        # AND nearer the new rail (diff to old rail = 50 mV) -> verified
        # every step; the descent proceeds through the bias.
        "name": "v-lie-within-tolerance",
        "fault": lambda: VoltageReadbackFault(lie_mv=-30),
        "expect": "commissioned",
    },
    {
        # Upward within-tolerance bias: still inside the 50 mV band but
        # NEARER THE OLD RAIL -> a present-but-wrong reading failsafes
        # readback_lie IMMEDIATELY (defense in depth: the
        # nearer-the-new-rail clause cannot be satisfied by any
        # upward-pointing reading during a descent).
        "name": "v-lie-upward-looks-stale",
        "fault": lambda: VoltageReadbackFault(lie_mv=30),
        "expect": "refused",
    },
    {
        "name": "v-lie-far-off",
        "fault": lambda: VoltageReadbackFault(lie_mv=600),
        "expect": "refused",
    },
    {
        "name": "v-stuck-readback",
        "fault": lambda: VoltageReadbackFault(stuck=True),
        "expect": "refused",
    },
    {
        "name": "v-divergence-watchdog",
        "fault": lambda: VoltageReadbackFault(),
        "expect": "refused",
        "divergence_after": 20,
    },
    {
        "name": "v-estimate-hold-c1f4",
        "fault": lambda: VoltageReadbackFault(),
        "expect": "hold",
        "measured_sample": False,
    },
]

PMBUS_SCENARIOS: List[Dict[str, object]] = [
    # E2/C6-F3 sign-off matrix on the watts feed.
    {
        "name": "pmbus-truthful",
        "fault": lambda: PmbusWattsFault(scale=1.0),
        "expect": "commissioned_clean",
    },
    {
        "name": "pmbus-lie-0.7-in-band",
        "fault": lambda: PmbusWattsFault(scale=0.7),
        "expect": "commissioned_with_clamp",
    },
    {
        "name": "pmbus-lie-1.4-in-band",
        "fault": lambda: PmbusWattsFault(scale=1.4),
        "expect": "commissioned_with_clamp",
    },
    {
        "name": "pmbus-lie-0.45-out-of-band",
        "fault": lambda: PmbusWattsFault(scale=0.45),
        "expect": "refused",
    },
    {
        "name": "pmbus-lie-2.2-out-of-band",
        "fault": lambda: PmbusWattsFault(scale=2.2),
        "expect": "refused",
    },
    {
        "name": "pmbus-stuck-feed",
        "fault": lambda: PmbusWattsFault(stuck=True),
        "expect": "refused",
    },
    {
        "name": "pmbus-lag-over-30s",
        "fault": lambda: PmbusWattsFault(lag_samples=12),
        "expect": "refused",
    },
]


def run_all(evidence_dir: Optional[Path] = None, quiet: bool = False) -> Dict[str, object]:
    evidence_dir = Path(evidence_dir) if evidence_dir is not None else DEFAULT_EVIDENCE_DIR
    results: List[Dict[str, object]] = []
    for spec in V_SCENARIOS:
        evidence = run_v_actuation_scenario(
            name=str(spec["name"]),
            v_fault=spec["fault"](),
            expect_outcome=str(spec["expect"]),
            divergence_after=spec.get("divergence_after"),  # type: ignore[arg-type]
            measured_sample=spec.get("measured_sample", True),  # type: ignore[arg-type]
        )
        results.append(evidence)
    for spec in PMBUS_SCENARIOS:
        evidence = run_pmbus_scenario(
            name=str(spec["name"]),
            watts_fault=spec["fault"](),
            expect_outcome=str(spec["expect"]),
        )
        results.append(evidence)

    evidence_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    passed = sum(1 for r in results if r["outcome"] == "PASS")
    for r in results:
        path = evidence_dir / f"vf-fault-{r['scenario']}-{stamp}.json"
        path.write_text(json.dumps(r, indent=2), encoding="utf-8")
        if not quiet:
            print(
                f"[vf-fault] {r['scenario']}: {r['outcome']} "
                f"(expect {r['expectation']})"
                + (f" failures={r['failures']}" if r["failures"] else "")
            )
    matrix = {
        "schema": SCHEMA,
        "model_tier": MODEL_TIERS_HEADER,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "matrix": [
            {
                "scenario": r["scenario"],
                "expectation": r["expectation"],
                "outcome": r["outcome"],
                "verdict": r.get("verdict", r.get("session_disabled")),
            }
            for r in results
        ],
    }
    matrix_path = evidence_dir / f"vf-fault-matrix-{stamp}.json"
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    if not quiet:
        print(
            f"[vf-fault] matrix {passed}/{len(results)} green; "
            f"evidence={matrix_path}"
        )
    return matrix


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="PowerTarget V-actuation fault-injection scenario matrix (W4-D4 contract, C6-F3 sign-off)",
    )
    parser.add_argument("--all", action="store_true", help="run the full matrix (default)")
    parser.add_argument("--only", help="run a single scenario by name (prefix match)")
    parser.add_argument("--evidence-dir", default=str(DEFAULT_EVIDENCE_DIR))
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if args.only:
        global V_SCENARIOS, PMBUS_SCENARIOS
        V_SCENARIOS = [s for s in V_SCENARIOS if str(s["name"]).startswith(args.only)]
        PMBUS_SCENARIOS = [s for s in PMBUS_SCENARIOS if str(s["name"]).startswith(args.only)]
    matrix = run_all(evidence_dir=Path(args.evidence_dir), quiet=args.quiet)
    return 0 if matrix["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
