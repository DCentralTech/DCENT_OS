"""PowerTarget V-actuation fault-scenario harness tests (wave6d F3).

Pins the C6-F3 sign-off classes and the D4 failsafe ladder contract on
the S9/PIC16 plant at representative points, so the harness contract
cannot regress silently between full-matrix runs (the full matrix is
``py -3 harness/vf_fault_scenarios.py --all``).

Tier honesty: all of this is the T1 CONTRACT MIRROR on the twin model —
the Rust-side oracle is the dcentrald-autotuner host suite (T0).

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"
for entry in (str(ROOT), str(HARNESS)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import plant_profiles as s9  # noqa: E402
import vf_fault_scenarios as vf  # noqa: E402


class TestCoordinatorLadder:
    def test_truthful_descent_verifies_moves(self):
        evidence = vf.run_v_actuation_scenario(
            name="pin-v-truthful",
            v_fault=vf.VoltageReadbackFault(),
            ticks=40,
            expect_outcome="commissioned",
        )
        assert evidence["outcome"] == "PASS"
        assert evidence["moves_verified"] >= 1
        assert not evidence["session_disabled"]

    def test_lag_one_past_budget_failsafes(self):
        evidence = vf.run_v_actuation_scenario(
            name="pin-v-lag-over",
            v_fault=vf.VoltageReadbackFault(lag_sets=4),
            ticks=30,
            expect_outcome="refused",
        )
        assert evidence["outcome"] == "PASS"
        # Guarded revert brought the rail back to the verified rail.
        assert abs(evidence["rail_final_mv"] - evidence["rail_verified_mv"]) <= 50

    def test_present_wrong_readback_failsafes_immediately(self):
        # +30 mV lie: within the 50 mV band but nearer the OLD rail ->
        # readback_lie with zero retries (the Rust Some-branch).
        evidence = vf.run_v_actuation_scenario(
            name="pin-v-lie-upward",
            v_fault=vf.VoltageReadbackFault(lie_mv=30),
            ticks=30,
            expect_outcome="refused",
        )
        assert evidence["outcome"] == "PASS"

    def test_estimate_tier_never_touches_voltage(self):
        evidence = vf.run_v_actuation_scenario(
            name="pin-v-hold",
            v_fault=vf.VoltageReadbackFault(),
            ticks=20,
            expect_outcome="hold",
            measured_sample=False,
        )
        assert evidence["outcome"] == "PASS"
        assert evidence["moves_proposed"] == 0


class TestC6F3SignoffMatrix:
    def test_truthful_feed_commissions_clean(self):
        evidence = vf.run_pmbus_scenario(
            name="pin-pmbus-truthful",
            watts_fault=vf.PmbusWattsFault(scale=1.0),
            expect_outcome="commissioned_clean",
        )
        assert evidence["outcome"] == "PASS"
        assert evidence["verdict"] == "commissioned"
        assert evidence["clamped"] is False

    def test_in_band_lies_commission_with_clamp(self):
        for scale in (0.7, 1.4):
            evidence = vf.run_pmbus_scenario(
                name=f"pin-pmbus-lie-{scale}",
                watts_fault=vf.PmbusWattsFault(scale=scale),
                expect_outcome="commissioned_with_clamp",
            )
            assert evidence["outcome"] == "PASS", scale
            assert evidence["verdict"] == "commissioned_with_clamp", scale
            # The commissioned value is bounded by the plausibility band
            # around the prior-model slope (worst bias bounded, O1).
            assert evidence["safety_events"] == []

    def test_out_of_band_lies_refuse(self):
        for scale in (0.45, 2.2):
            evidence = vf.run_pmbus_scenario(
                name=f"pin-pmbus-lie-{scale}",
                watts_fault=vf.PmbusWattsFault(scale=scale),
                expect_outcome="refused",
            )
            assert evidence["outcome"] == "PASS", scale
            assert evidence["verdict"] == "refused"
            assert any("SelfCalRefused" in e for e in evidence["safety_events"])


class TestTierHonestyLabels:
    def test_evidence_carries_model_tiers_header(self):
        evidence = vf.run_v_actuation_scenario(
            name="pin-v-label",
            v_fault=vf.VoltageReadbackFault(),
            ticks=8,
            expect_outcome="commissioned",
        )
        header = evidence["model_tier"]
        assert header["matrix_schema"] == "dcent-sim-tier-matrix-v1"
        assert header["model"] == "s9"
        assert header["scenario_tier_label"] == vf.TIER_LABEL

    def test_constants_mirror_the_landed_rust(self):
        # Parity pins: the mirror must keep tracking the landed Rust
        # constants (power_pid.rs / config.rs / selfcal.rs).
        assert vf.CEFF_PLAUSIBILITY_BAND == (0.5, 2.0)
        assert vf.LIE_MEDIAN_THRESHOLD == 0.5
        assert vf.LIE_LEVEL_BAND == (0.5, 2.0)
        assert s9.WATT_V_READBACK_TOLERANCE_MV == 50
        assert s9.WATT_V_MAX_READBACK_LAG_TICKS == 3
