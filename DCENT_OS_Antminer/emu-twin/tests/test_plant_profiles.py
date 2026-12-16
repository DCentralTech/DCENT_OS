"""S9/PIC16 plant-profile tests (wave6d F3, ADJ-2): DAC-law invariants,
calibration honesty, thermal sanity, cliff placement, and the guard-band
contract the W4-D4 fault scenarios rely on.

Every assertion checks a MODEL property, not silicon truth (tier
honesty: T1 sim surface).  Provenance labels live in plant_profiles.py.

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import math

import pytest

import physics as phys
import plant_profiles as s9


class TestPic16DacLaw:
    """The chain-rail DAC law must byte-match the sim HAL's law."""

    def test_law_matches_sim_hal_constants(self):
        # psu_dspic.rs pic16_voltage_mv: V=(1608.42-dac)/170.42.
        assert s9.PIC16_DAC_LAW_OFFSET == 1608.42
        assert s9.PIC16_DAC_LAW_SCALE == 170.42

    def test_guard_rails_round_trip_to_documented_dac_codes(self):
        # [TUNE-GUARD-C3A2]: ceiling 9400 mV == DAC 6 (PIC16_MIN_SAFE_DAC);
        # floor 8400 mV lands at DAC 177.
        assert s9.pic16_mv_to_dac(9400) == 6
        assert s9.pic16_mv_to_dac(8400) == 177
        assert s9.PIC16_MIN_SAFE_DAC == 6

    def test_dac_round_trip_inside_the_envelope(self):
        # Every rail inside the guard band survives set->readback within
        # one DAC quantum (<= ~6 mV) — the truthful-readback contract.
        quantum_mv = 1000.0 / s9.PIC16_DAC_LAW_SCALE
        for rail in range(s9.S9_RAIL_MIN_MV, s9.S9_RAIL_MAX_MV + 1, 10):
            dac = s9.pic16_mv_to_dac(rail)
            back = s9.pic16_dac_to_mv(dac)
            assert abs(back - rail) <= math.ceil(quantum_mv) + 1e-9, rail

    def test_envelope_clamp_never_escapes_the_guard_band(self):
        # One DAC quantum (~5.9 mV) of quantization under-reach at the
        # floor is inherent to the integer DAC law (the guard tolerance
        # is 50 mV); the clamp must never exceed a quantum outside the
        # band, and out-of-band asks clamp to the NEAREST rail.
        quantum = 1000.0 / s9.PIC16_DAC_LAW_SCALE
        for rail in (0, 7000, 8399, 9401, 12000, 99999):
            clamped = s9.pic16_dac_to_mv(s9.pic16_dac_for_mv_inside_envelope(rail))
            assert clamped >= s9.S9_RAIL_MIN_MV - quantum - 0.5
            # DAC 6 quantizes to ~9403 mV (~3 mV over the nominal 9400
            # ceiling, far inside the 50 mV guard tolerance).
            assert clamped <= s9.S9_RAIL_MAX_MV + quantum + 0.5
        assert s9.pic16_dac_for_mv_inside_envelope(0) == 177
        assert s9.pic16_dac_for_mv_inside_envelope(99999) == 6

    def test_descent_step_bounds_match_w4d4(self):
        assert (s9.S9_VACT_STEP_MIN_MV, s9.S9_VACT_STEP_MAX_MV) == (10, 50)
        assert s9.S9_VACT_STEP_DEFAULT_MV == 20
        assert s9.WATT_V_READBACK_TOLERANCE_MV == 50
        assert s9.WATT_V_MAX_READBACK_LAG_TICKS == 3
        assert s9.WATT_V_SETTLE_TICKS == 3


class TestS9Calibration:
    def test_calibration_reproduces_nameplate_exactly(self):
        # [SILICON-BM1387] Step 0 (600 MHz / 9.1 V rail / 1320 W wall)
        # must come out exact by construction.
        params = s9.calibrate_bm1387_s9()
        residuals = s9.s9_calibration_residuals(params)
        assert residuals["step_0_nameplate"] == pytest.approx(0.0, abs=1e-9)

    def test_residual_band_is_bounded(self):
        # Two-parameter CMOS model vs the 7-step table: pin the honesty
        # band (same 20% band as the BM1362 plant; the Reconstructed
        # rows themselves carry inferred provenance).
        params = s9.calibrate_bm1387_s9()
        residuals = s9.s9_calibration_residuals(params)
        for label, pct in residuals.items():
            assert abs(pct) < 20.0, (label, pct)

    def test_geometry_matches_silicon_table(self):
        assert s9.CHIPS_PER_CHAIN_S9 == 63
        assert s9.CHAIN_COUNT_S9 == 3
        assert s9.CORES_PER_CHIP_BM1387 == 114

    def test_pll_table_is_the_silicon_ladder(self):
        assert [f for f, _ in s9.S9_PLL_TABLE] == [250, 350, 450, 600, 650, 700, 750]
        # Every PLL rail sits inside the c3a-2 guard band.
        for _, rail in s9.S9_PLL_TABLE:
            assert s9.S9_RAIL_MIN_MV <= rail <= s9.S9_RAIL_MAX_MV


class TestS9PlantPhysics:
    def _plant(self, rail_mv=9100.0):
        return s9.S9Plant(initial_rail_mv=rail_mv)

    def test_nameplate_operating_point_reproduces_wall_watts(self):
        plant = self._plant(9100.0)
        plant.freqs_mhz = [600.0] * s9.CHIPS_PER_CHAIN_S9
        for _ in range(600):  # let leakage reach its T_ref-consistent state
            plant.step(1.0)
        wall = plant.unit_wall_w()
        assert wall == pytest.approx(1320.0, rel=0.03)

    def test_rail_descent_monotonically_reduces_power(self):
        # The descent-only V-actuation premise: lowering the rail lowers
        # power (V^2 term dominates), so a watt-budget descent direction
        # is well-defined.
        hi = self._plant(9400.0)
        mid = self._plant(9100.0)
        lo = self._plant(8400.0)
        for p in (hi, mid, lo):
            p.freqs_mhz = [600.0] * s9.CHIPS_PER_CHAIN_S9
            for _ in range(60):
                p.step(1.0)
        assert hi.board_power_w() > mid.board_power_w() > lo.board_power_w()

    def test_readback_is_truthful_by_default(self):
        plant = self._plant()
        plant.set_rail_mv(8800.0)
        assert abs(plant.readback_mv() - 8800.0) < 6.0  # one DAC quantum

    def test_thermal_rises_with_frequency(self):
        low = self._plant()
        high = self._plant()
        low.freqs_mhz = [300.0] * s9.CHIPS_PER_CHAIN_S9
        high.freqs_mhz = [700.0] * s9.CHIPS_PER_CHAIN_S9
        for _ in range(300):
            low.step(1.0)
            high.step(1.0)
        assert high.thermal_model.board_temp_c > low.thermal_model.board_temp_c
        assert low.thermal_model.board_temp_c > 25.0

    def test_die_above_board_under_model_ceiling(self):
        plant = self._plant(9400.0)  # worst case: top rail, nameplate f
        for _ in range(600):
            plant.step(1.0)
        dies = plant.thermal_model.chip_die_temps()
        board = plant.thermal_model.board_temp_c
        assert min(dies) >= board - 1e-6
        assert max(dies) <= phys.MODEL_MAX_DIE_C

    def test_error_cliff_sits_between_nameplate_and_guard_max(self):
        # At the nameplate point the cliff must be (mostly) above f so
        # the healthy plant runs clean; near the 750 MHz guard max the
        # mean error rate must be decisively non-zero (the over-freq
        # stress the autotuner hunts for).
        bins = s9.s9_nameplate_bins(256)
        nominal = sum(phys.error_rate(600.0, 60.0, b) for b in bins) / len(bins)
        stressed = sum(phys.error_rate(750.0, 60.0, b) for b in bins) / len(bins)
        assert nominal < 0.30
        assert stressed > 0.70

    def test_bins_are_deterministic(self):
        a = s9.s9_nameplate_bins(63)
        b = s9.s9_nameplate_bins(63)
        assert a == b

    def test_hashrate_scales_with_anchored_th_per_mhz(self):
        plant = self._plant()
        plant.freqs_mhz = [600.0] * s9.CHIPS_PER_CHAIN_S9
        assert plant.unit_ths() == pytest.approx(13.5, rel=1e-9)
        plant.freqs_mhz = [450.0] * s9.CHIPS_PER_CHAIN_S9
        model_ths = plant.unit_ths()
        # Linear law cross-check vs the [SILICON-BM1387] Step -1 anchor
        # (9.64 TH at 450 MHz): the silicon row is mildly super-linear
        # vs the linear model; pin the disagreement under ~5%.
        assert model_ths == pytest.approx(10.125, rel=1e-9)
        assert 9.64 == pytest.approx(model_ths, abs=0.5)


class TestS9ConfigPreset:
    def test_preset_exists_and_carries_tier_honesty_fields(self):
        # The TOML is pointer-only for coefficients (they live in the
        # module); parse the plain key/value lines without a toml lib.
        text = (
            __import__("pathlib")
            .Path(__file__)
            .resolve()
            .parent.parent.joinpath("configs", "s9-plant.toml")
            .read_text(encoding="utf-8")
        )
        for needle in (
            "am1-s9-bm1387-pic16",
            "pic16-dac",
            "rail_min_mv = 8400",
            "rail_max_mv = 9400",
            "readback_tolerance_mv = 50",
            "pmbus_watts_scale = 1.0",
            "[SILICON-BM1387]",
        ):
            assert needle in text, needle
        # Fault knobs default OFF in the preset.
        assert "v_readback_lag_sets = 0" in text
        assert "v_readback_stuck = false" in text
        assert "pmbus_watts_stuck = false" in text
