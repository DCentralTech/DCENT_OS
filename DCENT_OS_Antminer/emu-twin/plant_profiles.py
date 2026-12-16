"""S9/PIC16 twin plant profile (ADJ-2): BM1387-era physics with PIC DAC
chain-rail voltage semantics instead of PMBus domains.

WHY THIS MODULE EXISTS (wave6d F3, 2026-10-07): the W4-D4 power-target
V-actuation capability is S9/PIC16-only
(`bm1387-home-pic16`), but the emu-twin physics plant was BM1362-shaped
(S19j Pro).  The E2 self-cal validation ladder therefore had no
capability-matched plant for the V-floor tier.  This module adds the
S9-shaped plant as pure parameters + a PIC16 voltage-domain model — no
protocol change (a2-twin-architecture and e2-selfcal-design both call
this "pure-parameter work").

TIER HONESTY: everything here is a MODEL (T1 sim surface).  Model
outputs, not silicon truth.  Provenance labels on every load-bearing
constant:

  [SILICON-BM1387]     `dcentrald-silicon-profiles/src/bm1387.rs`
                       BM1387_PROFILES (7 steps, 250-750 MHz, chain rail
                       8.4-9.4 V, 620-1980 W wall; Step -1
                       LiveConfirmed, Step 0 OperatorConfirmed nameplate
                       13.5 TH @ 600 MHz / 1320 W) and
                       `operating_points.rs` S9_POINTS (the same rows,
                       per-row PointConfidence).
  [TUNE-GUARD-C3A2]    `dcentrald-autotuner/src/tune_guard.rs`
                       envelope version c3a-2: S9 frequency
                       [200, 750] MHz, CHAIN-rail voltage [8400, 9400]
                       mV (ceiling 9400 = PIC DAC 6; floor 8400).
  [W4-D4]              wave4/d4-vf-actuation.md: descent-only first
                       version, step clamp [10, 50] mV (default 20),
                       readback tolerance 50 mV, lag budget 3 ticks,
                       settle 3 ticks; constants mirrored in
                       `dcentrald-autotuner/src/power_pid.rs`
                       (WATT_V_READBACK_TOLERANCE_MV etc.).
  [PIC16-DAC-LAW]      `dcentrald-hal/src/platform/sim/psu_dspic.rs`
                       `pic16_voltage_mv`: V = (1608.42 - dac) / 170.42,
                       the stock PIC16F1704 chain-rail DAC law (same
                       law documented in bm1387.rs: pic_val =
                       round(1608.42 - 170.42 * V)).
  [A2-TWIN-SPEC]       twin architecture model-shape parameters
                       (leakage x2 per 20 C, fan-affinity h ~ PWM^0.9,
                       sensor lag 2-5 s).
  [DCENT-MODEL]        first-order engineering assumption with no
                       measured anchor (APW3 PSU loss share, S9 board
                       thermal RC scaled from the BM1362 board by
                       chip-count/power ratio, nameplate fmax bins).
                       SIMULATION knobs, not silicon claims.

Power model reuses `physics.PowerParams` unchanged (P = c_eff*V^2*f +
leakage(T)); only the calibration anchors differ.

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Tuple

import physics as phys

# ---------------------------------------------------------------------------
# S9 geometry + guard envelope
# ---------------------------------------------------------------------------

#: [SILICON-BM1387] bm1387.rs BM1387_CHIPS_PER_CHAIN_S9 = 63.
CHIPS_PER_CHAIN_S9 = 63
#: [SILICON-BM1387] bm1387.rs BM1387_CHAIN_COUNT_S9 = 3.
CHAIN_COUNT_S9 = 3
#: [SILICON-BM1387] bm1387.rs BM1387_CORES_PER_CHIP = 114 (AMTC Config.ini).
CORES_PER_CHIP_BM1387 = 114

#: [TUNE-GUARD-C3A2] S9 chain-rail guard band, millivolts.
S9_RAIL_MIN_MV = 8400
S9_RAIL_MAX_MV = 9400
#: [TUNE-GUARD-C3A2] S9 frequency guard band, MHz.
S9_FREQ_MIN_MHZ = 200
S9_FREQ_MAX_MHZ = 750

#: [W4-D4] power-target V-actuation step bounds (validate() clamp) and
#: the default step (= voltage_search coarse step).
S9_VACT_STEP_MIN_MV = 10
S9_VACT_STEP_MAX_MV = 50
S9_VACT_STEP_DEFAULT_MV = 20

#: [W4-D4] readback-verify contract constants, mirrored from
#: dcentrald-autotuner/src/power_pid.rs (WATT_V_* constants).
WATT_V_READBACK_TOLERANCE_MV = 50
WATT_V_MAX_READBACK_LAG_TICKS = 3
WATT_V_SETTLE_TICKS = 3

# ---------------------------------------------------------------------------
# PIC16 chain-rail DAC law (voltage domain of the S9 plant)
# ---------------------------------------------------------------------------

#: [PIC16-DAC-LAW] pic_val = round(1608.42 - 170.42 * V); inverse
#: V = (1608.42 - dac) / 170.42.  Chain rail in VOLTS (not the ~0.9 V
#: per-chip core voltage downstream of the board DC-DC).
PIC16_DAC_LAW_OFFSET = 1608.42
PIC16_DAC_LAW_SCALE = 170.42
#: DAC codes at the guard rails (c3a-2): 8.4 V -> 177, 9.4 V -> 6.
PIC16_DAC_AT_RAIL_MIN = 177
PIC16_DAC_AT_RAIL_MAX = 6
#: [TUNE-GUARD-C3A2] via tune_guard.rs: 9400 mV ceiling == PIC DAC 6
#: (PIC16_MIN_SAFE_DAC = 6, STOCK_PIC16_INIT_MV = 9400).
PIC16_MIN_SAFE_DAC = 6


def pic16_mv_to_dac(rail_mv: float) -> int:
    """Chain-rail millivolts -> PIC16 DAC byte ([PIC16-DAC-LAW]).

    Matches psu_dspic.rs / bm1387.rs: pic_val = round(1608.42 - 170.42*V).
    """
    return int(round(PIC16_DAC_LAW_OFFSET - PIC16_DAC_LAW_SCALE * (rail_mv / 1000.0)))


def pic16_dac_to_mv(dac: int) -> float:
    """PIC16 DAC byte -> chain-rail millivolts ([PIC16-DAC-LAW]).

    Matches psu_dspic.rs `pic16_voltage_mv`: V = (1608.42 - dac)/170.42.
    """
    volts = (PIC16_DAC_LAW_OFFSET - float(dac)) / PIC16_DAC_LAW_SCALE
    return volts * 1000.0


def pic16_dac_for_mv_inside_envelope(rail_mv: float) -> int:
    """DAC byte for a rail target, clamped to the c3a-2 guard band.

    The guard (tune_guard check_voltage_step) refuses moves outside
    [8400, 9400] mV BEFORE dispatch; the plant mirrors the same band so
    twin scenarios can never command past it either.
    """
    clamped = min(max(rail_mv, float(S9_RAIL_MIN_MV)), float(S9_RAIL_MAX_MV))
    return pic16_mv_to_dac(clamped)


# ---------------------------------------------------------------------------
# Anchored operating rows (calibration truth)
# ---------------------------------------------------------------------------

#: [SILICON-BM1387] bm1387.rs BM1387_PROFILES == operating_points.rs
#: S9_POINTS.  Voltage is the CHAIN RAIL; watts are AC wall for the
#: whole 3-board unit.  confidence mirrors PointConfidence.
S9_ANCHOR_ROWS: Tuple[Tuple[str, int, int, float, int, str], ...] = (
    # (label, freq MHz, rail mV, TH/s unit, wall W unit, confidence)
    ("step_-3_eco", 250, 8400, 5.36, 620, "Reconstructed"),
    ("step_-2", 350, 8600, 7.5, 750, "Reconstructed"),
    ("step_-1_sweet", 450, 8800, 9.64, 880, "LiveConfirmed"),
    ("step_0_nameplate", 600, 9100, 13.50, 1320, "OperatorConfirmed"),
    ("step_+1", 650, 9200, 14.43, 1500, "Reconstructed"),
    ("step_+2", 700, 9300, 15.40, 1720, "Reconstructed"),
    ("step_+3", 750, 9400, 16.30, 1980, "Reconstructed"),
)

#: [SILICON-BM1387] the discrete frequency ladder the silicon table
#: exposes (the "PLL table" for the twin; per-step rail is the row rail).
S9_PLL_TABLE: Tuple[Tuple[int, int], ...] = tuple(
    (freq, rail) for _, freq, rail, _, _, _ in S9_ANCHOR_ROWS
)

#: [DCENT-MODEL] APW3-class PSU AC->DC loss share for the S9 plant.  The
#: BM1362 plant uses 12% ([A2-TWIN-SPEC] note); no measured APW3 anchor
#: exists in-tree, so this is a simulation knob carried at 10% with the
#: honesty note that Step-0 calibration absorbs it (c_eff is solved
#: AFTER the loss split, so the anchor still reproduces exactly).
APW3_PSU_LOSS_FRACTION = 0.10


# ---------------------------------------------------------------------------
# Power calibration
# ---------------------------------------------------------------------------


def calibrate_bm1387_s9(
    static_share_at_ref: float = 0.08,
    t_ref_c: float = 60.0,
) -> phys.PowerParams:
    """Solve c_eff/p_leak so the [SILICON-BM1387] Step 0 nameplate row
    (600 MHz / 9.1 V chain rail / 1320 W wall, 63x3 BM1387) reproduces
    exactly; the other six rows stay as cross-checks (see residuals).

    static_share_at_ref: leakage fraction at T_ref [A2-TWIN-SPEC]
    "leakage share ~6-10%" mid-band, same knob as the BM1362 plant.
    """
    _, f0, v0_mv, _, w0, _confidence = _row("step_0_nameplate")
    rail0 = v0_mv / 1000.0
    board_dc = w0 * (1.0 - APW3_PSU_LOSS_FRACTION) / CHAIN_COUNT_S9
    per_chip = board_dc / CHIPS_PER_CHAIN_S9
    p_leak_ref = static_share_at_ref * per_chip
    dynamic = per_chip - p_leak_ref
    c_eff = dynamic / (rail0 * rail0 * f0)
    return phys.PowerParams(
        c_eff=c_eff,
        p_leak_ref=p_leak_ref,
        t_ref_c=t_ref_c,
        leakage_doubling_c=20.0,
        psu_loss_fraction=APW3_PSU_LOSS_FRACTION,
        source=(
            "calibrated on [SILICON-BM1387] step_0 (600 MHz / 9.1 V rail / "
            "1320 W wall, 63x3 BM1387) via bm1387.rs BM1387_PROFILES; "
            "static share 8% [A2-TWIN-SPEC]; APW3 loss 10% [DCENT-MODEL]"
        ),
    )


def s9_calibration_residuals(params: phys.PowerParams) -> Dict[str, float]:
    """Model-vs-anchor wall-watt residuals (percent) for all 7 rows.

    Honesty surface: the two-parameter CMOS model against the 7-step
    silicon table (which itself mixes LiveConfirmed / Reconstructed
    provenance — row confidence is carried in S9_ANCHOR_ROWS).
    """
    out: Dict[str, float] = {}
    temps = [params.t_ref_c] * CHIPS_PER_CHAIN_S9
    for label, f, v_mv, _, wall, _conf in S9_ANCHOR_ROWS:
        freqs = [float(f)] * CHIPS_PER_CHAIN_S9
        board = params.board_power(freqs, v_mv / 1000.0, temps)
        model_wall = params.wall_watts(board) * CHAIN_COUNT_S9
        out[label] = (model_wall - wall) / wall * 100.0
    return out


# ---------------------------------------------------------------------------
# Thermal parameters
# ---------------------------------------------------------------------------


def default_s9_thermal_params(ambient_c: float = 25.0) -> phys.ThermalParams:
    """S9 board thermal RC [DCENT-MODEL].

    No measured S9 preheat anchor exists in-tree (the [A2-TWIN-SPEC]
    preheat law was captured for the BM1362 board).  The board
    capacitance is scaled from the BM1362 board by per-board DC energy
    at nameplate (S9 board ~396 W DC vs BM1362 ~917 W DC -> the same
    order; heatsink mass per watt on the 16 nm S9 is heavier, so C is
    kept at the same order rather than scaled down linearly).  All
    values are simulation knobs; the twin's S9 thermal claims are T1.
    """
    return phys.ThermalParams(
        ambient_c=ambient_c,
        c_die_j_per_k=0.9,            # [DCENT-MODEL] 16 nm larger die
        theta_die_board_k_per_w=0.35,  # [DCENT-MODEL]
        c_board_j_per_k=3600.0,       # [DCENT-MODEL] heatsink-heavy board
        theta_board_air_full_fan=0.105,  # [DCENT-MODEL] ~42 K rise @ ~400 W
        fan_exponent=0.9,             # [A2-TWIN-SPEC] fan affinity
        sensor_tau_s=3.0,             # [A2-TWIN-SPEC] 2-5 s (TMP421 class)
        source=(
            "[DCENT-MODEL] S9 board RC scaled from the BM1362 board shape; "
            "no measured S9 preheat anchor in-tree; fan h~PWM^0.9 and "
            "sensor lag 2-5 s per [A2-TWIN-SPEC]"
        ),
    )


def s9_nameplate_bins(n_chips: int, jitter_mhz: float = 8.0) -> List[phys.ChipBin]:
    """Nameplate-operation error-cliff bins for the S9 plant.

    [DCENT-MODEL] cliffs near the 600 MHz nameplate + spread, ceiling
    below the 750 MHz guard max ([TUNE-GUARD-C3A2]).  Deterministic
    (seeded RNG) so twin runs are reproducible — same contract as
    physics.default_nameplate_bins for the BM1362 plant.
    """
    import random

    rng = random.Random(0x5EED_5900 ^ n_chips)
    bins: List[phys.ChipBin] = []
    for i in range(n_chips):
        offset = rng.uniform(-jitter_mhz, jitter_mhz)
        bins.append(
            phys.ChipBin(
                label=f"s9_nameplate_ch{i}",
                k_per_mhz=0.8,
                # 25 C cliff center: nameplate 600 + die-derate headroom
                # (0.5 MHz/C x ~40 C above ambient) + 20 MHz margin, so a
                # 600 MHz / ~65 C die still runs clean while the 750 MHz
                # guard max ([TUNE-GUARD-C3A2]) sits decisively past it.
                f_cliff25_mhz=640.0 + offset,
                derate_mhz_per_c=0.5,
                source=(
                    "[DCENT-MODEL] S9 nameplate bin center 640 MHz + jitter "
                    "(nameplate 600 MHz per [SILICON-BM1387] Step 0, derate "
                    "headroom + 20 MHz margin)"
                ),
            )
        )
    return bins


# ---------------------------------------------------------------------------
# The plant: S9 hashboard + PIC16 voltage domain
# ---------------------------------------------------------------------------


class S9Plant:
    """One S9 hashboard chain (63 BM1387) with a PIC16-controlled rail.

    Composes the shared physics models with the S9 parameter set and the
    PIC16 DAC voltage domain: the rail is commanded in DAC bytes (or
    millivolts, converted through the same law the sim HAL uses), the
    readback is the GET_VOLTAGE DAC byte the controller would return,
    and the board thermal model advances with the rail's true millivolts.

    This is the T1 plant the F3 fault scenarios drive; it makes no
    silicon claim beyond the anchored rows it was calibrated on.
    """

    def __init__(
        self,
        ambient_c: float = 25.0,
        pwm_percent: float = 100.0,
        initial_rail_mv: float = 9100.0,
        power_params: phys.PowerParams | None = None,
    ) -> None:
        self.power = power_params or calibrate_bm1387_s9()
        self.thermal_model = phys.BoardThermalModel(
            n_chips=CHIPS_PER_CHAIN_S9,
            thermal=default_s9_thermal_params(ambient_c),
            power=self.power,
            pwm_percent=pwm_percent,
        )
        self.bins = s9_nameplate_bins(CHIPS_PER_CHAIN_S9)
        # Voltage domain state: commanded DAC + the rail the silicon sees.
        self._dac = pic16_dac_for_mv_inside_envelope(initial_rail_mv)
        self.freqs_mhz: List[float] = [600.0] * CHIPS_PER_CHAIN_S9

    # -- voltage domain ---------------------------------------------------

    @property
    def rail_mv(self) -> float:
        """True chain rail (what the silicon thermal/power model uses)."""
        return pic16_dac_to_mv(self._dac)

    @property
    def commanded_dac(self) -> int:
        return self._dac

    def set_rail_mv(self, rail_mv: float) -> float:
        """Command a new rail (clamped to the guard band); returns the
        rail actually applied."""
        self._dac = pic16_dac_for_mv_inside_envelope(rail_mv)
        return self.rail_mv

    def readback_mv(self) -> float:
        """Truthful GET_VOLTAGE readback (the DAC byte round-trips)."""
        return pic16_dac_to_mv(self._dac)

    # -- physics domain ---------------------------------------------------

    def step(self, dt_s: float) -> None:
        """Advance the board thermal network one tick at the live rail."""
        self.thermal_model.step(dt_s, self.freqs_mhz, self.rail_mv / 1000.0)

    def board_power_w(self) -> float:
        return self.thermal_model.board_power_w(
            self.freqs_mhz, self.rail_mv / 1000.0
        )

    def unit_wall_w(self) -> float:
        """AC-side wall watts for the whole 3-board unit at this rail/f."""
        return self.power.wall_watts(self.board_power_w()) * CHAIN_COUNT_S9

    def unit_ths(self) -> float:
        """Model hashrate: linear in frequency through the anchored
        nameplate bin ([SILICON-BM1387] Step 0: 13.5 TH at 600 MHz across
        63x3 chips -> 1.19e-4 TH per MHz-chip)."""
        th_per_mhz_per_chip = 13.5 / (600.0 * CHIPS_PER_CHAIN_S9 * CHAIN_COUNT_S9)
        return th_per_mhz_per_chip * sum(self.freqs_mhz) * CHAIN_COUNT_S9

    def error_rate_mean(self) -> float:
        """Mean sigmoid HW-error rate across chips at the live state."""
        dies = self.thermal_model.chip_die_temps()
        total = sum(
            phys.error_rate(f, t, b)
            for f, t, b in zip(self.freqs_mhz, dies, self.bins)
        )
        return total / len(self.bins)


def _row(label: str) -> Tuple[str, int, int, float, int, str]:
    for row in S9_ANCHOR_ROWS:
        if row[0] == label:
            return row
    raise KeyError(label)


__all__ = [
    "CHIPS_PER_CHAIN_S9",
    "CHAIN_COUNT_S9",
    "CORES_PER_CHIP_BM1387",
    "S9_RAIL_MIN_MV",
    "S9_RAIL_MAX_MV",
    "S9_FREQ_MIN_MHZ",
    "S9_FREQ_MAX_MHZ",
    "S9_VACT_STEP_MIN_MV",
    "S9_VACT_STEP_MAX_MV",
    "S9_VACT_STEP_DEFAULT_MV",
    "WATT_V_READBACK_TOLERANCE_MV",
    "WATT_V_MAX_READBACK_LAG_TICKS",
    "WATT_V_SETTLE_TICKS",
    "PIC16_DAC_LAW_OFFSET",
    "PIC16_DAC_LAW_SCALE",
    "PIC16_DAC_AT_RAIL_MIN",
    "PIC16_DAC_AT_RAIL_MAX",
    "PIC16_MIN_SAFE_DAC",
    "pic16_mv_to_dac",
    "pic16_dac_to_mv",
    "pic16_dac_for_mv_inside_envelope",
    "S9_ANCHOR_ROWS",
    "S9_PLL_TABLE",
    "APW3_PSU_LOSS_FRACTION",
    "calibrate_bm1387_s9",
    "s9_calibration_residuals",
    "default_s9_thermal_params",
    "s9_nameplate_bins",
    "S9Plant",
]
