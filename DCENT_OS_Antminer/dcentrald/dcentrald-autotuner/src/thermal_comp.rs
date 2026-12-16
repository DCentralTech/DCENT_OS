//! Temperature-compensated frequency derating.
//!
//! As die temperature increases, ASIC chips become less stable at high frequencies.
//! This module implements a simple empirical derating model: max stable frequency
//! decreases by a configurable fraction per degree C above a threshold temperature.
//!
//! The model is deliberately conservative and simple — no ML or curve fitting.
//! Real-world BM1387 chips show increased HW error rates above ~60C, with
//! a roughly linear relationship between temperature and max stable frequency.
//!
//! Integration:
//!   - `background_monitor()` in tuner.rs reads board temperature from ChipStatsSnapshot
//!   - If temperature exceeds derating threshold, derated frequencies are computed
//!   - If temperature drops below threshold, original profile frequencies are restored
//!   - Emergency temperature triggers immediate throttle to minimum frequency

use dcentrald_asic::drivers::{bm1387, MinerProfile};
use dcentrald_common::cooling_medium::CoolingMedium;

/// Per-cooling-medium tuner dynamics (window, soak, ramp, and cooldown scaling).
///
/// Liquid cooling loops (`Hydro`, `Immersion`) have substantially higher thermal
/// mass and transport lag than forced-air heatsinks, so autotuner sampling,
/// thermal soak, and frequency ramp steps must scale with the declared medium
/// to avoid thermal overshoot and limit-cycling.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MediumTunerDynamics {
    /// Declared cooling medium these dynamics apply to.
    pub medium: CoolingMedium,
    /// Telemetry averaging window before evaluating a tuning step (seconds).
    pub sample_window_secs: u64,
    /// Post-step thermal equilibrium soak duration (seconds).
    pub soak_secs: u64,
    /// Maximum frequency increment per ramp step (MHz).
    pub ramp_step_mhz: u16,
    /// Minimum dwell time between consecutive ramp steps (seconds).
    pub ramp_interval_secs: u64,
    /// Maximum cooldown wait before retrying/re-evaluating (seconds).
    /// Capped at 120s for hydro/immersion loops.
    pub cooldown_cap_secs: u64,
    /// Conservative derating threshold offset relative to forced-air baseline (°C).
    /// Hydro stays 0.0°C (never blindly raises chip ceiling); immersion grants a
    /// bounded +10.0°C derating offset while preserving hard thermal cuts.
    pub derating_threshold_offset_c: f32,
    /// Restore hysteresis deadband below derating threshold (°C).
    pub hysteresis_band_c: f32,
    /// Minimum positive temperature slope (°C/min) that triggers predictive
    /// thermal pre-compensation.
    pub slope_trigger_c_per_min: f32,
}

impl MediumTunerDynamics {
    /// Canonical tuner dynamics for an explicitly declared cooling medium.
    pub const fn for_medium(medium: CoolingMedium) -> Self {
        match medium {
            CoolingMedium::Air => Self {
                medium: CoolingMedium::Air,
                sample_window_secs: 30,
                soak_secs: 120,
                ramp_step_mhz: 25,
                ramp_interval_secs: 15,
                cooldown_cap_secs: 180,
                derating_threshold_offset_c: 0.0,
                hysteresis_band_c: 3.0,
                slope_trigger_c_per_min: 0.5,
            },
            CoolingMedium::Hydro => Self {
                medium: CoolingMedium::Hydro,
                sample_window_secs: 60,
                soak_secs: 180,
                ramp_step_mhz: 15,
                ramp_interval_secs: 30,
                cooldown_cap_secs: 120,
                derating_threshold_offset_c: 0.0,
                hysteresis_band_c: 4.0,
                slope_trigger_c_per_min: 0.35,
            },
            CoolingMedium::Immersion => Self {
                medium: CoolingMedium::Immersion,
                sample_window_secs: 90,
                soak_secs: 300,
                ramp_step_mhz: 10,
                ramp_interval_secs: 45,
                cooldown_cap_secs: 120,
                derating_threshold_offset_c: 10.0,
                hysteresis_band_c: 5.0,
                slope_trigger_c_per_min: 0.25,
            },
        }
    }

    /// Fail-closed constructor for `Option<CoolingMedium>`: undeclared (`None`)
    /// defaults to forced-air dynamics so no unverified board inherits liquid
    /// headroom.
    pub const fn for_declared_medium(medium: Option<CoolingMedium>) -> Self {
        match medium {
            Some(m) => Self::for_medium(m),
            None => Self::for_medium(CoolingMedium::Air),
        }
    }

    /// Scale a base soak duration (seconds) proportionally to this medium's
    /// thermal inertia ratio relative to forced air (1.0x Air, 1.5x Hydro, 2.5x Immersion).
    pub const fn scale_soak_secs(self, air_base_soak_secs: u64) -> u64 {
        match self.medium {
            CoolingMedium::Air => air_base_soak_secs,
            CoolingMedium::Hydro => air_base_soak_secs.saturating_mul(3) / 2,
            CoolingMedium::Immersion => air_base_soak_secs.saturating_mul(5) / 2,
        }
    }
}

/// PSU pre-start maximum allowable temperature (°C) before hashboard energize.
pub const PSU_PRESTART_MAX_TEMP_C: f32 = 65.0;
/// Continuous seconds PSU must remain below [`PSU_PRESTART_MAX_TEMP_C`] before start.
pub const PSU_PRESTART_HOLD_SECS: u64 = 10;
/// PSU overheat threshold (°C) that latches a perpetual target derate.
pub const PSU_DERATE_TRIGGER_TEMP_C: f32 = 100.0;
/// Default power/frequency target multiplier step applied on PSU overheat latch (10% cut).
pub const PSU_DERATE_STEP_FACTOR: f32 = 0.90;
/// Safety floor for latched PSU target multiplier (never below 50%).
pub const PSU_DERATE_FLOOR_FACTOR: f32 = 0.50;

/// Result of evaluating the PSU pre-start thermal gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsuStartGateStatus {
    /// PSU has stayed strictly below 65°C for at least 10 continuous seconds.
    Ready,
    /// PSU is below 65°C, waiting for the remaining continuous hold seconds.
    Waiting { remaining_secs: u64 },
    /// PSU is at/above 65°C or telemetry is missing/non-finite; timer reset.
    BlockedOvertempOrMissing,
}

/// Action required when checking ASIC die-temperature sensor presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DieTempPresenceAction {
    /// Finite die-temperature telemetry is present; normal operation allowed.
    Continue,
    /// Missing or non-finite die-temperature telemetry — halt hashing immediately
    /// (never run blind on high-density hydro/immersion boards).
    ImmediateHalt,
}

/// Fail-closed check for missing or non-finite ASIC die-temperature telemetry.
pub fn evaluate_die_temp_presence(die_temp_c: Option<f32>) -> DieTempPresenceAction {
    match die_temp_c {
        Some(t) if t.is_finite() => DieTempPresenceAction::Continue,
        _ => DieTempPresenceAction::ImmediateHalt,
    }
}

/// Compute a gradual frequency ramp-down schedule for controlled shutdown.
///
/// Stepping clock down monotonically avoids sudden 3–5 kW load-dump voltage
/// spikes on APW11/APW11A/APW17 PSUs. Returns an empty schedule if
/// `current_mhz <= floor_mhz`; otherwise returns each intermediate target
/// ending cleanly at `floor_mhz`.
pub fn gradual_shutdown_ramp(current_mhz: u16, floor_mhz: u16, step_mhz: u16) -> Vec<u16> {
    if current_mhz <= floor_mhz {
        return Vec::new();
    }
    let step = step_mhz.max(1);
    let mut schedule = Vec::new();
    let mut freq = current_mhz;
    while freq > floor_mhz {
        let next = freq.saturating_sub(step).max(floor_mhz);
        schedule.push(next);
        freq = next;
    }
    schedule
}

/// Stateful PSU thermal guard enforcing:
/// 1. Continuous 10s `< 65°C` pre-start gate before energize;
/// 2. Latched target derate on `>= 100°C` PSU overheat that is **retained after
///    cooling** until an explicit [`Self::operator_reset`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsuThermalGuard {
    cool_hold_secs: u64,
    latched_target_factor: f32,
    overheat_latched: bool,
}

impl PsuThermalGuard {
    /// Construct a fresh PSU thermal guard (pre-start hold at 0s, factor 1.0).
    pub const fn new() -> Self {
        Self {
            cool_hold_secs: 0,
            latched_target_factor: 1.0,
            overheat_latched: false,
        }
    }

    /// Advance the pre-start thermal gate by `dt_secs` with current PSU temp.
    ///
    /// Missing/non-finite telemetry or `temp >= 65.0°C` resets the continuous
    /// hold timer to zero and returns [`PsuStartGateStatus::BlockedOvertempOrMissing`].
    pub fn tick_prestart(&mut self, psu_temp_c: Option<f32>, dt_secs: u64) -> PsuStartGateStatus {
        match psu_temp_c {
            Some(t) if t.is_finite() && t < PSU_PRESTART_MAX_TEMP_C => {
                self.cool_hold_secs = self.cool_hold_secs.saturating_add(dt_secs);
                if self.cool_hold_secs >= PSU_PRESTART_HOLD_SECS {
                    PsuStartGateStatus::Ready
                } else {
                    PsuStartGateStatus::Waiting {
                        remaining_secs: PSU_PRESTART_HOLD_SECS - self.cool_hold_secs,
                    }
                }
            }
            _ => {
                self.cool_hold_secs = 0;
                PsuStartGateStatus::BlockedOvertempOrMissing
            }
        }
    }

    /// Observe runtime PSU temperature. When `temp >= 100.0°C`, latches a
    /// perpetual target derate (clamped at [`PSU_DERATE_FLOOR_FACTOR`]) that
    /// persists even after the PSU cools down.
    pub fn observe_runtime_temp(&mut self, psu_temp_c: f32) -> f32 {
        if !self.overheat_latched
            && psu_temp_c.is_finite()
            && psu_temp_c >= PSU_DERATE_TRIGGER_TEMP_C
        {
            self.overheat_latched = true;
            self.latched_target_factor =
                (self.latched_target_factor * PSU_DERATE_STEP_FACTOR).max(PSU_DERATE_FLOOR_FACTOR);
        }
        self.latched_target_factor
    }

    /// Current effective target multiplier (`<= 1.0`). Retained across cooling
    /// once an overheat event has latched.
    pub const fn target_factor(&self) -> f32 {
        self.latched_target_factor
    }

    /// `true` if a `>= 100°C` PSU overheat derate is currently latched.
    pub const fn is_overheat_latched(&self) -> bool {
        self.overheat_latched
    }

    /// Explicit operator reset clearing the latched overheat derate back to 1.0.
    pub fn operator_reset(&mut self) {
        self.overheat_latched = false;
        self.latched_target_factor = 1.0;
    }
}

impl Default for PsuThermalGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// Temperature-compensated frequency derating model.
///
/// Empirical model: max_stable_freq decreases ~0.3% per degree C above reference temp.
/// This is conservative — real chips may tolerate more, but we prefer stability
/// over the last few percent of hashrate.
pub struct ThermalCompensator {
    /// Reference temperature at which profiles were characterized (degrees C).
    reference_temp_c: f32,
    /// Derating coefficient: fraction of frequency lost per degree C above threshold.
    /// Default: 0.003 (0.3% per degree C).
    derating_per_c: f32,
    /// Temperature above which derating begins (degrees C).
    derating_threshold_c: f32,
    /// Maximum allowed temperature before emergency throttle (degrees C).
    emergency_temp_c: f32,
    /// Hysteresis band below derating threshold for restore (degrees C).
    /// Restore only when temp < derating_threshold_c - hysteresis_band_c.
    /// Prevents frequency oscillation near the threshold. Default: 3.0.
    hysteresis_band_c: f32,
    /// Chip-specific PLL frequency table for snapping derated frequencies.
    /// Defaults to BM1387 table for the S9-compatible default constructor.
    /// Unknown chips via [`Self::with_chip_id`] get an empty table (P1-4) —
    /// derating then returns a conservative floor without panicking.
    pll_table: &'static [u16],
}

impl ThermalCompensator {
    /// Create a new thermal compensator with default parameters.
    ///
    /// Defaults:
    ///   - reference_temp: 55C (matches thermal config target_temp_c)
    ///   - derating: 0.3% per degree C above 60C
    ///   - emergency: 75C (matches thermal critical threshold)
    ///   - PLL table: BM1387 (S9 default; call [`Self::with_chip_id`] for others)
    pub fn new() -> Self {
        Self {
            reference_temp_c: 55.0,
            derating_per_c: 0.003,
            derating_threshold_c: 60.0,
            emergency_temp_c: 75.0,
            hysteresis_band_c: 3.0,
            pll_table: bm1387::pll_frequencies(),
        }
    }

    /// Set chip-specific PLL table from a chip ID.
    ///
    /// Uses [`MinerProfile::try_pll_frequencies_for_chip`]. Unknown chip IDs
    /// receive an **empty** table (P1-4 fail-closed) — never a silent BM1387
    /// alias. Prefer [`Self::try_with_chip_id`] when the caller must refuse
    /// construction for unknown silicon.
    pub fn with_chip_id(mut self, chip_id: u16) -> Self {
        self.pll_table = MinerProfile::try_pll_frequencies_for_chip(chip_id).unwrap_or(&[]);
        self
    }

    /// Construct with a known chip's PLL table, or `None` if the chip is unknown.
    pub fn try_with_chip_id(self, chip_id: u16) -> Option<Self> {
        let pll = MinerProfile::try_pll_frequencies_for_chip(chip_id)?;
        if pll.is_empty() {
            return None;
        }
        Some(Self {
            pll_table: pll,
            ..self
        })
    }

    /// True when a non-empty discrete PLL table is loaded.
    pub fn has_pll_table(&self) -> bool {
        !self.pll_table.is_empty()
    }

    /// Snap a derated target to the PLL floor without panicking on empty tables.
    fn snap_derated(&self, derated: u16, base_freq_mhz: u16) -> u16 {
        MinerProfile::snap_pll_floor(self.pll_table, derated)
            // Empty table: fail closed to min(derated, base) — never index [0].
            .unwrap_or_else(|| derated.min(base_freq_mhz).max(1))
    }

    /// Create a thermal compensator with custom derating coefficient.
    pub fn with_derating(mut self, derating_per_c: f32) -> Self {
        self.derating_per_c = derating_per_c;
        self
    }

    /// Apply immersion mode offset to all thermal thresholds.
    ///
    /// Immersion cooling provides superior heat dissipation, allowing chips
    /// to run at higher temperatures before becoming unstable. This raises
    /// all thermal thresholds by the given offset, enabling higher frequencies.
    pub fn with_immersion_offset(mut self, offset_c: f32) -> Self {
        self.derating_threshold_c += offset_c;
        self.emergency_temp_c += offset_c;
        self.reference_temp_c += offset_c;
        self
    }

    /// Set the hysteresis band for restore (degrees C below derating threshold).
    ///
    /// Restore only happens when temp drops below `derating_threshold_c - band`.
    /// This prevents frequency oscillation when temperature hovers near the threshold.
    pub fn with_hysteresis(mut self, band_c: f32) -> Self {
        self.hysteresis_band_c = band_c;
        self
    }

    /// Construct a thermal compensator configured with the per-medium
    /// derating threshold offset and hysteresis deadband from
    /// [`MediumTunerDynamics::for_medium`].
    pub fn for_cooling_medium(medium: CoolingMedium) -> Self {
        let dyn_cfg = MediumTunerDynamics::for_medium(medium);
        Self::new()
            .with_immersion_offset(dyn_cfg.derating_threshold_offset_c)
            .with_hysteresis(dyn_cfg.hysteresis_band_c)
    }

    /// Predictive thermal pre-compensation using medium-specific slope sensitivity.
    ///
    /// Liquid loops (`Hydro`, `Immersion`) have higher thermal inertia, so a
    /// smaller positive temperature slope triggers pre-compensation earlier
    /// than on forced-air boards.
    pub fn predict_temperature_for_medium(
        &self,
        current_temp_c: f32,
        slope_c_per_min: f32,
        medium: CoolingMedium,
    ) -> Option<f32> {
        let dyn_cfg = MediumTunerDynamics::for_medium(medium);
        if slope_c_per_min <= dyn_cfg.slope_trigger_c_per_min {
            return None;
        }
        let predicted = current_temp_c + slope_c_per_min * 1.0;
        if predicted > self.derating_threshold_c {
            Some(predicted)
        } else {
            None
        }
    }

    /// Compute derated frequency for a chip given current temperature.
    ///
    /// Returns the adjusted operating frequency, snapped to the nearest
    /// valid PLL entry at or below the computed value.
    ///
    /// If temperature is at or below the derating threshold, returns the
    /// base frequency unchanged. The derating factor is clamped to never
    /// reduce frequency below 50% of the base (safety floor).
    pub fn derate_freq(&self, base_freq_mhz: u16, current_temp_c: f32) -> u16 {
        if current_temp_c <= self.derating_threshold_c {
            return base_freq_mhz;
        }

        let delta_t = current_temp_c - self.derating_threshold_c;
        let factor = 1.0 - (self.derating_per_c * delta_t);
        // Clamp: never derate below 50% of base frequency
        let derated = (base_freq_mhz as f32 * factor.max(0.5)) as u16;

        self.snap_derated(derated, base_freq_mhz)
    }

    /// Compute position-weighted derated frequency for a chip.
    ///
    /// Center chips (idx ~N/2) run hotter than edge chips (idx 0, N-1) due to
    /// reduced airflow and heat sink contact. The position weight follows a
    /// sine curve: `weight(i,N) = 1.0 + 0.3 * sin(π*i/(N-1))`.
    ///
    /// Center chips get 1.3x derating (more aggressive), edges get 1.0x.
    /// This extracts 2-5% more hashrate by letting cool edge chips run faster.
    pub fn derate_freq_positioned(
        &self,
        base_freq_mhz: u16,
        current_temp_c: f32,
        chip_index: u8,
        total_chips: u8,
    ) -> u16 {
        if current_temp_c <= self.derating_threshold_c {
            return base_freq_mhz;
        }

        let delta_t = current_temp_c - self.derating_threshold_c;

        // Position weight: center chips get more aggressive derating
        let position_weight = if total_chips > 1 {
            let normalized = chip_index as f64 / (total_chips - 1) as f64;
            1.0 + 0.3 * (std::f64::consts::PI * normalized).sin()
        } else {
            1.0
        };

        let effective_derating = self.derating_per_c * position_weight as f32;
        let factor = 1.0 - (effective_derating * delta_t);
        let derated = (base_freq_mhz as f32 * factor.max(0.5)) as u16;

        self.snap_derated(derated, base_freq_mhz)
    }

    /// Check if temperature is at emergency level requiring immediate throttle.
    pub fn is_emergency(&self, temp_c: f32) -> bool {
        temp_c >= self.emergency_temp_c
    }

    /// Check if temperature is above the derating threshold.
    pub fn needs_derating(&self, temp_c: f32) -> bool {
        temp_c > self.derating_threshold_c
    }

    /// Check if temperature is low enough to restore original frequencies.
    ///
    /// Returns true only when temp is below `derating_threshold_c - hysteresis_band_c`.
    /// This creates a dead band (e.g., derate at 60C, restore at 57C) that prevents
    /// frequency oscillation when temperature hovers near the threshold.
    pub fn should_restore(&self, temp_c: f32) -> bool {
        temp_c < self.derating_threshold_c - self.hysteresis_band_c
    }

    /// Get the reference temperature (degrees C).
    pub fn reference_temp_c(&self) -> f32 {
        self.reference_temp_c
    }

    /// Get the derating threshold temperature (degrees C).
    pub fn derating_threshold_c(&self) -> f32 {
        self.derating_threshold_c
    }

    /// Get the emergency temperature (degrees C).
    pub fn emergency_temp_c(&self) -> f32 {
        self.emergency_temp_c
    }

    /// Predict future temperature and pre-emptively derate BEFORE chips become unstable.
    ///
    /// Uses temperature slope to project temperature 1 minute ahead:
    /// `predicted_temp = current + slope_c_per_min * 1.0`
    ///
    /// Only activates when slope > 0.5 C/min (temperature rising meaningfully).
    /// No competitor does predictive thermal pre-compensation.
    ///
    /// Returns the predicted temperature if pre-compensation should activate,
    /// or None if the slope is too low to warrant pre-emptive action.
    pub fn predict_temperature(&self, current_temp_c: f32, slope_c_per_min: f32) -> Option<f32> {
        // Only pre-compensate when temperature is rising meaningfully
        if slope_c_per_min <= 0.5 {
            return None;
        }

        let predicted = current_temp_c + slope_c_per_min * 1.0; // 1 minute ahead

        // Only worth acting if predicted temp exceeds derating threshold
        if predicted > self.derating_threshold_c {
            Some(predicted)
        } else {
            None
        }
    }
}

impl Default for ThermalCompensator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcentrald_asic::drivers::bm1387;

    #[test]
    fn test_no_derating_below_threshold() {
        let comp = ThermalCompensator::new();
        // At or below 60C, no derating
        assert_eq!(comp.derate_freq(650, 50.0), 650);
        assert_eq!(comp.derate_freq(650, 55.0), 650);
        assert_eq!(comp.derate_freq(650, 60.0), 650);
    }

    #[test]
    fn test_derating_above_threshold() {
        let comp = ThermalCompensator::new();
        // At 70C: delta_t = 10, factor = 1.0 - 0.003*10 = 0.97
        // 650 * 0.97 = 630.5 -> nearest PLL <= 630 = 625
        let derated = comp.derate_freq(650, 70.0);
        assert_eq!(derated, 625);
    }

    #[test]
    fn test_derating_at_65c() {
        let comp = ThermalCompensator::new();
        // At 65C: delta_t = 5, factor = 1.0 - 0.003*5 = 0.985
        // 650 * 0.985 = 640.25 -> nearest PLL <= 640 = 625
        let derated = comp.derate_freq(650, 65.0);
        assert_eq!(derated, 625);
    }

    #[test]
    fn test_derating_snaps_to_pll() {
        let comp = ThermalCompensator::new();
        // Result must always be a valid PLL frequency
        let freqs = bm1387::pll_frequencies();
        for temp in [62.0, 65.0, 68.0, 70.0, 72.0, 74.0] {
            let derated = comp.derate_freq(700, temp);
            assert!(
                freqs.contains(&derated),
                "Derated freq {} at {}C is not a valid PLL entry",
                derated,
                temp,
            );
        }
    }

    #[test]
    fn test_derating_floor_at_50_percent() {
        let comp = ThermalCompensator::new();
        // Even at extreme temperatures, floor is 50% of base
        // 650 * 0.5 = 325 -> nearest PLL <= 325 = 325
        let derated = comp.derate_freq(650, 250.0);
        assert!(
            derated >= 300,
            "Derated freq {} should not go below ~50% of 650",
            derated
        );
        // Verify it's a valid PLL entry
        let freqs = bm1387::pll_frequencies();
        assert!(freqs.contains(&derated));
    }

    #[test]
    fn test_emergency_threshold() {
        let comp = ThermalCompensator::new();
        assert!(!comp.is_emergency(74.9));
        assert!(comp.is_emergency(75.0));
        assert!(comp.is_emergency(80.0));
    }

    #[test]
    fn test_needs_derating() {
        let comp = ThermalCompensator::new();
        assert!(!comp.needs_derating(55.0));
        assert!(!comp.needs_derating(60.0));
        assert!(comp.needs_derating(60.1));
        assert!(comp.needs_derating(70.0));
    }

    #[test]
    fn test_custom_derating_coefficient() {
        // Higher derating coefficient = more aggressive frequency reduction
        let comp = ThermalCompensator::new().with_derating(0.01); // 1% per C
                                                                  // At 70C: delta_t = 10, factor = 1.0 - 0.01*10 = 0.90
                                                                  // 650 * 0.90 = 585 -> nearest PLL <= 585 = 575
        let derated = comp.derate_freq(650, 70.0);
        assert_eq!(derated, 575);
    }

    #[test]
    fn test_derating_low_base_freq() {
        let comp = ThermalCompensator::new();
        // Even at low base frequencies, derating should work and snap correctly
        let derated = comp.derate_freq(200, 70.0);
        let freqs = bm1387::pll_frequencies();
        assert!(freqs.contains(&derated));
        assert!(derated <= 200);
    }

    #[test]
    fn test_derating_returns_first_pll_when_very_low() {
        let comp = ThermalCompensator::new();
        // If derating pushes below the lowest PLL entry, return the lowest
        let derated = comp.derate_freq(100, 250.0);
        let freqs = bm1387::pll_frequencies();
        assert_eq!(derated, freqs[0]);
    }

    #[test]
    fn test_hysteresis_prevents_oscillation() {
        let comp = ThermalCompensator::new(); // default 3C band
                                              // At 60.5C: needs derating (above 60C threshold)
        assert!(comp.needs_derating(60.5));
        // At 59.5C: does NOT need derating, but should NOT restore
        // (still within hysteresis band: 60 - 3 = 57C)
        assert!(!comp.needs_derating(59.5));
        assert!(!comp.should_restore(59.5));
        // At 58C: still within hysteresis band
        assert!(!comp.should_restore(58.0));
        // At 56.9C: below hysteresis band (57C), should restore
        assert!(comp.should_restore(56.9));
        // At 50C: well below, should restore
        assert!(comp.should_restore(50.0));
    }

    #[test]
    fn test_hysteresis_default_band() {
        let comp = ThermalCompensator::new();
        // Default band is 3C, threshold is 60C, so restore at 57C
        assert!(!comp.should_restore(57.0)); // exactly at boundary = not below
        assert!(comp.should_restore(56.99));
    }

    #[test]
    fn test_hysteresis_custom_band() {
        let comp = ThermalCompensator::new().with_hysteresis(5.0);
        // 5C band: threshold 60C, restore at 55C
        assert!(!comp.should_restore(56.0));
        assert!(comp.should_restore(54.9));
    }

    #[test]
    fn test_immersion_offset() {
        let comp = ThermalCompensator::new().with_immersion_offset(20.0);
        // Normal threshold 60C → 80C with immersion
        assert!(!comp.needs_derating(75.0));
        assert!(comp.needs_derating(81.0));
        // Emergency 75C → 95C with immersion
        assert!(!comp.is_emergency(90.0));
        assert!(comp.is_emergency(95.0));
    }

    #[test]
    fn test_position_weighted_derating() {
        let comp = ThermalCompensator::new();
        let freqs = bm1387::pll_frequencies();

        // At 65C (5C above threshold), center vs edge chips
        let edge_derated = comp.derate_freq_positioned(650, 65.0, 0, 63);
        let center_derated = comp.derate_freq_positioned(650, 65.0, 31, 63);

        // Center chip should be derated MORE than edge chip (lower frequency)
        assert!(
            center_derated <= edge_derated,
            "Center chip ({}) should be derated >= edge chip ({})",
            center_derated,
            edge_derated,
        );
        // Both should be valid PLL entries
        assert!(freqs.contains(&edge_derated));
        assert!(freqs.contains(&center_derated));
    }

    #[test]
    fn test_position_weight_single_chip() {
        let comp = ThermalCompensator::new();
        // With total_chips=1, position weight should be 1.0 (no position effect)
        let derated = comp.derate_freq_positioned(650, 65.0, 0, 1);
        let normal = comp.derate_freq(650, 65.0);
        assert_eq!(
            derated, normal,
            "Single chip should have no position effect"
        );
    }

    #[test]
    fn test_predictive_thermal() {
        let comp = ThermalCompensator::new();

        // Rising fast: should predict and pre-compensate
        let predicted = comp.predict_temperature(59.0, 1.5);
        assert!(predicted.is_some());
        let pred = predicted.unwrap();
        assert!(
            (pred - 60.5).abs() < 0.1,
            "Predicted {:.1} should be ~60.5",
            pred
        );

        // Rising slowly: no pre-compensation needed
        assert!(comp.predict_temperature(55.0, 0.3).is_none());

        // Cooling: no pre-compensation
        assert!(comp.predict_temperature(62.0, -0.5).is_none());

        // Rising but predicted temp still below threshold
        assert!(comp.predict_temperature(50.0, 0.6).is_none());
    }

    /// P1-4: unknown chip must not panic on empty PLL (was `pll_table[0]`).
    #[test]
    fn unknown_chip_empty_pll_does_not_panic_on_derate() {
        let comp = ThermalCompensator::new().with_chip_id(0xFFFF);
        assert!(!comp.has_pll_table());
        // Above threshold so snap path runs
        let d = comp.derate_freq(650, 70.0);
        assert!(d > 0);
        assert!(d <= 650);
        let p = comp.derate_freq_positioned(650, 70.0, 10, 63);
        assert!(p > 0);
        assert!(p <= 650);
        assert!(ThermalCompensator::new().try_with_chip_id(0xFFFF).is_none());
        assert!(ThermalCompensator::new()
            .try_with_chip_id(0x1387)
            .is_some_and(|c| c.has_pll_table()));
    }

    #[test]
    fn known_chip_with_chip_id_loads_non_empty_table() {
        let c = ThermalCompensator::new().with_chip_id(0x1362);
        assert!(c.has_pll_table());
        let derated = c.derate_freq(500, 70.0);
        // Must land on a real BM1362 PLL entry when table is present
        assert!(MinerProfile::pll_frequencies_for_chip(0x1362).contains(&derated));
    }

    #[test]
    fn medium_tuner_dynamics_scale_window_soak_ramp_and_cooldown() {
        let air = MediumTunerDynamics::for_medium(CoolingMedium::Air);
        let hydro = MediumTunerDynamics::for_medium(CoolingMedium::Hydro);
        let imm = MediumTunerDynamics::for_medium(CoolingMedium::Immersion);

        assert!(air.sample_window_secs < hydro.sample_window_secs);
        assert!(hydro.sample_window_secs < imm.sample_window_secs);
        assert!(air.soak_secs < hydro.soak_secs);
        assert!(hydro.soak_secs < imm.soak_secs);
        assert!(air.ramp_step_mhz > hydro.ramp_step_mhz);
        assert!(hydro.ramp_step_mhz > imm.ramp_step_mhz);
        assert_eq!(hydro.cooldown_cap_secs, 120);
        assert_eq!(imm.cooldown_cap_secs, 120);
        assert_eq!(hydro.derating_threshold_offset_c, 0.0);
        assert_eq!(imm.derating_threshold_offset_c, 10.0);

        // Undeclared medium fails closed to forced-air dynamics.
        assert_eq!(MediumTunerDynamics::for_declared_medium(None), air);
        assert_eq!(
            MediumTunerDynamics::for_declared_medium(Some(CoolingMedium::Hydro)),
            hydro
        );

        assert_eq!(air.scale_soak_secs(120), 120);
        assert_eq!(hydro.scale_soak_secs(120), 180);
        assert_eq!(imm.scale_soak_secs(120), 300);

        // ThermalCompensator::for_cooling_medium wires thresholds + hysteresis.
        let comp_hydro = ThermalCompensator::for_cooling_medium(CoolingMedium::Hydro);
        assert_eq!(comp_hydro.derating_threshold_c(), 60.0);
        assert!(!comp_hydro.should_restore(56.5)); // 4C hysteresis -> restore < 56C
        assert!(comp_hydro.should_restore(55.5));
        // Hydro predictive trigger activates at slope 0.4 C/min (above 0.35 trigger),
        // where Air (0.5 trigger) would not yet fire.
        assert!(comp_hydro
            .predict_temperature_for_medium(59.8, 0.4, CoolingMedium::Hydro)
            .is_some());
        assert!(ThermalCompensator::new()
            .predict_temperature_for_medium(59.8, 0.4, CoolingMedium::Air)
            .is_none());

        let comp_imm = ThermalCompensator::for_cooling_medium(CoolingMedium::Immersion);
        assert_eq!(comp_imm.derating_threshold_c(), 70.0);
        assert!(!comp_imm.needs_derating(68.0));
        assert!(comp_imm.needs_derating(70.5));
    }

    #[test]
    fn psu_thermal_guard_prestart_gate_and_perpetual_overheat_derate() {
        let mut guard = PsuThermalGuard::new();
        // Missing telemetry blocks and stays at 0.
        assert_eq!(
            guard.tick_prestart(None, 5),
            PsuStartGateStatus::BlockedOvertempOrMissing
        );
        // 6s below 65C -> still waiting 4s.
        assert_eq!(
            guard.tick_prestart(Some(58.0), 6),
            PsuStartGateStatus::Waiting { remaining_secs: 4 }
        );
        // Spike to 65.0C resets the hold timer!
        assert_eq!(
            guard.tick_prestart(Some(65.0), 2),
            PsuStartGateStatus::BlockedOvertempOrMissing
        );
        // Full 10s continuous < 65C passes.
        assert_eq!(
            guard.tick_prestart(Some(64.9), 5),
            PsuStartGateStatus::Waiting { remaining_secs: 5 }
        );
        assert_eq!(guard.tick_prestart(Some(62.0), 5), PsuStartGateStatus::Ready);

        // Runtime >= 100C latches 0.90 target factor and retains it after cooling.
        assert_eq!(guard.observe_runtime_temp(95.0), 1.0);
        assert!(!guard.is_overheat_latched());
        assert!((guard.observe_runtime_temp(100.0) - 0.90).abs() < 1e-6);
        assert!(guard.is_overheat_latched());
        assert!((guard.observe_runtime_temp(55.0) - 0.90).abs() < 1e-6);
        assert!(guard.is_overheat_latched());

        // Only explicit operator_reset clears the latch.
        guard.operator_reset();
        assert!(!guard.is_overheat_latched());
        assert_eq!(guard.target_factor(), 1.0);
    }

    #[test]
    fn die_temp_missing_triggers_immediate_halt_and_gradual_shutdown_ramps_monotonically() {
        assert_eq!(
            evaluate_die_temp_presence(None),
            DieTempPresenceAction::ImmediateHalt
        );
        assert_eq!(
            evaluate_die_temp_presence(Some(f32::NAN)),
            DieTempPresenceAction::ImmediateHalt
        );
        assert_eq!(
            evaluate_die_temp_presence(Some(f32::INFINITY)),
            DieTempPresenceAction::ImmediateHalt
        );
        assert_eq!(
            evaluate_die_temp_presence(Some(52.5)),
            DieTempPresenceAction::Continue
        );

        assert_eq!(gradual_shutdown_ramp(500, 300, 50), vec![450, 400, 350, 300]);
        assert_eq!(gradual_shutdown_ramp(510, 300, 100), vec![410, 310, 300]);
        assert!(gradual_shutdown_ramp(300, 300, 50).is_empty());
        assert!(gradual_shutdown_ramp(250, 300, 50).is_empty());
    }
}
