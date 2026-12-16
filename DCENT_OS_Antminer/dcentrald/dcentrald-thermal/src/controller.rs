//! PID-based thermal control loop.
//!
//! The thermal controller runs at a 5-second interval. It reads chain
//! temperatures via I2C, applies PID control to compute fan PWM output,
//! and issues frequency throttle commands when temperatures exceed thresholds.
//!
//! Control loop architecture:
//!   Temperature Sensors (I2C TMP75 or PIC readback)
//!     |
//!     v
//!   PID Controller (5s interval)
//!     |
//!     +-> Fan PWM Adjust (0-100, PID path slew-limited 3 PWM/tick)
//!     +-> Frequency Throttle (reduce MHz or disable boards)

use crate::immersion::{ImmersionConfig, ImmersionDecision};
use crate::profiles::ThermalProfile;
use crate::ThermalState;
use dcentrald_api_types::thermal_model::{safe_fan_pwm, FanMode, FanSafetyTrigger};

const TEMP_STALE_TIMEOUT_S: u64 = 30;
const STARTUP_TEMP_GRACE_S: u64 = 60;
/// Braiins fan-control PWM ceiling. Mirrors dcentrald_hal::fan::PWM_MAX.
const FAN_PWM_MAX: u8 = 100;
/// Max PWM change per control tick on the PID path. Matches AM3-BB
/// `AM3_BB_FAN_PID_MAX_STEP_PWM` so PID cannot jump 0→cap in one 5s tick.
/// Protection runs on every sensing tick. Hard stops cut hash power before
/// commanding the emergency fan cap; hot throttling has its own profile limit.
const PWM_SLEW_PER_TICK: u8 = 3;

/// IxTech proactive rising-temp fan pre-ramp threshold (°C/tick).
pub const PROACTIVE_PRE_RAMP_DT_C: f32 = 0.25;
/// Proximity window below `cap_temp_c` where rising-temp pre-ramp activates (°C).
pub const PROACTIVE_PRE_RAMP_MARGIN_C: f32 = 6.0;
/// Softened cool-down damping ceiling (max PWM drop per tick).
pub const COOLDOWN_DAMPING_MAX_DROP_PWM: u8 = 3;
/// Proportional boost span above `cap_temp_c` (`cap..cap+3°C`).
pub const PROPORTIONAL_BOOST_BAND_C: f32 = 3.0;
/// Hysteresis below `cap_temp_c` required before releasing manual-fan breach override.
pub const MANUAL_BREACH_RELEASE_HYSTERESIS_C: f32 = 5.0;
/// Cold-start low-frequency warmup temperature threshold (°C).
pub const COLD_START_WARMUP_THRESHOLD_C: f32 = 5.0;
/// Maximum ASIC startup frequency during `<5°C` cold-start warmup (MHz).
pub const COLD_START_WARMUP_MAX_FREQ_MHZ: u16 = 125;

/// Cold-start `<5°C` low-frequency warmup decision.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ColdStartWarmupDecision {
    /// All finite sensors are `>= 5°C`; normal requested frequency ramp is allowed.
    Ready { effective_freq_mhz: u16 },
    /// Cold-start `<5°C` (or missing finite samples); cap frequency to `<= 125 MHz`.
    WarmupClamped {
        effective_freq_mhz: u16,
        coldest_temp_c: f32,
    },
}

/// Evaluate `<5°C` cold-start low-frequency warmup (`<=125 MHz`) from current
/// board/chip temperatures. Smoothly releases to `requested_freq_mhz` once all
/// finite sensors reach `>= 5°C`.
pub fn evaluate_cold_start_warmup(
    temps: &[f32],
    requested_freq_mhz: u16,
) -> ColdStartWarmupDecision {
    let mut coldest: Option<f32> = None;
    for &t in temps {
        if t.is_finite() {
            coldest = Some(coldest.map_or(t, |cur| cur.min(t)));
        }
    }
    match coldest {
        Some(min_c) if min_c >= COLD_START_WARMUP_THRESHOLD_C => ColdStartWarmupDecision::Ready {
            effective_freq_mhz: requested_freq_mhz,
        },
        Some(min_c) => ColdStartWarmupDecision::WarmupClamped {
            effective_freq_mhz: requested_freq_mhz.min(COLD_START_WARMUP_MAX_FREQ_MHZ),
            coldest_temp_c: min_c,
        },
        None => ColdStartWarmupDecision::WarmupClamped {
            effective_freq_mhz: requested_freq_mhz.min(COLD_START_WARMUP_MAX_FREQ_MHZ),
            coldest_temp_c: f32::NAN,
        },
    }
}

/// Proactive fan shaping and manual-fan breach override (IxTech thermal superiority).
///
/// Every commanded duty passes through [`safety_capped_pwm`], so residential
/// PWM-30 home caps and configured `fan_max_pwm` ceilings are never exceeded.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProactiveFanPolicy {
    prev_temp_c: Option<f32>,
    manual_duty: Option<u8>,
    hold_full: bool,
    pre_full_duty: Option<u8>,
}

impl ProactiveFanPolicy {
    pub const fn new() -> Self {
        Self {
            prev_temp_c: None,
            manual_duty: None,
            hold_full: false,
            pre_full_duty: None,
        }
    }

    /// Pin an operator-requested manual fan duty. If temperature breaches the
    /// thermal cap, [`Self::compute_pwm`] enters `hold_full`, saves this exact
    /// duty in `pre_full_duty`, and restores it once cooled to `cap - 5°C`.
    pub fn set_manual_duty(&mut self, duty: u8) {
        self.manual_duty = Some(duty);
        if !self.hold_full {
            self.pre_full_duty = None;
        }
    }

    /// Clear manual fan mode and release any manual breach override.
    pub fn clear_manual_duty(&mut self) {
        self.manual_duty = None;
        self.hold_full = false;
        self.pre_full_duty = None;
    }

    pub const fn is_hold_full(&self) -> bool {
        self.hold_full
    }

    pub const fn pre_full_duty(&self) -> Option<u8> {
        self.pre_full_duty
    }

    pub const fn manual_duty(&self) -> Option<u8> {
        self.manual_duty
    }

    /// Compute the next bounded fan PWM incorporating:
    /// 1. Manual-fan breach override (`hold_full` on `>= cap`, release at
    ///    `<= cap - 5°C` restoring exact `pre_full_duty`);
    /// 2. Rising-temp pre-ramp (`dt > 0.25°C/tick` within `6°C` of `cap`);
    /// 3. `cap..cap+3°C` proportional boost toward the safety cap;
    /// 4. Softened cool-down damping (`-3%/tick`, floored at `fan_min_pwm`).
    pub fn compute_pwm(
        &mut self,
        current_pwm: u8,
        pid_target_pwm: u8,
        current_temp_c: f32,
        cap_temp_c: f32,
        fan_min_pwm: u8,
        fan_max_pwm: u8,
    ) -> u8 {
        let cap_pwm = safety_capped_pwm(fan_max_pwm, None, fan_max_pwm);
        let floor_pwm = fan_min_pwm.min(cap_pwm);

        if let Some(manual) = self.manual_duty {
            let clamped_manual = safe_pwm_clamp(manual, floor_pwm, cap_pwm);
            if !current_temp_c.is_finite() || current_temp_c >= cap_temp_c {
                if !self.hold_full {
                    self.pre_full_duty = Some(clamped_manual);
                    self.hold_full = true;
                }
                let trigger = if !current_temp_c.is_finite() {
                    FanSafetyTrigger::SensorError
                } else {
                    FanSafetyTrigger::EmergencyShutdown
                };
                let breach_pwm = safety_capped_pwm(fan_max_pwm, Some(trigger), fan_max_pwm);
                if current_temp_c.is_finite() {
                    self.prev_temp_c = Some(current_temp_c);
                }
                return breach_pwm;
            }
            if self.hold_full {
                if current_temp_c <= cap_temp_c - MANUAL_BREACH_RELEASE_HYSTERESIS_C {
                    let restored = safe_pwm_clamp(
                        self.pre_full_duty.take().unwrap_or(clamped_manual),
                        floor_pwm,
                        cap_pwm,
                    );
                    self.hold_full = false;
                    self.prev_temp_c = Some(current_temp_c);
                    return restored;
                }
                let breach_pwm = safety_capped_pwm(
                    fan_max_pwm,
                    Some(FanSafetyTrigger::EmergencyShutdown),
                    fan_max_pwm,
                );
                self.prev_temp_c = Some(current_temp_c);
                return breach_pwm;
            }
            self.prev_temp_c = Some(current_temp_c);
            return clamped_manual;
        }

        if !current_temp_c.is_finite() {
            return safety_capped_pwm(fan_max_pwm, Some(FanSafetyTrigger::SensorError), fan_max_pwm);
        }

        let mut target = safe_pwm_clamp(pid_target_pwm, floor_pwm, cap_pwm);

        // (1) Rising-temp fan pre-ramp: dt > 0.25°C/tick within 6°C of cap.
        if let Some(prev) = self.prev_temp_c {
            let dt = current_temp_c - prev;
            if dt > PROACTIVE_PRE_RAMP_DT_C
                && current_temp_c >= cap_temp_c - PROACTIVE_PRE_RAMP_MARGIN_C
            {
                let headroom = cap_pwm.saturating_sub(current_pwm);
                let step = ((dt * 4.0).ceil() as u8)
                    .max(PWM_SLEW_PER_TICK)
                    .min(headroom);
                target = target.max(current_pwm.saturating_add(step)).min(cap_pwm);
            }
        }

        // (2) cap..cap+3°C proportional boost toward safety cap.
        if current_temp_c >= cap_temp_c {
            let frac = ((current_temp_c - cap_temp_c) / PROPORTIONAL_BOOST_BAND_C).clamp(0.0, 1.0);
            let base = target.max(current_pwm);
            let span = f32::from(cap_pwm.saturating_sub(base));
            let boosted = base.saturating_add((span * frac).round() as u8).min(cap_pwm);
            target = target.max(boosted);
        }

        self.prev_temp_c = Some(current_temp_c);

        // (3) Softened cool-down damping (-3%/tick); upward proactive steps are
        //     bounded by `cap_pwm` (already safety-capped).
        if target < current_pwm {
            current_pwm
                .saturating_sub(COOLDOWN_DAMPING_MAX_DROP_PWM)
                .max(target)
                .max(floor_pwm)
        } else {
            safe_pwm_clamp(target, floor_pwm, cap_pwm)
        }
    }
}

/// Absolute residential hard ceiling for the dangerous / critical hash-cut
/// threshold, in °C. Two load-bearing uses:
///
/// 1. [`ThermalController::new`] clamps a configured `dangerous_temp_c` down to
///    this value (residential-safety limit).
/// 2. The immersion temperature offset ([`crate::immersion::ImmersionConfig`]
///    `immersion_temp_offset_c`) can NEVER push the *effective* dangerous
///    threshold past this ceiling. Immersion raises the sub-ceiling operating
///    band (LuxOS/BraiinsOS parity), but the hard `EmergencyShutdown` still
///    fires at this exact absolute temperature — the offset only widens the
///    band below it, never the ceiling itself.
pub(crate) const ABSOLUTE_DANGEROUS_CEILING_C: u8 = 90;
const PID_GAIN_MIN: f32 = 0.0;
const PID_GAIN_MAX: f32 = 10.0;

/// Map a profile's `fan_max_pwm` setting back to the canonical
/// `FanMode` enum from `dcentrald-api-types`. The caller passes the
/// configured profile cap and gets the matching mode; profiles whose
/// `fan_max_pwm` doesn't line up exactly with a canonical cap fall back
/// to the safest mode whose cap is ≥ the configured value.
fn fan_mode_from_profile_cap(profile_max_pwm: u8) -> FanMode {
    match profile_max_pwm {
        0..=10 => FanMode::QuietHome,
        11..=30 => FanMode::Home,
        31..=64 => FanMode::Balanced,
        65..=100 => FanMode::Advanced,
        _ => FanMode::HashrateMax,
    }
}

/// Chokepoint for every fan PWM write inside the thermal controller.
/// Routes through `dcentrald_api_types::thermal_model::safe_fan_pwm`,
/// which is the canonical helper that defends the home-mining PWM cap,
/// then intersects [`dcentrald_common::FanCommand`] so the decade P1-6
/// home-policy language cannot drift from this controller.
/// Wired in  so a corrupted `profile.fan_max_pwm` (>127) or a
/// stray raw 127 write cannot leak past this layer. Pass
/// `Some(trigger)` to force the mode-cap PWM (safety override) or
/// `None` to clamp `requested` to the cap.
fn safety_capped_pwm(profile_max_pwm: u8, trigger: Option<FanSafetyTrigger>, requested: u8) -> u8 {
    let mode = fan_mode_from_profile_cap(profile_max_pwm);
    // Never round a configured cap UP to the coarse FanMode bucket ceiling on a
    // safety trigger: `fan_max_pwm` is an ABSOLUTE quiet ceiling, so a sub-boundary
    // value (e.g. 25 in the 11..=30 Home bucket whose cap is 30) must not yield a
    // safety PWM of 30. Clamp to the EXACT configured cap too, so `current_pwm`
    // honors the operator's ceiling rather than relying on the daemon's downstream
    // re-clamp as the only guard. This only ever LOWERS the result (no-op on the
    // normal None-path callers, which already pass requested == profile_max_pwm).
    let api_capped = safe_fan_pwm(mode, trigger, requested).min(profile_max_pwm);
    // P1-6: pure FanCommand chokepoint — home profiles always apply the residential
    // PWM-30 ceiling; industrial/advanced modes opt out of the home intersect.
    let apply_home = matches!(mode, FanMode::QuietHome | FanMode::Home);
    dcentrald_common::FanCommand {
        profile_max_pwm,
        requested_pwm: api_capped,
        apply_home_safety_cap: apply_home,
    }
    .effective_pwm()
}

/// Clamp a PWM request to a profile min/max pair without trusting the pair's
/// ordering. `ThermalController::new()` normalizes the profile, but this keeps
/// the point-of-use safe if a future constructor bypass or test mutation
/// creates an inverted pair.
fn safe_pwm_clamp(requested: u8, min: u8, max: u8) -> u8 {
    let low = min.min(max);
    let high = min.max(max);
    debug_assert!(low <= high);
    requested.clamp(low, high)
}

/// Rate-limit a PWM command toward `target` by at most `max_step` per tick.
/// Never overshoots `target`. Callers clamp `target` to the profile cap first.
fn slew_pwm(current: u8, target: u8, max_step: u8) -> u8 {
    if target > current {
        current.saturating_add(max_step).min(target)
    } else {
        current.saturating_sub(max_step).max(target)
    }
}

fn clamp_pid_gain(gain: f32) -> f32 {
    if gain.is_finite() {
        gain.clamp(PID_GAIN_MIN, PID_GAIN_MAX)
    } else {
        PID_GAIN_MIN
    }
}

fn bounded_pid_output(raw_output: f32) -> f32 {
    if raw_output.is_finite() {
        raw_output.clamp(0.0, FAN_PWM_MAX as f32)
    } else if raw_output.is_nan() {
        FAN_PWM_MAX as f32
    } else if raw_output.is_sign_negative() {
        0.0
    } else {
        FAN_PWM_MAX as f32
    }
}

/// PID controller for thermal management.
pub struct PidController {
    /// Proportional gain.
    pub kp: f32,
    /// Integral gain.
    pub ki: f32,
    /// Derivative gain.
    pub kd: f32,
    /// Temperature setpoint (target_temp_c).
    pub setpoint: f32,
    /// Accumulated integral error.
    integral: f32,
    /// Previous error (for derivative term).
    prev_error: f32,
    /// PID output (fan PWM value, 0.0 to 100.0).
    output: f32,
    /// Integral windup limit.
    integral_limit: f32,
}

impl PidController {
    /// Create a new PID controller with default gains.
    pub fn new(setpoint: f32) -> Self {
        Self {
            kp: 2.0,
            ki: 0.5,
            kd: 0.5,
            setpoint,
            integral: 0.0,
            prev_error: 0.0,
            output: 0.0,
            integral_limit: 250.0,
        }
    }

    /// Compute the next PID output given the current temperature.
    ///
    /// Returns a fan PWM value in the range [0.0, 100.0].
    pub fn update(&mut self, current_temp: f32) -> f32 {
        // Fail-safe backstop: a non-finite temperature (NaN / ±inf from a failed
        // or glitching sensor) is a LOSS of thermal proof, not a "cold" reading.
        // Never let it flow into the PID math and produce a NaN output — that
        // saturating-casts to 0 PWM downstream (`pid_output as u8`), i.e. fans OFF
        // on a dead sensor, a fail-OPEN. Force the max PWM (which the downstream
        // `safety_capped_pwm` still clamps to the home cap) and do NOT poison the
        // integrator with a non-finite error. The thermal supervisor already
        // filters non-finite temps before calling this; this is the defense-in-depth
        // guard at the control-math boundary so the invariant holds unconditionally.
        if !current_temp.is_finite() {
            self.output = FAN_PWM_MAX as f32;
            return self.output;
        }
        let error = current_temp - self.setpoint;

        // Proportional term
        let p_term = self.kp * error;

        // Integral term (with anti-windup)
        self.integral += error;
        self.integral = self
            .integral
            .clamp(-self.integral_limit, self.integral_limit);
        let i_term = self.ki * self.integral;

        // Derivative term
        let d_term = self.kd * (error - self.prev_error);
        self.prev_error = error;

        // Sum and clamp output. Extreme finite inputs can overflow or cancel to
        // NaN if an operator changes the PID gains; keep the command bounded.
        self.output = bounded_pid_output(p_term + i_term + d_term);
        self.output
    }

    /// Reset the PID controller state.
    pub fn reset(&mut self) {
        self.integral = 0.0;
        self.prev_error = 0.0;
        self.output = 0.0;
    }

    /// Get the current PID output.
    pub fn output(&self) -> f32 {
        self.output
    }

    /// Get the current PID state for diagnostics.
    pub fn state(&self) -> PidState {
        PidState {
            setpoint: self.setpoint,
            integral: self.integral,
            prev_error: self.prev_error,
            output: self.output,
            kp: self.kp,
            ki: self.ki,
            kd: self.kd,
        }
    }
}

/// PID controller state snapshot (for /api/debug/pid-state).
#[derive(Debug, Clone)]
pub struct PidState {
    pub setpoint: f32,
    pub integral: f32,
    pub prev_error: f32,
    pub output: f32,
    pub kp: f32,
    pub ki: f32,
    pub kd: f32,
}

/// Evidence domain for the controller's most recent emergency action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerEmergencyCause {
    SensorVisibility,
    MeasuredOvertemperature,
}

/// The main thermal controller that manages the thermal state machine.
pub struct ThermalController {
    /// PID controller for fan speed.
    pid: PidController,
    /// Current thermal state.
    state: ThermalState,
    /// Active thermal profile.
    profile: ThermalProfile,
    /// Per-chain temperatures (celsius).
    chain_temps: Vec<f32>,
    /// Current fan PWM output.
    current_pwm: u8,
    /// Reusable fan-tach safety state shared with mining orchestrators that do
    /// not otherwise run this PID controller.
    fan_tach_safety: FanTachSafety,
    /// A wired tach has supplied a real sample during this controller lifetime.
    tach_observed: bool,
    hot_missing_tach_ticks: u32,
    /// Thermal control loop interval in seconds.
    #[allow(dead_code)]
    interval_s: u32,
    /// Timestamp of last valid temperature reading.
    last_temp_update: std::time::Instant,
    emergency_cause: Option<ControllerEmergencyCause>,
    /// Whether hardware fan tachometer is available.
    /// Unavailable RPM is never interpreted as measured zero.
    tach_available: bool,
    /// Immersion / hydro cooling mode. **Default-OFF** (`ImmersionConfig::default()`
    /// → `immersion_active() == false`), so the controller is byte-identical to
    /// the pre-immersion path on every air-cooled unit. When active, the fan-RAMP
    /// behavior is bypassed (immersion rigs have no chassis fans) while the thermal
    /// SAFETY net stays intact: die/chip temp is still monitored, and stale /
    /// sensor-failure / dangerous temp still fails closed by CUTTING HASH
    /// (`EmergencyShutdown`) — never by blasting nonexistent fans. Set via
    /// `enable_immersion()`. See `crate::immersion`.
    immersion_active: bool,
    /// Immersion temperature-limit offset (°C) currently in force. **0 unless
    /// immersion is active** — [`Self::enable_immersion`] sets it to the
    /// config's `immersion_temp_offset_c` when immersion activates and clears
    /// it back to 0 when immersion is disabled/refused. When non-zero it RAISES
    /// the effective target/hot/dangerous thresholds (see
    /// [`Self::effective_thresholds`]) by this many degrees, but the shifted
    /// dangerous threshold is HARD-CLAMPED to [`ABSOLUTE_DANGEROUS_CEILING_C`]
    /// so the critical hash-cut still fires at the same absolute ceiling as on
    /// air. On the default air-cooled path this is 0 and every threshold is
    /// byte-identical to the pre-immersion controller.
    immersion_temp_offset_c: u8,
    /// Proactive fan pre-ramp, cool-down damping, proportional boost, and
    /// manual-fan breach override state.
    proactive_fan: ProactiveFanPolicy,
}

/// Default number of consecutive below-threshold RPM observations required
/// before an air-cooled mining path must cut hash power.
pub const DEFAULT_FAN_BELOW_MINIMUM_FAILURE_TICKS: u32 = 3;

/// Result of observing one complete air-cooling tach snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FanTachSafetyState {
    Healthy,
    AirflowNotCommanded,
    Debouncing {
        consecutive_below_minimum: u32,
        failure_ticks: u32,
        minimum_credible_rpm: u32,
    },
    Failed {
        consecutive_below_minimum: u32,
        failure_ticks: u32,
        minimum_credible_rpm: u32,
    },
    EvidenceUnavailable {
        expected_channels: usize,
        observed_channels: usize,
    },
}

/// Stateful, hardware-independent fan-tach safety policy.
///
/// This type deliberately owns only evidence interpretation. Hardware owners
/// decide how to obtain a complete snapshot and how to execute safe-off. That
/// keeps the same below-threshold debounce reusable across the PID daemon,
/// serial mining, simulators, and future control-board implementations. The
/// credible-RPM floor is injected by the hardware capability owner; this
/// generic policy does not embed a particular chassis or fan curve.
#[derive(Debug, Clone)]
pub struct FanTachSafety {
    consecutive_below_minimum: u32,
    failure_ticks: u32,
    minimum_credible_rpm: u32,
}

impl Default for FanTachSafety {
    fn default() -> Self {
        Self::new(DEFAULT_FAN_BELOW_MINIMUM_FAILURE_TICKS)
    }
}

impl FanTachSafety {
    /// Construct a policy that treats any positive RPM as credible motion.
    /// Hardware admission paths should prefer
    /// [`Self::with_minimum_credible_rpm`] with a capability-derived floor.
    pub fn new(failure_ticks: u32) -> Self {
        Self::with_minimum_credible_rpm(failure_ticks, 1)
    }

    pub fn with_minimum_credible_rpm(failure_ticks: u32, minimum_credible_rpm: u32) -> Self {
        Self {
            consecutive_below_minimum: 0,
            failure_ticks: failure_ticks.max(1),
            minimum_credible_rpm: minimum_credible_rpm.max(1),
        }
    }

    /// Observe an aggregate minimum RPM value from a tach source whose channel
    /// completeness is owned elsewhere.
    pub fn observe_minimum(
        &mut self,
        tach_available: bool,
        commanded_pwm: u8,
        minimum_rpm: u32,
    ) -> FanTachSafetyState {
        if !tach_available {
            self.reset();
            return FanTachSafetyState::EvidenceUnavailable {
                expected_channels: 1,
                observed_channels: 0,
            };
        }
        self.observe_value(commanded_pwm, minimum_rpm)
    }

    /// Observe one complete per-fan snapshot. Missing channels are evidence
    /// loss, not stopped-fan measurements; a zero in a complete snapshot enters
    /// the normal debounce and eventually produces `Failed`.
    pub fn observe_channels(
        &mut self,
        tach_available: bool,
        commanded_pwm: u8,
        expected_channels: usize,
        rpms: &[u32],
    ) -> FanTachSafetyState {
        if !tach_available || expected_channels == 0 || rpms.len() != expected_channels {
            self.reset();
            return FanTachSafetyState::EvidenceUnavailable {
                expected_channels,
                observed_channels: if tach_available { rpms.len() } else { 0 },
            };
        }
        let minimum_rpm = rpms.iter().copied().min().unwrap_or(0);
        self.observe_value(commanded_pwm, minimum_rpm)
    }

    /// Observe an air-cooled mining boundary where active airflow is mandatory.
    /// Unlike the general controller policy, PWM zero is a refusal here rather
    /// than an intentional stopped-fan state.
    pub fn observe_required_airflow(
        &mut self,
        tach_available: bool,
        commanded_pwm: u8,
        expected_channels: usize,
        rpms: &[u32],
    ) -> FanTachSafetyState {
        let evidence =
            self.observe_channels(tach_available, commanded_pwm, expected_channels, rpms);
        if matches!(evidence, FanTachSafetyState::EvidenceUnavailable { .. }) {
            return evidence;
        }
        if commanded_pwm == 0 {
            self.reset();
            return FanTachSafetyState::AirflowNotCommanded;
        }
        evidence
    }

    pub fn reset(&mut self) {
        self.consecutive_below_minimum = 0;
    }

    fn observe_value(&mut self, commanded_pwm: u8, minimum_rpm: u32) -> FanTachSafetyState {
        if commanded_pwm == 0 || minimum_rpm >= self.minimum_credible_rpm {
            self.reset();
            return FanTachSafetyState::Healthy;
        }

        self.consecutive_below_minimum = self.consecutive_below_minimum.saturating_add(1);
        if self.consecutive_below_minimum >= self.failure_ticks {
            FanTachSafetyState::Failed {
                consecutive_below_minimum: self.consecutive_below_minimum,
                failure_ticks: self.failure_ticks,
                minimum_credible_rpm: self.minimum_credible_rpm,
            }
        } else {
            FanTachSafetyState::Debouncing {
                consecutive_below_minimum: self.consecutive_below_minimum,
                failure_ticks: self.failure_ticks,
                minimum_credible_rpm: self.minimum_credible_rpm,
            }
        }
    }
}

impl ThermalController {
    /// Create a new thermal controller with the given profile.
    pub fn new(profile: ThermalProfile) -> Self {
        // Clamp dangerous_temp_c to absolute maximum of 90C for residential safety.
        let mut profile = profile;
        if profile.dangerous_temp_c > ABSOLUTE_DANGEROUS_CEILING_C {
            tracing::warn!(
                configured = profile.dangerous_temp_c,
                clamped = ABSOLUTE_DANGEROUS_CEILING_C,
                "dangerous_temp_c clamped to 90C (residential safety limit)"
            );
            profile.dangerous_temp_c = ABSOLUTE_DANGEROUS_CEILING_C;
        }
        if profile.fan_max_pwm > FAN_PWM_MAX {
            tracing::warn!(
                configured = profile.fan_max_pwm,
                clamped = FAN_PWM_MAX,
                "fan_max_pwm clamped to Braiins fan-control 0-100 PWM ceiling"
            );
            profile.fan_max_pwm = FAN_PWM_MAX;
        }
        if profile.fan_min_pwm > FAN_PWM_MAX {
            tracing::warn!(
                configured = profile.fan_min_pwm,
                clamped = FAN_PWM_MAX,
                "fan_min_pwm clamped to Braiins fan-control 0-100 PWM ceiling"
            );
            profile.fan_min_pwm = FAN_PWM_MAX;
        }
        if profile.fan_min_pwm > profile.fan_max_pwm {
            tracing::warn!(
                fan_min = profile.fan_min_pwm,
                fan_max = profile.fan_max_pwm,
                "fan_min_pwm exceeded fan_max_pwm after PWM ceiling clamp; lowering min to max"
            );
            profile.fan_min_pwm = profile.fan_max_pwm;
        }
        debug_assert!(
            profile.fan_min_pwm <= profile.fan_max_pwm,
            "ThermalController::new() must normalize fan_min_pwm <= fan_max_pwm"
        );

        // Enforce a monotonic threshold ladder: target < hot < dangerous. The
        // state machine evaluates `>= dangerous` before `>= hot` before `>= target`,
        // so an inverted ladder from a bad config makes the miner respond at the
        // wrong point: hot >= dangerous skips the throttle step entirely (straight
        // to EmergencyShutdown), and target >= hot puts the PID setpoint at or above
        // the throttle point (throttle-oscillation). Pull the LOWER thresholds down
        // under the (already residential-clamped) dangerous one; every correction
        // moves the thermal response earlier, never later (fail-safe direction).
        if profile.hot_temp_c >= profile.dangerous_temp_c {
            let fixed = profile.dangerous_temp_c.saturating_sub(1);
            tracing::warn!(
                configured = profile.hot_temp_c,
                clamped = fixed,
                dangerous = profile.dangerous_temp_c,
                "hot_temp_c >= dangerous_temp_c; lowering hot below dangerous to preserve the throttle step"
            );
            profile.hot_temp_c = fixed;
        }
        if profile.target_temp_c >= profile.hot_temp_c {
            let fixed = profile.hot_temp_c.saturating_sub(1);
            tracing::warn!(
                configured = profile.target_temp_c,
                clamped = fixed,
                hot = profile.hot_temp_c,
                "target_temp_c >= hot_temp_c; lowering target below hot to keep the PID setpoint under the throttle point"
            );
            profile.target_temp_c = fixed;
        }

        let pid = PidController::new(profile.target_temp_c as f32);

        Self {
            pid,
            state: ThermalState::ColdStart,
            profile,
            chain_temps: Vec::new(),
            current_pwm: 0,
            fan_tach_safety: FanTachSafety::default(),
            tach_observed: false,
            hot_missing_tach_ticks: 0,
            interval_s: 5,
            last_temp_update: std::time::Instant::now(),
            emergency_cause: None,
            tach_available: true, // default: assume tach works, caller overrides for Amlogic
            immersion_active: false, // default-OFF: byte-identical fan behavior on air-cooled units
            immersion_temp_offset_c: 0, // default-OFF: no threshold shift on air-cooled units
            proactive_fan: ProactiveFanPolicy::new(),
        }
    }

    /// Run one iteration of the thermal control loop.
    ///
    /// Reads temperatures, updates PID, adjusts fans, and returns
    /// the recommended action (fan PWM, frequency throttle, or shutdown).
    ///
    /// When immersion mode is active (`immersion_active() == true`) the fan-RAMP
    /// behavior is bypassed: any fan-PWM-carrying action is rewritten to command
    /// NO fan (PWM 0), the tach-based fan-failure path is skipped (immersion rigs
    /// have no fans / tach), and `current_pwm` stays 0. The fail-closed
    /// HASH-CUT paths (stale temp, sensor failure, dangerous temp →
    /// `EmergencyShutdown`) and the frequency throttle are preserved
    /// byte-for-byte — immersion only removes the fan ramp, never the over-temp
    /// hash-cut. With immersion OFF (default) the output is byte-identical to
    /// the pre-immersion path.
    pub fn tick(&mut self, temps: &[f32], fan_rpm: u32) -> ThermalAction {
        self.tick_with_pid_update(temps, fan_rpm, true)
    }

    /// Evaluate protection on every observation and advance normal fan PID only when due.
    pub fn tick_with_pid_update(&mut self, temps: &[f32], fan_rpm: u32, pid_due: bool) -> ThermalAction {
        self.tick_with_temperature_evidence(temps, fan_rpm, pid_due, true)
    }

    /// Access the proactive fan shaping and manual-breach override policy.
    pub fn proactive_fan_policy(&self) -> &ProactiveFanPolicy {
        &self.proactive_fan
    }

    /// Mutably access the proactive fan shaping and manual-breach override policy.
    pub fn proactive_fan_policy_mut(&mut self) -> &mut ProactiveFanPolicy {
        &mut self.proactive_fan
    }

    /// Configure manual fan duty with automatic breach override and exact restore.
    pub fn set_manual_fan_duty(&mut self, duty: u8) {
        self.proactive_fan.set_manual_duty(duty);
    }

    /// Return from manual fan duty to automatic PID + proactive fan shaping.
    pub fn clear_manual_fan_duty(&mut self) {
        self.proactive_fan.clear_manual_duty();
    }

    /// Run a thermal control tick with proactive rising-temp pre-ramp,
    /// softened cool-down damping (`-3%/tick`), `cap..cap+3°C` proportional
    /// boost, and manual-fan breach override. Hard safety cuts and residential
    /// PWM-30 home caps remain identical to [`Self::tick`].
    pub fn tick_proactive(&mut self, temps: &[f32], fan_rpm: u32) -> ThermalAction {
        let prev_pwm = self.current_pwm;
        let action = self.tick(temps, fan_rpm);
        if self.immersion_active {
            return action;
        }
        let max_temp = temps
            .iter()
            .copied()
            .filter(|t| t.is_finite())
            .fold(f32::NEG_INFINITY, f32::max);
        if !max_temp.is_finite() {
            return action;
        }
        let (_, hot, _) = self.effective_thresholds();
        match action {
            ThermalAction::SetFanPwm(pid_pwm) => {
                let shaped = self.proactive_fan.compute_pwm(
                    prev_pwm,
                    pid_pwm,
                    max_temp,
                    hot,
                    self.profile.fan_min_pwm,
                    self.profile.fan_max_pwm,
                );
                self.current_pwm = shaped;
                ThermalAction::SetFanPwm(shaped)
            }
            ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            } => {
                let shaped = self.proactive_fan.compute_pwm(
                    prev_pwm,
                    pwm,
                    max_temp,
                    hot,
                    self.profile.fan_min_pwm,
                    self.profile.fan_max_pwm,
                );
                self.current_pwm = shaped;
                ThermalAction::ThrottleAndFan {
                    pwm: shaped,
                    freq_reduction_pct,
                }
            }
            other => other,
        }
    }

    /// Evaluate `<5°C` cold-start low-frequency warmup (`<=125 MHz`).
    pub fn evaluate_cold_start_warmup(
        temps: &[f32],
        requested_freq_mhz: u16,
    ) -> ColdStartWarmupDecision {
        evaluate_cold_start_warmup(temps, requested_freq_mhz)
    }

    /// The daemon may supply its configured fallback while awaiting a genuine
    /// board or die sample. It cannot qualify the heat side of a tach-loss cut.
    pub fn tick_with_unmeasured_fallback(
        &mut self, temps: &[f32], fan_rpm: u32, pid_due: bool,
    ) -> ThermalAction {
        self.tick_with_temperature_evidence(temps, fan_rpm, pid_due, false)
    }

    fn tick_with_temperature_evidence(
        &mut self, temps: &[f32], fan_rpm: u32, pid_due: bool, measured: bool,
    ) -> ThermalAction {
        self.emergency_cause = None;
        let action = self.tick_inner(temps, fan_rpm, pid_due, measured);
        if self.immersion_active {
            self.apply_immersion_fan_suppression(action)
        } else {
            action
        }
    }

    /// Cause established in this tick. Fan faults use their own action.
    pub fn emergency_cause(&self) -> Option<ControllerEmergencyCause> {
        self.emergency_cause
    }

    fn emergency_shutdown(&mut self, cause: ControllerEmergencyCause) -> ThermalAction {
        self.state = ThermalState::DangerousShutdown;
        self.emergency_cause = Some(cause);
        ThermalAction::EmergencyShutdown
    }

    /// Rewrite a controller action for immersion mode: bypass the fan RAMP
    /// while preserving the hash-cut safety net.
    ///
    /// - `EmergencyShutdown` / `FanFailure` / `RestartInit`: pass through
    ///   UNCHANGED. The over-temp / stale-temp / sensor-failure hash-cut is the
    ///   immersion safety net and must never be weakened. (`FanFailure` does not
    ///   arise in immersion — the tach path is skipped — but if some future
    ///   caller produced it, escalating is still strictly safe.)
    /// - `SetFanPwm(_)`: rewritten to `SetFanPwm(0)` and `current_pwm` cleared
    ///   to 0 — the controller commands NO fan on an immersion rig.
    /// - `ThrottleAndFan { freq_reduction_pct, .. }`: the frequency throttle is
    ///   PRESERVED (it cuts heat at the source — exactly what an immersion rig
    ///   wants on a hot board), but the fan portion is zeroed (`pwm: 0`).
    fn apply_immersion_fan_suppression(&mut self, action: ThermalAction) -> ThermalAction {
        match action {
            // Hash-cut safety net — never weakened by immersion. The hash-cut
            // DECISION is preserved exactly; we only correct `current_pwm` back
            // to 0 so telemetry honestly reports "no fan commanded" (the inner
            // safety path may have set it to fan_max for an air-cooled unit's
            // blast, which is meaningless on an immersion rig — and the daemon
            // skips the fan write entirely while immersion is active anyway).
            ThermalAction::EmergencyShutdown
            | ThermalAction::FanFailure
            | ThermalAction::RestartInit => {
                self.current_pwm = 0;
                action
            }
            // Normal fan ramp → command NO fan.
            ThermalAction::SetFanPwm(_) => {
                self.current_pwm = 0;
                ThermalAction::SetFanPwm(0)
            }
            // Keep the frequency throttle (cut heat at the source); drop the fan ramp.
            ThermalAction::ThrottleAndFan {
                freq_reduction_pct, ..
            } => {
                self.current_pwm = 0;
                ThermalAction::ThrottleAndFan {
                    pwm: 0,
                    freq_reduction_pct,
                }
            }
        }
    }

    /// The effective `(target, hot, dangerous)` threshold ladder for this
    /// tick, folding in the immersion temperature offset when immersion is
    /// active (LuxOS `immersionswitch` / BraiinsOS immersion parity: raise the
    /// temperature limits so a dielectric-fluid rig can run its boards hotter).
    ///
    /// When immersion is inactive OR the offset is 0 (the default air-cooled
    /// path) this returns the raw profile thresholds unchanged — byte-identical
    /// to the pre-immersion controller.
    ///
    /// **SAFETY — the hard critical cutoff is never weakened.** The offset is
    /// added to each base threshold, then the *dangerous* (critical hash-cut)
    /// threshold is HARD-CLAMPED to [`ABSOLUTE_DANGEROUS_CEILING_C`] (90 °C).
    /// The offset can therefore never push the `EmergencyShutdown` point past
    /// that absolute ceiling — it fires in immersion mode at exactly the same
    /// temperature it does on air. `hot` is then pulled strictly below the
    /// (clamped) `dangerous`, and `target` strictly below `hot`, so the
    /// monotonic `target < hot < dangerous` ladder the state machine relies on
    /// is preserved even when the offset saturates against the ceiling.
    pub fn effective_thresholds(&self) -> (f32, f32, f32) {
        let base_target = self.profile.target_temp_c as f32;
        let base_hot = self.profile.hot_temp_c as f32;
        let base_dangerous = self.profile.dangerous_temp_c as f32;

        if !self.immersion_active || self.immersion_temp_offset_c == 0 {
            return (base_target, base_hot, base_dangerous);
        }

        let offset = self.immersion_temp_offset_c as f32;
        let ceiling = ABSOLUTE_DANGEROUS_CEILING_C as f32;
        // LOAD-BEARING: clamp the shifted critical threshold to the absolute
        // residential ceiling AFTER adding the offset. Without this `.min`, a
        // large offset would lift the hash-cut point above 90 °C and a real
        // over-temp would be read as "normal" — a fail-OPEN. With it, the
        // critical cutoff still fires at 90 °C in immersion mode.
        let dangerous = (base_dangerous + offset).min(ceiling);
        // Keep the ladder strictly monotonic under the clamped ceiling.
        let hot = (base_hot + offset).min(dangerous - 1.0);
        let target = (base_target + offset).min(hot - 1.0);
        (target, hot, dangerous)
    }

    /// Evaluate each sensor sample. Only normal PID arithmetic waits for
    /// `pid_due`; immersion fan suppression applies to the returned action.
    fn tick_inner(
        &mut self, temps: &[f32], fan_rpm: u32, pid_due: bool, measured: bool,
    ) -> ThermalAction {
        // Only consecutive, hot, real observations may accumulate loss. A
        // startup, stale-recovery or blind-temperature return interrupts it.
        let previous_hot_missing = std::mem::take(&mut self.hot_missing_tach_ticks);
        // SAFETY: Stale temperature detection.
        // If no temperature update has arrived in >30 seconds, force fans to maximum.
        // This catches: dead sensor, stuck I2C bus, crashed temp-reading thread.
        if self.last_temp_update.elapsed() > std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S) {
            // Home mining: stale temps → fans to profile max, then cut voltage.
            // NEVER blast above fan_max_pwm. Remove heat source, don't scream.
            //
            // THERM-4 (intentional + backstopped): this immediate
            // `EmergencyShutdown` only fires on the TRANSITION tick where fans
            // are not yet at the profile cap — it exists to ramp fans to max
            // *and* signal shutdown in one step. When `current_pwm` is already
            // at `fan_max_pwm` we fall through instead of re-emitting it every
            // tick. That suppression is safe because the stale condition that
            // triggers it (dead sensor / stuck I2C / crashed temp thread) means
            // no fresh temps arrive, so the `temps.is_empty()` block below fails
            // closed with its own unconditional `EmergencyShutdown`. If fresh
            // temps DO arrive, the stale-recovery tick further down handles it.
            if self.current_pwm != self.profile.fan_max_pwm {
                tracing::warn!(
                    elapsed_s = self.last_temp_update.elapsed().as_secs(),
                    fan_max = self.profile.fan_max_pwm,
                    "Temperature reading stale (>30s) — fans to profile max, requesting shutdown"
                );
                self.current_pwm = safety_capped_pwm(
                    self.profile.fan_max_pwm,
                    Some(FanSafetyTrigger::StaleTemp),
                    self.profile.fan_max_pwm,
                );
                // F-thermal-4: latch DangerousShutdown like every other
                // EmergencyShutdown emitter so the DangerousShutdown arm's
                // cool-down → RestartInit recovery can actually follow. Without it
                // this stale-transition shutdown leaves the daemon permanently
                // hash-cut while the controller still reports NormalMining.
                return self.emergency_shutdown(ControllerEmergencyCause::SensorVisibility);
            }
        }

        // The first valid board-temperature sample can lag startup because the
        // dispatcher only reads one chain every 5 seconds. Give the runtime a
        // bounded grace window to populate the shared sensor state, but keep
        // fans at safety max while waiting. After the first real sample, or once
        // the grace window expires, missing temperatures remain a hard stop.
        if temps.is_empty() {
            let elapsed = self.last_temp_update.elapsed();
            if self.chain_temps.is_empty()
                && elapsed <= std::time::Duration::from_secs(STARTUP_TEMP_GRACE_S)
            {
                let startup_pwm = safety_capped_pwm(
                    self.profile.fan_max_pwm,
                    Some(FanSafetyTrigger::SensorError),
                    self.profile.fan_max_pwm,
                );
                if self.current_pwm != startup_pwm {
                    tracing::warn!(
                        elapsed_s = elapsed.as_secs(),
                        fan_pwm = startup_pwm,
                        "No board temperatures yet during startup grace — forcing fans to safety max while waiting for the first valid sample"
                    );
                    self.current_pwm = startup_pwm;
                }
                return ThermalAction::SetFanPwm(self.current_pwm);
            }
            tracing::warn!(
                "SAFETY: no temperature readings available — triggering emergency shutdown"
            );
            return self.emergency_shutdown(ControllerEmergencyCause::SensorVisibility);
        }

        // SAFETY (fail-closed on a garbage sensor decode): drop any non-finite
        // (NaN / ±Inf) temperatures before computing the hottest chain. Rust's
        // `f32::max` returns the *non-NaN* argument, so an all-NaN / all-garbage
        // slice fed straight to the fold below would collapse to
        // `f32::NEG_INFINITY` — which reads as colder than every threshold and
        // would idle the FSM into ColdStart + fan_min_pwm. That treats a fully
        // dead sensor set as "safe/cold", contradicting the never-treat-a-bad-
        // sensor-as-safe invariant (and is inconsistent with the NaN-fails-closed
        // share-validation path in dcentrald-api-types). A non-empty sample that
        // is ENTIRELY non-finite is a dead/garbage decode — identical risk to no
        // sample at all — so it takes the SAME hard EmergencyShutdown as the
        // `temps.is_empty()` path above. A partially-finite sample (e.g.
        // `[NaN, 95.0]`) keeps only the real readings, so a hot chain is still
        // seen and still trips; the NaN can never mask a real over-temp.
        let finite_temps: Vec<f32> = temps.iter().copied().filter(|t| t.is_finite()).collect();
        let dropped_non_finite = temps.len() - finite_temps.len();
        if finite_temps.is_empty() {
            tracing::warn!(
                dropped_non_finite,
                "SAFETY: all {} temperature reading(s) were non-finite (NaN/±Inf) — triggering emergency shutdown",
                dropped_non_finite
            );
            return self.emergency_shutdown(ControllerEmergencyCause::SensorVisibility);
        }
        if dropped_non_finite > 0 {
            tracing::warn!(
                dropped_non_finite,
                finite_count = finite_temps.len(),
                "Dropped {} non-finite temperature reading(s); folding hottest chain over {} finite sample(s) only",
                dropped_non_finite,
                finite_temps.len()
            );
        }

        let stale_elapsed = self.last_temp_update.elapsed();
        self.chain_temps = temps.to_vec();

        // Update stale temp tracking
        self.last_temp_update = std::time::Instant::now();

        if stale_elapsed > std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S) {
            tracing::warn!(
                elapsed_s = stale_elapsed.as_secs(),
                "Temperature readings were stale (>30s) - forcing one max-fan recovery tick"
            );
            self.pid.reset();
            self.current_pwm = safety_capped_pwm(
                self.profile.fan_max_pwm,
                Some(FanSafetyTrigger::StaleTemp),
                self.profile.fan_max_pwm,
            );
            // A current dangerous reading still requires a power cut when fans
            // were already at the cap before this stale-recovery tick. Cooling
            // command readiness cannot replace the critical-temperature action.
            // Use the same effective threshold as the FSM, including confirmed
            // immersion offsets; safe recovery samples keep their fan-only tick.
            let (_, _, dangerous) = self.effective_thresholds();
            if finite_temps.iter().any(|temp| *temp >= dangerous) {
                return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
            }
            return ThermalAction::SetFanPwm(self.current_pwm);
        }

        // Get the hottest chain temperature (over the FINITE samples only — any
        // NaN/±Inf was already dropped above, so this can never collapse to
        // NEG_INFINITY for a non-empty sample).
        let max_temp = finite_temps
            .iter()
            .copied()
            .fold(f32::NEG_INFINITY, f32::max);

        // Missing tach and measured stall are distinct. Arm loss detection
        // only after a wired source supplied evidence. Warming samplers and
        // fanless rigs cannot establish that a required reading disappeared.
        let (target, hot, dangerous) = self.effective_thresholds();
        if measured
            && !self.immersion_active
            && self.state != ThermalState::Sleep
            && self.tach_observed
            && !self.tach_available
            && self.current_pwm > 0
            && (hot..dangerous).contains(&max_temp)
        {
            self.hot_missing_tach_ticks = previous_hot_missing.saturating_add(1);
        }
        self.tach_observed |= self.tach_available && !self.immersion_active;
        let fan_tach_state = if self.immersion_active {
            self.fan_tach_safety.reset();
            FanTachSafetyState::Healthy
        } else {
            self.fan_tach_safety
                .observe_minimum(self.tach_available, self.current_pwm, fan_rpm)
        };
        let stalled = matches!(fan_tach_state, FanTachSafetyState::Failed { .. });
        if stalled || self.hot_missing_tach_ticks >= DEFAULT_FAN_BELOW_MINIMUM_FAILURE_TICKS {
            tracing::warn!(
                ?fan_tach_state, hot_missing_tach_ticks = self.hot_missing_tach_ticks,
                pwm = self.current_pwm, max_temp,
                "Fan safety cutoff requested"
            );
            // Report the same post-cut command that FanFailure.as_safety_action
            // issues, including the residential maximum on higher-cap profiles.
            self.current_pwm = dcentrald_common::FanCommand::emergency_cap(self.profile.fan_max_pwm)
                .effective_pwm();
            self.state = ThermalState::DangerousShutdown;
            return ThermalAction::FanFailure;
        }

        // Degraded fan detection: fan spinning but much slower than expected.
        // At PWM > 30 (>24% duty), a healthy fan should spin at >300 RPM.
        // Sub-300 RPM at high PWM indicates bearing failure or obstruction.
        // Skip when the platform cannot provide trustworthy tach evidence.
        // IMMERSION: skip — no chassis fans on an immersion/hydro rig.
        if !self.immersion_active
            && self.tach_available
            && fan_rpm > 0
            && fan_rpm < 300
            && self.current_pwm > 30
        {
            tracing::warn!(
                fan_rpm,
                pwm = self.current_pwm,
                "Fan degraded: only {} RPM at PWM {} — possible bearing failure or obstruction",
                fan_rpm,
                self.current_pwm,
            );
        }

        // Thermal state machine. `effective_thresholds()` folds in the
        // immersion temperature offset when immersion is active (raising the
        // limits, LuxOS/BraiinsOS parity) while HARD-CLAMPING the critical
        // dangerous threshold to the absolute residential ceiling so the
        // hash-cut still fires at 90 °C. On the default air-cooled path the
        // offset is 0 and these are byte-identical to the raw profile values.
        let hysteresis = self.profile.hysteresis_c as f32;

        match self.state {
            ThermalState::ColdStart => {
                if max_temp >= dangerous {
                    return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
                } else if max_temp >= hot {
                    self.state = ThermalState::HotThrottle;
                    let capped =
                        safety_capped_pwm(self.profile.fan_max_pwm, None, self.profile.fan_max_pwm);
                    self.current_pwm = capped;
                    return ThermalAction::ThrottleAndFan {
                        pwm: capped,
                        freq_reduction_pct: 10,
                    };
                } else if max_temp >= target {
                    self.state = ThermalState::NormalMining;
                }

                let pwm = self.profile.fan_min_pwm;
                self.current_pwm = pwm;
                ThermalAction::SetFanPwm(pwm)
            }

            ThermalState::NormalMining => {
                if max_temp >= dangerous {
                    return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
                } else if max_temp >= hot {
                    self.state = ThermalState::HotThrottle;
                    let capped =
                        safety_capped_pwm(self.profile.fan_max_pwm, None, self.profile.fan_max_pwm);
                    self.current_pwm = capped;
                    return ThermalAction::ThrottleAndFan {
                        pwm: capped,
                        freq_reduction_pct: 10,
                    };
                }

                if !pid_due {
                    return ThermalAction::SetFanPwm(self.current_pwm);
                }
                let pid_output = self.pid.update(max_temp);
                let target = safe_pwm_clamp(
                    pid_output as u8,
                    self.profile.fan_min_pwm,
                    self.profile.fan_max_pwm,
                );
                // PID-only slew: walk at most PWM_SLEW_PER_TICK toward the
                // clamped target so a saturated PID cannot jump 0→cap in one
                // tick. Profile/home cap still owns the target; safety paths
                // above skip this limiter and command the cap immediately.
                let pwm = slew_pwm(self.current_pwm, target, PWM_SLEW_PER_TICK);
                self.current_pwm = pwm;
                ThermalAction::SetFanPwm(pwm)
            }

            ThermalState::HotThrottle => {
                if max_temp >= dangerous {
                    return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
                } else if max_temp < hot - hysteresis {
                    self.state = ThermalState::NormalMining;
                }

                let capped =
                    safety_capped_pwm(self.profile.fan_max_pwm, None, self.profile.fan_max_pwm);
                self.current_pwm = capped;
                ThermalAction::ThrottleAndFan {
                    pwm: capped,
                    freq_reduction_pct: 10,
                }
            }

            ThermalState::DangerousShutdown => {
                if max_temp < dangerous - hysteresis {
                    self.state = ThermalState::ColdStart;
                    self.pid.reset();
                    return ThermalAction::RestartInit;
                }
                if max_temp >= dangerous {
                    return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
                }
                ThermalAction::EmergencyShutdown
            }

            ThermalState::Sleep => {
                if max_temp >= dangerous {
                    return self.emergency_shutdown(ControllerEmergencyCause::MeasuredOvertemperature);
                }

                // THERMAL-3: route the sleep-state PWM through `safety_capped_pwm`
                // so the home-mining cap owns it like every other fan write. The
                // requested ~25 (≈20% for PSU cooling) is clamped down to the
                // profile's `fan_max_pwm` when the operator's quiet cap is lower
                // (e.g. the PWM-30 / quieter home profiles), instead of silently
                // exceeding it. This only ever LOWERS the value — a profile with a
                // cap ≥ 25 is unaffected.
                let pwm = safety_capped_pwm(self.profile.fan_max_pwm, None, 25);
                self.current_pwm = pwm;
                ThermalAction::SetFanPwm(pwm)
            }
        }
    }

    /// Enable (or refuse) immersion / hydro cooling mode from an
    /// [`ImmersionConfig`].
    ///
    /// Immersion mode bypasses the air-fan RAMP behavior — immersion / hydro
    /// rigs have no chassis fans, cooling is external. It does NOT remove the
    /// thermal SAFETY net: die/chip temp is still monitored every tick and
    /// stale / sensor-failure / dangerous temp still fail closed by CUTTING
    /// HASH (`EmergencyShutdown`), never by blasting nonexistent fans.
    ///
    /// **SAFETY-CRITICAL: default-OFF, explicit opt-in, refuses on air-cooled.**
    /// The caller passes `platform_looks_air_cooled = true` when the running
    /// platform appears to be a normal air-cooled chassis. On such a platform
    /// the controller REFUSES to activate immersion (keeps fan management)
    /// unless `config.acknowledge_air_cooled_override` is explicitly set —
    /// silently bypassing fans on an air-cooled unit would cook the boards.
    ///
    /// Returns the [`ImmersionDecision`] so the daemon can surface it; the
    /// controller has already applied the matching state (and emitted the
    /// matching `tracing` warning) before returning. Idempotent — calling with
    /// a disabled config turns immersion back off.
    pub fn enable_immersion(
        &mut self,
        config: &ImmersionConfig,
        platform_looks_air_cooled: bool,
    ) -> ImmersionDecision {
        let decision = config.decide(platform_looks_air_cooled);
        self.immersion_active = decision.fans_bypassed();
        // Adopt the temperature-limit offset ONLY when immersion actually
        // activates (fans bypassed); a `Disabled` / `RefusedAirCooled` outcome
        // clears it back to 0 so the raw air-cooled thresholds apply. Then
        // re-align the PID setpoint with the (possibly immersion-shifted)
        // effective target — with the offset 0 this is exactly the base target
        // the constructor already set, so the air-cooled path is unchanged.
        self.immersion_temp_offset_c = if self.immersion_active {
            config.immersion_temp_offset_c
        } else {
            0
        };
        let (effective_target, _, _) = self.effective_thresholds();
        self.pid.setpoint = effective_target;
        match decision {
            ImmersionDecision::Disabled => {
                // No log — this is the default air-cooled path on every unit.
            }
            ImmersionDecision::Activated => {
                tracing::warn!(
                    "IMMERSION MODE ACTIVE — air-fan management is BYPASSED (no chassis fans). \
                     The thermal SAFETY net stays intact: die/chip temp is still monitored and \
                     over-temp / stale-temp still CUT HASH. Ensure the external cooling loop \
                     (pump + dry-cooler / radiator) is running before mining."
                );
            }
            ImmersionDecision::ActivatedAirCooledOverride => {
                tracing::warn!(
                    "IMMERSION MODE ACTIVE on an AIR-COOLED-LOOKING platform via explicit \
                     acknowledge_air_cooled_override. Fan management is BYPASSED. This is \
                     CATASTROPHIC if this unit does NOT actually have an external cooling loop — \
                     the boards will cook with no airflow. The over-temp HASH-CUT safety net is \
                     still active, but it is the LAST line of defense, not the cooling strategy."
                );
            }
            ImmersionDecision::RefusedAirCooled => {
                tracing::warn!(
                    "IMMERSION MODE REQUESTED but REFUSED: this platform looks air-cooled and \
                     `acknowledge_air_cooled_override` was not set. Keeping normal fan management \
                     (fail-closed). Bypassing fans on an air-cooled unit would cook the boards. \
                     Set acknowledge_air_cooled_override=true only if you have an external cooling \
                     loop on this chassis."
                );
            }
        }
        decision
    }

    /// True iff immersion mode is active (fan ramp bypassed). The daemon uses
    /// this to SKIP the HAL fan write entirely on an immersion rig — the
    /// controller never commands fans while this is true.
    pub fn immersion_active(&self) -> bool {
        self.immersion_active
    }

    /// Set whether current hardware fan-tach evidence is available.
    ///
    /// Callers may update this dynamically while a sampler warms up or after
    /// an I/O failure. Losing availability resets the consecutive-zero debounce
    /// because observations separated by an evidence gap are not consecutive.
    pub fn set_tach_available(&mut self, available: bool) {
        if self.tach_available == available {
            return;
        }
        self.tach_available = available;
        if !available {
            self.fan_tach_safety.reset();
            tracing::info!("Thermal: fan tach evidence unavailable");
        } else {
            self.hot_missing_tach_ticks = 0;
            tracing::info!("Thermal: fan tach evidence available");
        }
    }

    /// Get the current thermal state.
    pub fn state(&self) -> ThermalState {
        self.state
    }

    /// Enter sleep mode.
    pub fn enter_sleep(&mut self) {
        self.state = ThermalState::Sleep;
        self.hot_missing_tach_ticks = 0;
        self.pid.reset();
    }

    /// Exit sleep mode.
    pub fn exit_sleep(&mut self) {
        self.state = ThermalState::ColdStart;
        self.pid.reset();
    }

    /// Get the PID controller state for diagnostics.
    pub fn pid_state(&self) -> PidState {
        self.pid.state()
    }

    /// Check if temperature readings are stale (>30s old).
    ///
    /// If readings are stale, fans should be forced to maximum as a safety measure.
    /// Returns true if the last valid temperature reading is older than 30 seconds.
    pub fn is_temp_stale(&self) -> bool {
        self.last_temp_update.elapsed().as_secs() > 30
    }

    /// Get current fan PWM output.
    pub fn current_pwm(&self) -> u8 {
        self.current_pwm
    }

    /// Update PID parameters (hacker mode override).
    pub fn set_pid_params(&mut self, kp: f32, ki: f32, kd: f32) {
        self.pid.kp = clamp_pid_gain(kp);
        self.pid.ki = clamp_pid_gain(ki);
        self.pid.kd = clamp_pid_gain(kd);
    }
}

/// Actions the thermal controller recommends to the daemon.
#[derive(Debug, Clone)]
pub enum ThermalAction {
    /// Set fan PWM to this value.
    SetFanPwm(u8),

    /// Throttle frequency and set fan PWM.
    ThrottleAndFan { pwm: u8, freq_reduction_pct: u8 },

    /// Emergency shutdown: cut hashboard power, then command fans to the
    /// home-capped emergency PWM (never industrial 100% blast).
    EmergencyShutdown,

    /// Fan failure: cut hashboard power, then home-capped emergency fans.
    FanFailure,

    /// Temperature has recovered, restart init sequence.
    RestartInit,
}

impl ThermalAction {
    /// Map this controller action into the pure [`dcentrald_common::SafetyAction`]
    /// policy language (decade backlog P1-6).
    ///
    /// Returns `None` for actions that are not emergency/teardown intents
    /// (`RestartInit`, ordinary fan/throttle commands that do not imply a power cut).
    ///
    /// **Cut-hash-before-noise:** emergency variants always expand to
    /// `CutPower` then `CommandFans` via [`PowerCut::with_emergency_fans`].
    pub fn as_safety_action(self, profile_max_pwm: u8) -> Option<dcentrald_common::SafetyAction> {
        use dcentrald_common::{FanCommand, PowerCut, PowerCutReason, SafetyAction};
        match self {
            Self::EmergencyShutdown => {
                Some(PowerCut::thermal_emergency().with_emergency_fans(profile_max_pwm))
            }
            Self::FanFailure => Some(
                PowerCut {
                    reason: PowerCutReason::FanFailure,
                    cut_hash_before_noise: true,
                }
                .with_emergency_fans(profile_max_pwm),
            ),
            Self::SetFanPwm(pwm) => Some(SafetyAction::FanOnly(FanCommand {
                profile_max_pwm,
                requested_pwm: pwm,
                apply_home_safety_cap: true,
            })),
            Self::ThrottleAndFan { pwm, .. } => Some(SafetyAction::FanOnly(FanCommand {
                profile_max_pwm,
                requested_pwm: pwm,
                apply_home_safety_cap: true,
            })),
            Self::RestartInit => None,
        }
    }

    /// True when adapters must cut hash rails before any fan raise.
    pub const fn requires_power_cut(self) -> bool {
        matches!(self, Self::EmergencyShutdown | Self::FanFailure)
    }
}

/// Reconcile the controller's `ThermalAction` with the Wave-E
/// `ThermalSupervisor`'s per-tick `SupervisorAction`s (RE-005 / Wave-G G1
/// E3b closure).
///
/// **Strongest-safety-wins.** The supervisor can only make the thermal
/// response *more* conservative (cut hash / power off a board / drive fans
/// up to the home cap); it can NEVER weaken the controller's existing
/// dangerous-temp / stale-temp / sensor-failure fail-closed floor. When the
/// supervisor is disabled (the caller passes an empty slice), this returns
/// the controller's action **byte-identical** — the disabled path has zero
/// behavioral delta.
///
/// Load-bearing:
/// - `RequestFansMax` maps to `SetFanPwm(fan_max_pwm)` — **never 255**
///   (quiet-home cap; the `a lab unit` contract). A board crossing panic
///   (`RequestBoardPowerOff`) or an all-board emergency
///   (`RequestEmergencyShutdown`) escalates to `EmergencyShutdown` (cut hash
///   before noise — the controller has no per-board granularity, so the
///   conservative whole-unit shutdown is the correct fail-closed mapping).
/// - `EmitFanFailure` is telemetry-only (a single stalled fan while
///   `min_fans` is still satisfied) — it does NOT escalate; the supervisor
///   raises `RequestEmergencyShutdown { FanPanic }` separately when working
///   fans drop below `min_fans`.
/// - `RequestFansCurve` / `RequestFansMin` / `RequestProfileStep*` /
///   `EmitSensorDropped` / `AttemptBoardRecovery` /
///   `EmitRecoveryBudgetExhausted` / `NoOp` are advisory or telemetry — they
///   never override the controller's decision.
///
/// VNish thresholds are NOT used here; the supervisor is configured from
/// DCENT_OS `[thermal.supervisor]` thresholds (Wave-F
/// `vnish_thresholds_not_used_as_dcentos_thermal_limits` contract).
pub fn reconcile_with_supervisor(
    controller_action: ThermalAction,
    supervisor_actions: &[crate::supervisor::SupervisorAction],
    fan_max_pwm: u8,
) -> ThermalAction {
    use crate::supervisor::SupervisorAction as SA;

    // Disabled supervisor (empty slice) → controller path is byte-identical.
    if supervisor_actions.is_empty() {
        return controller_action;
    }

    // The controller already commands the strongest response.
    if matches!(controller_action, ThermalAction::EmergencyShutdown) {
        return ThermalAction::EmergencyShutdown;
    }

    // Supervisor escalations that demand the strongest controller response.
    // The controller has no per-board power-off granularity, so a board
    // panic conservatively escalates to a whole-unit EmergencyShutdown
    // (cut hash before noise — fail-closed).
    let supervisor_demands_shutdown = supervisor_actions.iter().any(|a| {
        matches!(
            a,
            SA::RequestEmergencyShutdown { .. } | SA::RequestBoardPowerOff { .. }
        )
    });
    if supervisor_demands_shutdown {
        return ThermalAction::EmergencyShutdown;
    }

    // Controller fan-failure stays unless we escalated to shutdown above.
    if matches!(controller_action, ThermalAction::FanFailure) {
        return ThermalAction::FanFailure;
    }

    // Supervisor requests max cooling → cap at fan_max_pwm (NEVER 255). Only
    // override when it is stronger (more cooling) than the controller's
    // current fan command; preserve any frequency throttle the controller
    // already applied.
    let supervisor_wants_max_fans = supervisor_actions
        .iter()
        .any(|a| matches!(a, SA::RequestFansMax { .. }));
    if supervisor_wants_max_fans {
        let target = fan_max_pwm; // load-bearing: home cap, never 255
        return match controller_action {
            ThermalAction::SetFanPwm(pwm) if pwm >= target => ThermalAction::SetFanPwm(pwm),
            ThermalAction::SetFanPwm(_) => ThermalAction::SetFanPwm(target),
            ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            } if pwm >= target => ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            },
            ThermalAction::ThrottleAndFan {
                freq_reduction_pct, ..
            } => ThermalAction::ThrottleAndFan {
                pwm: target,
                freq_reduction_pct,
            },
            // RestartInit / (already-handled Emergency/FanFailure) — defer to
            // the supervisor's cooling request as a bare fan command.
            _ => ThermalAction::SetFanPwm(target),
        };
    }

    // All remaining supervisor actions are advisory / telemetry; they never
    // weaken the controller's decision.
    controller_action
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Property tests: the load-bearing home-mining fan-PWM cap ────────────
    // Rule ( + feedback): in the home profile NO
    // code path — PID, ramp, safety override, stale-temp, fan-stall — may command
    // fan PWM above the profile cap (30). Fan blasting is the exact failure the
    // 2026-05 incidents came from. Example-based coverage lives in
    // `tests/safety_pwm_cap.rs`; these properties drive the controller with
    // ARBITRARY sensor streams (including NaN / ±inf / extreme temps, empty reads,
    // and zero RPM) so an override branch that emits an uncapped value cannot hide
    // behind an unexercised transition sequence.
    use proptest::prelude::*;

    proptest! {
        // The canonical guard clamps any request to the profile cap.
        #[test]
        fn safety_capped_pwm_never_exceeds_cap(cap in 0u8..=100, requested in any::<u8>()) {
            let out = safety_capped_pwm(cap, None, requested);
            prop_assert!(out <= cap, "safety_capped_pwm({cap}, None, {requested}) = {out} > cap");
        }

        // tick() over an arbitrary sensor stream never commands PWM above the home
        // cap on any fan-carrying action, and never panics on degenerate input.
        #[test]
        fn home_tick_never_commands_pwm_above_cap(
            steps in proptest::collection::vec(
                (proptest::collection::vec(any::<f32>(), 0usize..6), any::<u32>()),
                1usize..40,
            ),
        ) {
            let profile = ThermalProfile::home_quiet();
            let cap = profile.fan_max_pwm; // 30
            let mut controller = ThermalController::new(profile);
            for (temps, rpm) in steps {
                match controller.tick(&temps, rpm) {
                    ThermalAction::SetFanPwm(pwm) => {
                        prop_assert!(pwm <= cap, "SetFanPwm({pwm}) exceeds home cap {cap}");
                    }
                    ThermalAction::ThrottleAndFan { pwm, .. } => {
                        prop_assert!(pwm <= cap, "ThrottleAndFan pwm {pwm} exceeds home cap {cap}");
                    }
                    // EmergencyShutdown / FanFailure / RestartInit carry no PWM value;
                    // "fans to max" resolves to the profile cap at the HAL layer.
                    _ => {}
                }
            }
        }
    }

    fn test_profile() -> ThermalProfile {
        ThermalProfile {
            target_temp_c: 60,
            hot_temp_c: 70,
            dangerous_temp_c: 80,
            fan_min_pwm: 10,
            fan_max_pwm: 30,
            ramp_delay_s: 300,
            hysteresis_c: 3,
        }
    }

    #[test]
    fn safety_sample_between_pid_updates_still_cuts_on_danger() {
        let mut controller = ThermalController::new(test_profile());
        controller.tick(&[62.0], 2000);
        let before = controller.pid_state();
        assert!(matches!(controller.tick_with_pid_update(&[66.0], 2000, false), ThermalAction::SetFanPwm(_)));
        assert_eq!(controller.pid_state().integral, before.integral);
        assert!(matches!(controller.tick_with_pid_update(&[85.0], 2000, false), ThermalAction::EmergencyShutdown));

        let mut stalled = ThermalController::new(test_profile());
        stalled.tick(&[62.0], 1800);
        let before = stalled.pid_state();
        for _ in 0..2 {
            assert!(matches!(
                stalled.tick_with_pid_update(&[66.0], 0, false),
                ThermalAction::SetFanPwm(_)
            ));
            assert_eq!(stalled.pid_state().integral, before.integral);
            assert_eq!(stalled.pid_state().prev_error, before.prev_error);
        }
        assert!(matches!(
            stalled.tick_with_pid_update(&[66.0], 0, false),
            ThermalAction::FanFailure
        ));
    }

    /// T4 (competitor-diff 2026-11-01): the constructor's fan-floor
    /// normalization IS the `min(profile_floor, platform_cap)` contract.
    /// The new default floor (51, RE-005) can never command past the
    /// mandatory am2 home-unit quiet cap (30): `ThermalController::new`
    /// lowers the floor to the cap, so the live loop floors at 30.
    #[test]
    fn t4_controller_normalizes_the_default_floor_to_the_cap() {
        let controller = ThermalController::new(ThermalProfile::default());
        assert_eq!(controller.profile.fan_min_pwm, 30);
        assert_eq!(controller.profile.fan_max_pwm, 30);
        assert!(
            controller.profile.fan_min_pwm <= controller.profile.fan_max_pwm,
            "the constructor must always leave floor <= cap"
        );
        // An industrial cap above the floor leaves the floor untouched.
        let industrial = ThermalController::new(ThermalProfile {
            fan_max_pwm: 80,
            ..ThermalProfile::default()
        });
        assert_eq!(industrial.profile.fan_min_pwm, 51);
        assert_eq!(industrial.profile.fan_max_pwm, 80);
    }

    // Deterministic age injection exercises recovery ordering without sleeping.
    #[test]
    fn stale_recovery_at_cap_cannot_mask_fresh_dangerous_temperature() {
        let mut controller = ThermalController::new(test_profile());
        assert!(matches!(
            controller.tick(&[72.0], 1200),
            ThermalAction::ThrottleAndFan { pwm: 30, .. }
        ));
        assert_eq!(controller.state(), ThermalState::HotThrottle);
        controller.last_temp_update = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S + 1))
            .expect("fixture clock must support a 31-second sample age");

        let action = controller.tick(&[95.0], 1200);
        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "fresh dangerous reading must retain power-cut priority on stale recovery: {action:?}"
        );
        assert!(action.requires_power_cut());
        assert_eq!(controller.state(), ThermalState::DangerousShutdown);
        assert_eq!(controller.current_pwm(), 30);
    }

    #[test]
    fn stale_recovery_danger_boundary_keeps_exact_configured_fan_cap() {
        // 80 is an explicitly selected higher-cap profile fixture, not a change
        // to the residential default. The quiet25 ceiling must not round to30.
        for cap in [25, 30, 80] {
            let mut profile = test_profile();
            profile.fan_max_pwm = cap;
            let mut controller = ThermalController::new(profile);
            assert!(matches!(
                controller.tick(&[72.0], 1200),
                ThermalAction::ThrottleAndFan { pwm, .. } if pwm == cap
            ));
            controller.last_temp_update = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S + 1))
                .expect("fixture clock must support a 31-second sample age");

            let action = controller.tick(&[80.0], 1200);
            assert!(matches!(action, ThermalAction::EmergencyShutdown));
            assert!(action.requires_power_cut());
            assert_eq!(controller.state(), ThermalState::DangerousShutdown);
            assert_eq!(controller.current_pwm(), cap);
        }
    }

    #[test]
    fn stale_recovery_cool_sample_preserves_fan_only_recovery() {
        let mut controller = ThermalController::new(test_profile());
        let _ = controller.tick(&[72.0], 1200);
        controller.last_temp_update = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S + 1))
            .expect("fixture clock must support a 31-second sample age");

        let action = controller.tick(&[66.0], 1200);
        assert!(matches!(action, ThermalAction::SetFanPwm(30)));
        assert!(!action.requires_power_cut());
        assert_eq!(controller.state(), ThermalState::HotThrottle);
        assert_eq!(controller.current_pwm(), 30);
        // The following ordinary tick retains the pre-existing hysteresis path.
        assert!(matches!(
            controller.tick(&[66.0], 1200),
            ThermalAction::ThrottleAndFan { pwm: 30, .. }
        ));
        assert_eq!(controller.state(), ThermalState::NormalMining);
    }

    #[test]
    fn stale_recovery_uses_effective_immersion_danger_threshold() {
        // Explicitly confirmed fanless cooling is a pure policy fixture. The
        // current effective danger threshold is88, not the raw profile's80.
        let mut profile = test_profile();
        profile.fan_min_pwm = 0;
        profile.fan_max_pwm = 0;
        let mut controller = ThermalController::new(profile);
        assert_eq!(
            controller.enable_immersion(&immersion_on_with_offset(8), NOT_AIR_COOLED),
            ImmersionDecision::Activated
        );
        assert_eq!(controller.effective_thresholds(), (68.0, 78.0, 88.0));
        assert!(matches!(
            controller.tick(&[85.0], 0),
            ThermalAction::ThrottleAndFan { pwm: 0, .. }
        ));
        controller.last_temp_update = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S + 1))
            .expect("fixture clock must support a 31-second sample age");
        assert!(matches!(controller.tick(&[85.0], 0), ThermalAction::SetFanPwm(0)));
        assert_eq!(controller.state(), ThermalState::HotThrottle);

        controller.last_temp_update = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(TEMP_STALE_TIMEOUT_S + 1))
            .expect("fixture clock must support a 31-second sample age");
        let action = controller.tick(&[88.0], 0);
        assert!(matches!(action, ThermalAction::EmergencyShutdown));
        assert!(action.requires_power_cut());
        assert_eq!(controller.state(), ThermalState::DangerousShutdown);
        assert_eq!(controller.current_pwm(), 0);
    }

    #[test]
    fn startup_missing_temps_force_max_fan_instead_of_shutdown() {
        let mut controller = ThermalController::new(test_profile());

        let action = controller.tick(&[], 1200);

        assert!(matches!(action, ThermalAction::SetFanPwm(30)));
        assert_eq!(controller.current_pwm(), 30);
        assert!(matches!(controller.state(), ThermalState::ColdStart));
    }

    #[test]
    fn dynamic_tach_evidence_loss_resets_zero_debounce_and_can_recover() {
        let mut controller = ThermalController::new(test_profile());
        controller.fan_tach_safety.consecutive_below_minimum = 2;

        controller.set_tach_available(false);
        assert!(!controller.tach_available);
        assert_eq!(controller.fan_tach_safety.consecutive_below_minimum, 0);

        // An idempotent unavailable update must not manufacture state.
        controller.set_tach_available(false);
        assert_eq!(controller.fan_tach_safety.consecutive_below_minimum, 0);

        controller.set_tach_available(true);
        assert!(controller.tach_available);
        assert_eq!(controller.fan_tach_safety.consecutive_below_minimum, 0);

        controller.tick(&[65.0], 1600);
        controller.set_tach_available(false);
        for _ in 0..4 {
            assert!(!controller.tick_with_unmeasured_fallback(&[74.0], 0, false).requires_power_cut());
        }
        assert_eq!(controller.hot_missing_tach_ticks, 0);
    }

    #[test]
    fn fan_tach_safety_requires_complete_channel_evidence() {
        let mut safety = FanTachSafety::default();
        assert_eq!(
            safety.observe_channels(true, 30, 4, &[1200, 1300, 1400]),
            FanTachSafetyState::EvidenceUnavailable {
                expected_channels: 4,
                observed_channels: 3,
            }
        );
        assert_eq!(
            safety.observe_channels(false, 30, 4, &[1200, 1300, 1400, 1500]),
            FanTachSafetyState::EvidenceUnavailable {
                expected_channels: 4,
                observed_channels: 0,
            }
        );
    }

    #[test]
    fn required_airflow_refuses_zero_pwm_even_when_zero_rpm_is_consistent() {
        let mut safety = FanTachSafety::default();
        assert_eq!(
            safety.observe_required_airflow(true, 0, 4, &[0, 0, 0, 0]),
            FanTachSafetyState::AirflowNotCommanded
        );
    }

    #[test]
    fn required_airflow_preserves_evidence_failure_precedence_over_zero_pwm() {
        let mut safety = FanTachSafety::default();
        assert_eq!(
            safety.observe_required_airflow(false, 0, 4, &[]),
            FanTachSafetyState::EvidenceUnavailable {
                expected_channels: 4,
                observed_channels: 0,
            }
        );
    }

    #[test]
    fn fan_tach_safety_fails_on_third_complete_zero_snapshot() {
        let mut safety = FanTachSafety::default();
        let stalled = [1200, 1300, 0, 1500];
        assert_eq!(
            safety.observe_channels(true, 30, 4, &stalled),
            FanTachSafetyState::Debouncing {
                consecutive_below_minimum: 1,
                failure_ticks: 3,
                minimum_credible_rpm: 1,
            }
        );
        assert_eq!(
            safety.observe_channels(true, 30, 4, &stalled),
            FanTachSafetyState::Debouncing {
                consecutive_below_minimum: 2,
                failure_ticks: 3,
                minimum_credible_rpm: 1,
            }
        );
        assert_eq!(
            safety.observe_channels(true, 30, 4, &stalled),
            FanTachSafetyState::Failed {
                consecutive_below_minimum: 3,
                failure_ticks: 3,
                minimum_credible_rpm: 1,
            }
        );
    }

    #[test]
    fn fan_tach_safety_rejects_implausibly_low_positive_motion() {
        let mut safety = FanTachSafety::with_minimum_credible_rpm(3, 300);
        assert_eq!(
            safety.observe_channels(true, 30, 4, &[1200, 30, 1100, 1300]),
            FanTachSafetyState::Debouncing {
                consecutive_below_minimum: 1,
                failure_ticks: 3,
                minimum_credible_rpm: 300,
            }
        );
        assert_eq!(
            safety.observe_channels(true, 30, 4, &[1200, 300, 1100, 1300]),
            FanTachSafetyState::Healthy,
            "the configured credible floor is inclusive"
        );
    }

    #[test]
    fn fan_tach_safety_positive_motion_resets_debounce() {
        let mut safety = FanTachSafety::default();
        assert!(matches!(
            safety.observe_minimum(true, 30, 0),
            FanTachSafetyState::Debouncing { .. }
        ));
        assert_eq!(
            safety.observe_minimum(true, 30, 900),
            FanTachSafetyState::Healthy
        );
        assert_eq!(
            safety.observe_minimum(true, 0, 0),
            FanTachSafetyState::Healthy,
            "zero RPM while fans are intentionally off is not a failure"
        );
        assert_eq!(safety.consecutive_below_minimum, 0);
    }

    // -- THERMAL-3: sleep-state PWM is owned by the safety cap, not a raw 25 --
    #[test]
    fn sleep_state_pwm_is_clamped_to_profile_cap() {
        // A quiet home profile caps fans below the historical hardcoded 25.
        // Sleep must respect that cap, not silently exceed it.
        let mut profile = test_profile();
        profile.fan_max_pwm = 20; // quieter-than-25 home cap
        let mut controller = ThermalController::new(profile);
        controller.enter_sleep();
        // Valid temp + healthy RPM so we reach the Sleep match arm (empty temps
        // / 0 RPM would trip the earlier startup-grace / fan-failure guards).
        let action = controller.tick(&[40.0], 1000);
        match action {
            ThermalAction::SetFanPwm(pwm) => {
                assert!(
                    pwm <= 20,
                    "sleep PWM {pwm} must not exceed the profile cap (20)"
                );
                assert_eq!(
                    controller.current_pwm(),
                    pwm,
                    "current_pwm must track the clamped sleep PWM"
                );
            }
            other => panic!("sleep tick should SetFanPwm, got {other:?}"),
        }
    }

    #[test]
    fn sleep_state_dangerous_temp_still_cuts_hash() {
        let profile = test_profile();
        let mut controller = ThermalController::new(profile);
        controller.enter_sleep();

        let action = controller.tick(&[85.0], 1000);

        assert!(matches!(action, ThermalAction::EmergencyShutdown));
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    #[test]
    fn sleep_state_cool_temp_keeps_pwm_no_regression() {
        let mut profile = test_profile();
        profile.fan_max_pwm = 64;
        let mut controller = ThermalController::new(profile);
        controller.enter_sleep();

        let action = controller.tick(&[40.0], 1000);

        assert!(matches!(action, ThermalAction::SetFanPwm(25)));
        assert_eq!(controller.current_pwm(), 25);
        assert!(matches!(controller.state(), ThermalState::Sleep));
    }

    #[test]
    fn emergency_actions_map_to_safety_action_cut_then_fan() {
        use dcentrald_common::{
            power_precedes_fan_raise, PowerCutReason, SafetyStep, HOME_FAN_PWM_SAFETY_MAX,
        };

        let action = ThermalAction::EmergencyShutdown
            .as_safety_action(100)
            .expect("emergency maps");
        let steps = action.steps();
        assert!(power_precedes_fan_raise(&steps));
        assert!(matches!(
            steps[0],
            SafetyStep::CutPower(c) if c.reason == PowerCutReason::ThermalEmergency
        ));
        if let SafetyStep::CommandFans(fan) = steps[1] {
            assert_eq!(fan.effective_pwm(), HOME_FAN_PWM_SAFETY_MAX);
            assert!(fan.effective_pwm() < 100);
        } else {
            panic!("expected fan step");
        }

        let fan_fail = ThermalAction::FanFailure
            .as_safety_action(30)
            .expect("fan failure maps");
        let steps = fan_fail.steps();
        assert!(matches!(
            steps[0],
            SafetyStep::CutPower(c) if c.reason == PowerCutReason::FanFailure
        ));
        assert!(ThermalAction::EmergencyShutdown.requires_power_cut());
        assert!(!ThermalAction::SetFanPwm(10).requires_power_cut());
        assert!(ThermalAction::RestartInit.as_safety_action(30).is_none());
    }

    #[test]
    fn set_fan_pwm_maps_to_fan_only_with_home_cap() {
        use dcentrald_common::{SafetyAction, HOME_FAN_PWM_SAFETY_MAX};
        let action = ThermalAction::SetFanPwm(100)
            .as_safety_action(100)
            .expect("fan maps");
        match action {
            SafetyAction::FanOnly(fan) => {
                assert_eq!(fan.effective_pwm(), HOME_FAN_PWM_SAFETY_MAX);
            }
            other => panic!("expected FanOnly, got {other:?}"),
        }
    }

    #[test]
    fn safety_capped_pwm_intersects_common_fan_command_home_cap() {
        // P1-6: home profile must never exceed dcentrald_common::HOME_FAN_PWM_SAFETY_MAX
        // even when the request is 100/127 and a safety trigger is active.
        use dcentrald_api_types::thermal_model::FanSafetyTrigger::EmergencyShutdown;
        let home_cap = dcentrald_common::HOME_FAN_PWM_SAFETY_MAX;
        assert_eq!(
            safety_capped_pwm(30, Some(EmergencyShutdown), 100),
            home_cap
        );
        assert_eq!(safety_capped_pwm(30, None, 100), home_cap);
        assert!(safety_capped_pwm(25, Some(EmergencyShutdown), 100) <= 25);
        // Industrial opt-out still respects profile_max (may exceed home 30)
        let industrial = safety_capped_pwm(100, None, 80);
        assert!(industrial <= 100);
        assert_eq!(industrial, 80.min(100));
    }

    #[test]
    fn safety_capped_pwm_never_exceeds_cap_or_the_home_ceiling() {
        use dcentrald_api_types::thermal_model::FanSafetyTrigger::{
            DaemonCrash, EmergencyShutdown, FanFailure, SensorError, StaleTemp,
        };
        // Load-bearing home-mining rule (rust-firmware.md): NO safety path (sensor
        // error, fan failure, emergency shutdown, daemon crash, stale temp) and NO
        // requested value may ever drive fan PWM above the configured profile cap —
        // and for ANY Home profile (cap <= 30) it may never exceed PWM 30. Property
        // test: exhaustive over every profile cap 0..=127, every trigger plus the
        // None (normal-request) path, and a dense set of requested values including
        // out-of-range 200/255. Pins `safety_capped_pwm` against a future edit that
        // drops the final `.min(profile_max_pwm)` or rounds up to a FanMode ceiling.
        let triggers = [
            None,
            Some(SensorError),
            Some(FanFailure),
            Some(EmergencyShutdown),
            Some(DaemonCrash),
            Some(StaleTemp),
        ];
        for cap in 0u8..=127 {
            for trig in triggers {
                for &requested in &[0u8, 1, 10, 25, 30, 31, 64, 100, 127, 200, 255] {
                    let out = safety_capped_pwm(cap, trig, requested);
                    assert!(
                        out <= cap,
                        "cap={cap} trig={trig:?} req={requested} -> {out} exceeds the configured cap"
                    );
                    if cap <= 30 {
                        assert!(
                            out <= 30,
                            "HOME cap={cap} trig={trig:?} req={requested} -> {out} exceeds the PWM 30 home ceiling"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn safe_pwm_clamp_orders_inverted_bounds_without_panic() {
        for min in 0u8..=u8::MAX {
            for max in 0u8..=u8::MAX {
                for requested in [0, 1, 10, 20, 30, 40, 64, 100, 127, 200, 255] {
                    let out = safe_pwm_clamp(requested, min, max);
                    assert!(
                        out >= min.min(max) && out <= min.max(max),
                        "req={requested} min={min} max={max} -> {out} outside ordered bounds"
                    );
                }
            }
        }
    }

    #[test]
    fn normal_mining_pwm_clamp_survives_corrupted_inverted_profile_bounds() {
        let mut controller = ThermalController::new(test_profile());

        let first = controller.tick(&[65.0], 1200);
        assert!(
            matches!(first, ThermalAction::SetFanPwm(_)),
            "first tick should enter NormalMining below hot threshold, got {first:?}"
        );
        assert!(matches!(controller.state(), ThermalState::NormalMining));

        // Simulate a future constructor bypass or in-memory corruption after
        // `new()` normalization. The point-of-use clamp must not panic.
        controller.profile.fan_min_pwm = 40;
        controller.profile.fan_max_pwm = 20;

        let low = 20u8;
        let high = 40u8;
        let mut prev = controller.current_pwm();
        let mut entered_band = false;
        for _ in 0..20 {
            let action = controller.tick(&[65.0], 1205);
            let ThermalAction::SetFanPwm(pwm) = action else {
                panic!(
                    "corrupted NormalMining profile should still set a bounded PWM, got {action:?}"
                );
            };
            assert!(
                pwm <= high,
                "inverted profile bounds must never command above the ordered max, got {pwm}"
            );
            assert!(
                pwm.abs_diff(prev) <= PWM_SLEW_PER_TICK,
                "slew {prev} -> {pwm} exceeded {PWM_SLEW_PER_TICK}"
            );
            if (low..=high).contains(&pwm) {
                entered_band = true;
            }
            prev = pwm;
        }
        assert!(
            entered_band,
            "after enough PID slew ticks PWM must enter the ordered inverted bounds"
        );
    }

    #[test]
    fn thermal_profile_ladder_is_forced_monotonic_and_fail_safe() {
        // A valid ladder passes through unchanged.
        let good = ThermalProfile {
            target_temp_c: 55,
            hot_temp_c: 65,
            dangerous_temp_c: 75,
            ..Default::default()
        };
        let c = ThermalController::new(good);
        assert_eq!(
            (
                c.profile.target_temp_c,
                c.profile.hot_temp_c,
                c.profile.dangerous_temp_c
            ),
            (55, 65, 75),
            "a valid monotonic profile must not be altered"
        );

        // dangerous set absurdly high -> clamped to the 90C residential ceiling, so
        // the emergency cutoff can NEVER be configured away.
        let sky_high = ThermalProfile {
            target_temp_c: 55,
            hot_temp_c: 65,
            dangerous_temp_c: 200,
            ..Default::default()
        };
        let c = ThermalController::new(sky_high);
        assert!(
            c.profile.dangerous_temp_c <= 90,
            "dangerous_temp_c must be clamped to the residential ceiling, got {}",
            c.profile.dangerous_temp_c
        );

        // Fully inverted ladder (target >= hot >= dangerous) -> forced strictly
        // monotonic with every threshold under the (clamped) dangerous one, and the
        // PID setpoint tracking the CORRECTED target (not the bad 95).
        let inverted = ThermalProfile {
            target_temp_c: 95,
            hot_temp_c: 95,
            dangerous_temp_c: 60,
            ..Default::default()
        };
        let c = ThermalController::new(inverted);
        assert!(c.profile.dangerous_temp_c <= 90);
        assert!(
            c.profile.hot_temp_c < c.profile.dangerous_temp_c,
            "hot ({}) must be < dangerous ({})",
            c.profile.hot_temp_c,
            c.profile.dangerous_temp_c
        );
        assert!(
            c.profile.target_temp_c < c.profile.hot_temp_c,
            "target ({}) must be < hot ({})",
            c.profile.target_temp_c,
            c.profile.hot_temp_c
        );
        assert!(
            (c.pid.setpoint - c.profile.target_temp_c as f32).abs() < 0.5,
            "PID setpoint {} must track the corrected target {}",
            c.pid.setpoint,
            c.profile.target_temp_c
        );
    }

    #[test]
    fn pid_update_output_is_always_bounded_finite_and_fails_safe_on_bad_temps() {
        // Property: PidController::update must ALWAYS return a finite PWM in
        // [0, FAN_PWM_MAX] for any (temperature, setpoint), and a non-finite temp
        // (dead-sensor NaN / ±inf) must fail SAFE to FAN_PWM_MAX — never NaN, which
        // saturating-casts to 0 PWM downstream (fans OFF on a dead sensor). Sweeps a
        // wide finite temp grid + finite extremes, repeated to build the integrator
        // (anti-windup must keep it bounded), across several setpoints, plus the
        // three non-finite inputs.
        for &sp in &[0.0f32, 45.0, 60.0, 75.0, 1e6, -1e6] {
            let mut pid = PidController::new(sp);
            for &bad in &[f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
                let out = pid.update(bad);
                assert!(
                    out.is_finite(),
                    "sp {sp}: non-finite temp produced non-finite PWM"
                );
                assert_eq!(
                    out, FAN_PWM_MAX as f32,
                    "sp {sp}: non-finite temp must fail safe to max PWM"
                );
            }
            pid.reset();
            for _pass in 0..3 {
                let mut t = -200.0f32;
                while t <= 200.0 {
                    let out = pid.update(t);
                    assert!(out.is_finite(), "sp {sp} temp {t}: non-finite PWM");
                    assert!(
                        (0.0..=FAN_PWM_MAX as f32).contains(&out),
                        "sp {sp} temp {t} -> PWM {out} outside [0,{FAN_PWM_MAX}]"
                    );
                    t += 0.5;
                }
                for &t in &[f32::MIN, f32::MAX, 1e30f32, -1e30] {
                    let out = pid.update(t);
                    assert!(
                        out.is_finite() && (0.0..=FAN_PWM_MAX as f32).contains(&out),
                        "sp {sp} extreme temp {t} -> PWM {out}"
                    );
                }
            }
        }
    }

    #[test]
    fn set_pid_params_clamps_non_finite_and_extreme_gains() {
        let mut controller = ThermalController::new(test_profile());

        controller.set_pid_params(f32::NAN, f32::INFINITY, -1.0);
        let state = controller.pid_state();
        assert_eq!(state.kp, PID_GAIN_MIN);
        assert_eq!(state.ki, PID_GAIN_MIN);
        assert_eq!(state.kd, PID_GAIN_MIN);

        controller.set_pid_params(PID_GAIN_MAX * 2.0, 1.25, PID_GAIN_MAX);
        let state = controller.pid_state();
        assert_eq!(state.kp, PID_GAIN_MAX);
        assert_eq!(state.ki, 1.25);
        assert_eq!(state.kd, PID_GAIN_MAX);
    }

    #[test]
    fn pid_output_stays_bounded_with_maximum_custom_gains() {
        let mut controller = ThermalController::new(test_profile());
        controller.set_pid_params(PID_GAIN_MAX, PID_GAIN_MAX, PID_GAIN_MAX);

        for &temp in &[
            f32::MAX,
            f32::MAX / 2.0,
            -f32::MAX,
            -f32::MAX / 2.0,
            1.0e30,
            -1.0e30,
        ] {
            let out = controller.pid.update(temp);
            assert!(
                out.is_finite() && (0.0..=FAN_PWM_MAX as f32).contains(&out),
                "temp {temp} produced unbounded PID output {out}"
            );
        }
    }

    #[test]
    fn sleep_state_pwm_is_25_when_cap_allows() {
        // When the profile cap is >= 25 the sleep PWM stays at the ~20%-for-PSU
        // value (25), unchanged from the historical behavior.
        let mut profile = test_profile();
        profile.fan_max_pwm = 64; // Balanced — comfortably above 25
        let mut controller = ThermalController::new(profile);
        controller.enter_sleep();
        let action = controller.tick(&[40.0], 1000);
        assert!(matches!(action, ThermalAction::SetFanPwm(25)));
        assert_eq!(controller.current_pwm(), 25);
    }

    // -- Wave G G1: reconcile_with_supervisor (E3b closure) --

    use crate::supervisor::{SupervisorAction, ThermalReason};

    // 1. Disabled supervisor (empty actions) → controller action byte-identical.
    #[test]
    fn disabled_supervisor_returns_controller_action_byte_identical() {
        let a = reconcile_with_supervisor(ThermalAction::SetFanPwm(15), &[], 30);
        assert!(matches!(a, ThermalAction::SetFanPwm(15)));
        let b = reconcile_with_supervisor(
            ThermalAction::ThrottleAndFan {
                pwm: 22,
                freq_reduction_pct: 10,
            },
            &[],
            30,
        );
        assert!(matches!(
            b,
            ThermalAction::ThrottleAndFan {
                pwm: 22,
                freq_reduction_pct: 10
            }
        ));
    }

    // 2. Supervisor emergency overrides a benign controller fan command.
    #[test]
    fn supervisor_emergency_overrides_controller_fan_request() {
        let a = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(12),
            &[SupervisorAction::RequestEmergencyShutdown {
                reason: ThermalReason::ChipPanic,
            }],
            30,
        );
        assert!(matches!(a, ThermalAction::EmergencyShutdown));
    }

    // 3. Supervisor board power-off escalates to whole-unit shutdown (fail-closed).
    #[test]
    fn supervisor_board_power_off_escalates_to_shutdown() {
        let a = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(20),
            &[SupervisorAction::RequestBoardPowerOff {
                chain_id: 1,
                reason: ThermalReason::BoardPanic,
                recoverable: true,
            }],
            30,
        );
        assert!(matches!(a, ThermalAction::EmergencyShutdown));
    }

    // 4. LOAD-BEARING: RequestFansMax maps to fan_max_pwm, NEVER 255.
    #[test]
    fn request_fans_max_maps_to_fan_max_pwm_not_255() {
        let a = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(12),
            &[SupervisorAction::RequestFansMax {
                reason: ThermalReason::BoardHot,
            }],
            30,
        );
        assert!(matches!(a, ThermalAction::SetFanPwm(30)));
        // Even if a hypothetical caller passed a higher cap, the helper uses
        // exactly the supplied fan_max_pwm — it never invents 255.
        let b = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(8),
            &[SupervisorAction::RequestFansMax {
                reason: ThermalReason::ChipHot,
            }],
            45,
        );
        assert!(matches!(b, ThermalAction::SetFanPwm(45)));
    }

    // 5. RequestFansMax preserves a stronger controller fan command (no weakening).
    #[test]
    fn request_fans_max_does_not_weaken_stronger_controller_fan() {
        // Controller already commands a higher PWM than the cap (e.g. a
        // hacker-mode override) — the supervisor must not lower it.
        let a = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(60),
            &[SupervisorAction::RequestFansMax {
                reason: ThermalReason::BoardHot,
            }],
            30,
        );
        assert!(matches!(a, ThermalAction::SetFanPwm(60)));
    }

    // 6. RequestFansMax preserves an existing controller frequency throttle.
    #[test]
    fn request_fans_max_preserves_controller_throttle() {
        let a = reconcile_with_supervisor(
            ThermalAction::ThrottleAndFan {
                pwm: 10,
                freq_reduction_pct: 25,
            },
            &[SupervisorAction::RequestFansMax {
                reason: ThermalReason::ChipHot,
            }],
            30,
        );
        match a {
            ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            } => {
                assert_eq!(pwm, 30, "fan raised to cap");
                assert_eq!(freq_reduction_pct, 25, "throttle preserved");
            }
            other => panic!("expected ThrottleAndFan, got {:?}", other),
        }
    }

    // 7. Advisory/telemetry actions never weaken the controller's decision.
    #[test]
    fn advisory_actions_do_not_override_controller() {
        for action in [
            SupervisorAction::RequestFansCurve,
            SupervisorAction::RequestFansMin,
            SupervisorAction::RequestProfileStepUp,
            SupervisorAction::RequestProfileStepDown {
                reason: ThermalReason::BoardHot,
            },
            SupervisorAction::EmitFanFailure { fan_index: 1 },
            SupervisorAction::EmitSensorDropped {
                chain_id: 0,
                sensor_index: 2,
            },
            SupervisorAction::AttemptBoardRecovery {
                chain_id: 0,
                attempt: 1,
            },
            SupervisorAction::EmitRecoveryBudgetExhausted { chain_id: 0 },
            SupervisorAction::NoOp,
        ] {
            let a = reconcile_with_supervisor(ThermalAction::SetFanPwm(14), &[action.clone()], 30);
            assert!(
                matches!(a, ThermalAction::SetFanPwm(14)),
                "advisory action {:?} must not override controller",
                action
            );
        }
    }

    // 8. EmitFanFailure (single stalled fan, min_fans still met) does NOT
    //    escalate to ThermalAction::FanFailure — only RequestEmergencyShutdown
    //    { FanPanic } does.
    #[test]
    fn emit_fan_failure_is_telemetry_only() {
        let a = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(18),
            &[SupervisorAction::EmitFanFailure { fan_index: 0 }],
            30,
        );
        assert!(matches!(a, ThermalAction::SetFanPwm(18)));
        // But a true fan panic escalates.
        let b = reconcile_with_supervisor(
            ThermalAction::SetFanPwm(18),
            &[SupervisorAction::RequestEmergencyShutdown {
                reason: ThermalReason::FanPanic,
            }],
            30,
        );
        assert!(matches!(b, ThermalAction::EmergencyShutdown));
    }

    // 9. Controller emergency-shutdown is never weakened by the supervisor.
    #[test]
    fn controller_emergency_is_never_weakened() {
        let a = reconcile_with_supervisor(
            ThermalAction::EmergencyShutdown,
            &[SupervisorAction::RequestFansMin],
            30,
        );
        assert!(matches!(a, ThermalAction::EmergencyShutdown));
    }

    #[test]
    fn missing_temps_after_first_valid_sample_trigger_shutdown() {
        let mut controller = ThermalController::new(test_profile());

        let _ = controller.tick(&[55.0], 1200);
        let action = controller.tick(&[], 1200);

        assert!(matches!(action, ThermalAction::EmergencyShutdown));
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    #[test]
    fn hot_throttle_respects_profile_fan_cap() {
        let mut controller = ThermalController::new(test_profile());

        let action = controller.tick(&[72.0], 1200);

        assert!(matches!(
            action,
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));
        assert_eq!(controller.current_pwm(), 30);
        assert!(matches!(controller.state(), ThermalState::HotThrottle));
    }

    // -- Immersion / hydro cooling mode (W8 parity gap closure) --
    //
    // Three load-bearing guarantees:
    //   1. immersion-OFF  → byte-identical fan behavior (default; no delta).
    //   2. immersion-ON   → still cuts hash on dangerous/stale temp (never hot).
    //   3. immersion-ON   → never commands fans (PWM stays 0).

    use crate::immersion::{ImmersionConfig, ImmersionDecision};

    /// A genuine immersion / hydro rig: not air-cooled.
    const NOT_AIR_COOLED: bool = false;
    /// An air-cooled-looking chassis (the dangerous case to refuse).
    const AIR_COOLED: bool = true;

    fn immersion_on() -> ImmersionConfig {
        ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: 0,
        }
    }

    /// A genuine immersion rig with a temperature-limit offset (LuxOS/Braiins
    /// immersion parity: raise the limits by `offset` °C).
    fn immersion_on_with_offset(offset: u8) -> ImmersionConfig {
        ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: false,
            immersion_temp_offset_c: offset,
        }
    }

    // 1. immersion-OFF (default) → tick output is byte-identical across a
    //    representative sequence (cold/normal/hot). We mirror the exact
    //    sequence on two controllers — one with immersion never enabled, one
    //    with immersion enabled-then-the-config-is-disabled — and assert the
    //    actions match. The default controller never calls enable_immersion, so
    //    immersion_active() must be false and the post-processor is never run.
    #[test]
    fn immersion_off_is_byte_identical() {
        let mut baseline = ThermalController::new(test_profile());
        let mut never_enabled = ThermalController::new(test_profile());
        // never_enabled stays default — assert the field is off out of the box.
        assert!(!never_enabled.immersion_active());

        // A disabled ImmersionConfig must NOT activate, on either platform.
        let mut disabled_cfg = ThermalController::new(test_profile());
        let dec_air = disabled_cfg.enable_immersion(&ImmersionConfig::default(), AIR_COOLED);
        let dec_liquid = disabled_cfg.enable_immersion(&ImmersionConfig::default(), NOT_AIR_COOLED);
        assert_eq!(dec_air, ImmersionDecision::Disabled);
        assert_eq!(dec_liquid, ImmersionDecision::Disabled);
        assert!(!disabled_cfg.immersion_active());

        // Same input sequence → identical actions + identical current_pwm on
        // all three (immersion-off) controllers.
        let seq = [50.0_f32, 56.0, 72.0, 58.0, 50.0];
        for &t in &seq {
            let a = baseline.tick(&[t], 1200);
            let b = never_enabled.tick(&[t], 1200);
            let c = disabled_cfg.tick(&[t], 1200);
            assert_eq!(
                format!("{a:?}"),
                format!("{b:?}"),
                "immersion-off (never enabled) must be byte-identical to baseline at temp {t}"
            );
            assert_eq!(
                format!("{a:?}"),
                format!("{c:?}"),
                "disabled ImmersionConfig must be byte-identical to baseline at temp {t}"
            );
            assert_eq!(baseline.current_pwm(), never_enabled.current_pwm());
            assert_eq!(baseline.current_pwm(), disabled_cfg.current_pwm());
        }
    }

    // 2. immersion-ON → dangerous temp still triggers EmergencyShutdown
    //    (cut hash, never run hot). The hash-cut decision is NOT weakened.
    #[test]
    fn immersion_on_still_cuts_hash_on_dangerous_temp() {
        let mut controller = ThermalController::new(test_profile());
        assert_eq!(
            controller.enable_immersion(&immersion_on(), NOT_AIR_COOLED),
            ImmersionDecision::Activated
        );
        assert!(controller.immersion_active());

        // dangerous_temp_c = 80 in test_profile. 85 °C must cut hash.
        let action = controller.tick(&[85.0], 0);
        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "immersion must still cut hash on dangerous temp, got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
        // And it must NOT have commanded a fan to do it.
        assert_eq!(
            controller.current_pwm(),
            0,
            "immersion must never command a fan, even on the hash-cut path"
        );
    }

    // 2b. immersion-ON → stale temperature still fails closed (EmergencyShutdown).
    #[test]
    fn immersion_on_still_fails_closed_on_stale_temp() {
        let mut controller = ThermalController::new(test_profile());
        controller.enable_immersion(&immersion_on(), NOT_AIR_COOLED);

        // Seed a valid sample so we are past the startup grace.
        let _ = controller.tick(&[50.0], 1200);
        // After a real sample, an empty temps reading is a hard stop.
        let action = controller.tick(&[], 1200);
        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "immersion must fail closed (cut hash) on lost temperature, got {action:?}"
        );
        assert_eq!(
            controller.current_pwm(),
            0,
            "no fan commanded on fail-closed"
        );
    }

    // 2c. immersion-ON → a hot board still gets a FREQUENCY THROTTLE (cut heat
    //     at the source) but the fan portion is zeroed — never a fan ramp.
    #[test]
    fn immersion_on_keeps_freq_throttle_but_zeroes_fan() {
        let mut controller = ThermalController::new(test_profile());
        controller.enable_immersion(&immersion_on(), NOT_AIR_COOLED);

        // hot_temp_c = 70, dangerous = 80. 72 °C → HotThrottle.
        let action = controller.tick(&[72.0], 0);
        match action {
            ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            } => {
                assert_eq!(pwm, 0, "immersion must NOT ramp fans on a hot board");
                assert_eq!(
                    freq_reduction_pct, 10,
                    "the frequency throttle (heat-at-source cut) must be preserved"
                );
            }
            other => panic!("expected ThrottleAndFan with pwm=0, got {other:?}"),
        }
        assert_eq!(controller.current_pwm(), 0);
        assert!(matches!(controller.state(), ThermalState::HotThrottle));
    }

    // 3. immersion-ON → across a full cold→normal→hot→cool sweep, the
    //    controller NEVER commands a non-zero fan PWM. Any fan-PWM-carrying
    //    action carries 0, and current_pwm stays 0 the whole time.
    #[test]
    fn immersion_on_never_commands_fans() {
        let mut controller = ThermalController::new(test_profile());
        controller.enable_immersion(&immersion_on(), NOT_AIR_COOLED);

        // Includes cold (50), normal (58), hot (72 → throttle), and a benign
        // tach=0 reading (which on an air-cooled unit would latch a fan-failure
        // blast — here it must NOT, because there are no fans).
        let seq: &[(f32, u32)] = &[
            (50.0, 0),
            (58.0, 0),
            (62.0, 0),
            (72.0, 0),
            (58.0, 0),
            (50.0, 0),
        ];
        for &(t, rpm) in seq {
            let action = controller.tick(&[t], rpm);
            let commanded_pwm = match action {
                ThermalAction::SetFanPwm(p) => Some(p),
                ThermalAction::ThrottleAndFan { pwm, .. } => Some(pwm),
                ThermalAction::EmergencyShutdown
                | ThermalAction::FanFailure
                | ThermalAction::RestartInit => None,
            };
            if let Some(p) = commanded_pwm {
                assert_eq!(
                    p, 0,
                    "immersion commanded fan PWM {p} at temp {t} (rpm {rpm}) — must be 0"
                );
            }
            assert_eq!(
                controller.current_pwm(),
                0,
                "immersion current_pwm must stay 0 at temp {t}"
            );
            // tach=0 must NOT escalate to a fan-failure blast in immersion.
            assert!(
                !matches!(action, ThermalAction::FanFailure),
                "tach=0 must not trip FanFailure in immersion (no fans), temp {t}"
            );
        }
    }

    // 3b. SAFETY: immersion REFUSES on an air-cooled platform without the
    //     explicit acknowledgement — fan management is KEPT (fail-closed).
    #[test]
    fn immersion_refuses_on_air_cooled_without_ack() {
        let mut controller = ThermalController::new(test_profile());
        let decision = controller.enable_immersion(&immersion_on(), AIR_COOLED);
        assert_eq!(decision, ImmersionDecision::RefusedAirCooled);
        assert!(
            !controller.immersion_active(),
            "immersion must NOT activate on an air-cooled unit without acknowledgement"
        );

        // Because it refused, normal fan management is intact: a hot board
        // ramps fans to the profile cap (30), exactly like the non-immersion path.
        let action = controller.tick(&[72.0], 1200);
        assert!(matches!(
            action,
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));
        assert_eq!(controller.current_pwm(), 30);
    }

    // 3c. SAFETY: immersion DOES activate on an air-cooled platform WITH the
    //     explicit acknowledgement (operator owns an external loop on an air
    //     chassis) — and then never commands fans.
    #[test]
    fn immersion_activates_on_air_cooled_with_explicit_ack() {
        let mut controller = ThermalController::new(test_profile());
        let cfg = ImmersionConfig {
            enabled: true,
            acknowledge_air_cooled_override: true,
            immersion_temp_offset_c: 0,
        };
        let decision = controller.enable_immersion(&cfg, AIR_COOLED);
        assert_eq!(decision, ImmersionDecision::ActivatedAirCooledOverride);
        assert!(controller.immersion_active());

        // Still bypasses fans...
        let action = controller.tick(&[72.0], 0);
        match action {
            ThermalAction::ThrottleAndFan { pwm, .. } => assert_eq!(pwm, 0),
            other => panic!("expected ThrottleAndFan pwm=0, got {other:?}"),
        }
        assert_eq!(controller.current_pwm(), 0);

        // ...and still cuts hash on dangerous temp (safety net intact even on
        // the air-cooled override path).
        let action = controller.tick(&[85.0], 0);
        assert!(matches!(action, ThermalAction::EmergencyShutdown));
        assert_eq!(controller.current_pwm(), 0);
    }

    // 3d. enable_immersion is idempotent / reversible: re-calling with a
    //     disabled config turns immersion back off and restores fan ramp.
    #[test]
    fn immersion_can_be_turned_back_off() {
        let mut controller = ThermalController::new(test_profile());
        controller.enable_immersion(&immersion_on(), NOT_AIR_COOLED);
        assert!(controller.immersion_active());

        controller.enable_immersion(&ImmersionConfig::default(), NOT_AIR_COOLED);
        assert!(!controller.immersion_active());

        // Fan ramp restored: a hot board ramps to the profile cap again.
        let action = controller.tick(&[72.0], 1200);
        assert!(matches!(
            action,
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));
        assert_eq!(controller.current_pwm(), 30);
    }

    // -- Immersion TEMPERATURE-LIMIT OFFSET (LuxOS/BraiinsOS parity) --
    //
    // When immersion is CONFIRMED-active, the controller raises its
    // target/hot/dangerous thresholds by `immersion_temp_offset_c` (a
    // dielectric-fluid rig safely runs hotter). Load-bearing guarantees:
    //   4. active offset RAISES the effective thresholds (band widens).
    //   5. the offset can NEVER lift the critical hash-cut past the 90 °C
    //      ceiling — the hard cutoff still fires in immersion mode.
    //   6. `effective_thresholds()` is exact: base when off, shifted+clamped on.
    //   7. the PID setpoint tracks the (shifted) effective target.
    //   8. NEGATIVE: an UNCONFIRMED (refused) immersion offset shifts NOTHING
    //      and suppresses NO fans — the offset is gated on confirmation.

    // 4. active offset raises the effective thresholds — the SAME board temp
    //    that throttles / shuts down on air is treated as cooler in immersion.
    #[test]
    fn immersion_offset_raises_effective_thresholds() {
        // test_profile: target=60, hot=70, dangerous=80. +8 offset → effective
        // target=68, hot=78, dangerous=88 (all below the 90 °C ceiling).

        // Air-cooled baseline: 72 °C is >= hot(70) → HotThrottle.
        let mut air = ThermalController::new(test_profile());
        assert!(matches!(
            air.tick(&[72.0], 1200),
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));

        // Immersion +8: the SAME 72 °C is now BELOW the raised hot(78) →
        // NormalMining, no throttle. (Fan is zeroed by immersion; the state
        // proves the throttle threshold moved up.)
        let mut imm = ThermalController::new(test_profile());
        imm.enable_immersion(&immersion_on_with_offset(8), NOT_AIR_COOLED);
        let action = imm.tick(&[72.0], 0);
        assert!(
            !matches!(action, ThermalAction::ThrottleAndFan { .. }),
            "72 °C must NOT throttle under a +8 immersion offset (raised hot=78), got {action:?}"
        );
        assert!(matches!(imm.state(), ThermalState::NormalMining));
        assert_eq!(imm.current_pwm(), 0, "immersion still commands no fan");

        // 85 °C on AIR is a hard shutdown (>= dangerous 80); under +8 immersion
        // it is only a HotThrottle (>= hot 78, < dangerous 88) — the shutdown
        // point moved up with the offset.
        let mut air_hot = ThermalController::new(test_profile());
        assert!(matches!(
            air_hot.tick(&[85.0], 1200),
            ThermalAction::EmergencyShutdown
        ));

        let mut imm_hot = ThermalController::new(test_profile());
        imm_hot.enable_immersion(&immersion_on_with_offset(8), NOT_AIR_COOLED);
        match imm_hot.tick(&[85.0], 0) {
            ThermalAction::ThrottleAndFan {
                pwm,
                freq_reduction_pct,
            } => {
                assert_eq!(pwm, 0, "fan still bypassed in immersion");
                assert_eq!(freq_reduction_pct, 10);
            }
            other => panic!("85 °C under +8 immersion should throttle, got {other:?}"),
        }
        assert!(matches!(imm_hot.state(), ThermalState::HotThrottle));
    }

    // 5. SAFETY (load-bearing NEGATIVE): the immersion offset can NEVER push the
    //    critical hash-cut past the absolute 90 °C ceiling. A huge offset still
    //    shuts down at 90 °C. FAILS if the `.min(ceiling)` clamp is dropped
    //    (dangerous would become 130 and 90 °C would read as "normal" —
    //    fail-OPEN).
    #[test]
    fn immersion_offset_never_lifts_critical_cutoff_past_ceiling() {
        // test_profile dangerous=80; a +50 offset would naively push the
        // hash-cut to 130 °C. Clamped, the effective dangerous is 90 °C.
        let mut controller = ThermalController::new(test_profile());
        controller.enable_immersion(&immersion_on_with_offset(50), NOT_AIR_COOLED);
        assert!(controller.immersion_active());

        // 90 °C MUST still cut hash — the hard ceiling fires in immersion mode
        // exactly as it does on air.
        let action = controller.tick(&[90.0], 0);
        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "90 °C must EmergencyShutdown even under a +50 immersion offset, got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
        assert_eq!(
            controller.current_pwm(),
            0,
            "the hash-cut must not command a fan in immersion"
        );
    }

    // 6. Direct: effective_thresholds folds the offset and clamps dangerous to
    //    the ceiling; with immersion off (or offset 0) it returns the raw
    //    profile ladder byte-identically.
    #[test]
    fn effective_thresholds_apply_offset_and_clamp_ceiling() {
        // Off → raw profile ladder.
        let off = ThermalController::new(test_profile());
        assert_eq!(off.effective_thresholds(), (60.0, 70.0, 80.0));

        // Active but offset 0 → still the raw ladder (offset 0 is a no-op).
        let mut zero = ThermalController::new(test_profile());
        zero.enable_immersion(&immersion_on(), NOT_AIR_COOLED);
        assert_eq!(zero.effective_thresholds(), (60.0, 70.0, 80.0));

        // Active, +8 → raised, still below the 90 °C ceiling.
        let mut on = ThermalController::new(test_profile());
        on.enable_immersion(&immersion_on_with_offset(8), NOT_AIR_COOLED);
        assert_eq!(on.effective_thresholds(), (68.0, 78.0, 88.0));

        // Active, +50 → dangerous saturates at the 90 °C ceiling; hot/target
        // are pulled strictly below to preserve target < hot < dangerous.
        let mut sat = ThermalController::new(test_profile());
        sat.enable_immersion(&immersion_on_with_offset(50), NOT_AIR_COOLED);
        let (t, h, d) = sat.effective_thresholds();
        assert_eq!(d, 90.0, "dangerous clamped to the residential ceiling");
        assert!(h < d, "hot must stay strictly below the clamped dangerous");
        assert!(t < h, "target must stay strictly below hot");
        assert_eq!((t, h, d), (88.0, 89.0, 90.0));
    }

    // 7. enable_immersion re-aligns the PID setpoint to the (shifted) effective
    //    target, and turning immersion back off restores the base target.
    #[test]
    fn immersion_offset_realigns_pid_setpoint_and_restores() {
        let mut controller = ThermalController::new(test_profile());
        assert_eq!(controller.pid_state().setpoint, 60.0, "base target");

        controller.enable_immersion(&immersion_on_with_offset(8), NOT_AIR_COOLED);
        assert_eq!(
            controller.pid_state().setpoint,
            68.0,
            "setpoint tracks the +8 effective target while immersion is active"
        );

        controller.enable_immersion(&ImmersionConfig::default(), NOT_AIR_COOLED);
        assert_eq!(
            controller.pid_state().setpoint,
            60.0,
            "disabling immersion restores the base target setpoint"
        );
    }

    // 8. NEGATIVE: an immersion config with a big offset that is REFUSED
    //    (air-cooled, no ack) must NOT shift thresholds AND must NOT suppress
    //    fans — the offset only takes effect when immersion is actually
    //    confirmed-active. This proves the offset is gated on confirmation, not
    //    merely on the presence of a config value.
    #[test]
    fn refused_immersion_offset_does_not_shift_thresholds_or_suppress_fans() {
        let mut controller = ThermalController::new(test_profile());
        // Big offset, but requested on an air-cooled platform WITHOUT the ack.
        let decision = controller.enable_immersion(&immersion_on_with_offset(50), AIR_COOLED);
        assert_eq!(decision, ImmersionDecision::RefusedAirCooled);
        assert!(!controller.immersion_active());
        // Offset was NOT adopted → raw thresholds.
        assert_eq!(controller.effective_thresholds(), (60.0, 70.0, 80.0));

        // 72 °C throttles WITH a real fan ramp to the cap — fans NOT suppressed.
        let action = controller.tick(&[72.0], 1200);
        assert!(matches!(
            action,
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));
        assert_eq!(
            controller.current_pwm(),
            30,
            "refused immersion must keep normal fan management (fans NOT suppressed)"
        );

        // 85 °C (>= the UN-shifted dangerous 80) still shuts down at the base
        // threshold — the refused offset never moved it.
        let mut c2 = ThermalController::new(test_profile());
        c2.enable_immersion(&immersion_on_with_offset(50), AIR_COOLED);
        assert!(matches!(
            c2.tick(&[85.0], 1200),
            ThermalAction::EmergencyShutdown
        ));
    }

    // -- SAFETY: non-finite (NaN/±Inf) temperatures must fail CLOSED --
    //
    // Regression guard for the fail-open hole where an all-NaN/garbage `temps`
    // slice collapsed (via `f32::max`) to NEG_INFINITY → read as COLD → idled
    // the FSM into ColdStart + fan_min instead of shutting down. A dead/garbage
    // sensor decode must be identical risk to NO sample: a hard EmergencyShutdown.

    // A fully non-finite single-sensor sample fails closed exactly like empty
    // temps (same state set + same EmergencyShutdown return).
    #[test]
    fn all_nan_temps_fail_closed_like_empty() {
        let mut controller = ThermalController::new(test_profile());

        let action = controller.tick(&[f32::NAN], 1200);

        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "an all-NaN sample must EmergencyShutdown (same as empty), got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    // A partially-finite sample drops the NaN but STILL sees the real hot
    // reading — the NaN must never mask a genuine over-temp.
    #[test]
    fn nan_mixed_with_hot_temp_still_trips_at_real_value() {
        let mut controller = ThermalController::new(test_profile());

        // dangerous_temp_c = 80 in test_profile; 95 °C is a hard over-temp.
        let action = controller.tick(&[f32::NAN, 95.0], 1200);

        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "NaN must be dropped and the real 95 °C must still trip shutdown, got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    // +Inf is non-finite → fails closed.
    #[test]
    fn positive_infinity_temp_fails_closed() {
        let mut controller = ThermalController::new(test_profile());

        let action = controller.tick(&[f32::INFINITY], 1200);

        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "an all-+Inf sample must EmergencyShutdown, got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    // -Inf is the EXACT old fail-open vector (NEG_INFINITY read as cold). It
    // must now fail closed, not idle into ColdStart + fan_min.
    #[test]
    fn negative_infinity_temp_fails_closed_not_cold() {
        let mut controller = ThermalController::new(test_profile());

        let action = controller.tick(&[f32::NEG_INFINITY], 1200);

        assert!(
            matches!(action, ThermalAction::EmergencyShutdown),
            "an all--Inf sample must EmergencyShutdown (was the fail-open hole), got {action:?}"
        );
        assert!(matches!(
            controller.state(),
            ThermalState::DangerousShutdown
        ));
    }

    // NO REGRESSION: a normal finite COLD slice still idles into ColdStart at
    // fan_min — the non-finite filter must not perturb the healthy path.
    #[test]
    fn finite_cold_temps_still_coldstart_min_pwm_no_regression() {
        let mut controller = ThermalController::new(test_profile());

        // 50 °C < target(60) < hot(70) < dangerous(80) → ColdStart, fan_min(10).
        let action = controller.tick(&[50.0], 1200);

        assert!(
            matches!(action, ThermalAction::SetFanPwm(10)),
            "finite cold slice must SetFanPwm(fan_min=10), got {action:?}"
        );
        assert_eq!(controller.current_pwm(), 10);
        assert!(matches!(controller.state(), ThermalState::ColdStart));
    }

    // NO REGRESSION: a normal finite HOT slice still trips throttle/shutdown.
    #[test]
    fn finite_hot_temps_still_trip_no_regression() {
        let mut controller = ThermalController::new(test_profile());

        // 72 °C ≥ hot(70), < dangerous(80) → HotThrottle (fan cap 30, 10% cut).
        let action = controller.tick(&[72.0], 1200);
        assert!(matches!(
            action,
            ThermalAction::ThrottleAndFan {
                pwm: 30,
                freq_reduction_pct: 10
            }
        ));
        assert!(matches!(controller.state(), ThermalState::HotThrottle));
    }

    // -- PID PWM slew (AM3-BB 3 PWM/tick; DESK_NOW rank 18) --

    #[test]
    fn slew_pwm_helper_never_overshoots_or_steps_past_max() {
        assert_eq!(slew_pwm(0, 30, PWM_SLEW_PER_TICK), PWM_SLEW_PER_TICK);
        assert_eq!(slew_pwm(0, 2, PWM_SLEW_PER_TICK), 2);
        assert_eq!(slew_pwm(10, 10, PWM_SLEW_PER_TICK), 10);
        assert_eq!(slew_pwm(30, 10, PWM_SLEW_PER_TICK), 27);
        assert_eq!(slew_pwm(1, 0, PWM_SLEW_PER_TICK), 0);
        assert_eq!(slew_pwm(253, 255, PWM_SLEW_PER_TICK), 255);
        assert_eq!(slew_pwm(0, 255, 0), 0);
    }

    #[test]
    fn pid_interval_default_stays_five_seconds() {
        let controller = ThermalController::new(test_profile());
        assert_eq!(
            controller.interval_s, 5,
            "pid_interval default must stay 5s (2s is a documented preset, not the default)"
        );
    }

    #[test]
    fn pid_slew_from_zero_advances_at_most_n_per_tick_and_never_exceeds_cap() {
        use dcentrald_common::HOME_FAN_PWM_SAFETY_MAX;

        let profile = test_profile();
        let cap = profile.fan_max_pwm;
        assert_eq!(cap, HOME_FAN_PWM_SAFETY_MAX);

        let mut controller = ThermalController::new(profile);
        // Force the PID path at PWM 0 so ColdStart cannot snap to fan_min.
        controller.state = ThermalState::NormalMining;
        controller.current_pwm = 0;
        // Saturate the PID toward the cap in one update (kp only).
        controller.set_pid_params(PID_GAIN_MAX, 0.0, 0.0);

        let mut prev = 0u8;
        for tick in 0..20 {
            let action = controller.tick(&[65.0], 1200);
            let ThermalAction::SetFanPwm(pwm) = action else {
                panic!("expected SetFanPwm on the PID path, got {action:?} at tick {tick}");
            };
            assert!(
                matches!(controller.state(), ThermalState::NormalMining),
                "65 °C must stay below hot so the PID path (not HotThrottle) owns the slew"
            );
            assert!(
                pwm <= cap,
                "PID slew commanded {pwm} which exceeds the profile/home cap {cap}"
            );
            assert!(
                pwm <= HOME_FAN_PWM_SAFETY_MAX,
                "PID slew commanded {pwm} which exceeds HOME_FAN_PWM_SAFETY_MAX"
            );
            let delta = pwm.abs_diff(prev);
            assert!(
                delta <= PWM_SLEW_PER_TICK,
                "tick {tick}: PWM slew {prev} -> {pwm} (delta {delta}) exceeds {PWM_SLEW_PER_TICK}"
            );
            if tick == 0 {
                assert_eq!(
                    pwm, PWM_SLEW_PER_TICK,
                    "first PID tick from 0 toward a high target must be exactly the slew step, not a 0→cap jump"
                );
            }
            assert_eq!(controller.current_pwm(), pwm);
            prev = pwm;
        }
        assert_eq!(
            controller.current_pwm(),
            cap,
            "sustained high PID target must reach the profile cap and stop there"
        );
    }

    #[test]
    fn pid_slew_downward_is_also_step_limited() {
        let mut controller = ThermalController::new(test_profile());
        controller.state = ThermalState::NormalMining;
        controller.current_pwm = 30;
        controller.set_pid_params(0.0, 0.0, 0.0);

        let mut prev = 30u8;
        for tick in 0..12 {
            let action = controller.tick(&[50.0], 1200);
            let ThermalAction::SetFanPwm(pwm) = action else {
                panic!("expected SetFanPwm, got {action:?} at tick {tick}");
            };
            assert!(pwm.abs_diff(prev) <= PWM_SLEW_PER_TICK);
            assert!(pwm <= 30);
            prev = pwm;
        }
        assert_eq!(
            controller.current_pwm(),
            10,
            "zeroed PID must slew down to fan_min, not jump and not drop below min once reached"
        );
    }

    #[test]
    fn pid_slew_never_blasts_industrial_100_on_home_cap() {
        let mut controller = ThermalController::new(test_profile());
        controller.state = ThermalState::NormalMining;
        controller.current_pwm = 0;
        controller.set_pid_params(PID_GAIN_MAX, PID_GAIN_MAX, PID_GAIN_MAX);

        for _ in 0..20 {
            let action = controller.tick(&[69.0], 1200);
            match action {
                ThermalAction::SetFanPwm(pwm) => {
                    assert!(pwm <= 30, "home PID path leaked PWM {pwm}");
                    assert!(pwm < 100, "PID path must never blast industrial 100%");
                }
                other => panic!("expected SetFanPwm under hot-but-safe temp, got {other:?}"),
            }
        }
        assert!(controller.current_pwm() <= 30);
    }

    #[test]
    fn proactive_fan_pre_ramps_on_rising_temp_and_damps_cooldown_within_home_cap() {
        let mut policy = ProactiveFanPolicy::new();
        // Establish baseline within 6°C of hot cap (65°C).
        let p0 = policy.compute_pwm(15, 15, 60.0, 65.0, 10, 30);
        assert_eq!(p0, 15);
        // dt = +0.5°C (> 0.25°C/tick) within 6°C of cap triggers pre-ramp.
        let p1 = policy.compute_pwm(p0, 15, 60.5, 65.0, 10, 30);
        assert!(p1 > 15 && p1 <= 30, "expected pre-ramp above 15 within home cap, got {p1}");
        // Proportional boost across cap..cap+3°C reaches home cap (30), never 100.
        let p_boost = policy.compute_pwm(p1, 18, 66.5, 65.0, 10, 30);
        assert!(p_boost > p1 && p_boost <= 30, "expected proportional boost, got {p_boost}");
        let p_cap = policy.compute_pwm(p_boost, 18, 68.0, 65.0, 10, 30);
        assert_eq!(p_cap, 30);
        // Cool-down damping drops by at most 3%/tick toward floor.
        let p_cool = policy.compute_pwm(30, 10, 50.0, 65.0, 10, 30);
        assert_eq!(p_cool, 27);
    }

    #[test]
    fn manual_fan_breach_override_holds_cap_and_restores_exact_pre_full_duty() {
        let mut policy = ProactiveFanPolicy::new();
        policy.set_manual_duty(18);
        assert_eq!(policy.compute_pwm(10, 10, 55.0, 65.0, 10, 30), 18);
        assert!(!policy.is_hold_full());

        // Breach at cap (65°C) engages hold_full, saves exact pre_full_duty (18),
        // and commands home-capped safety PWM (30).
        let breach = policy.compute_pwm(18, 12, 65.2, 65.0, 10, 30);
        assert_eq!(breach, 30);
        assert!(policy.is_hold_full());
        assert_eq!(policy.pre_full_duty(), Some(18));

        // Still above cap - 5°C (60°C): keep hold_full.
        assert_eq!(policy.compute_pwm(30, 12, 61.0, 65.0, 10, 30), 30);
        assert!(policy.is_hold_full());

        // Cooled to <= cap - 5°C (60.0°C): release and restore exact 18.
        let restored = policy.compute_pwm(30, 12, 60.0, 65.0, 10, 30);
        assert_eq!(restored, 18);
        assert!(!policy.is_hold_full());
        assert_eq!(policy.pre_full_duty(), None);
    }

    #[test]
    fn cold_start_warmup_clamps_below_5c_to_125mhz_and_releases_above() {
        assert_eq!(
            evaluate_cold_start_warmup(&[2.5, 4.9], 450),
            ColdStartWarmupDecision::WarmupClamped {
                effective_freq_mhz: 125,
                coldest_temp_c: 2.5,
            }
        );
        assert_eq!(
            evaluate_cold_start_warmup(&[3.0], 100),
            ColdStartWarmupDecision::WarmupClamped {
                effective_freq_mhz: 100,
                coldest_temp_c: 3.0,
            }
        );
        assert_eq!(
            evaluate_cold_start_warmup(&[5.0, 12.0], 450),
            ColdStartWarmupDecision::Ready {
                effective_freq_mhz: 450,
            }
        );
    }

    #[test]
    fn thermal_controller_proactive_manual_and_cold_start_wrappers_preserve_home_cap() {
        let mut controller = ThermalController::new(ThermalProfile::home_quiet());
        assert!(!controller.proactive_fan_policy().is_hold_full());
        controller.proactive_fan_policy_mut().set_manual_duty(18);
        assert_eq!(controller.proactive_fan_policy().manual_duty(), Some(18));

        controller.set_manual_fan_duty(18);
        match controller.tick_proactive(&[55.0], 1200) {
            ThermalAction::SetFanPwm(pwm) => assert_eq!(pwm, 18),
            other => panic!("expected SetFanPwm(18), got {other:?}"),
        }
        // Breach above Home hot threshold (65°C) engages hold_full while obeying Home PWM-30 cap.
        match controller.tick_proactive(&[66.0], 1200) {
            ThermalAction::SetFanPwm(pwm) | ThermalAction::ThrottleAndFan { pwm, .. } => {
                assert_eq!(pwm, 30, "Home PWM-30 ceiling must never be exceeded");
            }
            other => panic!("expected capped fan action under hot breach, got {other:?}"),
        }
        assert!(controller.proactive_fan_policy().is_hold_full());

        controller.clear_manual_fan_duty();
        assert_eq!(controller.proactive_fan_policy().manual_duty(), None);

        assert_eq!(
            ThermalController::evaluate_cold_start_warmup(&[2.5, 4.9], 450),
            ColdStartWarmupDecision::WarmupClamped {
                effective_freq_mhz: 125,
                coldest_temp_c: 2.5,
            }
        );
    }
}
