//! W6d-F2 (2026-10-07): bounded first-contact SELF-CALIBRATION supervisor FSM.
//!
//! Implements `wave6/e2-selfcal-design.md` verbatim, with the wave-6c C6-F3
//! fold applied: consistent in-band feed lies (0.7x/1.4x) sign off as
//! **commissioned-with-clamp** (plausibility band applied, `divergence_pct`
//! surfaced, clamps bounding — the O1 defense-in-depth outcome), NOT as
//! `Refused:feed_lie`; the feed-lie REFUSAL cases use out-of-band scales
//! (0.45x / 2.2x) whose level ratio lands outside the [0.5, 2.0] prior band.
//!
//! Shape (E2 §1.1): a supervisor FSM AROUND the existing tuner lifecycle —
//! no new `TunerState` variants. This module is PURE: no clock, no I/O on
//! the FSM path, no HAL. Time is injected per tick (`session_elapsed_s`),
//! exactly the `power_pid` dt-simulation style, so the whole protocol is
//! host-testable deterministically (E2 §4.4 L0). The tuner wiring
//! (`tuner.rs`, immediately after the first-boot gate park loop) drives the
//! FSM and executes its intents through the existing W4-D4 actuation
//! substrate (guard -> guarded SET -> readback VERIFY, one actuator per
//! tick, single-writer).
//!
//! Safety envelope (E2 §3.1), all enforced here at the pure layer:
//! - **Widen-only-downward-in-risk**: relative to the safe-stock point the
//!   session may only widen the learned region DOWNWARD in risk (lower
//!   verified Vmin, better-grounded c_eff, sharper cliff anchors) and
//!   upward in frequency only to the stock-class ceiling
//!   `F_class = min(stock nominal, guard.freq_max)`. NEVER above.
//! - **[0.5, 2.0]x CMOS-prior plausibility clamp** on the fitted c_eff: a
//!   fit outside the band cannot be trusted and cannot be USED even when
//!   R^2 is high — with zero fleet data a wild c_eff is indistinguishable
//!   from a lying feed. The raw `prior_ratio` is recorded for audit.
//! - **Command-epoch contract**: every external watt/setpoint/schedule
//!   command bumps an epoch counter; samples inside a 2-min trailing
//!   window after any epoch bump are discarded.
//! - **45-min global safe-stock watchdog** (`timeout_s`, default 2700):
//!   starts when S1 (Observe) starts; expiry in ANY state is an immediate
//!   safe-stock + `Refused:timeout`. A recal (R) session is a NEW session
//!   with its own watchdog — the global timeout does not carry across
//!   sessions (C6-F3 fold note: yes, the watchdog restarts for R).
//! - **Cooling-medium binding**: the medium is part of the per-UNIT record;
//!   a medium change is a full cold recal, never a warm transfer.
//!
//! Honesty (G1/G2 untouched; T0 host tests only): no efficiency or
//! wall-watt accuracy claim is made by this module. Everything is staged
//! T0 (host) -> T1 (sim) -> T2 (emu-twin) per plan.md §1; Phase D (live)
//! remains separately operator-authorized.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use dcentrald_common::cooling_medium::CoolingMedium;
use serde::{Deserialize, Serialize};

use crate::config::AutoTunerConfig;
use crate::power_budget::PowerAuthoritySample;
use crate::state_persistence::AutotunerHardwareFingerprint;

// ===================================================================
// Schema / store constants (E2 §1.3)
// ===================================================================

/// Per-unit calibration store schema version.
pub const SELFCAL_STORE_SCHEMA_VERSION: u32 = 1;
/// Store filename under the autotuner `profile_path` (default
/// `/data/dcent/selfcal.json`, beside the per-chain profiles and resume
/// state it must stay consistent with).
pub const SELFCAL_STORE_FILENAME: &str = "selfcal.json";
/// Bounded history: keep the last N generations in `history_generations`.
pub const SELFCAL_HISTORY_GENERATIONS: usize = 8;

// ===================================================================
// State wall budgets (E2 §1.2) — seconds
// ===================================================================

/// S1 Observe first-attempt budget (15 min).
pub const SELFCAL_S1_OBSERVE_BUDGET_S: u64 = 900;
/// S1 Observe total budget with the single retry (25 min).
pub const SELFCAL_S1_RETRY_BUDGET_S: u64 = 1500;
/// S2 FitCore compute budget (60 s) — the fit is pure compute resolved
/// within one tick batch; this constant is the audit budget.
pub const SELFCAL_S2_FITCORE_BUDGET_S: u64 = 60;
/// S3 ValidateFit holdout budget (10 min).
pub const SELFCAL_S3_VALIDATE_BUDGET_S: u64 = 600;
/// S4 BoundedWiden budget (20 min).
pub const SELFCAL_S4_WIDEN_BUDGET_S: u64 = 1200;
/// R Recalibrate budget (15 min; actuation-free).
pub const SELFCAL_R_RECAL_BUDGET_S: u64 = 900;
/// Sum of the S1..S4 state budgets — `validate()` refuses a global timeout
/// larger than this (E2 §4.2: "selfcal timeout > sum of state budgets
/// refused"). Worst-case path (S1 retry included): 1500 + 60 + 600 + 1200.
pub const SELFCAL_STATE_BUDGET_SUM_S: u64 = SELFCAL_S1_RETRY_BUDGET_S
    + SELFCAL_S2_FITCORE_BUDGET_S
    + SELFCAL_S3_VALIDATE_BUDGET_S
    + SELFCAL_S4_WIDEN_BUDGET_S;

// ===================================================================
// Config clamps (E2 §4.2)
// ===================================================================

pub const SELFCAL_TIMEOUT_DEFAULT_S: u64 = 2700;
pub const SELFCAL_TIMEOUT_MIN_S: u64 = 600;
pub const SELFCAL_TIMEOUT_MAX_S: u64 = 7200;
pub const SELFCAL_OBSERVE_MIN_SAMPLES_DEFAULT: u64 = 60;
pub const SELFCAL_OBSERVE_MIN_SAMPLES_MIN: u64 = 30;
pub const SELFCAL_OBSERVE_MIN_SAMPLES_MAX: u64 = 300;
pub const SELFCAL_PROVISIONAL_DEFAULT_H: u64 = 24;
pub const SELFCAL_PROVISIONAL_MIN_H: u64 = 1;
pub const SELFCAL_PROVISIONAL_MAX_H: u64 = 168;

// ===================================================================
// Fit floors (E2 §2)
// ===================================================================

/// R^2 floor for the c_eff fit — the `error_model::SigmoidModel` precedent.
pub const SELFCAL_MIN_C_EFF_R_SQUARED: f64 = 0.85;
/// Plausibility band: fitted c_eff must lie within [0.5, 2.0]x the family
/// CMOS prior (`MinerProfile.c_eff`). The clamp is the safety bound.
pub const SELFCAL_PRIOR_RATIO_MIN: f64 = 0.5;
pub const SELFCAL_PRIOR_RATIO_MAX: f64 = 2.0;
/// Minimum admitted samples spanning >= 3 distinct PLL points.
pub const SELFCAL_MIN_FIT_SAMPLES: usize = 8;
pub const SELFCAL_MIN_FREQ_POINTS: usize = 3;
/// V-capable tier additionally needs >= 2 distinct verified rails.
pub const SELFCAL_MIN_RAIL_POINTS_V_TIER: usize = 2;
/// MAD outlier rejection: drop |resid| > 3x MAD, refit.
pub const SELFCAL_MAD_OUTLIER_FACTOR: f64 = 3.0;
/// If > 10% of samples are MAD-dropped the fit is rejected outright.
pub const SELFCAL_MAX_MAD_DROP_FRACTION: f64 = 0.10;

/// S3 holdout floors.
pub const SELFCAL_HOLDOUT_MIN_SAMPLES: usize = 30;
pub const SELFCAL_HOLDOUT_MEAN_RESID_MAX_PCT: f64 = 10.0;
pub const SELFCAL_HOLDOUT_P95_RESID_MAX_PCT: f64 = 20.0;

// Thermal RC floors (E2 §2.2)
pub const SELFCAL_THERMAL_TAU_MIN_S: f64 = 60.0;
pub const SELFCAL_THERMAL_TAU_MAX_S: f64 = 3600.0;
pub const SELFCAL_THERMAL_MIN_R_SQUARED: f64 = 0.85;
pub const SELFCAL_THERMAL_GAIN_MIN_C_PER_W: f64 = 0.0;
pub const SELFCAL_THERMAL_GAIN_MAX_C_PER_W: f64 = 0.5;
pub const SELFCAL_THERMAL_GAIN_DISAGREEMENT_MAX_PCT: f64 = 25.0;
pub const SELFCAL_THERMAL_MIN_WINDOW_SPAN_S: f64 = 90.0;
pub const SELFCAL_THERMAL_MIN_WINDOWS: usize = 2;
/// Known sensor lag deconvolved as a lead inside the thermal fit (twin
/// [A2-TWIN-SPEC] 2-5 s band; mid-point used when the caller has no datum).
pub const SELFCAL_SENSOR_TAU_DEFAULT_S: f64 = 3.0;

// Feed detectors (E2 §2.4)
pub const SELFCAL_STUCK_WINDOW_SAMPLES: usize = 12;
pub const SELFCAL_STUCK_MIN_SPAN_W: f64 = 1.0;
pub const SELFCAL_STUCK_SPAN_MEAS_FRACTION: f64 = 0.001;
pub const SELFCAL_LAG_MIN_DELAY_S: f64 = 30.0;
pub const SELFCAL_LAG_SAMPLE_EQUIV: usize = 6;
pub const SELFCAL_LAG_DWELL_FACTOR: f64 = 4.0;
pub const SELFCAL_LIE_MEDIAN_DEV_THRESHOLD: f64 = 0.5;
pub const SELFCAL_LIE_MIN_EXCITATIONS: usize = 3;
pub const SELFCAL_LIE_MIN_SAMPLES_LEVEL: usize = 3;
pub const SELFCAL_LIE_LEVEL_RATIO_MIN: f64 = 0.5;
pub const SELFCAL_LIE_LEVEL_RATIO_MAX: f64 = 2.0;
/// Where both a PMBus and an ADC feed exist and disagree by more than
/// this (percent of the higher reading) sustained, BOTH are marked
/// suspect and calibration refuses (E2 §2.4 closing rule).
pub const SELFCAL_DUAL_FEED_DISAGREE_PCT: f64 = 10.0;
/// Sustained-disagreement floor (12 ticks = 1 min at the 5 s cadence).
pub const SELFCAL_DUAL_FEED_DISAGREE_MIN_TICKS: u32 = 12;

// Command-epoch contract (E2 §2.1 / O3)
/// Samples inside a 2-min trailing window after any command-epoch bump are
/// discarded.
pub const SELFCAL_COMMAND_EPOCH_BLACKOUT_S: u64 = 120;

// Quasi-steady admission filter (E2 §2.1)
pub const SELFCAL_TEMP_SLOPE_MAX_C_PER_MIN: f64 = 1.0;
pub const SELFCAL_TEMP_SLOPE_WINDOW_S: f64 = 60.0;
pub const SELFCAL_MIN_ACCEPTANCE_PCT: f64 = 99.0;
/// No measured sample for > 120 s in a tier that needs one.
pub const SELFCAL_MEASURED_FEED_MAX_GAP_S: u64 = 120;

// Provisional watch (E2 §3.1.4)
pub const SELFCAL_PROVISIONAL_BREACH_PCT: f64 = 15.0;
pub const SELFCAL_PROVISIONAL_BREACH_SUSTAIN_S: u64 = 1800;
pub const SELFCAL_RESIDUAL_EMA_ALPHA: f64 = 0.01;

// S4 widen (E2 §1.2 / §3.1)
pub const SELFCAL_WIDEN_MIN_F_POINTS: usize = 3;
pub const SELFCAL_WIDEN_MIN_V_POINTS: usize = 2;
pub const SELFCAL_WIDEN_ABORT_TEMP_SLOPE_C_PER_MIN: f64 = 2.0;
pub const SELFCAL_WIDEN_ABORT_TEMP_SUSTAIN_S: f64 = 60.0;
/// V-descent step bounds (mV) — the W4-D4 actuation step clamp.
pub const SELFCAL_WIDEN_V_STEP_MIN_MV: u16 = 10;
pub const SELFCAL_WIDEN_V_STEP_MAX_MV: u16 = 50;

/// Effective session bounds, defensively clamped from the config
/// (`validate()` already refuses out-of-band values at load; this clamp is
/// the belt-and-suspenders so the FSM never trusts config).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfCalBounds {
    pub timeout_s: u64,
    pub observe_min_samples: usize,
    pub provisional_h: u64,
    pub allow_estimate_tier: bool,
}

impl Default for SelfCalBounds {
    fn default() -> Self {
        Self::from_config(&AutoTunerConfig::default())
    }
}

impl SelfCalBounds {
    pub fn from_config(config: &AutoTunerConfig) -> Self {
        Self {
            timeout_s: config
                .selfcal_timeout_s
                .clamp(SELFCAL_TIMEOUT_MIN_S, SELFCAL_TIMEOUT_MAX_S),
            observe_min_samples: config
                .selfcal_observe_min_samples
                .clamp(
                    SELFCAL_OBSERVE_MIN_SAMPLES_MIN,
                    SELFCAL_OBSERVE_MIN_SAMPLES_MAX,
                ) as usize,
            provisional_h: config
                .selfcal_provisional_h
                .clamp(SELFCAL_PROVISIONAL_MIN_H, SELFCAL_PROVISIONAL_MAX_H),
            allow_estimate_tier: config.selfcal_allow_estimate_tier,
        }
    }
}

/// Resolve the effective self-calibration opt-in (pure; mirrors the W4-D4
/// opt-in shape). Either the `selfcal_enabled` TOML key or the
/// `DCENT_SELFCAL_ENABLED` env override enables it; default (neither) is
/// `false` — no session is ever constructed and the post-gate path is
/// byte-identical to today (pinned by test). The env is read by the daemon
/// side (lab-compiled `lab_env` in capsules — same surface class as W4-D4;
/// the TOML key is the operator product surface).
pub fn selfcal_enabled_effective(config_enabled: bool, env_value: Option<&str>) -> bool {
    config_enabled
        || env_value
            .map(crate::config::env_flag_is_truthy)
            .unwrap_or(false)
}

// ===================================================================
// Tier / verdict / refusal types
// ===================================================================

/// Capability tier resolved per boot from the existing capability table +
/// live authority (E2 §4.3). No new capability field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfCalTier {
    /// Measured watts + V actuation capability (today: `bm1387-home-pic16`).
    Full,
    /// Measured watts, no V capability — c_eff + thermal + cliff, F-only
    /// widen; no V-floor.
    MeasuredFreqOnly,
    /// No measured authority (C1-F4): c_eff commissioning REFUSED outright
    /// (prior + family derate stays); commissioning partial and tagged
    /// honestly.
    EstimateRefused,
}

impl SelfCalTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::MeasuredFreqOnly => "measured_freq_only",
            Self::EstimateRefused => "estimate_refused",
        }
    }

    /// True when this tier requires a MEASURED (PMBus/ADC) power feed for
    /// c_eff commissioning.
    pub fn needs_measured_feed(self) -> bool {
        matches!(self, Self::Full | Self::MeasuredFreqOnly)
    }

    /// True when S4 may include the V-floor descent ladder.
    pub fn v_widen_capable(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Feed verdict recorded continuously from S1 onward (E2 §2.4 / §1.3
/// `power.authority.verdict`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedVerdict {
    #[default]
    Trusted,
    Stuck,
    Lag,
    Lie,
    /// Both measured feeds (PMBus + ADC) disagree > 10% sustained — both
    /// are marked suspect and calibration refuses (E2 §2.4).
    Disagree,
    None,
}

impl FeedVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Stuck => "stuck",
            Self::Lag => "lag",
            Self::Lie => "lie",
            Self::Disagree => "disagree",
            Self::None => "none",
        }
    }
}

/// Terminal refusal reasons (E2 §1.2 / §3.3) — surfaced verbatim with the
/// same honesty as `NotTunableReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    Timeout,
    NoAuthoritativeFeed,
    FitRejected,
    Holdout,
    FeedStuck,
    FeedLag,
    FeedLie,
    Aborted,
}

impl RefusalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::NoAuthoritativeFeed => "no-authoritative-feed",
            Self::FitRejected => "fit-rejected",
            Self::Holdout => "holdout",
            Self::FeedStuck => "feed_stuck",
            Self::FeedLag => "feed_lag",
            Self::FeedLie => "feed_lie",
            Self::Aborted => "aborted",
        }
    }
}

impl std::fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "selfcal refused: {}", self.as_str())
    }
}

/// Why a recal (R) session was scheduled (E2 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecalCause {
    AgingEma,
    ThermalDrift,
    CEffResidualBreach,
    DivergenceWatchdog,
    CoolingMediumChange,
    Operator,
}

impl RecalCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgingEma => "aging_ema",
            Self::ThermalDrift => "thermal_drift",
            Self::CEffResidualBreach => "c_eff_residual_breach",
            Self::DivergenceWatchdog => "divergence_watchdog",
            Self::CoolingMediumChange => "cooling_medium_change",
            Self::Operator => "operator",
        }
    }
}

// ===================================================================
// Tick input / actions
// ===================================================================

/// One chain's operating point for a tick. `voltage_v` MUST be the
/// readback-VERIFIED rail (never commanded-but-unverified); `mean_freq_mhz`
/// is the live mean per-chip frequency from the dispatcher's map.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChainOperatingPoint {
    pub chain_id: u8,
    pub chip_count: u16,
    pub voltage_v: f64,
    pub mean_freq_mhz: f64,
}

impl ChainOperatingPoint {
    /// x-term: sum over chips of V^2 * f (V^2 * MHz) — the through-origin
    /// regressor of E2 §2.1.
    pub fn v_squared_f(&self) -> f64 {
        self.voltage_v * self.voltage_v * self.mean_freq_mhz * self.chip_count as f64
    }
}

/// Outcome of the last widen probe, fed back on the NEXT tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    FreqApplied { at_mhz: u16 },
    VoltVerified { at_mv: u16 },
    /// Envelope refusal — a NORMAL terminal stop (no write happened); the
    /// session drops that probe point, it does not abort.
    GuardRefused,
    /// Readback mismatch / far-off / persistent verify error — the W4-D4
    /// failsafe class. Aborts + reverts the session.
    ReadbackLie,
    /// Dispatcher failed to apply/ack — same handling as a failsafe.
    DispatchFailed,
}

/// One injected tick (no clock — the caller supplies all time). The power
/// samples are OWNED copies: the tick is a 5 s-cadence snapshot value, and
/// owning them keeps the whole tick constructible in one expression (host
/// tests plant feeds without lifetime gymnastics).
#[derive(Debug, Clone)]
pub struct SelfCalTick<'a> {
    /// Wall-clock Unix seconds (records only — never used for FSM logic).
    pub now_unix_s: u64,
    /// Session-elapsed seconds (the injected FSM clock).
    pub session_elapsed_s: u64,
    /// First-boot gate state — S0 stays parked while closed.
    pub gate_open: bool,
    /// Best available power sample (`PowerAuthoritySample::prefer`
    /// ordering; PMBus > ADC).
    pub sample: Option<PowerAuthoritySample>,
    /// Second measured feed when both PMBus and ADC exist (E2 §2.4
    /// dual-feed disagreement detection). `None` when there is only one.
    pub sample_alt: Option<PowerAuthoritySample>,
    /// Per-chain operating points (verified rails + live frequencies).
    pub chain_points: &'a [ChainOperatingPoint],
    /// Board temperature (deg C) if fresh this tick.
    pub board_temp_c: Option<f64>,
    /// Fan PWM (%) context — recorded for the thermal fit, never commanded.
    pub fan_pwm_pct: Option<f64>,
    /// Rolling pool acceptance (the StepUpGate signal, reused as a
    /// load-health qualifier). `None` = no evidence yet.
    pub acceptance_pct: Option<f64>,
    /// External command-epoch counter (watt/setpoint/night/curtail
    /// commands each bump it).
    pub command_epoch: u64,
    /// Did the commanded state change by >= 1 PLL step since the last tick
    /// (self-cal probe OR daemon-side)? Drives STUCK/LAG detection and the
    /// thermal step-window collection.
    pub commanded_step: bool,
    /// StepUpGate verdict for S4 abort (gate failure -> abort+revert).
    pub step_up_gate_pass: bool,
    /// HAL identity stability (chain enumerate / dsPIC fw byte). Any
    /// surprise mid-session aborts to safe-stock.
    pub identity_stable: bool,
}

impl<'a> SelfCalTick<'a> {
    pub fn bare(session_elapsed_s: u64) -> Self {
        Self {
            now_unix_s: 1_791_200_000 + session_elapsed_s,
            session_elapsed_s,
            gate_open: true,
            sample: None,
            sample_alt: None,
            chain_points: &[],
            board_temp_c: None,
            fan_pwm_pct: None,
            acceptance_pct: None,
            command_epoch: 0,
            commanded_step: false,
            step_up_gate_pass: true,
            identity_stable: true,
        }
    }
}

/// A probe intent the wiring must execute through the existing W4-D4
/// actuation path (guard FIRST, then guarded SET, then readback VERIFY; one
/// domain per tick; never simultaneous V and F).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidenProbe {
    /// F-widen point (MHz) — always clamped to F_class at plan time.
    FreqPoint { chain_id: u8, target_mhz: u16 },
    /// V-floor descent (mV) — descent-only, one domain per tick, step
    /// clamped [10, 50] mV, envelope floor stop.
    VoltDescent { chain_id: u8, target_mv: u16 },
}

/// Commission payload — the wiring persists this as the next store
/// generation and logs `SelfCalCommissioned`.
#[derive(Debug, Clone, PartialEq)]
pub struct Commission {
    pub generation: u64,
    pub tier: SelfCalTier,
    /// Usable (plausibility-clamped) c_eff. For the `estimate_refused`
    /// tier this is the UNCHANGED family prior — the derate stays.
    pub c_eff: f64,
    /// Raw fitted c_eff / family prior (audit; a value outside
    /// [0.5, 2.0] means the clamp bound the use of this fit).
    pub prior_ratio: f64,
    pub r_squared: f64,
    pub n_samples: usize,
    pub single_rail: bool,
    pub n_freq_points: usize,
    pub n_volt_points: usize,
    pub feed_verdict: FeedVerdict,
    /// Divergence of the measured level from the prior prediction
    /// (percent) — surfaced per unit (O1 (d)) so a fleet-side outlier is
    /// visible. For an in-band consistent lie this is the honest
    /// commissioned-with-clamp residual (C6-F3).
    pub divergence_pct: f64,
    pub thermal: Option<ThermalFit>,
    pub provisional_until_unix_s: u64,
    pub commissioned_at_unix_s: u64,
}

/// What the FSM wants the wiring to do after this tick. A `Refused` action
/// implies the board is (back) at the variant safe-stock point; call
/// [`Session::needs_revert`] to know whether an explicit guarded restore is
/// required (S4 aborts).
#[derive(Debug, Clone, PartialEq)]
pub enum SelfCalAction {
    /// Nothing to do.
    None,
    /// Session parked (gate closed / deferred); board stays at safe-stock.
    Park(&'static str),
    ObserveProgress { admitted: usize, needed: usize },
    HoldoutProgress { samples: usize, needed: usize },
    /// Execute one probe; feed the outcome back on the next tick.
    WidenProbe(WidenProbe),
    /// Commissioned — persist the store generation + event.
    Commissioned(Box<Commission>),
    /// Provisional residual breach — drop the calibrated c_eff from
    /// allocation (family derate returns), power tier marked refused,
    /// schedule recal. NOT a hardware event.
    ProvisionalBreach { residual_pct: f64 },
    /// Terminal refusal — board at safe-stock; surface verbatim + persist
    /// the refusal + event. Never blocks the frequency-only TABS
    /// lifecycle.
    Refused(RefusalReason),
}

// ===================================================================
// Feed detectors (E2 §2.4) — STUCK / LAG / LIE
// ===================================================================

#[derive(Debug, Clone, Copy)]
struct FeedSampleRecord {
    watts: f64,
    x: f64,
    commanded_step: bool,
}

/// Continuous stuck/lag/lie detection over the raw sample stream (every
/// sample from S1 onward, quasi-steady or not — the detectors must SEE the
/// raw feed; admission filtering happens separately).
#[derive(Debug, Clone, Default)]
pub struct FeedWatch {
    history: VecDeque<FeedSampleRecord>,
    /// Measured step->response-onset delays (seconds).
    step_delays: Vec<f64>,
    /// Pending (unanswered) commanded step: (t, watts at step).
    pending_step: Option<(f64, f64)>,
    /// |dP_meas/dP_pred - 1| per excitation.
    excitation_devs: Vec<f64>,
    /// P_meas / P_pred(prior) level ratios.
    level_ratios: Vec<f64>,
    /// Consecutive ticks where both measured feeds disagreed > 10%.
    /// Not reset when the alternate feed is absent (only when the feeds
    /// agree) — fail-closed per E2 §2.4.
    disagree_streak: u32,
    last_verdict: FeedVerdict,
}

impl FeedWatch {
    fn movement_threshold(watts: &[f64]) -> f64 {
        let mean = watts.iter().sum::<f64>() / watts.len().max(1) as f64;
        SELFCAL_STUCK_MIN_SPAN_W.max(SELFCAL_STUCK_SPAN_MEAS_FRACTION * mean.abs())
    }

    /// Feed a sample. `prior_c_eff` + `static_watts` drive the LIE
    /// detector's prediction.
    pub fn observe(
        &mut self,
        t_s: f64,
        watts: Option<f64>,
        x: f64,
        commanded_step: bool,
        prior_c_eff: f64,
        static_watts: f64,
    ) {
        let Some(watts) = watts else { return };
        let record = FeedSampleRecord {
            watts,
            x,
            commanded_step,
        };

        // --- LAG: align step time to response onset.
        if let Some((step_t, step_watts)) = self.pending_step {
            let mut window: Vec<f64> =
                self.history.iter().map(|s| s.watts).collect::<Vec<_>>();
            window.push(step_watts);
            window.push(watts);
            let threshold = Self::movement_threshold(&window);
            if (watts - step_watts).abs() > threshold {
                self.step_delays.push(t_s - step_t);
                self.pending_step = None;
            }
        }
        if commanded_step {
            self.pending_step = Some((t_s, watts));
        }

        // --- LIE: excitation deltas + level ratio against the prior.
        if let Some(prev) = self.history.back() {
            let dx = x - prev.x;
            if dx.abs() > 0.005 * x.max(f64::EPSILON) {
                let dp_pred = prior_c_eff * dx;
                if dp_pred.abs() > 1e-9 {
                    self.excitation_devs
                        .push(((watts - prev.watts) / dp_pred - 1.0).abs());
                }
            }
        }
        let p_pred = prior_c_eff * x + static_watts;
        if p_pred > 1e-9 && watts > 0.0 {
            self.level_ratios.push(watts / p_pred);
        }

        self.history.push_back(record);
        while self.history.len() > SELFCAL_STUCK_WINDOW_SAMPLES.max(64) {
            self.history.pop_front();
        }

        self.last_verdict = self.compute_verdict();
    }

    /// Feed the dual-measured-feed disagreement detector (E2 §2.4: both
    /// PMBus and ADC existing and disagreeing > 10% sustained marks BOTH
    /// suspect — calibration refuses).
    pub fn observe_dual_feeds(
        &mut self,
        primary: Option<&PowerAuthoritySample>,
        alt: Option<&PowerAuthoritySample>,
    ) {
        if let (Some(p), Some(a)) = (primary, alt) {
            if p.kind.is_measured() && a.kind.is_measured() {
                let hi = p.board_watts.max(a.board_watts);
                if hi > 0.0
                    && (p.board_watts - a.board_watts).abs() / hi
                        > SELFCAL_DUAL_FEED_DISAGREE_PCT / 100.0
                {
                    self.disagree_streak += 1;
                } else {
                    self.disagree_streak = 0;
                }
            }
        }
    }

    fn compute_verdict(&self) -> FeedVerdict {
        // Dual-feed disagreement: BOTH measured feeds are suspect (E2
        // §2.4 closing rule).
        if self.disagree_streak >= SELFCAL_DUAL_FEED_DISAGREE_MIN_TICKS {
            return FeedVerdict::Disagree;
        }

        // STUCK: >= 12 consecutive samples, P-span under the movement
        // threshold, while the commanded state changed by >= 1 PLL step
        // inside the window. The excitation condition is load-bearing:
        // pure stillness at a fixed operating point is NOT stuck.
        if self.history.len() >= SELFCAL_STUCK_WINDOW_SAMPLES {
            let window: Vec<FeedSampleRecord> = self
                .history
                .iter()
                .rev()
                .take(SELFCAL_STUCK_WINDOW_SAMPLES)
                .copied()
                .collect();
            let any_step = window.iter().any(|s| s.commanded_step);
            let watts: Vec<f64> = window.iter().map(|s| s.watts).collect();
            let min = watts.iter().cloned().fold(f64::INFINITY, f64::min);
            let max = watts.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
            if any_step && (max - min) < Self::movement_threshold(&watts) {
                return FeedVerdict::Stuck;
            }
        }

        // LAG: >= 2 measured step->onset delays; effective delay
        // d > max(30 s, 6 samples).
        if self.step_delays.len() >= 2 {
            let min_delay = self.lag_delay_s();
            // The sample period enters through the caller's threshold
            // check (6 samples at the observed cadence); the absolute
            // 30 s floor is the detector's half here.
            if min_delay > SELFCAL_LAG_MIN_DELAY_S {
                return FeedVerdict::Lag;
            }
        }

        // LIE (scale/bias): median |dP_meas/dP_pred - 1| over >= 3
        // excitations exceeds 0.5, OR the level ratio P_meas/P_prior sits
        // outside [0.5, 2.0]. In-band consistent lies (0.7x / 1.4x) are
        // deliberately NOT detected — they commission-with-clamp and the
        // residual is bounded + surfaced (C6-F3; O1).
        if self.excitation_devs.len() >= SELFCAL_LIE_MIN_EXCITATIONS {
            let mut devs = self.excitation_devs.clone();
            let median = median_of(&mut devs);
            if median > SELFCAL_LIE_MEDIAN_DEV_THRESHOLD {
                return FeedVerdict::Lie;
            }
        }
        if self.level_ratios.len() >= SELFCAL_LIE_MIN_SAMPLES_LEVEL {
            let mut ratios = self.level_ratios.clone();
            let median = median_of(&mut ratios);
            if !(SELFCAL_LIE_LEVEL_RATIO_MIN..=SELFCAL_LIE_LEVEL_RATIO_MAX).contains(&median) {
                return FeedVerdict::Lie;
            }
        }

        FeedVerdict::Trusted
    }

    /// Current verdict (last computed on `observe`).
    pub fn verdict(&self) -> FeedVerdict {
        self.last_verdict
    }

    /// The measured minimum step->onset delay (seconds).
    pub fn lag_delay_s(&self) -> f64 {
        self.step_delays
            .iter()
            .cloned()
            .fold(f64::INFINITY, f64::min)
    }

    /// True when the LAG verdict stands given the observed sample period
    /// (d > max(30 s, 6 samples)).
    pub fn lag_exceeds_threshold(&self, sample_period_s: f64) -> bool {
        if self.step_delays.len() < 2 {
            return false;
        }
        let min_delay = self.lag_delay_s();
        min_delay > SELFCAL_LAG_MIN_DELAY_S.max(SELFCAL_LAG_SAMPLE_EQUIV as f64 * sample_period_s)
    }

    /// The dwell (seconds) required at each operating point before a
    /// sample may be admitted (LAG handling: dwell 4x d).
    pub fn required_dwell_s(&self) -> u64 {
        if self.last_verdict == FeedVerdict::Lag {
            (SELFCAL_LAG_DWELL_FACTOR * self.lag_delay_s().max(0.0)) as u64
        } else {
            0
        }
    }

    /// The median level ratio seen so far (divergence reporting).
    pub fn median_level_ratio(&self) -> Option<f64> {
        if self.level_ratios.is_empty() {
            return None;
        }
        let mut ratios = self.level_ratios.clone();
        Some(median_of(&mut ratios))
    }
}

fn median_of(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    values[values.len() / 2]
}

// ===================================================================
// c_eff fit (E2 §2.1)
// ===================================================================

/// One admitted quasi-steady (x, p_dyn) sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FitSample {
    /// Sum over chains/chips of V^2 * f (V^2 * MHz).
    pub x: f64,
    /// Dynamic watts: measured watts - static overhead (V, T).
    pub p_dyn: f64,
}

/// Why a c_eff fit was rejected.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FitRejection {
    TooFewSamples { n: usize },
    TooFewFreqPoints { n: usize },
    NonFiniteIntermediate,
    MadOverDrop { dropped: usize, total: usize },
    LowRSquared { r_squared: f64 },
}

impl std::fmt::Display for FitRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooFewSamples { n } => {
                write!(f, "too few admitted samples ({n} < {SELFCAL_MIN_FIT_SAMPLES})")
            }
            Self::TooFewFreqPoints { n } => write!(
                f,
                "admitted samples span only {n} distinct PLL frequency points (< {SELFCAL_MIN_FREQ_POINTS}) — a single-point fit cannot distinguish silicon from a lying feed"
            ),
            Self::NonFiniteIntermediate => write!(f, "non-finite fit intermediate"),
            Self::MadOverDrop { dropped, total } => write!(
                f,
                "MAD outlier drop {dropped}/{total} exceeded the {}% floor",
                SELFCAL_MAX_MAD_DROP_FRACTION * 100.0
            ),
            Self::LowRSquared { r_squared } => write!(
                f,
                "R^2 {r_squared:.3} under the {SELFCAL_MIN_C_EFF_R_SQUARED} floor"
            ),
        }
    }
}

/// The fitted c_eff (plausibility-clamped for use, raw ratio for audit).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CEffFit {
    /// Usable c_eff — inside [0.5, 2.0]x the family prior by construction.
    pub c_eff: f64,
    /// Raw fitted c_eff (audit only).
    pub raw_c_eff: f64,
    /// raw / prior.
    pub prior_ratio: f64,
    pub r_squared: f64,
    pub n_samples: usize,
    pub n_dropped_outliers: usize,
    /// True when the fit spanned < 2 distinct verified rails — such a fit
    /// may NEVER be extrapolated across voltage (claims/audit field).
    pub single_rail: bool,
    /// True when the raw fit landed outside the plausibility band and the
    /// clamp bounded its use.
    pub clamped: bool,
}

/// Weighted least squares through origin per E2 §2.1:
/// `c_eff = Σ(xᵢyᵢ)/Σ(xᵢ²)`, MAD outlier rejection (drop |resid| > 3x MAD,
/// refit; > 10% dropped -> reject), R^2 >= 0.85 floor, [0.5, 2.0]x prior
/// plausibility clamp (the clamp is the safety bound — a fit outside the
/// band cannot be USED even if R^2 is high).
pub fn fit_c_eff(
    samples: &[FitSample],
    prior_c_eff: f64,
    distinct_rails: usize,
) -> Result<CEffFit, FitRejection> {
    if samples.len() < SELFCAL_MIN_FIT_SAMPLES {
        return Err(FitRejection::TooFewSamples {
            n: samples.len(),
        });
    }

    let (kept, n_dropped) = mad_filter(samples)?;

    let num: f64 = kept.iter().map(|s| s.x * s.p_dyn).sum();
    let den: f64 = kept.iter().map(|s| s.x * s.x).sum();
    if den <= 0.0 || !num.is_finite() || !den.is_finite() {
        return Err(FitRejection::NonFiniteIntermediate);
    }
    let raw = num / den;
    if !raw.is_finite() || raw <= 0.0 {
        return Err(FitRejection::NonFiniteIntermediate);
    }

    // Uncentered R^2 (correct for a through-origin fit): 1 - SS_res / Σy^2.
    let ss_res: f64 = kept.iter().map(|s| (s.p_dyn - raw * s.x).powi(2)).sum();
    let ss_tot: f64 = kept.iter().map(|s| s.p_dyn * s.p_dyn).sum();
    if ss_tot <= 1e-12 || !ss_res.is_finite() {
        return Err(FitRejection::NonFiniteIntermediate);
    }
    let r_squared = 1.0 - ss_res / ss_tot;
    if !r_squared.is_finite() {
        return Err(FitRejection::NonFiniteIntermediate);
    }
    if r_squared < SELFCAL_MIN_C_EFF_R_SQUARED {
        return Err(FitRejection::LowRSquared { r_squared });
    }

    let prior_ratio = raw / prior_c_eff;
    let clamped = !(SELFCAL_PRIOR_RATIO_MIN..=SELFCAL_PRIOR_RATIO_MAX).contains(&prior_ratio);
    let c_eff = prior_ratio.clamp(SELFCAL_PRIOR_RATIO_MIN, SELFCAL_PRIOR_RATIO_MAX) * prior_c_eff;

    Ok(CEffFit {
        c_eff,
        raw_c_eff: raw,
        prior_ratio,
        r_squared,
        n_samples: kept.len(),
        n_dropped_outliers: n_dropped,
        single_rail: distinct_rails < SELFCAL_MIN_RAIL_POINTS_V_TIER,
        clamped,
    })
}

/// MAD pass: compute residuals against the through-origin solve, drop
/// points whose deviation from the MEDIAN residual exceeds 3x MAD
/// (scaled), refit, repeat until stable. Rejects when > 10% of the
/// original set would be dropped. The deviation-from-median form is
/// load-bearing: an affine plant (scale lie, static mismatch) shifts ALL
/// residuals together — that is a fit-bias question for the plausibility
/// clamp, NOT an outlier signature, and must not drop the whole set.
fn mad_filter(samples: &[FitSample]) -> Result<(Vec<FitSample>, usize), FitRejection> {
    let mut kept: Vec<FitSample> = samples.to_vec();
    let mut dropped = 0usize;
    loop {
        let num: f64 = kept.iter().map(|s| s.x * s.p_dyn).sum();
        let den: f64 = kept.iter().map(|s| s.x * s.x).sum();
        if den <= 0.0 || !num.is_finite() || !den.is_finite() {
            return Err(FitRejection::NonFiniteIntermediate);
        }
        let c = num / den;
        let mut signed: Vec<f64> = kept.iter().map(|s| s.p_dyn - c * s.x).collect();
        let med = median_of(&mut signed);
        let mut devs: Vec<f64> = signed.iter().map(|r| (r - med).abs()).collect();
        let mad = median_of(&mut devs);
        if mad <= 1e-12 {
            break; // Residuals effectively identical — nothing to drop.
        }
        let cutoff = SELFCAL_MAD_OUTLIER_FACTOR * mad * 1.4826;
        let before = kept.len();
        kept.retain(|s| (s.p_dyn - c * s.x - med).abs() <= cutoff);
        if kept.len() == before {
            break;
        }
        dropped += before - kept.len();
        if dropped as f64 > SELFCAL_MAX_MAD_DROP_FRACTION * samples.len() as f64
            || kept.len() < SELFCAL_MIN_FIT_SAMPLES
        {
            return Err(FitRejection::MadOverDrop {
                dropped,
                total: samples.len(),
            });
        }
    }
    Ok((kept, dropped))
}

// ===================================================================
// Thermal RC fit (E2 §2.2)
// ===================================================================

/// One natural step-response window (the protocol never actuates FOR
/// thermal excitation). `samples` are (dt_seconds_since_step, temp_c)
/// points covering >= 90 s post-step; `step_power_delta_w` is the SIGNED
/// power step (+ up-step, − down-step) so the gain solve
/// `gain = (T_∞ − T₀)/ΔP` stays positive for both directions.
#[derive(Debug, Clone, PartialEq)]
pub struct ThermalWindow {
    pub up_step: bool,
    pub step_power_delta_w: f64,
    pub ambient_c: f64,
    pub samples: Vec<(f64, f64)>,
}

/// First-order board thermal fit.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ThermalFit {
    pub tau_board_s: f64,
    pub gain_c_per_w: f64,
    pub pwm_ref_pct: f64,
    pub fit_r2: f64,
    pub n_steps: usize,
}

impl Default for ThermalFit {
    fn default() -> Self {
        Self {
            tau_board_s: 0.0,
            gain_c_per_w: 0.0,
            pwm_ref_pct: 100.0,
            fit_r2: 0.0,
            n_steps: 0,
        }
    }
}

/// Fit `T(t) = T_∞ + (T₀ − T_∞)·e^(−t/τ)` by 1-D grid search over
/// τ ∈ [60, 3600] s with the linear (T_∞, T₀) solve closed inside each
/// grid point; the known sensor lag is deconvolved as a lead (the model is
/// evaluated at t + τ_sensor). Floors: R^2 >= 0.85 on EVERY window, τ in
/// range, gain ∈ (0, 0.5], window gain disagreement < 25% — otherwise the
/// thermal fit is refused (thermal_comp's fixed derate stays; this is NOT
/// a session refusal).
pub fn fit_thermal_rc(
    windows: &[ThermalWindow],
    pwm_ref_pct: f64,
    sensor_tau_s: f64,
) -> Option<ThermalFit> {
    if windows.len() < SELFCAL_THERMAL_MIN_WINDOWS {
        return None;
    }
    for w in windows {
        if w.samples.len() < 4 {
            return None;
        }
        let span = w.samples.last()?.0 - w.samples.first()?.0;
        if span < SELFCAL_THERMAL_MIN_WINDOW_SPAN_S {
            return None;
        }
    }

    let mut gains: Vec<f64> = Vec::new();
    let mut worst_r2 = f64::INFINITY;
    let mut tau_sum = 0.0;

    for window in windows {
        let (best_tau, best_r2, best_t_inf) = grid_search_tau(window, sensor_tau_s)?;
        if best_r2 < SELFCAL_THERMAL_MIN_R_SQUARED {
            return None;
        }
        let t0 = window.samples.first()?.1;
        let delta_inf = best_t_inf - t0;
        let gain = delta_inf / window.step_power_delta_w;        if !gain.is_finite()
            || gain <= SELFCAL_THERMAL_GAIN_MIN_C_PER_W
            || gain > SELFCAL_THERMAL_GAIN_MAX_C_PER_W
        {
            return None;
        }
        gains.push(gain);
        worst_r2 = worst_r2.min(best_r2);
        tau_sum += best_tau;
    }

    // Window gain agreement < 25% — else the board is not first-order
    // today (a misdeclared medium often presents this way; O2).
    let g_min = gains.iter().cloned().fold(f64::INFINITY, f64::min);
    let g_max = gains.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    if g_min <= 0.0 || (g_max - g_min) / g_min * 100.0 > SELFCAL_THERMAL_GAIN_DISAGREEMENT_MAX_PCT
    {
        return None;
    }

    Some(ThermalFit {
        tau_board_s: tau_sum / windows.len() as f64,
        gain_c_per_w: gains.iter().sum::<f64>() / gains.len() as f64,
        pwm_ref_pct,
        fit_r2: worst_r2,
        n_steps: windows.len(),
    })
}

/// Grid search τ with the closed-form 2-parameter linear solve for
/// T(t) = T∞·(1 − e^(−t/τ)) + T₀·e^(−t/τ) at each grid point.
fn grid_search_tau(window: &ThermalWindow, sensor_tau_s: f64) -> Option<(f64, f64, f64)> {
    let mut best: Option<(f64, f64, f64)> = None; // (tau, r2, t_inf)
    let mut tau = SELFCAL_THERMAL_TAU_MIN_S;
    while tau <= SELFCAL_THERMAL_TAU_MAX_S {
        let mut a11 = 0.0;
        let mut a12 = 0.0;
        let mut a22 = 0.0;
        let mut b1 = 0.0;
        let mut b2 = 0.0;
        for &(t, temp) in &window.samples {
            let decay = (-(t + sensor_tau_s) / tau).exp();
            let basis_inf = 1.0 - decay;
            let basis_t0 = decay;
            a11 += basis_inf * basis_inf;
            a12 += basis_inf * basis_t0;
            a22 += basis_t0 * basis_t0;
            b1 += basis_inf * temp;
            b2 += basis_t0 * temp;
        }
        let det = a11 * a22 - a12 * a12;
        if det.abs() > 1e-12 {
            let t_inf = (a22 * b1 - a12 * b2) / det;
            let t0 = (a11 * b2 - a12 * b1) / det;
            let mean =
                window.samples.iter().map(|s| s.1).sum::<f64>() / window.samples.len() as f64;
            let mut ss_res = 0.0;
            let mut ss_tot = 0.0;
            for &(t, temp) in &window.samples {
                let decay = (-(t + sensor_tau_s) / tau).exp();
                let pred = t_inf * (1.0 - decay) + t0 * decay;
                ss_res += (temp - pred).powi(2);
                ss_tot += (temp - mean).powi(2);
            }
            let r2 = if ss_tot > 1e-12 { 1.0 - ss_res / ss_tot } else { 0.0 };
            if best.map(|(_, br2, _)| r2 > br2).unwrap_or(true) {
                best = Some((tau, r2, t_inf));
            }
        }
        tau += 30.0;
    }
    best
}

// ===================================================================
// Cliff-anchor refinement (E2 §2.3)
// ===================================================================

/// A persisted per-chip error-cliff anchor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CliffAnchor {
    pub chain_id: u8,
    pub chip_index: u8,
    pub f_cliff_mhz: f64,
    pub steepness_k: f64,
    pub r_squared: f64,
    pub n_obs: usize,
    /// Board-temp band (min/max deg C) the anchor was fitted in; anchors
    /// are re-flagged (not deleted) when the live thermal context leaves
    /// it by > 10 deg C.
    pub temp_band_c: (f64, f64),
    /// Advisory flag: thermal context left the fitted band.
    #[serde(default)]
    pub outside_fitted_band: bool,
}

/// One TABS-derived cliff observation offered for refinement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CliffObservation {
    pub f_cliff_mhz: f64,
    pub r_squared: f64,
    pub n_obs: usize,
}

/// Refinement direction rule (E2 §2.3 b): the usable operating point is
/// `f_cliff − margin` (margin >= 1 PLL step). Refinement may LOWER the
/// margin-carrying f_cliff freely (more conservative is always allowed)
/// but may RAISE a persisted f_cliff only while R^2 >= 0.85 AND n_obs >= 5
/// AND the raised anchor stays below the stock-class ceiling F_class.
/// Returns `None` to KEEP the persisted anchor unchanged.
pub fn refine_cliff_anchor(
    persisted: Option<&CliffAnchor>,
    observed: &CliffObservation,
    f_class_mhz: f64,
) -> Option<CliffAnchor> {
    let Some(persisted) = persisted else {
        // No prior: accept an observation that itself satisfies the floors
        // (a first anchor may never sit above F_class).
        let accepted = observed.r_squared >= SELFCAL_MIN_C_EFF_R_SQUARED
            && observed.f_cliff_mhz <= f_class_mhz;
        return accepted.then(|| CliffAnchor {
            chain_id: 0,
            chip_index: 0,
            f_cliff_mhz: observed.f_cliff_mhz,
            steepness_k: 0.0,
            r_squared: observed.r_squared,
            n_obs: observed.n_obs,
            temp_band_c: (0.0, 0.0),
            outside_fitted_band: false,
        });
    };

    if observed.f_cliff_mhz < persisted.f_cliff_mhz {
        // Lowering is always allowed (more conservative).
        let mut next = persisted.clone();
        next.f_cliff_mhz = observed.f_cliff_mhz;
        next.r_squared = observed.r_squared;
        next.n_obs = observed.n_obs;
        return Some(next);
    }

    // Raise: floors + F_class ceiling.
    let allowed = observed.r_squared >= SELFCAL_MIN_C_EFF_R_SQUARED
        && observed.n_obs >= 5
        && observed.f_cliff_mhz <= f_class_mhz;
    allowed.then(|| {
        let mut next = persisted.clone();
        next.f_cliff_mhz = observed.f_cliff_mhz;
        next.r_squared = observed.r_squared;
        next.n_obs = observed.n_obs;
        next
    })
}

// ===================================================================
// Per-unit calibration store (E2 §1.3)
// ===================================================================

/// Canonical cooling-medium label round-trip (`CoolingMedium` carries no
/// serde; the labels match `CoolingMedium::parse_label`).
pub fn cooling_medium_label(medium: CoolingMedium) -> &'static str {
    match medium {
        CoolingMedium::Air => "air",
        CoolingMedium::Hydro => "hydro",
        CoolingMedium::Immersion => "immersion",
    }
}

pub fn parse_cooling_medium_label(label: &str) -> Option<CoolingMedium> {
    CoolingMedium::parse_label(label)
}

/// Store state (E2 §1.3 format: `Commissioned | Provisional | Refused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreState {
    Commissioned,
    Provisional,
    Refused,
}

/// Per-chain fitted power row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainPowerRow {
    pub chain_id: u8,
    pub c_eff: f64,
    pub prior_ratio: f64,
    pub r_squared: f64,
    pub n_samples: usize,
    pub n_freq_points: usize,
    pub n_volt_points: usize,
    pub single_rail: bool,
}

/// Authority provenance block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorityBlock {
    pub kind: String,
    pub source: String,
    /// trusted | stuck | lag | lie | none.
    pub verdict: String,
    pub divergence_pct: f64,
}

/// Commissioned power tier.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerBlock {
    /// full | measured_freq_only | estimate_refused.
    pub tier: String,
    pub per_chain: Vec<ChainPowerRow>,
    pub authority: AuthorityBlock,
}

/// Thermal block (zeros when the thermal fit was refused).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThermalBlock {
    pub tau_board_s: f64,
    pub gain_c_per_w: f64,
    pub pwm_ref_pct: f64,
    pub fit_r2: f64,
    pub n_steps: usize,
}

impl Default for ThermalBlock {
    fn default() -> Self {
        Self {
            tau_board_s: 0.0,
            gain_c_per_w: 0.0,
            pwm_ref_pct: 100.0,
            fit_r2: 0.0,
            n_steps: 0,
        }
    }
}

impl ThermalBlock {
    pub fn from_fit(fit: &ThermalFit) -> Self {
        Self {
            tau_board_s: fit.tau_board_s,
            gain_c_per_w: fit.gain_c_per_w,
            pwm_ref_pct: fit.pwm_ref_pct,
            fit_r2: fit.fit_r2,
            n_steps: fit.n_steps,
        }
    }

    pub fn fitted(&self) -> bool {
        self.n_steps >= SELFCAL_THERMAL_MIN_WINDOWS && self.fit_r2 >= SELFCAL_THERMAL_MIN_R_SQUARED
    }
}

/// Provisional-watch block.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProvisionalBlock {
    pub until_unix_s: u64,
    pub residual_ema: f64,
    pub breaches: u32,
}

impl Default for ProvisionalBlock {
    fn default() -> Self {
        Self {
            until_unix_s: 0,
            residual_ema: 0.0,
            breaches: 0,
        }
    }
}

/// One recorded refusal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefusalRecord {
    pub at_unix_s: u64,
    pub reason: String,
}

/// The per-UNIT calibration store (E2 §1.3). Written exclusively via
/// `durable_json::write_pretty` (stage unique sibling -> fsync -> atomic
/// replace -> fsync parent; 0600; symlink refused; 8 MB cap). The store is
/// tens of KB — bounded history of 8 generations. `generation` is monotonic
/// so a stale duplicate is detectable. Unit truth NEVER becomes a shipped
/// default or fleet preset (C2-F2); the store never enters
/// `dcentrald-silicon-profiles`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UnitCalibrationStore {
    pub schema_version: u32,
    pub generation: u64,
    pub hardware_fingerprint: AutotunerHardwareFingerprint,
    pub cooling_medium: String,
    pub state: StoreState,
    pub commissioned_at_unix_s: Option<u64>,
    pub power: PowerBlock,
    pub thermal: ThermalBlock,
    pub cliff_anchors: Vec<CliffAnchor>,
    pub provisional: ProvisionalBlock,
    pub refusals: Vec<RefusalRecord>,
    pub history_generations: Vec<u64>,
}

impl Default for UnitCalibrationStore {
    fn default() -> Self {
        Self {
            schema_version: SELFCAL_STORE_SCHEMA_VERSION,
            generation: 0,
            hardware_fingerprint: AutotunerHardwareFingerprint {
                platform: None,
                chains: Vec::new(),
            },
            cooling_medium: cooling_medium_label(CoolingMedium::Air).to_string(),
            state: StoreState::Refused,
            commissioned_at_unix_s: None,
            power: PowerBlock {
                tier: SelfCalTier::EstimateRefused.as_str().to_string(),
                per_chain: Vec::new(),
                authority: AuthorityBlock {
                    kind: "unknown".to_string(),
                    source: "none".to_string(),
                    verdict: FeedVerdict::None.as_str().to_string(),
                    divergence_pct: 0.0,
                },
            },
            thermal: ThermalBlock::default(),
            cliff_anchors: Vec::new(),
            provisional: ProvisionalBlock::default(),
            refusals: Vec::new(),
            history_generations: Vec::new(),
        }
    }
}

impl UnitCalibrationStore {
    /// `<profile_path>/selfcal.json` (default `/data/dcent/selfcal.json`).
    pub fn path(profile_path: &Path) -> PathBuf {
        profile_path.join(SELFCAL_STORE_FILENAME)
    }

    pub fn load(path: impl AsRef<Path>) -> crate::Result<Option<Self>> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(path)?;
        let store: Self = serde_json::from_slice(&bytes)?;
        if store.schema_version != SELFCAL_STORE_SCHEMA_VERSION {
            // Unknown schema: do NOT apply; a cold self-cal session is the
            // honest answer (same path as fingerprint mismatch).
            return Ok(None);
        }
        Ok(Some(store))
    }

    /// Load + warm-start eligibility: fingerprint AND cooling medium must
    /// both match, and the store must hold a commissioned-or-provisional
    /// power tier. Any mismatch means the store is NOT applied and a cold
    /// self-cal session is scheduled (board-swap / medium-change evidence
    /// path — E2 §1.3, §3.2).
    pub fn load_warm_start_eligible(
        path: impl AsRef<Path>,
        fingerprint: &AutotunerHardwareFingerprint,
        medium: CoolingMedium,
    ) -> crate::Result<WarmStartDecision> {
        match Self::load(path)? {
            None => Ok(WarmStartDecision::ColdStart {
                reason: "no selfcal store",
            }),
            Some(store) => {
                if &store.hardware_fingerprint != fingerprint {
                    return Ok(WarmStartDecision::ColdStart {
                        reason: "fingerprint mismatch (board swap) — store not applied, cold \
                                 self-cal session scheduled",
                    });
                }
                if store.cooling_medium != cooling_medium_label(medium) {
                    return Ok(WarmStartDecision::ColdStart {
                        reason: "cooling-medium change — full cold recal (medium-fitted params \
                                 never transfer)",
                    });
                }
                match store.state {
                    StoreState::Commissioned | StoreState::Provisional => {
                        Ok(WarmStartDecision::WarmStart(store))
                    }
                    StoreState::Refused => Ok(WarmStartDecision::ColdStart {
                        reason: "store state Refused",
                    }),
                }
            }
        }
    }

    /// Consecutive refusals since the last commissioning — drives the
    /// auto-retry-once-then-operator-only rule (E2 §3.3: one automatic
    /// retry on next boot, then operator-command-only).
    pub fn consecutive_refusals(&self) -> usize {
        match self.commissioned_at_unix_s {
            Some(commissioned_at) => self
                .refusals
                .iter()
                .filter(|r| r.at_unix_s > commissioned_at)
                .count(),
            None => self.refusals.len(),
        }
    }

    /// True when `self` carries a strictly newer generation than `other`
    /// (stale-duplicate detection across torn writes — E2 §1.3: crash
    /// mid-commit leaves either the old or the new file, never a torn one;
    /// a stale duplicate is detectable by generation).
    pub fn is_newer_than(&self, other: &Self) -> bool {
        self.generation > other.generation
    }

    /// Bump to the next generation, appending the current one to the
    /// bounded history.
    pub fn next_generation(&mut self) -> u64 {
        if self.generation > 0 {
            self.history_generations.push(self.generation);
            let excess = self
                .history_generations
                .len()
                .saturating_sub(SELFCAL_HISTORY_GENERATIONS);
            if excess > 0 {
                self.history_generations.drain(0..excess);
            }
        }
        self.generation += 1;
        self.generation
    }

    /// Record a refusal and flip the store state to Refused.
    pub fn record_refusal(&mut self, at_unix_s: u64, reason: RefusalReason) {
        self.refusals.push(RefusalRecord {
            at_unix_s,
            reason: reason.as_str().to_string(),
        });
        self.state = StoreState::Refused;
    }

    /// Crash-durable publish via the mandated /data persistence
    /// discipline (stage -> fsync -> atomic replace -> fsync parent).
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> crate::Result<()> {
        crate::durable_json::write_pretty(path.as_ref(), self)
    }

    /// The commissioned per-unit c_eff, when the store's power tier may
    /// lift the `allocate_budget_safe` family derate (Provisional ->
    /// Commissioned only, and ONLY for a measured tier; the
    /// `estimate_refused` tier keeps prior + family derate — C1-F4).
    pub fn commissioned_c_eff(&self) -> Option<f64> {
        let measured_tier = self.power.tier == SelfCalTier::Full.as_str()
            || self.power.tier == SelfCalTier::MeasuredFreqOnly.as_str();
        if !measured_tier {
            return None;
        }
        match self.state {
            StoreState::Commissioned | StoreState::Provisional => {
                let row = self.power.per_chain.first()?;
                (row.c_eff.is_finite() && row.c_eff > 0.0).then_some(row.c_eff)
            }
            StoreState::Refused => None,
        }
    }
}

/// Outcome of the store warm-start check.
#[derive(Debug, Clone, PartialEq)]
pub enum WarmStartDecision {
    WarmStart(UnitCalibrationStore),
    ColdStart { reason: &'static str },
}

// ===================================================================
// The session FSM
// ===================================================================

/// Session construction inputs (resolved by the wiring at the
/// first-boot-gate exit).
#[derive(Debug, Clone)]
pub struct SessionInit {
    pub fingerprint: AutotunerHardwareFingerprint,
    pub medium: CoolingMedium,
    pub tier: SelfCalTier,
    /// Family CMOS prior (`MinerProfile.c_eff`).
    pub prior_c_eff: f64,
    /// Board static overhead estimate (watts) subtracted before the fit.
    pub static_watts: f64,
    /// Variant safe-stock nominal frequency (MHz).
    pub stock_nominal_mhz: u16,
    /// Variant envelope frequency ceiling (MHz).
    pub guard_freq_max_mhz: u16,
    /// Declared chain-rail band (mV) — the descent floor source (V tier).
    pub guard_chain_volt_mv: Option<(u16, u16)>,
    /// Verified entry rails per chain (mV) — the safe-stock verified rails.
    pub entry_rails_mv: Vec<(u8, u16)>,
    /// Preset step (MHz) for F probes (from the silicon preset table /
    /// config fallback).
    pub freq_probe_step_mhz: u16,
    pub started_at_unix_s: u64,
    /// R (recal) sessions: actuation-free by default, 15-min budget.
    pub is_recal: bool,
    pub recal_cause: Option<RecalCause>,
    /// Known sensor lag (seconds) for the thermal fit lead deconvolution.
    pub sensor_tau_s: f64,
}

impl SessionInit {
    /// The stock-class ceiling: `F_class = min(stock nominal, guard
    /// freq_max)` — self-cal may NEVER command above it (E2 §3.1.1).
    pub fn f_class_mhz(&self) -> u16 {
        self.stock_nominal_mhz.min(self.guard_freq_max_mhz)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum SessionState {
    /// S0 — gate-driven park (board runs variant safe-stock; zero
    /// actuation). The global watchdog does NOT run here.
    SafeStockParked,
    /// S1 — 10 min @ safe-stock, zero actuation, quasi-steady sampling.
    /// S2 FitCore is not a parked state: the fit is pure compute resolved
    /// INSIDE the S1 tick the moment the sample floors are met (E2 §1.2
    /// 60 s compute budget), so no `FitCore` variant exists to observe.
    Observe { s1_started_s: u64, retried: bool },
    /// S3 — holdout, still no actuation. (No retry variant: a holdout
    /// breach is a refusal — E2 §1.2.)
    ValidateHoldout { entered_s: u64 },
    /// S4 — bounded widen (F probes; optional capability-gated V descent).
    BoundedWiden { entered_s: u64 },
    /// S5 — commissioned; provisional residual watch until the window
    /// closes.
    Commissioned { provisional: bool },
    /// Terminal.
    Refused { reason: RefusalReason },
}

/// A collected quasi-steady sample.
#[derive(Debug, Clone, Copy)]
struct AdmittedSample {
    watts: f64,
    x: f64,
    freq_mhz: f64,
    rail_mv: u16,
}

#[derive(Debug, Clone, Default)]
struct WidenState {
    /// Planned F probe points (MHz), clamped to F_class at plan time.
    f_points_remaining: Vec<u16>,
    f_points_collected: Vec<u16>,
    /// Planned V descent targets (mV) per chain.
    v_ladder_remaining: Vec<(u8, u16)>,
    verified_rails: Vec<u16>,
    reverted: bool,
    /// Sustained thermal-transient tracker for the S4 abort.
    temp_slope_breach_since_s: Option<f64>,
}

/// The self-calibration supervisor session. Pure — drive it with
/// [`Session::tick`].
#[derive(Debug, Clone)]
pub struct Session {
    init: SessionInit,
    bounds: SelfCalBounds,
    state: SessionState,
    samples: Vec<AdmittedSample>,
    holdout: Vec<AdmittedSample>,
    /// Holdout residuals computed on the fitted model (percent).
    holdout_resid_pcts: Vec<f64>,
    fit: Option<CEffFit>,
    thermal_windows: Vec<ThermalWindow>,
    thermal_fit: Option<ThermalFit>,
    feed_watch: FeedWatch,
    last_epoch: Option<u64>,
    last_epoch_at_s: Option<f64>,
    last_step_at_s: Option<f64>,
    last_measured_at_s: Option<f64>,
    last_tick_s: Option<f64>,
    sample_period_s: f64,
    temp_trace: VecDeque<(f64, f64)>,
    widen: WidenState,
    /// Probe awaiting an outcome (fed back on the next tick).
    pending_probe: Option<WidenProbe>,
    generation: u64,
    residual_ema: f64,
    breach_started_s: Option<f64>,
    provisional_until_unix_s: u64,
    refusals: Vec<RefusalRecord>,
    commissioned_at_unix_s: Option<u64>,
}

impl Session {
    pub fn new(init: SessionInit, bounds: SelfCalBounds) -> Self {
        Self {
            generation: 0,
            provisional_until_unix_s: 0,
            init,
            bounds,
            state: SessionState::SafeStockParked,
            samples: Vec::new(),
            holdout: Vec::new(),
            holdout_resid_pcts: Vec::new(),
            fit: None,
            thermal_windows: Vec::new(),
            thermal_fit: None,
            feed_watch: FeedWatch::default(),
            last_epoch: None,
            last_epoch_at_s: None,
            last_step_at_s: None,
            last_measured_at_s: None,
            last_tick_s: None,
            sample_period_s: 5.0,
            temp_trace: VecDeque::new(),
            widen: WidenState::default(),
            pending_probe: None,
            residual_ema: 0.0,
            breach_started_s: None,
            refusals: Vec::new(),
            commissioned_at_unix_s: None,
        }
    }

    pub fn state_label(&self) -> &'static str {
        match self.state {
            SessionState::SafeStockParked => "safe_stock_parked",
            SessionState::Observe { .. } => "observe",
            SessionState::ValidateHoldout { .. } => "validate_fit",
            SessionState::BoundedWiden { .. } => "bounded_widen",
            SessionState::Commissioned { provisional } => {
                if provisional {
                    "provisional"
                } else {
                    "commissioned"
                }
            }
            SessionState::Refused { .. } => "refused",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.state, SessionState::Refused { .. })
    }

    /// True while the session still owns pre-commissioning supervision
    /// (S0..S4) — the wiring's V-actuation single-writer consult.
    pub fn session_active(&self) -> bool {
        !matches!(
            self.state,
            SessionState::Refused { .. } | SessionState::Commissioned { .. }
        )
    }

    pub fn feed_verdict(&self) -> FeedVerdict {
        self.feed_watch.verdict()
    }

    pub fn init(&self) -> &SessionInit {
        &self.init
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// True when the wiring must restore the variant safe-stock point
    /// (S4 abort paths — the board may be sitting on a probe point).
    pub fn needs_revert(&self) -> bool {
        self.widen.reverted
            || matches!(
                self.state,
                SessionState::Refused {
                    reason: RefusalReason::Aborted | RefusalReason::Timeout
                }
            )
    }

    /// Recorded refusals (for the store refusal list).
    pub fn refusals(&self) -> &[RefusalRecord] {
        &self.refusals
    }

    /// Advance the FSM one tick. Exactly one action is returned.
    pub fn tick(&mut self, t: &SelfCalTick, outcome: Option<ProbeOutcome>) -> SelfCalAction {
        if let Some(temp) = t.board_temp_c {
            self.temp_trace.push_back((t.session_elapsed_s as f64, temp));
            while self
                .temp_trace
                .front()
                .is_some_and(|(ts, _)| t.session_elapsed_s as f64 - *ts > 600.0)
            {
                self.temp_trace.pop_front();
            }
        }

        // Track the sample period from consecutive ticks (LAG threshold).
        if let Some(last) = self.last_tick_s {
            if t.session_elapsed_s as f64 > last {
                self.sample_period_s = t.session_elapsed_s as f64 - last;
            }
        }
        self.last_tick_s = Some(t.session_elapsed_s as f64);

        // Identity surprise mid-session: abort to safe-stock (E2 §1.2
        // cross-cutting watchdog). The fingerprint is fixed for the
        // session's sample set.
        if !t.identity_stable && !self.is_terminal() {
            return self.refuse(RefusalReason::Aborted, t.now_unix_s);
        }

        // Command-epoch contract: every bump discards a 2-min trailing
        // window (samples inside it are simply not admitted); sleep/wake
        // edges are thermal step windows tagged by epoch and the pending
        // probe is dropped (the executor died).
        if let Some(prev) = self.last_epoch {
            if t.command_epoch != prev {
                self.last_epoch_at_s = Some(t.session_elapsed_s as f64);
                self.thermal_windows.clear();
                self.pending_probe = None;
            }
        }
        self.last_epoch = Some(t.command_epoch);

        let watts = t.sample.as_ref().map(|s| s.board_watts);
        let x_total: f64 = t.chain_points.iter().map(|p| p.v_squared_f()).sum();
        let mean_freq = if t.chain_points.is_empty() {
            0.0
        } else {
            t.chain_points.iter().map(|p| p.mean_freq_mhz).sum::<f64>()
                / t.chain_points.len() as f64
        };

        // The measured-gap watchdog clock advances ONLY on authoritative
        // samples (measured, or control-authoritative under the explicit
        // estimate-tier gate) — an Estimated/Unknown feed carrying watts
        // must NOT reset the "no authoritative feed for > 120 s" clock
        // (C1-F4; E2 §1.2 S1 watchdog).
        let authoritative_now = t
            .sample
            .as_ref()
            .map(|s| {
                s.kind.is_measured()
                    || (self.bounds.allow_estimate_tier && s.kind.is_control_authoritative())
            })
            .unwrap_or(false);
        if authoritative_now {
            self.last_measured_at_s = Some(t.session_elapsed_s as f64);
        }

        // Feed detectors run continuously from S1 onward (also in S3/S4).
        if !matches!(self.state, SessionState::SafeStockParked) {
            self.feed_watch
                .observe_dual_feeds(t.sample.as_ref(), t.sample_alt.as_ref());
            self.feed_watch.observe(
                t.session_elapsed_s as f64,
                watts,
                x_total,
                t.commanded_step,
                self.init.prior_c_eff,
                self.init.static_watts,
            );
        }

        match self.state.clone() {
            SessionState::SafeStockParked => self.tick_s0(t, watts, x_total, mean_freq),
            SessionState::Observe { s1_started_s, retried } => {
                self.tick_s1(t, s1_started_s, retried, watts, x_total, mean_freq)
            }
            SessionState::ValidateHoldout { entered_s } => {
                self.tick_s3(t, entered_s, watts, x_total, mean_freq)
            }
            SessionState::BoundedWiden { entered_s } => {
                self.tick_s4(t, entered_s, outcome, watts, x_total, mean_freq)
            }
            SessionState::Commissioned { provisional } => {
                self.tick_s5(t, provisional, watts, x_total)
            }
            SessionState::Refused { .. } => SelfCalAction::None,
        }
    }

    fn tick_s0(
        &mut self,
        t: &SelfCalTick,
        watts: Option<f64>,
        x_total: f64,
        mean_freq: f64,
    ) -> SelfCalAction {
        if !t.gate_open {
            return SelfCalAction::Park("first-boot gate closed — safe-stock park");
        }
        // C1-F4: the estimate-refused tier NEVER commissions c_eff —
        // partial commissioning (prior + family derate stays), tagged
        // honestly. Everything else starts S1; the global watchdog clock
        // starts HERE (E2 §1.2).
        if self.init.tier == SelfCalTier::EstimateRefused {
            return self.commission_estimate_refused(t);
        }
        self.state = SessionState::Observe {
            s1_started_s: t.session_elapsed_s,
            retried: false,
        };
        self.admit_sample(t, watts, x_total, mean_freq);
        SelfCalAction::ObserveProgress {
            admitted: self.samples.len(),
            needed: self.bounds.observe_min_samples,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tick_s1(
        &mut self,
        t: &SelfCalTick,
        s1_started_s: u64,
        retried: bool,
        watts: Option<f64>,
        x_total: f64,
        mean_freq: f64,
    ) -> SelfCalAction {
        // Global safe-stock watchdog (starts when S1 starts) and the S1
        // wall budget (15 min; 25 with the retry).
        if t.session_elapsed_s.saturating_sub(s1_started_s) > self.bounds.timeout_s {
            return self.refuse(RefusalReason::Timeout, t.now_unix_s);
        }
        let budget = if retried {
            SELFCAL_S1_RETRY_BUDGET_S
        } else {
            SELFCAL_S1_OBSERVE_BUDGET_S
        };
        if t.session_elapsed_s.saturating_sub(s1_started_s) > budget {
            return self.refuse(RefusalReason::Timeout, t.now_unix_s);
        }

        // Measured-feed gap watchdog (estimate-tier fallback is a
        // config-gated downgrade, default OFF — C1-F4).
        if self.init.tier.needs_measured_feed() {
            let authoritative = t
                .sample
                .as_ref()
                .map(|s| {
                    s.kind.is_measured()
                        || (self.bounds.allow_estimate_tier
                            && s.kind.is_control_authoritative())
                })
                .unwrap_or(false);
            if !authoritative {
                let gap_start = self
                    .last_measured_at_s
                    .map(|last| last as u64)
                    .unwrap_or(s1_started_s);
                if t.session_elapsed_s.saturating_sub(gap_start)
                    > SELFCAL_MEASURED_FEED_MAX_GAP_S
                {
                    return self.refuse(RefusalReason::NoAuthoritativeFeed, t.now_unix_s);
                }
            }
        }

        // Feed verdicts from the continuous detectors.
        match self.feed_watch.verdict() {
            FeedVerdict::Lie => return self.refuse(RefusalReason::FeedLie, t.now_unix_s),
            FeedVerdict::Disagree => {
                // Both measured feeds suspect: no authoritative feed can
                // be trusted for calibration (E2 §2.4 closing rule).
                return self.refuse(RefusalReason::NoAuthoritativeFeed, t.now_unix_s);
            }
            FeedVerdict::Stuck => {
                // A stuck feed is rejected for calibration; no alternate
                // measured feed exists in a measured tier -> refuse.
                if self.init.tier.needs_measured_feed() {
                    return self.refuse(RefusalReason::FeedStuck, t.now_unix_s);
                }
            }
            FeedVerdict::Lag => {
                if !self.feed_watch.lag_exceeds_threshold(self.sample_period_s) {
                    // Sub-threshold lag: absorbed by the quasi-steady
                    // filter (treat as trusted).
                } else {
                    // Samples are admitted only after a dwell of 4x d; if
                    // the dwell cannot fit the remaining Observe budget ->
                    // Refused:feed_lag.
                    let dwell = self.feed_watch.required_dwell_s();
                    let elapsed_in_s1 = t.session_elapsed_s.saturating_sub(s1_started_s);
                    if elapsed_in_s1.saturating_add(dwell) > budget {
                        return self.refuse(RefusalReason::FeedLag, t.now_unix_s);
                    }
                }
            }
            FeedVerdict::Trusted | FeedVerdict::None => {}
        }

        self.admit_sample(t, watts, x_total, mean_freq);

        let feed_usable = match self.feed_watch.verdict() {
            FeedVerdict::Trusted | FeedVerdict::None => true,
            _ => false,
        };
        if self.samples.len() >= self.bounds.observe_min_samples && feed_usable {
            // ---- S2 FitCore (pure compute, resolved now) ----
            let rails: Vec<u16> = self
                .samples
                .iter()
                .map(|s| s.rail_mv)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let fit_result = {
                // Minimums (E2 §2.1): >= 8 admitted samples spanning >= 3
                // distinct PLL frequency points. A single-operating-point
                // fit is a level ratio, not a regression — it cannot
                // distinguish real silicon from a consistent lying feed,
                // so it is a fit floor, not a style preference.
                let distinct_freqs = self
                    .samples
                    .iter()
                    .map(|s| s.freq_mhz.round() as i64)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                if distinct_freqs < SELFCAL_MIN_FREQ_POINTS {
                    Err(FitRejection::TooFewFreqPoints {
                        n: distinct_freqs,
                    })
                } else {
                    let fit_samples: Vec<FitSample> = self
                        .samples
                        .iter()
                        .map(|s| FitSample {
                            x: s.x,
                            p_dyn: s.watts - self.init.static_watts,
                        })
                        .collect();
                    fit_c_eff(&fit_samples, self.init.prior_c_eff, rails.len())
                }
            };
            match fit_result {
                Ok(fit) => {
                    self.fit = Some(fit);
                    self.state = SessionState::ValidateHoldout {
                        entered_s: t.session_elapsed_s,
                    };
                    self.holdout.clear();
                    self.holdout_resid_pcts.clear();
                    SelfCalAction::HoldoutProgress {
                        samples: 0,
                        needed: SELFCAL_HOLDOUT_MIN_SAMPLES,
                    }
                }
                Err(rejection) => {
                    tracing::debug!(%rejection, "selfcal S2 fit floor failed");
                    if !retried {
                        // RETRY once with a fresh sample set (E2 §1.1). The
                        // retry budget (25 min) is measured from the ORIGINAL
                        // S1 start — "15 min (1 retry → 25 min total)" — and
                        // the global watchdog keeps its original anchor.
                        self.samples.clear();
                        self.state = SessionState::Observe {
                            s1_started_s,
                            retried: true,
                        };
                        SelfCalAction::ObserveProgress {
                            admitted: 0,
                            needed: self.bounds.observe_min_samples,
                        }
                    } else {
                        self.refuse(RefusalReason::FitRejected, t.now_unix_s)
                    }
                }
            }
        } else {
            SelfCalAction::ObserveProgress {
                admitted: self.samples.len(),
                needed: self.bounds.observe_min_samples,
            }
        }
    }

    fn tick_s3(
        &mut self,
        t: &SelfCalTick,
        entered_s: u64,
        watts: Option<f64>,
        x_total: f64,
        mean_freq: f64,
    ) -> SelfCalAction {
        if t.session_elapsed_s.saturating_sub(entered_s) > SELFCAL_S3_VALIDATE_BUDGET_S
            || t.session_elapsed_s > self.bounds.timeout_s
        {
            return self.refuse(RefusalReason::Timeout, t.now_unix_s);
        }
        // The holdout stream must keep measured authority.
        if self.init.tier.needs_measured_feed() {
            let authoritative = t
                .sample
                .as_ref()
                .map(|s| {
                    s.kind.is_measured()
                        || (self.bounds.allow_estimate_tier && s.kind.is_control_authoritative())
                })
                .unwrap_or(false);
            if !authoritative {
                return self.refuse(RefusalReason::Holdout, t.now_unix_s);
            }
        }
        if matches!(
            self.feed_watch.verdict(),
            FeedVerdict::Lie | FeedVerdict::Stuck | FeedVerdict::Disagree
        ) {
            return self.refuse(RefusalReason::Holdout, t.now_unix_s);
        }

        if let (Some(sample_watts), Some(fit)) = (watts, self.fit.as_ref()) {
            if self.quasi_steady(t) {
                let pred = fit.c_eff * x_total + self.init.static_watts;
                if pred > 1e-9 {
                    let resid_pct = ((sample_watts - pred) / pred).abs() * 100.0;
                    self.holdout_resid_pcts.push(resid_pct);
                    self.holdout.push(AdmittedSample {
                        watts: sample_watts,
                        x: x_total,
                        freq_mhz: mean_freq,
                        rail_mv: t
                            .chain_points
                            .first()
                            .map(|p| (p.voltage_v * 1000.0) as u16)
                            .unwrap_or(0),
                    });
                }
            }
        }

        if self.holdout_resid_pcts.len() >= SELFCAL_HOLDOUT_MIN_SAMPLES {
            let mean = self.holdout_resid_pcts.iter().sum::<f64>()
                / self.holdout_resid_pcts.len() as f64;
            let mut sorted = self.holdout_resid_pcts.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let p95_idx = ((sorted.len() as f64 - 1.0) * 0.95).round() as usize;
            let p95 = sorted[p95_idx.min(sorted.len() - 1)];
            if mean <= SELFCAL_HOLDOUT_MEAN_RESID_MAX_PCT
                && p95 <= SELFCAL_HOLDOUT_P95_RESID_MAX_PCT
            {
                // Holdout passed. V-capable tier -> S4 bounded widen; the
                // derate lift happens ONLY from Provisional onward.
                if self.init.tier.v_widen_capable() && !self.init.is_recal {
                    self.enter_s4(t);
                    return self.next_widen_probe(t);
                }
                return self.commission(t);
            }
            // Holdout breach -> Refused:holdout (E2 §1.2/§4.4 L2 — no
            // retry: the holdout IS the validation gate; a breach is a
            // refusal, "any doubt -> safe-stock + refusal").
            return self.refuse(RefusalReason::Holdout, t.now_unix_s);
        }

        SelfCalAction::HoldoutProgress {
            samples: self.holdout_resid_pcts.len(),
            needed: SELFCAL_HOLDOUT_MIN_SAMPLES,
        }
    }

    fn enter_s4(&mut self, t: &SelfCalTick) {
        let f_class = self.init.f_class_mhz();
        let nominal = self.init.stock_nominal_mhz.min(f_class);
        let step = self.init.freq_probe_step_mhz.max(1);
        let lower = nominal.saturating_sub(step).max(1);
        let upper = nominal.saturating_add(step).min(f_class);
        // Distinct planned points, every one <= F_class (widen-only:
        // upward in frequency only to the stock-class ceiling — NEVER
        // above; downward probes ground the fit at lower excitation).
        let mut points: Vec<u16> = vec![lower, nominal, upper];
        points.sort_unstable();
        points.dedup();
        points.retain(|p| *p <= f_class);

        // V descent ladder (Full tier only): one bounded step down from
        // each entry rail, clamped to [10, 50] mV and the declared
        // envelope floor (descent-only; readback-verified by the wiring).
        let mut ladder: Vec<(u8, u16)> = Vec::new();
        if let Some((lo, hi)) = self.init.guard_chain_volt_mv {
            for (chain_id, rail_mv) in &self.init.entry_rails_mv {
                let step_mv = SELFCAL_WIDEN_V_STEP_MAX_MV.min(20);
                let target = rail_mv.saturating_sub(step_mv).max(lo);
                if target < *rail_mv && target >= lo && target <= hi {
                    ladder.push((*chain_id, target));
                }
            }
        }

        self.widen = WidenState {
            f_points_remaining: points,
            f_points_collected: Vec::new(),
            v_ladder_remaining: ladder,
            verified_rails: self.init.entry_rails_mv.iter().map(|(_, mv)| *mv).collect(),
            reverted: false,
            temp_slope_breach_since_s: None,
        };
        self.state = SessionState::BoundedWiden {
            entered_s: t.session_elapsed_s,
        };
    }

    fn next_widen_probe(&mut self, t: &SelfCalTick) -> SelfCalAction {
        // Thermal step windows close when a new probe starts.
        self.close_thermal_window(t);

        // One probe per tick: F points first, then the V descent ladder.
        if let Some(target_mhz) = self.widen.f_points_remaining.first().copied() {
            let chain = self
                .init
                .entry_rails_mv
                .first()
                .map(|(c, _)| *c)
                .unwrap_or(0);
            self.pending_probe = Some(WidenProbe::FreqPoint {
                chain_id: chain,
                target_mhz,
            });
            return SelfCalAction::WidenProbe(WidenProbe::FreqPoint {
                chain_id: chain,
                target_mhz,
            });
        }
        if let Some((chain_id, target_mv)) = self.widen.v_ladder_remaining.first().copied() {
            self.pending_probe = Some(WidenProbe::VoltDescent {
                chain_id,
                target_mv,
            });
            return SelfCalAction::WidenProbe(WidenProbe::VoltDescent {
                chain_id,
                target_mv,
            });
        }

        // Planned excitation collected? F >= 3 points AND (V-incapable OR
        // >= 2 verified rails). A bounded-ladder shortfall (guards may
        // legitimately refuse probes) commissions what passed holdout —
        // refusing for a shortfall would make safe-stock the only
        // commissionable point, which is worse than an honest partial.
        self.commission(t)
    }

    fn tick_s4(
        &mut self,
        t: &SelfCalTick,
        entered_s: u64,
        outcome: Option<ProbeOutcome>,
        watts: Option<f64>,
        x_total: f64,
        _mean_freq: f64,
    ) -> SelfCalAction {
        if t.session_elapsed_s.saturating_sub(entered_s) > SELFCAL_S4_WIDEN_BUDGET_S
            || t.session_elapsed_s > self.bounds.timeout_s
        {
            return self.abort_and_revert(RefusalReason::Timeout, t.now_unix_s);
        }

        // StepUpGate failure -> abort+revert.
        if !t.step_up_gate_pass {
            return self.abort_and_revert(RefusalReason::Aborted, t.now_unix_s);
        }

        // Board-temp slope > 2 degC/min sustained 60 s -> abort+revert.
        if let Some(slope) = self.trailing_temp_slope_c_per_min() {
            if slope > SELFCAL_WIDEN_ABORT_TEMP_SLOPE_C_PER_MIN {
                let since = self
                    .widen
                    .temp_slope_breach_since_s
                    .unwrap_or(t.session_elapsed_s as f64);
                self.widen.temp_slope_breach_since_s = Some(since);
                if t.session_elapsed_s as f64 - since >= SELFCAL_WIDEN_ABORT_TEMP_SUSTAIN_S
                {
                    return self.abort_and_revert(RefusalReason::Aborted, t.now_unix_s);
                }
            } else {
                self.widen.temp_slope_breach_since_s = None;
            }
        }

        // Consume a probe outcome (exactly one probe in flight).
        if let Some(outcome) = outcome {
            let probe = self.pending_probe.take();
            match outcome {
                ProbeOutcome::FreqApplied { at_mhz } => {
                    self.widen.f_points_remaining.retain(|p| *p != at_mhz);
                    self.widen.f_points_collected.push(at_mhz);
                    // Record the widened point only when a real watts
                    // sample arrived with it (a missing sample must not
                    // poison the audit set with watts = 0).
                    if let Some(w) = watts {
                        self.samples.push(AdmittedSample {
                            watts: w,
                            x: x_total,
                            freq_mhz: at_mhz as f64,
                            rail_mv: self.widen.verified_rails.last().copied().unwrap_or(0),
                        });
                    }
                }
                ProbeOutcome::VoltVerified { at_mv } => {
                    self.widen.v_ladder_remaining.retain(|(_, mv)| *mv != at_mv);
                    if !self.widen.verified_rails.contains(&at_mv) {
                        self.widen.verified_rails.push(at_mv);
                    }
                }
                ProbeOutcome::GuardRefused => {
                    // Envelope floor = a NORMAL terminal stop for that
                    // axis; drop the pending probe and continue.
                    if let Some(probe) = probe {
                        match probe {
                            WidenProbe::FreqPoint { target_mhz, .. } => {
                                self.widen.f_points_remaining.retain(|p| *p != target_mhz);
                            }
                            WidenProbe::VoltDescent { target_mv, .. } => {
                                self.widen.v_ladder_remaining.retain(|(_, mv)| *mv != target_mv);
                            }
                        }
                    }
                }
                ProbeOutcome::ReadbackLie | ProbeOutcome::DispatchFailed => {
                    // W4-D4 failsafe classes: abort + revert (the wiring
                    // also runs the D4 failsafe ladder on the rail).
                    return self.abort_and_revert(RefusalReason::Aborted, t.now_unix_s);
                }
            }
        }

        self.next_widen_probe(t)
    }

    fn tick_s5(
        &mut self,
        t: &SelfCalTick,
        provisional: bool,
        watts: Option<f64>,
        x_total: f64,
    ) -> SelfCalAction {
        if !provisional {
            return SelfCalAction::None;
        }
        // Residual EMA on authoritative samples (E2 §3.1.4): breach
        // (> 15% sustained 30 min) drops the calibrated c_eff from
        // allocation (family derate returns) and schedules recal — NOT a
        // hardware event.
        let authoritative = t
            .sample
            .as_ref()
            .map(|s| s.kind.is_measured())
            .unwrap_or(false);
        if let (Some(sample_watts), Some(fit)) = (watts, self.fit.as_ref()) {
            if authoritative {
                let pred = fit.c_eff * x_total + self.init.static_watts;
                if pred > 1e-9 && sample_watts > 0.0 {
                    let resid_pct = ((sample_watts - pred) / pred).abs();
                    self.residual_ema = if self.residual_ema == 0.0 {
                        resid_pct
                    } else {
                        self.residual_ema * (1.0 - SELFCAL_RESIDUAL_EMA_ALPHA)
                            + resid_pct * SELFCAL_RESIDUAL_EMA_ALPHA
                    };
                    if self.residual_ema * 100.0 > SELFCAL_PROVISIONAL_BREACH_PCT {
                        let since = self
                            .breach_started_s
                            .unwrap_or(t.session_elapsed_s as f64);
                        self.breach_started_s = Some(since);
                        if t.session_elapsed_s as f64 - since
                            >= SELFCAL_PROVISIONAL_BREACH_SUSTAIN_S as f64
                        {
                            self.breach_started_s = None;
                            return SelfCalAction::ProvisionalBreach {
                                residual_pct: self.residual_ema * 100.0,
                            };
                        }
                    } else {
                        self.breach_started_s = None;
                    }
                }
            }
        }
        SelfCalAction::None
    }

    fn abort_and_revert(&mut self, reason: RefusalReason, now_unix_s: u64) -> SelfCalAction {
        self.widen.reverted = true;
        self.refuse(reason, now_unix_s)
    }

    fn refuse(&mut self, reason: RefusalReason, now_unix_s: u64) -> SelfCalAction {
        self.state = SessionState::Refused { reason };
        self.refusals.push(RefusalRecord {
            at_unix_s: now_unix_s,
            reason: reason.as_str().to_string(),
        });
        SelfCalAction::Refused(reason)
    }

    fn commission(&mut self, t: &SelfCalTick) -> SelfCalAction {
        let fit = self.fit.clone();
        self.generation += 1;
        self.commissioned_at_unix_s = Some(t.now_unix_s);
        let provisional_hours = self.bounds.provisional_h.max(1);
        self.provisional_until_unix_s = t.now_unix_s.saturating_add(provisional_hours * 3600);
        // The estimate-refused tier carries no residual watch (nothing
        // was commissioned to watch — prior stays).
        let provisional = self.init.tier != SelfCalTier::EstimateRefused;
        self.state = SessionState::Commissioned { provisional };

        let divergence_pct = self
            .feed_watch
            .median_level_ratio()
            .map(|r| (r - 1.0).abs() * 100.0)
            .unwrap_or(0.0);

        let (c_eff, prior_ratio, r_squared, n_samples, single_rail) = match fit.as_ref() {
            Some(f) => (f.c_eff, f.prior_ratio, f.r_squared, f.n_samples, f.single_rail),
            None => (
                self.init.prior_c_eff,
                1.0,
                0.0,
                self.samples.len(),
                true,
            ),
        };

        let distinct_freqs = self
            .samples
            .iter()
            .map(|s| s.freq_mhz as u64)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let distinct_rails = self
            .widen
            .verified_rails
            .iter()
            .copied()
            .chain(self.init.entry_rails_mv.iter().map(|(_, mv)| *mv))
            .collect::<std::collections::BTreeSet<u16>>()
            .len();

        let thermal = self.thermal_fit.clone();
        SelfCalAction::Commissioned(Box::new(Commission {
            generation: self.generation,
            tier: self.init.tier,
            c_eff,
            prior_ratio,
            r_squared,
            n_samples,
            single_rail,
            n_freq_points: distinct_freqs,
            n_volt_points: distinct_rails,
            feed_verdict: if self.init.tier == SelfCalTier::EstimateRefused {
                FeedVerdict::None
            } else {
                self.feed_watch.verdict()
            },
            divergence_pct,
            thermal,
            provisional_until_unix_s: self.provisional_until_unix_s,
            commissioned_at_unix_s: t.now_unix_s,
        }))
    }

    /// C1-F4 estimate-refused path: partial commissioning with the family
    /// prior unchanged — the store power tier is `estimate_refused`, so
    /// `commissioned_c_eff()` returns None (derate stays).
    fn commission_estimate_refused(&mut self, t: &SelfCalTick) -> SelfCalAction {
        self.state = SessionState::Commissioned { provisional: false };
        self.commission(t)
    }

    /// Quasi-steady admission filter (E2 §2.1): (a) feed verdict not
    /// currently stuck/lag-invalid, (b) board-temp slope < 1 degC/min over
    /// the trailing 60 s, (c) no command inside the trailing 2 min
    /// (command-epoch) nor inside the LAG dwell, (d) rolling acceptance
    /// >= 99%, (e) a measured (or explicitly-allowed) feed.
    fn quasi_steady(&self, t: &SelfCalTick) -> bool {
        match self.feed_watch.verdict() {
            FeedVerdict::Stuck | FeedVerdict::Lie | FeedVerdict::Disagree => return false,
            FeedVerdict::Lag => {
                if self.feed_watch.lag_exceeds_threshold(self.sample_period_s) {
                    return false;
                }
            }
            FeedVerdict::Trusted | FeedVerdict::None => {}
        }
        // (b) thermal slope over the trailing 60 s.
        if let Some(slope) = self.trailing_temp_slope_c_per_min() {
            if slope >= SELFCAL_TEMP_SLOPE_MAX_C_PER_MIN {
                return false;
            }
        }
        // (c) command-epoch blackout (+ LAG dwell when a lag verdict
        // stands).
        if let Some(epoch_at) = self.last_epoch_at_s {
            if t.session_elapsed_s as f64 - epoch_at < SELFCAL_COMMAND_EPOCH_BLACKOUT_S as f64 {
                return false;
            }
        }
        if let Some(step_at) = self.last_step_at_s {
            let dwell = if matches!(self.feed_watch.verdict(), FeedVerdict::Lag) {
                (SELFCAL_LAG_DWELL_FACTOR * self.feed_watch.lag_delay_s()) as f64
            } else {
                SELFCAL_COMMAND_EPOCH_BLACKOUT_S as f64
            };
            if t.session_elapsed_s as f64 - step_at < dwell {
                return false;
            }
        }
        // (d) rolling acceptance.
        if let Some(acceptance) = t.acceptance_pct {
            if acceptance < SELFCAL_MIN_ACCEPTANCE_PCT {
                return false;
            }
        }
        // (e) measured feed (estimate-tier admission needs the explicit
        // config gate).
        t.sample
            .as_ref()
            .map(|s| {
                s.kind.is_measured()
                    || (self.bounds.allow_estimate_tier && s.kind.is_control_authoritative())
            })
            .unwrap_or(false)
    }

    fn admit_sample(&mut self, t: &SelfCalTick, watts: Option<f64>, x_total: f64, mean_freq: f64) {
        if t.commanded_step {
            self.last_step_at_s = Some(t.session_elapsed_s as f64);
        }
        if t.sample.is_none() {
            return;
        }
        if !self.quasi_steady(t) {
            return;
        }
        let Some(watts) = watts else { return };
        if !(watts.is_finite() && watts > 0.0 && x_total > 0.0) {
            return;
        }
        let rail_mv = t
            .chain_points
            .first()
            .map(|p| (p.voltage_v * 1000.0) as u16)
            .unwrap_or(0);
        self.samples.push(AdmittedSample {
            watts,
            x: x_total,
            freq_mhz: mean_freq,
            rail_mv,
        });
    }

    fn trailing_temp_slope_c_per_min(&self) -> Option<f64> {
        if self.temp_trace.len() < 2 {
            return None;
        }
        let now_t = self.temp_trace.back()?.0;
        let window_start = now_t - SELFCAL_TEMP_SLOPE_WINDOW_S;
        let in_window: Vec<(f64, f64)> = self
            .temp_trace
            .iter()
            .filter(|(ts, _)| *ts >= window_start)
            .copied()
            .collect();
        if in_window.len() < 2 {
            return None;
        }
        let (t0, temp0) = in_window[0];
        let (t1, temp1) = *in_window.last().expect("non-empty");
        if t1 <= t0 {
            return None;
        }
        Some((temp1 - temp0) / (t1 - t0) * 60.0)
    }

    fn close_thermal_window(&mut self, t: &SelfCalTick) {
        // Materialize the trailing temperature trace since the last step
        // as a candidate window; the fit floors (>= 90 s span) decide
        // whether it is usable. Thermal excitation is NEVER actuated for.
        let Some(step_at) = self.last_step_at_s else {
            return;
        };
        let samples: Vec<(f64, f64)> = self
            .temp_trace
            .iter()
            .filter(|(ts, _)| *ts >= step_at)
            .map(|(ts, temp)| (*ts - step_at, *temp))
            .collect();
        if samples.len() >= 4 {
            self.thermal_windows.push(ThermalWindow {
                up_step: true,
                step_power_delta_w: (self.init.prior_c_eff
                    * self.init.freq_probe_step_mhz as f64)
                    .max(1.0),
                ambient_c: t.board_temp_c.unwrap_or(25.0),
                samples,
            });
            // Refit opportunistically; a refused fit just keeps the fixed
            // derate (thermal_comp remains the single writer of thermal
            // response).
            if self.thermal_windows.len() >= SELFCAL_THERMAL_MIN_WINDOWS {
                self.thermal_fit = fit_thermal_rc(
                    &self.thermal_windows,
                    t.fan_pwm_pct.unwrap_or(100.0),
                    self.init.sensor_tau_s,
                );
            }
        }
    }

    /// A snapshot for the runtime status surface.
    pub fn status(&self) -> SelfCalStatus {
        SelfCalStatus {
            state: self.state_label().to_string(),
            tier: self.init.tier.as_str().to_string(),
            feed_verdict: Some(self.feed_watch.verdict().as_str().to_string()),
            samples_admitted: self.samples.len(),
            samples_needed: self.bounds.observe_min_samples,
            holdout_samples: self.holdout_resid_pcts.len(),
            elapsed_s: self.last_tick_s.map(|s| s as u64).unwrap_or(0),
            refusal_reason: match &self.state {
                SessionState::Refused { reason } => Some(reason.as_str().to_string()),
                _ => None,
            },
            generation: (self.generation > 0).then_some(self.generation),
            commissioned_c_eff: self.fit.as_ref().map(|f| f.c_eff),
            prior_ratio: self.fit.as_ref().map(|f| f.prior_ratio),
            divergence_pct: self
                .feed_watch
                .median_level_ratio()
                .map(|r| (r - 1.0).abs() * 100.0),
            provisional: matches!(self.state, SessionState::Commissioned { provisional: true }),
        }
    }
}

/// Serde-facing runtime status block (surfaced verbatim in
/// `AutotunerRuntimeStatus.selfcal` with the same honesty as
/// `NotTunableReason`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SelfCalStatus {
    pub state: String,
    pub tier: String,
    pub feed_verdict: Option<String>,
    pub samples_admitted: usize,
    pub samples_needed: usize,
    pub holdout_samples: usize,
    pub elapsed_s: u64,
    pub refusal_reason: Option<String>,
    pub generation: Option<u64>,
    pub commissioned_c_eff: Option<f64>,
    pub prior_ratio: Option<f64>,
    pub divergence_pct: Option<f64>,
    pub provisional: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIOR_C_EFF: f64 = 0.000116; // BM1387 MinerProfile prior
    const STATIC_W: f64 = 30.0;
    const CHAIN_ID: u8 = 6;
    const CHIP_COUNT: u16 = 63;
    const RAIL_V: f64 = 8.8;
    const NOMINAL_MHZ: f64 = 600.0;

    fn test_fingerprint() -> AutotunerHardwareFingerprint {
        AutotunerHardwareFingerprint {
            platform: Some("am1-s9".to_string()),
            chains: vec![crate::state_persistence::ChainHardwareFingerprint {
                chain_id: CHAIN_ID,
                chip_id: 0x1387,
                chip_count: CHIP_COUNT as u8,
                eeprom_serial: Some("EEPROM-6".to_string()),
                eeprom_fingerprint: Some("i2c1-0x50:sha256:abcd".to_string()),
                dspic_fw_byte: Some(0x03),
            }],
        }
    }

    fn init(tier: SelfCalTier) -> SessionInit {
        SessionInit {
            fingerprint: test_fingerprint(),
            medium: CoolingMedium::Air,
            tier,
            prior_c_eff: PRIOR_C_EFF,
            static_watts: STATIC_W,
            stock_nominal_mhz: 600,
            guard_freq_max_mhz: 650,
            guard_chain_volt_mv: Some((8400, 9400)),
            entry_rails_mv: vec![(CHAIN_ID, 9000)],
            freq_probe_step_mhz: 25,
            started_at_unix_s: 1_791_200_000,
            is_recal: false,
            recal_cause: None,
            sensor_tau_s: SELFCAL_SENSOR_TAU_DEFAULT_S,
        }
    }

    fn bounds() -> SelfCalBounds {
        SelfCalBounds {
            timeout_s: 2700,
            observe_min_samples: 12,
            provisional_h: 24,
            allow_estimate_tier: false,
        }
    }

    fn point(freq_mhz: f64) -> ChainOperatingPoint {
        ChainOperatingPoint {
            chain_id: CHAIN_ID,
            chip_count: CHIP_COUNT,
            voltage_v: RAIL_V,
            mean_freq_mhz: freq_mhz,
        }
    }

    fn truth_watts(freq_mhz: f64) -> f64 {
        let p = point(freq_mhz);
        PRIOR_C_EFF * p.v_squared_f() + STATIC_W
    }

    fn tick_with(t_s: u64, watts: f64, points: &[ChainOperatingPoint]) -> SelfCalTick<'_> {
        SelfCalTick {
            sample: Some(crate::pmbus_power_sample(watts)),
            chain_points: points,
            ..SelfCalTick::bare(t_s)
        }
    }

    /// Natural operating-point wander across 3 distinct PLL points (the
    /// dispatcher's live mean per-chip frequency drifts; E2 §2.1 requires
    /// the admitted set to span >= 3 distinct points before a fit may
    /// pass — a single-point "fit" is a level ratio, not a regression).
    const WANDER_MHZ: [f64; 3] = [580.0, 600.0, 620.0];

    fn wander_freq(i: usize) -> f64 {
        WANDER_MHZ[i % WANDER_MHZ.len()]
    }

    /// Drive Observe with natural wander until the action stops being
    /// ObserveProgress (fit resolution / refusal).
    fn drive_observe(session: &mut Session, scale: f64, max_ticks: usize) -> Vec<SelfCalAction> {
        let mut actions = Vec::new();
        for i in 0..max_ticks {
            let t = i as u64 * 5;
            let f = wander_freq(i);
            let points = [point(f)];
            let action = session.tick(&tick_with(t, scale * truth_watts(f), &points), None);
            let observing = matches!(action, SelfCalAction::ObserveProgress { .. });
            actions.push(action);
            if !observing {
                break;
            }
        }
        actions
    }

    /// Drive the holdout to completion (fixed operating point).
    fn drive_holdout(session: &mut Session, scale: f64, max_ticks: usize) -> Vec<SelfCalAction> {
        let points = [point(NOMINAL_MHZ)];
        let mut actions = Vec::new();
        for i in 0..max_ticks {
            let t = i as u64 * 5;
            let action = session.tick(&tick_with(t, scale * truth_watts(NOMINAL_MHZ), &points), None);
            let holding = matches!(action, SelfCalAction::HoldoutProgress { .. });
            actions.push(action);
            if !holding {
                break;
            }
        }
        actions
    }

    #[test]
    fn default_off_no_session_from_default_config() {
        let config = AutoTunerConfig::default();
        assert!(!config.selfcal_enabled, "TOML default must be OFF");
        assert!(!selfcal_enabled_effective(false, None));
        assert!(!selfcal_enabled_effective(false, Some("0")));
        assert!(!selfcal_enabled_effective(false, Some("off")));
        assert!(selfcal_enabled_effective(true, None), "TOML key enables");
        assert!(selfcal_enabled_effective(false, Some("1")), "truthy env enables");
        assert!(selfcal_enabled_effective(false, Some("on")));
        let bounds = SelfCalBounds::from_config(&config);
        assert_eq!(bounds.timeout_s, SELFCAL_TIMEOUT_DEFAULT_S);
        assert_eq!(
            bounds.observe_min_samples as u64,
            SELFCAL_OBSERVE_MIN_SAMPLES_DEFAULT
        );
        assert_eq!(bounds.provisional_h, SELFCAL_PROVISIONAL_DEFAULT_H);
        assert!(!bounds.allow_estimate_tier);
    }


    #[test]
    fn gate_closed_parks_in_safe_stock() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut t = tick_with(0, truth_watts(NOMINAL_MHZ), &points);
        t.gate_open = false;
        assert!(matches!(
            session.tick(&t, None),
            SelfCalAction::Park("first-boot gate closed — safe-stock park")
        ));
        assert_eq!(session.state_label(), "safe_stock_parked");
    }

    #[test]
    fn truthful_feed_commissions_full_session_within_watchdog() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        drive_observe(&mut session, 1.0, 40);
        assert_eq!(
            session.state_label(),
            "validate_fit",
            "fit passed -> holdout"
        );
        let holdout_actions = drive_holdout(&mut session, 1.0, 80);
        assert!(
            holdout_actions
                .iter()
                .any(|a| matches!(a, SelfCalAction::WidenProbe(_))),
            "Full tier enters S4 after holdout: {:?}",
            holdout_actions.last()
        );
        // S4: drive probes to completion, tracking the live plant point.
        let mut current_mhz = NOMINAL_MHZ;
        let mut t_s = 400u64;
        loop {
            let points = [point(current_mhz)];
            let tick = tick_with(t_s, truth_watts(current_mhz), &points);
            let action = session.tick(&tick, None);
            match &action {
                SelfCalAction::WidenProbe(WidenProbe::FreqPoint { target_mhz, .. }) => {
                    current_mhz = *target_mhz as f64;
                    let points2 = [point(current_mhz)];
                    let t2 = tick_with(t_s + 5, truth_watts(current_mhz), &points2);
                    // The outcome-feeding tick may itself commission (last
                    // planned point) — that action is the session's result.
                    if matches!(
                        session.tick(&t2, Some(ProbeOutcome::FreqApplied { at_mhz: *target_mhz })),
                        SelfCalAction::Commissioned(_)
                    ) {
                        break;
                    }
                }
                SelfCalAction::WidenProbe(WidenProbe::VoltDescent { target_mv, .. }) => {
                    let points2 = [point(current_mhz)];
                    let t2 = tick_with(t_s + 5, truth_watts(current_mhz), &points2);
                    if matches!(
                        session.tick(&t2, Some(ProbeOutcome::VoltVerified { at_mv: *target_mv })),
                        SelfCalAction::Commissioned(_)
                    ) {
                        break;
                    }
                }
                SelfCalAction::Commissioned(_) => break,
                other => panic!("unexpected action driving S4: {other:?}"),
            }
            t_s += 10;
            assert!(t_s < 2700, "session must commission inside the watchdog");
        }
        let status = session.status();
        assert_eq!(status.state, "provisional");
        assert!(status.generation.unwrap() >= 1);
        assert!(
            (status.commissioned_c_eff.unwrap() / PRIOR_C_EFF - 1.0).abs() <= 0.05,
            "c_eff within ±5% of the planted truth"
        );
        assert!(
            status.divergence_pct.unwrap() < 5.0,
            "truthful feed diverges little"
        );
        assert!(status.provisional, "commission starts provisional");
    }

    #[test]
    fn noisy_plant_refuses_fit_rejected() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        // Deterministic ±49% noise in 3-tick blocks across the natural
        // wander: the block level stays inside the LIE level-ratio band
        // (1.49/0.51) and the median excitation deviation stays under the
        // 0.5 lie floor (2 of 6 wander steps land on a block edge), but
        // R^2 collapses (~0.81 < 0.85) -> FitRejected after the retry.
        let mut last = SelfCalAction::None;
        for i in 0..240usize {
            let t = i as u64 * 5;
            let f = wander_freq(i);
            let points = [point(f)];
            let noise = if (i / 3) % 2 == 0 { 0.49 } else { -0.49 };
            let action = session.tick(
                &tick_with(t, truth_watts(f) * (1.0 + noise), &points),
                None,
            );
            match &action {
                SelfCalAction::ObserveProgress { .. } | SelfCalAction::None => {}
                SelfCalAction::HoldoutProgress { .. } => {
                    panic!("noisy plant must not pass the fit floor")
                }
                SelfCalAction::Refused(reason) => {
                    assert_eq!(*reason, RefusalReason::FitRejected);
                    last = action;
                    break;
                }
                other => panic!("unexpected action: {other:?}"),
            }
            last = action;
        }
        assert!(
            matches!(last, SelfCalAction::Refused(RefusalReason::FitRejected)),
            "expected fit-rejected refusal, last: {last:?}"
        );
        assert!(session.is_terminal());
    }

    #[test]
    fn single_operating_point_cannot_fit() {
        // E2 §2.1 minimums: >= 8 admitted samples spanning >= 3 distinct
        // PLL frequency points. A fixed operating point yields a LEVEL
        // RATIO, not a regression — it cannot distinguish real silicon
        // from a consistent lying feed, so it is a fit floor: retry once,
        // then Refused:fit-rejected.
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..160usize {
            let t = i as u64 * 5;
            last = session.tick(&tick_with(t, truth_watts(NOMINAL_MHZ), &points), None);
            if let SelfCalAction::Refused(reason) = last {
                assert_eq!(reason, RefusalReason::FitRejected);
                return;
            }
        }
        panic!("fixed-point observe must never commission, last: {last:?}");
    }

    #[test]
    fn holdout_breach_refuses_holdout() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        drive_observe(&mut session, 1.0, 40);
        let points = [point(NOMINAL_MHZ)];
        // Consistent plant through observe; the feed shifts +40% right
        // after the fit -> every holdout residual ~40%.
        let mut outcome = SelfCalAction::None;
        for i in 0..160usize {
            let t = i as u64 * 5;
            outcome = session.tick(&tick_with(t, 1.4 * truth_watts(NOMINAL_MHZ), &points), None);
            if let SelfCalAction::Refused(reason) = outcome {
                assert_eq!(reason, RefusalReason::Holdout);
                return;
            }
        }
        panic!("holdout breach must refuse, last action: {outcome:?}");
    }

    // ---- C6-F3 sign-off matrix: in-band lies commission-with-clamp;
    // out-of-band lies are REFUSED as feed_lie. ----

    #[test]
    fn c6f3_out_of_band_lie_045x_refused_feed_lie() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = i as u64 * 5;
            last = session.tick(&tick_with(t, 0.45 * truth_watts(NOMINAL_MHZ), &points), None);
            if let SelfCalAction::Refused(reason) = last {
                assert_eq!(reason, RefusalReason::FeedLie);
                assert_eq!(session.feed_verdict(), FeedVerdict::Lie);
                return;
            }
        }
        panic!("0.45x feed must be refused as feed_lie, last: {last:?}");
    }

    #[test]
    fn c6f3_out_of_band_lie_220x_refused_feed_lie() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = i as u64 * 5;
            last = session.tick(&tick_with(t, 2.2 * truth_watts(NOMINAL_MHZ), &points), None);
            if let SelfCalAction::Refused(reason) = last {
                assert_eq!(reason, RefusalReason::FeedLie);
                return;
            }
        }
        panic!("2.2x feed must be refused as feed_lie, last: {last:?}");
    }

    #[test]
    fn c6f3_in_band_lie_070x_commissions_with_clamp() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        drive_observe(&mut session, 0.7, 40);
        let actions = drive_holdout(&mut session, 0.7, 80);
        let commissioned = actions.iter().find_map(|a| match a {
            SelfCalAction::Commissioned(c) => Some(c.divergence_pct),
            _ => None,
        });
        let divergence = commissioned
            .expect("C6-F3: 0.7x is INSIDE the band — commissions-with-clamp, NOT feed_lie");
        assert!(
            (22.0..=38.0).contains(&divergence),
            "divergence_pct ~30%, got {divergence}"
        );
        let status = session.status();
        assert!(
            (0.6..=0.8).contains(&status.prior_ratio.unwrap()),
            "prior_ratio ~0.70, got {:?}",
            status.prior_ratio
        );
        assert_eq!(status.feed_verdict.as_deref(), Some("trusted"));
        assert_eq!(status.state, "provisional");
    }

    #[test]
    fn c6f3_in_band_lie_140x_commissions_with_clamp() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        drive_observe(&mut session, 1.4, 40);
        let actions = drive_holdout(&mut session, 1.4, 80);
        let divergence = actions
            .iter()
            .find_map(|a| match a {
                SelfCalAction::Commissioned(c) => Some(c.divergence_pct),
                _ => None,
            })
            .expect("C6-F3: 1.4x is INSIDE the band — commissions-with-clamp, NOT feed_lie");
        assert!(
            (33.0..=47.0).contains(&divergence),
            "divergence_pct ~40%, got {divergence}"
        );
        let status = session.status();
        assert!((1.3..=1.5).contains(&status.prior_ratio.unwrap()));
    }

    #[test]
    fn plausibility_band_clamps_wild_fit_to_two_x() {
        // Samples consistent with a 3.0x c_eff: the raw fit lands far
        // outside the band; the usable value is clamped to 2.0x prior and
        // the raw ratio recorded for audit.
        let samples: Vec<FitSample> = (1..=12)
            .map(|i| {
                let x = 1_000_000.0 + i as f64 * 50_000.0;
                FitSample {
                    x,
                    p_dyn: 3.0 * PRIOR_C_EFF * x,
                }
            })
            .collect();
        let fit = fit_c_eff(&samples, PRIOR_C_EFF, 1).expect("fit solves");
        assert!(fit.clamped);
        assert!(
            (fit.c_eff / PRIOR_C_EFF - 2.0).abs() < 1e-9,
            "clamped to 2.0x"
        );
        assert!((fit.prior_ratio - 3.0).abs() < 0.05, "raw ratio recorded");
        assert!(fit.single_rail, "one rail -> single_rail tag");
    }

    #[test]
    fn stuck_feed_with_excitation_refused() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = i as u64 * 5;
            let mut tick = tick_with(t, truth_watts(NOMINAL_MHZ), &points); // frozen feed
            tick.commanded_step = true; // excitation present
            last = session.tick(&tick, None);
            if let SelfCalAction::Refused(reason) = last {
                assert_eq!(reason, RefusalReason::FeedStuck);
                return;
            }
        }
        panic!("excited frozen feed must refuse feed_stuck, last: {last:?}");
    }

    #[test]
    fn still_feed_without_excitation_is_not_stuck() {
        // Pure stillness at a fixed operating point is NOT stuck (the
        // excitation condition is load-bearing).
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        let points = [point(NOMINAL_MHZ)];
        for i in 0..20usize {
            let t = i as u64 * 5;
            let action = session.tick(&tick_with(t, truth_watts(NOMINAL_MHZ), &points), None);
            assert!(
                matches!(action, SelfCalAction::ObserveProgress { .. }),
                "stillness must keep observing: {action:?}"
            );
        }
        assert_eq!(session.feed_verdict(), FeedVerdict::Trusted);
    }

    #[test]
    fn dual_measured_feed_disagreement_marks_both_suspect() {
        // E2 §2.4 closing rule: where both PMBus and ADC exist and
        // disagree > 10% sustained, BOTH are suspect and calibration
        // refuses (no trustworthy authority remains).
        let mut session = Session::new(
            init(SelfCalTier::Full),
            SelfCalBounds {
                observe_min_samples: 300, // stay in Observe
                ..bounds()
            },
        );
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = i as u64 * 5;
            let primary = crate::pmbus_power_sample(truth_watts(NOMINAL_MHZ));
            let alt = crate::power_budget::PowerAuthoritySample {
                kind: crate::power_budget::PowerAuthorityKind::Adc,
                board_watts: 1.25 * truth_watts(NOMINAL_MHZ), // 25% apart
                wall_watts: 1.25 * truth_watts(NOMINAL_MHZ),
                confidence: 0.9,
                age_ms: None,
                source: "adc".to_string(),
            };
            let tick = SelfCalTick {
                sample: Some(primary),
                sample_alt: Some(alt),
                chain_points: &points,
                ..SelfCalTick::bare(t)
            };
            last = session.tick(&tick, None);
            if let SelfCalAction::Refused(reason) = last {
                assert_eq!(reason, RefusalReason::NoAuthoritativeFeed);
                assert_eq!(session.feed_verdict(), FeedVerdict::Disagree);
                return;
            }
        }
        panic!("sustained dual-feed disagreement must refuse, last: {last:?}");
    }

    #[test]
    fn agreeing_dual_feeds_stay_trusted() {
        // The same PMBus + ADC pair within 10% is normal redundancy, not
        // a disagreement (both marked trusted; observation continues).
        let mut session = Session::new(
            init(SelfCalTier::Full),
            SelfCalBounds {
                observe_min_samples: 300,
                ..bounds()
            },
        );
        let points = [point(NOMINAL_MHZ)];
        for i in 0..20usize {
            let t = i as u64 * 5;
            let primary = crate::pmbus_power_sample(truth_watts(NOMINAL_MHZ));
            let alt = crate::power_budget::PowerAuthoritySample {
                kind: crate::power_budget::PowerAuthorityKind::Adc,
                board_watts: 1.05 * truth_watts(NOMINAL_MHZ),
                wall_watts: 1.05 * truth_watts(NOMINAL_MHZ),
                confidence: 0.9,
                age_ms: None,
                source: "adc".to_string(),
            };
            let tick = SelfCalTick {
                sample: Some(primary),
                sample_alt: Some(alt),
                chain_points: &points,
                ..SelfCalTick::bare(t)
            };
            assert!(matches!(
                session.tick(&tick, None),
                SelfCalAction::ObserveProgress { .. }
            ));
        }
        assert_eq!(session.feed_verdict(), FeedVerdict::Trusted);
    }

    #[test]
    fn lag_feed_refused_when_dwell_exceeds_observe_budget() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        let points = [point(NOMINAL_MHZ)];
        // Commanded steps every 50 s; the feed's response onset trails by
        // 40 s (> max(30 s, 6 samples at 5 s)) -> LAG verdict with a
        // 4x40 = 160 s dwell that can never fit the stepping cadence
        // inside the S1 budget.
        let mut last = SelfCalAction::None;
        for i in 0..200usize {
            let t = i as u64 * 5;
            let stepped = i % 10 == 0;
            // Response lands 8 ticks (40 s) after each step.
            let responded = (i + 2) % 10 == 0 || (i + 1) % 10 == 0;
            let base = truth_watts(NOMINAL_MHZ);
            let watts = if responded { base * 1.05 } else { base };
            let mut tick = tick_with(t, watts, &points);
            tick.commanded_step = stepped;
            last = session.tick(&tick, None);
            if let SelfCalAction::Refused(reason) = &last {
                assert_eq!(*reason, RefusalReason::FeedLag);
                return;
            }
        }
        panic!("un-dwellable lag must refuse feed_lag, last: {last:?}");
    }

    #[test]
    fn command_epoch_discards_two_minute_trailing_window() {
        let mut session = Session::new(
            init(SelfCalTier::Full),
            SelfCalBounds {
                observe_min_samples: 300, // stay in Observe
                ..bounds()
            },
        );
        let points = [point(NOMINAL_MHZ)];
        for i in 0..20usize {
            let t = i as u64 * 5;
            session.tick(&tick_with(t, truth_watts(NOMINAL_MHZ), &points), None);
        }
        let before = session.status().samples_admitted;
        assert_eq!(before, 20);
        // Epoch bump at t=100: samples through t=219 are discarded.
        for i in 20..44usize {
            let t = i as u64 * 5;
            let mut tick = tick_with(t, truth_watts(NOMINAL_MHZ), &points);
            tick.command_epoch = 1;
            session.tick(&tick, None);
        }
        assert_eq!(
            session.status().samples_admitted,
            before,
            "blackout-window samples are discarded"
        );
        // t >= 220 admits again.
        let mut tick = tick_with(225, truth_watts(NOMINAL_MHZ), &points);
        tick.command_epoch = 1;
        session.tick(&tick, None);
        assert_eq!(session.status().samples_admitted, before + 1);
    }

    #[test]
    fn global_watchdog_times_out_any_state() {
        let mut session = Session::new(
            init(SelfCalTier::Full),
            SelfCalBounds {
                timeout_s: 60,
                observe_min_samples: 300, // never satisfied -> watchdog
                ..bounds()
            },
        );
        let points = [point(NOMINAL_MHZ)];
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = i as u64 * 5;
            last = session.tick(&tick_with(t, truth_watts(NOMINAL_MHZ), &points), None);
            if matches!(last, SelfCalAction::Refused(_)) {
                break;
            }
        }
        assert!(matches!(
            last,
            SelfCalAction::Refused(RefusalReason::Timeout)
        ));
    }

    #[test]
    fn missing_measured_feed_refuses_no_authoritative_feed() {
        let mut session = Session::new(
            init(SelfCalTier::Full),
            SelfCalBounds {
                timeout_s: 2700,
                observe_min_samples: 300,
                provisional_h: 24,
                allow_estimate_tier: false,
            },
        );
        let points = [point(NOMINAL_MHZ)];
        // Estimated feed (C1-F4): never a calibration input.
        let est = crate::estimated_power_sample(truth_watts(NOMINAL_MHZ));
        let mut last = SelfCalAction::None;
        for i in 0..80usize {
            let t = i as u64 * 5;
            let tick = SelfCalTick {
                sample: Some(est.clone()),
                chain_points: &points,
                ..SelfCalTick::bare(t)
            };
            last = session.tick(&tick, None);
            if matches!(last, SelfCalAction::Refused(_)) {
                break;
            }
        }
        assert!(matches!(
            last,
            SelfCalAction::Refused(RefusalReason::NoAuthoritativeFeed)
        ));
    }

    #[test]
    fn commission_never_above_stock_class_ceiling() {
        for (stock, guard, f_class) in [(600u16, 650u16, 600u16), (600, 550, 550)] {
            let mut cfg = init(SelfCalTier::Full);
            cfg.stock_nominal_mhz = stock;
            cfg.guard_freq_max_mhz = guard;
            let mut session = Session::new(cfg, bounds());
            drive_observe(&mut session, 1.0, 40);
            drive_holdout(&mut session, 1.0, 80);
            let mut targets: Vec<u16> = Vec::new();
            let mut current_mhz = NOMINAL_MHZ.min(f_class as f64);
            let mut t_s = 400u64;
            loop {
                let points = [point(current_mhz)];
                let tick = tick_with(t_s, truth_watts(current_mhz), &points);
                match session.tick(&tick, None) {
                    SelfCalAction::WidenProbe(WidenProbe::FreqPoint { target_mhz, .. }) => {
                        assert!(
                            target_mhz <= f_class,
                            "probe {target_mhz} above F_class {f_class}"
                        );
                        targets.push(target_mhz);
                        current_mhz = target_mhz as f64;
                        let points2 = [point(current_mhz)];
                        let t2 = tick_with(t_s + 5, truth_watts(current_mhz), &points2);
                        // The outcome-feeding tick may itself commission.
                        if matches!(
                            session.tick(
                                &t2,
                                Some(ProbeOutcome::FreqApplied { at_mhz: target_mhz })
                            ),
                            SelfCalAction::Commissioned(_)
                        ) {
                            break;
                        }
                    }
                    SelfCalAction::WidenProbe(WidenProbe::VoltDescent { target_mv, .. }) => {
                        let points2 = [point(current_mhz)];
                        let t2 = tick_with(t_s + 5, truth_watts(current_mhz), &points2);
                        if matches!(
                            session.tick(
                                &t2,
                                Some(ProbeOutcome::VoltVerified { at_mv: target_mv })
                            ),
                            SelfCalAction::Commissioned(_)
                        ) {
                            break;
                        }
                    }
                    SelfCalAction::Commissioned(_) => break,
                    other => panic!("unexpected action driving S4: {other:?}"),
                }
                t_s += 10;
                assert!(t_s < 2700);
            }
            assert!(!targets.is_empty());
            assert!(targets.iter().all(|mhz| *mhz <= f_class));
        }
    }

    #[test]
    fn v_descent_is_descent_only_and_step_clamped() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        drive_observe(&mut session, 1.0, 40);
        drive_holdout(&mut session, 1.0, 80);
        let mut current_mhz = NOMINAL_MHZ;
        let mut t_s = 400u64;
        let volt_target: Option<u16>;
        loop {
            let points = [point(current_mhz)];
            let tick = tick_with(t_s, truth_watts(current_mhz), &points);
            match session.tick(&tick, None) {
                SelfCalAction::WidenProbe(WidenProbe::FreqPoint { target_mhz, .. }) => {
                    current_mhz = target_mhz as f64;
                    let points2 = [point(current_mhz)];
                    let t2 = tick_with(t_s + 5, truth_watts(current_mhz), &points2);
                    session.tick(&t2, Some(ProbeOutcome::FreqApplied { at_mhz: target_mhz }));
                }
                SelfCalAction::WidenProbe(WidenProbe::VoltDescent { target_mv, .. }) => {
                    volt_target = Some(target_mv);
                    break;
                }
                other => panic!("expected probes, got {other:?}"),
            }
            t_s += 10;
        }
        let target_mv = volt_target.expect("V descent proposed on the Full tier");
        assert!(target_mv < 9000, "descent-only, got {target_mv}");
        let delta = 9000 - target_mv;
        assert!(
            delta >= SELFCAL_WIDEN_V_STEP_MIN_MV && delta <= SELFCAL_WIDEN_V_STEP_MAX_MV,
            "step clamped [10, 50] mV, got {delta}"
        );
        assert!(target_mv >= 8400, "envelope floor stop");
    }

    #[test]
    fn s4_readback_lie_aborts_and_reverts() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        drive_observe(&mut session, 1.0, 40);
        drive_holdout(&mut session, 1.0, 80);
        // Execute the first F probe, then walk to the first V probe and
        // feed a readback LIE — the W4-D4 failsafe class.
        let points = [point(NOMINAL_MHZ)];
        let tick = tick_with(400, truth_watts(NOMINAL_MHZ), &points);
        let target = match session.tick(&tick, None) {
            SelfCalAction::WidenProbe(WidenProbe::FreqPoint { target_mhz, .. }) => target_mhz,
            other => panic!("first probe expected, got {other:?}"),
        };
        let points2 = [point(target as f64)];
        let t2 = tick_with(405, truth_watts(target as f64), &points2);
        session.tick(&t2, Some(ProbeOutcome::FreqApplied { at_mhz: target }));

        let mut t_s = 410u64;
        let mut current = target as f64;
        loop {
            let pts = [point(current)];
            let tick = tick_with(t_s, truth_watts(current), &pts);
            match session.tick(&tick, None) {
                SelfCalAction::WidenProbe(WidenProbe::VoltDescent { .. }) => {
                    let pts2 = [point(current)];
                    let t2 = tick_with(t_s + 5, truth_watts(current), &pts2);
                    let action = session.tick(&t2, Some(ProbeOutcome::ReadbackLie));
                    assert!(matches!(
                        action,
                        SelfCalAction::Refused(RefusalReason::Aborted)
                    ));
                    assert!(session.needs_revert(), "S4 abort requires safe-stock revert");
                    return;
                }
                SelfCalAction::WidenProbe(WidenProbe::FreqPoint { target_mhz, .. }) => {
                    current = target_mhz as f64;
                    let pts2 = [point(current)];
                    let t2 = tick_with(t_s + 5, truth_watts(current), &pts2);
                    session.tick(&t2, Some(ProbeOutcome::FreqApplied { at_mhz: target_mhz }));
                }
                other => panic!("expected probes, got {other:?}"),
            }
            t_s += 10;
        }
    }

    #[test]
    fn s4_step_up_gate_failure_aborts() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        drive_observe(&mut session, 1.0, 40);
        drive_holdout(&mut session, 1.0, 80);
        let points = [point(NOMINAL_MHZ)];
        let mut tick = tick_with(400, truth_watts(NOMINAL_MHZ), &points);
        tick.step_up_gate_pass = false;
        let action = session.tick(&tick, None);
        assert!(matches!(
            action,
            SelfCalAction::Refused(RefusalReason::Aborted)
        ));
        assert!(session.needs_revert());
    }

    #[test]
    fn s4_thermal_transient_aborts_after_sustained_slope() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        drive_observe(&mut session, 1.0, 40);
        drive_holdout(&mut session, 1.0, 80);
        let points = [point(NOMINAL_MHZ)];
        // 3 degC/min sustained (> 2 degC/min floor, >= 60 s).
        let mut last = SelfCalAction::None;
        for i in 0..40usize {
            let t = 400 + i as u64 * 5;
            let temp = 40.0 + 0.05 * (t as f64 - 400.0);
            let mut tick = tick_with(t, truth_watts(NOMINAL_MHZ), &points);
            tick.board_temp_c = Some(temp);
            last = session.tick(&tick, None);
            if matches!(last, SelfCalAction::Refused(RefusalReason::Aborted)) {
                assert!(session.needs_revert());
                return;
            }
        }
        panic!("sustained thermal transient must abort S4, last: {last:?}");
    }

    #[test]
    fn identity_surprise_aborts_to_safe_stock() {
        let mut session = Session::new(init(SelfCalTier::Full), bounds());
        let points = [point(NOMINAL_MHZ)];
        let mut tick = tick_with(0, truth_watts(NOMINAL_MHZ), &points);
        tick.identity_stable = false;
        let action = session.tick(&tick, None);
        assert!(matches!(
            action,
            SelfCalAction::Refused(RefusalReason::Aborted)
        ));
    }

    #[test]
    fn provisional_breach_drops_calibration() {
        let mut session = Session::new(init(SelfCalTier::MeasuredFreqOnly), bounds());
        drive_observe(&mut session, 1.0, 40);
        drive_holdout(&mut session, 1.0, 80);
        assert_eq!(session.state_label(), "provisional");
        // Post-commission residual > 15% sustained 30 min on measured
        // samples -> ProvisionalBreach (derate returns + recal).
        let points = [point(NOMINAL_MHZ)];
        let mut breached = false;
        for i in 0..800usize {
            let t = 200 + i as u64 * 5;
            let action = session.tick(
                &tick_with(t, 1.5 * truth_watts(NOMINAL_MHZ), &points),
                None,
            );
            if let SelfCalAction::ProvisionalBreach { residual_pct } = action {
                assert!(residual_pct > SELFCAL_PROVISIONAL_BREACH_PCT);
                breached = true;
                break;
            }
        }
        assert!(
            breached,
            "provisional breach must fire after sustained residual"
        );
    }

    #[test]
    fn estimate_tier_commissions_partial_without_c_eff() {
        // C1-F4: no measured authority -> c_eff commissioning REFUSED
        // outright (prior + family derate stays), commissioning partial
        // and tagged honestly.
        let mut session = Session::new(init(SelfCalTier::EstimateRefused), bounds());
        let points = [point(NOMINAL_MHZ)];
        let est = crate::estimated_power_sample(truth_watts(NOMINAL_MHZ));
        let tick = SelfCalTick {
            sample: Some(est),
            chain_points: &points,
            ..SelfCalTick::bare(0)
        };
        let action = session.tick(&tick, None);
        let commissioned = match action {
            SelfCalAction::Commissioned(c) => *c,
            other => panic!("partial commission expected, got {other:?}"),
        };
        assert_eq!(commissioned.tier, SelfCalTier::EstimateRefused);
        assert!(
            (commissioned.c_eff - PRIOR_C_EFF).abs() < 1e-12,
            "prior unchanged"
        );
        assert_eq!(commissioned.feed_verdict, FeedVerdict::None);
        assert_eq!(commissioned.r_squared, 0.0);
        // The store never lifts the derate for this tier.
        let mut store = UnitCalibrationStore::default();
        store.state = StoreState::Commissioned;
        store.power.tier = SelfCalTier::EstimateRefused.as_str().to_string();
        store.power.per_chain.push(ChainPowerRow {
            chain_id: CHAIN_ID,
            c_eff: PRIOR_C_EFF,
            prior_ratio: 1.0,
            r_squared: 0.0,
            n_samples: 0,
            n_freq_points: 0,
            n_volt_points: 0,
            single_rail: true,
        });
        assert!(store.commissioned_c_eff().is_none(), "derate stays");
    }

    #[test]
    fn recal_session_is_actuation_free() {
        // R sessions: actuation-free (no S4), 15-min budget.
        let mut cfg = init(SelfCalTier::Full);
        cfg.is_recal = true;
        cfg.recal_cause = Some(RecalCause::AgingEma);
        let mut session = Session::new(cfg, bounds());
        drive_observe(&mut session, 1.0, 40);
        let actions = drive_holdout(&mut session, 1.0, 80);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, SelfCalAction::Commissioned(_))),
            "recal commissions straight after holdout (no S4): {:?}",
            actions.last()
        );
        assert_eq!(session.state_label(), "provisional");
    }

    #[test]
    fn store_round_trip_and_warm_start_eligibility() {
        let dir = std::env::temp_dir().join(format!(
            "dcent-selfcal-store-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(SELFCAL_STORE_FILENAME);

        let mut store = UnitCalibrationStore {
            hardware_fingerprint: test_fingerprint(),
            cooling_medium: cooling_medium_label(CoolingMedium::Air).to_string(),
            state: StoreState::Commissioned,
            ..UnitCalibrationStore::default()
        };
        store.next_generation();
        store.power.tier = SelfCalTier::Full.as_str().to_string();
        store.power.per_chain.push(ChainPowerRow {
            chain_id: CHAIN_ID,
            c_eff: PRIOR_C_EFF,
            prior_ratio: 1.04,
            r_squared: 0.93,
            n_samples: 84,
            n_freq_points: 5,
            n_volt_points: 2,
            single_rail: false,
        });
        store.thermal = ThermalBlock {
            tau_board_s: 420.0,
            gain_c_per_w: 0.034,
            pwm_ref_pct: 100.0,
            fit_r2: 0.91,
            n_steps: 2,
        };
        store.save_atomic(&path).unwrap();

        let loaded = UnitCalibrationStore::load(&path).unwrap().expect("round trip");
        assert_eq!(loaded, store);

        // Matching fingerprint + medium -> warm start.
        assert!(matches!(
            UnitCalibrationStore::load_warm_start_eligible(
                &path,
                &test_fingerprint(),
                CoolingMedium::Air
            )
            .unwrap(),
            WarmStartDecision::WarmStart(_)
        ));
        // Medium change -> full cold recal, store never applied.
        match UnitCalibrationStore::load_warm_start_eligible(
            &path,
            &test_fingerprint(),
            CoolingMedium::Immersion,
        )
        .unwrap()
        {
            WarmStartDecision::ColdStart { reason } => {
                assert!(reason.contains("cooling-medium"), "{reason}");
            }
            WarmStartDecision::WarmStart(_) => panic!("medium change must cold-recal"),
        }
        // Fingerprint mismatch -> board-swap cold start.
        let mut swapped = test_fingerprint();
        swapped.chains[0].chip_count += 1;
        let decision = UnitCalibrationStore::load_warm_start_eligible(
            &path,
            &swapped,
            CoolingMedium::Air,
        )
        .unwrap();
        assert!(matches!(decision, WarmStartDecision::ColdStart { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_generation_history_bounded_and_stale_detectable() {
        let mut store = UnitCalibrationStore::default();
        for expected in 1..=12u64 {
            assert_eq!(store.next_generation(), expected);
        }
        assert_eq!(store.generation, 12);
        assert_eq!(
            store.history_generations.len(),
            SELFCAL_HISTORY_GENERATIONS
        );
        assert_eq!(*store.history_generations.last().unwrap(), 11);
        // A stale duplicate (torn-write loser) is detectable by generation.
        let mut stale = store.clone();
        stale.next_generation(); // 13 — the commit that won
        assert!(stale.is_newer_than(&store));
        assert!(!store.is_newer_than(&stale));
    }

    #[test]
    fn consecutive_refusals_drive_operator_only_retry() {
        let mut store = UnitCalibrationStore::default();
        assert_eq!(store.consecutive_refusals(), 0);
        store.record_refusal(100, RefusalReason::FeedLie);
        assert_eq!(store.consecutive_refusals(), 1, "one auto retry remains");
        store.record_refusal(200, RefusalReason::FeedLie);
        assert_eq!(
            store.consecutive_refusals(),
            2,
            "two refusals -> operator-command-only"
        );
        // Commissioning resets the consecutive chain.
        store.state = StoreState::Commissioned;
        store.commissioned_at_unix_s = Some(300);
        store.next_generation();
        assert_eq!(store.consecutive_refusals(), 0);
    }

    #[test]
    fn commissioned_c_eff_lifts_only_measured_tiers() {
        let mut store = UnitCalibrationStore::default();
        store.state = StoreState::Provisional;
        store.power.tier = SelfCalTier::MeasuredFreqOnly.as_str().to_string();
        store.power.per_chain.push(ChainPowerRow {
            chain_id: CHAIN_ID,
            c_eff: 1.2e-4,
            prior_ratio: 1.03,
            r_squared: 0.9,
            n_samples: 60,
            n_freq_points: 4,
            n_volt_points: 1,
            single_rail: true,
        });
        assert!((store.commissioned_c_eff().unwrap() - 1.2e-4).abs() < 1e-12);
        // A refused power tier keeps the family derate.
        store.state = StoreState::Refused;
        assert!(store.commissioned_c_eff().is_none());
    }

    #[test]
    fn cliff_anchor_refinement_direction_rule() {
        let persisted = CliffAnchor {
            chain_id: CHAIN_ID,
            chip_index: 0,
            f_cliff_mhz: 600.0,
            steepness_k: 0.08,
            r_squared: 0.90,
            n_obs: 6,
            temp_band_c: (40.0, 60.0),
            outside_fitted_band: false,
        };
        // Lowering is always allowed.
        let lowered = refine_cliff_anchor(
            Some(&persisted),
            &CliffObservation {
                f_cliff_mhz: 550.0,
                r_squared: 0.5,
                n_obs: 2,
            },
            650.0,
        )
        .unwrap();
        assert_eq!(lowered.f_cliff_mhz, 550.0);
        // Raise with floors satisfied and below F_class -> allowed.
        let raised = refine_cliff_anchor(
            Some(&persisted),
            &CliffObservation {
                f_cliff_mhz: 620.0,
                r_squared: 0.9,
                n_obs: 6,
            },
            650.0,
        )
        .unwrap();
        assert_eq!(raised.f_cliff_mhz, 620.0);
        // Raise with thin evidence -> keep persisted.
        assert!(refine_cliff_anchor(
            Some(&persisted),
            &CliffObservation {
                f_cliff_mhz: 620.0,
                r_squared: 0.9,
                n_obs: 4,
            },
            650.0,
        )
        .is_none());
        // Raise above F_class -> keep persisted (never above stock-class
        // ceiling).
        assert!(refine_cliff_anchor(
            Some(&persisted),
            &CliffObservation {
                f_cliff_mhz: 700.0,
                r_squared: 0.95,
                n_obs: 9,
            },
            650.0,
        )
        .is_none());
        // First anchor above F_class refused.
        assert!(refine_cliff_anchor(
            None,
            &CliffObservation {
                f_cliff_mhz: 700.0,
                r_squared: 0.95,
                n_obs: 9,
            },
            650.0,
        )
        .is_none());
    }

    #[test]
    fn thermal_rc_fit_floors() {
        // First-order plant: tau = 300 s, gain = 0.03 degC/W, up-step and
        // down-step windows.
        let up: Vec<(f64, f64)> = (0..=30)
            .map(|i| {
                let t = i as f64 * 5.0;
                (t, 40.0 + (55.0 - 40.0) * (1.0 - (-t / 300.0).exp()))
            })
            .collect();
        let down: Vec<(f64, f64)> = (0..=30)
            .map(|i| {
                let t = i as f64 * 5.0;
                (t, 55.0 + (40.0 - 55.0) * (1.0 - (-t / 300.0).exp()))
            })
            .collect();
        let windows = vec![
            ThermalWindow {
                up_step: true,
                step_power_delta_w: 500.0,
                ambient_c: 25.0,
                samples: up,
            },
            ThermalWindow {
                up_step: false,
                step_power_delta_w: -500.0,
                ambient_c: 25.0,
                samples: down,
            },
        ];
        let fit = fit_thermal_rc(&windows, 80.0, SELFCAL_SENSOR_TAU_DEFAULT_S)
            .expect("first-order plant fits");
        assert!(fit.fit_r2 >= SELFCAL_THERMAL_MIN_R_SQUARED);
        assert!(
            (fit.tau_board_s - 300.0).abs() < 90.0,
            "tau ~300, got {}",
            fit.tau_board_s
        );
        assert!((fit.gain_c_per_w - 0.03).abs() < 0.01);
        assert_eq!(fit.n_steps, 2);

        // Non-first-order board: the "down-step" window instead HEATS
        // (negative effective gain) -> the gain floor refuses the fit.
        let mut bad = windows.clone();
        bad[1].samples = bad[1]
            .samples
            .iter()
            .map(|&(t, _)| {
                (
                    t,
                    40.0 + (90.0 - 40.0) * (1.0 - (-t / 300.0).exp()),
                )
            })
            .collect();
        assert!(fit_thermal_rc(&bad, 80.0, SELFCAL_SENSOR_TAU_DEFAULT_S).is_none());
        // Short window -> refused (>= 90 s span required).
        let short = vec![
            ThermalWindow {
                up_step: true,
                step_power_delta_w: 500.0,
                ambient_c: 25.0,
                samples: (0..=6)
                    .map(|i| {
                        let t = i as f64 * 5.0;
                        (t, 40.0 + 10.0 * (1.0 - (-t / 300.0).exp()))
                    })
                    .collect(),
            },
            ThermalWindow {
                up_step: false,
                step_power_delta_w: 500.0,
                ambient_c: 25.0,
                samples: (0..=6)
                    .map(|i| {
                        let t = i as f64 * 5.0;
                        (t, 50.0 - 10.0 * (1.0 - (-t / 300.0).exp()))
                    })
                    .collect(),
            },
        ];
        assert!(fit_thermal_rc(&short, 80.0, SELFCAL_SENSOR_TAU_DEFAULT_S).is_none());
    }

    #[test]
    fn cooling_medium_labels_round_trip() {
        for medium in [
            CoolingMedium::Air,
            CoolingMedium::Hydro,
            CoolingMedium::Immersion,
        ] {
            assert_eq!(
                parse_cooling_medium_label(cooling_medium_label(medium)),
                Some(medium)
            );
        }
        assert_eq!(parse_cooling_medium_label("ForcedAir"), None);
    }

    #[test]
    fn state_budget_sum_covers_default_watchdog() {
        // validate() refuses a timeout above the state-budget sum; the
        // 45-min default must fit.
        assert!(SELFCAL_TIMEOUT_DEFAULT_S <= SELFCAL_STATE_BUDGET_SUM_S);
        assert_eq!(SELFCAL_STATE_BUDGET_SUM_S, 3360);
    }
}
