//! Read-only comparison of acknowledged operating points using settled evidence.
//!
//! Wall energy and exact pool-target credit must already be joined to the
//! operating point by their owners. Aggregate dashboard estimates cannot supply
//! that attribution. Synthetic runs exercise the same comparisons, and their
//! results retain synthetic provenance.

use serde::{Deserialize, Serialize};

// This is the diff-1 credited-work convention used by the daemon's metrics
// and the independent wall-work scorer. Credit estimates work from pool share
// targets, which differ from locally achieved share difficulty.
const TERAHASHES_PER_DIFFICULTY: f64 = 4_294_967_296.0 / 1e12;
const NORMAL_APPROXIMATION_WIDTH: f64 = 1.96;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    CalibratedWallMeter,
    Synthetic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceScope {
    /// Comparison identifier. All relative timestamps use this run's clock.
    pub run_id: String,
    pub hardware_id: String,
    pub firmware_id: String,
    pub pool_route_id: String,
    pub meter_id: String,
    pub calibration_id: String,
    pub source: EvidenceSource,
}

impl EvidenceScope {
    fn complete(&self) -> bool {
        [
            &self.run_id,
            &self.hardware_id,
            &self.firmware_id,
            &self.pool_route_id,
            &self.meter_id,
            &self.calibration_id,
        ]
        .into_iter()
        .all(|id| !id.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedChainSettings {
    pub chain_id: u8,
    pub rail_mv: u16,
    /// Applied PLL frequency in established physical chip order.
    pub chip_mhz: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatingPoint {
    /// Stable identifier for these exact settings within the run.
    pub point_id: u64,
    /// Exact chain topology and applied settings, sorted by chain ID.
    pub chains: Vec<AppliedChainSettings>,
}

impl OperatingPoint {
    pub(crate) fn within_limits(&self, policy: &EfficiencyPolicy) -> bool {
        self.point_id != 0
            && !self.chains.is_empty()
            && self
                .chains
                .windows(2)
                .all(|pair| pair[0].chain_id < pair[1].chain_id)
            && self.chains.iter().all(|chain| {
                (policy.min_voltage_mv..=policy.max_voltage_mv).contains(&chain.rail_mv)
                    && !chain.chip_mhz.is_empty()
                    && chain.chip_mhz.iter().all(|mhz| {
                        (policy.min_frequency_mhz..=policy.max_frequency_mhz).contains(mhz)
                    })
            })
    }

    fn is_neighbor_of(&self, baseline: &Self, policy: &EfficiencyPolicy) -> bool {
        self.point_id != baseline.point_id
            && self.chains != baseline.chains
            && self.chains.len() == baseline.chains.len()
            && self
                .chains
                .iter()
                .zip(&baseline.chains)
                .all(|(trial, original)| {
                    trial.chain_id == original.chain_id
                        && trial.rail_mv.abs_diff(original.rail_mv) <= policy.max_voltage_step_mv
                        && trial.chip_mhz.len() == original.chip_mhz.len()
                        && trial
                            .chip_mhz
                            .iter()
                            .zip(&original.chip_mhz)
                            .all(|(trial, original)| {
                                trial.abs_diff(*original) <= policy.max_frequency_step_mhz
                            })
                })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EfficiencyPolicy {
    pub min_window_ms: u64,
    pub max_observation_gap_ms: u64,
    pub min_settle_ms: u64,
    pub min_windows: usize,
    pub min_effective_shares: f64,
    pub min_accepted_ths: f64,
    pub max_wall_watts: f64,
    pub max_chip_temp_c: f64,
    pub min_frequency_mhz: u16,
    pub max_frequency_mhz: u16,
    pub min_voltage_mv: u16,
    pub max_voltage_mv: u16,
    /// Zero permits a fixed frequency on every chip.
    pub max_frequency_step_mhz: u16,
    /// Zero permits fixed rails on every chain.
    pub max_voltage_step_mv: u16,
    /// Maximum clock span across comparison windows, including intervening time.
    pub max_pair_span_ms: u64,
    /// Required conservative fractional improvement between zero and one.
    pub minimum_relative_improvement: f64,
}

impl EfficiencyPolicy {
    pub(crate) fn valid(&self) -> bool {
        self.min_window_ms > 0
            && (1..=self.min_window_ms).contains(&self.max_observation_gap_ms)
            && self.min_windows >= 2
            && self.max_pair_span_ms >= self.min_window_ms
            && self.min_effective_shares.is_finite()
            && self.min_effective_shares >= 1.0
            && positive_finite(self.min_accepted_ths)
            && positive_finite(self.max_wall_watts)
            && self.max_chip_temp_c.is_finite()
            && self.max_chip_temp_c >= -273.15
            && (1..=self.max_frequency_mhz).contains(&self.min_frequency_mhz)
            && (1..=self.max_voltage_mv).contains(&self.min_voltage_mv)
            && (0.0..1.0).contains(&self.minimum_relative_improvement)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EfficiencyWindow {
    pub scope: EvidenceScope,
    pub point: OperatingPoint,
    pub applied_epoch: u64,
    pub acknowledged_at_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub wall_energy_j: f64,
    /// Meter uncertainty covering this window's readings, as a fraction.
    pub wall_meter_relative_error: f64,
    pub peak_wall_watts: f64,
    /// Largest power sample gap including both window boundaries.
    pub power_max_gap_ms: u64,
    pub peak_chip_temp_c: f64,
    /// Largest gap in known all-chip thermal coverage, including boundaries.
    pub thermal_max_gap_ms: u64,
    pub thermal_throttled: bool,
    /// Every share outcome is reconciled with its submit epoch and exact target.
    pub credit_complete: bool,
    pub accepted_shares: u64,
    pub accepted_difficulty_sum: f64,
    /// Sum of squared targets for the accepted shares in this window.
    pub accepted_difficulty_sum_squares: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRejection {
    InvalidPolicy,
    TooFewWindows,
    MissingScope,
    MixedScope,
    MixedOperatingPoint,
    OperatingPointOutOfBounds,
    UnsettledOrInvalidEpoch,
    OverlappingOrInconsistentWindows,
    RunSpanExceeded,
    PowerCoverageGap,
    InvalidWallPower,
    WallPowerLimit,
    ThermalCoverageGap,
    InvalidTemperature,
    ThermalLimit,
    IncompleteCredit,
    InvalidCredit,
    InsufficientCreditedWork,
    AcceptedThroughputFloor,
    NonFiniteScore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct WindowSpan {
    applied_epoch: u64,
    acknowledged_at_ms: u64,
    start_ms: u64,
    end_ms: u64,
}

impl WindowSpan {
    fn follows(self, previous: Self) -> bool {
        self.start_ms >= previous.end_ms
            && if self.applied_epoch == previous.applied_epoch {
                self.acknowledged_at_ms == previous.acknowledged_at_ms
            } else {
                self.applied_epoch > previous.applied_epoch
                    && self.acknowledged_at_ms >= previous.end_ms
            }
    }
}

impl From<&EfficiencyWindow> for WindowSpan {
    fn from(window: &EfficiencyWindow) -> Self {
        Self {
            applied_epoch: window.applied_epoch,
            acknowledged_at_ms: window.acknowledged_at_ms,
            start_ms: window.start_ms,
            end_ms: window.end_ms,
        }
    }
}

/// Evidence accepted for comparison. Construction requires window validation.
#[derive(Debug, Clone, Serialize)]
pub struct CandidateScore {
    scope: EvidenceScope,
    point: OperatingPoint,
    windows: Vec<WindowSpan>,
    accepted_shares: u64,
    effective_shares: f64,
    wall_energy_j: f64,
    accepted_work_th: f64,
    accepted_ths: f64,
    accepted_ths_lower: f64,
    wall_watts_upper: f64,
    jth: f64,
    jth_lower: f64,
    jth_upper: f64,
    #[serde(skip)]
    work_relative_error: f64,
    #[serde(skip)]
    policy: EfficiencyPolicy,
}

struct SearchBounds {
    accepted_ths_lower: f64,
    jth_lower: f64,
    jth_upper: f64,
}

impl CandidateScore {
    pub fn point(&self) -> &OperatingPoint {
        &self.point
    }

    pub fn source(&self) -> EvidenceSource {
        self.scope.source
    }

    fn search_bounds(&self, width: f64) -> Option<SearchBounds> {
        let original = self.work_relative_error;
        let expanded =
            original + (width - NORMAL_APPROXIMATION_WIDTH) / self.effective_shares.sqrt();
        if expanded >= 1.0 {
            return None;
        }
        let bounds = SearchBounds {
            accepted_ths_lower: self.accepted_ths * (1.0 - expanded),
            jth_lower: self.jth_lower * ((1.0 + original) / (1.0 + expanded)),
            jth_upper: self.jth_upper * ((1.0 - original) / (1.0 - expanded)),
        };
        bounds.jth_upper.is_finite().then_some(bounds)
    }
}

fn positive_finite(value: f64) -> bool {
    value.is_finite() && value > 0.0
}

fn effective_shares(sum: f64, sum_squares: f64) -> f64 {
    (sum / sum_squares.sqrt()).powi(2)
}

fn validate_window(
    window: &EfficiencyWindow,
    policy: &EfficiencyPolicy,
) -> Result<f64, EvidenceRejection> {
    let duration_ms = window
        .end_ms
        .checked_sub(window.start_ms)
        .filter(|elapsed| *elapsed >= policy.min_window_ms)
        .ok_or(EvidenceRejection::UnsettledOrInvalidEpoch)?;
    if window.applied_epoch == 0
        || window
            .start_ms
            .checked_sub(window.acknowledged_at_ms)
            .is_none_or(|elapsed| elapsed < policy.min_settle_ms)
    {
        return Err(EvidenceRejection::UnsettledOrInvalidEpoch);
    }
    let duration_s = duration_ms as f64 / 1000.0;
    if !(1..=policy.max_observation_gap_ms.min(duration_ms)).contains(&window.power_max_gap_ms) {
        return Err(EvidenceRejection::PowerCoverageGap);
    }
    if !positive_finite(window.wall_energy_j)
        || !positive_finite(window.peak_wall_watts)
        || !(0.0..1.0).contains(&window.wall_meter_relative_error)
        || window.wall_energy_j / duration_s > window.peak_wall_watts * (1.0 + f64::EPSILON * 4.0)
    {
        return Err(EvidenceRejection::InvalidWallPower);
    }
    if window.peak_wall_watts * (1.0 + window.wall_meter_relative_error) > policy.max_wall_watts {
        return Err(EvidenceRejection::WallPowerLimit);
    }
    if !(1..=policy.max_observation_gap_ms.min(duration_ms)).contains(&window.thermal_max_gap_ms) {
        return Err(EvidenceRejection::ThermalCoverageGap);
    }
    if !window.peak_chip_temp_c.is_finite() || window.peak_chip_temp_c < -273.15 {
        return Err(EvidenceRejection::InvalidTemperature);
    }
    if window.thermal_throttled || window.peak_chip_temp_c > policy.max_chip_temp_c {
        return Err(EvidenceRejection::ThermalLimit);
    }
    if !window.credit_complete {
        return Err(EvidenceRejection::IncompleteCredit);
    }

    let work = window.accepted_difficulty_sum;
    let squared = window.accepted_difficulty_sum_squares;
    let valid_credit = if window.accepted_shares == 0 {
        work == 0.0 && squared == 0.0
    } else {
        let count = effective_shares(work, squared);
        let rounding_slack = 1e-9;
        positive_finite(work)
            && positive_finite(squared)
            && count >= 1.0 - rounding_slack
            && count <= window.accepted_shares as f64 * (1.0 + rounding_slack)
    };
    if !valid_credit {
        return Err(EvidenceRejection::InvalidCredit);
    }
    Ok(duration_s)
}

/// Evaluate repeat windows from one operating point. This is a screening bound:
/// jitter across windows is carried at full observed spread, then combined with
/// meter error and a normal approximation for difficulty-weighted share noise.
pub fn evaluate_candidate(
    policy: &EfficiencyPolicy,
    windows: &[EfficiencyWindow],
) -> Result<CandidateScore, EvidenceRejection> {
    if !policy.valid() {
        return Err(EvidenceRejection::InvalidPolicy);
    }
    if windows.len() < policy.min_windows {
        return Err(EvidenceRejection::TooFewWindows);
    }
    let mut ordered: Vec<_> = windows.iter().collect();
    ordered.sort_unstable_by_key(|window| window.start_ms);
    let first = ordered[0];
    if !first.scope.complete() {
        return Err(EvidenceRejection::MissingScope);
    }
    if !first.point.within_limits(policy) {
        return Err(EvidenceRejection::OperatingPointOutOfBounds);
    }

    let mut duration_s = 0.0;
    let mut energy_j = 0.0;
    let mut meter_error_j = 0.0;
    let mut peak_watts_upper: f64 = 0.0;
    let mut accepted_shares: u64 = 0;
    let mut difficulty = 0.0;
    let mut difficulty_squares = 0.0;
    let mut spans = Vec::with_capacity(windows.len());
    let mut rates = Vec::with_capacity(windows.len());
    for window in ordered {
        if window.scope != first.scope {
            return Err(EvidenceRejection::MixedScope);
        }
        if window.point != first.point {
            return Err(EvidenceRejection::MixedOperatingPoint);
        }
        let elapsed = validate_window(window, policy)?;
        let span = WindowSpan::from(window);
        if spans
            .last()
            .is_some_and(|previous| !span.follows(*previous))
        {
            return Err(EvidenceRejection::OverlappingOrInconsistentWindows);
        }
        if span.end_ms - first.start_ms > policy.max_pair_span_ms {
            return Err(EvidenceRejection::RunSpanExceeded);
        }
        spans.push(span);
        rates.push((
            window.wall_energy_j / elapsed,
            window.accepted_difficulty_sum / elapsed,
        ));
        duration_s += elapsed;
        energy_j += window.wall_energy_j;
        meter_error_j += window.wall_energy_j * window.wall_meter_relative_error;
        peak_watts_upper =
            peak_watts_upper.max(window.peak_wall_watts * (1.0 + window.wall_meter_relative_error));
        accepted_shares = accepted_shares
            .checked_add(window.accepted_shares)
            .ok_or(EvidenceRejection::NonFiniteScore)?;
        difficulty += window.accepted_difficulty_sum;
        difficulty_squares += window.accepted_difficulty_sum_squares;
    }
    if ![
        energy_j,
        meter_error_j,
        duration_s,
        difficulty,
        difficulty_squares,
    ]
    .into_iter()
    .all(f64::is_finite)
    {
        return Err(EvidenceRejection::NonFiniteScore);
    }
    if !positive_finite(difficulty) || !positive_finite(difficulty_squares) {
        return Err(EvidenceRejection::InsufficientCreditedWork);
    }
    let effective_count = effective_shares(difficulty, difficulty_squares);
    if effective_count < policy.min_effective_shares {
        return Err(EvidenceRejection::InsufficientCreditedWork);
    }

    let mean_watts = energy_j / duration_s;
    let mean_difficulty_per_s = difficulty / duration_s;
    let (power_drift, work_drift) = rates.into_iter().fold(
        (0.0_f64, 0.0_f64),
        |(power, work), (window_watts, window_difficulty_per_s)| {
            (
                power.max((window_watts / mean_watts - 1.0).abs()),
                work.max((window_difficulty_per_s / mean_difficulty_per_s - 1.0).abs()),
            )
        },
    );
    let energy_error = meter_error_j / energy_j + power_drift;
    let work_error = NORMAL_APPROXIMATION_WIDTH / effective_count.sqrt() + work_drift;
    let accepted_work_th = difficulty * TERAHASHES_PER_DIFFICULTY;
    let accepted_ths = accepted_work_th / duration_s;
    let accepted_ths_lower = accepted_ths * (1.0 - work_error).max(0.0);
    if accepted_ths_lower < policy.min_accepted_ths {
        return Err(EvidenceRejection::AcceptedThroughputFloor);
    }
    let jth = energy_j / accepted_work_th;
    let jth_lower = jth * (1.0 - energy_error).max(0.0) / (1.0 + work_error);
    let jth_upper = jth * (1.0 + energy_error) / (1.0 - work_error);
    if ![
        effective_count,
        accepted_work_th,
        accepted_ths,
        accepted_ths_lower,
        jth,
        jth_lower,
        jth_upper,
    ]
    .into_iter()
    .all(f64::is_finite)
    {
        return Err(EvidenceRejection::NonFiniteScore);
    }
    Ok(CandidateScore {
        scope: first.scope.clone(),
        point: first.point.clone(),
        windows: spans,
        accepted_shares,
        effective_shares: effective_count,
        wall_energy_j: energy_j,
        accepted_work_th,
        accepted_ths,
        accepted_ths_lower,
        wall_watts_upper: peak_watts_upper,
        jth,
        jth_lower,
        jth_upper,
        work_relative_error: work_error,
        policy: *policy,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowHoldReason {
    PolicyMismatch,
    NoComparablePoint,
    ImprovementBelowMargin,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ShadowDecision {
    Hold {
        reason: ShadowHoldReason,
    },
    Recommend {
        point: OperatingPoint,
        source: EvidenceSource,
        conservative_relative_improvement: f64,
        jth_upper: f64,
        accepted_ths_lower: f64,
    },
}

fn comparable_windows(baseline: &CandidateScore, candidate: &CandidateScore) -> bool {
    if [baseline, candidate].into_iter().any(|score| {
        score.windows.first().map(|span| span.applied_epoch)
            == score.windows.last().map(|span| span.applied_epoch)
    }) {
        return false;
    }
    let mut all: Vec<_> = baseline
        .windows
        .iter()
        .map(|span| (span, false))
        .chain(candidate.windows.iter().map(|span| (span, true)))
        .collect();
    all.sort_unstable_by_key(|(span, _)| span.start_ms);
    // At least one setting must bracket the other. An A,A,B,B run cannot
    // distinguish the settings from a single change in external conditions.
    if all
        .windows(2)
        .filter(|pair| pair[0].1 != pair[1].1)
        .take(2)
        .count()
        < 2
    {
        return false;
    }
    all.windows(2).all(|pair| {
        let (previous, previous_candidate) = pair[0];
        let (next, next_candidate) = pair[1];
        next.follows(*previous)
            && (previous_candidate == next_candidate
                || previous.applied_epoch != next.applied_epoch)
    }) && all.last().is_some_and(|(last, _)| {
        last.end_ms - all[0].0.start_ms <= baseline.policy.max_pair_span_ms
    })
}

/// Recommend the admissible neighbor with the lowest conservative J/TH. The
/// baseline lower bound supplies the improvement reference. This function has
/// no actuator, persistence, profile-promotion, or live telemetry interface.
pub fn recommend_shadow(
    policy: &EfficiencyPolicy,
    baseline: &CandidateScore,
    candidates: &[CandidateScore],
    attempted_candidates: usize,
) -> ShadowDecision {
    if baseline.policy != *policy {
        return ShadowDecision::Hold {
            reason: ShadowHoldReason::PolicyMismatch,
        };
    }
    // An upper Gaussian tail at sqrt(z² + 2 ln n) is at most 1/n of the
    // tail at z. Budget the approximate share-noise tails across the search
    // so trying more points does not make a small noisy win easier to select.
    let searches = attempted_candidates.max(candidates.len()).max(1) as f64;
    let width = (NORMAL_APPROXIMATION_WIDTH.powi(2) + 2.0 * searches.ln()).sqrt();
    let Some(reference) = baseline.search_bounds(width) else {
        return ShadowDecision::Hold {
            reason: ShadowHoldReason::NoComparablePoint,
        };
    };
    let best = candidates
        .iter()
        .filter(|candidate| {
            candidate.policy == *policy
                && candidate.scope == baseline.scope
                && candidate.point.is_neighbor_of(&baseline.point, policy)
                && comparable_windows(baseline, candidate)
        })
        .filter_map(|candidate| {
            let bounds = candidate.search_bounds(width)?;
            (bounds.accepted_ths_lower >= policy.min_accepted_ths).then_some((candidate, bounds))
        })
        .min_by(|(left, left_bounds), (right, right_bounds)| {
            left_bounds
                .jth_upper
                .total_cmp(&right_bounds.jth_upper)
                .then_with(|| {
                    right_bounds
                        .accepted_ths_lower
                        .total_cmp(&left_bounds.accepted_ths_lower)
                })
                .then_with(|| left.point.point_id.cmp(&right.point.point_id))
        });
    let Some((best, bounds)) = best else {
        return ShadowDecision::Hold {
            reason: ShadowHoldReason::NoComparablePoint,
        };
    };
    if bounds.jth_upper >= reference.jth_lower * (1.0 - policy.minimum_relative_improvement) {
        return ShadowDecision::Hold {
            reason: ShadowHoldReason::ImprovementBelowMargin,
        };
    }
    ShadowDecision::Recommend {
        point: best.point.clone(),
        source: best.source(),
        conservative_relative_improvement: 1.0 - bounds.jth_upper / reference.jth_lower,
        jth_upper: bounds.jth_upper,
        accepted_ths_lower: bounds.accepted_ths_lower,
    }
}

/// Explicit opt-in configuration gating graduated closed-loop measured-efficiency
/// + online MCR(V) optimization (WS-W3-2).
///
/// Default OFF (`capability_enabled: false`). Even when explicitly enabled,
/// every voltage move freezes on stale or missing metered power provenance and
/// requires verified voltage readback before committing frequency after voltage.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClosedLoopEfficiencyConfig {
    pub capability_enabled: bool,
    pub max_power_sample_age_ms: u64,
    pub max_voltage_step_mv: u16,
    pub max_freq_step_mhz: u16,
    pub voltage_readback_tolerance_mv: u16,
    pub min_goodput_fraction: f64,
}

impl Default for ClosedLoopEfficiencyConfig {
    fn default() -> Self {
        Self {
            capability_enabled: false,
            max_power_sample_age_ms: 15_000,
            max_voltage_step_mv: 50,
            max_freq_step_mhz: 25,
            voltage_readback_tolerance_mv: 30,
            min_goodput_fraction: 0.95,
        }
    }
}

/// Fresh metered power provenance gate for closed-loop V/F actuation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeteredPowerProvenance {
    pub source: crate::PowerAuthorityKind,
    pub age_ms: u64,
    pub wall_watts: f64,
}

impl MeteredPowerProvenance {
    /// True ONLY when power comes from a measured electrical source (`Pmbus` or `Adc`)
    /// within the freshness budget and carries finite positive watts.
    pub fn is_fresh_metered(&self, max_age_ms: u64) -> bool {
        self.source.is_measured()
            && self.age_ms <= max_age_ms
            && self.wall_watts.is_finite()
            && self.wall_watts > 0.0
    }
}

/// Typed action emitted by [`ClosedLoopEfficiencyController`].
/// Never emits simultaneous V and F writes on the same tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedLoopAction {
    Disabled,
    FreezeStaleOrMissingPower,
    HoldGoodputBelowFloor,
    HoldWaitingForVerifiedVoltage { pending_voltage_mv: u16 },
    RequestVoltageStep {
        target_voltage_mv: u16,
        queued_freq_mhz_after_readback: u16,
    },
    CommitFrequencyAfterReadback {
        verified_voltage_mv: u16,
        target_freq_mhz: u16,
    },
    Hold,
}

/// Graduated closed-loop efficiency + online MCR(V) step supervisor (WS-W3-2).
///
/// Enforces:
/// 1. Explicit `capability_enabled` opt-in (default OFF).
/// 2. Fresh metered power provenance (`Pmbus`/`Adc`, `age_ms <= max_power_sample_age_ms`);
///    any stale, missing, or estimated sample freezes V-moves immediately.
/// 3. Strictly sequential V → verified readback → F commit (`A04`).
/// 4. Goodput floor enforcement before any efficiency trial.
#[derive(Debug, Clone)]
pub struct ClosedLoopEfficiencyController {
    config: ClosedLoopEfficiencyConfig,
    pending_voltage_step: Option<(u16, u16)>,
}

impl ClosedLoopEfficiencyController {
    pub fn new(config: ClosedLoopEfficiencyConfig) -> Self {
        Self {
            config,
            pending_voltage_step: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.capability_enabled
    }

    pub fn pending_voltage_mv(&self) -> Option<u16> {
        self.pending_voltage_step.map(|(v, _)| v)
    }

    /// Record a verified voltage readback from the rail controller.
    /// Returns `CommitFrequencyAfterReadback` ONLY when `actual_mv` is `Some`
    /// and within `voltage_readback_tolerance_mv` of the pending target voltage.
    /// `None` (unverified / PIC16) never commits F after V.
    pub fn on_voltage_readback(&mut self, actual_mv: Option<u16>) -> ClosedLoopAction {
        if !self.config.capability_enabled {
            self.pending_voltage_step = None;
            return ClosedLoopAction::Disabled;
        }
        let Some((pending_v, queued_f)) = self.pending_voltage_step else {
            return ClosedLoopAction::Hold;
        };
        match actual_mv {
            Some(measured_v)
                if measured_v.abs_diff(pending_v) <= self.config.voltage_readback_tolerance_mv =>
            {
                self.pending_voltage_step = None;
                ClosedLoopAction::CommitFrequencyAfterReadback {
                    verified_voltage_mv: measured_v,
                    target_freq_mhz: queued_f,
                }
            }
            _ => ClosedLoopAction::HoldWaitingForVerifiedVoltage {
                pending_voltage_mv: pending_v,
            },
        }
    }

    /// Propose the next bounded closed-loop step from a validated
    /// `CandidateScore` improvement, fresh metered power, goodput fraction,
    /// and optional online `QuadraticFunc` MCR(V) ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_step(
        &mut self,
        power: Option<MeteredPowerProvenance>,
        goodput_fraction: f64,
        current_voltage_mv: u16,
        current_freq_mhz: u16,
        recommended: Option<&CandidateScore>,
        baseline: &CandidateScore,
        mcr_curve: Option<&crate::mcr_fit::QuadraticFunc>,
    ) -> ClosedLoopAction {
        if !self.config.capability_enabled {
            return ClosedLoopAction::Disabled;
        }
        if let Some((pending_v, _)) = self.pending_voltage_step {
            return ClosedLoopAction::HoldWaitingForVerifiedVoltage {
                pending_voltage_mv: pending_v,
            };
        }
        let Some(sample) = power else {
            return ClosedLoopAction::FreezeStaleOrMissingPower;
        };
        if !sample.is_fresh_metered(self.config.max_power_sample_age_ms) {
            return ClosedLoopAction::FreezeStaleOrMissingPower;
        }
        if !goodput_fraction.is_finite() || goodput_fraction < self.config.min_goodput_fraction {
            return ClosedLoopAction::HoldGoodputBelowFloor;
        }
        let Some(candidate) = recommended else {
            return ClosedLoopAction::Hold;
        };
        // Only actuate on physical calibrated wall-meter evidence that beats baseline upper J/TH.
        if candidate.source() != EvidenceSource::CalibratedWallMeter
            || baseline.source() != EvidenceSource::CalibratedWallMeter
            || candidate.jth_upper >= baseline.jth_lower
        {
            return ClosedLoopAction::Hold;
        }
        let Some(chain) = candidate.point().chains.first() else {
            return ClosedLoopAction::Hold;
        };
        let desired_v = chain.rail_mv;
        let desired_f = chain.chip_mhz.iter().copied().min().unwrap_or(current_freq_mhz);
        let bounded_v = if desired_v > current_voltage_mv {
            current_voltage_mv.saturating_add(
                desired_v
                    .saturating_sub(current_voltage_mv)
                    .min(self.config.max_voltage_step_mv),
            )
        } else {
            current_voltage_mv.saturating_sub(
                current_voltage_mv
                    .saturating_sub(desired_v)
                    .min(self.config.max_voltage_step_mv),
            )
        };
        // Cap queued frequency to the online MCR(V) quadratic ceiling when available.
        let mcr_capped_f = match mcr_curve {
            Some(curve) => {
                let predicted = curve.predict_voltage_mv(bounded_v);
                if predicted.is_finite() && predicted > 0.0 {
                    desired_f.min(predicted.floor() as u16)
                } else {
                    desired_f
                }
            }
            None => desired_f,
        };
        let bounded_f = if mcr_capped_f > current_freq_mhz {
            current_freq_mhz.saturating_add(
                mcr_capped_f
                    .saturating_sub(current_freq_mhz)
                    .min(self.config.max_freq_step_mhz),
            )
        } else {
            current_freq_mhz.saturating_sub(
                current_freq_mhz
                    .saturating_sub(mcr_capped_f)
                    .min(self.config.max_freq_step_mhz),
            )
        };

        if bounded_v != current_voltage_mv {
            self.pending_voltage_step = Some((bounded_v, bounded_f));
            ClosedLoopAction::RequestVoltageStep {
                target_voltage_mv: bounded_v,
                queued_freq_mhz_after_readback: bounded_f,
            }
        } else if bounded_f != current_freq_mhz {
            ClosedLoopAction::CommitFrequencyAfterReadback {
                verified_voltage_mv: current_voltage_mv,
                target_freq_mhz: bounded_f,
            }
        } else {
            ClosedLoopAction::Hold
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> EfficiencyPolicy {
        EfficiencyPolicy {
            min_window_ms: 400_000,
            max_observation_gap_ms: 5_000,
            min_settle_ms: 30_000,
            min_windows: 2,
            min_effective_shares: 100.0,
            min_accepted_ths: 170.0,
            max_wall_watts: 3_500.0,
            max_chip_temp_c: 80.0,
            min_frequency_mhz: 450,
            max_frequency_mhz: 700,
            min_voltage_mv: 12_000,
            max_voltage_mv: 14_000,
            max_frequency_step_mhz: 40,
            max_voltage_step_mv: 250,
            max_pair_span_ms: 4_000_000,
            minimum_relative_improvement: 0.025,
        }
    }

    fn window(point_id: u64, applied_epoch: u64, watts: f64, shares: u64) -> EfficiencyWindow {
        let acknowledged_at_ms = (applied_epoch - 1) * 500_000;
        let start_ms = acknowledged_at_ms + 30_000;
        EfficiencyWindow {
            scope: EvidenceScope {
                run_id: "synthetic-a-b".into(),
                hardware_id: "fixture-unit".into(),
                firmware_id: "fixture-firmware".into(),
                pool_route_id: "fixture-route".into(),
                meter_id: "fixture-meter".into(),
                calibration_id: "fixture-calibration".into(),
                source: EvidenceSource::Synthetic,
            },
            point: OperatingPoint {
                point_id,
                chains: vec![AppliedChainSettings {
                    chain_id: 1,
                    rail_mv: 13_000,
                    chip_mhz: vec![if point_id == 1 { 550 } else { 530 }; 2],
                }],
            },
            applied_epoch,
            acknowledged_at_ms,
            start_ms,
            end_ms: start_ms + 400_000,
            wall_energy_j: watts * 400.0,
            wall_meter_relative_error: 0.005,
            peak_wall_watts: watts + 50.0,
            power_max_gap_ms: 1000,
            peak_chip_temp_c: 70.0,
            thermal_max_gap_ms: 1000,
            thermal_throttled: false,
            credit_complete: true,
            accepted_shares: shares,
            accepted_difficulty_sum: shares as f64 * 800.0,
            accepted_difficulty_sum_squares: shares as f64 * 800.0_f64.powi(2),
        }
    }

    fn baseline() -> [EfficiencyWindow; 2] {
        [window(1, 1, 3000.0, 24_000), window(1, 3, 3000.0, 24_000)]
    }

    fn candidate(watts: f64) -> [EfficiencyWindow; 2] {
        [window(2, 2, watts, 24_000), window(2, 4, watts, 24_000)]
    }

    #[test]
    fn recommends_a_bounded_improvement_from_interleaved_synthetic_visits() {
        let policy = policy();
        let baseline = evaluate_candidate(&policy, &baseline()).unwrap();
        let candidate = evaluate_candidate(&policy, &candidate(2600.0)).unwrap();
        assert!(
            (baseline.accepted_ths - (24_000.0 * 800.0 * TERAHASHES_PER_DIFFICULTY / 400.0)).abs()
                < 1e-9
        );
        assert!((baseline.effective_shares - 48_000.0).abs() < 1e-8);
        assert!((candidate.jth - 2600.0 / candidate.accepted_ths).abs() < 1e-9);
        let advice = recommend_shadow(&policy, &baseline, &[candidate], 1);
        assert!(matches!(advice, ShadowDecision::Recommend {
            source: EvidenceSource::Synthetic, conservative_relative_improvement, ..
        } if conservative_relative_improvement > 0.10));
        let json = serde_json::to_value(advice).unwrap();
        assert_eq!(json["source"], "synthetic");
        assert_eq!(json["decision"], "recommend");
    }

    #[test]
    fn holds_when_nominal_returns_are_smaller_than_uncertainty_and_margin() {
        let policy = policy();
        let baseline = evaluate_candidate(&policy, &baseline()).unwrap();
        let candidate = evaluate_candidate(&policy, &candidate(2940.0)).unwrap();
        assert!(candidate.jth < baseline.jth);
        assert_eq!(
            recommend_shadow(&policy, &baseline, &[candidate], 1),
            ShadowDecision::Hold {
                reason: ShadowHoldReason::ImprovementBelowMargin,
            }
        );
    }

    #[test]
    fn before_after_shift_without_interleaved_points_cannot_recommend() {
        let policy = policy();
        let before = [window(1, 1, 3000.0, 24_000), window(1, 2, 3000.0, 24_000)];
        let after = [window(2, 3, 2400.0, 24_000), window(2, 4, 2400.0, 24_000)];
        let before = evaluate_candidate(&policy, &before).unwrap();
        let after = evaluate_candidate(&policy, &after).unwrap();
        assert!(after.jth_upper < before.jth_lower);
        assert_eq!(
            recommend_shadow(&policy, &before, &[after], 1),
            ShadowDecision::Hold {
                reason: ShadowHoldReason::NoComparablePoint
            }
        );
    }

    #[test]
    fn searching_many_points_widens_the_share_noise_bound() {
        let policy = EfficiencyPolicy {
            max_pair_span_ms: 140_000_000,
            ..policy()
        };
        let baseline = evaluate_candidate(&policy, &baseline()).unwrap();
        let first = evaluate_candidate(&policy, &candidate(2820.0)).unwrap();
        assert!(matches!(
            recommend_shadow(&policy, &baseline, std::slice::from_ref(&first), 1),
            ShadowDecision::Recommend { .. }
        ));
        assert_eq!(
            recommend_shadow(&policy, &baseline, &[first], 128),
            ShadowDecision::Hold {
                reason: ShadowHoldReason::ImprovementBelowMargin
            }
        );
    }

    #[test]
    fn chooses_the_lowest_conservative_jth_across_qualified_points() {
        let policy = policy();
        let reference = [window(1, 1, 3000.0, 24_000), window(1, 6, 3000.0, 24_000)];
        let first_candidate = [window(2, 2, 2600.0, 24_000), window(2, 5, 2600.0, 24_000)];
        let baseline = evaluate_candidate(&policy, &reference).unwrap();
        let earlier = evaluate_candidate(&policy, &first_candidate).unwrap();
        let mut later = [window(3, 3, 2480.0, 24_000), window(3, 4, 2480.0, 24_000)];
        for window in &mut later {
            window.point.chains[0].chip_mhz = vec![520; 2];
        }
        let later = evaluate_candidate(&policy, &later).unwrap();
        for options in [[earlier.clone(), later.clone()], [later.clone(), earlier]] {
            assert!(
                matches!(recommend_shadow(&policy, &baseline, &options, options.len()),
                ShadowDecision::Recommend { point, .. } if point.point_id == later.point().point_id)
            );
        }
    }

    #[test]
    fn zero_work_and_concentrated_share_weights_leave_the_point_unqualified() {
        let policy = policy();
        let outage = [window(1, 1, 3000.0, 0), window(1, 3, 3000.0, 0)];
        assert_eq!(
            evaluate_candidate(&policy, &outage).unwrap_err(),
            EvidenceRejection::InsufficientCreditedWork
        );
        let mut concentrated = baseline();
        for window in &mut concentrated {
            window.accepted_difficulty_sum_squares = 0.98 * window.accepted_difficulty_sum.powi(2);
        }
        assert_eq!(
            evaluate_candidate(&policy, &concentrated).unwrap_err(),
            EvidenceRejection::InsufficientCreditedWork
        );
    }

    #[test]
    fn bars_low_goodput_even_when_the_nominal_efficiency_improves() {
        let policy = policy();
        let lower_goodput = [window(2, 2, 1550.0, 18_000), window(2, 4, 1550.0, 18_000)];
        assert_eq!(
            evaluate_candidate(&policy, &lower_goodput).unwrap_err(),
            EvidenceRejection::AcceptedThroughputFloor
        );
        let outage = [window(2, 2, 1550.0, 48_000), window(2, 4, 1550.0, 0)];
        assert_eq!(
            evaluate_candidate(&policy, &outage).unwrap_err(),
            EvidenceRejection::AcceptedThroughputFloor
        );
    }

    #[test]
    fn rejects_unsettled_overlapping_or_unattributed_evidence() {
        let policy = policy();
        let mut unsettled = baseline();
        unsettled[0].acknowledged_at_ms = unsettled[0].start_ms - 1;
        assert_eq!(
            evaluate_candidate(&policy, &unsettled).unwrap_err(),
            EvidenceRejection::UnsettledOrInvalidEpoch
        );
        let duplicate = [baseline()[0].clone(), baseline()[0].clone()];
        assert_eq!(
            evaluate_candidate(&policy, &duplicate).unwrap_err(),
            EvidenceRejection::OverlappingOrInconsistentWindows
        );
        let mut unattributed = baseline();
        unattributed[1].credit_complete = false;
        assert_eq!(
            evaluate_candidate(&policy, &unattributed).unwrap_err(),
            EvidenceRejection::IncompleteCredit
        );
        let mut unrelated = baseline();
        unrelated[1].point.chains[0].chip_mhz[0] += 1;
        assert_eq!(
            evaluate_candidate(&policy, &unrelated).unwrap_err(),
            EvidenceRejection::MixedOperatingPoint
        );
    }

    #[test]
    fn requires_fresh_power_and_temperature_and_accounts_for_meter_error() {
        let policy = policy();
        let mut missing_power = baseline();
        missing_power[0].power_max_gap_ms = policy.max_observation_gap_ms + 1;
        assert_eq!(
            evaluate_candidate(&policy, &missing_power).unwrap_err(),
            EvidenceRejection::PowerCoverageGap
        );
        let mut missing_thermal = baseline();
        missing_thermal[0].thermal_max_gap_ms = 0;
        assert_eq!(
            evaluate_candidate(&policy, &missing_thermal).unwrap_err(),
            EvidenceRejection::ThermalCoverageGap
        );
        let mut throttled = baseline();
        throttled[0].thermal_throttled = true;
        assert_eq!(
            evaluate_candidate(&policy, &throttled).unwrap_err(),
            EvidenceRejection::ThermalLimit
        );
        let mut nominally_safe = baseline();
        nominally_safe[0].peak_wall_watts = 3490.0;
        assert_eq!(
            evaluate_candidate(&policy, &nominally_safe).unwrap_err(),
            EvidenceRejection::WallPowerLimit
        );
    }

    #[test]
    fn refuses_different_provenance_and_reused_applied_epochs() {
        let policy = policy();
        let baseline = evaluate_candidate(&policy, &baseline()).unwrap();
        let mut physical = candidate(2500.0);
        for window in &mut physical {
            window.scope.source = EvidenceSource::CalibratedWallMeter;
        }
        let physical = evaluate_candidate(&policy, &physical).unwrap();
        let overlapping = [window(2, 1, 2500.0, 24_000), window(2, 3, 2500.0, 24_000)];
        let overlapping = evaluate_candidate(&policy, &overlapping).unwrap();
        assert_eq!(
            recommend_shadow(&policy, &baseline, &[physical, overlapping], 2),
            ShadowDecision::Hold {
                reason: ShadowHoldReason::NoComparablePoint,
            }
        );
        let mut changed_calibration = candidate(2500.0);
        changed_calibration[1].scope.calibration_id = "new-calibration".into();
        assert_eq!(
            evaluate_candidate(&policy, &changed_calibration).unwrap_err(),
            EvidenceRejection::MixedScope
        );
    }

    #[test]
    fn checks_individual_chip_frequency_steps_instead_of_the_average() {
        let policy = policy();
        let baseline = evaluate_candidate(&policy, &baseline()).unwrap();
        let mut far = candidate(2500.0);
        for window in &mut far {
            window.point.chains[0].chip_mhz = vec![509, 550];
        }
        let far = evaluate_candidate(&policy, &far).unwrap();
        assert_eq!(
            recommend_shadow(&policy, &baseline, &[far], 1),
            ShadowDecision::Hold {
                reason: ShadowHoldReason::NoComparablePoint,
            }
        );
    }

    #[test]
    fn closed_loop_controller_freezes_on_stale_power_and_gates_freq_on_readback() {
        let mut disabled = ClosedLoopEfficiencyController::new(ClosedLoopEfficiencyConfig::default());
        assert!(!disabled.is_enabled());

        let policy = policy();
        let mut base_windows = baseline();
        for w in &mut base_windows {
            w.scope.source = EvidenceSource::CalibratedWallMeter;
        }
        let base_score = evaluate_candidate(&policy, &base_windows).unwrap();

        let mut cand_windows = candidate(2100.0);
        for w in &mut cand_windows {
            w.scope.source = EvidenceSource::CalibratedWallMeter;
            w.point.chains[0].rail_mv = 12_950;
            w.point.chains[0].chip_mhz = vec![540, 540];
        }
        let cand_score = evaluate_candidate(&policy, &cand_windows).unwrap();

        let fresh_pmbus = MeteredPowerProvenance {
            source: crate::PowerAuthorityKind::Pmbus,
            age_ms: 1_000,
            wall_watts: 2100.0,
        };
        assert_eq!(
            disabled.evaluate_step(Some(fresh_pmbus), 0.99, 13_000, 550, Some(&cand_score), &base_score, None),
            ClosedLoopAction::Disabled
        );

        let mut ctrl = ClosedLoopEfficiencyController::new(ClosedLoopEfficiencyConfig {
            capability_enabled: true,
            ..ClosedLoopEfficiencyConfig::default()
        });

        // Missing, stale, or estimated power MUST freeze V-moves.
        assert_eq!(
            ctrl.evaluate_step(None, 0.99, 13_000, 550, Some(&cand_score), &base_score, None),
            ClosedLoopAction::FreezeStaleOrMissingPower
        );
        let stale = MeteredPowerProvenance { age_ms: 30_000, ..fresh_pmbus };
        assert_eq!(
            ctrl.evaluate_step(Some(stale), 0.99, 13_000, 550, Some(&cand_score), &base_score, None),
            ClosedLoopAction::FreezeStaleOrMissingPower
        );
        let estimated = MeteredPowerProvenance {
            source: crate::PowerAuthorityKind::Estimated,
            ..fresh_pmbus
        };
        assert_eq!(
            ctrl.evaluate_step(Some(estimated), 0.99, 13_000, 550, Some(&cand_score), &base_score, None),
            ClosedLoopAction::FreezeStaleOrMissingPower
        );

        // Fresh metered PMBus + online MCR(V) curve emits RequestVoltageStep first (never simultaneous V+F).
        let mcr = crate::mcr_fit::QuadraticFunc { a: 0.0, b: 40.0, c: 20.0 }; // 40*12.95+20 = 538 MHz
        let step = ctrl.evaluate_step(
            Some(fresh_pmbus),
            0.99,
            13_000,
            550,
            Some(&cand_score),
            &base_score,
            Some(&mcr),
        );
        assert_eq!(
            step,
            ClosedLoopAction::RequestVoltageStep {
                target_voltage_mv: 12_950,
                queued_freq_mhz_after_readback: 538,
            }
        );

        // Unverified (None) or out-of-tolerance readback refuses to commit F after V.
        assert_eq!(
            ctrl.on_voltage_readback(None),
            ClosedLoopAction::HoldWaitingForVerifiedVoltage { pending_voltage_mv: 12_950 }
        );
        assert_eq!(
            ctrl.on_voltage_readback(Some(13_100)),
            ClosedLoopAction::HoldWaitingForVerifiedVoltage { pending_voltage_mv: 12_950 }
        );

        // Verified in-tolerance readback commits F after V.
        assert_eq!(
            ctrl.on_voltage_readback(Some(12_960)),
            ClosedLoopAction::CommitFrequencyAfterReadback {
                verified_voltage_mv: 12_960,
                target_freq_mhz: 538,
            }
        );
        assert_eq!(ctrl.pending_voltage_mv(), None);
    }
}
