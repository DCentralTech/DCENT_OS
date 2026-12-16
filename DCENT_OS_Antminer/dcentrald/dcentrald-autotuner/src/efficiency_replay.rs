//! Join timestamped evidence from one settled operating-point interval.
//!
//! The caller supplies a normalized capture from the actuation, meter, thermal
//! and pool owners. This checks consistency within that capture. Trust in the
//! upstream owners and their capture integrity is a separate admission step.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::measured_efficiency::{EfficiencyWindow, EvidenceScope, OperatingPoint};

const MAX_SAMPLES: usize = 16_384;
const MAX_SUBMISSIONS: usize = 65_536;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEfficiencyWindow {
    pub scope: EvidenceScope,
    pub point: OperatingPoint,
    pub applied_epoch: u64,
    pub acknowledged_at_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub outcomes_through_ms: u64,
    pub wall_meter_relative_error: f64,
    pub power: Vec<ReplayPowerSample>,
    pub thermal: Vec<ReplayThermalSample>,
    /// Submission count from the independent capture boundary for this window.
    pub expected_submissions: u64,
    pub submissions: Vec<ReplaySubmission>,
    pub outcomes: Vec<ReplayOutcome>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayPowerSample {
    pub at_ms: u64,
    pub applied_epoch: u64,
    pub meter_id: String,
    pub calibration_id: String,
    pub wall_watts: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayThermalSample {
    pub at_ms: u64,
    pub applied_epoch: u64,
    pub chains: Vec<ReplayChainTemperature>,
    pub throttled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayChainTemperature {
    pub chain_id: u8,
    pub hottest_chip_c: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaySubmission {
    /// Capture-local wire submit ID including the connection identity.
    pub id: u64,
    pub applied_epoch: u64,
    pub work_started_at_ms: u64,
    pub submitted_at_ms: u64,
    /// Pool-assigned difficulty in the common Bitcoin reference. Normalize
    /// exact target credit upstream and preserve fractional difficulty.
    pub assigned_difficulty: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayOutcome {
    pub id: u64,
    pub at_ms: u64,
    pub result: ReplayOutcomeKind,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayOutcomeKind {
    Accepted,
    Rejected,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayRejection {
    InvalidInterval,
    InputLimit,
    PowerCoverage,
    PowerIdentity,
    ThermalCoverage,
    ThermalIdentity,
    InvalidSubmission,
    DuplicateSubmission,
    UnmatchedOutcome,
    DuplicateOutcome,
    InvalidOutcomeTime,
}

fn max_sample_gap(times: impl Iterator<Item = u64>, start: u64, end: u64) -> Option<u64> {
    let mut times = times;
    if times.next()? != start {
        return None;
    }
    let mut previous = start;
    let mut max_gap = 0;
    for time in times {
        let gap = time.checked_sub(previous)?;
        if gap == 0 || time > end {
            return None;
        }
        max_gap = max_gap.max(gap);
        previous = time;
    }
    (previous == end && max_gap > 0).then_some(max_gap)
}

impl RawEfficiencyWindow {
    pub fn into_window(self) -> Result<EfficiencyWindow, ReplayRejection> {
        if self.start_ms >= self.end_ms
            || self.acknowledged_at_ms > self.start_ms
            || self.outcomes_through_ms < self.end_ms
            || self.applied_epoch == 0
        {
            return Err(ReplayRejection::InvalidInterval);
        }
        if self.power.len() > MAX_SAMPLES
            || self.thermal.len() > MAX_SAMPLES
            || self.submissions.len() > MAX_SUBMISSIONS
            || self.outcomes.len() > MAX_SUBMISSIONS
        {
            return Err(ReplayRejection::InputLimit);
        }
        let power_max_gap_ms = max_sample_gap(
            self.power.iter().map(|sample| sample.at_ms),
            self.start_ms,
            self.end_ms,
        )
        .ok_or(ReplayRejection::PowerCoverage)?;
        let thermal_max_gap_ms = max_sample_gap(
            self.thermal.iter().map(|sample| sample.at_ms),
            self.start_ms,
            self.end_ms,
        )
        .ok_or(ReplayRejection::ThermalCoverage)?;
        if self.power.iter().any(|sample| {
            sample.applied_epoch != self.applied_epoch
                || sample.meter_id != self.scope.meter_id
                || sample.calibration_id != self.scope.calibration_id
                || !sample.wall_watts.is_finite()
                || sample.wall_watts <= 0.0
        }) {
            return Err(ReplayRejection::PowerIdentity);
        }
        if self.point.chains.is_empty()
            || self.thermal.iter().any(|sample| {
                sample.applied_epoch != self.applied_epoch
                    || sample.chains.len() != self.point.chains.len()
                    || sample
                        .chains
                        .iter()
                        .zip(&self.point.chains)
                        .any(|(observed, applied)| {
                            observed.chain_id != applied.chain_id
                                || !observed.hottest_chip_c.is_finite()
                                || observed.hottest_chip_c < -273.15
                        })
            })
        {
            return Err(ReplayRejection::ThermalIdentity);
        }

        let mut submissions = HashMap::with_capacity(self.submissions.len());
        for submit in &self.submissions {
            if submit.id == 0
                || submit.applied_epoch != self.applied_epoch
                || !(self.start_ms..self.end_ms).contains(&submit.work_started_at_ms)
                || !(submit.work_started_at_ms..self.end_ms).contains(&submit.submitted_at_ms)
                || !submit.assigned_difficulty.is_finite()
                || submit.assigned_difficulty <= 0.0
            {
                return Err(ReplayRejection::InvalidSubmission);
            }
            if submissions.insert(submit.id, submit).is_some() {
                return Err(ReplayRejection::DuplicateSubmission);
            }
        }
        let mut outcomes = HashSet::with_capacity(self.outcomes.len());
        let mut accepted_shares = 0;
        let mut accepted_difficulty_sum = 0.0;
        let mut accepted_difficulty_sum_squares = 0.0;
        for outcome in &self.outcomes {
            let submit = submissions
                .get(&outcome.id)
                .ok_or(ReplayRejection::UnmatchedOutcome)?;
            if !outcomes.insert(outcome.id) {
                return Err(ReplayRejection::DuplicateOutcome);
            }
            if !(submit.submitted_at_ms..=self.outcomes_through_ms).contains(&outcome.at_ms) {
                return Err(ReplayRejection::InvalidOutcomeTime);
            }
            if matches!(outcome.result, ReplayOutcomeKind::Accepted) {
                accepted_shares += 1;
                accepted_difficulty_sum += submit.assigned_difficulty;
                accepted_difficulty_sum_squares += submit.assigned_difficulty.powi(2);
            }
        }

        let wall_energy_j = self
            .power
            .windows(2)
            .map(|pair| {
                let seconds = (pair[1].at_ms - pair[0].at_ms) as f64 / 1000.0;
                0.5 * (pair[0].wall_watts + pair[1].wall_watts) * seconds
            })
            .sum();
        let peak_wall_watts = self
            .power
            .iter()
            .map(|sample| sample.wall_watts)
            .fold(0.0, f64::max);
        let peak_chip_temp_c = self
            .thermal
            .iter()
            .flat_map(|sample| &sample.chains)
            .map(|chain| chain.hottest_chip_c)
            .fold(f64::NEG_INFINITY, f64::max);
        let thermal_throttled = self.thermal.iter().any(|sample| sample.throttled);

        Ok(EfficiencyWindow {
            scope: self.scope,
            point: self.point,
            applied_epoch: self.applied_epoch,
            acknowledged_at_ms: self.acknowledged_at_ms,
            start_ms: self.start_ms,
            end_ms: self.end_ms,
            wall_energy_j,
            wall_meter_relative_error: self.wall_meter_relative_error,
            peak_wall_watts,
            power_max_gap_ms,
            peak_chip_temp_c,
            thermal_max_gap_ms,
            thermal_throttled,
            credit_complete: outcomes.len() == submissions.len()
                && submissions.len() as u64 == self.expected_submissions,
            accepted_shares,
            accepted_difficulty_sum,
            accepted_difficulty_sum_squares,
        })
    }
}

/// Offline frequency-only trial proposals. A ceiling is required for increases.
/// The caller must supply it from verified stability evidence at this rail.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialChainLimits {
    pub chain_id: u8,
    pub chip_id: u16,
    pub verified_max_chip_mhz: Option<Vec<u16>>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialDirection {
    Lower,
    Higher,
}

#[derive(Debug, Serialize)]
pub struct FixedRailTrial {
    pub point: OperatingPoint,
    pub direction: TrialDirection,
    /// `None` denotes a coordinated step. A chain ID limits the step to one chain.
    pub chain_id: Option<u8>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanRejection {
    InvalidPolicyOrBaseline,
    IncompleteChainLimits,
    UnknownPllOrUnlistedBaseline,
    InvalidCeiling,
    PointIdExhausted,
}

/// Propose one actual PLL bin in either direction for the whole unit and for
/// each board independently. Keep the existing rail and no more than the
/// policy's frequency step. The proposal has no measured J/TH or actuation API.
pub fn plan_fixed_rail_trials(
    policy: &crate::measured_efficiency::EfficiencyPolicy,
    baseline: &OperatingPoint,
    chain_limits: &[TrialChainLimits],
) -> Result<Vec<FixedRailTrial>, PlanRejection> {
    use dcentrald_asic::drivers::MinerProfile;

    if !policy.valid() || !baseline.within_limits(policy) {
        return Err(PlanRejection::InvalidPolicyOrBaseline);
    }
    if chain_limits.len() != baseline.chains.len() || chain_limits.len() > 15 {
        return Err(PlanRejection::IncompleteChainLimits);
    }
    let mut lower = baseline.chains.clone();
    let mut higher = baseline.chains.clone();
    for (((original, limits), lower), higher) in baseline
        .chains
        .iter()
        .zip(chain_limits)
        .zip(&mut lower)
        .zip(&mut higher)
    {
        if original.chain_id != limits.chain_id {
            return Err(PlanRejection::IncompleteChainLimits);
        }
        let pll = MinerProfile::pll_frequencies_for_chip(limits.chip_id);
        if pll.is_empty() || original.chip_mhz.iter().any(|mhz| !pll.contains(mhz)) {
            return Err(PlanRejection::UnknownPllOrUnlistedBaseline);
        }
        if let Some(ceiling) = &limits.verified_max_chip_mhz {
            if ceiling.len() != original.chip_mhz.len()
                || ceiling
                    .iter()
                    .zip(&original.chip_mhz)
                    .any(|(max, current)| max < current)
            {
                return Err(PlanRejection::InvalidCeiling);
            }
        }
        for (chip, &current) in original.chip_mhz.iter().enumerate() {
            let distance = policy.max_frequency_step_mhz;
            let min = policy
                .min_frequency_mhz
                .max(current.saturating_sub(distance));
            lower.chip_mhz[chip] = pll
                .iter()
                .copied()
                .filter(|&mhz| min <= mhz && mhz < current)
                .max()
                .unwrap_or(current);
            let verified_max = limits
                .verified_max_chip_mhz
                .as_ref()
                .map_or(current, |max| max[chip]);
            let max = verified_max
                .min(policy.max_frequency_mhz)
                .min(current.saturating_add(distance));
            higher.chip_mhz[chip] = pll
                .iter()
                .copied()
                .filter(|&mhz| current < mhz && mhz <= max)
                .min()
                .unwrap_or(current);
        }
    }

    let mut trials = Vec::<FixedRailTrial>::new();
    let mut add = |chains, direction, chain_id| -> Result<(), PlanRejection> {
        if baseline.chains == chains || trials.iter().any(|trial| trial.point.chains == chains) {
            return Ok(());
        }
        let point_id = baseline
            .point_id
            .checked_add(trials.len() as u64 + 1)
            .ok_or(PlanRejection::PointIdExhausted)?;
        trials.push(FixedRailTrial {
            point: OperatingPoint { point_id, chains },
            direction,
            chain_id,
        });
        Ok(())
    };
    for (changed, direction) in [
        (lower, TrialDirection::Lower),
        (higher, TrialDirection::Higher),
    ] {
        add(changed.clone(), direction, None)?;
        for (index, chain) in changed.into_iter().enumerate() {
            if chain != baseline.chains[index] {
                let chain_id = chain.chain_id;
                let mut trial = baseline.chains.clone();
                trial[index] = chain;
                add(trial, direction, Some(chain_id))?;
            }
        }
    }
    Ok(trials)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::measured_efficiency::{AppliedChainSettings, EfficiencyPolicy, EvidenceSource};

    fn point() -> OperatingPoint {
        OperatingPoint {
            point_id: 1,
            chains: [0, 2]
                .into_iter()
                .map(|chain_id| AppliedChainSettings {
                    chain_id,
                    rail_mv: 9_000,
                    chip_mhz: vec![600, 600],
                })
                .collect(),
        }
    }

    fn raw_window() -> RawEfficiencyWindow {
        RawEfficiencyWindow {
            scope: EvidenceScope {
                run_id: "fixture".into(),
                hardware_id: "fixture-hardware".into(),
                firmware_id: "fixture-firmware".into(),
                pool_route_id: "fixture-route".into(),
                meter_id: "fixture-meter".into(),
                calibration_id: "fixture-calibration".into(),
                source: EvidenceSource::Synthetic,
            },
            point: point(),
            applied_epoch: 7,
            acknowledged_at_ms: 5,
            start_ms: 1_000,
            end_ms: 3_000,
            outcomes_through_ms: 6_000,
            wall_meter_relative_error: 0.01,
            power: [(1_000, 100.0), (3_000, 200.0)]
                .into_iter()
                .map(|(at_ms, wall_watts)| ReplayPowerSample {
                    at_ms,
                    applied_epoch: 7,
                    wall_watts,
                    meter_id: "fixture-meter".into(),
                    calibration_id: "fixture-calibration".into(),
                })
                .collect(),
            thermal: [1_000, 3_000]
                .into_iter()
                .map(|at_ms| ReplayThermalSample {
                    at_ms,
                    applied_epoch: 7,
                    throttled: false,
                    chains: vec![
                        ReplayChainTemperature {
                            chain_id: 0,
                            hottest_chip_c: 62.0,
                        },
                        ReplayChainTemperature {
                            chain_id: 2,
                            hottest_chip_c: 65.0,
                        },
                    ],
                })
                .collect(),
            expected_submissions: 2,
            submissions: [1, 2]
                .into_iter()
                .map(|id| ReplaySubmission {
                    id,
                    applied_epoch: 7,
                    work_started_at_ms: 1_100,
                    submitted_at_ms: 2_000,
                    assigned_difficulty: 2.5,
                })
                .collect(),
            outcomes: vec![
                ReplayOutcome {
                    id: 1,
                    at_ms: 4_100,
                    result: ReplayOutcomeKind::Accepted,
                },
                ReplayOutcome {
                    id: 2,
                    at_ms: 2_400,
                    result: ReplayOutcomeKind::Rejected,
                },
            ],
        }
    }

    #[test]
    fn negative_and_delayed_outcomes_preserve_the_original_work_window() {
        let window = raw_window().into_window().unwrap();
        assert_eq!(window.end_ms, 3_000);
        assert_eq!(window.accepted_shares, 1);
        assert_eq!(window.accepted_difficulty_sum, 2.5);
        assert_eq!(window.accepted_difficulty_sum_squares, 6.25);
        assert_eq!(window.wall_energy_j, 300.0);
        assert_eq!(window.power_max_gap_ms, 2_000);
        assert_eq!(window.peak_chip_temp_c, 65.0);
        assert!(window.credit_complete);
    }

    #[test]
    fn reused_or_unanswered_submissions_do_not_create_credit() {
        let mut raw = raw_window();
        raw.outcomes.pop();
        assert!(!raw.into_window().unwrap().credit_complete);
        let mut raw = raw_window();
        raw.expected_submissions += 1;
        assert!(!raw.into_window().unwrap().credit_complete);
        let mut raw = raw_window();
        raw.submissions[1].id = raw.submissions[0].id;
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::DuplicateSubmission
        );
        let mut raw = raw_window();
        raw.outcomes[0].at_ms = 6_001;
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::InvalidOutcomeTime
        );
    }

    #[test]
    fn rejects_transition_samples_unknown_thermals_and_out_of_window_work() {
        let mut raw = raw_window();
        raw.power[1].applied_epoch += 1;
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::PowerIdentity
        );
        let mut raw = raw_window();
        raw.power[0].calibration_id = "replacement".into();
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::PowerIdentity
        );
        let mut raw = raw_window();
        raw.thermal[1].chains.pop();
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::ThermalIdentity
        );
        let mut raw = raw_window();
        raw.thermal.pop();
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::ThermalCoverage
        );
        let mut raw = raw_window();
        raw.submissions[0].work_started_at_ms = 999;
        assert_eq!(
            raw.into_window().unwrap_err(),
            ReplayRejection::InvalidSubmission
        );
    }

    fn policy() -> EfficiencyPolicy {
        EfficiencyPolicy {
            min_window_ms: 1_000,
            max_observation_gap_ms: 200,
            min_settle_ms: 100,
            min_windows: 2,
            min_effective_shares: 32.0,
            min_accepted_ths: 1.0,
            max_wall_watts: 1_500.0,
            max_chip_temp_c: 80.0,
            min_frequency_mhz: 200,
            max_frequency_mhz: 800,
            min_voltage_mv: 8_500,
            max_voltage_mv: 9_500,
            max_frequency_step_mhz: 50,
            max_voltage_step_mv: 0,
            max_pair_span_ms: 100_000,
            minimum_relative_improvement: 0.02,
        }
    }

    #[test]
    fn exact_pll_plan_preserves_rails_and_requires_stability_for_an_increase() {
        let baseline = point();
        let mut limits = [0, 2].map(|chain_id| TrialChainLimits {
            chain_id,
            chip_id: 0x1387,
            verified_max_chip_mhz: None,
        });
        let trials = plan_fixed_rail_trials(&policy(), &baseline, &limits).unwrap();
        assert_eq!(trials.len(), 3);
        assert!(trials
            .iter()
            .flat_map(|trial| &trial.point.chains)
            .all(|chain| {
                chain.rail_mv == 9_000 && chain.chip_mhz.iter().all(|mhz| (550..=600).contains(mhz))
            }));
        limits[0].verified_max_chip_mhz = Some(vec![625, 600]);
        let trials = plan_fixed_rail_trials(&policy(), &baseline, &limits).unwrap();
        let upward: Vec<_> = trials
            .iter()
            .filter(|trial| matches!(trial.direction, TrialDirection::Higher))
            .collect();
        assert_eq!(upward.len(), 1);
        assert!((601..=625).contains(&upward[0].point.chains[0].chip_mhz[0]));
        assert_eq!(upward[0].point.chains[0].chip_mhz[1], 600);
        assert_eq!(upward[0].point.chains[1], baseline.chains[1]);
        limits[1].chip_id = 0;
        assert_eq!(
            plan_fixed_rail_trials(&policy(), &baseline, &limits).unwrap_err(),
            PlanRejection::UnknownPllOrUnlistedBaseline
        );
    }
}
