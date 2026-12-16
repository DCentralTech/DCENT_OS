//! Share-efficiency telemetry + PSU efficiency lookup tables.
//!
//! W2.1 extraction from `daemon.rs` (2026-05-07). The share-efficiency
//! tracker integrates wall-watt power over time and divides by accepted
//! pool-target / locally-achieved difficulty to surface a `J/share` and
//! `share/kWh` figure on the dashboard. It also accumulates a
//! "shares_per_kwh" counter for the home-mining ROI panel.
//!
//! Pure compute, no hardware access. Lives outside `daemon.rs` so the
//! `--s19j-hybrid` and `--stratum-proxy` modes can reuse the same
//! integration logic without dragging in S9 init code.

use std::time::{Duration, Instant};

// The dispatcher samples every five seconds. A lost producer cannot place
// subsequent accepted work inside a continuously covered energy window.
const MAX_POWER_GAP: Duration = Duration::from_secs(15);

/// Lookup the modeled PSU efficiency (output W / wall W) for a given model
/// label. Used by the share-efficiency tracker when the platform doesn't
/// have live PMBus telemetry (APW3, APW7, APW9 — see also the PSU Override
/// Loki bypass).
pub fn psu_efficiency_for_model_name(model: &str) -> Option<f64> {
    let normalized = model.trim().to_ascii_uppercase();

    if normalized.contains("APW121215") || normalized.starts_with("APW12") {
        Some(0.93)
    } else if normalized.starts_with("APW9") {
        Some(0.91)
    } else if normalized.contains("APW7") {
        Some(0.88)
    } else if normalized.contains("APW3") {
        Some(0.85)
    } else {
        None
    }
}

/// Resolve a trusted continuous DC PSU rating and conservative AC-to-DC
/// conversion ceiling for an identified PSU model label (WP-38).
///
/// Reuses the canonical [`dcentrald_silicon_profiles::psus::PSU_CATALOG`].
/// Keeps modeled PSU efficiency (`psu_efficiency_for_model_name`) strictly
/// distinct from a PSU's continuous DC output rating:
/// - Unrecognized PSUs, `max_power_w == 0`, or entries with
///   `verification_partial == true` yield `psu_continuous_dc_rating_w: None`
///   (never guessed!).
/// - `circuit_capacity_watts` (AC) is paired with conservative conversion
///   efficiency (default `0.85` when the PSU's efficiency curve is unknown).
pub fn resolve_psu_budget_for_model(
    psu_model: Option<&str>,
    circuit_capacity_watts: Option<u32>,
    total_power_limit_w: u32,
) -> dcentrald_autotuner::PsuBudgetCeiling {
    let normalized = psu_model
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let catalog_entry = normalized.as_deref().and_then(|query| {
        dcentrald_silicon_profiles::psus::ALL_PSUS
            .iter()
            .map(|psu| psu.catalog())
            .find(|entry| {
                let entry_norm = entry.model.trim().to_ascii_uppercase();
                entry_norm == query
                    || query.starts_with(&entry_norm)
                    || entry_norm.starts_with(query)
            })
    });

    let psu_continuous_dc_rating_w = catalog_entry.and_then(|entry| {
        if !entry.verification_partial && entry.max_power_w > 0 {
            Some(entry.max_power_w)
        } else {
            None
        }
    });

    let ac_to_dc_efficiency = normalized
        .as_deref()
        .and_then(psu_efficiency_for_model_name)
        .unwrap_or(dcentrald_autotuner::DEFAULT_CONSERVATIVE_AC_TO_DC_EFFICIENCY);

    dcentrald_autotuner::PsuBudgetCeiling {
        psu_model: catalog_entry
            .map(|e| e.model.to_string())
            .or_else(|| psu_model.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
        psu_continuous_dc_rating_w,
        psu_margin_fraction: dcentrald_autotuner::DEFAULT_PSU_CONTINUOUS_MARGIN,
        ac_circuit_limit_w: circuit_capacity_watts.filter(|&w| w > 0),
        ac_to_dc_efficiency,
        total_power_limit_w,
    }
}

/// Resolve accepted work credit independently of locally achieved difficulty.
/// Preserve valid fractional pool targets; use the ambient target only when the
/// accepted status has no finite positive target, then retain the diff-1 default.
pub fn resolve_accepted_pool_target_difficulty(reported: f64, fallback: f64) -> f64 {
    if reported.is_finite() && reported > 0.0 {
        reported
    } else if fallback.is_finite() && fallback > 0.0 {
        fallback
    } else {
        1.0
    }
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub struct ShareEfficiencyTracker {
    window_started_at: Instant,
    integrated_at: Instant,
    last_power_at: Option<Instant>,
    last_power_timestamp_ms: u64,
    window_generation: u64,
    accumulated_wall_energy_kwh: f64,
    last_wall_watts: f64,
    power_source: String,
    calibrated: bool,
    calibration_multiplier: Option<f64>,
    mining_user_work: bool,
    credit_complete: bool,
    accepted_share_count: u64,
    accepted_pool_target_difficulty_sum: f64,
    achieved_difficulty_sum: f64,
}

impl ShareEfficiencyTracker {
    pub fn new(initial_power: &dcentrald_autotuner::LivePowerEstimate) -> Self {
        let now = Instant::now();
        let mut tracker = Self {
            window_started_at: now,
            integrated_at: now,
            last_power_at: None,
            last_power_timestamp_ms: 0,
            window_generation: 0,
            accumulated_wall_energy_kwh: 0.0,
            last_wall_watts: 0.0,
            power_source: "unknown".into(),
            calibrated: false,
            calibration_multiplier: None,
            mining_user_work: false,
            credit_complete: true,
            accepted_share_count: 0,
            accepted_pool_target_difficulty_sum: 0.0,
            achieved_difficulty_sum: 0.0,
        };
        tracker.observe_power(initial_power);
        tracker
    }

    fn reset_window(&mut self, now: Instant) {
        self.window_generation = self.window_generation.saturating_add(1);
        self.window_started_at = now;
        self.integrated_at = now;
        self.accumulated_wall_energy_kwh = 0.0;
        self.credit_complete = true;
        self.accepted_share_count = 0;
        self.accepted_pool_target_difficulty_sum = 0.0;
        self.achieved_difficulty_sum = 0.0;
    }

    pub fn set_user_mining(&mut self, user_mining: bool) -> bool {
        if user_mining == self.mining_user_work {
            return false;
        }
        self.mining_user_work = user_mining;
        self.reset_window(Instant::now());
        true
    }

    pub fn change_pool_route(&mut self) {
        self.reset_window(Instant::now());
    }

    fn integrate_until(&mut self, now: Instant) -> bool {
        let Some(last_power_at) = self.last_power_at else {
            return false;
        };
        if now.saturating_duration_since(last_power_at) > MAX_POWER_GAP {
            self.last_power_at = None;
            self.power_source = "unknown".into();
            self.calibrated = false;
            self.reset_window(now);
            return false;
        }
        if self.mining_user_work && now > self.integrated_at {
            let delta_s = now.duration_since(self.integrated_at).as_secs_f64();
            self.accumulated_wall_energy_kwh += self.last_wall_watts * delta_s / 3_600_000.0;
            self.integrated_at = now;
        }
        true
    }

    pub fn observe_power(&mut self, power: &dcentrald_autotuner::LivePowerEstimate) {
        self.observe_power_at(power, Instant::now(), now_unix_ms());
    }

    fn observe_power_at(
        &mut self,
        power: &dcentrald_autotuner::LivePowerEstimate,
        now: Instant,
        unix_ms: u64,
    ) {
        let valid_timestamp = power.timestamp_ms > 0
            && unix_ms
                .checked_sub(power.timestamp_ms)
                .is_some_and(|age| age <= MAX_POWER_GAP.as_millis() as u64);
        let valid_power = power.wall_watts.is_finite() && power.wall_watts > 0.0;
        let was_fresh = self.integrate_until(now);
        if !valid_timestamp || !valid_power {
            if was_fresh {
                self.last_power_at = None;
                self.power_source = "unknown".into();
                self.calibrated = false;
                self.reset_window(now);
            }
            return;
        }
        if power.timestamp_ms <= self.last_power_timestamp_ms {
            return;
        }
        if !was_fresh
            || power.source != self.power_source
            || power.calibrated != self.calibrated
            || power.calibration_multiplier != self.calibration_multiplier
        {
            self.reset_window(now);
        }
        self.last_power_at = Some(now);
        self.last_power_timestamp_ms = power.timestamp_ms;
        self.last_wall_watts = power.wall_watts;
        self.power_source.clone_from(&power.source);
        self.calibrated = power.calibrated;
        self.calibration_multiplier = power.calibration_multiplier;
    }

    pub fn record_share(&mut self, pool_target_difficulty: f64, achieved_difficulty: Option<f64>) {
        self.record_share_at(pool_target_difficulty, achieved_difficulty, Instant::now());
    }

    pub fn invalidate_work_evidence(&mut self) {
        self.credit_complete = false;
    }

    fn record_share_at(
        &mut self,
        pool_target_difficulty: f64,
        achieved_difficulty: Option<f64>,
        now: Instant,
    ) {
        if !self.integrate_until(now) || !self.mining_user_work {
            return;
        }
        self.accepted_share_count += 1;
        if pool_target_difficulty.is_finite() && pool_target_difficulty > 0.0 {
            self.accepted_pool_target_difficulty_sum += pool_target_difficulty;
        } else {
            self.credit_complete = false;
        }
        if let Some(difficulty) = achieved_difficulty.filter(|value| value.is_finite()) {
            self.achieved_difficulty_sum += difficulty.max(0.0);
        }
    }

    pub fn work_signal(
        &self,
        snapshot: &dcentrald_api::ShareEfficiencyWindow,
    ) -> Option<dcentrald_autotuner::AcceptedWorkSignal> {
        let sample_at = self.last_power_at?;
        let kind = dcentrald_autotuner::PowerAuthorityKind::from_source(
            &self.power_source,
            self.calibrated,
        );
        if !self.mining_user_work || !self.credit_complete || !kind.is_measured() {
            return None;
        }
        Some(dcentrald_autotuner::AcceptedWorkSignal {
            window_generation: self.window_generation,
            last_power_at: Some(sample_at),
            window_s: snapshot.window_s,
            accepted_share_count: snapshot.accepted_share_count,
            accepted_difficulty_sum: snapshot.accepted_difficulty_sum,
            accepted_pool_target_difficulty_sum: snapshot.accepted_pool_target_difficulty_sum,
            achieved_difficulty_sum: snapshot.achieved_difficulty_sum,
            estimated_wall_energy_kwh: snapshot.estimated_wall_energy_kwh,
            accepted_shares_per_kwh: snapshot.accepted_shares_per_kwh,
            accepted_difficulty_per_kwh: snapshot.accepted_difficulty_per_kwh,
            accepted_pool_target_difficulty_per_kwh: snapshot
                .accepted_pool_target_difficulty_per_kwh,
            achieved_difficulty_per_kwh: snapshot.achieved_difficulty_per_kwh,
            difficulty_source: snapshot.difficulty_source.clone(),
            power_source: snapshot.power_source.clone(),
            calibrated: snapshot.calibrated,
        })
    }

    pub fn snapshot(&self) -> dcentrald_api::ShareEfficiencyWindow {
        let elapsed = self
            .integrated_at
            .saturating_duration_since(self.window_started_at);
        let energy_kwh = self.accumulated_wall_energy_kwh.max(0.0);
        let accepted_pool_target_difficulty_per_kwh =
            if energy_kwh > 0.0 && self.accepted_pool_target_difficulty_sum > 0.0 {
                Some(self.accepted_pool_target_difficulty_sum / energy_kwh)
            } else {
                None
            };
        let achieved_difficulty_sum = if self.achieved_difficulty_sum > 0.0 {
            Some(self.achieved_difficulty_sum)
        } else {
            None
        };
        dcentrald_api::ShareEfficiencyWindow {
            window_s: elapsed.as_secs(),
            accepted_share_count: self.accepted_share_count,
            accepted_difficulty_sum: self.accepted_pool_target_difficulty_sum,
            accepted_pool_target_difficulty_sum: self.accepted_pool_target_difficulty_sum,
            achieved_difficulty_sum,
            estimated_wall_energy_kwh: energy_kwh,
            accepted_shares_per_kwh: if energy_kwh > 0.0 && self.accepted_share_count > 0 {
                Some(self.accepted_share_count as f64 / energy_kwh)
            } else {
                None
            },
            accepted_difficulty_per_kwh: accepted_pool_target_difficulty_per_kwh,
            accepted_pool_target_difficulty_per_kwh,
            achieved_difficulty_per_kwh: if energy_kwh > 0.0 && self.achieved_difficulty_sum > 0.0 {
                Some(self.achieved_difficulty_sum / energy_kwh)
            } else {
                None
            },
            difficulty_source: "pool_target_minimum".to_string(),
            power_source: self.power_source.clone(),
            calibrated: self.calibrated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fractional_accepted_target_reaches_efficiency_and_recent_event() {
        let power = dcentrald_autotuner::LivePowerEstimate {
            wall_watts: 1_000.0,
            timestamp_ms: 1,
            source: "fixture".to_string(),
            ..Default::default()
        };
        let mut tracker =
            ShareEfficiencyTracker::new(&dcentrald_autotuner::LivePowerEstimate::default());
        tracker.set_user_mining(true);
        let started = Instant::now();
        tracker.observe_power_at(&power, started, 1);
        // A newer ambient target must not replace the accepted work's target.
        let target = resolve_accepted_pool_target_difficulty(0.25, 32.0);
        let achieved = Some(16.0);
        tracker.record_share_at(target, achieved, started + Duration::from_secs(10));
        let snapshot = tracker.snapshot();
        assert_eq!(snapshot.accepted_share_count, 1);
        assert!((snapshot.estimated_wall_energy_kwh - 1.0 / 360.0).abs() < f64::EPSILON);
        assert_eq!(snapshot.accepted_difficulty_sum, 0.25);
        assert_eq!(snapshot.accepted_pool_target_difficulty_sum, 0.25);
        assert!((snapshot.accepted_pool_target_difficulty_per_kwh.unwrap() - 90.0).abs() < 1e-9);
        assert_eq!(snapshot.achieved_difficulty_sum, Some(16.0));
        assert!((snapshot.achieved_difficulty_per_kwh.unwrap() - 5760.0).abs() < 1e-9);

        let history = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        dcentrald_api::push_recent_share_event(
            &history,
            dcentrald_api::RecentShareEvent {
                timestamp_ms: 3_600_001,
                result: "accepted".to_string(),
                job_id: "fractional-old-job".to_string(),
                difficulty: achieved,
                target_difficulty: Some(target),
                ..Default::default()
            },
        );
        let events = history.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target_difficulty, Some(0.25));
        assert_eq!(events[0].difficulty, Some(16.0));
    }

    #[test]
    fn source_changes_gaps_and_unknown_credit_break_work_evidence() {
        let mut tracker = ShareEfficiencyTracker::new(&Default::default());
        tracker.set_user_mining(true);
        let start = Instant::now();
        let mut sample = dcentrald_autotuner::LivePowerEstimate {
            wall_watts: 1_000.0,
            timestamp_ms: 100_000,
            source: "estimated".into(),
            ..Default::default()
        };
        tracker.observe_power_at(&sample, start, 100_000);
        tracker.record_share_at(32.0, None, start + Duration::from_secs(3));
        assert!(tracker.work_signal(&tracker.snapshot()).is_none());

        sample.source = "pmbus".into();
        sample.timestamp_ms = 105_000;
        tracker.observe_power_at(&sample, start + Duration::from_secs(5), 105_000);
        let first = tracker.work_signal(&tracker.snapshot()).unwrap();
        assert_eq!(first.estimated_wall_energy_kwh, 0.0);
        assert_eq!(first.accepted_share_count, 0);

        tracker.record_share_at(0.0, Some(65_536.0), start + Duration::from_secs(6));
        assert!(tracker.work_signal(&tracker.snapshot()).is_none());

        // An ACK after telemetry loss cannot extend the old energy interval.
        tracker.record_share_at(32.0, None, start + Duration::from_secs(30));
        assert!(tracker.work_signal(&tracker.snapshot()).is_none());
        sample.timestamp_ms = 131_000;
        tracker.observe_power_at(&sample, start + Duration::from_secs(31), 131_000);
        let recovered = tracker.work_signal(&tracker.snapshot()).unwrap();
        assert!(recovered.window_generation > first.window_generation);
        assert_eq!(recovered.accepted_share_count, 0);
        assert_eq!(recovered.estimated_wall_energy_kwh, 0.0);
    }

    #[test]
    fn accepted_target_resolution_keeps_fractions_and_rejects_nonfinite_sources() {
        for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(resolve_accepted_pool_target_difficulty(invalid, 0.5), 0.5);
            for fallback in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                assert_eq!(
                    resolve_accepted_pool_target_difficulty(invalid, fallback),
                    1.0
                );
            }
        }
        assert_eq!(
            resolve_accepted_pool_target_difficulty(0.25, f64::NAN),
            0.25
        );
        assert_eq!(resolve_accepted_pool_target_difficulty(64.0, 1_024.0), 64.0);
    }

    #[test]
    fn wp38_resolve_psu_budget_reuses_catalog_and_refuses_partial_or_unknown() {
        let apw3 = resolve_psu_budget_for_model(Some("APW3++"), None, 0);
        assert!(!apw3.is_psu_rating_unknown());
        let apw3_rating = apw3.psu_continuous_dc_rating_w.expect("APW3++ rating pinned");
        assert!(apw3_rating >= 1200 && apw3_rating <= 1800);
        assert_eq!(apw3.ac_to_dc_efficiency, 0.85);

        let unknown = resolve_psu_budget_for_model(Some("MysteryPSU-9000"), Some(1500), 0);
        assert!(unknown.is_psu_rating_unknown());
        assert_eq!(unknown.psu_continuous_dc_rating_w, None);
        // AC circuit cap still converts conservatively at 0.85 => 1275 W DC.
        assert_eq!(unknown.effective_dc_ceiling_w(), Some(1275));

        let none_psu = resolve_psu_budget_for_model(None, None, 0);
        assert!(none_psu.is_psu_rating_unknown());
        assert_eq!(none_psu.effective_dc_ceiling_w(), None);
    }
}
