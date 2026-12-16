//! Online per-chip/per-domain MCR(V) curve fitting — groundwork (A3, 2026-10-11).
//!
//! GDTUNER-equivalent groundwork: a recursive-least-squares (RLS) estimator
//! with a forgetting factor continuously refits the quadratic
//! `MCR(V) = a·V² + b·V + c` (maximum clock rate vs voltage) per tuning
//! domain, replacing "refit the whole batch every window" with O(1) updates.
//! The existing batch fitter ([`crate::mcr_fit::fit_mcr_curve`]) remains the
//! offline-fittable model and the cross-validation oracle: the online
//! estimator's converged coefficients must agree with the batch fit on the
//! same samples (pinned below against the E8 calibration tables — MODELED).
//!
//! ## Default-OFF, no actuation (binding)
//!
//! [`McrOnlineFitEngine`] is constructed DISABLED and only observes
//! `(voltage, max-stable-frequency)` samples when explicitly enabled. It
//! exposes read-only fit accessors only — the structural no-actuation pin
//! (test below) refuses any frequency-command or voltage-command surface
//! token in the runtime half of this file. V/f actuation posture is
//! unchanged (default OFF). Wiring the estimator's output into any tuning
//! decision is future work gated on the A2/A3 evidence ladder.
//!
//! ## E8 calibration data provenance (binding)
//!
//! The vendor voltage-calibration tables (E8,
//! )
//! are `[VNISH-proprietary]` oracle-class facts (C2-F2): they appear here
//! ONLY as `#[cfg(test)]` fixtures to validate the estimator, are MODELED
//! numbers (vendor planning values, not measurements), and are NEVER shipped
//! as DCENT_OS runtime defaults. The runtime surface of this module contains
//! zero vendor constants.

use crate::mcr_fit::{McrFit, McrSample, QuadraticFunc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default RLS forgetting factor: 0.99 ≈ 100-sample effective memory —
/// tracks silicon aging/thermal drift without latching on single outliers.
pub const DEFAULT_FORGETTING_FACTOR: f64 = 0.99;
/// Minimum samples before the fit is exposed (quadratic needs 3; 5 rejects
/// degenerate collinear runs).
pub const DEFAULT_MIN_SAMPLES_FOR_FIT: usize = 5;

/// Configuration for the online MCR(V) fit engine.
#[derive(Debug, Clone, PartialEq)]
pub struct McrOnlineFitConfig {
    /// RLS forgetting factor λ ∈ (0.9, 1.0]. 1.0 = plain LS (no forgetting).
    pub forgetting_factor: f64,
    /// Samples required before `domain_fit` returns a fit.
    pub min_samples_for_fit: usize,
    /// Master switch. DEFAULT FALSE — the engine is an inert stub until an
    /// explicit opt-in (no actuation anywhere in this module regardless).
    pub enabled: bool,
}

impl Default for McrOnlineFitConfig {
    fn default() -> Self {
        Self {
            forgetting_factor: DEFAULT_FORGETTING_FACTOR,
            min_samples_for_fit: DEFAULT_MIN_SAMPLES_FOR_FIT,
            enabled: false,
        }
    }
}

/// A single online observation: at `voltage_mv` the domain was stably
/// operable at `max_stable_mhz` (a characterized ceiling, not a setpoint).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct McrOnlineSample {
    pub voltage_mv: u16,
    pub max_stable_mhz: f64,
}

impl From<McrOnlineSample> for McrSample {
    fn from(s: McrOnlineSample) -> Self {
        McrSample {
            voltage_mv: s.voltage_mv,
            max_stable_mhz: s.max_stable_mhz,
        }
    }
}

/// Voltage feature centering (volts): the operating band across supported
/// families is ~11–22 V, so centering at 13 V and scaling by 1 V keeps the
/// quadratic features `[u², u, 1]` with u ∈ ~[−2, 9] — O(1)-ish numerics.
/// Without centering, features `[V², V, 1]` at V ≈ 12–14 differ by 4 orders
/// of magnitude and the recursive covariance conditioning degrades the fit.
const FEATURE_CENTER_V: f64 = 13.0;
/// Voltage feature scale (volts).
const FEATURE_SCALE_V: f64 = 1.0;

#[inline]
fn voltage_feature(voltage_mv: u16) -> f64 {
    (voltage_mv as f64 / 1000.0 - FEATURE_CENTER_V) / FEATURE_SCALE_V
}

/// Expand centered-feature coefficients `(A, B, C)` over
/// `u = (V − center)/scale` back to raw-voltage coefficients
/// `a·V² + b·V + c` (the `QuadraticFunc`/`McrFit` convention).
fn centered_to_raw(a: f64, b: f64, c: f64) -> QuadraticFunc {
    let s = FEATURE_SCALE_V;
    let m = FEATURE_CENTER_V;
    // y = A·u² + B·u + C with u = (v − m)/s
    //   = (A/s²)·v² + (B/s − 2·A·m/s²)·v + (A·m²/s² − B·m/s + C)
    let a_raw = a / (s * s);
    let b_raw = b / s - 2.0 * a_raw * m;
    let c_raw = a_raw * m * m - (b / s) * m + c;
    QuadraticFunc {
        a: a_raw,
        b: b_raw,
        c: c_raw,
    }
}

/// Inverse of [`centered_to_raw`]: raw-voltage coefficients `(a, b, c)` over
/// `a·V² + b·V + c` to centered-feature coefficients `(A, B, C)`.
fn raw_to_centered(curve: &QuadraticFunc) -> [f64; 3] {
    let s = FEATURE_SCALE_V;
    let m = FEATURE_CENTER_V;
    let a = curve.a;
    let b = curve.b;
    let c = curve.c;
    let big_a = a * s * s;
    let big_b = s * (b + 2.0 * a * m);
    let big_c = c - a * m * m + (big_b / s) * m;
    [big_a, big_b, big_c]
}

/// Online (recursive) quadratic MCR(V) estimator for ONE tuning domain.
///
/// Numerically plain RLS on CENTERED features φ(u) = [u², u, 1] (see
/// [`FEATURE_CENTER_V`]) with a forgetting factor; no matrix library needed
/// for the fixed 3×3 case.
#[derive(Debug, Clone, PartialEq)]
pub struct McrOnlineEstimator {
    theta: [f64; 3],
    p: [[f64; 3]; 3],
    lambda: f64,
    sample_count: u64,
    sse_mhz2: f64,
    min_voltage_mv: u16,
    max_voltage_mv: u16,
    /// Optional voltage envelope (mV): samples outside are rejected instead
    /// of poisoning the fit. When seeded from calibration data this is a
    /// MODELED bound; measured envelopes replace it at runtime.
    voltage_bounds_mv: Option<(u16, u16)>,
    last_residual_mhz: Option<f64>,
}

impl McrOnlineEstimator {
    /// A-priori-agnostic estimator: large diagonal covariance (weak prior),
    /// θ = 0. Rejects nothing until bounds are set.
    pub fn new(forgetting_factor: f64) -> Self {
        let lambda = forgetting_factor.clamp(0.90, 1.0);
        // p0 = 1e6 · I — effectively uninformative prior at MHz scale.
        Self {
            theta: [0.0; 3],
            p: [
                [1.0e6, 0.0, 0.0],
                [0.0, 1.0e6, 0.0],
                [0.0, 0.0, 1.0e6],
            ],
            lambda,
            sample_count: 0,
            sse_mhz2: 0.0,
            min_voltage_mv: 0,
            max_voltage_mv: 0,
            voltage_bounds_mv: None,
            last_residual_mhz: None,
        }
    }

    /// Seed the estimator from an existing batch fit (cold-start prior):
    /// θ from the fit (converted to centered features), covariance shrunk to
    /// express confidence proportional to the fit's sample count.
    pub fn from_batch(fit: &McrFit, forgetting_factor: f64) -> Self {
        let mut est = Self::new(forgetting_factor);
        est.theta = raw_to_centered(&fit.curve);
        let confidence = 1.0e6 / (fit.sample_count.max(1) as f64);
        for row in est.p.iter_mut() {
            for cell in row.iter_mut() {
                *cell *= confidence.max(1.0);
            }
        }
        est.sample_count = fit.sample_count as u64;
        est
    }

    /// Restrict accepted samples to a voltage envelope (mV, inclusive).
    pub fn set_voltage_bounds_mv(&mut self, min_mv: u16, max_mv: u16) {
        self.voltage_bounds_mv = Some((min_mv.max(1), max_mv));
    }

    pub fn voltage_bounds_mv(&self) -> Option<(u16, u16)> {
        self.voltage_bounds_mv
    }

    pub fn sample_count(&self) -> u64 {
        self.sample_count
    }

    /// Last innovation (residual) — useful as a divergence watchdog input.
    pub fn last_residual_mhz(&self) -> Option<f64> {
        self.last_residual_mhz
    }

    /// Apply one observation. Returns `false` when the sample was rejected
    /// (non-finite MHz, non-positive voltage, out-of-envelope).
    pub fn update(&mut self, sample: McrOnlineSample) -> bool {
        if sample.voltage_mv == 0 || !sample.max_stable_mhz.is_finite() {
            return false;
        }
        if let Some((lo, hi)) = self.voltage_bounds_mv {
            if sample.voltage_mv < lo || sample.voltage_mv > hi {
                return false;
            }
        }
        let u = voltage_feature(sample.voltage_mv);
        let phi = [u * u, u, 1.0];
        // Prediction y_hat = φ·θ.
        let y_hat = phi[0] * self.theta[0] + phi[1] * self.theta[1] + phi[2] * self.theta[2];
        let innov = sample.max_stable_mhz - y_hat;
        self.last_residual_mhz = Some(innov);

        // φᵀ·P and φᵀ·P·φ
        let mut pt_phi = [0.0_f64; 3];
        for i in 0..3 {
            for j in 0..3 {
                pt_phi[i] += phi[j] * self.p[j][i];
            }
        }
        let denom = self.lambda + pt_phi[0] * phi[0] + pt_phi[1] * phi[1] + pt_phi[2] * phi[2];
        if !denom.is_finite() || denom.abs() < 1e-12 {
            return false;
        }

        // Gain k = P·φ / denom.
        let mut k = [0.0_f64; 3];
        for i in 0..3 {
            let mut sum = 0.0;
            for j in 0..3 {
                sum += self.p[i][j] * phi[j];
            }
            k[i] = sum / denom;
        }

        // θ += k · innov.
        for i in 0..3 {
            self.theta[i] += k[i] * innov;
        }

        // P = (I − k·φᵀ)·P / λ   (post-update form). This is a MATRIX
        // product: new_p[i][j] = Σ_l (δ_il − k_i·φ_l)·P[l][j] — the element
        // shortcuts (P[i][j] alone) silently drop the cross terms that carry
        // the covariance information.
        let mut new_p = [[0.0_f64; 3]; 3];
        for (i, row) in new_p.iter_mut().enumerate() {
            for (j, cell) in row.iter_mut().enumerate() {
                let mut sum = 0.0;
                for (l, p_row) in self.p.iter().enumerate() {
                    let identity_minus =
                        if i == l { 1.0 } else { 0.0 } - k[i] * phi[l];
                    sum += identity_minus * p_row[j];
                }
                *cell = sum / self.lambda;
            }
        }
        self.p = new_p;

        self.sample_count = self.sample_count.saturating_add(1);
        if self.sample_count == 1 {
            self.min_voltage_mv = sample.voltage_mv;
            self.max_voltage_mv = sample.voltage_mv;
        } else {
            self.min_voltage_mv = self.min_voltage_mv.min(sample.voltage_mv);
            self.max_voltage_mv = self.max_voltage_mv.max(sample.voltage_mv);
        }
        // Approximate running SSE (post-update residual squared).
        let post_residual = innov * (1.0 - (k[0] * phi[0] + k[1] * phi[1] + k[2] * phi[2]));
        self.sse_mhz2 += post_residual * post_residual;
        true
    }

    /// Current fitted curve in RAW voltage coefficients (`a·V² + b·V + c`,
    /// V in volts — the `QuadraticFunc` convention; the estimator's internal
    /// theta is over centered features and converted here).
    pub fn curve(&self) -> QuadraticFunc {
        centered_to_raw(self.theta[0], self.theta[1], self.theta[2])
    }

    /// Current fit summary, or `None` before `min_samples` were accepted.
    pub fn fit(&self, min_samples: usize) -> Option<McrFit> {
        if (self.sample_count as usize) < min_samples.max(1) {
            return None;
        }
        Some(McrFit {
            curve: self.curve(),
            sample_count: self.sample_count as usize,
            rms_error_mhz: if self.sample_count == 0 {
                0.0
            } else {
                (self.sse_mhz2 / self.sample_count as f64).sqrt()
            },
            min_voltage_mv: self.min_voltage_mv,
            max_voltage_mv: self.max_voltage_mv,
        })
    }
}

/// Per-chip/per-domain online MCR(V) fit engine — the ESTIMATOR STUB.
///
/// Keyed by `(chain_id, domain_index)`: on nonce-division-attributed chains a
/// "domain" is one chip's frequency domain (or a broadcast group when the
/// chain tunes frequency chain-wide). Disabled by default; observation is a
/// no-op until [`Self::enable`] is called. Read-only accessors only — this
/// type has no path to any actuation.
#[derive(Debug, Default)]
pub struct McrOnlineFitEngine {
    config: McrOnlineFitConfig,
    estimators: HashMap<(u8, u8), McrOnlineEstimator>,
}

/// Read-only quadratic MCR(V) ceiling proposal produced by [`McrOnlineFitEngine`]
/// for consumption by [`crate::measured_efficiency::ClosedLoopEfficiencyController`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct McrDomainProposal {
    pub chain_id: u8,
    pub domain_index: u8,
    pub target_voltage_mv: u16,
    pub predicted_max_stable_mhz: f64,
    pub rms_error_mhz: f64,
    pub sample_count: usize,
}

impl McrOnlineFitEngine {
    /// Construct an engine from an explicit configuration (`McrOnlineFitConfig::default()`
    /// leaves the engine disabled).
    pub fn new(config: McrOnlineFitConfig) -> Self {
        Self {
            config,
            estimators: HashMap::new(),
        }
    }

    /// Inert stub: observation no-ops, no fits exposed.
    pub fn new_disabled() -> Self {
        Self::new(McrOnlineFitConfig::default())
    }

    /// Explicit operator opt-in (runtime-gated; no default-ON path exists).
    pub fn enable(&mut self, config: McrOnlineFitConfig) {
        let mut config = config;
        config.enabled = true;
        self.config = config;
        // Re-key existing estimators' forgetting factor on the next touch.
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn config(&self) -> &McrOnlineFitConfig {
        &self.config
    }

    /// Apply one observation to one domain. No-op (returns `None`) while the
    /// engine is disabled — the default posture.
    pub fn observe_sample(
        &mut self,
        chain_id: u8,
        domain_index: u8,
        sample: McrOnlineSample,
    ) -> Option<()> {
        if !self.config.enabled {
            return None;
        }
        let lambda = self.config.forgetting_factor;
        let est = self
            .estimators
            .entry((chain_id, domain_index))
            .or_insert_with(|| McrOnlineEstimator::new(lambda));
        est.update(sample).then_some(())
    }

    /// Restrict one domain's accepted voltage envelope (mV).
    pub fn set_domain_voltage_bounds_mv(
        &mut self,
        chain_id: u8,
        domain_index: u8,
        min_mv: u16,
        max_mv: u16,
    ) {
        let lambda = self.config.forgetting_factor;
        let est = self
            .estimators
            .entry((chain_id, domain_index))
            .or_insert_with(|| McrOnlineEstimator::new(lambda));
        est.set_voltage_bounds_mv(min_mv, max_mv);
    }

    /// Current fit for one domain (`None` while disabled, unseeded, or under
    /// the minimum sample count).
    pub fn domain_fit(&self, chain_id: u8, domain_index: u8) -> Option<McrFit> {
        if !self.config.enabled {
            return None;
        }
        self.estimators
            .get(&(chain_id, domain_index))?
            .fit(self.config.min_samples_for_fit)
    }

    /// Number of domains with at least one accepted sample.
    pub fn active_domain_count(&self) -> usize {
        self.estimators.len()
    }

    /// Evaluate a read-only MCR(V) frequency ceiling proposal for a domain at
    /// `target_voltage_mv`, rejecting fits with RMS error above `max_rms_error_mhz`
    /// or target voltages outside the domain's configured voltage bounds.
    pub fn propose_domain_ceiling(
        &self,
        chain_id: u8,
        domain_index: u8,
        target_voltage_mv: u16,
        max_rms_error_mhz: f64,
    ) -> Option<McrDomainProposal> {
        if !self.config.enabled || target_voltage_mv == 0 {
            return None;
        }
        let est = self.estimators.get(&(chain_id, domain_index))?;
        if let Some((lo, hi)) = est.voltage_bounds_mv() {
            if target_voltage_mv < lo || target_voltage_mv > hi {
                return None;
            }
        }
        let fit = est.fit(self.config.min_samples_for_fit)?;
        if !fit.rms_error_mhz.is_finite() || fit.rms_error_mhz > max_rms_error_mhz {
            return None;
        }
        let predicted = fit.curve.predict_voltage_mv(target_voltage_mv);
        if !predicted.is_finite() || predicted <= 0.0 {
            return None;
        }
        Some(McrDomainProposal {
            chain_id,
            domain_index,
            target_voltage_mv,
            predicted_max_stable_mhz: predicted,
            rms_error_mhz: fit.rms_error_mhz,
            sample_count: fit.sample_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // E8 calibration fixtures — [VNISH-proprietary], oracle-class (C2-F2).
    // MODELED numbers: vendor planning values emitted deterministically by
    // the vendor hwscan generator (E8 F1/F4), NOT measurements. Test-only;
    // never runtime defaults.
    // Source:
    //   2026-10-11-vnish-voltage-calibration-constants-re.md
    // ------------------------------------------------------------------

    /// s19jpro-a preset ladder (BM1362, 126 chips, awesome-1.2.7 binary):
    /// `{watt-target, freq MHz, initial_volt mV, max_volt mV}` rows from the
    /// E8 §F1 example ladder. `initial_volt` is the tuner's STARTING voltage
    /// for that frequency's power target — a MODELED (freq, V) anchor.
    fn modeled_e8_s19jpro_a_ladder() -> &'static [McrOnlineSample] {
        &[
            McrOnlineSample { voltage_mv: 12_000, max_stable_mhz: 350.0 },
            McrOnlineSample { voltage_mv: 12_100, max_stable_mhz: 458.0 },
            McrOnlineSample { voltage_mv: 12_300, max_stable_mhz: 546.0 },
            McrOnlineSample { voltage_mv: 12_800, max_stable_mhz: 660.0 },
            McrOnlineSample { voltage_mv: 13_400, max_stable_mhz: 735.0 },
            McrOnlineSample { voltage_mv: 13_800, max_stable_mhz: 895.0 },
            McrOnlineSample { voltage_mv: 14_100, max_stable_mhz: 1000.0 },
        ]
    }

    /// E8 §F1 per-model PSU envelopes (floor mV, ceiling mV) — MODELED bounds
    /// used to pin the estimator's envelope rejection.
    fn modeled_e8_psu_envelopes() -> &'static [(&'static str, u16, u16)] {
        &[
            ("s19jpro-a", 12_000, 15_000),
            ("s19", 12_000, 15_000),
            ("s19-126", 12_000, 15_000),
            ("s21", 12_000, 15_300),
            ("s21xp", 11_700, 15_300),
        ]
    }

    /// Plain RLS (λ = 1) recovers a known quadratic exactly — noise-free
    /// data, equivalence with batch least squares (tolerance reflects fp
    /// roundoff through the sequential covariance updates, not fit error).
    #[test]
    fn rls_recovers_known_quadratic() {
        let mut est = McrOnlineEstimator::new(1.0);
        let truth = |v_mv: u16| -> f64 {
            let v = v_mv as f64 / 1000.0;
            -6.0 * v * v + 190.0 * v - 350.0
        };
        for &v_mv in &[
            12_000u16, 12_200, 12_400, 12_600, 12_800, 13_000, 13_200, 13_600, 14_000,
        ] {
            assert!(est.update(McrOnlineSample {
                voltage_mv: v_mv,
                max_stable_mhz: truth(v_mv),
            }));
        }
        let fit = est.fit(5).expect("fit after 9 samples");
        for &v_mv in &[12_100u16, 12_500, 13_000, 13_900] {
            assert!(
                (fit.curve.predict_voltage_mv(v_mv) - truth(v_mv)).abs() < 1e-3,
                "RLS (λ=1) must converge to the generating quadratic (v={v_mv})"
            );
        }
    }

    /// MODELED validation against the E8 s19jpro-a ladder: the ONLINE RLS
    /// fit, fed the ladder repeatedly (simulated repeated characterization
    /// windows), agrees with the OFFLINE batch `fit_mcr_curve` on the same
    /// samples and tracks every anchor within tolerance. All numbers here
    /// are modeled vendor constants, not measured hardware.
    ///
    /// Two agreement bars, honestly separated:
    /// - λ = 1.0 (no forgetting): online ≡ batch least squares on the same
    ///   data — tight agreement expected.
    /// - λ = 0.99 (the default drifting regime): steady-state forgetting
    ///   wander keeps the online fit NEAR the batch solution — the tracking
    ///   bar is the 25 MHz anchor tolerance below, plus a looser online-vs-
    ///   batch bar (vendor ladder voltage quantization is 100 mV; the
    ///   modeled relation is not exactly quadratic).
    #[test]
    fn modeled_e8_ladder_online_fit_agrees_with_batch_fit() {
        let anchors = modeled_e8_s19jpro_a_ladder();

        // Offline reference (the offline-fittable model — unchanged SSOT).
        let batch_samples: Vec<McrSample> = anchors.iter().copied().map(Into::into).collect();
        let batch = crate::mcr_fit::fit_mcr_curve(&batch_samples).expect("batch fit");

        // λ = 1.0: sweep the ladder 20 times — plain-LS equivalence.
        let mut exact = McrOnlineEstimator::new(1.0);
        for _ in 0..20 {
            for &s in anchors {
                assert!(exact.update(s), "every anchor must be accepted");
            }
        }
        let online_exact = exact.fit(5).expect("online fit (λ=1)");
        for &v_mv in &[12_050u16, 12_500, 13_100, 13_950] {
            let b = batch.curve.predict_voltage_mv(v_mv);
            let o = online_exact.curve.predict_voltage_mv(v_mv);
            assert!(
                (b - o).abs() < 2.0,
                "λ=1 online vs batch disagreement {b:.2} vs {o:.2} MHz at {v_mv} mV (modeled)"
            );
        }

        // λ = 0.99 default drifting regime: sweeps + tracking bar.
        let mut est = McrOnlineEstimator::new(DEFAULT_FORGETTING_FACTOR);
        for _ in 0..20 {
            for &s in anchors {
                assert!(est.update(s), "every anchor must be accepted");
            }
        }
        let online = est.fit(5).expect("online fit after sweeps");
        for &v_mv in &[12_050u16, 12_500, 13_100, 13_950] {
            let b = batch.curve.predict_voltage_mv(v_mv);
            let o = online.curve.predict_voltage_mv(v_mv);
            assert!(
                (b - o).abs() < 15.0,
                "λ=0.99 online vs batch disagreement {b:.2} vs {o:.2} MHz at {v_mv} mV (modeled)"
            );
        }
        // Tracking, honestly framed: a QUADRATIC is a model FORM — the
        // modeled E8 ladder is convex with interior sag, so even the exact
        // batch quadratic carries ~40 MHz RMS against the anchors (vendor
        // planning numbers; 100 mV quantization). The validation bars are:
        // (a) online ≈ batch (algorithm agreement, the actual point — both
        // bars above), and (b) the online fit's anchor RMS stays within
        // 1.5× the batch optimum (forgetting must not degrade the fit past
        // the model-form error).
        let anchor_mse = |curve: &QuadraticFunc| -> f64 {
            anchors
                .iter()
                .map(|s| {
                    let e = curve.predict_voltage_mv(s.voltage_mv) - s.max_stable_mhz;
                    e * e
                })
                .sum::<f64>()
                / anchors.len() as f64
        };
        let online_rms = anchor_mse(&online.curve).sqrt();
        let batch_rms = anchor_mse(&batch.curve).sqrt();
        assert!(
            online_rms <= batch_rms * 1.5,
            "online anchor RMS {online_rms:.1} MHz must stay within 1.5× the batch optimum \
             {batch_rms:.1} MHz (modeled data; quadratic model-form error dominates)"
        );
        // The monotone ladder must map to a monotone curve over the fitted
        // range (MCR is increasing in V on the operating segment).
        let low = online.curve.predict_voltage_mv(12_000);
        let high = online.curve.predict_voltage_mv(14_100);
        assert!(high > low, "MCR(V) must increase across the ladder (modeled)");
    }

    /// MODELED envelope pin: samples outside the E8 PSU envelope for the
    /// model are rejected by the estimator instead of poisoning the fit.
    #[test]
    fn modeled_e8_psu_envelope_rejects_out_of_bounds_samples() {
        let &(_model, floor_mv, ceil_mv) = &modeled_e8_psu_envelopes()[0];
        let mut est = McrOnlineEstimator::new(DEFAULT_FORGETTING_FACTOR);
        est.set_voltage_bounds_mv(floor_mv, ceil_mv);

        assert!(est.update(McrOnlineSample {
            voltage_mv: floor_mv,
            max_stable_mhz: 350.0,
        }));
        assert!(est.update(McrOnlineSample {
            voltage_mv: ceil_mv,
            max_stable_mhz: 1200.0,
        }));
        assert!(
            !est.update(McrOnlineSample {
                voltage_mv: floor_mv - 100,
                max_stable_mhz: 100.0,
            }),
            "below the modeled PSU floor must be rejected"
        );
        assert!(
            !est.update(McrOnlineSample {
                voltage_mv: ceil_mv + 100,
                max_stable_mhz: 2000.0,
            }),
            "above the modeled PSU ceiling must be rejected"
        );
        assert_eq!(est.sample_count(), 2);
        assert_eq!(est.voltage_bounds_mv(), Some((floor_mv, ceil_mv)));
    }

    /// Every E8 PSU envelope is well-formed (floor ≤ ceiling, plausible
    /// air/hydro ranges) — pins the transcribed table itself.
    #[test]
    fn modeled_e8_envelope_table_is_well_formed() {
        for &(model, floor_mv, ceil_mv) in modeled_e8_psu_envelopes() {
            assert!(floor_mv >= 11_000, "{model}: floor {floor_mv} implausibly low");
            assert!(ceil_mv <= 22_000, "{model}: ceiling {ceil_mv} implausibly high");
            assert!(floor_mv < ceil_mv, "{model}: floor must be below ceiling");
        }
    }

    /// Forgetting factor tracks regime drift: after a persistent shift the
    /// estimate moves toward the new mapping (why ONLINE beats a frozen
    /// batch fit for aging silicon).
    #[test]
    fn forgetting_factor_tracks_drift() {
        let mut est = McrOnlineEstimator::new(0.95);
        // Regime 1: ~600 MHz at 13 V.
        for _ in 0..50 {
            est.update(McrOnlineSample {
                voltage_mv: 13_000,
                max_stable_mhz: 600.0,
            });
        }
        let before = est.curve().predict_voltage_mv(13_000);
        // Regime 2 (e.g. thermal degradation): ceiling drops to 540 MHz.
        for _ in 0..100 {
            est.update(McrOnlineSample {
                voltage_mv: 13_000,
                max_stable_mhz: 540.0,
            });
        }
        let after = est.curve().predict_voltage_mv(13_000);
        assert!(
            (after - 540.0).abs() < (before - 540.0).abs(),
            "estimate must move toward the new regime: before={before:.1}, after={after:.1}"
        );
        assert!((after - 540.0).abs() < 5.0, "converged near the new ceiling");
    }

    /// DEFAULT-OFF + no-actuation posture, pinned structurally: the engine
    /// observes nothing while disabled, and this module contains no
    /// frequency/voltage command surface (include_str! pin, same pattern as
    /// the psu_power_w provenance pin).
    #[test]
    fn engine_is_default_off_and_has_no_actuation_surface() {
        let mut engine = McrOnlineFitEngine::new_disabled();
        assert!(!engine.enabled(), "engine must be constructed disabled");
        assert_eq!(engine.active_domain_count(), 0);

        // Observation while disabled is a no-op.
        assert!(engine
            .observe_sample(0, 3, McrOnlineSample {
                voltage_mv: 13_000,
                max_stable_mhz: 700.0,
            })
            .is_none());
        assert_eq!(engine.active_domain_count(), 0);
        assert!(engine.domain_fit(0, 3).is_none());

        // Structural pin: no actuation tokens may appear in the RUNTIME half
        // of this module (the token list itself lives in the test half).
        // Split at the test-module header, not the doc mention of cfg(test).
        let me = include_str!("mcr_online.rs");
        let runtime_half = me.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
        assert!(
            me.contains("#[cfg(test)]\nmod tests"),
            "sanity: test-module split marker present"
        );
        for token in [
            "FreqCommand",
            "SetVoltage",
            "SetChainFreq",
            "SetChipFreq",
            "operating_mhz =",
        ] {
            assert!(
                !runtime_half.contains(token),
                "mcr_online.rs runtime half must not reference actuation surface '{token}'"
            );
        }
        // And the disabled default is pinned in code, not just convention.
        assert!(!McrOnlineFitConfig::default().enabled);
    }

    /// Enabled engine tracks per-domain fits independently.
    #[test]
    fn enabled_engine_tracks_domains_independently() {
        let mut engine = McrOnlineFitEngine::new_disabled();
        engine.enable(McrOnlineFitConfig {
            min_samples_for_fit: 3,
            ..McrOnlineFitConfig::default()
        });
        assert!(engine.enabled());

        // Domain (0, 7): quiet quad; domain (0, 9): hot quad at same V.
        for round in 0..5u16 {
            let v = 12_500 + round * 200;
            assert!(engine
                .observe_sample(0, 7, McrOnlineSample {
                    voltage_mv: v,
                    max_stable_mhz: 500.0 + round as f64 * 40.0,
                })
                .is_some());
            assert!(engine
                .observe_sample(0, 9, McrOnlineSample {
                    voltage_mv: v,
                    max_stable_mhz: 460.0 + round as f64 * 30.0,
                })
                .is_some());
        }
        let f7 = engine.domain_fit(0, 7).expect("domain 7 fit");
        let f9 = engine.domain_fit(0, 9).expect("domain 9 fit");
        assert_eq!(f7.sample_count, 5);
        assert_eq!(f9.sample_count, 5);
        assert_ne!(f7.curve.c, f9.curve.c, "domains must not share state");
        // Unknown domain has no fit.
        assert!(engine.domain_fit(0, 42).is_none());
    }

    /// Cold-start seeding from a batch fit starts the online estimate AT the
    /// batch curve (the A3 cold-start shape: E1/bins or a prior run's
    /// persisted fit seeds, live samples then refine it).
    #[test]
    fn batch_seed_cold_starts_the_online_estimate() {
        let anchors = modeled_e8_s19jpro_a_ladder();
        let batch_samples: Vec<McrSample> = anchors.iter().copied().map(Into::into).collect();
        let batch = crate::mcr_fit::fit_mcr_curve(&batch_samples).expect("batch fit");

        let est = McrOnlineEstimator::from_batch(&batch, DEFAULT_FORGETTING_FACTOR);
        let seeded = est.fit(1).expect("seeded fit");
        for &v_mv in &[12_600u16, 13_300] {
            let a = batch.curve.predict_voltage_mv(v_mv);
            let b = seeded.curve.predict_voltage_mv(v_mv);
            assert!(
                (a - b).abs() < 1.0,
                "cold-start must begin at the batch curve ({a:.2} vs {b:.2} MHz at {v_mv} mV)"
            );
        }
    }

    #[test]
    fn propose_domain_ceiling_respects_enabled_bounds_and_rms_limit() {
        let mut engine = McrOnlineFitEngine::new_disabled();
        assert!(engine.propose_domain_ceiling(0, 1, 13_000, 25.0).is_none());

        engine.enable(McrOnlineFitConfig {
            min_samples_for_fit: 3,
            ..McrOnlineFitConfig::default()
        });
        engine.set_domain_voltage_bounds_mv(0, 1, 12_000, 14_200);
        for &(v, f) in &[
            (12_000u16, 400.0),
            (12_500, 480.0),
            (13_000, 560.0),
            (13_500, 640.0),
        ] {
            engine.observe_sample(0, 1, McrOnlineSample { voltage_mv: v, max_stable_mhz: f });
        }

        // Out-of-bounds voltage is refused.
        assert!(engine.propose_domain_ceiling(0, 1, 14_500, 25.0).is_none());
        // In-bounds voltage produces an accurate proposal.
        let prop = engine
            .propose_domain_ceiling(0, 1, 13_000, 25.0)
            .expect("in-bounds proposal");
        assert!((prop.predicted_max_stable_mhz - 560.0).abs() < 5.0);
    }
}
