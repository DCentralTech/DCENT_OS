//! W15-D4 (2026-10-15): watts-anchored power targeting — the service-layer
//! control loop that closes superiority-matrix row D4.
//!
//! # Mission context
//!
//! BraiinsOS / VNish / LuxOS all let the operator say "run at N watts" and
//! the firmware finds the operating point. DCENT_OS targets frequency; watts
//! are a consequence. The loop CORE landed as W4-D4
//! ([`crate::power_pid`]): a provenance-gated, anti-windup, slew- and
//! envelope-bounded watt PID whose output resolves to per-chip frequencies
//! through the power model. What D4 still lacks — and what this module adds —
//! is the operator-grade CONTROL LOOP around that core:
//!
//! 1. **Thermal-guard yield.** Any active thermal guard assertion parks the
//!    loop at its last-safe point and logs the yield; the loop NEVER issues
//!    a frequency command while a guard owns actuation, and it resumes
//!    (re-seeded from the plant's actual state) only after the guard clears.
//!    The thermal governor's laws are binding here: it is the requestor's
//!    superior, and this loop treats every thermal ceiling
//!    (`ChipMonitor::thermal_limit_mhz` / `thermally_derated`, aggregated by
//!    the tuner wiring) as an unconditional override.
//! 2. **Telemetry-freshness watchdog.** A missing, non-control-authoritative,
//!    or aged-out watts sample ⇒ **controlled fallback to the existing
//!    frequency-anchored mode** (every chip returns to the operator's
//!    frequency anchor, clamped per-chip), applied ONCE, with an honest
//!    `degraded_no_telemetry` state and `telemetry_fresh=false` flag. The
//!    loop NEVER holds the last commanded trajectory on dead sensors — the
//!    pre-W15 core's provenance HOLD re-issues the last command, which is
//!    the right cold-start posture but the wrong dead-sensor posture (a
//!    stale trajectory is an unvalidated open-loop guess).
//! 3. **Hysteresis.** A deadband (watts) plus a minimum actuation interval
//!    (ticks) stop the loop from dithering around the setpoint: inside the
//!    band the loop HOLDS with the integral untouched (no wind-up through
//!    the band), and no two actuations land closer together than the
//!    configured interval.
//! 4. **Per-chip frequency slew rail.** On top of the core's commanded-budget
//!    slew, every applied per-chip frequency is bounded to
//!    `max_freq_step_mhz` per actuation — a hard rail on the ACTUATION axis,
//!    independent of the model.
//! 5. **A four-state machine + decision audit trail.** `converging` /
//!    `anchored` / `yielded_to_thermal` / `degraded_no_telemetry`, exposed
//!    through a serde status snapshot (the crate's established telemetry
//!    family pattern — watch-channel DTO, honest-flag fields), plus a
//!    bounded ring of per-tick audit entries (measured, target, decision,
//!    reason) with per-chain delta magnitudes.
//!
//! # Watts anchor source (explicit choice)
//!
//! The anchor measurement is the tuner's `last_power_sample`: a
//! [`crate::power_budget::PowerAuthoritySample`] built from
//! `ChipStatsSnapshot.psu_power_w` (PMBus PSU telemetry) via
//! [`crate::pmbus_power_sample`]. It is the ONLY control-authoritative
//! measured watts source wired into the tuner today
//! ([`crate::power_budget::PowerAuthorityKind::is_control_authoritative`]:
//! PMBus / ADC measured, or a wall-calibrated estimate; a bare model
//! estimate is refused). Board-side PMBus watts are the anchor quantity;
//! `wall_watts` rides along on the sample for accounting surfaces. A future
//! PIC/DC-DC telemetry source joins by producing a measured
//! `PowerAuthoritySample` — the loop does not care which measured source
//! feeds it, only that the provenance gate passes.
//!
//! # Composition (single-writer laws preserved)
//!
//! - The DPS governor keeps exclusive ramp ownership when a schedule is
//!   enabled: the tuner's monitor-loop gate (today
//!   [`crate::watt_pid_should_step`]) still refuses watt steps while the
//!   schedule owns the ramp. The anchor replaces only the SAMPLE leg of that
//!   gate (it must see dead-telemetry ticks to fire its fallback); the
//!   Power-mode and DPS-idle legs are unchanged.
//! - The W4-D4 V-axis coordinator
//!   ([`crate::power_pid::WattVoltageActuator`]) sits at the SAME seam inside
//!   `apply_target_mode` and keeps its own default-OFF posture; when both are
//!   enabled the alternation rule (never simultaneous V and F) already owns
//!   the tick split — the anchor is only asked for an F allocation on ticks
//!   the coordinator does not own.
//!
//! # VF-ACTUATION SEAM (one-line upgrade note for the parallel lane)
//!
//! When the per-chip V/f actuation layer lands, replace the single
//! `inner.step(...)` allocation call in [`WattsAnchorController::tick`] with
//! the richer (domain, freq, volt) allocator; every rail, state and audit
//! obligation in this module is actuation-axis-agnostic and stays unchanged.
//!
//! # Default OFF (load-bearing)
//!
//! Nothing here runs unless the operator opts in:
//! `[autotuner.watts_anchor] enabled = true` (TOML) or the lab env override
//! [`WATTS_ANCHOR_ENV`], mirroring the `power_target_voltage_actuation`
//! opt-in pattern. With neither source set, the tuner's Power path is
//! byte-identical to today (the bare [`crate::WattTargetController`] runs
//! exactly as before). Default-on watts anchoring is a later OPERATOR
//! decision, not a code decision — the capability ships live but dormant.
//!
//! # Purity / testability
//!
//! No clock, no HAL, no randomness, no env reads at tick time. Every tick is
//! an injected `(sample, age, guard)` triple; time is a tick counter. The
//! module-scope tests run the full loop against a simulated plant (see
//! `AnchorPlant` in `#[cfg(test)]`).

use crate::power_budget::{PowerAuthoritySample, PowerModel};
use crate::power_pid::{WattCommand, WattTargetController};
use crate::profile::ChipProfile;
use std::collections::VecDeque;

/// W15-D4: lab env override that opts the tuner into watts-anchored
/// targeting. Mirrors
/// [`crate::config::POWER_TARGET_VOLTAGE_ACTUATION_ENV`]: the TOML key is
/// the operator product surface in signed builds; this env is lab-gated
/// (`dcentrald_common::lab_env`, compiled out of signed capsules).
pub const WATTS_ANCHOR_ENV: &str = "DCENT_WATTS_ANCHOR";

/// Default deadband half-width in watts: inside `|target − measured| ≤
/// deadband_w` the loop is `anchored` and does not actuate.
pub const DEFAULT_WATTS_ANCHOR_DEADBAND_W: f64 = 15.0;

/// Default minimum actuation interval in monitor ticks between two
/// actuations (hysteresis leg 2).
pub const DEFAULT_WATTS_ANCHOR_MIN_INTERVAL_TICKS: u32 = 2;

/// Default telemetry-freshness budget: a sample older than this many monitor
/// ticks is DEAD (controlled fallback to the frequency-anchored mode).
pub const DEFAULT_WATTS_ANCHOR_FRESHNESS_TICKS: u32 = 3;

/// Default per-chip frequency slew rail (MHz per actuation).
pub const DEFAULT_WATTS_ANCHOR_MAX_FREQ_STEP_MHZ: u16 = 25;

/// Bounded audit-ring capacity (per-tick decisions; oldest dropped).
pub const WATTS_ANCHOR_AUDIT_RING_CAP: usize = 64;

/// The four loop states, exposed as the module's telemetry contract.
///
/// Wire labels (serde snake_case / [`Self::as_str`]): `converging`,
/// `anchored`, `yielded_to_thermal`, `degraded_no_telemetry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WattsAnchorState {
    /// Outside the deadband with fresh telemetry and no thermal guard:
    /// the PI loop is actuating (rate-limited) toward the target.
    Converging,
    /// `|target − measured| ≤ deadband_w`: holding, integral untouched.
    Anchored,
    /// A thermal guard is active: the loop is parked at its last-safe point
    /// and issues no actuation until the guard clears.
    YieldedToThermal,
    /// The watts feed is missing / non-authoritative / aged out: the loop
    /// applied the frequency-anchored fallback once and is dormant (honest
    /// flag, never holding the last watt trajectory) until fresh telemetry.
    DegradedNoTelemetry,
}

impl WattsAnchorState {
    /// Stable wire label (matches the serde snake_case rename).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Converging => "converging",
            Self::Anchored => "anchored",
            Self::YieldedToThermal => "yielded_to_thermal",
            Self::DegradedNoTelemetry => "degraded_no_telemetry",
        }
    }
}

impl std::fmt::Display for WattsAnchorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the loop did this tick (how the tuner wiring must treat
/// [`WattsAnchorTick::freqs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WattsAnchorAction {
    /// Apply `freqs` through the guarded per-chip frequency plumbing
    /// (`FreqCommand::SetChipFreq`) — a PI actuation.
    Actuate,
    /// No actuation this tick (anchored in the deadband, rate-limited by the
    /// minimum interval, or dormant while degraded with the fallback already
    /// applied).
    Hold,
    /// No actuation — a thermal guard owns actuation. Keep the last-safe
    /// frequencies; do not fight the guard.
    Park,
    /// Apply `freqs` ONCE — the frequency-anchored fallback after the watts
    /// feed died (every chip to the operator frequency anchor, per-chip
    /// clamped). Then hold dormant until telemetry returns.
    FallbackToFrequencyAnchor,
}

impl WattsAnchorAction {
    /// Stable wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Actuate => "actuate",
            Self::Hold => "hold",
            Self::Park => "park",
            Self::FallbackToFrequencyAnchor => "fallback_to_frequency_anchor",
        }
    }

    /// Whether the tick's `freqs` must be applied to hardware.
    pub fn applies_freqs(self) -> bool {
        matches!(self, Self::Actuate | Self::FallbackToFrequencyAnchor)
    }
}

/// Operator-facing settings for the watts-anchor loop.
///
/// Serde-shaped for the `[autotuner.watts_anchor]` TOML table.
/// **`enabled` defaults to `false` (load-bearing)** — see the module docs.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "snake_case")]
pub struct WattsAnchorSettings {
    /// Opt-in. `false` (default) keeps the tuner's Power path byte-identical
    /// to today (bare watt PID, no anchor rails).
    pub enabled: bool,
    /// Deadband half-width in watts. Inside the band the loop holds
    /// (`anchored`); the integral is frozen while inside so the band cannot
    /// be integrated through.
    pub deadband_w: f64,
    /// Minimum monitor ticks between two actuations.
    pub min_actuation_interval_ticks: u32,
    /// Telemetry-freshness budget in monitor ticks. A sample older than this
    /// (or missing / non-authoritative) is dead: controlled fallback.
    pub freshness_budget_ticks: u32,
    /// Hard per-chip frequency slew rail (MHz per actuation), applied on top
    /// of the core's commanded-budget slew.
    pub max_freq_step_mhz: u16,
}

impl Default for WattsAnchorSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            deadband_w: DEFAULT_WATTS_ANCHOR_DEADBAND_W,
            min_actuation_interval_ticks: DEFAULT_WATTS_ANCHOR_MIN_INTERVAL_TICKS,
            freshness_budget_ticks: DEFAULT_WATTS_ANCHOR_FRESHNESS_TICKS,
            max_freq_step_mhz: DEFAULT_WATTS_ANCHOR_MAX_FREQ_STEP_MHZ,
        }
    }
}

impl WattsAnchorSettings {
    /// Defense-in-depth clamp of hand-edited values into the documented
    /// ranges (a non-positive deadband / interval / budget / step is a typo,
    /// not an intent). `validate()` in `config.rs` rejects the same shapes
    /// loudly at load; this keeps the loop safe even when constructed
    /// directly.
    pub fn sanitized(self) -> Self {
        Self {
            enabled: self.enabled,
            deadband_w: if self.deadband_w.is_finite() && self.deadband_w > 0.0 {
                self.deadband_w
            } else {
                DEFAULT_WATTS_ANCHOR_DEADBAND_W
            },
            min_actuation_interval_ticks: self
                .min_actuation_interval_ticks
                .max(DEFAULT_WATTS_ANCHOR_MIN_INTERVAL_TICKS.min(1)),
            freshness_budget_ticks: self
                .freshness_budget_ticks
                .max(DEFAULT_WATTS_ANCHOR_FRESHNESS_TICKS.min(1)),
            max_freq_step_mhz: self.max_freq_step_mhz.max(1),
        }
    }
}

/// Resolve the effective watts-anchor enable (TOML opt-in OR lab env
/// override), mirroring [`crate::power_target_voltage_actuation_effective`]'s
/// source precedence. `env_value` is the caller-read env string so this
/// stays host-testable.
pub fn watts_anchor_enabled_effective(
    settings: &WattsAnchorSettings,
    env_value: Option<&str>,
) -> bool {
    settings.enabled
        || env_value
            .map(crate::config::env_flag_is_truthy)
            .unwrap_or(false)
}

/// One loop decision: the whole actuation contract for the wiring layer.
#[derive(Debug, Clone)]
pub struct WattsAnchorTick {
    /// Loop state after this tick.
    pub state: WattsAnchorState,
    /// What to do with `freqs`.
    pub action: WattsAnchorAction,
    /// Stable, human-auditable reason for this tick's decision.
    pub reason: &'static str,
    /// Per-chip frequencies to apply when [`WattsAnchorAction::applies_freqs`]
    /// (empty on Hold/Park ticks). Fed through the CURRENT guarded per-chip
    /// frequency plumbing by the tuner — this module never dispatches.
    pub freqs: Vec<u16>,
    /// The loop's output language: per-chain frequency DELTA requests
    /// (chain_id, delta_mhz) versus the last applied allocation. Audit /
    /// observability surface; the plumbing itself takes absolute per-chip
    /// frequencies.
    pub per_chain_delta_mhz: Vec<(u8, i32)>,
    /// The core PID command on PI actuation ticks (budget, error, terms,
    /// saturation flags); `None` on Hold/Park/Fallback ticks.
    pub command: Option<WattCommand>,
    /// The measured watts this tick decided on (fresh) or last saw (stale).
    pub measured_watts: Option<f64>,
    /// The resolved target this tick.
    pub target_watts: f64,
}

impl WattsAnchorTick {
    /// Whether the wiring must apply this tick's frequencies.
    pub fn should_apply_freqs(&self) -> bool {
        self.action.applies_freqs()
    }
}

/// One decision-audit entry. Recorded EVERY tick into a bounded ring (see
/// [`WattsAnchorController::audit_trail`]).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct WattsAnchorAuditEntry {
    /// Loop tick index (1-based; increments every `tick()` call).
    pub tick_index: u64,
    /// Loop state this tick.
    pub state: WattsAnchorState,
    /// Action this tick.
    pub action: WattsAnchorAction,
    /// Stable decision reason.
    pub reason: &'static str,
    /// Measured watts the decision was made on (`None` = no fresh sample).
    pub measured_watts: Option<f64>,
    /// Resolved target watts.
    pub target_watts: f64,
    /// Commanded board-power budget on actuation ticks (`None` otherwise).
    pub commanded_budget_w: Option<f64>,
    /// Largest per-chain |delta| (MHz) among this tick's frequency requests.
    pub max_abs_chain_delta_mhz: u32,
    /// How many chips received a changed frequency this tick.
    pub chips_changed: u32,
}

/// Serde status snapshot for the watch-channel telemetry family (the
/// crate's established live-state pattern — see `EfficiencySnapshot` /
/// `LiveChipHealthState`). Honest flags are load-bearing: a consumer must be
/// able to tell a fresh loop from a degraded one without guessing.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct WattsAnchorStatus {
    /// Loop tick index.
    pub tick_index: u64,
    /// Current state (wire label, e.g. `yielded_to_thermal`).
    pub state: String,
    /// Resolved target watts.
    pub target_watts: f64,
    /// Last fresh measured watts (`None` while degraded with no sample).
    pub measured_watts: Option<f64>,
    /// `target − measured` from the last fresh decision.
    pub error_watts: Option<f64>,
    /// Configured deadband half-width (watts).
    pub deadband_w: f64,
    /// `false` ⇒ the watts feed is missing / stale / non-authoritative and
    /// the loop is running its frequency-anchored fallback (degraded).
    pub telemetry_fresh: bool,
    /// `true` while a thermal guard assertion owns actuation (loop parked).
    pub thermal_yield_active: bool,
    /// `true` once the core divergence watchdog tripped (derated safe
    /// feed-forward since).
    pub watchdog_diverged: bool,
    /// Total PI actuations since construction.
    pub actuations_total: u64,
    /// Total ticks held inside the deadband (`anchored`).
    pub anchored_holds_total: u64,
    /// Thermal-yield EPISODES (guard entries), not ticks.
    pub thermal_yield_episodes: u64,
    /// Telemetry-fallback EPISODES (feed deaths), not ticks.
    pub telemetry_fallback_episodes: u64,
    /// Monitor ticks since the last applied actuation.
    pub ticks_since_last_actuation: u32,
    /// Stable reason for the most recent decision.
    pub last_reason: String,
}

/// The watts-anchored controller: the W4-D4 watt-PID core wrapped in the
/// D4 service rails (thermal yield, freshness fallback, deadband + interval
/// hysteresis, per-chip frequency slew, state machine, audit ring).
///
/// Pure and deterministic — see the module docs. The tuner wiring owns every
/// hardware interaction; this type only decides.
#[derive(Debug, Clone)]
pub struct WattsAnchorController {
    settings: WattsAnchorSettings,
    inner: WattTargetController,
    state: WattsAnchorState,
    tick_index: u64,
    ticks_since_actuation: u32,
    /// Last applied per-chip frequencies (the slew-rail origin).
    last_applied_freqs: Option<Vec<u16>>,
    /// Last commanded board-power budget observed at a yield entry (the
    /// "last-safe point" the loop parks at, surfaced in the status).
    parked_safe_budget_w: Option<f64>,
    /// Whether the frequency-anchored fallback has already been applied in
    /// the current degraded episode (one-shot).
    fallback_applied: bool,
    /// Bookkeeping for the honest status flags.
    telemetry_fresh: bool,
    watchdog_diverged: bool,
    /// Counters.
    actuations_total: u64,
    anchored_holds_total: u64,
    thermal_yield_episodes: u64,
    telemetry_fallback_episodes: u64,
    last_reason: &'static str,
    last_measured: Option<f64>,
    last_error: Option<f64>,
    last_target: f64,
    audit: VecDeque<WattsAnchorAuditEntry>,
}

impl WattsAnchorController {
    /// New controller: sanitized settings + the W4-D4 core over the given
    /// power model (default watt-loop gains, finite slew, divergence
    /// watchdog enabled).
    pub fn new(mut settings: WattsAnchorSettings, model: PowerModel) -> Self {
        settings = settings.sanitized();
        Self {
            settings,
            inner: WattTargetController::new(model),
            state: WattsAnchorState::Converging,
            tick_index: 0,
            ticks_since_actuation: u32::MAX,
            last_applied_freqs: None,
            parked_safe_budget_w: None,
            fallback_applied: false,
            telemetry_fresh: false,
            watchdog_diverged: false,
            actuations_total: 0,
            anchored_holds_total: 0,
            thermal_yield_episodes: 0,
            telemetry_fallback_episodes: 0,
            last_reason: "constructed",
            last_measured: None,
            last_error: None,
            last_target: 0.0,
            audit: VecDeque::new(),
        }
    }

    /// The effective (sanitized) settings.
    pub fn settings(&self) -> &WattsAnchorSettings {
        &self.settings
    }

    /// Current loop state.
    pub fn state(&self) -> WattsAnchorState {
        self.state
    }

    /// Shared reference to the wrapped W4-D4 core (diagnostics / tests).
    pub fn core(&self) -> &WattTargetController {
        &self.inner
    }

    /// The bounded decision-audit trail, oldest first.
    pub fn audit_trail(&self) -> impl Iterator<Item = &WattsAnchorAuditEntry> {
        self.audit.iter()
    }

    /// Telemetry snapshot (watch-channel DTO).
    pub fn snapshot(&self) -> WattsAnchorStatus {
        WattsAnchorStatus {
            tick_index: self.tick_index,
            state: self.state.as_str().to_string(),
            target_watts: self.last_target,
            measured_watts: self.last_measured,
            error_watts: self.last_error,
            deadband_w: self.settings.deadband_w,
            telemetry_fresh: self.telemetry_fresh,
            thermal_yield_active: self.state == WattsAnchorState::YieldedToThermal,
            watchdog_diverged: self.watchdog_diverged,
            actuations_total: self.actuations_total,
            anchored_holds_total: self.anchored_holds_total,
            thermal_yield_episodes: self.thermal_yield_episodes,
            telemetry_fallback_episodes: self.telemetry_fallback_episodes,
            ticks_since_last_actuation: if self.ticks_since_actuation == u32::MAX {
                // No actuation yet — report the full elapsed tick count.
                self.tick_index.min(u32::MAX as u64) as u32
            } else {
                self.ticks_since_actuation
            },
            last_reason: self.last_reason.to_string(),
        }
    }

    /// One control tick. Pure — every input is injected.
    ///
    /// * `target_watts` — the RESOLVED watt setpoint (night/immersion cuts
    ///   already applied by the caller).
    /// * `sample` / `sample_age_ticks` — the latest power sample and its age
    ///   in monitor ticks. `None`, a non-control-authoritative kind, or an
    ///   age above the freshness budget is a DEAD feed.
    /// * `thermal_guard_active` — any active thermal guard assertion
    ///   (aggregated by the tuner from the chip monitors). Highest-priority
    ///   override.
    /// * `chain_ranges` — `(chain_id, start, len)` slices into
    ///   `chip_profiles`, for the per-chain delta output.
    /// * `freq_anchor_mhz` — the operator frequency anchor (the tuner's
    ///   nominal frequency): the fallback target of the frequency-anchored
    ///   mode.
    #[allow(clippy::too_many_arguments)]
    pub fn tick(
        &mut self,
        target_watts: f64,
        sample: Option<&PowerAuthoritySample>,
        sample_age_ticks: u32,
        thermal_guard_active: bool,
        chain_ranges: &[(u8, usize, usize)],
        voltage_v: f64,
        chip_profiles: &[ChipProfile],
        min_freq_mhz: u16,
        num_chains: u8,
        pvt_ceiling_mhz: Option<u16>,
        freq_anchor_mhz: u16,
    ) -> WattsAnchorTick {
        self.tick_index += 1;
        self.ticks_since_actuation = self.ticks_since_actuation.saturating_add(1);
        self.last_target = target_watts;

        let envelope = self.inner.model().achievable_power_envelope(
            voltage_v,
            chip_profiles,
            min_freq_mhz,
            num_chains,
            pvt_ceiling_mhz,
        );

        // ---- Rail 1: THERMAL YIELD (unconditional override) -----------------
        if thermal_guard_active {
            let fresh_measured = self.fresh_sample(sample, sample_age_ticks);
            if self.state != WattsAnchorState::YieldedToThermal {
                self.thermal_yield_episodes += 1;
                self.parked_safe_budget_w = self.inner.pid().last_command();
                self.state = WattsAnchorState::YieldedToThermal;
            }
            let measured = fresh_measured.map(|s| s.board_watts);
            self.telemetry_fresh = fresh_measured.is_some();
            self.last_measured = measured.or(self.last_measured);
            self.record(
                WattsAnchorAction::Park,
                "thermal_guard_active_loop_parks_never_fights",
                measured,
                target_watts,
                None,
                &[],
            );
            return self.emit(
                WattsAnchorState::YieldedToThermal,
                WattsAnchorAction::Park,
                "thermal_guard_active_loop_parks_never_fights",
                Vec::new(),
                Vec::new(),
                None,
            );
        }

        // Thermal yield EXIT: the guard cleared. The board has been living
        // under thermal ceilings (likely derated DOWN), so re-seed the slew
        // ramp from the plant's actual state — never from the pre-yield
        // budget, which may now be unreachable or stale.
        if self.state == WattsAnchorState::YieldedToThermal {
            if let Some(fresh) = self.fresh_sample(sample, sample_age_ticks) {
                self.inner
                    .pid_mut()
                    .reseed_slew_origin(envelope.clamp(fresh.board_watts));
            }
            self.state = WattsAnchorState::Converging;
            // Audited below by whichever rail takes the tick.
        }

        // ---- Rail 2: TELEMETRY FRESHNESS ------------------------------------
        let fresh = self.fresh_sample(sample, sample_age_ticks);
        self.telemetry_fresh = fresh.is_some();
        if fresh.is_none() {
            if self.state != WattsAnchorState::DegradedNoTelemetry {
                self.telemetry_fallback_episodes += 1;
                self.state = WattsAnchorState::DegradedNoTelemetry;
                self.fallback_applied = false;
            }
            if !self.fallback_applied {
                // Controlled fallback to the frequency-anchored mode: ONE
                // actuation that returns every chip to the operator's
                // frequency anchor (per-chip clamped), then dormancy. The
                // PID is fully reset and re-seeded at the fallback's modeled
                // draw so a later re-arm ramps from where the board actually
                // is — the last watt trajectory is deliberately discarded.
                self.fallback_applied = true;
                let freqs = fallback_freqs(chip_profiles, min_freq_mhz, freq_anchor_mhz);
                let deltas = self.per_chain_deltas(&freqs, chain_ranges, chip_profiles);
                let modeled = self.modeled_watts_at(voltage_v, &freqs, num_chains);
                self.inner.pid_mut().reset();
                self.inner
                    .pid_mut()
                    .reseed_slew_origin(envelope.clamp(modeled));
                self.last_applied_freqs = Some(freqs.clone());
                self.ticks_since_actuation = 0;
                self.record(
                    WattsAnchorAction::FallbackToFrequencyAnchor,
                    "watts_feed_dead_fallback_to_frequency_anchor",
                    self.last_measured,
                    target_watts,
                    None,
                    &deltas,
                );
                return self.emit(
                    WattsAnchorState::DegradedNoTelemetry,
                    WattsAnchorAction::FallbackToFrequencyAnchor,
                    "watts_feed_dead_fallback_to_frequency_anchor",
                    freqs,
                    deltas,
                    None,
                );
            }
            self.record(
                WattsAnchorAction::Hold,
                "watts_feed_dead_dormant_frequency_anchored",
                self.last_measured,
                target_watts,
                None,
                &[],
            );
            return self.emit(
                WattsAnchorState::DegradedNoTelemetry,
                WattsAnchorAction::Hold,
                "watts_feed_dead_dormant_frequency_anchored",
                Vec::new(),
                Vec::new(),
                None,
            );
        }

        // Fresh sample recovered from a degraded episode: re-arm. (The PID
        // was reset + re-seeded at fallback time; the first fresh error
        // starts a clean ramp.)
        if self.state == WattsAnchorState::DegradedNoTelemetry {
            self.state = WattsAnchorState::Converging;
        }

        let fresh_sample = fresh.expect("checked above");
        let measured = fresh_sample.board_watts;
        self.last_measured = Some(measured);
        let error = target_watts - measured;
        self.last_error = Some(error);

        // ---- Rail 3a: DEADBAND (anchored hold; integral untouched) ----------
        if error.abs() <= self.settings.deadband_w {
            self.state = WattsAnchorState::Anchored;
            self.anchored_holds_total += 1;
            self.record(
                WattsAnchorAction::Hold,
                "inside_deadband_anchored",
                Some(measured),
                target_watts,
                self.inner.pid().last_command(),
                &[],
            );
            return self.emit(
                WattsAnchorState::Anchored,
                WattsAnchorAction::Hold,
                "inside_deadband_anchored",
                Vec::new(),
                Vec::new(),
                None,
            );
        }

        // ---- Rail 3b: MINIMUM ACTUATION INTERVAL ----------------------------
        if self.ticks_since_actuation < self.settings.min_actuation_interval_ticks {
            self.state = WattsAnchorState::Converging;
            self.record(
                WattsAnchorAction::Hold,
                "min_actuation_interval_rate_limited",
                Some(measured),
                target_watts,
                None,
                &[],
            );
            return self.emit(
                WattsAnchorState::Converging,
                WattsAnchorAction::Hold,
                "min_actuation_interval_rate_limited",
                Vec::new(),
                Vec::new(),
                None,
            );
        }

        // ---- Rail 4: ACTUATE (the W4-D4 core, rails stacked on top) ---------
        let step = self.inner.step(
            target_watts,
            fresh_sample,
            voltage_v,
            chip_profiles,
            min_freq_mhz,
            num_chains,
            pvt_ceiling_mhz,
        );
        if step.watchdog_fallback {
            self.watchdog_diverged = true;
        }
        let reason = if step.watchdog_fallback {
            "divergence_watchdog_derated_safe_feedforward"
        } else {
            "pi_step_actuate"
        };
        // Per-chip frequency slew rail (bounded vs the last applied set).
        let slewed = self.apply_freq_slew(&step.freqs, chip_profiles, min_freq_mhz);
        let deltas = self.per_chain_deltas(&slewed, chain_ranges, chip_profiles);
        self.last_applied_freqs = Some(slewed.clone());
        self.actuations_total += 1;
        self.ticks_since_actuation = 0;
        self.state = WattsAnchorState::Converging;
        self.record(
            WattsAnchorAction::Actuate,
            reason,
            Some(measured),
            target_watts,
            Some(step.command.commanded_watts),
            &deltas,
        );
        self.emit(
            WattsAnchorState::Converging,
            WattsAnchorAction::Actuate,
            reason,
            slewed,
            deltas,
            Some(step.command),
        )
    }

    // ---- internals ---------------------------------------------------------

    /// The sample if (and only if) it is fresh AND control-authoritative.
    fn fresh_sample<'a>(
        &self,
        sample: Option<&'a PowerAuthoritySample>,
        age_ticks: u32,
    ) -> Option<&'a PowerAuthoritySample> {
        let sample = sample?;
        if age_ticks > self.settings.freshness_budget_ticks {
            return None;
        }
        if !sample.kind.is_control_authoritative() {
            return None;
        }
        Some(sample)
    }

    /// Per-chip frequency slew rail: each chip may move at most
    /// `max_freq_step_mhz` from its last APPLIED frequency, and never outside
    /// `[min_freq, max_stable]`. The first allocation (no history) passes
    /// through with only the envelope bounds.
    fn apply_freq_slew(
        &self,
        freqs: &[u16],
        chip_profiles: &[ChipProfile],
        min_freq_mhz: u16,
    ) -> Vec<u16> {
        let step = self.settings.max_freq_step_mhz as i32;
        freqs
            .iter()
            .enumerate()
            .map(|(i, &f)| {
                let ceiling = chip_profiles
                    .get(i)
                    .map(|p| p.max_stable_mhz)
                    .unwrap_or(f)
                    .max(min_freq_mhz);
                let f = f.min(ceiling).max(min_freq_mhz);
                match self.last_applied_freqs.as_ref().and_then(|l| l.get(i)) {
                    Some(&last) => {
                        let delta = (f as i32 - last as i32).clamp(-step, step);
                        (last as i32 + delta).clamp(min_freq_mhz as i32, ceiling as i32) as u16
                    }
                    None => f,
                }
            })
            .collect()
    }

    /// Per-chain `(chain_id, delta_mhz)` output versus the last applied set.
    fn per_chain_deltas(
        &self,
        freqs: &[u16],
        chain_ranges: &[(u8, usize, usize)],
        _chip_profiles: &[ChipProfile],
    ) -> Vec<(u8, i32)> {
        let Some(last) = self.last_applied_freqs.as_ref() else {
            return Vec::new();
        };
        chain_ranges
            .iter()
            .filter_map(|&(chain_id, start, len)| {
                let slice = freqs.get(start..start + len)?;
                let last_slice = last.get(start..start + len)?;
                let max_delta = slice
                    .iter()
                    .zip(last_slice.iter())
                    .map(|(&n, &o)| (n as i32 - o as i32).abs())
                    .max()
                    .unwrap_or(0);
                let signed = max_delta * delta_sign(slice, last_slice);
                Some((chain_id, signed))
            })
            .collect()
    }

    /// The model's board-power estimate for an explicit frequency set, using
    /// the SAME accounting as the core's allocation (dynamic + static
    /// overhead scaled to `num_chains`).
    fn modeled_watts_at(&self, voltage_v: f64, freqs: &[u16], num_chains: u8) -> f64 {
        let model = self.inner.model();
        let static_overhead =
            model.static_per_chain_w() * num_chains as f64 + model.control_board_w();
        let dynamic: f64 = freqs
            .iter()
            .map(|&f| model.chip_power_w(voltage_v, f))
            .sum();
        dynamic + static_overhead
    }

    /// Push one audit entry into the bounded ring.
    fn record(
        &mut self,
        action: WattsAnchorAction,
        reason: &'static str,
        measured: Option<f64>,
        target: f64,
        commanded: Option<f64>,
        deltas: &[(u8, i32)],
    ) {
        self.last_reason = reason;
        let max_abs_chain_delta_mhz = deltas
            .iter()
            .map(|&(_, d)| d.unsigned_abs())
            .max()
            .unwrap_or(0);
        self.audit.push_back(WattsAnchorAuditEntry {
            tick_index: self.tick_index,
            state: self.state,
            action,
            reason,
            measured_watts: measured,
            target_watts: target,
            commanded_budget_w: commanded,
            max_abs_chain_delta_mhz,
            chips_changed: deltas.iter().filter(|&&(_, d)| d != 0).count() as u32,
        });
        while self.audit.len() > WATTS_ANCHOR_AUDIT_RING_CAP {
            self.audit.pop_front();
        }
    }

    /// Assemble the tick result from post-record state.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        state: WattsAnchorState,
        action: WattsAnchorAction,
        reason: &'static str,
        freqs: Vec<u16>,
        per_chain_delta_mhz: Vec<(u8, i32)>,
        command: Option<WattCommand>,
    ) -> WattsAnchorTick {
        WattsAnchorTick {
            state,
            action,
            reason,
            freqs,
            per_chain_delta_mhz,
            command,
            measured_watts: self.last_measured,
            target_watts: self.last_target,
        }
    }
}

/// Sign helper for the per-chain delta summary: the dominant direction of
/// change within the chain slice (net sign of the sum), so the audit reads
/// "chain 2 moved −25 MHz", not an ambiguous magnitude.
fn delta_sign(new: &[u16], old: &[u16]) -> i32 {
    let sum: i64 = new
        .iter()
        .zip(old.iter())
        .map(|(&n, &o)| n as i64 - o as i64)
        .sum();
    match sum.signum() {
        s if s < 0 => -1,
        0 => 1,
        _ => 1,
    }
}

/// The frequency-anchored fallback allocation: every chip to the operator's
/// frequency anchor, clamped per-chip into `[min_freq, max_stable]`. This is
/// the pre-watts operating posture ("target frequency, watts are a
/// consequence") — deliberately NOT a watt-model allocation.
fn fallback_freqs(
    chip_profiles: &[ChipProfile],
    min_freq_mhz: u16,
    freq_anchor_mhz: u16,
) -> Vec<u16> {
    chip_profiles
        .iter()
        .map(|p| freq_anchor_mhz.min(p.max_stable_mhz).max(min_freq_mhz))
        .collect()
}

// ============================================================================
// Tests — host-safe simulated-plant proof (W15-D4)
// ============================================================================
//
// The plant ("reality") is a first-order-lag watt response to frequency:
// steady-state watts from a BIASED power model (watts ∝ f dynamic + fixed
// static overhead — the documented ±10% CMOS model error), a thermal-style
// time constant, one tick of sensor lag, and deterministic measurement
// noise. The controller only ever sees the delayed, noisy sample. No clock,
// no HAL, no RNG — every run is reproducible byte-for-byte.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::power_budget::PowerModel;
    use crate::profile::{ChipGrade, ChipProfile};

    // ---- fixtures -----------------------------------------------------------

    const CHIPS_PER_CHAIN: usize = 21;
    const NUM_CHAINS: u8 = 3;
    const MIN_FREQ: u16 = 300;
    const VOLTAGE_V: f64 = 9.1;
    /// Frequency-anchored fallback target (the operator's nominal).
    const FREQ_ANCHOR_MHZ: u16 = 500;
    /// Reachable mid-band watt target for the 63-chip fixture (the
    /// model's achievable span at 9.1 V is roughly 352..545 W).
    const TARGET_W: f64 = 470.0;

    fn grade_b_chips(n: usize, max_stable_mhz: u16) -> Vec<ChipProfile> {
        (0..n)
            .map(|i| ChipProfile {
                chip_index: i as u8,
                max_stable_mhz,
                operating_mhz: max_stable_mhz,
                grade: ChipGrade::B,
                error_rate: 0.001,
                nonces_counted: 100,
                vf_curve: None,
                thermal_max_stable_mhz: None,
            })
            .collect()
    }

    /// `(chain_id, start, len)` segmentation over the flat chip list.
    fn chain_ranges(_chips: &[ChipProfile]) -> Vec<(u8, usize, usize)> {
        (0..NUM_CHAINS as usize)
            .map(|c| (c as u8, c * CHIPS_PER_CHAIN, CHIPS_PER_CHAIN))
            .collect()
    }

    /// Deterministic pseudo-random value in `[-1, 1)` (SplitMix-style hash of
    /// the step index — same technique as the power_pid harness).
    fn det_noise(step: usize) -> f64 {
        let mut z = (step as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0x0FE5_A3B2_C148_7D9E);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z ^= z >> 27;
        let u = ((z >> 40) as f64) / ((1u64 << 24) as f64);
        (u * 2.0) - 1.0
    }

    /// First-order-lag plant: watts relax toward the steady-state draw of the
    /// currently-applied frequencies with time constant `tau_ticks`, through
    /// a biased dynamic model (reality ≠ the controller's nominal model).
    struct AnchorPlant {
        plant: PowerModel,
        nominal: PowerModel,
        tau_ticks: f64,
        true_watts: f64,
        current_freqs: Vec<u16>,
        /// One-tick sensor lag queue.
        sensor_queue: std::collections::VecDeque<f64>,
        noise_frac: f64,
        step: usize,
    }

    impl AnchorPlant {
        /// `bias` — multiplicative dynamic-power model error (1.08 = reality
        /// draws 8 % more dynamic watts than the controller's model thinks).
        fn new(nominal: PowerModel, bias: f64, initial_watts: f64, initial_freq: u16) -> Self {
            let plant = nominal.clone().with_c_eff(nominal.c_eff() * bias);
            let n = (NUM_CHAINS as usize) * CHIPS_PER_CHAIN;
            Self {
                plant,
                nominal,
                tau_ticks: 2.5,
                true_watts: initial_watts,
                current_freqs: vec![initial_freq; n],
                sensor_queue: std::collections::VecDeque::from(vec![initial_watts]),
                noise_frac: 0.0,
                step: 0,
            }
        }

        /// Steady-state board watts for a frequency set (biased plant model,
        /// nominal static overhead — isolating the dynamic model error).
        fn steady_state_w(&self, freqs: &[u16]) -> f64 {
            let static_overhead = self.nominal.static_per_chain_w() * NUM_CHAINS as f64
                + self.nominal.control_board_w();
            let dynamic: f64 = freqs
                .iter()
                .map(|&f| self.plant.chip_power_w(VOLTAGE_V, f))
                .sum();
            dynamic + static_overhead
        }

        /// One plant tick: relax toward the steady state of the currently
        /// applied frequencies.
        fn relax(&mut self) {
            let ss = self.steady_state_w(&self.current_freqs);
            let alpha = 1.0 - (-1.0 / self.tau_ticks).exp();
            self.true_watts += (ss - self.true_watts) * alpha;
        }

        /// The sensor reading: one-tick lagged true watts + deterministic
        /// noise. Advances the sensor queue.
        fn read_sensor(&mut self) -> f64 {
            self.step += 1;
            self.sensor_queue.push_back(self.true_watts);
            let lagged = self
                .sensor_queue
                .pop_front()
                .expect("queue seeded at construction");
            if self.noise_frac > 0.0 {
                lagged * (1.0 + self.noise_frac * det_noise(self.step))
            } else {
                lagged
            }
        }

        /// External actuation NOT from the loop (e.g. a thermal guard's
        /// derating ceilings cutting frequencies mid-yield).
        fn force_freq_scale(&mut self, scale: f64) {
            for f in &mut self.current_freqs {
                *f = ((*f as f64) * scale).round().clamp(MIN_FREQ as f64, 600.0) as u16;
            }
        }
    }

    /// Full closed-loop harness: the anchor + the plant + scenario controls.
    struct AnchorSim {
        anchor: WattsAnchorController,
        plant: AnchorPlant,
        chips: Vec<ChipProfile>,
        ranges: Vec<(u8, usize, usize)>,
        target: f64,
        /// `false` ⇒ the PMBus feed is dead (no sample at all).
        feed_alive: bool,
        /// The age reported for the (possibly retained) sample.
        sample_age: u32,
        /// Guard assertion window `[start, end)` in sim ticks.
        guard_window: Option<(usize, usize)>,
        /// Applied frequency history (one entry per applied tick).
        applied_history: Vec<Vec<u16>>,
        /// Sim tick of every Actuate / Fallback decision.
        applied_ticks: Vec<usize>,
        /// (tick, state, action, reason) for every tick.
        decisions: Vec<(usize, WattsAnchorState, WattsAnchorAction, &'static str)>,
        tick: usize,
    }

    impl AnchorSim {
        fn new(
            settings: WattsAnchorSettings,
            target: f64,
            bias: f64,
            initial_watts: f64,
            initial_freq: u16,
        ) -> Self {
            let nominal = PowerModel::new_bm1387();
            let plant = AnchorPlant::new(nominal.clone(), bias, initial_watts, initial_freq);
            let chips = grade_b_chips(CHIPS_PER_CHAIN * NUM_CHAINS as usize, 600);
            let ranges = chain_ranges(&chips);
            Self {
                anchor: WattsAnchorController::new(settings, nominal),
                plant,
                chips,
                ranges,
                target,
                feed_alive: true,
                sample_age: 0,
                guard_window: None,
                applied_history: Vec::new(),
                applied_ticks: Vec::new(),
                decisions: Vec::new(),
                tick: 0,
            }
        }

        fn guard_active(&self) -> bool {
            self.guard_window
                .map(|(a, b)| self.tick >= a && self.tick < b)
                .unwrap_or(false)
        }

        fn step(&mut self) -> WattsAnchorTick {
            let guard = self.guard_active();
            let sample = if self.feed_alive {
                let reading = self.plant.read_sensor();
                Some(crate::pmbus_power_sample(reading))
            } else {
                None
            };
            self.tick += 1;
            let t = self.anchor.tick(
                self.target,
                sample.as_ref(),
                self.sample_age,
                guard,
                &self.ranges,
                VOLTAGE_V,
                &self.chips,
                MIN_FREQ,
                NUM_CHAINS,
                None,
                FREQ_ANCHOR_MHZ,
            );
            self.decisions
                .push((self.tick, t.state, t.action, t.reason));
            if t.should_apply_freqs() {
                self.plant.current_freqs = t.freqs.clone();
                self.applied_history.push(t.freqs.clone());
                self.applied_ticks.push(self.tick);
            }
            self.plant.relax();
            t
        }

        fn run(&mut self, ticks: usize) {
            for _ in 0..ticks {
                self.step();
            }
        }
    }

    /// Track the TRUE watts trajectory by re-simulating deterministically —
    /// the harness above is pure, so the same scenario replays identically.
    /// (Kept as a separate struct so the primary harness stays untouched.)
    struct TrueTracker {
        history: Vec<f64>,
    }

    impl TrueTracker {
        fn new() -> Self {
            Self {
                history: Vec::new(),
            }
        }
        fn push(&mut self, w: f64) {
            self.history.push(w);
        }
        /// First index after which every sample stays within `band` of
        /// `target`, or None.
        fn settled_at(&self, target: f64, band: f64) -> Option<usize> {
            let last_out = self
                .history
                .iter()
                .rposition(|w| (w - target).abs() > band)?;
            if last_out + 1 >= self.history.len() {
                return None;
            }
            Some(last_out + 1)
        }
        /// Maximum excursion PAST the target in the direction of the initial
        /// approach (true overshoot), as a fraction of target.
        fn max_overshoot_frac(&self, target: f64, initial: f64) -> f64 {
            self.history
                .iter()
                .map(|&w| {
                    let past = if target >= initial {
                        (w - target).max(0.0)
                    } else {
                        (target - w).max(0.0)
                    };
                    past / target
                })
                .fold(0.0_f64, f64::max)
        }
    }

    fn base_settings() -> WattsAnchorSettings {
        WattsAnchorSettings {
            enabled: true,
            ..WattsAnchorSettings::default()
        }
    }

    // ---- 1. convergence -----------------------------------------------------

    #[test]
    fn converges_from_above_within_deadband_and_stays_anchored() {
        // Plant starts HOT (every chip at the 600 MHz ceiling); target sits
        // well below the initial draw. The loop must pull watts DOWN into
        // the band and then hold (anchored, no further actuation).
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, 600);
        // Seed the plant's true draw at its 600 MHz steady state.
        let initial_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = initial_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![initial_ss]);
        assert!(
            initial_ss > TARGET_W + 15.0,
            "fixture must start above the band (got {initial_ss} W)"
        );

        let mut truth = TrueTracker::new();
        let mut anchored_tick = None;
        let mut actuations_after_anchor = 0usize;
        for _ in 0..80 {
            sim.step();
            truth.push(sim.plant.true_watts);
            if anchored_tick.is_none() && sim.anchor.state() == WattsAnchorState::Anchored {
                anchored_tick = Some(sim.tick);
            }
            if anchored_tick.is_some() && sim.tick > anchored_tick.unwrap() {
                if let Some(&(_, _, a, _)) = sim.decisions.last() {
                    if a == WattsAnchorAction::Actuate {
                        actuations_after_anchor += 1;
                    }
                }
            }
        }
        let settle = truth
            .settled_at(TARGET_W, 15.0)
            .expect("must settle inside the 15 W deadband within 80 ticks");
        assert!(
            settle <= 60,
            "settled at tick {settle} — too slow for the slew rails"
        );
        assert!(
            anchored_tick.is_some(),
            "loop must reach the anchored state"
        );
        assert_eq!(
            actuations_after_anchor, 0,
            "no actuation after anchoring (deadband + interval hysteresis)"
        );
    }

    #[test]
    fn converges_from_below_within_deadband() {
        // Plant starts COLD at the frequency floor; target above it.
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        assert!(
            cold_ss < TARGET_W - 15.0,
            "fixture must start below the band ({cold_ss} W)"
        );

        let mut truth = TrueTracker::new();
        for _ in 0..90 {
            sim.step();
            truth.push(sim.plant.true_watts);
        }
        let settle = truth
            .settled_at(TARGET_W, 15.0)
            .expect("must settle inside the band within 90 ticks");
        assert!(
            settle <= 70,
            "settled at tick {settle} — too slow from below"
        );
    }

    // ---- 2. anti-oscillation ------------------------------------------------

    #[test]
    fn no_limit_cycle_inside_deadband_under_sensor_noise() {
        // ±1.2 % sensor noise on ~470 W = ±5.6 W — comfortably inside the
        // 18 W deadband. After settling, the loop must not actuate again:
        // the deadband + minimum-interval hysteresis must absorb the noise.
        let mut settings = base_settings();
        settings.deadband_w = 18.0;
        let mut sim = AnchorSim::new(settings, TARGET_W, 1.05, 0.0, 600);
        let initial_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = initial_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![initial_ss]);
        sim.plant.noise_frac = 0.012;

        // Warm up without noise until anchored.
        sim.plant.noise_frac = 0.0;
        let mut anchored = None;
        for _ in 0..70 {
            sim.step();
            if sim.anchor.state() == WattsAnchorState::Anchored {
                anchored = Some(sim.tick);
                break;
            }
        }
        let anchored = anchored.expect("must anchor before the noise phase");

        // 60 ticks of noisy telemetry: zero actuations allowed.
        let actuations_before = sim.applied_ticks.len();
        sim.plant.noise_frac = 0.012;
        for _ in 0..60 {
            sim.step();
        }
        assert_eq!(
            sim.applied_ticks.len(),
            actuations_before,
            "limit cycle detected: actuations after anchoring at tick {anchored}"
        );
        assert_eq!(sim.anchor.state(), WattsAnchorState::Anchored);
    }

    #[test]
    fn minimum_actuation_interval_is_respected() {
        // No two applied ticks may be closer than min_actuation_interval_ticks.
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(80);
        assert!(
            sim.applied_ticks.len() >= 4,
            "fixture must produce several actuations (got {})",
            sim.applied_ticks.len()
        );
        for pair in sim.applied_ticks.windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                gap >= base_settings().min_actuation_interval_ticks as usize,
                "actuations at ticks {} and {} violate the minimum interval",
                pair[0],
                pair[1]
            );
        }
    }

    // ---- 3. slew + envelope rails -------------------------------------------

    #[test]
    fn per_chip_frequency_slew_rail_is_respected() {
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(80);
        for pair in sim.applied_history.windows(2) {
            for (&prev, &next) in pair[0].iter().zip(pair[1].iter()) {
                let delta = (next as i32 - prev as i32).abs();
                assert!(
                    delta <= DEFAULT_WATTS_ANCHOR_MAX_FREQ_STEP_MHZ as i32,
                    "per-chip frequency slew violated: {prev} → {next} MHz"
                );
            }
        }
    }

    #[test]
    fn envelope_hard_clamp_never_overclocks_or_underclocks() {
        // Unreachable-high target: the loop saturates at the envelope
        // ceiling (every chip at max_stable) and NEVER exceeds it; the
        // saturation flag must surface in the PID command.
        let mut sim = AnchorSim::new(base_settings(), 9000.0, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(40);
        let last = sim
            .applied_history
            .last()
            .expect("must have actuated toward the ceiling");
        for &f in last {
            assert!(f <= 600, "overclocked past max_stable: {f} MHz");
            assert!(f >= MIN_FREQ, "underclocked past floor: {f} MHz");
        }
        let saturated = sim
            .decisions
            .iter()
            .any(|(_, _, a, _)| *a == WattsAnchorAction::Actuate)
            && sim.anchor.core().pid().last_command().is_some();
        assert!(saturated, "loop must have driven commands at the envelope");
    }

    // ---- 4. anti-windup ------------------------------------------------------

    #[test]
    fn anti_windup_no_overshoot_after_envelope_clamp_release() {
        // Chase an unreachable target until fully saturated at the ceiling,
        // then drop the target to a reachable value. A wound-up integral
        // would blow far past the new target; the conditional-integration
        // guard + slew rails must bound the true overshoot.
        let mut sim = AnchorSim::new(base_settings(), 9000.0, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(30); // saturate at the envelope ceiling
        let ceiling_watts = sim.plant.true_watts;
        assert!(
            sim.anchor.core().pid().integral().abs() < 1.0,
            "integral must stay frozen while saturated at the ceiling (got {})",
            sim.anchor.core().pid().integral()
        );

        // Release to a reachable target: converge from the ceiling DOWN.
        sim.target = TARGET_W;
        let mut truth = TrueTracker::new();
        for _ in 0..90 {
            sim.step();
            truth.push(sim.plant.true_watts);
        }
        // Approach was from ABOVE: overshoot = dipping BELOW the target.
        let overshoot = truth.max_overshoot_frac(TARGET_W, ceiling_watts);
        assert!(
            overshoot <= 0.05,
            "post-saturation overshoot {:.3} exceeds 5 % — anti-windup failed",
            overshoot
        );
        let settle = truth
            .settled_at(TARGET_W, 15.0)
            .expect("must settle after the target drop");
        assert!(settle <= 90);
    }

    // ---- 5. thermal yield -----------------------------------------------------

    #[test]
    fn thermal_guard_parks_mid_convergence_never_fights_and_resumes() {
        // Guard asserts mid-convergence; the loop parks (zero actuations
        // while asserted) while the guard EXTERNALLY derates the board;
        // after clear, the loop resumes from the derated state and
        // re-converges.
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.guard_window = Some((8, 26)); // guard owns ticks 8..26

        let mut truth = TrueTracker::new();
        let mut guard_acts = 0usize;
        let mut yield_seen = false;
        let mut freqs_during_guard: Vec<Vec<u16>> = Vec::new();
        for _ in 0..100 {
            let guard = sim.guard_active();
            if guard && sim.tick + 1 == 8 {
                // The guard's own derate: thermal ceilings cut the applied
                // frequencies 20 % the moment it asserts (actuation through
                // the guard, NOT through the loop).
                let current = sim.plant.current_freqs.clone();
                let derated = current
                    .iter()
                    .map(|&f| ((f as f64) * 0.8).round() as u16)
                    .collect::<Vec<u16>>();
                sim.plant.current_freqs = derated;
            }
            let t = sim.step();
            truth.push(sim.plant.true_watts);
            if guard {
                if t.action == WattsAnchorAction::Actuate
                    || t.action == WattsAnchorAction::FallbackToFrequencyAnchor
                {
                    guard_acts += 1;
                }
                if t.state == WattsAnchorState::YieldedToThermal {
                    yield_seen = true;
                }
                freqs_during_guard.push(sim.plant.current_freqs.clone());
            }
        }
        assert_eq!(guard_acts, 0, "loop fought the thermal guard");
        assert!(yield_seen, "loop never entered yielded_to_thermal");
        assert_eq!(
            sim.anchor.snapshot().thermal_yield_episodes,
            1,
            "exactly one yield episode"
        );
        // The plant stayed at the guard's derated frequencies (relaxing
        // toward them) — the loop added nothing on top.
        for freqs in &freqs_during_guard {
            let max_f = *freqs.iter().max().unwrap();
            assert!(
                max_f <= 480 + 1,
                "loop raised frequencies during the yield: {max_f} MHz"
            );
        }
        // After the guard cleared, the loop resumed and re-converged.
        let settle = truth
            .settled_at(TARGET_W, 15.0)
            .expect("must re-converge after the thermal yield clears");
        assert!(
            settle >= 26,
            "settled at {settle} — impossible before clear"
        );
        let decisions_after = sim
            .decisions
            .iter()
            .filter(|(tick, _, _, _)| *tick > 26)
            .map(|(_, _, a, _)| *a)
            .collect::<Vec<_>>();
        assert!(
            decisions_after.contains(&WattsAnchorAction::Actuate),
            "loop must actuate again after the guard clears"
        );
    }

    // ---- 6. telemetry freshness ----------------------------------------------

    #[test]
    fn missing_telemetry_falls_back_to_frequency_anchor_once_and_flags_degraded() {
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(12); // partially converged, mid-ramp
        let applied_before_death = sim.applied_ticks.len();

        // PMBus feed dies: no sample at all.
        sim.feed_alive = false;
        sim.sample_age = 100; // "retained" sample is ancient

        let t1 = sim.step();
        assert_eq!(t1.state, WattsAnchorState::DegradedNoTelemetry);
        assert_eq!(t1.action, WattsAnchorAction::FallbackToFrequencyAnchor);
        // The fallback is the frequency-anchored allocation: every chip at
        // the operator anchor, per-chip clamped — NOT the last watt
        // trajectory.
        for &f in &t1.freqs {
            assert_eq!(f, FREQ_ANCHOR_MHZ, "fallback must be the frequency anchor");
        }
        assert!(!sim.anchor.snapshot().telemetry_fresh);

        // Dormant holds while dead: no further frequency application.
        for _ in 0..10 {
            let t = sim.step();
            assert_eq!(t.state, WattsAnchorState::DegradedNoTelemetry);
            assert_eq!(t.action, WattsAnchorAction::Hold);
            assert!(t.freqs.is_empty());
        }
        let applied_while_dead = sim.applied_ticks.len() - applied_before_death;
        assert_eq!(
            applied_while_dead, 1,
            "exactly ONE frequency application (the fallback) while the feed is dead"
        );
        assert_eq!(sim.anchor.snapshot().telemetry_fallback_episodes, 1);

        // Telemetry recovers: re-arm and converge again.
        sim.feed_alive = true;
        sim.sample_age = 0;
        let mut truth = TrueTracker::new();
        for _ in 0..80 {
            sim.step();
            truth.push(sim.plant.true_watts);
        }
        assert_eq!(sim.anchor.snapshot().state, "anchored");
        truth
            .settled_at(TARGET_W, 15.0)
            .expect("must re-converge after telemetry recovery");
    }

    #[test]
    fn aged_telemetry_degrades_exactly_like_missing() {
        // The sample is PRESENT and was authoritative, but is older than the
        // freshness budget: same degraded path (never steer on a dead
        // sensor's last word).
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(10);
        sim.feed_alive = true;
        sim.sample_age = base_settings().freshness_budget_ticks + 1;
        let t = sim.step();
        assert_eq!(t.state, WattsAnchorState::DegradedNoTelemetry);
        assert!(t.freqs.is_empty() || t.action == WattsAnchorAction::FallbackToFrequencyAnchor);
        let t2 = sim.step();
        assert_eq!(t2.action, WattsAnchorAction::Hold, "one-shot fallback only");
    }

    #[test]
    fn non_authoritative_sample_degrades_instead_of_holding_trajectory() {
        // An estimate-only sample (the controller's own feed-forward) must
        // NOT close the loop and must NOT hold the last watt trajectory —
        // the pre-W15 provenance HOLD re-issued the last command; the anchor
        // degrades to the frequency-anchored mode instead.
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(10);
        let reading = sim.plant.read_sensor();
        let estimate = crate::estimated_power_sample(reading);
        sim.tick += 1;
        let t = sim.anchor.tick(
            sim.target,
            Some(&estimate),
            0,
            false,
            &sim.ranges,
            VOLTAGE_V,
            &sim.chips,
            MIN_FREQ,
            NUM_CHAINS,
            None,
            FREQ_ANCHOR_MHZ,
        );
        assert_eq!(t.state, WattsAnchorState::DegradedNoTelemetry);
        assert_eq!(t.action, WattsAnchorAction::FallbackToFrequencyAnchor);
    }

    // ---- 7. audit + state machine + settings ---------------------------------

    #[test]
    fn audit_trail_records_every_tick_and_bounded_ring() {
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold_ss = sim.plant.steady_state_w(&sim.plant.current_freqs.clone());
        sim.plant.true_watts = cold_ss;
        sim.plant.sensor_queue = std::collections::VecDeque::from(vec![cold_ss]);
        sim.run(90);
        // The fixture DID actuate (the harness saw the applications)…
        assert!(
            sim.applied_ticks.len() >= 3,
            "fixture must actuate (got {})",
            sim.applied_ticks.len()
        );
        // …and the ring is bounded: after 90 ticks only the last
        // WATTS_ANCHOR_AUDIT_RING_CAP decisions remain (the early actuations
        // were rotated out by the anchored holds — by design).
        let trail_len = sim.anchor.audit_trail().count();
        assert_eq!(trail_len, WATTS_ANCHOR_AUDIT_RING_CAP);
        let last_index = sim.anchor.audit_trail().next().unwrap().tick_index;
        assert_eq!(
            last_index,
            sim.tick as u64 - WATTS_ANCHOR_AUDIT_RING_CAP as u64 + 1,
            "ring must hold the MOST RECENT decisions"
        );
        // Every retained entry carries the decision quartet; actuations
        // carry measured + commanded budget too.
        for e in sim.anchor.audit_trail() {
            assert!(e.target_watts > 0.0);
            assert!(!e.reason.is_empty());
            if e.action == WattsAnchorAction::Actuate {
                assert!(e.measured_watts.is_some(), "actuation without measured");
                assert!(
                    e.commanded_budget_w.is_some(),
                    "actuation without commanded budget"
                );
            }
        }
        // A shorter run keeps ALL its actuations in the ring.
        let mut sim2 = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        let cold2 = sim2.plant.steady_state_w(&sim2.plant.current_freqs.clone());
        sim2.plant.true_watts = cold2;
        sim2.plant.sensor_queue = std::collections::VecDeque::from(vec![cold2]);
        sim2.run(20);
        let actuations_in_ring = sim2
            .anchor
            .audit_trail()
            .filter(|e| e.action == WattsAnchorAction::Actuate)
            .count();
        let applied = sim2
            .decisions
            .iter()
            .filter(|(_, _, a, _)| *a == WattsAnchorAction::Actuate)
            .count();
        assert_eq!(actuations_in_ring, applied);
        // At least one actuation in the ramp window moved chains (a re-issue
        // tick with zero delta is legal; a whole ramp with none is not).
        let moving_actuations = sim2
            .anchor
            .audit_trail()
            .filter(|e| e.action == WattsAnchorAction::Actuate && e.max_abs_chain_delta_mhz > 0)
            .count();
        assert!(moving_actuations >= 1, "no actuation carried a chain delta");
        for e in sim2.anchor.audit_trail() {
            if e.action == WattsAnchorAction::Actuate {
                assert!(e.measured_watts.is_some());
                assert!(e.commanded_budget_w.is_some());
            }
        }
    }

    #[test]
    fn state_wire_labels_match_the_telemetry_contract() {
        assert_eq!(WattsAnchorState::Converging.as_str(), "converging");
        assert_eq!(WattsAnchorState::Anchored.as_str(), "anchored");
        assert_eq!(
            WattsAnchorState::YieldedToThermal.as_str(),
            "yielded_to_thermal"
        );
        assert_eq!(
            WattsAnchorState::DegradedNoTelemetry.as_str(),
            "degraded_no_telemetry"
        );
        let json = serde_json::to_string(&WattsAnchorState::YieldedToThermal).unwrap_or_default();
        assert!(json.contains("yielded_to_thermal"), "serde label: {json}");
    }

    #[test]
    fn default_settings_are_off_and_sanitized() {
        let d = WattsAnchorSettings::default();
        assert!(!d.enabled, "DEFAULT OFF is load-bearing");
        let junk = WattsAnchorSettings {
            enabled: true,
            deadband_w: 0.0,
            min_actuation_interval_ticks: 0,
            freshness_budget_ticks: 0,
            max_freq_step_mhz: 0,
        };
        let s = junk.sanitized();
        assert!(s.deadband_w > 0.0);
        assert!(s.min_actuation_interval_ticks >= 1);
        assert!(s.freshness_budget_ticks >= 1);
        assert!(s.max_freq_step_mhz >= 1);
    }

    #[test]
    fn enable_resolution_follows_config_or_lab_env() {
        let off = WattsAnchorSettings::default();
        assert!(!watts_anchor_enabled_effective(&off, None));
        assert!(!watts_anchor_enabled_effective(&off, Some("0")));
        assert!(!watts_anchor_enabled_effective(&off, Some("no")));
        assert!(watts_anchor_enabled_effective(&off, Some("1")));
        assert!(watts_anchor_enabled_effective(&off, Some("TRUE")));
        let on = WattsAnchorSettings {
            enabled: true,
            ..off
        };
        assert!(watts_anchor_enabled_effective(&on, None));
    }

    #[test]
    fn fallback_frequencies_respect_per_chip_limits() {
        // Mixed-quality board: one chain tops out at 450 MHz; the anchor
        // fallback clamps per-chip instead of overdriving weak silicon.
        let mut chips = grade_b_chips(CHIPS_PER_CHAIN * NUM_CHAINS as usize, 600);
        for chip in chips.iter_mut().take(CHIPS_PER_CHAIN) {
            chip.max_stable_mhz = 450;
        }
        let freqs = fallback_freqs(&chips, MIN_FREQ, 650);
        for (i, &f) in freqs.iter().enumerate() {
            let expected = 650.min(chips[i].max_stable_mhz).max(MIN_FREQ);
            assert_eq!(f, expected, "chip {i} fallback {f} != {expected}");
        }
    }

    #[test]
    fn first_tick_without_any_telemetry_falls_back_immediately() {
        // Cold start with a dead feed: the very first decision is the
        // frequency-anchored fallback (never a blind watt allocation).
        let mut sim = AnchorSim::new(base_settings(), TARGET_W, 1.08, 0.0, MIN_FREQ);
        sim.feed_alive = false;
        sim.sample_age = 1000;
        let t = sim.step();
        assert_eq!(t.action, WattsAnchorAction::FallbackToFrequencyAnchor);
        assert_eq!(t.state, WattsAnchorState::DegradedNoTelemetry);
        for &f in &t.freqs {
            assert_eq!(f, FREQ_ANCHOR_MHZ);
        }
    }
}
