//! Adaptive share-difficulty (ticket-mask) policy — pure, clock-injected (M-01).
//!
//! Adversarial campaign wave-3 lane FIX-M01
//! (finding
//! M-01): Mujina clamps every consumer's target share rate between
//! `MEASUREMENT_SHARE_RATE` (1 share/s) and `FLOOD_CAP_RATE` (10 shares/s),
//! recomputed from each thread's *measured* hashrate and decoupled from the
//! pool difficulty, while our engines hardcode one fixed ticket difficulty per
//! driver (e.g. `bm1366.rs` `ticket_mask(256)`) — wrong at both ends: ~90
//! candidate shares/s per path on a ~100 TH/s chain at difficulty 256 (the
//! offered-load flood class round-1 H-01 exposed), and starved telemetry on
//! low-hashrate engines.
//!
//! This module is the pure decision core that fixes the policy side. It composes
//! with the H-01 buffered nonce drain (`2bc388242`): the drain lifts the nonce
//! pipeline ceiling; this policy lowers the offered load toward the target
//! rate so the ceiling is margin instead of saturation.
//!
//! # Design (constants are Mujina-evidence-cited)
//!
//! - Target [`DEFAULT_TARGET_SHARES_PER_SEC`] = 5 candidate shares/s per
//!   consumer, with the target itself clamped into
//!   [`MEASUREMENT_FLOOR_SHARES_PER_SEC`]..=[`FLOOD_CAP_SHARES_PER_SEC`]
//!   (Mujina `compute_scheduler_target` clamp: 1..=10 shares/s).
//! - **Hysteresis**: the difficulty changes only when the measured rate leaves
//!   a ±[`ADAPT_BAND_FRACTION`] band around the target (default ±40%).
//! - **Smoothness**: one power-of-two step per evaluation (difficulty ×2 or
//!   ÷2), never a jump. A step from the band edge lands inside the band
//!   (rate 1.4·T halves to 0.7·T; rate 0.6·T doubles to 1.2·T), so a single
//!   adjustment can never itself demand the opposite adjustment — no
//!   per-window flapping. A direction reversal inside
//!   [`DIRECTION_REVERSAL_HOLDOUT_SECS`] of the last adjustment is refused
//!   (oscillating-input guard).
//! - **Bounds** (both power-of-two snapped, matching the ticket-mask
//!   register's log₂ shape):
//!   - *Flood floor*: never so low that the implied candidate rate would
//!     exceed [`FLOOD_CAP_SHARES_PER_SEC`] — `difficulty ≥ pow2ceil(H_est/10)`
//!     where `H_est = measured_rate × current_difficulty` (hashrate expressed
//!     in difficulty-1 units/s). Absolute lower bound
//!     [`MIN_TICKET_DIFFICULTY`] = 1, the widest share target the stratum
//!     layer will produce (`v1::difficulty` clamps every difficulty in
//!     (0, 1] to the difficulty-1 target — nothing wider is representable,
//!     i.e. 1 is the pool-visible minimum the stratum layer accepts).
//!   - *Starve ceiling*: never above the engine's fixed default difficulty
//!     (the status-quo guarantee: candidate/telemetry rate can never drop
//!     below today's fixed-mask behavior) — unless the caller explicitly
//!     arms `raise_above_engine_default` (bench opt-in for the flood-fix
//!     direction), in which case the ceiling is the measurement floor
//!     `pow2floor(H_est/1)` (rate never below 1/s), capped by
//!     [`MAX_TICKET_DIFFICULTY`] and by the caller-supplied pool share
//!     difficulty (a ticket difficulty above the pool's difficulty would
//!     lose pool-valid shares in between — never allowed).
//!
//! # Purity
//!
//! No I/O, no clocks, no environment reads, no register writes, no hardware
//! types. Time is injected as `f64` seconds from a monotonic clock owned by
//! the caller. The production half of this file must not name any of those
//! constructs (pinned by unit test, mirroring [`crate::ticket_mask`]'s purity
//! contract). Environment switches are parsed by pure `_from_env(value:
//! Option<&str>)` functions; the lab-build-only env reads live in
//! [`AdaptiveTicketSwitches::from_lab_env`] which delegates to
//! [`crate::lab_env`] (production builds never read the process environment).

use std::collections::VecDeque;

/// Mujina `MEASUREMENT_SHARE_RATE`: the lowest candidate share rate the
/// policy will ever target (below this, estimators starve).
pub const MEASUREMENT_FLOOR_SHARES_PER_SEC: f64 = 1.0;

/// Mujina `FLOOD_CAP_RATE`: the highest candidate share rate the policy will
/// ever target (above this, the nonce pipeline floods — H-01 class).
pub const FLOOD_CAP_SHARES_PER_SEC: f64 = 10.0;

/// Default target candidate share rate per consumer (midband of the
/// Mujina 1..=10 clamp).
pub const DEFAULT_TARGET_SHARES_PER_SEC: f64 = 5.0;

/// Hysteresis band around the target: adjust only when the measured rate
/// leaves `target × (1 ± band)` (±40%).
pub const ADAPT_BAND_FRACTION: f64 = 0.40;

/// Rolling measurement window (seconds). Mujina's per-thread hashrate
/// estimator uses a 5-minute window for hashrate; a shorter window suffices
/// here because the controlled quantity (candidate rate) is ~5 events/s, not
/// a slow hashrate estimate — 60 s ≈ 300 events at the default target.
pub const ROLLING_WINDOW_SECS: f64 = 60.0;

/// Minimum measured events before an evaluation may adjust (small counts are
/// noise, and Poisson jitter at low rates must not drive steps).
pub const MIN_WINDOW_EVENTS: u64 = 8;

/// Minimum seconds between two evaluations that may adjust.
pub const MIN_EVAL_INTERVAL_SECS: f64 = 8.0;

/// Minimum span (seconds) of observation before a rate is trusted.
pub const MIN_WINDOW_SPAN_SECS: f64 = 5.0;

/// A direction reversal is refused within this many seconds of the previous
/// adjustment (anti-flap for oscillating inputs).
pub const DIRECTION_REVERSAL_HOLDOUT_SECS: f64 = 30.0;

/// Absolute lower bound on ticket difficulty: difficulty 1 is the widest
/// share target `v1::difficulty_to_target` will produce (sub-1 clamps to 1),
/// i.e. the pool-visible minimum the stratum layer accepts.
pub const MIN_TICKET_DIFFICULTY: u32 = 1;

/// Absolute upper bound on ticket difficulty (encoding sanity; the ticket
/// mask is a 32-bit register but difficulty beyond 2^16 is far past the
/// measurement-floor bound on every real engine).
pub const MAX_TICKET_DIFFICULTY: u32 = 65_536;

/// Lab env: master switch for the adaptive ticket policy (default OFF).
pub const ADAPTIVE_TICKET_ENV: &str = "DCENT_ADAPTIVE_TICKET";

/// Lab env: target candidate shares/s (clamped into 1..=10 at parse).
pub const ADAPTIVE_TICKET_TARGET_ENV: &str = "DCENT_ADAPTIVE_TICKET_TARGET_SHARES_PER_SEC";

/// Lab env: initial ticket difficulty for bring-up (clamped into
/// 1..=engine default unless raise is armed; keeps wire mask and hashrate
/// bookkeeping consistent from the first nonce).
pub const ADAPTIVE_TICKET_INITIAL_DIFFICULTY_ENV: &str = "DCENT_ADAPTIVE_TICKET_INITIAL_DIFFICULTY";

/// Lab env: allow the policy to raise the difficulty above the engine's
/// fixed default (flood-fix direction; requires the pool-difficulty bound).
pub const ADAPTIVE_TICKET_RAISE_ENV: &str = "DCENT_ADAPTIVE_TICKET_RAISE";

/// Parse the master switch (legacy lab-env opt-in parser). Any of `1`, `true`,
/// `on`, `yes` (ASCII case-insensitive) enables; everything else — including
/// unset — is OFF.
pub fn adaptive_ticket_enabled_from_env(value: Option<&str>) -> bool {
    matches!(
        value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "on" | "yes")
    )
}

/// Default-ON production switch parser (WS-W3-2 / M-01 graduation): enabled by
/// default unless explicitly opted out via `0`, `false`, `off`, or `no`.
pub fn adaptive_ticket_enabled_default_on(value: Option<&str>) -> bool {
    !matches!(
        value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "off" | "no")
    )
}

/// Parse the target rate, clamped into the Mujina 1..=10 band. Unparseable or
/// unset values fall back to [`DEFAULT_TARGET_SHARES_PER_SEC`].
pub fn adaptive_ticket_target_from_env(value: Option<&str>) -> f64 {
    let parsed = value
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|rate| rate.is_finite() && *rate > 0.0);
    clamp_target_shares_per_sec(parsed.unwrap_or(DEFAULT_TARGET_SHARES_PER_SEC))
}

/// Clamp a target rate into `[MEASUREMENT_FLOOR_SHARES_PER_SEC,
/// FLOOD_CAP_SHARES_PER_SEC]` (Mujina `compute_scheduler_target`).
pub fn clamp_target_shares_per_sec(target: f64) -> f64 {
    if !target.is_finite() || target <= 0.0 {
        return DEFAULT_TARGET_SHARES_PER_SEC;
    }
    target.clamp(MEASUREMENT_FLOOR_SHARES_PER_SEC, FLOOD_CAP_SHARES_PER_SEC)
}

/// Parse the operator-pinned initial difficulty (clamped into
/// `MIN_TICKET_DIFFICULTY..=MAX_TICKET_DIFFICULTY`). Unparseable or unset is
/// `None` (use the engine default).
pub fn adaptive_ticket_initial_difficulty_from_env(value: Option<&str>) -> Option<u32> {
    let parsed = value
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .filter(|difficulty| *difficulty > 0)?;
    Some(parsed.clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY))
}

/// Parse the raise switch (same truthy set as the master switch).
pub fn adaptive_ticket_raise_enabled_from_env(value: Option<&str>) -> bool {
    adaptive_ticket_enabled_from_env(value)
}

/// Pure config/env-input bundle resolved by callers (no direct env reads here).
///
/// WS-W3-2 (M-01 graduation): [`Default`] and [`Self::from_lab_env`] now ship
/// **default-ON** with hysteresis + 30s reversal holdout + strict pool-difficulty
/// upper bound, using explicit config/env opt-out (`DCENT_ADAPTIVE_TICKET=0` or
/// [`Self::from_config_opt_out`]) rather than lab-env opt-in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveTicketSwitches {
    /// Master switch (default ON in production; opt out via config or `0`/`false`).
    pub enabled: bool,
    /// Target candidate shares/s (already clamped into 1..=10).
    pub target_shares_per_sec: f64,
    /// Operator-pinned initial difficulty, if any.
    pub initial_difficulty: Option<u32>,
    /// Allow raising above the engine default difficulty (bounded by pool share difficulty).
    pub raise_above_engine_default: bool,
}

impl Default for AdaptiveTicketSwitches {
    fn default() -> Self {
        Self {
            enabled: true,
            target_shares_per_sec: DEFAULT_TARGET_SHARES_PER_SEC,
            initial_difficulty: None,
            raise_above_engine_default: true,
        }
    }
}

impl AdaptiveTicketSwitches {
    /// Resolve all switches from already-read legacy opt-in env values (pure).
    pub fn from_values(
        enabled: Option<&str>,
        target: Option<&str>,
        initial_difficulty: Option<&str>,
        raise: Option<&str>,
    ) -> Self {
        Self {
            enabled: adaptive_ticket_enabled_from_env(enabled),
            target_shares_per_sec: adaptive_ticket_target_from_env(target),
            initial_difficulty: adaptive_ticket_initial_difficulty_from_env(initial_difficulty),
            raise_above_engine_default: adaptive_ticket_raise_enabled_from_env(raise),
        }
    }

    /// Resolve production default-ON switches with explicit config opt-out.
    pub fn from_config_opt_out(
        opt_out_disabled: bool,
        target_shares_per_sec: Option<f64>,
        initial_difficulty: Option<u32>,
        raise_above_engine_default: bool,
    ) -> Self {
        Self {
            enabled: !opt_out_disabled,
            target_shares_per_sec: target_shares_per_sec
                .map(clamp_target_shares_per_sec)
                .unwrap_or(DEFAULT_TARGET_SHARES_PER_SEC),
            initial_difficulty: initial_difficulty
                .filter(|d| *d > 0)
                .map(|d| d.clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY)),
            raise_above_engine_default,
        }
    }

    /// Production default-ON resolution with optional lab-env opt-out via
    /// [`crate::lab_env`] (in production builds where lab-env reads nothing,
    /// returns the default-ON pool-bounded adaptive ticket configuration).
    pub fn from_lab_env() -> Self {
        let enabled_raw = crate::lab_env::var(ADAPTIVE_TICKET_ENV).ok();
        let target_raw = crate::lab_env::var(ADAPTIVE_TICKET_TARGET_ENV).ok();
        let initial_raw = crate::lab_env::var(ADAPTIVE_TICKET_INITIAL_DIFFICULTY_ENV).ok();
        let raise_raw = crate::lab_env::var(ADAPTIVE_TICKET_RAISE_ENV).ok();
        Self {
            enabled: adaptive_ticket_enabled_default_on(enabled_raw.as_deref()),
            target_shares_per_sec: adaptive_ticket_target_from_env(target_raw.as_deref()),
            initial_difficulty: adaptive_ticket_initial_difficulty_from_env(initial_raw.as_deref()),
            raise_above_engine_default: adaptive_ticket_enabled_default_on(raise_raw.as_deref()),
        }
    }

    /// Disabled opt-out (byte-identical static-difficulty engine behavior).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            target_shares_per_sec: DEFAULT_TARGET_SHARES_PER_SEC,
            initial_difficulty: None,
            raise_above_engine_default: false,
        }
    }
}

/// Resolve the initial (bring-up) ticket difficulty for one engine.
///
/// Disabled ⇒ exactly the engine default (wire behavior byte-identical to the
/// pre-policy hardcode). Enabled with no pin ⇒ the engine default (adaptation
/// happens at runtime from measurement). Enabled with a pin ⇒ the pin clamped
/// into `[MIN_TICKET_DIFFICULTY, engine default]` — or up to
/// [`MAX_TICKET_DIFFICULTY`] when raise is armed (a pinned raise start keeps
/// a flooding engine out of the flood band from the first nonce).
pub fn resolve_initial_ticket_difficulty(
    switches: &AdaptiveTicketSwitches,
    engine_default_difficulty: u32,
) -> u32 {
    let default = engine_default_difficulty.clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY);
    if !switches.enabled {
        return default;
    }
    let ceiling = if switches.raise_above_engine_default {
        MAX_TICKET_DIFFICULTY
    } else {
        default
    };
    switches
        .initial_difficulty
        .map(|pinned| pinned.clamp(MIN_TICKET_DIFFICULTY, ceiling))
        .unwrap_or(default)
}

/// Smallest power of two ≥ `n` (saturating at `u32::MAX`-class values);
/// `n == 0` yields 1.
pub fn smallest_pow2_ge(n: u32) -> u32 {
    if n <= 1 {
        return 1;
    }
    1u32.checked_shl(32 - (n - 1).leading_zeros())
        .unwrap_or(u32::MAX)
}

/// Smallest power-of-two difficulty whose implied rate at hashrate `h`
/// (difficulty-1 units/s) stays ≤ `rate_cap`: `pow2ceil(h / rate_cap)`.
fn flood_floor_difficulty(implied_hashrate: f64, rate_cap: f64) -> u32 {
    if !implied_hashrate.is_finite() || implied_hashrate <= 0.0 || rate_cap <= 0.0 {
        return MIN_TICKET_DIFFICULTY;
    }
    let bound = implied_hashrate / rate_cap;
    if bound >= f64::from(u32::MAX) {
        return u32::MAX;
    }
    smallest_pow2_ge(bound as u64 as u32)
}

/// Largest power-of-two difficulty whose implied rate stays ≥ `rate_floor`:
/// `pow2floor(h / rate_floor)` (0 hashes ⇒ the minimum difficulty).
fn measurement_ceiling_difficulty(implied_hashrate: f64, rate_floor: f64) -> u32 {
    if !implied_hashrate.is_finite() || implied_hashrate <= 0.0 || rate_floor <= 0.0 {
        return MIN_TICKET_DIFFICULTY;
    }
    let bound = implied_hashrate / rate_floor;
    if bound >= f64::from(MAX_TICKET_DIFFICULTY) {
        return MAX_TICKET_DIFFICULTY;
    }
    crate::ticket_mask::largest_power_of_two_le(bound as u64 as u32)
        .clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY)
}

/// Largest power-of-two difficulty that never exceeds the pool's share
/// difficulty (a ticket difficulty above the pool difficulty would lose
/// pool-valid shares in between — never allowed when raising).
fn pool_bound_difficulty(pool_share_difficulty: f64) -> u32 {
    if !pool_share_difficulty.is_finite() || pool_share_difficulty < 1.0 {
        return MIN_TICKET_DIFFICULTY;
    }
    if pool_share_difficulty >= f64::from(MAX_TICKET_DIFFICULTY) {
        return MAX_TICKET_DIFFICULTY;
    }
    crate::ticket_mask::largest_power_of_two_le(pool_share_difficulty as u64 as u32)
        .clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY)
}

/// Why an evaluation held (telemetry/test surface).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketHoldReason {
    /// Observation window too short or too sparse.
    InsufficientWindow,
    /// Previous evaluation is within [`MIN_EVAL_INTERVAL_SECS`].
    EvalInterval,
    /// Measured rate is inside the ±band around the target.
    InsideBand,
    /// Measured rate left the band but the step would reverse the previous
    /// adjustment's direction inside the reversal holdout.
    ReversalHoldout,
    /// The correcting step is blocked by the active bounds (flood floor,
    /// engine default, pool bound, or measurement ceiling).
    ClampedAtBound,
    /// Bounds inverted (e.g. flood floor above the raise ceiling): the safe
    /// answer is to hold — the engine default wins over the flood bound.
    BoundsInverted,
}

/// One policy evaluation result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TicketAdjustment {
    /// Keep the current difficulty.
    Hold {
        difficulty: u32,
        measured_shares_per_sec: Option<f64>,
        reason: TicketHoldReason,
    },
    /// Step the difficulty (one power of two, bounds-clamped).
    Adjust {
        from_difficulty: u32,
        to_difficulty: u32,
        measured_shares_per_sec: f64,
    },
}

impl TicketAdjustment {
    /// The difficulty the caller should be on after this result.
    pub fn difficulty(&self) -> u32 {
        match self {
            Self::Hold { difficulty, .. } => *difficulty,
            Self::Adjust { to_difficulty, .. } => *to_difficulty,
        }
    }
}

/// Pure adaptive ticket-difficulty controller for one consumer
/// (chain/dispatcher). Owns a rolling event window over injected time.
///
/// Construct with [`Self::new`] (engine default difficulty) or
/// [`Self::from_switches`]; feed candidate-share events with
/// [`Self::record_events`]; decide with [`Self::evaluate`].
#[derive(Debug, Clone)]
pub struct AdaptiveTicketPolicy {
    target_shares_per_sec: f64,
    band: f64,
    engine_default_difficulty: u32,
    raise_above_engine_default: bool,
    current_difficulty: u32,
    window_secs: f64,
    min_window_events: u64,
    window: VecDeque<(f64, u64)>,
    window_events: u64,
    last_eval_at: Option<f64>,
    last_adjust_at: Option<f64>,
    last_direction: Option<i8>,
}

impl AdaptiveTicketPolicy {
    /// New policy at the engine default difficulty, targeting
    /// [`DEFAULT_TARGET_SHARES_PER_SEC`] with default constants.
    pub fn new(engine_default_difficulty: u32) -> Self {
        Self::with_config(
            DEFAULT_TARGET_SHARES_PER_SEC,
            engine_default_difficulty,
            false,
        )
    }

    /// New policy with an explicit target (clamped into 1..=10) and an
    /// explicit raise arm.
    pub fn with_config(
        target_shares_per_sec: f64,
        engine_default_difficulty: u32,
        raise_above_engine_default: bool,
    ) -> Self {
        Self {
            target_shares_per_sec: clamp_target_shares_per_sec(target_shares_per_sec),
            band: ADAPT_BAND_FRACTION,
            engine_default_difficulty: engine_default_difficulty
                .clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY),
            raise_above_engine_default,
            current_difficulty: engine_default_difficulty
                .clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY),
            window_secs: ROLLING_WINDOW_SECS,
            min_window_events: MIN_WINDOW_EVENTS,
            window: VecDeque::new(),
            window_events: 0,
            last_eval_at: None,
            last_adjust_at: None,
            last_direction: None,
        }
    }

    /// New policy from resolved env switches. Disabled switches yield a
    /// policy that still measures but callers gate on `switches.enabled`
    /// anyway; an operator-pinned initial difficulty is applied when enabled.
    pub fn from_switches(
        switches: &AdaptiveTicketSwitches,
        engine_default_difficulty: u32,
    ) -> Self {
        let mut policy = Self::with_config(
            switches.target_shares_per_sec,
            engine_default_difficulty,
            switches.raise_above_engine_default,
        );
        policy.set_difficulty(resolve_initial_ticket_difficulty(
            switches,
            engine_default_difficulty,
        ));
        policy
    }

    /// Current ticket difficulty.
    pub fn current_difficulty(&self) -> u32 {
        self.current_difficulty
    }

    /// Engine default difficulty (the raise-off ceiling).
    pub fn engine_default_difficulty(&self) -> u32 {
        self.engine_default_difficulty
    }

    /// Target rate in shares/s.
    pub fn target_shares_per_sec(&self) -> f64 {
        self.target_shares_per_sec
    }

    /// Force the difficulty (caller-owned re-pin, e.g. an operator initial or
    /// a failed-write rollback). Clamped into
    /// `[MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY]`.
    pub fn set_difficulty(&mut self, difficulty: u32) {
        self.current_difficulty = difficulty.clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY);
    }

    /// Record `count` candidate-share events observed over the measurement
    /// interval **starting at** `now_secs`. Call this once the interval has
    /// elapsed, stamping the batch at its start: the rate estimator divides
    /// the window's events by the span from the oldest interval start to
    /// `now`, which is exact only when stamps are interval starts (stamping
    /// at interval ends double-counts the newest batch's coverage).
    pub fn record_events(&mut self, now_secs: f64, count: u64) {
        if count == 0 || !now_secs.is_finite() {
            return;
        }
        self.window.push_back((now_secs, count));
        self.window_events = self.window_events.saturating_add(count);
        self.prune(now_secs);
    }

    fn prune(&mut self, now_secs: f64) {
        let cutoff = now_secs - self.window_secs;
        while let Some((at, count)) = self.window.front().copied() {
            if at < cutoff {
                self.window.pop_front();
                self.window_events = self.window_events.saturating_sub(count);
            } else {
                break;
            }
        }
    }

    /// Measured candidate rate over the rolling window (`None` when the
    /// observation is too short or too sparse to trust).
    pub fn measured_shares_per_sec(&self, now_secs: f64) -> Option<f64> {
        let oldest = self.window.front().map(|(at, _)| *at)?;
        if self.window_events < self.min_window_events {
            return None;
        }
        let span = (now_secs - oldest).max(0.0);
        if span < MIN_WINDOW_SPAN_SECS {
            return None;
        }
        let effective_span = span.min(self.window_secs);
        Some(self.window_events as f64 / effective_span)
    }

    /// Implied hashrate in difficulty-1 units/s from the current measurement
    /// (`rate × current difficulty`); `None` when the window is
    /// untrusted.
    pub fn implied_hashrate_diff_units(&self, now_secs: f64) -> Option<f64> {
        Some(self.measured_shares_per_sec(now_secs)? * f64::from(self.current_difficulty))
    }

    /// Effective bounds at this instant (power-of-two difficulties).
    ///
    /// Flood floor from the implied hashrate; ceiling is the engine default,
    /// or — when raise is armed — the most conservative of the measurement
    /// ceiling, [`MAX_TICKET_DIFFICULTY`], and the pool-difficulty bound.
    pub fn effective_bounds(
        &self,
        now_secs: f64,
        pool_share_difficulty: Option<f64>,
    ) -> (u32, u32) {
        let floor = match self.implied_hashrate_diff_units(now_secs) {
            Some(h) => flood_floor_difficulty(h, FLOOD_CAP_SHARES_PER_SEC)
                .clamp(MIN_TICKET_DIFFICULTY, MAX_TICKET_DIFFICULTY),
            None => MIN_TICKET_DIFFICULTY,
        };
        let ceiling = if self.raise_above_engine_default {
            let mut bound = MAX_TICKET_DIFFICULTY;
            if let Some(h) = self.implied_hashrate_diff_units(now_secs) {
                bound = bound.min(measurement_ceiling_difficulty(
                    h,
                    MEASUREMENT_FLOOR_SHARES_PER_SEC,
                ));
            }
            if let Some(pool) = pool_share_difficulty {
                bound = bound.min(pool_bound_difficulty(pool));
            }
            bound.max(MIN_TICKET_DIFFICULTY)
        } else {
            self.engine_default_difficulty
        };
        (floor, ceiling)
    }

    /// Evaluate the policy at `now_secs`.
    ///
    /// `pool_share_difficulty` is the pool's current share difficulty when
    /// known (bounds the raise path so pool-valid shares are never lost).
    /// The internal difficulty advances only on [`TicketAdjustment::Adjust`];
    /// a caller whose hardware write fails must call [`Self::set_difficulty`]
    /// with the pre-write difficulty to keep bookkeeping equal to the wire.
    pub fn evaluate(
        &mut self,
        now_secs: f64,
        pool_share_difficulty: Option<f64>,
    ) -> TicketAdjustment {
        self.prune(now_secs);
        // Interval gate first: it applies to every evaluation, measured or
        // not, so a caller polling faster than MIN_EVAL_INTERVAL_SECS can
        // never adjust more often than the policy's smoothness budget.
        if let Some(last) = self.last_eval_at {
            if now_secs - last < MIN_EVAL_INTERVAL_SECS {
                return TicketAdjustment::Hold {
                    difficulty: self.current_difficulty,
                    measured_shares_per_sec: self.measured_shares_per_sec(now_secs),
                    reason: TicketHoldReason::EvalInterval,
                };
            }
        }
        self.last_eval_at = Some(now_secs);
        let rate = match self.measured_shares_per_sec(now_secs) {
            Some(rate) => rate,
            None => {
                return TicketAdjustment::Hold {
                    difficulty: self.current_difficulty,
                    measured_shares_per_sec: None,
                    reason: TicketHoldReason::InsufficientWindow,
                }
            }
        };

        let upper = self.target_shares_per_sec * (1.0 + self.band);
        let lower = self.target_shares_per_sec * (1.0 - self.band);
        // Direction: +1 = raise difficulty (too fast), -1 = lower (too slow).
        let direction = if rate > upper {
            1
        } else if rate < lower {
            -1
        } else {
            return TicketAdjustment::Hold {
                difficulty: self.current_difficulty,
                measured_shares_per_sec: Some(rate),
                reason: TicketHoldReason::InsideBand,
            };
        };

        if let (Some(last_dir), Some(last_at)) = (self.last_direction, self.last_adjust_at) {
            if last_dir != direction && now_secs - last_at < DIRECTION_REVERSAL_HOLDOUT_SECS {
                return TicketAdjustment::Hold {
                    difficulty: self.current_difficulty,
                    measured_shares_per_sec: Some(rate),
                    reason: TicketHoldReason::ReversalHoldout,
                };
            }
        }

        let (floor, ceiling) = self.effective_bounds(now_secs, pool_share_difficulty);
        if floor > ceiling {
            // Severe flood above the reachable ceiling (raise disarmed on a
            // hot engine, or a pool bound below the flood floor). The
            // least-bad difficulty is the ceiling (the highest allowed — the
            // fewest candidates): step toward it when the engine currently
            // sits below it, otherwise hold. The engine default is the
            // status-quo-safe answer; never step below the floor.
            if direction > 0 && self.current_difficulty < ceiling {
                let from = self.current_difficulty;
                let to = from
                    .checked_mul(2)
                    .unwrap_or(MAX_TICKET_DIFFICULTY)
                    .min(ceiling);
                self.current_difficulty = to;
                self.last_adjust_at = Some(now_secs);
                self.last_direction = Some(direction);
                self.window.clear();
                self.window_events = 0;
                return TicketAdjustment::Adjust {
                    from_difficulty: from,
                    to_difficulty: to,
                    measured_shares_per_sec: rate,
                };
            }
            return TicketAdjustment::Hold {
                difficulty: self.current_difficulty,
                measured_shares_per_sec: Some(rate),
                reason: TicketHoldReason::BoundsInverted,
            };
        }

        let from_difficulty = self.current_difficulty;
        let target_difficulty = if direction > 0 {
            self.current_difficulty
                .checked_mul(2)
                .unwrap_or(MAX_TICKET_DIFFICULTY)
                .min(ceiling)
        } else {
            (self.current_difficulty / 2).max(floor)
        };
        if target_difficulty == self.current_difficulty {
            return TicketAdjustment::Hold {
                difficulty: self.current_difficulty,
                measured_shares_per_sec: Some(rate),
                reason: TicketHoldReason::ClampedAtBound,
            };
        }
        self.current_difficulty = target_difficulty;
        self.last_adjust_at = Some(now_secs);
        self.last_direction = Some(direction);
        // Controller reset: every event in the window was measured at the OLD
        // difficulty; rates across mixed difficulties are meaningless and
        // would overshoot (each step changes the rate ×2). Restart the
        // measurement at the new difficulty.
        self.window.clear();
        self.window_events = 0;
        TicketAdjustment::Adjust {
            from_difficulty,
            to_difficulty: target_difficulty,
            measured_shares_per_sec: rate,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: f64 = 10.0;

    /// Deterministic synthetic consumer: at difficulty `d`, a consumer with
    /// `hashrate_diff_units` (difficulty-1 units/s) produces
    /// `h × interval / d` events per interval.
    struct SyntheticConsumer {
        hashrate_diff_units: f64,
    }

    impl SyntheticConsumer {
        fn interval_events(&self, difficulty: u32) -> u64 {
            (self.hashrate_diff_units * INTERVAL / f64::from(difficulty)).round() as u64
        }

        /// Record one interval starting at `now` (interval-start stamping,
        /// the caller contract of [`AdaptiveTicketPolicy::record_events`]).
        fn record(&self, policy: &mut AdaptiveTicketPolicy, now: f64) {
            policy.record_events(now, self.interval_events(policy.current_difficulty()));
        }

        /// Record the interval starting at `now`, then evaluate at its end.
        fn step(
            &self,
            policy: &mut AdaptiveTicketPolicy,
            now: &mut f64,
            pool: Option<f64>,
        ) -> TicketAdjustment {
            self.record(policy, *now);
            *now += INTERVAL;
            policy.evaluate(*now, pool)
        }
    }

    fn switches(enabled: bool) -> AdaptiveTicketSwitches {
        AdaptiveTicketSwitches {
            enabled,
            target_shares_per_sec: DEFAULT_TARGET_SHARES_PER_SEC,
            initial_difficulty: None,
            raise_above_engine_default: false,
        }
    }

    #[test]
    fn target_is_clamped_into_mujina_band() {
        assert_eq!(
            clamp_target_shares_per_sec(0.5),
            MEASUREMENT_FLOOR_SHARES_PER_SEC
        );
        assert_eq!(clamp_target_shares_per_sec(50.0), FLOOD_CAP_SHARES_PER_SEC);
        assert_eq!(clamp_target_shares_per_sec(5.0), 5.0);
        assert_eq!(
            clamp_target_shares_per_sec(-1.0),
            DEFAULT_TARGET_SHARES_PER_SEC
        );
        assert_eq!(
            clamp_target_shares_per_sec(f64::NAN),
            DEFAULT_TARGET_SHARES_PER_SEC
        );
        assert_eq!(
            adaptive_ticket_target_from_env(Some("0.2")),
            MEASUREMENT_FLOOR_SHARES_PER_SEC
        );
        assert_eq!(
            adaptive_ticket_target_from_env(Some("junk")),
            DEFAULT_TARGET_SHARES_PER_SEC
        );
        assert_eq!(
            adaptive_ticket_target_from_env(None),
            DEFAULT_TARGET_SHARES_PER_SEC
        );
    }

    #[test]
    fn env_switches_parse_truthy_and_default_off() {
        assert!(!adaptive_ticket_enabled_from_env(None));
        assert!(!adaptive_ticket_enabled_from_env(Some("")));
        assert!(!adaptive_ticket_enabled_from_env(Some("0")));
        assert!(!adaptive_ticket_enabled_from_env(Some("false")));
        assert!(adaptive_ticket_enabled_from_env(Some("1")));
        assert!(adaptive_ticket_enabled_from_env(Some("TRUE")));
        assert!(adaptive_ticket_enabled_from_env(Some(" on ")));
        assert!(adaptive_ticket_raise_enabled_from_env(Some("yes")));
        assert_eq!(
            adaptive_ticket_initial_difficulty_from_env(Some("512")),
            Some(512)
        );
        assert_eq!(adaptive_ticket_initial_difficulty_from_env(Some("0")), None);
        assert_eq!(adaptive_ticket_initial_difficulty_from_env(Some("x")), None);
        assert_eq!(
            adaptive_ticket_initial_difficulty_from_env(Some("999999999")),
            Some(MAX_TICKET_DIFFICULTY)
        );
        let resolved = AdaptiveTicketSwitches::from_values(Some("1"), Some("3"), Some("64"), None);
        assert!(resolved.enabled);
        assert_eq!(resolved.target_shares_per_sec, 3.0);
        assert_eq!(resolved.initial_difficulty, Some(64));
        assert!(!resolved.raise_above_engine_default);
        assert!(!AdaptiveTicketSwitches::disabled().enabled);
    }

    #[test]
    fn initial_difficulty_resolution_is_default_when_disabled() {
        // Disabled: byte-identical to the pre-policy hardcode.
        assert_eq!(
            resolve_initial_ticket_difficulty(&switches(false), 256),
            256
        );
        let mut on = switches(true);
        on.initial_difficulty = Some(64);
        assert_eq!(resolve_initial_ticket_difficulty(&on, 256), 64);
        // Raise off: a pinned difficulty above the engine default is clamped
        // to the engine default (starve-safe).
        on.initial_difficulty = Some(1024);
        assert_eq!(resolve_initial_ticket_difficulty(&on, 256), 256);
        // Raise on: the pin may exceed the default up to MAX.
        on.raise_above_engine_default = true;
        assert_eq!(resolve_initial_ticket_difficulty(&on, 256), 1024);
        // Enabled without a pin: engine default.
        on.initial_difficulty = None;
        assert_eq!(resolve_initial_ticket_difficulty(&on, 256), 256);
    }

    #[test]
    fn pow2_helpers_edge_cases() {
        assert_eq!(smallest_pow2_ge(0), 1);
        assert_eq!(smallest_pow2_ge(1), 1);
        assert_eq!(smallest_pow2_ge(2), 2);
        assert_eq!(smallest_pow2_ge(3), 4);
        assert_eq!(smallest_pow2_ge(489), 512);
        assert_eq!(smallest_pow2_ge(1 << 30), 1 << 30);
        assert_eq!(smallest_pow2_ge(u32::MAX), u32::MAX);
    }

    #[test]
    fn insufficient_window_holds() {
        let mut policy = AdaptiveTicketPolicy::new(256);
        // No events at all.
        assert_eq!(
            policy.evaluate(100.0, None),
            TicketAdjustment::Hold {
                difficulty: 256,
                measured_shares_per_sec: None,
                reason: TicketHoldReason::InsufficientWindow,
            }
        );
        // Too few events.
        policy.record_events(0.0, 3);
        assert_eq!(
            policy.evaluate(200.0, None),
            TicketAdjustment::Hold {
                difficulty: 256,
                measured_shares_per_sec: None,
                reason: TicketHoldReason::InsufficientWindow,
            }
        );
        // Enough events but the span is too short.
        let mut short = AdaptiveTicketPolicy::new(256);
        short.record_events(100.0, 50);
        assert_eq!(
            short.evaluate(101.0, None),
            TicketAdjustment::Hold {
                difficulty: 256,
                measured_shares_per_sec: None,
                reason: TicketHoldReason::InsufficientWindow,
            }
        );
    }

    #[test]
    fn eval_interval_gates_second_immediate_evaluation() {
        let mut policy = AdaptiveTicketPolicy::new(1024);
        // 1/s at difficulty 1024 (10 events per 10 s interval): the first
        // trusted evaluation adjusts down.
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 1024.0,
        };
        let mut now = 0.0f64;
        assert!(matches!(
            consumer.step(&mut policy, &mut now, None),
            TicketAdjustment::Adjust { .. }
        ));
        // An immediate re-evaluation is held by the interval gate (not by
        // the band).
        policy.record_events(now, 1);
        assert!(matches!(
            policy.evaluate(now + 1.0, None),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::EvalInterval,
                ..
            }
        ));
    }

    #[test]
    fn inside_band_holds_at_both_edges() {
        for rate in [
            5.0,
            5.0 * (1.0 + ADAPT_BAND_FRACTION),
            5.0 * (1.0 - ADAPT_BAND_FRACTION),
        ] {
            let mut policy = AdaptiveTicketPolicy::new(256);
            // One 60 s interval producing exactly `rate` events/s.
            policy.record_events(0.0, (rate * 60.0f64).round() as u64);
            let decision = policy.evaluate(60.0, None);
            assert!(
                matches!(
                    decision,
                    TicketAdjustment::Hold {
                        reason: TicketHoldReason::InsideBand,
                        ..
                    }
                ),
                "rate {rate} must hold inside the band (got {decision:?})"
            );
        }
    }

    #[test]
    fn converges_to_target_band_from_both_sides() {
        // High-rate engine: H = 4890 diff-units/s (~21 TH/s; candidate rate
        // 19.1/s at difficulty 256 — the H-01/S19k numbers). Raise armed,
        // pool at 8192: converges to a difficulty whose implied rate is
        // inside [3, 7] shares/s (target 5, band ±40%), in pow2 steps,
        // never above the pool bound.
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 4890.0,
        };
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        let mut now = 0.0f64;
        for _ in 0..24 {
            let _ = consumer.step(&mut policy, &mut now, Some(8192.0));
        }
        let final_rate = consumer.hashrate_diff_units / f64::from(policy.current_difficulty());
        assert!(
            (3.0..=7.0).contains(&final_rate),
            "high-rate engine must converge into the target band, got difficulty {} (rate {final_rate})",
            policy.current_difficulty()
        );
        assert!(policy.current_difficulty().is_power_of_two());
        assert!(policy.current_difficulty() <= 4096);

        // Low-rate engine: H = 300 diff-units/s (~1.3 TH/s): at the fixed 256
        // mask it starves at 1.17 candidates/s; the policy lowers difficulty
        // until the rate rises into the band (flood floor 32 respected).
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 300.0,
        };
        let mut policy = AdaptiveTicketPolicy::new(256);
        let mut now = 0.0f64;
        for _ in 0..24 {
            let _ = consumer.step(&mut policy, &mut now, None);
        }
        let final_rate = consumer.hashrate_diff_units / f64::from(policy.current_difficulty());
        assert!(
            (3.0..=7.0).contains(&final_rate),
            "low-rate engine must converge into the target band, got difficulty {} (rate {final_rate})",
            policy.current_difficulty()
        );
        // Flood floor respected: implied rate never above the 10/s cap.
        assert!(final_rate <= FLOOD_CAP_SHARES_PER_SEC);
    }

    #[test]
    fn raise_off_pins_at_engine_default_under_flood() {
        // The status-quo guarantee: with raise disarmed the difficulty never
        // exceeds the engine default even when the measured rate floods
        // (19.1/s at 256; flood floor 512 > ceiling 256 → inversion; the
        // engine default is the least-bad difficulty and the policy holds).
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 4890.0,
        };
        let mut policy = AdaptiveTicketPolicy::new(256);
        let mut now = 0.0f64;
        for _ in 0..12 {
            let decision = consumer.step(&mut policy, &mut now, None);
            assert_eq!(decision.difficulty(), 256);
        }
    }

    #[test]
    fn raise_off_inversion_steps_toward_engine_default_not_below() {
        // Severe flood while sitting BELOW the engine default (e.g. a prior
        // lower step, then a frequency jump): the least-bad difficulty is the
        // ceiling, so the policy steps up toward it — it must not sit below
        // the default while flooding.
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 30_000.0,
        };
        let mut policy = AdaptiveTicketPolicy::new(1024);
        // Start at 256 (below default), flooding at 117/s.
        policy.set_difficulty(256);
        let mut now = 0.0f64;
        let mut saw_adjust = false;
        for _ in 0..8 {
            if let TicketAdjustment::Adjust { to_difficulty, .. } =
                consumer.step(&mut policy, &mut now, None)
            {
                saw_adjust = true;
                assert!(to_difficulty.is_power_of_two());
                assert!(to_difficulty <= 1024);
            }
        }
        assert!(saw_adjust, "inversion must step up toward the default");
        assert_eq!(policy.current_difficulty(), 1024);
    }

    #[test]
    fn raise_never_exceeds_pool_bound_or_measurement_floor() {
        // Pool difficulty 300 → pool bound pow2floor(300) = 256: the policy
        // cannot raise past 256 even though the measurement bound allows 4096
        // (the flood floor 512 inverts the bounds → hold at the default).
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 4890.0,
        };
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        let mut now = 0.0f64;
        for _ in 0..12 {
            let _ = consumer.step(&mut policy, &mut now, Some(300.0));
            assert!(policy.current_difficulty() <= 256);
        }
        // A reachable pool bound (8192) caps raises at min(measurement, pool).
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        let mut now = 0.0f64;
        for _ in 0..24 {
            let _ = consumer.step(&mut policy, &mut now, Some(8192.0));
            assert!(policy.current_difficulty() <= 8192);
        }
        // Tiny pool difficulty (1) inverts the bounds below the current
        // difficulty: hold, never lose shares.
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        policy.record_events(0.0, (19.1f64 * 60.0).round() as u64);
        assert!(matches!(
            policy.evaluate(60.0, Some(1.0)),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::BoundsInverted,
                ..
            }
        ));
    }

    #[test]
    fn flood_floor_blocks_excessive_lowering() {
        // H = 4890: flood floor = pow2ceil(4890/10) = 512. Starting from a
        // starving difficulty 4096 (rate 1.19/s) the policy steps down toward
        // the band but can never pass the flood floor.
        let consumer = SyntheticConsumer {
            hashrate_diff_units: 4890.0,
        };
        let mut policy = AdaptiveTicketPolicy::new(4096);
        let mut now = 0.0f64;
        for _ in 0..24 {
            let _ = consumer.step(&mut policy, &mut now, None);
            assert!(policy.current_difficulty() >= 512);
        }
        // It actually moved (not pinned at 4096 by a bounds bug).
        assert!(policy.current_difficulty() < 4096);
        // Direct bound computation checks.
        assert_eq!(flood_floor_difficulty(4890.0, 10.0), 512);
        assert_eq!(flood_floor_difficulty(300.0, 10.0), 32);
        assert_eq!(flood_floor_difficulty(0.0, 10.0), MIN_TICKET_DIFFICULTY);
        assert_eq!(measurement_ceiling_difficulty(4890.0, 1.0), 4096);
        assert_eq!(measurement_ceiling_difficulty(300.0, 1.0), 256);
        assert_eq!(measurement_ceiling_difficulty(9.9, 1.0), 8);
        assert_eq!(pool_bound_difficulty(8192.0), 8192);
        assert_eq!(pool_bound_difficulty(300.0), 256);
        assert_eq!(pool_bound_difficulty(0.5), MIN_TICKET_DIFFICULTY);
    }

    #[test]
    fn no_flapping_under_oscillating_input() {
        // Phase A: starving rate at difficulty 1024 adjusts DOWN once (the
        // controller reset then empties the window). Phase B: an immediate
        // opposite-extreme (flooding) rate must NOT adjust back inside the
        // DIRECTION_REVERSAL_HOLDOUT_SECS window — every evaluation until the
        // holdout expires is a hold, not an adjust. Phase C: past the holdout
        // the reversal is allowed. This is the precise no-flap property:
        // reversals inside the holdout are impossible.
        let mut policy = AdaptiveTicketPolicy::new(1024);
        // Phase A: 0.5/s → adjust 1024 → 512.
        policy.record_events(0.0, 5);
        assert!(matches!(
            policy.evaluate(10.0, None),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::InsufficientWindow,
                ..
            }
        ));
        policy.record_events(10.0, 5);
        match policy.evaluate(20.0, None) {
            TicketAdjustment::Adjust {
                from_difficulty,
                to_difficulty,
                ..
            } => {
                assert_eq!((from_difficulty, to_difficulty), (1024, 512));
            }
            other => panic!("phase A must adjust down, got {other:?}"),
        }
        // Phase B: flooding rate (20/s) for the next 20 s (< 30 s holdout):
        // every evaluation holds; the difficulty never returns upward.
        policy.record_events(20.0, 200);
        assert!(matches!(
            policy.evaluate(30.0, None),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::ReversalHoldout,
                ..
            }
        ));
        assert_eq!(policy.current_difficulty(), 512);
        policy.record_events(30.0, 200);
        assert!(matches!(
            policy.evaluate(40.0, None),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::ReversalHoldout,
                ..
            }
        ));
        assert_eq!(policy.current_difficulty(), 512);
        // Phase C: past the 30 s holdout (last adjust at t=20) the reversal
        // is allowed: at t=50 the flooding rate adjusts back up.
        policy.record_events(40.0, 200);
        match policy.evaluate(50.0, None) {
            TicketAdjustment::Adjust {
                from_difficulty,
                to_difficulty,
                ..
            } => assert_eq!((from_difficulty, to_difficulty), (512, 1024)),
            other => panic!("phase C must adjust up past the holdout, got {other:?}"),
        }
    }

    #[test]
    fn single_step_is_one_power_of_two_and_lands_in_band() {
        // From the upper band edge (1.4·T) a raise halves the rate to 0.7·T —
        // inside the band; from the lower edge (0.6·T) a lower doubles it to
        // 1.2·T — inside the band. So one adjustment can never demand the
        // opposite next. (Raise armed so the upper step is reachable.)
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        let rate_upper = 5.0 * 1.41; // just outside the upper edge
        policy.record_events(0.0, (rate_upper * 60.0f64).round() as u64);
        match policy.evaluate(60.0, None) {
            TicketAdjustment::Adjust {
                from_difficulty,
                to_difficulty,
                ..
            } => {
                assert_eq!(from_difficulty, 256);
                assert_eq!(to_difficulty, 512);
            }
            other => panic!("expected adjust, got {other:?}"),
        }
        // Post-step rate (rate_upper / 2) is inside the band: the next
        // evaluation (past the interval gate, fresh window after the
        // controller reset) holds.
        policy.record_events(60.0, 18);
        policy.record_events(70.0, 17);
        assert!(matches!(
            policy.evaluate(70.0, None),
            TicketAdjustment::Hold {
                reason: TicketHoldReason::InsideBand,
                ..
            }
        ));
    }

    #[test]
    fn window_prunes_and_rate_uses_effective_span() {
        let mut policy = AdaptiveTicketPolicy::new(256);
        // Old events age out of the 60 s window.
        policy.record_events(0.0, 100);
        policy.record_events(200.0, 100);
        // Window holds only the second batch; oldest = 200, span 60 →
        // rate = 100/60.
        let rate = policy.measured_shares_per_sec(260.0).expect("rate");
        assert!((rate - 100.0 / 60.0).abs() < 1e-9);
        // A span shorter than the window uses the true span.
        let mut fresh = AdaptiveTicketPolicy::new(256);
        fresh.record_events(100.0, 50);
        let short_rate = fresh.measured_shares_per_sec(110.0).expect("rate");
        assert!((short_rate - 5.0).abs() < 1e-9);
    }

    #[test]
    fn implied_hashrate_and_bounds_compose() {
        let mut policy = AdaptiveTicketPolicy::with_config(5.0, 256, true);
        // 19.1/s at 256 → H ≈ 4890: floor 512, measurement ceiling 4096,
        // pool 8192 does not bind.
        policy.record_events(0.0, (19.1f64 * 60.0).round() as u64);
        let now = 60.0;
        let h = policy.implied_hashrate_diff_units(now).expect("hashrate");
        assert!((h - 4890.0).abs() < 1.0);
        let (floor, ceiling) = policy.effective_bounds(now, Some(8192.0));
        assert_eq!(floor, 512);
        assert_eq!(ceiling, 4096);
        // Raise off: ceiling is the engine default (below the flood floor —
        // the inversion hold case).
        let mut pinned = AdaptiveTicketPolicy::with_config(5.0, 256, false);
        pinned.record_events(0.0, (19.1f64 * 60.0).round() as u64);
        let (floor2, ceiling2) = pinned.effective_bounds(now, None);
        assert_eq!(floor2, 512);
        assert_eq!(ceiling2, 256);
    }

    #[test]
    fn from_switches_pins_initial_difficulty() {
        let mut on = switches(true);
        on.initial_difficulty = Some(512);
        on.raise_above_engine_default = true;
        let policy = AdaptiveTicketPolicy::from_switches(&on, 256);
        assert_eq!(policy.current_difficulty(), 512);
        // Disabled switches keep the engine default.
        let policy = AdaptiveTicketPolicy::from_switches(&switches(false), 256);
        assert_eq!(policy.current_difficulty(), 256);
    }

    #[test]
    fn production_half_is_pure_no_clocks_no_env_no_hardware() {
        let src = include_str!("adaptive_ticket.rs");
        let production = src
            .split("#[cfg(test)]")
            .next()
            .expect("adaptive_ticket production boundary");
        for banned in [
            "std::time",
            "Instant",
            "std::env::",
            "write_reg",
            "set_ticket_mask",
            "FpgaChain",
            "I2cBus",
            "SerialBackend",
        ] {
            assert!(
                !production.contains(banned),
                "adaptive-ticket policy must stay pure (banned token {banned})"
            );
        }
    }

    #[test]
    fn constants_match_mujina_evidence_and_m01_numbers() {
        // M-01: clamps 1..=10 shares/s; S19k-class chain = 21 TH/s ≈ 4890
        // difficulty-1 units/s ≈ 19.1 candidate shares/s at difficulty 256.
        assert_eq!(MEASUREMENT_FLOOR_SHARES_PER_SEC, 1.0);
        assert_eq!(FLOOD_CAP_SHARES_PER_SEC, 10.0);
        assert_eq!(DEFAULT_TARGET_SHARES_PER_SEC, 5.0);
        assert_eq!(ADAPT_BAND_FRACTION, 0.40);
        let h = 21.0e12 / 2f64.powi(32);
        assert!((h - 4890.0).abs() < 1.0, "21 TH/s ≈ 4890 diff units/s");
        assert!(
            (h / 256.0 - 19.1).abs() < 0.01,
            "…is 19.1 candidates/s at diff 256"
        );
        assert_eq!(MIN_TICKET_DIFFICULTY, 1);
        assert!(MAX_TICKET_DIFFICULTY.is_power_of_two());
    }

    #[test]
    fn production_adaptive_ticket_defaults_on_with_config_opt_out() {
        let def = AdaptiveTicketSwitches::default();
        assert!(def.enabled);
        assert!(def.raise_above_engine_default);
        assert_eq!(def.target_shares_per_sec, DEFAULT_TARGET_SHARES_PER_SEC);
        assert_eq!(resolve_initial_ticket_difficulty(&def, 256), 256);

        // Default-ON env parser stays on when unset and turns off on explicit opt-out.
        assert!(adaptive_ticket_enabled_default_on(None));
        assert!(adaptive_ticket_enabled_default_on(Some("")));
        assert!(adaptive_ticket_enabled_default_on(Some("1")));
        assert!(!adaptive_ticket_enabled_default_on(Some("0")));
        assert!(!adaptive_ticket_enabled_default_on(Some("false")));
        assert!(!adaptive_ticket_enabled_default_on(Some("OFF")));
        assert!(!adaptive_ticket_enabled_default_on(Some("no")));

        // Explicit config opt-out disables cleanly.
        let opted_out = AdaptiveTicketSwitches::from_config_opt_out(true, Some(4.0), None, false);
        assert!(!opted_out.enabled);
        assert_eq!(opted_out.target_shares_per_sec, 4.0);
    }
}
