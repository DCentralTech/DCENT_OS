//! Quota-weighted pool-group scheduler (H-04, adversarial campaign wave 4,
//! 2026-11-04).
//!
//! A review of accepted-share accounting motivated configurable weighted routing.
//! This module implements DCENT's accepted-share policy and reconnecting
//! single-connection architecture; the references below do not establish
//! competitor-equivalent accounting or connection behavior.
//!
//! # Source of truth (clean-room)
//!
//! - Braiins `bos-plus-api/proto/bos/v1/pool.proto:32-57` exposes a quota
//!   strategy on a pool group. Its schema and binary strings do not prove
//!   which accumulator drives that strategy. Exact native semantics remain
//!   unresolved in `QUOTA_WEIGHTING_RESEARCH.md` for this campaign.
//! - Held cgminer `canaan-cgminer/cgminer.c:754,4205,10811` normalizes
//!   relative quotas and charges selected work before generation. Its
//!   README:895-903 distinguishes work allocation from returned shares.
//!   Accepted-share credit below is DCENT's own policy, not that algorithm.
//! - Mujina `scheduler.rs` (M-04) — the architectural shape: N registered
//!   sources, scheduler-mediated assignment, share routing back to the
//!   owning source. That shape is *why* this module is a pure, testable
//!   arbitration core with all connection ownership left in
//!   [`crate::v1::client`].
//!
//! No proprietary code copied — the law below is a clean-room
//! generalized-processor-sharing schedule expressed with integer
//! cross-multiplication.
//!
//! # The quota accounting law
//!
//! Every pool `i` has a raw integer quota weight `wᵢ > 0`, a scheduling
//! weight `qᵢ = wᵢ / gcd(all configured weights)`, and a monotonically
//! rising counter `aᵢ` of accepted shares (user-route shares only —
//! donation-route shares never count). Raw public weights are preserved.
//! The **normalized service** of pool `i` is `vᵢ = aᵢ / qᵢ`. It has the
//! same ordering as `aᵢ / wᵢ`, so exact comparisons use raw weights.
//! The scheduler always serves
//! the **most under-served live pool**: `argminᵢ vᵢ` (ties break to the
//! lowest index, which coincides with the configured failover priority).
//! All comparisons use exact integer cross-multiplication
//! (`vᵢ < vⱼ ⇔ aᵢ·wⱼ < aⱼ·wᵢ`) — no floating point, no drift.
//!
//! This is share-count scheduling, NOT time-slicing: the daemon's existing
//! donation/user-split time-slices are untouched, and a pool that accepts
//! no shares (offline, rejecting) accrues service debt that is repaid when
//! it returns — long-run share ratios converge to the configured quota
//! ratios (standard GPS argument: at every switch the most under-served
//! pool is chosen, so normalized services stay within a bounded gap).
//!
//! # The `submitted_target_work` accounting mode (round-4, 2026-11-05)
//!
//! Accepted-count accounting has a documented liveness defect
//! (`QUOTA-LIVENESS-DESIGN.md`): a live pool that supplies valid work but
//! REJECTS every submission never calls `record_accepted`, accrues no
//! service credit, and holds the active route forever — starving the
//! group's other configured pools (five 24 h traces, 86,400 rejects each,
//! zero rotations). The opt-in mode `quota_accounting =
//! "submitted_work"` charges service credit once per SUCCESSFUL WRITE
//! (the socket-accepted, correlation-recorded point in
//! `v1::client`) using the share's original `ValidShare.pool_target_difficulty`
//! — shifting the operator contract from accepted-share proportions toward
//! expected submitted-work proportions.
//!
//! The laws of the mode (red-team attack folded in, `QUOTA-REDTEAM.md`
//! §submitted_target_work):
//!
//! * **Both accountings are always recorded; the mode only selects which
//!   one DRIVES selection/rotation.** Accepted counts and submitted work
//!   are incomparable units, so the config knob constructs a fresh
//!   scheduler at client build time ([`QuotaAccounting`]); there is no
//!   hot-switch, and switching modes resets in-memory service history.
//! * **Charge exactly on complete writes.** Partial and unknown-write
//!   outcomes charge ZERO credit and count as session-failure evidence
//!   for the existing failure ladder (the caller's write error path
//!   already feeds it). This is the only non-gameable combination:
//!   charging partials invites fabricated partials; ignoring them lets a
//!   flaky writer mine free credit.
//! * **Fixed-point nanowork, no f64 accumulation.** One charge is
//!   `round(pool_target_difficulty × 10⁹)` nanounits
//!   ([`QUOTA_WORK_UNIT_NANOUNITS`]), so one full normalized rotation
//!   quantum is one share of difficulty 1.0. Comparisons reuse the exact
//!   u128 cross-multiplication shape of the accepted law; the GCD quantum
//!   stays over the CONFIGURED weights, so the operator's ratio contract
//!   is unchanged.
//! * **Accumulator bound (the no-overflow proof).** Every per-pool
//!   accumulator is capped at [`QUOTA_WORK_ACCUMULATOR_MAX`] = 2⁹⁶ − 1
//!   nanounits via saturating add. With weights ≤ u32::MAX = 2³² − 1, any
//!   cross-product `work × weight ≤ (2⁹⁶ − 1)(2³² − 1) = 2¹²⁸ − 2⁹⁶ − 2³² +
//!   1 < u128::MAX`, and the quantum term `unit·wᵢ·wⱼ/g ≤ 10⁹·2⁶⁴ ≈ 2⁹³·²`
//!   is dominated by the 2⁹⁶ slack — every comparison is exact in u128
//!   with no overflow, for any number of accumulated charges (this is the
//!   accepted-mode proof `u64 counter × u32 weight ≤ 2⁹⁶` restated with the
//!   explicit accumulator cap). Adversarially forcing saturation (≈1.5 ×
//!   10¹⁴ successful writes at difficulty 512K) pins the pool at maximally
//!   served — it can never be selected as under-served again, the
//!   conservative direction: a saturating pool loses service, it cannot
//!   starve the others.
//! * **Mandatory paired telemetry.** Work-based credit moves the
//!   dishonesty boundary to the write: a read-and-discard pool earns full
//!   service credit at 0 % conversion. The snapshot therefore carries
//!   per-pool `accepted_shares`, `rejected_shares` AND
//!   `submitted_target_work` side by side (mirrored into
//!   `StratumStats::quota` for the dashboard) — an operator dashboarding
//!   only quota percentages still sees each pool's conversion ratio. Raw
//!   counters stay truthful: accepted counts are never synthesized from
//!   work.
//! * **Orthogonal to the QR-01 backoff.** A rejecting-but-writing pool
//!   accrues credit under this mode, stays live, and the dead-probe path
//!   never involves it — the backoff protects against DEAD pools,
//!   work-accounting against REJECTING pools. A pool that neither accepts
//!   nor completes writes degrades through the existing failure ladder.
//!
//! ## Dead pools and recovery
//!
//! Dead pools are excluded from weighted live selection. Availability probes
//! use a separate bounded cadence and choose untried/least-recently-probed dead
//! targets, independent of accepted-share debt. This discovers recovery even
//! when multiple dead pools remain tied at zero shares. A dead minimum never
//! suppresses fair service among healthy survivors while a probe cools down.
//! On delivered work, `mark_alive` restores normal weighted service and retains
//! accumulated share debt. If all pools fail, `select_next` resets the live set
//! and continues bounded reconnect discovery.
//!
//! ## Rotation hysteresis
//!
//! Rotating the primary connection costs a TCP reconnect + full V1
//! handshake, so two bounds gate proactive rotations:
//!
//! 1. **Quantum** (fixed): a proactive rotation requires the current pool
//!    to be over-served by at least one full normalized unit
//!    (`v_current − v_target ≥ 1`, i.e.
//!    `a_current·w_target − a_target·w_current ≥ w_current·w_target/gcd`).
//!    A common factor therefore cannot silently enlarge the batching
//!    quantum. Segments are at least `qᵢ` accepted shares long and the
//!    long-run ratio stays quota-exact at low share rates.
//! 2. **Interval** (configurable): a proactive rotation to a live pool
//!    requires `quota_rotation_min_interval_secs` since the last rotation;
//!    a retry probe of a dead pool requires `quota_dead_retry_secs`. This
//!    bounds reconnect churn at high share rates (a diff-256 S9 finds
//!    ~12 shares/s; per-share reconnects would be absurd).
//!
//! Honest bound: at share rates where a pool can accumulate more than one
//! quantum of debt inside the interval, the interval quantizes service and
//! the instantaneous ratio drifts from the quota ratio (bounded by
//! interval × rate); the long-run argmin selection still converges to the
//! configured weights. Held cgminer allocates generated work across active
//! pools; that is a different contract from DCENT's accepted-count policy.
//! Braiins' exact accounting and connection lifecycle are not established
//! here. DCENT uses **fast-reconnect standby** (see below); the drift bound,
//! unsent-share retirement and reconnect cost remain costs of that choice.
//!
//! # Standby choice: fast-reconnect, not warm connections
//!
//! The V1 client's session machinery (pending-submit correlation, donation
//! phases, split routes, work domains, the wave-1 keepalive/no-notify
//! detection stack) owns exactly ONE connection. Holding N warm pool
//! connections would fork that machinery — duplicate handshake state,
//! duplicate submit correlation, duplicate detection stacks per pool —
//! exactly the "do not fork engine logic" hazard this campaign forbids.
//! Instead the scheduler is a pure arbitration core consulted at the two
//! points the run loop already has: *which pool to connect to next* and
//! *whether to end this healthy session for a fairer one*. A quota
//! rotation is a planned pool switch that reuses the existing
//! dispatcher-flush + reconnect path (clean-jobs discipline preserved);
//! dead targets are retried fairly at a separate `quota_dead_retry_secs`
//! cadence, independent of their accepted-share debt.
//!
//! # Dead-probe cost and backoff (QR-01, round-4 red team)
//!
//! Executing a dead-pool probe with a single connection means ending the
//! HEALTHY session first (drain, disconnect, probe connect, reconnect,
//! handshake — zero fresh work during the window). Without backoff, one
//! permanently-dead pool in an otherwise-healthy group tears the healthy
//! session down every `quota_dead_retry_secs` forever. Two laws bound that
//! cost:
//!
//! * **Per-pool exponential backoff.** A pool that failed `k` consecutive
//!   probes is next probed after `quota_dead_retry_secs × 2^min(k, 4)`
//!   (16× cap: 120 s → 32 min at defaults). Backoff resets the moment the
//!   pool delivers work ([`QuotaScheduler::mark_alive`]). Rediscovery of a
//!   recovered-but-unprobed pool is therefore bounded by the cap, not the
//!   base cadence — the price of protecting the healthy session's uptime.
//! * **Nothing-to-protect fast path.** When the CURRENT pool is itself
//!   dead (`live[current] == false`), probes run at the base cadence with
//!   no backoff: there is no healthy session to protect, and aggressive
//!   probing is pure recovery gain.
//!
//! # N=1 degeneracy
//!
//! The V1 client only constructs this scheduler when
//! `routing_mode == "quota"` **and** at least two pools are configured.
//! A single-pool config — whatever its `routing_mode` — never constructs
//! one, so single-pool behavior is byte-identical to today (pinned by
//! tests in `v1/client.rs` and `tests/v1_quota_pool_group.rs`). The
//! scheduler itself is also harmless at N=1: [`QuotaScheduler::new`]
//! accepts one weight, `rotation_due` always returns `None` (no
//! alternative target exists), and `select_next` can only return the
//! sole pool.
//!
//! # Scope
//!
//! V1-only. The SV2 client does not consume this scheduler (SV2
//! multi-pool failover remains single-pool/BENCH_HOLD per the V2Only
//! contract in [`crate::router`]). All five proven platforms mine via V1.

use std::time::{Duration, Instant};

/// Default minimum wall-clock interval between two proactive quota
/// rotations of the primary connection (seconds). Bounded reconnect
/// churn: at most one planned rotation per minute by default. `0` lets
/// the pure share-quantum law rotate as soon as the current pool is
/// over-served by one normalized unit (per-share granularity at low
/// share rates — for high-rate/low-difficulty setups keep this ≥ 60).
pub const QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS: u64 = 60;

/// Default interval between retry probes of a dead pool (seconds). A dead
/// dead target is selected by untried/least-recently-probed history; the
/// global cadence bounds reconnect cost. Must be ≥ 1.
pub const QUOTA_DEAD_RETRY_DEFAULT_SECS: u64 = 120;

/// Ordinary consecutive failures on one pool before it is marked dead —
/// mirrors the legacy failover advance gate (`attempt() >= 3`). An explicit
/// failover signal (no-notify timeout, reject-rate breach, submit-response
/// timeout, invalid-job limit) marks the pool dead after a single session.
pub const QUOTA_FAILURE_DEAD_THRESHOLD: u32 = 3;

/// Upper bound for both interval knobs (seconds) — a rotation cadence above
/// an hour cannot track any realistic quota redistribution.
pub const QUOTA_INTERVAL_MAX_SECS: u64 = 3600;

/// Fixed-point scale of the `submitted_work` accounting mode: nanounits of
/// target work per unit of pool target difficulty. One accepted-share-
/// equivalent of expected work (= one full rotation quantum in normalized
/// units) is 10⁹ nanounits, i.e. one share of difficulty 1.0. Chosen so
/// that fractional Stratum V1 difficulties (down to 1e-9) still charge
/// exactly, and every accumulator stays an integer.
pub const QUOTA_WORK_UNIT_NANOUNITS: u128 = 1_000_000_000;

/// Saturation ceiling for one pool's submitted-work accumulator
/// (nanounits). The no-overflow proof of the module doc needs
/// `accumulator × u32::MAX < u128::MAX`, which holds for any accumulator
/// below 2⁹⁶; the cap enforces that invariant by construction
/// (saturating add), mirroring how the accepted-mode proof relies on
/// `u64 counter × u32 weight ≤ 2⁹⁶`. 2⁹⁶ − 1 nanounits ≈ 7.9 × 10¹⁹
/// difficulty-1 shares of work — ≈ 1.5 × 10¹⁴ successful writes at
/// difficulty 512K (centuries at any real share rate). A saturating pool
/// reads as maximally served and can never be selected as under-served
/// again: the conservative direction (it loses service; it cannot starve
/// the others).
pub const QUOTA_WORK_ACCUMULATOR_MAX: u128 = (1u128 << 96) - 1;

/// Which accounting drives weighted selection and rotation
/// (`quota_accounting` config knob, round-4 2026-11-05). Both accountings
/// are ALWAYS recorded in parallel; the mode only selects the service
/// vector the scheduler law consumes. The two units (accepted-share
/// counts vs nanowork) are incomparable, so the mode is fixed at scheduler
/// construction (client build time) — no hot-switch; a mode change
/// constructs a fresh scheduler and resets in-memory service history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum QuotaAccounting {
    /// Accepted user-route share counts (the default, H-04 policy).
    #[default]
    Accepted,
    /// Submitted target work: `pool_target_difficulty` charged once per
    /// fully-successful submit write (the rejecting-pool liveness fix).
    SubmittedWork,
}

impl QuotaAccounting {
    /// Parse the config knob (case-insensitive, trimmed). `None` = invalid
    /// (the daemon refuses these at config validation; the library's
    /// scheduler builder refuses quota routing on them).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "accepted" => Some(Self::Accepted),
            "submitted_work" => Some(Self::SubmittedWork),
            _ => None,
        }
    }

    /// The config-knob string for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::SubmittedWork => "submitted_work",
        }
    }
}

/// Convert a pool target difficulty to integer nanowork for one charge.
/// Non-finite, non-positive (or unrepresentable) values charge ZERO — the
/// conservative direction: garbage difficulty evidence never mints service
/// credit. Values at or beyond the accumulator cap clamp to it
/// (a hostile pool sending an absurd `mining.set_difficulty` saturates its
/// own credit and loses selection priority, never anyone else's).
pub fn quota_nanowork_from_difficulty(difficulty: f64) -> u128 {
    if !(difficulty.is_finite() && difficulty > 0.0) {
        return 0;
    }
    let nanounits = difficulty * (QUOTA_WORK_UNIT_NANOUNITS as f64);
    if !nanounits.is_finite() {
        return QUOTA_WORK_ACCUMULATOR_MAX;
    }
    // `.min` after the cast: f64 spacing near the 2⁹⁶ cap exceeds 1, so the
    // rounded value may still land above `QUOTA_WORK_ACCUMULATOR_MAX − 1`
    // without tripping the float comparison — the integer clamp is exact.
    (nanounits.round() as u128).min(QUOTA_WORK_ACCUMULATOR_MAX)
}

/// A rejected DCENT scheduler configuration (empty group or a zero weight).
/// Held cgminer permits zero to disable quota allocation; DCENT does not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QuotaSchedulerError {
    #[error("quota pool group must have at least one pool")]
    EmptyGroup,
    #[error("pool #{index} quota must be >= 1 (got 0)")]
    ZeroQuota { index: usize },
}

/// Why [`QuotaScheduler::select_next`] or [`QuotaScheduler::rotation_due`]
/// produced a target — surfaced in switch telemetry so operators can tell a
/// fairness rotation from a failure failover from a dead-pool probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaDecisionKind {
    /// Proactive fairness rotation off a healthy but over-served pool.
    Rotation,
    /// Availability probe of a dead (possibly recovered) pool selected by
    /// untried/least-recently-probed history.
    DeadPoolProbe,
    /// Failover off a pool that just faulted; target is the most
    /// under-served live pool.
    Failover,
    /// Every pool was dead; the live set was reset and the most
    /// under-served pool overall is being retried.
    AllDeadReset,
    /// No alternative exists (single pool, or the excluded pool is the
    /// only live one) — stay and retry.
    Stay,
}

/// A scheduling decision: which pool index to connect to next, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaDecision {
    /// Zero-based pool index within the configured group.
    pub pool_index: usize,
    pub kind: QuotaDecisionKind,
}

/// Read-only snapshot of scheduler state (tests + telemetry). Carries the
/// MANDATORY paired accounting columns side by side — accepted counts,
/// reject counts, and submitted target work — so every consumer that shows
/// one column can show each pool's conversion ratio (a 0 %-conversion pool
/// under `submitted_work` mode is visually indistinguishable from an
/// outage otherwise). Accepted counts are raw truth; they are never
/// synthesized from work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaSnapshot {
    /// Which accounting drives selection/rotation for this scheduler.
    pub accounting: QuotaAccounting,
    /// Configured quota weights (one per pool, all ≥ 1).
    pub weights: Vec<u32>,
    /// Accepted user-route shares per pool (lifetime of this scheduler).
    pub accepted_shares: Vec<u64>,
    /// Rejected user-route shares per pool (paired telemetry; never drives
    /// selection).
    pub rejected_shares: Vec<u64>,
    /// Accumulated submitted target work per pool in nanounits
    /// (`pool_target_difficulty × 10⁹` per fully-successful submit write;
    /// capped at [`QUOTA_WORK_ACCUMULATOR_MAX`]). Drives selection only in
    /// [`QuotaAccounting::SubmittedWork`] mode; always recorded.
    pub submitted_target_work: Vec<u128>,
    /// Live (not dead) flags per pool.
    pub live: Vec<bool>,
    /// Consecutive failed sessions per pool since the last delivered-work
    /// session.
    pub consecutive_failures: Vec<u32>,
}

/// Pure quota-weighted pool-group scheduler. No I/O, no clocks inside —
/// callers pass [`Instant`] so every decision is deterministic and
/// host-testable (the M-04 shape: arbitration here, connections elsewhere).
#[derive(Debug, Clone)]
pub struct QuotaScheduler {
    weights: Vec<u32>,
    /// Fixed divisor over every configured weight, independent of live state.
    quantum_divisor: u32,
    /// Which accounting drives selection/rotation. Fixed at construction —
    /// units are incomparable, so there is no hot-switch (see
    /// [`QuotaAccounting`]).
    accounting: QuotaAccounting,
    accepted: Vec<u64>,
    /// Rejected user-route shares per pool — paired telemetry only, never
    /// selection input (the conversion ratio is the operator signal).
    rejected: Vec<u64>,
    /// Accumulated submitted target work per pool (nanounits, capped at
    /// [`QUOTA_WORK_ACCUMULATOR_MAX`]). Always recorded; drives selection
    /// only in [`QuotaAccounting::SubmittedWork`] mode.
    submitted_work: Vec<u128>,
    live: Vec<bool>,
    consecutive_failures: Vec<u32>,
    last_rotation_at: Option<Instant>,
    last_dead_probe_at: Option<Instant>,
    dead_probe_history: Vec<Option<Instant>>,
    /// Consecutive FAILED probes per pool — drives the QR-01 exponential
    /// backoff that protects a healthy session from per-cadence teardown.
    /// Reset by [`Self::mark_alive`] (the recovery event).
    dead_probe_failures: Vec<u32>,
    rotation_min_interval: Duration,
    dead_retry_interval: Duration,
}

impl QuotaScheduler {
    /// Construct a scheduler over `weights` (one per configured pool, each
    /// ≥ 1). Interval arguments are clamped to sane positive durations so
    /// a config typo cannot disable the reconnect bound by accident
    /// (a `0 s` rotation interval keeps the *share-quantum* bound only —
    /// the deliberate pure-law mode).
    pub fn new(
        weights: &[u32],
        rotation_min_interval: Duration,
        dead_retry_interval: Duration,
    ) -> Result<Self, QuotaSchedulerError> {
        if weights.is_empty() {
            return Err(QuotaSchedulerError::EmptyGroup);
        }
        for (index, weight) in weights.iter().enumerate() {
            if *weight == 0 {
                return Err(QuotaSchedulerError::ZeroQuota { index });
            }
        }
        // Euclid over the complete positive configuration. Retain raw public
        // weights; only the private rotation quantum uses their common divisor.
        let quantum_divisor = weights.iter().copied().fold(0, |mut divisor, mut value| {
            while value != 0 {
                let remainder = divisor % value;
                divisor = value;
                value = remainder;
            }
            divisor
        });
        Ok(Self {
            weights: weights.to_vec(),
            quantum_divisor,
            accounting: QuotaAccounting::Accepted,
            accepted: vec![0; weights.len()],
            rejected: vec![0; weights.len()],
            submitted_work: vec![0; weights.len()],
            live: vec![true; weights.len()],
            consecutive_failures: vec![0; weights.len()],
            last_rotation_at: None,
            last_dead_probe_at: None,
            dead_probe_history: vec![None; weights.len()],
            dead_probe_failures: vec![0; weights.len()],
            rotation_min_interval,
            dead_retry_interval: dead_retry_interval.max(Duration::from_secs(1)),
        })
    }

    /// Select the accounting mode (client build time, from
    /// `quota_accounting`). Builder form: the default construction keeps
    /// the accepted-count law, and this flips which recorded vector drives
    /// selection. Not a runtime switch — the units are incomparable, and a
    /// mode change through config means a FRESH scheduler with reset
    /// in-memory service history (persistent state is untouched: neither
    /// accounting persists today).
    pub fn with_accounting(mut self, accounting: QuotaAccounting) -> Self {
        self.accounting = accounting;
        self
    }

    /// The active accounting mode.
    pub fn accounting(&self) -> QuotaAccounting {
        self.accounting
    }

    /// Number of pools in the group.
    pub fn pool_count(&self) -> usize {
        self.weights.len()
    }

    /// Configured weight of one pool (0 if out of range — callers own the
    /// index).
    pub fn weight(&self, pool_index: usize) -> u32 {
        self.weights.get(pool_index).copied().unwrap_or(0)
    }

    /// Accepted user-route share count of one pool.
    pub fn accepted(&self, pool_index: usize) -> u64 {
        self.accepted.get(pool_index).copied().unwrap_or(0)
    }

    /// Rejected user-route share count of one pool (paired telemetry).
    pub fn rejected(&self, pool_index: usize) -> u64 {
        self.rejected.get(pool_index).copied().unwrap_or(0)
    }

    /// Accumulated submitted target work of one pool (nanounits; one
    /// fully-successful submit write charges
    /// `round(pool_target_difficulty × 10⁹)`).
    pub fn submitted_target_work(&self, pool_index: usize) -> u128 {
        self.submitted_work
            .get(pool_index)
            .copied()
            .unwrap_or(QUOTA_WORK_ACCUMULATOR_MAX)
    }

    /// The service counter the active accounting mode selects — the ONLY
    /// mode-dependent quantity in the law. Accepted mode: accepted-share
    /// counts (≤ u64::MAX). Submitted-work mode: nanowork (≤
    /// [`QUOTA_WORK_ACCUMULATOR_MAX`] by the saturating-add invariant).
    /// Out-of-range indices read as maximally served (never selected).
    fn service(&self, pool_index: usize) -> u128 {
        match self.accounting {
            QuotaAccounting::Accepted => self
                .accepted
                .get(pool_index)
                .copied()
                .unwrap_or(u64::MAX)
                as u128,
            QuotaAccounting::SubmittedWork => self.submitted_target_work(pool_index),
        }
    }

    /// Whether a pool is currently considered live.
    pub fn is_live(&self, pool_index: usize) -> bool {
        self.live.get(pool_index).copied().unwrap_or(false)
    }

    /// Read-only state snapshot.
    pub fn snapshot(&self) -> QuotaSnapshot {
        QuotaSnapshot {
            accounting: self.accounting,
            weights: self.weights.clone(),
            accepted_shares: self.accepted.clone(),
            rejected_shares: self.rejected.clone(),
            submitted_target_work: self.submitted_work.clone(),
            live: self.live.clone(),
            consecutive_failures: self.consecutive_failures.clone(),
        }
    }

    /// Exact integer comparison: is pool `a` strictly less served than pool
    /// `b`? `v_a < v_b ⇔ service_a·w_b < service_b·w_a`, where `service` is
    /// the active accounting's counter (accepted counts in the default
    /// mode, nanowork in `submitted_work` mode). Out-of-range indices
    /// compare as infinitely served — never selected. Products are exact
    /// in u128: accepted ≤ 2⁶⁴, nanowork ≤ 2⁹⁶ − 1 (the accumulator cap),
    /// weights ≤ 2³² − 1, so every product is ≤ 2¹²⁸ − 2⁹⁶ − 2³² + 1.
    fn less_served(&self, a: usize, b: usize) -> bool {
        let (Some(&w_a), Some(&w_b)) = (self.weights.get(a), self.weights.get(b)) else {
            return false;
        };
        self.service(a) * (w_b as u128) < self.service(b) * (w_a as u128)
    }

    /// The most under-served pool among `candidates` (deterministic:
    /// ties break to the lowest index). Returns `None` when no candidate
    /// is in range.
    fn most_under_served(&self, candidates: impl Iterator<Item = usize>) -> Option<usize> {
        let mut best: Option<usize> = None;
        for candidate in candidates {
            best = Some(match best {
                None => candidate,
                Some(current_best) => {
                    if self.less_served(candidate, current_best) {
                        candidate
                    } else {
                        current_best
                    }
                }
            });
        }
        best
    }

    /// Record one accepted share on the user route for `pool_index`
    /// (donation-route shares are never recorded — the caller gates them).
    /// Saturating; out-of-range indices are ignored. Always recorded in
    /// BOTH modes (the paired-telemetry law).
    pub fn record_accepted(&mut self, pool_index: usize) {
        if let Some(counter) = self.accepted.get_mut(pool_index) {
            *counter = counter.saturating_add(1);
        }
    }

    /// Record one rejected share on the user route for `pool_index`
    /// (donation-route rejects are never recorded — the caller gates
    /// them, mirroring [`Self::record_accepted`]). Paired telemetry only:
    /// rejects NEVER drive selection in either mode — under
    /// `submitted_work` they are the conversion-ratio denominator the
    /// operator must see, not a service credit.
    pub fn record_rejected(&mut self, pool_index: usize) {
        if let Some(counter) = self.rejected.get_mut(pool_index) {
            *counter = counter.saturating_add(1);
        }
    }

    /// Charge submitted target work for one FULLY-SUCCESSFUL submit write
    /// on the user route (the socket-accepted, correlation-recorded point;
    /// the caller charges exactly once per such write and never for
    /// donation routes). `pool_target_difficulty` is the share's ORIGINAL
    /// pool target (not achieved difficulty, not the clamped target) —
    /// proportions then track historical target mixes, which the paired
    /// accepted/reject telemetry lets the operator interpret. Conversion to
    /// nanounits is exact fixed-point ([`quota_nanowork_from_difficulty`]);
    /// accumulation saturates at [`QUOTA_WORK_ACCUMULATOR_MAX`], preserving
    /// the u128 no-overflow proof. Recorded in BOTH modes; drives
    /// selection only in [`QuotaAccounting::SubmittedWork`].
    pub fn record_submitted_work(&mut self, pool_index: usize, pool_target_difficulty: f64) {
        let charge = quota_nanowork_from_difficulty(pool_target_difficulty);
        if let Some(accumulator) = self.submitted_work.get_mut(pool_index) {
            *accumulator = accumulator
                .saturating_add(charge)
                .min(QUOTA_WORK_ACCUMULATOR_MAX);
        }
    }

    /// A session on `pool_index` delivered work — the pool is alive.
    /// Resets its consecutive-failure counter and returns it to the live
    /// set (this is the recovery event: a previously-dead pool that
    /// delivers work is live again, and its accrued service deficit makes
    /// it the preferred next selection).
    pub fn mark_alive(&mut self, pool_index: usize) {
        if let Some(flag) = self.live.get_mut(pool_index) {
            *flag = true;
        }
        if let Some(counter) = self.consecutive_failures.get_mut(pool_index) {
            *counter = 0;
        }
        // Recovery also clears the QR-01 probe backoff: a pool that just
        // delivered work must return to the base probe cadence immediately.
        if let Some(failures) = self.dead_probe_failures.get_mut(pool_index) {
            *failures = 0;
        }
    }

    /// A session on `pool_index` failed. `explicit_failover_signal` marks
    /// the pool dead immediately (no-notify/reject-rate/submit-timeout/
    /// invalid-job — the wave-1 fast-advance signals); otherwise the
    /// per-pool counter increments and the pool goes dead at
    /// [`QUOTA_FAILURE_DEAD_THRESHOLD`], mirroring the legacy gate.
    /// Returns `true` when this call flipped the pool to dead.
    pub fn note_session_failure(
        &mut self,
        pool_index: usize,
        explicit_failover_signal: bool,
    ) -> bool {
        let Some(counter) = self.consecutive_failures.get_mut(pool_index) else {
            return false;
        };
        let was_live = self.live.get(pool_index).copied().unwrap_or(false);
        *counter = counter.saturating_add(1);
        let now_dead = explicit_failover_signal || *counter >= QUOTA_FAILURE_DEAD_THRESHOLD;
        if now_dead {
            if let Some(flag) = self.live.get_mut(pool_index) {
                *flag = false;
            }
        }
        now_dead && was_live
    }

    /// Choose the pool to connect to next after the session on `exclude`
    /// ended in failure.
    ///
    /// - Live alternatives exist → most under-served live pool
    ///   ([`QuotaDecisionKind::Failover`]).
    /// - No live alternative but `exclude` itself is still live (it was not
    ///   marked dead — under the ordinary threshold) → stay on it
    ///   ([`QuotaDecisionKind::Stay`]), matching the legacy
    ///   "not enough failures yet, keep retrying" behavior.
    /// - Everything dead → reset the live set and retry the most
    ///   under-served pool overall ([`QuotaDecisionKind::AllDeadReset`]) —
    ///   the quota-shaped form of the legacy all-pools-exhausted cycle.
    pub fn select_next(&mut self, exclude: usize) -> QuotaDecision {
        let live_alternatives = (0..self.weights.len()).filter(|&i| i != exclude && self.live[i]);
        if let Some(target) = self.most_under_served(live_alternatives) {
            return QuotaDecision {
                pool_index: target,
                kind: QuotaDecisionKind::Failover,
            };
        }
        if self.live.get(exclude).copied().unwrap_or(false) {
            return QuotaDecision {
                pool_index: exclude,
                kind: QuotaDecisionKind::Stay,
            };
        }
        // All-dead reset: everything is retried, least-served first.
        for flag in &mut self.live {
            *flag = true;
        }
        let candidates = (0..self.weights.len()).filter(|&i| i != exclude);
        let target = self.most_under_served(candidates).unwrap_or(exclude);
        QuotaDecision {
            pool_index: target,
            kind: QuotaDecisionKind::AllDeadReset,
        }
    }

    /// True when pool `current` is over-served versus `target` by at least
    /// one full normalized unit (the rotation quantum): the target has
    /// accrued enough service debt that fairness outweighs one reconnect.
    /// The quantum keeps the existing GCD over CONFIGURED weights (the
    /// operator's ratio contract is unchanged); its unit is the active
    /// accounting's — one accepted share, or
    /// [`QUOTA_WORK_UNIT_NANOUNITS`] nanounits (one difficulty-1.0 share of
    /// expected work) in `submitted_work` mode. Exact in u128: services ≤
    /// 2⁹⁶ − 1, weights ≤ 2³² − 1, and the work-mode quantum term
    /// `10⁹·wᵢ·wⱼ/g ≤ 10⁹·2⁶⁴` stays far below the 2⁹⁶ slack of the
    /// product bound (see the module doc's no-overflow proof).
    fn rotation_quantum_met(&self, current: usize, target: usize) -> bool {
        let (Some(&w_current), Some(&w_target)) =
            (self.weights.get(current), self.weights.get(target))
        else {
            return false;
        };
        let (w_current, w_target) = (w_current as u128, w_target as u128);
        let quantum = w_current * w_target / (self.quantum_divisor as u128);
        let quantum = match self.accounting {
            QuotaAccounting::Accepted => quantum,
            QuotaAccounting::SubmittedWork => quantum * QUOTA_WORK_UNIT_NANOUNITS,
        };
        self.service(current) * w_target >= self.service(target) * w_current + quantum
    }

    /// Proactive rotation check (called after each accepted share and on
    /// the failover-watchdog tick while a session is healthy).
    ///
    /// Availability probes are selected fairly among dead targets at their
    /// own cadence. Otherwise, weighted service selects only live targets,
    /// subject to the share quantum and live rotation interval. The caller
    /// records an executed probe with `note_dead_probe(target, now)`.
    /// The wall-clock `now` is supplied by the caller (determinism).
    pub fn rotation_due(&self, current: usize, now: Instant) -> Option<QuotaDecision> {
        if self.weights.len() < 2 {
            return None; // N=1: no alternative target can exist.
        }
        // Availability probes have their own fair cadence. Share debt is not
        // a retry order: two dead pools can both remain at zero shares forever,
        // so always probing the lowest argmin would never discover recovery of
        // the other one. Untried/least-recently-tried targets come first.
        //
        // QR-01 backoff: executing a probe tears down the healthy session, so
        // a persistently dead pool is probed at a doubling per-pool backoff
        // (capped 16x the base cadence) — EXCEPT when the current pool is
        // itself dead, where there is no healthy session to protect and the
        // base cadence applies to every dead target (pure recovery gain).
        let protecting_healthy_session = self.live.get(current).copied().unwrap_or(false);
        let probe_due = self
            .last_dead_probe_at
            .is_none_or(|last| now.saturating_duration_since(last) >= self.dead_retry_interval);
        if probe_due {
            let probe_eligible = |index: usize| -> bool {
                match self.dead_probe_history[index] {
                    None => true,
                    Some(last) => {
                        let interval = if protecting_healthy_session {
                            self.dead_probe_backoff_interval(index)
                        } else {
                            self.dead_retry_interval
                        };
                        now.saturating_duration_since(last) >= interval
                    }
                }
            };
            if let Some(target) = (0..self.weights.len())
                .filter(|&index| index != current && !self.live[index] && probe_eligible(index))
                .min_by_key(|&index| (self.dead_probe_history[index], index))
            {
                return Some(QuotaDecision {
                    pool_index: target,
                    kind: QuotaDecisionKind::DeadPoolProbe,
                });
            }
        }

        // A dead minimum must not suppress fair service among healthy pools
        // while the separate availability-probe cadence is cooling down.
        let target =
            self.most_under_served((0..self.weights.len()).filter(|&index| self.live[index]))?;
        if target == current {
            return None;
        }
        if !self.rotation_quantum_met(current, target) {
            return None;
        }
        let bound = self.rotation_min_interval;
        if bound.is_zero() {
            // Deliberate pure-law mode (`quota_rotation_min_interval_secs =
            // 0` for a live target): the share quantum is the only bound.
            // Dead probes always keep their interval (a probe with no
            // cadence would hammer a down pool per accepted share).
            return Some(QuotaDecision {
                pool_index: target,
                kind: QuotaDecisionKind::Rotation,
            });
        }
        let elapsed_ok = self
            .last_rotation_at
            .map(|last| now.saturating_duration_since(last) >= bound)
            .unwrap_or(true);
        if !elapsed_ok {
            return None;
        }
        Some(QuotaDecision {
            pool_index: target,
            kind: QuotaDecisionKind::Rotation,
        })
    }

    /// Record that a proactive rotation/probe executed at `now` (starts
    /// the next interval bound).
    pub fn note_rotation(&mut self, now: Instant) {
        self.last_rotation_at = Some(now);
    }

    /// Record the exact dead target whose connection probe was selected. The
    /// global cadence bounds reconnect cost; per-target history prevents a
    /// permanently dead pool from monopolizing retries of other dead pools.
    /// Each recorded probe also advances the per-pool QR-01 backoff so a
    /// persistently dead pool stops tearing down the healthy session every
    /// base cadence (see the module doc's dead-probe cost law).
    pub fn note_dead_probe(&mut self, pool_index: usize, now: Instant) {
        if let Some(history) = self.dead_probe_history.get_mut(pool_index) {
            *history = Some(now);
            self.last_dead_probe_at = Some(now);
        }
        if let Some(failures) = self.dead_probe_failures.get_mut(pool_index) {
            *failures = failures.saturating_add(1);
        }
    }

    /// Effective minimum-rotation interval (tests).
    pub fn rotation_min_interval(&self) -> Duration {
        self.rotation_min_interval
    }

    /// Effective dead-probe interval (tests).
    pub fn dead_retry_interval(&self) -> Duration {
        self.dead_retry_interval
    }

    /// QR-01 backoff interval for one pool: the base cadence doubled per
    /// consecutive failed probe, capped at 16x (120 s → 32 min at defaults).
    /// Backoff never applies when the current pool is itself dead (see
    /// `rotation_due`): with nothing healthy to protect, every dead target
    /// is probed at the base cadence.
    fn dead_probe_backoff_interval(&self, pool_index: usize) -> Duration {
        let failures = self.dead_probe_failures.get(pool_index).copied().unwrap_or(0);
        let multiplier = 1u32 << failures.min(4);
        self.dead_retry_interval.saturating_mul(multiplier)
    }

    /// Consecutive failed probes recorded for one pool (tests; drives the
    /// QR-01 backoff).
    pub fn dead_probe_failures(&self, pool_index: usize) -> u32 {
        self.dead_probe_failures.get(pool_index).copied().unwrap_or(0)
    }
}

/// Extract the quota weight vector from a [`crate::types::StratumConfig`]
/// (pool1, pool2, pool3 order; unconfigured slots omitted; DCENT's unset
/// weight defaults to 1). Caller validates ≥ 2 pools for the
/// routing mode itself.
pub fn quota_weights_from_config(config: &crate::types::StratumConfig) -> Vec<u32> {
    let mut weights = vec![config.pool1.quota.unwrap_or(1)];
    for pool in [&config.pool2, &config.pool3].into_iter().flatten() {
        weights.push(pool.quota.unwrap_or(1));
    }
    weights
}

// ---------------------------------------------------------------------------
// Tests — the quota accounting law, dead-pool reweighting, recovery, the
// N=1 degenerate case, and the interval/quantum bounds, all pure.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(weights: &[u32]) -> QuotaScheduler {
        QuotaScheduler::new(weights, Duration::from_secs(0), Duration::from_secs(1))
            .expect("valid weights")
    }

    fn sched_timed(weights: &[u32], rotation: Duration, dead: Duration) -> QuotaScheduler {
        QuotaScheduler::new(weights, rotation, dead).expect("valid weights")
    }

    #[test]
    fn empty_group_is_refused() {
        assert!(matches!(
            QuotaScheduler::new(&[], Duration::from_secs(60), Duration::from_secs(120)),
            Err(QuotaSchedulerError::EmptyGroup)
        ));
    }

    #[test]
    fn zero_quota_is_refused_with_index() {
        assert!(matches!(
            QuotaScheduler::new(&[1, 0], Duration::from_secs(60), Duration::from_secs(120)),
            Err(QuotaSchedulerError::ZeroQuota { index: 1 })
        ));
    }

    #[test]
    fn n1_degenerate_never_rotates_and_always_selects_itself() {
        let mut s = sched(&[1]);
        let now = Instant::now();
        for _ in 0..10 {
            s.record_accepted(0);
        }
        assert_eq!(s.rotation_due(0, now), None);
        let decision = s.select_next(0);
        assert_eq!(
            decision,
            QuotaDecision {
                pool_index: 0,
                kind: QuotaDecisionKind::Stay
            }
        );
        // The Stay kind arises because pool 0 is live and has no
        // alternative — exactly the legacy single-pool retry loop.
        assert_eq!(decision.kind, QuotaDecisionKind::Stay);
    }

    #[test]
    fn equal_quotas_alternate_by_share_quantum() {
        // (1,1): the rotation quantum is one share, but a pool only gives
        // the connection up once it is over-served by a FULL unit — so the
        // steady segments are two shares each (pay off the owed unit, then
        // owe one back). Long-run ratio 1:1.
        let mut s = sched(&[1, 1]);
        let now = Instant::now();
        // Both at zero: pool 0 is the argmin (tie → lowest index).
        assert_eq!(s.rotation_due(0, now), None, "no debt yet");

        s.record_accepted(0);
        let decision = s.rotation_due(0, now).expect("pool 1 owed one unit");
        assert_eq!(decision.pool_index, 1);
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);

        // One share each (1:1): pool 0 is the argmin again but pool 1 has
        // not over-served by a quantum yet; the second share completes it.
        s.record_accepted(1);
        assert_eq!(
            s.rotation_due(1, now),
            None,
            "1:1 exact — pool 1 has no quantum lead to give up"
        );
        s.record_accepted(1);
        let decision = s.rotation_due(1, now).expect("pool 0 owed again");
        assert_eq!(decision.pool_index, 0);
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
    }

    #[test]
    fn three_to_one_quota_serves_three_shares_then_one() {
        // DCENT accepted-count weights (3,1). The quantum forces segments
        // of at least quota_i shares. Verify the exact integer law at the
        // first two segments.
        let mut s = sched(&[3, 1]);
        let now = Instant::now();

        // Pool 0 serves: v0 = a/3. Quantum vs pool 1 (v1 = 0) needs
        // a0*1 - 0 >= 3*1 → a0 = 3.
        s.record_accepted(0);
        s.record_accepted(0);
        assert_eq!(
            s.rotation_due(0, now),
            None,
            "two of three quota units served — no rotation yet"
        );
        s.record_accepted(0);
        let decision = s.rotation_due(0, now).expect("quota unit complete");
        assert_eq!(decision.pool_index, 1);

        // Pool 1 serves: v1 = b. Quantum vs pool 0 (v0 = 1) needs
        // b*3 - 3 >= 1*3 → b = 2.
        s.record_accepted(1);
        assert_eq!(s.rotation_due(1, now), None, "one share is below quantum");
        s.record_accepted(1);
        let decision = s.rotation_due(1, now).expect("pool 1 served its unit");
        assert_eq!(decision.pool_index, 0);
        // Shares so far: 3 + 2 = 5; normalized both at... v0=1, v1=2 —
        // pool 0 owed. Continue: pool 0 serves 6 more (a0=9, v0=3, lead 1).
        for _ in 0..5 {
            s.record_accepted(0);
            assert_eq!(s.rotation_due(0, now), None);
        }
        s.record_accepted(0);
        let decision = s
            .rotation_due(0, now)
            .expect("second pool-0 segment complete");
        assert_eq!(decision.pool_index, 1);
        // Segment shares 3+6=9 on pool 0 vs 2 on pool 1; the next pool 1
        // segment must restore the ratio (it serves until v1 - v0 >= 1,
        // v0=3 → b=4, i.e. 2 more shares on top of the 2 already served).
        s.record_accepted(1);
        s.record_accepted(1);
        let decision = s.rotation_due(1, now).expect("pool 1 catches up");
        assert_eq!(decision.pool_index, 0);
        // Long-run totals: pool0 = 9 shares, pool1 = 4 shares → ratio
        // drifting toward 3:1? 9:4 vs 3:1 — the law is self-correcting;
        // assert the invariant that matters: normalized services stay
        // within one quantum of each other at rotation boundaries.
        let v0 = s.accepted(0) as f64 / 3.0;
        let v1 = s.accepted(1) as f64 / 1.0;
        assert!(
            (v0 - v1).abs() <= 1.0 + 1e-9,
            "normalized services within one quantum: v0={v0} v1={v1}"
        );
    }

    #[test]
    fn long_run_convergence_to_quota_ratio_is_exact_integers() {
        // Simulate many segments with the pure quantum law (interval 0)
        // and assert cumulative accepted counts converge to the quota
        // ratio exactly (integer proportions).
        for (w0, w1) in [(1u32, 1u32), (3, 1), (7, 3), (2, 5)] {
            let mut s = sched(&[w0, w1]);
            let now = Instant::now();
            let mut current = 0usize;
            // Cap iterations; each iteration is one accepted share plus
            // rotation evaluation.
            for _ in 0..20_000 {
                s.record_accepted(current);
                if let Some(decision) = s.rotation_due(current, now) {
                    s.note_rotation(now);
                    current = decision.pool_index;
                }
            }
            let a0 = s.accepted(0);
            let a1 = s.accepted(1);
            // Invariant: the normalized gap stays within one quantum plus
            // one share step (the loop records a share and only then
            // evaluates the rotation, so a single share can overshoot the
            // quantum boundary by its own normalized step before the
            // rotation fires). A non-converging scheduler (round-robin
            // regardless of service, or time-slicing) would let the gap
            // grow linearly with iterations.
            let normalized_gap =
                ((a0 as i128 * w1 as i128) - (a1 as i128 * w0 as i128)).unsigned_abs();
            let denom = (w0 as i128) * (w1 as i128);
            let one_share_step = (w0.max(w1)) as i128;
            let bound = (denom + one_share_step) as u128;
            assert!(
                normalized_gap <= bound,
                "quota ({w0},{w1}): normalized gap {normalized_gap}/{denom} exceeds one quantum + one share (a0={a0}, a1={a1})"
            );
            // And the ratio is material: both pools served.
            assert!(a0 > 100 && a1 > 100, "both pools must receive shares");
        }
    }

    #[test]
    fn tie_breaks_to_lowest_index() {
        let mut s = sched(&[1, 1, 1]);
        // All zero: argmin is index 0 (matches configured priority).
        let decision = s.select_next(2);
        assert_eq!(decision.pool_index, 0);
        assert_eq!(decision.kind, QuotaDecisionKind::Failover);
    }

    #[test]
    fn explicit_failover_signal_marks_dead_immediately() {
        let mut s = sched(&[1, 1]);
        assert!(s.note_session_failure(0, true));
        assert!(!s.is_live(0));
        assert!(s.is_live(1));
    }

    #[test]
    fn ordinary_failures_mark_dead_at_threshold_only() {
        let mut s = sched(&[1, 1]);
        assert!(!s.note_session_failure(0, false));
        assert!(!s.note_session_failure(0, false));
        assert!(s.is_live(0), "two failures stay live (legacy 3-gate)");
        assert!(s.note_session_failure(0, false));
        assert!(!s.is_live(0), "third consecutive failure marks dead");
        // mark_alive clears the dead state (recovery).
        s.mark_alive(0);
        assert!(s.is_live(0));
        assert_eq!(s.snapshot().consecutive_failures[0], 0);
    }

    #[test]
    fn select_next_ignores_dead_pools_and_reweights_over_live() {
        // Three pools, pool 0 (the most under-served by far) dead → the
        // decision must go to the most under-served LIVE pool.
        let mut s = sched(&[1, 1, 1]);
        s.note_session_failure(0, true);
        s.record_accepted(1);
        s.record_accepted(1);
        s.record_accepted(2);
        // v1 = 2, v2 = 1 → pool 2 is the least served live pool.
        let decision = s.select_next(1);
        assert_eq!(decision.pool_index, 2);
        assert_eq!(decision.kind, QuotaDecisionKind::Failover);
    }

    #[test]
    fn select_next_stays_when_excluded_pool_is_only_live_one() {
        let mut s = sched(&[1, 1]);
        s.note_session_failure(1, true);
        // Pool 1 dead; failing session was on pool 0 (still live, under
        // threshold) → Stay on pool 0 like the legacy retry loop.
        let decision = s.select_next(0);
        assert_eq!(
            decision,
            QuotaDecision {
                pool_index: 0,
                kind: QuotaDecisionKind::Stay
            }
        );
    }

    #[test]
    fn all_dead_reset_retries_least_served_first() {
        let mut s = sched(&[1, 1, 1]);
        s.note_session_failure(0, true);
        s.note_session_failure(1, true);
        s.note_session_failure(2, true);
        assert!(s.snapshot().live.iter().all(|&live| !live));
        // Pool 1 accrued the most debt before dying.
        s.record_accepted(0);
        s.record_accepted(2);
        s.record_accepted(2);
        // v = (1, 0, 2) → pool 1 is the most under-served overall.
        let decision = s.select_next(0);
        assert_eq!(decision.kind, QuotaDecisionKind::AllDeadReset);
        assert_eq!(decision.pool_index, 1);
        // The reset restored every pool to live.
        assert!(s.snapshot().live.iter().all(|&live| live));
    }

    #[test]
    fn dead_pool_recovery_resumes_per_quota() {
        // (2,1) group. Pool 0 dies after serving 2 shares; pool 1 carries
        // the whole load while 0 is down; on recovery pool 0 is the most
        // under-served and receives service until it catches up.
        let mut s = sched(&[2, 1]);
        let now = Instant::now();
        s.record_accepted(0);
        s.record_accepted(0); // v0 = 1
        s.note_session_failure(0, true);

        // Pool 1 serves alone for a long stretch (dead-pool probes keep
        // returning None because they are interval-bound and — here —
        // pool 1 stays the argmin... actually pool 0 (v0=1) is argmin
        // while v1 < 1; push v1 past it).
        for _ in 0..9 {
            s.record_accepted(1); // v1 = 9 vs v0 = 1
        }
        // Recovery: pool 0 delivers work again.
        s.mark_alive(0);
        // Now pool 0 (v0 = 1) is by far the most under-served; with a
        // satisfied interval, a rotation to it is due even while pool 1 is
        // healthy (its v1 = 9 lead is ≥ one quantum).
        let decision = s
            .rotation_due(1, now + Duration::from_secs(120))
            .expect("recovered pool 0 is owed service — rotation due from healthy pool 1");
        assert_eq!(decision.pool_index, 0);
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
        // Serve pool 0 until it catches up: v0 must climb 9 → it takes 16
        // shares ((9-v0)*2); during that window no rotation away is due
        // because pool 0 stays the argmin.
        for i in 0..16 {
            s.record_accepted(0);
            assert!(
                s.rotation_due(0, now + Duration::from_secs(600 + i))
                    .is_none(),
                "recovered pool keeps the connection while it is the argmin (share {i})"
            );
        }
        // v0 = (2+16)/2 = 9 = v1 — caught up; neither is over-served by a
        // quantum, so no rotation either way.
        assert_eq!(s.rotation_due(0, now + Duration::from_secs(700)), None);
    }

    #[test]
    fn rotation_interval_bounds_live_rotations() {
        let mut s = sched_timed(&[1, 1], Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        s.record_accepted(0);
        // Quantum met, but no rotation has ever happened → allowed at t0?
        // Yes: last_rotation_at is None (first rotation is unbounded).
        assert!(s.rotation_due(0, t0).is_some());

        s.note_rotation(t0);
        s.record_accepted(0); // fresh quantum debt on pool 0
        assert!(
            s.rotation_due(0, t0 + Duration::from_secs(59)).is_none(),
            "rotation interval not elapsed"
        );
        let decision = s
            .rotation_due(0, t0 + Duration::from_secs(60))
            .expect("interval elapsed");
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
    }

    #[test]
    fn zero_interval_keeps_pure_quantum_law_for_live_targets() {
        let mut s = sched_timed(&[1, 1], Duration::from_secs(0), Duration::from_secs(120));
        let t0 = Instant::now();
        s.note_rotation(t0);
        s.record_accepted(0);
        // Pure-law mode: the share quantum alone gates a live rotation.
        let decision = s
            .rotation_due(0, t0 + Duration::from_millis(1))
            .expect("rotation_min_interval=0 must let the quantum law rotate immediately");
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
    }

    #[test]
    fn dead_probes_keep_a_hard_interval_even_in_pure_law_mode() {
        // A dead most-under-served pool is probed at dead_retry cadence
        // even when the live rotation interval is 0 — a probe with no
        // cadence would hammer a down pool per accepted share. The QR-01
        // backoff only ever LENGTHENS the wait: the pre-seeded failed
        // probe below (failures=1) doubles the cadence to 240 s.
        let mut s = sched_timed(&[1, 1], Duration::from_secs(0), Duration::from_secs(120));
        let t0 = Instant::now();
        s.record_accepted(0);
        s.record_accepted(0);
        s.note_session_failure(1, true); // pool 1 dead AND most under-served
        s.note_dead_probe(1, t0);
        s.note_rotation(t0);
        assert!(s.rotation_due(0, t0 + Duration::from_secs(119)).is_none());
        assert!(s.rotation_due(0, t0 + Duration::from_secs(239)).is_none());
        let decision = s
            .rotation_due(0, t0 + Duration::from_secs(240))
            .expect("dead probe due (base cadence x2 backoff after one failed probe)");
        assert_eq!(decision.kind, QuotaDecisionKind::DeadPoolProbe);
        assert_eq!(decision.pool_index, 1);
    }

    #[test]
    fn dead_pool_probe_does_not_require_share_debt() {
        let mut s = sched_timed(&[1, 1], Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        for _ in 0..10 {
            s.record_accepted(0);
        }
        s.note_session_failure(0, true);
        let decision = s
            .rotation_due(1, t0)
            .expect("availability is independent of debt");
        assert_eq!(decision.pool_index, 0);
        assert_eq!(decision.kind, QuotaDecisionKind::DeadPoolProbe);
    }

    #[test]
    fn qr01_probe_backoff_doubles_per_failed_probe_and_caps_at_16x() {
        // QR-01: with a healthy current session, each consecutive failed
        // probe doubles the pool's next wait, capped at 16x the base
        // cadence (120 s -> 32 min at defaults). Boundaries are measured
        // from each probe's own timestamp.
        let mut s = sched_timed(&[1, 1], Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        s.note_session_failure(1, true);
        let waits = [
            Duration::from_secs(120),  // failures=0: first probe at base
            Duration::from_secs(240),  // failures=1
            Duration::from_secs(480),  // failures=2
            Duration::from_secs(960),  // failures=3
            Duration::from_secs(1920), // failures=4 (cap)
            Duration::from_secs(1920), // failures=5 (still the cap)
        ];
        let mut last_probe = t0;
        for (index, wait) in waits.iter().enumerate() {
            assert_eq!(
                s.dead_probe_failures(1),
                index.min(5) as u32,
                "failure counter at step {index}"
            );
            let boundary = last_probe + *wait;
            let just_before = boundary - Duration::from_secs(1);
            if index > 0 {
                assert!(
                    s.rotation_due(0, just_before).is_none(),
                    "step {index}: probe must wait the backoff interval"
                );
            }
            let decision = s
                .rotation_due(0, boundary)
                .unwrap_or_else(|| panic!("step {index}: probe due at the backoff interval"));
            assert_eq!(decision.pool_index, 1);
            s.note_dead_probe(1, boundary);
            s.note_rotation(boundary);
            last_probe = boundary;
        }
    }

    #[test]
    fn qr01_nothing_to_protect_fast_path_uses_base_cadence() {
        // QR-01: when the CURRENT pool is itself dead there is no healthy
        // session to protect, so backoff does not apply — the dead peer
        // is probed at the base cadence for pure recovery gain.
        let mut s = sched_timed(&[1, 1], Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        s.note_session_failure(0, true);
        s.note_session_failure(1, true); // current pool dead too
        // Burn the backoff in: five consecutive failed probes of pool 0
        // would normally push its wait to the 16x cap.
        for step in 0..5 {
            s.note_dead_probe(0, t0 + Duration::from_secs(step));
        }
        assert_eq!(s.dead_probe_failures(0), 5);
        // With current dead, pool 0 is eligible again after just the BASE
        // cadence since its last probe (t0+4), not the 16x cap.
        let decision = s
            .rotation_due(1, t0 + Duration::from_secs(4) + Duration::from_secs(120))
            .expect("base cadence applies with nothing to protect");
        assert_eq!(decision.pool_index, 0);
    }

    #[test]
    fn qr01_mark_alive_resets_probe_backoff() {
        let mut s = sched_timed(&[1, 1], Duration::from_secs(60), Duration::from_secs(120));
        let t0 = Instant::now();
        s.note_session_failure(1, true);
        for step in 0..5 {
            s.note_dead_probe(1, t0 + Duration::from_secs(step));
        }
        assert_eq!(s.dead_probe_failures(1), 5);
        s.mark_alive(1);
        assert_eq!(s.dead_probe_failures(1), 0, "recovery clears the backoff");
        assert!(s.is_live(1));
    }

    #[test]
    fn multiple_dead_pools_are_probed_fairly_despite_equal_zero_debt() {
        // QR-01 law: alternation among eligible dead pools is preserved
        // (least-recently-tried first), but each failed probe doubles that
        // pool's next wait (capped 16x), so two permanently-dead pools are
        // probed on a stretching ladder instead of every base cadence:
        //   P0@0 (f1, next 240) · P1@120 (f1, next 360) · P0@240 (f2,
        //   next 720) · P1@360 (f2, next 840) · gaps @480/600 · P0@720
        //   (f3, next 1680) · P1@840 (f3, next 1800) · gaps @960..1320.
        let mut s = sched_timed(
            &[1, 1, 1],
            Duration::from_secs(60),
            Duration::from_secs(120),
        );
        let t0 = Instant::now();
        s.note_session_failure(0, true);
        s.note_session_failure(1, true);
        let mut probes = Vec::new();
        for cycle in 0..12 {
            s.record_accepted(2);
            let now = t0 + Duration::from_secs(cycle * 120);
            if let Some(decision) = s.rotation_due(2, now) {
                probes.push(decision.pool_index);
                s.note_dead_probe(decision.pool_index, now);
                s.note_rotation(now);
                s.note_session_failure(decision.pool_index, true);
                assert_eq!(s.select_next(decision.pool_index).pool_index, 2);
            }
        }
        assert_eq!(probes, vec![0, 1, 0, 1, 0, 1]);
        s.mark_alive(1);
        let decision = s
            .rotation_due(2, t0 + Duration::from_secs(1680))
            .unwrap();
        // The remaining dead pool may be probed; failover then chooses the
        // recovered live pool with retained debt instead of losing its quota.
        assert_eq!(decision.pool_index, 0);
        assert_eq!(s.select_next(0).pool_index, 1);
    }

    #[test]
    fn cooling_dead_probe_does_not_block_live_weighted_rotation() {
        let mut s = sched_timed(
            &[1, 1, 1],
            Duration::from_secs(60),
            Duration::from_secs(120),
        );
        let t0 = Instant::now();
        s.note_session_failure(0, true);
        s.note_dead_probe(0, t0);
        s.note_rotation(t0);
        for _ in 0..10 {
            s.record_accepted(1);
        }
        let decision = s.rotation_due(1, t0 + Duration::from_secs(60)).unwrap();
        assert_eq!(decision.pool_index, 2);
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
    }

    #[test]
    fn large_weights_use_exact_integer_math() {
        // u32::MAX weights would overflow naive u64 cross-multiplication
        // of accepted counts; u128 internally keeps comparisons exact.
        let mut s = sched(&[u32::MAX, u32::MAX - 1]);
        let now = Instant::now();
        for _ in 0..(1 << 20) {
            s.record_accepted(0);
        }
        for _ in 0..(1 << 20) {
            s.record_accepted(1);
        }
        // v0 = 2^20/MAX < v1 = 2^20/(MAX-1): pool 0 strictly less served
        // even though a naive u64 multiply of (2^20 * u32::MAX) fits —
        // pin the exactness property at the boundary anyway.
        let decision = s.select_next(1);
        assert_eq!(decision.pool_index, 0);
    }

    #[test]
    fn scaled_equal_quotas_rotate_after_one_accept_and_preserve_public_weights() {
        for weights in [[1, 1], [1_000_000, 1_000_000], [u32::MAX, u32::MAX]] {
            let mut s = sched(&weights);
            s.record_accepted(0);
            let decision = s.rotation_due(0, Instant::now()).unwrap();
            assert_eq!(decision.pool_index, 1, "weights={weights:?}");
            assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
            assert_eq!(s.weight(0), weights[0]);
            assert_eq!(s.weight(1), weights[1]);
            assert_eq!(s.snapshot().weights, weights);
            assert_eq!(s.snapshot().accepted_shares, vec![1, 0]);
        }
    }

    #[test]
    fn scaled_weights_keep_decisions_across_failures_recovery_and_time() {
        for weights in [vec![1, 1], vec![1, 2, 3], vec![6, 10, 15]] {
            for factor in [2, 19, 1_000_000] {
                let scaled: Vec<_> = weights.iter().map(|weight| weight * factor).collect();
                for interval in [Duration::ZERO, Duration::from_secs(3)] {
                    let mut base = sched_timed(&weights, interval, Duration::from_secs(7));
                    let mut other = sched_timed(&scaled, interval, Duration::from_secs(7));
                    let start = Instant::now();
                    let mut current = 0;

                    for tick in 0..300 {
                        let now = start + Duration::from_millis(tick * 500);
                        match tick {
                            11..=13 => {
                                assert_eq!(
                                    base.note_session_failure(1, false),
                                    other.note_session_failure(1, false)
                                );
                            }
                            23 if weights.len() == 3 => {
                                base.note_session_failure(2, true);
                                other.note_session_failure(2, true);
                            }
                            35 => {
                                base.mark_alive(1);
                                other.mark_alive(1);
                            }
                            45 if weights.len() == 3 => {
                                base.mark_alive(2);
                                other.mark_alive(2);
                            }
                            73 => {
                                for index in 0..weights.len() {
                                    base.note_session_failure(index, true);
                                    other.note_session_failure(index, true);
                                }
                                let decision = base.select_next(current);
                                assert_eq!(decision, other.select_next(current));
                                assert_eq!(decision.kind, QuotaDecisionKind::AllDeadReset);
                                current = decision.pool_index;
                            }
                            80 => {
                                base.note_session_failure(0, true);
                                other.note_session_failure(0, true);
                                base.note_dead_probe(0, now);
                                other.note_dead_probe(0, now);
                            }
                            110 => {
                                base.mark_alive(0);
                                other.mark_alive(0);
                            }
                            _ => {}
                        }

                        if !base.is_live(current) {
                            let decision = base.select_next(current);
                            assert_eq!(decision, other.select_next(current));
                            current = decision.pool_index;
                        }
                        for _ in 0..=u64::from(tick % 5 == 0) {
                            base.record_accepted(current);
                            other.record_accepted(current);
                        }
                        let decision = base.rotation_due(current, now);
                        assert_eq!(
                            decision,
                            other.rotation_due(current, now),
                            "weights={weights:?}, factor={factor}, tick={tick}, interval={interval:?}"
                        );
                        if let Some(decision) = decision {
                            base.note_rotation(now);
                            other.note_rotation(now);
                            if decision.kind == QuotaDecisionKind::DeadPoolProbe {
                                base.note_dead_probe(decision.pool_index, now);
                                other.note_dead_probe(decision.pool_index, now);
                                // Keep this simulated endpoint down until its
                                // explicit recovery event; resume live service.
                                base.note_session_failure(decision.pool_index, true);
                                other.note_session_failure(decision.pool_index, true);
                                let next = base.select_next(decision.pool_index);
                                assert_eq!(next, other.select_next(decision.pool_index));
                                current = next.pool_index;
                            } else {
                                current = decision.pool_index;
                            }
                        }
                        let a = base.snapshot();
                        let b = other.snapshot();
                        assert_eq!(a.accepted_shares, b.accepted_shares);
                        assert_eq!(a.live, b.live);
                        assert_eq!(a.consecutive_failures, b.consecutive_failures);
                        assert_eq!(a.weights, weights);
                        assert_eq!(b.weights, scaled);
                    }
                }
            }
        }
    }

    #[test]
    fn three_way_coprime_weights_keep_full_quantum_in_every_order() {
        // A one-pass decrement loop can incorrectly return 5 or 3 for
        // permutations of this vector. The true common divisor is 1.
        for weights in [
            [6, 10, 15],
            [6, 15, 10],
            [10, 6, 15],
            [10, 15, 6],
            [15, 6, 10],
            [15, 10, 6],
        ] {
            let mut s = sched(&weights);
            let now = Instant::now();
            for _ in 1..weights[0] {
                s.record_accepted(0);
                assert_eq!(s.rotation_due(0, now), None, "weights={weights:?}");
            }
            s.record_accepted(0);
            assert_eq!(s.rotation_due(0, now).unwrap().pool_index, 1);
        }
    }

    #[test]
    fn dead_pool_changes_do_not_renormalize_live_quantum() {
        let mut s = sched(&[6, 10, 15]);
        let now = Instant::now();
        s.note_session_failure(2, true);
        s.note_dead_probe(2, now);
        // The complete configuration has divisor 1. Removing pool 2
        // must not silently change the surviving [6,10] divisor to 2.
        for _ in 0..5 {
            s.record_accepted(0);
            assert_eq!(s.rotation_due(0, now), None);
        }
        s.mark_alive(2);
        assert_eq!(s.rotation_due(0, now), None);
        s.record_accepted(0);
        assert_eq!(s.rotation_due(0, now).unwrap().pool_index, 1);
    }

    #[test]
    fn maximum_weight_quantum_and_counter_products_stay_exact() {
        let mut equal = sched(&[u32::MAX, u32::MAX, u32::MAX]);
        equal.accepted = vec![u64::MAX, u64::MAX - 1, u64::MAX - 1];
        assert_eq!(equal.rotation_due(0, Instant::now()).unwrap().pool_index, 1);

        // Coprime adjacent u32 weights keep their full quantum; the
        // cross-products exceed u64 but remain exact in u128.
        let mut coprime = sched(&[u32::MAX, u32::MAX - 1]);
        coprime.accepted = vec![u64::MAX, u64::MAX];
        assert_eq!(coprime.rotation_due(0, Instant::now()), None);
        assert_eq!(
            coprime.rotation_due(1, Instant::now()).unwrap().pool_index,
            0
        );
        coprime.record_accepted(1);
        assert_eq!(coprime.accepted(1), u64::MAX, "credit still saturates");
    }

    #[test]
    fn snapshot_reflects_state() {
        let mut s = sched(&[3, 1]);
        s.record_accepted(0);
        s.note_session_failure(1, true);
        let snap = s.snapshot();
        assert_eq!(snap.weights, vec![3, 1]);
        assert_eq!(snap.accepted_shares, vec![1, 0]);
        assert_eq!(snap.live, vec![true, false]);
        assert_eq!(snap.consecutive_failures, vec![0, 1]);
    }

    #[test]
    fn weights_from_config_default_to_one_and_skip_absent_slots() {
        use crate::types::{DonationConfig, PoolConfig, StratumConfig};
        let mut config = StratumConfig {
            v1_policy: Default::default(),
            pool1: PoolConfig {
                url: "stratum+tcp://a.example:3333".into(),
                worker: "w".into(),
                password: "x".into(),
                sv2_url: None,
                protocol: None,
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: None,
            },
            pool2: Some(PoolConfig {
                url: "stratum+tcp://b.example:3333".into(),
                worker: "w".into(),
                password: "x".into(),
                sv2_url: None,
                protocol: None,
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: Some(3),
            }),
            pool3: None,
            routing_mode: "quota".into(),
            split_cycle_duration_s: 1800,
            primary_return_stability_secs: 900,
            no_notify_failover_secs: 90,
            reject_rate_failover_pct: 0,
            reject_rate_failover_min_samples: 100,
            smart_failover_enabled: false,
            smart_failover_drive: false,
            honor_fractional_difficulty: false,
            sv2_max_inbound_frame_bytes: 1_048_576,
            v1_max_inbound_line_bytes: 65_536,
            donation: DonationConfig::default(),
            version_rolling: true,
            version_rolling_mask: crate::types::default_version_rolling_mask(),
            suggest_difficulty: Some(256),
            hash_on_disconnect: true,
            experimental_sv2_ack: false,
            nominal_hashrate_ghs: 13500.0,
            sv2_extended_channel: false,
            protocol: None,
            quota_rotation_min_interval_secs: QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS,
            quota_dead_retry_secs: QUOTA_DEAD_RETRY_DEFAULT_SECS,
            quota_accounting: "accepted".to_string(),
        };
        assert_eq!(quota_weights_from_config(&config), vec![1, 3]);
        config.pool3 = Some(PoolConfig {
            url: "stratum+tcp://c.example:3333".into(),
            worker: "w".into(),
            password: "x".into(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        });
        assert_eq!(quota_weights_from_config(&config), vec![1, 3, 1]);
    }

    #[test]
    fn scheduler_default_intervals_exposed() {
        let s = sched_timed(
            &[1, 1],
            Duration::from_secs(QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS),
            Duration::from_secs(QUOTA_DEAD_RETRY_DEFAULT_SECS),
        );
        assert_eq!(s.rotation_min_interval(), Duration::from_secs(60));
        assert_eq!(s.dead_retry_interval(), Duration::from_secs(120));
    }

    // -----------------------------------------------------------------------
    // submitted_target_work mode (round-4, 2026-11-05) — the rejecting-pool
    // liveness law, its exact fixed-point units, and its orthogonality to
    // the accepted law and the QR-01 backoff.
    // -----------------------------------------------------------------------

    fn sched_work(weights: &[u32]) -> QuotaScheduler {
        sched(weights).with_accounting(QuotaAccounting::SubmittedWork)
    }

    #[test]
    fn accounting_parse_and_roundtrip() {
        assert_eq!(QuotaAccounting::parse("accepted"), Some(QuotaAccounting::Accepted));
        assert_eq!(
            QuotaAccounting::parse("submitted_work"),
            Some(QuotaAccounting::SubmittedWork)
        );
        // Case-insensitive + trimmed (the daemon trims routing modes the
        // same way before dispatch).
        assert_eq!(
            QuotaAccounting::parse("  SUBMITTED_WORK  "),
            Some(QuotaAccounting::SubmittedWork)
        );
        assert_eq!(QuotaAccounting::parse("bogus"), None);
        assert_eq!(QuotaAccounting::parse(""), None);
        assert_eq!(QuotaAccounting::default(), QuotaAccounting::Accepted);
        assert_eq!(QuotaAccounting::parse("accepted").unwrap().as_str(), "accepted");
        assert_eq!(
            QuotaAccounting::parse("submitted_work").unwrap().as_str(),
            "submitted_work"
        );
    }

    #[test]
    fn nanowork_conversion_is_exact_fixed_point_and_fail_closed() {
        assert_eq!(quota_nanowork_from_difficulty(1.0), 1_000_000_000);
        assert_eq!(quota_nanowork_from_difficulty(512.0), 512_000_000_000);
        assert_eq!(quota_nanowork_from_difficulty(0.5), 500_000_000);
        // Fractional solo-pool difficulties (0.1 at public-pool.io) charge
        // exactly 1e8 nanounits.
        assert_eq!(quota_nanowork_from_difficulty(0.1), 100_000_000);
        // Garbage difficulty evidence never mints credit (fail-closed).
        assert_eq!(quota_nanowork_from_difficulty(0.0), 0);
        assert_eq!(quota_nanowork_from_difficulty(-512.0), 0);
        assert_eq!(quota_nanowork_from_difficulty(f64::NAN), 0);
        // Non-finite is parse-refused garbage (the wire parser rejects it
        // before a share can exist); finite-but-absurd saturates at the
        // cap — a hostile difficulty cannot overflow the accumulator and
        // cannot mint MORE than the cap.
        assert_eq!(quota_nanowork_from_difficulty(f64::INFINITY), 0);
        assert_eq!(
            quota_nanowork_from_difficulty(1e300),
            QUOTA_WORK_ACCUMULATOR_MAX
        );
    }

    #[test]
    fn rejecting_pool_accrues_credit_and_rotates_only_in_work_mode() {
        // The documented starvation, replayed in miniature: pool 0 is live,
        // delivers work, completes writes — and REJECTS every submission.
        // One difficulty-1.0 write is one full quantum with 1:1 weights.
        let now = Instant::now();
        let mut work_mode = sched_work(&[1, 1]);
        work_mode.record_submitted_work(0, 1.0);
        work_mode.record_rejected(0);
        let decision = work_mode
            .rotation_due(0, now)
            .expect("work credit must rotate the rejecting pool off the route");
        assert_eq!(decision.pool_index, 1);
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);

        // Control — identical events under the default accepted law never
        // rotate: rejects accrue no credit (the defect this mode closes).
        let mut accepted_mode = sched(&[1, 1]);
        accepted_mode.record_submitted_work(0, 1.0);
        accepted_mode.record_rejected(0);
        assert_eq!(
            accepted_mode.rotation_due(0, now),
            None,
            "accepted accounting must keep the rejecting pool starved-in-rotation \
             (default-off opt-in is the shipped policy)"
        );
    }

    #[test]
    fn both_accountings_are_recorded_in_both_modes() {
        // Mode selects the DRIVER, never the recording — the paired
        // telemetry law.
        let mut accepted_mode = sched(&[1, 1]);
        accepted_mode.record_accepted(0);
        accepted_mode.record_rejected(0);
        accepted_mode.record_submitted_work(0, 1.0);
        let snap = accepted_mode.snapshot();
        assert_eq!(snap.accounting, QuotaAccounting::Accepted);
        assert_eq!(snap.accepted_shares, vec![1, 0]);
        assert_eq!(snap.rejected_shares, vec![1, 0]);
        assert_eq!(snap.submitted_target_work, vec![1_000_000_000, 0]);

        let mut work_mode = sched_work(&[1, 1]);
        work_mode.record_accepted(1);
        work_mode.record_rejected(1);
        work_mode.record_submitted_work(1, 512.0);
        let snap = work_mode.snapshot();
        assert_eq!(snap.accounting, QuotaAccounting::SubmittedWork);
        assert_eq!(snap.accepted_shares, vec![0, 1]);
        assert_eq!(snap.rejected_shares, vec![0, 1]);
        assert_eq!(snap.submitted_target_work, vec![0, 512_000_000_000]);
        assert_eq!(work_mode.accepted(1), 1);
        assert_eq!(work_mode.rejected(1), 1);
        assert_eq!(work_mode.submitted_target_work(1), 512_000_000_000);
    }

    #[test]
    fn accepted_counts_do_not_drive_selection_in_work_mode() {
        // 100 accepted shares on pool 0 are invisible to the work-mode
        // service vector: with no work charged anywhere, both pools sit at
        // zero service and nothing rotates either way.
        let mut s = sched_work(&[1, 1]);
        let now = Instant::now();
        for _ in 0..100 {
            s.record_accepted(0);
        }
        assert_eq!(s.rotation_due(0, now), None);
        assert_eq!(s.rotation_due(1, now), None, "pool 1 has no work lead either");
        // The reverse control: 100 accepted on pool 0 DO rotate under the
        // default law.
        let mut accepted_mode = sched(&[1, 1]);
        for _ in 0..100 {
            accepted_mode.record_accepted(0);
        }
        assert_eq!(accepted_mode.rotation_due(0, now).unwrap().pool_index, 1);
    }

    #[test]
    fn work_mode_quantum_is_scale_invariant_over_gcd_weights() {
        // (2,2) vs (1,1): the GCD keeps the operator's RATIO contract, and
        // the normalized quantum 1/g shrinks with the common factor — so
        // (2,2) rotates after ONE difficulty-1.0 share exactly like (1,1)
        // (the same scale-invariance the accepted law pins for scaled
        // equal quotas; a common factor must not silently enlarge the
        // batching segment).
        let mut s = sched_work(&[2, 2]);
        let now = Instant::now();
        assert_eq!(s.rotation_due(0, now), None, "no work charged yet");
        s.record_submitted_work(0, 1.0);
        let decision = s.rotation_due(0, now).expect("one unit share is one (2,2) quantum");
        assert_eq!(decision.pool_index, 1);
        // Charges are sub-unit granular: with 1:1 weights the quantum is
        // one difficulty-1.0 share, so FOUR fractional 0.25-difficulty
        // shares accrue it exactly (3 do not) — solo-pool fractional
        // difficulties participate in the law without f64 accumulation.
        let mut fractional = sched_work(&[1, 1]);
        for _ in 0..3 {
            fractional.record_submitted_work(0, 0.25);
        }
        assert_eq!(
            fractional.rotation_due(0, now),
            None,
            "0.75 units of work is below the one-unit quantum"
        );
        fractional.record_submitted_work(0, 0.25);
        assert_eq!(
            fractional.rotation_due(0, now).unwrap().pool_index,
            1,
            "4 x 0.25 == exactly one unit share of expected work"
        );
    }

    #[test]
    fn mixed_targets_normalize_by_expected_work() {
        // The red-team's mixed-target case (256 vs 512K class): service is
        // expected WORK, not share counts — two 256-shares equal one
        // 512-share. The quantum is one difficulty-1.0 share of normalized
        // over-service. Traced exactly:
        let mut s = sched_work(&[1, 1]);
        let now = Instant::now();
        // One 256-share on pool 0 vs nothing on pool 1: a full quantum of
        // lead → rotate to pool 1.
        s.record_submitted_work(0, 256.0);
        assert_eq!(s.rotation_due(0, now).unwrap().pool_index, 1);
        // Pool 1 answers with one 256-share: exact balance — no rotation
        // due in either direction.
        s.record_submitted_work(1, 256.0);
        assert_eq!(s.rotation_due(0, now), None);
        assert_eq!(s.rotation_due(1, now), None);
        // Pool 0 doubles its charge (two 256-shares total): over-served →
        // rotate to pool 1; pool 1 itself is the owed target, not due.
        s.record_submitted_work(0, 256.0);
        assert_eq!(s.rotation_due(0, now).unwrap().pool_index, 1);
        assert_eq!(
            s.rotation_due(1, now),
            None,
            "pool 1 is the under-served target, not an over-served current"
        );
        // One 512-share on pool 1 lands exactly 512e9 nanounits — the
        // same expected work as TWO 256-shares (integer-exact, no f64
        // accumulation drift): pool 0 becomes the owed side.
        s.record_submitted_work(1, 512.0);
        assert_eq!(s.rotation_due(1, now).unwrap().pool_index, 0);
        assert_eq!(s.rotation_due(0, now), None);
        assert_eq!(
            s.snapshot().submitted_target_work,
            vec![512_000_000_000, 768_000_000_000]
        );
    }

    #[test]
    fn work_mode_long_run_convergence_tracks_expected_work() {
        // Two pools at FIXED difficulties 256 and 512, weights (1,1): the
        // work-mode law must serve them EQUAL expected work — i.e. the
        // low-difficulty pool receives ~2x the share count (the operator
        // contract shift the mode documents).
        for (d0, d1) in [(256.0, 512.0), (1.0, 1.0), (512.0, 256.0)] {
            let mut s = sched_work(&[1, 1]);
            let now = Instant::now();
            let per_share = [d0, d1];
            let mut current = 0usize;
            let mut counts = [0u64; 2];
            for _ in 0..20_000 {
                s.record_submitted_work(current, per_share[current]);
                counts[current] += 1;
                if let Some(decision) = s.rotation_due(current, now) {
                    s.note_rotation(now);
                    current = decision.pool_index;
                }
            }
            let work = [
                s.submitted_target_work(0) as f64,
                s.submitted_target_work(1) as f64,
            ];
            let ratio = work[0] / work[1];
            assert!(
                (ratio - 1.0).abs() < 0.05,
                "difficulties ({d0},{d1}): work ratio {ratio} must converge to 1:1"
            );
            let share_ratio = counts[0] as f64 / counts[1] as f64;
            let expected_share_ratio = d1 / d0;
            assert!(
                (share_ratio / expected_share_ratio - 1.0).abs() < 0.05,
                "difficulties ({d0},{d1}): share ratio {share_ratio} must invert to \
                 expected work (target {expected_share_ratio})"
            );
        }
    }

    #[test]
    fn work_mode_scaled_weights_keep_decisions_identical() {
        // The GCD quantum over CONFIGURED weights must stay
        // scale-invariant in work mode too (same law the accepted mode
        // pins) — a common factor cannot change rotation timing.
        for weights in [[1u32, 1u32], [3, 1], [6, 10]] {
            for factor in [1u32, 1_000] {
                let scaled: Vec<u32> = weights.iter().map(|w| w * factor).collect();
                let mut base = sched_work(&weights);
                let mut other = sched_work(&scaled);
                let now = Instant::now();
                let mut base_current = 0;
                let mut other_current = 0;
                for step in 0..500 {
                    let difficulty = match step % 4 {
                        0 => 1.0,
                        1 => 256.0,
                        2 => 0.5,
                        _ => 512.0,
                    };
                    base.record_submitted_work(base_current, difficulty);
                    other.record_submitted_work(other_current, difficulty);
                    let base_decision = base.rotation_due(base_current, now);
                    let other_decision = other.rotation_due(other_current, now);
                    assert_eq!(
                        base_decision.is_some(),
                        other_decision.is_some(),
                        "weights={weights:?} factor={factor} step={step}"
                    );
                    if let Some(decision) = base_decision {
                        assert_eq!(decision.pool_index, other_decision.unwrap().pool_index);
                        base.note_rotation(now);
                        other.note_rotation(now);
                        base_current = decision.pool_index;
                        other_current = decision.pool_index;
                    }
                }
            }
        }
    }

    #[test]
    fn work_mode_ignores_accepts_for_quantum_but_keeps_liveness_math_exact() {
        // (3,1) in work mode: pool 0's quantum is 3 difficulty-1 shares
        // (w_c·w_t/g = 3), pool 1's is... 1·3/1 = 3? No — check the exact
        // law the way the accepted (3,1) test does: pool 0 rotates away at
        // 3 unit shares; pool 1 catches up at 2 unit shares (v1 climbs a
        // unit per share, v0 per 3).
        let mut s = sched_work(&[3, 1]);
        let now = Instant::now();
        s.record_submitted_work(0, 1.0);
        s.record_submitted_work(0, 1.0);
        assert_eq!(s.rotation_due(0, now), None, "two of three quantum units served");
        s.record_submitted_work(0, 1.0);
        assert_eq!(s.rotation_due(0, now).unwrap().pool_index, 1);
        s.record_submitted_work(1, 1.0);
        assert_eq!(s.rotation_due(1, now), None, "one unit below the catch-up quantum");
        s.record_submitted_work(1, 1.0);
        assert_eq!(s.rotation_due(1, now).unwrap().pool_index, 0);
    }

    #[test]
    fn work_accumulator_saturates_at_cap_with_exact_comparisons() {
        // The no-overflow proof under adversarial extremes: u32::MAX
        // weights AND accumulators pinned at the 2^96-1 cap. Every u128
        // cross-product stays below 2^128 — no panic, no wrap — and the
        // saturated pool reads as maximally served.
        let mut s = sched_work(&[u32::MAX, u32::MAX - 1, 1]);
        s.submitted_work = vec![QUOTA_WORK_ACCUMULATOR_MAX, QUOTA_WORK_ACCUMULATOR_MAX - 1, 0];
        // v_0 = CAP/(2^32-1) < v_1 = (CAP-1)/(2^32-2): the u128 comparison
        // CAP·(2^32-2) < (CAP-1)·(2^32-1) is exact — u64 math would wrap
        // at 2^64 and order these pools arbitrarily.
        let decision = s.select_next(2);
        assert_eq!(decision.pool_index, 0);
        // The maximal product (2^96-1)·(2^32-1) sits one u128 below
        // overflow; the quantum term added to the other side must stay
        // exact too — this is the arithmetic corner of the module proof.
        let mut equal = sched_work(&[u32::MAX, 1]);
        equal.submitted_work = vec![QUOTA_WORK_ACCUMULATOR_MAX, QUOTA_WORK_ACCUMULATOR_MAX];
        let decision = equal
            .rotation_due(1, Instant::now())
            .expect("max product compared exactly in u128");
        assert_eq!(decision.pool_index, 0);
        // Saturating add keeps the cap invariant through further charges
        // (finite-but-absurd difficulty saturates; non-finite charges 0).
        s.record_submitted_work(0, 1e300);
        assert_eq!(s.submitted_target_work(0), QUOTA_WORK_ACCUMULATOR_MAX);
    }

    #[test]
    fn garbage_difficulty_charges_zero_work() {
        // Partial/unknown/garbage write evidence NEVER charges credit —
        // the scheduler's fail-closed floor beneath the client's
        // charge-only-on-complete-write rule.
        let mut s = sched_work(&[1, 1]);
        let now = Instant::now();
        for garbage in [0.0, -1.0, f64::NAN, -f64::INFINITY] {
            s.record_submitted_work(0, garbage);
        }
        assert_eq!(s.submitted_target_work(0), 0);
        assert_eq!(s.rotation_due(0, now), None, "no credit was minted");
    }

    #[test]
    fn qr01_backoff_is_orthogonal_to_work_mode() {
        // A rejecting-but-writing pool accrues credit under work mode, so
        // it stays LIVE and the dead-probe path never involves it; a DEAD
        // third pool still gets the QR-01 backoff ladder under the work
        // law exactly as under the accepted law.
        let mut work_mode = sched_timed(&[1, 1, 1], Duration::from_secs(0), Duration::from_secs(120))
            .with_accounting(QuotaAccounting::SubmittedWork);
        let mut accepted_mode = sched_timed(&[1, 1, 1], Duration::from_secs(0), Duration::from_secs(120));
        let t0 = Instant::now();
        for s in [&mut work_mode, &mut accepted_mode] {
            s.note_session_failure(2, true); // pool 2 is genuinely DEAD
            s.note_dead_probe(2, t0); // one failed probe → backoff x2 (240 s)
        }
        // The rejecting pool 0 completes writes (work mode only) and
        // stays live throughout.
        work_mode.record_submitted_work(0, 1.0);
        work_mode.record_rejected(0);
        assert!(work_mode.is_live(0), "a writing pool never enters the dead-probe path");
        // Before the probe boundary the work mode may lawfully propose a
        // live fairness rotation (that is the fix working) — but never a
        // probe of the dead pool, and never anything involving pool 0
        // losing liveness.
        for t in [119u64, 239] {
            if let Some(decision) = work_mode.rotation_due(0, t0 + Duration::from_secs(t)) {
                assert_ne!(
                    decision.kind,
                    QuotaDecisionKind::DeadPoolProbe,
                    "the dead pool is cooling down its QR-01 backoff at t={t}"
                );
                assert_eq!(decision.pool_index, 1, "rotation target is the live under-served pool");
            }
        }
        // The dead-probe CADENCE itself is mode-independent: both laws
        // propose probing pool 2 at exactly the 240 s backoff boundary and
        // nothing earlier.
        for t in [119u64, 239] {
            assert_eq!(
                accepted_mode.rotation_due(0, t0 + Duration::from_secs(t)),
                None,
                "accepted law: nothing due before the probe boundary"
            );
        }
        let accepted_probe = accepted_mode
            .rotation_due(0, t0 + Duration::from_secs(240))
            .expect("probe due at the backoff interval (accepted law)");
        assert_eq!(accepted_probe.kind, QuotaDecisionKind::DeadPoolProbe);
        assert_eq!(accepted_probe.pool_index, 2);
        let work_probe = work_mode
            .rotation_due(0, t0 + Duration::from_secs(240))
            .expect("probe due at the same backoff boundary (work law)");
        assert_eq!(work_probe.kind, QuotaDecisionKind::DeadPoolProbe);
        assert_eq!(work_probe.pool_index, 2);
        // After the probe executes and fails again, the next work-mode
        // decision for the healthy route is the fairness rotation to the
        // under-served LIVE pool 1 — the rejecting-but-writing pool 0
        // gives the route up, the dead pool keeps its ladder.
        work_mode.note_dead_probe(2, t0 + Duration::from_secs(240));
        work_mode.note_rotation(t0 + Duration::from_secs(240));
        work_mode.note_session_failure(2, true);
        let decision = work_mode
            .rotation_due(0, t0 + Duration::from_secs(240))
            .expect("work credit rotates the rejecting pool off the route");
        assert_eq!(decision.kind, QuotaDecisionKind::Rotation);
        assert_eq!(decision.pool_index, 1);
    }

    #[test]
    fn snapshot_carries_paired_accounting_columns() {
        // The mandatory paired telemetry: a dashboard reading only the
        // snapshot must see accepted, rejected, AND submitted work side by
        // side — the 0%-conversion pool must be visible.
        let mut s = sched_work(&[2, 1]);
        s.record_submitted_work(0, 1.0);
        s.record_submitted_work(0, 1.0);
        s.record_rejected(0);
        s.record_rejected(0);
        s.record_accepted(1);
        s.record_submitted_work(1, 4.0);
        let snap = s.snapshot();
        assert_eq!(snap.accounting, QuotaAccounting::SubmittedWork);
        assert_eq!(snap.weights, vec![2, 1]);
        assert_eq!(snap.accepted_shares, vec![0, 1]);
        assert_eq!(snap.rejected_shares, vec![2, 0]);
        assert_eq!(snap.submitted_target_work, vec![2_000_000_000, 4_000_000_000]);
        // Pool 0's conversion ratio is 0 accepted / 2e9 nanounits —
        // visible without synthesizing anything.
        assert_eq!(snap.accepted_shares[0], 0);
        assert!(snap.submitted_target_work[0] > 0);
    }

    #[test]
    fn live_pool_director_keeps_unchanged_and_uses_monotonic_ids() {
        let mut director = LivePoolDirector::new();
        let a = LivePoolEndpoint {
            url: "stratum+tcp://pool-a.example:3333".into(),
            worker: "alice.rig1".into(),
            password: "x".into(),
            priority: 0,
        };
        let b = LivePoolEndpoint {
            url: "stratum+tcp://pool-b.example:3333".into(),
            worker: "alice.rig1".into(),
            password: "x".into(),
            priority: 1,
        };
        let c = LivePoolEndpoint {
            url: "stratum+tcp://pool-c.example:3333".into(),
            worker: "alice.rig1".into(),
            password: "x".into(),
            priority: 1,
        };

        let first = director.reconcile(vec![a.clone(), b.clone()]);
        assert_eq!(first.generation, 1);
        assert_eq!(first.started_ids(), vec![1, 2]);
        assert!(first.kept_ids().is_empty());
        assert!(first.stopped_ids().is_empty());

        // Replace pool B with pool C: pool A MUST stay on ID 1, pool B (ID 2)
        // stops, and pool C receives fresh monotonic ID 3 (never reusing ID 2).
        let second = director.reconcile(vec![a.clone(), c.clone()]);
        assert_eq!(second.generation, 2);
        assert_eq!(second.kept_ids(), vec![1]);
        assert_eq!(second.stopped_ids(), vec![2]);
        assert_eq!(second.started_ids(), vec![3]);

        // Re-adding pool B later allocates ID 4 (never reuses retired ID 2).
        let third = director.reconcile(vec![a, b]);
        assert_eq!(third.kept_ids(), vec![1]);
        assert_eq!(third.stopped_ids(), vec![3]);
        assert_eq!(third.started_ids(), vec![4]);
    }

    #[test]
    fn nonblocking_send_and_bounded_drain_prevent_abba_deadlock() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u64>(2);
        assert!(try_send_nonblocking(&tx, 10));
        assert!(try_send_nonblocking(&tx, 20));
        // Channel full: try_send returns false immediately instead of blocking.
        assert!(!try_send_nonblocking(&tx, 30));

        // Bounded drain caps work per tick so low-diff floods cannot starve the loop.
        assert_eq!(drain_bounded_nonces(&mut rx, 1), 1);
        assert_eq!(drain_bounded_nonces(&mut rx, 8), 1);
        assert_eq!(drain_bounded_nonces(&mut rx, 8), 0);
    }
}

// ---------------------------------------------------------------------------
// Live Diff Pool Director (#8 P0-3): Keep/Stop/Start + Monotonic Pool IDs
// ---------------------------------------------------------------------------

/// Default upper bound on queued nonces drained per scheduler tick to prevent
/// AB-BA lock/channel deadlocks under very low-difficulty pools.
pub const MAX_BOUNDED_NONCE_DRAIN: usize = 256;

/// Pool endpoint tuple used for live diff reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct LivePoolEndpoint {
    pub url: String,
    pub worker: String,
    pub password: String,
    pub priority: u8,
}

impl LivePoolEndpoint {
    /// Session identity key `(url, worker, password)`.
    pub fn session_key(&self) -> (&str, &str, &str) {
        (
            self.url.as_str(),
            self.worker.as_str(),
            self.password.as_str(),
        )
    }
}

/// Diff operation produced by [`LivePoolDirector::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolDirectorAction {
    Keep {
        pool_id: u64,
        endpoint: LivePoolEndpoint,
    },
    Stop {
        pool_id: u64,
        endpoint: LivePoolEndpoint,
    },
    Start {
        pool_id: u64,
        endpoint: LivePoolEndpoint,
    },
}

/// Complete diff transition for one live `/api/pools` reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolDirectorDiff {
    pub generation: u64,
    pub actions: Vec<PoolDirectorAction>,
}

impl PoolDirectorDiff {
    pub fn kept_ids(&self) -> Vec<u64> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                PoolDirectorAction::Keep { pool_id, .. } => Some(*pool_id),
                _ => None,
            })
            .collect()
    }

    pub fn stopped_ids(&self) -> Vec<u64> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                PoolDirectorAction::Stop { pool_id, .. } => Some(*pool_id),
                _ => None,
            })
            .collect()
    }

    pub fn started_ids(&self) -> Vec<u64> {
        self.actions
            .iter()
            .filter_map(|a| match a {
                PoolDirectorAction::Start { pool_id, .. } => Some(*pool_id),
                _ => None,
            })
            .collect()
    }
}

/// Stateful live multi-pool diff director.
///
/// Assigns strictly monotonic, never-reused `pool_id` values so late nonces
/// from a retired pool session can never be misattributed to a newly started
/// session, and preserves unchanged `(url, worker, password)` sessions hot
/// across `/api/pools` updates without restarting `dcentrald`.
#[derive(Debug, Clone, Default)]
pub struct LivePoolDirector {
    next_pool_id: u64,
    generation: u64,
    active: Vec<(u64, LivePoolEndpoint)>,
}

impl LivePoolDirector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_sessions(&self) -> &[(u64, LivePoolEndpoint)] {
        &self.active
    }

    /// Reconcile the live session set against `desired` endpoints.
    pub fn reconcile(&mut self, desired: Vec<LivePoolEndpoint>) -> PoolDirectorDiff {
        self.generation = self.generation.saturating_add(1);
        let mut actions = Vec::new();
        let mut next_active = Vec::with_capacity(desired.len());

        // 1. Stop any active session whose `(url, worker, password)` is absent.
        for (pool_id, existing) in &self.active {
            let key = existing.session_key();
            if !desired.iter().any(|candidate| candidate.session_key() == key) {
                actions.push(PoolDirectorAction::Stop {
                    pool_id: *pool_id,
                    endpoint: existing.clone(),
                });
            }
        }

        // 2. Keep unchanged sessions with their existing `pool_id`, or Start
        //    newly added endpoints with a fresh monotonic `pool_id`.
        for candidate in desired {
            let key = candidate.session_key();
            if let Some((existing_id, _)) = self
                .active
                .iter()
                .find(|(_, existing)| existing.session_key() == key)
            {
                let pool_id = *existing_id;
                actions.push(PoolDirectorAction::Keep {
                    pool_id,
                    endpoint: candidate.clone(),
                });
                next_active.push((pool_id, candidate));
            } else {
                self.next_pool_id = self.next_pool_id.saturating_add(1);
                let pool_id = self.next_pool_id;
                actions.push(PoolDirectorAction::Start {
                    pool_id,
                    endpoint: candidate.clone(),
                });
                next_active.push((pool_id, candidate));
            }
        }

        self.active = next_active;
        PoolDirectorDiff {
            generation: self.generation,
            actions,
        }
    }
}

/// Non-blocking channel dispatch helper guarding against AB-BA deadlocks when
/// a downstream receiver is backpressured under a low-difficulty pool storm.
#[inline]
pub fn try_send_nonblocking<T>(tx: &tokio::sync::mpsc::Sender<T>, item: T) -> bool {
    tx.try_send(item).is_ok()
}

/// Bounded non-blocking nonce/share drain guard: drains at most `max_items`
/// pending entries per tick so low-difficulty floods cannot monopolize or
/// deadlock the Stratum event loop.
pub fn drain_bounded_nonces<T>(rx: &mut tokio::sync::mpsc::Receiver<T>, max_items: usize) -> usize {
    let limit = max_items.min(MAX_BOUNDED_NONCE_DRAIN);
    let mut drained = 0usize;
    while drained < limit {
        match rx.try_recv() {
            Ok(_) => drained += 1,
            Err(_) => break,
        }
    }
    drained
}
