//! Core types shared across the stratum subsystem.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use thiserror::Error;

use crate::work_domain::{V1WorkDomain, WorkGeneration};

/// Default Stratum V1 extranonce2 byte width used when a pool omits it.
pub const DEFAULT_V1_EXTRANONCE2_SIZE: usize = 4;

/// Maximum Stratum V1 extranonce2 byte width accepted from pool input.
///
/// V1 work generation stores the extranonce2 counter in a u64 and formats it
/// into heap buffers. Wider pool-provided values cannot be represented
/// honestly and must not become allocation sizes.
pub const MAX_V1_EXTRANONCE2_SIZE: usize = 8;

/// True when a Stratum V1 pool-provided extranonce2 width is safe to use.
pub fn is_valid_v1_extranonce2_size(size: usize) -> bool {
    (1..=MAX_V1_EXTRANONCE2_SIZE).contains(&size)
}

/// Stratum subsystem error type.
#[derive(Debug, Error)]
pub enum StratumError {
    /// Pool connection failure.
    #[error("connection error: {0}")]
    Connection(String),

    /// Authentication failure (subscribe or authorize rejected).
    #[error("auth error: {0}")]
    Auth(String),

    /// Protocol parse error (malformed JSON-RPC).
    #[error("protocol error: {0}")]
    Protocol(String),

    /// I/O error on the TCP socket.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// All configured pools exhausted.
    #[error("all pools failed")]
    AllPoolsFailed,
}

/// A job template received from a pool via mining.notify.
///
/// Contains all the data needed to construct block headers and dispatch
/// work to ASIC chips. The work builder uses this to generate midstates
/// and package ASIC-ready work units.
#[derive(Debug, Clone)]
pub struct JobTemplate {
    /// Monotonic internal subscription/job identity.
    pub work_generation: WorkGeneration,

    /// Shared finite allocator for host-assembled coinbase jobs.
    ///
    /// Every clone and parallel chain draws from the same domain. V1 and
    /// ordinary SV2 Extended jobs allocate locally. SV2 Standard and already
    /// declared custom jobs carry a precomputed root instead.
    pub v1_work_domain: Option<Arc<V1WorkDomain>>,

    /// Pool-assigned unique job identifier (e.g., "bf", "1a3f")
    pub job_id: String,

    /// Previous block hash in pool byte order (32 bytes).
    /// Must be word-reversed before placing in block header.
    pub prev_block_hash: [u8; 32],

    /// First part of coinbase transaction (hex bytes).
    /// Everything before the extranonce insertion point.
    pub coinbase1: Vec<u8>,

    /// Second part of coinbase transaction (hex bytes).
    /// Everything after the extranonce insertion point.
    pub coinbase2: Vec<u8>,

    /// Merkle branch hashes for computing the merkle root.
    /// Coinbase is always leftmost leaf — branches are concatenated on the right.
    pub merkle_branches: Vec<[u8; 32]>,

    /// Block version (little-endian as received from pool).
    pub version: u32,

    /// Compact difficulty target (nbits).
    pub nbits: u32,

    /// Block timestamp (Unix epoch seconds).
    pub ntime: u32,

    /// If true, discard all pending work and switch to this job immediately.
    /// The extranonce2 counter should be reset.
    pub clean_jobs: bool,

    /// Pool-assigned share target derived from current difficulty.
    /// A share is valid if double_sha256(header) <= share_target.
    pub share_target: [u8; 32],

    /// Pool-assigned extranonce1 (unique per session).
    pub extranonce1: Vec<u8>,

    /// Size in bytes of the miner-controlled extranonce2 field.
    pub extranonce2_size: usize,

    /// Negotiated version rolling mask from mining.configure (BIP 310).
    /// 0 = no version rolling. Non-zero = ASICBoost enabled.
    /// Propagated from the Stratum client so the work dispatcher can generate
    /// distinct midstates per FPGA slot and correct version_bits for submissions.
    pub version_mask: u32,

    /// Pre-computed merkle root (32 bytes, raw SHA-256d byte order).
    /// Used by SV2 Standard Channels where the pool provides the merkle root
    /// directly (no coinbase parts or merkle branches). For V1 jobs this is
    /// [0; 32] and the WorkBuilder computes it from coinbase + branches.
    pub merkle_root: [u8; 32],

    /// Current pool-assigned difficulty for share validation.
    ///
    /// The autotuner needs the raw difficulty number (not just share_target)
    /// to compute expected nonce rates per chip:
    ///   expected_nps = freq_mhz * 1e6 * 114 / (difficulty * 2^32)
    ///
    /// Without this, the autotuner hardcodes 256 and makes wrong backoff
    /// decisions when the pool changes difficulty (e.g., 10000 → 50000).
    pub pool_difficulty: f64,
}

/// SW-11: default forward ntime-roll window, in seconds.
///
/// Host-driven ntime rolling lets a miner advance the block-header timestamp to
/// extend the per-job search space without waiting for a new `mining.notify`.
/// The roll MUST stay inside the pool's accepted window (Bitcoin consensus is
/// ±~2 h of network-adjusted time; the SW-03 pre-submit guard
/// `NTIME_VALIDITY_WINDOW_SECS = 7200` in `v1::client` is the hard reject edge).
///
/// We default the *roll* budget to a conservative 60 s forward. Stratum V1 does
/// not surface an explicit per-job ntime-roll allowance the way SV2's
/// `min_ntime`/extended-job fields do, so this is the safe house value: a few
/// nonce-ranges of headroom, far inside the ±7200 s consensus window, and small
/// enough that a clock-skewed pool will not reject a rolled share. A driver/
/// dispatcher that knows a wider pool-specific allowance can pass a larger
/// `window_secs` to [`JobTemplate::roll_ntime_within_window`] — but the helper
/// always clamps to the requested window so a rolled ntime can never leave it.
pub const DEFAULT_NTIME_ROLL_WINDOW_SECS: u32 = 60;

impl JobTemplate {
    /// True for control-only templates used to flush stale ASIC work without
    /// dispatching a new header.
    pub fn is_flush_only(&self) -> bool {
        self.clean_jobs
            && self.job_id.is_empty()
            && self.coinbase1.is_empty()
            && self.coinbase2.is_empty()
            && self.merkle_branches.is_empty()
            && self.prev_block_hash == [0u8; 32]
            && self.merkle_root == [0u8; 32]
    }

    /// SW-11: roll this job's ntime forward by `roll_secs`, **hard-bounded** to
    /// `window_secs` of the job's base ntime (pure → host-tested).
    ///
    /// Returns the ntime a work unit should be both *hashed with* and *submitted
    /// with*. The whole point of a single canonical helper is parity: the value
    /// returned here is the value the ASIC hashes AND the value that goes into
    /// `mining.submit`, so the submitted ntime can never diverge from the hashed
    /// ntime (the SW-11 parity invariant).
    ///
    /// Bounding rules (so a host roll can never produce an out-of-window, and
    /// therefore guaranteed-reject, share — see the SW-03 pre-submit guard):
    /// - `roll_secs` is clamped to `window_secs` (a request to roll further than
    ///   the window lands exactly on the window edge, never past it).
    /// - The forward roll is applied with saturating arithmetic so it can never
    ///   wrap the `u32` timestamp.
    /// - `roll_secs == 0` returns the base `ntime` unchanged — so the default
    ///   (no-roll) path is byte-identical to today's behavior.
    ///
    /// This is intentionally a *forward-only* roll: the SW-03 window is
    /// symmetric (it also catches stale backward drift), but a miner has no
    /// reason to roll a timestamp *backward*, and forward-only keeps the share
    /// monotonic with wall-clock.
    pub fn roll_ntime_within_window(&self, roll_secs: u32, window_secs: u32) -> u32 {
        let bounded_roll = roll_secs.min(window_secs);
        self.ntime.saturating_add(bounded_roll)
    }
}

/// A valid share to submit to the pool via mining.submit.
#[derive(Debug, Clone)]
pub struct ValidShare {
    /// Exact internal generation that produced this share.
    pub work_generation: WorkGeneration,

    /// Raw pool target for this exact job, independent of achieved difficulty
    /// and effective hash-target clamping.
    pub pool_target_difficulty: f64,

    /// Worker name used for authorization.
    pub worker_name: String,

    /// Job ID from the original mining.notify.
    pub job_id: String,

    /// Miner-generated extranonce2 (hex string, extranonce2_size * 2 chars).
    pub extranonce2: String,

    /// Block timestamp that produced the valid hash (hex, 8 chars).
    /// May differ from the job's ntime if ntime rolling was used.
    pub ntime: String,

    /// The 32-bit nonce that produced a valid hash (hex, 8 chars).
    pub nonce: String,

    /// Full header version bits within the negotiated mask (hex, 8 chars).
    /// Only present when version rolling (BIP 310) is active.
    /// V1 reconstructs `(job_version & !mask) | (version_bits & mask)`.
    pub version_bits: Option<String>,

    /// Full block header version (base version with rolled bits applied).
    /// Used by SV2 SubmitSharesStandard, which carries the full version.
    pub version: u32,

    /// Locally computed achieved pool difficulty for this share hash, when the
    /// dispatcher had enough header metadata to validate the exact hash.
    ///
    /// This is distinct from the pool target difficulty. A share accepted at
    /// target 8192 may have achieved difficulty much higher than 8192, but the
    /// pool target alone is only minimum/credit evidence.
    pub achieved_difficulty: Option<f64>,
}

/// Optional correlated metadata for accepted/rejected share events.
#[derive(Debug, Clone)]
pub struct ShareEventMeta {
    /// The exact share payload that was submitted to the pool.
    pub share: ValidShare,
}

/// Mining-job encoding selected explicitly for one SV2 pool endpoint.
///
/// The historical Braiins future-job flag and SRI's optional minimum time
/// have overlapping valid bytes with opposite activation semantics. A
/// connection cannot safely infer this choice from a frame or a hostname.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sv2MiningDialect {
    #[default]
    LegacyBraiins,
    SriMinNtime,
}

impl Sv2MiningDialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LegacyBraiins => "legacy_braiins",
            Self::SriMinNtime => "sri_min_ntime",
        }
    }
}

/// Pool configuration for a single pool endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Pool URL in format "stratum+tcp://host:port"
    pub url: String,

    /// Worker name (format: "username.worker_name")
    pub worker: String,

    /// Password (often "x" or empty)
    pub password: String,

    /// SV2 endpoint URL (e.g., "stratum2+tcp://v2.braiins.com:3336").
    /// An acknowledged, explicit SV2 selection uses this address in preference to `url`.
    #[serde(default)]
    pub sv2_url: Option<String>,

    /// Optional per-pool protocol hint: "sv1"/"v1", "sv2"/"v2", or "auto".
    /// A recognized per-pool choice overrides the global protocol. Auto uses V1.
    #[serde(default)]
    pub protocol: Option<String>,

    /// Explicit SV2 job layout for this endpoint. Omission preserves the
    /// historical legacy decoder; modern SRI peers require `sri_min_ntime`.
    #[serde(default)]
    pub sv2_mining_dialect: Sv2MiningDialect,

    /// User-hashrate split weight in basis points when weighted split routing is
    /// enabled. 8000 means 80.00% of user-pool mining time.
    #[serde(default)]
    pub split_bps: Option<u16>,

    /// Relative weight for DCENT's accepted-user-share-count routing
    /// (`routing_mode = "quota"`, H-04). Credit counts accepted shares,
    /// without weighting by the share target or estimating hashwork.
    /// This is DCENT policy, not established Braiins/cgminer equivalence.
    /// Unset → 1; ignored in failover mode. Must be ≥ 1 when set.
    #[serde(default)]
    pub quota: Option<u32>,
}

fn default_pool_routing_mode() -> String {
    "failover".to_string()
}

fn default_split_cycle_duration_s() -> u64 {
    1800
}

/// Minimum wall-clock seconds between two proactive quota rotations of the
/// primary connection (H-04 pool groups). Reconnect-based rotation must be
/// rate-bounded: at high share rates (a diff-256 S9 finds ~12 shares/s) a
/// per-share reconnect would destroy hashrate. `0` = pure share-quantum law
/// (rotate as soon as the current pool is over-served by one normalized
/// unit — appropriate for low share rates / high difficulty). See
/// [`crate::quota_scheduler`] for the full law and its honest bounds.
fn default_quota_rotation_min_interval_secs() -> u64 {
    crate::quota_scheduler::QUOTA_ROTATION_MIN_INTERVAL_DEFAULT_SECS
}

/// Seconds between retry probes of a dead pool in quota mode. A dead pool
/// is probed only while it is the most under-served pool overall; each
/// probe costs one bounded connect attempt. Must be ≥ 1.
fn default_quota_dead_retry_secs() -> u64 {
    crate::quota_scheduler::QUOTA_DEAD_RETRY_DEFAULT_SECS
}

/// Quota service accounting mode (`quota_accounting`, round-4 2026-11-05).
/// Default "accepted": the H-04 accepted-user-share-count law. Opt-in
/// "submitted_work": service credit is charged once per FULLY-SUCCESSFUL
/// submit write using the share's original pool target difficulty — the
/// rejecting-pool liveness fix (a live pool that rejects every submission
/// never accrues accepted credit and would otherwise hold the route
/// forever; see `crate::quota_scheduler` module docs). Both accountings are
/// always recorded; the mode selects which one drives rotation, is fixed
/// at scheduler construction (client build time — NO hot-switch; a mode
/// change resets in-memory service history; persistent state is untouched,
/// neither accounting persists today), and requires per-pool
/// accepted/rejected/submitted-work telemetry side by side (see
/// [`QuotaGroupStatus`]).
fn default_quota_accounting() -> String {
    "accepted".to_string()
}

/// Stable-primary-return anti-flap cool-down (seconds). Conservative
/// default (15 min) — far longer than any reconnect backoff cycle, so
/// the primary can never oscillate. `0` disables the feature (legacy
/// pure round-robin failover). Pool-failover robustness increment 1.
fn default_primary_return_stability_secs() -> u64 {
    900
}

/// No-`mining.notify` failover timeout (seconds). After the handshake,
/// if the pool sends no new job for this long the session is failed
/// (feeding the existing consecutive-failure/failover machinery — not
/// a parallel path). `0` disables. Pool-failover robustness increment 2.
///
/// FIX-H / H-03 (2026-11-03) — DELIBERATE DEFAULT CHANGE 300 → 90.
/// Rationale: stratum V1 pools push `mining.notify` at least every ~30 s
/// (new block / ntime refresh), so 90 s is a 3× margin over the normal
/// cadence — a legitimately-quiet pool does not trip it; meanwhile a
/// silently-dead pool (half-open TCP) previously burned the full 300 s
/// of 100 % stale hashrate while cgminer-class miners had already failed
/// over (they arm `tcp_keepidle = 45` on every pool socket and switch on
/// the first IO error). Combined with kernel TCP keepalive (45 s idle /
/// 15 s interval / 3 probes ≈ 90 s dead-peer detection, now armed on
/// every pool socket) and the 120 s read backstop, the whole detection
/// stack fires in the 90-120 s class. Operators who want the old
/// conservative behavior set `no_notify_failover_secs = 300` explicitly.
fn default_no_notify_failover_secs() -> u64 {
    90
}

/// Reject-rate failover threshold (percent, 0-100). HIGHEST flap risk
/// (vardiff transitions / transient pool blips spike rejects), so this
/// is OPT-IN: default `0` = DISABLED. When >0, a session whose
/// reject-rate ≥ this — measured over ≥ `reject_rate_failover_min_samples`
/// shares since the handshake — fails into the existing failover path.
/// No universally-safe threshold exists; operators set it per
/// pool/hardware. Pool-failover robustness increment 3.
fn default_reject_rate_failover_pct() -> u8 {
    0
}

/// Minimum post-handshake shares before reject-rate failover may act —
/// prevents acting on tiny/transient samples (vardiff step, warm-up).
fn default_reject_rate_failover_min_samples() -> u64 {
    100
}

/// Operational cap (bytes) on an inbound SV2 mining-client frame
/// payload. 1 MiB — ≈8× the largest realistic pool→miner mining message
/// yet far below the memory-amplification danger zone on a 228 MB-class
/// miner. `0` = disabled (16 MiB wire-format protocol max). SV2
/// inbound-frame cap (strat-09 hardening).
fn default_sv2_max_inbound_frame_bytes() -> u32 {
    1_048_576
}

/// Operational cap (bytes) on an inbound **Stratum V1** line. 64 KiB —
/// ≈16× the largest realistic pool→miner V1 line (`mining.notify` with
/// merkle branches < 4 KB) yet far below the OOM zone on a 228 MB-class
/// miner. `0` = disabled (→ a finite 16 MiB sane backstop, never
/// literally unbounded). V1 inbound-line cap (strat-09 hardening; the
/// V1 analog of `sv2_max_inbound_frame_bytes`, on the primary live
/// mining path).
fn default_v1_max_inbound_line_bytes() -> u32 {
    65_536
}

/// Read-only pool failover observability state.
///
/// This intentionally carries no pool password or mutable command surface. It is
/// safe to expose through REST/WebSocket dashboards and support bundles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PoolFailoverStatus {
    /// Whether more than one user pool is configured.
    pub enabled: bool,
    /// Whether the operator opted into the SmartSwitch FSM
    /// (`[stratum].smart_failover_enabled`). **Telemetry only** — reflects
    /// the config toggle, NOT that the FSM is driving pool selection (the
    /// FSM-drives-selection promotion is Wave-H gated; see
    /// `StratumConfig::smart_failover_enabled`). Truthful by construction:
    /// it never claims SmartSwitch is active, only that it is enabled in
    /// config.
    #[serde(default)]
    pub smart_failover_enabled: bool,
    /// Number of configured user pools, excluding donation pool.
    pub configured_pool_count: usize,
    /// Zero-based active pool index.
    pub active_pool_index: usize,
    /// One-based active pool priority for display.
    pub active_pool_priority: usize,
    /// Active pool URL. Passwords are never included in pool URLs.
    pub active_pool_url: String,
    /// Backoff failure count used by the V1 reconnect loop.
    pub consecutive_failures: u32,
    /// Cumulative user-pool failover switches during this client lifetime.
    pub switch_count: u64,
    /// Last pool-switch reason, if a switch has occurred.
    pub last_switch_reason: Option<String>,
    /// Last failure reason observed on a user pool.
    pub last_failure_reason: Option<String>,
    /// Pool index that produced the last failure.
    pub last_failure_pool_index: Option<usize>,
    /// Pool priority that produced the last failure.
    pub last_failure_pool_priority: Option<usize>,
    /// Whether the failover switch itself flushed stale dispatcher work.
    pub stale_jobs_flushed_on_switch: bool,
    /// Number of pending submit correlation records cleared at the last session end.
    pub pending_submit_correlations_cleared: u64,
    /// Share write attempts without a definitive verdict, including failed
    /// writes and requests retired by session end or correlation eviction.
    /// A failed write's uncertainty is recorded once at its error/timeout;
    /// retaining or discarding its candidate does not charge that attempt again.
    /// This can exceed confirmed submissions and is not a pool verdict.
    pub shares_unresolved: u64,
    /// Cumulative pending submit correlation records dropped by the cap.
    pub pending_submit_dropped: u64,
    /// Whether a candidate is held for a later connection: either never offered
    /// to I/O, or retained after a failed write whose uncertainty is already
    /// recorded. Retention is not another write attempt or a pool verdict.
    pub pending_share_preserved: bool,
    /// Current reconnect backoff delay, in milliseconds.
    pub backoff_ms: u64,
    /// Event that produced this snapshot.
    pub event: String,
    /// Provenance label for dashboards/support tools.
    pub telemetry_source: String,
}

/// Read-only weighted user-hashrate split state.
///
/// This is intentionally separate from donation state. User split controls how
/// the operator's remaining hashrate is routed between user pools; donation, if
/// enabled, is composed on top as its own transparent time slice.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HashrateSplitStatus {
    /// Whether weighted split routing is configured and active for V1.
    pub enabled: bool,
    /// Whether the current Stratum session is on a split route.
    pub active: bool,
    /// Active user route label: primary, secondary, disabled, or donation_override.
    pub active_route: String,
    /// Zero-based active user pool index for the current split route.
    pub active_pool_index: usize,
    /// One-based active user pool priority for display.
    pub active_pool_priority: usize,
    /// Primary route weight in basis points.
    pub primary_bps: u16,
    /// Secondary route weight in basis points.
    pub secondary_bps: u16,
    /// Total split cycle duration.
    pub cycle_duration_s: u64,
    /// Seconds remaining before the next split route transition.
    pub cycle_remaining_s: u64,
    /// Cumulative split route switches during this client lifetime.
    pub switch_count: u64,
    /// Shares submitted while the secondary user route was active.
    pub secondary_shares: u64,
    /// Provenance label for dashboards/support tools.
    pub telemetry_source: String,
}

/// Donation phase vocabulary for [`DonationMetrics::phase`] (one shared
/// vocabulary across the V1 and V2 clients so consumers can never see two
/// spellings of the same state).
pub const DONATION_PHASE_USER: &str = "user";
/// Mining on the donation route (D-Central primary or visible Braiins
/// fallback) inside a time-sliced donation window.
pub const DONATION_PHASE_DONATION: &str = "donation";
/// Donation disabled (config off, or revoked mid-session after the donation
/// pool rejected credentials) — never switches.
pub const DONATION_PHASE_DISABLED: &str = "disabled";

/// Donation transition-reason vocabulary for
/// [`DonationMetrics::last_transition_reason`]. Every value is the ACTUAL
/// code path that produced the transition — never inferred from config.
/// Planned User→Donation boundary (V1 phase timer / V2 `DonationDue`).
pub const DONATION_TRANSITION_CYCLE_BOUNDARY: &str = "cycle_boundary";
/// Planned Donation→User return after a full window.
pub const DONATION_TRANSITION_CYCLE_COMPLETE: &str = "cycle_complete";
/// Donation→User return after a donation-endpoint failure with no usable
/// fallback (V1 `resume_user_pool_after_donation_failure`).
pub const DONATION_TRANSITION_RESUME_AFTER_FAILURE: &str = "resume_after_donation_failure";
/// Donation→User early abort because every configured donation endpoint
/// failed (V2 interlude `DonationWindowOutcome::early_abort`).
pub const DONATION_TRANSITION_ALL_ENDPOINTS_FAILED: &str = "all_donation_endpoints_failed";
/// Donation→Disabled: the donation pool rejected credentials and donation is
/// revoked for the rest of the session (v1/client.rs auth-fail arm).
pub const DONATION_TRANSITION_AUTH_REVOKED: &str = "donation_authorization_failed";

/// Read-only donation observability snapshot (donation-observability lane,
/// wave 11).
///
/// Mirrors the embedded-snapshot pattern of [`PoolFailoverStatus`] /
/// [`HashrateSplitStatus`]: the client that owns the donation time-slicing
/// mutates one instance under the shared [`StratumStats`] lock at ACTUAL
/// transitions (never inferred from config), and the same snapshot rides the
/// status bus as [`StratumStatus::DonationMetricsUpdated`] so the daemon,
/// REST, WebSocket and Prometheus all render ONE consistent donation story.
///
/// Counters are client-lifetime cumulative (since daemon start); the phase
/// gauge and `on_fallback` are point-in-time. All fields are additive —
/// adding this struct changes no mining/timing behavior anywhere.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DonationMetrics {
    /// Whether donation is enabled in the config this client was built from
    /// (descriptor only — the phase gauge below is what actually happened).
    #[serde(default)]
    pub enabled: bool,

    /// Configured donation percentage (0.0..=5.0 product policy; deserializer
    /// hard-gates NaN/inf/out-of-range at the config boundary).
    #[serde(default)]
    pub percent: f32,

    /// Configured total cycle duration in seconds.
    #[serde(default)]
    pub cycle_duration_s: u64,

    /// Current donation phase gauge: `user` | `donation` | `disabled`.
    /// Derived from the ACTUAL phase state machine, not from config.
    #[serde(default)]
    pub phase: String,

    /// Donation windows entered (one per User→Donation transition / V2
    /// donation boundary). Slice count for the readout.
    #[serde(default)]
    pub windows: u64,

    /// Cumulative seconds credited to donation (V1 credits the nominal
    /// window on planned exits; V2 credits only seconds actually spent
    /// `Mining` on a donation pool — each mirrors its existing accumulator).
    #[serde(default)]
    pub donated_time_s: u64,

    /// Shares submitted to a donation route.
    #[serde(default)]
    pub shares_submitted: u64,

    /// Donation shares the pool ACCEPTED (submit-correlated in V1; acked
    /// inside the donation window in V2).
    #[serde(default)]
    pub shares_accepted: u64,

    /// Donation shares the pool REJECTED.
    #[serde(default)]
    pub shares_rejected: u64,

    /// User→Donation transitions.
    #[serde(default)]
    pub user_to_donation_switches: u64,

    /// Donation→User transitions (planned + resume + early abort).
    #[serde(default)]
    pub donation_to_user_switches: u64,

    /// Total phase transitions observed (includes Donation→Disabled).
    #[serde(default)]
    pub transitions_total: u64,

    /// Primary→fallback donation route switches (D-Central primary → visible
    /// Braiins Pool fallback).
    #[serde(default)]
    pub fallback_switches: u64,

    /// Whether the donation route is CURRENTLY carried by the fallback
    /// endpoint (only meaningful while `phase == donation`).
    #[serde(default)]
    pub on_fallback: bool,

    /// Reason string of the most recent fallback switch, if any (exact
    /// `try_switch_to_donation_fallback` call-site strings).
    #[serde(default)]
    pub last_fallback_reason: Option<String>,

    /// Phase the most recent transition started from.
    #[serde(default)]
    pub last_transition_from: Option<String>,

    /// Phase the most recent transition landed on.
    #[serde(default)]
    pub last_transition_to: Option<String>,

    /// Reason vocabulary constant of the most recent transition.
    #[serde(default)]
    pub last_transition_reason: Option<String>,

    /// Provenance label for dashboards/support tools
    /// (`stratum_v1_client` / `stratum_v2_client`).
    #[serde(default)]
    pub telemetry_source: String,
}

impl DonationMetrics {
    /// Record one actual phase transition. Increments the directional
    /// counters, bumps the window count when entering a donation window,
    /// clears `on_fallback` when leaving the donation phase, and remembers
    /// the from/to/reason triple.
    pub fn note_phase_transition(&mut self, to: &str, reason: &str) {
        let from = self.phase.clone();
        match to {
            DONATION_PHASE_DONATION => {
                self.windows = self.windows.saturating_add(1);
                self.user_to_donation_switches = self.user_to_donation_switches.saturating_add(1);
            }
            DONATION_PHASE_USER => {
                self.donation_to_user_switches =
                    self.donation_to_user_switches.saturating_add(1);
            }
            _ => {}
        }
        if to != DONATION_PHASE_DONATION {
            // Leaving (or never entering) the donation route also leaves the
            // fallback endpoint — the next window always starts on the
            // primary D-Central route (donation_pool_index resets to 0).
            self.on_fallback = false;
        }
        self.transitions_total = self.transitions_total.saturating_add(1);
        self.last_transition_from = (!from.is_empty()).then(|| from);
        self.last_transition_to = Some(to.to_string());
        self.last_transition_reason = Some(reason.to_string());
        self.phase = to.to_string();
    }

    /// Record one primary→fallback donation route switch with its reason.
    pub fn note_fallback(&mut self, reason: &str) {
        self.fallback_switches = self.fallback_switches.saturating_add(1);
        self.on_fallback = true;
        self.last_fallback_reason = Some(reason.to_string());
    }

    /// Record one share submitted to a donation route.
    pub fn note_share_submitted(&mut self) {
        self.shares_submitted = self.shares_submitted.saturating_add(1);
    }

    /// Record one donation share the pool accepted.
    pub fn note_share_accepted(&mut self) {
        self.shares_accepted = self.shares_accepted.saturating_add(1);
    }

    /// Record one donation share the pool rejected.
    pub fn note_share_rejected(&mut self) {
        self.shares_rejected = self.shares_rejected.saturating_add(1);
    }

    /// Credit cumulative donated seconds (mirrors each client's existing
    /// accumulator semantics — never fabricated).
    pub fn add_donated_seconds(&mut self, secs: u64) {
        self.donated_time_s = self.donated_time_s.saturating_add(secs);
    }

    /// One-line operator readout. Shape is PINNED by test
    /// (`donation_metrics_status_line_shape_is_pinned`); every field is
    /// machine-parseable (`key=value`, single spaces).
    pub fn status_line(&self) -> String {
        let last = match (
            &self.last_transition_from,
            &self.last_transition_to,
            &self.last_transition_reason,
        ) {
            (Some(from), Some(to), Some(reason)) => format!("{}->{}({})", from, to, reason),
            _ => "none".to_string(),
        };
        format!(
            "donation enabled={} percent={:.1} phase={} donated={}s windows={} \
             shares={}/{}({}a/{}r) fallback={} last={}",
            self.enabled,
            self.percent,
            if self.phase.is_empty() { "unknown" } else { self.phase.as_str() },
            self.donated_time_s,
            self.windows,
            self.shares_submitted,
            self.shares_accepted + self.shares_rejected,
            self.shares_accepted,
            self.shares_rejected,
            self.fallback_switches,
            last,
        )
    }
}

/// Donation configuration — voluntary, transparent, disableable.
///
/// DCENT_OS ships with ZERO mandatory fee: donation is DISABLED and 0% by
/// default (operator decision 2026-09-01). Operators who want to fund
/// development opt in with a transparent, time-sliced donation (1-5%,
/// always visible, one tap off). Unlike the industry-standard 2-3%
/// mandatory dev fee, nothing is ever taken without an explicit opt-in.
///
/// `Deserialize` is implemented by hand (not derived): `percent` is
/// validated AT THE DESERIALIZATION BOUNDARY so NaN / +inf / -inf /
/// negative / >100.0 values are rejected where they enter (wave-9
/// config-robust2 quirk 1). TOML happily carries `nan` / `inf` float
/// literals, and plain `< 0.0 || > 5.0` comparisons are both false for
/// NaN, so a derived struct would let a garbage percent through to the
/// donation scheduler math. This is the hard sanity gate; the daemon's
/// `validate()` keeps the tighter 0.0..=5.0 product policy on top.
#[derive(Debug, Clone, Serialize)]
pub struct DonationConfig {
    /// Whether donation is enabled. Default: false (0% fee posture).
    #[serde(default)]
    pub enabled: bool,

    /// Donation percentage (0.0 to 5.0). Default: 0.0.
    #[serde(default = "default_donation_percent")]
    pub percent: f32,

    /// Donation pool URL.
    #[serde(default = "default_donation_pool_url")]
    pub pool_url: String,

    /// Donation worker name.
    #[serde(default = "default_donation_worker")]
    pub worker: String,

    /// Donation pool password.
    #[serde(default = "default_donation_password")]
    pub password: String,

    /// Whether to use a visible backup donation route if the primary donation
    /// pool is unreachable during the donation window.
    #[serde(default = "default_true")]
    pub fallback_enabled: bool,

    /// Backup donation pool URL. This is only used for donation windows and
    /// never participates in user-pool failover.
    #[serde(default = "default_donation_fallback_pool_url")]
    pub fallback_pool_url: String,

    /// Backup donation worker name.
    #[serde(default = "default_donation_fallback_worker")]
    pub fallback_worker: String,

    /// Backup donation pool password.
    #[serde(default = "default_donation_password")]
    pub fallback_password: String,

    /// Total cycle duration in seconds. Default: 3600 (1 hour).
    /// At 2% donation with 3600s cycle: mine user pool for 3528s,
    /// then donation pool for 72s. (Only applies when opted in.)
    #[serde(default = "default_donation_cycle")]
    pub cycle_duration_s: u64,
}

fn default_donation_percent() -> f32 {
    0.0
}
fn default_donation_pool_url() -> String {
    "stratum+tcp://pool.d-central.tech:3333".into()
}
fn default_donation_worker() -> String {
    "DungeonMaster".into()
}
fn default_donation_fallback_pool_url() -> String {
    "stratum+tcp://stratum.braiins.com:3333".into()
}
fn default_donation_fallback_worker() -> String {
    "DungeonMaster".into()
}
fn default_donation_password() -> String {
    "x".into()
}
fn default_donation_cycle() -> u64 {
    3600
}

impl Default for DonationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            percent: 0.0,
            pool_url: default_donation_pool_url(),
            worker: default_donation_worker(),
            password: default_donation_password(),
            fallback_enabled: true,
            fallback_pool_url: default_donation_fallback_pool_url(),
            fallback_worker: default_donation_fallback_worker(),
            fallback_password: default_donation_password(),
            cycle_duration_s: 3600,
        }
    }
}

/// Hand-written `Deserialize` for [`DonationConfig`] (see the struct doc):
/// deserializes through a raw mirror that preserves the exact derived
/// behavior (per-field `#[serde(default = "...")]`, unknown fields still
/// ignored — `DonationConfig` itself stays permissive), then rejects a
/// `percent` that is NaN, ±inf, negative, or greater than 100.0 with a
/// plain-language error naming the field and the allowed range.
impl<'de> Deserialize<'de> for DonationConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        /// Raw mirror of the previously-derived shape. Field defaults and
        /// permissiveness are identical to the old derive; only `percent`
        /// gains the post-parse gate below.
        #[derive(Deserialize)]
        struct DonationConfigRaw {
            #[serde(default)]
            enabled: bool,
            #[serde(default = "default_donation_percent")]
            percent: f32,
            #[serde(default = "default_donation_pool_url")]
            pool_url: String,
            #[serde(default = "default_donation_worker")]
            worker: String,
            #[serde(default = "default_donation_password")]
            password: String,
            #[serde(default = "default_true")]
            fallback_enabled: bool,
            #[serde(default = "default_donation_fallback_pool_url")]
            fallback_pool_url: String,
            #[serde(default = "default_donation_fallback_worker")]
            fallback_worker: String,
            #[serde(default = "default_donation_password")]
            fallback_password: String,
            #[serde(default = "default_donation_cycle")]
            cycle_duration_s: u64,
        }

        let raw = DonationConfigRaw::deserialize(deserializer)?;
        // NaN fails every comparison, so gate on is_finite() FIRST — that
        // alone rejects NaN and both infinities; the range checks then only
        // need to handle finite garbage (negative / > 100.0).
        if !raw.percent.is_finite() || raw.percent < 0.0 || raw.percent > 100.0 {
            return Err(serde::de::Error::custom(format!(
                "donation `percent` is invalid: got {}. Write the donation percentage as a \
                 plain number between 0.0 and 100.0 (for example 2.0 for a 2% donation); \
                 NaN and infinity are not percentages.",
                raw.percent
            )));
        }
        Ok(DonationConfig {
            enabled: raw.enabled,
            percent: raw.percent,
            pool_url: raw.pool_url,
            worker: raw.worker,
            password: raw.password,
            fallback_enabled: raw.fallback_enabled,
            fallback_pool_url: raw.fallback_pool_url,
            fallback_worker: raw.fallback_worker,
            fallback_password: raw.fallback_password,
            cycle_duration_s: raw.cycle_duration_s,
        })
    }
}

/// V1 session policy. Wire targets always remain pool-controlled.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct V1Policy {
    /// Maximum age of any transmitted share with no definitive verdict.
    /// Runtime bounds this to 1..600 seconds; zero cannot disable liveness.
    pub submit_response_timeout_secs: u64,
    /// Consecutive malformed jobs tolerated before reconnect (bounded 1..64).
    pub max_invalid_jobs: u32,
    /// Opt into hints derived from runtime-admitted active capacity. Requires
    /// a runtime capacity receiver; configured/nameplate rate alone is unused.
    pub dynamic_difficulty: bool,
}

impl Default for V1Policy {
    fn default() -> Self {
        Self {
            submit_response_timeout_secs: 60,
            max_invalid_jobs: 8,
            dynamic_difficulty: false,
        }
    }
}

/// Full stratum client configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StratumConfig {
    /// V1 reliability and optional runtime capacity hints. Defaults preserve
    /// static difficulty suggestions while bounding unanswered requests/jobs.
    #[serde(default)]
    pub v1_policy: V1Policy,
    /// Primary pool (required).
    pub pool1: PoolConfig,

    /// Secondary pool (optional failover).
    pub pool2: Option<PoolConfig>,

    /// Tertiary pool (optional failover).
    pub pool3: Option<PoolConfig>,

    /// User-pool routing mode. "failover" preserves legacy behavior.
    /// "weighted_split" time-slices V1 mining between pool1 and pool2.
    /// "quota" (H-04, 2026-11-04) activates the quota-weighted pool-group
    /// scheduler (`quota_scheduler`): pools are served by accepted-share
    /// quota share, without difficulty normalization. This is DCENT's
    /// accounting policy, not competitor semantic equivalence. Quota mode
    /// requires ≥ 2 configured pools (daemon validation) and is a no-op
    /// scheduler-wise below that.
    #[serde(default = "default_pool_routing_mode")]
    pub routing_mode: String,

    /// Weighted split cycle duration in seconds.
    #[serde(default = "default_split_cycle_duration_s")]
    pub split_cycle_duration_s: u64,

    /// Minimum seconds between proactive quota rotations (quota routing
    /// mode only; see [`crate::quota_scheduler`]). `0` = pure share-quantum
    /// law. Unset = 60.
    #[serde(default = "default_quota_rotation_min_interval_secs")]
    pub quota_rotation_min_interval_secs: u64,

    /// Seconds between dead-pool retry probes (quota routing mode only).
    /// Unset = 120.
    #[serde(default = "default_quota_dead_retry_secs")]
    pub quota_dead_retry_secs: u64,

    /// Quota service accounting mode (quota routing mode only; see
    /// [`crate::quota_scheduler::QuotaAccounting`]). "accepted" (default)
    /// drives rotation by accepted user-route share counts;
    /// "submitted_work" charges `pool_target_difficulty` once per
    /// fully-successful submit write and drives rotation by expected
    /// submitted work — closing the rejecting-pool starvation. Invalid
    /// values are refused by daemon validation and by the client's
    /// scheduler builder (quota routing falls back to legacy failover
    /// with an error log). No hot-switch: the mode constructs a fresh
    /// scheduler at client build time; changing it resets in-memory
    /// service history.
    #[serde(default = "default_quota_accounting")]
    pub quota_accounting: String,

    /// Stable-primary-return anti-flap cool-down (seconds). After
    /// failover off the primary, the primary is only re-preferred once
    /// this cool-down has fully elapsed AND the active backup itself
    /// faults — never disturbing a healthy backup, never oscillating
    /// (window >> backoff). `0` = disabled (legacy round-robin).
    #[serde(default = "default_primary_return_stability_secs")]
    pub primary_return_stability_secs: u64,

    /// No-`mining.notify` failover timeout (seconds). Post-handshake, no
    /// new job for this long → fail the session into the existing
    /// failover machinery. Default 90 s (FIX-H / H-03, 2026-11-03; was
    /// 300 s) — 3× the normal ~30 s notify cadence (no false failover on
    /// a quiet-but-healthy pool) while a dead pool fails over in the
    /// cgminer 45-90 s class instead of 5 minutes; see
    /// `default_no_notify_failover_secs` for the full rationale.
    /// `0` = disabled.
    #[serde(default = "default_no_notify_failover_secs")]
    pub no_notify_failover_secs: u64,

    /// Reject-rate failover threshold (percent). `0` = DISABLED (default
    /// — highest flap risk, opt-in). Acts only over ≥
    /// `reject_rate_failover_min_samples` post-handshake shares.
    #[serde(default = "default_reject_rate_failover_pct")]
    pub reject_rate_failover_pct: u8,

    /// Minimum post-handshake shares before reject-rate failover may act.
    #[serde(default = "default_reject_rate_failover_min_samples")]
    pub reject_rate_failover_min_samples: u64,

    /// **Default false.** Opt-in toggle for the LuxOS-shape SmartSwitch
    /// pool-failover FSM (`pool_failover::PoolFailoverFsm`, RE-006). With
    /// this flag false (the shipped default) the existing user-pool
    /// failover machinery in `v1/client.rs` is the sole driver of pool
    /// selection and behavior is byte-identical to the pre-toggle daemon.
    ///
    /// Maps to `[stratum].smart_failover_enabled` in `dcentrald.toml`.
    ///
    /// Wiring status (matrix §7 #2 / §6 SmartSwitch row): this config knob
    /// is plumbed end-to-end (TOML → daemon `Config` → `StratumConfig` →
    /// the V1 client constructor, readable via
    /// `StratumV1Client::smart_failover_enabled()`) and surfaced truthfully
    /// in `PoolFailoverStatus.smart_failover_enabled`. With this flag ON the
    /// FSM runs in shadow (LOGs what it would decide); it only *drives* live
    /// pool selection when this flag AND a drive arm — the
    /// `DCENT_POOL_FAILOVER_FSM_DRIVE` env gate or [`StratumConfig::smart_failover_drive`]
    /// — are BOTH set (SW-01, see the `pool_failover` module docs). All gates
    /// default OFF, so the shipped daemon's active failover behavior is
    /// byte-identical whether this is ON or OFF; promoting drive to a fleet
    /// default is gated on an operator soak, not host tests alone.
    #[serde(default)]
    pub smart_failover_enabled: bool,

    /// SW-01 drive arm (config form). When this is `true` AND
    /// `smart_failover_enabled` is `true`, the `PoolFailoverFsm` DRIVES live
    /// pool selection (its recommended active pool index is applied to the V1
    /// client's `current_pool_index`) instead of only logging in shadow. This
    /// is the config-file equivalent of the `DCENT_POOL_FAILOVER_FSM_DRIVE`
    /// env gate; either arm enables drive. Default OFF. There is NO
    /// hardware/voltage/frequency/fan path here — this only changes which
    /// already-configured pool the client connects to.
    #[serde(default)]
    pub smart_failover_drive: bool,

    /// **Default false.** Opt-in toggle for honoring **fractional (sub-1.0)
    /// Stratum V1 pool difficulties**. With this flag false (the shipped
    /// default) every `mining.set_difficulty` value in (0, 1] is clamped to
    /// the pdiff-1 target (2^224 - 1) — difficulty 1.0 is the widest share
    /// target the daemon will ever gate a submitted share against, and wire
    /// behavior is byte-identical to the pre-flag daemon (the wave-10
    /// share-plumbing audit's load-bearing finding, property-pinned since
    /// `855fc2a33`). With this flag true, a sub-1.0 difficulty produces the
    /// TRUE fractional target `floor(pdiff_1 / difficulty)` — spec-correct
    /// Stratum V1 (`target = pool-difficulty-1 / difficulty` holds for any
    /// positive difficulty; solo/lottery pools such as public-pool.io send
    /// 0.1-class difficulties to low-hashrate miners).
    ///
    /// Threads from `[pool].honor_fractional_difficulty` in `dcentrald.toml`
    /// through the daemon `Config` → `StratumConfig` → the V1 client's
    /// notify-time target stamping (`client.rs`, `handle_notify`). Scope: the
    /// V1 share-validation gate only — it changes which locally-recomputed
    /// nonces pass the pool-share gate, never any hardware/voltage/frequency/
    /// fan path, and never the wire parser (non-finite/non-positive
    /// difficulties are still refused at parse time). Saturation: a
    /// difficulty below ~2^-32 saturates to the all-FF accept-everything
    /// sentinel (the true target then exceeds 256 bits). Decision record:
    /// .
    #[serde(default)]
    pub honor_fractional_difficulty: bool,

    /// Operational cap (bytes) on an inbound **SV2 mining-client** frame
    /// payload, enforced at header-parse time before any large
    /// allocation. Conservative default (1 MiB) — ≈8× the largest
    /// realistic pool→miner mining message (a full-coinbase
    /// `NewExtendedMiningJob` ≈136 KB) yet far below the
    /// memory-amplification danger zone on a 228 MB-class miner. An
    /// over-cap announced frame is a protocol violation on this
    /// connection → the SV2 session fails into the **existing**
    /// reconnect/backoff (no parallel path). `0` = disabled (fall back
    /// to the 16 MiB wire-format protocol max — keeps the door open for
    /// a future Template-Distribution / Job-Declaration use that
    /// legitimately needs large frames; this is an operational
    /// mining-client policy, never a wire/protocol change).
    #[serde(default = "default_sv2_max_inbound_frame_bytes")]
    pub sv2_max_inbound_frame_bytes: u32,

    /// Operational cap (bytes) on an inbound **Stratum V1** line,
    /// enforced as bytes are read (bounded read) before the line buffer
    /// can grow. Conservative default (64 KiB) — ≈16× the largest
    /// realistic pool→miner V1 line yet far below the OOM zone on a
    /// 228 MB-class miner; protects the **primary live mining path**
    /// (all 5 proven platforms mine via V1). An over-cap line is a
    /// protocol violation on this connection → `ConnectionError` into
    /// the **existing** V1 reconnect/backoff (no parallel path). `0` =
    /// disabled (→ a finite 16 MiB sane backstop, never literally
    /// unbounded — true-unbounded inbound is always a bug).
    #[serde(default = "default_v1_max_inbound_line_bytes")]
    pub v1_max_inbound_line_bytes: u32,

    /// Donation configuration.
    #[serde(default)]
    pub donation: DonationConfig,

    /// Whether to enable version rolling (BIP 310 / ASICBoost).
    #[serde(default = "default_true")]
    pub version_rolling: bool,

    /// Requested version-rolling mask for BIP 310 / SV2 setup.
    ///
    /// The pool may return a narrower mask. Keep this configurable so lab runs
    /// can match pool-specific evidence without source edits.
    #[serde(default = "default_version_rolling_mask")]
    pub version_rolling_mask: u32,

    /// Static startup difficulty hint to the pool.
    ///
    /// This value is sent only during the V1 handshake: as the optional
    /// `minimum-difficulty.value` in `mining.configure` and as a legacy
    /// `mining.suggest_difficulty` request. It is advisory; pools may ignore
    /// it or later override it with `mining.set_difficulty`. Do not use this
    /// configured value as live difficulty telemetry, share-target truth, a
    /// ticket-mask substitute, or a runtime floor after the handshake.
    pub suggest_difficulty: Option<u64>,

    /// Legacy V1 **log-note** flag (does NOT control whether the ASICs keep
    /// hashing). When `true`, the V1 client emits a log note that the chips are
    /// continuing to hash the last job while the pool reconnects.
    ///
    /// The name is historical; the field is deliberately NOT renamed to avoid
    /// config/schema churn. It does not act as a safety stop: on a same-pool
    /// reconnect the work dispatcher is never flushed (only a pool *switch*
    /// flushes it), so the ASICs keep hashing the last job across a disconnect
    /// REGARDLESS of this flag. Setting it `false` does not stop hashing on
    /// pool loss — it only suppresses the `info!` note in `v1/client.rs`.
    ///
    /// **This is not a LuxOS `hash_on_disconnect` clone.** LuxOS-style work-cut
    /// (`hash_on_disconnect=false` / ePIC `idle_on_connection_lost`) is
    /// [`HashOnDisconnectPolicy::StopOnDisconnect`], which this bool does not
    /// select. Product copy must use [`HashOnDisconnectPolicy`] (three
    /// behaviors) plus [`HASH_ON_DISCONNECT_CUTS_ASIC_HASH`] /
    /// [`hash_on_disconnect_semantics`] — never imply this flag powers ASICs
    /// off or matches LuxOS.
    ///
    /// V1 mining policy is always [`HashOnDisconnectPolicy::KeepLastJob`]
    /// (disconnect-while-hashing). See [`StratumConfig::hash_on_disconnect_policy`].
    ///
    /// The real "don't spin hot forever" backstop is thermal supervision (the
    /// PID/threshold loop), NOT pool connection state — chips hashing stale
    /// work are bounded by measured temperature, not by pool reachability. Do
    /// not treat this flag as a thermal or safety control.
    #[serde(default = "default_true")]
    pub hash_on_disconnect: bool,

    /// Nominal device hashrate in GH/s for SV2 OpenStandardMiningChannel.
    /// Helps pool set appropriate initial difficulty.
    ///
    /// **Default is S9-class only** (~13.5 TH/s = 13500 GH/s) for backward
    /// compatibility. Multi-TH/s platforms (S19/S21) **must** override via
    /// daemon config using `MinerProfile::nominal_hashrate_ghs` (or
    /// `nominal_hashrate_ghs_for_chip`) — never leave the S9 default on a
    /// Standard SV2 channel for fleet hashrate (decade backlog P2-9 footgun).
    #[serde(default = "default_nominal_hashrate")]
    pub nominal_hashrate_ghs: f32,

    /// Owner acknowledgement for experimental SV2 mining. Independent of endpoint capability.
    #[serde(default)]
    pub experimental_sv2_ack: bool,

    /// Open an SV2 Extended Mining Channel instead of a Standard channel.
    ///
    /// Standard channels are only safe for low-hashrate devices because the
    /// pool owns the coinbase/extranonce space. Multi-TH/s miners must use an
    /// Extended/JD path or fall back to V1.
    #[serde(default)]
    pub sv2_extended_channel: bool,

    /// Protocol selection: "sv1"/"v1" (default), "sv2"/"v2", or "auto".
    /// When absent or unrecognized, defaults to V1 for backward compatibility.
    #[serde(default)]
    pub protocol: Option<String>,
}

fn default_true() -> bool {
    true
}

/// P2-8 honesty pin: `StratumConfig::hash_on_disconnect` never cuts ASIC hash.
///
/// Same-pool reconnect keeps the last job active regardless of the flag; only
/// a pool *switch* flushes the dispatcher. Product/UI must not claim this
/// boolean is a power-off or safety stop, a LuxOS work-cut knob, or
/// [`HashOnDisconnectPolicy::StopOnDisconnect`].
pub const HASH_ON_DISCONNECT_CUTS_ASIC_HASH: bool = false;

/// OCEAN DATUM miner-side support EXISTS in DCENT_OS — **sim tier**
/// (atomic flip, Z4 lane D4, 2026-11-07).
///
/// # Two-tier flag law (Z4-DATUM-DESIGN.md §2.5)
///
/// **Tier 1 (this `true`, desk-provable):** the DATUM client
/// (`src/datum/`, behind the opt-in `datum` cargo feature) is
/// implemented and sim-proven — the D1 wire grammar pinned to
/// `datum_gateway v0.5.1beta`, the D2 handshake/session laws against
/// the in-process double (real crypto_box/Ed25519), the D3 TCP
/// transport + datum→V1 fallback ladder, and the D4 regtest mining
/// loop end-to-end: GBT template → 0x10/0x11 coinbaser → coinbase
/// (pool outputs verbatim, BIP34 minimal push, segwit commitment) →
/// `JobTemplate` on the dispatcher channel → share → local validation
/// → `0x27` → `0x8F` verdict → local-vs-pool accounting; block-found
/// → full block submitted to the local node; pool `0xF9` + the poll
/// cadence refresh templates; a mid-loop kill lands on the V1 backup
/// with zero dispatcher stall and DATUM retries per the stint. With an
/// operator-selected regtest `bitcoind` the same loop mines a block
/// the REAL node accepts (`DCENT_DATUM_REGTEST_BITCOIND`). Product
/// copy may say: **"DATUM client, sim-proven, opt-in."**
///
/// **Tier 2 (still operator-gated, D5 — the live ocean.xyz
/// round-trip):** the public "DATUM Yes" parity claim, any
/// COMPETITIVE-PARITY-MATRIX ALREADY-DONE promotion, and every claim
/// about the live pool (their real static keys, real coinbaser splits,
/// real `0x8F` semantics, `0xF9` cadence, TIDES payout credit) stay
/// gated on the operator ceremony's evidence artifact — the DATUM spec
/// is unpublished and beta-drifting; desk vectors pin `v0.5.1beta`
/// only (Z4 §4).
///
/// # Reachability law
///
/// The client is reached ONLY through an explicitly configured
/// `[datum]` section handed to
/// [`StratumRouter::with_datum_config`](crate::router::StratumRouter::with_datum_config)
/// — a `protocol = "datum"` string never routes (the router refuses it
/// fail-closed; see [`refuse_datum_protocol`] for the naming policy),
/// and the daemon's `[datum]` TOML surface is a later wiring lane.
/// Builds without the `datum` cargo feature do not contain the client
/// at all (naming it there is refused by [`refuse_datum_protocol`]).
pub const DATUM_PROTOCOL_SUPPORTED: bool = true;

/// Stable semantics label for the legacy `hash_on_disconnect` **bool**
/// (config field name kept). The bool is log-note-only; the operator-facing
/// trichotomy lives on [`HashOnDisconnectPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashOnDisconnectSemantics {
    /// Flag only controls whether the reconnect path emits an informational log.
    LogNoteOnly,
}

/// Three hash-on-disconnect behaviors. DCENT does **not** ship a single
/// LuxOS-equivalent knob.
///
/// | Variant | Product name | What DCENT does |
/// |---|---|---|
/// | [`KeepLastJob`] | disconnect-while-hashing | **V1 default.** ASICs keep hashing the last job. Does **not** cut hash as a safety stop. |
/// | [`StopOnDisconnect`] | stop-on-disconnect | LuxOS-style work-cut / ePIC idle. **Not** what the V1 bool does. Serial AM2 `enabled=false` can terminal-cut after a committed UART job. |
/// | [`PoolRequested`] | (future) pool-requested | Not implemented. Refused fail-closed. |
///
/// Default is [`KeepLastJob`] so V1 mining defaults do not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HashOnDisconnectPolicy {
    /// V1: keep hashing the last job across a same-pool disconnect.
    /// Does **not** cut hash as a safety stop. Thermal supervisor is the
    /// backstop, not pool reachability.
    #[default]
    KeepLastJob,
    /// Named LuxOS-style work-cut (`hash_on_disconnect=false` on LuxOS,
    /// ePIC `idle_on_connection_lost`). The V1 `hash_on_disconnect` bool
    /// does **not** implement this. Selecting it does not change V1 mining.
    StopOnDisconnect,
    /// Future: honor a pool-requested idle/cut. Not implemented.
    PoolRequested,
}

impl std::fmt::Display for HashOnDisconnectPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeepLastJob => write!(f, "keep_last_job"),
            Self::StopOnDisconnect => write!(f, "stop_on_disconnect"),
            Self::PoolRequested => write!(f, "pool_requested"),
        }
    }
}

impl HashOnDisconnectPolicy {
    /// V1 mining policy. Always [`KeepLastJob`] — the historical bool does
    /// not select work-cut on the V1 client.
    pub fn v1_mining_default() -> Self {
        Self::KeepLastJob
    }

    /// Map the legacy V1 `hash_on_disconnect` bool onto the policy enum
    /// without changing mining: both `true` and `false` are [`KeepLastJob`].
    /// `false` only suppresses the reconnect log note.
    pub fn from_legacy_v1_flag(_enabled: bool) -> Self {
        Self::KeepLastJob
    }

    /// True only for the named LuxOS-style work-cut. V1 never returns this
    /// from [`from_legacy_v1_flag`].
    pub fn is_luxos_style_work_cut(self) -> bool {
        matches!(self, Self::StopOnDisconnect)
    }

    /// API / dashboard copy. Do not print this as a LuxOS-equivalent badge.
    pub fn api_label(self) -> &'static str {
        match self {
            Self::KeepLastJob => {
                "keep_last_job (V1 disconnect-while-hashing; does not cut hash as a safety stop)"
            }
            Self::StopOnDisconnect => {
                "stop_on_disconnect (LuxOS-style work-cut; NOT what the V1 hash_on_disconnect flag does)"
            }
            Self::PoolRequested => {
                "pool_requested (future pool-requested idle; not implemented)"
            }
        }
    }

    /// Fail-closed for the unimplemented future variant. [`KeepLastJob`] and
    /// [`StopOnDisconnect`] are nameable; [`PoolRequested`] is refused.
    pub fn refuse_unimplemented(self) -> Result<(), &'static str> {
        match self {
            Self::KeepLastJob | Self::StopOnDisconnect => Ok(()),
            Self::PoolRequested => Err(
                "hash_on_disconnect.policy=pool_requested is not implemented \
                 (future pool-requested idle). V1 default is keep_last_job; \
                 LuxOS-style work-cut is stop_on_disconnect and is NOT what \
                 the V1 hash_on_disconnect bool does",
            ),
        }
    }
}

impl StratumConfig {
    /// Honest V1 policy: always [`HashOnDisconnectPolicy::KeepLastJob`].
    ///
    /// The legacy [`StratumConfig::hash_on_disconnect`] bool is log-note-only
    /// ([`hash_on_disconnect_semantics`]). It does not select
    /// [`HashOnDisconnectPolicy::StopOnDisconnect`].
    pub fn hash_on_disconnect_policy(&self) -> HashOnDisconnectPolicy {
        HashOnDisconnectPolicy::from_legacy_v1_flag(self.hash_on_disconnect)
    }
}

/// Documented behavior of the legacy [`StratumConfig::hash_on_disconnect`] bool.
pub fn hash_on_disconnect_semantics() -> HashOnDisconnectSemantics {
    // Compile-time honesty: if someone flips the constant without wiring cut
    // behavior, tests fail. Today the constant is always false.
    // Compile-time, not `debug_assert!`: the constant is `false` today, so the
    // runtime form is `debug_assert!(true)` and clippy correctly notes it is
    // optimised out. `const _` keeps the tripwire and fires in ALL profiles the
    // moment anyone flips the constant.
    const _: () = assert!(!HASH_ON_DISCONNECT_CUTS_ASIC_HASH);
    HashOnDisconnectSemantics::LogNoteOnly
}

/// DATUM protocol-string naming policy — post-flip (sim tier).
///
/// Naming `datum` is **no longer refused**: the DATUM client exists and
/// is sim-proven ([`DATUM_PROTOCOL_SUPPORTED`]), so the name is not
/// `CLAIM_UNSAFE`. Two fail-closed laws still hold, elsewhere:
///
/// - The string **never routes**: [`crate::router::StratumRouter::run`]
///   refuses any `datum`/`datum+*`/`datum:*` protocol string as a
///   configuration error (the client is reachable only through the
///   `[datum]` section — a datum endpoint is a primary-upstream
///   selection, not a pool-list entry, Z4 §2.3).
/// - Builds **without the `datum` cargo feature** still refuse the
///   string here — the client is not compiled into them.
///
/// Pre-flip history (2026-11-06 → 2026-11-07): this function refused
/// every `datum*` string while `DATUM_PROTOCOL_SUPPORTED` was `false`.
pub fn refuse_datum_protocol(protocol: Option<&str>) -> Result<(), String> {
    // Two-way honesty tripwire: a future revert of the flag to `false`
    // without restoring the refusal breaks compilation here (and the
    // flipped test battery in this file breaks louder).
    const _: () = assert!(DATUM_PROTOCOL_SUPPORTED);
    let p = protocol.unwrap_or("").trim().to_ascii_lowercase();
    if p.is_empty() {
        return Ok(());
    }
    #[cfg(feature = "datum")]
    {
        // Client compiled in: naming is honest; routing is the router's
        // law (see the module docs above).
        Ok(())
    }
    #[cfg(not(feature = "datum"))]
    {
        if p == "datum" || p.starts_with("datum+") || p.starts_with("datum:") {
            return Err(
                "protocol 'datum' is not compiled into this build: enable the `datum` \
                 cargo feature of dcentrald-stratum (the DATUM client is sim-proven, \
                 opt-in). Use protocol sv1/v1, sv2/v2, or auto."
                    .to_string(),
            );
        }
        Ok(())
    }
}

pub fn default_version_rolling_mask() -> u32 {
    0x1fff_e000
}

/// S9-class serde default only — not a universal fleet rate (see field docs).
pub fn default_nominal_hashrate() -> f32 {
    13500.0 // S9 ~13.5 TH/s = 13500 GH/s
}

/// True when `nominal_hashrate_ghs` is still the serde S9 default and should
/// not be trusted for multi-TH Standard SV2 channel selection.
pub fn is_s9_default_nominal_hashrate(ghs: f32) -> bool {
    (ghs - default_nominal_hashrate()).abs() < f32::EPSILON
}

/// Where [`resolve_nominal_hashrate_ghs`] obtained its value (P2-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NominalHashrateSource {
    /// Operator/config set a positive non-S9-default value.
    ConfiguredExplicit,
    /// Live/enumerated chip geometry (preferred over static profile defaults).
    EnumeratedGeometry,
    /// Filled from MinerProfile / planned silicon geometry.
    MinerProfile,
    /// Still the serde S9 ~13.5 TH/s default (multi-TH Standard SV2 footgun).
    S9SerdeDefault,
    /// Explicitly unset (`0`) — paths that do not pre-claim a rate.
    UnsetZero,
}

/// Hard Standard-channel unsafety threshold (GH/s). Above this, Standard SV2
/// exhausts nonce space; mirrors router `SV2_STANDARD_CHANNEL_MAX_HASHRATE_GHS`.
pub const SV2_STANDARD_CHANNEL_MAX_HASHRATE_GHS: f32 = 1_000.0;

/// Soft Extended-channel preference threshold (GH/s).
pub const SV2_EXTENDED_CHANNEL_PREFER_HASHRATE_GHS: f32 = 5_000.0;

/// Resolve channel-seed hashrate for [`StratumConfig::nominal_hashrate_ghs`].
///
/// Priority:
/// 1. Positive configured value that is **not** the S9 serde default → explicit
/// 2. Positive **enumerated geometry** when config is `0` or still S9 default
/// 3. Positive profile estimate when config is `0` or still S9 default → profile
/// 4. Non-positive / non-finite config with no better source → `UnsetZero` (`0.0`)
/// 5. Remaining S9 default with no better source → `S9SerdeDefault`
///
/// Prefer [`resolve_nominal_hashrate_ghs_with_geometry`] once boards are
/// enumerated so partial fleets do not over-claim Standard SV2 nonce space.
/// Pure geometry math: [`dcentrald_common::nominal_hashrate_ghs_from_geometry`].
pub fn resolve_nominal_hashrate_ghs(
    configured_ghs: f32,
    profile_nominal_ghs: Option<f32>,
) -> (f32, NominalHashrateSource) {
    resolve_nominal_hashrate_ghs_with_geometry(configured_ghs, profile_nominal_ghs, None)
}

/// Like [`resolve_nominal_hashrate_ghs`], with optional live-enum GH/s.
///
/// `enumerated_geometry_ghs` should come from
/// [`dcentrald_common::nominal_hashrate_ghs_from_geometry`] using **responding**
/// chip counts (not marketing product geometry alone).
pub fn resolve_nominal_hashrate_ghs_with_geometry(
    configured_ghs: f32,
    profile_nominal_ghs: Option<f32>,
    enumerated_geometry_ghs: Option<f32>,
) -> (f32, NominalHashrateSource) {
    let cfg_positive = configured_ghs.is_finite() && configured_ghs > 0.0;
    if cfg_positive && !is_s9_default_nominal_hashrate(configured_ghs) {
        return (configured_ghs, NominalHashrateSource::ConfiguredExplicit);
    }
    let config_is_placeholder = !cfg_positive || is_s9_default_nominal_hashrate(configured_ghs);
    if config_is_placeholder {
        if let Some(e) = enumerated_geometry_ghs {
            if e.is_finite() && e > 0.0 {
                return (e, NominalHashrateSource::EnumeratedGeometry);
            }
        }
        if let Some(p) = profile_nominal_ghs {
            if p.is_finite() && p > 0.0 {
                return (p, NominalHashrateSource::MinerProfile);
            }
        }
    }
    if !cfg_positive {
        return (0.0, NominalHashrateSource::UnsetZero);
    }
    (
        default_nominal_hashrate(),
        NominalHashrateSource::S9SerdeDefault,
    )
}

/// True when Standard SV2 is unsafe for this nominal GH/s (>1 TH/s).
pub fn sv2_standard_channel_unsafe_for_ghs(ghs: f32) -> bool {
    ghs > SV2_STANDARD_CHANNEL_MAX_HASHRATE_GHS
}

/// Soft prefer Extended channel at ≥5 TH/s.
pub fn sv2_prefer_extended_for_ghs(ghs: f32) -> bool {
    ghs >= SV2_EXTENDED_CHANNEL_PREFER_HASHRATE_GHS
}

/// Current state of the stratum connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StratumState {
    /// Not connected to any pool.
    Disconnected,

    /// TCP connection established, performing handshake.
    Connecting,

    /// Handshake complete (subscribed + authorized). Waiting for first job.
    Authorized,

    /// Actively mining — receiving jobs and submitting shares.
    Mining,

    /// Connected to donation pool (transparent time-based switching).
    Donating,

    /// Pool rejected our worker credentials (`mining.authorize` = false, banned
    /// wallet, or invalid worker name). Distinct from [`Disconnected`] so the
    /// operator gets an actionable "check your worker/wallet" signal instead of
    /// indefinite connecting/disconnected churn — one of the most common real
    /// "why isn't my miner working" causes (FWT-3).
    ///
    /// [`Disconnected`]: StratumState::Disconnected
    AuthFailed,
}

/// Status update sent from stratum client to the main daemon.
#[derive(Debug, Clone)]
pub enum StratumStatus {
    /// Connection state changed.
    StateChanged(StratumState),

    /// New difficulty received from pool.
    DifficultyChanged(f64),

    /// Share accepted by pool.
    ShareAccepted {
        job_id: String,
        /// Pool target difficulty used for acceptance accounting.
        ///
        /// V1 carries the raw target from the exact originating work/share.
        /// V2 uses the pool-reported batch average, or its existing legacy fallback.
        ///
        /// This is the pool credit/minimum difficulty, not lucky-share proof.
        pool_target_difficulty: f64,
        /// Locally computed achieved difficulty of the accepted share hash.
        ///
        /// `None` means the Stratum layer could not prove the exact achieved
        /// difficulty and consumers must not infer it from the pool target.
        achieved_difficulty: Option<f64>,
        /// Exact correlated share metadata when the protocol preserves it.
        meta: Option<ShareEventMeta>,
    },

    /// Share rejected by pool.
    ShareRejected {
        job_id: String,
        error_code: i64,
        error_msg: String,
        /// Exact correlated share metadata when the protocol preserves it.
        meta: Option<ShareEventMeta>,
    },

    /// Pool sent an informational message.
    PoolMessage(String),

    /// Pool requested reconnection to a different endpoint.
    ReconnectRequested {
        host: String,
        port: u16,
        wait_seconds: u32,
    },

    /// Read-only pool failover state update.
    PoolFailoverUpdated(PoolFailoverStatus),

    /// Read-only weighted user-hashrate split state update.
    HashrateSplitUpdated(HashrateSplitStatus),

    /// Latency measurement for the current pool.
    Latency(u64),

    /// Donation state changed (transparent voluntary pool switching).
    DonationStateChanged {
        /// Whether donation mining is currently active.
        active: bool,
        /// Configured donation percentage.
        percent: f32,
        /// Seconds remaining in current phase before next switch.
        cycle_remaining_s: u64,
        /// W5.5: URL of the active donation pool when `active == true`.
        /// Empty when `active == false`. Lets the dashboard render the route
        /// the donation slice is currently flowing through (primary D-Central
        /// or the visible Braiins fallback) without needing to read shared stats.
        active_url: String,
        /// W5.5: Worker name authenticated with the active donation pool.
        /// Empty when `active == false`.
        active_worker: String,
        /// W5.5: Zero-based donation route index. 0 = primary D-Central
        /// donation pool, 1 = visible Braiins Pool fallback
        /// (`DungeonMaster`).
        pool_index: usize,
    },

    /// Donation observability snapshot updated (donation-observability lane,
    /// wave 11): phase gauge, cumulative donated time, window + transition
    /// counters with reasons, donation share counts, fallback state. Emitted
    /// by the client that owns the donation time-slicing at ACTUAL
    /// transitions and on donation share acknowledgements — derived from the
    /// real state machine, never from config. Pure observability: no consumer
    /// of this event may change pool selection, timing or share flow.
    DonationMetricsUpdated(DonationMetrics),

    /// Auto-mode temporary fallback state changed.
    AutoFallbackStateChanged {
        /// Whether Auto mode is currently running on temporary V1 fallback.
        active: bool,
        /// Seconds before Auto mode will retry the preferred SV2 endpoint.
        retry_after_s: u64,
        /// Human-readable fallback reason.
        reason: String,
    },

    /// Rolling pool acceptance changed from real accepted/rejected share
    /// evidence. `accepted` and `total` cover the same rolling window as `pct`.
    RollingAcceptanceUpdated { pct: f64, accepted: u32, total: u32 },

    /// SV2 session metadata update (sent after handshake + periodically during mining).
    Sv2SessionUpdated {
        cipher_suite: String,
        handshake_latency_ms: u64,
        pool_pubkey_fingerprint: String,
        certificate_valid_from: u64,
        certificate_not_after: u64,
        channel_id: Option<u32>,
        noise_nonce_tx: u64,
        noise_nonce_rx: u64,
        bytes_encrypted: u64,
        bytes_decrypted: u64,
        messages_sent: u64,
        messages_received: u64,
    },

    /// SV2 custom job was sent to the upstream pool and is awaiting commitment.
    Sv2CustomJobDeclared {
        channel_id: u32,
        request_id: u32,
        template_id: u64,
    },

    /// SV2 custom job was accepted by the upstream pool and dispatched locally.
    Sv2CustomJobAccepted {
        channel_id: u32,
        request_id: u32,
        template_id: u64,
        job_id: u32,
    },

    /// SV2 custom job was rejected by the upstream pool.
    Sv2CustomJobRejected {
        channel_id: u32,
        request_id: u32,
        template_id: Option<u64>,
        reason: String,
    },

    /// SV2 Job Declaration BLOCK FOUND (jd-blockfound lane, 2026-10-13): a
    /// share on a JD-declared custom job provably met the network target.
    ///
    /// Emitted exactly once per unique winning solution by the daemon-side
    /// block-found producer (`v2::jd_block_found`), on the same status bus
    /// every other stratum event uses — this IS the existing event bus; no
    /// second one exists. Alongside this event the client pushes the
    /// SV2-standard `PushSolution` (JDP 0x60) into the JD session's
    /// solution ingress so the Job Declarator can submit the block. See the
    /// `v2::jd_block_found` module docs for the full event contract.
    Sv2JdBlockFound {
        /// Pool `SetCustomMiningJob` job id the winning share was against.
        job_id: u32,
        /// TDP template id the declared job was built from.
        template_id: u64,
        /// SV2 extended channel id.
        channel_id: u32,
        /// Block hash hex, Bitcoin DISPLAY (big-endian) order.
        block_hash_hex: String,
        /// Coinbase (generation) txid hex, display order.
        coinbase_txid_hex: String,
        /// Winning header nonce.
        nonce: u32,
        /// Winning header timestamp.
        ntime: u32,
        /// Full rolled header version.
        version: u32,
        /// Compact network difficulty the hash meets.
        nbits: u32,
        /// Full coinbase extranonce (`prefix || fixed`), hex.
        extranonce_hex: String,
        /// Network difficulty implied by `nbits` (pdiff convention).
        network_difficulty: f64,
        /// Achieved difficulty of the winning hash (pdiff convention).
        achieved_difficulty: f64,
        /// Daemon-local detection time (unix epoch, milliseconds).
        found_at_unix_ms: u64,
    },
}

/// Statistics tracked by the stratum client.
///
/// `Default` is hand-written below so `rolling_acceptance_pct` defaults
/// to 100.0 (the "no rolling evidence of rejection" baseline) instead
/// of the derive-default 0.0 — see W6.3 wiring in `v1::client`.
#[derive(Debug, Clone, Serialize)]
pub struct StratumStats {
    /// Total shares submitted.
    pub shares_submitted: u64,

    /// Share write attempts without a definitive verdict, including failed
    /// writes and requests retired by reconnect or correlation eviction.
    /// Failed writes are recorded once at error/timeout; candidate retention
    /// and disposal do not recharge them. This may exceed confirmed submissions
    /// and never fabricates submitted, accepted or rejected shares.
    pub shares_unresolved: u64,

    /// Submit correlation records dropped because the pending queue hit its cap.
    pub pending_submit_dropped: u64,

    /// Shares accepted by pool.
    pub shares_accepted: u64,

    /// Shares rejected by pool.
    pub shares_rejected: u64,

    /// Total jobs received from pool.
    pub jobs_received: u64,

    /// Current pool difficulty.
    pub current_difficulty: f64,

    /// Index of the currently active pool (0, 1, or 2).
    pub active_pool_index: usize,

    /// Whether currently in donation window.
    pub donating: bool,

    /// W5.5: URL of the active donation pool when `donating == true`. Empty
    /// otherwise. This lets the dashboard render "Donating to <pool>" instead
    /// of a bare "DONATING" chip — operators want to see whether the primary
    /// donation endpoint is up or whether the visible Braiins Pool fallback
    /// (DungeonMaster) is currently carrying the donation slice.
    /// Passwords are never included in pool URLs; this is safe to expose.
    #[serde(default)]
    pub donation_active_url: String,

    /// W5.5: Worker name authenticated with the active donation pool. Empty
    /// when not in a donation window. Reveals whether donation is currently
    /// going through the primary D-Central route or the visible Braiins Pool
    /// fallback (DungeonMaster).
    #[serde(default)]
    pub donation_active_worker: String,

    /// W5.5: Zero-based index of the active donation route. 0 = primary
    /// donation pool (`pool.d-central.tech`), 1 = visible Braiins Pool
    /// fallback (`DungeonMaster`). Stays at 0 outside the donation
    /// window, so consumers should pair it with the `donating` flag.
    #[serde(default)]
    pub donation_pool_index: usize,

    /// Cumulative seconds spent mining on donation pool.
    pub donation_time_s: u64,

    /// Shares submitted to donation pool.
    pub donation_shares: u64,

    /// Last measured pool latency in milliseconds.
    ///
    /// Legacy scalar kept for back-compat. `0` is ambiguous — it can mean
    /// either "a real sub-ms RTT" or "never measured". Prefer
    /// [`last_latency_ms`](Self::last_latency_ms) /
    /// [`per_pool_latency_ms`](Self::per_pool_latency_ms) for the honest
    /// None-before-sample contract.
    pub latency_ms: u64,

    /// LANE S — last measured round-trip latency for the **active** pool, in
    /// milliseconds. `None` until the first `mining.submit` response has been
    /// correlated (so consumers never mistake "never measured" for a 0 ms RTT).
    /// Populated from the same submit→response sample as `latency_ms`; no new
    /// measurement is taken.
    #[serde(default)]
    pub last_latency_ms: Option<u32>,

    /// LANE S — per-pool last measured round-trip latency, indexed by pool
    /// index (0 = primary `pool1`, 1 = `pool2`, 2 = `pool3`). Each entry is
    /// `None` until that specific pool has produced a correlated submit
    /// response, so each pool's latency is independent. The vector is grown to
    /// the configured pool count the first time any sample lands; consumers
    /// must treat a missing index as `None`. Pure numeric telemetry — carries
    /// no pool URL, so nothing to mask here.
    #[serde(default)]
    pub per_pool_latency_ms: Vec<Option<u32>>,

    /// Whether the stratum connection is alive.
    pub connected: bool,

    /// Read-only failover observability snapshot.
    pub failover: PoolFailoverStatus,

    /// Read-only weighted user-hashrate split snapshot.
    pub hashrate_split: HashrateSplitStatus,

    /// Read-only donation observability snapshot (donation-observability
    /// lane): phase gauge, transition counters + reasons, cumulative donated
    /// time, donation share counts, fallback state. Mutated only at actual
    /// donation transitions/acks by the client that owns the time-slicing.
    #[serde(default)]
    pub donation_metrics: DonationMetrics,

    /// W6.3: rolling 30-minute share acceptance percentage (0..=100).
    ///
    /// Computed by `AcceptanceTracker` from every `mining.submit` response
    /// over the last 30 minutes. The autotuner step-up gate uses this
    /// (alongside per-chip HW error EWMA) to refuse frequency increases
    /// while a rejection storm is in flight. Empty rolling window
    /// reports 100.0% — see `AcceptanceTracker` docs for the gate
    /// composition.
    #[serde(default = "default_rolling_acceptance_pct")]
    pub rolling_acceptance_pct: f64,

    /// W6.3 / W6.4 dashboard surface — accepted vs total share counts
    /// inside the rolling window. Lets the dashboard render
    /// "X / Y accepted (last 30 min)" without re-deriving it from the
    /// percentage. Defaults to (0, 0) on a fresh boot.
    #[serde(default)]
    pub rolling_acceptance_count: (u32, u32),

    /// W11.13 (Bitmain `client.show_message` extension). Bounded ring buffer
    /// of the most recent operator-facing pool messages. Pools push these
    /// via the JSON-RPC `client.show_message` notification — typical content
    /// is maintenance windows, per-account fee changes, or pool-side worker
    /// notices. The dashboard renders these as a per-pool message log so the
    /// operator doesn't have to scrape the daemon log.
    ///
    /// Capped at 16 entries (FIFO eviction). Each entry carries a UNIX-ms
    /// timestamp captured by the V1 client when the notification arrived,
    /// the active pool URL, and the raw message string (no parsing — pools
    /// occasionally embed HTML/ANSI). Truncated to 1024 chars per entry to
    /// bound memory under a hostile/buggy pool that streams long messages.
    #[serde(default)]
    pub pool_message_log: Vec<PoolMessageEntry>,

    /// Quota pool-group paired accounting telemetry (round-4, 2026-11-05).
    /// Empty (`accounting == ""`, no pools) unless quota routing is active;
    /// refreshed by the V1 client at every counter change (accept, reject,
    /// submitted-work charge). See [`QuotaGroupStatus`] for why the three
    /// columns are inseparable.
    #[serde(default)]
    pub quota: QuotaGroupStatus,
}

/// One entry in the bounded `pool_message_log` ring buffer (W11.13).
#[derive(Debug, Clone, Serialize)]
pub struct PoolMessageEntry {
    /// UNIX timestamp in milliseconds when the V1 client received the
    /// notification. Wall-clock; uses `SystemTime::now()` so the dashboard
    /// can render "5 min ago" without a separate uptime offset.
    pub timestamp_ms: u64,

    /// URL of the pool that pushed the message, in the same shape that
    /// `PoolConfig::url` carries (`stratum+tcp://host:port`). Empty string
    /// if the message arrived before a pool URL was known (should not happen
    /// in practice since `client.show_message` is mining-loop-only, but
    /// defensive).
    pub pool_url: String,

    /// The raw message string from the pool, truncated to 1024 chars on
    /// ingest. Not parsed — pools occasionally embed HTML/ANSI that the
    /// dashboard renders as plain text.
    pub message: String,
}

/// Quota pool-group observability (round-4, 2026-11-05): the MANDATORY
/// paired accounting telemetry. Under `submitted_work` accounting a
/// read-and-discard pool earns full service credit at 0 % conversion — an
/// operator dashboarding only quota percentages must still see each pool's
/// conversion ratio, so accepted counts, reject counts, and submitted
/// target work are exported side by side, always. Raw counters stay
/// truthful: accepted counts are never synthesized from work.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct QuotaGroupStatus {
    /// Active accounting mode ("accepted" | "submitted_work"). Empty when
    /// no quota scheduler is active (failover/weighted_split routing, or
    /// quota mode with fewer than two pools).
    pub accounting: String,
    /// One telemetry row per configured pool, in pool order.
    pub pools: Vec<QuotaPoolStatus>,
}

/// One pool's paired quota accounting columns.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct QuotaPoolStatus {
    /// Configured quota weight (raw; ≥ 1).
    pub weight: u32,
    /// Accepted user-route shares (raw truth; drives rotation in
    /// "accepted" mode).
    pub accepted_shares: u64,
    /// Rejected user-route shares (conversion denominator; never drives
    /// selection in either mode).
    pub rejected_shares: u64,
    /// Accumulated submitted target work in nanounits —
    /// `round(pool_target_difficulty × 10⁹)` per fully-successful submit
    /// write (integer fixed-point; never f64 accumulation). Drives
    /// rotation in "submitted_work" mode. Render as
    /// `nanounits / 1e9` for difficulty units.
    pub submitted_target_work_nanounits: u128,
    /// Whether the scheduler currently considers the pool live.
    pub live: bool,
}

#[allow(dead_code)]
fn default_rolling_acceptance_pct() -> f64 {
    100.0
}

impl Default for StratumStats {
    fn default() -> Self {
        Self {
            shares_submitted: 0,
            shares_unresolved: 0,
            pending_submit_dropped: 0,
            shares_accepted: 0,
            shares_rejected: 0,
            jobs_received: 0,
            current_difficulty: 0.0,
            active_pool_index: 0,
            donating: false,
            donation_active_url: String::new(),
            donation_active_worker: String::new(),
            donation_pool_index: 0,
            donation_time_s: 0,
            donation_shares: 0,
            latency_ms: 0,
            last_latency_ms: None,
            per_pool_latency_ms: Vec::new(),
            connected: false,
            failover: PoolFailoverStatus::default(),
            hashrate_split: HashrateSplitStatus::default(),
            donation_metrics: DonationMetrics::default(),
            // W6.3: empty rolling window reports 100.0% — the "no
            // rolling evidence of rejection" baseline. The gate
            // composes this with chip HW err + clean-window count, so
            // a fresh boot can never spuriously authorize step-up.
            rolling_acceptance_pct: 100.0,
            rolling_acceptance_count: (0, 0),
            pool_message_log: Vec::new(),
            quota: QuotaGroupStatus::default(),
        }
    }
}

/// W11.13 — bounded per-pool message log capacity. Pools occasionally
/// stream chatty MOTD-style notices; cap at 16 to bound memory while still
/// preserving enough recent history for the dashboard to render a useful
/// timeline.
pub const POOL_MESSAGE_LOG_CAPACITY: usize = 16;

/// W11.13 — per-message length cap. Pools that embed long banners (HTML or
/// ANSI escape sequences) can otherwise force unbounded `String` growth on
/// every notification.
pub const POOL_MESSAGE_MAX_LEN: usize = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sv2_mining_dialect_defaults_legacy_and_round_trips_per_pool() {
        let old = r#"{"url":"stratum+tcp://pool.invalid:3333","worker":"w","password":"x"}"#;
        let mut pool: PoolConfig = serde_json::from_str(old).unwrap();
        assert_eq!(pool.sv2_mining_dialect, Sv2MiningDialect::LegacyBraiins);
        pool.sv2_mining_dialect = Sv2MiningDialect::SriMinNtime;
        let encoded = serde_json::to_value(&pool).unwrap();
        assert_eq!(encoded["sv2_mining_dialect"], "sri_min_ntime");
        let decoded: PoolConfig = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.sv2_mining_dialect, Sv2MiningDialect::SriMinNtime);
    }

    #[test]
    fn sv2_mining_dialect_rejects_unknown_and_wrong_types() {
        for value in [
            serde_json::json!("auto"),
            serde_json::json!(true),
            serde_json::json!(2),
            serde_json::Value::Null,
        ] {
            let result = serde_json::from_value::<PoolConfig>(serde_json::json!({
                "url": "stratum+tcp://pool.invalid:3333", "worker": "w", "password": "x",
                "sv2_mining_dialect": value,
            }));
            assert!(
                result.is_err(),
                "invalid explicit dialect must not silently default"
            );
        }
    }


    // -----------------------------------------------------------------------
    // Constant + range-helper pins.
    // -----------------------------------------------------------------------

    /// FIX-H / H-03 (2026-11-03): the serde default for the no-notify
    /// failover window is 90 s (was 300 s). Dead-pool failover in the
    /// cgminer 45-90 s class; see `default_no_notify_failover_secs`.
    #[test]
    fn no_notify_failover_serde_default_is_the_90s_dead_pool_window() {
        assert_eq!(default_no_notify_failover_secs(), 90);
        let config: StratumConfig = serde_json::from_str(
            r#"{"pool1":{"url":"stratum+tcp://pool.example.com:3333","worker":"u.w","password":"x"}}"#,
        )
        .unwrap_or_else(|error| panic!("minimal StratumConfig must deserialize: {error}"));
        assert_eq!(config.no_notify_failover_secs, 90);
    }

    #[test]
    fn extranonce2_size_constants_are_pinned() {
        // Default 4 bytes (typical V1 pool default), max 8 bytes (the
        // upper bound that fits in a u64 counter without lossy formatting).
        // A bump in either silently changes the wire shape for every
        // downstream V1 path.
        assert_eq!(DEFAULT_V1_EXTRANONCE2_SIZE, 4);
        assert_eq!(MAX_V1_EXTRANONCE2_SIZE, 8);
    }

    #[test]
    fn is_valid_v1_extranonce2_size_accepts_inclusive_range_1_to_8() {
        // Pin every accepted value across the 1..=MAX boundary. Off-by-one
        // here would silently disable mid-session extranonce rotation
        // for a pool using the boundary size.
        for size in 1..=MAX_V1_EXTRANONCE2_SIZE {
            assert!(
                is_valid_v1_extranonce2_size(size),
                "size={size} must be accepted (within 1..={MAX_V1_EXTRANONCE2_SIZE})"
            );
        }
    }

    #[test]
    fn is_valid_v1_extranonce2_size_rejects_out_of_range() {
        // Zero and oversize values must be rejected. The pool-message
        // parser uses this gate to reject malformed `mining.set_extranonce`
        // sizes; a refactor that flipped to inclusive zero would silently
        // accept a degenerate "no extranonce" rotation.
        assert!(!is_valid_v1_extranonce2_size(0));
        assert!(!is_valid_v1_extranonce2_size(MAX_V1_EXTRANONCE2_SIZE + 1));
        assert!(!is_valid_v1_extranonce2_size(100));
        assert!(!is_valid_v1_extranonce2_size(usize::MAX));
    }

    #[test]
    fn s9_default_nominal_hashrate_is_explicit_and_detectable() {
        // P2-9: multi-TH platforms must not silently inherit S9 13.5 TH/s.
        assert_eq!(default_nominal_hashrate(), 13500.0);
        assert!(is_s9_default_nominal_hashrate(13500.0));
        assert!(!is_s9_default_nominal_hashrate(110_000.0));
        assert!(!is_s9_default_nominal_hashrate(500.0));
    }

    #[test]
    fn hash_on_disconnect_is_log_note_only_never_cuts_hash() {
        // P2-8: field name is historical; semantics must stay log-only until a
        // real cut path is designed (thermal remains the safety backstop).
        assert!(!HASH_ON_DISCONNECT_CUTS_ASIC_HASH);
        assert_eq!(
            hash_on_disconnect_semantics(),
            HashOnDisconnectSemantics::LogNoteOnly
        );
    }

    #[test]
    fn hash_on_disconnect_policy_default_is_v1_keep_last_job() {
        // DESK_NOW rank 12: exposing the trichotomy must not change V1 mining.
        assert_eq!(
            HashOnDisconnectPolicy::default(),
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert_eq!(
            HashOnDisconnectPolicy::v1_mining_default(),
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert_eq!(
            HashOnDisconnectPolicy::from_legacy_v1_flag(true),
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert_eq!(
            HashOnDisconnectPolicy::from_legacy_v1_flag(false),
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert!(!HashOnDisconnectPolicy::KeepLastJob.is_luxos_style_work_cut());
        assert!(HashOnDisconnectPolicy::StopOnDisconnect.is_luxos_style_work_cut());
        assert!(!HashOnDisconnectPolicy::PoolRequested.is_luxos_style_work_cut());
        HashOnDisconnectPolicy::KeepLastJob
            .refuse_unimplemented()
            .expect("keep_last_job is the shipped V1 policy");
        HashOnDisconnectPolicy::StopOnDisconnect
            .refuse_unimplemented()
            .expect("stop_on_disconnect is nameable (LuxOS-style; not V1)");
        let err = HashOnDisconnectPolicy::PoolRequested
            .refuse_unimplemented()
            .expect_err("pool_requested must fail closed");
        assert!(err.contains("not implemented"));
        assert!(HashOnDisconnectPolicy::KeepLastJob
            .api_label()
            .contains("does not cut hash"));
        assert!(HashOnDisconnectPolicy::StopOnDisconnect
            .api_label()
            .contains("NOT what the V1"));
        assert_eq!(
            format!("{}", HashOnDisconnectPolicy::KeepLastJob),
            "keep_last_job"
        );
        assert_eq!(
            format!("{}", HashOnDisconnectPolicy::StopOnDisconnect),
            "stop_on_disconnect"
        );
        assert_eq!(
            format!("{}", HashOnDisconnectPolicy::PoolRequested),
            "pool_requested"
        );
    }

    #[test]
    fn hash_on_disconnect_policy_serde_is_snake_case() {
        assert_eq!(
            serde_json::from_str::<HashOnDisconnectPolicy>("\"keep_last_job\"").unwrap(),
            HashOnDisconnectPolicy::KeepLastJob
        );
        assert_eq!(
            serde_json::from_str::<HashOnDisconnectPolicy>("\"stop_on_disconnect\"").unwrap(),
            HashOnDisconnectPolicy::StopOnDisconnect
        );
        assert_eq!(
            serde_json::from_str::<HashOnDisconnectPolicy>("\"pool_requested\"").unwrap(),
            HashOnDisconnectPolicy::PoolRequested
        );
        assert!(serde_json::from_str::<HashOnDisconnectPolicy>("\"true\"").is_err());
        assert!(serde_json::from_str::<HashOnDisconnectPolicy>("true").is_err());
    }

    /// The flipped flag law (Z4 §2.5, atomic D4 flip 2026-11-07): the
    /// DATUM client EXISTS and is sim-proven, so the flag is `true` in
    /// EVERY build and the name is not `CLAIM_UNSAFE`. Naming follows the
    /// feature cut; routing is the router's law (the string never routes
    /// — `protocol = "datum"` is a configuration error there).
    #[test]
    fn datum_protocol_flag_is_true_and_naming_follows_the_feature() {
        assert!(DATUM_PROTOCOL_SUPPORTED);
        refuse_datum_protocol(None).expect("absent protocol is not a naming question");
        refuse_datum_protocol(Some("sv1")).unwrap();
        refuse_datum_protocol(Some("sv2")).unwrap();
        refuse_datum_protocol(Some("auto")).unwrap();
        #[cfg(feature = "datum")]
        {
            // Client compiled in: naming `datum` is honest (sim tier).
            refuse_datum_protocol(Some("datum"))
                .expect("naming is honest with the client compiled in");
            refuse_datum_protocol(Some("DATUM")).unwrap();
            refuse_datum_protocol(Some("datum+tcp")).unwrap();
            refuse_datum_protocol(Some("datum:ocean")).unwrap();
        }
        #[cfg(not(feature = "datum"))]
        {
            // The client is not in this build: fail-closed with the
            // opt-in feature named (a tier statement, not CLAIM_UNSAFE —
            // the client exists upstream of the feature cut).
            let err = refuse_datum_protocol(Some("datum"))
                .expect_err("datum without the feature is refused");
            assert!(err.contains("not compiled into this build"), "{err}");
            assert!(refuse_datum_protocol(Some("DATUM")).is_err());
            assert!(refuse_datum_protocol(Some("datum+tcp")).is_err());
            assert!(refuse_datum_protocol(Some("datum:ocean")).is_err());
        }
    }

    #[test]
    fn resolve_nominal_prefers_profile_over_zero_and_s9_default() {
        let s19j_class = 110_000.0_f32;
        let (ghs, src) = resolve_nominal_hashrate_ghs(0.0, Some(s19j_class));
        assert_eq!(ghs, s19j_class);
        assert_eq!(src, NominalHashrateSource::MinerProfile);

        let (ghs, src) = resolve_nominal_hashrate_ghs(default_nominal_hashrate(), Some(s19j_class));
        assert_eq!(ghs, s19j_class);
        assert_eq!(src, NominalHashrateSource::MinerProfile);
        assert!(sv2_standard_channel_unsafe_for_ghs(ghs));
        assert!(sv2_prefer_extended_for_ghs(ghs));
    }

    #[test]
    fn resolve_nominal_prefers_enumerated_geometry_over_profile() {
        // Partial enum (e.g. 2 of 3 boards) must win over full profile claim.
        let profile = 110_000.0_f32;
        let enumerated = 73_000.0_f32;
        let (ghs, src) =
            resolve_nominal_hashrate_ghs_with_geometry(0.0, Some(profile), Some(enumerated));
        assert_eq!(ghs, enumerated);
        assert_eq!(src, NominalHashrateSource::EnumeratedGeometry);

        // Also when config still holds the S9 serde default footgun.
        let (ghs, src) = resolve_nominal_hashrate_ghs_with_geometry(
            default_nominal_hashrate(),
            Some(profile),
            Some(enumerated),
        );
        assert_eq!(ghs, enumerated);
        assert_eq!(src, NominalHashrateSource::EnumeratedGeometry);

        // Explicit operator config still wins over live geometry.
        let (ghs, src) =
            resolve_nominal_hashrate_ghs_with_geometry(50_000.0, Some(profile), Some(enumerated));
        assert_eq!(ghs, 50_000.0);
        assert_eq!(src, NominalHashrateSource::ConfiguredExplicit);

        // No enum → fall back to profile (legacy two-arg path).
        let (ghs, src) = resolve_nominal_hashrate_ghs_with_geometry(0.0, Some(profile), None);
        assert_eq!(ghs, profile);
        assert_eq!(src, NominalHashrateSource::MinerProfile);
    }

    #[test]
    fn resolve_nominal_keeps_explicit_non_s9_config() {
        let (ghs, src) = resolve_nominal_hashrate_ghs(50_000.0, Some(110_000.0));
        assert_eq!(ghs, 50_000.0);
        assert_eq!(src, NominalHashrateSource::ConfiguredExplicit);
    }

    #[test]
    fn resolve_nominal_unset_zero_without_profile() {
        let (ghs, src) = resolve_nominal_hashrate_ghs(0.0, None);
        assert_eq!(ghs, 0.0);
        assert_eq!(src, NominalHashrateSource::UnsetZero);
        assert!(!sv2_standard_channel_unsafe_for_ghs(ghs));
    }

    #[test]
    fn resolve_nominal_s9_default_when_no_profile() {
        let (ghs, src) = resolve_nominal_hashrate_ghs(default_nominal_hashrate(), None);
        assert_eq!(ghs, default_nominal_hashrate());
        assert_eq!(src, NominalHashrateSource::S9SerdeDefault);
        assert!(sv2_standard_channel_unsafe_for_ghs(ghs));
        assert!(sv2_prefer_extended_for_ghs(ghs));
    }

    #[test]
    fn default_version_rolling_mask_is_bip310_canonical() {
        // 0x1fff_e000 is the BIP310 canonical version-rolling mask used
        // by every standard ASICBoost implementation. A refactor that
        // narrowed it would silently lose ASICBoost efficiency; widening
        // would risk pool rejection of shares.
        assert_eq!(default_version_rolling_mask(), 0x1fff_e000);
    }

    #[test]
    fn default_sv2_max_inbound_frame_bytes_is_secure_by_default_1mib() {
        // SV2 inbound-frame cap (strat-09 hardening): a TOML config
        // without `sv2_max_inbound_frame_bytes` MUST get the 1 MiB
        // operational cap, NOT 0 (disabled). Pinning the literal here
        // catches a refactor that flips the secure-by-default value or
        // silently turns the protection off. Plan/review:
        //
        assert_eq!(default_sv2_max_inbound_frame_bytes(), 1_048_576);
        // Far below the 16 MiB wire max (so it actually constrains the
        // amplification vector) and far above the largest realistic
        // pool→miner mining message (≈139 KB) so it never false-rejects.
        assert!(default_sv2_max_inbound_frame_bytes() < (1 << 24) - 1);
        assert!(default_sv2_max_inbound_frame_bytes() > 65_535 + 65_535 + 255 * 32);
    }

    #[test]
    fn default_v1_max_inbound_line_bytes_is_secure_by_default_64kib() {
        // V1 inbound-line cap (strat-09): a TOML config without
        // `v1_max_inbound_line_bytes` MUST get the 64 KiB operational
        // cap, NOT 0 (disabled). Pinning the literal catches a refactor
        // that flips the secure-by-default value off. Plan/review:
        //
        assert_eq!(default_v1_max_inbound_line_bytes(), 65_536);
        // Comfortably above the largest realistic pool→miner V1 line
        // (a full `mining.notify` < ~4 KB) so it never false-rejects,
        // and far below the OOM zone on a 228 MB-class miner.
        assert!(default_v1_max_inbound_line_bytes() >= 16 * 1024);
        assert!(default_v1_max_inbound_line_bytes() <= 256 * 1024);
    }

    // -----------------------------------------------------------------------
    // JobTemplate::is_flush_only contract.
    //
    // The flush-only sentinel differentiates "stale-work clear" templates
    // from real mining work.  wired the work dispatcher to flush
    // ASIC work without dispatching when this returns true. A refactor
    // that broke any of the seven conditions would silently dispatch
    // empty work to the ASIC OR fail to flush stale work on pool switch.
    // -----------------------------------------------------------------------

    fn flush_only_template() -> JobTemplate {
        JobTemplate {
            work_generation: WorkGeneration::UNTRACKED,
            v1_work_domain: None,
            job_id: String::new(),
            prev_block_hash: [0u8; 32],
            coinbase1: Vec::new(),
            coinbase2: Vec::new(),
            merkle_branches: Vec::new(),
            version: 0,
            nbits: 0,
            ntime: 0,
            clean_jobs: true,
            share_target: [0xFFu8; 32],
            extranonce1: Vec::new(),
            extranonce2_size: 0,
            version_mask: 0,
            merkle_root: [0u8; 32],
            pool_difficulty: 0.0,
        }
    }

    #[test]
    fn is_flush_only_true_for_clean_jobs_with_empty_payload() {
        let template = flush_only_template();
        assert!(template.is_flush_only());
    }

    #[test]
    fn is_flush_only_false_when_clean_jobs_is_false() {
        let mut template = flush_only_template();
        template.clean_jobs = false;
        assert!(
            !template.is_flush_only(),
            "non-clean_jobs template is NOT a flush sentinel"
        );
    }

    #[test]
    fn is_flush_only_false_when_job_id_present() {
        // A real notify always carries a job_id. Pin that any non-empty
        // job_id disqualifies the flush sentinel.
        let mut template = flush_only_template();
        template.job_id = "real-job".to_string();
        assert!(!template.is_flush_only());
    }

    #[test]
    fn is_flush_only_false_when_coinbase_present() {
        let mut template = flush_only_template();
        template.coinbase1 = vec![0x01];
        assert!(!template.is_flush_only());

        let mut template = flush_only_template();
        template.coinbase2 = vec![0x02];
        assert!(!template.is_flush_only());
    }

    #[test]
    fn is_flush_only_false_when_merkle_branches_present() {
        let mut template = flush_only_template();
        template.merkle_branches = vec![[0x33; 32]];
        assert!(!template.is_flush_only());
    }

    #[test]
    fn is_flush_only_false_when_prev_block_hash_present() {
        let mut template = flush_only_template();
        template.prev_block_hash = [0x44; 32];
        assert!(!template.is_flush_only());
    }

    #[test]
    fn is_flush_only_false_when_merkle_root_present() {
        // SV2 standard channel templates carry merkle_root directly. A
        // template with merkle_root set is real work, not a flush.
        let mut template = flush_only_template();
        template.merkle_root = [0x55; 32];
        assert!(!template.is_flush_only());
    }

    // -----------------------------------------------------------------------
    // SW-11: bounded host-driven ntime roll.
    //
    // The parity invariant is that the ntime a work unit is HASHED with is the
    // exact ntime it is SUBMITTED with — and that a host-driven roll can never
    // step a share's ntime out of the pool's accepted window (which would make
    // it a guaranteed reject, caught by the SW-03 pre-submit guard). These
    // tests pin: (a) no-roll is byte-identical to the job ntime, (b) a normal
    // roll advances by exactly the requested amount, (c) an over-window roll
    // clamps to the window edge — never past it, and (d) the roll is
    // wrap-safe at the u32 ceiling.
    // -----------------------------------------------------------------------

    fn ntime_roll_template(base_ntime: u32) -> JobTemplate {
        JobTemplate {
            work_generation: WorkGeneration::UNTRACKED,
            v1_work_domain: None,
            job_id: "roll".to_string(),
            prev_block_hash: [0x11; 32],
            coinbase1: vec![0x01],
            coinbase2: vec![0x02],
            merkle_branches: Vec::new(),
            version: 0x2000_0000,
            nbits: 0x1703_4219,
            ntime: base_ntime,
            clean_jobs: false,
            share_target: [0xFF; 32],
            extranonce1: vec![0xAA, 0xBB, 0xCC, 0xDD],
            extranonce2_size: 4,
            version_mask: 0x1fff_e000,
            merkle_root: [0u8; 32],
            pool_difficulty: 1.0,
        }
    }

    #[test]
    fn roll_ntime_zero_is_identity_to_job_ntime() {
        // The default (no-roll) path MUST be byte-identical to the job ntime —
        // this is what keeps the shipped behavior unchanged until a driver opts
        // into rolling.
        let job = ntime_roll_template(1_700_000_000);
        assert_eq!(
            job.roll_ntime_within_window(0, DEFAULT_NTIME_ROLL_WINDOW_SECS),
            1_700_000_000
        );
    }

    #[test]
    fn roll_ntime_advances_by_requested_amount_within_window() {
        // A 30 s roll inside the 60 s default window advances by exactly 30 s.
        let job = ntime_roll_template(1_700_000_000);
        assert_eq!(
            job.roll_ntime_within_window(30, DEFAULT_NTIME_ROLL_WINDOW_SECS),
            1_700_000_030
        );
    }

    #[test]
    fn roll_ntime_clamps_to_window_edge_never_past_it() {
        // Requesting a roll FAR beyond the window lands exactly on the window
        // edge — never past it. This is the load-bearing safety property: a
        // host roll can never produce an out-of-window (guaranteed-reject)
        // ntime, no matter what roll value a buggy caller passes.
        let job = ntime_roll_template(1_700_000_000);
        let window = DEFAULT_NTIME_ROLL_WINDOW_SECS;
        assert_eq!(
            job.roll_ntime_within_window(u32::MAX, window),
            1_700_000_000u32.saturating_add(window)
        );
        // Exactly at the window is allowed (inclusive edge).
        assert_eq!(
            job.roll_ntime_within_window(window, window),
            1_700_000_000 + window
        );
    }

    #[test]
    fn roll_ntime_is_wrap_safe_at_u32_ceiling() {
        // A job whose ntime is near the u32 ceiling must saturate, not wrap to a
        // tiny timestamp (which would be a 1970-era ntime → guaranteed reject).
        let job = ntime_roll_template(u32::MAX - 5);
        assert_eq!(
            job.roll_ntime_within_window(60, DEFAULT_NTIME_ROLL_WINDOW_SECS),
            u32::MAX
        );
    }

    #[test]
    fn default_ntime_roll_window_is_conservative_and_inside_consensus() {
        // Pin the default roll budget: a small forward headroom (60 s), far
        // inside the ±7200 s SW-03 consensus reject window. A refactor that
        // widened this toward (or past) the consensus edge would risk
        // pool-side rejects on clock-skewed pools and must update this test.
        assert_eq!(DEFAULT_NTIME_ROLL_WINDOW_SECS, 60);
        assert!(DEFAULT_NTIME_ROLL_WINDOW_SECS < 7200);
    }

    // -----------------------------------------------------------------------
    // DonationConfig defaults — drift here silently redirects miner donations.
    //
    // CRITICAL: the donation config defaults specify which pool, worker,
    // and percentage donations go to. A refactor that changed any of
    // these without explicit operator coordination would silently
    // redirect donations to a different recipient. Pin every field.
    //
    // RE-ANCHORED 2026-09-01 (C6, operator decision): DCENT_OS ships with
    // ZERO mandatory fee — donation is DISABLED and 0% by default. The
    // opt-in route still targets D-Central's pool/worker below. The prior
    // pins (enabled=true @ 2.0%) described the old default-on posture and
    // were flipped as part of that decision, not silently weakened: the
    // opt-in recipient pins are preserved unchanged.
    // -----------------------------------------------------------------------

    #[test]
    fn donation_default_is_zero_fee_and_opt_in() {
        let donation = DonationConfig::default();

        // Disabled by default — donations are strictly opt-in. This is the
        // 0%-fee posture: nothing is ever taken without an explicit opt-in.
        assert!(
            !donation.enabled,
            "donation must default to disabled (0% mandatory-fee posture)"
        );

        // 0.0% — an enabled-but-inherited percent must never leak through
        // the default path.
        assert!(
            (donation.percent - 0.0).abs() < f32::EPSILON,
            "donation percent must default to 0.0%, got {}",
            donation.percent
        );

        // The opt-in recipient is still D-Central's pool with the
        // "DungeonMaster" worker name. A refactor that flipped either of
        // these would silently redirect opted-in donations.
        assert_eq!(donation.pool_url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(donation.worker, "DungeonMaster");
        assert_eq!(donation.password, "x");
    }

    #[test]
    fn donation_default_fallback_is_braiins_pool_with_dungeonmaster_worker() {
        let donation = DonationConfig::default();

        assert!(donation.fallback_enabled);
        assert_eq!(
            donation.fallback_pool_url,
            "stratum+tcp://stratum.braiins.com:3333"
        );
        // The fallback authorizes as D-Central's "DungeonMaster" worker — the
        // same handle as the primary DCENT_Pool route — so donations are
        // credited to D-Central even while shares route through Braiins Pool
        // when the primary endpoint is unreachable.
        assert_eq!(donation.fallback_worker, "DungeonMaster");
        assert_eq!(donation.fallback_password, "x");
    }

    #[test]
    fn donation_default_cycle_is_one_hour() {
        // 3600s cycle at an opted-in 2% donation = 72s donating per hour.
        // Pin so a refactor doesn't silently shorten or lengthen the cycle.
        assert_eq!(DonationConfig::default().cycle_duration_s, 3600);
    }

    #[test]
    fn donation_config_round_trips_through_json_with_all_defaults_present() {
        // Serializing the default and parsing back must produce an
        // identical struct — pins that no field gets accidentally
        // dropped or renamed.
        let original = DonationConfig::default();
        let json = serde_json::to_string(&original).unwrap();
        let recovered: DonationConfig = serde_json::from_str(&json).unwrap();

        assert_eq!(original.enabled, recovered.enabled);
        assert_eq!(original.percent, recovered.percent);
        assert_eq!(original.pool_url, recovered.pool_url);
        assert_eq!(original.worker, recovered.worker);
        assert_eq!(original.password, recovered.password);
        assert_eq!(original.fallback_enabled, recovered.fallback_enabled);
        assert_eq!(original.fallback_pool_url, recovered.fallback_pool_url);
        assert_eq!(original.fallback_worker, recovered.fallback_worker);
        assert_eq!(original.fallback_password, recovered.fallback_password);
        assert_eq!(original.cycle_duration_s, recovered.cycle_duration_s);
    }

    #[test]
    fn donation_config_serde_default_fills_missing_fields() {
        // Old config files predate some donation fields. Pin that the
        // `#[serde(default = "...")]` attributes correctly fill the
        // missing fields with the intended (0% opt-in) defaults.
        let bare = "{}";
        let donation: DonationConfig = serde_json::from_str(bare).unwrap();

        assert!(!donation.enabled);
        assert!((donation.percent - 0.0).abs() < f32::EPSILON);
        assert_eq!(donation.pool_url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(donation.worker, "DungeonMaster");
        assert!(donation.fallback_enabled);
        assert_eq!(donation.cycle_duration_s, 3600);
    }

    #[test]
    fn donation_config_opt_in_round_trip_activates_time_slicing() {
        // The opt-in path must stay fully functional end-to-end at the
        // config layer: an operator setting enabled=true + percent>=1
        // keeps the pinned pool/worker route and the one-hour cycle
        // (the time-slice machinery in v1/client.rs keys off exactly
        // these fields).
        let opted_in = r#"{"enabled":true,"percent":2.0}"#;
        let donation: DonationConfig = serde_json::from_str(opted_in).unwrap();

        assert!(donation.enabled);
        assert!((donation.percent - 2.0).abs() < f32::EPSILON);
        assert_eq!(donation.pool_url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(donation.worker, "DungeonMaster");
        assert_eq!(donation.cycle_duration_s, 3600);
    }

    #[test]
    fn donation_config_partial_override_keeps_remaining_defaults() {
        // An operator override of just `percent` should NOT reset the
        // pool URL or worker to anything other than the pinned defaults.
        let overridden = r#"{"percent":1.5}"#;
        let donation: DonationConfig = serde_json::from_str(overridden).unwrap();

        assert!((donation.percent - 1.5).abs() < f32::EPSILON);
        // Other fields stay at default.
        assert_eq!(donation.pool_url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(donation.worker, "DungeonMaster");
        assert_eq!(donation.cycle_duration_s, 3600);
    }

    // -----------------------------------------------------------------------
    // DonationConfig percent gate (wave-9 config-robust2 quirk 1).
    //
    // NaN / +inf / -inf / negative / >100.0 must be REJECTED at
    // deserialization time with an error that names the field and states
    // the allowed range; 0.0 / 2.0 / 100.0 must parse. serde_json accepts
    // NaN / Infinity / -Infinity float tokens, so the non-finite path is
    // exercisable through JSON exactly as TOML would deliver it (the
    // TOML `nan`/`inf` literals are proven on the daemon side).
    //
    // Why this gate exists: TOML carries `nan`/`inf` float literals, and
    // the classic `p < 0.0 || p > 5.0` validator returns false for NaN on
    // both arms — a NaN percent used to sail through to the donation
    // scheduler math (wave-8 PIN 3).
    // -----------------------------------------------------------------------

    /// Helper: assert `percent` rejection and return the error text.
    fn assert_percent_rejected(json: &str) -> String {
        match serde_json::from_str::<DonationConfig>(json) {
            Ok(donation) => panic!(
                "{json} must be rejected at deserialize time, parsed percent={}",
                donation.percent
            ),
            Err(err) => err.to_string(),
        }
    }

    /// Same as [`assert_percent_rejected`] but for TOML text — the format
    /// that actually carries `nan` / `inf` float literals into the config
    /// layer (JSON cannot represent non-finite numbers; serde_json rejects
    /// them at the grammar level, which is itself fail-closed and pinned
    /// below).
    fn assert_percent_rejected_toml(text: &str) -> String {
        match toml::from_str::<DonationConfig>(text) {
            Ok(donation) => panic!(
                "{text} must be rejected at deserialize time, parsed percent={}",
                donation.percent
            ),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn donation_percent_nan_is_rejected_at_deserialize_time() {
        // TOML `nan` literal — the real-world vector (wave-8 PIN 3).
        let msg = assert_percent_rejected_toml("percent = nan");
        // Homer-grade: name the field, echo the bad value, state the
        // allowed range, show a valid example.
        assert!(msg.contains("percent"), "message must name the field: {msg}");
        assert!(msg.contains("NaN"), "message must echo the bad value: {msg}");
        assert!(msg.contains("0.0") && msg.contains("100.0"), "message must state the range: {msg}");
        assert!(msg.contains("2.0"), "message must show a valid example: {msg}");
        // JSON cannot even spell NaN: the grammar itself rejects it
        // (fail-closed one layer earlier — still never reaches the field).
        let json_err = serde_json::from_str::<DonationConfig>(r#"{"percent": NaN}"#)
            .expect_err("JSON grammar must reject NaN");
        assert!(!json_err.to_string().is_empty());
    }

    #[test]
    fn donation_percent_positive_infinity_is_rejected_at_deserialize_time() {
        let msg = assert_percent_rejected_toml("percent = inf");
        assert!(msg.contains("percent"), "{msg}");
        assert!(msg.contains("inf"), "message must echo the bad value: {msg}");
        // A finite JSON magnitude that overflows f32 (+inf after
        // conversion) is caught by the same gate.
        let msg = assert_percent_rejected(r#"{"percent": 1e40}"#);
        assert!(msg.contains("percent"), "{msg}");
        assert!(msg.contains("inf"), "f32-overflow must land in the gate: {msg}");
    }

    #[test]
    fn donation_percent_negative_infinity_is_rejected_at_deserialize_time() {
        let msg = assert_percent_rejected_toml("percent = -inf");
        assert!(msg.contains("percent"), "{msg}");
        assert!(msg.contains("-inf"), "message must echo the bad value: {msg}");
        // JSON equivalent: a negative magnitude beyond f32 range.
        let msg = assert_percent_rejected(r#"{"percent": -1e40}"#);
        assert!(msg.contains("percent"), "{msg}");
        assert!(msg.contains("-inf"), "{msg}");
    }

    #[test]
    fn donation_percent_negative_finite_is_rejected_at_deserialize_time() {
        for bad in [r#"{"percent": -0.0001}"#, r#"{"percent": -1.0}"#, r#"{"percent": -100.0}"#] {
            let msg = assert_percent_rejected(bad);
            assert!(msg.contains("percent"), "{msg}");
            assert!(msg.contains("0.0"), "message must state the range: {msg}");
        }
        // The same rejection through TOML text.
        let msg = assert_percent_rejected_toml("percent = -1.0");
        assert!(msg.contains("percent") && msg.contains("0.0"), "{msg}");
    }

    #[test]
    fn donation_percent_above_one_hundred_is_rejected_at_deserialize_time() {
        for bad in [
            r#"{"percent": 100.0001}"#,
            r#"{"percent": 1000.0}"#,
            r#"{"percent": 1e39}"#,
        ] {
            let msg = assert_percent_rejected(bad);
            assert!(msg.contains("percent"), "{msg}");
            assert!(msg.contains("100.0"), "message must state the range: {msg}");
        }
        let msg = assert_percent_rejected_toml("percent = 100.5");
        assert!(msg.contains("percent") && msg.contains("100.0"), "{msg}");
    }

    #[test]
    fn donation_percent_accepts_zero_two_and_one_hundred_boundaries() {
        for (json, expected) in [
            (r#"{"percent": 0.0}"#, 0.0_f32),
            (r#"{"percent": 2.0}"#, 2.0_f32),
            (r#"{"percent": 100.0}"#, 100.0_f32),
        ] {
            let donation: DonationConfig = serde_json::from_str(json)
                .unwrap_or_else(|err| panic!("{json} must parse (hard sanity range): {err}"));
            assert!((donation.percent - expected).abs() < f32::EPSILON);
            // The pinned opt-in recipient survives every accepted value.
            assert_eq!(donation.pool_url, "stratum+tcp://pool.d-central.tech:3333");
            assert_eq!(donation.worker, "DungeonMaster");
        }
    }

    #[test]
    fn donation_percent_gate_fires_inside_full_config_documents_too() {
        // The gate is on the type, so it also protects every embedding.
        // A garbage percent anywhere in a document must fail the WHOLE
        // parse — no partial config. (JSON cannot spell non-finite floats;
        // a magnitude beyond f32 range converts to +inf and is caught.)
        let doc = r#"{
            "enabled": true,
            "percent": 1e40,
            "pool_url": "stratum+tcp://pool.d-central.tech:3333",
            "worker": "DungeonMaster",
            "password": "x"
        }"#;
        let err = serde_json::from_str::<DonationConfig>(doc).unwrap_err();
        assert!(err.to_string().contains("percent"));
        // Same through TOML with a literal nan and sibling fields present.
        let toml_doc = "enabled = true\npercent = nan\nworker = \"DungeonMaster\"\n";
        let err = toml::from_str::<DonationConfig>(toml_doc).unwrap_err();
        assert!(err.to_string().contains("percent"));
    }

    #[test]
    fn donation_deserialize_still_ignores_unknown_fields() {
        // Posture pin: the hand-written Deserialize keeps the OLD
        // permissive behavior for unknown keys (only `percent` gained a
        // gate). Stricter unknown-key handling is a separate decision
        // (wave-9 quirk 3) and must not ride in on this validator.
        let donation: DonationConfig =
            serde_json::from_str(r#"{"percent": 2.0, "future_field": true}"#).unwrap();
        assert!((donation.percent - 2.0).abs() < f32::EPSILON);
    }

    // -----------------------------------------------------------------------
    // DonationMetrics (donation-observability lane, wave 11).
    //
    // Pure observability state: counters + gauge updated at actual
    // transitions. These tests pin the helper math and the readout shape —
    // they must never describe a behavior change to the donation
    // time-slicing itself.
    // -----------------------------------------------------------------------

    #[test]
    fn donation_metrics_default_is_empty_and_disabled_looking() {
        let metrics = DonationMetrics::default();
        assert!(!metrics.enabled);
        assert_eq!(metrics.phase, "");
        assert_eq!(metrics.windows, 0);
        assert_eq!(metrics.donated_time_s, 0);
        assert_eq!(metrics.shares_submitted, 0);
        assert_eq!(metrics.shares_accepted, 0);
        assert_eq!(metrics.shares_rejected, 0);
        assert_eq!(metrics.transitions_total, 0);
        assert_eq!(metrics.fallback_switches, 0);
        assert!(!metrics.on_fallback);
        assert_eq!(metrics.last_fallback_reason, None);
        assert_eq!(metrics.last_transition_from, None);
        assert_eq!(metrics.last_transition_to, None);
        assert_eq!(metrics.last_transition_reason, None);
    }

    #[test]
    fn donation_metrics_phase_transitions_count_directionally() {
        // A full user->donation->user cycle is one window, one switch in
        // each direction, two total transitions, and the last-transition
        // triple reflects the most recent move.
        let mut metrics = DonationMetrics::default();
        metrics.phase = DONATION_PHASE_USER.to_string();

        metrics.note_phase_transition(DONATION_PHASE_DONATION, DONATION_TRANSITION_CYCLE_BOUNDARY);
        assert_eq!(metrics.windows, 1);
        assert_eq!(metrics.user_to_donation_switches, 1);
        assert_eq!(metrics.donation_to_user_switches, 0);
        assert_eq!(metrics.transitions_total, 1);
        assert_eq!(metrics.phase, DONATION_PHASE_DONATION);
        assert_eq!(metrics.last_transition_from.as_deref(), Some("user"));
        assert_eq!(metrics.last_transition_to.as_deref(), Some("donation"));
        assert_eq!(
            metrics.last_transition_reason.as_deref(),
            Some(DONATION_TRANSITION_CYCLE_BOUNDARY)
        );

        metrics.note_phase_transition(DONATION_PHASE_USER, DONATION_TRANSITION_CYCLE_COMPLETE);
        assert_eq!(metrics.windows, 1);
        assert_eq!(metrics.user_to_donation_switches, 1);
        assert_eq!(metrics.donation_to_user_switches, 1);
        assert_eq!(metrics.transitions_total, 2);
        assert_eq!(metrics.phase, DONATION_PHASE_USER);
        assert_eq!(metrics.last_transition_from.as_deref(), Some("donation"));
        assert_eq!(
            metrics.last_transition_reason.as_deref(),
            Some(DONATION_TRANSITION_CYCLE_COMPLETE)
        );
    }

    #[test]
    fn donation_metrics_leaving_donation_clears_fallback_flag() {
        // on_fallback is only meaningful inside a donation window; every
        // window starts on the primary route, so leaving (or disabling)
        // must clear it.
        let mut metrics = DonationMetrics::default();
        metrics.phase = DONATION_PHASE_DONATION.to_string();
        metrics.note_fallback("donation_connect_error");
        assert!(metrics.on_fallback);
        assert_eq!(metrics.fallback_switches, 1);
        assert_eq!(
            metrics.last_fallback_reason.as_deref(),
            Some("donation_connect_error")
        );

        metrics.note_phase_transition(
            DONATION_PHASE_USER,
            DONATION_TRANSITION_RESUME_AFTER_FAILURE,
        );
        assert!(!metrics.on_fallback);
        // The fallback counter + reason survive as history.
        assert_eq!(metrics.fallback_switches, 1);
        assert_eq!(
            metrics.last_fallback_reason.as_deref(),
            Some("donation_connect_error")
        );
    }

    #[test]
    fn donation_metrics_disabled_transition_counts_but_no_window() {
        // Donation->Disabled (auth revoked) is a real observable transition
        // but not a window return: neither directional counter moves.
        let mut metrics = DonationMetrics::default();
        metrics.phase = DONATION_PHASE_DONATION.to_string();
        metrics.note_phase_transition(DONATION_PHASE_DISABLED, DONATION_TRANSITION_AUTH_REVOKED);
        assert_eq!(metrics.windows, 0);
        assert_eq!(metrics.user_to_donation_switches, 0);
        assert_eq!(metrics.donation_to_user_switches, 0);
        assert_eq!(metrics.transitions_total, 1);
        assert_eq!(metrics.phase, DONATION_PHASE_DISABLED);
    }

    #[test]
    fn donation_metrics_share_and_time_helpers_accumulate_saturating() {
        let mut metrics = DonationMetrics::default();
        metrics.note_share_submitted();
        metrics.note_share_submitted();
        metrics.note_share_accepted();
        metrics.note_share_rejected();
        assert_eq!(metrics.shares_submitted, 2);
        assert_eq!(metrics.shares_accepted, 1);
        assert_eq!(metrics.shares_rejected, 1);
        metrics.add_donated_seconds(72);
        metrics.add_donated_seconds(72);
        assert_eq!(metrics.donated_time_s, 144);
        // Saturating: u64::MAX + 1 must not panic or wrap.
        metrics.add_donated_seconds(u64::MAX);
        metrics.add_donated_seconds(1);
        assert_eq!(metrics.donated_time_s, u64::MAX);
    }

    #[test]
    fn donation_metrics_status_line_shape_is_pinned() {
        // SHAPE PIN — the operator one-line readout. Any change to this
        // format is a contract change for log scrapers and the operator
        // doc; update the pinned literal here in the same commit.
        let mut metrics = DonationMetrics {
            enabled: true,
            percent: 2.0,
            cycle_duration_s: 3600,
            phase: DONATION_PHASE_USER.to_string(),
            windows: 17,
            donated_time_s: 1224,
            shares_submitted: 5,
            shares_accepted: 4,
            shares_rejected: 1,
            fallback_switches: 2,
            on_fallback: false,
            last_fallback_reason: Some("donation_connect_error".to_string()),
            last_transition_from: Some(DONATION_PHASE_DONATION.to_string()),
            last_transition_to: Some(DONATION_PHASE_USER.to_string()),
            last_transition_reason: Some(DONATION_TRANSITION_CYCLE_COMPLETE.to_string()),
            telemetry_source: "stratum_v1_client".to_string(),
            ..DonationMetrics::default()
        };
        assert_eq!(
            metrics.status_line(),
            "donation enabled=true percent=2.0 phase=user donated=1224s windows=17 \
             shares=5/5(4a/1r) fallback=2 last=donation->user(cycle_complete)"
        );

        // No transition yet: `last=none`. Empty phase renders `unknown`.
        metrics.phase = String::new();
        metrics.last_transition_from = None;
        metrics.last_transition_to = None;
        metrics.last_transition_reason = None;
        assert_eq!(
            metrics.status_line(),
            "donation enabled=true percent=2.0 phase=unknown donated=1224s windows=17 \
             shares=5/5(4a/1r) fallback=2 last=none"
        );
    }

    #[test]
    fn donation_metrics_serde_round_trips_and_defaults_fill() {
        // StratumStats embeds DonationMetrics with #[serde(default)]; old
        // serialized stats (pre-lane) must deserialize with the empty
        // metrics snapshot, and a populated snapshot must round-trip.
        #[derive(serde::Deserialize, serde::Serialize)]
        struct Wrapper {
            #[serde(default)]
            donation_metrics: DonationMetrics,
        }
        let old: Wrapper = serde_json::from_str("{}").unwrap();
        assert_eq!(old.donation_metrics, DonationMetrics::default());

        let mut metrics = DonationMetrics::default();
        metrics.enabled = true;
        metrics.percent = 1.5;
        metrics.phase = DONATION_PHASE_DONATION.to_string();
        metrics.note_fallback("donation_session_error");
        let json = serde_json::to_string(&metrics).unwrap();
        let recovered: DonationMetrics = serde_json::from_str(&json).unwrap();
        assert_eq!(metrics, recovered);
        assert_eq!(recovered.last_fallback_reason.as_deref(), Some("donation_session_error"));
    }
}
