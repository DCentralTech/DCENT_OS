//! Stratum V2 async client for dcentrald.
//!
//! Connects to an SV2 pool, performs the Noise_NX handshake, opens a standard
//! mining channel, and processes jobs/shares. Ported from the proven DCENT_axe
//! (ESP32) blocking client to async tokio.
//!
//! # Donation time-slicing (v1 parity)
//!
//! Donation is opt-in (disabled and 0% by default — DCENT_OS ships with ZERO
//! mandatory fee, operator decision 2026-09-01). When an operator enables it,
//! this client time-slices exactly like `v1/client.rs`: mine the user's SV2
//! pool for the user slice, then hand the mining pipeline to a dedicated
//! Stratum **V1** client for the donation slice (donation endpoints —
//! `pool.d-central.tech:3333` primary, `stratum.braiins.com:3333` visible
//! fallback, worker `DungeonMaster` — are Stratum V1 endpoints by design),
//! then return to the user's SV2 pool. The phase math (percent/100 clamped to
//! [0,1], 60 s cycle floor, modulo `time_remaining_in_phase`) is copied
//! verbatim from the V1 client so both clients slice identically.
//!
//! The V2Only fail-closed contract ("will not silently speak Stratum V1")
//! governs USER-pool backups; it is untouched. The opt-in donation route is a
//! declared V1 endpoint set, surfaced in logs, stats
//! (`StratumStats::donation_*`), and `StratumStatus::DonationStateChanged`
//! events — the same dashboard story V1 produces.
//!
//! Documented tradeoffs vs the V1 implementation (both bounded, neither a
//! silent no-op):
//! - When BOTH donation endpoints are unreachable the window is aborted early
//!   and the client returns to the user's SV2 pool (mirroring V1's
//!   `resume_user_pool_after_donation_failure`); worst case before detection
//!   is bounded by the connect/backoff churn of one rotation.
//! - `stats.donation_time_s` counts time spent in donation-pool `Mining`
//!   intervals, bounded by the scheduled window.
//!
//! # Honesty (DESK_NOW rank 12)
//!
//! **Opt-in only.** `protocol = "sv2"` / `"v2"` (or Auto with `sv2_url`)
//! selects this client. Host mock-pool harnesses pin handshake/channel/job
//! plumbing, and since wave6d also pin mid-session disconnect/reconnect
//! (drop, pool `Reconnect`, Noise-garble), the stale-share guard, hash-on-
//! disconnect parity with V1, and the JD Coinbase-only custom-job negotiate
//! (see `tests/sv2_multi_pool.rs`). **Live accepted shares are
//! BENCH_HOLD.** This is not a production SV2 mining path and **not
//! Braiins-parity** (JD injection is mock-proven, not live; live proof is
//! operator-gated). V2Only does not fail over to V1 backups — see
//! [`crate::router::validate_v2_only_contract`].
//!
//! # Interface
//! Matches the V1 client's channel interface exactly:
//! - `job_tx`: Sends new `JobTemplate` when NewMiningJob + SetNewPrevHash arrive
//! - `share_rx`: Receives `ValidShare` from the work dispatcher for submission
//! - `status_tx`: Sends `StratumStatus` updates (state changes, share results)
//!
//! # Noise Transport Framing
//! After the Noise_NX handshake, all messages are encrypted. Each SV2 frame is
//! sent as two encrypted blocks:
//!   1. Encrypted header (6 bytes plaintext -> 22 bytes ciphertext + MAC)
//!   2. Encrypted payload (N bytes plaintext -> N+16 bytes ciphertext + MAC)
//!
//! # Pending Header Fix (from ESP32 client)
//! When the encrypted header arrives in one TCP read but the payload hasn't
//! arrived yet, we stash the decrypted header and wait. This prevents Noise
//! nonce desynchronization, which would cause all subsequent decryptions to
//! fail with authentication errors.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use crate::work_domain::{V1WorkDomain, WorkGeneration};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
#[cfg(feature = "jd")]
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use super::adapter;
use super::adapter::ExtendedJobAssembly;
use super::channel::{Sv2Event, Sv2MiningChannel};
#[cfg(feature = "jd")]
use super::jd::{CustomJobCandidate, CustomJobCandidateKey, JdStatus, PushSolution};
#[cfg(feature = "jd")]
use super::jd_block_found::{JdBlockFound, JdBlockFoundProducer, JdJobSolutionContext};
use crate::types::*;
use crate::v1::client::{DonationPhase, V1RunEnd};
use crate::v1::connection::configure_pool_stream;
use crate::StratumV1Client;

/// Operational over-cap predicate for an inbound SV2 mining-client frame.
///
/// `cap == 0` ⇒ disabled (the 16 MiB wire-format protocol max still
/// applies in `framing.rs`; this returns `false`). Otherwise an
/// announced `payload_len` strictly greater than `cap` is rejected.
/// Pure + deterministic so the boundary is unit-pinned independently of
/// any socket/Noise/hardware. SV2 inbound-frame cap (strat-09 hardening);
///.
pub(crate) fn sv2_inbound_frame_too_large(payload_len: u32, cap: u32) -> bool {
    cap != 0 && payload_len > cap
}

/// Opaque SRI job IDs have no numerical age. Bound retained submit context
/// by arrival order, and retire every previous-tip context on activation.
fn remember_extended_job<T>(
    jobs: &mut HashMap<u32, T>,
    arrival: &mut VecDeque<u32>,
    job_id: u32,
    extranonce: T,
    clean_jobs: bool,
) {
    if clean_jobs {
        jobs.clear();
        arrival.clear();
    }
    arrival.retain(|id| *id != job_id);
    arrival.push_back(job_id);
    jobs.insert(job_id, extranonce);
    while arrival.len() > 16 {
        if let Some(oldest) = arrival.pop_front() {
            jobs.remove(&oldest);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ExtendedExtranonce {
    width: usize,
}

impl ExtendedExtranonce {
    fn variable_width(self) -> usize {
        self.width.min(std::mem::size_of::<u64>())
    }

    fn padding(self) -> usize {
        self.width - self.variable_width()
    }

    fn decode(self, hex_tail: &str) -> Option<Vec<u8>> {
        if hex_tail.len() != self.variable_width() * 2 {
            return None;
        }
        let mut bytes = vec![0; self.padding()];
        bytes.extend(hex::decode(hex_tail).ok()?);
        Some(bytes)
    }
}

// Preserve cursors for reused namespaces across reconnects. A bounded history
// prevents an authenticated peer rotating prefixes from growing memory forever.
const MAX_EXTENDED_EXTRANONCE_NAMESPACES: usize = 4096;
type ExtendedWorkDomains = HashMap<(Vec<u8>, usize), Arc<V1WorkDomain>>;

const ACTIVE_SV2_JOB_LIMIT: usize = 16;
static NEXT_SV2_SESSION_GENERATION: AtomicU64 = AtomicU64::new(1 << 63);

struct Sv2WorkBook {
    generation: WorkGeneration,
    active: HashMap<u32, WorkGeneration>,
}

impl Sv2WorkBook {
    fn new() -> Result<Self, String> {
        let session = NEXT_SV2_SESSION_GENERATION
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| value.checked_add(1))
            .map_err(|_| "SV2 session generation exhausted".to_string())?;
        Ok(Self {
            generation: WorkGeneration { session, job: 0 },
            active: HashMap::new(),
        })
    }

    fn stamp(&mut self, job: &mut JobTemplate) -> Result<(), String> {
        self.generation.job = self
            .generation
            .job
            .checked_add(1)
            .ok_or_else(|| "SV2 job generation exhausted".to_string())?;
        job.work_generation = self.generation;
        Ok(())
    }

    fn activate(&mut self, job_id: u32, job: &JobTemplate) {
        if job.clean_jobs {
            self.active.clear();
        }
        self.active.insert(job_id, job.work_generation);
        if self.active.len() > ACTIVE_SV2_JOB_LIMIT {
            if let Some((&oldest, _)) = self.active.iter().min_by_key(|(_, generation)| generation.job) {
                self.active.remove(&oldest);
            }
        }
    }

    fn owns(&self, share: &ValidShare) -> bool {
        share.job_id.parse::<u32>().is_ok_and(|job_id| {
            self.active.get(&job_id) == Some(&share.work_generation)
        })
    }
}

/// Local resource policy, not a protocol batch-size limit. Normally settled
/// epochs retire sooner. At 65,536 successful sends with retained ambiguity,
/// reconnect rather than evict evidence or deadlock a pool waiting for a batch.
const SV2_ACCOUNTING_EPOCH_CAPACITY: u32 = 65_536;

/// Prefix Hall feasibility for anonymous credits. With epoch base B, every
/// prefix t must satisfy sum(batch counts with endpoint <= t) + rejects<=t
/// <= t-B. This reserves no guessed identities for anonymous batch members.
///
/// Heap buffers: 2*65,536 entries each in two i32 vectors and one bool vector
/// = 1,179,648 element bytes (1.125 MiB), plus Vec/allocator overhead. Nothing
/// of that size is placed on the ARM stack. Admission is O(log capacity).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PrefixFeasibility {
    minimum: Vec<i32>,
    lazy: Vec<i32>,
    baseline: Vec<bool>,
}

impl Default for PrefixFeasibility {
    fn default() -> Self {
        assert!(SV2_ACCOUNTING_EPOCH_CAPACITY.is_power_of_two());
        let nodes = 2 * SV2_ACCOUNTING_EPOCH_CAPACITY as usize;
        let mut tree = Self {
            minimum: vec![0; nodes],
            lazy: vec![0; nodes],
            baseline: vec![false; nodes],
        };
        tree.reset_epoch();
        tree
    }
}

impl PrefixFeasibility {
    fn reset_epoch(&mut self) {
        // O(1): descendants stay stale until a later successful update pushes
        // this baseline reset. Normal per-share ACKs never clear O(cap) leaves.
        self.minimum[1] = 1;
        self.lazy[1] = 0;
        self.baseline[1] = true;
    }

    fn suffix_min(&self, node: usize, left: u32, right: u32, start: u32) -> i32 {
        if left >= start {
            return self.minimum[node];
        }
        if self.baseline[node] {
            // Read-only preflight; even a refused ACK leaves the tree bytes
            // unchanged. A baseline interval is a ramp plus this node's bias.
            return start.max(left) as i32 + self.lazy[node];
        }
        let middle = left + (right - left) / 2;
        let value = if start <= middle {
            self.suffix_min(node * 2, left, middle, start)
                .min(self.minimum[node * 2 + 1])
        } else {
            self.suffix_min(node * 2 + 1, middle + 1, right, start)
        };
        value + self.lazy[node]
    }

    fn push(&mut self, node: usize, left: u32, middle: u32) {
        if self.baseline[node] {
            for (child, first) in [(node * 2, left), (node * 2 + 1, middle + 1)] {
                self.minimum[child] = first as i32;
                self.lazy[child] = 0;
                self.baseline[child] = true;
            }
            self.baseline[node] = false;
        }
        let bias = self.lazy[node];
        if bias != 0 {
            for child in [node * 2, node * 2 + 1] {
                self.minimum[child] += bias;
                self.lazy[child] += bias;
            }
            self.lazy[node] = 0;
        }
    }

    fn subtract_suffix(&mut self, node: usize, left: u32, right: u32, start: u32, debit: i32) {
        if left >= start {
            self.minimum[node] -= debit;
            self.lazy[node] -= debit;
            return;
        }
        let middle = left + (right - left) / 2;
        self.push(node, left, middle);
        if start <= middle {
            self.subtract_suffix(node * 2, left, middle, start, debit);
        }
        self.subtract_suffix(node * 2 + 1, middle + 1, right, start, debit);
        self.minimum[node] = self.minimum[node * 2].min(self.minimum[node * 2 + 1]);
    }

    fn reserve(
        &mut self,
        sequence: u32,
        retired: u32,
        sent: u32,
        count: u32,
    ) -> Result<(), &'static str> {
        let offset = sequence
            .checked_sub(retired)
            .filter(|offset| *offset != 0 && *offset <= sent)
            .ok_or("invalid epoch-relative acknowledgement offset")?;
        if sent > SV2_ACCOUNTING_EPOCH_CAPACITY || count == 0 || count > sent {
            return Err("acknowledgement debit outside actual sent epoch");
        }
        let debit = i32::try_from(count).map_err(|_| "acknowledgement debit overflow")?;
        if self.suffix_min(1, 1, SV2_ACCOUNTING_EPOCH_CAPACITY, offset) < debit {
            return Err("acknowledgement contradicts batch-prefix membership feasibility");
        }
        // All fallible admission checks finish before mutation. A successful
        // debit <=65,536 preserves every nonnegative prefix slack; cumulative
        // epoch debits <=sent<=65,536 also bound all signed lazy arithmetic.
        self.subtract_suffix(1, 1, SV2_ACCOUNTING_EPOCH_CAPACITY, offset, debit);
        Ok(())
    }
}

#[derive(Default)]
struct SubmitAccounting {
    channel_id: Option<u32>,
    retired_through: u32,
    last_sent: u32,
    sent: u32,
    // One local wire job ID per successful send in the bounded epoch.
    sent_job_ids: Vec<u32>,
    accepted: u32,
    endpoints: BTreeSet<u32>,
    rejected: BTreeSet<u32>,
    prefix: PrefixFeasibility,
}

impl SubmitAccounting {
    fn unresolved(&self) -> u32 {
        self.sent - self.accepted - self.rejected.len() as u32
    }

    fn preview(&self, sequence: u32) -> Result<(), String> {
        if self.sent >= SV2_ACCOUNTING_EPOCH_CAPACITY {
            return Err(format!("SV2 accounting epoch capacity reached: sent={}, accepted={}, rejected={}, unresolved={}; reconnect required",
                self.sent, self.accepted, self.rejected.len(), self.unresolved()));
        }
        if self.last_sent.checked_add(1) != Some(sequence) {
            return Err("SV2 submitted sequence is not the next successful send".to_string());
        }
        Ok(())
    }

    fn commit_sent(&mut self, channel_id: u32, sequence: u32, job_id: u32) -> Result<(), String> {
        self.preview(sequence)?;
        if self.channel_id.is_some_and(|current| current != channel_id) {
            return Err("SV2 accounting channel changed within session".to_string());
        }
        self.channel_id = Some(channel_id);
        self.last_sent = sequence;
        self.sent += 1;
        self.sent_job_ids.push(job_id);
        Ok(())
    }

    fn sent_job_id(&self, sequence: u32) -> Option<u32> {
        let index = sequence.checked_sub(self.retired_through)?.checked_sub(1)?;
        self.sent_job_ids.get(index as usize).copied()
    }

    fn eligible(&self, channel_id: u32, sequence: u32) -> bool {
        self.channel_id == Some(channel_id)
            && sequence > self.retired_through
            && sequence <= self.last_sent
            && !self.endpoints.contains(&sequence)
            && !self.rejected.contains(&sequence)
    }

    fn accept(
        &mut self,
        channel_id: u32,
        endpoint: u32,
        count: u32,
        legacy: bool,
    ) -> Result<u32, &'static str> {
        if !legacy && count == 0 {
            return Ok(0); // Zero credit never consumes the endpoint.
        }
        let count = if legacy { 1 } else { count };
        if !self.eligible(channel_id, endpoint) {
            return Err("success endpoint is wrong-channel, unsent, retired, or already terminal");
        }
        if count > self.unresolved() {
            return Err("success count exceeds locally unresolved submitted work");
        }
        // A last-sequence ACK for every send implies no earlier terminal
        // credits (checked above) and must include every sequence in the
        // epoch. Retire it directly without touching the prefix tree.
        if count == self.sent && endpoint == self.last_sent {
            self.retire_epoch();
            return Ok(count);
        }
        self.prefix
            .reserve(endpoint, self.retired_through, self.sent, count)?;
        self.endpoints.insert(endpoint);
        self.accepted += count;
        // Only this endpoint is individually known. The remaining accepted
        // credits stay anonymous; no lower sequence is guessed or retired.
        self.retire_settled_epoch();
        Ok(count)
    }

    fn reject(&mut self, channel_id: u32, sequence: u32) -> Result<(), &'static str> {
        if !self.eligible(channel_id, sequence) || self.unresolved() == 0 {
            return Err("error sequence is unsent, wrong-channel, terminal, or contradicts conserved credits");
        }
        if self.sent == 1 {
            self.retire_epoch();
            return Ok(());
        }
        self.prefix
            .reserve(sequence, self.retired_through, self.sent, 1)?;
        self.rejected.insert(sequence);
        // With anonymous accepted credits this proves aggregate feasibility,
        // not unique membership in an earlier accepted batch.
        self.retire_settled_epoch();
        Ok(())
    }

    fn retire_settled_epoch(&mut self) {
        if self.unresolved() == 0 {
            self.retire_epoch();
        }
    }

    fn retire_epoch(&mut self) {
        self.retired_through = self.last_sent;
        self.sent = 0;
        self.sent_job_ids.clear();
        self.accepted = 0;
        self.endpoints.clear();
        self.rejected.clear();
        self.prefix.reset_epoch();
    }
}

impl Drop for SubmitAccounting {
    fn drop(&mut self) {
        if self.sent != 0 {
            warn!(
                sent = self.sent,
                accepted = self.accepted,
                rejected = self.rejected.len(),
                unresolved = self.unresolved(),
                anonymous_accepted = self.accepted - self.endpoints.len() as u32,
                "SV2: session ended with retained aggregate share evidence"
            );
        }
    }
}

/// TCP connect timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Noise handshake read timeout.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Steady-state mining read timeout. If no SV2 frame arrives within this window
/// the TCP flow is treated as half-open (peer crash without FIN/RST, or an idle
/// flow silently dropped by a stateful NAT/firewall between blocks) and the
/// session returns Err so the existing reconnect/backoff/failover machinery
/// fires — instead of `reader.read()` blocking forever while the daemon reports
/// `Mining` and produces zero shares. Mirrors the V1 path's 300 s read timeout
/// (v1/connection.rs); >> normal inter-job cadence so a quiet-but-healthy pool
/// never false-fails.
const STEADY_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// Encrypted SV2 header size: 6 bytes plaintext + 16 bytes MAC = 22 bytes.
const ENCRYPTED_HEADER_SIZE: usize = 6 + 16;

/// Maximum exponential backoff delay.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Initial backoff delay.
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// After this many consecutive pre-mining SV2 failures in Auto mode, fall back to V1.
const AUTO_V2_TO_V1_FALLBACK_THRESHOLD: u32 = 2;

/// While Auto mode is running on V1 fallback, wait this long before re-attempting SV2.
const AUTO_V1_TO_V2_RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Repeated Auto-mode SV2->V1 oscillations stretch the next V1 holdoff up to this cap.
const AUTO_V1_TO_V2_MAX_RETRY_INTERVAL: Duration = Duration::from_secs(4 * 60 * 60);

/// Add a small deterministic offset so repeated retries do not always line up exactly.
const AUTO_V1_TO_V2_RETRY_JITTER_STEP: Duration = Duration::from_secs(45);
const AUTO_V1_TO_V2_RETRY_JITTER_BUCKETS: u64 = 5;

const SV2_DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
enum Sv2SessionEnd {
    Disconnected,
    DonationDue,
    JobExpired,
    FrameExpired,
    DispatcherStalled,
    DispatcherUnavailable,
    Redirect { host: String, port: u16 },
}

#[derive(Debug)]
enum Sv2SessionExit {
    DispatcherUnavailable,
    DispatcherStalled,
    JobExpired,
    FrameExpired,
    Redirect { host: String, port: u16 },
    Clean {
        reached_mining: bool,
    },
    Error {
        reached_mining: bool,
        error: String,
    },
    /// The donation-phase deadline fired mid-session: a planned, clean exit
    /// so the client can run the donation window and return. Mirrors V1's
    /// `SessionEndReason::DonationSwitch` (no backoff on the planned switch).
    /// `reached_mining` is carried for diagnostic symmetry with the other
    /// variants (the donation switch is planned, not a health signal).
    DonationDue {
        #[allow(dead_code)]
        reached_mining: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DonationWindowEnd {
    DeadlineElapsed,
    EndpointsFailed,
    PipelineClosed,
}

#[derive(Debug, Clone, Copy)]
struct DonationWindowOutcome {
    mined_secs: u64,
    shares_submitted: u64,
    end: DonationWindowEnd,
}

#[derive(Default)]
struct DonationMiningClock {
    active_since: Option<Instant>,
    elapsed: Duration,
}

impl DonationMiningClock {
    fn update(&mut self, mining: bool, now: Instant) {
        if mining {
            self.active_since.get_or_insert(now);
        } else if let Some(started) = self.active_since.take() {
            self.elapsed += now.saturating_duration_since(started);
        }
    }
}

#[derive(Debug, Default)]
struct AutoFallbackState {
    consecutive_fallbacks: u32,
}

impl AutoFallbackState {
    fn consecutive_fallbacks(&self) -> u32 {
        self.consecutive_fallbacks
    }

    fn note_sv2_mining_success(&mut self) {
        self.consecutive_fallbacks = 0;
    }

    fn next_retry_interval(&mut self, sv2_url: &str) -> Duration {
        let penalty_level = self.consecutive_fallbacks.min(3);
        let multiplier = 1u64 << penalty_level;
        let base_secs = AUTO_V1_TO_V2_RETRY_INTERVAL
            .as_secs()
            .saturating_mul(multiplier);
        let jitter_secs = auto_retry_jitter_secs(sv2_url, penalty_level);
        self.consecutive_fallbacks = self.consecutive_fallbacks.saturating_add(1);

        Duration::from_secs(base_secs)
            .saturating_add(Duration::from_secs(jitter_secs))
            .min(AUTO_V1_TO_V2_MAX_RETRY_INTERVAL)
    }
}

fn auto_retry_jitter_secs(sv2_url: &str, penalty_level: u32) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    sv2_url.hash(&mut hasher);
    penalty_level.hash(&mut hasher);

    (hasher.finish() % AUTO_V1_TO_V2_RETRY_JITTER_BUCKETS)
        * AUTO_V1_TO_V2_RETRY_JITTER_STEP.as_secs()
}

/// Apply +/-25% jitter to an exponential reconnect backoff, mirroring the V1
/// path's `Backoff::next_delay` (v1/connection.rs) byte-for-byte: same
/// `rand::random::<u64>()` source (NOT a new RNG), same `delay/4` range, same
/// 100 ms floor. Without this the SV2 reconnect loops slept on the bare
/// exponential value, so a whole fleet that lost a shared pool reconnected in
/// lockstep — a synchronized reconnect storm. The caller keeps the clean
/// exponential `backoff` for the next doubling, so jitter never compounds
/// (same discipline as V1, which stores only `attempt` and re-jitters fresh
/// each call).
///
/// `pub(crate)` so the JD persistent-session reconnect loop (G8) reuses the
/// identical jitter discipline — one implementation, no drift.
pub(crate) fn jittered_backoff(backoff: Duration) -> Duration {
    let delay_ms = backoff.as_millis() as u64;

    // Add +/- 25% jitter (identical to v1/connection.rs Backoff::next_delay).
    let jitter_range = delay_ms / 4;
    let jitter = if jitter_range > 0 {
        let r = rand::random::<u64>() % (jitter_range * 2);
        r as i64 - jitter_range as i64
    } else {
        0
    };

    let final_ms = (delay_ms as i64 + jitter).max(100) as u64;
    Duration::from_millis(final_ms)
}

#[cfg(feature = "jd")]
#[derive(Debug, Clone)]
struct PendingCustomJob {
    candidate: CustomJobCandidate,
    extranonce: Vec<u8>,
}

#[cfg(feature = "jd")]
#[derive(Debug, Clone)]
struct ActiveCustomJob {
    channel_id: u32,
    extranonce: Vec<u8>,
    /// Block-found proof context (jd-blockfound lane): everything needed to
    /// re-prove a winning header for shares against this job and to build
    /// the `PushSolution` the JDS needs.
    solution: JdJobSolutionContext,
}

/// Backpressure cap on `SetCustomMiningJob` declarations awaiting a pool
/// verdict. A pool that never answers `SetCustomMiningJob.Success/Error`
/// must not grow an unbounded pending map (G8 windowing guard).
#[cfg(feature = "jd")]
const MAX_PENDING_CUSTOM_JOBS: usize = 8;

/// Backpressure cap on pool-accepted custom jobs retained for share
/// routing. Mirrors the `active_extended_jobs` cap (16).
#[cfg(feature = "jd")]
const MAX_ACTIVE_CUSTOM_JOBS: usize = 16;

/// JD tokens are single-use (one token = one declared custom job; pools bind
/// a token to the job it granted it for). The client remembers recently
/// declared tokens ACROSS sessions so a reconnect can never re-send a
/// consumed token with a stale candidate (G9).
const MAX_REMEMBERED_CUSTOM_JOB_TOKENS: usize = 8;

#[cfg(feature = "jd")]
#[derive(Debug)]
struct DeclaredTokenRing {
    tokens: std::collections::VecDeque<Vec<u8>>,
}

#[cfg(feature = "jd")]
impl DeclaredTokenRing {
    fn new() -> Self {
        Self {
            tokens: std::collections::VecDeque::new(),
        }
    }

    fn contains(&self, token: &[u8]) -> bool {
        self.tokens.iter().any(|t| t == token)
    }

    fn push(&mut self, token: Vec<u8>) {
        if self.tokens.len() >= MAX_REMEMBERED_CUSTOM_JOB_TOKENS {
            self.tokens.pop_front();
        }
        self.tokens.push_back(token);
    }
}

/// The async Stratum V2 client for dcentrald.
///
/// Manages the full SV2 lifecycle: TCP connection, Noise_NX handshake,
/// channel setup, job reception, and share submission. Runs as an autonomous
/// tokio task with automatic reconnection and exponential backoff.
///
/// ## Channel Interface
/// Matches `StratumV1Client` exactly — drop-in replacement at the daemon level.
///
/// ## Honesty
/// Opt-in. Live accepted shares **BENCH_HOLD**. Not Braiins-parity. Job
/// Declaration `probe_once` is a connectivity probe, not work injection.
pub struct StratumV2Client {
    config: StratumConfig,
    capacity_rx: Option<tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>>,

    /// Nominal device hashrate in GH/s. Used in OpenStandardMiningChannel
    /// so the pool can set appropriate initial difficulty.
    nominal_hashrate_ghs: f32,

    /// Send new jobs to the mining pipeline.
    job_tx: mpsc::Sender<JobTemplate>,

    /// Receive valid shares for submission to pool.
    share_rx: mpsc::Receiver<ValidShare>,

    /// Send status updates to the main daemon.
    status_tx: mpsc::Sender<StratumStatus>,

    /// Local rolling pool-acceptance tracker for SV2 share result events.
    acceptance_tracker: crate::acceptance_tracker::AcceptanceTracker,

    /// Last `JobTemplate` dispatched to the mining pipeline. Persisted
    /// ACROSS sessions so the hash-on-disconnect behavior matches V1's
    /// keep-last-job policy: the work dispatcher is never flushed by the SV2
    /// client on a same-pool disconnect, so ASICs keep hashing this job
    /// through the reconnect/backoff window (G2 parity with v1/client.rs).
    last_job: Option<JobTemplate>,

    /// JD `mining_job_token`s already carried in a sent
    /// `SetCustomMiningJob`, remembered across reconnects. SV2 pools bind a
    /// token to one declared job; re-sending a consumed token after a
    /// reconnect would poison the JDS bookkeeping (G9).
    #[cfg(feature = "jd")]
    declared_custom_job_tokens: DeclaredTokenRing,

    /// Optional JD/TDP supervisor feed used for custom job injection.
    #[cfg(feature = "jd")]
    jd_status_rx: Option<watch::Receiver<JdStatus>>,

    /// JD solution ingress (jd-blockfound lane): the producing half of
    /// [`JdClient::with_solution_rx`]. A proven winning custom-job share is
    /// converted to `PushSolution` (JDP 0x60) and pushed here; the JD
    /// persistent session forwards it to the Job Declarator on its live
    /// Noise connection. `None` (default) keeps the send site un-fed — no
    /// behavior change.
    #[cfg(feature = "jd")]
    jd_solution_tx: Option<mpsc::Sender<PushSolution>>,

    // -------------------------------------------------------------------
    // Donation time-slicing state (v1 parity — see module docs).
    // -------------------------------------------------------------------
    /// Current donation phase. Reuses the V1 client's exact enum so the
    /// phase vocabulary cannot drift between clients.
    donation_phase: DonationPhase,
    /// When the current donation cycle started. Restarted at every window
    /// boundary (enter AND leave), so the user slice after each window is
    /// always the full nominal duration.
    donation_cycle_start: Instant,
    /// Nominal user-pool slice per cycle (zero when donation is disabled).
    donation_user_duration: Duration,
    /// Nominal donation-window slice per cycle.
    donation_donation_duration: Duration,
    /// Cumulative seconds actually spent mining on a donation pool.
    donation_total_time_s: u64,
    /// Cumulative shares submitted to a donation pool.
    donation_total_shares: u64,
    /// Donation endpoint currently selected: 0 = D-Central primary,
    /// 1 = visible Braiins Pool fallback.
    donation_pool_index: usize,
    /// Shared stats handle with the same donation-route contract as the V1
    /// client (`refresh_donation_stats`): the dashboard reads
    /// `donating` + `donation_active_url` + `donation_active_worker`
    /// (masked) + `donation_pool_index` together.
    stats: Arc<tokio::sync::Mutex<StratumStats>>,
    /// Last difficulty seen from the user's SV2 pool; feeds the
    /// flush-only template at donation window boundaries (V1 uses
    /// `self.current_difficulty` for the same purpose).
    last_pool_difficulty: f64,
    extended_work_domains: ExtendedWorkDomains,
}

// Resolve authority before updating the endpoint or attempting a connection.
fn redirect_authorized(has_authority: bool, host: &str) -> bool {
    has_authority || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl StratumV2Client {
    pub fn with_capacity_rx(
        mut self,
        rx: tokio::sync::watch::Receiver<crate::v1::policy::ActiveCapacity>,
    ) -> Self {
        self.capacity_rx = Some(rx);
        self
    }

    fn active_sv2_pool(&self) -> PoolConfig {
        let mut pool = self.config.pool1.clone();
        if let Some(sv2_url) = &pool.sv2_url {
            pool.url = sv2_url.clone();
        }
        pool
    }

    /// Create a new Stratum V2 client.
    ///
    /// # Arguments
    /// - `config`: Pool URLs, worker credentials, donation settings
    /// - `job_tx`: Send new job templates to the job dispatcher
    /// - `share_rx`: Receive valid shares from the share validator
    /// - `status_tx`: Send status updates (state changes, share results)
    pub fn new(
        config: StratumConfig,
        nominal_hashrate_ghs: f32,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) -> Self {
        // Donation timing — copied verbatim from the V1 client's constructor
        // (clamp + 60 s cycle floor) so both clients slice identically.
        let (phase, user_dur, don_dur) = if config.donation.enabled && config.donation.percent > 0.0
        {
            let cycle_s = (config.donation.cycle_duration_s.max(60)) as f64;
            // Defense-in-depth: clamp the donation fraction to [0.0, 1.0]
            // so a config with percent > 100 (or a caller that bypasses
            // Config::validate's 0-5% check) can never drive `user_s`
            // negative — Duration::from_secs_f64 PANICS on a negative
            // value. Valid 0-5% configs are unaffected.
            let don_frac = ((config.donation.percent as f64) / 100.0).clamp(0.0, 1.0);
            let don_s = cycle_s * don_frac;
            let user_s = cycle_s - don_s;
            (
                DonationPhase::User,
                Duration::from_secs_f64(user_s),
                Duration::from_secs_f64(don_s),
            )
        } else {
            (DonationPhase::Disabled, Duration::ZERO, Duration::ZERO)
        };

        // Donation-observability lane: seed the metrics descriptor (config
        // echo + the ACTUAL initial phase computed above — same shape the V1
        // constructor seeds) so the readout exists from the first poll/event.
        // Observability only.
        let donation_metrics = DonationMetrics {
            enabled: config.donation.enabled,
            percent: config.donation.percent,
            cycle_duration_s: config.donation.cycle_duration_s,
            phase: match phase {
                DonationPhase::User => crate::types::DONATION_PHASE_USER,
                DonationPhase::Donation => crate::types::DONATION_PHASE_DONATION,
                DonationPhase::Disabled => crate::types::DONATION_PHASE_DISABLED,
            }
            .to_string(),
            telemetry_source: "stratum_v2_client".to_string(),
            ..DonationMetrics::default()
        };

        Self {
            config,
            capacity_rx: None,
            nominal_hashrate_ghs,
            job_tx,
            share_rx,
            status_tx,
            acceptance_tracker: crate::acceptance_tracker::AcceptanceTracker::new(),
            last_job: None,
            #[cfg(feature = "jd")]
            declared_custom_job_tokens: DeclaredTokenRing::new(),
            #[cfg(feature = "jd")]
            jd_status_rx: None,
            #[cfg(feature = "jd")]
            jd_solution_tx: None,
            donation_phase: phase,
            donation_cycle_start: Instant::now(),
            donation_user_duration: user_dur,
            donation_donation_duration: don_dur,
            donation_total_time_s: 0,
            donation_total_shares: 0,
            donation_pool_index: 0,
            stats: Arc::new(tokio::sync::Mutex::new({
                let mut stats = StratumStats::default();
                stats.donation_metrics = donation_metrics;
                stats
            })),
            last_pool_difficulty: 1.0,
            extended_work_domains: HashMap::new(),
        }
    }

    /// Get a clone of the shared stats handle (same contract as
    /// `StratumV1Client::stats`): donation-route fields are kept fresh by
    /// this client so external readers see one consistent donation story.
    pub fn stats(&self) -> Arc<tokio::sync::Mutex<StratumStats>> {
        Arc::clone(&self.stats)
    }

    #[cfg(feature = "jd")]
    pub fn with_job_declaration_status_rx(mut self, rx: watch::Receiver<JdStatus>) -> Self {
        self.jd_status_rx = Some(rx);
        self
    }

    /// Attach the JD solution ingress producing half (jd-blockfound lane).
    ///
    /// This is the client-side twin of `JdClient::with_solution_rx`: the
    /// daemon creates ONE mpsc channel, hands the receiver to the JD
    /// persistent session (which owns the JDS connection) and the sender
    /// here. When a share on a JD-declared custom job provably meets the
    /// network target, the block-found producer's `PushSolution` (JDP 0x60)
    /// is pushed on this channel. Without it a winning share still emits
    /// the internal `StratumStatus::Sv2JdBlockFound` event, but the
    /// pool-side never receives the solution.
    #[cfg(feature = "jd")]
    pub fn with_jd_solution_tx(mut self, tx: mpsc::Sender<PushSolution>) -> Self {
        self.jd_solution_tx = Some(tx);
        self
    }

    // -------------------------------------------------------------------
    // Donation time-switching helpers (v1 parity)
    // -------------------------------------------------------------------

    /// How much time remains in the current donation phase before switching.
    /// Returns `Duration::ZERO` when donation is disabled — callers must
    /// guard on `donation_phase != Disabled` before treating zero as "due".
    fn time_remaining_in_phase(&self) -> Duration {
        if self.donation_phase == DonationPhase::Disabled {
            return Duration::ZERO;
        }

        let cycle_total = self.donation_user_duration + self.donation_donation_duration;
        if cycle_total.is_zero() {
            return Duration::ZERO;
        }

        let elapsed = self.donation_cycle_start.elapsed();
        let cycle_elapsed_secs = elapsed.as_secs_f64() % cycle_total.as_secs_f64();
        let cycle_elapsed = Duration::from_secs_f64(cycle_elapsed_secs);

        match self.donation_phase {
            DonationPhase::User => self.donation_user_duration.saturating_sub(cycle_elapsed),
            DonationPhase::Donation => {
                let donation_elapsed = cycle_elapsed.saturating_sub(self.donation_user_duration);
                self.donation_donation_duration
                    .saturating_sub(donation_elapsed)
            }
            DonationPhase::Disabled => Duration::ZERO,
        }
    }

    /// True when a donation window should run now. A `Donation` phase
    /// always means the window is in progress (production code only ever
    /// holds `Donation` inside `run_donation_boundary`, which always ends
    /// back on `User`; the state is also forced directly by tests, mirroring
    /// how the V1 tests pin `donation_phase`).
    fn donation_window_due(&self) -> bool {
        match self.donation_phase {
            DonationPhase::Disabled => false,
            DonationPhase::Donation => true,
            DonationPhase::User => self.time_remaining_in_phase().is_zero(),
        }
    }

    /// Number of configured donation endpoints (mirrors V1's
    /// `donation_pool_count`): 2 when the visible fallback is fully
    /// configured, else 1.
    fn donation_pool_count(&self) -> usize {
        if self.config.donation.fallback_enabled
            && !self.config.donation.fallback_pool_url.trim().is_empty()
            && !self.config.donation.fallback_worker.trim().is_empty()
        {
            2
        } else {
            1
        }
    }

    /// Active donation route (url, worker, index) for `index`.
    fn donation_route(&self, index: usize) -> (String, String, usize) {
        if index == 1 && self.donation_pool_count() > 1 {
            (
                self.config.donation.fallback_pool_url.clone(),
                self.config.donation.fallback_worker.clone(),
                1,
            )
        } else {
            (
                self.config.donation.pool_url.clone(),
                self.config.donation.worker.clone(),
                0,
            )
        }
    }

    /// W5.5: refresh donation route fields on the shared `StratumStats` —
    /// the SAME contract as the V1 client's `refresh_donation_stats`, so the
    /// dashboard renders one consistent donation story regardless of which
    /// client is carrying the slice.
    async fn refresh_donation_stats(&self) {
        let donating = self.donation_phase == DonationPhase::Donation;
        let (url, worker, idx) = if donating {
            self.donation_route(self.donation_pool_index)
        } else {
            // Outside the donation window the route fields are cleared so
            // the dashboard never displays a stale donation pool name.
            (String::new(), String::new(), 0)
        };
        let mut stats = self.stats.lock().await;
        stats.donating = donating;
        stats.donation_active_url = url;
        // SW-08 (privacy): the donation worker can be a wallet-shaped string
        // (a payout address used as the Stratum username). Mask at the point
        // it enters shared stats; `DungeonMaster` (13 chars) masks to
        // `Dungeo…ster` — the route stays distinguishable via URL + index,
        // and `/api/donation/info` discloses the worker unmasked by design.
        stats.donation_active_worker = dcentrald_common::wallet_mask::mask_wallet(&worker);
        stats.donation_pool_index = idx;
    }

    /// Send the donation phase-transition event with the active route,
    /// consistent with [`Self::refresh_donation_stats`] (V1 sends the raw
    /// worker here; the daemon masks it for logs and mirrors the fields).
    async fn send_donation_state_changed(&self, active: bool, cycle_remaining_s: u64) {
        let (url, worker, idx) = if active {
            self.donation_route(self.donation_pool_index)
        } else {
            (String::new(), String::new(), 0)
        };
        self.send_status(StratumStatus::DonationStateChanged {
            active,
            percent: self.config.donation.percent,
            cycle_remaining_s,
            active_url: url,
            active_worker: worker,
            pool_index: idx,
        })
        .await;
    }

    /// Donation-observability lane: clone the current donation metrics
    /// snapshot off the shared stats and publish it on the status bus
    /// (`StratumStatus::DonationMetricsUpdated`) — the same producer
    /// pattern the V1 client uses. Pure observability.
    async fn send_donation_metrics_event(&self) {
        let snapshot = self.stats.lock().await.donation_metrics.clone();
        self.send_status(StratumStatus::DonationMetricsUpdated(snapshot))
            .await;
    }

    /// Flush the work dispatcher at a pool boundary (V1's
    /// `flush_dispatcher_for_pool_switch` parity): ASICs drop the previous
    /// pool's jobs so no stale shares are routed to the next pool.
    async fn flush_dispatcher_for_pool_switch(&mut self) {
        self.last_job = None;
        if self
            .job_tx
            .send(JobTemplate::flush_only(self.last_pool_difficulty))
            .await
            .is_err()
        {
            warn!("donation boundary: failed to flush dispatcher before pool switch");
        } else {
            info!("donation boundary: flushed stale jobs before pool switch");
        }
    }

    /// A peer announced a new tip without a usable future job. Reuse the
    /// dispatcher's canonical flush-only command before reconnecting: keeping
    /// last work across a network loss cannot preserve work known to be stale.
    async fn invalidate_work_before_disconnect(&mut self, reason: &str) -> Result<(), String> {
        self.last_job = None;
        timeout(
            Duration::from_secs(5),
            self.job_tx
                .send(JobTemplate::flush_only(self.last_pool_difficulty)),
        )
        .await
        .map_err(|_| "SV2 stale-work flush timed out".to_string())?
        .map_err(|_| "SV2 stale-work owner is unavailable".to_string())?;
        warn!(reason, "SV2: invalidated old-tip work before reconnect");
        Ok(())
    }

    /// Log the donation configuration at startup (mirrors the V1 client's
    /// startup block, sanitized URLs + masked-free wording).
    fn log_donation_config(&self) {
        match self.donation_phase {
            DonationPhase::Disabled => {
                info!(
                    "Donation disabled — 100% of hashrate goes to your pool. \
                     Enable in [donation] config to support open-source development."
                );
            }
            _ => {
                info!(
                    donation_pct = self.config.donation.percent,
                    cycle_s = self.config.donation.cycle_duration_s,
                    user_s = self.donation_user_duration.as_secs(),
                    donation_s = self.donation_donation_duration.as_secs(),
                    donation_pool = %crate::pool_api::sanitize_pool_url(&self.config.donation.pool_url),
                    donation_fallback_enabled = self.config.donation.fallback_enabled,
                    donation_fallback_pool = %crate::pool_api::sanitize_pool_url(&self.config.donation.fallback_pool_url),
                    "Donation enabled (SV2 time-slicing): mining on user SV2 pool for {}s, \
                     then donation pool (Stratum V1) for {}s per {}-second cycle. \
                     This is voluntary — fully configurable, fully disableable in Settings.",
                    self.donation_user_duration.as_secs(),
                    self.donation_donation_duration.as_secs(),
                    self.config.donation.cycle_duration_s,
                );
            }
        }
    }

    /// Run one full donation cycle boundary: enter the window, mine the
    /// donation route over Stratum V1 for the window slice, then return to
    /// the user's SV2 pool. Consumes and returns `self` (the Auto-mode V1
    /// fallback uses the same rebuild pattern).
    ///
    /// Mirrors the V1 `Ok(SessionEndReason::DonationSwitch)` handling:
    /// dispatcher flush at both boundaries, no failover pollution, donation
    /// stats + events refreshed at every transition, no reconnect backoff
    /// for the planned switch.
    async fn run_donation_boundary(mut self) -> Self {
        // ── Enter the window ───────────────────────────────────────────
        self.donation_phase = DonationPhase::Donation;
        self.donation_pool_index = 0;
        self.donation_cycle_start = Instant::now();
        info!(
            donation_pct = self.config.donation.percent,
            duration_s = self.donation_donation_duration.as_secs(),
            "Donation cycle: switching to D-Central donation pool for {}s ({:.1}% of hashrate). \
             This is voluntary — disable in Settings.",
            self.donation_donation_duration.as_secs(),
            self.config.donation.percent,
        );
        self.refresh_donation_stats().await;
        self.send_donation_state_changed(true, self.donation_donation_duration.as_secs())
            .await;
        // Donation-observability lane: record the actual window entry.
        {
            let mut stats = self.stats.lock().await;
            stats
                .donation_metrics
                .note_phase_transition(DONATION_PHASE_DONATION, DONATION_TRANSITION_CYCLE_BOUNDARY);
        }
        self.send_donation_metrics_event().await;
        self.flush_dispatcher_for_pool_switch().await;

        // ── The window: bounded Stratum V1 interlude ────────────────────
        let window = self.donation_donation_duration;
        let outcome = self.run_v1_donation_interlude(window).await;

        // ── Leave the window ───────────────────────────────────────────
        self.donation_total_time_s = self
            .donation_total_time_s
            .saturating_add(outcome.mined_secs);
        self.donation_total_shares = self
            .donation_total_shares
            .saturating_add(outcome.shares_submitted);
        {
            let mut stats = self.stats.lock().await;
            // Honest accounting: only time actually spent Mining on a
            // donation pool is credited (V1 credits the full nominal
            // window; this never over-counts a dead-endpoint window).
            stats.donation_time_s = stats.donation_time_s.saturating_add(outcome.mined_secs);
            stats.donation_shares = stats
                .donation_shares
                .saturating_add(outcome.shares_submitted);
            // Donation-observability lane: mirror the same honest outcome
            // into the metrics snapshot and record the exit transition with
            // its reason (early abort = every configured donation endpoint
            // failed).
            stats
                .donation_metrics
                .add_donated_seconds(outcome.mined_secs);
            stats.donation_metrics.shares_submitted = stats
                .donation_metrics
                .shares_submitted
                .saturating_add(outcome.shares_submitted);
            stats.donation_metrics.note_phase_transition(
                DONATION_PHASE_USER,
                match outcome.end {
                    DonationWindowEnd::DeadlineElapsed => DONATION_TRANSITION_CYCLE_COMPLETE,
                    DonationWindowEnd::EndpointsFailed => DONATION_TRANSITION_ALL_ENDPOINTS_FAILED,
                    DonationWindowEnd::PipelineClosed => "pipeline_closed",
                },
            );
        }
        self.send_donation_metrics_event().await;
        self.donation_phase = DonationPhase::User;
        self.donation_pool_index = 0;
        self.donation_cycle_start = Instant::now();
        info!(
            donated_total_s = self.donation_total_time_s,
            donated_shares = self.donation_total_shares,
            end = ?outcome.end,
            "Donation window complete: returning to user SV2 pool. \
             Total donated this session: {}s, {} shares.",
            self.donation_total_time_s,
            self.donation_total_shares,
        );
        if outcome.end == DonationWindowEnd::EndpointsFailed {
            warn!(
                "Donation endpoints unreachable — resuming user SV2 pool mining for the \
                 remainder of the window (mirrors V1 resume_user_pool_after_donation_failure)"
            );
        }
        self.flush_dispatcher_for_pool_switch().await;
        self.refresh_donation_stats().await;
        self.send_donation_state_changed(false, self.donation_user_duration.as_secs())
            .await;
        self
    }

    /// Execute the donation window by handing the mining pipeline to a
    /// dedicated Stratum V1 client wired to the donation endpoints.
    ///
    /// The real channels stay owned by `self`: the inner client speaks
    /// through proxy channels bridged by pumps, so aborting the inner client
    /// on double-endpoint failure never destroys the daemon-facing
    /// interfaces. The status pump suppresses `PoolFailoverUpdated` /
    /// `HashrateSplitUpdated` (donation routing must not pollute user-pool
    /// failover state — the V1 client likewise emits no failover events for
    /// donation routes) while mirroring route changes into the shared stats
    /// and `DonationStateChanged` events (visible Braiins fallback).
    async fn run_v1_donation_interlude(&mut self, window: Duration) -> DonationWindowOutcome {
        let has_fallback = self.donation_pool_count() > 1;
        let percent = self.config.donation.percent;
        let (primary_url, primary_worker) = (
            self.config.donation.pool_url.clone(),
            self.config.donation.worker.clone(),
        );
        let (fallback_url, fallback_worker) = (
            self.config.donation.fallback_pool_url.clone(),
            self.config.donation.fallback_worker.clone(),
        );

        // Inner V1 config: donation pools as ordinary V1 pools so the V1
        // client's own pool rotation provides the fallback behavior under
        // the same four failure conditions V1 donation windows react to
        // (invalid URL / connect failure / handshake timeout / session
        // error). Donation machinery on the inner client is DISABLED — this
        // client owns the time-slicing.
        let mut window_config = self.config.clone();
        window_config.pool1 = PoolConfig {
            url: primary_url,
            worker: primary_worker,
            password: self.config.donation.password.clone(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        };
        window_config.pool2 = has_fallback.then(|| PoolConfig {
            url: fallback_url.clone(),
            worker: fallback_worker.clone(),
            password: self.config.donation.fallback_password.clone(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        });
        window_config.pool3 = None;
        window_config.routing_mode = "failover".into();
        window_config.donation.enabled = false;
        window_config.donation.percent = 0.0;

        // Proxy channels for the inner client.
        let (inner_job_tx, mut inner_job_rx) = mpsc::channel::<JobTemplate>(16);
        let (inner_share_tx, inner_share_rx) = mpsc::channel::<ValidShare>(8);
        let (inner_status_tx, mut inner_status_rx) = mpsc::channel::<StratumStatus>(64);

        // Job pump: donation-pool JobTemplates flow to the real dispatcher.
        let real_job_tx = self.job_tx.clone();
        let job_pump = tokio::spawn(async move {
            while let Some(job) = inner_job_rx.recv().await {
                if real_job_tx.send(job).await.is_err() {
                    break;
                }
            }
        });

        // Status pump: forward everything except user-pool failover/split
        // pollution; mirror donation route changes; detect double-endpoint
        // failure; account for active Mining intervals.
        let real_status_tx = self.status_tx.clone();
        let stats_for_pump = Arc::clone(&self.stats);
        let clock = Arc::new(std::sync::Mutex::new(DonationMiningClock::default()));
        let clock_for_pump = Arc::clone(&clock);
        let window_deadline = Instant::now() + window;
        let abort_signal = Arc::new(tokio::sync::Notify::new());
        let abort_signal_pump = Arc::clone(&abort_signal);
        let donation_pool_count = self.donation_pool_count();
        let mut status_pump = tokio::spawn(async move {
            let mut on_last_donation_pool = donation_pool_count <= 1;
            let mut acknowledged_shares: u64 = 0;
            while let Some(status) = inner_status_rx.recv().await {
                if let StratumStatus::StateChanged(state) = &status {
                    clock_for_pump
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .update(*state == StratumState::Mining, Instant::now().min(window_deadline));
                }
                match status {
                    StratumStatus::PoolFailoverUpdated(failover) => {
                        // Donation-pool rotation is NOT user-pool failover.
                        // Never forwarded (mirrors V1, which pins this with
                        // mock_donation_primary_failure_routes_submits_to_braiins_fallback).
                        let rotated_to = failover.active_pool_index;
                        if rotated_to + 1 >= donation_pool_count {
                            on_last_donation_pool = true;
                        }
                        if rotated_to == 1 && donation_pool_count > 1 {
                            // W5.5: mirror the visible Braiins fallback route
                            // into stats + a DonationStateChanged event so
                            // the dashboard shows which route carries the
                            // slice (same contract as V1's
                            // try_switch_to_donation_fallback visibility).
                            let remaining_s = window_deadline
                                .saturating_duration_since(Instant::now())
                                .as_secs();
                            // Donation-observability lane: record the actual
                            // fallback transition with the inner client's
                            // own failure reason when it has one (never
                            // fabricated).
                            let fallback_reason = failover
                                .last_switch_reason
                                .clone()
                                .unwrap_or_else(|| "donation_pool_rotation".to_string());
                            let metrics_snapshot = {
                                let mut stats = stats_for_pump.lock().await;
                                stats.donation_active_url = fallback_url.clone();
                                stats.donation_active_worker =
                                    dcentrald_common::wallet_mask::mask_wallet(&fallback_worker);
                                stats.donation_pool_index = 1;
                                stats.donation_metrics.note_fallback(&fallback_reason);
                                stats.donation_metrics.clone()
                            };
                            let _ = real_status_tx
                                .send(StratumStatus::DonationMetricsUpdated(metrics_snapshot))
                                .await;
                            let _ = real_status_tx
                                .send(StratumStatus::DonationStateChanged {
                                    active: true,
                                    percent,
                                    cycle_remaining_s: remaining_s,
                                    active_url: fallback_url.clone(),
                                    active_worker: fallback_worker.clone(),
                                    pool_index: 1,
                                })
                                .await;
                        }
                    }
                    StratumStatus::HashrateSplitUpdated(_) => {
                        // No user hashrate split exists inside a donation
                        // window.
                    }
                    // Donation-observability lane: the inner client keeps its
                    // OWN metrics snapshot with donation DISABLED (this client
                    // owns the time-slicing) — its baseline event must never
                    // clobber the outer snapshot, exactly like its
                    // PoolFailoverUpdated events above.
                    StratumStatus::DonationMetricsUpdated(_) => {}
                    StratumStatus::ShareAccepted { .. } | StratumStatus::ShareRejected { .. } => {
                        acknowledged_shares = acknowledged_shares.saturating_add(1);
                        // Donation-observability lane: every share verdict
                        // acked inside the donation window belongs to the
                        // donation route by construction (the user session
                        // is torn down at the boundary). Attributed from the
                        // ACTUAL verdict, never from config.
                        let metrics_snapshot = {
                            let mut stats = stats_for_pump.lock().await;
                            match &status {
                                StratumStatus::ShareAccepted { .. } => {
                                    stats.donation_metrics.note_share_accepted()
                                }
                                StratumStatus::ShareRejected { .. } => {
                                    stats.donation_metrics.note_share_rejected()
                                }
                                _ => unreachable!("matched above"),
                            }
                            stats.donation_metrics.clone()
                        };
                        let _ = real_status_tx
                            .send(StratumStatus::DonationMetricsUpdated(metrics_snapshot))
                            .await;
                        let _ = real_status_tx.send(status).await;
                    }
                    StratumStatus::StateChanged(StratumState::Disconnected | StratumState::AuthFailed)
                        if on_last_donation_pool =>
                    {
                        // Every configured donation endpoint has now failed.
                        // Signal the window supervisor to abort early and
                        // resume the user's SV2 pool (V1's
                        // resume_user_pool_after_donation_failure parity).
                        abort_signal_pump.notify_one();
                        let _ = real_status_tx.send(status).await;
                    }
                    other => {
                        let _ = real_status_tx.send(other).await;
                    }
                }
            }
            acknowledged_shares
        });

        // Build + run the inner V1 client for exactly the window slice.
        let mut inner_client = StratumV1Client::new_firmware(
            window_config,
            inner_job_tx,
            inner_share_rx,
            inner_status_tx,
        );
        if let Some(rx) = self.capacity_rx.clone() {
            inner_client = inner_client.with_capacity_rx(rx);
        }
        let inner_stats = inner_client.stats();
        let mut inner_task = tokio::spawn(inner_client.run_donation_slice_with_outcome(window));

        // Window supervisor: wait for the slice to complete, the
        // double-failure abort, or forward dispatcher shares into the
        // donation session. `share_rx` stays owned by `self` — it is only
        // BORROWED here, so it survives the window intact.
        let end = loop {
            tokio::select! {
                result = &mut inner_task => {
                    break match result {
                        Ok((_, V1RunEnd::DeadlineElapsed)) => DonationWindowEnd::DeadlineElapsed,
                        Ok((_, V1RunEnd::PipelineClosed)) | Err(_) => DonationWindowEnd::PipelineClosed,
                    };
                }
                _ = abort_signal.notified() => {
                    inner_task.abort();
                    let _ = inner_task.await;
                    break DonationWindowEnd::EndpointsFailed;
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(window_deadline)) => {
                    inner_task.abort();
                    let _ = inner_task.await;
                    break DonationWindowEnd::DeadlineElapsed;
                }
                forwarded = async {
                    let permit = inner_share_tx.reserve().await.ok()?;
                    permit.send(self.share_rx.recv().await?);
                    Some(())
                } => {
                    if forwarded.is_none() {
                        drop(inner_share_tx);
                        if tokio::time::timeout(Duration::from_secs(2), &mut inner_task).await.is_err() {
                            inner_task.abort();
                            let _ = inner_task.await;
                        }
                        break DonationWindowEnd::PipelineClosed;
                    }
                }
            }
        };
        let ended_at = Instant::now().min(window_deadline);

        // Collect the pump's acknowledged-share count (bounded wait so a
        // stuck pump cannot hang the boundary), then stop the pumps
        // deterministically. The shared inner stats survive a cancelled task.
        let acknowledged =
            match tokio::time::timeout(Duration::from_millis(200), &mut status_pump).await {
                Ok(Ok(count)) => count,
                _ => {
                    status_pump.abort();
                    0
                }
            };
        let _ = job_pump.abort();
        let shares_submitted = acknowledged.max(inner_stats.lock().await.shares_submitted);

        let mined_secs = {
            let mut clock = clock.lock().unwrap_or_else(|error| error.into_inner());
            clock.update(false, ended_at);
            clock.elapsed.as_secs()
        };

        DonationWindowOutcome {
            mined_secs,
            shares_submitted,
            end,
        }
    }

    async fn run_auto_v1_fallback(
        self,
        retry_interval: Duration,
        consecutive_fallbacks: u32,
    ) -> Self {
        self.send_status(StratumStatus::AutoFallbackStateChanged {
            active: true,
            retry_after_s: retry_interval.as_secs(),
            reason: "sv2_early_failures".to_string(),
        })
        .await;

        warn!(
            sv2_url = %self.active_sv2_pool().url,
            v1_url = %self.config.pool1.url,
            retry_sv2_after_s = retry_interval.as_secs(),
            consecutive_fallbacks,
            "Auto mode: falling back from SV2 to V1 after repeated early SV2 failures"
        );

        let Self {
            config,
            capacity_rx,
            nominal_hashrate_ghs,
            job_tx,
            share_rx,
            status_tx,
            acceptance_tracker,
            last_job,
            donation_phase,
            donation_user_duration,
            donation_donation_duration,
            donation_total_time_s,
            donation_total_shares,
            stats,
            last_pool_difficulty,
            extended_work_domains,
            donation_cycle_start: _,
            donation_pool_index: _,
            #[cfg(feature = "jd")]
            declared_custom_job_tokens,
            #[cfg(feature = "jd")]
            jd_status_rx,
            #[cfg(feature = "jd")]
            jd_solution_tx,
        } = self;

        let v1_client = StratumV1Client::new_firmware(config, job_tx, share_rx, status_tx);
        let v1_client = if let Some(rx) = capacity_rx.clone() {
            v1_client.with_capacity_rx(rx)
        } else {
            v1_client
        };
        let v1_client = v1_client.run_until_sv2_retry(retry_interval).await;
        let (config, job_tx, share_rx, status_tx) = v1_client.into_parts().await;

        let client = Self {
            config,
            capacity_rx,
            nominal_hashrate_ghs,
            job_tx,
            share_rx,
            status_tx,
            acceptance_tracker,
            last_job,
            donation_phase,
            // The V1 fallback stint ran its OWN donation time-slicing with
            // the full config (user pool + donation), so reset the cycle on
            // regaining control: the user gets a full user slice before the
            // SV2 side opens its next window (no double windows).
            donation_cycle_start: Instant::now(),
            donation_user_duration,
            donation_donation_duration,
            donation_total_time_s,
            donation_total_shares,
            donation_pool_index: 0,
            stats,
            last_pool_difficulty,
            extended_work_domains,
            #[cfg(feature = "jd")]
            declared_custom_job_tokens,
            #[cfg(feature = "jd")]
            jd_status_rx,
            #[cfg(feature = "jd")]
            jd_solution_tx,
        };

        client
            .send_status(StratumStatus::AutoFallbackStateChanged {
                active: false,
                retry_after_s: 0,
                reason: "retrying_sv2".to_string(),
            })
            .await;

        info!(
            sv2_url = %client.active_sv2_pool().url,
            retry_interval_s = retry_interval.as_secs(),
            consecutive_fallbacks,
            "Auto mode: retrying preferred SV2 endpoint after temporary V1 fallback"
        );

        client
    }

    async fn admitted_to_mine(&self) -> bool {
        let result = if crate::router::explicit_sv2_requested(&self.config) {
            crate::router::validate_v2_only_contract(&self.config).and_then(|()| {
                crate::router::StratumRouter::standard_channel_block_reason(
                    self.nominal_hashrate_ghs, self.config.sv2_extended_channel
                ).map_or(Ok(()), |reason| Err(reason.to_string()))
            })
        } else {
            Err("SV2 mining requires an explicit pool protocol".to_string())
        };
        if let Err(reason) = result {
            error!(%reason, "SV2 mining configuration refused");
            self.send_status(StratumStatus::StateChanged(StratumState::Disconnected)).await;
            self.send_status(crate::router::configuration_refusal(&self.config, reason)).await;
            return false;
        }
        true
    }

    /// Run the client forever. This is the main entry point -- spawn as a tokio task.
    ///
    /// The client will:
    /// 1. Parse the SV2 pool URL
    /// 2. TCP connect with timeout
    /// 3. Noise_NX handshake (ECDH + encrypted transport)
    /// 4. Send SetupConnection + OpenStandardMiningChannel
    /// 5. Enter the mining loop (receive jobs, submit shares)
    /// 6. Reconnect with exponential backoff on disconnect
    pub async fn run(mut self) {
        if !self.admitted_to_mine().await {
            return;
        }
        let mut backoff = INITIAL_BACKOFF;
        let mut next_endpoint = None;
        let pool = self.active_sv2_pool();

        // W1.4: SV2 worker is the operator's wallet/identifier — mask it.
        info!(
            primary_pool = %pool.url,
            worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
            version_rolling = self.config.version_rolling,
            "Stratum V2 client starting"
        );
        self.log_donation_config();
        self.refresh_donation_stats().await;
        // Donation-observability lane: publish the baseline metrics snapshot
        // (config descriptor + current phase) so the readout exists before
        // the first window.
        self.send_donation_metrics_event().await;

        loop {
            if self.job_tx.is_closed() || (self.share_rx.is_closed() && self.share_rx.is_empty()) {
                return;
            }
            // Donation advance (v1 parity): if the user slice expired while
            // we were backing off between sessions, enter the window now
            // instead of connecting the user pool first.
            if self.donation_window_due() {
                self = self.run_donation_boundary().await;
                backoff = INITIAL_BACKOFF;
                continue;
            }
            // Keep the stats donation-route fields fresh every outer-loop
            // tick (v1 does the same — cheap: one mutex acquire).
            self.refresh_donation_stats().await;

            let pool = self.active_sv2_pool();
            let (host, port) = match next_endpoint.take().map_or_else(|| parse_sv2_url(&pool.url), Ok) {
                Ok(hp) => hp,
                Err(e) => {
                    error!(%e, url = %pool.url, "Invalid SV2 pool URL");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };

            // W1.4: mask wallet-shaped worker.
            info!(
                %host, port, worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
                "Connecting to SV2 pool {}:{}", host, port,
            );
            self.send_status(StratumStatus::StateChanged(StratumState::Connecting))
                .await;

            match self.run_session(&host, port).await {
                Sv2SessionExit::DispatcherUnavailable => {
                    self.send_status(StratumStatus::StateChanged(StratumState::Disconnected)).await;
                    return;
                }
                Sv2SessionExit::JobExpired | Sv2SessionExit::FrameExpired => {
                    warn!("SV2 session expired, reconnecting");
                }
                Sv2SessionExit::DispatcherStalled => {
                    warn!("SV2 work dispatcher stalled, reconnecting after backoff");
                }
                Sv2SessionExit::Redirect { host, port } => {
                    next_endpoint = Some((host, port));
                }
                Sv2SessionExit::Clean { .. } => {
                    info!("SV2 session ended cleanly, reconnecting");
                    backoff = INITIAL_BACKOFF;
                }
                Sv2SessionExit::DonationDue { .. } => {
                    // Planned donation switch: run the window, then resume
                    // the user's SV2 pool with a clean backoff (v1 parity —
                    // no disconnect status, no reconnect penalty).
                    info!("SV2 session ended for donation window");
                    self = self.run_donation_boundary().await;
                    backoff = INITIAL_BACKOFF;
                    continue;
                }
                Sv2SessionExit::Error { error: e, .. } => {
                    warn!(%e, "SV2 session error, reconnecting with backoff");
                }
            }

            self.send_status(StratumStatus::StateChanged(StratumState::Disconnected))
                .await;
            self.note_hash_on_disconnect();

            let delay = jittered_backoff(backoff);
            info!(
                delay_ms = delay.as_millis() as u64,
                "Waiting {:.1}s before SV2 reconnect",
                delay.as_secs_f32()
            );
            tokio::select! {
                _ = self.job_tx.closed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Run SV2 in Auto mode, then fall back to V1 if SV2 repeatedly fails
    /// before delivering a mining job.
    pub async fn run_auto_with_v1_fallback(mut self) {
        if !self.admitted_to_mine().await {
            return;
        }
        let mut backoff = INITIAL_BACKOFF;
        let mut next_endpoint = None;
        let mut early_failures = 0u32;
        let mut fallback_state = AutoFallbackState::default();
        let pool = self.active_sv2_pool();

        // W1.4: mask wallet-shaped worker.
        info!(
            sv2_pool = %pool.url,
            v1_pool = %self.config.pool1.url,
            worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
            threshold = AUTO_V2_TO_V1_FALLBACK_THRESHOLD,
            v1_retry_interval_s = AUTO_V1_TO_V2_RETRY_INTERVAL.as_secs(),
            v1_retry_interval_max_s = AUTO_V1_TO_V2_MAX_RETRY_INTERVAL.as_secs(),
            "Stratum Auto mode starting with SV2 preference"
        );
        self.log_donation_config();
        self.refresh_donation_stats().await;

        loop {
            if self.job_tx.is_closed() || (self.share_rx.is_closed() && self.share_rx.is_empty()) {
                return;
            }
            // Donation advance (v1 parity) — only while SV2 holds the loop.
            if self.donation_window_due() {
                self = self.run_donation_boundary().await;
                backoff = INITIAL_BACKOFF;
                continue;
            }
            self.refresh_donation_stats().await;

            let pool = self.active_sv2_pool();
            let sv2_endpoint = match next_endpoint.take().map_or_else(|| parse_sv2_url(&pool.url), Ok) {
                Ok(hp) => Some(hp),
                Err(e) => {
                    early_failures += 1;
                    error!(
                        %e,
                        url = %pool.url,
                        consecutive_early_failures = early_failures,
                        "Invalid SV2 pool URL while Auto mode prefers SV2"
                    );
                    if early_failures < AUTO_V2_TO_V1_FALLBACK_THRESHOLD {
                        tokio::time::sleep(jittered_backoff(backoff)).await;
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                    None
                }
            };

            if sv2_endpoint.is_none() {
                self.send_status(StratumStatus::StateChanged(StratumState::Disconnected))
                    .await;
            }

            let Some((host, port)) = sv2_endpoint else {
                // Use the normal fallback path below once the early-failure threshold is hit.
                if early_failures >= AUTO_V2_TO_V1_FALLBACK_THRESHOLD {
                    let retry_interval =
                        fallback_state.next_retry_interval(&self.active_sv2_pool().url);
                    let consecutive_fallbacks = fallback_state.consecutive_fallbacks();
                    self = self
                        .run_auto_v1_fallback(retry_interval, consecutive_fallbacks)
                        .await;
                    early_failures = 0;
                    backoff = INITIAL_BACKOFF;
                    continue;
                }

                continue;
            };

            // W1.4: mask wallet-shaped worker.
            info!(
                %host,
                port,
                worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
                "Auto mode: connecting to preferred SV2 endpoint {}:{}",
                host,
                port,
            );
            self.send_status(StratumStatus::StateChanged(StratumState::Connecting))
                .await;

            match self.run_session(&host, port).await {
                Sv2SessionExit::DispatcherUnavailable => {
                    self.send_status(StratumStatus::StateChanged(StratumState::Disconnected)).await;
                    return;
                }
                Sv2SessionExit::JobExpired | Sv2SessionExit::FrameExpired => {
                    early_failures += 1;
                    warn!(early_failures, "SV2 frame or job deadline expired in Auto mode");
                }
                Sv2SessionExit::DispatcherStalled => {
                    warn!("SV2 work dispatcher stalled, reconnecting after backoff");
                }
                Sv2SessionExit::Redirect { host, port } => {
                    next_endpoint = Some((host, port));
                }
                Sv2SessionExit::Clean { reached_mining } => {
                    if reached_mining {
                        info!("SV2 session ended after reaching mining state, reconnecting in SV2");
                        early_failures = 0;
                        fallback_state.note_sv2_mining_success();
                        backoff = INITIAL_BACKOFF;
                    } else {
                        early_failures += 1;
                        warn!(
                            consecutive_early_failures = early_failures,
                            threshold = AUTO_V2_TO_V1_FALLBACK_THRESHOLD,
                            "SV2 session ended before first job in Auto mode"
                        );
                    }
                }
                Sv2SessionExit::DonationDue { .. } => {
                    // Planned donation switch while SV2 holds the loop.
                    info!("SV2 session ended for donation window (Auto mode)");
                    self = self.run_donation_boundary().await;
                    backoff = INITIAL_BACKOFF;
                    continue;
                }
                Sv2SessionExit::Error {
                    reached_mining,
                    error,
                } => {
                    if reached_mining {
                        warn!(%error, "SV2 session error after mining started, reconnecting in SV2");
                        early_failures = 0;
                        fallback_state.note_sv2_mining_success();
                    } else {
                        early_failures += 1;
                        warn!(
                            %error,
                            consecutive_early_failures = early_failures,
                            threshold = AUTO_V2_TO_V1_FALLBACK_THRESHOLD,
                            "SV2 session failed before first job in Auto mode"
                        );
                    }
                }
            }

            self.send_status(StratumStatus::StateChanged(StratumState::Disconnected))
                .await;
            self.note_hash_on_disconnect();

            if early_failures >= AUTO_V2_TO_V1_FALLBACK_THRESHOLD {
                let retry_interval =
                    fallback_state.next_retry_interval(&self.active_sv2_pool().url);
                let consecutive_fallbacks = fallback_state.consecutive_fallbacks();
                self = self
                    .run_auto_v1_fallback(retry_interval, consecutive_fallbacks)
                    .await;
                early_failures = 0;
                backoff = INITIAL_BACKOFF;

                continue;
            }

            let delay = jittered_backoff(backoff);
            info!(
                delay_ms = delay.as_millis() as u64,
                "Waiting {:.1}s before Auto-mode SV2 reconnect",
                delay.as_secs_f32()
            );
            tokio::select! {
                _ = self.job_tx.closed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Run a single SV2 session: connect -> handshake -> mine -> disconnect.
    ///
    /// When donation time-slicing is enabled, the session is additionally
    /// bounded by the donation-phase deadline: when it fires the session
    /// ends cleanly with [`Sv2SessionExit::DonationDue`] (mirrors V1's
    /// in-session `DonationSwitch` timer).
    async fn run_session(&mut self, host: &str, port: u16) -> Sv2SessionExit {
        let mut reached_mining = false;
        match self.run_session_inner(host, port, &mut reached_mining).await {
            Ok(Sv2SessionEnd::Disconnected) => Sv2SessionExit::Clean { reached_mining },
            Ok(Sv2SessionEnd::DonationDue) => Sv2SessionExit::DonationDue { reached_mining },
            Ok(Sv2SessionEnd::JobExpired) => Sv2SessionExit::JobExpired,
            Ok(Sv2SessionEnd::FrameExpired) => Sv2SessionExit::FrameExpired,
            Ok(Sv2SessionEnd::DispatcherStalled) => Sv2SessionExit::DispatcherStalled,
            Ok(Sv2SessionEnd::DispatcherUnavailable) => Sv2SessionExit::DispatcherUnavailable,
            Ok(Sv2SessionEnd::Redirect { host, port }) => Sv2SessionExit::Redirect { host, port },
            Err(error) => Sv2SessionExit::Error { reached_mining, error },
        }
    }

    async fn run_session_inner(
        &mut self,
        host: &str,
        port: u16,
        reached_mining: &mut bool,
    ) -> Result<Sv2SessionEnd, String> {
        // ── Step 1: TCP connect ────────────────────────────────────────
        let addr = format!("{}:{}", host, port);
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
            .await
            .map_err(|_| format!("TCP connect timeout to {}", addr))?
            .map_err(|e| format!("TCP connect to {} failed: {}", addr, e))?;

        // FIX-H / H-03: the SV2 pool socket gets the same shared option set
        // as every V1 pool socket (TCP_NODELAY + keepalive dead-peer
        // detection). Noise runs over this TCP socket too.
        configure_pool_stream(&stream);

        let peer_is_loopback = stream
            .peer_addr()
            .map(|address| address.ip().is_loopback())
            .unwrap_or(false);

        info!("SV2: TCP connected to {}", addr);

        let (mut reader, mut writer) = tokio::io::split(stream);

        // ── Step 2: SV2 Mining Channel state machine ───────────────────
        let pool = self.active_sv2_pool();
        let worker = &pool.worker;
        // BUG FIX (2026-04-11): Was hardcoded 13500 GH/s (S9 only).
        // Now uses nominal_hashrate_ghs from daemon config so pool sets
        // correct initial difficulty for S19/S21/etc.
        let mut channel = Sv2MiningChannel::new(worker, self.nominal_hashrate_ghs)
            .with_mining_dialect(pool.sv2_mining_dialect);
        info!(dialect = ?pool.sv2_mining_dialect, "SV2: selected explicit pool mining-wire dialect");
        let mut share_accounting = SubmitAccounting::default();
        channel.configure_mining_setup(self.config.version_rolling);
        if self.config.sv2_extended_channel {
            channel.enable_extended_channel();
            info!("SV2: extended-channel mode enabled by config");
        }
        #[cfg(feature = "jd")]
        let custom_jobs_enabled = self
            .jd_status_rx
            .as_ref()
            .map(|rx| rx.borrow().enabled)
            .unwrap_or(false);
        #[cfg(feature = "jd")]
        if custom_jobs_enabled {
            channel.enable_work_selection();
            info!(
                "SV2: work-selection mode enabled; will open an extended channel for JD custom jobs"
            );
        }

        // ── Step 3: Noise_NX handshake ─────────────────────────────────
        // Pin the pool authority key from the SV2 URL (SV2 spec §4.1: the
        // base58check authority key travels in the URL path). When present,
        // the Noise session verifies the server certificate against it and
        // aborts on mismatch. TOFU is restricted to an actual loopback peer
        // for local mock/integration tests.
        match super::auth::admit_authority_key_for_peer(&pool.url, peer_is_loopback) {
            Ok(Some(key)) => {
                info!(
                    "SV2: pinned pool authority key from URL — server certificate will be verified (BIP340)"
                );
                channel.noise_session_mut().pool_authority_key = Some(*key.as_bytes());
            }
            Ok(None) => {
                warn!("SV2: loopback peer has no authority key — local test session is using TOFU");
            }
            Err(e) => {
                return Err(format!(
                    "SV2: authority-key admission failed ({}). Refusing to connect; remote sessions require an exact pinned key.",
                    e
                ));
            }
        }

        // Generate RNG seed for the ephemeral keypair
        let mut rng_seed = [0u8; 64];
        use rand_core::RngCore;
        rand_core::OsRng.fill_bytes(&mut rng_seed);

        // Act 1: -> e (send our ephemeral public key)
        let act1 = channel
            .noise_session_mut()
            .initiator_handshake_start(rng_seed)
            .map_err(|e| format!("Noise handshake start failed: {}", e))?;

        info!("SV2: Noise -> e sent ({} bytes)", act1.len());
        writer
            .write_all(&act1)
            .await
            .map_err(|e| format!("Failed to send Noise act1: {}", e))?;

        // Act 2: <- e, ee, s, es (read server response)
        // Read precisely act2: TCP may split it or coalesce it with the first
        // encrypted frame. A single read can truncate either protocol unit.
        let mut hs_buf = [0u8; super::noise::MIN_SERVER_RESPONSE];
        timeout(HANDSHAKE_TIMEOUT, reader.read_exact(&mut hs_buf))
            .await
            .map_err(|_| "Noise handshake timeout (15s)".to_string())?
            .map_err(|e| format!("Failed to read complete Noise response: {}", e))?;
        info!("SV2: Noise <- response ({} bytes)", hs_buf.len());

        channel
            .noise_session_mut()
            .initiator_handshake_finish(&hs_buf)
            .map_err(|e| format!("Noise handshake finish failed: {}", e))?;

        info!("SV2: Noise_NX handshake COMPLETE -- encrypted transport active");

        // Send SV2 session metadata to daemon after handshake
        {
            let noise = channel.noise_session();
            let (cert_from, cert_after) = noise.certificate_info().unwrap_or((0, 0));
            self.send_status(StratumStatus::Sv2SessionUpdated {
                cipher_suite: "Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256".to_string(),
                handshake_latency_ms: noise.handshake_latency_ms().unwrap_or(0),
                pool_pubkey_fingerprint: noise.server_static_key_hex().unwrap_or_default(),
                certificate_valid_from: cert_from,
                certificate_not_after: cert_after,
                channel_id: channel.channel_id(),
                noise_nonce_tx: noise.nonce_tx(),
                noise_nonce_rx: noise.nonce_rx(),
                bytes_encrypted: noise.bytes_encrypted(),
                bytes_decrypted: noise.bytes_decrypted(),
                messages_sent: channel.messages_sent(),
                messages_received: channel.messages_received(),
            })
            .await;
        }

        // ── Step 4: SetupConnection ────────────────────────────────────
        // BUG FIX (2026-04-11): Set actual connected endpoint instead of hardcoded Braiins.
        channel.set_endpoint(host, port);
        let setup_msg = channel.make_setup_connection();
        send_noise_frame(&mut channel, &mut writer, &setup_msg).await?;
        info!(
            "SV2: SetupConnection sent ({} bytes plaintext)",
            setup_msg.len()
        );

        self.send_status(StratumStatus::StateChanged(StratumState::Connecting))
            .await;

        // ── Step 5: Mining loop ────────────────────────────────────────
        let mut noise_recv_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut read_buf = vec![0u8; 4096];
        let mut pending_header: Option<[u8; 6]> = None;
        let mut current_share_target = None;
        let mut pending_untargeted_job = None;
        let mut work = Sv2WorkBook::new()?;
        let frame_deadline = tokio::time::sleep(STEADY_READ_TIMEOUT);
        let job_timeout = Duration::from_secs(self.config.no_notify_failover_secs);
        let job_deadline = tokio::time::sleep(job_timeout);
        tokio::pin!(frame_deadline, job_deadline);
        let mut current_pool_difficulty = 0.0f64;
        let extranonce_prefix: Vec<u8> = Vec::new();
        let version_mask: u32 = if self.config.version_rolling {
            self.config.version_rolling_mask
        } else {
            0
        };
        // NOTE: the last job is tracked on `self` (`self.last_job`), NOT as a
        // session-local, so it survives the session boundary and feeds the
        // hash-on-disconnect keep-last-job note (G2) — same lifetime as V1's
        // `last_job` field.
        let session_start = Instant::now();
        let mut last_sv2_update = Instant::now();
        #[cfg(feature = "jd")]
        let mut jd_status_rx = self.jd_status_rx.clone();
        #[cfg(not(feature = "jd"))]
        let mut jd_status_rx: Option<()> = None;
        #[cfg(feature = "jd")]
        let mut last_custom_candidate_key: Option<CustomJobCandidateKey> = None;
        #[cfg(feature = "jd")]
        let mut pending_custom_jobs: HashMap<u32, PendingCustomJob> = HashMap::new();
        #[cfg(feature = "jd")]
        let mut active_custom_jobs: HashMap<u32, ActiveCustomJob> = HashMap::new();
        // jd-blockfound lane: the daemon-side block-found producer. Every
        // share routed to a JD-declared custom job is proven against the
        // network target here; a winner emits the internal event + the
        // PushSolution for the JD session ingress — exactly once per unique
        // solution (bounded dedup inside the producer).
        #[cfg(feature = "jd")]
        let mut jd_block_found = JdBlockFoundProducer::new();
        let mut active_extended_jobs: HashMap<u32, ExtendedExtranonce> = HashMap::new();
        let mut extended_job_arrival_order = VecDeque::new();

        // Donation timer (v1 parity): bounds this session by the
        // donation-phase deadline. Created once, pinned; the conditional
        // select! guard keeps it inert when donation is disabled — the
        // select! operates exactly as before for users who keep donation
        // off (the default posture).
        let donation_remaining = self.time_remaining_in_phase();
        let donation_deadline_active =
            self.donation_phase != DonationPhase::Disabled && !donation_remaining.is_zero();
        let donation_timer = tokio::time::sleep(if donation_deadline_active {
            donation_remaining
        } else {
            // Never fires; the guard prevents polling.
            Duration::from_secs(86400 * 365)
        });
        tokio::pin!(donation_timer);

        loop {
            tokio::select! {
                _ = self.job_tx.closed() => return Ok(Sv2SessionEnd::DispatcherUnavailable),
                _ = &mut job_deadline, if !job_timeout.is_zero() => {
                    warn!(timeout_s = job_timeout.as_secs(), "SV2: usable mining job deadline expired");
                    return Ok(Sv2SessionEnd::JobExpired);
                }
                _ = &mut frame_deadline => {
                    warn!(timeout_s = STEADY_READ_TIMEOUT.as_secs(), "SV2: authenticated frame deadline expired");
                    return Ok(Sv2SessionEnd::FrameExpired);
                }
                read_result = reader.read(&mut read_buf) => {
                    match read_result {
                        Ok(0) => {
                            let uptime = session_start.elapsed();
                            info!(
                                session_secs = uptime.as_secs(),
                                "SV2: pool closed connection after {:.0}s",
                                uptime.as_secs_f32()
                            );
                            return Ok(Sv2SessionEnd::Disconnected);
                        }
                        Ok(n) => {
                            noise_recv_buf.extend_from_slice(&read_buf[..n]);
                        }
                        Err(e) => {
                            return Err(format!("SV2: TCP read error: {}", e));
                        }
                    }

                    // Process complete Noise-encrypted SV2 frames.
                    // SV2 Noise transport: [encrypted_header (22 bytes)] [encrypted_payload (N+16 bytes)]
                    // The pending_header buffer prevents nonce desync when payload
                    // arrives in a later read.
                    loop {
                        // Step 1: Get the decrypted header (from pending or decrypt now)
                        let header_plain: [u8; 6] = if let Some(h) = pending_header {
                            h
                        } else {
                            if noise_recv_buf.len() < ENCRYPTED_HEADER_SIZE {
                                break;
                            }

                            let header_cipher = noise_recv_buf[..ENCRYPTED_HEADER_SIZE].to_vec();
                            let h = match channel.noise_session_mut().decrypt(&header_cipher) {
                                Ok(h) => h,
                                Err(e) => {
                                    error!("SV2: Noise header decrypt failed: {}", e);
                                    return Err(format!("Noise header decrypt: {}", e));
                                }
                            };

                            if h.len() != 6 {
                                return Err(format!("SV2: decrypted header wrong size: {}", h.len()));
                            }

                            // Drain encrypted header (nonce already incremented)
                            noise_recv_buf.drain(..ENCRYPTED_HEADER_SIZE);

                            let mut arr = [0u8; 6];
                            arr.copy_from_slice(&h);
                            arr
                        };

                        // Step 2: Parse payload length from decrypted SV2 header
                        let payload_len = u32::from_le_bytes([
                            header_plain[3], header_plain[4], header_plain[5], 0
                        ]) as usize;
                        let encrypted_payload_size = payload_len + 16; // payload + MAC

                        // Operational inbound-frame cap (strat-09): reject an
                        // over-cap announced frame HERE — before Step 3 keeps
                        // growing `noise_recv_buf` toward `payload_len` across
                        // reads — so a hostile/buggy pool can't amplify memory
                        // toward the 16 MiB wire max on a 228 MB-class miner.
                        // `payload_len` is a 24-bit on-wire field (≤ 16 MiB-1),
                        // always fits u32. Fail-closed into the EXISTING SV2
                        // reconnect/backoff (this `Err` propagates out of the
                        // read loop just like the Noise-decrypt siblings — no
                        // parallel failover path).
                        if sv2_inbound_frame_too_large(
                            payload_len as u32,
                            self.config.sv2_max_inbound_frame_bytes,
                        ) {
                            let msg = format!(
                                "SV2: pool announced oversized inbound frame: {} bytes > cap {} bytes (msg_type 0x{:02x})",
                                payload_len,
                                self.config.sv2_max_inbound_frame_bytes,
                                header_plain[2]
                            );
                            error!("{}", msg);
                            return Err(msg);
                        }

                        // Step 3: Check if we have the full payload
                        if noise_recv_buf.len() < encrypted_payload_size {
                            // Stash header -- nonce is safe because we already drained
                            // the encrypted header bytes and incremented the nonce
                            pending_header = Some(header_plain);
                            break;
                        }

                        // Clear pending header -- processing this frame now
                        pending_header = None;

                        // Step 4: Decrypt the payload
                        let payload_cipher = noise_recv_buf[..encrypted_payload_size].to_vec();
                        noise_recv_buf.drain(..encrypted_payload_size);

                        let payload_plain = match channel.noise_session_mut().decrypt(&payload_cipher) {
                            Ok(p) => p,
                            Err(e) => {
                                error!("SV2: Noise payload decrypt failed: {}", e);
                                return Err(format!("Noise payload decrypt: {}", e));
                            }
                        };

                        // Reconstruct full SV2 frame and feed to channel state machine
                        let mut sv2_frame = Vec::with_capacity(6 + payload_plain.len());
                        sv2_frame.extend_from_slice(&header_plain);
                        sv2_frame.extend_from_slice(&payload_plain);

                        debug!(
                            msg_type = format_args!("0x{:02x}", header_plain[2]),
                            payload_len = payload_plain.len(),
                            "SV2: decrypted frame"
                        );

                        frame_deadline.as_mut().reset(tokio::time::Instant::now() + STEADY_READ_TIMEOUT);
                        let mut events = VecDeque::from(channel.feed_data(&sv2_frame));

                        while let Some(event) = events.pop_front() {
                            match event {
                                Sv2Event::Connected => {
                                    info!("SV2: SetupConnection accepted, opening mining channel");
                                    let open_msg = channel.make_open_channel();
                                    send_noise_frame(&mut channel, &mut writer, &open_msg).await?;
                                    if channel.work_selection_enabled() {
                                        info!("SV2: OpenExtendedMiningChannel sent");
                                    } else {
                                        info!("SV2: OpenStandardMiningChannel sent");
                                    }
                                }

                                Sv2Event::NewJob {
                                    job_id,
                                    version,
                                    prev_hash,
                                    merkle_root,
                                    nbits,
                                    ntime,
                                    clean_jobs,
                                } => {
                                    let Some(share_target) = current_share_target else {
                                        pending_untargeted_job = Some(Sv2Event::NewJob {
                                            job_id, version, prev_hash, merkle_root, nbits, ntime, clean_jobs,
                                        });
                                        continue;
                                    };
                                    info!(
                                        job_id,
                                        version = format_args!("0x{:08x}", version),
                                        nbits = format_args!("0x{:08x}", nbits),
                                        clean_jobs,
                                        "SV2: new mining job"
                                    );

                                    // Build a synthetic NewMiningJob + SetNewPrevHash for the adapter
                                    let sv2_job = super::types::NewMiningJob {
                                        channel_id: 0,
                                        job_id,
                                        future_job: false,
                                        version,
                                        merkle_root,
                                    };
                                    let sv2_prev = super::types::SetNewPrevHash {
                                        channel_id: 0,
                                        job_id,
                                        prev_hash,
                                        min_ntime: ntime,
                                        nbits,
                                    };

                                    let mut template = adapter::sv2_to_job_template(
                                        &sv2_job,
                                        &sv2_prev,
                                        channel.channel_id().unwrap_or(0),
                                        &extranonce_prefix,
                                        version_mask,
                                        share_target,
                                    );
                                    template.clean_jobs = clean_jobs;

                                    if let Some(end) = self.dispatch_session_job(&mut work, job_id, template, reached_mining).await? {
                                        return Ok(end);
                                    }
                                    active_extended_jobs.remove(&job_id);
                                    #[cfg(feature = "jd")]
                                    active_custom_jobs.remove(&job_id);
                                    job_deadline.as_mut().reset(tokio::time::Instant::now() + job_timeout);

                                    // Periodic SV2 session metadata update (~every 30s)
                                    if last_sv2_update.elapsed() >= Duration::from_secs(30) {
                                        let noise = channel.noise_session();
                                        let (cert_from, cert_after) = noise.certificate_info().unwrap_or((0, 0));
                                        self.send_status(StratumStatus::Sv2SessionUpdated {
                                            cipher_suite: "Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256".to_string(),
                                            handshake_latency_ms: noise.handshake_latency_ms().unwrap_or(0),
                                            pool_pubkey_fingerprint: noise.server_static_key_hex().unwrap_or_default(),
                                            certificate_valid_from: cert_from,
                                            certificate_not_after: cert_after,
                                            channel_id: channel.channel_id(),
                                            noise_nonce_tx: noise.nonce_tx(),
                                            noise_nonce_rx: noise.nonce_rx(),
                                            bytes_encrypted: noise.bytes_encrypted(),
                                            bytes_decrypted: noise.bytes_decrypted(),
                                            messages_sent: channel.messages_sent(),
                                            messages_received: channel.messages_received(),
                                        }).await;
                                        last_sv2_update = Instant::now();
                                    }
                                }

                                Sv2Event::NewExtendedJob {
                                    job_id,
                                    version,
                                    version_rolling_allowed,
                                    prev_hash,
                                    nbits,
                                    ntime,
                                    merkle_path,
                                    coinbase_tx_prefix,
                                    coinbase_tx_suffix,
                                    extranonce_prefix,
                                    clean_jobs,
                                } => {
                                    let Some(share_target) = current_share_target else {
                                        continue;
                                    };
                                    let extranonce_size =
                                        usize::from(channel.channel_extranonce_size());
                                    if extranonce_size > 32 {
                                        warn!(
                                            job_id,
                                            extranonce_size,
                                            "SV2: refusing NewExtendedMiningJob with oversized extranonce_size"
                                        );
                                        continue;
                                    }
                                    let extranonce = ExtendedExtranonce { width: extranonce_size };
                                    let extranonce_prefix_owned = extranonce_prefix
                                        .unwrap_or_else(|| channel.channel_extranonce_prefix().to_vec());

                                    info!(
                                        job_id,
                                        version = format_args!("0x{:08x}", version),
                                        version_rolling_allowed,
                                        nbits = format_args!("0x{:08x}", nbits),
                                        merkle_path_len = merkle_path.len(),
                                        prefix_bytes = coinbase_tx_prefix.len(),
                                        suffix_bytes = coinbase_tx_suffix.len(),
                                        extranonce_prefix_len = extranonce_prefix_owned.len(),
                                        extranonce_size,
                                        clean_jobs,
                                        "SV2: new extended mining job"
                                    );

                                    let mut template = adapter::extended_job_to_job_template(
                                        ExtendedJobAssembly {
                                            job_id,
                                            version,
                                            version_rolling_allowed,
                                            prev_hash,
                                            nbits,
                                            ntime,
                                            coinbase_tx_prefix: &coinbase_tx_prefix,
                                            coinbase_tx_suffix: &coinbase_tx_suffix,
                                            merkle_path: &merkle_path,
                                            extranonce_prefix: &extranonce_prefix_owned,
                                            extranonce: &vec![0; extranonce_size],
                                            version_mask,
                                            share_target,
                                        },
                                    );
                                    template.clean_jobs = clean_jobs;
                                    work.stamp(&mut template)?;
                                    if extranonce_size > 0 {
                                        let Some(domain) = self.extended_work_domain(
                                            &extranonce_prefix_owned,
                                            extranonce,
                                            template.work_generation,
                                        )? else {
                                            warn!(job_id, "SV2: extended extranonce space exhausted");
                                            continue;
                                        };
                                        template.coinbase1 = coinbase_tx_prefix;
                                        template.coinbase2 = coinbase_tx_suffix;
                                        template.merkle_branches = merkle_path;
                                        template.extranonce1.resize(
                                            extranonce_prefix_owned.len() + extranonce.padding(), 0,
                                        );
                                        template.extranonce2_size = extranonce.variable_width();
                                        template.merkle_root = [0; 32];
                                        template.v1_work_domain = Some(domain);
                                    }
                                    remember_extended_job(
                                        &mut active_extended_jobs,
                                        &mut extended_job_arrival_order,
                                        job_id,
                                        extranonce,
                                        clean_jobs,
                                    );

                                    if let Some(end) = self.dispatch_session_job(&mut work, job_id, template, reached_mining).await? {
                                        return Ok(end);
                                    }
                                    #[cfg(feature = "jd")]
                                    active_custom_jobs.remove(&job_id);
                                    job_deadline.as_mut().reset(tokio::time::Instant::now() + job_timeout);
                                }

                                Sv2Event::TargetChanged { share_target } => {
                                    // SV2 carries an exact U256 threshold. Retain every
                                    // bit; difficulty is only an observational value.
                                    if share_target == [0; 32] {
                                        return Err("SV2: pool assigned a zero share target".into());
                                    }
                                    if channel.work_selection_enabled()
                                        && channel.channel_extranonce_size() < channel.minimum_extranonce_size()
                                    {
                                        return Err("SV2: pool assigned too few extended extranonce bytes".into());
                                    }
                                    current_share_target = Some(share_target);
                                    if let Some(job) = pending_untargeted_job.take() {
                                        events.push_front(job);
                                    }
                                }

                                Sv2Event::DifficultyChanged(diff) => {
                                    info!(difficulty = diff, "SV2: difficulty changed");
                                    // Exact target arrived in the preceding TargetChanged.
                                    current_pool_difficulty = diff;
                                    // Track for flush-only templates at
                                    // donation boundaries (v1 uses its
                                    // client-level current_difficulty).
                                    self.last_pool_difficulty = diff;
                                    // V1's fractional-difficulty policy does not alter
                                    // the explicitly assigned SV2 U256 target.
                                    self.send_status(StratumStatus::DifficultyChanged(diff))
                                        .await;
                                    #[cfg(feature = "jd")]
                                    if channel.custom_work_selection_enabled() && channel.is_mining() {
                                        if let Some(jd_status) = jd_status_rx
                                            .as_ref()
                                            .map(|rx| rx.borrow().clone())
                                        {
                                            match try_send_custom_job_candidate(
                                                &mut channel,
                                                &mut writer,
                                                &jd_status,
                                                &mut last_custom_candidate_key,
                                                &mut pending_custom_jobs,
                                                &mut self.declared_custom_job_tokens,
                                            )
                                            .await
                                            {
                                                Ok(Some((channel_id, request_id, template_id))) => {
                                                    info!(
                                                        channel_id,
                                                        request_id,
                                                        template_id,
                                                        "SV2: declared custom mining job to upstream pool"
                                                    );
                                                    self.send_status(
                                                        StratumStatus::Sv2CustomJobDeclared {
                                                            channel_id,
                                                            request_id,
                                                            template_id,
                                                        },
                                                    )
                                                    .await;
                                                }
                                                Ok(None) => {}
                                                Err(error) => {
                                                    warn!(%error, "SV2: failed to declare custom mining job");
                                                    self.send_status(
                                                        StratumStatus::Sv2CustomJobRejected {
                                                            channel_id: channel
                                                                .channel_id()
                                                                .unwrap_or(0),
                                                            request_id: 0,
                                                            template_id: jd_status
                                                                .current_template_id,
                                                            reason: error,
                                                        },
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                    }
                                }

                                Sv2Event::ShareAccepted {
                                    channel_id,
                                    legacy_single,
                                    last_sequence_number,
                                    new_submits_accepted_count,
                                    new_shares_sum,
                                    ..
                                } => {
                                    // Read before crediting the batch, which can retire the entire epoch.
                                    let endpoint_job_id = share_accounting.sent_job_id(last_sequence_number);
                                    let emit_count = match share_accounting.accept(
                                        channel_id, last_sequence_number,
                                        new_submits_accepted_count, legacy_single,
                                    ) {
                                        Ok(0) => {
                                            debug!(channel_id, last_sequence_number, new_shares_sum,
                                                "SV2: zero-credit success; no acceptance counted");
                                            continue;
                                        }
                                        Ok(count) => count,
                                        Err(reason) => {
                                            warn!(channel_id, last_sequence_number, %reason,
                                                "SV2: ignoring uncorrelated success");
                                            continue;
                                        }
                                    };
                                    // Per-share pool target uses the batch
                                    // average (sum/count) when the pool reports
                                    // both. This stays accurate even if a
                                    // SetTarget difficulty change straddled
                                    // the batch; falls back to
                                    // current_pool_difficulty for legacy
                                    // 8-byte truncated payloads (count=0,
                                    // sum=0).
                                    let per_share_difficulty =
                                        super::difficulty_autotune::batch_average_share_difficulty(
                                            new_shares_sum,
                                            new_submits_accepted_count,
                                            current_pool_difficulty,
                                        );
                                    info!(
                                        endpoint_job_id,
                                        last_sequence_number,
                                        new_submits_accepted_count,
                                        new_shares_sum,
                                        per_share_difficulty,
                                        "SV2: shares accepted batch"
                                    );
                                    self.publish_accepted_batch(
                                        endpoint_job_id, emit_count, per_share_difficulty,
                                    ).await;
                                }

                                Sv2Event::ShareRejected { channel_id, sequence_number, reason, .. } => {
                                    let job_id = share_accounting.sent_job_id(sequence_number);
                                    if let Err(correlation) = share_accounting.reject(channel_id, sequence_number) {
                                        warn!(channel_id, sequence_number, %correlation,
                                            "SV2: ignoring uncorrelated error");
                                        continue;
                                    }
                                    warn!(job_id, %reason, "SV2: share rejected");
                                    self.send_status(StratumStatus::ShareRejected {
                                        job_id: job_id.map(|id| id.to_string()).unwrap_or_default(),
                                        error_code: -1,
                                        error_msg: reason,
                                        meta: None,
                                    })
                                    .await;
                                    self.acceptance_tracker.record_share(false);
                                    let rolling_pct =
                                        self.acceptance_tracker.rolling_acceptance_pct();
                                    let rolling_count = self.acceptance_tracker.rolling_count();
                                    self.send_status(StratumStatus::RollingAcceptanceUpdated {
                                        pct: rolling_pct,
                                        accepted: rolling_count.0,
                                        total: rolling_count.1,
                                    })
                                    .await;
                                }

                                Sv2Event::CustomJobAccepted {
                                    channel_id,
                                    request_id,
                                    job_id,
                                } => {
                                    #[cfg(feature = "jd")]
                                    if let Some(pending) = pending_custom_jobs.remove(&request_id) {
                                        let template_id = pending.candidate.template_id;
                                        // Snapshot the channel extranonce prefix at accept
                                        // time — the dispatched template was built with THIS
                                        // value, so the block-found proof context must pin
                                        // the same bytes (a later ExtranoncePrefixChanged
                                        // must not rewrite history for in-flight jobs).
                                        let extranonce_prefix =
                                            channel.channel_extranonce_prefix().to_vec();
                                        let Some(share_target) = current_share_target else {
                                            return Err("SV2: accepted custom job without a share target".into());
                                        };
                                        let template = adapter::custom_job_to_job_template(
                                            &pending.candidate,
                                            job_id,
                                            &extranonce_prefix,
                                            &pending.extranonce,
                                            version_mask,
                                            share_target,
                                        );
                                        let solution = adapter::custom_job_solution_context(
                                            &pending.candidate,
                                            job_id,
                                            channel_id,
                                            &extranonce_prefix,
                                            &pending.extranonce,
                                        );
                                        active_custom_jobs.insert(
                                            job_id,
                                            ActiveCustomJob {
                                                channel_id,
                                                extranonce: pending.extranonce,
                                                solution,
                                            },
                                        );
                                        // Windowing guard (G8): bound the
                                        // accepted-custom-job routing map the
                                        // same way `active_extended_jobs` is
                                        // bounded — evict the oldest job_id.
                                        if active_custom_jobs.len() > MAX_ACTIVE_CUSTOM_JOBS {
                                            if let Some(oldest) =
                                                active_custom_jobs.keys().min().copied()
                                            {
                                                active_custom_jobs.remove(&oldest);
                                            }
                                        }
                                        if let Some(end) = self.dispatch_session_job(&mut work, job_id, template, reached_mining).await? {
                                            return Ok(end);
                                        }
                                        active_extended_jobs.remove(&job_id);
                                        job_deadline.as_mut().reset(tokio::time::Instant::now() + job_timeout);
                                        self.send_status(StratumStatus::Sv2CustomJobAccepted {
                                            channel_id,
                                            request_id,
                                            template_id,
                                            job_id,
                                        })
                                        .await;
                                    }
                                    #[cfg(not(feature = "jd"))]
                                    {
                                        let _ = (channel_id, request_id, job_id);
                                    }
                                }

                                Sv2Event::CustomJobRejected {
                                    channel_id,
                                    request_id,
                                    reason,
                                } => {
                                    #[cfg(feature = "jd")]
                                    {
                                        let template_id = pending_custom_jobs
                                            .remove(&request_id)
                                            .map(|pending| pending.candidate.template_id);
                                        self.send_status(StratumStatus::Sv2CustomJobRejected {
                                            channel_id,
                                            request_id,
                                            template_id,
                                            reason,
                                        })
                                        .await;
                                    }
                                    #[cfg(not(feature = "jd"))]
                                    {
                                        let _ = (channel_id, request_id, reason);
                                    }
                                }

                                Sv2Event::GroupChannelAssigned {
                                    group_channel_id,
                                    channel_ids,
                                } => {
                                    info!(
                                        group_channel_id,
                                        channel_count = channel_ids.len(),
                                        current_channel_id = ?channel.channel_id(),
                                        "SV2: group channel assigned"
                                    );
                                }

                                Sv2Event::ExtranoncePrefixChanged { channel_id, prefix } => {
                                    info!(
                                        channel_id,
                                        prefix_len = prefix.len(),
                                        current_channel_id = ?channel.channel_id(),
                                        "SV2: extranonce prefix changed"
                                    );
                                }

                                Sv2Event::WorkInvalidated { reason } => {
                                    work.active.clear();
                                    pending_untargeted_job = None;
                                    active_extended_jobs.clear();
                                    extended_job_arrival_order.clear();
                                    #[cfg(feature = "jd")]
                                    active_custom_jobs.clear();
                                    self.invalidate_work_before_disconnect(&reason).await?;
                                }

                                Sv2Event::Disconnected(reason) => {
                                    warn!(%reason, "SV2: channel disconnected");
                                    return Err(format!("SV2 channel: {}", reason));
                                }

                                Sv2Event::Reconnect { host: requested_host, port: requested_port } => {
                                    let host = if requested_host.is_empty() { host.to_owned() } else { requested_host };
                                    let port = if requested_port == 0 { port } else { requested_port };
                                    let pinned = channel.noise_session().pool_authority_key.is_some();
                                    if !redirect_authorized(pinned, &host) {
                                        return Err("SV2: unpinned peer requested a non-loopback redirect".into());
                                    }
                                    info!(%host, port, "SV2: pool requested reconnect");
                                    self.send_status(StratumStatus::ReconnectRequested {
                                        host: host.clone(),
                                        port,
                                        wait_seconds: 0,
                                    })
                                    .await;
                                    return Ok(Sv2SessionEnd::Redirect { host, port });
                                }
                            }
                        }
                    }
                }

                // ── Branch D: Donation phase deadline (v1 parity) ──────
                _ = &mut donation_timer, if donation_deadline_active => {
                    info!(
                        session_secs = session_start.elapsed().as_secs(),
                        "Donation timer fired after {:.0}s — ending SV2 session for the donation window. \
                         ASICs continue hashing without interruption.",
                        session_start.elapsed().as_secs_f32(),
                    );
                    return Ok(Sv2SessionEnd::DonationDue);
                }

                // ── Branch B: Submit shares ────────────────────────────
                jd_status = recv_jd_status(&mut jd_status_rx), if jd_status_rx.is_some() => {
                    #[cfg(feature = "jd")]
                    {
                    let Some(jd_status) = jd_status else {
                        jd_status_rx = None;
                        continue;
                    };
                    match try_send_custom_job_candidate(
                        &mut channel,
                        &mut writer,
                        &jd_status,
                        &mut last_custom_candidate_key,
                        &mut pending_custom_jobs,
                        &mut self.declared_custom_job_tokens,
                    )
                    .await
                    {
                        Ok(Some((channel_id, request_id, template_id))) => {
                            info!(
                                channel_id,
                                request_id,
                                template_id,
                                "SV2: declared custom mining job to upstream pool"
                            );
                            self.send_status(StratumStatus::Sv2CustomJobDeclared {
                                channel_id,
                                request_id,
                                template_id,
                            })
                            .await;
                        }
                        Ok(None) => {}
                        Err(error) => {
                            warn!(%error, "SV2: failed to declare custom mining job");
                            self.send_status(StratumStatus::Sv2CustomJobRejected {
                                channel_id: channel.channel_id().unwrap_or(0),
                                request_id: 0,
                                template_id: jd_status.current_template_id,
                                reason: error,
                            })
                            .await;
                        }
                    }
                    }
                    #[cfg(not(feature = "jd"))]
                    {
                        let _ = jd_status;
                    }
                },

                share = self.share_rx.recv() => {
                    match share {
                        Some(share) => {
                            if !work.owns(&share) {
                                debug!(job_id = %share.job_id, "SV2: dropping share from retired work generation");
                                continue;
                            }
                            let channel_id = match channel.channel_id() {
                                Some(id) => id,
                                None => {
                                    warn!("SV2: share received but no channel open, dropping");
                                    continue;
                                }
                            };

                            let job_id = share.job_id.parse::<u32>().map_err(|_| "SV2: nonnumeric owned job ID")?;
                            let assigned_extranonce = if let Some(extranonce) = active_extended_jobs.get(&job_id) {
                                let Some(bytes) = extranonce.decode(&share.extranonce2) else {
                                    warn!(job_id, "SV2: dropping share with invalid extended extranonce width");
                                    continue;
                                };
                                Some(bytes)
                            } else {
                                None
                            };
                            let next_sequence = channel.next_submit_sequence().map_err(|error| {
                                format!("{}; unresolved={}", error, share_accounting.unresolved())
                            })?;
                            share_accounting.preview(next_sequence)?;
                            let (ch, _seq, job_id, nonce, ntime, version) =
                                adapter::valid_share_to_sv2_submit(
                                    &share,
                                    channel_id,
                                    next_sequence,
                                );

                            debug!(
                                job_id,
                                nonce = format_args!("0x{:08x}", nonce),
                                ntime = format_args!("0x{:08x}", ntime),
                                version = format_args!("0x{:08x}", version),
                                "SV2: submitting share"
                            );

                            // jd-blockfound lane: a share on a JD-declared
                            // custom job is FIRST proven against the NETWORK
                            // target (not just the share target). A winner
                            // emits exactly one internal block-found event on
                            // the status bus, one parseable log line, and the
                            // SV2-standard downstream signal — PushSolution
                            // (JDP 0x60) — into the JD session ingress. The
                            // share is still submitted below: share accounting
                            // and block submission are separate obligations.
                            #[cfg(feature = "jd")]
                            if let Some(active) = active_custom_jobs.get(&job_id) {
                                if let Some(event) = jd_block_found.evaluate_solution(
                                    &active.solution,
                                    nonce,
                                    ntime,
                                    version,
                                ) {
                                    report_jd_block_found(&self.status_tx, &self.jd_solution_tx, event).await;
                                }
                            }
                            // Route order:
                            //   1. non-JD extended-channel jobs picked up via
                            //      `Sv2Event::NewExtendedJob` (must use
                            //      SubmitSharesExtended with the per-job extranonce)
                            //   2. JD-feature custom jobs (also extended)
                            //   3. standard channel jobs
                            //
                            // G5/S5 correctness guard: on an EXTENDED channel a
                            // job_id outside both active sets is a share against
                            // a prior session's job (found while disconnected —
                            // the ASICs kept hashing the last job) or a pruned
                            // job. `SubmitSharesStandard` is protocol-invalid on
                            // an extended channel and the new pool session
                            // cannot credit the old job_id, so the share is
                            // dropped client-side with a diagnostic instead of
                            // misrouted onto the wire.
                            #[cfg(feature = "jd")]
                            let submit_frame =
                                if let Some(extranonce) = assigned_extranonce.as_deref() {
                                    channel.make_submit_share_extended(
                                        ch, job_id, nonce, ntime, version, extranonce,
                                    )
                                } else if let Some(active) = active_custom_jobs.get(&job_id) {
                                    channel.make_submit_share_extended(
                                        active.channel_id,
                                        job_id,
                                        nonce,
                                        ntime,
                                        version,
                                        &active.extranonce,
                                    )
                                } else if channel.work_selection_enabled() {
                                    warn!(
                                        job_id,
                                        "SV2: dropping stale share for job outside the active extended/custom sets (prior session or pruned job)"
                                    );
                                    continue;
                                } else {
                                    channel.make_submit_share(ch, job_id, nonce, ntime, version)
                                };
                            #[cfg(not(feature = "jd"))]
                            let submit_frame =
                                if let Some(extranonce) = assigned_extranonce.as_deref() {
                                    channel.make_submit_share_extended(
                                        ch, job_id, nonce, ntime, version, extranonce,
                                    )
                                } else if channel.work_selection_enabled() {
                                    warn!(
                                        job_id,
                                        "SV2: dropping stale share for job outside the active extended set (prior session or pruned job)"
                                    );
                                    continue;
                                } else {
                                    channel.make_submit_share(ch, job_id, nonce, ntime, version)
                                };
                            let submit_frame = submit_frame?;
                            if let Err(e) = send_noise_frame(
                                &mut channel,
                                &mut writer,
                                &submit_frame,
                            )
                            .await
                            {
                                error!(%e, "SV2: failed to send share");
                                return Err(format!("SV2 share send: {}; unresolved={}", e, share_accounting.unresolved()));
                            }
                            share_accounting.commit_sent(ch, next_sequence, job_id)?;
                            #[cfg(feature = "mock-pool")]
                            if submit_frame.len() == 30 && submit_frame[2] == super::types::mining::SUBMIT_SHARES_STANDARD {
                                tracing::debug!(target: "sri_qualification", "WP21_TX 1a {}", hex::encode(&submit_frame[6..]));
                            }
                        }
                        None => {
                            info!("SV2: share channel closed, shutting down");
                            return Ok(Sv2SessionEnd::DispatcherUnavailable);
                        }
                    }
                }
            }
        }
    }

    fn extended_work_domain(
        &mut self,
        prefix: &[u8],
        extranonce: ExtendedExtranonce,
        generation: WorkGeneration,
    ) -> Result<Option<Arc<V1WorkDomain>>, String> {
        let key = (prefix.to_vec(), extranonce.width);
        if let Some(domain) = self.extended_work_domains.get(&key) {
            return domain
                .resume_sv2(generation)
                .map(|available| available.then(|| Arc::clone(domain)))
                .map_err(|error| error.to_string());
        }
        if self.extended_work_domains.len() == MAX_EXTENDED_EXTRANONCE_NAMESPACES {
            return Err("SV2: lifetime extended extranonce namespace budget exhausted".into());
        }
        let domain = V1WorkDomain::new_sv2(generation, extranonce.variable_width())
            .map_err(|error| error.to_string())?;
        self.extended_work_domains.insert(key, Arc::clone(&domain));
        Ok(Some(domain))
    }

    async fn dispatch_session_job(
        &mut self,
        work: &mut Sv2WorkBook,
        job_id: u32,
        mut job: JobTemplate,
        reached_mining: &mut bool,
    ) -> Result<Option<Sv2SessionEnd>, String> {
        if job.work_generation == WorkGeneration::UNTRACKED {
            work.stamp(&mut job)?;
        }
        match timeout(SV2_DISPATCH_TIMEOUT, self.job_tx.send(job.clone())).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                warn!(job_id, "SV2: work dispatcher closed");
                return Ok(Some(Sv2SessionEnd::DispatcherUnavailable));
            }
            Err(_) => {
                warn!(job_id, "SV2: work dispatcher timed out");
                return Ok(Some(Sv2SessionEnd::DispatcherStalled));
            }
        }
        work.activate(job_id, &job);
        self.last_job = Some(job);
        if !*reached_mining {
            *reached_mining = true;
            self.send_status(StratumStatus::StateChanged(StratumState::Mining)).await;
        }
        Ok(None)
    }

    /// Hash-on-disconnect parity note (G2), emitted once per session exit in
    /// both reconnect loops — the SV2 twin of v1/client.rs's disconnect
    /// note. Semantics are identical: the SV2 client NEVER flushes the work
    /// dispatcher on a same-pool disconnect, so ASICs keep hashing
    /// `last_job` through the reconnect/backoff window regardless of the
    /// legacy bool; the bool is a log note, not a LuxOS-style work-cut.
    /// `last_job` persists across sessions for exactly this reason.
    fn note_hash_on_disconnect(&self) {
        debug_assert_eq!(
            self.config.hash_on_disconnect_policy(),
            crate::types::HashOnDisconnectPolicy::KeepLastJob
        );
        if self.config.hash_on_disconnect && self.last_job.is_some() {
            info!(
                job_id = %self.last_job.as_ref().map(|j| j.job_id.clone()).unwrap_or_default(),
                "SV2 hash-on-disconnect note (policy=keep_last_job, not LuxOS work-cut) — ASICs continue hashing the last SV2 job while we reconnect. A same-pool reconnect keeps the last job active; the SV2 client never flushes the work dispatcher. Setting the flag false does not stop hashing."
            );
        }
    }

    async fn publish_accepted_batch(
        &mut self,
        endpoint_job_id: Option<u32>,
        count: u32,
        per_share_difficulty: f64,
    ) {
        // Record pool credit even if the local status consumer has stalled.
        for _ in 0..count {
            self.acceptance_tracker.record_share(true);
        }

        let mut endpoint_job_id = endpoint_job_id.map(|job_id| job_id.to_string());
        let mut delivered = 0;
        let publication = async {
            // Only the endpoint identifies a submit. Other credits stay anonymous.
            for _ in 0..count {
                self.status_tx
                    .send(StratumStatus::ShareAccepted {
                        job_id: endpoint_job_id.take().unwrap_or_default(),
                        pool_target_difficulty: per_share_difficulty,
                        achieved_difficulty: None,
                        meta: None,
                    })
                    .await?;
                delivered += 1;
            }
            let pct = self.acceptance_tracker.rolling_acceptance_pct();
            let (accepted, total) = self.acceptance_tracker.rolling_count();
            self.status_tx
                .send(StratumStatus::RollingAcceptanceUpdated {
                    pct,
                    accepted,
                    total,
                })
                .await
        };

        // One ACK frame gets one status budget, including its rolling update.
        // The pool transport and timers can continue when local delivery fails.
        if !timeout(SV2_DISPATCH_TIMEOUT, publication)
            .await
            .is_ok_and(|result| result.is_ok())
        {
            warn!(
                undelivered_acceptance_updates = count - delivered,
                "SV2: accepted batch status incomplete; rolling update not delivered"
            );
        }
    }

    /// Send a status update to the daemon.
    async fn send_status(&self, status: StratumStatus) {
        if !timeout(SV2_DISPATCH_TIMEOUT, self.status_tx.send(status))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            warn!("SV2: status consumer closed or stalled");
        }
    }
}

#[cfg(feature = "jd")]
async fn recv_jd_status(rx: &mut Option<watch::Receiver<JdStatus>>) -> Option<JdStatus> {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return None;
    };
    match rx.changed().await {
        Ok(()) => Some(rx.borrow().clone()),
        Err(_) => None,
    }
}

#[cfg(not(feature = "jd"))]
async fn recv_jd_status(_rx: &mut Option<()>) -> Option<()> {
    std::future::pending::<()>().await;
    None
}

#[cfg(feature = "jd")]
async fn try_send_custom_job_candidate(
    channel: &mut Sv2MiningChannel,
    writer: &mut tokio::io::WriteHalf<TcpStream>,
    status: &JdStatus,
    last_candidate_key: &mut Option<CustomJobCandidateKey>,
    pending_custom_jobs: &mut HashMap<u32, PendingCustomJob>,
    declared_tokens: &mut DeclaredTokenRing,
) -> Result<Option<(u32, u32, u64)>, String> {
    if !channel.custom_work_selection_enabled()
        || !channel.is_mining()
        || !status.custom_job_candidate_ready
    {
        return Ok(None);
    }
    let Some(candidate) = status.custom_job_candidate.as_ref() else {
        return Ok(None);
    };
    let key = candidate.stable_key();
    if last_candidate_key.as_ref() == Some(&key) {
        return Ok(None);
    }
    // G9 token discipline: a `mining_job_token` is single-use (the JDS binds
    // it to the one job it was granted for). The ring persists ACROSS
    // sessions, so after a reconnect a stale candidate carrying an
    // already-declared token is refused here instead of re-declared — the
    // persistent JD session will publish a fresh candidate with a fresh
    // token.
    if declared_tokens.contains(&candidate.mining_job_token) {
        return Err(format!(
            "SV2: refusing to re-declare custom job on already-consumed mining_job_token (template_id={})",
            candidate.template_id
        ));
    }
    let Some(extranonce) = channel.fixed_custom_job_extranonce() else {
        return Err(format!(
            "SV2: extended channel assigned unsupported extranonce_size={}",
            channel.channel_extranonce_size()
        ));
    };
    let channel_id = channel
        .channel_id()
        .ok_or_else(|| "SV2: no channel open for custom job".to_string())?;
    let (request_id, frame) = channel.make_set_custom_mining_job(candidate)?;
    // Windowing guard (G8): a pool that never answers Success/Error must not
    // grow an unbounded pending map — evict the oldest outstanding request.
    if pending_custom_jobs.len() >= MAX_PENDING_CUSTOM_JOBS {
        if let Some(oldest) = pending_custom_jobs.keys().min().copied() {
            if let Some(evicted) = pending_custom_jobs.remove(&oldest) {
                warn!(
                    evicted_request_id = oldest,
                    template_id = evicted.candidate.template_id,
                    "SV2: pending SetCustomMiningJob overflow — evicting oldest unanswered declaration"
                );
            }
        }
    }
    pending_custom_jobs.insert(
        request_id,
        PendingCustomJob {
            candidate: candidate.clone(),
            extranonce,
        },
    );
    send_noise_frame(channel, writer, &frame).await?;
    // Record the token as consumed ONLY after a successful wire write — a
    // failed send leaves the token un-declared and still usable on retry.
    declared_tokens.push(candidate.mining_job_token.clone());
    *last_candidate_key = Some(key);
    Ok(Some((channel_id, request_id, candidate.template_id)))
}

/// Propagate one proven JD block-found (jd-blockfound lane).
///
/// The single fan-out point for a winning custom-job share:
///
/// 1. one parseable structured log line with every event field;
/// 2. the internal `StratumStatus::Sv2JdBlockFound` event on the EXISTING
///    status bus (the daemon handler forwards it to the websocket
///    `block_found` mining-sync event and the `pool.sv2_jd_block_found`
///    API latch);
/// 3. the SV2-standard downstream signal for the JD flow — `PushSolution`
///    (JDP 0x60) — into the JD session's solution ingress channel, when
///    attached. `try_send` on a full/closed channel is logged and dropped:
///    block submission then rests with the JDS-side duplicate detection,
///    and the session must never block the mining loop on a slow wire.
#[cfg(feature = "jd")]
async fn report_jd_block_found(
    status_tx: &mpsc::Sender<StratumStatus>,
    solution_tx: &Option<mpsc::Sender<PushSolution>>,
    event: JdBlockFound,
) {
    info!(
        target: "jd_block_found",
        job_id = event.job_id,
        template_id = event.template_id,
        channel_id = event.channel_id,
        block_hash = %event.block_hash_hex(),
        coinbase_txid = %event.coinbase_txid_hex(),
        nonce = format_args!("0x{:08x}", event.nonce),
        ntime = format_args!("0x{:08x}", event.ntime),
        version = format_args!("0x{:08x}", event.version),
        nbits = format_args!("0x{:08x}", event.nbits),
        extranonce = %hex::encode(&event.extranonce),
        network_difficulty = event.network_difficulty,
        achieved_difficulty = event.achieved_difficulty,
        found_at_unix_ms = event.found_at_unix_ms,
        "JD BLOCK FOUND — share meets network target; PushSolution queued for Job Declarator"
    );
    let status = StratumStatus::Sv2JdBlockFound {
        job_id: event.job_id,
        template_id: event.template_id,
        channel_id: event.channel_id,
        block_hash_hex: event.block_hash_hex(),
        coinbase_txid_hex: event.coinbase_txid_hex(),
        nonce: event.nonce,
        ntime: event.ntime,
        version: event.version,
        nbits: event.nbits,
        extranonce_hex: hex::encode(&event.extranonce),
        network_difficulty: event.network_difficulty,
        achieved_difficulty: event.achieved_difficulty,
        found_at_unix_ms: event.found_at_unix_ms,
    };
    if let Err(error) = status_tx.send(status).await {
        warn!(%error, "JD block-found: status bus closed — event not delivered");
    }
    match solution_tx {
        Some(tx) => {
            if let Err(error) = tx.try_send(event.to_push_solution()) {
                warn!(
                    %error,
                    "JD block-found: PushSolution ingress send failed — the JD session will not forward this solution"
                );
            }
        }
        None => {
            warn!(
                "JD block-found: no solution ingress attached — PushSolution NOT sent to the Job Declarator (attach with JdClient::with_solution_rx)"
            );
        }
    }
}

/// Send an SV2 frame through the Noise encrypted transport.
///
/// SV2 Noise transport encrypts header and payload separately:
///   1. EncryptWithAd([], 6-byte SV2 header) -> 22 bytes (6 + 16 MAC)
///   2. EncryptWithAd([], payload)            -> payload_len + 16 MAC
///
/// Each encrypted block uses a separate nonce (auto-incremented by ChaChaPoly).
async fn send_noise_frame(
    channel: &mut Sv2MiningChannel,
    writer: &mut tokio::io::WriteHalf<TcpStream>,
    sv2_frame: &[u8],
) -> Result<(), String> {
    if sv2_frame.len() < 6 {
        return Err("SV2: frame too short for header".into());
    }

    let header = &sv2_frame[..6];
    let payload = &sv2_frame[6..];

    // Encrypt SV2 header (6 bytes -> 22 bytes with MAC)
    let encrypted_header = channel
        .noise_session_mut()
        .encrypt(header)
        .map_err(|e| format!("Noise encrypt header failed: {}", e))?;

    // Encrypt SV2 payload (variable -> payload_len + 16 with MAC)
    let encrypted_payload = channel
        .noise_session_mut()
        .encrypt(payload)
        .map_err(|e| format!("Noise encrypt payload failed: {}", e))?;

    // A partial or timed-out frame terminates this session. Its Noise
    // nonces have already been consumed and cannot be retried on this socket.
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        writer.write_all(&encrypted_header).await?;
        writer.write_all(&encrypted_payload).await
    })
    .await
    .map_err(|_| "SV2: timed out writing an encrypted frame".to_string())?
    .map_err(|error| format!("SV2: failed to write encrypted frame: {error}"))?;

    debug!(
        header_bytes = encrypted_header.len(),
        payload_bytes = encrypted_payload.len(),
        plaintext_bytes = sv2_frame.len(),
        "SV2: sent encrypted frame"
    );

    Ok(())
}

/// Strip the optional SV2 authority-key path component from a pool URL,
/// leaving just `scheme://host:port` for the host:port validator.
///
/// Per the SV2 spec the pinned authority key is appended as a URL path
/// (`stratum2+tcp://host:port/<base58check_key>`). The shared
/// `url_validator::validate_sv2_pool_url` deliberately rejects any path
/// component (it only validates host:port and is used by other call
/// sites). The authority key itself is parsed separately by
/// [`super::auth::parse_authority_key_from_sv2_url`] from the *full* URL,
/// so here we only need the base endpoint for the TCP connect.
fn strip_authority_key_path(url: &str) -> &str {
    // Find the first '/', '?' or '#' that appears *after* the "://"
    // scheme separator and truncate there. Schemes + host:port are ASCII
    // so byte indexing is char-boundary-safe.
    let Some(sep) = url.find("://") else {
        return url;
    };
    let after_scheme = sep + "://".len();
    match url[after_scheme..].find(['/', '?', '#']) {
        Some(rel) => &url[..after_scheme + rel],
        None => url,
    }
}

/// Parse an SV2 pool URL.
///
/// Accepted formats:
/// - `stratum2+tcp://host:port`
/// - `sv2+tcp://host:port`
/// - `stratum2+tcp://host:port/<base58check_authority_key>` (key stripped
///   here; parsed by [`super::auth`])
///
/// Returns (host, port).
fn parse_sv2_url(url: &str) -> Result<(String, u16), String> {
    let endpoint = strip_authority_key_path(url);
    let parsed = crate::url_validator::validate_sv2_pool_url(endpoint)
        .map_err(|e| format!("Invalid SV2 pool URL: {}", e))?;
    Ok((parsed.host, parsed.port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_generation_refuses_reused_ids_on_clean_tip_and_across_sessions() {
        let mut first_session = Sv2WorkBook::new().unwrap();
        let mut job = JobTemplate::flush_only(1.0);
        job.job_id = "7".into();
        first_session.stamp(&mut job).unwrap();
        first_session.activate(7, &job);
        let mut share = ValidShare {
            work_generation: job.work_generation,
            pool_target_difficulty: 1.0,
            worker_name: "test.worker".into(),
            job_id: job.job_id.clone(),
            extranonce2: String::new(),
            ntime: "6710a000".into(),
            nonce: "00000001".into(),
            version_bits: None,
            version: 0x2000_0000,
            achieved_difficulty: None,
        };
        assert!(first_session.owns(&share));

        first_session.stamp(&mut job).unwrap();
        first_session.activate(7, &job);
        assert!(!first_session.owns(&share));
        share.work_generation = job.work_generation;
        assert!(first_session.owns(&share));

        let mut second_session = Sv2WorkBook::new().unwrap();
        second_session.stamp(&mut job).unwrap();
        second_session.activate(7, &job);
        assert!(!second_session.owns(&share));
        share.work_generation = job.work_generation;
        assert!(second_session.owns(&share));
    }

    #[test]
    fn extended_extranonce_does_not_rewind_a_reused_channel_namespace() {
        let width = ExtendedExtranonce { width: 12 };
        let mut first = Sv2WorkBook::new().unwrap();
        let mut job = JobTemplate::flush_only(1.0);
        first.stamp(&mut job).unwrap();
        let old_generation = job.work_generation;
        let domain = V1WorkDomain::new_sv2(old_generation, width.variable_width()).unwrap();
        let first = domain.allocate_hex_for(old_generation).unwrap();
        assert_eq!(width.decode(&first), Some(vec![0; 12]));

        let mut second = Sv2WorkBook::new().unwrap();
        second.stamp(&mut job).unwrap();
        assert!(domain.resume_sv2(job.work_generation).unwrap());
        assert!(domain.allocate_hex_for(old_generation).is_err());
        let second = domain.allocate_hex_for(job.work_generation).unwrap();
        assert_eq!(width.decode(&second), Some(vec![0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]));
        assert!(width.decode("0000").is_none());
    }

    #[tokio::test]
    async fn dispatch_distinguishes_stall_shutdown_and_delayed_delivery() {
        let config = v2_test_config("127.0.0.1:1".parse().unwrap(), DonationConfig::default());
        let (jobs, mut jobs_rx) = mpsc::channel(1);
        let (_shares, shares_rx) = mpsc::channel(1);
        let (status, mut status_rx) = mpsc::channel(1);
        jobs.send(JobTemplate::flush_only(1.0)).await.unwrap();
        let mut client = StratumV2Client::new(config, 1.0, jobs, shares_rx, status);
        let mut custody = Sv2WorkBook::new().unwrap();
        let mut mining = false;
        let mut job = JobTemplate::flush_only(1.0);
        job.job_id = "7".into();

        assert!(matches!(
            client.dispatch_session_job(&mut custody, 7, job.clone(), &mut mining).await.unwrap(),
            Some(Sv2SessionEnd::DispatcherStalled)
        ));
        assert!(!mining);
        assert!(status_rx.try_recv().is_err());
        assert!(custody.active.is_empty());

        let receive = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(jobs_rx.recv().await.unwrap().is_flush_only());
            jobs_rx.recv().await.unwrap()
        };
        let (result, delivered) = tokio::join!(
            client.dispatch_session_job(&mut custody, 7, job.clone(), &mut mining),
            receive,
        );
        assert!(result.unwrap().is_none());
        assert_eq!(custody.active.get(&7), Some(&delivered.work_generation));
        assert!(mining);
        assert!(matches!(status_rx.try_recv(), Ok(StratumStatus::StateChanged(StratumState::Mining))));

        drop(jobs_rx);
        assert!(matches!(
            client.dispatch_session_job(&mut custody, 7, job, &mut mining).await.unwrap(),
            Some(Sv2SessionEnd::DispatcherUnavailable)
        ));
        assert_eq!(custody.active.get(&7), Some(&delivered.work_generation));
    }

    #[test]
    fn donation_mining_clock_excludes_disconnected_intervals() {
        let now = Instant::now();
        let mut clock = DonationMiningClock::default();
        clock.update(true, now);
        clock.update(true, now + Duration::from_secs(1));
        clock.update(false, now + Duration::from_secs(2));
        clock.update(true, now + Duration::from_secs(20));
        clock.update(false, now + Duration::from_secs(23));
        assert_eq!(clock.elapsed, Duration::from_secs(5));
    }

    #[test]
    fn sri_extended_submit_context_uses_arrival_order_for_opaque_ids() {
        let mut jobs = HashMap::new();
        let mut order = VecDeque::new();
        for id in (100..116).rev() {
            remember_extended_job(&mut jobs, &mut order, id, vec![id as u8], false);
        }
        remember_extended_job(&mut jobs, &mut order, 0, vec![0], false);
        assert_eq!(jobs.len(), 16);
        assert!(
            jobs.contains_key(&0),
            "new zero ID must not be evicted as numerically oldest"
        );
        assert!(!jobs.contains_key(&115), "first arrival was retired");
        remember_extended_job(&mut jobs, &mut order, 7, vec![7], true);
        assert_eq!(jobs, HashMap::from([(7, vec![7])]));
        assert_eq!(order, VecDeque::from([7]));
    }

    #[tokio::test]
    async fn invalid_sri_activation_flushes_real_dispatch_queue_before_reconnect() {
        let mut config = v2_test_config("127.0.0.1:1".parse().unwrap(), DonationConfig::default());
        config.pool1.sv2_mining_dialect = Sv2MiningDialect::SriMinNtime;
        config.hash_on_disconnect = true;
        let (job_tx, mut job_rx) = mpsc::channel(2);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut old = JobTemplate::flush_only(12.0);
        old.job_id = "old-tip-job".into();
        job_tx.send(old.clone()).await.unwrap();
        let mut client = StratumV2Client::new(config, 1.0, job_tx, share_rx, status_tx);
        client.last_job = Some(old);
        client
            .invalidate_work_before_disconnect("unmatched future activation")
            .await
            .unwrap();
        assert!(
            client.last_job.is_none(),
            "known stale work cannot survive hash-on-disconnect"
        );
        assert_eq!(job_rx.recv().await.unwrap().job_id, "old-tip-job");
        assert!(
            job_rx.recv().await.unwrap().is_flush_only(),
            "real dispatcher receives canonical invalidation before reconnect may continue"
        );
    }

    #[tokio::test]
    async fn invalid_sri_activation_cannot_report_flush_to_a_closed_work_owner() {
        let config = v2_test_config("127.0.0.1:1".parse().unwrap(), DonationConfig::default());
        let (job_tx, job_rx) = mpsc::channel(1);
        drop(job_rx);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV2Client::new(config, 1.0, job_tx, share_rx, status_tx);
        assert!(client
            .invalidate_work_before_disconnect("unmatched future activation")
            .await
            .unwrap_err()
            .contains("unavailable"));
    }

    // ---------------------------------------------------------------
    // SV2 inbound-frame operational cap (strat-09 hardening).
    //
    // Pins the over-cap predicate's boundary independently of any
    // socket / Noise / hardware so a future refactor that weakens it
    // (e.g. flips the cap off, makes `0` mean "reject everything", or
    // off-by-ones the boundary) lights up the suite. Plan/review:
    //
    // ---------------------------------------------------------------

    /// The shipped serde default is the 1 MiB operational cap (≈8× the
    /// largest realistic pool→miner mining message).
    const DEFAULT_CAP: u32 = 1_048_576;
    /// The 24-bit SV2 wire-format protocol max (`framing::MAX_PAYLOAD_SIZE`).
    const PROTOCOL_MAX: u32 = (1 << 24) - 1;

    #[test]
    fn sv2_cap_disabled_passes_everything_including_protocol_max() {
        // cap == 0 ⇒ disabled: the 16 MiB wire max still bounds it in
        // framing.rs, but the operational policy must NOT reject here.
        assert!(!sv2_inbound_frame_too_large(0, 0));
        assert!(!sv2_inbound_frame_too_large(1, 0));
        assert!(!sv2_inbound_frame_too_large(DEFAULT_CAP, 0));
        assert!(!sv2_inbound_frame_too_large(PROTOCOL_MAX, 0));
        assert!(!sv2_inbound_frame_too_large(u32::MAX, 0));
    }

    #[test]
    fn sv2_cap_allows_at_and_below_cap() {
        assert!(!sv2_inbound_frame_too_large(0, DEFAULT_CAP));
        assert!(!sv2_inbound_frame_too_large(1, DEFAULT_CAP));
        assert!(!sv2_inbound_frame_too_large(DEFAULT_CAP - 1, DEFAULT_CAP));
        // Exactly at the cap is allowed (cap is the inclusive max).
        assert!(!sv2_inbound_frame_too_large(DEFAULT_CAP, DEFAULT_CAP));
    }

    #[test]
    fn sv2_cap_rejects_one_byte_over_and_protocol_max() {
        assert!(sv2_inbound_frame_too_large(DEFAULT_CAP + 1, DEFAULT_CAP));
        // The exact attack: a pool announcing the 16 MiB wire max while
        // the operational default is 1 MiB → rejected before any
        // 16 MiB-class allocation.
        assert!(sv2_inbound_frame_too_large(PROTOCOL_MAX, DEFAULT_CAP));
        assert!(sv2_inbound_frame_too_large(u32::MAX, DEFAULT_CAP));
    }

    #[test]
    fn sv2_cap_passes_realistic_largest_mining_message() {
        // Largest realistic pool→miner mining message: a full-coinbase
        // NewExtendedMiningJob ≈ B0_64K prefix + B0_64K suffix +
        // SEQ0_255[U256] merkle path ≈ 65535 + 65535 + 255*32 ≈ 139 KB.
        // Must pass under the 1 MiB default with generous headroom.
        let realistic_max: u32 = 65_535 + 65_535 + 255 * 32;
        assert!(realistic_max < DEFAULT_CAP);
        assert!(!sv2_inbound_frame_too_large(realistic_max, DEFAULT_CAP));
    }

    #[test]
    fn sv2_cap_default_is_secure_by_default_against_the_attack() {
        // The on-by-default contract: with the shipped 1 MiB cap, the
        // exact memory-amplification attack (announce the 16 MiB wire
        // max) is rejected with NO operator action required. The
        // serde-default ↔ DEFAULT_CAP linkage is pinned authoritatively
        // in `types.rs` (private default fn in scope there).
        assert!(sv2_inbound_frame_too_large(PROTOCOL_MAX, DEFAULT_CAP));
        assert!(!sv2_inbound_frame_too_large(DEFAULT_CAP, DEFAULT_CAP));
    }

    #[test]
    fn test_parse_sv2_url_stratum2() {
        let (host, port) = parse_sv2_url("stratum2+tcp://v2.braiins.com:3336").unwrap();
        assert_eq!(host, "v2.braiins.com");
        assert_eq!(port, 3336);
        assert!(!redirect_authorized(false, &host));
        assert!(!redirect_authorized(false, "192.0.2.1"));
        assert!(redirect_authorized(true, &host));
        assert!(redirect_authorized(false, "127.0.0.1"));
        assert!(redirect_authorized(false, "::1"));
    }

    #[test]
    fn test_parse_sv2_url_sv2_prefix() {
        let (host, port) = parse_sv2_url("sv2+tcp://pool.example.com:34255").unwrap();
        assert_eq!(host, "pool.example.com");
        assert_eq!(port, 34255);
    }

    #[test]
    fn test_parse_sv2_url_ipv6_literal() {
        let (host, port) = parse_sv2_url("sv2+tcp://[2001:db8::1]:34255").unwrap();
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 34255);
    }

    #[test]
    fn test_parse_sv2_url_rejects_legacy_shortcuts() {
        for bad in [
            "203.0.113.100:3336",
            "sv2://pool.example.com:34255",
            "sv2://pool.example.com",
            "stratum+tcp://pool.com:3336",
            "stratum2+tcp://pool.com",
        ] {
            assert!(parse_sv2_url(bad).is_err(), "{bad} should fail");
        }
    }

    /// SV2 spec §4.1: the base58check authority key is appended as a URL
    /// path. `parse_sv2_url` must extract a valid host:port from such a
    /// URL (the key is parsed separately by `v2::auth`). A bare trailing
    /// `/` is the explicit no-pinned-key (TOFU) form and is now valid.
    #[test]
    fn test_parse_sv2_url_accepts_authority_key_path() {
        // Trailing slash, no key → host:port resolves (TOFU posture).
        let (h, p) = parse_sv2_url("stratum2+tcp://pool.com:3336/").unwrap();
        assert_eq!((h.as_str(), p), ("pool.com", 3336));

        // With a base58check authority-key path component.
        let (h, p) = parse_sv2_url("stratum2+tcp://v2.braiins.com:3336/9p6t...keyblob").unwrap();
        assert_eq!((h.as_str(), p), ("v2.braiins.com", 3336));

        // IPv6 + key path still resolves the bracketed host.
        let (h, p) = parse_sv2_url("sv2+tcp://[2001:db8::1]:34255/abcdef").unwrap();
        assert_eq!((h.as_str(), p), ("2001:db8::1", 34255));
    }

    #[test]
    fn test_strip_authority_key_path_is_exact() {
        assert_eq!(
            strip_authority_key_path("stratum2+tcp://h:1/key?x#y"),
            "stratum2+tcp://h:1"
        );
        assert_eq!(strip_authority_key_path("sv2+tcp://h:1"), "sv2+tcp://h:1");
        // No scheme separator → returned unchanged.
        assert_eq!(strip_authority_key_path("h:1/key"), "h:1/key");
    }

    #[test]
    fn test_auto_retry_interval_grows_and_caps() {
        let mut state = AutoFallbackState::default();
        let url = "stratum2+tcp://pool.example.com:3336";

        let first = state.next_retry_interval(url);
        let second = state.next_retry_interval(url);
        let third = state.next_retry_interval(url);
        let fourth = state.next_retry_interval(url);
        let fifth = state.next_retry_interval(url);

        assert!(first >= AUTO_V1_TO_V2_RETRY_INTERVAL);
        assert!(second > first);
        assert!(third > second);
        assert!(fourth >= third);
        assert!(fourth <= AUTO_V1_TO_V2_MAX_RETRY_INTERVAL);
        assert_eq!(fifth, AUTO_V1_TO_V2_MAX_RETRY_INTERVAL);
    }

    #[test]
    fn test_auto_retry_interval_resets_after_sv2_mining_success() {
        let mut state = AutoFallbackState::default();
        let url = "stratum2+tcp://pool.example.com:3336";

        let first = state.next_retry_interval(url);
        let second = state.next_retry_interval(url);
        assert!(second > first);

        state.note_sv2_mining_success();
        let reset = state.next_retry_interval(url);

        assert_eq!(reset, first);
    }

    // -----------------------------------------------------------------------
    // AutoFallbackState invariants + jitter determinism.
    //
    // The Auto-mode SV2→V1 fallback retry calculator gates how aggressively
    // dcentrald retries SV2 after V1 fallback. Pin the saturation, reset,
    // accessor, and jitter determinism so a refactor cannot silently flip
    // the back-off curve.
    // -----------------------------------------------------------------------

    #[test]
    fn auto_fallback_state_starts_at_zero_consecutive_fallbacks() {
        let state = AutoFallbackState::default();
        assert_eq!(state.consecutive_fallbacks(), 0);
    }

    #[test]
    fn auto_fallback_state_consecutive_fallbacks_increments_each_retry() {
        let mut state = AutoFallbackState::default();
        let url = "stratum2+tcp://pool.example.com:3336";

        let _ = state.next_retry_interval(url);
        assert_eq!(state.consecutive_fallbacks(), 1);
        let _ = state.next_retry_interval(url);
        assert_eq!(state.consecutive_fallbacks(), 2);
    }

    #[test]
    fn auto_fallback_state_note_sv2_mining_success_resets_counter() {
        let mut state = AutoFallbackState::default();
        let url = "stratum2+tcp://pool.example.com:3336";
        let _ = state.next_retry_interval(url);
        let _ = state.next_retry_interval(url);
        let _ = state.next_retry_interval(url);
        assert_eq!(state.consecutive_fallbacks(), 3);

        state.note_sv2_mining_success();
        assert_eq!(state.consecutive_fallbacks(), 0);
    }

    #[test]
    fn auto_fallback_state_next_retry_interval_saturates_consecutive_fallbacks() {
        // The counter uses saturating_add — at u32::MAX it must NOT wrap
        // back to 0 (which would silently restart the gentle back-off).
        let mut state = AutoFallbackState::default();
        state.consecutive_fallbacks = u32::MAX;
        let url = "stratum2+tcp://pool.example.com:3336";

        let _ = state.next_retry_interval(url);
        assert_eq!(state.consecutive_fallbacks(), u32::MAX);

        // Multiple calls at saturation must keep returning the cap, not
        // panic and not wrap.
        for _ in 0..5 {
            let interval = state.next_retry_interval(url);
            assert!(interval <= AUTO_V1_TO_V2_MAX_RETRY_INTERVAL);
        }
    }

    #[test]
    fn auto_retry_jitter_is_deterministic_for_same_inputs() {
        // Same URL + same penalty_level must always produce the same
        // jitter so the back-off curve is reproducible across miners.
        let url = "stratum2+tcp://pool.example.com:3336";
        let a = auto_retry_jitter_secs(url, 0);
        let b = auto_retry_jitter_secs(url, 0);
        assert_eq!(a, b);

        let c = auto_retry_jitter_secs(url, 3);
        let d = auto_retry_jitter_secs(url, 3);
        assert_eq!(c, d);
    }

    #[test]
    fn auto_retry_jitter_stays_within_bucket_range() {
        // Jitter must be in [0, BUCKETS * STEP) to keep the upper bound
        // on retry interval finite.
        let url = "stratum2+tcp://pool.example.com:3336";
        let max = AUTO_V1_TO_V2_RETRY_JITTER_BUCKETS * AUTO_V1_TO_V2_RETRY_JITTER_STEP.as_secs();
        for level in 0..10 {
            let jitter = auto_retry_jitter_secs(url, level);
            assert!(jitter < max, "level {level}: jitter {jitter} >= max {max}");
        }
    }

    #[test]
    fn auto_retry_jitter_uses_step_aligned_buckets() {
        // The bucket math is `bucket * STEP`; jitter must be a multiple
        // of STEP regardless of URL or level.
        let url = "stratum2+tcp://different-pool.example.com:34255";
        let step = AUTO_V1_TO_V2_RETRY_JITTER_STEP.as_secs();
        for level in 0..10 {
            let jitter = auto_retry_jitter_secs(url, level);
            assert_eq!(
                jitter % step,
                0,
                "level {level}: jitter {jitter} not aligned to step {step}"
            );
        }
    }

    #[test]
    fn auto_retry_jitter_varies_across_urls_at_same_level() {
        // Different URLs at the same level should produce a mix of jitter
        // values — pin that the function actually uses the URL as part
        // of the hash. (Probabilistic: across many URLs at level 0, we
        // should see at least 2 distinct jitter values.)
        let urls = [
            "stratum2+tcp://a.pool.com:3336",
            "stratum2+tcp://b.pool.com:3336",
            "stratum2+tcp://c.pool.com:3336",
            "stratum2+tcp://d.pool.com:3336",
            "stratum2+tcp://e.pool.com:3336",
            "stratum2+tcp://f.pool.com:3336",
            "stratum2+tcp://g.pool.com:3336",
            "stratum2+tcp://h.pool.com:3336",
        ];
        let mut seen = std::collections::HashSet::new();
        for url in urls {
            seen.insert(auto_retry_jitter_secs(url, 0));
        }
        assert!(
            seen.len() >= 2,
            "expected URL hashing to produce >=2 distinct jitter values, got {}",
            seen.len()
        );
    }

    #[test]
    fn auto_retry_interval_first_call_meets_minimum_base_interval() {
        // First retry interval must be >= the configured base interval
        // (15 minutes per AUTO_V1_TO_V2_RETRY_INTERVAL). Pin so a refactor
        // that lowered the base to seconds would burn pool bandwidth.
        let mut state = AutoFallbackState::default();
        let interval = state.next_retry_interval("stratum2+tcp://x:1");
        assert!(
            interval >= AUTO_V1_TO_V2_RETRY_INTERVAL,
            "first retry {:?} below base {:?}",
            interval,
            AUTO_V1_TO_V2_RETRY_INTERVAL
        );
    }

    #[test]
    fn auto_retry_interval_caps_strictly_at_max() {
        // Upper cap is AUTO_V1_TO_V2_MAX_RETRY_INTERVAL (4 hours). Even
        // with maximum penalty + maximum jitter, the result must NOT
        // exceed the cap.
        let mut state = AutoFallbackState::default();
        let url = "stratum2+tcp://pool.example.com:3336";
        // Burn enough attempts to force saturation.
        for _ in 0..20 {
            let interval = state.next_retry_interval(url);
            assert!(
                interval <= AUTO_V1_TO_V2_MAX_RETRY_INTERVAL,
                "interval {:?} exceeds cap {:?}",
                interval,
                AUTO_V1_TO_V2_MAX_RETRY_INTERVAL
            );
        }
    }

    #[test]
    fn auto_retry_interval_constants_are_pinned() {
        // Drift in any of these silently changes the back-off curve.
        // Pin the load-bearing values: 2 fallbacks before V1 takeover,
        // 30-minute base retry, 4-hour cap.
        assert_eq!(AUTO_V2_TO_V1_FALLBACK_THRESHOLD, 2);
        assert_eq!(AUTO_V1_TO_V2_RETRY_INTERVAL.as_secs(), 30 * 60);
        assert_eq!(AUTO_V1_TO_V2_MAX_RETRY_INTERVAL.as_secs(), 4 * 60 * 60);
        assert_eq!(AUTO_V1_TO_V2_RETRY_JITTER_STEP.as_secs(), 45);
        assert_eq!(AUTO_V1_TO_V2_RETRY_JITTER_BUCKETS, 5);
    }

    #[test]
    fn handshake_and_connect_timeout_constants_are_pinned() {
        // Pin the connection establishment timing constants.
        assert_eq!(CONNECT_TIMEOUT.as_secs(), 10);
        assert_eq!(HANDSHAKE_TIMEOUT.as_secs(), 15);
        assert_eq!(MAX_BACKOFF.as_secs(), 60);
        assert_eq!(INITIAL_BACKOFF.as_secs(), 1);
    }

    #[test]
    fn encrypted_header_size_constant_is_22_bytes() {
        // SV2 Noise transport: 6-byte plaintext header + 16-byte ChaChaPoly
        // MAC = 22 bytes encrypted. A drift here silently corrupts every
        // frame the decoder reads.
        assert_eq!(ENCRYPTED_HEADER_SIZE, 22);
    }

    // -----------------------------------------------------------------------
    // SV2 reconnect-backoff jitter.
    //
    // The SV2 reconnect loops slept on the bare exponential backoff while the
    // V1 path applied +/-25% jitter, so a synchronized fleet that lost a shared
    // pool reconnected in lockstep (reconnect storm). `jittered_backoff` must
    // mirror v1/connection.rs `Backoff::next_delay` exactly: +/-25% range,
    // 100 ms floor, and never exceed the (already MAX_BACKOFF-capped) base by
    // more than +25%.
    // -----------------------------------------------------------------------

    #[test]
    fn jittered_backoff_stays_within_plus_minus_25_percent() {
        // Mirror V1: base +/- 25% (range = base/4). Probe many samples since
        // the jitter is random.
        let base = Duration::from_secs(4); // 4000 ms, range +/- 1000 ms
        let lo = Duration::from_millis(3000); // base * 0.75
        let hi = Duration::from_millis(5000); // base * 1.25
        for _ in 0..10_000 {
            let d = jittered_backoff(base);
            assert!(
                d >= lo && d <= hi,
                "jittered {d:?} outside [{lo:?}, {hi:?}] for base {base:?}"
            );
        }
    }

    #[test]
    fn jittered_backoff_honors_100ms_floor() {
        // Identical to V1's `.max(100)` floor: even with maximum negative
        // jitter the delay must never drop below 100 ms.
        let base = Duration::from_millis(200); // range +/- 50 ms -> min 150 ms
        for _ in 0..10_000 {
            let d = jittered_backoff(base);
            assert!(
                d >= Duration::from_millis(100),
                "jittered {d:?} below 100ms floor"
            );
        }
    }

    #[test]
    fn jittered_backoff_capped_base_never_exceeds_max_plus_jitter() {
        // The loops cap the exponential progression at MAX_BACKOFF *before*
        // jittering, so the slept value is bounded by MAX_BACKOFF * 1.25.
        let capped = MAX_BACKOFF; // 60s — the post-cap base fed to jitter
        let upper = MAX_BACKOFF + MAX_BACKOFF / 4; // 75s
        for _ in 0..10_000 {
            let d = jittered_backoff(capped);
            assert!(
                d <= upper,
                "jittered {d:?} exceeds MAX_BACKOFF+25% ({upper:?})"
            );
            assert!(
                d >= MAX_BACKOFF - MAX_BACKOFF / 4,
                "jittered {d:?} below MAX_BACKOFF-25%"
            );
        }
    }

    #[test]
    fn jittered_backoff_zero_base_returns_floor() {
        // jitter_range == 0 path: returns the 100 ms floor, no panic, no
        // divide-by-zero in the `% (jitter_range * 2)`.
        assert_eq!(
            jittered_backoff(Duration::from_secs(0)),
            Duration::from_millis(100)
        );
    }

    // -----------------------------------------------------------------------
    // G9 — DeclaredTokenRing (cross-session single-use token discipline).
    //
    // JD `mining_job_token`s are single-use: the JDS binds a token to the
    // one job it was granted for. The ring persists ACROSS SV2 sessions so a
    // reconnect can never re-declare a consumed token with a stale
    // candidate. Pin dedup + the bounded-eviction invariant.
    // -----------------------------------------------------------------------

    #[cfg(feature = "jd")]
    #[test]
    fn declared_token_ring_dedups_and_evicts_oldest_at_cap() {
        let mut ring = DeclaredTokenRing::new();
        assert!(!ring.contains(b"tok-0"), "empty ring contains nothing");

        for i in 0..(MAX_REMEMBERED_CUSTOM_JOB_TOKENS + 2) {
            ring.push(format!("tok-{i}").into_bytes());
        }
        // Newest tokens are all retained...
        for i in 2..(MAX_REMEMBERED_CUSTOM_JOB_TOKENS + 2) {
            assert!(
                ring.contains(format!("tok-{i}").as_bytes()),
                "recent token tok-{i} must be remembered"
            );
        }
        // ...and the two oldest were evicted at the cap (never silently
        // growing the ring — that would be an unbounded memory leak on a
        // long-lived daemon).
        assert!(
            !ring.contains(b"tok-0"),
            "oldest token must be evicted at the cap"
        );
        assert!(
            !ring.contains(b"tok-1"),
            "second-oldest token must be evicted at the cap"
        );
    }

    #[cfg(feature = "jd")]
    #[test]
    fn declared_token_ring_repushing_same_token_is_idempotent_for_contains() {
        let mut ring = DeclaredTokenRing::new();
        ring.push(b"dup".to_vec());
        ring.push(b"dup".to_vec());
        assert!(ring.contains(b"dup"));
    }

    #[test]
    #[cfg(feature = "jd")]
    fn custom_job_backpressure_caps_are_bounded_and_ordered() {
        // Windowing guards (G8): the pending map evicts at 8 outstanding
        // declarations; the active routing map at 16 accepted jobs; the
        // token ring at 8 remembered tokens. Pin the constants so a refactor
        // cannot silently unbound them.
        assert_eq!(MAX_PENDING_CUSTOM_JOBS, 8);
        assert_eq!(MAX_ACTIVE_CUSTOM_JOBS, 16);
        assert_eq!(MAX_REMEMBERED_CUSTOM_JOB_TOKENS, 8);
    }

    // -----------------------------------------------------------------------
    // Donation time-slicing (v2 parity with v1/client.rs).
    //
    // The behavioral tests mirror the V1 client's mock donation tests
    // (mock_donation_primary_failure_routes_submits_to_braiins_fallback,
    // mock_donation_disabled_never_connects_to_donation_routes,
    // refresh_donation_stats_mirrors_active_route_to_stats) but drive the
    // SV2 client's bounded V1 interlude. Like the V1 tests they pin private
    // phase state directly (backdated cycle start) instead of sleeping
    // through a full user slice. All pools are loopback mocks.
    // -----------------------------------------------------------------------

    /// Build a StratumConfig with an SV2 primary and the given donation
    /// config (mirrors tests/sv2_multi_pool.rs's build_sv2_config shape).
    fn v2_test_config(sv2_addr: std::net::SocketAddr, donation: DonationConfig) -> StratumConfig {
        let sv2_url = format!("stratum2+tcp://{}:{}", sv2_addr.ip(), sv2_addr.port());
        StratumConfig {
            v1_policy: Default::default(),
            pool1: PoolConfig {
                url: sv2_url.clone(),
                worker: "test.miner".into(),
                password: "x".into(),
                sv2_url: Some(sv2_url),
                protocol: Some("sv2".into()),
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: None,
            },
            pool2: None,
            pool3: None,
            routing_mode: "failover".into(),
            split_cycle_duration_s: 1800,
            quota_rotation_min_interval_secs: 60,
            quota_dead_retry_secs: 120,
            quota_accounting: "accepted".to_string(),
            donation,
            version_rolling: true,
            version_rolling_mask: 0x1fff_e000,
            suggest_difficulty: None,
            hash_on_disconnect: false,
            experimental_sv2_ack: true,
            nominal_hashrate_ghs: 500.0,
            sv2_extended_channel: false,
            protocol: Some("sv2".into()),
            primary_return_stability_secs: 900,
            no_notify_failover_secs: 300,
            reject_rate_failover_pct: 0,
            reject_rate_failover_min_samples: 100,
            smart_failover_enabled: false,
            smart_failover_drive: false,
            honor_fractional_difficulty: false,
            sv2_max_inbound_frame_bytes: 1_048_576,
            v1_max_inbound_line_bytes: 65_536,
        }
    }

    fn enabled_donation(primary: &str, fallback: Option<&str>) -> DonationConfig {
        DonationConfig {
            enabled: true,
            percent: 5.0,
            pool_url: primary.to_string(),
            worker: "DungeonMaster".to_string(),
            password: "x".to_string(),
            fallback_enabled: fallback.is_some(),
            fallback_pool_url: fallback.unwrap_or_default().to_string(),
            fallback_worker: fallback
                .map(|_| "DungeonMaster".to_string())
                .unwrap_or_default(),
            fallback_password: "x".to_string(),
            cycle_duration_s: 60,
        }
    }

    fn v2_test_channels() -> (
        mpsc::Sender<JobTemplate>,
        mpsc::Receiver<JobTemplate>,
        mpsc::Sender<ValidShare>,
        mpsc::Receiver<StratumStatus>,
        mpsc::Sender<StratumStatus>,
        mpsc::Receiver<ValidShare>,
    ) {
        let (job_tx, job_rx) = mpsc::channel(16);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, status_rx) = mpsc::channel(256);
        (job_tx, job_rx, share_tx, status_rx, status_tx, share_rx)
    }

    /// Backdate the donation cycle so a window is due immediately, with the
    /// given window/user slice overrides (the V1 tests force
    /// `donation_phase` the same way instead of sleeping through the user
    /// phase).
    fn force_donation_window_due(client: &mut StratumV2Client, user_s: u64, window_s: u64) {
        client.donation_phase = DonationPhase::Donation;
        client.donation_user_duration = Duration::from_secs(user_s);
        client.donation_donation_duration = Duration::from_secs(window_s);
        client.donation_cycle_start = Instant::now() - Duration::from_secs(window_s + 5);
    }

    async fn await_donation_event(
        status_rx: &mut mpsc::Receiver<StratumStatus>,
        active: bool,
        label: &str,
    ) -> (bool, String, String, usize) {
        let deadline = std::time::SystemTime::now()
            + std::time::Duration::from_secs(if active { 10 } else { 25 });
        loop {
            assert!(
                std::time::SystemTime::now() < deadline,
                "[{label}] timed out waiting for DonationStateChanged(active={active})"
            );
            if let Ok(Some(status)) =
                tokio::time::timeout(std::time::Duration::from_millis(500), status_rx.recv()).await
            {
                if let StratumStatus::DonationStateChanged {
                    active: a,
                    active_url,
                    active_worker,
                    pool_index,
                    ..
                } = status
                {
                    if a == active {
                        return (a, active_url, active_worker, pool_index);
                    }
                }
            }
        }
    }

    #[test]
    fn v2_donation_phase_math_mirrors_v1() {
        // 2% of a 3600s cycle: 3528s user / 72s donation.
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            DonationConfig {
                enabled: true,
                percent: 2.0,
                cycle_duration_s: 3600,
                ..enabled_donation("stratum+tcp://pool.d-central.tech:3333", None)
            },
        );
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_phase, DonationPhase::User);
        assert_eq!(client.donation_user_duration, Duration::from_secs(3528));
        assert_eq!(client.donation_donation_duration, Duration::from_secs(72));

        // Cycle floor: 10s requested -> 60s floor, 5% -> 57s/3s.
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            DonationConfig {
                enabled: true,
                percent: 5.0,
                cycle_duration_s: 10,
                ..enabled_donation("stratum+tcp://pool.d-central.tech:3333", None)
            },
        );
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_user_duration, Duration::from_secs(57));
        assert_eq!(client.donation_donation_duration, Duration::from_secs(3));

        // Defense-in-depth clamp: percent > 100 clamps to a full-donation
        // cycle instead of panicking on a negative user slice.
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            DonationConfig {
                enabled: true,
                percent: 150.0,
                cycle_duration_s: 60,
                ..enabled_donation("stratum+tcp://pool.d-central.tech:3333", None)
            },
        );
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_user_duration, Duration::ZERO);
        assert_eq!(client.donation_donation_duration, Duration::from_secs(60));

        // Default posture: disabled + 0% -> Disabled phase, zero slices.
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config("127.0.0.1:3336".parse().unwrap(), DonationConfig::default());
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_phase, DonationPhase::Disabled);
        assert_eq!(client.donation_user_duration, Duration::ZERO);
        assert_eq!(client.donation_donation_duration, Duration::ZERO);
        assert!(!client.donation_window_due());
    }

    #[test]
    fn v2_donation_routes_and_counts_mirror_v1() {
        // Endpoint counting + route resolution mirror V1's
        // donation_pool_count / donation_pool_config exactly (the defaults
        // themselves are pinned in types.rs).
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            enabled_donation(
                "stratum+tcp://pool.d-central.tech:3333",
                Some("stratum+tcp://stratum.braiins.com:3333"),
            ),
        );
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_pool_count(), 2);
        let (url, worker, index) = client.donation_route(0);
        assert_eq!(url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(worker, "DungeonMaster");
        assert_eq!(index, 0);
        let (url, worker, index) = client.donation_route(1);
        assert_eq!(url, "stratum+tcp://stratum.braiins.com:3333");
        assert_eq!(worker, "DungeonMaster");
        assert_eq!(index, 1);

        // Fallback disabled -> single endpoint, index 1 resolves primary.
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            enabled_donation("stratum+tcp://pool.d-central.tech:3333", None),
        );
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        assert_eq!(client.donation_pool_count(), 1);
        let (url, _, index) = client.donation_route(1);
        assert_eq!(url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(index, 0);
    }

    #[tokio::test]
    async fn v2_donation_stats_mirrors_active_route_to_stats() {
        // Mirror of the V1 refresh_donation_stats test: same contract, same
        // masked worker ("DungeonMaster" -> first6…last4).
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(
            "127.0.0.1:3336".parse().unwrap(),
            enabled_donation(
                "stratum+tcp://pool.d-central.tech:3333",
                Some("stratum+tcp://stratum.braiins.com:3333"),
            ),
        );
        let mut client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);

        // Outside a window: route fields cleared.
        client.donation_phase = DonationPhase::User;
        client.donation_pool_index = 0;
        client.refresh_donation_stats().await;
        {
            let stats = client.stats.lock().await;
            assert!(!stats.donating);
            assert_eq!(stats.donation_active_url, "");
            assert_eq!(stats.donation_active_worker, "");
            assert_eq!(stats.donation_pool_index, 0);
        }

        // Window on primary.
        client.donation_phase = DonationPhase::Donation;
        client.donation_pool_index = 0;
        client.refresh_donation_stats().await;
        {
            let stats = client.stats.lock().await;
            assert!(stats.donating);
            assert_eq!(
                stats.donation_active_url,
                "stratum+tcp://pool.d-central.tech:3333"
            );
            assert_eq!(
                stats.donation_active_worker,
                dcentrald_common::wallet_mask::mask_wallet("DungeonMaster")
            );
            assert_eq!(stats.donation_pool_index, 0);
        }

        // Window after fallback (visible Braiins route).
        client.donation_pool_index = 1;
        client.refresh_donation_stats().await;
        {
            let stats = client.stats.lock().await;
            assert!(stats.donating);
            assert_eq!(
                stats.donation_active_url,
                "stratum+tcp://stratum.braiins.com:3333"
            );
            assert_eq!(
                stats.donation_active_worker,
                dcentrald_common::wallet_mask::mask_wallet("DungeonMaster")
            );
            assert_eq!(stats.donation_pool_index, 1);
        }
    }

    #[cfg(feature = "mock-pool")]
    fn v1_mock_url(addr: std::net::SocketAddr) -> String {
        format!("stratum+tcp://{addr}")
    }

    /// Bind and drop a loopback port so connects are refused immediately.
    #[cfg(feature = "mock-pool")]
    async fn closed_v1_pool_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("stratum+tcp://127.0.0.1:{port}")
    }

    /// Bind and drop a loopback port for a dead SV2 endpoint.
    #[cfg(feature = "mock-pool")]
    fn closed_sv2_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("stratum2+tcp://127.0.0.1:{port}")
    }

    /// Receive the next REAL job template, skipping the flush-only
    /// sentinels emitted at donation window boundaries (pool switches
    /// flush; the sentinel itself carries no work).
    #[cfg(feature = "mock-pool")]
    async fn recv_real_job(
        job_rx: &mut mpsc::Receiver<JobTemplate>,
        timeout: Duration,
        label: &str,
    ) -> JobTemplate {
        let deadline =
            std::time::SystemTime::now() + std::time::Duration::from_secs(timeout.as_secs().max(1));
        loop {
            assert!(
                std::time::SystemTime::now() < deadline,
                "[{label}] timed out waiting for a real job template"
            );
            if let Ok(Some(job)) =
                tokio::time::timeout(std::time::Duration::from_millis(500), job_rx.recv()).await
            {
                if !job.is_flush_only() {
                    return job;
                }
            }
        }
    }

    #[cfg(feature = "mock-pool")]
    fn donation_share_for(job: &JobTemplate) -> ValidShare {
        // The share must carry the job's minted work_generation (the inner
        // V1 client drops shares whose session/job generation predates the
        // live session — see the "superseded V1 work generation" gate) and
        // an ntime inside the job's ±2h consensus window (the SW-03
        // pre-submit guard drops shares that cannot be accepted).
        ValidShare {
            work_generation: job.work_generation,
            pool_target_difficulty: job.pool_difficulty,
            worker_name: "DungeonMaster".into(),
            job_id: job.job_id.clone(),
            extranonce2: "00000000".into(),
            ntime: format!("{:08x}", job.ntime),
            nonce: "deadbeef".into(),
            version_bits: None,
            version: job.version,
            achieved_difficulty: None,
        }
    }

    #[cfg(feature = "mock-pool")]
    async fn await_status_matching_timeout(
        status_rx: &mut mpsc::Receiver<StratumStatus>,
        secs: u64,
        mut pred: impl FnMut(&StratumStatus) -> bool,
    ) -> StratumStatus {
        let deadline = std::time::SystemTime::now() + std::time::Duration::from_secs(secs);
        loop {
            let now = std::time::SystemTime::now();
            assert!(
                now < deadline,
                "timed out waiting for matching StratumStatus"
            );
            let remaining = deadline
                .duration_since(now)
                .unwrap_or_default()
                .min(std::time::Duration::from_millis(500));
            if let Ok(Some(status)) = tokio::time::timeout(remaining, status_rx.recv()).await {
                if pred(&status) {
                    return status;
                }
            }
        }
    }

    /// Full window lifecycle: forced window enters the donation pool
    /// (authorize as DungeonMaster over Stratum V1, job flows to the
    /// dispatcher, share round-trips), the window ends on its deadline, the
    /// leave-event + stats mirror fire, and the client returns to the
    /// user's SV2 pool.
    #[cfg(feature = "mock-pool")]
    #[tokio::test]
    async fn v2_donation_window_lifecycle_enter_and_leave() {
        let donation_pool = crate::v1::mock_pool::MockV1Pool::spawn()
            .await
            .expect("spawn donation mock V1 pool");
        let sv2_pool = super::super::test_server::MockPool::spawn(
            super::super::test_server::MockPoolStyle::Ocean,
        )
        .await
        .expect("spawn SV2 mock pool");

        let donation = enabled_donation(&v1_mock_url(donation_pool.0), None);
        let (job_tx, mut job_rx, share_tx, mut status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(sv2_pool.addr, donation);
        let mut client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        force_donation_window_due(&mut client, 3600, 4);
        // Stats handle captured before the task consumes the client.
        let stats = client.stats();

        let task = tokio::spawn(async move { client.run().await });

        // Enter: DonationStateChanged(active=true) with the primary route.
        let (_, url, worker, pool_index) =
            await_donation_event(&mut status_rx, true, "enter").await;
        assert_eq!(url, v1_mock_url(donation_pool.0));
        assert_eq!(worker, "DungeonMaster");
        assert_eq!(pool_index, 0);

        // The donation pool authorizes DungeonMaster and delivers a job to
        // the dispatcher (through the proxy pump).
        let donation_pool_handle = donation_pool.1;
        let authorize_seen = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if donation_pool_handle
                    .requests()
                    .iter()
                    .any(|r| r.contains("mining.authorize") && r.contains("DungeonMaster"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            authorize_seen.is_ok(),
            "donation pool never saw the authorize"
        );

        let job = recv_real_job(&mut job_rx, Duration::from_secs(5), "donation job").await;
        assert_eq!(job.job_id, "dcent-sim-job-1");

        // A share against the donation job round-trips through the window.
        share_tx
            .send(donation_share_for(&job))
            .await
            .expect("share send");
        await_status_matching_timeout(&mut status_rx, 5, |status| {
            matches!(status, StratumStatus::ShareAccepted { .. })
        })
        .await;

        // Leave: the 4s window expires, the leave-event fires, stats clear.
        let (_, url, worker, pool_index) =
            await_donation_event(&mut status_rx, false, "leave").await;
        assert_eq!(url, "");
        assert_eq!(worker, "");
        assert_eq!(pool_index, 0);

        // The client returns to the user's SV2 pool (its single-session
        // mock completes JobDelivered).
        let mut sv2_pool = sv2_pool;
        let outcome = tokio::time::timeout(
            Duration::from_secs(15),
            sv2_pool.await_outcome(Duration::from_secs(14)),
        )
        .await
        .expect("sv2 outcome timeout")
        .expect("sv2 outcome error");
        assert_eq!(
            outcome,
            super::super::test_server::MockPoolOutcome::JobDelivered
        );

        // Donation accounting (honest): the submitted donation share was
        // counted and only Mining time inside the window is credited (a 4s
        // window with a fast mock credits a small, non-zero amount — never
        // more than the window).
        {
            let s = stats.lock().await;
            assert!(
                s.donation_shares >= 1,
                "donation-window share must be counted in stats.donation_shares"
            );
            assert!(
                s.donation_time_s <= 4,
                "donation_time_s ({}) must never exceed the 4s window",
                s.donation_time_s
            );
            // Donation-observability lane: the metrics snapshot must tell the
            // same story as the honest accounting above — one full window
            // cycle recorded with the pinned reason vocabulary, the accepted
            // donation share attributed, and the donated time mirrored from
            // the SAME accumulator (never a second source of truth).
            let m = &s.donation_metrics;
            assert!(m.enabled);
            assert_eq!(m.phase, "user", "window completed — back on the user phase");
            assert_eq!(m.windows, 1, "exactly one window entered");
            assert_eq!(m.user_to_donation_switches, 1);
            assert_eq!(m.donation_to_user_switches, 1);
            assert_eq!(m.transitions_total, 2);
            assert_eq!(m.last_transition_reason.as_deref(), Some("cycle_complete"));
            assert_eq!(m.last_transition_from.as_deref(), Some("donation"));
            assert!(
                m.shares_accepted >= 1,
                "the accepted donation share must be attributed (got {})",
                m.shares_accepted
            );
            assert_eq!(m.donated_time_s, s.donation_time_s);
            assert_eq!(m.telemetry_source, "stratum_v2_client");
        }

        task.abort();
        let _ = task.await;
    }

    /// Primary donation endpoint dead: the window routes to the visible
    /// Braiins fallback under V1 pool rotation, the route change is
    /// mirrored into stats + DonationStateChanged, and no user-pool
    /// PoolFailoverUpdated pollution reaches the daemon.
    #[cfg(feature = "mock-pool")]
    #[tokio::test]
    async fn v2_donation_primary_failure_routes_to_braiins_fallback() {
        let fallback_pool = crate::v1::mock_pool::MockV1Pool::spawn()
            .await
            .expect("spawn fallback mock V1 pool");
        let dead_primary = closed_v1_pool_url().await;

        let donation = enabled_donation(&dead_primary, Some(&v1_mock_url(fallback_pool.0)));
        let (job_tx, _job_rx, _share_tx, mut status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config("127.0.0.1:1".parse().unwrap(), donation);
        let mut client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        force_donation_window_due(&mut client, 3600, 30);

        // Track stats through the shared handle.
        let stats = client.stats();
        let stats_for_assertions = client.stats();
        let stats_watcher = tokio::spawn(async move {
            let deadline = std::time::SystemTime::now() + std::time::Duration::from_secs(10);
            loop {
                let s = stats.lock().await;
                if s.donation_pool_index == 1 {
                    return (
                        s.donation_active_url.clone(),
                        s.donation_active_worker.clone(),
                    );
                }
                drop(s);
                assert!(
                    std::time::SystemTime::now() < deadline,
                    "fallback route never mirrored"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let task = tokio::spawn(async move { client.run().await });

        // Enter on the primary (dead) route, then the route-change event
        // for the Braiins fallback.
        let (_, _, _, _) = await_donation_event(&mut status_rx, true, "enter").await;
        let (_, url, worker, pool_index) =
            await_donation_event(&mut status_rx, true, "fallback-route").await;
        // The enter event may itself be the fallback one (rotation can beat
        // the enter event ordering); accept either ordering but require the
        // fallback route to surface.
        assert!(
            url == v1_mock_url(fallback_pool.0) || pool_index == 1,
            "expected the Braiins fallback route, got url={url} index={pool_index}"
        );
        let _ = worker;

        // The ONLY pool that could receive this authorize is the Braiins
        // fallback — and it authorizes as D-Central's DungeonMaster worker.
        let fallback_handle = fallback_pool.1;
        let authorize_seen = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if fallback_handle
                    .requests()
                    .iter()
                    .any(|r| r.contains("mining.authorize") && r.contains("DungeonMaster"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(
            authorize_seen.is_ok(),
            "fallback pool never saw the authorize"
        );

        let (mirrored_url, mirrored_worker) = stats_watcher.await.expect("stats watcher panicked");
        assert_eq!(mirrored_url, v1_mock_url(fallback_pool.0));
        assert_eq!(
            mirrored_worker,
            dcentrald_common::wallet_mask::mask_wallet("DungeonMaster")
        );

        // Donation-observability lane: the fallback rotation must be
        // recorded as an actual transition with a reason — never inferred
        // from config. (The inner client's PoolFailoverUpdated supplies the
        // failure reason; the counter only moves on the real rotation.)
        {
            let s = stats_for_assertions.lock().await;
            let m = &s.donation_metrics;
            assert!(
                m.fallback_switches >= 1,
                "fallback rotation must be counted (got {})",
                m.fallback_switches
            );
            assert!(m.on_fallback, "the window is carried by the fallback route");
            assert!(
                m.last_fallback_reason.is_some(),
                "the fallback reason must be recorded"
            );
            assert!(
                m.windows >= 1 || m.phase == "donation",
                "the window entry must be recorded before/with the fallback"
            );
        }

        task.abort();
        let _ = task.await;
        // Drain any tail statuses: no user-pool failover pollution.
        let mut failover_pollution = false;
        while let Ok(status) = status_rx.try_recv() {
            if matches!(status, StratumStatus::PoolFailoverUpdated(_)) {
                failover_pollution = true;
            }
        }
        assert!(
            !failover_pollution,
            "donation-window pool rotation leaked into user-pool failover state"
        );
    }

    /// Donation disabled (default posture): the SV2 client never opens a
    /// connection to any donation endpoint.
    #[cfg(feature = "mock-pool")]
    #[tokio::test]
    async fn v2_donation_disabled_never_connects_to_donation_routes() {
        let donation_pool = crate::v1::mock_pool::MockV1Pool::spawn()
            .await
            .expect("spawn donation mock V1 pool");
        let fallback_pool = crate::v1::mock_pool::MockV1Pool::spawn()
            .await
            .expect("spawn fallback mock V1 pool");
        let sv2_pool = super::super::test_server::MockPool::spawn(
            super::super::test_server::MockPoolStyle::Ocean,
        )
        .await
        .expect("spawn SV2 mock pool");

        let mut donation = enabled_donation(
            &v1_mock_url(donation_pool.0),
            Some(&v1_mock_url(fallback_pool.0)),
        );
        donation.enabled = false;
        donation.percent = 0.0;

        let (job_tx, mut job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let config = v2_test_config(sv2_pool.addr, donation);
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);

        let task = tokio::spawn(async move { client.run().await });

        // The user's SV2 pool reaches mining normally.
        let job = tokio::time::timeout(Duration::from_secs(10), job_rx.recv())
            .await
            .expect("sv2 job timeout")
            .expect("sv2 job channel closed");
        assert!(!job.job_id.is_empty());

        task.abort();
        let _ = task.await;

        assert!(
            donation_pool.1.requests().is_empty(),
            "disabled donation must never connect to the primary donation route"
        );
        assert!(
            fallback_pool.1.requests().is_empty(),
            "disabled donation must never connect to the fallback donation route"
        );
    }

    /// Both donation endpoints dead: the window aborts early and the
    /// client returns to the user's SV2 pool (V1's
    /// resume_user_pool_after_donation_failure parity); a dead window never
    /// credits donation time.
    #[cfg(feature = "mock-pool")]
    #[tokio::test]
    async fn v2_donation_double_failure_returns_to_user_sv2_pool() {
        let dead_primary = closed_v1_pool_url().await;
        let dead_fallback = closed_v1_pool_url().await;

        let sv2_pool = super::super::test_server::MockPool::spawn(
            super::super::test_server::MockPoolStyle::Ocean,
        )
        .await
        .expect("spawn SV2 mock pool");

        let donation = enabled_donation(&dead_primary, Some(&dead_fallback));
        let (job_tx, mut job_rx, _share_tx, mut status_rx, status_tx, share_rx) =
            v2_test_channels();
        let config = v2_test_config(sv2_pool.addr, donation);
        let mut client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        force_donation_window_due(&mut client, 3600, 30);
        let stats = client.stats();

        let task = tokio::spawn(async move { client.run().await });

        let (_, _, _, _) = await_donation_event(&mut status_rx, true, "enter").await;
        // Early abort: the leave event arrives well before the 30s window.
        let started = std::time::SystemTime::now();
        let (_, _, _, _) = await_donation_event(&mut status_rx, false, "early-leave").await;
        let elapsed = started
            .elapsed()
            .expect("clock")
            .min(std::time::Duration::from_secs(999));
        assert!(
            elapsed < std::time::Duration::from_secs(25),
            "double-endpoint failure must abort the window early (took {elapsed:?})"
        );

        // The user's SV2 pool is reconnected and delivers work.
        let job = recv_real_job(&mut job_rx, Duration::from_secs(15), "sv2 job after window").await;
        assert!(!job.job_id.is_empty());

        // Donation-observability lane: the early abort must be recorded as
        // an actual transition with the pinned reason, and a dead window
        // never credits donated time.
        {
            let s = stats.lock().await;
            let m = &s.donation_metrics;
            assert_eq!(m.phase, "user", "aborted window returns to the user phase");
            assert!(
                m.last_transition_reason.as_deref() == Some("all_donation_endpoints_failed"),
                "early abort must carry its reason (got {:?})",
                m.last_transition_reason
            );
            assert_eq!(m.donated_time_s, 0, "dead endpoints never credit time");
            assert_eq!(m.shares_submitted, 0);
        }

        task.abort();
        let _ = task.await;
    }

    /// Donation-observability lane: the V2 client seeds the same metrics
    /// descriptor shape the V1 constructor seeds (config echo + ACTUAL
    /// initial phase + provenance tag), so the readout is never
    /// config-guessed on either protocol.
    #[tokio::test]
    async fn v2_donation_metrics_seed_reflects_config_and_initial_phase() {
        let (job_tx, _job_rx, _share_tx, _status_rx, status_tx, share_rx) = v2_test_channels();
        let donation = enabled_donation("stratum+tcp://pool.d-central.tech:3333", None);
        let config = v2_test_config("127.0.0.1:1".parse().unwrap(), donation);
        let client = StratumV2Client::new(config, 500.0, job_tx, share_rx, status_tx);
        let stats_handle = client.stats();
        let s = stats_handle.lock().await;
        let m = &s.donation_metrics;
        assert!(m.enabled);
        assert_eq!(m.phase, "user");
        assert_eq!(m.telemetry_source, "stratum_v2_client");
        assert_eq!(m.windows, 0);
        assert_eq!(m.transitions_total, 0);
        assert_eq!(m.last_transition_reason, None);
    }
    fn submitted_accounting(count: u32) -> SubmitAccounting {
        let mut ledger = SubmitAccounting::default();
        for sequence in 1..=count {
            ledger.commit_sent(7, sequence, sequence).unwrap();
        }
        ledger
    }

    #[test]
    fn submit_accounting_whole_epoch_ack_needs_no_prefix_tree_write() {
        for (sent, legacy) in [(1, false), (1, true), (16, false)] {
            let mut ledger = submitted_accounting(sent);
            let untouched = ledger.prefix.clone();
            let channel = ledger.channel_id.unwrap();
            assert_eq!(ledger.sent_job_id(sent), Some(sent));
            if sent > 1 {
                assert!(ledger.accept(channel, sent - 1, sent, false).is_err());
            }
            assert!(ledger.accept(channel + 1, sent, sent, legacy).is_err());
            assert_eq!(ledger.accept(channel, sent, sent, legacy), Ok(sent));
            assert_eq!(ledger.retired_through, sent);
            assert_eq!(ledger.unresolved(), 0);
            assert!(ledger.sent_job_id(sent).is_none());
            assert!(ledger.accept(channel, sent, 1, false).is_err());
            assert!(
                ledger.prefix == untouched,
                "whole-epoch success wrote prefix tree descendants"
            );
        }

        let mut ledger = submitted_accounting(1);
        let untouched = ledger.prefix.clone();
        let channel = ledger.channel_id.unwrap();
        assert_eq!(ledger.reject(channel, 1), Ok(()));
        assert_eq!(ledger.retired_through, 1);
        assert_eq!(ledger.unresolved(), 0);
        assert!(ledger.reject(channel, 1).is_err());
        assert!(
            ledger.prefix == untouched,
            "sole-share error wrote prefix tree descendants"
        );
    }

    #[test]
    fn submit_accounting_retains_ambiguous_members_and_out_of_order_endpoints() {
        let mut ledger = submitted_accounting(6);
        assert_eq!(ledger.accept(7, 4, 2, false), Ok(2));
        assert_eq!(
            ledger.endpoints.iter().copied().collect::<Vec<_>>(),
            vec![4]
        );
        assert_eq!(ledger.accepted - ledger.endpoints.len() as u32, 1);
        assert_eq!(ledger.retired_through, 0);
        assert_eq!(ledger.reject(7, 2), Ok(()));
        assert_eq!(ledger.accept(7, 1, 1, false), Ok(1));
        assert_eq!(ledger.accept(7, 5, 0, true), Ok(1));
        assert_eq!(ledger.unresolved(), 1);
        let tree = ledger.prefix.clone();
        assert!(ledger.accept(7, 3, 1, false).is_err()); // old infeasible positive
        assert!(ledger.prefix == tree);
        assert_eq!(ledger.unresolved(), 1);
        assert_eq!(ledger.accept(7, 6, 1, false), Ok(1));
        assert_eq!(ledger.retired_through, 6);
        assert_eq!(ledger.sent, 0);
        assert!(ledger.endpoints.is_empty() && ledger.rejected.is_empty());
        assert!(ledger.reject(7, 3).is_err());
        assert!(ledger.accept(7, 4, 2, false).is_err());
        ledger.commit_sent(7, 7, 101).unwrap();
        assert_eq!(ledger.accept(7, 7, 1, false), Ok(1));
    }

    #[test]
    fn submit_accounting_ignores_unsent_duplicate_conflicting_and_excess_credit() {
        let mut ledger = submitted_accounting(4);
        assert!(ledger.accept(8, 1, 1, false).is_err());
        assert!(ledger.reject(8, 1).is_err());
        assert!(ledger.accept(7, 5, 1, false).is_err());
        assert!(ledger.accept(7, 3, u32::MAX, false).is_err());
        assert_eq!(ledger.accept(7, 3, 2, false), Ok(2));
        assert!(ledger.accept(7, 3, 1, false).is_err());
        assert!(ledger.reject(7, 3).is_err());
        assert_eq!(ledger.reject(7, 1), Ok(()));
        assert!(ledger.reject(7, 1).is_err());
        assert_eq!(ledger.unresolved(), 1);
        assert_eq!(ledger.accepted, 2);
        assert_eq!(ledger.rejected.len(), 1);
        // Do not falsely mark seq2 accepted merely because endpoint3 was seen.
        assert!(!ledger.endpoints.contains(&2));
        assert!(ledger.reject(7, 2).is_err()); // only remaining member of batch3
        assert_eq!(ledger.reject(7, 4), Ok(()));
        assert_eq!(ledger.retired_through, 4);
    }

    #[test]
    fn submit_accounting_zero_does_not_consume_endpoint_and_legacy_requires_send() {
        let mut ledger = SubmitAccounting::default();
        assert_eq!(ledger.accept(7, 1, 0, false), Ok(0));
        assert!(ledger.accept(7, 1, 0, true).is_err());
        ledger.commit_sent(7, 1, 0).unwrap();
        assert_eq!(ledger.accept(7, 1, 0, false), Ok(0));
        assert_eq!(ledger.unresolved(), 1);
        assert_eq!(ledger.accept(7, 1, 0, true), Ok(1));
        assert!(ledger.accept(7, 1, 0, true).is_err());
    }

    #[test]
    fn submit_accounting_only_successful_send_commit_creates_capacity() {
        let mut ledger = SubmitAccounting::default();
        ledger.preview(1).unwrap(); // encoding/write preview alone is not a send
        assert_eq!(ledger.sent_job_id(1), None);
        assert!(ledger.accept(7, 1, 1, false).is_err());
        assert_eq!(ledger.last_sent, 0);
        ledger.commit_sent(7, 1, 101).unwrap();
        assert!(ledger.commit_sent(7, 3, 999).is_err());
        assert!(ledger.commit_sent(8, 2, 999).is_err());
        assert_eq!(ledger.sent, 1);
        assert_eq!(ledger.sent_job_id(1), Some(101));
        assert_eq!(ledger.sent_job_id(2), None);
        ledger.commit_sent(7, 2, 0).unwrap(); // job ID zero is valid
        assert_eq!(ledger.sent_job_id(2), Some(0));
        assert_eq!(ledger.accept(7, 2, 2, false), Ok(2));
        assert_eq!(ledger.sent_job_id(1), None);
        assert_eq!(ledger.sent_job_id(2), None);
        ledger.commit_sent(7, 3, 202).unwrap();
        assert_eq!(ledger.sent_job_id(3), Some(202));
        // Reconnect constructs an independent ledger even if channel/seq recycle.
        let mut reconnected = SubmitAccounting::default();
        assert!(reconnected.accept(7, 1, 1, false).is_err());
        reconnected.commit_sent(7, 1, 303).unwrap();
        assert_eq!(reconnected.sent_job_id(1), Some(303));
        assert_eq!(reconnected.accept(7, 1, 1, false), Ok(1));
    }

    #[test]
    fn submit_accounting_capacity_is_actual_sent_count_and_retires_on_equality() {
        let mut ledger = submitted_accounting(SV2_ACCOUNTING_EPOCH_CAPACITY);
        assert!(ledger
            .preview(SV2_ACCOUNTING_EPOCH_CAPACITY + 1)
            .unwrap_err()
            .contains("unresolved=65536"));
        assert!(ledger
            .accept(
                7,
                SV2_ACCOUNTING_EPOCH_CAPACITY,
                SV2_ACCOUNTING_EPOCH_CAPACITY + 1,
                false
            )
            .is_err());
        assert_eq!(
            ledger.accept(
                7,
                SV2_ACCOUNTING_EPOCH_CAPACITY,
                SV2_ACCOUNTING_EPOCH_CAPACITY,
                false
            ),
            Ok(SV2_ACCOUNTING_EPOCH_CAPACITY)
        );
        assert_eq!(ledger.sent, 0);
        ledger
            .commit_sent(7, SV2_ACCOUNTING_EPOCH_CAPACITY + 1, 101)
            .unwrap();
        assert_eq!(ledger.unresolved(), 1);
        ledger.last_sent = u32::MAX;
        assert!(ledger.preview(0).is_err());
    }

    #[test]
    fn submit_prefix_refuses_early_oversize_batch_without_mutation() {
        let mut ledger = submitted_accounting(6);
        let tree = ledger.prefix.clone();
        assert!(ledger.accept(7, 1, 6, false).is_err());
        assert_eq!(ledger.unresolved(), 6);
        assert_eq!(ledger.accepted, 0);
        assert!(ledger.endpoints.is_empty() && ledger.rejected.is_empty());
        assert!(ledger.prefix == tree);
        assert_eq!(ledger.accept(7, 6, 6, false), Ok(6));
        assert_eq!(ledger.retired_through, 6);
    }

    #[test]
    fn submit_prefix_rechecks_delayed_errors_and_new_exact_endpoints() {
        let mut ledger = submitted_accounting(6);
        assert_eq!(ledger.accept(7, 2, 2, false), Ok(2));
        let tree = ledger.prefix.clone();
        // Batch2's anonymous member can only be seq1. Global A+R<=S alone
        // would admit these contradictory later observations.
        assert!(ledger.reject(7, 1).is_err());
        assert!(ledger.accept(7, 1, 1, false).is_err());
        assert!(ledger.prefix == tree);
        assert_eq!(ledger.accepted, 2);
        assert!(ledger.rejected.is_empty());
        assert_eq!(
            ledger.endpoints.iter().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(ledger.reject(7, 6), Ok(()));
        assert_eq!(ledger.accept(7, 5, 3, false), Ok(3));
        assert_eq!(ledger.retired_through, 6);
    }

    #[test]
    fn submit_prefix_preserves_appended_send_debits_and_lazy_epoch_reset() {
        let mut ledger = submitted_accounting(3);
        assert_eq!(ledger.accept(7, 2, 2, false), Ok(2));
        ledger.commit_sent(7, 4, 101).unwrap();
        assert!(ledger.reject(7, 1).is_err());
        assert_eq!(ledger.accept(7, 4, 2, false), Ok(2));
        assert_eq!(ledger.retired_through, 4);
        ledger.commit_sent(7, 5, 101).unwrap();
        ledger.commit_sent(7, 6, 101).unwrap();
        let tree = ledger.prefix.clone();
        assert!(ledger.accept(7, 5, 2, false).is_err());
        assert!(ledger.prefix == tree);
        assert_eq!(ledger.accept(7, 6, 2, false), Ok(2));
        // Repeated single-share epochs reset only the root. Old descendants
        // must never leak a prior epoch's debt into a later partial update.
        for sequence in 7..=70 {
            ledger.commit_sent(7, sequence, sequence).unwrap();
            assert_eq!(ledger.accept(7, sequence, 1, false), Ok(1));
        }
        assert_eq!(ledger.retired_through, 70);
        ledger.commit_sent(7, 71, 101).unwrap();
        ledger.commit_sent(7, 72, 101).unwrap();
        assert_eq!(ledger.reject(7, 71), Ok(()));
        assert_eq!(ledger.accept(7, 72, 1, false), Ok(1));
        assert_eq!(ledger.retired_through, 72);
    }

    #[test]
    fn submit_prefix_checks_offsets_caps_and_u32_epoch_boundary() {
        let mut prefix = PrefixFeasibility::default();
        let before = prefix.clone();
        for (sequence, retired, sent, count) in [
            (0, 0, 1, 1),
            (1, 2, 1, 1),
            (2, 0, 1, 1),
            (1, 0, SV2_ACCOUNTING_EPOCH_CAPACITY + 1, 1),
            (1, 0, 1, 0),
            (1, 0, 1, u32::MAX),
        ] {
            assert!(prefix.reserve(sequence, retired, sent, count).is_err());
            assert!(prefix == before);
        }
        let mut ledger = SubmitAccounting::default();
        ledger.retired_through = u32::MAX - 2;
        ledger.last_sent = ledger.retired_through;
        ledger.commit_sent(7, u32::MAX - 1, 101).unwrap();
        ledger.commit_sent(7, u32::MAX, 101).unwrap();
        assert!(ledger.accept(7, u32::MAX - 1, 2, false).is_err());
        assert_eq!(ledger.accept(7, u32::MAX, 2, false), Ok(2));
        assert_eq!(ledger.retired_through, u32::MAX);
        assert!(ledger.preview(0).is_err());
    }
}
