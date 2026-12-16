//! Stratum V1 client: async Tokio task managing pool connection lifecycle.
//!
//! The client runs as a long-lived async task. It:
//! 1. Connects to the primary pool (with failover)
//! 2. Performs the handshake (configure, subscribe, authorize)
//! 3. Receives jobs via mining.notify and sends them to the job dispatcher
//! 4. Receives shares from the share validator and submits them to the pool
//! 5. Handles donation time-switching (transparent, voluntary, opt-in —
//!    disabled by default; DCENT_OS ships 0%)
//! 6. Reconnects with exponential backoff on disconnect
//!
//! Communication with the rest of dcentrald is via typed mpsc channels.
//!
//! # Hash-on-disconnect (three behaviors; this client implements #1)
//!
//! This is **not** a LuxOS `hash_on_disconnect` clone. See
//! [`crate::types::HashOnDisconnectPolicy`]:
//!
//! 1. **disconnect-while-hashing** ([`KeepLastJob`](crate::types::HashOnDisconnectPolicy::KeepLastJob))
//!    — **this V1 path.** Same-pool reconnect keeps the last job. The legacy
//!    `hash_on_disconnect` bool is a log note, **not** a safety stop.
//! 2. **stop-on-disconnect** ([`StopOnDisconnect`](crate::types::HashOnDisconnectPolicy::StopOnDisconnect))
//!    — LuxOS-style work-cut / ePIC idle. **Not what our V1 flag does.**
//! 3. **(future) pool-requested** ([`PoolRequested`](crate::types::HashOnDisconnectPolicy::PoolRequested))
//!    — not implemented; refused fail-closed.

use super::policy::{validate_coinbase, ActiveCapacity, DifficultyHints};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex};
use tracing::{debug, error, info, warn};

use super::connection::{
    parse_pool_endpoint, Backoff, ConnectionError, PoolEndpoint, StratumConnection,
};
use super::difficulty::{difficulty_to_target_for_basis, DifficultyTargetBasis};
use super::messages::*;
use crate::pool_failover::{FailoverAction, PoolFailoverFsm};
use crate::quota_scheduler::{
    QuotaAccounting, QuotaDecision, QuotaDecisionKind, QuotaScheduler,
};
use crate::types::*;
use crate::version_mask::{format_version_mask, parse_and_clamp_version_mask, parse_version_mask};
use crate::work_domain::{V1WorkControl, V1WorkDomain, WorkGeneration};
use dcentrald_api_types::luxos_pool_failover::{LuxosFailoverTrigger, LuxosPoolFailoverConfig};

/// Pool-failover robustness — increment 1: stable-primary-return
/// anti-flap decision (pure → deterministically unit-tested).
///
/// Returns `true` only when ALL hold: we are NOT on the primary
/// (`current_pool_index != 0`); the feature is enabled (`window` > 0);
/// the primary previously failed (so we know when its cool-down
/// started); and that cool-down has fully elapsed. Every primary
/// re-attempt re-arms the cool-down on the next primary failure, so the
/// primary can never oscillate faster than `window` (configured far
/// longer than any reconnect backoff). Conservative by construction.
fn should_prefer_primary_return(
    current_pool_index: usize,
    last_primary_failure_at: Option<Instant>,
    window: Duration,
    now: Instant,
) -> bool {
    if current_pool_index == 0 || window.is_zero() {
        return false;
    }
    match last_primary_failure_at {
        Some(failed_at) => now.saturating_duration_since(failed_at) >= window,
        None => false,
    }
}

/// Pool-failover robustness — increment 2: no-`mining.notify` failover
/// decision (pure → deterministically unit-tested).
///
/// `true` only when the feature is enabled (`timeout` > 0) AND no new
/// job has arrived for at least `timeout`. `last_notify_at` is reset to
/// "now" at handshake completion and on every `mining.notify`, so a
/// quiet-but-healthy pool that still pushes periodic jobs never trips
/// it; the conservative default (≫ stall ≫ normal cadence) prevents
/// false failover. The session-fail it drives reuses the existing
/// consecutive-failure/backoff machinery (no parallel path).
/// G36 observe-only shadow decision (pure; host-tested). Re-syncs the FSM's
/// active pool to `active` ONLY when it changed (preserving the per-pool error
/// accumulation within a pool session), then observes `trigger` and returns the
/// `FailoverAction` the FSM WOULD take. The caller logs the result without
/// acting — the existing failover logic still drives real pool selection.
/// Pure over the `PoolFailoverFsm` so it is unit-testable without constructing a
/// `StratumV1Client`.
fn shadow_failover_observe(
    fsm: &mut PoolFailoverFsm,
    active: usize,
    trigger: LuxosFailoverTrigger,
) -> FailoverAction {
    if fsm.active_pool() != Some(active) {
        fsm.set_active(active);
    }
    fsm.observe(active, trigger)
}

fn no_notify_failover_due(last_notify_at: Instant, timeout: Duration, now: Instant) -> bool {
    !timeout.is_zero() && now.saturating_duration_since(last_notify_at) >= timeout
}

/// Upper bound on the in-session failover watchdog poll cadence. The historical
/// hardcoded value; kept as the default so a shipped config (no-notify 300s,
/// proactive-return disabled, reject-rate off) polls at exactly this cadence and
/// is byte-identical to the pre-fix daemon.
const FAILOVER_WATCHDOG_MAX_INTERVAL: Duration = Duration::from_secs(15);
/// Lower bound so an aggressive/test config can't spin the watchdog into a busy
/// loop.
const FAILOVER_WATCHDOG_MIN_INTERVAL: Duration = Duration::from_millis(200);
/// Poll cadence cap while reject-rate failover is armed — reject-rate is
/// sample-based (no time window of its own), so this keeps detection prompt once
/// the min-sample floor is crossed instead of waiting up to a full 15s tick.
const FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL: Duration = Duration::from_secs(1);

/// Pool-failover robustness — responsive in-session watchdog cadence
/// (pure → deterministically unit-tested).
///
/// The no-notify / reject-rate / proactive-primary-return checks all ride one
/// periodic tick inside `run_session`. That tick used to be a fixed 15s, which
/// meant a small configured window (e.g. an aggressive operator setting, or a
/// deterministic test) could not fail over "within seconds" — the first check
/// only landed 15s into the session, so the effective granularity of every
/// time-based failover feature was 15s regardless of config.
///
/// This derives a cadence bounded to
/// [`FAILOVER_WATCHDOG_MIN_INTERVAL`, `FAILOVER_WATCHDOG_MAX_INTERVAL`]: for each
/// enabled TIME window (no-notify, proactive-primary-return) it targets ~4
/// checks across the window (`window / 4`), and while reject-rate is armed it
/// caps at [`FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL`]. `0` for a window means
/// "disabled — don't tighten the cadence for it".
///
/// The shipped defaults (`no_notify_failover_secs = 90` — FIX-H / H-03
/// 2026-11-03, changed from 300 for dead-pool failover in the cgminer
/// 45-90 s class, with pool-socket TCP keepalive now armed alongside;
/// proactive-return disabled → `0`, `reject_rate_failover_pct = 0`) yield
/// exactly `FAILOVER_WATCHDOG_MAX_INTERVAL`, so default cadence is
/// unchanged. Only opt-in aggressive configs (a small no-notify window, an
/// armed proactive return, or an enabled reject-rate) poll faster —
/// strictly the intended direction of those opt-in features.
fn failover_watchdog_interval(
    no_notify_secs: u64,
    proactive_primary_return_secs: u64,
    reject_rate_enabled: bool,
) -> Duration {
    let mut interval = FAILOVER_WATCHDOG_MAX_INTERVAL;
    for window in [no_notify_secs, proactive_primary_return_secs] {
        if window > 0 {
            interval = interval.min(Duration::from_secs(window) / 4);
        }
    }
    if reject_rate_enabled {
        interval = interval.min(FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL);
    }
    interval.clamp(
        FAILOVER_WATCHDOG_MIN_INTERVAL,
        FAILOVER_WATCHDOG_MAX_INTERVAL,
    )
}

/// SW-03: Bitcoin consensus ntime drift window, in seconds. A block header's
/// timestamp must be within roughly ±2 hours of the network-adjusted time, so a
/// share whose ntime drifts further than this from the pool's job ntime cannot
/// possibly be accepted — submitting it only burns a pool reject slot (and, on
/// reject-rate-failover-enabled setups, risks a false failover). 7200 s = 2 h.
const NTIME_VALIDITY_WINDOW_SECS: u32 = 7200;

/// SW-03: validate a share's ntime is within `window_secs` of the job's ntime
/// (pure → host-tested). `share_ntime_hex` is the 8-hex-char big-endian u32
/// timestamp the ASIC mined with; `job_ntime` is the pool-supplied job ntime.
///
/// Returns:
/// - `Ok(true)`  — within the window, safe to submit.
/// - `Ok(false)` — parsed but drifted beyond ±`window_secs`; drop pre-submit.
/// - `Err(())`   — unparseable ntime hex; the caller treats this as "cannot
///   prove out-of-window" and submits anyway (fail-open: never silently drop a
///   share over a parse quirk — the original behavior was to always submit).
///
/// Ntime rolling is legitimate (BIP for ntime rolling lets the miner advance
/// the timestamp), so we permit forward drift up to the window; the window is
/// symmetric to also catch a stale share that lingered in a queue across a long
/// stall. Saturating arithmetic keeps the comparison panic-free at the u32 ends.
fn ntime_within_window(
    share_ntime_hex: &str,
    job_ntime: u32,
    window_secs: u32,
) -> Result<bool, ()> {
    let share_ntime =
        u32::from_str_radix(share_ntime_hex.trim().trim_start_matches("0x"), 16).map_err(|_| ())?;
    let drift = share_ntime.abs_diff(job_ntime);
    Ok(drift <= window_secs)
}

/// SW-09: build the `PoolEndpoint` for a pool-directed `client.reconnect`,
/// PRESERVING the originating session's TLS flag (pure → host-tested).
///
/// The prior implementation hardcoded `tls: false` here, silently downgrading
/// a TLS pool to plaintext on every reconnect. A pool that redirects us must
/// keep encryption: if the session we were redirected from was TLS, the
/// redirected connection stays TLS.
fn pool_directed_reconnect_endpoint(host: String, port: u16, tls: bool) -> PoolEndpoint {
    PoolEndpoint { host, port, tls }
}

/// SEC: the effective wait before honoring a pool-directed `client.reconnect`
/// (pure → host-tested). Never shorter than the current backoff step
/// (`backoff_floor`), so a hostile / MITM plaintext pool answering every
/// handshake with `client.reconnect [attacker_host, wait=0]` cannot trigger an
/// unthrottled reconnect storm to an attacker-chosen host (a remotely-triggerable
/// mining outage). A legitimate pool's longer requested wait is still honored.
fn reconnect_wait_floor(pool_wait_secs: u32, backoff_floor: Duration) -> Duration {
    Duration::from_secs(pool_wait_secs as u64).max(backoff_floor)
}

/// Pool-failover robustness — increment 3: reject-rate failover
/// decision (pure → deterministically unit-tested). OPT-IN: `false`
/// when `threshold_pct == 0` (disabled — the default, because no
/// universally-safe threshold exists and a wrong one flaps on normal
/// vardiff). Also `false` until ≥ `min_samples` post-handshake shares
/// (no acting on transient warm-up/vardiff blips). Then `true` iff the
/// session reject-rate ≥ `threshold_pct`. Zero-total safe.
///
/// SW-07 (2026-06-02) recommended conservative opt-in values for operators
/// who DO want reject-rate failover: `reject_rate_failover_pct = 20`,
/// `reject_rate_failover_min_samples = 50`. 20% over ≥50 settled shares is a
/// clearly-pathological session (a healthy pool sits near 0-1% reject) while
/// the 50-sample floor avoids reacting to a vardiff step or warm-up blip.
/// **These remain OPT-IN, not the compiled default** — per the live-hardware
/// default principle the shipped default stays `pct = 0` (disabled), because
/// auto-failover on reject rate is an active behavior change and the right
/// threshold is deployment-specific. The `reject_rate_recommended_*` tests
/// below pin that these recommended values behave conservatively.
fn reject_rate_failover_due(
    session_accepted: u64,
    session_rejected: u64,
    min_samples: u64,
    threshold_pct: u8,
) -> bool {
    if threshold_pct == 0 {
        return false;
    }
    let total = session_accepted.saturating_add(session_rejected);
    if total == 0 || total < min_samples.max(1) {
        return false;
    }
    session_rejected.saturating_mul(100) / total >= threshold_pct as u64
}

#[cfg(test)]
mod reject_rate_failover_tests {
    use super::reject_rate_failover_due;

    #[test]
    fn disabled_when_pct_zero() {
        assert!(!reject_rate_failover_due(0, 1000, 1, 0));
    }

    #[test]
    fn false_below_min_samples() {
        // 90% reject but only 10 samples, min 100 → no action
        assert!(!reject_rate_failover_due(1, 9, 100, 50));
    }

    #[test]
    fn false_when_zero_total() {
        assert!(!reject_rate_failover_due(0, 0, 100, 50));
    }

    #[test]
    fn false_below_threshold_with_samples() {
        // 20% reject over 200 samples, threshold 50 → no action
        assert!(!reject_rate_failover_due(160, 40, 100, 50));
    }

    #[test]
    fn true_at_threshold_with_enough_samples() {
        // exactly 50% over 200, threshold 50 → fail over
        assert!(reject_rate_failover_due(100, 100, 100, 50));
        // 80% over 500, threshold 50 → fail over
        assert!(reject_rate_failover_due(100, 400, 100, 50));
    }

    // SW-07: the recommended conservative OPT-IN values (pct=20, min_samples=50)
    // behave conservatively — they never act on a healthy/low-sample session and
    // only trip on a genuinely pathological reject rate. (The compiled DEFAULT
    // stays pct=0/disabled per the live-hardware default principle; these tests
    // pin the recommended-opt-in behavior an operator would configure.)
    const SW07_PCT: u8 = 20;
    const SW07_MIN_SAMPLES: u64 = 50;

    #[test]
    fn sw07_recommended_no_action_on_healthy_session() {
        // 1% reject over 1000 settled shares — healthy pool, no failover.
        assert!(!reject_rate_failover_due(
            990,
            10,
            SW07_MIN_SAMPLES,
            SW07_PCT
        ));
    }

    #[test]
    fn sw07_recommended_no_action_below_min_samples() {
        // 100% reject but only 49 samples (< 50 floor) → hold, avoid reacting to
        // a vardiff step / warm-up blip.
        assert!(!reject_rate_failover_due(0, 49, SW07_MIN_SAMPLES, SW07_PCT));
    }

    #[test]
    fn sw07_recommended_trips_on_pathological_session() {
        // Exactly at the 50-sample floor with 20% reject → trips.
        assert!(reject_rate_failover_due(40, 10, SW07_MIN_SAMPLES, SW07_PCT));
        // 50% reject over 100 → clearly pathological → trips.
        assert!(reject_rate_failover_due(50, 50, SW07_MIN_SAMPLES, SW07_PCT));
    }

    #[test]
    fn sw07_recommended_just_below_threshold_holds() {
        // 19% reject over 100 (19 < 20) → just under threshold, hold.
        assert!(!reject_rate_failover_due(
            81,
            19,
            SW07_MIN_SAMPLES,
            SW07_PCT
        ));
    }
}

#[cfg(test)]
mod ntime_window_tests {
    // SW-03: pure ntime validity-window decision.
    use super::{ntime_within_window, NTIME_VALIDITY_WINDOW_SECS};

    #[test]
    fn exact_match_is_within() {
        // 0x5f5e1000 == 1600000000; same as job → within.
        assert_eq!(
            ntime_within_window("5f5e1000", 0x5f5e1000, NTIME_VALIDITY_WINDOW_SECS),
            Ok(true)
        );
    }

    #[test]
    fn forward_ntime_roll_within_window_ok() {
        // +1800s forward (legitimate ntime rolling) → within the 7200s window.
        let job = 1_600_000_000u32;
        let share = job + 1800;
        assert_eq!(
            ntime_within_window(&format!("{share:08x}"), job, NTIME_VALIDITY_WINDOW_SECS),
            Ok(true)
        );
    }

    #[test]
    fn drift_beyond_window_rejected() {
        // +7201s → just past the 2h window → drop pre-submit.
        let job = 1_600_000_000u32;
        let share = job + NTIME_VALIDITY_WINDOW_SECS + 1;
        assert_eq!(
            ntime_within_window(&format!("{share:08x}"), job, NTIME_VALIDITY_WINDOW_SECS),
            Ok(false)
        );
    }

    #[test]
    fn backward_drift_beyond_window_rejected() {
        // A stale share lingering across a long stall, -7201s behind → drop.
        let job = 1_600_000_000u32;
        let share = job - (NTIME_VALIDITY_WINDOW_SECS + 1);
        assert_eq!(
            ntime_within_window(&format!("{share:08x}"), job, NTIME_VALIDITY_WINDOW_SECS),
            Ok(false)
        );
    }

    #[test]
    fn boundary_is_inclusive() {
        let job = 1_600_000_000u32;
        let share = job + NTIME_VALIDITY_WINDOW_SECS; // exactly at the edge → within
        assert_eq!(
            ntime_within_window(&format!("{share:08x}"), job, NTIME_VALIDITY_WINDOW_SECS),
            Ok(true)
        );
    }

    #[test]
    fn unparseable_ntime_is_fail_open() {
        // Garbage hex → Err(()) → caller submits anyway (never silently drop).
        assert_eq!(
            ntime_within_window("zzzz", 1_600_000_000, NTIME_VALIDITY_WINDOW_SECS),
            Err(())
        );
    }

    #[test]
    fn tolerates_0x_prefix_and_whitespace() {
        assert_eq!(
            ntime_within_window("  0x5f5e1000 ", 0x5f5e1000, NTIME_VALIDITY_WINDOW_SECS),
            Ok(true)
        );
    }

    // SW-11 parity: a share whose ntime came from the bounded host roll helper
    // (`JobTemplate::roll_ntime_within_window`) is, by construction, ALWAYS
    // inside the SW-03 pre-submit consensus window. The submitted ntime hex is
    // exactly the value the work was hashed with (the dispatcher uses the same
    // `WorkEntry::ntime` for both the local hash and `ValidShare::ntime`), so
    // this test pins the end-to-end contract: roll → format as submit hex →
    // SW-03 guard accepts, never burns a reject slot.
    #[test]
    fn sw11_rolled_ntime_is_always_within_sw03_window() {
        use crate::types::{JobTemplate, DEFAULT_NTIME_ROLL_WINDOW_SECS};

        let base_ntime = 1_700_000_000u32;
        let job = JobTemplate {
            work_generation: crate::work_domain::WorkGeneration::UNTRACKED,
            v1_work_domain: None,
            job_id: "sw11".to_string(),
            prev_block_hash: [0u8; 32],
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
        };

        // Every roll across the default budget, plus a deliberately over-window
        // request, must land inside the SW-03 consensus window when submitted.
        for roll in [0u32, 1, 30, DEFAULT_NTIME_ROLL_WINDOW_SECS, u32::MAX] {
            let rolled = job.roll_ntime_within_window(roll, DEFAULT_NTIME_ROLL_WINDOW_SECS);
            // The hashed ntime == the submitted ntime hex (parity invariant).
            let submit_hex = format!("{rolled:08x}");
            assert_eq!(
                ntime_within_window(&submit_hex, base_ntime, NTIME_VALIDITY_WINDOW_SECS),
                Ok(true),
                "rolled ntime (roll={roll}) must be accepted by the SW-03 pre-submit guard"
            );
        }
    }
}

#[cfg(test)]
mod nonce_dedup_tests {
    // SW-04: bounded per-job nonce dedup.
    use super::{
        NonceDedup, NonceDedupCapacityExceeded, NONCE_DEDUP_JOBS, NONCE_DEDUP_MAX_KEYS_PER_JOB,
    };
    use crate::types::ValidShare;
    use crate::work_domain::WorkGeneration;

    fn full_share(generation: WorkGeneration, extranonce2: &str, ntime: &str) -> ValidShare {
        ValidShare {
            work_generation: generation,
            pool_target_difficulty: 1.0,
            worker_name: "worker".to_string(),
            job_id: "wire-job".to_string(),
            extranonce2: extranonce2.to_string(),
            ntime: ntime.to_string(),
            nonce: "deadbeef".to_string(),
            version_bits: Some("00002000".to_string()),
            version: 0x2000_2000,
            achieved_difficulty: None,
        }
    }

    #[test]
    fn first_submission_is_not_duplicate() {
        let mut d = NonceDedup::default();
        assert!(!d.is_duplicate_then_record("job-a", "deadbeef", None));
    }

    #[test]
    fn per_job_set_is_capped_to_bound_memory() {
        // S4-3: a pathological pool reusing one job_id for a long low-difficulty
        // window must not grow the per-job nonce set without bound.
        let mut d = NonceDedup::default();
        let generation = WorkGeneration { session: 1, job: 1 };
        for i in 0..NONCE_DEDUP_MAX_KEYS_PER_JOB {
            let mut share = full_share(generation, "00000000", "66112233");
            share.nonce = format!("{i:08x}");
            assert_eq!(d.try_is_duplicate_share_then_record(&share), Ok(false));
        }
        assert_eq!(d.tracked_key_count(), NONCE_DEDUP_MAX_KEYS_PER_JOB);
        let mut overflow = full_share(generation, "00000000", "66112233");
        overflow.nonce = format!("{:08x}", NONCE_DEDUP_MAX_KEYS_PER_JOB);
        assert!(matches!(
            d.try_is_duplicate_share_then_record(&overflow),
            Err(NonceDedupCapacityExceeded { .. })
        ));
        let mut first = full_share(generation, "00000000", "66112233");
        first.nonce = "00000000".to_string();
        assert_eq!(d.try_is_duplicate_share_then_record(&first), Ok(true));
    }

    #[test]
    fn same_job_same_nonce_is_duplicate() {
        let mut d = NonceDedup::default();
        assert!(!d.is_duplicate_then_record("job-a", "deadbeef", None));
        assert!(d.is_duplicate_then_record("job-a", "deadbeef", None));
    }

    #[test]
    fn same_nonce_different_version_bits_not_duplicate() {
        // ASICBoost: one nonce valid at two rolled versions → both submit.
        let mut d = NonceDedup::default();
        assert!(!d.is_duplicate_then_record("job-a", "deadbeef", Some("00002000")));
        assert!(!d.is_duplicate_then_record("job-a", "deadbeef", Some("00004000")));
        // ...but the exact same (nonce, version) repeated IS a duplicate.
        assert!(d.is_duplicate_then_record("job-a", "deadbeef", Some("00002000")));
    }

    #[test]
    fn same_nonce_different_job_not_duplicate() {
        let mut d = NonceDedup::default();
        assert!(!d.is_duplicate_then_record("job-a", "deadbeef", None));
        assert!(!d.is_duplicate_then_record("job-b", "deadbeef", None));
    }

    #[test]
    fn live_generation_capacity_fails_closed_without_eviction() {
        let mut d = NonceDedup::default();
        // Fill capacity with distinct jobs.
        for job in 1..=NONCE_DEDUP_JOBS as u64 {
            let share = full_share(WorkGeneration { session: 1, job }, "00", "66112233");
            assert_eq!(d.try_is_duplicate_share_then_record(&share), Ok(false));
        }
        // A new job evicts job-0.
        let overflow = full_share(
            WorkGeneration {
                session: 1,
                job: NONCE_DEDUP_JOBS as u64 + 1,
            },
            "00",
            "66112233",
        );
        assert!(matches!(
            d.try_is_duplicate_share_then_record(&overflow),
            Err(NonceDedupCapacityExceeded { .. })
        ));
        // job-0's nonce is forgotten → re-submitting it now reads as NEW, not dup.
        let oldest = full_share(WorkGeneration { session: 1, job: 1 }, "00", "66112233");
        assert_eq!(
            d.try_is_duplicate_share_then_record(&oldest),
            Ok(true),
            "capacity must never evict an identity that remains submit-valid"
        );
        // The most-recent job is still tracked.
        d.retain_valid_from(1, 2);
        assert_eq!(
            d.try_is_duplicate_share_then_record(&overflow),
            Ok(false),
            "advancing the clean-job floor may reclaim invalid generations"
        );
    }

    #[test]
    fn reset_clears_all_retained_job_history() {
        // D-01: after a pool switch the dedup must forget every job so a
        // recycled job_id from a different pool starts clean.
        let mut d = NonceDedup::default();
        assert!(!d.is_duplicate_then_record("1", "deadbeef", None));
        assert!(d.is_duplicate_then_record("1", "deadbeef", None)); // dup within session
        d.reset();
        // Same (job_id, nonce) on the NEW pool reads as NEW, not a duplicate.
        assert!(!d.is_duplicate_then_record("1", "deadbeef", None));
    }

    #[test]
    fn recycled_short_job_id_across_pool_switch_is_not_dropped() {
        // D-01 regression: short job IDs (e.g. "1") are recycled across pools.
        // A valid nonce mined for the NEW pool's job "1" must NOT be dropped
        // just because the OLD pool's unrelated job "1" recorded that nonce.
        let mut d = NonceDedup::default();
        // Old pool session: submit nonce for job "1".
        assert!(!d.is_duplicate_then_record("1", "00c0ffee", Some("00002000")));
        // Pool switch (donation flip / failover / user-split) resets dedup.
        d.reset();
        // New pool, same recycled job_id + same nonce + same version bits: this
        // is a genuinely-different share for a genuinely-different job and MUST
        // be submittable, not silently deduped.
        assert!(!d.is_duplicate_then_record("1", "00c0ffee", Some("00002000")));
    }

    #[test]
    fn complete_submit_identity_distinguishes_extranonce2_and_ntime() {
        let mut d = NonceDedup::default();
        let generation = WorkGeneration { session: 7, job: 9 };
        let first = full_share(generation, "00000000", "66112233");
        let different_en2 = full_share(generation, "01000000", "66112233");
        let different_ntime = full_share(generation, "00000000", "66112234");

        assert!(!d.try_is_duplicate_share_then_record(&first).unwrap());
        assert!(
            !d.try_is_duplicate_share_then_record(&different_en2)
                .unwrap(),
            "same nonce/version on a different extranonce2 is distinct work"
        );
        assert!(
            !d.try_is_duplicate_share_then_record(&different_ntime)
                .unwrap(),
            "same nonce/version on a different ntime is distinct work"
        );
        assert!(
            d.try_is_duplicate_share_then_record(&first).unwrap(),
            "only an exact generation-bound wire tuple is a duplicate"
        );
    }

    #[test]
    fn complete_submit_identity_distinguishes_work_generation() {
        let mut d = NonceDedup::default();
        let first = full_share(
            WorkGeneration { session: 7, job: 9 },
            "00000000",
            "66112233",
        );
        let replayed_wire_tuple = full_share(
            WorkGeneration { session: 8, job: 1 },
            "00000000",
            "66112233",
        );

        assert!(!d.try_is_duplicate_share_then_record(&first).unwrap());
        assert!(
            !d.try_is_duplicate_share_then_record(&replayed_wire_tuple)
                .unwrap(),
            "a recycled wire tuple in a fresh subscription is distinct"
        );
        assert!(d
            .try_is_duplicate_share_then_record(&replayed_wire_tuple)
            .unwrap());
    }
}

#[cfg(test)]
mod v1_namespace_registry_tests {
    use super::{v1_namespace_registry_requires_reset, MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION};

    #[test]
    fn known_namespace_is_never_evicted_at_capacity() {
        assert!(!v1_namespace_registry_requires_reset(
            MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION,
            true
        ));
    }

    #[test]
    fn unseen_namespace_at_capacity_forces_session_reset() {
        assert!(!v1_namespace_registry_requires_reset(
            MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION - 1,
            false
        ));
        assert!(v1_namespace_registry_requires_reset(
            MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION,
            false
        ));
    }
}

#[cfg(test)]
mod pool_directed_reconnect_tests {
    // SW-09: TLS flag must survive a pool-directed reconnect.
    use super::{pool_directed_reconnect_endpoint, reconnect_wait_floor};
    use std::time::Duration;

    #[test]
    fn preserves_tls_true() {
        let ep = pool_directed_reconnect_endpoint("alt.pool.example.com".into(), 9999, true);
        assert_eq!(ep.host, "alt.pool.example.com");
        assert_eq!(ep.port, 9999);
        assert!(
            ep.tls,
            "a TLS pool must NOT be downgraded to plaintext on reconnect"
        );
    }

    #[test]
    fn preserves_tls_false() {
        let ep = pool_directed_reconnect_endpoint("plain.example.com".into(), 3333, false);
        assert!(!ep.tls);
    }

    #[test]
    fn reconnect_wait_is_never_below_the_backoff_floor() {
        // SEC: a hostile / MITM pool answering every handshake with
        // client.reconnect [attacker_host, wait=0] must NOT get an immediate
        // reconnect — the backoff floor is enforced so repeated redirects back off
        // (no unthrottled storm). A legitimate longer pool wait is still honored.
        let floor = Duration::from_millis(100);
        assert_eq!(
            reconnect_wait_floor(0, floor),
            floor,
            "a wait=0 reconnect must be floored to the current backoff step"
        );
        assert_eq!(
            reconnect_wait_floor(5, floor),
            Duration::from_secs(5),
            "a legitimate longer pool-requested wait is honored"
        );
        // A large backoff floor (after repeated redirects) wins over a tiny pool wait.
        let big_floor = Duration::from_secs(60);
        assert!(reconnect_wait_floor(1, big_floor) >= big_floor);
        assert!(reconnect_wait_floor(0, big_floor) >= big_floor);
        // The result is always >= the floor for any pool-supplied wait.
        for w in [0u32, 1, 5, 30, 3600, u32::MAX] {
            assert!(
                reconnect_wait_floor(w, floor) >= floor,
                "wait for pool_wait={w} dropped below the backoff floor"
            );
        }
    }
}

/// Three-way direction label for a vardiff (`mining.set_difficulty`) change.
///
/// A two-way `if new > old { "UP" } else { "DOWN" }` mislabels a no-op re-send
/// — pools commonly re-confirm the same difficulty as a keepalive / vardiff
/// re-confirmation — as "DOWN", which sends operators chasing a phantom
/// difficulty drop in exactly the rapid-set_difficulty window where accurate
/// telemetry matters most. NaN is treated as "UNCHANGED" for logging (the wire
/// parser already rejects non-finite difficulties, so it never reaches here).
fn difficulty_change_direction(old: f64, new: f64) -> &'static str {
    match new.partial_cmp(&old) {
        Some(std::cmp::Ordering::Greater) => "UP",
        Some(std::cmp::Ordering::Less) => "DOWN",
        _ => "UNCHANGED",
    }
}

#[cfg(test)]
mod difficulty_change_direction_tests {
    use super::difficulty_change_direction;

    #[test]
    fn three_way_including_unchanged() {
        assert_eq!(difficulty_change_direction(8192.0, 16384.0), "UP");
        assert_eq!(difficulty_change_direction(16384.0, 8192.0), "DOWN");
        // The bug this guards: a pool re-confirming the SAME difficulty must
        // NOT log "DOWN" (the old two-way split collapsed equal into "DOWN").
        assert_eq!(difficulty_change_direction(8192.0, 8192.0), "UNCHANGED");
    }
}

#[cfg(test)]
mod shadow_failover_tests {
    // G36 observe-only shadow wiring — validates the pure decision helper that the
    // (default-OFF) StratumV1Client::shadow_observe_failover wraps. Host-testable
    // (no client construction needed); runs via `cargo test -p dcentrald-stratum`.
    use super::shadow_failover_observe;
    use crate::pool_failover::{FailoverAction, PoolFailoverFsm};
    use dcentrald_api_types::luxos_pool_failover::{LuxosFailoverTrigger, LuxosPoolFailoverConfig};

    fn fsm(pools: usize) -> PoolFailoverFsm {
        let mut f = PoolFailoverFsm::new(LuxosPoolFailoverConfig::default(), pools);
        f.set_active(0);
        f
    }

    #[test]
    fn inactivity_reconnects_same_pool_without_advancing() {
        // PoolInactivity does NOT increment the error counter → the FSM reconnects
        // the SAME pool (active unchanged) — exactly the decision-divergence vs the
        // shipped logic's "fail the session into failover" that the shadow surfaces.
        let mut f = fsm(3);
        let action = shadow_failover_observe(&mut f, 0, LuxosFailoverTrigger::PoolInactivity);
        assert!(matches!(
            action,
            FailoverAction::Reconnect { pool_index: 0, .. }
        ));
        assert_eq!(f.active_pool(), Some(0));
    }

    #[test]
    fn resyncs_active_when_client_switched_pool_by_other_means() {
        // The client moved to pool 1 (donation/user-split/own-failover) since the
        // last observe → the shadow re-syncs the FSM's active index to match.
        let mut f = fsm(3);
        let _ = shadow_failover_observe(&mut f, 1, LuxosFailoverTrigger::PoolInactivity);
        assert_eq!(f.active_pool(), Some(1));
    }

    #[test]
    fn repeated_io_errors_accumulate_to_next_pool() {
        // IoError increments the error counter; the shadow must NOT spuriously
        // re-sync (which would reset accumulation), so repeated same-pool IoErrors
        // accumulate to a NextPool decision. Pins the "re-sync only on change" rule.
        let mut f = fsm(3);
        let mut advanced = false;
        for _ in 0..64 {
            if matches!(
                shadow_failover_observe(&mut f, 0, LuxosFailoverTrigger::IoError),
                FailoverAction::NextPool { .. }
            ) {
                advanced = true;
                break;
            }
        }
        assert!(
            advanced,
            "repeated same-pool IoError must accumulate to NextPool (no spurious re-sync)"
        );
    }
}

#[cfg(test)]
mod no_notify_failover_tests {
    use super::no_notify_failover_due;
    use std::time::{Duration, Instant};

    #[test]
    fn disabled_when_timeout_zero() {
        let t0 = Instant::now();
        assert!(!no_notify_failover_due(
            t0,
            Duration::from_secs(0),
            t0 + Duration::from_secs(100_000)
        ));
    }

    #[test]
    fn false_before_timeout_elapses() {
        let t0 = Instant::now();
        assert!(!no_notify_failover_due(
            t0,
            Duration::from_secs(300),
            t0 + Duration::from_secs(299)
        ));
    }

    #[test]
    fn true_at_and_after_timeout() {
        let t0 = Instant::now();
        assert!(no_notify_failover_due(
            t0,
            Duration::from_secs(300),
            t0 + Duration::from_secs(300)
        ));
        assert!(no_notify_failover_due(
            t0,
            Duration::from_secs(300),
            t0 + Duration::from_secs(5_000)
        ));
    }

    #[test]
    fn fresh_notify_resets_window() {
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(10_000);
        // A mining.notify just arrived → last_notify_at is near `now`.
        let last_notify_at = now - Duration::from_secs(5);
        assert!(!no_notify_failover_due(
            last_notify_at,
            Duration::from_secs(300),
            now
        ));
    }
}

#[cfg(test)]
mod failover_watchdog_interval_tests {
    use super::{
        failover_watchdog_interval, FAILOVER_WATCHDOG_MAX_INTERVAL, FAILOVER_WATCHDOG_MIN_INTERVAL,
        FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL,
    };
    use proptest::prelude::*;
    use std::time::Duration;

    #[test]
    fn shipped_default_config_keeps_the_historical_15s_cadence() {
        // FIX-H / H-03 (2026-11-03): no-notify default is now 90 s (was 300 s).
        // 90/4 = 22.5 s > the 15 s ceiling → cadence still the max interval;
        // proactive-return disabled (0), reject-rate off.
        // This is the load-bearing "default behavior unchanged" pin.
        assert_eq!(
            failover_watchdog_interval(90, 0, false),
            FAILOVER_WATCHDOG_MAX_INTERVAL
        );
        assert_eq!(FAILOVER_WATCHDOG_MAX_INTERVAL, Duration::from_secs(15));
    }

    #[test]
    fn all_windows_disabled_is_the_max_interval() {
        assert_eq!(
            failover_watchdog_interval(0, 0, false),
            FAILOVER_WATCHDOG_MAX_INTERVAL
        );
    }

    #[test]
    fn small_no_notify_window_tightens_cadence_to_a_quarter() {
        // 4s window → ~4 checks across it → 1s cadence.
        assert_eq!(
            failover_watchdog_interval(4, 0, false),
            Duration::from_secs(1)
        );
        // 1s window → quarter (250ms) is above the 200ms floor → 250ms.
        assert_eq!(
            failover_watchdog_interval(1, 0, false),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn large_no_notify_window_stays_capped_at_max() {
        // 61s → quarter is >15s → capped at the 15s ceiling.
        assert_eq!(
            failover_watchdog_interval(61, 0, false),
            FAILOVER_WATCHDOG_MAX_INTERVAL
        );
    }

    #[test]
    fn proactive_return_window_also_tightens_cadence() {
        // no-notify disabled but proactive-return armed with a 2s cool-down →
        // quarter = 500ms.
        assert_eq!(
            failover_watchdog_interval(0, 2, false),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn reject_rate_enabled_caps_cadence_even_with_default_no_notify() {
        // Default no-notify (300s → 15s) with reject-rate armed drops to the
        // reject-rate cap so a pathological session is caught promptly.
        assert_eq!(
            failover_watchdog_interval(300, 0, true),
            FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL
        );
        assert_eq!(
            FAILOVER_WATCHDOG_REJECT_RATE_INTERVAL,
            Duration::from_secs(1)
        );
    }

    #[test]
    fn tightest_enabled_window_wins() {
        // no-notify 8s (→2s) vs proactive 2s (→500ms) → the tighter 500ms wins;
        // reject-rate cap (1s) does not loosen it.
        assert_eq!(
            failover_watchdog_interval(8, 2, true),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn never_busy_loops_below_the_floor() {
        // A 1s window's quarter (250ms) is above the floor; a hypothetical
        // sub-floor derivation is still clamped. Assert the floor is respected.
        assert!(failover_watchdog_interval(1, 1, true) >= FAILOVER_WATCHDOG_MIN_INTERVAL);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// The cadence is always within the documented bounds and never panics,
        /// for any config — including pathological huge windows.
        #[test]
        fn interval_is_always_bounded(
            no_notify in 0u64..1_000_000,
            proactive in 0u64..1_000_000,
            reject in any::<bool>(),
        ) {
            let interval = failover_watchdog_interval(no_notify, proactive, reject);
            prop_assert!(interval >= FAILOVER_WATCHDOG_MIN_INTERVAL);
            prop_assert!(interval <= FAILOVER_WATCHDOG_MAX_INTERVAL);
        }

        /// Enabling a feature (a non-zero window, or reject-rate) can only ever
        /// tighten (or leave unchanged) the cadence — never loosen it. This pins
        /// the "opt-in features are strictly more responsive" contract.
        #[test]
        fn enabling_a_feature_never_loosens_cadence(
            no_notify in 0u64..1_000,
            proactive in 0u64..1_000,
        ) {
            let base = failover_watchdog_interval(no_notify, 0, false);
            let with_proactive = failover_watchdog_interval(no_notify, proactive.max(1), false);
            let with_reject = failover_watchdog_interval(no_notify, 0, true);
            prop_assert!(with_proactive <= base);
            prop_assert!(with_reject <= base);
        }
    }
}

#[cfg(test)]
mod stable_primary_return_tests {
    use super::should_prefer_primary_return;
    use std::time::{Duration, Instant};

    #[test]
    fn disabled_when_window_zero_even_if_elapsed() {
        let t0 = Instant::now();
        assert!(!should_prefer_primary_return(
            1,
            Some(t0),
            Duration::from_secs(0),
            t0 + Duration::from_secs(10_000)
        ));
    }

    #[test]
    fn false_when_on_primary() {
        let t0 = Instant::now();
        assert!(!should_prefer_primary_return(
            0,
            Some(t0),
            Duration::from_secs(900),
            t0 + Duration::from_secs(10_000)
        ));
    }

    #[test]
    fn false_when_primary_never_failed() {
        let t0 = Instant::now();
        assert!(!should_prefer_primary_return(
            2,
            None,
            Duration::from_secs(900),
            t0 + Duration::from_secs(10_000)
        ));
    }

    #[test]
    fn false_when_cooldown_not_elapsed() {
        let t0 = Instant::now();
        assert!(!should_prefer_primary_return(
            1,
            Some(t0),
            Duration::from_secs(900),
            t0 + Duration::from_secs(899)
        ));
    }

    #[test]
    fn true_on_backup_after_full_cooldown() {
        let t0 = Instant::now();
        assert!(should_prefer_primary_return(
            1,
            Some(t0),
            Duration::from_secs(900),
            t0 + Duration::from_secs(900)
        ));
        assert!(should_prefer_primary_return(
            2,
            Some(t0),
            Duration::from_secs(900),
            t0 + Duration::from_secs(5_000)
        ));
    }
}

// ---------------------------------------------------------------------------
// Donation time-switching types
// ---------------------------------------------------------------------------

/// Which pool the client is currently mining on.
///
/// `pub(crate)`: the V2 client reuses this exact enum for its donation
/// time-slicing state machine (v2 donation parity — one phase vocabulary
/// across both clients, so stats/status semantics can never drift).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DonationPhase {
    /// Mining on user's configured pool (normal operation).
    User,
    /// Mining on D-Central donation pool.
    Donation,
    /// Donation disabled — never switch.
    Disabled,
}

/// Outcome of an in-progress disconnected network phase. Pipeline closure
/// cancels the pending operation rather than becoming another pool failure.
enum PipelinePhase<T> {
    Ready(T),
    PipelineStopped,
}

enum ConnectAttempt {
    Connected(StratumConnection),
    PipelineStopped,
}

/// Why a pool session ended — drives the outer loop's next action.
#[derive(Debug)]
enum SessionEndReason {
    /// Normal session end (pool disconnect, channel close).
    Clean,
    /// Donation timer fired — switch to the other pool.
    DonationSwitch,
    /// User weighted split timer fired — switch to the next user pool route.
    UserSplitSwitch,
    /// Quota-weighted pool-group scheduler (H-04, `routing_mode = "quota"`):
    /// a proactive fairness rotation off a healthy-but-over-served pool, or
    /// a fair availability probe of a dead pool.
    /// Planned switch — handled exactly like `UserSplitSwitch` (dispatcher
    /// flush + immediate reconnect, no failure backoff).
    QuotaRotation {
        target: usize,
        kind: QuotaDecisionKind,
    },
    /// Auto mode wants to leave V1 fallback and retry SV2.
    AutoRetrySv2,
    /// Proactive stable-primary-return (LuxOS/bosminer `smart_switch` parity):
    /// while mining healthily on a backup, the primary's anti-flap cool-down has
    /// fully elapsed, so leave the (healthy) backup to re-try the higher-priority
    /// primary pool. Drive-armed + default-OFF (see `proactive_primary_return_armed`).
    PrimaryReturnDue,
    /// The active finite V1 extranonce2 domain was consumed.
    Extranonce2Exhausted {
        generation: WorkGeneration,
        extranonce2_size: usize,
    },
    /// A bounded work-identity guard requires a flush and immediate clean
    /// resubscribe, without ordinary failure accounting or hash-on-disconnect.
    WorkIdentityReset { reason: &'static str },
    /// Pool requested reconnect to a specific endpoint.
    Reconnect {
        host: String,
        port: u16,
        wait_seconds: u32,
    },
    /// Share channel closed (daemon clean-stop / sysupgrade). Pending submits
    /// were flushed and the write half was shut down; do not reconnect.
    CleanStop,
}

/// Bound on waiting for in-flight `mining.submit` acks during a daemon
/// clean-stop. Long enough for a LAN pool to ACK; short enough that a wedged
/// pool cannot stall sysupgrade. Not a rail-cut proof.
const CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);
const DISPATCH_DELIVERY_BUDGET: Duration = Duration::from_secs(5);

/// Plan for pairing daemon clean-stop with the pool session.
/// Host-testable: reconnect is always false; write-side shutdown is always
/// requested; pending share + in-flight submits are flushed first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CleanStopFlushPlan {
    submit_pending_share: bool,
    await_pending_submit_acks: usize,
    shutdown_write: bool,
    reconnect: bool,
}

fn plan_clean_stop_flush(pending_share: bool, pending_submit_count: usize) -> CleanStopFlushPlan {
    CleanStopFlushPlan {
        submit_pending_share: pending_share,
        await_pending_submit_acks: pending_submit_count.saturating_add(usize::from(pending_share)),
        shutdown_write: true,
        reconnect: false,
    }
}

/// A failed socket write may have sent a prefix or the complete request.
/// It must not be confused with a dispatcher candidate never offered to I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingShareTransmission {
    KnownUnsent,
    /// The failed attempt is already charged to retired_unresolved.
    WriteOutcomeUnknown,
}

#[derive(Debug)]
struct PendingSubmit {
    share: ValidShare,
    transmission: PendingShareTransmission,
}

/// Known-unsent candidates retired at an explicit quota route boundary. Drop
/// preserves the summary on errors/cancellation too; these are never relabeled
/// as new-route submissions or counted as pool rejects/unanswered wire writes.
struct QuotaDrainRetirements {
    count: u64,
    pool_index: usize,
    session_generation: u64,
}

impl QuotaDrainRetirements {
    fn record(&mut self, share: &ValidShare) {
        self.count = self.count.saturating_add(1);
        StratumV1Client::log_disconnected_share_drop("quota_rotation_drain", self.count, share);
    }

    fn drain_ready(&mut self, receiver: &mut mpsc::Receiver<ValidShare>) {
        let budget = receiver.len();
        for _ in 0..budget {
            let Ok(share) = receiver.try_recv() else {
                break;
            };
            self.record(&share);
        }
    }
}

impl Drop for QuotaDrainRetirements {
    fn drop(&mut self) {
        StratumV1Client::log_disconnected_share_summary("quota_rotation_drain", self.count);
        if self.count != 0 {
            info!(
                retired_known_unsent = self.count,
                original_pool_index = self.pool_index,
                original_session_generation = self.session_generation,
                "Quota transition retired old-route candidates; none were reassigned or counted as pool rejects"
            );
        }
    }
}

/// SW-04: how many recent work generations the submit-dedup tracker retains.
/// Generations become stale within a few `mining.notify` cadences, so tracking
/// the last three catches repeated complete submissions without unbounded
/// growth on a long-running session. Bounded, O(1) eviction.
const NONCE_DEDUP_JOBS: usize = 256;

/// S4-3: upper bound on submitted-share keys per retained work generation. A normal
/// pool rotates `job_id` every `mining.notify` (whole job sets are evicted via
/// `NONCE_DEDUP_JOBS`), so a job holds at most a few seconds of nonces. This cap
/// only bites on a pathological pool that reuses one `job_id` for a very long
/// low-difficulty window: there the set stops growing (a later brand-new nonce
/// goes un-deduped → at worst a harmless pool reject), keeping memory bounded to
/// `NONCE_DEDUP_JOBS × NONCE_DEDUP_MAX_KEYS_PER_JOB` keys instead of unbounded.
const NONCE_DEDUP_MAX_KEYS_PER_JOB: usize = 100_000;

/// A hostile pool must not grow the subscription namespace registry forever.
/// Crossing this generous bound forces a clean session reset instead of
/// evicting a cursor and making a later namespace replay ambiguous.
const MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION: usize = 256;

fn v1_namespace_registry_requires_reset(current_len: usize, already_known: bool) -> bool {
    !already_known && current_len >= MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION
}

/*
/// identical (job_id, nonce[, version_bits]) tuple to the pool — a duplicate
/// share is a guaranteed pool reject that burns a reject slot (and, with
/// reject-rate failover enabled, can nudge a false failover).
///
/// Memory is bounded to the last `NONCE_DEDUP_JOBS` work generations; when a
/// new generation appears, the oldest generation set is evicted whole.
/// dedup key is `nonce` plus the version-rolling bits (two shares may legitimately
/// share a nonce at different rolled versions under ASICBoost — those are NOT
/// duplicates and must both be submitted).
*/
/// Exact generation-bound `mining.submit` identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SubmittedShareKey {
    job_id: String,
    extranonce2: String,
    ntime: String,
    nonce: String,
    version_bits: Option<String>,
}

#[derive(Debug, Default)]
struct NonceDedup {
    /*
    /// FIFO of (job_id, submitted-nonce-keys) — front = oldest, back = newest.
     */
    /// FIFO of work generations and complete submitted-share keys.
    jobs: VecDeque<(WorkGeneration, HashSet<SubmittedShareKey>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NonceDedupCapacityExceeded {
    generation: WorkGeneration,
    retained_generations: usize,
    retained_keys_in_generation: usize,
}

impl NonceDedup {
    /*
    /// single nonce can be valid at multiple rolled versions, so the version
    /// bits are part of the identity — otherwise we'd wrongly drop a distinct
     */
    /// Complete `mining.submit` identity within one internal work generation.
    fn key(share: &ValidShare) -> SubmittedShareKey {
        SubmittedShareKey {
            job_id: share.job_id.clone(),
            extranonce2: share.extranonce2.clone(),
            ntime: share.ntime.clone(),
            nonce: share.nonce.clone(),
            version_bits: share.version_bits.clone(),
        }
    }

    /// Returns true only if this complete generation-bound tuple
    /// was already submitted within the retained window (i.e. it's a duplicate
    /// and should be dropped pre-submit); `false` if it's new (now recorded).
    fn try_is_duplicate_share_then_record(
        &mut self,
        share: &ValidShare,
    ) -> Result<bool, NonceDedupCapacityExceeded> {
        let key = Self::key(share);
        let retained_generations = self.jobs.len();

        if let Some((_, set)) = self
            .jobs
            .iter_mut()
            .find(|(generation, _)| *generation == share.work_generation)
        {
            // Known job. Under the per-job cap (S4-3), behave exactly as before:
            // `insert` returns false if the key was already present → duplicate.
            // At the cap, stop inserting new keys so the set can't grow without
            // bound, but still report a key already recorded as a duplicate.
            if set.contains(&key) {
                return Ok(true);
            }
            if set.len() >= NONCE_DEDUP_MAX_KEYS_PER_JOB {
                return Err(NonceDedupCapacityExceeded {
                    generation: share.work_generation,
                    retained_generations,
                    retained_keys_in_generation: set.len(),
                });
            }
            set.insert(key);
            return Ok(false);
        }

        // New job: evict the oldest if at capacity, then start its nonce set.
        if self.jobs.len() >= NONCE_DEDUP_JOBS {
            return Err(NonceDedupCapacityExceeded {
                generation: share.work_generation,
                retained_generations: self.jobs.len(),
                retained_keys_in_generation: 0,
            });
        }
        let mut set = HashSet::new();
        set.insert(key);
        self.jobs.push_back((share.work_generation, set));
        Ok(false)
    }

    /// Discard only identities that the clean-job generation floor has made
    /// impossible to submit. Non-clean generations remain retained.
    fn retain_valid_from(&mut self, session: u64, minimum_job: u64) {
        self.jobs.retain(|(generation, _)| {
            generation.session == session && generation.job >= minimum_job
        });
    }

    /// Compatibility adapter for the pre-G50 unit corpus. Production always
    /// calls `is_duplicate_share_then_record` with the real complete share.
    #[cfg(test)]
    fn is_duplicate_then_record(
        &mut self,
        job_id: &str,
        nonce: &str,
        version_bits: Option<&str>,
    ) -> bool {
        let stable_job = job_id.bytes().fold(1u64, |acc, byte| {
            acc.wrapping_mul(257).wrapping_add(u64::from(byte))
        });
        self.try_is_duplicate_share_then_record(&ValidShare {
            work_generation: WorkGeneration {
                session: 1,
                job: stable_job,
            },
            pool_target_difficulty: 1.0,
            worker_name: "test.worker".to_string(),
            job_id: job_id.to_string(),
            extranonce2: "00000000".to_string(),
            ntime: "66112233".to_string(),
            nonce: nonce.to_string(),
            version_bits: version_bits.map(str::to_string),
            version: 0x2000_0000,
            achieved_difficulty: None,
        })
        .expect("compatibility unit corpus stays below dedup capacity")
    }

    /// Test-only: total submitted-nonce keys tracked across all retained jobs
    /// (used by the S4-3 per-job cap regression).
    #[cfg(test)]
    fn tracked_key_count(&self) -> usize {
        self.jobs.iter().map(|(_, set)| set.len()).sum()
    }

    /// D-01: forget all retained per-job nonce history.
    ///
    /// MUST be called on every pool switch (donation flip, user-split flip,
    /// failover, pool-directed reconnect, clean session end). Job IDs are pool-
    /// scoped and short numeric/hex job IDs are routinely *recycled* across
    /// different pools — e.g. public-pool.io and a donation pool can both name a
    /// job `"1"`. Carrying dedup state across a pool switch means a legitimate
    /// nonce mined for the NEW pool's `job_id="1"` could collide with a nonce
    /// already recorded for the OLD pool's unrelated `job_id="1"` and be silently
    /// dropped pre-submit — a lost valid share. The dedup window is only meant to
    /// catch a re-submit of the *same* solution within a *single* live pool
    /// session, so clearing it at the session boundary is correct (it never
    /// crosses a `mining.notify` cadence that would matter).
    fn reset(&mut self) {
        self.jobs.clear();
    }
}

#[derive(Debug)]
struct PendingSubmitResponse {
    request_id: u64,
    submitted_at: Instant,
    share: ValidShare,
    /// Donation-observability lane (wave 11): whether this submit went to a
    /// donation route. Set from the submit site's `is_donation` at push
    /// time — pure data carried alongside the correlation record so the
    /// accept/reject branches can attribute the verdict to the donation
    /// metrics without re-deriving it from config or phase. No consumer
    /// changes share flow.
    donation_route: bool,
}

impl PendingSubmitResponse {
    fn new(
        request_id: u64,
        submitted_at: Instant,
        mut share: ValidShare,
        submit_worker: String,
        donation_route: bool,
    ) -> Self {
        share.worker_name = submit_worker;
        Self {
            request_id,
            submitted_at,
            share,
            donation_route,
        }
    }
}

/// User agent string sent to pools. Resolved from `[workspace.package] version`
/// in `dcentrald/Cargo.toml` so subscribe/notify pool logs always reflect the
/// shipped binary version. Single source of truth — bump via Cargo.toml.
const USER_AGENT: &str = concat!("dcentrald/", env!("CARGO_PKG_VERSION"));

/// Timeout for TCP connection attempts.
#[cfg(test)]
const CONNECT_TIMEOUT: Duration = Duration::from_millis(50);
#[cfg(not(test))]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for Stratum V1 subscribe/authorize handshake.
#[cfg(test)]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Only log the first few disconnected-share drops individually.
const DISCONNECTED_SHARE_LOG_LIMIT: u64 = 3;

/// Cap pending submit correlation records so a sick pool cannot grow this queue forever.
const MAX_PENDING_SUBMITS: usize = 256;

/// POOL-1: the minimum session uptime that, on its own, proves a user-pool
/// session was healthy enough to ZERO the reconnect backoff attempt counter.
///
/// Resetting the backoff on "delivered >=1 job" alone is too weak: a sick
/// primary that hands out a single `mining.notify` then drops the socket would
/// re-zero the counter every reconnect, so the failover gate (`attempt() >= 3`)
/// could never trip and the client would loop forever on the broken primary
/// instead of failing over to a backup. A genuinely healthy session either
/// produces an accepted share or stays connected well past the handshake +
/// settle window, so we require ONE of those before treating the session as
/// healthy. The threshold is deliberately generous (far longer than a
/// deliver-one-then-drop cycle, far shorter than a normal mining session) so it
/// can never false-trigger on a healthy unit — a working session still resets.
///
/// The test value is set above the test-mode `HANDSHAKE_TIMEOUT` (100ms) so a
/// deliver-one-then-drop session — whose entire lifetime is bounded by the
/// handshake — can never accidentally clear the bar regardless of scheduler
/// jitter, while a session that deliberately stays connected longer still does.
#[cfg(test)]
const SESSION_HEALTHY_UPTIME: Duration = Duration::from_millis(150);
#[cfg(not(test))]
const SESSION_HEALTHY_UPTIME: Duration = PRODUCTION_SESSION_HEALTHY_UPTIME;
const PRODUCTION_SESSION_HEALTHY_UPTIME: Duration = Duration::from_secs(30);

impl JobTemplate {
    /// `pub(crate)`: the V2 client flushes the work dispatcher at donation
    /// window boundaries exactly like V1's `flush_dispatcher_for_pool_switch`
    /// (pool switches flush; same-pool reconnects never do).
    pub(crate) fn flush_only(pool_difficulty: f64) -> Self {
        Self {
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
            share_target: [0u8; 32],
            extranonce1: Vec::new(),
            extranonce2_size: 0,
            version_mask: 0,
            merkle_root: [0u8; 32],
            pool_difficulty,
        }
    }
}

/// Request IDs for the handshake sequence.
const ID_CONFIGURE: u64 = 1;
const ID_SUBSCRIBE: u64 = 2;
const ID_AUTHORIZE: u64 = 3;
const ID_SUGGEST_DIFF: u64 = 4;
/// W11.13 — Bitmain `mining.extranonce.subscribe` extension. Sent once
/// after handshake completes; the pool may respond with `result=true` to
/// confirm or with an error result if the extension is unsupported.
/// Either way the V1 client keeps mining (the `subscribe-extranonce`
/// capability advertised in `mining.configure` is the parallel path).
const ID_EXTRANONCE_SUBSCRIBE: u64 = 5;

const DEFAULT_SESSION_DIFFICULTY: f64 = 1.0;

/// Which subsystem asked for this bounded V1 run — keeps the deadline logs
/// honest (an Auto-mode SV2 retry and an SV2 donation window are different
/// reasons for returning control).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V1DeadlineMode {
    /// Auto mode: return control so the client can retry the preferred SV2
    /// endpoint.
    AutoSv2Retry,
    /// Donation window (v2 parity): the slice elapsed; the SV2 client
    /// resumes the user's pool.
    DonationSlice,
    /// DATUM fallback stint (Z4 lane D3, datum/ladder.rs): the window
    /// elapsed; the DATUM fallback client retries the DATUM primary.
    /// Same bounded-run machinery, honestly labeled in the deadline log.
    DatumRetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum V1RunEnd {
    DeadlineElapsed,
    PipelineClosed,
}

/// The main Stratum V1 client.
///
/// Manages pool connections, handshake, job dispatch, and share submission.
/// Runs as an autonomous async Tokio task.
///
/// ## Donation Time-Switching
///
/// Donation is opt-in (disabled and 0% by default — DCENT_OS ships with
/// ZERO mandatory fee; the autotuner is unrelated and does not offset it).
/// When the operator enables it, the client transparently switches between
/// the user's pool and the donation pool based on time. For example, at a
/// 2% donation with a 1-hour cycle: mine on user pool for 3528s, then
/// switch to D-Central donation pool for 72s, then back.
/// The switching is invisible to the mining pipeline — ASICs keep running,
/// only the pool connection changes. Fully configurable (0-5%), fully
/// disableable in Settings.
pub struct StratumV1Client {
    config: StratumConfig,
    stats: Arc<Mutex<StratumStats>>,

    // Channel to send new jobs to the mining pipeline
    job_tx: mpsc::Sender<JobTemplate>,

    // Channel to receive valid shares for submission
    share_rx: mpsc::Receiver<ValidShare>,

    // Channel to send status updates to the main daemon
    status_tx: mpsc::Sender<StratumStatus>,

    // Internal state
    request_id_counter: u64,
    current_difficulty: f64,
    extranonce1: Vec<u8>,
    extranonce2_size: usize,
    version_mask: u32,
    // The operator switch and a zero mask are not proof of BIP310 activation.
    version_rolling_negotiated: bool,
    current_pool_index: usize,
    target_basis: DifficultyTargetBasis,
    last_job: Option<JobTemplate>,
    delivered_jobs: VecDeque<DeliveredJobRecord>,
    mining_state_announced: bool,
    /// Monotonic subscription identity. Incremented only after a valid
    /// `mining.subscribe` result is accepted.
    session_generation: u64,
    /// Monotonic job counter within the current subscription.
    job_generation: u64,
    /// Oldest job generation still eligible for submission in this session.
    /// Raised by clean jobs and session-parameter rotations.
    minimum_valid_job_generation: u64,
    /// Shared reverse path installed into every V1 work domain.
    work_control_tx: mpsc::UnboundedSender<V1WorkControl>,
    work_control_rx: mpsc::UnboundedReceiver<V1WorkControl>,
    /// One linear extranonce2 cursor for the active subscription-parameter
    /// namespace. Every notify rotates its validity generation on this same
    /// domain, so even a non-adjacent A -> B -> A replay cannot reuse A's
    /// earlier extranonce2 values. A genuine set_extranonce change replaces
    /// the domain because extranonce1/width define a new hash namespace.
    subscription_work_domain: Option<Arc<V1WorkDomain>>,
    /// Every extranonce1/width namespace observed in this subscription retains
    /// its finite cursor. Returning A -> B -> A therefore resumes A instead of
    /// recreating A:00. The map is cleared only by a successful subscribe.
    work_domains_by_namespace: HashMap<(Vec<u8>, usize), Arc<V1WorkDomain>>,

    /// G36 observe-only shadow (default-OFF behind `[pool].smart_failover_enabled`).
    /// `Some` only after the first failover event when the operator opted in; the
    /// LuxOS `PoolFailoverFsm` is fed the same triggers the existing failover logic
    /// acts on and LOGS what it WOULD decide, without ever acting (the existing
    /// logic still drives pool selection). `None` (the default) → zero footprint,
    /// default path byte-identical. The Stage-B flip (FSM actually drives) is
    /// soak + operator-gated per `pool_failover.rs` module docs.
    failover_fsm: Option<PoolFailoverFsm>,

    /// H-04 quota-weighted pool-group scheduler (2026-11-04). `Some` ONLY
    /// when `routing_mode == "quota"` AND ≥ 2 pools are configured — every
    /// other config (including single-pool quota) leaves this `None` so
    /// pool selection is byte-identical to the legacy failover path. When
    /// present it (a) receives accepted-share accounting per pool, (b) is
    /// consulted for every failover advance target, and (c) may end a
    /// healthy session for a fairness rotation / dead-pool probe. See
    /// `quota_scheduler` for the law.
    quota_scheduler: Option<QuotaScheduler>,
    /// A quota drain failure may reach the ordinary failover flush. Preserve
    /// its original deadline there, so cleanup cannot start an unbounded second
    /// dispatcher wait. A fresh connected session clears this local bound.
    quota_rotation_flush_deadline: Option<Instant>,

    /// Tracks submit request IDs -> correlated share metadata until the pool replies.
    pending_submits: Vec<PendingSubmitResponse>,
    /// Correlation eviction must never erase the unanswered-request deadline.
    evicted_unanswered_at: Option<Instant>,
    /// Submitted or write-attempted shares retired without a definitive verdict
    /// remain unresolved; a failed write is never fabricated as submitted.
    retired_unresolved: u64,
    invalid_jobs: u32,
    capacity_rx: Option<watch::Receiver<ActiveCapacity>>,

    /// Pool-directed reconnect target. Consumed on next connection attempt.
    ///
    /// SW-09 (2026-06-02): the third tuple element is the TLS flag of the
    /// session that received the `client.reconnect` directive. It MUST be
    /// preserved — a TLS pool that redirects us must not be silently
    /// downgraded to plaintext. Previously this was hardcoded `tls: false`
    /// at the consumption site, which dropped TLS on every pool-directed
    /// reconnect. We carry the originating session's TLS flag here instead.
    pending_reconnect: Option<(String, u16, bool)>,

    /// Share already received from the dispatcher, either not yet offered to
    /// I/O or retained after a write whose wire outcome is unknown.
    /// Preserved across live-producer reconnects under the existing policy.
    pending_share: Option<PendingSubmit>,

    /// SW-04: bounded per-job submitted-nonce dedup. Drops an identical
    /// (job_id, nonce, version_bits) tuple before it reaches the pool so a
    /// duplicated share never burns a guaranteed reject slot.
    nonce_dedup: NonceDedup,

    // Donation time-switching state
    donation_phase: DonationPhase,
    donation_cycle_start: Instant,
    donation_user_duration: Duration,
    donation_donation_duration: Duration,
    /// Cumulative seconds spent on donation pool this session.
    donation_total_time_s: u64,
    /// Cumulative shares submitted to donation pool this session.
    donation_total_shares: u64,
    /// Donation endpoint currently selected: 0 = D-Central primary, 1 = fallback.
    donation_pool_index: usize,

    // Weighted user-pool split state. This only routes user hashrate; donation
    // remains a separate transparent override when its own phase is active.
    user_split_enabled: bool,
    user_split_cycle_start: Instant,
    user_split_primary_duration: Duration,
    user_split_secondary_duration: Duration,
    user_split_primary_bps: u16,
    user_split_secondary_bps: u16,
    user_split_switch_count: u64,
    user_split_secondary_shares: u64,

    /// Cumulative user-pool failover switches during this client lifetime.
    failover_switch_count: u64,
    /// Last pool switch reason, if any.
    last_failover_switch_reason: Option<String>,
    /// Last user-pool failure reason, if any.
    last_failover_failure_reason: Option<String>,
    /// Last pool index that produced a user-pool failure.
    last_failover_failure_pool_index: Option<usize>,
    /// When the primary pool (index 0) last failed — arms the
    /// stable-primary-return anti-flap cool-down. `None` until the
    /// primary has failed at least once this client lifetime.
    last_primary_failure_at: Option<Instant>,
    /// Number of pending submit correlations cleared at the last session end.
    last_pending_submit_correlations_cleared: u64,
    /// Cumulative pending submit correlations dropped by the in-memory cap.
    pending_submit_dropped: u64,
    /// Whether the last pool switch emitted a flush-only clean job.
    last_stale_jobs_flushed_on_switch: bool,
    pool_switch_flush_pending: bool,

    /// W6.3: rolling 30-minute share acceptance tracker.
    ///
    /// Updated on every accept/reject branch in
    /// `handle_submit_response` so the autotuner step-up gate sees
    /// rejection storms before they show up in the cumulative
    /// `shares_accepted / shares_rejected` numbers. Surfaced through
    /// `StratumStats::rolling_acceptance_pct`.
    acceptance_tracker: crate::acceptance_tracker::AcceptanceTracker,
    #[cfg(test)]
    test_pool_connections: Option<VecDeque<(String, Result<tokio::io::DuplexStream, ConnectionError>)>>,
}

const MAX_DELIVERED_V1_JOBS: usize = 64;

#[derive(Debug, Clone)]
struct DeliveredJobRecord {
    work_generation: WorkGeneration,
    job_id: String,
    base_version: u32,
    version_mask: u32,
    version_rolling_negotiated: bool,
}

fn parse_exact_version_bits_hex(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 8 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(raw, 16).ok()
}

struct SessionContext {
    donation_phase_remaining: Duration,
    user_split_remaining: Duration,
    is_donation: bool,
    active_pool_index: usize,
    sv2_retry_remaining: Option<Duration>,
}

impl StratumV1Client {
    pub fn with_capacity_rx(mut self, rx: watch::Receiver<ActiveCapacity>) -> Self {
        self.capacity_rx = Some(rx);
        self
    }

    /// Select the difficulty-1 share-target basis (`Pdiff1` or `Bdiff1`).
    pub fn with_target_basis(mut self, basis: DifficultyTargetBasis) -> Self {
        self.target_basis = basis;
        self
    }

    /// Construct a shipped-firmware Stratum V1 client using the exact `bdiff1`
    /// (`0xFFFF * 2^208`, D13 / WP-22) share-admission basis.
    pub fn new_firmware(
        config: StratumConfig,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) -> Self {
        Self::new(config, job_tx, share_rx, status_tx)
            .with_target_basis(DifficultyTargetBasis::Bdiff1)
    }

    /// Keep writes selected by pool traffic or capacity updates inside the
    /// oldest submit's absolute budget too, so a non-reading peer cannot
    /// postpone expiry by provoking pongs or additional submits.
    async fn write_session_line(
        &self,
        conn: &mut StratumConnection,
        line: &str,
    ) -> Result<(), SessionError> {
        if let Some(deadline) = self.submit_response_deadline() {
            tokio::time::timeout_at(deadline.into(), conn.write_line(line))
                .await
                .map_err(|_| SessionError::SubmitResponseTimeout)?
                .map_err(SessionError::Connection)
        } else {
            conn.write_line(line)
                .await
                .map_err(SessionError::Connection)
        }
    }

    async fn send_capacity_hint(
        &mut self,
        conn: &mut StratumConnection,
        capacity: ActiveCapacity,
        hints: &mut DifficultyHints,
    ) -> Result<(), SessionError> {
        if let Some(value) = hints.candidate(capacity, Instant::now()) {
            // Advisory replies use the reserved non-share request ID; they
            // must never enter submit correlation or acceptance accounting.
            let request = suggest_difficulty_request(ID_SUGGEST_DIFF, value);
            self.write_session_line(conn, &serialize_request(&request))
                .await?;
            hints.sent(value, Instant::now());
            info!(
                suggested_difficulty = value,
                "Sent optional active-capacity difficulty hint; pool target remains authoritative"
            );
        }
        Ok(())
    }

    fn unresolved_share_count(&self) -> u64 {
        self.retired_unresolved
            .saturating_add(self.pending_submits.len() as u64)
    }

    fn submit_response_deadline(&self) -> Option<Instant> {
        self.pending_submits
            .iter()
            .map(|pending| pending.submitted_at)
            .chain(self.evicted_unanswered_at)
            .min()
            .map(|sent| {
                sent + Duration::from_secs(
                    self.config
                        .v1_policy
                        .submit_response_timeout_secs
                        .clamp(1, 600),
                )
            })
    }

    fn reject_job(&mut self, reason: &str) -> Result<bool, SessionError> {
        self.invalid_jobs = self.invalid_jobs.saturating_add(1);
        warn!(
            reason,
            invalid_jobs = self.invalid_jobs,
            "Pool job rejected before work admission"
        );
        if self.invalid_jobs >= self.config.v1_policy.max_invalid_jobs.clamp(1, 64) {
            Err(SessionError::InvalidJobLimit)
        } else {
            Ok(false)
        }
    }

    /// Create a new Stratum V1 client.
    ///
    /// # Arguments
    /// - `config`: Pool URLs, worker credentials, donation settings
    /// - `job_tx`: Send new job templates to the job dispatcher
    /// - `share_rx`: Receive valid shares from the share validator
    /// - `status_tx`: Send status updates (state changes, share results)
    pub fn new(
        config: StratumConfig,
        job_tx: mpsc::Sender<JobTemplate>,
        share_rx: mpsc::Receiver<ValidShare>,
        status_tx: mpsc::Sender<StratumStatus>,
    ) -> Self {
        // Compute donation timing from config
        let (phase, user_dur, don_dur) = if config.donation.enabled && config.donation.percent > 0.0
        {
            let cycle_s = (config.donation.cycle_duration_s.max(60)) as f64;
            // Defense-in-depth: clamp the donation fraction to [0.0, 1.0] so a
            // config with percent > 100 (or a future caller that bypasses
            // Config::validate's 0-5% check) can never drive `user_s` negative —
            // Duration::from_secs_f64 PANICS on a negative value. Valid 0-5%
            // configs are unaffected.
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

        let split_requested = config.routing_mode.eq_ignore_ascii_case("weighted_split");
        let split_primary_bps = config.pool1.split_bps.unwrap_or(8000);
        let split_secondary_bps = config
            .pool2
            .as_ref()
            .and_then(|pool| pool.split_bps)
            .unwrap_or_else(|| 10_000u16.saturating_sub(split_primary_bps));
        let split_valid = split_requested
            && config.pool2.is_some()
            && split_primary_bps > 0
            && split_secondary_bps > 0
            && split_primary_bps.saturating_add(split_secondary_bps) == 10_000;
        let split_cycle_s = config.split_cycle_duration_s.max(120) as f64;
        let (split_enabled, split_primary_duration, split_secondary_duration) = if split_valid {
            let primary_s = split_cycle_s * (split_primary_bps as f64 / 10_000.0);
            let secondary_s = split_cycle_s * (split_secondary_bps as f64 / 10_000.0);
            (
                true,
                Duration::from_secs_f64(primary_s),
                Duration::from_secs_f64(secondary_s),
            )
        } else {
            (false, Duration::ZERO, Duration::ZERO)
        };

        let (work_control_tx, work_control_rx) = mpsc::unbounded_channel();
        // Donation-observability lane: seed the metrics descriptor (config
        // echo + the ACTUAL initial phase computed above) so the readout
        // exists from the first poll/event. Observability only — nothing
        // here feeds back into mining decisions.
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
            telemetry_source: "stratum_v1_client".to_string(),
            ..DonationMetrics::default()
        };
        // H-04: construct the quota pool-group scheduler ONLY for a real
        // group (routing_mode=quota AND ≥2 configured pools). A zero-quota
        // weight cannot reach here — daemon + router validation refuse it
        // before the client exists — but refuse defensively anyway (a
        // scheduler built from invalid weights would divide by its own
        // weights later).
        let quota_scheduler = Self::build_quota_scheduler(&config);
        Self {
            config,
            stats: Arc::new(Mutex::new({
                let mut stats = StratumStats::default();
                stats.donation_metrics = donation_metrics;
                stats
            })),
            job_tx,
            share_rx,
            status_tx,
            request_id_counter: 10, // Start after handshake IDs
            current_difficulty: DEFAULT_SESSION_DIFFICULTY,
            extranonce1: Vec::new(),
            // W5.4: 0 is a sentinel meaning "not yet parsed from
            // mining.subscribe response". Real pool values are 1..=8 (see
            // is_valid_v1_extranonce2_size). parse_subscribe_result writes
            // the pool-provided value before the first job ever flows; any
            // path that reads this before then is a bug, asserted at the
            // build_work / format_extranonce2 sites below.
            extranonce2_size: 0,
            version_mask: 0,
            version_rolling_negotiated: false,
            current_pool_index: 0,
            target_basis: DifficultyTargetBasis::Pdiff1,
            last_job: None,
            delivered_jobs: VecDeque::with_capacity(MAX_DELIVERED_V1_JOBS),
            mining_state_announced: false,
            session_generation: 0,
            job_generation: 0,
            minimum_valid_job_generation: 0,
            work_control_tx,
            work_control_rx,
            subscription_work_domain: None,
            work_domains_by_namespace: HashMap::new(),
            failover_fsm: None,
            quota_scheduler,
            quota_rotation_flush_deadline: None,
            pending_submits: Vec::with_capacity(64),
            evicted_unanswered_at: None,
            retired_unresolved: 0,
            invalid_jobs: 0,
            capacity_rx: None,
            pending_reconnect: None,
            pending_share: None,
            nonce_dedup: NonceDedup::default(),
            donation_phase: phase,
            donation_cycle_start: Instant::now(),
            donation_user_duration: user_dur,
            donation_donation_duration: don_dur,
            donation_total_time_s: 0,
            donation_total_shares: 0,
            donation_pool_index: 0,
            user_split_enabled: split_enabled,
            user_split_cycle_start: Instant::now(),
            user_split_primary_duration: split_primary_duration,
            user_split_secondary_duration: split_secondary_duration,
            user_split_primary_bps: split_primary_bps,
            user_split_secondary_bps: split_secondary_bps,
            user_split_switch_count: 0,
            user_split_secondary_shares: 0,
            failover_switch_count: 0,
            last_failover_switch_reason: None,
            last_failover_failure_reason: None,
            last_failover_failure_pool_index: None,
            last_primary_failure_at: None,
            last_pending_submit_correlations_cleared: 0,
            pending_submit_dropped: 0,
            last_stale_jobs_flushed_on_switch: false,
            pool_switch_flush_pending: false,
            acceptance_tracker: crate::acceptance_tracker::AcceptanceTracker::new(),
            #[cfg(test)]
            test_pool_connections: None,
        }
    }

    /// Get a clone of the stats handle for external access.
    pub fn stats(&self) -> Arc<Mutex<StratumStats>> {
        Arc::clone(&self.stats)
    }

    /// H-04: build the quota pool-group scheduler from config, or `None`.
    ///
    /// `None` (no scheduler, legacy pool selection) unless BOTH:
    /// `routing_mode == "quota"` and at least two pools are configured.
    /// This is the N=1 degeneracy gate: a single-pool config gets the
    /// exact pre-quota behavior regardless of `routing_mode` (pinned by
    /// `quota_mode_single_pool_builds_no_scheduler` and the
    /// `n1_quota_mode_is_byte_identical_to_failover` mock-pool test).
    fn build_quota_scheduler(config: &StratumConfig) -> Option<QuotaScheduler> {
        if !config.routing_mode.eq_ignore_ascii_case("quota") {
            return None;
        }
        // The accounting mode is a CONSTRUCTION input (no hot-switch — the
        // accepted-count and submitted-work units are incomparable, so the
        // knob selects which fresh scheduler gets built here; daemon
        // validation refuses runtime changes). An invalid value refuses
        // quota routing entirely rather than silently mining under the
        // default law the operator did not choose.
        let accounting = match QuotaAccounting::parse(&config.quota_accounting) {
            Some(accounting) => accounting,
            None => {
                error!(
                    value = %config.quota_accounting,
                    "Invalid quota_accounting — must be 'accepted' or 'submitted_work'; \
                     routing_mode=quota refused; falling back to failover pool selection"
                );
                return None;
            }
        };
        // QR-03 (round-4 red team): a `pool2=None, pool3=Some` group would
        // build a two-weight scheduler whose index 1 carries pool3's quota
        // while `get_pool_config(1)` falls back to pool1 — mining pool1
        // under pool3's quota with fictional telemetry. The daemon refuses
        // this shape at config validation; the library refuses it too
        // (failover fallback with an error log) rather than mine a group
        // whose weights do not describe its connections.
        if config.pool2.is_none() && config.pool3.is_some() {
            error!(
                "Invalid quota pool group — pool3 is configured without pool2; \
                 quota slot indices must be contiguous. routing_mode=quota refused; \
                 falling back to failover pool selection"
            );
            return None;
        }
        let weights = crate::quota_scheduler::quota_weights_from_config(config);
        if weights.len() < 2 {
            return None;
        }
        match QuotaScheduler::new(
            &weights,
            Duration::from_secs(config.quota_rotation_min_interval_secs),
            Duration::from_secs(config.quota_dead_retry_secs),
        ) {
            Ok(scheduler) => Some(scheduler.with_accounting(accounting)),
            Err(error) => {
                // Unreachable through validated daemon configs; refuse
                // quota routing rather than mine with a broken group.
                error!(
                    %error,
                    weights = ?weights,
                    "Invalid quota pool group — routing_mode=quota refused; falling back to failover pool selection"
                );
                None
            }
        }
    }

    /// QUOTA-LIVENESS (round-4, 2026-11-05): mirror the scheduler snapshot
    /// into the dashboard-facing paired accounting telemetry. Called at
    /// every counter change (submit write charge, accept, reject) inside
    /// an already-held stats lock — the three columns (accepted, rejected,
    /// submitted work) are inseparable under `submitted_work` mode: a
    /// read-and-discard pool earns full service credit at 0 % conversion,
    /// and the operator must see that ratio without synthesizing anything.
    fn quota_telemetry_from_scheduler(&self) -> Option<QuotaGroupStatus> {
        self.quota_scheduler
            .as_ref()
            .map(|scheduler| quota_status_from_snapshot(scheduler.snapshot()))
    }

    /// H-04: evaluate a proactive quota rotation right now. `None` unless
    /// the scheduler is active, the session is a user-route session,
    /// and `rotation_due` fires. An indebted route starts an explicit drain
    /// even while verdicts overlap; waiting for a naturally empty ledger can
    /// starve every other pool under continuous submission pressure. Splitting the
    /// borrow this way keeps the check callable from both the
    /// submit-response path and the failover-watchdog tick.
    fn quota_rotation_decision_now(&self, is_donation: bool) -> Option<QuotaDecision> {
        if is_donation {
            return None;
        }
        let scheduler = self.quota_scheduler.as_ref()?;
        scheduler.rotation_due(self.current_pool_index, Instant::now())
    }

    /// Withdraw old-route work and stop admitting new submits, then collect
    /// every retained in-flight verdict on this same connection before switching.
    /// Previously evicted correlations retain their existing unresolved status.
    /// Socket/dispatcher waits use one absolute deadline; unrelated messages
    /// cannot renew it. Once observed, a verdict completes the existing bounded
    /// accounting path without being cancelled halfway through credit updates.
    async fn drain_for_quota_rotation(
        &mut self,
        conn: &mut StratumConnection,
        decision: QuotaDecision,
    ) -> Result<SessionEndReason, SessionError> {
        let mut retired = QuotaDrainRetirements {
            count: 0,
            pool_index: self.current_pool_index,
            session_generation: self.session_generation,
        };
        let deadline = self.submit_response_deadline().unwrap_or_else(|| {
            Instant::now()
                + Duration::from_secs(
                    self.config
                        .v1_policy
                        .submit_response_timeout_secs
                        .clamp(1, 600),
                )
        });
        self.quota_rotation_flush_deadline = Some(deadline);
        self.prepare_dispatcher_for_pool_switch();
        let dispatcher = self.job_tx.clone();
        let pause = dispatcher.send(JobTemplate::flush_only(self.current_difficulty));
        tokio::pin!(pause);
        loop {
            if self.share_rx.is_closed() {
                retired.drain_ready(&mut self.share_rx);
                self.flush_pending_submits_on_clean_stop(conn).await;
                return Ok(SessionEndReason::CleanStop);
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline.into()) => {
                    return Err(SessionError::DispatcherUnavailable);
                }
                result = &mut pause => {
                    result.map_err(|_| SessionError::DispatcherUnavailable)?;
                    self.last_stale_jobs_flushed_on_switch = true;
                    break;
                }
                share = self.share_rx.recv() => {
                    if let Some(share) = share {
                        retired.record(&share);
                    }
                }
            }
        }

        // Evicted on-wire correlations cannot be reconstructed. Their oldest
        // unanswered deadline still belongs to this session: wait/fault under
        // that same bound rather than claim a successful fully-drained switch.
        while !self.pending_submits.is_empty() || self.evicted_unanswered_at.is_some() {
            if self.share_rx.is_closed() {
                retired.drain_ready(&mut self.share_rx);
                self.flush_pending_submits_on_clean_stop(conn).await;
                return Ok(SessionEndReason::CleanStop);
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline.into()) => {
                    return Err(SessionError::SubmitResponseTimeout);
                }
                line = conn.read_line() => {
                    let line = line.map_err(SessionError::Connection)?
                        .ok_or(SessionError::Disconnected)?;
                    match parse_pool_message(&line) {
                        Ok(PoolMessage::Response { id, result, error }) => {
                            if self.handle_submit_response(id, result, error).await {
                                return Ok(SessionEndReason::Clean);
                            }
                        }
                        Ok(PoolMessage::Ping(id)) => {
                            tokio::time::timeout_at(deadline.into(), conn.write_line(&pong_response(id)))
                                .await.map_err(|_| SessionError::SubmitResponseTimeout)?
                                .map_err(SessionError::Connection)?;
                        }
                        Ok(PoolMessage::GetVersion(id)) => {
                            tokio::time::timeout_at(deadline.into(), conn.write_line(&version_response(id, USER_AGENT)))
                                .await.map_err(|_| SessionError::SubmitResponseTimeout)?
                                .map_err(SessionError::Connection)?;
                        }
                        // Notify/extranonce/version updates must not publish new
                        // work after the dispatcher was withdrawn for this drain.
                        // Pending metadata retains the exact old submitted header.
                        Ok(_) => {}
                        Err(error) => debug!(%error, "Ignoring malformed pool line during quota drain"),
                    }
                }
                share = self.share_rx.recv() => {
                    if let Some(share) = share {
                        retired.record(&share);
                    }
                }
            }
        }

        // Finite snapshot: sustained ASIC output cannot hold the transition
        // open. A racing old-generation candidate is still rejected by the
        // existing reconnect/handshake drain or next-session generation fence.
        retired.drain_ready(&mut self.share_rx);
        if self.share_rx.is_closed() {
            self.flush_pending_submits_on_clean_stop(conn).await;
            return Ok(SessionEndReason::CleanStop);
        }
        Ok(SessionEndReason::QuotaRotation {
            target: decision.pool_index,
            kind: decision.kind,
        })
    }

    /// A failed connection episode is itself an availability observation.
    /// Record it only when the outer loop is actually advancing away, not on
    /// every repeated mark-dead call or before a final ordinary retry/backoff.
    fn note_quota_failure_episode_closed(&mut self, now: Instant, is_donation: bool) {
        if is_donation {
            return;
        }
        if let Some(scheduler) = self.quota_scheduler.as_mut() {
            if !scheduler.is_live(self.current_pool_index) {
                scheduler.note_dead_probe(self.current_pool_index, now);
            }
        }
    }

    fn quota_watchdog_poll_interval(&self, base: Duration, is_donation: bool) -> Duration {
        let Some(scheduler) = self.quota_scheduler.as_ref().filter(|_| !is_donation) else {
            return base;
        };
        base.min(failover_watchdog_interval(
            scheduler.dead_retry_interval().as_secs().max(1),
            scheduler.rotation_min_interval().as_secs(),
            false,
        ))
    }

    /// Whether the operator opted into the SmartSwitch pool-failover FSM
    /// (`[stratum].smart_failover_enabled`). Proves the config toggle is
    /// threaded all the way to the live V1 client. **Telemetry/contract
    /// surface only** — the existing user-pool failover machinery is still
    /// the sole driver of pool selection regardless of this flag (the
    /// FSM-drives-selection promotion is Wave-H operator-soak gated). With
    /// the flag false (default) the runtime behavior is byte-identical to
    /// the pre-toggle daemon.
    pub fn smart_failover_enabled(&self) -> bool {
        self.config.smart_failover_enabled
    }

    /// G36 observe-only shadow: when the operator opted in
    /// (`[pool].smart_failover_enabled`), feed the LuxOS `PoolFailoverFsm` the
    /// `trigger` the existing failover logic is about to act on and LOG what the
    /// FSM WOULD decide — WITHOUT acting on it. Lets an operator compare the FSM's
    /// decisions against the shipped failover logic on a live soak before the
    /// soak-gated + operator-authorized Stage-B flip (see `pool_failover.rs` docs).
    /// No-op + zero allocation when the flag is off (the shipped default) → the
    /// failover path is byte-for-byte identical to today.
    ///
    /// SW-01 (2026-06-02): the FSM is CAPABLE of driving selection. When BOTH
    /// `[stratum].smart_failover_enabled` AND a drive arm (the
    /// `smart_failover_drive` config field OR the `DCENT_POOL_FAILOVER_FSM_DRIVE`
    /// env gate) are set, the FSM's recommended active pool index is applied to
    /// `current_pool_index`. Both arms default OFF, so the shipped daemon runs
    /// observe-only and the legacy backoff failover remains the sole driver until
    /// an operator soak (per `pool_failover.rs` Stage-B docs) authorizes the path.
    ///
    /// PSF-1 (2026-06-20) — KNOWN LIMITATION: in production this method is only
    /// ever called with same-pool triggers — `PoolInactivity` (no-notify) and
    /// `TooManyRejections` (reject-rate). Both classify as `reconnects_same_pool()`,
    /// so the FSM keeps its active index unchanged and the drive arm CANNOT advance
    /// the pool from here even when armed (it reconnects the SAME pool). The
    /// advancing triggers (`TcpConnectTimeout`/`IoError`/`AuthError`/`TlsError`) are
    /// produced by the connect/handshake-failure arm, which drives real failover via
    /// the legacy backoff loop and does NOT route through this method. So today the
    /// drive arm is observe-equivalent for pool *advancement*; do not rely on it to
    /// change pools until an advancing trigger is wired here (itself a soak-gated
    /// behavior change). Pinned by `fov6_production_triggers_do_not_advance_under_drive`.
    /// Whether the proactive stable-primary-return path (LuxOS/bosminer
    /// `smart_switch` parity) is armed. **Default-OFF, opt-in, config-gated** —
    /// requires BOTH `smart_failover_enabled` AND the `smart_failover_drive`
    /// drive arm, the same explicit "let smart failover actively change pools"
    /// gate the FSM-drive path already uses. With either off (the shipped
    /// default) the client only returns to the primary reactively — when the
    /// active backup itself faults AND the cool-down elapsed — exactly as today,
    /// so default behavior is byte-identical. When armed, the client also leaves
    /// a *healthy* backup to re-try a recovered higher-priority primary (matching
    /// competitors that fail back proactively), still bounded by the
    /// `primary_return_stability_secs` anti-flap window.
    fn proactive_primary_return_armed(&self) -> bool {
        self.config.smart_failover_enabled && self.config.smart_failover_drive
    }

    fn shadow_observe_failover(&mut self, trigger: LuxosFailoverTrigger) {
        if !self.config.smart_failover_enabled {
            return;
        }
        let active = self.current_pool_index;
        let pool_count = self.pool_count();
        let fsm = self.failover_fsm.get_or_insert_with(|| {
            let mut f = PoolFailoverFsm::new(LuxosPoolFailoverConfig::default(), pool_count);
            f.set_active(active);
            f
        });
        let action = shadow_failover_observe(fsm, active, trigger);

        // SW-01: resolve the index the FSM would make active — prefer the
        // action's explicit target, else the FSM's internally-advanced active
        // pool (NextPool/DropFromList advance inside the FSM and don't carry the
        // target in the action). Bounded to the configured pool count.
        let fsm_recommended = action
            .recommended_active_index()
            .or_else(|| fsm.active_pool())
            .filter(|&idx| idx < pool_count);

        // Drive needs `smart_failover_enabled` (checked above) AND a drive arm:
        // the `[stratum].smart_failover_drive` config field OR the
        // `DCENT_POOL_FAILOVER_FSM_DRIVE` env gate. Both default-OFF → the
        // shipped daemon stays observe-only and behaves byte-identically.
        let drive = self.config.smart_failover_drive || crate::pool_failover::fsm_drive_enabled();
        if drive {
            if let Some(target) = fsm_recommended {
                if target != active {
                    info!(
                        smart_failover = "drive",
                        from_pool_index = active,
                        to_pool_index = target,
                        trigger = ?trigger,
                        fsm_decided = ?action,
                        "PoolFailoverFsm DRIVE (armed via DCENT_POOL_FAILOVER_FSM_DRIVE) — \
                         applying FSM-recommended pool selection to current_pool_index"
                    );
                    self.current_pool_index = target;
                }
            }
            return;
        }

        info!(
            smart_failover = "shadow",
            active_pool_index = active,
            trigger = ?trigger,
            fsm_would_decide = ?action,
            fsm_would_select = ?fsm_recommended,
            "PoolFailoverFsm SHADOW (observe-only, NOT acted on) — logged for live \
             comparison vs the shipped failover logic before the soak-gated Stage-B flip"
        );
    }

    /// Return the owned channels/config so Auto mode can rebuild another client.
    pub async fn into_parts(
        mut self,
    ) -> (
        StratumConfig,
        mpsc::Sender<JobTemplate>,
        mpsc::Receiver<ValidShare>,
        mpsc::Sender<StratumStatus>,
    ) {
        if self.pool_switch_flush_pending {
            self.quota_rotation_flush_deadline = None;
            let _ = self.flush_dispatcher_for_pool_switch(false, None).await;
        }
        (self.config, self.job_tx, self.share_rx, self.status_tx)
    }

    fn log_disconnected_share_drop(phase: &str, dropped: u64, share: &ValidShare) {
        if dropped <= DISCONNECTED_SHARE_LOG_LIMIT {
            warn!(
                phase,
                job_id = %share.job_id,
                nonce = %share.nonce,
                ntime = %share.ntime,
                dropped,
                "Dropping share while disconnected to keep the mining pipeline flowing"
            );
        }
    }

    fn log_disconnected_share_summary(phase: &str, dropped: u64) {
        if dropped > 0 {
            warn!(
                phase,
                dropped, "Dropped shares while no Stratum session was active"
            );
        }
    }

    fn failover_status(
        &self,
        event: impl Into<String>,
        consecutive_failures: u32,
        backoff_ms: u64,
    ) -> PoolFailoverStatus {
        let configured_pool_count = self.pool_count();
        let active_pool = self.get_pool_config(self.current_pool_index);
        PoolFailoverStatus {
            enabled: configured_pool_count > 1,
            smart_failover_enabled: self.config.smart_failover_enabled,
            configured_pool_count,
            active_pool_index: self.current_pool_index,
            active_pool_priority: self.current_pool_index + 1,
            active_pool_url: active_pool.url,
            consecutive_failures,
            switch_count: self.failover_switch_count,
            last_switch_reason: self.last_failover_switch_reason.clone(),
            last_failure_reason: self.last_failover_failure_reason.clone(),
            last_failure_pool_index: self.last_failover_failure_pool_index,
            last_failure_pool_priority: self
                .last_failover_failure_pool_index
                .map(|index| index + 1),
            stale_jobs_flushed_on_switch: self.last_stale_jobs_flushed_on_switch,
            pending_submit_correlations_cleared: self.last_pending_submit_correlations_cleared,
            shares_unresolved: self.unresolved_share_count(),
            pending_submit_dropped: self.pending_submit_dropped,
            pending_share_preserved: self.pending_share.is_some(),
            backoff_ms,
            event: event.into(),
            telemetry_source: "stratum_v1_client".to_string(),
        }
    }

    /// W5.5: refresh donation route fields on the shared StratumStats.
    ///
    /// Called every time the client transitions into or out of a donation
    /// session, or swaps from primary to fallback within a donation window.
    /// The dashboard reads `stats.donating + stats.donation_active_url +
    /// stats.donation_active_worker + stats.donation_pool_index` together
    /// to render "Donating to D-Central primary" or "Donating via Braiins
    /// Pool fallback".
    async fn refresh_donation_stats(&self) {
        let donating = self.donation_phase == DonationPhase::Donation;
        let (url, worker, idx) = if donating {
            let cfg = self.donation_pool_config(self.donation_pool_index);
            (cfg.url, cfg.worker, self.donation_pool_index)
        } else {
            // Outside the donation window the route fields are cleared so
            // the dashboard never displays a stale donation pool name when
            // the operator is back on their own pool.
            (String::new(), String::new(), 0)
        };
        let mut stats = self.stats.lock().await;
        stats.donating = donating;
        stats.donation_active_url = url;
        // SW-08 (privacy): the donation worker can be a wallet-shaped string
        // (a payout address used as the Stratum username). `StratumStats` is
        // surfaced through REST / WebSocket / support bundles, so mask it at
        // the point it enters the shared stats — every downstream consumer then
        // gets the masked `<first6>…<last4>` form by construction. `mask_wallet`
        // passes through names shorter than 12 chars unchanged.
        stats.donation_active_worker = dcentrald_common::wallet_mask::mask_wallet(&worker);
        stats.donation_pool_index = idx;
    }

    /// Donation-observability lane: clone the current donation metrics
    /// snapshot off the shared stats and publish it on the status bus
    /// (`StratumStatus::DonationMetricsUpdated`). Pure observability —
    /// bounded by the same 100 ms delivery deadline as every other status
    /// event, and no consumer of it may change pool selection or timing.
    async fn send_donation_metrics_event(&self) {
        let snapshot = self.stats.lock().await.donation_metrics.clone();
        self.send_status(StratumStatus::DonationMetricsUpdated(snapshot))
            .await;
    }

    /// Donation-observability lane: record one actual donation phase switch
    /// (the `SessionEndReason::DonationSwitch` flip). `exited_window` is the
    /// pre-flip `is_donation` flag. Credits the donated time with the SAME
    /// semantics as the existing client accumulator (V1 credits the full
    /// nominal window on a planned exit) and — new — mirrors it onto
    /// `stats.donation_time_s`, which the V1 path never synced before (it
    /// stayed 0 forever; the V2 boundary already kept it fresh).
    async fn note_donation_phase_switch(&mut self, exited_window: bool) {
        let (to, reason, donated_delta) = if exited_window {
            (
                crate::types::DONATION_PHASE_USER,
                crate::types::DONATION_TRANSITION_CYCLE_COMPLETE,
                self.donation_donation_duration.as_secs(),
            )
        } else {
            (
                crate::types::DONATION_PHASE_DONATION,
                crate::types::DONATION_TRANSITION_CYCLE_BOUNDARY,
                0,
            )
        };
        let snapshot = {
            let mut stats = self.stats.lock().await;
            stats.donation_time_s = stats.donation_time_s.saturating_add(donated_delta);
            stats.donation_metrics.add_donated_seconds(donated_delta);
            stats.donation_metrics.note_phase_transition(to, reason);
            stats.donation_metrics.clone()
        };
        self.send_status(StratumStatus::DonationMetricsUpdated(snapshot))
            .await;
    }

    async fn send_failover_status(
        &self,
        event: impl Into<String>,
        consecutive_failures: u32,
        backoff_ms: u64,
    ) {
        let status = self.failover_status(event, consecutive_failures, backoff_ms);
        {
            let mut stats = self.stats.lock().await;
            stats.failover = status.clone();
            stats.active_pool_index = status.active_pool_index;
            stats.shares_unresolved = status.shares_unresolved;
            stats.pending_submit_dropped = status.pending_submit_dropped;
        }
        self.send_status(StratumStatus::PoolFailoverUpdated(status))
            .await;
    }

    fn active_user_split_pool_index(&self) -> usize {
        if !self.user_split_enabled {
            return self.current_pool_index;
        }

        let cycle_total = self.user_split_primary_duration + self.user_split_secondary_duration;
        if cycle_total.is_zero() {
            return 0;
        }

        let elapsed = self.user_split_cycle_start.elapsed();
        let cycle_elapsed_secs = elapsed.as_secs_f64() % cycle_total.as_secs_f64();
        let cycle_elapsed = Duration::from_secs_f64(cycle_elapsed_secs);
        if cycle_elapsed < self.user_split_primary_duration {
            0
        } else {
            1
        }
    }

    fn time_remaining_in_user_split_route(&self) -> Duration {
        if !self.user_split_enabled {
            return Duration::ZERO;
        }

        let cycle_total = self.user_split_primary_duration + self.user_split_secondary_duration;
        if cycle_total.is_zero() {
            return Duration::ZERO;
        }

        let elapsed = self.user_split_cycle_start.elapsed();
        let cycle_elapsed_secs = elapsed.as_secs_f64() % cycle_total.as_secs_f64();
        let cycle_elapsed = Duration::from_secs_f64(cycle_elapsed_secs);

        if cycle_elapsed < self.user_split_primary_duration {
            self.user_split_primary_duration
                .saturating_sub(cycle_elapsed)
        } else {
            let secondary_elapsed = cycle_elapsed.saturating_sub(self.user_split_primary_duration);
            self.user_split_secondary_duration
                .saturating_sub(secondary_elapsed)
        }
    }

    fn hashrate_split_status(&self, donation_override: bool) -> HashrateSplitStatus {
        let active_pool_index = if donation_override {
            0
        } else {
            self.active_user_split_pool_index()
        };
        let active_route = if !self.user_split_enabled {
            "disabled"
        } else if donation_override {
            "donation_override"
        } else if active_pool_index == 1 {
            "secondary"
        } else {
            "primary"
        };

        HashrateSplitStatus {
            enabled: self.user_split_enabled,
            active: self.user_split_enabled && !donation_override,
            active_route: active_route.to_string(),
            active_pool_index,
            active_pool_priority: active_pool_index + 1,
            primary_bps: self.user_split_primary_bps,
            secondary_bps: self.user_split_secondary_bps,
            cycle_duration_s: self.config.split_cycle_duration_s,
            cycle_remaining_s: if self.user_split_enabled && !donation_override {
                self.time_remaining_in_user_split_route().as_secs()
            } else {
                0
            },
            switch_count: self.user_split_switch_count,
            secondary_shares: self.user_split_secondary_shares,
            telemetry_source: "stratum_v1_client".to_string(),
        }
    }

    async fn send_hashrate_split_status(&self, donation_override: bool) {
        let status = self.hashrate_split_status(donation_override);
        {
            let mut stats = self.stats.lock().await;
            stats.hashrate_split = status.clone();
        }
        self.send_status(StratumStatus::HashrateSplitUpdated(status))
            .await;
    }

    fn pipeline_closed_and_drained(&self) -> bool {
        self.share_rx.is_closed() && self.share_rx.is_empty()
    }

    /// Drain stale disconnected shares while preserving normal connection
    /// progress. Only a closed AND empty channel is terminal; a live producer
    /// with a queued share must not turn this into a cancellation signal.
    async fn wait_disconnected_phase<F, T>(
        &mut self,
        operation: F,
        phase: &'static str,
    ) -> PipelinePhase<T>
    where
        F: std::future::Future<Output = T>,
    {
        tokio::pin!(operation);
        let mut dropped = 0u64;
        loop {
            if self.pipeline_closed_and_drained() {
                Self::log_disconnected_share_summary(phase, dropped);
                return PipelinePhase::PipelineStopped;
            }
            tokio::select! {
                result = &mut operation => {
                    Self::log_disconnected_share_summary(phase, dropped);
                    return if self.pipeline_closed_and_drained() {
                        // Drop a just-completed socket on the closure race.
                        PipelinePhase::PipelineStopped
                    } else {
                        PipelinePhase::Ready(result)
                    };
                }
                share = self.share_rx.recv() => {
                    match share {
                        Some(share) => {
                            dropped += 1;
                            Self::log_disconnected_share_drop(phase, dropped, &share);
                        }
                        None => {
                            Self::log_disconnected_share_summary(phase, dropped);
                            return PipelinePhase::PipelineStopped;
                        }
                    }
                }
            }
        }
    }

    fn retain_failed_submit(&mut self, share: ValidShare) {
        // The failed write may have sent zero bytes, a prefix, or the whole
        // request. No correlation was installed, so that attempt can never be
        // assigned a later reply. A future retry is a separate write attempt.
        self.retired_unresolved = self.retired_unresolved.saturating_add(1);
        self.pending_share = Some(PendingSubmit {
            share,
            transmission: PendingShareTransmission::WriteOutcomeUnknown,
        });
    }

    fn retire_held_share(&mut self, context: &'static str) -> Option<PendingShareTransmission> {
        let pending = self.pending_share.take()?;
        match pending.transmission {
            PendingShareTransmission::KnownUnsent => {
                warn!(
                    context,
                    job_id = %pending.share.job_id,
                    nonce = %pending.share.nonce,
                    "Retiring known-unsent share without a pool verdict"
                );
            }
            PendingShareTransmission::WriteOutcomeUnknown => {
                // Charged when the write failed; disposal must not charge it again.
                warn!(
                    context,
                    job_id = %pending.share.job_id,
                    nonce = %pending.share.nonce,
                    "Retiring held failed-write candidate; already-recorded wire outcome stays unresolved"
                );
            }
        }
        Some(pending.transmission)
    }

    /// A closed producer can still have buffered unsent candidates. Drain
    /// those before failover may discard the held write-outcome-unknown share.
    /// A live producer takes the existing reconnect path without waiting here.
    async fn stop_closed_disconnected_pipeline(&mut self) -> bool {
        if !self.share_rx.is_closed() {
            return false;
        }
        let stopped = self
            .wait_disconnected_phase(
                std::future::pending::<()>(),
                "closed pipeline after session",
            )
            .await;
        debug_assert!(matches!(stopped, PipelinePhase::PipelineStopped));
        self.note_disconnected_pipeline_stop().await;
        true
    }

    async fn note_disconnected_pipeline_stop(&mut self) {
        self.publish_terminal_pipeline_status("pipeline_stopped").await;
        info!("Share pipeline closed outside an authorized session; not reconnecting");
    }

    async fn publish_terminal_pipeline_status(&mut self, event: &'static str) {
        self.retire_held_share(event);
        let terminal = self.failover_status(event, 0, 0);
        let unresolved = self.unresolved_share_count();
        {
            let mut stats = self.stats.lock().await;
            stats.connected = false;
            stats.shares_unresolved = unresolved;
            stats.failover = terminal.clone();
        }
        // Prioritize the final accounting/held-share snapshot. Delivery remains
        // best effort when the consumer is full/closed, like the existing
        // terminal state notification; the shared stats are always updated.
        if let Err(error) = self
            .status_tx
            .try_send(StratumStatus::PoolFailoverUpdated(terminal))
        {
            debug!(%error, "Pool terminal accounting status not queued");
        }
        // Do not introduce an additional blocking status send here. This does
        // not bound the actor's other existing status sends or stats locks.
        if let Err(error) = self
            .status_tx
            .try_send(StratumStatus::StateChanged(StratumState::Disconnected))
        {
            debug!(%error, "Pool pipeline stopped; terminal status not queued");
        }
    }

    async fn connect_endpoint_with_share_drain(
        &mut self,
        endpoint: PoolEndpoint,
        timeout: Duration,
    ) -> Result<ConnectAttempt, ConnectionError> {
        #[cfg(test)]
        if let Some(connections) = self.test_pool_connections.as_mut() {
            let (host, stream) = connections.pop_front().expect("fixture connect attempt");
            assert_eq!(endpoint.host, host);
            let connection = stream.and_then(StratumConnection::from_test_stream);
            return match self
                .wait_disconnected_phase(std::future::ready(connection), "connect")
                .await
            {
                PipelinePhase::PipelineStopped => Ok(ConnectAttempt::PipelineStopped),
                PipelinePhase::Ready(result) => result.map(ConnectAttempt::Connected),
            };
        }
        let v1_line_cap = self.config.v1_max_inbound_line_bytes;
        let connect = StratumConnection::connect_endpoint(endpoint, timeout);
        match self.wait_disconnected_phase(connect, "connect").await {
            PipelinePhase::PipelineStopped => Ok(ConnectAttempt::PipelineStopped),
            PipelinePhase::Ready(result) => result.map(|mut conn| {
                conn.set_max_line_bytes(v1_line_cap);
                ConnectAttempt::Connected(conn)
            }),
        }
    }

    async fn wait_with_share_drain(&mut self, duration: Duration, phase: &'static str) -> bool {
        matches!(
            self.wait_disconnected_phase(tokio::time::sleep(duration), phase)
                .await,
            PipelinePhase::Ready(())
        )
    }

    /// Includes handshake writes, not just the response-reading loop. Dropping
    /// the operation on producer closure releases its mutable connection borrow.
    async fn write_handshake_or_pipeline_stop(
        &mut self,
        conn: &mut StratumConnection,
        line: &str,
    ) -> Result<bool, SessionError> {
        match self
            .wait_disconnected_phase(conn.write_line(line), "handshake write")
            .await
        {
            PipelinePhase::Ready(result) => result.map(|()| true).map_err(SessionError::Connection),
            PipelinePhase::PipelineStopped => Ok(false),
        }
    }

    // -----------------------------------------------------------------------
    // Donation time-switching helpers
    // -----------------------------------------------------------------------

    /// How much time remains in the current donation phase before switching.
    /// Returns Duration::ZERO when donation is disabled.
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

    /// Flip between User and Donation phases, log the transition.
    fn flip_donation_phase(&mut self) {
        match self.donation_phase {
            DonationPhase::User => {
                self.donation_phase = DonationPhase::Donation;
                self.donation_pool_index = 0;
                info!(
                    donation_pct = self.config.donation.percent,
                    duration_s = self.donation_donation_duration.as_secs(),
                    "Donation cycle: switching to D-Central donation pool for {}s \
                     ({:.1}% of hashrate). This is voluntary — disable in Settings.",
                    self.donation_donation_duration.as_secs(),
                    self.config.donation.percent,
                );
            }
            DonationPhase::Donation => {
                self.donation_phase = DonationPhase::User;
                self.donation_pool_index = 0;
                info!(
                    donated_total_s = self.donation_total_time_s,
                    donated_shares = self.donation_total_shares,
                    "Donation cycle complete: returning to user pool. \
                     Total donated this session: {}s, {} shares.",
                    self.donation_total_time_s,
                    self.donation_total_shares,
                );
            }
            DonationPhase::Disabled => {} // Should never be called
        }
    }

    /// Number of configured donation endpoints. This is separate from user-pool
    /// failover so the operator's pool priorities are never modified by
    /// donation routing.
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

    /// Build a PoolConfig for the donation pool from DonationConfig.
    fn donation_pool_config(&self, index: usize) -> PoolConfig {
        if index == 1 && self.donation_pool_count() > 1 {
            return PoolConfig {
                url: self.config.donation.fallback_pool_url.clone(),
                worker: self.config.donation.fallback_worker.clone(),
                password: self.config.donation.fallback_password.clone(),
                sv2_url: None,
                protocol: None,
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: None,
            };
        }

        PoolConfig {
            url: self.config.donation.pool_url.clone(),
            worker: self.config.donation.worker.clone(),
            password: self.config.donation.password.clone(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        }
    }

    async fn try_switch_to_donation_fallback(&mut self, reason: &str) -> bool {
        if self.donation_pool_index == 0 && self.donation_pool_count() > 1 {
            self.donation_pool_index = 1;
            // W1.4: donation fallback worker is a wallet address — mask it.
            warn!(
                reason,
                // TEL-1: the pool URL can carry `user:pass@` credentials —
                // sanitize before it reaches any log/syslog tunnel.
                fallback_pool = %crate::pool_api::sanitize_pool_url(&self.config.donation.fallback_pool_url),
                fallback_worker = %dcentrald_common::wallet_mask::mask_wallet(&self.config.donation.fallback_worker),
                "Primary donation pool unavailable; trying visible BraiinsPool donation fallback"
            );
            // Donation-observability lane: record the fallback transition
            // with the exact reason string the call site already passes
            // (pure counter/reason mirror — never changes the switch).
            let snapshot = {
                let mut stats = self.stats.lock().await;
                stats.donation_metrics.note_fallback(reason);
                stats.donation_metrics.clone()
            };
            self.send_status(StratumStatus::DonationMetricsUpdated(snapshot))
                .await;
            true
        } else {
            false
        }
    }

    async fn resume_user_pool_after_donation_failure(&mut self) {
        self.donation_phase = DonationPhase::User;
        self.donation_pool_index = 0;
        self.donation_cycle_start = Instant::now();
        // Donation-observability lane: the resume is a real observable
        // transition (donation endpoint failed with no usable fallback).
        let snapshot = {
            let mut stats = self.stats.lock().await;
            stats.donation_metrics.note_phase_transition(
                crate::types::DONATION_PHASE_USER,
                crate::types::DONATION_TRANSITION_RESUME_AFTER_FAILURE,
            );
            stats.donation_metrics.clone()
        };
        self.send_status(StratumStatus::DonationMetricsUpdated(snapshot))
            .await;
    }

    /// Run the client forever. This is the main entry point — spawn as a Tokio task.
    ///
    /// The client will:
    /// 1. Connect to pools in priority order
    /// 2. Perform handshake
    /// 3. Enter the mining loop
    /// 4. Reconnect with backoff on disconnect
    /// 5. Switch between user pool and donation pool based on time
    pub async fn run(mut self) {
        self.run_loop(None, V1DeadlineMode::AutoSv2Retry).await;
    }

    /// Run V1 fallback until Auto mode should retry SV2.
    pub async fn run_until_sv2_retry(mut self, retry_after: Duration) -> Self {
        self.run_loop(Some(retry_after), V1DeadlineMode::AutoSv2Retry)
            .await;
        self
    }

    /// Run the V1 backup ladder until the DATUM fallback client should
    /// retry the DATUM primary (Z4 lane D3). The DATUM→V1 bridge
    /// (`datum/ladder.rs`) hands the whole channel trio here; the stint
    /// runs the ordinary pool ladder (rotation, backoff, donation
    /// slicing unchanged) for `stint`, then returns the client for
    /// parts reclamation — the exact `run_until_sv2_retry` shape.
    pub async fn run_until_datum_retry(mut self, stint: Duration) -> Self {
        self.run_loop(Some(stint), V1DeadlineMode::DatumRetry).await;
        self
    }

    /// Run exactly one bounded donation-window slice, then return the
    /// client (v2 donation parity: the SV2 client hands the mining pipeline
    /// to this dedicated V1 client for the donation window; donation
    /// endpoints are Stratum V1 by design). The caller keeps the cycle
    /// math — donation is expected to be DISABLED in this client's config.
    pub async fn run_donation_slice(self, window: Duration) -> Self {
        self.run_donation_slice_with_outcome(window).await.0
    }

    pub(crate) async fn run_donation_slice_with_outcome(
        mut self,
        window: Duration,
    ) -> (Self, V1RunEnd) {
        info!(
            window_s = window.as_secs(),
            "Donation window: mining the donation route over Stratum V1 for {}s",
            window.as_secs()
        );
        let end = self
            .run_loop(Some(window), V1DeadlineMode::DonationSlice)
            .await;
        info!("Donation window slice ended — returning control to the SV2 client");
        (self, end)
    }

    async fn run_loop(
        &mut self,
        sv2_retry_after: Option<Duration>,
        deadline_mode: V1DeadlineMode,
    ) -> V1RunEnd {
        let deadline = sv2_retry_after.map(|delay| Instant::now() + delay);
        loop {
            let end = self.run_ladder(deadline, deadline_mode).await;
            if end == V1RunEnd::DeadlineElapsed
                && self.pool_switch_flush_pending
                && self.quota_rotation_flush_deadline.take().is_some()
                && deadline.is_none_or(|end| Instant::now() < end)
            {
                // The old quota stint is over. Retry its outstanding flush before
                // creating another session, retaining the caller's absolute deadline.
                continue;
            }
            return end;
        }
    }

    async fn run_ladder(
        &mut self,
        sv2_retry_deadline: Option<Instant>,
        deadline_mode: V1DeadlineMode,
    ) -> V1RunEnd {
        if self.pipeline_closed_and_drained() {
            self.note_disconnected_pipeline_stop().await;
            return V1RunEnd::PipelineClosed;
        }
        let mut backoff = Backoff::new();
        let pool_count = self.pool_count();
        if self.pool_switch_flush_pending {
            if let Err(end) = self.flush_dispatcher_for_pool_switch(false, sv2_retry_deadline).await {
                return end;
            }
        }

        // W1.4: worker is the operator's wallet address on Stratum V1 — mask it.
        info!(
            pool_count,
            // TEL-1: pool URL may embed `user:pass@` — sanitize on every surface.
            primary_pool = %crate::pool_api::sanitize_pool_url(&self.config.pool1.url),
            worker = %dcentrald_common::wallet_mask::mask_wallet(&self.config.pool1.worker),
            version_rolling = self.config.version_rolling,
            hash_on_disconnect_legacy_flag = self.config.hash_on_disconnect,
            hash_on_disconnect_policy = %self.config.hash_on_disconnect_policy(),
            "Stratum V1 client starting — connecting to pool to receive mining jobs and submit shares (hash-on-disconnect policy is keep_last_job; the legacy bool is a log note, not a LuxOS work-cut)"
        );

        if self.config.version_rolling {
            info!("ASICBoost (BIP320/BIP310 version rolling) is ENABLED — mask 0x1FFFE000; not a +20% hashrate product claim");
        }

        self.send_failover_status("startup", backoff.attempt(), 0)
            .await;
        self.send_hashrate_split_status(false).await;

        // Log donation configuration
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
                    // TEL-1: donation pool URLs can carry `user:pass@` — sanitize.
                    donation_pool = %crate::pool_api::sanitize_pool_url(&self.config.donation.pool_url),
                    donation_fallback_enabled = self.config.donation.fallback_enabled,
                    donation_fallback_pool = %crate::pool_api::sanitize_pool_url(&self.config.donation.fallback_pool_url),
                    "Donation enabled: {:.1}% — mining on user pool for {}s, \
                     then donation pool for {}s per {}-second cycle. \
                     This is voluntary — fully configurable, fully disableable in Settings.",
                    self.config.donation.percent,
                    self.donation_user_duration.as_secs(),
                    self.donation_donation_duration.as_secs(),
                    self.config.donation.cycle_duration_s,
                );
            }
        }

        // Donation-observability lane: publish the baseline metrics snapshot
        // (config descriptor + current phase) so the readout exists before
        // the first transition. The V2 donation interlude's inner client also
        // passes through here with donation DISABLED; its status pump
        // suppresses this event so the outer client's snapshot is never
        // clobbered.
        self.send_donation_metrics_event().await;

        if self.user_split_enabled {
            info!(
                primary_pct = self.user_split_primary_bps as f32 / 100.0,
                secondary_pct = self.user_split_secondary_bps as f32 / 100.0,
                cycle_s = self.config.split_cycle_duration_s,
                primary_s = self.user_split_primary_duration.as_secs(),
                secondary_s = self.user_split_secondary_duration.as_secs(),
                // TEL-1: pool URLs may carry `user:pass@` — sanitize both.
                primary_pool = %crate::pool_api::sanitize_pool_url(&self.config.pool1.url),
                secondary_pool = %crate::pool_api::sanitize_pool_url(
                    self.config.pool2.as_ref().map(|pool| pool.url.as_str()).unwrap_or("unconfigured")
                ),
                "User hashrate split enabled: {:.2}% pool #1 / {:.2}% pool #2 using V1 time-sliced routing",
                self.user_split_primary_bps as f32 / 100.0,
                self.user_split_secondary_bps as f32 / 100.0,
            );
        } else if self
            .config
            .routing_mode
            .eq_ignore_ascii_case("weighted_split")
        {
            warn!(
                primary_bps = self.user_split_primary_bps,
                secondary_bps = self.user_split_secondary_bps,
                "User hashrate split was requested but not activated; falling back to normal failover routing"
            );
        }

        loop {
            if self.pipeline_closed_and_drained() {
                self.note_disconnected_pipeline_stop().await;
                return V1RunEnd::PipelineClosed;
            }

            if let Some(deadline) = sv2_retry_deadline {
                if Instant::now() >= deadline {
                    match deadline_mode {
                        V1DeadlineMode::AutoSv2Retry => info!(
                            "Auto mode: V1 fallback window expired, returning control to SV2"
                        ),
                        V1DeadlineMode::DonationSlice => info!(
                            "Donation window elapsed, returning control to the SV2 client"
                        ),
                        V1DeadlineMode::DatumRetry => info!(
                            "DATUM fallback stint elapsed, returning control to the DATUM transport"
                        ),
                    }
                    return V1RunEnd::DeadlineElapsed;
                }
            }

            // Determine which pool to connect to based on donation and user split routing.
            let donation_active = self.donation_phase == DonationPhase::Donation;
            let active_user_pool_index = if self.user_split_enabled {
                self.active_user_split_pool_index()
            } else {
                self.current_pool_index
            };
            let (pool, is_donation, active_pool_index) = if donation_active {
                (
                    self.donation_pool_config(self.donation_pool_index),
                    true,
                    active_user_pool_index,
                )
            } else {
                (
                    self.get_pool_config(active_user_pool_index),
                    false,
                    active_user_pool_index,
                )
            };
            // W5.5: keep stats donation-route fields fresh on every loop
            // tick so the dashboard can render the active donation route
            // (primary D-Central or the visible Braiins fallback) without
            // waiting for a phase-flip event. Cheap: one mutex acquire.
            self.refresh_donation_stats().await;

            // Calculate remaining time in active route phases for session timers.
            let donation_phase_remaining = self.time_remaining_in_phase();
            let user_split_remaining = if !is_donation && self.user_split_enabled {
                self.time_remaining_in_user_split_route()
            } else {
                Duration::ZERO
            };

            // BUG FIX (2026-04-11): Check for pool-directed reconnect target first.
            // pending_reconnect is set when a pool sends client.reconnect with a
            // specific host:port. take() consumes it — subsequent iterations
            // fall back to normal pool rotation.
            let endpoint = if let Some((h, p, tls)) = self.pending_reconnect.take() {
                // SW-09: preserve the originating session's TLS flag. A TLS pool
                // that sends `client.reconnect` must keep encryption on the
                // redirected connection — the prior hardcoded `tls: false` here
                // silently downgraded a TLS pool to plaintext on every reconnect.
                info!(host = %h, port = p, tls, "Using pool-directed reconnect target");
                pool_directed_reconnect_endpoint(h, p, tls)
            } else {
                match parse_pool_endpoint(&pool.url) {
                    Ok(endpoint) => endpoint,
                    Err(e) => {
                        error!(
                            %e,
                            // TEL-1: a malformed URL can still carry `user:pass@` — sanitize.
                            url = %crate::pool_api::sanitize_pool_url(&pool.url),
                            "Invalid pool URL — format should be 'stratum+tcp://hostname:port' (e.g., stratum+tcp://solo.ckpool.org:3333)"
                        );
                        if is_donation {
                            if self
                                .try_switch_to_donation_fallback("invalid_donation_pool_url")
                                .await
                            {
                                continue;
                            }
                            // Donation pool URL invalid — return to user pool, no penalty
                            warn!("Donation pool URL invalid — resuming user pool mining");
                            self.resume_user_pool_after_donation_failure().await;
                            continue;
                        }
                        if !self.user_split_enabled {
                            // Try next user pool
                            self.current_pool_index = (self.current_pool_index + 1) % pool_count;
                        }
                        if !self
                            .wait_with_share_drain(Duration::from_secs(1), "invalid pool url")
                            .await
                        {
                            self.note_disconnected_pipeline_stop().await;
                            return V1RunEnd::PipelineClosed;
                        }
                        continue;
                    }
                }
            };
            let host = endpoint.host.clone();
            let port = endpoint.port;
            // SW-09: capture the TLS flag before `endpoint` is moved into the
            // connect call, so a pool-directed `client.reconnect` can preserve
            // this session's transport security on the redirected connection.
            let session_tls = endpoint.tls;

            // Attempt connection
            if is_donation {
                info!(
                    host = %host, port, tls = endpoint.tls,
                    phase_remaining_s = donation_phase_remaining.as_secs(),
                    "Connecting to donation pool {}:{} for {}s",
                    host, port, donation_phase_remaining.as_secs(),
                );
                self.send_status(StratumStatus::StateChanged(StratumState::Donating))
                    .await;
                self.send_hashrate_split_status(true).await;
            } else {
                // W1.4: mask wallet-shaped worker.
                info!(
                    pool_index = active_pool_index,
                    host = %host,
                    port,
                    tls = endpoint.tls,
                    worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
                    split_route = self.user_split_enabled,
                    split_remaining_s = user_split_remaining.as_secs(),
                    "Connecting to pool {}:{} (pool #{}) — establishing TCP socket for Stratum JSON-RPC",
                    host, port, active_pool_index + 1,
                );
                self.send_status(StratumStatus::StateChanged(StratumState::Connecting))
                    .await;
                self.send_hashrate_split_status(false).await;
            }

            let user_failure_reason: String;
            // POOL-FAILOVER FAST-ADVANCE (2026-08-16, R2): tracks whether THIS
            // session ended on an EXPLICIT "this pool is bad" watchdog signal —
            // `NoNotifyTimeout` (no `mining.notify` for the whole configured
            // window) or `HighRejectRate` (opt-in reject-rate breach). Such a
            // session already spent a full configured window proving the pool is
            // bad, so a SINGLE one justifies advancing the pool (see the
            // fast-advance gate below). Hoisted out of the `Ok(conn)` arm so it
            // is readable at the pool-switch decision; stays `false` for connect
            // errors and every ordinary fault.
            let mut session_ended_in_failover_signal = false;

            match self
                .connect_endpoint_with_share_drain(endpoint, CONNECT_TIMEOUT)
                .await
            {
                Ok(ConnectAttempt::PipelineStopped) => {
                    self.note_disconnected_pipeline_stop().await;
                    return V1RunEnd::PipelineClosed;
                }
                Ok(ConnectAttempt::Connected(conn)) => {
                    // POOL-1: snapshot both the job AND accepted-share counters
                    // before the session so we can later tell a genuinely healthy
                    // session (accepted a share, or stayed up) apart from a sick
                    // primary that delivers one job then drops.
                    let (jobs_before_session, shares_accepted_before_session) = {
                        let stats = self.stats.lock().await;
                        (stats.jobs_received, stats.shares_accepted)
                    };
                    let session_started_at = Instant::now();
                    let session_result = self
                        .run_session(
                            conn,
                            &pool,
                            SessionContext {
                                donation_phase_remaining,
                                user_split_remaining,
                                is_donation,
                                active_pool_index,
                                sv2_retry_remaining: sv2_retry_deadline.map(|deadline| {
                                    deadline.saturating_duration_since(Instant::now())
                                }),
                            },
                        )
                        .await;

                    self.last_pending_submit_correlations_cleared = self
                        .clear_orphaned_pending_submits(if is_donation {
                            "donation_session_end"
                        } else {
                            "user_session_end"
                        });
                    // A closed producer cannot use another pool session to
                    // resolve a write-failed candidate. Retire it explicitly
                    // before ordinary failover may discard stale pending work.
                    if !matches!(&session_result, Ok(SessionEndReason::CleanStop))
                        && self.stop_closed_disconnected_pipeline().await
                    {
                        return V1RunEnd::PipelineClosed;
                    }
                    let session_uptime = session_started_at.elapsed();
                    let (session_delivered_work, session_accepted_share) = {
                        let mut stats = self.stats.lock().await;
                        stats.shares_unresolved = self.unresolved_share_count();
                        stats.pending_submit_dropped = self.pending_submit_dropped;
                        (
                            stats.jobs_received > jobs_before_session,
                            stats.shares_accepted > shares_accepted_before_session,
                        )
                    };
                    // POOL-1: only zero the reconnect backoff when the session was
                    // actually HEALTHY — it delivered work AND either landed an
                    // accepted share or stayed connected past the handshake/settle
                    // window. Merely receiving one job is not enough: a primary
                    // that delivers one notify then drops would otherwise reset the
                    // counter on every reconnect and the `attempt() >= 3` failover
                    // gate could never trip, stranding the miner on a broken pool.
                    // A genuinely healthy primary still resets (it submits shares
                    // and/or stays up), so normal reconnect/failover is unchanged.
                    //
                    // POOL-FAILOVER FIX (2026-08-16): a session that ended because
                    // the no-notify watchdog fired (`NoNotifyTimeout`) or the
                    // reject-rate watchdog fired (`HighRejectRate`) is an EXPLICIT
                    // "this pool is bad" signal and must NEVER count as healthy —
                    // regardless of how long it stayed connected. Before this fix a
                    // stalled-but-connected pool (delivers one job, then goes silent
                    // for the whole `no_notify_failover_secs` window) produced a
                    // session whose uptime (>= the window, which in production is far
                    // longer than `SESSION_HEALTHY_UPTIME`) tripped the "stayed up"
                    // branch and reset the backoff EVERY cycle — so `attempt() >= 3`
                    // never fired and the client never failed over to the backup.
                    // The no-notify and reject-rate features ended the session but
                    // could not switch pools. Excluding those two failover signals
                    // from "healthy" is what lets the failure counter accumulate to a
                    // real cutover. Ordinary disconnects on a genuinely healthy pool
                    // (accepted shares / long clean uptime) still reset as before.
                    session_ended_in_failover_signal = matches!(
                        session_result,
                        Err(SessionError::NoNotifyTimeout)
                            | Err(SessionError::HighRejectRate)
                            | Err(SessionError::SubmitResponseTimeout)
                            | Err(SessionError::InvalidJobLimit)
                    );
                    let healthy_uptime = SESSION_HEALTHY_UPTIME;
                    #[cfg(test)]
                    let healthy_uptime = if self.test_pool_connections.is_some() {
                        PRODUCTION_SESSION_HEALTHY_UPTIME
                    } else {
                        healthy_uptime
                    };
                    let session_was_healthy = session_delivered_work
                        && !session_ended_in_failover_signal
                        && (session_accepted_share || session_uptime >= healthy_uptime);
                    if !is_donation && session_was_healthy {
                        backoff.reset();
                    }

                    // H-04 quota pool group: any session that delivered
                    // work proves its pool alive — this is the recovery
                    // event (a previously-dead pool rejoins the live set;
                    // its accrued service deficit then makes it the next
                    // rotation target, so a recovered pool resumes per its
                    // quota). Delivered-work-only: a session that faulted
                    // before the first notify leaves dead state intact.
                    if !is_donation && session_delivered_work {
                        if let Some(scheduler) = self.quota_scheduler.as_mut() {
                            scheduler.mark_alive(active_pool_index);
                        }
                    }

                    match session_result {
                        Ok(SessionEndReason::DonationSwitch) => {
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            // Timer fired — flip phase and reconnect immediately
                            if is_donation {
                                // Track time spent on donation pool
                                self.donation_total_time_s +=
                                    self.donation_donation_duration.as_secs();
                            }
                            self.flip_donation_phase();
                            // W5.5: keep the stats donation-route fields in
                            // lockstep with phase flips so the dashboard
                            // surface never lags the actual session.
                            self.refresh_donation_stats().await;
                            // Donation-observability lane: record the actual
                            // transition (+ donated-time credit, same nominal
                            // semantics as the accumulator above; this also
                            // closes the never-synced stats.donation_time_s
                            // gap on the V1 path).
                            self.note_donation_phase_switch(is_donation).await;
                            let donation_now_active =
                                self.donation_phase == DonationPhase::Donation;
                            // W5.5: pull the active route from the donation
                            // config rather than re-resolving so the event
                            // stays consistent with refresh_donation_stats.
                            let (route_url, route_worker, route_idx) = if donation_now_active {
                                let cfg = self.donation_pool_config(self.donation_pool_index);
                                (cfg.url, cfg.worker, self.donation_pool_index)
                            } else {
                                (String::new(), String::new(), 0)
                            };
                            self.send_status(StratumStatus::DonationStateChanged {
                                active: donation_now_active,
                                percent: self.config.donation.percent,
                                cycle_remaining_s: self.time_remaining_in_phase().as_secs(),
                                active_url: route_url,
                                active_worker: route_worker,
                                pool_index: route_idx,
                            })
                            .await;
                            self.send_hashrate_split_status(
                                self.donation_phase == DonationPhase::Donation,
                            )
                            .await;
                            continue; // No backoff on donation switch
                        }
                        Ok(SessionEndReason::UserSplitSwitch) => {
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(false, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.user_split_switch_count =
                                self.user_split_switch_count.saturating_add(1);
                            self.send_hashrate_split_status(false).await;
                            continue; // No backoff on planned user split switch
                        }
                        Ok(SessionEndReason::QuotaRotation { target, kind }) => {
                            // H-04 quota pool group (2026-11-04): a PLANNED
                            // switch decided by the share-quota scheduler —
                            // either a fairness rotation off a healthy but
                            // over-served pool, or a retry probe of the most
                            // under-served (possibly recovered) dead pool.
                            // Same clean-jobs discipline as every other pool
                            // switch: flush the dispatcher so the engine's
                            // next job comes from the new pool's notify, then
                            // reconnect immediately with a clean backoff. A
                            // failed probe simply re-enters the ordinary
                            // failure path (which re-selects the most
                            // under-served live pool), so this can never
                            // tight-loop.
                            // The quota drain already withdrew dispatcher work
                            // and completed old-route verdict accounting. Do not
                            // add an unbounded second flush after that deadline.
                            if self.stop_closed_disconnected_pipeline().await {
                                return V1RunEnd::PipelineClosed;
                            }
                            self.failover_switch_count =
                                self.failover_switch_count.saturating_add(1);
                            self.last_failover_switch_reason = Some(match kind {
                                QuotaDecisionKind::DeadPoolProbe => {
                                    "quota_dead_pool_probe".to_string()
                                }
                                _ => "quota_rotation".to_string(),
                            });
                            if let Some(scheduler) = self.quota_scheduler.as_mut() {
                                let now = Instant::now();
                                scheduler.note_rotation(now);
                                if kind == QuotaDecisionKind::DeadPoolProbe {
                                    scheduler.note_dead_probe(target, now);
                                }
                            }
                            let target_display = crate::pool_api::sanitize_pool_url(
                                &self.get_pool_config(target).url,
                            );
                            info!(
                                old_pool = self.current_pool_index + 1,
                                new_pool = target + 1,
                                new_url = %target_display,
                                decision = ?kind,
                                "Quota pool group: planned switch to pool #{} ({}) —                                  scheduler serving the most under-served pool by share quota",
                                target + 1, target_display,
                            );
                            self.current_pool_index = target;
                            backoff.reset();
                            self.send_failover_status("pool_switch", backoff.attempt(), 0)
                                .await;
                            self.send_hashrate_split_status(false).await;
                            continue; // No failure backoff on a planned quota switch
                        }
                        Ok(SessionEndReason::PrimaryReturnDue) => {
                            // Proactive stable-primary-return (drive-armed smart
                            // failover). This is a PLANNED upgrade to a healthier,
                            // higher-priority pool — not a failure — so it flushes
                            // stale work, switches selection to the primary (pool
                            // #1), and reconnects immediately with a clean backoff,
                            // exactly like a donation/split switch. If the primary
                            // is in fact still down, the normal connect-failure
                            // failover re-arms the cool-down and rotates back to a
                            // backup, so this can never tight-loop.
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.current_pool_index = 0;
                            self.failover_switch_count =
                                self.failover_switch_count.saturating_add(1);
                            self.last_failover_switch_reason =
                                Some("proactive_primary_return".to_string());
                            // We have acted on the cool-down; clear its arm so the
                            // proactive return can't immediately re-fire. A fresh
                            // primary failure re-arms it via the `attempt() >= 3`
                            // block below.
                            self.last_primary_failure_at = None;
                            backoff.reset();
                            self.send_failover_status("pool_switch", backoff.attempt(), 0)
                                .await;
                            self.send_hashrate_split_status(false).await;
                            continue; // No failure backoff on a planned primary return
                        }
                        Ok(SessionEndReason::Extranonce2Exhausted {
                            generation,
                            extranonce2_size,
                        }) => {
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.send_status(StratumStatus::StateChanged(
                                StratumState::Disconnected,
                            ))
                            .await;
                            {
                                let mut stats = self.stats.lock().await;
                                stats.connected = false;
                            }
                            info!(
                                session_generation = generation.session,
                                job_generation = generation.job,
                                extranonce2_size,
                                "Finite V1 work domain consumed; stale ledgers flushed and socket closed before resubscribe"
                            );
                            if !self
                                .wait_with_share_drain(
                                    Duration::from_millis(100),
                                    "extranonce2 exhaustion resubscribe",
                                )
                                .await
                            {
                                self.note_disconnected_pipeline_stop().await;
                                return V1RunEnd::PipelineClosed;
                            }
                            continue;
                        }
                        Ok(SessionEndReason::WorkIdentityReset { reason }) => {
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.send_status(StratumStatus::StateChanged(
                                StratumState::Disconnected,
                            ))
                            .await;
                            {
                                let mut stats = self.stats.lock().await;
                                stats.connected = false;
                            }
                            info!(
                                reason,
                                "V1 work-identity guard requested reset; stale ledgers flushed \
                                 and socket closed before immediate resubscribe"
                            );
                            if !self
                                .wait_with_share_drain(
                                    Duration::from_millis(100),
                                    "work identity reset resubscribe",
                                )
                                .await
                            {
                                self.note_disconnected_pipeline_stop().await;
                                return V1RunEnd::PipelineClosed;
                            }
                            continue;
                        }
                        Ok(SessionEndReason::Clean) => {
                            user_failure_reason = "session_clean_end".to_string();
                            info!(
                                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                "Pool session ended cleanly — will reconnect"
                            );
                        }
                        Ok(SessionEndReason::CleanStop) => {
                            // A handshake stop can still hold the candidate from
                            // an earlier failed write; it has no new correlation.
                            self.note_disconnected_pipeline_stop().await;
                            info!(
                                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                "Pool session ended on daemon clean-stop after submit flush — not reconnecting"
                            );
                            return V1RunEnd::PipelineClosed;
                        }
                        Ok(SessionEndReason::AutoRetrySv2) => {
                            user_failure_reason = "auto_retry_sv2".to_string();
                            match deadline_mode {
                                V1DeadlineMode::AutoSv2Retry => info!(
                                    pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                    "Auto mode: leaving V1 fallback to retry preferred SV2 endpoint"
                                ),
                                V1DeadlineMode::DonationSlice => {
                                    self.stats.lock().await.connected = false;
                                    info!("Donation session ended as the window elapsed mid-session");
                                    return V1RunEnd::DeadlineElapsed;
                                }
                                V1DeadlineMode::DatumRetry => info!(
                                    pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                    "DATUM fallback stint ended mid-session; retrying the DATUM primary"
                                ),
                            }
                        }
                        Ok(SessionEndReason::Reconnect {
                            host,
                            port,
                            wait_seconds,
                        }) => {
                            // BUG FIX (2026-04-11): Honor pool-directed reconnect target.
                            // Store the requested endpoint; the next loop iteration
                            // will use it instead of the configured pool URL.
                            info!(
                                host = %host, port, wait_seconds,
                                "Honoring pool-directed reconnect to {}:{}", host, port,
                            );
                            // SEC: rate-floor pool-directed reconnects. A hostile /
                            // compromised / MITM plaintext pool can answer every
                            // handshake with `client.reconnect [attacker_host, port]`
                            // and omit `wait_seconds` (=> 0); the old `backoff.reset()`
                            // + immediate `continue` was an unthrottled reconnect storm
                            // to an attacker-chosen host — a remotely-triggerable mining
                            // outage. Wait at least the current backoff step (100 ms
                            // floor / 60 s cap, jittered) OR the pool's requested wait,
                            // whichever is longer, and do NOT reset backoff — so
                            // repeated redirects back off geometrically. `next_delay()`
                            // advances the counter; backoff is reset elsewhere only
                            // after a session proves healthy, so a legitimate single
                            // reconnect still proceeds within ~one backoff step.
                            let floor = backoff.next_delay();
                            let wait = reconnect_wait_floor(wait_seconds, floor);
                            if !self
                                .wait_with_share_drain(wait, "pool-directed reconnect")
                                .await
                            {
                                self.note_disconnected_pipeline_stop().await;
                                return V1RunEnd::PipelineClosed;
                            }
                            // SW-09: carry the originating session's TLS flag so a
                            // TLS pool isn't downgraded to plaintext on reconnect.
                            self.pending_reconnect = Some((host, port, session_tls));
                            continue;
                        }
                        Err(SessionError::AuthorizationFailed(ref reason)) => {
                            user_failure_reason = "authorization_failed".to_string();
                            if is_donation {
                                if self
                                    .try_switch_to_donation_fallback(
                                        "donation_authorization_failed",
                                    )
                                    .await
                                {
                                    continue;
                                }
                                error!(
                                    reason = %reason,
                                    "Donation pool rejected credentials — disabling donation for this session. \
                                     User mining continues normally."
                                );
                                self.donation_phase = DonationPhase::Disabled;
                                // Donation-observability lane: the revocation
                                // is a real observable transition
                                // (Donation->Disabled for the rest of the
                                // session).
                                {
                                    let mut stats = self.stats.lock().await;
                                    stats.donation_metrics.note_phase_transition(
                                        crate::types::DONATION_PHASE_DISABLED,
                                        crate::types::DONATION_TRANSITION_AUTH_REVOKED,
                                    );
                                }
                                self.send_donation_metrics_event().await;
                                continue;
                            }
                            // W1.4: mask wallet-shaped worker even on auth-fail
                            // path — the failure message itself can ride syslog
                            // tunnels and we don't want the full address there.
                            error!(
                                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                worker = %dcentrald_common::wallet_mask::mask_wallet(&pool.worker),
                                reason = %reason,
                                "Pool REJECTED our worker credentials. For solo mining pools, the worker name must be a valid bitcoin address. For regular pools, check your account settings."
                            );
                        }
                        Err(SessionError::HandshakeTimeout) => {
                            user_failure_reason = "handshake_timeout".to_string();
                            if is_donation {
                                if self
                                    .try_switch_to_donation_fallback("donation_handshake_timeout")
                                    .await
                                {
                                    continue;
                                }
                                warn!(
                                    "Donation pool handshake timed out — resuming user pool mining"
                                );
                                self.resume_user_pool_after_donation_failure().await;
                                continue;
                            }
                            warn!(
                                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                "Pool handshake timed out after 30s — the pool server may be overloaded or not responding. Will try next pool."
                            );
                        }
                        Err(e) => {
                            user_failure_reason = format!("session_error:{}", e);
                            if is_donation {
                                if self
                                    .try_switch_to_donation_fallback("donation_session_error")
                                    .await
                                {
                                    continue;
                                }
                                warn!(
                                    error = %e,
                                    "Donation pool session error — resuming user pool mining. \
                                     No penalty, no lost mining time."
                                );
                                self.resume_user_pool_after_donation_failure().await;
                                continue;
                            }
                            warn!(
                                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                                error = %e,
                                "Pool session ended with error — will reconnect automatically"
                            );
                        }
                    }
                }
                Err(e) => {
                    user_failure_reason = format!("connect_error:{}", e);
                    if is_donation {
                        if self
                            .try_switch_to_donation_fallback("donation_connect_error")
                            .await
                        {
                            continue;
                        }
                        warn!(
                            %e,
                            // TEL-1: donation URL may carry `user:pass@` — sanitize.
                            donation_url = %crate::pool_api::sanitize_pool_url(&pool.url),
                            "Donation pool unreachable — resuming user pool mining. \
                             No penalty, no lost mining time. Will retry next cycle."
                        );
                        self.resume_user_pool_after_donation_failure().await;
                        continue;
                    }
                    error!(
                        %e, host = %host, port,
                        "Failed to connect to pool {}:{} — check internet connection, DNS resolution, firewall rules, or pool server status",
                        host, port,
                    );
                }
            }

            // Disconnected (user pool path only — donation failures handled above)
            // FWT-3: surface an authorization failure as a distinct AuthFailed
            // telemetry state so a wrong-worker / banned-wallet operator sees an
            // actionable "check your credentials" signal instead of indefinite
            // connecting/disconnected churn. Computed before user_failure_reason
            // is moved into last_failover_failure_reason below.
            let disconnect_state = if user_failure_reason == "authorization_failed" {
                StratumState::AuthFailed
            } else {
                StratumState::Disconnected
            };
            let quota_failure_counts = user_failure_reason != "auto_retry_sv2" && !is_donation;
            let failed_quota_dead_probe = quota_failure_counts
                && self.last_failover_switch_reason.as_deref() == Some("quota_dead_pool_probe")
                && self
                    .quota_scheduler
                    .as_ref()
                    .is_some_and(|scheduler| !scheduler.is_live(active_pool_index));
            self.last_failover_failure_reason = Some(user_failure_reason);
            self.last_failover_failure_pool_index = Some(active_pool_index);
            self.send_status(StratumStatus::StateChanged(disconnect_state))
                .await;
            {
                let mut stats = self.stats.lock().await;
                stats.connected = false;
            }

            // H-04 quota pool group: per-pool failure accounting (user
            // route only). An explicit failover signal marks the pool dead
            // immediately (the same fast-advance signals); ordinary
            // failures accumulate per pool and mark it dead at the
            // scheduler's threshold, mirroring the legacy 3-consecutive
            // gate. A daemon-driven SV2 retry (`auto_retry_sv2`) is not a
            // pool fault and does not count.
            if quota_failure_counts {
                if let Some(scheduler) = self.quota_scheduler.as_mut() {
                    scheduler
                        .note_session_failure(active_pool_index, session_ended_in_failover_signal);
                }
            }

            // Hash-on-disconnect trichotomy (DESK_NOW rank 12):
            // 1. KeepLastJob / disconnect-while-hashing — THIS PATH. On a
            //    same-pool reconnect the work dispatcher is NOT flushed (only a
            //    pool *switch* flushes it via flush_dispatcher_for_pool_switch),
            //    so ASICs keep hashing the last job REGARDLESS of the legacy
            //    bool. That bool is a log note, not a safety stop.
            // 2. StopOnDisconnect / LuxOS-style work-cut — NOT what our flag
            //    does. ePIC idle_on_connection_lost is the same named idea.
            //    Serial AM2 `enabled=false` can terminal-cut after a committed
            //    UART job; that is a different surface.
            // 3. PoolRequested — future; not implemented.
            // Thermal supervisor (PID/threshold) is the "don't spin hot
            // forever" backstop, not pool reachability.
            debug_assert_eq!(
                self.config.hash_on_disconnect_policy(),
                crate::types::HashOnDisconnectPolicy::KeepLastJob
            );
            if self.config.hash_on_disconnect && self.last_job.is_some() {
                info!("Hash-on-disconnect note (policy=keep_last_job, not LuxOS work-cut) — ASICs continue hashing the last job while we reconnect. A same-pool reconnect keeps the last job active regardless of the legacy flag; only a pool switch flushes work. Setting the flag false does not stop hashing.");
            }

            if matches!(sv2_retry_deadline, Some(deadline) if Instant::now() >= deadline) {
                info!("Bounded V1 session deadline elapsed");
                return V1RunEnd::DeadlineElapsed;
            }

            // Try next pool on repeated failures.
            // Only reset backoff when switching to a pool that hasn't been tried
            // in this failure cycle. When wrapping back to the first pool (full
            // cycle complete), keep the backoff accumulating to avoid rapid cycling
            // when all pools are down.
            //
            // POOL-FAILOVER FAST-ADVANCE (2026-08-16, R2): ORDINARY reconnect
            // faults (TCP drop, connect/handshake error, auth-fail, clean
            // disconnect, …) still require `attempt() >= 3` consecutive failures
            // before cutover — ordinary reconnect aggressiveness is UNCHANGED.
            // But a session that ended on an EXPLICIT failover watchdog signal
            // (`NoNotifyTimeout` / `HighRejectRate`) already burned a full
            // configured window proving the pool is bad, so ONE such session is
            // enough to advance — closing the ~4×-window cutover lag the previous
            // "needs 3 bad sessions" gate imposed at shipped defaults. The
            // features that PRODUCE those signals are themselves the config gate
            // (`no_notify_failover_secs > 0`, `reject_rate_failover_pct > 0`), so
            // this rides the existing failover gating with no new knob and can
            // only make an already-opted-in operator FASTER. `pool_count > 1`
            // keeps a single-pool setup byte-identical (nothing to advance to →
            // it stays on the ordinary path). The stable-primary-return anti-flap
            // window below is still the oscillation guard: each such cutover
            // costs a full watchdog window, so pools cannot cycle faster than the
            // configured window.
            let ordinary_failover_ready = backoff.attempt() >= 3;
            let fast_failover_ready = session_ended_in_failover_signal && pool_count > 1;
            if !self.user_split_enabled
                && (ordinary_failover_ready || fast_failover_ready || failed_quota_dead_probe)
            {
                // H-04 quota pool group (2026-11-04): when the scheduler is
                // active it owns the advance TARGET — the most under-served
                // LIVE pool by share quota (dead pools excluded; their
                // counters keep their deficit so a recovered pool resumes
                // per its quota). The gate itself (3 consecutive failures /
                // one explicit signal) is the SAME gate as legacy — quota
                // only changes WHERE the advance goes. `Stay` (failed pool
                // under its dead threshold) keeps the legacy retry-same-
                // pool-with-backoff behavior. The stable-primary-return
                // anti-flap does not apply in quota mode: the rotation
                // interval bound is the anti-flap, and preference IS the
                // quota law.
                if quota_failure_counts {
                    self.note_quota_failure_episode_closed(Instant::now(), is_donation);
                }
                if let Some(scheduler) = self.quota_scheduler.as_mut() {
                    let decision = scheduler.select_next(self.current_pool_index);
                    match decision.kind {
                        QuotaDecisionKind::Stay => {
                            // No switch: dispatcher keeps the last job
                            // (same-pool reconnect semantics).
                        }
                        QuotaDecisionKind::Failover => {
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.failover_switch_count =
                                self.failover_switch_count.saturating_add(1);
                            self.last_failover_switch_reason = Some("quota_failover".to_string());
                            let target_pool = self.get_pool_config(decision.pool_index);
                            let target_display =
                                crate::pool_api::sanitize_pool_url(&target_pool.url);
                            warn!(
                                old_pool = self.current_pool_index + 1,
                                new_pool = decision.pool_index + 1,
                                new_url = %target_display,
                                "Quota pool group: failing over to the most under-served live pool #{} ({})",
                                decision.pool_index + 1, target_display,
                            );
                            self.current_pool_index = decision.pool_index;
                            backoff.reset();
                        }
                        QuotaDecisionKind::AllDeadReset => {
                            // Every pool is dead: reset the live set and
                            // retry the most under-served pool overall —
                            // the quota-shaped form of the legacy
                            // all-pools-exhausted cycle. Keep the backoff
                            // accumulating (nothing healthy to switch to).
                            if let Err(end) = self
                                .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                                .await
                            {
                                return end;
                            }
                            self.failover_switch_count =
                                self.failover_switch_count.saturating_add(1);
                            self.last_failover_switch_reason =
                                Some("quota_all_dead_retry".to_string());
                            let target_pool = self.get_pool_config(decision.pool_index);
                            let target_display =
                                crate::pool_api::sanitize_pool_url(&target_pool.url);
                            warn!(
                                dead_pool_count = pool_count,
                                retry_pool = decision.pool_index + 1,
                                new_url = %target_display,
                                "Quota pool group: all pools dead — resetting the group and retrying the most under-served pool #{} ({})",
                                decision.pool_index + 1, target_display,
                            );
                            self.current_pool_index = decision.pool_index;
                        }
                        // select_next never returns Rotation/DeadPoolProbe.
                        QuotaDecisionKind::Rotation | QuotaDecisionKind::DeadPoolProbe => {}
                    }
                    if !matches!(decision.kind, QuotaDecisionKind::Stay) {
                        self.send_failover_status("pool_switch", backoff.attempt(), 0)
                            .await;
                    }
                } else {
                    // True only when the explicit-bad-pool signal is what makes us
                    // eligible THIS cycle (the ordinary 3-failure gate has not yet
                    // tripped). Used purely for honest switch telemetry below.
                    let explicit_bad_pool_advance = fast_failover_ready && !ordinary_failover_ready;
                    // Arm the stable-primary-return cool-down the moment we
                    // fail off the primary itself.
                    if self.current_pool_index == 0 {
                        self.last_primary_failure_at = Some(Instant::now());
                    }
                    let prefer_primary = should_prefer_primary_return(
                        self.current_pool_index,
                        self.last_primary_failure_at,
                        Duration::from_secs(self.config.primary_return_stability_secs),
                        Instant::now(),
                    );
                    let next = if prefer_primary {
                        0
                    } else {
                        (self.current_pool_index + 1) % pool_count
                    };
                    if let Err(end) = self
                        .flush_dispatcher_for_pool_switch(is_donation, sv2_retry_deadline)
                        .await
                    {
                        return end;
                    }
                    if prefer_primary {
                        // Anti-flap stable-primary-return: the active backup
                        // faulted and the primary cool-down fully elapsed →
                        // prefer the (recovered) primary over round-robining
                        // onward. Cannot oscillate (window >> backoff).
                        self.failover_switch_count = self.failover_switch_count.saturating_add(1);
                        self.last_failover_switch_reason =
                            Some("primary_stable_return".to_string());
                        let primary_pool = self.get_pool_config(0);
                        // TEL-1: pool URL can carry `user:pass@` — sanitize for BOTH the
                        // structured field and the interpolated message body.
                        let primary_pool_display =
                            crate::pool_api::sanitize_pool_url(&primary_pool.url);
                        info!(
                            old_pool = self.current_pool_index + 1,
                            new_url = %primary_pool_display,
                            cooldown_s = self.config.primary_return_stability_secs,
                            "Stable-primary-return: returning to primary pool #1 ({}) after {}s anti-flap cool-down",
                            primary_pool_display, self.config.primary_return_stability_secs,
                        );
                        backoff.reset();
                    } else if next == 0 {
                        // Full cycle of all pools — keep backoff growing
                        self.failover_switch_count = self.failover_switch_count.saturating_add(1);
                        self.last_failover_switch_reason =
                            Some("all_configured_pools_exhausted".to_string());
                        warn!(
                            "All {} pools exhausted in this cycle — backoff continues",
                            pool_count
                        );
                    } else {
                        self.failover_switch_count = self.failover_switch_count.saturating_add(1);
                        // Honest telemetry: distinguish a single-cycle "explicit bad
                        // pool" cutover from the ordinary 3-consecutive-failure gate.
                        let (switch_reason, switch_detail) = if explicit_bad_pool_advance {
                            (
                                "explicit_bad_pool_signal",
                                "an explicit no-notify/reject-rate failover signal",
                            )
                        } else {
                            ("consecutive_failure_threshold", "3 consecutive failures")
                        };
                        self.last_failover_switch_reason = Some(switch_reason.to_string());
                        let next_pool = self.get_pool_config(next);
                        // TEL-1: pool URL can carry `user:pass@` — sanitize for BOTH the
                        // structured field and the interpolated message body.
                        let next_pool_display = crate::pool_api::sanitize_pool_url(&next_pool.url);
                        info!(
                            old_pool = self.current_pool_index + 1,
                            new_pool = next + 1,
                            new_url = %next_pool_display,
                            "Failover: switching to pool #{} ({}) after {} on pool #{}",
                            next + 1, next_pool_display, switch_detail, self.current_pool_index + 1,
                        );
                        backoff.reset();
                    }
                    self.current_pool_index = next;
                    self.send_failover_status("pool_switch", backoff.attempt(), 0)
                        .await;
                } // legacy (non-quota) advance path
            }

            // Wait with backoff before reconnecting
            let delay = backoff.next_delay();
            self.send_failover_status(
                "reconnect_backoff",
                backoff.attempt(),
                delay.as_millis() as u64,
            )
            .await;
            info!(
                delay_ms = delay.as_millis() as u64,
                attempt = backoff.attempt(),
                "Waiting {:.1}s before reconnect (exponential backoff, attempt {})",
                delay.as_secs_f32(),
                backoff.attempt(),
            );
            if !self.wait_with_share_drain(delay, "reconnect backoff").await {
                self.note_disconnected_pipeline_stop().await;
                return V1RunEnd::PipelineClosed;
            }
        }
    }

    /// Apply an authorized version-mask update in either handshake or mining.
    /// Return true only for a valid changed mask; work refresh is session-scoped.
    fn apply_version_mask_notification(&mut self, mask_str: &str) -> bool {
        if !self.config.version_rolling || !self.version_rolling_negotiated {
            warn!(
                mask = %mask_str,
                "Ignoring mining.set_version_mask before successful version-rolling negotiation or when disabled"
            );
            return false;
        }
        let old_mask = self.version_mask;
        let new_mask =
            match parse_and_clamp_version_mask(mask_str, self.config.version_rolling_mask) {
                Ok(mask) => mask,
                Err(error) => {
                    warn!(
                        mask = %mask_str,
                        %error,
                        current_mask = %format_version_mask(self.version_mask),
                        "Ignoring invalid mining.set_version_mask from pool"
                    );
                    return false;
                }
            };
        if new_mask == old_mask {
            debug!(
                mask = %format_version_mask(new_mask),
                "Ignoring idempotent mining.set_version_mask replay"
            );
            return false;
        }
        self.version_mask = new_mask;
        info!(
            old_mask = %format_version_mask(old_mask),
            new_mask = %format_version_mask(self.version_mask),
            "Version rolling mask updated from 0x{:08X} to 0x{} — ASICBoost bit range changed mid-session",
            old_mask, format_version_mask(self.version_mask),
        );
        true
    }

    /// Apply only the one outstanding configure request on this connection.
    /// A successful zero mask is active; mask!=0 is not a negotiation flag.
    fn apply_version_rolling_response(
        &mut self,
        pending: &mut bool,
        result: Option<&Value>,
        error: Option<&Value>,
    ) -> bool {
        if !self.config.version_rolling || !*pending {
            return false;
        }
        *pending = false;
        self.version_mask = 0;
        self.version_rolling_negotiated = false;
        if error.is_some_and(|value| !value.is_null()) {
            warn!("Pool rejected mining.configure; continuing without version rolling");
            return false;
        }
        let Some(result) = result else { return false };
        if result.get("version-rolling").and_then(Value::as_bool) != Some(true) {
            info!("Pool did not accept version rolling; continuing without ASICBoost");
            return false;
        }
        let Some(mask) = result.get("version-rolling.mask").and_then(Value::as_str) else {
            warn!("Pool accepted version rolling without a mask; leaving it inactive");
            return false;
        };
        let pool_mask = match parse_version_mask(mask) {
            Ok(mask) => mask,
            Err(error) => {
                warn!(mask, %error, "Ignoring invalid version-rolling.mask from mining.configure");
                return false;
            }
        };
        self.version_mask = pool_mask & self.config.version_rolling_mask;
        self.version_rolling_negotiated = true;
        if pool_mask != self.version_mask {
            warn!(
                pool_mask = %format_version_mask(pool_mask),
                requested_mask = %format_version_mask(self.config.version_rolling_mask),
                effective_mask = %format_version_mask(self.version_mask),
                "Pool version-rolling mask exceeded configured operator mask; clamping to requested bits"
            );
        }
        info!(
            mask = %format_version_mask(self.version_mask),
            rollable_bits = self.version_mask.count_ones(),
            "BIP310 version rolling activated for this connection"
        );
        true
    }

    /// Run a single pool session (connect -> handshake -> mining loop).
    ///
    /// `donation_phase_remaining`: how long until the donation timer fires.
    /// `user_split_remaining`: how long until the weighted user split route changes.
    async fn run_session(
        &mut self,
        mut conn: StratumConnection,
        pool: &PoolConfig,
        context: SessionContext,
    ) -> Result<SessionEndReason, SessionError> {
        self.quota_rotation_flush_deadline = None;
        let SessionContext {
            donation_phase_remaining,
            user_split_remaining,
            is_donation,
            active_pool_index,
            sv2_retry_remaining,
        } = context;
        self.mining_state_announced = false;
        self.invalid_jobs = 0;
        self.version_mask = 0;
        self.version_rolling_negotiated = false;
        let mut version_rolling_configure_pending = false;

        let mut capacity_rx = if self.config.v1_policy.dynamic_difficulty {
            self.capacity_rx.clone()
        } else {
            None
        };
        let mut difficulty_hints = DifficultyHints::default();
        let startup_hint = capacity_rx
            .as_ref()
            .and_then(|rx| difficulty_hints.candidate(*rx.borrow(), Instant::now()))
            .or(self.config.suggest_difficulty);

        // === STRATUM V1 HANDSHAKE ===
        // The Stratum V1 handshake is a 3-step JSON-RPC sequence over TCP:
        //   1. mining.configure — negotiate ASICBoost version rolling (optional)
        //   2. mining.subscribe — register with pool, get extranonce1 (our unique session ID)
        //   3. mining.authorize — authenticate with worker name + password
        // After all three succeed, the pool starts sending mining.notify (new jobs).
        info!(
            pool = %crate::pool_api::sanitize_pool_url(&pool.url),
            "Starting Stratum V1 handshake — 3-step sequence to register with pool"
        );

        // Step 1: mining.configure (version rolling / ASICBoost, optional)
        // BIP 310: We tell the pool which version bits we want to roll. The pool
        // responds with the mask it allows. This enables BIP320 version rolling.
        if self.config.version_rolling {
            info!(
                requested_mask = format_args!("0x{:08X}", self.config.version_rolling_mask),
                "Handshake step 1/3: mining.configure — requesting ASICBoost version rolling"
            );
            let requested_mask = format!("{:08x}", self.config.version_rolling_mask);
            let req = configure_request(
                ID_CONFIGURE,
                &requested_mask,
                if self.config.v1_policy.dynamic_difficulty {
                    None
                } else {
                    self.config.suggest_difficulty
                },
            );
            if !self
                .write_handshake_or_pipeline_stop(&mut conn, &serialize_request(&req))
                .await?
            {
                self.flush_pending_submits_on_clean_stop(&mut conn).await;
                return Ok(SessionEndReason::CleanStop);
            }
            version_rolling_configure_pending = true;
        } else {
            info!("Handshake step 1/3: mining.configure — SKIPPED (version rolling disabled in config)");
        }

        // Step 2: mining.subscribe — register as a new miner session
        // The pool assigns us an extranonce1 (unique session prefix) and tells us
        // how many bytes of extranonce2 we control. Together, extranonce1+extranonce2
        // make each coinbase transaction unique per miner and per work unit.
        info!(
            user_agent = USER_AGENT,
            "Handshake step 2/3: mining.subscribe — registering as '{}' to get our session extranonce",
            USER_AGENT,
        );
        let req = subscribe_request(ID_SUBSCRIBE, USER_AGENT);
        if !self
            .write_handshake_or_pipeline_stop(&mut conn, &serialize_request(&req))
            .await?
        {
            self.flush_pending_submits_on_clean_stop(&mut conn).await;
            return Ok(SessionEndReason::CleanStop);
        }

        // Step 3: mining.authorize — prove we're allowed to mine on this pool
        // Worker name format is typically "username.worker" or a bitcoin address for solo pools.
        // W1.4: mask wallet-shaped worker in BOTH the structured field AND the
        // human-readable message body (the format-string `{}` was emitting the
        // full address before).
        let masked_worker = dcentrald_common::wallet_mask::mask_wallet(&pool.worker);
        info!(
            worker = %masked_worker,
            "Handshake step 3/3: mining.authorize — authenticating worker '{}' with pool",
            masked_worker,
        );
        let req = authorize_request(ID_AUTHORIZE, &pool.worker, &pool.password);
        if !self
            .write_handshake_or_pipeline_stop(&mut conn, &serialize_request(&req))
            .await?
        {
            self.flush_pending_submits_on_clean_stop(&mut conn).await;
            return Ok(SessionEndReason::CleanStop);
        }

        // Step 4: mining.suggest_difficulty (optional)
        // Static startup hint only: the pool may ignore it or later override it
        // with mining.set_difficulty; the pool's live difficulty messages remain
        // authoritative after handshake.
        if let Some(diff) = startup_hint {
            info!(
                suggested_diff = diff,
                "Suggesting initial difficulty {} to pool (pool may ignore this)", diff,
            );
            let req = suggest_difficulty_request(ID_SUGGEST_DIFF, diff);
            if !self
                .write_handshake_or_pipeline_stop(&mut conn, &serialize_request(&req))
                .await?
            {
                self.flush_pending_submits_on_clean_stop(&mut conn).await;
                return Ok(SessionEndReason::CleanStop);
            }
        }

        // Wait for handshake responses (pool responds asynchronously to all three requests)
        let mut subscribed = false;
        if let Some(diff) = startup_hint {
            difficulty_hints.sent(diff, Instant::now());
        }
        let mut hint_tick = tokio::time::interval(DifficultyHints::INTERVAL);
        hint_tick.tick().await;

        let mut authorized = false;
        // G28 / F-002 (observability): tracks whether the pool answered mining.configure.
        // The handshake loop exits on subscribed && authorized — it does NOT block on
        // configure — so a legacy pool that silently drops mining.configure (e.g. AntPool
        // :3333) already proceeds with version_mask=0 (no ASICBoost). This flag lets us emit
        // a clear "no ASICBoost because the pool didn't answer configure" line at handshake
        // completion instead of leaving the operator to guess why version-rolling is off.
        let mut configure_responded = false;
        let mut handshake_difficulty = None;
        let mut pre_subscribe_notifies = Vec::new();
        let mut pending_job = None;
        let handshake_timeout = Instant::now() + HANDSHAKE_TIMEOUT;

        let mut handshake_share_rx_open = true;
        let mut handshake_dropped_shares = 0u64;

        while !subscribed || !authorized {
            if !handshake_share_rx_open || self.pipeline_closed_and_drained() {
                Self::log_disconnected_share_summary("handshake", handshake_dropped_shares);
                self.flush_pending_submits_on_clean_stop(&mut conn).await;
                return Ok(SessionEndReason::CleanStop);
            }
            if Instant::now() > handshake_timeout {
                Self::log_disconnected_share_summary("handshake", handshake_dropped_shares);
                return Err(SessionError::HandshakeTimeout);
            }

            let handshake_remaining = handshake_timeout.saturating_duration_since(Instant::now());
            if handshake_remaining.is_zero() {
                Self::log_disconnected_share_summary("handshake", handshake_dropped_shares);
                return Err(SessionError::HandshakeTimeout);
            }

            let line = tokio::select! {
                line = tokio::time::timeout(handshake_remaining, conn.read_line()) => {
                    line
                        .map_err(|_| SessionError::HandshakeTimeout)?
                        .map_err(SessionError::Connection)?
                        .ok_or(SessionError::Disconnected)?
                }
                share = self.share_rx.recv(), if handshake_share_rx_open => {
                    match share {
                        Some(share) => {
                            handshake_dropped_shares += 1;
                            Self::log_disconnected_share_drop(
                                "handshake",
                                handshake_dropped_shares,
                                &share,
                            );
                        }
                        None => {
                            handshake_share_rx_open = false;
                        }
                    }
                    continue;
                }
            };

            let msg =
                parse_pool_message(&line).map_err(|e| SessionError::ParseError(e.to_string()))?;

            match msg {
                PoolMessage::Response { id, result, error } => {
                    if let Some(err) = &error {
                        if !err.is_null() {
                            error!(?err, id, "Handshake error from pool");
                            if id == ID_AUTHORIZE {
                                return Err(SessionError::AuthorizationFailed(format!(
                                    "{:?}",
                                    err
                                )));
                            }
                        }
                    }

                    match id {
                        ID_CONFIGURE => {
                            // G28: the pool answered mining.configure (mask presence is
                            // checked below; this just records that a response arrived).
                            configure_responded = true;
                            self.apply_version_rolling_response(
                                &mut version_rolling_configure_pending,
                                result.as_ref(),
                                error.as_ref(),
                            );
                            if let Some(result) = result {
                                let minimum_difficulty_enabled = result
                                    .get("minimum-difficulty")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                let subscribe_extranonce_enabled = result
                                    .get("subscribe-extranonce")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false);
                                if minimum_difficulty_enabled || subscribe_extranonce_enabled {
                                    info!(
                                        minimum_difficulty = minimum_difficulty_enabled,
                                        subscribe_extranonce = subscribe_extranonce_enabled,
                                        "Pool accepted additional mining.configure extensions"
                                    );
                                }
                            }
                        }
                        ID_SUBSCRIBE if !subscribed => {
                            // Parse subscribe response: [[subscriptions], extranonce1, extranonce2_size]
                            // extranonce1 is our unique session ID from the pool.
                            // extranonce2 is the part WE control — we increment it for
                            // each new work unit to make every coinbase transaction unique.
                            if let Some(result) = result {
                                self.parse_subscribe_result(&result)?;
                                subscribed = true;
                                for (notify, difficulty) in pre_subscribe_notifies.drain(..) {
                                    self.stage_handshake_notify(notify, difficulty, &mut pending_job)?;
                                }
                                let en2_desc = if self.extranonce2_size >= 8 {
                                    "virtually unlimited (2^64+)".to_string()
                                } else {
                                    format!("{}", 256u64.pow(self.extranonce2_size as u32))
                                };
                                info!(
                                    extranonce1 = hex::encode(&self.extranonce1),
                                    extranonce1_bytes = self.extranonce1.len(),
                                    extranonce2_size = self.extranonce2_size,
                                    "Subscribed to pool — our session ID (extranonce1) is 0x{} ({} bytes). We control {} bytes of extranonce2, giving us {} unique work units per job before recycling.",
                                    hex::encode(&self.extranonce1),
                                    self.extranonce1.len(),
                                    self.extranonce2_size,
                                    en2_desc,
                                );
                            }
                        }
                        ID_AUTHORIZE => {
                            if result == Some(Value::Bool(true)) {
                                authorized = true;
                                // W1.4: mask wallet-shaped worker in both fields.
                                let masked =
                                    dcentrald_common::wallet_mask::mask_wallet(&pool.worker);
                                info!(
                                    worker = %masked,
                                    "Authorized with pool — worker '{}' accepted. We can now receive jobs and submit shares.",
                                    masked,
                                );
                            } else {
                                return Err(SessionError::AuthorizationFailed(format!(
                                    "result={:?}",
                                    result
                                )));
                            }
                        }
                        _ => {
                            debug!(id, "Unexpected response during handshake (id={}) — this is usually harmless, could be a pool extension we don't support", id);
                        }
                    }
                }
                PoolMessage::SetDifficulty(diff) => {
                    let old_diff = self.current_difficulty;
                    self.current_difficulty = diff;
                    handshake_difficulty = Some(diff);
                    self.send_status(StratumStatus::DifficultyChanged(diff))
                        .await;
                    info!(
                        difficulty = diff,
                        previous = old_diff,
                        "Initial difficulty set to {} — this controls how hard each share is. Lower difficulty = more shares found = faster feedback. The pool adjusts this based on our hashrate.",
                        diff,
                    );
                }
                PoolMessage::Notify { .. } => {
                    if subscribed {
                        self.stage_handshake_notify(msg, handshake_difficulty, &mut pending_job)?;
                    } else {
                        // The subscribed extranonce parameters are required for
                        // coinbase validation. Keep a bounded pre-subscribe set
                        // so a later invalid notify cannot displace valid work.
                        if pre_subscribe_notifies.len() == 16 {
                            return Err(SessionError::ParseError(
                                "too many mining.notify messages before subscription".into(),
                            ));
                        }
                        pre_subscribe_notifies.push((msg, handshake_difficulty));
                    }
                }
                PoolMessage::SetVersionMask(mask_str) => {
                    self.apply_version_mask_notification(&mask_str);
                }
                _ => {
                    debug!(?msg, "Ignoring message during handshake");
                }
            }
        }

        Self::log_disconnected_share_summary("handshake", handshake_dropped_shares);

        // Pool difficulty belongs to this subscription. A notify without a
        // difficulty update starts at the same default as a fresh client.
        if handshake_difficulty.is_none() && self.current_difficulty != DEFAULT_SESSION_DIFFICULTY {
            self.current_difficulty = DEFAULT_SESSION_DIFFICULTY;
            self.send_status(StratumStatus::DifficultyChanged(self.current_difficulty))
                .await;
        }

        // Work becomes visible only after both handshakes have succeeded.
        if let Some((job, difficulty)) = pending_job {
            self.publish_notify(job, difficulty.unwrap_or(self.current_difficulty)).await?;
        }

        // === HANDSHAKE AUTHORIZED ===
        info!(
            pool = %crate::pool_api::sanitize_pool_url(&pool.url),
            difficulty = self.current_difficulty,
            extranonce1 = hex::encode(&self.extranonce1),
            version_mask = format_args!("0x{:08X}", self.version_mask),
            "=== HANDSHAKE COMPLETE; AUTHORIZED === Pool accepted us. Waiting for mining.notify before reporting Mining; a job must reach the dispatcher before ASICs can hash pool work."
        );

        // G28 / F-002: if we requested ASICBoost version-rolling but the pool never
        // answered mining.configure, say so explicitly. The session already proceeded
        // (the handshake loop only requires subscribe+authorize), so this is operator
        // clarity, not an error — common on legacy pools (e.g. AntPool :3333) that
        // silently drop mining.configure. version_mask stays 0 ⇒ mining without ASICBoost.
        if self.config.version_rolling && !configure_responded {
            info!(
                pool = %crate::pool_api::sanitize_pool_url(&pool.url),
                version_mask = format_args!("0x{:08X}", self.version_mask),
                "Pool did not answer mining.configure — mining WITHOUT ASICBoost version-rolling (version_mask=0). This is normal on legacy pools that don't support the configure method; not an error."
            );
        }

        // W11.13 (Bitmain extension) — explicit `mining.extranonce.subscribe`.
        // We already advertise `subscribe-extranonce` inside `mining.configure`
        // (BIP310 capability bag), but Bitmain-flavored pools often key off the
        // explicit method call instead and silently ignore the bag. Send both
        // so we cover bmminer-aware pools and BIP310-only pools without a
        // config switch.
        //
        // Failure handling: if the pool doesn't implement the extension it
        // returns `error: "Method not found"` (or similar). The response lands
        // in `PoolMessage::Response { id == ID_EXTRANONCE_SUBSCRIBE, ... }`
        // and is debug-logged via the catch-all `_ => debug!(...)` arm. The
        // session is never torn down on a missing extension — extranonce
        // rotation simply won't occur, which matches the previous (no-explicit-
        // request) behavior. Consumers that care can also pin the existing
        // `mining.set_extranonce` handler test.
        let extranonce_sub_req = extranonce_subscribe_request(ID_EXTRANONCE_SUBSCRIBE);
        debug!(
            id = ID_EXTRANONCE_SUBSCRIBE,
            "Sending Bitmain extension `mining.extranonce.subscribe` so the pool can rotate our extranonce1 mid-session without forcing a full reconnect"
        );
        if let Err(e) = conn
            .write_line(&serialize_request(&extranonce_sub_req))
            .await
        {
            // Don't fail the session: this is purely opportunistic. The
            // mining loop will surface any real socket failure on the next
            // read/write cycle.
            warn!(
                ?e,
                "Failed to send mining.extranonce.subscribe — continuing without explicit extension request"
            );
        }

        self.send_status(StratumStatus::StateChanged(StratumState::Authorized))
            .await;
        {
            let mut stats = self.stats.lock().await;
            stats.connected = true;
            stats.active_pool_index = active_pool_index;
            stats.current_difficulty = self.current_difficulty;
        }
        self.send_failover_status("session_mining", 0, 0).await;
        self.send_hashrate_split_status(is_donation).await;

        // Measure session start for uptime tracking
        let session_start = Instant::now();
        let mut share_rx_open = true;

        // === MINING LOOP ===
        // Process pool messages and submit shares concurrently.
        // This is the steady-state: we receive jobs, build work, and submit shares.

        // Donation timer: created once before the loop, not on every iteration.
        // When donation is disabled (phase_remaining is zero), the conditional
        // guard on the select! branch prevents it from ever firing.
        let phase_remaining = donation_phase_remaining;
        let donation_timer = tokio::time::sleep(if phase_remaining.is_zero() {
            // Use a very long duration that will never fire — the guard prevents polling
            Duration::from_secs(86400 * 365)
        } else {
            phase_remaining
        });
        tokio::pin!(donation_timer);

        let user_split_timer = tokio::time::sleep(if user_split_remaining.is_zero() {
            Duration::from_secs(86400 * 365)
        } else {
            user_split_remaining
        });
        tokio::pin!(user_split_timer);

        let sv2_retry_timer =
            tokio::time::sleep(sv2_retry_remaining.unwrap_or(Duration::from_secs(86400 * 365)));
        tokio::pin!(sv2_retry_timer);

        // Pool-failover increment 2: no-`mining.notify` failover watchdog.
        // last_notify_at is (re)set here — handshake just completed, so we
        // now expect jobs — and on every Notify; the pure predicate
        // decides. Conservative default; reuses the existing failover path.
        let no_notify_failover_secs = self.config.no_notify_failover_secs;
        let mut last_notify_at = Instant::now();
        // Responsive watchdog cadence: when the proactive-primary-return path is
        // armed its cool-down window also drives the tick, and while reject-rate
        // failover is enabled the cadence tightens so a pathological session is
        // caught promptly. Default config (no-notify 300s, proactive-return off,
        // reject-rate off) still resolves to the historical 15s tick.
        let watchdog_proactive_return_secs = if self.proactive_primary_return_armed() {
            self.config.primary_return_stability_secs
        } else {
            0
        };
        let base_watchdog_interval = failover_watchdog_interval(
            no_notify_failover_secs,
            watchdog_proactive_return_secs,
            self.config.reject_rate_failover_pct > 0,
        );
        let mut no_notify_check = tokio::time::interval(
            self.quota_watchdog_poll_interval(base_watchdog_interval, is_donation),
        );
        no_notify_check.tick().await; // consume the immediate first tick

        // Pool-failover increment 3: reject-rate failover (opt-in,
        // default-disabled). Session-scoped via a baseline snapshot at
        // handshake-complete; evaluated on the same 15s watchdog tick.
        let reject_rate_failover_pct = self.config.reject_rate_failover_pct;
        let reject_rate_failover_min_samples = self.config.reject_rate_failover_min_samples;
        let (reject_baseline_accepted, reject_baseline_rejected) = {
            let s = self.stats.lock().await;
            (s.shares_accepted, s.shares_rejected)
        };

        loop {
            let response_deadline = self.submit_response_deadline();
            if self.invalid_jobs >= self.config.v1_policy.max_invalid_jobs.clamp(1, 64) {
                return Err(SessionError::InvalidJobLimit);
            }
            if response_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(SessionError::SubmitResponseTimeout);
            }
            if no_notify_failover_due(
                last_notify_at,
                Duration::from_secs(no_notify_failover_secs),
                Instant::now(),
            ) {
                return Err(SessionError::NoNotifyTimeout);
            }
            if let Some(pending) = self.pending_share.take() {
                let mut share = pending.share;

                if share.work_generation.session != self.session_generation
                    || share.work_generation.job < self.minimum_valid_job_generation
                {
                    warn!(
                        share_session_generation = share.work_generation.session,
                        share_job_generation = share.work_generation.job,
                        current_session_generation = self.session_generation,
                        minimum_valid_job_generation = self.minimum_valid_job_generation,
                        job_id = %share.job_id,
                        "Dropping late share from a superseded V1 work generation before pool submission"
                    );
                    continue;
                }

                // SW-03: ntime validity-window check BEFORE submit. A share whose
                // ntime has drifted beyond ±2h from the pool's current job ntime
                // is consensus-invalid and a guaranteed pool reject — submitting
                // it only burns a reject slot (and can nudge a false reject-rate
                // failover). We check against the most recent dispatched job
                // (`last_job`), which is the freshest pool-supplied ntime we have.
                // Fail-open on parse error or no job reference: never silently
                // drop a share over a parse quirk (preserves prior behavior).
                if let Some(ref job) = self.last_job {
                    match ntime_within_window(&share.ntime, job.ntime, NTIME_VALIDITY_WINDOW_SECS) {
                        Ok(false) => {
                            warn!(
                                target: "stratum_v1",
                                job_id = %share.job_id,
                                share_ntime = %share.ntime,
                                job_ntime = job.ntime,
                                window_secs = NTIME_VALIDITY_WINDOW_SECS,
                                "Dropping share pre-submit: ntime drifted beyond the \
                                 ±2h consensus window vs the current job — it cannot be \
                                 accepted and would only burn a pool reject slot."
                            );
                            continue;
                        }
                        Ok(true) => { /* within window — proceed */ }
                        Err(()) => {
                            debug!(
                                target: "stratum_v1",
                                share_ntime = %share.ntime,
                                "Unparseable share ntime — submitting anyway (fail-open)."
                            );
                        }
                    }
                }

                // WP-22: Validate the share's hashed version and wire version_bits
                // against the exact delivered (work_generation, job_id) template
                // BEFORE dedup so an invalid attempt never reaches the wire and
                // never consumes the dedup slot of a subsequent valid share.
                if !self.validate_and_normalize_submit_version(&mut share) {
                    continue;
                }

                // SW-04: per-job nonce dedup. A duplicate (job_id, nonce,
                // version_bits) is a guaranteed pool reject; drop it before it
                // reaches the wire. Bounded to the last few jobs (see NonceDedup).
                match self.nonce_dedup.try_is_duplicate_share_then_record(&share) {
                    Ok(true) => {
                        debug!(
                            target: "stratum_v1",
                            job_id = %share.job_id,
                            work_generation = ?share.work_generation,
                            extranonce2 = %share.extranonce2,
                            ntime = %share.ntime,
                            nonce = %share.nonce,
                            version_bits = ?share.version_bits,
                            "Dropping duplicate share pre-submit (same job/nonce/version \
                             already submitted) — would be a guaranteed pool reject."
                        );
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        warn!(
                            generation = ?error.generation,
                            retained_generations = error.retained_generations,
                            retained_keys_in_generation = error.retained_keys_in_generation,
                            "V1 submit-dedup capacity exhausted while generations remain valid; \
                             flushing work and resetting the session rather than forgetting a \
                             live share identity"
                        );
                        return Ok(SessionEndReason::WorkIdentityReset {
                            reason: "submit dedup capacity",
                        });
                    }
                }

                // Primary donation submits use the configured donation worker.
                // Donation fallback and user routes submit as their active pool worker.
                let submit_worker = if is_donation && self.donation_pool_index == 0 {
                    self.config.donation.worker.clone()
                } else {
                    pool.worker.clone()
                };

                let submit_id = self.next_request_id();
                let submit_time = Instant::now();
                debug!(
                    id = submit_id,
                    job_id = %share.job_id,
                    nonce = %share.nonce,
                    ntime = %share.ntime,
                    extranonce2 = %share.extranonce2,
                    version_bits = ?share.version_bits,
                    donation = is_donation,
                    active_pool_index,
                    "Submitting share to {} — ASIC found nonce 0x{} for job '{}'.",
                    if is_donation { "donation pool" } else { "pool" },
                    share.nonce, share.job_id,
                );
                let req = submit_request(
                    submit_id,
                    &submit_worker,
                    &share.job_id,
                    &share.extranonce2,
                    &share.ntime,
                    &share.nonce,
                    share.version_bits.as_deref(),
                );
                let json = serialize_request(&req);
                // NOTE: do NOT log the raw serialized submit at INFO — params[0] is
                // the operator's full payout wallet (worker), and INFO/WARN/ERROR
                // must never carry a full address (wallet_mask.rs contract; this is
                // a release-INDEPENDENT PII leak via /tmp/dcentrald.log). The
                // structured debug! above already captures the full safe diagnostic
                // (id/job_id/nonce/ntime/extranonce2/version_bits) without the worker.
                if let Err(e) = self.write_session_line(&mut conn, &json).await {
                    // Partial/unknown write: the submit never reached the
                    // socket-accepted point. QUOTA-LIVENESS law: charge
                    // ZERO work credit and let the session error feed the
                    // existing failure ladder (returning Err does exactly
                    // that — the write boundary is the ONLY charge point).
                    self.retain_failed_submit(share);
                    return Err(e);
                }

                // QUOTA-LIVENESS (round-4, 2026-11-05): the submitted-work
                // charge — exactly once per submit whose WRITE fully
                // succeeded (`write_session_line` Ok = socket-accepted)
                // and whose correlation was just recorded. Captured before
                // the move into the pending record. Donation lanes are
                // excluded exactly as accepted accounting excludes them.
                // Recorded in both modes; drives rotation only under
                // `quota_accounting = "submitted_work"`.
                let submit_pool_target_difficulty = share.pool_target_difficulty;
                let submit_pool_index = self.current_pool_index;
                self.pending_submits.push(PendingSubmitResponse::new(
                    submit_id,
                    submit_time,
                    share,
                    submit_worker,
                    is_donation,
                ));
                if !is_donation {
                    if let Some(scheduler) = self.quota_scheduler.as_mut() {
                        scheduler
                            .record_submitted_work(submit_pool_index, submit_pool_target_difficulty);
                    }
                }
                let pending_submit_dropped = self.trim_pending_submits();

                let mut stats = self.stats.lock().await;
                stats.shares_submitted += 1;
                stats.shares_unresolved = self.unresolved_share_count();
                if pending_submit_dropped > 0 {
                    stats.pending_submit_dropped = self.pending_submit_dropped;
                }
                if is_donation {
                    stats.donation_shares += 1;
                    self.donation_total_shares += 1;
                    // Donation-observability lane (merged into the existing
                    // lock acquisition — no extra await on the hot path).
                    stats.donation_metrics.note_share_submitted();
                } else if self.user_split_enabled && active_pool_index == 1 {
                    stats.hashrate_split.secondary_shares =
                        stats.hashrate_split.secondary_shares.saturating_add(1);
                    self.user_split_secondary_shares =
                        self.user_split_secondary_shares.saturating_add(1);
                }
                // QUOTA-LIVENESS: the paired accounting telemetry (accepted
                // / rejected / submitted work side by side) refreshes with
                // the same lock acquisition the submit already needed —
                // no extra await on the hot path.
                if let Some(status) = self.quota_telemetry_from_scheduler() {
                    stats.quota = status;
                }
            }

            if !share_rx_open {
                self.flush_pending_submits_on_clean_stop(&mut conn).await;
                return Ok(SessionEndReason::CleanStop);
            }

            let response_deadline = self.submit_response_deadline();
            tokio::select! {
                _ = async {
                    match response_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending().await,
                    }
                } => return Err(SessionError::SubmitResponseTimeout),
                changed = async {
                    match capacity_rx.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_err() {
                        capacity_rx = None;
                    } else if let Some(capacity) = capacity_rx.as_ref().map(|rx| *rx.borrow()) {
                        self.send_capacity_hint(&mut conn, capacity, &mut difficulty_hints).await?;
                    }
                }
                _ = hint_tick.tick(), if capacity_rx.is_some() => {
                    if let Some(capacity) = capacity_rx.as_ref().map(|rx| *rx.borrow()) {
                        self.send_capacity_hint(&mut conn, capacity, &mut difficulty_hints).await?;
                    }
                }
                control = self.work_control_rx.recv() => {
                    let Some(V1WorkControl::Extranonce2Exhausted(exhausted)) = control else {
                        continue;
                    };
                    let generation = exhausted.generation();
                    let active_generation = self.last_job.as_ref().map(|job| job.work_generation);
                    if generation.session == self.session_generation
                        && active_generation == Some(generation)
                    {
                        warn!(
                            session_generation = generation.session,
                            job_generation = generation.job,
                            extranonce2_size = exhausted.extranonce2_size,
                            "Active Stratum V1 extranonce2 domain exhausted; ending the socket session for a clean resubscribe"
                        );
                        return Ok(SessionEndReason::Extranonce2Exhausted {
                            generation,
                            extranonce2_size: exhausted.extranonce2_size,
                        });
                    }
                    debug!(
                        exhausted_session_generation = generation.session,
                        exhausted_job_generation = generation.job,
                        current_session_generation = self.session_generation,
                        ?active_generation,
                        "Ignoring stale extranonce2 exhaustion from a superseded V1 work generation"
                    );
                }
                // Read from pool
                line = conn.read_line() => {
                    let line = line.map_err(SessionError::Connection)?
                        .ok_or(SessionError::Disconnected)?;

                    // STRAT-2 (2026-06-20): a single non-JSON / malformed inbound
                    // line must NOT tear down a healthy session. Real pools
                    // occasionally emit keepalive junk, blank lines, or
                    // out-of-spec noise; the previous `?` propagated
                    // SessionError::ParseError, which dropped the socket and
                    // forced a full reconnect + work flush for every stray byte.
                    // `parse_pool_message` only returns Err for genuine
                    // un-parseable (non-JSON) input — every protocol-level
                    // anomaly (wrong types, missing fields, unknown methods) is
                    // already routed to `PoolMessage::Unknown` and handled below.
                    // So skipping on Err is exactly "drop un-parseable lines,
                    // keep the session". Transport errors (EOF/IO) are still
                    // fatal — those come from `read_line()` above, not here.
                    let msg = match parse_pool_message(&line) {
                        Ok(msg) => msg,
                        Err(error) => {
                            // Mask: an attacker/pool could embed wallet/url-like
                            // tokens in junk; never echo the raw line. Log the
                            // serde error + line length only.
                            warn!(
                                %error,
                                line_len = line.len(),
                                "Skipping un-parseable (non-JSON) pool line — session continues"
                            );
                            continue;
                        }
                    };

                    match msg {
                        PoolMessage::Notify { .. } => {
                            if self.handle_notify(msg).await? {
                                last_notify_at = Instant::now();
                            }
                        }
                        PoolMessage::SetDifficulty(diff) => {
                            let old_diff = self.current_difficulty;
                            self.current_difficulty = diff;
                            self.send_status(StratumStatus::DifficultyChanged(diff)).await;
                            {
                                let mut stats = self.stats.lock().await;
                                stats.current_difficulty = diff;
                            }
                            let direction = difficulty_change_direction(old_diff, diff);
                            info!(
                                difficulty = diff,
                                previous = old_diff,
                                direction,
                                "Difficulty {} from {} to {} — {}",
                                direction, old_diff, diff,
                                match direction {
                                    "UP" => "pool raised it based on our hashrate; higher difficulty = fewer but more valuable shares.",
                                    "DOWN" => "pool lowered it based on our hashrate; lower difficulty = more frequent but less valuable shares.",
                                    _ => "pool re-confirmed the current difficulty (no change).",
                                },
                            );
                            // Verified V1 sequencing: the new target applies to
                            // subsequent mining.notify jobs. Already-dispatched
                            // work retains its notify-time target.
                        }
                        PoolMessage::SetExtranonce { extranonce1, extranonce2_size } => {
                            // Mid-session extranonce rotation. Some pools do this periodically
                            // to prevent work overlap between miners. Our session ID changes
                            // but the connection stays alive.
                            if !is_valid_v1_extranonce2_size(extranonce2_size) {
                                warn!(
                                    extranonce2_size,
                                    max_extranonce2_size = MAX_V1_EXTRANONCE2_SIZE,
                                    "Ignoring invalid mining.set_extranonce size from pool"
                                );
                                continue;
                            }
                            let new_extranonce1 = match hex::decode(&extranonce1) {
                                Ok(bytes) => bytes,
                                Err(error) => {
                                    warn!(
                                        extranonce1 = %extranonce1,
                                        %error,
                                        "Ignoring mining.set_extranonce with invalid extranonce1 hex"
                                    );
                                    continue;
                                }
                            };
                            let old_en1 = hex::encode(&self.extranonce1);
                            if new_extranonce1 == self.extranonce1
                                && extranonce2_size == self.extranonce2_size
                            {
                                debug!(
                                    extranonce1 = %extranonce1,
                                    extranonce2_size,
                                    "Ignoring idempotent mining.set_extranonce replay"
                                );
                                continue;
                            }
                            let requested_namespace =
                                (new_extranonce1.clone(), extranonce2_size);
                            if v1_namespace_registry_requires_reset(
                                self.work_domains_by_namespace.len(),
                                self.work_domains_by_namespace
                                    .contains_key(&requested_namespace),
                            ) {
                                warn!(
                                    namespaces = self.work_domains_by_namespace.len(),
                                    limit = MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION,
                                    "Pool exceeded the bounded V1 extranonce namespace registry; \
                                     resetting the session rather than evicting a cursor that \
                                     could later be replayed"
                                );
                                return Ok(SessionEndReason::WorkIdentityReset {
                                    reason: "extranonce namespace registry capacity",
                                });
                            }
                            self.extranonce1 = new_extranonce1;
                            self.extranonce2_size = extranonce2_size;
                            info!(
                                old_extranonce1 = %old_en1,
                                new_extranonce1 = %extranonce1,
                                extranonce2_size,
                                "Extranonce rotated mid-session — pool changed our session ID from 0x{} to 0x{}. This is normal, prevents work duplication between miners.",
                                old_en1, extranonce1,
                            );
                            self.refresh_current_job("set_extranonce", false).await?;
                        }
                        PoolMessage::SetVersionMask(mask_str) => {
                            if self.apply_version_mask_notification(&mask_str)
                                && self.last_job.as_ref().is_some_and(|job| {
                                    job.work_generation.session == self.session_generation
                                })
                            {
                                self.refresh_current_job("set_version_mask", true).await?;
                            }
                        }
                        PoolMessage::Ping(id) => {
                            // Pool keepalive — respond with pong to prove we're still alive
                            debug!(id, "Pool ping received, responding with pong (keepalive)");
                            self.write_session_line(&mut conn, &pong_response(id)).await?;
                        }
                        PoolMessage::GetVersion(id) => {
                            debug!(id, user_agent = USER_AGENT, "Pool requested our version string, responding with '{}'", USER_AGENT);
                            self.write_session_line(&mut conn, &version_response(id, USER_AGENT)).await?;
                        }
                        PoolMessage::ShowMessage(msg) => {
                            // Pool operators can send human-readable messages — could be
                            // maintenance notices, fee changes, or just greetings.
                            info!(message = %msg, "MESSAGE FROM POOL OPERATOR: {}", msg);
                            // W11.13 — append to the per-pool bounded ring buffer
                            // exposed via StratumStats. Capacity 16 (FIFO) and a
                            // 1024-char per-message cap bound memory under a
                            // chatty/buggy pool. Truncated copy is sent to the
                            // dashboard via the same buffer; the daemon-side
                            // StratumStatus::PoolMessage path also gets the raw
                            // string for logging.
                            let truncated = if msg.len() > POOL_MESSAGE_MAX_LEN {
                                // Slice on a UTF-8 char boundary so we never
                                // panic on multi-byte messages from pools that
                                // ship localized notices.
                                let mut end = POOL_MESSAGE_MAX_LEN;
                                while end > 0 && !msg.is_char_boundary(end) {
                                    end -= 1;
                                }
                                msg[..end].to_string()
                            } else {
                                msg.clone()
                            };
                            let entry = PoolMessageEntry {
                                timestamp_ms: std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0),
                                pool_url: pool.url.clone(),
                                message: truncated,
                            };
                            {
                                let mut stats = self.stats.lock().await;
                                stats.pool_message_log.push(entry);
                                // FIFO eviction once we exceed capacity. Using
                                // a Vec keeps the on-the-wire serde shape simple
                                // (JSON array) at the cost of a single
                                // O(capacity) drain on overflow — fine for a
                                // bound of 16.
                                while stats.pool_message_log.len() > POOL_MESSAGE_LOG_CAPACITY {
                                    stats.pool_message_log.remove(0);
                                }
                            }
                            self.send_status(StratumStatus::PoolMessage(msg)).await;
                        }
                        PoolMessage::Reconnect { host, port, wait_seconds } => {
                            info!(
                                host = %host, port, wait_seconds,
                                "Pool requests we reconnect to {}:{} in {} seconds — this usually means the pool is load-balancing or doing maintenance. Complying.",
                                host, port, wait_seconds,
                            );
                            self.send_status(StratumStatus::ReconnectRequested {
                                host: host.clone(), port, wait_seconds
                            }).await;
                            let uptime = session_start.elapsed();
                            info!(
                                session_secs = uptime.as_secs(),
                                "Session ending after {:.0}s — reconnecting to {}:{} as requested by pool",
                                uptime.as_secs_f32(), host, port,
                            );
                            // BUG FIX (2026-04-11): Was SessionEndReason::Clean, which
                            // ignored the pool's requested host:port. Now passes the
                            // target through so the outer loop honors it.
                            return Ok(SessionEndReason::Reconnect { host, port, wait_seconds });
                        }
                        PoolMessage::Response { id, result, error } => {
                            // W11.13 — `mining.extranonce.subscribe` response.
                            // Intercept before the share-correlation path so we
                            // don't log "Submit response had no correlated
                            // pending share metadata" for what is really a
                            // benign extension ack. Either result=true (pool
                            // honors the extension) or error=Method not found
                            // (pool only honors the BIP310 capability path).
                            // Both are safe to ignore; mining continues.
                            if id == ID_CONFIGURE {
                                let activated = self.apply_version_rolling_response(
                                    &mut version_rolling_configure_pending,
                                    result.as_ref(),
                                    error.as_ref(),
                                );
                                // A late response can activate after subscribe+authorize.
                                // Revoke only work from this connection, never the retained
                                // previous-pool hash-on-disconnect template.
                                if activated && self.last_job.as_ref().is_some_and(|job| {
                                    job.work_generation.session == self.session_generation
                                }) {
                                    self.refresh_current_job("configure_version_rolling", true).await?;
                                }
                            } else if id == ID_EXTRANONCE_SUBSCRIBE {
                                if let Some(err) = &error {
                                    if !err.is_null() {
                                        debug!(
                                            ?err,
                                            "Pool rejected mining.extranonce.subscribe — extension unsupported. mining.set_extranonce notifications will not arrive on this session; the BIP310 subscribe-extranonce capability advertised in mining.configure is the parallel path."
                                        );
                                    }
                                } else {
                                    debug!(
                                        ?result,
                                        "Pool acknowledged mining.extranonce.subscribe — we will receive mining.set_extranonce mid-session for extranonce1 rotation"
                                    );
                                }
                                // Fall through naturally — no `continue` because
                                // tokio::select! macro internals can confuse the
                                // continue target. The catch-all `_` arm below
                                // covers other unmatched IDs by sending them to
                                // handle_submit_response (which logs a warn but
                                // doesn't tear down the session).
                            } else {
                                let auth_fatal =
                                    self.handle_submit_response(id, result, error).await;
                                if auth_fatal {
                                    // Pool revoked this session's worker authorization
                                    // (e.g. account suspended, worker name changed at
                                    // the pool side). Drop the socket cleanly so the
                                    // outer loop reconnects + re-authorizes from
                                    // scratch instead of burning shares into a dead
                                    // session. "Clean" uses the normal backoff path.
                                    return Ok(SessionEndReason::Clean);
                                }
                                // H-04 quota pool group: the freshest possible
                                // rotation evaluation — right after a submit
                                // verdict landed (the in-flight gate inside
                                // `quota_rotation_decision_now` keeps us here
                                // while other submits await verdicts). Fairness
                                // rotates on share evidence, not timers.
                                if let Some(decision) =
                                    self.quota_rotation_decision_now(is_donation)
                                {
                                    let uptime = session_start.elapsed();
                                    info!(
                                        session_secs = uptime.as_secs(),
                                        current_pool = active_pool_index + 1,
                                        target_pool = decision.pool_index + 1,
                                        decision = ?decision.kind,
                                        "Quota pool group: share quota rotation due —                                          ending healthy session to serve the most                                          under-served pool. ASICs keep hashing; the                                          dispatcher is flushed before the next pool's jobs.",
                                    );
                                    return self.drain_for_quota_rotation(&mut conn, decision).await;
                                }
                            }
                        }
                        PoolMessage::Unknown(raw) => {
                            if raw.starts_with("mining.notify") {
                                self.reject_job("malformed mining.notify fields")?;
                            }
                            debug!(raw = %raw, "Unknown pool message — probably a pool extension we don't support yet. Ignoring safely.");
                        }
                    }
                }

                // Submit shares from the mining pipeline.
                // A share is a proof-of-work that meets the pool's difficulty target.
                // The ASIC found a nonce that makes SHA256d(block_header) <= share_target.
                share = self.share_rx.recv(), if share_rx_open => {
                    match share {
                        Some(share) => {
                            // The active Stratum session is authoritative for the
                            // submit worker. This keeps donation, failover, and
                            // weighted split routes out of the dispatcher.
                            self.pending_share = Some(PendingSubmit {
                                share,
                                transmission: PendingShareTransmission::KnownUnsent,
                            });
                        }
                        None => {
                            // Share channel closed — daemon clean-stop / sysupgrade.
                            // Flush the in-flight submit (if any) on the next loop
                            // tick, drain pending acks, then TCP-FIN the write
                            // half so the pool is not left hanging on RST.
                            share_rx_open = false;
                            let uptime = session_start.elapsed();
                            info!(
                                session_secs = uptime.as_secs(),
                                pending_share = self.pending_share.is_some(),
                                pending_submits = self.pending_submits.len(),
                                "Share channel closed (daemon clean-stop). Flushing submits then disconnecting. Pool session lasted {:.0}s.",
                                uptime.as_secs_f32(),
                            );
                        }
                    }
                }

                // Donation timer — switch pools when the phase expires.
                // The conditional guard ensures this branch is disabled when
                // donation is off (phase_remaining == ZERO), so the select!
                // operates exactly as before for users who disable donation.
                _ = &mut donation_timer, if !phase_remaining.is_zero() => {
                    let uptime = session_start.elapsed();
                    info!(
                        session_secs = uptime.as_secs(),
                        phase = if is_donation { "donation" } else { "user" },
                        "Donation timer fired after {:.0}s — switching pools. \
                         ASICs continue hashing without interruption.",
                        uptime.as_secs_f32(),
                    );
                    return Ok(SessionEndReason::DonationSwitch);
                }

                _ = &mut user_split_timer, if !user_split_remaining.is_zero() => {
                    let uptime = session_start.elapsed();
                    info!(
                        session_secs = uptime.as_secs(),
                        active_pool_index,
                        "User hashrate split timer fired after {:.0}s — switching user pool route. \
                         Dispatcher work will be flushed before the next route receives jobs.",
                        uptime.as_secs_f32(),
                    );
                    return Ok(SessionEndReason::UserSplitSwitch);
                }

                _ = &mut sv2_retry_timer, if sv2_retry_remaining.is_some() => {
                    let uptime = session_start.elapsed();
                    info!(
                        session_secs = uptime.as_secs(),
                        "Auto mode: V1 fallback dwell elapsed after {:.0}s — retrying SV2",
                        uptime.as_secs_f32(),
                    );
                    return Ok(SessionEndReason::AutoRetrySv2);
                }
                _ = no_notify_check.tick() => {
                    // Proactive stable-primary-return (LuxOS/bosminer `smart_switch`
                    // parity; drive-armed, default-OFF). While mining HEALTHILY on a
                    // backup, once the primary's anti-flap cool-down has fully
                    // elapsed, leave the backup to re-try the higher-priority primary
                    // — matching competitors that fail back to a recovered primary
                    // without waiting for the backup to fault. `should_prefer_primary_return`
                    // supplies the same hysteresis window used by the reactive path,
                    // so the two returns share one anti-flap contract and the client
                    // cannot oscillate faster than `primary_return_stability_secs`.
                    if self.proactive_primary_return_armed()
                        && self.current_pool_index != 0
                        && should_prefer_primary_return(
                            self.current_pool_index,
                            self.last_primary_failure_at,
                            Duration::from_secs(self.config.primary_return_stability_secs),
                            Instant::now(),
                        )
                    {
                        let uptime = session_start.elapsed();
                        info!(
                            session_secs = uptime.as_secs(),
                            current_pool_index = self.current_pool_index,
                            cooldown_s = self.config.primary_return_stability_secs,
                            "Proactive stable-primary-return: primary anti-flap cool-down elapsed — \
                             leaving healthy backup pool #{} to re-try primary pool #1",
                            self.current_pool_index + 1,
                        );
                        return Ok(SessionEndReason::PrimaryReturnDue);
                    }
                    // H-04 quota pool group: periodic rotation/probe
                    // evaluation — catches the interval-elapsed case while
                    // a healthy session simply has no new share verdicts
                    // (high difficulty / quiet pool). An indebted route enters
                    // the explicit drain even while submit verdicts overlap.
                    if let Some(decision) = self.quota_rotation_decision_now(is_donation) {
                        let uptime = session_start.elapsed();
                        info!(
                            session_secs = uptime.as_secs(),
                            current_pool = active_pool_index + 1,
                            target_pool = decision.pool_index + 1,
                            decision = ?decision.kind,
                            "Quota pool group: scheduled rotation/probe due — ending \
                             healthy session to serve the most under-served pool",
                        );
                        return self.drain_for_quota_rotation(&mut conn, decision).await;
                    }
                    if no_notify_failover_due(
                        last_notify_at,
                        Duration::from_secs(no_notify_failover_secs),
                        Instant::now(),
                    ) {
                        warn!(
                            no_notify_failover_secs,
                            "No mining.notify within the configured window — failing the \
                             session into failover (pool appears stalled)"
                        );
                        // G36 observe-only shadow (default-OFF): log what the LuxOS
                        // FSM would decide for this trigger; the return below still
                        // drives the real failover.
                        self.shadow_observe_failover(LuxosFailoverTrigger::PoolInactivity);
                        return Err(SessionError::NoNotifyTimeout);
                    }
                    if reject_rate_failover_pct > 0 {
                        let (session_acc, session_rej) = {
                            let s = self.stats.lock().await;
                            (
                                s.shares_accepted.saturating_sub(reject_baseline_accepted),
                                s.shares_rejected.saturating_sub(reject_baseline_rejected),
                            )
                        };
                        if reject_rate_failover_due(
                            session_acc,
                            session_rej,
                            reject_rate_failover_min_samples,
                            reject_rate_failover_pct,
                        ) {
                            warn!(
                                reject_rate_failover_pct,
                                session_accepted = session_acc,
                                session_rejected = session_rej,
                                "Session reject-rate exceeded the configured failover \
                                 threshold — failing the session into failover"
                            );
                            // G36 observe-only shadow (default-OFF): log what the
                            // LuxOS FSM would decide; the return below still drives
                            // the real failover.
                            self.shadow_observe_failover(LuxosFailoverTrigger::TooManyRejections);
                            return Err(SessionError::HighRejectRate);
                        }
                    }
                }
            }
        }
    }

    /// Parse the mining.subscribe result to extract extranonce1 and extranonce2_size.
    fn parse_subscribe_result(&mut self, result: &Value) -> Result<(), SessionError> {
        let arr = result
            .as_array()
            .ok_or_else(|| SessionError::ParseError("subscribe result not array".into()))?;

        // result[1] = extranonce1 (hex string)
        let en1_hex = arr
            .get(1)
            .and_then(|v| v.as_str())
            .ok_or_else(|| SessionError::ParseError("missing extranonce1".into()))?;

        let extranonce1 = hex::decode(en1_hex)
            .map_err(|e| SessionError::ParseError(format!("bad extranonce1 hex: {}", e)))?;

        // result[2] = extranonce2_size (integer)
        let raw_extranonce2_size = arr
            .get(2)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| SessionError::ParseError("missing extranonce2_size".into()))?;
        let extranonce2_size = usize::try_from(raw_extranonce2_size)
            .ok()
            .filter(|size| is_valid_v1_extranonce2_size(*size))
            .ok_or_else(|| {
                SessionError::ParseError(format!(
                    "invalid extranonce2_size {} (expected 1..={})",
                    raw_extranonce2_size, MAX_V1_EXTRANONCE2_SIZE
                ))
            })?;
        self.extranonce1 = extranonce1;
        self.extranonce2_size = extranonce2_size;
        self.session_generation = self.session_generation.checked_add(1).ok_or_else(|| {
            SessionError::ParseError("internal V1 session generation exhausted".into())
        })?;
        self.job_generation = 0;
        self.minimum_valid_job_generation = 0;
        self.subscription_work_domain = None;
        self.work_domains_by_namespace.clear();
        self.delivered_jobs.clear();
        self.nonce_dedup.reset();

        Ok(())
    }

    fn mint_work_generation(&mut self) -> Result<WorkGeneration, SessionError> {
        self.job_generation = self.job_generation.checked_add(1).ok_or_else(|| {
            SessionError::ParseError("internal V1 job generation exhausted".into())
        })?;
        Ok(WorkGeneration {
            session: self.session_generation,
            job: self.job_generation,
        })
    }

    fn new_work_domain(
        &self,
        generation: WorkGeneration,
    ) -> Result<Arc<V1WorkDomain>, SessionError> {
        V1WorkDomain::new(
            generation,
            self.extranonce2_size,
            self.work_control_tx.clone(),
        )
        .map_err(|error| SessionError::ParseError(error.to_string()))
    }

    /// Stage valid work without allocating a generation or publishing Mining.
    fn stage_handshake_notify(
        &mut self,
        msg: PoolMessage,
        difficulty: Option<f64>,
        pending: &mut Option<(JobTemplate, Option<f64>)>,
    ) -> Result<(), SessionError> {
        if let Some(mut job) = self.prepare_notify(msg)? {
            if let Some((previous, _)) = pending.as_ref() {
                job.clean_jobs |= previous.clean_jobs || previous.prev_block_hash != job.prev_block_hash;
            }
            self.invalid_jobs = 0;
            *pending = Some((job, difficulty));
        }
        Ok(())
    }

    /// Handle work received by an authorized session.
    async fn handle_notify(&mut self, msg: PoolMessage) -> Result<bool, SessionError> {
        let Some(job) = self.prepare_notify(msg)? else {
            return Ok(false);
        };
        self.publish_notify(job, self.current_difficulty).await?;
        Ok(true)
    }

    fn prepare_notify(&mut self, msg: PoolMessage) -> Result<Option<JobTemplate>, SessionError> {
        if let PoolMessage::Notify {
            job_id,
            prev_hash,
            coinbase1,
            coinbase2,
            merkle_branches,
            version,
            nbits,
            ntime,
            clean_jobs: pool_clean_jobs,
        } = msg
        {
            // Parse the hex job fields. bug-hunt MED (2026-05-28): a single
            // malformed-hex mining.notify (e.g. version "200000000" = u32 overflow,
            // ntime "zz", odd-length coinbase) must NOT `?`-propagate to
            // SessionError -> session teardown -> reconnect+backoff. That would let
            // one bad job from a flaky pool drop a healthy session. Mirror the
            // deliberate fail-soft posture of parse_set_difficulty + the extranonce2
            // guard below: log a warn, SKIP this one job, and keep the session (and
            // any live hashing on the previous job) alive. A closure collects the
            // parse so a single early-return covers every field uniformly.
            let parsed: Result<_, String> = (|| {
                let prev_block_hash =
                    parse_32_bytes(&prev_hash).map_err(|e| format!("prev_hash: {e}"))?;
                let coinbase1_bytes =
                    hex::decode(&coinbase1).map_err(|e| format!("coinbase1: {e}"))?;
                let coinbase2_bytes =
                    hex::decode(&coinbase2).map_err(|e| format!("coinbase2: {e}"))?;
                let mut merkle_branch_bytes = Vec::with_capacity(merkle_branches.len());
                for branch in &merkle_branches {
                    merkle_branch_bytes
                        .push(parse_32_bytes(branch).map_err(|e| format!("merkle_branch: {e}"))?);
                }
                let version_u32 =
                    u32::from_str_radix(&version, 16).map_err(|e| format!("version: {e}"))?;
                let nbits_u32 =
                    u32::from_str_radix(&nbits, 16).map_err(|e| format!("nbits: {e}"))?;
                let ntime_u32 =
                    u32::from_str_radix(&ntime, 16).map_err(|e| format!("ntime: {e}"))?;
                Ok((
                    prev_block_hash,
                    coinbase1_bytes,
                    coinbase2_bytes,
                    merkle_branch_bytes,
                    version_u32,
                    nbits_u32,
                    ntime_u32,
                ))
            })();
            let (
                prev_block_hash,
                coinbase1_bytes,
                coinbase2_bytes,
                merkle_branch_bytes,
                version_u32,
                nbits_u32,
                ntime_u32,
            ) = match parsed {
                Ok(t) => t,
                Err(reason) => {
                    warn!(
                        target: "stratum_v1",
                        job_id = %job_id,
                        reason = %reason,
                        "skipping malformed mining.notify job (keeping session + previous job \
                         alive) — a single bad job must not trigger reconnect+backoff"
                    );
                    return self.reject_job("invalid mining.notify").map(|_| None);
                }
            };

            // W5.4: dispatching work before mining.subscribe parsed
            // extranonce2_size is a protocol bug — every share submission
            // would land at offset 0 with an unsized counter. The constructor
            // seeds 0 as a sentinel, parse_subscribe_result writes the real
            // pool-provided 1..=8 value, and is_valid_v1_extranonce2_size
            // gates the parser so this check is the last line of defense
            // against a mining.notify arriving before mining.subscribe ack.
            //
            // W24-CRASH-1 (w24-protocol Finding 1): fail-soft instead of
            // `assert!`. The invariant currently holds — `parse_subscribe_result`
            // returns Err (never sets `subscribed`) outside 1..=MAX, and the
            // session loop only runs handle_notify post-handshake — so this is
            // defense-in-depth. But under `panic = "abort"` a fired assert would
            // abort the WHOLE daemon (not just this task) if a future refactor
            // ever broke the invariant. Dropping the malformed job is the safe
            // degradation: skip this one notify, keep the daemon (and any live
            // hashing on the previous job) alive. Happy-path behavior is
            // unchanged — when valid, control falls through exactly as before.
            if !(self.extranonce2_size > 0 && is_valid_v1_extranonce2_size(self.extranonce2_size)) {
                error!(
                    extranonce2_size = self.extranonce2_size,
                    max = MAX_V1_EXTRANONCE2_SIZE,
                    "mining.notify arrived with extranonce2_size not yet parsed from \
                     mining.subscribe response (sentinel 0 = uninitialized; valid range \
                     is 1..=max) — dropping this malformed job instead of dispatching \
                     work at offset 0. This should never happen post-handshake; \
                     investigate the subscribe/notify ordering if it recurs."
                );
                return self.reject_job("invalid mining.notify").map(|_| None);
            }

            if let Err(reason) = validate_coinbase(
                &coinbase1_bytes,
                &self.extranonce1,
                self.extranonce2_size,
                &coinbase2_bytes,
            ) {
                return self.reject_job(reason).map(|_| None);
            }

            return Ok(Some(JobTemplate {
                work_generation: WorkGeneration::UNTRACKED,
                v1_work_domain: None,
                job_id,
                prev_block_hash,
                coinbase1: coinbase1_bytes,
                coinbase2: coinbase2_bytes,
                merkle_branches: merkle_branch_bytes,
                version: version_u32,
                nbits: nbits_u32,
                ntime: ntime_u32,
                clean_jobs: pool_clean_jobs,
                share_target: [0; 32],
                extranonce1: self.extranonce1.clone(),
                extranonce2_size: self.extranonce2_size,
                version_mask: 0,
                merkle_root: [0; 32],
                pool_difficulty: 0.0,
            }));
        }
        Ok(None)
    }

    async fn publish_notify(
        &mut self,
        mut job: JobTemplate,
        difficulty: f64,
    ) -> Result<(), SessionError> {
        let pool_clean_jobs = job.clean_jobs;
        // A previous block change retires old work even if the pool omitted
        // the clean flag. `last_job` can outlive its subscription.
        let previous_block_changed = self.last_job.as_ref().is_some_and(|previous| {
            previous.work_generation.session == self.session_generation
                && previous.prev_block_hash != job.prev_block_hash
        });
        job.clean_jobs |= previous_block_changed;
        job.share_target = difficulty_to_target_for_basis(
            difficulty,
            self.config.honor_fractional_difficulty,
            self.target_basis,
        );
        job.pool_difficulty = difficulty;
        job.version_mask = self.version_mask;

        static NOTIFY_LOG_COUNT: std::sync::atomic::AtomicU32 =
            std::sync::atomic::AtomicU32::new(0);
        let notify_count = NOTIFY_LOG_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if notify_count < 2 {
            let branches_hex: Vec<String> = job.merkle_branches.iter().map(hex::encode).collect();
            info!(
                job_id = %job.job_id,
                version = %format_args!("{:08x}", job.version),
                prev_hash = %hex::encode(job.prev_block_hash),
                ntime = %format_args!("{:08x}", job.ntime),
                nbits = %format_args!("{:08x}", job.nbits),
                coinbase1 = %hex::encode(&job.coinbase1),
                coinbase2 = %hex::encode(&job.coinbase2),
                extranonce1 = %hex::encode(&job.extranonce1),
                extranonce2_size = job.extranonce2_size,
                merkle_branches = ?branches_hex,
                "RAW_NOTIFY[{}]: Full Stratum job data for offline verification",
                notify_count,
            );
        }

        // All jobs under the subscription extranonce parameters share a
        // linear allocator, even when the pool replays an older job ID.
        let generation = self.mint_work_generation()?;
        let domain = if let Some(domain) = &self.subscription_work_domain {
            domain
                .rotate_generation_preserving_cursor(generation)
                .map_err(|error| SessionError::ParseError(error.to_string()))?;
            Arc::clone(domain)
        } else {
            let domain = self.new_work_domain(generation)?;
            self.subscription_work_domain = Some(Arc::clone(&domain));
            self.work_domains_by_namespace.insert(
                (self.extranonce1.clone(), self.extranonce2_size),
                Arc::clone(&domain),
            );
            domain
        };
        job.work_generation = generation;
        job.v1_work_domain = Some(domain);
        self.retain_delivered_jobs();
        if self.delivered_jobs.len() >= MAX_DELIVERED_V1_JOBS {
            // Bounded delivered-job table reached capacity: explicitly retire
            // prior generations with clean_jobs instead of silently evicting
            // a live nonclean template.
            job.clean_jobs = true;
        }
        if job.clean_jobs || self.minimum_valid_job_generation == 0 {
            self.minimum_valid_job_generation = generation.job;
            self.retain_delivered_jobs();
            self.nonce_dedup
                .retain_valid_from(self.session_generation, self.minimum_valid_job_generation);
        }
        self.deliver_pool_job(job.clone()).await?;
        self.record_delivered_job(&job);
        if !self.mining_state_announced {
            self.mining_state_announced = true;
            self.send_status(StratumStatus::StateChanged(StratumState::Mining))
                .await;
        }
        self.invalid_jobs = 0;
        let mut stats = self.stats.lock().await;
        stats.jobs_received += 1;
        let total_jobs = stats.jobs_received;

        if job.clean_jobs {
            info!(
                job_id = %job.job_id,
                prev_hash = %hex::encode(&job.prev_block_hash[..8]),
                merkle_branches = job.merkle_branches.len(),
                pool_target_difficulty = difficulty,
                total_jobs,
                pool_clean_jobs,
                previous_block_changed,
                "Clean job admitted. Retiring previous work and switching to the new template."
            );
        } else {
            debug!(
                job_id = %job.job_id,
                difficulty,
                total_jobs,
                "New job '{}' received (same block, updated template). Jobs received this session: {}",
                job.job_id, total_jobs,
            );
        }
        self.last_job = Some(job);
        Ok(())
    }

    async fn deliver_pool_job(&self, job: JobTemplate) -> Result<(), SessionError> {
        let dispatch_deadline = Instant::now() + DISPATCH_DELIVERY_BUDGET;
        let deadline = self
            .submit_response_deadline()
            .map_or(dispatch_deadline, |response_deadline| {
                response_deadline.min(dispatch_deadline)
            });
        if tokio::time::timeout_at(deadline.into(), self.job_tx.send(job))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            return Ok(());
        }
        warn!("Job channel full or closed — work dispatcher may have crashed or is backed up. New jobs can't reach the ASICs!");
        Err(SessionError::DispatcherUnavailable)
    }

    /// Re-dispatch the current job after a mid-session parameter change.
    ///
    /// Every refresh invalidates queued ASIC work and rotates the internal
    /// share-validity generation. `preserve_cursor` distinguishes changes that
    /// leave the hash namespace intact (version-mask updates) from changes that
    /// alter it (a genuinely new extranonce1/width):
    ///
    /// - `true`: atomically revoke old clones but retain the next EN2 value.
    /// - `false`: select the retained `(extranonce1, width)` domain, creating it
    ///   only on first sight. A later A -> B -> A resumes A's cursor.
    async fn refresh_current_job(
        &mut self,
        reason: &str,
        preserve_cursor: bool,
    ) -> Result<(), SessionError> {
        let Some(mut job) = self.last_job.clone() else {
            return Ok(());
        };

        // W5.4: refresh path runs after set_extranonce / set_version_mask /
        // similar mid-session updates. last_job only exists if at least one
        // prior notify was dispatched, which already required extranonce2_size
        // to be valid. Re-check here to keep the contract local to the call
        // site so a future refactor that reorders init can't silently
        // produce a sentinel-sized refresh.
        //
        // W24-CRASH-1 (w24-protocol Finding 1): fail-soft instead of `assert!`.
        // Same rationale as handle_notify — the invariant holds today, but under
        // `panic = "abort"` a fired assert would abort the whole daemon. Skip the
        // refresh (the previous `last_job` stays active for hash-on-disconnect)
        // rather than crash. Happy-path behavior is unchanged.
        if !(self.extranonce2_size > 0 && is_valid_v1_extranonce2_size(self.extranonce2_size)) {
            error!(
                extranonce2_size = self.extranonce2_size,
                reason,
                max = MAX_V1_EXTRANONCE2_SIZE,
                "refresh_current_job invoked with invalid extranonce2_size \
                 (expected 1..=max) — skipping the refresh instead of rebuilding \
                 a sentinel-sized job. The previous job remains active."
            );
            return Ok(());
        }

        job.extranonce1 = self.extranonce1.clone();
        job.extranonce2_size = self.extranonce2_size;
        if let Err(reason) = validate_coinbase(
            &job.coinbase1,
            &job.extranonce1,
            job.extranonce2_size,
            &job.coinbase2,
        ) {
            let _ = self.reject_job(reason);
            return Ok(());
        }
        job.version_mask = self.version_mask;
        // Difficulty applies only to subsequent mining.notify jobs. A parameter
        // refresh of the current wire job keeps its notify-time target.
        job.clean_jobs = true;
        let work_generation = match self.mint_work_generation() {
            Ok(generation) => generation,
            Err(error) => {
                error!(%error, reason, "Cannot mint a fresh V1 work generation");
                return Ok(());
            }
        };
        let work_domain = if preserve_cursor {
            let Some(domain) = job.v1_work_domain.clone() else {
                error!(
                    reason,
                    "Cannot preserve cursor for a V1 job with no work domain"
                );
                return Ok(());
            };
            if let Err(error) = domain.rotate_generation_preserving_cursor(work_generation) {
                error!(%error, reason, "Cannot rotate the V1 work generation");
                return Ok(());
            }
            domain
        } else {
            // First revoke the previously active namespace so queued builders
            // cannot continue allocating after set_extranonce switches away.
            if let Some(active) = self.subscription_work_domain.clone() {
                if let Err(error) = active.rotate_generation_preserving_cursor(work_generation) {
                    error!(%error, reason, "Cannot revoke the prior V1 work namespace");
                    return Ok(());
                }
            }

            let namespace = (self.extranonce1.clone(), self.extranonce2_size);
            if let Some(domain) = self.work_domains_by_namespace.get(&namespace).cloned() {
                if let Err(error) = domain.rotate_generation_preserving_cursor(work_generation) {
                    error!(%error, reason, "Cannot resume the retained V1 work namespace");
                    return Ok(());
                }
                domain
            } else {
                let domain = match self.new_work_domain(work_generation) {
                    Ok(domain) => domain,
                    Err(error) => {
                        error!(%error, reason, "Cannot create a fresh V1 work namespace");
                        return Ok(());
                    }
                };
                self.work_domains_by_namespace
                    .insert(namespace, Arc::clone(&domain));
                domain
            }
        };
        job.work_generation = work_generation;
        self.subscription_work_domain = Some(Arc::clone(&work_domain));
        job.v1_work_domain = Some(work_domain);
        self.minimum_valid_job_generation = work_generation.job;
        self.retain_delivered_jobs();
        self.nonce_dedup
            .retain_valid_from(self.session_generation, self.minimum_valid_job_generation);
        self.deliver_pool_job(job.clone()).await?;
        self.record_delivered_job(&job);
        self.last_job = Some(job);
        info!(reason, "Rebuilt current job with updated session parameters");
        Ok(())
    }

    fn retain_delivered_jobs(&mut self) {
        let session = self.session_generation;
        let min_job = self.minimum_valid_job_generation;
        self.delivered_jobs.retain(|rec| {
            rec.work_generation.session == session && rec.work_generation.job >= min_job
        });
    }

    fn record_delivered_job(&mut self, job: &JobTemplate) {
        self.retain_delivered_jobs();
        self.delivered_jobs.push_back(DeliveredJobRecord {
            work_generation: job.work_generation,
            job_id: job.job_id.clone(),
            base_version: job.version,
            version_mask: job.version_mask,
            version_rolling_negotiated: self.version_rolling_negotiated,
        });
    }

    fn validate_and_normalize_submit_version(&self, share: &mut ValidShare) -> bool {
        let Some(delivered) = self.delivered_jobs.iter().rev().find(|rec| {
            rec.work_generation == share.work_generation && rec.job_id == share.job_id
        }) else {
            warn!(
                job_id = %share.job_id,
                work_generation = ?share.work_generation,
                "Dropping share for unknown or retired V1 job identity before pool submission"
            );
            return false;
        };

        if ((share.version ^ delivered.base_version) & !delivered.version_mask) != 0 {
            warn!(
                job_id = %share.job_id,
                work_generation = ?share.work_generation,
                share_version = %format_args!("{:08x}", share.version),
                base_version = %format_args!("{:08x}", delivered.base_version),
                version_mask = %format_args!("{:08x}", delivered.version_mask),
                "Dropping share whose hashed version modifies bits outside the delivered job mask"
            );
            return false;
        }

        if !delivered.version_rolling_negotiated || delivered.version_mask == 0 {
            let is_latest_job = self.last_job.as_ref().is_some_and(|job| {
                job.work_generation == delivered.work_generation && job.job_id == delivered.job_id
            });
            let exceptional_bits = share.version_bits.as_deref().is_some_and(|bits| {
                !delivered.version_rolling_negotiated || bits != "00000000"
            });
            if exceptional_bits && !is_latest_job {
                warn!(
                    job_id = %share.job_id,
                    "Dropping ambiguous older share version fields without rewriting its header"
                );
                return false;
            }
            share.version_bits = if delivered.version_rolling_negotiated {
                Some("00000000".to_string())
            } else {
                None
            };
            return true;
        }

        match share.version_bits.as_deref() {
            Some(raw_bits) => {
                let Some(wire_bits) = parse_exact_version_bits_hex(raw_bits) else {
                    warn!(
                        job_id = %share.job_id,
                        version_bits = %raw_bits,
                        "Dropping share with malformed BIP310 version_bits field"
                    );
                    return false;
                };
                if (wire_bits & !delivered.version_mask) != 0 {
                    warn!(
                        job_id = %share.job_id,
                        version_bits = %raw_bits,
                        version_mask = %format_args!("{:08x}", delivered.version_mask),
                        "Dropping share whose version_bits sets bits outside the delivered job mask"
                    );
                    return false;
                }
                let reconstructed = (delivered.base_version & !delivered.version_mask)
                    | (wire_bits & delivered.version_mask);
                if reconstructed != share.version {
                    warn!(
                        job_id = %share.job_id,
                        version_bits = %raw_bits,
                        share_version = %format_args!("{:08x}", share.version),
                        reconstructed = %format_args!("{:08x}", reconstructed),
                        "Dropping share whose pool-reconstructed BIP310 version disagrees with hashed header"
                    );
                    return false;
                }
                true
            }
            None => {
                if share.version != delivered.base_version {
                    warn!(
                        job_id = %share.job_id,
                        share_version = %format_args!("{:08x}", share.version),
                        base_version = %format_args!("{:08x}", delivered.base_version),
                        "Dropping rolled share missing BIP310 version_bits field"
                    );
                    return false;
                }
                true
            }
        }
    }

    fn prepare_dispatcher_for_pool_switch(&mut self) {
        self.retire_held_share("pool_switch");
        self.last_job = None;
        self.delivered_jobs.clear();
        self.last_stale_jobs_flushed_on_switch = false;
        // D-01: drop per-job nonce-dedup history at the pool boundary. Job IDs
        // are pool-scoped and short job IDs are recycled across pools, so a
        // recycled `job_id` from the old pool could otherwise wrongly mark a
        // valid nonce mined for the new pool's same-named job as a duplicate and
        // drop it pre-submit. The dedup window only needs to span a single live
        // pool session.
        self.nonce_dedup.reset();
    }

    async fn flush_dispatcher_for_pool_switch(
        &mut self,
        is_donation: bool,
        run_deadline: Option<Instant>,
    ) -> Result<(), V1RunEnd> {
        self.prepare_dispatcher_for_pool_switch();
        self.pool_switch_flush_pending = true;
        // End the quota drain on its original absolute deadline. A stalled
        // live queue enters recovery with no permission to hand over work.
        let caller_deadline = run_deadline.into_iter().chain(self.quota_rotation_flush_deadline).min();
        loop {
            let now = Instant::now();
            if !self.job_tx.is_closed()
                && !self.share_rx.is_closed()
                && caller_deadline.is_some_and(|end| now >= end)
            {
                return Err(V1RunEnd::DeadlineElapsed);
            }
            let observation = now + DISPATCH_DELIVERY_BUDGET;
            let deadline = caller_deadline.map_or(observation, |end| end.min(observation));
            let dispatcher = self.job_tx.clone();
            let reserve = tokio::time::timeout_at(deadline.into(), dispatcher.reserve_owned());
            match self.wait_disconnected_phase(reserve, "pool switch").await {
                PipelinePhase::Ready(Ok(Ok(permit)))
                    if !self.share_rx.is_closed() && !self.job_tx.is_closed() =>
                {
                    if caller_deadline.is_some_and(|end| Instant::now() >= end) {
                        return Err(V1RunEnd::DeadlineElapsed);
                    }
                    permit.send(JobTemplate::flush_only(self.current_difficulty));
                    self.pool_switch_flush_pending = false;
                    self.last_stale_jobs_flushed_on_switch = true;
                    return Ok(());
                }
                PipelinePhase::Ready(Err(_)) if !self.job_tx.is_closed() && !self.share_rx.is_closed() => {
                    if caller_deadline.is_some_and(|end| Instant::now() >= end) {
                        return Err(V1RunEnd::DeadlineElapsed);
                    }

                    let status = self.failover_status("dispatcher_stalled", 0, 0);
                    self.stats.lock().await.failover = status.clone();
                    let _ = self.status_tx.try_send(StratumStatus::PoolFailoverUpdated(status));
                    warn!(is_donation, "Waiting for dispatcher capacity before switching pools");
                }
                PipelinePhase::Ready(_) if self.job_tx.is_closed() => {
                    // An issued permit can outlive the producer. Only drain queued
                    // shares here so terminal cleanup never waits for that permit.
                    self.share_rx.close();
                    let mut dropped = 0;
                    while let Ok(share) = self.share_rx.try_recv() {
                        dropped += 1;
                        Self::log_disconnected_share_drop("pool switch", dropped, &share);
                    }
                    Self::log_disconnected_share_summary("pool switch", dropped);
                    self.publish_terminal_pipeline_status("dispatcher_unavailable").await;
                    return Err(V1RunEnd::PipelineClosed);
                }
                PipelinePhase::Ready(_) | PipelinePhase::PipelineStopped => {
                    self.stop_closed_disconnected_pipeline().await;
                    return Err(V1RunEnd::PipelineClosed);
                }
            }
        }
    }

    /// Handle a response to a mining.submit request.
    ///
    /// The pool responds to each share submission with either:
    /// - `result: true` — share accepted, we earn credit
    /// - `error: [code, message]` — share rejected, no credit
    ///
    /// Common rejection reasons:
    /// - "Stale" (21): We submitted work for an old block (new block was found first)
    /// - "Duplicate" (22): We already submitted this exact nonce
    /// - "Low difficulty" (23): The share doesn't meet the pool's target
    /// - "Job not found" (20): The job_id is unknown (pool may have pruned it)
    ///   Handle a pool `Response` message to a prior `mining.submit`.
    ///
    /// Returns `true` when the pool's reject signals that the session itself is
    /// dead (worker no longer authorized / not subscribed) — not just a
    /// share-level reject. The caller MUST terminate the session cleanly so the
    /// outer loop reconnects or fails over, rather than burning further shares
    /// into a pool that will never credit them. Returns `false` on share-level
    /// rejects (low-diff, duplicate, stale, unknown job) which are non-fatal.
    async fn handle_submit_response(
        &mut self,
        id: u64,
        result: Option<Value>,
        error: Option<Value>,
    ) -> bool {
        if error.as_ref().is_none_or(Value::is_null)
            && result.as_ref().and_then(Value::as_bool).is_none()
        {
            warn!(
                id,
                "Ambiguous share response; retaining unresolved request and deadline"
            );
            return false;
        }
        let matched_submit = if let Some(pos) = self
            .pending_submits
            .iter()
            .position(|pending| pending.request_id == id)
        {
            Some(self.pending_submits.remove(pos))
        } else {
            warn!(
                id,
                pending_len = self.pending_submits.len(),
                phase = ?self.donation_phase,
                result = ?result,
                error = ?error,
                "Submit response had no correlated pending share metadata"
            );
            None
        };

        // Measure pool latency from submit to response
        let latency_ms = if let Some(pending) = matched_submit.as_ref() {
            let latency = pending.submitted_at.elapsed().as_millis() as u64;

            // Update stats with latency
            //
            // LANE S: the submit→response RTT was previously stored only in the
            // ambiguous `latency_ms` scalar (0 == "never measured" == "0 ms").
            // Surface the same already-measured sample as the honest
            // None-before-sample `last_latency_ms` and the per-pool
            // `per_pool_latency_ms` vector so the dashboard can show latency for
            // the primary and every backup independently. No new measurement is
            // taken here — only the existing `latency` value is propagated.
            {
                let active = self.current_pool_index;
                let pool_count = self.pool_count();
                let mut stats = self.stats.lock().await;
                stats.latency_ms = latency;
                stats.shares_unresolved = self.unresolved_share_count();
                let sample = latency.min(u32::MAX as u64) as u32;
                stats.last_latency_ms = Some(sample);
                if stats.per_pool_latency_ms.len() < pool_count {
                    stats.per_pool_latency_ms.resize(pool_count, None);
                }
                if let Some(slot) = stats.per_pool_latency_ms.get_mut(active) {
                    *slot = Some(sample);
                }
            }

            // Report latency to the daemon
            self.send_status(StratumStatus::Latency(latency)).await;

            Some(latency)
        } else {
            None
        };

        let correlated_job_id = matched_submit
            .as_ref()
            .map(|pending| pending.share.job_id.clone())
            .unwrap_or_else(|| format!("unmatched-submit-{}", id));
        let correlated_meta = matched_submit.as_ref().map(|pending| ShareEventMeta {
            share: pending.share.clone(),
        });
        // Donation-observability lane: attribute the correlated verdict to
        // the donation metrics when the submit went to a donation route (the
        // flag was set at submit time — never re-derived from config here).
        let matched_donation_route = matched_submit
            .as_ref()
            .is_some_and(|pending| pending.donation_route);

        // SEC + telemetry integrity: a submit response we cannot correlate to a
        // pending share (its `id` is not in `pending_submits` — a duplicate/late
        // ack, a response for an already-`trim_pending_submits`'d submit, or a
        // hostile/MITM pool spamming `{"id":N,"result":true}`) must NOT be counted
        // as an accepted/rejected share. Counting phantom shares (a) inflates
        // proof-of-mining telemetry, (b) lets a bad pool hold its computed
        // reject-rate below `reject_rate_failover_pct` and SUPPRESS reject-rate
        // failover (stranding the miner), and (c) feeds fake accepts into the
        // rolling-acceptance autotuner step-up gate. We already `warn!`'d above.
        // A genuine session-fatal auth revoke is still honored for reconnect, but
        // no share counter / acceptance tracker / status is touched.
        let Some(matched_submit) = matched_submit.as_ref() else {
            if let Some(err) = &error {
                if !err.is_null() {
                    let (code, msg) = parse_error(err);
                    let msg_lower = msg.to_lowercase();
                    let auth_fatal = code == 24
                        || msg_lower.contains("unauthoriz")
                        || msg_lower.contains("not authenticated")
                        || msg_lower.contains("not subscribed");
                    if auth_fatal {
                        error!(
                            id,
                            code,
                            msg = %msg,
                            "Pool sent a session-fatal auth error on an UNCORRELATED submit response — reconnecting"
                        );
                        return true;
                    }
                }
            }
            return false;
        };
        let pool_target_difficulty = matched_submit.share.pool_target_difficulty;

        if let Some(err) = &error {
            if !err.is_null() {
                let (code, msg) = parse_error(err);

                // Detect session-fatal "auth revoked" style rejects. Conservative
                // match: Stratum V1 code 24 is the conventional "Unauthorized
                // worker" from bmminer-era pools, and message-pattern matches
                // catch other pools that use different codes. We deliberately
                // do NOT include code 25 here — legacy pools use 25 for
                // low-difficulty, treating it as auth-fatal would disconnect
                // every time difficulty tuning drifts.
                let msg_lower = msg.to_lowercase();
                let auth_fatal = code == 24
                    || msg_lower.contains("unauthoriz")
                    || msg_lower.contains("not authenticated")
                    || msg_lower.contains("not subscribed");

                // Provide educational context based on the error code (gap-swarm F-011:
                // canonical Stratum V1 + BIP310 reject-code table 20-27; pure operator
                // text — does NOT change the auth_fatal reconnect gate above).
                let advice = reject_code_advice(code);

                if auth_fatal {
                    error!(
                        id,
                        job_id = %correlated_job_id,
                        code,
                        msg = %msg,
                        "POOL REVOKED SESSION mid-mining (error {}: '{}'){}",
                        code, msg, advice,
                    );
                } else {
                    warn!(
                        id,
                        job_id = %correlated_job_id,
                        nonce = correlated_meta.as_ref().map(|meta| meta.share.nonce.as_str()),
                        ntime = correlated_meta.as_ref().map(|meta| meta.share.ntime.as_str()),
                        extranonce2 = correlated_meta.as_ref().map(|meta| meta.share.extranonce2.as_str()),
                        version_bits = correlated_meta.as_ref().and_then(|meta| meta.share.version_bits.as_deref()),
                        version = correlated_meta.as_ref().map(|meta| meta.share.version),
                        code,
                        msg = %msg,
                        "SHARE REJECTED by pool (error {}: '{}'){} Rejected shares don't earn mining credit.",
                        code, msg, advice,
                    );
                }

                self.send_status(StratumStatus::ShareRejected {
                    job_id: correlated_job_id,
                    error_code: code,
                    error_msg: msg,
                    meta: correlated_meta,
                })
                .await;

                // Donation-observability lane: publish the refreshed metrics
                // for a donation-route rejection (bounded delivery).
                if matched_donation_route {
                    self.send_donation_metrics_event().await;
                }

                // W6.3: record the rejection in the rolling 30-min
                // acceptance tracker BEFORE locking stats so the
                // dashboard surface (rolling_acceptance_pct on
                // StratumStats) reflects the new sample atomically.
                self.acceptance_tracker.record_share(false);
                let rolling_pct = self.acceptance_tracker.rolling_acceptance_pct();
                let rolling_count = self.acceptance_tracker.rolling_count();

                let mut stats = self.stats.lock().await;
                stats.shares_rejected += 1;
                stats.shares_unresolved = self.unresolved_share_count();
                stats.rolling_acceptance_pct = rolling_pct;
                stats.rolling_acceptance_count = rolling_count;
                // QUOTA-LIVENESS: rejects are the conversion-ratio
                // denominator the paired telemetry owes the operator —
                // recorded for BOTH modes, never a service credit in
                // either (user-route only, mirroring the accepted credit).
                if !matched_donation_route {
                    if let Some(scheduler) = self.quota_scheduler.as_mut() {
                        scheduler.record_rejected(self.current_pool_index);
                    }
                    if let Some(status) = self.quota_telemetry_from_scheduler() {
                        stats.quota = status;
                    }
                }
                if matched_donation_route {
                    // Donation-observability lane (merged into the existing
                    // lock acquisition).
                    stats.donation_metrics.note_share_rejected();
                }
                let total_accepted = stats.shares_accepted;
                let total_rejected = stats.shares_rejected;
                drop(stats);
                self.send_status(StratumStatus::RollingAcceptanceUpdated {
                    pct: rolling_pct,
                    accepted: rolling_count.0,
                    total: rolling_count.1,
                })
                .await;
                let reject_pct = if total_accepted + total_rejected > 0 {
                    total_rejected as f64 / (total_accepted + total_rejected) as f64 * 100.0
                } else {
                    0.0
                };
                if reject_pct > 5.0 && (total_accepted + total_rejected) > 10 {
                    warn!(
                        reject_pct = format_args!("{:.1}%", reject_pct),
                        accepted = total_accepted,
                        rejected = total_rejected,
                        "Share rejection rate is {:.1}% — above 5% is concerning. Check: network latency to pool, difficulty settings, clock sync, and ASIC health.",
                        reject_pct,
                    );
                }
                return auth_fatal;
            }
        }

        if result == Some(Value::Bool(true)) {
            // W6.3: rolling acceptance is updated on the accept branch
            // too. Without this the percentage would drift toward 0% as
            // rejections roll off the window with no positives to
            // counter them.
            self.acceptance_tracker.record_share(true);
            let rolling_pct = self.acceptance_tracker.rolling_acceptance_pct();
            let rolling_count = self.acceptance_tracker.rolling_count();

            let mut stats = self.stats.lock().await;
            stats.shares_accepted += 1;
            stats.shares_unresolved = self.unresolved_share_count();
            stats.rolling_acceptance_pct = rolling_pct;
            stats.rolling_acceptance_count = rolling_count;
            if matched_donation_route {
                // Donation-observability lane (merged into the existing
                // lock acquisition).
                stats.donation_metrics.note_share_accepted();
            }
            let total = stats.shares_accepted;
            drop(stats);

            // H-04 quota pool group (2026-11-04): the quota accounting law
            // consumes ACCEPTED user-route shares — the current pool index
            // IS the session's pool (donation sessions never change it and
            // are excluded by `matched_donation_route`, mirroring the
            // per-pool latency attribution above). A pool that rejects or
            // never sees shares accrues service debt instead — that debt
            // is what drives rotation, failover targets, and recovery.
            // QUOTA-LIVENESS (round-4): under submitted_work mode this
            // stays the parallel recorded accounting (never discarded),
            // and the paired telemetry refreshes beside it.
            if !matched_donation_route {
                if let Some(scheduler) = self.quota_scheduler.as_mut() {
                    scheduler.record_accepted(self.current_pool_index);
                }
                if let Some(status) = self.quota_telemetry_from_scheduler() {
                    let mut stats = self.stats.lock().await;
                    stats.quota = status;
                }
            }

            // Log accepted shares at info level every 10th share, debug otherwise
            // This keeps logs readable during steady-state mining while still
            // showing progress for users watching the console
            let latency_str = latency_ms
                .map(|l| format!(" [{}ms]", l))
                .unwrap_or_default();

            if total % 10 == 0 || total <= 3 {
                info!(
                    id,
                    job_id = %correlated_job_id,
                    nonce = correlated_meta.as_ref().map(|meta| meta.share.nonce.as_str()),
                    ntime = correlated_meta.as_ref().map(|meta| meta.share.ntime.as_str()),
                    extranonce2 = correlated_meta.as_ref().map(|meta| meta.share.extranonce2.as_str()),
                    version_bits = correlated_meta.as_ref().and_then(|meta| meta.share.version_bits.as_deref()),
                    version = correlated_meta.as_ref().map(|meta| meta.share.version),
                    total_accepted = total,
                    difficulty = pool_target_difficulty,
                    latency_ms = latency_ms.unwrap_or(0),
                    "Share ACCEPTED by pool (#{} at pool target difficulty {}{}). Each accepted share earns proportional credit toward block rewards.",
                    total, pool_target_difficulty, latency_str,
                );
            } else {
                debug!(
                    id,
                    job_id = %correlated_job_id,
                    nonce = correlated_meta.as_ref().map(|meta| meta.share.nonce.as_str()),
                    ntime = correlated_meta.as_ref().map(|meta| meta.share.ntime.as_str()),
                    version_bits = correlated_meta.as_ref().and_then(|meta| meta.share.version_bits.as_deref()),
                    version = correlated_meta.as_ref().map(|meta| meta.share.version),
                    total_accepted = total,
                    latency_ms = latency_ms.unwrap_or(0),
                    "Share accepted (#{} at pool target diff {}{})",
                    total,
                    pool_target_difficulty,
                    latency_str,
                );
            }

            let achieved_difficulty = correlated_meta
                .as_ref()
                .and_then(|meta| meta.share.achieved_difficulty);
            self.send_status(StratumStatus::ShareAccepted {
                job_id: correlated_job_id,
                pool_target_difficulty,
                achieved_difficulty,
                meta: correlated_meta,
            })
            .await;
            // Donation-observability lane: publish the refreshed metrics for
            // a donation-route acceptance (bounded delivery).
            if matched_donation_route {
                self.send_donation_metrics_event().await;
            }
            self.send_status(StratumStatus::RollingAcceptanceUpdated {
                pct: rolling_pct,
                accepted: rolling_count.0,
                total: rolling_count.1,
            })
            .await;
        } else if result == Some(Value::Bool(false)) {
            warn!(
                id,
                job_id = %correlated_job_id,
                nonce = correlated_meta.as_ref().map(|meta| meta.share.nonce.as_str()),
                ntime = correlated_meta.as_ref().map(|meta| meta.share.ntime.as_str()),
                version_bits = correlated_meta.as_ref().and_then(|meta| meta.share.version_bits.as_deref()),
                version = correlated_meta.as_ref().map(|meta| meta.share.version),
                "Pool returned result=false for mining.submit without an explicit error payload"
            );

            self.send_status(StratumStatus::ShareRejected {
                job_id: correlated_job_id,
                error_code: -1,
                error_msg: "submit returned false".to_string(),
                meta: correlated_meta,
            })
            .await;

            // Donation-observability lane: a bare result=false is still a
            // rejection — attribute it to the donation metrics when the
            // submit went to a donation route (bounded delivery).
            if matched_donation_route {
                self.send_donation_metrics_event().await;
            }

            // W6.3: bare result=false (no error payload) is still a
            // rejection — record it on the rolling tracker so the
            // step-up gate sees it.
            self.acceptance_tracker.record_share(false);
            let rolling_pct = self.acceptance_tracker.rolling_acceptance_pct();
            let rolling_count = self.acceptance_tracker.rolling_count();

            let mut stats = self.stats.lock().await;
            stats.shares_rejected += 1;
            stats.shares_unresolved = self.unresolved_share_count();
            stats.rolling_acceptance_pct = rolling_pct;
            stats.rolling_acceptance_count = rolling_count;
            if matched_donation_route {
                // Donation-observability lane (merged into the existing
                // lock acquisition).
                stats.donation_metrics.note_share_rejected();
            }
            drop(stats);
            self.send_status(StratumStatus::RollingAcceptanceUpdated {
                pct: rolling_pct,
                accepted: rolling_count.0,
                total: rolling_count.1,
            })
            .await;
        } else {
            // Ambiguous submit response: no error payload AND result is neither
            // `true` nor `false` (e.g. a non-conformant pool that returns
            // `{"id":N,"result":null,"error":null}`, or an unexpected JSON
            // shape). Before this branch the pending share was silently removed
            // from `pending_submits` and counted as NEITHER accepted nor
            // rejected, with NO log line — so an operator watching share
            // accounting during bring-up would see the submitted share simply
            // vanish. Log it (observability-only; we deliberately do NOT count
            // it as accepted/rejected since the pool gave no verdict, and we do
            // NOT tear down the session — mining continues).
            warn!(
                id,
                job_id = %correlated_job_id,
                nonce = correlated_meta.as_ref().map(|meta| meta.share.nonce.as_str()),
                ntime = correlated_meta.as_ref().map(|meta| meta.share.ntime.as_str()),
                result = ?result,
                "Pool returned an ambiguous mining.submit response (no error, result is neither true nor false) — share is unresolved (NOT counted as accepted or rejected). If this repeats, the pool may be non-conformant; check the pool's Stratum V1 implementation."
            );
        }

        // No error branch taken (normal accepted or unknown result) — not auth-fatal.
        false
    }

    fn trim_pending_submits(&mut self) -> u64 {
        if self.pending_submits.len() <= MAX_PENDING_SUBMITS {
            return 0;
        }

        let overflow = self.pending_submits.len() - MAX_PENDING_SUBMITS;
        let dropped: Vec<_> = self.pending_submits.drain(..overflow).collect();
        if let Some(oldest) = dropped.first() {
            self.evicted_unanswered_at = Some(
                self.evicted_unanswered_at
                    .map_or(oldest.submitted_at, |prior| prior.min(oldest.submitted_at)),
            );
        }
        self.retired_unresolved = self.retired_unresolved.saturating_add(overflow as u64);
        self.pending_submit_dropped = self.pending_submit_dropped.saturating_add(overflow as u64);
        if let (Some(first), Some(last)) = (dropped.first(), dropped.last()) {
            warn!(
                dropped = overflow,
                dropped_total = self.pending_submit_dropped,
                oldest_request_id = first.request_id,
                newest_request_id = last.request_id,
                oldest_age_ms = first.submitted_at.elapsed().as_millis() as u64,
                newest_age_ms = last.submitted_at.elapsed().as_millis() as u64,
                pending_remaining = self.pending_submits.len(),
                "Trimming oldest pending submit correlation records to cap queue growth"
            );
        }
        overflow as u64
    }

    fn clear_orphaned_pending_submits(&mut self, context: &str) -> u64 {
        self.evicted_unanswered_at = None;
        if self.pending_submits.is_empty() {
            return 0;
        }

        let orphaned_count = self.pending_submits.len() as u64;
        let oldest_age_ms = self
            .pending_submits
            .first()
            .map(|pending| pending.submitted_at.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let newest_age_ms = self
            .pending_submits
            .last()
            .map(|pending| pending.submitted_at.elapsed().as_millis() as u64)
            .unwrap_or(0);
        warn!(
            context,
            orphaned = self.pending_submits.len(),
            oldest_age_ms,
            newest_age_ms,
            "Clearing orphaned pending submit correlations from an ended session"
        );
        self.retired_unresolved = self.retired_unresolved.saturating_add(orphaned_count);
        self.pending_submits.clear();
        orphaned_count
    }

    /// Drain in-flight `mining.submit` acks then half-close the write side.
    ///
    /// Called only on daemon clean-stop (share channel closed). Does not mint
    /// `VerifiedRailCut`. Timed out acks stay unresolved in the stats.
    async fn flush_pending_submits_on_clean_stop(&mut self, conn: &mut StratumConnection) {
        let plan = plan_clean_stop_flush(self.pending_share.is_some(), self.pending_submits.len());
        debug_assert!(
            !plan.reconnect && plan.shutdown_write,
            "clean-stop must FIN the pool session and must not reconnect"
        );
        let deadline = Instant::now() + CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT;
        while !self.pending_submits.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                warn!(
                    orphaned = self.pending_submits.len(),
                    timeout_ms = CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT.as_millis() as u64,
                    "Clean-stop submit flush timed out; remaining acks are unresolved (not VerifiedRailCut)"
                );
                break;
            }
            match tokio::time::timeout(remaining, conn.read_line()).await {
                Ok(Ok(Some(line))) => match parse_pool_message(&line) {
                    Ok(PoolMessage::Response { id, result, error }) => {
                        let _ = self.handle_submit_response(id, result, error).await;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        debug!(
                            %error,
                            line_len = line.len(),
                            "Skipping un-parseable pool line during clean-stop flush"
                        );
                    }
                },
                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
            }
        }
        if plan.shutdown_write {
            match tokio::time::timeout(CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT, conn.shutdown_write()).await
            {
                Ok(Ok(())) => {
                    info!("Clean-stop flushed submits and shut down the Stratum write half")
                }
                Ok(Err(error)) => {
                    warn!(%error, "Clean-stop write-half shutdown failed; pool may still see a reset")
                }
                Err(_) => {
                    warn!("Clean-stop write-half shutdown timed out; connection will be dropped")
                }
            }
            // Drain unread pool bytes before Drop. Unread data on the read
            // half turns a TCP FIN into RST, which is the "upgrade OK, pool
            // hanging" failure this flush exists to prevent.
            let drain_deadline = Instant::now() + CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT;
            loop {
                let remaining = drain_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, conn.read_line()).await {
                    Ok(Ok(Some(_))) => continue,
                    _ => break,
                }
            }
        }
        let mut stats = self.stats.lock().await;
        stats.shares_unresolved = self.unresolved_share_count();
    }

    /// Get the pool configuration for the given index.
    fn get_pool_config(&self, index: usize) -> PoolConfig {
        match index {
            0 => self.config.pool1.clone(),
            1 => self
                .config
                .pool2
                .clone()
                .unwrap_or_else(|| self.config.pool1.clone()),
            2 => self
                .config
                .pool3
                .clone()
                .unwrap_or_else(|| self.config.pool1.clone()),
            _ => self.config.pool1.clone(),
        }
    }

    /// Total number of configured pools.
    fn pool_count(&self) -> usize {
        let mut count = 1;
        if self.config.pool2.is_some() {
            count += 1;
        }
        if self.config.pool3.is_some() {
            count += 1;
        }
        count
    }

    /// Get the next unique request ID.
    fn next_request_id(&mut self) -> u64 {
        self.request_id_counter += 1;
        self.request_id_counter
    }

    /// Deliver telemetry within a short budget and any earlier submit deadline.
    /// A stalled consumer may lose a notification, as a closed consumer already
    /// does. Never cancel the caller: a correlated verdict removed from the
    /// pending ledger still has to complete its local accounting below the send.
    async fn send_status(&self, status: StratumStatus) {
        let delivery_deadline = Instant::now() + Duration::from_millis(100);
        let deadline = self
            .submit_response_deadline()
            .map(|pending| pending.min(delivery_deadline))
            .unwrap_or(delivery_deadline);
        match tokio::time::timeout_at(deadline.into(), self.status_tx.send(status)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => warn!("Status channel closed"),
            Err(_) => warn!(
                "Status channel backpressured beyond delivery deadline; notification dropped; local accounting continues"
            ),
        }
    }
}

/// Parse a 64-char hex string into a 32-byte array.
fn parse_32_bytes(hex_str: &str) -> Result<[u8; 32], SessionError> {
    let bytes =
        hex::decode(hex_str).map_err(|e| SessionError::ParseError(format!("bad hex: {}", e)))?;
    if bytes.len() != 32 {
        return Err(SessionError::ParseError(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Parse a Stratum error response: [code, message, data].
fn parse_error(err: &Value) -> (i64, String) {
    if let Some(arr) = err.as_array() {
        let code = arr.first().and_then(|v| v.as_i64()).unwrap_or(-1);
        let msg = arr
            .get(1)
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error")
            .to_string();
        (code, msg)
    } else {
        (-1, format!("{}", err))
    }
}

/// Operator-facing advice for a Stratum V1 `mining.submit` reject code.
///
/// Canonical reject-code table (Stratum V1 + the BIP310 version-rolling
/// extension), per `00-stratum-v1-spec.md` / `03-share-submission-flow.md`:
/// 20 other/unknown · 21 job-not-found (stale) · 22 duplicate · 23 low-difficulty ·
/// 24 unauthorized · 25 not-subscribed · 26 reserved · 27 invalid-version-mask.
///
/// gap-swarm F-011: codes 26 + 27 previously fell to the generic arm, and 25 was
/// mislabelled "low difficulty" (a duplicate of 23). This is **pure operator
/// text** — it does NOT change the `auth_fatal` reconnect decision, which stays
/// deliberately conservative for code 25 (legacy pools overload 25 for
/// low-difficulty, so treating it as auth-fatal would cause disconnect loops).
fn reject_code_advice(code: i64) -> &'static str {
    match code {
        20 => " — other/unknown pool reject. Check the pool's message text for specifics.",
        21 => " — job not found (stale): the pool no longer recognizes this job ID (it expired, usually during a block transition). Harmless if occasional; reduce stales by improving network latency.",
        22 => " — duplicate share: we already submitted this exact nonce. Shouldn't happen with proper extranonce2 incrementing; may indicate a work-dispatch bug.",
        23 => " — low difficulty: the share hash doesn't meet the pool's target. Could mean our difficulty target is miscalculated or the ASIC reported a false positive.",
        24 => " — unauthorized worker: the pool no longer recognizes this worker. Session is dead; will reconnect and re-authorize.",
        25 => " — canonical 'not subscribed' (auth-class). NOTE: many legacy pools overload code 25 for low-difficulty shares, so we treat it as non-fatal to avoid disconnect loops. If shares are persistently rejected with 25 on a modern pool, the session may need to re-subscribe.",
        26 => " — reserved reject code with no canonical meaning. Check the pool's documentation for its specific use.",
        27 => " — invalid version mask: the pool rejected our BIP310 rolled version bits (ASICBoost mask drift). If persistent, reduce or disable version-rolling for this pool.",
        _ => " — check pool documentation or support for this error code.",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("connection error: {0}")]
    Connection(#[from] ConnectionError),

    #[error("handshake timeout (30s)")]
    HandshakeTimeout,

    #[error("disconnected from pool")]
    Disconnected,

    #[error("authorization failed: {0}")]
    AuthorizationFailed(String),

    #[error("parse error: {0}")]
    ParseError(String),

    #[error("no mining.notify within the configured no-notify-failover window")]
    NoNotifyTimeout,

    #[error("pool did not answer a submitted share within the response deadline")]
    SubmitResponseTimeout,

    #[error("pool exceeded the consecutive invalid-job limit")]
    InvalidJobLimit,

    #[error("work dispatcher unavailable within bounded delivery deadline")]
    DispatcherUnavailable,

    #[error("session share reject-rate exceeded the configured failover threshold")]
    HighRejectRate,
}

/// QUOTA-LIVENESS (round-4, 2026-11-05): snapshot → dashboard telemetry.
/// The three accounting columns travel together by construction — this is
/// the mandatory paired-telemetry shape under `submitted_work` mode
/// (accepted / rejected / submitted work side by side, raw counters, no
/// synthesis).
fn quota_status_from_snapshot(
    snapshot: crate::quota_scheduler::QuotaSnapshot,
) -> QuotaGroupStatus {
    QuotaGroupStatus {
        accounting: snapshot.accounting.as_str().to_string(),
        pools: snapshot
            .weights
            .iter()
            .enumerate()
            .map(|(index, weight)| QuotaPoolStatus {
                weight: *weight,
                accepted_shares: snapshot.accepted_shares[index],
                rejected_shares: snapshot.rejected_shares[index],
                submitted_target_work_nanounits: snapshot.submitted_target_work[index],
                live: snapshot.live[index],
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    fn bounded_session_context(is_donation: bool) -> SessionContext {
        SessionContext {
            donation_phase_remaining: Duration::from_secs(60),
            user_split_remaining: Duration::from_secs(60),
            is_donation,
            active_pool_index: 0,
            sv2_retry_remaining: None,
        }
    }

    #[tokio::test]
    async fn parameter_redispatch_keeps_the_submit_response_deadline() {
        assert_parameter_redispatch_session(true).await;
    }

    #[tokio::test]
    async fn parameter_redispatch_correlates_a_peer_validated_genesis_share() {
        assert_parameter_redispatch_session(false).await;
    }

    const GENESIS_SUFFIX: &str = concat!(
        "1d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72",
        "206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73",
        "ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e",
        "03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4",
        "c702b6bf11d5fac00000000",
    );

    fn genesis_fixture_notify() -> Value {
        let prefix = format!("0100000001{}ffffffff4d04", "00".repeat(32));
        json!({
            "id": null,
            "method": "mining.notify",
            "params": [
                "genesis", "00".repeat(32), prefix, GENESIS_SUFFIX, [],
                "00000001", "1d00ffff", "495fab29", true
            ],
        })
    }

    fn genesis_fixture_share(job: &JobTemplate, worker: &str) -> ValidShare {
        let work = crate::work::WorkBuilder::new().next_work(job).unwrap();
        let nonce = 0x7c2b_ac1d;
        let header = super::super::job::build_block_header(
            work.version,
            &work.prev_block_hash,
            &work.merkle_root,
            work.ntime,
            work.nbits,
            nonce,
        );
        assert!(crate::share_pipeline::validate_full_header(
            &header,
            &work.share_target,
        ));
        ValidShare {
            work_generation: work.work_generation,
            pool_target_difficulty: work.pool_target_difficulty,
            worker_name: worker.into(),
            job_id: work.job_id,
            extranonce2: work.extranonce2,
            ntime: format!("{:08x}", work.ntime),
            nonce: format!("{nonce:08x}"),
            version_bits: None,
            version: work.version,
            achieved_difficulty: None,
        }
    }

    fn assert_genesis_fixture_submission(request: &Value, worker: &str, notify: &Value) {
        use sha2::{Digest, Sha256};

        assert_eq!(request["method"], "mining.submit");
        let params = request["params"].as_array().unwrap();
        assert_eq!(params.len(), 5);
        assert_eq!(params[0], worker);
        assert_eq!(params[1], "genesis");

        // The peer verifies the serialized submission against a canonical
        // block hash using its own coinbase and header reconstruction.
        let mut coinbase = hex::decode(notify["params"][2].as_str().unwrap()).unwrap();
        coinbase.extend_from_slice(&[0xff, 0xff]);
        coinbase.extend(hex::decode(params[2].as_str().unwrap()).unwrap());
        coinbase.extend(hex::decode(GENESIS_SUFFIX).unwrap());
        let root = Sha256::digest(Sha256::digest(&coinbase));
        let mut submitted_header = vec![1, 0, 0, 0];
        submitted_header.extend_from_slice(&[0; 32]);
        submitted_header.extend_from_slice(&root);
        let wire_hex = |field: usize| {
            u32::from_str_radix(params[field].as_str().unwrap(), 16).unwrap()
        };
        submitted_header.extend_from_slice(&wire_hex(3).to_le_bytes());
        submitted_header.extend_from_slice(&0x1d00_ffff_u32.to_le_bytes());
        submitted_header.extend_from_slice(&wire_hex(4).to_le_bytes());
        let mut block_hash = Sha256::digest(Sha256::digest(&submitted_header));
        block_hash.reverse();
        assert_eq!(
            hex::encode(block_hash),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[tokio::test]
    async fn pool_switch_barrier_stops_when_dispatch_cannot_flush() {
        replay_pool_switch_after_dispatch_error(false).await;
    }

    #[tokio::test]
    async fn pool_switch_barrier_flushes_before_backup_accepts() {
        replay_pool_switch_after_dispatch_error(true).await;
    }

    #[tokio::test]
    async fn pool_switch_barrier_expires_with_a_held_share_reservation() {
        let (job_tx, mut jobs) = mpsc::channel(1);
        job_tx.try_send(JobTemplate::flush_only(1.0)).unwrap();
        let (share_tx, shares) = mpsc::channel(1);
        let held = share_tx.clone().reserve_owned().await.unwrap();
        let (status_tx, _statuses) = mpsc::channel(8);
        let mut client = StratumV1Client::new(test_config(), job_tx, shares, status_tx);
        let deadline = Instant::now() + Duration::from_millis(20);
        let flushed = tokio::time::timeout(
            Duration::from_secs(1),
            client.flush_dispatcher_for_pool_switch(false, Some(deadline)),
        )
        .await
        .expect("an issued share permit must not hold terminal cleanup");
        assert_eq!(flushed, Err(V1RunEnd::DeadlineElapsed));
        assert!(!share_tx.is_closed());
        assert!(client.pool_switch_flush_pending);
        assert_ne!(client.stats.lock().await.failover.event, "dispatcher_unavailable");
        jobs.close();
        let flushed = tokio::time::timeout(
            Duration::from_secs(1), client.flush_dispatcher_for_pool_switch(false, None)
        ).await.expect("a closed dispatcher must not wait for the held share permit");
        assert_eq!(flushed, Err(V1RunEnd::PipelineClosed));
        assert!(share_tx.is_closed());
        assert_eq!(
            client.stats.lock().await.failover.event,
            "dispatcher_unavailable"
        );
        drop(held);
    }

    #[tokio::test]
    async fn stint_expiry_preserves_live_share_pipeline() {
        let (jobs, mut dispatcher) = mpsc::channel(1);
        jobs.try_send(JobTemplate::flush_only(7.0)).unwrap();
        let (producer, shares) = mpsc::channel(1);
        let held = producer.clone().reserve_owned().await.unwrap();
        let (status, _events) = mpsc::channel(16);
        let mut client = StratumV1Client::new(test_config(), jobs, shares, status);
        let expiry = Instant::now() + Duration::from_millis(30);
        let end = tokio::time::timeout(Duration::from_millis(500),
            client.flush_dispatcher_for_pool_switch(false, Some(expiry))).await;
        assert_eq!(end.ok(), Some(Err(V1RunEnd::DeadlineElapsed)));
        assert!(!producer.is_closed());

        let handoff = client.into_parts();
        tokio::pin!(handoff);
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut handoff).await.is_err());
        assert_eq!(dispatcher.recv().await.unwrap().pool_difficulty, 7.0);
        let (_config, next_owner, intake, _status) = handoff.await;
        assert!(dispatcher.recv().await.unwrap().is_flush_only());
        assert!(!next_owner.is_closed() && !intake.is_closed());
        drop(held);
    }

    #[tokio::test]
    async fn plain_v1_recovers_after_dispatcher_stall() {
        let (jobs, mut dispatcher) = mpsc::channel(1);
        jobs.try_send(JobTemplate::flush_only(7.0)).unwrap();
        let (producer, shares) = mpsc::channel(1);
        let (status, mut events) = mpsc::channel(64);
        let mut config = failover_config();
        config.donation.enabled = false;
        let mut client = StratumV1Client::new(config, jobs, shares, status);
        let (backup, _peer) = tokio::io::duplex(4096);
        client.test_pool_connections = Some(VecDeque::from([
            ("pool.example.com".into(), Err(ConnectionError::Timeout)),
            ("pool.example.com".into(), Err(ConnectionError::Timeout)),
            ("pool.example.com".into(), Err(ConnectionError::Timeout)),
            ("pool.example.com".into(), Err(ConnectionError::Timeout)),
            ("backup.example.com".into(), Ok(backup)),
        ]));
        // Wait for the ordinary failover barrier, then release capacity and
        // observe the queued flush before allowing the new owner to stop.
        let client = tokio::spawn(client.run());
        let stalled = tokio::time::timeout(Duration::from_secs(12), async {
            while let Some(event) = events.recv().await {
                if matches!(event, StratumStatus::PoolFailoverUpdated(ref state) if state.event == "dispatcher_stalled") {
                    return true;
                }
            }
            false
        }).await;
        assert_eq!(stalled.ok(), Some(true));
        assert!(!producer.is_closed());
        assert_eq!(dispatcher.recv().await.unwrap().pool_difficulty, 7.0);
        let flush = tokio::time::timeout(Duration::from_secs(1), dispatcher.recv()).await.unwrap();
        assert!(flush.unwrap().is_flush_only());
        drop(producer);
        tokio::time::timeout(Duration::from_secs(2), client).await.unwrap().unwrap();
    }

    async fn fixture_rpc_request(peer: &mut BufReader<tokio::io::DuplexStream>) -> Value {
        let mut line = String::new();
        assert_ne!(peer.read_line(&mut line).await.unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }

    async fn fixture_genesis_pool_submit(
        peer: &mut BufReader<tokio::io::DuplexStream>,
        jobs: &mut mpsc::Receiver<JobTemplate>,
        shares: &mpsc::Sender<ValidShare>,
        worker: &str,
    ) -> (JobTemplate, u64) {
        for method in ["mining.subscribe", "mining.authorize"] {
            let request = fixture_rpc_request(peer).await;
            assert_eq!(request["method"], method);
        }
        let notify = genesis_fixture_notify();
        let mut initial = response_line(ID_SUBSCRIBE, json!([[], "ffff", 1]));
        initial.push_str(&response_line(ID_AUTHORIZE, json!(true)));
        initial.push_str(&format!("{notify}\n"));
        peer.write_all(initial.as_bytes()).await.unwrap();
        assert_eq!(
            fixture_rpc_request(peer).await["method"],
            "mining.extranonce.subscribe"
        );
        let job = jobs.recv().await.unwrap();
        shares
            .send(genesis_fixture_share(&job, worker))
            .await
            .unwrap();
        let submit = fixture_rpc_request(peer).await;
        assert_genesis_fixture_submission(&submit, worker, &notify);
        (job, submit["id"].as_u64().unwrap())
    }

    async fn fixture_confirm_share(
        peer: &mut BufReader<tokio::io::DuplexStream>,
        statuses: &mut mpsc::Receiver<StratumStatus>,
        request_id: u64,
        job: &JobTemplate,
    ) {
        let confirmation = response_line(request_id, json!(true));
        peer.write_all(confirmation.as_bytes()).await.unwrap();
        while let Some(status) = statuses.recv().await {
            if let StratumStatus::ShareAccepted { meta, .. } = status {
                let share = meta.expect("wire-correlated acceptance").share;
                assert_eq!(share.work_generation, job.work_generation);
                assert_eq!(share.nonce, "7c2bac1d");
                return;
            }
        }
        panic!("pool session closed before correlating the accepted share");
    }

    async fn replay_pool_switch_after_dispatch_error(release_dispatcher: bool) {
        let mut config = test_config();
        config.pool1.url = "stratum+tcp://fixture-primary.invalid:3333".into();
        config.pool1.worker = "primary.worker".into();
        config.pool2 = Some(PoolConfig {
            url: "stratum+tcp://fixture-backup.invalid:3333".into(),
            worker: "backup.worker".into(),
            ..config.pool1.clone()
        });
        config.version_rolling = false;
        config.suggest_difficulty = None;
        config.donation.enabled = false;
        config.v1_policy.submit_response_timeout_secs = 1;
        let (job_tx, mut jobs) = mpsc::channel(1);
        let dispatcher = job_tx.clone();
        let (share_tx, shares) = mpsc::channel(1);
        let (status_tx, mut statuses) = mpsc::channel(128);
        let mut client = StratumV1Client::new(config, job_tx, shares, status_tx);
        let (primary, primary_peer) = tokio::io::duplex(4096);
        let (blocked, blocked_peer) = tokio::io::duplex(4096);
        let (backup, backup_peer) = tokio::io::duplex(4096);
        client.test_pool_connections = Some(VecDeque::from([
            (
                "fixture-primary.invalid".into(),
                Ok(primary),
            ),
            ("fixture-primary.invalid".into(), Err(ConnectionError::Timeout)),
            ("fixture-primary.invalid".into(), Err(ConnectionError::Timeout)),
            (
                "fixture-primary.invalid".into(),
                Ok(blocked),
            ),
            (
                "fixture-backup.invalid".into(),
                Ok(backup),
            ),
        ]));

        let drive_pools = async {
            let mut primary = BufReader::new(primary_peer);
            let (first_job, submit_id) =
                fixture_genesis_pool_submit(&mut primary, &mut jobs, &share_tx, "primary.worker")
                    .await;
            fixture_confirm_share(&mut primary, &mut statuses, submit_id, &first_job).await;
            primary.shutdown().await.unwrap();

            let mut blocked = BufReader::new(blocked_peer);
            let (old_job, _) =
                fixture_genesis_pool_submit(&mut blocked, &mut jobs, &share_tx, "primary.worker")
                    .await;
            let old_generation = old_job.work_generation;
            assert_ne!(old_generation, first_job.work_generation);
            dispatcher.try_send(old_job).unwrap();
            blocked
                .write_all(b"{\"id\":null,\"method\":\"mining.set_extranonce\",\"params\":[\"feff\",1]}\n")
                .await
                .unwrap();
            let mut eof = String::new();
            assert_eq!(blocked.read_line(&mut eof).await.unwrap(), 0);

            let stalled = tokio::time::timeout(DISPATCH_DELIVERY_BUDGET + Duration::from_secs(1), async {
                while let Some(status) = statuses.recv().await {
                    if matches!(status, StratumStatus::PoolFailoverUpdated(ref state) if state.event == "dispatcher_stalled") {
                        return true;
                    }
                }
                false
            }).await;
            assert_eq!(stalled.ok(), Some(true), "a full live dispatcher must report its stall");
            assert!(!share_tx.is_closed());
            if release_dispatcher {
                assert_eq!(jobs.recv().await.unwrap().work_generation, old_generation);
                assert!(jobs.recv().await.unwrap().is_flush_only());
                let mut backup = BufReader::new(backup_peer);
                let (new_job, submit_id) =
                    fixture_genesis_pool_submit(&mut backup, &mut jobs, &share_tx, "backup.worker")
                        .await;
                assert_ne!(new_job.work_generation, old_generation);
                fixture_confirm_share(&mut backup, &mut statuses, submit_id, &new_job).await;
                drop(share_tx);
            } else {
                jobs.close();
                while let Some(status) = statuses.recv().await {
                    if let StratumStatus::PoolFailoverUpdated(state) = status {
                        if state.event == "dispatcher_unavailable" {
                            assert!(share_tx.is_closed());
                            break;
                        }
                    }
                }
                assert_eq!(jobs.try_recv().unwrap().work_generation, old_generation);
            }
        };

        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(16), async {
            tokio::join!(
                client.run_loop(None, V1DeadlineMode::AutoSv2Retry),
                drive_pools,
            )
        })
        .await
        .expect("outer failover exceeded its deadline while the local dispatcher was full");
        assert_eq!(outcome, V1RunEnd::PipelineClosed);
        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_accepted, if release_dispatcher { 2 } else { 1 });
        assert_eq!(stats.shares_submitted, if release_dispatcher { 3 } else { 2 });
        assert_eq!(stats.shares_rejected, 0);
        assert_eq!(stats.shares_unresolved, 1);
        assert_eq!(client.current_pool_index, usize::from(release_dispatcher));
        assert_eq!(client.failover_switch_count, u64::from(release_dispatcher));
        assert_eq!(client.last_stale_jobs_flushed_on_switch, release_dispatcher);
        assert_eq!(
            client.test_pool_connections.as_ref().unwrap().len(),
            usize::from(!release_dispatcher)
        );
    }

    async fn assert_parameter_redispatch_session(hold_dispatcher: bool) {
        let notify = genesis_fixture_notify();
        let mut config = test_config();
        config.version_rolling = false;
        config.suggest_difficulty = None;
        config.donation.enabled = false;
        config.v1_policy.submit_response_timeout_secs = 1;
        let pool = config.pool1.clone();
        let (job_tx, mut jobs) = mpsc::channel(1);
        let dispatcher = job_tx.clone();
        let (share_tx, shares) = mpsc::channel(1);
        let (status_tx, mut statuses) = mpsc::channel(32);
        let mut client = StratumV1Client::new(config, job_tx, shares, status_tx);
        let (stream, peer) = tokio::io::duplex(4096);
        let conn = StratumConnection::from_test_stream(stream).unwrap();
        let drive_peer = async {
            let (read, mut write) = tokio::io::split(peer);
            let mut lines = BufReader::new(read).lines();
            for method in ["mining.subscribe", "mining.authorize"] {
                let request: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(request["method"], method);
            }
            let mut initial = response_line(ID_SUBSCRIBE, json!([[], "ffff", 1]));
            initial.push_str(&response_line(ID_AUTHORIZE, json!(true)));
            initial.push_str(&format!("{notify}\n"));
            write.write_all(initial.as_bytes()).await.unwrap();
            let request: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(request["method"], "mining.extranonce.subscribe");

            let job = jobs.recv().await.unwrap();
            share_tx.send(genesis_fixture_share(&job, &pool.worker)).await.unwrap();

            let request: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_genesis_fixture_submission(&request, &pool.worker, &notify);

            dispatcher.try_send(job.clone()).unwrap();
            let update = json!({
                "id": null, "method": "mining.set_extranonce", "params": ["feff", 1]
            });
            write
                .write_all(format!("{update}\n").as_bytes())
                .await
                .unwrap();
            if hold_dispatcher {
                // Keep the pool and full dispatcher open until the client
                // closes on the dispatcher error bounded by the submit deadline.
                assert!(lines.next_line().await.unwrap().is_none());
            } else {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let queued = jobs.recv().await.unwrap();
                assert_eq!(queued.work_generation, job.work_generation);
                let rebuilt = jobs.recv().await.unwrap();
                assert_eq!(rebuilt.extranonce1, [0xfe, 0xff]);
                assert_ne!(rebuilt.work_generation, job.work_generation);
                let accepted = response_line(request["id"].as_u64().unwrap(), json!(true));
                write
                    .write_all(accepted.as_bytes())
                    .await
                    .unwrap();
                write.shutdown().await.unwrap();
            }
            job.work_generation
        };
        let (result, submitted_generation) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                client.run_session(conn, &pool, bounded_session_context(false)),
                drive_peer,
            )
        })
        .await
        .expect("parameter redispatch defeated the submit-response deadline");
        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_submitted, 1);
        assert_eq!(stats.shares_rejected, 0);
        if hold_dispatcher {
            assert!(matches!(result, Err(SessionError::DispatcherUnavailable)));
            assert_eq!(stats.shares_accepted, 0);
            assert_eq!(client.unresolved_share_count(), 1);
            assert_eq!(
                client.last_job.as_ref().unwrap().work_generation,
                submitted_generation
            );
        } else {
            assert!(matches!(result, Err(SessionError::Disconnected)));
            assert_eq!(stats.shares_accepted, 1);
            assert_eq!(client.unresolved_share_count(), 0);
            let mut accepted = Vec::new();
            while let Ok(status) = statuses.try_recv() {
                if let StratumStatus::ShareAccepted { meta, .. } = status {
                    accepted.push(meta.unwrap().share);
                }
            }
            assert_eq!(accepted.len(), 1);
            assert_eq!(accepted[0].work_generation, submitted_generation);
            assert_eq!(accepted[0].nonce, "7c2bac1d");
        }
    }

    #[tokio::test]
    async fn unanswered_submit_deadline_survives_fresh_jobs_on_user_and_donation_routes() {
        for is_donation in [false, true] {
            let (submitted_tx, submitted_rx) = tokio::sync::oneshot::channel();
            let mut pool = spawn_handshake_then_drive(move |mut writer| {
                tokio::spawn(async move {
                    // Start work, then wait until the pool has actually read
                    // mining.submit before sending any of the fresh jobs.
                    writer
                        .write_all(notify_line("initial", false).as_bytes())
                        .await
                        .unwrap();
                    submitted_rx.await.unwrap();
                    for index in 0..50 {
                        if writer
                            .write_all(notify_line(&format!("live-{index}"), false).as_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        // A real active-session status producer stays blocked
                        // behind the retained receiver while work remains fresh.
                        if writer.write_all(b"{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[2]}\n").await.is_err() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(40)).await;
                    }
                })
            })
            .await;
            let observed_submit = tokio::spawn(async move {
                while let Some(line) = pool.requests_rx.recv().await {
                    let request: Value = serde_json::from_str(&line).unwrap();
                    if request["method"] == "mining.submit" {
                        submitted_tx.send(()).unwrap();
                        return;
                    }
                }
                panic!("pool closed before receiving mining.submit");
            });
            let mut config = test_config();
            config.pool1.url = pool.url.clone();
            config.v1_policy.submit_response_timeout_secs = 1;
            let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(64);
            let (share_tx, share_rx) = mpsc::channel(4);
            let (status_tx, _status_rx) = mpsc::channel(2);
            let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            let feeder = tokio::spawn(async move {
                let job = job_rx.recv().await.unwrap();
                let mut share = test_share(&job.job_id, "12345678", None);
                share.work_generation = job.work_generation;
                share_tx.send(share).await.unwrap();
                while job_rx.recv().await.is_some() {}
            });
            let endpoint = parse_pool_endpoint(&pool.url).unwrap();
            let conn = StratumConnection::connect_endpoint(endpoint, Duration::from_secs(1))
                .await
                .unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                client.run_session(
                    conn,
                    &client.config.pool1.clone(),
                    bounded_session_context(is_donation),
                ),
            )
            .await
            .unwrap();
            assert!(
                matches!(result, Err(SessionError::SubmitResponseTimeout)),
                "{result:?}"
            );
            let stats = client.stats.lock().await.clone();
            // A blocked status receiver costs up to 100 ms per difficulty
            // message, so a one-second deadline cannot promise >10 jobs.
            // The wire barrier above proves every live-* job arrived after
            // the unacknowledged submit; require that causal coverage instead.
            assert!(
                stats.jobs_received > 1,
                "fresh jobs must reach the client after submit"
            );
            assert!(client
                .last_job
                .as_ref()
                .unwrap()
                .job_id
                .starts_with("live-"));
            observed_submit.await.unwrap();
            assert_eq!(
                (
                    stats.shares_submitted,
                    stats.shares_accepted,
                    stats.shares_rejected
                ),
                (1, 0, 0)
            );
            assert_eq!(stats.donation_shares, u64::from(is_donation));
            assert_eq!(client.clear_orphaned_pending_submits("deadline test"), 1);
            assert_eq!(
                client.unresolved_share_count(),
                1,
                "timeout remains unresolved after reconnect cleanup"
            );
            feeder.abort();
            pool.task.abort();
        }
    }

    #[tokio::test]
    async fn status_backpressure_preserves_submit_deadline_and_correlated_verdict() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(1);
        status_tx.try_send(StratumStatus::Latency(0)).unwrap();
        let mut config = test_config();
        config.v1_policy.submit_response_timeout_secs = 1;
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let oldest = Instant::now() - Duration::from_millis(950);
        for (id, submitted_at) in [(101, oldest), (102, Instant::now())] {
            client.pending_submits.push(PendingSubmitResponse::new(
                id,
                submitted_at,
                test_share("backpressured", "12345678", None),
                "worker".into(),
                false,
            ));
        }
        client.stats.lock().await.shares_submitted = 2;
        let deadline = client.submit_response_deadline().unwrap();
        // The ACK removes 102, then emits Latency before updating acceptance.
        // A full status sink must not block that accounting or extend 101's age.
        let started = Instant::now();
        assert!(!tokio::time::timeout(
            Duration::from_millis(500),
            client.handle_submit_response(102, Some(json!(true)), None),
        )
        .await
        .expect("status backpressure must not strand the correlated verdict"));
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(client.submit_response_deadline(), Some(deadline));
        assert!(Instant::now() >= deadline);
        let stats = client.stats.lock().await;
        assert_eq!(
            (
                stats.shares_submitted,
                stats.shares_accepted,
                stats.shares_rejected,
                stats.shares_unresolved
            ),
            (2, 1, 0, 1)
        );
        drop(stats);
        assert_eq!(client.acceptance_tracker.rolling_count(), (1, 1));
        assert_eq!(client.pending_submits[0].request_id, 101);
        assert!(matches!(
            status_rx.try_recv(),
            Ok(StratumStatus::Latency(0))
        ));
        assert!(
            status_rx.try_recv().is_err(),
            "dropped delivery cannot invent a status verdict"
        );
        // Once a consumer has space, ordinary status delivery still succeeds.
        client.send_status(StratumStatus::Latency(7)).await;
        assert!(matches!(
            status_rx.try_recv(),
            Ok(StratumStatus::Latency(7))
        ));
    }

    #[tokio::test]
    async fn submit_overflow_and_ambiguous_ack_cannot_reset_oldest_deadline() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        let oldest = Instant::now() - Duration::from_secs(65);
        for index in 0..MAX_PENDING_SUBMITS + 2 {
            client.pending_submits.push(PendingSubmitResponse::new(
                index as u64,
                if index == 0 { oldest } else { Instant::now() },
                test_share("job", "12345678", None),
                "worker".into(),
                false,
            ));
        }
        assert_eq!(client.trim_pending_submits(), 2);
        assert_eq!(
            client.submit_response_deadline(),
            Some(oldest + Duration::from_secs(60))
        );
        let before = client.unresolved_share_count();
        client
            .handle_submit_response(2, Some(json!({"maybe": true})), None)
            .await;
        assert_eq!(client.unresolved_share_count(), before);
        assert_eq!(
            client.submit_response_deadline(),
            Some(oldest + Duration::from_secs(60))
        );
    }

    #[tokio::test]
    async fn unusable_notifications_cannot_extend_work_freshness() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                for _ in 0..50 {
                    let mut notification: Value =
                        serde_json::from_str(notify_line("bad", false).trim()).unwrap();
                    notification["params"][2] = json!("aa");
                    let line = notification.to_string() + "\n";
                    if writer.write_all(line.as_bytes()).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            })
        })
        .await;
        let mut config = test_config();
        config.pool1.url = pool.url.clone();
        config.no_notify_failover_secs = 1;
        config.v1_policy.max_invalid_jobs = 64;
        let (job_tx, mut job_rx) = mpsc::channel(8);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(64);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let conn = StratumConnection::connect_endpoint(
            parse_pool_endpoint(&pool.url).unwrap(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            client.run_session(
                conn,
                &client.config.pool1.clone(),
                bounded_session_context(false),
            ),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(SessionError::NoNotifyTimeout)),
            "{result:?}"
        );
        assert!(client.invalid_jobs >= 10);
        assert!(job_rx.try_recv().is_err());
        pool.task.abort();
    }

    #[tokio::test]
    async fn valid_work_resets_bad_job_strikes_but_invalid_burst_is_bounded() {
        let (job_tx, mut job_rx) = mpsc::channel(8);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(8);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0; 4];
        client.extranonce2_size = 4;
        client.config.v1_policy.max_invalid_jobs = 3;
        let good = parse_pool_message(notify_line("good", true).trim()).unwrap();
        let mut bad = good.clone();
        if let PoolMessage::Notify { coinbase1, .. } = &mut bad {
            *coinbase1 = "aa".into();
        }
        assert!(!client.handle_notify(bad.clone()).await.unwrap());
        assert!(client.handle_notify(good).await.unwrap());
        assert!(job_rx.try_recv().is_ok());
        assert_eq!(client.invalid_jobs, 0);
        assert!(!client.handle_notify(bad.clone()).await.unwrap());
        assert!(!client.handle_notify(bad.clone()).await.unwrap());
        assert!(matches!(
            client.handle_notify(bad).await,
            Err(SessionError::InvalidJobLimit)
        ));
    }

    #[tokio::test]
    async fn dynamic_capacity_hints_reach_wire_without_overriding_pool_target() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                writer
                    .write_all(
                        b"{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[32768]}\n",
                    )
                    .await
                    .unwrap();
                writer
                    .write_all(notify_line("dynamic", true).as_bytes())
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_secs(7)).await;
            })
        })
        .await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        config.v1_policy.dynamic_difficulty = true;
        config.suggest_difficulty = Some(8192);
        let (job_tx, _job_rx) = mpsc::channel(8);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(32);
        let (capacity_tx, capacity_rx) = watch::channel(ActiveCapacity::new(1e12).unwrap());
        let client =
            StratumV1Client::new(config, job_tx, share_rx, status_tx).with_capacity_rx(capacity_rx);
        let driver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            for value in [0.4e12, 0.3e12, 0.5e12] {
                capacity_tx.send_replace(ActiveCapacity::new(value).unwrap());
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            tokio::time::sleep(Duration::from_secs(6)).await;
        });
        let client = run_client_for_mock_wave(client, Duration::from_millis(5700)).await;
        assert_eq!(client.current_difficulty, 32768.0);
        assert_eq!(client.stats.lock().await.shares_accepted, 0);
        let requests = finish_mock_pool(pool).await;
        let hints: Vec<Value> = requests
            .iter()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|request| request["method"] == "mining.suggest_difficulty")
            .collect();
        assert_eq!(
            hints.len(),
            2,
            "one startup and one coalesced capacity hint: {hints:?}"
        );
        assert_eq!(hints[0]["params"][0], 698);
        assert_eq!(hints[1]["params"][0], 349);
        driver.abort();
    }

    struct MockPool {
        url: String,
        requests_rx: mpsc::Receiver<String>,
        task: JoinHandle<()>,
    }

    fn test_config() -> StratumConfig {
        StratumConfig {
            v1_policy: Default::default(),
            pool1: PoolConfig {
                url: "stratum+tcp://pool.example.com:3333".to_string(),
                worker: "user.worker".to_string(),
                password: "x".to_string(),
                sv2_url: None,
                protocol: None,
                sv2_mining_dialect: Default::default(),
                split_bps: None,
                quota: None,
            },
            pool2: None,
            pool3: None,
            routing_mode: "failover".to_string(),
            split_cycle_duration_s: 1800,
            quota_rotation_min_interval_secs: 60,
            quota_dead_retry_secs: 120,
            quota_accounting: "accepted".to_string(),
            primary_return_stability_secs: 900,
            no_notify_failover_secs: 300,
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
            suggest_difficulty: None,
            hash_on_disconnect: true,
            experimental_sv2_ack: false,
            nominal_hashrate_ghs: 13_500.0,
            sv2_extended_channel: false,
            protocol: None,
        }
    }

    fn test_share(job_id: &str, nonce: &str, version_bits: Option<&str>) -> ValidShare {
        ValidShare {
            work_generation: WorkGeneration { session: 1, job: 1 },
            pool_target_difficulty: 8192.0,
            worker_name: "worker.original".to_string(),
            job_id: job_id.to_string(),
            extranonce2: "abcd1234".to_string(),
            ntime: "66112233".to_string(),
            nonce: nonce.to_string(),
            version_bits: version_bits.map(str::to_string),
            version: 0x2000_0000,
            achieved_difficulty: Some(65_536.0),
        }
    }

    fn backup_pool(url: &str, worker: &str) -> PoolConfig {
        PoolConfig {
            url: url.to_string(),
            worker: worker.to_string(),
            password: "secret".to_string(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        }
    }

    fn failover_config() -> StratumConfig {
        let mut config = test_config();
        config.pool2 = Some(backup_pool(
            "stratum+tcp://backup.example.com:4444",
            "user.backup",
        ));
        config.pool3 = Some(backup_pool(
            "stratum+tcp://tertiary.example.com:5555",
            "user.tertiary",
        ));
        config
    }

    fn weighted_split_config(primary_bps: u16, secondary_bps: u16) -> StratumConfig {
        let mut config = failover_config();
        config.pool3 = None;
        config.routing_mode = "weighted_split".to_string();
        config.split_cycle_duration_s = 600;
        config.pool1.split_bps = Some(primary_bps);
        if let Some(pool2) = config.pool2.as_mut() {
            pool2.split_bps = Some(secondary_bps);
        }
        config.donation.enabled = false;
        config
    }

    /// TEL-1 negative regression: the V1 client must NEVER emit a raw pool URL
    /// (which can carry `user:pass@` credentials) into a tracing log field. The
    /// pool URL on a donation fallback is the most credential-prone surface, so
    /// this drives the real `try_switch_to_donation_fallback` warn! site,
    /// captures the formatted log bytes, and asserts the embedded `user:pass@`
    /// is stripped while the host survives. If a future edit drops the
    /// `sanitize_pool_url` wrap on any of the ~15 client.rs pool-URL log fields,
    /// the credential strings reappear here and this test fails closed.
    #[test]
    fn donation_fallback_log_masks_pool_url_credentials() {
        use std::sync::Mutex;
        use tracing_subscriber::fmt::MakeWriter;

        // Minimal in-memory writer so we can inspect the exact formatted log line.
        #[derive(Clone)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for BufWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for BufWriter {
            type Writer = BufWriter;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(BufWriter(buf.clone()))
            .with_ansi(false)
            .finish();

        let captured = tracing::subscriber::with_default(subscriber, || {
            // Determinism note: libtest runs every test of this binary in one
            // process, in parallel. tracing keeps a PROCESS-GLOBAL `Interest`
            // cache per callsite; when a sibling test (this lane added more
            // drivers of `try_switch_to_donation_fallback`) emits this same
            // warn! callsite first while its thread default is the no-op
            // fallback dispatcher, the callsite caches `never` for the whole
            // process and the event below is dropped before reaching our
            // scoped writer. `with_default` cannot reliably repair that cache
            // under concurrency (the daemon crate sidesteps the whole class
            // by probing with `tracing::enabled!`). The formatted-line
            // assertions therefore run opportunistically — checked whenever
            // tracing delivered the line — and the credential guarantee is
            // also enforced deterministically below on the exact value the
            // warn! site formats (`sanitize_pool_url` on the production
            // inputs), plus the switch result and metrics mirror are
            // asserted unconditionally.
            //
            // try_switch_to_donation_fallback became async when it gained
            // the donation-metrics mirror (donation-observability lane);
            // run it on a private current-thread runtime so the tracing
            // capture scope still wraps the real warn! site.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test runtime");
            let switched = rt.block_on(async {
                let mut config = test_config();
                config.donation.enabled = true;
                config.donation.fallback_enabled = true;
                config.donation.pool_url =
                    "stratum+tcp://primaryuser:primarysecret@donation.example.com:3333".to_string();
                config.donation.fallback_pool_url =
                    "stratum+tcp://falluser:fallsecret@fallback.example.com:3333".to_string();
                config.donation.fallback_worker = "DungeonMaster".to_string();

                let (job_tx, _job_rx) = mpsc::channel(4);
                let (_share_tx, share_rx) = mpsc::channel(4);
                let (status_tx, _status_rx) = mpsc::channel(4);
                let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
                client.donation_pool_index = 0;

                // Drives the real `fallback_pool = %sanitize_pool_url(...)` warn! site.
                client.try_switch_to_donation_fallback("test_reason").await
            });

            // The switch itself is deterministic and must always fire.
            assert!(switched, "donation fallback switch must engage");
            String::from_utf8(buf.lock().unwrap().clone()).unwrap()
        });

        // Whatever tracing DID deliver must never contain a credential —
        // this negative guarantee holds unconditionally, delivered or not.
        assert!(
            !captured.contains("fallsecret"),
            "raw password leaked into log: {captured}"
        );
        assert!(
            !captured.contains("falluser"),
            "raw username leaked into log: {captured}"
        );
        assert!(
            !captured.contains(":pass@") && !captured.contains(":fallsecret@"),
            "credential separator leaked into log: {captured}"
        );
        assert!(
            !captured.contains("@fallback.example.com"),
            "user:pass@host credential form leaked into log: {captured}"
        );

        // When the process-global callsite cache let our scoped subscriber
        // see the event (the common case), also pin the positive shape: the
        // sanitized host survives so the line stays operator-useful.
        if captured.contains("WARN") {
            assert!(
                captured.contains("fallback.example.com"),
                "expected sanitized fallback host in log output, got: {captured}"
            );
        }

        // Deterministic core: the warn! site formats `fallback_pool` as
        // `sanitize_pool_url(&self.config.donation.fallback_pool_url)` — pin
        // that exact value on the exact production inputs.
        let sanitized = crate::pool_api::sanitize_pool_url(
            "stratum+tcp://falluser:fallsecret@fallback.example.com:3333",
        );
        assert!(
            sanitized.contains("fallback.example.com") && !sanitized.contains("falluser") && !sanitized.contains("fallsecret"),
            "sanitize_pool_url must strip credentials but keep the host on the donation fallback URL, got: {sanitized}"
        );
    }

    /// FOV-6 (): with the config-form drive arm ON
    /// (`smart_failover_drive=true` + `smart_failover_enabled=true`), repeated
    /// connect failures on the active pool must advance the V1 client's
    /// `current_pool_index` to the FSM-selected next pool — the FSM marks the
    /// dead primary and advances `active_pool()`, and the drive path applies it.
    ///
    /// NOTE (PSF-1): this proves the drive arm CAN advance, but it exercises the
    /// `TcpConnectTimeout` advancing trigger, which the production session loop
    /// does NOT currently route through `shadow_observe_failover` (see the method
    /// doc + `fov6_production_triggers_do_not_advance_under_drive`). It documents
    /// FSM capability, not the production wiring.
    #[test]
    fn fov6_config_drive_arm_advances_current_pool_index() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut cfg = failover_config(); // primary + 2 backups
        cfg.smart_failover_enabled = true;
        cfg.smart_failover_drive = true; // config arm — no env var needed
        let mut client = StratumV1Client::new(cfg, job_tx, share_rx, status_tx);
        assert_eq!(client.current_pool_index, 0);

        // Drive connect-timeout failures until the FSM crosses its error
        // threshold and advances. Bounded loop is robust to the exact default
        // `max_errors` in LuxosPoolFailoverConfig.
        let mut advanced = false;
        for _ in 0..16 {
            client.shadow_observe_failover(LuxosFailoverTrigger::TcpConnectTimeout);
            if client.current_pool_index != 0 {
                advanced = true;
                break;
            }
        }
        assert!(
            advanced,
            "drive arm must advance current_pool_index off the dead primary pool"
        );
    }

    /// FOV-6 negative: with drive OFF (`smart_failover_drive=false` and no env
    /// gate) the FSM runs observe-only — the same trigger sequence must NOT
    /// change `current_pool_index`, preserving byte-identical legacy behavior.
    #[test]
    fn fov6_shadow_only_does_not_change_current_pool_index() {
        // Robust to a polluted process env: if the global env drive gate is
        // set, drive would legitimately change selection — skip the negative.
        if std::env::var("DCENT_POOL_FAILOVER_FSM_DRIVE").is_ok() {
            return;
        }
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut cfg = failover_config();
        cfg.smart_failover_enabled = true;
        cfg.smart_failover_drive = false; // shadow only
        let mut client = StratumV1Client::new(cfg, job_tx, share_rx, status_tx);
        assert_eq!(client.current_pool_index, 0);
        for _ in 0..16 {
            client.shadow_observe_failover(LuxosFailoverTrigger::TcpConnectTimeout);
        }
        assert_eq!(
            client.current_pool_index, 0,
            "shadow-only (drive off) must not change pool selection"
        );
    }

    /// PSF-1 (2026-06-20): the two triggers the PRODUCTION session loop actually
    /// feeds `shadow_observe_failover` — `PoolInactivity` (no-notify) and
    /// `TooManyRejections` (reject-rate) — are `reconnects_same_pool()` triggers.
    /// Even with the drive arm fully ON they must NOT advance `current_pool_index`,
    /// because the FSM reconnects the same pool for these. This pins the honest
    /// limitation documented on `shadow_observe_failover`: the drive arm is
    /// observe-equivalent for pool *advancement* until an advancing trigger
    /// (`TcpConnectTimeout`/`IoError`/`AuthError`/`TlsError`) is wired into it.
    /// If a future change makes either production trigger advance under drive, this
    /// test fails and forces the doc/claim to be re-examined under a soak.
    #[test]
    fn fov6_production_triggers_do_not_advance_under_drive() {
        if std::env::var("DCENT_POOL_FAILOVER_FSM_DRIVE").is_ok() {
            return; // env arm could legitimately change behavior; skip
        }
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut cfg = failover_config(); // primary + 2 backups
        cfg.smart_failover_enabled = true;
        cfg.smart_failover_drive = true; // drive fully armed
        let mut client = StratumV1Client::new(cfg, job_tx, share_rx, status_tx);
        assert_eq!(client.current_pool_index, 0);

        // Hammer the exact production triggers well past any error threshold.
        for _ in 0..32 {
            client.shadow_observe_failover(LuxosFailoverTrigger::PoolInactivity);
            client.shadow_observe_failover(LuxosFailoverTrigger::TooManyRejections);
        }
        assert_eq!(
            client.current_pool_index, 0,
            "same-pool production triggers must not advance the pool even with drive ON \
             (the drive arm cannot advance from PoolInactivity/TooManyRejections)"
        );
    }

    #[test]
    fn weighted_split_status_reports_secondary_route() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(
            weighted_split_config(8000, 2000),
            job_tx,
            share_rx,
            status_tx,
        );

        assert!(client.user_split_enabled);
        assert_eq!(client.active_user_split_pool_index(), 0);

        client.user_split_cycle_start = Instant::now() - Duration::from_secs(500);
        assert_eq!(client.active_user_split_pool_index(), 1);
        let status = client.hashrate_split_status(false);

        assert!(status.enabled);
        assert!(status.active);
        assert_eq!(status.active_route, "secondary");
        assert_eq!(status.active_pool_index, 1);
        assert_eq!(status.primary_bps, 8000);
        assert_eq!(status.secondary_bps, 2000);
        assert!(status.cycle_remaining_s <= 100);
    }

    #[test]
    fn weighted_split_invalid_weights_disable_split() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let client = StratumV1Client::new(
            weighted_split_config(7000, 2000),
            job_tx,
            share_rx,
            status_tx,
        );

        assert!(!client.user_split_enabled);
        let status = client.hashrate_split_status(false);
        assert!(!status.enabled);
        assert_eq!(status.active_route, "disabled");
    }

    /// W24-CRASH-1 (w24-protocol Finding 1): the two hot-path
    /// `extranonce2_size` checks in `handle_notify` / `refresh_current_job`
    /// were `assert!`s. Under `panic = "abort"` a fired assert aborts the WHOLE
    /// daemon. They are now fail-soft (log + skip). This pins both behaviors:
    ///   1. happy path (valid extranonce2_size) dispatches the job unchanged,
    ///   2. sentinel-0 path returns Ok(()) and dispatches NOTHING (no abort).
    #[tokio::test]
    async fn handle_notify_fail_soft_on_unparsed_extranonce2_size() {
        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        // Build a real parsed mining.notify message.
        let msg =
            parse_pool_message(notify_line("job-1", true).trim()).expect("notify line must parse");

        // --- Happy path: a valid extranonce2_size dispatches the job. ---
        client.extranonce1 = vec![0xab; 4];
        client.extranonce2_size = 4;
        let res = client.handle_notify(msg.clone()).await;
        assert!(res.is_ok(), "valid notify must return Ok");
        let dispatched = job_rx.try_recv();
        assert!(
            dispatched.is_ok(),
            "valid extranonce2_size must dispatch the job (happy path unchanged)"
        );

        // --- Fail-soft path: sentinel 0 must NOT abort; it logs + skips. ---
        client.extranonce2_size = 0; // sentinel = unparsed
        let res = client.handle_notify(msg).await;
        assert!(
            res.is_ok(),
            "unparsed extranonce2_size must fail soft (return Ok), not abort the daemon"
        );
        assert!(
            job_rx.try_recv().is_err(),
            "malformed job must be dropped, not dispatched at offset 0"
        );
    }

    /// bug-hunt MED (2026-05-28): a malformed-hex `mining.notify` (here a
    /// u32-overflow `version`) must fail soft — skip THIS job, keep the session —
    /// instead of `?`-propagating a ParseError to session teardown + reconnect.
    /// One bad job from a flaky pool must not drop a healthy session.
    #[tokio::test]
    async fn handle_notify_fail_soft_on_malformed_version_hex() {
        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        // Valid extranonce2_size so we reach (and exercise) the hex-parse path.
        client.extranonce2_size = 4;

        // Start from a valid notify, then corrupt only the `version` to a hex
        // string that overflows u32 (9 hex digits).
        let valid = parse_pool_message(notify_line("job-bad-ver", true).trim())
            .expect("notify line must parse");
        let bad = match valid {
            PoolMessage::Notify {
                job_id,
                prev_hash,
                coinbase1,
                coinbase2,
                merkle_branches,
                nbits,
                ntime,
                clean_jobs,
                ..
            } => PoolMessage::Notify {
                job_id,
                prev_hash,
                coinbase1,
                coinbase2,
                merkle_branches,
                version: "200000000".to_string(),
                nbits,
                ntime,
                clean_jobs,
            },
            other => panic!("expected Notify, got {other:?}"),
        };

        let res = client.handle_notify(bad).await;
        assert!(
            res.is_ok(),
            "one malformed-hex mining.notify must NOT tear down the session"
        );
        assert!(
            job_rx.try_recv().is_err(),
            "malformed job must be skipped, not dispatched"
        );
    }

    /// Fail-soft conversion of the `refresh_current_job` assert: an invalid
    /// extranonce2_size must skip the refresh (no panic), leaving the previous
    /// job active. With no `last_job`, refresh is an early return; the assert
    /// only ever fired AFTER a prior valid notify, so we seed `last_job` then
    /// corrupt the size to exercise the converted check.
    #[tokio::test]
    async fn refresh_current_job_fail_soft_on_invalid_extranonce2_size() {
        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        // Seed a valid job via the happy notify path so last_job exists.
        client.extranonce2_size = 4;
        let msg =
            parse_pool_message(notify_line("job-1", true).trim()).expect("notify line must parse");
        client
            .handle_notify(msg)
            .await
            .expect("seed notify must succeed");
        // Drain the dispatched seed job.
        let _ = job_rx.try_recv();

        // Now corrupt the size and refresh — must NOT panic/abort.
        client.extranonce2_size = 0;
        client.refresh_current_job("test-invalid-size", true).await.unwrap();
        assert!(
            job_rx.try_recv().is_err(),
            "invalid-size refresh must skip (no rebuilt job dispatched)"
        );
    }

    /// Verified V1 sequencing contract: set_difficulty affects subsequent jobs,
    /// while a job already in flight retains its notify-time target.
    #[tokio::test]
    async fn difficulty_change_waits_for_next_notify_and_preserves_live_job_target() {
        use crate::work::difficulty_to_target;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 4];
        client.extranonce2_size = 4;

        // Seed a job at a LOW difficulty (1.0) via the happy notify path.
        client.current_difficulty = 1.0;
        let msg = parse_pool_message(notify_line("pool2-job", false).trim())
            .expect("notify line must parse");
        client
            .handle_notify(msg)
            .await
            .expect("seed notify must succeed");
        let seeded = job_rx.try_recv().expect("seed job must dispatch");
        assert_eq!(seeded.pool_difficulty, 1.0);
        assert_eq!(seeded.share_target, difficulty_to_target(1.0));

        // The SetDifficulty branch updates this state and must enqueue no
        // replacement for job A.
        client.current_difficulty = 8192.0;
        assert!(
            job_rx.try_recv().is_err(),
            "set_difficulty must not redispatch or mutate the live wire job"
        );
        let live = client.last_job.as_ref().expect("job A remains live");
        assert_eq!(live.pool_difficulty, 1.0);
        assert_eq!(live.share_target, difficulty_to_target(1.0));

        let next = parse_pool_message(notify_line("pool2-job-next", false).trim())
            .expect("next notify must parse");
        client
            .handle_notify(next)
            .await
            .expect("next notify must succeed");
        let subsequent = job_rx.try_recv().expect("job B must dispatch");
        assert_eq!(
            subsequent.share_target,
            difficulty_to_target(8192.0),
            "the subsequent notify must snapshot the new difficulty"
        );
        assert_eq!(subsequent.pool_difficulty, 8192.0);
        assert_ne!(
            seeded.share_target, subsequent.share_target,
            "job A and job B must retain their distinct notify-time targets"
        );
    }

    ///  difficulty-flag contract, at the client level: a sub-1.0
    /// `mining.set_difficulty` (stored verbatim in `current_difficulty`)
    /// stamps the notify-time `share_target` according to
    /// `[pool].honor_fractional_difficulty` — the shipped default clamps to
    /// the pdiff-1 target (byte-identical to the pre-flag daemon, the wave-10
    /// share-plumbing finding), while the opt-in yields the TRUE fractional
    /// target. The flag never changes `pool_difficulty` reporting (the raw
    /// pool float stays visible to the operator) nor the > 1.0 paths.
    #[tokio::test]
    async fn sub_unit_difficulty_target_follows_honor_fractional_flag() {
        use crate::work::difficulty_to_target_with_policy;

        fn config_with(flag: bool) -> StratumConfig {
            let mut config = test_config();
            config.honor_fractional_difficulty = flag;
            config
        }

        async fn notify_target_at(config: StratumConfig, difficulty: f64) -> [u8; 32] {
            let (job_tx, mut job_rx) = mpsc::channel(4);
            let (_share_tx, share_rx) = mpsc::channel(1);
            let (status_tx, _status_rx) = mpsc::channel(4);
            let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            client.extranonce1 = vec![0xab; 4];
            client.extranonce2_size = 4;
            client.current_difficulty = difficulty;
            let msg = parse_pool_message(notify_line("flag-job", false).trim())
                .expect("notify line must parse");
            client
                .handle_notify(msg)
                .await
                .expect("notify must succeed");
            let job = job_rx.try_recv().expect("job must dispatch");
            assert_eq!(job.pool_difficulty, difficulty);
            job.share_target
        }

        // Default (flag off): the frozen clamp — 0.5 behaves exactly like 1.0.
        assert_eq!(
            notify_target_at(config_with(false), 0.5).await,
            crate::v1::difficulty::PDIFF1_TARGET,
            "default config must clamp sub-1.0 difficulty to pdiff-1"
        );

        // Opt-in (flag on): the TRUE fractional target floor(pdiff_1 / 0.5)
        // = 2^225 - 2 — wider than pdiff-1 (an easier gate), exactly the
        // independently computed golden from v1::difficulty's tests.
        let honoring = notify_target_at(config_with(true), 0.5).await;
        assert_eq!(honoring, difficulty_to_target_with_policy(0.5, true));
        assert_ne!(honoring, crate::v1::difficulty::PDIFF1_TARGET);
        assert!(
            honoring.as_slice() > crate::v1::difficulty::PDIFF1_TARGET.as_slice(),
            "honoring sub-1.0 target must be WIDER (easier) than pdiff-1"
        );

        // The seam: d = 1.0 is identical in both modes.
        assert_eq!(
            notify_target_at(config_with(true), 1.0).await,
            notify_target_at(config_with(false), 1.0).await,
        );
    }

    #[tokio::test]
    async fn version_mask_refresh_rotates_epoch_without_restarting_extranonce2() {
        use crate::work::WorkBuilder;
        use crate::work_domain::WorkBuildError;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 7];
        client.extranonce2_size = 1;

        let notify = parse_pool_message(notify_line("mask-refresh", true).trim())
            .expect("notify must parse");
        client
            .handle_notify(notify)
            .await
            .expect("seed notify must succeed");
        let original = job_rx.try_recv().expect("seed job must dispatch");
        let mut old_chain = WorkBuilder::new();
        assert_eq!(
            old_chain
                .next_work(&original)
                .expect("first allocation")
                .extranonce2,
            "00"
        );

        client.version_mask = 0x00ff_e000;
        client.current_difficulty = 8192.0;
        client.refresh_current_job("set_version_mask", true).await.unwrap();
        let refreshed = job_rx.try_recv().expect("mask refresh must dispatch");

        assert_ne!(refreshed.work_generation, original.work_generation);
        assert!(Arc::ptr_eq(
            refreshed
                .v1_work_domain
                .as_ref()
                .expect("refreshed V1 domain"),
            original
                .v1_work_domain
                .as_ref()
                .expect("original V1 domain")
        ));
        assert_eq!(
            refreshed.pool_difficulty, original.pool_difficulty,
            "parameter refresh must keep the live job's notify-time difficulty"
        );
        assert!(matches!(
            old_chain.next_work(&original),
            Err(WorkBuildError::SupersededV1WorkGeneration { .. })
        ));
        assert_eq!(
            WorkBuilder::new()
                .next_work(&refreshed)
                .expect("rotated generation must allocate")
                .extranonce2,
            "01",
            "version-mask rotation must continue the shared cursor, never repeat 00"
        );
    }

    #[tokio::test]
    async fn identical_notify_rotates_epoch_but_preserves_extranonce2_cursor() {
        use crate::work::WorkBuilder;
        use crate::work_domain::WorkBuildError;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 7];
        client.extranonce2_size = 1;

        let first_notify =
            parse_pool_message(notify_line("wire-job-a", true).trim()).expect("first notify");
        client
            .handle_notify(first_notify)
            .await
            .expect("first notify must succeed");
        let first = job_rx.try_recv().expect("first job");
        let mut old_chain = WorkBuilder::new();
        assert_eq!(old_chain.next_work(&first).unwrap().extranonce2, "00");

        // Only the server's opaque job_id differs; all hash inputs are exact.
        let replay =
            parse_pool_message(notify_line("wire-job-b", true).trim()).expect("replayed notify");
        client
            .handle_notify(replay)
            .await
            .expect("replayed notify must succeed");
        let second = job_rx.try_recv().expect("replayed job");

        assert_ne!(second.work_generation, first.work_generation);
        assert!(matches!(
            old_chain.next_work(&first),
            Err(WorkBuildError::SupersededV1WorkGeneration { .. })
        ));
        assert_eq!(
            WorkBuilder::new().next_work(&second).unwrap().extranonce2,
            "01",
            "an identical hash namespace must never restart at zero"
        );
    }

    #[tokio::test]
    async fn same_job_id_rebroadcast_continues_work_and_preserves_clean_semantics() {
        use crate::work::WorkBuilder;

        for clean in [false, true] {
            let (job_tx, mut job_rx) = mpsc::channel(4);
            let (_share_tx, share_rx) = mpsc::channel(1);
            let (status_tx, _status_rx) = mpsc::channel(4);
            let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
            client.extranonce1 = vec![0xab; 7];
            client.extranonce2_size = 1;

            let notify = parse_pool_message(notify_line("same-wire-job", true).trim()).unwrap();
            assert!(client.handle_notify(notify).await.unwrap());
            let first = job_rx.try_recv().unwrap();
            let mut builder = WorkBuilder::new();
            let first_work = builder.next_work(&first).unwrap();
            let prior_share = ValidShare {
                work_generation: first.work_generation,
                pool_target_difficulty: first.pool_difficulty,
                worker_name: "test.worker".into(),
                job_id: first.job_id.clone(),
                extranonce2: first_work.extranonce2.clone(),
                ntime: format!("{:08x}", first.ntime),
                nonce: "deadbeef".into(),
                version_bits: None,
                version: first.version,
                achieved_difficulty: None,
            };
            assert!(!client
                .nonce_dedup
                .try_is_duplicate_share_then_record(&prior_share)
                .unwrap());

            // A literal rebroadcast retains the pool job ID and every header
            // field. The server's clean flag still decides old-share validity.
            let replay = parse_pool_message(notify_line("same-wire-job", clean).trim()).unwrap();
            assert!(client.handle_notify(replay).await.unwrap());
            let second = job_rx
                .try_recv()
                .expect("same-ID notify must reach dispatcher");
            assert_eq!(second.job_id, first.job_id);
            assert_eq!(second.clean_jobs, clean);
            let next_work = builder
                .next_work(&second)
                .expect("rebroadcast must keep work available");
            assert_eq!(first_work.extranonce2, "00");
            assert_eq!(next_work.extranonce2, "01");
            assert_ne!(first_work.midstates, next_work.midstates);
            assert_eq!(
                client.minimum_valid_job_generation,
                if clean {
                    second.work_generation.job
                } else {
                    first.work_generation.job
                }
            );
            assert_eq!(
                client
                    .nonce_dedup
                    .jobs
                    .iter()
                    .any(|(generation, _)| *generation == first.work_generation),
                !clean,
                "non-clean rebroadcast must retain valid prior submission identities"
            );
            assert_eq!(client.stats.lock().await.jobs_received, 2);
        }
    }

    #[tokio::test]
    async fn handle_notify_changed_tip_retires_previous_work_without_wire_clean() {
        use crate::work::WorkBuilder;
        use crate::work_domain::WorkBuildError;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client
            .parse_subscribe_result(&json!([[], "abababab", 4]))
            .unwrap();

        let notify = |hash: &str, invalid_coinbase: bool| {
            let mut wire: Value = serde_json::from_str(&notify_line("pool-wire-id", false)).unwrap();
            wire["params"][1] = json!(hash.repeat(32));
            if invalid_coinbase {
                wire["params"][2] = json!("");
                wire["params"][3] = json!("");
            }
            parse_pool_message(&wire.to_string()).unwrap()
        };

        assert!(client.handle_notify(notify("ab", false)).await.unwrap());
        let first = job_rx.try_recv().unwrap();
        assert!(!first.clean_jobs);
        let mut builder = WorkBuilder::new();
        let first_work = builder.next_work(&first).unwrap();
        let prior_share = ValidShare {
            work_generation: first.work_generation,
            pool_target_difficulty: first.pool_difficulty,
            worker_name: "test.worker".into(),
            job_id: first.job_id.clone(),
            extranonce2: first_work.extranonce2.clone(),
            ntime: format!("{:08x}", first.ntime),
            nonce: "deadbeef".into(),
            version_bits: None,
            version: first.version,
            achieved_difficulty: None,
        };
        assert!(!client
            .nonce_dedup
            .try_is_duplicate_share_then_record(&prior_share)
            .unwrap());
        let retains_first = |client: &StratumV1Client| {
            client
                .nonce_dedup
                .jobs
                .iter()
                .any(|(generation, _)| *generation == first.work_generation)
        };

        assert!(client.handle_notify(notify("AB", false)).await.unwrap());
        let same_tip = job_rx.try_recv().unwrap();
        assert_eq!(same_tip.prev_block_hash, first.prev_block_hash);
        assert!(!same_tip.clean_jobs);
        assert_eq!(
            client.minimum_valid_job_generation,
            first.work_generation.job
        );
        assert!(retains_first(&client));

        assert!(!client.handle_notify(notify("cd", true)).await.unwrap());
        assert!(job_rx.try_recv().is_err());
        assert_eq!(
            client.last_job.as_ref().unwrap().work_generation,
            same_tip.work_generation
        );
        assert_eq!(
            client.minimum_valid_job_generation,
            first.work_generation.job
        );
        assert!(retains_first(&client));

        assert!(client.handle_notify(notify("cd", false)).await.unwrap());
        let new_tip = job_rx.try_recv().unwrap();
        assert_eq!(new_tip.job_id, first.job_id);
        assert_ne!(new_tip.prev_block_hash, first.prev_block_hash);
        assert!(new_tip.clean_jobs);
        assert_eq!(
            client.minimum_valid_job_generation,
            new_tip.work_generation.job
        );
        assert!(!retains_first(&client));
        assert!(matches!(
            builder.next_work(&same_tip),
            Err(WorkBuildError::SupersededV1WorkGeneration { .. })
        ));
        assert_eq!(
            builder.next_work(&new_tip).unwrap().extranonce2,
            "01000000"
        );

        client
            .parse_subscribe_result(&json!([[], "cdcdcdcd", 4]))
            .unwrap();
        assert!(client.handle_notify(notify("ef", false)).await.unwrap());
        let new_session = job_rx.try_recv().unwrap();
        assert_ne!(
            new_session.work_generation.session,
            new_tip.work_generation.session
        );
        assert!(!new_session.clean_jobs);
    }

    #[tokio::test]
    async fn non_adjacent_notify_replay_never_reuses_an_exact_header() {
        use crate::work::WorkBuilder;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 7];
        client.extranonce2_size = 1;

        let a = parse_pool_message(notify_line_with_ntime("wire-a", "66112233", true).trim())
            .expect("notify A");
        client
            .handle_notify(a)
            .await
            .expect("notify A must succeed");
        let job_a = job_rx.try_recv().expect("job A");
        let work_a = WorkBuilder::new().next_work(&job_a).expect("work A");
        assert_eq!(work_a.extranonce2, "00");

        let b = parse_pool_message(notify_line_with_ntime("wire-b", "66112234", false).trim())
            .expect("notify B");
        client
            .handle_notify(b)
            .await
            .expect("notify B must succeed");
        let job_b = job_rx.try_recv().expect("job B");
        let work_b = WorkBuilder::new().next_work(&job_b).expect("work B");
        assert_eq!(work_b.extranonce2, "01");

        let replay =
            parse_pool_message(notify_line_with_ntime("wire-a-replay", "66112233", false).trim())
                .expect("replayed notify A");
        client
            .handle_notify(replay)
            .await
            .expect("replayed notify A must succeed");
        let replayed_job_a = job_rx.try_recv().expect("replayed job A");
        let replayed_work_a = WorkBuilder::new()
            .next_work(&replayed_job_a)
            .expect("replayed work A");

        assert_eq!(replayed_work_a.extranonce2, "02");
        assert_ne!(
            work_a.merkle_root, replayed_work_a.merkle_root,
            "A -> B -> A must change A's coinbase and merkle root"
        );
        assert_ne!(
            work_a.midstates, replayed_work_a.midstates,
            "A -> B -> A must never recreate A's exact header prefix"
        );
    }

    #[tokio::test]
    async fn set_extranonce_a_b_a_resumes_namespace_cursor_without_header_replay() {
        use crate::work::WorkBuilder;
        use crate::work_domain::WorkBuildError;

        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xaa];
        client.extranonce2_size = 1;

        let notify =
            parse_pool_message(notify_line_with_size("set-en-replay", "66112233", true, 2).trim())
                .expect("notify");
        client
            .handle_notify(notify)
            .await
            .expect("notify must succeed");
        let job_a = job_rx.try_recv().expect("namespace A job");
        let mut stale_a_builder = WorkBuilder::new();
        let work_a = stale_a_builder.next_work(&job_a).expect("A:00");
        assert_eq!(work_a.extranonce2, "00");

        client.extranonce1 = vec![0xbb];
        client.refresh_current_job("set_extranonce B", false).await.unwrap();
        let job_b = job_rx.try_recv().expect("namespace B job");
        assert!(matches!(
            stale_a_builder.next_work(&job_a),
            Err(WorkBuildError::SupersededV1WorkGeneration { .. })
        ));
        let work_b = WorkBuilder::new().next_work(&job_b).expect("B:00");
        assert_eq!(work_b.extranonce2, "00");

        client.extranonce1 = vec![0xaa];
        client.refresh_current_job("set_extranonce A", false).await.unwrap();
        let replayed_job_a = job_rx.try_recv().expect("resumed namespace A job");
        let replayed_work_a = WorkBuilder::new()
            .next_work(&replayed_job_a)
            .expect("A must resume");

        assert_eq!(
            replayed_work_a.extranonce2, "01",
            "returning to a seen extranonce namespace must resume its cursor"
        );
        assert_ne!(work_a.merkle_root, replayed_work_a.merkle_root);
        assert_ne!(work_a.midstates, replayed_work_a.midstates);
    }

    async fn closed_pool_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind closed-pool probe listener");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        format!("stratum+tcp://127.0.0.1:{}", port)
    }

    fn response_line(id: u64, result: Value) -> String {
        format!(
            "{}\n",
            serde_json::json!({
                "id": id,
                "result": result,
                "error": serde_json::Value::Null,
            })
        )
    }

    fn notify_line(job_id: &str, clean_jobs: bool) -> String {
        notify_line_with_ntime(job_id, "66112233", clean_jobs)
    }

    #[tokio::test]
    async fn v1_difficulty_starts_fresh_on_every_pool_connection() {
        let mut config = test_config();
        config.version_rolling = false;
        config.suggest_difficulty = None;
        config.donation.enabled = false;
        let (job_tx, mut jobs) = mpsc::channel(8);
        let (_share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, mut statuses) = mpsc::channel(64);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        for (pool_number, difficulty, eager, expected) in [
            (1, Some(32_768.0), false, 32_768.0),
            (2, None, true, 1.0),
            (3, Some(65_536.0), true, 65_536.0),
            (4, None, false, 1.0),
        ] {
            let job_id = format!("pool-{pool_number}-first-job");
            let pool = PoolConfig {
                url: format!("stratum+tcp://pool-{pool_number}.invalid:3333"),
                ..client.config.pool1.clone()
            };
            let (stream, peer) = tokio::io::duplex(4096);
            let conn = StratumConnection::from_test_stream(stream).unwrap();
            let drive_peer = async {
                let (read, mut write) = tokio::io::split(peer);
                let mut lines = BufReader::new(read).lines();
                for method in ["mining.subscribe", "mining.authorize"] {
                    let request: Value =
                        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                    assert_eq!(request["method"], method);
                }
                let mut handshake = response_line(
                    ID_SUBSCRIBE,
                    json!([[], format!("{pool_number:08x}"), 4]),
                );
                if let Some(difficulty) = difficulty {
                    handshake.push_str(&format!(
                        "{}\n",
                        json!({"id": null, "method": "mining.set_difficulty", "params": [difficulty]})
                    ));
                }
                let notify = notify_line(&job_id, true);
                if eager {
                    handshake.push_str(&notify);
                }
                handshake.push_str(&response_line(ID_AUTHORIZE, json!(true)));
                write.write_all(handshake.as_bytes()).await.unwrap();
                let extension: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(extension["method"], "mining.extranonce.subscribe");
                if !eager {
                    write.write_all(notify.as_bytes()).await.unwrap();
                }
                write.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    client.run_session(conn, &pool, bounded_session_context(false)),
                    drive_peer,
                )
            })
            .await
            .expect("both ends of the in-memory pool session finish");
            assert!(matches!(result, Err(SessionError::Disconnected)));
            let job = jobs.try_recv().expect("the first job reaches the dispatcher");
            assert_eq!(job.job_id, job_id);
            assert_eq!(job.pool_difficulty, expected, "{job_id}");
            assert_eq!(job.share_target, crate::work::difficulty_to_target(expected));
            assert_eq!(client.stats.lock().await.current_difficulty, expected);
            let mut reported = Vec::new();
            while let Ok(status) = statuses.try_recv() {
                if let StratumStatus::DifficultyChanged(difficulty) = status {
                    reported.push(difficulty);
                }
            }
            assert_eq!(reported, [expected], "{job_id}");
        }
    }

    #[tokio::test]
    async fn eager_handshake_keeps_newest_valid_job_and_its_notify_difficulty() {
        let mut malformed: Value = serde_json::from_str(&notify_line("malformed", true)).unwrap();
        malformed["params"][5] = json!("900000000");
        let malformed = format!("{malformed}\n");
        for (announced_difficulty, later, authorized, expected) in [
            (true, None, true, Some(("before-subscribe", 4.0))),
            (
                true,
                Some(notify_line("after-subscribe", true)),
                true,
                Some(("after-subscribe", 32.0)),
            ),
            (
                true,
                Some(malformed.clone()),
                true,
                Some(("before-subscribe", 4.0)),
            ),
            (true, Some(malformed), false, None),
            (true, Some(notify_line("valid-but-denied", true)), false, None),
            (false, None, true, Some(("before-subscribe", 32.0))),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut config = test_config();
            config.pool1.url = format!("stratum+tcp://{}", listener.local_addr().unwrap());
            config.version_rolling = false;
            config.donation.enabled = false;
            let (handshake_done, observed_handshake) = tokio::sync::oneshot::channel();
            let (authorize_now, allow_authorize) = tokio::sync::oneshot::channel();
            let pool = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                let subscribe: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                let authorize: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(subscribe["method"], "mining.subscribe");
                assert_eq!(authorize["method"], "mining.authorize");

                let initial_difficulty = if announced_difficulty {
                    "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[4]}\n"
                } else {
                    ""
                };
                let handshake = [
                    initial_difficulty.into(),
                    notify_line("before-subscribe", true),
                    "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[32]}\n".into(),
                    response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])),
                    later.unwrap_or_default(),
                    "{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[32]}\n".into(),
                ];
                writer
                    .write_all(handshake.concat().as_bytes())
                    .await
                    .unwrap();
                allow_authorize.await.unwrap();
                writer
                    .write_all(response_line(ID_AUTHORIZE, Value::Bool(authorized)).as_bytes())
                    .await
                    .unwrap();
                if authorized {
                    let request: Value =
                        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                    assert_eq!(request["method"], "mining.extranonce.subscribe");
                    handshake_done.send(()).unwrap();
                    while lines.next_line().await.unwrap().is_some() {}
                } else {
                    assert!(lines.next_line().await.unwrap().is_none());
                    handshake_done.send(()).unwrap();
                }
            });

            let (job_tx, mut job_rx) = mpsc::channel(8);
            let (share_tx, share_rx) = mpsc::channel(8);
            let (status_tx, mut status_rx) = mpsc::channel(32);
            let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            client.current_difficulty = 65_536.0;
            let client = tokio::spawn(client.run());
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut markers = 0;
                while markers < 2 {
                    match status_rx.recv().await.unwrap() {
                        StratumStatus::DifficultyChanged(32.0) => markers += 1,
                        StratumStatus::StateChanged(StratumState::Mining) => {
                            panic!("Mining before authorization");
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("observe the difficulty marker after eager work");
            assert!(job_rx.try_recv().is_err(), "work before authorization");
            authorize_now.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(2), observed_handshake)
                .await
                .expect("observe the completed or refused handshake")
                .unwrap();

            if let Some((job_id, difficulty)) = expected {
                let job = job_rx.try_recv().expect("expected one admitted job");
                assert_eq!(job.job_id, job_id);
                assert_eq!(job.pool_difficulty, difficulty);
                assert_eq!(
                    job.share_target,
                    crate::work::difficulty_to_target(difficulty)
                );
                assert!(job.clean_jobs);
            } else {
                while let Ok(status) = status_rx.try_recv() {
                    assert!(!matches!(
                        status,
                        StratumStatus::StateChanged(StratumState::Mining)
                    ));
                }
            }
            assert!(job_rx.try_recv().is_err(), "unexpected additional job");

            drop(share_tx);
            tokio::time::timeout(Duration::from_secs(2), async {
                client.await.unwrap();
                pool.await.unwrap();
            })
            .await
            .expect("client and pool stop when the share pipeline closes");
        }
    }

    fn notify_line_with_ntime(job_id: &str, ntime: &str, clean_jobs: bool) -> String {
        notify_line_with_size(job_id, ntime, clean_jobs, 8)
    }

    fn notify_line_with_size(
        job_id: &str,
        ntime: &str,
        clean_jobs: bool,
        extranonce_bytes: usize,
    ) -> String {
        format!(
            "{}\n",
            serde_json::json!({
                "id": serde_json::Value::Null,
                "method": "mining.notify",
                "params": [
                    job_id,
                    "00".repeat(32),
                    super::super::policy::fixture_coinbase(extranonce_bytes).0,
                    super::super::policy::fixture_coinbase(extranonce_bytes).1,
                    [],
                    "20000000",
                    "1d00ffff",
                    ntime,
                    clean_jobs
                ],
            })
        )
    }

    fn set_version_mask_line(mask: &str) -> String {
        format!(
            "{}\n",
            serde_json::json!({
                "id": serde_json::Value::Null,
                "method": "mining.set_version_mask",
                "params": [mask],
            })
        )
    }

    async fn spawn_mock_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(32);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    ID_CONFIGURE => {
                        let _ = writer
                            .write_all(
                                response_line(
                                    ID_CONFIGURE,
                                    serde_json::json!({
                                        "version-rolling": true,
                                        "version-rolling.mask": "1fffe000",
                                    }),
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        let _ = writer.write_all(notify_line(job_id, true).as_bytes()).await;
                    }
                    request_id if request_id > ID_SUGGEST_DIFF => {
                        let _ = writer
                            .write_all(response_line(request_id, Value::Bool(true)).as_bytes())
                            .await;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// Accepts repeated sessions and deliberately grants the smallest legal
    /// extranonce2 domain. This makes a real 256-work exhaustion/reconnect
    /// cycle cheap enough to pin in the normal test suite.
    async fn spawn_exhaustion_reconnect_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind exhaustion reconnect mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(128);

        let task = tokio::spawn(async move {
            let mut connection_number = 0u64;
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                connection_number += 1;
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();

                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = requests_tx.send(line.clone()).await;
                    let Ok(value) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                    match id {
                        ID_CONFIGURE => {
                            let _ = writer
                                .write_all(
                                    response_line(
                                        ID_CONFIGURE,
                                        serde_json::json!({
                                            "version-rolling": true,
                                            "version-rolling.mask": "1fffe000",
                                        }),
                                    )
                                    .as_bytes(),
                                )
                                .await;
                        }
                        ID_SUBSCRIBE => {
                            let extranonce1 = format!("{connection_number:08x}");
                            let _ = writer
                                .write_all(
                                    response_line(ID_SUBSCRIBE, json!([[], extranonce1, 1]))
                                        .as_bytes(),
                                )
                                .await;
                        }
                        ID_AUTHORIZE => {
                            let _ = writer
                                .write_all(
                                    response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes(),
                                )
                                .await;
                            let job_id = format!("exhaustion-job-{connection_number}");
                            let _ = writer
                                .write_all(
                                    notify_line_with_size(&job_id, "66112233", true, 5).as_bytes(),
                                )
                                .await;
                        }
                        request_id if request_id > ID_SUGGEST_DIFF => {
                            let _ = writer
                                .write_all(response_line(request_id, Value::Bool(true)).as_bytes())
                                .await;
                        }
                        _ => {}
                    }
                    let _ = writer.flush().await;
                }
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{port}"),
            requests_rx,
            task,
        }
    }

    /// G50 quality-bar proof: two independent builders consume one exact
    /// width-one domain, exhaustion ends the live socket session, a flush-only
    /// barrier reaches the dispatcher before replacement work, and the next
    /// subscription starts a distinct generation at extranonce2 zero.
    #[tokio::test]
    async fn extranonce2_exhaustion_flushes_then_resubscribes_without_reuse() {
        use crate::work::WorkBuilder;
        use crate::work_domain::WorkBuildError;
        use std::collections::HashSet;

        let pool = spawn_exhaustion_reconnect_pool().await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let client_task = tokio::spawn(run_client_for_mock_wave(
            client,
            Duration::from_millis(1_200),
        ));

        let first_job = tokio::time::timeout(Duration::from_secs(3), job_rx.recv())
            .await
            .expect("first subscription must dispatch promptly")
            .expect("job channel must remain open");
        assert!(!first_job.is_flush_only());
        assert_eq!(first_job.extranonce2_size, 1);

        // Model AM2-style parallel consumers explicitly. Resetting either local
        // builder must not rewind the generation-owned shared domain.
        let mut chain_a = WorkBuilder::new();
        let mut chain_b = WorkBuilder::new();
        let mut seen = HashSet::new();
        for expected in 0u16..=u8::MAX as u16 {
            let work = if expected % 2 == 0 {
                chain_a.next_work(&first_job)
            } else {
                chain_b.next_work(&first_job)
            }
            .expect("every in-domain work allocation must succeed");
            assert_eq!(work.work_generation, first_job.work_generation);
            assert_eq!(work.extranonce2, format!("{expected:02x}"));
            assert!(seen.insert(work.extranonce2));
            if expected == 127 {
                chain_a.reset_extranonce2();
                chain_b.reset_extranonce2();
            }
        }
        assert_eq!(seen.len(), 256);
        assert!(matches!(
            chain_a.next_work(&first_job),
            Err(WorkBuildError::Extranonce2Exhausted(_))
        ));

        let (saw_flush, second_job) = tokio::time::timeout(Duration::from_secs(3), async {
            let mut saw_flush = false;
            loop {
                let job = job_rx
                    .recv()
                    .await
                    .expect("job channel must survive exhaustion resubscribe");
                if job.is_flush_only() {
                    saw_flush = true;
                    continue;
                }
                assert!(
                    saw_flush,
                    "replacement work must never cross the dispatcher before the flush barrier"
                );
                break (saw_flush, job);
            }
        })
        .await
        .expect("exhaustion must trigger a bounded resubscribe");

        assert!(saw_flush);
        assert_ne!(
            second_job.work_generation.session, first_job.work_generation.session,
            "replacement work must belong to a new subscription generation"
        );
        assert_eq!(
            WorkBuilder::new()
                .next_work(&second_job)
                .expect("new subscription domain must be usable")
                .extranonce2,
            "00",
            "a new subscription may restart at zero because extranonce1 and session generation changed"
        );

        let returned = client_task
            .await
            .expect("mock-wave client task must not panic");
        drop(returned);
        let requests = finish_mock_pool(pool).await;
        let subscriptions = requests
            .iter()
            .filter(|request| request.contains("\"method\":\"mining.subscribe\""))
            .count();
        assert!(
            subscriptions >= 2,
            "exhaustion must cause a second real mining.subscribe; saw {subscriptions}"
        );
    }

    /// A repeated-session pool that floods unique set_extranonce namespaces on
    /// only the first connection. The client must flush and cleanly resubscribe
    /// when its bounded cursor registry reaches capacity.
    async fn spawn_namespace_capacity_reconnect_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind namespace-capacity mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(128);

        let task = tokio::spawn(async move {
            let mut connection_number = 0u64;
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                connection_number += 1;
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();

                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = requests_tx.send(line.clone()).await;
                    let Ok(value) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                    match id {
                        ID_CONFIGURE => {
                            let _ = writer
                                .write_all(
                                    response_line(
                                        ID_CONFIGURE,
                                        serde_json::json!({
                                            "version-rolling": true,
                                            "version-rolling.mask": "1fffe000",
                                        }),
                                    )
                                    .as_bytes(),
                                )
                                .await;
                        }
                        ID_SUBSCRIBE => {
                            let initial = format!("f{connection_number:07x}");
                            let _ = writer
                                .write_all(
                                    response_line(ID_SUBSCRIBE, json!([[], initial, 1])).as_bytes(),
                                )
                                .await;
                        }
                        ID_AUTHORIZE => {
                            let _ = writer
                                .write_all(
                                    response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes(),
                                )
                                .await;
                            let job_id = format!("namespace-job-{connection_number}");
                            let _ = writer
                                .write_all(
                                    notify_line_with_size(&job_id, "66112233", true, 5).as_bytes(),
                                )
                                .await;
                            if connection_number == 1 {
                                for namespace in 1..=MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION {
                                    let notification = serde_json::json!({
                                        "id": null,
                                        "method": "mining.set_extranonce",
                                        "params": [format!("{namespace:08x}"), 1],
                                    })
                                    .to_string()
                                        + "\n";
                                    let _ = writer.write_all(notification.as_bytes()).await;
                                }
                            }
                        }
                        request_id if request_id > ID_SUGGEST_DIFF => {
                            let _ = writer
                                .write_all(response_line(request_id, Value::Bool(true)).as_bytes())
                                .await;
                        }
                        _ => {}
                    }
                    let _ = writer.flush().await;
                }
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{port}"),
            requests_rx,
            task,
        }
    }

    #[tokio::test]
    async fn namespace_capacity_flushes_then_resubscribes_without_cursor_eviction() {
        let pool = spawn_namespace_capacity_reconnect_pool().await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, mut job_rx) = mpsc::channel(600);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(128);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let client_task = tokio::spawn(run_client_for_mock_wave(
            client,
            Duration::from_millis(2_000),
        ));

        let (pre_flush_jobs, replacement) = tokio::time::timeout(Duration::from_secs(5), async {
            let mut pre_flush_jobs = 0usize;
            let mut saw_flush = false;
            loop {
                let job = job_rx.recv().await.expect("job channel remains open");
                if job.is_flush_only() {
                    saw_flush = true;
                    continue;
                }
                if saw_flush {
                    break (pre_flush_jobs, job);
                }
                pre_flush_jobs += 1;
            }
        })
        .await
        .expect("namespace capacity reset must resubscribe promptly");

        assert_eq!(
            pre_flush_jobs, MAX_V1_WORK_NAMESPACES_PER_SUBSCRIPTION,
            "initial namespace plus retained refreshes must remain live until the exact bound"
        );
        assert_eq!(replacement.work_generation.session, 2);

        let returned = client_task.await.expect("mock client must not panic");
        drop(returned);
        let requests = finish_mock_pool(pool).await;
        assert!(
            requests
                .iter()
                .filter(|request| request.contains("\"method\":\"mining.subscribe\""))
                .count()
                >= 2,
            "namespace capacity must cause a second real mining.subscribe"
        );
    }

    async fn spawn_set_version_mask_pool(job_id: &'static str, mask: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind set-version-mask mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(32);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    ID_CONFIGURE => {
                        let _ = writer
                            .write_all(
                                response_line(
                                    ID_CONFIGURE,
                                    serde_json::json!({
                                        "version-rolling": true,
                                        "version-rolling.mask": mask,
                                    }),
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        let _ = writer
                            .write_all(set_version_mask_line(mask).as_bytes())
                            .await;
                        let _ = writer.write_all(notify_line(job_id, true).as_bytes()).await;
                    }
                    request_id if request_id > ID_SUGGEST_DIFF => {
                        let _ = writer
                            .write_all(response_line(request_id, Value::Bool(true)).as_bytes())
                            .await;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// STRAT-2 harness: a pool that, immediately after authorizing, emits a
    /// malformed (non-JSON) line BEFORE a valid second `mining.notify`. A
    /// session that tears down on the junk line never reads the second notify,
    /// so the second job is never dispatched. Used to prove the session
    /// survives un-parseable lines.
    ///
    /// `first_job_id` is dispatched right after AUTHORIZE (the normal flow);
    /// `second_job_id` arrives only after the junk line — its dispatch is the
    /// positive proof that the session kept running.
    async fn spawn_junk_then_notify_pool(
        first_job_id: &'static str,
        second_job_id: &'static str,
    ) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind junk-then-notify mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(32);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    ID_CONFIGURE => {
                        let _ = writer
                            .write_all(
                                response_line(
                                    ID_CONFIGURE,
                                    serde_json::json!({
                                        "version-rolling": true,
                                        "version-rolling.mask": "1fffe000",
                                    }),
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        // Normal first job.
                        let _ = writer
                            .write_all(notify_line(first_job_id, true).as_bytes())
                            .await;
                        // The malformed, NON-JSON line that used to tear down
                        // the whole session (serde parse error → ParseError).
                        let _ = writer.write_all(b"this is not json\n").await;
                        // A valid second job. The client only ever reads/dispatches
                        // this if it survived the junk line above.
                        let _ = writer
                            .write_all(notify_line(second_job_id, true).as_bytes())
                            .await;
                    }
                    request_id if request_id > ID_SUGGEST_DIFF => {
                        let _ = writer
                            .write_all(response_line(request_id, Value::Bool(true)).as_bytes())
                            .await;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// STRAT-2 (2026-06-20): a single malformed (non-JSON) inbound pool line
    /// must NOT tear down a healthy V1 session. Pre-fix the steady-state loop
    /// did `parse_pool_message(&line).map_err(SessionError::ParseError)?`, so
    /// any junk byte dropped the socket and forced a reconnect + work flush.
    /// This test interleaves a non-JSON line between two valid `mining.notify`
    /// messages and asserts BOTH jobs are dispatched — proving the session
    /// skipped the junk and kept mining. (Pre-fix, only the first job would
    /// ever be dispatched because the session ended on the junk line.)
    #[tokio::test]
    async fn mock_malformed_line_does_not_end_session() {
        let pool = spawn_junk_then_notify_pool("first-job", "second-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;
        drop(returned);

        // Collect every dispatched job within the run window.
        let mut dispatched_jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            dispatched_jobs.push(job.job_id.clone());
        }

        assert!(
            dispatched_jobs.iter().any(|id| id == "first-job"),
            "first job (pre-junk) must dispatch; got {dispatched_jobs:?}"
        );
        assert!(
            dispatched_jobs.iter().any(|id| id == "second-job"),
            "second job (POST-junk) must dispatch — proves the malformed line \
             did NOT end the session; got {dispatched_jobs:?}"
        );

        let _ = finish_mock_pool(pool).await;
    }

    async fn spawn_authorize_reject_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind auth-reject mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(64);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();

                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match id {
                            ID_CONFIGURE => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            ID_CONFIGURE,
                                            serde_json::json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_SUBSCRIBE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4]))
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_AUTHORIZE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_AUTHORIZE, Value::Bool(false)).as_bytes(),
                                    )
                                    .await;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    async fn spawn_silent_handshake_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent-handshake mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(64);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, _writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line).await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    async fn spawn_fail_then_recover_then_fail_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind recovery-sequence mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(96);
        let connection_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                let connection_index =
                    connection_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    let authorize_success = connection_index == 2;

                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match id {
                            ID_CONFIGURE => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            ID_CONFIGURE,
                                            serde_json::json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_SUBSCRIBE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4]))
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_AUTHORIZE if authorize_success => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes(),
                                    )
                                    .await;
                                let _ =
                                    writer.write_all(notify_line(job_id, true).as_bytes()).await;
                                let _ = writer.flush().await;
                                // POOL-1: under the stronger reset gate a session
                                // must be genuinely HEALTHY (stay up past the
                                // settle window, or land an accepted share) to
                                // zero the backoff. Keep the recovered connection
                                // open longer than SESSION_HEALTHY_UPTIME (test:
                                // 150ms) before dropping so this "good session"
                                // qualifies — preserving this test's contract
                                // (a healthy recovered session resets the failure
                                // cycle) rather than the old deliver-one-then-drop
                                // shape, which now (correctly) does NOT reset.
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                return;
                            }
                            ID_AUTHORIZE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_AUTHORIZE, Value::Bool(false)).as_bytes(),
                                    )
                                    .await;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// POOL-1 harness: a primary that, on EVERY connection, completes the
    /// handshake, authorizes, delivers exactly ONE `mining.notify`, then
    /// immediately drops the socket (no settle time, no shares). Pre-fix this
    /// re-zeroed the reconnect backoff each cycle (it "delivered >=1 job"), so
    /// `attempt() >= 3` never tripped and the client looped forever on the broken
    /// primary. Post-fix the session is too short / share-less to count as
    /// healthy, the backoff accumulates, and the client fails over to the backup.
    async fn spawn_deliver_one_then_drop_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind deliver-one-then-drop mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(96);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match id {
                            ID_CONFIGURE => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            ID_CONFIGURE,
                                            serde_json::json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_SUBSCRIBE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4]))
                                            .as_bytes(),
                                    )
                                    .await;
                            }
                            ID_AUTHORIZE => {
                                let _ = writer
                                    .write_all(
                                        response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes(),
                                    )
                                    .await;
                                // Exactly one job, then drop the socket immediately.
                                let _ =
                                    writer.write_all(notify_line(job_id, true).as_bytes()).await;
                                let _ = writer.flush().await;
                                return;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    async fn finish_mock_pool(mut mock: MockPool) -> Vec<String> {
        if tokio::time::timeout(Duration::from_secs(1), &mut mock.task)
            .await
            .is_err()
        {
            mock.task.abort();
            let _ = mock.task.await;
        }
        let mut requests = Vec::new();
        while let Ok(request) = mock.requests_rx.try_recv() {
            requests.push(request);
        }
        requests
    }

    async fn run_client_for_mock_wave(
        client: StratumV1Client,
        duration: Duration,
    ) -> StratumV1Client {
        tokio::time::timeout(Duration::from_secs(8), client.run_until_sv2_retry(duration))
            .await
            .expect("client should return before test timeout")
    }

    async fn wait_for_mock_mining(status_rx: &mut mpsc::Receiver<StratumStatus>) {
        let wait = async {
            while let Some(status) = status_rx.recv().await {
                if matches!(status, StratumStatus::StateChanged(StratumState::Mining)) {
                    return;
                }
            }
            panic!("status channel closed before mock pool reached mining state");
        };

        tokio::time::timeout(Duration::from_secs(3), wait)
            .await
            .expect("mock pool should reach mining state");
    }

    #[tokio::test]
    async fn mock_handshake_uses_configured_version_rolling_mask() {
        let pool = spawn_mock_pool("mask-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        config.version_rolling_mask = 0x00ff_e000;
        config.suggest_difficulty = Some(8192);

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(200)).await;
        drop(returned);

        let job = job_rx.try_recv().expect("mock pool job");
        assert_eq!(job.version_mask, 0x00ff_e000);

        let requests = finish_mock_pool(pool).await;
        let configure = requests
            .iter()
            .find(|request| request.contains("\"method\":\"mining.configure\""))
            .expect("configure request");
        let value: Value = serde_json::from_str(configure).expect("configure JSON");

        assert_eq!(value["params"][1]["version-rolling.mask"], "00ffe000");
        assert_eq!(value["params"][1]["minimum-difficulty.value"], 8192);
        assert_eq!(
            value["params"][0],
            serde_json::json!([
                "version-rolling",
                "minimum-difficulty",
                "subscribe-extranonce"
            ])
        );
    }

    #[tokio::test]
    async fn suggest_difficulty_is_static_startup_hint_not_runtime_floor() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                let _ = writer
                    .write_all(notify_line("suggest-static-job", true).as_bytes())
                    .await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(30)).await;

                let set_difficulty = serde_json::json!({
                    "id": null,
                    "method": "mining.set_difficulty",
                    "params": [32768.0],
                })
                .to_string()
                    + "\n";
                let _ = writer.write_all(set_difficulty.as_bytes()).await;
                let _ = writer.flush().await;
                // Hold the socket open past the client's 400 ms run window so
                // this test stays on the steady-state vardiff path rather than
                // racing a reconnect/backoff after the mock writer drops.
                tokio::time::sleep(Duration::from_millis(600)).await;
            })
        })
        .await;

        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        config.suggest_difficulty = Some(8192);

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;
        assert_eq!(
            returned.current_difficulty, 32768.0,
            "pool mining.set_difficulty must remain authoritative after the startup hint"
        );
        drop(returned);

        let requests = finish_mock_pool(pool).await;
        let configure = requests
            .iter()
            .find(|request| request.contains("\"method\":\"mining.configure\""))
            .expect("configure request");
        let configure_json: Value = serde_json::from_str(configure).expect("configure JSON");
        assert_eq!(
            configure_json["params"][1]["minimum-difficulty.value"],
            8192
        );

        let suggest_count = requests
            .iter()
            .filter(|request| request.contains("\"method\":\"mining.suggest_difficulty\""))
            .count();
        assert_eq!(
            suggest_count, 1,
            "suggest_difficulty is a static handshake hint and must not be re-sent mid-session"
        );
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("32768") && request.contains("suggest")),
            "pool-driven vardiff must not be echoed back as a new suggest_difficulty request"
        );
    }

    #[tokio::test]
    async fn mock_handshake_reports_authorized_before_dispatched_work_reports_mining() {
        let pool = spawn_mock_pool("state-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(32);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(200)).await;
        drop(returned);

        let job = job_rx.try_recv().expect("mock pool job");
        assert_eq!(job.job_id, "state-job");

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let authorized_pos = statuses
            .iter()
            .position(|status| {
                matches!(
                    status,
                    StratumStatus::StateChanged(StratumState::Authorized)
                )
            })
            .expect("handshake must report Authorized");
        let mining_pos = statuses
            .iter()
            .position(|status| matches!(status, StratumStatus::StateChanged(StratumState::Mining)))
            .expect("dispatched work must report Mining");
        assert!(
            authorized_pos < mining_pos,
            "Mining must not be reported until after the Authorized handshake state"
        );

        let _requests = finish_mock_pool(pool).await;
    }

    #[tokio::test]
    async fn mining_set_version_mask_is_ignored_when_version_rolling_disabled() {
        let pool = spawn_set_version_mask_pool("no-vr-job", "1fffe000").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        config.version_rolling = false;

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(32);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(250)).await;
        assert_eq!(
            returned.version_mask, 0,
            "disabled version rolling must keep the session mask at zero"
        );
        drop(returned);

        let job = job_rx.try_recv().expect("mock pool job");
        assert_eq!(job.job_id, "no-vr-job");
        assert_eq!(
            job.version_mask, 0,
            "disabled version rolling must not leak mining.set_version_mask into dispatched jobs"
        );

        let requests = finish_mock_pool(pool).await;
        assert!(
            !requests
                .iter()
                .any(|request| request.contains("\"method\":\"mining.configure\"")),
            "version_rolling=false must not send mining.configure"
        );
    }

    async fn collect_until_mock_request(
        mock: &mut MockPool,
        needle: &str,
        requests: &mut Vec<String>,
    ) -> String {
        let wait = async {
            while let Some(request) = mock.requests_rx.recv().await {
                let matched = request.contains(needle);
                requests.push(request.clone());
                if matched {
                    return request;
                }
            }
            panic!("mock pool request channel closed before {needle}");
        };

        tokio::time::timeout(Duration::from_secs(3), wait)
            .await
            .expect("mock pool should receive expected request")
    }

    #[tokio::test]
    async fn mock_primary_connect_failure_switches_to_backup_and_flushes_work() {
        let backup = spawn_mock_pool("backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = closed_pool_url().await;
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(32);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_secs(3)).await;
        assert_eq!(returned.current_pool_index, 1);
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        let flush_pos = jobs
            .iter()
            .position(JobTemplate::is_flush_only)
            .expect("pool failover should emit flush-only job");
        let backup_job_pos = jobs
            .iter()
            .position(|job| job.job_id == "backup-job")
            .expect("backup pool should deliver work");
        assert!(flush_pos < backup_job_pos);

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let pool_switch = statuses
            .iter()
            .find_map(|status| match status {
                StratumStatus::PoolFailoverUpdated(failover) if failover.event == "pool_switch" => {
                    Some(failover)
                }
                _ => None,
            })
            .expect("pool switch failover status");
        assert_eq!(pool_switch.active_pool_index, 1);
        assert_eq!(pool_switch.active_pool_priority, 2);
        assert_eq!(pool_switch.switch_count, 1);
        assert_eq!(
            pool_switch.last_switch_reason.as_deref(),
            Some("consecutive_failure_threshold")
        );
        assert!(pool_switch.stale_jobs_flushed_on_switch);

        let requests = finish_mock_pool(backup).await;
        assert!(requests
            .iter()
            .any(|request| request.contains("\"method\":\"mining.authorize\"")));
        assert!(requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    #[tokio::test]
    async fn mock_primary_authorization_failure_switches_to_backup_and_flushes_work() {
        let primary = spawn_authorize_reject_pool().await;
        let backup = spawn_mock_pool("auth-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_secs(4)).await;
        assert_eq!(returned.current_pool_index, 1);
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        let flush_pos = jobs
            .iter()
            .position(JobTemplate::is_flush_only)
            .expect("authorization failover should emit flush-only job");
        let backup_job_pos = jobs
            .iter()
            .position(|job| job.job_id == "auth-backup-job")
            .expect("backup pool should deliver work after authorization failures");
        assert!(flush_pos < backup_job_pos);

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let pool_switch = statuses
            .iter()
            .find_map(|status| match status {
                StratumStatus::PoolFailoverUpdated(failover) if failover.event == "pool_switch" => {
                    Some(failover)
                }
                _ => None,
            })
            .expect("pool switch failover status");
        assert_eq!(pool_switch.active_pool_index, 1);
        assert_eq!(pool_switch.last_failure_pool_index, Some(0));
        assert_eq!(
            pool_switch.last_failure_reason.as_deref(),
            Some("authorization_failed")
        );
        assert!(pool_switch.stale_jobs_flushed_on_switch);

        let primary_requests = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        assert!(primary_requests
            .iter()
            .any(|request| request.contains("\"method\":\"mining.authorize\"")));
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    #[tokio::test]
    async fn mock_primary_handshake_stall_switches_to_backup_with_timeout() {
        let primary = spawn_silent_handshake_pool().await;
        let backup = spawn_mock_pool("handshake-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_secs(4)).await;
        assert_eq!(returned.current_pool_index, 1);
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        let flush_pos = jobs
            .iter()
            .position(JobTemplate::is_flush_only)
            .expect("handshake timeout failover should emit flush-only job");
        let backup_job_pos = jobs
            .iter()
            .position(|job| job.job_id == "handshake-backup-job")
            .expect("backup pool should deliver work after handshake timeout");
        assert!(flush_pos < backup_job_pos);

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let pool_switch = statuses
            .iter()
            .find_map(|status| match status {
                StratumStatus::PoolFailoverUpdated(failover) if failover.event == "pool_switch" => {
                    Some(failover)
                }
                _ => None,
            })
            .expect("pool switch failover status");
        assert_eq!(pool_switch.active_pool_index, 1);
        assert_eq!(pool_switch.last_failure_pool_index, Some(0));
        assert_eq!(
            pool_switch.last_failure_reason.as_deref(),
            Some("handshake_timeout")
        );
        assert!(pool_switch.stale_jobs_flushed_on_switch);

        let primary_requests = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        assert!(primary_requests
            .iter()
            .any(|request| request.contains("\"method\":\"mining.configure\"")));
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    #[tokio::test]
    async fn mock_good_session_resets_user_failover_failure_cycle() {
        let primary = spawn_fail_then_recover_then_fail_pool("recovered-job").await;
        let backup = spawn_mock_pool("should-not-reach-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        // POOL-1: the recovered session now stays up ~200ms (> the 150ms test
        // health threshold) before dropping, so the wave window is widened to
        // 650ms — long enough to still observe >=4 primary authorize attempts and
        // the recovered job, but short enough that the post-recovery re-failure
        // cycle has NOT yet re-reached the failover threshold (so no spurious
        // pool_switch), exactly as before.
        let returned = run_client_for_mock_wave(client, Duration::from_millis(650)).await;
        assert_eq!(returned.current_pool_index, 0);
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(jobs.iter().any(|job| job.job_id == "recovered-job"));
        assert!(!jobs
            .iter()
            .any(|job| job.job_id == "should-not-reach-backup-job"));

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(!statuses.iter().any(|status| {
            matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch"
            )
        }));

        let primary_requests = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        let primary_authorize_count = primary_requests
            .iter()
            .filter(|request| request.contains("\"method\":\"mining.authorize\""))
            .count();
        assert!(primary_authorize_count >= 4);
        assert!(backup_requests.is_empty());
    }

    /// POOL-1 (P2 reliability): a primary that delivers exactly one job then
    /// drops — every reconnect — must EVENTUALLY fail over to the backup. Pre-fix
    /// `backoff.reset()` fired whenever the session "delivered >=1 job", so the
    /// attempt counter was re-zeroed each cycle and the `attempt() >= 3` failover
    /// gate could never trip; the client looped forever on the broken primary.
    #[tokio::test]
    async fn mock_deliver_one_then_drop_primary_eventually_fails_over() {
        let primary = spawn_deliver_one_then_drop_pool("flaky-primary-job").await;
        let backup = spawn_mock_pool("pool1-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(128);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_secs(3)).await;
        assert_eq!(
            returned.current_pool_index, 1,
            "a deliver-one-then-drop primary must eventually fail over to the backup"
        );
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(
            jobs.iter().any(|job| job.job_id == "pool1-backup-job"),
            "backup pool must deliver work after failover"
        );

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch"
            )),
            "a pool_switch failover status must be emitted for the broken primary"
        );

        let _ = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    /// POOL-1 negative control: a genuinely HEALTHY primary (stays connected and
    /// keeps delivering work) must STILL reset the backoff — the stronger reset
    /// gate must not cause a spurious failover on a working session.
    #[tokio::test]
    async fn mock_healthy_primary_does_not_spuriously_fail_over() {
        let primary = spawn_mock_pool("healthy-primary-job").await;
        let backup = spawn_mock_pool("unreached-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(128);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;
        assert_eq!(
            returned.current_pool_index, 0,
            "a healthy long-lived primary must never fail over"
        );
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(jobs.iter().any(|job| job.job_id == "healthy-primary-job"));
        assert!(!jobs.iter().any(|job| job.job_id == "unreached-backup-job"));

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            !statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch"
            )),
            "no pool_switch should be emitted for a healthy primary"
        );

        let _ = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        assert!(
            backup_requests.is_empty(),
            "backup must never be contacted while the primary is healthy"
        );
    }

    // ---------------------------------------------------------------------
    // Two-endpoint e2e failover: no-notify stall, high reject-rate, and
    // proactive stable-primary-return (2026-08-16). These exercise the real
    // run-loop over two real TCP loopback pools (primary + backup), proving
    // the cutover behaviors the recon flagged as unproven-e2e. The no-notify
    // and reject-rate cutovers depend on the POOL-FAILOVER health-reset fix
    // (a session ended by NoNotifyTimeout/HighRejectRate is never "healthy",
    // so the failure counter accumulates to a real switch) AND the responsive
    // `failover_watchdog_interval` (so detection lands within seconds instead
    // of the fixed 15s tick). Each would FAIL without those changes.
    // ---------------------------------------------------------------------

    /// A primary that completes the handshake, authorizes, delivers ONE
    /// `mining.notify`, then holds the socket open forever WITHOUT sending any
    /// further job — the classic "stalled pool" (TCP is fine, jobs stopped). It
    /// keeps draining inbound lines so the connection never drops on its own; the
    /// only thing that ends the session is the client's no-notify watchdog.
    async fn spawn_authorize_then_silent_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind authorize-then-silent mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(128);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match method {
                            "mining.configure" => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            id,
                                            json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.subscribe" => {
                                let _ = writer
                                    .write_all(
                                        response_line(id, json!([[], "deadbeef", 4])).as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.authorize" => {
                                let _ = writer
                                    .write_all(response_line(id, Value::Bool(true)).as_bytes())
                                    .await;
                                // Exactly one job, then eternal silence. The
                                // socket stays open (we keep draining below), so
                                // ONLY the no-notify watchdog can end the session.
                                let _ =
                                    writer.write_all(notify_line(job_id, true).as_bytes()).await;
                                let _ = writer.flush().await;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// A genuinely HEALTHY pool that keeps a session alive under an aggressive
    /// no-notify window: it handshakes, authorizes, and then sends a fresh
    /// `mining.notify` every 250ms (keepalive) so the client's no-notify watchdog
    /// never trips. Accepts every submit. Used as a stable backup in the
    /// no-notify cutover test (a single-notify backup would itself trip the 1s
    /// window and cause primary<->backup oscillation).
    async fn spawn_healthy_keepalive_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind healthy-keepalive mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(256);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    let mut notify_tick = tokio::time::interval(Duration::from_millis(250));
                    let mut authorized = false;
                    loop {
                        tokio::select! {
                            line = lines.next_line() => {
                                let Ok(Some(line)) = line else { break; };
                                let _ = requests_tx.send(line.clone()).await;
                                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                                    continue;
                                };
                                let method =
                                    value.get("method").and_then(Value::as_str).unwrap_or("");
                                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                                match method {
                                    "mining.configure" => {
                                        let _ = writer
                                            .write_all(
                                                response_line(
                                                    id,
                                                    json!({
                                                        "version-rolling": true,
                                                        "version-rolling.mask": "1fffe000",
                                                    }),
                                                )
                                                .as_bytes(),
                                            )
                                            .await;
                                    }
                                    "mining.subscribe" => {
                                        let _ = writer
                                            .write_all(
                                                response_line(id, json!([[], "deadbeef", 4]))
                                                    .as_bytes(),
                                            )
                                            .await;
                                    }
                                    "mining.authorize" => {
                                        let _ = writer
                                            .write_all(
                                                response_line(id, Value::Bool(true)).as_bytes(),
                                            )
                                            .await;
                                        let _ = writer
                                            .write_all(notify_line(job_id, true).as_bytes())
                                            .await;
                                        authorized = true;
                                    }
                                    "mining.submit" => {
                                        let _ = writer
                                            .write_all(
                                                response_line(id, Value::Bool(true)).as_bytes(),
                                            )
                                            .await;
                                    }
                                    _ => {}
                                }
                                let _ = writer.flush().await;
                            }
                            _ = notify_tick.tick(), if authorized => {
                                let _ = writer
                                    .write_all(notify_line(job_id, false).as_bytes())
                                    .await;
                                let _ = writer.flush().await;
                            }
                        }
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// A primary that handshakes/authorizes/delivers a job normally but REJECTS
    /// every `mining.submit` (non-auth-fatal code 23, "low difficulty"). Drives
    /// the reject-rate failover path.
    async fn spawn_reject_all_submits_pool(job_id: &'static str) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind reject-all-submits mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(256);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match method {
                            "mining.configure" => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            id,
                                            json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.subscribe" => {
                                let _ = writer
                                    .write_all(
                                        response_line(id, json!([[], "deadbeef", 4])).as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.authorize" => {
                                let _ = writer
                                    .write_all(response_line(id, Value::Bool(true)).as_bytes())
                                    .await;
                                let _ = writer.flush().await;
                                let _ = writer
                                    .write_all(
                                        json!({
                                            "id": Value::Null,
                                            "method": "mining.set_difficulty",
                                            "params": [1.0],
                                        })
                                        .to_string()
                                        .as_bytes(),
                                    )
                                    .await;
                                let _ = writer.write_all(b"\n").await;
                                let _ =
                                    writer.write_all(notify_line(job_id, true).as_bytes()).await;
                                let _ = writer.flush().await;
                            }
                            "mining.submit" => {
                                // Non-auth-fatal reject: code 23 "low difficulty".
                                let _ = writer
                                    .write_all(
                                        json!({
                                            "id": id,
                                            "result": false,
                                            "error": [23, "low difficulty share", Value::Null],
                                        })
                                        .to_string()
                                        .as_bytes(),
                                    )
                                    .await;
                                let _ = writer.write_all(b"\n").await;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// A primary that is DOWN (accepts the TCP connection then immediately closes
    /// it — dead backend) for the first `down_for`, then RECOVERS into a healthy
    /// pool (handshake + a job + stays connected). Used to prove proactive
    /// stable-primary-return: the client fails over to the backup while this is
    /// down, then returns here once it has recovered.
    async fn spawn_down_then_healthy_pool(job_id: &'static str, down_for: Duration) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind down-then-healthy mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(128);
        let recover_at = Instant::now() + down_for;

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                if Instant::now() < recover_at {
                    // Still "down": drop the freshly-accepted socket → the client
                    // sees EOF mid-handshake and counts a failure.
                    drop(stream);
                    continue;
                }
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match method {
                            "mining.configure" => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            id,
                                            json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.subscribe" => {
                                let _ = writer
                                    .write_all(
                                        response_line(id, json!([[], "deadbeef", 4])).as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.authorize" => {
                                let _ = writer
                                    .write_all(response_line(id, Value::Bool(true)).as_bytes())
                                    .await;
                                let _ =
                                    writer.write_all(notify_line(job_id, true).as_bytes()).await;
                                let _ = writer.flush().await;
                                // Stay connected + healthy: keep draining below.
                            }
                            "mining.submit" => {
                                let _ = writer
                                    .write_all(response_line(id, Value::Bool(true)).as_bytes())
                                    .await;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// Two-endpoint e2e: a primary that completes the handshake and then STALLS
    /// (no more `mining.notify`) must fail the session on the no-notify watchdog
    /// and, after the consecutive-failure threshold, cut over to the healthy
    /// backup. Regression-proves BOTH the health-reset fix (a NoNotifyTimeout
    /// session must not reset the backoff) and the responsive watchdog cadence.
    #[tokio::test]
    async fn mock_primary_no_notify_stall_switches_to_backup() {
        let primary = spawn_authorize_then_silent_pool("stalled-primary-job").await;
        // The backup keeps notifying so it does NOT itself trip the aggressive
        // 1s no-notify window (a single-notify backup would oscillate).
        let backup = spawn_healthy_keepalive_pool("no-notify-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        // Aggressive but valid opt-in window so the test runs in seconds.
        config.no_notify_failover_secs = 1;

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = tokio::time::timeout(
            Duration::from_secs(15),
            client.run_until_sv2_retry(Duration::from_secs(8)),
        )
        .await
        .expect("client should return before test timeout");
        assert_eq!(
            returned.current_pool_index, 1,
            "a stalled (no-notify) primary must eventually fail over to the backup"
        );
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(
            jobs.iter().any(|job| job.job_id == "no-notify-backup-job"),
            "backup pool must deliver work after the no-notify cutover"
        );
        let _ = finish_mock_pool(primary).await;

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch" && failover.active_pool_index == 1
            )),
            "a pool_switch to the backup must be emitted after the no-notify stall"
        );

        let backup_requests = finish_mock_pool(backup).await;
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    /// R2 SINGLE-CYCLE CUTOVER (2026-08-16): the fast-advance closes the gap the
    /// reviewer flagged — at shipped defaults an explicit failover signal used to
    /// need ~4 bad sessions (≈4× the configured window) to trip the `>= 3` gate.
    /// A `NoNotifyTimeout` session already waited the FULL configured window
    /// proving the pool is bad, so ONE such session must now advance the pool.
    ///
    /// This mirrors `mock_primary_no_notify_stall_switches_to_backup` but asserts
    /// the STRONGER single-cycle property: the primary receives EXACTLY ONE full
    /// handshake before cutover (under the old `>= 3` behavior it would have been
    /// ~4), the client lands on the backup after that one bad session, and the
    /// switch reason is the dedicated `explicit_bad_pool_signal` (not the ordinary
    /// `consecutive_failure_threshold`).
    #[tokio::test]
    async fn mock_no_notify_single_bad_session_switches_to_backup() {
        let primary = spawn_authorize_then_silent_pool("single-cycle-primary-job").await;
        // Healthy keepalive backup so it never trips the aggressive 1s window.
        let backup = spawn_healthy_keepalive_pool("single-cycle-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        // Aggressive but valid opt-in no-notify window so the test runs in
        // seconds; reject-rate disabled so no-notify is the only signal.
        config.no_notify_failover_secs = 1;
        config.reject_rate_failover_pct = 0;

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = tokio::time::timeout(
            Duration::from_secs(15),
            client.run_until_sv2_retry(Duration::from_secs(8)),
        )
        .await
        .expect("client should return before test timeout");
        assert_eq!(
            returned.current_pool_index, 1,
            "ONE no-notify (explicit-bad-pool) session must fail over to the backup"
        );
        drop(returned);

        // Backup must have delivered work after the single-cycle cutover.
        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(
            jobs.iter()
                .any(|job| job.job_id == "single-cycle-backup-job"),
            "backup pool must deliver work after the single-cycle cutover"
        );

        // THE single-cycle proof: the primary was handshaked EXACTLY ONCE —
        // the client advanced after ONE bad session, not the ~4 the old
        // `attempt() >= 3` gate would have required.
        let primary_requests = finish_mock_pool(primary).await;
        let primary_handshakes = primary_requests
            .iter()
            .filter(|request| request.contains("\"method\":\"mining.subscribe\""))
            .count();
        assert_eq!(
            primary_handshakes, 1,
            "single-cycle cutover: the primary must be tried exactly ONCE before \
             advancing on the explicit no-notify signal (old `>= 3` behavior would \
             be ~4) — got {primary_handshakes}"
        );

        // The switch must carry the dedicated fast-advance reason, proving the
        // single-cycle path fired (not the ordinary consecutive-failure gate).
        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let switch = statuses
            .iter()
            .find_map(|status| match status {
                StratumStatus::PoolFailoverUpdated(failover) if failover.event == "pool_switch" => {
                    Some(failover)
                }
                _ => None,
            })
            .expect("a pool_switch to the backup must be emitted");
        assert_eq!(switch.active_pool_index, 1);
        assert_eq!(
            switch.last_switch_reason.as_deref(),
            Some("explicit_bad_pool_signal"),
            "a single-cycle no-notify cutover must report the fast-advance reason"
        );

        let backup_requests = finish_mock_pool(backup).await;
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    /// A primary that completes the handshake + authorize then IMMEDIATELY drops
    /// the socket (EOF, no job) — an ORDINARY transient reconnect fault
    /// (`SessionError::Disconnected`), NEVER a no-notify/reject-rate failover
    /// signal. Records every request line so a test can count how many full
    /// handshakes the client made before it gave up on this pool.
    async fn spawn_authorize_then_drop_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind authorize-then-drop mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(256);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _addr)) = listener.accept().await else {
                    return;
                };
                let requests_tx = requests_tx.clone();
                tokio::spawn(async move {
                    let (reader, mut writer) = stream.into_split();
                    let mut lines = BufReader::new(reader).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = requests_tx.send(line.clone()).await;
                        let Ok(value) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                        match method {
                            "mining.configure" => {
                                let _ = writer
                                    .write_all(
                                        response_line(
                                            id,
                                            json!({
                                                "version-rolling": true,
                                                "version-rolling.mask": "1fffe000",
                                            }),
                                        )
                                        .as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.subscribe" => {
                                let _ = writer
                                    .write_all(
                                        response_line(id, json!([[], "deadbeef", 4])).as_bytes(),
                                    )
                                    .await;
                            }
                            "mining.authorize" => {
                                let _ = writer
                                    .write_all(response_line(id, Value::Bool(true)).as_bytes())
                                    .await;
                                let _ = writer.flush().await;
                                // Ordinary fault: drop the socket right after
                                // authorize (no job dispatched) → the client sees
                                // EOF in the mining loop → SessionError::Disconnected.
                                // The session delivered no work, so it is never
                                // "healthy" and the failure counter accumulates.
                                return;
                            }
                            _ => {}
                        }
                        let _ = writer.flush().await;
                    }
                });
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// R2 NEGATIVE CONTROL (2026-08-16): ORDINARY transient reconnect faults
    /// (here: repeated post-authorize EOF → `SessionError::Disconnected`) must
    /// STILL require the `>= 3` consecutive-failure gate — the single-cycle
    /// fast-advance is reserved for explicit no-notify/reject-rate signals only.
    /// Both signals are DISABLED here, so the only way to cut over is the ordinary
    /// gate; the primary must therefore be retried multiple times (≈4) before the
    /// switch — proving no over-eager switching / no flapping on ordinary faults.
    #[tokio::test]
    async fn mock_ordinary_reconnect_faults_still_require_consecutive_gate() {
        let primary = spawn_authorize_then_drop_pool().await;
        let backup = spawn_healthy_keepalive_pool("ordinary-fault-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        // BOTH explicit failover signals OFF: the only path to a switch is the
        // ordinary consecutive-failure gate. This isolates the negative property.
        config.no_notify_failover_secs = 0;
        config.reject_rate_failover_pct = 0;

        let (job_tx, _job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = tokio::time::timeout(
            Duration::from_secs(15),
            client.run_until_sv2_retry(Duration::from_secs(8)),
        )
        .await
        .expect("client should return before test timeout");
        // It DOES eventually fail over (the primary faults every session) …
        assert_eq!(
            returned.current_pool_index, 1,
            "repeated ordinary faults must eventually fail over to the backup"
        );
        drop(returned);

        // … but ONLY after MORE than one full handshake on the primary. Under a
        // (wrong) single-cycle advance this would be exactly 1; the `>= 3` gate
        // makes it ~4. `>= 3` is the load-bearing negative assertion.
        let primary_requests = finish_mock_pool(primary).await;
        let primary_handshakes = primary_requests
            .iter()
            .filter(|request| request.contains("\"method\":\"mining.subscribe\""))
            .count();
        assert!(
            primary_handshakes >= 3,
            "ordinary faults must retry the SAME pool (>= 3 consecutive) before \
             switching — a single-cycle advance would be 1; got {primary_handshakes}"
        );

        // The cutover reason must be the ordinary-threshold reason, NOT the
        // explicit-bad-pool fast-advance reason.
        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let switch = statuses
            .iter()
            .find_map(|status| match status {
                StratumStatus::PoolFailoverUpdated(failover) if failover.event == "pool_switch" => {
                    Some(failover)
                }
                _ => None,
            })
            .expect("a pool_switch must be emitted after repeated ordinary faults");
        assert_eq!(switch.active_pool_index, 1);
        assert_eq!(
            switch.last_switch_reason.as_deref(),
            Some("consecutive_failure_threshold"),
            "ordinary faults must switch via the consecutive-failure gate, not the \
             single-cycle fast-advance signal"
        );

        let _ = finish_mock_pool(backup).await;
    }

    /// Two-endpoint e2e: a primary that delivers work but REJECTS every share
    /// must trip the (opt-in) reject-rate failover and cut over to a backup that
    /// accepts. Drives real shares from a feeder task keyed to each dispatched
    /// job's live work generation. Also depends on the health-reset fix.
    #[tokio::test]
    async fn mock_primary_high_reject_rate_switches_to_backup() {
        let primary = spawn_reject_all_submits_pool("rejecting-primary-job").await;
        let backup = spawn_mock_pool("reject-rate-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        // Opt-in reject-rate failover: 50% over a low sample floor so the test
        // is fast. no-notify disabled so it can't confound the reject path.
        config.no_notify_failover_secs = 0;
        config.reject_rate_failover_pct = 50;
        config.reject_rate_failover_min_samples = 4;

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (share_tx, share_rx) = mpsc::channel(64);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        // Feeder: for every real dispatched job, submit 6 distinct-nonce shares
        // carrying that job's live work generation so the client actually
        // submits them (and the primary rejects them).
        let feeder = tokio::spawn(async move {
            while let Some(job) = job_rx.recv().await {
                if job.is_flush_only() || job.job_id.is_empty() {
                    continue;
                }
                for n in 1u32..=6 {
                    let share = ValidShare {
                        work_generation: job.work_generation,
                        pool_target_difficulty: job.pool_difficulty,
                        worker_name: "user.original".to_string(),
                        job_id: job.job_id.clone(),
                        extranonce2: "00000000".to_string(),
                        ntime: format!("{:08x}", job.ntime),
                        nonce: format!("{:08x}", n),
                        version_bits: None,
                        version: job.version,
                        achieved_difficulty: Some(1.0),
                    };
                    if share_tx.send(share).await.is_err() {
                        return;
                    }
                }
            }
        });

        let returned = tokio::time::timeout(
            Duration::from_secs(15),
            client.run_until_sv2_retry(Duration::from_secs(8)),
        )
        .await
        .expect("client should return before test timeout");
        assert_eq!(
            returned.current_pool_index, 1,
            "a share-rejecting primary must fail over to the accepting backup"
        );
        drop(returned);
        feeder.abort();

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch" && failover.active_pool_index == 1
            )),
            "a pool_switch to the backup must be emitted after the reject-rate cutover"
        );

        let primary_requests = finish_mock_pool(primary).await;
        let backup_requests = finish_mock_pool(backup).await;
        assert!(
            primary_requests
                .iter()
                .any(|request| request.contains("\"method\":\"mining.submit\"")),
            "primary must have received the shares it rejected"
        );
        assert!(backup_requests
            .iter()
            .any(|request| request.contains("user.backup")));
    }

    /// Two-endpoint end-to-end check: with the
    /// drive-armed proactive path ON, a client that failed over to a healthy
    /// backup must AUTOMATICALLY return to the primary once it recovers — without
    /// waiting for the backup to fault — bounded by the anti-flap cool-down.
    #[tokio::test]
    async fn mock_proactive_primary_return_when_recovered() {
        // Primary is down for the first 500ms (so the client fails over to the
        // backup), then recovers into a healthy pool.
        let primary =
            spawn_down_then_healthy_pool("recovered-primary-job", Duration::from_millis(500)).await;
        let backup = spawn_mock_pool("proactive-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = primary.url.clone();
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        config.no_notify_failover_secs = 0; // isolate the proactive-return path
        config.primary_return_stability_secs = 1; // short anti-flap window
        config.smart_failover_enabled = true;
        config.smart_failover_drive = true; // arm proactive return

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_secs(3)).await;
        assert_eq!(
            returned.current_pool_index, 0,
            "the client must proactively return to the recovered primary"
        );
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        // It must have reached the backup first, then returned to the primary.
        assert!(jobs.iter().any(|job| job.job_id == "proactive-backup-job"));
        assert!(jobs.iter().any(|job| job.job_id == "recovered-primary-job"));

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.last_switch_reason.as_deref() == Some("proactive_primary_return")
            )),
            "the proactive return must emit a proactive_primary_return switch reason"
        );

        let primary_requests = finish_mock_pool(primary).await;
        let _ = finish_mock_pool(backup).await;
        assert!(
            primary_requests
                .iter()
                .any(|request| request.contains("\"method\":\"mining.authorize\"")),
            "the recovered primary must have been re-authorized on the return"
        );
    }

    /// Anti-flap negative control: with a LONG cool-down, a client on a healthy
    /// backup must NOT proactively return while the cool-down is still running —
    /// even with the proactive path armed. Guards against oscillation.
    #[tokio::test]
    async fn mock_proactive_primary_return_holds_within_cooldown() {
        let backup = spawn_mock_pool("anti-flap-backup-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = closed_pool_url().await; // primary permanently down
        config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
        config.no_notify_failover_secs = 0;
        config.primary_return_stability_secs = 100; // >> the test window
        config.smart_failover_enabled = true;
        config.smart_failover_drive = true;

        let (job_tx, mut job_rx) = mpsc::channel(64);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(256);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(1500)).await;
        assert_eq!(
            returned.current_pool_index, 1,
            "within the anti-flap cool-down the client must stay on the healthy backup"
        );
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(jobs.iter().any(|job| job.job_id == "anti-flap-backup-job"));

        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            !statuses.iter().any(|status| matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.last_switch_reason.as_deref() == Some("proactive_primary_return")
            )),
            "no proactive return may fire while the anti-flap cool-down is still running"
        );

        let _ = finish_mock_pool(backup).await;
    }

    #[tokio::test]
    async fn unanswered_submit_timeout_cuts_over_user_and_donation_routes() {
        for donation in [false, true] {
            let primary = spawn_authorize_then_silent_pool("unanswered-primary").await;
            let backup = spawn_mock_pool("acknowledging-backup").await;
            let mut config = test_config();
            config.pool1.url = primary.url.clone();
            config.pool2 = Some(backup_pool(&backup.url, "user.backup"));
            config.donation.enabled = donation;
            config.donation.pool_url = primary.url.clone();
            config.donation.fallback_enabled = true;
            config.donation.fallback_pool_url = backup.url.clone();
            config.no_notify_failover_secs = 0;
            config.v1_policy.submit_response_timeout_secs = 1;
            let (job_tx, mut job_rx) = mpsc::channel::<JobTemplate>(16);
            let (share_tx, share_rx) = mpsc::channel(8);
            let (status_tx, _status_rx) = mpsc::channel(256);
            let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            if donation {
                client.donation_phase = DonationPhase::Donation;
            }
            let feeder = tokio::spawn(async move {
                while let Some(job) = job_rx.recv().await {
                    let mut share = test_share(&job.job_id, "12345678", None);
                    share.work_generation = job.work_generation;
                    if share_tx.send(share).await.is_err() {
                        break;
                    }
                }
            });
            let returned = run_client_for_mock_wave(client, Duration::from_secs(4)).await;
            let stats = returned.stats.lock().await;
            assert_eq!(
                stats.shares_accepted, 1,
                "fallback acknowledgement is credited"
            );
            assert_eq!(stats.shares_rejected, 0, "timeout is not a rejection");
            assert_eq!(returned.unresolved_share_count(), 1);
            assert_eq!(returned.current_pool_index, usize::from(!donation));
            assert_eq!(returned.donation_pool_index, usize::from(donation));
            drop(stats);
            drop(returned);
            feeder.abort();
            let requests = finish_mock_pool(primary).await;
            assert_eq!(
                requests
                    .iter()
                    .filter(|line| line.contains("mining.subscribe"))
                    .count(),
                1,
                "unanswered-submit health signal cuts over in one session"
            );
            let requests = finish_mock_pool(backup).await;
            assert!(requests.iter().any(|line| line.contains("mining.submit")));
        }
    }

    #[tokio::test]
    async fn mock_donation_primary_failure_routes_submits_to_braiins_fallback() {
        let mut fallback = spawn_mock_pool("donation-fallback-job").await;
        let mut config = test_config();
        config.donation.enabled = true;
        config.donation.pool_url = closed_pool_url().await;
        config.donation.worker = "DungeonMaster".to_string();
        config.donation.fallback_enabled = true;
        config.donation.fallback_pool_url = fallback.url.clone();
        config.donation.fallback_worker = "DungeonMaster".to_string();
        config.donation.fallback_password = "x".to_string();

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, mut status_rx) = mpsc::channel(32);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        client.donation_phase = DonationPhase::Donation;
        client.donation_pool_index = 0;

        let task = tokio::spawn(run_client_for_mock_wave(client, Duration::from_secs(30)));
        wait_for_mock_mining(&mut status_rx).await;
        share_tx
            .send(test_share("donation-fallback-job", "00000007", None))
            .await
            .expect("share send");

        // W11.13 (test stability): keep share_tx alive until the mock has
        // observed mining.submit on the wire. Dropping share_tx immediately
        // closes share_rx in the client, which makes share_rx.recv() return
        // None on the very next mining-loop select tick — and that triggers
        // SessionEndReason::Clean, which drops the TCP conn before the
        // current_thread runtime has had time to deliver the submit bytes
        // to the mock. The race is invisible in baseline because there are
        // fewer pre-submit writes; once 13 added an explicit
        // mining.extranonce.subscribe between handshake and the mining
        // loop, the runtime scheduling shifted and the mock saw a TCP
        // RST before reading the submit. Wait first, drop second.
        let mut requests = Vec::new();
        let _ = collect_until_mock_request(
            &mut fallback,
            "\"method\":\"mining.submit\"",
            &mut requests,
        )
        .await;
        drop(share_tx);
        task.abort();
        let _ = task.await;
        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }

        let mut remaining_requests = finish_mock_pool(fallback).await;
        requests.append(&mut remaining_requests);
        let authorize = requests
            .iter()
            .find(|request| request.contains("\"method\":\"mining.authorize\""))
            .expect("authorize request");
        // The primary donation pool is unreachable, so the only pool that
        // could have received this authorize is the Braiins fallback — and it
        // authorizes as D-Central's DungeonMaster worker.
        assert!(authorize.contains("DungeonMaster"));

        let submit = requests
            .iter()
            .find(|request| request.contains("\"method\":\"mining.submit\""))
            .expect("submit request");
        // The share submit lands on the fallback pool as DungeonMaster — proof
        // that a dead primary donation endpoint still routes the donation
        // slice to D-Central via the working Braiins fallback.
        assert!(submit.contains("DungeonMaster"));
        assert!(!statuses.iter().any(|status| {
            matches!(
                status,
                StratumStatus::PoolFailoverUpdated(failover)
                    if failover.event == "pool_switch"
            )
        }));
    }

    #[tokio::test]
    async fn mock_donation_disabled_never_connects_to_donation_routes() {
        let user = spawn_mock_pool("user-job").await;
        let donation = spawn_mock_pool("donation-job").await;
        let fallback = spawn_mock_pool("donation-fallback-job").await;
        let mut config = test_config();
        config.pool1.url = user.url.clone();
        config.donation.enabled = false;
        config.donation.percent = 0.0;
        config.donation.pool_url = donation.url.clone();
        config.donation.fallback_enabled = true;
        config.donation.fallback_pool_url = fallback.url.clone();
        config.donation.fallback_worker = "DungeonMaster".to_string();

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(32);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(300)).await;
        assert_eq!(returned.donation_phase, DonationPhase::Disabled);
        drop(returned);

        let mut jobs = Vec::new();
        while let Ok(job) = job_rx.try_recv() {
            jobs.push(job);
        }
        assert!(jobs.iter().any(|job| job.job_id == "user-job"));

        let user_requests = finish_mock_pool(user).await;
        let donation_requests = finish_mock_pool(donation).await;
        let fallback_requests = finish_mock_pool(fallback).await;
        assert!(user_requests
            .iter()
            .any(|request| request.contains("\"method\":\"mining.authorize\"")));
        assert!(donation_requests.is_empty());
        assert!(fallback_requests.is_empty());
    }

    #[tokio::test]
    async fn donation_fallback_routes_to_braiins_account_without_user_pool_failover() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        assert_eq!(client.donation_pool_count(), 2);
        assert_eq!(client.pool_count(), 1);

        let primary = client.donation_pool_config(0);
        assert_eq!(primary.url, "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(primary.worker, "DungeonMaster");

        assert!(client.try_switch_to_donation_fallback("unit_test").await);
        let fallback = client.donation_pool_config(client.donation_pool_index);
        assert_eq!(client.donation_pool_index, 1);
        assert_eq!(fallback.url, "stratum+tcp://stratum.braiins.com:3333");
        assert_eq!(fallback.worker, "DungeonMaster");
        assert_eq!(client.pool_count(), 1);
        assert!(!client.try_switch_to_donation_fallback("unit_test").await);

        client.resume_user_pool_after_donation_failure().await;
        assert_eq!(client.donation_pool_index, 0);
    }

    #[tokio::test]
    async fn refresh_donation_stats_mirrors_active_route_to_stats() {
        // W5.5: refresh_donation_stats must mirror the active donation
        // route (URL + worker + index) onto the shared StratumStats so the
        // dashboard chip can render "Donating to D-Central primary" /
        // "Donating via Braiins fallback" without
        // racing the daemon's StratumStatus event handler.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        // Outside donation window: route fields are cleared, donating=false.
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

        // Donation window on primary: D-Central primary surfaces.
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
            // SW-08: donation worker is masked before it enters StratumStats.
            // "DungeonMaster" (13 chars) → "<first6>…<last4>".
            assert_eq!(
                stats.donation_active_worker,
                dcentrald_common::wallet_mask::mask_wallet("DungeonMaster")
            );
            assert_eq!(stats.donation_pool_index, 0);
        }

        // Donation window after fallback: visible Braiins worker surfaces.
        assert!(client.try_switch_to_donation_fallback("unit_test").await);
        client.refresh_donation_stats().await;
        {
            let stats = client.stats.lock().await;
            assert!(stats.donating);
            assert_eq!(
                stats.donation_active_url,
                "stratum+tcp://stratum.braiins.com:3333"
            );
            // SW-08: masked donation worker (13 chars → "<first6>…<last4>").
            assert_eq!(
                stats.donation_active_worker,
                dcentrald_common::wallet_mask::mask_wallet("DungeonMaster")
            );
            assert_eq!(stats.donation_pool_index, 1);
        }
    }

    #[tokio::test]
    async fn donation_fallback_can_be_disabled() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut config = test_config();
        config.donation.fallback_enabled = false;
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        assert_eq!(client.donation_pool_count(), 1);
        assert!(!client.try_switch_to_donation_fallback("unit_test").await);
        assert_eq!(client.donation_pool_index, 0);
    }

    // -------------------------------------------------------------------
    // Donation-observability lane (wave 11): the metrics mirror must track
    // the ACTUAL transitions the client performs. These tests drive the
    // real helpers on a real client instance — no mocks and no clock
    // manipulation needed because every helper is invoked exactly where the
    // production transition happens.
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn donation_metrics_seed_reflects_config_and_initial_phase() {
        // Enabled config → phase starts `user`; disabled config → `disabled`.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut config = test_config();
        config.donation.enabled = true;
        config.donation.percent = 2.0;
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert!(m.enabled);
            assert!((m.percent - 2.0).abs() < f32::EPSILON);
            assert_eq!(m.cycle_duration_s, 3600);
            assert_eq!(m.phase, "user");
            assert_eq!(m.telemetry_source, "stratum_v1_client");
            assert_eq!(m.windows, 0);
            assert_eq!(m.transitions_total, 0);
        }

        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let disabled_client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        {
            let stats = disabled_client.stats.lock().await;
            assert!(!stats.donation_metrics.enabled);
            assert_eq!(stats.donation_metrics.phase, "disabled");
        }
    }

    #[tokio::test]
    async fn donation_metrics_full_cycle_counts_window_and_syncs_time() {
        // One planned User->Donation->User cycle must record: 1 window, one
        // switch in each direction, the donated nominal window credited to
        // BOTH stats.donation_time_s (the never-before-synced V1 gap) and
        // the metrics snapshot, with the pinned reason vocabulary.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut config = test_config();
        config.donation.enabled = true;
        config.donation.percent = 2.0;
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let nominal_window_s = client.donation_donation_duration.as_secs();
        assert!(nominal_window_s > 0, "2% of a 3600s cycle is 72s");

        // Enter the window (production DonationSwitch arm semantics).
        client.donation_phase = DonationPhase::Donation;
        client.note_donation_phase_switch(false).await;
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert_eq!(m.phase, "donation");
            assert_eq!(m.windows, 1);
            assert_eq!(m.user_to_donation_switches, 1);
            assert_eq!(m.donation_to_user_switches, 0);
            assert_eq!(m.last_transition_reason.as_deref(), Some("cycle_boundary"));
        }

        // Leave the window (planned exit credits the nominal window).
        client.donation_phase = DonationPhase::User;
        client.note_donation_phase_switch(true).await;
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert_eq!(m.phase, "user");
            assert_eq!(m.windows, 1);
            assert_eq!(m.donation_to_user_switches, 1);
            assert_eq!(m.transitions_total, 2);
            assert_eq!(m.last_transition_reason.as_deref(), Some("cycle_complete"));
            assert_eq!(m.last_transition_from.as_deref(), Some("donation"));
            assert_eq!(m.donated_time_s, nominal_window_s);
            // The V1 gap fix: stats.donation_time_s now mirrors the credit.
            assert_eq!(stats.donation_time_s, nominal_window_s);
        }
    }

    #[tokio::test]
    async fn donation_metrics_fallback_counter_and_reason_recorded() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        assert!(
            client
                .try_switch_to_donation_fallback("donation_connect_error")
                .await
        );
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert_eq!(m.fallback_switches, 1);
            assert!(m.on_fallback);
            assert_eq!(
                m.last_fallback_reason.as_deref(),
                Some("donation_connect_error")
            );
        }

        // Resume clears the active-fallback flag but keeps the history.
        client.donation_phase = DonationPhase::Donation;
        client.resume_user_pool_after_donation_failure().await;
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert!(!m.on_fallback);
            assert_eq!(m.fallback_switches, 1);
            assert_eq!(m.phase, "user");
            assert_eq!(
                m.last_transition_reason.as_deref(),
                Some("resume_after_donation_failure")
            );
        }
    }

    #[tokio::test]
    async fn donation_metrics_share_verdicts_attributed_by_submit_route() {
        // A donation-route submit that is ACCEPTED must bump the donation
        // accepted counter; a user-route accept must not. The flag is set at
        // submit time (`PendingSubmitResponse::new(..., donation_route)`) —
        // exactly what the production submit site passes as `is_donation`.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        client.pending_submits.push(PendingSubmitResponse::new(
            501,
            Instant::now(),
            test_share("job-don", "00000001", None),
            "DungeonMaster".into(),
            true,
        ));
        client.pending_submits.push(PendingSubmitResponse::new(
            502,
            Instant::now(),
            test_share("job-user", "00000002", None),
            "user.worker".into(),
            false,
        ));

        assert!(
            !client
                .handle_submit_response(501, Some(json!(true)), None)
                .await
        );
        assert!(
            !client
                .handle_submit_response(502, Some(json!(true)), None)
                .await
        );
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert_eq!(
                m.shares_accepted, 1,
                "only the donation-route accept counts"
            );
            assert_eq!(m.shares_rejected, 0);
            assert_eq!(stats.shares_accepted, 2, "global accounting unchanged");
        }

        // A donation-route reject bumps the rejected counter.
        client.pending_submits.push(PendingSubmitResponse::new(
            503,
            Instant::now(),
            test_share("job-don2", "00000003", None),
            "DungeonMaster".into(),
            true,
        ));
        assert!(
            !client
                .handle_submit_response(503, None, Some(json!([21, "job not found"])))
                .await
        );
        {
            let stats = client.stats.lock().await;
            let m = &stats.donation_metrics;
            assert_eq!(m.shares_accepted, 1);
            assert_eq!(m.shares_rejected, 1);
        }
    }

    #[tokio::test]
    async fn donation_metrics_event_carries_snapshot_on_transition() {
        // The status bus must receive DonationMetricsUpdated carrying the
        // refreshed snapshot (this is what the daemon mirrors into the API).
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(8);
        let mut config = test_config();
        config.donation.enabled = true;
        config.donation.percent = 1.0;
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        client.donation_phase = DonationPhase::Donation;
        client.note_donation_phase_switch(false).await;

        let mut saw_metrics_event = false;
        while let Ok(status) = status_rx.try_recv() {
            if let StratumStatus::DonationMetricsUpdated(snapshot) = status {
                saw_metrics_event = true;
                assert_eq!(snapshot.phase, "donation");
                assert_eq!(snapshot.windows, 1);
                assert!(snapshot.enabled);
                assert!((snapshot.percent - 1.0).abs() < f32::EPSILON);
            }
        }
        assert!(
            saw_metrics_event,
            "note_donation_phase_switch must publish DonationMetricsUpdated"
        );
    }

    #[tokio::test]
    async fn failover_status_reports_active_pool_without_secrets() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(failover_config(), job_tx, share_rx, status_tx);

        client.current_pool_index = 1;
        client.failover_switch_count = 2;
        client.last_failover_switch_reason = Some("consecutive_failure_threshold".to_string());
        client.last_failover_failure_reason = Some("connect_error:connection timeout".to_string());
        client.last_failover_failure_pool_index = Some(0);
        client.last_pending_submit_correlations_cleared = 3;
        client.pending_submit_dropped = 5;
        client.last_stale_jobs_flushed_on_switch = true;
        client.pending_submits.push(PendingSubmitResponse::new(
            61,
            Instant::now() - Duration::from_millis(20),
            test_share("job-unresolved", "0000000a", None),
            "user.worker".to_string(),
            false,
        ));

        let status = client.failover_status("pool_switch", 3, 1_500);

        assert!(status.enabled);
        assert_eq!(status.configured_pool_count, 3);
        assert_eq!(status.active_pool_index, 1);
        assert_eq!(status.active_pool_priority, 2);
        assert_eq!(
            status.active_pool_url,
            "stratum+tcp://backup.example.com:4444"
        );
        assert!(!status.active_pool_url.contains("secret"));
        assert_eq!(
            status.last_switch_reason.as_deref(),
            Some("consecutive_failure_threshold")
        );
        assert_eq!(status.last_failure_pool_index, Some(0));
        assert_eq!(status.last_failure_pool_priority, Some(1));
        assert_eq!(status.pending_submit_correlations_cleared, 3);
        assert_eq!(status.shares_unresolved, 1);
        assert_eq!(status.pending_submit_dropped, 5);
        assert!(status.stale_jobs_flushed_on_switch);
        assert_eq!(status.backoff_ms, 1_500);
        assert_eq!(status.event, "pool_switch");
    }

    #[tokio::test]
    async fn uncorrelated_submit_response_is_not_counted_as_a_share() {
        // SEC/telemetry: a submit response whose id matches no pending submit
        // (a duplicate/late ack, a trimmed submit, or a hostile pool spamming
        // {"id":N,"result":true}) must NOT increment accepted/rejected shares.
        // Phantom counts inflate proof-of-mining telemetry and can suppress
        // reject-rate failover.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        assert!(client.pending_submits.is_empty());

        // Fake "accepted" with no correlated pending submit.
        let fatal = client
            .handle_submit_response(9999, Some(serde_json::Value::Bool(true)), None)
            .await;
        assert!(!fatal, "an uncorrelated accept must not be session-fatal");

        // Fake "rejected" (non-auth-fatal code) with no correlated pending submit.
        client
            .handle_submit_response(
                9998,
                None,
                Some(serde_json::json!({"code": 23, "message": "Low difficulty share"})),
            )
            .await;

        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_accepted, 0, "phantom accept must not count");
        assert_eq!(stats.shares_rejected, 0, "phantom reject must not count");
    }

    #[tokio::test]
    async fn correlated_submit_response_still_counts() {
        // Happy path: a response correlated to a real pending submit is counted,
        // proving the uncorrelated guard did not break normal accounting.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.pending_submits.push(PendingSubmitResponse::new(
            42,
            Instant::now(),
            test_share("job-correlated", "0000000b", None),
            "user.worker".to_string(),
            false,
        ));
        client
            .handle_submit_response(42, Some(serde_json::Value::Bool(true)), None)
            .await;
        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_accepted, 1, "correlated accept must count");
    }

    #[tokio::test]
    async fn failover_status_marks_single_pool_as_disabled() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        let status = client.failover_status("startup", 0, 0);

        assert!(!status.enabled);
        assert_eq!(status.configured_pool_count, 1);
        assert_eq!(status.active_pool_index, 0);
        assert_eq!(status.active_pool_priority, 1);
        assert_eq!(status.switch_count, 0);
        assert_eq!(status.telemetry_source, "stratum_v1_client");
    }

    // --- SmartSwitch toggle plumbing (matrix §7 #2 / §6 SmartSwitch row) ---
    //
    // These pin the default-off wiring of `[stratum].smart_failover_enabled`
    // (a.k.a. `[pool].smart_failover_enabled` at the daemon config layer):
    // the knob must reach the live V1 client AND be reported truthfully in
    // `PoolFailoverStatus.smart_failover_enabled`, while the OFF path stays
    // byte-identical to the pre-toggle daemon. The richer FSM-drives-selection
    // behavior is a separate Wave-H-gated V1-client-core change (see the
    // `pool_failover` module docs) — not asserted here on purpose.

    #[test]
    fn smart_failover_default_is_off() {
        // Every existing construction site leaves the knob false; the test
        // config mirrors that. This guards against a default flip.
        let cfg = test_config();
        assert!(
            !cfg.smart_failover_enabled,
            "SmartSwitch must ship default-off; promotion to true is the Wave-H operator soak gate"
        );
    }

    #[tokio::test]
    async fn smart_failover_off_knob_reaches_client_and_telemetry() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        // failover_config() has 3 pools and the default (false) toggle —
        // exercises the multi-pool legacy failover path with SmartSwitch OFF.
        let mut cfg = failover_config();
        cfg.smart_failover_enabled = false;
        let client = StratumV1Client::new(cfg, job_tx, share_rx, status_tx);

        // (a) Knob reaches the live client unchanged.
        assert!(!client.smart_failover_enabled());

        // Telemetry reports OFF truthfully and never claims SmartSwitch is
        // active; the legacy multi-pool failover (`enabled`) is unaffected.
        let status = client.failover_status("startup", 0, 0);
        assert!(!status.smart_failover_enabled);
        assert!(status.enabled, "legacy multi-pool failover still reported");
        assert_eq!(status.configured_pool_count, 3);
        assert_eq!(status.telemetry_source, "stratum_v1_client");
    }

    #[tokio::test]
    async fn smart_failover_on_knob_reaches_client_and_telemetry() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut cfg = failover_config();
        cfg.smart_failover_enabled = true;
        let client = StratumV1Client::new(cfg, job_tx, share_rx, status_tx);

        // (b) When ON, the knob is observable on the live client and surfaced
        // truthfully in telemetry (operator opted in). The legacy `enabled`
        // multi-pool flag and pool selection are unchanged — ON only flips the
        // telemetry bit until the FSM-drives-selection promotion lands.
        assert!(client.smart_failover_enabled());
        let status = client.failover_status("startup", 0, 0);
        assert!(status.smart_failover_enabled);
        assert!(status.enabled);
        assert_eq!(status.configured_pool_count, 3);
        // The active pool selection is still index 0 (legacy default) — ON did
        // NOT change which pool is active.
        assert_eq!(status.active_pool_index, 0);
    }

    #[test]
    fn smart_failover_toggle_does_not_perturb_existing_failover_config() {
        // OFF and ON configs differ ONLY in the new toggle — every other
        // failover-relevant field is byte-identical, proving the OFF path is a
        // no-op delta vs the pre-toggle daemon.
        let off = failover_config();
        let mut on = failover_config();
        on.smart_failover_enabled = true;

        assert_eq!(off.routing_mode, on.routing_mode);
        assert_eq!(
            off.primary_return_stability_secs,
            on.primary_return_stability_secs
        );
        assert_eq!(off.no_notify_failover_secs, on.no_notify_failover_secs);
        assert_eq!(off.reject_rate_failover_pct, on.reject_rate_failover_pct);
        assert_eq!(
            off.reject_rate_failover_min_samples,
            on.reject_rate_failover_min_samples
        );
        assert!(!off.smart_failover_enabled);
        assert!(on.smart_failover_enabled);
    }

    #[tokio::test]
    async fn clear_orphaned_pending_submits_reports_count() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        client.pending_submits.push(PendingSubmitResponse::new(
            71,
            Instant::now() - Duration::from_millis(12),
            test_share("job-e", "00000005", None),
            "user.worker".to_string(),
            false,
        ));
        client.pending_submits.push(PendingSubmitResponse::new(
            72,
            Instant::now() - Duration::from_millis(7),
            test_share("job-f", "00000006", Some("0000d000")),
            "user.worker".to_string(),
            false,
        ));

        assert_eq!(client.clear_orphaned_pending_submits("unit_test"), 2);
        assert!(client.pending_submits.is_empty());
        assert_eq!(client.clear_orphaned_pending_submits("unit_test"), 0);
    }

    #[tokio::test]
    async fn trim_pending_submits_reports_unresolved_and_dropped_counts() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        for id in 0..(MAX_PENDING_SUBMITS + 2) {
            client.pending_submits.push(PendingSubmitResponse::new(
                100 + id as u64,
                Instant::now() - Duration::from_millis(id as u64),
                test_share("job-cap", &format!("{id:08x}"), None),
                "user.worker".to_string(),
                false,
            ));
        }

        assert_eq!(client.trim_pending_submits(), 2);
        assert_eq!(client.pending_submits.len(), MAX_PENDING_SUBMITS);
        assert_eq!(client.pending_submit_dropped, 2);

        let status = client.failover_status("unit_test", 0, 0);
        assert_eq!(status.shares_unresolved, (MAX_PENDING_SUBMITS + 2) as u64);
        assert_eq!(status.pending_submit_dropped, 2);
        assert_eq!(client.pending_submits[0].request_id, 102);
    }

    #[tokio::test]
    async fn disconnected_stop_distinguishes_unsent_from_unknown_write() {
        for (transmission, unresolved) in [
            (PendingShareTransmission::KnownUnsent, 0),
            (PendingShareTransmission::WriteOutcomeUnknown, 1),
        ] {
            let (job_tx, _job_rx) = mpsc::channel(8);
            let (share_tx, share_rx) = mpsc::channel(8);
            let (status_tx, _status_rx) = mpsc::channel(32);
            let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
            let share = test_share("held-candidate", "12345678", None);
            match transmission {
                PendingShareTransmission::KnownUnsent => {
                    client.pending_share = Some(PendingSubmit {
                        share,
                        transmission,
                    });
                }
                PendingShareTransmission::WriteOutcomeUnknown => client.retain_failed_submit(share),
            }
            drop(share_tx);

            // This is the actual new pre-connect stop, not a submitted-share
            // verdict simulation. The socket-error constructor is separately
            // required to tag its held candidate WriteOutcomeUnknown.
            tokio::time::timeout(
                Duration::from_millis(500),
                client.run_loop(None, V1DeadlineMode::AutoSv2Retry),
            )
            .await
            .expect("closed pipeline must return without attempting a connection");
            assert!(client.pending_share.is_none());
            assert_eq!(client.unresolved_share_count(), unresolved);
            assert_eq!(client.retire_held_share("test-idempotence"), None);
            let stats = client.stats.lock().await;
            assert_eq!(stats.shares_unresolved, unresolved);
            assert_eq!(stats.shares_submitted, 0);
            assert_eq!(stats.shares_accepted, 0);
            assert_eq!(stats.shares_rejected, 0);
        }
    }

    #[tokio::test]
    async fn disconnected_stop_retains_prior_correlation_and_unknown_exactly_once() {
        let (job_tx, _job_rx) = mpsc::channel(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, _status_rx) = mpsc::channel(32);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.pending_submits.push(PendingSubmitResponse::new(
            101,
            Instant::now(),
            test_share("previous-written", "12345678", None),
            "user.worker".to_string(),
            false,
        ));
        client.stats.lock().await.shares_submitted = 1;
        client.retain_failed_submit(test_share("write-failed-candidate", "87654321", None));
        // Model the ended-session correlation state. This is an accounting
        // regression, not evidence of an actual or partially written socket.
        assert_eq!(
            client.clear_orphaned_pending_submits("test-ended-session"),
            1
        );
        share_tx
            .send(test_share("buffered-unsent-1", "11111111", None))
            .await
            .unwrap();
        share_tx
            .send(test_share("buffered-unsent-2", "22222222", None))
            .await
            .unwrap();
        drop(share_tx);
        assert!(client.share_rx.is_closed() && !client.share_rx.is_empty());
        assert!(client.stop_closed_disconnected_pipeline().await);
        assert!(client.share_rx.is_empty());
        assert!(client.stop_closed_disconnected_pipeline().await);
        assert!(client.pending_submits.is_empty() && client.pending_share.is_none());
        assert_eq!(client.unresolved_share_count(), 2);
        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_submitted, 1);
        assert_eq!(stats.shares_unresolved, 2);
        assert_eq!((stats.shares_accepted, stats.shares_rejected), (0, 0));
    }

    #[tokio::test]
    async fn disconnected_stop_retains_failed_attempt_across_switch_and_closed_backlog() {
        let (job_tx, _job_rx) = mpsc::channel(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, mut status_rx) = mpsc::channel(32);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.retain_failed_submit(test_share("failed-attempt", "87654321", None));
        assert_eq!(client.unresolved_share_count(), 1);
        share_tx
            .send(test_share("unsent", "11111111", None))
            .await
            .unwrap();
        drop(share_tx);
        // This is the actual switch-disposal path reached after a ready
        // connect error or a closure race; not an assertion about socket I/O.
        assert_eq!(client.flush_dispatcher_for_pool_switch(false, None).await, Err(V1RunEnd::PipelineClosed));
        assert!(client.pending_share.is_none());
        assert_eq!(client.unresolved_share_count(), 1);
        assert!(client.stop_closed_disconnected_pipeline().await);
        let stats = client.stats.lock().await;
        assert_eq!(
            (
                stats.shares_submitted,
                stats.shares_accepted,
                stats.shares_rejected,
                stats.shares_unresolved
            ),
            (0, 0, 0, 1)
        );
        assert_eq!(stats.failover.event, "pipeline_stopped");
        assert_eq!(stats.failover.shares_unresolved, 1);
        assert!(!stats.failover.pending_share_preserved);
        drop(stats);
        let mut terminal = None;
        while let Ok(status) = status_rx.try_recv() {
            if let StratumStatus::PoolFailoverUpdated(value) = status {
                terminal = Some(value);
            }
        }
        let terminal = terminal.expect("live consumer must receive final accounting snapshot");
        assert_eq!(terminal.event, "pipeline_stopped");
        assert_eq!(terminal.shares_unresolved, 1);
        assert!(!terminal.pending_share_preserved);
    }

    #[test]
    fn plan_clean_stop_flush_never_reconnects_and_always_fins() {
        let empty = plan_clean_stop_flush(false, 0);
        assert!(!empty.reconnect);
        assert!(empty.shutdown_write);
        assert!(!empty.submit_pending_share);
        assert_eq!(empty.await_pending_submit_acks, 0);

        let pending = plan_clean_stop_flush(true, 2);
        assert!(!pending.reconnect);
        assert!(pending.shutdown_write);
        assert!(pending.submit_pending_share);
        assert_eq!(pending.await_pending_submit_acks, 3);
        assert!(CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT > Duration::ZERO);
        assert!(CLEAN_STOP_SUBMIT_FLUSH_TIMEOUT <= Duration::from_secs(2));
    }

    #[test]
    fn fresh_client_has_sentinel_extranonce2_size() {
        // W5.4: a freshly constructed StratumV1Client must seed
        // extranonce2_size to 0 (the "not yet parsed from mining.subscribe"
        // sentinel). The build_work / refresh_current_job assertions rely
        // on this being out-of-range so any path that dispatches work
        // before subscribe completes panics in debug AND release builds.
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        assert_eq!(client.extranonce2_size, 0);
        assert!(!is_valid_v1_extranonce2_size(client.extranonce2_size));
    }

    #[test]
    fn parse_subscribe_result_rejects_invalid_v1_extranonce2_sizes() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xaa];
        client.extranonce2_size = DEFAULT_V1_EXTRANONCE2_SIZE;

        for size in [
            json!(0),
            json!(MAX_V1_EXTRANONCE2_SIZE + 1),
            json!(u64::MAX),
        ] {
            let result = json!([[], "deadbeef", size]);
            let err = client
                .parse_subscribe_result(&result)
                .expect_err("invalid V1 extranonce2_size should fail subscribe");
            assert!(matches!(
                err,
                SessionError::ParseError(message)
                    if message.contains("invalid extranonce2_size")
            ));
            assert_eq!(client.extranonce1, vec![0xaa]);
            assert_eq!(client.extranonce2_size, DEFAULT_V1_EXTRANONCE2_SIZE);
        }
    }

    #[test]
    fn parse_subscribe_result_accepts_max_v1_extranonce2_size() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(1);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        let result = json!([[], "deadbeef", MAX_V1_EXTRANONCE2_SIZE]);
        client.parse_subscribe_result(&result).unwrap();

        assert_eq!(client.extranonce1, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(client.extranonce2_size, MAX_V1_EXTRANONCE2_SIZE);
    }

    #[tokio::test]
    async fn pool_target_provenance_survives_recycled_jobs_and_reordered_acks() {
        use crate::work::WorkBuilder;
        let (job_tx, mut job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(16);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 4];
        client.extranonce2_size = 4;
        let mut builder = WorkBuilder::new();
        client.current_difficulty = 64.0;
        assert!(client
            .handle_notify(
                parse_pool_message(notify_line("recycled-wire-id", false).trim()).unwrap()
            )
            .await
            .unwrap());
        let old_job = job_rx.try_recv().unwrap();
        let old_work = builder.next_work(&old_job).unwrap();
        client.current_difficulty = 1024.0;
        assert!(client
            .handle_notify(
                parse_pool_message(notify_line("recycled-wire-id", false).trim()).unwrap()
            )
            .await
            .unwrap());
        let new_job = job_rx.try_recv().unwrap();
        let new_work = builder.next_work(&new_job).unwrap();
        assert_ne!(old_work.work_generation, new_work.work_generation);
        assert_eq!(old_work.job_id, new_work.job_id);
        assert_eq!(old_work.pool_target_difficulty, 64.0);
        assert_eq!(new_work.pool_target_difficulty, 1024.0);
        assert!(old_work.work_generation.job >= client.minimum_valid_job_generation);
        // Both submits arrive after the non-clean update; the old hardware work survives.
        for (id, work, achieved) in [(501u64, &old_work, 256.0), (502, &new_work, 4096.0)] {
            let share = ValidShare {
                pool_target_difficulty: work.pool_target_difficulty,
                work_generation: work.work_generation,
                worker_name: "worker".into(),
                job_id: work.job_id.clone(),
                extranonce2: work.extranonce2.clone(),
                ntime: format!("{:08x}", work.ntime),
                nonce: format!("{id:08x}"),
                version_bits: None,
                version: work.version,
                achieved_difficulty: Some(achieved),
            };
            client.pending_submits.push(PendingSubmitResponse::new(
                id,
                Instant::now(),
                share,
                "worker".into(),
                false,
            ));
        }
        client.current_difficulty = 8192.0;
        assert!(
            !client
                .handle_submit_response(502, Some(json!(true)), None)
                .await
        );
        assert!(
            !client
                .handle_submit_response(501, Some(json!(true)), None)
                .await
        );
        let mut accepts = Vec::new();
        while let Ok(event) = status_rx.try_recv() {
            if let StratumStatus::ShareAccepted {
                pool_target_difficulty,
                achieved_difficulty,
                meta,
                ..
            } = event
            {
                let share = meta.unwrap().share;
                assert_eq!(pool_target_difficulty, share.pool_target_difficulty);
                accepts.push((
                    share.work_generation,
                    pool_target_difficulty,
                    achieved_difficulty,
                ));
            }
        }
        assert_eq!(
            accepts,
            vec![
                (new_work.work_generation, 1024.0, Some(4096.0)),
                (old_work.work_generation, 64.0, Some(256.0)),
            ]
        );
        assert!(client.pending_submits.is_empty());
        let stats = client.stats.lock().await;
        assert_eq!(stats.shares_accepted, 2);
        assert_eq!(stats.shares_rejected, 0);
        assert_eq!(stats.rolling_acceptance_count, (2, 2));
    }

    #[tokio::test]
    async fn pool_target_provenance_preserves_raw_target_despite_hash_clamping() {
        use crate::work::{difficulty_to_target, WorkBuilder};
        let (job_tx, mut job_rx) = mpsc::channel(2);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(8);
        let mut config = test_config();
        config.honor_fractional_difficulty = false;
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        client.extranonce1 = vec![0xab; 4];
        client.extranonce2_size = 4;
        client.current_difficulty = 0.25;
        assert!(client
            .handle_notify(
                parse_pool_message(notify_line("fractional-credit", false).trim()).unwrap()
            )
            .await
            .unwrap());
        let job = job_rx.try_recv().unwrap();
        let work = WorkBuilder::new().next_work(&job).unwrap();
        assert_eq!(work.share_target, difficulty_to_target(1.0));
        assert_eq!(work.pool_target_difficulty, 0.25);
        let share = ValidShare {
            pool_target_difficulty: work.pool_target_difficulty,
            work_generation: work.work_generation,
            worker_name: "worker".into(),
            job_id: work.job_id,
            extranonce2: work.extranonce2,
            ntime: format!("{:08x}", work.ntime),
            nonce: "12345678".into(),
            version_bits: None,
            version: work.version,
            achieved_difficulty: Some(16.0),
        };
        client.pending_submits.push(PendingSubmitResponse::new(
            601,
            Instant::now(),
            share,
            "worker".into(),
            false,
        ));
        client.current_difficulty = 32.0;
        assert!(
            !client
                .handle_submit_response(601, Some(json!(true)), None)
                .await
        );
        let mut accepted = None;
        while let Ok(event) = status_rx.try_recv() {
            if let StratumStatus::ShareAccepted {
                pool_target_difficulty,
                achieved_difficulty,
                ..
            } = event
            {
                accepted = Some((pool_target_difficulty, achieved_difficulty));
            }
        }
        assert_eq!(accepted, Some((0.25, Some(16.0))));
    }

    #[tokio::test]
    async fn submit_response_accept_uses_correlated_share_metadata() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.current_difficulty = 8192.0;

        client.pending_submits.push(PendingSubmitResponse::new(
            41,
            Instant::now() - Duration::from_millis(12),
            test_share("job-a", "00000001", Some("00000000")),
            "user.worker".to_string(),
            false,
        ));
        client.pending_submits.push(PendingSubmitResponse::new(
            42,
            Instant::now() - Duration::from_millis(8),
            test_share("job-b", "00000002", Some("0000f000")),
            "donation.worker".to_string(),
            false,
        ));

        client
            .handle_submit_response(42, Some(Value::Bool(true)), None)
            .await;

        let latency = status_rx.recv().await.expect("latency status");
        assert!(matches!(latency, StratumStatus::Latency(ms) if ms > 0));

        let accepted = status_rx.recv().await.expect("accepted status");
        match accepted {
            StratumStatus::ShareAccepted {
                job_id,
                pool_target_difficulty,
                achieved_difficulty,
                meta,
            } => {
                assert_eq!(job_id, "job-b");
                assert_eq!(pool_target_difficulty, 8192.0);
                assert_eq!(achieved_difficulty, Some(65_536.0));
                let meta = meta.expect("correlated share meta");
                assert_eq!(meta.share.worker_name, "donation.worker");
                assert_eq!(meta.share.job_id, "job-b");
                assert_eq!(meta.share.nonce, "00000002");
                assert_eq!(meta.share.ntime, "66112233");
                assert_eq!(meta.share.extranonce2, "abcd1234");
                assert_eq!(meta.share.version_bits.as_deref(), Some("0000f000"));
            }
            other => panic!("unexpected status: {:?}", other),
        }

        assert_eq!(client.pending_submits.len(), 1);
        assert_eq!(client.pending_submits[0].request_id, 41);

        let stats = client.stats.lock().await.clone();
        assert_eq!(stats.shares_accepted, 1);
        assert_eq!(stats.shares_rejected, 0);
        assert!(stats.latency_ms > 0);
    }

    #[tokio::test]
    async fn submit_response_reject_uses_correlated_share_metadata() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);

        client.pending_submits.push(PendingSubmitResponse::new(
            51,
            Instant::now() - Duration::from_millis(10),
            test_share("job-c", "00000003", None),
            "user.worker".to_string(),
            false,
        ));
        client.pending_submits.push(PendingSubmitResponse::new(
            52,
            Instant::now() - Duration::from_millis(7),
            test_share("job-d", "00000004", Some("0000e000")),
            "user.worker".to_string(),
            false,
        ));

        client
            .handle_submit_response(51, None, Some(json!([22, "Duplicate", null])))
            .await;

        let latency = status_rx.recv().await.expect("latency status");
        assert!(matches!(latency, StratumStatus::Latency(ms) if ms > 0));

        let rejected = status_rx.recv().await.expect("rejected status");
        match rejected {
            StratumStatus::ShareRejected {
                job_id,
                error_code,
                error_msg,
                meta,
            } => {
                assert_eq!(job_id, "job-c");
                assert_eq!(error_code, 22);
                assert_eq!(error_msg, "Duplicate");
                let meta = meta.expect("correlated share meta");
                assert_eq!(meta.share.worker_name, "user.worker");
                assert_eq!(meta.share.job_id, "job-c");
                assert_eq!(meta.share.nonce, "00000003");
                assert_eq!(meta.share.version_bits, None);
            }
            other => panic!("unexpected status: {:?}", other),
        }

        assert_eq!(client.pending_submits.len(), 1);
        assert_eq!(client.pending_submits[0].request_id, 52);

        let stats = client.stats.lock().await.clone();
        assert_eq!(stats.shares_accepted, 0);
        assert_eq!(stats.shares_rejected, 1);
        assert!(stats.latency_ms > 0);
    }

    // -----------------------------------------------------------------------
    // LANE S — per-pool latency surfacing (already-measured RTT, no new probe).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn latency_sample_populates_option_and_per_pool_fields() {
        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        client.current_difficulty = 8192.0;

        // Before any submit response is correlated, the honest fields say
        // "never measured" — None — rather than a misleading 0 ms.
        {
            let stats = client.stats.lock().await;
            assert_eq!(stats.last_latency_ms, None);
            assert!(stats.per_pool_latency_ms.iter().all(Option::is_none));
        }

        client.pending_submits.push(PendingSubmitResponse::new(
            41,
            Instant::now() - Duration::from_millis(12),
            test_share("job-a", "00000001", Some("00000000")),
            "user.worker".to_string(),
            false,
        ));

        client
            .handle_submit_response(41, Some(Value::Bool(true)), None)
            .await;

        // Drain the Latency status so the assertions below read the stats the
        // same way the daemon does.
        let latency = status_rx.recv().await.expect("latency status");
        assert!(matches!(latency, StratumStatus::Latency(ms) if ms > 0));

        let stats = client.stats.lock().await.clone();
        // The new Option field is populated from the measured sample.
        let active_sample = stats.last_latency_ms.expect("last_latency_ms set");
        assert!(active_sample > 0);
        // It mirrors the legacy scalar (same underlying sample, just honest).
        assert_eq!(active_sample as u64, stats.latency_ms);
        // The active pool (index 0) now has a per-pool sample.
        assert_eq!(
            stats.per_pool_latency_ms.first().copied().flatten(),
            Some(active_sample)
        );
    }

    #[tokio::test]
    async fn per_pool_latency_is_independent_per_pool() {
        // Three configured pools — only the active one (index 1) should record
        // a latency sample; the primary and the third stay None.
        let mut config = test_config();
        config.pool2 = Some(PoolConfig {
            url: "stratum+tcp://backup1.example.com:3333".to_string(),
            worker: "user.worker".to_string(),
            password: "x".to_string(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        });
        config.pool3 = Some(PoolConfig {
            url: "stratum+tcp://backup2.example.com:3333".to_string(),
            worker: "user.worker".to_string(),
            password: "x".to_string(),
            sv2_url: None,
            protocol: None,
            sv2_mining_dialect: Default::default(),
            split_bps: None,
            quota: None,
        });

        let (job_tx, _job_rx) = mpsc::channel(1);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        client.current_difficulty = 8192.0;
        // Pretend we have failed over onto the first backup pool.
        client.current_pool_index = 1;

        client.pending_submits.push(PendingSubmitResponse::new(
            61,
            Instant::now() - Duration::from_millis(9),
            test_share("job-x", "00000005", None),
            "user.worker".to_string(),
            false,
        ));

        client
            .handle_submit_response(61, Some(Value::Bool(true)), None)
            .await;
        let _ = status_rx.recv().await.expect("latency status");

        let stats = client.stats.lock().await.clone();
        // The vector was grown to the configured pool count (3).
        assert_eq!(stats.per_pool_latency_ms.len(), 3);
        // Only the active backup (index 1) has a sample; the others are None.
        assert_eq!(stats.per_pool_latency_ms[0], None);
        assert!(stats.per_pool_latency_ms[1].expect("backup1 sample") > 0);
        assert_eq!(stats.per_pool_latency_ms[2], None);
    }

    // -----------------------------------------------------------------------
    // parse_32_bytes + parse_error pure-helper contracts.
    // -----------------------------------------------------------------------

    #[test]
    fn parse_32_bytes_round_trips_valid_64_char_hex() {
        // 64-char hex → exactly 32 bytes.
        let hex = "0000000000000000000000000000000000000000000000000000000000000042";
        let bytes = parse_32_bytes(hex).unwrap();
        assert_eq!(bytes[31], 0x42);
        assert_eq!(bytes[0..31], [0u8; 31]);
    }

    #[test]
    fn parse_32_bytes_handles_uppercase_hex() {
        // hex::decode is case-insensitive — pin so a refactor doesn't
        // accidentally introduce a case-sensitive parser.
        let hex = "DEADBEEF0000000000000000000000000000000000000000000000000000ABCD";
        let bytes = parse_32_bytes(hex).unwrap();
        assert_eq!(bytes[0], 0xDE);
        assert_eq!(bytes[31], 0xCD);
    }

    #[test]
    fn parse_32_bytes_rejects_odd_length_hex() {
        // 63 chars (odd) — must surface a parse error, NOT panic.
        let baseline =
            parse_32_bytes("0000000000000000000000000000000000000000000000000000000000000042");
        assert!(baseline.is_ok(), "64-char baseline must work");

        let too_odd =
            parse_32_bytes("000000000000000000000000000000000000000000000000000000000000004");
        assert!(matches!(too_odd, Err(SessionError::ParseError(_))));
    }

    #[test]
    fn parse_32_bytes_rejects_too_short_hex() {
        // 62 chars valid hex = 31 bytes. Length check must catch it.
        let too_short = "00000000000000000000000000000000000000000000000000000000000042";
        let result = parse_32_bytes(too_short);
        assert!(
            matches!(result, Err(SessionError::ParseError(msg)) if msg.contains("expected 32"))
        );
    }

    #[test]
    fn parse_32_bytes_rejects_too_long_hex() {
        // 66 chars valid hex = 33 bytes. Length check must catch it.
        let too_long = "0000000000000000000000000000000000000000000000000000000000004242aa";
        let result = parse_32_bytes(too_long);
        assert!(
            matches!(result, Err(SessionError::ParseError(msg)) if msg.contains("expected 32"))
        );
    }

    #[test]
    fn parse_32_bytes_rejects_non_hex_characters() {
        let bad = "ZZ00000000000000000000000000000000000000000000000000000000000042";
        let result = parse_32_bytes(bad);
        assert!(matches!(result, Err(SessionError::ParseError(_))));
    }

    #[test]
    fn parse_32_bytes_rejects_empty_string() {
        let result = parse_32_bytes("");
        assert!(matches!(result, Err(SessionError::ParseError(_))));
    }

    #[test]
    fn parse_error_extracts_code_and_message_from_array() {
        let err = json!([21, "Low difficulty share", null]);
        let (code, msg) = parse_error(&err);
        assert_eq!(code, 21);
        assert_eq!(msg, "Low difficulty share");
    }

    #[test]
    fn parse_error_handles_negative_code() {
        // Stratum errors commonly use negative codes.
        let err = json!([-1, "Invalid request"]);
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        assert_eq!(msg, "Invalid request");
    }

    #[test]
    fn parse_error_falls_back_to_unknown_for_empty_array() {
        let err = json!([]);
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        assert_eq!(msg, "Unknown error");
    }

    #[test]
    fn reject_code_advice_covers_canonical_table_f011() {
        // gap-swarm F-011: codes 26 (reserved) + 27 (invalid version mask) must no
        // longer fall to the generic arm, and 25 must name "not subscribed" (was a
        // wrong duplicate of 23's "low difficulty").
        assert!(reject_code_advice(21).contains("job not found"));
        assert!(reject_code_advice(22).contains("duplicate"));
        assert!(reject_code_advice(24).contains("unauthorized"));
        assert!(reject_code_advice(25).contains("not subscribed"));
        assert!(reject_code_advice(26).contains("reserved"));
        assert!(reject_code_advice(27).contains("version mask"));
        // unknown codes still get the generic fallback
        let generic = reject_code_advice(99);
        assert!(generic.contains("check pool documentation"));
        // every canonical code 20-27 has specific (non-generic) advice
        for c in [20i64, 21, 22, 23, 24, 25, 26, 27] {
            assert_ne!(
                reject_code_advice(c),
                generic,
                "reject code {} must have specific advice, not the generic fallback",
                c
            );
        }
    }

    #[test]
    fn parse_error_falls_back_to_unknown_for_missing_message() {
        // [code] with no second element — message defaults to "Unknown error".
        let err = json!([42]);
        let (code, msg) = parse_error(&err);
        assert_eq!(code, 42);
        assert_eq!(msg, "Unknown error");
    }

    #[test]
    fn parse_error_falls_back_to_unknown_for_non_string_message() {
        let err = json!([42, 999]); // numeric "message"
        let (code, msg) = parse_error(&err);
        assert_eq!(code, 42);
        assert_eq!(msg, "Unknown error");
    }

    #[test]
    fn parse_error_falls_back_to_neg1_code_for_non_numeric_code() {
        let err = json!(["not-a-code", "msg"]);
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        assert_eq!(msg, "msg");
    }

    #[test]
    fn parse_error_for_non_array_value_renders_raw_json() {
        // Non-array Stratum errors get rendered with their JSON form so
        // operators can see the raw bad payload.
        let err = json!({"weird": "object"});
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        assert!(msg.contains("weird"), "got: {msg}");
    }

    #[test]
    fn parse_error_handles_string_value() {
        let err = json!("plain string error");
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        assert!(msg.contains("plain string error"));
    }

    #[test]
    fn parse_error_handles_null_value() {
        let err = Value::Null;
        let (code, msg) = parse_error(&err);
        assert_eq!(code, -1);
        // Null renders as "null" in JSON form.
        assert_eq!(msg, "null");
    }

    // ============================================================
    // W11.13 — Bitmain Stratum V1 extensions (RE2 §16, MASTER_RE §14).
    //
    // Six tests pin the BIP310 version-rolling contract and the four
    // Bitmain-specific server-initiated extensions:
    //   * mining.configure carries version-rolling on subscribe
    //   * mining.configure fail-closed when pool stays silent on the mask
    //   * mining.extranonce.subscribe rotates extranonce1 without restart
    //   * client.get_version responds with the SwVersion string
    //   * client.reconnect triggers a TCP reconnect to pool-supplied target
    //   * client.show_message appends to the per-pool log
    //
    // Implementation notes:
    //   * All six tests reuse the existing MockPool infrastructure where
    //     practical; new spawn_* helpers are added only when an existing
    //     helper would obscure intent.
    //   * `run_client_for_mock_wave` returns `StratumV1Client` so we can
    //     read post-run state (`version_mask`, `extranonce1`, stats) from
    //     the same client that ran against the pool. Some tests run the
    //     client task in the background and abort once a request lands;
    //     in that case we read state through the `stats` Arc.
    //   * Wire format pins for the configure/extranonce.subscribe builders
    //     live in `messages::tests`; these tests pin runtime *behavior*.
    // ============================================================

    /// Mock pool that completes the standard handshake (with version-rolling
    /// mask 0x1fffe000) and then forwards every received line to the
    /// requests channel. Used by the configure/extranonce.subscribe/
    /// get_version/show_message/reconnect tests below.
    async fn spawn_handshake_then_drive(
        on_authorized: impl FnOnce(tokio::net::tcp::OwnedWriteHalf) -> tokio::task::JoinHandle<()>
            + Send
            + 'static,
    ) -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind handshake-driver mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(64);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    ID_CONFIGURE => {
                        let _ = writer
                            .write_all(
                                response_line(
                                    ID_CONFIGURE,
                                    serde_json::json!({
                                        "version-rolling": true,
                                        "version-rolling.mask": "1fffe000",
                                    }),
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        let _ = writer.flush().await;
                        // Hand off to the test-supplied driver so each
                        // test can push its specific server-initiated
                        // notification (set_extranonce, get_version,
                        // show_message, reconnect, ...).
                        let _ = on_authorized(writer);
                        // After handoff, keep draining inbound lines so
                        // mining.extranonce.subscribe etc. are forwarded.
                        while let Ok(Some(line)) = lines.next_line().await {
                            let _ = requests_tx.send(line).await;
                        }
                        return;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// Pool that replies to mining.configure WITHOUT a version-rolling.mask
    /// field — used for the fail-closed test. We acknowledge the request
    /// but omit the mask; per BIP310 the miner must NOT roll any bits in
    /// this case (silent pool implies unsupported).
    async fn spawn_silent_version_rolling_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind silent-version-rolling mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(64);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    ID_CONFIGURE => {
                        // Acknowledge the configure but DO NOT include a
                        // `version-rolling.mask` key. BIP310: miner MUST
                        // NOT roll any version bits in this case.
                        let _ = writer
                            .write_all(
                                response_line(
                                    ID_CONFIGURE,
                                    serde_json::json!({
                                        "version-rolling": false,
                                    }),
                                )
                                .as_bytes(),
                            )
                            .await;
                    }
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        let _ = writer
                            .write_all(notify_line("silent-mask-job", true).as_bytes())
                            .await;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// G28 / F-002 mock: answers subscribe + authorize but SILENTLY DROPS
    /// `mining.configure` (legacy AntPool :3333 behavior). The handshake must
    /// still complete (the loop exits on subscribed && authorized) and mining
    /// must proceed with `version_mask == 0` (no ASICBoost) — never hang/retry.
    async fn spawn_configure_dropped_pool() -> MockPool {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind configure-dropped mock pool");
        let port = listener.local_addr().expect("mock local addr").port();
        let (requests_tx, requests_rx) = mpsc::channel(64);

        let task = tokio::spawn(async move {
            let Ok((stream, _addr)) = listener.accept().await else {
                return;
            };
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();

            while let Ok(Some(line)) = lines.next_line().await {
                let _ = requests_tx.send(line.clone()).await;
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let id = value.get("id").and_then(|id| id.as_u64()).unwrap_or(0);
                match id {
                    // ID_CONFIGURE: intentionally NO response (legacy-pool drop).
                    ID_SUBSCRIBE => {
                        let _ = writer
                            .write_all(
                                response_line(ID_SUBSCRIBE, json!([[], "deadbeef", 4])).as_bytes(),
                            )
                            .await;
                    }
                    ID_AUTHORIZE => {
                        let _ = writer
                            .write_all(response_line(ID_AUTHORIZE, Value::Bool(true)).as_bytes())
                            .await;
                        let _ = writer
                            .write_all(notify_line("configure-dropped-job", true).as_bytes())
                            .await;
                    }
                    _ => {}
                }
                let _ = writer.flush().await;
            }
        });

        MockPool {
            url: format!("stratum+tcp://127.0.0.1:{}", port),
            requests_rx,
            task,
        }
    }

    /// G28 / F-002 — a pool that silently drops `mining.configure` must NOT hang
    /// the handshake: the loop completes on subscribe + authorize and mining
    /// proceeds with `version_mask == 0` (no ASICBoost). Pins the
    /// no-regression-by-construction property verified in
    /// .
    #[tokio::test]
    async fn mining_configure_dropped_proceeds_without_version_rolling() {
        let pool = spawn_configure_dropped_pool().await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        config.version_rolling = true;
        config.version_rolling_mask = 0x1fff_e000;

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(200)).await;
        // Configure was never answered → no ASICBoost, but the handshake still
        // completed (we reached the mining wave and returned cleanly, not a hang).
        assert_eq!(
            returned.version_mask, 0,
            "dropped mining.configure must leave version_mask=0 (no ASICBoost), not hang the handshake"
        );
        drop(returned);

        let requests = finish_mock_pool(pool).await;
        // We DID send configure (the pool just didn't answer) and DID complete
        // subscribe + authorize.
        assert!(
            requests
                .iter()
                .any(|r| r.contains("\"method\":\"mining.configure\"")),
            "client must still send mining.configure"
        );
        assert!(
            requests
                .iter()
                .any(|r| r.contains("\"method\":\"mining.subscribe\"")),
            "subscribe must complete"
        );
        assert!(
            requests
                .iter()
                .any(|r| r.contains("\"method\":\"mining.authorize\"")),
            "authorize must complete"
        );
    }

    /// W11.13 test 1 — `mining.configure` carries the BIP310 `version-rolling`
    /// extension on subscribe. Pins both the method name AND the request
    /// order (configure must precede subscribe + authorize on the wire).
    #[tokio::test]
    async fn mining_configure_sends_version_rolling_in_subscribe() {
        let pool = spawn_mock_pool("vr-job").await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        // Use a non-default mask so the test catches a future regression
        // that hardcodes 0x1fffe000 instead of plumbing config through.
        config.version_rolling_mask = 0x1ffe_0000;

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(200)).await;
        // The pool's response carries 0x1fffe000; our requested mask is
        // 0x1ffe0000. The clamp keeps only the bits common to both, which
        // is exactly 0x1ffe0000.
        assert_eq!(
            returned.version_mask, 0x1ffe_0000,
            "configured mask must clamp pool-advertised bits, not be overwritten"
        );
        drop(returned);

        let requests = finish_mock_pool(pool).await;

        // Configure must come BEFORE subscribe + authorize on the wire.
        let configure_pos = requests
            .iter()
            .position(|r| r.contains("\"method\":\"mining.configure\""))
            .expect("configure was sent");
        let subscribe_pos = requests
            .iter()
            .position(|r| r.contains("\"method\":\"mining.subscribe\""))
            .expect("subscribe was sent");
        let authorize_pos = requests
            .iter()
            .position(|r| r.contains("\"method\":\"mining.authorize\""))
            .expect("authorize was sent");
        assert!(
            configure_pos < subscribe_pos,
            "mining.configure must precede mining.subscribe (got {} >= {})",
            configure_pos,
            subscribe_pos
        );
        assert!(
            subscribe_pos < authorize_pos,
            "mining.subscribe must precede mining.authorize"
        );

        let configure: Value =
            serde_json::from_str(&requests[configure_pos]).expect("configure JSON");
        // Extension array must include "version-rolling" first so legacy
        // BIP310-only pools see it before the optional extras.
        assert_eq!(
            configure["params"][0][0], "version-rolling",
            "first extension in mining.configure must be version-rolling"
        );
        // Mask is the operator-configured value, not the pool's preferred
        // mask. The pool clamps; we propose.
        assert_eq!(
            configure["params"][1]["version-rolling.mask"], "1ffe0000",
            "mining.configure must carry the operator-configured mask"
        );
    }

    /// W11.13 test 2 — `mining.configure` fail-closed when the pool
    /// acknowledges the request but does NOT include
    /// `version-rolling.mask`. Per BIP310, the miner MUST NOT roll any
    /// version bits in this case. Crucial — silently allowing unrolled
    /// version submission while the miner thinks it's rolling produces
    /// hardware-error shares the pool will reject.
    #[tokio::test]
    async fn mining_configure_fail_closed_when_pool_silent() {
        let pool = spawn_silent_version_rolling_pool().await;
        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();
        // Operator wants ASICBoost...
        config.version_rolling_mask = 0x1fff_e000;
        config.version_rolling = true;

        let (job_tx, mut job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(200)).await;
        // CRITICAL: version_mask MUST stay 0 when the pool is silent on
        // the mask key. The previous implementation defaulted to the
        // operator's requested mask if the pool didn't clamp — that is
        // unsafe; pools that don't honor BIP310 will reject all rolled
        // shares as `unknown-work` or `bad-version`.
        assert_eq!(
            returned.version_mask, 0,
            "fail-closed: pool silent on version-rolling.mask MUST yield mask=0 (no rolling)"
        );

        // Job templates dispatched to the pipeline must also carry mask=0
        // so the work builder generates straight (un-rolled) midstates.
        let job = job_rx
            .try_recv()
            .expect("at least one job from silent pool");
        assert_eq!(
            job.version_mask, 0,
            "JobTemplate.version_mask must mirror the negotiated (zero) mask, not the operator request"
        );
        drop(returned);

        let _ = finish_mock_pool(pool).await;
    }

    /// W11.13 test 3 — `mining.set_extranonce` rotates extranonce1
    /// without restarting work. Pool sends a mid-session set_extranonce
    /// notification; the V1 client must update extranonce1 +
    /// extranonce2_size in place and refresh the current job rather
    /// than tearing down the connection.
    ///
    /// Also covers the explicit `mining.extranonce.subscribe` extension:
    /// the request is sent after handshake completes so Bitmain-flavored
    /// pools that key off the explicit method send set_extranonce updates.
    #[tokio::test]
    async fn extranonce_subscribe_updates_extranonce1_without_restarting_work() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                // Send first job to put the client into the mining loop.
                let _ = writer
                    .write_all(notify_line("preroll-job", true).as_bytes())
                    .await;
                let _ = writer.flush().await;
                // Give the client a beat to enter the mining-loop select!
                // and process the explicit mining.extranonce.subscribe.
                tokio::time::sleep(Duration::from_millis(50)).await;
                // Push a server-initiated mining.set_extranonce.
                // Format per Bitmain pools: ["new_extranonce1", new_size]
                let set_extranonce = serde_json::json!({
                    "id": null,
                    "method": "mining.set_extranonce",
                    "params": ["cafef00d", 6],
                })
                .to_string()
                    + "\n";
                let _ = writer.write_all(set_extranonce.as_bytes()).await;
                let _ = writer.flush().await;
                // Hold the connection open long enough for the client to
                // consume the rotation and refresh its job.
                tokio::time::sleep(Duration::from_millis(200)).await;
            })
        })
        .await;

        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, _status_rx) = mpsc::channel(16);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;

        // Extranonce1 must reflect the rotation, not the original
        // subscribe value. extranonce2_size must follow.
        assert_eq!(
            hex::encode(&returned.extranonce1),
            "cafef00d",
            "mid-session extranonce1 rotation must take effect"
        );
        assert_eq!(
            returned.extranonce2_size, 6,
            "mid-session extranonce2_size rotation must take effect"
        );
        drop(returned);

        let requests = finish_mock_pool(pool).await;
        // The explicit Bitmain extension request must also have been sent
        // post-handshake. Pools that don't honor it ignore the request;
        // pools that do honor it use it as the trigger for set_extranonce
        // rotation.
        assert!(
            requests
                .iter()
                .any(|r| r.contains("\"method\":\"mining.extranonce.subscribe\"")),
            "client must send Bitmain mining.extranonce.subscribe after handshake (Bitmain extension parallel path to BIP310 subscribe-extranonce capability)"
        );
    }

    /// Pure coverage for the `client.get_version` reply,
    /// replacing the runtime-fragile integration test below (which hangs under
    /// full-suite concurrency). The client answers `client.get_version` with
    /// `version_response(id, USER_AGENT)` (see the PoolMessage::GetVersion arm),
    /// and USER_AGENT is `dcentrald/<version>`.
    #[test]
    fn get_version_response_uses_dcentrald_user_agent() {
        assert!(
            USER_AGENT.starts_with("dcentrald/"),
            "USER_AGENT must start with `dcentrald/` (got {USER_AGENT:?})"
        );
        assert!(
            USER_AGENT.len() > "dcentrald/".len(),
            "USER_AGENT must include the package version after the slash"
        );
        let line = crate::v1::messages::version_response(7777, USER_AGENT);
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["id"].as_u64(), Some(7777));
        assert_eq!(v["result"].as_str(), Some(USER_AGENT));
        assert!(
            v["error"].is_null(),
            "get_version reply must have null error"
        );
        assert!(
            line.ends_with('\n'),
            "stratum line must be newline-terminated"
        );
    }

    /// W11.13 test 5 — `client.reconnect` triggers a TCP reconnect to the
    /// pool-supplied target. The session ends with `Reconnect{host,port,wait_seconds}`
    /// and the outer loop honors the new endpoint via `pending_reconnect`.
    /// We assert behavior by observing that after `client.reconnect` is
    /// pushed, the client tears down the current TCP socket (so the
    /// mock pool's read loop terminates) and the pending_reconnect target
    /// is queued for the next iteration.
    #[tokio::test]
    async fn client_reconnect_triggers_tcp_reconnect() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                let _ = writer
                    .write_all(notify_line("reconnect-job", true).as_bytes())
                    .await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                // Pool requests reconnect to alt.pool.example.com:9999
                // with wait_seconds=0 (no delay).
                let req = serde_json::json!({
                    "id": null,
                    "method": "client.reconnect",
                    "params": ["alt.pool.example.com", 9999, 0],
                })
                .to_string()
                    + "\n";
                let _ = writer.write_all(req.as_bytes()).await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(150)).await;
            })
        })
        .await;

        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;
        drop(returned);

        // The daemon-facing status stream must carry a ReconnectRequested
        // event with the pool-supplied endpoint so the dashboard can
        // surface "pool requested move to alt.pool.example.com:9999".
        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        let reconnect_evt = statuses
            .iter()
            .find_map(|s| match s {
                StratumStatus::ReconnectRequested {
                    host,
                    port,
                    wait_seconds,
                } => Some((host.clone(), *port, *wait_seconds)),
                _ => None,
            })
            .expect("client.reconnect must emit StratumStatus::ReconnectRequested");
        assert_eq!(reconnect_evt.0, "alt.pool.example.com");
        assert_eq!(reconnect_evt.1, 9999);
        assert_eq!(reconnect_evt.2, 0);

        let _ = finish_mock_pool(pool).await;
    }

    /// W11.13 test 6 — `client.show_message` appends to the bounded
    /// per-pool message ring buffer surfaced via StratumStats. Pool sends
    /// a maintenance-window notice; the V1 client appends an entry and
    /// also dispatches StratumStatus::PoolMessage for legacy logging.
    #[tokio::test]
    async fn client_show_message_appends_to_pool_message_log() {
        let pool = spawn_handshake_then_drive(|mut writer| {
            tokio::spawn(async move {
                let _ = writer
                    .write_all(notify_line("showmsg-job", true).as_bytes())
                    .await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
                let req = serde_json::json!({
                    "id": null,
                    "method": "client.show_message",
                    "params": ["Pool maintenance at 02:00 UTC — expect 5 min downtime"],
                })
                .to_string()
                    + "\n";
                let _ = writer.write_all(req.as_bytes()).await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(150)).await;
            })
        })
        .await;

        let mut config = test_config();
        config.donation.enabled = false;
        config.pool1.url = pool.url.clone();

        let (job_tx, _job_rx) = mpsc::channel(16);
        let (_share_tx, share_rx) = mpsc::channel(1);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);

        let returned = run_client_for_mock_wave(client, Duration::from_millis(400)).await;

        // The bounded ring buffer (cap 16) must contain the message,
        // tagged with the active pool URL. Timestamps come from
        // SystemTime::now() so we just assert non-zero.
        let stats = returned.stats.lock().await.clone();
        assert!(
            !stats.pool_message_log.is_empty(),
            "client.show_message must append to stats.pool_message_log"
        );
        let entry = stats
            .pool_message_log
            .iter()
            .find(|e| e.message.contains("Pool maintenance at 02:00 UTC"))
            .expect("ring buffer must contain the maintenance notice");
        assert_eq!(
            entry.pool_url, pool.url,
            "log entry must be tagged with the active pool URL"
        );
        assert!(
            entry.timestamp_ms > 0,
            "log entry must carry a wall-clock timestamp"
        );
        assert!(
            entry.message.len() <= POOL_MESSAGE_MAX_LEN,
            "log entry must respect POOL_MESSAGE_MAX_LEN={POOL_MESSAGE_MAX_LEN}"
        );
        drop(returned);

        // Also pin the legacy daemon-facing PoolMessage status so removing
        // it would surface here, not just in the daemon integration test.
        let mut statuses = Vec::new();
        while let Ok(status) = status_rx.try_recv() {
            statuses.push(status);
        }
        assert!(
            statuses.iter().any(|s| matches!(
                s,
                StratumStatus::PoolMessage(m) if m.contains("Pool maintenance at 02:00 UTC")
            )),
            "client.show_message must continue dispatching StratumStatus::PoolMessage for legacy daemon log"
        );

        let _ = finish_mock_pool(pool).await;
    }

    // ------------------------------------------------------------------
    // H-04 quota pool group: client-level construction + degeneracy pins.
    // The scheduler law itself is unit-tested in `quota_scheduler.rs`;
    // these pin the CLIENT's decision to construct (or not construct) the
    // scheduler and the N=1 / non-quota degenerate cases that keep every
    // other config byte-identical to the pre-H-04 daemon.
    // ------------------------------------------------------------------

    fn quota_config() -> StratumConfig {
        let mut config = failover_config();
        config.routing_mode = "quota".to_string();
        config
    }

    #[test]
    fn quota_mode_multi_pool_builds_scheduler_with_configured_weights() {
        let mut config = quota_config();
        config.pool1.quota = Some(3);
        config.pool2.as_mut().unwrap().quota = Some(1);
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let scheduler = client
            .quota_scheduler
            .as_ref()
            .expect("quota mode with 3 pools must build the scheduler");
        assert_eq!(scheduler.pool_count(), 3);
        let snapshot = scheduler.snapshot();
        assert_eq!(snapshot.weights, vec![3, 1, 1], "unset quota -> 1");
    }

    #[test]
    fn quota_accounting_mode_selects_scheduler_construction() {
        // QUOTA-LIVENESS (round-4): the knob is a construction input — no
        // hot-switch. Default and explicit "accepted" build the accepted
        // law; "submitted_work" builds the work law (case-insensitive,
        // trimmed); anything else refuses quota routing entirely (failover
        // fallback with an error log) rather than silently mining under a
        // law the operator did not choose.
        for (value, expected) in [
            ("accepted", QuotaAccounting::Accepted),
            ("ACCEPTED", QuotaAccounting::Accepted),
            (" submitted_work ", QuotaAccounting::SubmittedWork),
            ("SUBMITTED_WORK", QuotaAccounting::SubmittedWork),
        ] {
            let mut config = quota_config();
            config.quota_accounting = value.to_string();
            let (job_tx, _job_rx) = mpsc::channel(4);
            let (_share_tx, share_rx) = mpsc::channel(4);
            let (status_tx, _status_rx) = mpsc::channel(4);
            let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            let scheduler = client
                .quota_scheduler
                .as_ref()
                .unwrap_or_else(|| panic!("quota_accounting={value:?} must build a scheduler"));
            assert_eq!(scheduler.accounting(), expected, "value={value:?}");
            assert_eq!(
                client.quota_telemetry_from_scheduler().unwrap().accounting,
                expected.as_str(),
                "telemetry must carry the mode"
            );
        }
        // Default (unset) = accepted.
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let client = StratumV1Client::new(quota_config(), job_tx, share_rx, status_tx);
        assert_eq!(
            client.quota_scheduler.as_ref().unwrap().accounting(),
            QuotaAccounting::Accepted
        );
        // Invalid values refuse quota routing.
        for invalid in ["work", "submitted", "accepted_shares", ""] {
            let mut config = quota_config();
            config.quota_accounting = invalid.to_string();
            let (job_tx, _job_rx) = mpsc::channel(4);
            let (_share_tx, share_rx) = mpsc::channel(4);
            let (status_tx, _status_rx) = mpsc::channel(4);
            let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            assert!(
                client.quota_scheduler.is_none(),
                "quota_accounting={invalid:?} must refuse the scheduler"
            );
        }
    }

    #[test]
    fn quota_telemetry_pairs_accounting_columns_side_by_side() {
        // The mandatory paired surface: a rejecting-but-writing pool under
        // submitted_work mode must show accepted=0, rejected=N, work>0 in
        // ONE snapshot read — the 0%-conversion pool stays visible.
        let mut config = quota_config();
        config.quota_accounting = "submitted_work".to_string();
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        let scheduler = client.quota_scheduler.as_mut().expect("scheduler");
        scheduler.record_submitted_work(0, 1.0);
        scheduler.record_submitted_work(0, 1.0);
        scheduler.record_rejected(0);
        scheduler.record_rejected(0);
        scheduler.record_accepted(1);
        scheduler.record_submitted_work(1, 4.0);
        let status = client.quota_telemetry_from_scheduler().expect("telemetry");
        assert_eq!(status.accounting, "submitted_work");
        assert_eq!(status.pools.len(), 3);
        let rejecting = &status.pools[0];
        assert_eq!(rejecting.weight, 1);
        assert_eq!(rejecting.accepted_shares, 0);
        assert_eq!(rejecting.rejected_shares, 2);
        assert_eq!(rejecting.submitted_target_work_nanounits, 2_000_000_000);
        assert!(rejecting.live);
        assert_eq!(status.pools[1].accepted_shares, 1);
        assert_eq!(
            status.pools[1].submitted_target_work_nanounits,
            4_000_000_000
        );
        // No scheduler -> no quota telemetry (failover/weighted_split).
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let plain = StratumV1Client::new(failover_config(), job_tx, share_rx, status_tx);
        assert_eq!(plain.quota_telemetry_from_scheduler(), None);
        assert_eq!(
            plain.stats.blocking_lock().quota,
            crate::types::QuotaGroupStatus::default()
        );
    }

    #[test]
    fn quota_mode_single_pool_builds_no_scheduler() {
        // N=1 degeneracy: `routing_mode = "quota"` with one pool must not
        // construct a scheduler — pool selection stays on the untouched
        // legacy path (byte-identical to routing_mode="failover").
        let mut config = test_config();
        config.routing_mode = "quota".to_string();
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        assert!(
            client.quota_scheduler.is_none(),
            "single-pool quota config must not build a scheduler"
        );
    }

    #[test]
    fn qr03_quota_group_with_pool3_but_no_pool2_builds_no_scheduler() {
        // QR-03 (round-4 red team): pool2=None + pool3=Some would build a
        // two-weight scheduler whose index 1 carries pool3's quota while
        // get_pool_config(1) falls back to pool1 — mining pool1 under
        // pool3's quota with fictional telemetry. The library refuses the
        // shape (the daemon refuses it at config validation too).
        let mut config = quota_config(); // pool1 + pool2 (failover1)
        config.pool2 = None;
        config.pool3 = Some(config.pool3.clone().unwrap_or_else(|| {
            let mut entry = config.pool1.clone();
            entry.url = "stratum+tcp://qr3.example.invalid:3333".to_string();
            entry
        }));
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        assert!(
            client.quota_scheduler.is_none(),
            "pool3 without pool2 must not build a quota scheduler"
        );
    }

    #[test]
    fn non_quota_routing_modes_build_no_scheduler() {
        for mode in ["failover", "weighted_split"] {
            let mut config = failover_config();
            config.routing_mode = mode.to_string();
            if mode == "weighted_split" {
                // weighted_split needs valid bps weights to arm its own
                // routing; irrelevant here — the scheduler must stay None
                // either way.
                config.pool1.split_bps = Some(8000);
                config.pool2.as_mut().unwrap().split_bps = Some(2000);
            }
            let (job_tx, _job_rx) = mpsc::channel(4);
            let (_share_tx, share_rx) = mpsc::channel(4);
            let (status_tx, _status_rx) = mpsc::channel(4);
            let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
            assert!(
                client.quota_scheduler.is_none(),
                "routing_mode={mode} must not build a quota scheduler"
            );
        }
    }

    #[test]
    fn zero_quota_weight_falls_back_to_failover_selection() {
        // Defense in depth: a zero quota cannot pass daemon validation, but
        // a hand-built StratumConfig must refuse quota routing rather than
        // mine with a broken group (the constructor error arm).
        let mut config = quota_config();
        config.pool2.as_mut().unwrap().quota = Some(0);
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        assert!(
            client.quota_scheduler.is_none(),
            "invalid quota weights must refuse the scheduler (legacy selection retained)"
        );
    }

    #[test]
    fn quota_rotation_decision_requires_user_route_and_starts_drain_with_pending_submits() {
        // The in-session rotation gate: no decision during donation route
        // while pending verdicts start an explicit bounded drain instead of
        // waiting indefinitely for a naturally empty ledger.
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(quota_config(), job_tx, share_rx, status_tx);
        let scheduler = client.quota_scheduler.as_mut().expect("scheduler");
        // Pool 1 owed a full quantum vs pool 0.
        scheduler.record_accepted(0);
        let decision = client
            .quota_rotation_decision_now(false)
            .expect("user route + quantum + no in-flight submits -> rotation");
        assert_eq!(decision.pool_index, 1);
        assert_eq!(
            decision.kind,
            crate::quota_scheduler::QuotaDecisionKind::Rotation
        );

        // Donation route suppresses it entirely.
        assert!(client.quota_rotation_decision_now(true).is_none());

        // An in-flight verdict must not suppress the decision: the real
        // session enters drain while keeping this metadata on the old route.
        client.pending_submits.push(PendingSubmitResponse {
            request_id: 999,
            submitted_at: Instant::now(),
            donation_route: false,
            share: test_share("job", "00000001", None),
        });
        assert!(
            client.quota_rotation_decision_now(false).is_some(),
            "pending submit verdicts must start an explicit drain"
        );
    }

    #[test]
    fn quota_share_accounting_records_accepted_user_route_shares() {
        // handle_submit_response's accept branch feeds the scheduler
        // (pool attribution = current_pool_index, donation excluded).
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, mut status_rx) = mpsc::channel(64);
        let mut client = StratumV1Client::new(quota_config(), job_tx, share_rx, status_tx);
        client.current_pool_index = 1;
        client.pending_submits.push(PendingSubmitResponse {
            request_id: 7,
            submitted_at: Instant::now(),
            donation_route: false,
            share: test_share("jobq", "00000001", None),
        });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let _ = client
                .handle_submit_response(7, Some(json!(true)), None)
                .await;
        });
        assert_eq!(
            client
                .quota_scheduler
                .as_ref()
                .expect("scheduler")
                .accepted(1),
            1,
            "accepted user-route share must land on the session pool's counter"
        );
        // Drain the status events the helper emitted so the channel does
        // not affect anything else (nothing else asserts on it).
        while let Ok(_status) = status_rx.try_recv() {}
    }

    #[test]
    fn quota_observed_failure_episode_starts_cooldown_without_mark_dead_starvation() {
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut client = StratumV1Client::new(quota_config(), job_tx, share_rx, status_tx);
        let t0 = Instant::now();
        client
            .quota_scheduler
            .as_mut()
            .unwrap()
            .note_session_failure(0, true);
        client.note_quota_failure_episode_closed(t0, false);
        // A donation endpoint's clean session end can reach the shared outer
        // failure path, but must not postpone discovery of this user pool.
        client.note_quota_failure_episode_closed(t0 + Duration::from_secs(119), true);
        let scheduler = client.quota_scheduler.as_mut().unwrap();
        assert!(scheduler
            .rotation_due(1, t0 + Duration::from_secs(119))
            .is_none());
        // Repeated dead-state observations alone cannot restart the timer.
        scheduler.note_session_failure(0, true);
        // QR-01: the closed failure episode advanced pool 0's probe backoff
        // (one recorded failure), so the teardown probe waits the doubled
        // 240 s cadence — not the base 120 s — before ending the healthy
        // session to try pool 0.
        assert!(scheduler
            .rotation_due(1, t0 + Duration::from_secs(239))
            .is_none());
        assert_eq!(
            scheduler
                .rotation_due(1, t0 + Duration::from_secs(240))
                .unwrap()
                .pool_index,
            0
        );
        scheduler.note_session_failure(2, true);
        scheduler.note_dead_probe(0, t0 + Duration::from_secs(240));
        // Pool 2 was never probed: still at the base cadence, so it is
        // eligible as soon as the global spacing gate reopens.
        assert_eq!(
            scheduler
                .rotation_due(1, t0 + Duration::from_secs(360))
                .unwrap()
                .pool_index,
            2
        );
    }

    #[test]
    fn quota_poll_cadence_tracks_retry_knobs_without_changing_default_or_donation() {
        let base = Duration::from_secs(15);
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let mut config = quota_config();
        config.quota_dead_retry_secs = 1;
        config.quota_rotation_min_interval_secs = 0;
        let client = StratumV1Client::new(config, job_tx, share_rx, status_tx);
        assert_eq!(
            client.quota_watchdog_poll_interval(base, false),
            Duration::from_millis(250)
        );
        assert_eq!(client.quota_watchdog_poll_interval(base, true), base);
        assert_eq!(
            client.quota_watchdog_poll_interval(Duration::from_millis(200), false),
            Duration::from_millis(200)
        );
        let (job_tx, _job_rx) = mpsc::channel(4);
        let (_share_tx, share_rx) = mpsc::channel(4);
        let (status_tx, _status_rx) = mpsc::channel(4);
        let default = StratumV1Client::new(test_config(), job_tx, share_rx, status_tx);
        assert_eq!(default.quota_watchdog_poll_interval(base, false), base);
    }

    // Test-only transport fault coverage; production cfg omits this module.
    include!("../../tests/support/v1_partial_write.rs");
    include!("../../tests/support/v1_bip310_session_negotiation.rs");
    include!("../../tests/support/v1_quota_drain.rs");
}
