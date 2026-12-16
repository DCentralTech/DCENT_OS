//! Extended API Diagnostics & Live Control Surfaces.
//!
//! Houses process-scoped, lock-safe runtime stores and pure helpers so
//! `dcentrald-api` can expose:
//! - Typed [`PsuStats`] telemetry + honest `dcentrald_psu_temp_c` Prometheus
//!   projection (omitted whenever no genuine PSU temperature sensor is published).
//! - Structured `active_errors[]` + bounded 10-entry `recent_errors[]` ring for
//!   `/api/status` and `GET /api/diagnostics/errors`.
//! - Live multi-pool diff reload (`Keep` / `Stop` / `Start` keyed by
//!   `(url, worker, password)`) broadcast from `PUT`/`POST /api/pools` without
//!   dropping unchanged Stratum sessions or restarting `dcentrald`.
//! - Bounded wallet-masked log stream ring backing SSE `GET /api/logs/stream`.

use std::collections::VecDeque;
use std::sync::{OnceLock, RwLock};
use std::sync::atomic::{AtomicU64, Ordering};

use dcentrald_api_types::prometheus_metrics::PsuTempMetric;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// Bounded capacity for the persistent `recent_errors[]` ring (ePIC v1.28.4 parity).
pub const RECENT_ERROR_RING_CAPACITY: usize = 10;

/// Bounded capacity for the in-memory SSE log ring.
pub const LOG_STREAM_RING_CAPACITY: usize = 128;

// ---------------------------------------------------------------------------
// 1. Typed PSU Stats & Prometheus `dcentrald_psu_temp_c` projection
// ---------------------------------------------------------------------------

/// Typed PSU telemetry snapshot for `/api/status` (`psu_stats`) and Prometheus.
///
/// Honesty contract: every sensor field is `Option<f32>` so platforms without
/// a given ADC or temperature register emit `null` (and omit
/// `dcentrald_psu_temp_c`) rather than fabricating zeros.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PsuStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vin_v: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vout_v: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iin_a: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iout_a: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_v: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temp_c: Option<f32>,
    #[serde(default)]
    pub fault_flags: u32,
    #[serde(default)]
    pub source: String,
}

static PSU_STATS_STORE: OnceLock<RwLock<Option<PsuStats>>> = OnceLock::new();

fn psu_stats_store() -> &'static RwLock<Option<PsuStats>> {
    PSU_STATS_STORE.get_or_init(|| RwLock::new(None))
}

/// Publish the latest runtime PSU telemetry snapshot (`None` clears it).
pub fn publish_psu_stats(stats: Option<PsuStats>) {
    if let Ok(mut guard) = psu_stats_store().write() {
        *guard = stats;
    }
}

/// Read the latest published PSU telemetry snapshot.
pub fn current_psu_stats() -> Option<PsuStats> {
    psu_stats_store()
        .read()
        .ok()
        .and_then(|guard| guard.clone())
}

/// Convert any finite, plausible published PSU temperature into Prometheus
/// `dcentrald_psu_temp_c` samples. Returns an empty `Vec` when absent so the
/// Prometheus encoder omits the family completely (never a fabricated 0 °C).
pub fn current_psu_temp_metrics() -> Vec<PsuTempMetric> {
    let Some(stats) = current_psu_stats() else {
        return Vec::new();
    };
    let Some(temp_c) = stats.temp_c else {
        return Vec::new();
    };
    if !temp_c.is_finite() || temp_c <= -40.0 || temp_c >= 200.0 {
        return Vec::new();
    }
    let source = if stats.source.trim().is_empty() {
        "psu_telemetry".to_string()
    } else {
        stats.source
    };
    vec![PsuTempMetric {
        sensor: "1".to_string(),
        temp_c: f64::from(temp_c),
        source,
    }]
}

// ---------------------------------------------------------------------------
// 2. Structured Active Errors & 10-Entry Recent Error Ring
// ---------------------------------------------------------------------------

/// Machine-readable miner fault taxonomy (ePIC v1.28.4 parity-plus).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MinerErrorCode {
    PsuOutputVoltageFault,
    LikelyPsuThermalTrip,
    ChipTempTelemetryLoss,
    BoardThermalImbalanceShutdown,
    VoltageDomainSag,
    PicHeartbeatLost,
    EepromCrcMismatch,
    WaterFlowReversed,
    Custom(String),
}

impl MinerErrorCode {
    pub fn as_code_str(&self) -> &str {
        match self {
            Self::PsuOutputVoltageFault => "PsuOutputVoltageFault",
            Self::LikelyPsuThermalTrip => "LikelyPsuThermalTrip",
            Self::ChipTempTelemetryLoss => "ChipTempTelemetryLoss",
            Self::BoardThermalImbalanceShutdown => "BoardThermalImbalanceShutdown",
            Self::VoltageDomainSag => "VoltageDomainSag",
            Self::PicHeartbeatLost => "PicHeartbeatLost",
            Self::EepromCrcMismatch => "EepromCrcMismatch",
            Self::WaterFlowReversed => "WaterFlowReversed",
            Self::Custom(other) => other.as_str(),
        }
    }
}

/// One structured fault record in `active_errors[]` or `recent_errors[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinerErrorEntry {
    pub code: MinerErrorCode,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u8>,
    pub observed_at_s: u64,
    pub active: bool,
}

/// Snapshot returned on `/api/status` and `GET /api/diagnostics/errors`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRingSnapshot {
    pub active_errors: Vec<MinerErrorEntry>,
    pub recent_errors: Vec<MinerErrorEntry>,
    pub capacity: usize,
}

#[derive(Default)]
struct MinerErrorStore {
    active: Vec<MinerErrorEntry>,
    recent: VecDeque<MinerErrorEntry>,
}

static MINER_ERROR_STORE: OnceLock<RwLock<MinerErrorStore>> = OnceLock::new();

fn miner_error_store() -> &'static RwLock<MinerErrorStore> {
    MINER_ERROR_STORE.get_or_init(|| RwLock::new(MinerErrorStore::default()))
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Record a fault into both `active_errors[]` (deduplicated by `(code, chain_id)`)
/// and the bounded 10-entry `recent_errors[]` ring (newest first).
pub fn record_miner_error(
    code: MinerErrorCode,
    severity: impl Into<String>,
    message: impl Into<String>,
    chain_id: Option<u8>,
) {
    let entry = MinerErrorEntry {
        code: code.clone(),
        severity: severity.into(),
        message: message.into(),
        chain_id,
        observed_at_s: unix_now_secs(),
        active: true,
    };
    if let Ok(mut store) = miner_error_store().write() {
        store
            .active
            .retain(|existing| !(existing.code == code && existing.chain_id == chain_id));
        store.active.push(entry.clone());
        store.recent.push_front(entry);
        while store.recent.len() > RECENT_ERROR_RING_CAPACITY {
            store.recent.pop_back();
        }
    }
}

/// Mark a fault inactive in `active_errors[]` while preserving its entry in
/// `recent_errors[]` with `active = false`.
pub fn clear_miner_error(code: &MinerErrorCode, chain_id: Option<u8>) {
    if let Ok(mut store) = miner_error_store().write() {
        store
            .active
            .retain(|existing| !(existing.code == *code && existing.chain_id == chain_id));
        for entry in store.recent.iter_mut() {
            if entry.code == *code && entry.chain_id == chain_id {
                entry.active = false;
            }
        }
    }
}

/// Return a point-in-time copy of `active_errors[]` and the 10-entry `recent_errors[]` ring.
pub fn miner_errors_snapshot() -> ErrorRingSnapshot {
    match miner_error_store().read() {
        Ok(store) => ErrorRingSnapshot {
            active_errors: store.active.clone(),
            recent_errors: store.recent.iter().cloned().collect(),
            capacity: RECENT_ERROR_RING_CAPACITY,
        },
        Err(_) => ErrorRingSnapshot {
            active_errors: Vec::new(),
            recent_errors: Vec::new(),
            capacity: RECENT_ERROR_RING_CAPACITY,
        },
    }
}

// ---------------------------------------------------------------------------
// 3. Live Multi-Pool Diff Reload (`Keep` / `Stop` / `Start`)
// ---------------------------------------------------------------------------

/// Canonical identity of a Stratum pool session for diff-based live reload.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PoolEndpointKey {
    pub url: String,
    pub worker: String,
    #[serde(skip_serializing)]
    pub password: String,
    pub priority: u8,
}

impl PoolEndpointKey {
    /// Session identity tuple `(url, worker, password)` — unchanged sessions
    /// stay connected during a live reload.
    pub fn session_identity(&self) -> (&str, &str, &str) {
        (
            self.url.as_str(),
            self.worker.as_str(),
            self.password.as_str(),
        )
    }

    /// Credential-safe summary for API responses and logs (never leaks password
    /// or full solo BTC payout address).
    pub fn redacted_label(&self) -> serde_json::Value {
        serde_json::json!({
            "url": dcentrald_stratum::pool_api::sanitize_pool_url(&self.url),
            "worker": dcentrald_common::wallet_mask::mask_wallet(&self.worker),
            "priority": self.priority,
        })
    }
}

/// Diff action emitted for a pool slot during live reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolDiffAction {
    Keep,
    Stop,
    Start,
}

/// Computed live reload plan keyed by `(url, worker, password)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolDiffPlan {
    pub generation: u64,
    pub keep: Vec<PoolEndpointKey>,
    pub stop: Vec<PoolEndpointKey>,
    pub start: Vec<PoolEndpointKey>,
}

impl PoolDiffPlan {
    pub fn to_redacted_json(&self) -> serde_json::Value {
        serde_json::json!({
            "applied": true,
            "mode": "diff",
            "restart_required": false,
            "generation": self.generation,
            "keep_count": self.keep.len(),
            "stop_count": self.stop.len(),
            "start_count": self.start.len(),
            "keep": self.keep.iter().map(PoolEndpointKey::redacted_label).collect::<Vec<_>>(),
            "stop": self.stop.iter().map(PoolEndpointKey::redacted_label).collect::<Vec<_>>(),
            "start": self.start.iter().map(PoolEndpointKey::redacted_label).collect::<Vec<_>>(),
        })
    }
}

/// Notification delivered to the live Stratum director when `/api/pools` writes.
#[derive(Debug, Clone)]
pub struct PoolReloadNotice {
    pub plan: PoolDiffPlan,
    pub next_pools: Vec<PoolEndpointKey>,
}

static POOL_RELOAD_GEN: AtomicU64 = AtomicU64::new(0);
static LAST_APPLIED_POOLS: OnceLock<RwLock<Vec<PoolEndpointKey>>> = OnceLock::new();
static POOL_RELOAD_TX: OnceLock<broadcast::Sender<PoolReloadNotice>> = OnceLock::new();

fn last_applied_pools() -> &'static RwLock<Vec<PoolEndpointKey>> {
    LAST_APPLIED_POOLS.get_or_init(|| RwLock::new(Vec::new()))
}

fn pool_reload_tx() -> &'static broadcast::Sender<PoolReloadNotice> {
    POOL_RELOAD_TX.get_or_init(|| {
        let (tx, _rx) = broadcast::channel(32);
        tx
    })
}

/// Subscribe to live pool diff reload notices from the Stratum pool director.
pub fn subscribe_pool_reload() -> broadcast::Receiver<PoolReloadNotice> {
    pool_reload_tx().subscribe()
}

/// Seed the currently running pool set (called by daemon startup).
pub fn seed_active_pools(pools: Vec<PoolEndpointKey>) {
    if let Ok(mut guard) = last_applied_pools().write() {
        *guard = pools;
    }
}

/// Pure `(url, user, pass)` diff engine:
/// - Entries present in BOTH `previous` and `next` -> `Keep` (session stays hot).
/// - Entries only in `previous` -> `Stop` (gracefully drained & closed).
/// - Entries only in `next` -> `Start` (opened with fresh monotonic pool ID).
pub fn compute_pool_diff(
    previous: &[PoolEndpointKey],
    next: &[PoolEndpointKey],
    generation: u64,
) -> PoolDiffPlan {
    let mut keep = Vec::new();
    let mut start = Vec::new();
    let mut stop = Vec::new();

    for candidate in next {
        let id = candidate.session_identity();
        if previous.iter().any(|old| old.session_identity() == id) {
            keep.push(candidate.clone());
        } else {
            start.push(candidate.clone());
        }
    }

    for old in previous {
        let id = old.session_identity();
        if !next.iter().any(|candidate| candidate.session_identity() == id) {
            stop.push(old.clone());
        }
    }

    PoolDiffPlan {
        generation,
        keep,
        stop,
        start,
    }
}

/// Atomically compute the live pool diff against the previous applied pool list,
/// update the tracked active pool list, and broadcast a [`PoolReloadNotice`] to
/// any subscribed Stratum director without restarting `dcentrald`.
pub fn apply_live_pool_diff(next_pools: Vec<PoolEndpointKey>) -> PoolDiffPlan {
    let generation = POOL_RELOAD_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    let previous = last_applied_pools()
        .read()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let plan = compute_pool_diff(&previous, &next_pools, generation);
    if let Ok(mut guard) = last_applied_pools().write() {
        *guard = next_pools.clone();
    }
    let _ = pool_reload_tx().send(PoolReloadNotice {
        plan: plan.clone(),
        next_pools,
    });
    plan
}

// ---------------------------------------------------------------------------
// 4. Bounded Wallet-Masked Log Stream Ring (SSE `/api/logs/stream`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogStreamEntry {
    pub seq: u64,
    pub timestamp_s: u64,
    pub level: String,
    pub line: String,
}

static LOG_SEQ: AtomicU64 = AtomicU64::new(0);
static LOG_RING: OnceLock<RwLock<VecDeque<LogStreamEntry>>> = OnceLock::new();

fn log_ring() -> &'static RwLock<VecDeque<LogStreamEntry>> {
    LOG_RING.get_or_init(|| RwLock::new(VecDeque::with_capacity(LOG_STREAM_RING_CAPACITY)))
}

/// Publish a log line into the in-memory SSE ring (wallet-masked immediately).
pub fn publish_log_line(level: impl Into<String>, raw_line: &str) {
    let seq = LOG_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    let masked = dcentrald_common::wallet_mask::mask_in_string(raw_line).into_owned();
    let entry = LogStreamEntry {
        seq,
        timestamp_s: unix_now_secs(),
        level: level.into(),
        line: masked,
    };
    if let Ok(mut guard) = log_ring().write() {
        guard.push_back(entry);
        while guard.len() > LOG_STREAM_RING_CAPACITY {
            guard.pop_front();
        }
    }
}

/// Snapshot the latest wallet-masked log lines, falling back to tailing the
/// bounded daemon log file if the in-memory ring is empty.
pub fn recent_log_lines(limit: usize) -> Vec<LogStreamEntry> {
    let capped = limit.clamp(1, LOG_STREAM_RING_CAPACITY);
    let from_ring: Vec<LogStreamEntry> = log_ring()
        .read()
        .map(|guard| {
            let skip = guard.len().saturating_sub(capped);
            guard.iter().skip(skip).cloned().collect()
        })
        .unwrap_or_default();
    if !from_ring.is_empty() {
        return from_ring;
    }

    // Fallback: bounded read of the standard daemon log locations (never > 64 KiB).
    for path in ["/var/log/dcentrald.log", "/tmp/dcentrald.log"] {
        if let Ok(bytes) = crate::diagnostics::read_bounded(std::path::Path::new(path), 64 * 1024) {
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<&str> = text.lines().collect();
            let skip = lines.len().saturating_sub(capped);
            let now = unix_now_secs();
            return lines
                .into_iter()
                .skip(skip)
                .enumerate()
                .map(|(idx, line)| LogStreamEntry {
                    seq: (idx + 1) as u64,
                    timestamp_s: now,
                    level: "info".to_string(),
                    line: dcentrald_common::wallet_mask::mask_in_string(line).into_owned(),
                })
                .collect();
        }
    }
    Vec::new()
}

/// Format log entries as a W3C `text/event-stream` SSE frame sequence.
pub fn render_sse_log_payload(entries: &[LogStreamEntry], retry_ms: u64) -> String {
    let mut out = format!("retry: {retry_ms}\n\n");
    if entries.is_empty() {
        out.push_str("event: heartbeat\ndata: {\"status\":\"connected\",\"entries\":0}\n\n");
        return out;
    }
    for entry in entries {
        let payload = serde_json::to_string(entry).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "id: {}\nevent: log\ndata: {}\n\n",
            entry.seq, payload
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psu_temp_metrics_honest_when_absent_or_present() {
        publish_psu_stats(None);
        assert!(current_psu_temp_metrics().is_empty());

        publish_psu_stats(Some(PsuStats {
            vin_v: Some(220.4),
            vout_v: Some(13.2),
            iin_a: Some(6.1),
            iout_a: Some(98.5),
            target_v: Some(13.2),
            temp_c: Some(46.5),
            fault_flags: 0,
            source: "apw12_smbus".to_string(),
        }));
        let samples = current_psu_temp_metrics();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].sensor, "1");
        assert!((samples[0].temp_c - 46.5).abs() < 1e-4);
        assert_eq!(samples[0].source, "apw12_smbus");
        publish_psu_stats(None);
    }

    #[test]
    fn error_ring_bounds_recent_to_ten_and_tracks_active_clear() {
        for idx in 0..15u8 {
            record_miner_error(
                MinerErrorCode::Custom(format!("TestFault{idx}")),
                "warning",
                format!("fault {idx}"),
                Some(idx % 3),
            );
        }
        let snap = miner_errors_snapshot();
        assert_eq!(snap.capacity, RECENT_ERROR_RING_CAPACITY);
        assert_eq!(snap.recent_errors.len(), RECENT_ERROR_RING_CAPACITY);

        record_miner_error(
            MinerErrorCode::PsuOutputVoltageFault,
            "critical",
            "vout dropped below 11.0V",
            None,
        );
        assert!(miner_errors_snapshot()
            .active_errors
            .iter()
            .any(|e| e.code == MinerErrorCode::PsuOutputVoltageFault));

        clear_miner_error(&MinerErrorCode::PsuOutputVoltageFault, None);
        assert!(!miner_errors_snapshot()
            .active_errors
            .iter()
            .any(|e| e.code == MinerErrorCode::PsuOutputVoltageFault));
    }

    #[test]
    fn pool_diff_keeps_unchanged_and_stops_only_removed() {
        let prev = vec![
            PoolEndpointKey {
                url: "stratum+tcp://pool-a.example:3333".into(),
                worker: "alice.rig1".into(),
                password: "x".into(),
                priority: 0,
            },
            PoolEndpointKey {
                url: "stratum+tcp://pool-b.example:3333".into(),
                worker: "alice.rig1".into(),
                password: "x".into(),
                priority: 1,
            },
        ];
        let next = vec![
            prev[0].clone(),
            PoolEndpointKey {
                url: "stratum+tcp://pool-c.example:3333".into(),
                worker: "alice.rig1".into(),
                password: "x".into(),
                priority: 1,
            },
        ];
        let plan = compute_pool_diff(&prev, &next, 7);
        assert_eq!(plan.generation, 7);
        assert_eq!(plan.keep.len(), 1);
        assert_eq!(plan.keep[0].url, "stratum+tcp://pool-a.example:3333");
        assert_eq!(plan.stop.len(), 1);
        assert_eq!(plan.stop[0].url, "stratum+tcp://pool-b.example:3333");
        assert_eq!(plan.start.len(), 1);
        assert_eq!(plan.start[0].url, "stratum+tcp://pool-c.example:3333");
    }

    #[test]
    fn sse_log_stream_masks_btc_wallets() {
        let entry = LogStreamEntry {
            seq: 1,
            timestamp_s: 1_700_000_000,
            level: "info".into(),
            line: dcentrald_common::wallet_mask::mask_in_string(
                "worker bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 connected",
            )
            .into_owned(),
        };
        let sse = render_sse_log_payload(&[entry], 2000);
        assert!(sse.starts_with("retry: 2000\n\n"));
        assert!(sse.contains("event: log\n"));
        assert!(!sse.contains("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
    }
}
