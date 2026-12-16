//!  H5 (R3 design §2.2) — per-hashboard telemetry history ring
//! (HAL-free).
//!
//! The daemon's live surfaces already expose per-chain telemetry with a
//! provenance vocabulary: `/api/status` `chains[]` (`hashrate_source`,
//! `temp_source`, `voltage_source`) and the 1-second WS `stats` frames.
//! Braiins/VNish parity gap is RETENTION, not liveness: the existing
//! rolling-metrics ring (`metrics_csv`) is aggregate-only. This module adds
//! a per-chain (per-hashboard) RAM ring so the dashboard can render
//! time-windowed per-board hashrate/temp/error/fan history.
//!
//! Frozen contract (`dcentos.chain-history/v1`, R3 wave7 design):
//!   * two tiers — fast ring 2 h @ 10 s (720 samples/chain) + slow ring
//!     48 h @ 5 m (576 samples/chain);
//!   * NULLS-NEVER-ZEROS degradation law — a chain whose board sensor is
//!     silent carries `temp_c: null` points, never a fabricated 0.0;
//!   * provenance rides along on every point (the live-surface vocabulary,
//!     no new tags);
//!   * RAM-only: no flash writes, reboot clears it (the UI says "session
//!     window" honestly, exactly like HashrateChart's Session label).
//!
//! MEMORY BUDGET (honest, per-platform-class):
//!   * `ChainHistorySample` is a deliberately compact 48 bytes on every
//!     target ABI (no `usize`/`String` fields; `Copy`); `FanHistorySample`
//!     is 16 bytes.
//!   * Worst shipping class (4 boards + 4 fans, e.g. S21-class):
//!       chains: (720 + 576) × 4 × 48 B  = 248,832 B ≈ 243 KiB
//!       fans:   (720 + 576) × 4 × 16 B  =  82,944 B ≈  81 KiB
//!       total retained ≈ 325 KiB — under R3's ≈400 KiB claim, and noise
//!       against the dashboard SPA budget on both platform classes
//!       (Zynq am2 512 MB-class DDR and Amlogic aarch64 GB-class alike;
//!       the sample layout is ABI-independent).
//!   * Hypothetical 20-board class: ≈1.19 MiB chains + fans ≈ still under
//!     R3's ≈2 MiB bound. Longer horizons belong to the Prometheus
//!     per-chain families (operator-host storage), not device RAM.
//!
//! Pure logic, no filesystem, no async — fully host-testable. The runtime
//! sampler lives in `dcentrald-api/src/routes/chain_history.rs`.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Wire profile identifier (frozen contract).
pub const CHAIN_HISTORY_PROFILE: &str = "dcentos.chain-history/v1";

/// Fast-tier sample cadence: 10 seconds (matches the dashboard history poll
/// cadence; the route response declares it so the UI never implies data it
/// doesn't have).
pub const CHAIN_HISTORY_FAST_CADENCE_S: u64 = 10;

/// Slow-tier sample cadence: 5 minutes (48 h horizon).
pub const CHAIN_HISTORY_SLOW_CADENCE_S: u64 = 300;

/// Fast-tier capacity: 720 samples × 10 s = 2 hours per chain.
pub const CHAIN_HISTORY_FAST_CAPACITY: usize = 720;

/// Slow-tier capacity: 576 samples × 5 min = 48 hours per chain.
pub const CHAIN_HISTORY_SLOW_CAPACITY: usize = 576;

/// Fast-tier retention in seconds (2 h).
pub const CHAIN_HISTORY_FAST_RETENTION_S: u64 =
    CHAIN_HISTORY_FAST_CAPACITY as u64 * CHAIN_HISTORY_FAST_CADENCE_S;

/// Slow-tier retention in seconds (48 h).
pub const CHAIN_HISTORY_SLOW_RETENTION_S: u64 =
    CHAIN_HISTORY_SLOW_CAPACITY as u64 * CHAIN_HISTORY_SLOW_CADENCE_S;

/// Provenance of a per-chain hashrate point. Reuses the live `/api/status`
/// vocabulary verbatim (D-1): `per_chain` (real measured value, incl. a
/// genuine 0), `derived_topline_split` (live topline split across
/// responding chains — an estimate, rendered styled-as-estimated), or
/// `idle` (no topline and no per-chain data). No new tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChainHashrateSource {
    #[default]
    PerChain,
    DerivedToplineSplit,
    Idle,
}

impl ChainHashrateSource {
    pub fn from_live_str(value: &str) -> Self {
        match value {
            "derived_topline_split" => Self::DerivedToplineSplit,
            "idle" => Self::Idle,
            // Includes "per_chain" and any future live-surface tag: the
            // live projection's default bucket is per-chain measured.
            _ => Self::PerChain,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerChain => "per_chain",
            Self::DerivedToplineSplit => "derived_topline_split",
            Self::Idle => "idle",
        }
    }
}

/// Provenance of a per-chain temperature point. Reuses the live vocabulary
/// (BUG-11): `board_sensor` (real on-board sensor) or `soc_die_fallback`
/// (XADC SoC die proxy — honest, cooler than a true board sensor, rendered
/// dashed). `None` on the wire = no temperature at all (board unpowered /
/// no sensor + no die proxy) and `temp_c` is `null`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainHistoryTempSource {
    BoardSensor,
    SocDieFallback,
}

impl ChainHistoryTempSource {
    pub fn from_live_str(value: Option<&str>) -> Option<Self> {
        match value {
            Some("soc_die_fallback") => Some(Self::SocDieFallback),
            // None on the live surface means "no temperature at all" — but a
            // POSITIVE temp reading with a missing tag is the legacy
            // board-sensor shape (older daemons), kept as board_sensor.
            Some("board_sensor") | None => Some(Self::BoardSensor),
            Some(other) => {
                // Unknown future tag: preserve honesty by NOT guessing a
                // die-fallback; treat any unknown source with a positive
                // reading as a board-sensor-class reading.
                let _ = other;
                Some(Self::BoardSensor)
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoardSensor => "board_sensor",
            Self::SocDieFallback => "soc_die_fallback",
        }
    }
}

/// One per-chain history point. Compact by design (48 bytes, `Copy`, no
/// heap fields) so the pinned ring capacities keep the RAM budget honest.
///
/// `temp_c` is `Option<f32>`: `None` serializes as `null` — the
/// nulls-never-zeros degradation law. A live-surface `temp_c == 0.0` with
/// no temp source IS "no temperature at all" (see `ChainState::temp_c`),
/// and is stored as `None` here, never as a fabricated 0 °C point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChainHistorySample {
    /// Unix epoch milliseconds at which the sample was taken.
    pub timestamp_ms: u64,
    /// Per-chain hashrate in GH/s (already provenance-projected by the
    /// producer — may be a `derived_topline_split` estimate).
    pub hashrate_ghs: f64,
    /// Provenance of `hashrate_ghs` (live vocabulary).
    pub hashrate_source: ChainHashrateSource,
    /// Board/chip temperature in °C, or `null` when unavailable.
    pub temp_c: Option<f32>,
    /// Provenance of `temp_c` (live vocabulary); `None` when `temp_c` is
    /// `None`.
    pub temp_source: Option<ChainHistoryTempSource>,
    /// Monotonic cumulative hardware/CRC error counter snapshot for the
    /// chain. Consumers render per-window DELTAS (a monotonic line only
    /// goes up and says nothing).
    pub errors: u64,
    /// ASIC frequency in MHz (0 = unreported).
    pub frequency_mhz: u32,
    /// Commanded-or-measured rail voltage in mV (0 = unknown).
    pub voltage_mv: u32,
}

/// One per-fan history point (16 bytes, `Copy`).
///
/// Fans are per-DEVICE (or per-fan-index), not per-hashboard, on
/// S9-class topology; the view maps fan→board only where a board
/// descriptor declares a mapping. None does today, so fan history is
/// honestly labeled chassis fans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanHistorySample {
    /// Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Tachometer RPM (0 = not connected / not spinning).
    pub rpm: u32,
    /// PWM duty cycle percent (0..=100).
    pub pwm_percent: u8,
}

/// One chain's series in the route response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainHistoryChain {
    /// Chain / board id, as `status.chains[].id`.
    pub id: u8,
    /// Points oldest-to-newest for the requested window.
    pub points: Vec<ChainHistorySample>,
}

/// One fan's series in the route response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FanHistoryFan {
    /// Fan index (0-based), as `status.fans.per_fan[].id`.
    pub id: u8,
    /// Points oldest-to-newest for the requested window.
    pub points: Vec<FanHistorySample>,
}

/// A queryable history window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainHistoryWindow {
    Minutes10,
    Hour1,
    Hours2,
    Hours48,
}

impl ChainHistoryWindow {
    /// Parse the frozen `?window=` vocabulary. Unknown values are rejected
    /// (honest 400 at the route), never silently defaulted.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "10m" => Some(Self::Minutes10),
            "1h" => Some(Self::Hour1),
            "2h" => Some(Self::Hours2),
            "48h" => Some(Self::Hours48),
            _ => None,
        }
    }

    /// Window width in seconds.
    pub fn window_s(self) -> u64 {
        match self {
            Self::Minutes10 => 600,
            Self::Hour1 => 3_600,
            Self::Hours2 => 7_200,
            Self::Hours48 => 172_800,
        }
    }

    /// Which tier serves this window: fast (2 h @ 10 s) or slow (48 h @ 5 m).
    pub fn uses_slow_tier(self) -> bool {
        matches!(self, Self::Hours48)
    }

    /// Effective sample cadence of the serving tier, in seconds.
    pub fn cadence_s(self) -> u64 {
        if self.uses_slow_tier() {
            CHAIN_HISTORY_SLOW_CADENCE_S
        } else {
            CHAIN_HISTORY_FAST_CADENCE_S
        }
    }

    /// Retention of the serving tier, in seconds (declared in the response
    /// so the UI never implies data it doesn't have).
    pub fn retention_s(self) -> u64 {
        if self.uses_slow_tier() {
            CHAIN_HISTORY_SLOW_RETENTION_S
        } else {
            CHAIN_HISTORY_FAST_RETENTION_S
        }
    }
}

/// Top-level `GET /api/metrics/chain-history` response (frozen shape).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainHistoryResponse {
    /// Always `dcentos.chain-history/v1`.
    pub profile: String,
    /// Effective sample cadence of the served tier (10 or 300).
    pub cadence_s: u64,
    /// Requested window width in seconds.
    pub window_s: u64,
    /// Retention of the serving tier in seconds (reboot clears it — the
    /// UI labels the horizon "session window" honestly).
    pub retention_s: u64,
    /// Unix epoch ms at which the response was built.
    pub now_ms: u64,
    /// Total points across all chains in this response.
    pub sample_count: usize,
    /// Per-chain series (chain id order preserved from the daemon).
    pub chains: Vec<ChainHistoryChain>,
    /// Per-fan series (chassis fans; see [`FanHistorySample`]).
    pub fans: Vec<FanHistoryFan>,
}

/// One chain's two-tier RAM rings.
#[derive(Debug, Clone)]
struct ChainRings {
    fast: VecDeque<ChainHistorySample>,
    slow: VecDeque<ChainHistorySample>,
}

/// One fan's two-tier RAM rings.
#[derive(Debug, Clone)]
struct FanRings {
    fast: VecDeque<FanHistorySample>,
    slow: VecDeque<FanHistorySample>,
}

/// Pure per-chain history store: two tiers per chain (fast 2 h @ 10 s,
/// slow 48 h @ 5 m), plus per-fan rings. HAL-free, host-testable, RAM-only.
#[derive(Debug, Clone, Default)]
pub struct ChainHistoryStore {
    chains: Vec<(u8, ChainRings)>,
    fans: Vec<(u8, FanRings)>,
    /// Timestamp of the last slow-tier decimation push (`None` until the
    /// first sample seeds it — a genuine epoch-0 test timestamp must not
    /// collide with an "unset" sentinel).
    last_slow_ms: Option<u64>,
}

impl ChainHistoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn chain_rings_mut(&mut self, id: u8) -> &mut ChainRings {
        if let Some(pos) = self.chains.iter().position(|(cid, _)| *cid == id) {
            return &mut self.chains[pos].1;
        }
        self.chains.push((
            id,
            ChainRings {
                fast: VecDeque::with_capacity(CHAIN_HISTORY_FAST_CAPACITY),
                slow: VecDeque::with_capacity(CHAIN_HISTORY_SLOW_CAPACITY),
            },
        ));
        let last = self.chains.len() - 1;
        &mut self.chains[last].1
    }

    fn fan_rings_mut(&mut self, id: u8) -> &mut FanRings {
        if let Some(pos) = self.fans.iter().position(|(fid, _)| *fid == id) {
            return &mut self.fans[pos].1;
        }
        self.fans.push((
            id,
            FanRings {
                fast: VecDeque::with_capacity(CHAIN_HISTORY_FAST_CAPACITY),
                slow: VecDeque::with_capacity(CHAIN_HISTORY_SLOW_CAPACITY),
            },
        ));
        let last = self.fans.len() - 1;
        &mut self.fans[last].1
    }

    /// Record one timestamped snapshot across chains + fans.
    ///
    /// The fast tier takes every sample; the slow tier decimates on the
    /// first sample at/after each 5-minute boundary (`last_slow_ms`
    /// defaulting to the first sample's own timestamp, so a fresh store
    /// seeds the slow tier immediately rather than 5 minutes in).
    pub fn record(
        &mut self,
        ts_ms: u64,
        chains: &[(u8, ChainHistorySample)],
        fans: &[(u8, FanHistorySample)],
    ) {
        // Slow-tier decimation: the first snapshot seeds the slow tier
        // immediately (a fresh store otherwise shows an empty 48 h window
        // for its first 5 minutes); afterwards exactly one sample per
        // 5-minute boundary lands in the slow tier.
        let push_slow = match self.last_slow_ms {
            None => {
                self.last_slow_ms = Some(ts_ms);
                true
            }
            Some(last) if ts_ms.saturating_sub(last) >= CHAIN_HISTORY_SLOW_CADENCE_S * 1000 => {
                self.last_slow_ms = Some(ts_ms);
                true
            }
            Some(_) => false,
        };
        for (id, sample) in chains {
            let rings = self.chain_rings_mut(*id);
            if rings.fast.len() == CHAIN_HISTORY_FAST_CAPACITY {
                rings.fast.pop_front();
            }
            rings.fast.push_back(*sample);
            if push_slow {
                if rings.slow.len() == CHAIN_HISTORY_SLOW_CAPACITY {
                    rings.slow.pop_front();
                }
                rings.slow.push_back(*sample);
            }
        }
        for (id, sample) in fans {
            let rings = self.fan_rings_mut(*id);
            if rings.fast.len() == CHAIN_HISTORY_FAST_CAPACITY {
                rings.fast.pop_front();
            }
            rings.fast.push_back(*sample);
            if push_slow {
                if rings.slow.len() == CHAIN_HISTORY_SLOW_CAPACITY {
                    rings.slow.pop_front();
                }
                rings.slow.push_back(*sample);
            }
        }
    }

    /// Timestamp of the newest fast-tier sample across all chains (0 when
    /// empty). Used by the sampler's dedup guard so scrape-side and
    /// timer-side sampling never double-record.
    pub fn newest_sample_ms(&self) -> u64 {
        self.chains
            .iter()
            .filter_map(|(_, rings)| rings.fast.back())
            .map(|s| s.timestamp_ms)
            .max()
            .unwrap_or(0)
    }

    /// Total retained samples across both tiers (diagnostic; tests pin the
    /// bound).
    pub fn retained_samples(&self) -> usize {
        self.chains
            .iter()
            .map(|(_, r)| r.fast.len() + r.slow.len())
            .sum::<usize>()
            + self
                .fans
                .iter()
                .map(|(_, r)| r.fast.len() + r.slow.len())
                .sum::<usize>()
    }

    /// Build the frozen route response for `window` at `now_ms`.
    pub fn response(&self, window: ChainHistoryWindow, now_ms: u64) -> ChainHistoryResponse {
        let cutoff = now_ms.saturating_sub(window.window_s() * 1000);
        let use_slow = window.uses_slow_tier();
        let mut chains = Vec::with_capacity(self.chains.len());
        let mut sample_count = 0usize;
        for (id, rings) in &self.chains {
            let source = if use_slow { &rings.slow } else { &rings.fast };
            let points: Vec<ChainHistorySample> = source
                .iter()
                .filter(|s| s.timestamp_ms >= cutoff && s.timestamp_ms <= now_ms)
                .copied()
                .collect();
            sample_count += points.len();
            chains.push(ChainHistoryChain { id: *id, points });
        }
        let mut fans = Vec::with_capacity(self.fans.len());
        for (id, rings) in &self.fans {
            let source = if use_slow { &rings.slow } else { &rings.fast };
            let points: Vec<FanHistorySample> = source
                .iter()
                .filter(|s| s.timestamp_ms >= cutoff && s.timestamp_ms <= now_ms)
                .copied()
                .collect();
            sample_count += points.len();
            fans.push(FanHistoryFan { id: *id, points });
        }
        ChainHistoryResponse {
            profile: CHAIN_HISTORY_PROFILE.to_string(),
            cadence_s: window.cadence_s(),
            window_s: window.window_s(),
            retention_s: window.retention_s(),
            now_ms,
            sample_count,
            chains,
            fans,
        }
    }

    /// Flat CSV body (header NOT included) for the requested window —
    /// fleet-tool parity sibling of the JSON route, following the
    /// `metrics_csv` encoder pattern. One table: chain points carry
    /// `chain={id}` and fan points carry `chain=fan{N}` in the id column
    /// (fans are chassis-level; no per-board fan mapping exists today).
    pub fn to_csv_body(&self, window: ChainHistoryWindow, now_ms: u64) -> String {
        let resp = self.response(window, now_ms);
        let mut out = String::new();
        for chain in &resp.chains {
            for p in &chain.points {
                out.push_str(&format!(
                    "{},{},{:.2},{},{},{},{},{},{},,\n",
                    p.timestamp_ms,
                    chain.id,
                    p.hashrate_ghs,
                    p.hashrate_source.as_str(),
                    p.temp_c
                        .map(|t| format!("{:.1}", t))
                        .unwrap_or_else(|| "null".to_string()),
                    p.temp_source
                        .map(|s| s.as_str())
                        .unwrap_or("unavailable"),
                    p.errors,
                    p.frequency_mhz,
                    p.voltage_mv,
                ));
            }
        }
        for fan in &resp.fans {
            for p in &fan.points {
                out.push_str(&format!(
                    "{},fan{},{},,,,,,,{},{}\n",
                    p.timestamp_ms, fan.id, "", p.rpm, p.pwm_percent,
                ));
            }
        }
        out
    }
}

/// CSV header for [`ChainHistoryStore::to_csv_body`].
pub fn chain_history_csv_header() -> &'static str {
    "timestamp_ms,chain,hashrate_ghs,hashrate_source,temp_c,temp_source,errors,frequency_mhz,voltage_mv,fan_rpm,fan_pwm"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_sample(ts: u64, hr: f64) -> ChainHistorySample {
        ChainHistorySample {
            timestamp_ms: ts,
            hashrate_ghs: hr,
            hashrate_source: ChainHashrateSource::PerChain,
            temp_c: Some(60.0),
            temp_source: Some(ChainHistoryTempSource::BoardSensor),
            errors: 3,
            frequency_mhz: 525,
            voltage_mv: 1_370,
        }
    }

    fn fan_sample(ts: u64, rpm: u32) -> FanHistorySample {
        FanHistorySample { timestamp_ms: ts, rpm, pwm_percent: 30 }
    }

    #[test]
    fn capacity_constants_pin_the_frozen_retention() {
        assert_eq!(CHAIN_HISTORY_FAST_CAPACITY, 720);
        assert_eq!(CHAIN_HISTORY_FAST_CADENCE_S, 10);
        assert_eq!(CHAIN_HISTORY_FAST_RETENTION_S, 7_200); // 2 h
        assert_eq!(CHAIN_HISTORY_SLOW_CAPACITY, 576);
        assert_eq!(CHAIN_HISTORY_SLOW_CADENCE_S, 300);
        assert_eq!(CHAIN_HISTORY_SLOW_RETENTION_S, 172_800); // 48 h
        assert_eq!(CHAIN_HISTORY_PROFILE, "dcentos.chain-history/v1");
    }

    #[test]
    fn sample_size_stays_within_the_documented_ram_budget() {
        // Memory-honesty pin: the module doc's budget math assumes 48 B per
        // chain sample and 16 B per fan sample on every ABI. If a field is
        // added that breaks this, the budget (and possibly the ring sizes)
        // must be re-derived — fail here instead.
        assert_eq!(
            std::mem::size_of::<ChainHistorySample>(),
            48,
            "ChainHistorySample grew beyond the 48 B budget assumption"
        );
        assert_eq!(
            std::mem::size_of::<FanHistorySample>(),
            16,
            "FanHistorySample grew beyond the 16 B budget assumption"
        );
        // Worst shipping class bound: 4 chains + 4 fans, both tiers.
        let bytes = 4 * (720 + 576) * 48 + 4 * (720 + 576) * 16;
        assert!(bytes <= 400 * 1024, "4-board worst case {bytes} B exceeds the 400 KiB claim");
    }

    #[test]
    fn fast_ring_rolls_off_beyond_capacity() {
        let mut s = ChainHistoryStore::new();
        for i in 0..(CHAIN_HISTORY_FAST_CAPACITY as u64 + 10) {
            s.record(i * 10_000, &[(0, chain_sample(i * 10_000, 100.0))], &[]);
        }
        // Last sample ts = 10_000 × 729 = 7_290_000; pick `now` so every
        // retained sample is inside the 2 h window AND not in its future.
        let now = 7_295_000u64;
        let resp = s.response(ChainHistoryWindow::Hours2, now);
        assert_eq!(resp.chains[0].points.len(), CHAIN_HISTORY_FAST_CAPACITY);
        assert_eq!(
            resp.chains[0].points.first().unwrap().timestamp_ms,
            10_000 * 10 // 10 oldest rolled off
        );
    }

    #[test]
    fn slow_tier_decimates_on_five_minute_boundaries() {
        let mut s = ChainHistoryStore::new();
        // 10 s cadence for 10 minutes = 61 samples.
        for i in 0..61u64 {
            s.record(i * 10_000, &[(0, chain_sample(i * 10_000, 100.0))], &[]);
        }
        let resp = s.response(ChainHistoryWindow::Hours48, 700_000);
        // First sample seeds immediately; then one per 300 s boundary:
        // t=0, t=300s, t=600s => 3 slow samples.
        assert_eq!(resp.chains[0].points.len(), 3);
        assert_eq!(resp.chains[0].points[0].timestamp_ms, 0);
        assert_eq!(resp.chains[0].points[1].timestamp_ms, 300_000);
        assert_eq!(resp.chains[0].points[2].timestamp_ms, 600_000);
    }

    #[test]
    fn window_parse_rejects_unknown_values() {
        assert_eq!(ChainHistoryWindow::parse("10m"), Some(ChainHistoryWindow::Minutes10));
        assert_eq!(ChainHistoryWindow::parse("1h"), Some(ChainHistoryWindow::Hour1));
        assert_eq!(ChainHistoryWindow::parse("2h"), Some(ChainHistoryWindow::Hours2));
        assert_eq!(ChainHistoryWindow::parse("48h"), Some(ChainHistoryWindow::Hours48));
        for bad in ["", "5m", "24h", "10M", "1hh"] {
            assert!(ChainHistoryWindow::parse(bad).is_none(), "{bad} must be rejected");
        }
    }

    #[test]
    fn response_declares_cadence_and_retention_per_tier() {
        let s = ChainHistoryStore::new();
        let fast = s.response(ChainHistoryWindow::Hour1, 0);
        assert_eq!(fast.cadence_s, 10);
        assert_eq!(fast.retention_s, 7_200);
        assert_eq!(fast.window_s, 3_600);
        let slow = s.response(ChainHistoryWindow::Hours48, 0);
        assert_eq!(slow.cadence_s, 300);
        assert_eq!(slow.retention_s, 172_800);
        assert_eq!(slow.profile, CHAIN_HISTORY_PROFILE);
    }

    #[test]
    fn window_filter_excludes_points_older_than_cutoff() {
        let mut s = ChainHistoryStore::new();
        s.record(0, &[(0, chain_sample(0, 100.0))], &[]);
        s.record(60_000, &[(0, chain_sample(60_000, 100.0))], &[]);
        s.record(600_000, &[(0, chain_sample(600_000, 100.0))], &[]);
        let resp = s.response(ChainHistoryWindow::Minutes10, 600_000);
        // cutoff = 600_000 - 600_000 = 0 => all three inside.
        assert_eq!(resp.chains[0].points.len(), 3);
        let resp = s.response(ChainHistoryWindow::Minutes10, 660_000);
        // cutoff = 60_000 => the t=0 sample is outside.
        assert_eq!(resp.chains[0].points.len(), 2);
    }

    #[test]
    fn null_temp_never_serializes_as_zero() {
        // Degradation law: silent board sensor => temp_c null on the wire.
        let sample = ChainHistorySample {
            timestamp_ms: 1,
            hashrate_ghs: 50.0,
            hashrate_source: ChainHashrateSource::DerivedToplineSplit,
            temp_c: None,
            temp_source: None,
            errors: 0,
            frequency_mhz: 500,
            voltage_mv: 1_300,
        };
        let json = serde_json::to_string(&sample).unwrap();
        assert!(json.contains("\"temp_c\":null"), "json: {json}");
        assert!(json.contains("\"temp_source\":null"), "json: {json}");
        assert!(json.contains("\"hashrate_source\":\"derived_topline_split\""), "json: {json}");
        assert!(!json.contains("\"temp_c\":0"), "json: {json}");
    }

    #[test]
    fn hashrate_source_round_trips_live_vocabulary() {
        for (live, code) in [
            ("per_chain", ChainHashrateSource::PerChain),
            ("derived_topline_split", ChainHashrateSource::DerivedToplineSplit),
            ("idle", ChainHashrateSource::Idle),
        ] {
            assert_eq!(ChainHashrateSource::from_live_str(live), code);
            assert_eq!(code.as_str(), live);
        }
    }

    #[test]
    fn temp_source_maps_live_vocabulary_and_null() {
        assert_eq!(
            ChainHistoryTempSource::from_live_str(Some("board_sensor")),
            Some(ChainHistoryTempSource::BoardSensor)
        );
        assert_eq!(
            ChainHistoryTempSource::from_live_str(Some("soc_die_fallback")),
            Some(ChainHistoryTempSource::SocDieFallback)
        );
        // Live None + positive temp is the legacy board-sensor shape.
        assert_eq!(
            ChainHistoryTempSource::from_live_str(None),
            Some(ChainHistoryTempSource::BoardSensor)
        );
    }

    #[test]
    fn fans_and_chains_keep_independent_series() {
        let mut s = ChainHistoryStore::new();
        s.record(
            1_000,
            &[(0, chain_sample(1_000, 100.0)), (1, chain_sample(1_000, 90.0))],
            &[(0, fan_sample(1_000, 1200)), (1, fan_sample(1_000, 1180))],
        );
        let resp = s.response(ChainHistoryWindow::Hour1, 2_000);
        assert_eq!(resp.chains.len(), 2);
        assert_eq!(resp.fans.len(), 2);
        assert_eq!(resp.chains[1].id, 1);
        assert_eq!(resp.fans[1].points[0].rpm, 1180);
        assert_eq!(resp.sample_count, 4);
    }

    #[test]
    fn newest_sample_ms_tracks_fast_tier() {
        let mut s = ChainHistoryStore::new();
        assert_eq!(s.newest_sample_ms(), 0);
        s.record(5_000, &[(0, chain_sample(5_000, 1.0))], &[]);
        s.record(15_000, &[(0, chain_sample(15_000, 1.0))], &[]);
        assert_eq!(s.newest_sample_ms(), 15_000);
    }

    #[test]
    fn csv_body_renders_null_temps_and_header_matches_columns() {
        let mut s = ChainHistoryStore::new();
        s.record(
            1_000,
            &[(
                0,
                ChainHistorySample {
                    timestamp_ms: 1_000,
                    hashrate_ghs: 12.5,
                    hashrate_source: ChainHashrateSource::PerChain,
                    temp_c: None,
                    temp_source: None,
                    errors: 7,
                    frequency_mhz: 525,
                    voltage_mv: 1_370,
                },
            )],
            &[(0, fan_sample(1_000, 1260))],
        );
        let body = s.to_csv_body(ChainHistoryWindow::Hour1, 2_000);
        let chain_row = body.lines().next().unwrap();
        assert_eq!(
            chain_row,
            "1000,0,12.50,per_chain,null,unavailable,7,525,1370,,"
        );
        let fan_row = body.lines().nth(1).unwrap();
        assert_eq!(fan_row, "1000,fan0,,,,,,,,1260,30");
        assert_eq!(
            chain_history_csv_header().split(',').count(),
            chain_row.split(',').count(),
            "header/row column count mismatch"
        );
    }

    #[test]
    fn response_round_trips_through_serde() {
        let mut s = ChainHistoryStore::new();
        s.record(1_000, &[(0, chain_sample(1_000, 100.0))], &[(0, fan_sample(1_000, 1200))]);
        let resp = s.response(ChainHistoryWindow::Hour1, 2_000);
        let json = serde_json::to_string(&resp).unwrap();
        let back: ChainHistoryResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(resp, back);
        assert_eq!(back.profile, CHAIN_HISTORY_PROFILE);
    }

    #[test]
    fn counter_reset_never_panic_and_monotonic_snapshot_kept() {
        // The store keeps monotonic snapshots verbatim (including a
        // restarted-smaller counter); delta math is a consumer concern.
        let mut s = ChainHistoryStore::new();
        let mut big = chain_sample(1_000, 100.0);
        big.errors = u64::MAX;
        s.record(1_000, &[(0, big)], &[]);
        let mut reset = chain_sample(11_000, 100.0);
        reset.errors = 2;
        s.record(11_000, &[(0, reset)], &[]);
        let resp = s.response(ChainHistoryWindow::Hour1, 12_000);
        assert_eq!(resp.chains[0].points[0].errors, u64::MAX);
        assert_eq!(resp.chains[0].points[1].errors, 2);
    }
}
