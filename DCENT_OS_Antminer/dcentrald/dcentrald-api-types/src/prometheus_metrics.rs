//! G5 — Native Prometheus text-exposition encoder (HAL-free).
//!
//! Background: the `/metrics` HTTP route (in `dcentrald-api`) historically
//! hand-rolled its Prometheus line buffer inline inside an `async`
//! handler that takes `State<Arc<AppState>>`. That handler pulls HAL
//! modules transitively, so the exposition format could never be unit
//! tested on the Windows dev host (the documented `dcentrald-api`
//! Windows/HAL test blocker).
//!
//! This module owns a **pure, no-HAL snapshot DTO + encoder**. The
//! runtime handler builds a [`PrometheusSnapshot`] from the same watch
//! channels the dashboard/REST already read (`MinerState`,
//! `LivePowerEstimate`, `HardwareInfo`) and calls
//! [`PrometheusSnapshot::to_exposition`]. The encoder produces a valid
//! `text/plain; version=0.0.4` document: every metric family carries a
//! `# HELP` and `# TYPE` line, samples come after their family header,
//! and label values are escaped per the Prometheus spec.
//!
//! Competitive context: BraiinsOS ships a canonical Prometheus exporter;
//! a Grafana/Prometheus/VictoriaMetrics stack expects this exact format.
//! The LuxOS-style 3-tier CSV ring (`metrics_csv`) is retained and
//! written to `/data/metrics/{5s,1m,5m}.csv` independently — these are
//! additive, non-overlapping surfaces (file CSV history vs. scrape).
//!
//! This module is intentionally dependency-light (`serde` only, same as
//! the rest of `dcentrald-api-types`) and **never** mutates state. It is
//! a pure transform: snapshot in, text out.

use serde::{Deserialize, Serialize};

/// Prometheus exposition format version this encoder targets. Used in the
/// `Content-Type` header by the HTTP layer.
pub const EXPOSITION_VERSION: &str = "0.0.4";

/// Canonical `Content-Type` for the `/metrics` response.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Escape a Prometheus label *value* per the text exposition spec:
/// backslash, double-quote and newline are escaped; carriage returns are
/// normalised to spaces so a stray CR can't split a sample line.
pub fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// Hardware-error rate as a **percent** (`0.0..=100.0`): the fraction of all
/// submitted work units that came back as a hardware / CRC error.
///
/// `hw_errors / (accepted + rejected + hw_errors) * 100`.
///
/// Returns `0.0` when there is no work yet (`accepted + rejected + hw_errors
/// == 0`) — a fresh miner with no submitted work is honestly "0% errors", and
/// this also guards the divide-by-zero. A *healthy* miner with real accepted
/// shares and zero errors is likewise `0.0` (true, not fabricated).
///
/// This is the SINGLE SOURCE OF TRUTH for two surfaces, so they can never
/// drift:
///   - the CGMiner `SUMMARY` `Device Hardware%` field (a `0..100` percent),
///   - the Prometheus `dcentrald_hw_error_rate` gauge (a `0..1` rate, derived
///     here as `hw_error_percent(..) / 100.0`).
///
/// Sums are widened to `f64` before adding so the denominator cannot overflow.
pub fn hw_error_percent(hw_errors: u64, accepted: u64, rejected: u64) -> f64 {
    let denom = accepted as f64 + rejected as f64 + hw_errors as f64;
    if denom > 0.0 {
        hw_errors as f64 / denom * 100.0
    } else {
        0.0
    }
}

/// Per-chain (per-board) sample. On multi-board Antminers this is one
/// entry per hash board; `chips` is the per-board responding chip count
/// (the closest available proxy for per-chip health on the serial
/// transport, which does not expose per-chip telemetry frames).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainMetric {
    /// Chain / board id (e.g. 6/7/8 on S9, 0/1/2 on serial platforms).
    pub id: u8,
    /// Number of responding chips on this board.
    pub chips: u32,
    /// ASIC frequency in MHz.
    pub frequency_mhz: u32,
    /// Chip-rail voltage in millivolts.
    pub voltage_mv: u32,
    /// Board / chip temperature in °C.
    ///
    ///  H5 (nulls-never-zeros, scrape-side): `0.0` with no
    /// [`Self::temp_source`] means "no temperature at all" (board
    /// unpowered / sensors silent + no die proxy — the same law
    /// `ChainState::temp_c` documents). The encoder then OMITS that
    /// chain's `dcentrald_temp_c` sample instead of exporting a
    /// fabricated 0 °C reading.
    pub temp_c: f32,
    /// Provenance of `temp_c` (BUG-11 vocabulary): `board_sensor` or
    /// `soc_die_fallback`. `None`/absent = no temperature at all (or a
    /// legacy snapshot predating the tag).
    #[serde(default)]
    pub temp_source: Option<String>,
    /// Per-board hashrate in GH/s.
    ///
    ///  H5: carries the same D-1 projected value the live
    /// `/api/status` surface serves (a `derived_topline_split` estimate
    /// when no chain has per-chain data yet), with the provenance in
    /// [`Self::hashrate_source`] so a scrape never shows a bare
    /// per-chain 0 under a live topline.
    pub hashrate_ghs: f64,
    /// Provenance of `hashrate_ghs` (D-1 vocabulary): `per_chain`,
    /// `derived_topline_split`, or `idle`. `None`/absent = a legacy raw
    /// `ChainState::hashrate_ghs` value (treated as `per_chain`).
    #[serde(default)]
    pub hashrate_source: Option<String>,
    /// Cumulative CRC / hardware errors observed on this board.
    pub errors: u64,
}

/// Per-fan sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FanMetric {
    /// Fan index (0-based).
    pub id: u8,
    /// Tachometer RPM (0 = not connected / not spinning).
    pub rpm: u32,
    /// PWM duty cycle percent (0..=100).
    pub pwm_percent: u8,
}

/// One PSU temperature sensor sample (wave 9 P5).
///
/// Honesty contract (absent-never-zero, same law as the per-chain
/// `dcentrald_temp_c` family): a sample exists ONLY when a platform's PSU
/// driver genuinely decoded a temperature from a PSU reply. Platforms whose
/// PSU protocol exposes no temperature (see the driver-level evidence in
/// `dcentrald-hal`: the APW121215a fw71 framed opcode set has no temperature
/// read; the APW12 SMBus telemetry block layout has no documented
/// temperature field; the register-mapped APW12+ model with TEMP1..3 is
/// quarantined with no admitted platform) contribute NO samples, and the
/// `dcentrald_psu_temp_c` family is omitted from the exposition entirely —
/// never a fabricated 0 °C.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PsuTempMetric {
    /// Sensor label within the PSU (e.g. `1`, `2`, `3` for multi-sensor
    /// units). Free-form so future single-sensor platforms can use a
    /// meaningful name; it is a Prometheus label value, not an enum.
    pub sensor: String,
    /// Reported temperature in °C.
    pub temp_c: f64,
    /// Provenance of the reading — which driver/wire path decoded it (the
    /// same vocabulary style as `ChainMetric::temp_source`). Kept as a label
    /// so a scrape can distinguish register reads from derived estimates.
    pub source: String,
}

/// Evidence from one logical serial endpoint.
///
/// This is deliberately not a `ChainMetric`: no physical-slot mapping or
/// per-UART hashrate/share/thermal attribution is implied by these counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialEndpointMetric {
    pub logical_path: String,
    pub open_state: String,
    pub tx_role: String,
    pub tx_active: bool,
    pub getaddress_responses: u16,
    pub complete_77_at_work_baud: bool,
    pub work_frames_committed: u64,
    pub rx_wire_bytes: u64,
    pub rx_frames: u64,
    pub crc_rejected_frames: u64,
    pub buffered_rx_bytes: u64,
    pub valid_job_nonce_observations: u64,
    pub last_frame_rx_age_s: Option<u64>,
    pub last_valid_job_nonce_age_s: Option<u64>,
    pub parser_state: String,
}

/// A complete, HAL-free snapshot of everything the Prometheus exporter
/// publishes. Built by the HTTP handler from existing watch channels;
/// consumed only by [`Self::to_exposition`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PrometheusSnapshot {
    // ---- identity / info ------------------------------------------------
    /// Firmware version string (e.g. `0.6.0`).
    pub firmware_version: String,
    /// ASIC / chip model label (e.g. `BM1362`). Empty => `unknown`.
    pub chip_model: String,
    /// Provenance for `chip_model` (e.g. `hardware_info.chip_type` or `unknown`).
    #[serde(default)]
    pub chip_model_source: String,
    /// Operating mode label (e.g. `standard`, `heater`, `hacker`).
    pub mode: String,

    // ---- hashrate -------------------------------------------------------
    /// Instantaneous hashrate in GH/s.
    pub hashrate_ghs: f64,
    /// 5-second rolling average hashrate in GH/s.
    pub hashrate_5s_ghs: f64,
    /// 15-minute rolling average hashrate in GH/s, if available.
    pub hashrate_15m_ghs: Option<f64>,
    /// 24-hour rolling average hashrate in GH/s, if available.
    pub hashrate_24h_ghs: Option<f64>,

    // ---- power ----------------------------------------------------------
    /// Board-side power in watts.
    pub board_watts: f64,
    /// Wall-side power in watts.
    pub wall_watts: f64,
    /// Energy efficiency in J/TH.
    pub efficiency_jth: f64,
    /// Heat output in BTU/h.
    pub btu_h: f64,
    /// Whether the power gauges are backed by currently available power
    /// telemetry. When false, numeric power families are omitted rather than
    /// exporting modeled/static fallback watts as live scrape data.
    #[serde(default)]
    pub power_live_available: bool,
    /// Whether the current power source is modeled rather than measured.
    #[serde(default)]
    pub power_modeled: bool,
    /// Coarse source for power telemetry, e.g. `pmbus`, `adc`,
    /// `live_model`, or `static_model_fallback`.
    #[serde(default)]
    pub power_source: String,
    /// Detailed source/provenance marker for power telemetry.
    #[serde(default)]
    pub power_source_detail: String,

    // ---- shares ---------------------------------------------------------
    /// Cumulative accepted shares.
    pub shares_accepted: u64,
    /// Cumulative rejected shares.
    pub shares_rejected: u64,

    // ---- pool -----------------------------------------------------------
    /// Pool transport connected (subscribed+authorized).
    pub pool_connected: bool,
    /// Pool connection attempt in progress (NOT yet connected).
    pub pool_connecting: bool,
    /// Current pool target difficulty.
    pub pool_difficulty: f64,
    /// Last measured pool round-trip latency in ms (share submit -> response).
    /// 0 = not yet measured. VNish `pools[].ping` parity (HLA-9).
    pub pool_latency_ms: u64,

    // ---- uptime ---------------------------------------------------------
    /// Daemon uptime in seconds.
    pub uptime_seconds: u64,

    // ---- per-board / per-fan -------------------------------------------
    /// Per-board (per-chain) samples.
    pub chains: Vec<ChainMetric>,
    /// Per-logical-UART protocol/runtime observations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serial_endpoints: Vec<SerialEndpointMetric>,
    /// Provenance for `chains` when its contents are aggregate-only rather
    /// than independently attributable physical boards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chains_scope: Option<String>,
    /// Per-fan samples.
    pub fans: Vec<FanMetric>,
    /// PSU temperature samples (wave 9 P5). Empty on every platform until a
    /// PSU driver path that genuinely decodes a PSU temperature exists; the
    /// encoder then omits the `dcentrald_psu_temp_c` family entirely (see
    /// [`PsuTempMetric`] for the honesty contract).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub psu_temps: Vec<PsuTempMetric>,

    // ---- autotuner (W9/W15 silicon telemetry — fleet/Grafana parity) ---
    /// Whether the autotuner is enabled.
    #[serde(default)]
    pub autotuner_enabled: bool,
    /// Autotuner convergence progress (0-100), if a run is active.
    #[serde(default)]
    pub autotuner_percent_complete: Option<f64>,
    /// Chips actively being tuned, if known.
    #[serde(default)]
    pub autotuner_active_chips: Option<u32>,
    /// Total chips the autotuner is managing, if known.
    #[serde(default)]
    pub autotuner_total_chips: Option<u32>,
    /// Effective silicon-grade chip counts `[A, B, C, D]` (autotuner-measured).
    /// PURE TELEMETRY — `None` until the autotuner has characterized the chips,
    /// so the family stays out of the exposition rather than reporting a
    /// fabricated all-zero / all-grade-A distribution.
    #[serde(default)]
    pub silicon_grade_counts: Option<[u32; 4]>,

    // ---- thermal supervisor (Wave-G — diagnostic only) -----------------
    /// Whether the thermal supervisor is enabled.
    #[serde(default)]
    pub thermal_supervisor_enabled: bool,
    /// Worst inter-chip temperature spread across boards (°C), if >= 2 chip
    /// sensors have been read. DIAGNOSTIC ONLY — never a control input.
    #[serde(default)]
    pub chip_imbalance_worst_c: Option<f64>,
    /// Inter-chip imbalance flag threshold (°C), present when the supervisor
    /// is active.
    #[serde(default)]
    pub chip_imbalance_threshold_c: Option<f64>,
    /// Whether any board's inter-chip spread exceeded the threshold.
    #[serde(default)]
    pub chip_imbalance_flagged: bool,

    // ---- pool identity labels (P2-6 §4.C — fleet-grade {pool,worker}) ---
    /// Active pool URL, used as the `pool` label on the per-pool share
    /// counters. Empty => the labeled `dcentrald_pool_shares_*` families are
    /// omitted entirely (the unlabeled global `dcentrald_shares_*_total`
    /// counters still publish — never a fabricated empty-label series).
    #[serde(default)]
    pub pool_label: String,
    /// Active worker, used as the `worker` label on the per-pool share
    /// counters. May be empty (`worker=""`) for pools that authorize on a
    /// bare wallet/username with no worker suffix.
    #[serde(default)]
    pub worker_label: String,

    // ---- donation (P2-6 §4.C) ------------------------------------------
    /// Whether a transparent donation window is currently active (mirrors
    /// `pool.donating`). Always emitted as a 0/1 gauge.
    #[serde(default)]
    pub donation_active: bool,

    /// Donation-observability lane (wave 11): cumulative donation metrics
    /// projected from `pool.donation_metrics`. `None` until the first
    /// `DonationMetricsUpdated` event — the whole `dcentrald_donation_*`
    /// detail family set is then OMITTED (never a fabricated 0), same rule
    /// as the `dcentrald_sv2_*` families.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub donation_metrics: Option<DonationMetricsMetric>,

    /// Chain-observability lane (wave 12): cumulative §9.6 chain-tag
    /// ledger projected from `MinerState::chain_tag_ledger`. `None` until
    /// the first mining-loop publish — the whole `dcentrald_chain_tag_*`
    /// family set is then OMITTED (never a fabricated 0), same rule as
    /// the donation/SV2 detail families. The mismatch counter is
    /// HW-error-class ACCOUNTING, never a share gate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_tag_ledger: Option<ChainTagLedgerMetric>,

    // ---- SV2 (wave6d F8 — C5-F2 G6 closure) ----------------------------
    /// SV2 session state: `Some("up")` while a live Noise session snapshot
    /// exists, `Some("auto_fallback")` while Auto mode is temporarily on its
    /// V1 backup. `None` = no SV2 evidence at all (V1-only daemon or no
    /// session/fallback event observed) and the whole `dcentrald_sv2_*`
    /// family set is OMITTED — never a fabricated "down" that cannot be
    /// distinguished from "SV2 not configured".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_session_state: Option<String>,
    /// SV2 mining channel id (assigned on OpenStandardMiningChannel /
    /// OpenExtendedMiningChannel). Omitted while no channel is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_channel_id: Option<u32>,
    /// Noise_NX handshake latency in ms. Omitted until a handshake completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_handshake_latency_ms: Option<u64>,
    /// Noise TX nonce counter (per-session, u64 per spec).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_noise_nonce_tx: Option<u64>,
    /// Noise RX nonce counter (per-session, u64 per spec).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_noise_nonce_rx: Option<u64>,
    /// SV2 messages sent (since daemon start, live session counters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_messages_sent_total: Option<u64>,
    /// SV2 messages received (since daemon start, live session counters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_messages_received_total: Option<u64>,
    /// Encrypted bytes sent on the SV2 session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_bytes_encrypted_total: Option<u64>,
    /// Encrypted bytes received on the SV2 session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_bytes_decrypted_total: Option<u64>,
    /// Accepted shares while an SV2 session is the ACTIVE protocol (mirrors
    /// the global `shares_accepted` counter under the active SV2 session,
    /// same convention as `dcentrald_pool_shares_accepted_total`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_shares_accepted_total: Option<u64>,
    /// Rejected shares while an SV2 session is the ACTIVE protocol (mirrors
    /// the global `shares_rejected` counter, same caveat as above).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_shares_rejected_total: Option<u64>,
    /// Auto-mode V1-fallback backoff: seconds before the preferred SV2
    /// endpoint is retried (F5-pinned policy: 1800 s base escalating ×2 per
    /// consecutive fallback, 4 h cap, + 0..=180 s deterministic URL-derived
    /// jitter — the value already includes the jitter). Only present while
    /// the fallback is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_auto_retry_after_seconds: Option<u64>,
    /// Age in seconds of the latest SV2 JD custom-job bridge event
    /// (declared/accepted/rejected) — the jd-token-age equivalent derived
    /// from F5's surfaced `sv2_custom_job.updated_at_s`. Only present while
    /// a custom job has been observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sv2_custom_job_age_seconds: Option<u64>,

    // ---- optional integrations (P2-6 §4.C) -----------------------------
    /// MQTT publisher integration state for the `dcentrald_integration_up`
    /// family. `Some(true)` means the publisher has a live broker session.
    /// `Some(false)` means MQTT is configured and the session is down.
    /// `None` omits the sample when MQTT is unconfigured.
    #[serde(default)]
    pub mqtt_integration_up: Option<bool>,
    /// Webhook dispatcher integration state for `dcentrald_integration_up`,
    /// same tri-state semantics as `mqtt_integration_up` (enabled + non-empty
    /// URL => up; reflects configured intent, not a probed delivery).
    #[serde(default)]
    pub webhook_integration_up: Option<bool>,
}

/// Internal: append a metric family header (HELP + TYPE) to `buf`.
fn family(buf: &mut String, name: &str, help: &str, kind: &str) {
    buf.push_str("# HELP ");
    buf.push_str(name);
    buf.push(' ');
    // HELP text: backslash and newline escaped (Prometheus spec). No
    // double-quote escaping in HELP (it is line-terminated, not quoted).
    for ch in help.chars() {
        match ch {
            '\\' => buf.push_str("\\\\"),
            '\n' => buf.push_str("\\n"),
            '\r' => buf.push(' '),
            c => buf.push(c),
        }
    }
    buf.push('\n');
    buf.push_str("# TYPE ");
    buf.push_str(name);
    buf.push(' ');
    buf.push_str(kind);
    buf.push('\n');
}

/// Donation-observability lane (wave 11): Prometheus projection of the
/// client-owned donation metrics snapshot. Pure numeric/enum telemetry —
/// carries no pool URLs and no worker names, so nothing here needs masking.
/// Counters are cumulative since the current stratum client instance
/// started (a daemon restart, or the rare Auto-mode SV2↔V1 fallback
/// handoff, starts a fresh instance — Prometheus sees this as a counter
/// reset, which `rate()`/`increase()` handle by convention).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DonationMetricsMetric {
    /// Donation enabled in config.
    pub enabled: bool,
    /// Configured donation percentage.
    pub percent: f64,
    /// Current phase: `user` | `donation` | `disabled` (empty = unknown).
    pub phase: String,
    /// Donation windows entered.
    pub windows: u64,
    /// Cumulative seconds credited to donation.
    pub donated_time_s: u64,
    /// Shares submitted to a donation route.
    pub shares_submitted: u64,
    /// Donation shares accepted.
    pub shares_accepted: u64,
    /// Donation shares rejected.
    pub shares_rejected: u64,
    /// User→Donation transitions.
    pub user_to_donation_switches: u64,
    /// Donation→User transitions.
    pub donation_to_user_switches: u64,
    /// Total phase transitions.
    pub transitions_total: u64,
    /// Primary→fallback route switches.
    pub fallback_switches: u64,
    /// Currently on the fallback route.
    pub on_fallback: bool,
}

/// Chain-observability lane (wave 12): Prometheus projection of one
/// producer path's §9.6 chain-tag derivation counters (the per-path view
/// of `dcentrald-common`'s `ChainTagRetagCounters`). Pure numeric
/// telemetry — counts LEDGER DECISIONS (how work bodies were tagged,
/// degraded, or refused), never share acceptance.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChainTagPathMetric {
    /// Producer path label: `native_multi_uart` | `am2_dual_chain`
    /// (pinned by `ChainTagProducerPath::label`).
    pub path: String,
    /// Tagged work bodies/frames dispatched (all slots, incl. slot 0).
    pub tagged: u64,
    /// Tagged decisions split by dispatching chain slot
    /// (`runtime_chain[4]` order; becomes the `slot` label).
    pub tagged_by_slot: [u64; 4],
    /// Subset of `tagged` where slot 0's tag is the all-zero fill
    /// (byte-identical to the proven historical broadcast).
    pub slot0_degenerate: u64,
    /// Bodies left untouched (control/register/foreign-producer forms).
    pub not_taggable: u64,
    /// Fail-closed refusals (impossible chain slot on a taggable body).
    pub refused: u64,
}

/// Chain-observability lane (wave 12): Prometheus projection of the
/// cumulative §9.6 chain-tag ledger (producer derivation counters +
/// consumer cross-check verdicts). Counters are cumulative since the
/// mining runtime started; a daemon restart resets them (Prometheus sees
/// the usual counter reset).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChainTagLedgerMetric {
    /// Per-producer-path derivation counters.
    pub paths: Vec<ChainTagPathMetric>,
    /// Tagged decisions per chip family: (label, count) in
    /// `SerialChainGeneration::ALL` order.
    pub retag_by_generation: Vec<ChainTagGenerationMetric>,
    /// Returned-nonce tags cross-checked against the dispatching slot.
    pub checks: u64,
    /// Tags that named the dispatching chain.
    pub matched: u64,
    /// Tags that named a possible but WRONG chain — HW-error-class
    /// accounting observable, NEVER a share gate.
    pub mismatched: u64,
    /// Tags naming impossible chains (nibble 4..15; stock error bin).
    pub out_of_range: u64,
}

/// One chip-family tagged-decision count (label + value).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChainTagGenerationMetric {
    /// Family label: `BM1362` | `BM1366` | `BM1368` | `BM1370`.
    pub generation: String,
    /// Tagged work bodies/frames dispatched for this family.
    pub tagged: u64,
}

impl PrometheusSnapshot {
    /// Render the full Prometheus text-exposition document. The result
    /// always ends with a trailing newline (required by some scrapers).
    pub fn to_exposition(&self) -> String {
        let mut b = String::with_capacity(2048);

        // ---- info -------------------------------------------------------
        let model = if self.chip_model.trim().is_empty() {
            "unknown"
        } else {
            self.chip_model.trim()
        };
        let model_source = if self.chip_model_source.trim().is_empty() {
            "unknown"
        } else {
            self.chip_model_source.trim()
        };
        family(
            &mut b,
            "dcentrald_info",
            "Firmware build / hardware identity (always 1)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_info{{version=\"{}\",model=\"{}\",model_source=\"{}\",mode=\"{}\",firmware=\"DCENT_OS\"}} 1\n",
            escape_label_value(&self.firmware_version),
            escape_label_value(model),
            escape_label_value(model_source),
            escape_label_value(&self.mode),
        ));

        // ---- hashrate ---------------------------------------------------
        family(
            &mut b,
            "dcentrald_hashrate_ghs",
            "Instantaneous hashrate in GH/s",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_hashrate_ghs {:.2}\n",
            self.hashrate_ghs
        ));

        family(
            &mut b,
            "dcentrald_hashrate_5s_ghs",
            "5-second rolling average hashrate in GH/s",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_hashrate_5s_ghs {:.2}\n",
            self.hashrate_5s_ghs
        ));

        if let Some(v) = self.hashrate_15m_ghs {
            family(
                &mut b,
                "dcentrald_hashrate_15m_ghs",
                "15-minute rolling average hashrate in GH/s",
                "gauge",
            );
            b.push_str(&format!("dcentrald_hashrate_15m_ghs {:.2}\n", v));
        }
        if let Some(v) = self.hashrate_24h_ghs {
            family(
                &mut b,
                "dcentrald_hashrate_24h_ghs",
                "24-hour rolling average hashrate in GH/s",
                "gauge",
            );
            b.push_str(&format!("dcentrald_hashrate_24h_ghs {:.2}\n", v));
        }

        // ---- power ------------------------------------------------------
        family(
            &mut b,
            "dcentrald_power_live_available",
            "Power telemetry availability (1=live/current, 0=unavailable or static fallback)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_power_live_available{{source=\"{}\",source_detail=\"{}\",modeled=\"{}\"}} {}\n",
            escape_label_value(if self.power_source.is_empty() {
                "unknown"
            } else {
                &self.power_source
            }),
            escape_label_value(if self.power_source_detail.is_empty() {
                "unknown"
            } else {
                &self.power_source_detail
            }),
            if self.power_modeled { "true" } else { "false" },
            if self.power_live_available { 1 } else { 0 }
        ));

        if self.power_live_available {
            family(
                &mut b,
                "dcentrald_power_watts",
                "Current board power in watts",
                "gauge",
            );
            b.push_str(&format!("dcentrald_power_watts {:.0}\n", self.board_watts));

            family(
                &mut b,
                "dcentrald_wall_watts",
                "Current wall power in watts",
                "gauge",
            );
            b.push_str(&format!("dcentrald_wall_watts {:.0}\n", self.wall_watts));

            family(
                &mut b,
                "dcentrald_efficiency_jth",
                "Current power efficiency in joules per terahash",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_efficiency_jth {:.1}\n",
                self.efficiency_jth
            ));

            family(
                &mut b,
                "dcentrald_btu_h",
                "Current heat output in BTU per hour",
                "gauge",
            );
            b.push_str(&format!("dcentrald_btu_h {:.0}\n", self.btu_h));
        }

        // ---- logical serial endpoints ---------------------------------
        // These series describe protocol/runtime evidence for a device path.
        // They intentionally use `logical_path` rather than a chain/slot label
        // because no physical S19k tty-to-hashboard mapping is proven.
        if let Some(scope) = self.chains_scope.as_deref() {
            family(
                &mut b,
                "dcentrald_chains_scope_info",
                "Semantic scope of the legacy chains telemetry (always 1)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_chains_scope_info{{scope=\"{}\"}} 1\n",
                escape_label_value(scope)
            ));
        }

        if !self.serial_endpoints.is_empty() {
            family(
                &mut b,
                "dcentrald_serial_endpoint_info",
                "Logical serial endpoint lifecycle and parser state (always 1)",
                "gauge",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_tx_active",
                "Whether the logical serial endpoint is admitted for work TX",
                "gauge",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_getaddress_responses",
                "Valid GetAddress responses observed during endpoint admission",
                "gauge",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_complete_77_at_work_baud",
                "Whether a complete 77-chip response was observed at work baud",
                "gauge",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_work_frames_committed_total",
                "Complete work frames committed to the logical serial endpoint",
                "counter",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_rx_wire_bytes_total",
                "Bytes received from the logical serial endpoint",
                "counter",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_rx_frames_total",
                "CRC-valid protocol frames decoded from the logical serial endpoint",
                "counter",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_crc_rejected_frames_total",
                "Frames rejected for CRC failure on the logical serial endpoint",
                "counter",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_buffered_rx_bytes",
                "Bytes currently buffered by the logical serial endpoint parser",
                "gauge",
            );
            family(
                &mut b,
                "dcentrald_serial_endpoint_valid_job_nonce_observations_total",
                "History-admitted job/nonce observations from the logical serial endpoint; not accepted shares",
                "counter",
            );
            if self
                .serial_endpoints
                .iter()
                .any(|endpoint| endpoint.last_frame_rx_age_s.is_some())
            {
                family(
                    &mut b,
                    "dcentrald_serial_endpoint_last_frame_rx_age_seconds",
                    "Age of the last decoded frame from the logical serial endpoint",
                    "gauge",
                );
            }
            if self
                .serial_endpoints
                .iter()
                .any(|endpoint| endpoint.last_valid_job_nonce_age_s.is_some())
            {
                family(
                    &mut b,
                    "dcentrald_serial_endpoint_last_valid_job_nonce_age_seconds",
                    "Age of the last history-admitted job/nonce observation from the logical serial endpoint",
                    "gauge",
                );
            }

            for endpoint in &self.serial_endpoints {
                let path = escape_label_value(&endpoint.logical_path);
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_info{{logical_path=\"{}\",open_state=\"{}\",tx_role=\"{}\",parser_state=\"{}\"}} 1\n",
                    path,
                    escape_label_value(&endpoint.open_state),
                    escape_label_value(&endpoint.tx_role),
                    escape_label_value(&endpoint.parser_state),
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_tx_active{{logical_path=\"{}\"}} {}\n",
                    path,
                    if endpoint.tx_active { 1 } else { 0 }
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_getaddress_responses{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.getaddress_responses
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_complete_77_at_work_baud{{logical_path=\"{}\"}} {}\n",
                    path,
                    if endpoint.complete_77_at_work_baud { 1 } else { 0 }
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_work_frames_committed_total{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.work_frames_committed
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_rx_wire_bytes_total{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.rx_wire_bytes
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_rx_frames_total{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.rx_frames
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_crc_rejected_frames_total{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.crc_rejected_frames
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_buffered_rx_bytes{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.buffered_rx_bytes
                ));
                b.push_str(&format!(
                    "dcentrald_serial_endpoint_valid_job_nonce_observations_total{{logical_path=\"{}\"}} {}\n",
                    path, endpoint.valid_job_nonce_observations
                ));
                if let Some(age) = endpoint.last_frame_rx_age_s {
                    b.push_str(&format!(
                        "dcentrald_serial_endpoint_last_frame_rx_age_seconds{{logical_path=\"{}\"}} {}\n",
                        path, age
                    ));
                }
                if let Some(age) = endpoint.last_valid_job_nonce_age_s {
                    b.push_str(&format!(
                        "dcentrald_serial_endpoint_last_valid_job_nonce_age_seconds{{logical_path=\"{}\"}} {}\n",
                        path, age
                    ));
                }
            }
        }

        // ---- per-board temp / hashrate / chips / freq / volt / errors --
        //  H5 (nulls-never-zeros): a chain with no temperature at
        // all (0.0 + no temp_source) gets NO `dcentrald_temp_c` sample —
        // an absent series, never a fabricated 0 °C reading. The family
        // header is only emitted when at least one chain has temperature
        // data, so the absence is visible in the exposition itself.
        if self.chains.iter().any(|c| c.temp_c > 0.0 || c.temp_source.is_some()) {
            family(
                &mut b,
                "dcentrald_temp_c",
                "Board/chip temperature per chain in Celsius (omitted for chains with no temperature data)",
                "gauge",
            );
            for c in &self.chains {
                if c.temp_c > 0.0 || c.temp_source.is_some() {
                    b.push_str(&format!(
                        "dcentrald_temp_c{{chain=\"{}\"}} {:.1}\n",
                        c.id, c.temp_c
                    ));
                }
            }
        }

        // ---- PSU temperature (wave 9 P5 — absent-never-zero) ------------
        // Emitted ONLY when at least one genuine PSU sensor sample exists.
        // A platform whose PSU protocol exposes no readable temperature
        // omits the family entirely — an absent series, never a fabricated
        // 0 °C (the same law the per-chain temp family follows).
        if !self.psu_temps.is_empty() {
            family(
                &mut b,
                "dcentrald_psu_temp_c",
                "PSU temperature per sensor in Celsius (family omitted when no PSU temperature is readable on this platform)",
                "gauge",
            );
            for psu in &self.psu_temps {
                b.push_str(&format!(
                    "dcentrald_psu_temp_c{{sensor=\"{}\",source=\"{}\"}} {:.1}\n",
                    escape_label_value(&psu.sensor),
                    escape_label_value(&psu.source),
                    psu.temp_c
                ));
            }
        }

        //  H5: hashrate provenance for the per-chain family, as an
        // info-style family (the existing `dcentrald_chain_hashrate_ghs`
        // series shape is unchanged so existing scrape configs / Grafana
        // boards keep working — the same additive pattern as
        // `dcentrald_chains_scope_info`). `derived_topline_split` marks an
        // estimate split of the live topline (D-1), not a measured
        // per-board value.
        if self
            .chains
            .iter()
            .any(|c| c.hashrate_source.as_deref().is_some_and(|s| !s.is_empty()))
        {
            family(
                &mut b,
                "dcentrald_chain_hashrate_source_info",
                "Provenance of dcentrald_chain_hashrate_ghs per chain (always 1): per_chain=measured, derived_topline_split=estimated topline split, idle=no data",
                "gauge",
            );
            for c in &self.chains {
                if let Some(source) = c.hashrate_source.as_deref().filter(|s| !s.is_empty()) {
                    b.push_str(&format!(
                        "dcentrald_chain_hashrate_source_info{{chain=\"{}\",source=\"{}\"}} 1\n",
                        c.id,
                        escape_label_value(source)
                    ));
                }
            }
        }

        family(
            &mut b,
            "dcentrald_chain_hashrate_ghs",
            "Per-chain hashrate in GH/s",
            "gauge",
        );
        for c in &self.chains {
            b.push_str(&format!(
                "dcentrald_chain_hashrate_ghs{{chain=\"{}\"}} {:.2}\n",
                c.id, c.hashrate_ghs
            ));
        }

        family(
            &mut b,
            "dcentrald_chain_chips",
            "Number of responding chips per chain (per-chip health proxy)",
            "gauge",
        );
        for c in &self.chains {
            b.push_str(&format!(
                "dcentrald_chain_chips{{chain=\"{}\"}} {}\n",
                c.id, c.chips
            ));
        }

        family(
            &mut b,
            "dcentrald_chain_frequency_mhz",
            "ASIC frequency per chain in MHz",
            "gauge",
        );
        for c in &self.chains {
            b.push_str(&format!(
                "dcentrald_chain_frequency_mhz{{chain=\"{}\"}} {}\n",
                c.id, c.frequency_mhz
            ));
        }

        family(
            &mut b,
            "dcentrald_chain_voltage_mv",
            "Chip-rail voltage per chain in millivolts",
            "gauge",
        );
        for c in &self.chains {
            b.push_str(&format!(
                "dcentrald_chain_voltage_mv{{chain=\"{}\"}} {}\n",
                c.id, c.voltage_mv
            ));
        }

        family(
            &mut b,
            "dcentrald_chain_errors_total",
            "Cumulative CRC / hardware errors per chain",
            "counter",
        );
        let mut hw_errors_total: u64 = 0;
        for c in &self.chains {
            hw_errors_total = hw_errors_total.saturating_add(c.errors);
            b.push_str(&format!(
                "dcentrald_chain_errors_total{{chain=\"{}\"}} {}\n",
                c.id, c.errors
            ));
        }

        // Aggregate HW-error rate: cumulative errors over
        // (accepted + rejected + errors) work units. 0 when no work yet.
        family(
            &mut b,
            "dcentrald_hw_errors_total",
            "Cumulative hardware/CRC errors across all chains",
            "counter",
        );
        b.push_str(&format!("dcentrald_hw_errors_total {}\n", hw_errors_total));

        family(
            &mut b,
            "dcentrald_hw_error_rate",
            "Hardware-error fraction: hw_errors / (accepted + rejected + hw_errors)",
            "gauge",
        );
        // Single-source the rate with the CGMiner `Device Hardware%` percent:
        // the gauge is a 0..1 rate, so divide the shared percent by 100.
        let hw_rate =
            hw_error_percent(hw_errors_total, self.shares_accepted, self.shares_rejected) / 100.0;
        b.push_str(&format!("dcentrald_hw_error_rate {:.6}\n", hw_rate));

        // ---- fans -------------------------------------------------------
        family(
            &mut b,
            "dcentrald_fan_rpm",
            "Fan speed in RPM per fan",
            "gauge",
        );
        for f in &self.fans {
            b.push_str(&format!(
                "dcentrald_fan_rpm{{fan=\"{}\"}} {}\n",
                f.id, f.rpm
            ));
        }

        family(
            &mut b,
            "dcentrald_fan_pwm",
            "Fan PWM duty cycle percent (0-100) per fan",
            "gauge",
        );
        for f in &self.fans {
            b.push_str(&format!(
                "dcentrald_fan_pwm{{fan=\"{}\"}} {}\n",
                f.id, f.pwm_percent
            ));
        }

        // ---- shares -----------------------------------------------------
        family(
            &mut b,
            "dcentrald_shares_accepted_total",
            "Total accepted shares since daemon start",
            "counter",
        );
        b.push_str(&format!(
            "dcentrald_shares_accepted_total {}\n",
            self.shares_accepted
        ));

        family(
            &mut b,
            "dcentrald_shares_rejected_total",
            "Total rejected shares since daemon start",
            "counter",
        );
        b.push_str(&format!(
            "dcentrald_shares_rejected_total {}\n",
            self.shares_rejected
        ));

        // ---- per-pool / per-worker shares (P2-6 — fleet-grade labels) ---
        // The same accepted/rejected totals, additionally carved by the
        // active {pool,worker}. Prometheus aggregates these across a fleet
        // (sum by (pool), rejects by (worker), etc.). Omitted entirely when
        // no pool is configured so we never emit a fabricated empty-label
        // series. The unlabeled global counters above are kept for back-compat
        // with existing scrape configs / the shipped Grafana dashboard.
        if !self.pool_label.trim().is_empty() {
            let pool = escape_label_value(self.pool_label.trim());
            let worker = escape_label_value(self.worker_label.trim());
            family(
                &mut b,
                "dcentrald_pool_shares_accepted_total",
                "Accepted shares since daemon start, labeled by active pool + worker",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_pool_shares_accepted_total{{pool=\"{}\",worker=\"{}\"}} {}\n",
                pool, worker, self.shares_accepted
            ));
            family(
                &mut b,
                "dcentrald_pool_shares_rejected_total",
                "Rejected shares since daemon start, labeled by active pool + worker",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_pool_shares_rejected_total{{pool=\"{}\",worker=\"{}\"}} {}\n",
                pool, worker, self.shares_rejected
            ));
        }

        // ---- pool -------------------------------------------------------
        family(
            &mut b,
            "dcentrald_pool_connected",
            "Pool connection status (1=connected, 0=disconnected)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_pool_connected {}\n",
            if self.pool_connected { 1 } else { 0 }
        ));

        family(
            &mut b,
            "dcentrald_pool_connecting",
            "Pool connection attempt status (1=connecting, 0=not connecting)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_pool_connecting {}\n",
            if self.pool_connecting { 1 } else { 0 }
        ));

        family(
            &mut b,
            "dcentrald_pool_difficulty",
            "Current pool target difficulty",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_pool_difficulty {}\n",
            self.pool_difficulty
        ));

        family(
            &mut b,
            "dcentrald_pool_latency_ms",
            "Last measured pool round-trip latency in ms (0 = not yet measured)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_pool_latency_ms {}\n",
            self.pool_latency_ms
        ));

        // ---- uptime -----------------------------------------------------
        family(
            &mut b,
            "dcentrald_uptime_seconds",
            "Daemon uptime in seconds",
            // O4: gauge, not counter — uptime is the current instantaneous
            // seconds-since-start (resets to 0 on restart), so `rate()`/`increase()`
            // must not treat a restart as a counter reset. Mirrors node_exporter's
            // gauge convention for a time-since-boot reading.
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_uptime_seconds {}\n",
            self.uptime_seconds
        ));

        // ---- donation (P2-6) --------------------------------------------
        family(
            &mut b,
            "dcentrald_donation_active",
            "Transparent donation window currently active (1=donating, 0=not)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_donation_active {}\n",
            if self.donation_active { 1 } else { 0 }
        ));

        // ---- donation observability (wave 11 lane) -----------------------
        // Emitted ONLY once a real DonationMetricsUpdated event has been
        // observed (the sv2_* "never a fabricated 0" rule). Counters are
        // client-instance-cumulative; see DonationMetricsMetric docs.
        if let Some(m) = self.donation_metrics.as_ref() {
            family(
                &mut b,
                "dcentrald_donation_enabled",
                "Donation time-slicing enabled in config (1=opted in, 0=disabled)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_donation_enabled {}\n",
                if m.enabled { 1 } else { 0 }
            ));
            family(
                &mut b,
                "dcentrald_donation_percent",
                "Configured donation percentage (0.0-5.0 opt-in policy range)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_donation_percent {:.2}\n",
                m.percent
            ));
            family(
                &mut b,
                "dcentrald_donation_phase_info",
                "Current donation phase (user/donation/disabled; always 1)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_donation_phase_info{{phase=\"{}\"}} 1\n",
                escape_label_value(if m.phase.is_empty() {
                    "unknown"
                } else {
                    m.phase.as_str()
                })
            ));
            family(
                &mut b,
                "dcentrald_donation_windows_total",
                "Donation windows entered since the stratum client started",
                "counter",
            );
            b.push_str(&format!("dcentrald_donation_windows_total {}\n", m.windows));
            family(
                &mut b,
                "dcentrald_donation_seconds_total",
                "Cumulative seconds credited to donation windows since the stratum client started",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_seconds_total {}\n",
                m.donated_time_s
            ));
            family(
                &mut b,
                "dcentrald_donation_shares_submitted_total",
                "Shares submitted to a donation route",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_shares_submitted_total {}\n",
                m.shares_submitted
            ));
            family(
                &mut b,
                "dcentrald_donation_shares_accepted_total",
                "Donation shares accepted by the pool",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_shares_accepted_total {}\n",
                m.shares_accepted
            ));
            family(
                &mut b,
                "dcentrald_donation_shares_rejected_total",
                "Donation shares rejected by the pool",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_shares_rejected_total {}\n",
                m.shares_rejected
            ));
            family(
                &mut b,
                "dcentrald_donation_phase_transitions_total",
                "Donation phase transitions observed (both directions plus revocation)",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_phase_transitions_total {}\n",
                m.transitions_total
            ));
            family(
                &mut b,
                "dcentrald_donation_user_to_donation_switches_total",
                "User-to-donation window entries",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_user_to_donation_switches_total {}\n",
                m.user_to_donation_switches
            ));
            family(
                &mut b,
                "dcentrald_donation_donation_to_user_switches_total",
                "Donation-to-user returns (planned, resume-after-failure, early abort)",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_donation_to_user_switches_total {}\n",
                m.donation_to_user_switches
            ));
            family(
                &mut b,
                "dcentrald_donation_fallback_switches_total",
                "Primary-to-Braiins-fallback donation route switches",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_donation_fallback_switches_total {}\n",
                m.fallback_switches
            ));
            family(
                &mut b,
                "dcentrald_donation_on_fallback",
                "Donation route currently carried by the Braiins fallback (1=fallback)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_donation_on_fallback {}\n",
                if m.on_fallback { 1 } else { 0 }
            ));
        }

        // ---- chain-tag ledger (wave-12 chain-observability lane) --------
        // Emitted ONLY once a mining runtime has published a §9.6 chain-tag
        // ledger snapshot; absent means "no runtime evidence yet" (unbound
        // Track-1 passthrough, single-UART legacy, management-only boot),
        // never a fabricated zero. Counters are LEDGER DECISIONS (how tags
        // were derived/degraded/refused + consumer cross-check verdicts) —
        // never share acceptance; the mismatch counter is HW-error-class
        // accounting, NOT a share gate.
        if let Some(m) = self.chain_tag_ledger.as_ref() {
            family(
                &mut b,
                "dcentrald_chain_tag_law_info",
                "§9.6 chain-tag law descriptor (labels pin the share gate and mismatch policy; always 1)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_chain_tag_law_info{{share_gate=\"{}\",mismatch_policy=\"{}\"}} 1\n",
                escape_label_value("full_header_validation_only"),
                escape_label_value("hw_error_accounting_never_share_gate"),
            ));

            family(
                &mut b,
                "dcentrald_chain_tag_retag_bodies_total",
                "Work bodies/frames dispatched carrying their chain's §9.6 starting-nonce tag (ledger decisions, never share verdicts)",
                "counter",
            );
            for p in &m.paths {
                b.push_str(&format!(
                    "dcentrald_chain_tag_retag_bodies_total{{path=\"{}\"}} {}\n",
                    escape_label_value(&p.path),
                    p.tagged
                ));
            }

            family(
                &mut b,
                "dcentrald_chain_tag_retag_slot0_degenerate_total",
                "Tagged dispatches where slot 0's tag is the all-zero fill (byte-identical to the proven historical broadcast)",
                "counter",
            );
            for p in &m.paths {
                b.push_str(&format!(
                    "dcentrald_chain_tag_retag_slot0_degenerate_total{{path=\"{}\"}} {}\n",
                    escape_label_value(&p.path),
                    p.slot0_degenerate
                ));
            }

            family(
                &mut b,
                "dcentrald_chain_tag_not_taggable_bodies_total",
                "Bodies left on the verbatim broadcast (control/register/foreign-producer forms)",
                "counter",
            );
            for p in &m.paths {
                b.push_str(&format!(
                    "dcentrald_chain_tag_not_taggable_bodies_total{{path=\"{}\"}} {}\n",
                    escape_label_value(&p.path),
                    p.not_taggable
                ));
            }

            family(
                &mut b,
                "dcentrald_chain_tag_refused_bodies_total",
                "Fail-closed refusals: taggable body plus an impossible chain slot (runtime_chain[4] bound)",
                "counter",
            );
            for p in &m.paths {
                b.push_str(&format!(
                    "dcentrald_chain_tag_refused_bodies_total{{path=\"{}\"}} {}\n",
                    escape_label_value(&p.path),
                    p.refused
                ));
            }

            family(
                &mut b,
                "dcentrald_chain_tag_slot_bodies_total",
                "Tagged dispatches per dispatching chain slot (per-UART / per-hashboard identity)",
                "counter",
            );
            for p in &m.paths {
                for (slot, count) in p.tagged_by_slot.iter().enumerate() {
                    b.push_str(&format!(
                        "dcentrald_chain_tag_slot_bodies_total{{path=\"{}\",slot=\"{}\"}} {}\n",
                        escape_label_value(&p.path),
                        slot,
                        count
                    ));
                }
            }

            family(
                &mut b,
                "dcentrald_chain_tag_retag_generation_total",
                "Tagged dispatches per chip family (BM1362/BM1366/BM1368/BM1370)",
                "counter",
            );
            for g in &m.retag_by_generation {
                b.push_str(&format!(
                    "dcentrald_chain_tag_retag_generation_total{{generation=\"{}\"}} {}\n",
                    escape_label_value(&g.generation),
                    g.tagged
                ));
            }

            family(
                &mut b,
                "dcentrald_chain_tag_checks_total",
                "Returned-nonce chain tags cross-checked against the dispatching slot",
                "counter",
            );
            b.push_str(&format!("dcentrald_chain_tag_checks_total {}\n", m.checks));

            family(
                &mut b,
                "dcentrald_chain_tag_matched_total",
                "Chain tags that named the dispatching chain (in-range stock path)",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_chain_tag_matched_total {}\n",
                m.matched
            ));

            family(
                &mut b,
                "dcentrald_chain_tag_mismatched_total",
                "Chain tags naming a possible but WRONG chain (HW-error-class accounting; NEVER a share gate)",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_chain_tag_mismatched_total {}\n",
                m.mismatched
            ));

            family(
                &mut b,
                "dcentrald_chain_tag_out_of_range_total",
                "Chain tags naming impossible chains (nibble >= 4; the stock error bin)",
                "counter",
            );
            b.push_str(&format!(
                "dcentrald_chain_tag_out_of_range_total {}\n",
                m.out_of_range
            ));
        }

        // ---- SV2 (wave6d F8 — G6: session/reconnect/custom-job gauges) --
        // The family set is only emitted when there is SV2 evidence
        // (session up, or Auto mode parked on its V1 fallback). Detail
        // families additionally require their own Some(_) datum — the same
        // "never a fabricated 0" rule as the 15m/24h hashrate families.
        // Live mid-session reconnect backoff seconds and an SV2 reconnect
        // counter have no producer in MinerState yet and are deliberately
        // NOT approximated here (see wave6d f8-sv2-api-tail.md residuals).
        if let Some(state) = self.sv2_session_state.as_deref() {
            family(
                &mut b,
                "dcentrald_sv2_session_up",
                "SV2 Noise session established (1=up, 0=down/auto-fallback)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_sv2_session_up {}\n",
                if state == "up" { 1 } else { 0 }
            ));
            family(
                &mut b,
                "dcentrald_sv2_auto_fallback",
                "Auto mode temporarily mining on the V1 backup instead of the preferred SV2 endpoint (1=fallback)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_sv2_auto_fallback {}\n",
                if state == "auto_fallback" { 1 } else { 0 }
            ));
            if let Some(channel_id) = self.sv2_channel_id {
                family(
                    &mut b,
                    "dcentrald_sv2_channel_id",
                    "SV2 mining channel id assigned by the pool",
                    "gauge",
                );
                b.push_str(&format!("dcentrald_sv2_channel_id {}\n", channel_id));
            }
            if let Some(latency) = self.sv2_handshake_latency_ms {
                family(
                    &mut b,
                    "dcentrald_sv2_handshake_latency_ms",
                    "Noise_NX handshake latency in ms",
                    "gauge",
                );
                b.push_str(&format!("dcentrald_sv2_handshake_latency_ms {}\n", latency));
            }
            if let Some(nonce) = self.sv2_noise_nonce_tx {
                family(
                    &mut b,
                    "dcentrald_sv2_noise_nonce_tx",
                    "Noise TX nonce counter for the SV2 session",
                    "counter",
                );
                b.push_str(&format!("dcentrald_sv2_noise_nonce_tx {}\n", nonce));
            }
            if let Some(nonce) = self.sv2_noise_nonce_rx {
                family(
                    &mut b,
                    "dcentrald_sv2_noise_nonce_rx",
                    "Noise RX nonce counter for the SV2 session",
                    "counter",
                );
                b.push_str(&format!("dcentrald_sv2_noise_nonce_rx {}\n", nonce));
            }
            if let Some(sent) = self.sv2_messages_sent_total {
                family(
                    &mut b,
                    "dcentrald_sv2_messages_sent_total",
                    "SV2 messages sent since daemon start",
                    "counter",
                );
                b.push_str(&format!("dcentrald_sv2_messages_sent_total {}\n", sent));
            }
            if let Some(received) = self.sv2_messages_received_total {
                family(
                    &mut b,
                    "dcentrald_sv2_messages_received_total",
                    "SV2 messages received since daemon start",
                    "counter",
                );
                b.push_str(&format!(
                    "dcentrald_sv2_messages_received_total {}\n",
                    received
                ));
            }
            if let Some(bytes) = self.sv2_bytes_encrypted_total {
                family(
                    &mut b,
                    "dcentrald_sv2_bytes_encrypted_total",
                    "Encrypted bytes sent on the SV2 session",
                    "counter",
                );
                b.push_str(&format!("dcentrald_sv2_bytes_encrypted_total {}\n", bytes));
            }
            if let Some(bytes) = self.sv2_bytes_decrypted_total {
                family(
                    &mut b,
                    "dcentrald_sv2_bytes_decrypted_total",
                    "Encrypted bytes received on the SV2 session",
                    "counter",
                );
                b.push_str(&format!("dcentrald_sv2_bytes_decrypted_total {}\n", bytes));
            }
            if let Some(accepted) = self.sv2_shares_accepted_total {
                family(
                    &mut b,
                    "dcentrald_sv2_shares_accepted_total",
                    "Accepted shares since daemon start while an SV2 session is the active protocol",
                    "counter",
                );
                b.push_str(&format!(
                    "dcentrald_sv2_shares_accepted_total {}\n",
                    accepted
                ));
            }
            if let Some(rejected) = self.sv2_shares_rejected_total {
                family(
                    &mut b,
                    "dcentrald_sv2_shares_rejected_total",
                    "Rejected shares since daemon start while an SV2 session is the active protocol",
                    "counter",
                );
                b.push_str(&format!(
                    "dcentrald_sv2_shares_rejected_total {}\n",
                    rejected
                ));
            }
            if let Some(retry_after) = self.sv2_auto_retry_after_seconds {
                family(
                    &mut b,
                    "dcentrald_sv2_auto_retry_after_seconds",
                    "Auto-mode V1-fallback backoff: seconds before the preferred SV2 endpoint is retried (policy: 1800s base x2 per fallback, 4h cap, +0..=180s deterministic jitter)",
                    "gauge",
                );
                b.push_str(&format!(
                    "dcentrald_sv2_auto_retry_after_seconds {}\n",
                    retry_after
                ));
            }
            if let Some(age) = self.sv2_custom_job_age_seconds {
                family(
                    &mut b,
                    "dcentrald_sv2_custom_job_age_seconds",
                    "Age of the latest SV2 Job-Declaration custom-job bridge event (declared/accepted/rejected)",
                    "gauge",
                );
                b.push_str(&format!(
                    "dcentrald_sv2_custom_job_age_seconds {}\n",
                    age
                ));
            }
        }

        // ---- optional integrations (P2-6) -------------------------------
        // Emit a sample per configured integration. MQTT reflects the active
        // broker session. Webhook reflects an enabled dispatcher with a target.
        if self.mqtt_integration_up.is_some() || self.webhook_integration_up.is_some() {
            family(
                &mut b,
                "dcentrald_integration_up",
                "Optional integration readiness. MQTT tracks live broker connection. Webhook tracks enabled configuration with a target.",
                "gauge",
            );
            if let Some(up) = self.mqtt_integration_up {
                b.push_str(&format!(
                    "dcentrald_integration_up{{kind=\"mqtt\"}} {}\n",
                    if up { 1 } else { 0 }
                ));
            }
            if let Some(up) = self.webhook_integration_up {
                b.push_str(&format!(
                    "dcentrald_integration_up{{kind=\"webhook\"}} {}\n",
                    if up { 1 } else { 0 }
                ));
            }
        }

        // ---- autotuner (W9/W15 silicon telemetry — fleet/Grafana parity) ---
        // The subsystem-enabled gauge is always emitted (0/1); the detail
        // families stay out of the exposition until there is real data (same
        // "never a fabricated 0" rule as the 15m/24h hashrate families).
        family(
            &mut b,
            "dcentrald_autotuner_enabled",
            "Autotuner enabled (1=enabled, 0=disabled)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_autotuner_enabled {}\n",
            if self.autotuner_enabled { 1 } else { 0 }
        ));
        if let Some(pct) = self.autotuner_percent_complete {
            family(
                &mut b,
                "dcentrald_autotuner_percent_complete",
                "Autotuner convergence progress (0-100)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_autotuner_percent_complete {:.1}\n",
                pct
            ));
        }
        if let Some(n) = self.autotuner_active_chips {
            family(
                &mut b,
                "dcentrald_autotuner_active_chips",
                "Chips currently being tuned",
                "gauge",
            );
            b.push_str(&format!("dcentrald_autotuner_active_chips {}\n", n));
        }
        if let Some(n) = self.autotuner_total_chips {
            family(
                &mut b,
                "dcentrald_autotuner_total_chips",
                "Total chips the autotuner is managing",
                "gauge",
            );
            b.push_str(&format!("dcentrald_autotuner_total_chips {}\n", n));
        }
        if let Some(grades) = self.silicon_grade_counts {
            family(
                &mut b,
                "dcentrald_silicon_grade_chips",
                "Effective silicon-grade chip counts (autotuner-measured). PURE TELEMETRY: absent until characterized.",
                "gauge",
            );
            for (label, count) in [
                ("a", grades[0]),
                ("b", grades[1]),
                ("c", grades[2]),
                ("d", grades[3]),
            ] {
                b.push_str(&format!(
                    "dcentrald_silicon_grade_chips{{grade=\"{}\"}} {}\n",
                    label, count
                ));
            }
        }

        // ---- thermal supervisor (Wave-G — diagnostic uniformity signal) ---
        family(
            &mut b,
            "dcentrald_thermal_supervisor_enabled",
            "Thermal supervisor enabled (1=enabled, 0=disabled)",
            "gauge",
        );
        b.push_str(&format!(
            "dcentrald_thermal_supervisor_enabled {}\n",
            if self.thermal_supervisor_enabled {
                1
            } else {
                0
            }
        ));
        if let Some(worst) = self.chip_imbalance_worst_c {
            family(
                &mut b,
                "dcentrald_chip_imbalance_worst_celsius",
                "Worst inter-chip temperature spread across boards in Celsius (DIAGNOSTIC — never a control input)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_chip_imbalance_worst_celsius {:.1}\n",
                worst
            ));
        }
        if let Some(thr) = self.chip_imbalance_threshold_c {
            family(
                &mut b,
                "dcentrald_chip_imbalance_threshold_celsius",
                "Inter-chip imbalance flag threshold in Celsius",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_chip_imbalance_threshold_celsius {:.1}\n",
                thr
            ));
        }
        // The flagged gauge is only meaningful while the supervisor is running.
        if self.thermal_supervisor_enabled {
            family(
                &mut b,
                "dcentrald_chip_imbalance_flagged",
                "Any board's inter-chip spread exceeded the diagnostic threshold (1=flagged, 0=ok)",
                "gauge",
            );
            b.push_str(&format!(
                "dcentrald_chip_imbalance_flagged {}\n",
                if self.chip_imbalance_flagged { 1 } else { 0 }
            ));
        }

        // S4-1: coerce non-finite float values to the Prometheus-legal tokens
        // `+Inf`/`-Inf` (`{}` / `{:.N}` render a non-finite f64 as `inf`/`-inf`,
        // which the exposition format REJECTS; `NaN` is already valid). One
        // non-finite reading (e.g. an unguarded `pool_difficulty`) would otherwise
        // make the WHOLE scrape unparseable. Every metric value is rendered as
        // ` <value>\n`, so coercing that exact pattern never matches a label value
        // (inside `{}`) or HELP/TYPE text. Mirrors the ESP metrics_render fix (ES-4).
        b.replace(" inf\n", " +Inf\n").replace(" -inf\n", " -Inf\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_snapshot() -> PrometheusSnapshot {
        PrometheusSnapshot {
            firmware_version: "0.6.0".into(),
            chip_model: "BM1362".into(),
            chip_model_source: "hardware_info.chip_type".into(),
            mode: "standard".into(),
            hashrate_ghs: 104_250.5,
            hashrate_5s_ghs: 103_900.0,
            hashrate_15m_ghs: Some(104_000.0),
            hashrate_24h_ghs: Some(103_500.0),
            board_watts: 3210.0,
            wall_watts: 3450.0,
            efficiency_jth: 33.1,
            btu_h: 11_771.0,
            power_live_available: true,
            power_modeled: false,
            power_source: "pmbus".into(),
            power_source_detail: "pmbus_measured".into(),
            shares_accepted: 40,
            shares_rejected: 1,
            pool_connected: true,
            pool_connecting: false,
            pool_difficulty: 512.0,
            pool_latency_ms: 42,
            uptime_seconds: 7_800,
            chains: vec![
                ChainMetric {
                    id: 0,
                    chips: 110,
                    frequency_mhz: 525,
                    voltage_mv: 13_700,
                    temp_c: 49.5,
                    temp_source: Some("board_sensor".into()),
                    hashrate_ghs: 52_000.0,
                    hashrate_source: Some("per_chain".into()),
                    errors: 3,
                },
                ChainMetric {
                    id: 1,
                    chips: 108,
                    frequency_mhz: 525,
                    voltage_mv: 13_700,
                    temp_c: 50.2,
                    temp_source: Some("board_sensor".into()),
                    hashrate_ghs: 52_250.5,
                    hashrate_source: Some("per_chain".into()),
                    errors: 7,
                },
            ],
            serial_endpoints: Vec::new(),
            chains_scope: None,
            fans: vec![
                FanMetric {
                    id: 0,
                    rpm: 1260,
                    pwm_percent: 30,
                },
                FanMetric {
                    id: 1,
                    rpm: 0,
                    pwm_percent: 30,
                },
            ],
            //  P5 fixture: one genuine register-model PSU sample. The
            // source label mirrors the provenance vocabulary the daemon-side
            // publisher would set; a scrape can distinguish it from any
            // future derived-estimate source.
            psu_temps: vec![PsuTempMetric {
                sensor: "1".into(),
                temp_c: 41.5,
                source: "psu_register_model".into(),
            }],
            autotuner_enabled: true,
            autotuner_percent_complete: Some(87.5),
            autotuner_active_chips: Some(12),
            autotuner_total_chips: Some(218),
            silicon_grade_counts: Some([180, 28, 8, 2]),
            thermal_supervisor_enabled: true,
            chip_imbalance_worst_c: Some(4.5),
            chip_imbalance_threshold_c: Some(8.0),
            chip_imbalance_flagged: false,
            // OBS-1/OBS-2: build_prometheus_snapshot masks the worker (wallet)
            // + sanitizes the pool URL BEFORE they reach these labels, so the
            // exposition only ever carries the masked/sanitized forms. Fixture
            // uses the masked worker form (mask_wallet `<first6>…<last4>`).
            pool_label: "stratum+tcp://pool.example.com:3333".into(),
            worker_label: "bc1qex\u{2026}rig1".into(),
            donation_active: true,
            donation_metrics: None,
            chain_tag_ledger: None,
            //  F8 fixture: a live SV2 session (up) with a fresh custom
            // job. Auto-mode fallback is NOT active (session is up), so the
            // retry gauge is None and must be omitted from the exposition.
            sv2_session_state: Some("up".into()),
            sv2_channel_id: Some(7),
            sv2_handshake_latency_ms: Some(42),
            sv2_noise_nonce_tx: Some(101),
            sv2_noise_nonce_rx: Some(202),
            sv2_messages_sent_total: Some(11),
            sv2_messages_received_total: Some(22),
            sv2_bytes_encrypted_total: Some(3_000),
            sv2_bytes_decrypted_total: Some(4_000),
            sv2_shares_accepted_total: Some(40),
            sv2_shares_rejected_total: Some(1),
            sv2_auto_retry_after_seconds: None,
            sv2_custom_job_age_seconds: Some(60),
            mqtt_integration_up: Some(true),
            webhook_integration_up: Some(false),
        }
    }

    /// Minimal Prometheus exposition validator: every non-comment,
    /// non-blank line must be `<metric>[{labels}] <value>` and there must
    /// be a preceding `# TYPE <metric> ...` for that family. Every
    /// `# HELP` must be paired with a `# TYPE` for the same name. Returns
    /// the set of declared metric families.
    fn assert_parseable(text: &str) -> std::collections::BTreeSet<String> {
        use std::collections::{BTreeMap, BTreeSet};
        let mut help: BTreeMap<String, ()> = BTreeMap::new();
        let mut types: BTreeMap<String, String> = BTreeMap::new();
        let mut declared: BTreeSet<String> = BTreeSet::new();

        assert!(text.ends_with('\n'), "exposition must end with newline");

        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let name = rest.split(' ').next().expect("HELP needs a name");
                assert!(!name.is_empty(), "empty HELP metric name");
                help.insert(name.to_string(), ());
                continue;
            }
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut it = rest.splitn(2, ' ');
                let name = it.next().expect("TYPE needs a name").to_string();
                let kind = it.next().expect("TYPE needs a kind").to_string();
                assert!(
                    matches!(
                        kind.as_str(),
                        "gauge" | "counter" | "histogram" | "summary" | "untyped"
                    ),
                    "bad TYPE kind: {kind:?}"
                );
                types.insert(name.clone(), kind);
                declared.insert(name);
                continue;
            }
            assert!(!line.starts_with('#'), "unexpected comment line: {line:?}");
            // Sample line: metric[{labels}] value
            let (metric_part, value_part) =
                line.rsplit_once(' ').expect("sample must be 'name value'");
            let metric_name = metric_part
                .split_once('{')
                .map(|(n, _)| n)
                .unwrap_or(metric_part);
            assert!(
                types.contains_key(metric_name),
                "sample {metric_name:?} has no preceding # TYPE (line {line:?})"
            );
            // Value must parse as f64 (Prometheus numeric sample).
            value_part
                .parse::<f64>()
                .unwrap_or_else(|_| panic!("non-numeric sample value: {line:?}"));
            // If labels are present, the brace section must be balanced.
            if let Some((_, lbl)) = metric_part.split_once('{') {
                assert!(lbl.ends_with('}'), "unterminated label set: {line:?}");
            }
        }

        // Every HELP must have a matching TYPE and vice-versa.
        for k in help.keys() {
            assert!(types.contains_key(k), "HELP without TYPE: {k}");
        }
        for k in types.keys() {
            assert!(help.contains_key(k), "TYPE without HELP: {k}");
        }
        declared
    }

    #[test]
    fn exposition_is_parseable_and_well_formed() {
        let txt = full_snapshot().to_exposition();
        let families = assert_parseable(&txt);
        // Spot-check the headline families exist.
        for must in [
            "dcentrald_info",
            "dcentrald_hashrate_ghs",
            "dcentrald_hashrate_5s_ghs",
            "dcentrald_hashrate_15m_ghs",
            "dcentrald_hashrate_24h_ghs",
            "dcentrald_power_live_available",
            "dcentrald_power_watts",
            "dcentrald_wall_watts",
            "dcentrald_efficiency_jth",
            "dcentrald_btu_h",
            "dcentrald_temp_c",
            "dcentrald_chain_hashrate_ghs",
            "dcentrald_chain_chips",
            "dcentrald_chain_frequency_mhz",
            "dcentrald_chain_voltage_mv",
            "dcentrald_chain_errors_total",
            "dcentrald_hw_errors_total",
            "dcentrald_hw_error_rate",
            "dcentrald_fan_rpm",
            "dcentrald_fan_pwm",
            "dcentrald_shares_accepted_total",
            "dcentrald_shares_rejected_total",
            "dcentrald_pool_connected",
            "dcentrald_pool_connecting",
            "dcentrald_pool_difficulty",
            "dcentrald_pool_latency_ms",
            "dcentrald_uptime_seconds",
        ] {
            assert!(families.contains(must), "missing metric family: {must}");
        }
        // HLA-9: the pool latency gauge renders the snapshot value verbatim.
        assert!(
            txt.contains("dcentrald_pool_latency_ms 42\n"),
            "pool latency gauge must render the measured value"
        );
    }

    #[test]
    fn optional_avg_hashrate_omitted_when_absent() {
        let mut s = full_snapshot();
        s.hashrate_15m_ghs = None;
        s.hashrate_24h_ghs = None;
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_hashrate_15m_ghs"));
        assert!(!txt.contains("dcentrald_hashrate_24h_ghs"));
        // The mandatory ones still present.
        assert!(txt.contains("dcentrald_hashrate_ghs "));
    }

    #[test]
    fn non_finite_float_renders_as_valid_prometheus_inf() {
        // S4-1: a non-finite pool_difficulty must render as `+Inf`/`-Inf` (the
        // exposition format rejects bare `inf`/`-inf`), so one bad reading can't
        // make the whole scrape unparseable.
        let mut s = full_snapshot();
        s.pool_difficulty = f64::INFINITY;
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(
            txt.contains("dcentrald_pool_difficulty +Inf\n"),
            "positive inf must render as +Inf: {txt}"
        );
        assert!(!txt.contains(" inf\n"), "no bare inf may remain: {txt}");

        let mut s2 = full_snapshot();
        s2.pool_difficulty = f64::NEG_INFINITY;
        let txt2 = s2.to_exposition();
        assert_parseable(&txt2);
        assert!(
            txt2.contains("dcentrald_pool_difficulty -Inf\n"),
            "negative inf must render as -Inf: {txt2}"
        );
        assert!(!txt2.contains(" -inf\n"), "no bare -inf may remain: {txt2}");
    }

    #[test]
    fn power_families_omitted_when_live_power_unavailable() {
        let mut s = full_snapshot();
        s.power_live_available = false;
        s.power_modeled = true;
        s.power_source = "static_model_fallback".into();
        s.power_source_detail = "static_power_fallback_from_miner_state".into();
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);

        assert!(families.contains("dcentrald_power_live_available"));
        assert!(!families.contains("dcentrald_power_watts"));
        assert!(!families.contains("dcentrald_wall_watts"));
        assert!(!families.contains("dcentrald_efficiency_jth"));
        assert!(!families.contains("dcentrald_btu_h"));
        assert!(txt.contains(
            "dcentrald_power_live_available{source=\"static_model_fallback\",source_detail=\"static_power_fallback_from_miner_state\",modeled=\"true\"} 0"
        ));
    }

    #[test]
    fn per_chain_and_per_fan_labels_emitted() {
        let txt = full_snapshot().to_exposition();
        assert!(txt.contains("dcentrald_temp_c{chain=\"0\"} 49.5"));
        assert!(txt.contains("dcentrald_temp_c{chain=\"1\"} 50.2"));
        assert!(txt.contains("dcentrald_chain_chips{chain=\"0\"} 110"));
        assert!(txt.contains("dcentrald_fan_rpm{fan=\"0\"} 1260"));
        assert!(txt.contains("dcentrald_fan_rpm{fan=\"1\"} 0"));
        assert!(txt.contains("dcentrald_fan_pwm{fan=\"0\"} 30"));
    }

    // ──  H5: nulls-never-zeros + provenance on the per-chain families ──

    #[test]
    fn chain_with_no_temperature_is_omitted_never_zero() {
        // Silent-sensor S9-class shape: temp 0.0 with no source on chain 1
        // — its `dcentrald_temp_c` sample must be absent, and the family
        // stays declared because chain 0 has real data.
        let mut s = full_snapshot();
        s.chains[1].temp_c = 0.0;
        s.chains[1].temp_source = None;
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);
        assert!(families.contains("dcentrald_temp_c"));
        assert!(txt.contains("dcentrald_temp_c{chain=\"0\"} 49.5"));
        assert!(
            !txt.contains("dcentrald_temp_c{chain=\"1\"}"),
            "a chain with no temperature data must have no sample: {txt}"
        );
    }

    #[test]
    fn temp_family_omitted_entirely_when_no_chain_has_temperature() {
        let mut s = full_snapshot();
        for c in &mut s.chains {
            c.temp_c = 0.0;
            c.temp_source = None;
        }
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(
            !txt.contains("dcentrald_temp_c"),
            "the temp family must vanish when no chain has data: {txt}"
        );
        // Sibling per-chain families stay.
        assert!(txt.contains("dcentrald_chain_hashrate_ghs{chain=\"0\"}"));
    }

    // ── wave 9 P5: PSU temperature family (absent-never-zero) ──────────

    #[test]
    fn psu_temp_family_emitted_with_sensor_and_source_labels() {
        let txt = full_snapshot().to_exposition();
        let families = assert_parseable(&txt);
        assert!(
            families.contains("dcentrald_psu_temp_c"),
            "missing PSU temp family: {txt}"
        );
        assert!(txt.contains(
            "dcentrald_psu_temp_c{sensor=\"1\",source=\"psu_register_model\"} 41.5"
        ));
    }

    #[test]
    fn psu_temp_family_omitted_entirely_when_no_psu_sample_exists() {
        // The honest production state today: no platform driver decodes a
        // PSU temperature yet, so the family must be ABSENT from the
        // exposition — never a fabricated 0 °C sample.
        let mut s = full_snapshot();
        s.psu_temps.clear();
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);
        assert!(!families.contains("dcentrald_psu_temp_c"));
        assert!(
            !txt.contains("dcentrald_psu_temp_c"),
            "PSU temp family must vanish without genuine samples: {txt}"
        );
        // Default (cold daemon) snapshot: same absence.
        let cold = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&cold);
        assert!(!cold.contains("dcentrald_psu_temp_c"));
    }

    #[test]
    fn psu_temp_sensor_and_source_labels_are_escaped() {
        let mut s = full_snapshot();
        s.psu_temps = vec![PsuTempMetric {
            sensor: "sensor \"1\"\n".into(),
            temp_c: 40.0,
            source: "weird\\source".into(),
        }];
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("sensor=\"sensor \\\"1\\\"\\n\""));
        assert!(txt.contains("source=\"weird\\\\source\""));
    }

    #[test]
    fn legacy_snapshot_wire_defaults_psu_temps_to_empty() {
        // Older daemon JSON (pre-P5) carries no psu_temps field: serde must
        // decode it to an empty Vec, and the wire form of an empty list is
        // skipped entirely (same shape discipline as serial_endpoints).
        let snapshot = full_snapshot();
        let mut wire = serde_json::to_value(&snapshot).expect("serialize snapshot");
        assert!(wire.get("psu_temps").is_some());
        wire.as_object_mut()
            .expect("snapshot serializes to an object")
            .remove("psu_temps");
        let decoded: PrometheusSnapshot =
            serde_json::from_value(wire).expect("deserialize legacy snapshot");
        assert!(decoded.psu_temps.is_empty());
        assert!(!decoded.to_exposition().contains("dcentrald_psu_temp_c"));
    }

    #[test]
    fn chain_hashrate_source_info_family_is_additive_and_tagged() {
        let mut s = full_snapshot();
        s.chains[0].hashrate_source = Some("derived_topline_split".into());
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);
        assert!(families.contains("dcentrald_chain_hashrate_source_info"));
        assert!(txt.contains(
            "dcentrald_chain_hashrate_source_info{chain=\"0\",source=\"derived_topline_split\"} 1"
        ));
        assert!(txt.contains(
            "dcentrald_chain_hashrate_source_info{chain=\"1\",source=\"per_chain\"} 1"
        ));
        // The value series shape is unchanged (no extra labels).
        assert!(txt.contains("dcentrald_chain_hashrate_ghs{chain=\"0\"} 52000.00"));
    }

    #[test]
    fn legacy_chain_metric_without_sources_deserializes() {
        // Serde-default keeps older snapshots (and older daemon JSON)
        // decodable: missing temp_source/hashrate_source default to None.
        let legacy = r#"{
            "id": 3, "chips": 63, "frequency_mhz": 525, "voltage_mv": 1370,
            "temp_c": 60.0, "hashrate_ghs": 400.5, "errors": 1
        }"#;
        let c: ChainMetric = serde_json::from_str(legacy).expect("legacy ChainMetric decodes");
        assert_eq!(c.temp_source, None);
        assert_eq!(c.hashrate_source, None);
        // A positive temp with no tag renders as a real sample (legacy
        // shape — treated as a board-sensor-class reading).
        let s = PrometheusSnapshot {
            chains: vec![c],
            ..full_snapshot()
        };
        let txt = s.to_exposition();
        assert!(txt.contains("dcentrald_temp_c{chain=\"3\"} 60.0"));
        assert!(!txt.contains("dcentrald_chain_hashrate_source_info"));
    }

    #[test]
    fn hw_error_rate_is_fraction_over_total_work() {
        let txt = full_snapshot().to_exposition();
        // errors 3+7=10; accepted 40; rejected 1 => 10 / 51 = 0.196078
        assert!(
            txt.contains("dcentrald_hw_errors_total 10"),
            "exposition: {txt}"
        );
        assert!(
            txt.contains("dcentrald_hw_error_rate 0.196078"),
            "exposition: {txt}"
        );
    }

    #[test]
    fn hw_error_rate_zero_when_no_work_yet() {
        let mut s = full_snapshot();
        s.shares_accepted = 0;
        s.shares_rejected = 0;
        s.chains.iter_mut().for_each(|c| c.errors = 0);
        let txt = s.to_exposition();
        assert!(txt.contains("dcentrald_hw_error_rate 0.000000"));
    }

    // ── hw_error_percent: the single-source helper (Device Hardware% +
    //    dcentrald_hw_error_rate) ──────────────────────────────────────────

    #[test]
    fn hw_error_percent_is_errors_over_total_work_times_100() {
        // 10 errors out of (40 accepted + 1 rejected + 10 errors) = 51 work
        // units => 10/51*100 ≈ 19.6078 %. This is the CGMiner Device Hardware%
        // value; the Prometheus gauge is the same number / 100.
        let pct = hw_error_percent(10, 40, 1);
        assert!((pct - 19.607_843).abs() < 1e-5, "got {pct}");
        // Cross-pin: the rate the Prometheus encoder emits is pct/100.
        assert!((pct / 100.0 - 0.196_078).abs() < 1e-6, "rate from {pct}");
    }

    #[test]
    fn hw_error_percent_zero_when_no_work_yet() {
        // No accepted, no rejected, no errors => 0.0, and crucially NO
        // divide-by-zero. A fresh miner is honestly "0% errors".
        assert_eq!(hw_error_percent(0, 0, 0), 0.0);
    }

    #[test]
    fn hw_error_percent_zero_for_healthy_miner_with_real_work() {
        // 100 accepted shares, no rejects, no hardware errors => a genuine
        // 0.0% — this is the honest "perfect board health" case, and it must
        // be indistinguishable from a real measured 0, because it IS one.
        assert_eq!(hw_error_percent(0, 100, 0), 0.0);
    }

    #[test]
    fn hw_error_percent_high_error_case_and_full_error_bound() {
        // Mostly-broken board: 90 errors vs 10 accepted => 90/100*100 = 90%.
        let pct = hw_error_percent(90, 10, 0);
        assert!((pct - 90.0).abs() < 1e-9, "got {pct}");
        // All work is hardware error => exactly 100%, never above.
        assert!((hw_error_percent(5, 0, 0) - 100.0).abs() < 1e-9);
        // Some rejects too: 20 err / (70 acc + 10 rej + 20 err = 100) = 20%.
        assert!((hw_error_percent(20, 70, 10) - 20.0).abs() < 1e-9);
    }

    #[test]
    fn autotuner_and_thermal_families_emitted_when_present() {
        // W17 fleet/Grafana parity: the W9/W15 autotuner-silicon + Wave-G
        // chip-imbalance telemetry must appear in the exposition when present.
        let txt = full_snapshot().to_exposition();
        let families = assert_parseable(&txt);
        for must in [
            "dcentrald_autotuner_enabled",
            "dcentrald_autotuner_percent_complete",
            "dcentrald_autotuner_active_chips",
            "dcentrald_autotuner_total_chips",
            "dcentrald_silicon_grade_chips",
            "dcentrald_thermal_supervisor_enabled",
            "dcentrald_chip_imbalance_worst_celsius",
            "dcentrald_chip_imbalance_threshold_celsius",
            "dcentrald_chip_imbalance_flagged",
        ] {
            assert!(families.contains(must), "missing metric family: {must}");
        }
        assert!(txt.contains("dcentrald_autotuner_enabled 1"));
        assert!(txt.contains("dcentrald_autotuner_percent_complete 87.5"));
        assert!(txt.contains("dcentrald_silicon_grade_chips{grade=\"a\"} 180"));
        assert!(txt.contains("dcentrald_silicon_grade_chips{grade=\"d\"} 2"));
        assert!(txt.contains("dcentrald_chip_imbalance_worst_celsius 4.5"));
        assert!(txt.contains("dcentrald_chip_imbalance_threshold_celsius 8.0"));
        assert!(txt.contains("dcentrald_chip_imbalance_flagged 0"));
    }

    #[test]
    fn autotuner_and_thermal_detail_omitted_when_absent() {
        // Defaults: subsystems disabled, no telemetry. The detail families
        // (incl. the silicon grade distribution) must be ABSENT — never a
        // fabricated all-zero / all-grade-A distribution — while the two
        // subsystem `*_enabled` gauges are still emitted (0). The flagged
        // gauge is suppressed because the supervisor is disabled.
        let txt = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("dcentrald_autotuner_enabled 0"));
        assert!(txt.contains("dcentrald_thermal_supervisor_enabled 0"));
        assert!(!txt.contains("dcentrald_silicon_grade_chips"));
        assert!(!txt.contains("dcentrald_autotuner_percent_complete"));
        assert!(!txt.contains("dcentrald_autotuner_active_chips"));
        assert!(!txt.contains("dcentrald_chip_imbalance_worst_celsius"));
        assert!(!txt.contains("dcentrald_chip_imbalance_flagged"));
    }

    // -------------------------------------------------------------------
    // Donation-observability lane (wave 11).
    // -------------------------------------------------------------------

    #[test]
    fn donation_metrics_families_emitted_when_present() {
        // With a real DonationMetricsUpdated-backed snapshot, every
        // dcentrald_donation_* detail family must render with its value
        // (and the phase gauge must carry the phase label).
        let mut s = PrometheusSnapshot::default();
        s.donation_active = true;
        s.donation_metrics = Some(DonationMetricsMetric {
            enabled: true,
            percent: 2.0,
            phase: "user".to_string(),
            windows: 17,
            donated_time_s: 1224,
            shares_submitted: 5,
            shares_accepted: 4,
            shares_rejected: 1,
            user_to_donation_switches: 17,
            donation_to_user_switches: 17,
            transitions_total: 34,
            fallback_switches: 2,
            on_fallback: false,
        });
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("dcentrald_donation_active 1"));
        assert!(txt.contains("dcentrald_donation_enabled 1"));
        assert!(txt.contains("dcentrald_donation_percent 2.00"));
        assert!(txt.contains("dcentrald_donation_phase_info{phase=\"user\"} 1"));
        assert!(txt.contains("dcentrald_donation_windows_total 17"));
        assert!(txt.contains("dcentrald_donation_seconds_total 1224"));
        assert!(txt.contains("dcentrald_donation_shares_submitted_total 5"));
        assert!(txt.contains("dcentrald_donation_shares_accepted_total 4"));
        assert!(txt.contains("dcentrald_donation_shares_rejected_total 1"));
        assert!(txt.contains("dcentrald_donation_phase_transitions_total 34"));
        assert!(txt.contains("dcentrald_donation_user_to_donation_switches_total 17"));
        assert!(txt.contains("dcentrald_donation_donation_to_user_switches_total 17"));
        assert!(txt.contains("dcentrald_donation_fallback_switches_total 2"));
        assert!(txt.contains("dcentrald_donation_on_fallback 0"));
    }

    #[test]
    fn donation_metrics_detail_omitted_before_first_event() {
        // Honest None: no DonationMetricsUpdated observed yet — the whole
        // detail family set is ABSENT (never a fabricated 0), while the
        // pre-existing dcentrald_donation_active gauge still renders.
        let txt = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("dcentrald_donation_active 0"));
        assert!(!txt.contains("dcentrald_donation_enabled"));
        assert!(!txt.contains("dcentrald_donation_phase_info"));
        assert!(!txt.contains("dcentrald_donation_windows_total"));
        assert!(!txt.contains("dcentrald_donation_seconds_total"));
        assert!(!txt.contains("dcentrald_donation_shares_submitted_total"));
        assert!(!txt.contains("dcentrald_donation_fallback_switches_total"));
        assert!(!txt.contains("dcentrald_donation_on_fallback"));
    }

    #[test]
    fn donation_metrics_empty_phase_renders_unknown_label() {
        // A never-seeded snapshot (empty phase string) must not emit an empty
        // Prometheus label value.
        let mut s = PrometheusSnapshot::default();
        s.donation_metrics = Some(DonationMetricsMetric {
            phase: String::new(),
            ..DonationMetricsMetric::default()
        });
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("dcentrald_donation_phase_info{phase=\"unknown\"} 1"));
    }

    // -------------------------------------------------------------------
    // Chain-observability lane (wave 12).
    // -------------------------------------------------------------------

    #[test]
    fn chain_tag_families_emitted_when_present() {
        // With a real mining-runtime-backed ledger snapshot, every
        // dcentrald_chain_tag_* family must render with its labels and
        // values. FAMILY-NAME PIN: these are the operator/fleet contract
        // (docs/CHAIN_OBSERVABILITY.md); rename only in the same commit.
        let mut s = PrometheusSnapshot::default();
        s.chain_tag_ledger = Some(ChainTagLedgerMetric {
            paths: vec![
                ChainTagPathMetric {
                    path: "native_multi_uart".to_string(),
                    tagged: 4102,
                    tagged_by_slot: [1368, 1367, 1367, 0],
                    slot0_degenerate: 1368,
                    not_taggable: 3,
                    refused: 0,
                },
                ChainTagPathMetric {
                    path: "am2_dual_chain".to_string(),
                    tagged: 0,
                    tagged_by_slot: [0; 4],
                    slot0_degenerate: 0,
                    not_taggable: 0,
                    refused: 0,
                },
            ],
            retag_by_generation: vec![
                ChainTagGenerationMetric {
                    generation: "BM1362".to_string(),
                    tagged: 0,
                },
                ChainTagGenerationMetric {
                    generation: "BM1366".to_string(),
                    tagged: 4102,
                },
                ChainTagGenerationMetric {
                    generation: "BM1368".to_string(),
                    tagged: 0,
                },
                ChainTagGenerationMetric {
                    generation: "BM1370".to_string(),
                    tagged: 0,
                },
            ],
            checks: 997,
            matched: 995,
            mismatched: 1,
            out_of_range: 1,
        });
        let txt = s.to_exposition();
        assert_parseable(&txt);
        // Law descriptor info family (share gate + mismatch policy labels).
        assert!(txt.contains(
            "dcentrald_chain_tag_law_info{share_gate=\"full_header_validation_only\",mismatch_policy=\"hw_error_accounting_never_share_gate\"} 1"
        ));
        // Producer derivation counters, per path.
        assert!(txt.contains("dcentrald_chain_tag_retag_bodies_total{path=\"native_multi_uart\"} 4102"));
        assert!(txt.contains("dcentrald_chain_tag_retag_bodies_total{path=\"am2_dual_chain\"} 0"));
        assert!(txt.contains(
            "dcentrald_chain_tag_retag_slot0_degenerate_total{path=\"native_multi_uart\"} 1368"
        ));
        assert!(txt.contains("dcentrald_chain_tag_not_taggable_bodies_total{path=\"native_multi_uart\"} 3"));
        assert!(txt.contains("dcentrald_chain_tag_refused_bodies_total{path=\"native_multi_uart\"} 0"));
        // Per-slot identity.
        assert!(txt.contains("dcentrald_chain_tag_slot_bodies_total{path=\"native_multi_uart\",slot=\"0\"} 1368"));
        assert!(txt.contains("dcentrald_chain_tag_slot_bodies_total{path=\"native_multi_uart\",slot=\"1\"} 1367"));
        assert!(txt.contains("dcentrald_chain_tag_slot_bodies_total{path=\"native_multi_uart\",slot=\"3\"} 0"));
        // Per-chip-family retag counts.
        assert!(txt.contains("dcentrald_chain_tag_retag_generation_total{generation=\"BM1366\"} 4102"));
        assert!(txt.contains("dcentrald_chain_tag_retag_generation_total{generation=\"BM1362\"} 0"));
        // Consumer cross-check verdicts (mismatch = HW-error accounting).
        assert!(txt.contains("dcentrald_chain_tag_checks_total 997"));
        assert!(txt.contains("dcentrald_chain_tag_matched_total 995"));
        assert!(txt.contains("dcentrald_chain_tag_mismatched_total 1"));
        assert!(txt.contains("dcentrald_chain_tag_out_of_range_total 1"));
    }

    #[test]
    fn chain_tag_families_omitted_before_first_publish() {
        // Honest None: no mining-loop publish yet — the whole family set is
        // ABSENT (never a fabricated 0).
        let txt = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_chain_tag_"));
    }

    #[test]
    fn partial_telemetry_present_emits_enabled_and_flag_but_omits_missing_detail() {
        // Production-likely state: subsystems ENABLED but their measured
        // detail not available yet (autotuner running before characterization;
        // thermal supervisor running before 2 valid chip sensors are read).
        // The `*_enabled` + `*_flagged` gauges (gated on enabled) must emit,
        // while the Option-backed measured families stay OMITTED (never a
        // fabricated 0 / grade distribution).
        let mut s = full_snapshot();
        s.silicon_grade_counts = None; // autotuner on, not yet characterized
        s.chip_imbalance_worst_c = None; // supervisor on, < 2 chip sensors read
        let txt = s.to_exposition();
        assert_parseable(&txt);
        // enabled + flagged (gated on supervisor enabled) present:
        assert!(txt.contains("dcentrald_autotuner_enabled 1"));
        assert!(txt.contains("dcentrald_thermal_supervisor_enabled 1"));
        assert!(txt.contains("dcentrald_chip_imbalance_flagged 0"));
        // measured detail omitted (not fabricated):
        assert!(!txt.contains("dcentrald_silicon_grade_chips"));
        assert!(!txt.contains("dcentrald_chip_imbalance_worst_celsius"));
        // threshold is a static config value, still present while enabled:
        assert!(txt.contains("dcentrald_chip_imbalance_threshold_celsius"));
    }

    #[test]
    fn p2_6_per_pool_share_counters_and_donation_and_integration_emitted() {
        // P2-6 §4.C: per-{pool,worker} share counters, the donation-active
        // gauge, and the per-kind integration_up gauge must all appear and be
        // well-formed when populated.
        let txt = full_snapshot().to_exposition();
        let families = assert_parseable(&txt);
        for must in [
            "dcentrald_pool_shares_accepted_total",
            "dcentrald_pool_shares_rejected_total",
            "dcentrald_donation_active",
            "dcentrald_integration_up",
        ] {
            assert!(families.contains(must), "missing metric family: {must}");
        }
        // Labeled per-pool counters carry BOTH the pool and worker labels and
        // mirror the global totals (accepted 40 / rejected 1).
        assert!(txt.contains(
            "dcentrald_pool_shares_accepted_total{pool=\"stratum+tcp://pool.example.com:3333\",worker=\"bc1qex\u{2026}rig1\"} 40"
        ));
        assert!(txt.contains(
            "dcentrald_pool_shares_rejected_total{pool=\"stratum+tcp://pool.example.com:3333\",worker=\"bc1qex\u{2026}rig1\"} 1"
        ));
        // OBS-1 regression: a raw bech32-style wallet must never reach the
        // exposition — the worker label is masked upstream.
        assert!(!txt.contains("bc1qexampleworker"));
        // Donation active => 1.
        assert!(txt.contains("dcentrald_donation_active 1"));
        // mqtt up=Some(true) => 1; webhook up=Some(false) => 0; both present.
        assert!(txt.contains("dcentrald_integration_up{kind=\"mqtt\"} 1"));
        assert!(txt.contains("dcentrald_integration_up{kind=\"webhook\"} 0"));
    }

    #[test]
    fn p2_6_per_pool_counters_omitted_without_pool_label() {
        // No configured pool => no fabricated empty-label series. The global
        // unlabeled counters still publish.
        let mut s = full_snapshot();
        s.pool_label = String::new();
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_pool_shares_accepted_total"));
        assert!(!txt.contains("dcentrald_pool_shares_rejected_total"));
        // Global totals remain.
        assert!(txt.contains("dcentrald_shares_accepted_total 40"));
        assert!(txt.contains("dcentrald_shares_rejected_total 1"));
    }

    #[test]
    fn p2_6_integration_family_omitted_when_no_integration_configured() {
        // Both integrations None (not configured) => the whole
        // `dcentrald_integration_up` family is omitted (no fabricated 0 for an
        // integration the operator never set up). Donation gauge always emits.
        let mut s = full_snapshot();
        s.mqtt_integration_up = None;
        s.webhook_integration_up = None;
        s.donation_active = false;
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_integration_up"));
        assert!(txt.contains("dcentrald_donation_active 0"));
    }

    #[test]
    fn p2_6_integration_family_emits_only_configured_kinds() {
        // Only webhook configured => only the webhook sample appears; the mqtt
        // kind is absent (None omitted).
        let mut s = full_snapshot();
        s.mqtt_integration_up = None;
        s.webhook_integration_up = Some(true);
        let txt = s.to_exposition();
        assert_parseable(&txt);
        assert!(txt.contains("dcentrald_integration_up{kind=\"webhook\"} 1"));
        assert!(!txt.contains("dcentrald_integration_up{kind=\"mqtt\"}"));
    }

    #[test]
    fn p2_6_default_snapshot_omits_pool_and_integration_but_keeps_donation() {
        // The HAL-free default (cold daemon) must stay parseable: no pool label,
        // no integrations, donation gauge present and 0.
        let txt = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_pool_shares_accepted_total"));
        assert!(!txt.contains("dcentrald_integration_up"));
        assert!(txt.contains("dcentrald_donation_active 0"));
    }

    #[test]
    fn label_values_are_escaped() {
        let mut s = full_snapshot();
        s.firmware_version = "0.6.0\"weird\\\nbuild".into();
        let txt = s.to_exposition();
        // Must remain parseable despite the nasty version string.
        assert_parseable(&txt);
        assert!(txt.contains("version=\"0.6.0\\\"weird\\\\\\nbuild\""));
    }

    #[test]
    fn empty_snapshot_still_parseable() {
        let s = PrometheusSnapshot::default();
        let txt = s.to_exposition();
        let fams = assert_parseable(&txt);
        // Even with no chains/fans the scalar families are present.
        assert!(fams.contains("dcentrald_hashrate_ghs"));
        assert!(fams.contains("dcentrald_info"));
        // Default chip model renders as "unknown".
        assert!(txt.contains("model=\"unknown\""));
    }

    #[test]
    fn legacy_snapshot_wire_defaults_and_omits_serial_observability() {
        let snapshot = full_snapshot();
        let mut wire = serde_json::to_value(&snapshot).expect("serialize snapshot");
        assert!(wire.get("serial_endpoints").is_none());
        assert!(wire.get("chains_scope").is_none());

        let decoded: PrometheusSnapshot =
            serde_json::from_value(wire.take()).expect("deserialize legacy snapshot");
        assert!(decoded.serial_endpoints.is_empty());
        assert_eq!(decoded.chains_scope, None);
        assert!(!decoded
            .to_exposition()
            .contains("dcentrald_serial_endpoint_"));
    }

    #[test]
    fn logical_serial_endpoints_are_independent_and_non_physical_metrics() {
        let mut snapshot = full_snapshot();
        snapshot.chains_scope = Some("aggregate_serial_runtime".to_string());
        snapshot.serial_endpoints = vec![
            SerialEndpointMetric {
                logical_path: "/dev/ttyS1".to_string(),
                open_state: "open".to_string(),
                tx_role: "work_tx".to_string(),
                tx_active: true,
                getaddress_responses: 77,
                complete_77_at_work_baud: true,
                work_frames_committed: 11,
                rx_wire_bytes: 1200,
                rx_frames: 9,
                crc_rejected_frames: 2,
                buffered_rx_bytes: 3,
                valid_job_nonce_observations: 4,
                last_frame_rx_age_s: Some(1),
                last_valid_job_nonce_age_s: Some(6),
                parser_state: "synchronized".to_string(),
            },
            SerialEndpointMetric {
                logical_path: "/dev/ttyS2".to_string(),
                open_state: "open".to_string(),
                tx_role: "rx_only".to_string(),
                parser_state: "seeking_header".to_string(),
                ..Default::default()
            },
        ];

        let text = snapshot.to_exposition();
        assert_parseable(&text);
        assert!(text.contains("dcentrald_chains_scope_info{scope=\"aggregate_serial_runtime\"} 1"));
        assert!(text.contains("dcentrald_serial_endpoint_tx_active{logical_path=\"/dev/ttyS1\"} 1"));
        assert!(text.contains("dcentrald_serial_endpoint_tx_active{logical_path=\"/dev/ttyS2\"} 0"));
        assert!(text.contains(
            "dcentrald_serial_endpoint_valid_job_nonce_observations_total{logical_path=\"/dev/ttyS1\"} 4"
        ));
        for line in text
            .lines()
            .filter(|line| line.starts_with("dcentrald_serial_endpoint_"))
        {
            assert!(!line.contains("physical"));
            assert!(!line.contains("slot="));
            assert!(!line.contains("chain="));
            assert!(!line.contains("hashrate"));
            assert!(!line.contains("accepted"));
            assert!(!line.contains("temp"));
            assert!(!line.contains("voltage"));
        }
    }

    #[test]
    fn content_type_constant_matches_version() {
        assert!(CONTENT_TYPE.contains(EXPOSITION_VERSION));
        assert_eq!(EXPOSITION_VERSION, "0.0.4");
    }

    // ── wave6d F8 — SV2 session/reconnect/custom-job families ───────────

    #[test]
    fn sv2_families_emitted_for_live_session() {
        let txt = full_snapshot().to_exposition();
        let families = assert_parseable(&txt);
        for must in [
            "dcentrald_sv2_session_up",
            "dcentrald_sv2_auto_fallback",
            "dcentrald_sv2_channel_id",
            "dcentrald_sv2_handshake_latency_ms",
            "dcentrald_sv2_noise_nonce_tx",
            "dcentrald_sv2_noise_nonce_rx",
            "dcentrald_sv2_messages_sent_total",
            "dcentrald_sv2_messages_received_total",
            "dcentrald_sv2_bytes_encrypted_total",
            "dcentrald_sv2_bytes_decrypted_total",
            "dcentrald_sv2_shares_accepted_total",
            "dcentrald_sv2_shares_rejected_total",
            "dcentrald_sv2_custom_job_age_seconds",
        ] {
            assert!(families.contains(must), "missing SV2 family: {must}");
        }
        assert!(txt.contains("dcentrald_sv2_session_up 1"));
        assert!(txt.contains("dcentrald_sv2_auto_fallback 0"));
        assert!(txt.contains("dcentrald_sv2_channel_id 7"));
        assert!(txt.contains("dcentrald_sv2_handshake_latency_ms 42"));
        assert!(txt.contains("dcentrald_sv2_noise_nonce_tx 101"));
        assert!(txt.contains("dcentrald_sv2_noise_nonce_rx 202"));
        assert!(txt.contains("dcentrald_sv2_messages_sent_total 11"));
        assert!(txt.contains("dcentrald_sv2_messages_received_total 22"));
        assert!(txt.contains("dcentrald_sv2_shares_accepted_total 40"));
        assert!(txt.contains("dcentrald_sv2_shares_rejected_total 1"));
        assert!(txt.contains("dcentrald_sv2_custom_job_age_seconds 60"));
        // Session is UP => no fallback retry gauge is fabricated.
        assert!(!txt.contains("dcentrald_sv2_auto_retry_after_seconds"));
    }

    #[test]
    fn sv2_families_omitted_without_sv2_evidence() {
        // Default snapshot: no session, no fallback event. The whole
        // dcentrald_sv2_* set must be absent (a V1-only daemon is not a
        // fabricated "down" — MinerState cannot distinguish "SV2 configured
        // but down" from "SV2 not configured").
        let txt = PrometheusSnapshot::default().to_exposition();
        assert_parseable(&txt);
        assert!(!txt.contains("dcentrald_sv2_"));
    }

    #[test]
    fn sv2_auto_fallback_state_emits_retry_gauge_and_omits_session_detail() {
        let mut s = full_snapshot();
        s.sv2_session_state = Some("auto_fallback".into());
        s.sv2_channel_id = None;
        s.sv2_handshake_latency_ms = None;
        s.sv2_noise_nonce_tx = None;
        s.sv2_noise_nonce_rx = None;
        s.sv2_messages_sent_total = None;
        s.sv2_messages_received_total = None;
        s.sv2_bytes_encrypted_total = None;
        s.sv2_bytes_decrypted_total = None;
        s.sv2_shares_accepted_total = None;
        s.sv2_shares_rejected_total = None;
        s.sv2_custom_job_age_seconds = None;
        // F5's S8 band: 1800 s base + deterministic URL-derived jitter
        // (45 s x 5 buckets => 1980 s here).
        s.sv2_auto_retry_after_seconds = Some(1980);
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);
        assert!(txt.contains("dcentrald_sv2_session_up 0"));
        assert!(txt.contains("dcentrald_sv2_auto_fallback 1"));
        assert!(
            families.contains("dcentrald_sv2_auto_retry_after_seconds"),
            "retry gauge must be present while fallback is active"
        );
        assert!(txt.contains("dcentrald_sv2_auto_retry_after_seconds 1980"));
        // No live session => no fabricated session detail.
        assert!(!families.contains("dcentrald_sv2_channel_id"));
        assert!(!families.contains("dcentrald_sv2_shares_accepted_total"));
        assert!(!families.contains("dcentrald_sv2_custom_job_age_seconds"));
    }

    #[test]
    fn sv2_detail_families_omitted_when_datum_absent() {
        // Session up but counters unknown (early handshake): only the state
        // gauges whose data exists are emitted.
        let mut s = full_snapshot();
        s.sv2_channel_id = None;
        s.sv2_messages_sent_total = None;
        s.sv2_messages_received_total = None;
        s.sv2_custom_job_age_seconds = None;
        let txt = s.to_exposition();
        let families = assert_parseable(&txt);
        assert!(families.contains("dcentrald_sv2_session_up"));
        assert!(!families.contains("dcentrald_sv2_channel_id"));
        assert!(!families.contains("dcentrald_sv2_messages_sent_total"));
        assert!(!families.contains("dcentrald_sv2_custom_job_age_seconds"));
    }

    #[test]
    fn snapshot_round_trips_through_serde_json() {
        let s = full_snapshot();
        let j = serde_json::to_string(&s).unwrap();
        let back: PrometheusSnapshot = serde_json::from_str(&j).unwrap();
        assert_eq!(s, back);
    }
}
