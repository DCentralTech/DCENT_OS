//!  H5 (R3 design §2.2) — `GET /api/metrics/chain-history` (+ `.csv`).
//!
//! Read-only per-hashboard telemetry history over the RAM rings in
//! `dcentrald_api_types::chain_history` (2 h @ 10 s + 48 h @ 5 m).
//!
//! Sampling: same self-record-on-read discipline as `routes/rolling_metrics`
//! PLUS a required daemon-side timer (`spawn_sampler`, wired by
//! `start_api_servers`) — without the timer the history would only grow
//! while an operator watches. Both paths push through the same store with a
//! half-cadence dedup guard, so scrape + timer never double-record.
//!
//! Every point carries the SAME provenance the live surfaces use (D-1
//! `hashrate_source`, BUG-11 `temp_source`, AT-1 `voltage_source`), via the
//! shared  projection — a history graph of
//! `derived_topline_split` hashrate renders styled-as-estimated, and
//! die-fallback temp renders dashed, exactly like the live strip.
//!
//! Degradation law (nulls, never zeros): a chain whose board sensor is
//! silent carries `temp_c: null` points. Host tests pin both a sensor-rich
//! and a silent-sensor fixture.
//!
//! Mode gating: Standard-or-higher (same class as `/api/stats` — kept out
//! of the minimal Home surface), classified in `mode_middleware`.
//!
//! This module NEVER touches any live mining / voltage / thermal / PSU
//! dispatch path. It only reads the published watch channels.

use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use dcentrald_api_types::chain_history::{
    chain_history_csv_header, ChainHashrateSource, ChainHistoryResponse, ChainHistorySample,
    ChainHistoryStore, ChainHistoryTempSource, ChainHistoryWindow, FanHistorySample,
    CHAIN_HISTORY_FAST_CADENCE_S,
};

use crate::AppState;

/// Process-global per-chain history store. RAM-only: reboot clears it (the
/// UI labels the horizon "session window" honestly).
static HISTORY: LazyLock<Mutex<ChainHistoryStore>> =
    LazyLock::new(|| Mutex::new(ChainHistoryStore::new()));

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Snapshot the already-published per-chain + per-fan telemetry into the
/// store. Pure read of the watch channels (same sources `/api/status` and
/// the WS `stats` frames read); no hardware probe, no side effects.
fn sample_and_record(state: &AppState, ts_ms: u64) {
    let miner = state.state_rx.borrow().clone();
    let hardware = state
        .hardware_info
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    // Same provenance projection the live surfaces use (D-1 hashrate
    // split, AT-1 voltage). `chip_type_to_chip_id` is the same default-
    // voltage lookup `get_status` performs.
    let chip_id = crate::rest::chip_type_to_chip_id(&hardware.chip_type).unwrap_or(0x1387);
    let default_voltage_mv = dcentrald_asic::drivers::MinerProfile::for_chip(chip_id)
        .map(|profile| profile.default_voltage_mv)
        .unwrap_or(0);
    let projection =
        crate::rest::project_chain_telemetry_live(&miner.chains, miner.hashrate_ghs, default_voltage_mv);

    let chains: Vec<(u8, ChainHistorySample)> = miner
        .chains
        .iter()
        .zip(projection.iter())
        .map(|(c, proj)| {
            // NULLS-NEVER-ZEROS: on the live surface `temp_c == 0.0` with no
            // temp source means "no temperature at all" (see ChainState).
            // Store that as None so the route serializes null, never a
            // fabricated 0 °C point. A die-fallback keeps its value AND its
            // provenance tag (rendered dashed downstream).
            let temp_available = c.temp_c > 0.0 || c.temp_source.is_some();
            (
                c.id,
                ChainHistorySample {
                    timestamp_ms: ts_ms,
                    hashrate_ghs: proj.projected_hashrate_ghs(),
                    hashrate_source: ChainHashrateSource::from_live_str(
                        proj.projected_hashrate_source(),
                    ),
                    temp_c: if temp_available { Some(c.temp_c) } else { None },
                    temp_source: if temp_available {
                        ChainHistoryTempSource::from_live_str(c.temp_source.as_deref())
                    } else {
                        None
                    },
                    errors: c.errors as u64,
                    frequency_mhz: c.frequency_mhz as u32,
                    voltage_mv: proj.projected_voltage_mv() as u32,
                },
            )
        })
        .collect();

    // Fans are per-DEVICE (chassis), not per-hashboard, on S9-class
    // topology; stored at sample level once, honestly labeled by the view.
    let fans: Vec<(u8, FanHistorySample)> = miner
        .fans
        .per_fan
        .iter()
        .map(|f| {
            (
                f.id,
                FanHistorySample {
                    timestamp_ms: ts_ms,
                    rpm: f.rpm,
                    pwm_percent: f.pwm_percent,
                },
            )
        })
        .collect();

    let mut g = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    g.record(ts_ms, &chains, &fans);
}

/// Record a sample only when the store's newest point is at least half a
/// cadence old — the scrape-side self-record and the timer-side sampler
/// both funnel through this, so a dashboard polling at 10 s alongside the
/// timer never double-records.
fn maybe_sample_and_record(state: &AppState, ts_ms: u64) {
    {
        let g = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
        let newest = g.newest_sample_ms();
        if newest > 0 && ts_ms.saturating_sub(newest) < CHAIN_HISTORY_FAST_CADENCE_S * 1000 / 2 {
            return;
        }
    }
    sample_and_record(state, ts_ms);
}

/// Spawn the required 10 s sampling timer. Wired once from
/// `start_api_servers`; the task holds a weak-free `Arc<AppState>` clone
/// for the daemon's lifetime (same ownership as the CGMiner/HTTP tasks).
/// A VecDeque push per chain per tick — nanoseconds of work.
pub fn spawn_sampler(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(CHAIN_HISTORY_FAST_CADENCE_S));
        // The first tick completes immediately; that is fine — the dedup
        // guard makes it the seeding sample.
        loop {
            interval.tick().await;
            maybe_sample_and_record(&state, now_ms());
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct ChainHistoryQuery {
    /// Window selector: `10m` | `1h` | `2h` | `48h` (frozen vocabulary;
    /// unknown values are a 400, never silently defaulted).
    window: Option<String>,
    /// `csv` renders the flat CSV sibling (fleet-tool parity).
    format: Option<String>,
}

/// Build the `/api/metrics/chain-history*` sub-router.
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/metrics/chain-history", get(get_chain_history))
        .route("/api/metrics/chain-history.csv", get(get_chain_history_csv))
}

async fn get_chain_history(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ChainHistoryQuery>,
) -> impl IntoResponse {
    let Some(window) = ChainHistoryWindow::parse(q.window.as_deref().unwrap_or("1h")) else {
        return error_response("unknown window; expected one of 10m|1h|2h|48h");
    };
    if q.format.as_deref() == Some("csv") {
        return get_chain_history_csv_inner(state, window).await;
    }
    let ts = now_ms();
    maybe_sample_and_record(&state, ts);
    let resp = {
        let g = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
        g.response(window, ts)
    };
    Json(resp).into_response()
}

async fn get_chain_history_csv(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    // The CSV sibling serves the widest frozen window (48 h) — fleet tools
    // post-process locally. Query params are ignored on this path.
    let window = ChainHistoryWindow::Hours48;
    get_chain_history_csv_inner(state, window).await
}

async fn get_chain_history_csv_inner(
    state: Arc<AppState>,
    window: ChainHistoryWindow,
) -> axum::response::Response {
    let ts = now_ms();
    maybe_sample_and_record(&state, ts);
    let body = {
        let g = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::from(chain_history_csv_header());
        out.push('\n');
        out.push_str(&g.to_csv_body(window, ts));
        out
    };
    (
        StatusCode::OK,
        [("content-type", "text/csv; charset=utf-8")],
        body,
    )
        .into_response()
}

fn error_response(message: &str) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChainState, MinerState, OperatingMode};

    fn chain(id: u8, hashrate_ghs: f64, temp_c: f32, temp_source: Option<&str>) -> ChainState {
        ChainState {
            id,
            chips: 63,
            frequency_mhz: 525,
            voltage_mv: 1_370,
            temp_c,
            temp_source: temp_source.map(str::to_string),
            hashrate_ghs,
            errors: 3,
            status: "active".to_string(),
        }
    }

    #[test]
    fn window_parse_is_shared_with_the_types_crate() {
        // The route defaults to 1h and rejects unknown values — the
        // vocabulary itself is pinned in api-types; pin the default here.
        assert_eq!(
            ChainHistoryWindow::parse("1h"),
            Some(ChainHistoryWindow::Hour1)
        );
        assert!(ChainHistoryWindow::parse("7d").is_none());
    }

    #[test]
    fn temp_mapping_law_null_when_no_source_and_zero() {
        // Sensor-rich fixture: positive temp, real board sensor.
        let c = chain(0, 100.0, 61.5, Some("board_sensor"));
        let temp_available = c.temp_c > 0.0 || c.temp_source.is_some();
        assert!(temp_available);
        assert_eq!(
            ChainHistoryTempSource::from_live_str(c.temp_source.as_deref()),
            Some(ChainHistoryTempSource::BoardSensor)
        );

        // Silent-sensor S9-class fixture: 0.0 with no source => null.
        let silent = chain(1, 100.0, 0.0, None);
        let temp_available = silent.temp_c > 0.0 || silent.temp_source.is_some();
        assert!(!temp_available);

        // Die-fallback fixture: value + provenance preserved.
        let die = chain(2, 100.0, 42.0, Some("soc_die_fallback"));
        assert!(die.temp_c > 0.0);
        assert_eq!(
            ChainHistoryTempSource::from_live_str(die.temp_source.as_deref()),
            Some(ChainHistoryTempSource::SocDieFallback)
        );
    }

    #[test]
    fn derived_topline_split_rides_through_history() {
        // Fresh-warm S9 shape: every chain 0.0 under a live topline — the
        // shared projection splits it and tags each history point
        // derived_topline_split (D-1 law extended through time).
        let chains = vec![chain(0, 0.0, 60.0, None), chain(1, 0.0, 61.0, None)];
        let projection = crate::rest::project_chain_telemetry_live(&chains, 1100.0, 1_200);
        for proj in &projection {
            assert_eq!(proj.projected_hashrate_source(), "derived_topline_split");
            assert_eq!(
                ChainHashrateSource::from_live_str(proj.projected_hashrate_source()),
                ChainHashrateSource::DerivedToplineSplit
            );
            assert!(proj.projected_hashrate_ghs() > 0.0);
        }
    }

    #[test]
    fn empty_state_records_and_serves_an_empty_honest_response() {
        let mut store = ChainHistoryStore::new();
        store.record(1_000, &[], &[]);
        let resp: ChainHistoryResponse = store.response(ChainHistoryWindow::Hour1, 2_000);
        assert_eq!(resp.profile, "dcentos.chain-history/v1");
        assert_eq!(resp.sample_count, 0);
        assert!(resp.chains.is_empty());
        assert!(resp.fans.is_empty());
        assert_eq!(resp.cadence_s, 10);
    }

    #[test]
    fn miner_state_empty_has_no_chains_to_sample() {
        let state = MinerState::empty(OperatingMode::Standard);
        assert!(state.chains.is_empty());
        assert!(state.fans.per_fan.is_empty());
    }
}
