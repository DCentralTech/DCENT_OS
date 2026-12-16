//! W9.5 — Donation pool public-info endpoint + donation-observability
//! readout (wave 11 lane).
//!
//! Read-only, intentionally public disclosure of where the configured
//! donation slice flows. The donation address is operator-visible by
//! design — DungeonMaster donation pool runs at `pool.d-central.tech`
//! and pays out to a publicly verifiable on-chain address. Surfacing
//! the pool URL plus a payout-history link lets operators
//! independently verify on a block explorer that donations land where
//! the firmware claims they do (trust-but-verify).
//!
//! This endpoint is intentionally separate from `/api/config/donation`
//! (write-capable, requires auth) and from the failover snapshot at
//! `/api/pools` (which mixes user-pool failover with donation slice
//! routing). It is callable without auth and exposes only fields that
//! are already visible in `dcentrald.toml`'s `[donation]` section plus
//! a static `payout_address` constant baked into the firmware.
//!
//!  donation-observability lane: the payload additionally carries
//! (a) the full configured donation descriptor (enabled / percent /
//! cycle / fallback targets — config-stated, same defaults as
//! `DonationConfig`) and (b) the LIVE runtime status object mirrored
//! from the stratum client's `DonationMetrics` (phase gauge, cumulative
//! donated time, window + transition counters with reasons, donation
//! share counts, fallback state) plus the one-line `status_line`
//! readout. `status`/`status_line` are `null` until the first
//! `DonationMetricsUpdated` event — never a config-guessed runtime.
//! The metrics snapshot carries no URLs and no worker names (the
//! worker/pool fields here are the same config-stated values the
//! endpoint always disclosed).
//!
//! Routes:
//!   - `GET /api/donation/info` — pool URL, payout address, explorer
//!     link, configured descriptor, live status readout
//!
//! Spec: W9.5 + wave-11 donation-observability lane. Per engineering review:
//! trust-but-verify. Show D-Central's donation pool address with a
//! block-explorer link so operators don't have to take our word that
//! the donation slice flows where we claim.

use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

use crate::AppState;

/// D-Central's public DungeonMaster donation-pool payout address.
///
/// This is the on-chain address that the `pool.d-central.tech` pool
/// pays out to after solving blocks. Surfaced here for operator
/// trust-but-verify: any operator can paste this into mempool.space
/// (or any other explorer) and audit the payout history themselves.
///
/// The address is a static constant for two reasons:
///   1. Source-of-truth lives in firmware so the dashboard can render
///      it without relying on a hardcoded value in JS that drifts.
///   2. Changing the donation payout address requires a firmware
///      release (with a CHANGELOG entry), which is auditable.
pub const DONATION_PAYOUT_ADDRESS: &str = "bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6";

/// Public block-explorer URL template. `{addr}` is replaced with the
/// donation payout address. mempool.space is used because it's free,
/// non-tracking, censorship-resistant, and runs its own Bitcoin node
/// (no third-party API dependency).
const EXPLORER_URL_TEMPLATE: &str = "https://mempool.space/address/{addr}";

/// Default donation pool URL. Mirrors the `donation.pool_url` default
/// in `dcentrald::config` so both sources agree even when the operator
/// has not saved a custom donation config.
const DEFAULT_DONATION_POOL_URL: &str = "stratum+tcp://pool.d-central.tech:3333";

/// Default donation worker. Mirrors `dcentrald::config`.
const DEFAULT_DONATION_WORKER: &str = "DungeonMaster";

// Config-descriptor defaults — MUST stay in lockstep with the
// `DonationConfig` defaults in `dcentrald-stratum/src/types.rs` (pinned by
// `donation_default_is_zero_fee_and_opt_in` /
// `donation_default_fallback_is_braiins_pool_with_dungeonmaster_worker` /
// `donation_default_cycle_is_one_hour`).
const DEFAULT_DONATION_FALLBACK_POOL_URL: &str = "stratum+tcp://stratum.braiins.com:3333";
const DEFAULT_DONATION_FALLBACK_WORKER: &str = "DungeonMaster";

/// Build the `/api/donation/info` payload. Pure + unit-testable: the shape
/// is PINNED by `donation_info_payload_shape_is_pinned` (wave 11).
///
/// `donation_table` is the parsed `[donation]` TOML section (None when no
/// config file / section exists — defaults apply). `metrics` is the live
/// runtime snapshot from `MinerState.pool.donation_metrics` (None until
/// the first `DonationMetricsUpdated` event — rendered as `null`, never
/// fabricated).
#[allow(clippy::too_many_lines)]
fn donation_info_payload(
    donation_table: Option<&toml::Table>,
    metrics: Option<&dcentrald_stratum::types::DonationMetrics>,
) -> serde_json::Value {
    let str_field = |key: &str, default: &str| {
        donation_table
            .and_then(|table| table.get(key))
            .and_then(|value| value.as_str())
            .unwrap_or(default)
            .to_string()
    };
    let bool_field = |key: &str, default: bool| {
        donation_table
            .and_then(|table| table.get(key))
            .and_then(|value| value.as_bool())
            .unwrap_or(default)
    };
    let f32_field = |key: &str, default: f32| {
        donation_table
            .and_then(|table| table.get(key))
            .and_then(|value| value.as_float())
            .map(|v| v as f32)
            .unwrap_or(default)
    };
    let u64_field = |key: &str, default: u64| {
        donation_table
            .and_then(|table| table.get(key))
            .and_then(|value| value.as_integer())
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(default)
    };

    let pool_url = str_field("pool_url", DEFAULT_DONATION_POOL_URL);
    let worker = str_field("worker", DEFAULT_DONATION_WORKER);
    let pool_host = pool_url
        .strip_prefix("stratum+tcp://")
        .unwrap_or(pool_url.as_str())
        .to_string();
    let explorer_url = EXPLORER_URL_TEMPLATE.replace("{addr}", DONATION_PAYOUT_ADDRESS);

    serde_json::json!({
        // ---- W9.5 disclosure fields (unchanged) ----
        "pool_url": pool_url,
        "pool_host": pool_host,
        "worker": worker,
        "payout_address": DONATION_PAYOUT_ADDRESS,
        "explorer_url": explorer_url,
        "explorer_name": "mempool.space",
        "verify_label": "View on-chain payout history",
        "trust_model": "trust_but_verify",
        "disclosure": "Donation slice flows to the address above. Verify on the block explorer.",
        // ---- wave 11: configured descriptor (config-stated, same defaults
        //      as DonationConfig) ----
        "enabled": bool_field("enabled", false),
        "percent": f32_field("percent", 0.0),
        "cycle_duration_s": u64_field("cycle_duration_s", 3600),
        "fallback_enabled": bool_field("fallback_enabled", true),
        "fallback_pool_url": str_field("fallback_pool_url", DEFAULT_DONATION_FALLBACK_POOL_URL),
        "fallback_worker": str_field("fallback_worker", DEFAULT_DONATION_FALLBACK_WORKER),
        // ---- wave 11: live runtime status (actual transitions, never
        //      config-guessed; null before the first event) ----
        "status": metrics.map(serde_json::to_value).and_then(Result::ok),
        "status_line": metrics.map(|m| m.status_line()),
    })
}

/// `GET /api/donation/info` — public donation pool disclosure + live
/// donation-observability readout.
///
/// Read-only. No auth required. Reads the donation config from the
/// `[donation]` section of the config file (defaults baked in for the case
/// where the operator has never saved a donation config) and the live
/// metrics from the watched `MinerState` (mirrored by the daemon from
/// `StratumStatus::DonationMetricsUpdated` events).
async fn get_donation_info(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let table = std::fs::read_to_string(crate::rest::get_config_path())
        .ok()
        .and_then(|contents| toml::from_str::<toml::Table>(&contents).ok());
    let donation = table
        .as_ref()
        .and_then(|table| table.get("donation"))
        .and_then(|value| value.as_table());

    // Live runtime snapshot from the watched miner state (one borrow, no
    // await inside).
    let metrics = state.state_rx.borrow().pool.donation_metrics.clone();

    Json(donation_info_payload(donation, metrics.as_ref()))
}

/// Build the donation sub-router. Merged into the top-level router by
/// `rest::build_router()`.
pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/api/donation/info", get(get_donation_info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payout_address_is_segwit_v0() {
        // Sanity: bech32 mainnet segwit-v0 addresses begin with `bc1q`
        // and are 42 chars. Catches "someone pasted a testnet/taproot
        // address into the constant" mistakes during code review.
        assert!(DONATION_PAYOUT_ADDRESS.starts_with("bc1q"));
        assert_eq!(DONATION_PAYOUT_ADDRESS.len(), 42);
    }

    #[test]
    fn explorer_url_is_concrete_https() {
        let url = EXPLORER_URL_TEMPLATE.replace("{addr}", DONATION_PAYOUT_ADDRESS);
        assert!(url.starts_with("https://mempool.space/address/bc1q"));
        assert!(!url.contains("{addr}"));
    }

    // -------------------------------------------------------------------
    //  donation-observability readout: the payload shape is PINNED.
    // -------------------------------------------------------------------

    fn sample_metrics() -> dcentrald_stratum::types::DonationMetrics {
        dcentrald_stratum::types::DonationMetrics {
            enabled: true,
            percent: 2.0,
            cycle_duration_s: 3600,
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
            last_fallback_reason: Some("donation_connect_error".to_string()),
            last_transition_from: Some("donation".to_string()),
            last_transition_to: Some("user".to_string()),
            last_transition_reason: Some("cycle_complete".to_string()),
            telemetry_source: "stratum_v1_client".to_string(),
        }
    }

    #[test]
    fn donation_info_payload_shape_is_pinned() {
        // SHAPE PIN — the operator readout. Every key below is a contract
        // for the dashboard + operator doc; change it only in the same
        // commit as the pin.
        let payload = donation_info_payload(None, Some(&sample_metrics()));

        // W9.5 disclosure block unchanged.
        assert_eq!(payload["pool_url"], "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(payload["pool_host"], "pool.d-central.tech:3333");
        assert_eq!(payload["worker"], "DungeonMaster");
        assert_eq!(payload["payout_address"], DONATION_PAYOUT_ADDRESS);
        assert_eq!(payload["trust_model"], "trust_but_verify");

        // Configured descriptor defaults mirror DonationConfig (0% opt-in
        // posture; Braiins fallback with the DungeonMaster worker).
        assert_eq!(payload["enabled"], false);
        assert_eq!(payload["percent"], 0.0);
        assert_eq!(payload["cycle_duration_s"], 3600);
        assert_eq!(payload["fallback_enabled"], true);
        assert_eq!(
            payload["fallback_pool_url"],
            "stratum+tcp://stratum.braiins.com:3333"
        );
        assert_eq!(payload["fallback_worker"], "DungeonMaster");

        // Live status object carries every metric verbatim.
        let status = &payload["status"];
        assert_eq!(status["enabled"], true);
        assert_eq!(status["percent"], 2.0);
        assert_eq!(status["phase"], "user");
        assert_eq!(status["windows"], 17);
        assert_eq!(status["donated_time_s"], 1224);
        assert_eq!(status["shares_submitted"], 5);
        assert_eq!(status["shares_accepted"], 4);
        assert_eq!(status["shares_rejected"], 1);
        assert_eq!(status["user_to_donation_switches"], 17);
        assert_eq!(status["donation_to_user_switches"], 17);
        assert_eq!(status["transitions_total"], 34);
        assert_eq!(status["fallback_switches"], 2);
        assert_eq!(status["on_fallback"], false);
        assert_eq!(status["last_fallback_reason"], "donation_connect_error");
        assert_eq!(status["last_transition_from"], "donation");
        assert_eq!(status["last_transition_to"], "user");
        assert_eq!(status["last_transition_reason"], "cycle_complete");
        assert_eq!(status["telemetry_source"], "stratum_v1_client");

        // One-line readout (pinned shape from DonationMetrics::status_line).
        assert_eq!(
            payload["status_line"],
            "donation enabled=true percent=2.0 phase=user donated=1224s windows=17 \
             shares=5/5(4a/1r) fallback=2 last=donation->user(cycle_complete)"
        );

        // The status object carries no URLs/workers (nothing to mask).
        assert!(status.get("active_url").is_none());
        assert!(status.get("active_worker").is_none());
    }

    #[test]
    fn donation_info_payload_before_first_event_is_honest_null() {
        // No DonationMetricsUpdated observed yet: status + status_line are
        // JSON null, the config descriptor + disclosure still render.
        let payload = donation_info_payload(None, None);
        assert!(payload["status"].is_null());
        assert!(payload["status_line"].is_null());
        assert_eq!(payload["pool_url"], "stratum+tcp://pool.d-central.tech:3333");
        assert_eq!(payload["enabled"], false);
    }

    #[test]
    fn donation_info_payload_reads_configured_overrides() {
        // An operator's saved config overrides every descriptor field the
        // endpoint echoes (config-stated values, exactly as configured).
        let text = r#"
            [donation]
            enabled = true
            percent = 1.5
            cycle_duration_s = 1800
            pool_url = "stratum+tcp://custom.example:3333"
            worker = "customworker"
            fallback_enabled = false
        "#;
        let table: toml::Table = toml::from_str(text).unwrap();
        let donation = table.get("donation").and_then(|v| v.as_table());
        let payload = donation_info_payload(donation, None);

        assert_eq!(payload["enabled"], true);
        assert_eq!(payload["percent"], 1.5);
        assert_eq!(payload["cycle_duration_s"], 1800);
        assert_eq!(payload["pool_url"], "stratum+tcp://custom.example:3333");
        assert_eq!(payload["worker"], "customworker");
        assert_eq!(payload["fallback_enabled"], false);
        // Unspecified fallback target keeps the pinned default.
        assert_eq!(
            payload["fallback_pool_url"],
            "stratum+tcp://stratum.braiins.com:3333"
        );
    }
}
