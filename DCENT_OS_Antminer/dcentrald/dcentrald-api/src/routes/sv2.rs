//! W5.2 — SV2 protocol REST endpoints.  F8 refresh (2026-10-08).
//!
//! Read-only handlers exposing the active Stratum V2 session: connection
//! state, Noise handshake details, and message/byte counters. When the
//! daemon is connected via Stratum V1 the handlers fall through to a
//! protocol-tagged stub so the dashboard can render a consistent shape.
//!
//!  (F8) wiring: every field below is read from the live
//! [`crate::MinerState`] watch channel that the daemon publishes from real
//! `StratumStatus` events (`Sv2SessionUpdated`, `AutoFallbackStateChanged`,
//! `Sv2CustomJob{Declared,Accepted,Rejected}`, `StateChanged`,
//! `DifficultyChanged`) — the state F5's persistent-session core surfaces.
//! Nothing is fabricated: fields that have no producer yet (per-message
//! history, live mid-session backoff seconds, a reconnect counter) are
//! explicitly labelled `unwired` instead of being stubbed with invented
//! values.
//!
//! Routes:
//!   - `GET /api/pool/sv2/status`     — current SV2 session info
//!   - `GET /api/pool/sv2/handshake`  — Noise handshake details
//!   - `GET /api/pool/sv2/messages`   — SV2 message/byte counters
//!
//! Auth/rate-limit posture: unchanged — same read-only GET registration as
//! the sibling `routes/jd.rs` surface (session auth applies globally at the
//! router layer; this module adds no per-route gates and no mutations).

use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};

use crate::{AppState, MinerState};

///  (F8, C5-F2) — Auto-mode SV2→V1 fallback retry policy, pinned to
/// the constants F5 locked in `dcentrald-stratum/src/v2/client.rs`:
/// `AUTO_V1_TO_V2_RETRY_INTERVAL` (1800 s base, doubling ×1/×2/×4/×8 by
/// consecutive-fallback penalty level), `AUTO_V1_TO_V2_MAX_RETRY_INTERVAL`
/// (14 400 s cap) and deterministic URL-derived jitter of
/// `AUTO_V1_TO_V2_RETRY_JITTER_STEP` (45 s) × 5 buckets ⇒ jitter band
/// 0..=180 s. `client.rs` remains authoritative; these literals exist so
/// operators can interpret the live `retry_after_s` the daemon reports.
pub(crate) const SV2_AUTO_RETRY_BASE_S: u64 = 1800;
pub(crate) const SV2_AUTO_RETRY_MAX_S: u64 = 4 * 60 * 60;
pub(crate) const SV2_AUTO_RETRY_JITTER_BAND_MAX_S: u64 = 180;

///  (F8, C5-F2) — mid-session SV2 reconnect backoff ladder, pinned to
/// `INITIAL_BACKOFF` / `MAX_BACKOFF` / `jittered_backoff` (±25 %) in
/// `dcentrald-stratum/src/v2/client.rs` (V1-identical discipline). There is
/// no live per-attempt backoff reading in `MinerState` yet — these constants
/// describe the policy, they are not a live gauge.
pub(crate) const SV2_RECONNECT_INITIAL_BACKOFF_S: u64 = 1;
pub(crate) const SV2_RECONNECT_MAX_BACKOFF_S: u64 = 60;
pub(crate) const SV2_RECONNECT_JITTER_PCT: u32 = 25;

fn unix_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Reconnect/backoff sub-object shared by the status response. The live
/// fields (`auto_fallback_active`, `retry_after_s`, `reason`) come from the
/// daemon's `AutoFallbackStateChanged` reduction; the policy constants are
/// the pinned code constants documented above.
fn sv2_reconnect_block(miner: &MinerState) -> serde_json::Value {
    serde_json::json!({
        "auto_fallback_active": miner.pool.auto_fallback_active,
        "retry_after_s": miner.pool.auto_retry_sv2_after_s,
        "reason": miner.pool.auto_fallback_reason,
        "retry_policy": {
            "base_s": SV2_AUTO_RETRY_BASE_S,
            "escalation": "x1/x2/x4/x8 by consecutive-fallback penalty level",
            "max_s": SV2_AUTO_RETRY_MAX_S,
            // The reported retry_after_s already INCLUDES the deterministic
            // URL-derived jitter; this is the band that jitter is drawn from.
            "jitter_band_s": [0, SV2_AUTO_RETRY_JITTER_BAND_MAX_S],
        },
        "mid_session_backoff_policy": {
            "initial_s": SV2_RECONNECT_INITIAL_BACKOFF_S,
            "max_s": SV2_RECONNECT_MAX_BACKOFF_S,
            "jitter_pct": SV2_RECONNECT_JITTER_PCT,
        },
        "live_backoff_s": serde_json::Value::Null,
        "live_backoff_source": "unwired",
        "provenance": "live fields: StratumStatus::AutoFallbackStateChanged; policy constants: dcentrald-stratum/src/v2/client.rs (pinned)",
    })
}

/// GET /api/pool/sv2/status -- Current SV2 session info.
///
/// Returns the active SV2 session state when connected via Stratum V2,
/// or a minimal response indicating V1 mode when SV2 is not active.
fn build_sv2_status_response(miner: &MinerState, now_s: u64) -> serde_json::Value {
    if let Some(ref session) = miner.pool.sv2_session {
        let custom_job = miner.pool.sv2_custom_job.as_ref().map(|job| {
            serde_json::json!({
                "status": job.status,
                "channel_id": job.channel_id,
                "request_id": job.request_id,
                "template_id": job.template_id,
                "job_id": job.job_id,
                "last_error": job.last_error,
                "updated_at_s": job.updated_at_s,
                // Age of the latest custom-job bridge event (JD token/job
                // freshness equivalent) computed at read time, mirroring the
                // `last_share_at` elapsed-at-read convention.
                "age_s": now_s.saturating_sub(job.updated_at_s),
            })
        });
        serde_json::json!({
            "connected": true,
            "protocol": "sv2",
            "encrypted": miner.pool.encrypted,
            // Real Stratum connection state (FWT-2 projection of
            // StratumStatus::StateChanged): connecting/mining/disconnected/...
            "pool_status": miner.pool.status,
            "difficulty": miner.pool.difficulty,
            "session": {
                "session_state": "up",
                "channel_id": session.channel_id,
                "cipher_suite": session.cipher_suite,
                "noise_nonce_tx": session.noise_nonce_tx,
                "noise_nonce_rx": session.noise_nonce_rx,
                "bytes_encrypted": session.bytes_encrypted,
                "bytes_decrypted": session.bytes_decrypted,
                "messages_sent": session.messages_sent,
                "messages_received": session.messages_received,
            },
            "custom_job": custom_job,
            "reconnect": sv2_reconnect_block(miner),
        })
    } else if miner.pool.auto_fallback_active {
        // Auto mode preferred SV2, hit its pre-mining failure ladder, and is
        // temporarily mining on the unmodified V1 backup client. The session
        // is genuinely down; the reconnect block carries the live retry.
        serde_json::json!({
            "connected": false,
            "protocol": miner.pool.protocol,
            "encrypted": miner.pool.encrypted,
            "pool_status": miner.pool.status,
            "difficulty": miner.pool.difficulty,
            "session": {
                "session_state": "auto_fallback",
            },
            "custom_job": serde_json::Value::Null,
            "reconnect": sv2_reconnect_block(miner),
        })
    } else {
        serde_json::json!({
            "connected": false,
            "protocol": miner.pool.protocol,
            "reconnect": sv2_reconnect_block(miner),
        })
    }
}

async fn get_sv2_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let miner = state.state_rx.borrow().clone();
    Json(build_sv2_status_response(&miner, unix_now_s()))
}

/// GET /api/pool/sv2/handshake -- Noise handshake details.
///
/// Returns cipher suite, handshake latency, pool public key fingerprint,
/// and certificate validity window for the current SV2 session, plus the
/// remaining certificate lifetime computed at read time. When not connected
/// via SV2, returns a stub indicating V1 mode.
fn build_sv2_handshake_response(miner: &MinerState, now_s: u64) -> serde_json::Value {
    if let Some(ref session) = miner.pool.sv2_session {
        serde_json::json!({
            "connected": true,
            "protocol": "sv2",
            "handshake": {
                "cipher_suite": session.cipher_suite,
                "latency_ms": session.handshake_latency_ms,
                "pool_pubkey_fingerprint": session.pool_pubkey_fingerprint,
                "certificate_valid_from": session.certificate_valid_from,
                "certificate_not_after": session.certificate_not_after,
                // Remaining validity of the pool's authority certificate
                // window (negative = expired), computed at read time.
                "certificate_remaining_s": (session.certificate_not_after as i64)
                    - (now_s.min(i64::MAX as u64) as i64),
            },
            "pool_status": miner.pool.status,
        })
    } else {
        serde_json::json!({
            "connected": false,
            "protocol": miner.pool.protocol,
        })
    }
}

async fn get_sv2_handshake(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let miner = state.state_rx.borrow().clone();
    Json(build_sv2_handshake_response(&miner, unix_now_s()))
}

/// GET /api/pool/sv2/messages -- SV2 message history / counts.
///
/// Returns aggregate message counters (sent/received) and encrypted byte
/// totals. The per-message `history` ring is HONESTLY unwired: the bounded
/// `message_history()` VecDeque lives inside the SV2 client task
/// (`dcentrald-stratum/src/v2/channel.rs`) and no
/// `StratumStatus` message-record event or `MinerState` ring exists to carry
/// it to REST yet (E3 gap G5 bridge). The response says so instead of
/// returning a silent empty array that looks like "no messages".
fn build_sv2_messages_response(miner: &MinerState) -> serde_json::Value {
    if let Some(ref session) = miner.pool.sv2_session {
        serde_json::json!({
            "connected": true,
            "protocol": "sv2",
            "messages": {
                "sent": session.messages_sent,
                "received": session.messages_received,
                "bytes_encrypted": session.bytes_encrypted,
                "bytes_decrypted": session.bytes_decrypted,
            },
            "history": [],
            "history_source": "unwired",
            "history_note": "Per-message capture needs a StratumStatus message-record event in dcentrald-stratum plus a MinerState ring (channel.message_history() is client-task-local). Counters above are live Sv2SessionUpdated totals.",
            "history_cap": 256,
        })
    } else {
        serde_json::json!({
            "connected": false,
            "protocol": miner.pool.protocol,
        })
    }
}

async fn get_sv2_messages(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let miner = state.state_rx.borrow().clone();
    Json(build_sv2_messages_response(&miner))
}

/// Build the SV2 sub-router. Merged into the top-level router by
/// `rest::build_router()`.
pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/pool/sv2/status", get(get_sv2_status))
        .route("/api/pool/sv2/handshake", get(get_sv2_handshake))
        .route("/api/pool/sv2/messages", get(get_sv2_messages))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChainState, FanState, OperatingMode, PoolState, Sv2CustomJobInfo, Sv2SessionInfo};

    fn miner_with_pool(pool: PoolState) -> MinerState {
        MinerState {
            hashrate_ghs: 0.0,
            hashrate_5s_ghs: 0.0,
            accepted: 0,
            rejected: 0,
            chains: Vec::<ChainState>::new(),
            serial_endpoints: Vec::new(),
            chains_scope: None,
            fans: FanState {
                pwm: 0,
                rpm: 0,
                per_fan: Vec::new(),
            },
            pool,
            uptime_s: 0,
            firmware_version: "test".to_string(),
            mode: OperatingMode::Standard,
            chain_tag_ledger: None,
            chain_tag_ledger_source: None,
            pool_work_warning: None,
        }
    }

    fn base_pool() -> PoolState {
        PoolState {
            url: "stratum+tcp://pool.example.com:3333".to_string(),
            worker: String::new(),
            status: "mining".to_string(),
            difficulty: 4096.0,
            last_share_at: 0,
            protocol: "sv1".to_string(),
            encrypted: false,
            encrypted_source: crate::pool_quality_honest_default_source(),
            sv2_session: None,
            sv2_session_source: crate::pool_quality_honest_default_source(),
            sv2_custom_job: None,
            sv2_jd_block_found: None,
            donating: false,
            donating_source: crate::pool_quality_honest_default_source(),
            donation_active_url: String::new(),
            donation_active_worker: String::new(),
            donation_pool_index: 0,
            donation_metrics: None,
            donation_metrics_source: None,
            share_efficiency: None,
            auto_fallback_active: false,
            auto_fallback_source: crate::pool_quality_honest_default_source(),
            auto_retry_sv2_after_s: None,
            auto_fallback_reason: None,
            failover: dcentrald_stratum::types::PoolFailoverStatus::default(),
            failover_source: crate::pool_quality_honest_default_source(),
            hashrate_split: dcentrald_stratum::types::HashrateSplitStatus::default(),
            hashrate_split_source: crate::pool_quality_honest_default_source(),
            latency_ms: 0,
            latency_ms_source: crate::pool_quality_honest_default_source(),
            reject_reason_counts: [0; 6],
            reject_reason_counts_source: crate::pool_quality_honest_default_source(),
            rolling_acceptance_pct_30min: 100.0,
            rolling_acceptance_count_30min: (0, 0),
            rolling_acceptance_source: crate::pool_quality_honest_default_source(),
            worst_chip_hw_err_rate: None,
        }
    }

    fn live_sv2_session() -> Sv2SessionInfo {
        Sv2SessionInfo {
            cipher_suite: "Noise_NX/ChaChaPoly/SHA256".to_string(),
            handshake_latency_ms: 42,
            pool_pubkey_fingerprint: "a1b2c3d4e5f60718".to_string(),
            certificate_valid_from: 1_700_000_000,
            certificate_not_after: 1_766_227_200,
            channel_id: Some(7),
            noise_nonce_tx: 101,
            noise_nonce_rx: 202,
            bytes_encrypted: 3_000,
            bytes_decrypted: 4_000,
            messages_sent: 11,
            messages_received: 22,
        }
    }

    #[test]
    fn status_reports_live_session_channel_noise_and_difficulty() {
        let mut pool = base_pool();
        pool.protocol = "sv2".to_string();
        pool.encrypted = true;
        pool.sv2_session = Some(live_sv2_session());
        let miner = miner_with_pool(pool);

        let body = build_sv2_status_response(&miner, 1_700_000_100);
        assert_eq!(body["connected"], serde_json::json!(true));
        assert_eq!(body["protocol"], serde_json::json!("sv2"));
        assert_eq!(body["pool_status"], serde_json::json!("mining"));
        assert_eq!(body["difficulty"], serde_json::json!(4096.0));
        assert_eq!(body["session"]["session_state"], serde_json::json!("up"));
        assert_eq!(body["session"]["channel_id"], serde_json::json!(7));
        assert_eq!(body["session"]["noise_nonce_tx"], serde_json::json!(101));
        assert_eq!(body["session"]["noise_nonce_rx"], serde_json::json!(202));
        assert_eq!(body["session"]["messages_sent"], serde_json::json!(11));
        assert_eq!(body["session"]["messages_received"], serde_json::json!(22));
    }

    #[test]
    fn status_custom_job_carries_read_time_age() {
        let mut pool = base_pool();
        pool.protocol = "sv2".to_string();
        pool.encrypted = true;
        pool.sv2_session = Some(live_sv2_session());
        pool.sv2_custom_job = Some(Sv2CustomJobInfo {
            status: "accepted".to_string(),
            channel_id: Some(7),
            request_id: Some(3),
            template_id: Some(99),
            job_id: Some(301),
            last_error: None,
            updated_at_s: 1_700_000_040,
        });
        let miner = miner_with_pool(pool);

        let body = build_sv2_status_response(&miner, 1_700_000_100);
        assert_eq!(body["custom_job"]["status"], serde_json::json!("accepted"));
        assert_eq!(body["custom_job"]["job_id"], serde_json::json!(301));
        assert_eq!(body["custom_job"]["age_s"], serde_json::json!(60));
    }

    #[test]
    fn status_auto_fallback_is_down_with_live_retry_and_pinned_band() {
        let mut pool = base_pool();
        pool.protocol = "sv1".to_string();
        pool.status = "mining".to_string();
        pool.auto_fallback_active = true;
        // F5's S8 band: 1800 s base + deterministic URL-derived jitter
        // (45 s x 5 buckets => 1980 s here) — assert the band, not a point.
        pool.auto_retry_sv2_after_s = Some(1980);
        pool.auto_fallback_reason = Some("sv2_early_failures".to_string());
        let miner = miner_with_pool(pool);

        let body = build_sv2_status_response(&miner, 1_700_000_000);
        assert_eq!(body["connected"], serde_json::json!(false));
        assert_eq!(body["session"]["session_state"], serde_json::json!("auto_fallback"));
        assert_eq!(body["reconnect"]["auto_fallback_active"], serde_json::json!(true));
        assert_eq!(body["reconnect"]["retry_after_s"], serde_json::json!(1980));
        assert_eq!(body["reconnect"]["reason"], serde_json::json!("sv2_early_failures"));
        assert_eq!(
            body["reconnect"]["retry_policy"]["jitter_band_s"],
            serde_json::json!([0, 180])
        );
        assert_eq!(
            body["reconnect"]["retry_policy"]["base_s"],
            serde_json::json!(SV2_AUTO_RETRY_BASE_S)
        );
        assert_eq!(
            body["reconnect"]["mid_session_backoff_policy"]["max_s"],
            serde_json::json!(60)
        );
        // Live mid-session backoff is honestly null + labelled, never invented.
        assert_eq!(body["reconnect"]["live_backoff_s"], serde_json::Value::Null);
        assert_eq!(
            body["reconnect"]["live_backoff_source"],
            serde_json::json!("unwired")
        );
    }

    #[test]
    fn status_v1_fallthrough_keeps_stub_shape_with_reconnect_block() {
        let miner = miner_with_pool(base_pool());
        let body = build_sv2_status_response(&miner, 1_700_000_000);
        assert_eq!(body["connected"], serde_json::json!(false));
        assert_eq!(body["protocol"], serde_json::json!("sv1"));
        assert!(body.get("session").is_none());
        assert!(body["reconnect"]["auto_fallback_active"].is_boolean());
    }

    #[test]
    fn handshake_reports_session_and_remaining_certificate_window() {
        let mut pool = base_pool();
        pool.protocol = "sv2".to_string();
        pool.encrypted = true;
        pool.sv2_session = Some(live_sv2_session());
        let miner = miner_with_pool(pool);

        let body = build_sv2_handshake_response(&miner, 1_700_000_100);
        assert_eq!(body["connected"], serde_json::json!(true));
        assert_eq!(body["handshake"]["latency_ms"], serde_json::json!(42));
        assert_eq!(
            body["handshake"]["pool_pubkey_fingerprint"],
            serde_json::json!("a1b2c3d4e5f60718")
        );
        assert_eq!(
            body["handshake"]["certificate_remaining_s"],
            serde_json::json!(1_766_227_200i64 - 1_700_000_100i64)
        );
    }

    #[test]
    fn handshake_expired_certificate_is_negative() {
        let mut pool = base_pool();
        pool.sv2_session = Some(Sv2SessionInfo {
            certificate_not_after: 1_000_000_000,
            ..live_sv2_session()
        });
        let miner = miner_with_pool(pool);
        let body = build_sv2_handshake_response(&miner, 1_700_000_000);
        assert!(
            body["handshake"]["certificate_remaining_s"]
                .as_i64()
                .unwrap()
                < 0
        );
    }

    #[test]
    fn messages_counters_are_live_and_history_is_honestly_unwired() {
        let mut pool = base_pool();
        pool.protocol = "sv2".to_string();
        pool.sv2_session = Some(live_sv2_session());
        let miner = miner_with_pool(pool);

        let body = build_sv2_messages_response(&miner);
        assert_eq!(body["messages"]["sent"], serde_json::json!(11));
        assert_eq!(body["messages"]["received"], serde_json::json!(22));
        assert_eq!(
            body["messages"]["bytes_encrypted"],
            serde_json::json!(3_000)
        );
        assert_eq!(body["history"], serde_json::json!([]));
        assert_eq!(body["history_source"], serde_json::json!("unwired"));
        assert!(
            body["history_note"]
                .as_str()
                .expect("history_note")
                .contains("message_history")
        );
    }

    #[test]
    fn pinned_retry_constants_match_f5_client_contract() {
        // F5 (wave6d) pinned: 1800 s base, 4 h cap, 45 s x 5 jitter buckets
        // (=> 180 s band), mid-session 1 s..60 s ladder with +/-25 % jitter.
        // If dcentrald-stratum/src/v2/client.rs ever changes these, update
        // the literals here in the same change.
        assert_eq!(SV2_AUTO_RETRY_BASE_S, 1800);
        assert_eq!(SV2_AUTO_RETRY_MAX_S, 14_400);
        assert_eq!(SV2_AUTO_RETRY_JITTER_BAND_MAX_S, 180);
        assert_eq!(SV2_RECONNECT_INITIAL_BACKOFF_S, 1);
        assert_eq!(SV2_RECONNECT_MAX_BACKOFF_S, 60);
        assert_eq!(SV2_RECONNECT_JITTER_PCT, 25);
    }
}
