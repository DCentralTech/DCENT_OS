//! Serialize the firmware response type with synthetic telemetry and no ESP services.
#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
#![allow(dead_code)]
extern crate self as dcent_schema;
include!("support/recording_nvs.rs");
#[path = "../../dcentaxe/src/api_system_info.rs"]
mod response;
#[path = "../../../dcent-schema/src/swarm.rs"]
pub mod swarm;
#[path = "../../dcentaxe/src/vcore_wire.rs"]
mod vcore_wire;
use response::*;

// These are the two hardware-state input shapes referenced by the serializer.
mod shared {
    pub struct ChipData {
        pub temp_c: Option<f32>,
        pub status: ChipStatus,
        pub hw_errors: u32,
        pub shares: u32,
        pub hashrate_ghs: Option<f32>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
    pub enum ChipStatus {
        Active,
        Idle,
        Error,
        Unknown,
    }

    impl ChipData {
        pub fn status_str(&self) -> &'static str {
            match self.status {
                ChipStatus::Active => "active",
                ChipStatus::Idle => "idle",
                ChipStatus::Error => "error",
                ChipStatus::Unknown => "unknown",
            }
        }
    }
    #[derive(Default)]
    pub struct AutotunerState {
        pub enabled: bool,
        pub target_value: f32,
        pub current_frequency: f32,
        pub current_voltage_mv: u16,
        pub best_efficiency: f32,
        pub last_good_frequency: f32,
        pub last_good_voltage_mv: u16,
        pub last_good_jth: f32,
        pub last_good_error_rate: f32,
        pub silicon_grade: String,
        pub status: String,
        pub phase: String,
    }
}

// List required scalar inputs so a wire-struct schema change fails to compile until reviewed.
macro_rules! fixture {
    ($name:ident { $($field:ident: $value:expr),* } defaults { $($other:ident),* }) => {
        $name { $($field: $value,)* $($other: Default::default()),* }
    };
}

fn serialize(sample: Option<u16>, admitted: bool, config: &config::DcentAxeConfig) -> Vec<u8> {
    use dcentaxe_stratum::mask::{mask_wallet, sanitize_pool_url};
    let fallback = config.fallback_pool.as_ref().unwrap();
    let primary_url = sanitize_pool_url(&config.stratum.url);
    let primary_worker = mask_wallet(&config.stratum.worker_name);
    let secondary_url = sanitize_pool_url(&fallback.url);
    let secondary_worker = mask_wallet(&fallback.worker_name);
    let swarm = serde_json::from_value(serde_json::json!({
        "schema": 1, "nodeId": "fixture", "family": "ESP", "role": "standalone",
        "capabilities": {"canCoordinate":false,"roomTempInput":false,"targetTempControl":false,
            "targetWattsControl":false,"identify":false,"mcp":false},
        "home":{"controlMode":"manual","heatWatts":0,"heatBtuH":0,"heatingActive":false}
    }))
    .unwrap();
    let response = fixture!(SystemInfoResponse {
        hash_rate: 942.5,
        core_voltage: 1250,
        core_voltage_actual: sample,
        ds4432u_inhibited: !admitted,
        work_admitted: admitted,
        resume_available: admitted,
        owner_pool_saved: config.owner_pool_saved,
        stratum_url: &primary_url,
        stratum_user: &primary_worker,
        stratum_port: config.stratum.port,
        fallback_stratum_url: &secondary_url,
        fallback_stratum_user: &secondary_worker,
        fallback_stratum_port: fallback.port,
        ds4432u_ack_required: true,
        ds4432u_accepted: admitted,
        asic_model: "BM1366",
        device_model: "Ultra",
        board_version: "205",
        board_target: "bitaxe-ultra",
        hashrate_monitor: fixture!(HashrateMonitor {

    } defaults {
        asics
    }),
        dcent_swarm: &swarm,
        dcentaxe: fixture!(DcentaxeExt {
        deployment: fixture!(DeploymentView {

    } defaults {
        hardware_family, release_scope, support_tier, evidence_level, runtime_mode,
        install_policy, package_policy, flash_layout, promotion_receipt_id, production_blockers
    }),
        autotuner: fixture!(AutotunerView {

    } defaults {
        enabled, mode, target_value, current_frequency, current_voltage_mv,
        best_efficiency, hashrate15s, hashrate30s, last_good_frequency, last_good_voltage_mv,
        last_good_jth, last_good_error_rate, silicon_grade, status, phase
    }),
        power_limits: fixture!(PowerLimitsView {

    } defaults {
        max_power_w, max_current_a, max_frequency, max_voltage_mv
    }),
        ota: fixture!(OtaView {

    } defaults {
        signature_capable, signature_required, allow_unsigned, key_id
    }),
        pool_truth: fixture!(PoolTruthView {

    } defaults {
        connected, difficulty, shares_submitted, shares_accepted, shares_rejected,
        shares_pending, shares_unresolved, oldest_pending_submit_age_ms, response_time_ms, last_share_submit_unix_ms,
        last_share_response_unix_ms, last_share_accepted_unix_ms, last_share_rejected_unix_ms, failover_active, primary_failback_state,
        primary_failback_detail, last_primary_reprobe_unix_ms, last_primary_failback_unix_ms, last_reject_reason, active_pool,
        protocol, reject_reason_counts, recent_events
    }),
        dispatcher: fixture!(DispatcherView {

    } defaults {
        stale_nonces, slot_recoveries, filtered_nonces, nonces_found, ticket_difficulty
    }),
        chips: ChipsView(&[]),
        power: fixture!(DcentaxePowerView {

    } defaults {
        source, calibrated, estimate_source, network_difficulty
    })
    } defaults {
        runtime_board_target, build_board_target, runtime_device_model, build_device_model, build_board_version,
        schedule, board_temp, inlet_temp, outlet_temp, input_voltage,
        achievements, achievement_count, lifetime_shares, creature_stage, creature_mood,
        mining_enabled, identity_refusal, voltage_domains, chip_health, temp_source
    }),
        mqtt: fixture!(MqttView {

    } defaults {
        enabled, commands_enabled, broker_host, broker_port, username,
        password_set, tls, publish_interval_s
    })
    } defaults {
        power, voltage, current, max_power, nominal_voltage,
        temp, temp2, vr_temp, sensors_ok, uptime,
        wifi_rssi, efficiency, acceptance_rate, acceptance_rate_known, hash_rate_1m,
        hash_rate_5m, hash_rate_10m, hash_rate_15m, hash_rate_1h, expected_hashrate,
        error_percentage, best_diff, best_session_diff, best_ever_diff, pool_difficulty,
        block_height, pool_connected, is_using_fallback_stratum, pool_connection_info, donation_set,
        donating, donation_percent, is_psram_available, free_heap, free_heap_internal,
        free_heap_spiram, tps_verified_revision, cutoff_attempted, cutoff_error, work_dispatched, ds4432u_risk,
        ds4432u_scope, ds4432u_challenge, frequency, ssid, mac_addr,
        hostname, ipv4, ipv6, wifi_status, wifi_rssi_alias,
        ap_enabled, shares_accepted, shares_rejected, shares_rejected_reasons, stale_nonces,
        slot_recoveries, uptime_seconds, asic_count, core_count, small_core_count,
        dcent_total_small_core_count, swarm_color,
        stratum_suggested_difficulty, stratum_extranonce_subscribe, stratum_tls, stratum_cert, stratum_decode_coinbase,
        stratum_protocol, stratum_v2_available, stratum_v2_experimental, stratum_v2_status, mining_mode,
        fallback_stratum_suggested_difficulty, fallback_stratum_extranonce_subscribe,
        fallback_stratum_tls, fallback_stratum_cert, fallback_stratum_decode_coinbase, response_time, version,
        axeos_version, git_hash, git_dirty, build_epoch, has_bap,
        display_name, idf_version, board_version_recognized, support_status, reset_reason,
        safe_mode, wdt_reset_count, recovery_reset_count, recovery_reason, ota_trial_state, coredump_present, last_panic, last_restart_reason,
        running_partition, scriptsig, network_difficulty, coinbase_outputs, coinbase_value_total_satoshis,
        coinbase_value_user_satoshis, overheat_mode, overclock_enabled, display, rotation,
        invertscreen, display_timeout, autofanspeed, fanspeed, manual_fan_speed,
        min_fan_speed, temptarget, fanrpm, fan2rpm, stats_frequency,
        block_found, show_new_block, firmware_type
    });
    serde_json::to_vec(&response).unwrap()
}

#[test]
fn full_system_info_preserves_measured_and_unavailable_voltage() {
    let (partition, source) = indexed();
    let (first, _) = actual::load_config(partition.clone());
    assert!(first.unwrap().owner_pool_saved);
    source.set_str("pool_8", "invalid after initial import").unwrap();
    let config = actual::load_config(partition).0.unwrap();
    assert_eq!(config.stratum.worker_name, "owner.primary");
    for (name, measured, command, age_ms) in [
        ("measured", Some(1161.0), 1250, 9999),
        ("missing", None, 1250, 0),
        ("stale", Some(1161.0), 1250, 10000),
        ("changed-command", Some(1161.0), 1200, 0),
    ] {
        let fresh = vcore_wire::fresh(
            measured,
            command,
            1250,
            std::time::Duration::from_millis(age_ms),
        );
        let bytes = serialize(fresh.map(|v| v as u16), fresh.is_some(), &config);
        let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["coreVoltage"], 1250);
        assert_eq!(
            wire["coreVoltageActual"].as_u64(),
            (name == "measured").then_some(1161)
        );
        assert_eq!(wire["coreVoltageActualValid"], name == "measured");
        assert_eq!(wire["hashRate"], 942.5);
        assert_eq!(wire["stratumURL"], "selected.invalid");
        assert_eq!(wire["stratumUser"], "owner.…mary");
        assert_eq!(wire["fallbackStratumURL"], "fallback.invalid");
        assert_eq!(wire["fallbackStratumUser"], "owner.…ckup");
        assert_eq!(wire["boardVersion"], "205");
        println!(
            "B7_SYSTEM_INFO {} {}",
            name,
            std::str::from_utf8(&bytes).unwrap()
        );
    }
}
