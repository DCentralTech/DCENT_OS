//! Real router/CG read responses from explicitly declared, hardware-idle fixtures.

use super::*;
use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

fn fixture(target: &str, chip: &str) -> Arc<AppState> {
    let state = crate::build_minimal_app_state_with_hardware_mutation_gate(
        crate::MinimalAppStateInputs {
            api_config: crate::ApiConfig::default(),
            pool_url: String::new(),
            pool_protocol: "sv1".to_string(),
            mode: dcentrald_api_types::OperatingMode::Standard,
            firmware_version: "model-display-test".to_string(),
            fan_pwm: 0,
            network_block: crate::NetworkBlockConfig::default(),
            profile_path: "/tmp/dcent-model-display-unused".to_string(),
            control_board_label: format!("{target} (image declaration)"),
            chip_type_label: chip.to_string(),
            external_state_rx: None,
        },
        dcentrald_hal::platform::HardwareMutationGate::new_closed(),
    );
    state.hardware_info.lock().unwrap().identification =
        crate::HardwareIdentification::from_evidence(
            vec![crate::HardwareIdentityEvidence::declared_asic_board_target(
                target, chip,
            )],
            Some("Test fixture: image declaration only; no hardware observed".to_string()),
        );
    state
}

async fn get(router: axum::Router, path: &str) -> Value {
    let response = router
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn collect(state: &Arc<AppState>) -> Value {
    let router = build_router().with_state(state.clone());
    let mut result = serde_json::Map::new();
    for (key, path) in [
        ("info", "/api/system/info"),
        ("asic", "/api/system/asic"),
        ("fleet", "/api/fleet/miners"),
        ("swarm", "/api/swarm"),
        ("stock", "/api/miner/type"),
        ("capability", "/api/v1/capabilities"),
        ("update_metadata", "/api/system/update/metadata"),
    ] {
        result.insert(key.to_string(), get(router.clone(), path).await);
    }
    result.insert(
        "cg_version".to_string(),
        crate::cgminer::handle_command_arc(
            state,
            &crate::cgminer::CgMinerCommand::parse(r#"{"command":"version"}"#).unwrap(),
        )
        .await,
    );
    let miner = state.state_rx.borrow().clone();
    let hw = state.hardware_info.lock().unwrap().clone();
    result.insert(
        "shared_config".to_string(),
        serde_json::to_value(shared_config_snapshot(
            state,
            &toml::Table::new(),
            &miner,
            &hw,
        ))
        .unwrap(),
    );
    Value::Object(result)
}

fn assert_idle_unchanged(state: &Arc<AppState>, before: &crate::HardwareIdentification) {
    let hw = state.hardware_info.lock().unwrap();
    assert_eq!(&hw.identification, before);
    let miner = state.state_rx.borrow();
    assert_eq!(miner.hashrate_ghs, 0.0);
    assert_eq!(miner.hashrate_5s_ghs, 0.0);
    assert_eq!(miner.accepted, 0);
    assert_eq!(miner.rejected, 0);
    assert!(miner.chains.is_empty());
    assert!(state.hardware_mutation_gate.try_acquire().is_err());
}

fn assert_surfaces(value: &Value, label: &str, chip: &str) {
    assert_eq!(value["info"]["model"], label);
    assert_eq!(value["info"]["deviceModel"], label);
    assert_eq!(value["info"]["chip_type"], chip);
    assert_eq!(value["info"]["chain_count"], 0);
    assert_eq!(value["info"]["chip_count"], 0);
    assert_eq!(value["info"]["hashrate_ghs"], 0.0);
    assert_eq!(value["asic"]["deviceModel"], label);
    assert_eq!(value["fleet"]["miners"][0]["model"], label);
    assert_eq!(value["swarm"]["local"]["display_name"], label);
    assert_eq!(value["swarm"]["local"]["board_model"], label);
    assert_eq!(value["stock"]["model"], label);
    assert_eq!(value["stock"]["asic"], if chip.trim().is_empty() { "unknown" } else { chip });
    assert_eq!(value["stock"]["chain_count"], 0);
    assert_eq!(value["stock"]["chip_count"], 0);
    assert_eq!(value["stock"]["firmware"], "DCENTos");
    assert_eq!(value["cg_version"]["VERSION"][0]["Type"], label);
    assert_eq!(value["cg_version"]["VERSION"][0]["Firmware"], "DCENTOS");
    assert_eq!(value["info"]["firmware"], "DCENTos");
}

#[tokio::test]
async fn exact_model_display_real_router_cg_fleet_and_swarm() {
    for (target, chip, label) in [
        ("am2-s19", "BM1398", "Antminer S19"),
        ("am2-t19", "BM1398", "Antminer T19"),
        ("am2-s19a", "BM1398", "Antminer S19a"),
        ("am2-s19plus", "BM1398", "Antminer S19+"),
        ("am2-s19pro", "BM1398", "Antminer S19 Pro"),
        ("am1-s9i", "BM1387", "Antminer S9i"),
        ("am1-s9j", "BM1387", "Antminer S9j"),
        ("am2-t17e", "BM1396", "Antminer T17e"),
        ("am1-s15", "BM1391", "Antminer S15"),
        ("am1-t15", "BM1391", "Antminer T15"),
        ("am3-s21xp", "BM1370", "Antminer S21 XP"),
        ("am2-s19j", "BM1362", "Antminer S19j"),
    ] {
        let state = fixture(target, chip);
        let before = state.hardware_info.lock().unwrap().identification.clone();
        let value = collect(&state).await;
        assert_surfaces(&value, label, chip);
        assert_eq!(value["info"]["identification_confidence"], "low");
        assert_eq!(value["capability"]["identity"]["confidence"], "low");
        assert_eq!(value["capability"]["identity"]["deviceModel"], label);
        assert_idle_unchanged(&state, &before);
    }
}

#[tokio::test]
async fn exact_model_display_conflicts_unknown_legacy_and_near_aliases_keep_fallbacks() {
    for (target, chip, label) in [
        ("unknown", "BM1398", "Antminer S19 Pro"),
        (" am2-t19", "BM1398", "Antminer S19 Pro"),
        ("AM2-T19", "BM1398", "Antminer S19 Pro"),
        ("am2_t19", "BM1398", "Antminer S19 Pro"),
        ("am2-t19", "BM1362", "Antminer S19j Pro"),
        ("am2-t19", "BM1398S", "Antminer (BM1398S)"),
        ("am2-t19", "BM9999", "Antminer (BM9999)"),
        ("am2-t19", "", "Antminer (unknown ASIC)"),
    ] {
        let state = fixture(target, chip);
        let value = collect(&state).await;
        assert_surfaces(&value, label, chip);
    }

    for mode in [
        "legacy",
        "conflicting_target",
        "config_chip",
        "observed_chip",
        "measured_chip",
        "malformed_claim",
    ] {
        let state = fixture("am2-t19", "BM1398");
        {
            let mut hw = state.hardware_info.lock().unwrap();
            match mode {
                "legacy" => {
                    hw.identification = Default::default();
                    hw.identification.sources = vec!["board_target:am2-t19->BM1398".to_string()];
                }
                "conflicting_target" => hw.identification.push_evidence(
                    crate::HardwareIdentityEvidence::declared_asic_board_target(
                        "am2-s19", "BM1398",
                    ),
                ),
                "config_chip" => hw.identification.push_evidence(
                    crate::HardwareIdentityEvidence::declared_asic_config("s19jpro", "BM1362"),
                ),
                "observed_chip" => {
                    hw.identification
                        .push_evidence(crate::HardwareIdentityEvidence {
                            claim: crate::HardwareIdentityClaim::AsicFamily,
                            source: crate::HardwareIdentityEvidenceSource::Observed(
                                crate::ObservedIdentitySource::PlatformProbe,
                            ),
                            source_value: "synthetic observation fixture".to_string(),
                            resolved_value: "BM1362".to_string(),
                            composition: None,
                        })
                }
                "measured_chip" => hw.identification.push_evidence(
                    crate::HardwareIdentityEvidence::measured_asic_enumeration(
                        0x1362,
                        "BM1362",
                        crate::HardwareCompositionToken::new(1, "synthetic test token"),
                    ),
                ),
                "malformed_claim" => {
                    hw.identification.evidence[0].claim = crate::HardwareIdentityClaim::ControlBoard
                }
                _ => unreachable!(),
            }
        }
        let before = state.hardware_info.lock().unwrap().identification.clone();
        assert_surfaces(&collect(&state).await, "Antminer S19 Pro", "BM1398");
        assert_idle_unchanged(&state, &before);
    }
}

#[tokio::test]
async fn exact_model_display_duplicate_declarations_and_default_profile_compatibility() {
    let state = fixture("am2-t19", "BM1398");
    state
        .hardware_info
        .lock()
        .unwrap()
        .identification
        .push_evidence(crate::HardwareIdentityEvidence::declared_asic_board_target(
            "am2-t19", "BM1398",
        ));
    assert_surfaces(&collect(&state).await, "Antminer T19", "BM1398");
    for (chip, expected) in [
        ("BM1387", "Antminer S9"),
        ("bm1362", "Antminer S19j Pro"),
        ("BM1366", "Antminer S19 XP"),
    ] {
        let state = fixture("unknown", chip);
        state.hardware_info.lock().unwrap().identification = Default::default();
        assert_surfaces(&collect(&state).await, expected, chip);
    }
}

#[tokio::test]
async fn exact_model_display_capture_full_responses_and_preserve_idle_state() {
    let mut snapshots = serde_json::Map::new();
    for (case, target, chip, hashboard) in [
        ("am2-t19", "am2-t19", "BM1398", None),
        ("am1-s9i", "am1-s9i", "BM1387", None),
        ("am2-t17e", "am2-t17e", "BM1396", None),
        ("am1-s15", "am1-s15", "BM1391", None),
        ("am3-s19xp", "am3-s19xp", "BM1366", None),
        ("fallback-empty", "unknown", "", None),
        ("fallback-unknown", "unknown", "BM9999", None),
        ("fallback-hashboard", "unknown", "BM9999", Some("BHB42831")),
    ] {
        let state = fixture(target, chip);
        let before = state.hardware_info.lock().unwrap().identification.clone();
        state.hardware_info.lock().unwrap().hb_type = hashboard.map(str::to_string);
        snapshots.insert(case.to_string(), collect(&state).await);
        assert_idle_unchanged(&state, &before);
    }
    // Optional explicit test-runner export for a paired old/new whole-response
    // oracle. Normal tests still perform real requests and state/gate assertions.
    if let Some(directory) = std::env::var_os("DCENT_TEST_MODEL_DISPLAY_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        assert!(directory.is_absolute());
        assert!(tokio::fs::symlink_metadata(&directory)
            .await
            .unwrap()
            .is_dir());
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("responses.json"))
            .await
            .unwrap();
        use tokio::io::AsyncWriteExt;
        let mut bytes = serde_json::to_vec_pretty(&snapshots).unwrap();
        bytes.push(b'\n');
        file.write_all(&bytes).await.unwrap();
    }
}

#[tokio::test]
async fn exact_model_display_cg_devdetails_preserves_explicit_fixture_inventory() {
    let mut state = fixture("am2-t19", "BM1398");
    let mut miner = state.state_rx.borrow().clone();
    // Synthetic zero-work inventory for the read response only; no chain was
    // discovered, energized or driven. Initial-idle zero-chain tests stay separate.
    miner.chains.push(crate::ChainState {
        id: 7,
        chips: 0,
        frequency_mhz: 0,
        voltage_mv: 0,
        temp_c: 0.0,
        temp_source: None,
        hashrate_ghs: 0.0,
        errors: 0,
        status: "Disabled".to_string(),
    });
    let before_miner = serde_json::to_value(&miner).unwrap();
    let (_sender, receiver) = tokio::sync::watch::channel(miner);
    Arc::get_mut(&mut state).unwrap().state_rx = receiver;
    let before_identity = state.hardware_info.lock().unwrap().identification.clone();
    let result = crate::cgminer::handle_command_arc(
        &state,
        &crate::cgminer::CgMinerCommand::parse(r#"{"command":"devdetails"}"#).unwrap(),
    )
    .await;
    assert_eq!(result["DEVDETAILS"].as_array().unwrap().len(), 1);
    assert_eq!(result["DEVDETAILS"][0]["Model"], "Antminer T19");
    assert_eq!(result["DEVDETAILS"][0]["Name"], "BM1398");
    assert_eq!(result["DEVDETAILS"][0]["Driver"], "bitmain");
    assert_eq!(result["DEVDETAILS"][0]["Device Path"], "chain7");
    assert_eq!(
        serde_json::to_value(state.state_rx.borrow().clone()).unwrap(),
        before_miner
    );
    assert_eq!(
        state.hardware_info.lock().unwrap().identification,
        before_identity
    );
    assert!(state.hardware_mutation_gate.try_acquire().is_err());
}
