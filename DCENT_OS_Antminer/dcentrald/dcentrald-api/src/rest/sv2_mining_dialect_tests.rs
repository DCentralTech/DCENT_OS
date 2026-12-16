//! Dialect selection through the real REST parser, atomic save, and read path.
//! The child process isolates the production-path override from other tests.

use super::*;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

fn state() -> Arc<AppState> {
    let state = crate::build_minimal_app_state_with_hardware_mutation_gate(
        crate::MinimalAppStateInputs {
            api_config: crate::ApiConfig::default(),
            pool_url: String::new(),
            pool_protocol: "sv1".into(),
            mode: crate::OperatingMode::Standard,
            firmware_version: "test".into(),
            fan_pwm: 0,
            network_block: Default::default(),
            profile_path: "/unused".into(),
            control_board_label: "am2-s19pro (image declaration)".into(),
            chip_type_label: "BM1398".into(),
            external_state_rx: None,
        },
        dcentrald_hal::platform::HardwareMutationGate::new_closed(),
    );
    state.hardware_info.lock().unwrap().identification =
        crate::HardwareIdentification::from_evidence(
            vec![crate::HardwareIdentityEvidence::declared_asic_board_target(
                "am2-s19pro",
                "BM1398",
            )],
            Some("Config persistence test; no ASIC I/O".into()),
        );
    state
}

async fn request(router: Router, method: &str, path: &str, payload: serde_json::Value) -> Response {
    router
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

fn pool(index: usize) -> serde_json::Value {
    serde_json::json!({
        "url": format!("stratum+tcp://pool{index}.invalid:3333"),
        "worker": format!("worker{index}"), "password": "x", "priority": index,
        "protocol": "sv2", "sv2_mining_dialect": "sri_min_ntime",
    })
}

#[test]
fn sv2_mining_dialect_rest_save_reload_and_invalid_write_preservation() {
    const NAME: &str = "rest::sv2_mining_dialect_tests::sv2_mining_dialect_rest_save_reload_and_invalid_write_preservation";
    if std::env::var("DCENT_SV2_CONFIG_TEST_CHILD").as_deref() != Ok("1") {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("DCENT_SV2_CONFIG_TEST_CHILD", "1")
            .status()
            .unwrap()
            .success());
        return;
    }
    let root = std::env::temp_dir().join(format!("dcent-sv2-config-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let persistent = root.join("persisted.toml");
    let baked = root.join("baked.toml");
    std::fs::write(&baked, "[mining]\nenabled = false\n[pool]\nurl = \"stratum+tcp://old.invalid:3333\"\nworker = \"old\"\npassword = \"x\"\n").unwrap();
    CONFIG_TEST_PATHS
        .set((
            Box::leak(persistent.to_string_lossy().into_owned().into_boxed_str()),
            Box::leak(baked.to_string_lossy().into_owned().into_boxed_str()),
        ))
        .unwrap();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let state = state();
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
            let router = build_router().with_state(state);
            assert_eq!(
                read_configured_pools()[0].sv2_mining_dialect,
                "legacy_braiins"
            );

            let mut third = pool(2);
            third.as_object_mut().unwrap().remove("sv2_mining_dialect");
            let response = request(
                router.clone(),
                "POST",
                "/api/pools",
                serde_json::json!({
                    "pools": [pool(0), pool(1), third],
                }),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
            assert_eq!(body["pools"][0]["sv2_mining_dialect"], "sri_min_ntime");
            let persisted = std::fs::read(&persistent).unwrap();
            let parsed: toml::Table =
                toml::from_str(std::str::from_utf8(&persisted).unwrap()).unwrap();
            assert_eq!(
                parsed["pool"]["sv2_mining_dialect"].as_str(),
                Some("sri_min_ntime")
            );
            assert_eq!(
                parsed["pool"]["failover1"]["sv2_mining_dialect"].as_str(),
                Some("sri_min_ntime")
            );
            assert_eq!(
                parsed["pool"]["failover2"]["sv2_mining_dialect"].as_str(),
                Some("legacy_braiins")
            );
            assert_eq!(parsed["mining"]["enabled"].as_bool(), Some(false));

            let response =
                request(router.clone(), "GET", "/api/pools", serde_json::Value::Null).await;
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
            for (index, expected) in ["sri_min_ntime", "sri_min_ntime", "legacy_braiins"]
                .into_iter()
                .enumerate()
            {
                assert_eq!(body["pools"][index]["sv2_mining_dialect"], expected);
            }

            // The current editor marks inheritance explicitly for any slot.
            let mut disabled: toml::Table = toml::from_str(std::str::from_utf8(&persisted).unwrap()).unwrap();
            let section = disabled.entry("sv2").or_insert_with(|| toml::Value::Table(Default::default())).as_table_mut().unwrap();
            section.insert("experimental_ack".into(), toml::Value::Boolean(false));
            std::fs::write(&persistent, toml::to_string(&disabled).unwrap()).unwrap();
            let mut inherited = pool(1);
            inherited["inherit_sv2_mining_dialect"] = true.into();
            inherited.as_object_mut().unwrap().remove("sv2_mining_dialect");
            let response = request(router.clone(), "POST", "/api/pools",
                serde_json::json!({"pools": [pool(0), inherited, pool(2)]})).await;
            assert_eq!(response.status(), StatusCode::OK);
            let reloaded: toml::Table = toml::from_str(&std::fs::read_to_string(&persistent).unwrap()).unwrap();
            assert!(reloaded["pool"]["failover1"].get("sv2_mining_dialect").is_none());
            assert!(reloaded.get("sv2").and_then(|t| t.get("experimental_ack")).is_none());
            let response = request(router.clone(), "GET", "/api/pools", serde_json::Value::Null).await;
            let body: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap()).unwrap();
            assert_eq!(body["experimental_sv2_ack"], false);
            let mut ack_config = reloaded.clone();
            ack_config.insert("sv2".into(), toml::Value::Table(toml::Table::from_iter([
                ("experimental_ack".into(), toml::Value::Boolean(true)),
            ])));
            std::fs::write(&persistent, toml::to_string(&ack_config).unwrap()).unwrap();
            let response = request(router.clone(), "GET", "/api/pools", serde_json::Value::Null).await;
            let ack_body: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), 1_048_576).await.unwrap()).unwrap();
            assert_eq!(ack_body["experimental_sv2_ack"], true);
            assert_eq!(body["pools"][1]["inherit_sv2_mining_dialect"], true);
            assert_eq!(body["pools"][0]["inherit_sv2_mining_dialect"], false);
            std::fs::write(&persistent, &persisted).unwrap();

            for invalid in [
                serde_json::json!("auto"),
                serde_json::json!(true),
                serde_json::json!(42),
                serde_json::json!([]),
                serde_json::Value::Null,
            ] {
                let mut bad = pool(0);
                bad["sv2_mining_dialect"] = invalid.clone();
                let response = request(
                    router.clone(),
                    "POST",
                    "/api/pools",
                    serde_json::json!({"pools": [bad]}),
                )
                .await;
                assert!(response.status().is_client_error());
                assert_eq!(std::fs::read(&persistent).unwrap(), persisted);
                for slot in ["primary", "failover1", "failover2"] {
                    let dialect = serde_json::json!({"sv2_mining_dialect": invalid});
                    let update = if slot == "primary" {
                        serde_json::json!({"pool": dialect})
                    } else {
                        serde_json::json!({"pool": {(slot): dialect}})
                    };
                    let response = request(router.clone(), "POST", "/api/config", update).await;
                    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{slot}");
                    assert_eq!(std::fs::read(&persistent).unwrap(), persisted);
                }
            }
            let before = read_pool_audit_snapshot();
            let mut inherited = before.clone();
            inherited.pools[0].inherit_sv2_mining_dialect = !before.pools[0].inherit_sv2_mining_dialect;
            assert_eq!(pool_config_changed_fields(&before, &inherited),
                       vec!["pool.primary.sv2_mining_dialect"]);
            let mut pools = read_configured_pools();
            pools[0].sv2_mining_dialect = "legacy_braiins".into();
            let mut after = before.clone();
            after.pools[0].sv2_mining_dialect = pools[0].sv2_mining_dialect.clone();
            assert_eq!(
                pool_config_changed_fields(&before, &after),
                vec!["pool.primary.sv2_mining_dialect"]
            );

            // A complete pool save must replace an invalid preexisting pool
            // value instead of acknowledging a write that left it untouched.
            std::fs::write(
                &persistent,
                "pool = \"old-placeholder\"\n[mining]\nenabled = false\n[retained]\nmarker = \"unchanged\"\n",
            )
            .unwrap();
            let response = request(
                router,
                "POST",
                "/api/pools",
                serde_json::json!({"pools": [pool(0), pool(1)]}),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let repaired: toml::Table =
                toml::from_str(&std::fs::read_to_string(&persistent).unwrap()).unwrap();
            assert_eq!(repaired["pool"]["url"].as_str(), Some("stratum+tcp://pool0.invalid:3333"));
            assert_eq!(repaired["pool"]["failover1"]["url"].as_str(), Some("stratum+tcp://pool1.invalid:3333"));
            assert_eq!(repaired["pool"]["sv2_mining_dialect"].as_str(), Some("sri_min_ntime"));
            assert_eq!(repaired["mining"]["enabled"].as_bool(), Some(false));
            assert_eq!(repaired["retained"]["marker"].as_str(), Some("unchanged"));
        });
    std::fs::remove_dir_all(root).unwrap();
}
