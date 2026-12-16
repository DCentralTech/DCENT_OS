//! Actual REST router persistence with a closed hardware gate and declared
//! identity. The filesystem override exists only in this isolated test child;
//! production continues to use the canonical /data and /etc locations.

use super::*;
use axum::body::Body;
use axum::http::Request;
use dcentrald_hal::platform::HardwareMutationGate;
use tower::ServiceExt;

fn idle_state(target: &str, chip: &str) -> Arc<AppState> {
    idle_state_with_telemetry(target, chip, None)
}

fn idle_state_with_telemetry(
    target: &str,
    chip: &str,
    external_state_rx: Option<tokio::sync::watch::Receiver<crate::MinerState>>,
) -> Arc<AppState> {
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
            control_board_label: format!("{target} (image declaration)"),
            chip_type_label: chip.into(),
            external_state_rx,
        },
        HardwareMutationGate::new_closed(),
    );
    state.hardware_info.lock().unwrap().identification =
        crate::HardwareIdentification::from_evidence(
            vec![crate::HardwareIdentityEvidence::declared_asic_board_target(
                target, chip,
            )],
            Some("Initial idle image declaration; ASIC detection has not run".into()),
        );
    state
}

async fn post(router: Router, path: &str, payload: serde_json::Value) -> Response {
    router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[test]
fn initial_idle_api_config_persistence_and_activation() {
    const NAME: &str =
        "rest::initial_idle_api_tests::initial_idle_api_config_persistence_and_activation";
    if std::env::var("DCENT_COLD_API_TEST_CHILD").as_deref() != Ok("1") {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("DCENT_COLD_API_TEST_CHILD", "1")
            .status()
            .unwrap()
            .success());
        return;
    }
    let root = std::env::temp_dir().join(format!("dcent-cold-api-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let persistent = root.join("persisted.toml");
    let baked = root.join("baked.toml");
    CONFIG_TEST_PATHS
        .set((
            Box::leak(persistent.to_string_lossy().into_owned().into_boxed_str()),
            Box::leak(baked.to_string_lossy().into_owned().into_boxed_str()),
        ))
        .unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let unknown = idle_state("unregistered-target", "BM1397");
        let unknown_descriptor = current_antminer_capability_descriptor(&unknown);
        assert!(!unknown_descriptor.runtime_caps.contains(&RuntimeCapability::ConfigRw));
        let target_rows = [
            ("am2-s17p", "BM1397", "s17pro"),
            ("am2-s17plus", "BM1397", "s17plus"),
            ("am2-t17", "BM1397", "t17"),
            ("am2-t17plus", "BM1397", "t17plus"),
            ("am2-s19pro", "BM1398", "s19pro"),
            ("am1-s9i", "BM1387", "s9i"),
            ("am1-s9j", "BM1387", "s9j"),
            ("am3-s21", "BM1368", "s21"),
            ("am3-s21pro", "BM1370", "s21pro"),
            ("am3-s21xp", "BM1370", "s21xp"),
            ("am3-s19xp", "BM1366", "s19xp"),
            ("am3-s19jproa", "BM1362", "s19jproa"),
            ("am3-s19jproplus", "BM1362", "s19jproplus"),
            ("am3-s19jxp", "BM1366", "s19jxp"),
            ("am1-s9se", "BM1393", "s9se"),
            ("am1-s9k", "BM1393", "s9k"),
        ];
        for (target, chip, model) in target_rows {
            let _ = std::fs::remove_file(&persistent);
            std::fs::write(&baked, format!("[mining]\nenabled = false\nmodel = {model:?}\nfrequency_mhz = 100\nvoltage_mv = 9000\n[pool]\nurl = \"\"\nworker = \"\"\n[thermal]\nfan_max_pwm = 30\n")).unwrap();
            let state = idle_state(target, chip);
            let descriptor = current_antminer_capability_descriptor(&state);
            assert!(descriptor.runtime_caps.contains(&RuntimeCapability::ConfigRw), "{target}");
            assert!(descriptor.runtime_caps.contains(&RuntimeCapability::PoolsRw), "{target}");
            assert!(!descriptor.runtime_caps.contains(&RuntimeCapability::AsicOptions), "{target}");
            assert!(!descriptor.runtime_caps.contains(&RuntimeCapability::PowerControl), "{target}");
            assert!(!descriptor.runtime_caps.contains(&RuntimeCapability::Reboot), "{target}");
            assert!(!descriptor.fail_safe.mining_start_allowed);
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
            let router = build_router().with_state(state);
            let response = post(router.clone(), "/api/config", serde_json::json!({
                "pool": {"url":"stratum+tcp://127.0.0.1:3333", "worker":"tester", "password":"x"},
                "mining": {"enabled":true},
            })).await;
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 1_048_576).await.unwrap();
            assert_eq!(status, StatusCode::OK, "{target}: {}", String::from_utf8_lossy(&body));
            let bytes = std::fs::read(&persistent).unwrap();
            let parsed: toml::Table = toml::from_str(std::str::from_utf8(&bytes).unwrap()).unwrap();
            assert_eq!(parsed["mining"]["enabled"].as_bool(), Some(true));
            assert_eq!(parsed["mining"]["model"].as_str(), Some(model));
            assert_eq!(parsed["pool"]["worker"].as_str(), Some("tester"));
            let response = post(router, "/api/config", serde_json::json!({"mining":{"voltage_mv":30_000}})).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(std::fs::read(&persistent).unwrap(), bytes);
        }
        let router = build_router().with_state(idle_state("am2-s19pro", "BM1398"));
        assert_eq!(post(router.clone(), "/api/action/restart", serde_json::json!({})).await.status(), StatusCode::CONFLICT);
        let wake = crate::cold_activation::install_initial_idle_activation().unwrap();
        assert_eq!(post(router, "/api/action/restart", serde_json::json!({})).await.status(), StatusCode::ACCEPTED);
        tokio::time::timeout(std::time::Duration::from_millis(250), wake.notified()).await.unwrap();
    });
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn tempctrlset_persists_board_temperatures_through_protected_dispatch() {
    use crate::cgminer::{handle_command_from_peer, CgMinerCommand};

    const NAME: &str =
        "rest::initial_idle_api_tests::tempctrlset_persists_board_temperatures_through_protected_dispatch";
    if std::env::var("DCENT_TEMPCTRLSET_TEST_CHILD").as_deref() != Ok("1") {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("DCENT_TEMPCTRLSET_TEST_CHILD", "1")
            .status()
            .unwrap()
            .success());
        return;
    }
    let root = std::env::temp_dir().join(format!("dcent-tempctrlset-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    let persistent = root.join("persisted.toml");
    let baked = root.join("baked.toml");
    let baked_content = "[mining]\nenabled = false\nmodel = \"s9i\"\n[thermal]\nfan_max_pwm = 30\n";
    std::fs::write(&baked, baked_content).unwrap();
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
            let state = idle_state("am1-s9i", "BM1387");
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
            let loopback = "127.0.0.1:54321".parse().unwrap();
            let lan = "192.0.2.2:54321".parse().unwrap();
            let no_session = CgMinerCommand::parse("tempctrlset|nosess01,60,65,70").unwrap();
            let response = handle_command_from_peer(&state, &no_session, loopback).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "E");
            assert!(!persistent.exists());

            let logon = CgMinerCommand::parse("logon").unwrap();
            let session = handle_command_from_peer(&state, &logon, loopback).await;
            let sid = session["SESSION"][0]["SessionID"].as_str().unwrap();
            let setting = |fields: &str| {
                CgMinerCommand::parse(&format!("tempctrlset|{sid},{fields}\0")).unwrap()
            };
            let tuple = setting("60,65,70");
            let response = handle_command_from_peer(&state, &tuple, lan).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "E");
            assert!(!persistent.exists());

            let unknown = idle_state("unregistered-target", "BM1387");
            let response = handle_command_from_peer(&unknown, &tuple, loopback).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "E");
            assert!(!persistent.exists());

            // Sparse historical configs still inherit the live 55/65/70 °C ladder.
            for fields in ["target_temp=65", "hot_temp=71", "dangerous_temp=64"] {
                let response = handle_command_from_peer(&state, &setting(fields), loopback).await;
                assert_eq!(response["STATUS"][0]["STATUS"], "E", "{fields}");
                assert!(!persistent.exists());
            }

            let response = handle_command_from_peer(&state, &tuple, loopback).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "S");
            let table: toml::Table = std::fs::read_to_string(&persistent).unwrap().parse().unwrap();
            assert_eq!(table["thermal"]["target_temp_c"].as_integer(), Some(60));
            assert_eq!(table["thermal"]["hot_temp_c"].as_integer(), Some(65));
            assert_eq!(table["thermal"]["dangerous_temp_c"].as_integer(), Some(70));

            let named = CgMinerCommand::parse(
                &serde_json::json!({
                    "command": "tempctrlset",
                    "parameter": format!("{sid},target_temp=62,hot_temp=68,dangerous_temp=74")
                })
                .to_string(),
            )
            .unwrap();
            let response = handle_command_from_peer(&state, &named, loopback).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "S");
            let response = handle_command_from_peer(&state, &setting("target=63"), loopback).await;
            assert_eq!(response["STATUS"][0]["STATUS"], "S");
            let preserved = std::fs::read_to_string(&persistent).unwrap();
            let table: toml::Table = preserved.parse().unwrap();
            assert_eq!(table["thermal"]["target_temp_c"].as_integer(), Some(63));
            assert_eq!(table["thermal"]["hot_temp_c"].as_integer(), Some(68));
            assert_eq!(table["thermal"]["dangerous_temp_c"].as_integer(), Some(74));
            assert_eq!(table["thermal"]["fan_max_pwm"].as_integer(), Some(30));

            for fields in [
                "target=60,target_temp=61",
                "target=60,chip_hot_temp=80",
                "target=60,water_inlet_startup_temp=5",
                "target=60,fan_max_pwm=100",
                "60,hot_temp=65,70",
                "target=-1",
                "target_temp=68",
                "60,65,65",
                "60,65,91",
            ] {
                let response = handle_command_from_peer(&state, &setting(fields), loopback).await;
                assert_eq!(response["STATUS"][0]["STATUS"], "E", "{fields}");
                assert_eq!(std::fs::read_to_string(&persistent).unwrap(), preserved);
            }
            assert_eq!(std::fs::read_to_string(&baked).unwrap(), baked_content);
            assert!(state.hardware_mutation_gate.try_acquire().is_err());
        });
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn mining_capable_false_on_management_only_targets() {
    const NAME: &str =
        "rest::initial_idle_api_tests::mining_capable_false_on_management_only_targets";
    if std::env::var("DCENT_STATUS_IMAGE_TEST_CHILD").as_deref() != Ok("1") {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env("DCENT_STATUS_IMAGE_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "isolated router fixture failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }

    async fn check(state: Arc<AppState>, expected: bool, target: &str) -> serde_json::Value {
        assert!(state.hardware_mutation_gate.try_acquire().is_err());
        let response = build_router()
            .with_state(state)
            .oneshot(Request::get("/api/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["mining_capable"].as_bool(), Some(expected), "{target}");
        assert!(body["mode"].is_string() && body["chains"].is_array() && body["pool"].is_object());
        body
    }

    let root = std::env::temp_dir().join(format!("status-image-{}", Uuid::new_v4()));
    std::fs::create_dir_all(root.join("dcentos")).unwrap();
    let marker = root.join("dcentos/board_target");
    CONFIG_TEST_PATHS
        .set((
            Box::leak(
                root.join("persisted.toml")
                    .to_string_lossy()
                    .into_owned()
                    .into_boxed_str(),
            ),
            Box::leak(
                root.join("dcentrald.toml")
                    .to_string_lossy()
                    .into_owned()
                    .into_boxed_str(),
            ),
        ))
        .unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let idle = check(idle_state("am1-s9", "BM1387"), true, "idle S9").await;
        assert_eq!(idle["hashrate_ghs"].as_f64(), Some(0.0));
        assert_eq!(idle["pool"]["url"], "");
        assert_eq!(idle["mining_operation"]["consent"], "crash_cut_gap_required");

        // Each executable release composition reports capability even while idle.
        std::fs::write(&marker, b"am1-s9\n").unwrap();
        for (target, chip, consent) in [
            ("am1-s9i", "BM1387", "crash_cut_gap_required"), ("am1-s9j", "BM1387", "crash_cut_gap_required"),
            ("am1-s9se", "BM1393", "crash_cut_gap_required"), ("am1-s9k", "BM1393", "crash_cut_gap_required"),
            ("am1-s15", "BM1391", "unverified"), ("am1-t15", "BM1391", "unverified"),
            ("am2-s17p", "BM1397", "crash_cut_gap_required"), ("am2-s17plus", "BM1397", "crash_cut_gap_required"),
            ("am2-t17", "BM1397", "crash_cut_gap_required"), ("am2-t17plus", "BM1397", "crash_cut_gap_required"),
            ("am2-s19", "BM1398", "crash_cut_gap_required"), ("am2-s19a", "BM1398", "crash_cut_gap_required"),
            ("am2-s19plus", "BM1398", "crash_cut_gap_required"), ("am2-t19", "BM1398", "crash_cut_gap_required"), ("am2-s19pro", "BM1398", "crash_cut_gap_required"),
            ("am2-s17e", "BM1396", "unverified"), ("am2-t17e", "BM1396", "unverified"), ("am3-s21", "BM1368", "unverified"),
        ] {
            let body = check(idle_state(target, chip), true, target).await;
            assert_eq!(body["mining_operation"]["consent"], consent, "{target}");
            assert_eq!(body["mining_operation"]["hashing"], false, "{target}");
            assert_eq!(body["mining_operation"]["pool_configured"], false, "{target}");
            assert_eq!(body["mining_operation"]["interlock"], "unverified", "{target}");
        }
        for (target, chip) in [("am1-s11", "unknown"), ("unregistered", "BM1387")] {
            check(idle_state(target, chip), false, target).await;
        }
        let conflict = idle_state("am1-s9", "BM1387");
        conflict.hardware_info.lock().unwrap().identification.evidence.push(
            crate::HardwareIdentityEvidence::declared_asic_board_target("am2-s19", "BM1398"),
        );
        check(conflict, false, "conflict, positive marker").await;

        let mut miner = idle_state("am1-s11", "unknown").state_rx.borrow().clone();
        miner.hashrate_ghs = 2000.0;
        miner.hashrate_5s_ghs = 1900.0;
        miner.pool.status = "mining".into();
        let (work_tx, rx) = tokio::sync::watch::channel(miner);
        let proxy = idle_state_with_telemetry("am1-s11", "unknown", Some(rx));
        let active = check(proxy.clone(), false, "active pool").await;
        assert_eq!(active["pool"]["status"], "mining");
        assert_eq!(active["hashrate_ghs"].as_f64(), Some(2000.0));
        assert_eq!(active["mining_operation"]["hashing"], true);
        assert_eq!(active["mining_operation"]["consent"], "unverified");
        drop(work_tx);
        let stopped = check(proxy, false, "stopped telemetry").await;
        assert!(stopped["mining_operation"]["hashing"].is_null());

        let absent = idle_state("", "BM1387");
        check(absent.clone(), true, "marker only").await;
        std::fs::write(&marker, b"am1-s9\nam2-s19").unwrap();
        check(absent.clone(), false, "malformed marker").await;
        std::fs::remove_file(&marker).unwrap();
        check(absent, false, "missing marker").await;
        // Use the baseline public runtime-health channel so this router test
        // also compiles on the campaign base, which ignores the added field.
        let observation = |interlock, at| serde_json::from_value::<crate::RuntimeHealthSnapshot>(serde_json::json!({
            "mode": "native",
            "mining_admission": { "board_target": "am2-s17p", "observed_at_ms": at, "consent": "crash_cut_gap_acknowledged",
                "interlock": interlock, "owner_pool_configured": true }
        })).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(observation("clear", unix_time_ms()));
        assert!(crate::install_runtime_health_rx(rx));
        let admitted = check(idle_state("am2-s17p", "BM1397"), true, "bound owner verdict").await;
        assert_eq!(admitted["mining_operation"], serde_json::json!({
            "interlock": "clear", "consent": "crash_cut_gap_acknowledged", "pool_configured": true, "hashing": false
        }));
        tx.send(observation("tripped", unix_time_ms())).unwrap();
        let cut = check(idle_state("am2-s17p", "BM1397"), true, "trip despite consent").await;
        assert_eq!(cut["mining_operation"]["interlock"], "tripped");
        let other = check(idle_state("am2-s19", "BM1398"), true, "other owner").await;
        assert_eq!(other["mining_operation"]["consent"], "crash_cut_gap_required");
        tx.send(observation("clear", unix_time_ms() - 60_000)).unwrap();
        let stale = check(idle_state("am2-s17p", "BM1397"), true, "stale grant").await;
        assert_eq!(stale["mining_operation"]["interlock"], "unverified");
        tx.send(observation("clear", unix_time_ms())).unwrap();
        drop(tx);
        let gone = check(idle_state("am2-s17p", "BM1397"), true, "owner stopped").await;
        assert_eq!(gone["mining_operation"]["consent"], "crash_cut_gap_required");
    });
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "uses chroot; requires release_root.sh"]
fn cold_heating_skip_then_one_pool_wake() {
    const NAME: &str = "rest::initial_idle_api_tests::cold_heating_skip_then_one_pool_wake";
    const FIXTURE: &str = "DCENT_TEST_COLD_HEATING_ROOT";
    if let Some(root) = std::env::var_os(FIXTURE) {
        std::os::unix::fs::chroot(root).expect("run this fixture with release_root.sh");
        std::env::set_current_dir("/").unwrap();
    } else {
        for route in ["fresh", "xil-after-reset"] {
            let root = std::env::temp_dir().join(format!("heating-{}", Uuid::new_v4()));
            for part in ["etc/dcentos", "etc/dcentrald", "data/dcent", "run", "dev", "tmp"] {
                std::fs::create_dir_all(root.join(part)).unwrap();
            }
            let run = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"]).env(FIXTURE, &root)
                .env("DCENT_TEST_HEATING_ROUTE", route).output().unwrap();
            std::fs::remove_dir_all(root).unwrap();
            assert!(run.status.success(), "{route}: {}{}", String::from_utf8_lossy(&run.stdout),
                    String::from_utf8_lossy(&run.stderr));
        }
        return;
    }
    // All fixed paths, including the factory config, now live inside the test
    // root. No host files, device nodes, sockets or privileged helper exist.
    let xil = std::env::var("DCENT_TEST_HEATING_ROUTE").as_deref() == Ok("xil-after-reset");
    let (target, chip) = if xil { ("am2-s19j", "BM1362") } else { ("am3-s21", "BM1368") };
    if xil {
        // Start from the exact bytes the reset worker restores to the primary.
        // The generic fallback on this route has a different PSU policy.
        let generic = include_bytes!("../../../configs/dcentrald_s19jpro_am2_baked_default.toml");
        let restored = include_bytes!("../../../configs/dcentrald_s19jpro_xil_baked_default.toml");
        std::fs::write("/etc/dcentrald.toml", generic).unwrap();
        std::fs::write("/etc/dcentrald/xil_override.toml", restored).unwrap();
        std::fs::write("/data/dcentrald.toml", restored).unwrap();
    } else {
        let baked = include_bytes!("../../../../br2_external_dcentos/board/amlogic/am3-s21/rootfs-overlay/etc/dcentrald.toml");
        std::fs::write("/etc/dcentrald.toml", baked).unwrap();
    }
    std::fs::write("/etc/dcentos/board_target", format!("{target}\n")).unwrap();
    let load = || std::fs::read_to_string("/data/dcentrald.toml").unwrap().parse::<toml::Table>().unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let state = idle_state(target, chip);
        let router = build_router().with_state(state.clone());
        let wake = crate::cold_activation::install_initial_idle_activation().unwrap();
        for (path, body) in [
            ("/api/setup/skip-password", serde_json::json!({})),
            ("/api/setup/skip-safety", serde_json::json!({})),
            ("/api/setup/step4-mode", serde_json::json!({"mode": "home"})),
            ("/api/setup/complete", serde_json::json!({})),
        ] {
            assert_eq!(post(router.clone(), path, body).await.status(), StatusCode::OK, "{path}");
        }
        let before = load();
        assert_eq!(before["mining"]["enabled"].as_bool(), Some(true));
        assert_eq!(before["pool"]["url"].as_str(), Some(""));
        assert_eq!(before["pool"]["worker"].as_str(), Some(""));
        assert!(state.hardware_mutation_gate.try_acquire().is_err());
        let wait = || tokio::time::timeout(std::time::Duration::from_millis(150), wake.notified());
        wait().await.expect("setup completion requests a readiness check");
        for action in ["--accept-crash-cut-gap", "--revoke-crash-cut-gap"] {
            assert_eq!(post(router.clone(), "/api/mining/owner-risk",
                serde_json::json!({"action": action, "disclosure": "unsolicited"})).await.status(), StatusCode::FORBIDDEN);
        }
        assert!(wait().await.is_err());
        let request = serde_json::json!({"url": "stratum+tcp://127.0.0.1:3333", "worker": "owner", "password": "x"});
        assert_eq!(post(router, "/api/pools", request).await.status(), StatusCode::OK);
        wait().await.expect("the committed ordinary save must wake the cold child");
        let after = load();
        assert_eq!(after["pool"]["url"].as_str(), Some("stratum+tcp://127.0.0.1:3333"));
        assert_eq!(after["pool"]["worker"].as_str(), Some("owner"));
        assert_eq!(after["mining"], before["mining"]);
        if xil {
            let psu = &after["power"]["psu_override"];
            assert_eq!(psu, &before["power"]["psu_override"]);
            assert_eq!(psu["enabled"].as_bool(), Some(true));
            assert_eq!(psu["model"].as_str(), Some("APW3"));
            assert_eq!(psu["voltage_v"].as_float(), Some(12.8));
        }
        assert!(wait().await.is_err(), "one pool commit generated multiple wakeups");
        assert!(state.hardware_mutation_gate.try_acquire().is_err());
    });
}
