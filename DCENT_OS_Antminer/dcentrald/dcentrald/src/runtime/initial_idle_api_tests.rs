//! Host-only observations of the actual idle API composition. The task-local
//! observer copies its AppState; it cannot supply identity, gates, or receipts.

use std::cell::RefCell;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use dcentrald_api::{AppState, HardwareIdentityEvidenceLevel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use super::spawn_initial_idle_api;
use crate::config::DcentraldConfig;

tokio::task_local! {
    static OBSERVER: RefCell<Option<oneshot::Sender<Arc<AppState>>>>;
}

pub(super) fn observe_app_state(state: &Arc<AppState>) {
    let _ = OBSERVER.try_with(|observer| {
        if let Some(sender) = observer.borrow_mut().take() {
            let _ = sender.send(state.clone());
        }
    });
}

fn isolated_child(name: &str) -> bool {
    let exact = format!("runtime::api::initial_idle_api_tests::{name}");
    if std::env::var("DCENT_T17E_IDLE_API_TEST_CHILD").as_deref() == Ok(name) {
        // No canonical config/auth mutation, target device, or release-image
        // auth initialization is appropriate in this host fixture.
        for path in [
            "/data/dcentrald.toml",
            "/etc/dcentrald.toml",
            "/data/dcent/auth.json",
            "/etc/dcentos/release-image",
        ] {
            assert!(!Path::new(path).exists(), "host fixture refuses {path}");
        }
        // Hardware device nodes are refused only when THIS process can open
        // them for mutation. Bare existence is not a miner marker on a
        // production Linux desk host: `/dev/mem` and `/dev/i2c-0` exist on
        // the Ubuntu desk (they were absent under the WSL desk where this
        // fixture was written) but are root-owned and unopenable by the
        // unprivileged test user — inert, exactly the case the fixture must
        // allow. A run that CAN open one of these nodes (e.g. root on a
        // host with live /dev/mem or a real UIO/i2c miner device) still
        // refuses, preserving the "never touch a target device" contract.
        for path in ["/dev/mem", "/dev/uio0", "/dev/i2c-0"] {
            if std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .is_ok()
            {
                panic!("host fixture refuses mutable access to {path}");
            }
        }
        // Pre-warm the telemetry-receipt engine before any timed API
        // fixture: engine init hashes the running executable, and this
        // crate's debug test binary is ~0.5 GB — on a CPU without SHA
        // extensions (this desk's E5-2640 v2) that soft SHA-256 pass takes
        // tens of seconds. Inside the single-threaded test runtime the
        // receipt sampler's first tick would hold the only worker thread
        // for that long, starving the API accept loops past the 5 s
        // loopback window — a host-capacity artifact, not a server defect
        // (the production runtime is multi-threaded and hides this
        // one-time cost). Forcing the process-global LazyLock here pays it
        // ahead of every timed assertion, exactly once per child.
        let _ = dcentrald_api::routes::telemetry_receipts::device_receipt_pubkey_hex();
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &exact, "--nocapture"])
        .env("DCENT_T17E_IDLE_API_TEST_CHILD", name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated child {exact}:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout).replace('\n', "\n| "),
        String::from_utf8_lossy(&output.stderr).replace('\n', "\n| ")
    );
    false
}

fn idle_config(target: Option<&str>) -> (DcentraldConfig, [TcpListener; 2]) {
    let held = [
        TcpListener::bind(("127.0.0.1", 0)).unwrap(),
        TcpListener::bind(("127.0.0.1", 0)).unwrap(),
    ];
    let mut config = match target {
        Some("am2-s17e") => toml::from_str(include_str!(
            "../../../configs/beta/am2-s17e-baked-default.toml"
        )).unwrap(),
        Some("am2-t17e") => toml::from_str(include_str!(
            "../../../configs/beta/am2-t17e-baked-default.toml"
        )).unwrap(),
        Some("am2-s19j" | "am2-s19pro" | "am2-s19" | "am2-t19" | "am2-s19a" | "am2-s19plus"
            | "am1-s15" | "am1-t15" | "am3-s19jpro-aml")
        | None => DcentraldConfig::management_only_default(),
        Some(other) => panic!("unknown native idle fixture {other}"),
    };
    config.mining.passthrough = false;
    config.api.http_bind = "127.0.0.1".into();
    config.api.http_port = held[0].local_addr().unwrap().port();
    config.api.cgminer_port = held[1].local_addr().unwrap().port();
    config.api.cgminer_bind_lan = false;
    config.api.cgminer_lan_writes = false;
    assert!(!config.mining_start_enabled());
    (config, held)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn assert_declared_closed(state: &AppState, target: &str, chip: &str) {
    assert!(state.hardware_mutation_gate.try_acquire().is_err());
    let hardware = state.hardware_info.lock().unwrap();
    assert_eq!(hardware.control_board, format!("{target} (image declaration)"));
    assert_eq!(hardware.chip_type, chip);
    let identity = &hardware.identification;
    assert_eq!(identity.declared_board_target(), Some(target));
    assert_eq!(identity.evidence[0].claim, dcentrald_api::HardwareIdentityClaim::AsicFamily);
    assert_eq!(identity.evidence[0].source, dcentrald_api::HardwareIdentityEvidenceSource::Declared(
        dcentrald_api::DeclaredIdentitySource::BoardTarget,
    ));
    assert_eq!(identity.evidence.len(), 1);
    assert_eq!(
        identity.evidence[0].level(),
        HardwareIdentityEvidenceLevel::Declared
    );
    assert_eq!(identity.evidence[0].source_value, target);
    assert_eq!(identity.evidence[0].resolved_value, chip);
    assert!(identity.evidence[0].composition.is_none());
    assert!(identity
        .note
        .as_deref()
        .unwrap()
        .contains("ASIC detection has not run"));
    drop(hardware);
    let miner = state.state_rx.borrow();
    assert!(miner.chains.is_empty());
    assert_eq!(miner.hashrate_ghs, 0.0);
    assert_eq!(miner.accepted, 0);
    assert_eq!(miner.fans.pwm, 0);
    drop(miner);
    // This is the real internal control entry, independent of HTTP auth.
    // Its capability refusal and the actual gate refusal are distinct checks.
    let error = dcentrald_api::rest::grpc_bridge_set_fan(state, 30).unwrap_err();
    assert!(error.contains("capability"), "{error}");
}

fn expected_declared_model(target: &str) -> &'static str {
    match target {
        "am2-s17e" => "Antminer S17e",
        "am2-t17e" => "Antminer T17e",
        "am2-s19pro" => "Antminer S19 Pro",
        "am2-s19" => "Antminer S19",
        "am2-t19" => "Antminer T19",
        "am2-s19a" => "Antminer S19a",
        "am2-s19plus" => "Antminer S19+",
        "am2-s19j" => "Antminer S19j",
        "am1-s15" => "Antminer S15",
        "am1-t15" => "Antminer T15",
        "am3-s19jpro-aml" => "Antminer S19j Pro",
        _ => panic!("unreviewed idle model display fixture {target}"),
    }
}

async fn loopback_readback(http_port: u16, cgminer_port: u16, target: &str, chip: &str) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let info = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match client
                .get(format!("http://127.0.0.1:{http_port}/api/system/info"))
                .send()
                .await
            {
                Ok(response) => {
                    break response
                        .error_for_status()
                        .unwrap()
                        .json::<serde_json::Value>()
                        .await
                        .unwrap()
                }
                Err(error) if error.is_connect() => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(error) => panic!("idle API response failed: {error}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(info["model"], expected_declared_model(target));
    assert_eq!(info["deviceModel"], expected_declared_model(target));
    assert_eq!(info["board_target"], target);
    assert_eq!(info["chip_type"], chip);
    assert_eq!(info["identification_confidence"], "low");
    assert_eq!(info["chip_count"], 0);
    assert_eq!(info["chain_count"], 0);
    assert_eq!(info["hashrate_ghs"], 0.0);
    assert_eq!(info["live_power_available"], false);
    let mut cg = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(stream) = tokio::net::TcpStream::connect(("127.0.0.1", cgminer_port)).await {
                break stream;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    cg.write_all(b"{\"command\":\"summary\"}\n").await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), cg.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["SUMMARY"][0]["Accepted"], 0);
    assert_eq!(body["SUMMARY"][0]["MHS av"], 0.0);
    // Separate real CGMiner request: NUL framing must not require client EOF.
    let mut cg = tokio::net::TcpStream::connect(("127.0.0.1", cgminer_port)).await.unwrap();
    cg.write_all(b"{\"command\":\"version\"}\0").await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), cg.read_to_end(&mut bytes))
        .await.unwrap().unwrap();
    while bytes.last() == Some(&0) { bytes.pop(); }
    let version: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(version["VERSION"][0]["Type"], expected_declared_model(target));
    assert_eq!(version["VERSION"][0]["Firmware"], "DCENTOS");
}

fn assert_listeners_retired(ports: [u16; 2]) {
    for port in ports {
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
}

#[test]
fn t17e_initial_idle_api_loopback_identity_gate_and_owned_listener_cleanup() {
    if !isolated_child("t17e_initial_idle_api_loopback_identity_gate_and_owned_listener_cleanup") {
        return;
    }
    idle_api_loopback_identity_gate_and_owned_listener_cleanup("am2-t17e", "BM1396");
}

#[test]
fn s17e_initial_idle_api_loopback_identity_gate_and_owned_listener_cleanup() {
    if !isolated_child("s17e_initial_idle_api_loopback_identity_gate_and_owned_listener_cleanup") {
        return;
    }
    idle_api_loopback_identity_gate_and_owned_listener_cleanup("am2-s17e", "BM1396");
}

#[test]
fn s19j_native_sd_idle_api_declares_identity_with_closed_hardware_gate() {
    if !isolated_child("s19j_native_sd_idle_api_declares_identity_with_closed_hardware_gate") {
        return;
    }
    // Retail APW12 am2-s19j cold-activates from /etc/dcentrald.toml (decoupled from
    // Loki xil_override.toml in ), while non-canonical paths and ephemeral
    // media remain ineligible.
    let (config, held) = idle_config(Some("am2-s19j"));
    assert!(crate::runtime::cold_activation::eligible(
        "am2-s19j", &config, "/etc/dcentrald.toml", true, false, false,
    ));
    assert!(!crate::runtime::cold_activation::eligible(
        "am2-s19j", &config, "/tmp/dcentrald.toml", true, false, false,
    ));
    assert!(!crate::runtime::cold_activation::eligible(
        "am2-s19j", &config, "/etc/dcentrald.toml", true, false, true,
    ));
    drop(held);
    idle_api_loopback_identity_gate_and_owned_listener_cleanup("am2-s19j", "BM1362");
}

fn idle_api_loopback_identity_gate_and_owned_listener_cleanup(target: &str, chip: &str) {
    let (config, held) = idle_config(Some(target));
    let ports = [config.api.http_port, config.api.cgminer_port];
    let shutdown = CancellationToken::new();
    let rt = runtime();
    rt.block_on(async {
        let (tx, rx) = oneshot::channel();
        drop(held);
        let (cg, http) = OBSERVER
            .scope(
                RefCell::new(Some(tx)),
                spawn_initial_idle_api(config, target, shutdown.clone()),
            )
            .await
            .unwrap();
        let state = rx.await.unwrap();
        assert_declared_closed(&state, target, chip);
        loopback_readback(ports[0], ports[1], target, chip).await;
        assert!(!cg.is_finished() && !http.is_finished());
        shutdown.cancel();
        // API listener ownership is explicit: notification cancellation alone
        // does not retire these handles. Abort and join the two owned tasks.
        cg.abort();
        http.abort();
        assert!(cg.await.unwrap_err().is_cancelled());
        assert!(http.await.unwrap_err().is_cancelled());
        assert_declared_closed(&state, target, chip);
    });
    drop(rt);
    assert_listeners_retired(ports);
}

#[test]
fn t17e_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("t17e_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-t17e", "BM1396");
}

#[test]
fn s17e_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("s17e_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-s17e", "BM1396");
}

fn default_disabled_cold_idle_survives_poll_until_cancellation(target: &str, chip: &str) {
    assert_eq!(crate::model::board_target_chip_label(target), Some(chip));
    let (config, held) = idle_config(Some(target));
    assert!(crate::runtime::cold_activation::eligible(
        target,
        &config,
        "/etc/dcentrald.toml",
        true,
        false,
        false
    ));
    let ports = [config.api.http_port, config.api.cgminer_port];
    let shutdown = CancellationToken::new();
    let rt = runtime();
    rt.block_on(async {
        let (tx, rx) = oneshot::channel();
        drop(held);
        let idle = OBSERVER.scope(
            RefCell::new(Some(tx)),
            crate::runtime::cold_activation::run(config, target, shutdown.clone()),
        );
        tokio::pin!(idle);
        tokio::select! {
            result = &mut idle => panic!("cold idle exited before API construction: {result:?}"),
            state = rx => {
                let state = state.expect("actual idle AppState observer");
                assert_declared_closed(&state, target, chip);
                // Drive the same idle future alongside requests and a real
                // polling interval; no readiness or clock value is injected.
                tokio::select! {
                    result = &mut idle => panic!("cold idle terminated while disabled: {result:?}"),
                    _ = async {
                        loopback_readback(ports[0], ports[1], target, chip).await;
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                        loopback_readback(ports[0], ports[1], target, chip).await;
                    } => {}
                }
                assert_declared_closed(&state, target, chip);
                shutdown.cancel();
                tokio::time::timeout(Duration::from_secs(2), &mut idle).await.unwrap().unwrap();
                assert_declared_closed(&state, target, chip);
            }
        }
    });
    // cold_activation retains its API until process/runtime termination. This
    // mirrors its shutdown boundary and retires all detached notification/API
    // tasks; do not claim that cancellation alone closes the API listeners.
    drop(rt);
    assert_listeners_retired(ports);
}

#[test]
fn bm1396_initial_idle_api_refuses_legacy_aliases_and_near_suffixes_before_composition() {
    if !isolated_child("bm1396_initial_idle_api_refuses_legacy_aliases_and_near_suffixes_before_composition") {
        return;
    }
    runtime().block_on(async {
        for target in [
            "am2-s17",
            "am2-s17e-extra",
            "am2-s17e ",
            "AM2-S17E",
            "am2-t17e-plus",
            "am2-t17e-",
            "am2-t17ex",
            "AM2-T17E",
            "am2-t17e ",
        ] {
            let (config, held) = idle_config(None);
            let ports = [config.api.http_port, config.api.cgminer_port];
            let (tx, rx) = oneshot::channel();
            drop(held);
            let error = OBSERVER
                .scope(
                    RefCell::new(Some(tx)),
                    spawn_initial_idle_api(config, target, CancellationToken::new()),
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("no initial idle API composition for {target}")
            );
            assert!(
                rx.await.is_err(),
                "refused target constructed AppState: {target}"
            );
            assert_listeners_retired(ports);
        }
    });
}

#[test]
fn bm1398_s19pro_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("bm1398_s19pro_default_disabled_cold_idle_survives_poll_until_cancellation")
    {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-s19pro", "BM1398");
}

#[test]
fn bm1398_s19_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("bm1398_s19_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-s19", "BM1398");
}

#[test]
fn bm1398_t19_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("bm1398_t19_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-t19", "BM1398");
}

#[test]
fn bm1398_s19a_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("bm1398_s19a_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-s19a", "BM1398");
}

#[test]
fn bm1398_s19plus_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("bm1398_s19plus_default_disabled_cold_idle_survives_poll_until_cancellation")
    {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am2-s19plus", "BM1398");
}

#[test]
fn bm1398_initial_idle_api_refuses_neighbors_and_near_aliases_before_composition() {
    if !isolated_child(
        "bm1398_initial_idle_api_refuses_neighbors_and_near_aliases_before_composition",
    ) {
        return;
    }
    runtime().block_on(async {
        for target in [
            "am2-s19jpro",
            "am2-s19j-extra",
            "AM2-S19J",
            "am2-s19apro",
            "am2-s19-extra",
            "am2-s19a-extra",
            "am2-s19plus-extra",
            "am2-t19-extra",
            "AM2-S19",
            "am2s19",
            "",
        ] {
            let (config, held) = idle_config(None);
            let ports = [config.api.http_port, config.api.cgminer_port];
            let (tx, rx) = oneshot::channel();
            drop(held);
            let error = OBSERVER
                .scope(
                    RefCell::new(Some(tx)),
                    spawn_initial_idle_api(config, target, CancellationToken::new()),
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("no initial idle API composition for {target}")
            );
            assert!(
                rx.await.is_err(),
                "refused target constructed AppState: {target}"
            );
            assert_listeners_retired(ports);
        }
    });
}

#[test]
fn s15_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("s15_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am1-s15", "BM1391");
}

#[test]
fn t15_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("t15_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am1-t15", "BM1391");
}

#[test]
fn s19jpro_aml_default_disabled_cold_idle_survives_poll_until_cancellation() {
    if !isolated_child("s19jpro_aml_default_disabled_cold_idle_survives_poll_until_cancellation") {
        return;
    }
    default_disabled_cold_idle_survives_poll_until_cancellation("am3-s19jpro-aml", "BM1362");
}

#[test]
fn standalone_api_publishes_live_stats_and_grpc_snapshot() {
    if !isolated_child("standalone_api_publishes_live_stats_and_grpc_snapshot") {
        return;
    }
    runtime().block_on(async {
        let (mut config, held) = idle_config(None);
        let held_grpc = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let grpc_port = held_grpc.local_addr().unwrap().port();
        config.api.grpc.enabled = true;
        config.api.grpc.bind = "127.0.0.1".into();
        config.api.grpc.port = grpc_port;
        config.api.grpc.reflection = false;
        drop(held);
        drop(held_grpc);

        let initial_miner = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        let (state_tx, state_rx) = tokio::sync::watch::channel(initial_miner);
        let shutdown = CancellationToken::new();
        let (obs_tx, obs_rx) = oneshot::channel();
        let (cg_handle, http_handle) = OBSERVER
            .scope(
                RefCell::new(Some(obs_tx)),
                super::spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
                    config.clone(),
                    dcentrald_api::RuntimeHealthMode::Native,
                    None,
                    Some(state_rx),
                    dcentrald_hal::platform::HardwareMutationGate::new_closed(),
                    shutdown.clone(),
                ),
            )
            .await
            .expect("standalone live-state API starts");
        let app_state = obs_rx.await.expect("observed AppState");
        let mut stats_rx = app_state.stats_tx.subscribe();

        // Send first distinct MinerState snapshot.
        let mut first = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        first.hashrate_ghs = 50_000.0;
        first.pool.url = "stratum+tcp://pool-one.example:3333".into();
        first.pool.worker = "worker.one".into();
        first.fans.pwm = 30;
        first.fans.rpm = 3100;
        state_tx.send(first).unwrap();

        let stats_frame = tokio::time::timeout(Duration::from_secs(2), stats_rx.recv())
            .await
            .expect("live stats frame deadline")
            .expect("live stats broadcast frame");
        assert!(stats_frame.contains("50000"), "expected live hashrate in stats frame: {stats_frame}");

        let snap1 = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(snap) = dcentrald_api_grpc::runtime_snapshot() {
                    if (snap.status.hashrate_ths - 50.0).abs() < 1e-6 {
                        return snap;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("first gRPC snapshot projection");
        assert_eq!(snap1.pools[0].url, "stratum+tcp://pool-one.example:3333");
        assert_eq!(snap1.fan.fans[0].rpm, 3100);
        assert_eq!(snap1.fan.fans[0].pwm, 30);

        // Send second distinct MinerState snapshot.
        let mut second = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        second.hashrate_ghs = 95_000.0;
        second.pool.url = "stratum+tcp://pool-two.example:3333".into();
        second.pool.worker = "worker.two".into();
        second.fans.pwm = 25;
        second.fans.rpm = 2750;
        state_tx.send(second).unwrap();

        let snap2 = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(snap) = dcentrald_api_grpc::runtime_snapshot() {
                    if (snap.status.hashrate_ths - 95.0).abs() < 1e-6 {
                        return snap;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("second gRPC snapshot projection");
        assert_eq!(snap2.pools[0].url, "stratum+tcp://pool-two.example:3333");
        assert_eq!(snap2.fan.fans[0].rpm, 2750);

        // Cancel first owner -> gRPC snapshot MUST withdraw to None (UNAVAILABLE).
        shutdown.cancel();
        cg_handle.abort();
        http_handle.abort();
        let _ = cg_handle.await;
        let _ = http_handle.await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if dcentrald_api_grpc::runtime_snapshot().is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled owner must withdraw gRPC snapshot to None");

        // Fresh successor owner takes over cleanly.
        let (mut config2, held2) = idle_config(None);
        config2.api.grpc.enabled = true;
        config2.api.grpc.bind = "127.0.0.1".into();
        config2.api.grpc.port = grpc_port;
        config2.api.grpc.reflection = false;
        drop(held2);
        let mut third = dcentrald_api::MinerState::empty(dcentrald_api::OperatingMode::Standard);
        third.hashrate_ghs = 110_000.0;
        third.pool.url = "stratum+tcp://pool-three.example:3333".into();
        let (_state_tx2, state_rx2) = tokio::sync::watch::channel(third);
        let shutdown2 = CancellationToken::new();
        let (cg2, http2) = super::spawn_proxy_mode_api_with_state_and_hardware_mutation_gate(
            config2,
            dcentrald_api::RuntimeHealthMode::Native,
            None,
            Some(state_rx2),
            dcentrald_hal::platform::HardwareMutationGate::new_closed(),
            shutdown2.clone(),
        )
        .await
        .expect("successor standalone API starts");

        let snap3 = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(snap) = dcentrald_api_grpc::runtime_snapshot() {
                    if (snap.status.hashrate_ths - 110.0).abs() < 1e-6 {
                        return snap;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("successor gRPC snapshot projection");
        assert_eq!(snap3.pools[0].url, "stratum+tcp://pool-three.example:3333");

        shutdown2.cancel();
        cg2.abort();
        http2.abort();
        let _ = cg2.await;
        let _ = http2.await;
    });
}
