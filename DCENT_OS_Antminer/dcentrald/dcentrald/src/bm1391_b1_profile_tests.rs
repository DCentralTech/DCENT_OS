//! The regular-file control loads the exact baked profile. Fresh guest controls
//! additionally exercise the ordinary authenticated dashboard handlers.
use super::*;

fn persisted_pool(model: Model, address: std::net::SocketAddr) -> (DcentraldConfig, Bm1391DispatchAdmission) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../configs/beta/{}-baked-default.toml", model.board_target()));
    let idle = DcentraldConfig::load(path.to_str().unwrap()).unwrap();
    let identity = model_identity(model);
    assert!(idle.mining.enabled);
    assert!(idle.pool.url.is_empty() && idle.pool.worker.is_empty());
    assert!(!idle.mining_start_enabled());
    assert!(crate::bm1391_admission::admit(&identity, &idle).is_err());
    assert_eq!((idle.mining.frequency_mhz, idle.mining.voltage_mv), (100, 18_000));
    assert!(!idle.mining.version_rolling);
    assert!(idle.watchdog.enabled && idle.thermal.fan_max_pwm <= 30);
    let bytes = std::fs::read_to_string(&path).unwrap();
    let mut document: toml::Table = toml::from_str(&bytes).unwrap();
    let pool = document.get_mut("pool").unwrap().as_table_mut().unwrap();
    pool.insert("url".into(), format!("stratum+tcp://{address}").into());
    pool.insert("worker".into(), "bm1391.independent-spine".into());
    let root = KernelTree::new();
    let persisted = root.0.join("pool.toml");
    std::fs::write(&persisted, toml::to_string(&document).unwrap()).unwrap();
    let config = DcentraldConfig::load(persisted.to_str().unwrap()).unwrap();
    std::fs::remove_file(persisted).unwrap();
    assert_eq!(config.mining.model, idle.mining.model);
    assert!(config.mining_start_enabled());
    assert_eq!((config.mining.frequency_mhz, config.mining.voltage_mv), (100, 18_000));
    assert!(!config.mining.version_rolling);
    let admission = active_admission(model, &identity, &config);
    (config, admission)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s15_persisted_shipped_operating_point() {
    exact_coordinator_with(Model::S15, persisted_pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t15_persisted_shipped_operating_point() {
    exact_coordinator_with(Model::T15, persisted_pool).await;
}

pub(super) fn observed_shipped_point(model: Model, events: &[Event]) {
    let dac: Vec<u8> = events.iter().filter_map(|event| match event {
        Event::Write(0x30, value) if value & 0xffff_ff00 == 0x0520_0200 => Some(*value as u8),
        _ => None,
    }).collect();
    // APW8 writes each DAC byte once per admitted bus transaction. A retry
    // can repeat a byte. Preserve every voltage transition in the trace.
    let mut transitions = dac;
    transitions.dedup();
    assert_eq!(transitions, [17, 37, 57, 77, 97, 117, 125, 127, 129, 131, 133, 135, 136, 137]);
    let ticks = match model { Model::S15 => 1769, Model::T15 => 2358 };
    assert!(events.contains(&Event::Write(0x88, 0x8000_0000 | ticks)));
    for chain in 0..3 {
        for (register, word) in [(0x70, 0x0f0f_0f0e_u32), (0x08, 0x4078_0211)] {
            let observed = events.iter().filter(|event| matches!(event, Event::Command { chain: id, bytes }
                if *id == chain && bytes[0] == 0x51 && bytes[3] == register && bytes[4..8] == word.to_be_bytes())).count();
            assert_eq!(observed, 2, "two stock PLL programming passes on chain {chain}");
        }
    }
}

#[cfg(feature = "b1-bm1391-guest")]
pub(in crate::bm1391_mining) async fn ordinary_pool_start(model: Model) {
    exact_coordinator_with(model, dashboard_pool).await;
}

#[cfg(feature = "b1-bm1391-guest")]
fn dashboard_pool(model: Model, address: std::net::SocketAddr) -> (DcentraldConfig, Bm1391DispatchAdmission) {
    let target = model.board_target();
    let kernel = std::fs::read_to_string("/proc/cmdline").unwrap();
    let marker = format!("dcent.b1-bm1391={target},");
    let route = kernel.split_whitespace().find_map(|word| word.strip_prefix(&marker))
        .expect("WP-40 must supply a fresh isolated BM1391 guest");
    assert!(matches!(route, "step5" | "after-skip"));
    let nics: Vec<_> = std::fs::read_dir("/sys/class/net").unwrap()
        .map(|e| e.unwrap().file_name()).collect();
    assert_eq!(nics, [std::ffi::OsString::from("lo")]);
    assert!(address.ip().is_loopback());
    assert_eq!(std::fs::read_to_string("/etc/dcentos/board_target").unwrap().trim(), target);
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let baked = crate_root.join(format!("../configs/beta/{target}-baked-default.toml"));
    let protected = std::fs::read("/etc/dcentrald.toml").unwrap();
    assert_eq!(protected, std::fs::read(baked).unwrap());
    let idle = DcentraldConfig::load("/etc/dcentrald.toml").unwrap();
    assert!(idle.mining.enabled && idle.pool.url.is_empty() && idle.pool.worker.is_empty());
    assert!(!idle.mining_start_enabled());
    assert!(crate::runtime::cold_activation::eligible(target, &idle, "/etc/dcentrald.toml", true, false, false));
    let identity = model_identity(model);
    assert!(crate::bm1391_admission::admit(&identity, &idle).is_err());
    let client = crate_root.join("../../../dcent-toolbox/tests/track_b/b1/bm1391_guest_pool.py");
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async {
        let stop = CancellationToken::new();
        dcentrald_api::cold_activation::install_initial_idle_activation().unwrap();
        let servers = crate::runtime::api::spawn_initial_idle_api(idle, target, stop.clone()).await.unwrap();
        let status = std::process::Command::new("python3").arg(client).arg(target).arg(route)
            .arg(address.port().to_string()).status().unwrap();
        stop.cancel();
        crate::runtime::cold_activation::retire_b1_test_idle_api(servers, &stop, target).await.unwrap();
        assert!(status.success(), "ordinary setup client failed");
    }));
    let config = DcentraldConfig::load("/data/dcentrald.toml").unwrap();
    assert_eq!(config.mining.model.as_deref(), Some(target.strip_prefix("am1-").unwrap()));
    assert_eq!((config.mining.frequency_mhz, config.mining.voltage_mv), (100, 18000));
    assert!(config.watchdog.enabled && config.thermal.fan_max_pwm <= 30 && !config.mining.version_rolling);
    let admission = active_admission(model, &identity, &config);
    (config, admission)
}

// Execute each process-global panic hook in its own disposable WP-16 guest.
// A single-thread executor holds the native coordinator at the active mining
// point while the hook runs. Its previous hook observes the GPIO before unwind.
async fn forced_panic(model: Model) {
    let exact = format!("bm1391_mining::integration_tests::b1_profile_tests::{}_armed_panic_cuts_source",
                        model.board_target().strip_prefix("am1-").unwrap());
    let args: Vec<_> = std::env::args().collect();
    assert!(args.iter().any(|a| a == "--exact") && args.iter().any(|a| a == &exact));
    let marker = format!("dcent.b1-bm1391={},panic", model.board_target());
    assert!(std::fs::read_to_string("/proc/cmdline").unwrap().split_whitespace().any(|a| a == marker));
    assert_eq!(std::fs::read_dir("/sys/class/net").unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>(),
               [std::ffi::OsString::from("lo")]);
    let tree = KernelTree::new();
    let rig = Arc::new(Rig::new(model, proofs(), Fault::None));
    let (address, pool) = independent_pool::OraclePool::spawn_with_timeout("bm1391.independent-spine", LIFETIME).await;
    let (config, admission) = persisted_pool(model, address);
    let watchdog = Arc::new(OnceLock::new());
    let stop = CancellationToken::new();
    let mut running = tokio::spawn(run_in_environment(config, stop.clone(), None, admission,
        RunEnvironment::Simulated { rig: rig.clone(), device_tree: tree.0.clone(), watchdog: watchdog.clone() }));
    let active = tokio::time::timeout(SHARE_OBSERVATION, async {
        while pool.accepted_shares() == 0 && !running.is_finished() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }).await;
    if active.is_err() || pool.accepted_shares() == 0 || rig.source_high() {
        stop.cancel();
        let cleanup = tokio::time::timeout(Duration::from_secs(40), running).await;
        panic!("BM1391 failed to reach accepted work before the panic injection: {cleanup:?}");
    }
    let before = rig.events().len();
    let worker = watchdog.get().expect("admitted watchdog");
    assert!(worker.kicks() > 0 && worker.closes() == 0);
    let witnessed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (observed, witness_rig) = (witnessed.clone(), rig.clone());
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let tail = witness_rig.events();
        if info.payload().downcast_ref::<&str>() == Some(&"B1 forced live panic") {
            observed.store(witness_rig.source_high() && tail[before..].contains(&Event::SourceHigh), Ordering::SeqCst);
        }
        previous(info);
    }));
    crate::install_cut_hash_on_crash_panic_hook();
    let unwind = std::panic::catch_unwind(|| std::panic::panic_any("B1 forced live panic"));
    let feed_count = worker.kicks();
    stop.cancel();
    let terminal = tokio::time::timeout(Duration::from_secs(40), &mut running).await
        .expect("bounded panic cleanup").expect("native coordinator panicked");
    assert!(unwind.is_err() && witnessed.load(Ordering::SeqCst), "GPIO high must precede unwind");
    assert!(terminal.is_err() && rig.source_high());
    assert_eq!(worker.kicks(), feed_count, "feed after the emergency hook");
    let events = rig.events();
    let cut = before + events[before..].iter().position(|e| *e == Event::SourceHigh).unwrap();
    assert!(!events[cut + 1..].iter().any(|e| matches!(e, Event::SourceLow | Event::Work(_))));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a disposable isolated WP-16 guest and one exact selector"]
async fn s15_armed_panic_cuts_source() { forced_panic(Model::S15).await; }

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a disposable isolated WP-16 guest and one exact selector"]
async fn t15_armed_panic_cuts_source() { forced_panic(Model::T15).await; }
