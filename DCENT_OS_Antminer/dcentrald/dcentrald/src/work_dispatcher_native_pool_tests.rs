//! BM1387 chain/dispatcher spine. The outer Daemon, PIC and watchdog owners are
//! excluded; their safety publication is a test boundary, never a hardware claim.
use super::*;
use crate::asic_identity_publication::{
    DispatcherCompositionAuthority, EnumeratedMiningChainReceipt, ExpectedMiningChain,
};
use dcentrald_api_types::share_validation::{LocalRejectReason, LocalRejectRing};
use dcentrald_asic::chain::EnumerationCommandDialect;
use dcentrald_hal::platform::sim::{SimModel, SimNoncePolicy, TraceEvent};
use std::sync::{Mutex, RwLock};

#[path = "../tests/sim_support/share_oracle.rs"]
mod independent_pool;

fn initialize_s9_chains() -> (Vec<Chain>, Vec<EnumeratedMiningChainReceipt>) {
    let registry = ChipRegistry::production();
    let driver = registry.detect(0x1387).unwrap();
    let mut chains = Vec::new();
    let mut measured = Vec::new();
    for slot in 6..=8 {
        let mut chain = Chain::new(
            FpgaChain::open_sim_for_model(slot, SimModel::S9).unwrap(),
            slot,
        );
        let report = chain
            .enumerate_chips(EnumerationCommandDialect::Bm1387)
            .unwrap();
        let identity = report.measured_identity().unwrap();
        assert_eq!((identity.chip_id(), identity.chip_count()), (0x1387, 63));
        measured.push(EnumeratedMiningChainReceipt::from_successful_get_address(
            slot, identity,
        ));
        chain.assign_addresses().unwrap();
        chain.init_with_driver(driver, 500).unwrap();
        driver
            .send_open_core_work(&mut chain.fpga, chain.chip_count)
            .unwrap();
        assert_eq!(chain.address_plan().unwrap().chip_count(), 63);
        let init = chain.fpga.drain_sim_trace().unwrap();
        assert!(
            init.iter()
                .any(|event| matches!(event, TraceEvent::Work { .. })),
            "actual BM1387 open-core writes must execute"
        );
        assert!(
            init.iter()
                .any(|event| matches!(event, TraceEvent::Command { bytes, .. }
            if bytes == &[0x58, 0x09, 0, 0x0c])),
            "actual BM1387 PLL/register initialization must execute"
        );
        chain.frequency_mhz = 500;
        chain.voltage_mv = 9100;
        chain.mining = true;
        chains.push(chain);
    }
    (chains, measured)
}

async fn s9_dispatcher_pool(target: &'static str, model: &'static str) {
    s9_dispatcher_pool_candidate(target, model, false).await;
}

async fn s9_dispatcher_pool_candidate(
    target: &'static str,
    model: &'static str,
    above_target: bool,
) {
    let image =
        include_str!("../../../br2_external_dcentos/board/zynq/rootfs-overlay/etc/dcentrald.toml");
    let mut config: crate::config::DcentraldConfig = toml::from_str(image).unwrap();
    assert!(!config.mining.enabled);
    config.mining.model = Some(model.into());
    config.mining.enabled = true;
    // The real BM1387 four-midstate owner requires BIP310 negotiation.
    config.mining.version_rolling = true;
    config.donation.enabled = false;
    let spec = crate::model::lookup_model(config.mining.model.as_deref().unwrap()).unwrap();
    assert_eq!(spec.model_key, model);
    assert_eq!(spec.chip_id, Some(0x1387));
    assert_eq!(spec.chips_per_chain_hint, Some(63));
    let board = dcentrald_common::BoardDesc::lookup(target).unwrap();
    assert!(board.admits_standard_bm1387_runtime());
    assert_eq!(target, format!("am1-{model}"));

    let (chains, measured) = tokio::task::spawn_blocking(initialize_s9_chains)
        .await
        .unwrap();
    let observers: Vec<_> = chains
        .iter()
        .map(|chain| chain.fpga.sim_chain_observer().unwrap())
        .collect();
    // Only the first chain receives the known genesis work: the real dispatcher
    // generates different headers on the other chains instead of duplicating it.
    chains[0]
        .fpga
        .set_sim_next_nonce(independent_pool::winning_nonce("00"))
        .unwrap();
    chains[0]
        .fpga
        .set_sim_nonce_policy(if above_target {
            SimNoncePolicy::Invalid
        } else {
            SimNoncePolicy::Valid
        })
        .unwrap();
    // Independently prove the injected failure is above the pool target. The
    // simulator's `Invalid` label alone is not a Bitcoin validation oracle.
    let invalid_header = independent_pool::header("00", u32::MAX).unwrap();
    assert!(invalid_header.display_hash() > independent_pool::target());
    let rejects = Arc::new(Mutex::new(LocalRejectRing::new(8)));
    let authority = DispatcherCompositionAuthority::default();
    let expected: Vec<_> = chains
        .iter()
        .map(|chain| ExpectedMiningChain {
            chain_id: chain.chain_id,
            chip_count: 63,
        })
        .collect();
    let hardware = Arc::new(Mutex::new(dcentrald_api::HardwareInfo::default()));
    let admitted = authority
        .activate_execution(
            ChipRegistry::production().admit(0x1387).unwrap(),
            expected,
            measured,
            hardware.clone(),
        )
        .unwrap();
    assert_eq!(hardware.lock().unwrap().chip_type, "BM1387");
    let publication = Arc::new(dcentrald_common::WorkDispatchAdmissionPublication::new());
    // This boundary selects the dispatcher only. Full daemon health/custody is
    // deliberately outside this test, just as the injected FPGA is host-only.
    publication.publish_admitted();
    let worker = format!("independent.{target}");
    let (address, pool) = independent_pool::OraclePool::spawn_version_rolling(&worker).await;
    config.pool.url = format!("stratum+tcp://{address}");
    config.pool.worker = worker.clone();
    config.validate().unwrap();
    let stratum = crate::config::build_stratum_config_with_enumerated_chips(
        &config,
        crate::config::stratum_donation_config(&config.donation),
        true,
        false,
        Some(189),
    );
    let (job_tx, job_rx) = mpsc::channel(8);
    let (share_tx, mut dispatcher_shares) = mpsc::channel(32);
    let (pool_share_tx, share_rx) = mpsc::channel(32);
    let (status_tx, _status_rx) = mpsc::channel(64);
    let (state_tx, _state_rx) = watch::channel(dcentrald_api::MinerState::empty(
        dcentrald_api::OperatingMode::Standard,
    ));
    let (sync_tx, _) = broadcast::channel(8);
    let (power_tx, _power_rx) = watch::channel(LivePowerEstimate::default());
    let stop = CancellationToken::new();
    let mut dispatcher = WorkDispatcher::new(
        job_rx,
        share_tx,
        state_tx,
        sync_tx,
        stop.clone(),
        worker,
        chains,
        admitted,
        publication.clone(),
        256,
        None,
        None,
        10,
        None,
        watch::channel(XadcProxyMeasurement::new(40.0, Instant::now(), Duration::from_secs(5))).1,
        Arc::new(AtomicBool::new(false)),
        (0..3)
            .map(|_| Arc::new(AtomicU32::new(40.0f32.to_bits())))
            .collect(),
        (0..3).map(|_| Arc::new(AtomicU32::new(1))).collect(),
        Arc::new(Instant::now()),
        None,
        power_tx,
        0.93,
        Arc::new(RwLock::new(PowerCalibration::default())),
        dcentrald_thermal::curtailment::CurtailmentController::new().dispatch_gate(),
        false,
    )
    .unwrap();
    dispatcher.set_local_reject_ring(rejects.clone());
    let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, share_rx, status_tx);
    let mut running = tokio::spawn(dispatcher.run());
    let mut forwarded_shares = 0;
    let outcome = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::select! {
            result = async {
                while if above_target {
                    rejects.lock().unwrap().is_empty()
                } else {
                    pool.accepted_shares() == 0
                } {
                    if running.is_finished() { return Err(anyhow::anyhow!("actual dispatcher ended before the expected share disposition")); }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Ok(())
            } => result,
            _ = async {
                while let Some(share) = dispatcher_shares.recv().await {
                    forwarded_shares += 1;
                    pool_share_tx.send(share).await.unwrap();
                }
            } => Err(anyhow::anyhow!("dispatcher share channel closed before disposition")),
            _ = client.run_until_sv2_retry(Duration::from_secs(3)) => Err(anyhow::anyhow!("pool client ended before dispatcher share disposition")),
        }
    }).await;
    publication.publish_revoked();
    authority
        .invalidate_active_bounded(Duration::from_secs(1))
        .await
        .unwrap();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), &mut running)
        .await
        .unwrap()
        .unwrap();
    // Join the actual producer before draining its output. Merely cancelling
    // the client when a diagnostic appears could hide an erroneous queued share
    // that the client had not yet serialized to mining.submit.
    let mut queued_shares = 0;
    while dispatcher_shares.try_recv().is_ok() {
        queued_shares += 1;
    }
    let traces: Vec<_> = observers
        .iter()
        .map(|observer| observer.drain_trace().unwrap())
        .collect();
    let frames_per_chain: Vec<_> = traces
        .iter()
        .map(|trace| {
            trace
                .iter()
                .filter(|event| matches!(event, TraceEvent::Work { .. }))
                .count()
        })
        .collect();
    let outcome = outcome
        .map_err(anyhow::Error::from)
        .and_then(|result| result);
    assert!(
        outcome.is_ok(),
        "actual BM1387 dispatcher/pool: {outcome:?}; frames={frames_per_chain:?}; requests={:?}",
        pool.requests().iter().rev().take(6).collect::<Vec<_>>()
    );
    let submits: Vec<serde_json::Value> = pool
        .requests()
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|request: &serde_json::Value| request["method"] == "mining.submit")
        .collect();
    if above_target {
        let diagnostics = rejects.lock().unwrap().snapshot_all();
        // A real hash-reject diagnostic proves RX was consumed, its work was
        // found and hashing ran. A stale/empty FIFO drop cannot satisfy this.
        let rejected = diagnostics
            .iter()
            .find(|entry| entry.chain_id == 6 && entry.nonce == u32::MAX)
            .expect("injected candidate must reach actual dispatcher validation");
        assert_eq!(rejected.reason, LocalRejectReason::HashAboveTarget);
        assert_eq!(rejected.work_id, 0);
        assert_eq!(rejected.midstate_idx, 0);
        assert_eq!(rejected.fpga_work_id_raw, 0);
        assert_eq!(
            rejected.computed_hash_be_first8,
            invalid_header.display_hash()[..8]
        );
        assert_eq!(
            rejected.share_target_be_first8,
            independent_pool::target()[..8]
        );
        assert!(
            submits.is_empty(),
            "locally invalid work must never reach the pool: {submits:?}"
        );
        assert_eq!(forwarded_shares, 0);
        assert_eq!(queued_shares, 0);
        assert_eq!(pool.accepted_shares(), 0);
        assert!(traces[0].iter().any(|event| matches!(
            event,
            TraceEvent::NonceGenerated { valid: false, .. }
        )));
    } else {
        assert_eq!(pool.accepted_shares(), 1);
        assert_eq!(submits.len(), 1);
        assert_eq!(forwarded_shares, 1);
        assert_eq!(queued_shares, 0);
    }
    assert!(!publication.allow_work_commit());
    let mut literal = Vec::new();
    for word in [0u32, 0x1d00ffff, 0x495fab29, 0x4a5e1e4b] {
        literal.extend_from_slice(&word.to_le_bytes());
    }
    for version in [1, 0x2001, 0x4001, 0x6001] {
        let mut header =
            independent_pool::header("00", independent_pool::winning_nonce("00")).unwrap();
        header.version = version;
        for word in header.midstate().chunks_exact(4).rev() {
            literal.extend_from_slice(&u32::from_be_bytes(word.try_into().unwrap()).to_le_bytes());
        }
    }
    for (index, trace) in traces.iter().enumerate() {
        let frames: Vec<_> = trace
            .iter()
            .filter_map(|event| match event {
                TraceEvent::Work { bytes, .. } => Some(bytes),
                _ => None,
            })
            .collect();
        assert!(
            !frames.is_empty(),
            "every initialized physical chain must receive actual work"
        );
        if index == 0 {
            assert_eq!(*frames[0], literal);
        } else {
            assert_ne!(
                *frames[0], literal,
                "dispatcher must not duplicate the first chain's header"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9_native_chain_dispatcher_init_work_nonce_independent_pool() {
    s9_dispatcher_pool("am1-s9", "s9").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9i_native_chain_dispatcher_init_work_nonce_independent_pool() {
    s9_dispatcher_pool("am1-s9i", "s9i").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9j_native_chain_dispatcher_init_work_nonce_independent_pool() {
    s9_dispatcher_pool("am1-s9j", "s9j").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9_native_dispatcher_hash_rejects_wire_nonce_before_pool_submission() {
    s9_dispatcher_pool_candidate("am1-s9", "s9", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9_dispatcher_missing_or_mismatched_observed_population_refuses_before_work() {
    for wrong_expected_count in [false, true] {
        let mut chains = Vec::new();
        let mut receipts = Vec::new();
        for slot in 6..=if wrong_expected_count { 8 } else { 7 } {
            let mut chain = Chain::new(
                FpgaChain::open_sim_for_model(slot, SimModel::S9).unwrap(),
                slot,
            );
            let report = chain
                .enumerate_chips(EnumerationCommandDialect::Bm1387)
                .unwrap();
            assert_eq!(report.measured_identity().unwrap().chip_count(), 63);
            receipts.push(EnumeratedMiningChainReceipt::from_successful_get_address(
                slot,
                report.measured_identity().unwrap(),
            ));
            chains.push(chain);
        }
        let authority = DispatcherCompositionAuthority::default();
        let result = authority.activate_execution(
            ChipRegistry::production().admit(0x1387).unwrap(),
            (6..=8)
                .map(|chain_id| ExpectedMiningChain {
                    chain_id,
                    // Actual enumeration returned 63; an expected 64 on the
                    // third chain must not be silently accepted as that model.
                    chip_count: if wrong_expected_count && chain_id == 8 {
                        64
                    } else {
                        63
                    },
                })
                .collect(),
            receipts,
            Arc::new(Mutex::new(dcentrald_api::HardwareInfo::default())),
        );
        assert!(result.is_err());
        for chain in chains {
            assert!(!chain
                .fpga
                .drain_sim_trace()
                .unwrap()
                .iter()
                .any(|event| matches!(event, TraceEvent::Work { .. })));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s9_mask_zero_is_visible_to_a_late_pool_status_reader() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (chains, measured) = initialize_s9_chains();
    let observers: Vec<_> = chains
        .iter()
        .map(|chain| chain.fpga.sim_chain_observer().unwrap())
        .collect();
    // Drain open-core init work so post-refusal work assertions count only mining work.
    for obs in &observers {
        let _ = obs.drain_trace();
    }

    let authority = DispatcherCompositionAuthority::default();
    let expected: Vec<_> = chains
        .iter()
        .map(|chain| ExpectedMiningChain {
            chain_id: chain.chain_id,
            chip_count: 63,
        })
        .collect();
    let hardware = Arc::new(Mutex::new(dcentrald_api::HardwareInfo::default()));
    let admitted = authority
        .activate_execution(
            ChipRegistry::production().admit(0x1387).unwrap(),
            expected,
            measured,
            hardware,
        )
        .unwrap();
    let publication = Arc::new(dcentrald_common::WorkDispatchAdmissionPublication::new());
    publication.publish_admitted();

    let (job_tx, job_rx) = mpsc::channel(8);
    let (share_tx, _share_rx) = mpsc::channel(8);
    let (state_tx, state_rx) = watch::channel(dcentrald_api::MinerState::empty(
        dcentrald_api::OperatingMode::Standard,
    ));
    let (sync_tx, mut sync_rx) = broadcast::channel(16);
    let (power_tx, _power_rx) = watch::channel(LivePowerEstimate::default());
    let stop = CancellationToken::new();

    // Verify clean initial state has no retained pool_work_warning.
    assert!(state_rx.borrow().pool_work_warning.is_none());

    // Bind a real loopback REST server backed by `state_rx` so we can poll
    // GET /api/pools after the WebSocket refusal event has already passed.
    let held_http = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let held_cg = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let http_port = held_http.local_addr().unwrap().port();
    let cg_port = held_cg.local_addr().unwrap().port();
    drop(held_http);
    drop(held_cg);

    let api_inputs = dcentrald_api::MinimalAppStateInputs {
        api_config: dcentrald_api::ApiConfig {
            http_bind: "127.0.0.1".to_string(),
            http_port,
            cgminer_port: cg_port,
            cgminer_bind_lan: false,
            cgminer_lan_writes: false,
            observer_only: true,
            ..dcentrald_api::ApiConfig::default()
        },
        pool_url: "stratum+tcp://127.0.0.1:3333".to_string(),
        pool_protocol: "sv1".to_string(),
        mode: dcentrald_api::OperatingMode::Standard,
        firmware_version: env!("CARGO_PKG_VERSION").to_string(),
        fan_pwm: 0,
        network_block: dcentrald_api::NetworkBlockConfig::default(),
        profile_path: String::new(),
        control_board_label: "am1-s9 (sim test)".to_string(),
        chip_type_label: "BM1387".to_string(),
        external_state_rx: Some(state_rx.clone()),
    };
    let app_state = dcentrald_api::build_minimal_app_state_with_hardware_mutation_gate(
        api_inputs,
        dcentrald_hal::platform::HardwareMutationGate::new_closed(),
    );
    let (http_handle, cg_handle) = dcentrald_api::start_api_servers(app_state).await.unwrap();

    let dispatcher = WorkDispatcher::new(
        job_rx,
        share_tx,
        state_tx,
        sync_tx,
        stop.clone(),
        "s9.mask0.worker".to_string(),
        chains,
        admitted,
        publication.clone(),
        256,
        None,
        None,
        10,
        None,
        watch::channel(XadcProxyMeasurement::new(
            40.0,
            Instant::now(),
            Duration::from_secs(5),
        ))
        .1,
        Arc::new(AtomicBool::new(false)),
        (0..3)
            .map(|_| Arc::new(AtomicU32::new(40.0f32.to_bits())))
            .collect(),
        (0..3).map(|_| Arc::new(AtomicU32::new(1))).collect(),
        Arc::new(Instant::now()),
        None,
        power_tx,
        0.93,
        Arc::new(RwLock::new(PowerCalibration::default())),
        dcentrald_thermal::curtailment::CurtailmentController::new().dispatch_gate(),
        false,
    )
    .unwrap();
    let mut running = tokio::spawn(dispatcher.run());

    let fetch_pools_json = |port: u16| async move {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream
            .write_all(b"GET /api/pools HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8(buf).unwrap();
        let body = raw.split("\r\n\r\n").nth(1).unwrap();
        serde_json::from_str::<serde_json::Value>(body).unwrap()
    };

    // Wait briefly for the loopback API server to accept connections.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let initial_json = fetch_pools_json(http_port).await;
    assert!(initial_json["pool_work_warning"].is_null());

    // Deliver incompatible mask-0 job (session 1, job 1).
    let mut bad_job = dcentrald_stratum::types::JobTemplate {
        work_generation: dcentrald_stratum::WorkGeneration { session: 1, job: 1 },
        v1_work_domain: None,
        job_id: "s9-no-mask-job".to_string(),
        prev_block_hash: [0u8; 32],
        coinbase1: vec![0x01],
        coinbase2: vec![0x02],
        merkle_branches: Vec::new(),
        version: 0x2000_0000,
        nbits: 0x1d00_ffff,
        ntime: 0x6611_2233,
        clean_jobs: true,
        share_target: dcentrald_stratum::work::difficulty_to_target(1.0),
        extranonce1: vec![0xde, 0xad, 0xbe, 0xef],
        extranonce2_size: 4,
        version_mask: 0,
        merkle_root: [0u8; 32],
        pool_difficulty: 1.0,
    };
    job_tx.send(bad_job.clone()).await.unwrap();

    // Wait for the existing refusal event (-1387 / bm1387_requires_version_mask).
    let refusal_msg = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(msg) = sync_rx.recv().await {
                if msg.contains("bm1387_requires_version_mask") {
                    return msg;
                }
            }
        }
    })
    .await
    .expect("BM1387 mask-0 refusal sync event");
    assert!(refusal_msg.contains("-1387"));

    // Late reader polls watch snapshot AND GET /api/pools AFTER the refusal event.
    let retained = state_rx
        .borrow()
        .pool_work_warning
        .clone()
        .expect("retained pool_work_warning must be visible after refusal event");
    assert_eq!(
        retained.reason,
        dcentrald_api::POOL_WORK_WARNING_BM1387_REQUIRES_VERSION_MASK
    );
    assert!(!retained.recovery_action.is_empty());

    let late_json = fetch_pools_json(http_port).await;
    assert_eq!(
        late_json["pool_work_warning"]["reason"],
        "bm1387_requires_version_mask"
    );
    assert!(late_json["pool_work_warning"]["recovery_action"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    // Confirm zero new mining work was emitted to the simulated chains after refusal.
    for obs in &observers {
        let trace = obs.drain_trace().unwrap();
        assert!(
            !trace
                .iter()
                .any(|event| matches!(event, TraceEvent::Work { .. })),
            "incompatible mask-0 job must emit no mining work"
        );
    }

    // Compatible job with nonzero version_mask clears the warning cleanly.
    bad_job.work_generation = dcentrald_stratum::WorkGeneration { session: 1, job: 2 };
    bad_job.job_id = "s9-asicboost-job".to_string();
    bad_job.version_mask = 0x1FFF_E000;
    job_tx.send(bad_job).await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if state_rx.borrow().pool_work_warning.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("compatible job must clear retained warning");

    let cleared_json = fetch_pools_json(http_port).await;
    assert!(cleared_json["pool_work_warning"].is_null());

    // Teardown cleanly.
    publication.publish_revoked();
    authority
        .invalidate_active_bounded(Duration::from_secs(1))
        .await
        .unwrap();
    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), &mut running).await;
    http_handle.abort();
    cg_handle.abort();
}
