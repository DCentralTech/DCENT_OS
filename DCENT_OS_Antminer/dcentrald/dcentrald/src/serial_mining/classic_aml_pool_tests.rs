// Reuse the existing retained UART peer. These tests run the classic initializer,
// Uarts custody, ledger/nonce qualification and outbox, not the power coordinator.
use crate::serial_mining::tests::modern_native_population_tests::{NativePeer, PeerFault};
use std::sync::atomic::AtomicU32;

fn classic_pool_uart(slot: u8, path: &str) -> (Arc<Uarts>, SerialExecutionTerminal) {
    let (execution, terminal) = execution_fence_domain(SerialSessionToken {
        _run_scope: crate::runtime::safety_watchdog::WatchdogRunScope::new(),
        route: ExactSerialRoute::ClassicAml,
        descriptor: SerialSessionDescriptor {
            board_target: TARGET,
            identity: dcentrald_common::AsicProtocolIdentity::Bm1362,
            active_slot: slot,
            serial_device: path.into(),
            configured_chip_count: 126,
            industrial_pll_policy: Some(POLICY),
        },
    });
    let uarts = Arc::new(Uarts::default());
    uarts.backends.lock().unwrap().insert(
        slot,
        Arc::new(
            ValidatedSerialBackend::new(
                SerialChainBackend::open_native_linux_only(slot, path, 115_200).unwrap(),
                execution,
            )
            .with_classic_aml_cancellation(CancellationToken::new()),
        ),
    );
    (uarts, terminal)
}

async fn initialize_classic_pool_uart(uarts: &Arc<Uarts>, slot: u8, path: String) -> Result<()> {
    uarts
        .blocking(move |owned| {
            let backend = owned.backend(slot)?;
            backend.commit("classic test retained polling setup", || {
                backend.backend.set_vtime(0).map_err(anyhow::Error::from)
            })?;
            let geometry = SerialMiner::init_bm1362_aml_chain_retained(
                &backend, &path, 115_200, 126, 400, POLICY,
            )?;
            backend.set_response_len(9);
            owned.retain_geometry(slot, geometry)?;
            let observed = owned.observed_geometry(&[slot])?;
            anyhow::ensure!(
                observed
                    == [ObservedChain {
                        slot,
                        chips: 126,
                        frequency_mhz: 400
                    }]
            );
            owned.initialize_work(&[slot])
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_aml_each_retained_route_init_work_nonce_independent_pool() {
    let ready = Arc::new(AtomicU32::new(0));
    let stop = CancellationToken::new();
    let peers: Vec<_> = (0..3)
        .map(|slot| {
            NativePeer::for_chip(
                slot,
                126,
                0x1362,
                PeerFault::None,
                ready.clone(),
                stop.clone(),
            )
        })
        .collect();
    let mut retained = Vec::new();
    // Each supported one-board route uses its own real retained owner. Separate
    // upstream sessions allow the literal genesis header on every route without
    // defeating classic Ledger's cross-chain duplicate-header prohibition.
    for (slot, peer) in peers.iter().enumerate() {
        let (uarts, terminal) = classic_pool_uart(slot as u8, peer.path());
        initialize_classic_pool_uart(&uarts, slot as u8, peer.path().into())
            .await
            .unwrap();
        peer.assert_polling_mode();
        assert_eq!(
            peer.assigned_addresses(),
            (0..126u8).map(|id| id * 2).collect::<Vec<_>>()
        );
        assert!(peer.work_frames().is_empty());
        retained.push((uarts, terminal));
    }
    assert_eq!(ready.load(Ordering::Acquire), 7);

    for (slot, (uarts, terminal)) in retained.into_iter().enumerate() {
        let slot = slot as u8;
        let worker = format!("independent.classic-aml.{slot}");
        let (address, pool) = independent_pool::OraclePool::spawn(&worker).await;
        let image = include_str!("../../../../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml");
        let mut config: DcentraldConfig = toml::from_str(image).unwrap();
        config.mining.enabled = true;
        config.pool.url = format!("stratum+tcp://{address}");
        config.pool.worker = worker.clone();
        config.donation.enabled = false;
        validate_config(
            &config,
            TARGET,
            dcentrald_common::AsicProtocolIdentity::Bm1362,
            400,
        )
        .unwrap();
        let stratum = crate::config::build_stratum_config_with_enumerated_chips(
            &config,
            crate::config::stratum_donation_config(&config.donation),
            false,
            false,
            Some(126),
        );
        let (job_tx, mut job_rx) = tokio::sync::mpsc::channel(8);
        let (share_tx, share_rx) = tokio::sync::mpsc::channel(8);
        let (status_tx, _status_rx) = tokio::sync::mpsc::channel(32);
        let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, share_rx, status_tx);
        let lifecycle = async {
            let job = job_rx
                .recv()
                .await
                .expect("actual classic pool notification");
            let work = dcentrald_stratum::WorkBuilder::new()
                .next_work(&job)
                .unwrap();
            let header = independent_pool::header(
                &work.extranonce2,
                independent_pool::winning_nonce(&work.extranonce2),
            )
            .unwrap();
            assert_eq!(work.midstates[0], header.midstate());
            assert_eq!(work.share_target, independent_pool::target());
            let prepared = uarts
                .work(|owned| {
                    owned.activate(work.work_generation)?;
                    owned.ledger.prepare(slot, work)
                })
                .unwrap();
            let frame = prepared.frame().to_vec();
            assert_eq!(
                frame,
                hex::decode(concat!(
                    "2156000100000000ffff001d29ab5f49",
                    "4b1e5e4a3a9fb8aa888a51327fc81bc367768f617ac72c3e7a7b12b23ba3edfd",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "01000000"
                ))
                .unwrap()
            );
            // A valid nonce cannot acquire publication rights before physical TX.
            uarts
                .work(|owned| {
                    owned.qualify(slot, &[0x1d, 0xac, 0x2b, 0x7c, 0, 0, 0, 0, 0x90], &worker)?;
                    anyhow::ensure!(owned.outbox.is_empty());
                    Ok(())
                })
                .unwrap();
            let sent = frame.clone();
            uarts
                .blocking(move |owned| {
                    let backend = owned.backend(slot)?;
                    backend.commit("classic test physical work commit", || {
                        owned.require_geometry(slot)?;
                        backend
                            .backend
                            .send_work(&sent)
                            .map_err(anyhow::Error::from)
                    })?;
                    owned.work(|work| work.ledger.commit(prepared))
                })
                .await
                .unwrap();
            while pool.accepted_shares() == 0 {
                let worker = worker.clone();
                let output = share_tx.clone();
                uarts
                    .blocking(move |owned| {
                        if let Some(body) = owned.backend(slot)?.read_nonce_response()? {
                            owned.work(|work| work.qualify(slot, &body, &worker))?;
                        }
                        owned.work(|work| {
                            work.flush(&output)?;
                            work.ledger.require_liveness()
                        })
                    })
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(peers[usize::from(slot)].work_frames().len(), 1);
            assert_eq!(&peers[usize::from(slot)].work_frames()[0][..84], frame);
            let _fenced = terminal.clone().revoke();
            assert!(uarts
                .backend(slot)
                .unwrap()
                .commit("revoked classic work", || {
                    uarts
                        .backend(slot)?
                        .backend
                        .send_work(&frame)
                        .map_err(anyhow::Error::from)
                })
                .is_err());
        };
        let outcome = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::select! {
                _ = lifecycle => (),
                _ = client.run_until_sv2_retry(Duration::from_secs(3)) => panic!("classic pool client ended before accepted share"),
            }
        }).await;
        let _fenced = terminal.revoke();
        uarts
            .close_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        outcome.expect("classic independent pool deadline");
        assert_eq!(pool.accepted_shares(), 1);
        assert!(uarts.backends.lock().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_aml_missing_assigned_chip_refuses_work_publication() {
    let ready = Arc::new(AtomicU32::new(0));
    let peer = NativePeer::for_chip(
        0,
        126,
        0x1362,
        PeerFault::MissingAssignedChip,
        ready.clone(),
        CancellationToken::new(),
    );
    let (uarts, terminal) = classic_pool_uart(0, peer.path());
    let initialized = initialize_classic_pool_uart(&uarts, 0, peer.path().into()).await;
    let _fenced = terminal.revoke();
    uarts
        .close_until(Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert!(initialized.is_err());
    assert_eq!(ready.load(Ordering::Acquire), 0);
    assert!(uarts.observed_geometry(&[0]).is_err());
    assert!(uarts.work(|_| Ok(())).is_err());
    assert!(peer.work_frames().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_aml_crc_valid_above_target_nonce_reaches_hash_gate_without_share() {
    const BAD_NONCE: u32 = 2_083_236_894; // Adjacent genesis nonwinner; valid chip43/core15 attribution.
    let ready = Arc::new(AtomicU32::new(0));
    let stop = CancellationToken::new();
    let peers: Vec<_> = (0..3)
        .map(|slot| {
            NativePeer::for_chip_with_nonce(
                slot, 126, 0x1362, PeerFault::None, ready.clone(), stop.clone(),
                if slot == 0 { BAD_NONCE } else { 2_083_236_893 },
            )
        })
        .collect();
    let mut retained = Vec::new();
    for (slot, peer) in peers.iter().enumerate() {
        let (uarts, terminal) = classic_pool_uart(slot as u8, peer.path());
        initialize_classic_pool_uart(&uarts, slot as u8, peer.path().into())
            .await
            .unwrap();
        peer.assert_polling_mode();
        assert!(peer.work_frames().is_empty());
        retained.push((uarts, terminal));
    }
    assert_eq!(ready.load(Ordering::Acquire), 7);
    let (uarts, _terminal) = retained[0].clone();
    let worker = "independent.classic-aml.hash-reject".to_string();
    let (address, pool) = independent_pool::OraclePool::spawn(&worker).await;
    let image = include_str!("../../../../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml");
    let mut config: DcentraldConfig = toml::from_str(image).unwrap();
    config.mining.enabled = true;
    config.pool.url = format!("stratum+tcp://{address}");
    config.pool.worker = worker.clone();
    config.donation.enabled = false;
    validate_config(&config, TARGET, dcentrald_common::AsicProtocolIdentity::Bm1362, 400).unwrap();
    let stratum = crate::config::build_stratum_config_with_enumerated_chips(
        &config, crate::config::stratum_donation_config(&config.donation), false, false, Some(126),
    );
    let (job_tx, mut job_rx) = tokio::sync::mpsc::channel(8);
    let (share_tx, mut emitted_shares) = tokio::sync::mpsc::channel(8);
    let (client_share_tx, client_share_rx) = tokio::sync::mpsc::channel(8);
    let (status_tx, _status_rx) = tokio::sync::mpsc::channel(32);
    let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, client_share_rx, status_tx);
    let lifecycle = async {
        let job = job_rx.recv().await.ok_or_else(|| anyhow::anyhow!("pool ended before job"))?;
        let work = dcentrald_stratum::WorkBuilder::new()
            .next_work(&job)
            .map_err(|error| anyhow::anyhow!("no finite work: {error:?}"))?;
        anyhow::ensure!(work.extranonce2 == "00");
        let invalid = independent_pool::header(&work.extranonce2, BAD_NONCE)
            .ok_or_else(|| anyhow::anyhow!("independent header construction"))?;
        let invalid_hash = invalid.display_hash();
        anyhow::ensure!(invalid_hash > independent_pool::target(), "injected nonce must be independently above pool target");
        anyhow::ensure!(work.share_target == independent_pool::target());
        let generation = work.work_generation;
        let prepared = uarts.work(|owned| {
            owned.activate(generation)?;
            owned.ledger.prepare(0, work)
        })?;
        let frame = prepared.frame().to_vec();
        anyhow::ensure!(frame == hex::decode(concat!(
            "2156000100000000ffff001d29ab5f49",
            "4b1e5e4a3a9fb8aa888a51327fc81bc367768f617ac72c3e7a7b12b23ba3edfd",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "01000000"
        ))?);
        let sent = frame.clone();
        uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            backend.commit("classic test real committed invalid-nonce work", || {
                owned.require_geometry(0)?;
                backend.backend.send_work(&sent).map_err(anyhow::Error::from)
            })?;
            owned.work(|work| work.ledger.commit(prepared))
        }).await?;
        loop {
            let worker = worker.clone();
            let output = share_tx.clone();
            let observed = uarts.blocking(move |owned| {
                let Some(body) = owned.backend(0)?.read_nonce_response()? else { return Ok(None); };
                anyhow::ensure!(body.len() == 9 && dcentrald_asic::protocol::crc5(&body) == 0,
                    "fault must reach validation with a valid transport CRC");
                let mut raw = [0u8; 11];
                raw[..2].copy_from_slice(&[0xaa, 0x55]);
                raw[2..].copy_from_slice(&body);
                let parsed = dcentrald_asic::bm1362::parse_bm1362_serial_nonce(&raw)
                    .ok_or_else(|| anyhow::anyhow!("injected response parser refused"))?;
                anyhow::ensure!(parsed.nonce == BAD_NONCE && parsed.flags & 0x80 != 0
                    && parsed.midstate_idx == 0 && parsed.job_id == 0
                    && parsed.chip_addr == 86 && parsed.chip_index == 43 && parsed.big_core == 15,
                    "fault must not be satisfied by stale metadata or an unrelated nonce");
                let rejected = owned.work(|work| {
                    anyhow::ensure!(work.outbox.is_empty());
                    anyhow::ensure!(work.ledger.hashrates(0, Duration::from_secs(1)) == (0.0, 0.0));
                    // Execute the production qualifier and consume a test-only receipt
                    // emitted solely inside its existing ticket-hash rejection branch.
                    work.qualify(0, &body, &worker)?;
                    let rejected = work.ledger.take_ticket_hash_reject_for_test()
                        .ok_or_else(|| anyhow::anyhow!("actual committed nonce did not reach ticket hash rejection"))?;
                    anyhow::ensure!(work.outbox.is_empty());
                    anyhow::ensure!(work.ledger.hashrates(0, Duration::from_secs(1)) == (0.0, 0.0),
                        "invalid hash must not credit mining liveness");
                    work.flush(&output)?;
                    anyhow::ensure!(work.outbox.is_empty());
                    Ok(rejected)
                })?;
                Ok(Some(rejected))
            }).await?;
            if let Some(rejected) = observed {
                anyhow::ensure!(rejected.slot == 0 && rejected.nonce == BAD_NONCE && rejected.job_id == 0);
                anyhow::ensure!(rejected.work_generation == generation);
                anyhow::ensure!(rejected.header == invalid.to_wire(), "actual rejected header must equal independent full80-byte oracle");
                anyhow::ensure!(rejected.share_target == independent_pool::target());
                anyhow::ensure!(invalid_hash > rejected.share_target && invalid_hash > rejected.ticket_target);
                anyhow::ensure!(peers[0].work_frames().len() == 1);
                anyhow::ensure!(&peers[0].work_frames()[0][..84] == frame);
                break Ok::<_, anyhow::Error>(rejected);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let mut forwarded_shares = 0usize;
    let outcome = tokio::time::timeout(Duration::from_secs(4), async {
        tokio::select! {
            result = lifecycle => result,
            _ = async {
                while let Some(share) = emitted_shares.recv().await {
                    forwarded_shares += 1;
                    client_share_tx.send(share).await.unwrap();
                }
            } => Err(anyhow::anyhow!("share relay closed before actual invalid nonce disposition")),
            _ = client.run_until_sv2_retry(Duration::from_secs(3)) =>
                Err(anyhow::anyhow!("client ended before actual invalid nonce disposition")),
        }
    }).await;
    // Close the actual retained producer before examining its emission queue.
    // A cancelled client must not hide a share that the producer already emitted.
    for (uarts, terminal) in retained {
        let _fenced = terminal.revoke();
        uarts.close_until(Instant::now() + Duration::from_secs(1)).await.unwrap();
    }
    let mut queued_shares = 0usize;
    while emitted_shares.try_recv().is_ok() { queued_shares += 1; }
    let rejected = outcome.expect("finite actual hash-reject deadline").expect("actual hash rejection receipt");
    assert_eq!(rejected.nonce, BAD_NONCE);
    assert_eq!(forwarded_shares, 0);
    assert_eq!(queued_shares, 0);
    assert_eq!(pool.accepted_shares(), 0);
    let submits: Vec<serde_json::Value> = pool.requests().iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|request: &serde_json::Value| request["method"] == "mining.submit")
        .collect();
    assert!(submits.is_empty(), "hash-rejected UART work must not reach pool: {submits:?}");
    assert!(peers[1].work_frames().is_empty() && peers[2].work_frames().is_empty());
}

// Composes the existing real PTY frame assembler with the retained classic
// ledger/outbox and actual V1 serialized-share/F04 loopback oracle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_aml_corrupt_crc_fragmented_recovery_duplicate_independent_pool() {
    const GENESIS: [u8; 11] = [0xaa, 0x55, 0x1d, 0xac, 0x2b, 0x7c, 0, 0, 0, 0, 0x90];
    let ready = Arc::new(AtomicU32::new(0));
    let stop = CancellationToken::new();
    let peers: Vec<_> = (0..3)
        .map(|slot| {
            if slot == 0 {
                NativePeer::for_chip_with_manual_nonce(
                    slot, 126, 0x1362, ready.clone(), stop.clone(),
                )
            } else {
                NativePeer::for_chip(
                    slot, 126, 0x1362, PeerFault::None, ready.clone(), stop.clone(),
                )
            }
        })
        .collect();
    let mut retained = Vec::new();
    for (slot, peer) in peers.iter().enumerate() {
        let (uarts, terminal) = classic_pool_uart(slot as u8, peer.path());
        initialize_classic_pool_uart(&uarts, slot as u8, peer.path().into())
            .await
            .unwrap();
        peer.assert_polling_mode();
        assert!(peer.work_frames().is_empty());
        retained.push((uarts, terminal));
    }
    assert_eq!(ready.load(Ordering::Acquire), 7);
    let uarts = retained[0].0.clone();
    let worker = "independent.classic-aml.crc-recovery".to_string();
    let (address, pool) = independent_pool::OraclePool::spawn_with_timeout(
        &worker, Duration::from_secs(12),
    ).await;
    let image = include_str!("../../../../br2_external_dcentos/board/amlogic/am3-s19jpro-aml/rootfs-overlay/etc/dcentrald.toml");
    let mut config: DcentraldConfig = toml::from_str(image).unwrap();
    config.mining.enabled = true;
    config.pool.url = format!("stratum+tcp://{address}");
    config.pool.worker = worker.clone();
    config.donation.enabled = false;
    validate_config(&config, TARGET, dcentrald_common::AsicProtocolIdentity::Bm1362, 400).unwrap();
    let stratum = crate::config::build_stratum_config_with_enumerated_chips(
        &config, crate::config::stratum_donation_config(&config.donation), false, false, Some(126),
    );
    let (job_tx, mut job_rx) = tokio::sync::mpsc::channel(8);
    let (share_tx, mut emitted) = tokio::sync::mpsc::channel(8);
    let (client_share_tx, client_share_rx) = tokio::sync::mpsc::channel(8);
    let (status_tx, mut status_rx) = tokio::sync::mpsc::channel(32);
    let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, client_share_rx, status_tx);
    let stats = client.stats();
    let mut statuses = tokio::spawn(async move {
        while status_rx.recv().await.is_some() {}
    });
    let mut client_task = tokio::spawn(client.run_until_sv2_retry(Duration::from_secs(12)));
    let submits = || -> Vec<serde_json::Value> {
        pool.requests().iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|value: &serde_json::Value| value["method"] == "mining.submit")
            .collect()
    };
    let attempt = tokio::time::timeout(Duration::from_secs(4), async {
        let job = job_rx.recv().await.ok_or_else(|| anyhow::anyhow!("actual pool notification absent"))?;
        let work = dcentrald_stratum::WorkBuilder::new().next_work(&job)
            .map_err(|error| anyhow::anyhow!("finite classic work: {error:?}"))?;
        anyhow::ensure!(work.extranonce2 == "00");
        let oracle = independent_pool::header("00", 2_083_236_893)
            .ok_or_else(|| anyhow::anyhow!("independent genesis header"))?;
        anyhow::ensure!(oracle.display_hash() <= independent_pool::target());
        anyhow::ensure!(hex::encode(oracle.display_hash()) == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
        anyhow::ensure!(work.share_target == independent_pool::target());
        let generation = work.work_generation;
        let prepared = uarts.work(|owned| {
            owned.activate(generation)?;
            owned.ledger.prepare(0, work)
        })?;
        let frame = prepared.frame().to_vec();
        anyhow::ensure!(frame == hex::decode(concat!(
            "2156000100000000ffff001d29ab5f49",
            "4b1e5e4a3a9fb8aa888a51327fc81bc367768f617ac72c3e7a7b12b23ba3edfd",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "01000000"
        ))?);
        let sent = frame.clone();
        uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            backend.commit("classic composed CRC test physical work commit", || {
                owned.require_geometry(0)?;
                backend.backend.send_work(&sent).map_err(anyhow::Error::from)
            })?;
            owned.work(|work| work.ledger.commit(prepared))
        }).await?;
        while peers[0].work_frames().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        anyhow::ensure!(peers[0].work_frames().len() == 1);
        anyhow::ensure!(&peers[0].work_frames()[0][..84] == frame);
        let baseline = uarts.backend(0)?.backend.rx_observation();

        let mut corrupt = GENESIS;
        corrupt[10] ^= 1;
        anyhow::ensure!(dcentrald_asic::protocol::crc5(&corrupt[2..]) != 0);
        peers[0].write_nonce_fragment(&corrupt)?;
        peers[0].wait_nonce_input()?;
        let output = share_tx.clone();
        let corrupt_rx = uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            anyhow::ensure!(backend.read_nonce_response()?.is_none());
            let observed = backend.backend.rx_observation();
            anyhow::ensure!(observed.wire_bytes == baseline.wire_bytes + 11);
            anyhow::ensure!(observed.crc_rejected_frames == baseline.crc_rejected_frames + 1);
            anyhow::ensure!(observed.framed_responses == baseline.framed_responses);
            owned.work(|work| {
                anyhow::ensure!(work.outbox.is_empty());
                anyhow::ensure!(work.ledger.hashrates(0, Duration::from_secs(1)) == (0.0, 0.0));
                anyhow::ensure!(work.flush(&output)? && work.outbox.is_empty());
                Ok(())
            })?;
            Ok(observed)
        }).await?;
        anyhow::ensure!(matches!(emitted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
        anyhow::ensure!(stats.lock().await.shares_submitted == 0);
        anyhow::ensure!(pool.accepted_shares() == 0 && submits().is_empty());

        peers[0].write_nonce_fragment(&GENESIS[..5])?;
        peers[0].wait_nonce_input()?;
        let partial_rx = uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            anyhow::ensure!(backend.read_nonce_response()?.is_none());
            let observed = backend.backend.rx_observation();
            anyhow::ensure!(observed.wire_bytes == corrupt_rx.wire_bytes + 5);
            anyhow::ensure!(observed.buffered_bytes == 5);
            anyhow::ensure!(observed.framed_responses == corrupt_rx.framed_responses);
            anyhow::ensure!(observed.crc_rejected_frames == corrupt_rx.crc_rejected_frames);
            owned.work(|work| {
                anyhow::ensure!(work.outbox.is_empty());
                anyhow::ensure!(work.ledger.hashrates(0, Duration::from_secs(1)) == (0.0, 0.0));
                Ok(())
            })?;
            Ok(observed)
        }).await?;
        anyhow::ensure!(matches!(emitted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
        anyhow::ensure!(submits().is_empty());

        peers[0].write_nonce_fragment(&GENESIS[5..])?;
        peers[0].wait_nonce_input()?;
        let output = share_tx.clone();
        let worker_copy = worker.clone();
        let (valid_rx, credited) = uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            let body = backend.read_nonce_response()?.ok_or_else(|| anyhow::anyhow!("fragmented valid frame absent"))?;
            anyhow::ensure!(body == GENESIS[2..]);
            let observed = backend.backend.rx_observation();
            anyhow::ensure!(observed.wire_bytes == partial_rx.wire_bytes + 6);
            anyhow::ensure!(observed.framed_responses == partial_rx.framed_responses + 1);
            anyhow::ensure!(observed.crc_rejected_frames == partial_rx.crc_rejected_frames);
            let credited = owned.work(|work| {
                work.qualify(0, &body, &worker_copy)?;
                anyhow::ensure!(work.outbox.len() == 1);
                let credited = work.ledger.hashrates(0, Duration::from_secs(1));
                anyhow::ensure!(credited.0 > 0.0 && credited.1 > 0.0);
                anyhow::ensure!(work.flush(&output)? && work.outbox.is_empty());
                Ok(credited)
            })?;
            Ok((observed, credited))
        }).await?;
        let share = emitted.try_recv().map_err(|error| anyhow::anyhow!("actual qualified outbox emission: {error}"))?;
        anyhow::ensure!(share.work_generation == generation && share.nonce == "7c2bac1d" && share.extranonce2 == "00");
        anyhow::ensure!(matches!(emitted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
        client_share_tx.send(share).await.map_err(|_| anyhow::anyhow!("actual client share producer closed"))?;
        while pool.accepted_shares() == 0 {
            anyhow::ensure!(!client_task.is_finished(), "client ended before independent acceptance");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let accepted = submits();
        anyhow::ensure!(pool.accepted_shares() == 1 && accepted.len() == 1);
        anyhow::ensure!(independent_pool::accepts_submission(&accepted[0], &worker));
        anyhow::ensure!(accepted[0]["params"] == serde_json::json!([
            worker, independent_pool::JOB_ID, "00", independent_pool::NTIME, "7c2bac1d"
        ]));

        peers[0].write_nonce_fragment(&GENESIS)?;
        peers[0].wait_nonce_input()?;
        let output = share_tx.clone();
        let worker_copy = worker.clone();
        uarts.blocking(move |owned| {
            let backend = owned.backend(0)?;
            let body = backend.read_nonce_response()?.ok_or_else(|| anyhow::anyhow!("actual duplicate frame absent"))?;
            anyhow::ensure!(body == GENESIS[2..]);
            let observed = backend.backend.rx_observation();
            anyhow::ensure!(observed.wire_bytes == valid_rx.wire_bytes + 11);
            anyhow::ensure!(observed.framed_responses == valid_rx.framed_responses + 1);
            anyhow::ensure!(observed.crc_rejected_frames == valid_rx.crc_rejected_frames);
            owned.work(|work| {
                work.qualify(0, &body, &worker_copy)?;
                anyhow::ensure!(work.outbox.is_empty());
                anyhow::ensure!(work.ledger.hashrates(0, Duration::from_secs(1)) == credited);
                anyhow::ensure!(work.flush(&output)? && work.outbox.is_empty());
                Ok(())
            })
        }).await?;
        anyhow::ensure!(matches!(emitted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty)));
        anyhow::ensure!(pool.accepted_shares() == 1 && submits().len() == 1);
        anyhow::ensure!(peers[1].work_frames().is_empty() && peers[2].work_frames().is_empty());
        Ok::<(), anyhow::Error>(())
    }).await;

    // Finalize all actual owners before asserting the attempt. Neither early
    // client cancellation nor an undrained outbox can hide a duplicate emission.
    let mut uart_clean = Vec::new();
    for (uarts, terminal) in retained {
        let _fenced = terminal.revoke();
        uart_clean.push(uarts.close_until(Instant::now() + Duration::from_secs(1)).await.is_ok());
    }
    drop(share_tx);
    let mut unexpected_queued = 0;
    while emitted.try_recv().is_ok() { unexpected_queued += 1; }
    let emitted_closed = matches!(emitted.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Disconnected));
    drop(client_share_tx);
    let client_joined = match tokio::time::timeout(Duration::from_secs(4), &mut client_task).await {
        Ok(Ok(client)) => { drop(client); true }
        Ok(Err(_)) => false,
        Err(_) => { client_task.abort(); let _ = client_task.await; false }
    };
    let status_joined = match tokio::time::timeout(Duration::from_secs(1), &mut statuses).await {
        Ok(result) => result.is_ok(),
        Err(_) => { statuses.abort(); let _ = statuses.await; false }
    };
    let accepted_count = pool.accepted_shares();
    let serialized_submits = submits();
    let pool_joined_at_real_eof = pool.finish_after_client_eof().await;
    let peer_joins: Vec<_> = peers.into_iter().map(NativePeer::finish).collect();
    assert!(uart_clean.into_iter().all(|ok| ok));
    assert!(client_joined && status_joined && pool_joined_at_real_eof);
    assert!(peer_joins.into_iter().all(|result| result.is_ok()));
    attempt.expect("composed PTY deadline").expect("CRC/recovery/duplicate disposition");
    assert_eq!(unexpected_queued, 0);
    assert!(emitted_closed);
    assert_eq!(accepted_count, 1);
    assert_eq!(serialized_submits.len(), 1);
    assert_eq!(stats.lock().await.shares_submitted, 1);
}
