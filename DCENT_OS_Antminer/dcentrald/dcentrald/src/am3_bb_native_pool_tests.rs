// Actual kernel-UART initializer, Am335x transport and BB header/nonce owners.
// Outer PSU/PIC/GPIO/thermal/watchdog loop is excluded. Initialization reports
// configured assignments and raw liveness, never an observed unique-chip count.
use crate::serial_mining::{NativePeer, PeerFault};
use std::sync::atomic::AtomicU32;

fn bb_qualified_share(session: u64, job: u64) -> dcentrald_stratum::types::ValidShare {
    dcentrald_stratum::types::ValidShare {
        work_generation: dcentrald_stratum::WorkGeneration { session, job },
        pool_target_difficulty: 64.0,
        worker_name: "test.bb".into(),
        job_id: job.to_string(),
        extranonce2: "00000021".into(),
        ntime: "495fab29".into(),
        nonce: "7c2bac1d".into(),
        version_bits: Some("00002000".into()),
        version: 0x2000_2000,
        achieved_difficulty: Some(128.0),
    }
}

#[test]
fn bb_share_outbox_full_channel_keeps_fifo_through_nonclean_notify() {
    let (tx, mut rx) = mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let mut outbox = Am3BbShareOutbox::default();
    assert!(!outbox.on_job(Some(1), false));
    tx.try_send(bb_qualified_share(1, 9)).unwrap();
    outbox.stage(bb_qualified_share(1, 10)).unwrap();
    assert!(!outbox.on_job(Some(1), false));
    outbox.stage(bb_qualified_share(1, 11)).unwrap();

    for _ in 0..3 {
        outbox.drain(&tx, &shutdown).unwrap();
        assert_eq!(outbox.pending.len(), 2);
        assert_eq!(outbox.handed_to_router, 0);
    }
    assert_eq!(rx.try_recv().unwrap().work_generation.job, 9);
    outbox.drain(&tx, &shutdown).unwrap();
    let first = rx.try_recv().unwrap();
    let expected = bb_qualified_share(1, 10);
    assert_eq!(first.work_generation, expected.work_generation);
    assert_eq!(first.pool_target_difficulty, expected.pool_target_difficulty);
    assert_eq!(first.worker_name, expected.worker_name);
    assert_eq!(first.job_id, expected.job_id);
    assert_eq!(first.extranonce2, expected.extranonce2);
    assert_eq!(first.ntime, expected.ntime);
    assert_eq!(first.nonce, expected.nonce);
    assert_eq!(first.version_bits, expected.version_bits);
    assert_eq!(first.version, expected.version);
    assert_eq!(first.achieved_difficulty, expected.achieved_difficulty);

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    outbox.drain(&tx, &cancelled).unwrap();
    assert_eq!(rx.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
    outbox.drain(&tx, &shutdown).unwrap();
    assert_eq!(rx.try_recv().unwrap().work_generation.job, 11);
    assert!(outbox.pending.is_empty());
    assert_eq!(outbox.handed_to_router, 2);
    assert_eq!(outbox.retired, 0);
}

#[test]
fn bb_share_outbox_retires_on_clean_session_and_flush_boundaries() {
    let (tx, mut rx) = mpsc::channel(4);
    let shutdown = CancellationToken::new();
    let mut outbox = Am3BbShareOutbox::default();
    assert!(!outbox.on_job(Some(1), false));
    outbox.stage(bb_qualified_share(1, 2)).unwrap();
    assert!(outbox.on_job(Some(1), true));
    outbox.stage(bb_qualified_share(1, 3)).unwrap();
    assert!(outbox.on_job(Some(2), false));
    outbox.stage(bb_qualified_share(2, 1)).unwrap();
    assert!(outbox.on_job(None, true));

    outbox.drain(&tx, &shutdown).unwrap();
    assert_eq!(outbox.retired, 3);
    assert_eq!(rx.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
    assert!(!outbox.on_job(Some(3), false));
    outbox.stage(bb_qualified_share(3, 1)).unwrap();
    outbox.drain(&tx, &shutdown).unwrap();
    let share = rx.try_recv().unwrap();
    assert_eq!(share.work_generation.session, 3);
    assert_eq!(share.work_generation.job, 1);
    assert_eq!(outbox.handed_to_router, 1);
}

#[test]
fn bb_share_outbox_bounds_storage_and_drain_reports_closed_router() {
    let (tx, mut rx) = mpsc::channel(AM3_BB_SHARE_DRAIN_BUDGET + 1);
    let shutdown = CancellationToken::new();
    let mut outbox = Am3BbShareOutbox::default();
    outbox.on_job(Some(1), false);
    for job in 1..=AM3_BB_MAX_PENDING_SHARES {
        outbox.stage(bb_qualified_share(1, job as u64)).unwrap();
    }
    assert!(outbox
        .stage(bb_qualified_share(1, (AM3_BB_MAX_PENDING_SHARES + 1) as u64))
        .is_err());
    assert_eq!(outbox.pending.len(), AM3_BB_MAX_PENDING_SHARES);
    outbox.drain(&tx, &shutdown).unwrap();
    for job in 1..=AM3_BB_SHARE_DRAIN_BUDGET {
        assert_eq!(rx.try_recv().unwrap().work_generation.job, job as u64);
    }
    assert_eq!(rx.try_recv().unwrap_err(), mpsc::error::TryRecvError::Empty);
    drop(rx);
    assert!(outbox.drain(&tx, &shutdown).is_err());
    assert_eq!(
        outbox.pending.len(),
        AM3_BB_MAX_PENDING_SHARES - AM3_BB_SHARE_DRAIN_BUDGET
    );
}

fn bb_native_uarts_after_factory(
    pages: &[Vec<u8>],
    peers: &[NativePeer],
) -> Result<Vec<Am3BbChainUart>> {
    let probes = collect_am3_bb_eeprom_probes(0, peers.len(), 126, |slot| Ok(pages[slot].clone()))?;
    require_am3_bb_eeprom_family(&probes, peers.len())?;
    let mut uarts = Vec::new();
    for (slot, peer) in peers.iter().enumerate() {
        let backend = SerialChainBackend::open_native_linux_only(slot as u8, peer.path(), 115_200)?;
        backend.set_vtime(0)?;
        let mut uart = Am3BbChainUart::Kernel(backend);
        let initialized =
            bm1362_chip_init_one_chain(&mut uart, slot, 3_000_000, 0x3011, false, 126, 400, true)?;
        assert_eq!(initialized.assigned_chips, 126); // assignment intent only
        assert!(initialized.rx_proven()); // raw liveness, not unique coverage
        assert!(initialized.initial_get_address_observation.is_some());
        assert!(initialized.fast_get_address_rx_bytes > 0);
        assert_eq!(
            peer.assigned_addresses(),
            (0..126u8).map(|i| i * 2).collect::<Vec<_>>()
        );
        peer.assert_polling_mode();
        assert!(peer.work_frames().is_empty());
        uarts.push(uart);
    }
    Ok(uarts)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bb_s19jpro_factory_kernel_init_transport_nonce_independent_pool() {
    let platform = test_platform();
    let specs = chain_uart_specs(&platform);
    assert_eq!(
        specs.iter().map(|s| s.device.as_str()).collect::<Vec<_>>(),
        ["/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS4"]
    );
    assert_eq!(
        resolve_am3_bb_chips_per_chain(Some("s19jpro"), Some("bm1362"), None).unwrap(),
        126
    );
    let ready = Arc::new(AtomicU32::new(0));
    let peers: Vec<_> = (0..3)
        .map(|slot| {
            NativePeer::for_chip(
                slot,
                126,
                0x1362,
                PeerFault::None,
                ready.clone(),
                CancellationToken::new(),
            )
        })
        .collect();
    let pages: Vec<_> = ["BHB42601", "BHB42603", "BHB42621"]
        .iter()
        .map(|name| bb_synthetic_identity_page(name, "L1C021CK11", None))
        .collect();
    let uarts = bb_native_uarts_after_factory(&pages, &peers).unwrap();
    assert_eq!(ready.load(Ordering::Acquire), 7);
    // Each initialized UART gets its own upstream session, preserving distinct
    // pool work domains when the fixed genesis vector is replayed on each port.
    for (slot, uart) in uarts.into_iter().enumerate() {
        let worker = format!("independent.am3-bb-s19jpro.{slot}");
        let (address, pool) = independent_pool::OraclePool::spawn(&worker).await;
        let mut config = DcentraldConfig::management_only_default();
        config.mining.model = Some("s19jpro".into());
        config.mining.frequency_mhz = 400;
        config.mining.version_rolling = false;
        config.pool.url = format!("stratum+tcp://{address}");
        config.pool.worker = worker.clone();
        config.donation.enabled = false;
        config.validate().unwrap();
        let stratum = crate::config::build_stratum_config_with_enumerated_chips(
            &config,
            crate::config::stratum_donation_config(&config.donation),
            false,
            false,
            Some(126),
        );
        let (job_tx, mut job_rx) = mpsc::channel(8);
        let (share_tx, share_rx) = mpsc::channel(8);
        let (status_tx, _status_rx) = mpsc::channel(32);
        let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, share_rx, status_tx);
        let mut transport = Am335xUartTransport::new(vec![uart], UART_SEND_INTERVAL_US);
        let mut bookkeeping =
            dcentrald_common::SerialWorkBookkeeping::<DispatchedWork>::with_depth_and_cursor(
                WORK_HISTORY_PER_ECHOED_JOB_ID,
                dcentrald_common::AsicJobIdCursor::serial_mining(JOB_ID_INCREMENT),
            );
        let lifecycle = async {
            let job = job_rx.recv().await.expect("actual BB pool notification");
            let shutdown = CancellationToken::new();
            let mut outbox = Am3BbShareOutbox::default();
            outbox.on_job(Some(job.work_generation.session), job.clean_jobs);
            let work = dcentrald_stratum::WorkBuilder::new()
                .next_work(&job)
                .unwrap();
            let reference = independent_pool::header(
                &work.extranonce2,
                independent_pool::winning_nonce(&work.extranonce2),
            )
            .unwrap();
            assert_eq!(work.midstates[0], reference.midstate());
            assert_eq!(work.share_target, independent_pool::target());
            let id = bookkeeping.job_ids.current();
            assert_eq!(id, 0);
            let frame = build_bm1362_serial_work_frame(&work, id);
            assert_eq!(
                &frame[2..86],
                hex::decode(concat!(
                    "2156000100000000ffff001d29ab5f49",
                    "4b1e5e4a3a9fb8aa888a51327fc81bc367768f617ac72c3e7a7b12b23ba3edfd",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                    "01000000"
                ))
                .unwrap()
            );
            assert!(bookkeeping.history.is_empty_slot(id));
            assert!(transport.try_send_raw(0, &frame, id, 0).unwrap());
            bookkeeping.history.push(
                echoed_job_id(id),
                DispatchedWork {
                    work_generation: work.work_generation,
                    pool_target_difficulty: work.pool_target_difficulty,
                    job_id: work.job_id,
                    extranonce2: work.extranonce2,
                    ntime: work.ntime,
                    nbits: work.nbits,
                    version: work.version,
                    version_mask: work.version_mask,
                    prev_block_hash: work.prev_block_hash,
                    merkle_root: work.merkle_root,
                    share_target: work.share_target,
                },
            );
            assert_eq!(bookkeeping.job_ids.take_and_advance(), id);
            assert!(
                !transport.try_send_raw(0, &frame, id, 0).unwrap(),
                "actual pacing failed"
            );
            loop {
                let returned = transport.recv_bm1362_serial_nonces();
                if returned.is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    continue;
                }
                assert_eq!(returned.len(), 1);
                let (chain, nonce) = &returned[0];
                assert_eq!(*chain, 0);
                assert_ne!(nonce.flags & 0x80, 0);
                assert_eq!(nonce.job_id, echoed_job_id(id));
                let retained = bookkeeping
                    .history
                    .iter_newest_first(nonce.job_id)
                    .next()
                    .unwrap();
                let version = rolled_version_checked(
                    retained.version,
                    retained.version_mask,
                    nonce.version_bits_raw,
                )
                .unwrap();
                let header = retained.full_header(version, nonce.nonce);
                assert_eq!(header, reference.to_wire());
                assert!(dcentrald_stratum::share_pipeline::validate_full_header(
                    &header,
                    &retained.share_target
                ));
                let (current, _, _, rejects) =
                    am3_bb_replay_bm1362_nonce_decodes(std::iter::once(retained), nonce);
                assert_eq!(rejects, 0);
                assert_eq!(current.unwrap().nonce_submit, nonce.nonce);
                assert!(bookkeeping
                    .seen
                    .insert(nonce.job_id, nonce.nonce, nonce.version_bits_raw));
                assert!(!bookkeeping.seen.insert(
                    nonce.job_id,
                    nonce.nonce,
                    nonce.version_bits_raw
                ));
                outbox
                    .stage(dcentrald_stratum::types::ValidShare {
                        work_generation: retained.work_generation,
                        pool_target_difficulty: retained.pool_target_difficulty,
                        worker_name: worker.clone(),
                        job_id: retained.job_id.clone(),
                        extranonce2: retained.extranonce2.clone(),
                        ntime: format!("{:08x}", retained.ntime),
                        nonce: format!("{:08x}", nonce.nonce),
                        version_bits: dcentrald_stratum::work::bip310_version_bits(
                            version,
                            retained.version_mask,
                        ),
                        version,
                        achieved_difficulty: am3_bb_achieved_difficulty_from_header(&header),
                    })
                    .unwrap();
                outbox.drain(&share_tx, &shutdown).unwrap();
                assert_eq!(outbox.handed_to_router, 1);
                assert!(outbox.pending.is_empty());
                break;
            }
            while pool.accepted_shares() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let outcome = tokio::time::timeout(Duration::from_secs(4), async {
            tokio::select! {
                _ = lifecycle => (),
                _ = client.run_until_sv2_retry(Duration::from_secs(3)) => panic!("BB client ended before accepted share"),
            }
        }).await;
        transport.clean_work();
        bookkeeping.on_clean_jobs();
        assert!(bookkeeping.history.is_empty_slot(0));
        drop(transport);
        outcome.expect("BB pool deadline");
        assert_eq!(pool.accepted_shares(), 1);
        assert_eq!(peers[slot].work_frames().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bb_bad_factory_crc_refuses_before_native_uart_initialization() {
    let ready = Arc::new(AtomicU32::new(0));
    let peers = [NativePeer::for_chip(
        0,
        126,
        0x1362,
        PeerFault::None,
        ready.clone(),
        CancellationToken::new(),
    )];
    let pages = [bb_synthetic_identity_page(
        "BHB42601",
        "L1C021CK11",
        Some(1),
    )];
    assert!(bb_native_uarts_after_factory(&pages, &peers).is_err());
    assert_eq!(ready.load(Ordering::Acquire), 0);
    assert!(peers[0].assigned_addresses().is_empty());
    assert!(peers[0].work_frames().is_empty());
}

#[test]
fn bb_job_mask_precedes_work_on_each_uart() {
    struct RecordingChainUart {
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        fail_next_write: Arc<std::sync::atomic::AtomicBool>,
    }
    impl dcentrald_asic::bm1362::ChainUart for RecordingChainUart {
        fn write_frame(&mut self, bytes: &[u8]) -> Result<(), UartTransportError> {
            if self
                .fail_next_write
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                return Err(UartTransportError::WriteFailed);
            }
            self.writes.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn read_avail(&mut self, _buf: &mut [u8]) -> usize {
            0
        }
    }

    let chain_writes: Vec<Arc<std::sync::Mutex<Vec<Vec<u8>>>>> =
        (0..2).map(|_| Arc::new(std::sync::Mutex::new(Vec::new()))).collect();
    let chain_fails: Vec<Arc<std::sync::atomic::AtomicBool>> = (0..2)
        .map(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)))
        .collect();
    let uarts: Vec<RecordingChainUart> = (0..2)
        .map(|idx| RecordingChainUart {
            writes: Arc::clone(&chain_writes[idx]),
            fail_next_write: Arc::clone(&chain_fails[idx]),
        })
        .collect();
    let mut transport = Am335xUartTransport::new(uarts, 0);
    // Start with unapplied cache (simulating reconnect / fresh session).
    let mut cached: Vec<Option<u32>> = vec![None; 2];
    let dummy_work = [0x55u8, 0xAA, 0x21, 0x56, 0x00, 0x01];

    // Transitions: full (0x1FFFE000 -> 0x9000FFFF) -> bit 13 (0x2000 -> 0x90000001) -> zero (0 -> 0x90000000)
    for (idx, (mask, expected_reg)) in [
        (0x1FFF_E000u32, 0x9000_FFFFu32),
        (0x0000_2000u32, 0x9000_0001u32),
        (0x0000_0000u32, 0x9000_0000u32),
    ]
    .into_iter()
    .enumerate()
    {
        for chain in 0..2 {
            let wrote = am3_bb_sync_chain_version_mask(&mut transport, &mut cached, chain, mask)
                .expect("checked control write succeeds");
            assert!(wrote, "expected 0xA4 control write on chain {chain} transition {idx}");
            assert_eq!(cached[chain], Some(expected_reg));
            assert!(transport
                .try_send_raw(chain, &dummy_work, (idx as u8) * 8, (idx as u64) * 1000)
                .unwrap());
        }
    }

    // Verify exact ordered bytes on every chain: 3x 0xA4 control writes precede each work frame.
    let expected_cmds: Vec<Vec<u8>> = [0x9000_FFFFu32, 0x9000_0001u32, 0x9000_0000u32]
        .into_iter()
        .map(|val| {
            bm1362_command_wire_frame(&build_broadcast_write_frame(
                BM1362_REG_VERSION_MASK,
                val,
            ))
        })
        .collect();
    for chain in 0..2 {
        let writes = chain_writes[chain].lock().unwrap();
        assert_eq!(writes.len(), 3 * (3 + 1), "3 transitions x (3 control + 1 work)");
        for t in 0..3 {
            let base = t * 4;
            assert_eq!(writes[base], expected_cmds[t]);
            assert_eq!(writes[base + 1], expected_cmds[t]);
            assert_eq!(writes[base + 2], expected_cmds[t]);
            assert_eq!(writes[base + 3], dummy_work);
        }
    }

    // Positive control + wire-expressibility check on BB pool admission.
    assert!(am3_bb_is_pool_admissible_version(0x2000_0000, 0x0000_2000, 0x2000_2000));
    assert!(!am3_bb_is_pool_admissible_version(0x2000_0000, 0x0000_0000, 0x2000_2000));
    assert!(!am3_bb_is_pool_admissible_version(0x2000_0000, 0x0000_2000, 0x2000_4000));

    // Failed control write invalidates cache and emits no work.
    chain_fails[0].store(true, std::sync::atomic::Ordering::Release);
    let before_len = chain_writes[0].lock().unwrap().len();
    assert!(am3_bb_sync_chain_version_mask(&mut transport, &mut cached, 0, 0x1FFF_E000).is_err());
    assert_eq!(cached[0], None);
    assert_eq!(chain_writes[0].lock().unwrap().len(), before_len);
}
