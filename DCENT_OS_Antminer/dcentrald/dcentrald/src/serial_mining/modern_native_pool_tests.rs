// Extends the retained PTY peer; all initialization and work transport run
// production owners. GPIO/PSU/watchdog coordination is outside this test.
async fn independent_native_population(target: &'static str, chip_id: u16, count: u8) {
    use dcentrald_common::AsicProtocolIdentity;
    let identity = match chip_id {
        0x1362 => AsicProtocolIdentity::Bm1362,
        0x1366 => AsicProtocolIdentity::Bm1366,
        0x1368 => AsicProtocolIdentity::Bm1368,
        0x1370 => AsicProtocolIdentity::Bm1370,
        _ => unreachable!(),
    };
    let frequency = if chip_id == 0x1370 { 480 } else { 400 };
    let stop = CancellationToken::new();
    let ready = Arc::new(AtomicU32::new(0));
    let peers: Vec<_> = (0..3)
        .map(|slot| {
            NativePeer::for_chip(
                slot,
                count,
                chip_id,
                PeerFault::None,
                ready.clone(),
                stop.clone(),
            )
        })
        .collect();
    let cold = if chip_id == 0x1362 {
        validate_native_cold_window(
            identity,
            &vec![vec![0x13, 0x62, 3, 0, 0, 0, 0x0d]; usize::from(count)],
        )
        .unwrap()
    } else {
        serial_window(chip_id, &vec![0; usize::from(count)])
    };
    let admission = ValidatedSerialChainAdmission::bind_route(
        serial_route_admission(target, identity),
        0,
        ROUTES[0].1,
        115_200,
        count,
        cold,
    )
    .unwrap();
    let (execution, terminal) =
        execution_fence_domain(SerialSessionToken::from_validated_for_test(&admission));
    let serial = ValidatedSerialBackend::new(
        SerialChainBackend::open(0, &peers[0].path, 115_200).unwrap(),
        execution,
    )
    .with_am2_energized_cancellation(stop.clone());
    let policy = IndustrialSerialPllPolicy::for_route(target, identity).unwrap();
    let (primary, geometry) = match identity {
        AsicProtocolIdentity::Bm1362 => SerialMiner::init_bm1362_aml_chain(
            serial,
            &peers[0].path,
            115_200,
            count,
            frequency,
            policy,
        ),
        AsicProtocolIdentity::Bm1366 => SerialMiner::init_bm1366_xp_chain(
            serial,
            &peers[0].path,
            115_200,
            count,
            frequency,
            policy,
        ),
        AsicProtocolIdentity::Bm1368 => SerialMiner::init_bm1368_chain(
            serial,
            &peers[0].path,
            115_200,
            count,
            frequency,
            policy,
        ),
        AsicProtocolIdentity::Bm1370 => SerialMiner::init_bm1370_chain(
            serial,
            &peers[0].path,
            115_200,
            count,
            frequency,
            policy,
        ),
        _ => unreachable!(),
    }
    .unwrap();
    let transport = modern_native_population::initialize(
        primary,
        &geometry,
        &ROUTES,
        identity,
        count,
        frequency,
        policy,
        9,
        &stop,
        None,
        || Ok(()),
        |slot, path| {
            assert_eq!(path, ROUTES[usize::from(slot)].1);
            Ok(SerialChainBackend::open(
                slot,
                &peers[usize::from(slot)].path,
                115_200,
            )?)
        },
    )
    .unwrap();
    assert_eq!(ready.load(Ordering::Acquire), 7);
    for peer in &peers {
        peer.assert_polling_mode();
        assert_eq!(
            peer.wire.lock().unwrap().addresses.len(),
            usize::from(count)
        );
        assert!(peer.wire.lock().unwrap().works.is_empty());
    }

    independent_retained_transport_pool(target, count, transport, &peers, terminal).await;
}

// The initializer and admission are supplied by each exact owner test; only
// the independent pool/serialized work oracle is shared between native routes.
// Both callers use tagged multi-UART AM3/S19k routes. AM2's distinct test keeps
// its complete untagged broadcast oracle in am2_native_pool_tests.rs.
async fn independent_retained_transport_pool(
    target: &'static str,
    count: u8,
    transport: SerialWorkTransport,
    peers: &[NativePeer],
    terminal: SerialExecutionTerminal,
) {
    let worker = format!("independent.{target}");
    let (address, pool) = pool_oracle::OraclePool::spawn(&worker).await;
    let mut config = crate::config::DcentraldConfig::management_only_default();
    config.pool.url = format!("stratum+tcp://{address}");
    config.pool.worker = worker.clone();
    config.donation.enabled = false;
    let stratum = crate::config::build_stratum_config_with_enumerated_chips(
        &config,
        crate::config::stratum_donation_config(&config.donation),
        false,
        false,
        Some(u32::from(count) * 3),
    );
    let (job_tx, mut job_rx) = mpsc::channel(8);
    let (share_tx, share_rx) = mpsc::channel(8);
    let (status_tx, _status_rx) = mpsc::channel(32);
    let client = dcentrald_stratum::StratumV1Client::new(stratum, job_tx, share_rx, status_tx);
    let lifecycle = async {
        let job = job_rx.recv().await.expect("real pool job");
        let work = dcentrald_stratum::WorkBuilder::new()
            .next_work(&job)
            .unwrap();
        let header = pool_oracle::header(
            &work.extranonce2,
            pool_oracle::winning_nonce(&work.extranonce2),
        )
        .unwrap();
        assert_eq!(work.midstates[0], header.midstate());
        assert_eq!(work.share_target, pool_oracle::target());
        let entry = WorkEntry {
            generation: 1,
            work_generation: work.work_generation,
            pool_target_difficulty: work.pool_target_difficulty,
            job_id: work.job_id.clone(),
            extranonce2: work.extranonce2.clone(),
            ntime: work.ntime,
            nbits: work.nbits,
            version: work.version,
            version_mask: 0,
            share_target: work.share_target,
            prev_block_hash: work.prev_block_hash,
            merkle_root: work.merkle_root,
        };
        let bytes = serial_full_header_work(
            0,
            entry.version,
            entry.nbits,
            entry.ntime,
            &entry.merkle_root,
            &entry.prev_block_hash,
        );
        // Independent literal genesis UART payload in the retained full-header
        // 21/56 layout: nonce placeholder, nBits, time, reversed Merkle words,
        // previous hash, version. A broken production serializer must fail
        // before the peer's known nonce can make a submission appear valid.
        let literal = hex::decode(concat!(
            "2156000100000000ffff001d29ab5f49",
            "4b1e5e4a3a9fb8aa888a51327fc81bc367768f617ac72c3e7a7b12b23ba3edfd",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "01000000"
        ))
        .unwrap();
        assert_eq!(
            bytes, literal,
            "actual ASIC work must match the independent complete header"
        );
        let sent = transport.send_work_with_receipt(&bytes);
        assert!(sent.error.is_none());
        assert!(sent.receipt.all_required_committed());
        let mut observed_paths = BTreeSet::new();
        while observed_paths.len() < 3 {
            if let Some(body) = transport.read_nonce_response().unwrap() {
                let nonce = u32::from_le_bytes(body[..4].try_into().unwrap());
                let reconstructed = serial_build_header(&entry, entry.version, nonce);
                assert_eq!(reconstructed, header.to_wire());
                assert!(dcentrald_stratum::share_pipeline::validate_full_header(
                    &reconstructed,
                    &entry.share_target
                ));
                assert!(observed_paths.insert(transport.last_rx_path().unwrap()));
                // Identical work may return the same winning nonce on each
                // UART. Submit it once; observing the other paths proves RX,
                // not three distinct pool shares.
                if observed_paths.len() == 1 {
                    share_tx
                        .send(dcentrald_stratum::types::ValidShare {
                            work_generation: entry.work_generation,
                            pool_target_difficulty: entry.pool_target_difficulty,
                            worker_name: worker.clone(),
                            job_id: entry.job_id.clone(),
                            extranonce2: entry.extranonce2.clone(),
                            ntime: format!("{:08x}", entry.ntime),
                            nonce: format!("{nonce:08x}"),
                            version_bits: None,
                            version: entry.version,
                            achieved_difficulty: None,
                        })
                        .await
                        .unwrap();
                }
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        while pool.accepted_shares() < 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(
            observed_paths,
            ROUTES.iter().map(|(_, path)| *path).collect()
        );
        let _fenced = terminal.revoke();
        assert!(transport.send_work_with_receipt(&bytes).error.is_some());
        assert!(transport.read_nonce_response().is_err());
        assert_eq!(peers.len(), ROUTES.len());
        for ((slot, _), peer) in ROUTES.iter().zip(peers) {
            let wire = peer.wire.lock().unwrap();
            assert_eq!(wire.works.len(), 1);
            let mut expected = literal.clone();
            // Independent fixed starting-nonce bytes at body[4..8], after
            // command/length/job-id/midstate-count. Do not reuse the producer's
            // retagger to compute its own expected output.
            let tag = match *slot {
                0 => [0, 0, 0, 0],
                1 => [0, 0, 0, 1],
                2 => [0, 0, 0, 2],
                _ => panic!("unexpected retained test route slot {slot}"),
            };
            expected[4..8].copy_from_slice(&tag);
            assert_eq!(&wire.works[0][..84], expected.as_slice());
        }
    };
    tokio::time::timeout(Duration::from_secs(4), async {
        tokio::select! {
            _ = lifecycle => (),
            _ = client.run_until_sv2_retry(Duration::from_secs(3)) => panic!("pool client ended before accepted UART returns"),
        }
    }).await.expect("independent UART submission deadline");
    assert_eq!(pool.accepted_shares(), 1);
}

macro_rules! native_beta_pool_test {
    ($name:ident, $target:literal, $chip:literal, $count:literal) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            independent_native_population($target, $chip, $count).await;
        }
    };
}
native_beta_pool_test!(
    am3_s19jproa_native_init_work_nonce_independent_pool,
    "am3-s19jproa",
    0x1362,
    126
);
native_beta_pool_test!(
    am3_s19jproplus_native_init_work_nonce_independent_pool,
    "am3-s19jproplus",
    0x1362,
    120
);
native_beta_pool_test!(
    am3_s19xp_native_init_work_nonce_independent_pool,
    "am3-s19xp",
    0x1366,
    110
);
native_beta_pool_test!(
    am3_s19jxp_native_init_work_nonce_independent_pool,
    "am3-s19jxp",
    0x1366,
    110
);
native_beta_pool_test!(
    am3_s21_native_init_work_nonce_independent_pool,
    "am3-s21",
    0x1368,
    108
);
native_beta_pool_test!(
    am3_s21pro_native_init_work_nonce_independent_pool,
    "am3-s21pro",
    0x1370,
    65
);
native_beta_pool_test!(
    am3_s21xp_native_init_work_nonce_independent_pool,
    "am3-s21xp",
    0x1370,
    91
);

#[test]
fn serial_job_mask_change_orders_register_and_work() {
    let queue: Mutex<VecDeque<SerialQueuedTx>> = Mutex::new(VecDeque::new());
    let mut applied: Option<u32> = None;

    // Seed stale queued work + a PLL control frame before mask transition.
    {
        let mut q = queue.lock().unwrap();
        q.push_back(SerialQueuedTx::control(serial_night_pll_queue_frame(0x40A8_0265)));
        q.push_back(SerialQueuedTx::control(vec![0x21, 0x56, 0x00, 0x01]));
    }

    // Full-header BM1368 (S21): sparse mask 0x2000 -> 0x9000_0001 (4x quad writes),
    // stale 0x21 work frame drained while PLL control survives.
    let reg = serial_enqueue_version_mask_transition(
        &queue,
        &mut applied,
        0x1368,
        false,
        false,
        0x0000_2000,
    );
    assert_eq!(reg, Some(0x9000_0001));
    assert_eq!(applied, Some(0x9000_0001));
    {
        let q = queue.lock().unwrap();
        assert_eq!(q.len(), 1 + 4, "1 PLL control + 4 BM1368 0xA4 writes, stale work dropped");
        assert_eq!(serial_decode_night_pll_queue_frame(&q[0].frame), Some(0x40A8_0265));
        for item in q.iter().skip(1) {
            assert_eq!(serial_decode_version_mask_queue_frame(&item.frame), Some(0x9000_0001));
        }
    }

    // Transition to zero mask -> 0x9000_0000.
    assert_eq!(
        serial_enqueue_version_mask_transition(&queue, &mut applied, 0x1368, false, false, 0),
        Some(0x9000_0000)
    );
    // Idempotent repeat emits nothing.
    assert_eq!(
        serial_enqueue_version_mask_transition(&queue, &mut applied, 0x1368, false, false, 0),
        None
    );

    // Packed S19k BM1366 Track-1 passthrough route MUST emit ZERO 0xA4 traffic.
    let s19k_queue: Mutex<VecDeque<SerialQueuedTx>> = Mutex::new(VecDeque::new());
    let mut s19k_applied: Option<u32> = None;
    assert_eq!(
        serial_enqueue_version_mask_transition(
            &s19k_queue,
            &mut s19k_applied,
            0x1366,
            true,
            false,
            0x1FFF_E000,
        ),
        None
    );
    assert!(s19k_queue.lock().unwrap().is_empty());

    // Native S19k BM1366 (!passthrough) MUST enqueue dynamic 0xA4 transitions.
    let native_s19k_queue: Mutex<VecDeque<SerialQueuedTx>> = Mutex::new(VecDeque::new());
    let mut native_s19k_applied: Option<u32> = None;
    assert_eq!(
        serial_enqueue_version_mask_transition(
            &native_s19k_queue,
            &mut native_s19k_applied,
            0x1366,
            false,
            false,
            0x1FFF_E000,
        ),
        Some(0x9000_FFFF)
    );
    assert_eq!(native_s19k_queue.lock().unwrap().len(), 3);
}
