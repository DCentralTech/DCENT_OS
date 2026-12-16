// Included by the WP-38 owner inside tuner::tests. A dispatcher may return a
// lower effective frequency than requested when its thermal ceiling is active.
#[tokio::test]
async fn b10_thermal_clamp_uses_applied_clock() {
    let mut tuner = AutoTuner::new(
        AutoTunerConfig {
            min_freq_mhz: 600,
            max_freq_mhz: 600,
            ..Default::default()
        },
        600,
        "BM1387".into(),
        "pic16".into(),
        default_power_calibration(),
    );
    let (commands, mut receiver) = mpsc::channel(8);
    let (_source, mut snapshots) = mpsc::channel(1);
    let shutdown = CancellationToken::new();
    let characterize = async {
        let result = tuner
            .characterize_chain(6, 3, 9_100, &commands, &mut snapshots, &shutdown)
            .await;
        drop(commands);
        result
    };
    let dispatcher = async {
        let Some(FreqCommand::SetChipFreq { chain_id, freq_mhz, ack_tx, .. }) =
            receiver.recv().await else { panic!("missing first characterization request") };
        assert_eq!(chain_id, 6);
        assert!(freq_mhz > 400);
        ack_tx.unwrap().send(Ok(400)).unwrap();
        // Continuing into another chip or opening a measurement window would
        // attribute samples to a frequency which was never applied.
        assert!(receiver.recv().await.is_none(), "continued after a clamped ACK");
        freq_mhz
    };
    let (result, requested) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(characterize, dispatcher)
    }).await.expect("characterization must reject a partial frequency acknowledgement");
    let refusal = result.unwrap_err().to_string();
    assert!(refusal.contains("400") && refusal.contains(&requested.to_string()), "{refusal}");
    assert!(tuner.profiles.is_empty());
}

/// The hybrid owner reports one broadcast PLL and deliberately supplies zero
/// voltage. A power reduction must reach that actuator without a voltage request.
#[tokio::test]
async fn b10_frequency_only_chain_cap() {
    let mut tuner = make_bm1362_tuner_with_sku(
        6, dcentrald_silicon_profiles::bm1362::Bm1362HashboardSku::Bhb42601,
    );
    tuner.config.target_mode = TuneTarget::Power;
    tuner.config.target_watts = 400;
    tuner.config.total_power_limit_w = 0;
    let mut profile = make_test_profile(6, 63, 500);
    profile.chip_type = "BM1362".into();
    profile.voltage_mv = 0;
    // Nonuniform limits make a last-chip-wins broadcast detectable.
    for chip in &mut profile.chips {
        chip.max_stable_mhz = if chip.chip_index % 2 == 0 { 515 } else { 540 };
    }
    tuner.profiles.insert(6, profile);
    let infos = [crate::ChainTuneInfo {
        chain_id: 6, chip_count: 63, voltage_mv: 0, chip_id: 0x1362,
        hardware_identity: Default::default(),
    }];
    let (tx, mut rx) = mpsc::channel(16);
    let target = async {
        tuner.apply_target_mode(&infos, &tx).await;
        drop(tx);
    };
    let actuator = async {
        let mut clocks = Vec::new();
        while let Some(command) = rx.recv().await {
            match command {
                FreqCommand::SetChainFreq { chain_id: 6, freq_mhz, ack_tx } => {
                    clocks.push(freq_mhz);
                    ack_tx.unwrap().send(Ok(())).unwrap();
                }
                FreqCommand::SetChipFreq { chain_id: 6, freq_mhz, ack_tx, .. } => {
                    // On this owner even a per-chip command sets the whole chain.
                    clocks.push(freq_mhz);
                    ack_tx.unwrap().send(Ok(freq_mhz)).unwrap();
                }
                FreqCommand::UpdateWorkTime { chain_id: 6, .. } => {}
                FreqCommand::Barrier { ack_tx } => ack_tx.send(()).unwrap(),
                unexpected => panic!("unexpected frequency-only command {unexpected:?}"),
            }
        }
        clocks
    };
    let ((), clocks) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(target, actuator)
    }).await.expect("frequency-only target must close its dispatcher request");
    let effective = *clocks.last().expect("missing protective clock on the frequency-only chain");
    assert!(effective < 500 && effective > 0);
    assert!(clocks.iter().all(|freq| *freq == effective), "incompatible shared PLL targets");
    assert!(tuner.profiles[&6].chips.iter().all(|chip| chip.operating_mhz == effective));
}

/// An apply acknowledgement alone cannot qualify the requested rail. Feed
/// valid measurements both before and after a deliberately absent readback.
#[tokio::test]
async fn b10_unknown_readback_never_certifies_voltage() {
    let mut tuner = AutoTuner::new(
        AutoTunerConfig {
            min_voltage_mv: 9_100, voltage_margin_mv: 0, measurement_window_s: 1,
            ..Default::default()
        },
        600, "BM1387".into(), "pic16".into(), default_power_calibration(),
    );
    let (tx, mut rx) = mpsc::channel(4);
    let (stats, mut samples) = mpsc::channel(4);
    let shutdown = CancellationToken::new();
    let optimize = async {
        let result = tuner.optimize_voltage(6, 1, 9_100, &tx, &mut samples, &shutdown).await;
        drop(tx);
        result
    };
    let plant = async {
        let mut epoch = 0;
        let mut readbacks = 0;
        let mut after_unknown = 0;
        while let Some(command) = rx.recv().await {
            match command {
                FreqCommand::SetVoltage { chain_id: 6, voltage_mv, ack_tx } => {
                    assert_eq!(voltage_mv, 9_100);
                    ack_tx.unwrap().send(Ok(voltage_mv)).unwrap();
                }
                FreqCommand::Barrier { ack_tx } => ack_tx.send(()).unwrap(),
                FreqCommand::BeginMeasurement { chain_id: 6, ack_tx } => {
                    after_unknown += usize::from(readbacks > 0);
                    epoch += 1;
                    let mut sample = make_snapshot(6, 1, 0.0, Some(45.0));
                    sample.measurement_epoch = epoch;
                    sample.window_duration_s = 30.0;
                    sample.chip_nonces.fill(1200);
                    ack_tx.send(Some(epoch)).unwrap();
                    stats.send(sample).await.unwrap();
                }
                FreqCommand::VerifyVoltage { chain_id: 6, target_mv, ack_tx } => {
                    assert_eq!(target_mv, 9_100);
                    readbacks += 1;
                    ack_tx.unwrap().send(Ok(None)).unwrap();
                }
                unexpected => panic!("unexpected plant command {unexpected:?}"),
            }
        }
        (readbacks, after_unknown)
    };
    let (result, counts) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(optimize, plant)
    }).await.expect("bounded mock voltage search");
    assert_eq!(counts, (1, 0), "a measurement window followed an unverified rail");
    assert!(matches!(result, Err(crate::AutoTunerError::Config(ref detail)) if detail.contains("readback")));
}

/// A failed restore removes the profile. A still-running mock dispatcher can
/// lose its protection if the next lower power target simply returns early.
/// This probe observes the frequency boundary; a daemon-owned cut requires a
/// separate test witnessing that work actually stopped.
#[tokio::test]
async fn b10_failed_restore_keeps_cap() {
    let mut tuner = AutoTuner::new(
        AutoTunerConfig {
            target_mode: TuneTarget::Power, target_watts: 1000,
            power_target_voltage_actuation: true, ..Default::default()
        },
        500, "BM1387".into(), "pic16".into(), default_power_calibration(),
    );
    tuner.profiles.insert(6, make_test_profile(6, 3, 650));
    tuner.last_power_sample = Some(crate::pmbus_power_sample(900.0));
    let (tx, mut rx) = mpsc::channel(8);
    let owner = async {
        tuner.apply_target_mode_for_test(&tx).await;
        tuner.config.target_watts = 200;
        tuner.config.total_power_limit_w = 200;
        tuner.apply_target_mode_for_test(&tx).await;
        drop(tx);
    };
    let dispatcher = async {
        let mut verifies = Vec::new();
        let mut frequency_after_fault = Vec::new();
        while let Some(cmd) = rx.recv().await {
            match cmd {
                FreqCommand::SetVoltage { voltage_mv, ack_tx, .. } => {
                    assert!(verifies.len() < 2, "another voltage move after an unverifiable restore");
                    ack_tx.unwrap().send(Ok(voltage_mv)).unwrap();
                }
                FreqCommand::VerifyVoltage { target_mv, ack_tx, .. } => {
                    verifies.push(target_mv);
                    // First request does not take effect; the restore then has no readback.
                    ack_tx.unwrap().send(Ok(if verifies.len() == 1 { Some(9100) } else { None })).unwrap();
                }
                FreqCommand::SetChipFreq { freq_mhz, ack_tx, .. } => {
                    if verifies.len() >= 2 { frequency_after_fault.push(freq_mhz); }
                    ack_tx.unwrap().send(Ok(freq_mhz)).unwrap();
                }
                FreqCommand::SetChainFreq { freq_mhz, ack_tx, .. } => {
                    if verifies.len() >= 2 { frequency_after_fault.push(freq_mhz); }
                    ack_tx.unwrap().send(Ok(())).unwrap();
                }
                FreqCommand::Barrier { ack_tx } => ack_tx.send(()).unwrap(),
                FreqCommand::UpdateWorkTime { .. } => {}
                unexpected => panic!("unexpected dispatcher message {unexpected:?}"),
            }
        }
        (verifies, frequency_after_fault)
    };
    let ((), (verifies, clocks)) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(owner, dispatcher)
    }).await.expect("bounded cap and restore exercise");
    assert_eq!(verifies, [9080, 9100]);
    assert!(clocks.last().is_some_and(|mhz| *mhz < 650),
            "no acknowledged protective reduction after the unverified restore");
}
