/// Exercise the initial voltage-search rollback through the public run entry.
/// The channel peer records effective clocks. A terminal tuner state alone
/// cannot make a still-running dispatcher satisfy the installed power cap.
#[tokio::test]
async fn b10_initial_rail_restore_keeps_work_protected() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("b10-startup-{}-{unique}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    struct ProfileDir(std::path::PathBuf);
    impl Drop for ProfileDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = ProfileDir(dir);
    let path = scratch.0.to_str().unwrap();
    let mut profile = make_test_profile(6, 63, 600);
    profile.version = TuningProfile::CURRENT_VERSION;
    profile.save(path).unwrap();
    let config = AutoTunerConfig {
        profile_path: path.into(),
        preset: None,
        measurement_window_s: 1,
        verification_window_s: 1,
        thermal_refinement_enabled: false,
        voltage_optimization: true,
        dvfs_enabled: false,
        min_voltage_mv: 9_100,
        voltage_margin_mv: 0,
        enable_rollback: false,
        target_mode: TuneTarget::Power,
        target_watts: 200,
        total_power_limit_w: 200,
        ..Default::default()
    };
    let mut tuner = AutoTuner::new(config, 600, "BM1387".into(), "pic16".into(),
                                   default_power_calibration());
    tuner.last_power_sample = Some(crate::pmbus_power_sample(480.0));
    let (_gate, observation) =
        tokio::sync::watch::channel(crate::tune_guard::FirstBootGateSnapshot::all_pass());
    tuner.set_first_boot_gate(observation);
    let chains = [crate::ChainTuneInfo {
        chain_id: 6, chip_count: 63, voltage_mv: 9_100, chip_id: 0x1387,
        hardware_identity: Default::default(),
    }];
    let (tx, mut commands) = mpsc::channel(8);
    let (samples, rx) = mpsc::channel(4);
    let stop = CancellationToken::new();
    let run = tuner.run(&chains, rx, tx, stop.clone());
    let plant = async {
        let mut sets = Vec::new();
        let mut verifies = Vec::new();
        let mut clocks_after_restore = Vec::new();
        let mut warm_fan_limits = Vec::new();
        let mut epoch = 0;
        while let Some(command) = commands.recv().await {
            match command {
                FreqCommand::SetVoltage { chain_id: 6, voltage_mv, ack_tx } => {
                    sets.push(voltage_mv);
                    assert!(sets.len() <= 3, "voltage moved again after failed rollback");
                    // Warm-start succeeds. The standalone search then fails at its first write.
                    let response = if sets.len() == 2 {
                        Err("synthetic voltage search refusal".into())
                    } else {
                        Ok(voltage_mv)
                    };
                    ack_tx.unwrap().send(response).unwrap();
                }
                FreqCommand::VerifyVoltage { chain_id: 6, target_mv, ack_tx } => {
                    verifies.push(target_mv);
                    let readback = (sets.len() == 1).then_some(target_mv);
                    ack_tx.unwrap().send(Ok(readback)).unwrap();
                }
                FreqCommand::SetChipFreq { chain_id: 6, freq_mhz, ack_tx, .. } => {
                    if verifies.len() >= 2 {
                        clocks_after_restore.push(freq_mhz);
                    }
                    ack_tx.unwrap().send(Ok(freq_mhz)).unwrap();
                }
                FreqCommand::SetChainFreq { chain_id: 6, freq_mhz, ack_tx } => {
                    if verifies.len() >= 2 {
                        clocks_after_restore.push(freq_mhz);
                    }
                    ack_tx.unwrap().send(Ok(())).unwrap();
                }
                FreqCommand::SetChipFrequencyLimit {
                    chain_id: 6, chip_index, max_freq_mhz: None,
                    source: crate::FrequencyLimitSource::FanClamp, ack_tx,
                } if sets.len() == 1 && epoch == 0 => {
                    // Warm verification clears the per-chip fan slots before measurement.
                    warm_fan_limits.push(chip_index);
                    ack_tx.unwrap().send(Ok(())).unwrap();
                }
                FreqCommand::UpdateWorkTime { chain_id: 6, .. } => {}
                FreqCommand::Barrier { ack_tx } => ack_tx.send(()).unwrap(),
                FreqCommand::BeginMeasurement { chain_id: 6, ack_tx } => {
                    epoch += 1;
                    assert_eq!(epoch, 1, "unexpected measurement after a voltage fault");
                    ack_tx.send(Some(epoch)).unwrap();
                    tokio::time::sleep(Duration::from_millis(1_100)).await;
                    let mut sample = make_snapshot(6, 63, 0.0, Some(45.0));
                    sample.measurement_epoch = epoch;
                    sample.chip_nonces.fill(1_200);
                    samples.send(sample).await.unwrap();
                }
                unexpected => panic!("unexpected startup command {unexpected:?}"),
            }
        }
        assert_eq!(warm_fan_limits, (0..63).collect::<Vec<_>>());
        (sets, verifies, clocks_after_restore)
    };
    let ((), (sets, verifies, clocks)) = tokio::time::timeout(
        Duration::from_secs(18), async { tokio::join!(run, plant) },
    ).await.expect("startup did not finish the unresolved restore");
    assert_eq!(sets, [9_100, 9_100, 9_100]);
    assert_eq!(verifies, [9_100, 9_100]);
    assert_eq!(tuner.state(), TunerState::Failed);
    assert!(!tuner.profiles.contains_key(&6));
    println!("B10-STARTUP-RAIL sets={sets:?} verifies={verifies:?} clocks_after_restore={clocks:?}");
    assert!(clocks.iter().any(|&mhz| mhz > 0 && mhz < 600),
            "no acknowledged protective clock after the initial rail restore failed");
}
