use super::*;

#[test]
fn all_selected_rail_and_four_fans_are_required_without_fabricated_values() {
    let fans = vec![(0, 1800), (1, 1900), (2, 2000), (3, 1800)];
    assert!(validate_fans(&fans, 1800).is_ok());
    for slot in 0..4 {
        let mut bad = fans.clone();
        bad[slot].1 = 0;
        assert!(validate_fans(&bad, 1800).is_err());
        let mut duplicate = fans.clone();
        duplicate[slot].0 = 9;
        assert!(validate_fans(&duplicate, 1800).is_err());
    }
    assert!(validate_fans(&fans[..3], 1800).is_err());
    let rails = vec![
        ClassicVoltage {
            chain: 1,
            raw_be: [2, 0x31],
            volts: 13.38328,
        },
        ClassicVoltage {
            chain: 3,
            raw_be: [2, 0x31],
            volts: 13.38328,
        },
    ];
    assert!(validate_voltages(&rails, &[1, 3], 13.4).is_ok());
    assert!(validate_voltages(&rails, &[1, 2], 13.4).is_err());
    assert!(validate_voltages(&rails[..1], &[1, 3], 13.4).is_err());
    assert!(validate_voltages(&rails, &[1, 3], 13.8).is_err());
    assert!(validate_voltages(
        &[ClassicVoltage {
            chain: 1,
            raw_be: [0; 2],
            volts: f64::NAN
        }],
        &[1],
        13.4
    )
    .is_err());
}

#[test]
fn cleanup_requires_every_selected_cut_ack_and_all_retained_owners() {
    let mut report = ClassicPowerCloseReport {
        issuer: Arc::new(()),
        cutoff_started: Some(Instant::now()),
        cutoff_observed_at: Some(Instant::now()),
        finished_at: Instant::now(),
        controls: ClassicControlCut {
            attempted_at: Some(Instant::now()),
            rail_observed_at: Some(Instant::now()),
            rail_off: true,
            resets_held: true,
            quiet_fans: true,
            errors: vec![],
        },
        pic: Some(ClassicCloseReport {
            cuts: vec![(1, Ok(())), (3, Ok(()))],
            workers_closed: true,
        }),
        psu_closed: true,
        errors: vec![],
    };
    assert!(report.software_cleanup_complete());
    report.pic.as_mut().unwrap().cuts[1].1 = Err("NACK".into());
    assert!(!report.software_cleanup_complete());
    report.pic.as_mut().unwrap().cuts[1].1 = Ok(());
    report.psu_closed = false;
    assert!(!report.software_cleanup_complete());
}

#[test]
fn cold_warmup_caps_below_5c_and_releases_at_5c() {
    let cold = evaluate_cold_warmup(&[2.5, 4.9, 6.0], 545).unwrap();
    assert_eq!(
        cold,
        ColdWarmupDecision::WarmupCapped {
            capped_freq_mhz: COLD_WARMUP_MAX_FREQ_MHZ,
            coldest_temp_c: 2.5,
        }
    );
    // Requested frequency below 125 MHz is never raised during warmup.
    let low_req = evaluate_cold_warmup(&[1.0], 100).unwrap();
    assert_eq!(
        low_req,
        ColdWarmupDecision::WarmupCapped {
            capped_freq_mhz: 100,
            coldest_temp_c: 1.0,
        }
    );
    // Smooth handoff to requested target once coldest sensor reaches >= 5.0 C.
    let warm = evaluate_cold_warmup(&[5.0, 12.0, 14.5], 545).unwrap();
    assert_eq!(
        warm,
        ColdWarmupDecision::Nominal {
            target_freq_mhz: 545,
            coldest_temp_c: 5.0,
        }
    );
    // Fail-closed on empty, NaN, out-of-range, or zero-freq inputs.
    assert!(evaluate_cold_warmup(&[], 545).is_err());
    assert!(evaluate_cold_warmup(&[f64::NAN], 545).is_err());
    assert!(evaluate_cold_warmup(&[-50.0], 545).is_err());
    assert!(evaluate_cold_warmup(&[130.0], 545).is_err());
    assert!(evaluate_cold_warmup(&[20.0], 0).is_err());
}

#[test]
fn board_recovery_isolates_faulted_chain_with_exponential_backoff_without_stalling_peers() {
    let cfg = BoardRecoveryConfig {
        base_backoff_secs: 30,
        max_backoff_secs: 120,
        max_recovery_attempts: 3,
    };
    let mut coord = BoardRecoveryCoordinator::new(cfg);
    assert_eq!(coord.healthy_chains(), vec![0, 1, 2]);

    // Chain 1 faults at t=100 -> isolated for 30s; chains 0 and 2 stay healthy.
    coord.record_fault(1, 100, "chip-timeout").unwrap();
    assert_eq!(coord.healthy_chains(), vec![0, 2]);
    assert!(!coord.ready_for_recovery(1, 129));
    assert!(coord.begin_recovery(1, 129).is_err());
    assert!(coord.ready_for_recovery(1, 130));

    // Attempt 1 fails -> backoff doubles to 60s.
    coord.begin_recovery(1, 130).unwrap();
    coord.record_fault(1, 135, "chip-timeout-2").unwrap();
    assert!(!coord.ready_for_recovery(1, 194));
    assert!(coord.ready_for_recovery(1, 195));

    // Attempt 2 fails -> backoff doubles to 120s (capped).
    coord.begin_recovery(1, 195).unwrap();
    coord.record_fault(1, 200, "chip-timeout-3").unwrap();
    assert!(!coord.ready_for_recovery(1, 319));
    assert!(coord.ready_for_recovery(1, 320));

    // Attempt 3 fails -> fault_count=4 > max_recovery_attempts=3 -> quarantined.
    coord.begin_recovery(1, 320).unwrap();
    coord.record_fault(1, 325, "chip-timeout-4").unwrap();
    assert!(matches!(
        coord.state(1),
        Some(BoardRecoveryState::Quarantined { fault_count: 4, .. })
    ));
    assert!(!coord.ready_for_recovery(1, 99999));
    assert_eq!(coord.healthy_chains(), vec![0, 2]);

    // Operator reset restores chain 1 to healthy.
    coord.operator_reset(1).unwrap();
    assert_eq!(coord.healthy_chains(), vec![0, 1, 2]);
}

#[test]
fn axg_irq_tach_parser_enforces_four_fans_plausibility_and_zero_dominance() {
    let ok = parse_axg_irq_tach_sysfs("4200 4180 4210 4195\n").unwrap();
    assert_eq!(ok, vec![(0, 4200), (1, 4180), (2, 4210), (3, 4195)]);
    assert!(validate_fans(&ok, MIN_FAN_RPM).is_ok());

    // Zero RPM is parsed honestly and caught by validate_fans (zero-tach dominance).
    let zero_fan = parse_axg_irq_tach_sysfs("4200,0,4210,4195").unwrap();
    assert_eq!(zero_fan[1], (1, 0));
    assert!(validate_fans(&zero_fan, MIN_FAN_RPM).is_err());

    // Reject wrong count, non-numeric, or implausible RPM.
    assert!(parse_axg_irq_tach_sysfs("4200 4180 4210").is_err());
    assert!(parse_axg_irq_tach_sysfs("4200 bad 4210 4195").is_err());
    assert!(parse_axg_irq_tach_sysfs("4200 20000 4210 4195").is_err());

    // Missing optional sysfs file returns Ok(None) cleanly.
    let missing = PathBuf::from("/nonexistent/dcent_axg_tach/rpm");
    assert_eq!(try_read_axg_irq_tach_at(&missing).unwrap(), None);
}
