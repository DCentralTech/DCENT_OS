#[path = "../src/ds4432u_rail.rs"]
mod rail;
use rail::{measured_uv, Network};

#[test]
fn dac_writes_match_revision_vectors() {
    for line in include_str!("data/ds4432u_vectors.tsv").lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let board = match fields[0] {
            "max" => Network::MaxDrawing2,
            "ultra" => Network::Ultra205,
            other => panic!("{other}"),
        };
        let requested = fields[1].parse().unwrap();
        let expected = u8::from_str_radix(fields[2], 16).ok();
        assert_eq!(board.out0(requested, 1600), expected, "{line}");
    }
}

#[test]
fn legacy_1200mv_misses_physical_network() {
    let code = dcentaxe_hal::power_convert::ds4432u_dac_code(1200, 1600);
    assert_eq!(code, Some(0x80));
    let vnom_mv: f64 = 600.0 * (1.0 + 4990.0 / 3320.0);
    assert!((vnom_mv - 1200.0).abs() > 20.0);
}

#[test]
fn mismatch_cuts_at_fifty_one_mv() {
    for offset in [0, 49000, 49999, 50000, 50001, 51000] {
        for sign in [-1, 1] {
            let sample = (1200000 + sign * offset) as u32;
            assert_eq!(measured_uv(1200, Some(sample)).is_ok(), offset <= 50000);
        }
    }
    assert!(measured_uv(1200, None).is_err());
}

#[test]
fn protected_eeprom_address_range() {
    for addr in 0..=u8::MAX {
        assert_eq!(
            rail::write_address_allowed(addr),
            addr < 0x50 || (0x58..0x80).contains(&addr)
        );
    }
}

#[test]
fn normal_writer_and_trip_matrix() {
    for network in [Network::MaxDrawing2, Network::Ultra205] {
        let state = rail::RailState::default();
        let mut tx = Vec::new();
        let record = |tx: &mut Vec<(u8, Vec<u8>)>, addr, bytes: &[u8]| {
            tx.push((addr, bytes.to_vec()));
            true
        };
        for addr in 0x50..=0x57 {
            assert!(state
                .program(Some(network), true, addr, 1200, 1400, |_, _| panic!(
                    "EEPROM write"
                ))
                .is_err());
        }
        assert!(state
            .program(Some(network), false, 0x48, 1200, 1400, |_, _| panic!(
                "no consent"
            ))
            .is_err());
        assert!(state
            .program(None, true, 0x48, 1200, 1400, |_, _| panic!("unknown board"))
            .is_err());
        assert!(state
            .program(Some(network), true, 0x48, 1500, 1400, |_, _| panic!(
                "ceiling"
            ))
            .is_err());
        state
            .program(Some(network), true, 0x48, 1200, 1400, |a, b| {
                record(&mut tx, a, b)
            })
            .unwrap();
        assert_eq!(tx, vec![(0x48, vec![0xf8, 0xce])]);
        assert_eq!(state.sample(|| Some(1_150_000)).unwrap(), 1_150_000);
        assert_eq!(state.sample(|| Some(1_250_000)).unwrap(), 1_250_000);
        assert!(state.sample(|| Some(1_250_001)).is_err());
        assert!(state
            .program(Some(network), true, 0x48, 1200, 1400, |_, _| panic!(
                "latched"
            ))
            .is_err());
        let nack = rail::RailState::default();
        assert!(nack
            .program(Some(network), true, 0x48, 1200, 1400, |_, _| false)
            .is_err());
        assert!(nack.sample(|| panic!("no command")).is_err());
    }
}

#[cfg(feature = "ds4432u-upstream-math")]
#[test]
fn experimental_revision_vectors() {
    dac_writes_match_revision_vectors();
    normal_writer_and_trip_matrix();
}

#[test]
fn panic_writes_never_target_an_eeprom() {
    let mut sent = Vec::new();
    for a in 0..=u8::MAX {
        let addr = rail::panic_destination(a);
        if addr != 0 {
            sent.push(addr);
        }
    }
    assert!(sent.contains(&0x24));
    assert!(sent.contains(&0x48));
    assert!(sent.iter().all(|a| *a < 0x80 && !(0x50..=0x57).contains(a)));
}

#[test]
fn actual_vcore_follows_adc() {
    use dcentaxe_hal::vcore_adc::{VcoreAdcError, VcoreAdcReading, VcoreReadbackMonitor};

    let mut mon = VcoreReadbackMonitor::new();
    // Uninitialized / no command -> unavailable (never echoes requested voltage).
    assert_eq!(mon.fresh_voltage_mv(1_000), None);

    // Command 1200 mV, fresh ADC reads 1212 mV (distinct from INA260 5050 mV VIN).
    let gen = mon.begin_command(1200).unwrap();
    let reading = VcoreAdcReading::from_calibrated_pin_mv(1600, 1212, 1, 1, 1_100, gen).unwrap();
    assert_eq!(mon.ingest(Ok(reading), 1_100), Ok(reading));
    assert_eq!(mon.fresh_voltage_mv(1_500), Some(1212.0));
    assert_ne!(mon.fresh_voltage_mv(1_500), Some(1200.0));
    assert_ne!(mon.fresh_voltage_mv(1_500), Some(5050.0));

    // Stale sample (>= 10 s old) becomes unavailable rather than holding last value.
    assert_eq!(mon.fresh_voltage_mv(11_100), None);
    assert_eq!(mon.fresh_voltage_mv(12_000), None);

    // Sample from an older command generation is rejected as stale.
    let gen2 = mon.begin_command(1225).unwrap();
    assert_ne!(gen2, gen);
    let stale_gen = VcoreAdcReading::from_calibrated_pin_mv(1600, 1212, 1, 1, 12_050, gen).unwrap();
    assert!(mon.ingest(Ok(stale_gen), 12_050).is_err());
    assert!(mon.is_latched());
    assert_eq!(mon.fresh_voltage_mv(12_050), None);

    // Clipping, calibration failure, and read failure all fail closed and latch.
    for err in [
        VcoreAdcError::CalibrationFailed,
        VcoreAdcError::Clipped { raw: 4095 },
        VcoreAdcError::AcquisitionFailed,
        VcoreAdcError::InvalidScale,
    ] {
        let mut m = VcoreReadbackMonitor::new();
        let _ = m.begin_command(1200).unwrap();
        assert!(m.ingest(Err(err), 150).is_err());
        assert!(m.is_latched());
        assert_eq!(m.fresh_voltage_mv(150), None);
    }

    // Ultra 204 cut capability honestly reports held-reset-only / VNOM may remain.
    use dcentaxe_hal::board::{BoardConfig, BoardVersionProfile, Ds4432uCutCapability};
    let u204 = BoardConfig::for_profile(BoardVersionProfile::find("204").unwrap());
    assert_eq!(
        u204.ds4432u_cut_capability(Some("204")),
        Ds4432uCutCapability::ResetHoldOnlyVnomMayRemain
    );
    let u205 = BoardConfig::for_profile(BoardVersionProfile::find("205").unwrap());
    assert_eq!(
        u205.ds4432u_cut_capability(Some("205")),
        Ds4432uCutCapability::VerifiedEnableGpio {
            pin: 10,
            active_low: true,
        }
    );
    let max22 = BoardConfig::for_profile(BoardVersionProfile::find("2.2").unwrap());
    assert_eq!(
        max22.ds4432u_cut_capability(Some("2.2")),
        Ds4432uCutCapability::VerifiedEnableGpio {
            pin: 10,
            active_low: true,
        }
    );
}
