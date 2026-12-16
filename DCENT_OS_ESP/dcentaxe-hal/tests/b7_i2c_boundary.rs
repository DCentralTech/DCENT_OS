//! Run the firmware's actual I2cBus implementation on a recording transport.
#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
extern crate self as esp_idf_hal;
extern crate self as esp_idf_svc;
#[cfg(feature = "power-tps5364x")]
pub use dcentaxe_hal::tps5364x_convert;
pub use dcentaxe_hal::{
    board, cml_escalation, ds4432u_guard, ds4432u_rail, power_convert, safety, tmp1075_convert, tps546_guard,
};
#[path = "../src/power.rs"]
mod power;
#[cfg(feature = "power-tps5364x")]
#[path = "../src/tps5364x.rs"]
mod tps5364x;
use std::cell::Cell;
#[path = "support/recording_i2c.rs"]
mod recording_i2c;
pub use recording_i2c::{i2c, sys, units};
use recording_i2c::{ABSENT, FAIL, FAIL_OFF, READ_FAIL, RECOVERIES, REGS, TX};
pub mod gpio {
    pub trait InputPin {}
    pub trait OutputPin {}
    impl InputPin for u8 {}
    impl OutputPin for u8 {}
}
#[path = "../src/i2c.rs"]
mod production;

#[test]
fn eeprom_denied_before_transport_and_recovery() {
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    for address in 0x50..=0x57 {
        assert!(bus.write(address, &[0, 3]).is_err());
        assert!(bus.write_read(address, &[0], 4).is_err());
        assert!(bus.write_reg_u8(address, 1, 2).is_err());
        assert!(bus.write_reg_u16_le(address, 0xf8, 0x1234).is_err());
        assert!(bus.write_reg_u16_be(address, 0xf8, 0x1234).is_err());
        assert!(!bus.probe(address));
    }
    assert!(TX.with_borrow(Vec::is_empty));
    assert_eq!(RECOVERIES.with(Cell::get), 0);
    FAIL.with(|count| count.set(3));
    for _ in 0..2 {
        assert!(bus.write(0x48, &[0xf8, 0xce]).is_err());
    }
    // A protected write cannot trigger the recovery that two prior NACKs
    // have made imminent. The third permitted NACK does enter that path.
    assert!(bus.write_read(0x50, &[1], 1).is_err());
    assert_eq!(RECOVERIES.with(Cell::get), 0);
    bus.write(0x48, &[0xf8, 0xce]).unwrap();
    assert_eq!(RECOVERIES.with(Cell::get), 1);
    let rows = TX.with_borrow(Clone::clone);
    assert_eq!(rows.last(), Some(&(0x48, vec![0xf8, 0xce])));
    assert!(rows.iter().all(|(addr, _)| !(0x50..=0x57).contains(addr)));
    bus.scan();
    assert!(TX.with_borrow(|rows| rows.iter().all(|(addr, _)| !(0x50..=0x57).contains(addr))));
}

fn register(addr: u8, reg: u8, bytes: &[u8]) {
    REGS.with_borrow_mut(|mem| mem.insert((addr, reg), bytes.to_vec()));
}

#[test]
fn regulator_only_cut_requires_the_registered_identity_before_any_write() {
    use board::{BoardConfig, BoardVersionProfile};
    use power::{PowerManager, DS4432U_ADDR, TPS546_ADDR};
    let board = BoardConfig::for_profile(BoardVersionProfile::find("4100").unwrap());
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    ABSENT.set(Some(DS4432U_ADDR));
    register(TPS546_ADDR, 0x20, &[0x17]);
    register(TPS546_ADDR, 0x01, &[0]);
    for (part, expected) in [(0x6b, false), (0, false), (0x6d, true)] {
        register(TPS546_ADDR, 0xad, &[6, 0x54, 0x49, 0x54, part, 0x24, 0x41]);
        assert_eq!(PowerManager::can_arm_single_pmbus_cut(&mut bus, &board), expected);
    }
    READ_FAIL.set(Some(0x01));
    assert!(!PowerManager::can_arm_single_pmbus_cut(&mut bus, &board));
    assert!(TX.with_borrow(|rows| rows.iter().all(|(_, bytes)| bytes.len() <= 1)));
}

#[test]
fn tps546_three_domains_measurement_controls_enable_and_attempts_off_on_failure() {
    const ADDR: u8 = power::TPS546_ADDR;
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    register(ADDR, 0x20, &[0x17]); // Linear16 exponent -9
    register(ADDR, 0x88, &12_u16.to_le_bytes()); // 12 V Linear11
    let tps = power::Tps546::new_default(&mut bus, &power::Tps546Config::hex(), 3, true).unwrap();
    tps.set_voltage_mv(&mut bus, 1250).unwrap();
    assert_eq!(
        REGS.with_borrow(|mem| mem[&(ADDR, 0x21)].clone()),
        1920_u16.to_le_bytes()
    );
    register(ADDR, 0x8b, &1920_u16.to_le_bytes());
    tps.enable(&mut bus).unwrap();
    assert_eq!(tps.get_voltage_mv(&mut bus).unwrap(), 1250.0);
    for (raw, unreadable, failed_off) in
        [(640, false, false), (0, true, false), (2304, false, true)]
    {
        TX.with_borrow_mut(Vec::clear);
        register(ADDR, 0x8b, &u16::to_le_bytes(raw));
        READ_FAIL.set(unreadable.then_some(0x8b));
        FAIL_OFF.set(failed_off);
        assert!(tps.enable(&mut bus).is_err());
        let rows = TX.with_borrow(Clone::clone);
        let on = rows
            .iter()
            .position(|item| item == &(ADDR, vec![1, 0x80]))
            .unwrap();
        assert!(rows[on + 1..].contains(&(ADDR, vec![1, 0])));
        // A NACKed OFF must leave the recorded register ON.
        assert_eq!(
            REGS.with_borrow(|mem| mem[&(ADDR, 1)].clone()),
            vec![if failed_off { 0x80 } else { 0 }]
        );
    }
}

#[test]
fn tps546_refuses_unsupported_vout_mode_before_changing_registers() {
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    for mode in [0, 0x13, 0x1d, 0x20, 0x97] {
        register(power::TPS546_ADDR, 0x20, &[mode]);
        assert!(power::Tps546::new_default(
            &mut bus,
            &power::Tps546Config::single_asic(),
            1,
            false
        )
        .is_err());
        assert!(TX.with_borrow(|rows| rows.iter().all(|(_, bytes)| bytes.len() <= 1)));
    }
}

#[test]
fn ds4432u_production_out0_and_fresh_adc_trip_inhibit_later_writes() {
    use board::{BoardConfig, BoardVersionProfile};
    use power::{Ds4432u, PowerManager, TPS546_ADDR};
    let mut bus = production::I2cBus::new_default((), 8, 9).unwrap();
    let board = BoardConfig::for_profile(BoardVersionProfile::find("205").unwrap());
    ABSENT.set(Some(TPS546_ADDR));
    assert!(PowerManager::requires_ds4432u_ack(&mut bus, &board));
    let unconsented = Ds4432u::new_default(&mut bus).unwrap();
    assert!(unconsented.set_voltage_mv(&mut bus, 1200).is_err());
    let adc = std::rc::Rc::new(Cell::new(Some(1_200_000)));
    let sampler = adc.clone();
    let rail = Box::leak(Box::new(ds4432u_guard::RailGuard::new()));
    assert!(PowerManager::acknowledged_ds4432u(
        &mut bus, &board, ds4432u_rail::Network::Ultra205, Box::new(|| Some(1_200_000)), rail
    ).is_err(), "unknown INA260 identity cannot be acknowledged");
    recording_i2c::seed_ina260_identity();
    let mut manager = PowerManager::acknowledged_ds4432u(
        &mut bus,
        &board,
        ds4432u_rail::Network::Ultra205,
        Box::new(move || sampler.get()),
        rail,
    )
    .unwrap();
    rail.admit_at_boot();
    manager.preload_ds4432u(&mut bus, 1200).unwrap();
    manager.set_voltage(&mut bus, 1200).unwrap();
    assert_eq!(manager.get_voltage_mv(&mut bus).unwrap(), 1200.0);
    assert!(TX.with_borrow(|rows| rows
        .iter()
        .filter(|(addr, bytes)| *addr == 0x48 && bytes.len() == 2)
        .all(|(_, bytes)| bytes == &[0xf8, 0xce])));
    assert!(TX.with_borrow(|rows| rows.contains(&(0x48, vec![0xf8, 0xce]))));
    adc.set(Some(1_250_000));
    assert!(manager.check_fault(&mut bus).is_ok());
    adc.set(Some(1_250_001));
    assert!(manager.check_fault(&mut bus).is_err());
    adc.set(Some(1_200_000));
    TX.with_borrow_mut(Vec::clear);
    assert!(manager.set_voltage(&mut bus, 1200).is_err());
    assert!(manager.get_voltage_mv(&mut bus).is_err());
    assert!(TX.with_borrow(Vec::is_empty));
    assert!(matches!(
        manager.disable(&mut bus),
        Err(power::PowerError::RequiresBuckCut(_))
    ));
}
