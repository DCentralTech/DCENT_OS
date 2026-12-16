//! Compile the production HAL constructors against an in-memory ESP pin driver.
//! Events report commanded output levels. They carry no electrical readback.
#![cfg(all(feature = "host-recording", not(target_os = "espidf")))]
extern crate self as esp_idf_hal;
pub use dcentaxe_hal::safety;
#[path = "support/recording_gpio.rs"]
mod recording_gpio;
pub use recording_gpio::{gpio, sys};
use recording_gpio::{Event, GpioController, EVENTS};
#[test]
fn first_command_keeps_reset_and_all_enables_off() {
    for low in [false, true] {
        EVENTS.with_borrow_mut(Vec::clear);
        let mut pins = GpioController::new_with_ldo(1, 10, 4, 7, low, true).unwrap();
        let initial = EVENTS.with_borrow(Clone::clone);
        assert_eq!(
            initial[0..4],
            [
                Event::Preload(1, false),
                Event::Output(1),
                Event::Preload(10, low),
                Event::Output(10)
            ]
        );
        assert!(initial
            .windows(2)
            .any(|pair| pair == [Event::Preload(7, false), Event::Output(7)]));
        assert!(pins.commanded_inhibited());
        assert!(pins.enable_buck(true).is_err());
        assert!(pins.enable_ldo(true).is_err());
        assert!(pins.reset_asic().is_err());
        assert_eq!(EVENTS.with_borrow(Clone::clone), initial);
        pins.permit_acknowledged_rail();
        pins.enable_ldo(true).unwrap();
        pins.enable_buck(true).unwrap();
        pins.reset_asic().unwrap();
        pins.inhibit_rail().unwrap();
        pins.enable_buck(false).unwrap();
        pins.enable_ldo(false).unwrap();
        assert!(pins.commanded_inhibited());
        assert!(pins.power_on_sequence(0).is_err());
    }
}

#[test]
fn unknown_enable_and_off_only_204_do_not_claim_a_physical_cut() {
    EVENTS.with_borrow_mut(Vec::clear);
    let mut unknown = GpioController::new_without_buck(1, 4, true).unwrap();
    assert!(unknown.enable_buck(true).is_err());
    assert!(unknown.enable_buck(false).is_err());
    assert!(unknown.commanded_inhibited());
    assert!(EVENTS.with_borrow(|events| events.iter().all(|e| !matches!(e, Event::Output(10)))));
    let mut off_only = GpioController::new(1, 10, 4, true, true).unwrap();
    off_only.preserve_off_only();
    off_only.permit_acknowledged_rail();
    assert!(off_only.enable_buck(true).is_err());
    off_only.enable_buck(false).unwrap();
    off_only.inhibit_rail().unwrap();
    assert!(off_only.commanded_inhibited());
}

#[test]
fn failed_actuator_does_not_report_success_or_reopen_the_interlock() {
    for fail in [(1, false), (10, true), (13, false)] {
        EVENTS.with_borrow_mut(Vec::clear);
        let mut pins = GpioController::new_with_ldo(1, 10, 4, 13, true, true).unwrap();
        pins.permit_acknowledged_rail();
        pins.enable_buck(true).unwrap();
        pins.enable_ldo(true).unwrap();
        pins.reset_asic().unwrap();
        recording_gpio::FAIL_WRITE.set(Some(fail));
        let results = [
            pins.inhibit_rail(),
            pins.enable_buck(false),
            pins.enable_ldo(false),
        ];
        assert_eq!(
            results.map(|r| r.is_err()),
            [fail.0 == 1, fail.0 == 10, fail.0 == 13]
        );
        assert!(!pins.commanded_inhibited());
        assert!(pins.reset_asic().is_err());
        assert!(pins.enable_buck(true).is_err());
        recording_gpio::FAIL_WRITE.set(None);
        pins.inhibit_rail().unwrap();
        pins.enable_buck(false).unwrap();
        pins.enable_ldo(false).unwrap();
        assert!(pins.commanded_inhibited());
    }
}
