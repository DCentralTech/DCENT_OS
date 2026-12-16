//! Exercise the shipped GPIO constructor and SafeOff with recorded pin operations.
extern crate self as esp_idf_hal;
pub use dcentaxe_hal::safety;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op { Bind(i32), Write(i32, bool) }
static TRACE: Mutex<Vec<Op>> = Mutex::new(Vec::new());

pub mod gpio {
    use super::{Op, TRACE};
    use std::marker::PhantomData;
    pub struct Output;
    pub trait OutputPin { fn pin(&self) -> i32; }
    #[derive(Clone, Copy)]
    pub struct Pin(pub i32);
    impl OutputPin for Pin { fn pin(&self) -> i32 { self.0 } }
    pub struct PinDriver<'a, Mode> { pin: i32, high: bool, marker: PhantomData<&'a Mode> }
    impl<'a> PinDriver<'a, Output> {
        pub fn output(pin: impl OutputPin + 'a) -> Result<Self, &'static str> {
            TRACE.lock().unwrap().push(Op::Bind(pin.pin()));
            Ok(Self { pin: pin.pin(), high: false, marker: PhantomData })
        }
        fn set(&mut self, high: bool) -> Result<(), &'static str> {
            TRACE.lock().unwrap().push(Op::Write(self.pin, high));
            self.high = high;
            Ok(())
        }
        pub fn set_high(&mut self) -> Result<(), &'static str> { self.set(true) }
        pub fn set_low(&mut self) -> Result<(), &'static str> { self.set(false) }
        pub fn toggle(&mut self) -> Result<(), &'static str> { self.set(!self.high) }
        pub fn is_set_high(&self) -> bool { self.high }
    }
}

pub mod sys {
    pub unsafe fn gpio_set_level(pin: i32, level: u32) -> i32 {
        super::TRACE.lock().unwrap().push(super::Op::Write(pin, level != 0));
        0
    }
}

#[path = "../src/gpio.rs"]
mod shipped;
use gpio::Pin;
use shipped::{GpioController, GpioError};

// The old and new constructors differ by the electrical-inhibit argument.
// Both adapters invoke the real constructor so the campaign base can exhibit
// its unconditional reset release at the same assertion.
trait Boot<Args> { fn boot(self) -> Result<GpioController<'static>, GpioError>; }
impl<F> Boot<(bool,)> for F where F: FnOnce(Pin, Pin, Pin, bool) -> Result<GpioController<'static>, GpioError> {
    fn boot(self) -> Result<GpioController<'static>, GpioError> { self(Pin(1), Pin(10), Pin(9), true) }
}
impl<F> Boot<(bool, bool)> for F where F: FnOnce(Pin, Pin, Pin, bool, bool) -> Result<GpioController<'static>, GpioError> {
    fn boot(self) -> Result<GpioController<'static>, GpioError> { self(Pin(1), Pin(10), Pin(9), true, true) }
}

trait BootWithoutBuck<Args> { fn no_buck(self) -> Result<GpioController<'static>, GpioError>; }
impl<F> BootWithoutBuck<()> for F where F: FnOnce(Pin, Pin) -> Result<GpioController<'static>, GpioError> {
    fn no_buck(self) -> Result<GpioController<'static>, GpioError> { self(Pin(1), Pin(9)) }
}
impl<F> BootWithoutBuck<(bool,)> for F where F: FnOnce(Pin, Pin, bool) -> Result<GpioController<'static>, GpioError> {
    fn no_buck(self) -> Result<GpioController<'static>, GpioError> { self(Pin(1), Pin(9), true) }
}

#[test]
fn ultra_204_starts_with_reset_held_and_gpio10_off_before_output_direction() {
    let mut ctrl = GpioController::new.boot().unwrap();
    let trace = TRACE.lock().unwrap().clone();
    assert!(!trace.contains(&Op::Write(1, true)), "reset released before admission: {trace:?}");
    assert!(!trace.contains(&Op::Write(10, false)), "active-low GPIO10 energized: {trace:?}");
    for (pin, high) in [(1, false), (10, true)] {
        let index = |op| trace.iter().position(|actual| *actual == op).unwrap();
        assert!(index(Op::Write(pin, high)) < index(Op::Bind(pin)));
    }
    assert!(ctrl.enable_buck(true).is_err());
    ctrl.enable_buck(false).unwrap();
    assert_eq!(TRACE.lock().unwrap().last(), Some(&Op::Write(10, true)));
    assert_eq!(safety::buck_off_level(true), 1);
    let main = include_str!("../../dcentaxe/src/main.rs");
    assert!(main.contains("gpio_ctrl.preserve_off_only()"));
    assert!(main.contains("PANIC_BUCK_GPIO.store(board_config.buck_enable_pin"));
    assert!(main.contains("sys::gpio_set_level(buck_gpio, off_level)"));
    let setup = &main[main.find("gpio_ctrl.preserve_off_only()").unwrap()..];
    assert!(setup.find("PANIC_BUCK_ACTIVE_LOW.store").unwrap() < setup.find("PANIC_BUCK_GPIO.store").unwrap());
    assert!(setup.find("PANIC_BUCK_GPIO.store").unwrap() < setup.find("boot_display(&mut i2c)").unwrap());
    TRACE.lock().unwrap().clear();
    let mut hammer = GpioController::new_without_buck.no_buck().unwrap();
    let trace = TRACE.lock().unwrap().clone();
    assert!(!trace.contains(&Op::Write(1, true)));
    assert!(!trace.iter().any(|op| matches!(op, Op::Bind(10) | Op::Write(10, _))));
    assert!(hammer.enable_buck(false).is_err());
    assert_eq!(*TRACE.lock().unwrap(), trace);
}
