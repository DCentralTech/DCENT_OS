use std::cell::{Cell, RefCell};

thread_local! {
    pub(crate) static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
    pub(crate) static FAIL_WRITE: Cell<Option<(i32, bool)>> = const { Cell::new(None) };
}
#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum Event {
    Preload(i32, bool),
    Output(i32),
    Write(i32, bool),
}

pub mod sys {
    pub unsafe fn gpio_set_level(pin: i32, value: u32) -> i32 {
        super::EVENTS.with_borrow_mut(|events| events.push(super::Event::Preload(pin, value != 0)));
        0
    }
}

pub mod gpio {
    use super::{Event, EVENTS};
    use std::marker::PhantomData;
    pub struct Output;
    pub trait OutputPin {
        fn pin(&self) -> i32;
    }
    impl OutputPin for i32 {
        fn pin(&self) -> i32 {
            *self
        }
    }
    pub struct PinDriver<'a, T> {
        pin: i32,
        high: bool,
        marker: PhantomData<&'a T>,
    }
    impl<'a> PinDriver<'a, Output> {
        pub fn output(pin: impl OutputPin + 'a) -> Result<Self, &'static str> {
            let pin = pin.pin();
            let high = EVENTS.with_borrow_mut(|events| {
                let last = events
                    .iter()
                    .rev()
                    .find_map(|e| match e {
                        Event::Preload(p, high) if *p == pin => Some(*high),
                        _ => None,
                    })
                    .unwrap_or(false);
                events.push(Event::Output(pin));
                last
            });
            Ok(Self {
                pin,
                high,
                marker: PhantomData,
            })
        }
        fn write(&mut self, high: bool) -> Result<(), &'static str> {
            EVENTS.with_borrow_mut(|events| events.push(Event::Write(self.pin, high)));
            if super::FAIL_WRITE.get() == Some((self.pin, high)) {
                return Err("recorded GPIO write failure");
            }
            self.high = high;
            Ok(())
        }
        pub fn set_low(&mut self) -> Result<(), &'static str> {
            self.write(false)
        }
        pub fn set_high(&mut self) -> Result<(), &'static str> {
            self.write(true)
        }
        pub fn toggle(&mut self) -> Result<(), &'static str> {
            self.write(!self.high)
        }
        pub fn is_set_high(&self) -> bool {
            self.high
        }
    }
}
#[path = "../../../dcentaxe-hal/src/gpio.rs"]
mod actual;
pub(crate) use actual::GpioController;
