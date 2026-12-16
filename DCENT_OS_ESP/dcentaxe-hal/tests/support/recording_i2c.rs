//! In-memory ESP register map. Values used as feedback come from the test fixture.
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
thread_local! {
    pub(crate) static REGS: RefCell<BTreeMap<(u8,u8),Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
    pub(crate) static ABSENT: Cell<Option<u8>> = const { Cell::new(None) };
    pub(crate) static READ_FAIL: Cell<Option<u8>> = const { Cell::new(None) };
    pub(crate) static FAIL_OFF: Cell<bool> = const { Cell::new(false) };
    pub(crate) static TX: RefCell<Vec<(u8, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    pub(crate) static FAIL: Cell<usize> = const { Cell::new(0) };
    pub(crate) static RECOVERIES: Cell<usize> = const { Cell::new(0) };
}

/// Synthetic TI manufacturer and INA260 die ID registers (big endian).
pub(crate) fn seed_ina260_identity() {
    REGS.with_borrow_mut(|regs| {
        regs.insert((0x40, 0xfe), 0x5449u16.to_be_bytes().to_vec());
        regs.insert((0x40, 0xff), 0x2270u16.to_be_bytes().to_vec());
    });
}

pub mod units {
    pub struct Hertz(pub u32);
}
pub mod sys {
    pub unsafe fn esp_timer_get_time() -> i64 {
        1_000_000
    }
    pub unsafe fn i2c_reset_tx_fifo(_: i32) {
        super::RECOVERIES.with(|count| count.set(count.get() + 1));
    }
    pub unsafe fn i2c_reset_rx_fifo(_: i32) {}
}
pub mod i2c {
    use super::{units::Hertz, FAIL, TX};
    use super::{ABSENT, FAIL_OFF, READ_FAIL, REGS};
    use crate::gpio::{InputPin, OutputPin};
    pub use crate::production::{I2cBus, I2cError};
    use std::marker::PhantomData;
    pub trait I2c {}
    impl I2c for () {}
    pub struct I2cConfig;
    impl I2cConfig {
        pub fn new() -> Self {
            Self
        }
        pub fn baudrate(self, _: Hertz) -> Self {
            self
        }
    }
    pub struct I2cDriver<'d>(PhantomData<&'d ()>);
    impl<'d> I2cDriver<'d> {
        pub fn new(
            _: impl I2c,
            _: impl InputPin + OutputPin,
            _: impl InputPin + OutputPin,
            _: &I2cConfig,
        ) -> Result<Self, &'static str> {
            Ok(Self(PhantomData))
        }
        pub fn port(&self) -> i32 {
            0
        }
        pub fn write(&mut self, addr: u8, payload: &[u8], _: u32) -> Result<(), &'static str> {
            TX.with_borrow_mut(|rows| rows.push((addr, payload.to_vec())));
            if ABSENT.get() == Some(addr) || (payload == [1, 0] && FAIL_OFF.get()) {
                return Err("recorded failure");
            }
            FAIL.with(|left| {
                if left.get() == 0 {
                    if let [reg, data @ ..] = payload {
                        if !data.is_empty() {
                            REGS.with_borrow_mut(|mem| mem.insert((addr, *reg), data.to_vec()));
                        }
                    }
                    return Ok(());
                }
                left.set(left.get() - 1);
                Err("recorded NACK")
            })
        }
        pub fn write_read(
            &mut self,
            addr: u8,
            payload: &[u8],
            read: &mut [u8],
            timeout: u32,
        ) -> Result<(), &'static str> {
            self.write(addr, payload, timeout)?;
            if payload.first().copied() == READ_FAIL.get() {
                return Err("recorded unreadable register");
            }
            read.fill(0);
            REGS.with_borrow(|mem| {
                if let Some(data) = mem.get(&(addr, payload[0])) {
                    if data.len() == read.len() {
                        read.copy_from_slice(data);
                    }
                }
            });
            Ok(())
        }
        pub fn read(&mut self, _: u8, read: &mut [u8], _: u32) -> Result<(), &'static str> {
            read.fill(0);
            Ok(())
        }
    }
}
