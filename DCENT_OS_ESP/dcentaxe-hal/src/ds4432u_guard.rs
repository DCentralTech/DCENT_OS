//! A revoke closes the same mutex held for the last UART or DAC operation.
//! Only the supervisor can acknowledge the subsequent physical OFF attempts.
use std::sync::{Condvar, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Closed,
    Active,
    CutRequested,
    CutAttempted,
}

pub struct RailGuard {
    state: Mutex<State>,
    changed: Condvar,
}

pub static DS_RAIL: RailGuard = RailGuard::new();

impl RailGuard {
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(State::Closed),
            changed: Condvar::new(),
        }
    }

    pub fn admit_at_boot(&self) {
        let mut state = self.state.lock().unwrap();
        if *state == State::Closed {
            *state = State::Active;
        }
    }

    pub fn while_permitted<T>(&self, write: impl FnOnce() -> T) -> Option<T> {
        let state = self.state.lock().unwrap();
        (*state == State::Active).then(write)
    }

    /// Called by the hardware owner for any fatal fault, including thermal and OC.
    pub fn start_fault_cut(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if matches!(*state, State::Active | State::CutRequested) {
            *state = State::CutRequested;
            self.changed.notify_all();
            true
        } else {
            false
        }
    }

    pub fn request_cut(&self) {
        let mut state = self.state.lock().unwrap();
        if *state != State::CutAttempted {
            *state = State::CutRequested;
        }
        self.changed.notify_all();
    }

    pub fn wait_for_request(&self, interval: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.state.lock().unwrap(), interval, |s| {
                *s != State::CutRequested
            })
            .unwrap();
        *state == State::CutRequested
    }

    pub fn finish_cut(&self, reset_held: bool) {
        let mut state = self.state.lock().unwrap();
        if reset_held && *state == State::CutRequested {
            *state = State::CutAttempted;
            self.changed.notify_all();
        }
    }

    pub fn wait_while_cut_pending(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.state.lock().unwrap(), timeout, |s| {
                *s == State::CutRequested
            })
            .unwrap();
        *state != State::CutRequested
    }

    pub fn wait_for_cut(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.state.lock().unwrap(), timeout, |s| {
                *s != State::CutAttempted
            })
            .unwrap();
        *state == State::CutAttempted
    }
}

/// INA260 admission after its address ACK. Do not issue the configuration write
/// unless both ID reads identify this part. Propagate every bus error.
pub fn initialize_ina260<E>(
    mut transfer: impl FnMut(u8, Option<u16>) -> Result<u16, E>,
    wrong_id: impl Fn(u16) -> E,
) -> Result<(), E> {
    let manufacturer = transfer(0xfe, None)?;
    if manufacturer != 0x5449 {
        return Err(wrong_id(manufacturer));
    }
    let die = transfer(0xff, None)?;
    if die >> 4 != 0x227 {
        return Err(wrong_id(die));
    }
    transfer(0x00, Some(0x6227))?;
    Ok(())
}
