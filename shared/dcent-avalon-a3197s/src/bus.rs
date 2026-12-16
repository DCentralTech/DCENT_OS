// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S physical bus (PLAN-B §4 "Physical bus" + "Baud plan").
//
// Half-duplex UART, 3.3 V: one TX (host->chain), one RX (chain->host), 24 MHz
// reference. Init at 115.2 kbaud, then a broadcast baud-change to ~4.8 Mbaud
// (host) / ~5.0 Mbaud (chip) — a deliberate ~4 % drift kept inside UART
// tolerance. The exact divisors + the baud-change command bytes are single-
// source [R] (B10); the K230 UART instance + pinmux come from the live dtb; the
// half-duplex turnaround timing is uncaptured. So `BAUD_PLAN` is gated; only the
// disclosed 115.2 kbaud init speed is a plain documented constant.

use crate::bench_confirm::{BenchConfirm, BenchPending, B10};

/// Disclosed initial bus speed (standard UART init). Low-risk and documented —
/// NOT a guessed value. The fast mining speed + divisors are gated by `BAUD_PLAN`.
pub const INIT_BAUD: u32 = 115_200;

/// The (single-source, unverified) baud plan: divisors + the baud-change command
/// + turnaround timing. Gated by B10 — wrong values desync the bus at the speed
/// change, so nothing here is baked in on trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaudPlan {
    pub init_baud: u32,
    pub mining_baud_host: u32,
    pub mining_baud_chip: u32,
    pub ref_clock_hz: u32,
    pub host_divisor: u32,
    /// Register / opcode that triggers the broadcast baud change.
    pub baud_change_reg: u16,
    /// Half-duplex line turnaround before the host may read a reply, in micros.
    pub turnaround_us: u32,
}

/// Baud divisors + baud-change command + turnaround — WITHHELD/unverified (B10).
pub const BAUD_PLAN: BenchConfirm<BaudPlan> = BenchConfirm::unset(B10);

/// Errors from the half-duplex bus.
#[derive(Debug, thiserror::Error)]
pub enum BusError {
    #[error("bus i/o: {0}")]
    Io(String),
    #[error("read timed out after {0} us")]
    Timeout(u64),
    #[error("{0}")]
    BenchPending(#[from] BenchPending),
}

/// The half-duplex UART transceiver the driver talks to. The real implementation
/// is an RT-core peripheral driver (K230 UART + pinmux from the live dtb); a
/// `MockBus` implements it for host tests / capture replay.
pub trait HalfDuplexBus: Send {
    /// Reconfigure the line speed (init -> mining after `negotiate_speed`).
    fn set_baud(&mut self, baud: u32) -> Result<(), BusError>;
    /// Drive a fully-framed byte sequence out on TX (host -> chain).
    fn write_frame(&mut self, bytes: &[u8]) -> Result<(), BusError>;
    /// Read up to `buf.len()` bytes from RX, waiting at most `timeout_us`.
    fn read(&mut self, buf: &mut [u8], timeout_us: u64) -> Result<usize, BusError>;
}

/// The Linux-native uart3 transport (`serial_linux::TermiosBus`), re-exported
/// behind the cfg gate so `bus` stays the one import surface for transports.
/// Opening it requires the sealed `engine::admission::BenchChainAuthority`.
#[cfg(target_os = "linux")]
pub use crate::serial_linux::TermiosBus;

/// A loopback / capture-replay bus for host tests. Records every written frame
/// and serves queued RX bytes (e.g. a captured or synthetic nonce batch).
#[derive(Debug, Default)]
pub struct MockBus {
    pub written: Vec<Vec<u8>>,
    pub rx: std::collections::VecDeque<u8>,
    pub last_baud: Option<u32>,
}

impl MockBus {
    pub fn new() -> Self {
        Self::default()
    }
    /// Queue bytes for the driver to read (a captured/synthetic reply).
    pub fn push_rx(&mut self, bytes: &[u8]) {
        self.rx.extend(bytes.iter().copied());
    }
    /// The most recently written frame, if any.
    pub fn last_written(&self) -> Option<&[u8]> {
        self.written.last().map(|v| v.as_slice())
    }
}

impl HalfDuplexBus for MockBus {
    fn set_baud(&mut self, baud: u32) -> Result<(), BusError> {
        self.last_baud = Some(baud);
        Ok(())
    }
    fn write_frame(&mut self, bytes: &[u8]) -> Result<(), BusError> {
        self.written.push(bytes.to_vec());
        Ok(())
    }
    fn read(&mut self, buf: &mut [u8], _timeout_us: u64) -> Result<usize, BusError> {
        let n = buf.len().min(self.rx.len());
        for b in buf.iter_mut().take(n) {
            *b = self.rx.pop_front().unwrap();
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baud_plan_is_gated_but_init_speed_is_disclosed() {
        assert_eq!(INIT_BAUD, 115_200);
        assert_eq!(BAUD_PLAN.get().expect_err("withheld").id(), "B10");
    }

    #[test]
    fn mock_bus_records_writes_and_serves_rx() {
        let mut bus = MockBus::new();
        bus.write_frame(&[1, 2, 3]).unwrap();
        assert_eq!(bus.last_written(), Some(&[1u8, 2, 3][..]));
        bus.push_rx(&[0xAA, 0xBB]);
        let mut buf = [0u8; 4];
        assert_eq!(bus.read(&mut buf, 100).unwrap(), 2);
        assert_eq!(&buf[..2], &[0xAA, 0xBB]);
        bus.set_baud(4_800_000).unwrap();
        assert_eq!(bus.last_baud, Some(4_800_000));
    }
}
