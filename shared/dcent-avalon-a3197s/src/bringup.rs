// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S chain bring-up (PLAN-B §4 "Enumeration", "PLL bring-up", "Efuse cal",
// "Baud plan"). This is the sequenced cold-boot the driver runs in `init`:
//
//   1. enumerate()        — self-describing status word -> chain positions + last
//                           chip + current bus-speed divisor (layout WITHHELD).
//   2. negotiate_speed()  — broadcast baud change slow->fast (B10 WITHHELD).
//   3. apply_efuse_cal()  — factory per-chip cal handshake (B9 WITHHELD).
//   4. pll_lock()         — stage/commit 4 clock domains, poll lock (B-PLL, B8).
//
// Every step depends on a withheld value and therefore fails closed. The typed
// results (`Chain`, `FreqEnvelope`, etc.) are the shape a capture fills in.

use crate::bench_confirm::{BenchConfirm, BenchPending, B8, B9, ENUMERATION, PLL_ENCODING};
use crate::bus::{BaudPlan, HalfDuplexBus, BAUD_PLAN};
use crate::regs::Registers;

/// The (conflicting-source) safe frequency envelope — B8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreqEnvelope {
    pub min_mhz: u16,
    pub max_mhz: u16,
    pub default_mhz: u16,
}

/// Frequency envelope — CONFLICTING sources (B8). Gated: no over-clock envelope
/// is trusted until a wattmeter-gated sweep proves it.
pub const FREQ_ENVELOPE: BenchConfirm<FreqEnvelope> = BenchConfirm::unset(B8);

/// The (withheld) PLL encoding: how a target MHz maps to divider/multiplier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PllEncoding {
    pub ref_mhz: u16,
    pub domains: u8,
    /// Lock-status poll interval (micros) — timing is uncaptured.
    pub lock_poll_us: u32,
}

/// PLL MHz->divider encoding + lock-poll timing — WITHHELD (B-PLL).
pub const PLL_ENCODING_PARAMS: BenchConfirm<PllEncoding> = BenchConfirm::unset(PLL_ENCODING);

/// The (withheld) factory efuse-calibration handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EfuseHandshake {
    /// Number of control/data exchanges in the cal read.
    pub steps: u8,
    /// Whether cal must be applied to the clock block before PLL commit.
    pub before_pll: bool,
}

/// Efuse-cal handshake — WITHHELD (B9).
pub const EFUSE_HANDSHAKE: BenchConfirm<EfuseHandshake> = BenchConfirm::unset(B9);

/// The (withheld) enumeration procedure values: settle delay, the count-reply
/// register, and the per-chip identity verify scratch register. The procedure
/// SHAPE (broadcast reset-class write -> settle -> one-word count read ->
/// per-chip verify) is structural; every number is capture-gated (B-ENUM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumerationPlan {
    /// Settle delay between the broadcast reset-class write and the count read
    /// (milliseconds).
    pub settle_ms: u16,
    /// Register whose single-word read returns the self-incrementing chip count.
    pub count_register: u16,
    /// Optional scratch register used for per-chip identity write/read-back.
    pub verify_scratch_register: Option<u16>,
}

/// Enumeration procedure + reply layout — WITHHELD (B-ENUM).
pub const ENUMERATION_PROCEDURE: BenchConfirm<EnumerationPlan> = BenchConfirm::unset(ENUMERATION);

/// A discovered chain: which chip positions are present, the last-chip index,
/// and the current bus-speed divisor — all read from each chip's self-describing
/// status word (bit layout WITHHELD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub present: Vec<u8>,
    pub last: u8,
    pub divisor: u8,
}

/// Errors from bring-up (a BENCH_CONFIRM gate, or a real bus error).
#[derive(Debug, thiserror::Error)]
pub enum BringupError {
    #[error("{0}")]
    BenchPending(#[from] BenchPending),
    #[error("bus: {0}")]
    Bus(#[from] crate::bus::BusError),
    #[error("no chips enumerated")]
    NoChips,
}

/// Enumerate the chain. The procedure SHAPE is structural (2026-08-29
/// adjudication §A15): a broadcast reset-class write, a settle delay, a
/// one-word chip-count read, then per-chip identity verify. Executing it needs
/// the register map (B4, via `Registers`) AND the procedure values + reply
/// layout (B-ENUM) — fails closed today on B-ENUM. `_regs` is threaded now so
/// the signature is stable for capture.
pub fn enumerate<B: HalfDuplexBus>(_bus: &mut B, regs: &Registers) -> Result<Chain, BringupError> {
    // Reading the enumeration count/identity replies needs a resolved map; even
    // with it, the settle timing and reply word layout are withheld, so decode
    // cannot proceed. Surface the dedicated enumeration gate loudly (previously
    // mis-gated as B10).
    let _map = regs.map();
    Err(BringupError::BenchPending(
        ENUMERATION_PROCEDURE
            .get()
            .expect_err("procedure+reply layout withheld until capture"),
    ))
}

/// Broadcast the slow->fast baud change, then reconfigure the host UART. Needs
/// the baud plan (B10) — fails closed.
pub fn negotiate_speed<B: HalfDuplexBus>(bus: &mut B) -> Result<BaudPlan, BringupError> {
    // B10 — fails closed until the baud plan is captured.
    let plan = BAUD_PLAN.get()?;
    // (When B10 lands:) send the broadcast baud-change frame at init speed, wait
    // the turnaround, then switch the host UART to the fast mining baud.
    bus.set_baud(plan.mining_baud_host)?;
    Ok(plan)
}

/// Apply factory efuse calibration for `chip`. Needs the handshake sequence (B9).
pub fn apply_efuse_cal<B: HalfDuplexBus>(
    _bus: &mut B,
    _regs: &Registers,
    _chip: u8,
) -> Result<(), BringupError> {
    let _hs = EFUSE_HANDSHAKE.get()?; // B9 — fails closed
    Ok(())
}

/// Stage/commit the PLLs to `target_mhz` and poll for lock. Needs the envelope
/// (B8), the PLL encoding (B-PLL), and the register map (B4) — fails closed.
pub fn pll_lock<B: HalfDuplexBus>(
    _bus: &mut B,
    regs: &Registers,
    target_mhz: u16,
) -> Result<(), BringupError> {
    let envelope = FREQ_ENVELOPE.get()?; // B8
    let _enc = PLL_ENCODING_PARAMS.get()?; // B-PLL
    let _map = regs.map(); // B4 (already resolved to reach here)
    if target_mhz < envelope.min_mhz || target_mhz > envelope.max_mhz {
        return Err(BringupError::NoChips); // placeholder; real code: OutOfEnvelope
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::MockBus;
    use crate::regs::Registers;

    #[test]
    fn negotiate_speed_fails_closed_on_b10() {
        let mut bus = MockBus::new();
        match negotiate_speed(&mut bus) {
            Err(BringupError::BenchPending(p)) => assert_eq!(p.id(), "B10"),
            other => panic!("expected B10 gate, got {other:?}"),
        }
    }

    #[test]
    fn enumerate_surfaces_its_own_dedicated_gate() {
        // Was previously mis-gated as B10 (bus baud) — the enumeration
        // procedure + reply layout is a distinct capture target.
        let mut bus = MockBus::new();
        let regs = Registers::synthetic_for_tests();
        match enumerate(&mut bus, &regs) {
            Err(BringupError::BenchPending(p)) => assert_eq!(p.id(), "B-ENUM"),
            other => panic!("expected B-ENUM gate, got {other:?}"),
        }
    }

    #[test]
    fn efuse_cal_fails_closed_on_b9() {
        let mut bus = MockBus::new();
        let regs = Registers::synthetic_for_tests();
        match apply_efuse_cal(&mut bus, &regs, 0) {
            Err(BringupError::BenchPending(p)) => assert_eq!(p.id(), "B9"),
            other => panic!("expected B9 gate, got {other:?}"),
        }
    }

    #[test]
    fn pll_lock_fails_closed_on_b8() {
        let mut bus = MockBus::new();
        let regs = Registers::synthetic_for_tests();
        match pll_lock(&mut bus, &regs, 300) {
            Err(BringupError::BenchPending(p)) => assert_eq!(p.id(), "B8"),
            other => panic!("expected B8 gate, got {other:?}"),
        }
    }
}
