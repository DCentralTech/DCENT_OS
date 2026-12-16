// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197sParams — the SINGLE resolution point for every withheld chip-facing
// value. `production()` resolves all of them from their BENCH_CONFIRM constants
// and returns the FIRST unset one as a loud `BenchPending`, so the whole driver
// refuses to construct on unverified values. `synthetic()` fills clearly-
// synthetic, self-consistent values for host tests / capture replay — the exact
// seam a real capture drops into (swap `synthetic()` for `from_capture(...)` or
// flip the individual constants to `confirmed(...)`).

use crate::bench_confirm::BenchPending;
use crate::bringup::{FreqEnvelope, FREQ_ENVELOPE};
use crate::bus::{BaudPlan, BAUD_PLAN};
use crate::frame::{Crc8Params, FrameCodec};
use crate::nonce::{NonceBatchLayout, NONCE_BATCH_LAYOUT};
use crate::regs::{Registers, VoltageEncoding, CORE_VOLTAGE_ENCODING};
use crate::work::{WordByteOrder, WorkParams};

/// Everything the native driver needs to build/parse frames and bring up a chain.
#[derive(Debug, Clone, Copy)]
pub struct A3197sParams {
    pub codec: FrameCodec,
    pub work: WorkParams,
    pub regs: Registers,
    pub nonce_layout: NonceBatchLayout,
    pub freq: FreqEnvelope,
    pub voltage: VoltageEncoding,
    pub baud: BaudPlan,
}

impl A3197sParams {
    /// Resolve every withheld value. Returns the FIRST unset placeholder as a
    /// loud `BenchPending` — construction is impossible until the bench work is
    /// done. Resolution order (so the surfaced id is deterministic): B4 -> B5/B3
    /// -> B2/B1/B6 -> B-NB -> B8 -> B7 -> B10.
    pub fn production() -> Result<Self, BenchPending> {
        let regs = Registers::production()?; // B4
        let codec = FrameCodec::production()?; // B5, then B3
        let work = WorkParams::production(regs.map().job_frame)?; // B2, B1, B6
        let nonce_layout = NONCE_BATCH_LAYOUT.get()?; // B-NB
        let freq = FREQ_ENVELOPE.get()?; // B8
        let voltage = CORE_VOLTAGE_ENCODING.get()?; // B7
        let baud = BAUD_PLAN.get()?; // B10
        Ok(Self {
            codec,
            work,
            regs,
            nonce_layout,
            freq,
            voltage,
            baud,
        })
    }

    /// TEST / CAPTURE-REPLAY ONLY. Clearly-synthetic, self-consistent values that
    /// let the frame/work/nonce machinery run end-to-end on a `MockBus`. These
    /// are NOT the real A3197S values and must never be shipped — they exist so
    /// the wiring is testable before the bench captures land.
    pub fn synthetic() -> Self {
        let regs = Registers::synthetic_for_tests();
        Self {
            codec: FrameCodec::synthetic([0xA5, 0x3C, 0x96, 0x69, 0x5A], Crc8Params::SMBUS),
            work: WorkParams::synthetic(
                WordByteOrder::WordReversed, // header order (synthetic)
                WordByteOrder::LittleEndian, // chip-id order (synthetic)
                0x0000_0001,                 // partition mask (synthetic)
                regs.map().job_frame,
            ),
            regs,
            nonce_layout: NonceBatchLayout {
                record_len: 8,
                chip_off: 0,
                nonce_off: 1,
                job_off: 5,
                ntime_roll_off: 6,
                version_idx_off: 7,
            },
            freq: FreqEnvelope {
                min_mhz: 100,
                max_mhz: 600,
                default_mhz: 300,
            },
            voltage: VoltageEncoding {
                base_mv: 3600,
                mv_per_step: 26,
                min_mv: 3000,
                max_mv: 4000,
            },
            baud: BaudPlan {
                init_baud: 115_200,
                mining_baud_host: 4_800_000,
                mining_baud_chip: 5_000_000,
                ref_clock_hz: 24_000_000,
                host_divisor: 5,
                baud_change_reg: 0x0A,
                turnaround_us: 50,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_fails_closed_first_on_the_register_map() {
        // The whole driver cannot be built on unverified chip-facing values.
        let err = A3197sParams::production().expect_err("must fail closed");
        assert_eq!(err.id(), "B4", "register map resolves first");
    }

    #[test]
    fn synthetic_params_are_internally_consistent() {
        let p = A3197sParams::synthetic();
        // The work frame's SET_JOB register matches the synthetic map.
        assert_eq!(p.work.set_job_register, p.regs.map().job_frame);
        assert_eq!(p.baud.init_baud, 115_200);
    }
}
