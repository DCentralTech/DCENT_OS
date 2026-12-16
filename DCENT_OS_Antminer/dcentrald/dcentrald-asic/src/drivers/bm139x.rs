//! Shared BM139x helper code.
//!
//! This module intentionally stays small. BM1397, BM1398, and future BM1396
//! work share the unified BM13xx+ command framing and the FPGA work-time math,
//! but their actual init flows still diverge enough that we do not want a large
//! inheritance-style abstraction yet.

use crate::protocol::pack_lsb_first;
use crate::Result;
use dcentrald_hal::fpga_chain::FpgaChain;

const HDR_WRITE_ALL: u8 = 0x51;
const HDR_READ_ALL: u8 = 0x52;
const HDR_INACTIVE_ALL: u8 = 0x53;
const HDR_SET_ADDR: u8 = 0x40;
const HDR_WRITE_SINGLE: u8 = 0x41;
const HDR_READ_SINGLE: u8 = 0x42;

pub const CHAIN_INACTIVE_CMD: u32 = HDR_INACTIVE_ALL as u32 | (0x05u32 << 8);

pub fn fifo_write_reg_bcast(reg: u8, value: u32) -> (u32, u32) {
    let word0 = pack_lsb_first(&[HDR_WRITE_ALL, 0x09, 0x00, reg]);
    let word1 = pack_lsb_first(&value.to_be_bytes());
    (word0, word1)
}

pub fn fifo_write_reg_single(chip_addr: u8, reg: u8, value: u32) -> (u32, u32) {
    let word0 = pack_lsb_first(&[HDR_WRITE_SINGLE, 0x09, chip_addr, reg]);
    let word1 = pack_lsb_first(&value.to_be_bytes());
    (word0, word1)
}

pub fn fifo_read_reg_bcast(reg: u8) -> u32 {
    pack_lsb_first(&[HDR_READ_ALL, 0x05, 0x00, reg])
}

pub fn fifo_set_address(addr: u8) -> u32 {
    pack_lsb_first(&[HDR_SET_ADDR, 0x05, addr, 0x00])
}

pub fn fifo_read_reg_single(chip_addr: u8, reg: u8) -> u32 {
    pack_lsb_first(&[HDR_READ_SINGLE, 0x05, chip_addr, reg])
}

/// Dense chip index from the raw 8-bit nonce address field under the
/// nonce-space division law `chip_addr / addr_interval` — the law every
/// BM13xx generation shares (E6 §4, `2026-10-11-per-chip-nonce-attribution-re.md`;
/// adjudication `2026-10-11-per-chip-nonce-attribution-re.md §9 "Adjudication (2026-10-11)"`).
/// Generalization of the A1 lane's SSOT `bm1362::bm1362_chip_index_for_interval`;
/// the FIELD POSITION is generation-specific and stays in each driver
/// (`[21:14]` BM1396/97, `[23:16]` BM1398, `[24:17]` BM1362/66/68/70).
/// Returns `None` on a zero interval so callers fail safe instead of
/// dividing by zero.
pub const fn chip_index_for_addr_interval(chip_addr: u8, addr_interval: u8) -> Option<u8> {
    if addr_interval == 0 {
        None
    } else {
        Some(chip_addr / addr_interval)
    }
}

pub fn calculate_work_time(freq_mhz: u16, midstate_count: u32) -> u32 {
    const FPGA_WORK_CLK: f64 = 100_000_000.0;
    let freq_hz = freq_mhz as f64 * 1_000_000.0;
    let nonce_range = midstate_count as f64 * 524_288.0;
    let work_time = (0.9 * nonce_range / freq_hz * FPGA_WORK_CLK) as u32;
    work_time.max(1)
}

pub fn read_pll_register(
    chain: &mut FpgaChain,
    chip_addr: u8,
    pll_reg_addr: u8,
) -> Result<Option<u32>> {
    read_pll_register_until(
        chain,
        chip_addr,
        pll_reg_addr,
        std::time::Instant::now() + std::time::Duration::from_millis(50),
        &|| false,
    )
}

/// Owner-borrowed, CRC/framing/address-correlated command FIFO read. Existing
/// callers have no cancellation token; owners that do may pass it here.
pub fn read_pll_register_until(
    chain: &mut FpgaChain,
    chip: u8,
    register: u8,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<u32>> {
    use crate::register_transaction::{
        read_register, RegisterConversationIo, RegisterResponseLayout,
        RegisterTransactionError as Error,
    };
    struct FifoIo<'a> {
        chain: &'a mut FpgaChain,
        cancelled: &'a dyn Fn() -> bool,
    }
    impl RegisterConversationIo for FifoIo<'_> {
        fn cancelled(&self) -> bool {
            (self.cancelled)()
        }
        fn poll(
            &mut self,
            deadline: std::time::Instant,
        ) -> std::result::Result<Option<Vec<u8>>, Error> {
            let Some(first) = self.chain.read_cmd_response() else {
                return Ok(None);
            };
            let second = loop {
                if self.cancelled() {
                    return Err(Error::Cancelled);
                }
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Transport);
                }
                if let Some(word) = self.chain.read_cmd_response() {
                    break word;
                }
                std::thread::yield_now();
            };
            crate::register_transaction::braiins_command_fifo_body([first, second])
                .map(Some)
                .ok_or(Error::Transport)
        }
        fn send_read(
            &mut self,
            chip: u8,
            register: u8,
            _: std::time::Instant,
        ) -> std::result::Result<(), Error> {
            self.chain.write_cmd(fifo_read_reg_single(chip, register));
            Ok(())
        }
        fn retain_nonce(&mut self, _: Vec<u8>) -> std::result::Result<(), Error> {
            // This dedicated hardware FIFO routes command responses only;
            // mining shares remain in WORK_RX_FIFO, which this reader never
            // opens/drains. A job trailer here is a transport framing error.
            Err(Error::Transport)
        }
    }
    let chain_id = chain.chain_id;
    let result = read_register(
        &mut FifoIo { chain, cancelled },
        RegisterResponseLayout::Body7,
        chip,
        register,
        deadline,
    );
    match result {
        Ok(reply) => Ok(Some(reply.value)),
        Err(Error::Deadline) => Ok(None),
        Err(error) => Err(crate::AsicError::FifoTimeout {
            chain_id,
            detail: format!("correlated register read {chip:#04x}/{register:#04x}: {error:?}"),
        }),
    }
}

/// Canonical BIP-320 Stratum version-rolling mask (bits 13..=28).
pub const BIP320_VERSION_MASK: u32 = dcentrald_common::VERSION_ROLLING_STRATUM_BIP320_MASK;

/// Tracks the active Stratum BIP-320 version-rolling mask programmed into ASIC
/// register `0xA4` so dispatchers rewrite `0xA4` whenever a pool narrows,
/// widens, or disables version rolling (instead of leaving init-time
/// `0x9000_FFFF` latched for the lifetime of the chain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VersionMaskTracker {
    active_mask: Option<u32>,
}

impl VersionMaskTracker {
    pub const fn new() -> Self {
        Self { active_mask: None }
    }

    /// Seed tracker state after initial chain configuration wrote `initial_mask`.
    pub const fn with_initial(initial_mask: u32) -> Self {
        Self {
            active_mask: Some(initial_mask & BIP320_VERSION_MASK),
        }
    }

    pub const fn active_mask(&self) -> Option<u32> {
        self.active_mask
    }

    /// Return `Some(reg_0xa4_value)` if `job_version_mask` differs from the
    /// currently programmed chain mask, updating internal state; return `None`
    /// when the chip register already matches.
    pub fn plan_rewrite(&mut self, job_version_mask: u32) -> Option<u32> {
        let effective = job_version_mask & BIP320_VERSION_MASK;
        if self.active_mask == Some(effective) {
            return None;
        }
        self.active_mask = Some(effective);
        Some(dcentrald_common::version_rolling_reg_value(effective))
    }

    /// Broadcast register `0xA4` to `chain` if `job_version_mask` changed,
    /// returning `Some(reg_value)` when a write was emitted.
    pub fn apply_to_chain(&mut self, chain: &mut FpgaChain, job_version_mask: u32) -> Option<u32> {
        let reg_val = self.plan_rewrite(job_version_mask)?;
        let (w0, w1) = fifo_write_reg_bcast(dcentrald_common::VERSION_ROLLING_REG_BM1397PLUS, reg_val);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        Some(reg_val)
    }
}

/// Reconstruct the final 32-bit block header `nVersion` from a job's base
/// version, the 16-bit rolled version field returned by BM136x/BM1370 silicon,
/// and the pool's negotiated BIP-320 mask.
///
/// Only bits inside `negotiated_mask & BIP320_VERSION_MASK` are taken from
/// `reported_16bit << 13`; all unmasked base-version bits are preserved
/// verbatim so stray silicon bits outside a narrow/disabled pool mask never
/// corrupt share submissions.
#[inline]
pub const fn apply_reported_version_bits(
    base_version: u32,
    reported_16bit: u16,
    negotiated_mask: u32,
) -> u32 {
    let allowed = negotiated_mask & BIP320_VERSION_MASK;
    let rolled = ((reported_16bit as u32) << dcentrald_common::VERSION_ROLLING_MASK_SHIFT) & allowed;
    (base_version & !allowed) | rolled
}

/// Compute dynamic `HashCountingNumber` (register `0x10`) from live chain
/// geometry `(chip_count, cores_per_chip, sweep_counter_bits, target_pll_mhz)`.
///
/// For standard 25-bit sweep counters (`sweep_counter_bits = 25`), `2^(25 + 7) = 2^32`
/// yields the expected 32-bit nonce-space sweeps across the active chain over the
/// nominal 500 ms dispatch window, clamped to `1..=0xFFFF` so short or degraded
/// chains neither under-sweep nor duplicate work under narrow version masks.
#[inline]
pub const fn hash_counting_number(
    chip_count: u8,
    cores_per_chip: u32,
    sweep_counter_bits: u32,
    target_pll_mhz: u16,
) -> u32 {
    if chip_count == 0
        || cores_per_chip == 0
        || target_pll_mhz == 0
        || sweep_counter_bits == 0
        || sweep_counter_bits > 32
    {
        return 1;
    }
    let numerator = (chip_count as u128)
        * (cores_per_chip as u128)
        * (target_pll_mhz as u128)
        * 500_000u128;
    let denom = 1u128 << (sweep_counter_bits + 7);
    let rounded = (numerator + (denom / 2)) / denom;
    if rounded == 0 {
        1
    } else if rounded > 0xFFFF {
        0xFFFF
    } else {
        rounded as u32
    }
}

/// Resolve `HashCountingNumber` (register `0x10`), preserving the exact stock
/// constant when `chip_count` and `target_pll_mhz` match the stock nominal
/// operating point and dynamically recomputing via [`hash_counting_number`] for
/// degraded, short, or custom-clocked chains.
#[inline]
pub const fn resolve_dynamic_hash_counting(
    chip_count: u8,
    cores_per_chip: u32,
    sweep_counter_bits: u32,
    target_pll_mhz: u16,
    stock_chip_count: u8,
    stock_pll_mhz: u16,
    stock_hcn: u32,
) -> u32 {
    if chip_count == stock_chip_count && target_pll_mhz == stock_pll_mhz && stock_hcn > 0 {
        stock_hcn
    } else {
        hash_counting_number(chip_count, cores_per_chip, sweep_counter_bits, target_pll_mhz)
    }
}

#[cfg(test)]
mod pure_tests {
    use super::*;

    #[test]
    fn version_mask_tracker_rewrites_only_on_change_and_handles_zero_mask() {
        let mut tracker = VersionMaskTracker::with_initial(BIP320_VERSION_MASK);
        assert_eq!(tracker.plan_rewrite(BIP320_VERSION_MASK), None);
        assert_eq!(tracker.plan_rewrite(0x00FF_E000), Some(0x9000_07FF));
        assert_eq!(tracker.plan_rewrite(0x00FF_E000), None);
        assert_eq!(tracker.plan_rewrite(0), Some(0x9000_0000));
        assert_eq!(tracker.active_mask(), Some(0));
        // Non-BIP320 bits outside 0x1FFFE000 are stripped cleanly.
        assert_eq!(tracker.plan_rewrite(0xE000_1FFF), None);
    }

    #[test]
    fn apply_reported_version_bits_preserves_unmasked_base_bits() {
        let base = 0x2000_0004;
        // Pool grants narrow mask 0x003F_E000; chip reports all 16 bits set (0xFFFF).
        let narrow = 0x003F_E000;
        let reconstructed = apply_reported_version_bits(base, 0xFFFF, narrow);
        assert_eq!(reconstructed, 0x203F_E004);
        // Zero mask must leave base version completely untouched.
        assert_eq!(apply_reported_version_bits(base, 0xFFFF, 0), base);
    }

    #[test]
    fn dynamic_hash_counting_scales_with_chain_geometry_and_preserves_stock_pin() {
        // S21 Pro nominal (65 chips, 2040 small cores, 25-bit sweep, 525 MHz) pins 0x1EB5.
        assert_eq!(
            resolve_dynamic_hash_counting(65, 2040, 25, 525, 65, 525, 0x1EB5),
            0x1EB5
        );
        // Degraded 32-chip chain computes smaller proportional sweep count than full 65-chip chain.
        let full = hash_counting_number(65, 2040, 25, 525);
        let degraded = hash_counting_number(32, 2040, 25, 525);
        assert!(full > degraded && degraded >= 1);
        assert!((full as i32 - 0x1EB5i32).abs() < 300, "full={full}");
        // Zero/invalid inputs fail safe to 1 without panic.
        assert_eq!(hash_counting_number(0, 2040, 25, 525), 1);
        assert_eq!(hash_counting_number(65, 0, 25, 525), 1);
        assert_eq!(hash_counting_number(65, 2040, 0, 525), 1);
    }
}

#[cfg(all(test, feature = "sim-hal"))]
mod tests {
    use super::*;
    use dcentrald_hal::platform::sim::SimModel;

    #[test]
    fn concrete_fpga_accessor_reads_virtual_broadcast_register_state() {
        let mut chain = FpgaChain::open_sim_for_model(0, SimModel::S19Pro).unwrap();
        let expected = 0x4068_0221;
        let (w0, w1) = fifo_write_reg_bcast(0x08, expected);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        assert_eq!(
            read_pll_register(&mut chain, 0, 0x08).unwrap(),
            Some(expected)
        );
    }
}
