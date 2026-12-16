//! Stock Bitmain FPGA register access.
//!
//! Provides direct mmap access to the stock Bitmain S9 FPGA register block
//! at physical address 0x43C00000 (352 bytes) via /dev/axi_fpga_dev (major 245).
//!
//! The stock backend uses one 352-byte register space for all three chains. ASIC commands use
//! BC_WRITE_COMMAND (0x0C0), work uses DHASH and DMA (0x1F000000), and all chains share the
//! RETURN_NONCE FIFO (0x010). PIC I2C uses IIC_COMMAND (0x030) and fans use FAN_CONTROL (0x084).
//! For the per-chain s9io register layout see `FpgaChain`.
//!
//! Register map source: S9_STOCK_FPGA_REGISTER_MAP.md (live probe of .82, V1.3.39)
//! and S9_STOCK_BMMINER_RE.md (bmminer symbol extraction).
//!
//! Device files:
//!   /dev/axi_fpga_dev  (major 245) - FPGA registers, mmap to 0x43C00000 (0x160 bytes)
//!   /dev/fpga_mem      (major 244) - 16 MB DMA buffer at a RAM-dependent base

use std::num::NonZeroUsize;

use nix::sys::mman::{MapFlags, ProtFlags};

use crate::{HalError, Result};

// ---------------------------------------------------------------------------
// Physical addresses and sizes
// ---------------------------------------------------------------------------

/// FPGA register block physical base address.
pub const FPGA_REGS_PHYS: u64 = 0x43C0_0000;

/// FPGA register block size (352 bytes = 0x160).
pub const FPGA_REGS_SIZE: usize = 0x160;

/// DMA buffer physical base address (512 MB boards).
/// For 256 MB boards, this is 0x0F000000. For 1 GB boards, 0x3F000000.
pub const DMA_PHYS_BASE_512M: u64 = 0x1F00_0000;

/// DMA buffer total size (16 MB).
pub const DMA_SIZE: usize = 0x0100_0000;

/// Device path for FPGA register access.
pub const DEV_AXI_FPGA: &str = "/dev/axi_fpga_dev";

/// Device path for DMA buffer access.
pub const DEV_FPGA_MEM: &str = "/dev/fpga_mem";

// ---------------------------------------------------------------------------
// Register offsets (byte offsets from 0x43C00000)
// ---------------------------------------------------------------------------

/// FPGA version register. Stock S9 reads 0x0000C51E (V1.3.39).
/// Byte 1 (0xC5) = board type (Zynq S9), Byte 0 (0x1E) = version.
pub const REG_HARDWARE_VERSION: u32 = 0x000;

/// Fan speed readback (cycles through fans on successive reads).
/// Bits [15:8] = fan ID, Bits [7:0] = speed data.
pub const REG_FAN_SPEED: u32 = 0x004;

/// Hash board plug detect. Bit 7=J8, Bit 6=J7, Bit 5=J6.
/// 0xE0 = all 3 boards present.
pub const REG_HASH_ON_PLUG: u32 = 0x008;

/// Available work-buffer bitmask (`axi[3]`); open-core waits for the
/// selected chain bit, and the register mirrors HASH_ON_PLUG when idle.
pub const REG_BUFFER_SPACE: u32 = 0x00C;

/// Nonce FIFO read port (32-bit nonce value).
pub const REG_RETURN_NONCE: u32 = 0x010;

/// Extended nonce data (solution_idx + work_id).
pub const REG_RETURN_NONCE_EXT: u32 = 0x014;

/// Pending nonce count in FIFO (max 0x1FF).
pub const REG_NONCE_NUMBER_IN_FIFO: u32 = 0x018;

/// Nonce FIFO interrupt control.
/// Bit 23 = IRQ enable, Bit 16 = flush FIFO.
pub const REG_NONCE_FIFO_INTERRUPT: u32 = 0x01C;

/// Temperature registers (not used on S9 -- temp via ASIC I2C passthrough).
pub const REG_TEMPERATURE_0_3: u32 = 0x020;

/// IIC_COMMAND register for PIC I2C communication.
/// This is the FPGA-integrated I2C master, NOT the AXI IIC controller.
/// Volatile -- changes with PIC heartbeat activity.
pub const REG_IIC_COMMAND: u32 = 0x030;

/// Hash board reset control.
pub const REG_RESET_HASHBOARD: u32 = 0x034;

/// BMC command counter.
pub const REG_BMC_CMD_COUNTER: u32 = 0x038;

/// QN write data command (chain enables + board config).
/// Idle: 0x0080800F = all chains enabled.
pub const REG_QN_WRITE_DATA_COMMAND: u32 = 0x080;

/// Fan PWM control register (T9+ `axi_fpga_addr[33]`).
///
/// G44 pure pack: [`dcentrald_common::stock_fan_control_value`] —
/// `((5000−50·pct)/100)|((pct>>1)<<16)`, **not** invent `(pct*255/100)<<16`.
pub const REG_FAN_CONTROL: u32 = 0x084;

/// ASIC response timeout.
/// Bit 31 = enabled, Bits [15:0] = timeout cycles.
pub const REG_TIME_OUT_CONTROL: u32 = 0x088;

/// FPGA-level difficulty ticket mask.
/// 0x00 = disabled, 0x0F = diff16.
pub const REG_TICKET_MASK: u32 = 0x08C;

/// Hash counting number (FPGA hash rate counter).
pub const REG_HASH_COUNTING_NUMBER: u32 = 0x090;

/// Task-write command base (axi[16]) — VIL open_core 13-word dummy works.
pub const REG_TW_WRITE_COMMAND: u32 = 0x40;

/// Broadcast command write register.
/// Used for ASIC register reads/writes (frequency, chip config).
pub const REG_BC_WRITE_COMMAND: u32 = 0x0C0;

/// Broadcast command data buffer (word0; words 1–2 at +4 / +8).
///
/// T9+ `set_BC_command_buffer` writes three consecutive words at
/// `axi_fpga_addr[49..51]` = `0x0C4`, `0x0C8`, `0x0CC`. Execute path:
/// [`crate::stock_bc_execute::execute_stock_bc_set_config`].
pub const REG_BC_COMMAND_BUFFER: u32 = 0x0C4;
/// BC_COMMAND_BUFFER word1 (matches pure `STOCK_REG_BC_COMMAND_BUFFER_W1`).
pub const REG_BC_COMMAND_BUFFER_W1: u32 = 0x0C8;
/// BC_COMMAND_BUFFER word2 (matches pure `STOCK_REG_BC_COMMAND_BUFFER_W2`).
pub const REG_BC_COMMAND_BUFFER_W2: u32 = 0x0CC;

/// FPGA chip ID (64-bit, split across two registers).
pub const REG_FPGA_CHIP_ID_LO: u32 = 0x0F0;
pub const REG_FPGA_CHIP_ID_HI: u32 = 0x0F4;

/// CRC error counter.
pub const REG_CRC_ERROR_CNT: u32 = 0x0F8;

/// DHASH accelerator control register.
/// Idle: 0x00000020 (init flag), Mining: 0x00008160 (VIL + run).
/// Bit 15 = VIL, bits 11:8 = midstate count, bit 7 = new block,
/// bit 6 = run, bit 5 = operation mode.
pub const REG_DHASH_ACC_CONTROL: u32 = 0x100;

/// Coinbase length + nonce2 length packed register.
pub const REG_COINBASE_AND_NONCE2_LENGTH: u32 = 0x104;

/// Current nonce2 counter value.
pub const REG_WORK_NONCE2: u32 = 0x108;

/// High 32 bits of the exact S9/S9j nonce2 start value.
pub const REG_WORK_NONCE2_HIGH: u32 = 0x10C;

/// DMA base address for nonce2/jobid storage.
/// Default: 0x1F000000.
pub const REG_NONCE2_AND_JOBID_STORE_ADDRESS: u32 = 0x110;

/// Number of merkle branches.
pub const REG_MERKLE_BIN_NUMBER: u32 = 0x114;

/// Physical DDR address of job data in DMA buffer.
/// Points to one of the two double-buffer slots.
pub const REG_JOB_START_ADDRESS: u32 = 0x118;

/// Job data length in bytes (e.g., 0x340 = 832 bytes).
pub const REG_JOB_LENGTH: u32 = 0x11C;

/// Current job ID (incremented by software for each new job).
pub const REG_JOB_ID: u32 = 0x124;

/// Block-header version / S9j AsicBoost lane zero.
///
/// Exact S9j lanes 1..3 are `0x164,0x168,0x16c`; `0x134` and `0x138` remain
/// timestamp and target. Runtime four-way use is fail-closed until that page
/// tail is admitted by a typed board/revision profile.
pub const REG_BLOCK_HEADER_VERSION: u32 = 0x130;

/// ntime value.
pub const REG_TIME_STAMP: u32 = 0x134;

/// nbits (compact difficulty target).
pub const REG_TARGET_BITS: u32 = 0x138;

/// Midstate / previous block hash (8 x 32-bit words).
/// Registers 0x140 through 0x15C.
pub const REG_PRE_HEADER_HASH_BASE: u32 = 0x140;

/// Number of midstate words.
pub const PRE_HEADER_HASH_WORDS: usize = 8;

// ---------------------------------------------------------------------------
// DHASH_ACC_CONTROL bit definitions
// ---------------------------------------------------------------------------

/// VIL (Variable Input Length) mode bit.
pub const DHASH_VIL_MODE: u32 = 1 << 15;

/// Self-clearing new-block flag bit.
pub const DHASH_NEW_BLOCK: u32 = 1 << 7;

/// S9j version-count transition flag. The exact job path asserts this while
/// RUN is clear when the midstate count changes, then clears it in the final
/// commit RMW.
pub const DHASH_MIDSTATE_COUNT_CHANGE: u32 = 1 << 16;

/// Run bit (DHASH accelerator running).
///
/// Exact signed S17e/T17e miners clear and poll bit 6 at register `0x100`;
/// the S9 live mining value `0x8160` carries the same bit. Bit 8 belongs to
/// the midstate-count nibble and must not be used to stop the accelerator.
pub const DHASH_RUN: u32 = 1 << 6;

/// Exact maximum acknowledgement polls after clearing [`DHASH_RUN`].
pub const DHASH_STOP_MAX_POLLS: usize = 10;

/// Exact S9j delay between write/readback attempts in the recovered DHASH
/// setter. S17e/T17e use 1 ms; the S9/BM1387 lane must use its local 2 ms
/// evidence so it does not reject a valid slow acknowledgement.
pub const DHASH_STOP_POLL_DELAY_MS: u64 = 2;

/// Operation-mode flag.
pub const DHASH_OPERATION_MODE: u32 = 1 << 5;

/// Typical mining control value: VIL + count one + run + operation.
/// From live probe: 0x8160 = VIL(15) | count-one bit(8) | run(6) | operation(5).
pub const DHASH_MINING_VIL: u32 = 0x8160;

#[inline]
pub const fn dhash_stop_value(current: u32) -> u32 {
    current & !DHASH_RUN
}

#[inline]
pub const fn dhash_run_is_clear(current: u32) -> bool {
    current & DHASH_RUN == 0
}

// ---------------------------------------------------------------------------
// NONCE_FIFO_INTERRUPT bit definitions
// ---------------------------------------------------------------------------

/// IRQ enable bit.
pub const NONCE_IRQ_ENABLE: u32 = 1 << 23;

/// Flush FIFO bit (write 1 to flush).
pub const NONCE_FIFO_FLUSH: u32 = 1 << 16;

// ---------------------------------------------------------------------------
// Board version identifiers
// ---------------------------------------------------------------------------

/// Expected HARDWARE_VERSION high byte for Zynq S9.
pub const BOARD_TYPE_C5: u16 = 0xC5;

#[inline]
pub(crate) fn stock_fpga_register_offset_valid(offset: u32, region_size: usize) -> bool {
    offset.is_multiple_of(4)
        && (offset as usize)
            .checked_add(std::mem::size_of::<u32>())
            .is_some_and(|end| end <= region_size)
}

/// Decode stock-fabric logical presence selectors without assuming a model's
/// connector count. Recovered S9D SHA256 a3be9cd0… reads byte offset 0x08
/// at 0x469a0; 0x488a8 rejects negative read values and scans exactly 16 bits.
/// Upper positive bits are not selectors. This does not attest physical topology.
pub fn stock_fpga_chain_selectors(mask: u32) -> Result<Vec<u8>> {
    if mask & 0x8000_0000 != 0 {
        return Err(HalError::Platform(format!(
            "stock FPGA HASH_ON_PLUG read error: 0x{mask:08X}"
        )));
    }
    Ok((0u8..16)
        .filter(|selector| mask & (1u32 << selector) != 0)
        .collect())
}

// ---------------------------------------------------------------------------
// StockFpga — core register access
// ---------------------------------------------------------------------------

/// Stock Bitmain FPGA register access via /dev/axi_fpga_dev.
///
/// Provides volatile read/write access to the 352-byte FPGA register block
/// at physical address 0x43C00000. All 3 hash chains share this single
/// register space (unlike BraiinsOS which has per-chain register blocks).
pub struct StockFpga {
    /// mmap'd pointer to FPGA registers (352 bytes).
    regs: *mut u32,
    /// File handle for /dev/axi_fpga_dev (kept open for mmap lifetime).
    _regs_file: std::fs::File,
    /// Register region size.
    regs_size: usize,
}

// SAFETY: StockFpga holds an mmap'd pointer that is process-global.
// Register access concurrency is the caller's responsibility.
unsafe impl Send for StockFpga {}
unsafe impl Sync for StockFpga {}

impl StockFpga {
    /// Scope a fake MMIO allocation to one test operation. The backing slice
    /// outlives every volatile access; the inert file is never a device bus.
    #[cfg(test)]
    pub(crate) fn with_test_registers<T>(registers: &mut [u32], run: impl FnOnce(&Self) -> T) -> T {
        let fpga = Self {
            regs: registers.as_mut_ptr(),
            _regs_file: std::fs::File::open("/dev/null").expect("inert test handle"),
            regs_size: std::mem::size_of_val(registers),
        };
        run(&fpga)
    }

    /// Open the stock FPGA register interface.
    ///
    /// Opens /dev/axi_fpga_dev and mmaps the 352-byte register block.
    /// Verifies the FPGA is responding by reading HARDWARE_VERSION.
    pub fn open() -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(DEV_AXI_FPGA)
            .map_err(|e| HalError::DeviceOpen {
                path: DEV_AXI_FPGA.to_string(),
                source: e,
            })?;

        // The kernel module maps 0x160 bytes. We request a full page (4096)
        // for mmap alignment, but only access the first 0x160 bytes.
        let map_size = 4096;
        let ptr = unsafe {
            nix::sys::mman::mmap(
                None,
                NonZeroUsize::new(map_size).unwrap(),
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
                &file,
                0,
            )
            .map_err(|e| HalError::MmapFailed {
                device: DEV_AXI_FPGA.to_string(),
                source: e,
            })?
        };

        let fpga = Self {
            regs: ptr.as_ptr() as *mut u32,
            _regs_file: file,
            regs_size: FPGA_REGS_SIZE,
        };

        // Verify FPGA is alive
        let version = fpga.read_reg(REG_HARDWARE_VERSION);
        let board_type = ((version >> 8) & 0xFF) as u16;

        tracing::info!(
            version = format_args!("0x{:08X}", version),
            board_type = format_args!("0x{:02X}", board_type),
            "Stock FPGA opened: HARDWARE_VERSION=0x{:08X}",
            version,
        );

        if board_type != BOARD_TYPE_C5 {
            tracing::warn!(
                expected = format_args!("0x{:02X}", BOARD_TYPE_C5),
                actual = format_args!("0x{:02X}", board_type),
                "FPGA board type mismatch (expected C5 for S9, got 0x{:02X})",
                board_type,
            );
        }

        Ok(fpga)
    }

    /// Read a 32-bit register at the given byte offset.
    ///
    /// Invalid offsets are rejected in every build and read as zero rather
    /// than entering the volatile load.
    #[inline]
    pub fn read_reg(&self, offset: u32) -> u32 {
        if !stock_fpga_register_offset_valid(offset, self.regs_size) {
            tracing::error!(
                offset = format_args!("0x{:04X}", offset),
                size = format_args!("0x{:X}", self.regs_size),
                "stock FPGA register read rejected: offset out of bounds or misaligned"
            );
            return 0;
        }

        unsafe {
            let ptr = self.regs.add((offset / 4) as usize);
            std::ptr::read_volatile(ptr)
        }
    }

    /// Write a 32-bit value to a register at the given byte offset.
    ///
    /// Invalid offsets are rejected in every build and the write is skipped
    /// rather than entering the volatile store.
    #[inline]
    pub fn write_reg(&self, offset: u32, value: u32) {
        if !stock_fpga_register_offset_valid(offset, self.regs_size) {
            tracing::error!(
                offset = format_args!("0x{:04X}", offset),
                size = format_args!("0x{:X}", self.regs_size),
                value = format_args!("0x{:08X}", value),
                "stock FPGA register write rejected: offset out of bounds or misaligned"
            );
            return;
        }

        unsafe {
            let ptr = self.regs.add((offset / 4) as usize);
            std::ptr::write_volatile(ptr, value);
        }
    }

    /// Read the FPGA hardware version register.
    pub fn read_version(&self) -> u32 {
        self.read_reg(REG_HARDWARE_VERSION)
    }

    /// Read the FPGA chip ID (64-bit unique identifier).
    pub fn read_chip_id(&self) -> u64 {
        let lo = self.read_reg(REG_FPGA_CHIP_ID_LO) as u64;
        let hi = self.read_reg(REG_FPGA_CHIP_ID_HI) as u64;
        (hi << 32) | lo
    }

    /// Read the hash board plug detect register.
    /// Returns a bitmask where bit 5=J6, bit 6=J7, bit 7=J8.
    pub fn read_hash_on_plug(&self) -> u32 {
        self.read_reg(REG_HASH_ON_PLUG)
    }

    /// Read one presence register and return the announced logical selectors.
    /// No PIC command, chain reset or other register write occurs. Consumers
    /// still need a target-specific binding to physical boards and fabric ABI.
    pub fn present_chain_selectors(&self) -> Result<Vec<u8>> {
        if !stock_fpga_register_offset_valid(REG_HASH_ON_PLUG, self.regs_size) {
            return Err(HalError::RegisterOutOfBounds {
                device: DEV_AXI_FPGA.into(),
                offset: REG_HASH_ON_PLUG,
                size: self.regs_size,
            });
        }
        stock_fpga_chain_selectors(self.read_hash_on_plug())
    }

    /// Check if a specific chain connector has a board plugged in.
    ///
    /// Stock firmware uses chains 5, 6, 7 (bits 5, 6, 7 in HASH_ON_PLUG).
    /// These map to physical connectors J6, J7, J8 respectively.
    pub fn is_board_present(&self, stock_chain_id: u8) -> bool {
        if stock_chain_id >= 16 {
            return false;
        }
        let plug = self.read_hash_on_plug();
        plug & 0x8000_0000 == 0 && plug & (1 << stock_chain_id) != 0
    }

    /// Read the CRC error counter.
    pub fn read_crc_errors(&self) -> u32 {
        self.read_reg(REG_CRC_ERROR_CNT)
    }

    /// Read the hash counting number (FPGA hash rate counter).
    pub fn read_hash_count(&self) -> u32 {
        self.read_reg(REG_HASH_COUNTING_NUMBER)
    }

    /// Set the ASIC response timeout.
    ///
    /// Stock default: 0x9C40 (40000 cycles). Mining: 0x800002E4 (bit 31 = enabled).
    pub fn set_timeout(&self, value: u32) {
        self.write_reg(REG_TIME_OUT_CONTROL, value);
    }

    /// Set the FPGA ticket mask (difficulty filter).
    ///
    /// 0x00 = disabled, 0x0F = diff16. The FPGA filters nonces below this
    /// difficulty before putting them in the nonce FIFO.
    pub fn set_ticket_mask(&self, mask: u32) {
        self.write_reg(REG_TICKET_MASK, mask);
    }

    /// Reset all hash boards via RESET_HASHBOARD register.
    pub fn reset_all_hashboards(&self) {
        self.write_reg(REG_RESET_HASHBOARD, 0x0000_FFFF);
    }

    /// Set the QN write data command (chain enables + board config).
    pub fn set_qn_write_data(&self, value: u32) {
        self.write_reg(REG_QN_WRITE_DATA_COMMAND, value);
    }
}

impl Drop for StockFpga {
    fn drop(&mut self) {
        // Leave register unmapping to process exit cleanup.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stock_presence_decodes_s9_and_noncontiguous_sixteen_slot_masks() {
        for (mask, expected) in [
            (0, vec![]),
            (0xe0, vec![5, 6, 7]),
            (0x8421, vec![0, 5, 10, 15]),
            (
                0xffff,
                vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            ),
            (0x4001_0081, vec![0, 7]),
        ] {
            assert_eq!(stock_fpga_chain_selectors(mask).unwrap(), expected);
        }
        assert!(stock_fpga_chain_selectors(0x8000_8421).is_err());
        assert!(stock_fpga_chain_selectors(u32::MAX).is_err());
    }

    #[test]
    fn stock_presence_reads_exact_register_and_leaves_fake_mmio_unchanged() {
        let mut registers = [0xa5a5_a5a5; FPGA_REGS_SIZE / 4];
        registers[2] = 0x8421;
        let before = registers;
        StockFpga::with_test_registers(&mut registers, |fpga| {
            assert_eq!(fpga.present_chain_selectors().unwrap(), vec![0, 5, 10, 15]);
            assert!(fpga.is_board_present(15));
            for invalid in [16, 31, 32, 255] {
                assert!(!fpga.is_board_present(invalid));
            }
        });
        assert_eq!(registers, before);
    }

    #[test]
    fn stock_presence_preserves_reserved_bits_and_reports_read_errors() {
        for (mask, expected) in [
            (0x4001_0081, Some(vec![0, 7])),
            (0, Some(vec![])),
            (0x8000_8421, None),
            (u32::MAX, None),
        ] {
            let mut registers = [0xa5a5_a5a5; FPGA_REGS_SIZE / 4];
            registers[2] = mask;
            let before = registers;
            StockFpga::with_test_registers(&mut registers, |fpga| match &expected {
                Some(selectors) => assert_eq!(&fpga.present_chain_selectors().unwrap(), selectors),
                None => {
                    assert!(fpga.present_chain_selectors().is_err());
                    assert!(!fpga.is_board_present(0));
                }
            });
            assert_eq!(registers, before);
        }
        let mut truncated = [0x1234_5678; 2];
        StockFpga::with_test_registers(&mut truncated, |fpga| {
            assert!(matches!(
                fpga.present_chain_selectors(),
                Err(HalError::RegisterOutOfBounds { .. })
            ));
        });
        assert_eq!(truncated, [0x1234_5678; 2]);
    }

    #[test]
    fn buffer_space_offset_matches_pure_axi_word_three() {
        assert_eq!(REG_BUFFER_SPACE, 3 * std::mem::size_of::<u32>() as u32);
        assert_eq!(REG_BUFFER_SPACE, dcentrald_common::STOCK_REG_BUFFER_SPACE);
    }

    #[test]
    fn stock_fpga_register_offset_guard_rejects_oob_and_misaligned_offsets() {
        assert!(stock_fpga_register_offset_valid(0, FPGA_REGS_SIZE));
        assert!(stock_fpga_register_offset_valid(
            (FPGA_REGS_SIZE - std::mem::size_of::<u32>()) as u32,
            FPGA_REGS_SIZE
        ));

        assert!(!stock_fpga_register_offset_valid(1, FPGA_REGS_SIZE));
        assert!(!stock_fpga_register_offset_valid(
            FPGA_REGS_SIZE as u32,
            FPGA_REGS_SIZE
        ));
        assert!(!stock_fpga_register_offset_valid(
            u32::MAX - 1,
            FPGA_REGS_SIZE
        ));
    }

    #[test]
    fn dhash_stop_clears_run_bit_six_without_corrupting_midstate_count() {
        assert_eq!(DHASH_NEW_BLOCK, 0x80);
        assert_eq!(DHASH_MIDSTATE_COUNT_CHANGE, 0x1_0000);
        assert_eq!(DHASH_RUN, 0x40);
        assert_eq!(dhash_stop_value(DHASH_MINING_VIL), 0x8120);
        assert!(dhash_run_is_clear(0x8120));
        assert!(!dhash_run_is_clear(DHASH_MINING_VIL));
    }
}
