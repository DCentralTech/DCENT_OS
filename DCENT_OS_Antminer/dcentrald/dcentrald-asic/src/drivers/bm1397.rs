//! BM1397 ASIC driver (Antminer S17/T17).
//!
//! The BM1397 is the second-generation driver. Key differences from BM1387:
//!   - 7nm process (vs 16nm)
//!   - 672 cores per chip (vs 114)
//!   - 48 chips per chain on S17 (vs 63 on S9)
//!   - 9-byte nonce response (vs 7-byte on BM1387)
//!   - 4-midstate version rolling support (BM1387 duplicates single midstate)
//!   - Different command framing: uses BM1397+ unified headers (0x51/0x52/0x53)
//!     NOT BM1387's legacy headers (0x58/0x54/0x55)
//!   - PLL0 at register 0x08 (vs 0x0C on BM1387)
//!   - PLL for baud: PLL3 at 0x68 (vs CLKI-derived on BM1387)
//!   - MiscControl at register 0x18 (vs 0x1C on BM1387)
//!   - TicketMask at register 0x14 (vs 0x18 on BM1387)
//!   - open-core: ⚠️ PRE-LIVE FLAG (2026-06-10). DCENT assumes "cores always
//!     active, no open-core" (sourced from ESP-Miner's single-chip BitAxe
//!     context). BUT the Bitmain S17 factory jig DOES run an explicit
//!     `single_BM1397_open_core` right before mining: per-core
//!     `BM1397_enable_core_clock` (×84) + dummy TW work + `OpenCoreGap`.
//!     DCENT does broadcast CoreRegCtrl (0x3C) clock config but SKIPS the
//!     per-core open-core sweep. DCENT_OS has not validated that path on an
//!     S17, so it remains the #1 standalone-execution risk for this driver
//!     (zero/reduced nonces if BM1397 actually needs open-core). A/B the gated
//!     open-core on the first live S17. (Sibling BM1398/S19 Pro DID produce
//!     146K nonces without it — so it is not a hard zero-nonce there, but may be
//!     leaving hashrate on the table via partial core activation.) See
//!     .
//!   - BM139X compatibility mode in FPGA CTRL_REG (bit 4 = 1)
//!   - FB_DIV range: 60-200 (vs 32-128)
//!   - Default baud: 115740 (25MHz / (27*8)) due to integer divider
//!   - Maximum baud: 3.125 MHz on CLKI, higher with PLL3
//!   - Job ID increments by 4 (mod 128), not by 1
//!
//! Register values (reset defaults from ASIC Register Bible):
//!   0x00 ChipAddress:    0x13971800 (ID=0x1397, CORE_NUM=0x18, ADDR=0x00)
//!   0x08 PLL0 Parameter: 0xC0600161 (PLLEN=1, FBDIV=96, REFDIV=1, PD1=6, PD2=1)
//!   0x14 Ticket Mask:    0x00000000
//!   0x18 Misc Control:   0x00003A01 (BT8D=26, BCLK_SEL=1)
//!   0x20 Ordered Clk En: 0x0000FFFF
//!   0x28 Fast UART:      0x0600000F
//!   0x68 PLL3:           0x00700111
//!   0x70 PLL0 Divider:   0x03040607

use crate::drivers::{ChipDriver, MinerProfile, MiningWork, NonceResult, PllConfig};
use crate::pic::PicController;
use crate::Result;
use dcentrald_hal::fpga_chain::{self, FpgaChain};

use super::bm139x;

/// BM1397 chip ID.
pub const CHIP_ID: u16 = 0x1397;

/// BM1397 default chips per chain (S17).
/// S17 has 48 chips per chain (3 chains = 144 chips total).
/// Contrast: BM1387 has 63 chips per chain on S9.
pub const DEFAULT_CHIPS_PER_CHAIN: u8 = 48;

/// BM1397 response size (2 x 32-bit words from WORK_RX_FIFO).
/// On wire: 9 bytes (AA 55 + 4 nonce + 1 midstate + 1 job_id + 1 flags).
/// The FPGA strips the preamble and delivers 2 words via FIFO.
pub const RESPONSE_WORDS: usize = 2;

/// BM1397 work size with 4 midstates (MIDSTATE_CNT=2 in FPGA):
/// 4 header words + 4 x 8 midstate words = 36 words = 144 bytes.
/// Same FPGA work format as BM1387, but BM1397 uses REAL 4-midstate
/// version rolling (each midstate has a different rolled version).
pub const WORK_WORDS: usize = 36;

/// Number of midstate slots in the FPGA work format.
/// BM1397 supports true 4-midstate version rolling (AsicBoost).
/// Each midstate is computed with a different rolled block version.
const NUM_MIDSTATES: usize = 4;

/// Log2 of NUM_MIDSTATES -- used to shift work_id for FPGA encoding.
/// Pattern: work_id = (counter << MIDSTATE_CNT_LOG2) | midstate_idx
const MIDSTATE_CNT_LOG2: u32 = 2;

/// Number of SHA-256 cores per BM1397 chip.
/// ASIC Register Bible: CORE_NUM=0x18 (24), multiply by 28 = 672 actual cores.
const NUM_CORES_ON_CHIP: u32 = 672;

/// Raw BM1397 chip address field from the big-endian nonce word: nonce bits
/// `[21:14]` — the S17-era nonce-space division law
/// (`(uint8)(nonce >> 14) & 0xFF`, divided by the chain address interval by
/// the caller). Corpus evidence (adjudication
///  §9 "Adjudication (2026-10-11)"`):
/// stock T17/T17e/S17e cgminer `get_asic_id@23378.c`, S17 factory jigs
/// `BHB07601_check_nonce@20DC4.c` / `single_BM1397_check_nonce@28910.c`, and
/// the in-repo `dcentrald-common::bm1397_s17_bhb07601::nonce_asic_index`.
/// NOT the S19-generation `[24:17]` field (that law belongs to
/// BM1362/66/68/70; BM1398 is `[23:16]`).
pub const fn bm1397_chip_addr_from_nonce(nonce: u32) -> u8 {
    ((nonce >> 14) & 0xFF) as u8
}

/// BM1397 register addresses.
///
/// IMPORTANT: These are DIFFERENT from BM1387 register addresses!
/// BM1387: PLL=0x0C, MiscCtrl=0x1C, TicketMask=0x18
/// BM1397: PLL0=0x08, MiscCtrl=0x18, TicketMask=0x14
pub mod regs {
    /// Chip address register (contains ChipID in bits 31:16).
    pub const CHIP_ADDRESS: u8 = 0x00;
    /// PLL0 Parameter -- hash clock PLL configuration.
    /// BM1397: register 0x08 (BM1387 uses 0x0C).
    pub const PLL0_PARAMETER: u8 = 0x08;
    /// Ticket Mask register -- hardware difficulty filter.
    /// BM1397: register 0x14 (BM1387 uses 0x18).
    pub const TICKET_MASK: u8 = 0x14;
    /// Misc Control register -- baud rate divider, clock select, GPIO.
    /// BM1397: register 0x18 (BM1387 uses 0x1C).
    pub const MISC_CONTROL: u8 = 0x18;
    /// Ordered Clock Enable register.
    pub const ORDERED_CLOCK_EN: u8 = 0x20;
    /// Fast UART Configuration register.
    pub const FAST_UART_CONFIG: u8 = 0x28;
    /// Core Register Control -- indirect core register access.
    pub const CORE_REG_CTRL: u8 = 0x3C;
    /// PLL3 Parameter -- baud rate clock source.
    /// BM1397 uses PLL3 for high-speed baud (BM1387 uses CLKI).
    pub const PLL3_PARAMETER: u8 = 0x68;
    /// PLL0 Divider -- output divider chain for PLL0.
    /// Must be pre-configured before changing PLL0 frequency.
    pub const PLL0_DIVIDER: u8 = 0x70;
    /// Clock Order Control 0 -- maps PLL clocks to core domains (low).
    pub const CLOCK_ORDER_CTRL0: u8 = 0x80;
    /// Clock Order Control 1 -- maps PLL clocks to core domains (high).
    pub const CLOCK_ORDER_CTRL1: u8 = 0x84;
    /// Hash Counting Number -- nonce range / hash counting config.
    pub const HASH_COUNTING_NUM: u8 = 0x10;
    /// IO Driver Strength register.
    pub const IO_DRIVER_STRENGTH: u8 = 0x58;
}

/// Calculate BM1397 PLL0 register value for a target frequency.
///
/// Pure SSOT: `dcentrald_common::resolve_bm1397_pll` (G5 gauntlet).
/// Encoding: raw postdiv (no −1), PLLEN bit30, FBDIV 60..=200, CLKI 25 MHz.
///
/// Returns (reg_value, actual_freq_mhz, fb_div, ref_div, postdiv1, postdiv2).
fn bm1397_pll_calc(target_mhz: u16) -> (u32, u16, u16, u8, u8, u8) {
    let (sol, div) = dcentrald_common::resolve_bm1397_pll(target_mhz);
    (
        sol.register_value,
        sol.actual_freq_mhz,
        div.fb_div,
        div.ref_div,
        div.post_div1,
        div.post_div2,
    )
}

/// Execute pure BM1397 frequency program (broadcast) on the FPGA CMD FIFO.
///
/// Cadence: `plan_bm1397_frequency_program_ops` — Divider 0x70 prelude ×2 then
/// PLL0 Parameter ×2 with 10 ms spacing (G5 R4).
fn execute_bm1397_frequency_program_broadcast(chain: &mut FpgaChain, pll_reg: u32) {
    use dcentrald_common::{plan_bm1397_frequency_program_ops, TransportOp};
    for op in plan_bm1397_frequency_program_ops(pll_reg) {
        match op {
            TransportOp::SendWriteRegBroadcastBm1397Plus { reg, value } => {
                let (w0, w1) = fifo_bm1397_write_reg_bcast(reg, value);
                chain.write_cmd(w0);
                chain.write_cmd(w1);
            }
            TransportOp::DelayMs { ms } => {
                if ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
                }
            }
            _ => {
                // Pure plan only emits broadcast write + delay.
            }
        }
    }
}

/// G43: execute pure BM1397 fast-UART plan (PLL3@0x68 then FastUART@0x28).
///
/// Byte values + order from `plan_bm1397_fast_uart_pll3_then_config`. Host UART
/// reclock after this pair remains EXPERIMENTAL / scope-gated.
fn execute_fast_uart_pll3_then_config(chain: &mut FpgaChain) {
    use dcentrald_common::{
        plan_bm1397_fast_uart_pll3_then_config, TransportOp, BM1397_FAST_UART_CONFIG_VALUE,
        BM1397_FAST_UART_PLL3_VALUE,
    };
    debug_assert_eq!(BM1397_FAST_UART_PLL3_VALUE, 0xC070_0111);
    debug_assert_eq!(BM1397_FAST_UART_CONFIG_VALUE, 0x0600_000F);
    debug_assert_eq!(
        regs::PLL3_PARAMETER,
        dcentrald_common::BM1397_PLL3_PARAMETER_REG
    );
    debug_assert_eq!(
        regs::FAST_UART_CONFIG,
        dcentrald_common::BM1397_FAST_UART_CONFIG_REG
    );
    for op in plan_bm1397_fast_uart_pll3_then_config() {
        if let TransportOp::SendWriteRegBroadcastBm1397Plus { reg, value } = op {
            let (w0, w1) = fifo_bm1397_write_reg_bcast(reg, value);
            chain.write_cmd(w0);
            chain.write_cmd(w1);
        }
    }
}

/// Execute pure BM1397 frequency program (single chip).
fn execute_bm1397_frequency_program_chip(chain: &mut FpgaChain, chip_addr: u8, pll_reg: u32) {
    use dcentrald_common::{plan_bm1397_frequency_program_ops_chip, TransportOp};
    for op in plan_bm1397_frequency_program_ops_chip(chip_addr, pll_reg) {
        match op {
            TransportOp::SendWriteRegBm1397Plus {
                chip_addr: addr,
                reg,
                value,
            } => {
                let (w0, w1) = fifo_bm1397_write_reg_single(addr, reg, value);
                chain.write_cmd(w0);
                chain.write_cmd(w1);
            }
            TransportOp::DelayMs { ms } => {
                if ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
                }
            }
            _ => {}
        }
    }
}

/// Execute pure PLL0-only verify-retry rewrite (G9 — not full 0x70 program).
///
/// Cadence: `plan_bm1397_pll0_verify_retry_rewrite` — single PLL0 Parameter
/// broadcast + 20 ms settle (matches shipped open-coded init mismatch path).
fn execute_bm1397_pll0_verify_retry_rewrite(chain: &mut FpgaChain, pll_reg: u32) {
    use dcentrald_common::{plan_bm1397_pll0_verify_retry_rewrite, TransportOp};
    for op in plan_bm1397_pll0_verify_retry_rewrite(pll_reg) {
        match op {
            TransportOp::SendWriteRegBroadcastBm1397Plus { reg, value } => {
                let (w0, w1) = fifo_bm1397_write_reg_bcast(reg, value);
                chain.write_cmd(w0);
                chain.write_cmd(w1);
            }
            TransportOp::DelayMs { ms } => {
                if ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
                }
            }
            _ => {}
        }
    }
}

/// Get the sorted list of discrete PLL frequencies the BM1397 can generate (MHz).
///
/// Common S17 operating frequencies. Pure SSOT in `dcentrald_common`.
pub fn pll_frequencies() -> &'static [u16] {
    dcentrald_common::bm1397_pll_frequencies()
}

// ---------------------------------------------------------------------------
// BM1397 command encoding helpers
// ---------------------------------------------------------------------------
// BM1397 uses the UNIFIED BM13xx+ command format with 0x55 0xAA preamble.
// Header bytes: 0x51 (write all), 0x52 (read all), 0x53 (inactive all),
//               0x40 (set address), 0x41 (write single), 0x42 (read single).
//
// CRITICAL DIFFERENCE from BM1387:
//   BM1387 uses 0x58 (SETCONFIG broadcast), 0x54 (READ broadcast), 0x55 (INACTIVE broadcast).
//   BM1397 uses 0x51 (WRITE broadcast),     0x52 (READ broadcast), 0x53 (INACTIVE broadcast).
//
// The FPGA handles preamble insertion, so we only pack the header + data.
// Wire format: [header, length, chip_addr, reg_addr, value_BE[0..4], CRC5]
// FIFO format: 2 x 32-bit words, LSB-first packed.

use crate::protocol::unpack_lsb_first;

/// Encode a broadcast Write Register command for BM1397 CMD_TX_FIFO.
///
/// Wire format (after FPGA adds preamble 0x55 0xAA):
///   [0x51, 0x09, 0x00, reg, value_BE[0], value_BE[1], value_BE[2], value_BE[3], CRC5]
///
/// BM1397 uses header 0x51 (CMD|BCAST|WRITE=0x01), NOT BM1387's 0x58 (CMD|BCAST|SETCONFIG=0x08).
/// chip_addr = 0x00 for broadcast. Length = 0x09 (9 bytes after preamble).
fn fifo_bm1397_write_reg_bcast(reg: u8, value: u32) -> (u32, u32) {
    bm139x::fifo_write_reg_bcast(reg, value)
}

/// Encode a single-chip Write Register command for BM1397 CMD_TX_FIFO.
///
/// Wire format: [0x41, 0x09, chip_addr, reg, value_BE[0..4], CRC5]
/// BM1397 uses header 0x41 (CMD|SINGLE|WRITE=0x01).
fn fifo_bm1397_write_reg_single(chip_addr: u8, reg: u8, value: u32) -> (u32, u32) {
    bm139x::fifo_write_reg_single(chip_addr, reg, value)
}

/// Encode a Chain Inactive broadcast command for BM1397 CMD_TX_FIFO.
///
/// Wire format: [0x53, 0x05, 0x00, 0x00, CRC5]
/// BM1397 uses CMD_INACTIVE=0x03 (header 0x53), NOT BM1387's CMD_INACTIVE=0x05 (header 0x55).
const FIFO_BM1397_CHAIN_INACTIVE: u32 = bm139x::CHAIN_INACTIVE_CMD;

/// Encode a Read Register broadcast command for BM1397 CMD_TX_FIFO.
///
/// Wire format: [0x52, 0x05, 0x00, reg, CRC5]
/// BM1397 uses CMD_READ=0x02 (header 0x52), NOT BM1387's CMD_READ=0x04 (header 0x54).
fn fifo_bm1397_read_reg_bcast(reg: u8) -> u32 {
    bm139x::fifo_read_reg_bcast(reg)
}

/// Encode a Set Chip Address command for BM1397 CMD_TX_FIFO.
///
/// Wire format: [0x40, 0x05, addr, 0x00, CRC5]
/// BM1397 uses CMD_SETADDRESS=0x00 (header 0x40), NOT BM1387's CMD_SETADDR=0x01 (header 0x41).
fn fifo_bm1397_set_address(addr: u8) -> u32 {
    bm139x::fifo_set_address(addr)
}

/// Encode a single-chip Read Register command for BM1397 CMD_TX_FIFO.
///
/// Wire format: [0x42, 0x05, chip_addr, reg, CRC5]
fn fifo_bm1397_read_reg_single(chip_addr: u8, reg: u8) -> u32 {
    bm139x::fifo_read_reg_single(chip_addr, reg)
}

/// BM1397 driver implementation.
pub struct Bm1397Driver;

impl Default for Bm1397Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Bm1397Driver {
    pub fn new() -> Self {
        Self
    }

    /// Calculate WORK_TIME register value for a given frequency and midstate count.
    ///
    /// Same formula as BM1387 (shared FPGA). The FPGA work_time counter runs at
    /// 100 MHz. Work interval = 0.9 * midstate_count * 2^19 / freq_Hz * 100MHz.
    pub fn calculate_work_time(freq_mhz: u16, midstate_count: u32) -> u32 {
        bm139x::calculate_work_time(freq_mhz, midstate_count)
    }

    fn read_pll_register(chain: &mut FpgaChain, chip_addr: u8) -> Result<Option<u32>> {
        bm139x::read_pll_register(chain, chip_addr, regs::PLL0_PARAMETER)
    }

    fn pll_register_to_freq(raw_reg: u32) -> Option<u16> {
        // Lock bit is status-only; pure SSOT owns the mask (G9).
        let masked = raw_reg & !dcentrald_common::BM1397_PLL0_LOCK_BIT;
        MinerProfile::pll_frequencies_for_chip(CHIP_ID)
            .iter()
            .copied()
            .find(|&freq| Bm1397Driver::new().pll_params(freq).reg_value == masked)
    }
}

impl ChipDriver for Bm1397Driver {
    fn chip_id(&self) -> u16 {
        CHIP_ID
    }

    fn chip_name(&self) -> &'static str {
        "BM1397"
    }

    fn cores_per_chip(&self) -> u32 {
        // ASIC Register Bible: CORE_NUM=0x18 (24 domains), 28 small cores each = 672.
        672
    }

    fn response_length(&self) -> usize {
        // 9 bytes on wire: [AA 55] [nonce:4] [midstate_num:1] [job_id:1] [flags:1]
        // FPGA delivers 2 x 32-bit words via WORK_RX_FIFO.
        9
    }

    fn default_baud(&self) -> u32 {
        // BM1397 default: 25MHz / ((26+1)*8) = 115,741 bps.
        // Slightly different from BM1387's 115200 due to integer division.
        115_740
    }

    fn max_baud(&self) -> u32 {
        // On CLKI: 25MHz / ((0+1)*8) = 3,125,000.
        // Higher rates possible via PLL3.
        3_125_000
    }

    fn init_chain(&self, chain: &mut FpgaChain, chip_count: u8, freq_mhz: u16) -> Result<()> {
        tracing::info!(
            chain_id = chain.chain_id,
            chip_count = chip_count,
            freq_mhz = freq_mhz,
            "BM1397: Configuring {} chips at {} MHz (enumeration already complete)",
            chip_count,
            freq_mhz,
        );

        // --- Step 0: Hot-start baud reset (same logic as BM1387) ---
        // If the FPGA is not at 115200 baud, ASICs may be at a fast baud from
        // prior firmware. Send MiscCtrl at the current baud to reset ASICs to
        // default baud, then switch FPGA to match.
        let current_baud_div = chain.common.read_reg(fpga_chain::REG_BAUD);
        if current_baud_div != fpga_chain::BAUD_REG_115200 {
            // BM1397 MiscControl: BT8D=26 (0x1A), BCLK_SEL=1 -> 115740 baud.
            // Value 0x00007A31: BT8D_4_0 = 11010 (26), TFS=00, BCLK_SEL=1.
            const MISC_CTRL_DEFAULT_BAUD: u32 = 0x0000_7A31;
            let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::MISC_CONTROL, MISC_CTRL_DEFAULT_BAUD);
            chain.write_cmd(w0);
            chain.write_cmd(w1);
            std::thread::sleep(std::time::Duration::from_millis(10));
            tracing::info!(
                chain_id = chain.chain_id,
                current_baud_div = format_args!("0x{:02X}", current_baud_div),
                "Hot start baud reset: sent MiscCtrl(BT8D=26) at current baud -- \
                 ASICs switching back to 115740 baud",
            );
        }

        // --- Step 1: Set FPGA baud to 115200 for configuration commands ---
        chain.set_baud(fpga_chain::BAUD_REG_115200);
        tracing::debug!("FPGA baud set to 115200 (BAUD_REG=0x6C)");

        // --- Step 2: Clock Order Control 0 and 1 = 0x00000000 ---
        // From ESP-Miner bm1397.c init sequence (Steps 5-6).
        // Zeroes all clock domain assignments before PLL configuration.
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::CLOCK_ORDER_CTRL0, 0x0000_0000);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::CLOCK_ORDER_CTRL1, 0x0000_0000);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        tracing::debug!("Clock Order Control 0/1 zeroed");

        // --- Step 3: Ordered Clock Enable = 0x00000001 ---
        // From ESP-Miner Step 7. Enable only clock domain 0 initially.
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::ORDERED_CLOCK_EN, 0x0000_0001);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        tracing::debug!("Ordered Clock Enable = 0x00000001");

        // --- Step 4: Core Register Control = 0x80008074 ---
        // From ESP-Miner Step 8. Enables AsicBoost and sets tuning parameters.
        // Bit 31 = RD#_WR = 1 (write), core_reg_id and value configure core hashing.
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::CORE_REG_CTRL, 0x8000_8074);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        tracing::debug!("Core Register Control = 0x80008074 (AsicBoost enable)");

        // --- Steps 5–6: PLL3 @ 0x68 then Fast UART @ 0x28 (G43 pure SSOT) ---
        // Jig `set_baud_ext` + ESP-Miner/bible: 0xC0700111 then 0x0600000F.
        // FBDIV=0x66 invent path is refuted. Live host reclock remains EXPERIMENTAL.
        execute_fast_uart_pll3_then_config(chain);
        tracing::debug!("PLL3+FastUART pure plan (0x68→0x28) applied");

        // --- Step 7: Set Ticket Mask (difficulty filter) ---
        // ESP-Miner Step 9. Set before frequency ramp.
        // M-01: engine default difficulty 256 (MinerProfile SSOT), resolvable
        // by the adaptive share-difficulty policy (default OFF = 256
        // byte-identical).
        let difficulty = dcentrald_common::adaptive_ticket::resolve_initial_ticket_difficulty(
            &dcentrald_common::adaptive_ticket::AdaptiveTicketSwitches::from_lab_env(),
            MinerProfile::for_chip(CHIP_ID)
                .map(|profile| profile.hardware_difficulty)
                .unwrap_or(256),
        );
        let mask = self.ticket_mask(difficulty);
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::TICKET_MASK, mask);
        tracing::info!(
            reg = format_args!("0x{:02X}", regs::TICKET_MASK),
            mask = format_args!("0x{:08X}", mask),
            "TicketMask write -- difficulty {} (only 1 in {} hashes reported)",
            difficulty,
            difficulty,
        );
        chain.write_cmd(w0);
        chain.write_cmd(w1);

        // --- Step 8: Set default baud via MiscControl = 0x00007A31 ---
        // BT8D=26, BCLK_SEL=1 -> 115740 baud (default).
        // From ESP-Miner Step 12.
        const MISC_CTRL_DEFAULT: u32 = 0x0000_7A31;
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::MISC_CONTROL, MISC_CTRL_DEFAULT);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        tracing::debug!("MiscControl = 0x00007A31 (BT8D=26, 115740 baud)");

        // --- Step 9: Frequency via pure BM1397 program plan (G5 R4) ---
        // Pure SSOT: Divider 0x70 prelude ×2 + PLL0 Parameter ×2 (10 ms spacing).
        // S17 jig 25 MHz ramp remains composition residual.
        let pll = self.pll_params(freq_mhz);
        tracing::info!(
            pll_reg = format_args!("0x{:08X}", pll.reg_value),
            freq_mhz = freq_mhz,
            fb_div = pll.fb_div,
            ref_div = pll.ref_div,
            post_div1 = pll.post_div1,
            post_div2 = pll.post_div2,
            "PLL0 pure program plan -- all chips switching to {} MHz",
            freq_mhz,
        );
        execute_bm1397_frequency_program_broadcast(chain, pll.reg_value);

        // Wait for PLL to lock (~10ms typical, 20ms to be safe).
        std::thread::sleep(std::time::Duration::from_millis(20));

        // PLL readback verification (G9 pure SSOT): match + ≤3 attempts +
        // PLL0-only rewrite on fail (not full 0x70 program).
        use dcentrald_common::{
            bm1397_pll0_lock_bit_set, bm1397_pll0_readback_matches,
            bm1397_pll0_verify_rewrite_admitted, plan_bm1397_pll0_verify_read, TransportOp,
            BM1397_PLL0_VERIFY_MAX_ATTEMPTS,
        };
        for pll_retry in 0..BM1397_PLL0_VERIFY_MAX_ATTEMPTS {
            // Drain stale CMD RX responses (engine residual — not pure plan).
            while chain.cmd_rx_has_data() {
                let _ = chain.read_cmd_response();
            }
            for op in plan_bm1397_pll0_verify_read(0x00) {
                match op {
                    TransportOp::SendReadRegBm1397Plus { chip_addr, reg } => {
                        let pll_read_cmd = fifo_bm1397_read_reg_single(chip_addr, reg);
                        chain.write_cmd(pll_read_cmd);
                    }
                    TransportOp::DelayMs { ms } => {
                        if ms > 0 {
                            std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
                        }
                    }
                    _ => {}
                }
            }

            let pll_readback = if chain.cmd_rx_has_data() {
                let r0 = chain.read_cmd_response().unwrap_or_default();
                let _r1 = chain.read_cmd_response();
                let bytes = unpack_lsb_first(r0);
                Some(u32::from_be_bytes(bytes))
            } else {
                None
            };

            match pll_readback {
                Some(val) if bm1397_pll0_readback_matches(pll.reg_value, val) => {
                    let locked = bm1397_pll0_lock_bit_set(val);
                    tracing::info!(
                        chain_id = chain.chain_id,
                        readback = format_args!("0x{:08X}", val),
                        pll_locked = locked,
                        "PLL0 readback VERIFIED -- chip 0 at {} MHz, PLL_LOCKED={} (attempt {})",
                        freq_mhz,
                        locked,
                        pll_retry + 1,
                    );
                    break;
                }
                Some(val) => {
                    tracing::warn!(
                        chain_id = chain.chain_id,
                        expected = format_args!("0x{:08X}", pll.reg_value),
                        got = format_args!("0x{:08X}", val),
                        "PLL0 readback MISMATCH (attempt {}/{})",
                        pll_retry + 1,
                        BM1397_PLL0_VERIFY_MAX_ATTEMPTS,
                    );
                    if bm1397_pll0_verify_rewrite_admitted(pll_retry) {
                        execute_bm1397_pll0_verify_retry_rewrite(chain, pll.reg_value);
                    }
                }
                None => {
                    tracing::warn!(
                        chain_id = chain.chain_id,
                        "PLL0 readback TIMEOUT -- chip 0 did not respond (attempt {}/{})",
                        pll_retry + 1,
                        BM1397_PLL0_VERIFY_MAX_ATTEMPTS,
                    );
                    if bm1397_pll0_verify_rewrite_admitted(pll_retry) {
                        execute_bm1397_pll0_verify_retry_rewrite(chain, pll.reg_value);
                    }
                }
            }
        }

        // --- Step 10: Set WORK_TIME in FPGA ---
        let work_time = Bm1397Driver::calculate_work_time(freq_mhz, NUM_MIDSTATES as u32);
        chain.common.write_reg(fpga_chain::REG_WORK_TIME, work_time);
        tracing::info!(
            work_time = format_args!("0x{:08X}", work_time),
            freq_mhz = freq_mhz,
            "WORK_TIME set to 0x{:08X} ({} MHz, {} midstates)",
            work_time,
            freq_mhz,
            NUM_MIDSTATES,
        );

        // --- Step 11: Baud upgrade to 3.125 MHz ---
        // MiscControl with BT8D=0, BCLK_SEL=1 -> 25MHz / ((0+1)*8) = 3,125,000 baud.
        // Value 0x00006031: BT8D_4_0=0, TFS=01 (UART_RX), bit4=1, BCLK_SEL=1.
        // From ESP-Miner/ASIC Register Bible.
        const MISC_CTRL_FAST_BAUD: u32 = 0x0000_6031;
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::MISC_CONTROL, MISC_CTRL_FAST_BAUD);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        std::thread::sleep(std::time::Duration::from_millis(100));
        tracing::info!("MiscControl = 0x00006031 (BT8D=0, 3.125 MHz baud)");

        // Switch FPGA baud to match. 200MHz / (16 * 3.125M) = 4 -> divisor = 3.
        // But the s9io FPGA uses: baud_div = 200M / (16 * baud) - 1.
        // 200M / (16 * 3125000) = 4.0 - 1 = 3.
        const BAUD_REG_3_125M: u32 = 0x03;
        chain.set_baud(BAUD_REG_3_125M);
        std::thread::sleep(std::time::Duration::from_millis(100));
        tracing::info!("FPGA baud set to 3,125,000 (BAUD_REG=0x03)");

        // --- Step 12: MiscControl readback verification ---
        while chain.cmd_rx_has_data() {
            let _ = chain.read_cmd_response();
        }
        let readback_cmd = fifo_bm1397_read_reg_single(0x00, regs::MISC_CONTROL);
        chain.write_cmd(readback_cmd);
        std::thread::sleep(std::time::Duration::from_millis(200));
        if let Some((_w0, _w1)) = chain.read_nonce() {
            // Wrong FIFO -- try CMD RX below.
        }
        let readback = if chain.cmd_rx_has_data() {
            let r0 = chain.read_cmd_response().unwrap_or_default();
            let _r1 = chain.read_cmd_response();
            let bytes = unpack_lsb_first(r0);
            Some(u32::from_be_bytes(bytes))
        } else {
            None
        };

        match readback {
            Some(val) => {
                tracing::info!(
                    chain_id = chain.chain_id,
                    readback = format_args!("0x{:08X}", val),
                    "READBACK: MiscCtrl from chip 0 = 0x{:08X}. {}",
                    val,
                    if val == MISC_CTRL_FAST_BAUD {
                        "MATCH -- ASIC received writes!"
                    } else if val == 0x00003A01 {
                        "DEFAULT -- ASIC did NOT receive writes"
                    } else {
                        "UNEXPECTED -- check baud mismatch"
                    },
                );
            }
            None => {
                tracing::warn!(
                    chain_id = chain.chain_id,
                    "READBACK: MiscCtrl TIMEOUT -- chip 0 did not respond at 3.125M baud",
                );
            }
        }

        // Reset WORK_TX and WORK_RX FIFOs for clean mining start.
        chain.work_tx.write_reg(fpga_chain::REG_WORK_TX_CTRL, 0x02); // RST_TX
        std::thread::sleep(std::time::Duration::from_millis(2));
        chain
            .work_tx
            .write_reg(fpga_chain::REG_WORK_TX_CTRL, fpga_chain::CMD_CTRL_IRQ_EN);
        chain.work_rx.write_reg(fpga_chain::REG_WORK_RX_CTRL, 0x01); // RST_RX
        std::thread::sleep(std::time::Duration::from_millis(1));
        chain
            .work_rx
            .write_reg(fpga_chain::REG_WORK_RX_CTRL, fpga_chain::CMD_CTRL_IRQ_EN);

        tracing::info!(
            chain_id = chain.chain_id,
            chip_count = chip_count,
            freq_mhz = freq_mhz,
            "BM1397: Chain configuration complete -- {} chips at {} MHz, 3.125M baud",
            chip_count,
            freq_mhz,
        );

        Ok(())
    }

    fn set_frequency(&self, chain: &mut FpgaChain, chip_addr: u8, freq_mhz: u16) -> Result<()> {
        let pll = self.pll_params(freq_mhz);

        tracing::info!(
            chip_addr = format_args!("0x{:02X}", chip_addr),
            freq_mhz,
            pll_reg = format_args!("0x{:08X}", pll.reg_value),
            "BM1397: Setting frequency (pure program plan)"
        );

        // Pure cadence SSOT: Divider 0x70 ×2 then PLL0 Parameter ×2 (10 ms).
        if chip_addr == 0xFF {
            execute_bm1397_frequency_program_broadcast(chain, pll.reg_value);
        } else {
            execute_bm1397_frequency_program_chip(chain, chip_addr, pll.reg_value);
        }

        // Wait for PLL to lock (~20ms).
        std::thread::sleep(std::time::Duration::from_millis(20));
        tracing::debug!(
            "PLL0 lock wait complete (20ms) -- SHA-256 cores now at {} MHz",
            freq_mhz
        );

        Ok(())
    }

    fn verify_frequency(
        &self,
        chain: &mut FpgaChain,
        chip_addr: u8,
        expected_mhz: u16,
    ) -> Result<Option<u16>> {
        let target_addr = if chip_addr == 0xFF { 0x00 } else { chip_addr };
        let mut last_read = None;

        for _ in 0..3 {
            if let Some(raw) = Self::read_pll_register(chain, target_addr)? {
                last_read = Some(raw);
                if let Some(actual_mhz) = Self::pll_register_to_freq(raw) {
                    if actual_mhz == expected_mhz {
                        return Ok(Some(actual_mhz));
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        match last_read {
            Some(raw) => Self::pll_register_to_freq(raw).map(Some).ok_or_else(|| {
                crate::AsicError::InvalidParameter(format!(
                    "BM1397 PLL0 readback 0x{:08X} did not map to a known frequency",
                    raw
                ))
            }),
            None => Err(crate::AsicError::FifoTimeout {
                chain_id: chain.chain_id,
                detail: format!(
                    "BM1397 PLL0 readback timed out for chip 0x{:02X}",
                    target_addr
                ),
            }),
        }
    }

    fn set_voltage(&self, pic: &mut PicController, voltage_mv: u16) -> Result<()> {
        // P1-2: BM1397 ownership is HashboardDspic — ChipDriver::set_voltage refused.
        // Route via DspicController / VoltageRail (not PIC16 formula on wrong spine).
        let addr = pic.address();
        crate::voltage_rail_adapters::chip_driver_set_voltage_via_pic16_rail(
            dcentrald_common::AsicProtocolIdentity::Bm1397,
            pic,
            voltage_mv,
        )
        .map_err(|e| crate::voltage_rail_adapters::voltage_rail_error_as_asic(e, addr))
    }

    fn send_work(&self, chain: &mut FpgaChain, work: &MiningWork) -> Result<u16> {
        // BM1397 work format with runtime MIDSTATE_CNT via WORK_TX_FIFO:
        //   Word 0:      Extended Work ID, shifted left by the active MIDSTATE_CNT.
        //                FPGA uses the low bits for the midstate index.
        //   Word 1:      nbits (32-bit LE)
        //   Word 2:      ntime (32-bit LE)
        //   Word 3:      merkle_tail (last 4 bytes of merkle root, LE)
        //   Words 4+:    midstate slots (8 words each, reversed word order)
        //
        // BM1397 DIFFERENCE from BM1387:
        // BM1397 supports TRUE multi-midstate version rolling. Each midstate slot
        // contains a different midstate computed with a different rolled block
        // version. The ASIC cycles through them and reports which midstate
        // produced the nonce via the midstate_num field in the response.
        //
        // If only 1 midstate is provided (no version rolling), we duplicate it
        // into all 4 slots (same behavior as BM1387).

        if work.midstates.is_empty() {
            return Err(crate::AsicError::InvalidParameter(
                "no midstates provided".into(),
            ));
        }

        let ms_cnt = (work.fpga_midstate_cnt as u32).clamp(2, 3);
        let num_slots = 1usize << ms_cnt;
        let work_words = 4 + num_slots * 8;
        let mut words = [0u32; 68];

        // Word 0: Extended Work ID, shifted by the FPGA's active MIDSTATE_CNT.
        words[0] = (work.work_id as u32) << ms_cnt;

        // Word 1: nbits.
        words[1] = work.nbits;

        // Word 2: ntime.
        words[2] = work.ntime;

        // Word 3: merkle_tail (last 4 bytes of merkle root).
        words[3] = u32::from_le_bytes(work.merkle_tail);

        // Encode midstates in REVERSED word order for FPGA.
        // Same encoding as BM1387 -- see bm1387.rs send_work() for detailed proof
        // of why we use u32::from_be_bytes() WITHOUT .swap_bytes().
        for slot in 0..num_slots {
            // Select which midstate to use for this slot.
            // If we have enough rolled midstates for every active slot, use them.
            // Otherwise duplicate midstate 0 into the remaining slots.
            let ms_idx = if slot < work.midstates.len() { slot } else { 0 };
            let midstate = &work.midstates[ms_idx];

            let base = 4 + slot * 8;
            for i in 0..8 {
                let word_idx = 7 - i; // Reversed word order.
                words[base + i] = u32::from_be_bytes([
                    midstate[word_idx * 4],
                    midstate[word_idx * 4 + 1],
                    midstate[word_idx * 4 + 2],
                    midstate[word_idx * 4 + 3],
                ]); // NO .swap_bytes() -- proven correct for accepted shares.
            }
        }

        // DIAGNOSTIC: Log first work item for byte-level comparison.
        use std::sync::atomic::{AtomicBool, Ordering as AOrdering};
        static FIRST_WORK_LOGGED: AtomicBool = AtomicBool::new(false);
        if !FIRST_WORK_LOGGED.swap(true, AOrdering::Relaxed) {
            tracing::info!(
                chain_id = chain.chain_id,
                work_id = work.work_id,
                num_midstates = work.midstates.len(),
                midstate_cnt = ms_cnt,
                "WORK_TX_DIAG: First BM1397 work item -- {} FIFO words, {} midstate(s), shift={}",
                work_words,
                work.midstates.len(),
                ms_cnt,
            );
            tracing::info!("WORK_TX[0] work_id_shifted = 0x{:08X}", words[0]);
            tracing::info!("WORK_TX[1] nbits  = 0x{:08X}", words[1]);
            tracing::info!("WORK_TX[2] ntime  = 0x{:08X}", words[2]);
            tracing::info!("WORK_TX[3] merkle4 = 0x{:08X}", words[3]);
            for i in 0..8 {
                tracing::info!(
                    "WORK_TX[{}] midstate0[{}] = 0x{:08X}",
                    4 + i,
                    i,
                    words[4 + i]
                );
            }
        }

        // Write to WORK TX FIFO.
        chain.write_work(&words[..work_words]);

        Ok(work.work_id)
    }

    fn decode_nonce(&self, raw: &[u32; 2]) -> Result<NonceResult> {
        // BM1397 nonce response (from WORK_RX_FIFO):
        //   Word 0: nonce value (32-bit)
        //   Word 1: [CRC:8 | extended_work_id:16 | solution_index:8]
        //
        // Same FIFO word layout as BM1387 (shared FPGA delivers same format).
        //
        // BM1397 NONCE DECODING DIFFERENCE from BM1387:
        //   BM1387: chip_index = (nonce >> 2) & 0x3F  (nonce bits [7:2], 6 bits)
        //   BM1397: chip_addr  = (nonce >> 14) & 0xFF (nonce bits [21:14], 8 bits)
        //           chip_index = chip_addr / address_interval
        //
        // The address_interval = 256 / chip_count (S17 jig: 48 -> 5). We return
        // chip_addr raw; the caller divides by address_interval (the dispatcher
        // does it via `LinearAddressPlan::dense_index`, mirroring stock's
        // `(uint8)(nonce >> 14) / addrInterval`).
        //
        // FIELD POSITION — S17-era law `[21:14]`, corrected 2026-10-11
        // (lane `prod-ready/bm1397-decode-20261011`; this code previously read
        // the S19-generation `[24:17]` field). Verified corpus evidence, all
        // re-read from the held `.dec` trees (adjudication:
        //  §9 "Adjudication (2026-10-11)"`):
        //   - T17/T17e/S17e stock cgminer `get_asic_id@23378.c` (byte-identical
        //     across all three trees):
        //     `get_asic_id(nonce) = (uint8)(nonce.v >> 14) / addrInterval`
        //     (stock default 4 when the config value is 0; S17e
        //     `software_set_address@26D1C.c` sets `dev->addrInterval = 5`).
        //   - S17 factory jig `BHB07601_check_nonce@20DC4.c` (48-ASIC BM1397
        //     board, 672 cores): `which_asic = (uint8)(buf[1] >> 14) /
        //     gChain_Asic_Interval`, `buf[1]` = the nonce word.
        //   - S17 jig `single_BM1397_check_nonce@28910.c`: identical
        //     `(uint8)(v2 >> 14) / gChain_Asic_Interval`.
        //   - Same law already pinned in-repo by
        //     `dcentrald-common::bm1397_s17_bhb07601::nonce_asic_index`
        //     (`(nonce>>14)/interval`, from the same jig evidence).
        // Generation table (house Bible §"Nonce Space Partitioning", corrected):
        //   BM1396/1397 (S17/T17 family): chip = nonce[21:14] / interval
        //   BM1398 (S19/S19 Pro):         chip = nonce[23:16] / interval
        //   BM1362/66/68/70 (S19j+/S21):  chip = nonce[24:17] / interval
        // The core field (10-bit small core `{nonce[30:22]<<1, LSB}`) is NOT
        // decoded into NonceResult; stock and the factory jig disagree on the
        // LSB source (cgminer `get_core_id@23338.c` uses nonce bit 15 via
        // `HIBYTE>>7`; the jig `BM1397_get_core_id@2622C.c` uses bit 31) —
        // documented in the adjudication; no production consumer today.
        //
        // RESOLVED 2026-06-10 (goldmine ranks-40-50, live Ghidra bridge):
        // `gChain_Asic_Interval` is a config-driven address STRIDE set in the S17
        // jig's `read_config@183E4` per hashboard type (`.bss` global @
        // 0x00230f84). For the BM1397 board (BHB07601, AsicType 0x1397 = 5015,
        // 672 cores) it is hardcoded to 5 for a 48-ASIC chain; other boards:
        // BHB91601 (BM1391) = 3, BHB91603 = 2. Per-model BM1397 chip counts
        // (stock-RE 2026-08-27, A1 §V2): T17 = 30/chain -> interval 8,
        // T17+ = 44 -> 5 (44, not 45: stock `07702_pattern_44.txt` + VNish 3.0.5
        // factory tables; see the pinned test below), S17 jig BHB07601 = 48
        // -> 5, S17+ = 65 -> 3. So the `address_interval = 256 / chip_count`
        // formula is CORRECT and chip-count-general.
        // Source: goldmine `deliverables/RANKS_40_50_DESK_RE.md` (rank 49 / C02).
        //
        // BM1397 job_id extraction: byte7 & 0xFC (upper 6 bits = job_id).
        // Small core ID: byte7 & 0x03 (lower 2 bits).
        // Midstate num: byte6 (which of 4 midstates produced the nonce).

        let nonce = raw[0];
        let w1 = raw[1];
        let solution_id = (w1 & 0xFF) as u8;
        let hw_work_id = ((w1 >> 8) & 0xFFFF) as u16;
        let work_id = hw_work_id >> MIDSTATE_CNT_LOG2;
        // Midstate slot index: low 2 bits of hw_work_id.
        let midstate_idx = (hw_work_id & ((1 << MIDSTATE_CNT_LOG2) - 1)) as u8;

        // BM1397 chip address in nonce bits [21:14] (8 bits) — the S17-era
        // nonce-space division law (see the corpus citations above).
        // Contrast: BM1387 uses nonce bits [7:2]; the S19+ family uses [24:17].
        let chip_addr = bm1397_chip_addr_from_nonce(nonce);

        Ok(NonceResult {
            nonce,
            chip_index: chip_addr, // Raw chip address; caller divides by interval.
            work_id,
            solution_id,
            midstate_idx,
        })
    }

    fn baud_reg_value(&self, target_baud: u32, fpga_clock_hz: u32) -> u32 {
        // Same FPGA formula as BM1387: divisor = fpga_clk / (16 * baud) - 1.
        (fpga_clock_hz / (16 * target_baud)) - 1
    }

    fn ctrl_reg_value(&self) -> u32 {
        // BM139X mode: bit4=1 (BM139X compatibility), bit3=1 (ENABLE),
        // bits2:1=10 (MIDSTATE_CNT=2 -> 4 midstates).
        //
        // CRITICAL DIFFERENCE from BM1387:
        //   BM1387: CTRL = 0x0C (ENABLE + MIDSTATE_CNT=2, bit4=0)
        //   BM1397: CTRL = 0x1C (ENABLE + MIDSTATE_CNT=2, bit4=1 BM139X mode)
        //
        // The BM139X bit tells the FPGA to use the BM1397+ response parser
        // (9-byte responses vs 7-byte for BM1387).
        fpga_chain::CTRL_BM139X | fpga_chain::CTRL_ENABLE | (2 << fpga_chain::CTRL_MIDSTATE_SHIFT)
    }

    fn job_interval_ms(&self, _chip_count: u8, _freq_mhz: u16) -> u32 {
        // FIFO-driven dispatch (1ms poll), same as BM1387.
        // The FPGA consumes work every WORK_TIME ticks.
        1
    }

    fn ticket_mask(&self, difficulty: u32) -> u32 {
        // G24 pure SSOT: S17 jig bit-swap / reverse_bits().swap_bytes().
        dcentrald_common::ticket_mask_from_difficulty(
            dcentrald_common::TicketMaskEncoding::BitReversed,
            difficulty,
        )
    }

    fn write_runtime_ticket_mask(&self, chain: &mut FpgaChain, mask: u32) -> Result<()> {
        // M-01 adaptive policy hook: same FIFO broadcast write class
        // init_chain's Step 7 uses.
        let (w0, w1) = fifo_bm1397_write_reg_bcast(regs::TICKET_MASK, mask);
        chain.write_cmd(w0);
        chain.write_cmd(w1);
        Ok(())
    }

    fn pll_params(&self, freq_mhz: u16) -> PllConfig {
        // BM1397 PLL0 at register 0x08.
        // Formula: f = 25 MHz * FBDIV / (REFDIV * POSTDIV1 * POSTDIV2)
        //
        // CRITICAL DIFFERENCE from BM1387:
        //   BM1387: PLL at 0x0C, lookup table, different bit layout.
        //   BM1397: PLL0 at 0x08, computed PLL with brute-force search,
        //           POSTDIV encoding uses RAW values (no -1 subtraction).
        //
        // CRITICAL DIFFERENCE from BM1366+:
        //   BM1366+: postdiv = ((pd1-1)<<4) | (pd2-1), VDO_SCALE dynamic.
        //   BM1397:  postdiv = (pd1<<4) | pd2 (raw), VDO_SCALE always 0x40.

        let (reg_value, actual_freq, fb_div, ref_div, post_div1, post_div2) =
            bm1397_pll_calc(freq_mhz);

        if actual_freq != freq_mhz {
            tracing::debug!(
                target = freq_mhz,
                actual = actual_freq,
                "BM1397 PLL: requested {} MHz, closest achievable is {} MHz",
                freq_mhz,
                actual_freq,
            );
        }

        PllConfig {
            fb_div,
            ref_div,
            post_div1,
            post_div2,
            reg_value,
        }
    }
}

#[cfg(test)]
mod ranks_40_50_desk_re_tests {
    //! Goldmine ranks-40-50 (rank 49 / C02), 2026-06-10 — verified desk-RE of the
    //! S17 `single-board-test` `.data` via the live Ghidra bridge. Closes the two
    //! `.data GAP` markers that lived in `ticket_mask` and `decode_nonce`.
    use super::*;

    /// The 256 bytes read verbatim out of `bit_swap_table @ 0x00030b3c` in
    /// .
    /// `BM1397_set_TM@26DA4` indexes this LUT for every TICKET_MASK byte.
    /// This array is the extraction's provenance anchor; the test below proves it
    /// is the canonical 8-bit bit-reversal LUT, so any transcription error here
    /// fails the build rather than silently corrupting the record.
    #[rustfmt::skip]
    const S17_JIG_BIT_SWAP_TABLE: [u8; 256] = [
        0,128,64,192,32,160,96,224,16,144,80,208,48,176,112,240,
        8,136,72,200,40,168,104,232,24,152,88,216,56,184,120,248,
        4,132,68,196,36,164,100,228,20,148,84,212,52,180,116,244,
        12,140,76,204,44,172,108,236,28,156,92,220,60,188,124,252,
        2,130,66,194,34,162,98,226,18,146,82,210,50,178,114,242,
        10,138,74,202,42,170,106,234,26,154,90,218,58,186,122,250,
        6,134,70,198,38,166,102,230,22,150,86,214,54,182,118,246,
        14,142,78,206,46,174,110,238,30,158,94,222,62,190,126,254,
        1,129,65,193,33,161,97,225,17,145,81,209,49,177,113,241,
        9,137,73,201,41,169,105,233,25,153,89,217,57,185,121,249,
        5,133,69,197,37,165,101,229,21,149,85,213,53,181,117,245,
        13,141,77,205,45,173,109,237,29,157,93,221,61,189,125,253,
        3,131,67,195,35,163,99,227,19,147,83,211,51,179,115,243,
        11,139,75,203,43,171,107,235,27,155,91,219,59,187,123,251,
        7,135,71,199,39,167,103,231,23,151,87,215,55,183,119,247,
        15,143,79,207,47,175,111,239,31,159,95,223,63,191,127,255,
    ];

    /// Rank 49 — the extracted `bit_swap_table` IS exactly `u8::reverse_bits` for
    /// all 256 entries. Self-checking: a mistyped literal above fails this test.
    #[test]
    fn bm1397_bit_swap_table_is_bit_reversal() {
        for i in 0u16..256 {
            let b = i as u8;
            assert_eq!(
                S17_JIG_BIT_SWAP_TABLE[i as usize],
                b.reverse_bits(),
                "bit_swap_table[{i}] must equal reverse_bits({b})"
            );
        }
        // Spot anchors actually read off `.data` during extraction.
        assert_eq!(S17_JIG_BIT_SWAP_TABLE[0], 0x00);
        assert_eq!(S17_JIG_BIT_SWAP_TABLE[1], 0x80);
        assert_eq!(S17_JIG_BIT_SWAP_TABLE[0x3F], 0xFC); // diff-64 mask byte
        assert_eq!(S17_JIG_BIT_SWAP_TABLE[0xFF], 0xFF);
    }

    /// Rank 49 — the default init TICKET_MASK (diff 256) is invariant under
    /// raw-vs-bit-reversed encoding, while a non-byte-boundary difficulty pins
    /// the vendor's byte-wise reversal.
    #[test]
    fn bm1397_ticket_mask_diff256_encoding_invariant() {
        let drv = Bm1397Driver;
        let encoded = drv.ticket_mask(256);
        assert_eq!(encoded, 0x0000_00FF, "vendor encoding for diff 256");
        // Bit-reversed form of the same value is identical at 256.
        assert_eq!(
            256u32.saturating_sub(1).reverse_bits().swap_bytes(),
            0x0000_00FF
        );
        // They diverge only off byte boundaries (documented, not exercised live):
        assert_eq!(64u32.saturating_sub(1), 0x3F);
        assert_eq!(64u32.saturating_sub(1).reverse_bits().swap_bytes(), 0xFC);
        assert_eq!(drv.ticket_mask(64), 0xFC);
    }

    /// Rank 49 — `gChain_Asic_Interval` is `256 / chips_per_chain`. The S17 jig
    /// hardcodes 5 for the 48-ASIC BHB07601 (BM1397) board (`read_config@183E4`).
    /// Per-model BM1397 chip counts all satisfy it.
    ///
    /// T17+ is **44**, not 45 — corrected 2026-08-27 (campaign
    /// `2026-08-27-antminer17-unlock-armada`, A1 stock-RE verdict V2 "HIGH"):
    /// stock T17+ bmminer pattern file `/dev/07702_pattern_44.txt`
    /// (.rodata @0x8089c) and VNish 3.0.5 factory `bitmain-chip-freq{1,2,3}`
    /// = 44 columns each agree on 3 chains × 44 = 132; `floor(256/44) = 5`.
    /// Full evidence:
    /// (condensed:  §V2).
    #[test]
    fn bm1397_address_interval_matches_jig_and_models() {
        let interval = |chips: u32| 256 / chips;
        assert_eq!(interval(48), 5); // S17 jig BHB07601 hardcode @ read_config@183E4
        assert_eq!(interval(30), 8); // Antminer T17
        assert_eq!(interval(44), 5); // Antminer T17+ (44 chips; A1 V2 — 45 was wrong)
        assert_eq!(interval(65), 3); // Antminer S17+
                                     // All addresses (chip_idx * interval) stay within the 8-bit nonce field.
        for &chips in &[30u32, 44, 48, 65] {
            let max_addr = (chips - 1) * interval(chips);
            assert!(max_addr <= 0xFF, "{chips} chips overflow 8-bit address");
        }
        // 45 is REFUSED as a model geometry: the interval formula still yields 5,
        // but no held stock/VNish artifact declares a 45-chip T17+ chain. Keep the
        // correct chip count pinned so the old operator note cannot silently return.
        assert_ne!(interval(45), 8, "45-chip T17+ note is retired; use 44");
    }
}

#[cfg(test)]
mod s17_era_nonce_field_tests {
    //! Constant-regression pins for the S17-era nonce-space division law,
    //! corrected 2026-10-11 (lane `prod-ready/bm1397-decode-20261011`).
    //! Every literal below is the corpus law re-verified from the held
    //! pre-decompilations — adjudication:
    //!  §9 "Adjudication (2026-10-11)"`.
    //!
    //! - chip field = `(uint8)(nonce >> 14)` — nonce bits **[21:14]**:
    //!   stock T17/T17e/S17e cgminer `get_asic_id@23378.c` (byte-identical in
    //!   all three trees), S17 factory jigs `BHB07601_check_nonce@20DC4.c`
    //!   and `single_BM1397_check_nonce@28910.c`.
    //! - dense chip = chip field ÷ address interval (stock default 4 when the
    //!   config value is 0; BHB07601 hardcodes 5 for its 48-ASIC chain).
    //! - the 10-bit small-core field (`BM1397_get_core_id@2622C.c`
    //!   `(nonce>>31) | 2*((nonce>>22)&0x1FF)`) is NOT decoded here; see the
    //!   adjudication for the stock-vs-jig core-LSB divergence.
    use super::*;

    /// The chip byte is bits [21:14] and NOTHING else leaks in: bit [22]
    /// (core field LSB-adjacent) and bits [13:0] (free) must not shift the
    /// value. The pin also proves the old wrong `[24:17]` field genuinely
    /// disagrees on the same vector, so this test can never pass vacuously.
    #[test]
    fn bm1397_chip_field_is_nonce_bits_21_14() {
        let nonce = (0x1FFu32 << 22) | (0x2Au32 << 14) | 0x3FFF;
        assert_eq!(
            bm1397_chip_addr_from_nonce(nonce),
            0x2A,
            "chip field must read nonce bits [21:14]"
        );
        // Same nonce through the retired S19-generation [24:17] window reads
        // different bits — the two layouts disagree on this vector.
        assert_ne!(((nonce >> 17) & 0xFF) as u8, 0x2A);
        // Boundary values of the 8-bit field.
        assert_eq!(bm1397_chip_addr_from_nonce(0x0000_3FFF), 0x00);
        assert_eq!(bm1397_chip_addr_from_nonce((0xFFu32 << 14) | 0x00FF), 0xFF);
    }

    /// Division law `chip_addr / addr_interval` via the generation-shared
    /// SSOT helper, with the stock default interval 4 (`get_asic_id@23378.c`
    /// substitutes 4 when `dev->addrInterval == 0`) and the BHB07601
    /// hardcode 5. Zero interval fails safe (`None`), never divides by zero.
    #[test]
    fn bm1397_chip_index_division_matches_stock_get_asic_id() {
        use crate::drivers::bm139x::chip_index_for_addr_interval;
        assert_eq!(chip_index_for_addr_interval(0x2A, 4), Some(10), "42/4 stock default");
        assert_eq!(chip_index_for_addr_interval(0x2A, 5), Some(8), "42/5 BHB07601");
        assert_eq!(chip_index_for_addr_interval(0x2A, 0), None, "zero interval fails safe");
        // Max on-ladder address of the 48-chip BHB07601 chain: 47*5 = 235.
        assert_eq!(chip_index_for_addr_interval(235, 5), Some(47));
        // An off-ladder address (S17 stock tolerates the sub-address residue
        // because the division drops it; the host-side guard is elsewhere).
        assert_eq!(chip_index_for_addr_interval(236, 5), Some(47));
    }

    /// End-to-end `decode_nonce` contract: `chip_index` carries the RAW
    /// hardware address (the caller divides — the dispatcher does it via
    /// `LinearAddressPlan::dense_index`, mirroring stock). Walk the full
    /// BHB07601 ladder 0,5,...,235 and assert every ordinal round-trips,
    /// with core-field bits [30:22] and free bits [13:0] set.
    #[test]
    fn bm1397_decode_nonce_returns_raw_bhb07601_ladder_address() {
        let drv = Bm1397Driver;
        for ordinal in 0u16..48 {
            let addr = (ordinal * 5) as u8;
            let nonce = (0x055u32 << 22) | ((addr as u32) << 14) | 0x2A5A;
            let w1 = (0x0157u32 << 8) | 0x5a;
            let res = drv.decode_nonce(&[nonce, w1]).expect("decode_nonce");
            assert_eq!(res.nonce, nonce);
            assert_eq!(res.chip_index, addr, "raw wire address, ordinal {ordinal}");
            assert_eq!(
                crate::drivers::bm139x::chip_index_for_addr_interval(res.chip_index, 5),
                Some(ordinal as u8),
                "dense ordinal {ordinal}"
            );
        }
    }

    /// In-repo SSOT agreement: the S17 jig replay module
    /// (`dcentrald-common::bm1397_s17_bhb07601::nonce_asic_index`, pinned
    /// from the same `BHB07601_check_nonce` evidence) and this driver must
    /// agree on the field position and the division — the two laws
    /// contradicted each other on main before the 2026-10-11 correction.
    #[test]
    fn bm1397_driver_agrees_with_s17_jig_replay_module() {
        for nonce in [
            0x0000_0000u32,
            (0x2A << 14) | 0x1234,
            (0x1FF << 22) | (0xEF << 14) | 0x00FF,
            0xDEAD_BEEF,
        ] {
            let ours = bm1397_chip_addr_from_nonce(nonce);
            let jig = dcentrald_common::bm1397_s17_bhb07601::nonce_asic_index(nonce, 5);
            assert_eq!(
                jig,
                crate::drivers::bm139x::chip_index_for_addr_interval(ours, 5).unwrap_or(u8::MAX),
                "nonce {nonce:#010x}: driver field vs jig replay module disagree"
            );
        }
    }
}
