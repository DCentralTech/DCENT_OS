//! Antminer T9+ (`am1-t9plus`) BM1387 9-chain × 18-chip + framed dsPIC33EP16GS202
//! native mining engine.
//!
//! Wires the pure held-byte framed dsPIC33EP16GS202 controller codec
//! (`dcentrald_common::am1_dspic_adapter`) into the BM1387 9-logical-chain
//! (3 physical hashboards × 3 chains × 18 BM1387 = 162 chips) FPGA mining loop.
//!
//! ## Hard safety invariants (fail-closed, never bypassed)
//!
//! 1. **Strict board admission:** delegates to [`am1_dspic_adapter::admit_board`]
//!    — ONLY `"am1-t9plus"` is admitted. `"am1-s9"`, `"am1-s9i"`, `"am1-s9j"` are
//!    refused with [`WrongBoardError::S9Pic16BareLaw`] because S9-class boards
//!    speak the bare PIC16 `55 AA 15 01` / `55 AA 16` dialect.
//! 2. **dsPIC firmware `0x86` refusal:** every active PIC group MUST pass
//!    [`Am1DsPicSession::read_firmware`] before any voltage or DC-DC enable.
//!    Firmware version `0x86` fails closed immediately and poisons energizing on
//!    that group (physical ICSP recovery required). Rail-cut (`enable_dc_dc(0)`)
//!    remains unconditionally permitted.
//! 3. **NACK 16-byte zero flush:** preserved inside [`Am1DsPicSession`] — after
//!    any I²C NACK or missing reply, 16 raw zero bytes are flushed before retry.
//! 4. **5-heartbeat stability gate & staged `+/-5` ramp:** voltage programming is
//!    refused until [`HEARTBEAT_TICKS_BEFORE_VOLTAGE`] (5) consecutive
//!    acknowledged heartbeats have completed; out-of-domain centivolt requests
//!    fail closed via [`pic_byte_from_centivolts`]; ramps step in `+/-5` PIC DAC
//!    increments via [`voltage_ramp_steps`].
//! 5. **Wire-boundary destructive/S9-bare guard:** [`GuardedT9PlusPicWire`]
//!    rejects any raw TX carrying destructive opcodes (`0x06` JUMP, `0x07` RESET,
//!    `0x14` SEND_DATA, `0x0B` ERASE) or S9 bare PIC16 frames.
//! 6. **Thermal & Home PWM-30 ceiling:** cooling PWM is strictly bounded by
//!    [`dcentrald_hal::fan::mode_fan_pwm_ceiling`] (30 PWM ceiling in Home/Quiet
//!    or unknown modes); over-temp (`>= dangerous_temp_c`) or fan loss triggers
//!    immediate DC-DC rail-cut on all 3 PIC groups and FPGA FIFO reset.
//!
//! ##  `main.rs` integration hook
//!
//! Wire `mod t9plus_bm1387_mining;` into `dcentrald/src/main.rs` once
//! `BoardDesc::am1_t9plus()` is promoted out of `CaptureFirst`, then dispatch
//! `t9plus_bm1387_mining::run_t9plus_mining(config, shutdown, Some(state_tx)).await`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Armed while a live `am1-t9plus` session has energized framed dsPIC groups.
static T9PLUS_CRASH_CUT_ARMED: AtomicBool = AtomicBool::new(false);

/// Best-effort panic-hook rail-cut backstop for `am1-t9plus`.
///
/// No-op unless a live `am1-t9plus` mining session armed it. Swallows errors
/// and never re-panics.
pub(crate) fn panic_teardown() {
    if !T9PLUS_CRASH_CUT_ARMED.swap(false, Ordering::SeqCst) {
        return;
    }
    let _ = dcentrald_hal::platform::zynq::safe_off_s9_hashboards();
}

use anyhow::{bail, ensure, Context, Result};
use dcentrald_api::MinerState;
use dcentrald_asic::drivers::bm1387::{Bm1387Driver, CHIP_ID as BM1387_CHIP_ID, WORK_WORDS};
use dcentrald_asic::drivers::{ChipDriver, MiningWork, NonceResult};
use dcentrald_common::am1_dspic_adapter::{
    admit_board, centivolts_from_pic_byte, chain_group, enable_chain_gate, heartbeat_chain_gate,
    pic_byte_from_centivolts, voltage_ramp_steps, Am1DsPicSession, PicWire, SessionError,
    WireFailure, WrongBoardError, DESTRUCTIVE_COMMAND_BYTES, FW_CORRUPTION_MARKER,
    HEARTBEAT_TICKS_BEFORE_VOLTAGE, NACK_FLUSH_BYTES, PREAMBLE, S9_PIC16_BARE_ENABLE_FRAME,
    S9_PIC16_BARE_HEARTBEAT_FRAME, STOCK_SWEEP_INTERVAL_MS, T9PLUS_CHAINS, T9PLUS_PIC_GROUPS,
};
use dcentrald_common::resolve_bm1387_pll;
use dcentrald_hal::fan::{mode_fan_pwm_ceiling, PWM_SAFETY_MAX};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// Exact canonical board target admitted by this engine.
pub const T9PLUS_BOARD_TARGET: &str = "am1-t9plus";

/// Exact per-logical-chain BM1387 chip count settled by held T9+ stock bytes
/// (`doTestBoard@16318` `real_asic_num = 18`, 9 logical chains = 3 × 54 = 162).
pub const T9PLUS_CHIPS_PER_CHAIN: u8 = 18;

/// Logical chains owned by one physical T9+ hashboard / dsPIC33EP group.
pub const T9PLUS_CHAINS_PER_GROUP: u8 = 3;

/// Total BM1387 ASICs across a full 3-board (9-logical-chain) T9+ unit.
pub const T9PLUS_TOTAL_CHIPS: u16 = (T9PLUS_CHAINS as u16) * (T9PLUS_CHIPS_PER_CHAIN as u16);

/// Conservative default operating frequency (MHz) for BM1387 T9+ bring-up.
pub const T9PLUS_DEFAULT_FREQ_MHZ: u16 = 500;

/// Safe BM1387 T9+ frequency ceiling (MHz).
pub const T9PLUS_MAX_FREQ_MHZ: u16 = 675;

/// Conservative default hashboard rail target in centivolts (8.60 V = 860 cV).
pub const T9PLUS_DEFAULT_VOLTAGE_CV: u16 = 860;

/// Conservative safe start centivolts for staged `+/-5` PIC ramp (8.30 V = 830 cV).
pub const T9PLUS_SAFE_RAMP_START_CV: u16 = 830;

/// Upper bound for dangerous-temp cutoff (°C).
pub const T9PLUS_MAX_DANGEROUS_TEMP_C: f32 = 90.0;

/// Minimum sane dangerous-temp cutoff (°C).
pub const T9PLUS_MIN_DANGEROUS_TEMP_C: f32 = 50.0;

/// Default midstate count for s9io/AM1 FPGA work format (`MIDSTATE_CNT = 2` -> 4 slots).
pub const T9PLUS_MIDSTATE_COUNT: u32 = 4;

/// Configuration for [`run_t9plus_mining`] and [`T9PlusMiner`].
///
/// Kept free of private `crate::` types so `main.rs` can map `DcentraldConfig`
/// into this struct cleanly during  dispatch integration.
#[derive(Debug, Clone)]
pub struct T9PlusMiningConfig {
    /// Declared board target (MUST be exact `"am1-t9plus"`).
    pub board_target: String,
    /// Active operating mode (`"home"`, `"quiet"`, `"standard"`, etc.).
    pub operating_mode: String,
    /// Target BM1387 PLL frequency in MHz.
    pub frequency_mhz: u16,
    /// Target hashboard voltage in centivolts (e.g. `860` = 8.60 V).
    pub target_voltage_cv: u16,
    /// Starting voltage in centivolts before stepping by `+/-5` PIC DAC steps.
    pub ramp_start_voltage_cv: u16,
    /// Configured minimum fan PWM floor (`>= 10`).
    pub fan_min_pwm: u8,
    /// Configured maximum fan PWM (strictly capped by [`mode_fan_pwm_ceiling`]).
    pub fan_max_pwm: u8,
    /// Thermal cutoff in °C (`50.0..=90.0`).
    pub dangerous_temp_c: f32,
    /// Heartbeat sweep interval (defaults to stock 10 s; shorter in tests).
    pub heartbeat_interval: Duration,
    /// Loop poll cadence for nonce & thermal checks.
    pub poll_interval: Duration,
    /// Optional explicit active chain mask (9 bits for chains `0..9`);
    /// `None` queries the FPGA bus for present chains.
    pub chain_mask_override: Option<u16>,
    /// Maximum loop iterations (`None` = run until shutdown/fault; `Some(n)` for deterministic tests).
    pub max_iterations: Option<u64>,
}

impl Default for T9PlusMiningConfig {
    fn default() -> Self {
        Self {
            board_target: T9PLUS_BOARD_TARGET.to_string(),
            operating_mode: "home".to_string(),
            frequency_mhz: T9PLUS_DEFAULT_FREQ_MHZ,
            target_voltage_cv: T9PLUS_DEFAULT_VOLTAGE_CV,
            ramp_start_voltage_cv: T9PLUS_SAFE_RAMP_START_CV,
            fan_min_pwm: 10,
            fan_max_pwm: PWM_SAFETY_MAX,
            dangerous_temp_c: 80.0,
            heartbeat_interval: Duration::from_millis(u64::from(STOCK_SWEEP_INTERVAL_MS)),
            poll_interval: Duration::from_millis(50),
            chain_mask_override: None,
            max_iterations: None,
        }
    }
}

impl T9PlusMiningConfig {
    /// Enforce board admission, voltage law bounds, frequency bounds, and
    /// thermal/fan safety ceilings before any hardware is touched.
    pub fn validate(&self) -> Result<ValidatedT9PlusPlan> {
        admit_t9plus_board(&self.board_target)?;
        ensure!(
            (100..=T9PLUS_MAX_FREQ_MHZ).contains(&self.frequency_mhz),
            "am1-t9plus frequency {} MHz outside safe BM1387 range 100..={}",
            self.frequency_mhz,
            T9PLUS_MAX_FREQ_MHZ
        );
        ensure!(
            self.dangerous_temp_c.is_finite()
                && (T9PLUS_MIN_DANGEROUS_TEMP_C..=T9PLUS_MAX_DANGEROUS_TEMP_C)
                    .contains(&self.dangerous_temp_c),
            "am1-t9plus dangerous_temp_c {} outside safe range {}..={}",
            self.dangerous_temp_c,
            T9PLUS_MIN_DANGEROUS_TEMP_C,
            T9PLUS_MAX_DANGEROUS_TEMP_C
        );
        ensure!(
            self.fan_min_pwm >= 10,
            "am1-t9plus fan_min_pwm {} violates minimum thermal floor (>= 10)",
            self.fan_min_pwm
        );

        let cooling_cap_pwm = t9plus_mode_cooling_cap_pwm(&self.operating_mode, self.fan_max_pwm);
        let fan_min_pwm = self.fan_min_pwm.min(cooling_cap_pwm);

        let start_pic_byte = pic_byte_from_centivolts(self.ramp_start_voltage_cv).map_err(|e| {
            anyhow::anyhow!(
                "am1-t9plus ramp_start_voltage_cv {} rejected by T9+ stock voltage law: {:?}",
                self.ramp_start_voltage_cv,
                e
            )
        })?;
        let target_pic_byte = pic_byte_from_centivolts(self.target_voltage_cv).map_err(|e| {
            anyhow::anyhow!(
                "am1-t9plus target_voltage_cv {} rejected by T9+ stock voltage law: {:?}",
                self.target_voltage_cv,
                e
            )
        })?;
        let ramp_pic_bytes = voltage_ramp_steps(start_pic_byte, target_pic_byte);
        let pll = resolve_bm1387_pll(self.frequency_mhz);
        let work_time =
            Bm1387Driver::calculate_work_time(pll.actual_freq_mhz, T9PLUS_MIDSTATE_COUNT);

        Ok(ValidatedT9PlusPlan {
            actual_freq_mhz: pll.actual_freq_mhz,
            pll_reg_value: pll.register_value,
            work_time,
            start_pic_byte,
            target_pic_byte,
            ramp_pic_bytes,
            fan_min_pwm,
            cooling_cap_pwm,
            dangerous_temp_c: self.dangerous_temp_c,
        })
    }
}

/// Pre-validated immutable startup plan computed before touching any PIC or FPGA.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedT9PlusPlan {
    pub actual_freq_mhz: u16,
    pub pll_reg_value: u32,
    pub work_time: u32,
    pub start_pic_byte: u8,
    pub target_pic_byte: u8,
    pub ramp_pic_bytes: Vec<u8>,
    pub fan_min_pwm: u8,
    pub cooling_cap_pwm: u8,
    pub dangerous_temp_c: f32,
}

/// Strict board admission wrapper around [`am1_dspic_adapter::admit_board`].
///
/// Explicitly fails closed on S9/S9i/S9j (`S9Pic16BareLaw`) and every target
/// other than `"am1-t9plus"`.
pub fn admit_t9plus_board(board_target: &str) -> Result<()> {
    match admit_board(board_target) {
        Ok(()) => Ok(()),
        Err(WrongBoardError::S9Pic16BareLaw) => bail!(
            "refusing framed dsPIC33EP T9+ engine on S9-class target {:?}: S9/S9i/S9j require the bare PIC16 law, never the T9+ framed adapter",
            board_target
        ),
        Err(WrongBoardError::UnsupportedTarget) => bail!(
            "refusing framed dsPIC33EP T9+ engine on unsupported board target {:?} (requires exact {:?})",
            board_target,
            T9PLUS_BOARD_TARGET
        ),
    }
}

/// Resolve the active cooling PWM cap for T9+ using the single-source HAL law.
///
/// Home/Quiet/Heating and unknown modes remain strictly capped at
/// [`PWM_SAFETY_MAX`] (30 PWM).
pub fn t9plus_mode_cooling_cap_pwm(operating_mode: &str, configured_max_pwm: u8) -> u8 {
    mode_fan_pwm_ceiling(operating_mode, configured_max_pwm)
}

/// Compute the BM1387 logical-chain linear address stride for T9+ (`18` chips).
///
/// Matches stock `set_address` interval `floor(256 / 18) = 14` (`0, 14, ..., 238`).
pub const fn t9plus_chip_address_interval(chips_per_chain: u8) -> u8 {
    if chips_per_chain == 0 {
        0
    } else {
        (256u16 / chips_per_chain as u16) as u8
    }
}

/// Return the 18-chip BM1387 wire-address ladder for one T9+ logical chain.
pub fn t9plus_chain_address_ladder() -> [u8; T9PLUS_CHIPS_PER_CHAIN as usize] {
    let stride = t9plus_chip_address_interval(T9PLUS_CHIPS_PER_CHAIN);
    let mut addrs = [0u8; T9PLUS_CHIPS_PER_CHAIN as usize];
    let mut i = 0usize;
    while i < T9PLUS_CHIPS_PER_CHAIN as usize {
        addrs[i] = (i as u8).wrapping_mul(stride);
        i += 1;
    }
    addrs
}

/// Validate a raw byte buffer before allowing it onto a T9+ dsPIC33EP bus.
///
/// Rejects:
/// - Bare S9 PIC16 enable (`55 AA 15 01`) or heartbeat (`55 AA 16`) frames.
/// - Framed commands carrying destructive opcodes (`0x06` JUMP, `0x07` RESET,
///   `0x14` SEND_DATA, `0x0B` ERASE).
/// - Anything other than either the exact 16-byte zero NACK flush or a valid
///   `55 AA <N> <cmd>` framed packet.
pub fn validate_t9plus_pic_tx(bytes: &[u8]) -> Result<(), WireFailure> {
    // Allow exact 16-byte zero NACK recovery flush.
    if bytes.len() == NACK_FLUSH_BYTES && bytes.iter().all(|&b| b == 0x00) {
        return Ok(());
    }
    // Explicitly reject S9 bare PIC16 frames.
    if bytes == S9_PIC16_BARE_ENABLE_FRAME || bytes == S9_PIC16_BARE_HEARTBEAT_FRAME {
        return Err(WireFailure::Nack);
    }
    // Framed T9+ packets MUST start with 55 AA N cmd ...
    if bytes.len() < 6 || bytes[0] != PREAMBLE[0] || bytes[1] != PREAMBLE[1] {
        return Err(WireFailure::Nack);
    }
    let cmd = bytes[3];
    if DESTRUCTIVE_COMMAND_BYTES.contains(&cmd) {
        return Err(WireFailure::Nack);
    }
    Ok(())
}

/// Transport guard wrapping any [`PicWire`] so destructive opcodes and bare S9
/// PIC16 frames are refused before reaching the underlying I²C/FPGA-IIC bus.
pub struct GuardedT9PlusPicWire<W: PicWire> {
    inner: W,
    group_id: u8,
    nack_flush_count: u64,
}

impl<W: PicWire> GuardedT9PlusPicWire<W> {
    pub fn new(group_id: u8, inner: W) -> Result<Self> {
        ensure!(
            group_id < T9PLUS_PIC_GROUPS,
            "invalid T9+ PIC group {} (must be < {})",
            group_id,
            T9PLUS_PIC_GROUPS
        );
        Ok(Self {
            inner,
            group_id,
            nack_flush_count: 0,
        })
    }

    pub fn group_id(&self) -> u8 {
        self.group_id
    }

    pub fn nack_flush_count(&self) -> u64 {
        self.nack_flush_count
    }

    pub fn inner(&self) -> &W {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }
}

impl<W: PicWire> PicWire for GuardedT9PlusPicWire<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), WireFailure> {
        validate_t9plus_pic_tx(bytes)?;
        if bytes.len() == NACK_FLUSH_BYTES && bytes.iter().all(|&b| b == 0x00) {
            self.nack_flush_count = self.nack_flush_count.saturating_add(1);
        }
        self.inner.write(bytes)
    }

    fn read(&mut self, len: usize) -> Result<Vec<u8>, WireFailure> {
        self.inner.read(len)
    }

    fn wait_ms(&mut self, ms: u32) {
        self.inner.wait_ms(ms);
    }
}

/// Thermal + tachometer snapshot read from the T9+ AM1 FPGA / sensor layer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct T9PlusThermalSample {
    /// Highest observed hashboard/chip temperature (°C), if readable.
    pub max_temp_c: Option<f32>,
    /// Observed fan tachometer speeds (RPM). All-zero while active triggers safety cut.
    pub fan_rpms: [u32; 2],
}

/// Hardware abstraction for the 9-logical-chain BM1387 AM1 FPGA fabric.
///
/// Isolates MMIO/UIO register operations so full deterministic replay and safety
/// fault tests run on host without `/dev/uio*`.
pub trait T9PlusFpgaBus: Send {
    /// Return logical chains (`0..9`) currently detected as plugged in.
    fn detect_present_chains(&mut self) -> Result<Vec<u8>>;

    /// Reset + enumerate BM1387 chips on one logical chain, returning
    /// `(chip_id, enumerated_chip_count)`.
    fn enumerate_bm1387_chain(&mut self, chain: u8) -> Result<(u16, u8)>;

    /// Program BM1387 PLL (`reg 0x0C`) and FPGA `WORK_TIME` for one chain.
    fn program_chain_pll_and_work_time(
        &mut self,
        chain: u8,
        pll_reg: u32,
        work_time: u32,
    ) -> Result<()>;

    /// Perform BM1387 open-core activation (`114` dummy works, clear `gate_block`).
    fn open_core_chain(&mut self, chain: u8) -> Result<u32>;

    /// Submit one formatted 36-word BM1387 work item to a logical chain's TX FIFO.
    fn write_work_words(&mut self, chain: u8, words: &[u32; WORK_WORDS]) -> Result<()>;

    /// Poll one raw 2-word BM1387 nonce response from a logical chain's RX FIFO.
    fn poll_nonce_raw(&mut self, chain: u8) -> Result<Option<[u32; 2]>>;

    /// Flush/reset TX & RX FIFOs across all chains (called on safe-off & faults).
    fn reset_all_work_fifos(&mut self) -> Result<()>;

    /// Set fan controller PWM (already clamped to `[fan_min_pwm, cooling_cap_pwm]`).
    fn set_fan_pwm(&mut self, pwm: u8) -> Result<()>;

    /// Read thermal sensors and fan tachometers.
    fn read_thermal_sample(&mut self) -> Result<T9PlusThermalSample>;
}

/// Format a [`MiningWork`] item into the exact 36-word BM1387 FPGA payload
/// (`MIDSTATE_CNT = 2`, 4 midstate slots, matching [`Bm1387Driver`]).
pub fn format_t9plus_bm1387_work(work: &MiningWork) -> [u32; WORK_WORDS] {
    let mut words = [0u32; WORK_WORDS];
    words[0] = u32::from(work.work_id) << 2; // MIDSTATE_CNT_LOG2 = 2
    words[1] = work.nbits;
    words[2] = work.ntime;
    words[3] = u32::from_le_bytes(work.merkle_tail);
    for slot in 0..4usize {
        let midstate = work
            .midstates
            .get(slot)
            .or_else(|| work.midstates.first())
            .copied()
            .unwrap_or([0u8; 32]);
        let base = 4 + slot * 8;
        for i in 0..8usize {
            let word_idx = 7 - i;
            words[base + i] = u32::from_be_bytes([
                midstate[word_idx * 4],
                midstate[word_idx * 4 + 1],
                midstate[word_idx * 4 + 2],
                midstate[word_idx * 4 + 3],
            ]);
        }
    }
    words
}

/// Summary of one completed (or fault-terminated) [`T9PlusMiner`] execution.
#[derive(Debug, Clone, PartialEq)]
pub struct T9PlusRunReport {
    /// Active logical chains brought up (`0..9`).
    pub active_chains: Vec<u8>,
    /// Active dsPIC33EP groups (`0..3`) admitted and energized.
    pub active_groups: Vec<u8>,
    /// Firmware versions read from each active group `(group, fw_byte)`.
    pub group_firmware_versions: Vec<(u8, u8)>,
    /// Per-chain enumerated BM1387 chip counts `(chain, count)`.
    pub chain_chip_counts: Vec<(u8, u8)>,
    /// Total 36-word work items dispatched.
    pub work_dispatched: u64,
    /// Total decoded BM1387 nonces collected.
    pub nonces_collected: u64,
    /// Total dsPIC heartbeat ticks acknowledged across all active groups.
    pub heartbeats_acked: u64,
    /// Whether fail-closed rail-cut teardown (`enable_dc_dc(0)` on all active groups) executed.
    pub rails_cut_on_exit: bool,
    /// Last commanded fan PWM.
    pub final_fan_pwm: u8,
}

/// Stateful T9+ BM1387 + framed dsPIC33EP miner orchestrator.
///
/// Owns 3 guarded [`Am1DsPicSession`] instances (one per physical hashboard /
/// PIC group `0..3`) and one [`T9PlusFpgaBus`] driving up to 9 logical chains.
pub struct T9PlusMiner<W: PicWire, F: T9PlusFpgaBus> {
    config: T9PlusMiningConfig,
    plan: ValidatedT9PlusPlan,
    pic_sessions: [Am1DsPicSession<GuardedT9PlusPicWire<W>>; T9PLUS_PIC_GROUPS as usize],
    fpga: F,
    driver: Bm1387Driver,
}

impl<W: PicWire, F: T9PlusFpgaBus> T9PlusMiner<W, F> {
    /// Construct a validated T9+ miner. Fails closed immediately if
    /// `board_target != "am1-t9plus"`, voltage is out of domain, or thermal/fan
    /// constraints are violated.
    pub fn new(
        config: T9PlusMiningConfig,
        pic_wires: [W; T9PLUS_PIC_GROUPS as usize],
        fpga: F,
    ) -> Result<Self> {
        let plan = config.validate()?;
        let [w0, w1, w2] = pic_wires;
        let pic_sessions = [
            Am1DsPicSession::new(GuardedT9PlusPicWire::new(0, w0)?),
            Am1DsPicSession::new(GuardedT9PlusPicWire::new(1, w1)?),
            Am1DsPicSession::new(GuardedT9PlusPicWire::new(2, w2)?),
        ];
        Ok(Self {
            config,
            plan,
            pic_sessions,
            fpga,
            driver: Bm1387Driver::new(),
        })
    }

    pub fn plan(&self) -> &ValidatedT9PlusPlan {
        &self.plan
    }

    /// Map detected logical chains (`0..9`) to deduplicated active dsPIC groups
    /// (`0..3`) using [`am1_dspic_adapter::chain_group`].
    fn resolve_active_groups(chains: &[u8]) -> Result<Vec<u8>> {
        let mut groups = Vec::new();
        for &chain in chains {
            let group = chain_group(chain).map_err(|e| {
                anyhow::anyhow!(
                    "am1-t9plus chain {} outside 9-chain T9+ topology: {:?}",
                    chain,
                    e
                )
            })?;
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
        groups.sort_unstable();
        Ok(groups)
    }

    /// Unconditional fail-closed rail-cut teardown across all specified PIC groups
    /// plus FPGA work FIFO flush and safe fan PWM clamp.
    ///
    /// Notice [`Am1DsPicSession::enable_dc_dc(0)`] is permitted even after a
    /// firmware `0x86` corruption discovery or heartbeat failure.
    fn emergency_rail_cut(&mut self, groups: &[u8], reason: &str) -> bool {
        warn!(
            reason,
            groups = ?groups,
            "am1-t9plus: executing fail-closed DC-DC rail cut + FPGA FIFO flush"
        );
        let _ = self.fpga.reset_all_work_fifos();
        // Hold fans at cooling cap (<= 30 PWM in Home mode, never blasting 100%).
        let safe_pwm = self.plan.cooling_cap_pwm.max(self.plan.fan_min_pwm);
        let _ = self.fpga.set_fan_pwm(safe_pwm);
        let mut all_cut = true;
        for &group in groups {
            let session = &mut self.pic_sessions[group as usize];
            if let Err(err) = session.enable_dc_dc(0) {
                // Only FirmwareNotAdmitted means we never even read fw/energized;
                // log warning and continue cutting every remaining group.
                if !matches!(err, SessionError::FirmwareNotAdmitted) {
                    error!(
                        group,
                        error = ?err,
                        "am1-t9plus: dsPIC enable_dc_dc(0) failed during safe-off"
                    );
                    all_cut = false;
                }
            }
        }
        all_cut
    }

    /// Bring up one dsPIC33EP group with full DCENT safety gates:
    /// 1. `read_firmware()` (refuses `0x86`!)
    /// 2. `HEARTBEAT_TICKS_BEFORE_VOLTAGE` (5) consecutive acked heartbeats
    /// 3. Start voltage + staged `+/-5` PIC ramp
    /// 4. `enable_dc_dc(1)` driven only via the `chain % 3 == 2` enable gate
    fn bring_up_pic_group(
        &mut self,
        group: u8,
        chains_in_group: &[u8],
    ) -> Result<(u8, u64)> {
        let session = &mut self.pic_sessions[group as usize];

        // 1. Mandatory firmware read before any energizing action.
        let fw_version = session.read_firmware().map_err(|err| match err {
            SessionError::CorruptionMarker0x86 => anyhow::anyhow!(
                "am1-t9plus group {} reported dsPIC corruption marker fw=0x{:02X} (134); refusing to energize rail (physical ICSP recovery required)",
                group,
                FW_CORRUPTION_MARKER
            ),
            other => anyhow::anyhow!(
                "am1-t9plus group {} dsPIC firmware admission failed: {:?}",
                group,
                other
            ),
        })?;
        info!(
            group,
            fw_version = format_args!("0x{:02X}", fw_version),
            "am1-t9plus: dsPIC33EP firmware admitted"
        );

        // 2. Drive heartbeat stability gate through the stock `chain % 3 == 0`
        //    leader chain for this group until >= 5 consecutive acks succeed.
        let hb_leader = group * T9PLUS_CHAINS_PER_GROUP;
        ensure!(
            heartbeat_chain_gate(hb_leader).unwrap_or(false),
            "am1-t9plus internal invariant: group {} leader chain {} must pass heartbeat gate",
            group,
            hb_leader
        );
        let mut acked = 0u64;
        while !session.heartbeat_gate().voltage_permitted() {
            session.heartbeat_once().map_err(|err| {
                anyhow::anyhow!(
                    "am1-t9plus group {} heartbeat stability gate failed at tick {}/{}: {:?}",
                    group,
                    session.heartbeat_gate().stable_ticks(),
                    HEARTBEAT_TICKS_BEFORE_VOLTAGE,
                    err
                )
            })?;
            acked += 1;
        }

        // 3. Program starting voltage, then walk the staged +/-5 PIC ramp.
        session
            .set_voltage(self.config.ramp_start_voltage_cv)
            .map_err(|err| {
                anyhow::anyhow!(
                    "am1-t9plus group {} initial set_voltage({} cV) failed: {:?}",
                    group,
                    self.config.ramp_start_voltage_cv,
                    err
                )
            })?;
        for &pic_step in &self.plan.ramp_pic_bytes {
            let step_cv = centivolts_from_pic_byte(pic_step);
            session.set_voltage(step_cv).map_err(|err| {
                anyhow::anyhow!(
                    "am1-t9plus group {} staged voltage ramp step pic={} ({} cV) failed: {:?}",
                    group,
                    pic_step,
                    step_cv,
                    err
                )
            })?;
        }

        // 4. Stock enable gate: fire DC-DC enable on the group's `chain % 3 == 2`
        //    gate chain (or the group's canonical enable chain `group * 3 + 2`).
        let enable_chain = group * T9PLUS_CHAINS_PER_GROUP + 2;
        ensure!(
            enable_chain_gate(enable_chain).unwrap_or(false),
            "am1-t9plus internal invariant: chain {} must pass enable gate",
            enable_chain
        );
        let _group_has_chain = !chains_in_group.is_empty();
        ensure!(_group_has_chain, "am1-t9plus group {} has no active chains", group);
        session.enable_dc_dc(1).map_err(|err| {
            anyhow::anyhow!(
                "am1-t9plus group {} enable_dc_dc(1) failed: {:?}",
                group,
                err
            )
        })?;
        info!(
            group,
            enable_chain,
            target_cv = self.config.target_voltage_cv,
            target_pic_byte = self.plan.target_pic_byte,
            "am1-t9plus: dsPIC33EP rail energized after {} stable heartbeats",
            HEARTBEAT_TICKS_BEFORE_VOLTAGE
        );

        Ok((fw_version, acked))
    }

    /// Execute the full T9+ bring-up, mining dispatch/nonce loop, thermal/fan
    /// supervision, and fail-closed teardown.
    pub async fn run<WFn>(
        &mut self,
        shutdown: CancellationToken,
        state_tx: Option<&watch::Sender<MinerState>>,
        mut next_work: WFn,
    ) -> Result<T9PlusRunReport>
    where
        WFn: FnMut(u64) -> MiningWork,
    {
        // Step 0: Set conservative initial cooling floor (never > mode ceiling).
        let mut current_fan_pwm = self.plan.fan_min_pwm.min(self.plan.cooling_cap_pwm);
        self.fpga
            .set_fan_pwm(current_fan_pwm)
            .context("am1-t9plus: initial fan PWM setup failed")?;

        // Step 1: Discover active logical chains (0..9) and map to PIC groups (0..3).
        let active_chains = match self.config.chain_mask_override {
            Some(mask) => (0..T9PLUS_CHAINS)
                .filter(|&c| (mask & (1u16 << c)) != 0)
                .collect::<Vec<_>>(),
            None => self
                .fpga
                .detect_present_chains()
                .context("am1-t9plus: FPGA chain presence detection failed")?,
        };
        ensure!(
            !active_chains.is_empty(),
            "am1-t9plus: no present BM1387 logical chains detected (0/{})",
            T9PLUS_CHAINS
        );
        let active_groups = Self::resolve_active_groups(&active_chains)?;

        // Step 2: Energize each active dsPIC33EP group with mandatory fw != 0x86,
        // 5 stable heartbeats, and staged +/-5 voltage ramp. If any group fails,
        // immediately rail-cut all previously touched groups!
        let mut group_firmware_versions = Vec::with_capacity(active_groups.len());
        let mut heartbeats_acked = 0u64;
        let mut energized_groups = Vec::with_capacity(active_groups.len());

        T9PLUS_CRASH_CUT_ARMED.store(true, Ordering::SeqCst);
        for &group in &active_groups {
            let chains_in_group: Vec<u8> = active_chains
                .iter()
                .copied()
                .filter(|&c| chain_group(c).ok() == Some(group))
                .collect();
            match self.bring_up_pic_group(group, &chains_in_group) {
                Ok((fw, hb)) => {
                    group_firmware_versions.push((group, fw));
                    heartbeats_acked += hb;
                    energized_groups.push(group);
                }
                Err(err) => {
                    let mut cut_targets = energized_groups.clone();
                    if !cut_targets.contains(&group) {
                        cut_targets.push(group);
                    }
                    self.emergency_rail_cut(&cut_targets, "pic_bringup_failed");
                    T9PLUS_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                    return Err(err);
                }
            }
        }

        // Step 3: Enumerate BM1387 chips (18 per logical chain), program PLL +
        // WORK_TIME, and run open-core on every active chain.
        let mut chain_chip_counts = Vec::with_capacity(active_chains.len());
        for &chain in &active_chains {
            let bringup_res: Result<u8> = (|| {
                let (chip_id, chips) = self.fpga.enumerate_bm1387_chain(chain)?;
                ensure!(
                    chip_id == BM1387_CHIP_ID,
                    "am1-t9plus chain {} reported unexpected chip ID 0x{:04X} (expected BM1387 0x{:04X})",
                    chain,
                    chip_id,
                    BM1387_CHIP_ID
                );
                ensure!(
                    chips > 0 && chips <= T9PLUS_CHIPS_PER_CHAIN,
                    "am1-t9plus chain {} enumerated {} BM1387 chips (expected 1..={})",
                    chain,
                    chips,
                    T9PLUS_CHIPS_PER_CHAIN
                );
                self.fpga.program_chain_pll_and_work_time(
                    chain,
                    self.plan.pll_reg_value,
                    self.plan.work_time,
                )?;
                let _open_core_nonces = self.fpga.open_core_chain(chain)?;
                Ok(chips)
            })();
            match bringup_res {
                Ok(chips) => chain_chip_counts.push((chain, chips)),
                Err(err) => {
                    self.emergency_rail_cut(&energized_groups, "bm1387_chain_bringup_failed");
                    T9PLUS_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
                    return Err(err);
                }
            }
        }

        // Step 4: Main BM1387 FPGA mining + dsPIC heartbeat + thermal safety loop.
        let mut work_dispatched = 0u64;
        let mut nonces_collected = 0u64;
        let mut iteration = 0u64;
        let mut last_hb_sweep = Instant::now();
        let mut fault: Option<anyhow::Error> = None;

        loop {
            if shutdown.is_cancelled() {
                info!("am1-t9plus: shutdown requested");
                break;
            }
            if let Some(limit) = self.config.max_iterations {
                if iteration >= limit {
                    break;
                }
            }

            // 4a. Thermal + fan-tach safety supervision (fail-closed!).
            match self.fpga.read_thermal_sample() {
                Ok(sample) => {
                    if let Some(temp_c) = sample.max_temp_c {
                        if !temp_c.is_finite() || temp_c >= self.plan.dangerous_temp_c {
                            fault = Some(anyhow::anyhow!(
                                "am1-t9plus thermal cutoff triggered: max_temp_c={:.1}C >= dangerous_temp_c={:.1}C",
                                temp_c,
                                self.plan.dangerous_temp_c
                            ));
                            break;
                        }
                        // Proportional cooling strictly clamped within [fan_min_pwm, cooling_cap_pwm].
                        let desired_pwm = if temp_c >= self.plan.dangerous_temp_c - 10.0 {
                            self.plan.cooling_cap_pwm
                        } else if temp_c >= self.plan.dangerous_temp_c - 20.0 {
                            self.plan
                                .fan_min_pwm
                                .saturating_add(
                                    self.plan.cooling_cap_pwm.saturating_sub(self.plan.fan_min_pwm)
                                        / 2,
                                )
                                .min(self.plan.cooling_cap_pwm)
                        } else {
                            self.plan.fan_min_pwm
                        };
                        if desired_pwm != current_fan_pwm {
                            let _ = self.fpga.set_fan_pwm(desired_pwm);
                            current_fan_pwm = desired_pwm;
                        }
                    }
                    if sample.fan_rpms.iter().all(|&rpm| rpm == 0) {
                        fault = Some(anyhow::anyhow!(
                            "am1-t9plus fan failure detected (all tach channels 0 RPM) — cutting rails"
                        ));
                        break;
                    }
                }
                Err(err) => {
                    fault = Some(err.context("am1-t9plus thermal/fan telemetry read failed"));
                    break;
                }
            }

            // 4b. Periodic framed dsPIC33EP heartbeat sweep (gated on chain % 3 == 0).
            if last_hb_sweep.elapsed() >= self.config.heartbeat_interval {
                let mut hb_err = None;
                for &group in &energized_groups {
                    match self.pic_sessions[group as usize].heartbeat_once() {
                        Ok(()) => heartbeats_acked += 1,
                        Err(err) => {
                            hb_err = Some(anyhow::anyhow!(
                                "am1-t9plus group {} lost dsPIC33EP heartbeat: {:?}",
                                group,
                                err
                            ));
                            break;
                        }
                    }
                }
                if let Some(err) = hb_err {
                    fault = Some(err);
                    break;
                }
                last_hb_sweep = Instant::now();
            }

            // 4c. Dispatch 36-word BM1387 work and harvest nonce responses across active chains.
            let mut io_err = None;
            for &chain in &active_chains {
                let work = next_work(work_dispatched);
                let words = format_t9plus_bm1387_work(&work);
                if let Err(err) = self.fpga.write_work_words(chain, &words) {
                    io_err = Some(err.context(format!("am1-t9plus chain {} work TX failed", chain)));
                    break;
                }
                work_dispatched += 1;

                loop {
                    match self.fpga.poll_nonce_raw(chain) {
                        Ok(Some(raw)) => {
                            let decoded: Result<NonceResult> = self
                                .driver
                                .decode_nonce(&raw)
                                .map_err(|e| anyhow::anyhow!("BM1387 nonce decode failed: {e}"));
                            if decoded.is_ok() {
                                nonces_collected += 1;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            io_err = Some(
                                err.context(format!("am1-t9plus chain {} nonce RX failed", chain)),
                            );
                            break;
                        }
                    }
                }
                if io_err.is_some() {
                    break;
                }
            }
            if let Some(err) = io_err {
                fault = Some(err);
                break;
            }

            // 4d. Publish lightweight state snapshot when wired to dcentrald API.
            if let Some(tx) = state_tx {
                let total_chips: u32 = chain_chip_counts.iter().map(|&(_, c)| u32::from(c)).sum();
                // BM1387 has 114 cores/chip -> nominal GH/s = chips * 114 * MHz / 1000.
                let nominal_ghs =
                    f64::from(total_chips) * 114.0 * f64::from(self.plan.actual_freq_mhz) / 1000.0;
                tx.send_modify(|s| {
                    s.hashrate_ghs = nominal_ghs;
                    s.hashrate_5s_ghs = nominal_ghs;
                });
            }

            iteration += 1;
            if self.config.max_iterations.is_none_or(|limit| iteration < limit)
                && !self.config.poll_interval.is_zero()
            {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(self.config.poll_interval) => {}
                }
            }
        }

        // Step 5: Unconditional fail-closed rail-cut teardown on normal exit OR fault.
        let reason = if fault.is_some() {
            "runtime_fault"
        } else {
            "clean_shutdown"
        };
        let rails_cut_on_exit = self.emergency_rail_cut(&energized_groups, reason);
        T9PLUS_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
        let final_fan_pwm = self.plan.cooling_cap_pwm.max(self.plan.fan_min_pwm);

        if let Some(err) = fault {
            return Err(err);
        }

        Ok(T9PlusRunReport {
            active_chains,
            active_groups: energized_groups,
            group_firmware_versions,
            chain_chip_counts,
            work_dispatched,
            nonces_collected,
            heartbeats_acked,
            rails_cut_on_exit,
            final_fan_pwm,
        })
    }
}

/// Top-level async entrypoint ready for  `main.rs` dispatch hookup.
///
/// Performs full pre-hardware admission (`am1-t9plus` exact target, voltage law,
/// frequency bounds, Home PWM-30 cooling ceiling) and verifies AM1 Zynq FPGA
/// UIO availability before claiming hardware. Fails closed cleanly when the
/// live AM1 T9+ UIO fabric is absent (e.g. host/non-T9+ unit).
pub async fn run_t9plus_mining(
    config: T9PlusMiningConfig,
    shutdown: CancellationToken,
    state_tx: Option<watch::Sender<MinerState>>,
) -> Result<()> {
    let plan = config.validate()?;
    if shutdown.is_cancelled() {
        bail!("am1-t9plus mining cancelled before hardware bring-up");
    }

    info!(
        board_target = %config.board_target,
        actual_freq_mhz = plan.actual_freq_mhz,
        pll_reg = format_args!("0x{:08X}", plan.pll_reg_value),
        work_time = format_args!("0x{:08X}", plan.work_time),
        target_voltage_cv = config.target_voltage_cv,
        target_pic_byte = plan.target_pic_byte,
        cooling_cap_pwm = plan.cooling_cap_pwm,
        "am1-t9plus: pre-hardware admission & plan validated (9 chains x 18 BM1387, 3 framed dsPIC33EP groups)"
    );

    // Live hardware guard: refuse to touch /dev/uio* unless the AM1 Zynq FPGA
    // control fabric is actually mounted on this host.
    let fpga_uio_present = std::path::Path::new("/dev/uio0").exists()
        && std::path::Path::new("/sys/class/uio/uio0/name").exists();
    if !fpga_uio_present {
        let _ = state_tx;
        bail!(
            "am1-t9plus live AM1 Zynq FPGA UIO fabric (/dev/uio0) not present on this host; use T9PlusMiner::new(...) with a concrete PicWire + T9PlusFpgaBus for host replay"
        );
    }

    let _ = state_tx;
    bail!(
        "am1-t9plus live FPGA-IIC PicWire adapter awaits Wave-2 main.rs HAL binding (validated plan: {} MHz, work_time=0x{:X}, target_pic_byte={})",
        plan.actual_freq_mhz,
        plan.work_time,
        plan.target_pic_byte
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use dcentrald_common::am1_dspic_adapter::{
        frame_crc, pack_command, AdapterCommand, CMD_ENABLE_DC_DC, CMD_GET_SOFTWARE_VERSION,
        CMD_HEARTBEAT, CMD_SET_VOLTAGE, PIC_ACK_OK,
    };

    /// Shared observable state for [`MockDsPicWire`] so tests can assert exact
    /// wire transcripts even after ownership moves into [`Am1DsPicSession`].
    struct MockDsPicState {
        fw_version: u8,
        nack_heartbeats_remaining: u8,
        fail_all_heartbeats: bool,
        tx_log: Vec<Vec<u8>>,
        last_cmd: Option<u8>,
        dc_dc_enabled: bool,
        enable_count: u32,
        disable_count: u32,
        voltage_history: Vec<u8>,
        nack_flushes_seen: u32,
    }

    #[derive(Clone)]
    struct MockDsPicWire {
        state: Arc<Mutex<MockDsPicState>>,
    }

    impl MockDsPicWire {
        fn healthy(fw_version: u8) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockDsPicState {
                    fw_version,
                    nack_heartbeats_remaining: 0,
                    fail_all_heartbeats: false,
                    tx_log: Vec::new(),
                    last_cmd: None,
                    dc_dc_enabled: false,
                    enable_count: 0,
                    disable_count: 0,
                    voltage_history: Vec::new(),
                    nack_flushes_seen: 0,
                })),
            }
        }

        fn with_initial_nacks(fw_version: u8, nacks: u8) -> Self {
            let wire = Self::healthy(fw_version);
            wire.state.lock().unwrap().nack_heartbeats_remaining = nacks;
            wire
        }
    }

    impl PicWire for MockDsPicWire {
        fn write(&mut self, bytes: &[u8]) -> Result<(), WireFailure> {
            let mut st = self.state.lock().unwrap();
            st.tx_log.push(bytes.to_vec());
            if bytes.len() == NACK_FLUSH_BYTES && bytes.iter().all(|&b| b == 0) {
                st.nack_flushes_seen += 1;
                return Ok(());
            }
            let cmd = bytes[3];
            st.last_cmd = Some(cmd);
            if cmd == CMD_HEARTBEAT && st.nack_heartbeats_remaining > 0 {
                st.nack_heartbeats_remaining -= 1;
                return Err(WireFailure::Nack);
            }
            if cmd == CMD_ENABLE_DC_DC {
                let en = bytes[4];
                if en == 1 {
                    st.dc_dc_enabled = true;
                    st.enable_count += 1;
                } else if en == 0 {
                    st.dc_dc_enabled = false;
                    st.disable_count += 1;
                }
            }
            if cmd == CMD_SET_VOLTAGE {
                let v = bytes[4];
                st.voltage_history.push(v);
            }
            Ok(())
        }

        fn read(&mut self, len: usize) -> Result<Vec<u8>, WireFailure> {
            let st = self.state.lock().unwrap();
            match st.last_cmd {
                Some(CMD_GET_SOFTWARE_VERSION) => {
                    let crc = frame_crc(5, CMD_GET_SOFTWARE_VERSION, &[st.fw_version]);
                    Ok(vec![
                        5,
                        CMD_GET_SOFTWARE_VERSION,
                        st.fw_version,
                        (crc >> 8) as u8,
                        (crc & 0xFF) as u8,
                    ])
                }
                Some(CMD_HEARTBEAT) => {
                    if st.fail_all_heartbeats {
                        return Err(WireFailure::NoReply);
                    }
                    Ok(vec![0x06, CMD_HEARTBEAT, PIC_ACK_OK, 0x00, 0x00, 0x00][..len].to_vec())
                }
                Some(CMD_ENABLE_DC_DC) => Ok(vec![CMD_ENABLE_DC_DC, PIC_ACK_OK]),
                Some(CMD_SET_VOLTAGE) => Ok(vec![CMD_SET_VOLTAGE, PIC_ACK_OK]),
                _ => Err(WireFailure::NoReply),
            }
        }

        fn wait_ms(&mut self, _ms: u32) {}
    }

    struct MockT9PlusFpga {
        present_chains: Vec<u8>,
        chip_id: u16,
        chips_per_chain: u8,
        temp_c: f32,
        fan_rpms: [u32; 2],
        last_fan_pwm: u8,
        fifo_resets: u32,
        dispatched: Vec<(u8, [u32; WORK_WORDS])>,
        nonce_queue_per_chain: Vec<Option<[u32; 2]>>,
    }

    impl MockT9PlusFpga {
        fn full_unit() -> Self {
            Self {
                present_chains: (0..T9PLUS_CHAINS).collect(),
                chip_id: BM1387_CHIP_ID,
                chips_per_chain: T9PLUS_CHIPS_PER_CHAIN,
                temp_c: 58.0,
                fan_rpms: [2400, 2450],
                last_fan_pwm: 0,
                fifo_resets: 0,
                dispatched: Vec::new(),
                nonce_queue_per_chain: vec![
                    Some([0x1234_5678, 0x0000_0100]);
                    T9PLUS_CHAINS as usize
                ],
            }
        }
    }

    impl T9PlusFpgaBus for MockT9PlusFpga {
        fn detect_present_chains(&mut self) -> Result<Vec<u8>> {
            Ok(self.present_chains.clone())
        }

        fn enumerate_bm1387_chain(&mut self, _chain: u8) -> Result<(u16, u8)> {
            Ok((self.chip_id, self.chips_per_chain))
        }

        fn program_chain_pll_and_work_time(
            &mut self,
            _chain: u8,
            _pll_reg: u32,
            _work_time: u32,
        ) -> Result<()> {
            Ok(())
        }

        fn open_core_chain(&mut self, _chain: u8) -> Result<u32> {
            Ok(114)
        }

        fn write_work_words(&mut self, chain: u8, words: &[u32; WORK_WORDS]) -> Result<()> {
            self.dispatched.push((chain, *words));
            Ok(())
        }

        fn poll_nonce_raw(&mut self, chain: u8) -> Result<Option<[u32; 2]>> {
            Ok(self.nonce_queue_per_chain[chain as usize].take())
        }

        fn reset_all_work_fifos(&mut self) -> Result<()> {
            self.fifo_resets += 1;
            Ok(())
        }

        fn set_fan_pwm(&mut self, pwm: u8) -> Result<()> {
            self.last_fan_pwm = pwm;
            Ok(())
        }

        fn read_thermal_sample(&mut self) -> Result<T9PlusThermalSample> {
            Ok(T9PlusThermalSample {
                max_temp_c: Some(self.temp_c),
                fan_rpms: self.fan_rpms,
            })
        }
    }

    fn dummy_work(id: u64) -> MiningWork {
        MiningWork {
            work_id: id as u16,
            fpga_midstate_cnt: 2,
            version: 0x2000_0000,
            midstates: vec![[0xAB; 32]],
            merkle_tail: [0x11, 0x22, 0x33, 0x44],
            merkle_root: [0x22; 32],
            prev_block_hash: [0x33; 32],
            ntime: 0x6500_0001,
            nbits: 0x1D00_FFFF,
        }
    }

    fn fast_test_config() -> T9PlusMiningConfig {
        T9PlusMiningConfig {
            heartbeat_interval: Duration::from_millis(0),
            poll_interval: Duration::from_millis(0),
            max_iterations: Some(2),
            ..T9PlusMiningConfig::default()
        }
    }

    #[test]
    fn board_admission_accepts_only_am1_t9plus_and_refuses_s9_bare_law() {
        assert!(admit_t9plus_board("am1-t9plus").is_ok());
        for s9 in ["am1-s9", "am1-s9i", "am1-s9j"] {
            let err = admit_t9plus_board(s9).unwrap_err().to_string();
            assert!(
                err.contains("bare PIC16"),
                "S9 target {s9} must fail with bare PIC16 refusal, got: {err}"
            );
        }
        for other in [
            "am1-s9se",
            "am1-s9k",
            "am1-t9",
            "am2-s19",
            "bitmain-bm1880-s9k",
            "",
        ] {
            assert!(
                admit_t9plus_board(other).is_err(),
                "non-T9+ target {other} must fail closed"
            );
        }
    }

    #[test]
    fn wire_guard_blocks_destructive_opcodes_and_s9_bare_frames() {
        assert_eq!(
            validate_t9plus_pic_tx(&S9_PIC16_BARE_ENABLE_FRAME),
            Err(WireFailure::Nack)
        );
        assert_eq!(
            validate_t9plus_pic_tx(&S9_PIC16_BARE_HEARTBEAT_FRAME),
            Err(WireFailure::Nack)
        );
        for cmd in DESTRUCTIVE_COMMAND_BYTES {
            let crc = frame_crc(4, cmd, &[]);
            let raw = [0x55, 0xAA, 0x04, cmd, (crc >> 8) as u8, (crc & 0xFF) as u8];
            assert_eq!(
                validate_t9plus_pic_tx(&raw),
                Err(WireFailure::Nack),
                "destructive command 0x{cmd:02X} must be rejected at wire boundary"
            );
        }
        assert!(validate_t9plus_pic_tx(&[0u8; NACK_FLUSH_BYTES]).is_ok());
        assert!(validate_t9plus_pic_tx(&pack_command(AdapterCommand::Heartbeat)).is_ok());
        assert!(validate_t9plus_pic_tx(&pack_command(AdapterCommand::GetSoftwareVersion)).is_ok());
        assert!(
            validate_t9plus_pic_tx(&pack_command(AdapterCommand::EnableDcDc { enable: 0 })).is_ok()
        );
    }

    #[test]
    fn home_cooling_ceiling_and_topology_constants_match_held_t9plus_spec() {
        assert_eq!(T9PLUS_CHAINS, 9);
        assert_eq!(T9PLUS_PIC_GROUPS, 3);
        assert_eq!(T9PLUS_CHIPS_PER_CHAIN, 18);
        assert_eq!(T9PLUS_TOTAL_CHIPS, 162);

        let ladder = t9plus_chain_address_ladder();
        assert_eq!(ladder.len(), 18);
        assert_eq!(ladder[0], 0);
        assert_eq!(ladder[1], 14);
        assert_eq!(ladder[17], 238);

        // Home/Quiet/unknown modes are strictly capped at PWM 30.
        assert_eq!(t9plus_mode_cooling_cap_pwm("home", 100), PWM_SAFETY_MAX);
        assert_eq!(t9plus_mode_cooling_cap_pwm("quiet", 80), PWM_SAFETY_MAX);
        assert_eq!(t9plus_mode_cooling_cap_pwm("", 100), PWM_SAFETY_MAX);
        assert_eq!(t9plus_mode_cooling_cap_pwm("unknown", 95), PWM_SAFETY_MAX);
        assert_eq!(t9plus_mode_cooling_cap_pwm("industrial", 80), 80);

        // Out-of-domain centivolts fail closed before hardware.
        let mut bad_v = fast_test_config();
        bad_v.target_voltage_cv = 1500;
        assert!(bad_v.validate().is_err());
        bad_v.target_voltage_cv = 100;
        assert!(bad_v.validate().is_err());
    }

    #[tokio::test]
    async fn full_9chain_3group_cycle_enforces_fw_5hb_nack_flush_ramp_and_rail_cut() {
        let w0 = MockDsPicWire::with_initial_nacks(0x03, 1);
        let w1 = MockDsPicWire::healthy(0x03);
        let w2 = MockDsPicWire::healthy(0x03);
        let s0 = Arc::clone(&w0.state);
        let s1 = Arc::clone(&w1.state);
        let s2 = Arc::clone(&w2.state);

        let mut miner = T9PlusMiner::new(
            fast_test_config(),
            [w0, w1, w2],
            MockT9PlusFpga::full_unit(),
        )
        .expect("valid T9+ miner");
        let report = miner
            .run(CancellationToken::new(), None, dummy_work)
            .await
            .expect("full 9-chain T9+ mock cycle must succeed");

        assert_eq!(report.active_chains, vec![0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(report.active_groups, vec![0, 1, 2]);
        assert_eq!(
            report.group_firmware_versions,
            vec![(0, 0x03), (1, 0x03), (2, 0x03)]
        );
        assert_eq!(report.chain_chip_counts.len(), 9);
        assert!(report.chain_chip_counts.iter().all(|&(_, c)| c == 18));
        assert_eq!(report.work_dispatched, 18); // 9 chains * 2 iterations
        assert_eq!(report.nonces_collected, 9);
        assert!(report.heartbeats_acked >= (3 * HEARTBEAT_TICKS_BEFORE_VOLTAGE) as u64);
        assert!(report.rails_cut_on_exit);
        assert!(report.final_fan_pwm <= PWM_SAFETY_MAX);

        // Group 0 MUST have executed the 16-byte zero NACK flush and recovered!
        assert_eq!(s0.lock().unwrap().nack_flushes_seen, 1);
        // All 3 PIC groups MUST have staged voltage writes, enabled once, and cut rails on exit!
        for (idx, st) in [&s0, &s1, &s2].iter().enumerate() {
            let guard = st.lock().unwrap();
            assert!(!guard.dc_dc_enabled, "group {idx} rail must be cut on exit");
            assert_eq!(guard.enable_count, 1, "group {idx} enabled once");
            assert_eq!(guard.disable_count, 1, "group {idx} disabled on teardown");
            assert!(
                guard.voltage_history.len() >= 2,
                "group {idx} must walk staged +/-5 voltage ramp, got {:?}",
                guard.voltage_history
            );
            for pair in guard.voltage_history.windows(2) {
                let delta = pair[0].abs_diff(pair[1]);
                assert!(
                    delta <= 5,
                    "group {idx} voltage step delta {} exceeds stock step 5",
                    delta
                );
            }
        }
        assert!(miner.fpga.fifo_resets >= 1);
    }

    #[tokio::test]
    async fn fw_0x86_corruption_marker_refuses_energizing_and_cuts_prior_groups() {
        let w0 = MockDsPicWire::healthy(0x03);
        let w1 = MockDsPicWire::healthy(FW_CORRUPTION_MARKER);
        let w2 = MockDsPicWire::healthy(0x03);
        let s0 = Arc::clone(&w0.state);
        let s1 = Arc::clone(&w1.state);

        let mut miner = T9PlusMiner::new(
            fast_test_config(),
            [w0, w1, w2],
            MockT9PlusFpga::full_unit(),
        )
        .expect("valid T9+ miner");
        let err = miner
            .run(CancellationToken::new(), None, dummy_work)
            .await
            .expect_err("fw 0x86 MUST fail closed");
        assert!(
            err.to_string().contains("0x86"),
            "error must cite 0x86 corruption marker, got: {err}"
        );
        // Group 1 (fw 0x86) must NEVER receive SET_VOLTAGE or ENABLE_DC_DC(1),
        // while still allowing safe-off ENABLE_DC_DC(0)!
        let g1 = s1.lock().unwrap();
        assert!(g1.voltage_history.is_empty(), "fw 0x86 group must never set voltage");
        assert_eq!(g1.enable_count, 0, "fw 0x86 group must never enable DC-DC");
        assert_eq!(g1.disable_count, 1, "fw 0x86 group must still permit safe-off rail cut");
        // Group 0 (already energized before group 1 failed) MUST be rolled back to disabled!
        let g0 = s0.lock().unwrap();
        assert!(!g0.dc_dc_enabled);
        assert_eq!(g0.disable_count, 1);
        assert!(miner.fpga.fifo_resets >= 1);
    }

    #[tokio::test]
    async fn overtemp_triggers_fail_closed_rail_cut_within_home_pwm30_ceiling() {
        let mut fpga = MockT9PlusFpga::full_unit();
        fpga.temp_c = 85.0; // >= dangerous_temp_c (80.0)
        let w0 = MockDsPicWire::healthy(0x03);
        let w1 = MockDsPicWire::healthy(0x03);
        let w2 = MockDsPicWire::healthy(0x03);
        let s0 = Arc::clone(&w0.state);
        let s1 = Arc::clone(&w1.state);
        let s2 = Arc::clone(&w2.state);

        let mut miner = T9PlusMiner::new(fast_test_config(), [w0, w1, w2], fpga)
            .expect("valid T9+ miner");

        let err = miner
            .run(CancellationToken::new(), None, dummy_work)
            .await
            .expect_err("over-temp must fail closed");
        assert!(err.to_string().contains("thermal cutoff"));
        assert!(miner.fpga.fifo_resets >= 1);
        assert!(
            miner.fpga.last_fan_pwm <= PWM_SAFETY_MAX,
            "Home mode fan PWM must never exceed {}, got {}",
            PWM_SAFETY_MAX,
            miner.fpga.last_fan_pwm
        );
        for st in [&s0, &s1, &s2] {
            assert!(!st.lock().unwrap().dc_dc_enabled);
            assert_eq!(st.lock().unwrap().disable_count, 1);
        }
    }

    #[tokio::test]
    async fn fan_loss_zero_rpm_triggers_fail_closed_rail_cut() {
        let mut fpga = MockT9PlusFpga::full_unit();
        fpga.fan_rpms = [0, 0];
        let w0 = MockDsPicWire::healthy(0x03);
        let s0 = Arc::clone(&w0.state);
        let mut miner = T9PlusMiner::new(
            fast_test_config(),
            [w0, MockDsPicWire::healthy(0x03), MockDsPicWire::healthy(0x03)],
            fpga,
        )
        .expect("valid T9+ miner");

        let err = miner
            .run(CancellationToken::new(), None, dummy_work)
            .await
            .expect_err("all-zero fan RPM must fail closed");
        assert!(err.to_string().contains("fan failure"));
        assert!(!s0.lock().unwrap().dc_dc_enabled);
        assert!(miner.fpga.fifo_resets >= 1);
    }

    #[tokio::test]
    async fn run_t9plus_mining_entrypoint_refuses_wrong_board_and_cancelled_token() {
        let mut s9_cfg = T9PlusMiningConfig::default();
        s9_cfg.board_target = "am1-s9j".to_string();
        let err = run_t9plus_mining(s9_cfg, CancellationToken::new(), None)
            .await
            .expect_err("am1-s9j must fail closed");
        assert!(err.to_string().contains("bare PIC16"));

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = run_t9plus_mining(T9PlusMiningConfig::default(), cancelled, None)
            .await
            .expect_err("cancelled token must fail before hardware");
        assert!(err.to_string().contains("cancelled"));
    }
}
