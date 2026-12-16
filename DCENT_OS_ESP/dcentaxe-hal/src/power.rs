//! Power management for BitAxe boards.
//!
//! Ported from ESP-Miner's vcore.c, power.c, TPS546.c, DS4432U.c, INA260.c.
//!
//! BitAxe boards use up to three different power ICs depending on the model:
//! - **TPS546** (most models): PMBus digital DC-DC converter for ASIC core voltage
//! - **DS4432U** (older boards): I2C DAC for analog voltage control
//! - **INA260** (some boards): Current/voltage/power monitor
//!
//! The [`PowerManager`] provides a unified interface that auto-detects which
//! ICs are present and routes calls accordingly.

use crate::board::{BitAxeModel, BoardConfig};
use crate::cml_escalation::{advance_cml_window, CmlEvent, WINDOW_MS};
use crate::i2c::{I2cBus, I2cError};
use log::*;
use serde::{Deserialize, Serialize};

// ===========================================================================
// PMBus utilities
// ===========================================================================
//
// The pure PMBus Linear11 / ULINEAR16 conversions now live in the host-pure
// `power_convert` module (this `power` module is espidf-gated, so they had zero
// host coverage there). Re-export them so existing `crate::power::pmbus_*` call
// sites (e.g. `temp.rs`) keep resolving and the unqualified calls below still work.
pub use crate::power_convert::{
    f32_to_pmbus_linear11, f32_to_pmbus_ulinear16, pmbus_linear11_to_f32, pmbus_ulinear16_to_f32,
};

// ===========================================================================
// Error types
// ===========================================================================

/// Errors from power management operations
#[derive(Debug)]
pub enum PowerError {
    /// I2C communication error
    I2cError(I2cError),
    /// Requested voltage exceeds safety limits
    VoltageOutOfRange {
        requested_mv: u16,
        min_mv: u16,
        max_mv: u16,
    },
    /// No voltage regulator detected
    NoRegulatorFound,
    Ds4432uAcknowledgementRequired,
    /// The regulator has no software-off command; callers must cut the
    /// board-level buck-enable GPIO to remove ASIC power.
    RequiresBuckCut(String),
    /// TPS546 reported a fault condition. `status_word` carries the raw
    /// PMBus STATUS_WORD for diagnostics/logging only. `status_word = 0`
    /// means the source was a non-PMBus regulator fault (e.g. enable
    /// readback timeout).
    ///
    /// ACTUAL CONSUMER BEHAVIOR (do not over-promise): the `main.rs`
    /// supervisor treats ANY `RegulatorFault` as an immediate, unconditional
    /// `fail_closed_power_off` — there is no recoverable-vs-hard split, no
    /// cooldown, and no auto re-enable today. The per-bit "recoverable
    /// (6/11/14/15) vs hard (2/3/4/5)" classification is RESERVED for a
    /// future hardware-validated recovery FSM and is not parsed by any caller
    /// (see `docs/PUBLIC_BETA_READINESS_REPORT.md`). Conservative hard-kill is
    /// the correct, known-working beta posture.
    RegulatorFault { status_word: u16, msg: String },
    /// Power IC initialization failed
    InitFailed(String),
    /// Independent VCORE ADC readback failed, drifted beyond ±50 mV, or latched a cut
    VcoreReadbackFault { detail: String },
}

impl core::fmt::Display for PowerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::I2cError(e) => write!(f, "Power I2C error: {}", e),
            Self::VoltageOutOfRange {
                requested_mv,
                min_mv,
                max_mv,
            } => write!(
                f,
                "Voltage {} mV out of range [{}, {}] mV",
                requested_mv, min_mv, max_mv
            ),
            Self::NoRegulatorFound => write!(f, "No voltage regulator found on I2C bus"),
            Self::Ds4432uAcknowledgementRequired => {
                write!(f, "DS4432U electrical risk requires owner acknowledgement")
            }
            Self::RequiresBuckCut(msg) => write!(f, "Buck GPIO cut required: {}", msg),
            Self::RegulatorFault { msg, .. } => write!(f, "Regulator fault: {}", msg),
            Self::InitFailed(msg) => write!(f, "Power init failed: {}", msg),
            Self::VcoreReadbackFault { detail } => {
                write!(f, "VCORE readback fault: {}", detail)
            }
        }
    }
}

impl std::error::Error for PowerError {}

impl From<I2cError> for PowerError {
    fn from(e: I2cError) -> Self {
        Self::I2cError(e)
    }
}

// ===========================================================================
// Power telemetry
// ===========================================================================

/// Complete power telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PowerTelemetry {
    /// Output voltage in millivolts
    pub voltage_mv: f32,
    /// Output current in milliamps
    pub current_ma: f32,
    /// Power consumption in watts
    pub power_w: f32,
    /// Input (supply) voltage in millivolts
    pub input_voltage_mv: f32,
    /// Voltage regulator temperature in degrees C
    pub vreg_temp_c: f32,
}

impl PowerTelemetry {
    /// Returns true when at least one electrical telemetry field was read
    /// cleanly (non-NaN). Used by the I2C dead-bus watchdog so an all-NaN
    /// snapshot is not mistaken for a live bus.
    pub fn power_valid(&self) -> bool {
        !self.voltage_mv.is_nan()
            || !self.current_ma.is_nan()
            || !self.power_w.is_nan()
            || !self.input_voltage_mv.is_nan()
    }
}

// ===========================================================================
// TPS546 driver
// ===========================================================================

/// TPS546 PMBus digital DC-DC converter driver.
///
/// The TPS546 is the primary voltage regulator on most BitAxe boards.
/// It provides:
/// - Programmable output voltage via VOUT_COMMAND
/// - Current monitoring via READ_IOUT
/// - Voltage monitoring via READ_VOUT
/// - Temperature monitoring via READ_TEMPERATURE
/// - Overcurrent/overvoltage/overtemperature protection
///
/// Communication is via PMBus (I2C-based) at 400 kHz.
///
/// ## Multi-regulator boards (Lucky LV08)
///
/// Most boards have exactly ONE TPS546 at 0x24, but the Lucky Miner LV08
/// carries THREE independent paralleled single-phase regulators on one
/// ~1.2 V rail (`0x24, 0x7F, 0x14` — vendor order, LVXX `TPS546.c:35`).
/// `Tps546` therefore holds an ordered set of per-regulator channels:
/// init, limit configuration, set-voltage, enable/disable, and fault checks
/// all iterate EVERY channel; telemetry aggregates (SUM power/current, MAX
/// vout/vin/temp per LVXX `power.c`/`vcore.c`). For a single-channel set the
/// I2C operation sequence is byte-identical to the historical single-`addr`
/// driver. This is NOT the GT `stack_config` multi-phase path — that is a
/// current-sharing phase stack behind one PMBus target and stays untouched.
struct Tps546Channel {
    /// I2C address of this regulator (0x24, or 0x7F/0x14 on LV08).
    addr: u8,
    /// VOUT_MODE exponent for ULINEAR16 conversions (read per device).
    vout_exponent: i8,
    /// CML faults observed within the current 60s window. This two-strike
    /// window is genuinely protective: a single transient CML/PMBus glitch is
    /// TOLERATED (silent CLEAR_FAULTS, returns Ok — no false kill), but a
    /// SECOND CML in the same window escalates to a `RegulatorFault` so the
    /// `main.rs` supervisor performs an immediate fail-closed power-off
    /// instead of clearing the fault forever while the chips silently hang.
    /// (There is no soft "mining_paused → cooldown → re-enable" FSM today;
    /// escalation goes straight to the conservative hard-kill.) Tracked PER
    /// REGULATOR so one channel's strike can never mask another's.
    cml_fault_count: u8,
    /// Wall-clock-ish ms (esp_timer_get_time / 1000) at which the current CML
    /// counting window started. 0 = no window active.
    cml_window_start_ms: u64,
}

pub struct Tps546 {
    /// Ordered per-regulator channels. Exactly one entry for every board
    /// except the Lucky LV08 (three). Never empty.
    channels: Vec<Tps546Channel>,
    /// Number of voltage domains (1 for single-ASIC, 3 for Hex with 2 ASICs per domain)
    voltage_domains: u16,
    /// Whether this board expects a 12V input supply.
    expects_12v_input: bool,
    /// Some GT variants latch isolated CML faults on unsupported/transient PMBus
    /// traffic. Treat those as recoverable unless detail bytes indicate a real
    /// internal regulator fault.
    tolerate_isolated_cml: bool,
}

/// TPS546 default I2C address (PMBus)
pub const TPS546_ADDR: u8 = 0x24;

// PMBus command codes used with TPS546
mod pmbus {
    /// Read output voltage (ULINEAR16 format)
    pub const READ_VOUT: u8 = 0x8B;
    /// Read output current (Linear11 format)
    pub const READ_IOUT: u8 = 0x8C;
    /// Read junction temperature (Linear11 format)
    pub const READ_TEMPERATURE_1: u8 = 0x8D;
    /// Read input voltage (Linear11 format)
    pub const READ_VIN: u8 = 0x88;
    /// Set output voltage (ULINEAR16 format)
    pub const VOUT_COMMAND: u8 = 0x21;
    /// Read VOUT format/exponent
    pub const VOUT_MODE: u8 = 0x20;
    /// Read status word (fault flags)
    pub const STATUS_WORD: u8 = 0x79;
    /// Read communication/memory/logic fault details
    pub const STATUS_CML: u8 = 0x7E;
    /// Read device status byte
    pub const STATUS_BYTE: u8 = 0x78;
    /// Turn output on/off
    pub const OPERATION: u8 = 0x01;
    /// Enable output
    pub const OPERATION_ON: u8 = 0x80;
    /// Disable output (immediate off)
    pub const OPERATION_OFF: u8 = 0x00;
    /// Set VIN_ON threshold (Linear11)
    pub const VIN_ON: u8 = 0x35;
    /// Set VIN_OFF threshold (Linear11)
    pub const VIN_OFF: u8 = 0x36;
    /// Set VIN undervoltage warning (Linear11)
    pub const VIN_UV_WARN_LIMIT: u8 = 0x58;
    /// Set VIN overvoltage fault (Linear11)
    pub const VIN_OV_FAULT_LIMIT: u8 = 0x55;
    /// Set output overcurrent warning (Linear11)
    pub const IOUT_OC_WARN_LIMIT: u8 = 0x4A;
    /// Set output overcurrent fault (Linear11)
    pub const IOUT_OC_FAULT_LIMIT: u8 = 0x46;
    /// Set output voltage minimum (ULINEAR16)
    pub const VOUT_MIN: u8 = 0x2B;
    /// Set output voltage maximum (ULINEAR16)
    pub const VOUT_MAX: u8 = 0x24;
    /// Scale loop gain
    pub const VOUT_SCALE_LOOP: u8 = 0x29;
    /// Multi-phase stacking configuration (MFR_SPECIFIC_21)
    pub const MFR_SPECIFIC_21: u8 = 0xE5;
    /// Synchronization / phase configuration (MFR_SPECIFIC_32)
    pub const MFR_SPECIFIC_32: u8 = 0xF0;
    /// Compensation configuration (MFR_SPECIFIC_12, 5 bytes)
    pub const MFR_SPECIFIC_12: u8 = 0xDC;

    // ── Pass-5 audit additions: full upstream init coverage ──────────────────
    /// Phase routing for multi-TPS546 stacks (broadcast vs single-phase ops).
    pub const PHASE: u8 = 0x04;
    /// VOUT overvoltage fault threshold (ULINEAR16).
    pub const VOUT_OV_FAULT_LIMIT: u8 = 0x40;
    /// VOUT overvoltage warning threshold (ULINEAR16).
    pub const VOUT_OV_WARN_LIMIT: u8 = 0x42;
    /// VOUT undervoltage warning threshold (ULINEAR16).
    pub const VOUT_UV_WARN_LIMIT: u8 = 0x43;
    /// VOUT undervoltage fault threshold (ULINEAR16).
    pub const VOUT_UV_FAULT_LIMIT: u8 = 0x44;
    /// VOUT margin-high (test/diagnostic high rail, ULINEAR16).
    pub const VOUT_MARGIN_HIGH: u8 = 0x25;
    /// VOUT margin-low (test/diagnostic low rail, ULINEAR16).
    pub const VOUT_MARGIN_LOW: u8 = 0x26;
    /// Switching frequency (Linear11, kHz).
    pub const FREQUENCY_SWITCH: u8 = 0x33;
    /// Soft-start delay before ramp begins (Linear11, ms).
    pub const TON_DELAY: u8 = 0x60;
    /// Soft-start ramp time (Linear11, ms).
    pub const TON_RISE: u8 = 0x61;
    /// VIN overvoltage fault response policy (single byte).
    pub const VIN_OV_FAULT_RESPONSE: u8 = 0x5F;
    /// IOUT overcurrent fault response policy (single byte).
    pub const IOUT_OC_FAULT_RESPONSE: u8 = 0x47;
    /// Over-temperature fault response policy (single byte).
    pub const OT_FAULT_RESPONSE: u8 = 0x50;
    /// TPS546 die over-temp warning threshold (Linear11, °C).
    pub const OT_WARN_LIMIT: u8 = 0x51;
    /// TPS546 die over-temp fault threshold (Linear11, °C).
    pub const OT_FAULT_LIMIT: u8 = 0x4F;
    /// Detail status registers (read on fault for diagnostic snapshot).
    pub const STATUS_VOUT: u8 = 0x7A;
    pub const STATUS_IOUT: u8 = 0x7B;
    pub const STATUS_INPUT: u8 = 0x7C;
    pub const STATUS_TEMPERATURE: u8 = 0x7D;
    pub const STATUS_OTHER: u8 = 0x7F;
    pub const STATUS_MFR_SPECIFIC: u8 = 0x80;
    /// IC device ID block-read register (6 bytes).
    pub const IC_DEVICE_ID: u8 = 0xAD;
}

/// TPS546 initialization parameters (per board family).
///
/// Ported from ESP-Miner's TPS546_CONFIG struct.
#[derive(Debug, Clone)]
pub struct Tps546Config {
    /// Input voltage turn-on threshold (volts)
    pub vin_on: f32,
    /// Input voltage turn-off threshold (volts)
    pub vin_off: f32,
    /// Input undervoltage warning limit (volts, 0 = disabled)
    pub vin_uv_warn: f32,
    /// Input overvoltage fault limit (volts)
    pub vin_ov_fault: f32,
    /// Output voltage minimum (volts)
    pub vout_min: f32,
    /// Output voltage maximum (volts)
    pub vout_max: f32,
    /// Default output voltage (volts)
    pub vout_default: f32,
    /// Output overcurrent warning (amps)
    pub iout_oc_warn: f32,
    /// Output overcurrent fault (amps)
    pub iout_oc_fault: f32,
    /// Loop gain scaling factor
    pub scale_loop: f32,
    /// Multi-phase stack configuration (0x0000 = single, 0x0001 = 2-phase slave)
    pub stack_config: u16,
    /// Sync configuration (0x10 = SYNC disabled, 0xD0 = auto-detect SYNC)
    pub sync_config: u8,
    /// Compensation loop config (5 bytes, GT-specific; empty = skip)
    pub compensation: Option<[u8; 5]>,
    /// Allow isolated CML faults to be treated as recoverable.
    pub tolerate_isolated_cml: bool,

    // ── Pass-5 audit additions (full upstream init coverage) ─────────────
    /// VOUT_OV_FAULT_LIMIT as a ratio of vout_default (typ. 1.25).
    pub vout_ov_fault_ratio: f32,
    /// VOUT_OV_WARN_LIMIT as a ratio of vout_default (typ. 1.16).
    pub vout_ov_warn_ratio: f32,
    /// VOUT_UV_WARN_LIMIT as a ratio of vout_default (typ. 0.90).
    pub vout_uv_warn_ratio: f32,
    /// VOUT_UV_FAULT_LIMIT as a ratio of vout_default (typ. 0.75).
    pub vout_uv_fault_ratio: f32,
    /// VOUT_MARGIN_HIGH as a ratio of vout_default (typ. 1.10).
    pub vout_margin_high_ratio: f32,
    /// VOUT_MARGIN_LOW as a ratio of vout_default (typ. 0.90).
    pub vout_margin_low_ratio: f32,
    /// TPS546 switching frequency in kHz (650 for GT/Hex/single per ESP-Miner).
    pub switch_freq_khz: u16,
    /// Soft-start ramp time in ms (3 ms per ESP-Miner; 0 = leave POR default).
    pub ton_rise_ms: u8,
    /// TPS546 die over-temp warn threshold (°C, 0 = leave POR default).
    pub ot_warn_c: i16,
    /// TPS546 die over-temp fault threshold (°C, 0 = leave POR default).
    pub ot_fault_c: i16,
    /// PMBUS_PHASE register value (0x00 = single-phase / not applicable;
    /// 0xFF = broadcast OPERATION/VOUT to all phases on multi-TPS546 stacks).
    pub phase_register: u8,
}

impl Tps546Config {
    /// Default config for single-ASIC boards (Max, Ultra, Supra, Gamma).
    ///
    /// These boards run from 5V USB-C or barrel jack with a single
    /// voltage domain at ~1.2V output.
    pub fn single_asic() -> Self {
        Self {
            vin_on: 4.8,
            vin_off: 4.5,
            vin_uv_warn: 0.0,
            vin_ov_fault: 6.5,
            vout_min: 1.0,
            vout_max: 2.0,
            vout_default: 1.2,
            iout_oc_warn: 25.0,
            iout_oc_fault: 30.0,
            scale_loop: 0.25,
            stack_config: 0x0000,
            sync_config: 0x10,
            compensation: None,
            tolerate_isolated_cml: false,
            vout_ov_fault_ratio: 1.25,
            vout_ov_warn_ratio: 1.16,
            vout_uv_warn_ratio: 0.90,
            vout_uv_fault_ratio: 0.75,
            vout_margin_high_ratio: 1.10,
            vout_margin_low_ratio: 0.90,
            switch_freq_khz: 650,
            ton_rise_ms: 3,
            ot_warn_c: 105,
            ot_fault_c: 145,
            phase_register: 0x00,
        }
    }

    /// Config for Hex boards (HexUltra, HexSupra).
    ///
    /// Hex boards run from 12V with 6 ASICs in 3 series pairs (2 chips per
    /// voltage domain). The TPS546 outputs ~3.6V total (3 x 1.2V per domain).
    /// SCALE_LOOP is 0.125 (half of single-ASIC 0.25) because the output
    /// capacitance is higher and the load is distributed across 3 domains.
    ///
    /// Input protection: VIN_ON=11.5V prevents operation on 5V USB supplies.
    /// If powered by 5V, the TPS546 never enables — no damage, but no mining.
    pub fn hex() -> Self {
        Self {
            vin_on: 11.5,
            vin_off: 11.0,
            vin_uv_warn: 11.0,
            vin_ov_fault: 14.0,
            vout_min: 2.5,
            vout_max: 4.5,
            vout_default: 3.6,
            iout_oc_warn: 25.0,
            iout_oc_fault: 30.0,
            scale_loop: 0.125,
            stack_config: 0x0000, // Single module
            sync_config: 0x10,    // SYNC disabled
            compensation: None,
            tolerate_isolated_cml: false,
            vout_ov_fault_ratio: 1.25,
            vout_ov_warn_ratio: 1.16,
            vout_uv_warn_ratio: 0.90,
            vout_uv_fault_ratio: 0.75,
            vout_margin_high_ratio: 1.10,
            vout_margin_low_ratio: 0.90,
            switch_freq_khz: 650,
            ton_rise_ms: 3,
            ot_warn_c: 105,
            ot_fault_c: 145,
            phase_register: 0x00,
        }
    }

    /// Config for Gamma Duo (2x BM1370 on 5V supply, single voltage domain,
    /// 35 W nominal / 40 W ceiling). Raises the TPS546 output overcurrent limits
    /// above `single_asic()` (25/30 A) so dual-chip load (~30–35 A at 1.15 V)
    /// does not nuisance-trip IOUT_OC while keeping 5V VIN protection intact.
    pub fn gamma_duo() -> Self {
        Self {
            iout_oc_warn: 35.0,
            iout_oc_fault: 40.0,
            ..Self::single_asic()
        }
    }

    /// Config for NerdQAxe++ Rev 7 (4x BM1370 in 2 series voltage domains,
    /// ~2.4 V rail, 12 V input, dual stacked TPS546 at 0x24 — matches upstream
    /// `Rev7TPS546::TPS546_create_dual_config()`).
    pub fn nerdqaxe_pp_rev7() -> Self {
        Self {
            vin_on: 11.0,
            vin_off: 10.5,
            vin_uv_warn: 11.0,
            vin_ov_fault: 14.0,
            vout_min: 1.0,
            vout_max: 3.0,
            vout_default: 2.4,
            iout_oc_warn: 90.0,
            iout_oc_fault: 100.0,
            scale_loop: 0.125,
            stack_config: 0x0001,
            sync_config: 0xD0,
            compensation: Some([0x12, 0x34, 0x42, 0x25, 0x04]),
            tolerate_isolated_cml: true,
            vout_ov_fault_ratio: 1.25,
            vout_ov_warn_ratio: 1.16,
            vout_uv_warn_ratio: 0.90,
            vout_uv_fault_ratio: 0.75,
            vout_margin_high_ratio: 1.10,
            vout_margin_low_ratio: 0.90,
            switch_freq_khz: 650,
            ton_rise_ms: 3,
            ot_warn_c: 105,
            ot_fault_c: 145,
            phase_register: 0xFF,
        }
    }

    /// Config for Gamma Turbo / GT (2x BM1370, 12V input, 2x TPS546 in parallel).
    ///
    /// Two hardware revisions exist:
    ///   * **v800 (strapped)**: TPS546 multi-phase is configured via HW strap
    ///     pins. Writing the MFR_SPECIFIC_21/32/12 registers is redundant and
    ///     can I2C-time-out (corrupts bus). STACK_CONFIG reads back as 0x0001.
    ///   * **v801 (strapless)**: No HW straps. Software MUST write
    ///     STACK_CONFIG=0x0001, SYNC_CONFIG=0xD0, COMPENSATION=[0x12 0x34 0x42
    ///     0x21 0x04] to put the two phases into proper 2-phase operation —
    ///     without it the phases don't share current and VOUT_OV trips at
    ///     ~25 s full-load. STACK_CONFIG reads back as 0x0000.
    ///
    /// We set the strapless values here; at init time `check_needs_mfr_config`
    /// reads the live STACK_CONFIG and skips the writes on strapped (v800)
    /// boards. This auto-adapts to either hardware revision.
    ///
    /// Values copied verbatim from ESP-Miner's upstream
    /// `TPS546_CONFIG_GAMMATURBO` (PR #1478 "801 Strapless working").
    pub fn gamma_turbo() -> Self {
        Self {
            vin_on: 11.0,
            vin_off: 10.5,
            vin_uv_warn: 11.0,
            vin_ov_fault: 14.0,
            vout_min: 1.0,
            vout_max: 3.0,
            vout_default: 1.2,
            iout_oc_warn: 50.0,
            iout_oc_fault: 55.0,
            scale_loop: 0.25,
            stack_config: 0x0001, // 2 modules (one-slave, 2-phase)
            sync_config: 0xD0,    // Enable auto-detect SYNC
            compensation: Some([0x12, 0x34, 0x42, 0x21, 0x04]),
            tolerate_isolated_cml: true,
            vout_ov_fault_ratio: 1.25,
            vout_ov_warn_ratio: 1.16,
            vout_uv_warn_ratio: 0.90,
            vout_uv_fault_ratio: 0.75,
            vout_margin_high_ratio: 1.10,
            vout_margin_low_ratio: 0.90,
            switch_freq_khz: 650,
            ton_rise_ms: 3,
            ot_warn_c: 105,
            ot_fault_c: 145,
            // Multi-TPS546 stack on GT — broadcast OPERATION/VOUT_COMMAND
            // to all phases. Only effective on strapless v801 path.
            phase_register: 0xFF,
        }
    }

    /// Shared builder for the Lucky LVxx family. The numeric limit set is the
    /// HOST-TESTED single source of truth in `tps546_guard::LUCKY_TPS546_LIMITS`
    /// (vendor ground truth LVXX `vcore.c:63-80`, case LV06/LV07/LV08) — do NOT
    /// re-introduce literal copies here; the guard-module tests pin the values,
    /// including the "no Lucky setpoint above 2.0 V" 3.6 V-trap regression.
    fn lucky_from_limits() -> Self {
        let l = &crate::tps546_guard::LUCKY_TPS546_LIMITS;
        Self {
            vin_on: l.vin_on,
            vin_off: l.vin_off,
            vin_uv_warn: l.vin_uv_warn,
            vin_ov_fault: l.vin_ov_fault,
            vout_min: l.vout_min,
            vout_max: l.vout_max,
            // ⚠️ 1.2 V nominal — NEVER 3.6 V. The LV08's nine BM1366 are
            // PARALLEL on one domain (SPEC §1.1); the deleted LVXX 3.6 V /
            // 0.125-scale / 45-50 A case must never be resurrected.
            vout_default: l.vout_nominal,
            iout_oc_warn: l.iout_oc_warn_a,
            iout_oc_fault: l.iout_oc_fault_a,
            scale_loop: l.scale_loop,
            // Three INDEPENDENT single-phase parts (LV08) or one part
            // (LV06/LV07) — never the GT current-sharing phase stack.
            stack_config: 0x0000, // single module
            sync_config: 0x10,    // SYNC disabled
            compensation: None,
            tolerate_isolated_cml: false,
            vout_ov_fault_ratio: l.vout_ov_fault_ratio,
            vout_ov_warn_ratio: l.vout_ov_warn_ratio,
            vout_uv_warn_ratio: l.vout_uv_warn_ratio,
            vout_uv_fault_ratio: l.vout_uv_fault_ratio,
            vout_margin_high_ratio: 1.10,
            vout_margin_low_ratio: 0.90,
            switch_freq_khz: l.switch_freq_khz,
            ton_rise_ms: 3,
            ot_warn_c: 105,
            ot_fault_c: 145,
            phase_register: 0x00, // single-phase per part — no PHASE broadcast
        }
    }

    /// Config for the Lucky Miner LV08 (9x BM1366 parallel on one ~1.2 V rail,
    /// THREE paralleled TPS546 at 0x24/0x7F/0x14, 12 V input). The limits are
    /// applied to EVERY regulator in the set; the 35 A warn / 40 A fault OC
    /// limits are PER REGULATOR (~39 A total load shared three ways).
    pub fn lucky_lv08() -> Self {
        Self::lucky_from_limits()
    }

    /// Config for the Lucky Miner LV06/LV07 (1-2x BM1366, ONE TPS546 at 0x24,
    /// 12 V input). Same vendor limit set as LV08 (LVXX shares one case for
    /// LV06/LV07/LV08); only the address-set size differs.
    pub fn lucky_single() -> Self {
        Self::lucky_from_limits()
    }
}

impl Tps546 {
    /// Initialize the TPS546 voltage regulator set.
    ///
    /// `addrs` is the ORDERED regulator address set: `[0x24]` for every board
    /// except the Lucky LV08, which passes
    /// `tps546_guard::LUCKY_LV08_TPS546_ADDRS` (`[0x24, 0x7F, 0x14]`).
    /// Probes EVERY address, reads each device's VOUT_MODE exponent, and
    /// configures protection limits on each regulator. Fail-closed by
    /// construction: if ANY regulator in the set is missing or refuses init,
    /// the whole init fails and the supervisor never permits mining on a
    /// partially-initialized / partially-limited power stage — driving only
    /// 0x24 on an LV08 would leave two-thirds of a ~140 W stage unlimited
    /// and invisible.
    pub fn new(
        i2c: &mut I2cBus,
        addrs: &[u8],
        config: &Tps546Config,
        voltage_domains: u16,
        expects_12v_input: bool,
    ) -> Result<Self, PowerError> {
        if addrs.is_empty() {
            return Err(PowerError::InitFailed(
                "empty TPS546 address set".to_string(),
            ));
        }

        let mut channels = Vec::with_capacity(addrs.len());
        for &addr in addrs {
            // Verify device is present
            if !i2c.probe(addr) {
                error!(
                    "TPS546 at 0x{:02x} did not ACK ({} of {} in set) — refusing partial power-stage init",
                    addr,
                    channels.len() + 1,
                    addrs.len()
                );
                return Err(PowerError::NoRegulatorFound);
            }

            // Read VOUT_MODE to get the exponent for ULINEAR16 conversions
            let vout_mode = i2c.read_reg_u8(addr, pmbus::VOUT_MODE)?;
            // VOUT_MODE bits[4:0] = signed exponent (two's complement, 5 bits)
            let exponent_raw = vout_mode & 0x1F;
            let vout_exponent = if exponent_raw > 15 {
                exponent_raw as i8 - 32
            } else {
                exponent_raw as i8
            };
            // Only absolute ULINEAR16 (bits[7:5] == 0) with a sane TPS546
            // exponent (-12..=-4) may be used. Refuse unsupported/relative modes
            // BEFORE writing any PMBus register.
            if vout_mode & 0xE0 != 0 || !(-12..=-4).contains(&vout_exponent) {
                error!(
                    "TPS546 at 0x{:02x}: unsupported VOUT_MODE=0x{:02x} (exponent={}) — refusing before any register write",
                    addr, vout_mode, vout_exponent
                );
                return Err(PowerError::InitFailed(format!(
                    "TPS546 0x{addr:02x}: unsupported VOUT_MODE 0x{vout_mode:02x}"
                )));
            }

            info!(
                "TPS546 at 0x{:02x}: VOUT_MODE=0x{:02x}, exponent={}",
                addr, vout_mode, vout_exponent
            );

            channels.push(Tps546Channel {
                addr,
                vout_exponent,
                cml_fault_count: 0,
                cml_window_start_ms: 0,
            });
        }

        let tps = Self {
            channels,
            voltage_domains,
            expects_12v_input,
            tolerate_isolated_cml: config.tolerate_isolated_cml,
        };

        // XPSAFE-2 (default-off feature): ARM the HAL fault-limit write guard
        // BEFORE configuring limits, so the legitimate `configure_limits` writes
        // below still go through, then LATCH it after init so any later stray
        // write to a protection-limit register is refused. Cross-pollinated from
        // DCENT_OS's per-bus EEPROM write denylist. No-op unless the
        // `tps546-fault-limit-guard` feature is enabled — field-proven boards are
        // byte-for-byte unchanged. One arm/latch covers the WHOLE address set
        // (the guard predicate spans all guarded TPS546 addresses).
        #[cfg(feature = "tps546-fault-limit-guard")]
        i2c.arm_tps546_fault_limit_guard();

        for ch in &tps.channels {
            // Turn off output first while configuring
            i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_OFF)?;

            // Configure ON_OFF_CONFIG so TPS546 responds to OPERATION commands
            // Bits: PU(0x10) | CMD(0x08) | POLARITY(0x02) | DELAY(0x01) = 0x1B
            i2c.write_reg_u8(ch.addr, 0x02, 0x1B)?; // PMBUS_ON_OFF_CONFIG = 0x02
            info!("TPS546 0x{:02x}: ON_OFF_CONFIG set to 0x1B", ch.addr);

            // Clear any latched faults from previous run
            let _ = i2c.write(ch.addr, &[0x03]); // PMBUS_CLEAR_FAULTS
            std::thread::sleep(std::time::Duration::from_millis(10));
            info!("TPS546 0x{:02x}: Faults cleared", ch.addr);
        }

        // Configure protection limits (on every regulator in the set)
        tps.configure_limits(i2c, config)?;

        // ── XPSAFE-11: clear the CML this init just created ───────────────────
        //
        // `CLEAR_FAULTS` above runs BEFORE `configure_limits`, so any protection
        // write the part REFUSES latches STATUS_CML and it survives into the
        // supervisor. On a Hex Supra that meant `STATUS_WORD = 0x0202` on an
        // electrically healthy rail (VOUT 3.646 V, VIN 11.7 V, IOUT 20.3 A,
        // 51 C) and the unconditional POWER FAULT hard-kill firing ~17 s into
        // every run — the board died from the recorded evidence of its own
        // configuration, having mined happily up to that point.
        //
        // This is deliberately NOT hiding the failure. Every refused write has
        // already logged loudly, with the IC's own STATUS_CML byte and the
        // effective limit read back from the register. What is discarded here is
        // only the latched flag, so that a CML seen later by the supervisor
        // means what it is supposed to mean: a communication fault that happened
        // AT RUNTIME. The hard-kill itself is untouched and still unconditional.
        for ch in &tps.channels {
            let _ = i2c.write(ch.addr, &[0x03]); // PMBUS_CLEAR_FAULTS
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        info!("TPS546: post-configuration fault latch cleared (init-time CML is not a runtime fault)");

        // XPSAFE-2: init's legitimate fault-limit writes are done — LATCH the
        // guard so the protection registers are now read-only for the rest of the
        // session. The runtime voltage path (VOUT_COMMAND/OPERATION) is unaffected.
        #[cfg(feature = "tps546-fault-limit-guard")]
        i2c.latch_tps546_fault_limit_guard();

        info!(
            "TPS546 initialized: {} regulator(s), VIN_ON={:.1}V, VOUT_DEFAULT={:.1}V, domains={}",
            tps.channels.len(),
            config.vin_on,
            config.vout_default,
            voltage_domains
        );

        Ok(tps)
    }

    /// Initialize with the default single-regulator set (0x24).
    pub fn new_default(
        i2c: &mut I2cBus,
        config: &Tps546Config,
        voltage_domains: u16,
        expects_12v_input: bool,
    ) -> Result<Self, PowerError> {
        Self::new(
            i2c,
            crate::tps546_guard::SINGLE_TPS546_ADDR_SET,
            config,
            voltage_domains,
            expects_12v_input,
        )
    }

    /// Configure all protection limits on EVERY TPS546 in the set.
    ///
    /// Kept as the single `configure_limits(i2c, config)` entry point (the
    /// XPSAFE-2 arm→configure→latch ordering contract in `dcentaxe-core`
    /// pins this call site); iterates the per-regulator body over each channel.
    fn configure_limits(&self, i2c: &mut I2cBus, config: &Tps546Config) -> Result<(), PowerError> {
        for ch in &self.channels {
            self.configure_limits_channel(i2c, config, ch)?;
        }
        Ok(())
    }

    /// Configure all protection limits on ONE regulator channel.
    fn configure_limits_channel(
        &self,
        i2c: &mut I2cBus,
        config: &Tps546Config,
        ch: &Tps546Channel,
    ) -> Result<(), PowerError> {
        // PMBus writes need inter-command delays — the TPS546 clock-stretches
        // and can timeout if commands are sent back-to-back too fast.
        // ESP-Miner's TPS546 init takes ~400ms for 20+ register writes.
        use std::thread;
        use std::time::Duration;
        const PMBUS_DELAY: Duration = Duration::from_millis(5);
        // XPSAFE-10: bounded retry for the warn-and-continue protection writes.
        // Cheap (each retry costs one PMBUS_DELAY) and it cannot mask a genuine
        // rejection — a register the part truly refuses still fails all attempts
        // and still warns, now with the IC's own STATUS_CML attached.
        const PMBUS_WRITE_ATTEMPTS: u32 = 3;

        // VIN thresholds (Linear11 format)
        i2c.write_reg_u16_le(ch.addr, pmbus::VIN_ON, f32_to_pmbus_linear11(config.vin_on))
            .map_err(|e| {
                error!("TPS546 0x{:02x}: VIN_ON write failed: {}", ch.addr, e);
                e
            })?;
        thread::sleep(PMBUS_DELAY);
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VIN_OFF,
            f32_to_pmbus_linear11(config.vin_off),
        )
        .map_err(|e| {
            error!("TPS546 0x{:02x}: VIN_OFF write failed: {}", ch.addr, e);
            e
        })?;
        thread::sleep(PMBUS_DELAY);

        if config.vin_uv_warn > 0.0 {
            i2c.write_reg_u16_le(
                ch.addr,
                pmbus::VIN_UV_WARN_LIMIT,
                f32_to_pmbus_linear11(config.vin_uv_warn),
            )
            .map_err(|e| {
                error!("TPS546 0x{:02x}: VIN_UV_WARN write failed: {}", ch.addr, e);
                e
            })?;
            thread::sleep(PMBUS_DELAY);
        }

        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VIN_OV_FAULT_LIMIT,
            f32_to_pmbus_linear11(config.vin_ov_fault),
        )
        .map_err(|e| {
            error!("TPS546 0x{:02x}: VIN_OV_FAULT write failed: {}", ch.addr, e);
            e
        })?;
        thread::sleep(PMBUS_DELAY);

        // XPSAFE-11a: VOUT_SCALE_LOOP must precede every VOUT-referenced
        // register. It declares the feedback-divider ratio, i.e. how a rail
        // voltage maps onto the IC's internal reference range. This board runs
        // three series domains at 0.125 scale; until it is written the part is
        // still on its NVM scaling, so a 3.6 V-referenced protection limit
        // lands outside the representable internal range and is refused as
        // invalid data (STATUS_CML=0x40). It used to be written near the END of
        // this function, AFTER the four VOUT limits it governs.
        // Scale loop gain
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VOUT_SCALE_LOOP,
            f32_to_pmbus_linear11(config.scale_loop),
        )
        .map_err(|e| {
            error!(
                "TPS546 0x{:02x}: VOUT_SCALE_LOOP write failed: {}",
                ch.addr, e
            );
            e
        })?;
        thread::sleep(PMBUS_DELAY);

        // VOUT limits (ULINEAR16 format)
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VOUT_MIN,
            f32_to_pmbus_ulinear16(config.vout_min, ch.vout_exponent),
        )
        .map_err(|e| {
            error!("TPS546 0x{:02x}: VOUT_MIN write failed: {}", ch.addr, e);
            e
        })?;
        thread::sleep(PMBUS_DELAY);
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VOUT_MAX,
            f32_to_pmbus_ulinear16(config.vout_max, ch.vout_exponent),
        )
        .map_err(|e| {
            error!("TPS546 0x{:02x}: VOUT_MAX write failed: {}", ch.addr, e);
            e
        })?;
        thread::sleep(PMBUS_DELAY);

        // ── XPSAFE-11: seed VOUT_COMMAND before the limits that reference it ──
        //
        // The four VOUT protection thresholds below are validated by the IC
        // AGAINST THE CURRENT VOUT_COMMAND, not in isolation. Until this write
        // existed, `configure_limits` ran while VOUT_COMMAND still held the
        // part's NVM default, so on a 3-series-domain Hex (3.6 V rail) every
        // one of them was out of range and the IC rejected all four with
        // `STATUS_CML = 0x40` ("invalid or unsupported data received").
        //
        // The rejections were not cosmetic. `CLEAR_FAULTS` runs BEFORE this
        // function, so the resulting CML latch survived into the supervisor,
        // which read `STATUS_WORD = 0x0202` on an electrically healthy rail and
        // executed the unconditional POWER FAULT hard-kill ~17 s into every
        // run. The board both ran with unconfigured protection AND died from
        // the evidence of that failure.
        //
        // Two observations pinned the mechanism on live hardware rather than
        // from the datasheet:
        //   * A 150 ms settle after the enable GPIO changed nothing, so it is
        //     not a regulator power-on timing window.
        //   * `VOUT_MARGIN_LOW` writes the SAME 3.24 V that `VOUT_UV_WARN`
        //     rejects, and succeeds — margin registers are operating-point
        //     offsets and are not range-checked against VOUT_COMMAND, while the
        //     protection limits are.
        //
        // Writing VOUT_COMMAND here is safe: `OPERATION` was set to
        // `OPERATION_OFF` at the top of init and the rail is still commanded
        // off, so this only sets the target the limits are checked against. The
        // real operating point is written later by `set_voltage`.
        if let Err(e) = i2c.write_reg_u16_le(
            ch.addr,
            pmbus::VOUT_COMMAND,
            f32_to_pmbus_ulinear16(config.vout_default, ch.vout_exponent),
        ) {
            // Non-fatal on its own: the limit writes below will fail loudly and
            // visibly if the reference voltage never landed.
            warn!(
                "TPS546 0x{:02x}: VOUT_COMMAND seed write failed: {} — the VOUT protection \
                 limits below are likely to be rejected as out-of-range",
                ch.addr, e
            );
        }
        thread::sleep(PMBUS_DELAY);

        // ── Pass-5 audit: VOUT fault/warn thresholds ─────────────────────
        // POR defaults are tight (~115% / ~80%); ESP-Miner widens to
        // 1.25× / 1.16× / 0.90× / 0.75× of vout_default. Without these,
        // GT load transients can overshoot the stock VOUT_OV threshold and
        // trigger STATUS_WORD=0x8223 (root cause of intermittent reboot
        // loops on Gamma Turbo). All non-fatal: warn-and-continue on NACK.
        let vout_thresholds: &[(u8, &str, f32)] = &[
            (
                pmbus::VOUT_OV_FAULT_LIMIT,
                "VOUT_OV_FAULT",
                config.vout_ov_fault_ratio,
            ),
            (
                pmbus::VOUT_OV_WARN_LIMIT,
                "VOUT_OV_WARN",
                config.vout_ov_warn_ratio,
            ),
            (
                pmbus::VOUT_UV_WARN_LIMIT,
                "VOUT_UV_WARN",
                config.vout_uv_warn_ratio,
            ),
            (
                pmbus::VOUT_UV_FAULT_LIMIT,
                "VOUT_UV_FAULT",
                config.vout_uv_fault_ratio,
            ),
            (
                pmbus::VOUT_MARGIN_HIGH,
                "VOUT_MARGIN_H",
                config.vout_margin_high_ratio,
            ),
            (
                pmbus::VOUT_MARGIN_LOW,
                "VOUT_MARGIN_L",
                config.vout_margin_low_ratio,
            ),
        ];
        for (reg, name, ratio) in vout_thresholds {
            if *ratio <= 0.0 {
                continue;
            }
            let raw = f32_to_pmbus_ulinear16(config.vout_default * ratio, ch.vout_exponent);
            // XPSAFE-10: retry with the SAME inter-command delay the success path
            // uses. The old error arm skipped `PMBUS_DELAY` entirely, so one
            // rejected write was immediately followed by the next — turning a
            // single NACK into a burst of them. Retrying also separates a
            // transient bus NACK from a register the part genuinely refuses.
            let mut last_err = None;
            for attempt in 1..=PMBUS_WRITE_ATTEMPTS {
                match i2c.write_reg_u16_le(ch.addr, *reg, raw) {
                    Ok(()) => {
                        if attempt > 1 {
                            info!(
                                "TPS546 0x{:02x}: {} write succeeded on attempt {}",
                                ch.addr, name, attempt
                            );
                        }
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        thread::sleep(PMBUS_DELAY);
                    }
                }
            }
            thread::sleep(PMBUS_DELAY);
            if let Some(e) = last_err {
                // XPSAFE-11: report the limit the part is ACTUALLY enforcing.
                //
                // Measured on a Hex Supra (2026-09-03): these four registers are
                // writable — echoing back each one's own current value succeeds —
                // but every rail-referenced value this driver computes is refused
                // with STATUS_CML=0x40 ("invalid or unsupported data"). The part
                // holds ~1 V-domain defaults (OV_FAULT 1.148 V, OV_WARN 1.090 V,
                // UV_WARN 0.910 V, UV_FAULT 0.850 V) while we offer 4.500 /
                // 4.176 / 3.240 / 2.700 V derived from the 3.6 V three-domain
                // rail. VOUT_COMMAND, VOUT_MIN/MAX and the MARGIN registers all
                // accept rail-domain values, so the four PROTECTION limits are
                // evidently scaled differently on a multi-domain board.
                //
                // The correct scaling needs the TPS546D24A datasheet: writing a
                // guessed threshold to a last-line protection register on a 100 W
                // rail is not something to determine by trial. Until then the
                // registers keep the part's own defaults — the same state every
                // Hex Supra has always run in, including under stock AxeOS, whose
                // upstream ESP-Miner values these are.
                let effective = i2c
                    .read_reg_u16_le(ch.addr, *reg)
                    .map(|v| pmbus_ulinear16_to_f32(v, ch.vout_exponent));
                warn!(
                    "TPS546 0x{:02x}: {} REFUSED after {} attempts ({}; STATUS_CML=0x{:02x}) — \
                     wanted {:.3} V, register stays at {} — protection limit is the part default, \
                     NOT the configured value",
                    ch.addr,
                    name,
                    PMBUS_WRITE_ATTEMPTS,
                    e,
                    i2c.read_reg_u8(ch.addr, pmbus::STATUS_CML).unwrap_or(0xFF),
                    config.vout_default * ratio,
                    match effective {
                        Ok(v) => format!("{v:.3} V"),
                        Err(_) => "unreadable".to_string(),
                    }
                );
            }
        }

        // ── Pass-5 audit: fault response policies ─────────────────────────
        // Hiccup-retry on VIN_OV (0xB7), latch-off on IOUT_OC (0xC0),
        // retry-after-cool on OT (0xFF). Matches ESP-Miner upstream.
        let fault_responses: &[(u8, &str, u8)] = &[
            (pmbus::VIN_OV_FAULT_RESPONSE, "VIN_OV_FAULT_RESP", 0xB7),
            (pmbus::IOUT_OC_FAULT_RESPONSE, "IOUT_OC_FAULT_RESP", 0xC0),
            (pmbus::OT_FAULT_RESPONSE, "OT_FAULT_RESP", 0xFF),
        ];
        for (reg, name, val) in fault_responses {
            // XPSAFE-10: same bounded retry as the VOUT thresholds above.
            let mut last_err = None;
            for attempt in 1..=PMBUS_WRITE_ATTEMPTS {
                match i2c.write_reg_u8(ch.addr, *reg, *val) {
                    Ok(()) => {
                        if attempt > 1 {
                            info!(
                                "TPS546 0x{:02x}: {} write succeeded on attempt {}",
                                ch.addr, name, attempt
                            );
                        }
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        thread::sleep(PMBUS_DELAY);
                    }
                }
            }
            thread::sleep(PMBUS_DELAY);
            if let Some(e) = last_err {
                warn!(
                    "TPS546 0x{:02x}: {} write failed after {} attempts: {} (STATUS_CML=0x{:02x})",
                    ch.addr,
                    name,
                    PMBUS_WRITE_ATTEMPTS,
                    e,
                    i2c.read_reg_u8(ch.addr, pmbus::STATUS_CML).unwrap_or(0xFF)
                );
            }
        }

        // ── Pass-5 audit: TPS546 die over-temp thresholds ───────────────
        if config.ot_warn_c > 0 {
            match i2c.write_reg_u16_le(
                ch.addr,
                pmbus::OT_WARN_LIMIT,
                f32_to_pmbus_linear11(config.ot_warn_c as f32),
            ) {
                Ok(()) => thread::sleep(PMBUS_DELAY),
                Err(e) => warn!(
                    "TPS546 0x{:02x}: OT_WARN_LIMIT write failed: {}",
                    ch.addr, e
                ),
            }
        }
        if config.ot_fault_c > 0 {
            match i2c.write_reg_u16_le(
                ch.addr,
                pmbus::OT_FAULT_LIMIT,
                f32_to_pmbus_linear11(config.ot_fault_c as f32),
            ) {
                Ok(()) => thread::sleep(PMBUS_DELAY),
                Err(e) => warn!(
                    "TPS546 0x{:02x}: OT_FAULT_LIMIT write failed: {}",
                    ch.addr, e
                ),
            }
        }

        // Output current limits (Linear11 format)
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::IOUT_OC_WARN_LIMIT,
            f32_to_pmbus_linear11(config.iout_oc_warn),
        )
        .map_err(|e| {
            error!("TPS546 0x{:02x}: IOUT_OC_WARN write failed: {}", ch.addr, e);
            e
        })?;
        thread::sleep(PMBUS_DELAY);
        i2c.write_reg_u16_le(
            ch.addr,
            pmbus::IOUT_OC_FAULT_LIMIT,
            f32_to_pmbus_linear11(config.iout_oc_fault),
        )
        .map_err(|e| {
            error!(
                "TPS546 0x{:02x}: IOUT_OC_FAULT write failed: {}",
                ch.addr, e
            );
            e
        })?;
        thread::sleep(PMBUS_DELAY);

        // ── Pass-5 audit: switching frequency ─────────────────────────────
        // GT external L/C is tuned for 650 kHz. PMBus default is 500 kHz —
        // wrong frequency increases ripple and is a co-factor in VOUT_OV.
        if config.switch_freq_khz > 0 {
            match i2c.write_reg_u16_le(
                ch.addr,
                pmbus::FREQUENCY_SWITCH,
                f32_to_pmbus_linear11(config.switch_freq_khz as f32),
            ) {
                Ok(()) => {
                    thread::sleep(PMBUS_DELAY);
                    info!(
                        "TPS546 0x{:02x}: FREQUENCY_SWITCH = {} kHz",
                        ch.addr, config.switch_freq_khz
                    );
                }
                Err(e) => warn!(
                    "TPS546 0x{:02x}: FREQUENCY_SWITCH write failed: {}",
                    ch.addr, e
                ),
            }
        }

        // ── Pass-5 audit: soft-start ramp time ────────────────────────────
        // 3 ms ramp avoids overshoot at enable on multi-phase GT (POR=2 ms).
        if config.ton_rise_ms > 0 {
            match i2c.write_reg_u16_le(
                ch.addr,
                pmbus::TON_RISE,
                f32_to_pmbus_linear11(config.ton_rise_ms as f32),
            ) {
                Ok(()) => {
                    thread::sleep(PMBUS_DELAY);
                    info!(
                        "TPS546 0x{:02x}: TON_RISE = {} ms",
                        ch.addr, config.ton_rise_ms
                    );
                }
                Err(e) => warn!("TPS546 0x{:02x}: TON_RISE write failed: {}", ch.addr, e),
            }
            match i2c.write_reg_u16_le(ch.addr, pmbus::TON_DELAY, f32_to_pmbus_linear11(0.0)) {
                Ok(()) => thread::sleep(PMBUS_DELAY),
                Err(e) => warn!("TPS546 0x{:02x}: TON_DELAY write failed: {}", ch.addr, e),
            }
        }

        // Multi-phase MFR-register configuration. GT has two hardware revs:
        //   * v800 "strapped": phases configured via HW strap pins; writing
        //     MFR regs is redundant and can I2C-time-out on the GT silicon.
        //   * v801 "strapless": MFR regs MUST be written to get 2-phase op;
        //     without them a VOUT_OV fault fires at ~25 s full load.
        // We read STACK_CONFIG first: 0x0001 → strapped, skip writes;
        // 0x0000 → strapless, write the full multi-phase config.
        let mut needs_mfr_writes = config.stack_config != 0x0000
            || config.sync_config != 0x10
            || config.compensation.is_some();
        if needs_mfr_writes {
            match i2c.read_reg_u16_le(ch.addr, pmbus::MFR_SPECIFIC_21) {
                Ok(current) => {
                    info!(
                        "TPS546 0x{:02x}: live STACK_CONFIG=0x{:04x}",
                        ch.addr, current
                    );
                    if current == config.stack_config && current != 0x0000 {
                        info!(
                            "TPS546: strapped board detected (STACK_CONFIG matches) — skipping MFR writes"
                        );
                        needs_mfr_writes = false;
                    } else {
                        info!("TPS546: strapless board detected — writing STACK/SYNC/COMPENSATION");
                    }
                }
                Err(e) => {
                    warn!(
                        "TPS546: STACK_CONFIG read failed ({}) — skipping MFR writes to avoid bus corruption",
                        e
                    );
                    needs_mfr_writes = false;
                }
            }
        }

        if needs_mfr_writes && config.stack_config != 0x0000 {
            match i2c.write_reg_u16_le(ch.addr, pmbus::MFR_SPECIFIC_21, config.stack_config) {
                Ok(()) => {
                    thread::sleep(PMBUS_DELAY);
                    info!("TPS546: STACK_CONFIG=0x{:04x} written", config.stack_config);
                }
                Err(e) => {
                    warn!("TPS546: STACK_CONFIG write failed: {}", e);
                }
            }
        }

        if needs_mfr_writes && config.sync_config != 0x10 {
            match i2c.write_reg_u8(ch.addr, pmbus::MFR_SPECIFIC_32, config.sync_config) {
                Ok(()) => {
                    thread::sleep(PMBUS_DELAY);
                    info!("TPS546: SYNC_CONFIG=0x{:02x} written", config.sync_config);
                }
                Err(e) => {
                    warn!("TPS546: SYNC_CONFIG write failed: {}", e);
                }
            }
        }

        if needs_mfr_writes {
            if let Some(comp) = &config.compensation {
                let mut buf = [0u8; 6];
                buf[0] = pmbus::MFR_SPECIFIC_12;
                buf[1..6].copy_from_slice(comp);
                match i2c.write(ch.addr, &buf) {
                    Ok(()) => {
                        thread::sleep(PMBUS_DELAY);
                        info!("TPS546: COMPENSATION written ({} bytes)", comp.len());
                    }
                    Err(e) => {
                        warn!("TPS546: COMPENSATION write failed: {}", e);
                    }
                }
            }
        }

        // ── Pass-5 audit: PHASE register for multi-TPS546 stacks ──────────
        // 0xFF broadcasts OPERATION/VOUT_COMMAND to all phases on strapless
        // GT v801. Skipped on strapped v800 (would NACK). Single-phase
        // boards leave at 0x00. (Lucky LV08 is deliberately NOT this path:
        // its three regulators are independent single-phase parts, each
        // configured through this per-channel loop with phase_register=0x00.)
        if needs_mfr_writes && config.phase_register != 0x00 {
            match i2c.write_reg_u8(ch.addr, pmbus::PHASE, config.phase_register) {
                Ok(()) => {
                    thread::sleep(PMBUS_DELAY);
                    info!("TPS546: PHASE=0x{:02x} written", config.phase_register);
                }
                Err(e) => warn!("TPS546: PHASE write failed: {}", e),
            }
        }

        // Set default output voltage (this regulator)
        self.set_vout_raw_channel(i2c, ch, config.vout_default)?;

        Ok(())
    }

    /// Write VOUT_COMMAND on ONE regulator channel.
    fn set_vout_raw_channel(
        &self,
        i2c: &mut I2cBus,
        ch: &Tps546Channel,
        voltage_v: f32,
    ) -> Result<(), PowerError> {
        let raw = f32_to_pmbus_ulinear16(voltage_v, ch.vout_exponent);
        i2c.write_reg_u16_le(ch.addr, pmbus::VOUT_COMMAND, raw)
            .map_err(|e| {
                error!("TPS546 0x{:02x}: VOUT_COMMAND write failed: {}", ch.addr, e);
                e
            })?;
        Ok(())
    }

    /// Set the output voltage in volts (total across all voltage domains),
    /// BROADCAST to every regulator in the set with the same setpoint
    /// (LVXX `vcore.c:182-187` loops all three LV08 addresses).
    ///
    /// For single-ASIC boards, this sets the per-ASIC voltage directly.
    /// For Hex boards, the per-ASIC voltage is total_voltage / voltage_domains.
    ///
    /// A mid-broadcast write failure propagates `Err` immediately; the
    /// `main.rs` supervisor treats any power error on this path as
    /// fail-closed, so paralleled regulators can never be left mining at
    /// diverged setpoints.
    fn set_vout_raw(&self, i2c: &mut I2cBus, voltage_v: f32) -> Result<(), PowerError> {
        for ch in &self.channels {
            self.set_vout_raw_channel(i2c, ch, voltage_v)?;
        }
        Ok(())
    }

    /// Set the ASIC core voltage in millivolts.
    ///
    /// This is the per-ASIC voltage. For Hex boards with series-connected
    /// ASICs, the actual regulator output is voltage_mv * voltage_domains.
    ///
    /// Example: set_voltage_mv(1220) on a Hex board (3 domains):
    ///   TPS546 output = 1.22V * 3 = 3.66V
    ///   Each domain pair runs at 1.22V across 2 series ASICs
    pub fn set_voltage_mv(&self, i2c: &mut I2cBus, voltage_mv: u16) -> Result<(), PowerError> {
        // HALPWR-3 defense-in-depth: `voltage_mv` is the PER-ASIC core voltage
        // (the total rail is voltage_mv * voltage_domains). No real BitAxe board
        // runs a per-ASIC core above ~1.55 V, so refuse (fail-closed) any per-ASIC
        // request above the absolute chip-safe driver ceiling regardless of
        // caller, even though `PowerManager::set_voltage`'s board clamp normally
        // runs first. This never raises the board clamp — it only makes the raw
        // driver self-protecting. (The TPS546's own VOUT_MAX register is the other
        // line of defense; this guard is in addition to it.)
        if !crate::safety::voltage_within_driver_ceiling(
            voltage_mv,
            crate::safety::DRIVER_VOLTAGE_CEILING_MV,
        ) {
            error!(
                "TPS546: per-ASIC voltage {} mV exceeds driver ceiling {} mV — refusing",
                voltage_mv,
                crate::safety::DRIVER_VOLTAGE_CEILING_MV
            );
            return Err(PowerError::VoltageOutOfRange {
                requested_mv: voltage_mv,
                max_mv: crate::safety::DRIVER_VOLTAGE_CEILING_MV,
                min_mv: 0,
            });
        }

        // Rail derivation lives in `safety::rail_voltage_v` so it is host-testable:
        // this method needs a live `I2cBus`, so an inline multiply here was
        // unpinned — deleting it left the whole host suite green while every
        // multi-domain rail collapsed to the per-ASIC value.
        let total_v = crate::safety::rail_voltage_v(voltage_mv, self.voltage_domains);

        if self.voltage_domains > 1 {
            info!(
                "TPS546: Setting {} mV per domain -> {:.3}V total ({} domains)",
                voltage_mv, total_v, self.voltage_domains
            );
        } else {
            info!(
                "TPS546: Setting voltage to {} mV ({:.3}V)",
                voltage_mv, total_v
            );
        }

        self.set_vout_raw(i2c, total_v)
    }

    /// Read one channel's READ_VOUT (volts). A failure names the regulator so
    /// a dead LV08 part is identifiable on the bench, then propagates `Err` —
    /// aggregates must NEVER silently skip a regulator that stopped answering.
    fn read_vout_channel(&self, i2c: &mut I2cBus, ch: &Tps546Channel) -> Result<f32, PowerError> {
        let raw = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_VOUT)
            .map_err(|e| {
                error!("TPS546 0x{:02x}: READ_VOUT failed: {}", ch.addr, e);
                e
            })?;
        Ok(pmbus_ulinear16_to_f32(raw, ch.vout_exponent))
    }

    /// Read one channel's READ_IOUT (amps); failure names the regulator.
    fn read_iout_channel(&self, i2c: &mut I2cBus, ch: &Tps546Channel) -> Result<f32, PowerError> {
        let raw = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_IOUT)
            .map_err(|e| {
                error!("TPS546 0x{:02x}: READ_IOUT failed: {}", ch.addr, e);
                e
            })?;
        Ok(pmbus_linear11_to_f32(raw))
    }

    /// Read the actual output voltage in volts.
    ///
    /// Multi-regulator sets report the MAX across regulators (LVXX
    /// `vcore.c:197-207`) — on a shared parallel rail the readings agree to
    /// within regulation tolerance, and max is the conservative choice for
    /// over-voltage-facing consumers. Any regulator failing to answer makes
    /// the whole read fail (visible, not averaged away).
    pub fn get_vout(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let mut readings: Vec<f32> = Vec::with_capacity(self.channels.len());
        for ch in &self.channels {
            readings.push(self.read_vout_channel(i2c, ch)?);
        }
        crate::tps546_guard::max_regulator_reading(&readings).ok_or(PowerError::NoRegulatorFound)
    }

    /// Read the per-ASIC voltage in millivolts.
    pub fn get_voltage_mv(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let total_v = self.get_vout(i2c)?;
        let per_asic_v = total_v / self.voltage_domains as f32;
        Ok(per_asic_v * 1000.0)
    }

    /// Read the output current in amps — the SUM across all regulators in the
    /// set (LVXX `power.c:24-37`): three paralleled parts each carry a share
    /// of the rail current. Any regulator failing to answer fails the read.
    pub fn get_iout(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let mut readings: Vec<f32> = Vec::with_capacity(self.channels.len());
        for ch in &self.channels {
            readings.push(self.read_iout_channel(i2c, ch)?);
        }
        Ok(crate::tps546_guard::sum_regulator_current_a(&readings))
    }

    /// Read the output current in milliamps.
    pub fn get_current_ma(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        Ok(self.get_iout(i2c)? * 1000.0)
    }

    /// Combined per-regulator output power and current:
    /// `(Σ vout_i × iout_i, Σ iout_i)` — the vendor LV08 aggregation
    /// (LVXX `power.c:24-37`), degenerate `(v×i, i)` for a single regulator.
    /// Does NOT include the board power offset; `PowerManager` adds it once.
    pub fn get_output_power_and_current(&self, i2c: &mut I2cBus) -> Result<(f32, f32), PowerError> {
        let mut pairs: Vec<(f32, f32)> = Vec::with_capacity(self.channels.len());
        for ch in &self.channels {
            let vout = self.read_vout_channel(i2c, ch)?;
            let iout = self.read_iout_channel(i2c, ch)?;
            pairs.push((vout, iout));
        }
        let power_w = crate::tps546_guard::sum_regulator_power_w(&pairs, 0.0);
        let iouts: Vec<f32> = pairs.iter().map(|&(_, i)| i).collect();
        let current_a = crate::tps546_guard::sum_regulator_current_a(&iouts);
        Ok((power_w, current_a))
    }

    /// Read the input (supply) voltage in volts (MAX across the set — all
    /// regulators share one input rail; LVXX `power.c:51-61`).
    pub fn get_vin(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let mut readings: Vec<f32> = Vec::with_capacity(self.channels.len());
        for ch in &self.channels {
            let raw = i2c.read_reg_u16_le(ch.addr, pmbus::READ_VIN).map_err(|e| {
                error!("TPS546 0x{:02x}: READ_VIN failed: {}", ch.addr, e);
                e
            })?;
            readings.push(pmbus_linear11_to_f32(raw));
        }
        crate::tps546_guard::max_regulator_reading(&readings).ok_or(PowerError::NoRegulatorFound)
    }

    /// Read the input voltage in millivolts.
    pub fn get_input_voltage_mv(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        Ok(self.get_vin(i2c)? * 1000.0)
    }

    /// Read the regulator junction temperature in degrees C (MAX across the
    /// set — the hottest of the LV08's three parts is the safety-relevant one;
    /// LVXX `power.c:66-84`).
    pub fn get_temperature(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let mut readings: Vec<f32> = Vec::with_capacity(self.channels.len());
        for ch in &self.channels {
            let raw = i2c
                .read_reg_u16_le(ch.addr, pmbus::READ_TEMPERATURE_1)
                .map_err(|e| {
                    error!("TPS546 0x{:02x}: READ_TEMPERATURE_1 failed: {}", ch.addr, e);
                    e
                })?;
            readings.push(pmbus_linear11_to_f32(raw));
        }
        crate::tps546_guard::max_regulator_reading(&readings).ok_or(PowerError::NoRegulatorFound)
    }

    /// Enable the TPS546 output.
    ///
    /// Reads VIN before enabling and warns if the input voltage is too low
    /// (e.g., Hex or GT board on 5V USB instead of 12V). The TPS546's VIN_ON
    /// threshold will prevent output anyway, but this gives a clear log
    /// message for debugging.
    pub fn enable(&self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        for ch in &self.channels {
            self.enable_channel(i2c, ch)?;
        }
        Ok(())
    }

    /// Enable ONE regulator channel (full clear → VIN pre-check → ON →
    /// status/VOUT verify sequence per regulator, matching the historical
    /// single-regulator flow byte-for-byte when the set has one entry).
    fn enable_channel(&self, i2c: &mut I2cBus, ch: &Tps546Channel) -> Result<(), PowerError> {
        // Clear any latched faults before enabling
        let _ = i2c.write(ch.addr, &[0x03]); // CLEAR_FAULTS
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Pre-check: read VIN to detect wrong power supply
        match i2c.read_reg_u16_le(ch.addr, pmbus::READ_VIN) {
            Ok(raw) => {
                let vin = pmbus_linear11_to_f32(raw);
                info!("TPS546 0x{:02x}: VIN = {:.2}V", ch.addr, vin);
                if self.expects_12v_input && vin < 10.0 {
                    error!(
                        "TPS546: VIN={:.1}V too low for 12V board! \
                         Need 12V supply (VIN_ON threshold is around 11V). 5V USB will NOT work.",
                        vin
                    );
                    return Err(PowerError::InitFailed(format!(
                        "Input voltage {:.1}V too low for 12V board (need 12V, VIN_ON threshold is around 11V)",
                        vin
                    )));
                } else if vin < 4.0 {
                    warn!(
                        "TPS546: VIN={:.1}V — critically low. Check power supply.",
                        vin
                    );
                }
            }
            Err(_) => warn!(
                "TPS546 0x{:02x}: Could not read VIN (device may not be powered)",
                ch.addr
            ),
        }

        i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_ON)?;
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Read STATUS_WORD to check for faults
        match i2c.read_reg_u16_le(ch.addr, pmbus::STATUS_WORD) {
            Ok(status) => {
                if status & 0xFF00 != 0 {
                    warn!(
                        "TPS546 0x{:02x}: STATUS_WORD after enable: 0x{:04X} (faults present!)",
                        ch.addr, status
                    );
                    // Decode specific Hex-relevant faults
                    if status & (1 << 3) != 0 {
                        error!("TPS546: VIN undervoltage! Check the 12V supply for Hex/GT boards.");
                    }
                } else {
                    info!(
                        "TPS546 0x{:02x}: Output ENABLED (STATUS=0x{:04X})",
                        ch.addr, status
                    );
                }
            }
            Err(_) => info!(
                "TPS546 0x{:02x}: Output ENABLED (status read failed)",
                ch.addr
            ),
        }

        // Read actual VOUT to verify the enabled rail reached its setpoint.
        // Fail closed on read failure or out-of-tolerance output: command
        // OPERATION_OFF immediately and return an error so the rail never stays
        // energized in an unverified or sagging/overshoot state.
        let read_vout_raw = match i2c.read_reg_u16_le(ch.addr, pmbus::READ_VOUT) {
            Ok(raw) => raw,
            Err(e) => {
                error!(
                    "TPS546 0x{:02x}: READ_VOUT failed after enable ({}) — commanding OPERATION_OFF",
                    ch.addr, e
                );
                let _ = i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_OFF);
                return Err(PowerError::RegulatorFault {
                    status_word: 0,
                    msg: format!("TPS546 0x{:02x}: READ_VOUT failed after enable: {}", ch.addr, e),
                });
            }
        };
        let vout = pmbus_ulinear16_to_f32(read_vout_raw, ch.vout_exponent);
        if self.voltage_domains > 1 {
            info!(
                "TPS546 0x{:02x}: Actual VOUT = {:.3}V ({:.0}mV per domain, {} domains)",
                ch.addr,
                vout,
                vout / self.voltage_domains as f32 * 1000.0,
                self.voltage_domains
            );
        } else {
            info!("TPS546 0x{:02x}: Actual VOUT = {:.3}V", ch.addr, vout);
        }

        let cmd_raw = match i2c.read_reg_u16_le(ch.addr, pmbus::VOUT_COMMAND) {
            Ok(raw) => raw,
            Err(e) => {
                error!(
                    "TPS546 0x{:02x}: VOUT_COMMAND readback failed after enable ({}) — commanding OPERATION_OFF",
                    ch.addr, e
                );
                let _ = i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_OFF);
                return Err(PowerError::RegulatorFault {
                    status_word: 0,
                    msg: format!(
                        "TPS546 0x{:02x}: VOUT_COMMAND readback failed after enable: {}",
                        ch.addr, e
                    ),
                });
            }
        };
        let cmd_v = pmbus_ulinear16_to_f32(cmd_raw, ch.vout_exponent);
        if !crate::safety::vout_reached_setpoint(
            vout,
            cmd_v,
            self.voltage_domains,
            crate::safety::VOUT_SETTLE_TOL_PER_DOMAIN_MV,
        ) {
            let msg = format!(
                "TPS546 0x{:02x}: rail did not reach setpoint after enable — READ_VOUT={:.3}V vs VOUT_CMD={:.3}V (Δ={:.0}mV, {} domains)",
                ch.addr,
                vout,
                cmd_v,
                (vout - cmd_v).abs() * 1000.0,
                self.voltage_domains
            );
            error!("{} — commanding OPERATION_OFF", msg);
            let _ = i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_OFF);
            return Err(PowerError::RegulatorFault {
                status_word: 0,
                msg,
            });
        }

        Ok(())
    }

    /// Disable the TPS546 output (immediate shutdown) on EVERY regulator.
    ///
    /// Fail-closed detail: even if one channel's OPERATION_OFF write errors,
    /// the remaining channels are STILL commanded off (a partial shutdown that
    /// stops at the first error could leave two LV08 regulators energized).
    /// The first error is returned after all channels were attempted.
    pub fn disable(&self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        let mut first_err: Option<PowerError> = None;
        for ch in &self.channels {
            match i2c.write_reg_u8(ch.addr, pmbus::OPERATION, pmbus::OPERATION_OFF) {
                Ok(()) => info!("TPS546 0x{:02x}: Output DISABLED", ch.addr),
                Err(e) => {
                    error!(
                        "TPS546 0x{:02x}: OPERATION_OFF write failed: {}",
                        ch.addr, e
                    );
                    if first_err.is_none() {
                        first_err = Some(e.into());
                    }
                }
            }
        }
        match first_err {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    /// RESERVED: clear any latched fault bits via PMBus CLEAR_FAULTS (single
    /// byte 0x03) and return the re-read STATUS_WORD. Intended for a future
    /// hardware-validated recovery FSM (clear → cooldown → re-enable at a
    /// reduced setpoint) and is NOT consumed by the current supervisor, which
    /// performs an immediate fail-closed power-off on any fault. Kept because
    /// it is correct, harmless, and the building block such an FSM would need.
    pub fn clear_faults(&self, i2c: &mut I2cBus) -> Result<u16, PowerError> {
        let mut combined: u16 = 0;
        for ch in &self.channels {
            let _ = i2c.write(ch.addr, &[0x03]);
            std::thread::sleep(std::time::Duration::from_millis(10));
            let status = i2c.read_reg_u16_le(ch.addr, pmbus::STATUS_WORD)?;
            info!(
                "TPS546 0x{:02x}: CLEAR_FAULTS → STATUS_WORD=0x{:04x}",
                ch.addr, status
            );
            // OR the per-regulator words so any still-asserted fault anywhere
            // in the set stays visible in the combined return value.
            combined |= status;
        }
        Ok(combined)
    }

    /// Diagnose the input power supply.
    ///
    /// Reads VIN and reports whether the supply voltage matches expectations
    /// for the board type. Hex and GammaTurbo boards need 12V; GammaDuo and most
    /// single-ASIC boards use 5V.
    /// Returns the input voltage in volts, or an error if the supply is wrong.
    pub fn diagnose_input(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let vin = self.get_vin(i2c)?;

        if self.expects_12v_input {
            // Hex and GammaTurbo-class boards expect 12V.
            if vin < 10.0 {
                error!(
                    "TPS546: VIN={:.1}V — board requires 12V supply! \
                     5V USB will not work. VIN_ON threshold is around 11V.",
                    vin
                );
                return Err(PowerError::InitFailed(format!(
                    "VIN={:.1}V too low for 12V board (need 12V)",
                    vin
                )));
            } else if vin > 14.0 {
                error!(
                    "TPS546: VIN={:.1}V exceeds OV_FAULT limit (14V)! Check PSU.",
                    vin
                );
                return Err(PowerError::RegulatorFault {
                    status_word: 0,
                    msg: format!("VIN={:.1}V exceeds 14V OV fault", vin),
                });
            }
            info!("TPS546: VIN={:.2}V (12V supply OK)", vin);
        } else {
            // Single-ASIC board expects 5V
            if vin < 4.0 {
                warn!("TPS546: VIN={:.1}V — low. Check USB-C or barrel jack.", vin);
            } else if vin > 6.5 {
                error!("TPS546: VIN={:.1}V exceeds OV_FAULT limit (6.5V)!", vin);
            } else {
                info!("TPS546: VIN={:.2}V (5V supply OK)", vin);
            }
        }

        Ok(vin)
    }

    /// Check EVERY TPS546 in the set for fault conditions.
    ///
    /// Returns Ok(()) if no faults. A fault on ANY regulator — including a
    /// STATUS_WORD read failure (dead/unreachable part) — propagates `Err`,
    /// which the `main.rs` supervisor turns into the unconditional
    /// `fail_closed_power_off` hard-kill. On an LV08, one of three paralleled
    /// regulators faulting or going silent kills the whole power stage; there
    /// is NO per-regulator soft recovery. The CML two-strike window and
    /// phantom-VOUT_OV detection run PER REGULATOR (each channel keeps its own
    /// strike state), preserving the existing tolerance semantics exactly.
    pub fn check_fault(&mut self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        for idx in 0..self.channels.len() {
            self.check_fault_channel(idx, i2c)?;
        }
        Ok(())
    }

    /// Fault check for ONE regulator channel (historical single-regulator
    /// body, with the CML strike state held per channel).
    fn check_fault_channel(&mut self, idx: usize, i2c: &mut I2cBus) -> Result<(), PowerError> {
        let addr = self.channels[idx].addr;
        let vout_exponent = self.channels[idx].vout_exponent;
        let status = i2c.read_reg_u16_le(addr, pmbus::STATUS_WORD).map_err(|e| {
            error!(
                "TPS546 0x{:02x}: STATUS_WORD read failed ({}) — regulator not answering",
                addr, e
            );
            e
        })?;

        if status == 0 {
            // Age the CML window by wall-clock. A clean poll INSIDE the 60s
            // window must keep the strike alive (HALPWR-1); only a fully-elapsed
            // window forgets it. Old code zeroed the strike on every clean
            // STATUS_WORD, and because the 1st-strike CLEAR_FAULTS guaranteed the
            // next poll read clean, the 2nd strike could never land.
            let now_ms = unsafe { esp_idf_svc::sys::esp_timer_get_time() } as u64 / 1000;
            let dec = advance_cml_window(
                CmlEvent::Clean,
                now_ms,
                self.channels[idx].cml_window_start_ms,
                self.channels[idx].cml_fault_count,
                WINDOW_MS,
            );
            self.channels[idx].cml_fault_count = dec.new_count;
            self.channels[idx].cml_window_start_ms = dec.new_window_start_ms;
            return Ok(());
        }

        // Gamma Turbo boards can latch isolated CML/OTHER status for unsupported
        // or transient PMBus transactions without an actual electrical trip.
        // Preserve real protection shutdowns, but clear these recoverable alerts.
        let isolated_cml = self.tolerate_isolated_cml && (status & !(0x0002 | 0x0200)) == 0;
        if isolated_cml {
            let cml = i2c.read_reg_u8(addr, pmbus::STATUS_CML).unwrap_or(0);
            let fatal_cml = (cml & 0x18) != 0; // MEM or PROC
            if !fatal_cml {
                let mut cml_bits = Vec::new();
                if cml & 0x80 != 0 {
                    cml_bits.push("INVALID_COMMAND");
                }
                if cml & 0x40 != 0 {
                    cml_bits.push("INVALID_DATA");
                }
                if cml & 0x20 != 0 {
                    cml_bits.push("PEC_ERROR");
                }
                if cml & 0x02 != 0 {
                    cml_bits.push("COMM_ERROR");
                }
                if cml_bits.is_empty() {
                    cml_bits.push("UNKNOWN_CML");
                }
                warn!(
                    "TPS546 recoverable GT CML fault: STATUS_WORD=0x{:04x}, STATUS_CML=0x{:02x} ({})",
                    status,
                    cml,
                    cml_bits.join(", ")
                );

                // Two-strike escalation: first CML → silent CLEAR_FAULTS as before
                // (tolerate one transient glitch — no false kill). Second CML
                // inside the 60s window → return Err so the main.rs supervisor
                // performs an immediate fail-closed power-off, before the chips
                // wedge silently and trip a C-side abort that bypasses the Rust
                // panic_hook. (Conservative hard-kill; no soft recovery FSM.)
                let now_ms = unsafe { esp_idf_svc::sys::esp_timer_get_time() } as u64 / 1000;
                let dec = advance_cml_window(
                    CmlEvent::Cml,
                    now_ms,
                    self.channels[idx].cml_window_start_ms,
                    self.channels[idx].cml_fault_count,
                    WINDOW_MS,
                );
                self.channels[idx].cml_fault_count = dec.new_count;
                self.channels[idx].cml_window_start_ms = dec.new_window_start_ms;

                let _ = i2c.write(addr, &[0x03]);
                std::thread::sleep(std::time::Duration::from_millis(10));

                if dec.escalate {
                    let count = dec.strikes;
                    warn!(
                        "TPS546 CML fault repeated ({}x in 60s) — escalating to fail-closed power-off",
                        count
                    );
                    return Err(PowerError::RegulatorFault {
                        status_word: status,
                        msg: format!(
                            "repeated CML fault (count={}, cml=0x{:02x}, bits={})",
                            count,
                            cml,
                            cml_bits.join(", ")
                        ),
                    });
                }

                return Ok(());
            }
        }

        // Phantom-VOUT_OV-with-CML pattern (live-observed 2026-04-25 on GT):
        // STATUS_WORD=0x8223 reports CML+VOUT_OV+VOUT but the snapshot shows
        // READ_VOUT=1.146V vs VOUT_CMD=1.150V — well within spec. The VOUT_OV
        // bit is asserted as a side effect of the same PMBus glitch that set
        // CML INVALID_DATA, NOT an actual overvoltage event. This detection is
        // PROTECTIVE: without it a transient phantom-OV would be reported as a
        // real fault and trigger an UNNECESSARY fail-closed power-off on a
        // healthy miner. When the rail is verified within tolerance we clear it
        // as recoverable (return Ok, no kill); only a repeated/persistent
        // phantom-OV escalates to the conservative hard-kill (see below).
        let has_cml_bit = (status & (1 << 1)) != 0;
        let has_vout_ov_bit = (status & (1 << 5)) != 0;
        if self.tolerate_isolated_cml && has_cml_bit && has_vout_ov_bit {
            // Verify the rail is actually within tolerance (±100 mV of cmd).
            // If true → phantom OV; treat as the same two-strike CML pattern.
            let cmd_raw = i2c.read_reg_u16_le(addr, pmbus::VOUT_COMMAND).unwrap_or(0);
            let cmd_v = pmbus_ulinear16_to_f32(cmd_raw, vout_exponent);
            let read_raw = i2c.read_reg_u16_le(addr, pmbus::READ_VOUT).unwrap_or(0);
            let read_v = pmbus_ulinear16_to_f32(read_raw, vout_exponent);
            // Per-domain compare; for stacked GT the read is the stack total
            // but the cmd is also stack-total so the diff math holds.
            let phantom = cmd_v > 0.0 && read_v > 0.0 && (read_v - cmd_v).abs() < 0.100;
            if phantom {
                let cml = i2c.read_reg_u8(addr, pmbus::STATUS_CML).unwrap_or(0);
                warn!(
                    "TPS546 phantom VOUT_OV-with-CML: STATUS_WORD=0x{:04x} CML=0x{:02x} \
                     READ_VOUT={:.3}V vs VOUT_CMD={:.3}V (Δ={:.0}mV) — clearing as recoverable",
                    status,
                    cml,
                    read_v,
                    cmd_v,
                    (read_v - cmd_v).abs() * 1000.0
                );

                // Same two-strike escalation as isolated CML.
                let now_ms = unsafe { esp_idf_svc::sys::esp_timer_get_time() } as u64 / 1000;
                let dec = advance_cml_window(
                    CmlEvent::Cml,
                    now_ms,
                    self.channels[idx].cml_window_start_ms,
                    self.channels[idx].cml_fault_count,
                    WINDOW_MS,
                );
                self.channels[idx].cml_fault_count = dec.new_count;
                self.channels[idx].cml_window_start_ms = dec.new_window_start_ms;

                let _ = i2c.write(addr, &[0x03]); // CLEAR_FAULTS
                std::thread::sleep(std::time::Duration::from_millis(10));

                if dec.escalate {
                    let count = dec.strikes;
                    warn!(
                        "TPS546 phantom-OV+CML repeated ({}x in 60s) — escalating to fail-closed power-off",
                        count
                    );
                    // A repeated phantom-OV in the window is no longer a benign
                    // one-off glitch — escalate to the conservative fail-closed
                    // power-off (any RegulatorFault hard-kills in main.rs). Carry
                    // the RAW STATUS_WORD for diagnostics; no status_word masking
                    // is done because no consumer classifies it (the historical
                    // RECOVERABLE_MASK/HARD_MASK FSM was never implemented).
                    return Err(PowerError::RegulatorFault {
                        status_word: status,
                        msg: format!(
                            "phantom VOUT_OV with CML repeated (count={}, cml=0x{:02x}, status=0x{:04x})",
                            count, cml, status
                        ),
                    });
                }

                return Ok(());
            }
            // Not phantom — rail actually out of tolerance. Fall through to the
            // hard-fault path so the operator/recovery sees the real overvoltage.
            warn!(
                "TPS546 VOUT_OV with CML and rail out of tolerance: \
                 READ_VOUT={:.3}V vs VOUT_CMD={:.3}V — treating as REAL overvoltage",
                read_v, cmd_v
            );
        }

        let mut faults = Vec::new();

        if status & (1 << 1) != 0 {
            faults.push("CML (communication fault)");
        }
        if status & (1 << 2) != 0 {
            faults.push("TEMPERATURE (over-temperature)");
        }
        if status & (1 << 3) != 0 {
            faults.push("VIN_UV (input undervoltage)");
        }
        if status & (1 << 4) != 0 {
            faults.push("IOUT_OC (output overcurrent)");
        }
        if status & (1 << 5) != 0 {
            faults.push("VOUT_OV (output overvoltage)");
        }
        if status & (1 << 6) != 0 {
            faults.push("OFF (output is off)");
        }
        if status & (1 << 7) != 0 {
            faults.push("BUSY");
        }
        if status & (1 << 11) != 0 {
            faults.push("POWER_GOOD# (power not good)");
        }
        if status & (1 << 13) != 0 {
            faults.push("INPUT (input fault/warning)");
        }
        if status & (1 << 14) != 0 {
            faults.push("IOUT/POUT (current/power warning)");
        }
        if status & (1 << 15) != 0 {
            faults.push("VOUT (output voltage warning)");
        }

        if !faults.is_empty() {
            let msg = format!(
                "TPS546 0x{:02x}: STATUS_WORD=0x{:04x}: {}",
                addr,
                status,
                faults.join(", ")
            );
            warn!("TPS546 fault: {}", msg);
            // Diagnostic snapshot — read all detail registers + live readings
            // from the FAULTING regulator so the operator can root-cause the
            // fault without re-running.
            self.snapshot_status_channel(i2c, status, &self.channels[idx]);
            return Err(PowerError::RegulatorFault {
                status_word: status,
                msg,
            });
        }

        Ok(())
    }

    /// Read all TPS546 detail status bytes plus live VOUT/VIN/IOUT/TEMP and
    /// VOUT_COMMAND for EVERY regulator in the set, one structured warn-level
    /// log line each. Mirrors ESP-Miner's `TPS546_log_snapshot()`.
    pub fn snapshot_status(&self, i2c: &mut I2cBus, status_word: u16) {
        for ch in &self.channels {
            self.snapshot_status_channel(i2c, status_word, ch);
        }
    }

    /// Diagnostic snapshot of ONE regulator channel. Called from `check_fault`
    /// with the faulting channel on any non-zero STATUS_WORD that isn't
    /// tolerated as isolated CML.
    fn snapshot_status_channel(&self, i2c: &mut I2cBus, status_word: u16, ch: &Tps546Channel) {
        let s_vout = i2c.read_reg_u8(ch.addr, pmbus::STATUS_VOUT).unwrap_or(0);
        let s_iout = i2c.read_reg_u8(ch.addr, pmbus::STATUS_IOUT).unwrap_or(0);
        let s_input = i2c.read_reg_u8(ch.addr, pmbus::STATUS_INPUT).unwrap_or(0);
        let s_temp = i2c
            .read_reg_u8(ch.addr, pmbus::STATUS_TEMPERATURE)
            .unwrap_or(0);
        let s_cml = i2c.read_reg_u8(ch.addr, pmbus::STATUS_CML).unwrap_or(0);
        let s_other = i2c.read_reg_u8(ch.addr, pmbus::STATUS_OTHER).unwrap_or(0);
        let s_mfr = i2c
            .read_reg_u8(ch.addr, pmbus::STATUS_MFR_SPECIFIC)
            .unwrap_or(0);
        let vout_cmd = i2c
            .read_reg_u16_le(ch.addr, pmbus::VOUT_COMMAND)
            .map(|raw| pmbus_ulinear16_to_f32(raw, ch.vout_exponent))
            .unwrap_or(0.0);
        let read_vout = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_VOUT)
            .map(|raw| pmbus_ulinear16_to_f32(raw, ch.vout_exponent))
            .unwrap_or(0.0);
        let read_vin = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_VIN)
            .map(pmbus_linear11_to_f32)
            .unwrap_or(0.0);
        let read_iout = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_IOUT)
            .map(pmbus_linear11_to_f32)
            .unwrap_or(0.0);
        let read_temp = i2c
            .read_reg_u16_le(ch.addr, pmbus::READ_TEMPERATURE_1)
            .map(pmbus_linear11_to_f32)
            .unwrap_or(0.0);
        warn!(
            "TPS546 0x{:02x} snapshot: STATUS_WORD=0x{:04x} VOUT=0x{:02x} IOUT=0x{:02x} INPUT=0x{:02x} TEMP=0x{:02x} CML=0x{:02x} OTHER=0x{:02x} MFR=0x{:02x} | VOUT_CMD={:.3}V READ_VOUT={:.3}V READ_VIN={:.2}V READ_IOUT={:.2}A READ_TEMP={:.1}C",
            ch.addr, status_word, s_vout, s_iout, s_input, s_temp, s_cml, s_other, s_mfr,
            vout_cmd, read_vout, read_vin, read_iout, read_temp
        );
    }
}

// ===========================================================================
// DS4432U driver
// ===========================================================================

/// DS4432U I2C DAC driver for voltage control (older BitAxe boards).
///
/// The DS4432U is a dual-output I2C current DAC. On BitAxe, one output
/// is connected to the voltage regulator's feedback network to adjust
/// the output voltage.
pub struct Ds4432u {
    /// I2C address (typically 0x48)
    addr: u8,
    risk_acknowledged: bool,
    network: Option<crate::ds4432u_rail::Network>,
}

/// DS4432U default I2C address
pub const DS4432U_ADDR: u8 = 0x48;

/// DS4432U register: Output 0 current sink/source
const DS4432U_REG_OUT0: u8 = 0xF8;

/// DS4432U register: Output 1 current sink/source
#[allow(dead_code)]
const DS4432U_REG_OUT1: u8 = 0xF9;

impl Ds4432u {
    /// Initialize the DS4432U DAC.
    pub fn new(i2c: &mut I2cBus, addr: u8) -> Result<Self, PowerError> {
        if !i2c.probe(addr) {
            return Err(PowerError::NoRegulatorFound);
        }
        info!("DS4432U detected at 0x{:02x}", addr);
        // The owner-consent source is selected separately. Discovery never grants it.
        Ok(Self {
            addr,
            risk_acknowledged: false,
            network: None,
        })
    }

    /// Initialize with default address (0x48).
    pub fn new_default(i2c: &mut I2cBus) -> Result<Self, PowerError> {
        Self::new(i2c, DS4432U_ADDR)
    }

    /// Set the output voltage in millivolts using the revision-bound schematic
    /// network. Refuses any unacknowledged or revision-unbound write.
    pub fn set_voltage_mv(&self, i2c: &mut I2cBus, voltage_mv: u16) -> Result<(), PowerError> {
        if !self.risk_acknowledged {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }
        let reg = match self
            .network
            .and_then(|net| net.out0(voltage_mv, crate::safety::DRIVER_VOLTAGE_CEILING_MV))
        {
            Some(code) => code,
            None => {
                return Err(PowerError::VoltageOutOfRange {
                    requested_mv: voltage_mv,
                    max_mv: crate::safety::DRIVER_VOLTAGE_CEILING_MV,
                    min_mv: 0,
                });
            }
        };

        info!(
            "DS4432U: Setting voltage to {} mV (code=0x{:02x}, network={:?})",
            voltage_mv, reg, self.network
        );

        crate::ds4432u_guard::DS_RAIL.while_permitted(|| i2c.write(self.addr, &[DS4432U_REG_OUT0, reg]))
            .ok_or(PowerError::Ds4432uAcknowledgementRequired)??;
        Ok(())
    }
}

// ===========================================================================
// INA260 driver
// ===========================================================================

/// INA260 current/voltage/power monitor driver.
///
/// The INA260 is a high-accuracy, zero-drift current/voltage/power monitor
/// with an integrated shunt resistor. It provides direct digital readout
/// of current, voltage, and power without external calibration.
pub struct Ina260 {
    /// I2C address (typically 0x40)
    addr: u8,
}

/// INA260 default I2C address
pub const INA260_ADDR: u8 = 0x40;

/// INA260 register addresses
mod ina260_regs {
    /// Configuration register (R/W)
    pub const CONFIG: u8 = 0x00;
    /// Current measurement result (read-only)
    pub const CURRENT: u8 = 0x01;
    /// Bus voltage measurement (read-only)
    pub const BUS_VOLTAGE: u8 = 0x02;
    /// Power measurement (read-only)
    pub const POWER: u8 = 0x03;
    /// Manufacturer ID (should be 0x5449 = "TI")
    pub const MANUFACTURER_ID: u8 = 0xFE;
    /// Die ID (should be 0x2270)
    pub const DIE_ID: u8 = 0xFF;
}

impl Ina260 {
    /// Initialize the INA260 power monitor.
    pub fn new(i2c: &mut I2cBus, addr: u8) -> Result<Self, PowerError> {
        if !i2c.probe(addr) {
            return Err(PowerError::NoRegulatorFound);
        }

        crate::ds4432u_guard::initialize_ina260(
            |reg, value| match value {
                None => Ok(i2c.read_reg_u16_be(addr, reg)?),
                Some(config) => {
                    i2c.write_reg_u16_be(addr, reg, config)?;
                    Ok(0)
                }
            },
            |id| PowerError::RegulatorFault {
                status_word: 0,
                msg: format!("Unexpected INA260 identity word {id:#06x}"),
            },
        )?;
        Ok(Self { addr })
    }

    /// Initialize with default address (0x40).
    pub fn new_default(i2c: &mut I2cBus) -> Result<Self, PowerError> {
        Self::new(i2c, INA260_ADDR)
    }

    /// Read the bus voltage in millivolts.
    ///
    /// LSB = 1.25 mV, range 0-36V.
    pub fn get_voltage_mv(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let raw = i2c.read_reg_u16_be(self.addr, ina260_regs::BUS_VOLTAGE)?;
        Ok(raw as f32 * 1.25)
    }

    /// Read the current in milliamps.
    ///
    /// LSB = 1.25 mA, signed 16-bit two's complement.
    pub fn get_current_ma(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let raw = i2c.read_reg_u16_be(self.addr, ina260_regs::CURRENT)?;
        let signed = raw as i16;
        Ok(signed as f32 * 1.25)
    }

    /// Read the power in milliwatts.
    ///
    /// LSB = 10 mW.
    pub fn get_power_mw(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        let raw = i2c.read_reg_u16_be(self.addr, ina260_regs::POWER)?;
        Ok(raw as f32 * 10.0)
    }
}

// ===========================================================================
// Unified power manager
// ===========================================================================

/// Which power IC type is being used for voltage regulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerIcType {
    /// TPS546 PMBus digital DC-DC converter (most common)
    Tps546,
    /// DS4432U I2C DAC (older boards)
    Ds4432u,
    /// TPS53647 / TPS53667 multi-phase PMBus VRM (Nerd multi-ASIC boards, and
    /// the Q-series). Commands voltage over PMBus, but **cannot switch the
    /// output** — see [`PowerManager::can_cut_rail_over_i2c`].
    Tps5364x,
}

impl PowerIcType {
    /// Whether this regulator can remove ASIC power on its own, over I2C.
    ///
    /// This is the capability the rail bring-up path actually needs, and it is
    /// deliberately not a part-name comparison: a board may only skip its
    /// enable-GPIO step if something else can still bring the rail DOWN.
    ///
    /// * `Tps546` — yes. Init writes `ON_OFF_CONFIG = 0x1B`, whose CMD bit is
    ///   set, so `OPERATION_OFF` switches the stage.
    /// * `Ds4432u` — no. It is a current DAC with no output switch; `disable()`
    ///   returns `RequiresBuckCut`.
    /// * `Tps5364x` — no, and this one is easy to get wrong because the part
    ///   *does* speak PMBus. Its init writes `ON_OFF_CONFIG = 0b0001_0111`,
    ///   where the CMD bit (0x08) is **clear** and the CONTROL-pin bit (0x04) is
    ///   set: the stage follows its EN pin and ignores `OPERATION` entirely.
    ///   That is the vendor's own configuration, and upstream's `set_vout` has
    ///   the `OPERATION_ON` write commented out for exactly this reason.
    pub fn can_cut_rail_over_i2c(&self) -> bool {
        match self {
            Self::Tps546 => true,
            Self::Ds4432u | Self::Tps5364x => false,
        }
    }
}

/// Unified power management interface.
///
/// Auto-detects which power ICs are present on the board and provides
/// a single interface for voltage control and power monitoring.
///
/// Safety: voltage changes are **rejected (fail-closed)** when outside the
/// board's configured `[min_voltage_mv, max_voltage_mv]` range — the output is
/// left unchanged and `set_voltage` returns `VoltageOutOfRange`. (Fail-closed
/// reject, not saturate/clamp, is the correct behavior for a mining voltage
/// rail.) This is a hardware safety measure — never remove the range check.
pub struct PowerManager {
    /// Detected voltage regulator type
    regulator: PowerIcType,
    /// TPS546 driver (if present)
    tps546: Option<Tps546>,
    /// TPS53647/TPS53667 multi-phase VRM driver (if present)
    #[cfg(feature = "power-tps5364x")]
    tps5364x: Option<crate::tps5364x::Tps5364x>,
    /// DS4432U driver (if present)
    ds4432u: Option<Ds4432u>,
    /// Revision-bound DS4432U schematic network (Max 2.2 / Ultra 205 only).
    ds4432u_network: Option<crate::ds4432u_rail::Network>,
    /// Latched DS4432U OUT0 + fresh ADC feedback state.
    ds4432u_rail: crate::ds4432u_rail::RailState,
    /// Independent calibrated ADC1_CH1 VCORE sampler (returns microvolts).
    ds4432u_adc: core::cell::RefCell<Option<Box<dyn FnMut() -> Option<u32>>>>,
    /// Active DS4432U rail guard (device singleton in production, per-test in host traces).
    ds4432u_guard: &'static crate::ds4432u_guard::RailGuard,
    /// INA260 power monitor (if present)
    ina260: Option<Ina260>,
    /// Board voltage safety limits
    min_voltage_mv: u16,
    max_voltage_mv: u16,
    /// Number of voltage domains
    voltage_domains: u16,
    /// Power offset for board-level losses not measured by the regulator
    power_offset_w: f32,
}

impl PowerManager {
    /// Read-only preflight, before reset release or any rail owner. Address 0x48
    /// is shared with thermal sensors, so an ACK alone cannot identify a DAC.
    pub fn requires_ds4432u_ack(i2c: &mut I2cBus, board: &BoardConfig) -> bool {
        if board.ds4432u_declared() {
            return true;
        }
        let possible_dac = i2c.probe(DS4432U_ADDR);
        let mixed_family = BoardConfig::family_has_ds4432u(board.model);
        // SMBus count byte and TI part identifiers from ESP-Miner main/power/TPS546.c.
        let id = i2c.write_read(TPS546_ADDR, &[pmbus::IC_DEVICE_ID], 7);
        let confirmed_tps546 = id.as_deref().is_ok_and(|id| board.recognizes_tps546(id));
        #[cfg(feature = "power-tps5364x")]
        let confirmed_tps5364x =
            board.power_controller == crate::board::PowerControllerKind::Tps5364x
                && crate::tps5364x::probe(i2c).is_some();
        #[cfg(not(feature = "power-tps5364x"))]
        let confirmed_tps5364x = false;
        let known_regulator = confirmed_tps546 || confirmed_tps5364x;
        // Only a registered thermometer can explain a second responder at 0x48.
        // Mixed DS/TPS families have no such exemption.
        // TI TMP1075 returns big-endian DIEID 0x7500 on reg 0x0F; pin-compatible
        // TMP1075N omits reg 0x0F (NACKs it), which is accepted ONLY on non-mixed
        // TMP1075 boards whose own regulator (TPS5364x@0x71 or Rev7 TPS546@0x24)
        // is positively identified and whose temp register 0x00 reads cleanly.
        let known_thermometer = !mixed_family && possible_dac && {
            use crate::board::{BoardVersionProfile, TempSensorKind};
            use crate::tmp1075_convert::{REG_DEVICE_ID, REG_TEMP, TMP1075_DEVICE_ID};
            BoardVersionProfile::find(&board.board_version).is_some_and(|row| {
                row.model == board.model
                    && row.temp_sensor == TempSensorKind::Tmp1075
                    && match i2c.read_reg_u16_be(DS4432U_ADDR, REG_DEVICE_ID) {
                        Ok(id) => id == TMP1075_DEVICE_ID,
                        Err(_) => {
                            known_regulator
                                && i2c.read_reg_u16_be(DS4432U_ADDR, REG_TEMP).is_ok()
                        }
                    }
            })
        };
        let ambiguous = possible_dac && !(known_thermometer && known_regulator);
        // A late DAC may be silent during the first probe. Require positive
        // regulator evidence on any path that can bind an enable or release reset.
        board.rail_probe_inconclusive(known_regulator)
            || board.ds4432u_ack_required(confirmed_tps546, ambiguous)
    }

    /// Read-only verification before arming a PMBus-only cut on boards without
    /// a discrete buck-enable GPIO: requires no DS4432U conflict, a registered
    /// TPS546 `IC_DEVICE_ID`, a valid absolute ULINEAR16 `VOUT_MODE` exponent,
    /// and a readable `OPERATION` register. Never writes any register.
    pub fn can_arm_single_pmbus_cut(i2c: &mut I2cBus, board: &BoardConfig) -> bool {
        if Self::requires_ds4432u_ack(i2c, board) {
            return false;
        }
        let id = match i2c.write_read(TPS546_ADDR, &[pmbus::IC_DEVICE_ID], 7) {
            Ok(id) => id,
            Err(_) => return false,
        };
        if !board.recognizes_tps546(&id) {
            return false;
        }
        let vout_mode = match i2c.read_reg_u8(TPS546_ADDR, pmbus::VOUT_MODE) {
            Ok(mode) => mode,
            Err(_) => return false,
        };
        let exponent_raw = vout_mode & 0x1F;
        let vout_exponent = if exponent_raw > 15 {
            exponent_raw as i8 - 32
        } else {
            exponent_raw as i8
        };
        if vout_mode & 0xE0 != 0 || !(-12..=-4).contains(&vout_exponent) {
            return false;
        }
        i2c.read_reg_u8(TPS546_ADDR, pmbus::OPERATION).is_ok()
    }

    /// Read-only probe for a NerdQAxe++ Rev 7 dual-TPS546 buck at 0x24
    /// (upstream `NerdQaxePlus2::probeRev7Buck`, recognizing 0x6b and 0x6d IDs).
    pub fn probe_nerdqaxe_pp_rev7_buck(i2c: &mut I2cBus, board: &BoardConfig) -> bool {
        if board.model != BitAxeModel::NerdQaxePP {
            return false;
        }
        i2c.write_read(TPS546_ADDR, &[pmbus::IC_DEVICE_ID], 7)
            .as_deref()
            .is_ok_and(|id| board.recognizes_tps546(id))
    }

    /// Keep input telemetry available without configuring a regulator.
    pub fn ds4432u_monitor_only(i2c: &mut I2cBus, board: &BoardConfig) -> Self {
        let mut mgr = Self::null();
        mgr.regulator = PowerIcType::Ds4432u;
        if board.has_ina260 && i2c.probe(INA260_ADDR) {
            mgr.ina260 = Ina260::new(i2c, INA260_ADDR).ok();
        }
        mgr
    }

    /// Construct only after the boot owner matched persistent consent, identified
    /// this DAC, bound a traced schematic network, and attached a fresh calibrated
    /// VCORE ADC sampler.
    pub fn acknowledged_ds4432u(
        i2c: &mut I2cBus,
        board: &BoardConfig,
        network: crate::ds4432u_rail::Network,
        vcore_adc: Box<dyn FnMut() -> Option<u32>>,
        rail: &'static crate::ds4432u_guard::RailGuard,
    ) -> Result<Self, PowerError> {
        if !board.ds4432u_declared() || i2c.probe(TPS546_ADDR) {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }
        // DS revisions use the INA260 as their independent OC backstop. A custom
        // hardware record cannot remove the registered monitor from this contract.
        let monitor = Ina260::new_default(i2c)?;
        let mut dac = Ds4432u::new_default(i2c)?;
        dac.risk_acknowledged = true;
        dac.network = Some(network);
        let mut manager = Self::null();
        manager.regulator = PowerIcType::Ds4432u;
        manager.ina260 = Some(monitor);
        manager.min_voltage_mv = board.min_voltage_mv;
        manager.max_voltage_mv = board.max_voltage_mv;
        manager.voltage_domains = board.voltage_domains;
        manager.power_offset_w = board.power_offset_w;
        manager.ds4432u = Some(dac);
        manager.ds4432u_network = Some(network);
        manager.ds4432u_rail = crate::ds4432u_rail::RailState::default();
        manager.ds4432u_adc = core::cell::RefCell::new(Some(vcore_adc));
        manager.ds4432u_guard = rail;
        Ok(manager)
    }

    /// Preload DS4432U OUT0 before enabling the buck stage so the rail does not
    /// start up at the feedback divider's unpulled nominal (~1.50 V). Does not
    /// require an energized ADC reading yet; `set_voltage` and `check_fault`
    /// verify the energized rail within ±50 mV immediately after buck enable.
    pub fn preload_ds4432u(&mut self, i2c: &mut I2cBus, voltage_mv: u16) -> Result<(), PowerError> {
        if self.regulator != PowerIcType::Ds4432u {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }
        if voltage_mv < self.min_voltage_mv || voltage_mv > self.max_voltage_mv {
            return Err(PowerError::VoltageOutOfRange {
                requested_mv: voltage_mv,
                min_mv: self.min_voltage_mv,
                max_mv: self.max_voltage_mv,
            });
        }
        let ds = self
            .ds4432u
            .as_ref()
            .ok_or(PowerError::Ds4432uAcknowledgementRequired)?;
        let guard = self.ds4432u_guard;
        self.ds4432u_rail
            .program(
                self.ds4432u_network,
                ds.risk_acknowledged,
                ds.addr,
                voltage_mv,
                self.max_voltage_mv,
                |addr, bytes| {
                    guard
                        .while_permitted(|| i2c.write(addr, bytes).is_ok())
                        .unwrap_or(false)
                },
            )
            .map_err(|msg| PowerError::VcoreReadbackFault {
                detail: msg.to_string(),
            })
    }

    /// Read a fresh calibrated VCORE sample on the DS4432U rail and enforce the
    /// ±50 mV window, latching the rail on any read failure or mismatch.
    fn sample_ds4432u_vcore_mv(&self) -> Result<f32, PowerError> {
        let mut slot = self.ds4432u_adc.borrow_mut();
        let reader = slot.as_mut().ok_or_else(|| PowerError::VcoreReadbackFault {
            detail: "DS4432U VCORE ADC reader unavailable".to_string(),
        })?;
        let uv = self
            .ds4432u_rail
            .sample(|| reader())
            .map_err(|msg| PowerError::VcoreReadbackFault {
                detail: msg.to_string(),
            })?;
        Ok(uv as f32 / 1000.0)
    }

    /// Initialize the power management system.
    ///
    /// Scans the I2C bus to detect which power ICs are present, initializes
    /// them with the appropriate configuration for the board model, and
    /// configures safety limits.
    pub fn new(i2c: &mut I2cBus, config: &BoardConfig) -> Result<Self, PowerError> {
        info!("Initializing power management for {}", config.model.name());

        let mut tps546 = None;
        let mut ina260 = None;
        let mut regulator = PowerIcType::Tps546;

        if Self::requires_ds4432u_ack(i2c, config) {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }
        let mut voltage_domains = config.voltage_domains;
        // Detect TPS546
        if i2c.probe(TPS546_ADDR) {
            info!("TPS546 detected at 0x{:02x}", TPS546_ADDR);

            let tps_config = if config.model == BitAxeModel::LuckyLv08 {
                // 9x BM1366 parallel, THREE paralleled TPS546 — 1.2 V nominal,
                // 35/40 A OC per regulator (SPEC §4; LVXX vcore.c LV08 case).
                Tps546Config::lucky_lv08()
            } else if config.model.is_lucky() {
                // LV06/LV07: single regulator, same Lucky 12 V / 1.2 V limits.
                Tps546Config::lucky_single()
            } else if config.model.is_hex() {
                Tps546Config::hex()
            } else if matches!(config.model, BitAxeModel::GammaTurbo | BitAxeModel::GtTouch) {
                // Gamma Turbo and GT Touch both run 2x BM1370 on 12V dual-phase TPS546.
                Tps546Config::gamma_turbo()
            } else if config.model == BitAxeModel::GammaDuo {
                // Gamma Duo runs 2x BM1370 on 5V with 35W/40W OC headroom.
                Tps546Config::gamma_duo()
            } else if config.model == BitAxeModel::NerdQaxePP {
                // NerdQAxe++ Rev 7 replaces TPS53647 with a dual-TPS546 2-domain stage.
                voltage_domains = 2;
                Tps546Config::nerdqaxe_pp_rev7()
            } else {
                Tps546Config::single_asic()
            };

            // Ordered regulator address set: [0x24, 0x7F, 0x14] ONLY for the
            // Lucky LV08 (three paralleled regulators, vendor order); exactly
            // [0x24] for every other board. `Tps546::new` fails closed if any
            // set member is missing — an LV08 with a silent secondary regulator
            // must never mine on a partially-controlled 140 W power stage.
            let addrs =
                crate::tps546_guard::tps546_addr_set(config.model == BitAxeModel::LuckyLv08);

            tps546 = Some(Tps546::new(
                i2c,
                addrs,
                &tps_config,
                voltage_domains,
                model_expects_12v_input(config.model),
            )?);
            regulator = PowerIcType::Tps546;
        }

        // Detect the multi-phase TPS53647/TPS53667 (only if no TPS546 found).
        //
        // Capability negotiation, in this order on purpose: probe the address,
        // read the part's OWN device code, then ask the board table for the
        // envelope THAT part supports. A 6-phase profile landing on a 4-phase
        // TPS53647 — the real NerdOCTAXE-γ rev3.3-vs-rev3.4 split — is refused
        // by `Tps5364x::new` before any register is written, instead of being
        // half-applied. No strap pin is read and none is claimed.
        #[cfg(feature = "power-tps5364x")]
        let mut tps5364x = None;
        #[cfg(feature = "power-tps5364x")]
        if tps546.is_none() && i2c.probe(crate::tps5364x_convert::TPS5364X_ADDR) {
            let addr = crate::tps5364x_convert::TPS5364X_ADDR;
            match crate::tps5364x::Tps5364x::identify(i2c, addr) {
                Ok(variant) => match config.model.tps5364x_envelope(variant) {
                    Some(vrm_config) => {
                        let dev = crate::tps5364x::Tps5364x::new(
                            i2c,
                            addr,
                            &vrm_config,
                            config.voltage_domains,
                        )
                        .map_err(|e| PowerError::InitFailed(e.to_string()))?;
                        tps5364x = Some(dev);
                        regulator = PowerIcType::Tps5364x;
                    }
                    None => {
                        // The part is real and identified, but this board has no
                        // characterized envelope for it. Guessing phases or a
                        // current-sense full scale on a 100-300 W stage is the
                        // one thing that must not happen here.
                        error!(
                            "{} found at 0x{addr:02x} but {:?} has no characterized envelope for it \
                             — refusing to configure the power stage",
                            variant.name(),
                            config.model
                        );
                        return Err(PowerError::NoRegulatorFound);
                    }
                },
                Err(e) => {
                    error!("device at 0x{addr:02x} is not a supported multi-phase VRM: {e}");
                    return Err(PowerError::NoRegulatorFound);
                }
            }
        }

        // Detect DS4432U (only if no TPS546 or TPS5364x found)
        #[cfg(feature = "power-tps5364x")]
        let vrm_claimed = tps5364x.is_some();
        #[cfg(not(feature = "power-tps5364x"))]
        let vrm_claimed = false;
        if tps546.is_none() && !vrm_claimed && i2c.probe(DS4432U_ADDR) {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }

        // Detect INA260 (independent power monitor, may coexist with either regulator)
        if i2c.probe(INA260_ADDR) {
            info!("INA260 detected at 0x{:02x}", INA260_ADDR);
            ina260 = Some(Ina260::new(i2c, INA260_ADDR)?);
        }

        // Ensure we found at least one voltage regulator
        if tps546.is_none() && !vrm_claimed {
            return Err(PowerError::NoRegulatorFound);
        }

        info!(
            "Power manager initialized: regulator={:?}, INA260={}, limits=[{}-{}] mV",
            regulator,
            ina260.is_some(),
            config.min_voltage_mv,
            config.max_voltage_mv,
        );

        Ok(Self {
            regulator,
            tps546,
            #[cfg(feature = "power-tps5364x")]
            tps5364x,
            ds4432u: None,
            ds4432u_network: None,
            ds4432u_rail: crate::ds4432u_rail::RailState::default(),
            ds4432u_adc: core::cell::RefCell::new(None),
            ds4432u_guard: &crate::ds4432u_guard::DS_RAIL,
            ina260,
            min_voltage_mv: config.min_voltage_mv,
            max_voltage_mv: config.max_voltage_mv,
            voltage_domains,
            power_offset_w: config.power_offset_w,
        })
    }

    /// Create a no-op PowerManager for boards with fixed voltage (no I2C regulator).
    pub fn null() -> Self {
        info!("PowerManager: null (fixed voltage, no I2C regulator)");
        Self {
            regulator: PowerIcType::Tps546, // placeholder — never used
            tps546: None,
            #[cfg(feature = "power-tps5364x")]
            tps5364x: None,
            ds4432u: None,
            ds4432u_network: None,
            ds4432u_rail: crate::ds4432u_rail::RailState::default(),
            ds4432u_adc: core::cell::RefCell::new(None),
            ds4432u_guard: &crate::ds4432u_guard::DS_RAIL,
            ina260: None,
            min_voltage_mv: 0,
            max_voltage_mv: 0,
            voltage_domains: 1,
            power_offset_w: 0.0,
        }
    }

    /// Set the ASIC core voltage in millivolts.
    ///
    /// **Safety**: The requested voltage is **rejected (fail-closed)** if it
    /// falls outside the board's configured `[min_voltage_mv, max_voltage_mv]`
    /// range — the output is left unchanged and this returns
    /// `PowerError::VoltageOutOfRange`. It is NOT clamped/saturated to the
    /// boundary; a caller must inspect the returned `Result` and not assume the
    /// rail moved. (Fail-closed reject is the correct behavior for a mining
    /// voltage rail.)
    ///
    /// Setting voltage to 0 disables the output (TPS546 only).
    pub fn set_voltage(&mut self, i2c: &mut I2cBus, voltage_mv: u16) -> Result<(), PowerError> {
        // Allow voltage_mv == 0 as "disable output"
        if voltage_mv != 0 && (voltage_mv < self.min_voltage_mv || voltage_mv > self.max_voltage_mv)
        {
            return Err(PowerError::VoltageOutOfRange {
                requested_mv: voltage_mv,
                min_mv: self.min_voltage_mv,
                max_mv: self.max_voltage_mv,
            });
        }

        info!("Setting core voltage to {} mV", voltage_mv);

        match self.regulator {
            PowerIcType::Tps546 => {
                if let Some(ref tps) = self.tps546 {
                    if voltage_mv == 0 {
                        tps.disable(i2c)?;
                    } else {
                        tps.set_voltage_mv(i2c, voltage_mv)?;
                        tps.enable(i2c)?; // Must send OPERATION_ON to start output
                    }
                }
            }
            PowerIcType::Tps5364x => {
                // No `enable()` counterpart, and that is faithful rather than
                // missing: this stage follows its EN pin, so upstream's
                // `set_vout` writes VOUT_COMMAND and has the `OPERATION_ON`
                // write commented out. Writing it here would be a no-op that
                // reads like a rail-up.
                if voltage_mv == 0 {
                    return Err(PowerError::RequiresBuckCut(
                        "TPS5364x follows its EN pin (ON_OFF_CONFIG CMD bit clear); \
                         removing power needs the board enable, not a PMBus write"
                            .to_string(),
                    ));
                }
                #[cfg(feature = "power-tps5364x")]
                if let Some(ref vrm) = self.tps5364x {
                    vrm.set_voltage_mv(i2c, voltage_mv)
                        .map_err(|e| PowerError::InitFailed(e.to_string()))?;
                }
                // Without the feature nothing can construct this variant, so
                // this arm is unreachable rather than silently permissive.
                #[cfg(not(feature = "power-tps5364x"))]
                return Err(PowerError::NoRegulatorFound);
            }
            PowerIcType::Ds4432u => {
                if voltage_mv == 0 {
                    return Err(PowerError::RequiresBuckCut(
                        "DS4432U cannot disable ASIC rails over I2C".to_string(),
                    ));
                }
                let ds = self
                    .ds4432u
                    .as_ref()
                    .ok_or(PowerError::Ds4432uAcknowledgementRequired)?;
                let guard = self.ds4432u_guard;
                self.ds4432u_rail
                    .program(
                        self.ds4432u_network,
                        ds.risk_acknowledged,
                        ds.addr,
                        voltage_mv,
                        self.max_voltage_mv,
                        |addr, bytes| {
                            guard
                                .while_permitted(|| i2c.write(addr, bytes).is_ok())
                                .unwrap_or(false)
                        },
                    )
                    .map_err(|msg| PowerError::VcoreReadbackFault {
                        detail: msg.to_string(),
                    })?;
                // Verify fresh post-write VCORE readback within ±50 mV; latches
                // the rail on mismatch or missing ADC sample.
                let _measured_mv = self.sample_ds4432u_vcore_mv()?;
            }
        }

        Ok(())
    }

    /// Read the current ASIC core voltage in millivolts.
    pub fn get_voltage_mv(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        match self.regulator {
            PowerIcType::Tps546 => {
                if let Some(ref tps) = self.tps546 {
                    return tps.get_voltage_mv(i2c);
                }
            }
            PowerIcType::Tps5364x => {
                // Real readback, but from MFR_SPECIFIC_04 with a ULINEAR16 2^-9
                // encoding — a DIFFERENT encoding from the VID ladder used to
                // command the rail. The driver owns that asymmetry.
                #[cfg(feature = "power-tps5364x")]
                if let Some(ref vrm) = self.tps5364x {
                    return vrm
                        .get_voltage_mv(i2c)
                        .map_err(|e| PowerError::InitFailed(e.to_string()));
                }
            }
            PowerIcType::Ds4432u => {
                // Fresh calibrated ADC1_CH1 VCORE readback only; never echoes the
                // commanded setpoint and never reads INA260 input bus voltage.
                return self.sample_ds4432u_vcore_mv();
            }
        }
        Err(PowerError::NoRegulatorFound)
    }

    /// Read the output current in milliamps.
    pub fn get_current_ma(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.get_current_ma(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            return vrm
                .get_iout(i2c)
                .map(|a| a * 1000.0)
                .map_err(|e| PowerError::InitFailed(e.to_string()));
        }
        if let Some(ref ina) = self.ina260 {
            return Ok(ina.get_current_ma(i2c)?);
        }
        Ok(0.0)
    }

    /// Read the total power consumption in watts.
    ///
    /// For TPS546, this calculates Vout * Iout and adds the board-level
    /// power offset (ESP32, fans, etc. not measured by the regulator).
    /// For TPS5364x, reads PMBus READ_PIN (falling back to READ_POUT) + offset.
    /// For INA260, uses the built-in power measurement.
    pub fn get_power_w(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            // Σ(vout_i × iout_i) across the regulator set (one term on single-
            // regulator boards — identical reads and math to the historical
            // path), plus the board offset added exactly ONCE. On the Lucky
            // family the offset is the 18 W from LVXX power.c:24-37, carried
            // by the board row's `power_offset_w`.
            let (regulator_power, _current_a) = tps.get_output_power_and_current(i2c)?;
            return Ok(regulator_power + self.power_offset_w);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            let pin = vrm
                .get_pin(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()))?;
            let base = if pin > 0.0 {
                pin
            } else {
                vrm.get_pout(i2c).unwrap_or(0.0)
            };
            return Ok(base + self.power_offset_w);
        }
        if let Some(ref ina) = self.ina260 {
            return Ok(ina.get_power_mw(i2c)? / 1000.0);
        }
        Ok(0.0)
    }

    /// Pass-5 audit: combined power + current accessor that issues a SINGLE
    /// READ_IOUT (and READ_VOUT for power calc) per regulator instead of doing
    /// them twice when the caller wants both. Mirrors ESP-Miner PR #1641 fix.
    /// Multi-regulator sets return (Σ vᵢ·iᵢ + offset, Σ iᵢ).
    /// Returns (power_w, current_a).
    pub fn get_output(&self, i2c: &mut I2cBus) -> Result<(f32, f32), PowerError> {
        if let Some(ref tps) = self.tps546 {
            let (regulator_power, current_a) = tps.get_output_power_and_current(i2c)?;
            let power_w = regulator_power + self.power_offset_w;
            return Ok((power_w, current_a));
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            let pin = vrm
                .get_pin(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()))?;
            let base = if pin > 0.0 {
                pin
            } else {
                vrm.get_pout(i2c).unwrap_or(0.0)
            };
            let current_a = vrm
                .get_iout(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()))?;
            return Ok((base + self.power_offset_w, current_a));
        }
        if let Some(ref ina) = self.ina260 {
            let power_w = ina.get_power_mw(i2c)? / 1000.0;
            let current_a = ina.get_current_ma(i2c)? / 1000.0;
            return Ok((power_w, current_a));
        }
        Ok((0.0, 0.0))
    }

    /// Read the input (supply) voltage in millivolts.
    pub fn get_input_voltage_mv(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.get_input_voltage_mv(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            return vrm
                .get_vin(i2c)
                .map(|v| v * 1000.0)
                .map_err(|e| PowerError::InitFailed(e.to_string()));
        }
        if let Some(ref ina) = self.ina260 {
            return Ok(ina.get_voltage_mv(i2c)?);
        }
        Ok(0.0)
    }

    /// Read the voltage regulator temperature in degrees C.
    pub fn get_vreg_temp(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.get_temperature(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            return vrm
                .get_temperature(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()));
        }
        Ok(0.0)
    }

    /// Whether this board exposes a real voltage-regulator temperature sensor.
    ///
    /// `get_vreg_temp()` returns `0.0` when no TPS546/TPS5364x is present to
    /// preserve the legacy telemetry shape, but safety logic must not treat
    /// that as a valid temperature reading.
    pub fn has_vreg_temp_sensor(&self) -> bool {
        self.tps546.is_some() || self.has_tps5364x()
    }

    /// Read all power telemetry in a single call.
    ///
    /// HALPWR-2: each field is read INDEPENDENTLY. A transient sub-read NACK on
    /// one register no longer aborts the whole snapshot (which made main.rs drop
    /// every power field for that tick, including the valid voltage/current it
    /// DID read). A failed sub-read becomes `f32::NAN` ("field unavailable", via
    /// the pure `safety::power_field_or_nan` decision) while the fields that
    /// succeeded survive — mirroring `snapshot_status()`'s per-register
    /// `.unwrap_or`. Consumers MUST treat NaN as "unavailable" (skip / hold
    /// last-good via `safety::power_field_available`) rather than a real reading.
    /// Returns `Ok` even when some fields are NaN; the per-field health is in the
    /// values themselves.
    pub fn get_telemetry(&self, i2c: &mut I2cBus) -> Result<PowerTelemetry, PowerError> {
        use crate::safety::power_field_or_nan;
        let voltage = self.get_voltage_mv(i2c);
        let current = self.get_current_ma(i2c);
        let power = self.get_power_w(i2c);
        let vin = self.get_input_voltage_mv(i2c);
        let vreg = self.get_vreg_temp(i2c);
        Ok(PowerTelemetry {
            voltage_mv: power_field_or_nan(voltage.is_ok(), *voltage.as_ref().unwrap_or(&0.0)),
            current_ma: power_field_or_nan(current.is_ok(), *current.as_ref().unwrap_or(&0.0)),
            power_w: power_field_or_nan(power.is_ok(), *power.as_ref().unwrap_or(&0.0)),
            input_voltage_mv: power_field_or_nan(vin.is_ok(), *vin.as_ref().unwrap_or(&0.0)),
            vreg_temp_c: power_field_or_nan(vreg.is_ok(), *vreg.as_ref().unwrap_or(&0.0)),
        })
    }

    /// Check for voltage regulator faults.
    pub fn check_fault(&mut self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        if let Some(ref mut tps) = self.tps546 {
            return tps.check_fault(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            match vrm.status_is_clear(i2c) {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    return Err(PowerError::RegulatorFault {
                        status_word: 0,
                        msg: format!("{} PMBus fault status asserted", vrm.variant().name()),
                    });
                }
                Err(e) => {
                    return Err(PowerError::RegulatorFault {
                        status_word: 0,
                        msg: format!("{} status read failed: {}", vrm.variant().name(), e),
                    });
                }
            }
        }
        if self.regulator == PowerIcType::Ds4432u && self.ds4432u.is_some() {
            let _measured_mv = self.sample_ds4432u_vcore_mv()?;
        }
        Ok(())
    }

    /// Enable the voltage regulator output.
    pub fn enable(&self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        if self.regulator == PowerIcType::Ds4432u && self.ds4432u.is_none() {
            return Err(PowerError::Ds4432uAcknowledgementRequired);
        }
        if let Some(ref tps) = self.tps546 {
            return tps.enable(i2c);
        }
        Ok(())
    }

    /// Disable the voltage regulator output.
    pub fn disable(&self, i2c: &mut I2cBus) -> Result<(), PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.disable(i2c);
        }
        if self.regulator == PowerIcType::Ds4432u {
            return Err(PowerError::RequiresBuckCut(
                "DS4432U boards require buck-enable GPIO off for power removal".to_string(),
            ));
        }
        // A TPS5364x CANNOT switch its own output. Its `ON_OFF_CONFIG` is
        // `0b0001_0111` — CMD bit CLEAR, CONTROL-pin bit SET — so `OPERATION`
        // is ignored and only the EN pin gates the stage. This used to fall
        // through to `Ok(())` below, which reported a successful power-off to
        // the fail-closed path while doing NOTHING.
        //
        // On the Nerd boards that lie was survivable: they carry an enable GPIO
        // and `fail_closed_power_off` drives it right afterwards, so the rail
        // still came down and only the log was wrong. On a board whose enable
        // is NOT a GPIO the same `Ok(())` means nothing cuts the rail at all.
        //
        // `RequiresBuckCut` is the accurate answer and already has a handler:
        // the caller warns and proceeds to the actuator. It also matches what
        // `PowerIcType::can_cut_rail_over_i2c()` reports for this part, so the
        // classifier and the runtime can no longer disagree.
        #[cfg(feature = "power-tps5364x")]
        if self.tps5364x.is_some() {
            return Err(PowerError::RequiresBuckCut(
                "TPS5364x ignores OPERATION (ON_OFF_CONFIG CMD bit clear); the rail must be \
                 cut at its enable"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// RESERVED: clear latched TPS546 fault bits and read back STATUS_WORD.
    /// Returns 0 on non-TPS546 regulators (no-op). Provided for a future
    /// hardware-validated recovery FSM (clear after a cooldown, then re-enable
    /// if status==0 / escalate if still asserted); NOT consumed today — the
    /// supervisor performs an immediate fail-closed power-off on any fault.
    pub fn clear_faults(&self, i2c: &mut I2cBus) -> Result<u16, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.clear_faults(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            vrm.clear_faults(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()))?;
            return Ok(0);
        }
        Ok(0)
    }

    /// RESERVED: VR die temperature passthrough intended for a future
    /// hardware-validated recovery FSM (to decide whether to break a cooldown
    /// early). NOT consumed today; the supervisor reads VR temp via
    /// `get_vreg_temp` for telemetry and hard-kills on any fault.
    pub fn get_vr_temperature(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.get_temperature(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            return vrm
                .get_temperature(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()));
        }
        Err(PowerError::NoRegulatorFound)
    }

    /// Get the detected regulator type.
    pub fn regulator_type(&self) -> PowerIcType {
        self.regulator
    }

    /// Check if an INA260 power monitor is available.
    pub fn has_ina260(&self) -> bool {
        self.ina260.is_some()
    }

    /// Check if a multi-phase TPS53647/TPS53667 PMBus VRM is active.
    pub fn has_tps5364x(&self) -> bool {
        #[cfg(feature = "power-tps5364x")]
        {
            self.tps5364x.is_some()
        }
        #[cfg(not(feature = "power-tps5364x"))]
        {
            false
        }
    }

    /// Get the configured voltage limits.
    pub fn voltage_limits(&self) -> (u16, u16) {
        (self.min_voltage_mv, self.max_voltage_mv)
    }

    /// Diagnose the input power supply.
    ///
    /// For Hex boards, this checks that a 12V supply is connected.
    /// Returns the input voltage or an error if the supply is wrong.
    pub fn diagnose_input(&self, i2c: &mut I2cBus) -> Result<f32, PowerError> {
        if let Some(ref tps) = self.tps546 {
            return tps.diagnose_input(i2c);
        }
        #[cfg(feature = "power-tps5364x")]
        if let Some(ref vrm) = self.tps5364x {
            let vin = vrm
                .get_vin(i2c)
                .map_err(|e| PowerError::InitFailed(e.to_string()))?;
            if vin < 10.0 {
                return Err(PowerError::InitFailed(format!(
                    "TPS5364x VIN={:.1}V too low for 12V multi-phase board (need 12V)",
                    vin
                )));
            } else if vin > 14.0 {
                return Err(PowerError::RegulatorFault {
                    status_word: 0,
                    msg: format!("TPS5364x VIN={:.1}V exceeds 14V OV limit", vin),
                });
            }
            return Ok(vin);
        }
        // No TPS546/TPS5364x — try INA260 for basic voltage reading
        if let Some(ref ina) = self.ina260 {
            let mv = ina.get_voltage_mv(i2c)?;
            return Ok(mv / 1000.0);
        }
        Ok(0.0)
    }

    /// Get the number of voltage domains.
    pub fn voltage_domains(&self) -> u16 {
        self.voltage_domains
    }

    /// Get the power offset in watts.
    pub fn power_offset_w(&self) -> f32 {
        self.power_offset_w
    }
}

// ===========================================================================
// Model → power-input policy + LV08 disambiguation probe
// ===========================================================================

/// Whether this board model runs from a 12 V input supply (drives both the
/// `Tps546` VIN sanity checks and, indirectly, which config preset is safe).
///
/// The whole Lucky family (LV06/LV07/LV08), Hex, GammaTurbo, GtTouch, and
/// NerdQAxe++ (Rev 7 dual-TPS546) run from 12 V input.
pub fn model_expects_12v_input(model: BitAxeModel) -> bool {
    model.is_hex()
        || matches!(
            model,
            BitAxeModel::GammaTurbo | BitAxeModel::GtTouch | BitAxeModel::NerdQaxePP
        )
        || model.is_lucky()
}

/// Result of the read-only Lucky LV08 secondary-regulator probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LuckySecondaryProbeResult {
    /// Whether a device ACKed at 0x7F (LV08 regulator U1).
    pub addr_7f_answers: bool,
    /// Whether a device ACKed at 0x14 (LV08 regulator U3).
    pub addr_14_answers: bool,
    /// Pure classification (`tps546_guard::classify_lucky_probe`): both ⇒
    /// LV08 triple-regulator signature; neither ⇒ genuine BitAxe; one ⇒
    /// Inconclusive (caller must refuse to energize, SPEC §3 step 5).
    pub verdict: crate::tps546_guard::LuckyProbeVerdict,
}

/// READ-ONLY probe of the two LV08-only TPS546 addresses (0x7F, 0x14) for the
/// SPEC §3 step-4 disambiguation gate ("is this ambiguous unit an LV08?").
///
/// Safety contract:
/// - **Read-only**: each probe is an address-only ACK check (zero data bytes
///   written — `I2cBus::probe`); no register on any device is ever touched.
/// - **Lucky-gated**: 0x7F is an I2C spec-reserved address. Callers MUST only
///   invoke this from the inbound-identification AMBIGUOUS branch (a unit
///   already suspected to be Lucky hardware) — never as a generic bus scan on
///   known non-Lucky boards. The identification module owns that gate; this
///   function is the probe primitive it wires up.
/// - The verdict is a *board-identity* signal only. It never energizes,
///   configures, or writes anything.
pub fn probe_lucky_lv08_secondary_regulators(i2c: &mut I2cBus) -> LuckySecondaryProbeResult {
    let addr_7f_answers = i2c.probe(0x7F);
    let addr_14_answers = i2c.probe(0x14);
    let verdict = crate::tps546_guard::classify_lucky_probe(addr_7f_answers, addr_14_answers);
    info!(
        "LV08 secondary-regulator probe (read-only): 0x7F={} 0x14={} → {:?}",
        addr_7f_answers, addr_14_answers, verdict
    );
    LuckySecondaryProbeResult {
        addr_7f_answers,
        addr_14_answers,
        verdict,
    }
}
