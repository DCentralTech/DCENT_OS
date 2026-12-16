// SPDX-License-Identifier: GPL-3.0-or-later
//
// Platform-level BENCH_CONFIRM placeholders — the table rows that are not on the
// chip UART itself but are still withheld/unverified and must not be guessed:
// the HAL I2C map (B11), the live IPC model (B12), the part-number routing
// (B13), the RT-core app-load mechanism (B17), and the Avalon Q deltas
// (B14/B15/B16, including the mains hard-kill safety action).
//
// These are typed so the whole PLAN-B §5 table (B1..B17) is present as loud,
// fail-closed constants — a future session cannot quietly bake a guess into any
// of them.

use crate::bench_confirm::{BenchConfirm, B11, B12, B13, B14, B15, B16, B17};

// ── HOME / shared platform ───────────────────────────────────────────────────

/// I2C peripheral map (single-source [R], HAL-owned) — B11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I2cMap {
    pub ina226: u8,
    pub husb238a: u8,
    pub dcdc: u8,
    pub eeprom: u8,
}

/// I2C map — WITHHELD/unverified (B11). HAL-side; gated so it is verified by
/// i2cdetect on a lab unit before the HAL trusts any address.
pub const I2C_MAP: BenchConfirm<I2cMap> = BenchConfirm::unset(B11);

/// Which Linux<->RT data path the live stock unit actually uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcModel {
    /// 268-byte mm_pkg over SysV msgq (the open Avalon_Nano3s stack).
    MmPkgMsgQ,
    /// Shared-memory rings + "port 201" message channel (TNA on 25061101).
    RingsPort201,
}

/// Live IPC model — RECONCILE (B12). Determines the host<->RT transport we
/// build; confirm on a running 25061101-class unit before committing.
/// 2026-08-29 adjudication §A20: this either/or is likely a FALSE DICHOTOMY —
/// the stock transport is plausibly the vendor ipcmsg framework with a
/// port-201 service carrying mm_pkg-shaped payloads inside (the SysV-msgq
/// view and the rings/port-201 view may be the same plumbing seen from two
/// sides). The live-unit probe decides; treat the variants as probe outcomes,
/// not exclusive architectures.
pub const IPC_MODEL: BenchConfirm<IpcModel> = BenchConfirm::unset(B12);

/// Part-number / chip-count routing for the model in hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartId {
    /// e.g. b"A3197S".
    pub asic: [u8; 6],
    pub chip_count: u8,
}

/// Part number — PARTIAL (B13). Runtime enum + teardown corroboration; never
/// hard-code a chip count.
pub const PART_NUMBER: BenchConfirm<PartId> = BenchConfirm::unset(B13);

/// How a non-stock RT-core mining app loads without the OTP-AES key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtCoreAppLoad {
    /// RT-OS loads an unencrypted app from a known path.
    UnencryptedAppPath,
    /// RT-OS is patched to accept our app.
    RtOsPatch,
    /// Park the RT-core and drive the UART from Linux (throws away "preserve").
    LinuxDrivesBus,
}

/// RT-core app-load mechanism — UNKNOWN (B17, arch). Decides whether the native
/// Path B is loadable as TNA does it; resolve early or the whole architecture shifts.
pub const RT_CORE_APP_LOAD: BenchConfirm<RtCoreAppLoad> = BenchConfirm::unset(B17);

// ── Avalon Q (INDUSTRIAL) deltas ─────────────────────────────────────────────

/// Avalon Q chain-reset line identity — WITHHELD (B14).
pub const Q_CHAIN_RESET_LINE: BenchConfirm<u16> = BenchConfirm::unset(B14);

/// Avalon Q PSU4100-G3 command set. The `hard_kill_reg` de-energises the mains
/// rail and IS the Q's thermal-safety action — it must be exactly right, so it
/// is gated and bench-verified (DMM de-energise) before use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QPsuCommands {
    pub i2c_addr: u8,
    /// Single-register HARD-KILL that de-energises the series-string rail.
    pub hard_kill_reg: u8,
    pub string_voltage_reg: u8,
    pub overload_ceiling_reg: u8,
}

/// Avalon Q PSU4100-G3 hard-kill + setpoints — WITHHELD, SAFETY (B15).
pub const Q_PSU_COMMANDS: BenchConfirm<QPsuCommands> = BenchConfirm::unset(B15);

/// Avalon Q aux-MCU init: the fan controller needs PWM init before RPM reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QAuxMcuInit {
    pub fan_mcu_addr: u8,
    pub thermal_mcu_addr: u8,
    pub pwm_init_before_rpm: bool,
}

/// Avalon Q aux-MCU handshakes + fan PWM-init sequence — WITHHELD (B16).
pub const Q_AUX_MCU_INIT: BenchConfirm<QAuxMcuInit> = BenchConfirm::unset(B16);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_platform_row_fails_closed_with_its_risk_id() {
        assert_eq!(I2C_MAP.get().expect_err("B11").id(), "B11");
        assert_eq!(IPC_MODEL.get().expect_err("B12").id(), "B12");
        assert_eq!(PART_NUMBER.get().expect_err("B13").id(), "B13");
        assert_eq!(Q_CHAIN_RESET_LINE.get().expect_err("B14").id(), "B14");
        assert_eq!(Q_PSU_COMMANDS.get().expect_err("B15").id(), "B15");
        assert_eq!(Q_AUX_MCU_INIT.get().expect_err("B16").id(), "B16");
        assert_eq!(RT_CORE_APP_LOAD.get().expect_err("B17").id(), "B17");
    }

    #[test]
    fn q_psu_hard_kill_is_high_safety_gate() {
        assert_eq!(
            Q_PSU_COMMANDS.meta().gate,
            crate::bench_confirm::Severity::High
        );
    }
}
