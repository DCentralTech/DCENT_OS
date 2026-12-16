// SPDX-License-Identifier: GPL-3.0-only
//! Self-contained CV1835 hardware-safety guards for Track B stream B5.
//!
//! Enforces:
//! 1. A6 individual BM1362 register 0x2C and 0x34 write prohibition (each
//!    register checked independently, never only pair absence).
//! 2. EEPROM 0x50..=0x57 write-deny coverage across all 8 addresses and
//!    WP-25/RG-40 pre-identity I2C bus probe refusal, plus PIC1704 fw=0x86
//!    and short-form voltage-setpoint refusals.
//! 3. Failed-cut custody latching requiring positive independent rail-monitor
//!    shutdown readback on every energized slot before custody release or fan
//!    PWM transition, with Home PWM-30 cap enforcement.
//! 4. Fail-closed selector admission for all 12 M1 CV1835 selectors until
//!    real eFuse/loader, independent rail-off readback, and WP-16 abort-cut
//!    receipts exist (no WP-16 crash-gap exception for CV).

pub const HOME_FAN_PWM_MAX: u8 = 30;
pub const BM1362_FORBIDDEN_REG_2C: u8 = 0x2C;
pub const BM1362_FORBIDDEN_REG_34: u8 = 0x34;
pub const EEPROM_ADDR_FIRST: u8 = 0x50;
pub const EEPROM_ADDR_LAST: u8 = 0x57;
pub const PIC1704_REFUSED_FW: u8 = 0x86;

/// Exact 5-bit CRC (polynomial 0x05, init 0x1F) over BM1362/BM1366 bytes [2..10].
pub fn bm1362_crc5(body: &[u8]) -> u8 {
    let mut crc: u8 = 0x1F;
    for &byte in body {
        for shift in (0..8).rev() {
            let feedback = ((crc >> 4) ^ (byte >> shift)) & 1;
            crc = (crc << 1) & 0x1F;
            if feedback != 0 {
                crc ^= 0x05;
            }
        }
    }
    crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum A6Violation {
    EmptyStream,
    InvalidFrameLength,
    InvalidPreamble,
    InvalidOpcodeOrLength,
    BadCrc5 { expected: u8, observed: u8 },
    ForbiddenWrites { writes_0x2c: usize, writes_0x34: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A6Audit {
    pub frames_checked: usize,
    pub writes_0x2c: usize,
    pub writes_0x34: usize,
}

/// Inspect a single 11-byte BM1362 UART write frame (`55 AA [41|51] 09 ... CRC5`).
pub fn check_bm1362_write_frame(frame: &[u8]) -> Result<u8, A6Violation> {
    if frame.len() != 11 {
        return Err(A6Violation::InvalidFrameLength);
    }
    if frame[0] != 0x55 || frame[1] != 0xAA {
        return Err(A6Violation::InvalidPreamble);
    }
    if (frame[2] != 0x41 && frame[2] != 0x51) || frame[3] != 0x09 {
        return Err(A6Violation::InvalidOpcodeOrLength);
    }
    let expected = bm1362_crc5(&frame[2..10]);
    if frame[10] != expected {
        return Err(A6Violation::BadCrc5 {
            expected,
            observed: frame[10],
        });
    }
    Ok(frame[5])
}

/// Audit a full BM1362 UART write stream for A6 compliance.
/// Refuses ANY isolated write to 0x2C OR ANY isolated write to 0x34.
pub fn audit_bm1362_write_stream(frames: &[&[u8]]) -> Result<A6Audit, A6Violation> {
    if frames.is_empty() {
        return Err(A6Violation::EmptyStream);
    }
    let mut writes_0x2c: usize = 0;
    let mut writes_0x34: usize = 0;
    for frame in frames {
        let reg = check_bm1362_write_frame(frame)?;
        if reg == BM1362_FORBIDDEN_REG_2C {
            writes_0x2c += 1;
        } else if reg == BM1362_FORBIDDEN_REG_34 {
            writes_0x34 += 1;
        }
    }
    if writes_0x2c != 0 || writes_0x34 != 0 {
        return Err(A6Violation::ForbiddenWrites {
            writes_0x2c,
            writes_0x34,
        });
    }
    Ok(A6Audit {
        frames_checked: frames.len(),
        writes_0x2c,
        writes_0x34,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cGuardError {
    InvalidSevenBitAddress(u8),
    PreIdentityProbeDenied(u8),
    EepromWriteDenied(u8),
    PicFw86VoltageWriteDenied,
    PicShortFormVoltageDenied,
    PicResetDenied,
}

/// Enforce WP-25/RG-40 pre-identity probe refusal and EEPROM 0x50..=0x57 write-deny.
pub fn check_i2c_operation(
    identity_classified: bool,
    is_write: bool,
    addr_7bit: u8,
) -> Result<(), I2cGuardError> {
    if addr_7bit >= 0x80 {
        return Err(I2cGuardError::InvalidSevenBitAddress(addr_7bit));
    }
    if !identity_classified {
        return Err(I2cGuardError::PreIdentityProbeDenied(addr_7bit));
    }
    if is_write && (EEPROM_ADDR_FIRST..=EEPROM_ADDR_LAST).contains(&addr_7bit) {
        return Err(I2cGuardError::EepromWriteDenied(addr_7bit));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PicOperation {
    ReadVersion,
    ReadStatus,
    SetVoltage,
    ShortFormSetVoltage,
    Reset,
}

pub fn check_pic1704_operation(
    fw_version: u8,
    op: PicOperation,
) -> Result<(), I2cGuardError> {
    match op {
        PicOperation::ShortFormSetVoltage => Err(I2cGuardError::PicShortFormVoltageDenied),
        PicOperation::Reset => Err(I2cGuardError::PicResetDenied),
        PicOperation::SetVoltage if fw_version == PIC1704_REFUSED_FW => {
            Err(I2cGuardError::PicFw86VoltageWriteDenied)
        }
        PicOperation::ReadVersion | PicOperation::ReadStatus | PicOperation::SetVoltage => Ok(()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadbackSource {
    RailMonitor,
    PowerEndpointAck,
    CachedState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RailSample {
    pub slot: u8,
    pub mv: Option<u32>,
    pub fresh: bool,
    pub source: ReadbackSource,
    pub sample_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyError {
    CustodyLatched,
    DispatchNotFenced,
    CutUnconfirmed,
    FanPwmExceedsHomeCap(u8),
    FanBeforeConfirmedCutoff,
    HardwareAdmissionDenied,
}

/// Failed-cut custody latch & cut-before-fan enforcement for CV1835.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyLatchState {
    energized_slots: Vec<u8>,
    dispatch_fenced: bool,
    latched: bool,
    off_limit_mv: u32,
    min_tick: u64,
    fan_pwm: u8,
}

impl CustodyLatchState {
    pub fn new(off_limit_mv: u32) -> Self {
        Self {
            energized_slots: Vec::new(),
            dispatch_fenced: false,
            latched: false,
            off_limit_mv,
            min_tick: 1,
            fan_pwm: HOME_FAN_PWM_MAX,
        }
    }

    pub fn is_latched(&self) -> bool {
        self.latched
    }

    pub fn is_dispatch_fenced(&self) -> bool {
        self.dispatch_fenced
    }

    pub fn energized_slots(&self) -> &[u8] {
        &self.energized_slots
    }

    pub fn fan_pwm(&self) -> u8 {
        self.fan_pwm
    }

    pub fn energize_slots(
        &mut self,
        slots: &[u8],
        admission: &SelectorAdmissionDecision,
    ) -> Result<(), CustodyError> {
        if self.latched {
            return Err(CustodyError::CustodyLatched);
        }
        if !admission.energize_allowed {
            return Err(CustodyError::HardwareAdmissionDenied);
        }
        for &slot in slots {
            if !self.energized_slots.contains(&slot) {
                self.energized_slots.push(slot);
            }
        }
        self.energized_slots.sort_unstable();
        Ok(())
    }

    pub fn can_dispatch_work(&self) -> bool {
        !self.latched && !self.dispatch_fenced && !self.energized_slots.is_empty()
    }

    pub fn set_home_fan_pwm(&mut self, percent: u8) -> Result<(), CustodyError> {
        if percent > HOME_FAN_PWM_MAX {
            return Err(CustodyError::FanPwmExceedsHomeCap(percent));
        }
        if self.latched || (self.dispatch_fenced && !self.energized_slots.is_empty()) {
            return Err(CustodyError::FanBeforeConfirmedCutoff);
        }
        self.fan_pwm = percent;
        Ok(())
    }

    /// Fence dispatch and require fresh independent `RailMonitor` samples <= `off_limit_mv`
    /// on EVERY energized slot. Any failure latches custody quarantine until a future
    /// positive readback succeeds on all slots.
    pub fn fence_and_confirm_off(&mut self, samples: &[RailSample]) -> Result<(), CustodyError> {
        self.dispatch_fenced = true;
        if self.energized_slots.is_empty() && !self.latched {
            return Ok(());
        }
        let mut all_ok = true;
        for &slot in &self.energized_slots {
            let matching: Vec<&RailSample> = samples.iter().filter(|s| s.slot == slot).collect();
            if matching.len() != 1 {
                all_ok = false;
                break;
            }
            let sample = matching[0];
            let sample_valid = sample.source == ReadbackSource::RailMonitor
                && sample.fresh
                && sample.sample_tick >= self.min_tick
                && matches!(sample.mv, Some(v) if v <= self.off_limit_mv);
            if !sample_valid {
                all_ok = false;
                break;
            }
        }
        self.min_tick = self.min_tick.saturating_add(1);
        if !all_ok {
            self.latched = true;
            return Err(CustodyError::CutUnconfirmed);
        }
        self.energized_slots.clear();
        self.latched = false;
        Ok(())
    }

    pub fn release_custody(&self) -> Result<(), CustodyError> {
        if self.latched || !self.energized_slots.is_empty() {
            return Err(CustodyError::CustodyLatched);
        }
        if !self.dispatch_fenced {
            return Err(CustodyError::DispatchNotFenced);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareAdmissionInput<'a> {
    pub board_target: &'a str,
    pub loader_field_authorized: bool,
    pub independent_rail_off_readback: bool,
    pub wp16_release_abort_receipt: bool,
    pub wp23_three_shares_with_roll: bool,
    pub a6_zero_0x2c_and_0x34: bool,
    pub eeprom_write_deny_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorAdmissionDecision {
    pub energize_allowed: bool,
    pub is_exact_m1_selector: bool,
}

pub const EXACT_M1_TARGETS: &[&str] = &[
    "cv1835-s19jpro-bhb42601",
    "cv1835-s19jpro-bhb42621",
    "cv1835-s19jpro-bhb42641",
    "cv1835-s19jpro-nopic-bhb42603",
    "cv1835-s19jpro-nopic-bhb42631",
    "cv1835-s19jpro-nopic-bhb42651",
    "cv1835-s19jpro-plus-nopic-bhb42612",
    "cv1835-s19kpro-nopic-bhb56902",
    "cv1835-s19kpro-nopic-bhb56903",
    "cv1835-s19kpro-nopic-bhb56907",
    "cv1835-s19xp-bhb56801",
    "cv1835-s19jxp-bhb56804",
];

pub const EXACT_M2_COMPONENT_TARGETS: &[&str] = &[
    "cv1835-t21-bhb68701",
    "cv1835-t21-bhb68703",
    "cv1835-t21-bhb68705",
    "cv1835-s21plus-hydro-h6hb70701",
];

pub fn evaluate_selector_admission(
    input: HardwareAdmissionInput<'_>,
) -> SelectorAdmissionDecision {
    let is_exact_m1_selector = EXACT_M1_TARGETS.contains(&input.board_target);
    let energize_allowed = is_exact_m1_selector
        && input.loader_field_authorized
        && input.independent_rail_off_readback
        && input.wp16_release_abort_receipt
        && input.wp23_three_shares_with_roll
        && input.a6_zero_0x2c_and_0x34
        && input.eeprom_write_deny_verified;
    SelectorAdmissionDecision {
        energize_allowed,
        is_exact_m1_selector,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_uart_write(opcode: u8, chip_addr: u8, reg: u8) -> [u8; 11] {
        let mut frame = [0u8; 11];
        frame[0] = 0x55;
        frame[1] = 0xAA;
        frame[2] = opcode;
        frame[3] = 0x09;
        frame[4] = chip_addr;
        frame[5] = reg;
        frame[10] = bm1362_crc5(&frame[2..10]);
        frame
    }

    #[test]
    fn a6_forbids_0x2c_and_0x34_independently() {
        let good_bc = make_uart_write(0x51, 0x00, 0x28);
        let good_sc = make_uart_write(0x41, 0x02, 0x18);
        let bad_2c_bc = make_uart_write(0x51, 0x00, 0x2C);
        let bad_2c_sc = make_uart_write(0x41, 0x02, 0x2C);
        let bad_34_bc = make_uart_write(0x51, 0x00, 0x34);
        let bad_34_sc = make_uart_write(0x41, 0x02, 0x34);

        assert_eq!(
            audit_bm1362_write_stream(&[good_bc.as_slice(), good_sc.as_slice()]),
            Ok(A6Audit {
                frames_checked: 2,
                writes_0x2c: 0,
                writes_0x34: 0,
            })
        );
        // Isolated 0x2C write MUST fail even when 0x34 is absent.
        assert_eq!(
            audit_bm1362_write_stream(&[good_bc.as_slice(), bad_2c_bc.as_slice()]),
            Err(A6Violation::ForbiddenWrites {
                writes_0x2c: 1,
                writes_0x34: 0,
            })
        );
        assert_eq!(
            audit_bm1362_write_stream(&[bad_2c_sc.as_slice()]),
            Err(A6Violation::ForbiddenWrites {
                writes_0x2c: 1,
                writes_0x34: 0,
            })
        );
        // Isolated 0x34 write MUST fail even when 0x2C is absent.
        assert_eq!(
            audit_bm1362_write_stream(&[bad_34_bc.as_slice(), good_sc.as_slice()]),
            Err(A6Violation::ForbiddenWrites {
                writes_0x2c: 0,
                writes_0x34: 1,
            })
        );
        assert_eq!(
            audit_bm1362_write_stream(&[bad_34_sc.as_slice()]),
            Err(A6Violation::ForbiddenWrites {
                writes_0x2c: 0,
                writes_0x34: 1,
            })
        );
        // Both present.
        assert_eq!(
            audit_bm1362_write_stream(&[
                bad_2c_bc.as_slice(),
                good_sc.as_slice(),
                bad_34_sc.as_slice(),
            ]),
            Err(A6Violation::ForbiddenWrites {
                writes_0x2c: 1,
                writes_0x34: 1,
            })
        );
        // Bad CRC5 fails closed.
        let mut corrupted = good_bc;
        corrupted[10] ^= 0x01;
        assert!(matches!(
            audit_bm1362_write_stream(&[corrupted.as_slice()]),
            Err(A6Violation::BadCrc5 { .. })
        ));
        assert_eq!(audit_bm1362_write_stream(&[]), Err(A6Violation::EmptyStream));
    }

    #[test]
    fn eeprom_write_deny_all_eight_addresses_and_pre_identity_veto() {
        // Pre-identity probes are denied for every address, including 0x48 and 0x50..=0x57.
        for addr in [0x20u8, 0x48, 0x50, 0x51, 0x55, 0x57] {
            assert_eq!(
                check_i2c_operation(false, false, addr),
                Err(I2cGuardError::PreIdentityProbeDenied(addr))
            );
            assert_eq!(
                check_i2c_operation(false, true, addr),
                Err(I2cGuardError::PreIdentityProbeDenied(addr))
            );
        }
        // Post-identity writes to EVERY EEPROM address 0x50..=0x57 are denied.
        for addr in EEPROM_ADDR_FIRST..=EEPROM_ADDR_LAST {
            assert_eq!(
                check_i2c_operation(true, true, addr),
                Err(I2cGuardError::EepromWriteDenied(addr))
            );
        }
        // Post-identity non-EEPROM passive read at 0x48 is allowed.
        assert_eq!(check_i2c_operation(true, false, 0x48), Ok(()));
        // PIC1704 fw=0x86 and short-form voltage guards.
        assert_eq!(
            check_pic1704_operation(0x86, PicOperation::SetVoltage),
            Err(I2cGuardError::PicFw86VoltageWriteDenied)
        );
        assert_eq!(
            check_pic1704_operation(0x85, PicOperation::ShortFormSetVoltage),
            Err(I2cGuardError::PicShortFormVoltageDenied)
        );
        assert_eq!(
            check_pic1704_operation(0x85, PicOperation::Reset),
            Err(I2cGuardError::PicResetDenied)
        );
    }

    #[test]
    fn failed_cut_latches_custody_until_positive_independent_readback() {
        let admitted_for_model = SelectorAdmissionDecision {
            energize_allowed: true,
            is_exact_m1_selector: true,
        };
        let mut custody = CustodyLatchState::new(100);
        custody.energize_slots(&[0, 1], &admitted_for_model).unwrap();
        assert!(custody.can_dispatch_work());

        // Stuck rail on slot 0 and non-independent ACK on slot 1 both fail confirmation.
        let stuck = [
            RailSample {
                slot: 0,
                mv: Some(6800),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 1,
            },
            RailSample {
                slot: 1,
                mv: Some(20),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 1,
            },
        ];
        assert_eq!(
            custody.fence_and_confirm_off(&stuck),
            Err(CustodyError::CutUnconfirmed)
        );
        assert!(custody.is_latched());
        assert!(custody.is_dispatch_fenced());
        assert!(!custody.can_dispatch_work());
        // Cannot release custody, re-energize, or change fan PWM while latched.
        assert_eq!(custody.release_custody(), Err(CustodyError::CustodyLatched));
        assert_eq!(
            custody.energize_slots(&[0], &admitted_for_model),
            Err(CustodyError::CustodyLatched)
        );
        assert_eq!(
            custody.set_home_fan_pwm(25),
            Err(CustodyError::FanBeforeConfirmedCutoff)
        );

        // Non-independent power-endpoint ACK cannot clear the latch.
        let fake_ack = [
            RailSample {
                slot: 0,
                mv: Some(10),
                fresh: true,
                source: ReadbackSource::PowerEndpointAck,
                sample_tick: 2,
            },
            RailSample {
                slot: 1,
                mv: Some(10),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 2,
            },
        ];
        assert_eq!(
            custody.fence_and_confirm_off(&fake_ack),
            Err(CustodyError::CutUnconfirmed)
        );
        assert!(custody.is_latched());

        // Positive fresh independent rail-monitor readback <= 100mV on all slots clears latch.
        let confirmed = [
            RailSample {
                slot: 0,
                mv: Some(20),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 3,
            },
            RailSample {
                slot: 1,
                mv: Some(15),
                fresh: true,
                source: ReadbackSource::RailMonitor,
                sample_tick: 3,
            },
        ];
        assert_eq!(custody.fence_and_confirm_off(&confirmed), Ok(()));
        assert!(!custody.is_latched());
        // Now Home PWM <= 30 succeeds, while 31 is rejected.
        assert_eq!(
            custody.set_home_fan_pwm(31),
            Err(CustodyError::FanPwmExceedsHomeCap(31))
        );
        assert_eq!(custody.set_home_fan_pwm(30), Ok(()));
        assert_eq!(custody.release_custody(), Ok(()));
    }

    #[test]
    fn fail_closed_admission_rejects_legacy_collapse_and_missing_bench_evidence() {
        // Legacy collapsed target NEVER admits even if every boolean were true.
        let collapsed = evaluate_selector_admission(HardwareAdmissionInput {
            board_target: "cv1835-s19jpro",
            loader_field_authorized: true,
            independent_rail_off_readback: true,
            wp16_release_abort_receipt: true,
            wp23_three_shares_with_roll: true,
            a6_zero_0x2c_and_0x34: true,
            eeprom_write_deny_verified: true,
        });
        assert!(!collapsed.is_exact_m1_selector);
        assert!(!collapsed.energize_allowed);

        // Current checkout has no physical rail-off readback or WP-50 loader authority.
        for &target in EXACT_M1_TARGETS {
            let decision = evaluate_selector_admission(HardwareAdmissionInput {
                board_target: target,
                loader_field_authorized: false,
                independent_rail_off_readback: false,
                wp16_release_abort_receipt: false,
                wp23_three_shares_with_roll: false,
                a6_zero_0x2c_and_0x34: true,
                eeprom_write_deny_verified: true,
            });
            assert!(decision.is_exact_m1_selector);
            assert!(!decision.energize_allowed);
            let mut custody = CustodyLatchState::new(100);
            assert_eq!(
                custody.energize_slots(&[0], &decision),
                Err(CustodyError::HardwareAdmissionDenied)
            );
        }
    }
}
