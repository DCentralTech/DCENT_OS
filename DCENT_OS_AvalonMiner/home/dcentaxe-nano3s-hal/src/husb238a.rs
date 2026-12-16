// SPDX-License-Identifier: GPL-3.0-or-later
//
// HUSB238A USB-C PD sink controller read-only I2C telemetry driver.
//
// Reads contracted PD voltage/current and attach status over `crate::i2c::I2cBus`.
// Strictly READ-ONLY: PD PDO renegotiation writes remain withheld until bench
// verification (B11).

use crate::i2c::I2cBus;
use crate::HalError;

/// Default 7-bit I2C address of the Hynetek HUSB238A USB-C PD sink controller.
pub const DEFAULT_I2C_ADDR: u8 = 0x08;

/// HUSB238A register addresses (datasheet table).
pub mod reg {
    pub const PD_STATUS0: u8 = 0x00;
    pub const PD_STATUS1: u8 = 0x01;
    pub const SRC_PDO_5V: u8 = 0x02;
    pub const SRC_PDO_9V: u8 = 0x03;
    pub const SRC_PDO_12V: u8 = 0x04;
    pub const SRC_PDO_15V: u8 = 0x05;
    pub const SRC_PDO_18V: u8 = 0x06;
    pub const SRC_PDO_20V: u8 = 0x07;
    pub const SRC_PDO: u8 = 0x08;
    pub const GO_COMMAND: u8 = 0x09;
}

/// Decoded USB-C PD contract status read from HUSB238A `PD_STATUS0`/`PD_STATUS1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Husb238aStatus {
    pub attached: bool,
    pub cc_flipped: bool,
    pub contract_voltage_mv: u16,
    pub contract_current_ma: u16,
    pub pd_response_code: u8,
    pub raw_status0: u8,
    pub raw_status1: u8,
}

/// Decode HUSB238A `PD_STATUS0[7:4]` (PD_SRC_VOLTAGE) into millivolts.
pub fn decode_voltage_code_mv(code: u8) -> Option<u16> {
    match code & 0x0F {
        0x00 => Some(0), // unattached / no contract
        0x01 => Some(5_000),
        0x02 => Some(9_000),
        0x03 => Some(12_000),
        0x04 => Some(15_000),
        0x05 => Some(18_000),
        0x06 => Some(20_000),
        // EPR / 28 V class (HUSB238A extended PDO code)
        0x07 => Some(28_000),
        _ => None,
    }
}

/// Decode HUSB238A `PD_STATUS0[3:0]` (PD_SRC_CURRENT) into milliamps.
pub fn decode_current_code_ma(code: u8) -> Option<u16> {
    match code & 0x0F {
        0x00 => Some(500),
        0x01 => Some(700),
        0x02 => Some(1_000),
        0x03 => Some(1_250),
        0x04 => Some(1_500),
        0x05 => Some(1_750),
        0x06 => Some(2_000),
        0x07 => Some(2_250),
        0x08 => Some(2_500),
        0x09 => Some(2_750),
        0x0A => Some(3_000),
        0x0B => Some(3_250),
        0x0C => Some(3_500),
        0x0D => Some(4_000),
        0x0E => Some(4_500),
        0x0F => Some(5_000),
        _ => None,
    }
}

/// Decode raw `PD_STATUS0` and `PD_STATUS1` bytes into a typed status snapshot.
/// Fails closed if the voltage code is unrecognized (e.g. bus stuck at 0xFF).
pub fn decode_status(status0: u8, status1: u8) -> Result<Husb238aStatus, HalError> {
    if status0 == 0xFF && status1 == 0xFF {
        return Err(HalError::SensorFault(
            "HUSB238A read 0xFF/0xFF (I2C bus floating or device absent)".into(),
        ));
    }
    let v_code = (status0 >> 4) & 0x0F;
    let i_code = status0 & 0x0F;
    let contract_voltage_mv = decode_voltage_code_mv(v_code).ok_or_else(|| {
        HalError::SensorFault(format!("HUSB238A unrecognized voltage code 0x{v_code:x}"))
    })?;
    let contract_current_ma = decode_current_code_ma(i_code).ok_or_else(|| {
        HalError::SensorFault(format!("HUSB238A unrecognized current code 0x{i_code:x}"))
    })?;
    let attached = (status1 & 0x40) != 0;
    let cc_flipped = (status1 & 0x80) != 0;
    let pd_response_code = (status1 >> 3) & 0x07;
    Ok(Husb238aStatus {
        attached,
        cc_flipped,
        contract_voltage_mv,
        contract_current_ma,
        pd_response_code,
        raw_status0: status0,
        raw_status1: status1,
    })
}

/// Read HUSB238A contract status over any [`I2cBus`] (strictly read-only).
pub fn read_status<B: I2cBus>(bus: &mut B, addr: u8) -> Result<Husb238aStatus, HalError> {
    let s0 = bus.read_reg_u8(addr, reg::PD_STATUS0)?;
    let s1 = bus.read_reg_u8(addr, reg::PD_STATUS1)?;
    decode_status(s0, s1)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockI2c {
        s0: u8,
        s1: u8,
    }
    impl I2cBus for MockI2c {
        fn read_reg_u8(&mut self, _addr: u8, r: u8) -> Result<u8, HalError> {
            match r {
                reg::PD_STATUS0 => Ok(self.s0),
                reg::PD_STATUS1 => Ok(self.s1),
                _ => Ok(0),
            }
        }
        fn read_reg_u16_be(&mut self, _addr: u8, _r: u8) -> Result<u16, HalError> {
            Ok(0)
        }
        fn write_reg_u8(&mut self, _addr: u8, _r: u8, _v: u8) -> Result<(), HalError> {
            Ok(())
        }
    }

    #[test]
    fn husb238a_decodes_28v_5a_epr_contract_and_rejects_floating_bus() {
        // 0x7F => voltage code 0x7 (28V EPR), current code 0xF (5.0A); attached bit 0x40
        let mut bus = MockI2c { s0: 0x7F, s1: 0x48 };
        let st = read_status(&mut bus, DEFAULT_I2C_ADDR).unwrap();
        assert!(st.attached);
        assert_eq!(st.contract_voltage_mv, 28_000);
        assert_eq!(st.contract_current_ma, 5_000);
        assert_eq!(st.pd_response_code, 1);

        let mut floating = MockI2c { s0: 0xFF, s1: 0xFF };
        assert!(matches!(
            read_status(&mut floating, DEFAULT_I2C_ADDR),
            Err(HalError::SensorFault(_))
        ));
    }
}
